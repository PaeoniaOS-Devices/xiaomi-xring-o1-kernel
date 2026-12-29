#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# dijun 6.18 多基线参数解析、版本号校验与 PAHOLE/工具链核验共享库。
#
# 安全约束：
#   - 严禁对 .env 文件执行 eval 或无过滤 source；仅按白名单解析简单 KEY=VALUE；
#   - 拒绝包含命令替换 ($(...) / 反引号) 或控制字符的非法配置值；
#   - 所有解析结果统一导出到 BL_* 前缀变量，绝不污染调用方现有参数变量。

dijun_reset_baseline_vars() {
    BL_ENV_FILE=""
    BL_BASELINE_ID=""
    BL_KERNEL_BRANCH=""
    BL_KERNEL_VERSION=""
    BL_SOURCE_COMMIT=""
    BL_KMI_GENERATION=""
    BL_PROFILE=""
    BL_CLANG_VERSION=""
    BL_CLANG_FULL=""
    BL_RUST_VERSION=""
    BL_RUST_BUILD=""
    BL_BINDGEN_VERSION=""
    BL_PAHOLE_VERSION_MIN=""
    BL_CONFIG=""
    BL_FRAGMENT=""
    BL_FRAGMENTS=""
    BL_WHITELIST=""
    BL_VMLINUX_SYMVERS=""
    BL_VMLINUX_SYMVERS_SHA256=""
    BL_VENDOR_SYMVERS=""
    BL_VENDOR_ANCHOR_SYMBOL=""
    BL_VENDOR_ANCHOR_CRC=""
    BL_MODULE_LAYOUT_CRC=""
    BL_HMOS_IPC_API_V2_CRC=""
    BL_CONFIG_HZ=""
    BL_CONFIG_BLK_WBT_MQ=""
    BL_CONFIG_ZSMALLOC_CHAIN_SIZE=""
    BL_UTS_RELEASE=""
    BL_CONFIG_LOCALVERSION=""
    BL_CONFIG_LOCALVERSION_AUTO=""
    BL_CONFIG_MODVERSIONS=""
    BL_VERMAGIC=""
    BL_REQUIRED_KCONFIGS=""
    BL_KERNEL_REQUIRED_KCONFIGS=""
    BL_PATCH_DIR_LIST=""
    BL_PATCH_MANIFEST=""
    BL_DEVICE_VERIFIED=""
    BL_IMAGE_SHA256=""
}

dijun_list_baselines() {
    local root=$1
    local f names=()
    for f in "$root"/configs/6.18/baselines/*.env; do
        [ -r "$f" ] || continue
        names+=("$(basename "$f" .env)")
    done
    printf '%s\n' "${names[*]}"
}

dijun_resolve_baseline_env() {
    local root=$1
    local spec=${2:-}
    local profile_hint=${3:-}

    if [ -z "$spec" ] || [ "$spec" = "default" ]; then
        if [ -r "$root/configs/6.18/baseline.env" ]; then
            printf '%s\n' "$root/configs/6.18/baseline.env"
            return 0
        fi
    fi

    if [ -f "$spec" ] && [ -r "$spec" ]; then
        printf '%s\n' "$(readlink -f "$spec")"
        return 0
    fi
    if [ -f "$root/$spec" ] && [ -r "$root/$spec" ]; then
        printf '%s\n' "$(readlink -f "$root/$spec")"
        return 0
    fi
    if [ -r "$root/configs/6.18/baselines/${spec}.env" ]; then
        printf '%s\n' "$root/configs/6.18/baselines/${spec}.env"
        return 0
    fi

    # 兼容现役短名映射（os4.0.5.0 / os4.0.4.0 / os4.0.0.19）
    case "$spec" in
        os4.0.5.0)
            case "$profile_hint" in
                hmos-opt4)
                    if [ -r "$root/configs/6.18/baselines/os4.0.5.0-hmos-opt4.env" ]; then
                        printf '%s\n' "$root/configs/6.18/baselines/os4.0.5.0-hmos-opt4.env"
                        return 0
                    fi
                    ;;
                os4-ultra)
                    if [ -r "$root/configs/6.18/baselines/os4.0.5.0-os4-ultra.env" ]; then
                        printf '%s\n' "$root/configs/6.18/baselines/os4.0.5.0-os4-ultra.env"
                        return 0
                    fi
                    ;;
            esac
            if [ -r "$root/configs/6.18/baselines/os4.0.5.0-pure.env" ]; then
                printf '%s\n' "$root/configs/6.18/baselines/os4.0.5.0-pure.env"
                return 0
            fi
            ;;
        os4.0.4.0)
            if [ -r "$root/configs/6.18/baselines/os4.0.4.0-pure.env" ]; then
                printf '%s\n' "$root/configs/6.18/baselines/os4.0.4.0-pure.env"
                return 0
            fi
            ;;
        os4.0.0.19)
            if [ -r "$root/configs/6.18/baselines/os4.0.0.19.env" ]; then
                printf '%s\n' "$root/configs/6.18/baselines/os4.0.0.19.env"
                return 0
            fi
            ;;
    esac

    echo "错误: 未知 --baseline / BASELINE: '$spec'（可选短名 os4.0.5.0 / os4.0.4.0 / os4.0.0.19，或基线配置: $(dijun_list_baselines "$root")）" >&2
    return 2
}

dijun_load_baseline_env() {
    local env_file=$1
    local line key val

    [ -r "$env_file" ] || { echo "错误: 基线文件不可读: $env_file" >&2; return 2; }
    dijun_reset_baseline_vars
    BL_ENV_FILE="$env_file"

    while IFS= read -r line || [ -n "$line" ]; do
        line=${line%$'\r'}
        # 跳过空行和注释行
        case "$line" in
            ""|\#*) continue ;;
        esac
        # 去掉前导空白
        line="${line#"${line%%[![:space:]]*}"}"
        case "$line" in
            ""|\#*) continue ;;
        esac
        if [[ ! "$line" =~ ^([A-Z0-9_]+)=(.*)$ ]]; then
            echo "错误: 基线文件存在非法行 ($env_file): $line" >&2
            return 2
        fi
        key="${BASH_REMATCH[1]}"
        val="${BASH_REMATCH[2]}"
        # 剥离尾随未引用的行内注释，支持双引号/单引号包裹的值，拒绝未闭合引号
        if [[ "$val" =~ ^\"([^\"]*)\"([[:space:]]*(#.*)?)?$ ]]; then
            val="${BASH_REMATCH[1]}"
        elif [[ "$val" =~ ^\'([^\']*)\'([[:space:]]*(#.*)?)?$ ]]; then
            val="${BASH_REMATCH[1]}"
        elif [[ "$val" == \"* ]] || [[ "$val" == \'* ]]; then
            echo "错误: 基线文件值存在未闭合引号 ($env_file: $key)" >&2
            return 2
        else
            val="${val%%#*}"
            val="${val%"${val##*[![:space:]]}"}"
        fi
        # 拒绝命令替换、反引号或路径穿越/glob 危险元字符（多值字段防展开）
        if [[ "$val" == *'$('* ]] || [[ "$val" == *'`'* ]]; then
            echo "错误: 基线文件值包含禁止的命令替换 ($env_file: $key)" >&2
            return 2
        fi
        case "$key" in
            CONFIG|FRAGMENT|FRAGMENTS|WHITELIST|VMLINUX_SYMVERS|VENDOR_SYMVERS|PATCH_DIR_LIST|PATCH_MANIFEST|REQUIRED_KCONFIGS|KERNEL_REQUIRED_KCONFIGS)
                if [[ "$val" == *'*'* ]] || [[ "$val" == *'?'* ]] || [[ "$val" == *'['* ]] || [[ "$val" == *'../'* ]] || [[ "$val" == *'/..'* ]]; then
                    echo "错误: 基线文件字段包含非法通配符或路径穿越 ($env_file: $key=$val)" >&2
                    return 2
                fi
                local _toks=() _tok
                read -r -a _toks <<< "$val"
                for _tok in "${_toks[@]}"; do
                    if [ "$_tok" = ".." ]; then
                        echo "错误: 基线文件字段包含非法路径穿越 ($env_file: $key=$val)" >&2
                        return 2
                    fi
                done
                ;;
        esac
        case "$key" in
            BASELINE_ID)                BL_BASELINE_ID="$val" ;;
            KERNEL_BRANCH)              BL_KERNEL_BRANCH="$val" ;;
            KERNEL_VERSION)             BL_KERNEL_VERSION="$val" ;;
            SOURCE_COMMIT)              BL_SOURCE_COMMIT="$val" ;;
            KMI_GENERATION)             BL_KMI_GENERATION="$val" ;;
            PROFILE)                    BL_PROFILE="$val" ;;
            CLANG_VERSION)              BL_CLANG_VERSION="$val" ;;
            CLANG_FULL)                 BL_CLANG_FULL="$val" ;;
            RUST_VERSION)               BL_RUST_VERSION="$val" ;;
            RUST_BUILD)                 BL_RUST_BUILD="$val" ;;
            BINDGEN_VERSION)            BL_BINDGEN_VERSION="$val" ;;
            PAHOLE_VERSION_MIN)         BL_PAHOLE_VERSION_MIN="$val" ;;
            CONFIG)                     BL_CONFIG="$val" ;;
            FRAGMENT)                   BL_FRAGMENT="$val" ;;
            FRAGMENTS)                  BL_FRAGMENTS="$val" ;;
            WHITELIST)                  BL_WHITELIST="$val" ;;
            VMLINUX_SYMVERS)            BL_VMLINUX_SYMVERS="$val" ;;
            VMLINUX_SYMVERS_SHA256)     BL_VMLINUX_SYMVERS_SHA256="$val" ;;
            VENDOR_SYMVERS)             BL_VENDOR_SYMVERS="$val" ;;
            VENDOR_ANCHOR_SYMBOL)       BL_VENDOR_ANCHOR_SYMBOL="$val" ;;
            VENDOR_ANCHOR_CRC)          BL_VENDOR_ANCHOR_CRC="$val" ;;
            MODULE_LAYOUT_CRC)          BL_MODULE_LAYOUT_CRC="$val" ;;
            HMOS_IPC_API_V2_CRC)        BL_HMOS_IPC_API_V2_CRC="$val" ;;
            CONFIG_HZ)                  BL_CONFIG_HZ="$val" ;;
            CONFIG_BLK_WBT_MQ)          BL_CONFIG_BLK_WBT_MQ="$val" ;;
            CONFIG_ZSMALLOC_CHAIN_SIZE) BL_CONFIG_ZSMALLOC_CHAIN_SIZE="$val" ;;
            UTS_RELEASE)                BL_UTS_RELEASE="$val" ;;
            CONFIG_LOCALVERSION)        BL_CONFIG_LOCALVERSION="$val" ;;
            CONFIG_LOCALVERSION_AUTO)   BL_CONFIG_LOCALVERSION_AUTO="$val" ;;
            CONFIG_MODVERSIONS)         BL_CONFIG_MODVERSIONS="$val" ;;
            VERMAGIC)                   BL_VERMAGIC="$val" ;;
            REQUIRED_KCONFIGS)          BL_REQUIRED_KCONFIGS="$val" ;;
            KERNEL_REQUIRED_KCONFIGS)   BL_KERNEL_REQUIRED_KCONFIGS="$val" ;;
            PATCH_DIR_LIST)             BL_PATCH_DIR_LIST="$val" ;;
            PATCH_MANIFEST)             BL_PATCH_MANIFEST="$val" ;;
            DEVICE_VERIFIED)            BL_DEVICE_VERIFIED="$val" ;;
            IMAGE_SHA256)               BL_IMAGE_SHA256="$val" ;;
            *)
                echo "错误: 基线文件包含未在白名单登记的键 ($env_file): $key" >&2
                return 2
                ;;
        esac
    done < "$env_file"
    return 0
}

dijun_resolve_repo_path() {
    local root=$1
    local rel=$2
    if [ -z "$rel" ]; then
        printf '\n'
    elif [[ "$rel" == /* ]]; then
        printf '%s\n' "$rel"
    else
        printf '%s/%s\n' "$root" "$rel"
    fi
}

dijun_collect_manifest_patches() {
    local root=$1
    local manifest_rel=$2
    local manifest_path
    local line resolved seen_list=""

    DIJUN_RESOLVED_PATCHES=()
    manifest_path=$(dijun_resolve_repo_path "$root" "$manifest_rel")
    if [ ! -f "$manifest_path" ] || [ ! -r "$manifest_path" ]; then
        echo "错误: 补丁有序清单不可读: $manifest_path" >&2
        return 2
    fi

    while IFS= read -r line || [ -n "$line" ]; do
        line=${line%$'\r'}
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        case "$line" in
            ""|\#*) continue ;;
        esac
        if [[ "$line" == *'$('* ]] || [[ "$line" == *'`'* ]] || \
           [[ "$line" == *'*'* ]] || [[ "$line" == *'?'* ]] || [[ "$line" == *'['* ]] || \
           [[ "$line" == /* ]] || [[ "$line" == *'../'* ]] || [[ "$line" == *'/..'* ]] || [ "$line" = ".." ]; then
            echo "错误: 补丁清单包含非法路径 ($manifest_path): $line" >&2
            return 2
        fi
        case "$seen_list" in
            *"|${line}|"*)
                echo "错误: 补丁清单存在重复条目 ($manifest_path): $line" >&2
                return 2
                ;;
        esac
        seen_list="${seen_list}|${line}|"
        resolved=$(dijun_resolve_repo_path "$root" "$line")
        if [ ! -f "$resolved" ] || [ ! -s "$resolved" ] || [ ! -r "$resolved" ]; then
            echo "错误: 补丁清单条目缺失或为空 ($manifest_path): $line" >&2
            return 2
        fi
        DIJUN_RESOLVED_PATCHES+=("$resolved")
    done < "$manifest_path"

    if [ "${#DIJUN_RESOLVED_PATCHES[@]}" -eq 0 ]; then
        echo "错误: 补丁有序清单为空: $manifest_path" >&2
        return 2
    fi
    return 0
}

dijun_collect_dir_patches() {
    local root=$1
    local dir_list_str=$2
    local dirs=() d resolved_dir pf dir_cnt=0

    DIJUN_RESOLVED_PATCHES=()
    read -r -a dirs <<< "$dir_list_str"
    if [ "${#dirs[@]}" -eq 0 ]; then
        echo "错误: 补丁目录列表为空" >&2
        return 2
    fi

    for d in "${dirs[@]}"; do
        resolved_dir=$(dijun_resolve_repo_path "$root" "$d")
        if [ ! -d "$resolved_dir" ]; then
            echo "错误: 必需补丁目录不存在: $resolved_dir" >&2
            return 2
        fi
        dir_cnt=0
        while IFS= read -r pf; do
            [ -n "$pf" ] || continue
            if [ ! -f "$pf" ] || [ ! -r "$pf" ] || [ ! -s "$pf" ]; then
                echo "错误: 补丁文件不可读或为空: $pf" >&2
                return 2
            fi
            DIJUN_RESOLVED_PATCHES+=("$pf")
            dir_cnt=$((dir_cnt + 1))
        done < <(LC_ALL=C find "$resolved_dir" -maxdepth 1 -type f -name '*.patch' | LC_ALL=C sort)
        if [ "$dir_cnt" -eq 0 ]; then
            echo "错误: 必需补丁目录为空（0 个 *.patch）: $resolved_dir" >&2
            return 2
        fi
    done

    if [ "${#DIJUN_RESOLVED_PATCHES[@]}" -eq 0 ]; then
        echo "错误: 未解析到任何有效补丁文件" >&2
        return 2
    fi
    return 0
}

dijun_read_source_commit() {
    local src_dir=$1
    local commit=""

    if git -C "$src_dir" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        commit=$(git -C "$src_dir" rev-parse --verify HEAD 2>/dev/null || true)
    elif [ -r "$src_dir/.source_commit" ]; then
        commit=$(head -n 1 "$src_dir/.source_commit" | tr -d '[:space:]')
    fi
    printf '%s\n' "$commit"
}

dijun_check_source_commit() {
    local src_dir=$1
    local expected_commit=${2:-}
    local bl_label=${3:-baseline}
    local allow_mismatch=${4:-0}
    local actual_commit=""

    [ -n "$expected_commit" ] || return 0
    actual_commit=$(dijun_read_source_commit "$src_dir")

    if [ -z "$actual_commit" ]; then
        if [ "$allow_mismatch" -eq 1 ]; then
            echo "警告: 内核源码树 '$src_dir' 缺少 Git HEAD 与 .source_commit 标记，无法校验基线 '${bl_label}' SOURCE_COMMIT='${expected_commit}'（已传 --allow-version-mismatch 放行）" >&2
            return 0
        fi
        echo "错误: 内核源码树 '$src_dir' 既非 Git 仓库也缺少 .source_commit 标记，无法校验基线 '${bl_label}' 期望 SOURCE_COMMIT='${expected_commit}'（请写入 .source_commit 或显式传 --allow-version-mismatch）" >&2
        return 2
    fi

    if [ "$actual_commit" != "$expected_commit" ]; then
        if [ "$allow_mismatch" -eq 1 ]; then
            echo "警告: 内核源码树提交 '$actual_commit' 与基线 '${bl_label}' 期望 SOURCE_COMMIT='$expected_commit' 不一致（已传 --allow-version-mismatch 放行）" >&2
            return 0
        fi
        echo "错误: 内核源码树提交 '$actual_commit' 与基线 '${bl_label}' 期望 SOURCE_COMMIT='$expected_commit' 不一致，拒绝同版本号漂移构建（若确认跨提交试编请传 --allow-version-mismatch）" >&2
        return 2
    fi
    return 0
}

dijun_compute_extmod_prep_tag() {
    local src_dir=$1
    local baseline_id=$2
    local profile=$3
    local base_config=$4
    local whitelist=$5
    local localver=$6
    local expected_uts=$7
    local req_kconfigs=$8
    local expect_hz=$9
    local pahole_min=${10}
    local pahole_ver=${11}
    local clang_ver=${12}
    local rustc_ver=${13}
    local bindgen_ver=${14}
    local have_rust=${15}
    local need_sign=${16}
    shift 16
    local src_commit
    src_commit=$(dijun_read_source_commit "$src_dir")
    python3 -B - "$src_dir" "$src_commit" "$baseline_id" "$profile" "$base_config" \
        "$whitelist" "$localver" "$expected_uts" "$req_kconfigs" "$expect_hz" \
        "$pahole_min" "$pahole_ver" "$clang_ver" "$rustc_ver" "$bindgen_ver" \
        "$have_rust" "$need_sign" "$@" <<'PY'
import hashlib
import os
import subprocess
import sys

(
    src_dir, src_commit, baseline_id, profile, base_config,
    whitelist, localver, expected_uts, req_kconfigs, expect_hz,
    pahole_min, pahole_ver, clang_ver, rustc_ver, bindgen_ver,
    have_rust, need_sign, *fragments
) = sys.argv[1:]

h = hashlib.sha256()

def add_kv(k: str, v: str) -> None:
    h.update(k.encode("utf-8"))
    h.update(b"=")
    h.update(v.encode("utf-8"))
    h.update(b"\x00")

def hash_file_bytes(path: str) -> str:
    fh = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(262144)
            if not chunk:
                break
            fh.update(chunk)
    return fh.hexdigest()

def add_file(tag: str, path: str) -> None:
    add_kv(tag, f"{os.path.basename(path)}:{hash_file_bytes(path)}")

def compute_source_tree_state(root_dir: str) -> str:
    real_root = os.path.realpath(root_dir)
    git_base = [
        "git",
        "-c", "core.fsmonitor=false",
        "-c", "core.untrackedCache=false",
        "-c", "core.autocrlf=false",
        "-c", "diff.external=",
        "-C", real_root,
    ]
    top = subprocess.run(
        [*git_base, "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
        check=False,
    )
    is_own_git = top.returncode == 0 and os.path.realpath(top.stdout.strip()) == real_root
    if is_own_git:
        head_res = subprocess.run(
            [*git_base, "rev-parse", "--verify", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        if head_res.returncode == 0:
            sh = hashlib.sha256()
            sh.update(b"mode=git\x00")
            sh.update(head_res.stdout.strip().encode("utf-8") + b"\x00")
            st = subprocess.run(
                [*git_base, "status", "--porcelain=v1", "-z", "--untracked-files=all"],
                capture_output=True,
                check=True,
            ).stdout
            sh.update(b"status\x00")
            sh.update(st)
            sh.update(b"\x00diff_head\x00")
            diff_b = subprocess.run(
                [*git_base, "diff", "HEAD", "--no-ext-diff", "--binary"],
                capture_output=True,
                check=True,
            ).stdout
            sh.update(diff_b)
            # Hash all untracked files (e.g. newly materialized headers from patches)
            untracked: list[str] = []
            parts = st.split(b"\x00")
            idx = 0
            while idx < len(parts):
                rec = parts[idx]
                idx += 1
                if not rec:
                    continue
                if rec.startswith(b"?? "):
                    untracked.append(rec[3:].decode("utf-8", errors="surrogateescape"))
                elif len(rec) >= 2 and rec[0:1] in (b"R", b"C"):
                    idx += 1
            for rel in sorted(set(untracked)):
                full_p = os.path.join(real_root, rel)
                sh.update(b"U\x00" + rel.encode("utf-8", errors="surrogateescape") + b"\x00")
                if os.path.islink(full_p):
                    sh.update(b"L\x00" + os.readlink(full_p).encode("utf-8", errors="surrogateescape") + b"\x00")
                elif os.path.isfile(full_p):
                    sh.update(b"F\x00" + hash_file_bytes(full_p).encode("ascii") + b"\x00")
            sc_marker = os.path.join(real_root, ".source_commit")
            if os.path.isfile(sc_marker):
                sh.update(b"marker\x00" + hash_file_bytes(sc_marker).encode("ascii") + b"\x00")
            return "git:" + sh.hexdigest()

    # Non-Git exported source tree: deterministic full content hash of all materialized files
    sh = hashlib.sha256()
    sh.update(b"mode=tree\x00")
    for cur_root, dirs, files in os.walk(real_root):
        dirs[:] = sorted(d for d in dirs if d not in (".git", "__pycache__"))
        for fn in sorted(files):
            if fn.endswith(".pyc"):
                continue
            full_p = os.path.join(cur_root, fn)
            rel = os.path.relpath(full_p, real_root)
            sh.update(rel.encode("utf-8", errors="surrogateescape") + b"\x00")
            if os.path.islink(full_p):
                sh.update(b"L\x00" + os.readlink(full_p).encode("utf-8", errors="surrogateescape") + b"\x00")
            elif os.path.isfile(full_p):
                sh.update(b"F\x00" + hash_file_bytes(full_p).encode("ascii") + b"\x00")
    return "tree:" + sh.hexdigest()

add_kv("schema", "extmod-prep-v3")
add_kv("src_dir", os.path.realpath(src_dir))
add_kv("src_commit", src_commit or "UNSPECIFIED")
add_kv("source_tree_state", compute_source_tree_state(src_dir))
add_file("kernel_makefile", os.path.join(src_dir, "Makefile"))
add_kv("baseline_id", baseline_id)
add_kv("profile", profile)
add_file("base_config", base_config)
add_file("whitelist", whitelist)
add_kv("localver", localver)
add_kv("expected_uts", expected_uts)
add_kv("req_kconfigs", req_kconfigs)
add_kv("expect_hz", expect_hz)
add_kv("pahole_min", pahole_min)
add_kv("pahole_ver", pahole_ver)
add_kv("clang_ver", clang_ver)
add_kv("rustc_ver", rustc_ver)
add_kv("bindgen_ver", bindgen_ver or "NONE")
add_kv("have_rust", have_rust)
add_kv("need_sign_scripts", need_sign)
add_kv("fragment_count", str(len(fragments)))
for idx, frag in enumerate(fragments):
    add_file(f"fragment_{idx}", frag)

print("v3_" + h.hexdigest()[:32])
PY
}

dijun_expected_btf_rust_flags() {
    local base_cfg=$1
    local req_kconfigs=$2
    local have_rust=$3
    shift 3
    python3 -B - "$base_cfg" "$req_kconfigs" "$have_rust" "$@" <<'PY'
import sys

base_cfg, req_kconfigs, have_rust, *fragments = sys.argv[1:]
want_btf = 0
want_rust = 0

def scan_file(path: str) -> None:
    global want_btf, want_rust
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for raw in f:
            ln = raw.strip()
            if ln == "CONFIG_DEBUG_INFO_BTF=y":
                want_btf = 1
            elif ln in ("# CONFIG_DEBUG_INFO_BTF is not set", "CONFIG_DEBUG_INFO_BTF=n"):
                want_btf = 0
            elif ln == "CONFIG_RUST=y":
                want_rust = 1
            elif ln in ("# CONFIG_RUST is not set", "CONFIG_RUST=n"):
                want_rust = 0

scan_file(base_cfg)
for frag in fragments:
    scan_file(frag)

for tok in req_kconfigs.split():
    if tok == "CONFIG_DEBUG_INFO_BTF=y":
        want_btf = 1
    elif tok == "CONFIG_DEBUG_INFO_BTF=n":
        want_btf = 0
    elif tok == "CONFIG_RUST=y":
        want_rust = 1
    elif tok == "CONFIG_RUST=n":
        want_rust = 0

if have_rust == "0":
    want_rust = 0

print(f"{want_btf} {want_rust}")
PY
}

dijun_read_kernel_makefile_version() {
    local src_dir=$1
    local mf="$src_dir/Makefile"
    local ver pl sub

    [ -r "$mf" ] || { echo "错误: 缺少内核 Makefile: $mf" >&2; return 2; }
    ver=$(sed -n 's/^VERSION[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$mf" | head -n 1)
    pl=$(sed -n 's/^PATCHLEVEL[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$mf" | head -n 1)
    sub=$(sed -n 's/^SUBLEVEL[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$mf" | head -n 1)
    if [ -z "$ver" ] || [ -z "$pl" ] || [ -z "$sub" ]; then
        echo "错误: 无法从 $mf 解析 VERSION/PATCHLEVEL/SUBLEVEL" >&2
        return 2
    fi
    printf '%s.%s.%s\n' "$ver" "$pl" "$sub"
}

dijun_symvers_get_crc() {
    local symfile=$1
    local symname=$2
    local owner=${3:-}
    local crc

    [ -r "$symfile" ] || return 1
    crc=$(awk -F '\t' -v s="$symname" -v o="$owner" '
        NF >= 2 && $2 == s && (o == "" || (NF >= 3 && $3 == o)) {
            print tolower($1)
            exit 0
        }
    ' "$symfile")
    if [[ "$crc" =~ ^0x[0-9a-f]{1,8}$ ]]; then
        local norm
        norm=$(printf '0x%08x' "$((crc))")
        if [ "$norm" = "0x00000000" ]; then
            return 1
        fi
        printf '%s\n' "$norm"
        return 0
    fi
    return 1
}

dijun_apply_required_kconfigs() {
    local src_dir=$1
    local cfg=$2
    local req_str=${3:-}
    [ -n "$req_str" ] || return 0
    local items=()
    read -r -a items <<< "$req_str"
    local req_kv req_sym
    for req_kv in "${items[@]}"; do
        case "$req_kv" in
            CONFIG_HZ=*) ;;
            CONFIG_*=y)
                req_sym=${req_kv#CONFIG_}
                req_sym=${req_sym%=y}
                "$src_dir/scripts/config" --file "$cfg" --enable "$req_sym"
                ;;
            CONFIG_*=m)
                req_sym=${req_kv#CONFIG_}
                req_sym=${req_sym%=m}
                "$src_dir/scripts/config" --file "$cfg" --module "$req_sym"
                ;;
            CONFIG_*=n)
                req_sym=${req_kv#CONFIG_}
                req_sym=${req_sym%=n}
                "$src_dir/scripts/config" --file "$cfg" --disable "$req_sym"
                ;;
            CONFIG_*=[0-9]*)
                req_sym=${req_kv#CONFIG_}
                req_val=${req_kv#*=}
                req_sym=${req_sym%=*}
                if [[ "$req_val" =~ ^[0-9]+$ ]]; then
                    "$src_dir/scripts/config" --file "$cfg" --set-val "$req_sym" "$req_val"
                else
                    echo "错误: REQUIRED_KCONFIGS 包含非法数值配置: ${req_kv}" >&2
                    return 2
                fi
                ;;
        esac
    done
}

dijun_verify_required_kconfigs() {
    local cfg=$1
    local req_str=${2:-}
    local bl_label=${3:-baseline}
    [ -n "$req_str" ] || return 0
    local items=()
    read -r -a items <<< "$req_str"
    local req_kv req_sym
    for req_kv in "${items[@]}"; do
        case "$req_kv" in
            CONFIG_*=n)
                req_sym=${req_kv%=n}
                if grep -Eq "^${req_sym}=" "$cfg"; then
                    echo "错误: 基线 '${bl_label}' 必禁内核配置被意外启用: ${req_kv}" >&2
                    return 1
                fi
                if ! grep -Fqx "# ${req_sym} is not set" "$cfg"; then
                    echo "错误: 基线 '${bl_label}' 必禁内核配置未生效: ${req_kv}" >&2
                    return 1
                fi
                ;;
            CONFIG_*=*)
                req_sym=${req_kv%%=*}
                if ! grep -Fqx "${req_kv}" "$cfg"; then
                    echo "错误: 基线 '${bl_label}' 必选内核配置未生效: ${req_kv}" >&2
                    return 1
                fi
                if grep -Fqx "# ${req_sym} is not set" "$cfg"; then
                    echo "错误: 基线 '${bl_label}' 必选内核配置存在冲突禁用行: ${req_kv}" >&2
                    return 1
                fi
                if grep -E "^${req_sym}=" "$cfg" | grep -Fqxv "${req_kv}"; then
                    echo "错误: 基线 '${bl_label}' 必选内核配置存在冲突重复定义: ${req_kv}" >&2
                    return 1
                fi
                ;;
            *)
                if ! grep -Fqx "${req_kv}" "$cfg"; then
                    echo "错误: 基线 '${bl_label}' 必选内核配置未生效: ${req_kv}" >&2
                    return 1
                fi
                ;;
        esac
    done
    return 0
}

dijun_detect_pahole_version() {
    local src_dir=$1
    local pahole_bin=${2:-}
    local ver="0"

    if [ -z "$pahole_bin" ]; then
        printf '0\n'
        return 0
    fi
    if [ -r "$src_dir/scripts/pahole-version.sh" ]; then
        ver=$(sh "$src_dir/scripts/pahole-version.sh" "$pahole_bin" 2>/dev/null || echo "0")
    else
        ver=$("$pahole_bin" --version 2>/dev/null | sed -nE 's/.*v([0-9]+)\.([0-9]+).*/\1 \2/p' | awk 'NR==1 { printf "%d\n", ($1 + 0) * 100 + ($2 + 0) }' || echo "0")
    fi
    if [[ ! "$ver" =~ ^[0-9]+$ ]]; then
        ver="0"
    fi
    printf '%s\n' "$ver"
}

dijun_check_config_pahole() {
    local cfg=$1
    local min_ver=${2:-124}
    local want_btf=${3:-0}
    local want_rust=${4:-0}
    local has_btf=0 has_rust=0 cfg_ver=""

    grep -q '^CONFIG_DEBUG_INFO_BTF=y$' "$cfg" && has_btf=1
    grep -q '^CONFIG_RUST=y$' "$cfg" && has_rust=1
    cfg_ver=$(sed -n 's/^CONFIG_PAHOLE_VERSION=\([0-9][0-9]*\)$/\1/p' "$cfg" | head -n 1)

    if [ "$want_btf" -eq 1 ] && [ "$has_btf" -eq 0 ]; then
        echo "错误: olddefconfig 静默关闭了 CONFIG_DEBUG_INFO_BTF（CONFIG_PAHOLE_VERSION='${cfg_ver:-MISSING}'）；6.18-lts init/Kconfig 从 make 导出的 PAHOLE_VERSION 读取该值，请检查 --pahole / PAHOLE 路径" >&2
        return 1
    fi
    if [ "$want_rust" -eq 1 ] && [ "$has_rust" -eq 0 ]; then
        echo "错误: olddefconfig 静默关闭了 CONFIG_RUST（CONFIG_PAHOLE_VERSION='${cfg_ver:-MISSING}'）；请检查 RUSTC/BINDGEN 与 PAHOLE (>=124)" >&2
        return 1
    fi
    if [ "$want_btf" -eq 0 ] && [ "$has_btf" -eq 1 ]; then
        echo "错误: 期望关闭 CONFIG_DEBUG_INFO_BTF，但 .config 中仍开启了 CONFIG_DEBUG_INFO_BTF=y（CONFIG_PAHOLE_VERSION='${cfg_ver:-MISSING}'）" >&2
        return 1
    fi
    if [ "$want_rust" -eq 0 ] && [ "$has_rust" -eq 1 ]; then
        echo "错误: 期望关闭 CONFIG_RUST，但 .config 中仍开启了 CONFIG_RUST=y（CONFIG_PAHOLE_VERSION='${cfg_ver:-MISSING}'）" >&2
        return 1
    fi

    if [ "$has_btf" -eq 1 ] || [ "$has_rust" -eq 1 ] || [ "$want_btf" -eq 1 ] || [ "$want_rust" -eq 1 ]; then
        local req_min="$min_ver"
        if [ "$has_rust" -eq 0 ] && [ "$want_rust" -eq 0 ] && [ "$req_min" -gt 122 ]; then
            req_min=122
        fi
        if [ -z "$cfg_ver" ] || [ "$cfg_ver" -lt "$req_min" ]; then
            echo "错误: CONFIG_PAHOLE_VERSION='${cfg_ver:-MISSING}' 低于所需门槛 ${req_min}（btf=${has_btf}/${want_btf}, rust=${has_rust}/${want_rust}）；6.18-lts init/Kconfig 从 make 导出的 PAHOLE_VERSION 读取该值，请检查 --pahole / PAHOLE 路径" >&2
            return 1
        fi
    fi
    return 0
}

dijun_check_toolchain_version() {
    local label=$1
    local expected=$2
    local actual_line=$3
    local strict=${4:-0}
    local tool_path=${5:-}

    [ -n "$expected" ] || return 0

    local parsed_detail=""
    if parsed_detail=$(python3 -B - "$label" "$expected" "$actual_line" "$tool_path" <<'PY'
import os
import pathlib
import re
import sys

label, expected, actual_line, tool_path = sys.argv[1:5]

def path_has_exact_part(path_str: str, token: str) -> bool:
    if not path_str:
        return False
    for cand in (path_str, os.path.realpath(path_str)):
        if token in pathlib.Path(cand).parts:
            return True
    return False

def extract_clang_revs(line: str) -> list[str]:
    return re.findall(r"(?<![A-Za-z0-9._-])(r[0-9]+[A-Za-z0-9]*)(?![A-Za-z0-9._-])", line)

def extract_clang_build(line: str) -> str | None:
    m = re.search(r"\bAndroid\s*\(\s*([0-9]+)(?![A-Za-z0-9._-])", line)
    return m.group(1) if m else None

def extract_clang_ver(line: str) -> str | None:
    m = re.search(r"\bclang(?:\s+version)?\s+([0-9]+(?:\.[0-9]+)+(?:[._-][A-Za-z0-9]+)*)(?![A-Za-z0-9._-])", line)
    return m.group(1) if m else None

def extract_rustc_ver(line: str) -> str | None:
    m = re.search(r"(?<![A-Za-z0-9._-])rustc\s+([0-9]+(?:\.[0-9]+)+(?:[._-][A-Za-z0-9]+)*)(?![A-Za-z0-9._-])", line)
    return m.group(1) if m else None

def extract_rust_build(line: str) -> str | None:
    m = re.search(r"Android Rust Toolchain version\s+([0-9]+)(?![0-9A-Za-z._])", line)
    if m:
        return m.group(1)
    m = re.search(r"(?<![A-Za-z0-9._-])build[:=\s]+([0-9]+)(?![0-9A-Za-z._])", line, re.I)
    return m.group(1) if m else None

def extract_bindgen_ver(line: str) -> str | None:
    m = re.search(r"(?<![A-Za-z0-9._-])bindgen(?:\s+version)?\s+v?([0-9]+(?:\.[0-9]+)+(?:[._-][A-Za-z0-9]+)*)(?![A-Za-z0-9._-])", line)
    return m.group(1) if m else None

def exact_tokens(line: str) -> list[str]:
    return re.findall(r"[A-Za-z0-9]+(?:[._+-][A-Za-z0-9]+)*", line)

if not actual_line.strip():
    print("<empty>")
    sys.exit(1)

ok = False
parsed = "<unparsed>"

if label == "CLANG":
    if re.fullmatch(r"r[0-9]+[A-Za-z0-9]*", expected):
        revs = extract_clang_revs(actual_line)
        parsed = ",".join(revs) if revs else "<missing-rev>"
        ok = expected in revs
    else:
        cver = extract_clang_ver(actual_line)
        parsed = cver or "<missing-clang-ver>"
        ok = (cver == expected) or (expected in exact_tokens(actual_line))
elif label == "CLANG_FULL":
    exp_android = bool(re.search(r"\bAndroid\b", expected))
    exp_build = extract_clang_build(expected)
    exp_ver = extract_clang_ver(expected)
    exp_revs = extract_clang_revs(expected)

    act_android = bool(re.search(r"\bAndroid\b", actual_line))
    act_build = extract_clang_build(actual_line)
    act_ver = extract_clang_ver(actual_line)
    act_revs = extract_clang_revs(actual_line)

    if exp_build is not None or exp_ver is not None or exp_revs:
        parsed = f"android={int(act_android)} build={act_build or '<none>'} clang={act_ver or '<none>'} revs={','.join(act_revs) or '<none>'}"
        ok = True
        if exp_android and not act_android:
            ok = False
        if exp_build is not None and act_build != exp_build:
            ok = False
        if exp_ver is not None and act_ver != exp_ver:
            ok = False
        for er in exp_revs:
            if er not in act_revs:
                ok = False
    else:
        exp_toks = exact_tokens(expected)
        act_toks = exact_tokens(actual_line)
        parsed = " ".join(act_toks) or "<none>"
        # Exact contiguous token-sequence match (never substring)
        ok = bool(exp_toks) and any(
            act_toks[i : i + len(exp_toks)] == exp_toks
            for i in range(len(act_toks) - len(exp_toks) + 1)
        )
elif label == "RUSTC":
    rver = extract_rustc_ver(actual_line)
    parsed = rver or "<missing-rustc-ver>"
    if rver == expected:
        ok = True
    else:
        mp = re.fullmatch(r"([0-9]+(?:\.[0-9]+)+)\.p[0-9]+", expected)
        if mp and rver == f"{mp.group(1)}-dev" and path_has_exact_part(tool_path, expected):
            parsed = f"{rver} (path={expected})"
            ok = True
elif label == "RUST_BUILD":
    rb = extract_rust_build(actual_line)
    parsed = rb or "<missing-rust-build>"
    ok = (rb == expected)
elif label == "BINDGEN":
    bver = extract_bindgen_ver(actual_line)
    parsed = bver or "<missing-bindgen-ver>"
    ok = (bver == expected)
else:
    toks = exact_tokens(actual_line)
    parsed = ",".join(toks) if toks else "<none>"
    ok = expected in toks

print(parsed)
sys.exit(0 if ok else 1)
PY
    ); then
        return 0
    fi
    echo "警告: ${label} 版本未命中基线期望 '${expected}'（解析值='${parsed_detail:-<unparsed>}'），当前原始输出: ${actual_line}" >&2
    if [ "$strict" -eq 1 ]; then
        echo "错误: STRICT_TOOLCHAIN_VERSION=1 已开启，拒绝版本漂移工具链 (${label})" >&2
        return 1
    fi
    return 0
}

dijun_format_toolchain_manifest_json() {
    local clang_line=${1:-}
    local rustc_line=${2:-}
    local rustc_path=${3:-}
    local bindgen_line=${4:-}
    local pahole_ver=${5:-0}
    local have_rust=${6:-0}
    local strict=${7:-0}
    python3 -B - "$clang_line" "$rustc_line" "$rustc_path" "$bindgen_line" "$pahole_ver" "$have_rust" "$strict" \
        "${BL_CLANG_VERSION:-}" "${BL_CLANG_FULL:-}" "${BL_RUST_VERSION:-}" "${BL_RUST_BUILD:-}" "${BL_BINDGEN_VERSION:-}" <<'PY'
import json
import os
import pathlib
import re
import sys

(
    clang_line, rustc_line, rustc_path, bindgen_line, pahole_ver, have_rust, strict,
    exp_clang, exp_clang_full, exp_rust, exp_rust_build, exp_bindgen,
) = sys.argv[1:13]

def first_match(pat: str, text: str, flags: int = 0) -> str:
    m = re.search(pat, text, flags)
    return m.group(1) if m else ""

clang_revs = re.findall(r"(?<![A-Za-z0-9._-])(r[0-9]+[A-Za-z0-9]*)(?![A-Za-z0-9._-])", clang_line)
clang_rev = clang_revs[-1] if clang_revs else ""
clang_build = first_match(r"\bAndroid\s*\(\s*([0-9]+)(?![A-Za-z0-9._-])", clang_line)
clang_ver = first_match(r"\bclang(?:\s+version)?\s+([0-9]+(?:\.[0-9]+)+(?:[._-][A-Za-z0-9]+)*)(?![A-Za-z0-9._-])", clang_line)
rustc_ver = first_match(r"(?<![A-Za-z0-9._-])rustc\s+([0-9]+(?:\.[0-9]+)+(?:[._-][A-Za-z0-9]+)*)(?![A-Za-z0-9._-])", rustc_line)
rust_build = (
    first_match(r"Android Rust Toolchain version\s+([0-9]+)(?![0-9A-Za-z._])", rustc_line)
    or first_match(r"(?<![A-Za-z0-9._-])build[:=\s]+([0-9]+)(?![0-9A-Za-z._])", rustc_line, re.I)
)
bindgen_ver = first_match(r"(?<![A-Za-z0-9._-])bindgen(?:\s+version)?\s+v?([0-9]+(?:\.[0-9]+)+(?:[._-][A-Za-z0-9]+)*)(?![A-Za-z0-9._-])", bindgen_line)

rust_path_ver = ""
if rustc_path:
    for cand in (rustc_path, os.path.realpath(rustc_path)):
        for part in reversed(pathlib.Path(cand).parts):
            if re.fullmatch(r"[0-9]+(?:\.[0-9]+)+(?:\.p[0-9]+)?", part):
                rust_path_ver = part
                break
        if rust_path_ver:
            break

obj = {
    "clang": {
        "raw": clang_line,
        "rev": clang_rev,
        "build": clang_build,
        "version": clang_ver,
        "expected_rev": exp_clang,
        "expected_full": exp_clang_full,
    },
    "rustc": {
        "enabled": have_rust == "1",
        "raw": rustc_line,
        "version": rustc_ver,
        "path_version": rust_path_ver,
        "build": rust_build,
        "expected_version": exp_rust,
        "expected_build": exp_rust_build,
    },
    "bindgen": {
        "raw": bindgen_line,
        "version": bindgen_ver,
        "expected_version": exp_bindgen,
    },
    "pahole_version": int(pahole_ver) if pahole_ver.isdigit() else 0,
    "strict_toolchain": strict == "1",
}
print(json.dumps(obj, ensure_ascii=False))
PY
}
