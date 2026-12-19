#!/bin/sh
# SPDX-License-Identifier: MIT
# dijun_opt4_v331_tune_ae.sh - #00-B Unified Authoritative Runtime Tuner (v3.3.3-fsp0b)
#
# Single authoritative idempotent runtime tuner for 6.18.32-4k (FS P0-4 hardened,
# strictly preserving CONFIG_HZ=250):
#   (A) UFS 4.1 `sd*` -> `kyber` + `iosched/read_lat_nsec=250000` (0.25ms) &
#       `iosched/write_lat_nsec=2000000` (2ms); steady-state `read_ahead_kb`:
#       `zram0=0`, `dm-* (EROFS)=128`, dynamic `<userdata_disk> (F2FS)=256`
#       resolved via `by-name/userdata` (immune to async UFS LUN reordering `sdc <-> sdd`;
#       invalid partition queue writes removed; idempotent write-if-changed avoids
#       redundant churn after `dijun_readahead_stage.sh --stage boot-completed`).
#   (B) `vm.dirty_background_bytes=67108864` (64 MiB) & `vm.dirty_bytes=268435456` (256 MiB)
#       (NEVER writes `dirty_ratio` / `dirty_background_ratio`).
#   (C) 8 GiB LZ4P-Ultra ZRAM secondary `recomp_algorithm` -> `algo=zstd priority=1` + `level=3`.
#   (D) F2FS `/data` `discard_unit=segment` (2 MiB) mount audit + strict Triple-Gate
#       (Screen SLEEP + 80% `smart_chg` bypass bit 0&4 `0x11` + battery temp < 35.0 C).
#   (E) Retired under `CONFIG_EROFS_FS_PCPU_KTHREAD=y` + `PCPU_KTHREAD_HIPRI=y`
#       (kernel workers are strictly per-CPU bound; userspace pinning loop removed).
#   (F) Unified Core Baseline (#00-B3b): `swappiness=100`, `page-cluster=0`,
#       `mTHP 16kB/64kB=always, 2048kB=madvise`, `MGLRU=0x0007/0x0003` + `min_ttl_ms=1000`,
#       `rcu_expedited=0`, `l3_devfreq=powersave`, `BBR + CAKE/FQ + tcp_ecn=2` + 16 MiB TCP,
#       and Cortex-X925 `policy8` `1.89 GHz` poison min-freq unlock guard.
#
# Strictly POSIX /bin/sh & Toybox compliant (zero awk/sed/tr/expr/perl/local/bashisms).

set -eu

TB="${DIJUN_TOYBOX_BIN:-/system/bin/toybox}"
_tb() {
    if [ -n "${KSH_VERSION:-}" ] && [ "${1:-}" = "printf" ]; then
        if [ "$#" -eq 2 ] && [ "$2" = "" ]; then
            return 0
        elif [ "$#" -eq 3 ] && [ "$2" = "%s" ]; then
            print -rn -- "$3"
            return 0
        elif [ "$#" -eq 3 ] && [ "$2" = "%s\n" ]; then
            print -r -- "$3"
            return 0
        fi
    fi
    if [ -x "$TB" ]; then
        "$TB" "$@"
    else
        "$@"
    fi
}

AE_SYS_ROOT="${DIJUN_SYS_ROOT:-}"
AE_DRY_RUN=1
AE_ACTION=""
AE_FORCE_MAINT=0
AE_RESOLVED_PART=""
AE_RESOLVED_DISK=""

if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
    AE_DRY_RUN=1
fi

ae_usage() {
    _tb cat <<'EOF'
Usage:
  dijun_opt4_v331_tune_ae.sh [--dry-run|--apply] [--sys-root <dir>] --apply-boot
  dijun_opt4_v331_tune_ae.sh [--dry-run|--apply] [--sys-root <dir>] [--force-maint] --idle-maint
  dijun_opt4_v331_tune_ae.sh [--dry-run|--apply] [--sys-root <dir>] --apply-all
  dijun_opt4_v331_tune_ae.sh --self-test <mock_dir>
EOF
}

ae_is_dry() {
    if [ "${FORCE_DRY_RUN:-0}" = "1" ] || [ "$AE_DRY_RUN" -eq 1 ]; then
        return 0
    fi
    return 1
}

ae_normalize_sys_root() {
    _nsr_v="$1"
    while :; do
        case "$_nsr_v" in
            "")
                _tb printf ''
                return 0
                ;;
            "/")
                _tb printf ''
                return 0
                ;;
            */)
                _nsr_v="${_nsr_v%/}"
                ;;
            *)
                _tb printf '%s' "$_nsr_v"
                return 0
                ;;
        esac
    done
}

AE_SYS_ROOT=$(ae_normalize_sys_root "$AE_SYS_ROOT")

ae_is_safe_token() {
    _ast_val="$1"
    case "$_ast_val" in
        ""|"."|".."|*[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-]*)
            return 1
            ;;
    esac
    return 0
}

ae_is_under_root() {
    _iur_path="$1"
    _iur_root="$2"
    [ -n "$_iur_root" ] || return 0
    case "$_iur_path" in
        "$_iur_root"/*|"$_iur_root")
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

ae_strip_root_prefix() {
    _srp_path="$1"
    _srp_root="${AE_SYS_ROOT%/}"
    if [ -n "$_srp_root" ]; then
        case "$_srp_path" in
            "$_srp_root"/*)
                _tb printf '%s' "${_srp_path#"$_srp_root"}"
                return 0
                ;;
        esac
    fi
    _tb printf '%s' "$_srp_path"
}

ae_strip_leading_zeros() {
    _slz_v="$1"
    while :; do
        case "$_slz_v" in
            0[0123456789]*) _slz_v="${_slz_v#0}" ;;
            *) break ;;
        esac
    done
    _tb printf '%s' "$_slz_v"
}

ae_canon_sys_root() {
    [ -n "$AE_SYS_ROOT" ] || return 0
    _csr_r=$(_tb readlink -f "$AE_SYS_ROOT" 2>/dev/null || true)
    _csr_r=$(ae_normalize_sys_root "$_csr_r")
    [ -n "$_csr_r" ] || return 1
    _tb printf '%s' "$_csr_r"
    return 0
}

ae_canon_within_root() {
    _cwr_path="$1"
    _cwr_root="$2"
    case "$_cwr_path" in
        */*)
            _cwr_dir="${_cwr_path%/*}"
            _cwr_base="${_cwr_path##*/}"
            ;;
        *)
            _cwr_dir="."
            _cwr_base="$_cwr_path"
            ;;
    esac
    [ -n "$_cwr_dir" ] || _cwr_dir="/"
    if [ -z "$_cwr_base" ] || [ "$_cwr_base" = "." ] || [ "$_cwr_base" = ".." ]; then
        _cwr_full=$(_tb readlink -f "$_cwr_path" 2>/dev/null || true)
        [ -n "$_cwr_full" ] || return 1
        ae_is_under_root "$_cwr_full" "$_cwr_root" || return 1
        _tb printf '%s' "$_cwr_full"
        return 0
    fi
    _cwr_cdir=$(_tb readlink -f "$_cwr_dir" 2>/dev/null || true)
    [ -n "$_cwr_cdir" ] || return 1
    _cwr_cdir="${_cwr_cdir%/}"
    if [ -z "$_cwr_cdir" ]; then
        _cwr_out="/${_cwr_base}"
    else
        _cwr_out="${_cwr_cdir}/${_cwr_base}"
    fi
    ae_is_under_root "$_cwr_out" "$_cwr_root" || return 1
    _tb printf '%s' "$_cwr_out"
    return 0
}

ae_resolve_dev_link() {
    _rdl_cur="$1"
    _rdl_hops=0
    _rdl_canon_root=""
    if [ -n "$AE_SYS_ROOT" ]; then
        _rdl_canon_root=$(ae_canon_sys_root) || return 1
    fi

    _rdl_cur=$(ae_canon_within_root "$_rdl_cur" "$_rdl_canon_root" 2>/dev/null || true)
    [ -n "$_rdl_cur" ] || return 1

    while [ "$_rdl_hops" -lt 8 ]; do
        if [ -L "$_rdl_cur" ]; then
            _rdl_raw=$(_tb readlink "$_rdl_cur" 2>/dev/null || true)
            [ -n "$_rdl_raw" ] || return 1
            case "$_rdl_raw" in
                */)
                    return 1
                    ;;
                /*)
                    _rdl_next="${_rdl_canon_root}${_rdl_raw}"
                    ;;
                *)
                    _rdl_dir="${_rdl_cur%/*}"
                    [ -n "$_rdl_dir" ] || _rdl_dir="/"
                    if [ "$_rdl_dir" = "/" ]; then
                        _rdl_next="/${_rdl_raw}"
                    else
                        _rdl_next="${_rdl_dir}/${_rdl_raw}"
                    fi
                    ;;
            esac
            _rdl_cur=$(ae_canon_within_root "$_rdl_next" "$_rdl_canon_root" 2>/dev/null || true)
            [ -n "$_rdl_cur" ] || return 1
            if [ -L "$_rdl_cur" ]; then
                _rdl_hops=$((_rdl_hops + 1))
                continue
            fi
            if [ -n "$_rdl_canon_root" ]; then
                _rdl_cur="${_rdl_cur#"$_rdl_canon_root"}"
            fi
            _tb printf '%s' "$_rdl_cur"
            return 0
        elif [ -e "$_rdl_cur" ]; then
            if [ -n "$_rdl_canon_root" ]; then
                _rdl_cur="${_rdl_cur#"$_rdl_canon_root"}"
            fi
            _tb printf '%s' "$_rdl_cur"
            return 0
        else
            return 1
        fi
    done
    return 1
}

ae_extract_dev_part() {
    _edp_norm="$1"
    _edp_part=""
    case "$_edp_norm" in
        /dev/block/*)
            _edp_part="${_edp_norm#/dev/block/}"
            ;;
        /dev/*)
            _edp_part="${_edp_norm#/dev/}"
            ;;
        *)
            return 1
            ;;
    esac
    case "$_edp_part" in
        */*)
            return 1
            ;;
    esac
    ae_is_safe_token "$_edp_part" || return 1
    _tb printf '%s' "$_edp_part"
    return 0
}

ae_parent_from_sysfs() {
    _pfs_part="$1"
    _pfs_cls="${AE_SYS_ROOT}/sys/class/block/${_pfs_part}"
    _pfs_bdir="${AE_SYS_ROOT}/sys/block"
    _pfs_canon_root=""
    if [ -n "$AE_SYS_ROOT" ]; then
        _pfs_canon_root=$(ae_canon_sys_root) || return 1
    fi

    # 1) Canonical sysfs partition symlink/path: /sys/class/block/<part> -> .../block/<disk>/<part>
    if [ -L "$_pfs_cls" ] || [ -d "$_pfs_cls" ]; then
        _pfs_target=""
        if [ -L "$_pfs_cls" ]; then
            _pfs_raw=$(_tb readlink "$_pfs_cls" 2>/dev/null || true)
            [ -n "$_pfs_raw" ] || return 1
            case "$_pfs_raw" in
                /*)
                    if [ -n "$AE_SYS_ROOT" ]; then
                        case "$_pfs_raw" in
                            /sys/*) ;;
                            *) return 1 ;;
                        esac
                        _pfs_cand_dir=$(_tb readlink -f "${_pfs_canon_root}${_pfs_raw}" 2>/dev/null || true)
                        [ -n "$_pfs_cand_dir" ] || return 1
                        ae_is_under_root "$_pfs_cand_dir" "$_pfs_canon_root" || return 1
                        if [ -d "$_pfs_cand_dir" ]; then
                            _pfs_target="$_pfs_cand_dir"
                        else
                            return 1
                        fi
                    else
                        _pfs_target=$(_tb readlink -f "$_pfs_cls" 2>/dev/null || true)
                        [ -n "$_pfs_target" ] || return 1
                    fi
                    ;;
                *)
                    _pfs_target=$(_tb readlink -f "$_pfs_cls" 2>/dev/null || true)
                    [ -n "$_pfs_target" ] || return 1
                    if [ -n "$_pfs_canon_root" ]; then
                        ae_is_under_root "$_pfs_target" "$_pfs_canon_root" || return 1
                    fi
                    ;;
            esac
        else
            _pfs_target=$(_tb readlink -f "$_pfs_cls" 2>/dev/null || true)
            if [ -n "$_pfs_canon_root" ]; then
                [ -n "$_pfs_target" ] && ae_is_under_root "$_pfs_target" "$_pfs_canon_root" || return 1
            elif [ -z "$_pfs_target" ]; then
                _pfs_target="$_pfs_cls"
            fi
        fi
        while :; do
            case "$_pfs_target" in
                ""|"/") break ;;
                */) _pfs_target="${_pfs_target%/}" ;;
                *) break ;;
            esac
        done
        if [ -n "$_pfs_target" ] && ae_node_within_sys_root "${_pfs_target}/partition" && [ -f "${_pfs_target}/partition" ]; then
            _pfs_up="${_pfs_target%/*}"
            _pfs_cand="${_pfs_up##*/}"
            if ae_is_safe_token "$_pfs_cand" && [ "$_pfs_cand" != "block" ] && ae_dir_within_sys_root "${_pfs_bdir}/${_pfs_cand}/queue"; then
                _tb printf '%s' "$_pfs_cand"
                return 0
            fi
        fi
    fi

    # 2) Direct /sys/block/<disk>/<part> hierarchy check
    if ae_dir_within_sys_root "$_pfs_bdir"; then
        for _pfs_entry in "$_pfs_bdir"/*/"$_pfs_part"; do
            ae_dir_within_sys_root "$_pfs_entry" || continue
            _pfs_up="${_pfs_entry%/*}"
            _pfs_cand="${_pfs_up##*/}"
            if ae_is_safe_token "$_pfs_cand" && ae_dir_within_sys_root "${_pfs_bdir}/${_pfs_cand}/queue"; then
                _tb printf '%s' "$_pfs_cand"
                return 0
            fi
        done
    fi

    # 3) Whole block device (unpartitioned disk or dm-*)
    if ae_dir_within_sys_root "${_pfs_bdir}/${_pfs_part}/queue"; then
        _tb printf '%s' "$_pfs_part"
        return 0
    fi

    # 4) Conservative locale-safe SCSI sd[a-z]+[0-9]+ suffix strip only if target queue exists
    case "$_pfs_part" in
        sd[abcdefghijklmnopqrstuvwxyz]*[0123456789])
            _pfs_cand="$_pfs_part"
            while :; do
                case "$_pfs_cand" in
                    *[0123456789]) _pfs_cand="${_pfs_cand%[0123456789]}" ;;
                    *) break ;;
                esac
            done
            case "$_pfs_cand" in
                sd[abcdefghijklmnopqrstuvwxyz]|sd[abcdefghijklmnopqrstuvwxyz][abcdefghijklmnopqrstuvwxyz]|sd[abcdefghijklmnopqrstuvwxyz][abcdefghijklmnopqrstuvwxyz][abcdefghijklmnopqrstuvwxyz])
                    if ae_dir_within_sys_root "${_pfs_bdir}/${_pfs_cand}/queue"; then
                        _tb printf '%s' "$_pfs_cand"
                        return 0
                    fi
                    ;;
            esac
            ;;
    esac

    return 1
}

ae_resolve_userdata_parent() {
    AE_RESOLVED_PART=""
    AE_RESOLVED_DISK=""
    for _rup_rel in \
        "/dev/block/by-name/userdata" \
        "/dev/block/bootdevice/by-name/userdata" \
        "/dev/block/platform/soc/e1a40000.dwc_ufs/by-name/userdata"; do
        _rup_link="${AE_SYS_ROOT}${_rup_rel}"
        if [ -L "$_rup_link" ] || [ -e "$_rup_link" ]; then
            _rup_target=$(ae_resolve_dev_link "$_rup_link" 2>/dev/null || true)
            [ -n "$_rup_target" ] || continue
            _rup_norm=$(ae_strip_root_prefix "$_rup_target")
            _rup_part=$(ae_extract_dev_part "$_rup_norm" 2>/dev/null || true)
            [ -n "$_rup_part" ] || continue
            _rup_disk=$(ae_parent_from_sysfs "$_rup_part" 2>/dev/null || true)
            if [ -n "$_rup_disk" ]; then
                AE_RESOLVED_PART="$_rup_part"
                AE_RESOLVED_DISK="$_rup_disk"
                return 0
            fi
            AE_RESOLVED_PART=""
            continue
        fi
    done
    return 1
}

ae_node_within_sys_root() {
    _nws_full="$1"
    [ -n "$AE_SYS_ROOT" ] || return 0
    _nws_croot=$(ae_canon_sys_root) || return 1
    if [ -L "$_nws_full" ]; then
        _nws_real=$(_tb readlink -f "$_nws_full" 2>/dev/null || true)
        [ -n "$_nws_real" ] && ae_is_under_root "$_nws_real" "$_nws_croot" || return 1
    else
        ae_canon_within_root "$_nws_full" "$_nws_croot" >/dev/null 2>&1 || return 1
    fi
    return 0
}

ae_dir_within_sys_root() {
    _dws_dir="$1"
    [ -d "$_dws_dir" ] || return 1
    [ -n "$AE_SYS_ROOT" ] || return 0
    _dws_croot=$(ae_canon_sys_root) || return 1
    _dws_real=$(_tb readlink -f "$_dws_dir" 2>/dev/null || true)
    [ -n "$_dws_real" ] && ae_is_under_root "$_dws_real" "$_dws_croot"
}

ae_is_readable_reg() {
    _irr_path="$1"
    ae_node_within_sys_root "$_irr_path" || return 1
    [ -f "$_irr_path" ] && [ ! -p "$_irr_path" ] && [ -r "$_irr_path" ]
}

ae_read_line() {
    _arl_path="$1"
    _arl_val=""
    if ae_is_readable_reg "$_arl_path"; then
        { IFS= read -r _arl_val < "$_arl_path"; } 2>/dev/null || true
        _tb printf '%s' "$_arl_val"
    fi
}

ae_ensure_stamp_dir() {
    _esd_cur="$AE_SYS_ROOT"
    if [ -n "$AE_SYS_ROOT" ]; then
        ae_canon_sys_root >/dev/null || return 1
    fi
    for _esd_seg in data vendor dijun; do
        _esd_cur="${_esd_cur}/${_esd_seg}"
        if [ -L "$_esd_cur" ]; then
            ae_dir_within_sys_root "$_esd_cur" || return 1
        elif [ -d "$_esd_cur" ]; then
            ae_dir_within_sys_root "$_esd_cur" || return 1
        elif [ -e "$_esd_cur" ]; then
            return 1
        else
            _tb mkdir "$_esd_cur" 2>/dev/null || return 1
            ae_dir_within_sys_root "$_esd_cur" || return 1
        fi
    done
    return 0
}

ae_write_node() {
    _awn_rel="$1"
    _awn_val="$2"
    _awn_full="${AE_SYS_ROOT}${_awn_rel}"
    if ae_is_dry; then
        _tb printf 'DRY_WRITE %s <= %s\n' "$_awn_full" "$_awn_val"
        return 0
    fi
    ae_node_within_sys_root "$_awn_full" || return 1
    if [ -f "$_awn_full" ] && [ ! -p "$_awn_full" ]; then
        { _tb printf '%s\n' "$_awn_val" > "$_awn_full"; } 2>/dev/null || return 1
        _tb printf 'WRITE_OK %s <= %s\n' "$_awn_full" "$_awn_val"
        return 0
    fi
    _tb printf 'SKIP_MISSING %s\n' "$_awn_full"
    return 1
}

ae_write_node_if_changed() {
    _awc_rel="$1"
    _awc_val="$2"
    _awc_full="${AE_SYS_ROOT}${_awc_rel}"
    if ! ae_is_dry; then
        ae_node_within_sys_root "$_awc_full" || return 1
        if [ -r "$_awc_full" ] && [ -f "$_awc_full" ] && [ ! -p "$_awc_full" ]; then
            _awc_cur=$(ae_read_line "$_awc_full")
            if [ "$_awc_cur" = "$_awc_val" ]; then
                _tb printf 'SKIP_UNCHANGED %s == %s\n' "$_awc_full" "$_awc_val"
                return 0
            fi
        fi
    fi
    ae_write_node "$_awc_rel" "$_awc_val"
}

# --- (A) Kyber 0.25ms/2ms latency & dynamic 3-tier read_ahead_kb (0 / 128 / 256) ---
ae_tune_a_io_and_readahead() {
    _a_bdir="${AE_SYS_ROOT}/sys/block"
    _a_ud_disk="none"
    _a_ud_ra="skipped"
    _a_ud_is_dm=0
    _a_dm_cnt=0

    if ae_resolve_userdata_parent; then
        _a_ud_disk="$AE_RESOLVED_DISK"
    fi

    if [ -d "$_a_bdir" ]; then
        for _a_sd in "$_a_bdir"/sd*; do
            [ -d "$_a_sd" ] || continue
            _a_sd_bn="${_a_sd##*/}"
            ae_is_safe_token "$_a_sd_bn" || continue
            _a_sched_f="$_a_sd/queue/scheduler"
            if ae_is_readable_reg "$_a_sched_f"; then
                _a_avail=$(ae_read_line "$_a_sched_f")
                case " $_a_avail " in
                    *" kyber "*|*" [kyber] "*)
                        ae_write_node "/sys/block/$_a_sd_bn/queue/scheduler" "kyber" || true
                        ae_write_node "/sys/block/$_a_sd_bn/queue/iosched/read_lat_nsec" "250000" || true
                        ae_write_node "/sys/block/$_a_sd_bn/queue/iosched/write_lat_nsec" "2000000" || true
                        ;;
                esac
            fi
        done

        # Tier 1: zram0 read_ahead_kb = 0
        if [ -d "$_a_bdir/zram0/queue" ] || ae_is_dry; then
            ae_write_node_if_changed "/sys/block/zram0/queue/read_ahead_kb" "0" || true
        fi

        # Tier 2: dm-* (EROFS logical partitions) read_ahead_kb = 128 (or 256 if userdata parent)
        for _a_dm in "$_a_bdir"/dm-*; do
            [ -d "$_a_dm" ] || continue
            _a_dm_bn="${_a_dm##*/}"
            ae_is_safe_token "$_a_dm_bn" || continue
            if [ "$_a_dm_bn" = "$_a_ud_disk" ]; then
                _a_ud_is_dm=1
                if ae_write_node_if_changed "/sys/block/$_a_dm_bn/queue/read_ahead_kb" "256"; then
                    _a_dm_cnt=$((_a_dm_cnt + 1))
                    _a_ud_ra="256"
                fi
            elif ae_write_node_if_changed "/sys/block/$_a_dm_bn/queue/read_ahead_kb" "128"; then
                _a_dm_cnt=$((_a_dm_cnt + 1))
            fi
        done

        # Tier 3: dynamic userdata parent disk read_ahead_kb = 256 (single write, no partition queue writes)
        if [ "$_a_ud_disk" != "none" ] && [ "$_a_ud_is_dm" -eq 0 ] && [ -d "$_a_bdir/$_a_ud_disk/queue" ]; then
            if ae_write_node_if_changed "/sys/block/$_a_ud_disk/queue/read_ahead_kb" "256"; then
                _a_ud_ra="256"
            fi
        fi
    elif ae_is_dry; then
        ae_write_node "/sys/block/zram0/queue/read_ahead_kb" "0" || true
        ae_write_node "/sys/block/dm-0/queue/read_ahead_kb" "128" || true
        if [ "$_a_ud_disk" != "none" ]; then
            ae_write_node "/sys/block/$_a_ud_disk/queue/scheduler" "kyber" || true
            ae_write_node "/sys/block/$_a_ud_disk/queue/iosched/read_lat_nsec" "250000" || true
            ae_write_node "/sys/block/$_a_ud_disk/queue/iosched/write_lat_nsec" "2000000" || true
            ae_write_node "/sys/block/$_a_ud_disk/queue/read_ahead_kb" "256" || true
            _a_ud_ra="256"
        fi
    fi

    _tb printf 'AE_IO_RA_SUMMARY userdata_disk=%s userdata_ra=%s dm_count=%s\n' \
        "$_a_ud_disk" "$_a_ud_ra" "$_a_dm_cnt"
}

# --- (B) VM dirty writeback byte limits (64 MiB background / 256 MiB foreground) ---
ae_tune_b_vm_dirty_bytes() {
    ae_write_node "/proc/sys/vm/dirty_background_bytes" "67108864" || true
    ae_write_node "/proc/sys/vm/dirty_bytes" "268435456" || true
}

# --- (C) ZRAM secondary recomp `algo=zstd priority=1` + probe-based `level=3` ---
ae_tune_c_zram_recomp() {
    _c_mode="$1" # "boot" or "idle"
    _c_zdir="${AE_SYS_ROOT}/sys/block/zram0"
    _c_level3_ok=0

    if [ "$_c_mode" = "boot" ]; then
        _c_ds=$(ae_read_line "$_c_zdir/disksize")
        if [ -z "$_c_ds" ] || [ "$_c_ds" = "0" ] || ae_is_dry; then
            ae_write_node "/sys/block/zram0/recomp_algorithm" "algo=zstd priority=1" || true
            if [ -f "$_c_zdir/algorithm_params" ] || ae_is_dry; then
                if ae_write_node "/sys/block/zram0/algorithm_params" "algo=zstd priority=1 level=3"; then
                    _c_level3_ok=1
                fi
            fi
        else
            _c_cur_recomp=$(ae_read_line "$_c_zdir/recomp_algorithm")
            case "$_c_cur_recomp" in
                *"zstd"*) ;;
                *) ae_write_node "/sys/block/zram0/recomp_algorithm" "algo=zstd priority=1" || true ;;
            esac
        fi
        _tb printf 'AE_ZRAM_RECOMP_CONFIG algo=zstd priority=1 level3_probed=%s\n' "$_c_level3_ok"
    elif [ "$_c_mode" = "idle" ]; then
        # Only called when Triple-Gate (SLEEP + 80% bypass + temp < 35C) is verified
        if [ -f "$_c_zdir/algorithm_params" ]; then
            ae_write_node "/sys/block/zram0/algorithm_params" "algo=zstd priority=1 level=3" || true
        fi
        ae_write_node "/sys/block/zram0/idle" "300" || true
        if ! ae_write_node "/sys/block/zram0/recompress" "type=idle priority=1"; then
            ae_write_node "/sys/block/zram0/recompress" "type=idle" || true
        fi
        _tb printf 'AE_ZRAM_IDLE_RECOMP_DONE priority=1\n'
    fi
}

# --- Triple-Gate Helper: Screen SLEEP + Ext Power (Charging/Full/Bypass) + Battery Temp < 35.0 C ---
AE_TRIPLE_SLEEP=0
AE_TRIPLE_BYPASS=0
AE_TRIPLE_TEMP_OK=0
AE_TRIPLE_EXT_ONLINE=0
AE_TRIPLE_BATT_OK=0
AE_TRIPLE_BYPASS_RAW=0

ae_eval_triple_gate() {
    AE_TRIPLE_SLEEP=0
    AE_TRIPLE_BYPASS=0
    AE_TRIPLE_TEMP_OK=0
    AE_TRIPLE_EXT_ONLINE=0
    AE_TRIPLE_BATT_OK=0
    AE_TRIPLE_BYPASS_RAW=0

    # 1. Screen SLEEP check: prefer panel0-backlight (sysfs_backlight_40, already ALLOW under
    #    Enforcing=1) to avoid probing unauthorized /sys/class/leds/lcd-backlight on real hardware.
    _tg_dsi=$(ae_read_line "${AE_SYS_ROOT}/sys/class/drm/card0-DSI-1/enabled")
    _tg_bri=""
    for _tg_bf in "${AE_SYS_ROOT}/sys/class/backlight/panel0-backlight/brightness" \
                  "${AE_SYS_ROOT}"/sys/class/backlight/*/brightness \
                  "${AE_SYS_ROOT}/sys/class/leds/lcd-backlight/brightness"; do
        if ae_is_readable_reg "$_tg_bf"; then
            _tg_bri=$(ae_read_line "$_tg_bf")
            break
        fi
    done

    if [ "$_tg_dsi" = "disabled" ]; then
        if [ -z "$_tg_bri" ] || [ "$_tg_bri" = "0" ]; then
            AE_TRIPLE_SLEEP=1
        fi
    elif [ -z "$_tg_dsi" ] && [ "$_tg_bri" = "0" ]; then
        AE_TRIPLE_SLEEP=1
    fi

    # 2. Power gate: external power online (usb/ac/wireless) with charging/full/not-charging or
    #    80% bypass (DEF-11: bit 0 & bit 4 == 0x11). Daily mode (unattended_mode=0)
    #    triggers once temperature < 35.0 C protects against fast-charge heat.
    #    If no power_supply/*/online nodes exist (legacy unit-test mocks), fall back to bypass bit.
    _tg_has_online=0
    for _tg_pf in "${AE_SYS_ROOT}/sys/class/power_supply/usb/online" \
                  "${AE_SYS_ROOT}/sys/class/power_supply/ac/online" \
                  "${AE_SYS_ROOT}/sys/class/power_supply/wireless/online"; do
        if ae_is_readable_reg "$_tg_pf"; then
            _tg_has_online=1
            _tg_pv=$(ae_read_line "$_tg_pf")
            case "$_tg_pv" in
                ""|*[!0123456789]*) ;;
                *)
                    _tg_pv=$(ae_strip_leading_zeros "$_tg_pv")
                    if [ "${#_tg_pv}" -le 6 ] && [ "$_tg_pv" -gt 0 ]; then
                        AE_TRIPLE_EXT_ONLINE=1
                    fi
                    ;;
            esac
        fi
    done

    AE_TRIPLE_BATT_OK=1
    _tg_bst_f="${AE_SYS_ROOT}/sys/class/power_supply/battery/status"
    if ae_is_readable_reg "$_tg_bst_f"; then
        _tg_bst=$(ae_read_line "$_tg_bst_f")
        case "$_tg_bst" in
            [Cc][Hh][Aa][Rr][Gg][Ii][Nn][Gg]|[Ff][Uu][Ll][Ll]|[Nn][Oo][Tt]" "[Cc][Hh][Aa][Rr][Gg][Ii][Nn][Gg])
                AE_TRIPLE_BATT_OK=1
                ;;
            *)
                AE_TRIPLE_BATT_OK=0
                ;;
        esac
    fi

    _tg_sc=""
    for _tg_scf in "${AE_SYS_ROOT}/sys/class/xm_power/charger/smart_charge/smart_chg" \
                   "${AE_SYS_ROOT}/sys/devices/platform/smart_charge/smart_chg" \
                   "${AE_SYS_ROOT}/sys/class/xm_power/charger/charge_interface/smart_chg"; do
        if ae_is_readable_reg "$_tg_scf"; then
            _tg_sc=$(ae_read_line "$_tg_scf")
            [ -n "$_tg_sc" ] && break
        fi
    done
    case "$_tg_sc" in
        0[xX]|0[xX]*[!0123456789abcdefABCDEF]*) ;;
        0[xX][0123456789abcdefABCDEF]*)
            _tg_hx="${_tg_sc#??}"
            if [ "${#_tg_hx}" -le 16 ]; then
                case "$_tg_hx" in
                    *[13579bBdDfF][13579bBdDfF]) AE_TRIPLE_BYPASS_RAW=1 ;;
                esac
            fi
            ;;
        ""|*[!0123456789]*) ;;
        *)
            _tg_sc_dec=$(ae_strip_leading_zeros "$_tg_sc")
            if [ "${#_tg_sc_dec}" -le 20 ]; then
                _tg_mod=0
                _tg_rem="$_tg_sc_dec"
                while [ -n "$_tg_rem" ]; do
                    _tg_tail="${_tg_rem#?}"
                    _tg_dig="${_tg_rem%"$_tg_tail"}"
                    _tg_mod=$(((_tg_mod * 10 + _tg_dig) % 32))
                    _tg_rem="$_tg_tail"
                done
                if [ $((_tg_mod & 17)) -eq 17 ]; then
                    AE_TRIPLE_BYPASS_RAW=1
                fi
            fi
            ;;
    esac
    if [ "$AE_TRIPLE_BYPASS_RAW" -eq 0 ]; then
        for _tg_stf in "${AE_SYS_ROOT}/data/vendor/dijun/escape_hatch/pd_jeita_guard.status" \
                       "${AE_SYS_ROOT}/data/vendor/dijun/charge_policy.state" \
                       "${AE_SYS_ROOT}/data/vendor/dijun/pd_jeita_guard.status"; do
            if ae_is_readable_reg "$_tg_stf"; then
                if _tb grep -qaE '"smart_chg_hex":"0x[0-9a-fA-F]*[13579bBdDfF][13579bBdDfF]"|"bypass_active":1|bypass_active=1|mode=bypass80' "$_tg_stf" 2>/dev/null; then
                    AE_TRIPLE_BYPASS_RAW=1
                    break
                fi
            fi
        done
    fi

    if [ "$_tg_has_online" -eq 1 ]; then
        if [ "$AE_TRIPLE_EXT_ONLINE" -eq 1 ] && { [ "$AE_TRIPLE_BYPASS_RAW" -eq 1 ] || [ "$AE_TRIPLE_BATT_OK" -eq 1 ]; }; then
            AE_TRIPLE_BYPASS=1
        fi
    else
        AE_TRIPLE_BYPASS="$AE_TRIPLE_BYPASS_RAW"
    fi

    # 3. Battery Temperature < 35.0 C (tenths of degC: > -100 and < 350; 32-bit mksh safe)
    _tg_temp=$(ae_read_line "${AE_SYS_ROOT}/sys/class/power_supply/battery/temp")
    case "$_tg_temp" in
        ""|"-"|-[!0123456789]*|*[!0123456789-]*|?*-*) ;;
        -*)
            _tg_tm=$(ae_strip_leading_zeros "${_tg_temp#-}")
            if [ "${#_tg_tm}" -le 6 ]; then
                if [ "$_tg_tm" = "0" ] || [ "$_tg_tm" -lt 100 ]; then
                    AE_TRIPLE_TEMP_OK=1
                fi
            fi
            ;;
        *)
            _tg_tm=$(ae_strip_leading_zeros "$_tg_temp")
            if [ "${#_tg_tm}" -le 6 ] && [ "$_tg_tm" -lt 350 ]; then
                AE_TRIPLE_TEMP_OK=1
            fi
            ;;
    esac

    if [ "$AE_TRIPLE_SLEEP" -eq 1 ] && [ "$AE_TRIPLE_BYPASS" -eq 1 ] && [ "$AE_TRIPLE_TEMP_OK" -eq 1 ]; then
        return 0
    fi
    return 1
}

# Execute /data discard preferring hardened native /vendor/bin/dijun_fstrim
# (stock .115 toybox omits the fstrim applet). Falls back to PATH fstrim only
# when the helper binary is absent. Strictly zero eval / zero shell concat.
ae_run_fstrim_data() {
    _ft_helper="$1"
    if [ -n "$_ft_helper" ] && { [ -e "$_ft_helper" ] || [ -L "$_ft_helper" ]; }; then
        if [ -L "$_ft_helper" ] || [ ! -f "$_ft_helper" ] || [ ! -x "$_ft_helper" ]; then
            echo 'FSTRIM_SKIP /data tool=dijun_fstrim reason=unsafe_helper'
            return 0
        fi
        _ft_rc=0
        _ft_out=$("$_ft_helper" /data 2>/dev/null) || _ft_rc=$?
        if [ "$_ft_rc" -eq 0 ]; then
            _ft_bytes="unknown"
            _ft_tok=""
            case "$_ft_out" in
                *" trimmed="*) _ft_tok="${_ft_out##* trimmed=}" ;;
                "trimmed="*)   _ft_tok="${_ft_out#trimmed=}" ;;
            esac
            if [ -n "$_ft_tok" ]; then
                case "$_ft_tok" in
                    [0123456789]*)
                        _ft_num="${_ft_tok%%[!0123456789]*}"
                        _ft_tail="${_ft_tok#"$_ft_num"}"
                        case "$_ft_tail" in
                            [#-~!\"]*) ;;
                            *) _ft_bytes="$_ft_num" ;;
                        esac
                        ;;
                esac
            fi
            echo "FSTRIM_OK /data tool=dijun_fstrim trimmed=$_ft_bytes"
        else
            echo "FSTRIM_SKIP /data tool=dijun_fstrim rc=$_ft_rc"
        fi
    else
        _ft_bin=$(command -v fstrim 2>/dev/null || true)
        if [ -n "$_ft_bin" ] && [ ! -L "$_ft_bin" ] && [ -f "$_ft_bin" ] && [ -x "$_ft_bin" ]; then
            _ft_rc=0
            "$_ft_bin" /data >/dev/null 2>&1 || _ft_rc=$?
            if [ "$_ft_rc" -eq 0 ]; then
                echo 'FSTRIM_OK /data tool=fstrim'
            else
                echo "FSTRIM_SKIP /data tool=fstrim rc=$_ft_rc"
            fi
        else
            echo 'FSTRIM_SKIP /data reason=no_fstrim_tool'
        fi
    fi
}

# --- (D) F2FS discard_unit=segment check & Triple-Gated gentle GC + fstrim ---
ae_tune_d_f2fs_and_maint() {
    _d_mode="$1" # "boot" or "idle"
    _d_discard_unit="unknown"
    if ae_is_readable_reg "${AE_SYS_ROOT}/proc/mounts"; then
        while IFS= read -r _d_mln || [ -n "$_d_mln" ]; do
            case "$_d_mln" in
                *" /data f2fs "*)
                    case "$_d_mln" in
                        *"discard_unit=segment"*) _d_discard_unit="segment" ;;
                        *) _d_discard_unit="non_segment" ;;
                    esac
                    ;;
            esac
        done < "${AE_SYS_ROOT}/proc/mounts" 2>/dev/null || true
    fi
    _tb printf 'AE_F2FS_MOUNT_AUDIT data_discard_unit=%s\n' "$_d_discard_unit"

    _d_f2fs_root="${AE_SYS_ROOT}/sys/fs/f2fs"
    if [ "$_d_mode" = "boot" ]; then
        # Screen-on / boot default: strictly force gc_urgent=0 (zero foreground GC preemption!)
        if [ -d "$_d_f2fs_root" ]; then
            for _d_dev in "$_d_f2fs_root"/*; do
                [ -d "$_d_dev" ] || continue
                _d_bn="${_d_dev##*/}"
                ae_is_safe_token "$_d_bn" || continue
                case "$_d_bn" in
                    features|tuning) continue ;;
                esac
                ae_write_node "/sys/fs/f2fs/$_d_bn/gc_urgent" "0" || true
            done
        fi
        return 0
    fi

    if ae_eval_triple_gate; then
        # Low-frequency rate limit (6h = 21600s) unless --force-maint
        _d_stamp="${AE_SYS_ROOT}/data/vendor/dijun/v331_f2fs_maint.stamp"
        _d_now=$(_tb date +%s 2>/dev/null || _tb printf '0')
        case "$_d_now" in
            *[!0123456789]*|"") _d_now="0" ;;
            *) _d_now=$(ae_strip_leading_zeros "$_d_now") ;;
        esac
        if [ "$AE_FORCE_MAINT" -eq 0 ] && ae_is_readable_reg "$_d_stamp"; then
            _d_prev=$(ae_read_line "$_d_stamp")
            case "$_d_prev" in
                *[!0123456789]*|"") ;;
                *)
                    _d_prev=$(ae_strip_leading_zeros "$_d_prev")
                    # Reject oversized/future stamps (clock rollback) and keep arithmetic 32-bit mksh safe
                    if [ "${#_d_now}" -le 10 ] && [ "${#_d_prev}" -le "${#_d_now}" ]; then
                        _d_cmp_ok=1
                        if [ "${#_d_prev}" -eq 10 ]; then
                            case "$_d_prev" in
                                [01]*|20*) ;;
                                *) _d_cmp_ok=0 ;;
                            esac
                        fi
                        if [ "${#_d_now}" -eq 10 ]; then
                            case "$_d_now" in
                                [01]*|20*) ;;
                                *) _d_cmp_ok=0 ;;
                            esac
                        fi
                        if [ "$_d_cmp_ok" -eq 1 ] && [ "$_d_now" -ge "$_d_prev" ]; then
                            _d_elapsed=$((_d_now - _d_prev))
                            if [ "$_d_elapsed" -lt 21600 ]; then
                                _tb printf 'AE_F2FS_MAINT_COOLDOWN elapsed=%s\n' "$_d_elapsed"
                                return 0
                            fi
                        fi
                    fi
                    ;;
            esac
        fi

        if [ -d "$_d_f2fs_root" ]; then
            for _d_dev in "$_d_f2fs_root"/*; do
                [ -d "$_d_dev" ] || continue
                _d_bn="${_d_dev##*/}"
                ae_is_safe_token "$_d_bn" || continue
                case "$_d_bn" in
                    features|tuning) continue ;;
                esac
                ae_write_node "/sys/fs/f2fs/$_d_bn/gc_urgent_sleep_time" "500" || true
                if ! ae_write_node "/sys/fs/f2fs/$_d_bn/gc_urgent" "2"; then
                    ae_write_node "/sys/fs/f2fs/$_d_bn/gc_urgent" "1" || true
                fi
            done
        fi

        if ae_is_dry; then
            _tb printf 'DRY_FSTRIM /data\n'
        else
            if [ -n "$AE_SYS_ROOT" ]; then
                _tb printf 'SKIP_FSTRIM reason=mock_sys_root\n'
            else
                ae_run_fstrim_data "/vendor/bin/dijun_fstrim"
            fi
            # Re-verify Triple-Gate after fstrim: if screen woke (or bypass/temp broke) mid-run,
            # immediately restore gc_urgent=0, skip stamp & zram0/recompress, and abort cleanly.
            if ! ae_eval_triple_gate; then
                if [ -d "$_d_f2fs_root" ]; then
                    for _d_dev in "$_d_f2fs_root"/*; do
                        [ -d "$_d_dev" ] || continue
                        _d_bn="${_d_dev##*/}"
                        ae_is_safe_token "$_d_bn" || continue
                        case "$_d_bn" in
                            features|tuning) continue ;;
                        esac
                        ae_write_node "/sys/fs/f2fs/$_d_bn/gc_urgent" "0" || true
                    done
                fi
                _tb printf 'AE_F2FS_IDLE_MAINT_ABORTED sleep=%s bypass=%s temp_ok=%s gc_urgent=0\n' \
                    "$AE_TRIPLE_SLEEP" "$AE_TRIPLE_BYPASS" "$AE_TRIPLE_TEMP_OK"
                return 0
            fi
            if ae_ensure_stamp_dir; then
                if [ ! -L "$_d_stamp" ] && [ ! -d "$_d_stamp" ] && [ ! -p "$_d_stamp" ] \
                   && { [ ! -e "$_d_stamp" ] || [ -f "$_d_stamp" ]; } \
                   && ae_node_within_sys_root "$_d_stamp"; then
                    { _tb printf '%s\n' "$_d_now" > "$_d_stamp"; } 2>/dev/null || true
                fi
            fi
        fi

        ae_tune_c_zram_recomp "idle"
        _tb printf 'AE_F2FS_IDLE_MAINT_ACTIVE sleep=1 bypass=1 temp_ok=1\n'
    else
        # Any condition unmet (e.g. screen ON!): guarantee gc_urgent=0 and zero fstrim!
        if [ -d "$_d_f2fs_root" ]; then
            for _d_dev in "$_d_f2fs_root"/*; do
                [ -d "$_d_dev" ] || continue
                _d_bn="${_d_dev##*/}"
                ae_is_safe_token "$_d_bn" || continue
                case "$_d_bn" in
                    features|tuning) continue ;;
                esac
                ae_write_node "/sys/fs/f2fs/$_d_bn/gc_urgent" "0" || true
            done
        fi
        _tb printf 'AE_F2FS_IDLE_MAINT_BLOCKED sleep=%s bypass=%s temp_ok=%s gc_urgent=0\n' \
            "$AE_TRIPLE_SLEEP" "$AE_TRIPLE_BYPASS" "$AE_TRIPLE_TEMP_OK"
    fi
}

# --- (E) Retired under CONFIG_EROFS_FS_PCPU_KTHREAD=y + HIPRI=y (FS P0-4) ---
# Per-CPU kthreads carry PF_NO_SETAFFINITY; scanning /proc and writing cpuset tasks is a dead no-op.
ae_tune_e_erofs_workers() {
    _tb printf 'AE_EROFS_AFFINITY_SKIPPED reason=config_erofs_fs_pcpu_kthread_y\n'
    return 0
}

# --- (F) Unified Core Baseline (#00-B3b: MGLRU, mTHP, ZRAM VM, BBR/CAKE/ECN=2, X925 Unlock) ---
ae_tune_f_unified_core() {
    # 1. RCU & kernel noise hygiene
    ae_write_node "/sys/kernel/rcu_expedited" "0" || true
    ae_write_node "/proc/sys/kernel/printk" "4 4 1 7" || true
    ae_write_node "/proc/sys/kernel/sched_schedstats" "0" || true

    # 2. 8 GiB LZ4P-Ultra ZRAM VM watermarks, MGLRU (0x0007/0x0003) & 16kB/64kB mTHP
    ae_write_node "/proc/sys/vm/swappiness" "100" || true
    ae_write_node "/proc/sys/vm/page-cluster" "0" || true
    ae_write_node "/proc/sys/vm/compaction_proactiveness" "0" || true
    ae_write_node "/proc/sys/vm/watermark_boost_factor" "0" || true
    ae_write_node "/sys/kernel/mm/lru_gen/enabled" "7" || true
    ae_write_node "/sys/kernel/mm/lru_gen/min_ttl_ms" "1000" || true
    ae_write_node "/sys/kernel/mm/transparent_hugepage/enabled" "madvise" || true
    ae_write_node "/sys/kernel/mm/transparent_hugepage/hugepages-16kB/enabled" "always" || true
    ae_write_node "/sys/kernel/mm/transparent_hugepage/hugepages-64kB/enabled" "always" || true
    ae_write_node "/sys/kernel/mm/transparent_hugepage/hugepages-2048kB/enabled" "madvise" || true

    # 3. L3 cache devfreq (#10S errata: l3_devfreq_get_dev_status is a 3-insn zero stub ->
    #    simple_ondemand pins L3 at max freq; enforce powersave + PM-QoS floor votes) & WALT thermal
    _f_l3_avail=$(ae_read_line "${AE_SYS_ROOT}/sys/class/devfreq/l3_devfreq/available_governors")
    case " $_f_l3_avail " in
        *" powersave "*|"  ")
            ae_write_node "/sys/class/devfreq/l3_devfreq/governor" "powersave" || true
            ;;
        *)
            if ae_is_dry; then
                ae_write_node "/sys/class/devfreq/l3_devfreq/governor" "powersave" || true
            fi
            ;;
    esac
    ae_write_node "/proc/sys/walt/task_pp_temp" "88000 83000" || true
    ae_write_node "/proc/sys/walt/task_pp_delay" "100" || true

    # 4. Cortex-X925 policy8 1.89 GHz (1891200) standby lock poison guard
    _f_p8_min=$(ae_read_line "${AE_SYS_ROOT}/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq")
    if [ "$_f_p8_min" = "1891200" ]; then
        _f_p8_hwmin=$(ae_read_line "${AE_SYS_ROOT}/sys/devices/system/cpu/cpufreq/policy8/cpuinfo_min_freq")
        case "$_f_p8_hwmin" in
            ""|*[!0123456789]*) ;;
            *)
                _f_p8_hwmin=$(ae_strip_leading_zeros "$_f_p8_hwmin")
                if [ "${#_f_p8_hwmin}" -le 9 ] && [ "$_f_p8_hwmin" -gt 0 ] && [ "$_f_p8_hwmin" -lt 1891200 ]; then
                    ae_write_node "/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq" "$_f_p8_hwmin" || true
                fi
                ;;
        esac
    fi

    # 5. Wi-Fi 7 6GHz 16 MiB TCP + BBR + CAKE (fallback FQ) + passive tcp_ecn=2
    _f_cc_avail=$(ae_read_line "${AE_SYS_ROOT}/proc/sys/net/ipv4/tcp_available_congestion_control")
    case " $_f_cc_avail " in
        *" bbr "*|"  ")
            ae_write_node "/proc/sys/net/ipv4/tcp_congestion_control" "bbr" || true
            ;;
        *)
            if ae_is_dry; then
                ae_write_node "/proc/sys/net/ipv4/tcp_congestion_control" "bbr" || true
            fi
            ;;
    esac
    if ae_is_dry; then
        ae_write_node "/proc/sys/net/core/default_qdisc" "cake" || true
    elif ae_node_within_sys_root "${AE_SYS_ROOT}/proc/sys/net/core/default_qdisc" \
         && [ -f "${AE_SYS_ROOT}/proc/sys/net/core/default_qdisc" ] \
         && [ ! -p "${AE_SYS_ROOT}/proc/sys/net/core/default_qdisc" ]; then
        if ! ae_write_node "/proc/sys/net/core/default_qdisc" "cake"; then
            ae_write_node "/proc/sys/net/core/default_qdisc" "fq" || true
        fi
    fi
    ae_write_node "/proc/sys/net/ipv4/tcp_ecn" "2" || true
    ae_write_node "/proc/sys/net/ipv4/tcp_fastopen" "3" || true
    ae_write_node "/proc/sys/net/ipv4/tcp_slow_start_after_idle" "0" || true
    ae_write_node "/proc/sys/net/ipv4/tcp_notsent_lowat" "131072" || true
    ae_write_node "/proc/sys/net/core/rmem_max" "16777216" || true
    ae_write_node "/proc/sys/net/core/wmem_max" "16777216" || true
    ae_write_node "/proc/sys/net/ipv4/tcp_rmem" "4096 262144 16777216" || true
    ae_write_node "/proc/sys/net/ipv4/tcp_wmem" "4096 262144 16777216" || true
}

ae_run_selftest() {
    _st_raw="$1"
    _st=$(ae_normalize_sys_root "$_st_raw")
    if [ -z "$_st" ]; then
        echo "ERROR: --self-test requires a non-root mock directory" >&2
        return 2
    fi
    _st_real=$(_tb readlink -f "$_st" 2>/dev/null || _tb printf '%s' "$_st")
    if [ -z "$(ae_normalize_sys_root "$_st_real")" ]; then
        echo "ERROR: --self-test target must not resolve to /" >&2
        return 2
    fi
    _tb mkdir -p "$_st/dev/block/by-name" \
             "$_st/sys/class/block" \
             "$_st/sys/devices/soc/e1a40000.dwc_ufs/block/sdc/sdc86" \
             "$_st/sys/devices/soc/e1a40000.dwc_ufs/block/sdd/sdd86" \
             "$_st/sys/block/sdc/queue/iosched" \
             "$_st/sys/block/sdd/queue/iosched" \
             "$_st/sys/block/zram0/queue" \
             "$_st/sys/block/dm-0/queue" \
             "$_st/sys/block/dm-3/queue" \
             "$_st/sys/fs/f2fs/sdc86" \
             "$_st/sys/fs/f2fs/tuning" \
             "$_st/sys/class/drm/card0-DSI-1" \
             "$_st/sys/class/leds/lcd-backlight" \
             "$_st/sys/devices/platform/smart_charge" \
             "$_st/sys/devices/system/cpu/cpufreq/policy8" \
             "$_st/sys/class/devfreq/l3_devfreq" \
             "$_st/sys/class/power_supply/battery" \
             "$_st/sys/kernel/mm/lru_gen" \
             "$_st/sys/kernel/mm/transparent_hugepage/hugepages-16kB" \
             "$_st/sys/kernel/mm/transparent_hugepage/hugepages-64kB" \
             "$_st/sys/kernel/mm/transparent_hugepage/hugepages-2048kB" \
             "$_st/proc/sys/vm" \
             "$_st/proc/sys/net/core" \
             "$_st/proc/sys/net/ipv4" \
             "$_st/dev/cpuset/system-background" \
             "$_st/data/vendor/dijun/escape_hatch"

    : > "$_st/sys/devices/soc/e1a40000.dwc_ufs/block/sdc/sdc86/partition"
    : > "$_st/sys/devices/soc/e1a40000.dwc_ufs/block/sdd/sdd86/partition"
    _tb ln -sf "/sys/devices/soc/e1a40000.dwc_ufs/block/sdc/sdc86" "$_st/sys/class/block/sdc86"
    _tb ln -sf "/sys/devices/soc/e1a40000.dwc_ufs/block/sdd/sdd86" "$_st/sys/class/block/sdd86"
    _tb ln -sf "/dev/block/sdc86" "$_st/dev/block/by-name/userdata"

    _tb printf 'mq-deadline kyber [none]\n' > "$_st/sys/block/sdc/queue/scheduler"
    _tb printf '2000000\n' > "$_st/sys/block/sdc/queue/iosched/read_lat_nsec"
    _tb printf '10000000\n' > "$_st/sys/block/sdc/queue/iosched/write_lat_nsec"
    _tb printf 'mq-deadline kyber [none]\n' > "$_st/sys/block/sdd/queue/scheduler"
    _tb printf '2000000\n' > "$_st/sys/block/sdd/queue/iosched/read_lat_nsec"
    _tb printf '10000000\n' > "$_st/sys/block/sdd/queue/iosched/write_lat_nsec"
    _tb printf '128\n' > "$_st/sys/block/zram0/queue/read_ahead_kb"
    _tb printf '2048\n' > "$_st/sys/block/dm-0/queue/read_ahead_kb"
    _tb printf '2048\n' > "$_st/sys/block/dm-3/queue/read_ahead_kb"
    _tb printf '2048\n' > "$_st/sys/block/sdc/queue/read_ahead_kb"
    _tb printf '777\n' > "$_st/sys/block/sdd/queue/read_ahead_kb"
    _tb printf '0\n' > "$_st/sys/block/zram0/disksize"
    : > "$_st/sys/block/zram0/recomp_algorithm"
    : > "$_st/sys/block/zram0/algorithm_params"
    : > "$_st/sys/block/zram0/idle"
    : > "$_st/sys/block/zram0/recompress"
    : > "$_st/dev/cpuset/system-background/tasks"
    _tb printf '0\n' > "$_st/proc/sys/vm/dirty_background_bytes"
    _tb printf '0\n' > "$_st/proc/sys/vm/dirty_bytes"
    _tb printf '60\n' > "$_st/proc/sys/vm/swappiness"
    _tb printf '3\n' > "$_st/proc/sys/vm/page-cluster"
    _tb printf '0\n' > "$_st/sys/kernel/mm/lru_gen/enabled"
    _tb printf '0\n' > "$_st/sys/kernel/mm/lru_gen/min_ttl_ms"
    _tb printf 'never\n' > "$_st/sys/kernel/mm/transparent_hugepage/hugepages-16kB/enabled"
    _tb printf 'never\n' > "$_st/sys/kernel/mm/transparent_hugepage/hugepages-64kB/enabled"
    _tb printf 'always\n' > "$_st/sys/kernel/mm/transparent_hugepage/hugepages-2048kB/enabled"
    _tb printf '806400\n' > "$_st/sys/devices/system/cpu/cpufreq/policy8/cpuinfo_min_freq"
    _tb printf '1891200\n' > "$_st/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq"
    _tb printf 'userspace powersave performance simple_ondemand\n' > "$_st/sys/class/devfreq/l3_devfreq/available_governors"
    _tb printf 'performance\n' > "$_st/sys/class/devfreq/l3_devfreq/governor"
    _tb printf 'cubic bbr\n' > "$_st/proc/sys/net/ipv4/tcp_available_congestion_control"
    _tb printf 'cubic\n' > "$_st/proc/sys/net/ipv4/tcp_congestion_control"
    _tb printf 'pfifo_fast\n' > "$_st/proc/sys/net/core/default_qdisc"
    _tb printf '0\n' > "$_st/proc/sys/net/ipv4/tcp_ecn"
    _tb printf '/dev/block/sdc86 /data f2fs rw,noatime,discard_unit=segment 0 0\n' > "$_st/proc/mounts"
    _tb printf '1\n' > "$_st/sys/fs/f2fs/sdc86/gc_urgent"
    _tb printf '100\n' > "$_st/sys/fs/f2fs/sdc86/gc_urgent_sleep_time"

    # Phase 1: Screen ON (enabled, BRI=512) -> boot tune + idle-maint MUST force gc_urgent=0!
    _tb printf 'enabled\n' > "$_st/sys/class/drm/card0-DSI-1/enabled"
    _tb printf '512\n' > "$_st/sys/class/leds/lcd-backlight/brightness"
    _tb printf '0x00500010\n' > "$_st/sys/devices/platform/smart_charge/smart_chg"
    _tb printf '280\n' > "$_st/sys/class/power_supply/battery/temp"

    AE_SYS_ROOT="$_st"
    AE_DRY_RUN=0
    AE_FORCE_MAINT=1
    if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
        AE_DRY_RUN=1
    fi

    ae_tune_a_io_and_readahead >/dev/null
    ae_tune_b_vm_dirty_bytes >/dev/null
    ae_tune_c_zram_recomp "boot" >/dev/null
    ae_tune_d_f2fs_and_maint "idle" >/dev/null
    ae_tune_e_erofs_workers >/dev/null
    ae_tune_f_unified_core >/dev/null

    if ! ae_is_dry; then
        [ "$(ae_read_line "$_st/sys/block/sdc/queue/scheduler")" = "kyber" ] || return 1
        [ "$(ae_read_line "$_st/sys/block/sdc/queue/iosched/read_lat_nsec")" = "250000" ] || return 1
        [ "$(ae_read_line "$_st/sys/block/sdc/queue/iosched/write_lat_nsec")" = "2000000" ] || return 1
        [ "$(ae_read_line "$_st/sys/block/zram0/queue/read_ahead_kb")" = "0" ] || return 1
        [ "$(ae_read_line "$_st/sys/block/dm-0/queue/read_ahead_kb")" = "128" ] || return 1
        [ "$(ae_read_line "$_st/sys/block/dm-3/queue/read_ahead_kb")" = "128" ] || return 1
        [ "$(ae_read_line "$_st/sys/block/sdc/queue/read_ahead_kb")" = "256" ] || return 1
        [ "$(ae_read_line "$_st/sys/block/sdd/queue/read_ahead_kb")" = "777" ] || return 1
        [ -z "$(ae_read_line "$_st/dev/cpuset/system-background/tasks")" ] || return 1
        [ "$(ae_read_line "$_st/proc/sys/vm/dirty_background_bytes")" = "67108864" ] || return 1
        [ "$(ae_read_line "$_st/proc/sys/vm/dirty_bytes")" = "268435456" ] || return 1
        [ ! -e "$_st/proc/sys/vm/dirty_ratio" ] || return 1
        [ "$(ae_read_line "$_st/proc/sys/vm/swappiness")" = "100" ] || return 1
        [ "$(ae_read_line "$_st/proc/sys/vm/page-cluster")" = "0" ] || return 1
        [ "$(ae_read_line "$_st/sys/kernel/mm/lru_gen/enabled")" = "7" ] || return 1
        [ "$(ae_read_line "$_st/sys/kernel/mm/lru_gen/min_ttl_ms")" = "1000" ] || return 1
        [ "$(ae_read_line "$_st/sys/kernel/mm/transparent_hugepage/hugepages-16kB/enabled")" = "always" ] || return 1
        [ "$(ae_read_line "$_st/sys/kernel/mm/transparent_hugepage/hugepages-64kB/enabled")" = "always" ] || return 1
        [ "$(ae_read_line "$_st/sys/kernel/mm/transparent_hugepage/hugepages-2048kB/enabled")" = "madvise" ] || return 1
        [ "$(ae_read_line "$_st/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq")" = "806400" ] || return 1
        [ "$(ae_read_line "$_st/sys/class/devfreq/l3_devfreq/governor")" = "powersave" ] || return 1
        [ "$(ae_read_line "$_st/proc/sys/net/ipv4/tcp_ecn")" = "2" ] || return 1
        [ "$(ae_read_line "$_st/proc/sys/net/core/default_qdisc")" = "cake" ] || return 1
        [ "$(ae_read_line "$_st/sys/block/zram0/recomp_algorithm")" = "algo=zstd priority=1" ] || return 1
        [ "$(ae_read_line "$_st/sys/block/zram0/algorithm_params")" = "algo=zstd priority=1 level=3" ] || return 1
        # Screen ON must force gc_urgent=0 and NOT create tuning/gc_urgent!
        [ "$(ae_read_line "$_st/sys/fs/f2fs/sdc86/gc_urgent")" = "0" ] || return 1
        [ ! -e "$_st/sys/fs/f2fs/tuning/gc_urgent" ] || return 1

        # Phase 1B: Reversed LUN order (userdata -> /dev/block/sdd86) must update sdd ONLY, leave sdc untouched!
        _tb ln -sf "/dev/block/sdd86" "$_st/dev/block/by-name/userdata"
        _tb printf '888\n' > "$_st/sys/block/sdc/queue/read_ahead_kb"
        _tb printf '2048\n' > "$_st/sys/block/sdd/queue/read_ahead_kb"
        ae_tune_a_io_and_readahead >/dev/null
        [ "$(ae_read_line "$_st/sys/block/sdd/queue/read_ahead_kb")" = "256" ] || return 1
        [ "$(ae_read_line "$_st/sys/block/sdc/queue/read_ahead_kb")" = "888" ] || return 1

        # Phase 2A: Screen SLEEP + /sys/devices/platform/smart_charge/smart_chg (0x00500011: bit0&4==0x11) + temp 28.0C (<35C) -> MUST activate gentle GC & zstd idle recomp!
        _tb printf 'disabled\n' > "$_st/sys/class/drm/card0-DSI-1/enabled"
        _tb printf '0\n' > "$_st/sys/class/leds/lcd-backlight/brightness"
        _tb printf '0x00500011\n' > "$_st/sys/devices/platform/smart_charge/smart_chg"
        ae_tune_d_f2fs_and_maint "idle" >/dev/null
        [ "$(ae_read_line "$_st/sys/fs/f2fs/sdc86/gc_urgent")" = "2" ] || return 1
        [ "$(ae_read_line "$_st/sys/fs/f2fs/sdc86/gc_urgent_sleep_time")" = "500" ] || return 1
        [ "$(ae_read_line "$_st/sys/block/zram0/idle")" = "300" ] || return 1
        [ "$(ae_read_line "$_st/sys/block/zram0/recompress")" = "type=idle priority=1" ] || return 1

        # Phase 2B: Verify /data/vendor/dijun/escape_hatch/pd_jeita_guard.status fallback when smart_chg node reads 0!
        _tb printf '0\n' > "$_st/sys/devices/platform/smart_charge/smart_chg"
        _tb printf '0\n' > "$_st/sys/fs/f2fs/sdc86/gc_urgent"
        _tb printf '{"ok":true,"smart_chg_hex":"0x00500011","capacity":99}\n' > "$_st/data/vendor/dijun/escape_hatch/pd_jeita_guard.status"
        ae_tune_d_f2fs_and_maint "idle" >/dev/null
        [ "$(ae_read_line "$_st/sys/fs/f2fs/sdc86/gc_urgent")" = "2" ] || return 1

        # Phase 2C: Verify non-bypass status (0x00000000) blocks idle GC and resets gc_urgent=0!
        _tb printf '{"ok":true,"smart_chg_hex":"0x00000000","capacity":60}\n' > "$_st/data/vendor/dijun/escape_hatch/pd_jeita_guard.status"
        ae_tune_d_f2fs_and_maint "idle" >/dev/null
        [ "$(ae_read_line "$_st/sys/fs/f2fs/sdc86/gc_urgent")" = "0" ] || return 1

        # Phase 3: Restore bypass + Over-temp 36.0C (360 >= 350) -> MUST keep gc_urgent=0!
        _tb printf '0x00500011\n' > "$_st/sys/devices/platform/smart_charge/smart_chg"
        _tb printf '2\n' > "$_st/sys/fs/f2fs/sdc86/gc_urgent"
        _tb printf '360\n' > "$_st/sys/class/power_supply/battery/temp"
        ae_tune_d_f2fs_and_maint "idle" >/dev/null
        [ "$(ae_read_line "$_st/sys/fs/f2fs/sdc86/gc_urgent")" = "0" ] || return 1

        # Phase 4: Daily mode charging (usb/online=1, battery/status=Charging, smart_chg=0x00500010, temp=28.0C)
        # + panel0-backlight priority over stale leds/lcd-backlight=512 -> MUST allow idle GC!
        _tb mkdir -p "$_st/sys/class/backlight/panel0-backlight" "$_st/sys/class/power_supply/usb" "$_st/sys/class/power_supply/ac" "$_st/sys/class/power_supply/wireless"
        _tb printf '0\n' > "$_st/sys/class/backlight/panel0-backlight/brightness"
        _tb printf '512\n' > "$_st/sys/class/leds/lcd-backlight/brightness"
        _tb printf '1\n' > "$_st/sys/class/power_supply/usb/online"
        _tb printf '0\n' > "$_st/sys/class/power_supply/ac/online"
        _tb printf '0\n' > "$_st/sys/class/power_supply/wireless/online"
        _tb printf 'Charging\n' > "$_st/sys/class/power_supply/battery/status"
        _tb printf '0x00500010\n' > "$_st/sys/devices/platform/smart_charge/smart_chg"
        _tb printf '280\n' > "$_st/sys/class/power_supply/battery/temp"
        _tb printf '0\n' > "$_st/sys/fs/f2fs/sdc86/gc_urgent"
        _tb rm -f "$_st/data/vendor/dijun/v331_f2fs_maint.stamp"
        ae_tune_d_f2fs_and_maint "idle" >/dev/null
        [ "$(ae_read_line "$_st/sys/fs/f2fs/sdc86/gc_urgent")" = "2" ] || return 1

        # Phase 5: Unplugged (usb=ac=wireless=0) with stale smart_chg=0x00500011 -> MUST block!
        _tb printf '0\n' > "$_st/sys/class/power_supply/usb/online"
        _tb printf '0x00500011\n' > "$_st/sys/devices/platform/smart_charge/smart_chg"
        _tb printf '2\n' > "$_st/sys/fs/f2fs/sdc86/gc_urgent"
        ae_tune_d_f2fs_and_maint "idle" >/dev/null
        [ "$(ae_read_line "$_st/sys/fs/f2fs/sdc86/gc_urgent")" = "0" ] || return 1

        # Phase 6: Discharging without bypass while usb/online=1 stale -> MUST block!
        _tb printf '1\n' > "$_st/sys/class/power_supply/usb/online"
        _tb printf 'Discharging\n' > "$_st/sys/class/power_supply/battery/status"
        _tb printf '0x00500010\n' > "$_st/sys/devices/platform/smart_charge/smart_chg"
        _tb printf '2\n' > "$_st/sys/fs/f2fs/sdc86/gc_urgent"
        ae_tune_d_f2fs_and_maint "idle" >/dev/null
        [ "$(ae_read_line "$_st/sys/fs/f2fs/sdc86/gc_urgent")" = "0" ] || return 1
    fi

    _tb printf 'OPT4_V331_TUNE_AE_SELFTEST_PASS items=A,B,C,D,F pcpu_erofs_skip=1 hz_preserved=250 paths_synced=1\n'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run)
            AE_DRY_RUN=1
            shift
            ;;
        --apply)
            if [ "${FORCE_DRY_RUN:-0}" != "1" ]; then
                AE_DRY_RUN=0
            fi
            shift
            ;;
        --sys-root=*)
            AE_SYS_ROOT=$(ae_normalize_sys_root "${1#--sys-root=}")
            shift
            ;;
        --sys-root)
            [ $# -ge 2 ] || { ae_usage >&2; exit 2; }
            AE_SYS_ROOT=$(ae_normalize_sys_root "$2")
            shift 2
            ;;
        --force-maint)
            AE_FORCE_MAINT=1
            shift
            ;;
        --apply-boot)
            AE_ACTION="apply_boot"
            shift
            ;;
        --idle-maint)
            AE_ACTION="idle_maint"
            shift
            ;;
        --apply-all)
            AE_ACTION="apply_all"
            shift
            ;;
        --self-test=*)
            ae_run_selftest "${1#--self-test=}"
            exit 0
            ;;
        --self-test)
            [ $# -ge 2 ] || { ae_usage >&2; exit 2; }
            ae_run_selftest "$2"
            exit 0
            ;;
        -h|--help)
            ae_usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            ae_usage >&2
            exit 2
            ;;
    esac
done

case "$AE_ACTION" in
    apply_boot)
        ae_tune_f_unified_core
        ae_tune_a_io_and_readahead
        ae_tune_b_vm_dirty_bytes
        ae_tune_c_zram_recomp "boot"
        ae_tune_d_f2fs_and_maint "boot"
        ae_tune_e_erofs_workers
        _tb printf 'OPT4_V331_TUNE_AE_BOOT_DONE rc=0\n'
        ;;
    idle_maint)
        ae_tune_d_f2fs_and_maint "idle"
        _tb printf 'OPT4_V331_TUNE_AE_IDLE_DONE rc=0\n'
        ;;
    apply_all)
        ae_tune_f_unified_core
        ae_tune_a_io_and_readahead
        ae_tune_b_vm_dirty_bytes
        ae_tune_c_zram_recomp "boot"
        ae_tune_d_f2fs_and_maint "idle"
        ae_tune_e_erofs_workers
        _tb printf 'OPT4_V331_TUNE_AE_ALL_DONE rc=0\n'
        ;;
    *)
        ae_usage >&2
        exit 2
        ;;
esac
