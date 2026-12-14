#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
set -euo pipefail
umask 077

B=${1:?private output directory}
V=${2:?v338 reference directory}
K=${3:-${KERNEL_SRC:-$HOME/kernel-src/linux-6.18-gki-ref}}
base=${BASE_COMMIT:-b1e96f99cc54fce82ed2e4f3ddc909e5e25fa5a3}

mkdir -p "$B/src" "$B/tmp" "$B/pure_chk"
git -C "$K" archive "$base" | tar -C "$B/src" -xf -

hmos_base=("$PWD"/patches/{00-upstream-lts,10-xring-opt}/*.patch
           "$PWD"/patches/20-hmos/000[1-8]-*.patch)
xpm_patch=${XPM_PATCH:-$PWD/patches/20-hmos/0009-dijun-xpm-sealed-verity-window.patch}
default_v338="$PWD/patches/10-xring-opt/0012-cgroup-devices-kabi-zero-drift.patch"
if [ -n "${V338_PATCH:-}" ]; then
    v338_patch="$V338_PATCH"
elif [ -r "$default_v338" ]; then
    v338_patch="$default_v338"
else
    v338_patch="$V/patches/0001-cgroup-devices-kabi-zero-drift.patch"
fi
expected_base=${EXPECTED_BASE_PATCHES:-21}
if [ "${SKIP_UPSTREAM_LTS:-0}" = "1" ]; then
    hmos_base=("$PWD"/patches/10-xring-opt/*.patch
               "$PWD"/patches/20-hmos/000[1-8]-*.patch)
elif [ "${#hmos_base[@]}" -ne "$expected_base" ]; then
    echo "Unexpected base patch count: ${#hmos_base[@]} (expected $expected_base)" >&2
    exit 1
fi

v338_real=$(readlink -f "$v338_patch" 2>/dev/null || printf '%s' "$v338_patch")
v338_in_base=0
for bp in "${hmos_base[@]}"; do
    bp_real=$(readlink -f "$bp" 2>/dev/null || printf '%s' "$bp")
    if [ "$bp_real" = "$v338_real" ]; then
        v338_in_base=1
        break
    fi
    if [ "$(basename "$bp")" = "0012-cgroup-devices-kabi-zero-drift.patch" ] \
       && [ "$(basename "$v338_patch")" = "0001-cgroup-devices-kabi-zero-drift.patch" ]; then
        v338_in_base=1
        break
    fi
done

replay_patches=("${hmos_base[@]}" "$xpm_patch")
if [ "$v338_in_base" -eq 0 ]; then
    replay_patches+=("$v338_patch")
fi

sha256sum "${replay_patches[@]}" "$V/out/ikconfig.txt" "$V/out/Module.symvers" > "$B/inputs.sha256"

# Check pure hmos-dev stack + 0009 forward & reverse cleanliness
git -C "$K" archive "$base" | tar -C "$B/pure_chk" -xf -
for patch in "${hmos_base[@]}"; do
    git -C "$B/pure_chk" apply "$patch" 2>/dev/null || patch -d "$B/pure_chk" -p1 < "$patch" >/dev/null
done
git -C "$B/pure_chk" init --quiet
git -C "$B/pure_chk" apply --check "$xpm_patch"
git -C "$B/pure_chk" apply "$xpm_patch"
git -C "$B/pure_chk" apply --reverse --check "$xpm_patch"
echo "PURE_HMOS_DEV_0009_BIDIR_OK"

# Build combined replay tree in $B/src
for patch in "${replay_patches[@]}"; do
    echo "Applying ${patch##*/}"
    git -C "$B/src" apply --check "$patch" 2>/dev/null && git -C "$B/src" apply "$patch" \
        || patch -d "$B/src" -p1 < "$patch" >/dev/null
done
echo "COMBINED_${#replay_patches[@]}_PATCHES_OK"
