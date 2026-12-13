#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
set -euo pipefail
umask 077

B=${1:?private output directory}
V=${2:?v338 reference directory}
K=${3:-$HOME/kernel-src/linux-6.18-gki-ref}
base=b1e96f99cc54fce82ed2e4f3ddc909e5e25fa5a3

mkdir -p "$B/src" "$B/tmp" "$B/pure_chk"
git -C "$K" archive "$base" | tar -C "$B/src" -xf -

hmos_base=("$PWD"/patches/{00-upstream-lts,10-xring-opt}/*.patch
           "$PWD"/patches/20-hmos/000[1-8]-*.patch)
xpm_patch="$PWD/patches/20-hmos/0009-dijun-xpm-sealed-verity-window.patch"
v338_patch="$V/patches/0001-cgroup-devices-kabi-zero-drift.patch"
test "${#hmos_base[@]}" = 18

sha256sum "${hmos_base[@]}" "$xpm_patch" "$v338_patch" \
    "$V/out/ikconfig.txt" "$V/out/Module.symvers" > "$B/inputs.sha256"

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

# Build combined 20-patch replay tree in $B/src
for patch in "${hmos_base[@]}" "$xpm_patch" "$v338_patch"; do
    echo "Applying ${patch##*/}"
    git -C "$B/src" apply --check "$patch" 2>/dev/null && git -C "$B/src" apply "$patch" \
        || patch -d "$B/src" -p1 < "$patch" >/dev/null
done
echo "COMBINED_20_PATCHES_OK"
