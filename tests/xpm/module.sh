#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
set -euo pipefail

B=${1:?output}
out=${2:?kernel object directory}
jobs=$(nproc 2>/dev/null || echo 8)
module="$out/companion"
export PATH="$HOME/uniohos-toolchains/llvm/bin:$PATH"
export TMPDIR="$B/tmp"

mkdir -p "$module" "$B/tmp"
cp kmod/dijun_hmos_xpm_codesign.{c,h} "$module/"
echo 'obj-m += dijun_hmos_xpm_codesign.o' > "$module/Kbuild"

make -C "$B/src" ARCH=arm64 LLVM=1 O="$out" M="$module" LOCALVERSION="" -j"$jobs" modules
ko=$module/dijun_hmos_xpm_codesign.ko
modinfo "$ko" | grep -E '^version:|^vermagic:'
modprobe --show-modversions "$ko" > "$module/imports"
awk 'NR==FNR {crc[$2]=$1; next} crc[$2]!=$1 {print "bad CRC", $2; fail=1}
     END {exit fail || !FNR}' "$out/Module.symvers" "$module/imports"
wc -l "$module/imports"
llvm-nm -u "$ko" > "$module/undefined"
if grep -qx CONFIG_DIJUN_XPM=y "$out/.config"; then
    ! grep -Eq ' (register_sysctl_sz|__register_sysctl_table)$' "$module/undefined" || exit 1
    strings "$ko" | grep -F 'built-in XPM' > "$module/role"
fi
python3 -B tools/kcfi-ko-gate.py --ko "$ko" --vmlinux "$out/vmlinux"
