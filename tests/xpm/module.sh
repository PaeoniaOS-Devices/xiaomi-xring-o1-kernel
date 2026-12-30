#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
set -euo pipefail
unset PAHOLE_VERSION

B=${1:?output}
out=${2:?kernel object directory}
jobs=${JOBS:-$(nproc 2>/dev/null || echo 8)}
module="$out/companion"
CLANG_BIN=${CLANG_BIN:-${PAEONIA_LLVM_ROOT:-/opt/ohos-llvm}/bin}
PAHOLE_BIN=${PAHOLE:-$(command -v pahole 2>/dev/null || true)}
if [ -d "$CLANG_BIN" ]; then
    export PATH="$CLANG_BIN:$PATH"
fi
export TMPDIR="$B/tmp"

mkdir -p "$module" "$B/tmp"
cp kmod/dijun_hmos_xpm_codesign.{c,h} "$module/"
echo 'obj-m += dijun_hmos_xpm_codesign.o' > "$module/Kbuild"

make_extra=()
if [ -n "$PAHOLE_BIN" ]; then
    make_extra+=("PAHOLE=$PAHOLE_BIN")
fi

make -C "$B/src" ARCH=arm64 LLVM=1 O="$out" M="$module" LOCALVERSION="" "${make_extra[@]}" -j"$jobs" modules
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
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
if [ -z "${GKI_SDK_TOOLS:-}" ]; then
    for _cand in "$ROOT/.gki-sdk/gki_porting_sdk/tools" "$ROOT/../../PaeoniaOS/gki-sdk/gki_porting_sdk/tools" "$ROOT/../gki-sdk/gki_porting_sdk/tools"; do
        if [ -f "$_cand/kcfi-ko-gate.py" ]; then GKI_SDK_TOOLS="$_cand"; break; fi
    done
fi
python3 -B "${GKI_SDK_TOOLS:-$ROOT/.gki-sdk/gki_porting_sdk/tools}/kcfi-ko-gate.py" --ko "$ko" --vmlinux "$out/vmlinux"
