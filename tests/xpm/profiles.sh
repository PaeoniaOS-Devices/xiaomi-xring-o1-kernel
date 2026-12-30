#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
set -euo pipefail
unset PAHOLE_VERSION

CLANG_BIN=${CLANG_BIN:-${PAEONIA_LLVM_ROOT:-/opt/ohos-llvm}/bin}
PAHOLE_BIN=${PAHOLE:-$(command -v pahole 2>/dev/null || true)}
if [ -d "$CLANG_BIN" ]; then
    export PATH="$CLANG_BIN:$PATH"
fi
B=${1:?private output}
Q=${2:-}
export ARCH=arm64 LLVM=1 TMPDIR="$B/tmp"
jobs=${JOBS:-$(nproc 2>/dev/null || echo 8)}
make_extra=()
if [ -n "$PAHOLE_BIN" ]; then
    make_extra+=("PAHOLE=$PAHOLE_BIN")
fi

for profile in on deny off; do
    case "$profile" in
        on)   opts=(-e DIJUN_XPM -e DIJUN_XPM_TEST) ;;
        deny) opts=(-e DIJUN_XPM -d DIJUN_XPM_TEST) ;;
        off)  opts=(-d DIJUN_XPM -d DIJUN_XPM_TEST) ;;
    esac
    "$B/src/scripts/config" --file "$B/q/.config" "${opts[@]}"
    make -C "$B/src" O="$B/q" "${make_extra[@]}" olddefconfig
    make -C "$B/src" O="$B/q" "${make_extra[@]}" -j"$jobs" Image > "$B/build-$profile.log" 2>&1
    cp "$B/q/.config" "$B/config-$profile"
    cp "$B/q/arch/arm64/boot/Image" "$B/Image-$profile"
    cp "$B/q/System.map" "$B/map-$profile"
    bash tests/xpm/run.sh "$B" "$Q" "$profile" "$B/Image-$profile"
done
