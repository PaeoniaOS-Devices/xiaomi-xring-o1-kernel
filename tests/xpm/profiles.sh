#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
set -euo pipefail
if [ -d "$HOME/uniohos-toolchains/llvm/bin" ]; then
    export PATH="$HOME/uniohos-toolchains/llvm/bin:$PATH"
fi
B=${1:?private output}
Q=${2:-}
export ARCH=arm64 LLVM=1 TMPDIR="$B/tmp"
jobs=$(nproc 2>/dev/null || echo 8)

for profile in on deny off; do
    case "$profile" in
        on)   opts=(-e DIJUN_XPM -e DIJUN_XPM_TEST) ;;
        deny) opts=(-e DIJUN_XPM -d DIJUN_XPM_TEST) ;;
        off)  opts=(-d DIJUN_XPM -d DIJUN_XPM_TEST) ;;
    esac
    "$B/src/scripts/config" --file "$B/q/.config" "${opts[@]}"
    make -C "$B/src" O="$B/q" olddefconfig
    make -C "$B/src" O="$B/q" -j"$jobs" Image > "$B/build-$profile.log" 2>&1
    cp "$B/q/.config" "$B/config-$profile"
    cp "$B/q/arch/arm64/boot/Image" "$B/Image-$profile"
    cp "$B/q/System.map" "$B/map-$profile"
    bash tests/xpm/run.sh "$B" "$Q" "$profile" "$B/Image-$profile"
done
