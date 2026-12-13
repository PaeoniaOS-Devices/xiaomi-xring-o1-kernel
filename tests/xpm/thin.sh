#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
set -euo pipefail

B=${1:?private output}
V=${2:?v338 archive}
export RUSTC=$HOME/uniohos-toolchains/rust191p3/1.91.1.p3/bin/rustc
export HOSTRUSTC=$RUSTC
export RUST_LIB_SRC=${RUSTC%/bin/rustc}/lib/rustlib/src/rust/library
export BINDGEN=/usr/bin/bindgen
export LIBCLANG_PATH=$HOME/uniohos-toolchains/llvm/lib
export PATH=${RUSTC%/*}:$LIBCLANG_PATH/../bin:$PATH
export TMPDIR=$B/tmp
export ARCH=arm64
export LLVM=1
jobs=$(nproc 2>/dev/null || echo 8)

unset KBUILD_GENDWARFKSYMS_STABLE || true
export KBUILD_FROZEN_SYMVERS=$B/target/Module.symvers
diff -u <(sort "$V/out/Module.symvers") <(sort "$KBUILD_FROZEN_SYMVERS")

out=$B/thin
mkdir -p "$out" "$B/tmp"
cp configs/6.18/ksym-whitelist-hmos-opt4.txt "$B/src/gki/aarch64/abi_dijun_hmos_opt4"
test -e "$B/src/protected_module_names_list" || touch "$B/src/protected_module_names_list"

cat "$V/out/ikconfig.txt" configs/6.18/fragments/hmos-xpm.config > "$out/.config"
make -C "$B/src" O="$out" LOCALVERSION="" olddefconfig

grep -qx CONFIG_DIJUN_XPM=y "$out/.config"
! grep -qx CONFIG_DIJUN_XPM_TEST=y "$out/.config" || exit 1
grep -qx CONFIG_LTO_CLANG_THIN=y "$out/.config"
grep -qx CONFIG_AUTOFDO_CLANG=y "$out/.config"
grep -qx CONFIG_CFI=y "$out/.config"
grep -qx CONFIG_SECURITY_SELINUX=y "$out/.config"
grep -qx CONFIG_HZ=250 "$out/.config"

diff -u "$V/out/ikconfig.txt" <(grep -vE '^(CONFIG_DIJUN_XPM=y|# CONFIG_DIJUN_XPM_TEST is not set)$' "$out/.config")
diff -u "$V/out/ikconfig.txt" "$out/.config" > "$B/config-thin.diff" || test $? = 1

make -C "$B/src" O="$out" LOCALVERSION="" -j"$jobs" \
    KCFLAGS=-fdebug-compilation-dir=. KAFLAGS=-fdebug-compilation-dir=. \
    KCPPFLAGS_COMPAT=-fdebug-compilation-dir=. \
    KRUSTFLAGS="--remap-path-prefix=$out=. --remap-path-prefix=$B/src=. --remap-path-prefix=$RUST_LIB_SRC=rustlib -Zremap-cwd-prefix=." \
    CLANG_AUTOFDO_PROFILE="$B/src/gki/aarch64/afdo/kernel.afdo" Image modules

KREL=$(cat "$out/include/config/kernel.release")
test "$KREL" = "6.18.32-4k"
diff -u <(sort "$V/out/Module.symvers") <(sort "$out/Module.symvers") > "$B/exports-thin.diff"
unset KBUILD_FROZEN_SYMVERS

bash tests/xpm/module.sh "$B" "$out"
echo "THIN_BUILD_OK rel=$KREL exports=$(wc -l < "$out/Module.symvers")"
