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
export KBUILD_GENDWARFKSYMS_STABLE=1
export ARCH=arm64
export LLVM=1
jobs=$(nproc 2>/dev/null || echo 8)

mkdir -p "$B/target" "$B/tmp"
cp configs/6.18/ksym-whitelist-hmos-opt4.txt "$B/src/gki/aarch64/abi_dijun_hmos_opt4"
test -e "$B/src/protected_module_names_list" || touch "$B/src/protected_module_names_list"

cat "$V/out/ikconfig.txt" configs/6.18/fragments/hmos-xpm.config > "$B/target/.config"
"$B/src/scripts/config" --file "$B/target/.config" \
    -d GENKSYMS -e GENDWARFKSYMS -d LTO_CLANG_THIN -e LTO_NONE -d AUTOFDO_CLANG
make -C "$B/src" O="$B/target" LOCALVERSION="" olddefconfig

diff -u "$V/out/ikconfig.txt" "$B/target/.config" > "$B/config.diff" || test $? = 1
grep -qx CONFIG_DIJUN_XPM=y "$B/target/.config"
! grep -qx CONFIG_DIJUN_XPM_TEST=y "$B/target/.config" || exit 1
grep -qx CONFIG_HZ=250 "$B/target/.config"

make -C "$B/src" O="$B/target" LOCALVERSION="" -j"$jobs" \
    mm/dijun_xpm.o mm/mmap.o mm/vma.o mm/mprotect.o mm/madvise.o fs/proc/base.o fs/verity/open.o
make -C "$B/src" O="$B/target" LOCALVERSION="" -j"$jobs" Image modules

KREL=$(cat "$B/target/include/config/kernel.release")
test "$KREL" = "6.18.32-4k"
diff -u <(sort "$V/out/Module.symvers") <(sort "$B/target/Module.symvers") > "$B/exports-pass1.diff"
echo "PASS1_TARGET_OK rel=$KREL exports=$(wc -l < "$B/target/Module.symvers")"
