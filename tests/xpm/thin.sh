#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
set -euo pipefail
unset PAHOLE_VERSION

B=${1:?private output}
V=${2:?v338 archive}
export RUSTC=${RUSTC:-$HOME/ohos-toolchains/rust191p3/1.91.1.p3/bin/rustc}
export HOSTRUSTC=${HOSTRUSTC:-$RUSTC}
export RUST_LIB_SRC=${RUST_LIB_SRC:-${RUSTC%/bin/rustc}/lib/rustlib/src/rust/library}
export BINDGEN=${BINDGEN:-/usr/bin/bindgen}
CLANG_BIN=${CLANG_BIN:-${PAEONIA_LLVM_ROOT:-/opt/ohos-llvm}/bin}
export LIBCLANG_PATH=${LIBCLANG_PATH:-${CLANG_BIN%/bin}/lib}
export PATH=${RUSTC%/*}:$CLANG_BIN:$PATH
export TMPDIR=$B/tmp
export ARCH=arm64
export LLVM=1
PAHOLE_BIN=${PAHOLE:-$(command -v pahole 2>/dev/null || true)}
KSYM_WHITELIST=${KSYM_WHITELIST:-configs/6.18/ksym-whitelist-hmos-opt4.txt}
EXPECTED_KREL=${EXPECTED_KREL:-6.18.32-4k}
XPM_FRAGMENT=${XPM_FRAGMENT:-configs/6.18/fragments/hmos-xpm.config}
LOCALVER=${LOCALVERSION:-}
jobs=${JOBS:-$(nproc 2>/dev/null || echo 8)}

make_extra=()
if [ -n "$PAHOLE_BIN" ]; then
    make_extra+=("PAHOLE=$PAHOLE_BIN")
fi

unset KBUILD_GENDWARFKSYMS_STABLE || true
export KBUILD_FROZEN_SYMVERS=$B/target/Module.symvers
diff -u <(sort "$V/out/Module.symvers") <(sort "$KBUILD_FROZEN_SYMVERS")

out=$B/thin
mkdir -p "$out" "$B/tmp"
cp "$KSYM_WHITELIST" "$B/src/gki/aarch64/abi_dijun_hmos_opt4"
test -e "$B/src/protected_module_names_list" || touch "$B/src/protected_module_names_list"

cat "$V/out/ikconfig.txt" "$XPM_FRAGMENT" > "$out/.config"
make -C "$B/src" O="$out" LOCALVERSION="$LOCALVER" "${make_extra[@]}" olddefconfig

grep -qx CONFIG_DIJUN_XPM=y "$out/.config"
grep -qx CONFIG_CRYPTO_ECDSA=y "$out/.config"
! grep -qx CONFIG_DIJUN_XPM_TEST=y "$out/.config" || exit 1
grep -qx CONFIG_LTO_CLANG_THIN=y "$out/.config"
grep -qx CONFIG_AUTOFDO_CLANG=y "$out/.config"
grep -qx CONFIG_CFI=y "$out/.config"
grep -qx CONFIG_SECURITY_SELINUX=y "$out/.config"
grep -qx CONFIG_HZ=250 "$out/.config"

diff -u <(grep -vE '^# CONFIG_CRYPTO_ECDSA is not set$' "$V/out/ikconfig.txt") \
    <(grep -vE '^(CONFIG_CRYPTO_ECDSA=y|CONFIG_DIJUN_XPM=y|# CONFIG_DIJUN_XPM_TEST is not set)$' "$out/.config")
diff -u "$V/out/ikconfig.txt" "$out/.config" > "$B/config-thin.diff" || test $? = 1

make -C "$B/src" O="$out" LOCALVERSION="$LOCALVER" "${make_extra[@]}" -j"$jobs"     KCFLAGS=-fdebug-compilation-dir=. KAFLAGS=-fdebug-compilation-dir=.     KCPPFLAGS_COMPAT=-fdebug-compilation-dir=.     KRUSTFLAGS="--remap-path-prefix=$out=. --remap-path-prefix=$B/src=. --remap-path-prefix=$RUST_LIB_SRC=rustlib -Zremap-cwd-prefix=."     CLANG_AUTOFDO_PROFILE="$B/src/gki/aarch64/afdo/kernel.afdo" Image modules

KREL=$(cat "$out/include/config/kernel.release")
test "$KREL" = "$EXPECTED_KREL"
diff -u <(sort "$V/out/Module.symvers") <(sort "$out/Module.symvers") > "$B/exports-thin.diff"
unset KBUILD_FROZEN_SYMVERS

bash tests/xpm/module.sh "$B" "$out"
echo "THIN_BUILD_OK rel=$KREL exports=$(wc -l < "$out/Module.symvers")"
