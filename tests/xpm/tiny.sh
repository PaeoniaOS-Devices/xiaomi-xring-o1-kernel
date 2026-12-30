#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
set -euo pipefail
unset PAHOLE_VERSION

CLANG_BIN=${CLANG_BIN:-${PAEONIA_LLVM_ROOT:-/opt/ohos-llvm}/bin}
PAHOLE_BIN=${PAHOLE:-$(command -v pahole 2>/dev/null || true)}
if [ -d "$CLANG_BIN" ]; then
    export PATH="$CLANG_BIN:$PATH"
fi
cd "$1"
export ARCH=arm64 LLVM=1
out=$2
jobs=${3:-$(nproc 2>/dev/null || echo 8)}
make_extra=()
if [ -n "$PAHOLE_BIN" ]; then
    make_extra+=("PAHOLE=$PAHOLE_BIN")
fi

mkdir -p "$out"
make O="$out" "${make_extra[@]}" tinyconfig
for opt in COREDUMP PRINTK BUG MULTIUSER POSIX_TIMERS FUTEX SHMEM TMPFS PROC_FS SYSFS FILE_LOCKING  BINFMT_ELF BINFMT_SCRIPT BLK_DEV_INITRD RD_GZIP TTY SERIAL_AMBA_PL011 SERIAL_AMBA_PL011_CONSOLE  DEVTMPFS BLOCK NET UNIX PCI VIRTIO_MENU VIRTIO_MMIO VIRTIO_BLK BLK_DEV EXT4_FS  FS_VERITY FS_VERITY_BUILTIN_SIGNATURES KEYS ASYMMETRIC_KEY_TYPE ASYMMETRIC_PUBLIC_KEY_SUBTYPE  X509_CERTIFICATE_PARSER PKCS7_MESSAGE_PARSER CRYPTO_RSA CRYPTO_ECDSA CRYPTO_SHA256 CRYPTO_SHA512  KALLSYMS DEBUG_KERNEL EXPERT ADVISE_SYSCALLS SMP DIJUN_XPM DIJUN_XPM_TEST; do
 scripts/config --file "$out/.config" -e "$opt"
done
make O="$out" "${make_extra[@]}" olddefconfig
make O="$out" "${make_extra[@]}" -j"$jobs" Image
