#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
set -euo pipefail
if [ -d "$HOME/uniohos-toolchains/llvm/bin" ]; then
    export PATH="$HOME/uniohos-toolchains/llvm/bin:$PATH"
fi
cd "$1"
export ARCH=arm64 LLVM=1
out=$2
jobs=${3:-$(nproc 2>/dev/null || echo 8)}
mkdir -p "$out"
make O="$out" tinyconfig
for opt in COREDUMP PRINTK BUG MULTIUSER POSIX_TIMERS FUTEX SHMEM TMPFS PROC_FS SYSFS FILE_LOCKING \
 BINFMT_ELF BINFMT_SCRIPT BLK_DEV_INITRD RD_GZIP TTY SERIAL_AMBA_PL011 SERIAL_AMBA_PL011_CONSOLE \
 DEVTMPFS BLOCK NET UNIX PCI VIRTIO_MENU VIRTIO_MMIO VIRTIO_BLK BLK_DEV EXT4_FS \
 FS_VERITY FS_VERITY_BUILTIN_SIGNATURES KEYS ASYMMETRIC_KEY_TYPE ASYMMETRIC_PUBLIC_KEY_SUBTYPE \
 X509_CERTIFICATE_PARSER PKCS7_MESSAGE_PARSER CRYPTO_RSA CRYPTO_SHA256 \
 KALLSYMS DEBUG_KERNEL EXPERT ADVISE_SYSCALLS SMP DIJUN_XPM DIJUN_XPM_TEST; do
 scripts/config --file "$out/.config" -e "$opt"
done
make O="$out" olddefconfig
make O="$out" -j"$jobs" Image
