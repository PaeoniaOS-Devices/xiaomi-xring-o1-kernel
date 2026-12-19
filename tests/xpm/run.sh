#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
set -euo pipefail
umask 077

B=${1:?private output}
Q=${2:-}
if [[ -z "$Q" ]]; then
    Q=$(command -v qemu-system-aarch64 2>/dev/null || printf '%s' "$HOME/.cache/paeonia-tmp/qemu/bin/qemu-system-aarch64")
fi
[ -x "$Q" ] || { echo "qemu-system-aarch64 not executable: $Q" >&2; exit 2; }

profile=${3:-on}
kernel=${4:-$B/q/arch/arm64/boot/Image}
t=$(realpath tests/xpm)
export TMPDIR="$B/tmp"
mkdir -p "$TMPDIR"

run=$(mktemp -d "$B/$profile.XXXXXX")
echo "$run"
cd "$run"
mkdir -p root/{dev,mnt,proc}
cd root
case "$profile" in
on)
    aarch64-linux-gnu-gcc -static -pthread -O2 "$t/init.c" -o init
    aarch64-linux-gnu-as "$t/answer.S" -o ../answer.o
    aarch64-linux-gnu-ld -s -z max-page-size=4096 -T "$t/answer.ld" ../answer.o -o owned.elf
    aarch64-linux-gnu-readelf -l owned.elf > ../segments
    python3 -B "$t/fixture.py"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout ../key -out ../cert -days 1 \
        -subj /CN=QEMU-XPM-173 -sha256 2>../openssl.log
    openssl x509 -in ../cert -outform der -out cert.der
    for kind in hap elf; do
        openssl cms -sign -binary -nocerts -noattr -md sha256 -signer ../cert -inkey ../key \
            -in "$kind.formatted" -outform DER -out "$kind.der"
    done
    unlink ../key
    ;;
prod|enforcing)
    if [[ "$profile" == "enforcing" ]]; then
        [ -r "${XPM_SELINUX_POLICY:-}" ] || { echo "XPM_SELINUX_POLICY required for enforcing profile" >&2; exit 2; }
        aarch64-linux-gnu-gcc -static -O2 "$t/enforcing_init.c" -o init
        cp "$XPM_SELINUX_POLICY" policy.31
        if [[ "${XPM_SELINUX_MODE:-retail}" == "dev" ]]; then
            touch dev_policy
        fi
    else
        aarch64-linux-gnu-gcc -static -O2 "$t/prod_init.c" -o init
    fi
    aarch64-linux-gnu-as "$t/answer.S" -o ../answer.o
    aarch64-linux-gnu-ld -s -z max-page-size=4096 -T "$t/answer.ld" ../answer.o -o owned.elf
    python3 -B "$t/prod_fixture.py"
    truncate -s 4M ext4.img
    mkfs.ext4 -q -b 4096 -O verity ext4.img
    if command -v mkfs.erofs >/dev/null 2>&1; then
        mkdir -p ../erofs_src
        chmod 0755 ../erofs_src
        python3 -B -c 'import pathlib; pathlib.Path("../erofs_src/sys_settings.hap").write_bytes(b"SYSEROFS" + b"\x55"*(8192-8))'
        chmod 0644 ../erofs_src/sys_settings.hap
        mkfs.erofs -b 4096 erofs.img ../erofs_src >/dev/null 2>&1
    fi
    if [[ -n ${XPM_GUEST_MODULE:-} ]]; then
        cp "$XPM_GUEST_MODULE" companion.ko
    fi
    if [[ -n ${XPM_REAL_STOCK_DIR:-} && -d "$XPM_REAL_STOCK_DIR" ]]; then
        for f in huawei_g2.der ohos_root.der stock_app.so stock_app.so.p7; do
            if [[ -f "$XPM_REAL_STOCK_DIR/$f" ]]; then
                cp "$XPM_REAL_STOCK_DIR/$f" "$f"
            fi
        done
    fi
    ;;
off|deny)
    aarch64-linux-gnu-gcc -static -pthread -O2 "$t/init.c" -o init
    touch "$profile"
    if [[ -n ${XPM_GUEST_MODULE:-} ]]; then
        cp "$XPM_GUEST_MODULE" companion.ko
    fi
    ;;
*)
    exit 2
    ;;
esac

find . -print0 | cpio -o --null -H newc > ../initramfs 2>/dev/null
cd ..
if [[ -n ${XPM_GUEST_MODULE:-} ]]; then
    echo 'nod /dev/console 600 0 0 c 5 1' > console.list
    gen_cpio=${XPM_OUT_DIR:-$B/target}/usr/gen_init_cpio
    if [[ ! -x "$gen_cpio" ]]; then
        gen_cpio=$B/target/usr/gen_init_cpio
    fi
    "$gen_cpio" console.list >> initramfs
fi

truncate -s 64M volume
mkfs.ext4 -q -b 4096 -O verity volume
sha256sum "$kernel" initramfs volume > inputs.sha256

qdir=$(dirname "$Q")
qshare="$qdir/../usr/share/qemu"
qemu_args=(
    -machine virt -cpu max -smp 2 -m 512M
    -nodefaults -display none -monitor none -nic none
    -serial "file:$run/serial.log" -no-reboot
    -kernel "$kernel" -initrd initramfs
    -drive "file=volume,if=none,id=d,format=raw"
    -device virtio-blk-device,drive=d
    -append 'console=ttyAMA0 earlycon=pl011,0x9000000 panic=1 rdinit=/init'
)
if [[ -d "$qshare" ]]; then
    qemu_args=(-L "$qshare" "${qemu_args[@]}")
fi

LD_LIBRARY_PATH="$qdir${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    timeout 90 "$Q" "${qemu_args[@]}" > "$run/qemu.log" 2>&1

grep -E 'PASS|FAIL' serial.log
grep -q "XPM ${profile^^} PASS" serial.log
! grep -Eq 'FAIL|BUG:|WARNING:|Oops|CFI failure|Kernel panic' serial.log
if [[ "$profile" == "enforcing" ]]; then
    grep -q '=== ENFORCING_ACTIVE ' serial.log
    grep -q '=== BEGIN_EXPECTED_NEGATIVE_SH ===' serial.log
    grep -q '=== END_EXPECTED_NEGATIVE_SH ===' serial.log
    # Strictly assert ZERO unexpected avc: denied across all Enforcing=1 positive stages
    # (excluding standard execve AT_SECURE informational noatsecure and the fenced sh negative block).
    unexpected_avc=$(awk '
        /=== ENFORCING_ACTIVE /{active=1; next}
        /=== BEGIN_EXPECTED_NEGATIVE_SH ===/{in_neg=1; next}
        /=== END_EXPECTED_NEGATIVE_SH ===/{in_neg=0; next}
        active && !in_neg && /avc: *denied/ && !/\{ noatsecure \}/
    ' serial.log)
    if [[ -n "$unexpected_avc" ]]; then
        echo "UNEXPECTED ENFORCING AVC:" >&2
        echo "$unexpected_avc" >&2
        exit 1
    fi
    if [[ "${XPM_SELINUX_MODE:-retail}" == "retail" ]]; then
        grep -Eq 'avc: *denied.*scontext=u:r:sh:s0.*tcontext=u:object_r:dev_xpm:s0' serial.log
    fi
    echo "PASS zero unexpected Enforcing=1 AVC across all .130 positive domains"
fi
