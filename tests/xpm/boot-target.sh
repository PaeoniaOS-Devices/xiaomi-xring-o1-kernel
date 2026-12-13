#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
set -euo pipefail
umask 077

B=${1:?private output}
Q=${2:-}
out=$B/${3:-thin}

sig_hash=$(sed -n 's/^CONFIG_MODULE_SIG_HASH="\([^"]*\)"/\1/p' "$out/.config" | head -n1)
sig_hash=${sig_hash:-sha1}
if [ ! -f "$out/certs/signing_key.x509" ]; then
    "$out/certs/extract-cert" "$out/certs/signing_key.pem" "$out/certs/signing_key.x509"
fi

export XPM_GUEST_MODULE=$out/companion/guest.ko
export XPM_OUT_DIR=$out
"$out/scripts/sign-file" "$sig_hash" "$out/certs/signing_key.pem" "$out/certs/signing_key.x509" \
    "$out/companion/dijun_hmos_xpm_codesign.ko" "$XPM_GUEST_MODULE"
bash tests/xpm/run.sh "$B" "$Q" deny "$out/arch/arm64/boot/Image"
