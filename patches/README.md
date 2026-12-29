**English** | [简体中文](README.zh-CN.md)

# Kernel Adaptation Patch Stack (`patches/`)

All **35** `.patch` files under `patches/` target the Linux 6.18 kernel tree and are licensed collectively under **`GPL-2.0-only`** (see repository root [`LICENSE`](../LICENSE), [`COPYING`](../COPYING), [`LICENSES/preferred/GPL-2.0`](../LICENSES/preferred/GPL-2.0), and [`NOTICE`](../NOTICE)).

> **Patch Integrity Rule**: Do **not** insert license comments or SPDX headers directly inside `.patch` diff hunks or modify hunk line counts manually. Doing so corrupts unified diff offsets and breaks `git apply` validation and patch checksums. License governance and third-party attributions for all patch sets are declared here and in [`NOTICE`](../NOTICE).

## 1. Patch Set Inventory (35 Patches Total)

| Directory | Count | Subdir Docs |
| :--- | ---: | :--- |
| `00-upstream-lts/` | 1 | [`README.md`](00-upstream-lts/README.md) |
| `10-xring-opt/` | 12 | [`README.md`](10-xring-opt/README.md) |
| `20-hmos/` | 9 | [`README.md`](20-hmos/README.md) |
| `30-lts-61867/` | 13 | [`README.md`](30-lts-61867/README.md) |

- **`00-upstream-lts/`**: `6.18.32 -> 6.18.65` KMI-safe mainline LTS backport reference (`0001-upstream-6.18.33-to-6.18.65-kmi-safe-backports.patch`, 78 files / 202 hunks).
- **`10-xring-opt/`**: `XRING O1` platform optimization, KMI-5 shims, BBG/wakelock guards, ThinLTO, and `LZ4P` acceleration (`0001`..`0012`).
- **`20-hmos/`**: OpenHarmony / HarmonyOS kernel compatibility patches (`0001`..`0009`: IPC API v2, F2FS HMFS ioctl compat, fscrypt sysctl, SELinux classes, poweroff alarm, proc sched/xpm hooks, exec stack, XPM sealed window).
- **`30-lts-61867/`**: Rebased/split patches for `Linux 6.18.67-4k` LTS (`KMI_GENERATION=6`, `0001`..`0013`) paired with [`configs/6.18/baselines/6.18-lts-hmos.patches`](../configs/6.18/baselines/6.18-lts-hmos.patches) (22-patch ordered manifest).

### Third-Party Notices & Payload SPDX Declarations (14 of 35 Patches Add Files with SPDX)

- **`GPL-2.0-or-later` new files**:
  - `10-xring-opt/0004-crypto-zram-xring-arm64-lz4p-and-mthp-batch.patch` (L210, L349) and `30-lts-61867/0004-zram-lz4p-61867-zcomp-cstrm-dstrm-shared.patch` (L69, L309) add `drivers/block/zram/backend_lz4p.c` and `drivers/block/zram/backend_lz4p.h` declaring `SPDX-License-Identifier: GPL-2.0-or-later`.
  - `10-xring-opt/0005-lz4p-ultra-v331-x925-and-erofs-accel.patch` modifies existing files whose diff context carries `GPL-2.0-or-later` (`drivers/block/zram/backend_lz4p.c`, L6) and `GPL-2.0-only` (`lib/lz4p/lz4p_encode.S`, L1153).
- **`GPL-2.0-only` new files & third-party copyrights**:
  - `10-xring-opt/0004-crypto-zram-xring-arm64-lz4p-and-mthp-batch.patch` (10 files) and `30-lts-61867/0003-crypto-lib-lz4p-ultra-v331-core.patch` (10 files) add `GPL-2.0-only` files bearing `Copyright (C) 2024, X-Ring technologies Inc., All rights reserved.` and upstream LZ4 notices (`Copyright (C) 2011 - 2016, Yann Collet.`, adapted for Linux by `Sven Schmidt`, `GPL-2.0-only`).
- **`GPL-2.0` new files (11 patches, 19 files total)**:
  - `10-xring-opt/0002` (3 files), `20-hmos/0001` (2 files), `20-hmos/0002` (1 file), `20-hmos/0003` (1 file), `20-hmos/0005` (1 file), `20-hmos/0006` (1 file), `20-hmos/0009` (2 files), `30-lts-61867/0002` (3 files), `30-lts-61867/0008` (2 files), `30-lts-61867/0009` (1 file), and `30-lts-61867/0011` (2 files) introduce new kernel files declaring `SPDX-License-Identifier: GPL-2.0`.
- **Combined distribution**: When applied to the Linux 6.18 kernel tree, the combined adaptation stack is governed by `GPL-2.0-only`.
- `20-hmos/0001-dijun-hmos-ipc-readonly-typed-api-v2.patch` and `30-lts-61867/0008-dijun-hmos-ipc-readonly-typed-api-v2-61867-rebase.patch` acknowledge the upstream `AnyHarmonyOSNext` 6.6 adaptation draft.

## 2. Complete Patch Listing (35 Files)

- `patches/00-upstream-lts/`:
  - `0001-upstream-6.18.33-to-6.18.65-kmi-safe-backports.patch`
- `patches/10-xring-opt/`:
  - `0001-opt4-mptcp-kabi-zero-drift.patch`
  - `0002-xring-bbg-and-wakelock-guards.patch`
  - `0003-arm64-armv92a-and-two-pass-thinlto-kabi.patch`
  - `0004-crypto-zram-xring-arm64-lz4p-and-mthp-batch.patch`
  - `0005-lz4p-ultra-v331-x925-and-erofs-accel.patch`
  - `0006-bbg-lock-by-stable-sdev-lun.patch`
  - `0007-wakelock-blocker-fix-clamp-shrink.patch`
  - `0008-arm64-bbml2-errata-safe-allowlist-and-rodata-noalias.patch`
  - `0009-docker-podman-net-sysvipc-kabi-fused-with-mptcp.patch`
  - `0010-bluetooth-hci-sync-cache-conn-params-count-for-ubsan.patch`
  - `0011-cfg80211-aosp-6.18.32-os4-probe-client-crc-and-ubsan-fix.patch`
  - `0012-cgroup-devices-kabi-zero-drift.patch`
- `patches/20-hmos/`:
  - `0001-dijun-hmos-ipc-readonly-typed-api-v2.patch`
  - `0002-f2fs-flexible-ssr-and-hmfs-ioctl-compat.patch`
  - `0003-fs-crypto-drop-encrypt-dentry-sysctl.patch`
  - `0004-selinux-add-hmos-15-native-security-classes.patch`
  - `0005-time-support-hmos-clock-poweroff-alarm-12.patch`
  - `0006-proc-hmos-sched-qos-rtg-ctrl-hooks.patch`
  - `0007-proc-hmos-xpm-region-safe-zero-hook.patch`
  - `0008-exec-pre-expand-64bit-stack-with-fallback.patch`
  - `0009-dijun-xpm-sealed-verity-window.patch`
- `patches/30-lts-61867/`:
  - `0001-blk-mq-quiesce-joining-queue-976624ef4362-clean-kmi6.patch`
  - `0002-xring-bbg-and-wakelock-guards-61867-rebase.patch`
  - `0003-crypto-lib-lz4p-ultra-v331-core.patch`
  - `0004-zram-lz4p-61867-zcomp-cstrm-dstrm-shared.patch`
  - `0005-erofs-decompressor-lz4p-and-underflow-guard.patch`
  - `0006-arm64-bbml2-errata-safe-allowlist-and-rodata-noalias-61867-rebase.patch`
  - `0007-cfg80211-nl80211-ubsan-only-61867-kmi6.patch`
  - `0008-dijun-hmos-ipc-readonly-typed-api-v2-61867-rebase.patch`
  - `0009-f2fs-flexible-ssr-and-hmfs-ioctl-compat-61867-rebase.patch`
  - `0010-exec-pre-expand-64bit-stack-with-fallback-61867-rebase.patch`
  - `0011-dijun-xpm-sealed-verity-window-61867-rebase.patch`
  - `0012-ipc-export-init-and-put-ipc-ns-for-rust-binder-kmi6.patch`
  - `0013-kbuild-gen-btf-skip-empty-rust-excluded-module-btf-61867.patch`

## 3. Validation & Application

Run dry-run validation against the exact matching Linux 6.18 source checkout before applying:

```bash
# Validate every patch against a matching kernel tree (replace <kernel-src> and <manifest>)
while IFS= read -r pf; do
  case "$pf" in ""|\#*) continue ;; esac
  git -C <kernel-src> apply --check "$PWD/$pf" || exit 1
done < configs/6.18/baselines/6.18-lts-hmos.patches

# Or run the repository fail-closed cascade verifier
KERNEL_AUDIT_SRC=<kernel-src> KERNEL_AUDIT_REF=<commit> \
  bash scripts/verify.sh --baseline 6.18-lts-hmos

# Standalone repository audit (checks patch headers, SPDX, zero binaries, DCO)
bash scripts/audit-public-ready.sh --check-history
```

Do not mix KMI-5 shims (`00-upstream-lts`, `10-xring-opt/0001`, `0004`, `0005`, `0009`, `0011`, `0012`) into the `6.18-lts-hmos` (KMI-6) manifest.
