[English](README.md) | **简体中文**

# 内核适配补丁栈（`patches/`）

`patches/` 目录下全部 **35** 个 `.patch` 文件均面向 Linux 6.18 内核源码树，整体统一遵循 **`GPL-2.0-only`** 开源协议（详见仓库根目录 [`LICENSE`](../LICENSE)、[`COPYING`](../COPYING)、[`LICENSES/preferred/GPL-2.0`](../LICENSES/preferred/GPL-2.0) 与 [`NOTICE`](../NOTICE)）。

> **补丁完整性红线**：严禁直接向 `.patch` 文件的 diff hunk 内插入许可注释或手工改动 hunk 行数计数，以免破坏上下文偏移、`git apply` 校验及补丁校验和。全部补丁集的许可声明与第三方归属统一记录在本文档及根目录 [`NOTICE`](../NOTICE) 中。

## 1. 补丁目录总览（共 35 个补丁）

| 子目录 | 数量 | 子目录文档 |
| :--- | ---: | :--- |
| `00-upstream-lts/` | 1 | [`README.zh-CN.md`](00-upstream-lts/README.zh-CN.md) |
| `10-xring-opt/` | 12 | [`README.zh-CN.md`](10-xring-opt/README.zh-CN.md) |
| `20-hmos/` | 9 | [`README.zh-CN.md`](20-hmos/README.zh-CN.md) |
| `30-lts-61867/` | 13 | ``README.zh-CN.md`` |

- **`00-upstream-lts/`**：`6.18.32 -> 6.18.65` 主线 KMI 安全回移参考补丁（`0001-upstream-6.18.33-to-6.18.65-kmi-safe-backports.patch`，78 文件 / 202 hunks）。
- **`10-xring-opt/`**：`XRING O1` 平台优化、KMI-5 零漂移垫片、BBG/wakelock 护栏、ThinLTO 与 `LZ4P` 加速补丁（`0001`..`0012`）。
- **`20-hmos/`**：OpenHarmony / HarmonyOS 内核兼容补丁（`0001`..`0009`：IPC API v2、F2FS HMFS ioctl 兼容、fscrypt sysctl、SELinux 安全类、关机闹钟、proc 调度/XPM 钩子、exec 栈预扩与 XPM 封闭窗口）。
- **`30-lts-61867/`**：面向 `Linux 6.18.67-4k` LTS（`KMI_GENERATION=6`）的变基与拆分补丁（`0001`..`0013`），配合 22 补丁有序清单 [`configs/6.18/baselines/6.18-lts-hmos.patches`](../configs/6.18/baselines/6.18-lts-hmos.patches) 使用。

### 补丁载荷内含第三方版权与 SPDX 声明（共 14/35 份补丁新增带 SPDX 文件）

- **`GPL-2.0-or-later` 新增文件**：
  - `10-xring-opt/0004-crypto-zram-xring-arm64-lz4p-and-mthp-batch.patch`（L210、L349）与 `30-lts-61867/0004-zram-lz4p-61867-zcomp-cstrm-dstrm-shared.patch`（L69、L309）新增 `drivers/block/zram/backend_lz4p.c` 与 `drivers/block/zram/backend_lz4p.h`，均声明 `SPDX-License-Identifier: GPL-2.0-or-later`。
  - `10-xring-opt/0005-lz4p-ultra-v331-x925-and-erofs-accel.patch` 修改的目标文件上下文含 `GPL-2.0-or-later`（`drivers/block/zram/backend_lz4p.c`，L6）与 `GPL-2.0-only`（`lib/lz4p/lz4p_encode.S`，L1153）。
- **`GPL-2.0-only` 新增文件与第三方版权**：
  - `10-xring-opt/0004-crypto-zram-xring-arm64-lz4p-and-mthp-batch.patch`（10 文件）与 `30-lts-61867/0003-crypto-lib-lz4p-ultra-v331-core.patch`（10 文件）新增的 `GPL-2.0-only` 文件包含 `Copyright (C) 2024, X-Ring technologies Inc., All rights reserved.` 及上游 LZ4 版权声明（`Copyright (C) 2011 - 2016, Yann Collet.`，由 `Sven Schmidt` 适配至 Linux 内核，`GPL-2.0-only`）。
- **`GPL-2.0` 新增文件（11 份补丁，共 19 个文件）**：
  - `10-xring-opt/0002`（3 文件）、`20-hmos/0001`（2 文件）、`20-hmos/0002`（1 文件）、`20-hmos/0003`（1 文件）、`20-hmos/0005`（1 文件）、`20-hmos/0006`（1 文件）、`20-hmos/0009`（2 文件）、`30-lts-61867/0002`（3 文件）、`30-lts-61867/0008`（2 文件）、`30-lts-61867/0009`（1 文件）与 `30-lts-61867/0011`（2 文件）新增内核文件均声明 `SPDX-License-Identifier: GPL-2.0`。
- **组合分发协议**：合入 Linux 6.18 内核适配树后，整体分发仍遵循 `GPL-2.0-only`。
- `20-hmos/0001-dijun-hmos-ipc-readonly-typed-api-v2.patch` 与 `30-lts-61867/0008-dijun-hmos-ipc-readonly-typed-api-v2-61867-rebase.patch` 致谢了上游 `AnyHarmonyOSNext` 6.6 适配草案。

## 2. 全部 35 个补丁清单

- `patches/00-upstream-lts/`：
  - `0001-upstream-6.18.33-to-6.18.65-kmi-safe-backports.patch`
- `patches/10-xring-opt/`：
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
- `patches/20-hmos/`：
  - `0001-dijun-hmos-ipc-readonly-typed-api-v2.patch`
  - `0002-f2fs-flexible-ssr-and-hmfs-ioctl-compat.patch`
  - `0003-fs-crypto-drop-encrypt-dentry-sysctl.patch`
  - `0004-selinux-add-hmos-15-native-security-classes.patch`
  - `0005-time-support-hmos-clock-poweroff-alarm-12.patch`
  - `0006-proc-hmos-sched-qos-rtg-ctrl-hooks.patch`
  - `0007-proc-hmos-xpm-region-safe-zero-hook.patch`
  - `0008-exec-pre-expand-64bit-stack-with-fallback.patch`
  - `0009-dijun-xpm-sealed-verity-window.patch`
- `patches/30-lts-61867/`：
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

## 3. 校验与应用方式

在应用到目标 Linux 6.18 源码树前，请先执行只读预检：

```bash
# 按 6.18-lts-hmos 有序清单逐项执行 git apply --check
while IFS= read -r pf; do
  case "$pf" in ""|\#*) continue ;; esac
  git -C <kernel-src> apply --check "$PWD/$pf" || exit 1
done < configs/6.18/baselines/6.18-lts-hmos.patches

# 或使用仓库自带的 fail-closed 级联补丁校验入口
KERNEL_AUDIT_SRC=<kernel-src> KERNEL_AUDIT_REF=<commit> \
  bash scripts/verify.sh --baseline 6.18-lts-hmos

# 独立仓库合规与补丁头检查（含零二进制与 DCO 检查）
bash scripts/audit-public-ready.sh --check-history
```

请勿将 KMI-5 专用垫片补丁（`00-upstream-lts`、`10-xring-opt/0001`、`0004`、`0005`、`0009`、`0011`、`0012`）混入 `6.18-lts-hmos`（KMI-6）清单。
