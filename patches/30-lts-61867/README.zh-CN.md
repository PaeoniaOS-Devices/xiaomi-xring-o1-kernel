[English](README.md) | **简体中文**

# Linux 6.18.67 LTS (`android17-6.18-lts` / KMI=6) 专属适配补丁栈（`patches/30-lts-61867`）

本目录仅服务于 `configs/6.18/baselines/6.18-lts-hmos.env`（`6.18.67-4k` / `KMI_GENERATION=6`），通过显式有序补丁清单 [`configs/6.18/baselines/6.18-lts-hmos.patches`](../../configs/6.18/baselines/6.18-lts-hmos.patches) 按序应用，**严禁改动现役 `6.18.32` KMI-5 补丁（`patches/00-upstream-lts`、`patches/10-xring-opt`、`patches/20-hmos`）**。

## 一、相对 KMI-5 基线的明确退役项（已由有序清单排除）

| 退役项 | 退役原因 |
| --- | --- |
| `patches/00-upstream-lts/0001-upstream-6.18.33-to-6.18.65-kmi-safe-backports.patch` | 76/78 文件已被上游 `6.18.67` 合入；剩余 `976624ef4362`（2 文件 5 hunk）去 `ANDROID_KABI_USE2` 壳后独立收归 `30-lts-61867/0001` |
| `patches/10-xring-opt/0001-opt4-mptcp-kabi-zero-drift.patch` | KMI-5 `struct skb_ext` 布局垫片，KMI-6 原生开启 `CONFIG_MPTCP` |
| `patches/10-xring-opt/0004-crypto-zram-xring-arm64-lz4p-and-mthp-batch.patch` | 依赖 6.18.32 旧 `zcomp_strm` / `create_ctx` / `zcomp_stream_{get,put}`；已拆分为 `30-lts-61867/0003`（核心库）+ `0004`（6.18.67 `zcomp_cstrm`/`zcomp_dstrm` 重写） |
| `patches/10-xring-opt/0005-lz4p-ultra-v331-x925-and-erofs-accel.patch` | 依赖 6.18.32 旧 `zcomp_strm_init`/`free`；核心库并入 `30-lts-61867/0003`，ZRAM 并入 `0004`，EROFS（含 L113 防下溢）独立收归 `0005` |
| `patches/10-xring-opt/0009-docker-podman-net-sysvipc-kabi-fused-with-mptcp.patch` | KMI-5 结构体布局垫片退役；仅保留 `CONFIG_IPC_NS=y` + 模块化 `rust_binder.ko` 所需的 2 条 `EXPORT_SYMBOL_GPL` 拆分至 `30-lts-61867/0012` |
| `patches/10-xring-opt/0011-cfg80211-aosp-6.18.32-os4-probe-client-crc-and-ubsan-fix.patch` | 退役 KMI-5 OS4 `probe_client` CRC 别名，仅保留 UBSAN 修复拆分至 `30-lts-61867/0007` |
| `patches/10-xring-opt/0012-cgroup-devices-kabi-zero-drift.patch` | KMI-5 `css_set`/`cgroup` 零漂移垫片；KMI-6 原生通过 `k1-bbml2-docker-podman.config` 开启 `CONFIG_CGROUP_DEVICE=y` |

## 二、25 补丁显式有序清单与 `6.18.67` 全源码树实编边界

`configs/6.18/baselines/6.18-lts-hmos.patches` 共登记 **25 个补丁**，均已在完整 `aosp-6.18-lts` (`3a182c7628ca5d85d08438b5772e0033a5a6b35a`) 源码树上通过级联无模糊 `git apply --check` 与 Pass-1 / Pass-2 ThinLTO 实核全编验证：

| 序号 | 补丁路径 |
| ---: | :--- |
| 01 | 0001-blk-mq-quiesce-joini... |
| 02 | 0002-xring-bbg-and-wakelo... |
| 03 | 0003-arm64-armv92a-and-tw... |
| 04 | 0003-crypto-lib-lz4p-ultr... |
| 05 | 0004-zram-lz4p-61867-zcom... |
| 06 | 0005-erofs-decompressor-l... |
| 07 | 0006-bbg-lock-by-stable-s... |
| 08 | 0007-wakelock-blocker-fix... |
| 09 | 0006-arm64-bbml2-errata-s... |
| 10 | 0010-bluetooth-hci-sync-c... |
| 11 | 0007-cfg80211-nl80211-ubs... |
| 12 | 0008-dijun-hmos-ipc-reado... |
| 13 | 0009-f2fs-flexible-ssr-an... |
| 14 | 0003-fs-crypto-drop-encry... |
| 15 | 0004-selinux-add-hmos-15-... |
| 16 | 0005-time-support-hmos-cl... |
| 17 | 0006-proc-hmos-sched-qos-... |
| 18 | 0007-proc-hmos-xpm-region... |
| 19 | 0010-exec-pre-expand-64bi... |
| 20 | 0011-dijun-xpm-sealed-ver... |
| 21 | 0012-ipc-export-init-and-... |
| 22 | 0013-kbuild-gen-btf-skip-... |
| 23 | 0014-coredump-skip-coredu... |
| 24 | 0015-staging-android-ashm... |
| 25 | 0016-mm-vfs-hmos-code-dec... |

**Table Notes**

- 01 (补丁路径: `patches/30-lts-61867/0001-blk-mq-quiesce-joining-queue-976624ef4362-clean-kmi6.patch`; 目标文件 / 适配要点: `block/blk-mq.c`, `include/linux/blk-mq.h`（去 `ANDROID_KABI_USE2`）; 本地实证状态: `ref_61867` 双向应用 PASS)
- 02 (补丁路径: `patches/30-lts-61867/0002-xring-bbg-and-wakelock-guards-61867-rebase.patch`; 目标文件 / 适配要点: `drivers/android/Kconfig` 跨过 `ANDROID_WRAPFD` 等 8 文件; 本地实证状态: `ref_61867` 双向应用 PASS)
- 03 (补丁路径: `patches/10-xring-opt/0003-arm64-armv92a-and-two-pass-thinlto-kabi.patch`; 目标文件 / 适配要点: `arch/arm64/Makefile`, `init/Kconfig`, `rust/Makefile`, `scripts/Makefile.build`, `scripts/mod/modpost.c`; 本地实证状态: `6.18.67` 全源码树级联应用与实核编译 PASS)
- 04 (补丁路径: `patches/30-lts-61867/0003-crypto-lib-lz4p-ultra-v331-core.patch`; 目标文件 / 适配要点: `crypto/`, `lib/lz4p/`, `include/linux/lz4p.h`; 本地实证状态: `ref_61867` 双向应用 PASS)
- 05 (补丁路径: `patches/30-lts-61867/0004-zram-lz4p-61867-zcomp-cstrm-dstrm-shared.patch`; 目标文件 / 适配要点: `drivers/block/zram/*`：`zcomp_cstrm`/`zcomp_dstrm`、`create_cctx`/`destroy_cctx`、无状态 `ZCOMP_DSTRM_SHARED`、`zcomp_cstrm_put` 严格先于 `slot_lock` 与零句柄泄漏; 本地实证状态: `6.18.67` 全源码树实核编译 + Clang 锁序状态机测试 PASS)
- 06 (补丁路径: `patches/30-lts-61867/0005-erofs-decompressor-lz4p-and-underflow-guard.patch`; 目标文件 / 适配要点: `fs/erofs/decompressor.c`（LZ4P 加速 + L113 `outpages >= inpages` 防下溢）; 本地实证状态: `ref_61867` 双向应用 PASS)
- 07 (补丁路径: `patches/10-xring-opt/0006-bbg-lock-by-stable-sdev-lun.patch`; 目标文件 / 适配要点: `dijun_opt4_engine.c`, `dijun_opt4_security_core.h`; 本地实证状态: `ref_61867` 级联双向应用 PASS)
- 08 (补丁路径: `patches/10-xring-opt/0007-wakelock-blocker-fix-clamp-shrink.patch`; 目标文件 / 适配要点: `dijun_opt4_engine.c`, `wakeup.c` 等 4 文件; 本地实证状态: `ref_61867` 级联双向应用 PASS)
- 09 (补丁路径: `patches/30-lts-61867/0006-arm64-bbml2-errata-safe-allowlist-and-rodata-noalias-61867-rebase.patch`; 目标文件 / 适配要点: `arch/arm64/kernel/cpufeature.c`（适配 Neoverse-V3 移除）等 5 文件; 本地实证状态: `ref_61867` 双向应用 PASS)
- 10 (补丁路径: `patches/10-xring-opt/0010-bluetooth-hci-sync-cache-conn-params-count-for-ubsan.patch`; 目标文件 / 适配要点: `net/bluetooth/hci_sync.c`; 本地实证状态: `6.18.67` 全源码树级联应用与实核编译 PASS)
- 11 (补丁路径: `patches/30-lts-61867/0007-cfg80211-nl80211-ubsan-only-61867-kmi6.patch`; 目标文件 / 适配要点: `net/wireless/nl80211.c`（纯 UBSAN 拆分）; 本地实证状态: `ref_61867` 双向应用 PASS)
- 12 (补丁路径: `patches/30-lts-61867/0008-dijun-hmos-ipc-readonly-typed-api-v2-61867-rebase.patch`; 目标文件 / 适配要点: `drivers/android/{Kconfig,Makefile}`（跨过 `ANDROID_WRAPFD`）等 4 文件; 本地实证状态: `ref_61867` 级联双向应用 PASS)
- 13 (补丁路径: `patches/30-lts-61867/0009-f2fs-flexible-ssr-and-hmfs-ioctl-compat-61867-rebase.patch`; 目标文件 / 适配要点: `fs/f2fs/{Kconfig,file.c,hmfs_ioctl_compat.h,segment.c}`（31x13 `_Static_assert`、零 `f2fs_inode_info`/`f2fs_sb_info` KABI 偏移，兼容 `.130` 13 条 `0xf5xx` ioctl 与 6.18.67 原生 `FS_IOC_FSGETXATTR`/project quota）; 本地实证状态: `6.18.67` 双向应用 + Clang 31x13 正负编译 + 13 条 ioctl 零回归核验 PASS)
- 14 (补丁路径: `patches/20-hmos/0003-fs-crypto-drop-encrypt-dentry-sysctl.patch`; 目标文件 / 适配要点: `fs/crypto/Makefile`, `drop_encrypt_dentry.c`; 本地实证状态: `6.18.67` 全源码树级联应用与实核编译 PASS)
- 15 (补丁路径: `patches/20-hmos/0004-selinux-add-hmos-15-native-security-classes.patch`; 目标文件 / 适配要点: `security/selinux/include/classmap.h`; 本地实证状态: `6.18.67` 全源码树级联应用与实核编译 PASS)
- 16 (补丁路径: `patches/20-hmos/0005-time-support-hmos-clock-poweroff-alarm-12.patch`; 目标文件 / 适配要点: `fs/timerfd.c`, `kernel/time/{alarmtimer,posix-timers}.c`; 本地实证状态: `6.18.67` 全源码树级联应用与实核编译 PASS)
- 17 (补丁路径: `patches/20-hmos/0006-proc-hmos-sched-qos-rtg-ctrl-hooks.patch`; 目标文件 / 适配要点: `fs/proc/base.c`, `include/linux/dijun_proc_sched.h`; 本地实证状态: `ref_61867` 双向应用 PASS)
- 18 (补丁路径: `patches/20-hmos/0007-proc-hmos-xpm-region-safe-zero-hook.patch`; 目标文件 / 适配要点: `fs/proc/base.c`; 本地实证状态: `ref_61867` 级联双向应用 PASS)
- 19 (补丁路径: `patches/30-lts-61867/0010-exec-pre-expand-64bit-stack-with-fallback-61867-rebase.patch`; 目标文件 / 适配要点: `fs/exec.c`; 本地实证状态: `ref_61867` 双向应用 PASS)
- 20 (补丁路径: `patches/30-lts-61867/0011-dijun-xpm-sealed-verity-window-61867-rebase.patch`; 目标文件 / 适配要点: `mm/{mmap,vma,madvise,mprotect,dijun_xpm}.c`、`include/linux/dijun_xpm_policy.h` 等 21 文件（适配 `CONFIG_PTSHARE`/`__mmap_setup` 并 4 处拦截 `VM_PT_SHARED`；对齐 `HongMeng 1.13.0` 补齐 `/dev/xpm` Cmd `6` `0x4b487806` 与 Cmd `7` `0x40187807` Fail-Closed 状态机；默认 `CONFIG_DIJUN_XPM=n`，`hmos-xpm-61867.config` 可选）; 本地实证状态: `6.18.67` 双向应用 + 宿主 `-O2`/ASan/UBSan + XPM 开/关双模 `CONFIG_WERROR=y` 实编 PASS)
- 21 (补丁路径: `patches/30-lts-61867/0012-ipc-export-init-and-put-ipc-ns-for-rust-binder-kmi6.patch`; 目标文件 / 适配要点: `ipc/{msgutil,namespace}.c`（仅导出 `init_ipc_ns`/`put_ipc_ns` 供 `CONFIG_IPC_NS=y` 下的模块化 `rust_binder.ko` 使用，零 KMI-5 结构体垫片）; 本地实证状态: `6.18.67` 全源码树级联应用与实核编译 PASS)
- 22 (补丁路径: `patches/30-lts-61867/0013-kbuild-gen-btf-skip-empty-rust-excluded-module-btf-61867.patch`; 目标文件 / 适配要点: `scripts/gen-btf.sh`（ThinLTO + `CONFIG_RUST=y` 下 `pahole --lang_exclude=rust` 过滤全部 Rust 模块 CU 后退出 0 未写出 `.BTF.1` 时跳过空模块 BTF，`vmlinux` 与 C 模块保持严格失败关闭）; 本地实证状态: `6.18.67` 全源码树级联应用与 Pass-2 ThinLTO 实编 PASS)
- 23 (补丁路径: `patches/30-lts-61867/0014-coredump-skip-coredump-wait-when-rlimit-core-zero-file-61867.patch`; 目标文件 / 适配要点: `fs/coredump.c`（`coredump_skip()` 在 `prepare_creds()` 与 `coredump_wait()` 之前拦截 `cprm->limit == 0` 且非管道/`@`，防止 `RLIMIT_CORE=0` 进程因 `SIGABRT` 落入 `TASK_UNINTERRUPTIBLE` 死等，零导出符号与零结构体 ABI 变更）; 本地实证状态: `6.18.67` 全源码树级联应用 + 宿主 ASan/UBSan 矩阵单测 + Pass-2 ThinLTO 实编 PASS)
- 24 (补丁路径: `patches/30-lts-61867/0015-staging-android-ashmem-allow-set-name-after-mmap-61867.patch`; 目标文件 / 适配要点: `drivers/staging/android/{Kconfig,ashmem.rs}`（新增 `CONFIG_DIJUN_HMOS_ASHMEM_POST_MMAP_SET_NAME`，`hmos-opt4-v331.config` 开启并在 `6.18-lts-hmos.env` 的内核专属键 `KERNEL_REQUIRED_KCONFIGS` 锁定，避免阻断 `build-extmod.sh` 纯 C 与干净树模式；允许 `mmap()` 后在 `self.inner.lock()` 保护下更新 `asma.name` 并于锁外释放旧 `KVec`，保持 backing shmem `d_name` / `memfd` / `SET_SIZE` 与全部导出 ABI 不变，零 KMI-6 漂移）; 本地实证状态: `6.18.67` 全源码树级联应用 + Rust 双模/8 线程并发 + C11 TSan/ASan/UBSan + Pass-2 ThinLTO (`CONFIG_WERROR=y`, `0` 告警) + KMI-6 `daefdebf...` 零漂移 + `build-extmod.sh` 纯 C 12 `.ko` 5 重门禁 PASS)
- 25 (补丁路径: `patches/30-lts-61867/0016-mm-vfs-hmos-code-decrypt-mmap-hook-61867.patch`; 目标文件 / 适配要点: `fs/open.c`、`mm/vma.c`、`include/linux/hmos_code_decrypt.h`（移植机主 `HiProvision` 透明代码解密钩子并对齐 `HongMeng 1.13.0`：`build_open_how`/`openat2` 放行 `O_HMOS_CODE_DECRYPT 0x40000000`，`__mmap_complete()` 在 `vma_set_page_prot(vma)` 之后以 RCU + `try_module_get` 挂接 `hmos_code_decrypt_maybe_attach_vma(vma)`，与 `0011` XPM 无冲突；仅新增 3 条 `EXPORT_SYMBOL_GPL` 钩子符号，零既有 KMI-6 CRC 漂移；伴生模块 `kmod/dijun_hmos_code_decrypt/` 产 `dijun_hmos_code_decrypt.ko`）; 本地实证状态: `6.18.67` 25 补丁双向应用 + 宿主 `-O2`/ASan/UBSan + Pass-1/Pass-2 ThinLTO (`CONFIG_WERROR=y`) + KMI-6 零漂移 + `build-extmod.sh` 严格 modpost 全绿 PASS)
