[English](README.md) | **简体中文**

# Linux 6.18.70 LTS (`android17-6.18-lts` / KMI=6) 增量重定基补丁目录（`patches/30-lts-61870`）

本目录仅存放从 AOSP `android17-6.18-lts@3a182c7628ca5d85d08438b5772e0033a5a6b35a`（`6.18.67`）升级至 `android17-6.18-lts@9a2b741e393318774a1b39b2dbc293e0415e9219`（`6.18.70`）期间因上游上下文演进必须重定基的补丁；其余 22 枚可严格零空白告警直接套用的补丁均在 [`configs/6.18/baselines/6.18-lts-hmos.patches`](../../configs/6.18/baselines/6.18-lts-hmos.patches) 中原样复用，**严禁改动现役 `6.18.32` 补丁目录与 `patches/30-lts-61867/` 历史补丁**。

| 补丁文件 | 对应原 6.18.67 补丁 |
| :--- | :--- |
| 0004-zram-lz4p-61870-zcomp-cstrm-ds... | 0004-zram-lz4p-61867-zcom... |
| 0006-arm64-bbml2-errata-safe-allowl... | 0006-arm64-bbml2-errata-s... |

**Table Notes**

- `0004-zram-lz4p-61870-zcomp-cstrm-dstrm-shared.patch` (对应原 6.18.67 补丁: `patches/30-lts-61867/0004-zram-lz4p-61867-zcomp-cstrm-dstrm-shared.patch`; `6.18.67 -> 6.18.70` 重定基原因与语义要点: 上游 `6.18.70` 将 `drivers/block/zram/zcomp.c` 拆分为 `zcomp_{c,d}strm_ctx_{init,free}`，将 `buffer`/`local_copy` 的 `GFP_KERNEL` 分配移至 `zcomp_cpu_up_prepare()` 锁外以消除直回收到 zram swap 时的死锁，并在 `zcomp_init()` 中分离 `recomp_cstream->buffer` 分配；重定基后保留锁外分配与锁内发布语义，将全部 3 处缓冲分配对齐 `kzalloc`（含 `vzalloc` 回退），并将含 `zcomp_cpu_up_prepare()` 错误回滚路径 `err:` 在内的全部释放路径统一改为 `kvfree()`，杜绝 `kmalloc` 指针误入 `vfree()`)
- `0006-arm64-bbml2-errata-safe-allowlist-and-rodata-noalias-61870-rebase.patch` (对应原 6.18.67 补丁: `patches/30-lts-61867/0006-arm64-bbml2-errata-safe-allowlist-and-rodata-noalias-61867-rebase.patch`; `6.18.67 -> 6.18.70` 重定基原因与语义要点: 上游 `6.18.70` 已在 `arch/arm64/kernel/cpufeature.c` 移除 `MIDR_REV_RANGE(MIDR_CORTEX_X4, 0, 3, 0xf)`（erratum #3043263）并扩展 `arch/arm64/Kconfig` `ARM64_ERRATUM_3821522` 说明；重定基后完整保留勘误安全白名单、架构 `BBML3` 判定与 `CONFIG_ARM64_RODATA_FULL_DEFAULT_ENABLED` 默认 `rodata=noalias` 开关)
