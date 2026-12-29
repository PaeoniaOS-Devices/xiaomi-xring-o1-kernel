[English](README.md) | **简体中文**

# 6.18.70 LTS / KMI-6 只读符号表 SDK（`6.18-lts-hmos` 基线）

本目录保存由官方 AOSP `android17-6.18-lts`（`9a2b741e393318774a1b39b2dbc293e0415e9219`）+ `llvm` + `rustc 1.91.1.p5`（Android build `17171943`）+ `bindgen 0.73.2` + `pahole v1.32` 实核 Pass-1 全编产出并经不等长双目录 `R1 == R2` 逐字节复现验证的纯文本 `Module.symvers`，供 `scripts/build-extmod.sh`、`tools/abi-gate.py` 与外置模块直接锚定 KMI-6 符号契约。

| 文件 | 行数 | SHA-256（前 16 位） |
| :--- | ---: | :--- |
| `vmlinux-hmos-lts.symvers` | 4,108 | `ebf68bea153bed53...` |
| `vendor-modules.symvers` | 2,425 | `c11a13f408e884b0...` |

**Table Notes**

- `vmlinux-hmos-lts.symvers` (说明与核心常量: `6.18.70-4k`（`KMI_GENERATION=6`、`CONFIG_HZ=250`、`CONFIG_ARM64_ERRATUM_3821522=y`、`CONFIG_CGROUP_DEVICE=y`、`CONFIG_POSIX_MQUEUE=y`、`CONFIG_NTSYNC=m`、`CONFIG_DIJUN_HMOS_ASHMEM_POST_MMAP_SET_NAME=y`、`CONFIG_MEMCG_V1=n`、`CONFIG_DIJUN_XPM=n`、`CONFIG_RUST=y`、`CONFIG_DEBUG_INFO_BTF=y`、`CONFIG_WERROR=y`、`KBUILD_GENDWARFKSYMS_STABLE=1`），含 `vmlinux` 3,817 条与内置模块 291 条（相对 U1 4,103 条零漂移 + 3 条 `hmos_code_decrypt_*` + 2 条 `kernel_neon_{begin,end}` GPL 导出）；`sizeof(struct task_struct) = 4800`（75 cachelines / 238 members）；核心锚点：`module_layout = 0x52fccfcc`、`dijun_hmos_ipc_api_v2 = 0xb4dbb1d8`、`task_work_add = 0xe7e307d1`、`init_ipc_ns = 0xafc5552e`、`put_ipc_ns = 0xb7849056`、`do_timens_ktime_to_host = 0xa789b650`、`init_time_ns = 0x5492849f`、`schedule_hrtimeout_range_clock = 0x8616e24b`、`hmos_code_decrypt_maybe_attach_vma = 0x8559a3d5`、`hmos_code_decrypt_register_ops = 0x93a0d411`、`hmos_code_decrypt_unregister_ops = 0xed046087`、`kernel_neon_begin = 0xc0e4d23d`、`kernel_neon_end = 0xc0e4d23d`)
- `vendor-modules.symvers` (说明与核心常量: 基于锁定 `6.18.70-4k` Pass-2 ThinLTO 内核全量实编 255 枚 XRING O1 / 小米开源厂商 `.ko`（Pass-2 不等长双目录 `R1 == R2` 逐字节一致、0 冲突、0 与 `vmlinux-hmos-lts.symvers` 重叠、严格 5 列 ASCII 排序、全 SHA-256 `c11a13f408e884b003a59d51011877deee9f33de5b75f4935535eac4c615af84`）；5 项核心锚点：`edr_drv_submit_api_sync = 0x39bc4e1a`（`xr_isp`）、`dw_wdt_pause = 0xd46a9fab`（`dw_wdt`）、`on_hwc_fence_signal = 0xb86b0866`（`perf-actuator`）、`set_vip_prio = 0x32523539`（`os_cpu_vip_sched`）、`restore_vip_prio = 0x4b5f0b33`（`os_cpu_vip_sched`）)

> 注：本目录仅保存纯文本内核与开源厂商模块符号表，绝不包含任何闭源 `.ko` 二进制；Pass-2 ThinLTO（`--lto --frozen-symvers`）已实证 4,108/4,108 零符号与零 CRC 漂移，`vendor-modules.symvers` 已完成全量 255 枚 `6.18.70` 开源厂商驱动重编锁仓并与最新 17 枚 HMOS `.ko` + `xhee2kvm.ko`（273 枚外置模块）完成联合五门禁与 376 枚 C 模块 `depmod` 闭环，历史 `symvers/6.18.67-hmos/` 完整保留未改。
