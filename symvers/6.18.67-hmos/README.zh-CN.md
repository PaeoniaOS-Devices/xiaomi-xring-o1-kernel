[English](README.md) | **简体中文**

# 6.18.67 LTS / KMI-6 只读符号表 SDK（`6.18-lts-hmos` 基线）

本目录保存由官方 AOSP `android17-6.18-lts`（`3a182c7628ca5d85d08438b5772e0033a5a6b35a`）+ `llvm` + `rustc 1.91.1.p4` + `bindgen 0.73.2` + `pahole v1.32` 实核 Pass-1 全编产出并经不等长双目录 `R1 == R2` 逐字节复现验证的纯文本 `Module.symvers`，供 `scripts/build-extmod.sh`、`tools/abi-gate.py` 与外置模块直接锚定 KMI-6 符号契约。

| 文件 | 行数 | SHA-256（前 16 位） |
| :--- | ---: | :--- |
| `vmlinux-hmos-lts.symvers` | 4,095 | `aa4aab5069f2670e...` |
| `vendor-modules.symvers` | 2,424 | `56d5d2b9951022ff...` |

**Table Notes**

- `vmlinux-hmos-lts.symvers` (说明与核心常量: `6.18.67-4k`（`KMI_GENERATION=6`、`CONFIG_HZ=250`、`CONFIG_ARM64_ERRATUM_3821522=y`、`CONFIG_RUST=y`、`CONFIG_DEBUG_INFO_BTF=y`、`KBUILD_GENDWARFKSYMS_STABLE=1`），含 `vmlinux` 3,805 条与内置模块 290 条；`module_layout = 0x52fccfcc`、`dijun_hmos_ipc_api_v2 = 0xb4dbb1d8`、`task_work_add = 0xe7e307d1`、`init_ipc_ns = 0xafc5552e`、`put_ipc_ns = 0xb7849056`)
- `vendor-modules.symvers` (说明与核心常量: 由 255 枚全开源 XRING O1 外置驱动（136 个导出提供方模块）在真实 `6.18.67-4k` 底座经 Pass-1/Pass-2 严格 `KBUILD_MODPOST_WARN=0` 实编产出并经不等长双目录 `R1 == R2` 逐字节复现；0 重复、0 CRC 冲突、0 与 `vmlinux-hmos-lts.symvers` 碰撞；核心锚点：`edr_drv_submit_api_sync = 0x39bc4e1a`、`dw_wdt_pause = 0xd46a9fab`、`on_hwc_fence_signal = 0xb86b0866`、`set_vip_prio = 0x32523539`、`restore_vip_prio = 0x4b5f0b33`)

> 注：本目录仅保存纯文本内核符号表，绝不包含任何闭源 `.ko` 二进制；Pass-2 ThinLTO（`--lto --frozen-symvers`）已实证 4,095/4,095 零符号漂移，`vendor-modules.symvers` 已完成 KB-3 全量开源外置驱动 KMI-6 回填与闭合校验。
