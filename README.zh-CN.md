[English](README.md) | **简体中文**

<div align="center">

<img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/paeonia-icon.svg" width="68" alt="PaeoniaOS" />

# PaeoniaOS-Devices/xiaomi-xring-o1-kernel

面向小米玄戒 XRING O1 芯片平台（SoC）的 Linux 6.18 移植补丁、增量 DTBO 叠加层与自定义内核模块源码。

[![CI 状态](https://img.shields.io/github/actions/workflow/status/PaeoniaOS-Devices/xiaomi-xring-o1-kernel/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/PaeoniaOS-Devices/xiaomi-xring-o1-kernel?include_prereleases&style=flat-square&label=%E7%89%88%E6%9C%AC&color=23644C)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel/releases) [![许可证：GPL-2.0-only](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-GPL--2.0--only-23644C?style=flat-square)](LICENSE) [![官网文档](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-PaeoniaOS-D62846?style=flat-square)](https://paeoniaos.com/zh/devices/xiaomi-dijun)

[总仓入口](https://github.com/PaeoniaOS/PaeoniaOS) | [官网文档](https://paeoniaos.com/zh/devices/xiaomi-dijun) | [机型矩阵](https://github.com/PaeoniaOS/devices) | [参与贡献](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)

</div>

> [!NOTE]
> PaeoniaOS 并非独立操作系统，仅为 HarmonyOS 与 OpenHarmony 非原生硬件移植提供开源适配代码，不托管固件（[`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md)）。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/porting-2plus2-zh-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/porting-2plus2-zh-light.svg" />
    <img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/porting-2plus2-zh-light.svg" width="860" alt="PaeoniaOS 2+2 双组织移植仓库架构" />
  </picture>
</p>

## 目录结构

| 目录 | 职责 |
| :--- | :--- |
| [`patches/`](patches/README.zh-CN.md) | 存放 OpenHarmony 与 HarmonyOS 兼容补丁、LTS 补丁系列及 ZRAM/EROFS 优化。 |
| `overlays/`、`include/dt-bindings/` | 提供 Type-C 外设增量设备树叠加层，构建时合并到上游基础设备树。 |
| `kmod/` | 包含 3 枚树外零 GOT 纯 C 模块源码，用于线程调度桥接、进程状态通知与可选充电调整。 |
| `configs/6.18/`、`symvers/` | 维护内核配置片段、KMI 符号白名单与纯文本 `.symvers` CRC 校验基线。 |
| `scripts/`、`tools/`、`docs/` | 收录 DTBO/内核/树外模块构建脚本及早期启动模块依赖拓扑文档。 |

<details>
<summary>补丁栈、模块清单与拓扑细节</summary>

- **补丁目录**：`patches/20-hmos/` 包含必需的只读类型化 IPC v2 分发表与 `F2FS`/`HMFS ioctl` 兼容补丁；`patches/00-upstream-lts/` 与 `patches/10-xring-opt/` 保留 LTS 回移参考和 `LZ4P-Ultra` 优化；现役主线补丁系列位于 `patches/30-lts-61867/`。
- **自定义模块（`kmod/`）**：`dijun_hmos_vip_bridge`、`dijun_rekernel_hmos` 与可选快充模块 `dijun_pps_smartfv_unlock`（风险自担）。
- **叠加层与拓扑**：`hmos-usb-peripheral.dts` 在执行 `make dtboimg-hmos` 时与 [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree) 合并；早期 19 模块加载顺序记录在 `docs/hardware-contracts/os4_19mods_topology.json`。

</details>

## 快速构建

前置依赖：请先安装 `device-tree-compiler`（`dtc`），并将上游基础设备树 [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree)（至 `.devicetree`）与 [`PaeoniaOS/gki-sdk`](https://github.com/PaeoniaOS/gki-sdk)（至 `.gki-sdk`）克隆到当前仓库根目录后再执行 `make dtboimg-hmos` 与 `make verify`。

CI 范围：自动校验脚本语法、结合上游 `.devicetree`/`.gki-sdk` 的叠加层与 DTBO 合并、`verify.sh` 及 `audit-public-ready.sh --check-history`；完整 Linux 6.18 内核编译、树外 `.ko` 构建与真机启动验收在 CI 外执行。

```bash
# Ubuntu / Debian: sudo apt-get install -y device-tree-compiler
git clone https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree.git .devicetree
git clone https://github.com/PaeoniaOS/gki-sdk.git .gki-sdk

make overlays
make dtboimg-hmos
make verify
```

## 参考资料与致谢

- [Linux Kernel](https://www.kernel.org/) 与 [Linux Stable Git](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git)（`GPL-2.0-only`）。
- [AOSP `kernel/common`](https://android.googlesource.com/kernel/common/)（`GPL-2.0-only`）与 [Android GKI 架构文档](https://source.android.com/docs/core/architecture/kernel/generic-kernel-image)。
- [Device Tree Specification](https://www.devicetree.org/)（`Apache-2.0`）。
- [MiCode `Xiaomi_Kernel_OpenSource`](https://github.com/MiCode/Xiaomi_Kernel_OpenSource)（`GPL-2.0-only`）：厂商开源内核参考。
- [OpenHarmony](https://www.openharmony.cn/)（`Apache-2.0`）与 [SPDX License List](https://spdx.org/licenses/)。

## 相关仓库

- 总仓 [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) 与 [`dijun` 文档](https://paeoniaos.com/zh/devices/xiaomi-dijun)
- 基础设备树：[`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree)
- 小米内核参考（`Android 15 V` / `6.6.30`）：[`MiCode/Xiaomi_Kernel_OpenSource`（`dijun-v-oss`）](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/tree/dijun-v-oss)
- 工具链与用户态：[`PaeoniaOS/gki-sdk`](https://github.com/PaeoniaOS/gki-sdk)、[`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)、[`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- 树外开源驱动模块：[`Hi-Jiajun/xiaomi-xring-o1-kernel-modules`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-kernel-modules)

## 许可

- `GPL-2.0-only`（[`LICENSE`](LICENSE)、[`COPYING`](COPYING)、[`LICENSES/preferred/GPL-2.0`](LICENSES/preferred/GPL-2.0)、[`LICENSES/exceptions/Linux-syscall-note`](LICENSES/exceptions/Linux-syscall-note)、[`NOTICE`](NOTICE)；辅助脚本见 [`LICENSE-MIT`](LICENSE-MIT)）。
- 贡献约定：保持单一 `main` 分支（仅维护面向 HarmonyOS/OpenHarmony 移植的 `XRING O1` Linux 6.18 纯文本设备树、补丁栈与自定义 `.ko` 源码，不镜像厂商 Android 15 内核树），严禁提交任何 `.dtb`/`.dtbo`/`.ko`/`Image`/固件二进制；须签署 DCO 1.1（`git commit -s`）并标注 `SPDX-License-Identifier: GPL-2.0-only`（内核/设备树/补丁/模块）或 `MIT`（辅助脚本），提交 PR 前请配合 [`PaeoniaOS/gki-sdk`](https://github.com/PaeoniaOS/gki-sdk) 跑通 `make verify`。
合规与 DCO 1.1：[`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md) | [`CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。
