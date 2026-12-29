[English](README.md) | **简体中文**

# PaeoniaOS-Devices/xiaomi-xring-o1-kernel

[![CI 状态](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/PaeoniaOS-Devices/xiaomi-xring-o1-kernel?include_prereleases&label=%E7%89%88%E6%9C%AC)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel/releases) [![开源许可证：GPL-2.0-only](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-GPL--2.0--only-23644C)](LICENSE) [![官方文档站](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-PaeoniaOS_%E4%B8%AD%E6%96%87%E9%97%A8%E6%88%B7-D62846)](https://paeoniaos.com/zh/devices/xiaomi-dijun)

小米玄戒 `XRING O1` 的 Linux 6.18 移植补丁、增量 DTBO 叠加层与自定义 `.ko` 源码（`GPL-2.0-only`）。所属总仓 [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS)（[设备文档](https://paeoniaos.com/zh/devices/xiaomi-dijun)）。

> HarmonyOS 与 OpenHarmony 移植项目（并非独立操作系统）。不托管固件或预编译镜像，详见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md)。

## 目录内容

| 目录 | 内容 |
| :--- | :--- |
| `patches/20-hmos/` | 必需的 OpenHarmony / HarmonyOS 补丁：只读类型化 IPC v2 分发表、`F2FS` `HMFS ioctl`（`0xf5xx`）兼容。 |
| `overlays/`、`include/dt-bindings/` | Type-C 外设增量叠加层（`hmos-usb-peripheral.dts`），由 `make dtboimg-hmos` 合并到 `Hi-Jiajun/xiaomi-dijun-devicetree`。 |
| `kmod/` | 3 枚树外零 GOT `.ko` 纯 C 源码：`dijun_hmos_vip_bridge`、`dijun_rekernel_hmos` 与可选快充模块 `dijun_pps_smartfv_unlock`（风险自担）。 |
| `patches/00-upstream-lts/`、`10-xring-opt/` | `6.18.32 -> 6.18.65` 回移参考（主线已迁至 `patches/30-lts-61867/` 的 `6.18.67-4k`）与 `LZ4P-Ultra` ZRAM/EROFS 优化补丁（`build-kernel.sh --profile hmos-opt4`）。 |
| `configs/6.18/`、`symvers/` | 内核配置片段（`hmos-opt4-v331.config`）、KMI 符号白名单与纯文本 `.symvers` CRC 基线。 |
| `scripts/`、`tools/`、`docs/` | `build-dtbo-hmos.py`、`build-kernel.sh`、`build-extmod.sh` 与早期 19 模块拓扑（`docs/hardware-contracts/os4_19mods_topology.json`）。 |

## 构建与校验

基础设备树不在本仓重复存放，直接拉取上游 [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree)：

```bash
git clone https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree.git .devicetree
git clone https://github.com/PaeoniaOS/gki-sdk.git .gki-sdk

make overlays
make dtboimg-hmos
make verify
```

## 相关仓库

- 总仓 [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) 与 [`dijun` 文档](https://paeoniaos.com/zh/devices/xiaomi-dijun)
- 基础设备树（`OS2`/`OS3`/`OS4`/`custom-6.18`）：[`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree)
- 小米内核参考（`Android 15 V` / `6.6.30`）：[`MiCode/Xiaomi_Kernel_OpenSource`（`dijun-v-oss`）](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/tree/dijun-v-oss)
- 工具链与用户态：[`PaeoniaOS/gki-sdk`](https://github.com/PaeoniaOS/gki-sdk)、[`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)、[`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- 树外开源驱动模块：[`Hi-Jiajun/xiaomi-xring-o1-kernel-modules`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-kernel-modules)

## 许可

- `GPL-2.0-only`（[`LICENSE`](LICENSE)、[`COPYING`](COPYING)、[`LICENSES/preferred/GPL-2.0`](LICENSES/preferred/GPL-2.0)、[`LICENSES/exceptions/Linux-syscall-note`](LICENSES/exceptions/Linux-syscall-note)、[`NOTICE`](NOTICE)；辅助脚本见 [`LICENSE-MIT`](LICENSE-MIT)）。
- 仅收源码与配置，不含闭源二进制；提交附 `git commit -s`（DCO 1.1）。非官方项目，详见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md) 与 [`CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。
