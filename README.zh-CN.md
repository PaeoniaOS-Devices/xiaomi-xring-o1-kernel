[English](README.md) | **简体中文**

# PaeoniaOS-Devices/xiaomi-xring-o1-kernel

[![CI 状态](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/PaeoniaOS-Devices/xiaomi-xring-o1-kernel?include_prereleases&label=%E7%89%88%E6%9C%AC)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel/releases) [![开源许可证：GPL-2.0-only](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-GPL--2.0--only-23644C)](LICENSE) [![官方文档站](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-PaeoniaOS_%E4%B8%AD%E6%96%87%E9%97%A8%E6%88%B7-D62846)](https://paeoniaos.github.io/docs/zh/devices/xiaomi-dijun)

**面向 HarmonyOS 与 OpenHarmony 移植（PaeoniaOS）的小米玄戒 `XRING O1` Linux 6.18 特化内核补丁、增量叠加层与自定义 `.ko` 模块源码仓（`GPL-2.0-only`）**

> **官方文档专题**：[Xiaomi 15S Pro（`dijun` / 玄戒 O1）内核与移植指南：PaeoniaOS 文档站](https://paeoniaos.github.io/docs/zh/devices/xiaomi-dijun)  
> **项目定位与合规说明**：**把鸿蒙带到更多设备。** PaeoniaOS **并非独立操作系统**，而是将 HarmonyOS 与 OpenHarmony 移植到非原生硬件的开源项目（提供硬件适配层、内核校验、图形恢复与测试工具）。当前处于早期迭代阶段，公开仓库不托管闭源固件或商业预编译镜像；完整合规与非官方关联说明见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md)。

---

## 1. 仓库目录结构（`main`）

| 目录 | 作用与内容 |
| :--- | :--- |
| `patches/20-hmos/` | **核心必选兼容补丁**：只读类型化 OpenHarmony IPC v2 分发表与原生 `F2FS` 上的 `HMFS ioctl`（`0xf5xx`）兼容支持。 |
| `overlays/` 与 `include/dt-bindings/` | Type-C 外设增量叠加层（`hmos-usb-peripheral.dts`，通过 `make dtboimg-hmos` 与上游 `xiaomi-dijun-devicetree` 合并打包）。 |
| `kmod/` | 3 枚自定义树外零 GOT `.ko` 纯 C 源码（VIP 渲染调度、冻结任务唤醒通知、可选快充实验模块 `dijun_pps_smartfv_unlock`）。 |
| `patches/00-upstream-lts/` 与 `10-xring-opt/` | 可选的 `6.18.32 -> 6.18.65` 上游回移补丁参考（已演进至 `Linux 6.18.67-4k` LTS 主线，见 `patches/30-lts-61867/`）与玄戒 `LZ4P-Ultra` ZRAM/EROFS 优化补丁（通过 `build-kernel.sh --profile hmos-opt4` 组合启用 OpenHarmony 补丁与优化补丁集）。 |
| `configs/6.18/` 与 `symvers/` | Linux 6.18 鸿蒙配置片段（`hmos-opt4-v331.config`）、KMI 符号白名单与纯文本 `.symvers` 符号 CRC 基线。 |
| `scripts/`、`tools/` 与 `docs/` | `build-dtbo-hmos.py`、`build-kernel.sh`、`build-extmod.sh` 及早期 19 模块拓扑契约（`docs/hardware-contracts/os4_19mods_topology.json`）。 |

---

## 2. 相关上游基线仓库（零重复维护）

通用底包 `.dts` 源码统一维护在上游设备树仓库中，本仓仅保留 OpenHarmony / HarmonyOS 特化内核适配层：

- **小米 15S Pro（`dijun`）多代通用纯文本设备树与自编内核基线（`OS2` / `OS3` / `OS4` / `custom-6.18`）**：[`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree)
- **小米官方开源内核参考仓库（`Android 15 V` / `6.6.30`）**：[`MiCode/Xiaomi_Kernel_OpenSource`（`dijun-v-oss`）](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/tree/dijun-v-oss)
- **GKI ABI / KMI / KCFI / DTB 纯 Python 工具箱**：[`PaeoniaOS/gki-sdk`](https://github.com/PaeoniaOS/gki-sdk)

---

## 3. 快速上手（构建与联动校验）

```bash
# 拉取上游通用设备树仓与 GKI 工具箱：
git clone https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree.git .devicetree
git clone https://github.com/PaeoniaOS/gki-sdk.git .gki-sdk

make overlays          # 编译增量 .dtbo 叠加层
make dtboimg-hmos      # 基于上游 xiaomi-dijun-devicetree 合并生成 dtbo-os4050-hmos.img
```

---

## 4. 相关仓库

- **官方文档站点**：[Xiaomi 15S Pro（`dijun`）专题文档](https://paeoniaos.github.io/docs/zh/devices/xiaomi-dijun)
- **配套用户态 BSP 与机型索引**：[`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp) 与 [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- **开源驱动模块独立轨**：[`Hi-Jiajun/xiaomi-xring-o1-kernel-modules`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-kernel-modules)

---

## 5. 开源许可证与合规

- 本仓库核心内容采用 **`GPL-2.0-only`**（详见 [`LICENSE`](LICENSE)、[`COPYING`](COPYING)、[`LICENSES/preferred/GPL-2.0`](LICENSES/preferred/GPL-2.0)、[`LICENSES/exceptions/Linux-syscall-note`](LICENSES/exceptions/Linux-syscall-note) 与 [`NOTICE`](NOTICE)；辅助构建与审计脚本采用 [`LICENSE-MIT`](LICENSE-MIT)）。
- **开源合规与贡献**：仅接收纯文本源码与配置（不含任何闭源固件或编译二进制），提交须附带 DCO 1.1 签名（`git commit -s`），提交 PR 前可运行 `make verify`（含叠加层编译、DTBO 合并与零二进制/DCO 审计门禁）自检，详见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md) 与 [`CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。
- **项目定位与非官方声明**：PaeoniaOS 并非独立操作系统，而是将 HarmonyOS 与 OpenHarmony 移植到非原生硬件的独立开源项目，与各芯片及终端厂商无隶属或背书关系，文中品牌名称仅用于硬件兼容说明。
