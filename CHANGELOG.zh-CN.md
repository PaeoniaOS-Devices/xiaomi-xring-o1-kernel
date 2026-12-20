[English](CHANGELOG.md) | **简体中文**

# 版本变更记录

## `v0.2.0`（2026-12）

- 现役 Linux 内核栈演进至 **`Linux 6.18.67-4k` LTS**（`patches/30-lts-61867/`、`KMI_GENERATION=6`、`O1_Xhee2KVM`、纯内存 `rust_binder.ko`、`CONFIG_SND_VERBOSE_PROCFS`）。
- 保留 `patches/00-upstream-lts/`（`6.18.32 -> 6.18.65` 上游回移补丁参考）与 `patches/10-xring-opt/`（玄戒 `XRING O1` 性能优化补丁栈）。
- 对齐 DP Alt-Mode 状态（`4K60` 在 `6.18.67-4k` 暂列部分正常，待联测复核）与 `scripts/verify.sh` 离线 KMI-6 门禁。

## `v0.1.0`（2026-11-29）

- 建立面向 HarmonyOS 与 OpenHarmony 移植（PaeoniaOS）的小米玄戒 `XRING O1` Linux 6.18 内核特化适配仓库（`main`）。
- 通用底包设备树解耦归口至上游 [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree)，本仓仅保留鸿蒙特化增量叠加层（`overlays/hmos-usb-peripheral.dts`）。
- 收录必选鸿蒙内核兼容补丁（`patches/20-hmos/`：IPC v2 与 `F2FS` `HMFS ioctl` 兼容）及 `kmod/` 下 3 枚零 GOT 树外 `.ko` 源码。
