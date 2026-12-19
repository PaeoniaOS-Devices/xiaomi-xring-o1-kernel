[English](CHANGELOG.md) | **简体中文**

# 版本变更记录

## `v0.1.0` (2026-11-29)

- 建立面向 PaeoniaOS / OpenHarmony 的小米玄戒 `XRING O1` Linux 6.18 内核特化适配仓库（`main`）。
- 通用底包设备树解耦归口至上游 [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree)，本仓仅保留鸿蒙特化增量叠加层（`overlays/hmos-usb-peripheral.dts`）。
- 收录必选鸿蒙内核兼容补丁（`patches/20-hmos/`：IPC v2 与 `F2FS` `HMFS ioctl` 兼容）、可选增强补丁栈及 `kmod/` 下 3 枚零 GOT 树外 `.ko` 源码。
