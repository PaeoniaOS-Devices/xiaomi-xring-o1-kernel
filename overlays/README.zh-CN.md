[English](README.md) | **简体中文**

# PaeoniaOS 设备树叠加层（`overlays/`）

- `hmos-usb-peripheral.dts`：面向 OpenHarmony `hdc` 与早期 `USB ACM` 调试的 Type-C 双角色外设叠加层。
- `custom/`：示例 `.dtso` 叠加层，可通过 `make overlays` 编译并由 `make dtboimg-hmos` 打包进 `dtbo-os4050-hmos.img`。
