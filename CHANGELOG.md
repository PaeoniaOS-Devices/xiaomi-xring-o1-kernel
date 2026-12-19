**English** | [简体中文](CHANGELOG.zh-CN.md)

# Changelog

## `v0.1.0` (2026-11-29)

- Dedicated HarmonyOS / PaeoniaOS Linux 6.18 kernel adaptation repository for Xiaomi `XRING O1` (`main`).
- Decoupled platform-neutral base DeviceTrees to upstream [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree), retaining strictly HarmonyOS incremental overlays (`overlays/hmos-usb-peripheral.dts`).
- PaeoniaOS IPC v2 + `F2FS` `HMFS ioctl` compatibility patches (`patches/20-hmos/`), optional `6.18.32 -> 6.18.65` upstream LTS backport reference (`00-upstream-lts/`, active stack evolved to `Linux 6.18.67-4k` LTS via `30-lts-61867/`), `XRING O1` performance patches (`10-xring-opt/`), and three custom zero-GOT `.ko` C sources (`kmod/`).
