**English** | [简体中文](CHANGELOG.zh-CN.md)

# Changelog

## `v0.2.0` (2026-12)

- Evolved the active Linux kernel stack to **`Linux 6.18.67-4k` LTS** (`patches/30-lts-61867/`, `KMI_GENERATION=6`, `O1_Xhee2KVM`, pure-memory `rust_binder.ko`, `CONFIG_SND_VERBOSE_PROCFS`).
- Retained `patches/00-upstream-lts/` (`6.18.32 -> 6.18.65` upstream LTS backport reference) and `patches/10-xring-opt/` (`XRING O1` performance patches).
- Aligned DP Alt-Mode (`4K60` marked `Partial` pending retest on `6.18.67-4k`) and `scripts/verify.sh` offline KMI-6 gates.

## `v0.1.0` (2026-11-29)

- Initial OpenHarmony / HarmonyOS Linux 6.18 kernel adaptation repository for Xiaomi `XRING O1` (`main`, PaeoniaOS).
- Decoupled platform-neutral base DeviceTrees to upstream [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree), retaining strictly HarmonyOS incremental overlays (`overlays/hmos-usb-peripheral.dts`).
- Added mandatory OpenHarmony IPC v2 + `F2FS` `HMFS ioctl` compatibility patches (`patches/20-hmos/`) and three custom zero-GOT `.ko` C sources (`kmod/`).
