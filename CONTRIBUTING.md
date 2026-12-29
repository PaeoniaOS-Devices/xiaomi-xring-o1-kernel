**English** | [简体中文](CONTRIBUTING.zh-CN.md)

# Contributing to PaeoniaOS-Devices/xiaomi-xring-o1-kernel

All contributions follow the organization-wide rules in [`PaeoniaOS/.github/CONTRIBUTING.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md) and [`PaeoniaOS/.github/LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md).

## Repository Rules

1. **Single Default Branch (`main`)**: This repository is dedicated strictly to PaeoniaOS Linux 6.18 support on Xiaomi `XRING O1`. Do not mirror third-party vendor Android 15 kernel trees or create per-device branches; add sibling board DeviceTree targets on `main`.
2. **Zero Binaries**: Never commit `.dtb`, `.dtbo`, `.ko`, `Image`, or firmware files. Only pure UTF-8 `.dts`, `.patch`, `.c`, `.h`, `.config`, and plain-text `.symvers` files are permitted.
3. **DCO 1.1 & SPDX**: Sign off every commit (`git commit -s`) and include `SPDX-License-Identifier: GPL-2.0-only` (kernel/DTS/patches/kmod) or `MIT` (host scripts).
4. **GKI SDK Dependency**: Install [`PaeoniaOS/gki-sdk`](https://github.com/PaeoniaOS/gki-sdk) (or set `GKI_SDK_TOOLS=<gki-sdk>/gki_porting_sdk/tools`) and run `make verify` before opening a Pull Request.
