**English** | [简体中文](README.zh-CN.md)

<div align="center">

<img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/paeonia-icon.svg" width="68" alt="PaeoniaOS" />

# PaeoniaOS-Devices/xiaomi-xring-o1-kernel

Linux 6.18 kernel patch stacks, incremental DTBO overlays, and out-of-tree module sources for Xiaomi XRING O1.

[![CI](https://img.shields.io/github/actions/workflow/status/PaeoniaOS-Devices/xiaomi-xring-o1-kernel/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/PaeoniaOS-Devices/xiaomi-xring-o1-kernel?include_prereleases&style=flat-square&label=Release&color=23644C)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel/releases) [![License: GPL-2.0-only](https://img.shields.io/badge/License-GPL--2.0--only-23644C?style=flat-square)](LICENSE) [![Docs](https://img.shields.io/badge/Docs-PaeoniaOS-D62846?style=flat-square)](https://paeoniaos.com/devices/xiaomi-dijun)

[Flagship Hub](https://github.com/PaeoniaOS/PaeoniaOS) | [Docs](https://paeoniaos.com/devices/xiaomi-dijun) | [Device Matrix](https://github.com/PaeoniaOS/devices) | [Contributing](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md)

</div>

> [!NOTE]
> PaeoniaOS is not a standalone operating system; it provides open-source porting code for HarmonyOS and OpenHarmony with zero hosted firmware ([`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md)).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/porting-2plus2-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/porting-2plus2-light.svg" />
    <img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/porting-2plus2-light.svg" width="860" alt="PaeoniaOS 2+2 multi-repository porting layout" />
  </picture>
</p>

## Layout

| Directory | Role |
| :--- | :--- |
| [`patches/`](patches/README.md) | Holds the OpenHarmony and HarmonyOS compatibility patches, LTS series, and ZRAM/EROFS optimizations. |
| `overlays/`, `include/dt-bindings/` | Supplies incremental Type-C peripheral overlays merged onto the upstream base DeviceTree. |
| `kmod/` | Contains 3 out-of-tree zero-GOT C kernel modules for VIP scheduling, binder events, and optional charging tweaks. |
| `configs/6.18/`, `symvers/` | Tracks kernel config fragments, KMI symbol lists, and plain-text `.symvers` CRC baselines. |
| `scripts/`, `tools/`, `docs/` | Provides DTBO/kernel/extmod build scripts and the early-boot module dependency topology. |

<details>
<summary>Patch stacks, modules, and topology details</summary>

- **Patch layout**: `patches/20-hmos/` carries the required IPC v2 read-only dispatch table and `F2FS`/`HMFS ioctl` compatibility patches. `patches/00-upstream-lts/` and `patches/10-xring-opt/` retain LTS reference backports and `LZ4P-Ultra` ZRAM/EROFS tuning, while `patches/30-lts-61867/` hosts the active Linux 6.18 LTS series.
- **Custom modules (`kmod/`)**: `dijun_hmos_vip_bridge`, `dijun_rekernel_hmos`, and optional `dijun_pps_smartfv_unlock` (use at your own risk).
- **Overlays and configs**: `hmos-usb-peripheral.dts` merges onto [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree) via `make dtboimg-hmos`. Early-boot 19-module ordering is recorded under `docs/hardware-contracts/os4_19mods_topology.json`.

</details>

## Quick Start

Prerequisites: install `device-tree-compiler` (`dtc`) and clone both upstream [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree) (into `.devicetree`) and [`PaeoniaOS/gki-sdk`](https://github.com/PaeoniaOS/gki-sdk) (into `.gki-sdk`) before running `make dtboimg-hmos` or `make verify`.

CI scope: checks shell/Python syntax, overlay and DTBO merges against upstream `.devicetree` and `.gki-sdk`, `verify.sh`, and `audit-public-ready.sh --check-history`; full Linux 6.18 kernel compilation, out-of-tree `.ko` builds, and on-device boot validation run outside CI.

```bash
# Ubuntu / Debian: sudo apt-get install -y device-tree-compiler
git clone https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree.git .devicetree
git clone https://github.com/PaeoniaOS/gki-sdk.git .gki-sdk

make overlays
make dtboimg-hmos
make verify
```

## References & Credits

- [Linux Kernel](https://www.kernel.org/) and [Linux Stable Git](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git) (`GPL-2.0-only`).
- [AOSP `kernel/common`](https://android.googlesource.com/kernel/common/) (`GPL-2.0-only`) and [Android GKI Architecture](https://source.android.com/docs/core/architecture/kernel/generic-kernel-image).
- [Device Tree Specification](https://www.devicetree.org/) (`Apache-2.0`).
- [MiCode `Xiaomi_Kernel_OpenSource`](https://github.com/MiCode/Xiaomi_Kernel_OpenSource) (`GPL-2.0-only`) — vendor kernel source reference.
- [OpenHarmony](https://www.openharmony.cn/) (`Apache-2.0`) and [SPDX License List](https://spdx.org/licenses/).

## Related

- [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) and [`dijun` docs](https://paeoniaos.com/devices/xiaomi-dijun)
- Base DeviceTree: [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree)
- Xiaomi kernel reference (`Android 15 V` / `6.6.30`): [`MiCode/Xiaomi_Kernel_OpenSource` (`dijun-v-oss`)](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/tree/dijun-v-oss)
- Tooling and userspace: [`PaeoniaOS/gki-sdk`](https://github.com/PaeoniaOS/gki-sdk), [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp), [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- Out-of-tree driver modules: [`Hi-Jiajun/xiaomi-xring-o1-kernel-modules`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-kernel-modules)

## License

- `GPL-2.0-only` ([`LICENSE`](LICENSE), [`COPYING`](COPYING), [`LICENSES/preferred/GPL-2.0`](LICENSES/preferred/GPL-2.0), [`LICENSES/exceptions/Linux-syscall-note`](LICENSES/exceptions/Linux-syscall-note), [`NOTICE`](NOTICE); helper scripts under [`LICENSE-MIT`](LICENSE-MIT)).
- Contributing notes: single `main` branch for Xiaomi `XRING O1` Linux 6.18 PaeoniaOS porting (never mirror vendor Android 15 kernel trees), zero committed binaries (`.dtb`/`.dtbo`/`.ko`/`Image`/firmware), DCO 1.1 (`git commit -s`) plus `SPDX-License-Identifier: GPL-2.0-only` (kernel/DTS/patches/kmod) or `MIT` (host scripts), and pass `make verify` with [`PaeoniaOS/gki-sdk`](https://github.com/PaeoniaOS/gki-sdk) before opening a PR.
Legal & DCO 1.1: [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md) | [`CONTRIBUTING.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md).
