**English** | [简体中文](README.zh-CN.md)

# PaeoniaOS-Devices/xiaomi-xring-o1-kernel

[![CI](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel/actions/workflows/ci.yml) [![Latest Release](https://img.shields.io/github/v/release/PaeoniaOS-Devices/xiaomi-xring-o1-kernel?include_prereleases&label=Release)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel/releases) [![License: GPL-2.0-only](https://img.shields.io/badge/License-GPL--2.0--only-23644C)](LICENSE) [![Docs Portal](https://img.shields.io/badge/Docs-PaeoniaOS_Portal-D62846)](https://paeoniaos.com/devices/xiaomi-dijun)

Linux 6.18 kernel patches, incremental DTBO overlays, and custom `.ko` sources for Xiaomi `XRING O1` (`GPL-2.0-only`). Part of [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) ([device docs](https://paeoniaos.com/devices/xiaomi-dijun)).

> HarmonyOS & OpenHarmony porting project (not a standalone operating system). No firmware or prebuilt images hosted; see [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md).

## Contents

| Directory | What Is Inside |
| :--- | :--- |
| `patches/20-hmos/` | Required OpenHarmony / HarmonyOS patches: read-only typed IPC v2 dispatch table and `F2FS` `HMFS ioctl` (`0xf5xx`) compat. |
| `overlays/`, `include/dt-bindings/` | Incremental Type-C peripheral overlay (`hmos-usb-peripheral.dts`), merged onto `Hi-Jiajun/xiaomi-dijun-devicetree` by `make dtboimg-hmos`. |
| `kmod/` | 3 out-of-tree zero-GOT `.ko` C sources: `dijun_hmos_vip_bridge`, `dijun_rekernel_hmos`, and optional `dijun_pps_smartfv_unlock` (use at your own risk). |
| `patches/00-upstream-lts/`, `10-xring-opt/` | `6.18.32 -> 6.18.65` backport reference (active stack moved to `6.18.67-4k` under `patches/30-lts-61867/`) and `LZ4P-Ultra` ZRAM/EROFS patches (`build-kernel.sh --profile hmos-opt4`). |
| `configs/6.18/`, `symvers/` | Kernel config fragments (`hmos-opt4-v331.config`), KMI symbol lists, and plain-text `.symvers` CRC anchors. |
| `scripts/`, `tools/`, `docs/` | `build-dtbo-hmos.py`, `build-kernel.sh`, `build-extmod.sh`, and 19-module early-boot topology (`docs/hardware-contracts/os4_19mods_topology.json`). |

## Build & Verify

Base DeviceTree files are kept upstream in [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree) instead of being duplicated here.

```bash
git clone https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree.git .devicetree
git clone https://github.com/PaeoniaOS/gki-sdk.git .gki-sdk

make overlays
make dtboimg-hmos
make verify
```

## Related

- [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) umbrella repo and [`dijun` docs](https://paeoniaos.com/devices/xiaomi-dijun)
- Base DeviceTree (`OS2`/`OS3`/`OS4`/`custom-6.18`): [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree)
- Xiaomi kernel reference (`Android 15 V` / `6.6.30`): [`MiCode/Xiaomi_Kernel_OpenSource` (`dijun-v-oss`)](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/tree/dijun-v-oss)
- Tooling & userspace: [`PaeoniaOS/gki-sdk`](https://github.com/PaeoniaOS/gki-sdk), [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp), [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- Out-of-tree driver modules: [`Hi-Jiajun/xiaomi-xring-o1-kernel-modules`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-kernel-modules)

## License

- `GPL-2.0-only` ([`LICENSE`](LICENSE), [`COPYING`](COPYING), [`LICENSES/preferred/GPL-2.0`](LICENSES/preferred/GPL-2.0), [`LICENSES/exceptions/Linux-syscall-note`](LICENSES/exceptions/Linux-syscall-note), [`NOTICE`](NOTICE); helper scripts under [`LICENSE-MIT`](LICENSE-MIT)).
- Source and config only (no proprietary binaries). Commits require `git commit -s` (DCO 1.1). Unofficial project; see [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md) and [`CONTRIBUTING.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md).
