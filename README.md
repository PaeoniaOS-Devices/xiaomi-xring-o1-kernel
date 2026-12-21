**English** | [简体中文](README.zh-CN.md)

# PaeoniaOS-Devices/xiaomi-xring-o1-kernel

[![CI](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel/actions/workflows/ci.yml) [![Latest Release](https://img.shields.io/github/v/release/PaeoniaOS-Devices/xiaomi-xring-o1-kernel?include_prereleases&label=Release)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel/releases) [![License: GPL-2.0-only](https://img.shields.io/badge/License-GPL--2.0--only-23644C)](LICENSE) [![Docs Portal](https://img.shields.io/badge/Docs-PaeoniaOS_Portal-D62846)](https://paeoniaos.github.io/docs/devices/xiaomi-dijun)

**OpenHarmony / HarmonyOS Linux 6.18 Kernel Adaptation, Incremental Overlays, and Custom `.ko` Modules for Xiaomi `XRING O1` (`GPL-2.0-only`)**

> **Official Documentation**: [Xiaomi 15S Pro (`dijun` / `XRING O1`) Kernel & Porting Guide — PaeoniaOS Docs Portal](https://paeoniaos.github.io/docs/devices/xiaomi-dijun)  
> **Project Scope & Compliance**: **Bringing HarmonyOS to more devices.** PaeoniaOS is **not a standalone operating system**; it is an open-source project porting HarmonyOS & OpenHarmony to non-native hardware (BSP, verification, recovery, and tooling). Currently under active development with zero proprietary firmware or prebuilt commercial images hosted; see [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md).

---

## 1. Repository Contents (`main`)

| Directory | Contents |
| :--- | :--- |
| `patches/20-hmos/` | **Core OpenHarmony / HarmonyOS compatibility patches**: read-only typed OpenHarmony IPC v2 dispatch table and `F2FS` `HMFS ioctl` (`0xf5xx`) compatibility layer. |
| `overlays/` & `include/dt-bindings/` | Incremental USB Type-C peripheral overlay (`hmos-usb-peripheral.dts`, merged onto upstream `Hi-Jiajun/xiaomi-dijun-devicetree` via `make dtboimg-hmos`). |
| `kmod/` | 3 custom out-of-tree zero-GOT `.ko` C sources (`dijun_hmos_vip_bridge`, `dijun_rekernel_hmos`, and optional research module `dijun_pps_smartfv_unlock` used at your own risk). |
| `patches/00-upstream-lts/` & `10-xring-opt/` | Optional KMI-safe Linux `6.18.32 -> 6.18.65` upstream backport reference (active stack evolved to `Linux 6.18.67-4k` LTS via `patches/30-lts-61867/`) and `XRING O1` `LZ4P-Ultra` ZRAM/EROFS optimization patches (selected via `build-kernel.sh --profile hmos-opt4`, which combines the OpenHarmony IPC/F2FS patches with the optimization set). |
| `configs/6.18/` & `symvers/` | Linux 6.18 OpenHarmony / HarmonyOS porting kernel config fragments (`hmos-opt4-v331.config`), KMI symbol whitelists, and plain-text `.symvers` CRC anchors. |
| `scripts/`, `tools/` & `docs/` | `build-dtbo-hmos.py`, `build-kernel.sh`, `build-extmod.sh`, and 19-module early-boot topology (`docs/hardware-contracts/os4_19mods_topology.json`). |

---

## 2. Related Upstream Baselines (Zero Duplication)

Platform-neutral base DeviceTrees are maintained separately upstream to avoid duplicating files across repositories:

- **Platform-Neutral `dijun` DeviceTree & Multi-OS Kernel Baselines (`OS2` / `OS3` / `OS4` / `custom-6.18`)**: [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree)
- **Official Xiaomi Open-Source Kernel Reference (`Android 15 V` / `6.6.30`)**: [`MiCode/Xiaomi_Kernel_OpenSource` (`dijun-v-oss`)](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/tree/dijun-v-oss)
- **GKI ABI / KMI / KCFI / DTB Verification Toolkit**: [`PaeoniaOS/gki-sdk`](https://github.com/PaeoniaOS/gki-sdk)

---

## 3. Quick Start (Build & Verification)

```bash
# Clone upstream DeviceTree baseline & GKI SDK into .devicetree / .gki-sdk:
git clone https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree.git .devicetree
git clone https://github.com/PaeoniaOS/gki-sdk.git .gki-sdk

make overlays          # Compile incremental .dtbo overlays
make dtboimg-hmos      # Merge hmos-usb-peripheral.dts onto upstream xiaomi-dijun-devicetree into dtbo-os4050-hmos.img
```

---

## 4. Upstream & Downstream Ecosystem

- **Official Documentation Portal**: [Xiaomi 15S Pro (`dijun`) Device Guide](https://paeoniaos.github.io/docs/devices/xiaomi-dijun)
- **Userspace BSP & Device Registry**: [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp) and [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- **Open-Source Driver Modules (`K-Track`)**: [`Hi-Jiajun/xiaomi-xring-o1-kernel-modules`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-kernel-modules)

---

## 5. License & Compliance

- Licensed under **`GPL-2.0-only`** (see [`LICENSE`](LICENSE), [`COPYING`](COPYING), [`LICENSES/preferred/GPL-2.0`](LICENSES/preferred/GPL-2.0), [`LICENSES/exceptions/Linux-syscall-note`](LICENSES/exceptions/Linux-syscall-note), and [`NOTICE`](NOTICE); auxiliary build/audit scripts under [`LICENSE-MIT`](LICENSE-MIT)).
- **Compliance & Contributing**: Source and configuration only (zero proprietary binaries); commits require DCO 1.1 sign-off (`git commit -s`); run `make verify` (overlay build, DTBO merge, and zero-binary/DCO hygiene gate) before opening a PR. See [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md) and [`CONTRIBUTING.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md).
- **Non-Affiliation**: PaeoniaOS is not a standalone operating system; it is an independent open-source project porting HarmonyOS & OpenHarmony to non-native hardware, not affiliated with any silicon or device vendor; brand names are used solely for hardware compatibility identification.
