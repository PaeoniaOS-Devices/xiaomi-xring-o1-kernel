**English** | [简体中文](README.zh-CN.md)

# Out-of-Tree Custom Kernel Modules (`kmod/`)

Pure C sources (`GPL-2.0-only`, zero GOT `311/312` relocations) built against a configured Linux 6.18 `XRING O1` kernel tree:

- `dijun_hmos_vip_bridge.c`: Low-latency render thread VIP scheduling helper.
- `dijun_rekernel_hmos.c`: Event-driven binder/signal notification helper for frozen background tasks.
- `dijun_pps_smartfv_unlock.c`: Optional PD-PPS charging curve research module (use at your own risk).

Build & verify ABI/KCFI compliance via `scripts/build-extmod.sh` (requires [`PaeoniaOS/gki-sdk`](https://github.com/PaeoniaOS/gki-sdk) cloned to `.gki-sdk` or `GKI_SDK_TOOLS` set).
