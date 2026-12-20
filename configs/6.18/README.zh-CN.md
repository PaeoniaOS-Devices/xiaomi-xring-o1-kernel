[English](README.md) | **简体中文**

# Linux 6.18 内核配置与 KMI 符号白名单

- `dijun-os4.0.5.0.config`：小米玄戒 `XRING O1`（`dijun`）Linux 6.18 基础内核配置。
- `fragments/os4-ultra-v331.config`：芯片基础优化配置片段（ZRAM `LZ4P`、`F2FS`、`FUSE_PASSTHROUGH`、`HZ=250`）。
- `fragments/hmos-opt4-v331.config`：叠加在 `os4-ultra-v331.config` 之上的 OpenHarmony / HarmonyOS 移植增量配置片段（IPC 兼容表、`EROFS` 单档支持、`F2FS` `HMFS ioctl` 兼容）。
- `ksym-whitelist*.txt`：供 `PaeoniaOS/gki-sdk`（`abi-gate.py`）离线核验原厂 `.ko` 符号 CRC 零漂移的白名单。
