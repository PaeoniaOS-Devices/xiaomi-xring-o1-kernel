**English** | [简体中文](README.zh-CN.md)

# Linux 6.18 Kernel Configurations & KMI Whitelists

- `dijun-os4.0.5.0.config`: Base Linux 6.18 GKI configuration for Xiaomi `XRING O1` (`dijun`).
- `fragments/os4-ultra-v331.config`: Base silicon optimization fragment (ZRAM `LZ4P`, `F2FS`, `FUSE_PASSTHROUGH`, `HZ=250`).
- `fragments/hmos-opt4-v331.config`: Incremental OpenHarmony / HarmonyOS porting configuration fragment (typed IPC table, `EROFS` single-profile support, `F2FS` `HMFS ioctl` compatibility) layered on top of `os4-ultra-v331.config`.
- `ksym-whitelist*.txt`: Symbol whitelists verified by `PaeoniaOS/gki-sdk` (`abi-gate.py`) to keep vendor `.ko` CRCs aligned.
