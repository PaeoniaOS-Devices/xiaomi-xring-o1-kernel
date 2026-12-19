**English** | [简体中文](README.zh-CN.md)

# XRING O1 Kernel Module Topology & GKI 6.18 Constraints

1. **Early Boot Module Closure (`os4_19mods_topology.json`)**: Machine-readable topological load order for early `XRING O1` watchdog, IPC, regulator, UFS, Type-C, and display kernel modules (`EEXIST` during staged PID1 loading must be treated as non-fatal so hardware watchdogs initialize on schedule).
2. **GKI 6.18 Module Invariants**: Custom `.ko` modules under `kmod/` must match `HZ=250`, `module_layout` CRC, `KCFI` type hashes, and zero ARM64 GOT (`311/312`) relocations, verified offline via [`PaeoniaOS/gki-sdk`](https://github.com/PaeoniaOS/gki-sdk).
3. **Partition Safety**: Critical modem, NV, and calibration partitions (`persist`, `modem_*`, `nvram`, `nvdata`) must remain mounted `ro,norecovery`; keeping bootloader chain partitions stock is recommended to preserve `fastboot` recovery.
