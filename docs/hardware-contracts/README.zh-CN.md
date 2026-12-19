[English](README.md) | **简体中文**

# 玄戒 `XRING O1` 内核模块拓扑与 GKI 6.18 约束

1. **早期模块加载拓扑（`os4_19mods_topology.json`）**：给出早期看门狗、IPC、电源稳压、UFS、Type-C 与显示驱动 `.ko` 的拓扑依赖顺序（第一阶段 PID1 加载遇到 `EEXIST` 应视为非致命继续推进，确保看门狗驱动按时就绪）。
2. **GKI 6.18 模块二进制契约**：`kmod/` 下的自定义树外模块须严格对齐 `HZ=250`、`module_layout` CRC、`KCFI` 类型哈希且不含 ARM64 `GOT 311/312` 重定位，刷机前通过 [`PaeoniaOS/gki-sdk`](https://github.com/PaeoniaOS/gki-sdk) 离线核验。
3. **分区保护前提与建议**：基带、NV 与校准分区应保持 `ro,norecovery` 只读挂载；底层引导链分区无需修改，建议保持原厂状态以保留 `fastboot` 回退入口。
