[English](README.md) | **简体中文**

# 自定义树外内核模块（`kmod/`）

面向 Linux 6.18 玄戒 `XRING O1` 内核树的纯 C 模块源码（`GPL-2.0-only`，零 `GOT 311/312` 重定位）：

- `dijun_hmos_vip_bridge.c`：渲染关键线程低延迟 VIP 调度辅助模块。
- `dijun_rekernel_hmos.c`：面向冻结后台任务的事件驱动唤醒通知模块。
- `dijun_pps_smartfv_unlock.c`：可选的 PD-PPS 充电策略实验模块（仅限自测，风险自担）。

通过 `scripts/build-extmod.sh` 编译并自动调用 [`PaeoniaOS/gki-sdk`](https://github.com/PaeoniaOS/gki-sdk)（克隆至 `.gki-sdk` 或设置 `GKI_SDK_TOOLS`）执行 ABI 与 KCFI 门禁校验。
