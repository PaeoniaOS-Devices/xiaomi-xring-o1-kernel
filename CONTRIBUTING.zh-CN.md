[English](CONTRIBUTING.md) | **简体中文**

# PaeoniaOS-Devices/xiaomi-xring-o1-kernel 贡献指南

本仓库所有提交统一遵循主组织 [`PaeoniaOS/.github/CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md) 与 [`PaeoniaOS/.github/LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md) 的规范。

## 仓库贡献约定

1. **单一 `main` 分支，用于 OpenHarmony / HarmonyOS 移植**：本仓库仅维护面向 HarmonyOS 与 OpenHarmony 移植（PaeoniaOS）的小米玄戒 `XRING O1` Linux 6.18 纯文本设备树、补丁栈与自定义 `.ko` 源码；不镜像第三方厂商 Android 15 内核树，也不按机型切分分叉分支。同芯片新机型请在 `main` 上新增设备树目标。
2. **零二进制文件**：严禁提交 `.dtb`、`.dtbo`、`.ko`、`Image` 或固件二进制，仅收录纯 UTF-8 源码、补丁与纯文本 `.symvers`。
3. **DCO 1.1 与 SPDX 声明**：每次提交必须执行 `git commit -s` 附带 `Signed-off-by:` 签名，新增源码顶部须标明 `SPDX-License-Identifier: GPL-2.0-only`（内核/设备树/补丁/模块）或 `MIT`（辅助脚本）。
4. **提交前本地校验**：请先安装 [`PaeoniaOS/gki-sdk`](https://github.com/PaeoniaOS/gki-sdk)（或设置 `GKI_SDK_TOOLS=<gki-sdk>/gki_porting_sdk/tools`）并运行 `make verify` 确认全部门禁通过后再提 PR。
