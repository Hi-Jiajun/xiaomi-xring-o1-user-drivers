[English](README.md) | **简体中文**

# camera-cdi (`libxrisp_cdi` + `xrisp-raw-ctl`)（仓库总览与快速开始）

> 本文档为 `Hi-Jiajun/xiaomi-xring-o1-user-drivers` 仓库中 [`README.md`](README.md) 的独立中文伴生文档。
> 为确保跨语言术语、寄存器位域、ABI 结构体与验证命令完全一致，具体字节偏移、命令行参数与规范原文以英文主文档 [`README.md`](README.md) 为准。

## 主要章节索引

- `Components`
- `Build & Verify`
- `Host standalone build & unit tests`
- `Full L1 (5-mode + 5x TSan) + L2 (3-target Clean R1==R2 + ELF/BTI+PAC) + L3 (virtual-device E2E)`

## 合规与许可说明

- 仓库内所有源码与文档遵循仓库根目录声明的开源许可证及 DCO 1.1（`Signed-off-by`）提交流程。
- 严禁提交闭源二进制、设备隐私标识或宿主机绝对路径。
