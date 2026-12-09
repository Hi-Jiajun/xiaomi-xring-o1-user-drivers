[English](README.md) | **简体中文**

# open-batterysecret（仓库总览与快速开始）

> 本文档为 `Hi-Jiajun/xiaomi-xring-o1-user-drivers` 仓库中 [`README.md`](README.md) 的独立中文伴生文档。
> 为确保跨语言术语、寄存器位域、ABI 结构体与验证命令完全一致，具体字节偏移、命令行参数与规范原文以英文主文档 [`README.md`](README.md) 为准。

## 主要章节索引

- `Why This Daemon Exists`
- `Runtime Security Hardening`
- `Optional External Keyfile Format`
- `Optional 32-byte (64-hex) fuelgauge HMAC-SHA256 keys (up to 3 slots)`
- `Optional Xiaomi 0x2717 PD auth slot (0..9): 16-byte seed + 32-byte HMAC key`
- `Quick Build and Verification`
- `Standalone host build + L1 unit test`
- `Full L1 + L2 + L3 verification pipeline from repository root`

## 合规与许可说明

- 仓库内所有源码与文档遵循仓库根目录声明的开源许可证及 DCO 1.1（`Signed-off-by`）提交流程。
- 严禁提交闭源二进制、设备隐私标识或宿主机绝对路径。
