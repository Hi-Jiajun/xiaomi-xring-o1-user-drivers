[English](PROTOCOL.md) | **简体中文**

# XRING O1 Charging Auth and Generic PPS Independent Protocol Specification（协议规范与寄存器契约）

> 本文档为 `Hi-Jiajun/xiaomi-xring-o1-user-drivers` 仓库中 [`PROTOCOL.md`](PROTOCOL.md) 的独立中文伴生文档。
> 为确保跨语言术语、寄存器位域、ABI 结构体与验证命令完全一致，具体字节偏移、命令行参数与规范原文以英文主文档 [`PROTOCOL.md`](PROTOCOL.md) 为准。

## 主要章节索引

- `1. Sysfs Interface Map`
- `2. Fuelgauge Authentication (`authentic = 1`)`
- `3. Event Loop and Zero Deep-Sleep Wakeup Contract`
- `4. Xiaomi Original 90W Adapter (`adapter_svid == 0x2717`) UVDM Handshake`
- `5. Third-Party Generic PPS Unlock and OCP Safety Guardrails`

## 合规与许可说明

- 仓库内所有源码与文档遵循仓库根目录声明的开源许可证及 DCO 1.1（`Signed-off-by`）提交流程。
- 严禁提交闭源二进制、设备隐私标识或宿主机绝对路径。
