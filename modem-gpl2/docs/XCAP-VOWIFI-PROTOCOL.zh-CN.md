[English](XCAP-VOWIFI-PROTOCOL.md) | **简体中文**

# MTK T800 XCAP & VoWiFi Control-Plane Protocol Specification (Station U-4c)（XCAP 与 VoWiFi 控制面协议规范）

> 本文档为 `Hi-Jiajun/xiaomi-xring-o1-user-drivers` 仓库中 [`XCAP-VOWIFI-PROTOCOL.md`](XCAP-VOWIFI-PROTOCOL.md) 的独立中文伴生文档。
> 为确保跨语言术语、寄存器位域、ABI 结构体与验证命令完全一致，具体字节偏移、命令行参数与规范原文以英文主文档 [`XCAP-VOWIFI-PROTOCOL.md`](XCAP-VOWIFI-PROTOCOL.md) 为准。

## 主要章节索引

- `0. Provenance Tags & License Isolation Contract`
- `1. XCAP Supplementary Services (`3GPP TS 24.623` / `RFC 4825`)`
- `2. RFC 7296 IKEv2 Wire Format & XFRM Control Descriptor (`[RFC-STD]`)`
- `3. VoWiFi (`WFC_*`) State Machine (`[INDEPENDENT]` / `[3GPP-STD]`)`
- `4. T800 MIPC `WFC_*` Wire Bridge (`[RO-EMPIRICAL]` + `[PENDING-L4]`)`

## 合规与许可说明

- 仓库内所有源码与文档遵循仓库根目录声明的开源许可证及 DCO 1.1（`Signed-off-by`）提交流程。
- 严禁提交闭源二进制、设备隐私标识或宿主机绝对路径。
