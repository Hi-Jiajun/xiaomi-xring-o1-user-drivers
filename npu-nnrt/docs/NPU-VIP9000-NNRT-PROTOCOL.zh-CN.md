[English](NPU-VIP9000-NNRT-PROTOCOL.md) | **简体中文**

# XRING O1 NPU (`VIP9000 NanoQI MP6`) & `NNRT HDI v2.1` Protocol Specification（VIP9000 NPU 与 NNRT 协议规范）

> 本文档为 `Hi-Jiajun/xiaomi-xring-o1-user-drivers` 仓库中 [`NPU-VIP9000-NNRT-PROTOCOL.md`](NPU-VIP9000-NNRT-PROTOCOL.md) 的独立中文伴生文档。
> 为确保跨语言术语、寄存器位域、ABI 结构体与验证命令完全一致，具体字节偏移、命令行参数与规范原文以英文主文档 [`NPU-VIP9000-NNRT-PROTOCOL.md`](NPU-VIP9000-NNRT-PROTOCOL.md) 为准。

## 主要章节索引

- `1. Silicon Identity and On-Chip Memory Topology`
- `2. Verified Kernel UAPI Device Nodes & LP64 IOCTL Table `[KERNEL-OSS]``
- `3. NBG (`VPMN` `0x00010020`) Container Contract & Security Validation`
- `4. Zero-Copy Execution Queue & Overlap Hazard Rules `[INDEPENDENT]``
- `5. Offline AOT Compilation Sandbox Isolation Boundary `[INDEPENDENT]``
- `6. OpenHarmony `NNRT HDI v2.1` Mapping `[INDEPENDENT]``
- `7. Honest Pending L4 Verification Items `[PENDING-L4]``

## 合规与许可说明

- 仓库内所有源码与文档遵循仓库根目录声明的开源许可证及 DCO 1.1（`Signed-off-by`）提交流程。
- 严禁提交闭源二进制、设备隐私标识或宿主机绝对路径。
