[English](README.md) | **简体中文**

# modem-gpl2: Independent MTK T800 5G Host Control-Plane Daemons (Stations U-4a + U-4c)（仓库总览与快速开始）

> 本文档为 `Hi-Jiajun/xiaomi-xring-o1-user-drivers` 仓库中 [`README.md`](README.md) 的独立中文伴生文档。
> 为确保跨语言术语、寄存器位域、ABI 结构体与验证命令完全一致，具体字节偏移、命令行参数与规范原文以英文主文档 [`README.md`](README.md) 为准。

## 主要章节索引

- `Mandatory Mere-Aggregation & Security Contract`
- `Protocol Specification & OS4.0.5.0 Machine-Code Errata`
- `Quick Verification`
- `Build standalone host executables and run both unit/fuzz suites`
- `Run full offline L1 (6-mode + pattern-init + 5x TSan + 20k fuzz) +`
- `L2 (4-target R1==R2 + ELF + hygiene + negative GPL mutations + DCO) +`
- `L3 (U-4a dual E2E + U-4c 3-CLI golden replay + live openmipcd IPC) gate`

## 合规与许可说明

- 仓库内所有源码与文档遵循仓库根目录声明的开源许可证及 DCO 1.1（`Signed-off-by`）提交流程。
- 严禁提交闭源二进制、设备隐私标识或宿主机绝对路径。
