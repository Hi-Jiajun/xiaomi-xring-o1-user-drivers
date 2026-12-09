[English](PROTOCOL.md) | **简体中文**

# XRING O1 `camera-cdi` Protocol & ABI Reference（协议规范与寄存器契约）

> 本文档为 `Hi-Jiajun/xiaomi-xring-o1-user-drivers` 仓库中 [`PROTOCOL.md`](PROTOCOL.md) 的独立中文伴生文档。
> 为确保跨语言术语、寄存器位域、ABI 结构体与验证命令完全一致，具体字节偏移、命令行参数与规范原文以英文主文档 [`PROTOCOL.md`](PROTOCOL.md) 为准。

## 主要章节索引

- `1. Known-Good OS4.0.5.0 Reference Anchors (Hashes Only)`
- `2. Verified Kernel UAPI (`xrisp-manager`)`
- `3. Verified `TOPIC_PPM (0x02)` 26 Opcodes`
- `4. Machine-Code Wire Frame Erratum (`msg_ap_to_isp` / `msg_isp_to_ap`)`
- `5. `bypass_info_mgr` & OS4 Step 9 `metadata_root` / CSI-2 RAW10 Layout`
- `6. `sensormodule.*.bin` Header & 4-Camera RAW Capability`
- `7. Explicit Boundary: OS4-Verified vs Independent Fields`

## 合规与许可说明

- 仓库内所有源码与文档遵循仓库根目录声明的开源许可证及 DCO 1.1（`Signed-off-by`）提交流程。
- 严禁提交闭源二进制、设备隐私标识或宿主机绝对路径。
