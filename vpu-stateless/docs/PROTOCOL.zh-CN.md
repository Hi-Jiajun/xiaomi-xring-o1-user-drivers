[English](PROTOCOL.md) | **简体中文**

# XRING O1 VPU Stateless VCMD Protocol & ABI Reference (`U-3a`)（协议规范与寄存器契约）

> 本文档为 `Hi-Jiajun/xiaomi-xring-o1-user-drivers` 仓库中 [`PROTOCOL.md`](PROTOCOL.md) 的独立中文伴生文档。
> 为确保跨语言术语、寄存器位域、ABI 结构体与验证命令完全一致，具体字节偏移、命令行参数与规范原文以英文主文档 [`PROTOCOL.md`](PROTOCOL.md) 为准。

## 主要章节索引

- `1. Silicon Profile & DeviceTree Submodule Offsets`
- `2. Coherent 2 MiB VDEC DMA Pool & `hw_build_id` Poison Guard`
- `3. LP64 Kernel UAPI Struct Sizes & IOCTLs (`_Static_assert` Locked)`
- `4. VCMD v1.5.0 Wire Encoding (Little-Endian, 64-bit Aligned)`
- `5. Dual-Layer PP0 Mapping (`PpUnitConfig` vs Hardware `swreg`)`
- `6. AXIFE, Codec Modes & Standard Entropy Table Sizes`
- `7. Honest Verified vs Independent Pending-L4 Boundary`
- `VC9000E (`0x40e28000`) H.264 8-bit NV12 IDR Encode (`xring_vpu_h264_encode.{h,c}`)`
- `VC9000D VP9 Profile 0 (8-bit NV12) & Profile 2 (10-bit P010) Control Plane (`0007`)`
- `VC9000E (`0x40e28000`) HEVC 8-bit Main (`NV12`) & 10-bit Main 10 (`P010` / HDR Vivid) Encode (`xring_vpu_hevc_encode.{h,c}`)`
- `VC9000D AV1 Main 8-bit (`NV12`) & 10-bit (`P010`) Control Plane (`0010`)`

## 合规与许可说明

- 仓库内所有源码与文档遵循仓库根目录声明的开源许可证及 DCO 1.1（`Signed-off-by`）提交流程。
- 严禁提交闭源二进制、设备隐私标识或宿主机绝对路径。
