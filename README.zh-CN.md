[English](README.md) | **简体中文**

# XRING O1 开源用户态驱动仓

[![CI 状态](https://github.com/Hi-Jiajun/xiaomi-xring-o1-user-drivers/actions/workflows/ci.yml/badge.svg)](https://github.com/Hi-Jiajun/xiaomi-xring-o1-user-drivers/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/Hi-Jiajun/xiaomi-xring-o1-user-drivers?include_prereleases&label=%E7%89%88%E6%9C%AC)](https://github.com/Hi-Jiajun/xiaomi-xring-o1-user-drivers/releases) [![开源许可证：Apache-2.0 (Core)](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-Apache--2.0_Core-23644C)](#5-开源许可证与合规) [![官方文档站](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-PaeoniaOS_%E4%B8%AD%E6%96%87%E9%97%A8%E6%88%B7-D62846)](https://paeoniaos.github.io/docs/zh/devices/xiaomi-dijun)

> **官方文档专题**：[Xiaomi 15S Pro（`dijun` / 玄戒 `XRING O1`）开源硬件轨：PaeoniaOS 文档站](https://paeoniaos.github.io/docs/zh/devices/xiaomi-dijun)  
> **零专有资产红线**：仓库内严守零闭源二进制、零私有 SDK 头文件、零原厂密钥字节、零隐私标识与 100% SPDX 合规要求。

面向玄戒 XRING O1 平台（适配小米 15S Pro 与小米平板 7 Ultra 等同芯设备）的操作系统中立、独立开源用户态驱动与硬件守护集合。统一支持主线 Linux（glibc / musl）与 OpenHarmony / HarmonyOS（`aarch64-linux-ohos` musl PIE），仓库内严守零闭源二进制、零原厂密钥字节、零隐私标识与 100% SPDX 合规红线。

---

## 1. 目录拓扑与许可证物理隔离

| 子目录 | 阶段状态 | 开源许可证 | 职责边界 |
| :--- | :---: | :---: | :--- |
| [`open-batterysecret/`](open-batterysecret/) | 现役（U-1） | `Apache-2.0` | 纯 C11 零重型依赖事件驱动快充认证与公版 PPS 护栏守护（`NETLINK_KOBJECT_UEVENT` + `poll(-1)`，零定时轮询、零原厂密钥入仓） |
| [`vpu-stateless/`](vpu-stateless/) | 冻结参考（U-3a） | `Apache-2.0 OR MIT` | 独立开源 `libxring_vpu_vcmd` 与 `xring-vpu-vcmd-ctl`：VCMD v1.5.0 指令流编解码、64 位 DMA 地址写回、双层 `vc9000d_pp0` 32 寄存器编码、H.264/HEVC/VP9/AV1 与 `VC8000E` VUI 生成、定点 HRD/VBV 开源码控（`xring_vpu_rc`，绕开原厂首帧 `QP>=26` 地板）及 `hw_build_id` 毒化拦截 |
| [`npu-nnrt/`](npu-nnrt/) | 可选开关（U-3b） | `Apache-2.0 OR MIT` | 独立开源 `libxring_npu_nnrt` 与 `xring-npu-ctl`：VIP9000 NanoQI MP6（`10 MiB` VIP-SRAM、`252 KiB` 可用 OCM）内核 `hpc` LP64 UAPI、Fail-Closed `VPMN` `0x00010020`/`0x00010021` NBG 解析/校验/合成器（支持 `XCRC` 篡改拦截与 `XRING_NPU_NBG_F_FORBID_XCRC`）、零拷贝 DMA-BUF 队列（W/W 与 R/W 重叠拦截 + 空闲 100% 释锁下电）、鸿蒙 `NNRT HDI v2.1` C 适配（`203+9` 算子）及校准后的 Bionic+musl 零 `ioctl` 离线 AOT 编译沙箱校验器 |
| [`npu-timvx-aot/`](npu-timvx-aot/) | 可选开关（U-3b TIM-VX） | `Apache-2.0 OR MIT` | 独立开源双 ABI 零 `ioctl` 离线 AOT 编译沙箱（外层 OHOS `musl` 启动器 `xring_aot_sandbox_launcher`，集成 Linux Landlock LSM + 97 指令叠加 seccomp-BPF + 原子外置 `.sha256` sidecar；内层 Android API 35 Bionic 单次工作进程 `xring-timvx-aotc`）与零 OpenVX 头文件 C++14 TIM-VX 平台适配层（`libtim_vx_xring_nnrt`，直连仓内 `npu-nnrt/`，修复上游 `GetOutputs()` 缺陷并提供零拷贝 `ImportDmaBufTensor()`） |
| [`camera-cdi/`](camera-cdi/) | 冻结参考（U-4b） | `Apache-2.0 OR MIT` | 独立开源 `libxrisp_cdi` 专业 RAW 探索支线 |
| [`modem-gpl2/`](modem-gpl2/) | 冻结参考（U-4a/c） | `GPL-2.0-only` | 许可证严格物理隔离的独立可执行程序聚合目录（`OpenMIPC` / `OpenThinMD` / `OpenSpeechCCCI` 及补齐 XCAP `simservs` + VoWiFi `WFC_*`/IKEv2 控制面的 `xring-wfc-xcap-ctl`；RCS 运营商商用网关认证除外），仅作为独立进程通过 IPC/Socket 通信，严禁被 Apache-2.0 代码包含或链接 |
| [`scripts/`](scripts/) | 现役交付 | `Apache-2.0` | 仓库卫生门禁（`check_repo_hygiene.py`）与全自动 L1/L2/L3 确定性构建及防回归测试管道（`build_and_verify.py`） |

---

## 2. 工程质量与许可证隔离保障

1. **零专有资产红线**：零厂商二进制（`.so`、`.ko`、`.img`、`.bin`、`.ta`）、零专有 SDK 头文件，仓库内原厂 HMAC 密钥与会话种子表严格为 **0 字节**。
2. **许可证严格物理隔离**：所有 `Apache-2.0` / `MIT` 组件严禁包含 `modem-gpl2/` 头文件或与其链接（`modem-gpl2/` 严格作为独立 `GPL-2.0-only` 进程通过 IPC/Socket 交互）。
3. **三层确定性与安全加固构建（`open-batterysecret` `make verify`）**：
   - **L1 宿主机 6 模式并发与内存安全**：覆盖 5 种编译配置（Normal、ASan+UBSan+LSan、TSan、Clang/GCC `-O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3`）加独立 Makefile 宿主测试。
   - **L2 确定性构建与安全门禁**：Linux 与 `aarch64-linux-ohos` musl PIE 双遍确定性构建 `Clean R1 == R2`，强制校验 `fchmod=0`、`chmod=0`、`TEXTREL=0`、`GNU_RELRO`、`BIND_NOW`、`BTI+PAC`、最小 `DT_NEEDED` 与 0 密钥/0 二进制/0 隐私/100% SPDX。
   - **L3 黄金向量与虚拟 sysfs 端到端回放**：基于 RFC 2104 / RFC 4231 标准向量与独立虚拟 sysfs 夹具完整回放 6 大真实硬件充电与零轮询深睡场景。

---

## 3. 快速上手（宿主机快测与完整跨架构验证）

```sh
# 1. 宿主机基础快测（零外部 OHOS SDK 依赖，与 CI 口径一致）
python3 scripts/check_repo_hygiene.py --root .
make host test-obs test-npu test-timvx-aot

# 2. open-batterysecret 完整跨架构验证（6 模式 L1 + L2 + L3）
# 运行前须在本地配置 aarch64-linux-ohos sysroot 与 LLVM builtins。
make verify
```

其余子模块（`vpu-stateless/`、`npu-nnrt/`、`npu-timvx-aot/`、`camera-cdi/`、`modem-gpl2/`）分别提供独立的 Makefile 验证目标。

---

## 4. 相关仓库

- **官方文档站点**：[Xiaomi 15S Pro（`dijun` / 玄戒 `XRING O1`）专题文档](https://paeoniaos.github.io/docs/zh/devices/xiaomi-dijun)
- **PaeoniaOS BSP 适配消费者**：[`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)（`common/npu-bridge/`、`common/vpu-bridge/`、`common/ril-bridge/`）
- **配套开源内核与固件轨**：[`Hi-Jiajun/xiaomi-xring-o1-kernel-modules`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-kernel-modules)、[`Hi-Jiajun/xiaomi-xring-o1-firmware`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-firmware)、[`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree)

---

## 5. 开源许可证与合规

- **多目录许可证边界**：核心框架、`open-batterysecret/` 与 `scripts/` 采用 [`Apache-2.0`](LICENSE)；`vpu-stateless/`、`npu-nnrt/`、`npu-timvx-aot/` 与 `camera-cdi/` 采用 `Apache-2.0 OR MIT` 双许可（[`LICENSE-MIT`](LICENSE-MIT)）；`modem-gpl2/` 独立进程目录遵循独立 [`GPL-2.0-only`](modem-gpl2/LICENSE) 授权，严禁与 Apache-2.0 二进制链接。完整许可矩阵、第三方归属核查与标准引用见 [`NOTICE`](NOTICE)。
- **开源合规与贡献**：仅接收纯文本源码与配置（不含任何闭源固件或编译二进制），提交须附带 DCO 1.1 签名（`git commit -s`），详见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md) 与 [`CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。
- **非官方声明**：本项目为独立开源工程，与小米科技、玄戒科技、联发科、芯原、Vivante、华为、OpenHarmony 及 HarmonyOS 无隶属或背书关系，文中商标与硬件型号仅用于兼容说明。
