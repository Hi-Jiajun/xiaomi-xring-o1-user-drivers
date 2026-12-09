[English](README.md) | **简体中文**

# XRING O1 开源用户态驱动仓


面向玄戒 XRING O1 平台（适配小米 15S Pro 与小米平板 7 Ultra 等同芯设备）的操作系统中立、独立开源用户态驱动与硬件守护集合。统一支持主线 Linux（glibc / musl）与 OpenHarmony / HarmonyOS（`aarch64-linux-ohos` musl PIE），仓库内严守零闭源二进制、零原厂密钥字节、零隐私标识与 100% SPDX 合规红线。

## 目录拓扑与许可证物理隔离

| 子目录 | 阶段状态 | 开源许可证 | 职责边界 |
| :--- | :---: | :---: | :--- |
| [`open-batterysecret/`](open-batterysecret/) | 现役交付（U-1） | `Apache-2.0` | 纯 C11 零重型依赖事件驱动快充认证与公版 PPS 护栏守护（`NETLINK_KOBJECT_UEVENT` + `poll(-1)`，零定时轮询、零原厂密钥入仓） |
| [`vpu-stateless/`](vpu-stateless/) | 现役交付（U-3a + U-3b 码控） | `Apache-2.0 OR MIT` | 独立开源 `libxring_vpu_vcmd` 与 `xring-vpu-vcmd-ctl`：VCMD v1.5.0 指令流编解码、64 位 DMA 地址写回、双层 `vc9000d_pp0` 32 寄存器编码、H.264/HEVC/VP9/AV1 与 `VC8000E` VUI 生成、定点 HRD/VBV 开源码控（`xring_vpu_rc`，绕开原厂首帧 `QP>=26` 地板）及 `hw_build_id` 毒化拦截 |
| [`npu-nnrt/`](npu-nnrt/) | 现役交付（U-3b） | `Apache-2.0 OR MIT` | 独立开源 `libxring_npu_nnrt` 与 `xring-npu-ctl`：VIP9000 NanoQI MP6（`10 MiB` VIP-SRAM、`252 KiB` 可用 OCM）内核 `hpc` LP64 UAPI、Fail-Closed `VPMN` `0x00010020`/`0x00010021` NBG 解析/校验/合成器（支持 `XCRC` 篡改拦截与 `XRING_NPU_NBG_F_FORBID_XCRC`）、零拷贝 DMA-BUF 队列（W/W 与 R/W 重叠拦截 + 空闲 100% 释锁下电）、鸿蒙 `NNRT HDI v2.1` C 适配（`203+9` 算子）及校准后的 Bionic+musl 零 `ioctl` 离线 AOT 编译沙箱校验器 |
| [`npu-timvx-aot/`](npu-timvx-aot/) | 现役交付（U-3b TIM-VX） | `Apache-2.0 OR MIT` | 独立开源双 ABI 零 `ioctl` 离线 AOT 编译沙箱（外层 OHOS `musl` 启动器 `xring_aot_sandbox_launcher`，集成 Linux Landlock LSM + 97 指令叠加 seccomp-BPF + 原子外置 `.sha256` sidecar；内层 Android API 35 Bionic 单次工作进程 `xring-timvx-aotc`）与零 OpenVX 头文件 C++14 TIM-VX 平台适配层（`libtim_vx_xring_nnrt`，直连仓内 `npu-nnrt/`，修复上游 `GetOutputs()` 缺陷并提供零拷贝 `ImportDmaBufTensor()`） |
| [`camera-cdi/`](camera-cdi/) | 现役交付（U-4b） | `Apache-2.0 OR MIT` | 独立开源 `libxrisp_cdi` 专业 RAW 探索支线 |
| [`modem-gpl2/`](modem-gpl2/) | 现役交付（U-4a + U-4c） | `GPL-2.0-only` | 许可证严格物理隔离的独立可执行程序聚合目录（`OpenMIPC` / `OpenThinMD` / `OpenSpeechCCCI` 及补齐 XCAP `simservs` + VoWiFi `WFC_*`/IKEv2 控制面的 `xring-wfc-xcap-ctl`；RCS 运营商商用网关认证除外），仅作为独立进程通过 IPC/Socket 通信，严禁被 Apache-2.0 代码包含或链接 |
| [`scripts/`](scripts/) | 现役交付 | `Apache-2.0` | 仓库卫生门禁（`check_repo_hygiene.py`）与全自动 L1/L2/L3 确定性构建及防回归测试管道（`build_and_verify.py`） |

## 工程质量与四层防回归门禁

- **L1 宿主机并发与内存安全**：Normal + ASan+UBSan+LSan + TSan + Ubuntu 24.04 对齐 `-O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3`（Clang/GCC 双检）。
- **L2 确定性构建与安全门禁**：Linux 与 `aarch64-linux-ohos` musl PIE 双遍确定性构建 `R1 == R2`，强制校验 `fchmod=0`、`chmod=0`、`TEXTREL=0`、`GNU_RELRO`、`BIND_NOW`、`BTI+PAC`、最小 `DT_NEEDED` 与 0 密钥/0 二进制/0 隐私/100% SPDX。
- **L3 黄金向量与虚拟 sysfs 端到端回放**：基于 RFC 2104 / RFC 4231 标准向量与独立虚拟 sysfs 夹具完整回放 6 大真实硬件充电与零轮询深睡场景。

## 快速验证

```sh
python3 scripts/check_repo_hygiene.py --root .
make verify
```
