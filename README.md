**English** | [简体中文](README.zh-CN.md)

# XRING O1 Open Userspace Drivers

[![CI](https://github.com/Hi-Jiajun/xiaomi-xring-o1-user-drivers/actions/workflows/ci.yml/badge.svg)](https://github.com/Hi-Jiajun/xiaomi-xring-o1-user-drivers/actions/workflows/ci.yml) [![Latest Release](https://img.shields.io/github/v/release/Hi-Jiajun/xiaomi-xring-o1-user-drivers?include_prereleases&label=Release)](https://github.com/Hi-Jiajun/xiaomi-xring-o1-user-drivers/releases) [![License: Apache-2.0 (Core)](https://img.shields.io/badge/License-Apache--2.0_Core-23644C)](#5-license-and-compliance) [![Docs Portal](https://img.shields.io/badge/Docs-PaeoniaOS_Portal-D62846)](https://paeoniaos.github.io/docs/devices/xiaomi-dijun)

> **Official Documentation**: [Xiaomi 15S Pro (`dijun` / `XRING O1`) Open Drivers Track — PaeoniaOS Docs Portal](https://paeoniaos.github.io/docs/devices/xiaomi-dijun)  
> **Zero Proprietary Assets**: Zero vendor binaries, zero proprietary SDK headers, and strictly 0 bytes of vendor HMAC keys or session seed tables.

OS-neutral, independent open-source userspace drivers and hardware control daemons for the Xiaomi XRING O1 platform (covering Xiaomi 15S Pro and Xiaomi Pad 7 Ultra). Designed to run across mainline Linux (glibc / musl), OpenHarmony / HarmonyOS (`aarch64-linux-ohos` musl PIE), and Android-independent userspace stacks with zero proprietary binaries and zero vendor cryptographic key material.

---

## 1. Repository Layout and License Boundaries

| Directory | Status | License | Scope |
| :--- | :---: | :---: | :--- |
| [`open-batterysecret/`](open-batterysecret/) | Active (U-1) | `Apache-2.0` | Pure C11, event-driven charging authentication and USB-PD PPS guardrail daemon (`NETLINK_KOBJECT_UEVENT` + `poll(-1)`, zero periodic polling, zero vendor keys) |
| [`vpu-stateless/`](vpu-stateless/) | Frozen Reference (U-3a) | `Apache-2.0 OR MIT` | Independent `libxring_vpu_vcmd` + `xring-vpu-vcmd-ctl`: VCMD v1.5.0 encoder/parser, 64-bit DMA address pair helper, dual-layer `vc9000d_pp0` 32-reg encoder, H.264/HEVC/VP9/AV1 & minimal `VC8000E` BT.709/BT.2020 VUI generators, fixed-point HRD/VBV rate control (`xring_vpu_rc`, bypassing OEM `QP>=26` floor), and Fail-Closed `hw_build_id` poison guard |
| [`npu-nnrt/`](npu-nnrt/) | Optional Switch (U-3b) | `Apache-2.0 OR MIT` | Independent `libxring_npu_nnrt` + `xring-npu-ctl`: VIP9000 NanoQI MP6 (`10 MiB` VIP-SRAM, `252 KiB` usable OCM) verified `hpc` LP64 UAPI, Fail-Closed `VPMN` `0x00010020`/`0x00010021` NBG validator/synthesizer (`XCRC` tamper guard + `XRING_NPU_NBG_F_FORBID_XCRC`), zero-copy DMA-BUF queue with W/W & R/W overlap rejection and idle power release, OpenHarmony `NNRT HDI v2.1` C adapter (`203+9` ops), and calibrated Bionic+musl zero-`ioctl` offline AOT sandbox checker |
| [`npu-timvx-aot/`](npu-timvx-aot/) | Optional Switch (U-3b TIM-VX) | `Apache-2.0 OR MIT` | Independent Dual-ABI zero-`ioctl` offline AOT compiler sandbox (`xring_aot_sandbox_launcher` with Landlock LSM + 97-insn stacked seccomp-BPF + atomic external `.sha256` sidecar + inner Bionic `xring-timvx-aotc`) and zero-OpenVX C++14 TIM-VX platform adapter (`libtim_vx_xring_nnrt`, OHOS `std::__n1` musl, linking in-repo `npu-nnrt/`, fixing upstream `GetOutputs()`, and adding zero-copy `ImportDmaBufTensor()`) |
| [`camera-cdi/`](camera-cdi/) | Frozen Reference (U-4b) | `Apache-2.0 OR MIT` | Independent `libxrisp_cdi` raw capture prototype (`TOPIC_PPM` RPC) |
| [`modem-gpl2/`](modem-gpl2/) | Frozen Reference (U-4a/c) | `GPL-2.0-only` | Strict license-isolated standalone executable aggregation boundary (`OpenMIPC`, `OpenThinMD`, `OpenSpeechCCCI`, and `xring-wfc-xcap-ctl` for XCAP `simservs` + VoWiFi `WFC_*`/IKEv2 control plane; RCS carrier gateway auth excluded) communicating strictly over IPC/sockets; never statically or dynamically linked into Apache-2.0 binaries |
| [`scripts/`](scripts/) | Active | `Apache-2.0` | Automated repository hygiene gate (`check_repo_hygiene.py`) and deterministic L1/L2/L3 build and verification pipeline (`build_and_verify.py`) |

---

## 2. Compliance and Security Guarantees

1. **Zero Proprietary Assets**: No vendor binaries (`.so`, `.ko`, `.img`, `.bin`, `.ta`), no proprietary SDK headers, and strictly **0 bytes** of vendor HMAC keys or session seed tables exist in this repository.
2. **Strict License Isolation**: Apache-2.0 / MIT components never include headers from or link against `modem-gpl2/` (which carries its own `GPL-2.0-only` license as standalone IPC-only executables).
3. **Three-Layer Deterministic and Hardened Builds (`open-batterysecret` `make verify`)**:
   - L1: 6-mode host unit tests (5 build configurations across Normal, ASan+UBSan+LSan, TSan, and `-O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3` on Clang/GCC, plus standalone Makefile host tests).
   - L2: Dual-pass deterministic builds (`R1 == R2`) for Linux and `aarch64-linux-ohos` musl PIE, enforcing `fchmod=0`, `chmod=0`, `TEXTREL=0`, `GNU_RELRO`, `BIND_NOW`, `BTI+PAC`, minimal `DT_NEEDED`, and 100% SPDX coverage.
   - L3: Golden vector verification (RFC 4231 / RFC 2104 HMAC-SHA256) and independent virtual sysfs end-to-end replay across all 6 hardware charging scenarios.

---

## 3. Quick Start (Host Quick Tests vs Full Cross-Arch Verification)

```sh
# 1. Host quick verification (zero external OHOS SDK required; matches CI)
python3 scripts/check_repo_hygiene.py --root .
make host test-obs test-npu test-timvx-aot

# 2. Full L1 (6 modes) + L2 + L3 cross-arch pipeline for open-batterysecret
# Requires a local aarch64-linux-ohos sysroot and LLVM builtins configured in the environment.
make verify
```

Other subsystems (`vpu-stateless/`, `npu-nnrt/`, `npu-timvx-aot/`, `camera-cdi/`, `modem-gpl2/`) provide dedicated per-module Makefile targets alongside `test-obs`, `test-npu`, and `test-timvx-aot`.

---

## 4. Related Repositories

- **Official Documentation Portal**: [Xiaomi 15S Pro (`dijun` / `XRING O1`) Guide](https://paeoniaos.github.io/docs/devices/xiaomi-dijun)
- **PaeoniaOS BSP Consumers**: [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp) (`common/npu-bridge/`, `common/vpu-bridge/`, `common/ril-bridge/`)
- **Companion Kernel & Firmware Track**: [`Hi-Jiajun/xiaomi-xring-o1-kernel-modules`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-kernel-modules), [`Hi-Jiajun/xiaomi-xring-o1-firmware`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-firmware), [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree)

---

## 5. License and Compliance

- **Multi-License Directory Boundaries**: Core framework, `open-batterysecret/`, and `scripts/` are licensed under [`Apache-2.0`](LICENSE); `vpu-stateless/`, `npu-nnrt/`, `npu-timvx-aot/`, and `camera-cdi/` are dual-licensed under `Apache-2.0 OR MIT` ([`LICENSE-MIT`](LICENSE-MIT)); `modem-gpl2/` standalone IPC binaries reside in an isolated [`GPL-2.0-only`](modem-gpl2/LICENSE) directory and are never linked into Apache-2.0 binaries. See [`NOTICE`](NOTICE) for the consolidated license matrix, third-party attribution audit, and standards references.
- **Compliance & Contributing**: Source and configuration only (zero proprietary binaries); commits require DCO 1.1 sign-off (`git commit -s`). See [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md) and [`CONTRIBUTING.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md).
- **Non-Affiliation**: Independent open-source project, not affiliated with Xiaomi Corporation, X-Ring technologies Inc., MediaTek Inc., VeriSilicon, Vivante, Huawei, OpenHarmony, or HarmonyOS; trademarks and hardware identifiers are used strictly for device compatibility.
