**English** | [简体中文](README.zh-CN.md)

# XRING O1 Open Userspace Drivers


OS-neutral, independent open-source userspace drivers and hardware control daemons for the Xiaomi XRING O1 platform (covering Xiaomi 15S Pro and Xiaomi Pad 7 Ultra). Designed to run cleanly across mainline Linux (glibc / musl), OpenHarmony / HarmonyOS (`aarch64-linux-ohos` musl PIE), and Android-independent userspace stacks with zero proprietary binaries and zero vendor cryptographic key material.

## Repository Layout and License Boundaries

| Directory | Status | License | Scope |
| :--- | :---: | :---: | :--- |
| [`open-batterysecret/`](open-batterysecret/) | Active (U-1) | `Apache-2.0` | Pure C11, event-driven charging authentication and USB-PD PPS guardrail daemon (`NETLINK_KOBJECT_UEVENT` + `poll(-1)`, zero periodic polling, zero vendor keys) |
| [`vpu-stateless/`](vpu-stateless/) | Active (U-3a + U-3b RC) | `Apache-2.0 OR MIT` | Independent `libxring_vpu_vcmd` + `xring-vpu-vcmd-ctl`: VCMD v1.5.0 encoder/parser, 64-bit DMA address pair helper, dual-layer `vc9000d_pp0` 32-reg encoder, H.264/HEVC/VP9/AV1 & minimal `VC8000E` BT.709/BT.2020 VUI generators, fixed-point HRD/VBV rate control (`xring_vpu_rc`, bypassing OEM `QP>=26` floor), and Fail-Closed `hw_build_id` poison guard |
| [`npu-nnrt/`](npu-nnrt/) | Active (U-3b) | `Apache-2.0 OR MIT` | Independent `libxring_npu_nnrt` + `xring-npu-ctl`: VIP9000 NanoQI MP6 (`10 MiB` VIP-SRAM, `252 KiB` usable OCM) verified `hpc` LP64 UAPI, Fail-Closed `VPMN` `0x00010020`/`0x00010021` NBG validator/synthesizer (`XCRC` tamper guard + `XRING_NPU_NBG_F_FORBID_XCRC`), zero-copy DMA-BUF queue with W/W & R/W overlap rejection and idle power release, OpenHarmony `NNRT HDI v2.1` C adapter (`203+9` ops), and calibrated Bionic+musl zero-`ioctl` offline AOT sandbox checker |
| [`npu-timvx-aot/`](npu-timvx-aot/) | Active (U-3b TIM-VX) | `Apache-2.0 OR MIT` | Independent Dual-ABI zero-`ioctl` offline AOT compiler sandbox (`xring_aot_sandbox_launcher` with Landlock LSM + 97-insn stacked seccomp-BPF + atomic external `.sha256` sidecar + inner Bionic `xring-timvx-aotc`) and zero-OpenVX C++14 TIM-VX platform adapter (`libtim_vx_xring_nnrt`, OHOS `std::__n1` musl, linking in-repo `npu-nnrt/`, fixing upstream `GetOutputs()`, and adding zero-copy `ImportDmaBufTensor()`) |
| [`camera-cdi/`](camera-cdi/) | Active (U-4b) | `Apache-2.0 OR MIT` | Independent `libxrisp_cdi` raw capture prototype (`TOPIC_PPM` RPC) |
| [`modem-gpl2/`](modem-gpl2/) | Active (U-4a + U-4c) | `GPL-2.0-only` | Strict license-isolated standalone executable aggregation boundary (`OpenMIPC`, `OpenThinMD`, `OpenSpeechCCCI`, and `xring-wfc-xcap-ctl` for XCAP `simservs` + VoWiFi `WFC_*`/IKEv2 control plane; RCS carrier gateway auth excluded) communicating strictly over IPC/sockets; never statically or dynamically linked into Apache-2.0 binaries |
| [`scripts/`](scripts/) | Active | `Apache-2.0` | Automated repository hygiene gate (`check_repo_hygiene.py`) and deterministic L1/L2/L3 build and verification pipeline (`build_and_verify.py`) |

## Compliance and Security Guarantees

1. **Zero Proprietary Assets**: No vendor binaries (`.so`, `.ko`, `.img`, `.bin`, `.ta`), no proprietary SDK headers, and strictly **0 bytes** of vendor HMAC keys or session seed tables exist in this repository.
2. **Strict License Isolation**: Apache-2.0 / MIT components never include headers from or link against `modem-gpl2/` (which carries its own `GPL-2.0-only` license as standalone IPC-only executables).
3. **Deterministic and Hardened Builds**:
   - L1: Host unit tests under Normal, ASan+UBSan+LSan, TSan, and `-O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3` (both Clang and GCC).
   - L2: Dual-pass deterministic builds (`R1 == R2`) for Linux and `aarch64-linux-ohos` musl PIE, enforcing `fchmod=0`, `chmod=0`, `TEXTREL=0`, `GNU_RELRO`, `BIND_NOW`, `BTI+PAC`, minimal `DT_NEEDED`, and 100% SPDX coverage.
   - L3: Golden vector verification (RFC 4231 / RFC 2104 HMAC-SHA256) and independent virtual sysfs end-to-end replay across all 6 hardware charging scenarios.

## Quick Start

```sh
# Run repository hygiene gate
python3 scripts/check_repo_hygiene.py --root .

# Build open-batterysecret for Linux host and run L1 + L2 + L3 gates
make verify
```
