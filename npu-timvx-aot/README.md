**English** | [简体中文](README.zh-CN.md)

# npu-timvx-aot (`libtim_vx_xring_nnrt` + Dual-ABI Zero-IOCTL AOT Sandbox)

Licensed under `Apache-2.0 OR MIT` (Station **`U-3b`**).

Independent, Dual-ABI zero-`ioctl` offline AOT compiler sandbox and zero-OpenVX C++14 TIM-VX platform adapter backed exclusively by the in-repo open-source [`../npu-nnrt/`](../npu-nnrt/) runtime (`libxring_npu_nnrt`) for the Xiaomi XRING O1 **VeriSilicon VIP9000 NanoQI MP6** NPU.

## Architecture (Strict Dual-ABI Process Boundary)

1. **Outer OpenHarmony `musl` Layer (`aarch64-linux-ohos`)**:
   - **`xring_aot_sandbox_launcher`** (`src/xring_aot_sandbox_launcher.c`, `src/xring_aot_sandbox_seccomp.c`, `src/xring_aot_nbg_sidecar.c`):
     - Audits all paths, symlinks, non-root `uid`/`gid`, resource limits (`RLIMIT_CORE=0`, `RLIMIT_AS` default `16384 MiB` / range `16..65536 MiB` to cover OS4 Bionic Scudo `8,448 MiB` `PROT_NONE|MAP_NORESERVE` virtual reservation while keeping an effective ceiling, `RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, `RLIMIT_NPROC`), and strict allowlisted environment variables Fail-Closed before `fork()`.
     - Enforces unprivileged Linux **Landlock LSM** filesystem confinement (blocking `/dev/*`, `/proc/*`, `/sys/*`, `/etc/*`, and any writes outside `work_dir`) and stacks a deterministic 97-instruction **seccomp-BPF** policy (`PRE_EXEC` -> `POST_EXEC`, allowing `ioctl(TCGETS)->ENOTTY`, blocking all other `ioctl`/sockets/W^X/`execve` with `EPERM`, and killing escape syscalls with `SECCOMP_RET_KILL_PROCESS`).
     - Validates compiled `VPMN v0x00010020` (`0x288`/`0x398` header) and `v0x00010021` (`0x3B8` header, 36 sections) `.nb` containers with strict zero `+0x148..+0x14F` enforcement (zero in-place `"XCRC"` mutation) and seals/verifies atomic external `.sha256` sidecars (zero `chmod`/`fchmod`).
   - **`libtim_vx_xring_nnrt`** (`include/tim_vx_xring_nnrt_adapter.h`, `src/tim_vx_xring_nnrt_adapter.cc`):
     - Pure open-source C++14 (`-fno-exceptions -fno-rtti`, OHOS `std::__n1` compatible) implementation of TIM-VX `platform::IDevice` / `IExecutor` / `IExecutable` / `ITensorHandle` with zero `VX/vx.h` and zero `ovxlib` coupling.
     - Decouples `IDevice::Enumerate()` via thread-safe `platform_dispatch` deep-copy registration.
     - Explicitly overrides `IExecutable::GetOutputs()` to return `output_handles_` (fixing the upstream `platform.h:122` bug that returned `input_handles_`).
     - Adds zero-copy `XringNnrtExecutable::ImportDmaBufTensor()` enforcing `XRING_NPU_MAP_FLAG_ALL`, `guard_4k=true`, `IOMMU_READ`/`IOMMU_WRITE` direction checks, and low-fd (`<16`) `F_DUPFD_CLOEXEC` lifting (Fail-Closed on `EBADF`).
     - Validates untouched `.nb` binaries via external SHA-256 sidecar digest and `XRING_NPU_NBG_F_FORBID_XCRC` before waking the NPU session.
2. **Inner Android Bionic Worker Layer (`aarch64-linux-android35`)**:
   - **`xring-timvx-aotc`** (`src/xring_timvx_aotc.c`):
     - Isolated one-shot Bionic PIE worker (`DT_NEEDED=[libdl.so, libc.so]`) that arms `POST_EXEC` seccomp-BPF before `dlopen()` of the bare `libOpenVX.so` SONAME, provides independent `property_get()` / `__android_log_*` / `gcoOS_QueryCurrentProcessName()` interposers (zero `/dev/__properties__`, `logd`, or `/proc/<pid>/cmdline` access under Landlock LSM), and emits untouched raw `VPMN` `.nb` output.

## Compliance Boundaries

- **Zero proprietary binaries, headers, or model blobs** in git (no `.so`, `.nb`, `.bin`, `VX/vx.h`, or closed compiler references).
- **Zero GPL-2.0 linkage** (100% dual-licensed `Apache-2.0 OR MIT`).
- **Zero `chmod`/`fchmod`**, **zero `abort`/`assert`**, **zero `__emutls_get_address`**, **zero host path leaks**.

## Quick Start

```sh
# Standalone host build & unit tests (links in-repo ../npu-nnrt directly)
make -C npu-timvx-aot host test

# Full multi-mode (O2/FORTIFY=3/GCC/ASan+UBSan+LSan/3x TSan) + Dual-ABI R1==R2
# + live qemu-aarch64 OHOS musl + live Linux kernel Landlock/seccomp verification
python3 -B npu-timvx-aot/scripts/build_and_verify_timvx_aot.py \
    --out-dir ../../outputs/u3b-timvx-aot-verify \
    --work-dir ../../.build_tmp/u3b-timvx-aot-verify
```
