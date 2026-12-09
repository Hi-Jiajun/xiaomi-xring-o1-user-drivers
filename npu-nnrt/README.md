**English** | [简体中文](README.zh-CN.md)

# npu-nnrt (`libxring_npu_nnrt` + `xring-npu-ctl`)

Licensed under `Apache-2.0 OR MIT` (Station **`U-3b`**).

Independent, OS-neutral C11 userspace runtime, strict NBG (`VPMN` `0x00010020` / `0x00010021`) container validator/synthesizer (with `XRING_NPU_NBG_F_FORBID_XCRC`), OpenHarmony **`NNRT HDI v2.1`** C protocol adapter, and calibrated offline AOT compiler zero-`ioctl` sandbox contract checker targeting the Xiaomi XRING O1 **VeriSilicon VIP9000 NanoQI MP6** NPU (`chipID=0x9000`, `chipVersion=0x9205`, `productID=0x0509000b`, `customerID=0x1000002b`, `10 MiB` dedicated VIP-SRAM, 44 TOPS INT8). See [`../npu-timvx-aot/`](../npu-timvx-aot/) for the companion Dual-ABI Landlock+seccomp AOT launcher and pure open-source C++14 TIM-VX platform adapter.

## Components

- **`libxring_npu_nnrt`** (`libxring_npu_nnrt.a` / `libxring_npu_nnrt.so.1`, exporting only `xring_npu_*` symbols):
  - `xring_npu_uapi.h`: LP64 UAPI structs and exact ioctl request codes verified against open-source XRING O1 kernel drivers (`hpc_cdev.c`, `hpc_rpmsg.c`, `hpc_mem.c`, `hpc_aon.c`, `hpc_mdr.c`, `xring_ocm.c`, `npu_freq_qos.c`, `O1_hpc.dtsi`, `O1_ocm.dtsi`, `O1_npu_freq.dtsi`) and `<linux/dma-heap.h>`, locked by compile-time `_Static_assert`.
  - `xring_npu_nbg.{h,c}`: Fail-Closed `VPMN` `0x00010020` (648-byte fixed header + 34-entry section directory + 116-byte tensor descriptors) parser, pairwise non-overlap & 64-bit overflow validator, `10 MiB` per-core VIP-SRAM quota checker (`[2, 2, 2, 2, 1, 1] MiB`), `AXI_SRAM == 0` guard, IEEE 754 positive-finite quantization scale checker (zero `libm`), bitwise IEEE 802.3 CRC-32 (`XCRC` single-byte tamper guard), FIPS 180-4 SHA-256, and deterministic `nbg-synth` container builder.
  - `xring_npu_runtime.{h,c}`: Thread-safe injectable device session (`struct xring_npu_dev_ops`), built-in deterministic virtual `/dev/hpc-*` mock backend, zero-copy DMA-BUF and OCM (`252 KiB` usable after DPU `4 MiB` carve-out) slot mapper enforcing `(map_flags & (MCU|NPU)) != 0`, reference-counted W/W and R/W overlap hazard rejection (across handle/fd, VIP IOVA, and MCU IOVA; R/R input sharing allowed), RPMSG 16-byte header / 20-byte cancel-all frame helpers, devfreq 4-byte LE Hz voting (`177/355/538/855/1200 MHz`), 100% idle power/QoS/fd teardown (`HDEV_RPMSG_FD_CLOSE` + `0 Hz` + close `/dev/hpc-cdev`), and symlink/FIFO-safe bounded file I/O (zero `chmod`/`fchmod`).
  - `xring_npu_nnrt.{h,c}`: Independent OpenHarmony `NNRT HDI v2.1` C adapter (`Device` / `PreparedModel` lifecycle, `PrepareModelFromModelCache`, `ExportModelCache`, `Run`, capability queries, dtype/perf-mode mapping, and `203 + 9 = 212` TIM-VX/ovxlib operator compatibility query table).
  - `xring_npu_sandbox.{h,c}`: Fail-Closed offline AOT compiler sandbox contract checker enforcing zero `/dev/*` access (zero `ioctl`), zero network, `PR_SET_NO_NEW_PRIVS`, seccomp zero-`ioctl` + `W^X`, read-only compiler/input mounts, non-root `uid`/`gid`, strict canonical path / traversal / symlink rejection, output containment inside `work_dir`, and strict environment allowlist.
- **`xring-npu-ctl`**: Standalone PIE CLI supporting `nbg-inspect`, `nbg-validate`, `nbg-synth`, `device-info`, `run-mock`, `nnrt-caps`, `sandbox-check`, and `selftest` (`--self-test`), all with `--json` output.

## Compliance Boundaries

- **Zero proprietary binaries or model blobs** (no `.so`, `.nb`, `.bin`, `.img`, or closed offline compiler files in git).
- **Zero proprietary SDK headers** and **zero GPL-2.0 linkage** (100% dual-licensed `Apache-2.0 OR MIT`).
- **Zero `libm` dependency** (`DT_NEEDED` strictly `["libc.so"]` on OHOS/Android and `["libc.so.6"]` on Linux).
- **Zero `chmod`/`fchmod`**, **zero `abort`/`assert` in library/CLI objects**, **zero `__emutls_get_address`**.

## Quick Start

```sh
# Standalone host build & unit test
make -C npu-nnrt host test

# Run full L1 (6-mode + pattern-init + 5x TSan + 20k fuzz) + L2 (4-target R1==R2, ELF/BTI+PAC, negative hygiene) + L3 E2E
python3 -B npu-nnrt/scripts/build_and_verify_npu.py --out-dir ../../outputs/xring-o1-open-npu-u3b-20261204
```

See [docs/NPU-VIP9000-NNRT-PROTOCOL.md](docs/NPU-VIP9000-NNRT-PROTOCOL.md) for the verified UAPI table, NBG byte layout, kernel quirk workarounds, and honest L4 verification boundary.
