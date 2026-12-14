**English** | [简体中文](NPU-VIP9000-NNRT-PROTOCOL.zh-CN.md)

# XRING O1 NPU (`VIP9000 NanoQI MP6`) & `NNRT HDI v2.1` Protocol Specification

> Independent engineering specification for station **`U-3b`** (`libxring_npu_nnrt` + `xring-npu-ctl`, dual-licensed `Apache-2.0 OR MIT`).
> Every entry explicitly declares its provenance tag:
> - **`[KERNEL-OSS]`**: Directly verified against open-source XRING O1 kernel driver sources and DeviceTree (`xring-modules/drivers/hpc/hrp/`, `ocm/`, `npufreq/`, `O1_*.dtsi`).
> - **`[RO-EMPIRICAL]`**: Read-only verified from platform documentation, binary headers, or prior live runtime logs (zero proprietary source imported).
> - **`[INDEPENDENT]`**: Independent userspace policy / integrity / interface mapping derived from public standards (IEEE 802.3 CRC-32, FIPS 180-4 SHA-256, OpenHarmony NNRT HDI v2.1).
> - **`[PENDING-L4]`**: Requires on-device hardware execution (`HOLDING_DEVICE_LEASE`) to confirm against live firmware/MCU behavior.

---

## 1. Silicon Identity and On-Chip Memory Topology

| Property | Value | Provenance |
| :--- | :--- | :---: |
| Accelerator core | 6-core VeriSilicon **VIP9000 NanoQI MP6** | `[RO-EMPIRICAL]` |
| `chipID` / `chipVersion` | `0x9000` / `0x9205` | `[RO-EMPIRICAL]` |
| `productID` / `customerID` | `0x0509000B` / `0x1000002B` (`NBG hw_target`) | `[RO-EMPIRICAL]` |
| Per-core compute units | `NumShaderCores = 2`, `NNCoreCount = 16`, `NNMadPerCore = 64` (peak 44 TOPS INT8) | `[RO-EMPIRICAL]` |
| Dedicated **VIP-SRAM** | **`10 MiB` (`0x00A00000` B)**: `[2, 2, 2, 2, 1, 1] MiB` per core | `[RO-EMPIRICAL]` |
| Dedicated **AXI-SRAM** | **`0 B`** (`axi_sram_size` must be `0`) | `[RO-EMPIRICAL]` |
| Shared **OCM** (`ocm@E9820000`) | DT `reg = 0x8_4000_0000`, size `0x440000` (`4.25 MiB`) | `[KERNEL-OSS]` (`O1_ocm.dtsi:16`) |
| OCM DPU hard carve-out | First **`4.00 MiB`** (`0x400000` B) reserved for DPU | `[KERNEL-OSS]` (`xring_ocm.c:39,592-593`) |
| OCM NPU usable pool | Raw `end - start - DPU_USED_SIZE = 0x3FFFF` (`262,143` B; off-by-one vs `resource_size`); `gen_pool_create(12, -1)` exposes **63 x 4 KiB = `252 KiB` (`0x3F000` B)** | `[KERNEL-OSS]` (`xring_ocm.c:593-594`) |
| Devfreq 5-point OPP table | `177`, `355`, `538`, `855`, `1200` MHz (`177000000` .. `1200000000` Hz) | `[KERNEL-OSS]` (`O1_npu_freq.dtsi:25-43`) |
| Dynamic VIP SMMU heaps (`0..6`) | `iova-start = 0x00800000`, `iova-len = 0xFF800000` (4 GiB ceiling), `sid = 0x5..0xB`, `ssid = 0xB..0x11`, IDR `1..7` | `[KERNEL-OSS]` (`O1_hpc.dtsi:123-219`, `hpc_mem.c:773`) |
| Static MCU SMMU heap (`7`) | `iova-start = 0xA0000000`, `iova-len = 0x40000000` (1 GiB), `sid = 0xC`, `ssid = 0x12`, `dynamic = 0` | `[KERNEL-OSS]` (`O1_hpc.dtsi:221-234`) |
| VDSP subsystem (`xrp`) | Separate Cadence Xtensa DSP (`/dev/xvp_boot`, `VDSP_IOCTL_*`, `XRP_IOCTL_*`); NOT mixed into VIP9000 `hrp` runtime | `[KERNEL-OSS]` (`xrp_boot.c`, `xrp_kernel_defs.h`) |

> **Critical Warning (VIP-SRAM vs OCM)**: Do NOT treat `/dev/ocm-buf` as the 10 MiB NPU cache. VIP-SRAM is dedicated hardware SRAM inside the 6 VIP9000 cores (`[2, 2, 2, 2, 1, 1] MiB`), whereas `/dev/ocm-buf` only has `252 KiB` of page-aligned space remaining after the DPU 4 MiB carve-out. `libxring_npu_nnrt` strictly enforces both limits independently: cumulative VIP-SRAM `<= 10 MiB` (and per-model core-count cap: `1->2, 2->4, 3->6, 4->8, 5->9, 6->10 MiB`) and OCM `<= 252 KiB`.

---

## 2. Verified Kernel UAPI Device Nodes & LP64 IOCTL Table `[KERNEL-OSS]`

All ioctl encodings follow the Linux generic `_IOC(dir, type, nr, size)` layout (identical on `aarch64` and `x86_64` LP64) and are compile-time verified with `_Static_assert` in `include/xring_npu_uapi.h`.

| Device Node | Symbol | Request Code | Argument Struct / Size | Kernel Source |
| :--- | :--- | :---: | :--- | :--- |
| `/dev/hpc-cdev` | `HDEV_BOOT` | `0x00005800` | none (`_IO('X', 0)`) | `hpc_cdev.c:33` |
| `/dev/hpc-cdev` | `HDEV_QUREY_BOOT_STATUS` | `0x00005801` | returns `atomic_read(&hdev->power)` (`_IO('X', 1)`) | `hpc_cdev.c:35,178` |
| `/dev/hpc-cdev` | `HDEV_QUREY_TEMP` | `0xC0085802` | `struct hpc_tsens_info` (`8 B`: `int32 id, int32 temp`) | `hpc_cdev.c:28-37` |
| `/dev/hpc-rpmsg` | `HDEV_DMA_BUFF_MAP` | `0xC03C5800` | `struct hpc_rpmsg_mem_info` (`60 B = 0x3C`) | `hpc_rpmsg.c:89-90` |
| `/dev/hpc-rpmsg` | `HDEV_DMA_BUFF_UNMAP` | `0xC03C5801` | `struct hpc_rpmsg_mem_info` (`60 B = 0x3C`) | `hpc_rpmsg.c:92-93` |
| `/dev/hpc-rpmsg` | `HDEV_RPMSG_FD_CLOSE` | `0x00005802` | none (`_IO('X', 2)`) | `hpc_rpmsg.c:95-96` |
| `/dev/hpc-heap` | `HDEV_MEM_HEAP_ALLOC` | `0x80045800` | `int32_t id` (`1..7`, `_IOR('X', 0, s32)`) | `hpc_mem.c:28-29,773` |
| `/dev/hpc-aon` | `HADEV_BOOT` | `0x00005800` | none (`_IO('X', 0)`) | `hpc_aon.c:29` |
| `/dev/hpc-aon` | `HADEV_EXIT` | `0x00005801` | none (`_IO('X', 1)`) | `hpc_aon.c:30` |
| `/dev/hpc-mdr` * | `GET_LOG_LEVEL` | `0xC0084D00` | `uint64_t` (`unsigned long`, `8 B`) | `hpc_mdr.c:24` |
| `/dev/hpc-mdr` * | `SET_LOG_LEVEL` | `0xC0084D01` | `uint64_t` (`8 B`) | `hpc_mdr.c:25` |
| `/dev/hpc-mdr` * | `GET_AINR_DUMP_REF` | `0xC0084D02` | `struct hpc_ainr_dump_ref_msg` (`8 B`) | `hpc_mdr.c:26` |
| `/dev/hpc-mdr` * | `GET_LOG_INFO` | `0xC0184D03` | `struct hpc_log_info` (`24 B`) | `hpc_mdr.c:27` |
| `/dev/ocm-buf` | `OCM_ALLOC` | `0xC0084F01` | `struct ocm_buf_info` (`8 B`: `int32 fd, uint32 size`) | `xring_ocm.c:34` |
| `/dev/ocm-buf` | `OCM_FREQ` | `0xC0044F02` | `enum ocm_clk_rate_e` (`4 B`: `0..3`) | `xring_ocm.c:35` |
| `/dev/dma_heap/system` | `DMA_HEAP_IOCTL_ALLOC` | `0xC0184800` | `struct dma_heap_allocation_data` (`24 B`) | `<linux/dma-heap.h>` |
| DMA-BUF fd | `DMA_BUF_IOCTL_SYNC` | `0x40086200` | `struct xring_npu_dma_buf_sync` (`8 B`: `uint64_t flags`; `READ=1, WRITE=2, START=0, END=4`) | `<linux/dma-buf.h>` |
| `/dev/npu_freq_qos_{min,max}` | `write(fd, &hz_le32, 4)` | file I/O | 4-byte LE `int32_t` in Hz (`0` releases vote); non-4B writes parse base-16 ASCII | `npu_freq_qos.c:182-202` |

\* Note: `/dev/hpc-mdr` is compiled in open-source debug trees (`hpc_mdr.c:656`) but is **absent in production OS4.0.5.0 kernels** (`[RO-EMPIRICAL]`, yielding real device mask `0xF7` without bit 3). Callers must never treat `/dev/hpc-mdr` as mandatory.

### 2.1 `struct hpc_rpmsg_mem_info` Byte Layout (`60 B = 0x3C`, LP64) `[KERNEL-OSS]`

From `hpc_internal.h:290-312`:

| Offset | Size | Field | Notes |
| :---: | :---: | :--- | :--- |
| `+0x00` | 4 | `int32_t heap_status` | Output: `0` = OK, `1` = heap insufficient |
| `+0x04` | 4 | `int32_t fd` | DMA-BUF fd (`type=0`) or OCM IDR id (`type=1`) |
| `+0x08` | 4 | `uint32_t size` | Byte size; `UNMAP` matches strictly on `(fd, size)` (`hpc_rpmsg.c:477`) |
| `+0x0C` | 4 | `uint32_t type` | `0 = HPC_MEM_BUF_DMA`, `1 = HPC_MEM_BUF_OCM` |
| `+0x10` | 4 | `int32_t idr` | Dynamic VIP heap ID `1..7` from `/dev/hpc-heap` |
| `+0x14` | 20 | `struct hpc_rpmsg_mem_map_info mcu` | `flag(u8), flag4k(u8), pad[2], prot(i32), sid(i32), ssid(i32), da(u32)` |
| `+0x28` | 20 | `struct hpc_rpmsg_mem_map_info vip` | `flag(u8), flag4k(u8), pad[2], prot(i32), sid(i32), ssid(i32), da(u32)` |

Note: Explicit `uint8_t pad[2]` is zero-initialized before every ioctl so zero uninitialized stack padding reaches `copy_from_user()`.

### 2.2 Verified `/dev/hpc-rpmsg` Dual-FD Wire Protocol & NTD/VTD/PatchIO Layout `[KERNEL-OSS]` & `[RO-EMPIRICAL]`

#### Dual-FD Topology & DMA-BUF Cache Maintenance
- **Control fd (`ctrl_fd`)**: Session-owned `/dev/hpc-rpmsg` fd handling `HDEV_DMA_BUFF_MAP/UNMAP` (`IOMMU_READ | IOMMU_WRITE | IOMMU_CACHE = 0x7`), `SUBMIT_TASK (0x04)`, `CANCEL_TASK (0x15)`, `SET_POWER_MODE (0x18)`, `RELEASE_FREQ (0x10)`, `RELEASE_ALL (0x19)`, and `CANCEL_PID (0x64)`.
- **Per-stream fd (`stream_fd`)**: Independent `open("/dev/hpc-rpmsg", O_RDWR)` per stream (each creates a separate kernel `struct hpc_ept_device` with its own RX queue) handling `CREATE_STREAM (0x12)`, `LAUNCH_TASK (0x05)`, and `EXIT_STREAM (0x14)`. Always issue `HDEV_RPMSG_FD_CLOSE` (`0x5802`) prior to `close(stream_fd)`.
- **DMA-BUF Coherency (`DMA_BUF_IOCTL_SYNC = 0x40086200`)**: Because open-source `system_heap.c:477-481,519-520` iterates only `mapped` DMA-BUF attachments, `HDEV_DMA_BUFF_MAP` (`0x7`) **must precede** `DMA_BUF_IOCTL_SYNC`. Each input, output, command segment, `PatchIO`, and `NTD` buffer follows `alloc -> HDEV_DMA_BUFF_MAP(0x7) -> SYNC_START|SYNC_WRITE -> CPU write -> SYNC_END|SYNC_WRITE`; after `LAUNCH_TASK` completes, outputs follow `SYNC_START|SYNC_READ -> CPU readback -> SYNC_END|SYNC_READ`.

#### Common Request (`16 B`) & Response (`44 B = 0x2C`) Headers
- **TX Common Header (`struct xring_npu_rpmsg_hdr`, `16 B`)**: `+0x00 u32 process_id`, `+0x04 u32 thread_id`, `+0x08 u32 cmd`, `+0x0C u32 msg_id` (monotonic non-zero). Max VirtIO RPMSG frame size is `512 B`.
- **RX Common Header (`struct xring_npu_rpmsg_rsp_hdr`, `44 B = 0x2C`, live silicon frame `128 B`)**:
  - Live XRING O1 encrypted `npu.img` NuttX Cortex-M85 firmware replies with fixed **`128 B`** RPMSG frames (payload bytes beyond `44 B`/`48 B` are zero-padded; `rpmsg_transact_locked` always reads with a buffer `>= 128 B`).
  - `+0x00..+0x0F`: Echoed 16 B TX header (strictly verified against `process_id`, `thread_id`, `cmd`, and `msg_id`; any mismatch or `< 44 B` truncation fails closed with `-EBADMSG`). When `status != 0`, a 44 B error header preserves `fw_status` and returns `-EIO` even for commands whose success reply is 48 B.
  - `+0x10`: `int32_t status` (`0` = success, non-zero = MCU firmware error code).
  - `+0x14 / +0x1C / +0x24`: `ts_recv`, `ts_fw`, `ts_hw` (4-byte wire-aligned `lo`/`hi`). Verified on live silicon: each 8-byte slot carries an **elapsed duration** `struct timespec { u32 tv_sec; u32 tv_nsec; }` (NOT monotonic wall clocks; live control replies measured `ts_recv ~38..62 us > ts_fw ~19..33 us`, `ts_hw = (0, 0)`). `calc_hw_time_us()` directly decodes `tv_sec * 1e6 + tv_nsec / 1e3` when NuttX timespec format is present.
  - **Live Silicon SMMU Baseline (`HDEV_DMA_BUFF_MAP prot=0x7, flag4k=1`)**: Verified live mapping returns `mcu=(da=0xA0000000, sid=12, ssid=18)` and `vip=(da=0x00800000, sid=5, ssid=11)`.
  - **Live Silicon `0x19 RELEASE_ALL` Payload Contract**: `0x19 RELEASE_ALL` carries `{buf_mcu_da, byte_len >= 8, mcu_sid, mcu_ssid}` pointing to an SMMU-mapped and cache-synced DMA-BUF containing `[task_cnt, task_ids..., stream_cnt, stream_ids...]` (`[0, 0]` = 8 B empty lists). Never transmit an all-zero `payload[4]` on live `npu.img` (triggers Cortex-M85 `NPU_S_SYSRST`, `modid=0xC0000003`); standard 4-phase inference (`0x12 -> 0x04 -> 0x05 -> 0x15 -> 0x14`) does not invoke `0x19`.

#### Complete RPMSG Command Table (9 Opcodes) `[RO-EMPIRICAL]`

| Opcode | Command | FD Role | TX Size | RX Size | Payload Byte Offsets |
| :---: | :--- | :---: | :---: | :---: | :--- |
| `0x12` | `CREATE_STREAM` | `stream_fd` | `24 B` | `48 B` | TX: `+0x10 u32 stream_cfg0`, `+0x14 u32 rsv0`; RX: `+0x2C u32 stream_id` (`0` is valid) |
| `0x04` | `SUBMIT_TASK` | `ctrl_fd` | `48 B` | `48 B` | TX: `+0x10 u32 ntd_mcu_va`, `+0x14 u32 ntd_len` (4 KiB page-aligned), `+0x18 i32 mcu_sid`, `+0x1C i32 mcu_ssid`, `+0x20 i32 npu_sid`, `+0x24 i32 npu_ssid`, `+0x28 u32 ddr_freq` (**MHz**), `+0x2C u32 npu_freq` (**MHz**); RX: `+0x2C u32 task_id` (`0` is valid) |
| `0x05` | `LAUNCH_TASK` | `stream_fd` | `156 B` (`0x9C`) | `44 B` | TX: `+0x10 u32 stream_id`, `+0x14 u32 task_id`, `+0x18 u32 frame_num`, `+0x1C u32 trigger_vtd_num` (default `1`), `+0x20..+0x7F u32 vtd_ids[24]`, `+0x80 u32 patch_io_flag`, `+0x84 u32 vtd_patchio_va`, `+0x88 u32 vtd_patchio_len` (4 KiB page-aligned), `+0x8C u32 meta`, `+0x90 u32 rotation`, `+0x94 u32 ddr_freq` (**MHz**), `+0x98 u32 npu_freq` (**MHz**) |
| `0x15` | `CANCEL_TASK` | `ctrl_fd` | `20 B` | `44 B` | TX: `+0x10 u32 task_id` |
| `0x14` | `EXIT_STREAM` | `stream_fd` | `20 B` | `44 B` | TX: `+0x10 u32 stream_id` |
| `0x18` | `SET_POWER_MODE` | `ctrl_fd` | `20 B` | `48 B` | TX: `+0x10 u32 power_mode`; RX: `+0x2C u32 power_state` |
| `0x10` | `RELEASE_FREQ` | `ctrl_fd` | `24 B` | `44 B` | TX: `+0x10 u32 ddr_freq` (**MHz**), `+0x14 u32 npu_freq` (**MHz**) |
| `0x19` | `RELEASE_ALL` | `ctrl_fd` | `32 B` | `44 B` | TX: 16 B header + `{buf_mcu_da, byte_len >= 8, mcu_sid, mcu_ssid}` (synced DMA-BUF `[task_cnt, ..., stream_cnt, ...]`; all-zero causes `NPU_S_SYSRST`) |
| `0x64` | `CANCEL_PID` | `ctrl_fd` | `20 B` | None (mailbox) | TX: `+0x10 u32 target_pid` (`msg_id = 0x1001`, `[KERNEL-OSS]` `hpc_rpmsg.c:84-100,882-890`; no RX frame enqueued) |

Note on frequency units: `/dev/npu_freq_qos_min` takes **Hz** (`177000000..1200000000`), whereas RPMSG `SUBMIT_TASK` / `LAUNCH_TASK` / `RELEASE_FREQ` carry **MHz** (`npu_freq` in `355/538/855/1200`, `ddr_freq` in `836/1672/3608/6400`).

4-phase execution state machine: `CREATE_STREAM (0x12) -> SUBMIT_TASK (0x04) -> LAUNCH_TASK (0x05) -> 44 B RX verify -> CANCEL_TASK (0x15) -> EXIT_STREAM (0x14) -> HDEV_RPMSG_FD_CLOSE + close(stream_fd)` with deterministic error rollback ensuring `fd_delta == 0`.

#### NTD / VTD / Subtask / IOPatch / PatchIO 32-bit `mcu_va` Serialization `[RO-EMPIRICAL]`
- **Block order** (verified `[RO-EMPIRICAL]` NTD wire layout): `ntd_wire_hdr (0xDEC)` -> `cmd_para[N]` -> `cmd_para` 6 arrays -> `vtd_ptr_arr[N]` -> contiguous `vtd[N]` (`128 * N B`) -> per-VTD `cmd_desc` `patch16` blobs (strictly `patch_cnt * 16 B`), `subtasks[]`, and `io_patches[]` payloads.
- **`xring_npu_ntd_wire_hdr` (`3564 B = 0xDEC`)**: `+0x00 work_mode`, `+0x04 priority`, `+0x08 debug`, `+0x0C profiling`, `+0x10 network_num`, `+0x14 set_core` (boolean flag: `0` = scheduler default, `1` = explicit core pinning; NOT `core_count`), `+0x18..+0xDE3 usercase_para[3532]` (zeroed), `+0xDE4 u32 cmd_para_arr_mcu_va`, `+0xDE8 u32 vtd_ptr_arr_mcu_va`.
- **`xring_npu_ntd_cmd_para_wire` (`28 B = 0x1C`)**: `num, mcu_va_arr, size_arr` (4 KiB page-aligned DMA-BUF sizes matching `HDEV_DMA_BUFF_MAP`), `mcu_sid_arr, mcu_ssid_arr, npu_sid_arr, npu_ssid_arr`.
- **`xring_npu_vtd_wire` (`128 B = 0x80`)**: `+0x00 version = 0x00011007`, `+0x04 core_id[6]`, `+0x1C core_count`, `+0x20 vip_sram_size`, `+0x24 priority`, `+0x28 timeout`, `+0x2C task_type`, `+0x30..+0x3B` (`cycle, fps, bw`), `+0x3C/+0x50/+0x64` three `20 B` command descriptors (`+0x00 vip_da`, `+0x04 mcu_va`, `+0x08 size`, `+0x0C patch_cnt`, `+0x10 patch16_mcu_va`), `+0x78 subtask_count`, `+0x7C subtasks_mcu_va`.
- **`xring_npu_subtask_wire` (`72 B = 0x48`)**: three `20 B` command descriptors (`+0x00` = 160 B `init_states` FE preamble, `+0x14` = unused, `+0x28` = `main_cmd` + multi-core `patch16[]`), `+0x3C flags` (input `io_patch` group count), `+0x40 io_patch_count`, `+0x44 io_patches_mcu_va`.
- **`xring_npu_iopatch_wire` (`28 B = 0x1C`)**: `+0x00 type` (`3 = INPUT`, `4 = OUTPUT`), `+0x04 index`, `+0x08 size_align64` (`(tensor_raw_bytes + 63u) & ~63u`), `+0x0C count` (`K`), `+0x10 offsets_mcu_va` (`uint32_t[K]` target word `mcu_va` in cmd stream), `+0x14 src_offsets_mcu_va` (`uint32_t[K]` tensor byte offset), `+0x18 transformed_mcu_va` (`uint32_t[K]`: `0` = direct 32-bit write, `1` = 64B-aligned low 26-bit `bfxil >> 6`).
- **`PatchIO` Wire Encoding**: Contiguous per-network `{ u32 in_cnt; u32 in_vip_da[in_cnt]; u32 out_cnt; u32 out_vip_da[out_cnt]; }` serialized with 64-bit overflow checks and 4 KiB page-aligned backing length.
- **`run-hw` Bare `.nb` & `link-nbg` Contract `[INDEPENDENT]`**: Passing an executable bare `VPMN` `.nb` (`v0x00010020`/`v0x00010021`) to `xring-npu-ctl run-hw --model <bare.nb>` without `--cmd-bundle` automatically runs the pure C11 independent VIP9000 linker (`xring_npu_vip_link_nbg()` -> `xring_npu_session_exec_hw_nbg()`) against real SMMU-mapped DMA-BUF `(vip_da, mcu_va)` addresses and executes the 4-phase RPMSG transaction. Non-executable metadata-only `.nb` containers (e.g., `nbg-synth` with empty `STATES_TABLE`) fail closed with `-ENOTSUP` (`-95`). Offline/diagnostic linking is exposed via `xring-npu-ctl link-nbg --model <bare.nb> --out-bundle <xncb_v2> [--dump-dir <dir>] [--json]`. Legacy `"XNCB"` v1 `--cmd-bundle` files remain 100% compatible.

### 2.3 Documented Kernel Driver Quirks Handled Defensively `[KERNEL-OSS]`

1. **`if_memmap` unconditional increment (`hpc_rpmsg.c:914-920`)**: The kernel increments `heptdev->if_memmap` even if `hrpdev_buf_map()` fails. On clean close without `HDEV_RPMSG_FD_CLOSE`, `hrpdev_release()` stalls up to `5000 ms` waiting on `cancel_all_wait`. `libxring_npu_nnrt` always invokes `HDEV_RPMSG_FD_CLOSE` (`0x5802`) immediately prior to closing both the control `rpmsg_fd` and every per-stream `stream_fd`.
2. **Same-TGID `-EIO` during crash cancellation (`hpc_rpmsg.c:660`)**: Opening `/dev/hpc-rpmsg` while a prior fd in the same TGID is undergoing crash cancellation fails with `-EIO`; under normal operation, multiple `/dev/hpc-rpmsg` opens per process are supported (one control endpoint plus per-stream endpoints). `libxring_npu_nnrt` boots `/dev/hpc-cdev` first and opens both `ctrl_fd` and `stream_fd` with bounded retry (default 15 attempts).
3. **`put_map_mcu_iova` rollback quirk (`hpc_mem.c:555-556`)**: If MCU IOVA mapping fails after VIP IOVA mapping succeeds, the kernel calls `iommu_unmap(vip_heap->domain, vip.da + size, PAGE_SIZE)` unconditionally even when `vip.flag4k == false`. Enabling `guard_4k = true` on dual-mapped (`MCU | NPU`) DMA-BUF allocations is therefore recommended on stock kernels.
4. **`xring_ocm.c` uninitialized `ref_count`, no-op `release`, and swallowed `OCM_ALLOC` error (`xring_ocm.c:437,503-508,522-525`)**: `ocm_buf_alloc()` uses `kmalloc` without zeroing `oregion->ref_count`; `ocm_release()` is a literal `return 0;` (closing `/dev/ocm-buf` does NOT reclaim `gen_pool` allocations on unpatched stock kernels — only `hrpdev_ocm_buf_unmap()` -> `ocm_buf_put()` or a patched `K-6` kernel releases them); and `ocm_ioctl(OCM_ALLOC)` overwrites `ocm_buf_alloc()`'s error with `copy_to_user()`'s `0`, leaving `info.fd == 0` on allocation failure (`libxring_npu_nnrt` maps `oi.fd == 0` to `-ENOMEM`). When `HDEV_DMA_BUFF_MAP` fails while other OCM buffers are live, `libxring_npu_nnrt` retains the failed `aligned_sz` inside `ocm_used_bytes` so session accounting stays synchronized with unrecovered pool space until the last live OCM map closes `ocm_fd`. OCM usage should remain gated/minimal until paired with a patched kernel (`K-6`).
5. **Type-blind `HDEV_DMA_BUFF_UNMAP` lookup (`hpc_rpmsg.c:477`)**: `hrpdev_buf_unmap()` matches strictly on `(fd, size)` **without checking `type`**. Because OCM IDRs come from `idr_alloc(1, 16)`, a low DMA-BUF fd (`1..15`) with the same page-aligned size as an active OCM allocation would collide on unmap. `libxring_npu_nnrt` rejects cross-type `(fd, size)` duplicates with `-EEXIST`; callers mixing DMA-BUF and OCM on stock kernels should keep DMA-BUF fds `>= 16` (e.g. `fcntl(F_DUPFD_CLOEXEC, 16)`).
6. **PID-wide `CANCEL_PID (0x64)` vs per-task `CANCEL_TASK (0x15)`**: Open-source `hpc_rpmsg.c:322-323` uses `CANCEL_PID (0x64)` on abrupt release; runtime task teardown issues per-task `CANCEL_TASK (0x15)` on `ctrl_fd` followed by `EXIT_STREAM (0x14)` on `stream_fd`, reserving `CANCEL_PID (0x64)` for queued-job cancellation and teardown.
7. **`Memory::Map` flag floor & `IOMMU 0x7` default (`[RO-EMPIRICAL]`)**: Runtime mapping requires `(map_flags & (MCU|NPU)) != 0` (`0x2` or `0x4`; preferred `0x7`) and defaults IOMMU protection to `XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE | XRING_NPU_IOMMU_CACHE` (`0x7`). `xring_npu_buf_map_dmabuf()` rejects `0` and CPU-only `0x1` Fail-Closed with `-EINVAL`.

---

## 3. NBG (`VPMN` `0x00010020`) Container Contract & Security Validation

Plaintext OS4.0.5.0 `.nb` models use the `VPMN` v`0x00010020` format (`hw_target = 0x1000002B`, user-space zero signature verification except `*.sig` files `[RO-EMPIRICAL]`; whether encrypted `npu.img` MCU firmware performs secondary verification is `[PENDING-L4]`). Encrypted non-`VPMN` `.nb` blobs are rejected Fail-Closed with `-EBADMSG`.

### 3.1 Fixed Header (`648 B = 0x288`) `[RO-EMPIRICAL]`

| Offset | Size | Field | Strict Validation Rule |
| :---: | :---: | :--- | :--- |
| `+0x000` | 4 | `magic` | Must equal `0x4E4D5056` (`"VPMN"` LE) |
| `+0x004` | 4 | `version` | Must equal `0x00010020` |
| `+0x008` | 4 | `hw_target` | Must equal `0x1000002B` (unless `ALLOW_ANY_TARGET`; `0` and `0xFFFFFFFF` always rejected) |
| `+0x00C` | 64 | `network_name` | Non-empty printable ASCII (`0x20..0x7E`), NUL-terminated, all tail bytes `== 0x00` |
| `+0x04C` | 4 | `layer_count` | `0..65536`; `sec[2].size == layer_count * 76` |
| `+0x050` | 4 | `operation_count` | `1..131072`; `sec[3].size == operation_count * 32` |
| `+0x054` | 4 | `input_count` | `1..64`; `sec[0].size == input_count * 116` |
| `+0x058` | 4 | `output_count` | `1..64`; `sec[1].size == output_count * 116` |
| `+0x05C` | 24 | `feature_db` | `+0x060 core_count` must be `1..6`; `+0x06C` vendor feature tag (algorithm unverified offline) |
| `+0x074` | 212 | `reserved0[53]` | Strictly all `0x00` |
| `+0x148` | 8 | `xcrc_magic, xcrc_value` | `[INDEPENDENT]` Either `(0, 0)` (plain OS4 `.nb`) or `("XCRC"=0x43524358, IEEE CRC-32 over [0, len) with +0x14C zeroed)` |
| `+0x150` | 12 | `reserved1[3]` | Strictly all `0x00` |
| `+0x15C` | 4 | `pool_size` | `<= 1 GiB` (or stricter caller cap) |
| `+0x160` | 4 | `pool_align` | `0` or power-of-two `<= 4096` |
| `+0x164` | 8 | `axi_sram_{base,size}` | Both must be `0` (`AXI_SRAM_SIZE = 0` on XRING O1) |
| `+0x16C` | 12 | `vip_sram_{base,rsv,size}` | `base == 0` (aligned with single-core plain OS4 sample; multi-core `[PENDING-L4]`), `rsv == 0`; `vip_sram_size <= quota(core_count) <= 10 MiB` |
| `+0x178` | 272 | `sections[34]` | 34 pairs `{uint32 offset, uint32 size}`; 64-bit overflow-checked, `>= 0x288` if non-empty, pairwise disjoint, contiguous partition `0x288 + sum(size) == file_size` unless `ALLOW_GAPS` |

### 3.2 Tensor I/O Entry (`116 B = 0x74`) `[RO-EMPIRICAL]`

- `+0x00`: `dim_count` (`1..6`)
- `+0x04..+0x1B`: `dims[6]` (`dims[0..dim_count-1] >= 1`; unused tail entries must be `0` or `1`)
- `+0x1C`: `data_format` (`0..15`: `FP32, FP16, UINT8, INT8, UINT16, INT16, CHAR, BF16, INT32, UINT32, INT64, UINT64, FP64, INT4, UINT4, BOOL8`)
- `+0x20`: `data_type`
- `+0x24`: `quant_format` (`0=NONE, 1=DFP, 2=AFFINE_ASYM, 3=AFFINE_SYM_PC`)
- `+0x28`: `int32 zero_point_or_fl`
- `+0x2C`: `uint32 scale_f32_bits` (bit-level IEEE 754 check: `NaN`/`Inf`/negative always rejected; `AFFINE_ASYM` requires strictly positive finite `> 0`)
- `+0x30`: `reserved` (must be `0`)
- `+0x34..+0x73`: `name[64]` (non-empty printable ASCII, NUL-terminated, zero tail padding)

### 3.3 Single-Byte Tamper Guarantee `[INDEPENDENT]`

- Synthesized containers (`nbg-synth`, default `embed_xcrc=true`) embed `"XCRC"` at `+0x148` and IEEE 802.3 CRC-32 at `+0x14C`. Flipping **any single byte** anywhere in `[0, file_size)` — including the header, network name, reserved zeroes, the `"XCRC"` magic itself, the CRC word, section directory, tensor descriptors, layer/op metadata, or command payload — fails validation with `-EBADMSG`.
- Stripping `"XCRC"` to `(0, 0)` is rejected whenever `XRING_NPU_NBG_F_REQUIRE_INTEGRITY` (`--require-integrity`) is set unless the caller supplies an expected `--crc32` or `--sha256` digest.

### 3.4 Pure C11 Independent VIP9000 Command-Stream Linker (`xring_npu_vip_linker.c`) `[INDEPENDENT]` & `[RO-EMPIRICAL]`

Stage 2 replaces proprietary `libNBGlinker.so` with a 9-stage independent C11 VIP9000 linker supporting both `VPMN v0x00010020` (34 sections) and `v0x00010021` (36 sections, authoritative table: `sec[4/5]` `COEFF_HEADER`, `sec[6]` `NN_OP_DATA`, `sec[8]` `SH_OP_DATA`, `sec[9]` `40 B PATCH_DATA_TABLE`, `sec[18/24]` `SH_INSTR`, `sec[20/26]` `DYNA_STATES_DATA / STATES_TABLE`, `sec[22/23]` `LCD`):

1. **`hw_cfg` (52 B)**: XRING O1 defaults `vip_sram_base = 0x00400000`, `vip_sram_size = {2M,2M,2M,2M,1M,1M,0,0}`, `axi_sram_base = 0x80A00000`, `axi_sram_size = 0x00480000`, `hw_target = 0x1000002B`, `core_count = 6`. Real compiled model core count is decoded from `nn_version_packed & 0xFF` (`+0x064`).
2. **Command Memory Partitioning (64 B / 256 B aligned)**: `Command_Mem` holds `[NN descriptors (192 B each)] -> [256 B-aligned SH shader code] -> [64 B-aligned main_cmd (states_total + 24 B epilogue + 16 B NOP + 0x98 MCU zero tail)]`.
3. **160 B FE Preamble (`init_states`, 192 B allocated)**: Initializes VIP9000 FE registers, selects the `(feature_db_flags >> 12) & 3` coefficient base register (`0x08010E5F`/`68`/`69`/`6A`, `0` in absolute `0x2` mode or `coeff_hdr_vip_da >> 6` in `XRING_NPU_VIP_LINK_F_COEFF_BASE_REL` `0x402` mode), and appends the 8 B `LINK` (`0x40000000 | ((min(main_cmd_size, 0x7FFF8) + 7) >> 3)`, `main_cmd_vip_da`).
4. **Relocation, `>512 KiB` Inter-Chunk `LINK` Splitting, Multi-Core Sync & Grouped `io_patch`**: Applies all `sec[9]` patches across SH/NN/TP descriptors and `coeff_hdr` (including `OP_SH src=5 -> LCD/COEFF_MEM`, `src=6/7 -> PPU_INSTR_TABLE/PPU_Mem`, direct 32-bit and `bfxil >> 6` preserving top 6 opcode bits), inserts 8 B FE `LINK` splits whenever a command chunk exceeds `0x7FED8` bytes (`split_count`, max chunk `0x7FFF8`, last chunk `+0x120` tail pad clamped to `0x7FFF8`), inserts the 20th-NN-op `0x08016995` flush when `(feature_db_flags & 0x180) != 0`, emits up to `65,536` `16 B` `patch16[]` entries for `CHIP_SELECT (src=100)` and `MULTIVIP_SYNC (src=101, 16 + (N-1)*32 B)`, appends the 24 B epilogue + 16 B NOP, and builds deterministic grouped `28 B io_patch` records + `"XNCB"` v2 containers (`128 B` header + IEEE CRC-32 + source `.nb` SHA-256).

---

## 4. Zero-Copy Execution Queue & Overlap Hazard Rules `[INDEPENDENT]`

1. **Buffer protection**: Input tensor bindings require `IOMMU_READ`; output tensor bindings require `IOMMU_WRITE`.
2. **Same-command overlap rejection (`-EADDRINUSE`)**: Checked across all three addressing axes with overflow-safe 64-bit intervals:
   - Same buffer handle OR same `(buf_type, fd)` with overlapping `[offset, offset + length)`.
   - Both mapped on VIP SMMU (`vip_da != 0`) with overlapping `[vip_da + offset, vip_da + offset + length)`.
   - Both mapped on MCU SMMU (`mcu_da != 0`) with overlapping `[mcu_da + offset, mcu_da + offset + length)`.
   - **W/W** (output vs output) and **R/W** (input vs output) overlaps are rejected; **R/R** (input vs input) sharing is permitted and reference-counted per binding.
3. **Reference counting & idle power release**:
   - In-flight jobs hold references on their model (`inflight_refs`) and every bound buffer slot (`refcount`). Unloading a busy model or unmapping a busy buffer returns `-EBUSY`.
   - Once `active_models == 0`, `active_buffers == 0`, `inflight_jobs == 0`, and `idle_grace_ms` (default `1000 ms`, matching verified live teardown) elapses — or on `session_destroy()` — the runtime writes 4-byte LE `0` Hz to `/dev/npu_freq_qos_min`, closes the QoS fd, calls `HDEV_RPMSG_FD_CLOSE`, and closes `/dev/hpc-rpmsg`, `/dev/hpc-heap`, `/dev/ocm-buf`, and `/dev/hpc-cdev` so `npu_sys_pm_wksrc` returns to `0`.

---

## 5. Offline AOT Compilation Sandbox Isolation Boundary `[INDEPENDENT]`

Full offline compilation of arbitrary ONNX/TFLite/TIM-VX graphs into `VPMN` `.nb` graphs on XRING O1 is isolated from runtime inference:
- **Zero closed binaries in this repository** (`0 B` of proprietary compiler `.so` files).
- When a user invokes an optional offline AOT compiler extracted from their own device image (or runs compilation on a PC host), `xring_npu_sandbox_audit()` enforces:
  1. `allow_dev_ioctl == false` and `allow_dev_mount == false` (no `/dev/*`, `/proc/*`, or `/sys/*` paths);
  2. `allow_network == false` (no sockets);
  3. `no_new_privs == true`, `seccomp_zero_ioctl == true`, `allow_exec_write == false` (`W^X`);
  4. `compiler_ro_mount == true` and `input_ro_mount == true`;
  5. Unprivileged non-zero `uid` and `gid`, bounded `timeout_sec` (`1..600`) and `mem_limit_mib` (`16..65536`, recommended `16384` for Bionic Scudo `8.25 GiB` `PROT_NONE|MAP_NORESERVE` reservation);
  6. Canonical absolute paths rejecting `..`, `.`, `//`, control characters, backslashes, and symbolic link components; `output_nbg_path` strictly contained inside `work_dir`;
  7. Strict environment allowlist rejecting `LD_PRELOAD`, `LD_AUDIT`, `LD_LIBRARY_PATH`, `IFS`, etc.

---

## 6. OpenHarmony `NNRT HDI v2.1` Mapping `[INDEPENDENT]`

| NNRT HDI v2.1 Interface | `libxring_npu_nnrt` C Function | Behavior / Mapping |
| :--- | :--- | :--- |
| `GetDeviceName` / `GetVendorName` / `GetVersion` | `xring_npu_nnrt_query_caps()` | `"XRING-O1-VIP9000-NanoQI-MP6"`, `"Xiaomi-XRING"`, `2.1`, `ACCELERATOR (3)` |
| `GetSupportedOperations` | `xring_npu_nnrt_get_supported_ops()` | `203` primary + `9` custom = `212` op slots (`TIM-VX` / `ovxlib 1.2.19..1.2.22` count parity `[RO-EMPIRICAL]`; the 9 `CUSTOM_*` strings in `xring_npu_nnrt_custom_op_name()` are `[INDEPENDENT]` logical labels; Fail-Closed for `op_id >= 212`) |
| `IsDynamicInputSupported` | `caps.dynamic_input_supported` | `false` (static AOT NBG shapes; Fail-Closed) |
| `IsModelCacheSupported` | `caps.model_cache_supported` | `true` (`VPMN` `.nb` cache buffer) |
| `PrepareModelFromModelCache` | `xring_npu_nnrt_prepare_from_cache()` | Parses/validates NBG, checks VIP-SRAM quota, retains deterministic cache copy |
| `IPreparedModel::ExportModelCache` | `xring_npu_nnrt_export_cache()` | Exports byte-exact validated `.nb` cache |
| `IPreparedModel::Run` | `xring_npu_nnrt_run()` | Strict dtype/rank/shape/byte-size match, W/W & R/W overlap rejection, OPP vote (`LOW=177, MEDIUM=538, HIGH=855, EXTREME=1200 MHz`), synchronous zero-copy execution via VIP9000 independent linking + relocated NTD/VTD/PatchIO 4-phase RPMSG (Fail-Closed `-ENOTSUP` for non-executable containers or unsupported binding shapes; mock backend rejects unbacked NTD/PatchIO with `-EFAULT`) |
| `IPreparedModel` release | `xring_npu_nnrt_prepared_destroy()` | Unloads model & frees VIP-SRAM; fails `-EBUSY` if jobs are in flight |

---

## 7. Honest Pending L4 Verification Items `[PENDING-L4]`

1. **Live silicon 4-phase RPMSG inference with independent linked VIP9000 command streams**: Control-plane RPMSG (`0x12`, `0x14`, `0x18`, `0x10`), fixed 128 B RX framing, NuttX elapsed-duration `timespec`, and SMMU `HDEV_DMA_BUFF_MAP(0x7)` (`mcu=0xA0000000`, `vip=0x00800000`) are verified on live silicon (`[RO-EMPIRICAL]`). The pure C11 independent linker (`xring_npu_vip_linker.c`) has achieved 0-byte-diff parity on all buffers (`cmd_mem`, `init_states`, `coeff_hdr`, `coeff_mem`), `VTD`, `Subtask`, all `1,363` `patch16` entries, and all `io_patch` groups across 9 real models offline; live on-device `LAUNCH_TASK (0x05)` execution against encrypted `npu.img` and output tensor numerical comparison remain the next L4 on-device verification step (`HOLDING_DEVICE_LEASE`).
2. **MCU-side NBG secondary verification**: Userspace loads plaintext `VPMN` `.nb` without signature checks (except `*.sig`); confirming whether production encrypted `npu.img` accepts third-party synthesized/compiled `VPMN` graphs during `LAUNCH_TASK` requires one on-device L4 run.
3. **Real AArch64 execution**: Offline L2 verifies `ohos-aarch64`, `android-aarch64` (NDK r30 API 35), and `linux-aarch64` ELF security (`BTI+PAC`, `FULL RELRO`, `BIND_NOW`, `TEXTREL=0`, `R1 == R2`) plus OHOS `ld-musl-aarch64.so.1` symbol closure (`missing=0`), while runtime L1/L3 executes on `linux-x86_64` with the virtual `/dev/hpc-*` backend.
4. **Vendor `+0x06C` feature tag algorithm**: Real OS4 `.nb` headers populate `+0x06C` with a non-IEEE-CRC32 word; offline compatibility mode validates structural layout, disjoint contiguous sections, memory quotas, and optional caller `--sha256` / `--crc32`.
