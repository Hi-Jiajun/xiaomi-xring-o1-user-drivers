**English** | [简体中文](PROTOCOL.zh-CN.md)

# XRING O1 `camera-cdi` Protocol & ABI Reference

This document records the exact factual ABI constants, `TOPIC_PPM (0x02)` opcodes, and firmware assertions audited offline against OS4.0.5.0 partition images and the public XRING O1 `xrisp` kernel driver, and **explicitly distinguishes verified facts from independent placeholder layouts**.

## 1. Known-Good OS4.0.5.0 Reference Anchors (Hashes Only)

No vendor binaries or firmware bytes are included in this repository. These SHA-256 digests identify the exact OS4.0.5.0 reference files inspected read-only during protocol auditing and serve as rollback anchors for L4 testing:

| Partition Path | Size (bytes) | SHA-256 | Notes |
| --- | ---: | --- | --- |
| `vendor:/lib64/librcam_cdi.so` | 5,462,936 | `261921c39859f54d4eaa41bb3ceafadc113ba20d7cc0c6183c819cea6ab97026` | Contains `RCamCdi` and `RCamCdiSimulator` |
| `vendor:/lib64/librcam_metadata.so` | 430,488 | `ca2dd165908d079bb2c413e2d49425b45313d7f21b1da3dd9abf1b5da36c1583` | Metadata tag definitions (`be_bypass_info`, `cve_bypass_info`) |
| `vendor:/lib64/librcam.sensor.so` | 414,784 | `3eedbf4ea651a01afde70521ebbbc3acebbfde10e2c6d2506a6b9a89ac6122b4` | Sensor driver bridge |
| `odm:/firmware/isp_firmware` | 3,678,208 | `0a4d93f17d522ed327957f49813ce88d24dc7c161d9428fd6446da649f5a9766` | Plaintext ARM64 Image (`MZ` + `ARMd`), loaded by `XRISP_NORMAL_BOOT` |
| `odm:/etc/camera/com.xring.sensormodule.dijun_ofilm_s5kjn1_ultra_wide.bin` | 263,308 | `3d4fdc154ec0430ab6d72480817f501d9c90ff1240f5dc61f4ffb22cc1d85389` | `cam_id=1`, `chip_id=0x38e1`, `mode[7]` `2560x1920 @ 30.05fps`, CFA `1 (GRBG)` |
| `odm:/etc/camera/com.xring.tuned.default.bin` | 2,169,644 | `72a4e75097ce655e6f7dd6f6aacace9556370440ee32ce105eb7d95d9fd61107` | Global fallback tuning table (`cnt=98`, `table_end=0x1b94`) |
| `odm:/etc/camera/com.xring.tuned.dijun_ofilm_s5kjn1_ultra_wide.bin` | 25,026,044 | `c5e741f268e9c264cb75f7dd86b617a0ecb5ccb5569edee6308e1d09a4a23a29` | Per-sensor tuning table (`cnt=52`, `maps=1971`), optional at runtime |

## 2. Verified Kernel UAPI (`xrisp-manager`)

Source anchors: `platform/O1/xrisp.h`, `cam_cdm/xrisp_cdm.c`, `cam_ctrl/xrisp_cam_ctrl.{h,c}`, `cam_ctrl/xrisp_camctrl_ipcm.{h,c}`, cross-checked with `librcam_cdi.so` literal pool `0x6560..0x65f0`:

- **Device node**: V4L2 video device `xrisp-manager`, entity function `MEDIA_ENT_F_OLD_BASE + 501` (`0x101f5`). Single-opener exclusive `open()`.
- **Top-level ioctl envelope**: `struct xrisp_abi_control_arg { u32 op_code; u32 size; u64 handle; }` (`16 B`).
- **Private ioctls** (`'X' = 0x58`, LP64 `_IOWR`):
  - `XRISP_IOC_INIT = 0xc0105899` (`0x99`)
  - `XRISP_IOC_FENCE = 0xc010589a` (`0x9a`)
  - `XRISP_IOC_CBM_BUF = 0xc010589b` (`0x9b`)
  - `XRISP_IOC_CAMERA_CMD = 0xc010589c` (`0x9c`, verified at `librcam_cdi.so @ 0x1519c..0x151b0`)
  - `XRISP_IOC_CAM_TOF = 0xc010589d` (`0x9d`)
- **Verified `(op_code, size)` pairs (`librcam_cdi.so @ 0x6560..0x65f0`)**:
  - `CBM_BUF`: `ALLOC_MAP (0, 40)`, `MAP (1, 40)`, `RELEASE (2, 8)`, `CPU_ACCESS_BEGIN (3, 24)`, `CPU_ACCESS_END (4, 24)`, `ALLOC_IOVA_REGION (5, 8)`, `FREE_IOVA_REGION (6, 8)`.
  - `CAMERA_CMD`: `SENSOR_POWER_UP (1, 16+count*16 <= 320)`, `SENSOR_POWER_DOWN (2, 16+count*16 <= 320)`, `ISP_POWER_UP (3, 12)`, `ISP_POWER_DOWN (4, 6)`, `DVFS (5, 1)`, `ISP_MSG_SEND (6, 24)`, `MSG_BUFFER_REGISTER (7, 8)`, `MSG_BUFFER_UNREGISTER (8, 8)`, `GET_TIMESTAMP (9, 8)`, `GET_OCM_BUF (11, 24)`, `PUT_OCM_BUF (12, 24)`, `ISP_RPC_SEND (15, 24)`, `MSG_BUFFER_IDX_RELEASE (16, 4)`.
- **IPCM topic & length rules**:
  - `TOPIC_PPM = 0x02` (`ISP_MSG_SEND`), `TOPIC_ISP_RPC = 0x05` (`ISP_RPC_SEND`), `TOPIC_DRV = 0x65`, `TOPIC_EDR = 0x64`, `TOPIC_LOG = 0x01`.
  - Kernel prepends 1-byte `topic` to the user payload. Valid user payload length is `1 <= len < 488` (`RPMSG_BUF_MAXLEN = 488`).
  - Lengths `< 60` (`MBOX_BUF_MAXLEN = 60`) route over mailbox (`IPC_MBOX`); `60..487` route over RPMsg (`IPC_RPMSG`).
- **Shared RX ring buffer** (`RCamCdi::Initialize @ 0x10734..0x10754`, `RCamPollMsgWorker::Init @ 0x1dd40..0x1dd94`, `AllocBuf @ 0x12338..0x12368`):
  - Allocated with **`buf_region = 0`** (not static ISP SMMU region `1`; placing a non-IOMMU buffer in region `1` causes `cbm_buf_put()` at `xrisp_cbm_buf.c:618` to defer release!) and **`flags = 0x60`** (`XRISP_BUF_USER_RW | XRISP_BUF_KERNEL_ACCESS`, cached `system_heap`, no `HAL_UNCACHED`).
  - Starts with `xrisp_abi_msg_bitmap_t` (`4 x u64 = 32 B`, max `256` bits), followed by `512 B` message slots (`slot_count = (shm_size - 32) / 512`). OS4 requests `0x20020` B (`32 + 256 * 512 = 131,104` B); `libxrisp_cdi` requests page-aligned `0x20000` B (`32 * 4096 = 131,072` B, `255` slots) so neither `req.size` nor `PAGE_ALIGN(req.size)` can overflow the kernel's uncapped `bitmap_zero(..., msgbuf_num)` at `xrisp_cam_ctrl.c:84-94`.
  - V4L2 event (`0xafe0`): `type = V4L2_EVENT_PRIVATE_START + 2` (`0x08000002`), `id = 1`, `event.u.data[0] = slot_idx`. Userspace reads with acquire fence, verifies `bitmap[idx]` is set, and releases via `MSG_BUFFER_IDX_RELEASE`.
- **Boot scene**: `XRISP_BOOT_NORMAL = 0` loads unencrypted `odm/firmware/isp_firmware`. Encrypted `isp.img` is only used for `SAFE_FACE (1)` / `SAFE_AON (2)`.

## 3. Verified `TOPIC_PPM (0x02)` 26 Opcodes

Verified directly from `librcam_cdi.so @ 0x23e68..0x244f8` and `isp_firmware` string tables:

### AP -> ISP (11 opcodes)

| Hex | Name | Paired Response |
| --- | --- | --- |
| `0x01` | `ISP_PROBE` | `0x100` |
| `0x02` | `ISP_OPEN` | `0x101` |
| `0x03` | `ISP_INIT` | `0x102` |
| `0x04` | `ISP_CREATE_PIPE` | `0x103` |
| `0x05` | `ISP_STREAM_ON` | `0x104` |
| `0x06` | `ISP_REQUEST` | `0x01..0x04` (terminated by `0x03`) |
| `0x07` | `ISP_FLUSH` | `0x105` |
| `0x08` | `ISP_STREAM_OFF` | `0x106` |
| `0x09` | `ISP_DESTROY_PIPE` | `0x107` |
| `0x0a` | `ISP_CLOSE` | `0x108` |
| `0x0b` | `ISP_FAST_MESSAGE` | `0x109` |

### ISP -> AP (15 opcodes)

| Hex | Name | Notes |
| --- | --- | --- |
| `0x00001` | `ISP_RESPONSE_REQUEST_BUFF_DONE` | Merged into `0x03` on OS4.0.5.0 `isp_firmware` (not waited separately) |
| `0x00002` | `ISP_RESPONSE_REQUEST_META_DONE` | Merged into `0x03` on OS4.0.5.0 `isp_firmware` (not waited separately) |
| `0x00003` | `ISP_RESPONSE_REQUEST_DONE` | Final per-request completion (`63 B` payload; **`+0` is `u32 status` [0 on normal/flush completion]; `+59` / wire `+71` is `u32 pipe_id` [0..33] set by `ppl_request_ack @ 0x8004cd44`, whereas `ppl_flush_done_proc @ 0x8004e5e4` leaves `+59 = 0`**) |
| `0x00004` | `ISP_RESPONSE_REQUEST_PARTIAL_META_DONE` | Optional partial metadata completion (`28 B` payload) tolerated before `0x03` |
| `0x00100` | `ISP_RESPONSE_PROBE` | Verified `u32 probe_result` bitmask at `+0x0c` (`0` = OK, `bit 0` = CIS, `bit 1` = OIS, `bit 3` = EEPROM; `librcam_cdi.so:0x1c22c` & `isp_firmware:0x8007611c`) |
| `0x00101` | `ISP_RESPONSE_OPEN` | Verified `s32 status` at payload `+0` (wire `+0x0c`); OS4.0.5.0 emits **two** `0x101` frames with identical `msg_id` (`0x800a35e8` IPC RX ack + `0x8004a674` PPM worker ack) |
| `0x00102` | `ISP_RESPONSE_INIT` | Verified `s32 status` at payload `+0` (wire `+0x0c`), emitted once at `0x800a3610` |
| `0x00103` | `ISP_RESPONSE_CREATE_PIPE` | Verified `21 B` payload: `+0 s32 status`, `+4 u32 pipe_id` (firmware allows `0..0x22` [0..34]; Step 9 enforces conservative `<34`), `+8 u8 inter_buf_cnt`, `+9 u64 inter_buf_desc_iova`, `+17 u32 reserved_buf_size` (`_Reserved` uses `buf_region = 0`, `align_up(size, 128)`) |
| `0x00104` | `ISP_RESPONSE_STREAM_ON` | Verified `s32 status` at payload `+0` (wire `+0x0c`) |
| `0x00105` | `ISP_RESPONSE_FLUSH` | Verified `s32 status` at payload `+0` (wire `+0x0c`) |
| `0x00106` | `ISP_RESPONSE_STREAM_OFF` | Verified `s32 status` at payload `+0` (wire `+0x0c`) |
| `0x00107` | `ISP_RESPONSE_DESTROY_PIPE` | Verified `s32 status` at payload `+0` (wire `+0x0c`) |
| `0x00108` | `ISP_RESPONSE_CLOSE` | Verified `s32 status` at payload `+0` (wire `+0x0c`); `ISP_CLOSE (0x0a)` also performs firmware deinit (`0x800a3618`, no separate `ISP_DEINIT` opcode) |
| `0x00109` | `ISP_RESPONSE_FAST_MESSAGE` | Independent `u32 status` at `+0x0c` |
| `0x10000` | `ISP_NOTIFY_FAST_MESSAGE` | Async notify; bit-63 `msg_id` (`0x8000000000000000+`, incremented per notify at `0x800a4008`) |

## 4. Machine-Code Wire Frame Erratum (`msg_ap_to_isp` / `msg_isp_to_ap`)

- **`msg_ap_to_isp` (`RCamCdi::SendMessage @ 0x14c1c..0x14fbc`)**:
  - `+0x00`: `u64 msg_id` (sync IDs use `1..0x7FFFFFFFFFFFFFFF`; bit 63 is reserved for async notifies).
  - `+0x08`: `u32 opcode` (`0x01..0x0b`).
  - `+0x0c`: `u8 payload[445]` (`0x1bd` max, checked via `cmp w23, #0x1be` and `__memcpy_chk(..., 445)`).
  - Fixed wire transfer size sent to `CAMERA_IOC_CMD_ISP_MSG_SEND` is **`457` bytes (`0x1c9`)**.
  - For pipe/cam operations (`0x01..0x0a`), `payload[0]` (`+0x0c`) holds `u8 pipe_id/cam_id` (note: `RCamCdiSimulator::ProcessRequest @ 0x25fa0` loads a 32-bit word `ldr w19, [x9, #0xc]`, so inner `ISP_REQUEST` layout at `+0x0c..+0x0f` must be verified against live L4 firmware). For `ISP_FAST_MESSAGE (0x0b)`, `payload[0..3]` (`+0x0c`) holds `u32 fast_msg_type` (`1, 3, 5` observed in `RCamCdiSimulator::ProcessFastMsg @ 0x29b40`).
  - For `ISP_PROBE (0x01)` (`librcam_cdi.so:0x15750..0x15af8`, `librcam_hwcaps.so:0x6a584..0x6a6f0`, `isp_firmware:0x80072a28..0x800761a8`):
    - Exact 99-byte (`0x63`) packed `isp_ipc_probe_param` at wire `+0x0c..+0x6e`: `+0x00 u8 cam_id` (`0..3`, firmware asserts `cam_id < CAMERA_NUM = 4`), `+0x01 char fuse_id[50]`, `+0x33 u64 eeprom_write_addr`, `+0x3b u32 eeprom_write_size`, `+0x3f u64 eeprom_read_addr`, `+0x47 u32 eeprom_read_size`, `+0x4b u64 sensor_bin_addr` (wire `+0x57`), `+0x53 u32 sensor_bin_size`, `+0x57 u64 ois_fw_addr`, `+0x5f u32 ois_fw_size`.
    - `sensor_bin_addr` **must** point into an R82 ARMv8-R64 MPU-mapped CBM IOVA region (`region_id >= 1`, allocated via `XRISP_CBM_OP_ALLOC_IOVA_REGION` with `XRISP_BUF_HW_RW | XRISP_BUF_USER_RW` = `0x24`, flushed with `XRISP_CBM_OP_CPU_ACCESS_END`). Sending `sensor_bin_addr == 0` causes an immediate R82 Data Abort at `0x800766a0`, stopping `wdt_kick0` and triggering `MODID_ISP_FW_PANIC (0x81fffd01)` after ~2.2 s.
    - No userspace `ISP_TIME_SYNC` ioctl is sent before `ISP_PROBE`; kernel `xrisp_time_sync_init()` writes `bd_info.time_offset` during `ISP_POWER_UP`, while userspace optionally validates `GET_TIMESTAMP`. SensorHub `vc_id(66) tag 19` logged ~10 ms after closing `/dev/video0` comes from `xrisp_cdm_res_close() -> app_router_notify_exit(1)` and is unrelated to `ISP_PROBE`.
  - For `ISP_CREATE_PIPE (0x04)`, `u64 meta_iova` is read at wire offset **`+0x57` (`87`)** (`payload + 75`, verified at `0x25640`).
- **`msg_isp_to_ap` (`RCamCdiSimulator::Probe @ 0x24f40..0x24f70`)**:
  - `+0x00`: `u64 msg_id`.
  - `+0x08`: `u32 resp_opcode`.
  - `+0x0c`: `u8 payload[64]` (zeroed via four 16-byte `stur q0` at `+12, +28, +44, +60`).
  - Fixed wire size is **`76` bytes (`0x4c`)**.
  - For `ISP_NOTIFY_FAST_MESSAGE (0x10000)` `sensorShutter` (`0x2adec..0x2ae2c`, `isp_firmware @ 0x800a3f88..0x800a403c`): `msg_id` has bit 63 set (`g_ntf_seq` at `0x80363a48` starts at `0x8000000000000000` and increments by `1` per notify, wrapping at `UINT64_MAX`), `+0x0c u32 type = 0x8001` (`0x8004..0x8007` also handled in `FastMsgHandle @ 0x213a0`), `+0x10 u8 cam_id`, `+0x19 u64 frame_id`.

## 5. `bypass_info_mgr` & OS4 Step 9 `metadata_root` / CSI-2 RAW10 Layout

- **Verified OS4 Step 9 `metadata_root` 8-slot table (`8 x 104 B = 832 B = 0x340`)**:
  - Slot payload sizes: `{313, 334, 1228, 310, 54573, 8384, 29585, 8216}` (`102,943 B` raw; `104,000 B` with 64-byte cache-line alignment, allocated in `128 KiB` R82 MPU region `>= 2`).
  - Each `104 B` (`0x68`) slot holds `{ u32 entry_cnt; entry[5] }` where each `20 B` `entry` begins with `u64 data_iova`. Thus **`slot 5` begins at `root + 0x208 (520)` and `slot[5].entry[0].data_iova` is at `root + 0x20c (524)`** (NOT `+0x214`; the legacy `+0x00c + k*0x68` pointer table used by `librcam_cdi.so @ 0x2ac7c` carries an 8-byte wrapper header before `entry[0]` and is retained only by legacy `xrisp_cdi_bypass`).
  - `tag 0x20` (`AE HAL control`, `slot 4 + 0x365f`, `204 B`): `req_id` (`+0x00`), `ae_mode = 1` (`+0x11`), `capture_intent` (`+0x15`), `control_mode = 1` (`+0x16`), `ae_antibanding = 3` (`+0x18`), `zoom_ratio = 1.0f` (`+0x24`), `active_w/h` (`+0x60/+0x64`), `fps_min = 15, fps_max = 30` (`+0x68/+0x6c`, prevents `ae_processor_get_hal_param` `get invalid fps range` assert on realtime pipe `req_id=1`), and `hal_crop_window = {0, 0, w, h}` (`+0x84..+0x90`).
  - `tag 0x32` (`slot 5 + 0x0000`, `24 B`): zeroed per-cam `slot 4` entry index (`0 -> entry[0]`).
  - `tag 0x33` (`META_HAL_PPL_SENSOR_INFO`, `slot 5 + 0x0018`, `33 B`): `cur_sensor_id = master_sensor_id = 1`, `slave = -1`, `cur_sensor_mode = master_sensor_mode = 7`, `slave = -1`, dual-written and verified equal to `ISP_REQUEST + 0x0c (s32)`.
  - `tag 0x36` (`slot 5 + 0x0181`, `16 B`): active sensor window `{0, 0, active_w, active_h}`.
  - `tag 0x38` (`slot 5 + 0x1542`, `9 B`): `capture_intent = 1 (PREVIEW)`, `is_burst = 0`, `is_start = 0`.
  - `tag 0x40` (`slot 5 + 0x20b9`, `7 B`): tuning mode key (`byte[0] = sensor_mode`, terminates `slot 5` at `8384 B`).
- **Verified OS4 Step 9 IPC payloads (100% locked via `_Static_assert` in `xrisp_cdi_proto.h`)**:
  - `ISP_OPEN (0x02, 33 B)` + `mss_buf` (`8 KiB = 0x2000 B` in MPU region `>= 2`): **`mss_init @ 0x8008a7ac`** reads Root Header (`+0x00 total_size = 0x2000`, `+0x04 sensor_count = 4`, `+0x10 entries_iova = base + 0x40`, `+0x18 cbp_array_size = 0x100`, `+0x28 msg_cfg_iova = base + 0x140`, `+0x30 msg_cfg_size = 0x800`) and four 64 B `ChildBufferHead` records (`status=1`, `ring_len=64`, `is_empty=1`, 64 B D-cache aligned rings starting at `+0x940`) for all three R82-local providers (`SensorTemperature type=12 elem=16B`, `AfDac type=11 elem=16B`, `IntOis type=7 elem=24B` on `cam_id` and `cam_id=4` for `produce_ois_thread`), preventing `cis_subdev.c:110:cis_mss_post_temp()||| cis->mss_post, Assert !`. AP SensorHub consumer types are omitted. OS4.0.5.0 emits two `0x101` frames with identical `msg_id` (`0x800a35e8` immediate ack + `0x8004a674` PPM worker ack); Step 9 tolerates at most one duplicate `0x101` matching `open_msg_id` (surfacing non-zero status as `-EREMOTEIO`, rejecting a 3rd `0x101` or wrong `msg_id` as `-EPROTO`).
  - `ISP_INIT (0x03, 445 B = 0x1bd = 1 B hdr + 4 x 111 B slots)`: per slot `+1 = cam_module_en`, `+2 = iqm_en (1)`, **`+87 (u64) / +95 (u32)` = global `default.bin` (required, non-zero)**, **`+99 (u64) / +107 (u32)` = per-sensor `sensor.bin` (optional, `0` falls back to `default.bin`)**. Both buffers reside in dynamic MPU region `>= 2`, page-aligned allocation, exact byte sizes passed, header structures validated to reject swapped files (`-EBADMSG`), and **all 21 firmware (`usage=0`) trigger-tree modules** (`ISP_BPC`, `ISP_Gtm`, `ISP_CE`, `ISP_CmcBe`, `ISP_CmcPe`, `ISP_Demosaic`, `ISP_EE`, `ISP_Tnr`, `ISP_GtmCv1`, `ISP_GtmCv2`, `ISP_HDRFusion`, `ISP_HLR`, `ISP_LocalCac`, `ISP_LTM`, `ISP_Lut3D`, `ISP_MFNRFusion`, `ISP_PCE`, `ISP_PedCorr`, `ISP_RawNr`, `ISP_RgbGammaPe`, `ISP_YuvNr`; AP-only `ISP_Lsc` skipped) are **relocated in-place inside the DMA-mapped MPU copy** (`entry_iova + rel_off`, deduplicated across shared `sensor.bin` map offsets, atomic two-phase validate-then-patch) before `CPU_ACCESS_END`, matching `librcam_hwcaps.so::RCamTuningDataManager::parseTriggerData()` and preventing R82 Data Abort at `0x80248468` (`pedcorr_search_temperature_node`, `FAR_ELn = 0x4c`).
  - `ISP_CREATE_PIPE (0x04, 127 B payload / 139 B wire)` + `pipe_setting` (`41,459 B = 0xa1f3`, allocated `44 KiB`):
    - `pipe_setting` `57 B` header (`use_case=0`, `sub_mode=0`, **`+0x0c u32 sensor_mode = active mode`**, verified at `librcam.node.cfe.so PackPipelineSetting @ 0x46764` and `isp_firmware ppl_create_pipe @ 0x8005e158`, `realtime_en=1`, `batch_buf_nr=0`, `motion_table_cnt=0`) + `2 x 20,701 B` zeros.
    - `ISP_CREATE_PIPE` 127 B sub-payload: `+0x00 (wire +0x0c) u8 cam_id`, `+0x01..+0x40 (wire +0x0d) char pipe_name[64]` (NUL-terminated ASCII, e.g. `"xrisp_raw10_cam_1"`), `+0x41/+0x42 (wire +0x4d/+0x4e) link_cnt/link_iova`, **`+0x4a/+0x4b (wire +0x56/+0x57) port_b_cnt=32 / port_b_iova != 0`** (4 KiB MPU buffer >= `32 x 92 B`, stock `PackInternalBufferDesc @ 0x82834`), `+0x53/+0x54 (wire +0x5f/+0x60) ext_port_cnt/ext_port_iova`, **`+0x5c/+0x60 (wire +0x68/+0x6c) cmd_dma_cnt=64 / cmd_dma_iova != 0`** (4 KiB MPU buffer, stock `PackCmdDmaBuffer @ 0x829e4`), `+0x68 (wire +0x74) pipe_setting_iova`, `+0x70 (wire +0x7c) tuningModeKey[7] = {0}` (never `0xff`), **`+0x77 (wire +0x83) fwMetaSectionIndex[8] = {0,0,0,0,0,0,0,0}`** (0-based `metadata_root[slot].entries[idx]` selector `< 5` used by `get_hal_tagmeta @ 0x800b0ef8`, preventing `META_HAL_PPL_SENSOR_INFO is NULL` on single-pipeline `count=1` slabs).
    - **Dynamic `0x103` `inter_buf_cnt` routing (`ISP_STREAM_ON +4/+5`)**: when `0x103` returns `inter_buf_cnt > 0` (`inter_buf_desc_iova == port_b_iova`), AP runs `CPU_ACCESS_BEGIN` on `port_b`, parses `inter_buf_cnt x 92 B` `port_desc` entries, allocates `FE:65/66` (`out_fe_ae_stat0/1`, e.g. `4 x 0xd01b0 = 852,400 B` aligned up to `128 B` / 4 KiB page) in dynamic R82 **MPU (`region >= 2`, cache-invalidated by `ppl_streamon @ 0x8005d6f0`)** and all other internal ports in **HW DMA (`region = 0`)**, packs `inter_buf_cnt x 128 B` `cam_buffer` into a 4 KiB MPU `inter_buf_array`, flushes `CPU_ACCESS_END`, and passes `inter_buf_cnt` + `inter_buf_array_iova` in `ISP_STREAM_ON`. Optional `_Reserved` scratch (`0x103 +17`) is allocated aligned up to `128 B` in **`buf_region = 0`** (HW DMA SMMU, `flags = 0x24`, matching `librcam.node.cfe.so @ 0x832d8` -> `librcam_buf_firmware.so @ 0x1a170`), NOT in the 46 MiB R82 MPU region.
  - `link_desc` (`6 B` packed): `link_desc[0] = 01 32 00 80 e8 03` (`FE:50 out_fe_sdi_imgraw0 -> EXT:1000 in_ext`). **`CAM_MODULE (255) -> FE (1)` is strictly forbidden** (empty port table asserts in firmware). `--with-ae-link` (enabled by default; disable with `--no-ae-link`) appends `01 41 00 10 f4 01` (`FE:65 -> AE_SRV:500`).
  - `port_desc` (`92 B = 0x5c`) matches `cam_buffer + 0x08 .. +0x63` (`0x80058ee8`, `0x8005eebc`).
  - `ISP_REQUEST (0x06, 50 B)` + `cam_buffer (128 B)`: output RAW10 buffer allocated in **`buf_region = 0`** (HW DMA, not MPU region `>= 2`). Per `node_fe_hw_dma_port_cfg @ 0x800debd8 -> datadma_fe_wdma_raw_cfg @ 0x801bf394 -> datadma_param_parse @ 0x800b9864`, **`format = 2` is MIPI packed RAW10 (`pack_fmt=1`, `5/4 B/px`) and `format = 3` is Plain16 unpacked RAW10 (`pack_fmt=2`, `2 B/px`)**, and **`plane_stride` (`port_desc + 0x0c` / `cam_buffer + 0x14`) is in PIXELS (`planeStrideToPixel`), NOT bytes** (`width = 2560`, `height = 1920`, `plane_stride = 2560` px, `slice_height = 1920`, `compression = 0`, `afbc_mode = 0`, `size = 6,144,000 [0x5dc000]` for `format=2` packed or `9,830,400 [0x960000]` for `format=3` plain16, `node_id = 1`, `port_id = 50`). On `FE:50`, `datadma_param_parse` only reads `plane_stride` for RAW10 (`pack_fmt 1/2`), whereas RAW14 (`pack_fmt 5/6`) always uses `width`, so `xrisp_os4_build_port_desc()` rejects padded `plane_stride != width` on RAW14 (`-ENOTSUP`). Hardware WDMA writes `[0 .. hbeat*16)` per row and leaves row-tail padding untouched.
  - Target `cam 1 s5kjn1 mode[7]` (`2560x1920 @ 30.05fps`, CFA `mode+0x440 = 1 (GRBG)`); `mode[6]` and ports `59` / `11` / `12` are hard-rejected; `sensormodule` RAM copy zeros `slot[0,1,2,3,6]` (VCM/EEPROM/Flash/OIS/Aperture); `vi5301.ko` is never loaded.
  - Strict 15-step teardown (`FLUSH 0x07 -> STREAM_OFF 0x08 -> DESTROY_PIPE 0x09 -> CLOSE 0x0a -> SENSOR_POWER_DOWN -> CPU munmap/close(dma_buf_fd) -> ISP_POWER_DOWN [direct_powerdown=1] -> CBM_OP_RELEASE -> FREE_IOVA_REGION -> rx_ring -> close(dev_fd)`), preserving `#299` `shm_handle` retention if `ISP_POWER_DOWN` fails or runs in-flight.
- **Verified `isp_firmware` `bypass/bypass_info_mgr.c` assertions (`0x2aaf0f..0x2ab191`, `0x29a9d3`)**:
  - `NULL != calib_handle`, `NULL != ae_info_meta`, `NULL != stripe`, `NULL != p_sensor_info` (`META_HAL_PPL_SENSOR_INFO`), and `cam master id not match` across `isp_bypass_fe`, `isp_bypass_be`, `isp_bypass_pe`, `isp_bypass_cve`.

## 6. `sensormodule.*.bin` Header & 4-Camera RAW Capability

Verified from `odm.img:/etc/camera/com.xring.sensormodule.*.bin`:
- `0x00..0x1f`: 32-byte ASCII magic `"Xring Sensor Module Header"` (NUL-padded).
- `0x20..0x2f`: 4 x `u32` metadata (`[0x1, 0x0, 0x0, 0x5]`).
- `0x30..0x4f`: 8 x `u32` section offsets (`0 = absent`): `[0] Actuator`, `[1] EEPROM` (`0x34`), `[2] Flash`, `[3] OIS` (`0x3c`), `[4] PDAF`, `[5] Module` (`0x44`), `[6] Aperture`, `[7] SensorI2C` (`0x4c`).
- **Verified Step 8 sub-slot offsets** (`librcam_hwcaps.so` & `isp_firmware`):
  - `slot[1]` EEPROM (`librcam_hwcaps.so @ 0x72c8c/0x72dd0`, `librcam_buf_firmware.so FwBufMgr::GetFwBuffer @ 0x16b58..0x16b64`, `isp_firmware @ 0x80081124..0x8008194c`):
    - `+0x4c`: `u32 slave_addr_8bit`; `+0x50`: `u32 addr_type` (`2` = 16-bit); `+0x58`: `u32 freq_mode` (`0/1/3`); `+0x5c`: `u32 bus_type` (`0` = I2C, `1` = DW I3C); `+0x60`: `u32 bus_id`; `+0x64` / `+0x11c`: `s1_PU` / `s1_PD` sequences; `+0x1d4`: `u32 mem_map_count` (when non-zero, `isp_firmware @ 0x80081920..0x8008192c` copies 36 B `mem_map[0]` `[+0x1d8..+0x1fc)`, requiring `file_size - s1_off >= 0x1fc`); `+0x1dc`: `u32 start_addr` (used when `mem_map_count != 0`, else `0`; `0xc000` on `cam 2 semco_imx858`); `+0x1e0`: `u32 eeprom_raw_bytes`.
    - **Wire vs DMA/SMMU allocation separation**: wire `eeprom_read_size` (`+0x47`) = `align64(raw_bytes)` (`16384 = 0x4000` for `cam 0/1/2` from `raw=16372`, `8128 = 0x1fc0` for `cam 3` from `raw=8108`), while CBM DMA/SMMU backing `alloc_size` stays 4096 B page-aligned (`16384` / `8192`, zero-padded tail). DW I3C (`ispv5_i3c_master_i2c_xfers @ 0x80044a78/90`) truncates transfer length to `uint16_t` (`lsl w3,w9,#16` + `sturh w9`), so `>= 0x10000` wraps to `0` and fails `ispv5_axidma_setup @ 0x80046ee0` (`"Invalid transfer size."`, `probe_result=8 / err=-121`); hard fail-closed guards reject `wire_read_size == 0`, unaligned sizes, I3C `>= 0x10000`, and 16-bit EEPROM address-space wrap (`start_addr + wire_read_size > 0x10000`, because `isp_firmware @ 0x80081938` hardcodes `addr_type = 2`).
    - `eeprom_write` is unconditionally zeroed for `0x1c418` (`115,736 B`) at `isp_firmware @ 0x8008122c`; wire `eeprom_write_size` (`+0x3b`) = `align64(0x1c418) = 0x1c440` (`115,776 B`), backed by `0x20000` (`131,072 B`, 4K page-aligned, zero-padded tail) with `HW_RW | USER_RW` (`0x24`).
  - `slot[3]` OIS: `+0x0c char name[64]` (NUL-terminated for `strcmp` @ `0x8008466c` against 3-entry driver table @ `0x80362a88`); `+80 u32 ois_mode` (`1` = SensorHub-managed, skipped by R82 at `0x800742f8`; `!= 1` = R82-managed); `+96 u32 slave_addr_8bit`, `+100 u32 freq_mode` (`0/1/3`, @ `0x80084414`), `+104 u32 bus_type` (`0/1`, @ `0x80084404`); `+572 u32 ois_fw_flag` (non-zero on `cam_id=2` `sem1217s`, requiring `--ois-fw <path>` or `--cis-only`; `0` on `ofilm` `bu24619`, rejecting `--ois-fw` Fail-Closed). Because `sem1217s_download_fw @ 0x80098870/0x80098abc` checks version at `ois_fw + 0xbff4` and loops hardcoded `0xc000` (`49,152 B`) and `s10_download_fw @ 0x800979a4/0x80097b50` loops hardcoded `0x3c0 * 64 = 0xf000` (`61,440 B`) without checking `ois_fw_size`, `camera-cdi` enforces exact `49,152 B` (`sem1217s`) and `61,440 B` (`s10_wide_ois`) (`O_NOFOLLOW` + `fstat S_ISREG`, wire `align64`, alloc 4K page-aligned zero-padded tail, released strictly after `ISP_POWER_DOWN`).
  - `cam 3 sunny_ov32b_front` power: default uses `slot[7] + 0x640/+0x6f8` (6/6 steps, `112 B`, `27 ms / 2 ms`), matching `librcam_hwcaps.so RCamImageSensorModuleManager::ProbeModule @ 0x69fc4` (`RCamEEPROMData` has no `CommitPowerAction()`). Because `slot[1] + 0x64/+0x11c` (`s1_PU/s1_PD`) and OS4.0.5.0 `dtbo/entry05_id090f0000_rev0.dts` (`&xrcam_sensor3`, `cam_bob2 = "mldo6"`) carry symmetric `BOB2=1(5ms)/BOB2=0(1ms)`, an explicit opt-in `--cam3-bob2-mldo6` diagnostic flag prepends `BOB2=1` and appends `BOB2=0` symmetrically (`7/7`, `128 B`) without altering default behavior.
  - `slot[5] + 0x0c`: `u32 module.cam_id` (must match `--cam-id` `0..3`).
  - `slot[7] + 0x5c`: `u32 slave_addr_8bit` (7-bit address is `val >> 1`, verified at `0x8007cc50`); `+0x68`: `u32 chip_id_reg`; `+0x6c`: `u32 expected_chip_id` (`0x5650` / `0x38e1` / `0x0858` / `0x3242`).
  - `slot[7] + 0x640` (`powerUpSequence`) & `slot[7] + 0x6f8` (`powerDownSequence`, ending at `slot[7] + 0x7b0`): `u32 count` (`1..15`) + `count * 12 B` (`{ u32 seq_type; u32 seq_value; u32 delay_ms; }`). Sent via `XRISP_IOC_CAMERA_CMD` `op_code=1/2` with exact `cmd.size = 16 + count * 16` (`128 B` for 7-step rear cameras, `112 B` for 6-step front `ov32b`; `power_type=0`, `is_probe_event=1`).
  - `--cis-only` zeros `slot[1]` (`0x34`) and `slot[3]` (`0x3c`) only in a private RAM copy (never modifying disk files). Four-layer power-down guards: `probe_ex` `finally` path, `v4l2_teardown()` strict ordering (`SENSOR_POWER_DOWN -> ISP_POWER_DOWN [direct_powerdown=1] -> CBM_OP_RELEASE -> FREE_IOVA_REGION -> rx_ring -> close(dev_fd)`), CLI async-signal-safe `SIGINT`/`SIGTERM`/`SIGHUP` + `atexit` on all V4L2 probe invocations, and kernel `xrisp_cdm_res_close()` on `SIGKILL` or `ISP_POWER_DOWN` failure.
  - **Probe MPU region release ordering**: CPU-side `munmap` / `close(dma_buf_fd)` run immediately when `xrisp_cdi_probe_ex()` exits (kernel `cbm_buf` keeps its own `dma_buf` ref and SMMU PTEs), while `CBM_OP_RELEASE` and `FREE_IOVA_REGION` for all active and multi-probe deferred dynamic regions (`>= 2`) are strictly deferred until `v4l2_teardown()` finishes synchronous `ISP_POWER_DOWN (direct_powerdown=1)`, preventing `media2_smmu event 0x10` write faults when Cortex-R82 flushes dirty D-cache lines during `xrisp_rproc_shutdown()`. If `ISP_POWER_DOWN` fails or is interrupted mid-flight by re-entrant `atexit`, userspace skips all `CBM_OP_RELEASE` (both probe handles and `rx_ring` `shm_handle`), `FREE_IOVA_REGION`, and `MSG_BUFFER_UNREGISTER` ioctls while still unmapping/closing all CPU mappings and fds, so `close(dev_fd)` -> `xrisp_cdm_res_close()` sees `shm_handle` in `g_cam_buf_mgr.bitmap` (`xrisp_cbm_buf_need_release() == true`) and runs `cbm_buf_release_all()` to reclaim even empty dynamic IOVA regions.
- **RAW bit depth**: Only wide main `ovx9100` (`cam_id=0`, `ak7323` OIS) supports **14-bit RAW** (`MIPI RAW14`, 4 px / 7 B, modes `0..15`) in addition to **10-bit RAW** (`MIPI RAW10`, modes `16..24`). Ultra-wide `s5kjn1` (`cam_id=1`), 5x tele `imx858` (`cam_id=2`), and front `ov32b` (`cam_id=3`) are **10-bit RAW** (`MIPI RAW10`, 4 px / 5 B).
- **Step 10 unified 4-camera RAW10/DNG profile & dual-region MPU contract**:
  - Dynamic `slot[7]` `InitDynamicSensorData` mode table (`s7 + 0x7dcc -> init_off -> init_reg_cnt (+0x2d8) / init_reg_arr (+0x2dc) -> res_off -> mode_count/mode0_off`, `0x13b0 B` mode header + `reg_cnt x 36 B`, `end_diff == 0` verified across all 6 OS4.0.5.0 sensormodules) auto-derives mode resolution, Bayer CFA, bit depth, MIPI DT (`0x2b` RAW10 vs `0x2d` RAW14, enforced consistent with bit depth), VC count, and FPS range. Non-RAW10 modes (such as `cam 0` 14-bit `mode[0..15]`) are rejected Fail-Closed (`-ENOTSUP`) on `capture-raw10`.
  - Per-camera defaults (`xrisp_camera_get_raw10_profile`, nominal 10-bit `BlackLevel = 64` from OS4 `ISP_PedCorr` 16-bit pedestal `4096 >> 6`, `WhiteLevel = 1023`):
    - `cam 0` (`ovx9100`, `0x5650`, I3C1): default `mode[19]` `2880x2160` (`RGGB`, `scnt=2, vc=1`), EEPROM `16372 -> wire 16384 / alloc 16384`, tuning bin `83,203,418 B` (requires dedicated `128MB` MPU region). Status: **offline verified, pending Recovery silicon test**.
    - `cam 1` (`s5kjn1`, `0x38e1`, I2C1): default `mode[7]` `2560x1920` (`GRBG`, `mode[6]` forbidden), EEPROM `16372 -> wire 16384 / alloc 16384`, tuning bin `25,026,044 B` (single `64MB` region). Status: **silicon verified (`#451` 5/5)**.
    - `cam 2` (`imx858`, `0x0858`, I2C0/I3C1): default `mode[12]` `1920x1080` (`GRBG`, single-stream single-VC; `mode[14]` `4096x2304`, `mode[1]` `4096x3072`), EEPROM `16372 -> wire 16384 / alloc 16384` (`start=0xc000`), `semco` OIS `sem1217s` exact `49,152 B` `.prog` (`--ois-fw`, passed to both `ISP_PROBE` and `ISP_INIT` matching `ois_fw_download @ 0x80084d28` callers `0x80085258` / `0x80085c74`), tuning bins `58.3 MB` / `42.2 MB` (dedicated `128MB` MPU region). Status: **offline verified, pending Recovery silicon test**.
    - `cam 3` (`ov32b`, `0x3242`, I3C3): default `mode[1]` `3264x2448` (`BGGR`), EEPROM `8108 -> wire 8128 / alloc 8192`, optional `--cam3-bob2-mldo6` symmetric `7/7` power sequence, tuning bin `15,063,446 B` (single `64MB` region). Status: **offline verified, pending Recovery silicon test**.
  - **Dual-region `64MB + 128MB` MPU split (`xrisp_step9_plan_mpu_regions`)**: when `sensor_tuning_bin` does not fit in the primary `XRISP_REGION_TYPE_64MB` (`46 MiB`) region alongside `4 MiB` of `FE:65/66` `inter_buf` headroom, `capture-raw10` allocates a dedicated `XRISP_REGION_TYPE_128MB` (`0x05000000 = 80 MiB`, kernel regions `16..17` in `xrisp_cbm_iova.c`; `isp_firmware mpu_set_dyn_region @ 0x8002a714` programs `prselr_el1 = *(u32*)(0x8026e000) + region_id = 12 + 16/17 = 28/29 < 32` across both Cortex-R82 cores) for `sensor_tuning_bin` and tracks both regions through `#299` `ISP_POWER_DOWN < CBM_RELEASE < FREE_IOVA_REGION` teardown.

## 7. Explicit Boundary: OS4-Verified vs Independent Fields

| Area | Alignment Status | Notes for L4 Live Hardware Bring-Up |
| --- | --- | --- |
| `xrisp-manager` ioctl numbers, struct sizes & offsets | **100% OS4/kernel verified** | Locked via `_Static_assert` |
| `TOPIC_PPM (0x02)` 26 opcode numeric IDs & names | **100% OS4 verified** | Cross-checked in `librcam_cdi.so` & `isp_firmware` |
| `msg_ap_to_isp` (12+445 = 457 B) & `msg_isp_to_ap` (12+64 = 76 B) headers | **100% OS4 verified** | Including `+0x57` `meta_iova`, `+0x0c` fast type, `+0x19` shutter `frame_id` |
| `metadata_root` 8-slot Step 9 table (`8 x 104 B = 832 B`, `slot 5` `@ +0x208`, `entry[0].data_iova @ +0x20c`, `tag 0x33 @ +0x18`, `tag 0x38 @ +0x1542`) | **100% OS4/FW verified** | Dual-write `cur_sensor_mode` verified against `ISP_REQUEST + 0x0c`; legacy `xrisp_cdi_bypass` keeps 6-slot `+0x00c` layout |
| `sensormodule.*.bin` 80-byte header, 8-slot offsets & `s5kjn1 mode[7]+0x440` CFA | **100% OS4 verified** | Runtime read-only path only; zero vendor binaries committed |
| `ISP_PROBE (0x01)` 99 B payload, MPU region `>= 2` (`0x24`), `CAMERA_NUM = 4`, `ISP_RESPONSE_PROBE (0x100)` `+0x0c` bitmask & `/dev/edr_device` dual 56 B (OS2) / 72 B (OS4 & `#213` OSS `+list_head`) `edr_event` + raw `0xf1`/`0xf2` WDT types | **100% OS4/FW verified** | Locked via `_Static_assert`; independent 44 KiB zero-I2C `sensormodule` satisfies `0x8007669c` / `0x800742a4` / `0x80076724` / `cis_probe` without vendor tuning |
| OS4 Step 9 `OPEN (33 B)` + `mss_buf (8 KiB, 4 CBPs)`, `INIT (445 B, +87/+95 default, +99/+107 sensor)`, `CREATE_PIPE (127 B, wire +0x7c/+0x83)` + `pipe_setting (41,459 B)` + `link_desc (6 B)` + `0x103 (21 B)`, `STREAM_ON (33 B)`, `REQUEST (50 B)` + `cam_buffer (128 B, fmt 2=packed / 3=plain16, +0x14 pixel stride)` + `0x03 (63 B, +0 status / +59 pipe_id)` + `0x04 (28 B)`, `FLUSH (4 B)`, `STREAM_OFF (13 B)`, `DESTROY_PIPE (5 B)`, `CLOSE (1 B)` | **100% OS4/FW verified** | Locked via `_Static_assert` in `xrisp_cdi_proto.h`; legacy `xrisp_ppm_build_{create_pipe,request}` retained for backward compatibility with L3 virtual-device tests |
| Live CSI-2 physical link training, D-PHY/C-PHY waveform, and silicon RAW10 frames | **cam 1 silicon verified (`#451`); cam 0/2/3 & OIS pending Recovery** | `cam 1 s5kjn1 mode[7]` passed 5/5 on live silicon (`#451`); `cam 0/2/3`, dual-region `128MB` MPU tuning, and `cam 2` `49,152 B` OIS capture are verified offline against real OS4.0.5.0 partitions and `--wrap` V4L2 tests, pending Recovery live hardware run |
| Internal fields of `calib_handle`, `ae_info_meta`, `stripe`, `META_HAL_PPL_SENSOR_INFO` inside the 1024 B bypass slab | **Independent neutral placeholder** | Satisfies non-null pointer structure with unity gains; requires L4 field alignment |
| `XCDI` 20-byte virtual-device envelope (`0x49444358`) | **Independent offline test framing** | Used solely for `AF_UNIX` / `socketpair` L3 E2E replay, never sent to kernel (`SOCK_SEQPACKET` is capped by kernel `wmem_max`; use `SOCK_STREAM` for large RAW frames) |
| DNG `ColorMatrix1` | **Independent identity 3x3 matrix** | Zero vendor calibration data; users supply DNG profiles externally |
