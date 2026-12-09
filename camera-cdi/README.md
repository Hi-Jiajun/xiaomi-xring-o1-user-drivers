**English** | [简体中文](README.zh-CN.md)

# camera-cdi (`libxrisp_cdi` + `xrisp-raw-ctl`)

Independent professional 14-bit RAW exploration library and CLI tool for the XRING O1 ISP CDI (`TOPIC_PPM 0x02`) interface.

- **License**: Dual-licensed under `Apache-2.0 OR MIT` (see top-level `LICENSE` and `LICENSE-MIT`).
- **Role**: Independent, hot-switchable professional 14-bit RAW capture exploration track (`U-4b`). Does **not** replace or interfere with the stock camera pipeline on daily-driver devices.
- **Zero-interference & compliance boundaries**:
  - Zero vendor firmware binaries (`isp_firmware` is never committed or redistributed).
  - Zero closed-source ISP tuning / calibration tables, 3D LUTs, or sensor I2C register blobs.
  - Zero cross-dependency on GPL-licensed subsystems.
  - Zero `chmod`/`fchmod` calls in production C sources; atomic file output via fd-anchored `openat(..., O_NOFOLLOW | O_CLOEXEC)` and `renameat`.

## Components

- `include/xrisp_cdi_uapi.h`: Independent LP64 kernel ABI definitions for the `xrisp-manager` V4L2 node and `/dev/edr_device` dual 56B (OS2) / 72B (OS4 & `#213` OSS) EDR diagnostic event (`_Static_assert` locked).
- `include/xrisp_cdi_proto.h` / `src/xrisp_cdi_proto.c`: Complete 26-opcode `TOPIC_PPM (0x02)` codec (11 AP->ISP + 15 ISP->AP), OS4 99-byte `ISP_PROBE` codec & result bitmask decoder, independent zero-I2C `sensormodule` descriptor builder & R82 relocation safety validator, read-only Step 8 `powerUp`/`powerDown` sequence & metadata parser with whitelist checks (`--cis-only` RAM copy header gate, `--cam3-bob2-mldo6` opt-in symmetric `BOB2` diagnostic flag, `sem1217s` exact 49,152 B OIS FW Fail-Closed gate, OS4 `align64` wire vs `align4096` DMA/SMMU separation with DW I3C `< 0x10000` and 16-bit EEPROM address-wrap guards, `0x1c440` wire / 128 KiB alloc `eeprom_write` bound), OS4 Step 9/10 unified 4-camera (`cam 0/1/2/3`) CSI-2 RAW10 wire structs/validators/builders (`ISP_OPEN`/`mss_buf`, `ISP_INIT` 445 B anti-swap tuning table & `xrisp_ppm_build_init_os4_ex` EEPROM/OIS wire guards, `xrisp_step9_plan_mpu_regions` dual-region `64MB` + `128MB` (`80 MiB`) MPU tuning split, `xrisp_sensormodule_parse_mode`/`list_modes` dynamic `slot[7]` `InitDynamicSensorData` parser, `xrisp_camera_get_raw10_profile` 4-camera profile table, `ISP_CREATE_PIPE` 127 B + `pipe_setting` 41,459 B + `link_desc` 6 B + `0x103` 21 B, `ISP_STREAM_ON`, `ISP_REQUEST` 50 B + `metadata_root` 832 B + `cam_buffer` 128 B + `0x03` 63 B / `0x04` 28 B, teardown ops, `sensormodule` RAM isolation), EDR MODID/hint decoder, table-free IEEE CRC32, `XCDI` virtual-device framing, and `sensormodule.*.bin` 8-slot header parser.
- `include/xrisp_cdi_bypass.h` / `src/xrisp_cdi_bypass.c`: Minimal valid `bypass_info_mgr` placeholder slab builder and validator (`metadata_root` 6-slot table + non-null `calib_handle`, `ae_info_meta`, `stripe`, and `META_HAL_PPL_SENSOR_INFO` assertions).
- `include/xrisp_cdi_raw.h` / `src/xrisp_cdi_raw.c`: MIPI CSI-2 RAW14 / RAW10 pack and unpack, libm-free RAW10 frame statistics (min/max/mean/variance/nonzero%/entropy/16-bin histogram/DMA sentinel overwrite detection), superpixel Bayer preview demosaic (`P5` PGM16 / `P6` PPM16), plus deterministic RAW16, PGM16 (`P5`), and Baseline DNG 1.4.0.0 writer and validator (strict `white_level <= (1<<bits)-1` and `black_level <= white_level` bounds).
- `include/xrisp_cdi_session.h` / `src/xrisp_cdi_session.c`: Thread-safe session state machine with OS4 Step 6->8 V4L2 probe handshake and Step 9/10 unified 4-camera single-frame CSI-2 RAW10 capture (`xrisp_cdi_raw10_opts_init_for_cam`, `xrisp_cdi_step9_prepare_dry_run` / `xrisp_cdi_capture_raw10_ex`, dual-region `64MB + 128MB` MPU tracking, 15-step teardown strictly before `CBM_OP_RELEASE` & `FREE_IOVA_REGION` across both regions, preserving `shm_handle` if `ISP_POWER_DOWN` fails/in-flight), `AF_UNIX` / inherited `socketpair` (`XCDI`), and custom callback transports, plus strict unsigned numeric parsers.
- `src/xrisp_raw_ctl_main.c`: Standalone CLI tool `xrisp-raw-ctl` (including `probe [--cam 0..3]`, OS4 Step 9/10 4-camera `capture-raw10 --cam 0|1|2|3 --dry-run/--mock/--v4l2 --sensormodule --default-tuning-bin [--sensor-tuning-bin] [--with-eeprom] [--ois-fw] [--cam3-bob2-mldo6] [--white-level] [--format packed|unpacked] [--plain16-align auto|lsb|msb|raw16] [--with-ae-link|--no-ae-link] [--power-sensor] [--out-{raw,raw16,pgm,dng,preview-pgm,preview-ppm}]`, legacy `capture`, `unpack-raw [--cam 0..3] [--white-level] [--format packed|unpacked]`, `build-bypass`, `inspect-sensormodule` [with EEPROM/OIS/`slot[7]` mode dump], and `validate-dng`).
- `docs/PROTOCOL.md`: Verified OS4.0.5.0 / kernel UAPI protocol contract and explicit independent boundaries.

## Build & Verify

```sh
# Host standalone build & unit tests
make -C camera-cdi all test

# Full L1 (5-mode + 5x TSan) + L2 (3-target Clean R1==R2 + ELF/BTI+PAC) + L3 (virtual-device E2E)
python3 camera-cdi/scripts/build_and_verify_cdi.py \
  --out-dir .build_tmp/u4b_out \
  --work-dir .build_tmp/u4b_cdi_verify
```
