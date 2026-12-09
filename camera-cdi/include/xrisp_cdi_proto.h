/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xrisp_cdi_proto.h - TOPIC_PPM (0x02) 26-opcode wire protocol codec,
 * sensormodule header parser, and offline virtual-device framing.
 *
 * Verified against OS4.0.5.0 librcam_cdi.so:
 *   - 11 AP->ISP opcodes: 0x01..0x0b (0x2435c..0x244f8)
 *   - 15 ISP->AP opcodes: 0x01..0x04, 0x100..0x109, 0x10000 (0x23e68..0x24158)
 *   - msg_ap_to_isp wire size: 12B header + 445B payload = 457B (0x1c9)
 *   - msg_isp_to_ap wire size: 12B header + 64B payload = 76B (0x4c)
 *   - CREATE_PIPE meta_iova offset: +0x57 (87) from msg_ap_to_isp start
 *   - ISP_NOTIFY_FAST_MESSAGE msg_id: 0x8000000000000000, shutter type: 0x8001
 *
 * Inner sub-payload bodies (except explicit verified offsets noted above) and
 * the XCDI virtual-device envelope are independent compact formats.
 */
#ifndef XRISP_CDI_PROTO_H
#define XRISP_CDI_PROTO_H

#include "xrisp_cdi_uapi.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Wire frame sizes (verified from OS4 librcam_cdi.so SendMessage / RCamCdiSimulator). */
#define XRISP_PPM_HDR_SIZE                  12u
#define XRISP_PPM_PIPE_HDR_SIZE             13u /* 12B header + u8 pipe_id/cam_id at +0x0c */
#define XRISP_PPM_AP_PAYLOAD_MAX            445u /* 0x1bd */
#define XRISP_PPM_AP_WIRE_SIZE              457u /* 0x1c9 = 12 + 445 (< 488 RPMSG max) */
#define XRISP_PPM_ISP_PAYLOAD_MAX           64u  /* 0x40 */
#define XRISP_PPM_ISP_WIRE_SIZE             76u  /* 0x4c = 12 + 64 */
#define XRISP_PPM_CREATE_PIPE_META_IOVA_OFF 87u  /* +0x57 in wire frame (payload + 75) */
#define XRISP_PPM_CREATE_PIPE_META_PAY_OFF  75u  /* 87 - 12 */

/*
 * Verified OS4.0.5.0 ISP_PROBE (0x01) payload ABI (librcam_cdi.so:0x15af8,
 * librcam_hwcaps.so:0x6a584..0x6a6f0, isp_firmware:0x80072a28..0x800761a8):
 *   - CAMERA_NUM = 4 (cam_id in 0..3; cam_id >= 4 triggers firmware ASSERT)
 *   - struct isp_ipc_probe_param size = 99 bytes (0x63) at wire +0x0c..+0x6e
 *   - sensor_bin_addr is at payload +0x4b (75) == wire +0x57 (87), must point
 *     to an R82 MPU-mapped CBM IOVA region (region_id >= 1, 0x40000000..0x80000000)
 *   - ISP_RESPONSE_PROBE (0x100) carries u32 probe_result bitmask at payload +0
 */
#define XRISP_ISP_CAMERA_NUM                4u
#define XRISP_ISP_CAM_ID_MAX                (XRISP_ISP_CAMERA_NUM - 1u)
#define XRISP_PPM_PROBE_PARAM_SIZE          99u  /* 0x63 */
#define XRISP_PPM_PROBE_FUSE_ID_LEN         50u  /* 0x32 */
#define XRISP_PPM_PROBE_SENSOR_BIN_PAY_OFF  75u  /* +0x4b in payload (+0x57 in wire) */
#define XRISP_PPM_PROBE_DEFAULT_FUSE_ID     "OpenXRingFuseId"

/* ISP_RESPONSE_PROBE (0x100) subdev failure bitmask (1u << subdev_id @ 0x8007611c). */
#define XRISP_PROBE_RES_OK                  0x00000000u
#define XRISP_PROBE_FAIL_CIS                (1u << 0) /* 0x01: CIS subdev 0 */
#define XRISP_PROBE_FAIL_OIS                (1u << 1) /* 0x02: OIS subdev 1 */
#define XRISP_PROBE_FAIL_EEPROM             (1u << 3) /* 0x08: EEPROM subdev 3 */
#define XRISP_PROBE_FAIL_ACTUATOR           (1u << 4) /* 0x10: Actuator subdev 4 */
#define XRISP_PROBE_FAIL_APERTURE           (1u << 5) /* 0x20: Aperture subdev 5 */

/* Independent minimal sensormodule probe buffer geometry (page-aligned 44 KiB). */
#define XRISP_SENSORMOD_CLEANROOM_SIZE      0xB000u /* 45,056 B = 11 x 4 KiB pages */
#define XRISP_SENSORMOD_I2C_RELOC_OFF1_POS  0x7DCCu /* SensorI2C + 0x4000 + 15820 */

#define XRISP_PPM_OPCODE_AP_COUNT           11u
#define XRISP_PPM_OPCODE_ISP_COUNT          15u
#define XRISP_PPM_OPCODE_TOTAL              26u

/* Async notification msg_id base (bit 63 set; OS4 firmware @ 0x800a4008 increments per notify). */
#define XRISP_PPM_NOTIFY_MSG_ID             0x8000000000000000ULL
#define XRISP_PPM_SYNC_MSG_ID_MAX           0x7FFFFFFFFFFFFFFFULL

/* AP->ISP TOPIC_PPM opcodes (11 total). */
typedef enum xrisp_ppm_ap_opcode {
    XRISP_OP_PROBE        = 0x01u,
    XRISP_OP_OPEN         = 0x02u,
    XRISP_OP_INIT         = 0x03u,
    XRISP_OP_CREATE_PIPE  = 0x04u,
    XRISP_OP_STREAM_ON    = 0x05u,
    XRISP_OP_REQUEST      = 0x06u,
    XRISP_OP_FLUSH        = 0x07u,
    XRISP_OP_STREAM_OFF   = 0x08u,
    XRISP_OP_DESTROY_PIPE = 0x09u,
    XRISP_OP_CLOSE        = 0x0au,
    XRISP_OP_FAST_MESSAGE = 0x0bu
} xrisp_ppm_ap_opcode_t;

/* ISP->AP TOPIC_PPM opcodes (15 total). */
typedef enum xrisp_ppm_isp_opcode {
    XRISP_RSP_REQUEST_BUFF_DONE         = 0x00001u,
    XRISP_RSP_REQUEST_META_DONE         = 0x00002u,
    XRISP_RSP_REQUEST_DONE              = 0x00003u,
    XRISP_RSP_REQUEST_PARTIAL_META_DONE = 0x00004u,
    XRISP_RSP_PROBE                     = 0x00100u,
    XRISP_RSP_OPEN                      = 0x00101u,
    XRISP_RSP_INIT                      = 0x00102u,
    XRISP_RSP_CREATE_PIPE               = 0x00103u,
    XRISP_RSP_STREAM_ON                 = 0x00104u,
    XRISP_RSP_FLUSH                     = 0x00105u,
    XRISP_RSP_STREAM_OFF                = 0x00106u,
    XRISP_RSP_DESTROY_PIPE              = 0x00107u,
    XRISP_RSP_CLOSE                     = 0x00108u,
    XRISP_RSP_FAST_MESSAGE              = 0x00109u,
    XRISP_NTF_FAST_MESSAGE              = 0x10000u
} xrisp_ppm_isp_opcode_t;

/* Observed AP->ISP fast message subtypes (Sim::ProcessFastMsg @ 0x29b40). */
enum xrisp_ppm_fast_ap_type {
    XRISP_FAST_AP_TYPE_1 = 1u,
    XRISP_FAST_AP_TYPE_3 = 3u,
    XRISP_FAST_AP_TYPE_5 = 5u
};

/* Observed ISP->AP fast notify subtypes (0x2ade8..0x2ae08, 0x213a0..0x213d4). */
enum xrisp_ppm_fast_ntf_type {
    XRISP_FAST_NTF_SENSOR_SHUTTER = 0x8001u,
    XRISP_FAST_NTF_TYPE_8004      = 0x8004u,
    XRISP_FAST_NTF_TYPE_8005      = 0x8005u,
    XRISP_FAST_NTF_TYPE_8006      = 0x8006u,
    XRISP_FAST_NTF_TYPE_8007      = 0x8007u
};

typedef enum xrisp_ppm_wire_mode {
    XRISP_PPM_WIRE_COMPACT = 0, /* 12 + payload_len bytes */
    XRISP_PPM_WIRE_FIXED   = 1  /* OS4 padded: 457B (AP->ISP) / 76B (ISP->AP) */
} xrisp_ppm_wire_mode_t;

typedef enum xrisp_ppm_dir {
    XRISP_PPM_DIR_AP_TO_ISP = 0,
    XRISP_PPM_DIR_ISP_TO_AP = 1
} xrisp_ppm_dir_t;

typedef struct xrisp_ppm_opcode_desc {
    uint32_t        opcode;
    xrisp_ppm_dir_t dir;
    uint8_t         has_pipe_id_byte;
    uint32_t        paired_opcode;
    const char     *name;
} xrisp_ppm_opcode_desc_t;

/* Host-aligned AP->ISP message representation (encoded safely byte-by-byte). */
typedef struct xrisp_ppm_ap_msg {
    uint64_t msg_id;
    uint32_t opcode;
    uint16_t payload_len;
    uint8_t  reserved[2];
    uint8_t  payload[XRISP_PPM_AP_PAYLOAD_MAX];
} xrisp_ppm_ap_msg_t;

/* Host-aligned ISP->AP message representation (encoded safely byte-by-byte). */
typedef struct xrisp_ppm_isp_msg {
    uint64_t msg_id;
    uint32_t opcode;
    uint16_t payload_len;
    uint8_t  reserved[2];
    uint8_t  payload[XRISP_PPM_ISP_PAYLOAD_MAX];
} xrisp_ppm_isp_msg_t;

/* Exact packed wire representations (used solely for static layout verification). */
typedef struct __attribute__((packed)) xrisp_ppm_wire_hdr {
    uint64_t msg_id;
    uint32_t opcode;
} xrisp_ppm_wire_hdr_t;

typedef struct __attribute__((packed)) xrisp_ppm_ap_wire_frame {
    uint64_t msg_id;
    uint32_t opcode;
    uint8_t  payload[XRISP_PPM_AP_PAYLOAD_MAX];
} xrisp_ppm_ap_wire_frame_t;

typedef struct __attribute__((packed)) xrisp_ppm_isp_wire_frame {
    uint64_t msg_id;
    uint32_t opcode;
    uint8_t  payload[XRISP_PPM_ISP_PAYLOAD_MAX];
} xrisp_ppm_isp_wire_frame_t;

/* Exact packed OS4 99-byte ISP_PROBE sub-payload (wire +0x0c..+0x6e). */
typedef struct __attribute__((packed)) xrisp_ppm_probe_wire_param {
    uint8_t  cam_id;
    char     fuse_id[XRISP_PPM_PROBE_FUSE_ID_LEN];
    uint64_t eeprom_write_addr;
    uint32_t eeprom_write_size;
    uint64_t eeprom_read_addr;
    uint32_t eeprom_read_size;
    uint64_t sensor_bin_addr;
    uint32_t sensor_bin_size;
    uint64_t ois_fw_addr;
    uint32_t ois_fw_size;
} xrisp_ppm_probe_wire_param_t;

/* Host-aligned ISP_PROBE configuration (serialized safely byte-by-byte). */
typedef struct xrisp_ppm_probe_cfg {
    uint8_t  cam_id;
    char     fuse_id[XRISP_PPM_PROBE_FUSE_ID_LEN];
    uint64_t eeprom_write_addr;
    uint32_t eeprom_write_size;
    uint64_t eeprom_read_addr;
    uint32_t eeprom_read_size;
    uint64_t sensor_bin_addr;
    uint32_t sensor_bin_size;
    uint64_t ois_fw_addr;
    uint32_t ois_fw_size;
} xrisp_ppm_probe_cfg_t;

/* Independent structured sub-payloads for core RAW exploration commands. */
typedef struct xrisp_ppm_create_pipe_cfg {
    uint8_t  pipe_id;
    uint8_t  cam_id;
    uint8_t  raw_bits;     /* 14 (ovx9100 only) or 10 */
    uint8_t  bayer_order;  /* 0=RGGB, 1=GRBG, 2=GBRG, 3=BGGR */
    uint32_t width;
    uint32_t height;
    uint32_t stride_bytes;
    uint32_t bypass_mask;  /* XRISP_BYPASS_* bitmask */
    uint64_t meta_iova;    /* Placed at verified wire offset +0x57 (payload +75) */
    uint32_t meta_size;
} xrisp_ppm_create_pipe_cfg_t;

typedef struct xrisp_ppm_request_cfg {
    uint8_t  pipe_id;
    uint8_t  cam_id;
    uint8_t  flags;
    uint8_t  reserved;
    uint64_t frame_id;
    uint64_t raw_buf_iova;
    uint32_t raw_buf_size;
    uint64_t meta_iova;
    uint32_t meta_size;
    uint64_t exposure_ns;
    uint32_t iso;
} xrisp_ppm_request_cfg_t;

typedef struct xrisp_ppm_shutter_notify {
    uint32_t notify_type;  /* XRISP_FAST_NTF_SENSOR_SHUTTER (0x8001) */
    uint8_t  cam_id;
    uint64_t frame_id;     /* Verified at wire offset +0x19 (25) in NotifySensorShutter */
    uint64_t timestamp_ns;
} xrisp_ppm_shutter_notify_t;

/* Independent offline virtual-device transport envelope (XCDI v1). */
#define XRISP_VDEV_MAGIC          0x49444358u /* "XCDI" little-endian */
#define XRISP_VDEV_VERSION        1u
#define XRISP_VDEV_HDR_SIZE       20u
#define XRISP_VDEV_MAX_PAYLOAD    (64u * 1024u * 1024u) /* 64 MiB cap for raw frame replies */

typedef enum xrisp_vdev_kind {
    XRISP_VDEV_KIND_PPM_AP_TO_ISP  = 1u,
    XRISP_VDEV_KIND_PPM_ISP_TO_AP  = 2u,
    XRISP_VDEV_KIND_BYPASS_SLAB    = 3u,
    XRISP_VDEV_KIND_BYPASS_ACK     = 4u,
    XRISP_VDEV_KIND_RAW_FETCH_REQ  = 5u,
    XRISP_VDEV_KIND_RAW_FETCH_DATA = 6u,
    XRISP_VDEV_KIND_ERROR          = 0xffu
} xrisp_vdev_kind_t;

typedef struct xrisp_vdev_hdr {
    uint32_t magic;
    uint16_t version;
    uint16_t kind;
    uint32_t seq;
    uint32_t payload_len;
    uint32_t payload_crc32;
} xrisp_vdev_hdr_t;

/* OS4 sensormodule.*.bin header layout (verified against odm.img:/etc/camera/). */
#define XRISP_SENSORMOD_MAGIC        "Xring Sensor Module Header"
#define XRISP_SENSORMOD_MAGIC_SIZE   32u
#define XRISP_SENSORMOD_HDR_SIZE     0x50u /* 80 bytes: 0x00..0x4f */
#define XRISP_SENSORMOD_SLOT_COUNT   8u

enum xrisp_sensormod_slot {
    XRISP_SMSLOT_ACTUATOR   = 0u,
    XRISP_SMSLOT_EEPROM     = 1u,
    XRISP_SMSLOT_FLASH      = 2u,
    XRISP_SMSLOT_OIS        = 3u,
    XRISP_SMSLOT_PDAF       = 4u,
    XRISP_SMSLOT_MODULE     = 5u,
    XRISP_SMSLOT_APERTURE   = 6u,
    XRISP_SMSLOT_SENSOR_I2C = 7u
};

/* Verified OS4 sensormodule sub-slot offsets & Step 8 hardware safety bounds. */
#define XRISP_SENSORMOD_S1_SLAVE_ADDR_OFF   0x4cu  /* u32 8-bit slave addr (addr7 << 1) */
#define XRISP_SENSORMOD_S1_ADDR_TYPE_OFF    0x50u  /* u32 reg addr width (2 = 16-bit) */
#define XRISP_SENSORMOD_S1_DATA_TYPE_OFF    0x54u  /* u32 reg data width (1 = 8-bit) */
#define XRISP_SENSORMOD_S1_FREQ_MODE_OFF    0x58u  /* u32 bus frequency mode (0/1/3) */
#define XRISP_SENSORMOD_S1_BUS_TYPE_OFF     0x5cu  /* u32 0 = I2C, 1 = DW I3C */
#define XRISP_SENSORMOD_S1_BUS_ID_OFF       0x60u  /* u32 bus instance id */
#define XRISP_SENSORMOD_S1_POWER_UP_OFF     0x64u  /* u32 count + 15 * 12B entries */
#define XRISP_SENSORMOD_S1_POWER_DOWN_OFF   0x11cu /* u32 count + 15 * 12B entries */
#define XRISP_SENSORMOD_S1_MEM_MAP_CNT_OFF    0x1d4u /* u32 mem_map entry count */
#define XRISP_SENSORMOD_S1_MEM_MAP0_OFF       0x1d8u /* mem_map[0] base (36B struct copied by FW) */
#define XRISP_SENSORMOD_S1_MEM_MAP_ENTRY_BYTES 36u   /* FW @ 0x80081928: mov x2, #0x24 */
#define XRISP_SENSORMOD_S1_MEM_MAP0_END_OFF   (XRISP_SENSORMOD_S1_MEM_MAP0_OFF + XRISP_SENSORMOD_S1_MEM_MAP_ENTRY_BYTES)
#define XRISP_SENSORMOD_S1_START_ADDR_OFF     0x1dcu /* u32 mem_map[0] start register addr */
#define XRISP_SENSORMOD_S1_EEPROM_SIZE_OFF    0x1e0u /* u32 mem_map[0] raw byte length */
#define XRISP_SENSORMOD_S3_NAME_OFF           0x0cu  /* char[64] OIS driver name */
#define XRISP_SENSORMOD_S3_NAME_LEN           64u
#define XRISP_SENSORMOD_S3_OIS_MODE_OFF       80u
#define XRISP_SENSORMOD_S3_SLAVE_ADDR_OFF     96u    /* u32 8-bit slave addr (FW @ 0x800843f4) */
#define XRISP_SENSORMOD_S3_FREQ_MODE_OFF      100u   /* u32 bus freq mode 0/1/3 (FW @ 0x80084414) */
#define XRISP_SENSORMOD_S3_BUS_TYPE_OFF       104u   /* u32 0=I2C, 1=DW I3C (FW @ 0x80084404) */
#define XRISP_SENSORMOD_S3_OIS_FW_FLAG_OFF    572u
#define XRISP_BUS_TYPE_I2C                  0u
#define XRISP_BUS_TYPE_I3C                  1u
#define XRISP_SENSORMOD_S5_CAM_ID_OFF       0x0cu
#define XRISP_SENSORMOD_S7_SLAVE_ADDR_OFF   0x5cu  /* 8-bit slave_addr (addr7 << 1) */
#define XRISP_SENSORMOD_S7_CHIP_ID_REG_OFF  0x68u
#define XRISP_SENSORMOD_S7_CHIP_ID_OFF      0x6cu
#define XRISP_SENSORMOD_S7_FREQ_MODE_OFF    0x8cu
#define XRISP_SENSORMOD_S7_BUS_TYPE_OFF     0x90u
#define XRISP_SENSORMOD_S7_BUS_ID_OFF       0x94u
#define XRISP_SENSORMOD_S7_POWER_UP_OFF     0x640u /* u32 count + 15 * 12B entries */
#define XRISP_SENSORMOD_S7_POWER_DOWN_OFF   0x6f8u /* u32 count + 15 * 12B entries */
#define XRISP_SENSORMOD_S7_POWER_END_OFF    0x7b0u
#define XRISP_SENSORMOD_POWER_ENTRY_BYTES   12u

/* Verified OS4 slot[7] dynamic mode table offsets (librcam_hwcaps InitDynamicSensorData). */
#define XRISP_SENSORMOD_S7_INIT_REG_CNT_OFF     0x2d8u
#define XRISP_SENSORMOD_S7_INIT_REG_ARR_OFF     0x2dcu
#define XRISP_SENSORMOD_S7_MODE_HDR_BYTES       0x13b0u /* 5040 B fixed mode header */
#define XRISP_SENSORMOD_S7_MODE_REG_ENTRY_BYTES 36u
#define XRISP_SENSORMOD_S7_MODE_LANES_OFF       0x420u
#define XRISP_SENSORMOD_S7_MODE_MIPI_RATE_OFF   0x424u
#define XRISP_SENSORMOD_S7_MODE_CFA_OFF         0x440u
#define XRISP_SENSORMOD_S7_MODE_STREAM_CNT_OFF  0x444u
#define XRISP_SENSORMOD_S7_MODE_STREAM0_OFF     0x448u
#define XRISP_SENSORMOD_S7_MODE_FPS_OFF         0x570u
#define XRISP_SENSORMOD_S7_MODE_REG_CNT_OFF     0x13a0u
#define XRISP_SENSORMOD_MAX_MODES               64u
#define XRISP_MIPI_DT_RAW10                     0x2bu
#define XRISP_MIPI_DT_RAW12                     0x2cu
#define XRISP_MIPI_DT_RAW14                     0x2du

/* Headroom reserved in the primary 46 MiB MPU region for dynamic FE:65/66 inter_bufs. */
#define XRISP_STEP9_INTER_BUF_HEADROOM_BYTES    (4u * 1024u * 1024u)

#define XRISP_SENSOR_POWER_MAX_STEPS        XRISP_SENSOR_SEQ_TYPE_MAX /* 15 */
#define XRISP_SENSOR_POWER_MAX_STEP_MS      500u
#define XRISP_SENSOR_POWER_MAX_TOTAL_MS     2000u
#define XRISP_SENSOR_POWER_MAX_TIMEOUT_MS   5000u
#define XRISP_SENSOR_MCLK_19P2_HZ           19200000u
#define XRISP_SENSOR_MCLK_24P0_HZ           24000000u

/*
 * Verified OS4.0.5.0 wire vs DMA/SMMU allocation alignment contract:
 *  - librcam_buf_firmware.so FwBufMgr::GetFwBuffer @ 0x16b58..0x16b64 rounds
 *    wire sizes up to 64 B: align64(n) = (n + 63u) & ~63u.
 *  - Kernel CBM DMA/SMMU backing buffers remain 4096 B page-aligned with
 *    zero-filled tail padding (preserving media2_smmu event 0x10 == 0).
 *  - isp_firmware ispv5_i3c_master_i2c_xfers @ 0x80044a78/90 truncates I3C
 *    transfer length to uint16_t (lsl w3,w9,#16 / sturh w9). Passing 0x10000
 *    (65536) wraps rx_len to 0, rejected by ispv5_axidma_setup @ 0x80046ee0
 *    ("Invalid transfer size.") as probe_result=8 (EEPROM_FAIL, err=-121).
 *  - isp_firmware eeprom_probe @ 0x80081938 hardcodes addr_type = 2 (16-bit
 *    EEPROM register address), so start_addr + wire_read_size <= 0x10000.
 *  - librcam_hwcaps.so @ 0x72dd0 & isp_firmware @ 0x8008122c unconditionally
 *    memset(eeprom_write_addr, 0, 0x1c418) (115,736 B); wire size is
 *    align64(0x1c418) = 0x1c440 (115,776 B), backing alloc is 0x20000 (128 KiB).
 *  - isp_firmware sem1217s_download_fw @ 0x80098870/0x80098abc reads version
 *    at ois_fw + 0xbff4 and loops hardcoded 0xc000 (49,152 B) without checking
 *    ois_fw_size; enforce exact 49,152 B length for sem1217s OIS firmware.
 */
#define XRISP_FW_BUF_WIRE_ALIGN_BYTES         64u                  /* 0x40: GetFwBuffer align64 */
#define XRISP_FW_BUF_ALLOC_ALIGN_BYTES        4096u                /* 0x1000: CBM page align */
#define XRISP_EEPROM_I3C_MAX_WIRE_BYTES       0xffffu              /* strictly < 0x10000 (uint16_t) */
#define XRISP_EEPROM_ADDR16_SPACE_BYTES       0x10000u             /* 64 KiB 16-bit addr space */
#define XRISP_EEPROM_READ_MAX_BYTES           (4u * 1024u * 1024u) /* 4 MiB OOM cap */
#define XRISP_EEPROM_WRITE_FW_MIN_BYTES       0x1c418u             /* 115,736 B FW memset size */
#define XRISP_EEPROM_WRITE_WIRE_BYTES         0x1c440u             /* 115,776 B = align64(0x1c418) */
#define XRISP_EEPROM_WRITE_ALLOC_BYTES        0x20000u             /* 131,072 B (128 KiB, 4K align) */
#define XRISP_STEP9_EEPROM_READ_SCRATCH_WIRE  0x4000u              /* 16,384 B (align64 of 16372) */
#define XRISP_STEP9_EEPROM_READ_SCRATCH_ALLOC 0x10000u             /* 65,536 B isolated scratch */
#define XRISP_OIS_FW_MAX_BYTES                (1024u * 1024u)      /* 1 MiB cap */
#define XRISP_OIS_SEM1217S_FW_BYTES           49152u               /* 0xc000: sem1217s raw .prog */
#define XRISP_OIS_S10_FW_BYTES                61440u               /* 0xf000: s10_wide_ois raw .prog */
#define XRISP_CAM3_BOB2_PU_DELAY_MS           5u                   /* sunny_ov32b s1_PU BOB2=1(5ms) */
#define XRISP_CAM3_BOB2_PD_DELAY_MS           1u                   /* sunny_ov32b s1_PD BOB2=0(1ms) */

typedef struct xrisp_power_seq_entry {
    uint32_t seq_type;
    uint32_t seq_value;
    uint32_t delay_ms;
} xrisp_power_seq_entry_t;

typedef struct xrisp_power_seq {
    uint32_t                count;
    uint32_t                total_delay_ms;
    uint32_t                ioctl_bytes; /* Exact 16 + count * 16 bytes (<= 320) */
    xrisp_power_seq_entry_t entries[XRISP_SENSOR_POWER_MAX_STEPS];
} xrisp_power_seq_t;

typedef struct xrisp_sensormodule_meta {
    uint32_t cam_id;
    uint32_t expected_chip_id;
    uint32_t chip_id_reg;
    uint32_t i2c_addr_8bit;
    uint32_t i2c_addr_7bit;
    uint32_t freq_mode;
    uint32_t bus_type;
    uint32_t bus_id;
    uint8_t  has_eeprom;
    uint8_t  has_ois;
    uint8_t  ois_fw_required;          /* slot[3]!=0 && *(u32*)(s3+80)!=1 && *(u32*)(s3+572)!=0 */
    uint8_t  ois_is_sem1217s;          /* slot[3]!=0 && bounded name @ s3+0x0c contains "sem1217s" */
    uint32_t eeprom_raw_bytes;         /* *(u32*)(slot[1] + 0x1e0) */
    uint32_t eeprom_read_wire_bytes;   /* align64(raw), sent on wire +0x47, 0 if no EEPROM */
    uint32_t eeprom_read_alloc_bytes;  /* align4096(wire), CBM DMA/SMMU backing size, 0 if none */
    uint32_t eeprom_write_wire_bytes;  /* 0x1c440 (115776), sent on wire +0x3b, 0 if no EEPROM */
    uint32_t eeprom_write_alloc_bytes; /* 0x20000 (131072), CBM DMA/SMMU backing size, 0 if none */
    uint32_t eeprom_bus_type;          /* *(u32*)(slot[1] + 0x5c): 0=I2C, 1=DW I3C */
    uint32_t eeprom_bus_id;            /* *(u32*)(slot[1] + 0x60) */
    uint32_t eeprom_mem_map_count;     /* *(u32*)(slot[1] + 0x1d4) */
    uint32_t eeprom_start_addr;        /* *(u32*)(slot[1] + 0x1dc) when mem_map_count != 0, else 0 */
    uint32_t eeprom_addr_type;         /* *(u32*)(slot[1] + 0x50): 2 = 16-bit reg addr */
    uint32_t ois_mode;                 /* *(u32*)(slot[3] + 80) */
    uint32_t ois_fw_flag;              /* *(u32*)(slot[3] + 572) */
    uint32_t ois_expected_fw_bytes;    /* 49152 sem1217s, 61440 s10_wide_ois, 0 unspecified */
} xrisp_sensormodule_meta_t;

typedef struct xrisp_sensormodule_hdr {
    char     magic[XRISP_SENSORMOD_MAGIC_SIZE];
    uint32_t meta[4]; /* 0x20..0x2f (observed [1, 0, 0, 5] on OS4.0.5.0) */
    uint32_t slot_offsets[XRISP_SENSORMOD_SLOT_COUNT]; /* 0x30..0x4f, 0 = absent */
    uint32_t present_mask;
} xrisp_sensormodule_hdr_t;

typedef struct xrisp_sensor_cap {
    uint8_t     cam_id;
    uint8_t     max_raw_bits;     /* 14 for ovx9100 wide, 10 for s5kjn1/imx858/ov32b */
    uint8_t     supports_raw14;
    uint8_t     has_ois;
    const char *role;
    const char *sensor_name;
    const char *ois_name;
} xrisp_sensor_cap_t;

typedef struct xrisp_sensormodule_mode_info {
    uint32_t mode_idx;
    uint32_t width;
    uint32_t height;
    uint32_t cfa_order;    /* 0=RGGB, 1=GRBG, 2=GBRG, 3=BGGR */
    uint32_t mipi_dt;      /* 0x2b=RAW10, 0x2c=RAW12, 0x2d=RAW14 */
    uint32_t bit_depth;    /* 10, 12, or 14 */
    uint32_t stream_count; /* 1=image only, 2=image+PDAF */
    uint32_t vc_count;     /* 1=single VC, 2=dual VC */
    uint32_t lanes;        /* 2/3/4 lanes */
    uint32_t mipi_rate;
    uint32_t fps_milli;    /* rounded fps * 1000 clamped to [0, 1000000] */
    uint32_t reg_count;
    uint32_t s7_mode_off;  /* offset of mode entry relative to slot[7] */
} xrisp_sensormodule_mode_info_t;

typedef struct xrisp_camera_raw10_profile {
    uint8_t     cam_id;
    uint8_t     default_bayer_order;     /* xrisp_bayer_order_t (0=RGGB, 1=GRBG, 3=BGGR) */
    uint8_t     max_mode_idx;            /* Verified OS4 slot[7] mode upper bound (24/11/14/6) */
    uint8_t     ois_fw_expected_mode;    /* 1 when MP module requires OIS FW (cam 2 sem1217s) */
    int32_t     default_sensor_mode;     /* Default single-VC RAW10 mode (19/7/12/1) */
    uint32_t    default_width;           /* Default mode width (2880/2560/1920/3264) */
    uint32_t    default_height;          /* Default mode height (2160/1920/1080/2448) */
    uint16_t    default_black_level_10b; /* OS4 ISP_PedCorr 16-bit 4096 >> 6 == 64 */
    uint16_t    default_white_level_10b; /* 1023 */
    uint32_t    expected_eeprom_wire;    /* align64(raw): 16384/16384/16384/8128 */
    uint32_t    expected_eeprom_alloc;   /* align4096(wire): 16384/16384/16384/8192 */
    uint32_t    expected_ois_fw_bytes;   /* 49152 for cam 2 sem1217s, 0 otherwise */
    uint8_t     silicon_raw10_verified;  /* 1 for cam 1 (#451), 0 for cam 0/2/3 (pending Recovery) */
    uint8_t     reserved[3];
    const char *sensor_name;
    const char *dng_model_raw10;
    const char *dng_model_raw14;
    const char *dng_model_raw16;
} xrisp_camera_raw10_profile_t;

typedef struct xrisp_step9_mpu_plan {
    uint64_t primary_region_bytes; /* Region A (XRISP_REGION_TYPE_64MB, <= 46 MiB) */
    uint64_t tuning_region_bytes;  /* Region B (XRISP_REGION_TYPE_128MB, <= 80 MiB), 0 if single */
    uint64_t total_mpu_bytes;      /* primary_region_bytes + tuning_region_bytes */
    uint8_t  split_sensor_tuning;  /* 1 when sensor_tuning_bin uses dedicated 128MB region */
    uint8_t  reserved[7];
} xrisp_step9_mpu_plan_t;

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(sizeof(xrisp_ppm_wire_hdr_t) == 12u, "ppm_wire_hdr size");
_Static_assert(offsetof(xrisp_ppm_wire_hdr_t, opcode) == 8u, "ppm_wire_hdr.opcode offset");
_Static_assert(sizeof(xrisp_ppm_ap_wire_frame_t) == 457u, "ppm_ap_wire_frame size");
_Static_assert(sizeof(xrisp_ppm_ap_wire_frame_t) < XRISP_RPMSG_BUF_MAXLEN, "ap frame < rpmsg max");
_Static_assert(offsetof(xrisp_ppm_ap_wire_frame_t, payload) == 12u, "ap payload offset");
_Static_assert(sizeof(xrisp_ppm_isp_wire_frame_t) == 76u, "ppm_isp_wire_frame size");
_Static_assert(offsetof(xrisp_ppm_isp_wire_frame_t, payload) == 12u, "isp payload offset");
_Static_assert(sizeof(xrisp_ppm_probe_wire_param_t) == XRISP_PPM_PROBE_PARAM_SIZE,
               "OS4 isp_ipc_probe_param exact 99B size");
_Static_assert(offsetof(xrisp_ppm_probe_wire_param_t, fuse_id) == 1u, "probe.fuse_id offset");
_Static_assert(offsetof(xrisp_ppm_probe_wire_param_t, eeprom_write_addr) == 0x33u,
               "probe.eeprom_write_addr offset");
_Static_assert(offsetof(xrisp_ppm_probe_wire_param_t, eeprom_write_size) == 0x3bu,
               "probe.eeprom_write_size offset");
_Static_assert(offsetof(xrisp_ppm_probe_wire_param_t, eeprom_read_addr) == 0x3fu,
               "probe.eeprom_read_addr offset");
_Static_assert(offsetof(xrisp_ppm_probe_wire_param_t, eeprom_read_size) == 0x47u,
               "probe.eeprom_read_size offset");
_Static_assert(offsetof(xrisp_ppm_probe_wire_param_t, sensor_bin_addr) == 0x4bu,
               "probe.sensor_bin_addr offset (+0x57 wire)");
_Static_assert(offsetof(xrisp_ppm_probe_wire_param_t, sensor_bin_size) == 0x53u,
               "probe.sensor_bin_size offset");
_Static_assert(offsetof(xrisp_ppm_probe_wire_param_t, ois_fw_addr) == 0x57u,
               "probe.ois_fw_addr offset");
_Static_assert(offsetof(xrisp_ppm_probe_wire_param_t, ois_fw_size) == 0x5fu,
               "probe.ois_fw_size offset");
_Static_assert(((XRISP_EEPROM_WRITE_FW_MIN_BYTES + 63u) & ~63u) == XRISP_EEPROM_WRITE_WIRE_BYTES,
               "eeprom_write wire size must equal align64(0x1c418)");
_Static_assert((XRISP_EEPROM_WRITE_WIRE_BYTES & (XRISP_FW_BUF_WIRE_ALIGN_BYTES - 1u)) == 0u,
               "eeprom_write wire size must be 64B-aligned");
_Static_assert((XRISP_EEPROM_WRITE_ALLOC_BYTES & (XRISP_FW_BUF_ALLOC_ALIGN_BYTES - 1u)) == 0u,
               "eeprom_write alloc size must be 4K page-aligned");
_Static_assert(XRISP_EEPROM_WRITE_ALLOC_BYTES >= XRISP_EEPROM_WRITE_WIRE_BYTES,
               "eeprom_write alloc must cover wire size");
_Static_assert(XRISP_STEP9_EEPROM_READ_SCRATCH_WIRE <= XRISP_EEPROM_I3C_MAX_WIRE_BYTES,
               "Step 9 EEPROM scratch wire size must fit uint16_t");
_Static_assert((XRISP_OIS_SEM1217S_FW_BYTES & (XRISP_FW_BUF_ALLOC_ALIGN_BYTES - 1u)) == 0u,
               "sem1217s OIS FW size must be 4K-aligned (49152 B)");
_Static_assert((XRISP_OIS_S10_FW_BYTES & (XRISP_FW_BUF_ALLOC_ALIGN_BYTES - 1u)) == 0u,
               "s10_wide_ois OIS FW size must be 4K-aligned (61440 B)");
_Static_assert(XRISP_SENSORMOD_S1_MEM_MAP0_END_OFF == 0x1fcu,
               "slot[1] mem_map[0] end offset must equal 0x1fc (0x1d8 + 36B)");
_Static_assert(sizeof(xrisp_vdev_hdr_t) == 20u, "vdev_hdr size");
_Static_assert(0x30u + XRISP_SMSLOT_EEPROM * 4u == 0x34u, "slot[1] EEPROM header offset");
_Static_assert(0x30u + XRISP_SMSLOT_OIS * 4u == 0x3cu, "slot[3] OIS header offset");
_Static_assert(0x30u + XRISP_SMSLOT_MODULE * 4u == 0x44u, "slot[5] Module header offset");
_Static_assert(0x30u + XRISP_SMSLOT_SENSOR_I2C * 4u == 0x4cu, "slot[7] SensorI2C header offset");
_Static_assert(XRISP_SENSORMOD_S7_POWER_UP_OFF + 4u
                   + XRISP_SENSOR_POWER_MAX_STEPS * XRISP_SENSORMOD_POWER_ENTRY_BYTES
                   == XRISP_SENSORMOD_S7_POWER_DOWN_OFF,
               "powerUpSequence exact 0xb8 span");
_Static_assert(XRISP_SENSORMOD_S7_POWER_DOWN_OFF + 4u
                   + XRISP_SENSOR_POWER_MAX_STEPS * XRISP_SENSORMOD_POWER_ENTRY_BYTES
                   == XRISP_SENSORMOD_S7_POWER_END_OFF,
               "powerDownSequence exact 0xb8 span");
_Static_assert(XRISP_EEPROM_WRITE_ALLOC_BYTES >= XRISP_EEPROM_WRITE_FW_MIN_BYTES,
               "eeprom_write scratch >= FW 0x1c418 memset");
_Static_assert((XRISP_EEPROM_WRITE_ALLOC_BYTES & 4095u) == 0u,
               "eeprom_write scratch 4K page aligned");
#endif

/* Deterministic IEEE CRC32 (table-free bitwise calculation). */
XRISP_CDI_API uint32_t xrisp_crc32(const uint8_t *data, size_t len);

/* Little-endian unaligned helpers (strict-aliasing and alignment safe). */
XRISP_CDI_API uint16_t xrisp_get_le16(const uint8_t *p);
XRISP_CDI_API uint32_t xrisp_get_le32(const uint8_t *p);
XRISP_CDI_API uint64_t xrisp_get_le64(const uint8_t *p);
XRISP_CDI_API void     xrisp_put_le16(uint8_t *p, uint16_t v);
XRISP_CDI_API void     xrisp_put_le32(uint8_t *p, uint32_t v);
XRISP_CDI_API void     xrisp_put_le64(uint8_t *p, uint64_t v);

/* Opcode table and validation across all 26 TOPIC_PPM opcodes. */
XRISP_CDI_API bool xrisp_ppm_is_valid_ap_opcode(uint32_t opcode);
XRISP_CDI_API bool xrisp_ppm_is_valid_isp_opcode(uint32_t opcode);
XRISP_CDI_API const char *xrisp_ppm_ap_opcode_name(uint32_t opcode);
XRISP_CDI_API const char *xrisp_ppm_isp_opcode_name(uint32_t opcode);
XRISP_CDI_API uint32_t xrisp_ppm_expected_rsp_opcode(uint32_t ap_opcode);
XRISP_CDI_API const xrisp_ppm_opcode_desc_t *xrisp_ppm_opcode_table(size_t *out_count);

/* AP->ISP and ISP->AP wire encode/decode (returns 0 on success, negative errno on error). */
XRISP_CDI_API int xrisp_ppm_encode_ap(const xrisp_ppm_ap_msg_t *msg,
                                      xrisp_ppm_wire_mode_t mode,
                                      uint8_t *out_buf, size_t out_cap,
                                      size_t *out_len);
XRISP_CDI_API int xrisp_ppm_decode_ap(const uint8_t *buf, size_t len,
                                      xrisp_ppm_ap_msg_t *out_msg);

XRISP_CDI_API int xrisp_ppm_encode_isp(const xrisp_ppm_isp_msg_t *msg,
                                       xrisp_ppm_wire_mode_t mode,
                                       uint8_t *out_buf, size_t out_cap,
                                       size_t *out_len);
XRISP_CDI_API int xrisp_ppm_decode_isp(const uint8_t *buf, size_t len,
                                       xrisp_ppm_isp_msg_t *out_msg);

/* Kernel IPCM transport selection helper (len < 60 => MBOX, 60..487 => RPMSG). */
XRISP_CDI_API bool xrisp_ppm_uses_mailbox(size_t wire_len);

/* Sub-payload builders/parsers. */
XRISP_CDI_API int xrisp_ppm_build_pipe_op(uint64_t msg_id, uint32_t ap_opcode,
                                          uint8_t pipe_or_cam_id,
                                          const uint8_t *extra, size_t extra_len,
                                          xrisp_ppm_ap_msg_t *out_msg);
XRISP_CDI_API int xrisp_ppm_build_probe(uint64_t msg_id,
                                        const xrisp_ppm_probe_cfg_t *cfg,
                                        xrisp_ppm_ap_msg_t *out_msg);
XRISP_CDI_API int xrisp_ppm_build_probe_ex(uint64_t msg_id,
                                           const xrisp_ppm_probe_cfg_t *cfg,
                                           uint32_t eeprom_bus_type,
                                           uint32_t eeprom_start_addr,
                                           xrisp_ppm_ap_msg_t *out_msg);
XRISP_CDI_API int xrisp_ppm_parse_probe(const xrisp_ppm_ap_msg_t *msg,
                                        xrisp_ppm_probe_cfg_t *out_cfg);
XRISP_CDI_API int xrisp_ppm_format_probe_result(uint32_t probe_mask,
                                                char *out_buf, size_t out_cap);
XRISP_CDI_API int xrisp_ppm_build_create_pipe(uint64_t msg_id,
                                              const xrisp_ppm_create_pipe_cfg_t *cfg,
                                              xrisp_ppm_ap_msg_t *out_msg);
XRISP_CDI_API int xrisp_ppm_parse_create_pipe(const xrisp_ppm_ap_msg_t *msg,
                                              xrisp_ppm_create_pipe_cfg_t *out_cfg);
XRISP_CDI_API int xrisp_ppm_build_request(uint64_t msg_id,
                                          const xrisp_ppm_request_cfg_t *cfg,
                                          xrisp_ppm_ap_msg_t *out_msg);
XRISP_CDI_API int xrisp_ppm_parse_request(const xrisp_ppm_ap_msg_t *msg,
                                          xrisp_ppm_request_cfg_t *out_cfg);
XRISP_CDI_API int xrisp_ppm_build_fast_msg(uint64_t msg_id, uint32_t fast_type,
                                           const uint8_t *body, size_t body_len,
                                           xrisp_ppm_ap_msg_t *out_msg);
XRISP_CDI_API int xrisp_ppm_parse_fast_msg(const xrisp_ppm_ap_msg_t *msg,
                                           uint32_t *out_fast_type,
                                           const uint8_t **out_body,
                                           size_t *out_body_len);
XRISP_CDI_API int xrisp_ppm_build_shutter_notify(const xrisp_ppm_shutter_notify_t *ntf,
                                                 xrisp_ppm_isp_msg_t *out_msg);
XRISP_CDI_API int xrisp_ppm_parse_shutter_notify(const xrisp_ppm_isp_msg_t *msg,
                                                 xrisp_ppm_shutter_notify_t *out_ntf);
XRISP_CDI_API int xrisp_ppm_isp_get_status(const xrisp_ppm_isp_msg_t *msg,
                                           uint32_t *out_status);

/* Offline XCDI virtual-device header encode/decode/verify. */
XRISP_CDI_API int xrisp_vdev_encode_hdr(uint16_t kind, uint32_t seq,
                                        const uint8_t *payload, uint32_t payload_len,
                                        uint8_t out_hdr[XRISP_VDEV_HDR_SIZE]);
XRISP_CDI_API int xrisp_vdev_decode_hdr(const uint8_t hdr_bytes[XRISP_VDEV_HDR_SIZE],
                                        xrisp_vdev_hdr_t *out_hdr);
XRISP_CDI_API int xrisp_vdev_verify_payload(const xrisp_vdev_hdr_t *hdr,
                                            const uint8_t *payload, size_t payload_len);

/* sensormodule.*.bin header parsing & independent zero-I2C probe descriptor. */
XRISP_CDI_API int xrisp_sensormodule_parse_hdr(const uint8_t *buf, size_t file_size,
                                               xrisp_sensormodule_hdr_t *out_hdr);
XRISP_CDI_API const char *xrisp_sensormodule_slot_name(uint32_t slot_idx);
XRISP_CDI_API int xrisp_sensormodule_build_cleanroom_probe(uint8_t cam_id,
                                                           uint8_t *out_buf, size_t out_cap,
                                                           size_t *out_len);
XRISP_CDI_API int xrisp_sensormodule_validate_probe_buf(const uint8_t *buf, size_t file_size);
XRISP_CDI_API const char *xrisp_power_seq_type_name(uint32_t seq_type);
XRISP_CDI_API int xrisp_power_seq_validate(const xrisp_power_seq_t *seq);
XRISP_CDI_API int xrisp_sensormodule_parse_meta(const uint8_t *buf, size_t file_size,
                                                xrisp_sensormodule_meta_t *out_meta);
XRISP_CDI_API int xrisp_sensormodule_parse_power_seqs(const uint8_t *buf, size_t file_size,
                                                      uint8_t expected_cam_id,
                                                      xrisp_power_seq_t *out_up,
                                                      xrisp_power_seq_t *out_down);
XRISP_CDI_API int xrisp_sensormodule_apply_cis_only(uint8_t *buf_copy, size_t file_size);
XRISP_CDI_API int xrisp_sensormodule_probe_region_bytes(size_t sm_len,
                                                        const xrisp_sensormodule_meta_t *meta,
                                                        size_t ois_fw_len,
                                                        uint64_t *out_total);
XRISP_CDI_API int xrisp_eeprom_validate_read_wire(uint32_t wire_read_size,
                                                  uint32_t alloc_read_size,
                                                  uint32_t bus_type,
                                                  uint32_t start_addr,
                                                  uint32_t capacity_bytes);
XRISP_CDI_API int xrisp_eeprom_calc_read_sizes(uint32_t raw_bytes,
                                               uint32_t bus_type,
                                               uint32_t start_addr,
                                               uint32_t capacity_bytes,
                                               uint32_t *out_wire_bytes,
                                               uint32_t *out_alloc_bytes);
XRISP_CDI_API int xrisp_ois_fw_calc_sizes(size_t fw_len,
                                          const xrisp_sensormodule_meta_t *meta,
                                          uint32_t *out_wire_bytes,
                                          uint32_t *out_alloc_bytes);
XRISP_CDI_API int xrisp_sensormodule_parse_eeprom_power_seqs(const uint8_t *buf,
                                                             size_t file_size,
                                                             xrisp_power_seq_t *out_up,
                                                             xrisp_power_seq_t *out_down);
XRISP_CDI_API int xrisp_power_seq_apply_cam3_bob2(uint8_t cam_id,
                                                  const uint8_t *sm_buf,
                                                  size_t sm_len,
                                                  xrisp_power_seq_t *pu,
                                                  xrisp_power_seq_t *pd);

/* Kernel EDR / MDR diagnostic code decoding (xrisp_common.h / xrisp_mdr.h). */
XRISP_CDI_API uint32_t xrisp_edr_type_to_modid(uint16_t type, uint16_t sub_type);
XRISP_CDI_API const char *xrisp_edr_type_name(uint16_t type);
XRISP_CDI_API const char *xrisp_edr_modid_name(uint32_t modid);
XRISP_CDI_API const char *xrisp_edr_diag_hint(uint32_t modid);

/* Known dijun 4-camera capability descriptors. */
XRISP_CDI_API const xrisp_sensor_cap_t *xrisp_sensor_get_cap(uint8_t cam_id);
XRISP_CDI_API const xrisp_sensor_cap_t *xrisp_sensor_cap_table(size_t *out_count);

/* =========================================================================
 * Verified OS4.0.5.0 Step 9 CSI-2 RAW10 single-frame capture wire ABI
 * (audited read-only against isp_firmware, librcam.node.cfe.so, librcam_cdi.so)
 * ========================================================================= */

/* Default target: cam 1 s5kjn1 mode[7] 2560x1920 @ 30.05fps, VC0 dt=0x2b RAW10 packed. */
#define XRISP_STEP9_DEFAULT_CAM_ID            1u
#define XRISP_STEP9_DEFAULT_SENSOR_MODE       7
#define XRISP_STEP9_FORBIDDEN_S5KJN1_MODE6    6
#define XRISP_STEP9_S5KJN1_MAX_MODE_IDX       11
#define XRISP_STEP9_DEFAULT_WIDTH             2560u
#define XRISP_STEP9_DEFAULT_HEIGHT            1920u
#define XRISP_STEP9_DEFAULT_PIXEL_STRIDE      2560u    /* plane_stride unit on FE:50 is pixels */
#define XRISP_STEP9_DEFAULT_STRIDE            3200u    /* 2560 * 5 / 4 (16B AXI & 128B aligned) */
#define XRISP_STEP9_DEFAULT_RAW10_BYTES       6144000u /* 0x5dc000 = 1500 x 4 KiB pages */
#define XRISP_STEP9_DEFAULT_UNPACKED_STRIDE   5120u    /* 2560 * 2 (16B AXI & 128B aligned) */
#define XRISP_STEP9_DEFAULT_UNPACKED_BYTES    9830400u /* 0x960000 = 2400 x 4 KiB pages */
#define XRISP_STEP9_DEFAULT_BAYER             1u       /* GRBG (mode[7]+0x440 == 1) */
#define XRISP_STEP9_DEFAULT_BLACK_LEVEL       64u      /* s5kjn1 10-bit nominal pedestal */
#define XRISP_STEP9_AXI_BEAT_BYTES            16u
#define XRISP_STEP9_RESV_ALIGN_BYTES          128u
#define XRISP_STEP9_RAW_SENTINEL_BYTE         0x5au
#define XRISP_STEP9_MAX_PIPE_ID               34u      /* conservative <34 bound (firmware allows 0..0x22) */
#define XRISP_STEP9_MAX_TIMEOUT_MS            XRISP_SENSOR_POWER_MAX_TIMEOUT_MS
#define XRISP_STEP9_TEARDOWN_IPC_TIMEOUT_MS   1000u
#define XRISP_STEP9_S5KJN1_MODE7_S7_OFF       0x223ccu
#define XRISP_STEP9_MODE_CFA_OFF              0x440u
#define XRISP_STEP9_DEFAULT_FPS_MIN           15
#define XRISP_STEP9_DEFAULT_FPS_MAX           30

/*
 * HAL output pixel formats (isp_firmware node_fe_hw_dma_port_cfg @ 0x800debd8 ->
 * datadma_fe_wdma_raw_cfg @ 0x801bf394 -> datadma_param_parse @ 0x800b9864):
 *   2 = MIPI packed RAW10 (pack_fmt=1, 5/4 B/px), 3 = Plain16 unpacked RAW10 (pack_fmt=2, 2 B/px)
 *   4 = MIPI packed RAW12 (3/2 B/px),             5 = Plain16 unpacked RAW12 (2 B/px)
 *   7 = MIPI packed RAW14 (7/4 B/px),             8 = Plain16 unpacked RAW14 (2 B/px)
 */
#define XRISP_HAL_FMT_RAW10_PACKED            2u
#define XRISP_HAL_FMT_RAW10_UNPACKED          3u
#define XRISP_HAL_FMT_RAW12_PACKED            4u
#define XRISP_HAL_FMT_RAW12_UNPACKED          5u
#define XRISP_HAL_FMT_RAW14_PACKED            7u
#define XRISP_HAL_FMT_RAW14_UNPACKED          8u

/* HAL node IDs (isp_firmware table @ 0x8035d9c8, hal_id -> fw_id). */
#define XRISP_HAL_NODE_FE                     1u   /* fw=0 */
#define XRISP_HAL_NODE_BE                     2u   /* fw=1 */
#define XRISP_HAL_NODE_PE                     4u   /* fw=2 */
#define XRISP_HAL_NODE_CVE                    8u   /* fw=3 */
#define XRISP_HAL_NODE_AE_SRV                 16u  /* fw=4 */
#define XRISP_HAL_NODE_EXT                    128u /* 0x80, fw=7 */
#define XRISP_HAL_NODE_IQM                    238u /* 0xee, fw=8 */
#define XRISP_HAL_NODE_CAM_MODULE             255u /* 0xff, fw=5: empty port table, FORBIDDEN in links */

/* HAL / FW port IDs (isp_firmware port directory @ 0x8035c858). */
#define XRISP_HAL_PORT_FE_SDI_IMGRAW0         50u   /* 0x0032 -> fw_port_id=1 (RAW10/RAW14 OK) */
#define XRISP_FW_PORT_FE_SDI_IMGRAW0          1u
#define XRISP_HAL_PORT_FE_FULLRAW_L           59u   /* 0x003b -> fw_port_id=11 (FORBIDDEN for RAW10) */
#define XRISP_FW_PORT_FE_FULLRAW_L            11u
#define XRISP_FW_PORT_FE_FULLRAW_S            12u
#define XRISP_HAL_PORT_FE_AE_STAT0            65u   /* 0x0041 out_fe_ae_stat0 */
#define XRISP_HAL_PORT_FE_AE_STAT1            66u   /* 0x0042 out_fe_ae_stat1 */
#define XRISP_HAL_PORT_AE_IN_HW_STATS0        500u  /* 0x01f4 in_ae_hw_stats0 */
#define XRISP_HAL_PORT_EXT_IN                 1000u /* 0x03e8 -> fw_port_id=0 ('in_ext') */
#define XRISP_HAL_PORT_EXT_OUT                1001u /* 0x03e9 -> fw_port_id=1 ('out_ext') */

/* Exact OS4 payload sizes (relative to payload +0, i.e. wire +12). */
#define XRISP_OS4_OPEN_PARAM_SIZE             33u    /* 0x21 */
#define XRISP_OS4_OPEN_MODE_NORMAL            2ULL
#define XRISP_OS4_OPEN_SCENE_NORMAL           0u
#define XRISP_OS4_MSS_BUF_ALLOC_BYTES         8192u  /* 8 KiB: root hdr + 4 CBPs + msg_cfg + 4 rings */
#define XRISP_OS4_MSS_HDR_SIZE                64u    /* 0x40 */
#define XRISP_OS4_MSS_ENTRY_SIZE              64u    /* 0x40 (ChildBufferHead) */
#define XRISP_OS4_MSS_CBP_COUNT               4u     /* SensorTemp + AfDac + IntOis(cam_id) + IntOis(4) */
#define XRISP_OS4_MSS_MSG_CFG_OFF             0x140u /* 0x40 + 4 * 0x40 */
#define XRISP_OS4_MSS_MSG_CFG_SIZE            0x800u /* 2048 B zeroed msg_cfg area */
#define XRISP_OS4_MSS_RING_BASE_OFF           0x940u /* 0x140 + 0x800 (64B D-cache aligned) */
#define XRISP_OS4_MSS_RING_LEN                64u    /* Non-zero ring capacity per CBP */
#define XRISP_OS4_MSS_TYPE_INT_OIS            7u     /* type_size_table[7]  = 24 B */
#define XRISP_OS4_MSS_TYPE_AF_DAC             11u    /* type_size_table[11] = 16 B */
#define XRISP_OS4_MSS_TYPE_SENSOR_TEMP        12u    /* type_size_table[12] = 16 B */
#define XRISP_OS4_MSS_ELEM_SIZE_INT_OIS       24u
#define XRISP_OS4_MSS_ELEM_SIZE_AF_DAC        16u
#define XRISP_OS4_MSS_ELEM_SIZE_SENSOR_TEMP   16u
#define XRISP_OS4_MSS_INT_OIS_FW_CAM_ID       4u     /* produce_ois_thread registers (type=7, cam_id=4) */
#define XRISP_OS4_MSS_CBP_STATUS_READY        1u     /* ChildBufferHead +0x08 ready state */
#define XRISP_OS4_MSS_RING0_BYTES             (XRISP_OS4_MSS_RING_LEN * XRISP_OS4_MSS_ELEM_SIZE_SENSOR_TEMP)
#define XRISP_OS4_MSS_RING1_BYTES             (XRISP_OS4_MSS_RING_LEN * XRISP_OS4_MSS_ELEM_SIZE_AF_DAC)
#define XRISP_OS4_MSS_RING2_BYTES             (XRISP_OS4_MSS_RING_LEN * XRISP_OS4_MSS_ELEM_SIZE_INT_OIS)
#define XRISP_OS4_MSS_RING3_BYTES             (XRISP_OS4_MSS_RING_LEN * XRISP_OS4_MSS_ELEM_SIZE_INT_OIS)
#define XRISP_OS4_MSS_USED_BYTES                                              \
    (XRISP_OS4_MSS_RING_BASE_OFF + XRISP_OS4_MSS_RING0_BYTES                  \
     + XRISP_OS4_MSS_RING1_BYTES + XRISP_OS4_MSS_RING2_BYTES                  \
     + XRISP_OS4_MSS_RING3_BYTES) /* 0x1d40 = 7488 B <= 8192 B */

#define XRISP_OS4_INIT_SLOT_SIZE              111u   /* 0x6f */
#define XRISP_OS4_INIT_PARAM_SIZE             445u   /* 0x1bd = 1 + 4 * 111 */

#define XRISP_OS4_LINK_DESC_SIZE              6u
#define XRISP_OS4_PLANE_INFO_SIZE             18u    /* 0x12 */
#define XRISP_OS4_PORT_DESC_SIZE              92u    /* 0x5c */
#define XRISP_OS4_CAM_BUFFER_SIZE             128u   /* 0x80 */
#define XRISP_OS4_PIPE_SETTING_HDR_SIZE       57u    /* 0x39 */
#define XRISP_OS4_MOTION_TABLE_SIZE           20701u /* 0x50dd */
#define XRISP_OS4_MOTION_TABLE_MAX            2u
#define XRISP_OS4_PIPE_SETTING_SIZE           41459u /* 0xa1f3 = 57 + 2 * 20701 */
#define XRISP_OS4_PIPE_SETTING_ALLOC_BYTES    0xb000u /* 44 KiB = 45,056 B */
#define XRISP_OS4_TUNING_KEY_LEN              7u
#define XRISP_OS4_FW_META_SECT_LEN            8u
#define XRISP_OS4_PIPE_NAME_MAX               64u    /* payload +0x01..+0x40 (NUL-terminated ASCII) */
#define XRISP_OS4_PORT_B_DESC_CNT             32u    /* stock PackInternalBufferDesc: 32 x 92 B */
#define XRISP_OS4_PORT_B_ALLOC_BYTES          4096u  /* 4 KiB page >= 32 * 92 = 2,944 B */
#define XRISP_OS4_CMD_DMA_CNT                 64u    /* stock PackCmdDmaBuffer: 64 entries */
#define XRISP_OS4_CMD_DMA_CNT_MAX             1024u
#define XRISP_OS4_CMD_DMA_ALLOC_BYTES         4096u  /* 4 KiB page in dynamic MPU region >= 2 */
#define XRISP_OS4_INTER_BUF_MAX               XRISP_OS4_PORT_B_DESC_CNT
#define XRISP_OS4_INTER_BUF_ARRAY_ALLOC_BYTES 4096u  /* 4 KiB page == 32 * 128 B cam_buffer */
#define XRISP_OS4_INTER_BUF_ALIGN_BYTES       128u   /* align_up(port_desc.size, 128) */
#define XRISP_OS4_CREATE_PIPE_PARAM_SIZE      127u   /* 0x7f (wire +0x0c..+0x8a) */
#define XRISP_OS4_CREATE_PIPE_NAME_WIRE_OFF   0x0du  /* payload +0x01 */
#define XRISP_OS4_CREATE_PIPE_CMDDMA_WIRE_OFF 0x68u  /* payload +0x5c */
#define XRISP_OS4_CREATE_PIPE_KEY_WIRE_OFF    0x7cu  /* payload +0x70 */
#define XRISP_OS4_CREATE_PIPE_SECT_WIRE_OFF   0x83u  /* payload +0x77 */
#define XRISP_OS4_RSP_CREATE_PIPE_SIZE        21u    /* 0x15 */

#define XRISP_OS4_STREAM_ON_PARAM_SIZE        33u    /* 0x21 */
#define XRISP_OS4_STREAM_ON_SETTINGS_ALLOC    4096u  /* 4 KiB page */
#define XRISP_OS4_REQUEST_PARAM_SIZE          50u    /* 0x32 */
#define XRISP_OS4_RSP_REQUEST_DONE_SIZE       63u    /* 0x3f */
#define XRISP_OS4_RSP_PARTIAL_META_DONE_SIZE  28u    /* 0x1c */
#define XRISP_OS4_FLUSH_PARAM_SIZE            4u
#define XRISP_OS4_STREAM_OFF_PARAM_SIZE       13u    /* 0x0d */
#define XRISP_OS4_DESTROY_PIPE_PARAM_SIZE     5u
#define XRISP_OS4_CLOSE_PARAM_SIZE            1u

/* Exact OS4 8-slot metadata_root & slot 5 tags (isp_firmware @ 0x80364a80 / 0x800b2b84). */
#define XRISP_OS4_META_SLOT_COUNT             8u
#define XRISP_OS4_META_SUBDESC_COUNT          5u
#define XRISP_OS4_META_SUBDESC_SIZE           20u
#define XRISP_OS4_META_SLOT_STRIDE            104u   /* 0x68 = 4 + 5 * 20 */
#define XRISP_OS4_META_ROOT_SIZE              832u   /* 0x340 = 8 * 104 */
#define XRISP_OS4_META_SLOT4_OFF              0x1a0u /* 416 = 4 * 104 */
#define XRISP_OS4_META_SLOT4_ENTRY0_IOVA_OFF  0x1a4u /* 420 = 416 + 4 */
#define XRISP_OS4_META_SLOT5_OFF              0x208u /* 520 = 5 * 104 */
#define XRISP_OS4_META_SLOT5_ENTRY0_IOVA_OFF  0x20cu /* 524 = 520 + 4 (NOT +0x214!) */
#define XRISP_OS4_META_SLOT0_SIZE             313u
#define XRISP_OS4_META_SLOT1_SIZE             334u
#define XRISP_OS4_META_SLOT2_SIZE             1228u
#define XRISP_OS4_META_SLOT3_SIZE             310u
#define XRISP_OS4_META_SLOT4_SIZE             54573u
#define XRISP_OS4_META_SLOT5_SIZE             8384u  /* 0x20c0 */
#define XRISP_OS4_META_SLOT6_SIZE             29585u
#define XRISP_OS4_META_SLOT7_SIZE             8216u
#define XRISP_OS4_META_TOTAL_DATA_BYTES       102943u
#define XRISP_OS4_META_SLAB_ALLOC_BYTES       0x20000u /* 128 KiB (covers 832B root + 64B-aligned 8 slots) */
#define XRISP_OS4_META_TAG20_SLOT4_OFF        0x365fu  /* 13919 B: AE HAL control block */
#define XRISP_OS4_META_TAG20_SIZE             204u     /* 0xcc */
#define XRISP_OS4_META_TAG20_REQ_ID_OFF       0x00u    /* u64 req_id */
#define XRISP_OS4_META_TAG20_AE_MODE_OFF      0x11u    /* u8 (1 = ON) */
#define XRISP_OS4_META_TAG20_INTENT_OFF       0x15u    /* u8 capture_intent */
#define XRISP_OS4_META_TAG20_CTRL_MODE_OFF    0x16u    /* u8 (1 = AUTO) */
#define XRISP_OS4_META_TAG20_ANTIBAND_OFF     0x18u    /* u8 (3 = AUTO) */
#define XRISP_OS4_META_TAG20_ZOOM_OFF         0x24u    /* f32 zoom ratio (1.0f = 0x3f800000) */
#define XRISP_OS4_META_TAG20_ACT_W_OFF        0x60u    /* s32 active width */
#define XRISP_OS4_META_TAG20_ACT_H_OFF        0x64u    /* s32 active height */
#define XRISP_OS4_META_TAG20_FPS_MIN_OFF      0x68u    /* s32 fps_min (> 0; fw asserts fps_max >= fps_min && fps_max != 0) */
#define XRISP_OS4_META_TAG20_FPS_MAX_OFF      0x6cu    /* s32 fps_max */
#define XRISP_OS4_META_TAG20_CROP_OFF         0x84u    /* 4 x s32 {left, top, width, height} */
#define XRISP_OS4_META_TAG32_SLOT5_OFF        0x0000u  /* 24 B: per-cam module slot4 entry index (0 -> entry[0]) */
#define XRISP_OS4_META_TAG32_SIZE             24u
#define XRISP_OS4_META_TAG33_SLOT5_OFF        0x0018u  /* 24 B */
#define XRISP_OS4_META_TAG33_SIZE             33u      /* 0x21 */
#define XRISP_OS4_META_TAG36_SLOT5_OFF        0x0181u  /* 385 B: active sensor window {0, 0, w, h} */
#define XRISP_OS4_META_TAG36_SIZE             16u
#define XRISP_OS4_META_TAG38_SLOT5_OFF        0x1542u  /* 5442 B */
#define XRISP_OS4_META_TAG38_SIZE             9u
#define XRISP_OS4_META_TAG40_SLOT5_OFF        0x20b9u  /* 8377 B: tuning mode key (byte[0] = sensor_mode) */
#define XRISP_OS4_META_TAG40_SIZE             7u

/* Capture intent values (tag 0x38, ANDROID_CONTROL_CAPTURE_INTENT). */
#define XRISP_CAPTURE_INTENT_CUSTOM           0u
#define XRISP_CAPTURE_INTENT_PREVIEW          1u
#define XRISP_CAPTURE_INTENT_STILL            2u

/* Tuning binary structure validation constants (anti-swap guard). */
#define XRISP_TUNING_KIND_UNKNOWN             0u
#define XRISP_TUNING_KIND_DEFAULT             1u /* com.xring.tuned.default.bin -> ISP_INIT slot +87/+95 */
#define XRISP_TUNING_KIND_SENSOR              2u /* com.xring.tuned.<sensor>.bin -> ISP_INIT slot +99/+107 */
#define XRISP_TUNING_ENTRY_BYTES              72u
#define XRISP_TUNING_NAME_BYTES               64u
#define XRISP_TUNING_SENSOR_MAP_BYTES         16u
#define XRISP_TUNING_MAX_ENTRIES              4096u
#define XRISP_TUNING_MAX_MAP_IDX              (1u << 20)
#define XRISP_TUNING_DEFAULT_MAX_BYTES        (16u * 1024u * 1024u)
#define XRISP_TUNING_SENSOR_MAX_BYTES         XRISP_CBM_REGION_128MB_SIZE
#define XRISP_TUNING_FW_TRIGGER_MOD_COUNT     21u
#define XRISP_TUNING_TRIGGER_MAX_TYPES        16u
#define XRISP_TUNING_TRIGGER_MAX_DEPTH        4u
#define XRISP_TUNING_TRIGGER_NODE_BYTES       24u

typedef struct xrisp_tuning_info {
    uint8_t  kind;           /* XRISP_TUNING_KIND_* */
    uint8_t  reserved[3];
    uint32_t entry_count;
    uint32_t table_end_off;
    uint32_t map_count;      /* 0 for default.bin; max_end+1 for sensor.bin */
    uint32_t data_start_off;
    uint32_t file_size;
} xrisp_tuning_info_t;

typedef struct xrisp_tuning_fw_trigger_desc {
    const char *name;
    uint32_t    hdr_size;   /* Module header size (equals on-disk trigger_type offset) */
    uint32_t    depth;      /* Trigger tree depth (1..4) */
    uint32_t    leaf_size;  /* Leaf element payload size in bytes */
} xrisp_tuning_fw_trigger_desc_t;

typedef struct xrisp_tuning_reloc_stats {
    uint32_t modules_matched;       /* Matching FW trigger module headers encountered */
    uint32_t entries_relocated;     /* Unique (data_off, data_size) entries validated/relocated */
    uint32_t entries_dedup_skipped; /* Duplicate sensor.bin map offsets skipped (no double reloc) */
    uint32_t ptrs_relocated;        /* 64-bit relative offsets converted to R82 MPU IOVAs */
} xrisp_tuning_reloc_stats_t;

/* Packed OS4 wire structures (compile-time layout locked via _Static_assert). */
typedef struct __attribute__((packed)) xrisp_os4_open_param {
    uint64_t mode;
    uint8_t  scene;
    uint64_t mss_buf_iova;
    uint32_t mss_buf_size;
    uint64_t aux_iova;
    uint32_t aux_size;
} xrisp_os4_open_param_t;

typedef struct __attribute__((packed)) xrisp_os4_mss_hdr {
    uint32_t total_size;     /* +0x00: total MSS buffer size in bytes */
    uint32_t sensor_count;   /* +0x04: MUST be != 0 (fw @ 0x8008a7ac asserts 'mss sensor count = 0!') */
    uint64_t reserved1;      /* +0x08 */
    uint64_t entries_iova;   /* +0x10: array of sensor_count x 64B ChildBufferHead entries */
    uint32_t cbp_array_size; /* +0x18: sensor_count * 64 */
    uint8_t  reserved2[12];  /* +0x1c..+0x27 */
    uint64_t aux_ptr;        /* +0x28: msg_cfg_iova (fw @ 0x8008a848) */
    uint32_t aux_size;       /* +0x30: msg_cfg_size */
    uint8_t  reserved3[12];  /* +0x34..+0x3f */
} xrisp_os4_mss_hdr_t;

typedef struct __attribute__((packed)) xrisp_os4_mss_cbp {
    uint32_t type;             /* +0x00: 7=IntOis, 11=AfDac, 12=SensorTemperature */
    uint32_t cam_id;           /* +0x04: camera ID (or 4 for fw produce_ois_thread IntOis) */
    uint32_t status;           /* +0x08: 1 = ready */
    uint32_t reserved0;        /* +0x0c */
    uint64_t fw_data_iova;     /* +0x10: 64B-aligned ring buffer IOVA */
    uint64_t ap_data_ptr;      /* +0x18: unused by R82 */
    uint32_t ring_len;         /* +0x20: ring element capacity (must be > 0, modulo divisor) */
    uint32_t data_total_bytes; /* +0x24: ring_len * elem_size (for R82 D-cache clean/inv) */
    uint64_t reserved1;        /* +0x28 */
    uint32_t write_idx;        /* +0x30: ring write index (0 initially) */
    uint32_t read_idx;         /* +0x34: ring read index (0 initially) */
    uint8_t  is_empty;         /* +0x38: 1 initially; first write writes slot 0 and clears to 0 */
    uint8_t  reserved2[7];     /* +0x39..+0x3f */
} xrisp_os4_mss_cbp_t;

typedef struct __attribute__((packed)) xrisp_os4_init_slot {
    uint8_t  cam_id;              /* +0 */
    uint8_t  cam_module_en;       /* +1 */
    uint8_t  iqm_en;              /* +2 */
    uint8_t  reserved[36];        /* +3..+38 */
    uint64_t eeprom_write_iova;   /* +39 */
    uint32_t eeprom_write_size;   /* +47 */
    uint64_t eeprom_read_iova;    /* +51 */
    uint32_t eeprom_read_size;    /* +59 */
    uint64_t sensor_bin_iova;     /* +63 */
    uint32_t sensor_bin_size;     /* +71 */
    uint64_t ois_fw_iova;         /* +75 */
    uint32_t ois_fw_size;         /* +83 */
    uint64_t default_tuning_iova; /* +87: GLOBAL default.bin (non-zero when iqm_en!=0) */
    uint32_t default_tuning_size; /* +95 */
    uint64_t sensor_tuning_iova;  /* +99: per-cam sensor.bin (optional; 0 => fallback default.bin) */
    uint32_t sensor_tuning_size;  /* +107 */
} xrisp_os4_init_slot_t;

typedef struct __attribute__((packed)) xrisp_os4_init_param {
    uint8_t               reserved0;
    xrisp_os4_init_slot_t slots[XRISP_ISP_CAMERA_NUM];
} xrisp_os4_init_param_t;

typedef struct __attribute__((packed)) xrisp_os4_link_desc {
    uint8_t  src_hal_node_id; /* +0 */
    uint16_t src_hal_port_id; /* +1 */
    uint8_t  dst_hal_node_id; /* +3 */
    uint16_t dst_hal_port_id; /* +4 */
} xrisp_os4_link_desc_t;

typedef struct __attribute__((packed)) xrisp_os4_plane_info {
    uint32_t width;        /* +0x00 */
    uint32_t height;       /* +0x04 */
    uint32_t plane_stride; /* +0x08 */
    uint32_t slice_height; /* +0x0c */
    uint8_t  reserved[2];  /* +0x10..+0x11 */
} xrisp_os4_plane_info_t;

typedef struct __attribute__((packed)) xrisp_os4_port_desc {
    uint32_t               format;            /* +0x00 */
    xrisp_os4_plane_info_t planes[4];         /* +0x04..+0x4b */
    uint8_t                reserved0[2];      /* +0x4c..+0x4d */
    uint8_t                compression;       /* +0x4e */
    int32_t                compression_ratio; /* +0x4f */
    uint8_t                afbc_mode;         /* +0x53 */
    uint32_t               size;              /* +0x54 */
    uint8_t                node_id;           /* +0x58 */
    uint16_t               port_id;           /* +0x59 */
    uint8_t                reserved1;         /* +0x5b */
} xrisp_os4_port_desc_t;

typedef struct __attribute__((packed)) xrisp_os4_cam_buffer {
    uint64_t              iova;         /* +0x00 */
    xrisp_os4_port_desc_t desc;         /* +0x08..+0x63 */
    uint8_t               reserved[28]; /* +0x64..+0x7f */
} xrisp_os4_cam_buffer_t;

typedef struct __attribute__((packed)) xrisp_os4_pipe_setting_hdr {
    uint32_t use_case;           /* +0x00 */
    uint32_t sub_mode;           /* +0x04 */
    uint32_t reserved0;          /* +0x08 */
    uint32_t sensor_mode;        /* +0x0c (stock PackPipelineSetting +0x0c -> fw 0x8005e158) */
    uint8_t  realtime_en;        /* +0x10 */
    uint8_t  reserved1[32];      /* +0x11..+0x30 */
    uint8_t  opmode_0x9000_en;   /* +0x31 */
    uint8_t  reserved2[2];       /* +0x32..+0x33 */
    uint8_t  opmode_0x9000_p0;   /* +0x34 */
    uint8_t  opmode_0x9000_p1;   /* +0x35 */
    uint8_t  batch_buf_nr;       /* +0x36 */
    uint8_t  out_port_flags;     /* +0x37 */
    uint8_t  motion_table_cnt;   /* +0x38 */
} xrisp_os4_pipe_setting_hdr_t;

typedef struct __attribute__((packed)) xrisp_os4_create_pipe_param {
    uint8_t  cam_id;                                            /* +0x00 (wire +0x0c) */
    char     pipe_name[XRISP_OS4_PIPE_NAME_MAX];                /* +0x01..+0x40 (wire +0x0d..+0x4c) */
    uint8_t  link_cnt;                                          /* +0x41 (wire +0x4d) */
    uint64_t link_iova;                                         /* +0x42 (wire +0x4e) */
    uint8_t  port_b_cnt;                                        /* +0x4a (wire +0x56) */
    uint64_t port_b_iova;                                       /* +0x4b (wire +0x57) */
    uint8_t  ext_port_cnt;                                      /* +0x53 (wire +0x5f) */
    uint64_t ext_port_iova;                                     /* +0x54 (wire +0x60) */
    uint32_t cmd_dma_cnt;                                       /* +0x5c (wire +0x68) */
    uint64_t cmd_dma_iova;                                      /* +0x60 (wire +0x6c) */
    uint64_t pipe_setting_iova;                                 /* +0x68 (wire +0x74) */
    uint8_t  tuning_mode_key[XRISP_OS4_TUNING_KEY_LEN];         /* +0x70 (wire +0x7c) */
    uint8_t  fw_meta_section_index[XRISP_OS4_FW_META_SECT_LEN]; /* +0x77 (wire +0x83) */
} xrisp_os4_create_pipe_param_t;

typedef struct __attribute__((packed)) xrisp_os4_rsp_create_pipe {
    int32_t  status;              /* +0  (wire +12) */
    uint32_t pipe_id;             /* +4  (wire +16) */
    uint8_t  inter_buf_cnt;       /* +8  (wire +20) */
    uint64_t inter_buf_desc_iova; /* +9  (wire +21) */
    uint32_t reserved_buf_size;   /* +17 (wire +29) */
} xrisp_os4_rsp_create_pipe_t;

typedef struct __attribute__((packed)) xrisp_os4_stream_on_param {
    uint32_t pipe_id;        /* +0 */
    uint8_t  inter_buf_cnt;  /* +4 */
    uint64_t inter_buf_iova; /* +5 */
    uint64_t resv_buf_iova;  /* +13 */
    uint32_t resv_buf_size;  /* +21 */
    uint64_t settings_iova;  /* +25 */
} xrisp_os4_stream_on_param_t;

typedef struct __attribute__((packed)) xrisp_os4_request_param {
    uint32_t pipe_id;            /* +0 */
    uint64_t req_id;             /* +4 */
    int32_t  cur_sensor_mode;    /* +12 */
    uint64_t hal_meta_iova;      /* +16 */
    uint64_t fw_meta_iova;       /* +24 */
    uint8_t  reserved_inbuf[9];  /* +32..+40 */
    uint8_t  ext_buf_cnt;        /* +41 */
    uint64_t ext_buf_array_iova; /* +42 */
} xrisp_os4_request_param_t;

typedef struct __attribute__((packed)) xrisp_os4_rsp_request_done {
    uint32_t status;             /* +0  (wire +12): 0 on normal/flush completion */
    uint64_t req_id;             /* +4  (wire +16) */
    uint8_t  reserved1[10];      /* +12..+21 */
    uint8_t  buf_cnt;            /* +22 (wire +34) */
    uint64_t ext_buf_array_iova; /* +23 (wire +35) */
    uint32_t reserved2;          /* +31..+34 */
    uint64_t meta_req_id;        /* +35 (wire +47) */
    uint64_t hal_meta_iova;      /* +43 (wire +55) */
    uint64_t fw_meta_iova;       /* +51 (wire +63) */
    uint32_t pipe_id;            /* +59 (wire +71): ppl_request_ack sets pipe_id (0..33); flush leaves 0 */
} xrisp_os4_rsp_request_done_t;

typedef struct __attribute__((packed)) xrisp_os4_rsp_partial_meta_done {
    uint32_t reserved0;     /* +0  (wire +12) */
    uint64_t req_id;        /* +4  (wire +16) */
    uint64_t hal_meta_iova; /* +12 (wire +24) */
    uint64_t fw_meta_iova;  /* +20 (wire +32) */
} xrisp_os4_rsp_partial_meta_done_t;

typedef struct __attribute__((packed)) xrisp_os4_flush_param {
    uint32_t pipe_id; /* +0 */
} xrisp_os4_flush_param_t;

typedef struct __attribute__((packed)) xrisp_os4_stream_off_param {
    uint32_t pipe_id;  /* +0 */
    uint64_t reserved; /* +4 */
    uint8_t  flag;     /* +12 */
} xrisp_os4_stream_off_param_t;

typedef struct __attribute__((packed)) xrisp_os4_destroy_pipe_param {
    uint32_t pipe_id;  /* +0 */
    uint8_t  opt_flag; /* +4 */
} xrisp_os4_destroy_pipe_param_t;

typedef struct __attribute__((packed)) xrisp_os4_close_param {
    uint8_t reserved; /* +0 */
} xrisp_os4_close_param_t;

typedef struct __attribute__((packed)) xrisp_os4_meta_subdesc {
    uint64_t data_iova;    /* +0x00 */
    uint8_t  reserved[12]; /* +0x08..+0x13 */
} xrisp_os4_meta_subdesc_t;

typedef struct __attribute__((packed)) xrisp_os4_meta_slot {
    uint32_t                 count; /* +0x00 (0..5) */
    xrisp_os4_meta_subdesc_t entries[XRISP_OS4_META_SUBDESC_COUNT]; /* +0x04..+0x67 */
} xrisp_os4_meta_slot_t;

typedef struct __attribute__((packed)) xrisp_os4_meta_root {
    xrisp_os4_meta_slot_t slots[XRISP_OS4_META_SLOT_COUNT];
} xrisp_os4_meta_root_t;

typedef struct __attribute__((packed)) xrisp_os4_meta_ppl_sensor_info {
    uint8_t  need_sync;          /* +0 */
    uint64_t sync_id;            /* +1 */
    int32_t  cur_sensor_id;      /* +9 */
    int32_t  master_sensor_id;   /* +13 */
    int32_t  slave_sensor_id;    /* +17 */
    int32_t  cur_sensor_mode;    /* +21 */
    int32_t  master_sensor_mode; /* +25 */
    int32_t  slave_sensor_mode;  /* +29 */
} xrisp_os4_meta_ppl_sensor_info_t;

typedef struct __attribute__((packed)) xrisp_os4_meta_snapshot_info {
    uint8_t  intent;   /* +0 */
    uint32_t is_burst; /* +1 */
    uint32_t is_start; /* +5 */
} xrisp_os4_meta_snapshot_info_t;

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(sizeof(xrisp_os4_open_param_t) == XRISP_OS4_OPEN_PARAM_SIZE, "os4 open_param 33B");
_Static_assert(offsetof(xrisp_os4_open_param_t, scene) == 8u, "open.scene +8");
_Static_assert(offsetof(xrisp_os4_open_param_t, mss_buf_iova) == 9u, "open.mss_buf_iova +9");
_Static_assert(offsetof(xrisp_os4_open_param_t, mss_buf_size) == 17u, "open.mss_buf_size +17");
_Static_assert(offsetof(xrisp_os4_open_param_t, aux_iova) == 21u, "open.aux_iova +21");
_Static_assert(offsetof(xrisp_os4_open_param_t, aux_size) == 29u, "open.aux_size +29");
_Static_assert(sizeof(xrisp_os4_mss_hdr_t) == XRISP_OS4_MSS_HDR_SIZE, "os4 mss_hdr 64B");
_Static_assert(offsetof(xrisp_os4_mss_hdr_t, total_size) == 0u, "mss.total_size +0");
_Static_assert(offsetof(xrisp_os4_mss_hdr_t, sensor_count) == 4u, "mss.sensor_count +4");
_Static_assert(offsetof(xrisp_os4_mss_hdr_t, entries_iova) == 16u, "mss.entries_iova +16");
_Static_assert(offsetof(xrisp_os4_mss_hdr_t, cbp_array_size) == 24u, "mss.cbp_array_size +24");
_Static_assert(offsetof(xrisp_os4_mss_hdr_t, aux_ptr) == 40u, "mss.aux_ptr +40");
_Static_assert(offsetof(xrisp_os4_mss_hdr_t, aux_size) == 48u, "mss.aux_size +48");
_Static_assert(sizeof(xrisp_os4_mss_cbp_t) == XRISP_OS4_MSS_ENTRY_SIZE, "os4 mss_cbp 64B");
_Static_assert(offsetof(xrisp_os4_mss_cbp_t, type) == 0x00u, "mss_cbp.type +0x00");
_Static_assert(offsetof(xrisp_os4_mss_cbp_t, cam_id) == 0x04u, "mss_cbp.cam_id +0x04");
_Static_assert(offsetof(xrisp_os4_mss_cbp_t, status) == 0x08u, "mss_cbp.status +0x08");
_Static_assert(offsetof(xrisp_os4_mss_cbp_t, fw_data_iova) == 0x10u, "mss_cbp.fw_data_iova +0x10");
_Static_assert(offsetof(xrisp_os4_mss_cbp_t, ring_len) == 0x20u, "mss_cbp.ring_len +0x20");
_Static_assert(offsetof(xrisp_os4_mss_cbp_t, data_total_bytes) == 0x24u, "mss_cbp.data_total_bytes +0x24");
_Static_assert(offsetof(xrisp_os4_mss_cbp_t, write_idx) == 0x30u, "mss_cbp.write_idx +0x30");
_Static_assert(offsetof(xrisp_os4_mss_cbp_t, read_idx) == 0x34u, "mss_cbp.read_idx +0x34");
_Static_assert(offsetof(xrisp_os4_mss_cbp_t, is_empty) == 0x38u, "mss_cbp.is_empty +0x38");
_Static_assert(XRISP_OS4_MSS_HDR_SIZE + XRISP_OS4_MSS_CBP_COUNT * XRISP_OS4_MSS_ENTRY_SIZE
                   == XRISP_OS4_MSS_MSG_CFG_OFF,
               "mss msg_cfg starts at +0x140");
_Static_assert((XRISP_OS4_MSS_RING_BASE_OFF & 63u) == 0u, "mss rings 64B aligned");
_Static_assert((XRISP_OS4_MSS_RING0_BYTES & 63u) == 0u && (XRISP_OS4_MSS_RING1_BYTES & 63u) == 0u
                   && (XRISP_OS4_MSS_RING2_BYTES & 63u) == 0u && (XRISP_OS4_MSS_RING3_BYTES & 63u) == 0u,
               "each mss ring length 64B aligned");
_Static_assert(XRISP_OS4_MSS_USED_BYTES == 0x1d40u
                   && XRISP_OS4_MSS_USED_BYTES <= XRISP_OS4_MSS_BUF_ALLOC_BYTES,
               "mss 4-CBP layout fits inside 8 KiB");

_Static_assert(sizeof(xrisp_os4_init_slot_t) == XRISP_OS4_INIT_SLOT_SIZE, "os4 init_slot 111B");
_Static_assert(offsetof(xrisp_os4_init_slot_t, cam_module_en) == 1u, "init_slot.cam_module_en +1");
_Static_assert(offsetof(xrisp_os4_init_slot_t, iqm_en) == 2u, "init_slot.iqm_en +2");
_Static_assert(offsetof(xrisp_os4_init_slot_t, eeprom_write_iova) == 39u, "init_slot.eeprom_w +39");
_Static_assert(offsetof(xrisp_os4_init_slot_t, eeprom_write_size) == 47u, "init_slot.eeprom_w_sz +47");
_Static_assert(offsetof(xrisp_os4_init_slot_t, eeprom_read_iova) == 51u, "init_slot.eeprom_r +51");
_Static_assert(offsetof(xrisp_os4_init_slot_t, eeprom_read_size) == 59u, "init_slot.eeprom_r_sz +59");
_Static_assert(offsetof(xrisp_os4_init_slot_t, sensor_bin_iova) == 63u, "init_slot.sensor_bin +63");
_Static_assert(offsetof(xrisp_os4_init_slot_t, sensor_bin_size) == 71u, "init_slot.sensor_bin_sz +71");
_Static_assert(offsetof(xrisp_os4_init_slot_t, ois_fw_iova) == 75u, "init_slot.ois_fw +75");
_Static_assert(offsetof(xrisp_os4_init_slot_t, ois_fw_size) == 83u, "init_slot.ois_fw_sz +83");
_Static_assert(offsetof(xrisp_os4_init_slot_t, default_tuning_iova) == 87u, "init_slot.default_tuning +87");
_Static_assert(offsetof(xrisp_os4_init_slot_t, default_tuning_size) == 95u, "init_slot.default_tuning_sz +95");
_Static_assert(offsetof(xrisp_os4_init_slot_t, sensor_tuning_iova) == 99u, "init_slot.sensor_tuning +99");
_Static_assert(offsetof(xrisp_os4_init_slot_t, sensor_tuning_size) == 107u, "init_slot.sensor_tuning_sz +107");
_Static_assert(sizeof(xrisp_os4_init_param_t) == XRISP_OS4_INIT_PARAM_SIZE, "os4 init_param 445B");
_Static_assert(sizeof(xrisp_os4_init_param_t) == XRISP_PPM_AP_PAYLOAD_MAX, "init_param fills 445B payload");
_Static_assert(offsetof(xrisp_os4_init_param_t, slots) == 1u, "init_param.slots +1");

_Static_assert(sizeof(xrisp_os4_link_desc_t) == XRISP_OS4_LINK_DESC_SIZE, "os4 link_desc 6B");
_Static_assert(offsetof(xrisp_os4_link_desc_t, src_hal_port_id) == 1u, "link.src_port +1");
_Static_assert(offsetof(xrisp_os4_link_desc_t, dst_hal_node_id) == 3u, "link.dst_node +3");
_Static_assert(offsetof(xrisp_os4_link_desc_t, dst_hal_port_id) == 4u, "link.dst_port +4");

_Static_assert(sizeof(xrisp_os4_plane_info_t) == XRISP_OS4_PLANE_INFO_SIZE, "os4 plane_info 18B");
_Static_assert(sizeof(xrisp_os4_port_desc_t) == XRISP_OS4_PORT_DESC_SIZE, "os4 port_desc 92B");
_Static_assert(offsetof(xrisp_os4_port_desc_t, node_id) == 88u, "port_desc.node_id +88");
_Static_assert(offsetof(xrisp_os4_port_desc_t, port_id) == 89u, "port_desc.port_id +89");
_Static_assert(sizeof(xrisp_os4_cam_buffer_t) == XRISP_OS4_CAM_BUFFER_SIZE, "os4 cam_buffer 128B");
_Static_assert(offsetof(xrisp_os4_cam_buffer_t, desc) == 0x08u, "cam_buf.format +0x08");
_Static_assert(0x08u + offsetof(xrisp_os4_port_desc_t, planes) == 0x0cu, "cam_buf.width +0x0c");
_Static_assert(0x0cu + offsetof(xrisp_os4_plane_info_t, height) == 0x10u, "cam_buf.height +0x10");
_Static_assert(0x0cu + offsetof(xrisp_os4_plane_info_t, plane_stride) == 0x14u, "cam_buf.stride +0x14");
_Static_assert(0x0cu + offsetof(xrisp_os4_plane_info_t, slice_height) == 0x18u, "cam_buf.slice_h +0x18");
_Static_assert(0x08u + offsetof(xrisp_os4_port_desc_t, compression) == 0x56u, "cam_buf.compression +0x56");
_Static_assert(0x08u + offsetof(xrisp_os4_port_desc_t, compression_ratio) == 0x57u, "cam_buf.comp_ratio +0x57");
_Static_assert(0x08u + offsetof(xrisp_os4_port_desc_t, afbc_mode) == 0x5bu, "cam_buf.afbc_mode +0x5b");
_Static_assert(0x08u + offsetof(xrisp_os4_port_desc_t, size) == 0x5cu, "cam_buf.size +0x5c");
_Static_assert(0x08u + offsetof(xrisp_os4_port_desc_t, node_id) == 0x60u, "cam_buf.node_id +0x60");
_Static_assert(0x08u + offsetof(xrisp_os4_port_desc_t, port_id) == 0x61u, "cam_buf.port_id +0x61");

_Static_assert(sizeof(xrisp_os4_pipe_setting_hdr_t) == XRISP_OS4_PIPE_SETTING_HDR_SIZE, "pipe_setting hdr 57B");
_Static_assert(offsetof(xrisp_os4_pipe_setting_hdr_t, use_case) == 0x00u, "ps.use_case +0x00");
_Static_assert(offsetof(xrisp_os4_pipe_setting_hdr_t, sub_mode) == 0x04u, "ps.sub_mode +0x04");
_Static_assert(offsetof(xrisp_os4_pipe_setting_hdr_t, sensor_mode) == 0x0cu, "ps.sensor_mode +0x0c");
_Static_assert(offsetof(xrisp_os4_pipe_setting_hdr_t, realtime_en) == 0x10u, "ps.realtime_en +0x10");
_Static_assert(offsetof(xrisp_os4_pipe_setting_hdr_t, opmode_0x9000_en) == 0x31u, "ps.op9000_en +0x31");
_Static_assert(offsetof(xrisp_os4_pipe_setting_hdr_t, batch_buf_nr) == 0x36u, "ps.batch_buf_nr +0x36");
_Static_assert(offsetof(xrisp_os4_pipe_setting_hdr_t, motion_table_cnt) == 0x38u, "ps.motion_cnt +0x38");
_Static_assert(XRISP_OS4_PIPE_SETTING_HDR_SIZE
                   + XRISP_OS4_MOTION_TABLE_MAX * XRISP_OS4_MOTION_TABLE_SIZE
                   == XRISP_OS4_PIPE_SETTING_SIZE,
               "pipe_setting total == 41459 (0xa1f3)");
_Static_assert(XRISP_OS4_PIPE_SETTING_ALLOC_BYTES >= XRISP_OS4_PIPE_SETTING_SIZE
                   && (XRISP_OS4_PIPE_SETTING_ALLOC_BYTES & 4095u) == 0u,
               "pipe_setting alloc 44 KiB 4K-aligned");

_Static_assert(sizeof(xrisp_os4_create_pipe_param_t) == XRISP_OS4_CREATE_PIPE_PARAM_SIZE, "create_pipe 127B");
_Static_assert(offsetof(xrisp_os4_create_pipe_param_t, pipe_name) == 1u, "cp.pipe_name +1");
_Static_assert(XRISP_PPM_HDR_SIZE + offsetof(xrisp_os4_create_pipe_param_t, pipe_name)
                   == XRISP_OS4_CREATE_PIPE_NAME_WIRE_OFF,
               "cp.pipe_name at wire +0x0d (payload +0x01)");
_Static_assert(offsetof(xrisp_os4_create_pipe_param_t, link_cnt) == 65u, "cp.link_cnt +65");
_Static_assert(offsetof(xrisp_os4_create_pipe_param_t, link_iova) == 66u, "cp.link_iova +66");
_Static_assert(offsetof(xrisp_os4_create_pipe_param_t, port_b_cnt) == 74u, "cp.port_b_cnt +74");
_Static_assert(offsetof(xrisp_os4_create_pipe_param_t, port_b_iova) == 75u, "cp.port_b_iova +75 (wire +0x57)");
_Static_assert(offsetof(xrisp_os4_create_pipe_param_t, ext_port_cnt) == 83u, "cp.ext_port_cnt +83");
_Static_assert(offsetof(xrisp_os4_create_pipe_param_t, ext_port_iova) == 84u, "cp.ext_port_iova +84");
_Static_assert(offsetof(xrisp_os4_create_pipe_param_t, cmd_dma_cnt) == 92u, "cp.cmd_dma_cnt +92");
_Static_assert(offsetof(xrisp_os4_create_pipe_param_t, cmd_dma_iova) == 96u, "cp.cmd_dma_iova +96");
_Static_assert(XRISP_PPM_HDR_SIZE + offsetof(xrisp_os4_create_pipe_param_t, cmd_dma_cnt)
                   == XRISP_OS4_CREATE_PIPE_CMDDMA_WIRE_OFF,
               "cp.cmd_dma_cnt at wire +0x68 (payload +0x5c)");
_Static_assert(offsetof(xrisp_os4_create_pipe_param_t, pipe_setting_iova) == 104u, "cp.pipe_setting +104");
_Static_assert(XRISP_OS4_PORT_B_DESC_CNT * XRISP_OS4_PORT_DESC_SIZE <= XRISP_OS4_PORT_B_ALLOC_BYTES,
               "port_b 4KiB holds 32 x 92B port_desc");
_Static_assert(XRISP_OS4_INTER_BUF_MAX * XRISP_OS4_CAM_BUFFER_SIZE <= XRISP_OS4_INTER_BUF_ARRAY_ALLOC_BYTES,
               "inter_buf_array 4KiB holds 32 x 128B cam_buffer");
_Static_assert(XRISP_PPM_HDR_SIZE + offsetof(xrisp_os4_create_pipe_param_t, tuning_mode_key)
                   == XRISP_OS4_CREATE_PIPE_KEY_WIRE_OFF,
               "cp.tuningModeKey at wire +0x7c (payload +0x70)");
_Static_assert(XRISP_PPM_HDR_SIZE + offsetof(xrisp_os4_create_pipe_param_t, fw_meta_section_index)
                   == XRISP_OS4_CREATE_PIPE_SECT_WIRE_OFF,
               "cp.fwMetaSectionIndex at wire +0x83 (payload +0x77)");

_Static_assert(sizeof(xrisp_os4_rsp_create_pipe_t) == XRISP_OS4_RSP_CREATE_PIPE_SIZE, "rsp 0x103 21B");
_Static_assert(offsetof(xrisp_os4_rsp_create_pipe_t, status) == 0u, "0x103.status +0");
_Static_assert(offsetof(xrisp_os4_rsp_create_pipe_t, pipe_id) == 4u, "0x103.pipe_id +4");
_Static_assert(offsetof(xrisp_os4_rsp_create_pipe_t, inter_buf_cnt) == 8u, "0x103.inter_buf_cnt +8");
_Static_assert(offsetof(xrisp_os4_rsp_create_pipe_t, inter_buf_desc_iova) == 9u, "0x103.inter_buf_desc_iova +9");
_Static_assert(offsetof(xrisp_os4_rsp_create_pipe_t, reserved_buf_size) == 17u, "0x103.reserved_buf_size +17");

_Static_assert(sizeof(xrisp_os4_stream_on_param_t) == XRISP_OS4_STREAM_ON_PARAM_SIZE, "stream_on 33B");
_Static_assert(offsetof(xrisp_os4_stream_on_param_t, inter_buf_cnt) == 4u, "son.inter_cnt +4");
_Static_assert(offsetof(xrisp_os4_stream_on_param_t, inter_buf_iova) == 5u, "son.inter_iova +5");
_Static_assert(offsetof(xrisp_os4_stream_on_param_t, resv_buf_iova) == 13u, "son.resv_iova +13");
_Static_assert(offsetof(xrisp_os4_stream_on_param_t, resv_buf_size) == 21u, "son.resv_size +21");
_Static_assert(offsetof(xrisp_os4_stream_on_param_t, settings_iova) == 25u, "son.settings_iova +25");

_Static_assert(sizeof(xrisp_os4_request_param_t) == XRISP_OS4_REQUEST_PARAM_SIZE, "request 50B");
_Static_assert(offsetof(xrisp_os4_request_param_t, req_id) == 4u, "req.req_id +4");
_Static_assert(offsetof(xrisp_os4_request_param_t, cur_sensor_mode) == 12u, "req.cur_sensor_mode +12");
_Static_assert(offsetof(xrisp_os4_request_param_t, hal_meta_iova) == 16u, "req.hal_meta +16");
_Static_assert(offsetof(xrisp_os4_request_param_t, fw_meta_iova) == 24u, "req.fw_meta +24");
_Static_assert(offsetof(xrisp_os4_request_param_t, ext_buf_cnt) == 41u, "req.ext_buf_cnt +41");
_Static_assert(offsetof(xrisp_os4_request_param_t, ext_buf_array_iova) == 42u, "req.ext_buf_array +42");

_Static_assert(sizeof(xrisp_os4_rsp_request_done_t) == XRISP_OS4_RSP_REQUEST_DONE_SIZE, "rsp 0x03 63B");
_Static_assert(offsetof(xrisp_os4_rsp_request_done_t, status) == 0u, "0x03.status +0");
_Static_assert(offsetof(xrisp_os4_rsp_request_done_t, req_id) == 4u, "0x03.req_id +4");
_Static_assert(offsetof(xrisp_os4_rsp_request_done_t, buf_cnt) == 22u, "0x03.buf_cnt +22");
_Static_assert(offsetof(xrisp_os4_rsp_request_done_t, ext_buf_array_iova) == 23u, "0x03.ext_buf_array +23");
_Static_assert(offsetof(xrisp_os4_rsp_request_done_t, meta_req_id) == 35u, "0x03.meta_req_id +35");
_Static_assert(offsetof(xrisp_os4_rsp_request_done_t, hal_meta_iova) == 43u, "0x03.hal_meta +43");
_Static_assert(offsetof(xrisp_os4_rsp_request_done_t, fw_meta_iova) == 51u, "0x03.fw_meta +51");
_Static_assert(offsetof(xrisp_os4_rsp_request_done_t, pipe_id) == 59u, "0x03.pipe_id +59");
_Static_assert(sizeof(xrisp_os4_rsp_partial_meta_done_t) == XRISP_OS4_RSP_PARTIAL_META_DONE_SIZE, "rsp 0x04 28B");
_Static_assert(offsetof(xrisp_os4_rsp_partial_meta_done_t, req_id) == 4u, "0x04.req_id +4");
_Static_assert(offsetof(xrisp_os4_rsp_partial_meta_done_t, hal_meta_iova) == 12u, "0x04.hal_meta +12");
_Static_assert(offsetof(xrisp_os4_rsp_partial_meta_done_t, fw_meta_iova) == 20u, "0x04.fw_meta +20");

_Static_assert(sizeof(xrisp_os4_flush_param_t) == XRISP_OS4_FLUSH_PARAM_SIZE, "flush 4B");
_Static_assert(sizeof(xrisp_os4_stream_off_param_t) == XRISP_OS4_STREAM_OFF_PARAM_SIZE, "stream_off 13B");
_Static_assert(sizeof(xrisp_os4_destroy_pipe_param_t) == XRISP_OS4_DESTROY_PIPE_PARAM_SIZE, "destroy_pipe 5B");
_Static_assert(sizeof(xrisp_os4_close_param_t) == XRISP_OS4_CLOSE_PARAM_SIZE, "close 1B");

_Static_assert(sizeof(xrisp_os4_meta_subdesc_t) == XRISP_OS4_META_SUBDESC_SIZE, "meta subdesc 20B");
_Static_assert(sizeof(xrisp_os4_meta_slot_t) == XRISP_OS4_META_SLOT_STRIDE, "meta slot 104B");
_Static_assert(sizeof(xrisp_os4_meta_root_t) == XRISP_OS4_META_ROOT_SIZE, "meta root 832B");
_Static_assert(4u * sizeof(xrisp_os4_meta_slot_t) == XRISP_OS4_META_SLOT4_OFF, "slot4 at +0x1a0");
_Static_assert(4u * sizeof(xrisp_os4_meta_slot_t) + offsetof(xrisp_os4_meta_slot_t, entries)
                   == XRISP_OS4_META_SLOT4_ENTRY0_IOVA_OFF,
               "slot4.entry[0].data_iova at +0x1a4");
_Static_assert(5u * sizeof(xrisp_os4_meta_slot_t) == XRISP_OS4_META_SLOT5_OFF, "slot5 at +0x208");
_Static_assert(5u * sizeof(xrisp_os4_meta_slot_t) + offsetof(xrisp_os4_meta_slot_t, entries)
                   == XRISP_OS4_META_SLOT5_ENTRY0_IOVA_OFF,
               "slot5.entry[0].data_iova at +0x20c (NOT +0x214)");
_Static_assert(XRISP_OS4_META_SLOT0_SIZE + XRISP_OS4_META_SLOT1_SIZE + XRISP_OS4_META_SLOT2_SIZE
                   + XRISP_OS4_META_SLOT3_SIZE + XRISP_OS4_META_SLOT4_SIZE + XRISP_OS4_META_SLOT5_SIZE
                   + XRISP_OS4_META_SLOT6_SIZE + XRISP_OS4_META_SLOT7_SIZE
                   == XRISP_OS4_META_TOTAL_DATA_BYTES,
               "8 meta slot sizes sum == 102943 B");
_Static_assert(XRISP_OS4_META_TAG20_SLOT4_OFF + XRISP_OS4_META_TAG20_SIZE <= XRISP_OS4_META_SLOT4_SIZE,
               "tag 0x20 inside slot 4");
_Static_assert(XRISP_OS4_META_TAG20_CROP_OFF + 16u <= XRISP_OS4_META_TAG20_SIZE,
               "tag 0x20 crop window inside 204B block");
_Static_assert(XRISP_OS4_META_TAG32_SLOT5_OFF + XRISP_OS4_META_TAG32_SIZE == XRISP_OS4_META_TAG33_SLOT5_OFF,
               "tag 0x32 directly precedes tag 0x33 in slot 5");
_Static_assert(sizeof(xrisp_os4_meta_ppl_sensor_info_t) == XRISP_OS4_META_TAG33_SIZE, "tag 0x33 33B");
_Static_assert(offsetof(xrisp_os4_meta_ppl_sensor_info_t, cur_sensor_id) == 9u, "tag33.cur_id +9");
_Static_assert(offsetof(xrisp_os4_meta_ppl_sensor_info_t, master_sensor_id) == 13u, "tag33.master_id +13");
_Static_assert(offsetof(xrisp_os4_meta_ppl_sensor_info_t, slave_sensor_id) == 17u, "tag33.slave_id +17");
_Static_assert(offsetof(xrisp_os4_meta_ppl_sensor_info_t, cur_sensor_mode) == 21u, "tag33.cur_mode +21");
_Static_assert(offsetof(xrisp_os4_meta_ppl_sensor_info_t, master_sensor_mode) == 25u, "tag33.master_mode +25");
_Static_assert(offsetof(xrisp_os4_meta_ppl_sensor_info_t, slave_sensor_mode) == 29u, "tag33.slave_mode +29");
_Static_assert(XRISP_OS4_META_TAG33_SLOT5_OFF + XRISP_OS4_META_TAG33_SIZE <= XRISP_OS4_META_SLOT5_SIZE,
               "tag 0x33 inside slot 5");
_Static_assert(XRISP_OS4_META_TAG36_SLOT5_OFF + XRISP_OS4_META_TAG36_SIZE <= XRISP_OS4_META_SLOT5_SIZE,
               "tag 0x36 inside slot 5");
_Static_assert(sizeof(xrisp_os4_meta_snapshot_info_t) == XRISP_OS4_META_TAG38_SIZE, "tag 0x38 9B");
_Static_assert(offsetof(xrisp_os4_meta_snapshot_info_t, is_burst) == 1u, "tag38.is_burst +1");
_Static_assert(offsetof(xrisp_os4_meta_snapshot_info_t, is_start) == 5u, "tag38.is_start +5");
_Static_assert(XRISP_OS4_META_TAG38_SLOT5_OFF + XRISP_OS4_META_TAG38_SIZE <= XRISP_OS4_META_SLOT5_SIZE,
               "tag 0x38 inside slot 5");
_Static_assert(XRISP_OS4_META_TAG40_SLOT5_OFF + XRISP_OS4_META_TAG40_SIZE == XRISP_OS4_META_SLOT5_SIZE,
               "tag 0x40 terminates slot 5 at 8384 B");
_Static_assert(XRISP_STEP9_DEFAULT_STRIDE * XRISP_STEP9_DEFAULT_HEIGHT == XRISP_STEP9_DEFAULT_RAW10_BYTES,
               "s5kjn1 mode[7] packed 3200*1920 == 6144000 (0x5dc000)");
_Static_assert((XRISP_STEP9_DEFAULT_RAW10_BYTES & 4095u) == 0u
                   && XRISP_STEP9_DEFAULT_RAW10_BYTES / 4096u == 1500u,
               "s5kjn1 mode[7] packed RAW10 == 1500 x 4 KiB pages");
_Static_assert((XRISP_STEP9_DEFAULT_STRIDE % XRISP_STEP9_AXI_BEAT_BYTES) == 0u,
               "s5kjn1 mode[7] packed stride 16B AXI beat aligned");
_Static_assert(XRISP_STEP9_DEFAULT_UNPACKED_STRIDE * XRISP_STEP9_DEFAULT_HEIGHT
                   == XRISP_STEP9_DEFAULT_UNPACKED_BYTES,
               "s5kjn1 mode[7] plain16 5120*1920 == 9830400 (0x960000)");
_Static_assert((XRISP_STEP9_DEFAULT_UNPACKED_BYTES & 4095u) == 0u
                   && XRISP_STEP9_DEFAULT_UNPACKED_BYTES / 4096u == 2400u,
               "s5kjn1 mode[7] plain16 RAW10 == 2400 x 4 KiB pages");
_Static_assert((XRISP_STEP9_DEFAULT_UNPACKED_STRIDE % XRISP_STEP9_AXI_BEAT_BYTES) == 0u,
               "s5kjn1 mode[7] plain16 stride 16B AXI beat aligned");
_Static_assert(0x30u + XRISP_SMSLOT_ACTUATOR * 4u == 0x30u, "slot[0] Actuator header offset");
_Static_assert(0x30u + XRISP_SMSLOT_FLASH * 4u == 0x38u, "slot[2] Flash header offset");
_Static_assert(0x30u + XRISP_SMSLOT_APERTURE * 4u == 0x48u, "slot[6] Aperture header offset");
#endif

/* Step 9 RAM-copy isolation: zero slot[0](VCM), slot[1](EEPROM), slot[2](Flash), slot[3](OIS), slot[6](Aperture). */
XRISP_CDI_API int xrisp_sensormodule_apply_raw_isolated(uint8_t *buf_copy, size_t file_size);
XRISP_CDI_API int xrisp_sensormodule_apply_raw_isolated_ex(uint8_t *buf_copy, size_t file_size,
                                                           bool keep_eeprom, bool keep_ois);
/* Optional mode[7] Bayer CFA read (s7 + 0x223cc + 0x440 == 1 GRBG on s5kjn1). */
XRISP_CDI_API int xrisp_sensormodule_read_s5kjn1_mode7_cfa(const uint8_t *buf, size_t file_size,
                                                           uint32_t *out_cfa);
/* Dynamic slot[7] mode table parser for all 4 dijun sensors (cam 0/1/2/3). */
XRISP_CDI_API int xrisp_sensormodule_get_mode_count(const uint8_t *buf, size_t file_size,
                                                    uint32_t *out_count);
XRISP_CDI_API int xrisp_sensormodule_parse_mode(const uint8_t *buf, size_t file_size,
                                                uint32_t mode_idx,
                                                xrisp_sensormodule_mode_info_t *out_mode);
XRISP_CDI_API int xrisp_sensormodule_list_modes(const uint8_t *buf, size_t file_size,
                                                xrisp_sensormodule_mode_info_t *out_modes,
                                                size_t cap, uint32_t *out_count);
/* Verified 4-camera (cam 0/1/2/3) RAW10/DNG profile lookup. */
XRISP_CDI_API const xrisp_camera_raw10_profile_t *xrisp_camera_get_raw10_profile(uint8_t cam_id);
XRISP_CDI_API const xrisp_camera_raw10_profile_t *xrisp_camera_raw10_profile_table(size_t *out_count);

/* Step 9 tuning binary format validation, anti-swap classification, and R82 IOVA trigger relocation. */
XRISP_CDI_API int xrisp_tuning_validate_default_bin(const uint8_t *buf, size_t len,
                                                    xrisp_tuning_info_t *out_info);
XRISP_CDI_API int xrisp_tuning_validate_sensor_bin(const uint8_t *buf, size_t len,
                                                   xrisp_tuning_info_t *out_info);
XRISP_CDI_API uint8_t xrisp_tuning_classify_bin(const uint8_t *buf, size_t len);
XRISP_CDI_API const xrisp_tuning_fw_trigger_desc_t *xrisp_tuning_fw_trigger_table(size_t *out_count);
XRISP_CDI_API const xrisp_tuning_fw_trigger_desc_t *xrisp_tuning_find_fw_trigger(const char *mod_name);
XRISP_CDI_API int xrisp_tuning_relocate_fw_triggers(uint8_t *buf, size_t len,
                                                    uint64_t base_iova,
                                                    uint8_t expected_kind,
                                                    xrisp_tuning_reloc_stats_t *out_stats);
XRISP_CDI_API int xrisp_tuning_verify_fw_triggers_ro(const uint8_t *buf, size_t len,
                                                     uint64_t base_iova,
                                                     uint8_t expected_kind,
                                                     xrisp_tuning_reloc_stats_t *out_stats);

/* Step 9 mode/port safety validation, AXI 16B beat stride, pixel<->byte stride, and 46 MiB MPU budget. */
XRISP_CDI_API int xrisp_step9_validate_mode_and_port(uint8_t cam_id, int32_t sensor_mode,
                                                     uint32_t hal_fmt, uint8_t hal_node_id,
                                                     uint16_t hal_port_id);
XRISP_CDI_API int xrisp_raw_axi_stride(uint32_t width, uint8_t raw_bits, bool packed,
                                       size_t *out_stride);
XRISP_CDI_API int xrisp_os4_raw_pixels_to_byte_stride(uint32_t hal_fmt, uint32_t pixel_stride,
                                                      size_t *out_byte_stride);
XRISP_CDI_API int xrisp_os4_raw_byte_stride_to_pixels(uint32_t hal_fmt, uint32_t width,
                                                      uint32_t byte_stride,
                                                      uint32_t *out_pixel_stride);
XRISP_CDI_API int xrisp_step9_mpu_region_bytes(size_t sm_len,
                                               size_t default_tuning_len,
                                               size_t sensor_tuning_len,
                                               uint32_t reserved_buf_size,
                                               uint64_t *out_total);
XRISP_CDI_API int xrisp_step9_plan_mpu_regions(size_t sm_len,
                                               uint32_t eeprom_read_alloc_bytes,
                                               size_t ois_fw_alloc_bytes,
                                               size_t default_tuning_len,
                                               size_t sensor_tuning_len,
                                               xrisp_step9_mpu_plan_t *out_plan);

/* OS4 Step 9 sub-buffer builders (serialized safely byte-by-byte). */
XRISP_CDI_API int xrisp_os4_build_mss_buf(uint64_t mss_iova, uint32_t sensor_count,
                                          uint8_t *out_buf, size_t out_cap);
XRISP_CDI_API int xrisp_os4_build_mss_buf_for_cam(uint64_t mss_iova, uint8_t cam_id,
                                                  uint8_t *out_buf, size_t out_cap);
XRISP_CDI_API int xrisp_os4_validate_link_desc(const xrisp_os4_link_desc_t *link,
                                               uint32_t hal_fmt);
XRISP_CDI_API int xrisp_os4_build_raw_links(bool with_ae_link,
                                            uint8_t *out_buf, size_t out_cap,
                                            uint8_t *out_count, size_t *out_bytes);
XRISP_CDI_API int xrisp_os4_build_port_desc(uint32_t hal_fmt, uint32_t width, uint32_t height,
                                            uint32_t plane_stride, uint32_t slice_height,
                                            uint8_t node_id, uint16_t port_id,
                                            uint8_t *out_buf, size_t out_cap);
XRISP_CDI_API int xrisp_os4_build_cam_buffer(uint64_t raw_iova, uint32_t hal_fmt,
                                             uint32_t width, uint32_t height,
                                             uint32_t plane_stride, uint32_t slice_height,
                                             uint8_t node_id, uint16_t port_id,
                                             uint8_t *out_buf, size_t out_cap);
XRISP_CDI_API int xrisp_os4_build_pipe_setting(uint32_t use_case, uint32_t sub_mode,
                                               uint8_t realtime_en, uint8_t batch_buf_nr,
                                               uint8_t *out_buf, size_t out_cap,
                                               size_t *out_len);
XRISP_CDI_API int xrisp_os4_build_pipe_setting_ex(uint32_t use_case, uint32_t sub_mode,
                                                  int32_t sensor_mode,
                                                  uint8_t realtime_en, uint8_t batch_buf_nr,
                                                  uint8_t *out_buf, size_t out_cap,
                                                  size_t *out_len);
XRISP_CDI_API void xrisp_os4_fill_default_fw_meta_section_index(
    uint8_t out_sect[XRISP_OS4_FW_META_SECT_LEN]);
XRISP_CDI_API int xrisp_os4_parse_port_desc(const uint8_t *buf, size_t len,
                                            xrisp_os4_port_desc_t *out_desc);
XRISP_CDI_API bool xrisp_os4_inter_buf_needs_mpu(const xrisp_os4_port_desc_t *desc);
XRISP_CDI_API int xrisp_os4_pack_inter_cam_buffer(
    uint64_t buf_iova, uint32_t alloc_size,
    const uint8_t raw_port_desc[XRISP_OS4_PORT_DESC_SIZE],
    uint8_t *out_buf, size_t out_cap);
XRISP_CDI_API const uint32_t *xrisp_os4_meta_slot_sizes(size_t *out_count);
XRISP_CDI_API int xrisp_os4_meta_slot_offset(uint32_t slot_idx, size_t *out_off);
XRISP_CDI_API int xrisp_os4_build_meta_slab_ex(uint64_t slab_iova,
                                               bool populate_hal_tags,
                                               uint64_t req_id,
                                               int32_t sensor_id,
                                               int32_t sensor_mode,
                                               uint8_t capture_intent,
                                               uint32_t active_width,
                                               uint32_t active_height,
                                               int32_t fps_min,
                                               int32_t fps_max,
                                               uint8_t *out_buf, size_t out_cap,
                                               size_t *out_len);
XRISP_CDI_API int xrisp_os4_build_meta_slab(uint64_t slab_iova,
                                            bool populate_hal_tags,
                                            int32_t sensor_id,
                                            int32_t sensor_mode,
                                            uint8_t capture_intent,
                                            uint8_t *out_buf, size_t out_cap,
                                            size_t *out_len);
XRISP_CDI_API int xrisp_os4_verify_mode_consistency(const xrisp_ppm_ap_msg_t *req_msg,
                                                    const uint8_t *hal_meta_slab,
                                                    size_t hal_meta_len,
                                                    uint64_t hal_meta_base_iova);

/* OS4 Step 9 TOPIC_PPM message builders & response parsers. */
XRISP_CDI_API int xrisp_ppm_build_open_os4(uint64_t msg_id,
                                           const xrisp_os4_open_param_t *cfg,
                                           xrisp_ppm_ap_msg_t *out_msg);
XRISP_CDI_API int xrisp_ppm_build_init_os4(uint64_t msg_id,
                                           const xrisp_os4_init_slot_t *slot_cfg,
                                           xrisp_ppm_ap_msg_t *out_msg);
XRISP_CDI_API int xrisp_ppm_build_init_os4_ex(uint64_t msg_id,
                                              const xrisp_os4_init_slot_t *slot_cfg,
                                              uint32_t eeprom_bus_type,
                                              uint32_t eeprom_start_addr,
                                              xrisp_ppm_ap_msg_t *out_msg);
XRISP_CDI_API int xrisp_ppm_build_create_pipe_os4(uint64_t msg_id,
                                                  const xrisp_os4_create_pipe_param_t *cfg,
                                                  xrisp_ppm_ap_msg_t *out_msg);
XRISP_CDI_API int xrisp_ppm_parse_rsp_create_pipe_os4(const xrisp_ppm_isp_msg_t *msg,
                                                      xrisp_os4_rsp_create_pipe_t *out_rsp);
XRISP_CDI_API int xrisp_ppm_build_stream_on_os4(uint64_t msg_id,
                                                const xrisp_os4_stream_on_param_t *cfg,
                                                xrisp_ppm_ap_msg_t *out_msg);
XRISP_CDI_API int xrisp_ppm_build_request_os4(uint64_t msg_id,
                                              const xrisp_os4_request_param_t *cfg,
                                              xrisp_ppm_ap_msg_t *out_msg);
XRISP_CDI_API int xrisp_ppm_parse_rsp_request_done_os4(const xrisp_ppm_isp_msg_t *msg,
                                                       xrisp_os4_rsp_request_done_t *out_rsp);
XRISP_CDI_API int xrisp_ppm_parse_rsp_partial_meta_done_os4(const xrisp_ppm_isp_msg_t *msg,
                                                            xrisp_os4_rsp_partial_meta_done_t *out_rsp);
XRISP_CDI_API int xrisp_ppm_build_flush_os4(uint64_t msg_id, uint32_t pipe_id,
                                            xrisp_ppm_ap_msg_t *out_msg);
XRISP_CDI_API int xrisp_ppm_build_stream_off_os4(uint64_t msg_id, uint32_t pipe_id,
                                                 uint8_t flag, xrisp_ppm_ap_msg_t *out_msg);
XRISP_CDI_API int xrisp_ppm_build_destroy_pipe_os4(uint64_t msg_id, uint32_t pipe_id,
                                                   uint8_t opt_flag, xrisp_ppm_ap_msg_t *out_msg);
XRISP_CDI_API int xrisp_ppm_build_close_os4(uint64_t msg_id, xrisp_ppm_ap_msg_t *out_msg);

#ifdef __cplusplus
}
#endif

#endif /* XRISP_CDI_PROTO_H */
