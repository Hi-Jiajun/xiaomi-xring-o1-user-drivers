/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xrisp_cdi_proto.c - TOPIC_PPM (0x02) 26-opcode wire protocol codec,
 * table-free IEEE CRC32, XCDI virtual-device framing, and sensormodule parser.
 */
#include "xrisp_cdi_proto.h"
#include "xrisp_cdi_bypass.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const xrisp_ppm_opcode_desc_t g_ppm_opcodes[XRISP_PPM_OPCODE_TOTAL] = {
    /* 11 AP -> ISP opcodes (verified against OS4 librcam_cdi.so @ 0x2435c..0x244f8) */
    { XRISP_OP_PROBE,        XRISP_PPM_DIR_AP_TO_ISP, 1u, XRISP_RSP_PROBE,        "ISP_PROBE" },
    { XRISP_OP_OPEN,         XRISP_PPM_DIR_AP_TO_ISP, 1u, XRISP_RSP_OPEN,         "ISP_OPEN" },
    { XRISP_OP_INIT,         XRISP_PPM_DIR_AP_TO_ISP, 1u, XRISP_RSP_INIT,         "ISP_INIT" },
    { XRISP_OP_CREATE_PIPE,  XRISP_PPM_DIR_AP_TO_ISP, 1u, XRISP_RSP_CREATE_PIPE,  "ISP_CREATE_PIPE" },
    { XRISP_OP_STREAM_ON,    XRISP_PPM_DIR_AP_TO_ISP, 1u, XRISP_RSP_STREAM_ON,    "ISP_STREAM_ON" },
    { XRISP_OP_REQUEST,      XRISP_PPM_DIR_AP_TO_ISP, 1u, XRISP_RSP_REQUEST_DONE, "ISP_REQUEST" },
    { XRISP_OP_FLUSH,        XRISP_PPM_DIR_AP_TO_ISP, 1u, XRISP_RSP_FLUSH,        "ISP_FLUSH" },
    { XRISP_OP_STREAM_OFF,   XRISP_PPM_DIR_AP_TO_ISP, 1u, XRISP_RSP_STREAM_OFF,   "ISP_STREAM_OFF" },
    { XRISP_OP_DESTROY_PIPE, XRISP_PPM_DIR_AP_TO_ISP, 1u, XRISP_RSP_DESTROY_PIPE, "ISP_DESTROY_PIPE" },
    { XRISP_OP_CLOSE,        XRISP_PPM_DIR_AP_TO_ISP, 1u, XRISP_RSP_CLOSE,        "ISP_CLOSE" },
    { XRISP_OP_FAST_MESSAGE, XRISP_PPM_DIR_AP_TO_ISP, 0u, XRISP_RSP_FAST_MESSAGE, "ISP_FAST_MESSAGE" },

    /* 15 ISP -> AP opcodes (verified against OS4 librcam_cdi.so @ 0x23e68..0x24158) */
    { XRISP_RSP_REQUEST_BUFF_DONE,         XRISP_PPM_DIR_ISP_TO_AP, 0u, XRISP_OP_REQUEST,      "ISP_RESPONSE_REQUEST_BUFF_DONE" },
    { XRISP_RSP_REQUEST_META_DONE,         XRISP_PPM_DIR_ISP_TO_AP, 0u, XRISP_OP_REQUEST,      "ISP_RESPONSE_REQUEST_META_DONE" },
    { XRISP_RSP_REQUEST_DONE,              XRISP_PPM_DIR_ISP_TO_AP, 0u, XRISP_OP_REQUEST,      "ISP_RESPONSE_REQUEST_DONE" },
    { XRISP_RSP_REQUEST_PARTIAL_META_DONE, XRISP_PPM_DIR_ISP_TO_AP, 0u, XRISP_OP_REQUEST,      "ISP_RESPONSE_REQUEST_PARTIAL_META_DONE" },
    { XRISP_RSP_PROBE,                     XRISP_PPM_DIR_ISP_TO_AP, 0u, XRISP_OP_PROBE,        "ISP_RESPONSE_PROBE" },
    { XRISP_RSP_OPEN,                      XRISP_PPM_DIR_ISP_TO_AP, 0u, XRISP_OP_OPEN,         "ISP_RESPONSE_OPEN" },
    { XRISP_RSP_INIT,                      XRISP_PPM_DIR_ISP_TO_AP, 0u, XRISP_OP_INIT,         "ISP_RESPONSE_INIT" },
    { XRISP_RSP_CREATE_PIPE,               XRISP_PPM_DIR_ISP_TO_AP, 0u, XRISP_OP_CREATE_PIPE,  "ISP_RESPONSE_CREATE_PIPE" },
    { XRISP_RSP_STREAM_ON,                 XRISP_PPM_DIR_ISP_TO_AP, 0u, XRISP_OP_STREAM_ON,    "ISP_RESPONSE_STREAM_ON" },
    { XRISP_RSP_FLUSH,                     XRISP_PPM_DIR_ISP_TO_AP, 0u, XRISP_OP_FLUSH,        "ISP_RESPONSE_FLUSH" },
    { XRISP_RSP_STREAM_OFF,                XRISP_PPM_DIR_ISP_TO_AP, 0u, XRISP_OP_STREAM_OFF,   "ISP_RESPONSE_STREAM_OFF" },
    { XRISP_RSP_DESTROY_PIPE,              XRISP_PPM_DIR_ISP_TO_AP, 0u, XRISP_OP_DESTROY_PIPE, "ISP_RESPONSE_DESTROY_PIPE" },
    { XRISP_RSP_CLOSE,                     XRISP_PPM_DIR_ISP_TO_AP, 0u, XRISP_OP_CLOSE,        "ISP_RESPONSE_CLOSE" },
    { XRISP_RSP_FAST_MESSAGE,              XRISP_PPM_DIR_ISP_TO_AP, 0u, XRISP_OP_FAST_MESSAGE, "ISP_RESPONSE_FAST_MESSAGE" },
    { XRISP_NTF_FAST_MESSAGE,              XRISP_PPM_DIR_ISP_TO_AP, 0u, 0u,                    "ISP_NOTIFY_FAST_MESSAGE" }
};

static const char *const g_sensormod_slot_names[XRISP_SENSORMOD_SLOT_COUNT] = {
    "Actuator",
    "EEPROM",
    "Flash",
    "OIS",
    "PDAF",
    "Module",
    "Aperture",
    "SensorI2C"
};

/* Known dijun 4-camera capability matrix (only ovx9100 wide supports 14-bit RAW). */
static const xrisp_sensor_cap_t g_sensor_caps[4] = {
    { 0u, 14u, 1u, 1u, "wide",       "ovx9100", "ak7323" },
    { 1u, 10u, 0u, 0u, "ultra_wide", "s5kjn1",  "none" },
    { 2u, 10u, 0u, 1u, "tele_5x",    "imx858",  "bu24619/sem1217s" },
    { 3u, 10u, 0u, 0u, "front",      "ov32b",   "none" }
};

/*
 * Verified OS4.0.5.0 4-camera RAW10/DNG profile table:
 *  - Mode geometry/CFA/bounds parsed from odm:/etc/camera/com.xring.sensormodule.*.bin
 *    (InitDynamicSensorData end_diff == 0 across all 6 OS4 sensormodules).
 *  - Nominal 10-bit black level 64 verified from OS4 com.xring.tuned.*.bin ISP_PedCorr
 *    leaf pedestal (4096 in 16-bit internal precision => 4096 >> 6 == 64 in 10-bit).
 *  - cam 1 (s5kjn1 mode[7]) is real-silicon verified (#451 5/5); cam 0/2/3 RAW10
 *    capture paths are pending Recovery silicon verification.
 */
static const xrisp_camera_raw10_profile_t g_camera_raw10_profiles[4] = {
    {
        0u, XRISP_BAYER_RGGB, 24u, 0u, 19, 2880u, 2160u,
        64u, 1023u, 16384u, 16384u, 0u, 0u, { 0u, 0u, 0u },
        "ovx9100", "XRING-O1 CAM0 ovx9100 RAW10", "XRING-O1 CAM0 ovx9100 RAW14",
        "XRING-O1 CAM0 ovx9100 RAW16"
    },
    {
        1u, XRISP_BAYER_GRBG, 11u, 0u, 7, 2560u, 1920u,
        64u, 1023u, 16384u, 16384u, 0u, 1u, { 0u, 0u, 0u },
        "s5kjn1", "XRING-O1 RAW10", "XRING-O1 RAW14", "XRING-O1 RAW16"
    },
    {
        2u, XRISP_BAYER_GRBG, 14u, 1u, 12, 1920u, 1080u,
        64u, 1023u, 16384u, 16384u, XRISP_OIS_SEM1217S_FW_BYTES, 0u, { 0u, 0u, 0u },
        "imx858", "XRING-O1 CAM2 imx858 RAW10", "XRING-O1 CAM2 imx858 RAW14",
        "XRING-O1 CAM2 imx858 RAW16"
    },
    {
        3u, XRISP_BAYER_BGGR, 6u, 0u, 1, 3264u, 2448u,
        64u, 1023u, 8128u, 8192u, 0u, 0u, { 0u, 0u, 0u },
        "ov32b", "XRING-O1 CAM3 ov32b RAW10", "XRING-O1 CAM3 ov32b RAW14",
        "XRING-O1 CAM3 ov32b RAW16"
    }
};

static bool is_valid_vdev_kind(uint16_t kind)
{
    switch (kind) {
    case XRISP_VDEV_KIND_PPM_AP_TO_ISP:
    case XRISP_VDEV_KIND_PPM_ISP_TO_AP:
    case XRISP_VDEV_KIND_BYPASS_SLAB:
    case XRISP_VDEV_KIND_BYPASS_ACK:
    case XRISP_VDEV_KIND_RAW_FETCH_REQ:
    case XRISP_VDEV_KIND_RAW_FETCH_DATA:
    case XRISP_VDEV_KIND_ERROR:
        return true;
    default:
        return false;
    }
}

uint32_t xrisp_crc32(const uint8_t *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFFu;
    size_t i;

    if (!data && len > 0u)
        return 0u;

    for (i = 0u; i < len; ++i) {
        uint32_t bit;
        crc ^= (uint32_t)data[i];
        for (bit = 0u; bit < 8u; ++bit) {
            uint32_t mask = 0u - (crc & 1u);
            crc = (crc >> 1u) ^ (0xEDB88320u & mask);
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

uint16_t xrisp_get_le16(const uint8_t *p)
{
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8u));
}

uint32_t xrisp_get_le32(const uint8_t *p)
{
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8u)
         | ((uint32_t)p[2] << 16u)
         | ((uint32_t)p[3] << 24u);
}

uint64_t xrisp_get_le64(const uint8_t *p)
{
    return (uint64_t)xrisp_get_le32(p)
         | ((uint64_t)xrisp_get_le32(p + 4u) << 32u);
}

void xrisp_put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
}

void xrisp_put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
    p[2] = (uint8_t)((v >> 16u) & 0xFFu);
    p[3] = (uint8_t)((v >> 24u) & 0xFFu);
}

void xrisp_put_le64(uint8_t *p, uint64_t v)
{
    xrisp_put_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
    xrisp_put_le32(p + 4u, (uint32_t)((v >> 32u) & 0xFFFFFFFFu));
}

bool xrisp_ppm_is_valid_ap_opcode(uint32_t opcode)
{
    return opcode >= XRISP_OP_PROBE && opcode <= XRISP_OP_FAST_MESSAGE;
}

bool xrisp_ppm_is_valid_isp_opcode(uint32_t opcode)
{
    if (opcode >= XRISP_RSP_REQUEST_BUFF_DONE && opcode <= XRISP_RSP_REQUEST_PARTIAL_META_DONE)
        return true;
    if (opcode >= XRISP_RSP_PROBE && opcode <= XRISP_RSP_FAST_MESSAGE)
        return true;
    return opcode == XRISP_NTF_FAST_MESSAGE;
}

const char *xrisp_ppm_ap_opcode_name(uint32_t opcode)
{
    size_t i;
    for (i = 0u; i < XRISP_PPM_OPCODE_AP_COUNT; ++i) {
        if (g_ppm_opcodes[i].opcode == opcode)
            return g_ppm_opcodes[i].name;
    }
    return "ISP_UNKNOWN_AP_OPCODE";
}

const char *xrisp_ppm_isp_opcode_name(uint32_t opcode)
{
    size_t i;
    for (i = XRISP_PPM_OPCODE_AP_COUNT; i < XRISP_PPM_OPCODE_TOTAL; ++i) {
        if (g_ppm_opcodes[i].opcode == opcode)
            return g_ppm_opcodes[i].name;
    }
    return "ISP_UNKNOWN_ISP_OPCODE";
}

uint32_t xrisp_ppm_expected_rsp_opcode(uint32_t ap_opcode)
{
    size_t i;
    for (i = 0u; i < XRISP_PPM_OPCODE_AP_COUNT; ++i) {
        if (g_ppm_opcodes[i].opcode == ap_opcode)
            return g_ppm_opcodes[i].paired_opcode;
    }
    return 0u;
}

const xrisp_ppm_opcode_desc_t *xrisp_ppm_opcode_table(size_t *out_count)
{
    if (out_count)
        *out_count = XRISP_PPM_OPCODE_TOTAL;
    return g_ppm_opcodes;
}

bool xrisp_ppm_uses_mailbox(size_t wire_len)
{
    return wire_len > 0u && wire_len < XRISP_MBOX_BUF_MAXLEN;
}

int xrisp_ppm_encode_ap(const xrisp_ppm_ap_msg_t *msg,
                        xrisp_ppm_wire_mode_t mode,
                        uint8_t *out_buf, size_t out_cap,
                        size_t *out_len)
{
    size_t wire_len;

    if (!msg || !out_buf || !out_len)
        return -EINVAL;
    if (!xrisp_ppm_is_valid_ap_opcode(msg->opcode))
        return -EINVAL;
    if (msg->msg_id == 0u || msg->msg_id > XRISP_PPM_SYNC_MSG_ID_MAX)
        return -EINVAL;
    if (msg->payload_len > XRISP_PPM_AP_PAYLOAD_MAX)
        return -EMSGSIZE;

    if (mode == XRISP_PPM_WIRE_COMPACT)
        wire_len = XRISP_PPM_HDR_SIZE + (size_t)msg->payload_len;
    else if (mode == XRISP_PPM_WIRE_FIXED)
        wire_len = XRISP_PPM_AP_WIRE_SIZE;
    else
        return -EINVAL;

    if (out_cap < wire_len)
        return -ENOSPC;

    xrisp_put_le64(out_buf, msg->msg_id);
    xrisp_put_le32(out_buf + 8u, msg->opcode);
    if (msg->payload_len > 0u)
        memcpy(out_buf + XRISP_PPM_HDR_SIZE, msg->payload, msg->payload_len);
    if (wire_len > XRISP_PPM_HDR_SIZE + (size_t)msg->payload_len) {
        size_t used = XRISP_PPM_HDR_SIZE + (size_t)msg->payload_len;
        memset(out_buf + used, 0, wire_len - used);
    }

    *out_len = wire_len;
    return 0;
}

int xrisp_ppm_decode_ap(const uint8_t *buf, size_t len, xrisp_ppm_ap_msg_t *out_msg)
{
    uint64_t msg_id;
    uint32_t opcode;
    size_t pay_len;

    if (!buf || !out_msg)
        return -EINVAL;
    if (len < XRISP_PPM_HDR_SIZE)
        return -EBADMSG;
    if (len > XRISP_PPM_AP_WIRE_SIZE)
        return -EMSGSIZE;

    msg_id = xrisp_get_le64(buf);
    opcode = xrisp_get_le32(buf + 8u);
    if (!xrisp_ppm_is_valid_ap_opcode(opcode))
        return -EPROTO;
    if (msg_id == 0u || msg_id > XRISP_PPM_SYNC_MSG_ID_MAX)
        return -EPROTO;

    pay_len = len - XRISP_PPM_HDR_SIZE;
    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->msg_id = msg_id;
    out_msg->opcode = opcode;
    out_msg->payload_len = (uint16_t)pay_len;
    if (pay_len > 0u)
        memcpy(out_msg->payload, buf + XRISP_PPM_HDR_SIZE, pay_len);
    return 0;
}

int xrisp_ppm_encode_isp(const xrisp_ppm_isp_msg_t *msg,
                         xrisp_ppm_wire_mode_t mode,
                         uint8_t *out_buf, size_t out_cap,
                         size_t *out_len)
{
    size_t wire_len;

    if (!msg || !out_buf || !out_len)
        return -EINVAL;
    if (!xrisp_ppm_is_valid_isp_opcode(msg->opcode))
        return -EINVAL;
    if (msg->opcode == XRISP_NTF_FAST_MESSAGE) {
        if ((msg->msg_id & XRISP_PPM_NOTIFY_MSG_ID) == 0u)
            return -EINVAL;
    } else {
        if (msg->msg_id == 0u || msg->msg_id > XRISP_PPM_SYNC_MSG_ID_MAX)
            return -EINVAL;
    }
    if (msg->payload_len > XRISP_PPM_ISP_PAYLOAD_MAX)
        return -EMSGSIZE;

    if (mode == XRISP_PPM_WIRE_COMPACT)
        wire_len = XRISP_PPM_HDR_SIZE + (size_t)msg->payload_len;
    else if (mode == XRISP_PPM_WIRE_FIXED)
        wire_len = XRISP_PPM_ISP_WIRE_SIZE;
    else
        return -EINVAL;

    if (out_cap < wire_len)
        return -ENOSPC;

    xrisp_put_le64(out_buf, msg->msg_id);
    xrisp_put_le32(out_buf + 8u, msg->opcode);
    if (msg->payload_len > 0u)
        memcpy(out_buf + XRISP_PPM_HDR_SIZE, msg->payload, msg->payload_len);
    if (wire_len > XRISP_PPM_HDR_SIZE + (size_t)msg->payload_len) {
        size_t used = XRISP_PPM_HDR_SIZE + (size_t)msg->payload_len;
        memset(out_buf + used, 0, wire_len - used);
    }

    *out_len = wire_len;
    return 0;
}

int xrisp_ppm_decode_isp(const uint8_t *buf, size_t len, xrisp_ppm_isp_msg_t *out_msg)
{
    uint64_t msg_id;
    uint32_t opcode;
    size_t pay_len;

    if (!buf || !out_msg)
        return -EINVAL;
    if (len < XRISP_PPM_HDR_SIZE)
        return -EBADMSG;
    if (len > XRISP_PPM_ISP_WIRE_SIZE)
        return -EMSGSIZE;

    msg_id = xrisp_get_le64(buf);
    opcode = xrisp_get_le32(buf + 8u);
    if (!xrisp_ppm_is_valid_isp_opcode(opcode))
        return -EPROTO;
    if (opcode == XRISP_NTF_FAST_MESSAGE) {
        if ((msg_id & XRISP_PPM_NOTIFY_MSG_ID) == 0u)
            return -EPROTO;
    } else {
        if (msg_id == 0u || msg_id > XRISP_PPM_SYNC_MSG_ID_MAX)
            return -EPROTO;
    }

    pay_len = len - XRISP_PPM_HDR_SIZE;
    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->msg_id = msg_id;
    out_msg->opcode = opcode;
    out_msg->payload_len = (uint16_t)pay_len;
    if (pay_len > 0u)
        memcpy(out_msg->payload, buf + XRISP_PPM_HDR_SIZE, pay_len);
    return 0;
}

int xrisp_ppm_build_pipe_op(uint64_t msg_id, uint32_t ap_opcode,
                            uint8_t pipe_or_cam_id,
                            const uint8_t *extra, size_t extra_len,
                            xrisp_ppm_ap_msg_t *out_msg)
{
    if (!out_msg)
        return -EINVAL;
    if (msg_id == 0u || msg_id > XRISP_PPM_SYNC_MSG_ID_MAX)
        return -EINVAL;
    if (!xrisp_ppm_is_valid_ap_opcode(ap_opcode) || ap_opcode == XRISP_OP_FAST_MESSAGE)
        return -EINVAL;
    if (!extra && extra_len > 0u)
        return -EINVAL;
    if (extra_len > XRISP_PPM_AP_PAYLOAD_MAX - 1u)
        return -EMSGSIZE;

    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->msg_id = msg_id;
    out_msg->opcode = ap_opcode;
    out_msg->payload[0] = pipe_or_cam_id;
    if (extra_len > 0u)
        memcpy(out_msg->payload + 1u, extra, extra_len);
    out_msg->payload_len = (uint16_t)(1u + extra_len);
    return 0;
}

static bool validate_ascii_fuse_id(const char fuse_id[XRISP_PPM_PROBE_FUSE_ID_LEN])
{
    size_t i;
    bool seen_nul = false;

    for (i = 0u; i < XRISP_PPM_PROBE_FUSE_ID_LEN; ++i) {
        unsigned char c = (unsigned char)fuse_id[i];
        if (c == 0u) {
            seen_nul = true;
            break;
        }
        if (c < 0x20u || c > 0x7eu)
            return false;
    }
    return seen_nul;
}

static bool validate_iova_pair(uint64_t addr, uint32_t size, bool required, uint32_t min_size)
{
    if (required) {
        if (addr == 0u || size < min_size)
            return false;
    } else {
        if ((addr == 0u) != (size == 0u))
            return false;
        if (addr == 0u)
            return true;
        if (size < min_size)
            return false;
    }
    if (addr > UINT64_MAX - (uint64_t)size)
        return false;
    return true;
}

int xrisp_eeprom_validate_read_wire(uint32_t wire_read_size,
                                    uint32_t alloc_read_size,
                                    uint32_t bus_type,
                                    uint32_t start_addr,
                                    uint32_t capacity_bytes)
{
    uint64_t limit = (uint64_t)XRISP_EEPROM_ADDR16_SPACE_BYTES;

    if (wire_read_size == 0u)
        return -EINVAL;
    if ((wire_read_size & (XRISP_FW_BUF_WIRE_ALIGN_BYTES - 1u)) != 0u)
        return -EINVAL;
    if (wire_read_size > XRISP_EEPROM_READ_MAX_BYTES)
        return -EFBIG;
    if (alloc_read_size < wire_read_size
        || (alloc_read_size & (XRISP_FW_BUF_ALLOC_ALIGN_BYTES - 1u)) != 0u)
        return -EINVAL;
    if (alloc_read_size > XRISP_EEPROM_READ_MAX_BYTES)
        return -EFBIG;
    if (bus_type > XRISP_BUS_TYPE_I3C)
        return -EINVAL;
    /*
     * DW I3C ispv5_i3c_master_i2c_xfers (@ 0x80044a78/90) packs length into
     * uint16_t; >= 0x10000 truncates to 0 and triggers axidma rejection.
     */
    if (bus_type == XRISP_BUS_TYPE_I3C && wire_read_size > XRISP_EEPROM_I3C_MAX_WIRE_BYTES)
        return -EOVERFLOW;
    /*
     * isp_firmware eeprom_probe (@ 0x80081938) hardcodes addr_type = 2 (16-bit
     * EEPROM register address), so never allow wrapping past 0x10000 or chip cap.
     */
    if (capacity_bytes != 0u && (uint64_t)capacity_bytes < limit)
        limit = (uint64_t)capacity_bytes;
    if ((uint64_t)start_addr >= limit)
        return -EOVERFLOW;
    if ((uint64_t)wire_read_size > limit - (uint64_t)start_addr)
        return -EOVERFLOW;
    return 0;
}

int xrisp_eeprom_calc_read_sizes(uint32_t raw_bytes,
                                 uint32_t bus_type,
                                 uint32_t start_addr,
                                 uint32_t capacity_bytes,
                                 uint32_t *out_wire_bytes,
                                 uint32_t *out_alloc_bytes)
{
    uint64_t w64;
    uint64_t a64;
    int rc;

    if (out_wire_bytes)
        *out_wire_bytes = 0u;
    if (out_alloc_bytes)
        *out_alloc_bytes = 0u;
    if (raw_bytes == 0u)
        return -EINVAL;
    if (raw_bytes > XRISP_EEPROM_READ_MAX_BYTES)
        return -EFBIG;

    w64 = ((uint64_t)raw_bytes + (uint64_t)(XRISP_FW_BUF_WIRE_ALIGN_BYTES - 1u))
          & ~(uint64_t)(XRISP_FW_BUF_WIRE_ALIGN_BYTES - 1u);
    a64 = (w64 + (uint64_t)(XRISP_FW_BUF_ALLOC_ALIGN_BYTES - 1u))
          & ~(uint64_t)(XRISP_FW_BUF_ALLOC_ALIGN_BYTES - 1u);
    rc = xrisp_eeprom_validate_read_wire((uint32_t)w64, (uint32_t)a64,
                                         bus_type, start_addr, capacity_bytes);
    if (rc != 0)
        return rc;
    if (out_wire_bytes)
        *out_wire_bytes = (uint32_t)w64;
    if (out_alloc_bytes)
        *out_alloc_bytes = (uint32_t)a64;
    return 0;
}

int xrisp_ois_fw_calc_sizes(size_t fw_len,
                            const xrisp_sensormodule_meta_t *meta,
                            uint32_t *out_wire_bytes,
                            uint32_t *out_alloc_bytes)
{
    uint64_t w64;
    uint64_t a64;

    if (out_wire_bytes)
        *out_wire_bytes = 0u;
    if (out_alloc_bytes)
        *out_alloc_bytes = 0u;
    if (fw_len == 0u)
        return -EINVAL;
    if (fw_len > (size_t)XRISP_OIS_FW_MAX_BYTES)
        return -EFBIG;
    if (meta != NULL) {
        size_t expected = (size_t)meta->ois_expected_fw_bytes;
        if (meta->has_ois == 0u || meta->ois_mode == 1u
            || (meta->ois_fw_required == 0u && meta->ois_fw_flag == 0u))
            return -EINVAL;
        if (meta->ois_is_sem1217s != 0u) {
            if (expected != 0u && expected != (size_t)XRISP_OIS_SEM1217S_FW_BYTES)
                return -EINVAL;
            expected = (size_t)XRISP_OIS_SEM1217S_FW_BYTES;
        }
        if (expected != 0u && fw_len != expected)
            return -EBADMSG;
    }

    w64 = ((uint64_t)fw_len + (uint64_t)(XRISP_FW_BUF_WIRE_ALIGN_BYTES - 1u))
          & ~(uint64_t)(XRISP_FW_BUF_WIRE_ALIGN_BYTES - 1u);
    a64 = (w64 + (uint64_t)(XRISP_FW_BUF_ALLOC_ALIGN_BYTES - 1u))
          & ~(uint64_t)(XRISP_FW_BUF_ALLOC_ALIGN_BYTES - 1u);
    if (a64 > (uint64_t)XRISP_OIS_FW_MAX_BYTES)
        return -EFBIG;
    if (out_wire_bytes)
        *out_wire_bytes = (uint32_t)w64;
    if (out_alloc_bytes)
        *out_alloc_bytes = (uint32_t)a64;
    return 0;
}

static bool iova_ranges_overlap(uint64_t a_addr, uint32_t a_size,
                                uint64_t b_addr, uint32_t b_size)
{
    uint64_t a_end;
    uint64_t b_end;
    if (a_addr == 0u || a_size == 0u || b_addr == 0u || b_size == 0u)
        return false;
    if (a_addr > UINT64_MAX - (uint64_t)a_size || b_addr > UINT64_MAX - (uint64_t)b_size)
        return true;
    a_end = a_addr + (uint64_t)a_size;
    b_end = b_addr + (uint64_t)b_size;
    return (a_addr < b_end) && (b_addr < a_end);
}

static int validate_probe_cfg_rc(const xrisp_ppm_probe_cfg_t *cfg,
                                 bool have_bus_info,
                                 uint32_t eeprom_bus_type,
                                 uint32_t eeprom_start_addr)
{
    if (cfg->cam_id >= XRISP_ISP_CAMERA_NUM)
        return -EINVAL;
    if (have_bus_info && eeprom_bus_type > XRISP_BUS_TYPE_I3C)
        return -EINVAL;
    if (!validate_ascii_fuse_id(cfg->fuse_id))
        return -EINVAL;
    if (!validate_iova_pair(cfg->sensor_bin_addr, cfg->sensor_bin_size,
                            true, XRISP_SENSORMOD_HDR_SIZE))
        return -EINVAL;
    if (!validate_iova_pair(cfg->eeprom_write_addr, cfg->eeprom_write_size, false, 1u))
        return -EINVAL;
    if (!validate_iova_pair(cfg->eeprom_read_addr, cfg->eeprom_read_size, false, 1u))
        return -EINVAL;
    if ((cfg->eeprom_read_addr != 0u) != (cfg->eeprom_write_addr != 0u))
        return -EINVAL;
    if (cfg->eeprom_write_size != 0u) {
        if ((cfg->eeprom_write_size & (XRISP_FW_BUF_WIRE_ALIGN_BYTES - 1u)) != 0u)
            return -EINVAL;
        if (cfg->eeprom_write_size < XRISP_EEPROM_WRITE_WIRE_BYTES)
            return -EINVAL;
        if (cfg->eeprom_write_size > XRISP_EEPROM_WRITE_ALLOC_BYTES)
            return -EOVERFLOW;
    }
    if (cfg->eeprom_read_size != 0u) {
        uint64_t alloc64;
        if ((cfg->eeprom_read_size & (XRISP_FW_BUF_WIRE_ALIGN_BYTES - 1u)) != 0u)
            return -EINVAL;
        if (cfg->eeprom_read_size > XRISP_EEPROM_READ_MAX_BYTES)
            return -EFBIG;
        alloc64 = ((uint64_t)cfg->eeprom_read_size + (uint64_t)(XRISP_FW_BUF_ALLOC_ALIGN_BYTES - 1u))
                  & ~(uint64_t)(XRISP_FW_BUF_ALLOC_ALIGN_BYTES - 1u);
        if (have_bus_info) {
            int erc = xrisp_eeprom_validate_read_wire(cfg->eeprom_read_size,
                                                      (uint32_t)alloc64,
                                                      eeprom_bus_type,
                                                      eeprom_start_addr,
                                                      0u);
            if (erc != 0)
                return erc;
        } else {
            /* Without bus context, fail-closed for 16-bit DW I3C length registers. */
            if (cfg->eeprom_read_size > XRISP_EEPROM_I3C_MAX_WIRE_BYTES)
                return -EOVERFLOW;
        }
    }
    if (!validate_iova_pair(cfg->ois_fw_addr, cfg->ois_fw_size, false, 1u))
        return -EINVAL;
    if (cfg->ois_fw_size != 0u) {
        if ((cfg->ois_fw_size & (XRISP_FW_BUF_WIRE_ALIGN_BYTES - 1u)) != 0u)
            return -EINVAL;
        if (cfg->ois_fw_size > XRISP_OIS_FW_MAX_BYTES)
            return -EFBIG;
    }
    /* Reject overlapping IOVA buffers so FW memset(eeprom_write, 0, 0x1c418) cannot corrupt peers. */
    if (iova_ranges_overlap(cfg->sensor_bin_addr, cfg->sensor_bin_size,
                            cfg->eeprom_write_addr, cfg->eeprom_write_size)
        || iova_ranges_overlap(cfg->sensor_bin_addr, cfg->sensor_bin_size,
                               cfg->eeprom_read_addr, cfg->eeprom_read_size)
        || iova_ranges_overlap(cfg->sensor_bin_addr, cfg->sensor_bin_size,
                               cfg->ois_fw_addr, cfg->ois_fw_size)
        || iova_ranges_overlap(cfg->eeprom_write_addr, cfg->eeprom_write_size,
                               cfg->eeprom_read_addr, cfg->eeprom_read_size)
        || iova_ranges_overlap(cfg->eeprom_write_addr, cfg->eeprom_write_size,
                               cfg->ois_fw_addr, cfg->ois_fw_size)
        || iova_ranges_overlap(cfg->eeprom_read_addr, cfg->eeprom_read_size,
                               cfg->ois_fw_addr, cfg->ois_fw_size))
        return -EINVAL;
    return 0;
}

static int build_probe_common(uint64_t msg_id,
                              const xrisp_ppm_probe_cfg_t *cfg,
                              bool have_bus_info,
                              uint32_t eeprom_bus_type,
                              uint32_t eeprom_start_addr,
                              xrisp_ppm_ap_msg_t *out_msg)
{
    xrisp_ppm_probe_cfg_t norm;
    size_t flen;
    int rc;

    if (!cfg || !out_msg)
        return -EINVAL;
    if (msg_id == 0u || msg_id > XRISP_PPM_SYNC_MSG_ID_MAX)
        return -EINVAL;

    norm = *cfg;
    if (norm.fuse_id[0] == '\0') {
        memset(norm.fuse_id, 0, sizeof(norm.fuse_id));
        memcpy(norm.fuse_id, XRISP_PPM_PROBE_DEFAULT_FUSE_ID,
               sizeof(XRISP_PPM_PROBE_DEFAULT_FUSE_ID));
    }
    rc = validate_probe_cfg_rc(&norm, have_bus_info, eeprom_bus_type, eeprom_start_addr);
    if (rc != 0)
        return rc;

    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->msg_id = msg_id;
    out_msg->opcode = XRISP_OP_PROBE;
    /* Verified OS4 99B isp_ipc_probe_param layout (wire +0x0c..+0x6e). */
    out_msg->payload[0] = norm.cam_id;
    flen = strlen(norm.fuse_id);
    if (flen > 0u)
        memcpy(out_msg->payload + 1u, norm.fuse_id, flen);
    xrisp_put_le64(out_msg->payload + 0x33u, norm.eeprom_write_addr);
    xrisp_put_le32(out_msg->payload + 0x3bu, norm.eeprom_write_size);
    xrisp_put_le64(out_msg->payload + 0x3fu, norm.eeprom_read_addr);
    xrisp_put_le32(out_msg->payload + 0x47u, norm.eeprom_read_size);
    xrisp_put_le64(out_msg->payload + 0x4bu, norm.sensor_bin_addr);
    xrisp_put_le32(out_msg->payload + 0x53u, norm.sensor_bin_size);
    xrisp_put_le64(out_msg->payload + 0x57u, norm.ois_fw_addr);
    xrisp_put_le32(out_msg->payload + 0x5fu, norm.ois_fw_size);
    out_msg->payload_len = XRISP_PPM_PROBE_PARAM_SIZE;
    return 0;
}

int xrisp_ppm_build_probe(uint64_t msg_id,
                          const xrisp_ppm_probe_cfg_t *cfg,
                          xrisp_ppm_ap_msg_t *out_msg)
{
    return build_probe_common(msg_id, cfg, false, 0u, 0u, out_msg);
}

int xrisp_ppm_build_probe_ex(uint64_t msg_id,
                             const xrisp_ppm_probe_cfg_t *cfg,
                             uint32_t eeprom_bus_type,
                             uint32_t eeprom_start_addr,
                             xrisp_ppm_ap_msg_t *out_msg)
{
    return build_probe_common(msg_id, cfg, true, eeprom_bus_type, eeprom_start_addr, out_msg);
}

int xrisp_ppm_parse_probe(const xrisp_ppm_ap_msg_t *msg,
                          xrisp_ppm_probe_cfg_t *out_cfg)
{
    xrisp_ppm_probe_cfg_t c;

    if (!msg || !out_cfg)
        return -EINVAL;
    if (msg->opcode != XRISP_OP_PROBE)
        return -EPROTO;
    if (msg->payload_len > XRISP_PPM_AP_PAYLOAD_MAX)
        return -EMSGSIZE;
    if (msg->payload_len < XRISP_PPM_PROBE_PARAM_SIZE)
        return -EBADMSG;

    memset(&c, 0, sizeof(c));
    c.cam_id = msg->payload[0];
    memcpy(c.fuse_id, msg->payload + 1u, XRISP_PPM_PROBE_FUSE_ID_LEN);
    c.eeprom_write_addr = xrisp_get_le64(msg->payload + 0x33u);
    c.eeprom_write_size = xrisp_get_le32(msg->payload + 0x3bu);
    c.eeprom_read_addr = xrisp_get_le64(msg->payload + 0x3fu);
    c.eeprom_read_size = xrisp_get_le32(msg->payload + 0x47u);
    c.sensor_bin_addr = xrisp_get_le64(msg->payload + 0x4bu);
    c.sensor_bin_size = xrisp_get_le32(msg->payload + 0x53u);
    c.ois_fw_addr = xrisp_get_le64(msg->payload + 0x57u);
    c.ois_fw_size = xrisp_get_le32(msg->payload + 0x5fu);

    /* Wire frame omits bus_type; accept up to 0x10000 (I2C full 16-bit space). */
    if (validate_probe_cfg_rc(&c, true, XRISP_BUS_TYPE_I2C, 0u) != 0)
        return -EBADMSG;

    *out_cfg = c;
    return 0;
}

int xrisp_ppm_format_probe_result(uint32_t probe_mask, char *out_buf, size_t out_cap)
{
    static const struct {
        uint32_t    bit;
        const char *name;
    } k_bits[] = {
        { XRISP_PROBE_FAIL_CIS,      "CIS_FAIL" },
        { XRISP_PROBE_FAIL_OIS,      "OIS_FAIL" },
        { XRISP_PROBE_FAIL_EEPROM,   "EEPROM_FAIL" },
        { XRISP_PROBE_FAIL_ACTUATOR, "ACTUATOR_FAIL" },
        { XRISP_PROBE_FAIL_APERTURE, "APERTURE_FAIL" }
    };
    uint32_t rem = probe_mask;
    size_t pos = 0u;
    size_t i;
    int n;

    if (!out_buf || out_cap < 4u)
        return -EINVAL;
    out_buf[0] = '\0';

    if (probe_mask == XRISP_PROBE_RES_OK) {
        n = snprintf(out_buf, out_cap, "OK");
        return (n > 0 && (size_t)n < out_cap) ? 0 : -ENOSPC;
    }

    for (i = 0u; i < sizeof(k_bits) / sizeof(k_bits[0]); ++i) {
        if ((rem & k_bits[i].bit) != 0u) {
            n = snprintf(out_buf + pos, out_cap - pos, "%s%s",
                         (pos > 0u) ? "|" : "", k_bits[i].name);
            if (n < 0 || (size_t)n >= out_cap - pos)
                return -ENOSPC;
            pos += (size_t)n;
            rem &= ~k_bits[i].bit;
        }
    }
    if (rem != 0u) {
        n = snprintf(out_buf + pos, out_cap - pos, "%sUNKNOWN(0x%x)",
                     (pos > 0u) ? "|" : "", rem);
        if (n < 0 || (size_t)n >= out_cap - pos)
            return -ENOSPC;
    }
    return 0;
}

static bool validate_create_pipe_cfg(const xrisp_ppm_create_pipe_cfg_t *cfg)
{
    uint32_t min_stride;

    if (cfg->cam_id > XRISP_SENSOR_ID_MAX)
        return false;
    if (cfg->raw_bits != 14u && cfg->raw_bits != 10u)
        return false;
    if (cfg->bayer_order > XRISP_BAYER_BGGR)
        return false;
    if (cfg->width == 0u || cfg->height == 0u
        || cfg->width > XRISP_RAW_MAX_WIDTH || cfg->height > XRISP_RAW_MAX_HEIGHT)
        return false;
    if ((cfg->width % 4u) != 0u || (cfg->height % 2u) != 0u)
        return false;
    min_stride = (cfg->width / 4u) * ((cfg->raw_bits == 14u) ? 7u : 5u);
    if (cfg->stride_bytes < min_stride)
        return false;
    if (cfg->stride_bytes > XRISP_VDEV_MAX_PAYLOAD / cfg->height)
        return false;
    if (cfg->meta_iova == 0u || (cfg->meta_iova & 7u) != 0u
        || cfg->meta_size < XRISP_BYPASS_SLAB_SIZE)
        return false;
    if (cfg->meta_iova > UINT64_MAX - (uint64_t)cfg->meta_size)
        return false;
    if (cfg->bypass_mask == 0u || (cfg->bypass_mask & ~XRISP_BYPASS_ALL) != 0u)
        return false;
    return true;
}

static bool validate_request_cfg(const xrisp_ppm_request_cfg_t *cfg)
{
    if (cfg->cam_id > XRISP_SENSOR_ID_MAX)
        return false;
    if (cfg->raw_buf_iova == 0u || cfg->raw_buf_size == 0u)
        return false;
    if (cfg->raw_buf_iova > UINT64_MAX - (uint64_t)cfg->raw_buf_size)
        return false;
    if (cfg->meta_iova == 0u || (cfg->meta_iova & 7u) != 0u
        || cfg->meta_size < XRISP_BYPASS_SLAB_SIZE)
        return false;
    if (cfg->meta_iova > UINT64_MAX - (uint64_t)cfg->meta_size)
        return false;
    if (cfg->exposure_ns == 0u || cfg->exposure_ns > XRISP_BYPASS_MAX_EXPOSURE_NS)
        return false;
    if (cfg->iso < XRISP_BYPASS_MIN_ISO || cfg->iso > XRISP_BYPASS_MAX_ISO)
        return false;
    return true;
}

int xrisp_ppm_build_create_pipe(uint64_t msg_id,
                                const xrisp_ppm_create_pipe_cfg_t *cfg,
                                xrisp_ppm_ap_msg_t *out_msg)
{
    if (!cfg || !out_msg)
        return -EINVAL;
    if (msg_id == 0u || msg_id > XRISP_PPM_SYNC_MSG_ID_MAX)
        return -EINVAL;
    if (!validate_create_pipe_cfg(cfg))
        return -EINVAL;

    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->msg_id = msg_id;
    out_msg->opcode = XRISP_OP_CREATE_PIPE;
    out_msg->payload[0] = cfg->pipe_id;
    out_msg->payload[1] = cfg->cam_id;
    out_msg->payload[2] = cfg->raw_bits;
    out_msg->payload[3] = cfg->bayer_order;
    xrisp_put_le32(out_msg->payload + 4u, cfg->width);
    xrisp_put_le32(out_msg->payload + 8u, cfg->height);
    xrisp_put_le32(out_msg->payload + 12u, cfg->stride_bytes);
    xrisp_put_le32(out_msg->payload + 16u, cfg->bypass_mask);
    xrisp_put_le32(out_msg->payload + 20u, cfg->meta_size);
    /* Verified OS4 offset: wire +0x57 (87) => payload +75. */
    xrisp_put_le64(out_msg->payload + XRISP_PPM_CREATE_PIPE_META_PAY_OFF, cfg->meta_iova);
    out_msg->payload_len = XRISP_PPM_CREATE_PIPE_META_PAY_OFF + 8u; /* 83 bytes */
    return 0;
}

int xrisp_ppm_parse_create_pipe(const xrisp_ppm_ap_msg_t *msg,
                                xrisp_ppm_create_pipe_cfg_t *out_cfg)
{
    xrisp_ppm_create_pipe_cfg_t c;

    if (!msg || !out_cfg)
        return -EINVAL;
    if (msg->opcode != XRISP_OP_CREATE_PIPE)
        return -EPROTO;
    if (msg->payload_len > XRISP_PPM_AP_PAYLOAD_MAX)
        return -EMSGSIZE;
    if (msg->payload_len < XRISP_PPM_CREATE_PIPE_META_PAY_OFF + 8u)
        return -EBADMSG;

    memset(&c, 0, sizeof(c));
    c.pipe_id = msg->payload[0];
    c.cam_id = msg->payload[1];
    c.raw_bits = msg->payload[2];
    c.bayer_order = msg->payload[3];
    c.width = xrisp_get_le32(msg->payload + 4u);
    c.height = xrisp_get_le32(msg->payload + 8u);
    c.stride_bytes = xrisp_get_le32(msg->payload + 12u);
    c.bypass_mask = xrisp_get_le32(msg->payload + 16u);
    c.meta_size = xrisp_get_le32(msg->payload + 20u);
    c.meta_iova = xrisp_get_le64(msg->payload + XRISP_PPM_CREATE_PIPE_META_PAY_OFF);

    if (!validate_create_pipe_cfg(&c))
        return -EBADMSG;

    *out_cfg = c;
    return 0;
}

int xrisp_ppm_build_request(uint64_t msg_id,
                            const xrisp_ppm_request_cfg_t *cfg,
                            xrisp_ppm_ap_msg_t *out_msg)
{
    if (!cfg || !out_msg)
        return -EINVAL;
    if (msg_id == 0u || msg_id > XRISP_PPM_SYNC_MSG_ID_MAX)
        return -EINVAL;
    if (!validate_request_cfg(cfg))
        return -EINVAL;

    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->msg_id = msg_id;
    out_msg->opcode = XRISP_OP_REQUEST;
    out_msg->payload[0] = cfg->pipe_id;
    out_msg->payload[1] = cfg->cam_id;
    out_msg->payload[2] = cfg->flags;
    out_msg->payload[3] = 0u;
    xrisp_put_le64(out_msg->payload + 4u, cfg->frame_id);
    xrisp_put_le64(out_msg->payload + 12u, cfg->raw_buf_iova);
    xrisp_put_le32(out_msg->payload + 20u, cfg->raw_buf_size);
    xrisp_put_le64(out_msg->payload + 24u, cfg->meta_iova);
    xrisp_put_le32(out_msg->payload + 32u, cfg->meta_size);
    xrisp_put_le64(out_msg->payload + 36u, cfg->exposure_ns);
    xrisp_put_le32(out_msg->payload + 44u, cfg->iso);
    out_msg->payload_len = 48u;
    return 0;
}

int xrisp_ppm_parse_request(const xrisp_ppm_ap_msg_t *msg,
                            xrisp_ppm_request_cfg_t *out_cfg)
{
    xrisp_ppm_request_cfg_t c;

    if (!msg || !out_cfg)
        return -EINVAL;
    if (msg->opcode != XRISP_OP_REQUEST)
        return -EPROTO;
    if (msg->payload_len > XRISP_PPM_AP_PAYLOAD_MAX)
        return -EMSGSIZE;
    if (msg->payload_len < 48u)
        return -EBADMSG;

    memset(&c, 0, sizeof(c));
    c.pipe_id = msg->payload[0];
    c.cam_id = msg->payload[1];
    c.flags = msg->payload[2];
    c.reserved = msg->payload[3];
    c.frame_id = xrisp_get_le64(msg->payload + 4u);
    c.raw_buf_iova = xrisp_get_le64(msg->payload + 12u);
    c.raw_buf_size = xrisp_get_le32(msg->payload + 20u);
    c.meta_iova = xrisp_get_le64(msg->payload + 24u);
    c.meta_size = xrisp_get_le32(msg->payload + 32u);
    c.exposure_ns = xrisp_get_le64(msg->payload + 36u);
    c.iso = xrisp_get_le32(msg->payload + 44u);

    if (!validate_request_cfg(&c))
        return -EBADMSG;

    *out_cfg = c;
    return 0;
}

int xrisp_ppm_build_fast_msg(uint64_t msg_id, uint32_t fast_type,
                             const uint8_t *body, size_t body_len,
                             xrisp_ppm_ap_msg_t *out_msg)
{
    if (!out_msg)
        return -EINVAL;
    if (msg_id == 0u || msg_id > XRISP_PPM_SYNC_MSG_ID_MAX)
        return -EINVAL;
    if (!body && body_len > 0u)
        return -EINVAL;
    if (body_len > XRISP_PPM_AP_PAYLOAD_MAX - 4u)
        return -EMSGSIZE;

    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->msg_id = msg_id;
    out_msg->opcode = XRISP_OP_FAST_MESSAGE;
    /* Verified OS4 offset: u32 fast_msg_type at wire +0x0c (payload +0). */
    xrisp_put_le32(out_msg->payload, fast_type);
    if (body_len > 0u)
        memcpy(out_msg->payload + 4u, body, body_len);
    out_msg->payload_len = (uint16_t)(4u + body_len);
    return 0;
}

int xrisp_ppm_parse_fast_msg(const xrisp_ppm_ap_msg_t *msg,
                             uint32_t *out_fast_type,
                             const uint8_t **out_body,
                             size_t *out_body_len)
{
    if (!msg || !out_fast_type)
        return -EINVAL;
    if (msg->opcode != XRISP_OP_FAST_MESSAGE)
        return -EPROTO;
    if (msg->payload_len > XRISP_PPM_AP_PAYLOAD_MAX)
        return -EMSGSIZE;
    if (msg->payload_len < 4u)
        return -EBADMSG;

    *out_fast_type = xrisp_get_le32(msg->payload);
    if (out_body)
        *out_body = (msg->payload_len > 4u) ? (msg->payload + 4u) : NULL;
    if (out_body_len)
        *out_body_len = (size_t)(msg->payload_len - 4u);
    return 0;
}

int xrisp_ppm_build_shutter_notify(const xrisp_ppm_shutter_notify_t *ntf,
                                   xrisp_ppm_isp_msg_t *out_msg)
{
    if (!ntf || !out_msg)
        return -EINVAL;
    if (ntf->notify_type != XRISP_FAST_NTF_SENSOR_SHUTTER)
        return -EINVAL;

    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->msg_id = XRISP_PPM_NOTIFY_MSG_ID;
    out_msg->opcode = XRISP_NTF_FAST_MESSAGE;
    /* Verified wire offsets: +0x0c type=0x8001, +0x10 cam_id, +0x19 frame_id. */
    xrisp_put_le32(out_msg->payload + 0u, ntf->notify_type);
    out_msg->payload[4] = ntf->cam_id;
    xrisp_put_le64(out_msg->payload + 5u, ntf->timestamp_ns);
    xrisp_put_le64(out_msg->payload + 13u, ntf->frame_id);
    out_msg->payload_len = 24u;
    return 0;
}

int xrisp_ppm_parse_shutter_notify(const xrisp_ppm_isp_msg_t *msg,
                                   xrisp_ppm_shutter_notify_t *out_ntf)
{
    uint32_t ntype;

    if (!msg || !out_ntf)
        return -EINVAL;
    if (msg->opcode != XRISP_NTF_FAST_MESSAGE
        || (msg->msg_id & XRISP_PPM_NOTIFY_MSG_ID) == 0u)
        return -EPROTO;
    if (msg->payload_len > XRISP_PPM_ISP_PAYLOAD_MAX)
        return -EMSGSIZE;
    if (msg->payload_len < 21u)
        return -EBADMSG;

    ntype = xrisp_get_le32(msg->payload + 0u);
    if (ntype != XRISP_FAST_NTF_SENSOR_SHUTTER)
        return -EPROTO;

    out_ntf->notify_type = ntype;
    out_ntf->cam_id = msg->payload[4];
    out_ntf->timestamp_ns = xrisp_get_le64(msg->payload + 5u);
    out_ntf->frame_id = xrisp_get_le64(msg->payload + 13u);
    return 0;
}

int xrisp_ppm_isp_get_status(const xrisp_ppm_isp_msg_t *msg, uint32_t *out_status)
{
    if (!msg || !out_status)
        return -EINVAL;
    if (!xrisp_ppm_is_valid_isp_opcode(msg->opcode) || msg->opcode == XRISP_NTF_FAST_MESSAGE)
        return -EPROTO;
    if (msg->payload_len > XRISP_PPM_ISP_PAYLOAD_MAX)
        return -EMSGSIZE;
    if (msg->payload_len < 4u)
        return -EBADMSG;
    *out_status = xrisp_get_le32(msg->payload);
    return 0;
}

int xrisp_vdev_encode_hdr(uint16_t kind, uint32_t seq,
                          const uint8_t *payload, uint32_t payload_len,
                          uint8_t out_hdr[XRISP_VDEV_HDR_SIZE])
{
    uint32_t crc;

    if (!out_hdr)
        return -EINVAL;
    if (!is_valid_vdev_kind(kind))
        return -EINVAL;
    if (payload_len > XRISP_VDEV_MAX_PAYLOAD)
        return -EMSGSIZE;
    if (!payload && payload_len > 0u)
        return -EINVAL;

    crc = xrisp_crc32(payload, payload_len);
    xrisp_put_le32(out_hdr + 0u, XRISP_VDEV_MAGIC);
    xrisp_put_le16(out_hdr + 4u, XRISP_VDEV_VERSION);
    xrisp_put_le16(out_hdr + 6u, kind);
    xrisp_put_le32(out_hdr + 8u, seq);
    xrisp_put_le32(out_hdr + 12u, payload_len);
    xrisp_put_le32(out_hdr + 16u, crc);
    return 0;
}

int xrisp_vdev_decode_hdr(const uint8_t hdr_bytes[XRISP_VDEV_HDR_SIZE],
                          xrisp_vdev_hdr_t *out_hdr)
{
    xrisp_vdev_hdr_t h;

    if (!hdr_bytes || !out_hdr)
        return -EINVAL;

    h.magic = xrisp_get_le32(hdr_bytes + 0u);
    h.version = xrisp_get_le16(hdr_bytes + 4u);
    h.kind = xrisp_get_le16(hdr_bytes + 6u);
    h.seq = xrisp_get_le32(hdr_bytes + 8u);
    h.payload_len = xrisp_get_le32(hdr_bytes + 12u);
    h.payload_crc32 = xrisp_get_le32(hdr_bytes + 16u);

    if (h.magic != XRISP_VDEV_MAGIC)
        return -EBADMSG;
    if (h.version != XRISP_VDEV_VERSION)
        return -EPROTONOSUPPORT;
    if (!is_valid_vdev_kind(h.kind))
        return -EPROTO;
    if (h.payload_len > XRISP_VDEV_MAX_PAYLOAD)
        return -EMSGSIZE;

    *out_hdr = h;
    return 0;
}

int xrisp_vdev_verify_payload(const xrisp_vdev_hdr_t *hdr,
                              const uint8_t *payload, size_t payload_len)
{
    if (!hdr)
        return -EINVAL;
    if (payload_len != (size_t)hdr->payload_len)
        return -EBADMSG;
    if (!payload && payload_len > 0u)
        return -EINVAL;
    if (xrisp_crc32(payload, payload_len) != hdr->payload_crc32)
        return -EBADMSG;
    return 0;
}

int xrisp_sensormodule_parse_hdr(const uint8_t *buf, size_t file_size,
                                 xrisp_sensormodule_hdr_t *out_hdr)
{
    const size_t magic_len = sizeof(XRISP_SENSORMOD_MAGIC) - 1u;
    xrisp_sensormodule_hdr_t h;
    size_t i;

    if (!buf || !out_hdr)
        return -EINVAL;
    if (file_size < XRISP_SENSORMOD_HDR_SIZE)
        return -EBADMSG;

    if (memcmp(buf, XRISP_SENSORMOD_MAGIC, magic_len) != 0)
        return -EBADMSG;
    for (i = magic_len; i < XRISP_SENSORMOD_MAGIC_SIZE; ++i) {
        if (buf[i] != 0u)
            return -EBADMSG;
    }

    memset(&h, 0, sizeof(h));
    memcpy(h.magic, buf, XRISP_SENSORMOD_MAGIC_SIZE);
    for (i = 0u; i < 4u; ++i)
        h.meta[i] = xrisp_get_le32(buf + 0x20u + i * 4u);

    for (i = 0u; i < XRISP_SENSORMOD_SLOT_COUNT; ++i) {
        uint32_t off = xrisp_get_le32(buf + 0x30u + i * 4u);
        if (off != 0u) {
            size_t j;
            if (off < XRISP_SENSORMOD_HDR_SIZE || (size_t)off >= file_size)
                return -ERANGE;
            for (j = 0u; j < i; ++j) {
                if (h.slot_offsets[j] == off)
                    return -EBADMSG;
            }
            h.present_mask |= (1u << i);
        }
        h.slot_offsets[i] = off;
    }

    *out_hdr = h;
    return 0;
}

const char *xrisp_sensormodule_slot_name(uint32_t slot_idx)
{
    if (slot_idx >= XRISP_SENSORMOD_SLOT_COUNT)
        return "Unknown";
    return g_sensormod_slot_names[slot_idx];
}

int xrisp_sensormodule_build_cleanroom_probe(uint8_t cam_id,
                                             uint8_t *out_buf, size_t out_cap,
                                             size_t *out_len)
{
    static const char k_name[] = "cleanroom_probe";
    uint8_t *s7;

    if (cam_id >= XRISP_ISP_CAMERA_NUM || !out_buf)
        return -EINVAL;
    if (out_cap < XRISP_SENSORMOD_CLEANROOM_SIZE)
        return -ENOSPC;

    memset(out_buf, 0, XRISP_SENSORMOD_CLEANROOM_SIZE);

    /*
     * 80B sensormodule header:
     *   - slot[5] (Module) = 0x50 (non-zero so FW 0x800742a4 clears OIS/EEPROM/Actuator/Aperture)
     *   - slot[7] (SensorI2C) = 0x100 (256B-aligned; only CIS subdev runs)
     */
    memcpy(out_buf, XRISP_SENSORMOD_MAGIC, sizeof(XRISP_SENSORMOD_MAGIC) - 1u);
    xrisp_put_le32(out_buf + 0x20u, 1u);
    xrisp_put_le32(out_buf + 0x2cu, 5u);
    xrisp_put_le32(out_buf + 0x30u + XRISP_SMSLOT_MODULE * 4u, 0x0050u);
    xrisp_put_le32(out_buf + 0x30u + XRISP_SMSLOT_SENSOR_I2C * 4u, 0x0100u);
    xrisp_put_le32(out_buf + 0x0050u + XRISP_SENSORMOD_S5_CAM_ID_OFF, (uint32_t)cam_id);

    /*
     * Independent SensorI2C structural descriptor (zero vendor tuning bytes):
     *   - Satisfies FW 0x80076724 in-place relocation offsets safely within 0xB000 B
     *   - Sets cci->type = 0 (I2C), freq_mode = 0 (100 kHz), bus_id = 0 (/dev/i2c0)
     *   - Sets init_reg_count = 0 (p1+4) and chip_id reg_addr_len/reg_data_len = 0
     *     so FW issues ZERO physical I2C bus reads/writes and frees heap + closes cci
     *   - Sets expected_chip_id = 0xDEAD (!= 0) so FW honestly returns CIS_FAIL (0x1)
     */
    s7 = out_buf + 0x0100u;
    memcpy(s7 + 0x000cu, k_name, sizeof(k_name));
    xrisp_put_le32(s7 + 0x005cu, 0x20u);       /* slave_addr << 1 (unused when addr_len==0) */
    xrisp_put_le32(s7 + 0x006cu, 0x0000DEADu); /* non-zero expected chip_id sentinel */
    s7[0x0070u] = 0u;                          /* reg_addr_len = 0 => zero I2C transaction */
    xrisp_put_le32(s7 + 0x0074u, 0u);          /* reg_data_len = 0 => zero I2C transaction */
    xrisp_put_le32(s7 + 0x008cu, 0u);          /* I2C_STANDARD_MODE (100 kHz) */
    xrisp_put_le32(s7 + 0x0090u, 0u);          /* BusType_I2C (<= BusType_I3C) */
    xrisp_put_le32(s7 + 0x0094u, 0u);          /* bus_id = 0 (/dev/i2c0) */

    /* FW 0x80076724 relocation chain (all pointers inside [s7, s7 + 0xAF00)). */
    xrisp_put_le32(s7 + XRISP_SENSORMOD_I2C_RELOC_OFF1_POS, 0x8000u); /* off1 -> p1 = s7+0x8000 */
    xrisp_put_le32(s7 + 0x8004u, 0u);                                 /* p1+4: init_reg_count = 0 */
    xrisp_put_le32(s7 + 0x82d8u, 0u);                                 /* p1+728: cnt = 0 */
    xrisp_put_le32(s7 + 0x82dcu, 0x8400u);                            /* p1+732: off2 -> s7+0x8400 */
    xrisp_put_le32(s7 + 0x8400u, 0x8500u);                            /* off3 -> p2 = s7+0x8500 */
    xrisp_put_le32(s7 + 0x8508u, 0x8600u);                            /* p2+8: off4 -> p3 = s7+0x8600 */
    xrisp_put_le32(s7 + 0x99a4u, 0x9b00u);                            /* p3+5028: off5 -> s7+0x9b00 */

    if (out_len)
        *out_len = XRISP_SENSORMOD_CLEANROOM_SIZE;
    return 0;
}

int xrisp_sensormodule_validate_probe_buf(const uint8_t *buf, size_t file_size)
{
    xrisp_sensormodule_hdr_t hdr;
    const uint8_t *s7;
    size_t s7_off;
    size_t s7_len;
    uint32_t off1, cnt, off2, off3, off4, off5;
    uint32_t freq_mode, bus_type;
    uint64_t off3_pos;
    int rc;

    if (file_size > (size_t)XRISP_CBM_REGION_64MB_SIZE - 4096u)
        return -EFBIG;

    rc = xrisp_sensormodule_parse_hdr(buf, file_size, &hdr);
    if (rc != 0)
        return rc;

    /* FW 0x800742a4 requires Module slot != 0 to gate absent subdevs cleanly. */
    if (hdr.slot_offsets[XRISP_SMSLOT_MODULE] == 0u)
        return -EBADMSG;
    /* FW eeprom_probe @ 0x8008114c..0x8008192c reads bus_type/freq_mode and 36B mem_map[0]. */
    if (hdr.slot_offsets[XRISP_SMSLOT_EEPROM] != 0u) {
        size_t s1_off = (size_t)hdr.slot_offsets[XRISP_SMSLOT_EEPROM];
        uint32_t s1_freq, s1_bus, s1_addr_type, s1_mm_cnt;
        if (s1_off >= file_size
            || file_size - s1_off < (size_t)XRISP_SENSORMOD_S1_EEPROM_SIZE_OFF + 4u)
            return -ERANGE;
        s1_mm_cnt = xrisp_get_le32(buf + s1_off + XRISP_SENSORMOD_S1_MEM_MAP_CNT_OFF);
        if (s1_mm_cnt != 0u
            && file_size - s1_off < (size_t)XRISP_SENSORMOD_S1_MEM_MAP0_END_OFF)
            return -ERANGE;
        s1_addr_type = xrisp_get_le32(buf + s1_off + XRISP_SENSORMOD_S1_ADDR_TYPE_OFF);
        s1_freq = xrisp_get_le32(buf + s1_off + XRISP_SENSORMOD_S1_FREQ_MODE_OFF);
        s1_bus = xrisp_get_le32(buf + s1_off + XRISP_SENSORMOD_S1_BUS_TYPE_OFF);
        if (s1_addr_type != 0u && s1_addr_type != 2u)
            return -EBADMSG;
        if (s1_bus > XRISP_BUS_TYPE_I3C)
            return -EBADMSG;
        if (s1_freq != 0u && s1_freq != 1u && s1_freq != 3u)
            return -EBADMSG;
    }
    /* FW 0x800742ec..0x800742f4 reads u32 at OIS slot + 80; FW 0x800843f4/466c checks CCI & name. */
    if (hdr.slot_offsets[XRISP_SMSLOT_OIS] != 0u) {
        size_t s3_off = (size_t)hdr.slot_offsets[XRISP_SMSLOT_OIS];
        if (s3_off >= file_size || file_size - s3_off < 84u)
            return -ERANGE;
        if (file_size - s3_off >= (size_t)XRISP_SENSORMOD_S3_OIS_FW_FLAG_OFF + 4u) {
            const uint8_t *s3 = buf + s3_off;
            uint32_t s3_mode = xrisp_get_le32(s3 + XRISP_SENSORMOD_S3_OIS_MODE_OFF);
            uint32_t s3_fw_flag = xrisp_get_le32(s3 + XRISP_SENSORMOD_S3_OIS_FW_FLAG_OFF);
            if (s3_mode != 1u && s3_fw_flag != 0u) {
                uint32_t s3_freq = xrisp_get_le32(s3 + XRISP_SENSORMOD_S3_FREQ_MODE_OFF);
                uint32_t s3_bus = xrisp_get_le32(s3 + XRISP_SENSORMOD_S3_BUS_TYPE_OFF);
                if (s3_bus > XRISP_BUS_TYPE_I3C)
                    return -EBADMSG;
                if (s3_freq != 0u && s3_freq != 1u && s3_freq != 3u)
                    return -EBADMSG;
                if (memchr(s3 + XRISP_SENSORMOD_S3_NAME_OFF, '\0', XRISP_SENSORMOD_S3_NAME_LEN) == NULL)
                    return -EBADMSG;
            }
        }
    }
    /* FW cis_probe @ 0x8007cbfc unconditionally dereferences SensorI2C slot. */
    s7_off = (size_t)hdr.slot_offsets[XRISP_SMSLOT_SENSOR_I2C];
    if (s7_off == 0u || s7_off >= file_size)
        return -EBADMSG;

    s7 = buf + s7_off;
    s7_len = file_size - s7_off;
    if (s7_len < (size_t)XRISP_SENSORMOD_I2C_RELOC_OFF1_POS + 4u)
        return -ERANGE;

    /* Validate cci_create / cci_get_freq_by_type firmware ASSERT preconditions. */
    freq_mode = xrisp_get_le32(s7 + 0x008cu);
    bus_type = xrisp_get_le32(s7 + 0x0090u);
    if (bus_type > 1u)
        return -EBADMSG;
    if (freq_mode != 0u && freq_mode != 1u && freq_mode != 3u)
        return -EBADMSG;

    /* Replay every read/write offset in FW 0x80076724 to prevent R82 OOB access. */
    off1 = xrisp_get_le32(s7 + XRISP_SENSORMOD_I2C_RELOC_OFF1_POS);
    if ((size_t)off1 > s7_len || s7_len - (size_t)off1 < 744u)
        return -ERANGE;

    cnt = xrisp_get_le32(s7 + (size_t)off1 + 728u);
    off2 = xrisp_get_le32(s7 + (size_t)off1 + 732u);
    if ((size_t)off2 > s7_len)
        return -ERANGE;

    off3_pos = (uint64_t)cnt * 36ULL + (uint64_t)off2;
    if (off3_pos > (uint64_t)s7_len || (uint64_t)s7_len - off3_pos < 4ULL)
        return -ERANGE;

    off3 = xrisp_get_le32(s7 + (size_t)off3_pos);
    if ((size_t)off3 > s7_len || s7_len - (size_t)off3 < 20u)
        return -ERANGE;

    off4 = xrisp_get_le32(s7 + (size_t)off3 + 8u);
    if ((size_t)off4 > s7_len || s7_len - (size_t)off4 < 5040u)
        return -ERANGE;

    off5 = xrisp_get_le32(s7 + (size_t)off4 + 5028u);
    if ((size_t)off5 > s7_len)
        return -ERANGE;

    return 0;
}

static const char *const g_power_seq_type_names[XRISP_SENSOR_POWER_MAX_STEPS] = {
    "DVDD",
    "AVDD",
    "BOB1",
    "AF",
    "OIS",
    "CAMIO",
    "BOB2",
    "CLK_VDD",
    "RESET",
    "MCLK",
    "STANDBY",
    "VAF_PWDM",
    "APERT",
    "CUSTOM_GPIO1",
    "CUSTOM_GPIO2"
};

const char *xrisp_power_seq_type_name(uint32_t seq_type)
{
    if (seq_type >= XRISP_SENSOR_POWER_MAX_STEPS)
        return "UNKNOWN";
    return g_power_seq_type_names[seq_type];
}

int xrisp_power_seq_validate(const xrisp_power_seq_t *seq)
{
    uint32_t i;
    uint32_t total_ms = 0u;
    size_t exact_bytes;

    if (!seq)
        return -EINVAL;
    if (seq->count < 1u || seq->count > XRISP_SENSOR_POWER_MAX_STEPS)
        return -ERANGE;

    exact_bytes = sizeof(xrisp_abi_sensor_power_ctrl_t)
                + (size_t)seq->count * sizeof(xrisp_abi_sensor_power_setting_t);
    if (exact_bytes > XRISP_POWER_SET_SIZE_MAX)
        return -ERANGE;
    if (seq->ioctl_bytes != 0u && (size_t)seq->ioctl_bytes != exact_bytes)
        return -EINVAL;

    for (i = 0u; i < seq->count; ++i) {
        const xrisp_power_seq_entry_t *e = &seq->entries[i];
        if (e->seq_type >= XRISP_SENSOR_POWER_MAX_STEPS)
            return -EINVAL;
        if (e->delay_ms > XRISP_SENSOR_POWER_MAX_STEP_MS)
            return -ERANGE;
        if (e->seq_type == XRISP_SEQ_MCLK && e->seq_value != 0u) {
            if (e->seq_value != XRISP_SENSOR_MCLK_19P2_HZ
                && e->seq_value != XRISP_SENSOR_MCLK_24P0_HZ)
                return -EINVAL;
        }
        if (total_ms > XRISP_SENSOR_POWER_MAX_TOTAL_MS - e->delay_ms)
            return -ERANGE;
        total_ms += e->delay_ms;
    }

    if (seq->total_delay_ms != 0u && seq->total_delay_ms != total_ms)
        return -EINVAL;
    return 0;
}

static int parse_single_power_seq(const uint8_t *seq_base, xrisp_power_seq_t *out_seq)
{
    xrisp_power_seq_t s;
    uint32_t i;
    uint32_t total_ms = 0u;
    int rc;

    memset(&s, 0, sizeof(s));
    s.count = xrisp_get_le32(seq_base);
    if (s.count < 1u || s.count > XRISP_SENSOR_POWER_MAX_STEPS)
        return -ERANGE;

    for (i = 0u; i < s.count; ++i) {
        const uint8_t *ep = seq_base + 4u + (size_t)i * XRISP_SENSORMOD_POWER_ENTRY_BYTES;
        uint32_t delay_ms;
        s.entries[i].seq_type  = xrisp_get_le32(ep + 0u);
        s.entries[i].seq_value = xrisp_get_le32(ep + 4u);
        delay_ms               = xrisp_get_le32(ep + 8u);
        s.entries[i].delay_ms  = delay_ms;
        if (delay_ms > XRISP_SENSOR_POWER_MAX_STEP_MS)
            return -ERANGE;
        if (total_ms > XRISP_SENSOR_POWER_MAX_TOTAL_MS - delay_ms)
            return -ERANGE;
        total_ms += delay_ms;
    }
    s.total_delay_ms = total_ms;
    s.ioctl_bytes = (uint32_t)(sizeof(xrisp_abi_sensor_power_ctrl_t)
                               + (size_t)s.count * sizeof(xrisp_abi_sensor_power_setting_t));
    rc = xrisp_power_seq_validate(&s);
    if (rc != 0)
        return rc;
    if (out_seq)
        *out_seq = s;
    return 0;
}

int xrisp_sensormodule_parse_meta(const uint8_t *buf, size_t file_size,
                                  xrisp_sensormodule_meta_t *out_meta)
{
    xrisp_sensormodule_hdr_t hdr;
    xrisp_sensormodule_meta_t m;
    size_t s5_off, s7_off;
    const uint8_t *s7;
    int rc;

    if (!buf || !out_meta)
        return -EINVAL;

    rc = xrisp_sensormodule_parse_hdr(buf, file_size, &hdr);
    if (rc != 0)
        return rc;

    s5_off = (size_t)hdr.slot_offsets[XRISP_SMSLOT_MODULE];
    if (s5_off == 0u || s5_off > file_size
        || file_size - s5_off < (size_t)XRISP_SENSORMOD_S5_CAM_ID_OFF + 4u)
        return -ERANGE;

    s7_off = (size_t)hdr.slot_offsets[XRISP_SMSLOT_SENSOR_I2C];
    if (s7_off == 0u || s7_off > file_size
        || file_size - s7_off < (size_t)XRISP_SENSORMOD_S7_BUS_ID_OFF + 4u)
        return -ERANGE;

    memset(&m, 0, sizeof(m));
    m.cam_id = xrisp_get_le32(buf + s5_off + XRISP_SENSORMOD_S5_CAM_ID_OFF);

    s7 = buf + s7_off;
    m.i2c_addr_8bit    = xrisp_get_le32(s7 + XRISP_SENSORMOD_S7_SLAVE_ADDR_OFF);
    m.i2c_addr_7bit    = m.i2c_addr_8bit >> 1u; /* FW cis_probe @ 0x8007cc50: lsr w1, w1, #1 */
    m.chip_id_reg      = xrisp_get_le32(s7 + XRISP_SENSORMOD_S7_CHIP_ID_REG_OFF);
    m.expected_chip_id = xrisp_get_le32(s7 + XRISP_SENSORMOD_S7_CHIP_ID_OFF);
    m.freq_mode        = xrisp_get_le32(s7 + XRISP_SENSORMOD_S7_FREQ_MODE_OFF);
    m.bus_type         = xrisp_get_le32(s7 + XRISP_SENSORMOD_S7_BUS_TYPE_OFF);
    m.bus_id           = xrisp_get_le32(s7 + XRISP_SENSORMOD_S7_BUS_ID_OFF);

    if (hdr.slot_offsets[XRISP_SMSLOT_EEPROM] != 0u) {
        size_t s1_off = (size_t)hdr.slot_offsets[XRISP_SMSLOT_EEPROM];
        const uint8_t *s1;
        uint32_t raw_sz;
        uint32_t ee_bus_type;
        uint32_t ee_bus_id;
        uint32_t ee_addr_type;
        uint32_t ee_freq_mode;
        uint32_t ee_mem_cnt;
        uint32_t ee_start_addr;
        uint32_t wire_rd = 0u;
        uint32_t alloc_rd = 0u;

        if (s1_off > file_size
            || file_size - s1_off < (size_t)XRISP_SENSORMOD_S1_EEPROM_SIZE_OFF + 4u)
            return -ERANGE;
        s1 = buf + s1_off;
        ee_mem_cnt = xrisp_get_le32(s1 + XRISP_SENSORMOD_S1_MEM_MAP_CNT_OFF);
        /* FW @ 0x80081920..0x8008192c copies 36B mem_map[0] (0x1d8..0x1fc) when count != 0. */
        if (ee_mem_cnt != 0u
            && file_size - s1_off < (size_t)XRISP_SENSORMOD_S1_MEM_MAP0_END_OFF)
            return -ERANGE;
        raw_sz = xrisp_get_le32(s1 + XRISP_SENSORMOD_S1_EEPROM_SIZE_OFF);
        ee_addr_type = xrisp_get_le32(s1 + XRISP_SENSORMOD_S1_ADDR_TYPE_OFF);
        ee_freq_mode = xrisp_get_le32(s1 + XRISP_SENSORMOD_S1_FREQ_MODE_OFF);
        ee_bus_type = xrisp_get_le32(s1 + XRISP_SENSORMOD_S1_BUS_TYPE_OFF);
        ee_bus_id = xrisp_get_le32(s1 + XRISP_SENSORMOD_S1_BUS_ID_OFF);
        if (ee_addr_type != 0u && ee_addr_type != 2u)
            return -EBADMSG;
        if (ee_freq_mode != 0u && ee_freq_mode != 1u && ee_freq_mode != 3u)
            return -EBADMSG;
        /* Match isp_firmware @ 0x80081918..0x80081934: start_addr=0 if mem_map_count==0. */
        ee_start_addr = (ee_mem_cnt != 0u)
                            ? xrisp_get_le32(s1 + XRISP_SENSORMOD_S1_START_ADDR_OFF)
                            : 0u;
        rc = xrisp_eeprom_calc_read_sizes(raw_sz, ee_bus_type, ee_start_addr, 0u,
                                          &wire_rd, &alloc_rd);
        if (rc != 0)
            return rc;
        m.has_eeprom = 1u;
        m.eeprom_raw_bytes = raw_sz;
        m.eeprom_read_wire_bytes = wire_rd;
        m.eeprom_read_alloc_bytes = alloc_rd;
        m.eeprom_write_wire_bytes = XRISP_EEPROM_WRITE_WIRE_BYTES;
        m.eeprom_write_alloc_bytes = XRISP_EEPROM_WRITE_ALLOC_BYTES;
        m.eeprom_bus_type = ee_bus_type;
        m.eeprom_bus_id = ee_bus_id;
        m.eeprom_mem_map_count = ee_mem_cnt;
        m.eeprom_start_addr = ee_start_addr;
        m.eeprom_addr_type = ee_addr_type;
    }

    if (hdr.slot_offsets[XRISP_SMSLOT_OIS] != 0u) {
        size_t s3_off = (size_t)hdr.slot_offsets[XRISP_SMSLOT_OIS];
        char ois_name[XRISP_SENSORMOD_S3_NAME_LEN + 1u];
        if (s3_off > file_size
            || file_size - s3_off < (size_t)XRISP_SENSORMOD_S3_OIS_MODE_OFF + 4u)
            return -ERANGE;
        m.has_ois = 1u;
        memcpy(ois_name, buf + s3_off + XRISP_SENSORMOD_S3_NAME_OFF, XRISP_SENSORMOD_S3_NAME_LEN);
        ois_name[XRISP_SENSORMOD_S3_NAME_LEN] = '\0';
        if (strstr(ois_name, "sem1217s") != NULL) {
            m.ois_is_sem1217s = 1u;
            m.ois_expected_fw_bytes = XRISP_OIS_SEM1217S_FW_BYTES;
        } else if (strstr(ois_name, "s10_wide_ois") != NULL) {
            /* FW s10_download_fw @ 0x800979a4/0x80097b50 loops hardcoded 0x3c0 * 64B = 61,440 B. */
            m.ois_expected_fw_bytes = XRISP_OIS_S10_FW_BYTES;
        }
        m.ois_mode = xrisp_get_le32(buf + s3_off + XRISP_SENSORMOD_S3_OIS_MODE_OFF);
        if (m.ois_mode != 1u) {
            /*
             * FW @ 0x800742f8 skips OIS only when *(u32*)(s3 + 80) == 1 (SensorHub OIS).
             * Fail closed if s3 + 572 cannot be read to inspect OIS FW requirement.
             */
            if (file_size - s3_off < (size_t)XRISP_SENSORMOD_S3_OIS_FW_FLAG_OFF + 4u)
                return -ERANGE;
            m.ois_fw_flag = xrisp_get_le32(buf + s3_off + XRISP_SENSORMOD_S3_OIS_FW_FLAG_OFF);
            m.ois_fw_required = (m.ois_fw_flag != 0u) ? 1u : 0u;
            if (m.ois_fw_flag != 0u) {
                uint32_t s3_freq = xrisp_get_le32(buf + s3_off + XRISP_SENSORMOD_S3_FREQ_MODE_OFF);
                uint32_t s3_bus = xrisp_get_le32(buf + s3_off + XRISP_SENSORMOD_S3_BUS_TYPE_OFF);
                if (s3_bus > XRISP_BUS_TYPE_I3C)
                    return -EBADMSG;
                if (s3_freq != 0u && s3_freq != 1u && s3_freq != 3u)
                    return -EBADMSG;
                if (memchr(buf + s3_off + XRISP_SENSORMOD_S3_NAME_OFF, '\0',
                           XRISP_SENSORMOD_S3_NAME_LEN) == NULL)
                    return -EBADMSG;
            }
        } else if (file_size - s3_off >= (size_t)XRISP_SENSORMOD_S3_OIS_FW_FLAG_OFF + 4u) {
            m.ois_fw_flag = xrisp_get_le32(buf + s3_off + XRISP_SENSORMOD_S3_OIS_FW_FLAG_OFF);
        }
    }

    *out_meta = m;
    return 0;
}

int xrisp_sensormodule_parse_power_seqs(const uint8_t *buf, size_t file_size,
                                        uint8_t expected_cam_id,
                                        xrisp_power_seq_t *out_up,
                                        xrisp_power_seq_t *out_down)
{
    xrisp_sensormodule_hdr_t hdr;
    xrisp_power_seq_t pu, pd;
    size_t s5_off, s7_off;
    uint32_t mod_cam_id;
    int rc;

    if (!buf || (!out_up && !out_down) || expected_cam_id >= XRISP_ISP_CAMERA_NUM)
        return -EINVAL;

    rc = xrisp_sensormodule_parse_hdr(buf, file_size, &hdr);
    if (rc != 0)
        return rc;

    s5_off = (size_t)hdr.slot_offsets[XRISP_SMSLOT_MODULE];
    if (s5_off == 0u || s5_off > file_size
        || file_size - s5_off < (size_t)XRISP_SENSORMOD_S5_CAM_ID_OFF + 4u)
        return -ERANGE;

    mod_cam_id = xrisp_get_le32(buf + s5_off + XRISP_SENSORMOD_S5_CAM_ID_OFF);
    if (mod_cam_id != (uint32_t)expected_cam_id)
        return -EINVAL;

    s7_off = (size_t)hdr.slot_offsets[XRISP_SMSLOT_SENSOR_I2C];
    if (s7_off == 0u || s7_off > file_size
        || file_size - s7_off < (size_t)XRISP_SENSORMOD_S7_POWER_END_OFF)
        return -ERANGE;

    /* Always validate both power-up and power-down sequences (never power up without valid PD). */
    rc = parse_single_power_seq(buf + s7_off + XRISP_SENSORMOD_S7_POWER_UP_OFF, &pu);
    if (rc != 0)
        return rc;
    rc = parse_single_power_seq(buf + s7_off + XRISP_SENSORMOD_S7_POWER_DOWN_OFF, &pd);
    if (rc != 0)
        return rc;

    if (out_up)
        *out_up = pu;
    if (out_down)
        *out_down = pd;
    return 0;
}

int xrisp_sensormodule_parse_eeprom_power_seqs(const uint8_t *buf, size_t file_size,
                                               xrisp_power_seq_t *out_up,
                                               xrisp_power_seq_t *out_down)
{
    xrisp_sensormodule_hdr_t hdr;
    xrisp_power_seq_t pu, pd;
    size_t s1_off;
    int rc;

    if (!buf || (!out_up && !out_down))
        return -EINVAL;

    rc = xrisp_sensormodule_parse_hdr(buf, file_size, &hdr);
    if (rc != 0)
        return rc;

    s1_off = (size_t)hdr.slot_offsets[XRISP_SMSLOT_EEPROM];
    if (s1_off == 0u || s1_off > file_size
        || file_size - s1_off < (size_t)XRISP_SENSORMOD_S1_MEM_MAP_CNT_OFF)
        return -ERANGE;

    rc = parse_single_power_seq(buf + s1_off + XRISP_SENSORMOD_S1_POWER_UP_OFF, &pu);
    if (rc != 0)
        return rc;
    rc = parse_single_power_seq(buf + s1_off + XRISP_SENSORMOD_S1_POWER_DOWN_OFF, &pd);
    if (rc != 0)
        return rc;

    if (out_up)
        *out_up = pu;
    if (out_down)
        *out_down = pd;
    return 0;
}

static uint32_t power_seq_count_type(const xrisp_power_seq_t *seq, uint32_t seq_type,
                                     uint32_t *out_value, uint32_t *out_delay_ms)
{
    uint32_t i;
    uint32_t count = 0u;
    for (i = 0u; i < seq->count; ++i) {
        if (seq->entries[i].seq_type == seq_type) {
            if (count == 0u) {
                if (out_value)
                    *out_value = seq->entries[i].seq_value;
                if (out_delay_ms)
                    *out_delay_ms = seq->entries[i].delay_ms;
            }
            count++;
        }
    }
    return count;
}

int xrisp_power_seq_apply_cam3_bob2(uint8_t cam_id,
                                    const uint8_t *sm_buf,
                                    size_t sm_len,
                                    xrisp_power_seq_t *pu,
                                    xrisp_power_seq_t *pd)
{
    xrisp_power_seq_t new_pu, new_pd;
    uint32_t pu_delay = XRISP_CAM3_BOB2_PU_DELAY_MS;
    uint32_t pd_delay = XRISP_CAM3_BOB2_PD_DELAY_MS;
    uint32_t pu_cnt, pd_cnt;
    int rc;

    if (cam_id != 3u || !pu || !pd)
        return -EINVAL;
    if ((sm_buf != NULL) != (sm_len > 0u))
        return -EINVAL;
    if (sm_buf != NULL && sm_len < XRISP_SENSORMOD_HDR_SIZE)
        return -EINVAL;
    rc = xrisp_power_seq_validate(pu);
    if (rc != 0)
        return rc;
    rc = xrisp_power_seq_validate(pd);
    if (rc != 0)
        return rc;

    {
        uint32_t v_pu = 0u, v_pd = 0u;
        pu_cnt = power_seq_count_type(pu, XRISP_SEQ_BOB2, &v_pu, NULL);
        pd_cnt = power_seq_count_type(pd, XRISP_SEQ_BOB2, &v_pd, NULL);
        if (pu_cnt > 1u || pd_cnt > 1u || pu_cnt != pd_cnt)
            return -EINVAL;
        if (pu_cnt == 1u) {
            if (v_pu != 1u || v_pd != 0u)
                return -EINVAL;
            return 0;
        }
    }

    if (pu->count >= XRISP_SENSOR_POWER_MAX_STEPS
        || pd->count >= XRISP_SENSOR_POWER_MAX_STEPS)
        return -ERANGE;

    if (sm_buf != NULL) {
        xrisp_power_seq_t s1_pu, s1_pd;
        if (xrisp_sensormodule_parse_eeprom_power_seqs(sm_buf, sm_len, &s1_pu, &s1_pd) == 0) {
            uint32_t v_up = 0u, d_up = 0u, v_dn = 0u, d_dn = 0u;
            uint32_t c_up = power_seq_count_type(&s1_pu, XRISP_SEQ_BOB2, &v_up, &d_up);
            uint32_t c_dn = power_seq_count_type(&s1_pd, XRISP_SEQ_BOB2, &v_dn, &d_dn);
            if (c_up > 1u || c_dn > 1u || c_up != c_dn)
                return -EINVAL;
            if (c_up == 1u) {
                if (v_up != 1u || v_dn != 0u)
                    return -EINVAL;
                pu_delay = d_up;
                pd_delay = d_dn;
            }
        }
    }

    if (pu_delay > XRISP_SENSOR_POWER_MAX_STEP_MS
        || pd_delay > XRISP_SENSOR_POWER_MAX_STEP_MS)
        return -ERANGE;

    new_pu = *pu;
    memmove(&new_pu.entries[1], &new_pu.entries[0],
            (size_t)new_pu.count * sizeof(new_pu.entries[0]));
    new_pu.entries[0].seq_type = XRISP_SEQ_BOB2;
    new_pu.entries[0].seq_value = 1u;
    new_pu.entries[0].delay_ms = pu_delay;
    new_pu.count++;
    new_pu.total_delay_ms = 0u;
    {
        uint32_t i, sum = 0u;
        for (i = 0u; i < new_pu.count; ++i) {
            if (sum > XRISP_SENSOR_POWER_MAX_TOTAL_MS - new_pu.entries[i].delay_ms)
                return -ERANGE;
            sum += new_pu.entries[i].delay_ms;
        }
        new_pu.total_delay_ms = sum;
    }
    new_pu.ioctl_bytes = (uint32_t)(sizeof(xrisp_abi_sensor_power_ctrl_t)
                                    + (size_t)new_pu.count * sizeof(xrisp_abi_sensor_power_setting_t));

    new_pd = *pd;
    new_pd.entries[new_pd.count].seq_type = XRISP_SEQ_BOB2;
    new_pd.entries[new_pd.count].seq_value = 0u;
    new_pd.entries[new_pd.count].delay_ms = pd_delay;
    new_pd.count++;
    new_pd.total_delay_ms = 0u;
    {
        uint32_t i, sum = 0u;
        for (i = 0u; i < new_pd.count; ++i) {
            if (sum > XRISP_SENSOR_POWER_MAX_TOTAL_MS - new_pd.entries[i].delay_ms)
                return -ERANGE;
            sum += new_pd.entries[i].delay_ms;
        }
        new_pd.total_delay_ms = sum;
    }
    new_pd.ioctl_bytes = (uint32_t)(sizeof(xrisp_abi_sensor_power_ctrl_t)
                                    + (size_t)new_pd.count * sizeof(xrisp_abi_sensor_power_setting_t));

    rc = xrisp_power_seq_validate(&new_pu);
    if (rc != 0)
        return rc;
    rc = xrisp_power_seq_validate(&new_pd);
    if (rc != 0)
        return rc;

    *pu = new_pu;
    *pd = new_pd;
    return 0;
}

int xrisp_sensormodule_apply_cis_only(uint8_t *buf_copy, size_t file_size)
{
    xrisp_sensormodule_hdr_t hdr;
    int rc;

    if (!buf_copy)
        return -EINVAL;
    rc = xrisp_sensormodule_parse_hdr(buf_copy, file_size, &hdr);
    if (rc != 0)
        return rc;
    if (hdr.slot_offsets[XRISP_SMSLOT_MODULE] == 0u
        || hdr.slot_offsets[XRISP_SMSLOT_SENSOR_I2C] == 0u)
        return -EBADMSG;

    /* Mutate RAM copy header only: zero slot[1] (EEPROM @ 0x34) and slot[3] (OIS @ 0x3c). */
    xrisp_put_le32(buf_copy + 0x30u + XRISP_SMSLOT_EEPROM * 4u, 0u);
    xrisp_put_le32(buf_copy + 0x30u + XRISP_SMSLOT_OIS * 4u, 0u);
    return 0;
}

int xrisp_sensormodule_probe_region_bytes(size_t sm_len,
                                          const xrisp_sensormodule_meta_t *meta,
                                          size_t ois_fw_len,
                                          uint64_t *out_total)
{
    uint64_t total;

    if (out_total)
        *out_total = 0u;
    if (sm_len < XRISP_SENSORMOD_HDR_SIZE)
        return -EINVAL;
    if (sm_len > (size_t)XRISP_CBM_REGION_64MB_SIZE - 4096u)
        return -EFBIG;
    if (ois_fw_len > (size_t)XRISP_OIS_FW_MAX_BYTES)
        return -EFBIG;

    total = ((uint64_t)sm_len + 4095ULL) & ~4095ULL;
    if (meta && meta->has_eeprom != 0u) {
        uint64_t ee_rd = (uint64_t)meta->eeprom_read_alloc_bytes;
        uint64_t ee_wr = (meta->eeprom_write_alloc_bytes != 0u)
                             ? (uint64_t)meta->eeprom_write_alloc_bytes
                             : (uint64_t)XRISP_EEPROM_WRITE_ALLOC_BYTES;
        if (ee_rd == 0u || (ee_rd & 4095ULL) != 0ULL)
            return -EINVAL;
        if (meta->eeprom_read_wire_bytes != 0u
            && ee_rd < (uint64_t)meta->eeprom_read_wire_bytes)
            return -EINVAL;
        if (ee_rd > (uint64_t)XRISP_EEPROM_READ_MAX_BYTES)
            return -EFBIG;
        if ((ee_wr & 4095ULL) != 0ULL)
            return -EINVAL;
        if (meta->eeprom_write_wire_bytes != 0u
            && ee_wr < (uint64_t)meta->eeprom_write_wire_bytes)
            return -EINVAL;
        if (meta->eeprom_write_alloc_bytes != 0u
            && ee_wr < (uint64_t)XRISP_EEPROM_WRITE_ALLOC_BYTES)
            return -EINVAL;
        if (ee_wr > (uint64_t)XRISP_CBM_REGION_64MB_SIZE)
            return -EFBIG;
        total += ((ee_rd + 4095ULL) & ~4095ULL) + ((ee_wr + 4095ULL) & ~4095ULL);
    }
    if (ois_fw_len > 0u)
        total += ((uint64_t)ois_fw_len + 4095ULL) & ~4095ULL;
    if (out_total)
        *out_total = total;
    if (total > (uint64_t)XRISP_CBM_REGION_64MB_SIZE)
        return -EFBIG;
    return 0;
}

uint32_t xrisp_edr_type_to_modid(uint16_t type, uint16_t sub_type)
{
    switch (type) {
    case XRISP_EDR_FW_PANIC:          return XRISP_MODID_ISP_FW_PANIC;
    case XRISP_EDR_FW_WDT_HANG:
    case XRISP_EDR_RAW_FW_WDT_HANG:   return XRISP_MODID_ISP_FW_WDT_HANG;
    case XRISP_EDR_FW_TIMER_HANG:
    case XRISP_EDR_RAW_FW_TIMER_HANG: return XRISP_MODID_ISP_FW_TIMER_HANG;
    case XRISP_EDR_I2C:           return XRISP_MODID_ISP_I2C_ERROR;
    case XRISP_EDR_I3C:           return XRISP_MODID_ISP_I3C_ERROR;
    case XRISP_EDR_OIS:
        if (sub_type == XRISP_EDR_SUB_CAM_INIT_ERROR)
            return XRISP_MODID_ISP_OIS_CAM_INIT_ERROR;
        return XRISP_MODID_ISP_OIS_CAM_PROBE_ERROR;
    case XRISP_EDR_CIS:           return XRISP_MODID_ISP_CIS_CAM_PROBE_ERROR;
    case XRISP_EDR_EEPROM:        return XRISP_MODID_ISP_EEPROM_CAM_PROBE_ERROR;
    default:                      return 0u;
    }
}

const char *xrisp_edr_type_name(uint16_t type)
{
    switch (type) {
    case XRISP_EDR_FW_PANIC:          return "EDR_FW_PANIC";
    case XRISP_EDR_FW_WDT_HANG:
    case XRISP_EDR_RAW_FW_WDT_HANG:   return "EDR_FW_WDT_HANG";
    case XRISP_EDR_FW_TIMER_HANG:
    case XRISP_EDR_RAW_FW_TIMER_HANG: return "EDR_FW_TIMER_HANG";
    case XRISP_EDR_MIPI:          return "EDR_MIPI";
    case XRISP_EDR_POWER:         return "EDR_POWER";
    case XRISP_EDR_MCU:           return "EDR_MCU";
    case XRISP_EDR_MAILBOX:       return "EDR_MAILBOX";
    case XRISP_EDR_IPC:           return "EDR_IPC";
    case XRISP_EDR_MEM:           return "EDR_MEM";
    case XRISP_EDR_I2C:           return "EDR_I2C";
    case XRISP_EDR_I3C:           return "EDR_I3C";
    case XRISP_EDR_OIS:           return "EDR_OIS";
    case XRISP_EDR_CIS:           return "EDR_CIS";
    case XRISP_EDR_EEPROM:        return "EDR_EEPROM";
    case XRISP_EDR_ACTUATOR:      return "EDR_ACTUATOR";
    default:                      return "EDR_OTHER";
    }
}

const char *xrisp_edr_modid_name(uint32_t modid)
{
    switch (modid) {
    case XRISP_MODID_ISP_FW_PANIC:               return "MODID_ISP_FW_PANIC";
    case XRISP_MODID_ISP_FW_WDT_HANG:            return "MODID_ISP_FW_WDT_HANG";
    case XRISP_MODID_ISP_FW_TIMER_HANG:          return "MODID_ISP_FW_TIMER_HANG";
    case XRISP_MODID_ISP_I2C_ERROR:              return "MODID_ISP_I2C_ERROR";
    case XRISP_MODID_ISP_I3C_ERROR:              return "MODID_ISP_I3C_ERROR";
    case XRISP_MODID_ISP_OIS_CAM_PROBE_ERROR:    return "MODID_ISP_OIS_CAM_PROBE_ERROR";
    case XRISP_MODID_ISP_OIS_CAM_INIT_ERROR:     return "MODID_ISP_OIS_CAM_INIT_ERROR";
    case XRISP_MODID_ISP_CIS_CAM_PROBE_ERROR:    return "MODID_ISP_CIS_CAM_PROBE_ERROR";
    case XRISP_MODID_ISP_EEPROM_CAM_PROBE_ERROR: return "MODID_ISP_EEPROM_CAM_PROBE_ERROR";
    default:                                     return "MODID_UNKNOWN";
    }
}

const char *xrisp_edr_diag_hint(uint32_t modid)
{
    switch (modid) {
    case XRISP_MODID_ISP_FW_PANIC:
        return "ISP R82 panic/assert/MPU abort (verify cam_id<4, 99B ISP_PROBE payload, and MPU region>=1 sensor_bin_addr)";
    case XRISP_MODID_ISP_FW_WDT_HANG:
        return "ISP R82 watchdog hang (wdt_kick0 stalled; inspect ramlog and RPMSG/MPU state)";
    case XRISP_MODID_ISP_FW_TIMER_HANG:
        return "ISP FW timer hang (verify xr_isp.ko OS4 9B RPMSG header and 16B rproc kick parity)";
    case XRISP_MODID_ISP_I2C_ERROR:
    case XRISP_MODID_ISP_I3C_ERROR:
        return "ISP CCI I2C/I3C bus error (check sensor power sequence and sensormodule bus_id)";
    case XRISP_MODID_ISP_CIS_CAM_PROBE_ERROR:
        return "CIS sensor chip_id mismatch or sensor not powered";
    case XRISP_MODID_ISP_OIS_CAM_PROBE_ERROR:
    case XRISP_MODID_ISP_OIS_CAM_INIT_ERROR:
        return "OIS subdev probe/init failed";
    case XRISP_MODID_ISP_EEPROM_CAM_PROBE_ERROR:
        return "EEPROM subdev probe failed (verify eeprom_read/write buffers in MPU region)";
    default:
        return "Inspect kernel dmesg and ISP ramlog; note SensorHub vc_id(66) tag 19 on close is unrelated";
    }
}

const xrisp_sensor_cap_t *xrisp_sensor_get_cap(uint8_t cam_id)
{
    if (cam_id >= (sizeof(g_sensor_caps) / sizeof(g_sensor_caps[0])))
        return NULL;
    return &g_sensor_caps[cam_id];
}

const xrisp_sensor_cap_t *xrisp_sensor_cap_table(size_t *out_count)
{
    if (out_count)
        *out_count = sizeof(g_sensor_caps) / sizeof(g_sensor_caps[0]);
    return g_sensor_caps;
}

const xrisp_camera_raw10_profile_t *xrisp_camera_get_raw10_profile(uint8_t cam_id)
{
    if (cam_id >= (sizeof(g_camera_raw10_profiles) / sizeof(g_camera_raw10_profiles[0])))
        return NULL;
    return &g_camera_raw10_profiles[cam_id];
}

const xrisp_camera_raw10_profile_t *xrisp_camera_raw10_profile_table(size_t *out_count)
{
    if (out_count)
        *out_count = sizeof(g_camera_raw10_profiles) / sizeof(g_camera_raw10_profiles[0]);
    return g_camera_raw10_profiles;
}

/* =========================================================================
 * Verified OS4.0.5.0 Step 9 CSI-2 RAW10 wire ABI helpers & builders
 * ========================================================================= */

static const uint32_t g_os4_meta_slot_sizes[XRISP_OS4_META_SLOT_COUNT] = {
    XRISP_OS4_META_SLOT0_SIZE,
    XRISP_OS4_META_SLOT1_SIZE,
    XRISP_OS4_META_SLOT2_SIZE,
    XRISP_OS4_META_SLOT3_SIZE,
    XRISP_OS4_META_SLOT4_SIZE,
    XRISP_OS4_META_SLOT5_SIZE,
    XRISP_OS4_META_SLOT6_SIZE,
    XRISP_OS4_META_SLOT7_SIZE
};

#define XRISP_ALIGN64_CONST(v) (((v) + 63u) & ~63u)
#define XRISP_OS4_META_ALIGNED_USED_BYTES                                   \
    (XRISP_OS4_META_ROOT_SIZE                                               \
     + XRISP_ALIGN64_CONST(XRISP_OS4_META_SLOT0_SIZE)                       \
     + XRISP_ALIGN64_CONST(XRISP_OS4_META_SLOT1_SIZE)                       \
     + XRISP_ALIGN64_CONST(XRISP_OS4_META_SLOT2_SIZE)                       \
     + XRISP_ALIGN64_CONST(XRISP_OS4_META_SLOT3_SIZE)                       \
     + XRISP_ALIGN64_CONST(XRISP_OS4_META_SLOT4_SIZE)                       \
     + XRISP_ALIGN64_CONST(XRISP_OS4_META_SLOT5_SIZE)                       \
     + XRISP_ALIGN64_CONST(XRISP_OS4_META_SLOT6_SIZE)                       \
     + XRISP_ALIGN64_CONST(XRISP_OS4_META_SLOT7_SIZE))

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert((XRISP_OS4_META_ROOT_SIZE & 63u) == 0u, "meta root 64B cache-line aligned");
_Static_assert(XRISP_OS4_META_ALIGNED_USED_BYTES == 104000u, "aligned 8-slot meta slab 104000 B");
_Static_assert(XRISP_OS4_META_ALIGNED_USED_BYTES <= XRISP_OS4_META_SLAB_ALLOC_BYTES,
               "meta slab fits inside 128 KiB");
#endif

static bool is_valid_tuning_name_first(uint8_t c)
{
    return (c >= (uint8_t)'A' && c <= (uint8_t)'Z')
        || (c >= (uint8_t)'a' && c <= (uint8_t)'z')
        || (c >= (uint8_t)'0' && c <= (uint8_t)'9')
        || c == (uint8_t)'_' || c == (uint8_t)'-' || c == (uint8_t)'.';
}

static bool validate_tuning_name(const uint8_t name[XRISP_TUNING_NAME_BYTES])
{
    size_t i;
    size_t nul_pos = XRISP_TUNING_NAME_BYTES;
    if (!name || !is_valid_tuning_name_first(name[0]))
        return false;
    for (i = 0u; i < XRISP_TUNING_NAME_BYTES; ++i) {
        uint8_t c = name[i];
        if (c == 0u) {
            nul_pos = i;
            break;
        }
        if (c < 0x20u || c > 0x7eu)
            return false;
    }
    if (nul_pos == 0u || nul_pos >= XRISP_TUNING_NAME_BYTES)
        return false;
    /* All 6 OS4.0.5.0 tuning bins are strictly NUL-padded; rejects cnt=1 off=0x4c ('L') ambiguity. */
    for (i = nul_pos + 1u; i < XRISP_TUNING_NAME_BYTES; ++i) {
        if (name[i] != 0u)
            return false;
    }
    return true;
}

static bool is_valid_hal_node_id(uint8_t node_id)
{
    switch (node_id) {
    case XRISP_HAL_NODE_FE:
    case XRISP_HAL_NODE_BE:
    case XRISP_HAL_NODE_PE:
    case XRISP_HAL_NODE_CVE:
    case XRISP_HAL_NODE_AE_SRV:
    case XRISP_HAL_NODE_EXT:
    case XRISP_HAL_NODE_IQM:
        return true;
    default:
        return false;
    }
}

int xrisp_sensormodule_apply_raw_isolated_ex(uint8_t *buf_copy, size_t file_size,
                                             bool keep_eeprom, bool keep_ois)
{
    xrisp_sensormodule_hdr_t hdr;
    int rc;

    if (!buf_copy)
        return -EINVAL;
    rc = xrisp_sensormodule_parse_hdr(buf_copy, file_size, &hdr);
    if (rc != 0)
        return rc;
    if (hdr.slot_offsets[XRISP_SMSLOT_MODULE] == 0u
        || hdr.slot_offsets[XRISP_SMSLOT_SENSOR_I2C] == 0u)
        return -EBADMSG;

    /*
     * Mutate private RAM copy only: zero slot[0](VCM Actuator), slot[2](Flash),
     * and slot[6](Aperture), and optionally zero slot[1](EEPROM) / slot[3](OIS).
     * Keeps Module (slot[5]) and SensorI2C (slot[7]) untouched.
     */
    xrisp_put_le32(buf_copy + 0x30u + XRISP_SMSLOT_ACTUATOR * 4u, 0u);
    if (!keep_eeprom)
        xrisp_put_le32(buf_copy + 0x30u + XRISP_SMSLOT_EEPROM * 4u, 0u);
    xrisp_put_le32(buf_copy + 0x30u + XRISP_SMSLOT_FLASH * 4u, 0u);
    if (!keep_ois)
        xrisp_put_le32(buf_copy + 0x30u + XRISP_SMSLOT_OIS * 4u, 0u);
    xrisp_put_le32(buf_copy + 0x30u + XRISP_SMSLOT_APERTURE * 4u, 0u);
    return 0;
}

int xrisp_sensormodule_apply_raw_isolated(uint8_t *buf_copy, size_t file_size)
{
    return xrisp_sensormodule_apply_raw_isolated_ex(buf_copy, file_size, false, false);
}

static int sensormod_locate_mode_table(const uint8_t *buf, size_t file_size,
                                       const uint8_t **out_s7, size_t *out_s7_len,
                                       uint32_t *out_mode_count, uint32_t *out_mode0_off)
{
    xrisp_sensormodule_hdr_t hdr;
    const uint8_t *s7;
    size_t s7_off;
    size_t s7_len;
    uint32_t init_off;
    uint32_t init_reg_cnt;
    uint32_t init_reg_arr;
    uint64_t res_off_pos;
    uint32_t res_off;
    uint32_t mcnt;
    uint32_t m0_off;
    int rc;

    if (!buf || !out_s7 || !out_s7_len || !out_mode_count || !out_mode0_off)
        return -EINVAL;
    rc = xrisp_sensormodule_parse_hdr(buf, file_size, &hdr);
    if (rc != 0)
        return rc;
    s7_off = (size_t)hdr.slot_offsets[XRISP_SMSLOT_SENSOR_I2C];
    if (s7_off == 0u || s7_off >= file_size)
        return -EBADMSG;
    s7 = buf + s7_off;
    s7_len = file_size - s7_off;
    if (s7_len < (size_t)XRISP_SENSORMOD_I2C_RELOC_OFF1_POS + 4u)
        return -ENOENT;

    init_off = xrisp_get_le32(s7 + XRISP_SENSORMOD_I2C_RELOC_OFF1_POS);
    if (init_off == 0u)
        return -ENOENT;
    if (init_off < (uint32_t)(XRISP_SENSORMOD_I2C_RELOC_OFF1_POS + 4u))
        return -EBADMSG;
    if ((size_t)init_off > s7_len
        || s7_len - (size_t)init_off < (size_t)XRISP_SENSORMOD_S7_INIT_REG_ARR_OFF + 4u)
        return -ERANGE;

    init_reg_cnt = xrisp_get_le32(s7 + (size_t)init_off + XRISP_SENSORMOD_S7_INIT_REG_CNT_OFF);
    init_reg_arr = xrisp_get_le32(s7 + (size_t)init_off + XRISP_SENSORMOD_S7_INIT_REG_ARR_OFF);
    if (init_reg_arr == 0u)
        return (init_reg_cnt == 0u) ? -ENOENT : -EBADMSG;
    if ((uint64_t)init_reg_arr < (uint64_t)init_off + (uint64_t)XRISP_SENSORMOD_S7_INIT_REG_ARR_OFF + 4ULL)
        return -EBADMSG;
    if ((size_t)init_reg_arr > s7_len)
        return -ERANGE;

    res_off_pos = (uint64_t)init_reg_arr
                  + (uint64_t)init_reg_cnt * (uint64_t)XRISP_SENSORMOD_S7_MODE_REG_ENTRY_BYTES;
    if (res_off_pos > (uint64_t)s7_len || (uint64_t)s7_len - res_off_pos < 4ULL)
        return -ERANGE;

    res_off = xrisp_get_le32(s7 + (size_t)res_off_pos);
    if (res_off == 0u)
        return -ENOENT;
    if ((uint64_t)res_off < res_off_pos + 4ULL)
        return -EBADMSG;
    if ((size_t)res_off > s7_len || s7_len - (size_t)res_off < 12u)
        return -ERANGE;

    mcnt = xrisp_get_le32(s7 + (size_t)res_off + 4u);
    m0_off = xrisp_get_le32(s7 + (size_t)res_off + 8u);
    if (mcnt == 0u)
        return -ENOENT;
    if (mcnt > XRISP_SENSORMOD_MAX_MODES)
        return -EBADMSG;
    if (m0_off == 0u || (uint64_t)m0_off < (uint64_t)res_off + 12ULL)
        return -EBADMSG;
    if ((size_t)m0_off > s7_len
        || s7_len - (size_t)m0_off < (size_t)XRISP_SENSORMOD_S7_MODE_HDR_BYTES)
        return -ERANGE;

    *out_s7 = s7;
    *out_s7_len = s7_len;
    *out_mode_count = mcnt;
    *out_mode0_off = m0_off;
    return 0;
}

static uint32_t sensormod_decode_fps_milli(const uint8_t *p)
{
    uint64_t bits = xrisp_get_le64(p);
    double fps_d = 0.0;
    memcpy(&fps_d, &bits, sizeof(fps_d));
    if (!(fps_d >= 0.0 && fps_d <= 1000.0))
        return 0u;
    return (uint32_t)(fps_d * 1000.0 + 0.5);
}

static int sensormod_parse_mode_entry(const uint8_t *s7, size_t s7_len,
                                      uint32_t idx, size_t cur,
                                      xrisp_sensormodule_mode_info_t *out_mode,
                                      size_t *out_next)
{
    const uint8_t *m;
    const uint8_t *st0;
    uint32_t rcnt;
    uint64_t step;
    xrisp_sensormodule_mode_info_t info;

    if (cur > s7_len || cur > (size_t)UINT32_MAX
        || s7_len - cur < (size_t)XRISP_SENSORMOD_S7_MODE_HDR_BYTES)
        return -ERANGE;
    m = s7 + cur;
    rcnt = xrisp_get_le32(m + XRISP_SENSORMOD_S7_MODE_REG_CNT_OFF);
    step = (uint64_t)XRISP_SENSORMOD_S7_MODE_HDR_BYTES
           + (uint64_t)rcnt * (uint64_t)XRISP_SENSORMOD_S7_MODE_REG_ENTRY_BYTES;
    if (step > (uint64_t)(s7_len - cur))
        return -ERANGE;

    memset(&info, 0, sizeof(info));
    st0 = m + XRISP_SENSORMOD_S7_MODE_STREAM0_OFF;
    info.mode_idx     = idx;
    info.lanes        = xrisp_get_le32(m + XRISP_SENSORMOD_S7_MODE_LANES_OFF);
    info.mipi_rate    = xrisp_get_le32(m + XRISP_SENSORMOD_S7_MODE_MIPI_RATE_OFF);
    info.cfa_order    = xrisp_get_le32(m + XRISP_SENSORMOD_S7_MODE_CFA_OFF);
    info.stream_count = xrisp_get_le32(m + XRISP_SENSORMOD_S7_MODE_STREAM_CNT_OFF);
    info.vc_count     = xrisp_get_le32(st0 + 0x00u);
    info.mipi_dt      = xrisp_get_le32(st0 + 0x0cu);
    info.width        = xrisp_get_le32(st0 + 0x18u);
    info.height       = xrisp_get_le32(st0 + 0x1cu);
    info.bit_depth    = xrisp_get_le32(st0 + 0x20u);
    info.fps_milli    = sensormod_decode_fps_milli(m + XRISP_SENSORMOD_S7_MODE_FPS_OFF);
    info.reg_count    = rcnt;
    info.s7_mode_off  = (uint32_t)cur;

    if (info.width == 0u || info.height == 0u
        || info.width > XRISP_RAW_MAX_WIDTH || info.height > XRISP_RAW_MAX_HEIGHT)
        return -EBADMSG;
    if (info.cfa_order > 3u && info.cfa_order != 5u)
        return -EBADMSG;
    if (!((info.bit_depth == 10u && info.mipi_dt == XRISP_MIPI_DT_RAW10)
          || (info.bit_depth == 12u && info.mipi_dt == XRISP_MIPI_DT_RAW12)
          || (info.bit_depth == 14u && info.mipi_dt == XRISP_MIPI_DT_RAW14)))
        return -EBADMSG;

    if (out_mode)
        *out_mode = info;
    if (out_next)
        *out_next = cur + (size_t)step;
    return 0;
}

int xrisp_sensormodule_get_mode_count(const uint8_t *buf, size_t file_size,
                                      uint32_t *out_count)
{
    const uint8_t *s7 = NULL;
    size_t s7_len = 0u;
    uint32_t mcnt = 0u;
    uint32_t m0 = 0u;
    size_t cur;
    uint32_t i;
    int rc;

    if (!buf || !out_count)
        return -EINVAL;
    *out_count = 0u;
    rc = sensormod_locate_mode_table(buf, file_size, &s7, &s7_len, &mcnt, &m0);
    if (rc != 0)
        return rc;
    cur = (size_t)m0;
    for (i = 0u; i < mcnt; ++i) {
        rc = sensormod_parse_mode_entry(s7, s7_len, i, cur, NULL, &cur);
        if (rc != 0)
            return rc;
    }
    *out_count = mcnt;
    return 0;
}

int xrisp_sensormodule_parse_mode(const uint8_t *buf, size_t file_size,
                                  uint32_t mode_idx,
                                  xrisp_sensormodule_mode_info_t *out_mode)
{
    const uint8_t *s7 = NULL;
    size_t s7_len = 0u;
    uint32_t mcnt = 0u;
    uint32_t m0 = 0u;
    size_t cur;
    uint32_t i;
    int rc;

    if (!buf || !out_mode)
        return -EINVAL;
    memset(out_mode, 0, sizeof(*out_mode));
    rc = sensormod_locate_mode_table(buf, file_size, &s7, &s7_len, &mcnt, &m0);
    if (rc != 0)
        return rc;
    if (mode_idx >= mcnt)
        return -ERANGE;
    cur = (size_t)m0;
    for (i = 0u; i <= mode_idx; ++i) {
        rc = sensormod_parse_mode_entry(s7, s7_len, i, cur,
                                        (i == mode_idx) ? out_mode : NULL, &cur);
        if (rc != 0)
            return rc;
    }
    return 0;
}

int xrisp_sensormodule_list_modes(const uint8_t *buf, size_t file_size,
                                  xrisp_sensormodule_mode_info_t *out_modes,
                                  size_t cap, uint32_t *out_count)
{
    const uint8_t *s7 = NULL;
    size_t s7_len = 0u;
    uint32_t mcnt = 0u;
    uint32_t m0 = 0u;
    size_t cur;
    uint32_t i;
    int rc;

    if (!buf || !out_count || (!out_modes && cap > 0u))
        return -EINVAL;
    *out_count = 0u;
    rc = sensormod_locate_mode_table(buf, file_size, &s7, &s7_len, &mcnt, &m0);
    if (rc != 0)
        return rc;
    if ((size_t)mcnt > cap)
        return -ENOSPC;
    cur = (size_t)m0;
    for (i = 0u; i < mcnt; ++i) {
        rc = sensormod_parse_mode_entry(s7, s7_len, i, cur, &out_modes[i], &cur);
        if (rc != 0)
            return rc;
    }
    *out_count = mcnt;
    return 0;
}

int xrisp_sensormodule_read_s5kjn1_mode7_cfa(const uint8_t *buf, size_t file_size,
                                             uint32_t *out_cfa)
{
    xrisp_sensormodule_hdr_t hdr;
    size_t s7;
    size_t off;
    uint32_t cfa;
    int rc;

    if (!buf || !out_cfa)
        return -EINVAL;
    rc = xrisp_sensormodule_parse_hdr(buf, file_size, &hdr);
    if (rc != 0)
        return rc;
    s7 = (size_t)hdr.slot_offsets[XRISP_SMSLOT_SENSOR_I2C];
    if (s7 == 0u || s7 >= file_size)
        return -EBADMSG;
    if (XRISP_STEP9_S5KJN1_MODE7_S7_OFF + XRISP_STEP9_MODE_CFA_OFF + 4u > file_size - s7)
        return -ENOENT;
    off = s7 + XRISP_STEP9_S5KJN1_MODE7_S7_OFF + XRISP_STEP9_MODE_CFA_OFF;
    cfa = xrisp_get_le32(buf + off);
    if (cfa > 3u && cfa != 5u)
        return -EBADMSG;
    *out_cfa = cfa;
    return 0;
}

int xrisp_tuning_validate_default_bin(const uint8_t *buf, size_t len,
                                      xrisp_tuning_info_t *out_info)
{
    uint32_t cnt;
    size_t table_end;
    uint32_t i;

    if (out_info)
        memset(out_info, 0, sizeof(*out_info));
    if (!buf || len < 4u + XRISP_TUNING_ENTRY_BYTES)
        return -EINVAL;
    if (len > (size_t)XRISP_TUNING_DEFAULT_MAX_BYTES)
        return -EFBIG;

    cnt = xrisp_get_le32(buf);
    if (cnt == 0u || cnt > XRISP_TUNING_MAX_ENTRIES)
        return -EBADMSG;
    table_end = 4u + (size_t)cnt * XRISP_TUNING_ENTRY_BYTES;
    if (table_end > len)
        return -EBADMSG;

    for (i = 0u; i < cnt; ++i) {
        const uint8_t *ent = buf + 4u + (size_t)i * XRISP_TUNING_ENTRY_BYTES;
        uint32_t off = xrisp_get_le32(ent);
        uint32_t sz = xrisp_get_le32(ent + 4u + XRISP_TUNING_NAME_BYTES);
        if (i == 0u && (size_t)off != table_end)
            return -EBADMSG;
        if ((size_t)off < table_end || (size_t)off > len)
            return -EBADMSG;
        if ((size_t)sz > len - (size_t)off)
            return -EBADMSG;
        if (!validate_tuning_name(ent + 4u))
            return -EBADMSG;
    }

    if (out_info) {
        out_info->kind = XRISP_TUNING_KIND_DEFAULT;
        out_info->entry_count = cnt;
        out_info->table_end_off = (uint32_t)table_end;
        out_info->map_count = 0u;
        out_info->data_start_off = (uint32_t)table_end;
        out_info->file_size = (uint32_t)len;
    }
    return 0;
}

int xrisp_tuning_validate_sensor_bin(const uint8_t *buf, size_t len,
                                     xrisp_tuning_info_t *out_info)
{
    uint32_t cnt;
    uint32_t max_end = 0u;
    size_t map_off;
    size_t map_count;
    size_t map_end;
    uint32_t i;
    size_t m;

    if (out_info)
        memset(out_info, 0, sizeof(*out_info));
    if (!buf || len < 4u + XRISP_TUNING_ENTRY_BYTES + XRISP_TUNING_SENSOR_MAP_BYTES)
        return -EINVAL;
    if (len > (size_t)XRISP_TUNING_SENSOR_MAX_BYTES)
        return -EFBIG;

    cnt = xrisp_get_le32(buf);
    if (cnt == 0u || cnt > XRISP_TUNING_MAX_ENTRIES)
        return -EBADMSG;
    map_off = 4u + (size_t)cnt * XRISP_TUNING_ENTRY_BYTES;
    if (map_off >= len || (len - map_off) < XRISP_TUNING_SENSOR_MAP_BYTES)
        return -EBADMSG;

    for (i = 0u; i < cnt; ++i) {
        const uint8_t *ent = buf + 4u + (size_t)i * XRISP_TUNING_ENTRY_BYTES;
        uint32_t start_idx;
        uint32_t end_idx;
        if (!validate_tuning_name(ent))
            return -EBADMSG;
        start_idx = xrisp_get_le32(ent + XRISP_TUNING_NAME_BYTES);
        end_idx = xrisp_get_le32(ent + XRISP_TUNING_NAME_BYTES + 4u);
        if (start_idx > end_idx || end_idx >= XRISP_TUNING_MAX_MAP_IDX)
            return -EBADMSG;
        if (end_idx > max_end)
            max_end = end_idx;
    }

    map_count = (size_t)max_end + 1u;
    if (map_count > (len - map_off) / XRISP_TUNING_SENSOR_MAP_BYTES)
        return -EBADMSG;
    map_end = map_off + map_count * XRISP_TUNING_SENSOR_MAP_BYTES;

    for (m = 0u; m < map_count; ++m) {
        const uint8_t *me = buf + map_off + m * XRISP_TUNING_SENSOR_MAP_BYTES;
        uint32_t doff = xrisp_get_le32(me);
        uint32_t dsz = xrisp_get_le32(me + 12u);
        if (m == 0u && (size_t)doff != map_end)
            return -EBADMSG;
        if ((size_t)doff < map_end || (size_t)doff > len)
            return -EBADMSG;
        if ((size_t)dsz > len - (size_t)doff)
            return -EBADMSG;
    }

    if (out_info) {
        out_info->kind = XRISP_TUNING_KIND_SENSOR;
        out_info->entry_count = cnt;
        out_info->table_end_off = (uint32_t)map_off;
        out_info->map_count = (uint32_t)map_count;
        out_info->data_start_off = (uint32_t)map_end;
        out_info->file_size = (uint32_t)len;
    }
    return 0;
}

uint8_t xrisp_tuning_classify_bin(const uint8_t *buf, size_t len)
{
    if (!buf || len == 0u)
        return XRISP_TUNING_KIND_UNKNOWN;
    if (xrisp_tuning_validate_default_bin(buf, len, NULL) == 0)
        return XRISP_TUNING_KIND_DEFAULT;
    if (xrisp_tuning_validate_sensor_bin(buf, len, NULL) == 0)
        return XRISP_TUNING_KIND_SENSOR;
    return XRISP_TUNING_KIND_UNKNOWN;
}

/*
 * 21 R82 firmware (usage=0) trigger-tree tuning modules whose on-disk 64-bit
 * entry-relative offsets must be relocated in-place to absolute R82 MPU IOVAs
 * (base_iova + data_off + rel_off) before ISP_INIT. AP-only ISP_Lsc (usage=1)
 * is intentionally excluded so CPU-side tables are never rewritten with IOVAs.
 */
static const xrisp_tuning_fw_trigger_desc_t g_tuning_fw_trigger_descs[XRISP_TUNING_FW_TRIGGER_MOD_COUNT] = {
    { "ISP_BPC",        360u,   1u, 160u   },
    { "ISP_Gtm",        2128u,  4u, 1080u  },
    { "ISP_CE",         456u,   2u, 2632u  },
    { "ISP_CmcBe",      40u,    2u, 48u    },
    { "ISP_CmcPe",      29800u, 3u, 916u   },
    { "ISP_Demosaic",   64u,    1u, 188u   },
    { "ISP_EE",         1056u,  4u, 2588u  },
    { "ISP_Tnr",        104u,   4u, 4188u  },
    { "ISP_GtmCv1",     568u,   2u, 268u   },
    { "ISP_GtmCv2",     568u,   2u, 268u   },
    { "ISP_HDRFusion",  328u,   3u, 472u   },
    { "ISP_HLR",        1696u,  2u, 40u    },
    { "ISP_LocalCac",   80u,    3u, 92u    },
    { "ISP_LTM",        3248u,  4u, 2432u  },
    { "ISP_Lut3D",      29536u, 2u, 29488u },
    { "ISP_MFNRFusion", 1320u,  2u, 428u   },
    { "ISP_PCE",        1712u,  3u, 148u   },
    { "ISP_PedCorr",    64u,    3u, 4824u  },
    { "ISP_RawNr",      88u,    2u, 548u   },
    { "ISP_RgbGammaPe", 40u,    2u, 2888u  },
    { "ISP_YuvNr",      2120u,  4u, 2460u  }
};

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(sizeof(g_tuning_fw_trigger_descs) / sizeof(g_tuning_fw_trigger_descs[0])
                   == XRISP_TUNING_FW_TRIGGER_MOD_COUNT,
               "21 FW trigger-tree tuning modules");
#endif

const xrisp_tuning_fw_trigger_desc_t *xrisp_tuning_fw_trigger_table(size_t *out_count)
{
    if (out_count)
        *out_count = XRISP_TUNING_FW_TRIGGER_MOD_COUNT;
    return g_tuning_fw_trigger_descs;
}

const xrisp_tuning_fw_trigger_desc_t *xrisp_tuning_find_fw_trigger(const char *mod_name)
{
    size_t i;
    if (!mod_name || mod_name[0] == '\0')
        return NULL;
    for (i = 0u; i < XRISP_TUNING_FW_TRIGGER_MOD_COUNT; ++i) {
        if (strcmp(g_tuning_fw_trigger_descs[i].name, mod_name) == 0)
            return &g_tuning_fw_trigger_descs[i];
    }
    return NULL;
}

typedef struct tuning_reloc_cand {
    uint32_t                              off;
    uint32_t                              sz;
    const xrisp_tuning_fw_trigger_desc_t *desc;
} tuning_reloc_cand_t;

typedef struct tuning_span {
    uint64_t start;
    uint64_t end;
} tuning_span_t;

typedef struct tuning_span_vec {
    tuning_span_t  inline_buf[256];
    tuning_span_t *items;
    size_t         count;
    size_t         cap;
    bool           on_heap;
} tuning_span_vec_t;

static void tuning_span_vec_init(tuning_span_vec_t *v)
{
    v->items = v->inline_buf;
    v->count = 0u;
    v->cap = sizeof(v->inline_buf) / sizeof(v->inline_buf[0]);
    v->on_heap = false;
}

static void tuning_span_vec_fini(tuning_span_vec_t *v)
{
    if (v->on_heap)
        free(v->items);
    v->items = NULL;
    v->count = 0u;
    v->cap = 0u;
    v->on_heap = false;
}

static int tuning_span_vec_push(tuning_span_vec_t *v, uint64_t start, uint64_t end)
{
    if (v->count == v->cap) {
        size_t new_cap;
        tuning_span_t *np;
        if (v->cap > SIZE_MAX / 2u)
            return -ENOMEM;
        new_cap = v->cap * 2u;
        if (new_cap > SIZE_MAX / sizeof(tuning_span_t))
            return -ENOMEM;
        if (v->on_heap) {
            np = (tuning_span_t *)realloc(v->items, new_cap * sizeof(tuning_span_t));
            if (!np)
                return -ENOMEM;
        } else {
            np = (tuning_span_t *)malloc(new_cap * sizeof(tuning_span_t));
            if (!np)
                return -ENOMEM;
            memcpy(np, v->inline_buf, v->count * sizeof(tuning_span_t));
            v->on_heap = true;
        }
        v->items = np;
        v->cap = new_cap;
    }
    v->items[v->count].start = start;
    v->items[v->count].end = end;
    v->count++;
    return 0;
}

static void tuning_sort_spans(tuning_span_t *a, size_t n)
{
    size_t i;
    if (n < 2u)
        return;
    for (i = n / 2u; i > 0u; --i) {
        size_t root = i - 1u;
        for (;;) {
            size_t child = root * 2u + 1u;
            if (child >= n)
                break;
            if (child + 1u < n && a[child].start < a[child + 1u].start)
                child++;
            if (a[root].start < a[child].start) {
                tuning_span_t tmp = a[root];
                a[root] = a[child];
                a[child] = tmp;
                root = child;
            } else {
                break;
            }
        }
    }
    for (i = n - 1u; i > 0u; --i) {
        tuning_span_t tmp = a[0];
        size_t root = 0u;
        a[0] = a[i];
        a[i] = tmp;
        for (;;) {
            size_t child = root * 2u + 1u;
            if (child >= i)
                break;
            if (child + 1u < i && a[child].start < a[child + 1u].start)
                child++;
            if (a[root].start < a[child].start) {
                tmp = a[root];
                a[root] = a[child];
                a[child] = tmp;
                root = child;
            } else {
                break;
            }
        }
    }
}

static bool tuning_cand_less(const tuning_reloc_cand_t *a, const tuning_reloc_cand_t *b)
{
    if (a->off != b->off)
        return a->off < b->off;
    return a->sz < b->sz;
}

static void tuning_sort_cands(tuning_reloc_cand_t *a, size_t n)
{
    size_t i;
    if (n < 2u)
        return;
    for (i = n / 2u; i > 0u; --i) {
        size_t root = i - 1u;
        for (;;) {
            size_t child = root * 2u + 1u;
            if (child >= n)
                break;
            if (child + 1u < n && tuning_cand_less(&a[child], &a[child + 1u]))
                child++;
            if (tuning_cand_less(&a[root], &a[child])) {
                tuning_reloc_cand_t tmp = a[root];
                a[root] = a[child];
                a[child] = tmp;
                root = child;
            } else {
                break;
            }
        }
    }
    for (i = n - 1u; i > 0u; --i) {
        tuning_reloc_cand_t tmp = a[0];
        size_t root = 0u;
        a[0] = a[i];
        a[i] = tmp;
        for (;;) {
            size_t child = root * 2u + 1u;
            if (child >= i)
                break;
            if (child + 1u < i && tuning_cand_less(&a[child], &a[child + 1u]))
                child++;
            if (tuning_cand_less(&a[root], &a[child])) {
                tmp = a[root];
                a[root] = a[child];
                a[child] = tmp;
                root = child;
            } else {
                break;
            }
        }
    }
}

static int tuning_walk_validate_entry(const uint8_t *ent, uint32_t sz,
                                      uint64_t rel_off, uint32_t count,
                                      uint32_t rem_depth, uint32_t leaf_size,
                                      uint64_t min_data,
                                      uint64_t *computed, uint32_t *ptrs,
                                      tuning_span_vec_t *spans)
{
    uint64_t elem_sz;
    uint64_t need;
    uint32_t idx;
    int rc;

    if (count == 0u || rem_depth == 0u || rem_depth > XRISP_TUNING_TRIGGER_MAX_DEPTH)
        return -EBADMSG;
    elem_sz = (rem_depth == 1u) ? (uint64_t)leaf_size : (uint64_t)XRISP_TUNING_TRIGGER_NODE_BYTES;
    if (elem_sz == 0u || (uint64_t)count > (uint64_t)sz / elem_sz)
        return -EBADMSG;
    need = (uint64_t)count * elem_sz;

    if (rel_off < min_data || rel_off >= (uint64_t)sz)
        return -EBADMSG;
    if (need > (uint64_t)sz - rel_off)
        return -EBADMSG;
    /* Strict monotonic byte budget eliminates exponential DAG blowup on malformed inputs. */
    if (need > (uint64_t)sz - *computed)
        return -EBADMSG;
    *computed += need;

    rc = tuning_span_vec_push(spans, rel_off, rel_off + need);
    if (rc != 0)
        return rc;

    if (rem_depth == 1u)
        return 0;

    for (idx = 0u; idx < count; ++idx) {
        const uint8_t *node = ent + (size_t)rel_off + (size_t)idx * XRISP_TUNING_TRIGGER_NODE_BYTES;
        int32_t cc = (int32_t)xrisp_get_le32(node + 8u);
        uint64_t co = xrisp_get_le64(node + 16u);
        if (cc <= 0 || co < min_data || co >= (uint64_t)sz)
            return -EBADMSG;
        if (*ptrs == UINT32_MAX)
            return -EOVERFLOW;
        (*ptrs)++;
        rc = tuning_walk_validate_entry(ent, sz, co, (uint32_t)cc,
                                        rem_depth - 1u, leaf_size, min_data,
                                        computed, ptrs, spans);
        if (rc != 0)
            return rc;
    }
    return 0;
}

static void tuning_walk_patch_entry(uint8_t *ent, uint64_t entry_iova,
                                    uint64_t rel_off, uint32_t count,
                                    uint32_t rem_depth)
{
    uint32_t idx;
    if (rem_depth <= 1u)
        return;
    for (idx = 0u; idx < count; ++idx) {
        uint8_t *node = ent + (size_t)rel_off + (size_t)idx * XRISP_TUNING_TRIGGER_NODE_BYTES;
        uint32_t cc = xrisp_get_le32(node + 8u);
        uint64_t co = xrisp_get_le64(node + 16u);
        xrisp_put_le64(node + 16u, entry_iova + co);
        tuning_walk_patch_entry(ent, entry_iova, co, cc, rem_depth - 1u);
    }
}

static int tuning_validate_entry_ro(const uint8_t *buf, size_t len,
                                    const tuning_reloc_cand_t *cand,
                                    uint64_t base_iova,
                                    uint32_t *out_ptrs)
{
    const xrisp_tuning_fw_trigger_desc_t *desc = cand->desc;
    const uint8_t *ent;
    int32_t tt_cnt;
    uint64_t tt_off;
    uint64_t min_data;
    int32_t root_cnt;
    uint64_t root_off;
    uint64_t computed;
    uint32_t ptrs = 2u; /* trigger_types (+0x08) and root_nodes (+hdr_size - 8) */
    tuning_span_vec_t spans;
    size_t i;
    int rc;

    if ((size_t)cand->off > len || (size_t)cand->sz > len - (size_t)cand->off)
        return -EBADMSG;
    if (cand->sz < desc->hdr_size || desc->hdr_size < 24u)
        return -EBADMSG;
    if (base_iova > UINT64_MAX - (uint64_t)cand->off
        || base_iova + (uint64_t)cand->off > UINT64_MAX - (uint64_t)cand->sz)
        return -EOVERFLOW;

    ent = buf + cand->off;
    tt_cnt = (int32_t)xrisp_get_le32(ent + 0x00u);
    tt_off = xrisp_get_le64(ent + 0x08u);
    if (tt_cnt <= 0 || (uint32_t)tt_cnt > XRISP_TUNING_TRIGGER_MAX_TYPES)
        return -EBADMSG;
    /* Exact equality with hdr_size also fail-closed rejects already-relocated buffers. */
    if (tt_off != (uint64_t)desc->hdr_size)
        return -EBADMSG;

    min_data = (uint64_t)desc->hdr_size + (uint64_t)(uint32_t)tt_cnt * 4ULL;
    if (min_data > (uint64_t)cand->sz)
        return -EBADMSG;

    root_cnt = (int32_t)xrisp_get_le32(ent + desc->hdr_size - 16u);
    root_off = xrisp_get_le64(ent + desc->hdr_size - 8u);
    if (root_cnt <= 0 || root_off < min_data || root_off >= (uint64_t)cand->sz)
        return -EBADMSG;

    computed = min_data;
    tuning_span_vec_init(&spans);
    rc = tuning_walk_validate_entry(ent, cand->sz, root_off, (uint32_t)root_cnt,
                                    desc->depth, desc->leaf_size, min_data,
                                    &computed, &ptrs, &spans);
    if (rc == 0) {
        if (computed != (uint64_t)cand->sz || spans.count == 0u) {
            rc = -EBADMSG;
        } else {
            /* Enforce an exact disjoint partition of [min_data, sz) to forbid intra-entry aliasing. */
            tuning_sort_spans(spans.items, spans.count);
            if (spans.items[0].start != min_data
                || spans.items[spans.count - 1u].end != (uint64_t)cand->sz) {
                rc = -EBADMSG;
            } else {
                for (i = 0u; i + 1u < spans.count; ++i) {
                    if (spans.items[i].end != spans.items[i + 1u].start) {
                        rc = -EBADMSG;
                        break;
                    }
                }
            }
        }
    }
    tuning_span_vec_fini(&spans);
    if (rc != 0)
        return rc;
    *out_ptrs = ptrs;
    return 0;
}

static int tuning_relocate_impl(const uint8_t *ro_buf, uint8_t *mut_buf, size_t len,
                                uint64_t base_iova, uint8_t expected_kind,
                                xrisp_tuning_reloc_stats_t *out_stats)
{
    xrisp_tuning_info_t info;
    tuning_reloc_cand_t stack_cands[1024];
    tuning_reloc_cand_t *cands = stack_cands;
    size_t cand_cnt = 0u;
    size_t cand_cap = sizeof(stack_cands) / sizeof(stack_cands[0]);
    bool cands_on_heap = false;
    uint32_t modules_matched = 0u;
    uint32_t dedup_skipped = 0u;
    uint32_t total_ptrs = 0u;
    size_t uniq_cnt = 0u;
    uint32_t i;
    size_t u;
    int rc;

    if (out_stats)
        memset(out_stats, 0, sizeof(*out_stats));
    if (!ro_buf || len == 0u || base_iova == 0u || (base_iova & 7ULL) != 0u)
        return -EINVAL;
    if (base_iova > UINT64_MAX - (uint64_t)len)
        return -EOVERFLOW;
    if (expected_kind == XRISP_TUNING_KIND_DEFAULT) {
        rc = xrisp_tuning_validate_default_bin(ro_buf, len, &info);
    } else if (expected_kind == XRISP_TUNING_KIND_SENSOR) {
        rc = xrisp_tuning_validate_sensor_bin(ro_buf, len, &info);
    } else {
        return -EINVAL;
    }
    if (rc != 0)
        return rc;

    /* Collect all candidate (data_off, data_size, desc) entries for the 21 FW trigger modules. */
    if (expected_kind == XRISP_TUNING_KIND_DEFAULT) {
        for (i = 0u; i < info.entry_count; ++i) {
            const uint8_t *ent = ro_buf + 4u + (size_t)i * XRISP_TUNING_ENTRY_BYTES;
            const xrisp_tuning_fw_trigger_desc_t *desc =
                xrisp_tuning_find_fw_trigger((const char *)(ent + 4u));
            if (!desc)
                continue;
            modules_matched++;
            if (cand_cnt == cand_cap) {
                size_t new_cap;
                tuning_reloc_cand_t *np;
                if (cand_cap > SIZE_MAX / 2u) { rc = -ENOMEM; goto out; }
                new_cap = cand_cap * 2u;
                if (new_cap > SIZE_MAX / sizeof(tuning_reloc_cand_t)) { rc = -ENOMEM; goto out; }
                if (cands_on_heap) {
                    np = (tuning_reloc_cand_t *)realloc(cands, new_cap * sizeof(tuning_reloc_cand_t));
                    if (!np) { rc = -ENOMEM; goto out; }
                } else {
                    np = (tuning_reloc_cand_t *)malloc(new_cap * sizeof(tuning_reloc_cand_t));
                    if (!np) { rc = -ENOMEM; goto out; }
                    memcpy(np, stack_cands, cand_cnt * sizeof(tuning_reloc_cand_t));
                    cands_on_heap = true;
                }
                cands = np;
                cand_cap = new_cap;
            }
            cands[cand_cnt].off = xrisp_get_le32(ent);
            cands[cand_cnt].sz = xrisp_get_le32(ent + 4u + XRISP_TUNING_NAME_BYTES);
            cands[cand_cnt].desc = desc;
            cand_cnt++;
        }
    } else {
        size_t map_off = (size_t)info.table_end_off;
        for (i = 0u; i < info.entry_count; ++i) {
            const uint8_t *ent = ro_buf + 4u + (size_t)i * XRISP_TUNING_ENTRY_BYTES;
            const xrisp_tuning_fw_trigger_desc_t *desc =
                xrisp_tuning_find_fw_trigger((const char *)ent);
            uint32_t start_idx;
            uint32_t end_idx;
            uint32_t m;
            if (!desc)
                continue;
            modules_matched++;
            start_idx = xrisp_get_le32(ent + XRISP_TUNING_NAME_BYTES);
            end_idx = xrisp_get_le32(ent + XRISP_TUNING_NAME_BYTES + 4u);
            if (start_idx > end_idx || end_idx >= info.map_count) {
                rc = -EBADMSG;
                goto out;
            }
            for (m = start_idx; m <= end_idx; ++m) {
                const uint8_t *me = ro_buf + map_off + (size_t)m * XRISP_TUNING_SENSOR_MAP_BYTES;
                if (cand_cnt >= (size_t)info.map_count) {
                    rc = -EBADMSG;
                    goto out;
                }
                if (cand_cnt == cand_cap) {
                    size_t new_cap;
                    tuning_reloc_cand_t *np;
                    if (cand_cap > SIZE_MAX / 2u) { rc = -ENOMEM; goto out; }
                    new_cap = cand_cap * 2u;
                    if (new_cap > SIZE_MAX / sizeof(tuning_reloc_cand_t)) { rc = -ENOMEM; goto out; }
                    if (cands_on_heap) {
                        np = (tuning_reloc_cand_t *)realloc(cands, new_cap * sizeof(tuning_reloc_cand_t));
                        if (!np) { rc = -ENOMEM; goto out; }
                    } else {
                        np = (tuning_reloc_cand_t *)malloc(new_cap * sizeof(tuning_reloc_cand_t));
                        if (!np) { rc = -ENOMEM; goto out; }
                        memcpy(np, stack_cands, cand_cnt * sizeof(tuning_reloc_cand_t));
                        cands_on_heap = true;
                    }
                    cands = np;
                    cand_cap = new_cap;
                }
                cands[cand_cnt].off = xrisp_get_le32(me);
                cands[cand_cnt].sz = xrisp_get_le32(me + 12u);
                cands[cand_cnt].desc = desc;
                cand_cnt++;
                if (m == UINT32_MAX)
                    break;
            }
        }
    }

    if (cand_cnt == 0u) {
        if (out_stats)
            out_stats->modules_matched = modules_matched;
        rc = 0;
        goto out;
    }

    /* Sort by (data_off, data_size), deduplicate shared map offsets, and forbid partial overlaps. */
    tuning_sort_cands(cands, cand_cnt);
    uniq_cnt = 1u;
    for (u = 1u; u < cand_cnt; ++u) {
        const tuning_reloc_cand_t *prev = &cands[uniq_cnt - 1u];
        const tuning_reloc_cand_t *cur = &cands[u];
        if (cur->off == prev->off) {
            if (cur->sz != prev->sz || cur->desc != prev->desc) {
                rc = -EBADMSG;
                goto out;
            }
            if (dedup_skipped < UINT32_MAX)
                dedup_skipped++;
        } else {
            if ((uint64_t)prev->off + (uint64_t)prev->sz > (uint64_t)cur->off) {
                rc = -EBADMSG;
                goto out;
            }
            cands[uniq_cnt++] = *cur;
        }
    }

    /* Phase 1: strictly validate every unique entry read-only before mutating a single byte. */
    for (u = 0u; u < uniq_cnt; ++u) {
        uint32_t eptrs = 0u;
        rc = tuning_validate_entry_ro(ro_buf, len, &cands[u], base_iova, &eptrs);
        if (rc != 0)
            goto out;
        if (total_ptrs > UINT32_MAX - eptrs) {
            rc = -EOVERFLOW;
            goto out;
        }
        total_ptrs += eptrs;
    }

    /* Phase 2: atomic in-place relocation to absolute R82 MPU IOVAs. */
    if (mut_buf != NULL) {
        for (u = 0u; u < uniq_cnt; ++u) {
            const xrisp_tuning_fw_trigger_desc_t *desc = cands[u].desc;
            uint8_t *ent = mut_buf + cands[u].off;
            uint64_t entry_iova = base_iova + (uint64_t)cands[u].off;
            uint64_t tt_off = xrisp_get_le64(ent + 0x08u);
            uint32_t root_cnt = xrisp_get_le32(ent + desc->hdr_size - 16u);
            uint64_t root_off = xrisp_get_le64(ent + desc->hdr_size - 8u);

            xrisp_put_le64(ent + 0x08u, entry_iova + tt_off);
            xrisp_put_le64(ent + desc->hdr_size - 8u, entry_iova + root_off);
            tuning_walk_patch_entry(ent, entry_iova, root_off, root_cnt, desc->depth);
        }
    }

    if (out_stats) {
        out_stats->modules_matched = modules_matched;
        out_stats->entries_relocated = (uint32_t)uniq_cnt;
        out_stats->entries_dedup_skipped = dedup_skipped;
        out_stats->ptrs_relocated = total_ptrs;
    }
    rc = 0;

out:
    if (cands_on_heap)
        free(cands);
    return rc;
}

int xrisp_tuning_relocate_fw_triggers(uint8_t *buf, size_t len,
                                      uint64_t base_iova,
                                      uint8_t expected_kind,
                                      xrisp_tuning_reloc_stats_t *out_stats)
{
    return tuning_relocate_impl(buf, buf, len, base_iova, expected_kind, out_stats);
}

int xrisp_tuning_verify_fw_triggers_ro(const uint8_t *buf, size_t len,
                                       uint64_t base_iova,
                                       uint8_t expected_kind,
                                       xrisp_tuning_reloc_stats_t *out_stats)
{
    return tuning_relocate_impl(buf, NULL, len, base_iova, expected_kind, out_stats);
}

int xrisp_step9_validate_mode_and_port(uint8_t cam_id, int32_t sensor_mode,
                                       uint32_t hal_fmt, uint8_t hal_node_id,
                                       uint16_t hal_port_id)
{
    bool is_raw10 = (hal_fmt == XRISP_HAL_FMT_RAW10_PACKED
                     || hal_fmt == XRISP_HAL_FMT_RAW10_UNPACKED);
    bool is_raw14 = (hal_fmt == XRISP_HAL_FMT_RAW14_PACKED
                     || hal_fmt == XRISP_HAL_FMT_RAW14_UNPACKED);

    const xrisp_camera_raw10_profile_t *prof;

    if (cam_id >= XRISP_ISP_CAMERA_NUM)
        return -ERANGE;
    if (sensor_mode < 0 || sensor_mode > 63)
        return -ERANGE;
    prof = xrisp_camera_get_raw10_profile(cam_id);
    if (prof && sensor_mode > (int32_t)prof->max_mode_idx)
        return -ERANGE;
    if (cam_id == XRISP_STEP9_DEFAULT_CAM_ID) {
        /* Forbid s5kjn1 mode[6]: 4080x3072 header vs 3680x2760 regs -> MIPI fault 0x81fffd0c/0f. */
        if (sensor_mode == XRISP_STEP9_FORBIDDEN_S5KJN1_MODE6)
            return -ENOTSUP;
    }
    if (!is_raw10 && !is_raw14)
        return -EINVAL;
    if (is_raw14 && cam_id != 0u)
        return -ENOTSUP;
    if (hal_node_id == XRISP_HAL_NODE_CAM_MODULE || hal_node_id != XRISP_HAL_NODE_FE)
        return -EINVAL;
    /* Forbid out_fe_fullraw_l (hal=59, fw=11) and raw fw_port_id 11/12 on RAW10. */
    if (is_raw10 && (hal_port_id == XRISP_HAL_PORT_FE_FULLRAW_L
                     || hal_port_id == XRISP_FW_PORT_FE_FULLRAW_L
                     || hal_port_id == XRISP_FW_PORT_FE_FULLRAW_S))
        return -ENOTSUP;
    if (hal_port_id != XRISP_HAL_PORT_FE_SDI_IMGRAW0)
        return -ENOTSUP;
    return 0;
}

int xrisp_raw_axi_stride(uint32_t width, uint8_t raw_bits, bool packed,
                         size_t *out_stride)
{
    size_t row_bytes;
    size_t beats;

    if (!out_stride || width == 0u || width > XRISP_RAW_MAX_WIDTH)
        return -EINVAL;

    if (!packed) {
        if (raw_bits != 10u && raw_bits != 12u && raw_bits != 14u)
            return -EINVAL;
        row_bytes = (size_t)width * 2u;
    } else if (raw_bits == 10u) {
        if ((width % 4u) != 0u)
            return -EINVAL;
        row_bytes = ((size_t)(width & ~3u) + (size_t)(width >> 2u));
    } else if (raw_bits == 12u) {
        if ((width % 2u) != 0u)
            return -EINVAL;
        row_bytes = ((size_t)(width & ~1u) + (size_t)(width >> 1u));
    } else if (raw_bits == 14u) {
        if ((width % 4u) != 0u)
            return -EINVAL;
        row_bytes = (size_t)(width >> 2u) * 7u;
    } else {
        return -EINVAL;
    }

    if (row_bytes > SIZE_MAX - (XRISP_STEP9_AXI_BEAT_BYTES - 1u))
        return -EOVERFLOW;
    beats = (row_bytes + (XRISP_STEP9_AXI_BEAT_BYTES - 1u)) >> 4u;
    *out_stride = beats << 4u;
    return 0;
}

static int hal_fmt_to_raw_params(uint32_t hal_fmt, uint8_t *out_bits, bool *out_packed)
{
    switch (hal_fmt) {
    case XRISP_HAL_FMT_RAW10_PACKED:
        *out_bits = 10u; *out_packed = true;  return 0;
    case XRISP_HAL_FMT_RAW10_UNPACKED:
        *out_bits = 10u; *out_packed = false; return 0;
    case XRISP_HAL_FMT_RAW12_PACKED:
        *out_bits = 12u; *out_packed = true;  return 0;
    case XRISP_HAL_FMT_RAW12_UNPACKED:
        *out_bits = 12u; *out_packed = false; return 0;
    case XRISP_HAL_FMT_RAW14_PACKED:
        *out_bits = 14u; *out_packed = true;  return 0;
    case XRISP_HAL_FMT_RAW14_UNPACKED:
        *out_bits = 14u; *out_packed = false; return 0;
    default:
        return -EINVAL;
    }
}

int xrisp_os4_raw_pixels_to_byte_stride(uint32_t hal_fmt, uint32_t pixel_stride,
                                        size_t *out_byte_stride)
{
    uint8_t bits = 0u;
    bool packed = false;
    int rc;

    if (!out_byte_stride)
        return -EINVAL;
    rc = hal_fmt_to_raw_params(hal_fmt, &bits, &packed);
    if (rc != 0)
        return rc;
    return xrisp_raw_axi_stride(pixel_stride, bits, packed, out_byte_stride);
}

int xrisp_os4_raw_byte_stride_to_pixels(uint32_t hal_fmt, uint32_t width,
                                        uint32_t byte_stride,
                                        uint32_t *out_pixel_stride)
{
    uint8_t bits = 0u;
    bool packed = false;
    size_t min_bytes = 0u;
    size_t verify_bytes = 0u;
    uint64_t px = 0u;
    int rc;

    if (!out_pixel_stride || width == 0u || width > XRISP_RAW_MAX_WIDTH)
        return -EINVAL;
    if (byte_stride == 0u || (byte_stride % XRISP_STEP9_AXI_BEAT_BYTES) != 0u)
        return -EINVAL;
    rc = hal_fmt_to_raw_params(hal_fmt, &bits, &packed);
    if (rc != 0)
        return rc;
    rc = xrisp_raw_axi_stride(width, bits, packed, &min_bytes);
    if (rc != 0)
        return rc;
    if ((size_t)byte_stride < min_bytes)
        return -EINVAL;
    if ((size_t)byte_stride == min_bytes) {
        *out_pixel_stride = width;
        return 0;
    }

    if (!packed) {
        px = (uint64_t)byte_stride / 2ULL;
    } else if (bits == 10u) {
        px = (((uint64_t)byte_stride * 4ULL) / 5ULL) & ~3ULL;
    } else if (bits == 12u) {
        px = (((uint64_t)byte_stride * 2ULL) / 3ULL) & ~1ULL;
    } else if (bits == 14u) {
        px = (((uint64_t)byte_stride * 4ULL) / 7ULL) & ~3ULL;
    } else {
        return -EINVAL;
    }

    if (px < (uint64_t)width)
        return -EINVAL;
    if (px > (uint64_t)XRISP_RAW_MAX_WIDTH)
        return -ERANGE;
    rc = xrisp_raw_axi_stride((uint32_t)px, bits, packed, &verify_bytes);
    if (rc != 0 || verify_bytes != (size_t)byte_stride)
        return -EINVAL;
    *out_pixel_stride = (uint32_t)px;
    return 0;
}

static int add_page_aligned_u64(uint64_t *acc, uint64_t bytes)
{
    uint64_t aligned;
    if (bytes == 0u)
        return 0;
    if (bytes > UINT64_MAX - 4095ULL)
        return -EOVERFLOW;
    aligned = (bytes + 4095ULL) & ~4095ULL;
    if (*acc > UINT64_MAX - aligned)
        return -EOVERFLOW;
    *acc += aligned;
    return 0;
}

int xrisp_step9_mpu_region_bytes(size_t sm_len,
                                 size_t default_tuning_len,
                                 size_t sensor_tuning_len,
                                 uint32_t reserved_buf_size,
                                 uint64_t *out_total)
{
    uint64_t total = 0u;
    uint64_t resv_aligned = 0u;
    int rc;

    if (out_total)
        *out_total = 0u;
    if (sm_len < XRISP_SENSORMOD_HDR_SIZE || default_tuning_len == 0u)
        return -EINVAL;
    if (sm_len > (size_t)XRISP_CBM_REGION_64MB_SIZE
        || default_tuning_len > (size_t)XRISP_CBM_REGION_64MB_SIZE
        || sensor_tuning_len > (size_t)XRISP_CBM_REGION_64MB_SIZE)
        return -EFBIG;

    if (reserved_buf_size > 0u) {
        if ((uint64_t)reserved_buf_size > (uint64_t)XRISP_CBM_REGION_64MB_SIZE)
            return -EFBIG;
        resv_aligned = ((uint64_t)reserved_buf_size + (XRISP_STEP9_RESV_ALIGN_BYTES - 1u))
                       & ~(uint64_t)(XRISP_STEP9_RESV_ALIGN_BYTES - 1u);
    }

    /* probe_sm + fresh init_sm + eeprom_r(64K scratch alloc) + eeprom_w(128K alloc) */
    rc = add_page_aligned_u64(&total, (uint64_t)sm_len);
    if (rc == 0) rc = add_page_aligned_u64(&total, (uint64_t)sm_len);
    if (rc == 0) rc = add_page_aligned_u64(&total, (uint64_t)XRISP_STEP9_EEPROM_READ_SCRATCH_ALLOC);
    if (rc == 0) rc = add_page_aligned_u64(&total, (uint64_t)XRISP_EEPROM_WRITE_ALLOC_BYTES);
    /* default.bin (+87/+95) + optional sensor.bin (+99/+107) */
    if (rc == 0) rc = add_page_aligned_u64(&total, (uint64_t)default_tuning_len);
    if (rc == 0) rc = add_page_aligned_u64(&total, (uint64_t)sensor_tuning_len);
    /* mss_buf + link_desc + port_b(4K) + ext_port_desc + cmd_dma(4K) + pipe_setting(44K) + stream_on_set + ext_buf_desc */
    if (rc == 0) rc = add_page_aligned_u64(&total, (uint64_t)XRISP_OS4_MSS_BUF_ALLOC_BYTES);
    if (rc == 0) rc = add_page_aligned_u64(&total, 4096ULL);
    if (rc == 0) rc = add_page_aligned_u64(&total, (uint64_t)XRISP_OS4_PORT_B_ALLOC_BYTES);
    if (rc == 0) rc = add_page_aligned_u64(&total, 4096ULL);
    if (rc == 0) rc = add_page_aligned_u64(&total, (uint64_t)XRISP_OS4_CMD_DMA_ALLOC_BYTES);
    if (rc == 0) rc = add_page_aligned_u64(&total, (uint64_t)XRISP_OS4_PIPE_SETTING_ALLOC_BYTES);
    if (rc == 0) rc = add_page_aligned_u64(&total, (uint64_t)XRISP_OS4_STREAM_ON_SETTINGS_ALLOC);
    if (rc == 0) rc = add_page_aligned_u64(&total, 4096ULL);
    /* hal_meta(128K) + fw_meta(128K) + optional _Reserved */
    if (rc == 0) rc = add_page_aligned_u64(&total, (uint64_t)XRISP_OS4_META_SLAB_ALLOC_BYTES);
    if (rc == 0) rc = add_page_aligned_u64(&total, (uint64_t)XRISP_OS4_META_SLAB_ALLOC_BYTES);
    if (rc == 0) rc = add_page_aligned_u64(&total, resv_aligned);
    if (rc != 0)
        return rc;

    if (out_total)
        *out_total = total;
    if (total > (uint64_t)XRISP_CBM_REGION_64MB_SIZE)
        return -EFBIG;
    return 0;
}

int xrisp_step9_plan_mpu_regions(size_t sm_len,
                                 uint32_t eeprom_read_alloc_bytes,
                                 size_t ois_fw_alloc_bytes,
                                 size_t default_tuning_len,
                                 size_t sensor_tuning_len,
                                 xrisp_step9_mpu_plan_t *out_plan)
{
    xrisp_step9_mpu_plan_t pl;
    uint64_t primary = 0u;
    uint64_t sns_pg = 0u;
    uint32_t ee_r_alloc;
    int rc;

    if (!out_plan)
        return -EINVAL;
    memset(&pl, 0, sizeof(pl));
    memset(out_plan, 0, sizeof(*out_plan));

    if (sm_len < XRISP_SENSORMOD_HDR_SIZE || default_tuning_len == 0u)
        return -EINVAL;
    if (sm_len > (size_t)XRISP_CBM_REGION_64MB_SIZE
        || default_tuning_len > (size_t)XRISP_CBM_REGION_64MB_SIZE
        || ois_fw_alloc_bytes > (size_t)XRISP_OIS_FW_MAX_BYTES)
        return -EFBIG;
    if (sensor_tuning_len > (size_t)XRISP_CBM_REGION_128MB_SIZE)
        return -EFBIG;

    ee_r_alloc = (eeprom_read_alloc_bytes != 0u)
                     ? eeprom_read_alloc_bytes
                     : XRISP_STEP9_EEPROM_READ_SCRATCH_ALLOC;
    if ((ee_r_alloc & (XRISP_FW_BUF_ALLOC_ALIGN_BYTES - 1u)) != 0u)
        return -EINVAL;
    if (ee_r_alloc > XRISP_EEPROM_READ_MAX_BYTES)
        return -EFBIG;
    if ((ois_fw_alloc_bytes & (size_t)(XRISP_FW_BUF_ALLOC_ALIGN_BYTES - 1u)) != 0u)
        return -EINVAL;

    /* Primary 64MB (46 MiB) region: 2x sm + eeprom_r + eeprom_w + optional ois + default.bin + ctrl/meta. */
    rc = add_page_aligned_u64(&primary, (uint64_t)sm_len);
    if (rc == 0) rc = add_page_aligned_u64(&primary, (uint64_t)sm_len);
    if (rc == 0) rc = add_page_aligned_u64(&primary, (uint64_t)ee_r_alloc);
    if (rc == 0) rc = add_page_aligned_u64(&primary, (uint64_t)XRISP_EEPROM_WRITE_ALLOC_BYTES);
    if (rc == 0 && ois_fw_alloc_bytes > 0u)
        rc = add_page_aligned_u64(&primary, (uint64_t)ois_fw_alloc_bytes);
    if (rc == 0) rc = add_page_aligned_u64(&primary, (uint64_t)default_tuning_len);
    if (rc == 0) rc = add_page_aligned_u64(&primary, (uint64_t)XRISP_OS4_MSS_BUF_ALLOC_BYTES);
    if (rc == 0) rc = add_page_aligned_u64(&primary, 4096ULL);
    if (rc == 0) rc = add_page_aligned_u64(&primary, (uint64_t)XRISP_OS4_PORT_B_ALLOC_BYTES);
    if (rc == 0) rc = add_page_aligned_u64(&primary, 4096ULL);
    if (rc == 0) rc = add_page_aligned_u64(&primary, (uint64_t)XRISP_OS4_CMD_DMA_ALLOC_BYTES);
    if (rc == 0) rc = add_page_aligned_u64(&primary, (uint64_t)XRISP_OS4_PIPE_SETTING_ALLOC_BYTES);
    if (rc == 0) rc = add_page_aligned_u64(&primary, (uint64_t)XRISP_OS4_STREAM_ON_SETTINGS_ALLOC);
    if (rc == 0) rc = add_page_aligned_u64(&primary, 4096ULL);
    if (rc == 0) rc = add_page_aligned_u64(&primary, (uint64_t)XRISP_OS4_META_SLAB_ALLOC_BYTES);
    if (rc == 0) rc = add_page_aligned_u64(&primary, (uint64_t)XRISP_OS4_META_SLAB_ALLOC_BYTES);
    if (rc != 0)
        return rc;
    if (primary > (uint64_t)XRISP_CBM_REGION_64MB_SIZE)
        return -EFBIG;

    if (sensor_tuning_len > 0u) {
        rc = add_page_aligned_u64(&sns_pg, (uint64_t)sensor_tuning_len);
        if (rc != 0)
            return rc;
        if (sns_pg > (uint64_t)XRISP_CBM_REGION_128MB_SIZE)
            return -EFBIG;

        /*
         * Keep single 46 MiB region when sensor_tuning_bin fits alongside 4 MiB of
         * dynamic FE:65/66 inter_buf headroom (cam 1 s5kjn1 25 MiB, cam 3 ov32b 15 MiB).
         * Otherwise place sensor_tuning_bin in a dedicated XRISP_REGION_TYPE_128MB
         * (80 MiB) dynamic MPU region (cam 2 imx858 42-58 MiB, cam 0 ovx9100 83.2 MiB).
         */
        if (sns_pg <= (uint64_t)XRISP_CBM_REGION_64MB_SIZE - primary
            && primary + sns_pg <= (uint64_t)XRISP_CBM_REGION_64MB_SIZE
                                       - (uint64_t)XRISP_STEP9_INTER_BUF_HEADROOM_BYTES) {
            pl.primary_region_bytes = primary + sns_pg;
            pl.tuning_region_bytes = 0u;
            pl.total_mpu_bytes = pl.primary_region_bytes;
            pl.split_sensor_tuning = 0u;
        } else {
            pl.primary_region_bytes = primary;
            pl.tuning_region_bytes = sns_pg;
            pl.total_mpu_bytes = primary + sns_pg;
            pl.split_sensor_tuning = 1u;
        }
    } else {
        pl.primary_region_bytes = primary;
        pl.tuning_region_bytes = 0u;
        pl.total_mpu_bytes = primary;
        pl.split_sensor_tuning = 0u;
    }

    *out_plan = pl;
    return 0;
}

int xrisp_os4_build_mss_buf(uint64_t mss_iova, uint32_t sensor_count,
                            uint8_t *out_buf, size_t out_cap)
{
    size_t need;

    /*
     * Firmware mss_init @ 0x8008a7ac executes `ldr w0, [x0, #4]; cbnz w0, ok`.
     * sensor_count == 0 logs 'mss sensor count = 0!' and triggers fatal
     * `Assert: fail to mss init!` at 0x800a35d0.
     */
    if (!out_buf || mss_iova == 0u || (mss_iova & 7ULL) != 0u)
        return -EINVAL;
    if (sensor_count == 0u || sensor_count > XRISP_ISP_CAMERA_NUM)
        return -EINVAL;
    need = (size_t)XRISP_OS4_MSS_HDR_SIZE + (size_t)sensor_count * XRISP_OS4_MSS_ENTRY_SIZE;
    if (out_cap < need)
        return -ENOSPC;
    if (mss_iova > UINT64_MAX - (uint64_t)need)
        return -EOVERFLOW;

    memset(out_buf, 0, out_cap);
    xrisp_put_le32(out_buf + 0u, (out_cap > (size_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)out_cap);
    xrisp_put_le32(out_buf + 4u, sensor_count);
    xrisp_put_le64(out_buf + 16u, mss_iova + (uint64_t)XRISP_OS4_MSS_HDR_SIZE);
    xrisp_put_le32(out_buf + 24u, sensor_count * XRISP_OS4_MSS_ENTRY_SIZE);
    return 0;
}

static void write_mss_cbp_entry(uint8_t *dst, uint32_t type, uint32_t cam_id,
                                uint64_t ring_iova, uint32_t ring_len,
                                uint32_t elem_size)
{
    memset(dst, 0, XRISP_OS4_MSS_ENTRY_SIZE);
    xrisp_put_le32(dst + 0x00u, type);
    xrisp_put_le32(dst + 0x04u, cam_id);
    xrisp_put_le32(dst + 0x08u, XRISP_OS4_MSS_CBP_STATUS_READY);
    xrisp_put_le64(dst + 0x10u, ring_iova);
    xrisp_put_le64(dst + 0x18u, 0ULL);
    xrisp_put_le32(dst + 0x20u, ring_len);
    xrisp_put_le32(dst + 0x24u, ring_len * elem_size);
    xrisp_put_le32(dst + 0x30u, 0u); /* write_idx = 0 */
    xrisp_put_le32(dst + 0x34u, 0u); /* read_idx = 0 */
    dst[0x38u] = 1u;                 /* is_empty = 1 (first write lands at slot 0 then clears) */
}

int xrisp_os4_build_mss_buf_for_cam(uint64_t mss_iova, uint8_t cam_id,
                                    uint8_t *out_buf, size_t out_cap)
{
    const uint32_t types[XRISP_OS4_MSS_CBP_COUNT] = {
        XRISP_OS4_MSS_TYPE_SENSOR_TEMP,
        XRISP_OS4_MSS_TYPE_AF_DAC,
        XRISP_OS4_MSS_TYPE_INT_OIS,
        XRISP_OS4_MSS_TYPE_INT_OIS
    };
    const uint32_t cam_ids[XRISP_OS4_MSS_CBP_COUNT] = {
        (uint32_t)cam_id,
        (uint32_t)cam_id,
        (uint32_t)cam_id,
        XRISP_OS4_MSS_INT_OIS_FW_CAM_ID
    };
    const uint32_t elem_sizes[XRISP_OS4_MSS_CBP_COUNT] = {
        XRISP_OS4_MSS_ELEM_SIZE_SENSOR_TEMP,
        XRISP_OS4_MSS_ELEM_SIZE_AF_DAC,
        XRISP_OS4_MSS_ELEM_SIZE_INT_OIS,
        XRISP_OS4_MSS_ELEM_SIZE_INT_OIS
    };
    uint64_t ring_off = (uint64_t)XRISP_OS4_MSS_RING_BASE_OFF;
    uint32_t i;

    /*
     * Firmware mss_init (@ 0x8008a7ac) validates sensor_count != 0 and maps
     * ChildBufferHead[0..3] with 64B D-cache aligned ring buffers for all three
     * R82-local providers (SensorTemperature=12, AfDac=11, IntOis=7 on cam_id
     * and cam_id=4 for produce_ois_thread), preventing cis_mss_post_temp() Assert!
     * AP SensorHub consumer types (gyro/accel/ois_ext) are intentionally omitted.
     */
    if (!out_buf || mss_iova == 0u || (mss_iova & 63ULL) != 0u)
        return -EINVAL;
    if (cam_id >= XRISP_ISP_CAMERA_NUM)
        return -ERANGE;
    if (out_cap < XRISP_OS4_MSS_BUF_ALLOC_BYTES)
        return -ENOSPC;
    if (mss_iova > UINT64_MAX - (uint64_t)XRISP_OS4_MSS_BUF_ALLOC_BYTES)
        return -EOVERFLOW;

    memset(out_buf, 0, out_cap);
    xrisp_put_le32(out_buf + 0x00u, XRISP_OS4_MSS_BUF_ALLOC_BYTES);
    xrisp_put_le32(out_buf + 0x04u, XRISP_OS4_MSS_CBP_COUNT);
    xrisp_put_le64(out_buf + 0x10u, mss_iova + (uint64_t)XRISP_OS4_MSS_HDR_SIZE);
    xrisp_put_le32(out_buf + 0x18u, XRISP_OS4_MSS_CBP_COUNT * XRISP_OS4_MSS_ENTRY_SIZE);
    xrisp_put_le64(out_buf + 0x28u, mss_iova + (uint64_t)XRISP_OS4_MSS_MSG_CFG_OFF);
    xrisp_put_le32(out_buf + 0x30u, XRISP_OS4_MSS_MSG_CFG_SIZE);

    for (i = 0u; i < XRISP_OS4_MSS_CBP_COUNT; ++i) {
        uint8_t *ent = out_buf + XRISP_OS4_MSS_HDR_SIZE + (size_t)i * XRISP_OS4_MSS_ENTRY_SIZE;
        uint32_t ring_bytes = XRISP_OS4_MSS_RING_LEN * elem_sizes[i];
        write_mss_cbp_entry(ent, types[i], cam_ids[i], mss_iova + ring_off,
                            XRISP_OS4_MSS_RING_LEN, elem_sizes[i]);
        ring_off += (uint64_t)ring_bytes;
    }
    return 0;
}

int xrisp_os4_validate_link_desc(const xrisp_os4_link_desc_t *link, uint32_t hal_fmt)
{
    uint8_t sn;
    uint16_t sp;
    uint8_t dn;
    uint16_t dp;
    bool is_raw10 = (hal_fmt == XRISP_HAL_FMT_RAW10_PACKED
                     || hal_fmt == XRISP_HAL_FMT_RAW10_UNPACKED);

    if (!link)
        return -EINVAL;
    sn = link->src_hal_node_id;
    sp = link->src_hal_port_id;
    dn = link->dst_hal_node_id;
    dp = link->dst_hal_port_id;

    /* Strictly reject CAM_MODULE (255): empty port table causes ASSERT at ppm_ctx.c:7971. */
    if (sn == XRISP_HAL_NODE_CAM_MODULE || dn == XRISP_HAL_NODE_CAM_MODULE)
        return -EINVAL;
    if (!is_valid_hal_node_id(sn) || !is_valid_hal_node_id(dn))
        return -EINVAL;
    if (sn == dn)
        return -EINVAL;
    if (dn == XRISP_HAL_NODE_EXT && dp != XRISP_HAL_PORT_EXT_IN)
        return -EINVAL;
    if (sn == XRISP_HAL_NODE_EXT && sp != XRISP_HAL_PORT_EXT_OUT)
        return -EINVAL;
    if (sn == XRISP_HAL_NODE_FE && is_raw10
        && (sp == XRISP_HAL_PORT_FE_FULLRAW_L || sp == XRISP_FW_PORT_FE_FULLRAW_L
            || sp == XRISP_FW_PORT_FE_FULLRAW_S))
        return -ENOTSUP;
    return 0;
}

int xrisp_os4_build_raw_links(bool with_ae_link,
                              uint8_t *out_buf, size_t out_cap,
                              uint8_t *out_count, size_t *out_bytes)
{
    uint8_t cnt = with_ae_link ? 2u : 1u;
    size_t need = (size_t)cnt * XRISP_OS4_LINK_DESC_SIZE;

    if (!out_buf || !out_count || !out_bytes)
        return -EINVAL;
    if (out_cap < need)
        return -ENOSPC;

    /* link[0]: FE(1):50 (0x0032) -> EXT(128):1000 (0x03e8) == 01 32 00 80 e8 03 */
    out_buf[0] = XRISP_HAL_NODE_FE;
    xrisp_put_le16(out_buf + 1u, XRISP_HAL_PORT_FE_SDI_IMGRAW0);
    out_buf[3] = XRISP_HAL_NODE_EXT;
    xrisp_put_le16(out_buf + 4u, XRISP_HAL_PORT_EXT_IN);

    if (with_ae_link) {
        /* link[1]: FE(1):65 (0x0041) -> AE_SRV(16):500 (0x01f4) == 01 41 00 10 f4 01 */
        out_buf[6] = XRISP_HAL_NODE_FE;
        xrisp_put_le16(out_buf + 7u, XRISP_HAL_PORT_FE_AE_STAT0);
        out_buf[9] = XRISP_HAL_NODE_AE_SRV;
        xrisp_put_le16(out_buf + 10u, XRISP_HAL_PORT_AE_IN_HW_STATS0);
    }

    *out_count = cnt;
    *out_bytes = need;
    return 0;
}

int xrisp_os4_build_port_desc(uint32_t hal_fmt, uint32_t width, uint32_t height,
                              uint32_t plane_stride, uint32_t slice_height,
                              uint8_t node_id, uint16_t port_id,
                              uint8_t *out_buf, size_t out_cap)
{
    size_t axi_min = 0u;
    size_t row_bytes = 0u;
    uint8_t bits = 0u;
    bool packed = false;
    uint64_t total_sz;
    int rc;

    if (!out_buf)
        return -EINVAL;
    if (out_cap < XRISP_OS4_PORT_DESC_SIZE)
        return -ENOSPC;
    if (width == 0u || height == 0u || width > XRISP_RAW_MAX_WIDTH || height > XRISP_RAW_MAX_HEIGHT)
        return -EINVAL;
    /*
     * Firmware ppm_ctx.c:415 hard ASSERT: plane_stride >= width && slice_height >= height.
     * On FE:50 (fw_port_id=1), plane_stride (+0x0c) is in PIXELS (planeStrideToPixel);
     * datadma_param_parse (@ 0x800b9864) multiplies plane_stride by bpp (5/4 or 2)
     * and rounds up to 16B AXI beats to program WDMA hstride.
     */
    if (plane_stride < width || plane_stride > XRISP_RAW_MAX_WIDTH
        || slice_height < height || slice_height > XRISP_RAW_MAX_HEIGHT)
        return -EINVAL;

    rc = hal_fmt_to_raw_params(hal_fmt, &bits, &packed);
    if (rc != 0)
        return -EINVAL;
    if (bits == 12u)
        return -ENOTSUP;
    rc = xrisp_raw_axi_stride(width, bits, packed, &axi_min);
    if (rc != 0)
        return rc;
    rc = xrisp_raw_axi_stride(plane_stride, bits, packed, &row_bytes);
    if (rc != 0)
        return rc;
    if (row_bytes < axi_min || (row_bytes % XRISP_STEP9_AXI_BEAT_BYTES) != 0u)
        return -EINVAL;
    if (node_id == XRISP_HAL_NODE_CAM_MODULE || node_id != XRISP_HAL_NODE_FE)
        return -EINVAL;
    if (bits == 10u && (port_id == XRISP_HAL_PORT_FE_FULLRAW_L
                        || port_id == XRISP_FW_PORT_FE_FULLRAW_L
                        || port_id == XRISP_FW_PORT_FE_FULLRAW_S))
        return -ENOTSUP;
    if (port_id != XRISP_HAL_PORT_FE_SDI_IMGRAW0)
        return -ENOTSUP;
    /*
     * Firmware datadma_param_parse (@ 0x800b9864) only applies plane_stride (+0x134)
     * on FE:50 for pack_fmt 1/2 (RAW10); RAW14 always derives WDMA hstride from width.
     * Reject padded plane_stride > width for RAW14 to prevent silent row skew.
     */
    if (bits == 14u && plane_stride != width)
        return -ENOTSUP;

    total_sz = (uint64_t)row_bytes * (uint64_t)slice_height;
    if (total_sz == 0u || total_sz > (uint64_t)UINT32_MAX)
        return -EOVERFLOW;

    memset(out_buf, 0, XRISP_OS4_PORT_DESC_SIZE);
    xrisp_put_le32(out_buf + 0x00u, hal_fmt);
    xrisp_put_le32(out_buf + 0x04u, width);
    xrisp_put_le32(out_buf + 0x08u, height);
    xrisp_put_le32(out_buf + 0x0cu, plane_stride);
    xrisp_put_le32(out_buf + 0x10u, slice_height);
    out_buf[0x4eu] = 0u; /* compression = 0 */
    xrisp_put_le32(out_buf + 0x4fu, 0u); /* compression_ratio = 0 */
    out_buf[0x53u] = 0u; /* afbc_mode = 0 */
    xrisp_put_le32(out_buf + 0x54u, (uint32_t)total_sz);
    out_buf[0x58u] = node_id;
    xrisp_put_le16(out_buf + 0x59u, port_id);
    out_buf[0x5bu] = 0u;
    return 0;
}

int xrisp_os4_build_cam_buffer(uint64_t raw_iova, uint32_t hal_fmt,
                               uint32_t width, uint32_t height,
                               uint32_t plane_stride, uint32_t slice_height,
                               uint8_t node_id, uint16_t port_id,
                               uint8_t *out_buf, size_t out_cap)
{
    uint64_t total_sz;
    int rc;

    if (!out_buf || raw_iova == 0u || (raw_iova & 15ULL) != 0u)
        return -EINVAL;
    if (out_cap < XRISP_OS4_CAM_BUFFER_SIZE)
        return -ENOSPC;

    memset(out_buf, 0, XRISP_OS4_CAM_BUFFER_SIZE);
    rc = xrisp_os4_build_port_desc(hal_fmt, width, height, plane_stride, slice_height,
                                   node_id, port_id, out_buf + 0x08u, XRISP_OS4_PORT_DESC_SIZE);
    if (rc != 0) {
        memset(out_buf, 0, XRISP_OS4_CAM_BUFFER_SIZE);
        return rc;
    }
    total_sz = (uint64_t)xrisp_get_le32(out_buf + 0x5cu);
    if (raw_iova > UINT64_MAX - total_sz) {
        memset(out_buf, 0, XRISP_OS4_CAM_BUFFER_SIZE);
        return -EOVERFLOW;
    }
    xrisp_put_le64(out_buf + 0x00u, raw_iova);
    return 0;
}

int xrisp_os4_build_pipe_setting_ex(uint32_t use_case, uint32_t sub_mode,
                                    int32_t sensor_mode,
                                    uint8_t realtime_en, uint8_t batch_buf_nr,
                                    uint8_t *out_buf, size_t out_cap,
                                    size_t *out_len)
{
    if (!out_buf || !out_len)
        return -EINVAL;
    if (out_cap < XRISP_OS4_PIPE_SETTING_SIZE)
        return -ENOSPC;
    /* Firmware @ 0x8005dfe4 asserts batch_buf_nr != 0 when use_case == 1 (HFR). */
    if (use_case == 1u && batch_buf_nr == 0u)
        return -EINVAL;
    /* Firmware @ 0x800507c8 requires ext_port_cnt == 4 when sub_mode == 0x10 (MFNR). */
    if (sub_mode == 0x10u)
        return -ENOTSUP;
    if (sensor_mode < 0 || sensor_mode > 63)
        return -ERANGE;
    if (realtime_en > 1u)
        return -EINVAL;

    memset(out_buf, 0, XRISP_OS4_PIPE_SETTING_SIZE);
    xrisp_put_le32(out_buf + 0x00u, use_case);
    xrisp_put_le32(out_buf + 0x04u, sub_mode);
    /* Stock PackPipelineSetting (@ 0x46764) -> isp_firmware ppl_create_pipe (@ 0x8005e158). */
    xrisp_put_le32(out_buf + 0x0cu, (uint32_t)sensor_mode);
    out_buf[0x10u] = realtime_en;
    out_buf[0x31u] = 0u; /* opmode_0x9000_en = 0 */
    out_buf[0x34u] = 0u; /* opmode_0x9000_p0 = 0 */
    out_buf[0x35u] = 0u; /* opmode_0x9000_p1 = 0 */
    out_buf[0x36u] = batch_buf_nr;
    out_buf[0x37u] = 0u; /* out_port_flags = 0 */
    out_buf[0x38u] = 0u; /* motion_table_cnt = 0 (2 * 20,701 B zeroed) */
    *out_len = XRISP_OS4_PIPE_SETTING_SIZE;
    return 0;
}

int xrisp_os4_build_pipe_setting(uint32_t use_case, uint32_t sub_mode,
                                 uint8_t realtime_en, uint8_t batch_buf_nr,
                                 uint8_t *out_buf, size_t out_cap,
                                 size_t *out_len)
{
    return xrisp_os4_build_pipe_setting_ex(use_case, sub_mode, 0, realtime_en, batch_buf_nr,
                                           out_buf, out_cap, out_len);
}

void xrisp_os4_fill_default_fw_meta_section_index(uint8_t out_sect[XRISP_OS4_FW_META_SECT_LEN])
{
    if (!out_sect)
        return;
    /*
     * ISP_CREATE_PIPE +0x77 (wire +0x83) carries 0-based entry[] selectors (0..4)
     * indexed into metadata_root[slot].entries[idx] by firmware get_hal_tagmeta
     * (@ 0x800b0ef8), NOT the section-count vector from OnReportFwMetaSectionNum.
     * Single-pipeline metadata slabs populate count=1 (only entry[0]), so all 8
     * selectors MUST be 0 to avoid reading NULL entry[1] on ISP_REQUEST req_id=1.
     */
    memset(out_sect, 0, XRISP_OS4_FW_META_SECT_LEN);
}

int xrisp_os4_parse_port_desc(const uint8_t *buf, size_t len, xrisp_os4_port_desc_t *out_desc)
{
    xrisp_os4_port_desc_t d;
    size_t p;

    if (!buf || !out_desc)
        return -EINVAL;
    if (len < XRISP_OS4_PORT_DESC_SIZE)
        return -EBADMSG;

    memset(&d, 0, sizeof(d));
    d.format = xrisp_get_le32(buf + 0x00u);
    for (p = 0u; p < 4u; ++p) {
        const uint8_t *pl = buf + 0x04u + p * XRISP_OS4_PLANE_INFO_SIZE;
        d.planes[p].width = xrisp_get_le32(pl + 0x00u);
        d.planes[p].height = xrisp_get_le32(pl + 0x04u);
        d.planes[p].plane_stride = xrisp_get_le32(pl + 0x08u);
        d.planes[p].slice_height = xrisp_get_le32(pl + 0x0cu);
        d.planes[p].reserved[0] = pl[0x10u];
        d.planes[p].reserved[1] = pl[0x11u];
    }
    d.reserved0[0] = buf[0x4cu];
    d.reserved0[1] = buf[0x4du];
    d.compression = buf[0x4eu];
    d.compression_ratio = (int32_t)xrisp_get_le32(buf + 0x4fu);
    d.afbc_mode = buf[0x53u];
    d.size = xrisp_get_le32(buf + 0x54u);
    d.node_id = buf[0x58u];
    d.port_id = xrisp_get_le16(buf + 0x59u);
    d.reserved1 = buf[0x5bu];

    if (d.size == 0u || d.node_id == XRISP_HAL_NODE_CAM_MODULE)
        return -EBADMSG;
    if (d.size > XRISP_VDEV_MAX_PAYLOAD)
        return -EFBIG;
    *out_desc = d;
    return 0;
}

bool xrisp_os4_inter_buf_needs_mpu(const xrisp_os4_port_desc_t *desc)
{
    if (!desc)
        return false;
    /* isp_firmware ppl_streamon @ 0x8005d6f0 cache-invalidates FE:65/66 (out_fe_ae_stat0/1) on R82. */
    return (desc->node_id == XRISP_HAL_NODE_FE
            && (desc->port_id == XRISP_HAL_PORT_FE_AE_STAT0
                || desc->port_id == XRISP_HAL_PORT_FE_AE_STAT1));
}

int xrisp_os4_pack_inter_cam_buffer(uint64_t buf_iova, uint32_t alloc_size,
                                    const uint8_t raw_port_desc[XRISP_OS4_PORT_DESC_SIZE],
                                    uint8_t *out_buf, size_t out_cap)
{
    xrisp_os4_port_desc_t pdesc;
    int rc;

    if (!raw_port_desc || !out_buf || buf_iova == 0u || (buf_iova & 15ULL) != 0u
        || alloc_size == 0u)
        return -EINVAL;
    if (out_cap < XRISP_OS4_CAM_BUFFER_SIZE)
        return -ENOSPC;
    if (alloc_size > XRISP_VDEV_MAX_PAYLOAD)
        return -EFBIG;
    if (buf_iova > UINT64_MAX - (uint64_t)alloc_size)
        return -EOVERFLOW;

    rc = xrisp_os4_parse_port_desc(raw_port_desc, XRISP_OS4_PORT_DESC_SIZE, &pdesc);
    if (rc != 0)
        return rc;
    if (pdesc.size > alloc_size)
        return -ENOSPC;

    memset(out_buf, 0, XRISP_OS4_CAM_BUFFER_SIZE);
    xrisp_put_le64(out_buf + 0x00u, buf_iova);
    memcpy(out_buf + 0x08u, raw_port_desc, XRISP_OS4_PORT_DESC_SIZE);
    return 0;
}

const uint32_t *xrisp_os4_meta_slot_sizes(size_t *out_count)
{
    if (out_count)
        *out_count = XRISP_OS4_META_SLOT_COUNT;
    return g_os4_meta_slot_sizes;
}

int xrisp_os4_meta_slot_offset(uint32_t slot_idx, size_t *out_off)
{
    size_t off = XRISP_OS4_META_ROOT_SIZE;
    uint32_t i;

    if (!out_off || slot_idx >= XRISP_OS4_META_SLOT_COUNT)
        return -EINVAL;
    for (i = 0u; i < slot_idx; ++i)
        off += ((size_t)g_os4_meta_slot_sizes[i] + 63u) & ~(size_t)63u;
    *out_off = off;
    return 0;
}

int xrisp_os4_build_meta_slab_ex(uint64_t slab_iova,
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
                                 size_t *out_len)
{
    uint32_t i;

    if (!out_buf || !out_len || slab_iova == 0u || (slab_iova & 7ULL) != 0u)
        return -EINVAL;
    if (out_cap < XRISP_OS4_META_ALIGNED_USED_BYTES)
        return -ENOSPC;
    if (slab_iova > UINT64_MAX - (uint64_t)XRISP_OS4_META_ALIGNED_USED_BYTES)
        return -EOVERFLOW;

    if (populate_hal_tags) {
        if (req_id == 0u)
            return -EINVAL;
        if (sensor_id < 0 || sensor_id >= (int32_t)XRISP_ISP_CAMERA_NUM)
            return -ERANGE;
        if (sensor_mode < 0 || sensor_mode > 63)
            return -ERANGE;
        if (sensor_id == (int32_t)XRISP_STEP9_DEFAULT_CAM_ID
            && sensor_mode == XRISP_STEP9_FORBIDDEN_S5KJN1_MODE6)
            return -ENOTSUP;
        if (capture_intent > XRISP_CAPTURE_INTENT_STILL)
            return -EINVAL;
        if (active_width == 0u || active_height == 0u
            || active_width > XRISP_RAW_MAX_WIDTH || active_height > XRISP_RAW_MAX_HEIGHT)
            return -EINVAL;
        if (fps_min <= 0 || fps_max <= 0 || fps_max < fps_min || fps_max > 1000)
            return -EINVAL;
    }

    memset(out_buf, 0, XRISP_OS4_META_ALIGNED_USED_BYTES);

    for (i = 0u; i < XRISP_OS4_META_SLOT_COUNT; ++i) {
        size_t s_off = 0u;
        uint8_t *slot_hdr = out_buf + (size_t)i * XRISP_OS4_META_SLOT_STRIDE;
        (void)xrisp_os4_meta_slot_offset(i, &s_off);
        /* +0x00 u32 count = 1; +0x04 entry[0].data_iova; +0x0c..+0x17 zeroed. */
        xrisp_put_le32(slot_hdr + 0x00u, 1u);
        xrisp_put_le64(slot_hdr + 0x04u, slab_iova + (uint64_t)s_off);
    }

    if (populate_hal_tags) {
        size_t s4_off = 0u;
        size_t s5_off = 0u;
        uint8_t *t20;
        uint8_t *t33;
        uint8_t *t36;
        uint8_t *t38;
        uint8_t *t40;

        (void)xrisp_os4_meta_slot_offset(4u, &s4_off);
        (void)xrisp_os4_meta_slot_offset(5u, &s5_off);

        /*
         * tag 0x20 (AE HAL control block) @ slot4 + 0x365f (204 B):
         * Firmware ae_processor_get_hal_param asserts fps_max >= fps_min && fps_max != 0
         * on every realtime pipe request; zeroed slot4 panics R82 on req_id=1.
         */
        t20 = out_buf + s4_off + XRISP_OS4_META_TAG20_SLOT4_OFF;
        xrisp_put_le64(t20 + XRISP_OS4_META_TAG20_REQ_ID_OFF, req_id);
        t20[XRISP_OS4_META_TAG20_AE_MODE_OFF] = 1u;   /* ANDROID_CONTROL_AE_MODE_ON */
        t20[XRISP_OS4_META_TAG20_INTENT_OFF] = capture_intent;
        t20[XRISP_OS4_META_TAG20_CTRL_MODE_OFF] = 1u; /* ANDROID_CONTROL_MODE_AUTO */
        t20[XRISP_OS4_META_TAG20_ANTIBAND_OFF] = 3u;  /* ANDROID_CONTROL_AE_ANTIBANDING_MODE_AUTO */
        xrisp_put_le32(t20 + XRISP_OS4_META_TAG20_ZOOM_OFF, 0x3f800000u); /* 1.0f */
        xrisp_put_le32(t20 + XRISP_OS4_META_TAG20_ACT_W_OFF, active_width);
        xrisp_put_le32(t20 + XRISP_OS4_META_TAG20_ACT_H_OFF, active_height);
        xrisp_put_le32(t20 + XRISP_OS4_META_TAG20_FPS_MIN_OFF, (uint32_t)fps_min);
        xrisp_put_le32(t20 + XRISP_OS4_META_TAG20_FPS_MAX_OFF, (uint32_t)fps_max);
        xrisp_put_le32(t20 + XRISP_OS4_META_TAG20_CROP_OFF + 0u, 0u);
        xrisp_put_le32(t20 + XRISP_OS4_META_TAG20_CROP_OFF + 4u, 0u);
        xrisp_put_le32(t20 + XRISP_OS4_META_TAG20_CROP_OFF + 8u, active_width);
        xrisp_put_le32(t20 + XRISP_OS4_META_TAG20_CROP_OFF + 12u, active_height);

        /* tag 0x32 (per-cam module slot4 entry index) @ slot5 + 0x0000 remains 0 (-> entry[0]). */

        /* tag 0x33 (META_HAL_PPL_SENSOR_INFO) @ slot5 + 0x0018 (33 B) */
        t33 = out_buf + s5_off + XRISP_OS4_META_TAG33_SLOT5_OFF;
        t33[0] = 0u; /* need_sync = 0 */
        xrisp_put_le64(t33 + 1u, 0ULL); /* sync_id = 0 */
        xrisp_put_le32(t33 + 9u, (uint32_t)sensor_id);
        xrisp_put_le32(t33 + 13u, (uint32_t)sensor_id); /* master == cur */
        xrisp_put_le32(t33 + 17u, (uint32_t)(int32_t)-1); /* slave_sensor_id = -1 */
        xrisp_put_le32(t33 + 21u, (uint32_t)sensor_mode);
        xrisp_put_le32(t33 + 25u, (uint32_t)sensor_mode); /* master_mode == cur_mode */
        xrisp_put_le32(t33 + 29u, (uint32_t)(int32_t)-1); /* slave_sensor_mode = -1 */

        /* tag 0x36 (active sensor window) @ slot5 + 0x0181 (16 B) */
        t36 = out_buf + s5_off + XRISP_OS4_META_TAG36_SLOT5_OFF;
        xrisp_put_le32(t36 + 0u, 0u);
        xrisp_put_le32(t36 + 4u, 0u);
        xrisp_put_le32(t36 + 8u, active_width);
        xrisp_put_le32(t36 + 12u, active_height);

        /* tag 0x38 (snapshot info) @ slot5 + 0x1542 (9 B) */
        t38 = out_buf + s5_off + XRISP_OS4_META_TAG38_SLOT5_OFF;
        t38[0] = capture_intent;
        xrisp_put_le32(t38 + 1u, 0u); /* is_burst = 0 */
        xrisp_put_le32(t38 + 5u, 0u); /* is_start = 0 */

        /* tag 0x40 (tuning mode key) @ slot5 + 0x20b9 (7 B): byte[0] = sensor_mode */
        t40 = out_buf + s5_off + XRISP_OS4_META_TAG40_SLOT5_OFF;
        t40[0] = (uint8_t)sensor_mode;
    }

    *out_len = XRISP_OS4_META_ALIGNED_USED_BYTES;
    return 0;
}

int xrisp_os4_build_meta_slab(uint64_t slab_iova,
                              bool populate_hal_tags,
                              int32_t sensor_id,
                              int32_t sensor_mode,
                              uint8_t capture_intent,
                              uint8_t *out_buf, size_t out_cap,
                              size_t *out_len)
{
    return xrisp_os4_build_meta_slab_ex(slab_iova, populate_hal_tags,
                                        1ULL, sensor_id, sensor_mode, capture_intent,
                                        XRISP_STEP9_DEFAULT_WIDTH, XRISP_STEP9_DEFAULT_HEIGHT,
                                        XRISP_STEP9_DEFAULT_FPS_MIN, XRISP_STEP9_DEFAULT_FPS_MAX,
                                        out_buf, out_cap, out_len);
}

int xrisp_os4_verify_mode_consistency(const xrisp_ppm_ap_msg_t *req_msg,
                                      const uint8_t *hal_meta_slab,
                                      size_t hal_meta_len,
                                      uint64_t hal_meta_base_iova)
{
    uint32_t s4_cnt;
    uint64_t s4_iova;
    uint64_t s4_rel;
    uint32_t s5_cnt;
    uint64_t s5_iova;
    uint64_t rel;
    int32_t req_mode;
    int32_t cur_id;
    int32_t master_id;
    int32_t cur_mode;
    int32_t master_mode;
    int32_t fps_min;
    int32_t fps_max;
    uint32_t act_w;
    uint32_t act_h;
    const uint8_t *t20;
    const uint8_t *t33;
    const uint8_t *t40;

    if (!req_msg || !hal_meta_slab || hal_meta_base_iova == 0u)
        return -EINVAL;
    if (req_msg->opcode != XRISP_OP_REQUEST
        || req_msg->payload_len < XRISP_OS4_REQUEST_PARAM_SIZE)
        return -EBADMSG;
    if (hal_meta_len < XRISP_OS4_META_ROOT_SIZE)
        return -EBADMSG;
    if (xrisp_get_le64(req_msg->payload + 16u) != hal_meta_base_iova)
        return -EBADMSG;

    s5_cnt = xrisp_get_le32(hal_meta_slab + XRISP_OS4_META_SLOT5_OFF);
    s5_iova = xrisp_get_le64(hal_meta_slab + XRISP_OS4_META_SLOT5_ENTRY0_IOVA_OFF);
    if (s5_cnt == 0u || s5_cnt > XRISP_OS4_META_SUBDESC_COUNT || s5_iova < hal_meta_base_iova)
        return -EBADMSG;
    rel = s5_iova - hal_meta_base_iova;
    if (rel > (uint64_t)hal_meta_len
        || (uint64_t)XRISP_OS4_META_SLOT5_SIZE > (uint64_t)hal_meta_len - rel)
        return -EBADMSG;

    t33 = hal_meta_slab + (size_t)rel + XRISP_OS4_META_TAG33_SLOT5_OFF;
    req_mode = (int32_t)xrisp_get_le32(req_msg->payload + 12u);
    cur_id = (int32_t)xrisp_get_le32(t33 + 9u);
    master_id = (int32_t)xrisp_get_le32(t33 + 13u);
    cur_mode = (int32_t)xrisp_get_le32(t33 + 21u);
    master_mode = (int32_t)xrisp_get_le32(t33 + 25u);

    if (cur_id < 0 || cur_id >= (int32_t)XRISP_ISP_CAMERA_NUM || cur_id != master_id)
        return -EBADMSG;
    if (req_mode < 0 || req_mode != cur_mode || cur_mode != master_mode)
        return -EBADMSG;
    if (cur_id == (int32_t)XRISP_STEP9_DEFAULT_CAM_ID
        && req_mode == XRISP_STEP9_FORBIDDEN_S5KJN1_MODE6)
        return -ENOTSUP;

    t40 = hal_meta_slab + (size_t)rel + XRISP_OS4_META_TAG40_SLOT5_OFF;
    if (t40[0] != (uint8_t)req_mode)
        return -EBADMSG;

    /* Verify slot 4 tag 0x20 AE FPS range & active window (guards against ae_processor assert). */
    s4_cnt = xrisp_get_le32(hal_meta_slab + XRISP_OS4_META_SLOT4_OFF);
    s4_iova = xrisp_get_le64(hal_meta_slab + XRISP_OS4_META_SLOT4_ENTRY0_IOVA_OFF);
    if (s4_cnt == 0u || s4_cnt > XRISP_OS4_META_SUBDESC_COUNT || s4_iova < hal_meta_base_iova)
        return -EBADMSG;
    /* Verify tag 0x32[cur_id] (slot 5 + cur_id*4) selects an in-bounds slot 4 entry (< s4_cnt). */
    if (xrisp_get_le32(hal_meta_slab + (size_t)rel + XRISP_OS4_META_TAG32_SLOT5_OFF
                       + (size_t)cur_id * 4u) >= s4_cnt)
        return -EBADMSG;
    s4_rel = s4_iova - hal_meta_base_iova;
    if (s4_rel > (uint64_t)hal_meta_len
        || (uint64_t)XRISP_OS4_META_SLOT4_SIZE > (uint64_t)hal_meta_len - s4_rel)
        return -EBADMSG;
    t20 = hal_meta_slab + (size_t)s4_rel + XRISP_OS4_META_TAG20_SLOT4_OFF;
    act_w = xrisp_get_le32(t20 + XRISP_OS4_META_TAG20_ACT_W_OFF);
    act_h = xrisp_get_le32(t20 + XRISP_OS4_META_TAG20_ACT_H_OFF);
    fps_min = (int32_t)xrisp_get_le32(t20 + XRISP_OS4_META_TAG20_FPS_MIN_OFF);
    fps_max = (int32_t)xrisp_get_le32(t20 + XRISP_OS4_META_TAG20_FPS_MAX_OFF);
    if (act_w == 0u || act_h == 0u || fps_min <= 0 || fps_max <= 0 || fps_max < fps_min)
        return -EBADMSG;
    return 0;
}

int xrisp_ppm_build_open_os4(uint64_t msg_id,
                             const xrisp_os4_open_param_t *cfg,
                             xrisp_ppm_ap_msg_t *out_msg)
{
    uint64_t mode;
    uint8_t scene;
    uint64_t mss_iova;
    uint32_t mss_size;
    uint64_t aux_iova;
    uint32_t aux_size;

    if (!cfg || !out_msg || msg_id == 0u || msg_id > XRISP_PPM_SYNC_MSG_ID_MAX)
        return -EINVAL;
    mode = cfg->mode;
    scene = cfg->scene;
    mss_iova = cfg->mss_buf_iova;
    mss_size = cfg->mss_buf_size;
    aux_iova = cfg->aux_iova;
    aux_size = cfg->aux_size;

    if (!validate_iova_pair(mss_iova, mss_size, true,
                            XRISP_OS4_MSS_HDR_SIZE + XRISP_OS4_MSS_ENTRY_SIZE))
        return -EINVAL;
    if (!validate_iova_pair(aux_iova, aux_size, false, 1u))
        return -EINVAL;

    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->msg_id = msg_id;
    out_msg->opcode = XRISP_OP_OPEN;
    out_msg->payload_len = XRISP_OS4_OPEN_PARAM_SIZE;
    xrisp_put_le64(out_msg->payload + 0u, mode);
    out_msg->payload[8] = scene;
    xrisp_put_le64(out_msg->payload + 9u, mss_iova);
    xrisp_put_le32(out_msg->payload + 17u, mss_size);
    xrisp_put_le64(out_msg->payload + 21u, aux_iova);
    xrisp_put_le32(out_msg->payload + 29u, aux_size);
    return 0;
}

static int build_init_os4_common(uint64_t msg_id,
                                 const xrisp_os4_init_slot_t *slot_cfg,
                                 bool have_bus_info,
                                 uint32_t eeprom_bus_type,
                                 uint32_t eeprom_start_addr,
                                 xrisp_ppm_ap_msg_t *out_msg)
{
    uint8_t cam_id;
    uint8_t cam_en;
    uint8_t iqm_en;
    uint64_t ew_iova, er_iova, sb_iova, ois_iova, def_iova, sns_iova;
    uint32_t ew_sz, er_sz, sb_sz, ois_sz, def_sz, sns_sz;
    uint8_t *dst;

    if (!slot_cfg || !out_msg || msg_id == 0u || msg_id > XRISP_PPM_SYNC_MSG_ID_MAX)
        return -EINVAL;
    if (have_bus_info && eeprom_bus_type > XRISP_BUS_TYPE_I3C)
        return -EINVAL;

    cam_id = slot_cfg->cam_id;
    cam_en = slot_cfg->cam_module_en;
    iqm_en = slot_cfg->iqm_en;
    ew_iova = slot_cfg->eeprom_write_iova;
    ew_sz = slot_cfg->eeprom_write_size;
    er_iova = slot_cfg->eeprom_read_iova;
    er_sz = slot_cfg->eeprom_read_size;
    sb_iova = slot_cfg->sensor_bin_iova;
    sb_sz = slot_cfg->sensor_bin_size;
    ois_iova = slot_cfg->ois_fw_iova;
    ois_sz = slot_cfg->ois_fw_size;
    def_iova = slot_cfg->default_tuning_iova;
    def_sz = slot_cfg->default_tuning_size;
    sns_iova = slot_cfg->sensor_tuning_iova;
    sns_sz = slot_cfg->sensor_tuning_size;

    if (cam_id >= XRISP_ISP_CAMERA_NUM)
        return -ERANGE;
    if (cam_en == 0u && iqm_en == 0u)
        return -EINVAL;
    if (cam_en != 0u && (sb_iova == 0u || sb_sz < XRISP_SENSORMOD_HDR_SIZE))
        return -EINVAL;
    /* Global default.bin (+87/+95) MUST NOT be 0 when iqm_en != 0 (fw:0x800b89dc null deref). */
    if (iqm_en != 0u && (def_iova == 0u || def_sz == 0u))
        return -EINVAL;
    if (!validate_iova_pair(ew_iova, ew_sz, false, 1u))
        return -EINVAL;
    if (!validate_iova_pair(er_iova, er_sz, false, 1u))
        return -EINVAL;
    if ((er_iova != 0u) != (ew_iova != 0u))
        return -EINVAL;
    if (ew_sz != 0u) {
        if ((ew_sz & (XRISP_FW_BUF_WIRE_ALIGN_BYTES - 1u)) != 0u)
            return -EINVAL;
        if (ew_sz < XRISP_EEPROM_WRITE_WIRE_BYTES)
            return -EINVAL;
        if (ew_sz > XRISP_EEPROM_WRITE_ALLOC_BYTES)
            return -EOVERFLOW;
    }
    if (er_sz != 0u) {
        uint64_t alloc64;
        if ((er_sz & (XRISP_FW_BUF_WIRE_ALIGN_BYTES - 1u)) != 0u)
            return -EINVAL;
        if (er_sz > XRISP_EEPROM_READ_MAX_BYTES)
            return -EFBIG;
        alloc64 = ((uint64_t)er_sz + (uint64_t)(XRISP_FW_BUF_ALLOC_ALIGN_BYTES - 1u))
                  & ~(uint64_t)(XRISP_FW_BUF_ALLOC_ALIGN_BYTES - 1u);
        if (have_bus_info) {
            int erc = xrisp_eeprom_validate_read_wire(er_sz, (uint32_t)alloc64,
                                                      eeprom_bus_type, eeprom_start_addr, 0u);
            if (erc != 0)
                return erc;
        } else {
            if (er_sz > XRISP_EEPROM_I3C_MAX_WIRE_BYTES)
                return -EOVERFLOW;
        }
    }
    if (!validate_iova_pair(sb_iova, sb_sz, cam_en != 0u, XRISP_SENSORMOD_HDR_SIZE))
        return -EINVAL;
    if (!validate_iova_pair(ois_iova, ois_sz, false, 1u))
        return -EINVAL;
    if (ois_sz != 0u) {
        if ((ois_sz & (XRISP_FW_BUF_WIRE_ALIGN_BYTES - 1u)) != 0u)
            return -EINVAL;
        if (ois_sz > XRISP_OIS_FW_MAX_BYTES)
            return -EFBIG;
    }
    if (!validate_iova_pair(def_iova, def_sz, iqm_en != 0u, 1u))
        return -EINVAL;
    if (!validate_iova_pair(sns_iova, sns_sz, false, 1u))
        return -EINVAL;
    {
        const uint64_t addrs[6] = { ew_iova, er_iova, sb_iova, ois_iova, def_iova, sns_iova };
        const uint32_t sizes[6] = { ew_sz, er_sz, sb_sz, ois_sz, def_sz, sns_sz };
        size_t i, j;
        for (i = 0u; i < 6u; ++i) {
            for (j = i + 1u; j < 6u; ++j) {
                if (iova_ranges_overlap(addrs[i], sizes[i], addrs[j], sizes[j]))
                    return -EINVAL;
            }
        }
    }

    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->msg_id = msg_id;
    out_msg->opcode = XRISP_OP_INIT;
    out_msg->payload_len = XRISP_OS4_INIT_PARAM_SIZE;
    out_msg->payload[0] = 0u;

    dst = out_msg->payload + 1u + (size_t)cam_id * XRISP_OS4_INIT_SLOT_SIZE;
    dst[0] = cam_id;
    dst[1] = cam_en ? 1u : 0u;
    dst[2] = iqm_en ? 1u : 0u;
    xrisp_put_le64(dst + 39u, ew_iova);
    xrisp_put_le32(dst + 47u, ew_sz);
    xrisp_put_le64(dst + 51u, er_iova);
    xrisp_put_le32(dst + 59u, er_sz);
    xrisp_put_le64(dst + 63u, sb_iova);
    xrisp_put_le32(dst + 71u, sb_sz);
    xrisp_put_le64(dst + 75u, ois_iova);
    xrisp_put_le32(dst + 83u, ois_sz);
    xrisp_put_le64(dst + 87u, def_iova);
    xrisp_put_le32(dst + 95u, def_sz);
    xrisp_put_le64(dst + 99u, sns_iova);
    xrisp_put_le32(dst + 107u, sns_sz);
    return 0;
}

int xrisp_ppm_build_init_os4(uint64_t msg_id,
                             const xrisp_os4_init_slot_t *slot_cfg,
                             xrisp_ppm_ap_msg_t *out_msg)
{
    return build_init_os4_common(msg_id, slot_cfg, false, 0u, 0u, out_msg);
}

int xrisp_ppm_build_init_os4_ex(uint64_t msg_id,
                                const xrisp_os4_init_slot_t *slot_cfg,
                                uint32_t eeprom_bus_type,
                                uint32_t eeprom_start_addr,
                                xrisp_ppm_ap_msg_t *out_msg)
{
    return build_init_os4_common(msg_id, slot_cfg, true, eeprom_bus_type, eeprom_start_addr, out_msg);
}

static bool validate_ascii_pipe_name(const char name[XRISP_OS4_PIPE_NAME_MAX],
                                     size_t *out_len)
{
    size_t i;
    for (i = 0u; i < XRISP_OS4_PIPE_NAME_MAX; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (c == 0u) {
            if (out_len)
                *out_len = i;
            return true;
        }
        if (c < 0x20u || c > 0x7eu)
            return false;
    }
    return false;
}

static bool iova_ranges_overlap_u64(uint64_t a_base, uint64_t a_len,
                                    uint64_t b_base, uint64_t b_len)
{
    if (a_len == 0u || b_len == 0u)
        return false;
    if (a_base < b_base)
        return (b_base - a_base) < a_len;
    return (a_base - b_base) < b_len;
}

int xrisp_ppm_build_create_pipe_os4(uint64_t msg_id,
                                    const xrisp_os4_create_pipe_param_t *cfg,
                                    xrisp_ppm_ap_msg_t *out_msg)
{
    uint8_t cam_id;
    uint8_t link_cnt;
    uint64_t link_iova;
    uint8_t port_b_cnt;
    uint64_t port_b_iova;
    uint8_t ext_port_cnt;
    uint64_t ext_port_iova;
    uint32_t cmd_dma_cnt;
    uint64_t cmd_dma_iova;
    uint64_t ps_iova;
    uint64_t r_base[5];
    uint64_t r_len[5];
    size_t r_cnt = 0u;
    size_t name_len = 0u;
    size_t i, j;

    if (!cfg || !out_msg || msg_id == 0u || msg_id > XRISP_PPM_SYNC_MSG_ID_MAX)
        return -EINVAL;
    cam_id = cfg->cam_id;
    link_cnt = cfg->link_cnt;
    link_iova = cfg->link_iova;
    port_b_cnt = cfg->port_b_cnt;
    port_b_iova = cfg->port_b_iova;
    ext_port_cnt = cfg->ext_port_cnt;
    ext_port_iova = cfg->ext_port_iova;
    cmd_dma_cnt = cfg->cmd_dma_cnt;
    cmd_dma_iova = cfg->cmd_dma_iova;
    ps_iova = cfg->pipe_setting_iova;

    if (cam_id >= XRISP_ISP_CAMERA_NUM)
        return -ERANGE;
    if (!validate_ascii_pipe_name(cfg->pipe_name, &name_len))
        return -EINVAL;
    if (link_cnt == 0u || link_iova == 0u || (link_iova & 7ULL) != 0u)
        return -EINVAL;
    if (ext_port_cnt == 0u || ext_port_iova == 0u || (ext_port_iova & 7ULL) != 0u)
        return -EINVAL;
    if ((port_b_cnt == 0u) != (port_b_iova == 0u))
        return -EINVAL;
    if (port_b_cnt > XRISP_OS4_PORT_B_DESC_CNT)
        return -ERANGE;
    if (port_b_iova != 0u && (port_b_iova & 7ULL) != 0u)
        return -EINVAL;
    if ((cmd_dma_cnt == 0u) != (cmd_dma_iova == 0u))
        return -EINVAL;
    if (cmd_dma_cnt > XRISP_OS4_CMD_DMA_CNT_MAX)
        return -ERANGE;
    if (cmd_dma_iova != 0u && (cmd_dma_iova & 7ULL) != 0u)
        return -EINVAL;
    if (ps_iova == 0u || (ps_iova & 7ULL) != 0u)
        return -EINVAL;
    if (link_iova > UINT64_MAX - (uint64_t)link_cnt * XRISP_OS4_LINK_DESC_SIZE)
        return -EOVERFLOW;
    if (ext_port_iova > UINT64_MAX - (uint64_t)ext_port_cnt * XRISP_OS4_PORT_DESC_SIZE)
        return -EOVERFLOW;
    if (port_b_cnt != 0u
        && port_b_iova > UINT64_MAX - (uint64_t)port_b_cnt * XRISP_OS4_PORT_DESC_SIZE)
        return -EOVERFLOW;
    if (cmd_dma_cnt != 0u
        && cmd_dma_iova > UINT64_MAX - (uint64_t)cmd_dma_cnt * 64ULL)
        return -EOVERFLOW;
    if (ps_iova > UINT64_MAX - (uint64_t)XRISP_OS4_PIPE_SETTING_SIZE)
        return -EOVERFLOW;

    /* Reject overlapping IOVA descriptors across link/port_b/ext_port/cmd_dma/pipe_setting. */
    r_base[r_cnt] = link_iova;
    r_len[r_cnt++] = (uint64_t)link_cnt * XRISP_OS4_LINK_DESC_SIZE;
    if (port_b_cnt != 0u) {
        r_base[r_cnt] = port_b_iova;
        r_len[r_cnt++] = (uint64_t)port_b_cnt * XRISP_OS4_PORT_DESC_SIZE;
    }
    r_base[r_cnt] = ext_port_iova;
    r_len[r_cnt++] = (uint64_t)ext_port_cnt * XRISP_OS4_PORT_DESC_SIZE;
    if (cmd_dma_cnt != 0u) {
        r_base[r_cnt] = cmd_dma_iova;
        r_len[r_cnt++] = (uint64_t)cmd_dma_cnt * 64ULL;
    }
    r_base[r_cnt] = ps_iova;
    r_len[r_cnt++] = (uint64_t)XRISP_OS4_PIPE_SETTING_SIZE;
    for (i = 0u; i < r_cnt; ++i) {
        for (j = i + 1u; j < r_cnt; ++j) {
            if (iova_ranges_overlap_u64(r_base[i], r_len[i], r_base[j], r_len[j]))
                return -EINVAL;
        }
    }

    /* Reject 0xff wildcard/uninitialized tuningModeKey entries. */
    for (i = 0u; i < XRISP_OS4_TUNING_KEY_LEN; ++i) {
        if (cfg->tuning_mode_key[i] == 0xffu)
            return -EINVAL;
    }
    /* Reject out-of-range fwMetaSectionIndex selectors (metadata_root slot has 5 entries: 0..4). */
    for (i = 0u; i < XRISP_OS4_FW_META_SECT_LEN; ++i) {
        if (cfg->fw_meta_section_index[i] >= XRISP_OS4_META_SUBDESC_COUNT)
            return -ERANGE;
    }

    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->msg_id = msg_id;
    out_msg->opcode = XRISP_OP_CREATE_PIPE;
    out_msg->payload_len = XRISP_OS4_CREATE_PIPE_PARAM_SIZE;
    out_msg->payload[0] = cam_id;
    if (name_len > 0u)
        memcpy(out_msg->payload + 1u, cfg->pipe_name, name_len);
    out_msg->payload[65] = link_cnt;
    xrisp_put_le64(out_msg->payload + 66u, link_iova);
    out_msg->payload[74] = port_b_cnt;
    xrisp_put_le64(out_msg->payload + 75u, port_b_iova);
    out_msg->payload[83] = ext_port_cnt;
    xrisp_put_le64(out_msg->payload + 84u, ext_port_iova);
    xrisp_put_le32(out_msg->payload + 92u, cmd_dma_cnt);
    xrisp_put_le64(out_msg->payload + 96u, cmd_dma_iova);
    xrisp_put_le64(out_msg->payload + 104u, ps_iova);
    for (i = 0u; i < XRISP_OS4_TUNING_KEY_LEN; ++i)
        out_msg->payload[112u + i] = cfg->tuning_mode_key[i];
    for (i = 0u; i < XRISP_OS4_FW_META_SECT_LEN; ++i)
        out_msg->payload[119u + i] = cfg->fw_meta_section_index[i];
    return 0;
}

int xrisp_ppm_parse_rsp_create_pipe_os4(const xrisp_ppm_isp_msg_t *msg,
                                        xrisp_os4_rsp_create_pipe_t *out_rsp)
{
    xrisp_os4_rsp_create_pipe_t r;

    if (!msg || !out_rsp)
        return -EINVAL;
    if (msg->opcode != XRISP_RSP_CREATE_PIPE
        || msg->payload_len < XRISP_OS4_RSP_CREATE_PIPE_SIZE)
        return -EBADMSG;

    memset(&r, 0, sizeof(r));
    r.status = (int32_t)xrisp_get_le32(msg->payload + 0u);
    r.pipe_id = xrisp_get_le32(msg->payload + 4u);
    r.inter_buf_cnt = msg->payload[8];
    r.inter_buf_desc_iova = xrisp_get_le64(msg->payload + 9u);
    r.reserved_buf_size = xrisp_get_le32(msg->payload + 17u);
    if (r.status == 0) {
        if (r.pipe_id >= XRISP_STEP9_MAX_PIPE_ID)
            return -ERANGE;
        if (r.inter_buf_cnt > XRISP_OS4_INTER_BUF_MAX)
            return -ERANGE;
        if (r.inter_buf_cnt != 0u && r.inter_buf_desc_iova == 0u)
            return -EBADMSG;
    }
    *out_rsp = r;
    return 0;
}

int xrisp_ppm_build_stream_on_os4(uint64_t msg_id,
                                  const xrisp_os4_stream_on_param_t *cfg,
                                  xrisp_ppm_ap_msg_t *out_msg)
{
    uint32_t pipe_id;
    uint8_t inter_cnt;
    uint64_t inter_iova;
    uint64_t resv_iova;
    uint32_t resv_size;
    uint64_t set_iova;

    if (!cfg || !out_msg || msg_id == 0u || msg_id > XRISP_PPM_SYNC_MSG_ID_MAX)
        return -EINVAL;
    pipe_id = cfg->pipe_id;
    inter_cnt = cfg->inter_buf_cnt;
    inter_iova = cfg->inter_buf_iova;
    resv_iova = cfg->resv_buf_iova;
    resv_size = cfg->resv_buf_size;
    set_iova = cfg->settings_iova;

    if (pipe_id >= XRISP_STEP9_MAX_PIPE_ID)
        return -ERANGE;
    if ((inter_cnt == 0u) != (inter_iova == 0u))
        return -EINVAL;
    if (inter_cnt > XRISP_OS4_INTER_BUF_MAX)
        return -ERANGE;
    if (inter_cnt != 0u) {
        if ((inter_iova & 7ULL) != 0u)
            return -EINVAL;
        if (inter_iova > UINT64_MAX - (uint64_t)inter_cnt * XRISP_OS4_CAM_BUFFER_SIZE)
            return -EOVERFLOW;
    }
    if (!validate_iova_pair(resv_iova, resv_size, false, 1u))
        return -EINVAL;
    if (set_iova == 0u || (set_iova & 7ULL) != 0u)
        return -EINVAL;
    if (inter_cnt != 0u
        && iova_ranges_overlap_u64(inter_iova, (uint64_t)inter_cnt * XRISP_OS4_CAM_BUFFER_SIZE,
                                   set_iova, 1ULL))
        return -EINVAL;
    if (inter_cnt != 0u && resv_size != 0u
        && iova_ranges_overlap_u64(inter_iova, (uint64_t)inter_cnt * XRISP_OS4_CAM_BUFFER_SIZE,
                                   resv_iova, (uint64_t)resv_size))
        return -EINVAL;

    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->msg_id = msg_id;
    out_msg->opcode = XRISP_OP_STREAM_ON;
    out_msg->payload_len = XRISP_OS4_STREAM_ON_PARAM_SIZE;
    xrisp_put_le32(out_msg->payload + 0u, pipe_id);
    out_msg->payload[4] = inter_cnt;
    xrisp_put_le64(out_msg->payload + 5u, inter_iova);
    xrisp_put_le64(out_msg->payload + 13u, resv_iova);
    xrisp_put_le32(out_msg->payload + 21u, resv_size);
    xrisp_put_le64(out_msg->payload + 25u, set_iova);
    return 0;
}

int xrisp_ppm_build_request_os4(uint64_t msg_id,
                                const xrisp_os4_request_param_t *cfg,
                                xrisp_ppm_ap_msg_t *out_msg)
{
    uint32_t pipe_id;
    uint64_t req_id;
    int32_t cur_mode;
    uint64_t hal_meta;
    uint64_t fw_meta;
    uint8_t ext_cnt;
    uint64_t ext_iova;

    if (!cfg || !out_msg || msg_id == 0u || msg_id > XRISP_PPM_SYNC_MSG_ID_MAX)
        return -EINVAL;
    pipe_id = cfg->pipe_id;
    req_id = cfg->req_id;
    cur_mode = cfg->cur_sensor_mode;
    hal_meta = cfg->hal_meta_iova;
    fw_meta = cfg->fw_meta_iova;
    ext_cnt = cfg->ext_buf_cnt;
    ext_iova = cfg->ext_buf_array_iova;

    if (pipe_id >= XRISP_STEP9_MAX_PIPE_ID)
        return -ERANGE;
    /* Firmware @ 0x8029abcd hard ASSERT: req_id != 0. */
    if (req_id == 0u)
        return -EINVAL;
    if (cur_mode < 0 || cur_mode > 63)
        return -ERANGE;
    if (hal_meta == 0u || fw_meta == 0u || ext_cnt == 0u || ext_iova == 0u)
        return -EINVAL;
    if (ext_iova > UINT64_MAX - (uint64_t)ext_cnt * XRISP_OS4_CAM_BUFFER_SIZE)
        return -EOVERFLOW;

    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->msg_id = msg_id;
    out_msg->opcode = XRISP_OP_REQUEST;
    out_msg->payload_len = XRISP_OS4_REQUEST_PARAM_SIZE;
    xrisp_put_le32(out_msg->payload + 0u, pipe_id);
    xrisp_put_le64(out_msg->payload + 4u, req_id);
    xrisp_put_le32(out_msg->payload + 12u, (uint32_t)cur_mode);
    xrisp_put_le64(out_msg->payload + 16u, hal_meta);
    xrisp_put_le64(out_msg->payload + 24u, fw_meta);
    /* payload +32..+40 reserved_inbuf[9] left zeroed */
    out_msg->payload[41] = ext_cnt;
    xrisp_put_le64(out_msg->payload + 42u, ext_iova);
    return 0;
}

int xrisp_ppm_parse_rsp_request_done_os4(const xrisp_ppm_isp_msg_t *msg,
                                         xrisp_os4_rsp_request_done_t *out_rsp)
{
    xrisp_os4_rsp_request_done_t r;

    if (!msg || !out_rsp)
        return -EINVAL;
    if (msg->opcode != XRISP_RSP_REQUEST_DONE
        || msg->payload_len < XRISP_OS4_RSP_REQUEST_DONE_SIZE)
        return -EBADMSG;

    memset(&r, 0, sizeof(r));
    r.status = xrisp_get_le32(msg->payload + 0u);
    r.req_id = xrisp_get_le64(msg->payload + 4u);
    r.buf_cnt = msg->payload[22];
    r.ext_buf_array_iova = xrisp_get_le64(msg->payload + 23u);
    r.reserved2 = xrisp_get_le32(msg->payload + 31u);
    r.meta_req_id = xrisp_get_le64(msg->payload + 35u);
    r.hal_meta_iova = xrisp_get_le64(msg->payload + 43u);
    r.fw_meta_iova = xrisp_get_le64(msg->payload + 51u);
    r.pipe_id = xrisp_get_le32(msg->payload + 59u);
    *out_rsp = r;
    return 0;
}

int xrisp_ppm_parse_rsp_partial_meta_done_os4(const xrisp_ppm_isp_msg_t *msg,
                                              xrisp_os4_rsp_partial_meta_done_t *out_rsp)
{
    xrisp_os4_rsp_partial_meta_done_t r;

    if (!msg || !out_rsp)
        return -EINVAL;
    if (msg->opcode != XRISP_RSP_REQUEST_PARTIAL_META_DONE
        || msg->payload_len < XRISP_OS4_RSP_PARTIAL_META_DONE_SIZE)
        return -EBADMSG;

    memset(&r, 0, sizeof(r));
    r.reserved0 = xrisp_get_le32(msg->payload + 0u);
    r.req_id = xrisp_get_le64(msg->payload + 4u);
    r.hal_meta_iova = xrisp_get_le64(msg->payload + 12u);
    r.fw_meta_iova = xrisp_get_le64(msg->payload + 20u);
    *out_rsp = r;
    return 0;
}

int xrisp_ppm_build_flush_os4(uint64_t msg_id, uint32_t pipe_id,
                              xrisp_ppm_ap_msg_t *out_msg)
{
    if (!out_msg || msg_id == 0u || msg_id > XRISP_PPM_SYNC_MSG_ID_MAX)
        return -EINVAL;
    if (pipe_id >= XRISP_STEP9_MAX_PIPE_ID)
        return -ERANGE;
    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->msg_id = msg_id;
    out_msg->opcode = XRISP_OP_FLUSH;
    out_msg->payload_len = XRISP_OS4_FLUSH_PARAM_SIZE;
    xrisp_put_le32(out_msg->payload + 0u, pipe_id);
    return 0;
}

int xrisp_ppm_build_stream_off_os4(uint64_t msg_id, uint32_t pipe_id,
                                   uint8_t flag, xrisp_ppm_ap_msg_t *out_msg)
{
    if (!out_msg || msg_id == 0u || msg_id > XRISP_PPM_SYNC_MSG_ID_MAX)
        return -EINVAL;
    if (pipe_id >= XRISP_STEP9_MAX_PIPE_ID)
        return -ERANGE;
    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->msg_id = msg_id;
    out_msg->opcode = XRISP_OP_STREAM_OFF;
    out_msg->payload_len = XRISP_OS4_STREAM_OFF_PARAM_SIZE;
    xrisp_put_le32(out_msg->payload + 0u, pipe_id);
    xrisp_put_le64(out_msg->payload + 4u, 0ULL);
    out_msg->payload[12] = flag;
    return 0;
}

int xrisp_ppm_build_destroy_pipe_os4(uint64_t msg_id, uint32_t pipe_id,
                                     uint8_t opt_flag, xrisp_ppm_ap_msg_t *out_msg)
{
    if (!out_msg || msg_id == 0u || msg_id > XRISP_PPM_SYNC_MSG_ID_MAX)
        return -EINVAL;
    if (pipe_id >= XRISP_STEP9_MAX_PIPE_ID)
        return -ERANGE;
    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->msg_id = msg_id;
    out_msg->opcode = XRISP_OP_DESTROY_PIPE;
    out_msg->payload_len = XRISP_OS4_DESTROY_PIPE_PARAM_SIZE;
    xrisp_put_le32(out_msg->payload + 0u, pipe_id);
    out_msg->payload[4] = opt_flag;
    return 0;
}

int xrisp_ppm_build_close_os4(uint64_t msg_id, xrisp_ppm_ap_msg_t *out_msg)
{
    if (!out_msg || msg_id == 0u || msg_id > XRISP_PPM_SYNC_MSG_ID_MAX)
        return -EINVAL;
    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->msg_id = msg_id;
    out_msg->opcode = XRISP_OP_CLOSE;
    out_msg->payload_len = XRISP_OS4_CLOSE_PARAM_SIZE;
    out_msg->payload[0] = 0u;
    return 0;
}
