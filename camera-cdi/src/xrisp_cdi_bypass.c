/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xrisp_cdi_bypass.c - Minimal valid bypass_info_mgr placeholder slab builder
 * and strict fail-closed validator.
 */
#include "xrisp_cdi_bypass.h"
#include "xrisp_cdi_proto.h"

#include <errno.h>
#include <string.h>

/* Independent internal sub-block tags. */
#define TAG_CALIB_HANDLE  0x424C4143u /* "CALB" */
#define TAG_AE_INFO_META  0x4D454158u /* "XAEM" */
#define TAG_STRIPE_INFO   0x50525453u /* "STRP" */
#define TAG_SENSOR_INFO   0x494E4553u /* "SENI" */
#define TAG_STAGE_DESC    0x47545358u /* "XSTG" */
#define TAG_FOOTER_INDEX  0x58444946u /* "FIDX" */

static const uint32_t g_slot_offsets[XRISP_META_ROOT_SLOT_COUNT] = {
    XRISP_META_OFF_FE,
    XRISP_META_OFF_BE,
    XRISP_META_OFF_PE,
    XRISP_META_OFF_CVE,
    XRISP_META_OFF_MODULE,
    XRISP_META_OFF_PIPELINE
};

static const uint32_t g_slot_targets[XRISP_META_ROOT_SLOT_COUNT] = {
    XRISP_BYPASS_OFF_STAGE_DESC,
    XRISP_BYPASS_OFF_STRIPE,
    XRISP_BYPASS_OFF_AE_META,
    XRISP_BYPASS_OFF_STAGE_DESC + 32u,
    XRISP_BYPASS_OFF_CALIB,
    XRISP_BYPASS_OFF_SENSOR_INFO
};

static int validate_cfg(const xrisp_bypass_cfg_t *cfg)
{
    uint16_t max_code;

    if (!cfg)
        return -EINVAL;
    if (cfg->cam_id > XRISP_SENSOR_ID_MAX)
        return -EINVAL;
    /* Match isp_firmware @ 0x2ab191 assertion: master camera id must match. */
    if (cfg->master_cam_id != cfg->cam_id)
        return -EINVAL;
    if (cfg->raw_bits != 14u && cfg->raw_bits != 10u)
        return -EINVAL;
    if (cfg->raw_bits == 14u && cfg->allow_non_raw14 == 0u) {
        const xrisp_sensor_cap_t *cap = xrisp_sensor_get_cap(cfg->cam_id);
        if (!cap || !cap->supports_raw14)
            return -ENOTSUP;
    }
    if (cfg->bayer_order > XRISP_BAYER_BGGR)
        return -EINVAL;
    max_code = (cfg->raw_bits == 14u) ? 16383u : 1023u;
    if (cfg->black_level > max_code)
        return -EINVAL;
    if (cfg->width == 0u || cfg->height == 0u
        || cfg->width > XRISP_RAW_MAX_WIDTH || cfg->height > XRISP_RAW_MAX_HEIGHT)
        return -EINVAL;
    if ((cfg->width % 4u) != 0u || (cfg->height % 2u) != 0u)
        return -EINVAL;
    if (cfg->bypass_mask == 0u || (cfg->bypass_mask & ~XRISP_BYPASS_ALL) != 0u)
        return -EINVAL;
    if (cfg->exposure_ns == 0u || cfg->exposure_ns > XRISP_BYPASS_MAX_EXPOSURE_NS)
        return -EINVAL;
    if (cfg->iso < XRISP_BYPASS_MIN_ISO || cfg->iso > XRISP_BYPASS_MAX_ISO)
        return -EINVAL;
    if (cfg->frame_duration_ns != 0u && cfg->exposure_ns <= (uint64_t)UINT32_MAX
        && (uint64_t)cfg->frame_duration_ns < cfg->exposure_ns)
        return -EINVAL;
    return 0;
}

static int validate_base_iova(uint64_t base_iova)
{
    if (base_iova == 0u || (base_iova & 7u) != 0u)
        return -EINVAL;
    if (base_iova > UINT64_MAX - (uint64_t)XRISP_BYPASS_SLAB_SIZE)
        return -EOVERFLOW;
    return 0;
}

void xrisp_bypass_cfg_init_default(xrisp_bypass_cfg_t *cfg, uint8_t cam_id)
{
    const xrisp_sensor_cap_t *cap;

    if (!cfg)
        return;

    memset(cfg, 0, sizeof(*cfg));
    cap = xrisp_sensor_get_cap(cam_id);
    cfg->pipe_id = 0u;
    cfg->cam_id = cam_id;
    cfg->master_cam_id = cam_id;
    cfg->raw_bits = (cap && cap->supports_raw14) ? 14u : 10u;
    cfg->bayer_order = XRISP_BAYER_RGGB;
    cfg->allow_non_raw14 = 0u;
    cfg->black_level = (cfg->raw_bits == 14u) ? 1024u : 64u;
    cfg->width = 4096u;
    cfg->height = 3072u;
    cfg->bypass_mask = XRISP_BYPASS_ALL;
    cfg->exposure_ns = 10000000ULL; /* 10 ms */
    cfg->iso = 100u;
    cfg->frame_duration_ns = 33333333u; /* ~30 fps */
    cfg->req_id = 1u;
}

int xrisp_bypass_build_slab(uint64_t base_iova,
                            const xrisp_bypass_cfg_t *cfg,
                            uint8_t *out_buf, size_t out_cap,
                            size_t *out_len)
{
    uint64_t calib_iova;
    uint64_t ae_iova;
    uint64_t stripe_iova;
    uint64_t sensor_iova;
    uint32_t frame_dur;
    uint32_t crc;
    size_t i;
    int rc;

    if (!out_buf || !out_len)
        return -EINVAL;
    if (out_cap < XRISP_BYPASS_SLAB_SIZE)
        return -ENOSPC;

    rc = validate_base_iova(base_iova);
    if (rc != 0)
        return rc;
    rc = validate_cfg(cfg);
    if (rc != 0)
        return rc;

    memset(out_buf, 0, XRISP_BYPASS_SLAB_SIZE);

    calib_iova = base_iova + XRISP_BYPASS_OFF_CALIB;
    ae_iova = base_iova + XRISP_BYPASS_OFF_AE_META;
    stripe_iova = base_iova + XRISP_BYPASS_OFF_STRIPE;
    sensor_iova = base_iova + XRISP_BYPASS_OFF_SENSOR_INFO;

    /* Root header [0x000..0x00b] precedes the verified +0x00c FE slot. */
    xrisp_put_le32(out_buf + 0x000u, XRISP_BYPASS_SLAB_MAGIC);
    xrisp_put_le32(out_buf + 0x004u, XRISP_BYPASS_SLAB_VERSION);
    xrisp_put_le32(out_buf + 0x008u, cfg->bypass_mask);

    /* Populate the 6 verified metadata_root pointer slots (stride 0x68). */
    for (i = 0u; i < XRISP_META_ROOT_SLOT_COUNT; ++i)
        xrisp_put_le64(out_buf + g_slot_offsets[i], base_iova + g_slot_targets[i]);

    /* 1. calib_handle placeholder @ 0x280 (neutral unity Q10 gains, zero vendor tuning). */
    {
        uint8_t *p = out_buf + XRISP_BYPASS_OFF_CALIB;
        xrisp_put_le32(p + 0u, TAG_CALIB_HANDLE);
        xrisp_put_le32(p + 4u, 64u);
        xrisp_put_le32(p + 8u, 1u); /* non-zero handle token */
        xrisp_put_le16(p + 12u, cfg->black_level);
        xrisp_put_le16(p + 14u, (uint16_t)((cfg->raw_bits == 14u) ? 16383u : 1023u));
        xrisp_put_le32(p + 16u, 1024u); /* R gain 1.0 in Q10 */
        xrisp_put_le32(p + 20u, 1024u); /* Gr gain 1.0 in Q10 */
        xrisp_put_le32(p + 24u, 1024u); /* Gb gain 1.0 in Q10 */
        xrisp_put_le32(p + 28u, 1024u); /* B gain 1.0 in Q10 */
    }

    /* 2. ae_info_meta placeholder @ 0x2c0. */
    {
        uint8_t *p = out_buf + XRISP_BYPASS_OFF_AE_META;
        if (cfg->frame_duration_ns != 0u) {
            frame_dur = cfg->frame_duration_ns;
        } else if (cfg->exposure_ns <= (uint64_t)UINT32_MAX) {
            frame_dur = (uint32_t)cfg->exposure_ns;
        } else {
            frame_dur = UINT32_MAX;
        }
        xrisp_put_le32(p + 0u, TAG_AE_INFO_META);
        xrisp_put_le32(p + 4u, 64u);
        xrisp_put_le64(p + 8u, cfg->exposure_ns);
        xrisp_put_le32(p + 16u, cfg->iso);
        xrisp_put_le32(p + 20u, frame_dur);
        xrisp_put_le64(p + 24u, cfg->req_id);
        xrisp_put_le32(p + 32u, 1024u); /* unity digital gain Q10 */
    }

    /* 3. stripe placeholder @ 0x300 (single full-frame stripe). */
    {
        uint8_t *p = out_buf + XRISP_BYPASS_OFF_STRIPE;
        xrisp_put_le32(p + 0u, TAG_STRIPE_INFO);
        xrisp_put_le32(p + 4u, 64u);
        xrisp_put_le32(p + 8u, 1u); /* num_stripes */
        xrisp_put_le32(p + 12u, 0u); /* start_x */
        xrisp_put_le32(p + 16u, 0u); /* start_y */
        xrisp_put_le32(p + 20u, cfg->width);
        xrisp_put_le32(p + 24u, cfg->height);
        xrisp_put_le32(p + 28u, 0u); /* overlap */
    }

    /* 4. META_HAL_PPL_SENSOR_INFO placeholder @ 0x340. */
    {
        uint8_t *p = out_buf + XRISP_BYPASS_OFF_SENSOR_INFO;
        xrisp_put_le32(p + 0u, TAG_SENSOR_INFO);
        xrisp_put_le32(p + 4u, 64u);
        p[8] = cfg->pipe_id;
        p[9] = cfg->cam_id;
        p[10] = cfg->master_cam_id;
        p[11] = cfg->raw_bits;
        p[12] = cfg->bayer_order;
        p[13] = cfg->allow_non_raw14 ? 1u : 0u;
        xrisp_put_le16(p + 14u, cfg->black_level);
        xrisp_put_le32(p + 16u, cfg->width);
        xrisp_put_le32(p + 20u, cfg->height);
        xrisp_put_le32(p + 24u, cfg->bypass_mask);
    }

    /* 5. isp_bypass_{fe,be,pe,cve} stage summary @ 0x380. */
    {
        uint8_t *p = out_buf + XRISP_BYPASS_OFF_STAGE_DESC;
        xrisp_put_le32(p + 0u, TAG_STAGE_DESC);
        xrisp_put_le32(p + 4u, cfg->bypass_mask);
        p[8] = (cfg->bypass_mask & XRISP_BYPASS_FE) ? 1u : 0u;
        p[9] = (cfg->bypass_mask & XRISP_BYPASS_BE) ? 1u : 0u;
        p[10] = (cfg->bypass_mask & XRISP_BYPASS_PE) ? 1u : 0u;
        p[11] = (cfg->bypass_mask & XRISP_BYPASS_CVE) ? 1u : 0u;
        xrisp_put_le64(p + 16u, calib_iova);
        xrisp_put_le64(p + 24u, ae_iova);
        /* CVE sub-record starts at +32. */
        xrisp_put_le32(p + 32u, TAG_STAGE_DESC);
        xrisp_put_le32(p + 36u, (cfg->bypass_mask & XRISP_BYPASS_CVE) ? 1u : 0u);
        xrisp_put_le64(p + 40u, stripe_iova);
        xrisp_put_le64(p + 48u, sensor_iova);
    }

    /* 6. Footer pointer index & CRC32 @ 0x3c0..0x3ff. */
    {
        uint8_t *p = out_buf + XRISP_BYPASS_OFF_FOOTER;
        xrisp_put_le32(p + 0u, TAG_FOOTER_INDEX);
        xrisp_put_le32(p + 4u, XRISP_BYPASS_SLAB_SIZE);
        xrisp_put_le64(p + 8u, calib_iova);
        xrisp_put_le64(p + 16u, ae_iova);
        xrisp_put_le64(p + 24u, stripe_iova);
        xrisp_put_le64(p + 32u, sensor_iova);
        xrisp_put_le64(p + 40u, base_iova);
        crc = xrisp_crc32(out_buf, XRISP_BYPASS_SLAB_SIZE - 4u);
        xrisp_put_le32(out_buf + XRISP_BYPASS_SLAB_SIZE - 4u, crc);
    }

    *out_len = XRISP_BYPASS_SLAB_SIZE;
    return 0;
}

int xrisp_bypass_validate_slab(uint64_t base_iova,
                               const uint8_t *buf, size_t len,
                               xrisp_bypass_info_t *out_info)
{
    xrisp_bypass_info_t info;
    xrisp_bypass_cfg_t check_cfg;
    uint32_t stored_crc;
    uint32_t calc_crc;
    const uint8_t *p_cal;
    const uint8_t *p_ae;
    const uint8_t *p_str;
    const uint8_t *p_sen;
    const uint8_t *p_stg;
    const uint8_t *p_ftr;
    size_t i;
    int rc;

    if (!buf)
        return -EINVAL;
    if (len != XRISP_BYPASS_SLAB_SIZE)
        return -EBADMSG;

    rc = validate_base_iova(base_iova);
    if (rc != 0)
        return rc;

    if (xrisp_get_le32(buf + 0x000u) != XRISP_BYPASS_SLAB_MAGIC)
        return -EBADMSG;

    memset(&info, 0, sizeof(info));
    info.version = xrisp_get_le32(buf + 0x004u);
    if (info.version != XRISP_BYPASS_SLAB_VERSION)
        return -EPROTONOSUPPORT;

    stored_crc = xrisp_get_le32(buf + XRISP_BYPASS_SLAB_SIZE - 4u);
    calc_crc = xrisp_crc32(buf, XRISP_BYPASS_SLAB_SIZE - 4u);
    if (stored_crc != calc_crc)
        return -EBADMSG;
    info.crc32 = stored_crc;

    info.bypass_mask = xrisp_get_le32(buf + 0x008u);

    /* Validate all 6 verified metadata_root pointer slots. */
    for (i = 0u; i < XRISP_META_ROOT_SLOT_COUNT; ++i) {
        uint64_t slot_iova = xrisp_get_le64(buf + g_slot_offsets[i]);
        if (slot_iova == 0u || slot_iova != base_iova + g_slot_targets[i])
            return -EFAULT;
        info.slot_iovas[i] = slot_iova;
    }

    p_cal = buf + XRISP_BYPASS_OFF_CALIB;
    p_ae = buf + XRISP_BYPASS_OFF_AE_META;
    p_str = buf + XRISP_BYPASS_OFF_STRIPE;
    p_sen = buf + XRISP_BYPASS_OFF_SENSOR_INFO;
    p_stg = buf + XRISP_BYPASS_OFF_STAGE_DESC;
    p_ftr = buf + XRISP_BYPASS_OFF_FOOTER;

    if (xrisp_get_le32(p_cal) != TAG_CALIB_HANDLE
        || xrisp_get_le32(p_cal + 4u) != 64u
        || xrisp_get_le32(p_cal + 8u) == 0u)
        return -EBADMSG;
    if (xrisp_get_le32(p_ae) != TAG_AE_INFO_META
        || xrisp_get_le32(p_ae + 4u) != 64u)
        return -EBADMSG;
    if (xrisp_get_le32(p_str) != TAG_STRIPE_INFO
        || xrisp_get_le32(p_str + 4u) != 64u
        || xrisp_get_le32(p_str + 8u) == 0u
        || xrisp_get_le32(p_str + 12u) != 0u
        || xrisp_get_le32(p_str + 16u) != 0u
        || xrisp_get_le32(p_str + 28u) != 0u)
        return -EBADMSG;
    if (xrisp_get_le32(p_sen) != TAG_SENSOR_INFO
        || xrisp_get_le32(p_sen + 4u) != 64u
        || p_sen[13] > 1u)
        return -EBADMSG;
    if (xrisp_get_le32(p_stg) != TAG_STAGE_DESC || xrisp_get_le32(p_stg + 32u) != TAG_STAGE_DESC)
        return -EBADMSG;
    if (xrisp_get_le32(p_ftr) != TAG_FOOTER_INDEX
        || xrisp_get_le32(p_ftr + 4u) != XRISP_BYPASS_SLAB_SIZE
        || xrisp_get_le64(p_ftr + 40u) != base_iova)
        return -EBADMSG;

    /* Enforce all 4 isp_firmware non-null pointer assertions (both footer & stage_desc). */
    info.calib_handle_iova = xrisp_get_le64(p_ftr + 8u);
    info.ae_info_meta_iova = xrisp_get_le64(p_ftr + 16u);
    info.stripe_info_iova = xrisp_get_le64(p_ftr + 24u);
    info.sensor_info_iova = xrisp_get_le64(p_ftr + 32u);

    if (info.calib_handle_iova != base_iova + XRISP_BYPASS_OFF_CALIB
        || xrisp_get_le64(p_stg + 16u) != info.calib_handle_iova)
        return -EFAULT;
    if (info.ae_info_meta_iova != base_iova + XRISP_BYPASS_OFF_AE_META
        || xrisp_get_le64(p_stg + 24u) != info.ae_info_meta_iova)
        return -EFAULT;
    if (info.stripe_info_iova != base_iova + XRISP_BYPASS_OFF_STRIPE
        || xrisp_get_le64(p_stg + 40u) != info.stripe_info_iova)
        return -EFAULT;
    if (info.sensor_info_iova != base_iova + XRISP_BYPASS_OFF_SENSOR_INFO
        || xrisp_get_le64(p_stg + 48u) != info.sensor_info_iova)
        return -EFAULT;

    info.pipe_id = p_sen[8];
    info.cam_id = p_sen[9];
    info.master_cam_id = p_sen[10];
    info.raw_bits = p_sen[11];
    info.bayer_order = p_sen[12];
    info.black_level = xrisp_get_le16(p_sen + 14u);
    info.width = xrisp_get_le32(p_sen + 16u);
    info.height = xrisp_get_le32(p_sen + 20u);
    info.exposure_ns = xrisp_get_le64(p_ae + 8u);
    info.iso = xrisp_get_le32(p_ae + 16u);
    info.req_id = xrisp_get_le64(p_ae + 24u);

    if (xrisp_get_le32(p_sen + 24u) != info.bypass_mask
        || xrisp_get_le32(p_stg + 4u) != info.bypass_mask)
        return -EBADMSG;
    if (p_stg[8] != ((info.bypass_mask & XRISP_BYPASS_FE) ? 1u : 0u)
        || p_stg[9] != ((info.bypass_mask & XRISP_BYPASS_BE) ? 1u : 0u)
        || p_stg[10] != ((info.bypass_mask & XRISP_BYPASS_PE) ? 1u : 0u)
        || p_stg[11] != ((info.bypass_mask & XRISP_BYPASS_CVE) ? 1u : 0u)
        || xrisp_get_le32(p_stg + 36u) != ((info.bypass_mask & XRISP_BYPASS_CVE) ? 1u : 0u))
        return -EBADMSG;
    if (xrisp_get_le32(p_str + 20u) != info.width || xrisp_get_le32(p_str + 24u) != info.height)
        return -EBADMSG;
    if (xrisp_get_le16(p_cal + 12u) != info.black_level)
        return -EBADMSG;
    if (xrisp_get_le16(p_cal + 14u) != (uint16_t)((info.raw_bits == 14u) ? 16383u : 1023u))
        return -EBADMSG;
    if (xrisp_get_le32(p_cal + 16u) == 0u || xrisp_get_le32(p_cal + 20u) == 0u
        || xrisp_get_le32(p_cal + 24u) == 0u || xrisp_get_le32(p_cal + 28u) == 0u)
        return -EBADMSG;
    if (xrisp_get_le32(p_ae + 20u) == 0u || xrisp_get_le32(p_ae + 32u) == 0u)
        return -EBADMSG;

    memset(&check_cfg, 0, sizeof(check_cfg));
    check_cfg.pipe_id = info.pipe_id;
    check_cfg.cam_id = info.cam_id;
    check_cfg.master_cam_id = info.master_cam_id;
    check_cfg.raw_bits = info.raw_bits;
    check_cfg.bayer_order = info.bayer_order;
    check_cfg.allow_non_raw14 = p_sen[13];
    check_cfg.black_level = info.black_level;
    check_cfg.width = info.width;
    check_cfg.height = info.height;
    check_cfg.bypass_mask = info.bypass_mask;
    check_cfg.exposure_ns = info.exposure_ns;
    check_cfg.iso = info.iso;
    check_cfg.frame_duration_ns = xrisp_get_le32(p_ae + 20u);
    check_cfg.req_id = info.req_id;

    rc = validate_cfg(&check_cfg);
    if (rc != 0)
        return rc;

    if (out_info)
        *out_info = info;
    return 0;
}

int xrisp_bayer_from_string(const char *s, xrisp_bayer_order_t *out)
{
    if (!s || !out)
        return -EINVAL;
    if (strcmp(s, "rggb") == 0 || strcmp(s, "RGGB") == 0) {
        *out = XRISP_BAYER_RGGB;
        return 0;
    }
    if (strcmp(s, "grbg") == 0 || strcmp(s, "GRBG") == 0) {
        *out = XRISP_BAYER_GRBG;
        return 0;
    }
    if (strcmp(s, "gbrg") == 0 || strcmp(s, "GBRG") == 0) {
        *out = XRISP_BAYER_GBRG;
        return 0;
    }
    if (strcmp(s, "bggr") == 0 || strcmp(s, "BGGR") == 0) {
        *out = XRISP_BAYER_BGGR;
        return 0;
    }
    return -EINVAL;
}

const char *xrisp_bayer_to_string(uint8_t bayer_order)
{
    switch (bayer_order) {
    case XRISP_BAYER_RGGB: return "rggb";
    case XRISP_BAYER_GRBG: return "grbg";
    case XRISP_BAYER_GBRG: return "gbrg";
    case XRISP_BAYER_BGGR: return "bggr";
    default:               return "unknown";
    }
}
