/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_h264_decode.c - Independent H.264 Baseline/Main/High (8-bit 4:2:0)
 * CAVLC/CABAC + 8x8 + scaling list + multi-frame I+P DPB parser,
 * XRING O1 VC9000D (hw_build_id=0x1fde, DEC_MODE_H264_H10P=15) register &
 * VCMD v1.5.0 generator, DMA-BUF + /dev/xring_vpu_memmap SMMU IOVA adapter,
 * high-fidelity Mock VDEC auditor, and packed NV12 comparator.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_vpu_h264_decode.h"
#include "xring_vpu_h264_tables.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define H264_RBSP_HDR_MAX_BYTES   4096u
#define H264_PAGE_SIZE            4096u
#define H264_IOVA_ALIGN           16u
#define H264_MAX_EINTR_RETRIES    8u
#define H264_MAX_DMABUF_BYTES     (64u * 1024u * 1024u)
#define H264_MAX_STREAM_OUT_BYTES (256u * 1024u * 1024u)
#define H264_MAX_STREAM_NALS      4096u
#define H264_MAX_RPLM_OPS         32u

/* =========================================================================
 * Part 1: Independent Annex-B splitter, RBSP unescaper & Exp-Golomb parser
 * ========================================================================= */

struct h264_bitreader {
    const uint8_t *data;
    size_t         byte_len;
    size_t         bit_pos;
    size_t         total_bits;
};

static void br_init(struct h264_bitreader *br, const uint8_t *data, size_t byte_len)
{
    br->data = data;
    br->byte_len = byte_len;
    br->bit_pos = 0u;
    br->total_bits = byte_len * 8u;
}

static size_t br_bits_left(const struct h264_bitreader *br)
{
    if (br->bit_pos >= br->total_bits)
        return 0u;
    return br->total_bits - br->bit_pos;
}

static int br_read_bits(struct h264_bitreader *br, uint32_t n, uint32_t *out)
{
    uint32_t val = 0u;
    uint32_t i;

    if (!br || !out || n > 32u)
        return -EINVAL;
    if (n == 0u) {
        *out = 0u;
        return 0;
    }
    if (br_bits_left(br) < (size_t)n)
        return -EBADMSG;

    for (i = 0u; i < n; i++) {
        size_t byte_idx = br->bit_pos >> 3;
        uint32_t bit_shift = 7u - (uint32_t)(br->bit_pos & 7u);
        uint32_t bit = ((uint32_t)br->data[byte_idx] >> bit_shift) & 1u;
        val = (val << 1) | bit;
        br->bit_pos++;
    }
    *out = val;
    return 0;
}

static int br_read_bit(struct h264_bitreader *br, uint8_t *out)
{
    uint32_t v = 0u;
    int rc = br_read_bits(br, 1u, &v);
    if (rc != 0)
        return rc;
    *out = (uint8_t)v;
    return 0;
}

static int br_read_ue64(struct h264_bitreader *br, uint64_t *out)
{
    uint32_t lz = 0u;
    uint32_t suffix = 0u;
    uint8_t bit = 0u;
    int rc;

    if (!br || !out)
        return -EINVAL;
    while (1) {
        rc = br_read_bit(br, &bit);
        if (rc != 0)
            return rc;
        if (bit != 0u)
            break;
        lz++;
        if (lz > 32u)
            return -EBADMSG;
    }
    if (lz == 0u) {
        *out = 0u;
        return 0;
    }
    rc = br_read_bits(br, lz, &suffix);
    if (rc != 0)
        return rc;
    *out = ((UINT64_C(1) << lz) - 1u) + (uint64_t)suffix;
    return 0;
}

static int br_read_ue(struct h264_bitreader *br, uint32_t *out)
{
    uint64_t v = 0u;
    int rc;

    if (!br || !out)
        return -EINVAL;
    rc = br_read_ue64(br, &v);
    if (rc != 0)
        return rc;
    if (v > UINT32_MAX)
        return -EOVERFLOW;
    *out = (uint32_t)v;
    return 0;
}

static int br_read_se(struct h264_bitreader *br, int32_t *out)
{
    uint64_t code = 0u;
    int64_t val;
    int rc;

    if (!br || !out)
        return -EINVAL;
    rc = br_read_ue64(br, &code);
    if (rc != 0)
        return rc;
    if (code == 0u) {
        *out = 0;
        return 0;
    }
    if ((code & 1u) != 0u) {
        uint64_t mag = (code >> 1) + 1u;
        if (mag > (uint64_t)INT32_MAX)
            return -EOVERFLOW;
        val = (int64_t)mag;
    } else {
        uint64_t mag = code >> 1;
        if (mag > (uint64_t)INT32_MAX + 1u)
            return -EOVERFLOW;
        val = -(int64_t)mag;
    }
    *out = (int32_t)val;
    return 0;
}

/* ITU-T H.264 7.2 more_rbsp_data(): true iff unread bits exist before rbsp_stop_one_bit. */
static bool br_more_rbsp_data(const struct h264_bitreader *br)
{
    size_t byte_idx;
    uint8_t last_nz;
    uint32_t trailing_zeros = 0u;
    size_t stop_bit_pos;

    if (!br || br->bit_pos >= br->total_bits)
        return false;
    byte_idx = br->byte_len;
    while (byte_idx > 0u && br->data[byte_idx - 1u] == 0u)
        byte_idx--;
    if (byte_idx == 0u)
        return false;
    last_nz = br->data[byte_idx - 1u];
    while (trailing_zeros < 7u && (last_nz & (uint8_t)(1u << trailing_zeros)) == 0u)
        trailing_zeros++;
    stop_bit_pos = (byte_idx - 1u) * 8u + (size_t)(7u - trailing_zeros);
    return br->bit_pos < stop_bit_pos;
}

static void fill_default_scaling_4x4(uint8_t dst_raster[16], bool is_intra)
{
    const uint8_t *src = is_intra ? h264_default_4x4_intra : h264_default_4x4_inter;
    uint32_t j;

    for (j = 0u; j < 16u; j++)
        dst_raster[h264_zigzag_4x4[j]] = src[j];
}

static void fill_default_scaling_8x8(uint8_t dst_raster[64], bool is_intra)
{
    const uint8_t *src = is_intra ? h264_default_8x8_intra : h264_default_8x8_inter;
    uint32_t j;

    for (j = 0u; j < 64u; j++)
        dst_raster[h264_zigzag_8x8[j]] = src[j];
}

static void fill_flat_scaling_lists(uint8_t sl4[6][16], uint8_t sl8[2][64])
{
    memset(sl4, 16, 6u * 16u);
    memset(sl8, 16, 2u * 64u);
}

/* ITU-T H.264 7.3.2.1.1.1 scaling_list(), stored in row-major raster order. */
static int parse_scaling_list(struct h264_bitreader *br, uint32_t idx, uint8_t *dst_raster)
{
    const uint32_t size = (idx < 6u) ? 16u : 64u;
    const uint8_t *scan = (idx < 6u) ? h264_zigzag_4x4 : h264_zigzag_8x8;
    uint32_t last_scale = 8u;
    uint32_t next_scale = 8u;
    uint32_t j;

    for (j = 0u; j < size; j++) {
        if (next_scale != 0u) {
            int32_t delta = 0;
            int rc = br_read_se(br, &delta);
            if (rc != 0 || delta < -128 || delta > 127)
                return -EBADMSG;
            next_scale = (uint32_t)((int32_t)last_scale + delta + 256) & 0xFFu;
            if (j == 0u && next_scale == 0u) {
                if (idx < 6u)
                    fill_default_scaling_4x4(dst_raster, idx < 3u);
                else
                    fill_default_scaling_8x8(dst_raster, idx == 6u);
                return 0;
            }
        }
        last_scale = (next_scale == 0u) ? last_scale : next_scale;
        dst_raster[scan[j]] = (uint8_t)last_scale;
    }
    return 0;
}

/* Resolve effective PPS scaling lists against its referenced SPS (ITU-T H.264 Table 7-2). */
static void resolve_pps_scaling_lists(const struct xring_vpu_h264_sps *sps,
                                      struct xring_vpu_h264_pps *pps)
{
    uint32_t i;
    uint32_t n_lists;

    if (!sps->seq_scaling_matrix_present_flag && !pps->pic_scaling_matrix_present_flag) {
        fill_flat_scaling_lists(pps->scaling_list_4x4, pps->scaling_list_8x8);
        return;
    }
    if (!pps->pic_scaling_matrix_present_flag) {
        memcpy(pps->scaling_list_4x4, sps->scaling_list_4x4, sizeof(pps->scaling_list_4x4));
        memcpy(pps->scaling_list_8x8, sps->scaling_list_8x8, sizeof(pps->scaling_list_8x8));
        return;
    }

    n_lists = 6u + (pps->transform_8x8_mode_flag ? 2u : 0u);
    for (i = 0u; i < n_lists; i++) {
        if (pps->pic_scaling_list_present_flag[i] != 0u)
            continue;
        if (!sps->seq_scaling_matrix_present_flag) {
            /* Scaling list fallback rule A (ITU-T H.264 Table 7-2). */
            if (i == 0u)
                fill_default_scaling_4x4(pps->scaling_list_4x4[0], true);
            else if (i == 3u)
                fill_default_scaling_4x4(pps->scaling_list_4x4[3], false);
            else if (i == 6u)
                fill_default_scaling_8x8(pps->scaling_list_8x8[0], true);
            else if (i == 7u)
                fill_default_scaling_8x8(pps->scaling_list_8x8[1], false);
            else
                memcpy(pps->scaling_list_4x4[i], pps->scaling_list_4x4[i - 1u], 16u);
        } else {
            /* Scaling list fallback rule B (ITU-T H.264 Table 7-2 / OS4 FallbackScalingPps). */
            if (i == 0u)
                memcpy(pps->scaling_list_4x4[0], sps->scaling_list_4x4[0], 16u);
            else if (i == 3u)
                memcpy(pps->scaling_list_4x4[3], sps->scaling_list_4x4[3], 16u);
            else if (i == 6u)
                memcpy(pps->scaling_list_8x8[0], sps->scaling_list_8x8[0], 64u);
            else if (i == 7u)
                memcpy(pps->scaling_list_8x8[1], sps->scaling_list_8x8[1], 64u);
            else
                memcpy(pps->scaling_list_4x4[i], pps->scaling_list_4x4[i - 1u], 16u);
        }
    }
    if (n_lists == 6u) {
        if (sps->seq_scaling_matrix_present_flag)
            memcpy(pps->scaling_list_8x8, sps->scaling_list_8x8, sizeof(pps->scaling_list_8x8));
        else
            memset(pps->scaling_list_8x8, 16, sizeof(pps->scaling_list_8x8));
    }
}

/*
 * Remove Annex-B emulation-prevention bytes (00 00 03 -> 00 00) from a NAL
 * payload (bytes after the 1-byte NAL header) into a bounded RBSP buffer.
 * When `require_full` is true, returns -EBADMSG if output would exceed `out_cap`.
 */
static int rbsp_unescape_bounded(const uint8_t *nal_body, size_t body_len,
                                 uint8_t *out_rbsp, size_t out_cap,
                                 bool require_full, size_t *out_len)
{
    size_t i = 0u;
    size_t o = 0u;
    uint32_t zeros = 0u;

    if (!nal_body || !out_rbsp || !out_len || out_cap == 0u)
        return -EINVAL;

    while (i < body_len) {
        uint8_t b = nal_body[i];
        if (zeros == 2u && b == 0x03u) {
            if (i + 1u >= body_len || nal_body[i + 1u] > 0x03u)
                return -EBADMSG;
            zeros = 0u;
            i++;
            continue;
        }
        if (zeros >= 2u && (b == 0x00u || b == 0x01u))
            return -EBADMSG;
        if (o >= out_cap) {
            if (require_full)
                return -EBADMSG;
            break;
        }
        out_rbsp[o++] = b;
        if (b == 0x00u)
            zeros++;
        else
            zeros = 0u;
        i++;
    }
    *out_len = o;
    return 0;
}

static int rbsp_unescape_prefix(const uint8_t *nal_body, size_t body_len,
                                uint8_t *out_rbsp, size_t out_cap,
                                size_t *out_len)
{
    return rbsp_unescape_bounded(nal_body, body_len, out_rbsp, out_cap, false, out_len);
}

/* Locate next Annex-B start code (00 00 01 or 00 00 00 01) from `start`. */
static bool find_annexb_start_code(const uint8_t *buf, size_t len, size_t start,
                                   size_t *out_pos, size_t *out_sc_len)
{
    size_t i = start;

    while (i + 3u <= len) {
        if (buf[i] == 0x00u && buf[i + 1u] == 0x00u) {
            if (buf[i + 2u] == 0x01u) {
                *out_pos = i;
                *out_sc_len = 3u;
                return true;
            }
            if (i + 4u <= len && buf[i + 2u] == 0x00u && buf[i + 3u] == 0x01u) {
                *out_pos = i;
                *out_sc_len = 4u;
                return true;
            }
        }
        i++;
    }
    return false;
}

static int parse_sps_rbsp(const uint8_t *rbsp, size_t rbsp_len,
                          bool strict_baseline,
                          struct xring_vpu_h264_sps *sps)
{
    struct h264_bitreader br;
    uint32_t v = 0u;
    int32_t sv = 0;
    uint8_t b = 0u;
    uint32_t coded_w;
    uint32_t coded_h;
    int rc;

    if (!rbsp || rbsp_len < 4u || !sps)
        return -EBADMSG;
    memset(sps, 0, sizeof(*sps));
    fill_flat_scaling_lists(sps->scaling_list_4x4, sps->scaling_list_8x8);
    br_init(&br, rbsp, rbsp_len);

    rc = br_read_bits(&br, 8u, &v);
    if (rc != 0)
        return rc;
    sps->profile_idc = (uint8_t)v;
    if (strict_baseline) {
        if (sps->profile_idc != XRING_VPU_H264_PROFILE_BASELINE)
            return -ENOTSUP;
    } else {
        if (sps->profile_idc != XRING_VPU_H264_PROFILE_BASELINE &&
            sps->profile_idc != XRING_VPU_H264_PROFILE_MAIN &&
            sps->profile_idc != XRING_VPU_H264_PROFILE_HIGH)
            return -ENOTSUP;
    }

    rc = br_read_bits(&br, 8u, &v);
    if (rc != 0)
        return rc;
    sps->constraint_flags = (uint8_t)v;

    rc = br_read_bits(&br, 8u, &v);
    if (rc != 0)
        return rc;
    sps->level_idc = (uint8_t)v;
    if (sps->level_idc == 0u)
        return -EBADMSG;

    rc = br_read_ue(&br, &v);
    if (rc != 0 || v > 31u)
        return -EBADMSG;
    sps->sps_id = (uint8_t)v;

    /* Default 4:2:0 8-bit; High profile (100) parses explicit chroma/depth/scaling syntax. */
    sps->chroma_format_idc = 1u;
    sps->bit_depth_luma_minus8 = 0u;
    sps->bit_depth_chroma_minus8 = 0u;
    if (sps->profile_idc == XRING_VPU_H264_PROFILE_HIGH) {
        rc = br_read_ue(&br, &v);
        if (rc != 0 || v > 3u)
            return -EBADMSG;
        sps->chroma_format_idc = (uint8_t)v;
        if (sps->chroma_format_idc != 1u)
            return -ENOTSUP; /* Only 4:2:0 (NV12) verified on PP0 */

        rc = br_read_ue(&br, &v);
        if (rc != 0 || v > 6u)
            return -EBADMSG;
        sps->bit_depth_luma_minus8 = (uint8_t)v;
        if (sps->bit_depth_luma_minus8 != 0u)
            return -ENOTSUP; /* Only 8-bit verified; 10-bit Fail-Closed */

        rc = br_read_ue(&br, &v);
        if (rc != 0 || v > 6u)
            return -EBADMSG;
        sps->bit_depth_chroma_minus8 = (uint8_t)v;
        if (sps->bit_depth_chroma_minus8 != 0u)
            return -ENOTSUP;

        rc = br_read_bit(&br, &sps->qpprime_y_zero_transform_bypass_flag);
        if (rc != 0)
            return rc;
        if (sps->qpprime_y_zero_transform_bypass_flag != 0u)
            return -ENOTSUP; /* Lossless QP'=0 transform bypass unverified -> Fail-Closed */

        rc = br_read_bit(&br, &sps->seq_scaling_matrix_present_flag);
        if (rc != 0)
            return rc;
        if (sps->seq_scaling_matrix_present_flag != 0u) {
            uint32_t i;
            for (i = 0u; i < 8u; i++) {
                rc = br_read_bit(&br, &sps->seq_scaling_list_present_flag[i]);
                if (rc != 0)
                    return rc;
                if (sps->seq_scaling_list_present_flag[i] != 0u) {
                    uint8_t *dst = (i < 6u) ? sps->scaling_list_4x4[i]
                                            : sps->scaling_list_8x8[i - 6u];
                    rc = parse_scaling_list(&br, i, dst);
                    if (rc != 0)
                        return rc;
                } else {
                    /* Fallback rule A (ITU-T H.264 Table 7-2 / OS4 FallbackScaling). */
                    if (i == 0u)
                        fill_default_scaling_4x4(sps->scaling_list_4x4[0], true);
                    else if (i == 3u)
                        fill_default_scaling_4x4(sps->scaling_list_4x4[3], false);
                    else if (i == 6u)
                        fill_default_scaling_8x8(sps->scaling_list_8x8[0], true);
                    else if (i == 7u)
                        fill_default_scaling_8x8(sps->scaling_list_8x8[1], false);
                    else
                        memcpy(sps->scaling_list_4x4[i], sps->scaling_list_4x4[i - 1u], 16u);
                }
            }
        }
    }

    rc = br_read_ue(&br, &v);
    if (rc != 0 || v > 12u)
        return -EBADMSG;
    sps->log2_max_frame_num_minus4 = (uint8_t)v;

    rc = br_read_ue(&br, &v);
    if (rc != 0 || v > 2u)
        return -EBADMSG;
    sps->pic_order_cnt_type = (uint8_t)v;

    if (sps->pic_order_cnt_type == 0u) {
        rc = br_read_ue(&br, &v);
        if (rc != 0 || v > 12u)
            return -EBADMSG;
        sps->log2_max_pic_order_cnt_lsb_minus4 = (uint8_t)v;
    } else if (sps->pic_order_cnt_type == 1u) {
        uint32_t cycle_cnt = 0u;
        uint32_t i;

        rc = br_read_bit(&br, &sps->delta_pic_order_always_zero_flag);
        if (rc != 0)
            return rc;
        rc = br_read_se(&br, &sv);
        if (rc != 0)
            return rc;
        sps->offset_for_non_ref_pic = sv;
        rc = br_read_se(&br, &sv);
        if (rc != 0)
            return rc;
        sps->offset_for_top_to_bottom_field = sv;
        rc = br_read_ue(&br, &cycle_cnt);
        if (rc != 0 || cycle_cnt > XRING_VPU_H264_MAX_POC_CYCLE)
            return -EBADMSG;
        sps->num_ref_frames_in_poc_cycle = (uint8_t)cycle_cnt;
        for (i = 0u; i < cycle_cnt; i++) {
            rc = br_read_se(&br, &sv);
            if (rc != 0)
                return rc;
            sps->offset_for_ref_frame[i] = sv;
        }
    }

    rc = br_read_ue(&br, &v);
    if (rc != 0 || v > XRING_VPU_H264_MAX_DPB_SLOTS)
        return -EBADMSG;
    sps->max_num_ref_frames = (uint8_t)v;

    rc = br_read_bit(&br, &sps->gaps_in_frame_num_allowed);
    if (rc != 0)
        return rc;

    rc = br_read_ue(&br, &v);
    if (rc != 0 || v >= (XRING_VPU_H264_MAX_DIM / 16u))
        return -EBADMSG;
    sps->pic_width_in_mbs = (uint16_t)(v + 1u);

    rc = br_read_ue(&br, &v);
    if (rc != 0 || v >= (XRING_VPU_H264_MAX_DIM / 16u))
        return -EBADMSG;
    sps->pic_height_in_map_units = (uint16_t)(v + 1u);

    rc = br_read_bit(&br, &sps->frame_mbs_only_flag);
    if (rc != 0)
        return rc;
    if (sps->frame_mbs_only_flag == 0u)
        return -ENOTSUP;

    rc = br_read_bit(&br, &sps->direct_8x8_inference_flag);
    if (rc != 0)
        return rc;

    coded_w = (uint32_t)sps->pic_width_in_mbs * 16u;
    coded_h = (uint32_t)sps->pic_height_in_map_units * 16u;
    if (coded_w < XRING_VPU_H264_MIN_DIM || coded_w > XRING_VPU_H264_MAX_DIM ||
        coded_h < XRING_VPU_H264_MIN_DIM || coded_h > XRING_VPU_H264_MAX_DIM)
        return -EINVAL;
    sps->coded_width = coded_w;
    sps->coded_height = coded_h;

    rc = br_read_bit(&br, &sps->frame_cropping_flag);
    if (rc != 0)
        return rc;
    if (sps->frame_cropping_flag != 0u) {
        uint32_t cl = 0u, cr = 0u, ct = 0u, cb = 0u;
        uint64_t cx, cy;

        if (br_read_ue(&br, &cl) != 0 || br_read_ue(&br, &cr) != 0 ||
            br_read_ue(&br, &ct) != 0 || br_read_ue(&br, &cb) != 0)
            return -EBADMSG;
        if (cl > 0xFFFFu || cr > 0xFFFFu || ct > 0xFFFFu || cb > 0xFFFFu)
            return -EBADMSG;
        cx = ((uint64_t)cl + (uint64_t)cr) * 2u;
        cy = ((uint64_t)ct + (uint64_t)cb) * 2u;
        if (cx >= coded_w || cy >= coded_h)
            return -EBADMSG;
        sps->crop_left = (uint16_t)cl;
        sps->crop_right = (uint16_t)cr;
        sps->crop_top = (uint16_t)ct;
        sps->crop_bottom = (uint16_t)cb;
        sps->crop_x = cl * 2u;
        sps->crop_y = ct * 2u;
        sps->display_width = coded_w - (uint32_t)cx;
        sps->display_height = coded_h - (uint32_t)cy;
    } else {
        sps->crop_x = 0u;
        sps->crop_y = 0u;
        sps->display_width = coded_w;
        sps->display_height = coded_h;
    }

    if (sps->display_width < XRING_VPU_H264_MIN_DIM ||
        sps->display_height < XRING_VPU_H264_MIN_DIM ||
        (sps->display_width & 1u) != 0u ||
        (sps->display_height & 1u) != 0u)
        return -EINVAL;

    /* vui_parameters_present_flag must be readable (ignore trailing VUI). */
    rc = br_read_bit(&br, &b);
    if (rc != 0)
        return rc;
    return 0;
}

static int parse_pps_rbsp(const uint8_t *rbsp, size_t rbsp_len,
                          bool strict_baseline,
                          struct xring_vpu_h264_pps *pps)
{
    struct h264_bitreader br;
    uint32_t v = 0u;
    int32_t sv = 0;
    int rc;

    if (!rbsp || rbsp_len < 1u || !pps)
        return -EBADMSG;
    memset(pps, 0, sizeof(*pps));
    fill_flat_scaling_lists(pps->scaling_list_4x4, pps->scaling_list_8x8);
    br_init(&br, rbsp, rbsp_len);

    rc = br_read_ue(&br, &v);
    if (rc != 0 || v > 255u)
        return -EBADMSG;
    pps->pps_id = (uint8_t)v;

    rc = br_read_ue(&br, &v);
    if (rc != 0 || v > 31u)
        return -EBADMSG;
    pps->sps_id = (uint8_t)v;

    rc = br_read_bit(&br, &pps->entropy_coding_mode_flag);
    if (rc != 0)
        return rc;
    if (strict_baseline && pps->entropy_coding_mode_flag != 0u)
        return -ENOTSUP; /* CABAC forbidden in Baseline profile */

    rc = br_read_bit(&br, &pps->bottom_field_pic_order_in_frame_present_flag);
    if (rc != 0)
        return rc;

    rc = br_read_ue(&br, &v);
    if (rc != 0 || v > 7u)
        return -EBADMSG;
    if (v != 0u)
        return -ENOTSUP; /* FMO slice groups unsupported */
    pps->num_slice_groups_minus1 = 0u;

    rc = br_read_ue(&br, &v);
    if (rc != 0 || v > 31u)
        return -EBADMSG;
    pps->num_ref_idx_l0_default_active_minus1 = (uint8_t)v;

    rc = br_read_ue(&br, &v);
    if (rc != 0 || v > 31u)
        return -EBADMSG;
    pps->num_ref_idx_l1_default_active_minus1 = (uint8_t)v;

    rc = br_read_bit(&br, &pps->weighted_pred_flag);
    if (rc != 0)
        return rc;
    if (strict_baseline && pps->weighted_pred_flag != 0u)
        return -ENOTSUP;

    rc = br_read_bits(&br, 2u, &v);
    if (rc != 0 || v > 2u)
        return -EBADMSG;
    if (strict_baseline && v != 0u)
        return -ENOTSUP;
    pps->weighted_bipred_idc = (uint8_t)v;

    rc = br_read_se(&br, &sv);
    if (rc != 0 || sv < -26 || sv > 25)
        return -EBADMSG;
    pps->pic_init_qp_minus26 = (int8_t)sv;

    rc = br_read_se(&br, &sv);
    if (rc != 0 || sv < -26 || sv > 25)
        return -EBADMSG;
    pps->pic_init_qs_minus26 = (int8_t)sv;

    rc = br_read_se(&br, &sv);
    if (rc != 0 || sv < -12 || sv > 12)
        return -EBADMSG;
    pps->chroma_qp_index_offset = (int8_t)sv;
    pps->second_chroma_qp_index_offset = pps->chroma_qp_index_offset;

    rc = br_read_bit(&br, &pps->deblocking_filter_control_present_flag);
    if (rc != 0)
        return rc;
    rc = br_read_bit(&br, &pps->constrained_intra_pred_flag);
    if (rc != 0)
        return rc;
    rc = br_read_bit(&br, &pps->redundant_pic_cnt_present_flag);
    if (rc != 0)
        return rc;

    if (!strict_baseline && br_more_rbsp_data(&br)) {
        pps->has_high_ext = 1u;
        rc = br_read_bit(&br, &pps->transform_8x8_mode_flag);
        if (rc != 0)
            return rc;
        rc = br_read_bit(&br, &pps->pic_scaling_matrix_present_flag);
        if (rc != 0)
            return rc;
        if (pps->pic_scaling_matrix_present_flag != 0u) {
            uint32_t n_lists = 6u + (pps->transform_8x8_mode_flag ? 2u : 0u);
            uint32_t i;
            for (i = 0u; i < n_lists; i++) {
                rc = br_read_bit(&br, &pps->pic_scaling_list_present_flag[i]);
                if (rc != 0)
                    return rc;
                if (pps->pic_scaling_list_present_flag[i] != 0u) {
                    uint8_t *dst = (i < 6u) ? pps->scaling_list_4x4[i]
                                            : pps->scaling_list_8x8[i - 6u];
                    rc = parse_scaling_list(&br, i, dst);
                    if (rc != 0)
                        return rc;
                }
            }
        }
        rc = br_read_se(&br, &sv);
        if (rc != 0 || sv < -12 || sv > 12)
            return -EBADMSG;
        pps->second_chroma_qp_index_offset = (int8_t)sv;
    }

    return 0;
}

static int validate_sps_pps_pair(const struct xring_vpu_h264_sps *sps,
                                 const struct xring_vpu_h264_pps *pps)
{
    if (!sps || !pps || pps->sps_id != sps->sps_id)
        return -EBADMSG;
    if (sps->profile_idc == XRING_VPU_H264_PROFILE_BASELINE) {
        if (pps->has_high_ext != 0u ||
            pps->entropy_coding_mode_flag != 0u ||
            pps->weighted_pred_flag != 0u ||
            pps->weighted_bipred_idc != 0u ||
            pps->transform_8x8_mode_flag != 0u ||
            pps->pic_scaling_matrix_present_flag != 0u)
            return -ENOTSUP;
    } else if (sps->profile_idc == XRING_VPU_H264_PROFILE_MAIN) {
        if (pps->has_high_ext != 0u ||
            pps->transform_8x8_mode_flag != 0u ||
            pps->pic_scaling_matrix_present_flag != 0u)
            return -ENOTSUP;
    }
    return 0;
}

static int parse_slice_rbsp(const uint8_t *rbsp, size_t rbsp_len,
                            const struct xring_vpu_h264_sps *sps,
                            const struct xring_vpu_h264_pps *pps,
                            uint8_t nal_ref_idc, uint8_t nal_unit_type,
                            bool allow_non_idr,
                            struct xring_vpu_h264_idr_slice *sl)
{
    struct h264_bitreader br;
    uint32_t v = 0u;
    int32_t sv = 0;
    uint32_t st_mod;
    uint32_t max_frame_num;
    size_t poc_start;
    size_t poc_bits;
    int32_t slice_qp;
    int rc;

    if (!rbsp || rbsp_len < 2u || !sps || !pps || !sl)
        return -EBADMSG;
    if (nal_unit_type != 5u && !(allow_non_idr && nal_unit_type == 1u))
        return -ENOTSUP;
    if (nal_unit_type == 5u && nal_ref_idc == 0u)
        return -EBADMSG; /* ITU-T H.264 7.4.1: nal_ref_idc shall not be 0 for IDR */

    memset(sl, 0, sizeof(*sl));
    sl->nal_ref_idc = nal_ref_idc;
    sl->nal_unit_type = nal_unit_type;
    sl->is_idr = (nal_unit_type == 5u) ? 1u : 0u;
    br_init(&br, rbsp, rbsp_len);

    rc = br_read_ue(&br, &sl->first_mb_in_slice);
    if (rc != 0)
        return rc;
    if (sl->first_mb_in_slice != 0u)
        return -ENOTSUP; /* Single-slice-per-frame only */

    rc = br_read_ue(&br, &sl->slice_type);
    if (rc != 0 || sl->slice_type > 9u)
        return -EBADMSG;
    st_mod = sl->slice_type % 5u;
    if (sl->is_idr) {
        if (st_mod != XRING_VPU_H264_SLICE_TYPE_I)
            return (st_mod == XRING_VPU_H264_SLICE_TYPE_P ||
                    st_mod == XRING_VPU_H264_SLICE_TYPE_B) ? -EBADMSG : -ENOTSUP;
    } else {
        if (st_mod != XRING_VPU_H264_SLICE_TYPE_I &&
            st_mod != XRING_VPU_H264_SLICE_TYPE_P)
            return -ENOTSUP; /* B/SP/SI slices Fail-Closed */
    }
    sl->is_p_slice = (st_mod == XRING_VPU_H264_SLICE_TYPE_P) ? 1u : 0u;

    rc = br_read_ue(&br, &v);
    if (rc != 0 || v != pps->pps_id)
        return -EBADMSG;
    sl->pps_id = (uint8_t)v;

    max_frame_num = 1u << ((uint32_t)sps->log2_max_frame_num_minus4 + 4u);
    rc = br_read_bits(&br, (uint32_t)sps->log2_max_frame_num_minus4 + 4u, &v);
    if (rc != 0 || v > 0xFFFFu || v >= max_frame_num)
        return -EBADMSG;
    if (sl->is_idr && v != 0u)
        return -EBADMSG; /* H.264 7.4.3 requires frame_num == 0 for IDR */
    sl->frame_num = (uint16_t)v;

    if (sl->is_idr) {
        rc = br_read_ue(&br, &v);
        if (rc != 0 || v > 65535u)
            return -EBADMSG;
        sl->idr_pic_id = (uint16_t)v;
    }

    poc_start = br.bit_pos;
    if (sps->pic_order_cnt_type == 0u) {
        rc = br_read_bits(&br, (uint32_t)sps->log2_max_pic_order_cnt_lsb_minus4 + 4u,
                          &sl->pic_order_cnt_lsb);
        if (rc != 0)
            return rc;
        if (pps->bottom_field_pic_order_in_frame_present_flag != 0u) {
            rc = br_read_se(&br, &sl->delta_pic_order_cnt_bottom);
            if (rc != 0)
                return rc;
        }
    } else if (sps->pic_order_cnt_type == 1u && sps->delta_pic_order_always_zero_flag == 0u) {
        rc = br_read_se(&br, &sl->delta_pic_order_cnt[0]);
        if (rc != 0)
            return rc;
        if (pps->bottom_field_pic_order_in_frame_present_flag != 0u) {
            rc = br_read_se(&br, &sl->delta_pic_order_cnt[1]);
            if (rc != 0)
                return rc;
        }
    }
    poc_bits = br.bit_pos - poc_start;
    if (poc_bits > 255u)
        return -EBADMSG;
    sl->poc_bit_len = (uint16_t)poc_bits;

    if (pps->redundant_pic_cnt_present_flag != 0u) {
        rc = br_read_ue(&br, &v);
        if (rc != 0 || v > 127u)
            return -EBADMSG;
        if (v != 0u)
            return -ENOTSUP; /* Redundant coded slices Fail-Closed */
    }

    sl->num_ref_idx_l0_active_minus1 = pps->num_ref_idx_l0_default_active_minus1;
    if (sl->is_p_slice) {
        rc = br_read_bit(&br, &sl->num_ref_idx_active_override_flag);
        if (rc != 0)
            return rc;
        if (sl->num_ref_idx_active_override_flag != 0u) {
            rc = br_read_ue(&br, &v);
            if (rc != 0 || v > 15u) /* Progressive frame max 16 active L0 refs (H.264 7.4.3) */
                return -EBADMSG;
            sl->num_ref_idx_l0_active_minus1 = (uint8_t)v;
        }
        if (sl->num_ref_idx_l0_active_minus1 > 15u)
            return -EBADMSG; /* Progressive frame max 16 active L0 refs (H.264 7.4.3) */

        /* ref_pic_list_modification() for P slice (ITU-T H.264 7.3.3.1); HW applies via swreg[30..39]. */
        rc = br_read_bit(&br, &sl->ref_pic_list_modification_flag_l0);
        if (rc != 0)
            return rc;
        if (sl->ref_pic_list_modification_flag_l0 != 0u) {
            uint32_t ops = 0u;
            while (1) {
                uint32_t idc = 0u;
                rc = br_read_ue(&br, &idc);
                if (rc != 0 || idc > 3u)
                    return -EBADMSG;
                if (idc == 3u)
                    break;
                if (ops >= H264_MAX_RPLM_OPS)
                    return -EBADMSG;
                rc = br_read_ue(&br, &v);
                if (rc != 0)
                    return rc;
                if ((idc == 0u || idc == 1u) && v >= max_frame_num)
                    return -EBADMSG;
                if (idc == 2u && v >= XRING_VPU_H264_MAX_DPB_SLOTS)
                    return -EBADMSG;
                ops++;
            }
            sl->ref_pic_list_mod_count_l0 = (uint8_t)ops;
        }

        /* pred_weight_table() for P slice when weighted_pred_flag == 1 (ITU-T H.264 7.3.3.2). */
        if (pps->weighted_pred_flag != 0u) {
            uint32_t ri;
            uint32_t l0_cnt = (uint32_t)sl->num_ref_idx_l0_active_minus1 + 1u;
            if (l0_cnt > 16u)
                return -EBADMSG;
            rc = br_read_ue(&br, &v); /* luma_log2_weight_denom */
            if (rc != 0 || v > 7u)
                return -EBADMSG;
            rc = br_read_ue(&br, &v); /* chroma_log2_weight_denom (4:2:0) */
            if (rc != 0 || v > 7u)
                return -EBADMSG;
            for (ri = 0u; ri < l0_cnt; ri++) {
                uint8_t wf = 0u;
                rc = br_read_bit(&br, &wf); /* luma_weight_l0_flag */
                if (rc != 0)
                    return rc;
                if (wf != 0u) {
                    if (br_read_se(&br, &sv) != 0 || sv < -128 || sv > 127)
                        return -EBADMSG;
                    if (br_read_se(&br, &sv) != 0 || sv < -128 || sv > 127)
                        return -EBADMSG;
                }
                rc = br_read_bit(&br, &wf); /* chroma_weight_l0_flag */
                if (rc != 0)
                    return rc;
                if (wf != 0u) {
                    uint32_t ch;
                    for (ch = 0u; ch < 2u; ch++) {
                        if (br_read_se(&br, &sv) != 0 || sv < -128 || sv > 127)
                            return -EBADMSG;
                        if (br_read_se(&br, &sv) != 0 || sv < -128 || sv > 127)
                            return -EBADMSG;
                    }
                }
            }
        }
    }

    /* dec_ref_pic_marking() (ITU-T H.264 7.3.3.3); RBSP bit count matches OS4 swreg[8][27:17]. */
    if (nal_ref_idc != 0u) {
        size_t rpm_start = br.bit_pos;
        size_t rpm_bits;

        if (sl->is_idr) {
            rc = br_read_bit(&br, &sl->no_output_of_prior_pics_flag);
            if (rc != 0)
                return rc;
            rc = br_read_bit(&br, &sl->long_term_reference_flag);
            if (rc != 0)
                return rc;
            if (sps->max_num_ref_frames == 0u && sl->long_term_reference_flag != 0u)
                return -EBADMSG; /* OS4 0xc73c8 forbids long-term IDR when max_num_ref_frames==0 */
        } else {
            rc = br_read_bit(&br, &sl->adaptive_ref_pic_marking_mode_flag);
            if (rc != 0)
                return rc;
            if (sl->adaptive_ref_pic_marking_mode_flag != 0u) {
                uint32_t mcnt = 0u;
                while (1) {
                    uint32_t op = 0u;
                    uint32_t a1 = 0u;
                    uint32_t a2 = 0u;
                    rc = br_read_ue(&br, &op);
                    if (rc != 0 || op > 6u)
                        return -EBADMSG;
                    if (op == 0u)
                        break;
                    if (mcnt >= XRING_VPU_H264_MAX_MMCO_OPS)
                        return -EBADMSG;
                    if (op == 1u || op == 3u) {
                        rc = br_read_ue(&br, &a1); /* difference_of_pic_nums_minus1 */
                        if (rc != 0 || a1 >= max_frame_num)
                            return -EBADMSG;
                    }
                    if (op == 2u) {
                        rc = br_read_ue(&br, &a1); /* long_term_pic_num */
                        if (rc != 0 || a1 >= XRING_VPU_H264_MAX_DPB_SLOTS)
                            return -EBADMSG;
                    }
                    if (op == 3u) {
                        rc = br_read_ue(&br, &a2); /* long_term_frame_idx */
                        if (rc != 0 || a2 >= XRING_VPU_H264_MAX_DPB_SLOTS)
                            return -EBADMSG;
                    }
                    if (op == 6u) {
                        rc = br_read_ue(&br, &a1); /* long_term_frame_idx */
                        if (rc != 0 || a1 >= XRING_VPU_H264_MAX_DPB_SLOTS)
                            return -EBADMSG;
                    }
                    if (op == 4u) {
                        rc = br_read_ue(&br, &a1); /* max_long_term_frame_idx_plus1 */
                        if (rc != 0 || a1 > (uint32_t)sps->max_num_ref_frames)
                            return -EBADMSG;
                    }
                    sl->mmco[mcnt].opcode = (uint8_t)op;
                    sl->mmco[mcnt].arg1 = a1;
                    sl->mmco[mcnt].arg2 = a2;
                    mcnt++;
                }
                sl->mmco_count = (uint8_t)mcnt;
            }
        }
        rpm_bits = br.bit_pos - rpm_start;
        if (rpm_bits > 0x7FFu)
            return -EBADMSG;
        sl->refpic_mk_bit_len = (uint16_t)rpm_bits;
    } else {
        sl->refpic_mk_bit_len = 0u;
    }

    /* cabac_init_idc (ITU-T H.264 7.3.3; present for non-I CABAC slices, parsed by HW too). */
    if (pps->entropy_coding_mode_flag != 0u && st_mod != XRING_VPU_H264_SLICE_TYPE_I) {
        rc = br_read_ue(&br, &v);
        if (rc != 0 || v > 2u)
            return -EBADMSG;
        sl->cabac_init_idc = (uint8_t)v;
    }

    rc = br_read_se(&br, &sv);
    if (rc != 0 || sv < -51 || sv > 51)
        return -EBADMSG;
    slice_qp = 26 + (int32_t)pps->pic_init_qp_minus26 + sv;
    if (slice_qp < 0 || slice_qp > 51)
        return -EBADMSG;
    sl->slice_qp_delta = (int8_t)sv;

    if (pps->deblocking_filter_control_present_flag != 0u) {
        rc = br_read_ue(&br, &v);
        if (rc != 0 || v > 2u)
            return -EBADMSG;
        sl->disable_deblocking_filter_idc = (uint8_t)v;
        if (sl->disable_deblocking_filter_idc != 1u) {
            rc = br_read_se(&br, &sv);
            if (rc != 0 || sv < -6 || sv > 6)
                return -EBADMSG;
            sl->slice_alpha_c0_offset_div2 = (int8_t)sv;
            rc = br_read_se(&br, &sv);
            if (rc != 0 || sv < -6 || sv > 6)
                return -EBADMSG;
            sl->slice_beta_offset_div2 = (int8_t)sv;
        }
    }

    /* At least 1 bit of slice macroblock payload must follow the slice header. */
    if (br_bits_left(&br) == 0u)
        return -EBADMSG;

    return 0;
}

struct h264_parse_scratch {
    struct xring_vpu_h264_sps sps_tbl[32];
    struct xring_vpu_h264_pps pps_tbl[256];
    uint8_t                   sps_ok[32];
    uint8_t                   pps_ok[256];
    uint8_t                   rbsp[H264_RBSP_HDR_MAX_BYTES];
};

static int peek_slice_first_mb(const uint8_t *rbsp, size_t rbsp_len, uint32_t *out_first_mb)
{
    struct h264_bitreader br;

    if (!rbsp || rbsp_len < 1u || !out_first_mb)
        return -EBADMSG;
    br_init(&br, rbsp, rbsp_len);
    return br_read_ue(&br, out_first_mb);
}

static void preserve_epb_trailing_zero(const uint8_t *annexb, size_t nal_start,
                                       size_t *next_pos, size_t *next_sc_len)
{
    /*
     * If a NAL ends with an escaped emulation-prevention sequence (00 00 03 00)
     * immediately followed by a 3-byte start code (00 00 01), the wire bytes are
     * 00 00 03 [00 00 00 01]. Do not steal the escaped 0x00 into a 4-byte start code.
     */
    if (*next_sc_len == 4u && *next_pos >= nal_start + 4u &&
        annexb[*next_pos - 3u] == 0x00u &&
        annexb[*next_pos - 2u] == 0x00u &&
        annexb[*next_pos - 1u] == 0x03u) {
        (*next_pos)++;
        *next_sc_len = 3u;
    }
}

static int peek_slice_pps_id(const uint8_t *rbsp, size_t rbsp_len,
                             bool allow_p_slice, uint8_t *out_pps_id)
{
    struct h264_bitreader br;
    uint32_t first_mb = 0u;
    uint32_t slice_type = 0u;
    uint32_t pps_id = 0u;
    uint32_t st_mod;
    int rc;

    if (!rbsp || rbsp_len < 2u || !out_pps_id)
        return -EBADMSG;
    br_init(&br, rbsp, rbsp_len);
    rc = br_read_ue(&br, &first_mb);
    if (rc != 0)
        return rc;
    if (first_mb != 0u)
        return -ENOTSUP;
    rc = br_read_ue(&br, &slice_type);
    if (rc != 0 || slice_type > 9u)
        return -EBADMSG;
    st_mod = slice_type % 5u;
    if (st_mod != XRING_VPU_H264_SLICE_TYPE_I &&
        !(allow_p_slice && st_mod == XRING_VPU_H264_SLICE_TYPE_P))
        return -ENOTSUP;
    rc = br_read_ue(&br, &pps_id);
    if (rc != 0 || pps_id > 255u)
        return -EBADMSG;
    *out_pps_id = (uint8_t)pps_id;
    return 0;
}

static bool sps_geom_compatible(const struct xring_vpu_h264_sps *a,
                                const struct xring_vpu_h264_sps *b)
{
    return a->coded_width == b->coded_width &&
           a->coded_height == b->coded_height &&
           a->display_width == b->display_width &&
           a->display_height == b->display_height &&
           a->crop_x == b->crop_x &&
           a->crop_y == b->crop_y &&
           a->max_num_ref_frames == b->max_num_ref_frames &&
           a->chroma_format_idc == b->chroma_format_idc &&
           a->bit_depth_luma_minus8 == b->bit_depth_luma_minus8 &&
           a->bit_depth_chroma_minus8 == b->bit_depth_chroma_minus8;
}

static int parse_single_idr_internal(const uint8_t *annexb, size_t len,
                                     bool strict_baseline,
                                     struct xring_vpu_h264_idr_frame *out)
{
    struct xring_vpu_h264_idr_frame res;
    struct h264_parse_scratch *sc = NULL;
    size_t pos = 0u;
    size_t sc_pos = 0u;
    size_t sc_len = 0u;
    int rc = 0;

    if (!annexb || !out || len < 8u || len > XRING_VPU_H264_MAX_STREAM_BYTES)
        return -EINVAL;
    memset(&res, 0, sizeof(res));

    if (!find_annexb_start_code(annexb, len, 0u, &sc_pos, &sc_len))
        return -EBADMSG;

    sc = (struct h264_parse_scratch *)calloc(1u, sizeof(*sc));
    if (!sc)
        return -ENOMEM;

    pos = sc_pos;
    while (pos < len) {
        size_t nal_start = pos + sc_len;
        size_t next_pos = len;
        size_t next_sc_len = 0u;
        size_t nal_end;
        uint8_t nal_hdr;
        uint8_t nal_ref_idc;
        uint8_t nal_type;
        size_t body_len;
        size_t rbsp_len = 0u;

        if (nal_start >= len) {
            rc = -EBADMSG;
            goto out_free;
        }

        if (find_annexb_start_code(annexb, len, nal_start, &next_pos, &next_sc_len)) {
            preserve_epb_trailing_zero(annexb, nal_start, &next_pos, &next_sc_len);
            nal_end = next_pos;
        } else {
            next_pos = len;
            nal_end = len;
        }
        /*
         * Trim Annex-B trailing zero_byte padding without truncating an escaped
         * emulation-prevention sequence (00 00 03 00) at the end of a NAL unit.
         */
        while (nal_end > nal_start && annexb[nal_end - 1u] == 0x00u) {
            if (nal_end >= nal_start + 4u &&
                annexb[nal_end - 2u] == 0x03u &&
                annexb[nal_end - 3u] == 0x00u &&
                annexb[nal_end - 4u] == 0x00u)
                break;
            nal_end--;
        }

        if (nal_end <= nal_start) {
            rc = -EBADMSG;
            goto out_free;
        }

        nal_hdr = annexb[nal_start];
        if ((nal_hdr & 0x80u) != 0u) {
            rc = -EBADMSG; /* forbidden_zero_bit must be 0 */
            goto out_free;
        }
        nal_ref_idc = (uint8_t)((nal_hdr >> 5) & 0x03u);
        nal_type = (uint8_t)(nal_hdr & 0x1Fu);
        res.nal_count++;
        if (res.nal_count > 64u) {
            rc = -EBADMSG;
            goto out_free;
        }

        body_len = nal_end - (nal_start + 1u);

        if (nal_type == 7u) { /* SPS */
            struct xring_vpu_h264_sps tmp_sps;
            if (body_len < 4u) {
                rc = -EBADMSG;
                goto out_free;
            }
            rc = rbsp_unescape_prefix(annexb + nal_start + 1u, body_len,
                                      sc->rbsp, sizeof(sc->rbsp), &rbsp_len);
            if (rc != 0)
                goto out_free;
            rc = parse_sps_rbsp(sc->rbsp, rbsp_len, strict_baseline, &tmp_sps);
            if (rc != 0)
                goto out_free;
            sc->sps_tbl[tmp_sps.sps_id] = tmp_sps;
            sc->sps_ok[tmp_sps.sps_id] = 1u;
        } else if (nal_type == 8u) { /* PPS */
            struct xring_vpu_h264_pps tmp_pps;
            if (body_len < 1u) {
                rc = -EBADMSG;
                goto out_free;
            }
            rc = rbsp_unescape_bounded(annexb + nal_start + 1u, body_len,
                                       sc->rbsp, sizeof(sc->rbsp), !strict_baseline,
                                       &rbsp_len);
            if (rc != 0)
                goto out_free;
            rc = parse_pps_rbsp(sc->rbsp, rbsp_len, strict_baseline, &tmp_pps);
            if (rc != 0)
                goto out_free;
            sc->pps_tbl[tmp_pps.pps_id] = tmp_pps;
            sc->pps_ok[tmp_pps.pps_id] = 1u;
        } else if (nal_type == 5u) { /* IDR Slice */
            uint8_t ref_pps_id = 0u;
            struct xring_vpu_h264_pps sel_pps;
            const struct xring_vpu_h264_sps *sel_sps;
            if (res.has_idr) {
                rc = -ENOTSUP; /* Single-slice IDR frame only */
                goto out_free;
            }
            if (body_len < 2u) {
                rc = -EBADMSG;
                goto out_free;
            }
            rc = rbsp_unescape_prefix(annexb + nal_start + 1u, body_len,
                                      sc->rbsp, sizeof(sc->rbsp), &rbsp_len);
            if (rc != 0)
                goto out_free;
            rc = peek_slice_pps_id(sc->rbsp, rbsp_len, false, &ref_pps_id);
            if (rc != 0)
                goto out_free;
            if (!sc->pps_ok[ref_pps_id]) {
                rc = -EBADMSG;
                goto out_free;
            }
            sel_pps = sc->pps_tbl[ref_pps_id];
            if (!sc->sps_ok[sel_pps.sps_id]) {
                rc = -EBADMSG;
                goto out_free;
            }
            sel_sps = &sc->sps_tbl[sel_pps.sps_id];
            rc = validate_sps_pps_pair(sel_sps, &sel_pps);
            if (rc != 0)
                goto out_free;
            resolve_pps_scaling_lists(sel_sps, &sel_pps);
            rc = parse_slice_rbsp(sc->rbsp, rbsp_len, sel_sps, &sel_pps,
                                  nal_ref_idc, nal_type, false, &res.slice);
            if (rc != 0)
                goto out_free;
            res.sps = *sel_sps;
            res.pps = sel_pps;
            res.has_sps = true;
            res.has_pps = true;
            res.slice.nal_sc_offset = pos;
            res.slice.nal_sc_len = sc_len;
            res.slice.nal_total_len = nal_end - pos;
            if (res.slice.nal_total_len < sc_len + 3u) {
                rc = -EBADMSG;
                goto out_free;
            }
            res.has_idr = true;
        } else if (nal_type == 1u || nal_type == 2u || nal_type == 3u || nal_type == 4u) {
            rc = -ENOTSUP; /* Non-IDR VCL slice not supported in single-IDR parser */
            goto out_free;
        } else if (nal_type == 6u || nal_type == 9u || nal_type == 12u) {
            /* SEI / AUD / Filler: safely skipped. */
        } else if (nal_type == 10u || nal_type == 11u) {
            /* End-of-sequence / End-of-stream. */
        } else {
            rc = -EBADMSG;
            goto out_free;
        }

        if (next_pos >= len)
            break;
        pos = next_pos;
        sc_len = next_sc_len;
    }

    if (!res.has_sps || !res.has_pps || !res.has_idr || res.pps.sps_id != res.sps.sps_id) {
        rc = -EBADMSG;
        goto out_free;
    }

    *out = res;
    rc = 0;

out_free:
    free(sc);
    return rc;
}

XRING_VPU_API int xring_vpu_h264_parse_baseline_idr(const uint8_t *annexb,
                                                    size_t len,
                                                    struct xring_vpu_h264_idr_frame *out)
{
    return parse_single_idr_internal(annexb, len, true, out);
}

XRING_VPU_API int xring_vpu_h264_parse_idr_frame(const uint8_t *annexb,
                                                 size_t len,
                                                 struct xring_vpu_h264_idr_frame *out)
{
    return parse_single_idr_internal(annexb, len, false, out);
}

XRING_VPU_API int xring_vpu_h264_parse_stream_frames(const uint8_t *annexb,
                                                     size_t len,
                                                     struct xring_vpu_h264_idr_frame *out_frames,
                                                     size_t max_frames,
                                                     size_t *out_count)
{
    struct h264_parse_scratch *sc = NULL;
    size_t pos = 0u;
    size_t sc_pos = 0u;
    size_t sc_len = 0u;
    size_t fcnt = 0u;
    uint32_t nal_count = 0u;
    bool have_first_sps = false;
    bool have_cvs_sps = false;
    struct xring_vpu_h264_sps first_sps;
    struct xring_vpu_h264_sps cvs_sps;
    int rc = 0;

    if (!annexb || !out_frames || !out_count || max_frames == 0u ||
        max_frames > XRING_VPU_H264_MAX_STREAM_FRAMES ||
        len < 8u || len > XRING_VPU_H264_MAX_STREAM_BYTES)
        return -EINVAL;
    *out_count = 0u;

    if (!find_annexb_start_code(annexb, len, 0u, &sc_pos, &sc_len))
        return -EBADMSG;

    sc = (struct h264_parse_scratch *)calloc(1u, sizeof(*sc));
    if (!sc)
        return -ENOMEM;
    memset(&first_sps, 0, sizeof(first_sps));
    memset(&cvs_sps, 0, sizeof(cvs_sps));

    pos = sc_pos;
    while (pos < len) {
        size_t nal_start = pos + sc_len;
        size_t next_pos = len;
        size_t next_sc_len = 0u;
        size_t nal_end;
        uint8_t nal_hdr;
        uint8_t nal_ref_idc;
        uint8_t nal_type;
        size_t body_len;
        size_t rbsp_len = 0u;

        if (nal_start >= len) {
            rc = -EBADMSG;
            goto out_free;
        }
        if (find_annexb_start_code(annexb, len, nal_start, &next_pos, &next_sc_len)) {
            preserve_epb_trailing_zero(annexb, nal_start, &next_pos, &next_sc_len);
            nal_end = next_pos;
        } else {
            next_pos = len;
            nal_end = len;
        }
        while (nal_end > nal_start && annexb[nal_end - 1u] == 0x00u) {
            if (nal_end >= nal_start + 4u &&
                annexb[nal_end - 2u] == 0x03u &&
                annexb[nal_end - 3u] == 0x00u &&
                annexb[nal_end - 4u] == 0x00u)
                break;
            nal_end--;
        }
        if (nal_end <= nal_start) {
            rc = -EBADMSG;
            goto out_free;
        }

        nal_hdr = annexb[nal_start];
        if ((nal_hdr & 0x80u) != 0u) {
            rc = -EBADMSG;
            goto out_free;
        }
        nal_ref_idc = (uint8_t)((nal_hdr >> 5) & 0x03u);
        nal_type = (uint8_t)(nal_hdr & 0x1Fu);
        nal_count++;
        if (nal_count > H264_MAX_STREAM_NALS) {
            rc = -EBADMSG;
            goto out_free;
        }
        body_len = nal_end - (nal_start + 1u);

        if (fcnt >= max_frames) {
            /*
             * Once max_frames coded frames are collected, still finish checking the
             * trailing boundary of the last access unit so a multi-slice final frame
             * (first_mb_in_slice != 0) or data-partition NAL (2/3/4) fails closed.
             */
            if (nal_type == 7u || nal_type == 8u || nal_type == 9u ||
                nal_type == 10u || nal_type == 11u)
                break;
            if (nal_type == 5u || nal_type == 1u) {
                uint32_t next_first_mb = 0u;
                if (body_len < 1u) {
                    rc = -EBADMSG;
                    goto out_free;
                }
                rc = rbsp_unescape_prefix(annexb + nal_start + 1u, body_len,
                                          sc->rbsp, sizeof(sc->rbsp), &rbsp_len);
                if (rc != 0)
                    goto out_free;
                rc = peek_slice_first_mb(sc->rbsp, rbsp_len, &next_first_mb);
                if (rc != 0)
                    goto out_free;
                if (next_first_mb != 0u) {
                    rc = -ENOTSUP; /* Additional slice of last frame: multi-slice unsupported */
                    goto out_free;
                }
                break;
            }
            if (nal_type == 2u || nal_type == 3u || nal_type == 4u) {
                rc = -ENOTSUP; /* Data partitioning unsupported */
                goto out_free;
            }
            if (nal_type == 6u || nal_type == 12u) {
                if (next_pos >= len)
                    break;
                pos = next_pos;
                sc_len = next_sc_len;
                continue;
            }
            rc = -EBADMSG;
            goto out_free;
        }

        if (nal_type == 7u) {
            struct xring_vpu_h264_sps tmp_sps;
            if (body_len < 4u) {
                rc = -EBADMSG;
                goto out_free;
            }
            rc = rbsp_unescape_prefix(annexb + nal_start + 1u, body_len,
                                      sc->rbsp, sizeof(sc->rbsp), &rbsp_len);
            if (rc != 0)
                goto out_free;
            rc = parse_sps_rbsp(sc->rbsp, rbsp_len, false, &tmp_sps);
            if (rc != 0)
                goto out_free;
            sc->sps_tbl[tmp_sps.sps_id] = tmp_sps;
            sc->sps_ok[tmp_sps.sps_id] = 1u;
        } else if (nal_type == 8u) {
            struct xring_vpu_h264_pps tmp_pps;
            if (body_len < 1u) {
                rc = -EBADMSG;
                goto out_free;
            }
            rc = rbsp_unescape_bounded(annexb + nal_start + 1u, body_len,
                                       sc->rbsp, sizeof(sc->rbsp), true, &rbsp_len);
            if (rc != 0)
                goto out_free;
            rc = parse_pps_rbsp(sc->rbsp, rbsp_len, false, &tmp_pps);
            if (rc != 0)
                goto out_free;
            sc->pps_tbl[tmp_pps.pps_id] = tmp_pps;
            sc->pps_ok[tmp_pps.pps_id] = 1u;
        } else if (nal_type == 5u || nal_type == 1u) {
            uint8_t ref_pps_id = 0u;
            struct xring_vpu_h264_pps sel_pps;
            const struct xring_vpu_h264_sps *sel_sps;
            struct xring_vpu_h264_idr_frame *fr;

            if (fcnt == 0u && nal_type != 5u) {
                rc = -EBADMSG; /* Stream must begin with an IDR frame */
                goto out_free;
            }
            if (body_len < 2u) {
                rc = -EBADMSG;
                goto out_free;
            }
            rc = rbsp_unescape_prefix(annexb + nal_start + 1u, body_len,
                                      sc->rbsp, sizeof(sc->rbsp), &rbsp_len);
            if (rc != 0)
                goto out_free;
            rc = peek_slice_pps_id(sc->rbsp, rbsp_len, nal_type == 1u, &ref_pps_id);
            if (rc != 0)
                goto out_free;
            if (!sc->pps_ok[ref_pps_id]) {
                rc = -EBADMSG;
                goto out_free;
            }
            sel_pps = sc->pps_tbl[ref_pps_id];
            if (!sc->sps_ok[sel_pps.sps_id]) {
                rc = -EBADMSG;
                goto out_free;
            }
            sel_sps = &sc->sps_tbl[sel_pps.sps_id];
            rc = validate_sps_pps_pair(sel_sps, &sel_pps);
            if (rc != 0)
                goto out_free;
            if (have_first_sps && !sps_geom_compatible(&first_sps, sel_sps)) {
                rc = -ENOTSUP; /* Mid-stream resolution/DPB reconfiguration Fail-Closed */
                goto out_free;
            }
            if (nal_type == 1u && have_cvs_sps &&
                memcmp(&cvs_sps, sel_sps, sizeof(cvs_sps)) != 0) {
                rc = -ENOTSUP; /* ITU-T H.264 7.4.1.2.1: active SPS cannot change mid-CVS */
                goto out_free;
            }
            resolve_pps_scaling_lists(sel_sps, &sel_pps);

            fr = &out_frames[fcnt];
            memset(fr, 0, sizeof(*fr));
            rc = parse_slice_rbsp(sc->rbsp, rbsp_len, sel_sps, &sel_pps,
                                  nal_ref_idc, nal_type, true, &fr->slice);
            if (rc != 0)
                goto out_free;
            fr->sps = *sel_sps;
            fr->pps = sel_pps;
            fr->has_sps = true;
            fr->has_pps = true;
            fr->has_idr = true; /* marks parsed coded frame ready for layout/regs */
            fr->nal_count = nal_count;
            fr->slice.nal_sc_offset = pos;
            fr->slice.nal_sc_len = sc_len;
            fr->slice.nal_total_len = nal_end - pos;
            if (fr->slice.nal_total_len < sc_len + 3u) {
                rc = -EBADMSG;
                goto out_free;
            }
            if (!have_first_sps) {
                first_sps = *sel_sps;
                have_first_sps = true;
            }
            if (nal_type == 5u) {
                cvs_sps = *sel_sps;
                have_cvs_sps = true;
            }
            fcnt++;
        } else if (nal_type == 2u || nal_type == 3u || nal_type == 4u) {
            rc = -ENOTSUP; /* Data partitioning unsupported */
            goto out_free;
        } else if (nal_type == 6u || nal_type == 9u || nal_type == 12u ||
                   nal_type == 10u || nal_type == 11u) {
            /* SEI / AUD / Filler / End-of-sequence / End-of-stream */
        } else {
            rc = -EBADMSG;
            goto out_free;
        }

        if (next_pos >= len)
            break;
        pos = next_pos;
        sc_len = next_sc_len;
    }

    if (fcnt == 0u) {
        rc = -EBADMSG;
        goto out_free;
    }

    *out_count = fcnt;
    rc = 0;

out_free:
    free(sc);
    return rc;
}

/* =========================================================================
 * Part 1b: CABAC init table, scaling lists & DPB reference management
 * ========================================================================= */

XRING_VPU_API bool xring_vpu_h264_enable_dmv_and_poc(const struct xring_vpu_h264_sps *sps,
                                                     const struct xring_vpu_h264_pps *pps)
{
    if (!sps || !pps)
        return false;
    /* Exact predicate matching OS4 h264CheckStrmAndDMV_POC (0xd24e0..0xd2584). */
    if (sps->profile_idc > XRING_VPU_H264_PROFILE_BASELINE)
        return true;
    if (sps->frame_mbs_only_flag != 1u || sps->chroma_format_idc != 1u ||
        sps->seq_scaling_matrix_present_flag != 0u)
        return true;
    if (pps->entropy_coding_mode_flag != 0u || pps->weighted_pred_flag != 0u ||
        pps->weighted_bipred_idc != 0u || pps->transform_8x8_mode_flag != 0u ||
        pps->pic_scaling_matrix_present_flag != 0u)
        return true;
    return false;
}

static void store_bswap32_4(uint8_t *dst, uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3)
{
    /* Match VC9000D dec_tab_swap = 3 (swreg[2][15:12]): 32-bit byte-reversed word. */
    dst[0] = b3;
    dst[1] = b2;
    dst[2] = b1;
    dst[3] = b0;
}

static void pack_cabac_block_460(uint8_t *dst_920, const int8_t (*tail)[2], uint32_t tail_start)
{
    int8_t ctx[460][2];
    uint32_t i;

    memset(ctx, 0, sizeof(ctx));
    for (i = 0u; i < 11u; i++) {
        ctx[i][0] = h264_cabac_ctx_shared_0_10[i][0];
        ctx[i][1] = h264_cabac_ctx_shared_0_10[i][1];
    }
    for (i = tail_start; i < 460u; i++) {
        ctx[i][0] = tail[i - tail_start][0];
        ctx[i][1] = tail[i - tail_start][1];
    }
    for (i = 0u; i < 460u; i += 2u) {
        store_bswap32_4(dst_920 + i * 2u,
                        (uint8_t)ctx[i][0], (uint8_t)ctx[i][1],
                        (uint8_t)ctx[i + 1u][0], (uint8_t)ctx[i + 1u][1]);
    }
}

XRING_VPU_API int xring_vpu_h264_fill_cabac_table(uint8_t *dst, size_t dst_len)
{
    if (!dst || dst_len < XRING_VPU_H264_QTABLE_CABAC_BYTES)
        return -EINVAL;
    pack_cabac_block_460(dst + 0u * 920u, h264_cabac_ctx_i_60_459, 60u);
    pack_cabac_block_460(dst + 1u * 920u, h264_cabac_ctx_p_idc0_11_459, 11u);
    pack_cabac_block_460(dst + 2u * 920u, h264_cabac_ctx_p_idc1_11_459, 11u);
    pack_cabac_block_460(dst + 3u * 920u, h264_cabac_ctx_p_idc2_11_459, 11u);
    return 0;
}

XRING_VPU_API int xring_vpu_h264_fill_scaling_lists(const struct xring_vpu_h264_sps *sps,
                                                    const struct xring_vpu_h264_pps *pps,
                                                    uint8_t *dst,
                                                    size_t dst_len)
{
    struct xring_vpu_h264_pps tmp;
    uint32_t i;
    uint32_t k;

    if (!sps || !pps || !dst || dst_len < XRING_VPU_H264_QTABLE_SL_BYTES)
        return -EINVAL;

    if (!sps->seq_scaling_matrix_present_flag && !pps->pic_scaling_matrix_present_flag) {
        memset(dst, 0, XRING_VPU_H264_QTABLE_SL_BYTES);
        return 0;
    }

    tmp = *pps;
    resolve_pps_scaling_lists(sps, &tmp);

    /* OS4 H264RunAsic (0xda468..0xda698): 6x16 (0x60) + 2x64 (0x80) = 224 B, rev wN per word. */
    for (i = 0u; i < 6u; i++) {
        const uint8_t *sl = tmp.scaling_list_4x4[i];
        uint8_t *out = dst + i * 16u;
        for (k = 0u; k < 16u; k += 4u) {
            if (sl[k] == 0u || sl[k + 1u] == 0u || sl[k + 2u] == 0u || sl[k + 3u] == 0u)
                return -EINVAL;
            store_bswap32_4(out + k, sl[k], sl[k + 1u], sl[k + 2u], sl[k + 3u]);
        }
    }
    for (i = 0u; i < 2u; i++) {
        const uint8_t *sl = tmp.scaling_list_8x8[i];
        uint8_t *out = dst + 96u + i * 64u;
        for (k = 0u; k < 64u; k += 4u) {
            if (sl[k] == 0u || sl[k + 1u] == 0u || sl[k + 2u] == 0u || sl[k + 3u] == 0u)
                return -EINVAL;
            store_bswap32_4(out + k, sl[k], sl[k + 1u], sl[k + 2u], sl[k + 3u]);
        }
    }
    return 0;
}

static int32_t u32_to_i32_bits(uint32_t u)
{
    int32_t s;
    memcpy(&s, &u, sizeof(s));
    return s;
}

static uint64_t uabs_i32_diff(int32_t a, int32_t b)
{
    int64_t d = (int64_t)a - (int64_t)b;
    return (d < 0) ? (uint64_t)(-d) : (uint64_t)d;
}

static void write_le32(uint8_t *dst, uint32_t v)
{
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8) & 0xFFu);
    dst[2] = (uint8_t)((v >> 16) & 0xFFu);
    dst[3] = (uint8_t)((v >> 24) & 0xFFu);
}

XRING_VPU_API int xring_vpu_h264_dpb_init(struct xring_vpu_h264_dpb *dpb,
                                          uint8_t max_num_ref_frames)
{
    if (!dpb || max_num_ref_frames > XRING_VPU_H264_MAX_DPB_SLOTS)
        return -EINVAL;
    memset(dpb, 0, sizeof(*dpb));
    dpb->max_num_ref_frames = max_num_ref_frames;
    dpb->max_long_term_frame_idx = -1;
    return 0;
}

XRING_VPU_API int xring_vpu_h264_dpb_compute_poc(const struct xring_vpu_h264_dpb *dpb,
                                                 const struct xring_vpu_h264_sps *sps,
                                                 const struct xring_vpu_h264_pps *pps,
                                                 struct xring_vpu_h264_idr_slice *slice)
{
    uint32_t u_top = 0u;
    uint32_t u_bot = 0u;
    uint32_t max_frame_num;
    int32_t s_top;
    int32_t s_bot;

    if (!dpb || !sps || !pps || !slice)
        return -EINVAL;
    if (sps->log2_max_frame_num_minus4 > 12u ||
        sps->log2_max_pic_order_cnt_lsb_minus4 > 12u ||
        sps->pic_order_cnt_type > 2u)
        return -EINVAL;

    max_frame_num = 1u << ((uint32_t)sps->log2_max_frame_num_minus4 + 4u);
    if ((uint32_t)slice->frame_num >= max_frame_num)
        return -EINVAL;

    if (sps->pic_order_cnt_type == 0u) {
        uint32_t max_poc_lsb = 1u << ((uint32_t)sps->log2_max_pic_order_cnt_lsb_minus4 + 4u);
        uint32_t half_poc_lsb = max_poc_lsb >> 1;
        uint32_t prev_msb = 0u;
        uint32_t prev_lsb = 0u;
        uint32_t poc_msb;

        if (slice->pic_order_cnt_lsb >= max_poc_lsb)
            return -EINVAL;
        if (!slice->is_idr && dpb->has_prev_frame) {
            if (dpb->prev_ref_had_mmco5) {
                prev_msb = 0u;
                prev_lsb = (uint32_t)dpb->prev_top_poc;
            } else {
                prev_msb = dpb->prev_poc_msb;
                prev_lsb = dpb->prev_poc_lsb;
            }
        }
        if (slice->pic_order_cnt_lsb < prev_lsb &&
            (prev_lsb - slice->pic_order_cnt_lsb) >= half_poc_lsb) {
            poc_msb = prev_msb + max_poc_lsb;
        } else if (slice->pic_order_cnt_lsb > prev_lsb &&
                   (slice->pic_order_cnt_lsb - prev_lsb) > half_poc_lsb) {
            poc_msb = prev_msb - max_poc_lsb;
        } else {
            poc_msb = prev_msb;
        }
        u_top = poc_msb + slice->pic_order_cnt_lsb;
        u_bot = pps->bottom_field_pic_order_in_frame_present_flag
                    ? (u_top + (uint32_t)slice->delta_pic_order_cnt_bottom)
                    : u_top;
    } else if (sps->pic_order_cnt_type == 1u) {
        uint32_t fn_off = 0u;
        uint32_t abs_fn = 0u;
        uint32_t exp_poc = 0u;
        uint32_t cycle = sps->num_ref_frames_in_poc_cycle;

        /* H.264 8.2.1.2 / OS4 h264bsdDecodePicOrderCnt @ 0xcb608: uses previous picture's
         * FrameNum/FrameNumOffset (already reset to 0 after MMCO=5 by mark_after_decode). */
        if (!slice->is_idr && dpb->has_prev_frame) {
            fn_off = (slice->frame_num < dpb->prev_frame_num)
                         ? (dpb->prev_frame_num_offset + max_frame_num)
                         : dpb->prev_frame_num_offset;
        }
        if (cycle != 0u)
            abs_fn = fn_off + (uint32_t)slice->frame_num;
        if (slice->nal_ref_idc == 0u && abs_fn > 0u)
            abs_fn--;
        if (abs_fn > 0u) {
            uint32_t cycle_cnt = (abs_fn - 1u) / cycle;
            uint32_t in_cycle = (abs_fn - 1u) % cycle;
            uint32_t exp_delta = 0u;
            uint32_t i;
            for (i = 0u; i < cycle; i++)
                exp_delta += (uint32_t)sps->offset_for_ref_frame[i];
            exp_poc = cycle_cnt * exp_delta;
            for (i = 0u; i <= in_cycle; i++)
                exp_poc += (uint32_t)sps->offset_for_ref_frame[i];
        }
        if (slice->nal_ref_idc == 0u)
            exp_poc += (uint32_t)sps->offset_for_non_ref_pic;
        u_top = exp_poc + (uint32_t)slice->delta_pic_order_cnt[0];
        u_bot = u_top + (uint32_t)sps->offset_for_top_to_bottom_field;
        if (pps->bottom_field_pic_order_in_frame_present_flag)
            u_bot += (uint32_t)slice->delta_pic_order_cnt[1];
    } else {
        /* pic_order_cnt_type == 2 (ITU-T H.264 8.2.1.3 / OS4 @ 0xcb670). */
        uint32_t fn_off = 0u;
        uint32_t tmp_poc = 0u;
        if (!slice->is_idr && dpb->has_prev_frame) {
            fn_off = (slice->frame_num < dpb->prev_frame_num)
                         ? (dpb->prev_frame_num_offset + max_frame_num)
                         : dpb->prev_frame_num_offset;
            tmp_poc = (fn_off + (uint32_t)slice->frame_num) * 2u;
            if (slice->nal_ref_idc == 0u)
                tmp_poc -= 1u;
        }
        u_top = tmp_poc;
        u_bot = tmp_poc;
    }

    s_top = u32_to_i32_bits(u_top);
    s_bot = u32_to_i32_bits(u_bot);
    slice->top_poc = s_top;
    slice->bot_poc = s_bot;
    slice->pic_poc = (s_top < s_bot) ? s_top : s_bot;
    return 0;
}

static int32_t slot_pic_poc(const struct xring_vpu_h264_dpb_entry *e)
{
    return (e->top_poc < e->bot_poc) ? e->top_poc : e->bot_poc;
}

/* Deterministic insertion sort for P/B initial reference picture lists (zero libc qsort). */
static int cmp_slot_p_list0(const struct xring_vpu_h264_dpb *dpb, uint8_t a, uint8_t b)
{
    const struct xring_vpu_h264_dpb_entry *ea = &dpb->slots[a];
    const struct xring_vpu_h264_dpb_entry *eb = &dpb->slots[b];

    if (ea->in_use != eb->in_use)
        return ea->in_use ? -1 : 1;
    if (!ea->in_use)
        return (a < b) ? -1 : ((a > b) ? 1 : 0);
    if (ea->is_long_term != eb->is_long_term)
        return ea->is_long_term ? 1 : -1; /* Short-term before long-term */
    if (!ea->is_long_term) {
        if (ea->pic_num != eb->pic_num)
            return (ea->pic_num > eb->pic_num) ? -1 : 1; /* Descending pic_num */
    } else {
        if (ea->long_term_frame_idx != eb->long_term_frame_idx)
            return (ea->long_term_frame_idx < eb->long_term_frame_idx) ? -1 : 1; /* Ascending */
    }
    return (a < b) ? -1 : ((a > b) ? 1 : 0);
}

static int cmp_slot_b_list(const struct xring_vpu_h264_dpb *dpb, int32_t cur_poc,
                           bool is_list1, uint8_t a, uint8_t b)
{
    const struct xring_vpu_h264_dpb_entry *ea = &dpb->slots[a];
    const struct xring_vpu_h264_dpb_entry *eb = &dpb->slots[b];

    if (ea->in_use != eb->in_use)
        return ea->in_use ? -1 : 1;
    if (!ea->in_use)
        return (a < b) ? -1 : ((a > b) ? 1 : 0);
    if (ea->is_long_term != eb->is_long_term)
        return ea->is_long_term ? 1 : -1;
    if (!ea->is_long_term) {
        int32_t pa = slot_pic_poc(ea);
        int32_t pb = slot_pic_poc(eb);
        if (!is_list1) {
            bool a_lt = (pa < cur_poc);
            bool b_lt = (pb < cur_poc);
            if (a_lt != b_lt)
                return a_lt ? -1 : 1;
            if (pa != pb)
                return a_lt ? ((pa > pb) ? -1 : 1) : ((pa < pb) ? -1 : 1);
        } else {
            bool a_gt = (pa > cur_poc);
            bool b_gt = (pb > cur_poc);
            if (a_gt != b_gt)
                return a_gt ? -1 : 1;
            if (pa != pb)
                return a_gt ? ((pa < pb) ? -1 : 1) : ((pa > pb) ? -1 : 1);
        }
    } else {
        if (ea->long_term_frame_idx != eb->long_term_frame_idx)
            return (ea->long_term_frame_idx < eb->long_term_frame_idx) ? -1 : 1;
    }
    return (a < b) ? -1 : ((a > b) ? 1 : 0);
}

static bool is_perm_0_15(const uint8_t list[16])
{
    uint32_t seen = 0u;
    uint32_t k;

    for (k = 0u; k < 16u; k++) {
        if (list[k] >= 16u)
            return false;
        seen |= (1u << list[k]);
    }
    return seen == 0xFFFFu;
}

XRING_VPU_API int xring_vpu_h264_dpb_build_ref_state(struct xring_vpu_h264_dpb *dpb,
                                                     const struct xring_vpu_h264_idr_frame *frame,
                                                     uint64_t cur_recon_y_iova,
                                                     uint64_t cur_recon_c_iova,
                                                     uint64_t cur_dmv_iova,
                                                     struct xring_vpu_h264_ref_state *out_ref)
{
    struct xring_vpu_h264_ref_state rs;
    struct xring_vpu_h264_idr_slice sl_copy;
    uint32_t max_frame_num;
    uint32_t k;
    uint64_t fb_y;
    uint64_t fb_c;
    uint64_t fb_d;
    int rc;

    if (!dpb || !frame || !out_ref || !frame->has_sps || !frame->has_pps || !frame->has_idr)
        return -EINVAL;
    if (cur_recon_y_iova == 0u || cur_recon_c_iova == 0u || cur_dmv_iova == 0u)
        return -EINVAL;

    sl_copy = frame->slice;
    rc = xring_vpu_h264_dpb_compute_poc(dpb, &frame->sps, &frame->pps, &sl_copy);
    if (rc != 0)
        return rc;

    memset(&rs, 0, sizeof(rs));
    for (k = 0u; k < 16u; k++) {
        rs.p_list0[k] = (uint8_t)k;
        rs.b_list0[k] = (uint8_t)k;
        rs.b_list1[k] = (uint8_t)k;
    }

    max_frame_num = 1u << ((uint32_t)frame->sps.log2_max_frame_num_minus4 + 4u);

    if (sl_copy.is_idr) {
        /* IDR flushes DPB prior to decode (matches empty-DPB OS4 IDR registers). */
        for (k = 0u; k < 16u; k++) {
            rs.ref_y_iova[k] = cur_recon_y_iova;
            rs.ref_c_iova[k] = cur_recon_c_iova;
            rs.ref_dmv_iova[k] = cur_dmv_iova;
        }
        rs.poc_table[32] = sl_copy.pic_poc;
        rs.poc_table[33] = 0;
        *out_ref = rs;
        return 0;
    }

    /* Validate frame_num continuity (gaps_in_frame_num non-existing frame insertion Fail-Closed). */
    if (dpb->has_prev_frame) {
        uint16_t exp_fn = (uint16_t)(((uint32_t)dpb->prev_ref_frame_num + 1u) % max_frame_num);
        if (sl_copy.frame_num != exp_fn)
            return frame->sps.gaps_in_frame_num_allowed ? -ENOTSUP : -EBADMSG;
    }

    /* Update FrameNumWrap & PicNum for all active short-term refs (ITU-T H.264 8.2.4.1). */
    for (k = 0u; k < 16u; k++) {
        struct xring_vpu_h264_dpb_entry *e = &dpb->slots[k];
        if (!e->in_use)
            continue;
        if (!e->is_long_term) {
            e->frame_num_wrap = (e->frame_num > sl_copy.frame_num)
                                    ? ((int32_t)e->frame_num - (int32_t)max_frame_num)
                                    : (int32_t)e->frame_num;
            e->pic_num = e->frame_num_wrap;
            rs.refer_nbr[k] = e->frame_num;
        } else {
            rs.refer_nbr[k] = (uint16_t)(e->long_term_frame_idx & 0xFFFFu);
            rs.refer_lterm_mask |= (1u << (31u - k));
        }
        rs.refer_valid_mask |= (1u << (31u - k));
        rs.valid_ref_count++;
        rs.poc_table[k * 2u] = e->top_poc;
        rs.poc_table[k * 2u + 1u] = e->bot_poc;
    }

    if (sl_copy.is_p_slice && rs.valid_ref_count == 0u)
        return -EBADMSG; /* P-slice requires at least 1 active reference frame */

    /* Insertion sort initial P-list0, B-list0, B-list1 (matching H264InitRefPicList 0xdc840). */
    {
        uint32_t i, j;
        for (i = 1u; i < 16u; i++) {
            uint8_t key = rs.p_list0[i];
            j = i;
            while (j > 0u && cmp_slot_p_list0(dpb, key, rs.p_list0[j - 1u]) < 0) {
                rs.p_list0[j] = rs.p_list0[j - 1u];
                j--;
            }
            rs.p_list0[j] = key;

            key = rs.b_list0[i];
            j = i;
            while (j > 0u && cmp_slot_b_list(dpb, sl_copy.pic_poc, false, key, rs.b_list0[j - 1u]) < 0) {
                rs.b_list0[j] = rs.b_list0[j - 1u];
                j--;
            }
            rs.b_list0[j] = key;

            key = rs.b_list1[i];
            j = i;
            while (j > 0u && cmp_slot_b_list(dpb, sl_copy.pic_poc, true, key, rs.b_list1[j - 1u]) < 0) {
                rs.b_list1[j] = rs.b_list1[j - 1u];
                j--;
            }
            rs.b_list1[j] = key;
        }
        if (rs.valid_ref_count >= 2u &&
            memcmp(rs.b_list0, rs.b_list1, rs.valid_ref_count) == 0) {
            uint8_t t = rs.b_list1[0];
            rs.b_list1[0] = rs.b_list1[1];
            rs.b_list1[1] = t;
        }
    }

    /* Fallback reference for unused slots: first valid ref in P-list0 (OS4 0xdcca0 + 0xd92f4). */
    if (rs.valid_ref_count > 0u) {
        const struct xring_vpu_h264_dpb_entry *first = &dpb->slots[rs.p_list0[0]];
        fb_y = first->recon_y_iova;
        fb_c = first->recon_c_iova;
        fb_d = first->dmv_iova;
    } else {
        fb_y = cur_recon_y_iova;
        fb_c = cur_recon_c_iova;
        fb_d = cur_dmv_iova;
    }

    for (k = 0u; k < 16u; k++) {
        const struct xring_vpu_h264_dpb_entry *e = &dpb->slots[k];
        if (e->in_use) {
            /* Match H264SetupVlcRegs 0xdbf7c..0xdbfa4: bit 0 set iff |bot-cur| > |top-cur|. */
            uint64_t top_closer = (uabs_i32_diff(e->bot_poc, sl_copy.pic_poc) >
                                   uabs_i32_diff(e->top_poc, sl_copy.pic_poc)) ? 1u : 0u;
            rs.ref_y_iova[k] = e->recon_y_iova | top_closer;
            rs.ref_c_iova[k] = e->recon_c_iova | top_closer;
            rs.ref_dmv_iova[k] = e->dmv_iova;
        } else {
            rs.ref_y_iova[k] = fb_y;
            rs.ref_c_iova[k] = fb_c;
            rs.ref_dmv_iova[k] = fb_d;
        }
    }

    rs.poc_table[32] = sl_copy.pic_poc;
    rs.poc_table[33] = 0;
    *out_ref = rs;
    return 0;
}

static void dpb_evict_oldest_short_term(struct xring_vpu_h264_dpb *dpb)
{
    int best = -1;
    int32_t best_wrap = 0;
    uint32_t k;

    for (k = 0u; k < XRING_VPU_H264_MAX_DPB_SLOTS; k++) {
        if (dpb->slots[k].in_use && !dpb->slots[k].is_long_term) {
            if (best < 0 || dpb->slots[k].frame_num_wrap < best_wrap) {
                best = (int)k;
                best_wrap = dpb->slots[k].frame_num_wrap;
            }
        }
    }
    if (best >= 0)
        memset(&dpb->slots[best], 0, sizeof(dpb->slots[best]));
}

static uint32_t dpb_count_active(const struct xring_vpu_h264_dpb *dpb, uint32_t *out_st)
{
    uint32_t total = 0u;
    uint32_t st = 0u;
    uint32_t k;

    for (k = 0u; k < XRING_VPU_H264_MAX_DPB_SLOTS; k++) {
        if (dpb->slots[k].in_use) {
            total++;
            if (!dpb->slots[k].is_long_term)
                st++;
        }
    }
    if (out_st)
        *out_st = st;
    return total;
}

static int dpb_find_free_slot(const struct xring_vpu_h264_dpb *dpb)
{
    uint32_t k;
    for (k = 0u; k < XRING_VPU_H264_MAX_DPB_SLOTS; k++) {
        if (!dpb->slots[k].in_use)
            return (int)k;
    }
    return -1;
}

XRING_VPU_API int xring_vpu_h264_dpb_mark_after_decode(struct xring_vpu_h264_dpb *dpb,
                                                       const struct xring_vpu_h264_sps *sps,
                                                       const struct xring_vpu_h264_idr_slice *slice,
                                                       uint8_t cur_pool_idx,
                                                       uint64_t cur_recon_y_iova,
                                                       uint64_t cur_recon_c_iova,
                                                       uint64_t cur_dmv_iova,
                                                       uint8_t *out_slot_idx)
{
    struct xring_vpu_h264_dpb next;
    uint32_t max_frame_num;
    uint32_t max_refs;
    uint8_t placed_slot = 0xFFu;
    bool saw_mmco5 = false;
    int32_t stored_top_poc;
    int32_t stored_bot_poc;

    if (!dpb || !sps || !slice)
        return -EINVAL;
    if (sps->max_num_ref_frames > XRING_VPU_H264_MAX_DPB_SLOTS ||
        dpb->max_num_ref_frames > XRING_VPU_H264_MAX_DPB_SLOTS ||
        dpb->max_long_term_frame_idx < -1 ||
        dpb->max_long_term_frame_idx >= (int32_t)XRING_VPU_H264_MAX_DPB_SLOTS ||
        sps->log2_max_frame_num_minus4 > 12u ||
        sps->log2_max_pic_order_cnt_lsb_minus4 > 12u ||
        sps->pic_order_cnt_type > 2u)
        return -EINVAL;

    max_frame_num = 1u << ((uint32_t)sps->log2_max_frame_num_minus4 + 4u);
    if ((uint32_t)slice->frame_num >= max_frame_num)
        return -EINVAL;
    if (sps->pic_order_cnt_type == 0u) {
        uint32_t max_poc_lsb = 1u << ((uint32_t)sps->log2_max_pic_order_cnt_lsb_minus4 + 4u);
        if (slice->pic_order_cnt_lsb >= max_poc_lsb)
            return -EINVAL;
    }

    max_refs = dpb->max_num_ref_frames;
    if ((slice->is_idr || slice->nal_ref_idc != 0u) && max_refs > 0u) {
        if (cur_recon_y_iova == 0u || cur_recon_c_iova == 0u || cur_dmv_iova == 0u ||
            (cur_recon_y_iova & (H264_IOVA_ALIGN - 1u)) != 0u ||
            (cur_recon_c_iova & (H264_IOVA_ALIGN - 1u)) != 0u ||
            (cur_dmv_iova & (H264_IOVA_ALIGN - 1u)) != 0u)
            return -EINVAL;
    }

    /* Stage all transitions in a scratch copy so errors never leave caller DPB half-mutated. */
    next = *dpb;
    stored_top_poc = slice->top_poc;
    stored_bot_poc = slice->bot_poc;

    if (slice->is_idr) {
        memset(next.slots, 0, sizeof(next.slots));
        next.prev_poc_msb = 0u;
        next.prev_poc_lsb = 0u;
        next.prev_frame_num_offset = 0u;
        next.prev_frame_num = 0u;
        next.prev_ref_frame_num = 0u;
        next.prev_ref_had_mmco5 = false;
        if (slice->long_term_reference_flag != 0u) {
            if (max_refs == 0u)
                return -EBADMSG;
            next.max_long_term_frame_idx = 0;
            next.slots[0].in_use = true;
            next.slots[0].is_long_term = true;
            next.slots[0].pool_idx = cur_pool_idx;
            next.slots[0].frame_num = 0u;
            next.slots[0].long_term_frame_idx = 0u;
            next.slots[0].top_poc = stored_top_poc;
            next.slots[0].bot_poc = stored_bot_poc;
            next.slots[0].recon_y_iova = cur_recon_y_iova;
            next.slots[0].recon_c_iova = cur_recon_c_iova;
            next.slots[0].dmv_iova = cur_dmv_iova;
            placed_slot = 0u;
        } else {
            next.max_long_term_frame_idx = -1;
            if (max_refs > 0u) {
                next.slots[0].in_use = true;
                next.slots[0].is_long_term = false;
                next.slots[0].pool_idx = cur_pool_idx;
                next.slots[0].frame_num = 0u;
                next.slots[0].top_poc = stored_top_poc;
                next.slots[0].bot_poc = stored_bot_poc;
                next.slots[0].recon_y_iova = cur_recon_y_iova;
                next.slots[0].recon_c_iova = cur_recon_c_iova;
                next.slots[0].dmv_iova = cur_dmv_iova;
                placed_slot = 0u;
            }
        }
        if (sps->pic_order_cnt_type == 0u) {
            next.prev_poc_lsb = slice->pic_order_cnt_lsb;
            next.prev_poc_msb = (uint32_t)stored_top_poc - slice->pic_order_cnt_lsb;
        }
        next.prev_top_poc = stored_top_poc;
        next.has_prev_frame = true;
        next.decoded_frames++;
        *dpb = next;
        if (out_slot_idx)
            *out_slot_idx = placed_slot;
        return 0;
    }

    /* Update previous picture FrameNumOffset before applying any MMCO=5 reset. */
    if (next.has_prev_frame && slice->frame_num < next.prev_frame_num)
        next.prev_frame_num_offset += max_frame_num;
    next.prev_frame_num = slice->frame_num;

    if (slice->nal_ref_idc != 0u) {
        bool cur_marked_lt = false;
        uint32_t cur_lt_idx = 0u;
        uint32_t k;

        /* Refresh frame_num_wrap / pic_num in case caller called mark directly. */
        for (k = 0u; k < XRING_VPU_H264_MAX_DPB_SLOTS; k++) {
            if (next.slots[k].in_use && !next.slots[k].is_long_term) {
                next.slots[k].frame_num_wrap =
                    (next.slots[k].frame_num > slice->frame_num)
                        ? ((int32_t)next.slots[k].frame_num - (int32_t)max_frame_num)
                        : (int32_t)next.slots[k].frame_num;
                next.slots[k].pic_num = next.slots[k].frame_num_wrap;
            }
        }

        if (slice->adaptive_ref_pic_marking_mode_flag != 0u) {
            uint32_t oi;
            if (slice->mmco_count > XRING_VPU_H264_MAX_MMCO_OPS)
                return -EINVAL;
            for (oi = 0u; oi < slice->mmco_count; oi++) {
                const struct xring_vpu_h264_mmco_op *op = &slice->mmco[oi];
                if (op->opcode == 1u) {
                    int64_t target;
                    if (op->arg1 >= max_frame_num)
                        return -EBADMSG;
                    target = (int64_t)slice->frame_num - ((int64_t)op->arg1 + 1);
                    for (k = 0u; k < XRING_VPU_H264_MAX_DPB_SLOTS; k++) {
                        if (next.slots[k].in_use && !next.slots[k].is_long_term &&
                            (int64_t)next.slots[k].pic_num == target)
                            memset(&next.slots[k], 0, sizeof(next.slots[k]));
                    }
                } else if (op->opcode == 2u) {
                    if (op->arg1 >= XRING_VPU_H264_MAX_DPB_SLOTS)
                        return -EBADMSG;
                    for (k = 0u; k < XRING_VPU_H264_MAX_DPB_SLOTS; k++) {
                        if (next.slots[k].in_use && next.slots[k].is_long_term &&
                            next.slots[k].long_term_frame_idx == op->arg1)
                            memset(&next.slots[k], 0, sizeof(next.slots[k]));
                    }
                } else if (op->opcode == 3u) {
                    int64_t target;
                    int st_idx = -1;
                    if (op->arg1 >= max_frame_num ||
                        next.max_long_term_frame_idx < 0 ||
                        op->arg2 > (uint32_t)next.max_long_term_frame_idx)
                        return -EBADMSG;
                    target = (int64_t)slice->frame_num - ((int64_t)op->arg1 + 1);
                    for (k = 0u; k < XRING_VPU_H264_MAX_DPB_SLOTS; k++) {
                        if (next.slots[k].in_use && !next.slots[k].is_long_term &&
                            (int64_t)next.slots[k].pic_num == target) {
                            st_idx = (int)k;
                            break;
                        }
                    }
                    if (st_idx < 0)
                        return -EBADMSG; /* Reject missing ST target before evicting existing LT */
                    for (k = 0u; k < XRING_VPU_H264_MAX_DPB_SLOTS; k++) {
                        if (next.slots[k].in_use && next.slots[k].is_long_term &&
                            next.slots[k].long_term_frame_idx == op->arg2)
                            memset(&next.slots[k], 0, sizeof(next.slots[k]));
                    }
                    next.slots[st_idx].is_long_term = true;
                    next.slots[st_idx].long_term_frame_idx = op->arg2;
                } else if (op->opcode == 4u) {
                    if (op->arg1 > max_refs)
                        return -EBADMSG;
                    next.max_long_term_frame_idx =
                        (op->arg1 == 0u) ? -1 : (int32_t)(op->arg1 - 1u);
                    if (cur_marked_lt &&
                        (next.max_long_term_frame_idx < 0 ||
                         cur_lt_idx > (uint32_t)next.max_long_term_frame_idx))
                        return -EBADMSG; /* H.264 7.4.3.3: current LT idx exceeds new max */
                    for (k = 0u; k < XRING_VPU_H264_MAX_DPB_SLOTS; k++) {
                        if (next.slots[k].in_use && next.slots[k].is_long_term &&
                            (next.max_long_term_frame_idx < 0 ||
                             next.slots[k].long_term_frame_idx >
                                 (uint32_t)next.max_long_term_frame_idx))
                            memset(&next.slots[k], 0, sizeof(next.slots[k]));
                    }
                } else if (op->opcode == 5u) {
                    if (saw_mmco5 || cur_marked_lt)
                        return -EBADMSG; /* H.264 7.4.3.3 forbids duplicate MMCO=5 or MMCO=6 before 5 */
                    memset(next.slots, 0, sizeof(next.slots));
                    next.max_long_term_frame_idx = -1;
                    saw_mmco5 = true;
                } else if (op->opcode == 6u) {
                    if (cur_marked_lt ||
                        next.max_long_term_frame_idx < 0 ||
                        op->arg1 > (uint32_t)next.max_long_term_frame_idx)
                        return -EBADMSG;
                    for (k = 0u; k < XRING_VPU_H264_MAX_DPB_SLOTS; k++) {
                        if (next.slots[k].in_use && next.slots[k].is_long_term &&
                            next.slots[k].long_term_frame_idx == op->arg1)
                            memset(&next.slots[k], 0, sizeof(next.slots[k]));
                    }
                    cur_marked_lt = true;
                    cur_lt_idx = op->arg1;
                } else {
                    return -EINVAL;
                }
            }
        }

        if (saw_mmco5) {
            uint32_t u_pic = (uint32_t)slice->pic_poc;
            stored_top_poc = u32_to_i32_bits((uint32_t)slice->top_poc - u_pic);
            stored_bot_poc = u32_to_i32_bits((uint32_t)slice->bot_poc - u_pic);
        }

        if (max_refs > 0u) {
            uint32_t st_cnt = 0u;
            /* Sliding-window eviction applies ONLY when adaptive_ref_pic_marking_mode_flag == 0 (H.264 8.2.5.1). */
            if (slice->adaptive_ref_pic_marking_mode_flag == 0u) {
                while (dpb_count_active(&next, &st_cnt) >= max_refs && st_cnt > 0u)
                    dpb_evict_oldest_short_term(&next);
            }
            if (dpb_count_active(&next, &st_cnt) >= max_refs)
                return -EBADMSG; /* DPB full with no eviction under H.264 8.2.5.3 / 8.2.5.4 */
            {
                int slot = dpb_find_free_slot(&next);
                if (slot < 0)
                    return -ENOSPC;
                next.slots[slot].in_use = true;
                next.slots[slot].is_long_term = cur_marked_lt;
                next.slots[slot].pool_idx = cur_pool_idx;
                next.slots[slot].frame_num = saw_mmco5 ? 0u : slice->frame_num;
                next.slots[slot].long_term_frame_idx = cur_marked_lt ? cur_lt_idx : 0u;
                next.slots[slot].top_poc = stored_top_poc;
                next.slots[slot].bot_poc = stored_bot_poc;
                next.slots[slot].recon_y_iova = cur_recon_y_iova;
                next.slots[slot].recon_c_iova = cur_recon_c_iova;
                next.slots[slot].dmv_iova = cur_dmv_iova;
                placed_slot = (uint8_t)slot;
            }
        }

        next.prev_ref_had_mmco5 = saw_mmco5;
        next.prev_ref_frame_num = saw_mmco5 ? 0u : slice->frame_num;
        next.prev_top_poc = stored_top_poc;
        if (sps->pic_order_cnt_type == 0u) {
            if (saw_mmco5) {
                next.prev_poc_msb = 0u;
                next.prev_poc_lsb = (uint32_t)stored_top_poc;
            } else {
                next.prev_poc_lsb = slice->pic_order_cnt_lsb;
                next.prev_poc_msb = (uint32_t)slice->top_poc - slice->pic_order_cnt_lsb;
            }
        }
        if (saw_mmco5) {
            next.prev_frame_num = 0u;
            next.prev_frame_num_offset = 0u;
        }
    }

    next.has_prev_frame = true;
    next.decoded_frames++;
    *dpb = next;
    if (out_slot_idx)
        *out_slot_idx = placed_slot;
    return 0;
}

/* =========================================================================
 * Part 2: Buffer layout, XRING O1 VC9000D (0x1fde) regs & VCMD v1.5.0 stream
 * ========================================================================= */

static int align_up_size(size_t v, size_t align, size_t *out)
{
    size_t mask;

    if (!out || align == 0u || (align & (align - 1u)) != 0u)
        return -EINVAL;
    mask = align - 1u;
    if (SIZE_MAX - v < mask)
        return -EOVERFLOW;
    *out = (v + mask) & ~mask;
    return 0;
}

static int mul_size_checked(size_t a, size_t b, size_t *out)
{
    if (!out)
        return -EINVAL;
    if (a != 0u && b > SIZE_MAX / a)
        return -EOVERFLOW;
    *out = a * b;
    return 0;
}

static int add_size_checked(size_t a, size_t b, size_t *out)
{
    if (!out)
        return -EINVAL;
    if (a > SIZE_MAX - b)
        return -EOVERFLOW;
    *out = a + b;
    return 0;
}

static bool iova_ranges_overlap(uint64_t a_start, uint64_t a_len,
                                uint64_t b_start, uint64_t b_len)
{
    uint64_t a_end;
    uint64_t b_end;

    if (a_len == 0u || b_len == 0u)
        return false;
    a_end = a_start + (a_len - 1u);
    b_end = b_start + (b_len - 1u);
    return !(a_end < b_start || b_end < a_start);
}

XRING_VPU_API int xring_vpu_h264_calc_buf_layout(const struct xring_vpu_h264_idr_frame *frame,
                                                 uint32_t pp0_stride_align,
                                                 struct xring_vpu_h264_buf_layout *out)
{
    struct xring_vpu_h264_buf_layout lay;
    size_t align;
    size_t tmp;
    uint32_t coded_w;
    uint32_t coded_h;
    uint32_t disp_w;
    uint32_t disp_h;
    size_t mb_total;
    int rc;

    if (!frame || !out || !frame->has_sps || !frame->has_pps || !frame->has_idr)
        return -EINVAL;

    align = (pp0_stride_align == 0u) ? 16u : (size_t)pp0_stride_align;
    if (align < 16u || align > 2048u || (align & (align - 1u)) != 0u)
        return -EINVAL;

    coded_w = frame->sps.coded_width;
    coded_h = frame->sps.coded_height;
    disp_w = frame->sps.display_width;
    disp_h = frame->sps.display_height;
    if (coded_w < XRING_VPU_H264_MIN_DIM || coded_w > XRING_VPU_H264_MAX_DIM ||
        coded_h < XRING_VPU_H264_MIN_DIM || coded_h > XRING_VPU_H264_MAX_DIM ||
        (uint32_t)frame->sps.pic_width_in_mbs * 16u != coded_w ||
        (uint32_t)frame->sps.pic_height_in_map_units * 16u != coded_h ||
        disp_w < XRING_VPU_H264_MIN_DIM || disp_w > coded_w ||
        disp_h < XRING_VPU_H264_MIN_DIM || disp_h > coded_h ||
        frame->sps.crop_x > coded_w - disp_w ||
        frame->sps.crop_y > coded_h - disp_h ||
        (frame->sps.crop_x & 1u) != 0u || (frame->sps.crop_y & 1u) != 0u ||
        (coded_w & 15u) != 0u || (coded_h & 15u) != 0u ||
        (disp_w & 1u) != 0u || (disp_h & 1u) != 0u)
        return -EINVAL;

    memset(&lay, 0, sizeof(lay));

    /* 1. Stream DMA-BUF: coded slice NAL + 64-byte prefetch guard, page-aligned. */
    if (frame->slice.nal_total_len == 0u ||
        frame->slice.nal_total_len > XRING_VPU_H264_MAX_STREAM_BYTES)
        return -EINVAL;
    rc = add_size_checked(frame->slice.nal_total_len, XRING_VPU_H264_STREAM_TAIL_GUARD, &tmp);
    if (rc == 0)
        rc = align_up_size(tmp, H264_PAGE_SIZE, &lay.stream_buf_bytes);
    if (rc != 0 || lay.stream_buf_bytes > H264_MAX_DMABUF_BYTES)
        return -EOVERFLOW;

    /*
     * 2. Recon 4x4 tiled Y + C DMA-BUF (H264DecSetInfo forces DEC_ALIGN_128B when
     *    any PP channel is enabled; H264RunAsic swreg[314]: 128B-aligned byte stride,
     *    4 rows/strip; chroma offset 128B-aligned per h264bsdUpdateDpb).
     */
    rc = mul_size_checked((size_t)coded_w, 4u, &tmp);
    if (rc == 0)
        rc = align_up_size(tmp, 128u, &tmp);
    if (rc != 0 || tmp > 0xFFFFu)
        return -EOVERFLOW;
    lay.recon_stride_bytes = (uint32_t)tmp;
    rc = mul_size_checked((size_t)lay.recon_stride_bytes, (size_t)(coded_h / 4u),
                          &lay.recon_y_bytes);
    if (rc == 0)
        rc = align_up_size(lay.recon_y_bytes, 128u, &lay.recon_c_offset);
    if (rc == 0)
        rc = mul_size_checked((size_t)lay.recon_stride_bytes, (size_t)(coded_h / 8u),
                              &lay.recon_c_bytes);
    if (rc == 0)
        rc = add_size_checked(lay.recon_c_offset, lay.recon_c_bytes, &tmp);
    if (rc == 0)
        rc = align_up_size(tmp, H264_PAGE_SIZE, &lay.recon_total_bytes);
    if (rc != 0 || lay.recon_total_bytes > H264_MAX_DMABUF_BYTES)
        return -EOVERFLOW;

    /* 3. Direct MV DMA-BUF ((mb_total + 32) * 80 B upper bound per h264bsdUpdateDpb, page-aligned). */
    rc = mul_size_checked((size_t)frame->sps.pic_width_in_mbs,
                          (size_t)frame->sps.pic_height_in_map_units, &mb_total);
    if (rc == 0)
        rc = add_size_checked(mb_total, 32u, &tmp);
    if (rc == 0)
        rc = mul_size_checked(tmp, 80u, &tmp);
    if (rc == 0)
        rc = align_up_size(tmp, H264_PAGE_SIZE, &lay.dmv_bytes);
    if (rc != 0 || lay.dmv_bytes > H264_MAX_DMABUF_BYTES)
        return -EOVERFLOW;

    /*
     * 4. Unified QTABLE auxiliary DMA-BUF (VC9000D H264AllocateAsicBuffers):
     *    +0x000..+0xE5F: CABAC init table (3680 B, ITU-T H.264 Tables 9-11..9-23 bswap32)
     *    +0xE60..+0xEE7: POC table (34 x int32_t: 32 ref fields + cur pic min POC + 0)
     *    +0xEE8..+0xEEF: 8 B H10P alignment pad (zero)
     *    +0xEF0..+0xFCF: scaling lists (224 B: 6x16 + 2x64 raster bswap32)
     *    Total hardware span = 0xFD0 (4048 B), page-aligned to 4096 B.
     */
    lay.aux_qtable_offset = 0u;
    lay.aux_poc_offset = XRING_VPU_H264_QTABLE_POC_OFF;
    lay.aux_total_bytes = H264_PAGE_SIZE;

    /*
     * 5. Unconditionally programmed auxiliary DMA-BUFs (all 4K page-aligned):
     *    - diff_mv     (swreg[172/173]): >= 64 * mb_total
     *    - strm_status (swreg[176/177]): >= max(8 * mb_total, 64)
     *    - qp_out      (swreg[268/269]): >= align_up(mb_w, 64) * mb_h
     *    - pp0_lanczos (swreg[401/402]): >= 1088 B (17 * 64 B)
     */
    rc = mul_size_checked(mb_total, 64u, &tmp);
    if (rc == 0)
        rc = align_up_size(tmp, H264_PAGE_SIZE, &lay.diff_mv_bytes);
    if (rc != 0 || lay.diff_mv_bytes > H264_MAX_DMABUF_BYTES)
        return -EOVERFLOW;
    {
        size_t ss_raw = 0u;
        size_t ss_min;
        size_t mb_w_a64 = 0u;
        size_t qp_raw = 0u;

        rc = mul_size_checked(mb_total, 8u, &ss_raw);
        if (rc != 0)
            return rc;
        ss_min = (ss_raw > 64u) ? ss_raw : 64u;
        rc = align_up_size(ss_min, H264_PAGE_SIZE, &lay.strm_status_bytes);
        if (rc != 0 || lay.strm_status_bytes > H264_MAX_DMABUF_BYTES)
            return -EOVERFLOW;
        rc = align_up_size((size_t)frame->sps.pic_width_in_mbs, 64u, &mb_w_a64);
        if (rc == 0)
            rc = mul_size_checked(mb_w_a64, (size_t)frame->sps.pic_height_in_map_units, &qp_raw);
        if (rc == 0)
            rc = align_up_size(qp_raw, H264_PAGE_SIZE, &lay.qp_out_bytes);
        if (rc != 0 || lay.qp_out_bytes > H264_MAX_DMABUF_BYTES)
            return -EOVERFLOW;
    }
    rc = align_up_size(XRING_VPU_H264_PP0_LANCZOS_MIN_BYTES, H264_PAGE_SIZE,
                       &lay.pp0_lanczos_bytes);
    if (rc != 0)
        return rc;

    /* 6. PP0 linear 8-bit NV12 DMA-BUF (2-px crop aligned per 0x1fde feat+0x1a4==1). */
    rc = align_up_size((size_t)disp_w, align, &tmp);
    if (rc != 0 || tmp >= 0x10000u)
        return -EOVERFLOW;
    lay.pp0_ystride = (uint32_t)tmp;
    lay.pp0_cstride = (uint32_t)tmp;
    rc = mul_size_checked((size_t)lay.pp0_ystride, (size_t)disp_h, &lay.pp0_y_bytes);
    if (rc == 0)
        rc = align_up_size(lay.pp0_y_bytes, 64u, &lay.pp0_c_offset);
    if (rc == 0)
        rc = mul_size_checked((size_t)lay.pp0_cstride, (size_t)(disp_h / 2u), &lay.pp0_c_bytes);
    if (rc == 0)
        rc = add_size_checked(lay.pp0_c_offset, lay.pp0_c_bytes, &tmp);
    if (rc == 0)
        rc = align_up_size(tmp, H264_PAGE_SIZE, &lay.pp0_total_bytes);
    if (rc != 0 || lay.pp0_total_bytes > H264_MAX_DMABUF_BYTES)
        return -EOVERFLOW;

    {
        size_t ty = 0u;
        size_t tc = 0u;
        rc = mul_size_checked((size_t)disp_w, (size_t)disp_h, &ty);
        if (rc == 0)
            rc = mul_size_checked((size_t)disp_w, (size_t)(disp_h / 2u), &tc);
        if (rc == 0)
            rc = add_size_checked(ty, tc, &lay.tight_nv12_bytes);
        if (rc != 0)
            return rc;
    }

    *out = lay;
    return 0;
}

static void set_iova_pair(uint32_t *swreg, uint16_t msb_idx, uint16_t lsb_idx, uint64_t iova)
{
    swreg[msb_idx] = (uint32_t)(iova >> 32);
    swreg[lsb_idx] = (uint32_t)(iova & 0xFFFFFFFFu);
}

static int validate_ref_state_for_frame(const struct xring_vpu_h264_idr_frame *frame,
                                        const struct xring_vpu_h264_hw_bufs *bufs,
                                        const struct xring_vpu_h264_ref_state *rs,
                                        const uint64_t starts[11],
                                        const uint64_t lens[11])
{
    bool is_idr = (frame->slice.nal_unit_type == 5u);
    uint32_t k;
    uint32_t pop = 0u;

    if ((rs->refer_valid_mask & 0xFFFFu) != 0u || (rs->refer_lterm_mask & 0xFFFFu) != 0u)
        return -EINVAL;
    if ((rs->refer_lterm_mask & ~rs->refer_valid_mask) != 0u)
        return -EINVAL;
    if (!is_perm_0_15(rs->p_list0) || !is_perm_0_15(rs->b_list0) || !is_perm_0_15(rs->b_list1))
        return -EINVAL;

    for (k = 0u; k < 16u; k++) {
        if ((rs->refer_valid_mask & (1u << (31u - k))) != 0u)
            pop++;
    }
    if (pop != rs->valid_ref_count)
        return -EINVAL;
    if (is_idr && (rs->valid_ref_count != 0u || rs->refer_valid_mask != 0u || rs->refer_lterm_mask != 0u))
        return -EINVAL;
    if ((frame->slice.is_p_slice != 0u ||
         (!is_idr && (frame->slice.slice_type % 5u) == XRING_VPU_H264_SLICE_TYPE_P)) &&
        rs->valid_ref_count == 0u)
        return -EBADMSG;

    /* Valid slots must precede inactive slots in initial P/B lists. */
    for (k = 0u; k < 16u; k++) {
        bool vp = (rs->refer_valid_mask & (1u << (31u - rs->p_list0[k]))) != 0u;
        bool vb0 = (rs->refer_valid_mask & (1u << (31u - rs->b_list0[k]))) != 0u;
        bool vb1 = (rs->refer_valid_mask & (1u << (31u - rs->b_list1[k]))) != 0u;
        if (k < rs->valid_ref_count) {
            if (!vp || !vb0 || !vb1)
                return -EINVAL;
        } else {
            if (vp || vb0 || vb1)
                return -EINVAL;
        }
    }

    for (k = 0u; k < 16u; k++) {
        bool valid = (rs->refer_valid_mask & (1u << (31u - k))) != 0u;
        uint64_t ry_raw = rs->ref_y_iova[k];
        uint64_t rc_raw = rs->ref_c_iova[k];
        uint64_t rd = rs->ref_dmv_iova[k];
        uint64_t ry_base;
        uint64_t rc_base;

        if ((ry_raw & UINT64_C(2)) != 0u || (rc_raw & UINT64_C(2)) != 0u)
            return -EINVAL; /* Progressive frame ref must not set field bit 1 */
        if (!valid && ((ry_raw & UINT64_C(1)) != 0u || (rc_raw & UINT64_C(1)) != 0u))
            return -EINVAL;
        ry_base = ry_raw & ~UINT64_C(1);
        rc_base = rc_raw & ~UINT64_C(1);
        if (xring_vpu_addr64_validate(ry_base, bufs->recon_y_bytes, H264_IOVA_ALIGN, false) != 0 ||
            xring_vpu_addr64_validate(rc_base, bufs->recon_c_bytes, H264_IOVA_ALIGN, false) != 0 ||
            xring_vpu_addr64_validate(rd, bufs->dmv_bytes, H264_IOVA_ALIGN, false) != 0)
            return -EINVAL;
        if (iova_ranges_overlap(ry_base, bufs->recon_y_bytes, rc_base, bufs->recon_c_bytes))
            return -EINVAL;
        if (valid) {
            size_t bi;
            for (bi = 0u; bi < 11u; bi++) {
                if (iova_ranges_overlap(ry_base, bufs->recon_y_bytes, starts[bi], lens[bi]) ||
                    iova_ranges_overlap(rc_base, bufs->recon_c_bytes, starts[bi], lens[bi]) ||
                    iova_ranges_overlap(rd, bufs->dmv_bytes, starts[bi], lens[bi]))
                    return -EINVAL; /* Active DPB ref must never alias current output or aux bufs */
            }
        }
    }
    return 0;
}

XRING_VPU_API int xring_vpu_h264_build_frame_regs(const struct xring_vpu_h264_idr_frame *frame,
                                                  const struct xring_vpu_h264_hw_bufs *bufs,
                                                  const struct xring_vpu_h264_ref_state *ref_state,
                                                  struct xring_vpu_h264_reg_image *out_regs)
{
    struct xring_vpu_h264_reg_image img;
    struct xring_vpu_h264_buf_layout min_lay;
    uint32_t mb_w;
    uint32_t mb_h;
    uint32_t disp_w;
    uint32_t disp_h;
    uint32_t dec_ctrl0;
    uint32_t init_qp;
    uint32_t ch_qp;
    uint32_t ch_qp2;
    uint32_t scaling_list_e;
    uint32_t stream_len_eff;
    bool is_idr;
    bool adv_dmv_poc;
    int8_t ch_qp2_signed;
    uint64_t starts[11];
    uint64_t lens[11];
    int rc;

    if (!frame || !bufs || !out_regs || !frame->has_sps || !frame->has_pps || !frame->has_idr)
        return -EINVAL;
    if (frame->sps.chroma_format_idc != 1u ||
        frame->sps.bit_depth_luma_minus8 != 0u ||
        frame->sps.bit_depth_chroma_minus8 != 0u ||
        frame->sps.frame_mbs_only_flag != 1u ||
        frame->sps.qpprime_y_zero_transform_bypass_flag != 0u)
        return -ENOTSUP;
    if (frame->sps.profile_idc != XRING_VPU_H264_PROFILE_BASELINE &&
        frame->sps.profile_idc != XRING_VPU_H264_PROFILE_MAIN &&
        frame->sps.profile_idc != XRING_VPU_H264_PROFILE_HIGH)
        return -ENOTSUP;
    if (validate_sps_pps_pair(&frame->sps, &frame->pps) != 0)
        return -ENOTSUP;

    if (frame->sps.log2_max_frame_num_minus4 > 12u ||
        frame->sps.pic_order_cnt_type > 2u ||
        frame->sps.log2_max_pic_order_cnt_lsb_minus4 > 12u ||
        frame->sps.max_num_ref_frames > XRING_VPU_H264_MAX_DPB_SLOTS ||
        frame->pps.pic_init_qp_minus26 < -26 || frame->pps.pic_init_qp_minus26 > 25 ||
        frame->pps.chroma_qp_index_offset < -12 || frame->pps.chroma_qp_index_offset > 12 ||
        frame->pps.second_chroma_qp_index_offset < -12 ||
        frame->pps.second_chroma_qp_index_offset > 12 ||
        frame->pps.weighted_bipred_idc > 2u ||
        frame->pps.num_ref_idx_l0_default_active_minus1 > 31u ||
        frame->pps.num_ref_idx_l1_default_active_minus1 > 31u ||
        frame->slice.slice_type > 9u ||
        (uint32_t)frame->slice.frame_num >=
            (1u << ((uint32_t)frame->sps.log2_max_frame_num_minus4 + 4u)) ||
        frame->slice.refpic_mk_bit_len > 0x7FFu ||
        frame->slice.poc_bit_len > 255u)
        return -EINVAL;

    is_idr = (frame->slice.nal_unit_type == 5u);
    if (!is_idr && frame->slice.nal_unit_type != 1u)
        return -EINVAL;
    if (is_idr) {
        if (frame->slice.is_p_slice != 0u ||
            (frame->slice.slice_type % 5u) != XRING_VPU_H264_SLICE_TYPE_I ||
            frame->slice.frame_num != 0u)
            return -EINVAL;
    } else {
        uint32_t st_mod = frame->slice.slice_type % 5u;
        bool is_p = (frame->slice.is_p_slice != 0u) || (st_mod == XRING_VPU_H264_SLICE_TYPE_P);
        if (st_mod != XRING_VPU_H264_SLICE_TYPE_I && st_mod != XRING_VPU_H264_SLICE_TYPE_P)
            return -ENOTSUP;
        if (is_p && !ref_state)
            return -EINVAL;
    }

    rc = xring_vpu_h264_calc_buf_layout(frame, 16u, &min_lay);
    if (rc != 0)
        return rc;

    if (bufs->stream_start_bit > 120u || (bufs->stream_start_bit & 7u) != 0u)
        return -EINVAL;
    if (bufs->stream_len_bytes == 0u ||
        bufs->stream_buf_size > UINT32_MAX ||
        (size_t)bufs->stream_len_bytes + (size_t)(bufs->stream_start_bit >> 3) > bufs->stream_buf_size)
        return -EINVAL;
    if (bufs->recon_y_bytes < min_lay.recon_y_bytes ||
        bufs->recon_c_bytes < min_lay.recon_c_bytes ||
        bufs->dmv_bytes < min_lay.dmv_bytes ||
        bufs->aux_bytes < XRING_VPU_H264_QTABLE_MIN_BYTES ||
        bufs->diff_mv_bytes < min_lay.diff_mv_bytes ||
        bufs->strm_status_bytes < min_lay.strm_status_bytes ||
        bufs->qp_out_bytes < min_lay.qp_out_bytes ||
        bufs->pp0_lanczos_bytes < XRING_VPU_H264_PP0_LANCZOS_MIN_BYTES)
        return -EINVAL;
    if (bufs->pp0_ystride < frame->sps.display_width ||
        bufs->pp0_cstride < frame->sps.display_width ||
        bufs->pp0_ystride >= 0x10000u || bufs->pp0_cstride >= 0x10000u ||
        (bufs->pp0_ystride & 15u) != 0u || (bufs->pp0_cstride & 15u) != 0u)
        return -EINVAL;
    if (bufs->pp0_y_bytes < (size_t)bufs->pp0_ystride * (size_t)frame->sps.display_height ||
        bufs->pp0_c_bytes < (size_t)bufs->pp0_cstride * (size_t)(frame->sps.display_height / 2u))
        return -EINVAL;

    /* Validate every 64-bit SMMU IOVA (non-zero, 16-byte aligned, no wrap). */
    if (xring_vpu_addr64_validate(bufs->stream_iova, bufs->stream_buf_size, H264_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_validate(bufs->recon_y_iova, bufs->recon_y_bytes, H264_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_validate(bufs->recon_c_iova, bufs->recon_c_bytes, H264_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_validate(bufs->dmv_iova, bufs->dmv_bytes, H264_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_validate(bufs->aux_qtable_iova, bufs->aux_bytes, H264_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_validate(bufs->diff_mv_iova, bufs->diff_mv_bytes, H264_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_validate(bufs->strm_status_iova, bufs->strm_status_bytes, H264_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_validate(bufs->qp_out_iova, bufs->qp_out_bytes, H264_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_validate(bufs->pp0_y_iova, bufs->pp0_y_bytes, H264_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_validate(bufs->pp0_c_iova, bufs->pp0_c_bytes, H264_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_validate(bufs->pp0_lanczos_iova, bufs->pp0_lanczos_bytes, H264_IOVA_ALIGN, false) != 0)
        return -EINVAL;
    if (bufs->aux_poc_iova != 0u &&
        bufs->aux_poc_iova != bufs->aux_qtable_iova + XRING_VPU_H264_QTABLE_POC_OFF)
        return -EINVAL;

    starts[0] = bufs->stream_iova;      lens[0] = bufs->stream_buf_size;
    starts[1] = bufs->recon_y_iova;     lens[1] = bufs->recon_y_bytes;
    starts[2] = bufs->recon_c_iova;     lens[2] = bufs->recon_c_bytes;
    starts[3] = bufs->dmv_iova;         lens[3] = bufs->dmv_bytes;
    starts[4] = bufs->aux_qtable_iova;  lens[4] = bufs->aux_bytes;
    starts[5] = bufs->diff_mv_iova;     lens[5] = bufs->diff_mv_bytes;
    starts[6] = bufs->strm_status_iova; lens[6] = bufs->strm_status_bytes;
    starts[7] = bufs->qp_out_iova;      lens[7] = bufs->qp_out_bytes;
    starts[8] = bufs->pp0_y_iova;       lens[8] = bufs->pp0_y_bytes;
    starts[9] = bufs->pp0_c_iova;       lens[9] = bufs->pp0_c_bytes;
    starts[10] = bufs->pp0_lanczos_iova; lens[10] = bufs->pp0_lanczos_bytes;

    /* Reject overlapping active hardware DMA buffers. */
    {
        size_t i, j;
        for (i = 0u; i < 11u; i++) {
            for (j = i + 1u; j < 11u; j++) {
                if (iova_ranges_overlap(starts[i], lens[i], starts[j], lens[j]))
                    return -EINVAL;
            }
        }
    }

    if (ref_state) {
        rc = validate_ref_state_for_frame(frame, bufs, ref_state, starts, lens);
        if (rc != 0)
            return rc;
    }

    memset(&img, 0, sizeof(img));
    mb_w = frame->sps.pic_width_in_mbs;
    mb_h = frame->sps.pic_height_in_map_units;
    disp_w = frame->sps.display_width;
    disp_h = frame->sps.display_height;
    init_qp = (uint32_t)(26 + (int32_t)frame->pps.pic_init_qp_minus26);
    ch_qp = (uint32_t)frame->pps.chroma_qp_index_offset & 0x1Fu;
    ch_qp2_signed = frame->pps.has_high_ext
                        ? frame->pps.second_chroma_qp_index_offset
                        : frame->pps.chroma_qp_index_offset;
    ch_qp2 = (uint32_t)ch_qp2_signed & 0x1Fu;
    scaling_list_e = (frame->pps.pic_scaling_matrix_present_flag != 0u ||
                      frame->sps.seq_scaling_matrix_present_flag != 0u) ? 1u : 0u;
    stream_len_eff = bufs->stream_len_bytes + (bufs->stream_start_bit >> 3);
    adv_dmv_poc = xring_vpu_h264_enable_dmv_and_poc(&frame->sps, &frame->pps);

    /* swreg[1]: DEC_E = 1 (written separately after config regs in VCMD). */
    img.swreg[1] = XRING_VPU_SWREG1_DEC_E;

    /*
     * swreg[2]: common bus/endian & progressive tiled-reference config:
     *   [15:12] dec_tab_swap = 3 (SetCommonConfigRegs)
     *   [10]    dec_clock_gating = 1 (SetCommonConfigRegs)
     *   [7]     tiled_mode_lsb = 1 (DecSetupTiledReference for frame_mbs_only_flag=1)
     */
    img.swreg[2] = 0x00003480u;

    /*
     * swreg[3]: XRING O1 hw_build_id=0x1fde VC9000D H.264 H10P normal-mode control
     * (aligned bit-for-bit with H264DecInit / h264CheckStrmAndDMV_POC / H264SetupVlcRegs / H264RunAsic):
     *   [31:27] DEC_MODE = 15 (0x0F, H264_H10P)
     *   [19]    PIC_TOPFIELD_E = 1 (progressive frame)
     *   [15]    DEC_OUT_DIS = 0 (write recon Y/C)
     *   [12]    WRITE_MVS_E = adv_dmv_poc && (nal_ref_idc != 0) (H264RunAsic 0xd9c6c..0xd9ca0)
     *   [9]     DEC_ADV_DMV_POC_E = adv_dmv_poc (H264SetupVlcRegs 0xdc008..0xdc034, rid=55)
     *   [8]     DEC_OUT_EC_BYPASS = 1 (RFC disabled on 0x1fde)
     *   [7]     LOW_LATENCY_E = 0
     *   [6]     SLICE_LEVEL_EC = 0
     *   [3]     DEC_CLK_GATE_E = 1
     *   [2]     normal frame mode bit = 1
     *   [1]     low-latency companion bit = 0
     * Values: 0x7808010C (Baseline CAVLC), 0x7808130C (Main/High ref), 0x7808030C (Main/High non-ref).
     */
    dec_ctrl0 = (XRING_VPU_DEC_MODE_H264_H10P << 27) |
                (1u << 19) |
                (1u << 8) |
                (1u << 3) |
                (1u << 2);
    if (adv_dmv_poc) {
        dec_ctrl0 |= (1u << 9);
        if (frame->slice.nal_ref_idc != 0u)
            dec_ctrl0 |= (1u << 12);
    }
    img.swreg[3] = dec_ctrl0;

    /* swreg[4]: picture dimensions in 8-px units ([31:19]=mb_w*2, [18:6]=mb_h*2) + max_ref. */
    img.swreg[4] = (((mb_w << 1) & 0x1FFFu) << 19) |
                   (((mb_h << 1) & 0x1FFFu) << 6) |
                   ((uint32_t)frame->sps.max_num_ref_frames & 0x1Fu);

    /* swreg[5]: stream_start_bit[31:25] + SCALING_LIST_E[24] + CH_QP[23:19] + CH_QP2[18:14]. */
    img.swreg[5] = ((bufs->stream_start_bit & 0x7Fu) << 25) |
                   (scaling_list_e << 24) |
                   (ch_qp << 19) |
                   (ch_qp2 << 14);

    /* swreg[6]: effective stream byte length. */
    img.swreg[6] = stream_len_eff;

    /* swreg[7]: CABAC_E[31], DIR_8X8[29], WEIGHT_PRED[28], WEIGHT_BIPR[27:26], FNUM_LEN[20:16], FNUM[15:0]. */
    img.swreg[7] = ((uint32_t)(frame->pps.entropy_coding_mode_flag & 1u) << 31) |
                   ((uint32_t)(frame->sps.direct_8x8_inference_flag & 1u) << 29) |
                   ((uint32_t)(frame->pps.weighted_pred_flag & 1u) << 28) |
                   ((uint32_t)(frame->pps.weighted_bipred_idc & 3u) << 26) |
                   (((uint32_t)frame->sps.log2_max_frame_num_minus4 + 4u) << 16) |
                   ((uint32_t)frame->slice.frame_num & 0xFFFFu);

    /*
     * swreg[8]: PPS flags + TRANS8X8_MODE_E[28] + REFPIC_MK_LEN[27:17] + IDR_PIC_E[16].
     * In H10P mode (DEC_MODE=15), [7:6]=bit_depth_luma_minus8=0 and
     * [5:4]=bit_depth_chroma_minus8=0; idr_pic_id goes ONLY in swreg[12][31:16].
     */
    img.swreg[8] = ((uint32_t)(frame->pps.constrained_intra_pred_flag & 1u) << 31) |
                   ((uint32_t)(frame->pps.deblocking_filter_control_present_flag & 1u) << 30) |
                   ((uint32_t)(frame->pps.redundant_pic_cnt_present_flag & 1u) << 29) |
                   ((uint32_t)(frame->pps.transform_8x8_mode_flag & 1u) << 28) |
                   (((uint32_t)frame->slice.refpic_mk_bit_len & 0x7FFu) << 17) |
                   ((is_idr ? 1u : 0u) << 16);

    /* swreg[9]: PPS_ID, REFIDX1_ACTIVE (5-bit clamped), REFIDX0_ACTIVE (5-bit clamped), POC_LEN. */
    {
        uint32_t ref_l0 = (uint32_t)frame->pps.num_ref_idx_l0_default_active_minus1 + 1u;
        uint32_t ref_l1 = (uint32_t)frame->pps.num_ref_idx_l1_default_active_minus1 + 1u;
        if (ref_l0 > 31u)
            ref_l0 = 31u;
        if (ref_l1 > 31u)
            ref_l1 = 31u;
        img.swreg[9] = ((uint32_t)frame->pps.pps_id << 24) |
                       (ref_l1 << 19) |
                       (ref_l0 << 14) |
                       ((uint32_t)frame->slice.poc_bit_len & 0xFFu);
    }

    /*
     * swreg[12]: H10P IDR_PIC_ID ([31:16]) + MIN_CB_SIZE=3 ([15:13]) +
     * MAX_CB_SIZE=4 ([12:10]) = 0x7000 (unconditionally programmed in H.264 H10P).
     */
    img.swreg[12] = ((is_idr ? (uint32_t)frame->slice.idr_pic_id : 0u) << 16) | 0x00007000u;

    /* swreg[13]: START_CODE_E ([31]=1) + INIT_QP ([30:24]). */
    img.swreg[13] = (1u << 31) | ((init_qp & 0x7Fu) << 24);

    /*
     * Initial reference picture lists matching H264InitRefPicList (0xdc840):
     *   - swreg[14..19]: B-list0 (low 5b, tbl 0x3f0a4) & B-list1 (high 5b, tbl 0x3f0e4)
     *   - swreg[47][29:10], swreg[10][29:0], swreg[11][29:0]: P-list0 (tbl 0x3f1a4)
     *   - swreg[30..37]: REFER0_NBR..REFER15_NBR (tbl 0x3efdc, even=[15:0], odd=[31:16])
     *   - swreg[38]: REFER_LTERM_E (bit 31-k), swreg[39]: REFER_VALID_E (bit 31-k)
     */
    {
        uint32_t k;
        for (k = 0u; k < 16u; k++) {
            uint32_t pl = ref_state ? (uint32_t)(ref_state->p_list0[k] & 0x1Fu) : k;
            uint32_t bl0 = ref_state ? (uint32_t)(ref_state->b_list0[k] & 0x1Fu) : k;
            uint32_t bl1 = ref_state ? (uint32_t)(ref_state->b_list1[k] & 0x1Fu) : k;
            uint32_t pair_bits = bl0 | (bl1 << 5);
            img.swreg[14u + (k / 3u)] |= (pair_bits << ((k % 3u) * 10u));
            if (k < 4u)
                img.swreg[47u] |= (pl << (10u + k * 5u));
            else if (k < 10u)
                img.swreg[10u] |= (pl << ((k - 4u) * 5u));
            else
                img.swreg[11u] |= (pl << ((k - 10u) * 5u));
        }
        if (ref_state) {
            for (k = 0u; k < 16u; k += 2u) {
                img.swreg[30u + (k >> 1)] =
                    ((uint32_t)ref_state->refer_nbr[k + 1u] << 16) |
                    (uint32_t)ref_state->refer_nbr[k];
            }
            img.swreg[38] = ref_state->refer_lterm_mask;
            img.swreg[39] = ref_state->refer_valid_mask;
        }
    }

    /* swreg[20]: picture dimensions in 4-px units ([27:16]=mb_w*4, [11:0]=mb_h*4). */
    img.swreg[20] = (((mb_w << 2) & 0x0FFFu) << 16) | ((mb_h << 2) & 0x0FFFu);

    /* swreg[49/55/58/60]: H.264 6-tap filter (1,-5,20), APF, AXI burst/unique IDs. */
    img.swreg[49] = 0x007FB050u;
    img.swreg[55] = 0x00000001u;
    img.swreg[58] = 0x00006210u;
    img.swreg[60] = 0x00000000u;

    /*
     * 64-bit DMA address pairs (VC9000D: MSB at lower swreg, LSB at higher swreg).
     * Active DPB references bind to their own distinct recon/dmv DMA-BUFs; unused
     * slots bind to fallback ref (first valid P-list0 entry, or current output on IDR).
     */
    set_iova_pair(img.swreg, 64u, 65u, bufs->recon_y_iova);
    set_iova_pair(img.swreg, 98u, 99u, bufs->recon_c_iova);
    set_iova_pair(img.swreg, 132u, 133u, bufs->dmv_iova);
    {
        uint16_t k;
        for (k = 0u; k < 16u; k++) {
            uint64_t ry = ref_state ? ref_state->ref_y_iova[k] : bufs->recon_y_iova;
            uint64_t rc_io = ref_state ? ref_state->ref_c_iova[k] : bufs->recon_c_iova;
            uint64_t rd = ref_state ? ref_state->ref_dmv_iova[k] : bufs->dmv_iova;
            set_iova_pair(img.swreg, (uint16_t)(66u + k * 2u), (uint16_t)(67u + k * 2u), ry);
            set_iova_pair(img.swreg, (uint16_t)(100u + k * 2u), (uint16_t)(101u + k * 2u), rc_io);
            set_iova_pair(img.swreg, (uint16_t)(134u + k * 2u), (uint16_t)(135u + k * 2u), rd);
        }
    }
    set_iova_pair(img.swreg, 168u, 169u, bufs->stream_iova);
    set_iova_pair(img.swreg, 172u, 173u, bufs->diff_mv_iova);
    set_iova_pair(img.swreg, 174u, 175u, bufs->aux_qtable_iova);
    set_iova_pair(img.swreg, 176u, 177u, bufs->strm_status_iova);
    img.swreg[267] = 0u;
    set_iova_pair(img.swreg, 268u, 269u, bufs->qp_out_iova);

    /* Stream ring-buffer length & offset. */
    img.swreg[258] = (uint32_t)bufs->stream_buf_size;
    img.swreg[259] = 0u;

    /* XRING O1 VC9000D common config, recon byte stride, clock/timeout & DEC_MODE=15 regs. */
    img.swreg[265] = 0x04010000u;
    img.swreg[275] = 0x84FFFFC0u;
    img.swreg[297] = 0x00406000u;
    img.swreg[314] = ((min_lay.recon_stride_bytes & 0xFFFFu) << 16) |
                     (min_lay.recon_stride_bytes & 0xFFFFu);
    img.swreg[317] = 0x00001812u;
    img.swreg[318] = 0x85000000u;
    img.swreg[319] = 0x85000000u;

    /* swreg[353]: core tag ([31:27]=1) + PP0 channel enable bitmask ([7:0]=0x01). */
    img.swreg[353] = (1u << 27) | 0x01u;

    /* PP0 1:1 8-bit linear raster NV12 register bank (hw_build_id=0x1fde, 2-px crop step). */
    img.swreg[384] = 0x080C0004u;
    set_iova_pair(img.swreg, 385u, 386u, bufs->pp0_y_iova);
    set_iova_pair(img.swreg, 387u, 388u, bufs->pp0_c_iova);
    set_iova_pair(img.swreg, 389u, 390u, bufs->pp0_c_iova);
    img.swreg[391] = ((bufs->pp0_ystride & 0xFFFFu) << 16) | (bufs->pp0_cstride & 0xFFFFu);
    img.swreg[392] = (((frame->sps.crop_x >> 1) & 0x1FFFu) << 16) |
                     ((frame->sps.crop_y >> 1) & 0x1FFFu);
    img.swreg[393] = (((disp_w >> 1) & 0xFFFFu) << 16) | ((disp_h >> 1) & 0xFFFFu);
    img.swreg[394] = 0x00000101u;
    img.swreg[395] = ((disp_w & 0xFFFFu) << 16) | (disp_h & 0xFFFFu);
    img.swreg[397] = (1u << 24);
    img.swreg[398] = (1u << 24);
    img.swreg[399] = 0u;
    img.swreg[400] = 0u;
    set_iova_pair(img.swreg, 401u, 402u, bufs->pp0_lanczos_iova);
    img.swreg[414] = 0u;
    img.swreg[415] = (((disp_w >> 1) & 0xFFFFu) << 16) | ((disp_h >> 1) & 0xFFFFu);

    img.recon_stride_bytes = min_lay.recon_stride_bytes;
    img.pp0_ystride = bufs->pp0_ystride;
    img.pp0_cstride = bufs->pp0_cstride;
    img.out_width = disp_w;
    img.out_height = disp_h;

    *out_regs = img;
    return 0;
}

XRING_VPU_API int xring_vpu_h264_build_idr_regs(const struct xring_vpu_h264_idr_frame *frame,
                                                const struct xring_vpu_h264_hw_bufs *bufs,
                                                struct xring_vpu_h264_reg_image *out_regs)
{
    if (!frame || frame->slice.nal_unit_type != 5u)
        return -EINVAL;
    return xring_vpu_h264_build_frame_regs(frame, bufs, NULL, out_regs);
}

XRING_VPU_API int xring_vpu_h264_build_idr_vcmd(const struct xring_vpu_h264_reg_image *regs,
                                                uint16_t axife_off,
                                                uint16_t main_off,
                                                uint64_t status_slot_iova,
                                                uint32_t *out_words,
                                                size_t max_words,
                                                size_t *out_word_count)
{
    struct xring_vpu_vcmd_builder b;
    uint32_t intr_gate = XRING_VPU_VDEC_INTR_GATE_VAL;
    uint32_t trig_regs[2] = { 0u, XRING_VPU_SWREG1_DEC_E };
    uint64_t status_main_iova;
    uint32_t status_inner_off;
    int rc;

    if (!regs || !out_words || !out_word_count)
        return -EINVAL;
    if (main_off == XRING_VPU_SUBMOD_NONE || (main_off & 0x3u) != 0u)
        return -EINVAL;
    if (axife_off != XRING_VPU_SUBMOD_NONE && (axife_off & 0x3u) != 0u)
        return -EINVAL;
    if (max_words < XRING_VPU_H264_IDR_VCMD_WORDS)
        return -ENOSPC;

    status_inner_off = (uint32_t)main_off / 2u;
    if ((status_inner_off & 0x3u) != 0u || status_inner_off + 32u > XRING_VPU_VDEC_SLOT_BYTES)
        return -EINVAL;
    if (xring_vpu_addr64_validate(status_slot_iova, XRING_VPU_VDEC_SLOT_BYTES, 8u, false) != 0)
        return -EINVAL;
    status_main_iova = status_slot_iova + status_inner_off;

    rc = xring_vpu_vcmd_init(&b, out_words, max_words);
    if (rc != 0)
        return rc;

    /* 1. Prologue RREG(1, 0x0068) - kernel _set_rreg_addr patches dst to reg_mem_ba + 0x6C. */
    rc = xring_vpu_vcmd_emit_rreg(&b, XRING_VCMD_REG_OFF_EXE_ID, 1u,
                                  status_slot_iova + XRING_VCMD_REGBUF_OFF_EXE_ID,
                                  XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;

    /* 2. VCMD reg 25 (0x0064): gate normal IP IRQs to CPU, keep abnormal IRQ enabled. */
    rc = xring_vpu_vcmd_emit_wreg(&b, XRING_VCMD_REG_OFF_INTR_GATE, &intr_gate, 1u,
                                  XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;

    /* 3. AXIFE configuration (4 registers matching DWLConfigureCmdBufForAxiFe). */
    if (axife_off != XRING_VPU_SUBMOD_NONE) {
        rc = xring_vpu_axife_emit(&b, axife_off, false);
        if (rc != 0)
            return rc;
    }

    /*
     * 4. Full VC9000D swreg[2..767] bank (766 registers matching DWLPrepareCmds,
     *    768 words including 8-byte alignment zero pad; zeroes stale PP1/PP2/PP3,
     *    Lanczos & FBC registers and keeps words[429] == swreg[416] == 0 so
     *    hantro_vcmd.c slice-mode probe never triggers).
     */
    rc = xring_vpu_vcmd_emit_wreg(&b, (uint32_t)main_off + (2u * 4u),
                                  &regs->swreg[2], XRING_VPU_H264_SWREG_COUNT - 2u,
                                  XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;

    /* 5. Trigger hardware decode via MAIN swreg[0..1] (DEC_E = 1, per DWLPrepareCmds). */
    rc = xring_vpu_vcmd_emit_wreg(&b, (uint32_t)main_off + (0u * 4u),
                                  trig_regs, 2u, XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;

    /* 6. STALL waiting for VCD frame-ready hardware interrupt (0x0100). */
    rc = xring_vpu_vcmd_emit_stall(&b, 0u, XRING_VCMD_VCD_FRAME_RDY_INT);
    if (rc != 0)
        return rc;

    /* 7. Read back 8 hardware status registers into reserved STATUS slot. */
    rc = xring_vpu_vcmd_emit_rreg(&b, (uint32_t)main_off + (0u * 4u), 1u,
                                  status_main_iova + 0x00u, XRING_VCMD_ADDR_MODE_INC);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_rreg(&b, (uint32_t)main_off + (1u * 4u), 1u,
                                      status_main_iova + 0x04u, XRING_VCMD_ADDR_MODE_INC);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_rreg(&b, (uint32_t)main_off + (261u * 4u), 1u,
                                      status_main_iova + 0x08u, XRING_VCMD_ADDR_MODE_INC);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_rreg(&b, (uint32_t)main_off + (270u * 4u), 1u,
                                      status_main_iova + 0x0Cu, XRING_VCMD_ADDR_MODE_INC);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_rreg(&b, (uint32_t)main_off + (168u * 4u), 2u,
                                      status_main_iova + 0x10u, XRING_VCMD_ADDR_MODE_INC);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_rreg(&b, (uint32_t)main_off + (62u * 4u), 2u,
                                      status_main_iova + 0x18u, XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;

    /* 8. Clear VC9000D swreg[1][25:8] interrupts via RW0C CLRINT. */
    rc = xring_vpu_vcmd_emit_clrint(&b, XRING_VCMD_CLRINT_RW0C,
                                    (uint32_t)main_off + (1u * 4u),
                                    XRING_VPU_VDEC_CLRINT_MASK);
    if (rc != 0)
        return rc;

    /* 9. Epilogue RREG(27, 0x0000) - kernel patches dst to reg_mem_ba. */
    rc = xring_vpu_vcmd_emit_rreg(&b, 0x0000u, XRING_VCMD_REG_NUM_READ,
                                  status_slot_iova, XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;

    /* 10. END command raises VCMD completion IRQ. */
    rc = xring_vpu_vcmd_emit_end(&b);
    if (rc != 0)
        return rc;

    /* Guard against accidental slice-mode activation at word index 429. */
    if (b.len_words > XRING_VPU_VDEC_SLICE_CTRL_WORD &&
        (out_words[XRING_VPU_VDEC_SLICE_CTRL_WORD] & XRING_VPU_VDEC_SLICE_ENABLE_MASK) ==
            XRING_VPU_VDEC_SLICE_ENABLE_MASK)
        return -EBADMSG;

    *out_word_count = b.len_words;
    return 0;
}

/* =========================================================================
 * Part 3: POSIX /dev/dma_heap + /dev/xring_vpu_memmap DMA-BUF backend
 * ========================================================================= */

struct posix_dmabuf_ctx {
    int heap_fd;
    int memmap_fd;
};

static int posix_ioctl_retry(int fd, uint32_t req, void *arg)
{
    uint32_t attempt;

    for (attempt = 0u; attempt < H264_MAX_EINTR_RETRIES; attempt++) {
        int rc;
#if defined(__OHOS__) || defined(__ANDROID__)
        rc = ioctl(fd, (int)req, arg);
#else
        rc = ioctl(fd, (unsigned long)req, arg);
#endif
        if (rc >= 0)
            return rc;
        if (errno != EINTR)
            return -errno;
    }
    return -EINTR;
}

static int open_chardev_nofollow(const char *path)
{
    struct stat st;
    int fd;

    if (!path || path[0] == '\0')
        return -EINVAL;
    fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -errno;
    if (fstat(fd, &st) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    if (!S_ISCHR(st.st_mode)) {
        close(fd);
        return -ENODEV;
    }
    return fd;
}

static int posix_dmabuf_open_ctx(void *user_ctx, const char *heap_path,
                                 const char *memmap_path, void **out_handle)
{
    struct posix_dmabuf_ctx *ctx;
    bool use_default_heap = (!heap_path || heap_path[0] == '\0');
    const char *hp = use_default_heap ? XRING_VPU_DMA_HEAP_DEFAULT_PRIMARY : heap_path;
    const char *mp = (memmap_path && memmap_path[0] != '\0') ? memmap_path : "/dev/xring_vpu_memmap";
    int hfd;
    int mfd;

    (void)user_ctx;
    if (!out_handle)
        return -EINVAL;
    *out_handle = NULL;

    hfd = open_chardev_nofollow(hp);
    if (hfd < 0 && use_default_heap && (hfd == -ENOENT || hfd == -ENODEV))
        hfd = open_chardev_nofollow(XRING_VPU_DMA_HEAP_DEFAULT_FALLBACK);
    if (hfd < 0)
        return hfd;

    mfd = open_chardev_nofollow(mp);
    if (mfd < 0) {
        close(hfd);
        return mfd;
    }

    ctx = (struct posix_dmabuf_ctx *)calloc(1u, sizeof(*ctx));
    if (!ctx) {
        close(mfd);
        close(hfd);
        return -ENOMEM;
    }
    ctx->heap_fd = hfd;
    ctx->memmap_fd = mfd;
    *out_handle = ctx;
    return 0;
}

static void posix_dmabuf_close_ctx(void *user_ctx, void *handle)
{
    struct posix_dmabuf_ctx *ctx = (struct posix_dmabuf_ctx *)handle;

    (void)user_ctx;
    if (!ctx)
        return;
    if (ctx->memmap_fd >= 0)
        close(ctx->memmap_fd);
    if (ctx->heap_fd >= 0)
        close(ctx->heap_fd);
    free(ctx);
}

static int posix_dmabuf_alloc_and_map(void *user_ctx, void *handle, size_t size,
                                      uint32_t memmap_flag, struct xring_vpu_dmabuf *out_buf)
{
    struct posix_dmabuf_ctx *ctx = (struct posix_dmabuf_ctx *)handle;
    struct xring_vpu_dma_heap_alloc alloc_req;
    struct xring_vpu_memmap_dma_buf map_req;
    void *va;
    int rc;

    (void)user_ctx;
    if (!ctx || !out_buf || size == 0u || size > H264_MAX_DMABUF_BYTES)
        return -EINVAL;

    memset(out_buf, 0, sizeof(*out_buf));
    out_buf->dmabuf_fd = -1;

    memset(&alloc_req, 0, sizeof(alloc_req));
    alloc_req.len = (uint64_t)size;
    alloc_req.fd_flags = (uint32_t)(O_RDWR | O_CLOEXEC);
    rc = posix_ioctl_retry(ctx->heap_fd, XRING_VPU_IOC_DMA_HEAP_ALLOC, &alloc_req);
    if (rc < 0)
        return rc;
    if ((int)alloc_req.fd < 0)
        return -EIO;

    va = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, (int)alloc_req.fd, 0);
    if (va == MAP_FAILED) {
        int err = (errno > 0) ? -errno : -EIO;
        close((int)alloc_req.fd);
        return err;
    }

    memset(&map_req, 0, sizeof(map_req));
    map_req.fd = (int32_t)alloc_req.fd;
    map_req.flag = (int32_t)memmap_flag;
    rc = posix_ioctl_retry(ctx->memmap_fd, XRING_VPU_IOC_MEMMAP_IOVA, &map_req);
    if (rc < 0 || map_req.iova == 0u || (map_req.iova & (H264_IOVA_ALIGN - 1u)) != 0u) {
        if (rc >= 0 && map_req.iova != 0u)
            (void)posix_ioctl_retry(ctx->memmap_fd, XRING_VPU_IOC_MEMUNMAP_IOVA, &map_req);
        (void)munmap(va, size);
        close((int)alloc_req.fd);
        return (rc < 0) ? rc : -EFAULT;
    }

    out_buf->dmabuf_fd = (int)alloc_req.fd;
    out_buf->iova = map_req.iova;
    out_buf->cpu_va = va;
    out_buf->size = size;
    out_buf->mapped_iova = true;
    out_buf->memmap_flag = memmap_flag;
    return 0;
}

static int posix_dmabuf_sync(void *user_ctx, void *handle,
                             struct xring_vpu_dmabuf *buf, uint64_t sync_flags)
{
    struct xring_vpu_dma_buf_sync sreq;

    (void)user_ctx;
    (void)handle;
    if (!buf || buf->dmabuf_fd < 0)
        return -EINVAL;
    sreq.flags = sync_flags;
    return posix_ioctl_retry(buf->dmabuf_fd, XRING_VPU_IOC_DMA_BUF_SYNC, &sreq);
}

static void posix_dmabuf_unmap_and_free(void *user_ctx, void *handle,
                                        struct xring_vpu_dmabuf *buf)
{
    struct posix_dmabuf_ctx *ctx = (struct posix_dmabuf_ctx *)handle;

    (void)user_ctx;
    if (!buf)
        return;
    if (ctx && ctx->memmap_fd >= 0 && buf->mapped_iova && buf->dmabuf_fd >= 0) {
        struct xring_vpu_memmap_dma_buf unmap_req;
        memset(&unmap_req, 0, sizeof(unmap_req));
        unmap_req.fd = (int32_t)buf->dmabuf_fd;
        unmap_req.iova = buf->iova;
        unmap_req.flag = (int32_t)buf->memmap_flag;
        (void)posix_ioctl_retry(ctx->memmap_fd, XRING_VPU_IOC_MEMUNMAP_IOVA, &unmap_req);
    }
    if (buf->cpu_va && buf->size > 0u)
        (void)munmap(buf->cpu_va, buf->size);
    if (buf->dmabuf_fd >= 0)
        close(buf->dmabuf_fd);
    memset(buf, 0, sizeof(*buf));
    buf->dmabuf_fd = -1;
}

XRING_VPU_API void xring_vpu_posix_dmabuf_ops(struct xring_vpu_dmabuf_ops *out_ops)
{
    if (!out_ops)
        return;
    memset(out_ops, 0, sizeof(*out_ops));
    out_ops->open_ctx_fn = posix_dmabuf_open_ctx;
    out_ops->close_ctx_fn = posix_dmabuf_close_ctx;
    out_ops->alloc_and_map_fn = posix_dmabuf_alloc_and_map;
    out_ops->sync_fn = posix_dmabuf_sync;
    out_ops->unmap_and_free_fn = posix_dmabuf_unmap_and_free;
    out_ops->user_ctx = NULL;
}

/* =========================================================================
 * Part 4: High-fidelity Mock VDEC + Mock DMA-BUF auditor backend
 * ========================================================================= */

static uint8_t *mock_resolve_iova_locked(struct xring_vpu_h264_mock_vdec *m,
                                         uint64_t iova, size_t need_bytes)
{
    size_t i;

    if (iova == 0u || need_bytes == 0u)
        return NULL;
    for (i = 0u; i < XRING_VPU_H264_MOCK_MAX_BUFS; i++) {
        struct xring_vpu_h264_mock_buf_entry *e = &m->bufs[i];
        if (!e->in_use || !e->host_mem)
            continue;
        if (iova >= e->iova && iova - e->iova <= e->size &&
            need_bytes <= e->size - (size_t)(iova - e->iova))
            return e->host_mem + (size_t)(iova - e->iova);
    }
    return NULL;
}

static void mock_set_audit_fail(struct xring_vpu_h264_mock_vdec *m, int err, const char *msg)
{
    m->audit_passed = false;
    m->audit_errno = err;
    snprintf(m->audit_msg, sizeof(m->audit_msg), "%s", msg ? msg : "audit failed");
}

static void mock_audit_and_execute_locked(struct xring_vpu_h264_mock_vdec *m)
{
    const uint32_t *w = m->last_cmdbuf;
    size_t n = m->last_cmdbuf_words;
    size_t pos = 0u;
    uint32_t axife_seen = 0u;
    bool seen_prologue = false;
    bool seen_intr_gate = false;
    bool seen_full_swreg_bank = false;
    bool seen_dec_e = false;
    bool seen_stall = false;
    bool seen_clrint = false;
    bool seen_epilogue = false;
    bool seen_end = false;
    uint32_t status_rreg_mask = 0u;
    uint64_t exp_status_slot = m->status_pool_base_iova +
                               (uint64_t)m->reserved_id * XRING_VPU_VDEC_SLOT_BYTES;
    uint64_t exp_status_main = exp_status_slot + (XRING_VPU_VDEC_MAIN_OFF / 2u);
    uint32_t vregs = 0u;

    memset(m->last_swreg, 0, sizeof(m->last_swreg));
    memset(m->status_words, 0, sizeof(m->status_words));
    m->audit_passed = false;
    m->audit_errno = -EIO;
    m->verified_regs = 0u;
    m->audit_msg[0] = '\0';

    if (n < 16u) {
        mock_set_audit_fail(m, -EBADMSG, "cmdbuf too short");
        return;
    }
    if (n > XRING_VPU_VDEC_SLICE_CTRL_WORD &&
        (w[XRING_VPU_VDEC_SLICE_CTRL_WORD] & XRING_VPU_VDEC_SLICE_ENABLE_MASK) ==
            XRING_VPU_VDEC_SLICE_ENABLE_MASK) {
        mock_set_audit_fail(m, -EBADMSG, "word[429] triggers slice mode mask");
        return;
    }

    while (pos < n) {
        uint32_t hdr = w[pos];
        uint32_t op = hdr & XRING_VCMD_OPCODE_MASK;

        if (op == XRING_VCMD_OPCODE_WREG) {
            uint32_t count = (hdr >> 16) & 0x3FFu;
            uint32_t addr = hdr & 0xFFFFu;
            uint32_t i;
            size_t adv;

            if (count == 0u)
                count = XRING_VCMD_REG_MAX_COUNT;
            adv = 1u + count;
            if ((adv & 1u) != 0u)
                adv++;
            if (pos + adv > n) {
                mock_set_audit_fail(m, -EBADMSG, "truncated WREG");
                return;
            }
            if (addr == XRING_VPU_VDEC_MAIN_OFF + (2u * 4u) &&
                count == XRING_VPU_H264_SWREG_COUNT - 2u)
                seen_full_swreg_bank = true;
            for (i = 0u; i < count; i++) {
                uint32_t reg_addr = addr + i * 4u;
                uint32_t val = w[pos + 1u + i];
                if (reg_addr == XRING_VCMD_REG_OFF_INTR_GATE && val == XRING_VPU_VDEC_INTR_GATE_VAL) {
                    seen_intr_gate = true;
                } else if (reg_addr == XRING_VPU_VDEC_AXIFE_OFF + XRING_VPU_AXIFE_OFF_MODE_CTRL &&
                           val == 0u) {
                    axife_seen |= 1u;
                } else if (reg_addr == XRING_VPU_VDEC_AXIFE_OFF + XRING_VPU_AXIFE_OFF_CHN_MASK &&
                           val == XRING_VPU_AXIFE_VAL_CHN_MASK) {
                    axife_seen |= 2u;
                } else if (reg_addr == XRING_VPU_VDEC_AXIFE_OFF + XRING_VPU_AXIFE_OFF_BYPASS_CFG &&
                           val == 0u) {
                    axife_seen |= 4u;
                } else if (reg_addr == XRING_VPU_VDEC_AXIFE_OFF + XRING_VPU_AXIFE_OFF_ENABLE_CTRL &&
                           val == XRING_VPU_AXIFE_VAL_ENABLE) {
                    axife_seen |= 8u;
                } else if (reg_addr >= XRING_VPU_VDEC_MAIN_OFF &&
                           reg_addr < XRING_VPU_VDEC_MAIN_OFF + XRING_VPU_H264_SWREG_COUNT * 4u) {
                    uint32_t idx = (reg_addr - XRING_VPU_VDEC_MAIN_OFF) >> 2;
                    m->last_swreg[idx] = val;
                    if (idx == 1u && val == XRING_VPU_SWREG1_DEC_E)
                        seen_dec_e = true;
                }
            }
            pos += adv;
        } else if (op == XRING_VCMD_OPCODE_RREG) {
            uint32_t count;
            uint32_t addr;
            uint64_t dst;

            if (pos + 4u > n) {
                mock_set_audit_fail(m, -EBADMSG, "truncated RREG");
                return;
            }
            count = (hdr >> 16) & 0x3FFu;
            if (count == 0u)
                count = XRING_VCMD_REG_MAX_COUNT;
            addr = hdr & 0xFFFFu;
            dst = ((uint64_t)w[pos + 2u] << 32) | (uint64_t)w[pos + 1u];

            if (pos == 0u && addr == XRING_VCMD_REG_OFF_EXE_ID && count == 1u) {
                seen_prologue = true;
            } else if (pos + 6u == n && addr == 0x0000u && count == XRING_VCMD_REG_NUM_READ) {
                seen_epilogue = true;
            } else if (seen_stall && dst >= exp_status_main && dst <= exp_status_main + 0x18u) {
                uint32_t rel = (uint32_t)(dst - exp_status_main);
                if (rel == 0x00u && addr == XRING_VPU_VDEC_MAIN_OFF + 0u * 4u && count == 1u)
                    status_rreg_mask |= 1u;
                else if (rel == 0x04u && addr == XRING_VPU_VDEC_MAIN_OFF + 1u * 4u && count == 1u)
                    status_rreg_mask |= 2u;
                else if (rel == 0x08u && addr == XRING_VPU_VDEC_MAIN_OFF + 261u * 4u && count == 1u)
                    status_rreg_mask |= 4u;
                else if (rel == 0x0Cu && addr == XRING_VPU_VDEC_MAIN_OFF + 270u * 4u && count == 1u)
                    status_rreg_mask |= 8u;
                else if (rel == 0x10u && addr == XRING_VPU_VDEC_MAIN_OFF + 168u * 4u && count == 2u)
                    status_rreg_mask |= 16u;
                else if (rel == 0x18u && addr == XRING_VPU_VDEC_MAIN_OFF + 62u * 4u && count == 2u)
                    status_rreg_mask |= 32u;
            }
            pos += 4u;
        } else if (op == XRING_VCMD_OPCODE_STALL) {
            if (pos + 2u > n) {
                mock_set_audit_fail(m, -EBADMSG, "truncated STALL");
                return;
            }
            if (seen_dec_e && (hdr & 0xFFFFu) == XRING_VCMD_VCD_FRAME_RDY_INT)
                seen_stall = true;
            pos += 2u;
        } else if (op == XRING_VCMD_OPCODE_CLRINT) {
            uint32_t optype;
            uint32_t addr;
            if (pos + 2u > n) {
                mock_set_audit_fail(m, -EBADMSG, "truncated CLRINT");
                return;
            }
            optype = (hdr >> 25) & 0x3u;
            addr = hdr & 0xFFFFu;
            if (seen_stall && optype == XRING_VCMD_CLRINT_RW0C &&
                addr == XRING_VPU_VDEC_MAIN_OFF + 4u &&
                w[pos + 1u] == XRING_VPU_VDEC_CLRINT_MASK)
                seen_clrint = true;
            pos += 2u;
        } else if (op == XRING_VCMD_OPCODE_END) {
            if (pos + 2u != n) {
                mock_set_audit_fail(m, -EBADMSG, "END not final");
                return;
            }
            seen_end = true;
            pos += 2u;
        } else {
            pos += 2u;
        }
    }

    if (!seen_prologue || !seen_intr_gate || axife_seen != 0xFu || !seen_full_swreg_bank ||
        !seen_dec_e || !seen_stall || status_rreg_mask != 0x3Fu || !seen_clrint ||
        !seen_epilogue || !seen_end) {
        mock_set_audit_fail(m, -EBADMSG, "missing required VCMD v1.5.0 framing/AXIFE/766-swreg/STALL/status/CLRINT/END");
        return;
    }

    /* Audit core VC9000D hw_build_id=0x1fde H.264 H10P + PP0 registers. */
    {
        const uint32_t *r = m->last_swreg;
        uint32_t dec_mode = r[3] >> 27;
        uint32_t mb_w8 = (r[4] >> 19) & 0x1FFFu;
        uint32_t mb_h8 = (r[4] >> 6) & 0x1FFFu;
        uint32_t mb_w4 = (r[20] >> 16) & 0x0FFFu;
        uint32_t mb_h4 = r[20] & 0x0FFFu;
        uint32_t out_w = (r[395] >> 16) & 0xFFFFu;
        uint32_t out_h = r[395] & 0xFFFFu;
        uint32_t ystride = (r[391] >> 16) & 0xFFFFu;
        uint32_t cstride = r[391] & 0xFFFFu;
        uint32_t crop_w_div2 = (r[393] >> 16) & 0xFFFFu;
        uint32_t crop_h_div2 = r[393] & 0xFFFFu;
        uint32_t crop2_w_div2 = (r[415] >> 16) & 0xFFFFu;
        uint32_t crop2_h_div2 = r[415] & 0xFFFFu;
        uint64_t stream_iova = ((uint64_t)r[168] << 32) | r[169];
        uint64_t recon_y_iova = ((uint64_t)r[64] << 32) | r[65];
        uint64_t recon_c_iova = ((uint64_t)r[98] << 32) | r[99];
        uint64_t dmv_iova = ((uint64_t)r[132] << 32) | r[133];
        uint64_t diff_mv_iova = ((uint64_t)r[172] << 32) | r[173];
        uint64_t qtab_iova = ((uint64_t)r[174] << 32) | r[175];
        uint64_t strm_status_iova = ((uint64_t)r[176] << 32) | r[177];
        uint64_t qp_out_iova = ((uint64_t)r[268] << 32) | r[269];
        uint64_t pp0_y_iova = ((uint64_t)r[385] << 32) | r[386];
        uint64_t pp0_c_iova = ((uint64_t)r[387] << 32) | r[388];
        uint64_t pp0_b_iova = ((uint64_t)r[389] << 32) | r[390];
        uint64_t pp0_lanczos_iova = ((uint64_t)r[401] << 32) | r[402];
        uint32_t strm_len = r[6];
        uint32_t strm_buf_len = r[258];
        uint8_t *stream_ptr;
        uint8_t *recon_y_ptr;
        uint8_t *recon_c_ptr;
        uint8_t *dmv_ptr;
        uint8_t *diff_mv_ptr;
        uint8_t *strm_status_ptr;
        uint8_t *qp_out_ptr;
        uint8_t *pp0_y_ptr;
        uint8_t *pp0_c_ptr;
        uint8_t *pp0_lanczos_ptr;
        size_t coded_w;
        size_t coded_h;
        size_t mb_w;
        size_t mb_h;
        size_t recon_stride;

        uint8_t *qtab_ptr;
        bool is_idr = ((r[8] & (1u << 16)) != 0u);
        bool cabac_e = ((r[7] & (1u << 31)) != 0u);
        bool trans8x8_e = ((r[8] & (1u << 28)) != 0u);
        bool scaling_e = ((r[5] & (1u << 24)) != 0u);
        bool weight_pred_e = ((r[7] & (1u << 28)) != 0u);
        uint32_t weight_bipr = (r[7] >> 26) & 3u;
        bool adv_required = cabac_e || trans8x8_e || scaling_e || weight_pred_e || (weight_bipr != 0u);
        bool swreg3_ok = (r[3] == 0x7808010Cu) || (r[3] == 0x7808130Cu) || (r[3] == 0x7808030Cu);
        uint8_t p_list0[16];
        uint8_t b_list0[16];
        uint8_t b_list1[16];
        uint32_t valid_ref_cnt = 0u;

        if (dec_mode != XRING_VPU_DEC_MODE_H264_H10P) {
            mock_set_audit_fail(m, -EINVAL, "swreg[3] DEC_MODE != 15 (H264_H10P)");
            return;
        }
        vregs++;
        if (r[2] != 0x00003480u || r[49] != 0x007FB050u || r[55] != 0x00000001u ||
            r[58] != 0x00006210u || r[60] != 0u || r[259] != 0u ||
            r[265] != 0x04010000u || r[266] != 0u || r[275] != 0x84FFFFC0u ||
            r[297] != 0x00406000u || r[317] != 0x00001812u ||
            r[318] != 0x85000000u || r[319] != 0x85000000u) {
            mock_set_audit_fail(m, -EINVAL, "common VC9000D 0x1fde config registers mismatch");
            return;
        }
        vregs += 13u;

        {
            uint32_t max_ref_reg = r[4] & 0x1Fu;
            uint32_t fnum_len = (r[7] >> 16) & 0x1Fu;
            uint32_t fnum_val = r[7] & 0xFFFFu;
            if (!swreg3_ok ||
                (adv_required && (r[3] & (1u << 9)) == 0u) ||
                (is_idr && r[3] == 0x7808030Cu) || /* IDR is always a reference frame */
                max_ref_reg > XRING_VPU_H264_MAX_DPB_SLOTS ||
                fnum_len < 4u || fnum_len > 16u ||
                fnum_val >= (1u << fnum_len) ||
                (is_idr && fnum_val != 0u) ||
                (r[7] & (1u << 30)) != 0u ||       /* Monochrome unsupported (4:2:0 only) */
                weight_bipr > 2u ||
                (r[5] & 1u) != 0u ||               /* Interlaced unsupported */
                (r[8] & 0xFFFFu) != 0u ||          /* H10P bit_depth_minus8[7:4]=0; no idr_pic_id in swreg[8] */
                (r[12] & 0xFFFFu) != 0x7000u ||    /* H10P MIN_CB_SIZE=3 [15:13] & MAX_CB_SIZE=4 [12:10] */
                (!is_idr && (r[12] >> 16) != 0u) ||
                (r[13] & (1u << 31)) == 0u ||      /* START_CODE_E must be 1 */
                (r[38] & 0xFFFFu) != 0u || (r[39] & 0xFFFFu) != 0u ||
                (r[38] & ~r[39]) != 0u ||
                (is_idr && (r[38] != 0u || r[39] != 0u)) ||
                r[170] != 0u || r[171] != 0u ||    /* RLC MB_CTRL_BASE must be 0 in VLC mode */
                r[267] != 0u) {
                mock_set_audit_fail(m, -EINVAL, "H.264 H10P core control/profile/RFC/ref-bitmap flags mismatch");
                return;
            }
        }
        /* RFC output + all 16 reference RFC table pairs swreg[189..256] must stay zero on 0x1fde. */
        {
            uint32_t idx;
            for (idx = 189u; idx <= 256u; idx++) {
                if (r[idx] != 0u) {
                    mock_set_audit_fail(m, -EINVAL, "non-zero RFC table register on RFC-disabled 0x1fde");
                    return;
                }
            }
        }
        vregs += 12u;

        /* Verify swreg[30..37] (REFER*_NBR) unused slots are zero (all zero on IDR). */
        {
            uint32_t k;
            for (k = 0u; k < 16u; k++) {
                bool valid = ((r[39] & (1u << (31u - k))) != 0u);
                uint32_t nbr = (r[30u + (k >> 1)] >> ((k & 1u) * 16u)) & 0xFFFFu;
                if (valid)
                    valid_ref_cnt++;
                else if (nbr != 0u) {
                    mock_set_audit_fail(m, -EINVAL, "non-zero swreg[30..37] REFER_NBR on unused DPB slot");
                    return;
                }
            }
        }
        if (!is_idr)
            vregs += 8u;

        /* Decode and verify swreg[10,11,14..19,47] (identity on IDR; valid permutation on non-IDR). */
        {
            uint32_t k;
            if (is_idr) {
                uint32_t exp10 = 0u, exp11 = 0u, exp47 = 0u;
                uint32_t exp14[6] = { 0u, 0u, 0u, 0u, 0u, 0u };
                for (k = 0u; k < 16u; k++) {
                    exp14[k / 3u] |= ((k | (k << 5)) << ((k % 3u) * 10u));
                    if (k < 4u)
                        exp47 |= (k << (10u + k * 5u));
                    else if (k < 10u)
                        exp10 |= (k << ((k - 4u) * 5u));
                    else
                        exp11 |= (k << ((k - 10u) * 5u));
                    p_list0[k] = (uint8_t)k;
                    b_list0[k] = (uint8_t)k;
                    b_list1[k] = (uint8_t)k;
                }
                if (r[10] != exp10 || r[11] != exp11 || r[47] != exp47 ||
                    r[14] != exp14[0] || r[15] != exp14[1] || r[16] != exp14[2] ||
                    r[17] != exp14[3] || r[18] != exp14[4] || r[19] != exp14[5]) {
                    mock_set_audit_fail(m, -EINVAL, "H264InitRefPicList identity registers mismatch");
                    return;
                }
            } else {
                if ((r[10] & 0xC0000000u) != 0u || (r[11] & 0xC0000000u) != 0u ||
                    (r[14] & 0xC0000000u) != 0u || (r[15] & 0xC0000000u) != 0u ||
                    (r[16] & 0xC0000000u) != 0u || (r[17] & 0xC0000000u) != 0u ||
                    (r[18] & 0xC0000000u) != 0u ||
                    (r[47] & 0xC00003FFu) != 0u || (r[19] & 0xFFFFFC00u) != 0u) {
                    mock_set_audit_fail(m, -EINVAL, "non-zero reserved bits in RefPicList registers");
                    return;
                }
                for (k = 0u; k < 16u; k++) {
                    uint32_t pair = (r[14u + (k / 3u)] >> ((k % 3u) * 10u)) & 0x3FFu;
                    b_list0[k] = (uint8_t)(pair & 0x1Fu);
                    b_list1[k] = (uint8_t)((pair >> 5) & 0x1Fu);
                    if (k < 4u)
                        p_list0[k] = (uint8_t)((r[47] >> (10u + k * 5u)) & 0x1Fu);
                    else if (k < 10u)
                        p_list0[k] = (uint8_t)((r[10] >> ((k - 4u) * 5u)) & 0x1Fu);
                    else
                        p_list0[k] = (uint8_t)((r[11] >> ((k - 10u) * 5u)) & 0x1Fu);
                }
                if (!is_perm_0_15(p_list0) || !is_perm_0_15(b_list0) || !is_perm_0_15(b_list1)) {
                    mock_set_audit_fail(m, -EINVAL, "non-IDR RefPicList registers not a permutation of 0..15");
                    return;
                }
                for (k = 0u; k < 16u; k++) {
                    bool vp = ((r[39] & (1u << (31u - p_list0[k]))) != 0u);
                    bool vb0 = ((r[39] & (1u << (31u - b_list0[k]))) != 0u);
                    bool vb1 = ((r[39] & (1u << (31u - b_list1[k]))) != 0u);
                    if ((k < valid_ref_cnt) ? (!vp || !vb0 || !vb1) : (vp || vb0 || vb1)) {
                        mock_set_audit_fail(m, -EINVAL, "non-IDR RefPicList ordering violates REFER_VALID_E");
                        return;
                    }
                }
                vregs++;
            }
        }
        vregs += 9u;

        if (mb_w8 == 0u || mb_h8 == 0u || (mb_w8 & 1u) != 0u || (mb_h8 & 1u) != 0u ||
            mb_w4 != mb_w8 * 2u || mb_h4 != mb_h8 * 2u) {
            mock_set_audit_fail(m, -EINVAL, "swreg[4] vs swreg[20] macroblock dimensions mismatch");
            return;
        }
        mb_w = (size_t)(mb_w8 >> 1);
        mb_h = (size_t)(mb_h8 >> 1);
        coded_w = mb_w * 16u;
        coded_h = mb_h * 16u;
        recon_stride = (size_t)(r[314] & 0xFFFFu);
        if ((r[314] >> 16) != (r[314] & 0xFFFFu) ||
            recon_stride < coded_w * 4u || (recon_stride & 127u) != 0u) {
            mock_set_audit_fail(m, -EINVAL, "swreg[314] recon tiled byte stride mismatch");
            return;
        }
        vregs += 3u;

        {
            uint32_t crop_x_div2 = (r[392] >> 16) & 0x1FFFu;
            uint32_t crop_y_div2 = r[392] & 0x1FFFu;
            uint32_t idx;

            if (r[353] != ((1u << 27) | 0x01u) || r[384] != 0x080C0004u ||
                (r[392] & 0xE000E000u) != 0u ||
                (size_t)crop_x_div2 * 2u + out_w > coded_w ||
                (size_t)crop_y_div2 * 2u + out_h > coded_h ||
                r[394] != 0x00000101u || r[396] != 0u ||
                r[397] != (1u << 24) || r[398] != (1u << 24) ||
                r[399] != 0u || r[400] != 0u || r[412] != 0u || r[414] != 0u ||
                out_w < XRING_VPU_H264_MIN_DIM || out_h < XRING_VPU_H264_MIN_DIM ||
                out_w > coded_w || out_h > coded_h ||
                crop_w_div2 != (out_w >> 1) || crop_h_div2 != (out_h >> 1) ||
                crop2_w_div2 != (out_w >> 1) || crop2_h_div2 != (out_h >> 1) ||
                ystride < out_w || cstride < out_w || (ystride & 15u) != 0u || (cstride & 15u) != 0u) {
                mock_set_audit_fail(m, -EINVAL, "PP0 1:1 8-bit NV12 register bank mismatch");
                return;
            }
            for (idx = 362u; idx <= 365u; idx++) {
                if (r[idx] != 0u) {
                    mock_set_audit_fail(m, -EINVAL, "non-zero PP Lanczos column buffer register");
                    return;
                }
            }
            for (idx = 403u; idx <= 410u; idx++) {
                if (r[idx] != 0u) {
                    mock_set_audit_fail(m, -EINVAL, "non-zero PP0 unused Lanczos scale register");
                    return;
                }
            }
        }
        vregs += 17u;

        /* Verify stale PP1/PP2/PP3 & FBC/Lanczos bank swreg[416..767] is zeroed. */
        {
            uint32_t idx;
            for (idx = 416u; idx < XRING_VPU_H264_SWREG_COUNT; idx++) {
                if (r[idx] != 0u) {
                    mock_set_audit_fail(m, -EINVAL, "non-zero stale register in swreg[416..767]");
                    return;
                }
            }
        }
        vregs++;

        /* Enforce non-zero SMMU IOVAs on EVERY active VC9000D/PP0 pointer pair (-EFAULT first). */
        if (stream_iova == 0u || recon_y_iova == 0u || recon_c_iova == 0u ||
            dmv_iova == 0u || diff_mv_iova == 0u || qtab_iova == 0u ||
            strm_status_iova == 0u || qp_out_iova == 0u ||
            pp0_y_iova == 0u || pp0_c_iova == 0u || pp0_b_iova == 0u ||
            pp0_lanczos_iova == 0u) {
            mock_set_audit_fail(m, -EFAULT, "forbidden IOVA=0x0 on active VC9000D/PP0 DMA register pair");
            return;
        }
        if (pp0_b_iova != pp0_c_iova) {
            mock_set_audit_fail(m, -EINVAL, "PP0 plane-3 fallback IOVA != pp0_c_iova");
            return;
        }

        /* Verify all 16 reference Y/C/DMV pairs are non-zero (-EFAULT), mapped & non-aliasing. */
        {
            size_t ry_span = recon_stride * (coded_h / 4u);
            size_t rc_span = recon_stride * (coded_h / 8u);
            size_t dmv_span = (mb_w * mb_h + 32u) * 80u;
            uint64_t exp_fb_y = recon_y_iova;
            uint64_t exp_fb_c = recon_c_iova;
            uint64_t exp_fb_d = dmv_iova;
            uint32_t k;

            if (!is_idr && valid_ref_cnt > 0u) {
                uint32_t fslot = p_list0[0];
                exp_fb_y = (((uint64_t)r[66u + fslot * 2u] << 32) | r[67u + fslot * 2u]) & ~UINT64_C(1);
                exp_fb_c = (((uint64_t)r[100u + fslot * 2u] << 32) | r[101u + fslot * 2u]) & ~UINT64_C(1);
                exp_fb_d = ((uint64_t)r[134u + fslot * 2u] << 32) | r[135u + fslot * 2u];
            }

            for (k = 0u; k < 16u; k++) {
                bool valid = ((r[39] & (1u << (31u - k))) != 0u);
                uint64_t ry = ((uint64_t)r[66u + k * 2u] << 32) | r[67u + k * 2u];
                uint64_t rc_io = ((uint64_t)r[100u + k * 2u] << 32) | r[101u + k * 2u];
                uint64_t rd = ((uint64_t)r[134u + k * 2u] << 32) | r[135u + k * 2u];
                uint64_t ry_b;
                uint64_t rc_b;
                if (ry == 0u || rc_io == 0u || rd == 0u) {
                    mock_set_audit_fail(m, -EFAULT, "forbidden IOVA=0x0 on reference register pair");
                    return;
                }
                if ((ry & UINT64_C(2)) != 0u || (rc_io & UINT64_C(2)) != 0u) {
                    mock_set_audit_fail(m, -EINVAL, "unexpected field bit on progressive reference IOVA");
                    return;
                }
                if (is_idr || !valid) {
                    if (ry != exp_fb_y || rc_io != exp_fb_c || rd != exp_fb_d) {
                        mock_set_audit_fail(m, -EINVAL, "fallback reference IOVA slot mismatch");
                        return;
                    }
                } else {
                    const uint64_t cur_starts[11] = {
                        stream_iova, recon_y_iova, recon_c_iova, dmv_iova,
                        qtab_iova, diff_mv_iova, strm_status_iova, qp_out_iova,
                        pp0_y_iova, pp0_c_iova, pp0_lanczos_iova
                    };
                    const uint64_t cur_lens[11] = {
                        strm_buf_len, ry_span, rc_span, dmv_span,
                        XRING_VPU_H264_QTABLE_MIN_BYTES, mb_w * mb_h * 64u,
                        (mb_w * mb_h * 8u > 64u) ? (mb_w * mb_h * 8u) : 64u,
                        ((mb_w + 63u) & ~(size_t)63u) * mb_h,
                        (size_t)ystride * out_h, (size_t)cstride * (out_h / 2u),
                        XRING_VPU_H264_PP0_LANCZOS_MIN_BYTES
                    };
                    size_t bi;
                    ry_b = ry & ~UINT64_C(1);
                    rc_b = rc_io & ~UINT64_C(1);
                    if (iova_ranges_overlap(ry_b, ry_span, rc_b, rc_span)) {
                        mock_set_audit_fail(m, -EINVAL, "active reference Y/C overlap");
                        return;
                    }
                    for (bi = 0u; bi < 11u; bi++) {
                        if (iova_ranges_overlap(ry_b, ry_span, cur_starts[bi], cur_lens[bi]) ||
                            iova_ranges_overlap(rc_b, rc_span, cur_starts[bi], cur_lens[bi]) ||
                            iova_ranges_overlap(rd, dmv_span, cur_starts[bi], cur_lens[bi])) {
                            mock_set_audit_fail(m, -EINVAL, "active reference slot aliases current output or aux buffer");
                            return;
                        }
                    }
                    if (!mock_resolve_iova_locked(m, ry_b, ry_span) ||
                        !mock_resolve_iova_locked(m, rc_b, rc_span) ||
                        !mock_resolve_iova_locked(m, rd, dmv_span)) {
                        mock_set_audit_fail(m, -EFAULT, "active reference DMA-BUF IOVA out of mapped bounds");
                        return;
                    }
                }
            }
            if (!is_idr)
                vregs++;
        }
        vregs += 3u;

        if (strm_len < 6u || strm_len > strm_buf_len) {
            mock_set_audit_fail(m, -EINVAL, "invalid stream length vs buffer length");
            return;
        }
        stream_ptr = mock_resolve_iova_locked(m, stream_iova, strm_buf_len);
        recon_y_ptr = mock_resolve_iova_locked(m, recon_y_iova, recon_stride * (coded_h / 4u));
        recon_c_ptr = mock_resolve_iova_locked(m, recon_c_iova, recon_stride * (coded_h / 8u));
        dmv_ptr = mock_resolve_iova_locked(m, dmv_iova, (mb_w * mb_h + 32u) * 80u);
        diff_mv_ptr = mock_resolve_iova_locked(m, diff_mv_iova, mb_w * mb_h * 64u);
        strm_status_ptr = mock_resolve_iova_locked(m, strm_status_iova,
                                                   (mb_w * mb_h * 8u > 64u) ? (mb_w * mb_h * 8u) : 64u);
        qp_out_ptr = mock_resolve_iova_locked(m, qp_out_iova, ((mb_w + 63u) & ~(size_t)63u) * mb_h);
        qtab_ptr = mock_resolve_iova_locked(m, qtab_iova, XRING_VPU_H264_QTABLE_MIN_BYTES);
        pp0_y_ptr = mock_resolve_iova_locked(m, pp0_y_iova, (size_t)ystride * out_h);
        pp0_c_ptr = mock_resolve_iova_locked(m, pp0_c_iova, (size_t)cstride * (out_h / 2u));
        pp0_lanczos_ptr = mock_resolve_iova_locked(m, pp0_lanczos_iova,
                                                   XRING_VPU_H264_PP0_LANCZOS_MIN_BYTES);
        if (!stream_ptr || !recon_y_ptr || !recon_c_ptr || !dmv_ptr ||
            !diff_mv_ptr || !strm_status_ptr || !qp_out_ptr || !qtab_ptr ||
            !pp0_y_ptr || !pp0_c_ptr || !pp0_lanczos_ptr) {
            mock_set_audit_fail(m, -EFAULT, "DMA-BUF IOVA out of mapped bounds");
            return;
        }
        vregs += 22u;

        /* Audit QTABLE progressive poc[33]==0, CABAC 3680B init table, and 224B scaling lists. */
        {
            const uint8_t *poc33 = qtab_ptr + XRING_VPU_H264_QTABLE_POC_OFF + (33u * 4u);
            if (poc33[0] != 0u || poc33[1] != 0u || poc33[2] != 0u || poc33[3] != 0u) {
                mock_set_audit_fail(m, -EINVAL, "QTABLE+0xEE4 progressive poc[33] must be zero");
                return;
            }
            {
                size_t pi_pad;
                const uint8_t *pad8 = qtab_ptr + XRING_VPU_H264_QTABLE_POC_OFF + (34u * 4u);
                for (pi_pad = 0u; pi_pad < 8u; pi_pad++) {
                    if (pad8[pi_pad] != 0u) {
                        mock_set_audit_fail(m, -EINVAL, "QTABLE+0xEE8..0xEEF alignment gap must be zero");
                        return;
                    }
                }
            }
            if (cabac_e) {
                uint8_t exp_cabac[XRING_VPU_H264_QTABLE_CABAC_BYTES];
                if (xring_vpu_h264_fill_cabac_table(exp_cabac, sizeof(exp_cabac)) != 0 ||
                    memcmp(qtab_ptr, exp_cabac, sizeof(exp_cabac)) != 0) {
                    mock_set_audit_fail(m, -EINVAL, "QTABLE+0x000 CABAC init table mismatch");
                    return;
                }
                vregs += 2u;
            } else {
                size_t ci;
                for (ci = 0u; ci < XRING_VPU_H264_QTABLE_CABAC_BYTES; ci++) {
                    if (qtab_ptr[ci] != 0u) {
                        mock_set_audit_fail(m, -EINVAL, "QTABLE+0x000 non-zero while CABAC_E==0");
                        return;
                    }
                }
            }
            if (scaling_e) {
                size_t si;
                const uint8_t *sl = qtab_ptr + XRING_VPU_H264_QTABLE_SL_OFF;
                for (si = 0u; si < XRING_VPU_H264_QTABLE_SL_BYTES; si++) {
                    if (sl[si] == 0u) {
                        mock_set_audit_fail(m, -EINVAL, "QTABLE+0xEF0 scaling list contains zero byte");
                        return;
                    }
                }
                vregs++;
            } else {
                size_t si;
                const uint8_t *sl = qtab_ptr + XRING_VPU_H264_QTABLE_SL_OFF;
                for (si = 0u; si < XRING_VPU_H264_QTABLE_SL_BYTES; si++) {
                    if (sl[si] != 0u) {
                        mock_set_audit_fail(m, -EINVAL, "QTABLE+0xEF0 non-zero while SCALING_LIST_E==0");
                        return;
                    }
                }
            }
            if (trans8x8_e)
                vregs++;
            if (weight_pred_e)
                vregs++;
        }

        /* Verify stream start_bit alignment & Annex-B VCL slice start code (type 5 or 1). */
        {
            uint32_t start_bit = (r[5] >> 25) & 0x7Fu;
            uint32_t off;
            uint8_t expect_nal = is_idr ? 5u : 1u;
            bool ok_nal = false;
            if (start_bit > 120u || (start_bit & 7u) != 0u) {
                mock_set_audit_fail(m, -EINVAL, "swreg[5] stream_start_bit misaligned or > 120");
                return;
            }
            off = start_bit >> 3;
            if (off + 5u <= strm_len) {
                if (stream_ptr[off] == 0x00u && stream_ptr[off + 1u] == 0x00u &&
                    stream_ptr[off + 2u] == 0x01u && (stream_ptr[off + 3u] & 0x1Fu) == expect_nal)
                    ok_nal = true;
                else if (stream_ptr[off] == 0x00u && stream_ptr[off + 1u] == 0x00u &&
                         stream_ptr[off + 2u] == 0x00u && stream_ptr[off + 3u] == 0x01u &&
                         (stream_ptr[off + 4u] & 0x1Fu) == expect_nal)
                    ok_nal = true;
            }
            if (!ok_nal) {
                mock_set_audit_fail(m, -EBADMSG, "stream DMA-BUF missing expected Annex-B VCL start code");
                return;
            }
        }

        /* Synthesize deterministic mock NV12 output & touch recon/dmv buffers under ASan. */
        {
            uint32_t y, x;
            uint32_t seed = 0x5Au ^ (r[7] & 0xFFFFu) ^ (r[39] >> 16);
            for (y = 0u; y < strm_len && y < 64u; y++)
                seed = (seed * 33u) ^ stream_ptr[y];
            for (y = 0u; y < out_h; y++) {
                for (x = 0u; x < out_w; x++) {
                    uint32_t bar = (x * 7u) / out_w;
                    uint8_t luma = (uint8_t)(235u - bar * 30u);
                    if (y >= (out_h * 3u) / 4u)
                        luma = (uint8_t)(16u + ((x + y + seed) & 0x7Fu));
                    pp0_y_ptr[(size_t)y * ystride + x] = luma;
                }
            }
            for (y = 0u; y < out_h / 2u; y++) {
                for (x = 0u; x < out_w; x += 2u) {
                    uint32_t bar = (x * 7u) / out_w;
                    uint8_t cb = (uint8_t)(128u + ((bar & 1u) ? 24u : 0u) - ((bar & 2u) ? 24u : 0u));
                    uint8_t cr = (uint8_t)(128u + ((bar & 2u) ? 28u : 0u) - ((bar & 4u) ? 28u : 0u));
                    pp0_c_ptr[(size_t)y * cstride + x] = cb;
                    pp0_c_ptr[(size_t)y * cstride + x + 1u] = cr;
                }
            }
            recon_y_ptr[0] = (uint8_t)(0x80u ^ (seed & 0x3Fu));
            recon_c_ptr[0] = 0x80u;
            dmv_ptr[0] = (r[3] & (1u << 12)) ? (uint8_t)(seed & 0xFFu) : 0x00u;
            diff_mv_ptr[0] = 0x00u;
            strm_status_ptr[0] = 0x00u;
            qp_out_ptr[0] = 0x00u;
            {
                size_t li;
                for (li = 0u; li < XRING_VPU_H264_PP0_LANCZOS_MIN_BYTES; li++) {
                    if (pp0_lanczos_ptr[li] != 0u) {
                        mock_set_audit_fail(m, -EINVAL, "PP0 1:1 bypass lanczos table must be zeroed");
                        return;
                    }
                }
            }
        }

        /* Populate simulated hardware STATUS pool readback words. */
        {
            uint64_t end_iova = stream_iova + strm_len;
            m->status_words[0] = m->vcd_hw_id;
            m->status_words[1] = m->override_status_swreg1
                                     ? m->inject_status_swreg1
                                     : (XRING_VPU_SWREG1_DEC_IRQ | XRING_VPU_SWREG1_DEC_RDY_INT);
            m->status_words[2] = 0u;
            m->status_words[3] = 0u;
            m->status_words[4] = (uint32_t)(end_iova >> 32);
            m->status_words[5] = (uint32_t)(end_iova & 0xFFFFFFFFu);
            m->status_words[6] = 0u;
            m->status_words[7] = 42000u;
        }
    }

    m->audit_passed = true;
    m->audit_errno = 0;
    m->verified_regs = vregs;
    snprintf(m->audit_msg, sizeof(m->audit_msg), "ok (verified %u VC9000D/PP0 fields)", vregs);
}

static int mock_dev_open(void *user_ctx, const char *path)
{
    (void)user_ctx;
    (void)path;
    return 100;
}

static int mock_dev_close(void *user_ctx, int fd)
{
    struct xring_vpu_h264_mock_vdec *m = (struct xring_vpu_h264_mock_vdec *)user_ctx;

    (void)fd;
    if (!m || !m->lock_init)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    m->has_reserved = false;
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int mock_dev_read_regbuf(void *user_ctx, int fd, uint32_t off, uint32_t *out_word)
{
    struct xring_vpu_h264_mock_vdec *m = (struct xring_vpu_h264_mock_vdec *)user_ctx;

    (void)fd;
    if (!m || !m->lock_init || !out_word)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    if (off == XRING_VPU_VDEC_MAIN_OFF + XRING_VPU_HW_BUILD_ID_OFF)
        *out_word = m->hw_build_id;
    else if (off == XRING_VPU_VDEC_MAIN_OFF)
        *out_word = m->vcd_hw_id;
    else
        *out_word = 0u;
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int mock_dev_write_cmdbuf(void *user_ctx, int fd, uint16_t cmdbuf_id,
                                 const uint32_t *words, size_t word_count)
{
    struct xring_vpu_h264_mock_vdec *m = (struct xring_vpu_h264_mock_vdec *)user_ctx;

    (void)fd;
    if (!m || !m->lock_init || !words || word_count == 0u ||
        word_count > sizeof(m->last_cmdbuf) / sizeof(m->last_cmdbuf[0]))
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    if (!m->has_reserved || cmdbuf_id != m->reserved_id) {
        pthread_mutex_unlock(&m->lock);
        return -EINVAL;
    }
    memset(m->last_cmdbuf, 0, sizeof(m->last_cmdbuf));
    memcpy(m->last_cmdbuf, words, word_count * sizeof(uint32_t));
    m->last_cmdbuf_words = word_count;
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int mock_dev_ioctl(void *user_ctx, int fd, uint32_t req, void *arg)
{
    struct xring_vpu_h264_mock_vdec *m = (struct xring_vpu_h264_mock_vdec *)user_ctx;
    int rc = 0;

    (void)fd;
    if (!m || !m->lock_init)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);

    if (req == XRING_VPU_IOC_GET_CMDBUF_PARAM) {
        struct xring_vpu_cmdbuf_mem_param *mp = (struct xring_vpu_cmdbuf_mem_param *)arg;
        memset(mp, 0, sizeof(*mp));
        mp->phy_cmdbuf_addr = UINT64_C(0x100000000);
        mp->cmdbuf_total_size = XRING_VPU_VDEC_CMDBUF_POOL_SIZE;
        mp->cmdbuf_unit_size = XRING_VPU_VDEC_SLOT_BYTES;
        mp->phy_status_cmdbuf_addr = m->status_pool_base_iova;
        mp->status_cmdbuf_total_size = XRING_VPU_VDEC_STATUS_POOL_SIZE;
        mp->status_cmdbuf_unit_size = XRING_VPU_VDEC_SLOT_BYTES;
        mp->phy_vcmd_regbuf_addr = m->status_pool_base_iova + XRING_VPU_VDEC_STATUS_POOL_SIZE;
        mp->vcmd_regbuf_total_size = XRING_VPU_VDEC_REGBUF_POOL_SIZE;
        mp->vcmd_regbuf_unit_size = 4096u;
        mp->base_ddr_addr = 0u;
    } else if (req == XRING_VPU_IOC_GET_VCMD_PARAM) {
        struct xring_vpu_vcmd_config_param *cp = (struct xring_vpu_vcmd_config_param *)arg;
        cp->vcmd_core_num = 1u;
        cp->submodule_main_addr = XRING_VPU_VDEC_MAIN_OFF;
        cp->submodule_dec400_addr = XRING_VPU_SUBMOD_NONE;
        cp->submodule_mmu_addr = XRING_VPU_SUBMOD_NONE;
        cp->submodule_mmu_write_addr = XRING_VPU_SUBMOD_NONE;
        cp->submodule_axife_addr = XRING_VPU_VDEC_AXIFE_OFF;
        cp->vcmd_hw_version_id = XRING_VPU_VCMD_HW_VER_1_5_0;
    } else if (req == XRING_VPU_IOC_RESERVE_CMDBUF) {
        struct xring_vpu_vcmd_exchange_param *ex = (struct xring_vpu_vcmd_exchange_param *)arg;
        ex->cmdbuf_id = m->next_cmdbuf_id;
        m->reserved_id = ex->cmdbuf_id;
        m->has_reserved = true;
        m->next_cmdbuf_id = (uint16_t)((m->next_cmdbuf_id + 1u) % XRING_VPU_VDEC_SLOT_COUNT);
        m->reserve_count++;
    } else if (req == XRING_VPU_IOC_LINK_RUN_CMDBUF) {
        struct xring_vpu_vcmd_exchange_param *ex = (struct xring_vpu_vcmd_exchange_param *)arg;
        if (!m->has_reserved || ex->cmdbuf_id != m->reserved_id || ex->has_end_cmd != 1u) {
            rc = -EINVAL;
        } else {
            m->link_run_count++;
            mock_audit_and_execute_locked(m);
            if (!m->audit_passed)
                rc = m->audit_errno;
        }
    } else if (req == XRING_VPU_IOC_WAIT_CMDBUF) {
        struct xring_vpu_vcmd_wait_cmdbuf *wt = (struct xring_vpu_vcmd_wait_cmdbuf *)arg;
        m->wait_count++;
        if (m->inject_wait_rc != 0) {
            rc = m->inject_wait_rc;
        } else {
            wt->id = m->reserved_id;
            wt->exe_status = m->inject_exe_status;
            if (m->inject_post_poison)
                m->hw_build_id = m->post_job_hw_build_id;
        }
    } else if (req == XRING_VPU_IOC_RELEASE_CMDBUF) {
        uint16_t *id = (uint16_t *)arg;
        if (m->has_reserved && *id == m->reserved_id) {
            m->has_reserved = false;
            m->release_count++;
        } else {
            rc = -EINVAL;
        }
    } else if (req == XRING_VPU_IOC_RELEASE_OWNER) {
        rc = 0;
    } else {
        rc = -ENOTTY;
    }

    pthread_mutex_unlock(&m->lock);
    return rc;
}

static int mock_read_status(void *status_ctx, int fd, uint16_t cmdbuf_id,
                            uint32_t status_inner_off, uint32_t *out_words,
                            size_t word_count)
{
    struct xring_vpu_h264_mock_vdec *m = (struct xring_vpu_h264_mock_vdec *)status_ctx;

    (void)fd;
    if (!m || !m->lock_init || !out_words || word_count == 0u ||
        word_count > XRING_VPU_VDEC_STATUS_WORDS)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    if (!m->has_reserved || cmdbuf_id != m->reserved_id ||
        status_inner_off != (XRING_VPU_VDEC_MAIN_OFF / 2u)) {
        pthread_mutex_unlock(&m->lock);
        return -EINVAL;
    }
    memcpy(out_words, m->status_words, word_count * sizeof(uint32_t));
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int mock_dmabuf_open_ctx(void *user_ctx, const char *heap_path,
                                const char *memmap_path, void **out_handle)
{
    (void)heap_path;
    (void)memmap_path;
    if (!user_ctx || !out_handle)
        return -EINVAL;
    *out_handle = user_ctx;
    return 0;
}

static void mock_dmabuf_close_ctx(void *user_ctx, void *handle)
{
    (void)user_ctx;
    (void)handle;
}

static int mock_dmabuf_alloc_and_map(void *user_ctx, void *handle, size_t size,
                                     uint32_t memmap_flag, struct xring_vpu_dmabuf *out_buf)
{
    struct xring_vpu_h264_mock_vdec *m = (struct xring_vpu_h264_mock_vdec *)user_ctx;
    size_t i;
    size_t stride;
    uint8_t *mem;

    (void)handle;
    if (!m || !m->lock_init || !out_buf || size == 0u || size > H264_MAX_DMABUF_BYTES)
        return -EINVAL;
    if (align_up_size(size, H264_PAGE_SIZE, &stride) != 0)
        return -EOVERFLOW;

    mem = (uint8_t *)calloc(1u, stride);
    if (!mem)
        return -ENOMEM;

    pthread_mutex_lock(&m->lock);
    for (i = 0u; i < XRING_VPU_H264_MOCK_MAX_BUFS; i++) {
        if (!m->bufs[i].in_use) {
            m->bufs[i].in_use = true;
            m->bufs[i].iova = m->next_iova;
            m->bufs[i].host_mem = mem;
            m->bufs[i].size = stride;
            m->bufs[i].memmap_flag = memmap_flag;
            /* Leave a 1-page guard gap between mock SMMU IOVAs. */
            m->next_iova += (uint64_t)stride + H264_PAGE_SIZE;
            m->alloc_count++;

            memset(out_buf, 0, sizeof(*out_buf));
            out_buf->dmabuf_fd = (int)(200u + i);
            out_buf->iova = m->bufs[i].iova;
            out_buf->cpu_va = mem;
            out_buf->size = stride;
            out_buf->mapped_iova = true;
            out_buf->memmap_flag = memmap_flag;
            pthread_mutex_unlock(&m->lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&m->lock);
    free(mem);
    return -ENOSPC;
}

static int mock_dmabuf_sync(void *user_ctx, void *handle,
                            struct xring_vpu_dmabuf *buf, uint64_t sync_flags)
{
    struct xring_vpu_h264_mock_vdec *m = (struct xring_vpu_h264_mock_vdec *)user_ctx;

    (void)handle;
    (void)sync_flags;
    if (!m || !m->lock_init || !buf || buf->dmabuf_fd < 200)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    m->sync_count++;
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static void mock_dmabuf_unmap_and_free(void *user_ctx, void *handle,
                                       struct xring_vpu_dmabuf *buf)
{
    struct xring_vpu_h264_mock_vdec *m = (struct xring_vpu_h264_mock_vdec *)user_ctx;
    size_t i;

    (void)handle;
    if (!m || !m->lock_init || !buf)
        return;
    pthread_mutex_lock(&m->lock);
    for (i = 0u; i < XRING_VPU_H264_MOCK_MAX_BUFS; i++) {
        if (m->bufs[i].in_use && m->bufs[i].iova == buf->iova &&
            m->bufs[i].host_mem == buf->cpu_va) {
            free(m->bufs[i].host_mem);
            memset(&m->bufs[i], 0, sizeof(m->bufs[i]));
            m->free_count++;
            break;
        }
    }
    pthread_mutex_unlock(&m->lock);
    memset(buf, 0, sizeof(*buf));
    buf->dmabuf_fd = -1;
}

XRING_VPU_API int xring_vpu_h264_mock_vdec_init(struct xring_vpu_h264_mock_vdec *m)
{
    if (!m)
        return -EINVAL;
    memset(m, 0, sizeof(*m));
    if (pthread_mutex_init(&m->lock, NULL) != 0)
        return -EIO;
    m->lock_init = true;
    m->next_cmdbuf_id = 3u; /* Non-zero starting slot exercises cmdbuf_id offset math. */
    m->next_iova = UINT64_C(0x180000000); /* > 4 GiB exercises 64-bit MSB/LSB splits. */
    m->status_pool_base_iova = UINT64_C(0x1000FE000);
    m->hw_build_id = XRING_VPU_HW_BUILD_ID_VC9000D;
    m->vcd_hw_id = 0x90011033u;
    m->inject_exe_status = XRING_VCMD_EXE_OK;
    return 0;
}

XRING_VPU_API void xring_vpu_h264_mock_vdec_destroy(struct xring_vpu_h264_mock_vdec *m)
{
    size_t i;

    if (!m || !m->lock_init)
        return;
    pthread_mutex_lock(&m->lock);
    for (i = 0u; i < XRING_VPU_H264_MOCK_MAX_BUFS; i++) {
        if (m->bufs[i].in_use && m->bufs[i].host_mem) {
            free(m->bufs[i].host_mem);
            memset(&m->bufs[i], 0, sizeof(m->bufs[i]));
        }
    }
    pthread_mutex_unlock(&m->lock);
    pthread_mutex_destroy(&m->lock);
    m->lock_init = false;
}

XRING_VPU_API void xring_vpu_h264_mock_vdec_get_ops(struct xring_vpu_h264_mock_vdec *m,
                                                    struct xring_vpu_dev_ops *out_dev_ops,
                                                    xring_vpu_read_status_fn *out_status_fn,
                                                    void **out_status_ctx,
                                                    struct xring_vpu_dmabuf_ops *out_dmabuf_ops)
{
    if (out_dev_ops) {
        memset(out_dev_ops, 0, sizeof(*out_dev_ops));
        out_dev_ops->open_fn = mock_dev_open;
        out_dev_ops->close_fn = mock_dev_close;
        out_dev_ops->ioctl_fn = mock_dev_ioctl;
        out_dev_ops->read_regbuf_fn = mock_dev_read_regbuf;
        out_dev_ops->write_cmdbuf_fn = mock_dev_write_cmdbuf;
        out_dev_ops->user_ctx = m;
    }
    if (out_status_fn)
        *out_status_fn = mock_read_status;
    if (out_status_ctx)
        *out_status_ctx = m;
    if (out_dmabuf_ops) {
        memset(out_dmabuf_ops, 0, sizeof(*out_dmabuf_ops));
        out_dmabuf_ops->open_ctx_fn = mock_dmabuf_open_ctx;
        out_dmabuf_ops->close_ctx_fn = mock_dmabuf_close_ctx;
        out_dmabuf_ops->alloc_and_map_fn = mock_dmabuf_alloc_and_map;
        out_dmabuf_ops->sync_fn = mock_dmabuf_sync;
        out_dmabuf_ops->unmap_and_free_fn = mock_dmabuf_unmap_and_free;
        out_dmabuf_ops->user_ctx = m;
    }
}

/* =========================================================================
 * Part 5: End-to-end single-frame H.264 Baseline IDR decode orchestrator
 * ========================================================================= */

struct idr_slot_build_ctx {
    const struct xring_vpu_h264_reg_image *regs;
    uint16_t                               axife_off;
    uint16_t                               main_off;
};

static int build_idr_for_slot(void *build_ctx, uint16_t cmdbuf_id,
                              uint64_t status_slot_iova, uint32_t *out_words,
                              size_t max_words, size_t *out_word_count)
{
    const struct idr_slot_build_ctx *ctx = (const struct idr_slot_build_ctx *)build_ctx;

    (void)cmdbuf_id;
    if (!ctx || !ctx->regs)
        return -EINVAL;
    return xring_vpu_h264_build_idr_vcmd(ctx->regs, ctx->axife_off, ctx->main_off,
                                         status_slot_iova, out_words, max_words,
                                         out_word_count);
}

static bool dmabuf_needs_cleanup(const struct xring_vpu_dmabuf *buf)
{
    return buf && (buf->cpu_va != NULL || buf->dmabuf_fd >= 0 || buf->mapped_iova);
}

static int stage_zero_dmabuf(const struct xring_vpu_dmabuf_ops *ops,
                             void *handle, struct xring_vpu_dmabuf *buf)
{
    int rc;

    rc = ops->sync_fn(ops->user_ctx, handle, buf,
                      XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_WRITE);
    if (rc != 0)
        return rc;
    memset(buf->cpu_va, 0, buf->size);
    return ops->sync_fn(ops->user_ctx, handle, buf,
                        XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
}

static int stage_aux_qtable(const struct xring_vpu_dmabuf_ops *ops,
                            void *handle, struct xring_vpu_dmabuf *buf_aux,
                            const struct xring_vpu_h264_sps *sps,
                            const struct xring_vpu_h264_pps *pps,
                            const int32_t poc_table[34])
{
    uint8_t *base;
    uint32_t i;
    int rc;

    if (!buf_aux || !buf_aux->cpu_va || buf_aux->size < XRING_VPU_H264_QTABLE_MIN_BYTES)
        return -EINVAL;

    rc = ops->sync_fn(ops->user_ctx, handle, buf_aux,
                      XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_WRITE);
    if (rc != 0)
        return rc;

    base = (uint8_t *)buf_aux->cpu_va;
    memset(base, 0, buf_aux->size);

    /* +0x000..+0xE5F: CABAC init table (filled when CABAC_E==1; zero preserves #245 CAVLC identity). */
    if (pps->entropy_coding_mode_flag != 0u) {
        rc = xring_vpu_h264_fill_cabac_table(base, XRING_VPU_H264_QTABLE_CABAC_BYTES);
        if (rc != 0) {
            (void)ops->sync_fn(ops->user_ctx, handle, buf_aux,
                               XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
            return rc;
        }
    }

    /* +0xE60..+0xEE7: 34 x int32_t little-endian POC table (32 ref fields + cur min POC + 0). */
    for (i = 0u; i < 34u; i++)
        write_le32(base + XRING_VPU_H264_QTABLE_POC_OFF + i * 4u, (uint32_t)poc_table[i]);

    /* +0xEF0..+0xFCF: 224 B scaling lists (6x4x4 + 2x8x8 raster bswap32) when enabled. */
    if (sps->seq_scaling_matrix_present_flag != 0u ||
        pps->pic_scaling_matrix_present_flag != 0u) {
        rc = xring_vpu_h264_fill_scaling_lists(sps, pps,
                                               base + XRING_VPU_H264_QTABLE_SL_OFF,
                                               XRING_VPU_H264_QTABLE_SL_BYTES);
        if (rc != 0) {
            (void)ops->sync_fn(ops->user_ctx, handle, buf_aux,
                               XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
            return rc;
        }
    }

    return ops->sync_fn(ops->user_ctx, handle, buf_aux,
                        XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
}

static void unpack_pp0_nv12(const uint8_t *pp0_base,
                            const struct xring_vpu_h264_buf_layout *lay,
                            uint32_t out_w, uint32_t out_h,
                            uint8_t *dst_nv12)
{
    const uint8_t *src_y = pp0_base;
    const uint8_t *src_c = pp0_base + lay->pp0_c_offset;
    uint8_t *dst_y = dst_nv12;
    uint8_t *dst_c = dst_nv12 + (size_t)out_w * (size_t)out_h;
    uint32_t row;

    for (row = 0u; row < out_h; row++) {
        memcpy(dst_y + (size_t)row * out_w,
               src_y + (size_t)row * lay->pp0_ystride,
               out_w);
    }
    for (row = 0u; row < out_h / 2u; row++) {
        memcpy(dst_c + (size_t)row * out_w,
               src_c + (size_t)row * lay->pp0_cstride,
               out_w);
    }
}

XRING_VPU_API int xring_vpu_h264_decode_idr_frame(const uint8_t *annexb,
                                                  size_t annexb_len,
                                                  const struct xring_vpu_h264_decode_opts *opts,
                                                  uint8_t **out_nv12,
                                                  size_t *out_nv12_len,
                                                  struct xring_vpu_h264_decode_result *out_res)
{
    struct xring_vpu_h264_decode_result res;
    struct xring_vpu_h264_hw_bufs hw_bufs;
    struct xring_vpu_h264_reg_image reg_img;
    struct xring_vpu_h264_dpb tmp_dpb;
    struct xring_vpu_session sess;
    struct xring_vpu_dev_ops dev_ops;
    struct xring_vpu_dmabuf_ops dmabuf_ops;
    struct xring_vpu_h264_mock_vdec local_mock;
    struct xring_vpu_dmabuf buf_stream;
    struct xring_vpu_dmabuf buf_recon;
    struct xring_vpu_dmabuf buf_dmv;
    struct xring_vpu_dmabuf buf_aux;
    struct xring_vpu_dmabuf buf_diff_mv;
    struct xring_vpu_dmabuf buf_strm_status;
    struct xring_vpu_dmabuf buf_qp_out;
    struct xring_vpu_dmabuf buf_pp0_lanczos;
    struct xring_vpu_dmabuf buf_pp0;
    int32_t poc_table[34];
    xring_vpu_read_status_fn status_fn = NULL;
    void *status_ctx = NULL;
    void *dmabuf_handle = NULL;
    uint8_t *nv12 = NULL;
    const char *vdec_path = "/dev/xring_vdec";
    const char *memmap_path = "/dev/xring_vpu_memmap";
    const char *heap_path = NULL;
    uint32_t stride_align = 16u;
    uint16_t priority = XRING_VCMD_PRIO_NORMAL;
    uint64_t freq_hz = 0u;
    uint64_t owner_tag = UINT64_C(0x4445433048323634);
    bool use_local_mock = false;
    bool sess_init = false;
    bool sess_open = false;
    int rc;

    if (!annexb || annexb_len == 0u || !out_nv12 || !out_nv12_len)
        return -EINVAL;
    *out_nv12 = NULL;
    *out_nv12_len = 0u;

    memset(&res, 0, sizeof(res));
    memset(&buf_stream, 0, sizeof(buf_stream));
    memset(&buf_recon, 0, sizeof(buf_recon));
    memset(&buf_dmv, 0, sizeof(buf_dmv));
    memset(&buf_aux, 0, sizeof(buf_aux));
    memset(&buf_diff_mv, 0, sizeof(buf_diff_mv));
    memset(&buf_strm_status, 0, sizeof(buf_strm_status));
    memset(&buf_qp_out, 0, sizeof(buf_qp_out));
    memset(&buf_pp0_lanczos, 0, sizeof(buf_pp0_lanczos));
    memset(&buf_pp0, 0, sizeof(buf_pp0));
    buf_stream.dmabuf_fd = -1;
    buf_recon.dmabuf_fd = -1;
    buf_dmv.dmabuf_fd = -1;
    buf_aux.dmabuf_fd = -1;
    buf_diff_mv.dmabuf_fd = -1;
    buf_strm_status.dmabuf_fd = -1;
    buf_qp_out.dmabuf_fd = -1;
    buf_pp0_lanczos.dmabuf_fd = -1;
    buf_pp0.dmabuf_fd = -1;

    if (opts) {
        if (opts->vdec_dev_path && opts->vdec_dev_path[0] != '\0')
            vdec_path = opts->vdec_dev_path;
        if (opts->memmap_dev_path && opts->memmap_dev_path[0] != '\0')
            memmap_path = opts->memmap_dev_path;
        if (opts->dma_heap_path && opts->dma_heap_path[0] != '\0')
            heap_path = opts->dma_heap_path;
        if (opts->pp0_stride_align != 0u)
            stride_align = opts->pp0_stride_align;
        priority = opts->priority;
        freq_hz = opts->frequency_hz;
        if (opts->owner_tag != 0u)
            owner_tag = opts->owner_tag;
    }

    /* 1. Parse and validate H.264 Baseline/Main/High (8-bit 4:2:0) IDR bitstream. */
    rc = xring_vpu_h264_parse_idr_frame(annexb, annexb_len, &res.frame);
    if (rc != 0)
        goto out;

    /* 2. Compute aligned hardware DMA-BUF sizes. */
    rc = xring_vpu_h264_calc_buf_layout(&res.frame, stride_align, &res.layout);
    if (rc != 0)
        goto out;

    /* 3. Resolve backend ops (injectable, built-in mock, or real POSIX). */
    if (opts && ((opts->dev_ops != NULL) != (opts->dmabuf_ops != NULL))) {
        rc = -EINVAL;
        goto out;
    }
    if (opts && opts->dev_ops && opts->dmabuf_ops) {
        if (!opts->dmabuf_ops->open_ctx_fn || !opts->dmabuf_ops->close_ctx_fn ||
            !opts->dmabuf_ops->alloc_and_map_fn || !opts->dmabuf_ops->sync_fn ||
            !opts->dmabuf_ops->unmap_and_free_fn) {
            rc = -EINVAL;
            goto out;
        }
        dev_ops = *opts->dev_ops;
        dmabuf_ops = *opts->dmabuf_ops;
        status_fn = opts->read_status_fn;
        status_ctx = opts->status_ctx;
        res.mock_used = opts->mock_mode;
    } else if (opts && opts->mock_mode) {
        rc = xring_vpu_h264_mock_vdec_init(&local_mock);
        if (rc != 0)
            goto out;
        use_local_mock = true;
        xring_vpu_h264_mock_vdec_get_ops(&local_mock, &dev_ops, &status_fn,
                                         &status_ctx, &dmabuf_ops);
        res.mock_used = true;
    } else {
        xring_vpu_posix_dev_ops(&dev_ops);
        xring_vpu_posix_dmabuf_ops(&dmabuf_ops);
        status_fn = NULL;
        status_ctx = NULL;
        res.mock_used = false;
    }

    /* 4. Open VDEC session (validates hw_build_id=0x1fde & VCMD v1.5.0). */
    rc = xring_vpu_session_init(&sess, &dev_ops, owner_tag);
    if (rc != 0)
        goto out;
    sess_init = true;

    rc = xring_vpu_session_open(&sess, vdec_path, XRING_VCMD_MOD_DECODER, &res.health);
    if (rc != 0)
        goto out;
    sess_open = true;

    /* 5. Open DMA-BUF heap + /dev/xring_vpu_memmap and allocate/map 9 buffers. */
    rc = dmabuf_ops.open_ctx_fn(dmabuf_ops.user_ctx, heap_path, memmap_path, &dmabuf_handle);
    if (rc != 0)
        goto out;

    rc = dmabuf_ops.alloc_and_map_fn(dmabuf_ops.user_ctx, dmabuf_handle,
                                     res.layout.stream_buf_bytes, XRING_VPU_MEMMAP_FLAG_DEC,
                                     &buf_stream);
    if (rc == 0)
        rc = dmabuf_ops.alloc_and_map_fn(dmabuf_ops.user_ctx, dmabuf_handle,
                                         res.layout.recon_total_bytes, XRING_VPU_MEMMAP_FLAG_DEC,
                                         &buf_recon);
    if (rc == 0)
        rc = dmabuf_ops.alloc_and_map_fn(dmabuf_ops.user_ctx, dmabuf_handle,
                                         res.layout.dmv_bytes, XRING_VPU_MEMMAP_FLAG_DEC,
                                         &buf_dmv);
    if (rc == 0)
        rc = dmabuf_ops.alloc_and_map_fn(dmabuf_ops.user_ctx, dmabuf_handle,
                                         res.layout.aux_total_bytes, XRING_VPU_MEMMAP_FLAG_DEC,
                                         &buf_aux);
    if (rc == 0)
        rc = dmabuf_ops.alloc_and_map_fn(dmabuf_ops.user_ctx, dmabuf_handle,
                                         res.layout.diff_mv_bytes, XRING_VPU_MEMMAP_FLAG_DEC,
                                         &buf_diff_mv);
    if (rc == 0)
        rc = dmabuf_ops.alloc_and_map_fn(dmabuf_ops.user_ctx, dmabuf_handle,
                                         res.layout.strm_status_bytes, XRING_VPU_MEMMAP_FLAG_DEC,
                                         &buf_strm_status);
    if (rc == 0)
        rc = dmabuf_ops.alloc_and_map_fn(dmabuf_ops.user_ctx, dmabuf_handle,
                                         res.layout.qp_out_bytes, XRING_VPU_MEMMAP_FLAG_DEC,
                                         &buf_qp_out);
    if (rc == 0)
        rc = dmabuf_ops.alloc_and_map_fn(dmabuf_ops.user_ctx, dmabuf_handle,
                                         res.layout.pp0_lanczos_bytes, XRING_VPU_MEMMAP_FLAG_DEC,
                                         &buf_pp0_lanczos);
    if (rc == 0)
        rc = dmabuf_ops.alloc_and_map_fn(dmabuf_ops.user_ctx, dmabuf_handle,
                                         res.layout.pp0_total_bytes, XRING_VPU_MEMMAP_FLAG_DEC,
                                         &buf_pp0);
    if (rc != 0)
        goto out;
    if (!buf_stream.cpu_va || buf_stream.size < res.layout.stream_buf_bytes ||
        !buf_recon.cpu_va || buf_recon.size < res.layout.recon_total_bytes ||
        !buf_dmv.cpu_va || buf_dmv.size < res.layout.dmv_bytes ||
        !buf_aux.cpu_va || buf_aux.size < res.layout.aux_total_bytes ||
        !buf_diff_mv.cpu_va || buf_diff_mv.size < res.layout.diff_mv_bytes ||
        !buf_strm_status.cpu_va || buf_strm_status.size < res.layout.strm_status_bytes ||
        !buf_qp_out.cpu_va || buf_qp_out.size < res.layout.qp_out_bytes ||
        !buf_pp0_lanczos.cpu_va || buf_pp0_lanczos.size < res.layout.pp0_lanczos_bytes ||
        !buf_pp0.cpu_va || buf_pp0.size < res.layout.pp0_total_bytes) {
        rc = -EIO;
        goto out;
    }

    /* 6. Stage IDR slice Annex-B bytes + zeroed guard/aux/output buffers. */
    rc = dmabuf_ops.sync_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_stream,
                            XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_WRITE);
    if (rc != 0)
        goto out;
    memset(buf_stream.cpu_va, 0, buf_stream.size);
    memcpy(buf_stream.cpu_va, annexb + res.frame.slice.nal_sc_offset,
           res.frame.slice.nal_total_len);
    rc = dmabuf_ops.sync_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_stream,
                            XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
    if (rc != 0)
        goto out;

    rc = stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &buf_recon);
    if (rc == 0)
        rc = stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &buf_dmv);
    if (rc == 0)
        rc = stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &buf_diff_mv);
    if (rc == 0)
        rc = stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &buf_strm_status);
    if (rc == 0)
        rc = stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &buf_qp_out);
    if (rc == 0)
        rc = stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &buf_pp0_lanczos);
    if (rc == 0)
        rc = stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &buf_pp0);
    if (rc != 0)
        goto out;

    (void)xring_vpu_h264_dpb_init(&tmp_dpb, res.frame.sps.max_num_ref_frames);
    rc = xring_vpu_h264_dpb_compute_poc(&tmp_dpb, &res.frame.sps, &res.frame.pps,
                                        &res.frame.slice);
    if (rc != 0)
        goto out;
    memset(poc_table, 0, sizeof(poc_table));
    poc_table[32] = res.frame.slice.pic_poc;
    poc_table[33] = 0;

    rc = stage_aux_qtable(&dmabuf_ops, dmabuf_handle, &buf_aux,
                          &res.frame.sps, &res.frame.pps, poc_table);
    if (rc != 0)
        goto out;

    /* 7. Build VC9000D register image for the mapped SMMU IOVAs. */
    memset(&hw_bufs, 0, sizeof(hw_bufs));
    hw_bufs.stream_iova = buf_stream.iova;
    hw_bufs.stream_buf_size = buf_stream.size;
    hw_bufs.stream_len_bytes = (uint32_t)res.frame.slice.nal_total_len;
    hw_bufs.stream_start_bit = 0u;
    hw_bufs.recon_y_iova = buf_recon.iova;
    hw_bufs.recon_c_iova = buf_recon.iova + res.layout.recon_c_offset;
    hw_bufs.recon_y_bytes = res.layout.recon_y_bytes;
    hw_bufs.recon_c_bytes = res.layout.recon_c_bytes;
    hw_bufs.dmv_iova = buf_dmv.iova;
    hw_bufs.dmv_bytes = res.layout.dmv_bytes;
    hw_bufs.aux_qtable_iova = buf_aux.iova + res.layout.aux_qtable_offset;
    hw_bufs.aux_poc_iova = buf_aux.iova + res.layout.aux_poc_offset;
    hw_bufs.aux_bytes = buf_aux.size;
    hw_bufs.diff_mv_iova = buf_diff_mv.iova;
    hw_bufs.diff_mv_bytes = buf_diff_mv.size;
    hw_bufs.strm_status_iova = buf_strm_status.iova;
    hw_bufs.strm_status_bytes = buf_strm_status.size;
    hw_bufs.qp_out_iova = buf_qp_out.iova;
    hw_bufs.qp_out_bytes = buf_qp_out.size;
    hw_bufs.pp0_y_iova = buf_pp0.iova;
    hw_bufs.pp0_c_iova = buf_pp0.iova + res.layout.pp0_c_offset;
    hw_bufs.pp0_y_bytes = res.layout.pp0_y_bytes;
    hw_bufs.pp0_c_bytes = res.layout.pp0_c_bytes;
    hw_bufs.pp0_ystride = res.layout.pp0_ystride;
    hw_bufs.pp0_cstride = res.layout.pp0_cstride;
    hw_bufs.pp0_lanczos_iova = buf_pp0_lanczos.iova;
    hw_bufs.pp0_lanczos_bytes = buf_pp0_lanczos.size;

    res.stream_iova = hw_bufs.stream_iova;
    res.recon_y_iova = hw_bufs.recon_y_iova;
    res.dmv_iova = hw_bufs.dmv_iova;
    res.aux_qtable_iova = hw_bufs.aux_qtable_iova;
    res.diff_mv_iova = hw_bufs.diff_mv_iova;
    res.strm_status_iova = hw_bufs.strm_status_iova;
    res.qp_out_iova = hw_bufs.qp_out_iova;
    res.pp0_y_iova = hw_bufs.pp0_y_iova;
    res.pp0_c_iova = hw_bufs.pp0_c_iova;
    res.pp0_lanczos_iova = hw_bufs.pp0_lanczos_iova;

    rc = xring_vpu_h264_build_idr_regs(&res.frame, &hw_bufs, &reg_img);
    if (rc != 0)
        goto out;

    res.swreg3 = reg_img.swreg[3];
    res.cabac_enabled = (res.frame.pps.entropy_coding_mode_flag != 0u);
    res.trans8x8_enabled = (res.frame.pps.transform_8x8_mode_flag != 0u);
    res.scaling_list_enabled = (res.frame.pps.pic_scaling_matrix_present_flag != 0u ||
                                res.frame.sps.seq_scaling_matrix_present_flag != 0u);
    res.enable_dmv_and_poc = xring_vpu_h264_enable_dmv_and_poc(&res.frame.sps, &res.frame.pps);

    /* 8. Reserve slot, build slot-bound VCMD, execute, wait & read STATUS pool. */
    {
        struct idr_slot_build_ctx bctx;
        bctx.regs = &reg_img;
        bctx.axife_off = sess.cfg_param.submodule_axife_addr;
        bctx.main_off = sess.cfg_param.submodule_main_addr;

        rc = xring_vpu_session_submit_slot_and_wait(
            &sess, build_idr_for_slot, &bctx,
            status_fn, status_ctx,
            (uint32_t)sess.cfg_param.submodule_main_addr / 2u,
            res.status_words, XRING_VPU_VDEC_STATUS_WORDS,
            priority, freq_hz,
            &res.cmdbuf_id, &res.vcmd_word_count, &res.exe_status);
        if (rc != 0)
            goto out;
    }

    /* 9. Verify hardware swreg[1] IRQ status: DEC_RDY_INT set & zero error bits. */
    res.dec_rdy_int = ((res.status_words[1] & XRING_VPU_SWREG1_DEC_RDY_INT) != 0u);
    if ((res.status_words[1] & XRING_VPU_SWREG1_ERROR_MASK) != 0u || !res.dec_rdy_int) {
        rc = -EIO;
        goto out;
    }

    /* 10. Copy decoded linear NV12 from PP0 DMA-BUF into tightly packed output. */
    rc = dmabuf_ops.sync_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_pp0,
                            XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_READ);
    if (rc != 0)
        goto out;

    nv12 = (uint8_t *)malloc(res.layout.tight_nv12_bytes);
    if (!nv12) {
        (void)dmabuf_ops.sync_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_pp0,
                                 XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_READ);
        rc = -ENOMEM;
        goto out;
    }

    unpack_pp0_nv12((const uint8_t *)buf_pp0.cpu_va, &res.layout,
                    reg_img.out_width, reg_img.out_height, nv12);

    rc = dmabuf_ops.sync_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_pp0,
                            XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_READ);
    if (rc != 0)
        goto out;

    res.out_width = reg_img.out_width;
    res.out_height = reg_img.out_height;
    res.out_ystride = res.layout.pp0_ystride;
    res.out_cstride = res.layout.pp0_cstride;
    res.nv12_size = res.layout.tight_nv12_bytes;

    *out_nv12 = nv12;
    *out_nv12_len = res.layout.tight_nv12_bytes;
    nv12 = NULL;
    rc = 0;

out:
    if (use_local_mock) {
        res.mock_audit_passed = local_mock.audit_passed;
        res.mock_verified_regs = local_mock.verified_regs;
        memcpy(res.mock_audit_msg, local_mock.audit_msg, sizeof(res.mock_audit_msg));
    }
    if (nv12)
        free(nv12);
    if (dmabuf_handle) {
        if (dmabuf_needs_cleanup(&buf_pp0))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_pp0);
        if (dmabuf_needs_cleanup(&buf_pp0_lanczos))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_pp0_lanczos);
        if (dmabuf_needs_cleanup(&buf_qp_out))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_qp_out);
        if (dmabuf_needs_cleanup(&buf_strm_status))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_strm_status);
        if (dmabuf_needs_cleanup(&buf_diff_mv))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_diff_mv);
        if (dmabuf_needs_cleanup(&buf_aux))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_aux);
        if (dmabuf_needs_cleanup(&buf_dmv))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_dmv);
        if (dmabuf_needs_cleanup(&buf_recon))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_recon);
        if (dmabuf_needs_cleanup(&buf_stream))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_stream);
        dmabuf_ops.close_ctx_fn(dmabuf_ops.user_ctx, dmabuf_handle);
    }
    if (sess_open)
        (void)xring_vpu_session_close(&sess);
    if (sess_init)
        xring_vpu_session_destroy(&sess);
    if (use_local_mock)
        xring_vpu_h264_mock_vdec_destroy(&local_mock);
    if (out_res)
        *out_res = res;
    return rc;
}

static int find_free_pool_idx(const struct xring_vpu_h264_dpb *dpb, uint32_t pool_count)
{
    uint32_t used_mask = 0u;
    uint32_t k;

    for (k = 0u; k < XRING_VPU_H264_MAX_DPB_SLOTS; k++) {
        if (dpb->slots[k].in_use && dpb->slots[k].pool_idx < pool_count)
            used_mask |= (1u << dpb->slots[k].pool_idx);
    }
    for (k = 0u; k < pool_count; k++) {
        if ((used_mask & (1u << k)) == 0u)
            return (int)k;
    }
    return -1;
}

XRING_VPU_API int xring_vpu_h264_decode_stream(const uint8_t *annexb,
                                               size_t annexb_len,
                                               const struct xring_vpu_h264_decode_opts *opts,
                                               uint8_t **out_nv12,
                                               size_t *out_nv12_len,
                                               struct xring_vpu_h264_stream_result *out_res)
{
    struct xring_vpu_h264_stream_result *res = NULL;
    struct xring_vpu_h264_idr_frame *frames = NULL;
    struct xring_vpu_h264_dpb dpb;
    struct xring_vpu_session sess;
    struct xring_vpu_dev_ops dev_ops;
    struct xring_vpu_dmabuf_ops dmabuf_ops;
    struct xring_vpu_h264_mock_vdec *local_mock = NULL;
    struct xring_vpu_dmabuf buf_stream;
    struct xring_vpu_dmabuf buf_aux;
    struct xring_vpu_dmabuf buf_diff_mv;
    struct xring_vpu_dmabuf buf_strm_status;
    struct xring_vpu_dmabuf buf_qp_out;
    struct xring_vpu_dmabuf buf_pp0_lanczos;
    struct xring_vpu_dmabuf buf_pp0;
    struct xring_vpu_dmabuf pool_recon[XRING_VPU_H264_MAX_POOL_SLOTS];
    struct xring_vpu_dmabuf pool_dmv[XRING_VPU_H264_MAX_POOL_SLOTS];
    xring_vpu_read_status_fn status_fn = NULL;
    void *status_ctx = NULL;
    void *dmabuf_handle = NULL;
    uint8_t *nv12 = NULL;
    size_t max_frames = XRING_VPU_H264_MAX_STREAM_FRAMES;
    size_t frame_count = 0u;
    size_t max_nal_len = 0u;
    size_t total_nv12_bytes = 0u;
    size_t stream_buf_bytes = 0u;
    uint32_t pool_count = 0u;
    uint32_t stride_align = 16u;
    uint16_t priority = XRING_VCMD_PRIO_NORMAL;
    uint64_t freq_hz = 0u;
    uint64_t owner_tag = UINT64_C(0x4445433148323634);
    const char *vdec_path = "/dev/xring_vdec";
    const char *memmap_path = "/dev/xring_vpu_memmap";
    const char *heap_path = NULL;
    bool sess_init = false;
    bool sess_open = false;
    bool mock_inited = false;
    size_t fi;
    uint32_t pi;
    int rc;

    if (!annexb || annexb_len == 0u || !out_nv12 || !out_nv12_len)
        return -EINVAL;
    *out_nv12 = NULL;
    *out_nv12_len = 0u;

    memset(&buf_stream, 0, sizeof(buf_stream));
    memset(&buf_aux, 0, sizeof(buf_aux));
    memset(&buf_diff_mv, 0, sizeof(buf_diff_mv));
    memset(&buf_strm_status, 0, sizeof(buf_strm_status));
    memset(&buf_qp_out, 0, sizeof(buf_qp_out));
    memset(&buf_pp0_lanczos, 0, sizeof(buf_pp0_lanczos));
    memset(&buf_pp0, 0, sizeof(buf_pp0));
    buf_stream.dmabuf_fd = -1;
    buf_aux.dmabuf_fd = -1;
    buf_diff_mv.dmabuf_fd = -1;
    buf_strm_status.dmabuf_fd = -1;
    buf_qp_out.dmabuf_fd = -1;
    buf_pp0_lanczos.dmabuf_fd = -1;
    buf_pp0.dmabuf_fd = -1;
    memset(pool_recon, 0, sizeof(pool_recon));
    memset(pool_dmv, 0, sizeof(pool_dmv));
    for (pi = 0u; pi < XRING_VPU_H264_MAX_POOL_SLOTS; pi++) {
        pool_recon[pi].dmabuf_fd = -1;
        pool_dmv[pi].dmabuf_fd = -1;
    }

    if (opts) {
        if (opts->vdec_dev_path && opts->vdec_dev_path[0] != '\0')
            vdec_path = opts->vdec_dev_path;
        if (opts->memmap_dev_path && opts->memmap_dev_path[0] != '\0')
            memmap_path = opts->memmap_dev_path;
        if (opts->dma_heap_path && opts->dma_heap_path[0] != '\0')
            heap_path = opts->dma_heap_path;
        if (opts->pp0_stride_align != 0u)
            stride_align = opts->pp0_stride_align;
        priority = opts->priority;
        freq_hz = opts->frequency_hz;
        if (opts->owner_tag != 0u)
            owner_tag = opts->owner_tag;
        if (opts->max_frames != 0u) {
            if (opts->max_frames > XRING_VPU_H264_MAX_STREAM_FRAMES)
                return -EINVAL;
            max_frames = opts->max_frames;
        }
    }

    res = (struct xring_vpu_h264_stream_result *)calloc(1u, sizeof(*res));
    frames = (struct xring_vpu_h264_idr_frame *)calloc(max_frames, sizeof(*frames));
    if (!res || !frames) {
        rc = -ENOMEM;
        goto out;
    }

    /* 1. Parse all coded I/P frames in Annex-B stream (up to max_frames). */
    rc = xring_vpu_h264_parse_stream_frames(annexb, annexb_len, frames, max_frames, &frame_count);
    if (rc != 0)
        goto out;

    /* 2. Compute unified buffer layout using worst-case coded slice NAL length. */
    for (fi = 0u; fi < frame_count; fi++) {
        if (frames[fi].slice.nal_total_len > max_nal_len)
            max_nal_len = frames[fi].slice.nal_total_len;
    }
    rc = xring_vpu_h264_calc_buf_layout(&frames[0], stride_align, &res->layout);
    if (rc != 0)
        goto out;
    {
        size_t sraw = 0u;
        rc = add_size_checked(max_nal_len, XRING_VPU_H264_STREAM_TAIL_GUARD, &sraw);
        if (rc == 0)
            rc = align_up_size(sraw, H264_PAGE_SIZE, &stream_buf_bytes);
        if (rc != 0 || stream_buf_bytes > H264_MAX_DMABUF_BYTES) {
            rc = -EOVERFLOW;
            goto out;
        }
        res->layout.stream_buf_bytes = stream_buf_bytes;
    }
    rc = mul_size_checked(res->layout.tight_nv12_bytes, frame_count, &total_nv12_bytes);
    if (rc != 0 || total_nv12_bytes > H264_MAX_STREAM_OUT_BYTES) {
        rc = -E2BIG;
        goto out;
    }

    res->sps = frames[0].sps;
    res->pps = frames[0].pps;
    res->out_width = frames[0].sps.display_width;
    res->out_height = frames[0].sps.display_height;
    res->out_ystride = res->layout.pp0_ystride;
    res->out_cstride = res->layout.pp0_cstride;
    res->frame_nv12_bytes = res->layout.tight_nv12_bytes;
    for (fi = 0u; fi < frame_count; fi++) {
        if (frames[fi].pps.entropy_coding_mode_flag != 0u)
            res->cabac_enabled = true;
        if (frames[fi].pps.transform_8x8_mode_flag != 0u)
            res->trans8x8_enabled = true;
        if (frames[fi].pps.pic_scaling_matrix_present_flag != 0u ||
            frames[fi].sps.seq_scaling_matrix_present_flag != 0u)
            res->scaling_list_enabled = true;
        if (frames[fi].pps.weighted_pred_flag != 0u)
            res->weighted_pred_enabled = true;
        if (xring_vpu_h264_enable_dmv_and_poc(&frames[fi].sps, &frames[fi].pps))
            res->enable_dmv_and_poc = true;
    }
    pool_count = (frame_count == 1u) ? 1u : ((uint32_t)frames[0].sps.max_num_ref_frames + 1u);
    if (pool_count > XRING_VPU_H264_MAX_POOL_SLOTS) {
        rc = -EINVAL;
        goto out;
    }
    res->dpb_pool_slots = pool_count;
    res->all_mock_audits_passed = true;
    res->min_mock_verified_regs = UINT32_MAX;

    /* 3. Resolve backend ops. */
    if (opts && ((opts->dev_ops != NULL) != (opts->dmabuf_ops != NULL))) {
        rc = -EINVAL;
        goto out;
    }
    if (opts && opts->dev_ops && opts->dmabuf_ops) {
        if (!opts->dmabuf_ops->open_ctx_fn || !opts->dmabuf_ops->close_ctx_fn ||
            !opts->dmabuf_ops->alloc_and_map_fn || !opts->dmabuf_ops->sync_fn ||
            !opts->dmabuf_ops->unmap_and_free_fn) {
            rc = -EINVAL;
            goto out;
        }
        dev_ops = *opts->dev_ops;
        dmabuf_ops = *opts->dmabuf_ops;
        status_fn = opts->read_status_fn;
        status_ctx = opts->status_ctx;
        res->mock_used = opts->mock_mode;
    } else if (opts && opts->mock_mode) {
        local_mock = (struct xring_vpu_h264_mock_vdec *)calloc(1u, sizeof(*local_mock));
        if (!local_mock) {
            rc = -ENOMEM;
            goto out;
        }
        rc = xring_vpu_h264_mock_vdec_init(local_mock);
        if (rc != 0)
            goto out;
        mock_inited = true;
        xring_vpu_h264_mock_vdec_get_ops(local_mock, &dev_ops, &status_fn,
                                         &status_ctx, &dmabuf_ops);
        res->mock_used = true;
    } else {
        xring_vpu_posix_dev_ops(&dev_ops);
        xring_vpu_posix_dmabuf_ops(&dmabuf_ops);
        res->mock_used = false;
    }

    /* 4. Open single VDEC session across the entire GOP. */
    rc = xring_vpu_session_init(&sess, &dev_ops, owner_tag);
    if (rc != 0)
        goto out;
    sess_init = true;

    rc = xring_vpu_session_open(&sess, vdec_path, XRING_VCMD_MOD_DECODER, &res->health);
    if (rc != 0)
        goto out;
    sess_open = true;

    /* 5. Allocate shared auxiliary DMA-BUFs (7) + DPB pool recon/dmv DMA-BUFs (2 * pool_count). */
    rc = dmabuf_ops.open_ctx_fn(dmabuf_ops.user_ctx, heap_path, memmap_path, &dmabuf_handle);
    if (rc != 0)
        goto out;

    rc = dmabuf_ops.alloc_and_map_fn(dmabuf_ops.user_ctx, dmabuf_handle,
                                     stream_buf_bytes, XRING_VPU_MEMMAP_FLAG_DEC, &buf_stream);
    if (rc == 0) {
        res->dmabufs_allocated++;
        rc = dmabuf_ops.alloc_and_map_fn(dmabuf_ops.user_ctx, dmabuf_handle,
                                         res->layout.aux_total_bytes, XRING_VPU_MEMMAP_FLAG_DEC, &buf_aux);
    }
    if (rc == 0) {
        res->dmabufs_allocated++;
        rc = dmabuf_ops.alloc_and_map_fn(dmabuf_ops.user_ctx, dmabuf_handle,
                                         res->layout.diff_mv_bytes, XRING_VPU_MEMMAP_FLAG_DEC, &buf_diff_mv);
    }
    if (rc == 0) {
        res->dmabufs_allocated++;
        rc = dmabuf_ops.alloc_and_map_fn(dmabuf_ops.user_ctx, dmabuf_handle,
                                         res->layout.strm_status_bytes, XRING_VPU_MEMMAP_FLAG_DEC, &buf_strm_status);
    }
    if (rc == 0) {
        res->dmabufs_allocated++;
        rc = dmabuf_ops.alloc_and_map_fn(dmabuf_ops.user_ctx, dmabuf_handle,
                                         res->layout.qp_out_bytes, XRING_VPU_MEMMAP_FLAG_DEC, &buf_qp_out);
    }
    if (rc == 0) {
        res->dmabufs_allocated++;
        rc = dmabuf_ops.alloc_and_map_fn(dmabuf_ops.user_ctx, dmabuf_handle,
                                         res->layout.pp0_lanczos_bytes, XRING_VPU_MEMMAP_FLAG_DEC, &buf_pp0_lanczos);
    }
    if (rc == 0) {
        res->dmabufs_allocated++;
        rc = dmabuf_ops.alloc_and_map_fn(dmabuf_ops.user_ctx, dmabuf_handle,
                                         res->layout.pp0_total_bytes, XRING_VPU_MEMMAP_FLAG_DEC, &buf_pp0);
    }
    if (rc == 0)
        res->dmabufs_allocated++;
    for (pi = 0u; rc == 0 && pi < pool_count; pi++) {
        rc = dmabuf_ops.alloc_and_map_fn(dmabuf_ops.user_ctx, dmabuf_handle,
                                         res->layout.recon_total_bytes, XRING_VPU_MEMMAP_FLAG_DEC,
                                         &pool_recon[pi]);
        if (rc == 0) {
            res->dmabufs_allocated++;
            rc = dmabuf_ops.alloc_and_map_fn(dmabuf_ops.user_ctx, dmabuf_handle,
                                             res->layout.dmv_bytes, XRING_VPU_MEMMAP_FLAG_DEC,
                                             &pool_dmv[pi]);
            if (rc == 0)
                res->dmabufs_allocated++;
        }
    }
    if (rc != 0)
        goto out;

    if (!buf_stream.cpu_va || buf_stream.size < stream_buf_bytes ||
        !buf_aux.cpu_va || buf_aux.size < res->layout.aux_total_bytes ||
        !buf_diff_mv.cpu_va || buf_diff_mv.size < res->layout.diff_mv_bytes ||
        !buf_strm_status.cpu_va || buf_strm_status.size < res->layout.strm_status_bytes ||
        !buf_qp_out.cpu_va || buf_qp_out.size < res->layout.qp_out_bytes ||
        !buf_pp0_lanczos.cpu_va || buf_pp0_lanczos.size < res->layout.pp0_lanczos_bytes ||
        !buf_pp0.cpu_va || buf_pp0.size < res->layout.pp0_total_bytes) {
        rc = -EIO;
        goto out;
    }
    for (pi = 0u; pi < pool_count; pi++) {
        if (!pool_recon[pi].cpu_va || pool_recon[pi].size < res->layout.recon_total_bytes ||
            !pool_dmv[pi].cpu_va || pool_dmv[pi].size < res->layout.dmv_bytes) {
            rc = -EIO;
            goto out;
        }
    }

    /* Zero shared aux buffers & initial DPB pool once up front. */
    rc = stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &buf_diff_mv);
    if (rc == 0)
        rc = stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &buf_strm_status);
    if (rc == 0)
        rc = stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &buf_qp_out);
    if (rc == 0)
        rc = stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &buf_pp0_lanczos);
    if (rc == 0)
        rc = stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &buf_pp0);
    for (pi = 0u; rc == 0 && pi < pool_count; pi++) {
        rc = stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &pool_recon[pi]);
        if (rc == 0)
            rc = stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &pool_dmv[pi]);
    }
    if (rc != 0)
        goto out;

    nv12 = (uint8_t *)malloc(total_nv12_bytes);
    if (!nv12) {
        rc = -ENOMEM;
        goto out;
    }

    rc = xring_vpu_h264_dpb_init(&dpb, frames[0].sps.max_num_ref_frames);
    if (rc != 0)
        goto out;

    /* 6. Decode frame-by-frame with live DPB tracking and zero ref-vs-out aliasing. */
    {
        size_t prev_staged_len = 0u;
    for (fi = 0u; fi < frame_count; fi++) {
        struct xring_vpu_h264_idr_frame *fr = &frames[fi];
        struct xring_vpu_h264_ref_state ref_state;
        struct xring_vpu_h264_hw_bufs hw_bufs;
        struct xring_vpu_h264_reg_image reg_img;
        uint32_t status_words[XRING_VPU_VDEC_STATUS_WORDS];
        uint16_t cmdbuf_id = 0u;
        uint32_t vcmd_wc = 0u;
        uint32_t exe_status = 0u;
        uint8_t placed_slot = 0xFFu;
        int pidx;
        size_t guard_end;

        if (fr->slice.is_idr) {
            /* Mid-stream IDR flushes prior references so pool_idx 0 is cleanly reusable. */
            memset(dpb.slots, 0, sizeof(dpb.slots));
            pidx = 0;
        } else {
            pidx = find_free_pool_idx(&dpb, pool_count);
            if (pidx < 0) {
                rc = -ENOSPC;
                goto out;
            }
        }

        /* Re-zero target DMV buffer before reuse so no stale colocated MV survives. */
        if (fi > 0u) {
            rc = stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &pool_dmv[pidx]);
            if (rc != 0)
                goto out;
        }

        /* Stage Annex-B coded slice NAL + zeroed guard & any stale tail from larger prior frame. */
        rc = dmabuf_ops.sync_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_stream,
                                XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_WRITE);
        if (rc != 0)
            goto out;
        memcpy(buf_stream.cpu_va, annexb + fr->slice.nal_sc_offset, fr->slice.nal_total_len);
        guard_end = fr->slice.nal_total_len + XRING_VPU_H264_STREAM_TAIL_GUARD;
        if (prev_staged_len > guard_end)
            guard_end = prev_staged_len;
        if (guard_end > buf_stream.size)
            guard_end = buf_stream.size;
        memset((uint8_t *)buf_stream.cpu_va + fr->slice.nal_total_len, 0,
               guard_end - fr->slice.nal_total_len);
        prev_staged_len = fr->slice.nal_total_len;
        rc = dmabuf_ops.sync_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_stream,
                                XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
        if (rc != 0)
            goto out;

        rc = xring_vpu_h264_dpb_compute_poc(&dpb, &fr->sps, &fr->pps, &fr->slice);
        if (rc != 0)
            goto out;

        rc = xring_vpu_h264_dpb_build_ref_state(
            &dpb, fr,
            pool_recon[pidx].iova,
            pool_recon[pidx].iova + res->layout.recon_c_offset,
            pool_dmv[pidx].iova,
            &ref_state);
        if (rc != 0)
            goto out;

        rc = stage_aux_qtable(&dmabuf_ops, dmabuf_handle, &buf_aux,
                              &fr->sps, &fr->pps, ref_state.poc_table);
        if (rc != 0)
            goto out;

        memset(&hw_bufs, 0, sizeof(hw_bufs));
        hw_bufs.stream_iova = buf_stream.iova;
        hw_bufs.stream_buf_size = buf_stream.size;
        hw_bufs.stream_len_bytes = (uint32_t)fr->slice.nal_total_len;
        hw_bufs.stream_start_bit = 0u;
        hw_bufs.recon_y_iova = pool_recon[pidx].iova;
        hw_bufs.recon_c_iova = pool_recon[pidx].iova + res->layout.recon_c_offset;
        hw_bufs.recon_y_bytes = res->layout.recon_y_bytes;
        hw_bufs.recon_c_bytes = res->layout.recon_c_bytes;
        hw_bufs.dmv_iova = pool_dmv[pidx].iova;
        hw_bufs.dmv_bytes = res->layout.dmv_bytes;
        hw_bufs.aux_qtable_iova = buf_aux.iova + res->layout.aux_qtable_offset;
        hw_bufs.aux_poc_iova = buf_aux.iova + res->layout.aux_poc_offset;
        hw_bufs.aux_bytes = buf_aux.size;
        hw_bufs.diff_mv_iova = buf_diff_mv.iova;
        hw_bufs.diff_mv_bytes = buf_diff_mv.size;
        hw_bufs.strm_status_iova = buf_strm_status.iova;
        hw_bufs.strm_status_bytes = buf_strm_status.size;
        hw_bufs.qp_out_iova = buf_qp_out.iova;
        hw_bufs.qp_out_bytes = buf_qp_out.size;
        hw_bufs.pp0_y_iova = buf_pp0.iova;
        hw_bufs.pp0_c_iova = buf_pp0.iova + res->layout.pp0_c_offset;
        hw_bufs.pp0_y_bytes = res->layout.pp0_y_bytes;
        hw_bufs.pp0_c_bytes = res->layout.pp0_c_bytes;
        hw_bufs.pp0_ystride = res->layout.pp0_ystride;
        hw_bufs.pp0_cstride = res->layout.pp0_cstride;
        hw_bufs.pp0_lanczos_iova = buf_pp0_lanczos.iova;
        hw_bufs.pp0_lanczos_bytes = buf_pp0_lanczos.size;

        rc = xring_vpu_h264_build_frame_regs(fr, &hw_bufs, &ref_state, &reg_img);
        if (rc != 0)
            goto out;

        memset(status_words, 0, sizeof(status_words));
        {
            struct idr_slot_build_ctx bctx;
            bctx.regs = &reg_img;
            bctx.axife_off = sess.cfg_param.submodule_axife_addr;
            bctx.main_off = sess.cfg_param.submodule_main_addr;

            rc = xring_vpu_session_submit_slot_and_wait(
                &sess, build_idr_for_slot, &bctx,
                status_fn, status_ctx,
                (uint32_t)sess.cfg_param.submodule_main_addr / 2u,
                status_words, XRING_VPU_VDEC_STATUS_WORDS,
                priority, freq_hz,
                &cmdbuf_id, &vcmd_wc, &exe_status);
        }
        res->last_exe_status = exe_status;
        res->last_swreg0_hw_id = status_words[0];
        res->last_swreg1_irq_status = status_words[1];
        if (rc != 0)
            goto out;

        if ((status_words[1] & XRING_VPU_SWREG1_ERROR_MASK) != 0u ||
            (status_words[1] & XRING_VPU_SWREG1_DEC_RDY_INT) == 0u) {
            rc = -EIO;
            goto out;
        }

        rc = dmabuf_ops.sync_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_pp0,
                                XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_READ);
        if (rc != 0)
            goto out;
        unpack_pp0_nv12((const uint8_t *)buf_pp0.cpu_va, &res->layout,
                        reg_img.out_width, reg_img.out_height,
                        nv12 + fi * res->layout.tight_nv12_bytes);
        rc = dmabuf_ops.sync_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_pp0,
                                XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_READ);
        if (rc != 0)
            goto out;

        /* Post-decode DPB marking (ONLY after hardware signals DEC_RDY_INT without error). */
        rc = xring_vpu_h264_dpb_mark_after_decode(
            &dpb, &fr->sps, &fr->slice, (uint8_t)pidx,
            pool_recon[pidx].iova,
            pool_recon[pidx].iova + res->layout.recon_c_offset,
            pool_dmv[pidx].iova,
            &placed_slot);
        if (rc != 0)
            goto out;

        if (mock_inited) {
            if (!local_mock->audit_passed)
                res->all_mock_audits_passed = false;
            if (local_mock->verified_regs < res->min_mock_verified_regs)
                res->min_mock_verified_regs = local_mock->verified_regs;
            memcpy(res->mock_audit_msg, local_mock->audit_msg, sizeof(res->mock_audit_msg));
        }

        if (fi < XRING_VPU_H264_RESULT_MAX_FRAMES) {
            struct xring_vpu_h264_frame_summary *fs = &res->frames[fi];
            fs->frame_index = (uint32_t)fi;
            fs->slice_type = fr->slice.slice_type;
            fs->frame_num = fr->slice.frame_num;
            fs->poc = fr->slice.pic_poc;
            fs->is_idr = (fr->slice.is_idr != 0u);
            fs->is_ref = (fr->slice.nal_ref_idc != 0u);
            fs->valid_ref_count = ref_state.valid_ref_count;
            fs->dpb_slot_used = placed_slot;
            fs->cmdbuf_id = cmdbuf_id;
            fs->vcmd_word_count = vcmd_wc;
            fs->exe_status = exe_status;
            fs->swreg1_irq_status = status_words[1];
            fs->swreg3 = reg_img.swreg[3];
            fs->swreg38_lterm_mask = reg_img.swreg[38];
            fs->swreg39_valid_mask = reg_img.swreg[39];
            fs->recon_y_iova = hw_bufs.recon_y_iova;
            fs->dmv_iova = hw_bufs.dmv_iova;
            fs->dec_rdy_int = true;
            fs->mock_audit_passed = mock_inited ? local_mock->audit_passed : false;
            fs->mock_verified_regs = mock_inited ? local_mock->verified_regs : 0u;
            res->frames_recorded++;
        }
        res->frames_decoded++;
    }
    }

    if (!mock_inited) {
        res->all_mock_audits_passed = false;
        res->min_mock_verified_regs = 0u;
    } else if (res->min_mock_verified_regs == UINT32_MAX) {
        res->min_mock_verified_regs = 0u;
    }
    res->total_nv12_bytes = total_nv12_bytes;
    *out_nv12 = nv12;
    *out_nv12_len = total_nv12_bytes;
    nv12 = NULL;
    rc = 0;

out:
    if (res && mock_inited && rc != 0) {
        res->all_mock_audits_passed = false;
        res->min_mock_verified_regs = local_mock->verified_regs;
        memcpy(res->mock_audit_msg, local_mock->audit_msg, sizeof(res->mock_audit_msg));
    }
    if (nv12)
        free(nv12);
    if (dmabuf_handle) {
        for (pi = pool_count; pi > 0u; pi--) {
            if (dmabuf_needs_cleanup(&pool_dmv[pi - 1u]))
                dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &pool_dmv[pi - 1u]);
            if (dmabuf_needs_cleanup(&pool_recon[pi - 1u]))
                dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &pool_recon[pi - 1u]);
        }
        if (dmabuf_needs_cleanup(&buf_pp0))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_pp0);
        if (dmabuf_needs_cleanup(&buf_pp0_lanczos))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_pp0_lanczos);
        if (dmabuf_needs_cleanup(&buf_qp_out))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_qp_out);
        if (dmabuf_needs_cleanup(&buf_strm_status))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_strm_status);
        if (dmabuf_needs_cleanup(&buf_diff_mv))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_diff_mv);
        if (dmabuf_needs_cleanup(&buf_aux))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_aux);
        if (dmabuf_needs_cleanup(&buf_stream))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_stream);
        dmabuf_ops.close_ctx_fn(dmabuf_ops.user_ctx, dmabuf_handle);
    }
    if (sess_open)
        (void)xring_vpu_session_close(&sess);
    if (sess_init)
        xring_vpu_session_destroy(&sess);
    if (mock_inited)
        xring_vpu_h264_mock_vdec_destroy(local_mock);
    free(local_mock);
    free(frames);
    if (out_res && res)
        *out_res = *res;
    free(res);
    return rc;
}

/* =========================================================================
 * Part 6: Packed NV12 comparator & programmatic self-test IDR synthesizer
 * ========================================================================= */

XRING_VPU_API int xring_vpu_nv12_compare(const uint8_t *got,
                                         const uint8_t *ref,
                                         uint32_t width,
                                         uint32_t height,
                                         struct xring_vpu_nv12_diff *out_diff)
{
    struct xring_vpu_nv12_diff d;
    size_t y_bytes;
    size_t uv_bytes;
    size_t total;
    size_t i;
    uint64_t sum_abs = 0u;

    if (!got || !ref || !out_diff ||
        width < XRING_VPU_H264_MIN_DIM || width > XRING_VPU_H264_MAX_DIM ||
        height < XRING_VPU_H264_MIN_DIM || height > XRING_VPU_H264_MAX_DIM ||
        (width & 1u) != 0u || (height & 1u) != 0u)
        return -EINVAL;

    memset(&d, 0, sizeof(d));
    y_bytes = (size_t)width * (size_t)height;
    uv_bytes = (size_t)width * (size_t)(height / 2u);
    total = y_bytes + uv_bytes;
    d.total_bytes = total;

    for (i = 0u; i < y_bytes; i++) {
        uint8_t diff = (got[i] >= ref[i]) ? (uint8_t)(got[i] - ref[i])
                                          : (uint8_t)(ref[i] - got[i]);
        if (diff != 0u)
            d.mismatch_bytes++;
        if (diff > d.max_abs_diff_y)
            d.max_abs_diff_y = diff;
        sum_abs += diff;
    }
    for (i = y_bytes; i < total; i++) {
        uint8_t diff = (got[i] >= ref[i]) ? (uint8_t)(got[i] - ref[i])
                                          : (uint8_t)(ref[i] - got[i]);
        if (diff != 0u)
            d.mismatch_bytes++;
        if (diff > d.max_abs_diff_uv)
            d.max_abs_diff_uv = diff;
        sum_abs += diff;
    }
    d.mean_abs_diff_x1000 = (uint32_t)((sum_abs * 1000u) / (uint64_t)total);
    d.exact_match = (d.mismatch_bytes == 0u);
    *out_diff = d;
    return 0;
}

struct h264_bitwriter {
    uint8_t *buf;
    size_t   cap;
    size_t   bit_pos;
    bool     overflow;
};

static void bw_put_bits(struct h264_bitwriter *bw, uint32_t val, uint32_t n)
{
    uint32_t i;

    for (i = 0u; i < n; i++) {
        size_t byte_idx = bw->bit_pos >> 3;
        uint32_t bit_shift = 7u - (uint32_t)(bw->bit_pos & 7u);
        uint32_t bit = (val >> (n - 1u - i)) & 1u;

        if (byte_idx >= bw->cap) {
            bw->overflow = true;
            return;
        }
        if ((bw->bit_pos & 7u) == 0u)
            bw->buf[byte_idx] = 0u;
        if (bit)
            bw->buf[byte_idx] |= (uint8_t)(1u << bit_shift);
        bw->bit_pos++;
    }
}

static void bw_put_ue(struct h264_bitwriter *bw, uint32_t val)
{
    uint32_t code = val + 1u;
    uint32_t bits = 0u;
    uint32_t tmp = code;

    while (tmp > 1u) {
        tmp >>= 1;
        bits++;
    }
    if (bits > 0u)
        bw_put_bits(bw, 0u, bits);
    bw_put_bits(bw, code, bits + 1u);
}

static void bw_put_se(struct h264_bitwriter *bw, int32_t val)
{
    uint32_t code;

    if (val <= 0)
        code = (uint32_t)(-val) * 2u;
    else
        code = (uint32_t)val * 2u - 1u;
    bw_put_ue(bw, code);
}

static void bw_rbsp_trailing(struct h264_bitwriter *bw)
{
    bw_put_bits(bw, 1u, 1u);
    while ((bw->bit_pos & 7u) != 0u)
        bw_put_bits(bw, 0u, 1u);
}

static int append_nal_escaped(uint8_t *dst, size_t cap, size_t *pos,
                              uint8_t nal_hdr, const uint8_t *rbsp, size_t rbsp_len)
{
    size_t i;
    uint32_t zeros = 0u;

    if (*pos + 5u > cap)
        return -ENOSPC;
    dst[(*pos)++] = 0x00u;
    dst[(*pos)++] = 0x00u;
    dst[(*pos)++] = 0x00u;
    dst[(*pos)++] = 0x01u;
    dst[(*pos)++] = nal_hdr;

    for (i = 0u; i < rbsp_len; i++) {
        uint8_t b = rbsp[i];
        if (zeros == 2u && b <= 0x03u) {
            if (*pos >= cap)
                return -ENOSPC;
            dst[(*pos)++] = 0x03u;
            zeros = 0u;
        }
        if (*pos >= cap)
            return -ENOSPC;
        dst[(*pos)++] = b;
        if (b == 0x00u)
            zeros++;
        else
            zeros = 0u;
    }
    return 0;
}

XRING_VPU_API int xring_vpu_h264_synth_test_idr(uint32_t width,
                                                uint32_t height,
                                                uint8_t *out_buf,
                                                size_t out_cap,
                                                size_t *out_len)
{
    uint8_t tmp[256];
    struct h264_bitwriter bw;
    size_t pos = 0u;
    uint32_t mb_w;
    uint32_t mb_h;
    int rc;

    if (!out_buf || !out_len ||
        width < XRING_VPU_H264_MIN_DIM || width > XRING_VPU_H264_MAX_DIM ||
        height < XRING_VPU_H264_MIN_DIM || height > XRING_VPU_H264_MAX_DIM ||
        (width & 15u) != 0u || (height & 15u) != 0u)
        return -EINVAL;

    mb_w = width / 16u;
    mb_h = height / 16u;

    /* 1. SPS NAL (Constrained Baseline profile=66, level=30, POC type 2). */
    memset(&bw, 0, sizeof(bw));
    bw.buf = tmp;
    bw.cap = sizeof(tmp);
    bw_put_bits(&bw, XRING_VPU_H264_PROFILE_BASELINE, 8u);
    bw_put_bits(&bw, 0xC0u, 8u); /* constraint_set0=1, constraint_set1=1 */
    bw_put_bits(&bw, 30u, 8u);   /* level 3.0 */
    bw_put_ue(&bw, 0u);          /* sps_id = 0 */
    bw_put_ue(&bw, 0u);          /* log2_max_frame_num_minus4 = 0 */
    bw_put_ue(&bw, 2u);          /* pic_order_cnt_type = 2 */
    bw_put_ue(&bw, 1u);          /* max_num_ref_frames = 1 */
    bw_put_bits(&bw, 0u, 1u);    /* gaps_in_frame_num_value_allowed = 0 */
    bw_put_ue(&bw, mb_w - 1u);
    bw_put_ue(&bw, mb_h - 1u);
    bw_put_bits(&bw, 1u, 1u);    /* frame_mbs_only_flag = 1 */
    bw_put_bits(&bw, 1u, 1u);    /* direct_8x8_inference_flag = 1 */
    bw_put_bits(&bw, 0u, 1u);    /* frame_cropping_flag = 0 */
    bw_put_bits(&bw, 0u, 1u);    /* vui_parameters_present_flag = 0 */
    bw_rbsp_trailing(&bw);
    if (bw.overflow)
        return -ENOSPC;
    rc = append_nal_escaped(out_buf, out_cap, &pos, 0x67u, tmp, bw.bit_pos >> 3);
    if (rc != 0)
        return rc;

    /* 2. PPS NAL (CAVLC, single slice group, init_qp=26, deblock_ctrl=1). */
    memset(&bw, 0, sizeof(bw));
    bw.buf = tmp;
    bw.cap = sizeof(tmp);
    bw_put_ue(&bw, 0u);          /* pps_id = 0 */
    bw_put_ue(&bw, 0u);          /* sps_id = 0 */
    bw_put_bits(&bw, 0u, 1u);    /* entropy_coding_mode_flag = 0 (CAVLC) */
    bw_put_bits(&bw, 0u, 1u);    /* bottom_field_pic_order_in_frame_present = 0 */
    bw_put_ue(&bw, 0u);          /* num_slice_groups_minus1 = 0 */
    bw_put_ue(&bw, 0u);          /* num_ref_idx_l0_default_active_minus1 = 0 */
    bw_put_ue(&bw, 0u);          /* num_ref_idx_l1_default_active_minus1 = 0 */
    bw_put_bits(&bw, 0u, 1u);    /* weighted_pred_flag = 0 */
    bw_put_bits(&bw, 0u, 2u);    /* weighted_bipred_idc = 0 */
    bw_put_se(&bw, 0);           /* pic_init_qp_minus26 = 0 */
    bw_put_se(&bw, 0);           /* pic_init_qs_minus26 = 0 */
    bw_put_se(&bw, 0);           /* chroma_qp_index_offset = 0 */
    bw_put_bits(&bw, 1u, 1u);    /* deblocking_filter_control_present = 1 */
    bw_put_bits(&bw, 0u, 1u);    /* constrained_intra_pred_flag = 0 */
    bw_put_bits(&bw, 0u, 1u);    /* redundant_pic_cnt_present_flag = 0 */
    bw_rbsp_trailing(&bw);
    if (bw.overflow)
        return -ENOSPC;
    rc = append_nal_escaped(out_buf, out_cap, &pos, 0x68u, tmp, bw.bit_pos >> 3);
    if (rc != 0)
        return rc;

    /* 3. IDR Slice NAL (I_16x16 flat-gray CAVLC macroblock payload). */
    memset(&bw, 0, sizeof(bw));
    bw.buf = tmp;
    bw.cap = sizeof(tmp);
    bw_put_ue(&bw, 0u);          /* first_mb_in_slice = 0 */
    bw_put_ue(&bw, 7u);          /* slice_type = 7 (all-I) */
    bw_put_ue(&bw, 0u);          /* pps_id = 0 */
    bw_put_bits(&bw, 0u, 4u);    /* frame_num = 0 (4 bits) */
    bw_put_ue(&bw, 0u);          /* idr_pic_id = 0 */
    bw_put_bits(&bw, 0u, 1u);    /* no_output_of_prior_pics_flag = 0 */
    bw_put_bits(&bw, 0u, 1u);    /* long_term_reference_flag = 0 */
    bw_put_se(&bw, -2);          /* slice_qp_delta = -2 (QP=24) */
    bw_put_ue(&bw, 1u);          /* disable_deblocking_filter_idc = 1 */
    /* Minimal synthetic CAVLC slice body bytes for header + payload tests. */
    bw_put_bits(&bw, 0xA5A5u, 16u);
    bw_rbsp_trailing(&bw);
    if (bw.overflow)
        return -ENOSPC;
    rc = append_nal_escaped(out_buf, out_cap, &pos, 0x65u, tmp, bw.bit_pos >> 3);
    if (rc != 0)
        return rc;

    *out_len = pos;
    return 0;
}
