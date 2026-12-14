/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_hevc_decode.c - Independent HEVC (ITU-T H.265) Main (8-bit NV12)
 * and Main10 (10-bit P010LE MSB-aligned + optional 8-bit NV12 cut_8bits)
 * progressive 4:2:0 single-tile single-slice IRAP decoder control plane for
 * XRING O1 VC9000D (hw_build_id=0x1fde, DEC_MODE_HEVC=12) over VCMD v1.5.0.
 *
 * All register offsets, bitfields, DMA buffer layouts, packed 10-bit internal
 * 4x4 tiled reconstruction stride, mandatory single-tile TILE_BASE {ctb_w,
 * ctb_h} table, scaling_list register pair swreg[170/171], and PP0 format
 * codes (NV12=3, P010=1) adhere strictly to the verified #272 independent spec.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_vpu_hevc_decode.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Bounded RBSP unescape capacity for VPS/SPS/PPS and slice header prefixes. */
#define HEVC_PARAM_RBSP_MAX_BYTES     4096u
#define HEVC_SLICE_HDR_RBSP_MAX_BYTES 2048u
#define HEVC_MAX_RPS_PICS             16u
#define HEVC_MAX_LAYER_SETS           1024u
#define HEVC_MAX_SLICE_HDR_EXT_BYTES  256u
#define HEVC_MOCK_DEFAULT_VCD_ID      0x90011033u
#define HEVC_MOCK_DEFAULT_SWREG1_RDY  0x00001100u
#define HEVC_MOCK_STATUS_POOL_IOVA    UINT64_C(0x101000000)
#define HEVC_MOCK_FIRST_BUF_IOVA      UINT64_C(0x200000000)
#define HEVC_MOCK_IOVA_STRIDE_GUARD   4096u

/* =========================================================================
 * Overflow-safe integer helpers
 * ========================================================================= */

static bool add_size_checked(size_t a, size_t b, size_t *out)
{
    if (a > SIZE_MAX - b)
        return false;
    *out = a + b;
    return true;
}

static bool mul_size_checked(size_t a, size_t b, size_t *out)
{
    if (a != 0u && b > SIZE_MAX / a)
        return false;
    *out = a * b;
    return true;
}

static bool align_up_size(size_t v, size_t align, size_t *out)
{
    size_t rem;

    if (align == 0u || (align & (align - 1u)) != 0u)
        return false;
    rem = align - 1u;
    if (v > SIZE_MAX - rem)
        return false;
    *out = (v + rem) & ~rem;
    return true;
}

static bool add_u32_checked(uint32_t a, uint32_t b, uint32_t *out)
{
    if (a > UINT32_MAX - b)
        return false;
    *out = a + b;
    return true;
}

static uint32_t ceil_log2_u32(uint32_t v)
{
    uint32_t bits = 0u;
    uint64_t cur = UINT64_C(1);

    if (v <= 1u)
        return 0u;
    while (cur < (uint64_t)v && bits < 32u) {
        cur <<= 1;
        bits++;
    }
    return bits;
}

static bool iova_ranges_overlap(uint64_t a_base, size_t a_len,
                                uint64_t b_base, size_t b_len)
{
    uint64_t a_end;
    uint64_t b_end;

    if (a_len == 0u || b_len == 0u)
        return false;
    if (a_base > UINT64_MAX - (uint64_t)a_len ||
        b_base > UINT64_MAX - (uint64_t)b_len)
        return true;
    a_end = a_base + (uint64_t)a_len;
    b_end = b_base + (uint64_t)b_len;
    return (a_base < b_end) && (b_base < a_end);
}

static void set_iova_pair(uint32_t *swreg, uint16_t msb_idx, uint16_t lsb_idx, uint64_t iova)
{
    swreg[msb_idx] = (uint32_t)(iova >> 32);
    swreg[lsb_idx] = (uint32_t)(iova & 0xFFFFFFFFu);
}

static uint64_t get_iova_pair(const uint32_t *swreg, uint16_t msb_idx, uint16_t lsb_idx)
{
    return (((uint64_t)swreg[msb_idx]) << 32) | (uint64_t)swreg[lsb_idx];
}

static uint16_t read_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static void write_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static bool is_valid_pp0_align(uint32_t align)
{
    return align >= 16u && align <= 2048u && (align & (align - 1u)) == 0u;
}

/* =========================================================================
 * Bitstream reader & strict Annex-B / EPB unescaper
 * ========================================================================= */

struct hevc_bitreader {
    const uint8_t *data;
    size_t         byte_len;
    size_t         bit_pos;
    size_t         bit_len;
};

static int br_init(struct hevc_bitreader *br, const uint8_t *data, size_t len)
{
    if (!br || (!data && len > 0u) || len > (SIZE_MAX / 8u))
        return -EINVAL;
    br->data = data;
    br->byte_len = len;
    br->bit_pos = 0u;
    br->bit_len = len * 8u;
    return 0;
}

static size_t br_bits_left(const struct hevc_bitreader *br)
{
    return (br->bit_pos <= br->bit_len) ? (br->bit_len - br->bit_pos) : 0u;
}

static int br_read_bits(struct hevc_bitreader *br, uint32_t nbits, uint32_t *out)
{
    uint32_t acc = 0u;
    uint32_t rem = nbits;

    if (!out || nbits > 32u)
        return -EINVAL;
    if (nbits == 0u) {
        *out = 0u;
        return 0;
    }
    if (br_bits_left(br) < (size_t)nbits)
        return -EBADMSG;

    while (rem > 0u) {
        size_t byte_idx = br->bit_pos >> 3;
        uint32_t bit_off = (uint32_t)(br->bit_pos & 7u);
        uint32_t avail = 8u - bit_off;
        uint32_t take = (rem < avail) ? rem : avail;
        uint32_t mask = (1u << take) - 1u;
        uint32_t chunk = ((uint32_t)br->data[byte_idx] >> (avail - take)) & mask;

        acc = (take == 32u) ? chunk : ((acc << take) | chunk);
        br->bit_pos += take;
        rem -= take;
    }
    *out = acc;
    return 0;
}

static int br_read_bit(struct hevc_bitreader *br, uint8_t *out)
{
    uint32_t v = 0u;
    int rc = br_read_bits(br, 1u, &v);

    if (rc != 0)
        return rc;
    *out = (uint8_t)v;
    return 0;
}

static int br_skip_bits(struct hevc_bitreader *br, size_t nbits)
{
    if (br_bits_left(br) < nbits)
        return -EBADMSG;
    br->bit_pos += nbits;
    return 0;
}

static int br_read_ue64(struct hevc_bitreader *br, uint64_t *out)
{
    uint32_t leading_zeros = 0u;
    uint32_t suffix = 0u;
    uint8_t bit = 0u;
    int rc;

    while (1) {
        rc = br_read_bit(br, &bit);
        if (rc != 0)
            return rc;
        if (bit != 0u)
            break;
        leading_zeros++;
        if (leading_zeros > 31u)
            return -EBADMSG;
    }
    if (leading_zeros == 0u) {
        *out = 0u;
        return 0;
    }
    rc = br_read_bits(br, leading_zeros, &suffix);
    if (rc != 0)
        return rc;
    *out = ((UINT64_C(1) << leading_zeros) - UINT64_C(1)) + (uint64_t)suffix;
    return 0;
}

static int br_read_ue(struct hevc_bitreader *br, uint32_t *out)
{
    uint64_t v = 0u;
    int rc = br_read_ue64(br, &v);

    if (rc != 0)
        return rc;
    if (v > UINT32_MAX)
        return -EBADMSG;
    *out = (uint32_t)v;
    return 0;
}

static int br_read_se(struct hevc_bitreader *br, int32_t *out)
{
    uint64_t code_num = 0u;
    uint64_t mag;
    int rc = br_read_ue64(br, &code_num);

    if (rc != 0)
        return rc;
    if (code_num == 0u) {
        *out = 0;
        return 0;
    }
    mag = (code_num + UINT64_C(1)) >> 1;
    if ((code_num & UINT64_C(1)) != 0u) {
        if (mag > (uint64_t)INT32_MAX)
            return -EBADMSG;
        *out = (int32_t)mag;
    } else {
        if (mag > (uint64_t)INT32_MAX)
            return -EBADMSG;
        *out = -(int32_t)mag;
    }
    return 0;
}

static int br_read_byte_alignment(struct hevc_bitreader *br)
{
    uint8_t stop_bit = 0u;
    uint32_t rem;
    uint32_t pad = 0u;
    int rc;

    rc = br_read_bit(br, &stop_bit);
    if (rc != 0 || stop_bit != 1u)
        return -EBADMSG;
    rem = (uint32_t)((8u - (br->bit_pos & 7u)) & 7u);
    if (rem > 0u) {
        rc = br_read_bits(br, rem, &pad);
        if (rc != 0 || pad != 0u)
            return -EBADMSG;
    }
    return 0;
}

static int br_check_rbsp_trailing_bits(struct hevc_bitreader *br)
{
    size_t i;
    int rc = br_read_byte_alignment(br);

    if (rc != 0)
        return rc;
    for (i = br->bit_pos >> 3; i < br->byte_len; i++) {
        if (br->data[i] != 0u)
            return -EBADMSG;
    }
    return 0;
}

/*
 * Locate the next Annex-B start code (00 00 01 or 00 00 00 01) starting at
 * offset `from`. Prefer 4-byte form when preceded by a 0x00 byte.
 */
static bool find_annexb_start_code(const uint8_t *buf, size_t len, size_t from,
                                   size_t *out_off, size_t *out_sc_len)
{
    size_t i;

    if (len < 3u || from > len - 3u)
        return false;
    for (i = from; i <= len - 3u; i++) {
        if (buf[i] == 0x00u && buf[i + 1u] == 0x00u) {
            if (buf[i + 2u] == 0x01u) {
                *out_off = i;
                *out_sc_len = 3u;
                return true;
            }
            if (i + 3u < len && buf[i + 2u] == 0x00u && buf[i + 3u] == 0x01u) {
                *out_off = i;
                *out_sc_len = 4u;
                return true;
            }
        }
    }
    return false;
}

/*
 * Strip Annex-B trailing_zero_8bits at the end of a NAL unit while preserving
 * a 0x00 byte that is escaped by an immediately preceding 00 00 03 sequence.
 */
static size_t trim_nal_trailing_zeros(const uint8_t *nal, size_t nal_len)
{
    size_t end = nal_len;

    while (end > 2u && nal[end - 1u] == 0x00u) {
        /* Keep escaped 0x00 only when the entire 00 00 03 00 sits past the 2B NAL header. */
        if (end >= 6u && nal[end - 4u] == 0x00u &&
            nal[end - 3u] == 0x00u && nal[end - 2u] == 0x03u)
            break;
        end--;
    }
    return end;
}

/*
 * Strict ITU-T H.265 7.4.1.1 EBSP -> RBSP unescaper.
 * If prefix_mode is true, stops gracefully once dst_cap bytes are produced
 * (used for slice header parsing without copying megabytes of payload).
 * Optionally fills emul_prefix[out_idx] with cumulative 0x03 bytes removed
 * strictly before emitting dst[out_idx].
 */
static int rbsp_unescape_strict(const uint8_t *src, size_t src_len,
                                uint8_t *dst, size_t dst_cap,
                                bool prefix_mode,
                                uint32_t *emul_prefix,
                                size_t *out_len,
                                uint32_t *out_total_emul,
                                bool *out_truncated)
{
    size_t si = 0u;
    size_t di = 0u;
    uint32_t zeros = 0u;
    uint32_t emul_cnt = 0u;
    bool truncated = false;

    if (!dst || !out_len || (!src && src_len > 0u))
        return -EINVAL;

    while (si < src_len) {
        uint8_t b = src[si];

        if (zeros == 2u) {
            if (b == 0x03u) {
                /* 00 00 03 must be followed by 0x00, 0x01, 0x02, or 0x03. */
                if (si + 1u >= src_len || src[si + 1u] > 0x03u)
                    return -EBADMSG;
                emul_cnt++;
                zeros = 0u;
                si++;
                continue;
            }
            if (b == 0x00u || b == 0x01u || b == 0x02u)
                return -EBADMSG;
        }

        if (di >= dst_cap) {
            if (prefix_mode) {
                truncated = true;
                break;
            }
            return -E2BIG;
        }
        if (emul_prefix)
            emul_prefix[di] = emul_cnt;
        dst[di++] = b;
        if (b == 0x00u)
            zeros++;
        else
            zeros = 0u;
        si++;
    }

    if (emul_prefix && di < dst_cap)
        emul_prefix[di] = emul_cnt;
    *out_len = di;
    if (out_total_emul)
        *out_total_emul = emul_cnt;
    if (out_truncated)
        *out_truncated = truncated;
    return 0;
}

static int ebsp_validate_strict(const uint8_t *src, size_t src_len)
{
    size_t si = 0u;
    uint32_t zeros = 0u;

    if (!src && src_len > 0u)
        return -EINVAL;
    while (si < src_len) {
        uint8_t b = src[si];

        if (zeros == 2u) {
            if (b == 0x03u) {
                if (si + 1u >= src_len || src[si + 1u] > 0x03u)
                    return -EBADMSG;
                zeros = 0u;
                si++;
                continue;
            }
            if (b == 0x00u || b == 0x01u || b == 0x02u)
                return -EBADMSG;
        }
        zeros = (b == 0x00u) ? (zeros + 1u) : 0u;
        si++;
    }
    return 0;
}

static uint32_t emul_count_at_bit(const uint32_t *emul_prefix, size_t rbsp_len, size_t bit_pos)
{
    size_t byte_idx = bit_pos >> 3;

    if (!emul_prefix || rbsp_len == 0u)
        return 0u;
    if (byte_idx >= rbsp_len)
        return emul_prefix[rbsp_len - 1u];
    return emul_prefix[byte_idx];
}

/* =========================================================================
 * Internal parser scratch & ITU-T H.265 syntax element parsers
 * ========================================================================= */

struct hevc_st_rps {
    uint8_t num_negative_pics;
    uint8_t num_positive_pics;
    uint8_t num_delta_pocs;
    int32_t delta_poc_s0[HEVC_MAX_RPS_PICS];
    int32_t delta_poc_s1[HEVC_MAX_RPS_PICS];
    uint8_t used_s0[HEVC_MAX_RPS_PICS];
    uint8_t used_s1[HEVC_MAX_RPS_PICS];
};

struct hevc_ptl {
    uint8_t  profile_space;
    uint8_t  tier_flag;
    uint8_t  profile_idc;
    uint32_t profile_compat_flags;
    uint8_t  progressive_source_flag;
    uint8_t  interlaced_source_flag;
    uint8_t  level_idc;
};

struct hevc_parse_scratch {
    bool                       vps_seen[XRING_VPU_HEVC_MAX_VPS];
    bool                       sps_seen[XRING_VPU_HEVC_MAX_SPS];
    bool                       pps_seen[XRING_VPU_HEVC_MAX_PPS];
    int                        vps_reject[XRING_VPU_HEVC_MAX_VPS];
    int                        sps_reject[XRING_VPU_HEVC_MAX_SPS];
    int                        pps_reject[XRING_VPU_HEVC_MAX_PPS];
    struct xring_vpu_hevc_vps  vps[XRING_VPU_HEVC_MAX_VPS];
    struct xring_vpu_hevc_sps  sps[XRING_VPU_HEVC_MAX_SPS];
    struct xring_vpu_hevc_pps  pps[XRING_VPU_HEVC_MAX_PPS];
    struct hevc_st_rps         sps_rps[XRING_VPU_HEVC_MAX_SPS][XRING_VPU_HEVC_MAX_ST_RPS];
    uint8_t                    rbsp_buf[HEVC_PARAM_RBSP_MAX_BYTES];
    uint32_t                   emul_prefix[HEVC_SLICE_HDR_RBSP_MAX_BYTES + 1u];
};

static int parse_profile_tier_level(struct hevc_bitreader *br,
                                    bool profile_present,
                                    uint8_t max_sub_layers_minus1,
                                    struct hevc_ptl *ptl)
{
    uint8_t sub_prof[7];
    uint8_t sub_lvl[7];
    uint32_t v = 0u;
    uint8_t i;
    int rc;

    if (max_sub_layers_minus1 > 6u)
        return -EBADMSG;
    memset(ptl, 0, sizeof(*ptl));
    memset(sub_prof, 0, sizeof(sub_prof));
    memset(sub_lvl, 0, sizeof(sub_lvl));

    if (profile_present) {
        rc = br_read_bits(br, 2u, &v);
        if (rc != 0)
            return rc;
        ptl->profile_space = (uint8_t)v;

        rc = br_read_bit(br, &ptl->tier_flag);
        if (rc != 0)
            return rc;

        rc = br_read_bits(br, 5u, &v);
        if (rc != 0)
            return rc;
        ptl->profile_idc = (uint8_t)v;

        rc = br_read_bits(br, 32u, &ptl->profile_compat_flags);
        if (rc != 0)
            return rc;

        rc = br_read_bit(br, &ptl->progressive_source_flag);
        if (rc != 0)
            return rc;
        rc = br_read_bit(br, &ptl->interlaced_source_flag);
        if (rc != 0)
            return rc;

        /* non_packed(1) + frame_only(1) + 44 constraint/reserved bits = 46 bits. */
        rc = br_skip_bits(br, 46u);
        if (rc != 0)
            return rc;
    }

    rc = br_read_bits(br, 8u, &v);
    if (rc != 0)
        return rc;
    ptl->level_idc = (uint8_t)v;

    for (i = 0u; i < max_sub_layers_minus1; i++) {
        rc = br_read_bit(br, &sub_prof[i]);
        if (rc != 0)
            return rc;
        rc = br_read_bit(br, &sub_lvl[i]);
        if (rc != 0)
            return rc;
    }
    if (max_sub_layers_minus1 > 0u) {
        for (i = max_sub_layers_minus1; i < 8u; i++) {
            rc = br_skip_bits(br, 2u);
            if (rc != 0)
                return rc;
        }
    }
    for (i = 0u; i < max_sub_layers_minus1; i++) {
        if (sub_prof[i]) {
            rc = br_skip_bits(br, 88u);
            if (rc != 0)
                return rc;
        }
        if (sub_lvl[i]) {
            rc = br_skip_bits(br, 8u);
            if (rc != 0)
                return rc;
        }
    }
    return 0;
}

static int check_ptl_supported(const struct hevc_ptl *ptl)
{
    if (ptl->profile_space != 0u)
        return -ENOTSUP;
    if (ptl->profile_idc != XRING_VPU_HEVC_PROFILE_MAIN &&
        ptl->profile_idc != XRING_VPU_HEVC_PROFILE_MAIN10)
        return -ENOTSUP;
    if (ptl->interlaced_source_flag != 0u && ptl->progressive_source_flag == 0u)
        return -ENOTSUP;
    return 0;
}

/* Bounded syntax validation of scaling_list_data() (ITU-T H.265 7.3.4). */
static int skip_scaling_list_data(struct hevc_bitreader *br)
{
    uint32_t size_id;

    for (size_id = 0u; size_id < 4u; size_id++) {
        uint32_t step = (size_id == 3u) ? 3u : 1u;
        uint32_t matrix_id;

        for (matrix_id = 0u; matrix_id < 6u; matrix_id += step) {
            uint8_t pred_mode_flag = 0u;
            int rc = br_read_bit(br, &pred_mode_flag);

            if (rc != 0)
                return rc;
            if (!pred_mode_flag) {
                uint32_t delta = 0u;
                uint32_t max_delta = (size_id == 3u) ? (matrix_id / 3u) : matrix_id;
                rc = br_read_ue(br, &delta);
                if (rc != 0 || delta > max_delta)
                    return -EBADMSG;
            } else {
                uint32_t coef_num = 1u << (4u + (size_id << 1));
                uint32_t i;

                if (coef_num > 64u)
                    coef_num = 64u;
                if (size_id > 1u) {
                    int32_t dc_m8 = 0;
                    rc = br_read_se(br, &dc_m8);
                    if (rc != 0 || dc_m8 < -7 || dc_m8 > 247)
                        return -EBADMSG;
                }
                for (i = 0u; i < coef_num; i++) {
                    int32_t delta_coef = 0;
                    rc = br_read_se(br, &delta_coef);
                    if (rc != 0 || delta_coef < -128 || delta_coef > 127)
                        return -EBADMSG;
                }
            }
        }
    }
    return 0;
}

/* Full ITU-T H.265 7.3.7 st_ref_pic_set() parser with DPB overflow bounds. */
static int parse_st_ref_pic_set(struct hevc_bitreader *br,
                                uint32_t st_rps_idx,
                                uint32_t num_sps_rps,
                                uint32_t max_dpb_minus1,
                                const struct hevc_st_rps *prev_rps,
                                struct hevc_st_rps *out_rps)
{
    uint8_t inter_pred = 0u;
    uint32_t max_pics = (max_dpb_minus1 < HEVC_MAX_RPS_PICS) ? max_dpb_minus1 : HEVC_MAX_RPS_PICS;
    int rc;

    memset(out_rps, 0, sizeof(*out_rps));

    if (st_rps_idx != 0u) {
        rc = br_read_bit(br, &inter_pred);
        if (rc != 0)
            return rc;
    }

    if (inter_pred != 0u) {
        uint32_t delta_idx_minus1 = 0u;
        uint32_t ref_idx;
        const struct hevc_st_rps *rrps;
        uint8_t delta_rps_sign = 0u;
        uint32_t abs_delta_rps_m1 = 0u;
        int64_t delta_rps;
        uint8_t used_flag[HEVC_MAX_RPS_PICS + 1u];
        uint8_t use_delta[HEVC_MAX_RPS_PICS + 1u];
        uint32_t j;
        uint32_t n_neg = 0u;
        uint32_t n_pos = 0u;
        int32_t idx;

        if (st_rps_idx == num_sps_rps) {
            rc = br_read_ue(br, &delta_idx_minus1);
            if (rc != 0)
                return rc;
            if (delta_idx_minus1 >= st_rps_idx)
                return -EBADMSG;
        }
        ref_idx = st_rps_idx - (delta_idx_minus1 + 1u);
        if (!prev_rps || ref_idx >= num_sps_rps)
            return -EBADMSG;
        rrps = &prev_rps[ref_idx];
        if (rrps->num_delta_pocs > HEVC_MAX_RPS_PICS)
            return -EBADMSG;

        rc = br_read_bit(br, &delta_rps_sign);
        if (rc != 0)
            return rc;
        rc = br_read_ue(br, &abs_delta_rps_m1);
        if (rc != 0 || abs_delta_rps_m1 > 32767u)
            return -EBADMSG;

        delta_rps = (int64_t)(abs_delta_rps_m1 + 1u);
        if (delta_rps_sign != 0u)
            delta_rps = -delta_rps;

        memset(used_flag, 0, sizeof(used_flag));
        memset(use_delta, 0, sizeof(use_delta));
        for (j = 0u; j <= rrps->num_delta_pocs; j++) {
            rc = br_read_bit(br, &used_flag[j]);
            if (rc != 0)
                return rc;
            if (used_flag[j] == 0u) {
                rc = br_read_bit(br, &use_delta[j]);
                if (rc != 0)
                    return rc;
            } else {
                use_delta[j] = 1u;
            }
        }

        /* Derive negative pictures (ITU-T H.265 7.4.8 Eq. 7-59). */
        for (idx = (int32_t)rrps->num_positive_pics - 1; idx >= 0; idx--) {
            uint32_t k = (uint32_t)rrps->num_negative_pics + (uint32_t)idx;
            int64_t dpoc = (int64_t)rrps->delta_poc_s1[idx] + delta_rps;

            if (dpoc < 0 && use_delta[k] != 0u) {
                if (n_neg >= max_pics || dpoc < INT32_MIN)
                    return -EBADMSG;
                out_rps->delta_poc_s0[n_neg] = (int32_t)dpoc;
                out_rps->used_s0[n_neg] = used_flag[k];
                n_neg++;
            }
        }
        if (delta_rps < 0 && use_delta[rrps->num_delta_pocs] != 0u) {
            if (n_neg >= max_pics || delta_rps < INT32_MIN)
                return -EBADMSG;
            out_rps->delta_poc_s0[n_neg] = (int32_t)delta_rps;
            out_rps->used_s0[n_neg] = used_flag[rrps->num_delta_pocs];
            n_neg++;
        }
        for (j = 0u; j < rrps->num_negative_pics; j++) {
            int64_t dpoc = (int64_t)rrps->delta_poc_s0[j] + delta_rps;

            if (dpoc < 0 && use_delta[j] != 0u) {
                if (n_neg >= max_pics || dpoc < INT32_MIN)
                    return -EBADMSG;
                out_rps->delta_poc_s0[n_neg] = (int32_t)dpoc;
                out_rps->used_s0[n_neg] = used_flag[j];
                n_neg++;
            }
        }

        /* Derive positive pictures (ITU-T H.265 7.4.8 Eq. 7-61). */
        for (idx = (int32_t)rrps->num_negative_pics - 1; idx >= 0; idx--) {
            int64_t dpoc = (int64_t)rrps->delta_poc_s0[idx] + delta_rps;

            if (dpoc > 0 && use_delta[idx] != 0u) {
                if (n_neg + n_pos >= max_pics || dpoc > INT32_MAX)
                    return -EBADMSG;
                out_rps->delta_poc_s1[n_pos] = (int32_t)dpoc;
                out_rps->used_s1[n_pos] = used_flag[idx];
                n_pos++;
            }
        }
        if (delta_rps > 0 && use_delta[rrps->num_delta_pocs] != 0u) {
            if (n_neg + n_pos >= max_pics || delta_rps > INT32_MAX)
                return -EBADMSG;
            out_rps->delta_poc_s1[n_pos] = (int32_t)delta_rps;
            out_rps->used_s1[n_pos] = used_flag[rrps->num_delta_pocs];
            n_pos++;
        }
        for (j = 0u; j < rrps->num_positive_pics; j++) {
            uint32_t k = (uint32_t)rrps->num_negative_pics + j;
            int64_t dpoc = (int64_t)rrps->delta_poc_s1[j] + delta_rps;

            if (dpoc > 0 && use_delta[k] != 0u) {
                if (n_neg + n_pos >= max_pics || dpoc > INT32_MAX)
                    return -EBADMSG;
                out_rps->delta_poc_s1[n_pos] = (int32_t)dpoc;
                out_rps->used_s1[n_pos] = used_flag[k];
                n_pos++;
            }
        }

        out_rps->num_negative_pics = (uint8_t)n_neg;
        out_rps->num_positive_pics = (uint8_t)n_pos;
        out_rps->num_delta_pocs = (uint8_t)(n_neg + n_pos);
    } else {
        uint32_t n_neg = 0u;
        uint32_t n_pos = 0u;
        uint32_t i;
        int64_t prev_neg = 0;
        int64_t prev_pos = 0;

        rc = br_read_ue(br, &n_neg);
        if (rc != 0)
            return rc;
        rc = br_read_ue(br, &n_pos);
        if (rc != 0)
            return rc;
        if (n_neg > max_pics || n_pos > max_pics || n_neg + n_pos > max_pics)
            return -EBADMSG;

        for (i = 0u; i < n_neg; i++) {
            uint32_t dm1 = 0u;
            uint8_t used = 0u;

            rc = br_read_ue(br, &dm1);
            if (rc != 0 || dm1 > 32767u)
                return -EBADMSG;
            rc = br_read_bit(br, &used);
            if (rc != 0)
                return rc;
            prev_neg -= (int64_t)(dm1 + 1u);
            if (prev_neg < INT32_MIN)
                return -EBADMSG;
            out_rps->delta_poc_s0[i] = (int32_t)prev_neg;
            out_rps->used_s0[i] = used;
        }
        for (i = 0u; i < n_pos; i++) {
            uint32_t dm1 = 0u;
            uint8_t used = 0u;

            rc = br_read_ue(br, &dm1);
            if (rc != 0 || dm1 > 32767u)
                return -EBADMSG;
            rc = br_read_bit(br, &used);
            if (rc != 0)
                return rc;
            prev_pos += (int64_t)(dm1 + 1u);
            if (prev_pos > INT32_MAX)
                return -EBADMSG;
            out_rps->delta_poc_s1[i] = (int32_t)prev_pos;
            out_rps->used_s1[i] = used;
        }
        out_rps->num_negative_pics = (uint8_t)n_neg;
        out_rps->num_positive_pics = (uint8_t)n_pos;
        out_rps->num_delta_pocs = (uint8_t)(n_neg + n_pos);
    }

    return 0;
}

/* Parse VUI parameters (ITU-T H.265 Annex E.2.1); stops safely before optional HRD or field_seq=1. */
static int parse_vui_parameters(struct hevc_bitreader *br,
                                uint8_t *out_field_seq,
                                bool *out_complete)
{
    uint8_t flag = 0u;
    uint32_t v = 0u;
    int rc;

    *out_field_seq = 0u;
    *out_complete = false;

    /* aspect_ratio_info_present_flag */
    rc = br_read_bit(br, &flag);
    if (rc != 0)
        return rc;
    if (flag) {
        rc = br_read_bits(br, 8u, &v);
        if (rc != 0)
            return rc;
        if (v == 255u) { /* EXTENDED_SAR */
            rc = br_skip_bits(br, 32u);
            if (rc != 0)
                return rc;
        }
    }

    /* overscan_info_present_flag */
    rc = br_read_bit(br, &flag);
    if (rc != 0)
        return rc;
    if (flag) {
        rc = br_skip_bits(br, 1u);
        if (rc != 0)
            return rc;
    }

    /* video_signal_type_present_flag */
    rc = br_read_bit(br, &flag);
    if (rc != 0)
        return rc;
    if (flag) {
        uint8_t desc = 0u;
        rc = br_skip_bits(br, 4u); /* video_format(3) + video_full_range_flag(1) */
        if (rc != 0)
            return rc;
        rc = br_read_bit(br, &desc);
        if (rc != 0)
            return rc;
        if (desc) {
            rc = br_skip_bits(br, 24u); /* primaries(8) + transfer(8) + matrix(8) */
            if (rc != 0)
                return rc;
        }
    }

    /* chroma_loc_info_present_flag */
    rc = br_read_bit(br, &flag);
    if (rc != 0)
        return rc;
    if (flag) {
        uint32_t top = 0u;
        uint32_t bot = 0u;
        rc = br_read_ue(br, &top);
        if (rc != 0 || top > 5u)
            return -EBADMSG;
        rc = br_read_ue(br, &bot);
        if (rc != 0 || bot > 5u)
            return -EBADMSG;
    }

    /* neutral_chroma_indication_flag */
    rc = br_skip_bits(br, 1u);
    if (rc != 0)
        return rc;

    /* field_seq_flag */
    rc = br_read_bit(br, out_field_seq);
    if (rc != 0)
        return rc;
    if (*out_field_seq != 0u)
        return 0;

    /* frame_field_info_present_flag */
    rc = br_skip_bits(br, 1u);
    if (rc != 0)
        return rc;

    /* default_display_window_flag */
    rc = br_read_bit(br, &flag);
    if (rc != 0)
        return rc;
    if (flag) {
        uint32_t dw = 0u;
        uint32_t k;
        for (k = 0u; k < 4u; k++) {
            rc = br_read_ue(br, &dw);
            if (rc != 0)
                return rc;
        }
    }

    /* vui_timing_info_present_flag */
    rc = br_read_bit(br, &flag);
    if (rc != 0)
        return rc;
    if (flag) {
        uint32_t num_units = 0u;
        uint32_t time_scale = 0u;
        uint8_t poc_prop = 0u;
        uint8_t hrd_present = 0u;

        rc = br_read_bits(br, 32u, &num_units);
        if (rc == 0)
            rc = br_read_bits(br, 32u, &time_scale);
        if (rc != 0 || num_units == 0u || time_scale == 0u)
            return -EBADMSG;
        rc = br_read_bit(br, &poc_prop);
        if (rc != 0)
            return rc;
        if (poc_prop) {
            rc = br_read_ue(br, &v);
            if (rc != 0)
                return rc;
        }
        rc = br_read_bit(br, &hrd_present);
        if (rc != 0)
            return rc;
        if (hrd_present)
            return 0;
    }

    /* bitstream_restriction_flag */
    rc = br_read_bit(br, &flag);
    if (rc != 0)
        return rc;
    if (flag) {
        uint32_t min_seg = 0u;
        uint32_t max_bytes = 0u;
        uint32_t max_bits = 0u;
        uint32_t mv_h = 0u;
        uint32_t mv_v = 0u;

        rc = br_skip_bits(br, 3u); /* tiles_fixed + mv_over_pic + restricted_rpl */
        if (rc == 0) rc = br_read_ue(br, &min_seg);
        if (rc == 0) rc = br_read_ue(br, &max_bytes);
        if (rc == 0) rc = br_read_ue(br, &max_bits);
        if (rc == 0) rc = br_read_ue(br, &mv_h);
        if (rc == 0) rc = br_read_ue(br, &mv_v);
        if (rc != 0 || min_seg > 4095u || max_bytes > 16u || max_bits > 16u ||
            mv_h > 16u || mv_v > 16u)
            return -EBADMSG;
    }

    *out_complete = true;
    return 0;
}

static int parse_vps_rbsp(const uint8_t *rbsp, size_t len,
                          struct xring_vpu_hevc_vps *out, int *out_reject)
{
    struct hevc_bitreader br;
    struct hevc_ptl ptl;
    uint32_t v = 0u;
    uint8_t sub_order = 0u;
    uint32_t max_layer_id = 0u;
    uint32_t num_layer_sets_m1 = 0u;
    uint8_t timing_present = 0u;
    uint32_t prev_buf = 0u;
    uint32_t prev_reord = 0u;
    bool have_prev = false;
    uint8_t i;
    int reject = 0;
    int rc;

    memset(out, 0, sizeof(*out));
    *out_reject = 0;
    rc = br_init(&br, rbsp, len);
    if (rc != 0)
        return rc;

    rc = br_read_bits(&br, 4u, &v);
    if (rc != 0)
        return rc;
    out->vps_id = (uint8_t)v;

    rc = br_read_bit(&br, &out->base_layer_internal_flag);
    if (rc == 0)
        rc = br_read_bit(&br, &out->base_layer_available_flag);
    if (rc != 0)
        return rc;
    if (out->base_layer_internal_flag == 0u || out->base_layer_available_flag == 0u)
        reject = -ENOTSUP;

    rc = br_read_bits(&br, 6u, &v);
    if (rc != 0)
        return rc;
    out->max_layers_minus1 = (uint8_t)v;
    if (out->max_layers_minus1 != 0u && reject == 0)
        reject = -ENOTSUP;

    rc = br_read_bits(&br, 3u, &v);
    if (rc != 0 || v > 6u)
        return -EBADMSG;
    out->max_sub_layers_minus1 = (uint8_t)v;

    rc = br_read_bit(&br, &out->temporal_id_nesting_flag);
    if (rc != 0)
        return rc;
    if (out->max_sub_layers_minus1 == 0u && out->temporal_id_nesting_flag != 1u)
        return -EBADMSG;

    rc = br_read_bits(&br, 16u, &v);
    if (rc != 0 || v != 0xFFFFu)
        return -EBADMSG;

    rc = parse_profile_tier_level(&br, true, out->max_sub_layers_minus1, &ptl);
    if (rc != 0)
        return rc;
    out->general_profile_space = ptl.profile_space;
    out->general_tier_flag = ptl.tier_flag;
    out->general_profile_idc = ptl.profile_idc;
    out->general_level_idc = ptl.level_idc;
    out->general_progressive_source_flag = ptl.progressive_source_flag;
    out->general_interlaced_source_flag = ptl.interlaced_source_flag;
    out->general_profile_compatibility_flags = ptl.profile_compat_flags;
    if (reject == 0)
        reject = check_ptl_supported(&ptl);

    rc = br_read_bit(&br, &sub_order);
    if (rc != 0)
        return rc;
    for (i = sub_order ? 0u : out->max_sub_layers_minus1; i <= out->max_sub_layers_minus1; i++) {
        uint32_t buf_m1 = 0u;
        uint32_t reord = 0u;
        uint32_t lat_p1 = 0u;

        rc = br_read_ue(&br, &buf_m1);
        if (rc == 0)
            rc = br_read_ue(&br, &reord);
        if (rc == 0)
            rc = br_read_ue(&br, &lat_p1);
        if (rc != 0)
            return rc;
        if (reord > buf_m1)
            return -EBADMSG;
        if (have_prev && (buf_m1 < prev_buf || reord < prev_reord))
            return -EBADMSG;
        if (buf_m1 > 15u && reject == 0)
            reject = -ENOTSUP;
        prev_buf = buf_m1;
        prev_reord = reord;
        have_prev = true;
    }

    rc = br_read_bits(&br, 6u, &max_layer_id);
    if (rc != 0)
        return rc;
    rc = br_read_ue(&br, &num_layer_sets_m1);
    if (rc != 0 || num_layer_sets_m1 >= HEVC_MAX_LAYER_SETS)
        return -EBADMSG;
    if (num_layer_sets_m1 > 0u) {
        size_t skip_bits = 0u;
        if (!mul_size_checked((size_t)num_layer_sets_m1, (size_t)(max_layer_id + 1u), &skip_bits))
            return -EBADMSG;
        rc = br_skip_bits(&br, skip_bits);
        if (rc != 0)
            return rc;
    }

    rc = br_read_bit(&br, &timing_present);
    if (rc != 0)
        return rc;
    {
        uint32_t num_hrd = 0u;

        if (timing_present) {
            uint32_t num_units = 0u;
            uint32_t time_scale = 0u;
            uint8_t poc_prop = 0u;

            rc = br_read_bits(&br, 32u, &num_units);
            if (rc == 0)
                rc = br_read_bits(&br, 32u, &time_scale);
            if (rc != 0 || num_units == 0u || time_scale == 0u)
                return -EBADMSG;
            rc = br_read_bit(&br, &poc_prop);
            if (rc != 0)
                return rc;
            if (poc_prop) {
                rc = br_read_ue(&br, &v);
                if (rc != 0)
                    return rc;
            }
            rc = br_read_ue(&br, &num_hrd);
            if (rc != 0 || num_hrd > num_layer_sets_m1 + 1u)
                return -EBADMSG;
        }
        if (!timing_present || num_hrd == 0u) {
            uint8_t vps_ext = 0u;

            rc = br_read_bit(&br, &vps_ext);
            if (rc != 0)
                return rc;
            if (vps_ext != 0u) {
                if (reject == 0)
                    reject = -ENOTSUP;
            } else {
                rc = br_check_rbsp_trailing_bits(&br);
                if (rc != 0)
                    return rc;
            }
        }
    }

    *out_reject = reject;
    return 0;
}

static int parse_sps_rbsp(const uint8_t *rbsp, size_t len,
                          struct xring_vpu_hevc_sps *out,
                          struct hevc_st_rps out_rps[XRING_VPU_HEVC_MAX_ST_RPS],
                          int *out_reject)
{
    struct hevc_bitreader br;
    struct hevc_ptl ptl;
    uint32_t v = 0u;
    uint32_t chroma_fmt = 0u;
    uint32_t pic_w = 0u;
    uint32_t pic_h = 0u;
    uint32_t bd_l_m8 = 0u;
    uint32_t bd_c_m8 = 0u;
    uint32_t poc_m4 = 0u;
    uint8_t sub_order = 0u;
    uint32_t prev_buf = 0u;
    uint32_t prev_reord = 0u;
    bool have_prev = false;
    uint32_t min_cb_m3 = 0u;
    uint32_t diff_cb = 0u;
    uint32_t min_tb_m2 = 0u;
    uint32_t diff_tb = 0u;
    uint32_t depth_inter = 0u;
    uint32_t depth_intra = 0u;
    uint32_t num_st_rps = 0u;
    uint32_t i;
    int reject = 0;
    int rc;

    memset(out, 0, sizeof(*out));
    memset(out_rps, 0, XRING_VPU_HEVC_MAX_ST_RPS * sizeof(out_rps[0]));
    *out_reject = 0;

    rc = br_init(&br, rbsp, len);
    if (rc != 0)
        return rc;

    rc = br_read_bits(&br, 4u, &v);
    if (rc != 0)
        return rc;
    out->vps_id = (uint8_t)v;

    rc = br_read_bits(&br, 3u, &v);
    if (rc != 0 || v > 6u)
        return -EBADMSG;
    out->max_sub_layers_minus1 = (uint8_t)v;

    rc = br_read_bit(&br, &out->temporal_id_nesting_flag);
    if (rc != 0)
        return rc;
    if (out->max_sub_layers_minus1 == 0u && out->temporal_id_nesting_flag != 1u)
        return -EBADMSG;

    rc = parse_profile_tier_level(&br, true, out->max_sub_layers_minus1, &ptl);
    if (rc != 0)
        return rc;
    out->general_profile_space = ptl.profile_space;
    out->general_tier_flag = ptl.tier_flag;
    out->general_profile_idc = ptl.profile_idc;
    out->general_level_idc = ptl.level_idc;
    out->general_progressive_source_flag = ptl.progressive_source_flag;
    out->general_interlaced_source_flag = ptl.interlaced_source_flag;
    out->general_profile_compatibility_flags = ptl.profile_compat_flags;
    reject = check_ptl_supported(&ptl);

    rc = br_read_ue(&br, &v);
    if (rc != 0 || v >= XRING_VPU_HEVC_MAX_SPS)
        return -EBADMSG;
    out->sps_id = (uint8_t)v;

    rc = br_read_ue(&br, &chroma_fmt);
    if (rc != 0 || chroma_fmt > 3u)
        return -EBADMSG;
    out->chroma_format_idc = (uint8_t)chroma_fmt;
    if (chroma_fmt == 3u) {
        rc = br_read_bit(&br, &out->separate_colour_plane_flag);
        if (rc != 0)
            return rc;
    }
    if (chroma_fmt != 1u && reject == 0)
        reject = -ENOTSUP;

    rc = br_read_ue(&br, &pic_w);
    if (rc == 0)
        rc = br_read_ue(&br, &pic_h);
    if (rc != 0 || pic_w == 0u || pic_h == 0u)
        return -EBADMSG;
    out->pic_width_in_luma_samples = pic_w;
    out->pic_height_in_luma_samples = pic_h;
    if ((pic_w < XRING_VPU_HEVC_MIN_DIM || pic_w > XRING_VPU_HEVC_MAX_DIM ||
         pic_h < XRING_VPU_HEVC_MIN_DIM || pic_h > XRING_VPU_HEVC_MAX_DIM) &&
        reject == 0)
        reject = -ENOTSUP;

    rc = br_read_bit(&br, &out->conformance_window_flag);
    if (rc != 0)
        return rc;
    if (out->conformance_window_flag) {
        uint32_t sub_w = (chroma_fmt == 1u || chroma_fmt == 2u) ? 2u : 1u;
        uint32_t sub_h = (chroma_fmt == 1u) ? 2u : 1u;
        uint32_t cl = 0u, cr = 0u, ct = 0u, cb = 0u;
        uint32_t sum_h = 0u, sum_v = 0u;

        rc = br_read_ue(&br, &cl);
        if (rc == 0) rc = br_read_ue(&br, &cr);
        if (rc == 0) rc = br_read_ue(&br, &ct);
        if (rc == 0) rc = br_read_ue(&br, &cb);
        if (rc != 0)
            return rc;
        out->conf_win_left_offset = cl;
        out->conf_win_right_offset = cr;
        out->conf_win_top_offset = ct;
        out->conf_win_bottom_offset = cb;

        if (cl > UINT32_MAX / sub_w || cr > UINT32_MAX / sub_w ||
            ct > UINT32_MAX / sub_h || cb > UINT32_MAX / sub_h)
            return -EBADMSG;
        if (!add_u32_checked(cl * sub_w, cr * sub_w, &sum_h) ||
            !add_u32_checked(ct * sub_h, cb * sub_h, &sum_v) ||
            sum_h >= pic_w || sum_v >= pic_h)
            return -EBADMSG;
        out->crop_x = cl * sub_w;
        out->crop_y = ct * sub_h;
        out->display_width = pic_w - sum_h;
        out->display_height = pic_h - sum_v;
    } else {
        out->display_width = pic_w;
        out->display_height = pic_h;
    }
    if ((out->display_width < XRING_VPU_HEVC_MIN_DISP_DIM ||
         out->display_height < XRING_VPU_HEVC_MIN_DISP_DIM ||
         (out->display_width & 1u) != 0u ||
         (out->display_height & 1u) != 0u) &&
        reject == 0)
        reject = -ENOTSUP;

    rc = br_read_ue(&br, &bd_l_m8);
    if (rc == 0)
        rc = br_read_ue(&br, &bd_c_m8);
    if (rc != 0 || bd_l_m8 > 8u || bd_c_m8 > 8u)
        return -EBADMSG;
    out->bit_depth_luma_minus8 = (uint8_t)bd_l_m8;
    out->bit_depth_chroma_minus8 = (uint8_t)bd_c_m8;
    if (!((bd_l_m8 == 0u && bd_c_m8 == 0u) || (bd_l_m8 == 2u && bd_c_m8 == 2u))) {
        if (reject == 0)
            reject = -ENOTSUP;
    } else if (out->general_profile_idc == XRING_VPU_HEVC_PROFILE_MAIN && bd_l_m8 != 0u) {
        if (reject == 0)
            reject = -ENOTSUP;
    }

    rc = br_read_ue(&br, &poc_m4);
    if (rc != 0 || poc_m4 > 12u)
        return -EBADMSG;
    out->log2_max_pic_order_cnt_lsb_minus4 = (uint8_t)poc_m4;

    rc = br_read_bit(&br, &sub_order);
    if (rc != 0)
        return rc;
    for (i = sub_order ? 0u : out->max_sub_layers_minus1; i <= out->max_sub_layers_minus1; i++) {
        uint32_t buf_m1 = 0u;
        uint32_t reord = 0u;
        uint32_t lat_p1 = 0u;

        rc = br_read_ue(&br, &buf_m1);
        if (rc == 0)
            rc = br_read_ue(&br, &reord);
        if (rc == 0)
            rc = br_read_ue(&br, &lat_p1);
        if (rc != 0)
            return rc;
        if (reord > buf_m1)
            return -EBADMSG;
        if (have_prev && (buf_m1 < prev_buf || reord < prev_reord))
            return -EBADMSG;
        if (buf_m1 > 15u && reject == 0)
            reject = -ENOTSUP;
        if (i == out->max_sub_layers_minus1)
            out->max_dec_pic_buffering_minus1 = (buf_m1 > 255u) ? 255u : (uint8_t)buf_m1;
        prev_buf = buf_m1;
        prev_reord = reord;
        have_prev = true;
    }

    rc = br_read_ue(&br, &min_cb_m3);
    if (rc == 0) rc = br_read_ue(&br, &diff_cb);
    if (rc != 0 || min_cb_m3 > 3u || diff_cb > 3u)
        return -EBADMSG;
    out->log2_min_cb_size = (uint8_t)(min_cb_m3 + 3u);
    out->log2_max_cb_size = (uint8_t)(out->log2_min_cb_size + diff_cb);
    if (out->log2_max_cb_size < 4u || out->log2_max_cb_size > 6u)
        return -EBADMSG;

    {
        uint32_t min_cb = 1u << out->log2_min_cb_size;
        uint32_t ctb_sz = 1u << out->log2_max_cb_size;

        if ((pic_w & (min_cb - 1u)) != 0u || (pic_h & (min_cb - 1u)) != 0u ||
            pic_w > UINT32_MAX - (ctb_sz - 1u) || pic_h > UINT32_MAX - (ctb_sz - 1u))
            return -EBADMSG;
        out->pic_width_in_cbs = pic_w >> out->log2_min_cb_size;
        out->pic_height_in_cbs = pic_h >> out->log2_min_cb_size;
        out->pic_width_in_ctbs = (pic_w + ctb_sz - 1u) >> out->log2_max_cb_size;
        out->pic_height_in_ctbs = (pic_h + ctb_sz - 1u) >> out->log2_max_cb_size;
        out->partial_ctb_x = ((pic_w & (ctb_sz - 1u)) != 0u) ? 1u : 0u;
        out->partial_ctb_y = ((pic_h & (ctb_sz - 1u)) != 0u) ? 1u : 0u;
    }

    rc = br_read_ue(&br, &min_tb_m2);
    if (rc == 0) rc = br_read_ue(&br, &diff_tb);
    if (rc != 0 || min_tb_m2 > 3u || diff_tb > 3u)
        return -EBADMSG;
    out->log2_min_tb_size = (uint8_t)(min_tb_m2 + 2u);
    out->log2_max_tb_size = (uint8_t)(out->log2_min_tb_size + diff_tb);
    if (out->log2_min_tb_size >= out->log2_min_cb_size ||
        out->log2_max_tb_size > 5u ||
        out->log2_max_tb_size > out->log2_max_cb_size)
        return -EBADMSG;

    rc = br_read_ue(&br, &depth_inter);
    if (rc == 0) rc = br_read_ue(&br, &depth_intra);
    if (rc != 0)
        return rc;
    {
        uint32_t max_depth = (uint32_t)(out->log2_max_cb_size - out->log2_min_tb_size);
        if (depth_inter > max_depth || depth_intra > max_depth ||
            depth_inter > 4u || depth_intra > 4u)
            return -EBADMSG;
    }
    out->max_transform_hierarchy_depth_inter = (uint8_t)depth_inter;
    out->max_transform_hierarchy_depth_intra = (uint8_t)depth_intra;

    rc = br_read_bit(&br, &out->scaling_list_enabled_flag);
    if (rc != 0)
        return rc;
    if (out->scaling_list_enabled_flag) {
        uint8_t sps_sl_present = 0u;
        rc = br_read_bit(&br, &sps_sl_present);
        if (rc != 0)
            return rc;
        if (sps_sl_present) {
            rc = skip_scaling_list_data(&br);
            if (rc != 0)
                return rc;
        }
        /* #272 independent spec leaves scaling_list transpose matrix layout out of phase 1. */
        if (reject == 0)
            reject = -ENOTSUP;
    }

    rc = br_read_bit(&br, &out->amp_enabled_flag);
    if (rc == 0) rc = br_read_bit(&br, &out->sample_adaptive_offset_enabled_flag);
    if (rc == 0) rc = br_read_bit(&br, &out->pcm_enabled_flag);
    if (rc != 0)
        return rc;

    if (out->pcm_enabled_flag) {
        uint32_t pcm_bd_l_m1 = 0u;
        uint32_t pcm_bd_c_m1 = 0u;
        uint32_t min_pcm_m3 = 0u;
        uint32_t diff_pcm = 0u;
        uint32_t bd_l = 8u + bd_l_m8;
        uint32_t bd_c = 8u + bd_c_m8;
        uint32_t max_pcm_cap = (out->log2_max_cb_size < 5u) ? out->log2_max_cb_size : 5u;

        rc = br_read_bits(&br, 4u, &pcm_bd_l_m1);
        if (rc == 0) rc = br_read_bits(&br, 4u, &pcm_bd_c_m1);
        if (rc == 0) rc = br_read_ue(&br, &min_pcm_m3);
        if (rc == 0) rc = br_read_ue(&br, &diff_pcm);
        if (rc == 0) rc = br_read_bit(&br, &out->pcm_loop_filter_disabled_flag);
        if (rc != 0)
            return rc;
        if (pcm_bd_l_m1 + 1u > bd_l || pcm_bd_c_m1 + 1u > bd_c ||
            min_pcm_m3 > 2u || diff_pcm > 2u)
            return -EBADMSG;
        out->pcm_sample_bit_depth_luma = (uint8_t)(pcm_bd_l_m1 + 1u);
        out->pcm_sample_bit_depth_chroma = (uint8_t)(pcm_bd_c_m1 + 1u);
        out->log2_min_pcm_cb_size = (uint8_t)(min_pcm_m3 + 3u);
        out->log2_max_pcm_cb_size = (uint8_t)(out->log2_min_pcm_cb_size + diff_pcm);
        if (out->log2_min_pcm_cb_size < out->log2_min_cb_size ||
            out->log2_max_pcm_cb_size > max_pcm_cap)
            return -EBADMSG;
    }

    rc = br_read_ue(&br, &num_st_rps);
    if (rc != 0 || num_st_rps > XRING_VPU_HEVC_MAX_ST_RPS)
        return -EBADMSG;
    out->num_short_term_ref_pic_sets = (uint8_t)num_st_rps;
    {
        uint32_t rps_cap = (prev_buf > 15u) ? 16u : prev_buf;
        for (i = 0u; i < num_st_rps; i++) {
            rc = parse_st_ref_pic_set(&br, i, num_st_rps, rps_cap, out_rps, &out_rps[i]);
            if (rc != 0)
                return rc;
        }
    }

    rc = br_read_bit(&br, &out->long_term_ref_pics_present_flag);
    if (rc != 0)
        return rc;
    if (out->long_term_ref_pics_present_flag) {
        uint32_t num_lt = 0u;
        uint32_t poc_bits = poc_m4 + 4u;

        rc = br_read_ue(&br, &num_lt);
        if (rc != 0 || num_lt > XRING_VPU_HEVC_MAX_LT_RPS_SPS)
            return -EBADMSG;
        out->num_long_term_ref_pics_sps = (uint8_t)num_lt;
        for (i = 0u; i < num_lt; i++) {
            rc = br_skip_bits(&br, (size_t)(poc_bits + 1u));
            if (rc != 0)
                return rc;
        }
    }

    rc = br_read_bit(&br, &out->sps_temporal_mvp_enabled_flag);
    if (rc == 0) rc = br_read_bit(&br, &out->strong_intra_smoothing_enabled_flag);
    if (rc == 0) rc = br_read_bit(&br, &out->vui_parameters_present_flag);
    if (rc != 0)
        return rc;

    {
        bool check_sps_tail = true;

        if (out->vui_parameters_present_flag) {
            bool vui_complete = false;

            rc = parse_vui_parameters(&br, &out->vui_field_seq_flag, &vui_complete);
            if (rc != 0)
                return rc;
            if (out->vui_field_seq_flag != 0u && reject == 0)
                reject = -ENOTSUP;
            check_sps_tail = vui_complete;
        }
        if (check_sps_tail) {
            uint8_t sps_ext = 0u;

            rc = br_read_bit(&br, &sps_ext);
            if (rc != 0)
                return rc;
            if (sps_ext != 0u) {
                uint32_t ext_flags = 0u;

                rc = br_read_bits(&br, 8u, &ext_flags);
                if (rc != 0)
                    return rc;
                if (ext_flags != 0u) {
                    if (reject == 0)
                        reject = -ENOTSUP;
                } else {
                    rc = br_check_rbsp_trailing_bits(&br);
                    if (rc != 0)
                        return rc;
                }
            } else {
                rc = br_check_rbsp_trailing_bits(&br);
                if (rc != 0)
                    return rc;
            }
        }
    }

    *out_reject = reject;
    return 0;
}

static int parse_pps_rbsp(const uint8_t *rbsp, size_t len,
                          struct xring_vpu_hevc_pps *out, int *out_reject)
{
    struct hevc_bitreader br;
    uint32_t v = 0u;
    int32_t sv = 0;
    int reject = 0;
    int rc;

    memset(out, 0, sizeof(*out));
    *out_reject = 0;

    rc = br_init(&br, rbsp, len);
    if (rc != 0)
        return rc;

    rc = br_read_ue(&br, &v);
    if (rc != 0 || v >= XRING_VPU_HEVC_MAX_PPS)
        return -EBADMSG;
    out->pps_id = (uint8_t)v;

    rc = br_read_ue(&br, &v);
    if (rc != 0 || v >= XRING_VPU_HEVC_MAX_SPS)
        return -EBADMSG;
    out->sps_id = (uint8_t)v;

    rc = br_read_bit(&br, &out->dependent_slice_segments_enabled_flag);
    if (rc == 0) rc = br_read_bit(&br, &out->output_flag_present_flag);
    if (rc == 0) rc = br_read_bits(&br, 3u, &v);
    if (rc != 0)
        return rc;
    out->num_extra_slice_header_bits = (uint8_t)v;

    rc = br_read_bit(&br, &out->sign_data_hiding_enabled_flag);
    if (rc == 0) rc = br_read_bit(&br, &out->cabac_init_present_flag);
    if (rc != 0)
        return rc;

    rc = br_read_ue(&br, &v);
    if (rc != 0 || v > 14u)
        return -EBADMSG;
    out->num_ref_idx_l0_default_active_minus1 = (uint8_t)v;

    rc = br_read_ue(&br, &v);
    if (rc != 0 || v > 14u)
        return -EBADMSG;
    out->num_ref_idx_l1_default_active_minus1 = (uint8_t)v;

    /* Exact bit-depth-dependent lower bound (-26 or -38) is validated against SPS later. */
    rc = br_read_se(&br, &sv);
    if (rc != 0 || sv < -74 || sv > 25)
        return -EBADMSG;
    out->init_qp_minus26 = (int8_t)sv;

    rc = br_read_bit(&br, &out->constrained_intra_pred_flag);
    if (rc == 0) rc = br_read_bit(&br, &out->transform_skip_enabled_flag);
    if (rc == 0) rc = br_read_bit(&br, &out->cu_qp_delta_enabled_flag);
    if (rc != 0)
        return rc;
    if (out->cu_qp_delta_enabled_flag) {
        rc = br_read_ue(&br, &v);
        if (rc != 0 || v > 3u)
            return -EBADMSG;
        out->diff_cu_qp_delta_depth = (uint8_t)v;
    }

    rc = br_read_se(&br, &sv);
    if (rc != 0 || sv < -12 || sv > 12)
        return -EBADMSG;
    out->pps_cb_qp_offset = (int8_t)sv;

    rc = br_read_se(&br, &sv);
    if (rc != 0 || sv < -12 || sv > 12)
        return -EBADMSG;
    out->pps_cr_qp_offset = (int8_t)sv;

    rc = br_read_bit(&br, &out->pps_slice_chroma_qp_offsets_present_flag);
    if (rc == 0) rc = br_read_bit(&br, &out->weighted_pred_flag);
    if (rc == 0) rc = br_read_bit(&br, &out->weighted_bipred_flag);
    if (rc == 0) rc = br_read_bit(&br, &out->transquant_bypass_enabled_flag);
    if (rc == 0) rc = br_read_bit(&br, &out->tiles_enabled_flag);
    if (rc == 0) rc = br_read_bit(&br, &out->entropy_coding_sync_enabled_flag);
    if (rc != 0)
        return rc;

    if (out->tiles_enabled_flag) {
        uint32_t cols_m1 = 0u;
        uint32_t rows_m1 = 0u;
        uint8_t uniform = 0u;
        uint32_t sum_w = 0u;
        uint32_t sum_h = 0u;
        uint32_t i;

        rc = br_read_ue(&br, &cols_m1);
        if (rc == 0) rc = br_read_ue(&br, &rows_m1);
        if (rc != 0)
            return rc;
        /* H.265 7.4.3.3.1 forbids 1x1 when tiles_enabled_flag=1; VC9000D max is 64x31. */
        if ((cols_m1 == 0u && rows_m1 == 0u) ||
            cols_m1 >= XRING_VPU_HEVC_MAX_TILE_COLS_HW ||
            rows_m1 >= XRING_VPU_HEVC_MAX_TILE_ROWS_HW)
            return -EBADMSG;
        out->num_tile_columns_minus1 = (uint8_t)cols_m1;
        out->num_tile_rows_minus1 = (uint8_t)rows_m1;

        rc = br_read_bit(&br, &uniform);
        if (rc != 0)
            return rc;
        out->uniform_spacing_flag = uniform;
        if (!uniform) {
            for (i = 0u; i < cols_m1; i++) {
                uint32_t cw_m1 = 0u;
                rc = br_read_ue(&br, &cw_m1);
                if (rc != 0 || cw_m1 > 1024u)
                    return -EBADMSG;
                if (!add_u32_checked(sum_w, cw_m1 + 1u, &sum_w) || sum_w > 65535u)
                    return -EBADMSG;
            }
            for (i = 0u; i < rows_m1; i++) {
                uint32_t rh_m1 = 0u;
                rc = br_read_ue(&br, &rh_m1);
                if (rc != 0 || rh_m1 > 1024u)
                    return -EBADMSG;
                if (!add_u32_checked(sum_h, rh_m1 + 1u, &sum_h) || sum_h > 65535u)
                    return -EBADMSG;
            }
            out->tile_col_width_sum = (uint16_t)sum_w;
            out->tile_row_height_sum = (uint16_t)sum_h;
        }
        rc = br_read_bit(&br, &out->loop_filter_across_tiles_enabled_flag);
        if (rc != 0)
            return rc;
        /* Multi-tile edge/BSD buffers are fail-closed until verified on silicon. */
        if (reject == 0)
            reject = -ENOTSUP;
    } else {
        /* Matches OS4 libvpudec.so memset=0 when tiles_enabled_flag=0. */
        out->loop_filter_across_tiles_enabled_flag = 0u;
    }

    rc = br_read_bit(&br, &out->pps_loop_filter_across_slices_enabled_flag);
    if (rc == 0) rc = br_read_bit(&br, &out->deblocking_filter_control_present_flag);
    if (rc != 0)
        return rc;

    if (out->deblocking_filter_control_present_flag) {
        rc = br_read_bit(&br, &out->deblocking_filter_override_enabled_flag);
        if (rc == 0) rc = br_read_bit(&br, &out->pps_deblocking_filter_disabled_flag);
        if (rc != 0)
            return rc;
        if (!out->pps_deblocking_filter_disabled_flag) {
            rc = br_read_se(&br, &sv);
            if (rc != 0 || sv < -6 || sv > 6)
                return -EBADMSG;
            out->pps_beta_offset_div2 = (int8_t)sv;

            rc = br_read_se(&br, &sv);
            if (rc != 0 || sv < -6 || sv > 6)
                return -EBADMSG;
            out->pps_tc_offset_div2 = (int8_t)sv;
        }
    }

    rc = br_read_bit(&br, &out->pps_scaling_list_data_present_flag);
    if (rc != 0)
        return rc;
    if (out->pps_scaling_list_data_present_flag) {
        rc = skip_scaling_list_data(&br);
        if (rc != 0)
            return rc;
        if (reject == 0)
            reject = -ENOTSUP;
    }

    rc = br_read_bit(&br, &out->lists_modification_present_flag);
    if (rc != 0)
        return rc;

    rc = br_read_ue(&br, &v);
    if (rc != 0 || v > 4u)
        return -EBADMSG;
    out->log2_parallel_merge_level_minus2 = (uint8_t)v;

    rc = br_read_bit(&br, &out->slice_segment_header_extension_present_flag);
    if (rc == 0) rc = br_read_bit(&br, &out->pps_extension_present_flag);
    if (rc != 0)
        return rc;

    if (out->pps_extension_present_flag) {
        uint32_t ext_flags = 0u;
        rc = br_read_bits(&br, 8u, &ext_flags);
        if (rc != 0)
            return rc;
        if (ext_flags != 0u) {
            if (reject == 0)
                reject = -ENOTSUP;
        } else {
            rc = br_check_rbsp_trailing_bits(&br);
            if (rc != 0)
                return rc;
        }
    } else {
        rc = br_check_rbsp_trailing_bits(&br);
        if (rc != 0)
            return rc;
    }

    *out_reject = reject;
    return 0;
}

static int validate_param_triplet(const struct hevc_parse_scratch *sc,
                                  uint8_t pps_id,
                                  bool strict_support)
{
    const struct xring_vpu_hevc_pps *pps;
    const struct xring_vpu_hevc_sps *sps;
    const struct xring_vpu_hevc_vps *vps;
    int32_t qp_bd_off;

    if (pps_id >= XRING_VPU_HEVC_MAX_PPS || !sc->pps_seen[pps_id])
        return -EBADMSG;
    pps = &sc->pps[pps_id];
    if (pps->sps_id >= XRING_VPU_HEVC_MAX_SPS || !sc->sps_seen[pps->sps_id])
        return -EBADMSG;
    sps = &sc->sps[pps->sps_id];
    if (sps->vps_id >= XRING_VPU_HEVC_MAX_VPS || !sc->vps_seen[sps->vps_id])
        return -EBADMSG;
    vps = &sc->vps[sps->vps_id];

    /* Cross-parameter syntax checks (-EBADMSG before -ENOTSUP). */
    qp_bd_off = 6 * (int32_t)sps->bit_depth_luma_minus8;
    if ((int32_t)pps->init_qp_minus26 < -(26 + qp_bd_off) ||
        (int32_t)pps->init_qp_minus26 > 25)
        return -EBADMSG;
    if (pps->cu_qp_delta_enabled_flag &&
        pps->diff_cu_qp_delta_depth > (uint8_t)(sps->log2_max_cb_size - sps->log2_min_cb_size))
        return -EBADMSG;
    if (pps->log2_parallel_merge_level_minus2 > (uint8_t)(sps->log2_max_cb_size - 2u))
        return -EBADMSG;
    if (pps->pps_scaling_list_data_present_flag && !sps->scaling_list_enabled_flag)
        return -EBADMSG;
    if (pps->tiles_enabled_flag) {
        if ((uint32_t)pps->num_tile_columns_minus1 >= sps->pic_width_in_ctbs ||
            (uint32_t)pps->num_tile_rows_minus1 >= sps->pic_height_in_ctbs)
            return -EBADMSG;
        if (!pps->uniform_spacing_flag) {
            if ((uint32_t)pps->tile_col_width_sum >= sps->pic_width_in_ctbs ||
                (uint32_t)pps->tile_row_height_sum >= sps->pic_height_in_ctbs)
                return -EBADMSG;
        }
    }
    if (vps->general_profile_idc != sps->general_profile_idc ||
        sps->max_sub_layers_minus1 > vps->max_sub_layers_minus1)
        return -EBADMSG;

    if (strict_support) {
        if (sc->vps_reject[sps->vps_id] != 0)
            return sc->vps_reject[sps->vps_id];
        if (sc->sps_reject[pps->sps_id] != 0)
            return sc->sps_reject[pps->sps_id];
        if (sc->pps_reject[pps_id] != 0)
            return sc->pps_reject[pps_id];
    }
    return 0;
}

static bool nal_is_slnr(uint8_t nt)
{
    return nt == XRING_VPU_HEVC_NAL_TRAIL_N ||
           nt == XRING_VPU_HEVC_NAL_TSA_N ||
           nt == XRING_VPU_HEVC_NAL_STSA_N ||
           nt == XRING_VPU_HEVC_NAL_RADL_N ||
           nt == XRING_VPU_HEVC_NAL_RASL_N;
}

/*
 * Parse slice segment header common prefix through hdr_skip_bits (used both
 * for supported IRAP single-frame decode and for P/B-skip inspection).
 * When full_irap_check is true, validates the entire IRAP I-slice header
 * through byte_alignment() and ensures >=1 payload byte remains.
 */
static int parse_slice_tail_and_align(const struct xring_vpu_hevc_sps *sps,
                                      const struct xring_vpu_hevc_pps *pps,
                                      struct hevc_bitreader *br,
                                      size_t rbsp_len,
                                      bool rbsp_truncated,
                                      bool implicit_vc9000e_dbf_override,
                                      struct xring_vpu_hevc_slice *out_sl)
{
    int rc;

    out_sl->deblocking_filter_override_flag = 0u;
    out_sl->slice_deblocking_filter_disabled_flag = pps->pps_deblocking_filter_disabled_flag;
    out_sl->slice_beta_offset_div2 = pps->pps_beta_offset_div2;
    out_sl->slice_tc_offset_div2 = pps->pps_tc_offset_div2;
    out_sl->slice_loop_filter_across_slices_enabled_flag = 0u;

    if (implicit_vc9000e_dbf_override) {
        /*
         * VC9000E hw with swreg[5][9:8] == 2'b01 omits the 1-bit
         * deblocking_filter_override_flag when emitting slice headers even
         * though PPS sets deblocking_filter_override_enabled_flag=1, writing the
         * override body directly before slice_loop_filter_across_slices and
         * byte_alignment(). Keep all trailing alignment and payload checks strict.
         */
        out_sl->deblocking_filter_override_flag = 1u;
    } else if (pps->deblocking_filter_override_enabled_flag) {
        rc = br_read_bit(br, &out_sl->deblocking_filter_override_flag);
        if (rc != 0)
            return rc;
    }
    if (out_sl->deblocking_filter_override_flag) {
        rc = br_read_bit(br, &out_sl->slice_deblocking_filter_disabled_flag);
        if (rc != 0)
            return rc;
        if (!out_sl->slice_deblocking_filter_disabled_flag) {
            int32_t b_off = 0;
            int32_t t_off = 0;
            rc = br_read_se(br, &b_off);
            if (rc == 0)
                rc = br_read_se(br, &t_off);
            if (rc != 0 || b_off < -6 || b_off > 6 || t_off < -6 || t_off > 6)
                return -EBADMSG;
            out_sl->slice_beta_offset_div2 = (int8_t)b_off;
            out_sl->slice_tc_offset_div2 = (int8_t)t_off;
        }
    }

    if (pps->pps_loop_filter_across_slices_enabled_flag &&
        (out_sl->slice_sao_luma_flag || out_sl->slice_sao_chroma_flag ||
         !out_sl->slice_deblocking_filter_disabled_flag)) {
        rc = br_read_bit(br, &out_sl->slice_loop_filter_across_slices_enabled_flag);
        if (rc != 0)
            return rc;
    } else {
        out_sl->slice_loop_filter_across_slices_enabled_flag =
            pps->pps_loop_filter_across_slices_enabled_flag;
    }

    if (pps->tiles_enabled_flag || pps->entropy_coding_sync_enabled_flag) {
        uint32_t num_ep = 0u;
        uint32_t max_ep = (sps->pic_height_in_ctbs > 0u) ? (sps->pic_height_in_ctbs - 1u) : 0u;

        rc = br_read_ue(br, &num_ep);
        if (rc != 0 || num_ep > max_ep)
            return -EBADMSG;
        if (num_ep > 0u) {
            uint32_t off_len_m1 = 0u;
            uint32_t i;
            rc = br_read_ue(br, &off_len_m1);
            if (rc != 0 || off_len_m1 > 31u)
                return -EBADMSG;
            for (i = 0u; i < num_ep; i++) {
                uint32_t ep_off = 0u;
                rc = br_read_bits(br, off_len_m1 + 1u, &ep_off);
                if (rc != 0)
                    return rc;
            }
        }
    }

    if (pps->slice_segment_header_extension_present_flag) {
        uint32_t ext_len = 0u;
        rc = br_read_ue(br, &ext_len);
        if (rc != 0 || ext_len > HEVC_MAX_SLICE_HDR_EXT_BYTES)
            return -EBADMSG;
        rc = br_skip_bits(br, (size_t)ext_len * 8u);
        if (rc != 0)
            return rc;
    }

    rc = br_read_byte_alignment(br);
    if (rc != 0)
        return rc;

    /* At least 1 byte of CABAC slice payload must follow the aligned header. */
    if (!rbsp_truncated && (br->bit_pos >> 3) >= rbsp_len)
        return -EBADMSG;

    return 0;
}

static int parse_slice_header_common(const struct hevc_parse_scratch *sc,
                                     uint8_t nal_type,
                                     uint8_t layer_id,
                                     uint8_t tid_p1,
                                     const uint8_t *rbsp,
                                     size_t rbsp_len,
                                     const uint32_t *emul_prefix,
                                     bool rbsp_truncated,
                                     bool full_irap_check,
                                     struct xring_vpu_hevc_slice *out_sl,
                                     struct xring_vpu_hevc_vcl_info *out_vi)
{
    struct hevc_bitreader br;
    const struct xring_vpu_hevc_pps *pps;
    const struct xring_vpu_hevc_sps *sps;
    uint8_t first_flag = 0u;
    uint8_t no_out_prior = 0u;
    uint32_t pps_id = 0u;
    uint32_t slice_type = 0u;
    uint8_t pic_out_flag = 1u;
    uint32_t poc_lsb = 0u;
    uint8_t st_rps_sps_flag = 0u;
    uint8_t st_rps_idx = 0u;
    uint32_t curr_st_pics = 0u;
    uint32_t num_lt_sps = 0u;
    uint32_t num_lt_pics = 0u;
    size_t skip_start_bit;
    size_t skip_end_bit;
    uint32_t emul_before;
    uint32_t emul_after;
    bool is_irap = (nal_type >= 16u && nal_type <= 23u);
    bool is_idr = (nal_type == XRING_VPU_HEVC_NAL_IDR_W_RADL ||
                   nal_type == XRING_VPU_HEVC_NAL_IDR_N_LP);
    bool is_cra = (nal_type == XRING_VPU_HEVC_NAL_CRA_NUT);
    int rc;

    if (out_sl)
        memset(out_sl, 0, sizeof(*out_sl));
    if (out_vi)
        memset(out_vi, 0, sizeof(*out_vi));

    if (is_irap && tid_p1 != 1u)
        return -EBADMSG;

    rc = br_init(&br, rbsp, rbsp_len);
    if (rc != 0)
        return rc;

    rc = br_read_bit(&br, &first_flag);
    if (rc != 0)
        return rc;

    if (is_irap) {
        rc = br_read_bit(&br, &no_out_prior);
        if (rc != 0)
            return rc;
    }

    rc = br_read_ue(&br, &pps_id);
    if (rc != 0 || pps_id >= XRING_VPU_HEVC_MAX_PPS)
        return -EBADMSG;

    rc = validate_param_triplet(sc, (uint8_t)pps_id, full_irap_check);
    if (rc != 0)
        return rc;

    pps = &sc->pps[pps_id];
    sps = &sc->sps[pps->sps_id];

    if (out_vi) {
        out_vi->nal_unit_type = nal_type;
        out_vi->nuh_layer_id = layer_id;
        out_vi->nuh_temporal_id_plus1 = tid_p1;
        out_vi->first_slice_segment_in_pic_flag = first_flag;
        out_vi->pps_id = (uint8_t)pps_id;
        out_vi->is_irap = is_irap;
        out_vi->is_idr = is_idr;
        out_vi->is_non_ref = nal_is_slnr(nal_type);
    }

    if (first_flag == 0u) {
        uint8_t dep_flag = 0u;
        uint64_t num_ctbs64;
        uint32_t num_ctbs;
        uint32_t addr_bits;
        uint32_t addr = 0u;

        if (pps->dependent_slice_segments_enabled_flag) {
            rc = br_read_bit(&br, &dep_flag);
            if (rc != 0)
                return rc;
        }
        num_ctbs64 = (uint64_t)sps->pic_width_in_ctbs * (uint64_t)sps->pic_height_in_ctbs;
        if (num_ctbs64 < 2u || num_ctbs64 > UINT32_MAX)
            return -EBADMSG;
        num_ctbs = (uint32_t)num_ctbs64;
        addr_bits = ceil_log2_u32(num_ctbs);
        rc = br_read_bits(&br, addr_bits, &addr);
        if (rc != 0 || addr == 0u || addr >= num_ctbs)
            return -EBADMSG;
        if (full_irap_check)
            return -ENOTSUP;
        if (dep_flag != 0u) {
            if (out_vi)
                out_vi->slice_type = 255u; /* dependent slice inherits prior slice_type */
            return 0;
        }
    }

    if (pps->num_extra_slice_header_bits > 0u) {
        rc = br_skip_bits(&br, (size_t)pps->num_extra_slice_header_bits);
        if (rc != 0)
            return rc;
    }

    rc = br_read_ue(&br, &slice_type);
    if (rc != 0 || slice_type > 2u)
        return -EBADMSG;
    if (is_irap && slice_type != XRING_VPU_HEVC_SLICE_TYPE_I)
        return -EBADMSG;

    /* hdr_skip_bits window starts right after slice_type (OS4 0xbdefc). */
    skip_start_bit = br.bit_pos;
    emul_before = emul_count_at_bit(emul_prefix, rbsp_len, skip_start_bit);

    if (pps->output_flag_present_flag) {
        rc = br_read_bit(&br, &pic_out_flag);
        if (rc != 0)
            return rc;
    }
    if (sps->separate_colour_plane_flag) {
        rc = br_skip_bits(&br, 2u);
        if (rc != 0)
            return rc;
    }

    if (!is_idr) {
        uint32_t poc_bits = (uint32_t)sps->log2_max_pic_order_cnt_lsb_minus4 + 4u;
        struct hevc_st_rps inline_rps;

        rc = br_read_bits(&br, poc_bits, &poc_lsb);
        if (rc != 0)
            return rc;

        rc = br_read_bit(&br, &st_rps_sps_flag);
        if (rc != 0)
            return rc;
        if (!st_rps_sps_flag) {
            rc = parse_st_ref_pic_set(&br,
                                      sps->num_short_term_ref_pic_sets,
                                      sps->num_short_term_ref_pic_sets,
                                      sps->max_dec_pic_buffering_minus1,
                                      sc->sps_rps[pps->sps_id],
                                      &inline_rps);
            if (rc != 0)
                return rc;
            curr_st_pics = inline_rps.num_delta_pocs;
        } else {
            if (sps->num_short_term_ref_pic_sets == 0u)
                return -EBADMSG;
            if (sps->num_short_term_ref_pic_sets > 1u) {
                uint32_t idx_bits = ceil_log2_u32(sps->num_short_term_ref_pic_sets);
                uint32_t idx_val = 0u;
                rc = br_read_bits(&br, idx_bits, &idx_val);
                if (rc != 0 || idx_val >= sps->num_short_term_ref_pic_sets)
                    return -EBADMSG;
                st_rps_idx = (uint8_t)idx_val;
            }
            curr_st_pics = sc->sps_rps[pps->sps_id][st_rps_idx].num_delta_pocs;
        }

        if (sps->long_term_ref_pics_present_flag) {
            uint32_t total_lt;
            uint32_t i;

            if (sps->num_long_term_ref_pics_sps > 0u) {
                rc = br_read_ue(&br, &num_lt_sps);
                if (rc != 0 || num_lt_sps > sps->num_long_term_ref_pics_sps)
                    return -EBADMSG;
            }
            rc = br_read_ue(&br, &num_lt_pics);
            if (rc != 0 || num_lt_pics > HEVC_MAX_RPS_PICS)
                return -EBADMSG;
            if (!add_u32_checked(num_lt_sps, num_lt_pics, &total_lt) ||
                total_lt > HEVC_MAX_RPS_PICS ||
                curr_st_pics + total_lt > sps->max_dec_pic_buffering_minus1)
                return -EBADMSG;

            for (i = 0u; i < total_lt; i++) {
                uint8_t msb_present = 0u;
                if (i < num_lt_sps) {
                    if (sps->num_long_term_ref_pics_sps > 1u) {
                        uint32_t lt_bits = ceil_log2_u32(sps->num_long_term_ref_pics_sps);
                        uint32_t lt_idx = 0u;
                        rc = br_read_bits(&br, lt_bits, &lt_idx);
                        if (rc != 0 || lt_idx >= sps->num_long_term_ref_pics_sps)
                            return -EBADMSG;
                    }
                } else {
                    rc = br_skip_bits(&br, (size_t)(poc_bits + 1u));
                    if (rc != 0)
                        return rc;
                }
                rc = br_read_bit(&br, &msb_present);
                if (rc != 0)
                    return rc;
                if (msb_present) {
                    uint32_t cycle = 0u;
                    rc = br_read_ue(&br, &cycle);
                    if (rc != 0)
                        return rc;
                }
            }
        }
    }

    /* hdr_skip_bits ends immediately before slice_temporal_mvp_enabled_flag (OS4 0xbdf38/0xbe2a4). */
    skip_end_bit = br.bit_pos;
    if (skip_end_bit < skip_start_bit || (skip_end_bit - skip_start_bit) > 0x3FFFu)
        return -EBADMSG;
    emul_after = (skip_end_bit > skip_start_bit)
                     ? emul_count_at_bit(emul_prefix, rbsp_len, skip_end_bit - 1u)
                     : emul_before;

    if (out_vi) {
        out_vi->slice_type = (uint8_t)slice_type;
        out_vi->pic_output_flag = pic_out_flag;
        out_vi->slice_pic_order_cnt_lsb = poc_lsb;
        out_vi->hdr_skip_bits = (uint16_t)(skip_end_bit - skip_start_bit);
        out_vi->hdr_emul_bytes = (emul_after >= emul_before) ? (emul_after - emul_before) : 0u;
        out_vi->is_p_or_b_slice = (slice_type == XRING_VPU_HEVC_SLICE_TYPE_P ||
                                   slice_type == XRING_VPU_HEVC_SLICE_TYPE_B);
    }

    if (!full_irap_check)
        return 0;

    if (!(is_idr || is_cra) || slice_type != XRING_VPU_HEVC_SLICE_TYPE_I)
        return -ENOTSUP;

    out_sl->nal_unit_type = nal_type;
    out_sl->nuh_layer_id = layer_id;
    out_sl->nuh_temporal_id_plus1 = tid_p1;
    out_sl->first_slice_segment_in_pic_flag = first_flag;
    out_sl->no_output_of_prior_pics_flag = no_out_prior;
    out_sl->pps_id = (uint8_t)pps_id;
    out_sl->slice_type = (uint8_t)slice_type;
    out_sl->pic_output_flag = pic_out_flag;
    out_sl->slice_pic_order_cnt_lsb = poc_lsb;
    out_sl->short_term_ref_pic_set_sps_flag = st_rps_sps_flag;
    out_sl->short_term_ref_pic_set_idx = st_rps_idx;
    out_sl->num_long_term_sps = (uint8_t)num_lt_sps;
    out_sl->num_long_term_pics = (uint8_t)num_lt_pics;
    out_sl->hdr_skip_bits = (uint16_t)(skip_end_bit - skip_start_bit);
    out_sl->hdr_emul_bytes = (emul_after >= emul_before) ? (emul_after - emul_before) : 0u;
    out_sl->is_idr = is_idr;
    out_sl->is_cra = is_cra;

    /* Finish validating the IRAP I-slice header through byte_alignment(). */
    if (!is_idr && sps->sps_temporal_mvp_enabled_flag) {
        rc = br_read_bit(&br, &out_sl->slice_temporal_mvp_enabled_flag);
        if (rc != 0)
            return rc;
    }
    if (sps->sample_adaptive_offset_enabled_flag) {
        rc = br_read_bit(&br, &out_sl->slice_sao_luma_flag);
        if (rc == 0)
            rc = br_read_bit(&br, &out_sl->slice_sao_chroma_flag);
        if (rc != 0)
            return rc;
    }

    {
        int32_t qp_delta = 0;
        int32_t qp_bd_off = 6 * (int32_t)sps->bit_depth_luma_minus8;
        int32_t slice_qp_y;

        rc = br_read_se(&br, &qp_delta);
        if (rc != 0 || qp_delta < -128 || qp_delta > 127)
            return -EBADMSG;
        slice_qp_y = 26 + (int32_t)pps->init_qp_minus26 + qp_delta;
        if (slice_qp_y < -qp_bd_off || slice_qp_y > 51)
            return -EBADMSG;
        out_sl->slice_qp_delta = (int8_t)qp_delta;
    }

    if (pps->pps_slice_chroma_qp_offsets_present_flag) {
        int32_t cb_off = 0;
        int32_t cr_off = 0;

        rc = br_read_se(&br, &cb_off);
        if (rc == 0)
            rc = br_read_se(&br, &cr_off);
        if (rc != 0 || cb_off < -12 || cb_off > 12 || cr_off < -12 || cr_off > 12)
            return -EBADMSG;
        if ((int32_t)pps->pps_cb_qp_offset + cb_off < -12 ||
            (int32_t)pps->pps_cb_qp_offset + cb_off > 12 ||
            (int32_t)pps->pps_cr_qp_offset + cr_off < -12 ||
            (int32_t)pps->pps_cr_qp_offset + cr_off > 12)
            return -EBADMSG;
        out_sl->slice_cb_qp_offset = (int8_t)cb_off;
        out_sl->slice_cr_qp_offset = (int8_t)cr_off;
    }

    {
        struct hevc_bitreader saved_br = br;

        rc = parse_slice_tail_and_align(sps, pps, &br, rbsp_len, rbsp_truncated, false, out_sl);
        if (rc == -EBADMSG &&
            pps->deblocking_filter_control_present_flag != 0u &&
            pps->deblocking_filter_override_enabled_flag != 0u &&
            out_sl->deblocking_filter_override_flag == 0u) {
            br = saved_br;
            rc = parse_slice_tail_and_align(sps, pps, &br, rbsp_len, rbsp_truncated, true, out_sl);
        }
        if (rc != 0)
            return rc;
    }

    return 0;
}

static int parse_hevc_nal_header(const uint8_t *nal, size_t nal_len,
                                 uint8_t *out_type, uint8_t *out_layer, uint8_t *out_tid_p1)
{
    uint8_t b0;
    uint8_t b1;
    uint8_t nt;
    uint8_t tid;

    if (nal_len < 2u)
        return -EBADMSG;
    b0 = nal[0];
    b1 = nal[1];
    if ((b0 & 0x80u) != 0u) /* forbidden_zero_bit */
        return -EBADMSG;
    tid = (uint8_t)(b1 & 0x07u);
    if (tid == 0u) /* nuh_temporal_id_plus1 must be >= 1 */
        return -EBADMSG;
    nt = (uint8_t)((b0 >> 1) & 0x3Fu);
    /* ITU-T H.265 7.3.2.6/7.3.2.7: EOS_NUT and EOB_NUT carry empty (0-byte) RBSP. */
    if (nt == XRING_VPU_HEVC_NAL_EOS || nt == XRING_VPU_HEVC_NAL_EOB) {
        if (nal_len != 2u)
            return -EBADMSG;
    } else if (nal_len < 3u) {
        return -EBADMSG;
    }
    *out_type = nt;
    *out_layer = (uint8_t)(((b0 & 0x01u) << 5) | ((b1 >> 3) & 0x1Fu));
    *out_tid_p1 = tid;
    return 0;
}

static int check_leading_zero_bytes(const uint8_t *buf, size_t up_to)
{
    size_t i;

    for (i = 0u; i < up_to; i++) {
        if (buf[i] != 0x00u)
            return -EBADMSG;
    }
    return 0;
}

/* =========================================================================
 * Public Annex-B HEVC frame parser & stream P/B-skip inspector
 * ========================================================================= */

XRING_VPU_API int xring_vpu_hevc_parse_frame(const uint8_t *annexb,
                                             size_t len,
                                             struct xring_vpu_hevc_frame *out)
{
    struct hevc_parse_scratch *sc;
    struct xring_vpu_hevc_frame res;
    size_t sc_off = 0u;
    size_t sc_len = 0u;
    int first_param_reject = 0;
    int rc = 0;

    if (!annexb || len == 0u || !out)
        return -EINVAL;
    if (len > XRING_VPU_HEVC_MAX_STREAM_BYTES)
        return -E2BIG;
    if (!find_annexb_start_code(annexb, len, 0u, &sc_off, &sc_len))
        return -EBADMSG;
    if (check_leading_zero_bytes(annexb, sc_off) != 0)
        return -EBADMSG;

    sc = (struct hevc_parse_scratch *)calloc(1u, sizeof(*sc));
    if (!sc)
        return -ENOMEM;
    memset(&res, 0, sizeof(res));

    while (1) {
        size_t nal_start = sc_off + sc_len;
        size_t next_off = 0u;
        size_t next_sc_len = 0u;
        bool has_next;
        size_t nal_raw_end;
        size_t nal_end;
        size_t nal_len;
        uint8_t nt = 0u;
        uint8_t layer = 0u;
        uint8_t tid_p1 = 0u;

        if (nal_start >= len) {
            rc = -EBADMSG;
            goto out;
        }
        has_next = find_annexb_start_code(annexb, len, nal_start, &next_off, &next_sc_len);
        nal_raw_end = has_next ? next_off : len;
        nal_end = nal_start + trim_nal_trailing_zeros(annexb + nal_start, nal_raw_end - nal_start);
        nal_len = nal_end - nal_start;

        rc = parse_hevc_nal_header(annexb + nal_start, nal_len, &nt, &layer, &tid_p1);
        if (rc != 0)
            goto out;
        if (layer != 0u) {
            rc = -ENOTSUP;
            goto out;
        }
        res.nal_count++;

        if (nt == XRING_VPU_HEVC_NAL_VPS) {
            struct xring_vpu_hevc_vps vps;
            size_t rbsp_len = 0u;
            int rej = 0;

            rc = rbsp_unescape_strict(annexb + nal_start + 2u, nal_len - 2u,
                                      sc->rbsp_buf, sizeof(sc->rbsp_buf), false,
                                      NULL, &rbsp_len, NULL, NULL);
            if (rc != 0)
                goto out;
            rc = parse_vps_rbsp(sc->rbsp_buf, rbsp_len, &vps, &rej);
            if (rc != 0)
                goto out;
            sc->vps[vps.vps_id] = vps;
            sc->vps_seen[vps.vps_id] = true;
            sc->vps_reject[vps.vps_id] = rej;
            if (rej != 0 && first_param_reject == 0)
                first_param_reject = rej;
        } else if (nt == XRING_VPU_HEVC_NAL_SPS) {
            struct xring_vpu_hevc_sps sps;
            struct hevc_st_rps *tmp_rps;
            size_t rbsp_len = 0u;
            int rej = 0;

            tmp_rps = (struct hevc_st_rps *)calloc(XRING_VPU_HEVC_MAX_ST_RPS, sizeof(*tmp_rps));
            if (!tmp_rps) {
                rc = -ENOMEM;
                goto out;
            }
            rc = rbsp_unescape_strict(annexb + nal_start + 2u, nal_len - 2u,
                                      sc->rbsp_buf, sizeof(sc->rbsp_buf), false,
                                      NULL, &rbsp_len, NULL, NULL);
            if (rc == 0)
                rc = parse_sps_rbsp(sc->rbsp_buf, rbsp_len, &sps, tmp_rps, &rej);
            if (rc != 0) {
                free(tmp_rps);
                goto out;
            }
            sc->sps[sps.sps_id] = sps;
            memcpy(sc->sps_rps[sps.sps_id], tmp_rps,
                   XRING_VPU_HEVC_MAX_ST_RPS * sizeof(*tmp_rps));
            free(tmp_rps);
            sc->sps_seen[sps.sps_id] = true;
            sc->sps_reject[sps.sps_id] = rej;
            if (rej != 0 && first_param_reject == 0)
                first_param_reject = rej;
        } else if (nt == XRING_VPU_HEVC_NAL_PPS) {
            struct xring_vpu_hevc_pps pps;
            size_t rbsp_len = 0u;
            int rej = 0;

            rc = rbsp_unescape_strict(annexb + nal_start + 2u, nal_len - 2u,
                                      sc->rbsp_buf, sizeof(sc->rbsp_buf), false,
                                      NULL, &rbsp_len, NULL, NULL);
            if (rc != 0)
                goto out;
            rc = parse_pps_rbsp(sc->rbsp_buf, rbsp_len, &pps, &rej);
            if (rc != 0)
                goto out;
            sc->pps[pps.pps_id] = pps;
            sc->pps_seen[pps.pps_id] = true;
            sc->pps_reject[pps.pps_id] = rej;
            if (rej != 0 && first_param_reject == 0)
                first_param_reject = rej;
        } else if (nt == XRING_VPU_HEVC_NAL_EOS ||
                   nt == XRING_VPU_HEVC_NAL_EOB) {
            /* Empty 2-byte end-of-sequence / end-of-bitstream NAL (validated above). */
        } else if (nt == XRING_VPU_HEVC_NAL_AUD ||
                   nt == XRING_VPU_HEVC_NAL_FD ||
                   nt == XRING_VPU_HEVC_NAL_PREFIX_SEI ||
                   nt == XRING_VPU_HEVC_NAL_SUFFIX_SEI) {
            /* Safe non-VCL auxiliary NAL; strictly validate EPB regardless of length. */
            rc = ebsp_validate_strict(annexb + nal_start + 2u, nal_len - 2u);
            if (rc != 0)
                goto out;
        } else if (nt < 32u) {
            /* VCL NAL unit. Multi-slice or multi-frame streams are fail-closed. */
            size_t rbsp_len = 0u;
            bool rbsp_trunc = false;

            if (res.has_slice) {
                rc = -ENOTSUP;
                goto out;
            }
            if ((nt >= 10u && nt <= 15u) || nt >= 22u) {
                rc = -ENOTSUP;
                goto out;
            }
            rc = rbsp_unescape_strict(annexb + nal_start + 2u, nal_len - 2u,
                                      sc->rbsp_buf, HEVC_SLICE_HDR_RBSP_MAX_BYTES, true,
                                      sc->emul_prefix, &rbsp_len, NULL, &rbsp_trunc);
            if (rc != 0)
                goto out;

            rc = parse_slice_header_common(sc, nt, layer, tid_p1,
                                           sc->rbsp_buf, rbsp_len, sc->emul_prefix,
                                           rbsp_trunc, true, &res.slice, NULL);
            if (rc != 0)
                goto out;

            res.slice.nal_sc_offset = sc_off;
            res.slice.nal_sc_len = sc_len;
            res.slice.nal_total_len = nal_end - sc_off;
            res.pps = sc->pps[res.slice.pps_id];
            res.sps = sc->sps[res.pps.sps_id];
            res.vps = sc->vps[res.sps.vps_id];
            res.has_vps = true;
            res.has_sps = true;
            res.has_pps = true;
            res.has_slice = true;
        } else {
            /* Reserved / unspecified non-VCL NAL (41..63): fail-closed. */
            rc = -ENOTSUP;
            goto out;
        }

        if (!has_next)
            break;
        sc_off = next_off;
        sc_len = next_sc_len;
    }

    if (!res.has_slice) {
        rc = (first_param_reject != 0) ? first_param_reject : -EBADMSG;
        goto out;
    }

    *out = res;
    rc = 0;

out:
    free(sc);
    return rc;
}

XRING_VPU_API int xring_vpu_hevc_inspect_stream(const uint8_t *annexb,
                                                size_t len,
                                                struct xring_vpu_hevc_stream_inspect *out)
{
    struct hevc_parse_scratch *sc;
    struct xring_vpu_hevc_stream_inspect rep;
    struct xring_vpu_hevc_frame single_chk;
    size_t sc_off = 0u;
    size_t sc_len = 0u;
    int rc = 0;

    if (!annexb || len == 0u || !out)
        return -EINVAL;
    if (len > XRING_VPU_HEVC_MAX_STREAM_BYTES)
        return -E2BIG;
    if (!find_annexb_start_code(annexb, len, 0u, &sc_off, &sc_len))
        return -EBADMSG;
    if (check_leading_zero_bytes(annexb, sc_off) != 0)
        return -EBADMSG;

    sc = (struct hevc_parse_scratch *)calloc(1u, sizeof(*sc));
    if (!sc)
        return -ENOMEM;
    memset(&rep, 0, sizeof(rep));

    while (1) {
        size_t nal_start = sc_off + sc_len;
        size_t next_off = 0u;
        size_t next_sc_len = 0u;
        bool has_next;
        size_t nal_raw_end;
        size_t nal_end;
        size_t nal_len;
        uint8_t nt = 0u;
        uint8_t layer = 0u;
        uint8_t tid_p1 = 0u;

        if (nal_start >= len) {
            rc = -EBADMSG;
            goto out;
        }
        has_next = find_annexb_start_code(annexb, len, nal_start, &next_off, &next_sc_len);
        nal_raw_end = has_next ? next_off : len;
        nal_end = nal_start + trim_nal_trailing_zeros(annexb + nal_start, nal_raw_end - nal_start);
        nal_len = nal_end - nal_start;

        rc = parse_hevc_nal_header(annexb + nal_start, nal_len, &nt, &layer, &tid_p1);
        if (rc != 0)
            goto out;
        rep.nal_count++;

        if (nt == XRING_VPU_HEVC_NAL_VPS && layer == 0u) {
            struct xring_vpu_hevc_vps vps;
            size_t rbsp_len = 0u;
            int rej = 0;

            rc = rbsp_unescape_strict(annexb + nal_start + 2u, nal_len - 2u,
                                      sc->rbsp_buf, sizeof(sc->rbsp_buf), false,
                                      NULL, &rbsp_len, NULL, NULL);
            if (rc == 0)
                rc = parse_vps_rbsp(sc->rbsp_buf, rbsp_len, &vps, &rej);
            if (rc != 0)
                goto out;
            sc->vps[vps.vps_id] = vps;
            sc->vps_seen[vps.vps_id] = true;
            sc->vps_reject[vps.vps_id] = rej;
            rep.vps_count++;
        } else if (nt == XRING_VPU_HEVC_NAL_SPS && layer == 0u) {
            struct xring_vpu_hevc_sps sps;
            struct hevc_st_rps *tmp_rps;
            size_t rbsp_len = 0u;
            int rej = 0;

            tmp_rps = (struct hevc_st_rps *)calloc(XRING_VPU_HEVC_MAX_ST_RPS, sizeof(*tmp_rps));
            if (!tmp_rps) {
                rc = -ENOMEM;
                goto out;
            }
            rc = rbsp_unescape_strict(annexb + nal_start + 2u, nal_len - 2u,
                                      sc->rbsp_buf, sizeof(sc->rbsp_buf), false,
                                      NULL, &rbsp_len, NULL, NULL);
            if (rc == 0)
                rc = parse_sps_rbsp(sc->rbsp_buf, rbsp_len, &sps, tmp_rps, &rej);
            if (rc != 0) {
                free(tmp_rps);
                goto out;
            }
            sc->sps[sps.sps_id] = sps;
            memcpy(sc->sps_rps[sps.sps_id], tmp_rps,
                   XRING_VPU_HEVC_MAX_ST_RPS * sizeof(*tmp_rps));
            free(tmp_rps);
            sc->sps_seen[sps.sps_id] = true;
            sc->sps_reject[sps.sps_id] = rej;
            rep.sps_count++;
        } else if (nt == XRING_VPU_HEVC_NAL_PPS && layer == 0u) {
            struct xring_vpu_hevc_pps pps;
            size_t rbsp_len = 0u;
            int rej = 0;

            rc = rbsp_unescape_strict(annexb + nal_start + 2u, nal_len - 2u,
                                      sc->rbsp_buf, sizeof(sc->rbsp_buf), false,
                                      NULL, &rbsp_len, NULL, NULL);
            if (rc == 0)
                rc = parse_pps_rbsp(sc->rbsp_buf, rbsp_len, &pps, &rej);
            if (rc != 0)
                goto out;
            sc->pps[pps.pps_id] = pps;
            sc->pps_seen[pps.pps_id] = true;
            sc->pps_reject[pps.pps_id] = rej;
            rep.pps_count++;
        } else if (layer == 0u &&
                   (nt == XRING_VPU_HEVC_NAL_AUD ||
                    nt == XRING_VPU_HEVC_NAL_FD ||
                    nt == XRING_VPU_HEVC_NAL_PREFIX_SEI ||
                    nt == XRING_VPU_HEVC_NAL_SUFFIX_SEI)) {
            rc = ebsp_validate_strict(annexb + nal_start + 2u, nal_len - 2u);
            if (rc != 0)
                goto out;
        } else if (nt < 32u && layer == 0u && !((nt >= 10u && nt <= 15u) || nt >= 22u)) {
            struct xring_vpu_hevc_vcl_info vi;
            size_t rbsp_len = 0u;

            bool rbsp_trunc = false;

            rc = rbsp_unescape_strict(annexb + nal_start + 2u, nal_len - 2u,
                                      sc->rbsp_buf, HEVC_SLICE_HDR_RBSP_MAX_BYTES, true,
                                      sc->emul_prefix, &rbsp_len, NULL, &rbsp_trunc);
            if (rc != 0)
                goto out;
            rc = parse_slice_header_common(sc, nt, layer, tid_p1,
                                           sc->rbsp_buf, rbsp_len, sc->emul_prefix,
                                           rbsp_trunc, false, NULL, &vi);
            if (rc != 0)
                goto out;
            vi.nal_sc_offset = sc_off;
            vi.nal_total_len = nal_end - sc_off;
            rep.vcl_count++;
            if (vi.first_slice_segment_in_pic_flag == 0u)
                rep.non_first_slice_count++;
            if (!vi.is_irap)
                rep.non_irap_vcl_count++;
            if (vi.slice_type == XRING_VPU_HEVC_SLICE_TYPE_I)
                rep.i_slice_count++;
            else if (vi.slice_type == XRING_VPU_HEVC_SLICE_TYPE_P)
                rep.p_slice_count++;
            else if (vi.slice_type == XRING_VPU_HEVC_SLICE_TYPE_B)
                rep.b_slice_count++;
            if (rep.vcl_recorded < XRING_VPU_HEVC_INSPECT_MAX_VCL)
                rep.vcl[rep.vcl_recorded++] = vi;
        }

        if (!has_next)
            break;
        sc_off = next_off;
        sc_len = next_sc_len;
    }

    rep.reject_errno = xring_vpu_hevc_parse_frame(annexb, len, &single_chk);
    rep.single_frame_supported = (rep.reject_errno == 0);
    *out = rep;
    rc = 0;

out:
    free(sc);
    return rc;
}

/* =========================================================================
 * Output format resolution, packed 10-bit buffer layout & misc_linear table
 * ========================================================================= */

XRING_VPU_API int xring_vpu_hevc_resolve_out_fmt(const struct xring_vpu_hevc_sps *sps,
                                                 enum xring_vpu_hevc_out_fmt req_fmt,
                                                 enum xring_vpu_hevc_out_fmt *out_fmt,
                                                 bool *out_cut_8bits)
{
    bool is_10bit;

    if (!sps || !out_fmt || !out_cut_8bits)
        return -EINVAL;
    if (sps->bit_depth_luma_minus8 == 0u && sps->bit_depth_chroma_minus8 == 0u)
        is_10bit = false;
    else if (sps->bit_depth_luma_minus8 == 2u && sps->bit_depth_chroma_minus8 == 2u)
        is_10bit = true;
    else
        return -ENOTSUP;

    switch (req_fmt) {
    case XRING_VPU_HEVC_OUT_AUTO:
        *out_fmt = is_10bit ? XRING_VPU_HEVC_OUT_P010 : XRING_VPU_HEVC_OUT_NV12;
        *out_cut_8bits = false;
        return 0;
    case XRING_VPU_HEVC_OUT_NV12:
        *out_fmt = XRING_VPU_HEVC_OUT_NV12;
        *out_cut_8bits = is_10bit;
        return 0;
    case XRING_VPU_HEVC_OUT_P010:
        if (!is_10bit)
            return -ENOTSUP;
        *out_fmt = XRING_VPU_HEVC_OUT_P010;
        *out_cut_8bits = false;
        return 0;
    default:
        return -EINVAL;
    }
}

XRING_VPU_API int xring_vpu_hevc_calc_buf_layout(const struct xring_vpu_hevc_frame *frame,
                                                 enum xring_vpu_hevc_out_fmt req_fmt,
                                                 uint32_t pp0_stride_align,
                                                 struct xring_vpu_hevc_buf_layout *out)
{
    struct xring_vpu_hevc_buf_layout lay;
    const struct xring_vpu_hevc_sps *sps;
    uint32_t align = (pp0_stride_align == 0u) ? 16u : pp0_stride_align;
    size_t strm_need = 0u;
    size_t bits_per_4row = 0u;
    size_t bits_aligned = 0u;
    size_t recon_stride = 0u;
    size_t recon_rows4;
    size_t recon_sum = 0u;
    size_t w64 = 0u;
    size_t h64_blocks;
    size_t dmv_core = 0u;
    size_t dmv_core_al = 0u;
    size_t dmv_need = 0u;
    size_t qp_row_raw = 0u;
    size_t qp_row_al = 0u;
    size_t qp_need = 0u;
    size_t bpp;
    size_t raw_row = 0u;
    size_t pp0_stride = 0u;
    size_t pp0_sum = 0u;
    size_t tight_y = 0u;
    size_t tight_c = 0u;
    int rc;

    if (!frame || !out)
        return -EINVAL;
    if (!frame->has_sps || !frame->has_pps || !frame->has_slice)
        return -EINVAL;
    if (!is_valid_pp0_align(align))
        return -EINVAL;

    sps = &frame->sps;
    if (sps->chroma_format_idc != 1u)
        return -ENOTSUP;
    if (sps->log2_min_cb_size < 3u || sps->log2_min_cb_size > 6u ||
        sps->log2_max_cb_size < 4u || sps->log2_max_cb_size > 6u ||
        sps->log2_max_cb_size < sps->log2_min_cb_size)
        return -EINVAL;
    if (sps->pic_width_in_luma_samples < XRING_VPU_HEVC_MIN_DIM ||
        sps->pic_width_in_luma_samples > XRING_VPU_HEVC_MAX_DIM ||
        sps->pic_height_in_luma_samples < XRING_VPU_HEVC_MIN_DIM ||
        sps->pic_height_in_luma_samples > XRING_VPU_HEVC_MAX_DIM ||
        (sps->pic_width_in_luma_samples & ((1u << sps->log2_min_cb_size) - 1u)) != 0u ||
        (sps->pic_height_in_luma_samples & ((1u << sps->log2_min_cb_size) - 1u)) != 0u)
        return -EINVAL;
    if (sps->display_width < XRING_VPU_HEVC_MIN_DISP_DIM ||
        sps->display_height < XRING_VPU_HEVC_MIN_DISP_DIM ||
        (sps->display_width & 1u) != 0u || (sps->display_height & 1u) != 0u ||
        (sps->crop_x & 1u) != 0u || (sps->crop_y & 1u) != 0u ||
        sps->crop_x > sps->pic_width_in_luma_samples - sps->display_width ||
        sps->crop_y > sps->pic_height_in_luma_samples - sps->display_height)
        return -EINVAL;
    if (frame->slice.nal_total_len == 0u ||
        frame->slice.nal_total_len > XRING_VPU_HEVC_MAX_STREAM_BYTES)
        return -EINVAL;

    memset(&lay, 0, sizeof(lay));
    rc = xring_vpu_hevc_resolve_out_fmt(sps, req_fmt, &lay.out_fmt, &lay.cut_8bits);
    if (rc != 0)
        return rc;

    /* 1. Stream buffer: align_up(nal_len + 64, 4096). */
    if (!add_size_checked(frame->slice.nal_total_len, XRING_VPU_HEVC_STREAM_TAIL_GUARD, &strm_need) ||
        !align_up_size(strm_need, 4096u, &lay.stream_buf_bytes) ||
        lay.stream_buf_bytes > UINT32_MAX)
        return -EOVERFLOW;

    /*
     * 2. Internal 4x4 tiled reconstruction buffer (CRITICAL #272 formula):
     *    pw = (bd_l==8 && bd_c==8) ? 8 : 10  (packed 10-bit, NEVER 16!)
     *    recon_stride = align_up(W * 4 * pw, 1024) >> 3  (128B aligned)
     *    64x64 Main8 -> 256 B (0x0100); 64x64 Main10 -> 384 B (0x0180).
     */
    lay.pixel_width_bits = (sps->bit_depth_luma_minus8 == 0u &&
                            sps->bit_depth_chroma_minus8 == 0u) ? 8u : 10u;
    if (!mul_size_checked((size_t)sps->pic_width_in_luma_samples,
                          (size_t)(4u * lay.pixel_width_bits), &bits_per_4row) ||
        !align_up_size(bits_per_4row, 1024u, &bits_aligned))
        return -EOVERFLOW;
    recon_stride = bits_aligned >> 3;
    if (recon_stride == 0u || recon_stride > 0xFFFFu)
        return -EOVERFLOW;
    lay.recon_stride_bytes = (uint32_t)recon_stride;

    recon_rows4 = (size_t)sps->pic_height_in_luma_samples / 4u;
    if (!mul_size_checked(recon_stride, recon_rows4, &lay.recon_y_bytes) ||
        !align_up_size(lay.recon_y_bytes, XRING_VPU_HEVC_RECON_ALIGN_BYTES, &lay.recon_c_offset) ||
        !align_up_size(lay.recon_y_bytes / 2u, XRING_VPU_HEVC_RECON_ALIGN_BYTES, &lay.recon_c_bytes) ||
        !add_size_checked(lay.recon_c_offset, lay.recon_c_bytes, &recon_sum) ||
        !align_up_size(recon_sum, 4096u, &lay.recon_total_bytes))
        return -EOVERFLOW;

    /* 3. DMV buffer (OS4 0xbfa48): align_up(align_up(W,64)*4*ceil(H/64), 128) + 128. */
    if (!align_up_size((size_t)sps->pic_width_in_luma_samples, 64u, &w64))
        return -EOVERFLOW;
    h64_blocks = ((size_t)sps->pic_height_in_luma_samples + 63u) / 64u;
    if (!mul_size_checked(w64, 4u, &dmv_core) ||
        !mul_size_checked(dmv_core, h64_blocks, &dmv_core) ||
        !align_up_size(dmv_core, XRING_VPU_HEVC_RECON_ALIGN_BYTES, &dmv_core_al) ||
        !add_size_checked(dmv_core_al, XRING_VPU_HEVC_RECON_ALIGN_BYTES, &dmv_need) ||
        !align_up_size(dmv_need, 4096u, &lay.dmv_bytes))
        return -EOVERFLOW;

    /* 4. misc_linear (scaling_list @ +0x000 + mandatory TILE_BASE @ +0x400): 0x1200 -> 8 KiB. */
    lay.misc_sl_offset = XRING_VPU_HEVC_MISC_SL_OFF;
    lay.misc_tile_offset = XRING_VPU_HEVC_MISC_TILE_OFF;
    if (!align_up_size(XRING_VPU_HEVC_MISC_MIN_BYTES, 4096u, &lay.misc_total_bytes))
        return -EOVERFLOW;

    /* 5. Independent zero guard pages: strm_status (64B->4K) & qp_out (OS4 0xbf950). */
    lay.strm_status_bytes = 4096u;
    {
        uint32_t ctb_sz = 1u << sps->log2_max_cb_size;
        uint32_t ctb_w = (sps->pic_width_in_luma_samples + ctb_sz - 1u) >> sps->log2_max_cb_size;
        uint32_t ctb_h = (sps->pic_height_in_luma_samples + ctb_sz - 1u) >> sps->log2_max_cb_size;
        uint32_t sh = (uint32_t)(2u * sps->log2_max_cb_size - 8u);

        qp_row_raw = (size_t)ctb_w << sh;
        if (!align_up_size(qp_row_raw, 64u, &qp_row_al) ||
            !mul_size_checked(qp_row_al, (size_t)ctb_h, &qp_need) ||
            !align_up_size(qp_need, 4096u, &lay.qp_out_bytes))
            return -EOVERFLOW;
    }

    /* 6. PP0 Lanczos table (1088 B -> 4 KiB, zeroed for 1:1 bypass). */
    lay.pp0_lanczos_bytes = 4096u;

    /* 7. PP0 linear output (NV12 bpp=1, P010LE bpp=2). */
    bpp = (lay.out_fmt == XRING_VPU_HEVC_OUT_P010) ? 2u : 1u;
    if (!mul_size_checked((size_t)sps->display_width, bpp, &raw_row) ||
        !align_up_size(raw_row, (size_t)align, &pp0_stride) ||
        pp0_stride > 0xFFFFu)
        return -EOVERFLOW;
    lay.pp0_ystride = (uint32_t)pp0_stride;
    lay.pp0_cstride = (uint32_t)pp0_stride;
    if (!mul_size_checked(pp0_stride, (size_t)sps->display_height, &lay.pp0_y_bytes) ||
        !align_up_size(lay.pp0_y_bytes, 16u, &lay.pp0_c_offset) ||
        !mul_size_checked(pp0_stride, (size_t)(sps->display_height / 2u), &lay.pp0_c_bytes) ||
        !add_size_checked(lay.pp0_c_offset, lay.pp0_c_bytes, &pp0_sum) ||
        !align_up_size(pp0_sum, 4096u, &lay.pp0_total_bytes))
        return -EOVERFLOW;

    if (!mul_size_checked(raw_row, (size_t)sps->display_height, &tight_y) ||
        !mul_size_checked(raw_row, (size_t)(sps->display_height / 2u), &tight_c) ||
        !add_size_checked(tight_y, tight_c, &lay.tight_out_bytes))
        return -EOVERFLOW;

    *out = lay;
    return 0;
}

XRING_VPU_API int xring_vpu_hevc_fill_misc_linear(const struct xring_vpu_hevc_sps *sps,
                                                  uint8_t *dst,
                                                  size_t dst_len)
{
    uint32_t ctb_sz;
    uint32_t ctb_w;
    uint32_t ctb_h;

    if (!sps || !dst)
        return -EINVAL;
    if (dst_len < XRING_VPU_HEVC_MISC_MIN_BYTES)
        return -ENOSPC;
    if (sps->log2_max_cb_size < 4u || sps->log2_max_cb_size > 6u ||
        sps->pic_width_in_luma_samples == 0u || sps->pic_height_in_luma_samples == 0u ||
        sps->pic_width_in_luma_samples > XRING_VPU_HEVC_MAX_DIM ||
        sps->pic_height_in_luma_samples > XRING_VPU_HEVC_MAX_DIM)
        return -EINVAL;

    ctb_sz = 1u << sps->log2_max_cb_size;
    ctb_w = (sps->pic_width_in_luma_samples + ctb_sz - 1u) >> sps->log2_max_cb_size;
    ctb_h = (sps->pic_height_in_luma_samples + ctb_sz - 1u) >> sps->log2_max_cb_size;
    if (ctb_w == 0u || ctb_h == 0u || ctb_w > 0xFFFFu || ctb_h > 0xFFFFu)
        return -EINVAL;

    /* Zero entire misc_linear (including scaling_list @ +0x000) then stage mandatory TILE_BASE. */
    memset(dst, 0, dst_len);
    write_le16(dst + XRING_VPU_HEVC_MISC_TILE_OFF + 0u, (uint16_t)ctb_w);
    write_le16(dst + XRING_VPU_HEVC_MISC_TILE_OFF + 2u, (uint16_t)ctb_h);
    return 0;
}

/* =========================================================================
 * VC9000D HEVC (DEC_MODE=12) register image & VCMD v1.5.0 serialization
 * ========================================================================= */

XRING_VPU_API int xring_vpu_hevc_build_frame_regs(const struct xring_vpu_hevc_frame *frame,
                                                  const struct xring_vpu_hevc_hw_bufs *bufs,
                                                  struct xring_vpu_hevc_reg_image *out_regs)
{
    struct xring_vpu_hevc_reg_image img;
    struct xring_vpu_hevc_buf_layout min_lay;
    const struct xring_vpu_hevc_sps *sps;
    const struct xring_vpu_hevc_pps *pps;
    const struct xring_vpu_hevc_slice *sl;
    uint32_t lead_bytes;
    uint32_t strm_eff_len;
    size_t bpp;
    size_t min_row = 0u;
    size_t need_pp0_y = 0u;
    size_t need_pp0_c = 0u;
    uint32_t disp_w;
    uint32_t disp_h;
    uint32_t ctb_sz;
    uint32_t tmvp_en;
    int32_t init_qp;
    uint16_t k;
    int rc;

    if (!frame || !bufs || !out_regs)
        return -EINVAL;
    if (!frame->has_sps || !frame->has_pps || !frame->has_slice)
        return -EINVAL;

    sps = &frame->sps;
    pps = &frame->pps;
    sl = &frame->slice;

    if (pps->tiles_enabled_flag != 0u || sps->scaling_list_enabled_flag != 0u ||
        pps->pps_scaling_list_data_present_flag != 0u ||
        sps->chroma_format_idc != 1u ||
        sl->slice_type != XRING_VPU_HEVC_SLICE_TYPE_I ||
        !(sl->nal_unit_type == XRING_VPU_HEVC_NAL_IDR_W_RADL ||
          sl->nal_unit_type == XRING_VPU_HEVC_NAL_IDR_N_LP ||
          sl->nal_unit_type == XRING_VPU_HEVC_NAL_CRA_NUT))
        return -ENOTSUP;
    rc = xring_vpu_hevc_calc_buf_layout(frame, bufs->out_fmt, 16u, &min_lay);
    if (rc != 0)
        return rc;

    if (sl->hdr_skip_bits > 0x3FFFu)
        return -EINVAL;
    if (pps->num_ref_idx_l0_default_active_minus1 > 14u ||
        pps->num_ref_idx_l1_default_active_minus1 > 14u ||
        pps->pps_cb_qp_offset < -12 || pps->pps_cb_qp_offset > 12 ||
        pps->pps_cr_qp_offset < -12 || pps->pps_cr_qp_offset > 12 ||
        pps->pps_beta_offset_div2 < -6 || pps->pps_beta_offset_div2 > 6 ||
        pps->pps_tc_offset_div2 < -6 || pps->pps_tc_offset_div2 > 6 ||
        pps->num_extra_slice_header_bits > 7u ||
        pps->log2_parallel_merge_level_minus2 > (uint8_t)(sps->log2_max_cb_size - 2u))
        return -EINVAL;
    if (sps->log2_min_tb_size < 2u || sps->log2_min_tb_size > 5u ||
        sps->log2_max_tb_size < sps->log2_min_tb_size || sps->log2_max_tb_size > 5u ||
        sps->log2_min_tb_size >= sps->log2_min_cb_size ||
        sps->log2_max_tb_size > sps->log2_max_cb_size ||
        sps->max_transform_hierarchy_depth_intra > 4u ||
        sps->max_transform_hierarchy_depth_inter > 4u)
        return -EINVAL;
    if (pps->cu_qp_delta_enabled_flag &&
        pps->diff_cu_qp_delta_depth > (uint8_t)(sps->log2_max_cb_size - sps->log2_min_cb_size))
        return -EINVAL;
    if (sps->pcm_enabled_flag) {
        uint8_t max_pcm = (sps->log2_max_cb_size < 5u) ? sps->log2_max_cb_size : 5u;
        if (sps->pcm_sample_bit_depth_luma == 0u ||
            sps->pcm_sample_bit_depth_luma > (uint8_t)(8u + sps->bit_depth_luma_minus8) ||
            sps->pcm_sample_bit_depth_chroma == 0u ||
            sps->pcm_sample_bit_depth_chroma > (uint8_t)(8u + sps->bit_depth_chroma_minus8) ||
            sps->log2_min_pcm_cb_size < sps->log2_min_cb_size ||
            sps->log2_max_pcm_cb_size < sps->log2_min_pcm_cb_size ||
            sps->log2_max_pcm_cb_size > max_pcm)
            return -EINVAL;
    }

    init_qp = (int32_t)pps->init_qp_minus26 + 26;
    if (init_qp < -(6 * (int32_t)sps->bit_depth_luma_minus8) || init_qp > 51)
        return -EINVAL;

    /* Validate stream start bit (0..120, multiple of 8) and 16B aligned base. */
    if (bufs->stream_start_bit > 120u || (bufs->stream_start_bit & 7u) != 0u ||
        bufs->stream_len_bytes == 0u || bufs->stream_buf_size > UINT32_MAX)
        return -EINVAL;
    lead_bytes = bufs->stream_start_bit >> 3;
    if (!add_u32_checked(bufs->stream_len_bytes, lead_bytes, &strm_eff_len) ||
        (size_t)strm_eff_len > bufs->stream_buf_size)
        return -EINVAL;

    /* Validate all required 64-bit DMA-BUF IOVAs (never allow IOVA=0x0). */
    {
        uint32_t q_ctb_sz = 1u << sps->log2_max_cb_size;
        uint32_t q_ctb_w = (sps->pic_width_in_luma_samples + q_ctb_sz - 1u) >> sps->log2_max_cb_size;
        uint32_t q_ctb_h = (sps->pic_height_in_luma_samples + q_ctb_sz - 1u) >> sps->log2_max_cb_size;
        size_t q_row_al = 0u;
        size_t min_qp_bytes = 0u;

        if (!align_up_size((size_t)q_ctb_w << (2u * sps->log2_max_cb_size - 8u), 64u, &q_row_al) ||
            !mul_size_checked(q_row_al, (size_t)q_ctb_h, &min_qp_bytes))
            return -EOVERFLOW;
        if (xring_vpu_addr64_validate(bufs->stream_iova, bufs->stream_buf_size, 16u, false) != 0 ||
            bufs->recon_y_bytes < min_lay.recon_y_bytes ||
            bufs->recon_c_bytes < min_lay.recon_c_bytes ||
            xring_vpu_addr64_validate(bufs->recon_y_iova, bufs->recon_y_bytes, 128u, false) != 0 ||
            xring_vpu_addr64_validate(bufs->recon_c_iova, bufs->recon_c_bytes, 128u, false) != 0 ||
            bufs->dmv_bytes < min_lay.dmv_bytes ||
            xring_vpu_addr64_validate(bufs->dmv_iova, bufs->dmv_bytes, 128u, false) != 0 ||
            bufs->misc_total_bytes < XRING_VPU_HEVC_MISC_MIN_BYTES ||
            xring_vpu_addr64_validate(bufs->misc_sl_iova, XRING_VPU_HEVC_MISC_SL_BYTES, 128u, false) != 0 ||
            xring_vpu_addr64_validate(bufs->misc_tile_iova, XRING_VPU_HEVC_MISC_TILE_BYTES, 128u, false) != 0 ||
            bufs->strm_status_bytes < XRING_VPU_HEVC_STRM_STATUS_MIN_BYTES ||
            xring_vpu_addr64_validate(bufs->strm_status_iova, bufs->strm_status_bytes, 64u, false) != 0 ||
            bufs->qp_out_bytes < min_qp_bytes ||
            xring_vpu_addr64_validate(bufs->qp_out_iova, bufs->qp_out_bytes, 64u, false) != 0 ||
            bufs->pp0_lanczos_bytes < XRING_VPU_HEVC_PP0_LANCZOS_MIN_BYTES ||
            xring_vpu_addr64_validate(bufs->pp0_lanczos_iova, bufs->pp0_lanczos_bytes, 64u, false) != 0)
            return -EINVAL;
    }

    disp_w = sps->display_width;
    disp_h = sps->display_height;
    bpp = (min_lay.out_fmt == XRING_VPU_HEVC_OUT_P010) ? 2u : 1u;
    if (!mul_size_checked((size_t)disp_w, bpp, &min_row) ||
        bufs->pp0_ystride < min_row || bufs->pp0_cstride < min_row ||
        bufs->pp0_ystride > 0xFFFFu || bufs->pp0_cstride > 0xFFFFu ||
        (bufs->pp0_ystride & 15u) != 0u || (bufs->pp0_cstride & 15u) != 0u ||
        !mul_size_checked((size_t)bufs->pp0_ystride, (size_t)disp_h, &need_pp0_y) ||
        !mul_size_checked((size_t)bufs->pp0_cstride, (size_t)(disp_h / 2u), &need_pp0_c) ||
        bufs->pp0_y_bytes < need_pp0_y || bufs->pp0_c_bytes < need_pp0_c ||
        xring_vpu_addr64_validate(bufs->pp0_y_iova, bufs->pp0_y_bytes, 16u, false) != 0 ||
        xring_vpu_addr64_validate(bufs->pp0_c_iova, bufs->pp0_c_bytes, 16u, false) != 0)
        return -EINVAL;

    /* Reject any overlapping sub-regions / aliased DMA-BUFs. */
    {
        const uint64_t bases[10] = {
            bufs->stream_iova,
            bufs->recon_y_iova,
            bufs->recon_c_iova,
            bufs->dmv_iova,
            bufs->misc_sl_iova,
            bufs->misc_tile_iova,
            bufs->strm_status_iova,
            bufs->qp_out_iova,
            bufs->pp0_lanczos_iova,
            bufs->pp0_y_iova,
        };
        const size_t lens[10] = {
            bufs->stream_buf_size,
            bufs->recon_y_bytes,
            bufs->recon_c_bytes,
            bufs->dmv_bytes,
            XRING_VPU_HEVC_MISC_SL_BYTES,
            XRING_VPU_HEVC_MISC_TILE_BYTES,
            bufs->strm_status_bytes,
            bufs->qp_out_bytes,
            bufs->pp0_lanczos_bytes,
            bufs->pp0_y_bytes,
        };
        size_t i, j;

        for (i = 0u; i < 10u; i++) {
            if (iova_ranges_overlap(bases[i], lens[i], bufs->pp0_c_iova, bufs->pp0_c_bytes))
                return -EINVAL;
            for (j = i + 1u; j < 10u; j++) {
                if (iova_ranges_overlap(bases[i], lens[i], bases[j], lens[j]))
                    return -EINVAL;
            }
        }
    }

    memset(&img, 0, sizeof(img));

    /* swreg[2]: tab_swap=3, clock_gating=1, bit[7]=0 (HEVC never sets H.264 tiled ref bit). */
    img.swreg[2] = XRING_VPU_HEVC_SWREG2_VAL;

    /* swreg[3]: DEC_MODE=12 (0x0c), WRITE_MVS_E=1, EC_BYPASS=1, CLK_GATE=1, frame mode [2]=1. */
    {
        uint32_t dbf_ctrl = (pps->deblocking_filter_control_present_flag != 0u) ? 1u : 0u;
        uint32_t dbf_dis = (dbf_ctrl && pps->pps_deblocking_filter_disabled_flag != 0u) ? 1u : 0u;

        img.swreg[3] = ((uint32_t)XRING_VPU_HEVC_DEC_MODE << 27) |
                       (dbf_dis << 14) |
                       (1u << 12) | /* WRITE_MVS_E = !DEC_OUT_DIS = 1 for reference IRAP */
                       (1u << 8)  | /* DEC_OUT_EC_BYPASS = 1 (RFC disabled) */
                       (1u << 3)  | /* DEC_CLK_GATE_E = 1 */
                       (1u << 2);   /* non-low-latency frame mode */
    }

    /* swreg[4]: pic_width_in_cbs[31:19], pic_height_in_cbs[18:6], REF_FRAMES[4:0]=1 (never 0!). */
    img.swreg[4] = (((sps->pic_width_in_luma_samples >> sps->log2_min_cb_size) & 0x1FFFu) << 19) |
                   (((sps->pic_height_in_luma_samples >> sps->log2_min_cb_size) & 0x1FFFu) << 6) |
                   1u;

    /* swreg[5]: start_bit, sl_en=0, cb/cr qp offsets, sign_hiding, tmvp (0 on IDR 19/20), cu_qp_delta. */
    tmvp_en = (sps->sps_temporal_mvp_enabled_flag != 0u &&
               sl->nal_unit_type != XRING_VPU_HEVC_NAL_IDR_W_RADL &&
               sl->nal_unit_type != XRING_VPU_HEVC_NAL_IDR_N_LP) ? 1u : 0u;
    img.swreg[5] = ((bufs->stream_start_bit & 0x7Fu) << 25) |
                   (((uint32_t)(int32_t)pps->pps_cb_qp_offset & 0x1Fu) << 19) |
                   (((uint32_t)(int32_t)pps->pps_cr_qp_offset & 0x1Fu) << 14) |
                   (((uint32_t)(pps->sign_data_hiding_enabled_flag & 1u)) << 12) |
                   (tmvp_en << 11) |
                   (((uint32_t)(pps->cu_qp_delta_enabled_flag ? (pps->diff_cu_qp_delta_depth & 0x3Fu) : 0u)) << 5) |
                   (((uint32_t)(pps->cu_qp_delta_enabled_flag & 1u)) << 4);

    /* swreg[6]: slice NAL length plus 16B alignment lead bytes. */
    img.swreg[6] = strm_eff_len;

    /* swreg[7]: HEVC coding/loop-filter/weighted-pred flags + 5-bit signed beta/tc div2. */
    {
        uint32_t dbf_ctrl = (pps->deblocking_filter_control_present_flag != 0u) ? 1u : 0u;
        uint32_t dbf_ovr = (dbf_ctrl && pps->deblocking_filter_override_enabled_flag != 0u) ? 1u : 0u;
        uint32_t dbf_offs_en = (dbf_ctrl && pps->pps_deblocking_filter_disabled_flag == 0u) ? 1u : 0u;
        uint32_t pcm_lf_dis = (sps->pcm_enabled_flag && sps->pcm_loop_filter_disabled_flag != 0u) ? 1u : 0u;
        uint32_t beta_u5 = dbf_offs_en ? ((uint32_t)(int32_t)pps->pps_beta_offset_div2 & 0x1Fu) : 0u;
        uint32_t tc_u5 = dbf_offs_en ? ((uint32_t)(int32_t)pps->pps_tc_offset_div2 & 0x1Fu) : 0u;

        img.swreg[7] = (((uint32_t)(pps->cabac_init_present_flag & 1u)) << 31) |
                       (((uint32_t)(pps->weighted_pred_flag & 1u)) << 28) |
                       (((uint32_t)(pps->weighted_bipred_flag & 1u)) << 26) |
                       (((uint32_t)(pps->pps_loop_filter_across_slices_enabled_flag & 1u)) << 25) |
                       (((uint32_t)(sps->amp_enabled_flag & 1u)) << 23) |
                       (((uint32_t)(sps->sample_adaptive_offset_enabled_flag & 1u)) << 22) |
                       (pcm_lf_dis << 21) |
                       (((uint32_t)(pps->pps_slice_chroma_qp_offsets_present_flag & 1u)) << 20) |
                       (((uint32_t)(pps->dependent_slice_segments_enabled_flag & 1u)) << 19) |
                       (dbf_ovr << 18) |
                       (((uint32_t)(sps->strong_intra_smoothing_enabled_flag & 1u)) << 17) |
                       (beta_u5 << 12) |
                       (tc_u5 << 7) |
                       (((uint32_t)(pps->slice_segment_header_extension_present_flag & 1u)) << 6) |
                       (((uint32_t)(pps->num_extra_slice_header_bits & 0x7u)) << 3);
    }

    /* swreg[8]: constrained_intra, deblock_ctrl, IRAP=1, PCM bit depths, bit_depth_minus8. */
    img.swreg[8] = (((uint32_t)(pps->constrained_intra_pred_flag & 1u)) << 31) |
                   (((uint32_t)(pps->deblocking_filter_control_present_flag & 1u)) << 30) |
                   (1u << 16) | /* (uint)(nal_type - 16) < 6 -> IRAP */
                   (((uint32_t)(sps->pcm_enabled_flag ? (sps->pcm_sample_bit_depth_luma & 0xFu) : 0u)) << 12) |
                   (((uint32_t)(sps->pcm_enabled_flag ? (sps->pcm_sample_bit_depth_chroma & 0xFu) : 0u)) << 8) |
                   (((uint32_t)(sps->bit_depth_luma_minus8 & 0x3u)) << 6) |
                   (((uint32_t)(sps->bit_depth_chroma_minus8 & 0x3u)) << 4);

    /* swreg[9]: active_pps_id, l1/l0 default active (minus1 + 1), pure RBSP hdr_skip_bits. */
    img.swreg[9] = (((uint32_t)pps->pps_id & 0xFFu) << 24) |
                   ((((uint32_t)pps->num_ref_idx_l1_default_active_minus1 + 1u) & 0x1Fu) << 19) |
                   ((((uint32_t)pps->num_ref_idx_l0_default_active_minus1 + 1u) & 0x1Fu) << 14) |
                   ((uint32_t)sl->hdr_skip_bits & 0x3FFFu);

    /* swreg[10]: MANDATORY tile_cols=1, tile_rows=1 (0x00021000) even when tiles_enabled=0! */
    img.swreg[10] = XRING_VPU_HEVC_SWREG10_SINGLE_TILE |
                    ((uint32_t)(pps->entropy_coding_sync_enabled_flag & 1u));

    /* swreg[12]: absolute log2_min_cb / log2_max_cb (NOT diff!), PCM log2 sizes & flags. */
    img.swreg[12] = (((uint32_t)sps->log2_min_cb_size & 0x7u) << 13) |
                    (((uint32_t)sps->log2_max_cb_size & 0x7u) << 10) |
                    (((uint32_t)(sps->pcm_enabled_flag ? (sps->log2_min_pcm_cb_size & 0x7u) : 0u)) << 7) |
                    (((uint32_t)(sps->pcm_enabled_flag ? (sps->log2_max_pcm_cb_size & 0x7u) : 0u)) << 4) |
                    (((uint32_t)(sps->pcm_enabled_flag & 1u)) << 3) |
                    (((uint32_t)(pps->transform_skip_enabled_flag & 1u)) << 2) |
                    (((uint32_t)(pps->transquant_bypass_enabled_flag & 1u)) << 1) |
                    ((uint32_t)(pps->lists_modification_present_flag & 1u));

    /* swreg[13]: START_CODE_E=1, init_qp (7-bit two's comp), absolute min/max tb, depths, merge+2. */
    img.swreg[13] = (1u << 31) |
                    (((uint32_t)init_qp & 0x7Fu) << 24) |
                    (((uint32_t)sps->log2_min_tb_size & 0x7u) << 13) |
                    (((uint32_t)sps->log2_max_tb_size & 0x7u) << 10) |
                    (((uint32_t)sps->max_transform_hierarchy_depth_intra & 0x7u) << 7) |
                    (((uint32_t)sps->max_transform_hierarchy_depth_inter & 0x7u) << 4) |
                    ((((uint32_t)pps->log2_parallel_merge_level_minus2 + 2u) & 0xFu));

    /* swreg[14..19], swreg[38], swreg[46..49] remain 0 for empty-DPB IRAP. */

    /* swreg[20]: partial_ctb_x/y and picture dimensions in 4-pixel units. */
    ctb_sz = 1u << sps->log2_max_cb_size;
    img.swreg[20] = ((((sps->pic_width_in_luma_samples & (ctb_sz - 1u)) != 0u) ? 1u : 0u) << 31) |
                    ((((sps->pic_height_in_luma_samples & (ctb_sz - 1u)) != 0u) ? 1u : 0u) << 30) |
                    (((sps->pic_width_in_luma_samples >> 2) & 0x0FFFu) << 16) |
                    ((sps->pic_height_in_luma_samples >> 2) & 0x0FFFu);

    img.swreg[55] = XRING_VPU_HEVC_SWREG55_VAL;
    img.swreg[58] = XRING_VPU_HEVC_SWREG58_VAL;

    /* 64-bit DMA address pairs (MSB at lower swreg, LSB at higher swreg). */
    set_iova_pair(img.swreg, 64u, 65u, bufs->recon_y_iova);
    set_iova_pair(img.swreg, 98u, 99u, bufs->recon_c_iova);
    set_iova_pair(img.swreg, 132u, 133u, bufs->dmv_iova);
    /* All 16x3=48 reference slots fall back to current recon/dmv (never IOVA=0x0). */
    for (k = 0u; k < XRING_VPU_HEVC_REF_SLOTS; k++) {
        set_iova_pair(img.swreg, (uint16_t)(66u + k * 2u), (uint16_t)(67u + k * 2u),
                      bufs->recon_y_iova);
        set_iova_pair(img.swreg, (uint16_t)(100u + k * 2u), (uint16_t)(101u + k * 2u),
                      bufs->recon_c_iova);
        set_iova_pair(img.swreg, (uint16_t)(134u + k * 2u), (uint16_t)(135u + k * 2u),
                      bufs->dmv_iova);
    }

    /* Mandatory HWIF_TILE_BASE (swreg[166/167]) & scaling_list true source (swreg[170/171]). */
    set_iova_pair(img.swreg, 166u, 167u, bufs->misc_tile_iova);
    set_iova_pair(img.swreg, 168u, 169u, bufs->stream_iova);
    set_iova_pair(img.swreg, 170u, 171u, bufs->misc_sl_iova);
    /* swreg[172/173] (no DIFF_MV) and swreg[174/175] (no CABAC QTABLE) stay explicitly 0. */
    set_iova_pair(img.swreg, 176u, 177u, bufs->strm_status_iova);

    /* Stream buffer total size & ring offset 0 (linear mode). */
    img.swreg[258] = (uint32_t)bufs->stream_buf_size;
    img.swreg[259] = 0u;

    img.swreg[265] = XRING_VPU_HEVC_SWREG265_VAL;
    img.swreg[266] = 0u;
    img.swreg[267] = 0u; /* HWIF_DEC_OUT_QP_E = 0 (qp_dump_support=0 on 0x1fde) */
    set_iova_pair(img.swreg, 268u, 269u, bufs->qp_out_iova);

    img.swreg[275] = XRING_VPU_HEVC_SWREG275_VAL;
    img.swreg[297] = XRING_VPU_HEVC_SWREG297_VAL;
    img.swreg[314] = ((min_lay.recon_stride_bytes & 0xFFFFu) << 16) |
                     (min_lay.recon_stride_bytes & 0xFFFFu);
    img.swreg[317] = XRING_VPU_HEVC_SWREG317_VAL;
    img.swreg[318] = XRING_VPU_HEVC_SWREG318_VAL;
    img.swreg[319] = XRING_VPU_HEVC_SWREG319_VAL;

    /* Enable PP0 channel 0. */
    img.swreg[353] = XRING_VPU_HEVC_SWREG353_PP0_EN;

    /* PP0 linear output: NV12 (fmt=3 -> 0x080C0004) or P010 (fmt=1 -> 0x08040004). */
    img.swreg[384] = (min_lay.out_fmt == XRING_VPU_HEVC_OUT_P010)
                         ? XRING_VPU_HEVC_PP0_SWREG384_P010
                         : XRING_VPU_HEVC_PP0_SWREG384_NV12;
    set_iova_pair(img.swreg, 385u, 386u, bufs->pp0_y_iova);
    set_iova_pair(img.swreg, 387u, 388u, bufs->pp0_c_iova);
    set_iova_pair(img.swreg, 389u, 390u, bufs->pp0_c_iova);
    img.swreg[391] = ((bufs->pp0_ystride & 0xFFFFu) << 16) | (bufs->pp0_cstride & 0xFFFFu);
    img.swreg[392] = (((sps->crop_x >> 1) & 0x1FFFu) << 16) | ((sps->crop_y >> 1) & 0x1FFFu);
    img.swreg[393] = (((disp_w >> 1) & 0xFFFFu) << 16) | ((disp_h >> 1) & 0xFFFFu);
    img.swreg[394] = 0x00000101u;
    img.swreg[395] = ((disp_w & 0xFFFFu) << 16) | (disp_h & 0xFFFFu);
    img.swreg[397] = 0x01000000u;
    img.swreg[398] = 0x01000000u;
    set_iova_pair(img.swreg, 401u, 402u, bufs->pp0_lanczos_iova);
    img.swreg[414] = 0u;
    img.swreg[415] = (((disp_w >> 1) & 0xFFFFu) << 16) | ((disp_h >> 1) & 0xFFFFu);
    /* swreg[416..767] stay 0 so words[429] == swreg[416] == 0 (never triggers slice mode). */

    img.recon_stride_bytes = min_lay.recon_stride_bytes;
    img.pp0_ystride = bufs->pp0_ystride;
    img.pp0_cstride = bufs->pp0_cstride;
    img.out_width = disp_w;
    img.out_height = disp_h;
    img.out_fmt = min_lay.out_fmt;
    img.cut_8bits = min_lay.cut_8bits;

    *out_regs = img;
    return 0;
}

XRING_VPU_API int xring_vpu_hevc_build_vcmd(const struct xring_vpu_hevc_reg_image *regs,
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
    if (max_words < XRING_VPU_HEVC_VCMD_WORDS)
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

    /* 1. Prologue RREG(1, 0x0068). */
    rc = xring_vpu_vcmd_emit_rreg(&b, XRING_VCMD_REG_OFF_EXE_ID, 1u,
                                  status_slot_iova + XRING_VCMD_REGBUF_OFF_EXE_ID,
                                  XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;

    /* 2. Interrupt gate: normal IP IRQ gated to VCMD, abnormal IRQ 307 kept enabled. */
    rc = xring_vpu_vcmd_emit_wreg(&b, XRING_VCMD_REG_OFF_INTR_GATE, &intr_gate, 1u,
                                  XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;

    /* 3. Non-secure AXIFE 4-register sequence. */
    if (axife_off != XRING_VPU_SUBMOD_NONE) {
        rc = xring_vpu_axife_emit(&b, axife_off, false);
        if (rc != 0)
            return rc;
    }

    /* 4. Full VC9000D swreg[2..767] bank (766 regs, 768 words with 8B align zero pad). */
    rc = xring_vpu_vcmd_emit_wreg(&b, (uint32_t)main_off + (2u * 4u),
                                  &regs->swreg[2], XRING_VPU_HEVC_SWREG_COUNT - 2u,
                                  XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;

    /* 5. Trigger DEC_E = 1 via swreg[0..1]. */
    rc = xring_vpu_vcmd_emit_wreg(&b, (uint32_t)main_off, trig_regs, 2u,
                                  XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;

    /* 6. STALL waiting for VCD frame-ready interrupt (0x0100). */
    rc = xring_vpu_vcmd_emit_stall(&b, 0u, XRING_VCMD_VCD_FRAME_RDY_INT);
    if (rc != 0)
        return rc;

    /* 7. Read back 8 hardware status words. */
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

    /* 8. Clear VC9000D swreg[1] interrupts via RW0C CLRINT. */
    rc = xring_vpu_vcmd_emit_clrint(&b, XRING_VCMD_CLRINT_RW0C,
                                    (uint32_t)main_off + (1u * 4u),
                                    XRING_VPU_VDEC_CLRINT_MASK);
    if (rc != 0)
        return rc;

    /* 9. Epilogue RREG(27, 0x0000) + END. */
    rc = xring_vpu_vcmd_emit_rreg(&b, 0x0000u, XRING_VCMD_REG_NUM_READ,
                                  status_slot_iova, XRING_VCMD_ADDR_MODE_INC);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_end(&b);
    if (rc != 0)
        return rc;

    if (b.len_words > XRING_VPU_VDEC_SLICE_CTRL_WORD &&
        (out_words[XRING_VPU_VDEC_SLICE_CTRL_WORD] & XRING_VPU_VDEC_SLICE_ENABLE_MASK) ==
            XRING_VPU_VDEC_SLICE_ENABLE_MASK)
        return -EBADMSG;

    *out_word_count = b.len_words;
    return 0;
}

/* =========================================================================
 * Strict Mock VDEC + Mock DMA-BUF backend & register auditor for HEVC
 * ========================================================================= */

static void mock_set_fail(struct xring_vpu_hevc_mock_vdec *m, int err, const char *msg)
{
    m->audit_passed = false;
    m->audit_errno = err;
    snprintf(m->audit_msg, sizeof(m->audit_msg), "%s", msg);
}

static uint8_t *mock_resolve_iova_locked(struct xring_vpu_hevc_mock_vdec *m,
                                         uint64_t iova, size_t need_len,
                                         size_t align, int *out_buf_idx)
{
    uint32_t i;

    if (iova == 0u || need_len == 0u || (iova & (uint64_t)(align - 1u)) != 0u)
        return NULL;
    if (iova > UINT64_MAX - (uint64_t)need_len)
        return NULL;
    for (i = 0u; i < XRING_VPU_HEVC_MOCK_MAX_BUFS; i++) {
        struct xring_vpu_hevc_mock_buf_entry *e = &m->bufs[i];
        if (!e->in_use || !e->host_mem)
            continue;
        if (iova >= e->iova && (iova - e->iova) <= e->size &&
            need_len <= e->size - (size_t)(iova - e->iova)) {
            if (out_buf_idx)
                *out_buf_idx = (int)i;
            return e->host_mem + (size_t)(iova - e->iova);
        }
    }
    return NULL;
}

static bool buf_is_all_zero(const uint8_t *p, size_t n)
{
    size_t i;

    for (i = 0u; i < n; i++) {
        if (p[i] != 0u)
            return false;
    }
    return true;
}

static int mock_extract_swregs_from_vcmd(struct xring_vpu_hevc_mock_vdec *m,
                                         uint32_t *swreg, uint32_t *vregs)
{
    const uint32_t *w = m->last_cmdbuf;
    size_t n = m->last_cmdbuf_words;
    size_t pos = 0u;
    bool seen_gate = false;
    bool seen_main_bank = false;
    bool seen_trig = false;
    bool seen_stall = false;
    bool seen_clrint = false;
    bool seen_end = false;
    uint32_t axife_hits = 0u;
    uint32_t rreg_status_hits = 0u;
    uint32_t main_off = XRING_VPU_VDEC_MAIN_OFF;
    uint32_t axife_off = XRING_VPU_VDEC_AXIFE_OFF;

    memset(swreg, 0, XRING_VPU_HEVC_SWREG_COUNT * sizeof(uint32_t));
    if (n != XRING_VPU_HEVC_VCMD_WORDS) {
        mock_set_fail(m, -EBADMSG, "vcmd word count != 820");
        return -EBADMSG;
    }
    if ((w[XRING_VPU_VDEC_SLICE_CTRL_WORD] & XRING_VPU_VDEC_SLICE_ENABLE_MASK) ==
            XRING_VPU_VDEC_SLICE_ENABLE_MASK) {
        mock_set_fail(m, -EBADMSG, "slice-mode sentinel word[429] set");
        return -EBADMSG;
    }

    while (pos < n) {
        uint32_t hdr = w[pos];
        uint32_t op = hdr & XRING_VCMD_OPCODE_MASK;

        if (op == XRING_VCMD_OPCODE_WREG) {
            uint32_t cnt = (hdr >> 16) & 0x3FFu;
            uint32_t addr = hdr & 0xFFFFu;
            size_t step;

            if (cnt == 0u)
                cnt = 1024u;
            step = 1u + (size_t)cnt;
            if ((step & 1u) != 0u)
                step++;
            if (pos + step > n) {
                mock_set_fail(m, -EBADMSG, "truncated WREG command");
                return -EBADMSG;
            }
            if (addr == XRING_VCMD_REG_OFF_INTR_GATE && cnt == 1u &&
                w[pos + 1u] == XRING_VPU_VDEC_INTR_GATE_VAL) {
                seen_gate = true;
                (*vregs)++;
            } else if (addr == axife_off + 0x74u && cnt == 1u && w[pos + 1u] == 0u) {
                axife_hits |= 1u;
            } else if (addr == axife_off + 0x88u && cnt == 1u && w[pos + 1u] == 0xFu) {
                axife_hits |= 2u;
            } else if (addr == axife_off + 0x2Cu && cnt == 1u && w[pos + 1u] == 0u) {
                axife_hits |= 4u;
            } else if (addr == axife_off + 0x28u && cnt == 1u && w[pos + 1u] == 2u) {
                axife_hits |= 8u;
            } else if (addr == main_off + 8u && cnt == XRING_VPU_HEVC_SWREG_COUNT - 2u) {
                memcpy(&swreg[2], &w[pos + 1u], cnt * sizeof(uint32_t));
                if (w[pos + 1u + cnt] != 0u) {
                    mock_set_fail(m, -EBADMSG, "non-zero WREG 8B alignment pad");
                    return -EBADMSG;
                }
                seen_main_bank = true;
                (*vregs)++;
            } else if (addr == main_off && cnt == 2u &&
                       w[pos + 1u] == 0u && w[pos + 2u] == XRING_VPU_SWREG1_DEC_E) {
                seen_trig = true;
                (*vregs)++;
            }
            pos += step;
        } else if (op == XRING_VCMD_OPCODE_RREG) {
            uint32_t addr = hdr & 0xFFFFu;
            if (pos + 4u > n) {
                mock_set_fail(m, -EBADMSG, "truncated RREG command");
                return -EBADMSG;
            }
            if (addr == main_off || addr == main_off + 4u ||
                addr == main_off + 261u * 4u || addr == main_off + 270u * 4u ||
                addr == main_off + 168u * 4u || addr == main_off + 62u * 4u)
                rreg_status_hits++;
            pos += 4u;
        } else if (op == XRING_VCMD_OPCODE_STALL) {
            if (pos + 2u > n) {
                mock_set_fail(m, -EBADMSG, "truncated STALL command");
                return -EBADMSG;
            }
            if ((hdr & 0xFFFFu) == XRING_VCMD_VCD_FRAME_RDY_INT)
                seen_stall = true;
            pos += 2u;
        } else if (op == XRING_VCMD_OPCODE_CLRINT) {
            if (pos + 2u > n) {
                mock_set_fail(m, -EBADMSG, "truncated CLRINT command");
                return -EBADMSG;
            }
            if ((hdr & 0xFFFFu) == main_off + 4u && w[pos + 1u] == XRING_VPU_VDEC_CLRINT_MASK)
                seen_clrint = true;
            pos += 2u;
        } else if (op == XRING_VCMD_OPCODE_END) {
            if (pos + 2u > n) {
                mock_set_fail(m, -EBADMSG, "truncated END command");
                return -EBADMSG;
            }
            seen_end = true;
            pos += 2u;
            break;
        } else {
            mock_set_fail(m, -EBADMSG, "unexpected VCMD opcode");
            return -EBADMSG;
        }
    }

    if (!seen_gate || axife_hits != 0xFu || !seen_main_bank || !seen_trig ||
        !seen_stall || rreg_status_hits != 6u || !seen_clrint || !seen_end || pos != n) {
        mock_set_fail(m, -EBADMSG, "incomplete VCMD v1.5.0 frame sequence");
        return -EBADMSG;
    }
    *vregs += 4u;
    return 0;
}

static void mock_audit_and_execute_locked(struct xring_vpu_hevc_mock_vdec *m)
{
    uint32_t *r = m->last_swreg;
    uint32_t vregs = 0u;
    uint32_t min_cb, max_cb, min_tb, max_tb, log2_pm;
    uint32_t cbs_w, cbs_h, pic_w, pic_h, ctb_sz, ctb_w, ctb_h;
    uint32_t bd_l_m8, bd_c_m8, pw, exp_rstr;
    uint32_t start_bit, lead_bytes, strm_len, strm_buf_sz;
    uint32_t crop_x, crop_y, disp_w, disp_h, pp0_ys, pp0_cs;
    bool is_p010;
    size_t bpp, recon_y_len, recon_c_len, dmv_len, qp_len, pp0_y_len, pp0_c_len;
    uint64_t io_strm, io_ry, io_rc, io_dmv, io_tile, io_sl, io_stat, io_qp;
    uint64_t io_py, io_pc, io_pb, io_lanc;
    uint8_t *p_strm, *p_ry, *p_rc, *p_dmv, *p_tile, *p_sl, *p_stat, *p_qp;
    uint8_t *p_py, *p_pc, *p_lanc;
    uint16_t k;
    uint32_t x, y;

    m->audit_passed = false;
    m->audit_errno = -EINVAL;
    m->verified_regs = 0u;
    m->audit_msg[0] = '\0';

    if (mock_extract_swregs_from_vcmd(m, r, &vregs) != 0)
        return;

    /* PHASE A: Zero-IOVA checks FIRST -> return -EFAULT before equality checks! */
    io_ry = get_iova_pair(r, 64u, 65u);
    io_rc = get_iova_pair(r, 98u, 99u);
    io_dmv = get_iova_pair(r, 132u, 133u);
    io_tile = get_iova_pair(r, 166u, 167u);
    io_strm = get_iova_pair(r, 168u, 169u);
    io_sl = get_iova_pair(r, 170u, 171u);
    io_stat = get_iova_pair(r, 176u, 177u);
    io_qp = get_iova_pair(r, 268u, 269u);
    io_py = get_iova_pair(r, 385u, 386u);
    io_pc = get_iova_pair(r, 387u, 388u);
    io_pb = get_iova_pair(r, 389u, 390u);
    io_lanc = get_iova_pair(r, 401u, 402u);

    if (io_ry == 0u || io_rc == 0u || io_dmv == 0u || io_tile == 0u ||
        io_strm == 0u || io_sl == 0u || io_stat == 0u || io_qp == 0u ||
        io_py == 0u || io_pc == 0u || io_pb == 0u || io_lanc == 0u) {
        mock_set_fail(m, -EFAULT, "active HEVC DMA pointer is IOVA=0x0");
        return;
    }
    vregs += 12u;

    for (k = 0u; k < XRING_VPU_HEVC_REF_SLOTS; k++) {
        if (get_iova_pair(r, (uint16_t)(66u + k * 2u), (uint16_t)(67u + k * 2u)) == 0u ||
            get_iova_pair(r, (uint16_t)(100u + k * 2u), (uint16_t)(101u + k * 2u)) == 0u ||
            get_iova_pair(r, (uint16_t)(134u + k * 2u), (uint16_t)(135u + k * 2u)) == 0u) {
            mock_set_fail(m, -EFAULT, "reference fallback slot has IOVA=0x0");
            return;
        }
    }
    vregs += 48u;

    /* PHASE B: Explicitly forbidden / zero-only HEVC register banks. */
    if (get_iova_pair(r, 172u, 173u) != 0u) {
        mock_set_fail(m, -EINVAL, "swreg[172/173] DIFF_MV must be 0 for HEVC");
        return;
    }
    if (get_iova_pair(r, 174u, 175u) != 0u) {
        mock_set_fail(m, -EINVAL, "swreg[174/175] QTABLE must be 0 (scaling_list is 170/171)");
        return;
    }
    for (k = 178u; k <= 183u; k++) {
        if (r[k] != 0u) {
            mock_set_fail(m, -EINVAL, "single-tile swreg[178..183] must be 0");
            return;
        }
    }
    for (k = 189u; k <= 256u; k++) {
        if (r[k] != 0u) {
            mock_set_fail(m, -EINVAL, "RFC disabled: swreg[189..256] must be 0");
            return;
        }
    }
    for (k = 271u; k <= 274u; k++) {
        if (r[k] != 0u) {
            mock_set_fail(m, -EINVAL, "single-tile swreg[271..274] must be 0");
            return;
        }
    }
    for (k = 362u; k <= 365u; k++) {
        if (r[k] != 0u) {
            mock_set_fail(m, -EINVAL, "swreg[362..365] must be 0");
            return;
        }
    }
    for (k = 403u; k <= 410u; k++) {
        if (r[k] != 0u) {
            mock_set_fail(m, -EINVAL, "swreg[403..410] must be 0");
            return;
        }
    }
    for (k = 416u; k < XRING_VPU_HEVC_SWREG_COUNT; k++) {
        if (r[k] != 0u) {
            mock_set_fail(m, -EINVAL, "swreg[416..767] must be 0");
            return;
        }
    }
    for (k = 14u; k <= 19u; k++) {
        if (r[k] != 0u) {
            mock_set_fail(m, -EINVAL, "empty-DPB IRAP swreg[14..19] must be 0");
            return;
        }
    }
    if (r[38] != 0u || r[46] != 0u || r[47] != 0u || r[48] != 0u || r[49] != 0u) {
        mock_set_fail(m, -EINVAL, "empty-DPB IRAP swreg[38,46..49] must be 0");
        return;
    }
    vregs += 9u;

    /* PHASE C: Core HEVC scalar control registers (#272 exact contract). */
    if (r[2] != XRING_VPU_HEVC_SWREG2_VAL) {
        mock_set_fail(m, -EINVAL, "swreg[2] must be 0x00003400 (bit[7]=0 for HEVC)");
        return;
    }
    if ((r[3] & ~0x00004000u) != 0x6000110Cu) {
        mock_set_fail(m, -EINVAL, "swreg[3] DEC_MODE=12/WRITE_MVS/EC_BYPASS mismatch");
        return;
    }
    if ((r[4] & 0x1Fu) != 1u || (r[4] & 0x20u) != 0u) {
        mock_set_fail(m, -EINVAL, "swreg[4] REF_FRAMES must be 1 for empty-DPB IRAP");
        return;
    }
    start_bit = (r[5] >> 25) & 0x7Fu;
    if (start_bit > 120u || (start_bit & 7u) != 0u ||
        (r[5] & (1u << 24)) != 0u || (r[5] & 0x0000200Fu) != 0u) {
        mock_set_fail(m, -EINVAL, "swreg[5] start_bit/sl_en/reserved mismatch");
        return;
    }
    lead_bytes = start_bit >> 3;
    strm_len = r[6];
    strm_buf_sz = r[258];
    if (strm_len == 0u || strm_len <= lead_bytes || strm_len > strm_buf_sz || r[259] != 0u) {
        mock_set_fail(m, -EINVAL, "swreg[6]/swreg[258]/swreg[259] stream bounds invalid");
        return;
    }
    if ((r[7] & 0x69000007u) != 0u) {
        mock_set_fail(m, -EINVAL, "swreg[7] reserved/mono/tiles_lf bits non-zero");
        return;
    }
    if ((r[8] & (1u << 16)) == 0u || (r[8] & 0x3FFE000Fu) != 0u) {
        mock_set_fail(m, -EINVAL, "swreg[8] IRAP bit or reserved bits invalid");
        return;
    }
    bd_l_m8 = (r[8] >> 6) & 0x3u;
    bd_c_m8 = (r[8] >> 4) & 0x3u;
    if (!((bd_l_m8 == 0u && bd_c_m8 == 0u) || (bd_l_m8 == 2u && bd_c_m8 == 2u))) {
        mock_set_fail(m, -EINVAL, "swreg[8] bit_depth_minus8 must be 0 or 2");
        return;
    }
    {
        uint32_t l1_def = (r[9] >> 19) & 0x1Fu;
        uint32_t l0_def = (r[9] >> 14) & 0x1Fu;
        if (l0_def < 1u || l0_def > 15u || l1_def < 1u || l1_def > 15u) {
            mock_set_fail(m, -EINVAL, "swreg[9] l0/l1 default active must be 1..15");
            return;
        }
    }
    if ((r[10] & ~1u) != XRING_VPU_HEVC_SWREG10_SINGLE_TILE) {
        mock_set_fail(m, -EINVAL, "swreg[10] must set tile_cols=1 tile_rows=1 (0x00021000)");
        return;
    }
    if ((r[12] & 0xFFFF0000u) != 0u) {
        mock_set_fail(m, -EINVAL, "swreg[12] upper reserved bits non-zero");
        return;
    }
    min_cb = (r[12] >> 13) & 0x7u;
    max_cb = (r[12] >> 10) & 0x7u;
    if (min_cb < 3u || min_cb > 6u || max_cb < 4u || max_cb > 6u || max_cb < min_cb) {
        mock_set_fail(m, -EINVAL, "swreg[12] absolute log2_min/max_cb out of range");
        return;
    }
    if ((r[13] & (1u << 31)) == 0u || (r[13] & 0x00FF0000u) != 0u) {
        mock_set_fail(m, -EINVAL, "swreg[13] START_CODE_E or reserved bits invalid");
        return;
    }
    min_tb = (r[13] >> 13) & 0x7u;
    max_tb = (r[13] >> 10) & 0x7u;
    log2_pm = r[13] & 0xFu;
    if (min_tb < 2u || min_tb > 5u || max_tb < min_tb || max_tb > 5u ||
        min_tb >= min_cb || max_tb > max_cb || log2_pm < 2u || log2_pm > max_cb) {
        mock_set_fail(m, -EINVAL, "swreg[13] tb sizes or log2_parallel_merge invalid");
        return;
    }

    cbs_w = (r[4] >> 19) & 0x1FFFu;
    cbs_h = (r[4] >> 6) & 0x1FFFu;
    pic_w = cbs_w << min_cb;
    pic_h = cbs_h << min_cb;
    if (pic_w < XRING_VPU_HEVC_MIN_DIM || pic_w > XRING_VPU_HEVC_MAX_DIM ||
        pic_h < XRING_VPU_HEVC_MIN_DIM || pic_h > XRING_VPU_HEVC_MAX_DIM) {
        mock_set_fail(m, -EINVAL, "swreg[4] coded picture dimensions out of range");
        return;
    }
    ctb_sz = 1u << max_cb;
    ctb_w = (pic_w + ctb_sz - 1u) >> max_cb;
    ctb_h = (pic_h + ctb_sz - 1u) >> max_cb;
    {
        uint32_t exp20 = ((((pic_w & (ctb_sz - 1u)) != 0u) ? 1u : 0u) << 31) |
                         ((((pic_h & (ctb_sz - 1u)) != 0u) ? 1u : 0u) << 30) |
                         (((pic_w >> 2) & 0x0FFFu) << 16) |
                         ((pic_h >> 2) & 0x0FFFu);
        if (r[20] != exp20) {
            mock_set_fail(m, -EINVAL, "swreg[20] partial_ctb or 4px dimensions mismatch");
            return;
        }
    }

    if (r[55] != XRING_VPU_HEVC_SWREG55_VAL || r[58] != XRING_VPU_HEVC_SWREG58_VAL ||
        r[265] != XRING_VPU_HEVC_SWREG265_VAL || r[266] != 0u || r[267] != 0u ||
        r[275] != XRING_VPU_HEVC_SWREG275_VAL || r[297] != XRING_VPU_HEVC_SWREG297_VAL ||
        r[317] != XRING_VPU_HEVC_SWREG317_VAL || r[318] != XRING_VPU_HEVC_SWREG318_VAL ||
        r[319] != XRING_VPU_HEVC_SWREG319_VAL || r[353] != XRING_VPU_HEVC_SWREG353_PP0_EN) {
        mock_set_fail(m, -EINVAL, "common VC9000D/single-core/PP0 config mismatch");
        return;
    }

    /* CRITICAL #272 trap #2: packed 10-bit 4x4 tiled internal reconstruction stride. */
    pw = (bd_l_m8 == 0u) ? 8u : 10u;
    exp_rstr = (((pic_w * 4u * pw) + 1023u) & ~1023u) >> 3;
    if (r[314] != ((exp_rstr << 16) | exp_rstr)) {
        mock_set_fail(m, -EINVAL, "swreg[314] packed 4x4 tiled recon stride mismatch");
        return;
    }

    /* CRITICAL #272 trap #3: PP0 output format code (NV12=3 -> 0x080C0004, P010=1 -> 0x08040004). */
    if (r[384] == XRING_VPU_HEVC_PP0_SWREG384_P010) {
        if (bd_l_m8 != 2u) {
            mock_set_fail(m, -EINVAL, "PP0 P010 format forbidden on 8-bit HEVC stream");
            return;
        }
        is_p010 = true;
    } else if (r[384] == XRING_VPU_HEVC_PP0_SWREG384_NV12) {
        is_p010 = false;
    } else {
        mock_set_fail(m, -EINVAL, "swreg[384] unsupported PP0 output format code");
        return;
    }

    pp0_ys = (r[391] >> 16) & 0xFFFFu;
    pp0_cs = r[391] & 0xFFFFu;
    crop_x = ((r[392] >> 16) & 0x1FFFu) << 1;
    crop_y = (r[392] & 0x1FFFu) << 1;
    disp_w = (r[395] >> 16) & 0xFFFFu;
    disp_h = r[395] & 0xFFFFu;
    bpp = is_p010 ? 2u : 1u;
    if ((r[392] & 0xE000E000u) != 0u ||
        disp_w < XRING_VPU_HEVC_MIN_DISP_DIM || disp_h < XRING_VPU_HEVC_MIN_DISP_DIM ||
        (disp_w & 1u) != 0u || (disp_h & 1u) != 0u ||
        crop_x > pic_w - disp_w || crop_y > pic_h - disp_h ||
        r[393] != (((disp_w >> 1) << 16) | (disp_h >> 1)) ||
        r[394] != 0x00000101u ||
        r[397] != 0x01000000u || r[398] != 0x01000000u ||
        r[399] != 0u || r[400] != 0u || r[414] != 0u ||
        r[415] != r[393] ||
        pp0_ys < disp_w * bpp || pp0_cs < disp_w * bpp ||
        (pp0_ys & 15u) != 0u || (pp0_cs & 15u) != 0u ||
        io_pb != io_pc) {
        mock_set_fail(m, -EINVAL, "PP0 crop/stride/bypass register mismatch");
        return;
    }
    vregs += 24u;

    /* PHASE D: Resolve all active DMA-BUFs, verify contents & anti-aliasing. */
    recon_y_len = (size_t)exp_rstr * (size_t)(pic_h / 4u);
    recon_c_len = ((recon_y_len / 2u) + 127u) & ~(size_t)127u;
    dmv_len = ((((size_t)((pic_w + 63u) & ~63u) * 4u * ((pic_h + 63u) / 64u)) + 127u) &
               ~(size_t)127u) + 128u;
    qp_len = ((((size_t)ctb_w << (2u * max_cb - 8u)) + 63u) & ~(size_t)63u) * (size_t)ctb_h;
    pp0_y_len = (size_t)pp0_ys * (size_t)disp_h;
    pp0_c_len = (size_t)pp0_cs * (size_t)(disp_h / 2u);

    p_strm = mock_resolve_iova_locked(m, io_strm, strm_buf_sz, 16u, NULL);
    p_ry = mock_resolve_iova_locked(m, io_ry, recon_y_len, 128u, NULL);
    p_rc = mock_resolve_iova_locked(m, io_rc, recon_c_len, 128u, NULL);
    p_dmv = mock_resolve_iova_locked(m, io_dmv, dmv_len, 128u, NULL);
    p_sl = mock_resolve_iova_locked(m, io_sl, XRING_VPU_HEVC_MISC_SL_BYTES, 128u, NULL);
    p_tile = mock_resolve_iova_locked(m, io_tile, XRING_VPU_HEVC_MISC_TILE_BYTES, 128u, NULL);
    p_stat = mock_resolve_iova_locked(m, io_stat, XRING_VPU_HEVC_STRM_STATUS_MIN_BYTES, 64u, NULL);
    p_qp = mock_resolve_iova_locked(m, io_qp, qp_len, 64u, NULL);
    p_lanc = mock_resolve_iova_locked(m, io_lanc, XRING_VPU_HEVC_PP0_LANCZOS_MIN_BYTES, 64u, NULL);
    p_py = mock_resolve_iova_locked(m, io_py, pp0_y_len, 16u, NULL);
    p_pc = mock_resolve_iova_locked(m, io_pc, pp0_c_len, 16u, NULL);
    if (!p_strm || !p_ry || !p_rc || !p_dmv || !p_sl || !p_tile ||
        !p_stat || !p_qp || !p_lanc || !p_py || !p_pc) {
        mock_set_fail(m, -EFAULT, "DMA pointer unmapped, misaligned, or out of bounds");
        return;
    }

    for (k = 0u; k < XRING_VPU_HEVC_REF_SLOTS; k++) {
        uint64_t rry = get_iova_pair(r, (uint16_t)(66u + k * 2u), (uint16_t)(67u + k * 2u));
        uint64_t rrc = get_iova_pair(r, (uint16_t)(100u + k * 2u), (uint16_t)(101u + k * 2u));
        uint64_t rrd = get_iova_pair(r, (uint16_t)(134u + k * 2u), (uint16_t)(135u + k * 2u));
        if (!mock_resolve_iova_locked(m, rry, recon_y_len, 128u, NULL) ||
            !mock_resolve_iova_locked(m, rrc, recon_c_len, 128u, NULL) ||
            !mock_resolve_iova_locked(m, rrd, dmv_len, 128u, NULL)) {
            mock_set_fail(m, -EFAULT, "reference fallback slot unmapped or undersized");
            return;
        }
    }

    /* Anti-aliasing across all 11 sub-regions. */
    {
        const uint64_t bases[11] = {
            io_strm, io_ry, io_rc, io_dmv, io_sl, io_tile,
            io_stat, io_qp, io_lanc, io_py, io_pc,
        };
        const size_t lens[11] = {
            strm_buf_sz, recon_y_len, recon_c_len, dmv_len,
            XRING_VPU_HEVC_MISC_SL_BYTES, XRING_VPU_HEVC_MISC_TILE_BYTES,
            XRING_VPU_HEVC_STRM_STATUS_MIN_BYTES, qp_len,
            XRING_VPU_HEVC_PP0_LANCZOS_MIN_BYTES, pp0_y_len, pp0_c_len,
        };
        size_t i, j;
        for (i = 0u; i < 11u; i++) {
            for (j = i + 1u; j < 11u; j++) {
                if (iova_ranges_overlap(bases[i], lens[i], bases[j], lens[j])) {
                    mock_set_fail(m, -EFAULT, "aliased/overlapping HEVC DMA-BUF regions");
                    return;
                }
            }
        }
    }

    /* Verify Annex-B start code at stream_iova + lead_bytes. */
    {
        const uint8_t *sp = p_strm + lead_bytes;
        size_t rem = strm_len - lead_bytes;
        bool sc_ok = (rem >= 4u && sp[0] == 0u && sp[1] == 0u && sp[2] == 1u) ||
                     (rem >= 5u && sp[0] == 0u && sp[1] == 0u && sp[2] == 0u && sp[3] == 1u);
        if (!sc_ok) {
            mock_set_fail(m, -EBADMSG, "stream buffer missing Annex-B start code at start_bit");
            return;
        }
    }

    /* CRITICAL #272 trap #1: TILE_BASE must hold {u16(ctb_w), u16(ctb_h)} + zero tail! */
    if (read_le16(p_tile) != (uint16_t)ctb_w || read_le16(p_tile + 2u) != (uint16_t)ctb_h ||
        !buf_is_all_zero(p_tile + 4u, XRING_VPU_HEVC_MISC_TILE_BYTES - 4u)) {
        mock_set_fail(m, -EINVAL, "TILE_BASE missing mandatory {u16(ctb_w), u16(ctb_h)}");
        return;
    }
    if (!buf_is_all_zero(p_sl, XRING_VPU_HEVC_MISC_SL_BYTES) ||
        !buf_is_all_zero(p_stat, XRING_VPU_HEVC_STRM_STATUS_MIN_BYTES) ||
        !buf_is_all_zero(p_qp, qp_len) ||
        !buf_is_all_zero(p_lanc, XRING_VPU_HEVC_PP0_LANCZOS_MIN_BYTES)) {
        mock_set_fail(m, -EINVAL, "zeroed HEVC aux/guard/lanczos buffer is dirty");
        return;
    }
    vregs += 6u;

    /* Synthesize deterministic mock PP0 pixels (NOT real HEVC entropy decoding). */
    p_ry[0] = 0x5Au;
    p_rc[0] = 0xA5u;
    p_dmv[0] = 0x12u;

    if (is_p010) {
        for (y = 0u; y < disp_h; y++) {
            uint8_t *row = p_py + (size_t)y * pp0_ys;
            for (x = 0u; x < disp_w; x++) {
                uint16_t val10 = (uint16_t)(64u + ((x * 5u + y * 9u + strm_len) % 877u));
                uint16_t sample = (uint16_t)(val10 << 6);
                write_le16(row + (size_t)x * 2u, sample);
            }
        }
        for (y = 0u; y < disp_h / 2u; y++) {
            uint8_t *row = p_pc + (size_t)y * pp0_cs;
            for (x = 0u; x < disp_w; x += 2u) {
                uint16_t u10 = (uint16_t)(64u + ((x * 3u + y * 7u + 320u) % 897u));
                uint16_t v10 = (uint16_t)(64u + ((x * 7u + y * 3u + 512u) % 897u));
                write_le16(row + (size_t)x * 2u, (uint16_t)(u10 << 6));
                write_le16(row + (size_t)(x + 1u) * 2u, (uint16_t)(v10 << 6));
            }
        }
        if (m->inject_dirty_p010_low6) {
            uint16_t s0 = read_le16(p_py);
            write_le16(p_py, (uint16_t)(s0 | 0x0015u));
        }
    } else {
        for (y = 0u; y < disp_h; y++) {
            uint8_t *row = p_py + (size_t)y * pp0_ys;
            for (x = 0u; x < disp_w; x++) {
                row[x] = (uint8_t)(16u + ((x * 3u + y * 5u + strm_len + bd_l_m8) % 220u));
            }
        }
        for (y = 0u; y < disp_h / 2u; y++) {
            uint8_t *row = p_pc + (size_t)y * pp0_cs;
            for (x = 0u; x < disp_w; x += 2u) {
                row[x] = (uint8_t)(64u + ((x + y * 2u) & 0x7Fu));
                row[x + 1u] = (uint8_t)(64u + ((x * 2u + y) & 0x7Fu));
            }
        }
    }

    memset(m->status_words, 0, sizeof(m->status_words));
    m->status_words[0] = m->vcd_hw_id;
    m->status_words[1] = m->override_status_swreg1
                             ? m->inject_status_swreg1
                             : HEVC_MOCK_DEFAULT_SWREG1_RDY;
    {
        uint64_t end_io = io_strm + strm_len;
        m->status_words[4] = (uint32_t)(end_io >> 32);
        m->status_words[5] = (uint32_t)(end_io & 0xFFFFFFFFu);
    }

    m->audit_passed = true;
    m->audit_errno = 0;
    m->verified_regs = vregs;
    snprintf(m->audit_msg, sizeof(m->audit_msg),
             "OK DEC_MODE=12 %s %ux%u rstr=%u tile=%ux%u",
             is_p010 ? "P010" : "NV12", disp_w, disp_h, exp_rstr, ctb_w, ctb_h);
}

static int hevc_mock_dev_open(void *user_ctx, const char *path)
{
    (void)user_ctx;
    (void)path;
    return 101;
}

static int hevc_mock_dev_close(void *user_ctx, int fd)
{
    struct xring_vpu_hevc_mock_vdec *m = (struct xring_vpu_hevc_mock_vdec *)user_ctx;

    (void)fd;
    if (!m || !m->lock_init)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    m->has_reserved = false;
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int hevc_mock_dev_read_regbuf(void *user_ctx, int fd, uint32_t off, uint32_t *out_word)
{
    struct xring_vpu_hevc_mock_vdec *m = (struct xring_vpu_hevc_mock_vdec *)user_ctx;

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

static int hevc_mock_dev_write_cmdbuf(void *user_ctx, int fd, uint16_t cmdbuf_id,
                                      const uint32_t *words, size_t word_count)
{
    struct xring_vpu_hevc_mock_vdec *m = (struct xring_vpu_hevc_mock_vdec *)user_ctx;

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

static int hevc_mock_dev_ioctl(void *user_ctx, int fd, uint32_t req, void *arg)
{
    struct xring_vpu_hevc_mock_vdec *m = (struct xring_vpu_hevc_mock_vdec *)user_ctx;
    int rc = 0;

    (void)fd;
    if (!m || !m->lock_init || (!arg && req != XRING_VPU_IOC_RELEASE_OWNER))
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

static int hevc_mock_read_status(void *status_ctx, int fd, uint16_t cmdbuf_id,
                                 uint32_t status_inner_off, uint32_t *out_words,
                                 size_t word_count)
{
    struct xring_vpu_hevc_mock_vdec *m = (struct xring_vpu_hevc_mock_vdec *)status_ctx;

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

static int hevc_mock_dmabuf_open_ctx(void *user_ctx, const char *heap_path,
                                     const char *memmap_path, void **out_handle)
{
    (void)heap_path;
    (void)memmap_path;
    if (!user_ctx || !out_handle)
        return -EINVAL;
    *out_handle = user_ctx;
    return 0;
}

static void hevc_mock_dmabuf_close_ctx(void *user_ctx, void *handle)
{
    (void)user_ctx;
    (void)handle;
}

static int hevc_mock_dmabuf_alloc_and_map(void *user_ctx, void *handle, size_t size,
                                          uint32_t memmap_flag,
                                          struct xring_vpu_dmabuf *out_buf)
{
    struct xring_vpu_hevc_mock_vdec *m = (struct xring_vpu_hevc_mock_vdec *)user_ctx;
    size_t aligned_sz = 0u;
    uint8_t *mem;
    uint32_t i;

    (void)handle;
    if (!m || !m->lock_init || !out_buf || size == 0u)
        return -EINVAL;
    if (memmap_flag != XRING_VPU_MEMMAP_FLAG_DEC)
        return -EINVAL;
    if (!align_up_size(size, 4096u, &aligned_sz))
        return -EOVERFLOW;

    /* Fill freshly allocated mock buffers with non-zero poison to prove caller clears them. */
    mem = (uint8_t *)malloc(aligned_sz);
    if (!mem)
        return -ENOMEM;
    memset(mem, 0xCC, aligned_sz);

    pthread_mutex_lock(&m->lock);
    for (i = 0u; i < XRING_VPU_HEVC_MOCK_MAX_BUFS; i++) {
        if (!m->bufs[i].in_use)
            break;
    }
    if (i == XRING_VPU_HEVC_MOCK_MAX_BUFS ||
        m->next_iova > UINT64_MAX - (uint64_t)aligned_sz - HEVC_MOCK_IOVA_STRIDE_GUARD) {
        pthread_mutex_unlock(&m->lock);
        free(mem);
        return -ENOMEM;
    }
    m->bufs[i].in_use = true;
    m->bufs[i].iova = m->next_iova;
    m->bufs[i].host_mem = mem;
    m->bufs[i].size = aligned_sz;
    m->bufs[i].memmap_flag = memmap_flag;
    m->next_iova += (uint64_t)aligned_sz + HEVC_MOCK_IOVA_STRIDE_GUARD;
    m->alloc_count++;

    out_buf->dmabuf_fd = (int)(200u + i);
    out_buf->iova = m->bufs[i].iova;
    out_buf->cpu_va = mem;
    out_buf->size = aligned_sz;
    out_buf->mapped_iova = true;
    out_buf->memmap_flag = memmap_flag;
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int hevc_mock_dmabuf_sync(void *user_ctx, void *handle,
                                 struct xring_vpu_dmabuf *buf, uint64_t sync_flags)
{
    struct xring_vpu_hevc_mock_vdec *m = (struct xring_vpu_hevc_mock_vdec *)user_ctx;

    (void)handle;
    (void)sync_flags;
    if (!m || !m->lock_init || !buf || !buf->cpu_va)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    m->sync_count++;
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static void hevc_mock_dmabuf_unmap_and_free(void *user_ctx, void *handle,
                                            struct xring_vpu_dmabuf *buf)
{
    struct xring_vpu_hevc_mock_vdec *m = (struct xring_vpu_hevc_mock_vdec *)user_ctx;
    uint32_t i;

    (void)handle;
    if (!m || !m->lock_init || !buf)
        return;
    pthread_mutex_lock(&m->lock);
    for (i = 0u; i < XRING_VPU_HEVC_MOCK_MAX_BUFS; i++) {
        if (m->bufs[i].in_use && m->bufs[i].iova == buf->iova &&
            m->bufs[i].host_mem == buf->cpu_va) {
            free(m->bufs[i].host_mem);
            memset(&m->bufs[i], 0, sizeof(m->bufs[i]));
            m->free_count++;
            break;
        }
    }
    pthread_mutex_unlock(&m->lock);
    buf->dmabuf_fd = -1;
    buf->iova = 0u;
    buf->cpu_va = NULL;
    buf->size = 0u;
    buf->mapped_iova = false;
}

XRING_VPU_API int xring_vpu_hevc_mock_vdec_init(struct xring_vpu_hevc_mock_vdec *m)
{
    if (!m)
        return -EINVAL;
    memset(m, 0, sizeof(*m));
    if (pthread_mutex_init(&m->lock, NULL) != 0)
        return -ENOMEM;
    m->lock_init = true;
    m->next_iova = HEVC_MOCK_FIRST_BUF_IOVA;
    m->status_pool_base_iova = HEVC_MOCK_STATUS_POOL_IOVA;
    m->hw_build_id = XRING_VPU_HW_BUILD_ID_VC9000D;
    m->vcd_hw_id = HEVC_MOCK_DEFAULT_VCD_ID;
    m->post_job_hw_build_id = XRING_VPU_HW_BUILD_ID_VC9000D;
    return 0;
}

XRING_VPU_API void xring_vpu_hevc_mock_vdec_destroy(struct xring_vpu_hevc_mock_vdec *m)
{
    uint32_t i;

    if (!m || !m->lock_init)
        return;
    pthread_mutex_lock(&m->lock);
    for (i = 0u; i < XRING_VPU_HEVC_MOCK_MAX_BUFS; i++) {
        if (m->bufs[i].in_use && m->bufs[i].host_mem) {
            free(m->bufs[i].host_mem);
            memset(&m->bufs[i], 0, sizeof(m->bufs[i]));
        }
    }
    pthread_mutex_unlock(&m->lock);
    pthread_mutex_destroy(&m->lock);
    m->lock_init = false;
}

XRING_VPU_API void xring_vpu_hevc_mock_vdec_get_ops(struct xring_vpu_hevc_mock_vdec *m,
                                                    struct xring_vpu_dev_ops *out_dev_ops,
                                                    xring_vpu_read_status_fn *out_status_fn,
                                                    void **out_status_ctx,
                                                    struct xring_vpu_dmabuf_ops *out_dmabuf_ops)
{
    if (out_dev_ops) {
        memset(out_dev_ops, 0, sizeof(*out_dev_ops));
        out_dev_ops->open_fn = hevc_mock_dev_open;
        out_dev_ops->close_fn = hevc_mock_dev_close;
        out_dev_ops->ioctl_fn = hevc_mock_dev_ioctl;
        out_dev_ops->read_regbuf_fn = hevc_mock_dev_read_regbuf;
        out_dev_ops->write_cmdbuf_fn = hevc_mock_dev_write_cmdbuf;
        out_dev_ops->user_ctx = m;
    }
    if (out_status_fn)
        *out_status_fn = hevc_mock_read_status;
    if (out_status_ctx)
        *out_status_ctx = m;
    if (out_dmabuf_ops) {
        memset(out_dmabuf_ops, 0, sizeof(*out_dmabuf_ops));
        out_dmabuf_ops->open_ctx_fn = hevc_mock_dmabuf_open_ctx;
        out_dmabuf_ops->close_ctx_fn = hevc_mock_dmabuf_close_ctx;
        out_dmabuf_ops->alloc_and_map_fn = hevc_mock_dmabuf_alloc_and_map;
        out_dmabuf_ops->sync_fn = hevc_mock_dmabuf_sync;
        out_dmabuf_ops->unmap_and_free_fn = hevc_mock_dmabuf_unmap_and_free;
        out_dmabuf_ops->user_ctx = m;
    }
}

/* =========================================================================
 * End-to-end single-frame HEVC Main / Main10 IRAP decode
 * ========================================================================= */

struct hevc_slot_build_ctx {
    const struct xring_vpu_hevc_reg_image *regs;
    uint16_t axife_off;
    uint16_t main_off;
};

static int build_hevc_for_slot(void *build_ctx, uint16_t cmdbuf_id,
                               uint64_t status_slot_iova,
                               uint32_t *out_words, size_t max_words,
                               size_t *out_word_count)
{
    const struct hevc_slot_build_ctx *ctx = (const struct hevc_slot_build_ctx *)build_ctx;

    (void)cmdbuf_id;
    return xring_vpu_hevc_build_vcmd(ctx->regs, ctx->axife_off, ctx->main_off,
                                     status_slot_iova, out_words, max_words, out_word_count);
}

static bool hevc_dmabuf_needs_cleanup(const struct xring_vpu_dmabuf *b)
{
    return b && (b->mapped_iova || b->cpu_va != NULL || b->dmabuf_fd >= 0);
}

static int hevc_stage_zero_dmabuf(const struct xring_vpu_dmabuf_ops *ops,
                                  void *handle, struct xring_vpu_dmabuf *b)
{
    int rc = ops->sync_fn(ops->user_ctx, handle, b,
                          XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_WRITE);
    if (rc != 0)
        return rc;
    memset(b->cpu_va, 0, b->size);
    return ops->sync_fn(ops->user_ctx, handle, b,
                        XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
}

static void unpack_pp0_semiplanar(const uint8_t *src,
                                  const struct xring_vpu_hevc_buf_layout *lay,
                                  uint32_t width, uint32_t height,
                                  uint8_t *dst)
{
    size_t bpp = (lay->out_fmt == XRING_VPU_HEVC_OUT_P010) ? 2u : 1u;
    size_t row_bytes = (size_t)width * bpp;
    const uint8_t *src_c = src + lay->pp0_c_offset;
    uint8_t *dst_c = dst + row_bytes * (size_t)height;
    uint32_t y;

    for (y = 0u; y < height; y++)
        memcpy(dst + (size_t)y * row_bytes, src + (size_t)y * lay->pp0_ystride, row_bytes);
    for (y = 0u; y < height / 2u; y++)
        memcpy(dst_c + (size_t)y * row_bytes, src_c + (size_t)y * lay->pp0_cstride, row_bytes);
}

XRING_VPU_API int xring_vpu_hevc_decode_frame(const uint8_t *annexb,
                                              size_t annexb_len,
                                              const struct xring_vpu_hevc_decode_opts *opts,
                                              uint8_t **out_pixels,
                                              size_t *out_bytes,
                                              struct xring_vpu_hevc_decode_result *out_res)
{
    struct xring_vpu_hevc_decode_result res;
    struct xring_vpu_hevc_hw_bufs hw_bufs;
    struct xring_vpu_hevc_reg_image *reg_img = NULL;
    struct xring_vpu_session sess;
    struct xring_vpu_dev_ops dev_ops;
    struct xring_vpu_dmabuf_ops dmabuf_ops;
    struct xring_vpu_hevc_mock_vdec *local_mock = NULL;
    struct xring_vpu_dmabuf buf_stream;
    struct xring_vpu_dmabuf buf_recon;
    struct xring_vpu_dmabuf buf_dmv;
    struct xring_vpu_dmabuf buf_misc;
    struct xring_vpu_dmabuf buf_strm_status;
    struct xring_vpu_dmabuf buf_qp_out;
    struct xring_vpu_dmabuf buf_pp0_lanczos;
    struct xring_vpu_dmabuf buf_pp0;
    xring_vpu_read_status_fn status_fn = NULL;
    void *status_ctx = NULL;
    void *dmabuf_handle = NULL;
    uint8_t *pixels = NULL;
    const char *vdec_path = "/dev/xring_vdec";
    const char *memmap_path = "/dev/xring_vpu_memmap";
    const char *heap_path = NULL;
    enum xring_vpu_hevc_out_fmt req_fmt = XRING_VPU_HEVC_OUT_AUTO;
    uint32_t stride_align = 16u;
    uint16_t priority = XRING_VCMD_PRIO_NORMAL;
    uint64_t freq_hz = 0u;
    uint64_t owner_tag = UINT64_C(0x4445433048323635);
    bool sess_init = false;
    bool sess_open = false;
    int rc;

    if (!annexb || annexb_len == 0u || !out_pixels || !out_bytes)
        return -EINVAL;
    *out_pixels = NULL;
    *out_bytes = 0u;

    memset(&res, 0, sizeof(res));
    memset(&buf_stream, 0, sizeof(buf_stream));
    memset(&buf_recon, 0, sizeof(buf_recon));
    memset(&buf_dmv, 0, sizeof(buf_dmv));
    memset(&buf_misc, 0, sizeof(buf_misc));
    memset(&buf_strm_status, 0, sizeof(buf_strm_status));
    memset(&buf_qp_out, 0, sizeof(buf_qp_out));
    memset(&buf_pp0_lanczos, 0, sizeof(buf_pp0_lanczos));
    memset(&buf_pp0, 0, sizeof(buf_pp0));
    buf_stream.dmabuf_fd = -1;
    buf_recon.dmabuf_fd = -1;
    buf_dmv.dmabuf_fd = -1;
    buf_misc.dmabuf_fd = -1;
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
        req_fmt = opts->out_fmt;
        if (opts->pp0_stride_align != 0u)
            stride_align = opts->pp0_stride_align;
        priority = opts->priority;
        freq_hz = opts->frequency_hz;
        if (opts->owner_tag != 0u)
            owner_tag = opts->owner_tag;
    }

    /* 1. Parse and validate HEVC Main/Main10 single-tile single-slice IRAP bitstream. */
    rc = xring_vpu_hevc_parse_frame(annexb, annexb_len, &res.frame);
    if (rc != 0)
        goto out;

    /* 2. Compute aligned DMA-BUF sizes & packed 10-bit 4x4 tiled recon stride. */
    rc = xring_vpu_hevc_calc_buf_layout(&res.frame, req_fmt, stride_align, &res.layout);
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
        local_mock = (struct xring_vpu_hevc_mock_vdec *)calloc(1u, sizeof(*local_mock));
        if (!local_mock) {
            rc = -ENOMEM;
            goto out;
        }
        rc = xring_vpu_hevc_mock_vdec_init(local_mock);
        if (rc != 0) {
            free(local_mock);
            local_mock = NULL;
            goto out;
        }
        xring_vpu_hevc_mock_vdec_get_ops(local_mock, &dev_ops, &status_fn,
                                         &status_ctx, &dmabuf_ops);
        res.mock_used = true;
    } else {
        xring_vpu_posix_dev_ops(&dev_ops);
        xring_vpu_posix_dmabuf_ops(&dmabuf_ops);
        res.mock_used = false;
    }

    reg_img = (struct xring_vpu_hevc_reg_image *)calloc(1u, sizeof(*reg_img));
    if (!reg_img) {
        rc = -ENOMEM;
        goto out;
    }

    /* 4. Open VDEC session (verifies hw_build_id=0x1fde & VCMD v1.5.0). */
    rc = xring_vpu_session_init(&sess, &dev_ops, owner_tag);
    if (rc != 0)
        goto out;
    sess_init = true;

    rc = xring_vpu_session_open(&sess, vdec_path, XRING_VCMD_MOD_DECODER, &res.health);
    if (rc != 0)
        goto out;
    sess_open = true;

    /* 5. Allocate and map 8 independent DMA-BUFs (XRING_VPU_MEMMAP_FLAG_DEC). */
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
                                         res.layout.misc_total_bytes, XRING_VPU_MEMMAP_FLAG_DEC,
                                         &buf_misc);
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
        !buf_misc.cpu_va || buf_misc.size < res.layout.misc_total_bytes ||
        !buf_strm_status.cpu_va || buf_strm_status.size < res.layout.strm_status_bytes ||
        !buf_qp_out.cpu_va || buf_qp_out.size < res.layout.qp_out_bytes ||
        !buf_pp0_lanczos.cpu_va || buf_pp0_lanczos.size < res.layout.pp0_lanczos_bytes ||
        !buf_pp0.cpu_va || buf_pp0.size < res.layout.pp0_total_bytes) {
        rc = -EIO;
        goto out;
    }

    /* 6. Stage IRAP slice NAL at offset 0 (16B aligned, start_bit=0), zero tail & aux bufs. */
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

    rc = hevc_stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &buf_recon);
    if (rc == 0)
        rc = hevc_stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &buf_dmv);
    if (rc == 0)
        rc = hevc_stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &buf_strm_status);
    if (rc == 0)
        rc = hevc_stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &buf_qp_out);
    if (rc == 0)
        rc = hevc_stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &buf_pp0_lanczos);
    if (rc == 0)
        rc = hevc_stage_zero_dmabuf(&dmabuf_ops, dmabuf_handle, &buf_pp0);
    if (rc != 0)
        goto out;

    /* Stage misc_linear: zero + mandatory single-tile {u16(ctb_w), u16(ctb_h)} at +0x400. */
    rc = dmabuf_ops.sync_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_misc,
                            XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_WRITE);
    if (rc != 0)
        goto out;
    rc = xring_vpu_hevc_fill_misc_linear(&res.frame.sps, (uint8_t *)buf_misc.cpu_va, buf_misc.size);
    if (rc != 0) {
        (void)dmabuf_ops.sync_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_misc,
                                 XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
        goto out;
    }
    rc = dmabuf_ops.sync_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_misc,
                            XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
    if (rc != 0)
        goto out;

    /* 7. Build VC9000D HEVC register image. */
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
    hw_bufs.misc_sl_iova = buf_misc.iova + res.layout.misc_sl_offset;
    hw_bufs.misc_tile_iova = buf_misc.iova + res.layout.misc_tile_offset;
    hw_bufs.misc_total_bytes = buf_misc.size;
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
    hw_bufs.out_fmt = req_fmt;

    res.stream_iova = hw_bufs.stream_iova;
    res.recon_y_iova = hw_bufs.recon_y_iova;
    res.recon_c_iova = hw_bufs.recon_c_iova;
    res.dmv_iova = hw_bufs.dmv_iova;
    res.misc_sl_iova = hw_bufs.misc_sl_iova;
    res.misc_tile_iova = hw_bufs.misc_tile_iova;
    res.strm_status_iova = hw_bufs.strm_status_iova;
    res.qp_out_iova = hw_bufs.qp_out_iova;
    res.pp0_y_iova = hw_bufs.pp0_y_iova;
    res.pp0_c_iova = hw_bufs.pp0_c_iova;
    res.pp0_lanczos_iova = hw_bufs.pp0_lanczos_iova;
    res.tile_info_ctb_w = (uint16_t)res.frame.sps.pic_width_in_ctbs;
    res.tile_info_ctb_h = (uint16_t)res.frame.sps.pic_height_in_ctbs;

    rc = xring_vpu_hevc_build_frame_regs(&res.frame, &hw_bufs, reg_img);
    if (rc != 0)
        goto out;

    res.out_fmt = reg_img->out_fmt;
    res.cut_8bits = reg_img->cut_8bits;
    res.swreg2 = reg_img->swreg[2];
    res.swreg3 = reg_img->swreg[3];
    res.swreg8 = reg_img->swreg[8];
    res.swreg10 = reg_img->swreg[10];
    res.swreg314 = reg_img->swreg[314];
    res.swreg384 = reg_img->swreg[384];
    res.swreg391 = reg_img->swreg[391];

    /* 8. Reserve slot, emit slot-bound 820-word VCMD, run, wait & read status pool. */
    {
        struct hevc_slot_build_ctx bctx;
        bctx.regs = reg_img;
        bctx.axife_off = sess.cfg_param.submodule_axife_addr;
        bctx.main_off = sess.cfg_param.submodule_main_addr;

        rc = xring_vpu_session_submit_slot_and_wait(
            &sess, build_hevc_for_slot, &bctx,
            status_fn, status_ctx,
            (uint32_t)sess.cfg_param.submodule_main_addr / 2u,
            res.status_words, XRING_VPU_VDEC_STATUS_WORDS,
            priority, freq_hz,
            &res.cmdbuf_id, &res.vcmd_word_count, &res.exe_status);
        if (rc != 0)
            goto out;
    }

    /* 9. Verify swreg[1] IRQ status: DEC_RDY_INT set & zero error bits. */
    res.dec_rdy_int = ((res.status_words[1] & XRING_VPU_SWREG1_DEC_RDY_INT) != 0u);
    if ((res.status_words[1] & XRING_VPU_SWREG1_ERROR_MASK) != 0u || !res.dec_rdy_int) {
        rc = -EIO;
        goto out;
    }

    /* 10. Copy linear NV12 or P010LE pixels from PP0 DMA-BUF into tightly packed buffer. */
    rc = dmabuf_ops.sync_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_pp0,
                            XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_READ);
    if (rc != 0)
        goto out;

    pixels = (uint8_t *)malloc(res.layout.tight_out_bytes);
    if (!pixels) {
        (void)dmabuf_ops.sync_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_pp0,
                                 XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_READ);
        rc = -ENOMEM;
        goto out;
    }

    unpack_pp0_semiplanar((const uint8_t *)buf_pp0.cpu_va, &res.layout,
                          reg_img->out_width, reg_img->out_height, pixels);

    rc = dmabuf_ops.sync_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_pp0,
                            XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_READ);
    if (rc != 0)
        goto out;

    if (res.out_fmt == XRING_VPU_HEVC_OUT_P010) {
        (void)xring_vpu_p010_count_low6_nonzero(pixels, reg_img->out_width, reg_img->out_height,
                                                &res.p010_low6_nonzero);
    }

    res.out_width = reg_img->out_width;
    res.out_height = reg_img->out_height;
    res.out_ystride = res.layout.pp0_ystride;
    res.out_cstride = res.layout.pp0_cstride;
    res.out_bytes = res.layout.tight_out_bytes;

    *out_pixels = pixels;
    *out_bytes = res.layout.tight_out_bytes;
    pixels = NULL;
    rc = 0;

out:
    if (local_mock) {
        pthread_mutex_lock(&local_mock->lock);
        res.mock_audit_passed = local_mock->audit_passed;
        res.mock_verified_regs = local_mock->verified_regs;
        memcpy(res.mock_audit_msg, local_mock->audit_msg, sizeof(res.mock_audit_msg));
        pthread_mutex_unlock(&local_mock->lock);
    }
    free(pixels);
    free(reg_img);
    if (dmabuf_handle) {
        if (hevc_dmabuf_needs_cleanup(&buf_pp0))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_pp0);
        if (hevc_dmabuf_needs_cleanup(&buf_pp0_lanczos))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_pp0_lanczos);
        if (hevc_dmabuf_needs_cleanup(&buf_qp_out))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_qp_out);
        if (hevc_dmabuf_needs_cleanup(&buf_strm_status))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_strm_status);
        if (hevc_dmabuf_needs_cleanup(&buf_misc))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_misc);
        if (hevc_dmabuf_needs_cleanup(&buf_dmv))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_dmv);
        if (hevc_dmabuf_needs_cleanup(&buf_recon))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_recon);
        if (hevc_dmabuf_needs_cleanup(&buf_stream))
            dmabuf_ops.unmap_and_free_fn(dmabuf_ops.user_ctx, dmabuf_handle, &buf_stream);
        dmabuf_ops.close_ctx_fn(dmabuf_ops.user_ctx, dmabuf_handle);
    }
    if (sess_open)
        (void)xring_vpu_session_close(&sess);
    if (sess_init)
        xring_vpu_session_destroy(&sess);
    if (local_mock) {
        xring_vpu_hevc_mock_vdec_destroy(local_mock);
        free(local_mock);
    }
    if (out_res)
        *out_res = res;
    return rc;
}

/* =========================================================================
 * P010LE MSB-aligned comparator & low-6-bit audit helpers (zero libm)
 * ========================================================================= */

static int calc_p010_counts(uint32_t width, uint32_t height,
                            size_t *out_y_samples, size_t *out_uv_samples,
                            size_t *out_total_samples, size_t *out_total_bytes)
{
    size_t ys = 0u;
    size_t uvs = 0u;
    size_t tot = 0u;
    size_t bytes = 0u;

    if (width < 2u || height < 2u || (width & 1u) != 0u || (height & 1u) != 0u ||
        width > 8192u || height > 8192u)
        return -EINVAL;
    if (!mul_size_checked((size_t)width, (size_t)height, &ys) ||
        !mul_size_checked((size_t)width, (size_t)(height / 2u), &uvs) ||
        !add_size_checked(ys, uvs, &tot) ||
        !mul_size_checked(tot, 2u, &bytes))
        return -EOVERFLOW;
    *out_y_samples = ys;
    *out_uv_samples = uvs;
    *out_total_samples = tot;
    *out_total_bytes = bytes;
    return 0;
}

XRING_VPU_API int xring_vpu_p010_count_low6_nonzero(const uint8_t *buf,
                                                    uint32_t width,
                                                    uint32_t height,
                                                    size_t *out_count)
{
    size_t ys, uvs, total_samples, total_bytes;
    size_t cnt = 0u;
    size_t i;
    int rc;

    if (!buf || !out_count)
        return -EINVAL;
    rc = calc_p010_counts(width, height, &ys, &uvs, &total_samples, &total_bytes);
    if (rc != 0)
        return rc;
    for (i = 0u; i < total_samples; i++) {
        uint16_t v = read_le16(buf + i * 2u);
        if ((v & 0x003Fu) != 0u)
            cnt++;
    }
    *out_count = cnt;
    return 0;
}

XRING_VPU_API int xring_vpu_p010_compare(const uint8_t *got,
                                         const uint8_t *ref,
                                         uint32_t width,
                                         uint32_t height,
                                         struct xring_vpu_p010_diff *out_diff)
{
    struct xring_vpu_p010_diff d;
    size_t ys, uvs, total_samples, total_bytes;
    uint64_t sum_diff10 = 0u;
    size_t i;
    int rc;

    if (!got || !ref || !out_diff)
        return -EINVAL;
    rc = calc_p010_counts(width, height, &ys, &uvs, &total_samples, &total_bytes);
    if (rc != 0)
        return rc;

    memset(&d, 0, sizeof(d));
    d.total_bytes = total_bytes;
    d.total_samples = total_samples;
    d.got_min_u16 = 0xFFFFu;
    d.got_max_u16 = 0u;

    for (i = 0u; i < total_samples; i++) {
        size_t boff = i * 2u;
        uint8_t g0 = got[boff];
        uint8_t g1 = got[boff + 1u];
        uint8_t r0 = ref[boff];
        uint8_t r1 = ref[boff + 1u];
        uint16_t gv = (uint16_t)((uint16_t)g0 | ((uint16_t)g1 << 8));
        uint16_t rv = (uint16_t)((uint16_t)r0 | ((uint16_t)r1 << 8));
        uint16_t g10 = (uint16_t)(gv >> 6);
        uint16_t r10 = (uint16_t)(rv >> 6);
        uint16_t dr = (gv >= rv) ? (uint16_t)(gv - rv) : (uint16_t)(rv - gv);
        uint16_t d10 = (g10 >= r10) ? (uint16_t)(g10 - r10) : (uint16_t)(r10 - g10);

        if (gv < d.got_min_u16)
            d.got_min_u16 = gv;
        if (gv > d.got_max_u16)
            d.got_max_u16 = gv;
        if ((gv & 0x003Fu) != 0u)
            d.got_low6_nonzero++;
        if ((rv & 0x003Fu) != 0u)
            d.ref_low6_nonzero++;
        if (g0 != r0)
            d.mismatch_bytes++;
        if (g1 != r1)
            d.mismatch_bytes++;
        if (gv != rv)
            d.mismatch_samples++;
        if (dr > d.max_abs_diff_raw)
            d.max_abs_diff_raw = dr;
        if (i < ys) {
            if (d10 > d.max_abs_diff_y10)
                d.max_abs_diff_y10 = d10;
        } else {
            if (d10 > d.max_abs_diff_uv10)
                d.max_abs_diff_uv10 = d10;
        }
        sum_diff10 += (uint64_t)d10;
    }

    d.mean_abs_diff_x1000 = (uint32_t)((sum_diff10 * UINT64_C(1000)) / (uint64_t)total_samples);
    d.exact_match = (d.mismatch_bytes == 0u);
    *out_diff = d;
    return 0;
}

/* =========================================================================
 * Minimal Annex-B HEVC Main / Main10 IDR synthesizer (for self-test)
 * ========================================================================= */

struct hevc_bitwriter {
    uint8_t *buf;
    size_t   cap;
    size_t   bit_pos;
    bool     overflow;
};

static void bw_init(struct hevc_bitwriter *bw, uint8_t *buf, size_t cap)
{
    bw->buf = buf;
    bw->cap = cap;
    bw->bit_pos = 0u;
    bw->overflow = false;
    if (buf && cap > 0u)
        memset(buf, 0, cap);
}

static void bw_put_bits(struct hevc_bitwriter *bw, uint32_t val, uint32_t nbits)
{
    uint32_t i;

    for (i = 0u; i < nbits; i++) {
        uint32_t bit = (val >> (nbits - 1u - i)) & 1u;
        size_t byte_idx = bw->bit_pos >> 3;
        uint32_t bit_off = (uint32_t)(bw->bit_pos & 7u);
        if (byte_idx >= bw->cap) {
            bw->overflow = true;
            return;
        }
        if (bit)
            bw->buf[byte_idx] |= (uint8_t)(1u << (7u - bit_off));
        bw->bit_pos++;
    }
}

static void bw_put_ue(struct hevc_bitwriter *bw, uint32_t v)
{
    uint64_t code = (uint64_t)v + UINT64_C(1);
    uint32_t len = 0u;
    uint64_t tmp = code;

    while (tmp > 1u) {
        tmp >>= 1;
        len++;
    }
    if (len > 0u)
        bw_put_bits(bw, 0u, len);
    bw_put_bits(bw, (uint32_t)code, len + 1u);
}

static void bw_put_se(struct hevc_bitwriter *bw, int32_t v)
{
    uint32_t code = (v <= 0) ? (uint32_t)(-(int64_t)v * 2) : (uint32_t)((int64_t)v * 2 - 1);
    bw_put_ue(bw, code);
}

static void bw_put_trailing(struct hevc_bitwriter *bw)
{
    uint32_t rem;

    bw_put_bits(bw, 1u, 1u);
    rem = (uint32_t)((8u - (bw->bit_pos & 7u)) & 7u);
    if (rem > 0u)
        bw_put_bits(bw, 0u, rem);
}

static void bw_put_ptl(struct hevc_bitwriter *bw, bool main10, uint8_t level_idc)
{
    uint8_t prof = main10 ? XRING_VPU_HEVC_PROFILE_MAIN10 : XRING_VPU_HEVC_PROFILE_MAIN;
    uint32_t compat = main10 ? (1u << (31u - 2u)) : ((1u << (31u - 1u)) | (1u << (31u - 2u)));

    bw_put_bits(bw, 0u, 2u);     /* general_profile_space = 0 */
    bw_put_bits(bw, 0u, 1u);     /* general_tier_flag = 0 */
    bw_put_bits(bw, prof, 5u);   /* general_profile_idc = 1 or 2 */
    bw_put_bits(bw, compat, 32u);
    bw_put_bits(bw, 1u, 1u);     /* progressive_source_flag = 1 */
    bw_put_bits(bw, 0u, 1u);     /* interlaced_source_flag = 0 */
    bw_put_bits(bw, 0u, 1u);     /* non_packed_constraint_flag = 0 */
    bw_put_bits(bw, 1u, 1u);     /* frame_only_constraint_flag = 1 */
    bw_put_bits(bw, 0u, 24u);    /* reserved 44 bits part 1 */
    bw_put_bits(bw, 0u, 20u);    /* reserved 44 bits part 2 */
    bw_put_bits(bw, level_idc, 8u);
}

static int append_hevc_nal(uint8_t *dst, size_t cap, size_t *pos,
                           bool sc4, uint8_t nal_type,
                           const uint8_t *rbsp, size_t rbsp_len)
{
    size_t p = *pos;
    uint32_t zeros = 0u;
    size_t i;
    size_t sc_len = sc4 ? 4u : 3u;

    if (p + sc_len + 2u > cap)
        return -ENOSPC;
    if (sc4)
        dst[p++] = 0x00u;
    dst[p++] = 0x00u;
    dst[p++] = 0x00u;
    dst[p++] = 0x01u;
    dst[p++] = (uint8_t)((nal_type & 0x3Fu) << 1); /* forbidden=0, layer_hi=0 */
    dst[p++] = 0x01u;                               /* layer_lo=0, tid_plus1=1 */

    for (i = 0u; i < rbsp_len; i++) {
        uint8_t b = rbsp[i];
        if (zeros == 2u && b <= 0x03u) {
            if (p >= cap)
                return -ENOSPC;
            dst[p++] = 0x03u;
            zeros = 0u;
        }
        if (p >= cap)
            return -ENOSPC;
        dst[p++] = b;
        zeros = (b == 0x00u) ? (zeros + 1u) : 0u;
    }
    *pos = p;
    return 0;
}

XRING_VPU_API int xring_vpu_hevc_synth_test_idr(uint32_t width,
                                                uint32_t height,
                                                bool main10,
                                                uint8_t *out_buf,
                                                size_t out_cap,
                                                size_t *out_len)
{
    uint8_t rbsp[128];
    struct hevc_bitwriter bw;
    uint32_t coded_w;
    uint32_t coded_h;
    bool need_crop;
    uint8_t level_idc;
    size_t pos = 0u;
    int rc;

    if (!out_buf || !out_len)
        return -EINVAL;
    if (width < XRING_VPU_HEVC_MIN_DISP_DIM || width > XRING_VPU_HEVC_MAX_DIM ||
        height < XRING_VPU_HEVC_MIN_DISP_DIM || height > XRING_VPU_HEVC_MAX_DIM ||
        (width & 1u) != 0u || (height & 1u) != 0u)
        return -EINVAL;

    coded_w = (width + 7u) & ~7u;
    coded_h = (height + 7u) & ~7u;
    if (coded_w < XRING_VPU_HEVC_MIN_DIM)
        coded_w = XRING_VPU_HEVC_MIN_DIM;
    if (coded_h < XRING_VPU_HEVC_MIN_DIM)
        coded_h = XRING_VPU_HEVC_MIN_DIM;
    if (coded_w > XRING_VPU_HEVC_MAX_DIM || coded_h > XRING_VPU_HEVC_MAX_DIM)
        return -EINVAL;
    need_crop = (coded_w != width || coded_h != height);
    level_idc = (coded_w <= 128u && coded_h <= 128u) ? 30u :
                (coded_w <= 1280u && coded_h <= 720u) ? 93u :
                (coded_w <= 1920u && coded_h <= 1088u) ? 120u : 153u;

    /* 1. VPS (NAL type 32). */
    bw_init(&bw, rbsp, sizeof(rbsp));
    bw_put_bits(&bw, 0u, 4u);      /* vps_id = 0 */
    bw_put_bits(&bw, 1u, 1u);      /* base_layer_internal = 1 */
    bw_put_bits(&bw, 1u, 1u);      /* base_layer_available = 1 */
    bw_put_bits(&bw, 0u, 6u);      /* max_layers_minus1 = 0 */
    bw_put_bits(&bw, 0u, 3u);      /* max_sub_layers_minus1 = 0 */
    bw_put_bits(&bw, 1u, 1u);      /* temporal_id_nesting = 1 */
    bw_put_bits(&bw, 0xFFFFu, 16u);
    bw_put_ptl(&bw, main10, level_idc);
    bw_put_bits(&bw, 0u, 1u);      /* sub_layer_ordering_info_present = 0 */
    bw_put_ue(&bw, 1u);            /* max_dec_pic_buffering_minus1 = 1 */
    bw_put_ue(&bw, 0u);            /* max_num_reorder_pics = 0 */
    bw_put_ue(&bw, 0u);            /* max_latency_increase_plus1 = 0 */
    bw_put_bits(&bw, 0u, 6u);      /* max_layer_id = 0 */
    bw_put_ue(&bw, 0u);            /* num_layer_sets_minus1 = 0 */
    bw_put_bits(&bw, 0u, 1u);      /* timing_info_present = 0 */
    bw_put_bits(&bw, 0u, 1u);      /* extension_flag = 0 */
    bw_put_trailing(&bw);
    if (bw.overflow)
        return -ENOSPC;
    rc = append_hevc_nal(out_buf, out_cap, &pos, true, XRING_VPU_HEVC_NAL_VPS,
                         rbsp, bw.bit_pos >> 3);
    if (rc != 0)
        return rc;

    /* 2. SPS (NAL type 33). */
    bw_init(&bw, rbsp, sizeof(rbsp));
    bw_put_bits(&bw, 0u, 4u);      /* vps_id = 0 */
    bw_put_bits(&bw, 0u, 3u);      /* max_sub_layers_minus1 = 0 */
    bw_put_bits(&bw, 1u, 1u);      /* temporal_id_nesting = 1 */
    bw_put_ptl(&bw, main10, level_idc);
    bw_put_ue(&bw, 0u);            /* sps_id = 0 */
    bw_put_ue(&bw, 1u);            /* chroma_format_idc = 1 (4:2:0) */
    bw_put_ue(&bw, coded_w);
    bw_put_ue(&bw, coded_h);
    bw_put_bits(&bw, need_crop ? 1u : 0u, 1u);
    if (need_crop) {
        bw_put_ue(&bw, 0u);
        bw_put_ue(&bw, (coded_w - width) >> 1);
        bw_put_ue(&bw, 0u);
        bw_put_ue(&bw, (coded_h - height) >> 1);
    }
    bw_put_ue(&bw, main10 ? 2u : 0u); /* bit_depth_luma_minus8 */
    bw_put_ue(&bw, main10 ? 2u : 0u); /* bit_depth_chroma_minus8 */
    bw_put_ue(&bw, 4u);            /* log2_max_pic_order_cnt_lsb_minus4 = 4 (8-bit POC) */
    bw_put_bits(&bw, 0u, 1u);      /* sub_layer_ordering_info_present = 0 */
    bw_put_ue(&bw, 1u);            /* max_dec_pic_buffering_minus1 = 1 */
    bw_put_ue(&bw, 0u);            /* max_num_reorder_pics = 0 */
    bw_put_ue(&bw, 0u);            /* max_latency_increase_plus1 = 0 */
    bw_put_ue(&bw, 0u);            /* log2_min_cb_size_minus3 = 0 (min_cb = 8) */
    bw_put_ue(&bw, 3u);            /* log2_diff_max_min_cb = 3 (max_cb = 64) */
    bw_put_ue(&bw, 0u);            /* log2_min_tb_size_minus2 = 0 (min_tb = 4) */
    bw_put_ue(&bw, 3u);            /* log2_diff_max_min_tb = 3 (max_tb = 32) */
    bw_put_ue(&bw, 0u);            /* max_transform_hierarchy_depth_inter = 0 */
    bw_put_ue(&bw, 0u);            /* max_transform_hierarchy_depth_intra = 0 */
    bw_put_bits(&bw, 0u, 1u);      /* scaling_list_enabled = 0 */
    bw_put_bits(&bw, 0u, 1u);      /* amp_enabled = 0 */
    bw_put_bits(&bw, 1u, 1u);      /* sample_adaptive_offset_enabled = 1 */
    bw_put_bits(&bw, 0u, 1u);      /* pcm_enabled = 0 */
    bw_put_ue(&bw, 0u);            /* num_short_term_ref_pic_sets = 0 */
    bw_put_bits(&bw, 0u, 1u);      /* long_term_ref_pics_present = 0 */
    bw_put_bits(&bw, 1u, 1u);      /* sps_temporal_mvp_enabled = 1 (cleared on IDR in swreg[5]) */
    bw_put_bits(&bw, 1u, 1u);      /* strong_intra_smoothing_enabled = 1 */
    bw_put_bits(&bw, 0u, 1u);      /* vui_parameters_present = 0 */
    bw_put_bits(&bw, 0u, 1u);      /* sps_extension_present = 0 */
    bw_put_trailing(&bw);
    if (bw.overflow)
        return -ENOSPC;
    rc = append_hevc_nal(out_buf, out_cap, &pos, true, XRING_VPU_HEVC_NAL_SPS,
                         rbsp, bw.bit_pos >> 3);
    if (rc != 0)
        return rc;

    /* 3. PPS (NAL type 34). */
    bw_init(&bw, rbsp, sizeof(rbsp));
    bw_put_ue(&bw, 0u);            /* pps_id = 0 */
    bw_put_ue(&bw, 0u);            /* sps_id = 0 */
    bw_put_bits(&bw, 0u, 1u);      /* dependent_slice_segments_enabled = 0 */
    bw_put_bits(&bw, 0u, 1u);      /* output_flag_present = 0 */
    bw_put_bits(&bw, 0u, 3u);      /* num_extra_slice_header_bits = 0 */
    bw_put_bits(&bw, 1u, 1u);      /* sign_data_hiding_enabled = 1 */
    bw_put_bits(&bw, 0u, 1u);      /* cabac_init_present = 0 */
    bw_put_ue(&bw, 0u);            /* num_ref_idx_l0_default_active_minus1 = 0 (-> 1) */
    bw_put_ue(&bw, 0u);            /* num_ref_idx_l1_default_active_minus1 = 0 (-> 1) */
    bw_put_se(&bw, 0);             /* init_qp_minus26 = 0 (-> 26) */
    bw_put_bits(&bw, 0u, 1u);      /* constrained_intra_pred = 0 */
    bw_put_bits(&bw, 0u, 1u);      /* transform_skip_enabled = 0 */
    bw_put_bits(&bw, 0u, 1u);      /* cu_qp_delta_enabled = 0 */
    bw_put_se(&bw, 0);             /* pps_cb_qp_offset = 0 */
    bw_put_se(&bw, 0);             /* pps_cr_qp_offset = 0 */
    bw_put_bits(&bw, 0u, 1u);      /* pps_slice_chroma_qp_offsets_present = 0 */
    bw_put_bits(&bw, 0u, 1u);      /* weighted_pred = 0 */
    bw_put_bits(&bw, 0u, 1u);      /* weighted_bipred = 0 */
    bw_put_bits(&bw, 0u, 1u);      /* transquant_bypass_enabled = 0 */
    bw_put_bits(&bw, 0u, 1u);      /* tiles_enabled = 0 */
    bw_put_bits(&bw, 0u, 1u);      /* entropy_coding_sync_enabled = 0 */
    bw_put_bits(&bw, 1u, 1u);      /* pps_loop_filter_across_slices_enabled = 1 */
    bw_put_bits(&bw, 0u, 1u);      /* deblocking_filter_control_present = 0 */
    bw_put_bits(&bw, 0u, 1u);      /* pps_scaling_list_data_present = 0 */
    bw_put_bits(&bw, 0u, 1u);      /* lists_modification_present = 0 */
    bw_put_ue(&bw, 0u);            /* log2_parallel_merge_level_minus2 = 0 (-> 2) */
    bw_put_bits(&bw, 0u, 1u);      /* slice_segment_header_extension_present = 0 */
    bw_put_bits(&bw, 0u, 1u);      /* pps_extension_present = 0 */
    bw_put_trailing(&bw);
    if (bw.overflow)
        return -ENOSPC;
    rc = append_hevc_nal(out_buf, out_cap, &pos, true, XRING_VPU_HEVC_NAL_PPS,
                         rbsp, bw.bit_pos >> 3);
    if (rc != 0)
        return rc;

    /* 4. IDR_N_LP (NAL type 20) minimal I-slice header + placeholder CABAC bytes (for mock). */
    bw_init(&bw, rbsp, sizeof(rbsp));
    bw_put_bits(&bw, 1u, 1u);      /* first_slice_segment_in_pic = 1 */
    bw_put_bits(&bw, 0u, 1u);      /* no_output_of_prior_pics = 0 */
    bw_put_ue(&bw, 0u);            /* slice_pic_parameter_set_id = 0 */
    bw_put_ue(&bw, 2u);            /* slice_type = 2 (I) */
    bw_put_bits(&bw, 1u, 1u);      /* slice_sao_luma_flag = 1 */
    bw_put_bits(&bw, 1u, 1u);      /* slice_sao_chroma_flag = 1 */
    bw_put_se(&bw, -2);            /* slice_qp_delta = -2 (QP=24) */
    bw_put_bits(&bw, 1u, 1u);      /* slice_loop_filter_across_slices_enabled = 1 */
    bw_put_trailing(&bw);          /* byte_alignment() */
    bw_put_bits(&bw, 0x3Au, 8u);   /* non-empty mock slice payload */
    bw_put_bits(&bw, 0x80u, 8u);
    if (bw.overflow)
        return -ENOSPC;
    rc = append_hevc_nal(out_buf, out_cap, &pos, false, XRING_VPU_HEVC_NAL_IDR_N_LP,
                         rbsp, bw.bit_pos >> 3);
    if (rc != 0)
        return rc;

    *out_len = pos;
    return 0;
}
