/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_vp9_decode.c - Independent VP9 Profile 0 (8-bit NV12) and
 * Profile 2 (10-bit P010LE MSB-aligned + optional 8-bit NV12 cut_8bits)
 * stateless decoder control plane for XRING O1 VC9000D (hw_id=0x90011033,
 * hw_build_id=0x1fde, DEC_MODE_VP9=13 / 0x0d, 0x103 16-byte tile_info).
 *
 * Pure C11, zero float, zero libm, zero __int128 builtins, zero chmod/fchmod.
 * All public specifications follow VP9 Bitstream & Decoding Process v0.6 and
 * verified OS4.0.5.0 libvpudec.so register layout contracts (#286 + #291).
 */
#include "xring_vpu_vp9_decode.h"
#include "xring_vpu_vp9_tables.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Safe integer, endian, and IOVA range helpers
 * ========================================================================= */

static bool add_u32_checked(uint32_t a, uint32_t b, uint32_t *out)
{
    if (a > UINT32_MAX - b)
        return false;
    *out = a + b;
    return true;
}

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
    rem = v & (align - 1u);
    if (rem == 0u) {
        *out = v;
        return true;
    }
    return add_size_checked(v, align - rem, out);
}

static bool iova_ranges_overlap(uint64_t a_base, size_t a_len,
                                uint64_t b_base, size_t b_len)
{
    uint64_t a_end;
    uint64_t b_end;

    if (a_len == 0u || b_len == 0u)
        return false;
    if ((uint64_t)a_len > UINT64_MAX - a_base || (uint64_t)b_len > UINT64_MAX - b_base)
        return true;
    a_end = a_base + (uint64_t)a_len;
    b_end = b_base + (uint64_t)b_len;
    return (a_base < b_end) && (b_base < a_end);
}

static uint16_t read_le16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0]) | ((uint16_t)p[1] << 8));
}

static uint32_t read_le32(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t read_le64(const uint8_t *p)
{
    return ((uint64_t)read_le32(p)) | ((uint64_t)read_le32(p + 4u) << 32);
}

static uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           ((uint32_t)p[3]);
}

static void write_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void write_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void write_le64(uint8_t *p, uint64_t v)
{
    write_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
    write_le32(p + 4u, (uint32_t)(v >> 32));
}

static int32_t clip3_i32(int32_t lo, int32_t hi, int32_t v)
{
    if (v < lo)
        return lo;
    if (v > hi)
        return hi;
    return v;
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

static uint32_t calc_vp9_recon_stride(uint32_t width, uint8_t bit_depth)
{
    uint32_t coded_w = (width + 7u) & ~7u;
    uint64_t bits = (uint64_t)coded_w * (uint64_t)bit_depth * 4u;
    uint64_t aligned_bits = (bits + 1023u) & ~UINT64_C(1023);
    return (uint32_t)(aligned_bits >> 3);
}

/* =========================================================================
 * Uncompressed header bit reader (MSB-first, strict bounds)
 * ========================================================================= */

struct vp9_bitreader {
    const uint8_t *data;
    size_t         len;
    size_t         bit_pos;
    bool           err;
};

static void br_init(struct vp9_bitreader *br, const uint8_t *data, size_t len)
{
    br->data = data;
    br->len = len;
    br->bit_pos = 0u;
    br->err = false;
}

static uint32_t br_read_bits(struct vp9_bitreader *br, uint32_t n)
{
    uint32_t val = 0u;
    uint32_t i;

    if (n == 0u)
        return 0u;
    if (n > 32u || br->err) {
        br->err = true;
        return 0u;
    }
    if (br->len > (SIZE_MAX / 8u) || br->bit_pos > br->len * 8u ||
        (br->len * 8u - br->bit_pos) < n) {
        br->err = true;
        return 0u;
    }
    for (i = 0u; i < n; i++) {
        size_t byte_idx = br->bit_pos >> 3;
        uint32_t shift = 7u - (uint32_t)(br->bit_pos & 7u);
        val = (val << 1) | ((uint32_t)(br->data[byte_idx] >> shift) & 1u);
        br->bit_pos++;
    }
    return val;
}

static int32_t br_read_signed_mag(struct vp9_bitreader *br, uint32_t mag_bits)
{
    uint32_t mag = br_read_bits(br, mag_bits);
    uint32_t sign = br_read_bits(br, 1u);
    if (br->err)
        return 0;
    return sign ? -(int32_t)mag : (int32_t)mag;
}

static int8_t br_read_delta_q(struct vp9_bitreader *br)
{
    if (!br_read_bits(br, 1u))
        return 0;
    return (int8_t)br_read_signed_mag(br, 4u);
}

/* =========================================================================
 * Compressed header Boolean entropy decoder (VP9 v0.6 Section 9.2)
 * ========================================================================= */

struct vp9_bool_dec {
    const uint8_t *data;
    size_t         len;
    size_t         byte_pos;
    uint32_t       bit_in_byte;
    uint32_t       range;
    uint32_t       value;
    uint32_t       overread_bits;
    bool           err;
};

static uint32_t bd_next_bit(struct vp9_bool_dec *bd)
{
    uint32_t bit;

    if (bd->byte_pos >= bd->len) {
        bd->overread_bits++;
        if (bd->overread_bits > 8u)
            bd->err = true;
        return 0u;
    }
    bit = ((uint32_t)bd->data[bd->byte_pos] >> (7u - bd->bit_in_byte)) & 1u;
    bd->bit_in_byte++;
    if (bd->bit_in_byte == 8u) {
        bd->bit_in_byte = 0u;
        bd->byte_pos++;
    }
    return bit;
}

static uint32_t bd_read_bool(struct vp9_bool_dec *bd, uint8_t prob)
{
    uint32_t split;
    uint32_t bit;

    if (bd->err || prob == 0u) {
        bd->err = true;
        return 0u;
    }
    split = 1u + (((bd->range - 1u) * (uint32_t)prob) >> 8);
    if (bd->value < split) {
        bd->range = split;
        bit = 0u;
    } else {
        bd->range -= split;
        bd->value -= split;
        bit = 1u;
    }
    while (bd->range < 128u) {
        bd->range <<= 1;
        bd->value = (bd->value << 1) | bd_next_bit(bd);
    }
    return bit;
}

static int bd_init(struct vp9_bool_dec *bd, const uint8_t *data, size_t len)
{
    uint32_t marker;

    memset(bd, 0, sizeof(*bd));
    if (!data || len == 0u) {
        bd->err = true;
        return -EBADMSG;
    }
    bd->data = data;
    bd->len = len;
    bd->byte_pos = 1u;
    bd->bit_in_byte = 0u;
    bd->range = 255u;
    bd->value = data[0];
    marker = bd_read_bool(bd, 128u);
    if (bd->err || marker != 0u) {
        bd->err = true;
        return -EBADMSG;
    }
    return 0;
}

static uint32_t bd_read_literal(struct vp9_bool_dec *bd, uint32_t n)
{
    uint32_t v = 0u;
    uint32_t i;

    for (i = 0u; i < n; i++)
        v = (v << 1) | bd_read_bool(bd, 128u);
    return v;
}

/* VP9 v0.6 Section 6.3.6: decode_term_subexp() with k=4, num_syms=255. */
static uint32_t bd_decode_term_subexp(struct vp9_bool_dec *bd)
{
    uint32_t v;

    if (!bd_read_bool(bd, 128u))
        return bd_read_literal(bd, 4u);
    if (!bd_read_bool(bd, 128u))
        return bd_read_literal(bd, 4u) + 16u;
    if (!bd_read_bool(bd, 128u))
        return bd_read_literal(bd, 5u) + 32u;
    v = bd_read_literal(bd, 7u);
    if (v < 65u)
        return v + 64u;
    return (v << 1) - 1u + bd_read_literal(bd, 1u);
}

/* VP9 v0.6 Section 6.3.6: inverse remap table for B=13 reordering.
 * Indices 0..19 yield 7, 20, 33, ..., 254; indices 20..253 yield 1..253
 * excluding all 13*k + 7 values. Index 254 is invalid in conformant streams. */
static uint32_t vp9_inv_map_delta(uint32_t delta_prob)
{
    uint32_t idx;
    uint32_t x;

    if (delta_prob <= 19u)
        return delta_prob * 13u + 7u;
    if (delta_prob >= 254u)
        return 0u; /* invalid marker */
    idx = delta_prob - 20u;
    for (x = 1u; x <= 253u; x++) {
        if ((x % 13u) == 7u)
            continue;
        if (idx == 0u)
            return x;
        idx--;
    }
    return 0u;
}

static uint32_t vp9_inv_recenter_nonneg(uint32_t v, uint32_t m)
{
    if (v > (2u * m))
        return v;
    if ((v & 1u) != 0u)
        return m - ((v + 1u) >> 1);
    return m + (v >> 1);
}

/* VP9 v0.6 Section 6.3.5: diff_update_prob() with update prob = 252. */
static uint8_t bd_diff_update_prob(struct vp9_bool_dec *bd, uint8_t old_prob,
                                   uint32_t *update_cnt)
{
    uint32_t delta;
    uint32_t v;
    uint32_t m;
    uint32_t out_p;

    if (!bd_read_bool(bd, 252u))
        return old_prob;
    if (old_prob == 0u) {
        bd->err = true;
        return 128u;
    }
    delta = bd_decode_term_subexp(bd);
    if (bd->err || delta >= 254u) {
        bd->err = true;
        return old_prob;
    }
    v = vp9_inv_map_delta(delta);
    if (v == 0u || v > 254u) {
        bd->err = true;
        return old_prob;
    }
    m = (uint32_t)old_prob - 1u;
    if ((m * 2u) <= 255u)
        out_p = vp9_inv_recenter_nonneg(v, m) + 1u;
    else
        out_p = 255u - vp9_inv_recenter_nonneg(v, 255u - (uint32_t)old_prob);
    if (out_p < 1u || out_p > 255u) {
        bd->err = true;
        return old_prob;
    }
    if (update_cnt)
        (*update_cnt)++;
    return (uint8_t)out_p;
}

static uint8_t bd_update_mv_prob(struct vp9_bool_dec *bd, uint8_t old_prob,
                                 uint32_t *update_cnt)
{
    uint32_t lit;

    if (!bd_read_bool(bd, 252u))
        return old_prob;
    lit = bd_read_literal(bd, 7u);
    if (update_cnt)
        (*update_cnt)++;
    return (uint8_t)((lit << 1) | 1u);
}

/* =========================================================================
 * Default 3,744 B (0x0EA0) VC9000D zero-swap prob_tbl layout (#291 verified)
 * ========================================================================= */

static void fill_default_adapt_ctx(uint8_t ctx[XRING_VPU_VP9_ADAPT_PROB_BYTES])
{
    uint32_t a, tx, pl, rf, bd, cx;

    memset(ctx, 0, XRING_VPU_VP9_ADAPT_PROB_BYTES);

    /* +0x000 (abs 0x400): inter_mode[7][4] ([3]=0) */
    for (a = 0u; a < 7u; a++)
        memcpy(&ctx[0x000u + a * 4u], &vp9_def_inter_mode[a * 3u], 3u);
    /* +0x01C (abs 0x41C): is_inter[4] */
    memcpy(&ctx[0x01Cu], vp9_def_is_inter, 4u);
    /* +0x020 (abs 0x420): uv_mode[10][8] */
    for (a = 0u; a < 10u; a++)
        memcpy(&ctx[0x020u + a * 8u], &vp9_def_uv_mode[a * 9u], 8u);
    /* +0x070 (abs 0x470): tx8[2], tx16[4], tx32[6] */
    memcpy(&ctx[0x070u], vp9_def_tx8, 2u);
    memcpy(&ctx[0x072u], vp9_def_tx16, 4u);
    memcpy(&ctx[0x076u], vp9_def_tx32, 6u);
    /* +0x07C (abs 0x47C): y_mode_tail[4][1], +0x080 (abs 0x480): y_mode[4][8] */
    for (a = 0u; a < 4u; a++) {
        ctx[0x07Cu + a] = vp9_def_y_mode[a * 9u + 8u];
        memcpy(&ctx[0x080u + a * 8u], &vp9_def_y_mode[a * 9u], 8u);
    }
    /* +0x0A0 (abs 0x4A0): partition_kf[16][4], +0x0E0 (abs 0x4E0): partition_inter[16][4] */
    for (a = 0u; a < 16u; a++) {
        memcpy(&ctx[0x0A0u + a * 4u], &vp9_def_kf_partition[a * 3u], 3u);
        memcpy(&ctx[0x0E0u + a * 4u], &vp9_def_inter_partition[a * 3u], 3u);
    }
    /* +0x120 (abs 0x520): uv_mode_tail[10][1] */
    for (a = 0u; a < 10u; a++)
        ctx[0x120u + a] = vp9_def_uv_mode[a * 9u + 8u];
    /* +0x12A (abs 0x52A): interp_filter[8], comp_mode[5], skip[3] */
    memcpy(&ctx[0x12Au], vp9_def_interp_filter, 8u);
    memcpy(&ctx[0x132u], vp9_def_comp_mode, 5u);
    memcpy(&ctx[0x137u], vp9_def_skip, 3u);
    /* +0x13B (abs 0x53B): mv packed (69 B) */
    memcpy(&ctx[0x13Bu], vp9_def_mv_packed, 69u);
    /* +0x180 (abs 0x580): single_ref[10], comp_ref[5] */
    memcpy(&ctx[0x180u], vp9_def_single_ref, 10u);
    memcpy(&ctx[0x18Au], vp9_def_comp_ref, 5u);
    /* +0x1A0 (abs 0x5A0): coef[4][2][2][6][6][4], skip band==0 && ctx>=3 */
    for (tx = 0u; tx < 4u; tx++) {
        for (pl = 0u; pl < 2u; pl++) {
            for (rf = 0u; rf < 2u; rf++) {
                for (bd = 0u; bd < 6u; bd++) {
                    for (cx = 0u; cx < 6u; cx++) {
                        uint32_t lin;
                        if (bd == 0u && cx >= 3u)
                            continue;
                        lin = (((tx * 2u + pl) * 2u + rf) * 6u + bd) * 6u + cx;
                        memcpy(&ctx[0x1A0u + lin * 4u], &vp9_def_coef[lin * 3u], 3u);
                    }
                }
            }
        }
    }
}

static void fill_kf_prefix_probs(uint8_t prob_tbl[XRING_VPU_VP9_PROB_TBL_BYTES])
{
    uint32_t a;

    memset(prob_tbl, 0, XRING_VPU_VP9_ADAPT_PROB_OFF);
    for (a = 0u; a < 100u; a++) {
        memcpy(&prob_tbl[a * 8u], &vp9_def_kf_y_mode[a * 9u], 8u);
        prob_tbl[0x320u + a] = vp9_def_kf_y_mode[a * 9u + 8u];
    }
    for (a = 0u; a < 10u; a++) {
        memcpy(&prob_tbl[0x3A0u + a * 8u], &vp9_def_kf_uv_mode[a * 9u], 8u);
        prob_tbl[0x3F0u + a] = vp9_def_kf_uv_mode[a * 9u + 8u];
    }
}

XRING_VPU_API int xring_vpu_vp9_fill_default_probs(uint8_t *dst, size_t dst_len)
{
    if (!dst)
        return -EINVAL;
    if (dst_len < XRING_VPU_VP9_PROB_TBL_BYTES)
        return -ENOSPC;
    fill_kf_prefix_probs(dst);
    fill_default_adapt_ctx(dst + XRING_VPU_VP9_ADAPT_PROB_OFF);
    return 0;
}

static void reset_default_lf_and_seg(int8_t ref_deltas[4],
                                     int8_t mode_deltas[2],
                                     struct xring_vpu_vp9_seg_params *seg)
{
    ref_deltas[0] = 1;
    ref_deltas[1] = 0;
    ref_deltas[2] = -1;
    ref_deltas[3] = -1;
    mode_deltas[0] = 0;
    mode_deltas[1] = 0;
    memset(seg, 0, sizeof(*seg));
}

XRING_VPU_API void xring_vpu_vp9_parser_state_init(struct xring_vpu_vp9_parser_state *st)
{
    uint32_t i;

    if (!st)
        return;
    memset(st, 0, sizeof(*st));
    for (i = 0u; i < XRING_VPU_VP9_FRAME_CONTEXTS; i++)
        fill_default_adapt_ctx(st->frame_contexts[i]);
    reset_default_lf_and_seg(st->lf_ref_deltas, st->lf_mode_deltas, &st->seg);
}

/* =========================================================================
 * IVF container & Annex B superframe parsers
 * ========================================================================= */

static bool looks_like_ivf(const uint8_t *buf, size_t len)
{
    return (buf != NULL && len >= 4u &&
            buf[0] == 'D' && buf[1] == 'K' && buf[2] == 'I' && buf[3] == 'F');
}

XRING_VPU_API int xring_vpu_vp9_parse_ivf_header(const uint8_t *buf,
                                                 size_t len,
                                                 struct xring_vpu_vp9_ivf_header *out)
{
    struct xring_vpu_vp9_ivf_header h;

    if (out)
        memset(out, 0, sizeof(*out));
    if (!buf || !out)
        return -EINVAL;
    if (len < XRING_VPU_VP9_IVF_HDR_BYTES)
        return -EBADMSG;
    if (!looks_like_ivf(buf, len))
        return -EBADMSG;

    memset(&h, 0, sizeof(h));
    h.version = read_le16(buf + 4u);
    h.header_len = read_le16(buf + 6u);
    memcpy(h.fourcc, buf + 8u, 4u);
    h.fourcc[4] = '\0';
    h.width = read_le16(buf + 12u);
    h.height = read_le16(buf + 14u);
    h.rate = read_le32(buf + 16u);
    h.scale = read_le32(buf + 20u);
    h.num_frames = read_le32(buf + 24u);

    if (h.version != 0u || h.header_len < XRING_VPU_VP9_IVF_HDR_BYTES ||
        (size_t)h.header_len > len)
        return -EBADMSG;
    if (memcmp(h.fourcc, "VP90", 4u) != 0)
        return -ENOTSUP;

    *out = h;
    return 0;
}

XRING_VPU_API int xring_vpu_vp9_next_ivf_frame(const uint8_t *buf,
                                               size_t len,
                                               size_t *cursor,
                                               struct xring_vpu_vp9_ivf_frame_span *out)
{
    size_t pos;
    uint32_t fsz;
    uint64_t pts;

    if (out)
        memset(out, 0, sizeof(*out));
    if (!buf || !cursor || !out)
        return -EINVAL;
    pos = *cursor;
    if (pos > len)
        return -EINVAL;
    if (pos == len)
        return 0;
    if (len - pos < XRING_VPU_VP9_IVF_FRAME_HDR_BYTES)
        return -EBADMSG;

    fsz = read_le32(buf + pos);
    pts = read_le64(buf + pos + 4u);
    pos += XRING_VPU_VP9_IVF_FRAME_HDR_BYTES;
    if (fsz == 0u || (size_t)fsz > (len - pos))
        return -EBADMSG;

    out->offset = pos;
    out->size = fsz;
    out->pts = pts;
    *cursor = pos + (size_t)fsz;
    return 1;
}

XRING_VPU_API int xring_vpu_vp9_unpack_superframe(const uint8_t *pkt,
                                                  size_t pkt_len,
                                                  struct xring_vpu_vp9_subframe_span *out_spans,
                                                  size_t max_spans,
                                                  size_t *out_count,
                                                  bool *out_was_superframe)
{
    uint8_t marker;

    if (out_count)
        *out_count = 0u;
    if (out_was_superframe)
        *out_was_superframe = false;
    if (!pkt || !out_spans || !out_count || max_spans == 0u)
        return -EINVAL;
    {
        size_t clr = (max_spans < XRING_VPU_VP9_MAX_SUPERFRAME_FRAMES)
                         ? max_spans
                         : XRING_VPU_VP9_MAX_SUPERFRAME_FRAMES;
        memset(out_spans, 0, clr * sizeof(*out_spans));
    }
    if (pkt_len == 0u)
        return -EBADMSG;

    marker = pkt[pkt_len - 1u];
    if ((marker & 0xE0u) == 0xC0u) {
        size_t bytes_per_sz = (size_t)(((marker >> 3) & 0x3u) + 1u);
        size_t count = (size_t)((marker & 0x7u) + 1u);
        size_t idx_sz = 2u + count * bytes_per_sz;
        size_t idx_off;
        size_t cur_off = 0u;
        size_t payload_end;
        size_t i;
        struct xring_vpu_vp9_subframe_span tmp_spans[XRING_VPU_VP9_MAX_SUPERFRAME_FRAMES];

        /* Per VP9 Annex B Section B.2, a packet is ONLY a superframe when
         * pkt_len >= idx_sz AND the leading index marker matches the trailing byte.
         * Shorter packets (e.g. a valid 29B lossless frame ending in 0xFF where
         * idx_sz=34) MUST pass through as a single raw subframe. */
        if (pkt_len >= idx_sz && pkt[pkt_len - idx_sz] == marker) {
            idx_off = pkt_len - idx_sz;
            if (count > max_spans || count > XRING_VPU_VP9_MAX_SUPERFRAME_FRAMES)
                return -ENOSPC;
            payload_end = idx_off;
            for (i = 0u; i < count; i++) {
                const uint8_t *sp = pkt + idx_off + 1u + i * bytes_per_sz;
                uint64_t fsz = 0u;
                size_t b;
                for (b = 0u; b < bytes_per_sz; b++)
                    fsz |= ((uint64_t)sp[b]) << (b * 8u);
                if (fsz == 0u || fsz > (uint64_t)(payload_end - cur_off))
                    return -EBADMSG;
                /* Reject structurally valid nested superframe index inside a subframe
                 * (verify size sum as well to avoid 1/2048 false positives on entropy). */
                {
                    uint8_t sub_m = pkt[cur_off + (size_t)fsz - 1u];
                    if ((sub_m & 0xE0u) == 0xC0u) {
                        size_t sb = (size_t)(((sub_m >> 3) & 0x3u) + 1u);
                        size_t sc = (size_t)((sub_m & 0x7u) + 1u);
                        size_t si = 2u + sc * sb;
                        if (fsz > si && pkt[cur_off + (size_t)fsz - si] == sub_m) {
                            size_t s_base = cur_off + (size_t)fsz - si + 1u;
                            uint64_t s_sum = 0u;
                            bool s_valid = true;
                            size_t j;
                            for (j = 0u; j < sc; j++) {
                                uint64_t ssz = 0u;
                                for (b = 0u; b < sb; b++)
                                    ssz |= ((uint64_t)pkt[s_base + j * sb + b]) << (b * 8u);
                                if (ssz == 0u || ssz > (fsz - si) - s_sum) {
                                    s_valid = false;
                                    break;
                                }
                                s_sum += ssz;
                            }
                            if (s_valid && s_sum == (fsz - si))
                                return -EBADMSG;
                        }
                    }
                }
                tmp_spans[i].offset = cur_off;
                tmp_spans[i].size = (size_t)fsz;
                cur_off += (size_t)fsz;
            }
            if (cur_off != payload_end)
                return -EBADMSG;
            memcpy(out_spans, tmp_spans, count * sizeof(*out_spans));
            *out_count = count;
            if (out_was_superframe)
                *out_was_superframe = true;
            return 0;
        }
    }

    out_spans[0].offset = 0u;
    out_spans[0].size = pkt_len;
    *out_count = 1u;
    return 0;
}

/* =========================================================================
 * VP9 v0.6 uncompressed + Boolean compressed header + tile table parser
 * ========================================================================= */

static int parse_color_config(struct vp9_bitreader *br, struct xring_vpu_vp9_frame *f)
{
    if (f->profile == 2u) {
        uint32_t twelve = br_read_bits(br, 1u);
        if (br->err)
            return -EBADMSG;
        if (twelve != 0u) {
            f->bit_depth = 12u;
            return -ENOTSUP;
        }
        f->bit_depth = 10u;
    } else {
        f->bit_depth = 8u;
    }

    f->color_space = (uint8_t)br_read_bits(br, 3u);
    if (br->err)
        return -EBADMSG;
    if (f->color_space == 7u) {
        /* CS_RGB is invalid for Profile 0 and Profile 2 (4:2:0 only). */
        return -EBADMSG;
    }
    f->color_range = (uint8_t)br_read_bits(br, 1u);
    if (br->err)
        return -EBADMSG;
    f->subsampling_x = 1u;
    f->subsampling_y = 1u;
    return 0;
}

static int parse_frame_size_and_render(struct vp9_bitreader *br,
                                       struct xring_vpu_vp9_frame *f,
                                       bool read_dim)
{
    if (read_dim) {
        uint32_t wm1 = br_read_bits(br, 16u);
        uint32_t hm1 = br_read_bits(br, 16u);
        if (br->err)
            return -EBADMSG;
        f->display_width = wm1 + 1u;
        f->display_height = hm1 + 1u;
    }
    f->has_render_size = (uint8_t)br_read_bits(br, 1u);
    if (f->has_render_size) {
        uint32_t rwm1 = br_read_bits(br, 16u);
        uint32_t rhm1 = br_read_bits(br, 16u);
        if (br->err)
            return -EBADMSG;
        f->render_width = rwm1 + 1u;
        f->render_height = rhm1 + 1u;
    } else {
        f->render_width = f->display_width;
        f->render_height = f->display_height;
    }
    if (f->display_width < XRING_VPU_VP9_MIN_DIM ||
        f->display_height < XRING_VPU_VP9_MIN_DIM ||
        f->display_width > XRING_VPU_VP9_MAX_DIM ||
        f->display_height > XRING_VPU_VP9_MAX_DIM)
        return -ENOTSUP;
    return 0;
}

static void calc_tile_col_bounds(uint32_t sb_cols, uint8_t *out_min, uint8_t *out_max)
{
    uint8_t min_l = 0u;
    uint8_t max_l = 1u;

    while ((64u << min_l) < sb_cols && min_l < XRING_VPU_VP9_MAX_LOG2_TILE_COLS)
        min_l++;
    while (max_l <= XRING_VPU_VP9_MAX_LOG2_TILE_COLS && (sb_cols >> max_l) >= 4u)
        max_l++;
    max_l--;
    if (max_l < min_l)
        max_l = min_l;
    *out_min = min_l;
    *out_max = max_l;
}

static int parse_compressed_header(const uint8_t *comp, size_t comp_len,
                                   struct xring_vpu_vp9_frame *f,
                                   uint8_t ctx[XRING_VPU_VP9_ADAPT_PROB_BYTES])
{
    static const uint8_t tx_mode_max_size[5] = { 0u, 1u, 2u, 3u, 3u };
    struct vp9_bool_dec bd;
    uint32_t updates = 0u;
    uint32_t max_tx;
    uint32_t tx, pl, rf, b, cx, tok;
    uint32_t i, j, c, k;
    int rc;

    rc = bd_init(&bd, comp, comp_len);
    if (rc != 0)
        return rc;

    /* 6.3.2 tx_mode + 6.3.3 tx_mode_probs */
    if (f->quant.lossless) {
        f->tx_mode = XRING_VPU_VP9_TX_ONLY_4X4;
    } else {
        uint32_t tm = bd_read_literal(&bd, 2u);
        if (tm == XRING_VPU_VP9_TX_ALLOW_32X32)
            tm += bd_read_literal(&bd, 1u);
        f->tx_mode = (uint8_t)tm;
        if (f->tx_mode == XRING_VPU_VP9_TX_MODE_SELECT) {
            for (i = 0u; i < 2u; i++)
                ctx[0x070u + i] = bd_diff_update_prob(&bd, ctx[0x070u + i], &updates);
            for (i = 0u; i < 4u; i++)
                ctx[0x072u + i] = bd_diff_update_prob(&bd, ctx[0x072u + i], &updates);
            for (i = 0u; i < 6u; i++)
                ctx[0x076u + i] = bd_diff_update_prob(&bd, ctx[0x076u + i], &updates);
        }
    }

    /* 6.3.4 read_coef_probs (iterates ref=0..1 even on keyframes per VP9 v0.6). */
    max_tx = tx_mode_max_size[f->tx_mode];
    for (tx = 0u; tx <= max_tx; tx++) {
        uint32_t upd = bd_read_literal(&bd, 1u);
        if (bd.err)
            return -EBADMSG;
        if (!upd)
            continue;
        for (pl = 0u; pl < 2u; pl++) {
            for (rf = 0u; rf < 2u; rf++) {
                for (b = 0u; b < 6u; b++) {
                    uint32_t max_cx = (b == 0u) ? 3u : 6u;
                    for (cx = 0u; cx < max_cx; cx++) {
                        uint32_t off = 0x1A0u +
                            ((((tx * 2u + pl) * 2u + rf) * 6u + b) * 6u + cx) * 4u;
                        for (tok = 0u; tok < 3u; tok++)
                            ctx[off + tok] = bd_diff_update_prob(&bd, ctx[off + tok], &updates);
                        ctx[off + 3u] = 0u;
                        if (bd.err)
                            return -EBADMSG;
                    }
                }
            }
        }
    }

    /* 6.3.8 skip_prob (+0x137): parsed for ALL frames incl. keyframes & intra_only
     * per VP9 v0.6 Section 6.3.1 & libvpudec Vp9DecodeFrameHeader (0x101868..0x101a00). */
    for (i = 0u; i < 3u; i++)
        ctx[0x137u + i] = bd_diff_update_prob(&bd, ctx[0x137u + i], &updates);

    if (f->is_keyframe || f->intra_only) {
        f->comp_pred_mode = XRING_VPU_VP9_REF_MODE_SINGLE;
        f->comp_fixed_ref = XRING_VPU_VP9_REF_NONE;
        f->comp_var_ref[0] = XRING_VPU_VP9_REF_NONE;
        f->comp_var_ref[1] = XRING_VPU_VP9_REF_NONE;
        if (bd.err)
            return -EBADMSG;
        f->bool_updates_applied = updates;
        return 0;
    }

    /* 6.3.9 inter_mode_probs (+0x000, [7][4]) */
    for (i = 0u; i < 7u; i++) {
        for (j = 0u; j < 3u; j++)
            ctx[0x000u + i * 4u + j] =
                bd_diff_update_prob(&bd, ctx[0x000u + i * 4u + j], &updates);
        ctx[0x000u + i * 4u + 3u] = 0u;
    }

    /* 6.3.10 interp_filter_probs (+0x12A, [4][2]) */
    if (f->interp_filter_raw == XRING_VPU_VP9_HW_FILT_SWITCHABLE) {
        for (i = 0u; i < 8u; i++)
            ctx[0x12Au + i] = bd_diff_update_prob(&bd, ctx[0x12Au + i], &updates);
    }

    /* 6.3.11 is_inter_probs (+0x01C, [4]) */
    for (i = 0u; i < 4u; i++)
        ctx[0x01Cu + i] = bd_diff_update_prob(&bd, ctx[0x01Cu + i], &updates);

    /* 6.3.12 frame_reference_mode */
    if (f->comp_ref_allowed) {
        if (!bd_read_literal(&bd, 1u))
            f->comp_pred_mode = XRING_VPU_VP9_REF_MODE_SINGLE;
        else if (!bd_read_literal(&bd, 1u))
            f->comp_pred_mode = XRING_VPU_VP9_REF_MODE_COMPOUND;
        else
            f->comp_pred_mode = XRING_VPU_VP9_REF_MODE_SELECT;
    } else {
        f->comp_pred_mode = XRING_VPU_VP9_REF_MODE_SINGLE;
    }

    /* 6.3.13 frame_reference_mode_probs */
    if (f->comp_pred_mode == XRING_VPU_VP9_REF_MODE_SELECT) {
        for (i = 0u; i < 5u; i++)
            ctx[0x132u + i] = bd_diff_update_prob(&bd, ctx[0x132u + i], &updates);
    }
    if (f->comp_pred_mode != XRING_VPU_VP9_REF_MODE_COMPOUND) {
        for (i = 0u; i < 10u; i++)
            ctx[0x180u + i] = bd_diff_update_prob(&bd, ctx[0x180u + i], &updates);
    }
    if (f->comp_pred_mode != XRING_VPU_VP9_REF_MODE_SINGLE) {
        for (i = 0u; i < 5u; i++)
            ctx[0x18Au + i] = bd_diff_update_prob(&bd, ctx[0x18Au + i], &updates);
    }

    /* 6.3.14 y_mode_probs: j=0..7 at +0x080[4][8], j=8 at +0x07C[4] */
    for (i = 0u; i < 4u; i++) {
        for (j = 0u; j < 8u; j++)
            ctx[0x080u + i * 8u + j] =
                bd_diff_update_prob(&bd, ctx[0x080u + i * 8u + j], &updates);
        ctx[0x07Cu + i] = bd_diff_update_prob(&bd, ctx[0x07Cu + i], &updates);
    }

    /* 6.3.15 partition_probs (inter slot +0x0E0, [16][4]) */
    for (i = 0u; i < 16u; i++) {
        for (j = 0u; j < 3u; j++)
            ctx[0x0E0u + i * 4u + j] =
                bd_diff_update_prob(&bd, ctx[0x0E0u + i * 4u + j], &updates);
        ctx[0x0E0u + i * 4u + 3u] = 0u;
    }

    /* 6.3.16 mv_probs (packed at +0x13B: joint[3], sign[2], class0_bit[2],
     * fr[2][3], class0_hp[2], hp[2], classes[2][10], class0_fr[2][2][3], bits[2][10]). */
    {
        uint8_t *mv_joint      = &ctx[0x13Bu + 0u];
        uint8_t *mv_sign       = &ctx[0x13Bu + 3u];
        uint8_t *mv_class0_bit = &ctx[0x13Bu + 5u];
        uint8_t *mv_fr         = &ctx[0x13Bu + 7u];
        uint8_t *mv_class0_hp  = &ctx[0x13Bu + 13u];
        uint8_t *mv_hp         = &ctx[0x13Bu + 15u];
        uint8_t *mv_classes    = &ctx[0x13Bu + 17u];
        uint8_t *mv_class0_fr  = &ctx[0x13Bu + 37u];
        uint8_t *mv_bits       = &ctx[0x13Bu + 49u];

        for (j = 0u; j < 3u; j++)
            mv_joint[j] = bd_update_mv_prob(&bd, mv_joint[j], &updates);
        for (c = 0u; c < 2u; c++) {
            mv_sign[c] = bd_update_mv_prob(&bd, mv_sign[c], &updates);
            for (j = 0u; j < 10u; j++)
                mv_classes[c * 10u + j] =
                    bd_update_mv_prob(&bd, mv_classes[c * 10u + j], &updates);
            mv_class0_bit[c] = bd_update_mv_prob(&bd, mv_class0_bit[c], &updates);
            for (j = 0u; j < 10u; j++)
                mv_bits[c * 10u + j] =
                    bd_update_mv_prob(&bd, mv_bits[c * 10u + j], &updates);
        }
        for (c = 0u; c < 2u; c++) {
            for (k = 0u; k < 2u; k++) {
                for (j = 0u; j < 3u; j++) {
                    uint32_t idx = (c * 2u + k) * 3u + j;
                    mv_class0_fr[idx] = bd_update_mv_prob(&bd, mv_class0_fr[idx], &updates);
                }
            }
            for (j = 0u; j < 3u; j++)
                mv_fr[c * 3u + j] = bd_update_mv_prob(&bd, mv_fr[c * 3u + j], &updates);
        }
        if (f->allow_high_precision_mv) {
            for (c = 0u; c < 2u; c++) {
                mv_class0_hp[c] = bd_update_mv_prob(&bd, mv_class0_hp[c], &updates);
                mv_hp[c] = bd_update_mv_prob(&bd, mv_hp[c], &updates);
            }
        }
    }

    if (bd.err)
        return -EBADMSG;
    f->bool_updates_applied = updates;
    return 0;
}

static uint32_t first_tile_row_vp9(uint32_t tile_rows, uint32_t sb_rows)
{
    if (tile_rows == sb_rows + 2u)
        return 2u;
    if (tile_rows == sb_rows + 1u)
        return 1u;
    return 0u;
}

/* Parse VP9 tile boundaries matching Vp9UpdateStrmTileParames (0xfa204) and
 * Vp9AsicRun 0x103 (>0x102) 16-byte entry contract (0xfb20c / 0xfb700). */
static int parse_tile_entries(const uint8_t *tile_data, uint32_t tile_bytes,
                              struct xring_vpu_vp9_frame *f)
{
    uint32_t tc = f->tile_cols;
    uint32_t tr = f->tile_rows;
    uint32_t sbc = f->sb_cols;
    uint32_t sbr = f->sb_rows;

    if (tile_bytes == 0u)
        return -EBADMSG;

    if (f->log2_tile_cols == 0u && f->log2_tile_rows == 0u) {
        if (sbc > 255u || sbr > 255u)
            return -EINVAL;
        f->num_tile_entries = 1u;
        f->hw_tile_rows = 1u;
        f->tiles[0].tile_w_sb = (uint8_t)sbc;
        f->tiles[0].tile_h_sb = (uint8_t)sbr;
        f->tiles[0].start_off = 0u;
        f->tiles[0].end_off = tile_bytes;
        f->tiles[0].payload_off = 0u;
        f->tiles[0].payload_size = tile_bytes;
        return 0;
    }

    /* Reject degenerate 64px height with 4 tile rows (diff_r == 3 -> empty rows). */
    if (tr > sbr + 2u)
        return -ENOTSUP;

    {
        uint32_t r_start = first_tile_row_vp9(tr, sbr);
        uint32_t prev_y = 0u;
        uint32_t cur_off = 0u;
        uint32_t out_idx = 0u;
        uint32_t r;

        for (r = r_start; r < tr; r++) {
            uint32_t next_y = ((r + 1u) * sbr) >> f->log2_tile_rows;
            uint32_t h_sb;
            uint32_t prev_x = 0u;
            uint32_t c;

            if (next_y <= prev_y || (next_y - prev_y) > 255u)
                return -EBADMSG;
            h_sb = next_y - prev_y;
            for (c = 0u; c < tc; c++) {
                uint32_t next_x = ((c + 1u) * sbc) >> f->log2_tile_cols;
                uint32_t w_sb;
                bool is_last = (r == tr - 1u && c == tc - 1u);
                struct xring_vpu_vp9_tile_entry *te;

                if (out_idx >= XRING_VPU_VP9_MAX_TILES)
                    return -EBADMSG;
                if (next_x <= prev_x || (next_x - prev_x) > 255u)
                    return -EBADMSG;
                w_sb = next_x - prev_x;
                te = &f->tiles[out_idx++];
                te->tile_w_sb = (uint8_t)w_sb;
                te->tile_h_sb = (uint8_t)h_sb;

                if (is_last) {
                    if (cur_off >= tile_bytes)
                        return -EBADMSG;
                    te->start_off = cur_off;
                    te->end_off = tile_bytes;
                    te->payload_off = cur_off;
                    te->payload_size = tile_bytes - cur_off;
                    cur_off = tile_bytes;
                } else {
                    uint32_t be_sz;
                    uint32_t end_off;

                    if (tile_bytes - cur_off < 4u)
                        return -EBADMSG;
                    be_sz = read_be32(tile_data + cur_off);
                    if (be_sz == 0u || be_sz > (tile_bytes - cur_off - 4u))
                        return -EBADMSG;
                    end_off = cur_off + 4u + be_sz;
                    /* Vp9AsicRun 0xfb73c subtracts 4 from non-last tile payload start,
                     * yielding the offset of the 4-byte BE size prefix itself. */
                    te->start_off = cur_off;
                    te->end_off = end_off;
                    te->payload_off = cur_off + 4u;
                    te->payload_size = be_sz;
                    cur_off = end_off;
                }
                prev_x = next_x;
            }
            prev_y = next_y;
        }
        if (out_idx == 0u || cur_off != tile_bytes)
            return -EBADMSG;
        f->num_tile_entries = out_idx;
        /* Match Vp9AsicRun 0xfb7e8..0xfb814: if (coded_h + 63) >= 0xC0 -> min(tr, sbr). */
        if (f->coded_height + 63u >= 192u)
            f->hw_tile_rows = (tr < sbr) ? tr : sbr;
        else
            f->hw_tile_rows = tr;
    }
    return 0;
}

XRING_VPU_API int xring_vpu_vp9_parse_frame(const uint8_t *raw,
                                            size_t raw_len,
                                            struct xring_vpu_vp9_parser_state *opt_state,
                                            struct xring_vpu_vp9_frame *out)
{
    static const uint8_t lit_to_spec_filt[4] = { 1u, 0u, 2u, 3u };
    static const uint8_t seg_feat_bits[4] = { 8u, 6u, 2u, 0u };
    static const uint8_t seg_feat_signed[4] = { 1u, 1u, 0u, 0u };
    struct vp9_bitreader br;
    struct xring_vpu_vp9_frame f;
    uint8_t work_ctx[XRING_VPU_VP9_ADAPT_PROB_BYTES];
    uint32_t marker;
    uint32_t p_lo, p_hi;
    uint8_t min_l2c = 0u, max_l2c = 0u;
    uint32_t i, j;
    int rc;

    if (out)
        memset(out, 0, sizeof(*out));
    if (!raw || !out)
        return -EINVAL;
    if (raw_len == 0u || raw_len > XRING_VPU_VP9_MAX_STREAM_BYTES)
        return -EBADMSG;

    memset(&f, 0, sizeof(f));
    f.frame_bytes = (uint32_t)raw_len;
    br_init(&br, raw, raw_len);

    marker = br_read_bits(&br, 2u);
    if (br.err || marker != 2u)
        return -EBADMSG;
    p_lo = br_read_bits(&br, 1u);
    p_hi = br_read_bits(&br, 1u);
    f.profile = (uint8_t)(p_lo | (p_hi << 1));
    if (f.profile == 3u) {
        uint32_t rz = br_read_bits(&br, 1u);
        if (br.err || rz != 0u)
            return -EBADMSG;
        out->profile = 3u;
        return -ENOTSUP;
    }
    if (f.profile == 1u) {
        out->profile = 1u;
        return -ENOTSUP;
    }

    f.show_existing_frame = (uint8_t)br_read_bits(&br, 1u);
    if (f.show_existing_frame) {
        uint32_t idx = br_read_bits(&br, 3u);
        if (br.err)
            return -EBADMSG;
        if (raw_len != 1u) {
            /* Accept optional zero trailing padding bytes only up to 4 bytes, reject garbage. */
            if (raw_len > 4u)
                return -EBADMSG;
            for (i = 1u; i < (uint32_t)raw_len; i++) {
                if (raw[i] != 0u)
                    return -EBADMSG;
            }
        }
        f.frame_to_show_map_idx = (uint8_t)idx;
        f.show_frame = 1u;
        f.uncomp_hdr_bytes = (uint32_t)raw_len;
        f.header_bytes = (uint32_t)raw_len;
        if (opt_state) {
            if (!opt_state->ref_valid[idx])
                return -EBADMSG;
            f.display_width = opt_state->ref_width[idx];
            f.display_height = opt_state->ref_height[idx];
            f.bit_depth = opt_state->ref_bit_depth[idx];
            if ((f.profile == 0u && f.bit_depth != 8u) ||
                (f.profile == 2u && f.bit_depth != 10u))
                return -ENOTSUP;
            f.subsampling_x = opt_state->ref_subsampling_x[idx];
            f.subsampling_y = opt_state->ref_subsampling_y[idx];
            f.coded_width = (f.display_width + 7u) & ~7u;
            f.coded_height = (f.display_height + 7u) & ~7u;
            f.sb_cols = (f.display_width + 63u) >> 6;
            f.sb_rows = (f.display_height + 63u) >> 6;
        }
        *out = f;
        return 0;
    }

    f.frame_type = (uint8_t)br_read_bits(&br, 1u);
    f.is_keyframe = (f.frame_type == 0u) ? 1u : 0u;
    f.show_frame = (uint8_t)br_read_bits(&br, 1u);
    f.error_resilient_mode = (uint8_t)br_read_bits(&br, 1u);
    if (br.err)
        return -EBADMSG;

    if (opt_state) {
        memcpy(f.lf.ref_deltas, opt_state->lf_ref_deltas, sizeof(f.lf.ref_deltas));
        memcpy(f.lf.mode_deltas, opt_state->lf_mode_deltas, sizeof(f.lf.mode_deltas));
        f.seg = opt_state->seg;
        f.active_seg_map = opt_state->active_seg_map;
    } else {
        reset_default_lf_and_seg(f.lf.ref_deltas, f.lf.mode_deltas, &f.seg);
    }

    if (f.is_keyframe) {
        uint32_t s0 = br_read_bits(&br, 8u);
        uint32_t s1 = br_read_bits(&br, 8u);
        uint32_t s2 = br_read_bits(&br, 8u);
        if (br.err || s0 != 0x49u || s1 != 0x83u || s2 != 0x42u)
            return -EBADMSG;
        rc = parse_color_config(&br, &f);
        if (rc != 0) {
            out->profile = f.profile;
            out->bit_depth = f.bit_depth;
            return rc;
        }
        rc = parse_frame_size_and_render(&br, &f, true);
        if (rc != 0) {
            out->profile = f.profile;
            out->bit_depth = f.bit_depth;
            out->display_width = f.display_width;
            out->display_height = f.display_height;
            return rc;
        }
        f.refresh_frame_flags = 0xFFu;
        f.interp_filter_raw = 0u;
        f.interp_filter_spec = 0u;
        f.allow_high_precision_mv = 0u;
        reset_default_lf_and_seg(f.lf.ref_deltas, f.lf.mode_deltas, &f.seg);
    } else {
        f.intra_only = (!f.show_frame) ? (uint8_t)br_read_bits(&br, 1u) : 0u;
        f.reset_frame_context = (!f.error_resilient_mode) ? (uint8_t)br_read_bits(&br, 2u) : 0u;
        if (br.err)
            return -EBADMSG;

        if (f.intra_only) {
            uint32_t s0 = br_read_bits(&br, 8u);
            uint32_t s1 = br_read_bits(&br, 8u);
            uint32_t s2 = br_read_bits(&br, 8u);
            if (br.err || s0 != 0x49u || s1 != 0x83u || s2 != 0x42u)
                return -EBADMSG;
            if (f.profile > 0u) {
                rc = parse_color_config(&br, &f);
                if (rc != 0) {
                    out->profile = f.profile;
                    out->bit_depth = f.bit_depth;
                    return rc;
                }
            } else {
                f.bit_depth = 8u;
                f.color_space = 0u;
                f.subsampling_x = 1u;
                f.subsampling_y = 1u;
            }
            f.refresh_frame_flags = (uint8_t)br_read_bits(&br, 8u);
            rc = parse_frame_size_and_render(&br, &f, true);
            if (rc != 0) {
                out->profile = f.profile;
                out->bit_depth = f.bit_depth;
                out->display_width = f.display_width;
                out->display_height = f.display_height;
                return rc;
            }
            reset_default_lf_and_seg(f.lf.ref_deltas, f.lf.mode_deltas, &f.seg);
        } else {
            bool found_ref = false;
            uint32_t ref_bd = 0u;

            f.refresh_frame_flags = (uint8_t)br_read_bits(&br, 8u);
            for (i = 0u; i < XRING_VPU_VP9_REFS_PER_FRAME; i++) {
                f.ref_frame_idx[i] = (uint8_t)br_read_bits(&br, 3u);
                f.ref_frame_sign_bias[i] = (uint8_t)br_read_bits(&br, 1u);
            }
            if (br.err)
                return -EBADMSG;
            for (i = 0u; i < XRING_VPU_VP9_REFS_PER_FRAME; i++) {
                if (br_read_bits(&br, 1u)) {
                    uint8_t ridx = f.ref_frame_idx[i];
                    if (!opt_state || !opt_state->ref_valid[ridx])
                        return -EBADMSG;
                    f.display_width = opt_state->ref_width[ridx];
                    f.display_height = opt_state->ref_height[ridx];
                    found_ref = true;
                    break;
                }
            }
            if (br.err)
                return -EBADMSG;
            rc = parse_frame_size_and_render(&br, &f, !found_ref);
            if (rc != 0) {
                out->profile = f.profile;
                out->display_width = f.display_width;
                out->display_height = f.display_height;
                return rc;
            }

            /* Validate all 3 referenced DPB slots when stateful parsing is active. */
            if (opt_state) {
                for (i = 0u; i < XRING_VPU_VP9_REFS_PER_FRAME; i++) {
                    uint8_t ridx = f.ref_frame_idx[i];
                    uint32_t rw, rh;
                    if (!opt_state->ref_valid[ridx])
                        return -EBADMSG;
                    rw = opt_state->ref_width[ridx];
                    rh = opt_state->ref_height[ridx];
                    if (ref_bd == 0u)
                        ref_bd = opt_state->ref_bit_depth[ridx];
                    else if (opt_state->ref_bit_depth[ridx] != ref_bd)
                        return -ENOTSUP;
                    /* VP9 v0.6 Section 6.2.6 scaling range: 2*cur >= ref && cur <= 16*ref. */
                    if ((uint64_t)f.display_width * 2u < (uint64_t)rw ||
                        (uint64_t)f.display_width > (uint64_t)rw * 16u ||
                        (uint64_t)f.display_height * 2u < (uint64_t)rh ||
                        (uint64_t)f.display_height > (uint64_t)rh * 16u)
                        return -EBADMSG;
                }
                f.bit_depth = (uint8_t)ref_bd;
            } else {
                f.bit_depth = (f.profile == 2u) ? 10u : 8u;
            }
            if ((f.profile == 0u && f.bit_depth != 8u) ||
                (f.profile == 2u && f.bit_depth != 10u))
                return -ENOTSUP;
            f.subsampling_x = 1u;
            f.subsampling_y = 1u;

            f.allow_high_precision_mv = (uint8_t)br_read_bits(&br, 1u);
            if (br_read_bits(&br, 1u)) {
                f.interp_filter_raw = XRING_VPU_VP9_HW_FILT_SWITCHABLE;
                f.interp_filter_spec = XRING_VPU_VP9_HW_FILT_SWITCHABLE;
            } else {
                uint32_t raw_f = br_read_bits(&br, 2u);
                f.interp_filter_raw = (uint8_t)raw_f;
                f.interp_filter_spec = lit_to_spec_filt[raw_f & 3u];
            }
            if (br.err)
                return -EBADMSG;

            /* Compound reference selection per VP9 v0.6 Section 6.3.12 & libvpudec 0xff63c. */
            if (f.ref_frame_sign_bias[1] != f.ref_frame_sign_bias[0] ||
                f.ref_frame_sign_bias[2] != f.ref_frame_sign_bias[0]) {
                f.comp_ref_allowed = 1u;
                if (f.ref_frame_sign_bias[0] == f.ref_frame_sign_bias[1]) {
                    f.comp_fixed_ref = XRING_VPU_VP9_REF_ALTREF;
                    f.comp_var_ref[0] = XRING_VPU_VP9_REF_LAST;
                    f.comp_var_ref[1] = XRING_VPU_VP9_REF_GOLDEN;
                } else if (f.ref_frame_sign_bias[0] == f.ref_frame_sign_bias[2]) {
                    f.comp_fixed_ref = XRING_VPU_VP9_REF_GOLDEN;
                    f.comp_var_ref[0] = XRING_VPU_VP9_REF_LAST;
                    f.comp_var_ref[1] = XRING_VPU_VP9_REF_ALTREF;
                } else {
                    f.comp_fixed_ref = XRING_VPU_VP9_REF_LAST;
                    f.comp_var_ref[0] = XRING_VPU_VP9_REF_GOLDEN;
                    f.comp_var_ref[1] = XRING_VPU_VP9_REF_ALTREF;
                }
            }
        }
    }

    /* VP9 v0.6 Section 6.2 & libvpudec Vp9DecodeFrameTag (0xff718..0xff7e4):
     * refresh_frame_context(1), frame_parallel_decoding_mode(1), and
     * frame_context_idx(2) are parsed for ALL frames including keyframes. */
    if (!f.error_resilient_mode) {
        f.refresh_frame_context = (uint8_t)br_read_bits(&br, 1u);
        f.frame_parallel_decoding_mode = (uint8_t)br_read_bits(&br, 1u);
    } else {
        f.refresh_frame_context = 0u;
        f.frame_parallel_decoding_mode = 1u;
    }
    f.frame_context_idx = (uint8_t)br_read_bits(&br, 2u);
    if (br.err)
        return -EBADMSG;
    f.reset_ctx_idx = f.frame_context_idx;

    if (f.is_keyframe || f.error_resilient_mode) {
        f.frame_context_idx = 0u;
        reset_default_lf_and_seg(f.lf.ref_deltas, f.lf.mode_deltas, &f.seg);
        fill_default_adapt_ctx(work_ctx);
    } else if (f.intra_only) {
        if (f.reset_frame_context == 3u) {
            fill_default_adapt_ctx(work_ctx);
        } else if (f.reset_frame_context == 2u && f.reset_ctx_idx == 0u) {
            fill_default_adapt_ctx(work_ctx);
        } else if (opt_state) {
            memcpy(work_ctx, opt_state->frame_contexts[0], sizeof(work_ctx));
        } else {
            fill_default_adapt_ctx(work_ctx);
        }
        /* VP9 v0.6 Sec 6.2 & Vp9ResetDecoder (0xfdcbc): intra_only resets active ctx idx to 0. */
        f.frame_context_idx = 0u;
    } else if (opt_state) {
        /* Per VP9 v0.6 Sec 6.2 & Vp9DecodeFrameTag (0xff844..0xff858), reset_frame_context
         * is ignored on non-intra inter frames (only FrameIsIntra || error_resilient resets). */
        memcpy(work_ctx, opt_state->frame_contexts[f.frame_context_idx],
               sizeof(work_ctx));
    } else {
        fill_default_adapt_ctx(work_ctx);
    }

    /* 6.2.8 loop_filter_params */
    f.lf.level = (uint8_t)br_read_bits(&br, 6u);
    f.lf.sharpness = (uint8_t)br_read_bits(&br, 3u);
    f.lf.delta_enabled = (uint8_t)br_read_bits(&br, 1u);
    f.lf.delta_update = 0u;
    if (f.lf.delta_enabled) {
        f.lf.delta_update = (uint8_t)br_read_bits(&br, 1u);
        if (f.lf.delta_update) {
            for (i = 0u; i < 4u; i++) {
                if (br_read_bits(&br, 1u))
                    f.lf.ref_deltas[i] = (int8_t)br_read_signed_mag(&br, 6u);
            }
            for (i = 0u; i < 2u; i++) {
                if (br_read_bits(&br, 1u))
                    f.lf.mode_deltas[i] = (int8_t)br_read_signed_mag(&br, 6u);
            }
        }
    }
    if (br.err)
        return -EBADMSG;

    /* 6.2.9 quantization_params */
    f.quant.base_q_idx = (uint8_t)br_read_bits(&br, 8u);
    f.quant.delta_q_y_dc = br_read_delta_q(&br);
    f.quant.delta_q_uv_dc = br_read_delta_q(&br);
    f.quant.delta_q_uv_ac = br_read_delta_q(&br);
    if (br.err)
        return -EBADMSG;
    f.quant.lossless = (f.quant.base_q_idx == 0u &&
                        f.quant.delta_q_y_dc == 0 &&
                        f.quant.delta_q_uv_dc == 0 &&
                        f.quant.delta_q_uv_ac == 0) ? 1u : 0u;

    /* 6.2.10 segmentation_params */
    f.seg.enabled = (uint8_t)br_read_bits(&br, 1u);
    f.seg.update_map = 0u;
    f.seg.temporal_update = 0u;
    f.seg.update_data = 0u;
    if (f.seg.enabled) {
        f.seg.update_map = (uint8_t)br_read_bits(&br, 1u);
        if (f.seg.update_map) {
            for (i = 0u; i < 7u; i++)
                f.seg.tree_probs[i] = br_read_bits(&br, 1u)
                                          ? (uint8_t)br_read_bits(&br, 8u)
                                          : 255u;
            f.seg.temporal_update = (uint8_t)br_read_bits(&br, 1u);
            for (i = 0u; i < 3u; i++)
                f.seg.pred_probs[i] = (f.seg.temporal_update && br_read_bits(&br, 1u))
                                          ? (uint8_t)br_read_bits(&br, 8u)
                                          : 255u;
        }
        f.seg.update_data = (uint8_t)br_read_bits(&br, 1u);
        if (f.seg.update_data) {
            f.seg.abs_or_delta_update = (uint8_t)br_read_bits(&br, 1u);
            memset(f.seg.feature_enabled, 0, sizeof(f.seg.feature_enabled));
            memset(f.seg.feature_data, 0, sizeof(f.seg.feature_data));
            for (i = 0u; i < XRING_VPU_VP9_SEG_COUNT; i++) {
                for (j = 0u; j < XRING_VPU_VP9_SEG_FEAT_MAX; j++) {
                    if (br_read_bits(&br, 1u)) {
                        int32_t d = 0;
                        f.seg.feature_enabled[i] |= (uint8_t)(1u << j);
                        if (seg_feat_bits[j] > 0u) {
                            d = (int32_t)br_read_bits(&br, seg_feat_bits[j]);
                            if (seg_feat_signed[j] && br_read_bits(&br, 1u))
                                d = -d;
                        }
                        f.seg.feature_data[i][j] = (int16_t)d;
                    }
                }
            }
        }
    }
    if (br.err)
        return -EBADMSG;

    /* Derived coded & superblock dimensions. */
    f.coded_width = (f.display_width + 7u) & ~7u;
    f.coded_height = (f.display_height + 7u) & ~7u;
    f.sb_cols = (f.display_width + 63u) >> 6;
    f.sb_rows = (f.display_height + 63u) >> 6;

    /* 6.2.15 tile_info */
    calc_tile_col_bounds(f.sb_cols, &min_l2c, &max_l2c);
    f.log2_tile_cols = min_l2c;
    while (f.log2_tile_cols < max_l2c) {
        if (!br_read_bits(&br, 1u))
            break;
        f.log2_tile_cols++;
    }
    f.log2_tile_rows = (uint8_t)br_read_bits(&br, 1u);
    if (f.log2_tile_rows)
        f.log2_tile_rows = (uint8_t)(f.log2_tile_rows + br_read_bits(&br, 1u));
    if (br.err || f.log2_tile_cols > XRING_VPU_VP9_MAX_LOG2_TILE_COLS ||
        f.log2_tile_rows > XRING_VPU_VP9_MAX_LOG2_TILE_ROWS)
        return -EBADMSG;
    f.tile_cols = 1u << f.log2_tile_cols;
    f.tile_rows = 1u << f.log2_tile_rows;

    /* 16-bit compressed header length in bytes + zero-padding to byte boundary. */
    f.comp_hdr_bytes = br_read_bits(&br, 16u);
    if (br.err)
        return -EBADMSG;
    while ((br.bit_pos & 7u) != 0u) {
        uint32_t pad = br_read_bits(&br, 1u);
        if (br.err || pad != 0u)
            return -EBADMSG;
    }
    f.uncomp_hdr_bytes = (uint32_t)(br.bit_pos >> 3);
    if (f.comp_hdr_bytes == 0u ||
        !add_u32_checked(f.uncomp_hdr_bytes, f.comp_hdr_bytes, &f.header_bytes) ||
        (size_t)f.header_bytes >= raw_len)
        return -EBADMSG;
    f.tile_data_bytes = (uint32_t)(raw_len - (size_t)f.header_bytes);

    /* Parse Boolean-coded compressed header and update adaptive context in-place. */
    rc = parse_compressed_header(raw + f.uncomp_hdr_bytes, f.comp_hdr_bytes, &f, work_ctx);
    if (rc != 0)
        return rc;

    /* Parse tile layout and enforce strict tile byte boundaries. */
    rc = parse_tile_entries(raw + f.header_bytes, f.tile_data_bytes, &f);
    if (rc != 0)
        return rc;

    /* Assemble complete 3,744 B zero-swap hardware probability table. */
    fill_kf_prefix_probs(f.prob_tbl);
    if (f.seg.enabled) {
        memcpy(&f.prob_tbl[0x387u], f.seg.tree_probs, 7u);
        memcpy(&f.prob_tbl[0x38Eu], f.seg.pred_probs, 3u);
    }
    memcpy(&f.prob_tbl[XRING_VPU_VP9_ADAPT_PROB_OFF], work_ctx, sizeof(work_ctx));

    /* Temporal MVP eligibility (libvpudec Vp9AsicInitPicture 0xf9464..0xf94a0 & 0xf95f8). */
    if (!f.error_resilient_mode && !f.is_keyframe && !f.intra_only &&
        opt_state && opt_state->has_prev_frame && !opt_state->prev_is_keyframe &&
        opt_state->prev_show_frame &&
        opt_state->prev_width == f.display_width &&
        opt_state->prev_height == f.display_height) {
        f.tempor_mvp_enable = 1u;
    } else {
        f.tempor_mvp_enable = 0u;
    }

    f.needs_backward_adapt = (f.refresh_frame_context &&
                              !f.frame_parallel_decoding_mode &&
                              !f.error_resilient_mode) ? 1u : 0u;

    *out = f;
    return 0;
}

XRING_VPU_API int xring_vpu_vp9_state_commit(struct xring_vpu_vp9_parser_state *st,
                                             const struct xring_vpu_vp9_frame *frame)
{
    uint32_t i;

    if (!st || !frame)
        return -EINVAL;
    if (frame->show_existing_frame)
        return 0;

    /* Reset frame contexts only when FrameIsIntra || error_resilient_mode
     * (VP9 v0.6 Sec 6.2 & libvpudec Vp9DecodeFrameTag 0xff844..0xff858). */
    if (frame->is_keyframe || frame->error_resilient_mode) {
        for (i = 0u; i < XRING_VPU_VP9_FRAME_CONTEXTS; i++)
            fill_default_adapt_ctx(st->frame_contexts[i]);
    } else if (frame->intra_only) {
        if (frame->reset_frame_context == 3u) {
            for (i = 0u; i < XRING_VPU_VP9_FRAME_CONTEXTS; i++)
                fill_default_adapt_ctx(st->frame_contexts[i]);
        } else if (frame->reset_frame_context == 2u) {
            fill_default_adapt_ctx(st->frame_contexts[frame->reset_ctx_idx & 3u]);
        }
    }

    /* Snapshot pre-frame adaptive context BEFORE forward header updates so
     * Section 6.1.2 / 8.4 backward adaptation merges counts into pre_fc
     * (matching libvpudec Vp9DecodeFrameHeader 0x10108c..0x1010a8). */
    if (frame->needs_backward_adapt) {
        uint8_t cidx = frame->frame_context_idx & 3u;
        memcpy(st->pre_frame_context, st->frame_contexts[cidx],
               XRING_VPU_VP9_ADAPT_PROB_BYTES);
        st->has_pre_frame_context = 1u;
        st->pre_frame_context_idx = cidx;
        st->pre_has_prev_frame = st->has_prev_frame;
        st->pre_prev_is_keyframe = st->prev_is_keyframe;
    } else {
        st->has_pre_frame_context = 0u;
    }

    /* Forward probability updates persist if refresh_frame_context is set. */
    if (frame->refresh_frame_context) {
        memcpy(st->frame_contexts[frame->frame_context_idx & 3u],
               frame->prob_tbl + XRING_VPU_VP9_ADAPT_PROB_OFF,
               XRING_VPU_VP9_ADAPT_PROB_BYTES);
    }

    /* Persist loop filter deltas & segmentation table. */
    memcpy(st->lf_ref_deltas, frame->lf.ref_deltas, sizeof(st->lf_ref_deltas));
    memcpy(st->lf_mode_deltas, frame->lf.mode_deltas, sizeof(st->lf_mode_deltas));
    st->seg = frame->seg;

    /* Ping-pong segment map index when update_map=1 (Vp9AsicProbUpdate 0xfbc70..0xfbc8c). */
    if (frame->seg.enabled && frame->seg.update_map)
        st->active_seg_map = (uint8_t)(1u - (st->active_seg_map & 1u));
    else if (frame->is_keyframe || frame->intra_only || frame->error_resilient_mode)
        st->active_seg_map = 0u;

    /* Update 8-slot DPB slot dimensions/bit_depth metadata. */
    for (i = 0u; i < XRING_VPU_VP9_DPB_SLOTS; i++) {
        if ((frame->refresh_frame_flags & (1u << i)) != 0u) {
            st->ref_valid[i] = 1u;
            st->ref_width[i] = frame->display_width;
            st->ref_height[i] = frame->display_height;
            st->ref_bit_depth[i] = frame->bit_depth;
            st->ref_subsampling_x[i] = frame->subsampling_x;
            st->ref_subsampling_y[i] = frame->subsampling_y;
        }
    }

    st->has_prev_frame = 1u;
    st->prev_is_keyframe = frame->is_keyframe;
    st->prev_show_frame = frame->show_frame;
    st->prev_width = frame->display_width;
    st->prev_height = frame->display_height;
    return 0;
}

/* =========================================================================
 * VP9 v0.6 Section 8.4 backward probability adaptation from ctx_counter
 * ========================================================================= */

static uint8_t vp9_adapt_prob(uint8_t pre_prob, uint32_t ct0, uint32_t ct1,
                              uint32_t count_sat, uint32_t max_update_factor)
{
    uint64_t total = (uint64_t)ct0 + (uint64_t)ct1;
    uint64_t count;
    uint64_t prob;
    uint64_t factor;
    uint64_t out;

    if (total == 0u)
        return pre_prob;
    prob = (((uint64_t)ct0 << 8) + (total >> 1)) / total;
    if (prob < 1u)
        prob = 1u;
    if (prob > 255u)
        prob = 255u;
    count = (total < (uint64_t)count_sat) ? total : (uint64_t)count_sat;
    factor = ((uint64_t)max_update_factor * count) / (uint64_t)count_sat;
    out = ((uint64_t)pre_prob * (256u - factor) + prob * factor + 128u) >> 8;
    if (out < 1u)
        out = 1u;
    if (out > 255u)
        out = 255u;
    return (uint8_t)out;
}

static uint32_t adapt_tree_node(const int8_t *tree, int node,
                                const uint32_t *sym_counts,
                                uint8_t *probs,
                                uint32_t count_sat, uint32_t max_upd)
{
    int left = tree[node];
    int right = tree[node + 1];
    uint32_t c0 = (left <= 0)
                      ? sym_counts[-left]
                      : adapt_tree_node(tree, left, sym_counts, probs, count_sat, max_upd);
    uint32_t c1 = (right <= 0)
                      ? sym_counts[-right]
                      : adapt_tree_node(tree, right, sym_counts, probs, count_sat, max_upd);
    uint32_t p_idx = (uint32_t)(node >> 1);
    uint64_t sum = (uint64_t)c0 + (uint64_t)c1;

    probs[p_idx] = vp9_adapt_prob(probs[p_idx], c0, c1, count_sat, max_upd);
    return (sum > UINT32_MAX) ? UINT32_MAX : (uint32_t)sum;
}

static uint32_t rd_cnt(const uint8_t *base, size_t u32_idx)
{
    return read_le32(base + u32_idx * 4u);
}

XRING_VPU_API int xring_vpu_vp9_adapt_probs(struct xring_vpu_vp9_parser_state *st,
                                            const struct xring_vpu_vp9_frame *frame,
                                            const uint8_t *ctx_counter,
                                            size_t ctx_counter_len)
{
    /* Normative VP9 v0.6 Section 9.3 binary coding trees (negative = leaf symbol).
     * Verified against libvpudec vp9_intra_mode_tree @ 0x407b8: node 14=(-8,16), node 16=(-6,-7). */
    static const int8_t intra_mode_tree[18] = {
        -0, 2, -9, 4, -1, 6, 8, 12, -2, 10, -4, -5, -3, 14, -8, 16, -6, -7
    };
    static const int8_t part_tree[6] = { -0, 2, -1, 4, -2, -3 };
    static const int8_t interp_tree[4] = { -0, 2, -1, -2 };
    static const int8_t tx32_tree[6] = { -0, 2, -1, 4, -2, -3 };
    static const int8_t tx16_tree[4] = { -0, 2, -1, -2 };
    static const int8_t tx8_tree[2] = { -0, -1 };
    static const int8_t mv_joint_tree[6] = { -0, 2, -1, 4, -2, -3 };
    static const int8_t mv_class_tree[20] = {
        -0, 2, -1, 4, 6, 8, -2, -3, 10, 12, -4, -5, -6, 14, 16, 18, -7, -8, -9, -10
    };
    static const int8_t mv_fp_tree[6] = { -0, 2, -1, 4, -2, -3 };

    uint8_t *ctx;
    const uint8_t *src;
    uint8_t cidx;
    bool use_pre;
    uint8_t prev_valid;
    uint8_t prev_kf;
    uint32_t coef_max_upd;
    uint32_t tx, pl, rf, b, cx, i, j, c, k;
    size_t off;

    if (!st || !frame || !ctx_counter)
        return -EINVAL;
    if (ctx_counter_len < XRING_VPU_VP9_CTX_COUNTS_ACTIVE)
        return -EINVAL;
    if (frame->show_existing_frame || !frame->needs_backward_adapt)
        return 0;

    cidx = frame->frame_context_idx & 3u;
    ctx = st->frame_contexts[cidx];
    use_pre = (st->has_pre_frame_context != 0u && st->pre_frame_context_idx == cidx);
    prev_valid = use_pre ? st->pre_has_prev_frame : st->has_prev_frame;
    prev_kf = use_pre ? st->pre_prev_is_keyframe : st->prev_is_keyframe;

    /* VP9 v0.6 Sec 6.1.2 / 8.4 & libvpudec Vp9Adapt{Coef,Mode,ModeContext,Nmv}Probs:
     * Adapt ONLY fields actually adapted on this frame from pre_frame_context -> ctx,
     * preserving forward-updated probabilities in ctx for any non-adapted fields
     * (all mode/mv probs on intra; tx/interp_filter/single_ref/mv_hp when not adapted on inter). */
    src = use_pre ? st->pre_frame_context : ctx;
    if (use_pre)
        st->has_pre_frame_context = 0u;

    /* VP9 v0.6 Sec 8.4.3 & libvpudec Vp9AdaptCoefProbs (0x107e60..0x107e8c):
     * intra -> 112; inter after keyframe (or no prior frame) -> 128; other inter -> 112. */
    if (frame->is_keyframe || frame->intra_only)
        coef_max_upd = 112u;
    else if (!prev_valid || prev_kf)
        coef_max_upd = 128u;
    else
        coef_max_upd = 112u;

    /* Mode counts layout (u32 indices inside 13,264 B symbol_counts, #286/#291):
     *   0..41:    inter_mode[7][3][2]
     *   42..81:   y_mode[4][10]
     *   82..181:  uv_mode[10][10]
     *   182..245: partition[16][4]
     *   246..257: interp_filter[4][3]
     *   258..265: is_inter[4][2]
     *   266..275: comp_mode[5][2]
     *   276..295: single_ref[5][2][2]
     *   296..305: comp_ref[5][2]
     *   306..313: tx32[2][4]
     *   314..319: tx16[2][3]
     *   320..323: tx8[2][2]
     *   324..329: skip[3][2]
     *   330..435: mv (106 u32)
     *   436..2739: coef[4][2][2][6][6][4] (2,304 u32 = 0x2400 B)
     *   2740..3315: eob[4][2][2][6][6] (576 u32 = 0x0900 B) */
    if (!frame->is_keyframe && !frame->intra_only) {
        uint32_t tmp[11];
        uint8_t p9[9];

        /* inter_mode */
        off = 0u;
        for (i = 0u; i < 7u; i++) {
            for (j = 0u; j < 3u; j++) {
                ctx[0x000u + i * 4u + j] = vp9_adapt_prob(
                    src[0x000u + i * 4u + j],
                    rd_cnt(ctx_counter, off), rd_cnt(ctx_counter, off + 1u), 20u, 128u);
                off += 2u;
            }
        }
        /* y_mode */
        for (i = 0u; i < 4u; i++) {
            for (j = 0u; j < 10u; j++)
                tmp[j] = rd_cnt(ctx_counter, off++);
            memcpy(p9, &src[0x080u + i * 8u], 8u);
            p9[8] = src[0x07Cu + i];
            (void)adapt_tree_node(intra_mode_tree, 0, tmp, p9, 20u, 128u);
            memcpy(&ctx[0x080u + i * 8u], p9, 8u);
            ctx[0x07Cu + i] = p9[8];
        }
        /* uv_mode */
        for (i = 0u; i < 10u; i++) {
            for (j = 0u; j < 10u; j++)
                tmp[j] = rd_cnt(ctx_counter, off++);
            memcpy(p9, &src[0x020u + i * 8u], 8u);
            p9[8] = src[0x120u + i];
            (void)adapt_tree_node(intra_mode_tree, 0, tmp, p9, 20u, 128u);
            memcpy(&ctx[0x020u + i * 8u], p9, 8u);
            ctx[0x120u + i] = p9[8];
        }
        /* inter partition */
        for (i = 0u; i < 16u; i++) {
            for (j = 0u; j < 4u; j++)
                tmp[j] = rd_cnt(ctx_counter, off++);
            if (src != ctx)
                memcpy(&ctx[0x0E0u + i * 4u], &src[0x0E0u + i * 4u], 3u);
            (void)adapt_tree_node(part_tree, 0, tmp, &ctx[0x0E0u + i * 4u], 20u, 128u);
        }
        /* switchable interp_filter */
        if (frame->interp_filter_raw == XRING_VPU_VP9_HW_FILT_SWITCHABLE) {
            for (i = 0u; i < 4u; i++) {
                for (j = 0u; j < 3u; j++)
                    tmp[j] = rd_cnt(ctx_counter, off++);
                if (src != ctx)
                    memcpy(&ctx[0x12Au + i * 2u], &src[0x12Au + i * 2u], 2u);
                (void)adapt_tree_node(interp_tree, 0, tmp, &ctx[0x12Au + i * 2u], 20u, 128u);
            }
        } else {
            off += 12u;
        }
        /* is_inter */
        for (i = 0u; i < 4u; i++) {
            ctx[0x01Cu + i] = vp9_adapt_prob(
                src[0x01Cu + i], rd_cnt(ctx_counter, off),
                rd_cnt(ctx_counter, off + 1u), 20u, 128u);
            off += 2u;
        }
        /* comp_mode (unconditional per Vp9AdaptModeProbs 0x1084a0..0x1086f8 & Sec 8.4.4) */
        for (i = 0u; i < 5u; i++) {
            ctx[0x132u + i] = vp9_adapt_prob(
                src[0x132u + i], rd_cnt(ctx_counter, off),
                rd_cnt(ctx_counter, off + 1u), 20u, 128u);
            off += 2u;
        }
        /* single_ref */
        for (i = 0u; i < 10u; i++) {
            if (frame->comp_pred_mode != XRING_VPU_VP9_REF_MODE_COMPOUND) {
                ctx[0x180u + i] = vp9_adapt_prob(
                    src[0x180u + i], rd_cnt(ctx_counter, off),
                    rd_cnt(ctx_counter, off + 1u), 20u, 128u);
            }
            off += 2u;
        }
        /* comp_ref (unconditional per Vp9AdaptModeProbs 0x1086f8..0x108940 & Sec 8.4.4) */
        for (i = 0u; i < 5u; i++) {
            ctx[0x18Au + i] = vp9_adapt_prob(
                src[0x18Au + i], rd_cnt(ctx_counter, off),
                rd_cnt(ctx_counter, off + 1u), 20u, 128u);
            off += 2u;
        }
        /* tx32, tx16, tx8 */
        if (frame->tx_mode == XRING_VPU_VP9_TX_MODE_SELECT) {
            for (i = 0u; i < 2u; i++) {
                for (j = 0u; j < 4u; j++)
                    tmp[j] = rd_cnt(ctx_counter, off++);
                if (src != ctx)
                    memcpy(&ctx[0x076u + i * 3u], &src[0x076u + i * 3u], 3u);
                (void)adapt_tree_node(tx32_tree, 0, tmp, &ctx[0x076u + i * 3u], 20u, 128u);
            }
            for (i = 0u; i < 2u; i++) {
                for (j = 0u; j < 3u; j++)
                    tmp[j] = rd_cnt(ctx_counter, off++);
                if (src != ctx)
                    memcpy(&ctx[0x072u + i * 2u], &src[0x072u + i * 2u], 2u);
                (void)adapt_tree_node(tx16_tree, 0, tmp, &ctx[0x072u + i * 2u], 20u, 128u);
            }
            for (i = 0u; i < 2u; i++) {
                for (j = 0u; j < 2u; j++)
                    tmp[j] = rd_cnt(ctx_counter, off++);
                if (src != ctx)
                    ctx[0x070u + i] = src[0x070u + i];
                (void)adapt_tree_node(tx8_tree, 0, tmp, &ctx[0x070u + i], 20u, 128u);
            }
        } else {
            off += 18u;
        }
        /* skip */
        for (i = 0u; i < 3u; i++) {
            ctx[0x137u + i] = vp9_adapt_prob(
                src[0x137u + i], rd_cnt(ctx_counter, off),
                rd_cnt(ctx_counter, off + 1u), 20u, 128u);
            off += 2u;
        }
        /* MV counts (start at u32 index 330). */
        {
            uint8_t *mv_joint      = &ctx[0x13Bu + 0u];
            uint8_t *mv_sign       = &ctx[0x13Bu + 3u];
            uint8_t *mv_class0_bit = &ctx[0x13Bu + 5u];
            uint8_t *mv_fr         = &ctx[0x13Bu + 7u];
            uint8_t *mv_class0_hp  = &ctx[0x13Bu + 13u];
            uint8_t *mv_hp         = &ctx[0x13Bu + 15u];
            uint8_t *mv_classes    = &ctx[0x13Bu + 17u];
            uint8_t *mv_class0_fr  = &ctx[0x13Bu + 37u];
            uint8_t *mv_bits       = &ctx[0x13Bu + 49u];
            const uint8_t *src_mv_joint      = &src[0x13Bu + 0u];
            const uint8_t *src_mv_sign       = &src[0x13Bu + 3u];
            const uint8_t *src_mv_class0_bit = &src[0x13Bu + 5u];
            const uint8_t *src_mv_fr         = &src[0x13Bu + 7u];
            const uint8_t *src_mv_class0_hp  = &src[0x13Bu + 13u];
            const uint8_t *src_mv_hp         = &src[0x13Bu + 15u];
            const uint8_t *src_mv_classes    = &src[0x13Bu + 17u];
            const uint8_t *src_mv_class0_fr  = &src[0x13Bu + 37u];
            const uint8_t *src_mv_bits       = &src[0x13Bu + 49u];

            for (j = 0u; j < 4u; j++)
                tmp[j] = rd_cnt(ctx_counter, off++);
            if (src != ctx)
                memcpy(mv_joint, src_mv_joint, 3u);
            (void)adapt_tree_node(mv_joint_tree, 0, tmp, mv_joint, 20u, 128u);
            for (c = 0u; c < 2u; c++) {
                mv_sign[c] = vp9_adapt_prob(src_mv_sign[c], rd_cnt(ctx_counter, off),
                                            rd_cnt(ctx_counter, off + 1u), 20u, 128u);
                off += 2u;
            }
            for (c = 0u; c < 2u; c++) {
                for (j = 0u; j < 11u; j++)
                    tmp[j] = rd_cnt(ctx_counter, off++);
                if (src != ctx)
                    memcpy(&mv_classes[c * 10u], &src_mv_classes[c * 10u], 10u);
                (void)adapt_tree_node(mv_class_tree, 0, tmp, &mv_classes[c * 10u], 20u, 128u);
            }
            for (c = 0u; c < 2u; c++) {
                mv_class0_bit[c] = vp9_adapt_prob(src_mv_class0_bit[c], rd_cnt(ctx_counter, off),
                                                  rd_cnt(ctx_counter, off + 1u), 20u, 128u);
                off += 2u;
            }
            for (c = 0u; c < 2u; c++) {
                for (j = 0u; j < 10u; j++) {
                    mv_bits[c * 10u + j] = vp9_adapt_prob(
                        src_mv_bits[c * 10u + j], rd_cnt(ctx_counter, off),
                        rd_cnt(ctx_counter, off + 1u), 20u, 128u);
                    off += 2u;
                }
            }
            for (c = 0u; c < 2u; c++) {
                for (k = 0u; k < 2u; k++) {
                    for (j = 0u; j < 4u; j++)
                        tmp[j] = rd_cnt(ctx_counter, off++);
                    if (src != ctx)
                        memcpy(&mv_class0_fr[(c * 2u + k) * 3u],
                               &src_mv_class0_fr[(c * 2u + k) * 3u], 3u);
                    (void)adapt_tree_node(mv_fp_tree, 0, tmp,
                                          &mv_class0_fr[(c * 2u + k) * 3u], 20u, 128u);
                }
            }
            for (c = 0u; c < 2u; c++) {
                for (j = 0u; j < 4u; j++)
                    tmp[j] = rd_cnt(ctx_counter, off++);
                if (src != ctx)
                    memcpy(&mv_fr[c * 3u], &src_mv_fr[c * 3u], 3u);
                (void)adapt_tree_node(mv_fp_tree, 0, tmp, &mv_fr[c * 3u], 20u, 128u);
            }
            for (c = 0u; c < 2u; c++) {
                if (frame->allow_high_precision_mv) {
                    mv_class0_hp[c] = vp9_adapt_prob(src_mv_class0_hp[c], rd_cnt(ctx_counter, off),
                                                     rd_cnt(ctx_counter, off + 1u), 20u, 128u);
                }
                off += 2u;
            }
            for (c = 0u; c < 2u; c++) {
                if (frame->allow_high_precision_mv) {
                    mv_hp[c] = vp9_adapt_prob(src_mv_hp[c], rd_cnt(ctx_counter, off),
                                              rd_cnt(ctx_counter, off + 1u), 20u, 128u);
                }
                off += 2u;
            }
        }
    }

    /* Coefficient token counts (both intra and inter frames, Vp9AdaptCoefProbs 0x107e54). */
    for (tx = 0u; tx < 4u; tx++) {
        for (pl = 0u; pl < 2u; pl++) {
            for (rf = 0u; rf < 2u; rf++) {
                for (b = 0u; b < 6u; b++) {
                    uint32_t max_cx = (b == 0u) ? 3u : 6u;
                    for (cx = 0u; cx < max_cx; cx++) {
                        uint32_t lin = (((tx * 2u + pl) * 2u + rf) * 6u + b) * 6u + cx;
                        size_t c_base = 436u + (size_t)lin * 4u;
                        size_t e_idx = 2740u + (size_t)lin;
                        uint32_t c0 = rd_cnt(ctx_counter, c_base + 0u); /* ZERO */
                        uint32_t c1 = rd_cnt(ctx_counter, c_base + 1u); /* ONE */
                        uint32_t c2 = rd_cnt(ctx_counter, c_base + 2u); /* TWO+ */
                        uint32_t c_eob = rd_cnt(ctx_counter, c_base + 3u); /* EOB */
                        uint32_t eob_branch = rd_cnt(ctx_counter, e_idx);
                        uint32_t non_eob = (eob_branch >= c_eob) ? (eob_branch - c_eob) : 0u;
                        uint64_t nz_sum = (uint64_t)c1 + (uint64_t)c2;
                        uint32_t nz = (nz_sum > UINT32_MAX) ? UINT32_MAX : (uint32_t)nz_sum;
                        uint8_t *p = &ctx[0x1A0u + lin * 4u];
                        const uint8_t *sp = &src[0x1A0u + lin * 4u];

                        p[0] = vp9_adapt_prob(sp[0], c_eob, non_eob, 24u, coef_max_upd);
                        p[1] = vp9_adapt_prob(sp[1], c0, nz, 24u, coef_max_upd);
                        p[2] = vp9_adapt_prob(sp[2], c1, c2, 24u, coef_max_upd);
                        p[3] = 0u;
                    }
                }
            }
        }
    }
    return 0;
}

/* =========================================================================
 * Stream inspection (IVF or raw VP9 packet / superframe)
 * ========================================================================= */

XRING_VPU_API int xring_vpu_vp9_inspect_stream(const uint8_t *data,
                                               size_t len,
                                               struct xring_vpu_vp9_stream_inspect *out)
{
    struct xring_vpu_vp9_parser_state *st;
    struct xring_vpu_vp9_frame *fr;
    size_t cursor = 0u;
    bool is_ivf;
    uint32_t first_w = 0u, first_h = 0u;
    uint8_t first_bd = 0u;
    int first_err = 0;

    if (out)
        memset(out, 0, sizeof(*out));
    if (!data || !out)
        return -EINVAL;
    if (len == 0u || len > XRING_VPU_VP9_MAX_STREAM_BYTES) {
        out->reject_errno = -EBADMSG;
        return -EBADMSG;
    }

    st = (struct xring_vpu_vp9_parser_state *)calloc(1u, sizeof(*st));
    fr = (struct xring_vpu_vp9_frame *)calloc(1u, sizeof(*fr));
    if (!st || !fr) {
        free(st);
        free(fr);
        out->reject_errno = -ENOMEM;
        return -ENOMEM;
    }
    xring_vpu_vp9_parser_state_init(st);

    is_ivf = looks_like_ivf(data, len);
    if (is_ivf) {
        int rc = xring_vpu_vp9_parse_ivf_header(data, len, &out->ivf);
        out->container = XRING_VPU_VP9_CONTAINER_IVF;
        if (rc != 0) {
            out->reject_errno = rc;
            free(st);
            free(fr);
            return rc;
        }
        cursor = out->ivf.header_len;
    } else {
        out->container = XRING_VPU_VP9_CONTAINER_RAW;
    }

    for (;;) {
        struct xring_vpu_vp9_ivf_frame_span ivf_sp;
        struct xring_vpu_vp9_subframe_span subs[XRING_VPU_VP9_MAX_SUPERFRAME_FRAMES];
        size_t sub_cnt = 0u;
        bool was_sf = false;
        size_t s;
        int rc;

        if (is_ivf) {
            rc = xring_vpu_vp9_next_ivf_frame(data, len, &cursor, &ivf_sp);
            if (rc == 0)
                break;
            if (rc < 0) {
                first_err = rc;
                break;
            }
        } else {
            if (out->packet_count > 0u)
                break;
            ivf_sp.offset = 0u;
            ivf_sp.size = (uint32_t)len;
            ivf_sp.pts = 0u;
        }

        if (out->packet_count >= XRING_VPU_VP9_MAX_STREAM_FRAMES) {
            first_err = -ENOTSUP;
            break;
        }

        rc = xring_vpu_vp9_unpack_superframe(data + ivf_sp.offset, ivf_sp.size,
                                             subs, XRING_VPU_VP9_MAX_SUPERFRAME_FRAMES,
                                             &sub_cnt, &was_sf);
        if (rc != 0) {
            first_err = rc;
            break;
        }
        if (was_sf)
            out->superframe_count++;

        for (s = 0u; s < sub_cnt; s++) {
            struct xring_vpu_vp9_inspect_entry ent;
            memset(&ent, 0, sizeof(ent));
            ent.packet_index = out->packet_count;
            ent.subframe_index = (uint32_t)s;
            ent.byte_offset = ivf_sp.offset + subs[s].offset;
            ent.byte_size = (uint32_t)subs[s].size;
            ent.pts = ivf_sp.pts;

            rc = xring_vpu_vp9_parse_frame(data + ent.byte_offset, subs[s].size, st, fr);
            ent.frame_errno = rc;
            ent.profile = fr->profile;
            ent.bit_depth = fr->bit_depth;
            ent.subsampling_x = fr->subsampling_x;
            ent.subsampling_y = fr->subsampling_y;
            ent.is_keyframe = fr->is_keyframe;
            ent.intra_only = fr->intra_only;
            ent.show_existing_frame = fr->show_existing_frame;
            ent.show_frame = fr->show_frame;
            ent.error_resilient_mode = fr->error_resilient_mode;
            ent.frame_parallel_decoding_mode = fr->frame_parallel_decoding_mode;
            ent.frame_context_idx = fr->frame_context_idx;
            ent.refresh_frame_flags = fr->refresh_frame_flags;
            memcpy(ent.ref_frame_idx, fr->ref_frame_idx, sizeof(ent.ref_frame_idx));
            ent.tx_mode = fr->tx_mode;
            ent.base_q_idx = fr->quant.base_q_idx;
            ent.lf_level = fr->lf.level;
            ent.lf_sharpness = fr->lf.sharpness;
            ent.seg_enabled = fr->seg.enabled;
            ent.lossless = fr->quant.lossless;
            ent.width = fr->display_width;
            ent.height = fr->display_height;
            ent.tile_cols = fr->tile_cols;
            ent.tile_rows = fr->tile_rows;
            ent.header_bytes = fr->header_bytes;
            ent.tile_data_bytes = fr->tile_data_bytes;
            ent.bool_updates_applied = fr->bool_updates_applied;

            if (out->recorded < XRING_VPU_VP9_INSPECT_MAX_FRAMES)
                out->entries[out->recorded++] = ent;
            out->subframe_count++;

            if (rc != 0) {
                if (first_err == 0)
                    first_err = rc;
                break;
            }
            if ((fr->display_width & 1u) != 0u || (fr->display_height & 1u) != 0u) {
                if (first_err == 0)
                    first_err = -ENOTSUP;
                break;
            }
            if (fr->show_existing_frame) {
                out->show_existing_count++;
                out->shown_frame_count++;
            } else {
                if (fr->is_keyframe)
                    out->keyframe_count++;
                else if (fr->intra_only)
                    out->intra_only_count++;
                else
                    out->inter_frame_count++;
                if (fr->show_frame)
                    out->shown_frame_count++;
                if (fr->tile_cols > out->max_tile_cols)
                    out->max_tile_cols = fr->tile_cols;
                if (fr->tile_rows > out->max_tile_rows)
                    out->max_tile_rows = fr->tile_rows;
                if (first_w == 0u) {
                    first_w = fr->display_width;
                    first_h = fr->display_height;
                    first_bd = fr->bit_depth;
                } else {
                    if (fr->display_width != first_w || fr->display_height != first_h)
                        out->has_resolution_change = true;
                    if (fr->bit_depth != first_bd && first_err == 0)
                        first_err = -ENOTSUP;
                }
                (void)xring_vpu_vp9_state_commit(st, fr);
            }
        }
        out->packet_count++;
        if (first_err != 0)
            break;
    }

    free(st);
    free(fr);

    if (first_err == 0 && out->subframe_count == 0u)
        first_err = -EBADMSG;

    out->reject_errno = first_err;
    out->stream_supported = (first_err == 0 && out->subframe_count > 0u);
    out->single_frame_supported = (out->stream_supported &&
                                   out->subframe_count == 1u &&
                                   out->shown_frame_count == 1u &&
                                   (out->keyframe_count == 1u || out->intra_only_count == 1u));
    return first_err;
}

/* =========================================================================
 * Output format, buffer layout, tile_info (0x103 16B), and misc_linear
 * ========================================================================= */

XRING_VPU_API int xring_vpu_vp9_resolve_out_fmt(uint8_t bit_depth,
                                                enum xring_vpu_vp9_out_fmt req_fmt,
                                                enum xring_vpu_vp9_out_fmt *out_fmt,
                                                bool *out_cut_8bits)
{
    if (out_fmt)
        *out_fmt = XRING_VPU_VP9_OUT_NV12;
    if (out_cut_8bits)
        *out_cut_8bits = false;
    if (!out_fmt || !out_cut_8bits)
        return -EINVAL;
    if (bit_depth != 8u && bit_depth != 10u)
        return -ENOTSUP;

    switch (req_fmt) {
    case XRING_VPU_VP9_OUT_AUTO:
        if (bit_depth == 8u) {
            *out_fmt = XRING_VPU_VP9_OUT_NV12;
            *out_cut_8bits = false;
        } else {
            *out_fmt = XRING_VPU_VP9_OUT_P010;
            *out_cut_8bits = false;
        }
        return 0;
    case XRING_VPU_VP9_OUT_NV12:
        *out_fmt = XRING_VPU_VP9_OUT_NV12;
        *out_cut_8bits = (bit_depth == 10u);
        return 0;
    case XRING_VPU_VP9_OUT_P010:
        if (bit_depth != 10u)
            return -ENOTSUP;
        *out_fmt = XRING_VPU_VP9_OUT_P010;
        *out_cut_8bits = false;
        return 0;
    default:
        return -EINVAL;
    }
}

XRING_VPU_API int xring_vpu_vp9_calc_buf_layout(const struct xring_vpu_vp9_frame *frame,
                                                enum xring_vpu_vp9_out_fmt req_fmt,
                                                uint32_t pp0_stride_align,
                                                struct xring_vpu_vp9_buf_layout *out)
{
    struct xring_vpu_vp9_buf_layout lay;
    enum xring_vpu_vp9_out_fmt eff_fmt = XRING_VPU_VP9_OUT_NV12;
    bool cut8 = false;
    uint32_t align = (pp0_stride_align == 0u) ? 16u : pp0_stride_align;
    uint32_t disp_w, disp_h, coded_w, coded_h, sb_cols, sb_rows, h_sb64, tc;
    size_t rstr, ry, rc_b, dmv_core, dmv_tot, seg_slot, seg_tot;
    size_t tf_b = 0u, fc_b = 0u, bpp, row_raw, pstr, py, pc, pk_y, pk_c;
    size_t sb_cnt;
    int rc;

    if (out)
        memset(out, 0, sizeof(*out));
    if (!frame || !out)
        return -EINVAL;
    if (frame->profile != 0u && frame->profile != 2u)
        return -ENOTSUP;
    if ((frame->profile == 0u && frame->bit_depth != 8u) ||
        (frame->profile == 2u && frame->bit_depth != 10u))
        return -ENOTSUP;
    if (frame->subsampling_x != 1u || frame->subsampling_y != 1u)
        return -ENOTSUP;
    if (align < 16u || align > 2048u || (align & (align - 1u)) != 0u)
        return -EINVAL;

    disp_w = frame->display_width;
    disp_h = frame->display_height;
    if (disp_w < XRING_VPU_VP9_MIN_DIM || disp_w > XRING_VPU_VP9_MAX_DIM ||
        disp_h < XRING_VPU_VP9_MIN_DIM || disp_h > XRING_VPU_VP9_MAX_DIM)
        return -ENOTSUP;
    if ((disp_w & 1u) != 0u || (disp_h & 1u) != 0u)
        return -ENOTSUP;
    if (frame->log2_tile_cols > XRING_VPU_VP9_MAX_LOG2_TILE_COLS ||
        frame->log2_tile_rows > XRING_VPU_VP9_MAX_LOG2_TILE_ROWS)
        return -EINVAL;

    rc = xring_vpu_vp9_resolve_out_fmt(frame->bit_depth, req_fmt, &eff_fmt, &cut8);
    if (rc != 0)
        return rc;

    coded_w = (disp_w + 7u) & ~7u;
    coded_h = (disp_h + 7u) & ~7u;
    sb_cols = (disp_w + 63u) >> 6;
    sb_rows = (disp_h + 63u) >> 6;
    h_sb64 = sb_rows << 6;
    tc = 1u << frame->log2_tile_cols;

    rstr = (size_t)calc_vp9_recon_stride(disp_w, frame->bit_depth);
    if (rstr == 0u || rstr > 0xFFFFu)
        return -EOVERFLOW;

    memset(&lay, 0, sizeof(lay));
    lay.out_fmt = eff_fmt;
    lay.cut_8bits = cut8;
    lay.display_width = disp_w;
    lay.display_height = disp_h;
    lay.coded_width = coded_w;
    lay.coded_height = coded_h;
    lay.sb_cols = sb_cols;
    lay.sb_rows = sb_rows;
    lay.recon_stride_bytes = (uint32_t)rstr;

    /* 4x4 tiled internal recon Y & C (Vp9GetRefFrmSize 0xf69a0..0xf69b8, align 128B). */
    if (!mul_size_checked(rstr, (size_t)(coded_h >> 2), &ry) ||
        !align_up_size(ry, XRING_VPU_VP9_RECON_ALIGN_BYTES, &lay.recon_y_bytes) ||
        !align_up_size(lay.recon_y_bytes, 4096u, &lay.recon_y_alloc_bytes) ||
        !mul_size_checked(rstr, (size_t)(coded_h >> 3), &rc_b) ||
        !align_up_size(rc_b, XRING_VPU_VP9_RECON_ALIGN_BYTES, &lay.recon_c_bytes) ||
        !align_up_size(lay.recon_c_bytes, 4096u, &lay.recon_c_alloc_bytes))
        return -EOVERFLOW;

    /* DIRMV = align_up(sb_cols*sb_rows*1024, 128) + align_up(32, 128). */
    if (!mul_size_checked((size_t)sb_cols, (size_t)sb_rows, &sb_cnt) ||
        !mul_size_checked(sb_cnt, XRING_VPU_VP9_DMV_BYTES_PER_SB, &dmv_core) ||
        !align_up_size(dmv_core, XRING_VPU_VP9_RECON_ALIGN_BYTES, &dmv_core) ||
        !add_size_checked(dmv_core, XRING_VPU_VP9_RECON_ALIGN_BYTES, &dmv_tot) ||
        !align_up_size(dmv_tot, 4096u, &lay.dmv_alloc_bytes))
        return -EOVERFLOW;
    lay.dmv_bytes = dmv_tot;

    lay.misc_linear_bytes = XRING_VPU_VP9_MISC_LINEAR_BYTES;
    lay.misc_linear_alloc_bytes = 16384u;
    lay.ctx_counter_bytes = XRING_VPU_VP9_CTX_COUNTER_BYTES;
    lay.ctx_counter_alloc_bytes = 16384u;

    /* Double-buffered segment map: 2 * (sb_cols * sb_rows * 32). */
    if (!mul_size_checked(sb_cnt, XRING_VPU_VP9_SEG_MAP_BYTES_PER_SB, &seg_slot) ||
        !mul_size_checked(seg_slot, 2u, &seg_tot) ||
        !align_up_size(seg_tot, 4096u, &lay.seg_map_alloc_bytes))
        return -EOVERFLOW;
    lay.seg_map_slot_bytes = seg_slot;
    lay.seg_map_total_bytes = seg_tot;
    lay.multicore_sync_bytes = XRING_VPU_VP9_MULTICORE_SYNC_BYTES;

    /* Tile edge & filter control (Vp9AsicAllocateFilterBlockMem 0xf5678..0xf5a24). */
    if (tc > 1u) {
        size_t col_unit = 0u;
        if (!mul_size_checked((size_t)h_sb64, (size_t)(tc - 1u), &col_unit) ||
            !mul_size_checked(col_unit, 20u, &tf_b) ||
            !mul_size_checked(col_unit, 32u, &fc_b))
            return -EOVERFLOW;
        lay.tile_filter_bytes = tf_b;
        lay.tile_edge_rfc_off = tf_b;
        if (!add_size_checked(tf_b, 4096u, &lay.tile_edge_alloc_bytes) ||
            !align_up_size(lay.tile_edge_alloc_bytes, 4096u, &lay.tile_edge_alloc_bytes) ||
            !align_up_size(fc_b, 4096u, &lay.filter_ctrl_alloc_bytes))
            return -EOVERFLOW;
        lay.filter_ctrl_bytes = fc_b;
    } else {
        lay.tile_filter_bytes = 0u;
        lay.tile_edge_rfc_off = 4096u;
        lay.tile_edge_alloc_bytes = 8192u; /* 4K for 178/179 + 4K guard for 271..274 */
        lay.filter_ctrl_bytes = 0u;
        lay.filter_ctrl_alloc_bytes = 4096u;
    }
    lay.pp0_lanczos_alloc_bytes = 4096u;

    /* Multi-tile PP reorder & scale column buffers (PPSetLancozsScaleRegs 0x6dd68..0x6df14). */
    if (tc > 1u) {
        size_t h16 = (size_t)((disp_h + 15u) & ~15u);
        size_t reord = 0u;
        if (!mul_size_checked(h16, (size_t)frame->bit_depth, &reord) ||
            !mul_size_checked(reord, 36u, &reord) ||
            !mul_size_checked(reord, (size_t)tc, &lay.pp_tile_reorder_bytes) ||
            !align_up_size(lay.pp_tile_reorder_bytes, 4096u, &lay.pp_tile_reorder_alloc_bytes) ||
            !mul_size_checked((size_t)XRING_VPU_VP9_PP0_SCALE_COLBUF_PER_COL,
                              (size_t)tc, &lay.pp0_scale_colbuf_alloc_bytes) ||
            !mul_size_checked((size_t)XRING_VPU_VP9_PP0_SCALE_OUT_COLBUF_PER_COL,
                              (size_t)tc, &lay.pp0_scale_out_colbuf_alloc_bytes))
            return -EOVERFLOW;
    }

    /* PP0 linear output (NV12 bpp=1, P010 bpp=2). */
    bpp = (eff_fmt == XRING_VPU_VP9_OUT_P010) ? 2u : 1u;
    if (!mul_size_checked((size_t)disp_w, bpp, &row_raw) ||
        !align_up_size(row_raw, (size_t)align, &pstr) ||
        pstr > 0xFFFFu ||
        !mul_size_checked(pstr, (size_t)disp_h, &py) ||
        !mul_size_checked(pstr, (size_t)(disp_h >> 1), &pc) ||
        !align_up_size(py, 4096u, &lay.pp0_y_alloc_bytes) ||
        !align_up_size(pc, 4096u, &lay.pp0_c_alloc_bytes) ||
        !mul_size_checked(row_raw, (size_t)disp_h, &pk_y) ||
        !mul_size_checked(row_raw, (size_t)(disp_h >> 1), &pk_c) ||
        !add_size_checked(pk_y, pk_c, &lay.pp0_packed_bytes))
        return -EOVERFLOW;

    lay.pp0_ystride = (uint32_t)pstr;
    lay.pp0_cstride = (uint32_t)pstr;
    lay.pp0_y_bytes = py;
    lay.pp0_c_bytes = pc;

    *out = lay;
    return 0;
}

XRING_VPU_API int xring_vpu_vp9_fill_tile_info(const struct xring_vpu_vp9_frame *frame,
                                               size_t strm_buf_cap,
                                               uint8_t *dst,
                                               size_t dst_len)
{
    uint32_t i;

    if (!frame || !dst)
        return -EINVAL;
    if (dst_len < XRING_VPU_VP9_TILE_INFO_BYTES)
        return -ENOSPC;
    if (frame->show_existing_frame || frame->num_tile_entries == 0u ||
        frame->num_tile_entries > XRING_VPU_VP9_MAX_TILES)
        return -EINVAL;
    if ((size_t)frame->num_tile_entries * XRING_VPU_VP9_TILE_ENTRY_BYTES > dst_len)
        return -ENOSPC;
    if (strm_buf_cap == 0u || strm_buf_cap > UINT32_MAX)
        return -EINVAL;

    memset(dst, 0, XRING_VPU_VP9_TILE_INFO_BYTES);

    /* XRING O1 VC9000D swreg[0] = 0x90011033 -> (id >> 4) & 0xfff = 0x103 > 0x102:
     * MUST write 16-byte LE entries {u32(w_sb), u32(h_sb), u32(start_off), u32(end_off)}.
     * Offsets are relative to tile payload base (uncomp_hdr + comp_hdr), with ZERO
     * 16B alignment back-up bytes added (unlike swreg[6]). */
    for (i = 0u; i < frame->num_tile_entries; i++) {
        const struct xring_vpu_vp9_tile_entry *te = &frame->tiles[i];
        uint32_t s_off = te->start_off;
        uint32_t e_off = te->end_off;
        uint8_t *p = dst + (size_t)i * XRING_VPU_VP9_TILE_ENTRY_BYTES;

        if (te->tile_w_sb == 0u || te->tile_h_sb == 0u || e_off <= s_off)
            return -EINVAL;
        if ((size_t)e_off > strm_buf_cap)
            e_off = (uint32_t)strm_buf_cap;
        if (e_off <= s_off)
            return -EINVAL;
        write_le32(p + 0u, (uint32_t)te->tile_w_sb);
        write_le32(p + 4u, (uint32_t)te->tile_h_sb);
        write_le32(p + 8u, s_off);
        write_le32(p + 12u, e_off);
    }
    return 0;
}

XRING_VPU_API int xring_vpu_vp9_fill_misc_linear(const struct xring_vpu_vp9_frame *frame,
                                                 size_t strm_buf_cap,
                                                 uint8_t *dst,
                                                 size_t dst_len)
{
    int rc;

    if (!frame || !dst)
        return -EINVAL;
    if (dst_len < XRING_VPU_VP9_MISC_LINEAR_BYTES)
        return -ENOSPC;
    rc = xring_vpu_vp9_fill_tile_info(frame, strm_buf_cap,
                                      dst + XRING_VPU_VP9_TILE_INFO_OFF,
                                      dst_len - XRING_VPU_VP9_TILE_INFO_OFF);
    if (rc != 0) {
        memset(dst, 0, XRING_VPU_VP9_MISC_LINEAR_BYTES);
        return rc;
    }
    memcpy(dst + XRING_VPU_VP9_PROB_TBL_OFF, frame->prob_tbl, XRING_VPU_VP9_PROB_TBL_BYTES);
    return 0;
}

/* =========================================================================
 * VC9000D VP9 (DEC_MODE=13, 0x90011033) 768-register & 820-word VCMD builder
 * ========================================================================= */

static bool iova_equal_or_disjoint(uint64_t a, size_t alen, uint64_t b, size_t blen)
{
    if (a == b && alen == blen)
        return true;
    return !iova_ranges_overlap(a, alen, b, blen);
}

XRING_VPU_API int xring_vpu_vp9_build_frame_regs(const struct xring_vpu_vp9_frame *frame,
                                                 const struct xring_vpu_vp9_hw_bufs *bufs,
                                                 struct xring_vpu_vp9_reg_image *out_regs)
{
    static const uint16_t seg_swreg_idx[XRING_VPU_VP9_SEG_COUNT] = {
        14u, 15u, 16u, 17u, 18u, 19u, 31u, 32u
    };
    struct xring_vpu_vp9_reg_image img;
    struct xring_vpu_vp9_buf_layout lay;
    bool is_intra_only;
    uint64_t raw_tile_iova;
    uint64_t aligned_iova;
    uint64_t aligned_off;
    uint32_t lead_bytes;
    uint32_t start_bit;
    uint32_t strm_eff_len;
    size_t strm_rem_buf;
    uint64_t seg_read_iova;
    uint64_t seg_write_iova;
    uint64_t tile_rfc_iova = 0u;
    size_t bpp, min_row, need_pp0_y, need_pp0_c;
    uint32_t seg_id;
    uint32_t i, j;
    int rc;

    if (out_regs)
        memset(out_regs, 0, sizeof(*out_regs));
    if (!frame || !bufs || !out_regs)
        return -EINVAL;
    if (frame->show_existing_frame)
        return -EINVAL;

    rc = xring_vpu_vp9_calc_buf_layout(frame, bufs->out_fmt, 16u, &lay);
    if (rc != 0)
        return rc;

    if (frame->tx_mode > XRING_VPU_VP9_TX_MODE_SELECT ||
        frame->interp_filter_raw > XRING_VPU_VP9_HW_FILT_SWITCHABLE ||
        frame->comp_pred_mode > XRING_VPU_VP9_REF_MODE_SELECT ||
        frame->comp_fixed_ref > XRING_VPU_VP9_REF_ALTREF ||
        frame->comp_var_ref[0] > XRING_VPU_VP9_REF_ALTREF ||
        frame->comp_var_ref[1] > XRING_VPU_VP9_REF_ALTREF ||
        frame->lf.level > 63u || frame->lf.sharpness > 7u ||
        frame->quant.delta_q_y_dc < -15 || frame->quant.delta_q_y_dc > 15 ||
        frame->quant.delta_q_uv_dc < -15 || frame->quant.delta_q_uv_dc > 15 ||
        frame->quant.delta_q_uv_ac < -15 || frame->quant.delta_q_uv_ac > 15 ||
        frame->active_seg_map > 1u ||
        frame->tile_cols != (1u << frame->log2_tile_cols) ||
        frame->tile_rows != (1u << frame->log2_tile_rows) ||
        frame->hw_tile_rows == 0u || frame->hw_tile_rows > frame->tile_rows ||
        frame->num_tile_entries == 0u || frame->num_tile_entries > XRING_VPU_VP9_MAX_TILES ||
        frame->tile_data_bytes == 0u || frame->header_bytes == 0u ||
        frame->frame_bytes < frame->header_bytes ||
        frame->frame_bytes - frame->header_bytes != frame->tile_data_bytes)
        return -EINVAL;

    for (i = 0u; i < 4u; i++) {
        if (frame->lf.ref_deltas[i] < -63 || frame->lf.ref_deltas[i] > 63)
            return -EINVAL;
    }
    for (i = 0u; i < 2u; i++) {
        if (frame->lf.mode_deltas[i] < -63 || frame->lf.mode_deltas[i] > 63)
            return -EINVAL;
    }

    is_intra_only = (frame->is_keyframe != 0u || frame->intra_only != 0u);

    /* Validate stream buffer & 16-byte downward alignment (Vp9AsicStrmPosUpdate 0xf9fc0). */
    if (bufs->stream_buf_size == 0u || bufs->stream_buf_size > UINT32_MAX ||
        xring_vpu_addr64_validate(bufs->stream_buf_iova, bufs->stream_buf_size, 16u, false) != 0)
        return -EINVAL;
    if (bufs->stream_frame_off > (uint64_t)bufs->stream_buf_size ||
        (uint64_t)frame->frame_bytes > (uint64_t)bufs->stream_buf_size - bufs->stream_frame_off)
        return -EINVAL;
    raw_tile_iova = bufs->stream_buf_iova + bufs->stream_frame_off + (uint64_t)frame->header_bytes;
    aligned_iova = raw_tile_iova & ~UINT64_C(0xF);
    if (aligned_iova < bufs->stream_buf_iova)
        return -EINVAL;
    aligned_off = aligned_iova - bufs->stream_buf_iova;
    lead_bytes = (uint32_t)(raw_tile_iova & UINT64_C(0xF));
    start_bit = lead_bytes * 8u;
    if (!add_u32_checked(frame->tile_data_bytes, lead_bytes, &strm_eff_len))
        return -EOVERFLOW;
    strm_rem_buf = bufs->stream_buf_size - (size_t)aligned_off;
    if ((size_t)strm_eff_len > strm_rem_buf || strm_rem_buf > UINT32_MAX)
        return -EINVAL;

    /* Validate all required 64-bit DMA-BUF IOVAs. */
    if (bufs->recon_y_bytes < lay.recon_y_bytes ||
        bufs->recon_c_bytes < lay.recon_c_bytes ||
        xring_vpu_addr64_validate(bufs->recon_y_iova, bufs->recon_y_bytes, 128u, false) != 0 ||
        xring_vpu_addr64_validate(bufs->recon_c_iova, bufs->recon_c_bytes, 128u, false) != 0 ||
        bufs->dmv_bytes < lay.dmv_bytes ||
        xring_vpu_addr64_validate(bufs->dmv_iova, bufs->dmv_bytes, 128u, false) != 0 ||
        bufs->misc_total_bytes < XRING_VPU_VP9_MISC_LINEAR_BYTES ||
        xring_vpu_addr64_validate(bufs->misc_prob_iova, XRING_VPU_VP9_PROB_TBL_BYTES, 16u, false) != 0 ||
        xring_vpu_addr64_validate(bufs->misc_tile_iova, XRING_VPU_VP9_TILE_INFO_BYTES, 16u, false) != 0 ||
        bufs->ctx_counter_bytes < XRING_VPU_VP9_CTX_COUNTER_BYTES ||
        xring_vpu_addr64_validate(bufs->ctx_counter_iova, bufs->ctx_counter_bytes, 64u, false) != 0 ||
        bufs->seg_map_slot_bytes < lay.seg_map_slot_bytes ||
        bufs->seg_map_total_bytes < lay.seg_map_total_bytes ||
        bufs->seg_map_slot_bytes > bufs->seg_map_total_bytes / 2u ||
        xring_vpu_addr64_validate(bufs->seg_map_iova, bufs->seg_map_total_bytes, 64u, false) != 0 ||
        bufs->multicore_sync_bytes < XRING_VPU_VP9_MULTICORE_SYNC_BYTES ||
        xring_vpu_addr64_validate(bufs->multicore_sync_iova, bufs->multicore_sync_bytes, 64u, false) != 0 ||
        bufs->pp0_lanczos_bytes < XRING_VPU_VP9_PP0_LANCZOS_MIN_BYTES ||
        xring_vpu_addr64_validate(bufs->pp0_lanczos_iova, bufs->pp0_lanczos_bytes, 64u, false) != 0)
        return -EINVAL;

    if (frame->log2_tile_cols > 0u || !bufs->zero_single_tile_aux_regs) {
        size_t need_te = (frame->log2_tile_cols > 0u) ? (lay.tile_filter_bytes + 64u) : 8192u;
        size_t need_fc = (frame->log2_tile_cols > 0u) ? lay.filter_ctrl_bytes : 4096u;
        if (bufs->tile_edge_bytes < need_te ||
            bufs->filter_ctrl_bytes < need_fc ||
            xring_vpu_addr64_validate(bufs->tile_edge_iova, bufs->tile_edge_bytes, 16u, false) != 0 ||
            xring_vpu_addr64_validate(bufs->filter_ctrl_iova, bufs->filter_ctrl_bytes, 16u, false) != 0)
            return -EINVAL;
        tile_rfc_iova = bufs->tile_edge_iova + (uint64_t)lay.tile_edge_rfc_off;
    } else {
        if (bufs->tile_edge_iova != 0u || bufs->filter_ctrl_iova != 0u)
            return -EINVAL;
    }

    if (frame->tile_cols > 1u) {
        if (bufs->pp_tile_reorder_bytes < lay.pp_tile_reorder_bytes ||
            bufs->pp0_scale_colbuf_bytes < lay.pp0_scale_colbuf_alloc_bytes ||
            bufs->pp0_scale_out_colbuf_bytes < lay.pp0_scale_out_colbuf_alloc_bytes ||
            xring_vpu_addr64_validate(bufs->pp_tile_reorder_iova,
                                      bufs->pp_tile_reorder_bytes, 64u, false) != 0 ||
            xring_vpu_addr64_validate(bufs->pp0_scale_colbuf_iova,
                                      bufs->pp0_scale_colbuf_bytes, 64u, false) != 0 ||
            xring_vpu_addr64_validate(bufs->pp0_scale_out_colbuf_iova,
                                      bufs->pp0_scale_out_colbuf_bytes, 64u, false) != 0)
            return -EINVAL;
    } else {
        if (bufs->pp_tile_reorder_iova != 0u ||
            bufs->pp0_scale_colbuf_iova != 0u ||
            bufs->pp0_scale_out_colbuf_iova != 0u)
            return -EINVAL;
    }

    bpp = (lay.out_fmt == XRING_VPU_VP9_OUT_P010) ? 2u : 1u;
    if (!mul_size_checked((size_t)lay.display_width, bpp, &min_row) ||
        bufs->pp0_ystride < min_row || bufs->pp0_cstride < min_row ||
        bufs->pp0_ystride > 0xFFFFu || bufs->pp0_cstride > 0xFFFFu ||
        (bufs->pp0_ystride & 15u) != 0u || (bufs->pp0_cstride & 15u) != 0u ||
        !mul_size_checked((size_t)bufs->pp0_ystride, (size_t)lay.display_height, &need_pp0_y) ||
        !mul_size_checked((size_t)bufs->pp0_cstride, (size_t)(lay.display_height >> 1), &need_pp0_c) ||
        bufs->pp0_y_bytes < need_pp0_y || bufs->pp0_c_bytes < need_pp0_c ||
        xring_vpu_addr64_validate(bufs->pp0_y_iova, bufs->pp0_y_bytes, 16u, false) != 0 ||
        xring_vpu_addr64_validate(bufs->pp0_c_iova, bufs->pp0_c_bytes, 16u, false) != 0)
        return -EINVAL;

    /* Check all active primary DMA-BUF sub-regions are strictly disjoint. */
    {
        uint64_t bases[18];
        size_t lens[18];
        size_t n = 0u;

        bases[n] = bufs->stream_buf_iova;     lens[n++] = bufs->stream_buf_size;
        bases[n] = bufs->recon_y_iova;        lens[n++] = bufs->recon_y_bytes;
        bases[n] = bufs->recon_c_iova;        lens[n++] = bufs->recon_c_bytes;
        bases[n] = bufs->dmv_iova;            lens[n++] = bufs->dmv_bytes;
        bases[n] = bufs->misc_prob_iova;      lens[n++] = XRING_VPU_VP9_PROB_TBL_BYTES;
        bases[n] = bufs->misc_tile_iova;      lens[n++] = XRING_VPU_VP9_TILE_INFO_BYTES;
        bases[n] = bufs->ctx_counter_iova;    lens[n++] = bufs->ctx_counter_bytes;
        bases[n] = bufs->seg_map_iova;        lens[n++] = bufs->seg_map_total_bytes;
        bases[n] = bufs->multicore_sync_iova; lens[n++] = bufs->multicore_sync_bytes;
        bases[n] = bufs->pp0_lanczos_iova;    lens[n++] = bufs->pp0_lanczos_bytes;
        bases[n] = bufs->pp0_y_iova;          lens[n++] = bufs->pp0_y_bytes;
        bases[n] = bufs->pp0_c_iova;          lens[n++] = bufs->pp0_c_bytes;
        if (frame->log2_tile_cols > 0u || !bufs->zero_single_tile_aux_regs) {
            bases[n] = bufs->tile_edge_iova;  lens[n++] = bufs->tile_edge_bytes;
        }
        if (frame->tile_cols > 1u) {
            bases[n] = bufs->pp_tile_reorder_iova;      lens[n++] = bufs->pp_tile_reorder_bytes;
            bases[n] = bufs->pp0_scale_colbuf_iova;     lens[n++] = bufs->pp0_scale_colbuf_bytes;
            bases[n] = bufs->pp0_scale_out_colbuf_iova; lens[n++] = bufs->pp0_scale_out_colbuf_bytes;
        }
        for (i = 0u; i < (uint32_t)n; i++) {
            if ((frame->log2_tile_cols > 0u || !bufs->zero_single_tile_aux_regs) &&
                iova_ranges_overlap(bases[i], lens[i],
                                    bufs->filter_ctrl_iova, bufs->filter_ctrl_bytes))
                return -EINVAL;
            for (j = i + 1u; j < (uint32_t)n; j++) {
                if (iova_ranges_overlap(bases[i], lens[i], bases[j], lens[j]))
                    return -EINVAL;
            }
        }

        if (!is_intra_only) {
            uint64_t pdmv_iova = bufs->prev_dmv_iova ? bufs->prev_dmv_iova : bufs->refs[0].dmv_iova;
            size_t pdmv_bytes = bufs->prev_dmv_iova ? bufs->prev_dmv_bytes : bufs->refs[0].dmv_bytes;
            for (i = 0u; i < XRING_VPU_VP9_REFS_PER_FRAME; i++) {
                const struct xring_vpu_vp9_ref_hw *rh = &bufs->refs[i];
                uint32_t exp_rstr;
                size_t min_ry, min_rc, min_dmv, r_sbs;
                uint32_t rcw, rch;

                if (!rh->valid || rh->bit_depth != frame->bit_depth ||
                    rh->width < XRING_VPU_VP9_MIN_DIM || rh->width > XRING_VPU_VP9_MAX_DIM ||
                    rh->height < XRING_VPU_VP9_MIN_DIM || rh->height > XRING_VPU_VP9_MAX_DIM)
                    return -EINVAL;
                if ((uint64_t)lay.display_width * 2u < (uint64_t)rh->width ||
                    (uint64_t)lay.display_width > (uint64_t)rh->width * 16u ||
                    (uint64_t)lay.display_height * 2u < (uint64_t)rh->height ||
                    (uint64_t)lay.display_height > (uint64_t)rh->height * 16u)
                    return -EBADMSG;
                rcw = (rh->width + 7u) & ~7u;
                rch = (rh->height + 7u) & ~7u;
                (void)rcw;
                exp_rstr = calc_vp9_recon_stride(rh->width, rh->bit_depth);
                if (rh->y_stride != exp_rstr || rh->c_stride != exp_rstr)
                    return -EINVAL;
                if (!mul_size_checked((size_t)exp_rstr, (size_t)(rch >> 2), &min_ry) ||
                    !align_up_size(min_ry, 128u, &min_ry) ||
                    !mul_size_checked((size_t)exp_rstr, (size_t)(rch >> 3), &min_rc) ||
                    !align_up_size(min_rc, 128u, &min_rc) ||
                    !mul_size_checked((size_t)((rh->width + 63u) >> 6),
                                      (size_t)((rh->height + 63u) >> 6), &r_sbs) ||
                    !mul_size_checked(r_sbs, XRING_VPU_VP9_DMV_BYTES_PER_SB, &min_dmv) ||
                    !add_size_checked(min_dmv, 128u, &min_dmv))
                    return -EOVERFLOW;
                if (rh->y_bytes < min_ry || rh->c_bytes < min_rc || rh->dmv_bytes < min_dmv ||
                    xring_vpu_addr64_validate(rh->y_iova, rh->y_bytes, 128u, false) != 0 ||
                    xring_vpu_addr64_validate(rh->c_iova, rh->c_bytes, 128u, false) != 0 ||
                    xring_vpu_addr64_validate(rh->dmv_iova, rh->dmv_bytes, 128u, false) != 0)
                    return -EINVAL;
                if (iova_ranges_overlap(rh->y_iova, rh->y_bytes, rh->c_iova, rh->c_bytes) ||
                    iova_ranges_overlap(rh->y_iova, rh->y_bytes, rh->dmv_iova, rh->dmv_bytes) ||
                    iova_ranges_overlap(rh->c_iova, rh->c_bytes, rh->dmv_iova, rh->dmv_bytes))
                    return -EINVAL;
                /* Must never overlap current output / scratch buffers. */
                for (j = 0u; j < (uint32_t)n; j++) {
                    if (iova_ranges_overlap(rh->y_iova, rh->y_bytes, bases[j], lens[j]) ||
                        iova_ranges_overlap(rh->c_iova, rh->c_bytes, bases[j], lens[j]) ||
                        iova_ranges_overlap(rh->dmv_iova, rh->dmv_bytes, bases[j], lens[j]))
                        return -EINVAL;
                }
                if ((frame->log2_tile_cols > 0u || !bufs->zero_single_tile_aux_regs) &&
                    (iova_ranges_overlap(rh->y_iova, rh->y_bytes,
                                         bufs->filter_ctrl_iova, bufs->filter_ctrl_bytes) ||
                     iova_ranges_overlap(rh->c_iova, rh->c_bytes,
                                         bufs->filter_ctrl_iova, bufs->filter_ctrl_bytes) ||
                     iova_ranges_overlap(rh->dmv_iova, rh->dmv_bytes,
                                         bufs->filter_ctrl_iova, bufs->filter_ctrl_bytes)))
                    return -EINVAL;
                /* Different ref slots may share identical DPB buffers, never partial overlaps. */
                for (j = i + 1u; j < XRING_VPU_VP9_REFS_PER_FRAME; j++) {
                    const struct xring_vpu_vp9_ref_hw *rj = &bufs->refs[j];
                    if (!iova_equal_or_disjoint(rh->y_iova, rh->y_bytes, rj->y_iova, rj->y_bytes) ||
                        !iova_equal_or_disjoint(rh->c_iova, rh->c_bytes, rj->c_iova, rj->c_bytes) ||
                        !iova_equal_or_disjoint(rh->dmv_iova, rh->dmv_bytes, rj->dmv_iova, rj->dmv_bytes) ||
                        iova_ranges_overlap(rh->y_iova, rh->y_bytes, rj->c_iova, rj->c_bytes) ||
                        iova_ranges_overlap(rh->y_iova, rh->y_bytes, rj->dmv_iova, rj->dmv_bytes) ||
                        iova_ranges_overlap(rh->c_iova, rh->c_bytes, rj->y_iova, rj->y_bytes) ||
                        iova_ranges_overlap(rh->c_iova, rh->c_bytes, rj->dmv_iova, rj->dmv_bytes) ||
                        iova_ranges_overlap(rh->dmv_iova, rh->dmv_bytes, rj->y_iova, rj->y_bytes) ||
                        iova_ranges_overlap(rh->dmv_iova, rh->dmv_bytes, rj->c_iova, rj->c_bytes))
                        return -EINVAL;
                }
            }
            if (pdmv_bytes < 128u ||
                (frame->tempor_mvp_enable && pdmv_bytes < lay.dmv_bytes) ||
                xring_vpu_addr64_validate(pdmv_iova, pdmv_bytes, 128u, false) != 0)
                return -EINVAL;
            for (j = 0u; j < (uint32_t)n; j++) {
                if (iova_ranges_overlap(pdmv_iova, pdmv_bytes, bases[j], lens[j]))
                    return -EINVAL;
            }
            if ((frame->log2_tile_cols > 0u || !bufs->zero_single_tile_aux_regs) &&
                iova_ranges_overlap(pdmv_iova, pdmv_bytes,
                                    bufs->filter_ctrl_iova, bufs->filter_ctrl_bytes))
                return -EINVAL;
            for (j = 0u; j < XRING_VPU_VP9_REFS_PER_FRAME; j++) {
                const struct xring_vpu_vp9_ref_hw *rj = &bufs->refs[j];
                if (iova_ranges_overlap(pdmv_iova, pdmv_bytes, rj->y_iova, rj->y_bytes) ||
                    iova_ranges_overlap(pdmv_iova, pdmv_bytes, rj->c_iova, rj->c_bytes) ||
                    !iova_equal_or_disjoint(pdmv_iova, pdmv_bytes, rj->dmv_iova, rj->dmv_bytes))
                    return -EINVAL;
            }
        }
    }

    memset(&img, 0, sizeof(img));

    /* swreg[2]: tab_swap=0 (forced 0 by SetCommonConfigRegs @ 0x5aad8 for VP9), clk_gate=1. */
    img.swreg[2] = XRING_VPU_VP9_SWREG2_VAL;

    /* swreg[3]: DEC_MODE=13, bit[14]=(lf.level==0), bit[12]=!keyframe, [8]=1,[6]=0,[3]=1,[2]=1. */
    img.swreg[3] = XRING_VPU_VP9_SWREG3_BASE |
                   ((frame->lf.level == 0u) ? XRING_VPU_VP9_SWREG3_FILT_DIS : 0u) |
                   ((frame->is_keyframe == 0u) ? XRING_VPU_VP9_SWREG3_WRITE_MVS : 0u);

    /* swreg[4]: [31:19]=(w+7)>>3, [18:6]=(h+7)>>3, [4:0]=(intra_only ? 0 : 3). */
    img.swreg[4] = ((((lay.display_width + 7u) >> 3) & 0x1FFFu) << 19) |
                   ((((lay.display_height + 7u) >> 3) & 0x1FFFu) << 6) |
                   (is_intra_only ? 0u : 3u);

    /* swreg[5]: [31:25]=start_bit (0..120, multiple of 8), [11]=tempor_mvp_e. */
    img.swreg[5] = ((start_bit & 0x7Fu) << 25) |
                   ((!is_intra_only && frame->tempor_mvp_enable != 0u) ? (1u << 11) : 0u);

    /* swreg[6]: (frame_bytes - header_bytes) + lead_bytes (includes 16B backup!). */
    img.swreg[6] = strm_eff_len;

    /* swreg[8]: [16]=idr_pic_e (keyframe || intra_only), [7:6]=bd_y-8, [5:4]=bd_c-8. */
    {
        uint32_t bd_m8 = (uint32_t)(frame->bit_depth - 8u) & 0x3u;
        img.swreg[8] = (is_intra_only ? (1u << 16) : 0u) |
                       (bd_m8 << 6) | (bd_m8 << 4);
    }

    /* swreg[10]: [23:17]=tile_cols (7b), [16:12]=hw_tile_rows (5b), [1]=tile_e, [0]=0. */
    {
        uint32_t tile_e = (frame->log2_tile_cols != 0u || frame->log2_tile_rows != 0u) ? 1u : 0u;
        img.swreg[10] = ((frame->tile_cols & 0x7Fu) << 17) |
                        ((frame->hw_tile_rows & 0x1Fu) << 12) |
                        (tile_e << 1);
    }

    /* swreg[11]: [29:27]=tx_mode, [10:8]=mcomp_filt (raw literal/4), [7]=hp_mv, [5:4]=comp_pred. */
    img.swreg[11] = (((uint32_t)frame->tx_mode & 0x7u) << 27) |
                    (is_intra_only ? 0u : (((uint32_t)frame->interp_filter_raw & 0x7u) << 8)) |
                    ((!is_intra_only && frame->allow_high_precision_mv) ? (1u << 7) : 0u) |
                    (is_intra_only ? 0u : (((uint32_t)frame->comp_pred_mode & 0x3u) << 4));

    /* swreg[12]: min_cb=3 [15:13], max_cb=6 [12:10] -> 0x00007800. */
    img.swreg[12] = XRING_VPU_VP9_SWREG12_VAL;

    /* swreg[13]: 6-bit 2's complement quant deltas, last_sign_bias, lossless, comp refs, seg. */
    img.swreg[13] = ((((uint32_t)(int32_t)frame->quant.delta_q_y_dc) & 0x3Fu) << 23) |
                    ((((uint32_t)(int32_t)frame->quant.delta_q_uv_dc) & 0x3Fu) << 17) |
                    ((((uint32_t)(int32_t)frame->quant.delta_q_uv_ac) & 0x3Fu) << 11) |
                    ((!is_intra_only && frame->ref_frame_sign_bias[0]) ? (1u << 10) : 0u) |
                    ((frame->quant.lossless != 0u) ? (1u << 9) : 0u) |
                    (is_intra_only ? 0u : (((uint32_t)frame->comp_var_ref[1] & 0x3u) << 7)) |
                    (is_intra_only ? 0u : (((uint32_t)frame->comp_var_ref[0] & 0x3u) << 5)) |
                    (is_intra_only ? 0u : (((uint32_t)frame->comp_fixed_ref & 0x3u) << 3)) |
                    ((frame->seg.enabled && frame->seg.temporal_update) ? (1u << 2) : 0u) |
                    ((frame->seg.enabled && frame->seg.update_map) ? (1u << 1) : 0u) |
                    ((frame->seg.enabled != 0u) ? 1u : 0u);

    /* swreg[14..19, 31..32]: MUST always populate all 8 segments even when seg_en == 0! */
    for (seg_id = 0u; seg_id < XRING_VPU_VP9_SEG_COUNT; seg_id++) {
        int32_t q_val = (int32_t)frame->quant.base_q_idx;
        int32_t lf_val = (int32_t)frame->lf.level;
        uint32_t refpic = 0u;
        uint32_t skip = 0u;

        if (frame->seg.enabled) {
            uint8_t fm = frame->seg.feature_enabled[seg_id];
            bool abs_mode = (frame->seg.abs_or_delta_update != 0u);
            if ((fm & (1u << XRING_VPU_VP9_SEG_LVL_ALT_Q)) != 0u) {
                int32_t fd = (int32_t)frame->seg.feature_data[seg_id][XRING_VPU_VP9_SEG_LVL_ALT_Q];
                q_val = clip3_i32(0, 255, abs_mode ? fd : (q_val + fd));
            }
            if ((fm & (1u << XRING_VPU_VP9_SEG_LVL_ALT_L)) != 0u) {
                int32_t fd = (int32_t)frame->seg.feature_data[seg_id][XRING_VPU_VP9_SEG_LVL_ALT_L];
                lf_val = clip3_i32(0, 63, abs_mode ? fd : (lf_val + fd));
            }
            /* Vp9AsicInitPicture 0xf8f38 / 0xf8fe8: refpic = data + 1 only when !keyframe. */
            if (!frame->is_keyframe && (fm & (1u << XRING_VPU_VP9_SEG_LVL_REF_FRAME)) != 0u) {
                int32_t fd = (int32_t)frame->seg.feature_data[seg_id][XRING_VPU_VP9_SEG_LVL_REF_FRAME];
                if (fd < 0 || fd > 3)
                    return -EINVAL;
                refpic = (uint32_t)(fd + 1);
            }
            if ((fm & (1u << XRING_VPU_VP9_SEG_LVL_SKIP)) != 0u)
                skip = 1u;
        }
        img.swreg[seg_swreg_idx[seg_id]] =
            ((refpic & 0x7u) << 15) |
            ((skip & 0x1u) << 14) |
            (((uint32_t)lf_val & 0x3Fu) << 8) |
            ((uint32_t)q_val & 0xFFu);
    }
    img.swreg[14] |= (((uint32_t)frame->lf.level & 0x3Fu) << 18);

    /* swreg[20]: [27:16]=align8(w)>>2, [11:0]=align8(h)>>2. */
    img.swreg[20] = (((lay.coded_width >> 2) & 0x0FFFu) << 16) |
                    ((lay.coded_height >> 2) & 0x0FFFu);

    /* swreg[30]: relocated filt_sharpness[30:28], mode_delta[0][27:21], mode_delta[1][20:14]. */
    img.swreg[30] = (((uint32_t)frame->lf.sharpness & 0x7u) << 28);
    if (frame->lf.delta_enabled) {
        img.swreg[30] |= ((((uint32_t)(int32_t)frame->lf.mode_deltas[0]) & 0x7Fu) << 21) |
                         ((((uint32_t)(int32_t)frame->lf.mode_deltas[1]) & 0x7Fu) << 14);
    }

    /* swreg[33..38, 42..44] & ref DMA pointers: inter only (stay 0 on keyframe/intra_only). */
    if (!is_intra_only) {
        static const uint16_t y_msb[3] = { 66u, 74u, 76u };
        static const uint16_t c_msb[3] = { 100u, 108u, 110u };
        static const uint16_t mv_msb[3] = { 136u, 142u, 144u };
        uint64_t pdmv = bufs->prev_dmv_iova ? bufs->prev_dmv_iova : bufs->refs[0].dmv_iova;

        for (i = 0u; i < XRING_VPU_VP9_REFS_PER_FRAME; i++) {
            const struct xring_vpu_vp9_ref_hw *rh = &bufs->refs[i];
            uint32_t sx = (uint32_t)((((uint64_t)rh->width) << 14) / (uint64_t)lay.display_width);
            uint32_t sy = (uint32_t)((((uint64_t)rh->height) << 14) / (uint64_t)lay.display_height);
            if (sx > 0xFFFFu || sy > 0xFFFFu)
                return -EBADMSG;
            img.swreg[33u + i] = ((rh->width & 0xFFFFu) << 16) | (rh->height & 0xFFFFu);
            img.swreg[36u + i] = ((sx & 0xFFFFu) << 16) | (sy & 0xFFFFu);
            img.swreg[42u + i] = ((rh->y_stride & 0xFFFFu) << 16) | (rh->c_stride & 0xFFFFu);
            set_iova_pair(img.swreg, y_msb[i], (uint16_t)(y_msb[i] + 1u), rh->y_iova);
            set_iova_pair(img.swreg, c_msb[i], (uint16_t)(c_msb[i] + 1u), rh->c_iova);
            set_iova_pair(img.swreg, mv_msb[i], (uint16_t)(mv_msb[i] + 1u), rh->dmv_iova);
        }
        /* swreg[134/135]: previous frame temporal DMV base (+0 reverted per #429/#451 silicon). */
        set_iova_pair(img.swreg, 134u, 135u, pdmv);
    }

    /* swreg[46..54] MUST stay strictly 0 on VC9000D VP9! */
    img.swreg[55] = XRING_VPU_VP9_SWREG55_VAL;
    img.swreg[58] = XRING_VPU_VP9_SWREG58_VAL;

    /* swreg[59]: relocated gref_sb[29], aref_sb[28], ref_deltas[0..3] [27:0]. */
    img.swreg[59] = ((!is_intra_only && frame->ref_frame_sign_bias[1]) ? (1u << 29) : 0u) |
                    ((!is_intra_only && frame->ref_frame_sign_bias[2]) ? (1u << 28) : 0u);
    if (frame->lf.delta_enabled) {
        img.swreg[59] |= ((((uint32_t)(int32_t)frame->lf.ref_deltas[0]) & 0x7Fu) << 21) |
                         ((((uint32_t)(int32_t)frame->lf.ref_deltas[1]) & 0x7Fu) << 14) |
                         ((((uint32_t)(int32_t)frame->lf.ref_deltas[2]) & 0x7Fu) << 7) |
                         (((uint32_t)(int32_t)frame->lf.ref_deltas[3]) & 0x7Fu);
    }

    /* 64-bit DMA address pairs (MSB at lower swreg, LSB at higher swreg). */
    set_iova_pair(img.swreg, 64u, 65u, bufs->recon_y_iova);
    set_iova_pair(img.swreg, 98u, 99u, bufs->recon_c_iova);
    /* swreg[132/133]: current frame DIRMV base (+0 reverted per #429/#451 silicon). */
    set_iova_pair(img.swreg, 132u, 133u, bufs->dmv_iova);

    /* Segment map double-buffer ping-pong: 78/79=WRITE (1-active), 80/81=READ (active). */
    seg_read_iova = bufs->seg_map_iova + (uint64_t)frame->active_seg_map * bufs->seg_map_slot_bytes;
    seg_write_iova = bufs->seg_map_iova +
                     (uint64_t)(1u - frame->active_seg_map) * bufs->seg_map_slot_bytes;
    set_iova_pair(img.swreg, 78u, 79u, seg_write_iova);
    set_iova_pair(img.swreg, 80u, 81u, seg_read_iova);

    set_iova_pair(img.swreg, 166u, 167u, bufs->misc_tile_iova);
    set_iova_pair(img.swreg, 168u, 169u, aligned_iova);
    set_iova_pair(img.swreg, 170u, 171u, bufs->ctx_counter_iova);
    set_iova_pair(img.swreg, 172u, 173u, bufs->misc_prob_iova);
    /* Single-core mandatory VP9MULTICORE_SYNC (0xf9520..0xf956c). */
    set_iova_pair(img.swreg, 174u, 175u, bufs->multicore_sync_iova);
    set_iova_pair(img.swreg, 176u, 177u, bufs->multicore_sync_iova);

    if (frame->log2_tile_cols > 0u || !bufs->zero_single_tile_aux_regs) {
        set_iova_pair(img.swreg, 178u, 179u, bufs->tile_edge_iova);
        set_iova_pair(img.swreg, 182u, 183u, bufs->filter_ctrl_iova);
        set_iova_pair(img.swreg, 271u, 272u, tile_rfc_iova);
        set_iova_pair(img.swreg, 273u, 274u, tile_rfc_iova);
    }

    img.swreg[258] = (uint32_t)strm_rem_buf;
    img.swreg[259] = 0u;
    img.swreg[265] = XRING_VPU_VP9_SWREG265_VAL;
    /* swreg[268/269] QP_OUT is NOT written for VP9 (stays 0). */
    img.swreg[275] = XRING_VPU_VP9_SWREG275_VAL;
    img.swreg[297] = XRING_VPU_VP9_SWREG297_VAL; /* 0x00402000 for DEC_MODE=13 */
    img.swreg[314] = ((lay.recon_stride_bytes & 0xFFFFu) << 16) |
                     (lay.recon_stride_bytes & 0xFFFFu);
    img.swreg[317] = XRING_VPU_VP9_SWREG317_VAL;
    img.swreg[318] = XRING_VPU_VP9_SWREG318_VAL;
    img.swreg[319] = XRING_VPU_VP9_SWREG319_VAL;

    /* PP0 linear output: identical zero-DEC_MODE-branch contract as HEVC (#303). */
    img.swreg[353] = XRING_VPU_VP9_SWREG353_PP0_EN;
    img.swreg[384] = (lay.out_fmt == XRING_VPU_VP9_OUT_P010)
                         ? XRING_VPU_VP9_PP0_SWREG384_P010
                         : XRING_VPU_VP9_PP0_SWREG384_NV12;
    set_iova_pair(img.swreg, 385u, 386u, bufs->pp0_y_iova);
    set_iova_pair(img.swreg, 387u, 388u, bufs->pp0_c_iova);
    set_iova_pair(img.swreg, 389u, 390u, bufs->pp0_c_iova);
    img.swreg[391] = ((bufs->pp0_ystride & 0xFFFFu) << 16) | (bufs->pp0_cstride & 0xFFFFu);
    img.swreg[392] = 0u; /* crop_x=0, crop_y=0 */
    img.swreg[393] = (((lay.display_width >> 1) & 0xFFFFu) << 16) |
                     ((lay.display_height >> 1) & 0xFFFFu);
    img.swreg[394] = 0x00000101u;
    img.swreg[395] = ((lay.display_width & 0xFFFFu) << 16) | (lay.display_height & 0xFFFFu);
    img.swreg[397] = 0x01000000u;
    img.swreg[398] = 0x01000000u;
    set_iova_pair(img.swreg, 401u, 402u, bufs->pp0_lanczos_iova);
    if (frame->tile_cols > 1u) {
        set_iova_pair(img.swreg, 362u, 363u, bufs->pp_tile_reorder_iova);
        set_iova_pair(img.swreg, 364u, 365u, bufs->pp_tile_reorder_iova);
        set_iova_pair(img.swreg, 403u, 404u, bufs->pp0_scale_colbuf_iova);
        set_iova_pair(img.swreg, 405u, 406u, bufs->pp0_scale_colbuf_iova);
        set_iova_pair(img.swreg, 407u, 408u, bufs->pp0_scale_out_colbuf_iova);
        set_iova_pair(img.swreg, 409u, 410u, bufs->pp0_scale_out_colbuf_iova);
    }
    img.swreg[414] = 0u;
    img.swreg[415] = (((lay.display_width >> 1) & 0xFFFFu) << 16) |
                     ((lay.display_height >> 1) & 0xFFFFu);

    img.recon_stride_bytes = lay.recon_stride_bytes;
    img.pp0_ystride = bufs->pp0_ystride;
    img.pp0_cstride = bufs->pp0_cstride;
    img.out_width = lay.display_width;
    img.out_height = lay.display_height;
    img.out_fmt = lay.out_fmt;
    img.cut_8bits = lay.cut_8bits;
    img.aligned_stream_iova = aligned_iova;
    img.stream_start_bit = start_bit;
    img.stream_eff_len = strm_eff_len;
    img.stream_rem_buf = (uint32_t)strm_rem_buf;

    *out_regs = img;
    return 0;
}

XRING_VPU_API int xring_vpu_vp9_build_vcmd(const struct xring_vpu_vp9_reg_image *regs,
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

    if (out_word_count)
        *out_word_count = 0u;
    if (!regs || !out_words || !out_word_count)
        return -EINVAL;
    if (main_off == XRING_VPU_SUBMOD_NONE || main_off < 0x100u ||
        main_off > 0xE000u || (main_off & 0x3u) != 0u)
        return -EINVAL;
    if (axife_off != XRING_VPU_SUBMOD_NONE &&
        (axife_off < 0x100u || axife_off > 0xE000u || (axife_off & 0x3u) != 0u))
        return -EINVAL;
    if (max_words < XRING_VPU_VP9_VCMD_WORDS)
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

    rc = xring_vpu_vcmd_emit_rreg(&b, XRING_VCMD_REG_OFF_EXE_ID, 1u,
                                  status_slot_iova + XRING_VCMD_REGBUF_OFF_EXE_ID,
                                  XRING_VCMD_ADDR_MODE_INC);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_wreg(&b, XRING_VCMD_REG_OFF_INTR_GATE, &intr_gate, 1u,
                                      XRING_VCMD_ADDR_MODE_INC);
    if (rc == 0 && axife_off != XRING_VPU_SUBMOD_NONE)
        rc = xring_vpu_axife_emit(&b, axife_off, false);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_wreg(&b, (uint32_t)main_off + (2u * 4u),
                                      &regs->swreg[2], XRING_VPU_VP9_SWREG_COUNT - 2u,
                                      XRING_VCMD_ADDR_MODE_INC);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_wreg(&b, (uint32_t)main_off, trig_regs, 2u,
                                      XRING_VCMD_ADDR_MODE_INC);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_stall(&b, 0u, XRING_VCMD_VCD_FRAME_RDY_INT);
    if (rc == 0)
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
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_clrint(&b, XRING_VCMD_CLRINT_RW0C,
                                        (uint32_t)main_off + (1u * 4u),
                                        XRING_VPU_VDEC_CLRINT_MASK);
    if (rc == 0)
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
 * Strict 16-slot multi-FD isolated Mock VDEC + DMA-BUF auditor (VP9)
 * ========================================================================= */

static void mock_set_fail(struct xring_vpu_vp9_mock_vdec *m, int err, const char *msg)
{
    m->last_audit_passed = false;
    m->last_audit_errno = err;
    (void)snprintf(m->last_audit_msg, sizeof(m->last_audit_msg), "%s", msg ? msg : "audit fail");
}

static bool vp9_swreg_allowed_nonzero(uint32_t idx, bool is_intra, bool multi_tile_col)
{
    switch (idx) {
    case 1u: case 2u: case 3u: case 4u: case 5u: case 6u:
    case 8u: case 10u: case 11u: case 12u: case 13u:
    case 14u: case 15u: case 16u: case 17u: case 18u: case 19u:
    case 20u: case 30u: case 31u: case 32u:
    case 55u: case 58u: case 59u:
    case 64u: case 65u:
    case 78u: case 79u: case 80u: case 81u:
    case 98u: case 99u:
    case 132u: case 133u:
    case 166u: case 167u: case 168u: case 169u:
    case 170u: case 171u: case 172u: case 173u:
    case 174u: case 175u: case 176u: case 177u:
    case 178u: case 179u: case 182u: case 183u:
    case 258u: case 265u:
    case 271u: case 272u: case 273u: case 274u:
    case 275u: case 297u: case 314u: case 317u: case 318u: case 319u:
    case 353u:
    case 384u: case 385u: case 386u: case 387u: case 388u: case 389u: case 390u:
    case 391u: case 393u: case 394u: case 395u: case 397u: case 398u:
    case 401u: case 402u: case 415u:
        return true;
    case 362u: case 363u: case 364u: case 365u:
    case 403u: case 404u: case 405u: case 406u:
    case 407u: case 408u: case 409u: case 410u:
        return multi_tile_col;
    case 33u: case 34u: case 35u: case 36u: case 37u: case 38u:
    case 42u: case 43u: case 44u:
    case 66u: case 67u: case 74u: case 75u: case 76u: case 77u:
    case 100u: case 101u: case 108u: case 109u: case 110u: case 111u:
    case 134u: case 135u: case 136u: case 137u:
    case 142u: case 143u: case 144u: case 145u:
        return !is_intra;
    default:
        return false;
    }
}

static struct xring_vpu_vp9_mock_buf *mock_find_buf_range(struct xring_vpu_vp9_mock_vdec *m,
                                                          uint64_t iova, size_t need_len)
{
    uint32_t i;

    if (iova == 0u || need_len == 0u || (uint64_t)need_len > UINT64_MAX - iova)
        return NULL;
    for (i = 0u; i < XRING_VPU_VP9_MOCK_MAX_BUFS; i++) {
        struct xring_vpu_vp9_mock_buf *b = &m->bufs[i];
        if (!b->in_use || !b->va)
            continue;
        if (iova >= b->iova &&
            (iova - b->iova) <= (uint64_t)b->size &&
            (uint64_t)need_len <= (uint64_t)b->size - (iova - b->iova))
            return b;
    }
    return NULL;
}

static bool mock_fd_valid(const struct xring_vpu_vp9_mock_vdec *m, int fd)
{
    return (fd >= 100 && fd < (int)(100u + XRING_VPU_VP9_MOCK_MAX_FDS) &&
            m->fd_open[(uint32_t)(fd - 100)]);
}

static void mock_synth_output(uint8_t *y_va, uint32_t ystr,
                              uint8_t *c_va, uint32_t cstr,
                              uint32_t w, uint32_t h, bool is_p010,
                              uint32_t frame_seq, uint32_t seed)
{
    uint32_t r, c;

    if (!is_p010) {
        for (r = 0u; r < h; r++) {
            uint8_t *row = y_va + (size_t)r * ystr;
            for (c = 0u; c < w; c++)
                row[c] = (uint8_t)(((c * 3u + r * 5u + frame_seq * 17u + seed) & 0xDFu) + 16u);
        }
        for (r = 0u; r < h / 2u; r++) {
            uint8_t *row = c_va + (size_t)r * cstr;
            for (c = 0u; c < w; c += 2u) {
                row[c] = (uint8_t)((128u + ((c + frame_seq * 7u) & 0x1Fu)) & 0xFFu);
                row[c + 1u] = (uint8_t)((128u - ((r + seed) & 0x1Fu)) & 0xFFu);
            }
        }
    } else {
        for (r = 0u; r < h; r++) {
            uint8_t *row = y_va + (size_t)r * ystr;
            for (c = 0u; c < w; c++) {
                uint16_t s10 = (uint16_t)(64u + ((c * 7u + r * 11u + frame_seq * 29u + seed) % 876u));
                write_le16(row + (size_t)c * 2u, (uint16_t)(s10 << 6)); /* low 6 bits == 0 */
            }
        }
        for (r = 0u; r < h / 2u; r++) {
            uint8_t *row = c_va + (size_t)r * cstr;
            for (c = 0u; c < w; c += 2u) {
                uint16_t u10 = (uint16_t)(512u + ((c + frame_seq * 5u) & 0x3Fu));
                uint16_t v10 = (uint16_t)(512u - ((r + seed) & 0x3Fu));
                write_le16(row + (size_t)c * 2u, (uint16_t)(u10 << 6));
                write_le16(row + (size_t)(c + 1u) * 2u, (uint16_t)(v10 << 6));
            }
        }
    }
}

static void mock_audit_and_execute_locked(struct xring_vpu_vp9_mock_vdec *m, uint16_t slot)
{
    const uint32_t *w = m->slot_cmdbuf[slot];
    size_t nwords = m->slot_cmdbuf_words[slot];
    uint32_t r[XRING_VPU_VP9_SWREG_COUNT];
    bool wrote_reg[XRING_VPU_VP9_SWREG_COUNT];
    bool saw_intr_gate = false, saw_stall = false, saw_clrint = false, saw_end = false;
    uint32_t axife_hits = 0u;
    size_t pos = 0u;
    uint32_t k;
    uint32_t vregs = 0u;
    bool is_intra;
    uint32_t cbs_w, cbs_h, coded_w, coded_h, sb_cols, sb_rows;
    uint32_t bd_y_m8, bd_c_m8, bd, exp_rstr;
    uint32_t start_bit, lead_bytes, strm_len, strm_buf_len;
    uint32_t tile_cols, tile_rows, tile_e;
    uint32_t disp_w, disp_h, pystr, pcstr;
    bool is_p010;
    struct xring_vpu_vp9_mock_buf *b_strm, *b_ry, *b_rc, *b_dmv;
    struct xring_vpu_vp9_mock_buf *b_tile, *b_prob, *b_ctx, *b_seg_w, *b_seg_r, *b_sync;
    struct xring_vpu_vp9_mock_buf *b_lan, *b_py, *b_pc;
    uint64_t i_strm, i_ry, i_rc, i_dmv, i_tile, i_prob, i_ctx, i_seg_w, i_seg_r, i_sync, i_sync2;
    uint64_t i_te, i_fc, i_t271, i_t273, i_lan, i_py, i_pc, i_pc2;

    memset(r, 0, sizeof(r));
    memset(wrote_reg, 0, sizeof(wrote_reg));
    memset(m->last_swreg, 0, sizeof(m->last_swreg));
    memset(m->last_tile_info_head, 0, sizeof(m->last_tile_info_head));
    m->last_verified_regs = 0u;

    if (nwords == 0u || (nwords & 1u) != 0u || nwords > XRING_VPU_VP9_VCMD_WORDS) {
        mock_set_fail(m, -EPROTO, "invalid VCMD word count");
        return;
    }

    /* Phase A: Parse VCMD v1.5.0 wire stream. */
    while (pos < nwords) {
        uint32_t hdr = w[pos];
        uint32_t op = hdr & XRING_VCMD_OPCODE_MASK;
        if (saw_end) {
            mock_set_fail(m, -EPROTO, "trailing instruction after END");
            return;
        }
        if (op == XRING_VCMD_OPCODE_WREG) {
            uint32_t mode = (hdr >> 26) & 1u;
            uint32_t cnt = (((hdr >> 16) & 0x3FFu) - 1u) & 0x3FFu;
            uint32_t addr = hdr & 0xFFFFu;
            size_t need;
            cnt += 1u;
            need = ((size_t)(cnt + 2u) >> 1) << 1;
            if ((addr & 3u) != 0u || pos + need > nwords) {
                mock_set_fail(m, -EPROTO, "truncated or misaligned WREG");
                return;
            }
            if ((cnt & 1u) == 0u && w[pos + 1u + cnt] != 0u) {
                mock_set_fail(m, -EPROTO, "non-zero WREG 8B alignment pad");
                return;
            }
            for (k = 0u; k < cnt; k++) {
                uint32_t a = mode ? addr : (addr + k * 4u);
                uint32_t v = w[pos + 1u + k];
                if (a == XRING_VCMD_REG_OFF_INTR_GATE && v == XRING_VPU_VDEC_INTR_GATE_VAL) {
                    saw_intr_gate = true;
                } else if (m->axife_off != XRING_VPU_SUBMOD_NONE &&
                           a >= m->axife_off && a < (uint32_t)m->axife_off + 0x100u) {
                    axife_hits++;
                } else if (a >= m->main_off &&
                           a < (uint32_t)m->main_off + XRING_VPU_VP9_SWREG_COUNT * 4u) {
                    uint32_t ridx = (a - m->main_off) >> 2;
                    r[ridx] = v;
                    wrote_reg[ridx] = true;
                }
            }
            pos += need;
        } else if (op == XRING_VCMD_OPCODE_RREG) {
            if (pos + 4u > nwords || w[pos + 3u] != 0u) {
                mock_set_fail(m, -EPROTO, "malformed RREG");
                return;
            }
            pos += 4u;
        } else if (op == XRING_VCMD_OPCODE_STALL) {
            if (pos + 2u > nwords || w[pos + 1u] != 0u ||
                (hdr & 0xFFFFu) != XRING_VCMD_VCD_FRAME_RDY_INT) {
                mock_set_fail(m, -EPROTO, "malformed STALL");
                return;
            }
            saw_stall = true;
            pos += 2u;
        } else if (op == XRING_VCMD_OPCODE_CLRINT) {
            uint32_t optype = (hdr >> 25) & 3u;
            uint32_t addr = hdr & 0xFFFFu;
            if (pos + 2u > nwords || optype != XRING_VCMD_CLRINT_RW0C ||
                addr != (uint32_t)m->main_off + 4u ||
                w[pos + 1u] != XRING_VPU_VDEC_CLRINT_MASK) {
                mock_set_fail(m, -EPROTO, "malformed CLRINT");
                return;
            }
            saw_clrint = true;
            pos += 2u;
        } else if (op == XRING_VCMD_OPCODE_END) {
            if (pos + 2u > nwords || hdr != XRING_VCMD_OPCODE_END || w[pos + 1u] != 0u) {
                mock_set_fail(m, -EPROTO, "malformed END");
                return;
            }
            saw_end = true;
            pos += 2u;
        } else {
            mock_set_fail(m, -EPROTO, "unexpected VCMD opcode");
            return;
        }
    }

    memcpy(m->last_swreg, r, sizeof(r));

    if (!saw_intr_gate || !saw_stall || !saw_clrint || !saw_end || axife_hits < 4u) {
        mock_set_fail(m, -EPROTO, "missing mandatory VCMD prologue/AXIFE/STALL/CLRINT/END");
        return;
    }
    if (nwords > XRING_VPU_VDEC_SLICE_CTRL_WORD &&
        (w[XRING_VPU_VDEC_SLICE_CTRL_WORD] & XRING_VPU_VDEC_SLICE_ENABLE_MASK) ==
            XRING_VPU_VDEC_SLICE_ENABLE_MASK) {
        mock_set_fail(m, -EBADMSG, "words[429] accidentally enables VDEC slice mode");
        return;
    }
    for (k = 1u; k < XRING_VPU_VP9_SWREG_COUNT; k++) {
        if (!wrote_reg[k]) {
            mock_set_fail(m, -EINVAL, "incomplete swreg[1..767] bank write");
            return;
        }
    }
    if (r[1] != XRING_VPU_SWREG1_DEC_E) {
        mock_set_fail(m, -EINVAL, "swreg[1] DEC_E trigger != 1");
        return;
    }
    vregs += 6u;

    /* Phase B: Core scalar registers + full 768 non-whitelist zero scan! */
    if (r[2] != XRING_VPU_VP9_SWREG2_VAL) {
        mock_set_fail(m, -EINVAL, "swreg[2] must be 0x00000400 (tab_swap=0, bit[7]=0)");
        return;
    }
    if ((r[3] & ~(XRING_VPU_VP9_SWREG3_FILT_DIS | XRING_VPU_VP9_SWREG3_WRITE_MVS)) !=
        XRING_VPU_VP9_SWREG3_BASE) {
        mock_set_fail(m, -EINVAL, "swreg[3] DEC_MODE=13/bit[6]=0/bit[8]/frame-mode mismatch");
        return;
    }
    is_intra = ((r[8] & (1u << 16)) != 0u);
    if (!is_intra && (r[3] & XRING_VPU_VP9_SWREG3_WRITE_MVS) == 0u) {
        mock_set_fail(m, -EINVAL, "inter frame requires swreg[3][12] write_mvs_e=1");
        return;
    }

    {
        bool multi_tile_col = (((r[10] >> 17) & 0x7Fu) > 1u);
        for (k = 1u; k < XRING_VPU_VP9_SWREG_COUNT; k++) {
            if (!vp9_swreg_allowed_nonzero(k, is_intra, multi_tile_col) && r[k] != 0u) {
                char msg[128];
                (void)snprintf(msg, sizeof(msg),
                               "non-whitelist swreg[%u]=0x%08x must be 0", k, r[k]);
                mock_set_fail(m, -EINVAL, msg);
                return;
            }
        }
    }
    vregs += 650u; /* verified full non-whitelist bank */

    /* Explicitly enforce legacy G2 relocated swreg[46..54] == 0. */
    for (k = 46u; k <= 54u; k++) {
        if (r[k] != 0u) {
            mock_set_fail(m, -EINVAL, "legacy G2 swreg[46..54] must be 0 on VC9000D");
            return;
        }
    }

    if ((r[4] & 0x20u) != 0u || (r[4] & 0x1Fu) != (is_intra ? 0u : 3u)) {
        mock_set_fail(m, -EINVAL, "swreg[4][4:0] ref_frames mismatch (0 intra / 3 inter)");
        return;
    }
    cbs_w = (r[4] >> 19) & 0x1FFFu;
    cbs_h = (r[4] >> 6) & 0x1FFFu;
    coded_w = cbs_w << 3;
    coded_h = cbs_h << 3;
    if (coded_w < XRING_VPU_VP9_MIN_DIM || coded_w > XRING_VPU_VP9_MAX_DIM ||
        coded_h < XRING_VPU_VP9_MIN_DIM || coded_h > XRING_VPU_VP9_MAX_DIM) {
        mock_set_fail(m, -EINVAL, "swreg[4] coded dimensions out of range");
        return;
    }
    if (r[20] != ((((coded_w >> 2) & 0x0FFFu) << 16) | ((coded_h >> 2) & 0x0FFFu))) {
        mock_set_fail(m, -EINVAL, "swreg[20] 4x4 aligned dimensions mismatch");
        return;
    }

    start_bit = (r[5] >> 25) & 0x7Fu;
    if (start_bit > 120u || (start_bit & 7u) != 0u ||
        (r[5] & ~((0x7Fu << 25) | (1u << 11))) != 0u ||
        (is_intra && (r[5] & (1u << 11)) != 0u)) {
        mock_set_fail(m, -EINVAL, "swreg[5] start_bit/tempor_mvp/reserved mismatch");
        return;
    }
    lead_bytes = start_bit >> 3;
    strm_len = r[6];
    strm_buf_len = r[258];
    if (strm_len == 0u || strm_len <= lead_bytes || strm_len > strm_buf_len || r[259] != 0u) {
        mock_set_fail(m, -EINVAL, "swreg[6]/swreg[258]/swreg[259] stream bounds invalid");
        return;
    }

    if ((r[8] & ~((1u << 16) | 0xF0u)) != 0u) {
        mock_set_fail(m, -EINVAL, "swreg[8] reserved bits non-zero");
        return;
    }
    bd_y_m8 = (r[8] >> 6) & 0x3u;
    bd_c_m8 = (r[8] >> 4) & 0x3u;
    if (!((bd_y_m8 == 0u && bd_c_m8 == 0u) || (bd_y_m8 == 2u && bd_c_m8 == 2u))) {
        mock_set_fail(m, -EINVAL, "swreg[8] bit_depth_minus8 must be 0 or 2");
        return;
    }
    bd = 8u + bd_y_m8;

    if ((r[10] & ~((0x7Fu << 17) | (0x1Fu << 12) | 0x2u)) != 0u) {
        mock_set_fail(m, -EINVAL, "swreg[10] reserved or transpose bit[0] non-zero");
        return;
    }
    tile_cols = (r[10] >> 17) & 0x7Fu;
    tile_rows = (r[10] >> 12) & 0x1Fu;
    tile_e = (r[10] >> 1) & 1u;
    if (tile_cols == 0u || tile_cols > XRING_VPU_VP9_MAX_TILE_COLS ||
        (tile_cols & (tile_cols - 1u)) != 0u ||
        tile_rows == 0u || tile_rows > XRING_VPU_VP9_MAX_TILE_ROWS ||
        tile_e != ((tile_cols > 1u || tile_rows > 1u) ? 1u : 0u)) {
        mock_set_fail(m, -EINVAL, "swreg[10] tile_cols/rows/tile_e invalid");
        return;
    }
    if ((r[11] & ~((0x7u << 27) | (0x7u << 8) | (1u << 7) | (0x3u << 4))) != 0u ||
        ((r[11] >> 27) & 0x7u) > 4u || ((r[11] >> 8) & 0x7u) > 4u ||
        ((r[11] >> 4) & 0x3u) > 2u ||
        (is_intra && (r[11] & 0x7B0u) != 0u)) {
        mock_set_fail(m, -EINVAL, "swreg[11] tx/mcomp/hp_mv/comp_pred invalid");
        return;
    }
    if (r[12] != XRING_VPU_VP9_SWREG12_VAL) {
        mock_set_fail(m, -EINVAL, "swreg[12] must be 0x00007800 (min_cb=3, max_cb=6)");
        return;
    }
    if ((r[13] & 0xE0000000u) != 0u || (is_intra && (r[13] & 0x000005F8u) != 0u)) {
        mock_set_fail(m, -EINVAL, "swreg[13] reserved or intra-only inter bits non-zero");
        return;
    }
    if ((r[30] & 0x80003FFFu) != 0u) {
        mock_set_fail(m, -EINVAL, "swreg[30] reserved bits non-zero");
        return;
    }
    if ((r[59] & 0xC0000000u) != 0u || (is_intra && (r[59] & 0x30000000u) != 0u)) {
        mock_set_fail(m, -EINVAL, "swreg[59] reserved or intra sign_bias bits non-zero");
        return;
    }

    /* Check swreg[14..19, 31..32] mandatory fill when seg_en == 0 & filt_disable match. */
    {
        uint32_t lf_lvl = (r[14] >> 18) & 0x3Fu;
        bool filt_dis = ((r[3] & XRING_VPU_VP9_SWREG3_FILT_DIS) != 0u);
        if (filt_dis != (lf_lvl == 0u)) {
            mock_set_fail(m, -EINVAL, "swreg[3][14] filt_disable mismatches swreg[14][23:18]");
            return;
        }
        if ((r[14] & 0xFF000000u) != 0u) {
            mock_set_fail(m, -EINVAL, "swreg[14] upper reserved bits non-zero");
            return;
        }
        if ((r[13] & 1u) == 0u) {
            static const uint16_t sidx[7] = { 15u, 16u, 17u, 18u, 19u, 31u, 32u };
            uint32_t base_q = r[14] & 0xFFu;
            uint32_t exp_seg = (lf_lvl << 8) | base_q;
            if ((r[14] & 0x3FFFFu) != exp_seg) {
                mock_set_fail(m, -EINVAL, "seg_en=0 requires swreg[14] seg0=(lf<<8)|base_q");
                return;
            }
            for (k = 0u; k < 7u; k++) {
                if (r[sidx[k]] != exp_seg) {
                    mock_set_fail(m, -EINVAL, "seg_en=0 requires swreg[15..19,31..32] populated");
                    return;
                }
            }
        } else {
            static const uint16_t sidx[7] = { 15u, 16u, 17u, 18u, 19u, 31u, 32u };
            for (k = 0u; k < 7u; k++) {
                if ((r[sidx[k]] & 0xFFFC0000u) != 0u) {
                    mock_set_fail(m, -EINVAL, "swreg[15..19,31..32] upper reserved bits non-zero");
                    return;
                }
            }
        }
    }

    if (r[55] != XRING_VPU_VP9_SWREG55_VAL || r[58] != XRING_VPU_VP9_SWREG58_VAL ||
        r[265] != XRING_VPU_VP9_SWREG265_VAL || r[275] != XRING_VPU_VP9_SWREG275_VAL ||
        r[297] != XRING_VPU_VP9_SWREG297_VAL || r[317] != XRING_VPU_VP9_SWREG317_VAL ||
        r[318] != XRING_VPU_VP9_SWREG318_VAL || r[319] != XRING_VPU_VP9_SWREG319_VAL ||
        r[353] != XRING_VPU_VP9_SWREG353_PP0_EN) {
        mock_set_fail(m, -EINVAL, "common VC9000D VP9 config (297=0x402000/317=0x1812) mismatch");
        return;
    }

    exp_rstr = calc_vp9_recon_stride(coded_w, (uint8_t)bd);
    if (r[314] != ((exp_rstr << 16) | exp_rstr)) {
        mock_set_fail(m, -EINVAL, "swreg[314] packed 4x4 tiled recon stride mismatch");
        return;
    }
    vregs += 30u;

    /* Phase C: PP0 NV12 / P010 checks. */
    if (r[384] == XRING_VPU_VP9_PP0_SWREG384_P010) {
        if (bd != 10u) {
            mock_set_fail(m, -EINVAL, "PP0 P010 requested on 8-bit VP9 stream");
            return;
        }
        is_p010 = true;
    } else if (r[384] == XRING_VPU_VP9_PP0_SWREG384_NV12) {
        is_p010 = false;
    } else {
        mock_set_fail(m, -EINVAL, "swreg[384] invalid PP0 format word");
        return;
    }
    disp_w = (r[395] >> 16) & 0xFFFFu;
    disp_h = r[395] & 0xFFFFu;
    pystr = (r[391] >> 16) & 0xFFFFu;
    pcstr = r[391] & 0xFFFFu;
    if (disp_w < XRING_VPU_VP9_MIN_DIM || disp_h < XRING_VPU_VP9_MIN_DIM ||
        disp_w > coded_w || disp_h > coded_h ||
        (coded_w - disp_w) >= 8u || (coded_h - disp_h) >= 8u ||
        (disp_w & 1u) != 0u || (disp_h & 1u) != 0u ||
        r[393] != (((disp_w >> 1) << 16) | (disp_h >> 1)) ||
        r[415] != r[393] || r[394] != 0x00000101u ||
        r[397] != 0x01000000u || r[398] != 0x01000000u ||
        pystr < disp_w * (is_p010 ? 2u : 1u) || pcstr < disp_w * (is_p010 ? 2u : 1u) ||
        (pystr & 15u) != 0u || (pcstr & 15u) != 0u) {
        mock_set_fail(m, -EINVAL, "PP0 dimension/crop/stride registers invalid");
        return;
    }
    vregs += 12u;

    /* Phase D: DMA-BUF presence, alignment, and 0x103 16B tile_info + prob_tbl validation. */
    sb_cols = (disp_w + 63u) >> 6;
    sb_rows = (disp_h + 63u) >> 6;
    i_ry = get_iova_pair(r, 64u, 65u);
    i_rc = get_iova_pair(r, 98u, 99u);
    i_dmv = get_iova_pair(r, 132u, 133u);
    i_seg_w = get_iova_pair(r, 78u, 79u);
    i_seg_r = get_iova_pair(r, 80u, 81u);
    i_tile = get_iova_pair(r, 166u, 167u);
    i_strm = get_iova_pair(r, 168u, 169u);
    i_ctx = get_iova_pair(r, 170u, 171u);
    i_prob = get_iova_pair(r, 172u, 173u);
    i_sync = get_iova_pair(r, 174u, 175u);
    i_sync2 = get_iova_pair(r, 176u, 177u);
    i_te = get_iova_pair(r, 178u, 179u);
    i_fc = get_iova_pair(r, 182u, 183u);
    i_t271 = get_iova_pair(r, 271u, 272u);
    i_t273 = get_iova_pair(r, 273u, 274u);
    i_lan = get_iova_pair(r, 401u, 402u);
    i_py = get_iova_pair(r, 385u, 386u);
    i_pc = get_iova_pair(r, 387u, 388u);
    i_pc2 = get_iova_pair(r, 389u, 390u);

    if (i_sync == 0u || i_sync != i_sync2) {
        mock_set_fail(m, -EINVAL, "swreg[174/175] and [176/177] multicore_sync must be equal & non-zero");
        return;
    }
    if (i_pc != i_pc2 || i_seg_w == i_seg_r || (i_strm & 0xFu) != 0u) {
        mock_set_fail(m, -EINVAL, "PP0 chroma alias, seg_map ping-pong, or stream 16B align error");
        return;
    }
    if ((tile_cols > 1u) && (i_te == 0u || i_fc == 0u || i_t271 == 0u || i_t271 != i_t273)) {
        mock_set_fail(m, -EINVAL, "multi-tile requires non-zero 178/179, 182/183, 271..274");
        return;
    }

    {
        size_t need_ry = (((size_t)exp_rstr * (coded_h >> 2)) + 127u) & ~(size_t)127u;
        size_t need_rc = (((size_t)exp_rstr * (coded_h >> 3)) + 127u) & ~(size_t)127u;
        size_t need_dmv = (size_t)sb_cols * (size_t)sb_rows * 1024u + 128u;
        size_t need_seg = (size_t)sb_cols * (size_t)sb_rows * 32u;
        size_t need_py = (size_t)pystr * disp_h;
        size_t need_pc = (size_t)pcstr * (disp_h >> 1);

        if ((i_dmv & 127u) != 0u) {
            mock_set_fail(m, -EINVAL, "DIRMV swreg[132/133] missing 128B align");
            return;
        }
        b_strm = mock_find_buf_range(m, i_strm, strm_buf_len);
        b_ry = mock_find_buf_range(m, i_ry, need_ry);
        b_rc = mock_find_buf_range(m, i_rc, need_rc);
        b_dmv = mock_find_buf_range(m, i_dmv, need_dmv);
        b_seg_w = mock_find_buf_range(m, i_seg_w, need_seg);
        b_seg_r = mock_find_buf_range(m, i_seg_r, need_seg);
        b_tile = mock_find_buf_range(m, i_tile, XRING_VPU_VP9_TILE_INFO_BYTES);
        b_prob = mock_find_buf_range(m, i_prob, XRING_VPU_VP9_PROB_TBL_BYTES);
        b_ctx = mock_find_buf_range(m, i_ctx, XRING_VPU_VP9_CTX_COUNTER_BYTES);
        b_sync = mock_find_buf_range(m, i_sync, XRING_VPU_VP9_MULTICORE_SYNC_BYTES);
        b_lan = mock_find_buf_range(m, i_lan, XRING_VPU_VP9_PP0_LANCZOS_MIN_BYTES);
        b_py = mock_find_buf_range(m, i_py, need_py);
        b_pc = mock_find_buf_range(m, i_pc, need_pc);
        if (!b_strm || !b_ry || !b_rc || !b_dmv || !b_seg_w || !b_seg_r ||
            !b_tile || !b_prob || !b_ctx || !b_sync || !b_lan || !b_py || !b_pc) {
            mock_set_fail(m, -EFAULT, "SMMU unmapped or undersized required VP9 DMA-BUF");
            return;
        }
        if (iova_ranges_overlap(i_seg_w, need_seg, i_seg_r, need_seg) ||
            iova_ranges_overlap(i_prob, XRING_VPU_VP9_PROB_TBL_BYTES,
                                i_tile, XRING_VPU_VP9_TILE_INFO_BYTES)) {
            mock_set_fail(m, -EINVAL, "overlapping seg_map slots or prob/tile misc_linear");
            return;
        }
        if (i_te != 0u || i_fc != 0u || i_t271 != 0u || i_t273 != 0u) {
            size_t tf_need = (tile_cols > 1u)
                                 ? ((size_t)(sb_rows << 6) * (tile_cols - 1u) * 20u)
                                 : 4096u;
            size_t fc_need = (tile_cols > 1u)
                                 ? ((size_t)(sb_rows << 6) * (tile_cols - 1u) * 32u)
                                 : 4096u;
            if (!mock_find_buf_range(m, i_te, tf_need) ||
                !mock_find_buf_range(m, i_fc, fc_need) ||
                !mock_find_buf_range(m, i_t271, 64u) ||
                i_t271 != i_t273) {
                mock_set_fail(m, -EFAULT, "SMMU unmapped tile_edge / filter_ctrl DMA-BUF");
                return;
            }
        }
        if (tile_cols > 1u) {
            uint64_t i_ppr_w = get_iova_pair(r, 362u, 363u);
            uint64_t i_ppr_r = get_iova_pair(r, 364u, 365u);
            uint64_t i_psc_w = get_iova_pair(r, 403u, 404u);
            uint64_t i_psc_r = get_iova_pair(r, 405u, 406u);
            uint64_t i_pso_w = get_iova_pair(r, 407u, 408u);
            uint64_t i_pso_r = get_iova_pair(r, 409u, 410u);
            size_t need_ppr = (size_t)((disp_h + 15u) & ~15u) * (size_t)bd * 36u * (size_t)tile_cols;
            size_t need_psc = (size_t)XRING_VPU_VP9_PP0_SCALE_COLBUF_PER_COL * (size_t)tile_cols;
            size_t need_pso = (size_t)XRING_VPU_VP9_PP0_SCALE_OUT_COLBUF_PER_COL * (size_t)tile_cols;
            if (i_ppr_w == 0u || i_ppr_w != i_ppr_r || (i_ppr_w & 63u) != 0u ||
                i_psc_w == 0u || i_psc_w != i_psc_r || (i_psc_w & 63u) != 0u ||
                i_pso_w == 0u || i_pso_w != i_pso_r || (i_pso_w & 63u) != 0u ||
                !mock_find_buf_range(m, i_ppr_w, need_ppr) ||
                !mock_find_buf_range(m, i_psc_w, need_psc) ||
                !mock_find_buf_range(m, i_pso_w, need_pso)) {
                mock_set_fail(m, -EFAULT, "multi-tile missing/unaligned/undersized PP reorder or colbuf DMA-BUF");
                return;
            }
            if (iova_ranges_overlap(i_ppr_w, need_ppr, i_psc_w, need_psc) ||
                iova_ranges_overlap(i_ppr_w, need_ppr, i_pso_w, need_pso) ||
                iova_ranges_overlap(i_psc_w, need_psc, i_pso_w, need_pso) ||
                iova_ranges_overlap(i_ppr_w, need_ppr, i_py, need_py) ||
                iova_ranges_overlap(i_psc_w, need_psc, i_py, need_py) ||
                iova_ranges_overlap(i_pso_w, need_pso, i_py, need_py) ||
                iova_ranges_overlap(i_ppr_w, need_ppr, i_pc, need_pc) ||
                iova_ranges_overlap(i_psc_w, need_psc, i_pc, need_pc) ||
                iova_ranges_overlap(i_pso_w, need_pso, i_pc, need_pc)) {
                mock_set_fail(m, -EINVAL, "multi-tile PP reorder/colbuf DMA-BUF overlap");
                return;
            }
        }

        /* Verify 0x103 16-byte tile_info layout (rejects legacy G2 4-byte {u16,u16}!). */
        {
            const uint8_t *tva = b_tile->va + (size_t)(i_tile - b_tile->iova);
            uint32_t expected_tile_bytes = strm_len - lead_bytes;
            uint32_t t0_w = read_le32(tva + 0u);
            uint32_t t0_h = read_le32(tva + 4u);
            uint32_t t0_s = read_le32(tva + 8u);
            uint32_t t0_e = read_le32(tva + 12u);

            m->last_tile_info_head[0] = t0_w;
            m->last_tile_info_head[1] = t0_h;
            m->last_tile_info_head[2] = t0_s;
            m->last_tile_info_head[3] = t0_e;

            if (tile_e == 0u) {
                if (t0_w != sb_cols || t0_h != sb_rows || t0_s != 0u ||
                    t0_e != expected_tile_bytes) {
                    mock_set_fail(m, -EINVAL,
                                  "tile_info 0x103 single-tile 16B mismatch (legacy 4B or backup leak)");
                    return;
                }
            } else {
                uint32_t prev_end = 0u;
                uint32_t max_entries = tile_cols * tile_rows;
                uint32_t ti = 0u;
                uint32_t area_sb = 0u;

                while (ti < max_entries) {
                    const uint8_t *ep = tva + (size_t)ti * 16u;
                    uint32_t ew = read_le32(ep + 0u);
                    uint32_t eh = read_le32(ep + 4u);
                    uint32_t es = read_le32(ep + 8u);
                    uint32_t ee = read_le32(ep + 12u);
                    if (ew == 0u && eh == 0u && es == 0u && ee == 0u)
                        break;
                    if (ew == 0u || eh == 0u || ew > sb_cols || eh > sb_rows ||
                        es != prev_end || ee <= es || ee > expected_tile_bytes) {
                        mock_set_fail(m, -EINVAL, "tile_info 0x103 multi-tile 16B entry invalid");
                        return;
                    }
                    area_sb += ew * eh;
                    prev_end = ee;
                    ti++;
                }
                if (ti == 0u || prev_end != expected_tile_bytes || area_sb != sb_cols * sb_rows) {
                    mock_set_fail(m, -EINVAL, "tile_info 0x103 multi-tile coverage mismatch");
                    return;
                }
            }
        }

        /* Verify prob_tbl is populated & valid (no zero-prob kf_y[0] or skip/tx8). */
        {
            const uint8_t *pva = b_prob->va + (size_t)(i_prob - b_prob->iova);
            if (pva[0] != vp9_def_kf_y_mode[0] || pva[0x320] != vp9_def_kf_y_mode[8] ||
                pva[0x470] == 0u || pva[0x537] == 0u || pva[0x5A0] == 0u) {
                mock_set_fail(m, -EINVAL, "prob_tbl (swreg[172/173]) uninitialized or byte-swapped");
                return;
            }
        }

        /* Verify inter reference DMA-BUFs & scale regs. */
        if (!is_intra) {
            static const uint16_t y_msb[3] = { 66u, 74u, 76u };
            static const uint16_t c_msb[3] = { 100u, 108u, 110u };
            static const uint16_t mv_msb[3] = { 136u, 142u, 144u };
            uint64_t pdmv = get_iova_pair(r, 134u, 135u);
            if ((pdmv & 127u) != 0u || !mock_find_buf_range(m, pdmv, 128u)) {
                mock_set_fail(m, -EFAULT, "unmapped prev_dmv (swreg[134/135])");
                return;
            }
            for (k = 0u; k < 3u; k++) {
                uint32_t rw = (r[33u + k] >> 16) & 0xFFFFu;
                uint32_t rh = r[33u + k] & 0xFFFFu;
                uint32_t rsx = (r[36u + k] >> 16) & 0xFFFFu;
                uint32_t rsy = r[36u + k] & 0xFFFFu;
                uint32_t rystr = (r[42u + k] >> 16) & 0xFFFFu;
                uint32_t rcstr = r[42u + k] & 0xFFFFu;
                uint32_t er = calc_vp9_recon_stride(rw, (uint8_t)bd);
                uint64_t ryi = get_iova_pair(r, y_msb[k], (uint16_t)(y_msb[k] + 1u));
                uint64_t rci = get_iova_pair(r, c_msb[k], (uint16_t)(c_msb[k] + 1u));
                uint64_t rmi = get_iova_pair(r, mv_msb[k], (uint16_t)(mv_msb[k] + 1u));
                if (rw < XRING_VPU_VP9_MIN_DIM || rh < XRING_VPU_VP9_MIN_DIM ||
                    rw > XRING_VPU_VP9_MAX_DIM || rh > XRING_VPU_VP9_MAX_DIM ||
                    rystr != er || rcstr != er ||
                    rsx != (uint32_t)((((uint64_t)rw) << 14) / disp_w) ||
                    rsy != (uint32_t)((((uint64_t)rh) << 14) / disp_h) ||
                    !mock_find_buf_range(m, ryi, (size_t)er * (((rh + 7u) & ~7u) >> 2)) ||
                    !mock_find_buf_range(m, rci, (size_t)er * (((rh + 7u) & ~7u) >> 3)) ||
                    (rmi & 127u) != 0u || !mock_find_buf_range(m, rmi, 128u)) {
                    mock_set_fail(m, -EINVAL, "invalid inter reference regs or unmapped ref DMA-BUF");
                    return;
                }
            }
            vregs += 26u;
        }

        vregs += 30u;
        m->last_verified_regs = vregs;
        m->last_audit_passed = true;
        m->last_audit_errno = 0;
        (void)snprintf(m->last_audit_msg, sizeof(m->last_audit_msg), "OK");

        /* Emit deterministic synthetic output frame + optional ctx_counter probe counts. */
        {
            const uint8_t *sva = b_strm->va + (size_t)(i_strm - b_strm->iova) + lead_bytes;
            uint32_t seed = (uint32_t)sva[0] ^ (r[14] & 0xFFu) ^ (tile_cols << 4);
            uint8_t *py_va = b_py->va + (size_t)(i_py - b_py->iova);
            uint8_t *pc_va = b_pc->va + (size_t)(i_pc - b_pc->iova);
            mock_synth_output(py_va, pystr, pc_va, pcstr, disp_w, disp_h,
                              is_p010, m->submit_count, seed);
            if (m->inject_nonzero_ctx_counts) {
                uint8_t *cva = b_ctx->va + (size_t)(i_ctx - b_ctx->iova);
                /* Populate sample counts for coef[0][0][0][0][0] & skip[0] to exercise adapt. */
                write_le32(cva + 324u * 4u, 20u); /* skip[0] ct0=20 */
                write_le32(cva + 325u * 4u, 4u);  /* skip[0] ct1=4 */
                write_le32(cva + 436u * 4u, 12u); /* ZERO */
                write_le32(cva + 437u * 4u, 6u);  /* ONE */
                write_le32(cva + 438u * 4u, 2u);  /* TWO+ */
                write_le32(cva + 439u * 4u, 10u); /* EOB */
                write_le32(cva + 2740u * 4u, 30u);/* eob_branch */
            }
        }
    }
}

static int vp9_mock_open(void *ctx, const char *path)
{
    struct xring_vpu_vp9_mock_vdec *m = (struct xring_vpu_vp9_mock_vdec *)ctx;
    uint32_t i;

    (void)path;
    if (!m || !m->initialized)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    for (i = 0u; i < XRING_VPU_VP9_MOCK_MAX_FDS; i++) {
        if (!m->fd_open[i]) {
            m->fd_open[i] = true;
            pthread_mutex_unlock(&m->lock);
            return (int)(100u + i);
        }
    }
    pthread_mutex_unlock(&m->lock);
    return -EMFILE;
}

static int vp9_mock_close(void *ctx, int fd)
{
    struct xring_vpu_vp9_mock_vdec *m = (struct xring_vpu_vp9_mock_vdec *)ctx;
    uint32_t s;

    if (!m || !m->initialized)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    if (!mock_fd_valid(m, fd)) {
        pthread_mutex_unlock(&m->lock);
        return -EBADF;
    }
    m->fd_open[(uint32_t)(fd - 100)] = false;
    for (s = 0u; s < XRING_VPU_VP9_MOCK_MAX_SLOTS; s++) {
        if (m->slot_reserved[s] && m->slot_owner_fd[s] == fd) {
            m->slot_reserved[s] = false;
            m->slot_owner_fd[s] = -1;
        }
    }
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int vp9_mock_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    struct xring_vpu_vp9_mock_vdec *m = (struct xring_vpu_vp9_mock_vdec *)ctx;
    int rc = 0;

    if (!m || !m->initialized)
        return -EINVAL;
    if (req != XRING_VPU_IOC_RELEASE_OWNER && !arg)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    if (!mock_fd_valid(m, fd)) {
        pthread_mutex_unlock(&m->lock);
        return -EBADF;
    }

    if (req == XRING_VPU_IOC_GET_CMDBUF_PARAM) {
        struct xring_vpu_cmdbuf_mem_param *p = (struct xring_vpu_cmdbuf_mem_param *)arg;
        memset(p, 0, sizeof(*p));
        p->cmdbuf_unit_size = (uint16_t)XRING_VPU_VDEC_SLOT_BYTES;
        p->status_cmdbuf_unit_size = (uint16_t)XRING_VPU_VDEC_SLOT_BYTES;
        p->cmdbuf_total_size = XRING_VPU_VDEC_SLOT_BYTES * XRING_VPU_VP9_MOCK_MAX_SLOTS;
        p->status_cmdbuf_total_size = XRING_VPU_VDEC_SLOT_BYTES * XRING_VPU_VP9_MOCK_MAX_SLOTS;
        p->phy_status_cmdbuf_addr = UINT64_C(0x0000000180000000);
        p->vcmd_regbuf_total_size = XRING_VPU_VDEC_REGBUF_POOL_SIZE;
        p->vcmd_regbuf_unit_size = 4096u;
        p->base_ddr_addr = 0u;
    } else if (req == XRING_VPU_IOC_GET_VCMD_PARAM) {
        struct xring_vpu_vcmd_config_param *c = (struct xring_vpu_vcmd_config_param *)arg;
        uint16_t mod = c->module_type;
        memset(c, 0, sizeof(*c));
        c->module_type = mod;
        c->vcmd_hw_version_id = m->vcmd_hw_ver;
        c->vcmd_core_num = 1u;
        c->submodule_main_addr = m->main_off;
        c->submodule_axife_addr = m->axife_off;
        c->submodule_dec400_addr = XRING_VPU_SUBMOD_NONE;
        c->submodule_mmu_addr = XRING_VPU_SUBMOD_NONE;
        c->submodule_mmu_write_addr = XRING_VPU_SUBMOD_NONE;
    } else if (req == XRING_VPU_IOC_RESERVE_CMDBUF) {
        struct xring_vpu_vcmd_exchange_param *e = (struct xring_vpu_vcmd_exchange_param *)arg;
        uint32_t s;
        rc = -EBUSY;
        for (s = 0u; s < XRING_VPU_VP9_MOCK_MAX_SLOTS; s++) {
            if (!m->slot_reserved[s]) {
                m->slot_reserved[s] = true;
                m->slot_owner_fd[s] = fd;
                m->slot_cmdbuf_words[s] = 0u;
                memset(m->slot_status[s], 0, sizeof(m->slot_status[s]));
                e->cmdbuf_id = (uint16_t)s;
                m->reserve_count++;
                rc = 0;
                break;
            }
        }
    } else if (req == XRING_VPU_IOC_LINK_RUN_CMDBUF) {
        struct xring_vpu_vcmd_exchange_param *e = (struct xring_vpu_vcmd_exchange_param *)arg;
        if (e->cmdbuf_id >= XRING_VPU_VP9_MOCK_MAX_SLOTS ||
            !m->slot_reserved[e->cmdbuf_id] ||
            m->slot_owner_fd[e->cmdbuf_id] != fd) {
            rc = -EINVAL;
        } else {
            m->submit_count++;
            mock_audit_and_execute_locked(m, e->cmdbuf_id);
            memset(m->slot_status[e->cmdbuf_id], 0, sizeof(m->slot_status[e->cmdbuf_id]));
            m->slot_status[e->cmdbuf_id][0] = m->hw_id;
            if (!m->last_audit_passed) {
                m->slot_status[e->cmdbuf_id][1] = XRING_VPU_SWREG1_DEC_BUS_INT;
                rc = m->last_audit_errno ? m->last_audit_errno : -EINVAL;
            } else if (m->inject_swreg1 != 0u) {
                m->slot_status[e->cmdbuf_id][1] = m->inject_swreg1;
            } else {
                m->slot_status[e->cmdbuf_id][1] = XRING_VPU_SWREG1_DEC_RDY_INT;
            }
        }
    } else if (req == XRING_VPU_IOC_WAIT_CMDBUF) {
        struct xring_vpu_vcmd_wait_cmdbuf *w = (struct xring_vpu_vcmd_wait_cmdbuf *)arg;
        uint16_t id = w->id;
        if (id >= XRING_VPU_VP9_MOCK_MAX_SLOTS ||
            !m->slot_reserved[id] || m->slot_owner_fd[id] != fd) {
            rc = -EINVAL;
        } else if (m->inject_wait_errno != 0) {
            rc = m->inject_wait_errno;
        } else {
            w->exe_status = 0u;
            w->id = id;
            rc = 0;
        }
    } else if (req == XRING_VPU_IOC_RELEASE_CMDBUF) {
        uint16_t id = *(uint16_t *)arg;
        if (id >= XRING_VPU_VP9_MOCK_MAX_SLOTS ||
            !m->slot_reserved[id] || m->slot_owner_fd[id] != fd) {
            rc = -EINVAL;
        } else {
            m->slot_reserved[id] = false;
            m->slot_owner_fd[id] = -1;
            m->release_count++;
        }
    } else if (req == XRING_VPU_IOC_RELEASE_OWNER) {
        rc = 0;
    } else {
        rc = -ENOTTY;
    }

    pthread_mutex_unlock(&m->lock);
    return rc;
}

static int vp9_mock_read_regbuf(void *ctx, int fd, uint32_t byte_off, uint32_t *out_val)
{
    struct xring_vpu_vp9_mock_vdec *m = (struct xring_vpu_vp9_mock_vdec *)ctx;
    uint32_t bid_off;
    uint32_t id_off;

    if (!m || !m->initialized || !out_val)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    if (!mock_fd_valid(m, fd)) {
        pthread_mutex_unlock(&m->lock);
        return -EBADF;
    }
    id_off = (uint32_t)m->main_off;
    bid_off = id_off + XRING_VPU_HW_BUILD_ID_OFF;
    if (byte_off == XRING_VCMD_REGBUF_OFF_EXE_ID)
        *out_val = m->submit_count;
    else if (byte_off == id_off)
        *out_val = m->hw_id;
    else if (byte_off == bid_off)
        *out_val = m->hw_build_id;
    else
        *out_val = 0u;
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int vp9_mock_write_cmdbuf(void *ctx, int fd, uint16_t cmdbuf_id,
                                 const uint32_t *words, size_t word_count)
{
    struct xring_vpu_vp9_mock_vdec *m = (struct xring_vpu_vp9_mock_vdec *)ctx;

    if (!m || !m->initialized || !words || word_count == 0u ||
        word_count > XRING_VPU_VP9_VCMD_WORDS)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    if (!mock_fd_valid(m, fd)) {
        pthread_mutex_unlock(&m->lock);
        return -EBADF;
    }
    if (cmdbuf_id >= XRING_VPU_VP9_MOCK_MAX_SLOTS ||
        !m->slot_reserved[cmdbuf_id] || m->slot_owner_fd[cmdbuf_id] != fd) {
        pthread_mutex_unlock(&m->lock);
        return -EINVAL;
    }
    memcpy(m->slot_cmdbuf[cmdbuf_id], words, word_count * sizeof(uint32_t));
    m->slot_cmdbuf_words[cmdbuf_id] = word_count;
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int vp9_mock_read_status(void *ctx, int fd, uint16_t cmdbuf_id,
                                uint32_t status_inner_off,
                                uint32_t *out_words, size_t word_count)
{
    struct xring_vpu_vp9_mock_vdec *m = (struct xring_vpu_vp9_mock_vdec *)ctx;
    size_t n;

    (void)status_inner_off;
    if (!m || !m->initialized || !out_words || word_count == 0u)
        return -EINVAL;
    if (cmdbuf_id >= XRING_VPU_VP9_MOCK_MAX_SLOTS)
        return -EINVAL;
    n = (word_count < XRING_VPU_VDEC_STATUS_WORDS) ? word_count : XRING_VPU_VDEC_STATUS_WORDS;
    pthread_mutex_lock(&m->lock);
    if (!mock_fd_valid(m, fd)) {
        pthread_mutex_unlock(&m->lock);
        return -EBADF;
    }
    if (!m->slot_reserved[cmdbuf_id] || m->slot_owner_fd[cmdbuf_id] != fd) {
        pthread_mutex_unlock(&m->lock);
        return -EINVAL;
    }
    memcpy(out_words, m->slot_status[cmdbuf_id], n * sizeof(uint32_t));
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int vp9_mock_dma_open_ctx(void *ctx, const char *heap_path,
                                 const char *memmap_path, void **out_handle)
{
    struct xring_vpu_vp9_mock_vdec *m = (struct xring_vpu_vp9_mock_vdec *)ctx;

    (void)heap_path;
    (void)memmap_path;
    if (!m || !m->initialized || !out_handle)
        return -EINVAL;
    *out_handle = m;
    return 0;
}

static void vp9_mock_dma_close_ctx(void *ctx, void *handle)
{
    (void)ctx;
    (void)handle;
}

static int vp9_mock_dma_alloc(void *ctx, void *handle, size_t size,
                              uint32_t memmap_flag,
                              struct xring_vpu_dmabuf *out_buf)
{
    struct xring_vpu_vp9_mock_vdec *m = (struct xring_vpu_vp9_mock_vdec *)ctx;
    size_t alloc_sz = 0u;
    uint32_t i;
    uint8_t *va;

    if (out_buf) {
        memset(out_buf, 0, sizeof(*out_buf));
        out_buf->dmabuf_fd = -1;
    }
    if (!m || !m->initialized || handle != m || !out_buf || size == 0u ||
        !align_up_size(size, 4096u, &alloc_sz) || alloc_sz > XRING_VPU_VP9_MAX_DMABUF_BYTES)
        return -EINVAL;

    pthread_mutex_lock(&m->lock);
    m->alloc_count++;
    if (m->inject_alloc_fail_at != 0u && m->alloc_count == m->inject_alloc_fail_at) {
        m->alloc_count--;
        pthread_mutex_unlock(&m->lock);
        return -ENOMEM;
    }
    for (i = 0u; i < XRING_VPU_VP9_MOCK_MAX_BUFS; i++) {
        if (!m->bufs[i].in_use)
            break;
    }
    if (i >= XRING_VPU_VP9_MOCK_MAX_BUFS) {
        m->alloc_count--;
        pthread_mutex_unlock(&m->lock);
        return -ENOMEM;
    }
    va = (uint8_t *)calloc(1u, alloc_sz);
    if (!va) {
        m->alloc_count--;
        pthread_mutex_unlock(&m->lock);
        return -ENOMEM;
    }
    m->bufs[i].in_use = true;
    m->bufs[i].fd = m->next_buf_fd++;
    m->bufs[i].iova = m->next_iova;
    m->bufs[i].va = va;
    m->bufs[i].size = alloc_sz;
    m->bufs[i].flags = memmap_flag;
    m->bufs[i].sync_start_cnt = 0u;
    m->bufs[i].sync_end_cnt = 0u;
    m->next_iova += (uint64_t)alloc_sz + UINT64_C(0x10000); /* 64 KiB guard gap */

    out_buf->dmabuf_fd = m->bufs[i].fd;
    out_buf->size = alloc_sz;
    out_buf->iova = m->bufs[i].iova;
    out_buf->cpu_va = va;
    out_buf->mapped_iova = true;
    out_buf->memmap_flag = memmap_flag;
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int vp9_mock_dma_sync(void *ctx, void *handle,
                             struct xring_vpu_dmabuf *buf, uint64_t sync_flags)
{
    struct xring_vpu_vp9_mock_vdec *m = (struct xring_vpu_vp9_mock_vdec *)ctx;
    uint32_t i;

    if (!m || !m->initialized || handle != m || !buf || buf->dmabuf_fd < 0)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    m->sync_count++;
    if (m->inject_sync_fail_at != 0u && m->sync_count == m->inject_sync_fail_at) {
        pthread_mutex_unlock(&m->lock);
        return -EIO;
    }
    for (i = 0u; i < XRING_VPU_VP9_MOCK_MAX_BUFS; i++) {
        if (m->bufs[i].in_use && m->bufs[i].fd == buf->dmabuf_fd && m->bufs[i].iova == buf->iova) {
            if ((sync_flags & XRING_VPU_DMA_BUF_SYNC_END) != 0u)
                m->bufs[i].sync_end_cnt++;
            else
                m->bufs[i].sync_start_cnt++;
            pthread_mutex_unlock(&m->lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&m->lock);
    return -EBADF;
}

static void vp9_mock_dma_free(void *ctx, void *handle, struct xring_vpu_dmabuf *buf)
{
    struct xring_vpu_vp9_mock_vdec *m = (struct xring_vpu_vp9_mock_vdec *)ctx;
    uint32_t i;

    if (!m || !m->initialized || handle != m || !buf || buf->cpu_va == NULL)
        return;
    pthread_mutex_lock(&m->lock);
    for (i = 0u; i < XRING_VPU_VP9_MOCK_MAX_BUFS; i++) {
        if (m->bufs[i].in_use && m->bufs[i].fd == buf->dmabuf_fd &&
            m->bufs[i].va == (uint8_t *)buf->cpu_va) {
            free(m->bufs[i].va);
            memset(&m->bufs[i], 0, sizeof(m->bufs[i]));
            m->free_count++;
            break;
        }
    }
    memset(buf, 0, sizeof(*buf));
    buf->dmabuf_fd = -1;
    pthread_mutex_unlock(&m->lock);
}

XRING_VPU_API int xring_vpu_vp9_mock_vdec_init(struct xring_vpu_vp9_mock_vdec *m)
{
    uint32_t s;

    if (!m)
        return -EINVAL;
    memset(m, 0, sizeof(*m));
    if (pthread_mutex_init(&m->lock, NULL) != 0)
        return -ENOMEM;
    m->initialized = true;
    m->hw_id = XRING_VPU_VP9_HW_ID_VER_103;
    m->hw_build_id = XRING_VPU_HW_BUILD_ID_VC9000D;
    m->vcmd_hw_ver = XRING_VPU_VCMD_HW_VER_1_5_0;
    m->axife_off = XRING_VPU_VDEC_AXIFE_OFF;
    m->main_off = XRING_VPU_VDEC_MAIN_OFF;
    m->next_iova = UINT64_C(0x0000000210000000);
    m->next_buf_fd = 1000;
    for (s = 0u; s < XRING_VPU_VP9_MOCK_MAX_SLOTS; s++)
        m->slot_owner_fd[s] = -1;
    return 0;
}

XRING_VPU_API void xring_vpu_vp9_mock_vdec_destroy(struct xring_vpu_vp9_mock_vdec *m)
{
    uint32_t i;

    if (!m || !m->initialized)
        return;
    pthread_mutex_lock(&m->lock);
    for (i = 0u; i < XRING_VPU_VP9_MOCK_MAX_BUFS; i++) {
        if (m->bufs[i].in_use && m->bufs[i].va) {
            free(m->bufs[i].va);
            m->bufs[i].va = NULL;
            m->bufs[i].in_use = false;
        }
    }
    m->initialized = false;
    pthread_mutex_unlock(&m->lock);
    (void)pthread_mutex_destroy(&m->lock);
}

XRING_VPU_API void xring_vpu_vp9_mock_vdec_get_ops(struct xring_vpu_vp9_mock_vdec *m,
                                                   struct xring_vpu_dev_ops *out_dev_ops,
                                                   xring_vpu_read_status_fn *out_status_fn,
                                                   void **out_status_ctx,
                                                   struct xring_vpu_dmabuf_ops *out_dmabuf_ops)
{
    if (out_dev_ops) {
        memset(out_dev_ops, 0, sizeof(*out_dev_ops));
        out_dev_ops->open_fn = vp9_mock_open;
        out_dev_ops->close_fn = vp9_mock_close;
        out_dev_ops->ioctl_fn = vp9_mock_ioctl;
        out_dev_ops->read_regbuf_fn = vp9_mock_read_regbuf;
        out_dev_ops->write_cmdbuf_fn = vp9_mock_write_cmdbuf;
        out_dev_ops->user_ctx = m;
    }
    if (out_status_fn)
        *out_status_fn = vp9_mock_read_status;
    if (out_status_ctx)
        *out_status_ctx = m;
    if (out_dmabuf_ops) {
        memset(out_dmabuf_ops, 0, sizeof(*out_dmabuf_ops));
        out_dmabuf_ops->open_ctx_fn = vp9_mock_dma_open_ctx;
        out_dmabuf_ops->close_ctx_fn = vp9_mock_dma_close_ctx;
        out_dmabuf_ops->alloc_and_map_fn = vp9_mock_dma_alloc;
        out_dmabuf_ops->sync_fn = vp9_mock_dma_sync;
        out_dmabuf_ops->unmap_and_free_fn = vp9_mock_dma_free;
        out_dmabuf_ops->user_ctx = m;
    }
}

/* =========================================================================
 * End-to-end single-frame & multi-frame (8-slot DPB) VP9 decode
 * ========================================================================= */

struct vp9_dpb_pic {
    bool     allocated;
    uint32_t ref_count;
    uint32_t width;
    uint32_t height;
    uint8_t  bit_depth;
    uint32_t recon_stride;
    uint32_t pp0_ystride;
    uint32_t pp0_cstride;
    struct xring_vpu_dmabuf recon_y;
    struct xring_vpu_dmabuf recon_c;
    struct xring_vpu_dmabuf dmv;
    uint8_t *packed_pixels; /* cached packed NV12/P010 for show_existing_frame */
    size_t   packed_bytes;
};

#define VP9_DPB_POOL_MAX 10u /* 8 DPB slots + 1 prev_dmv + 1 current output */

struct vp9_slot_build_ctx {
    const struct xring_vpu_vp9_reg_image *regs;
    uint16_t axife_off;
    uint16_t main_off;
};

static int build_vp9_for_slot(void *build_ctx, uint16_t cmdbuf_id,
                              uint64_t status_slot_iova,
                              uint32_t *out_words, size_t max_words,
                              size_t *out_word_count)
{
    const struct vp9_slot_build_ctx *bc = (const struct vp9_slot_build_ctx *)build_ctx;

    (void)cmdbuf_id;
    return xring_vpu_vp9_build_vcmd(bc->regs, bc->axife_off, bc->main_off,
                                    status_slot_iova, out_words, max_words, out_word_count);
}

static int dma_alloc_tracked(const struct xring_vpu_dmabuf_ops *ops,
                             void *dma_handle,
                             size_t sz, struct xring_vpu_dmabuf *b,
                             uint32_t *alloc_cnt)
{
    int rc;

    memset(b, 0, sizeof(*b));
    b->dmabuf_fd = -1;
    rc = ops->alloc_and_map_fn(ops->user_ctx, dma_handle, sz,
                               XRING_VPU_MEMMAP_FLAG_DEC, b);
    if (rc == 0)
        (*alloc_cnt)++;
    return rc;
}

static void dma_free_tracked(const struct xring_vpu_dmabuf_ops *ops,
                             void *dma_handle,
                             struct xring_vpu_dmabuf *b,
                             uint32_t *free_cnt)
{
    if (b && b->cpu_va != NULL) {
        ops->unmap_and_free_fn(ops->user_ctx, dma_handle, b);
        (*free_cnt)++;
        b->cpu_va = NULL;
        b->dmabuf_fd = -1;
        b->mapped_iova = false;
        b->size = 0u;
        b->iova = 0u;
    }
}

static int dma_sync_write_zero(const struct xring_vpu_dmabuf_ops *ops,
                               void *dma_handle,
                               struct xring_vpu_dmabuf *b,
                               size_t nbytes)
{
    int rc;

    rc = ops->sync_fn(ops->user_ctx, dma_handle, b,
                      XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_WRITE);
    if (rc != 0)
        return rc;
    memset(b->cpu_va, 0, nbytes);
    return ops->sync_fn(ops->user_ctx, dma_handle, b,
                        XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
}

static void copy_pp0_to_packed(const uint8_t *y_va, uint32_t ystr,
                               const uint8_t *c_va, uint32_t cstr,
                               uint32_t disp_w, uint32_t disp_h,
                               size_t bpp, uint8_t *dst)
{
    size_t row_bytes = (size_t)disp_w * bpp;
    uint32_t r;

    for (r = 0u; r < disp_h; r++)
        memcpy(dst + (size_t)r * row_bytes, y_va + (size_t)r * ystr, row_bytes);
    dst += (size_t)disp_h * row_bytes;
    for (r = 0u; r < (disp_h >> 1); r++)
        memcpy(dst + (size_t)r * row_bytes, c_va + (size_t)r * cstr, row_bytes);
}

static int validate_and_resolve_ops(const struct xring_vpu_vp9_decode_opts *opts,
                                    struct xring_vpu_vp9_mock_vdec **owned_mock,
                                    struct xring_vpu_dev_ops *dev_ops,
                                    xring_vpu_read_status_fn *status_fn,
                                    void **status_ctx,
                                    struct xring_vpu_dmabuf_ops *dma_ops,
                                    bool *out_mock_used)
{
    bool has_dev = (opts->dev_ops != NULL);
    bool has_dma = (opts->dmabuf_ops != NULL);
    bool has_st  = (opts->read_status_fn != NULL);

    *owned_mock = NULL;
    *out_mock_used = false;

    if (opts->mock_mode) {
        /* Strictly forbid partial custom ops in mock_mode (zero POSIX fallback!). */
        if (has_dev || has_dma || has_st) {
            if (!has_dev || !has_dma || !has_st)
                return -EINVAL;
            *dev_ops = *opts->dev_ops;
            *dma_ops = *opts->dmabuf_ops;
            *status_fn = opts->read_status_fn;
            *status_ctx = opts->status_ctx;
            if (!dev_ops->open_fn || !dev_ops->close_fn || !dev_ops->ioctl_fn ||
                !dev_ops->read_regbuf_fn || !dev_ops->write_cmdbuf_fn ||
                !dma_ops->open_ctx_fn || !dma_ops->close_ctx_fn ||
                !dma_ops->alloc_and_map_fn || !dma_ops->sync_fn || !dma_ops->unmap_and_free_fn)
                return -EINVAL;
        } else {
            struct xring_vpu_vp9_mock_vdec *m =
                (struct xring_vpu_vp9_mock_vdec *)calloc(1u, sizeof(*m));
            if (!m)
                return -ENOMEM;
            if (xring_vpu_vp9_mock_vdec_init(m) != 0) {
                free(m);
                return -ENOMEM;
            }
            xring_vpu_vp9_mock_vdec_get_ops(m, dev_ops, status_fn, status_ctx, dma_ops);
            *owned_mock = m;
        }
        *out_mock_used = true;
        return 0;
    }

    /* Non-mock mode: forbid mixing partial mock status with missing dev/dma ops. */
    if ((has_dev && !has_dma) || (!has_dev && has_dma) || (has_st && !has_dev))
        return -EINVAL;
    if (has_dev) {
        *dev_ops = *opts->dev_ops;
        *dma_ops = *opts->dmabuf_ops;
        *status_fn = opts->read_status_fn;
        *status_ctx = opts->status_ctx;
    } else {
        xring_vpu_posix_dev_ops(dev_ops);
        xring_vpu_posix_dmabuf_ops(dma_ops);
        *status_fn = NULL;
        *status_ctx = NULL;
    }
    if (!dev_ops->open_fn || !dev_ops->close_fn || !dev_ops->ioctl_fn ||
        !dev_ops->read_regbuf_fn || !dev_ops->write_cmdbuf_fn ||
        !dma_ops->open_ctx_fn || !dma_ops->close_ctx_fn ||
        !dma_ops->alloc_and_map_fn || !dma_ops->sync_fn || !dma_ops->unmap_and_free_fn)
        return -EINVAL;
    return 0;
}

static void release_dpb_pic(const struct xring_vpu_dmabuf_ops *ops,
                            void *dma_handle,
                            struct vp9_dpb_pic *pic,
                            uint32_t *free_cnt)
{
    if (!pic || !pic->allocated)
        return;
    free(pic->packed_pixels);
    pic->packed_pixels = NULL;
    pic->packed_bytes = 0u;
    dma_free_tracked(ops, dma_handle, &pic->dmv, free_cnt);
    dma_free_tracked(ops, dma_handle, &pic->recon_c, free_cnt);
    dma_free_tracked(ops, dma_handle, &pic->recon_y, free_cnt);
    pic->allocated = false;
    pic->ref_count = 0u;
}

static int find_free_dpb_pic(struct vp9_dpb_pic pool[VP9_DPB_POOL_MAX])
{
    int i;
    for (i = 0; i < (int)VP9_DPB_POOL_MAX; i++) {
        if (!pool[i].allocated)
            return i;
    }
    return -1;
}

static int vp9_decode_internal(const uint8_t *data, size_t data_len,
                               const struct xring_vpu_vp9_decode_opts *opts,
                               bool single_frame_mode,
                               uint8_t **out_pixels, size_t *out_bytes,
                               struct xring_vpu_vp9_decode_result *out_res)
{
    struct xring_vpu_vp9_decode_opts def_opts;
    struct xring_vpu_vp9_decode_result *res = NULL;
    struct xring_vpu_vp9_parser_state *pst = NULL;
    struct xring_vpu_vp9_frame *fr = NULL;
    struct xring_vpu_vp9_reg_image *rimg = NULL;
    struct xring_vpu_vp9_mock_vdec *owned_mock = NULL;
    struct xring_vpu_dev_ops dev_ops;
    struct xring_vpu_dmabuf_ops dma_ops;
    void *dma_handle = NULL;
    xring_vpu_read_status_fn status_fn = NULL;
    void *status_ctx = NULL;
    struct xring_vpu_session sess;
    bool sess_init = false;
    bool sess_open = false;
    const char *vdec_path;
    const char *memmap_path;
    const char *heap_path;
    struct xring_vpu_dmabuf b_strm, b_misc, b_ctx, b_seg, b_sync, b_te, b_fc, b_lan, b_py, b_pc;
    struct xring_vpu_dmabuf b_pp_reord, b_pp_scol, b_pp_sout;
    struct vp9_dpb_pic pool[VP9_DPB_POOL_MAX];
    int dpb_map[XRING_VPU_VP9_DPB_SLOTS];
    int prev_pic_idx = -1;
    uint8_t *accum = NULL;
    size_t accum_len = 0u;
    size_t accum_cap = 0u;
    size_t cursor = 0u;
    bool is_ivf;
    uint32_t max_frames;
    uint32_t first_w = 0u, first_h = 0u;
    uint32_t shown_ystride = 0u, shown_cstride = 0u;
    size_t shown_frame_bytes = 0u;
    uint8_t first_bd = 0u;
    int rc = 0;
    uint32_t i;

    if (out_pixels)
        *out_pixels = NULL;
    if (out_bytes)
        *out_bytes = 0u;
    if (out_res)
        memset(out_res, 0, sizeof(*out_res));
    if (!data || data_len == 0u || !out_pixels || !out_bytes)
        return -EINVAL;
    if (data_len > XRING_VPU_VP9_MAX_STREAM_BYTES)
        return -EFBIG;

    if (!opts) {
        memset(&def_opts, 0, sizeof(def_opts));
        opts = &def_opts;
    }

    memset(&sess, 0, sizeof(sess));
    memset(&b_strm, 0, sizeof(b_strm));
    memset(&b_misc, 0, sizeof(b_misc));
    memset(&b_ctx, 0, sizeof(b_ctx));
    memset(&b_seg, 0, sizeof(b_seg));
    memset(&b_sync, 0, sizeof(b_sync));
    memset(&b_te, 0, sizeof(b_te));
    memset(&b_fc, 0, sizeof(b_fc));
    memset(&b_lan, 0, sizeof(b_lan));
    memset(&b_py, 0, sizeof(b_py));
    memset(&b_pc, 0, sizeof(b_pc));
    memset(&b_pp_reord, 0, sizeof(b_pp_reord));
    memset(&b_pp_scol, 0, sizeof(b_pp_scol));
    memset(&b_pp_sout, 0, sizeof(b_pp_sout));
    memset(pool, 0, sizeof(pool));
    for (i = 0u; i < XRING_VPU_VP9_DPB_SLOTS; i++)
        dpb_map[i] = -1;

    res = (struct xring_vpu_vp9_decode_result *)calloc(1u, sizeof(*res));
    pst = (struct xring_vpu_vp9_parser_state *)calloc(1u, sizeof(*pst));
    fr = (struct xring_vpu_vp9_frame *)calloc(1u, sizeof(*fr));
    rimg = (struct xring_vpu_vp9_reg_image *)calloc(1u, sizeof(*rimg));
    if (!res || !pst || !fr || !rimg) {
        rc = -ENOMEM;
        goto cleanup_mem;
    }
    xring_vpu_vp9_parser_state_init(pst);

    rc = validate_and_resolve_ops(opts, &owned_mock, &dev_ops,
                                  &status_fn, &status_ctx, &dma_ops,
                                  &res->mock_used);
    if (rc != 0)
        goto cleanup_mem;

    vdec_path = opts->vdec_dev_path ? opts->vdec_dev_path : "/dev/xring_vdec";
    memmap_path = opts->memmap_dev_path ? opts->memmap_dev_path : "/dev/xring_vpu_memmap";
    heap_path = (opts->dma_heap_path && opts->dma_heap_path[0] != '\0')
                    ? opts->dma_heap_path
                    : NULL;
    max_frames = single_frame_mode
                     ? 1u
                     : ((opts->max_frames > 0u && opts->max_frames <= XRING_VPU_VP9_MAX_STREAM_FRAMES)
                            ? opts->max_frames
                            : XRING_VPU_VP9_MAX_STREAM_FRAMES);

    is_ivf = looks_like_ivf(data, data_len);
    if (is_ivf) {
        res->container = XRING_VPU_VP9_CONTAINER_IVF;
        rc = xring_vpu_vp9_parse_ivf_header(data, data_len, &res->ivf);
        if (rc != 0)
            goto cleanup_mem;
        cursor = res->ivf.header_len;
    } else {
        res->container = XRING_VPU_VP9_CONTAINER_RAW;
    }

    /* Validate first packet before touching device so bad files fail cleanly without open(). */
    {
        struct xring_vpu_vp9_ivf_frame_span probe_sp;
        struct xring_vpu_vp9_subframe_span probe_subs[XRING_VPU_VP9_MAX_SUPERFRAME_FRAMES];
        size_t probe_cursor = cursor;
        size_t probe_cnt = 0u;
        bool probe_sf = false;
        struct xring_vpu_vp9_buf_layout probe_lay;

        if (is_ivf) {
            int prc = xring_vpu_vp9_next_ivf_frame(data, data_len, &probe_cursor, &probe_sp);
            if (prc <= 0) {
                rc = (prc == 0) ? -EBADMSG : prc;
                goto cleanup_mem;
            }
            if (single_frame_mode && opts->strict_single_frame && probe_cursor < data_len) {
                rc = -ENOTSUP;
                goto cleanup_mem;
            }
        } else {
            probe_sp.offset = 0u;
            probe_sp.size = (uint32_t)data_len;
        }
        rc = xring_vpu_vp9_unpack_superframe(data + probe_sp.offset, probe_sp.size,
                                             probe_subs, XRING_VPU_VP9_MAX_SUPERFRAME_FRAMES,
                                             &probe_cnt, &probe_sf);
        if (rc != 0)
            goto cleanup_mem;
        if (single_frame_mode && probe_cnt != 1u) {
            rc = -ENOTSUP;
            goto cleanup_mem;
        }
        rc = xring_vpu_vp9_parse_frame(data + probe_sp.offset + probe_subs[0].offset,
                                       probe_subs[0].size, pst, fr);
        if (rc != 0)
            goto cleanup_mem;
        if (fr->show_existing_frame || (!fr->is_keyframe && !fr->intra_only)) {
            rc = single_frame_mode ? -ENOTSUP : -EBADMSG;
            goto cleanup_mem;
        }
        if (single_frame_mode && !fr->show_frame) {
            rc = -ENOTSUP;
            goto cleanup_mem;
        }
        rc = xring_vpu_vp9_calc_buf_layout(fr, opts->out_fmt, opts->pp0_stride_align, &probe_lay);
        if (rc != 0)
            goto cleanup_mem;
    }

    /* Open VDEC session & verify healthy hw_build_id (0x1fde). */
    rc = xring_vpu_session_init(&sess, &dev_ops,
                                opts->owner_tag ? opts->owner_tag : UINT64_C(0x5650393044454330));
    if (rc != 0)
        goto cleanup_mem;
    sess_init = true;
    rc = xring_vpu_session_open(&sess, vdec_path, XRING_VCMD_MOD_DECODER, &res->health);
    if (rc != 0)
        goto cleanup_all;
    sess_open = true;

    rc = dma_ops.open_ctx_fn(dma_ops.user_ctx, heap_path, memmap_path, &dma_handle);
    if (rc != 0)
        goto cleanup_all;

    /* Allocate fixed-size shared auxiliary buffers once per stream. */
    rc = dma_alloc_tracked(&dma_ops, dma_handle, 16384u, &b_misc,
                           &res->dmabufs_allocated);
    if (rc != 0)
        goto cleanup_all;
    rc = dma_alloc_tracked(&dma_ops, dma_handle, 16384u, &b_ctx,
                           &res->dmabufs_allocated);
    if (rc != 0)
        goto cleanup_all;
    rc = dma_alloc_tracked(&dma_ops, dma_handle, XRING_VPU_VP9_MULTICORE_SYNC_BYTES,
                           &b_sync, &res->dmabufs_allocated);
    if (rc != 0)
        goto cleanup_all;
    rc = dma_alloc_tracked(&dma_ops, dma_handle, 4096u, &b_lan,
                           &res->dmabufs_allocated);
    if (rc != 0)
        goto cleanup_all;
    rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_lan, b_lan.size);
    if (rc != 0)
        goto cleanup_all;

    for (;;) {
        struct xring_vpu_vp9_ivf_frame_span ivf_sp;
        struct xring_vpu_vp9_subframe_span subs[XRING_VPU_VP9_MAX_SUPERFRAME_FRAMES];
        size_t sub_cnt = 0u;
        bool was_sf = false;
        size_t s;

        if (res->frames_output >= max_frames)
            break;

        if (is_ivf) {
            int nrc = xring_vpu_vp9_next_ivf_frame(data, data_len, &cursor, &ivf_sp);
            if (nrc == 0)
                break;
            if (nrc < 0) {
                rc = nrc;
                goto cleanup_all;
            }
        } else {
            if (res->packets_read > 0u)
                break;
            ivf_sp.offset = 0u;
            ivf_sp.size = (uint32_t)data_len;
            ivf_sp.pts = 0u;
        }
        res->packets_read++;

        rc = xring_vpu_vp9_unpack_superframe(data + ivf_sp.offset, ivf_sp.size,
                                             subs, XRING_VPU_VP9_MAX_SUPERFRAME_FRAMES,
                                             &sub_cnt, &was_sf);
        if (rc != 0)
            goto cleanup_all;
        if (was_sf)
            res->superframes_unpacked++;

        for (s = 0u; s < sub_cnt; s++) {
            const uint8_t *raw = data + ivf_sp.offset + subs[s].offset;
            size_t raw_len = subs[s].size;
            struct xring_vpu_vp9_buf_layout lay;
            struct xring_vpu_vp9_hw_bufs hbufs;
            size_t need_strm = 0u;
            int cur_idx;
            struct vp9_dpb_pic *cur_pic;
            uint8_t *frame_px = NULL;
            bool adapted = false;

            if (res->frames_output >= max_frames)
                break;

            rc = xring_vpu_vp9_parse_frame(raw, raw_len, pst, fr);
            if (rc != 0)
                goto cleanup_all;

            /* show_existing_frame: output cached DPB pixels without submitting HW job. */
            if (fr->show_existing_frame) {
                int slot_pic = dpb_map[fr->frame_to_show_map_idx & 7u];
                struct vp9_dpb_pic *sp;
                size_t new_len;
                if (slot_pic < 0 || !pool[slot_pic].allocated || !pool[slot_pic].packed_pixels) {
                    rc = -EBADMSG;
                    goto cleanup_all;
                }
                sp = &pool[slot_pic];
                if (first_w == 0u) {
                    first_w = sp->width;
                    first_h = sp->height;
                    shown_ystride = sp->pp0_ystride;
                    shown_cstride = sp->pp0_cstride;
                    shown_frame_bytes = sp->packed_bytes;
                } else if (sp->width != first_w || sp->height != first_h) {
                    rc = -ENOTSUP;
                    goto cleanup_all;
                }
                if (!add_size_checked(accum_len, sp->packed_bytes, &new_len) ||
                    new_len > XRING_VPU_VP9_MAX_STREAM_OUT_BYTES) {
                    rc = -EOVERFLOW;
                    goto cleanup_all;
                }
                if (new_len > accum_cap) {
                    size_t nc = (accum_cap == 0u) ? new_len : accum_cap;
                    uint8_t *nb;
                    while (nc < new_len) {
                        if (!mul_size_checked(nc, 2u, &nc)) {
                            nc = new_len;
                            break;
                        }
                    }
                    if (nc > XRING_VPU_VP9_MAX_STREAM_OUT_BYTES)
                        nc = new_len;
                    nb = (uint8_t *)realloc(accum, nc);
                    if (!nb) {
                        rc = -ENOMEM;
                        goto cleanup_all;
                    }
                    accum = nb;
                    accum_cap = nc;
                }
                memcpy(accum + accum_len, sp->packed_pixels, sp->packed_bytes);
                accum_len = new_len;
                res->show_existing_frames++;
                res->frames_output++;
                if (res->frames_recorded < XRING_VPU_VP9_RESULT_MAX_FRAMES) {
                    struct xring_vpu_vp9_frame_summary *sm = &res->frames[res->frames_recorded++];
                    memset(sm, 0, sizeof(*sm));
                    sm->frame_index = res->frames_decoded + res->show_existing_frames - 1u;
                    sm->profile = fr->profile;
                    sm->bit_depth = sp->bit_depth;
                    sm->show_existing_frame = 1u;
                    sm->show_frame = 1u;
                    sm->frame_to_show_map_idx = fr->frame_to_show_map_idx;
                    sm->width = sp->width;
                    sm->height = sp->height;
                }
                continue;
            }

            if (single_frame_mode && ((!fr->is_keyframe && !fr->intra_only) || !fr->show_frame)) {
                rc = -ENOTSUP;
                goto cleanup_all;
            }

            if (first_bd == 0u) {
                first_bd = fr->bit_depth;
            } else if (fr->bit_depth != first_bd) {
                rc = -ENOTSUP;
                goto cleanup_all;
            }
            rc = xring_vpu_vp9_calc_buf_layout(fr, opts->out_fmt, opts->pp0_stride_align, &lay);
            if (rc != 0)
                goto cleanup_all;
            if (fr->show_frame) {
                if (first_w == 0u) {
                    first_w = fr->display_width;
                    first_h = fr->display_height;
                    shown_ystride = lay.pp0_ystride;
                    shown_cstride = lay.pp0_cstride;
                    shown_frame_bytes = lay.pp0_packed_bytes;
                } else if (!single_frame_mode &&
                           (fr->display_width != first_w || fr->display_height != first_h)) {
                    /* Tight concatenated raw output requires uniform shown frame dimensions. */
                    rc = -ENOTSUP;
                    goto cleanup_all;
                }
            }

            /* Grow dynamic per-stream scratch DMA-BUFs on demand. */
            if (!add_size_checked(raw_len, XRING_VPU_VP9_STREAM_TAIL_GUARD, &need_strm) ||
                !align_up_size(need_strm, 4096u, &need_strm)) {
                rc = -EOVERFLOW;
                goto cleanup_all;
            }
            if (b_strm.size < need_strm) {
                dma_free_tracked(&dma_ops, dma_handle, &b_strm, &res->dmabufs_freed);
                rc = dma_alloc_tracked(&dma_ops, dma_handle, need_strm, &b_strm,
                                       &res->dmabufs_allocated);
                if (rc != 0)
                    goto cleanup_all;
            }
            {
                bool seg_need_zero = (fr->is_keyframe != 0u || fr->intra_only != 0u ||
                                      fr->error_resilient_mode != 0u ||
                                      (pst->has_prev_frame != 0u &&
                                       (pst->prev_width != fr->display_width ||
                                        pst->prev_height != fr->display_height)));
                if (b_seg.size < lay.seg_map_alloc_bytes) {
                    dma_free_tracked(&dma_ops, dma_handle, &b_seg, &res->dmabufs_freed);
                    rc = dma_alloc_tracked(&dma_ops, dma_handle, lay.seg_map_alloc_bytes,
                                           &b_seg, &res->dmabufs_allocated);
                    if (rc != 0)
                        goto cleanup_all;
                    seg_need_zero = true;
                }
                /* Clear double-buffered segment map on GOP reset / resolution change
                 * (VP9 v0.6 Sec 6.2.10 & libvpudec Vp9AsicRun 0xfb85c..0xfb868). */
                if (seg_need_zero) {
                    rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_seg, b_seg.size);
                    if (rc != 0)
                        goto cleanup_all;
                }
            }
            if (fr->log2_tile_cols > 0u || !opts->zero_single_tile_aux_regs) {
                if (b_te.size < lay.tile_edge_alloc_bytes) {
                    dma_free_tracked(&dma_ops, dma_handle, &b_te, &res->dmabufs_freed);
                    rc = dma_alloc_tracked(&dma_ops, dma_handle,
                                           lay.tile_edge_alloc_bytes, &b_te,
                                           &res->dmabufs_allocated);
                    if (rc != 0)
                        goto cleanup_all;
                    rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_te, b_te.size);
                    if (rc != 0)
                        goto cleanup_all;
                }
                if (b_fc.size < lay.filter_ctrl_alloc_bytes) {
                    dma_free_tracked(&dma_ops, dma_handle, &b_fc, &res->dmabufs_freed);
                    rc = dma_alloc_tracked(&dma_ops, dma_handle,
                                           lay.filter_ctrl_alloc_bytes, &b_fc,
                                           &res->dmabufs_allocated);
                    if (rc != 0)
                        goto cleanup_all;
                    rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_fc, b_fc.size);
                    if (rc != 0)
                        goto cleanup_all;
                }
            }
            if (fr->tile_cols > 1u) {
                if (b_pp_reord.size < lay.pp_tile_reorder_alloc_bytes) {
                    dma_free_tracked(&dma_ops, dma_handle, &b_pp_reord, &res->dmabufs_freed);
                    rc = dma_alloc_tracked(&dma_ops, dma_handle,
                                           lay.pp_tile_reorder_alloc_bytes, &b_pp_reord,
                                           &res->dmabufs_allocated);
                    if (rc != 0)
                        goto cleanup_all;
                    rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_pp_reord, b_pp_reord.size);
                    if (rc != 0)
                        goto cleanup_all;
                }
                if (b_pp_scol.size < lay.pp0_scale_colbuf_alloc_bytes) {
                    dma_free_tracked(&dma_ops, dma_handle, &b_pp_scol, &res->dmabufs_freed);
                    rc = dma_alloc_tracked(&dma_ops, dma_handle,
                                           lay.pp0_scale_colbuf_alloc_bytes, &b_pp_scol,
                                           &res->dmabufs_allocated);
                    if (rc != 0)
                        goto cleanup_all;
                    rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_pp_scol, b_pp_scol.size);
                    if (rc != 0)
                        goto cleanup_all;
                }
                if (b_pp_sout.size < lay.pp0_scale_out_colbuf_alloc_bytes) {
                    dma_free_tracked(&dma_ops, dma_handle, &b_pp_sout, &res->dmabufs_freed);
                    rc = dma_alloc_tracked(&dma_ops, dma_handle,
                                           lay.pp0_scale_out_colbuf_alloc_bytes, &b_pp_sout,
                                           &res->dmabufs_allocated);
                    if (rc != 0)
                        goto cleanup_all;
                    rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_pp_sout, b_pp_sout.size);
                    if (rc != 0)
                        goto cleanup_all;
                }
            }
            if (b_py.size < lay.pp0_y_alloc_bytes) {
                dma_free_tracked(&dma_ops, dma_handle, &b_py, &res->dmabufs_freed);
                rc = dma_alloc_tracked(&dma_ops, dma_handle, lay.pp0_y_alloc_bytes,
                                       &b_py, &res->dmabufs_allocated);
                if (rc != 0)
                    goto cleanup_all;
            }
            if (b_pc.size < lay.pp0_c_alloc_bytes) {
                dma_free_tracked(&dma_ops, dma_handle, &b_pc, &res->dmabufs_freed);
                rc = dma_alloc_tracked(&dma_ops, dma_handle, lay.pp0_c_alloc_bytes,
                                       &b_pc, &res->dmabufs_allocated);
                if (rc != 0)
                    goto cleanup_all;
            }

            /* Allocate current frame DPB picture entry (recon_y, recon_c, dmv). */
            cur_idx = find_free_dpb_pic(pool);
            if (cur_idx < 0) {
                rc = -ENOMEM;
                goto cleanup_all;
            }
            cur_pic = &pool[cur_idx];
            memset(cur_pic, 0, sizeof(*cur_pic));
            cur_pic->allocated = true;
            cur_pic->width = fr->display_width;
            cur_pic->height = fr->display_height;
            cur_pic->bit_depth = fr->bit_depth;
            cur_pic->recon_stride = lay.recon_stride_bytes;
            cur_pic->pp0_ystride = lay.pp0_ystride;
            cur_pic->pp0_cstride = lay.pp0_cstride;
            rc = dma_alloc_tracked(&dma_ops, dma_handle, lay.recon_y_alloc_bytes,
                                   &cur_pic->recon_y, &res->dmabufs_allocated);
            if (rc == 0)
                rc = dma_alloc_tracked(&dma_ops, dma_handle, lay.recon_c_alloc_bytes,
                                       &cur_pic->recon_c, &res->dmabufs_allocated);
            if (rc == 0)
                rc = dma_alloc_tracked(&dma_ops, dma_handle, lay.dmv_alloc_bytes,
                                       &cur_pic->dmv, &res->dmabufs_allocated);
            if (rc != 0) {
                release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                goto cleanup_all;
            }
            /* Zero recon_y/recon_c, full DIRMV buffer, ctx_counter, and per-frame VP9MULTICORE_SYNC
             * with full DMA_BUF_IOCTL_SYNC pairing to prevent non-coherent stale cache or
             * recycled dma-heap page residue on tempor_mvp_enable=1 frames. */
            rc = dma_sync_write_zero(&dma_ops, dma_handle, &cur_pic->recon_y, cur_pic->recon_y.size);
            if (rc == 0)
                rc = dma_sync_write_zero(&dma_ops, dma_handle, &cur_pic->recon_c, cur_pic->recon_c.size);
            if (rc == 0)
                rc = dma_sync_write_zero(&dma_ops, dma_handle, &cur_pic->dmv, cur_pic->dmv.size);
            if (rc == 0)
                rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_ctx, b_ctx.size);
            if (rc == 0)
                rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_sync, b_sync.size);
            if (rc != 0) {
                release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                goto cleanup_all;
            }

            /* Stage raw VP9 frame + 64B zero guard in stream DMA-BUF. */
            rc = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_strm,
                                 XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_WRITE);
            if (rc == 0) {
                uint8_t *sva = (uint8_t *)b_strm.cpu_va;
                memcpy(sva, raw, raw_len);
                memset(sva + raw_len, 0, b_strm.size - raw_len);
                rc = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_strm,
                                     XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
            }
            if (rc != 0) {
                release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                goto cleanup_all;
            }

            /* Stage misc_linear: prob_tbl (+0x0) + 0x103 16B tile_info (+0xEA0). */
            rc = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_misc,
                                 XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_WRITE);
            if (rc == 0) {
                uint8_t *mva = (uint8_t *)b_misc.cpu_va;
                memset(mva, 0, b_misc.size);
                rc = xring_vpu_vp9_fill_misc_linear(fr, b_strm.size, mva, b_misc.size);
                if (rc == 0) {
                    const uint8_t *t0 = mva + XRING_VPU_VP9_TILE_INFO_OFF;
                    res->tile_info_head[0] = read_le32(t0 + 0u);
                    res->tile_info_head[1] = read_le32(t0 + 4u);
                    res->tile_info_head[2] = read_le32(t0 + 8u);
                    res->tile_info_head[3] = read_le32(t0 + 12u);
                }
                {
                    int src2 = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_misc,
                                               XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
                    if (rc == 0)
                        rc = src2;
                }
            }
            if (rc != 0) {
                release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                goto cleanup_all;
            }

            /* Zero PP0 output plane buffers before submit. */
            rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_py, b_py.size);
            if (rc == 0)
                rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_pc, b_pc.size);
            if (rc != 0) {
                release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                goto cleanup_all;
            }

            /* Populate hw_bufs and build 768 VC9000D swregs. */
            memset(&hbufs, 0, sizeof(hbufs));
            hbufs.out_fmt = opts->out_fmt;
            hbufs.stream_buf_iova = b_strm.iova;
            hbufs.stream_buf_size = b_strm.size;
            hbufs.stream_frame_off = 0u;
            hbufs.recon_y_iova = cur_pic->recon_y.iova;
            hbufs.recon_y_bytes = cur_pic->recon_y.size;
            hbufs.recon_c_iova = cur_pic->recon_c.iova;
            hbufs.recon_c_bytes = cur_pic->recon_c.size;
            hbufs.dmv_iova = cur_pic->dmv.iova;
            hbufs.dmv_bytes = cur_pic->dmv.size;
            hbufs.misc_prob_iova = b_misc.iova + XRING_VPU_VP9_PROB_TBL_OFF;
            hbufs.misc_tile_iova = b_misc.iova + XRING_VPU_VP9_TILE_INFO_OFF;
            hbufs.misc_total_bytes = b_misc.size;
            hbufs.ctx_counter_iova = b_ctx.iova;
            hbufs.ctx_counter_bytes = b_ctx.size;
            hbufs.seg_map_iova = b_seg.iova;
            hbufs.seg_map_slot_bytes = lay.seg_map_slot_bytes;
            hbufs.seg_map_total_bytes = b_seg.size;
            hbufs.multicore_sync_iova = b_sync.iova;
            hbufs.multicore_sync_bytes = b_sync.size;
            hbufs.zero_single_tile_aux_regs = opts->zero_single_tile_aux_regs;
            if (fr->log2_tile_cols > 0u || !opts->zero_single_tile_aux_regs) {
                hbufs.tile_edge_iova = b_te.iova;
                hbufs.tile_edge_bytes = b_te.size;
                hbufs.filter_ctrl_iova = b_fc.iova;
                hbufs.filter_ctrl_bytes = b_fc.size;
            }
            hbufs.pp0_lanczos_iova = b_lan.iova;
            hbufs.pp0_lanczos_bytes = b_lan.size;
            if (fr->tile_cols > 1u) {
                hbufs.pp_tile_reorder_iova = b_pp_reord.iova;
                hbufs.pp_tile_reorder_bytes = b_pp_reord.size;
                hbufs.pp0_scale_colbuf_iova = b_pp_scol.iova;
                hbufs.pp0_scale_colbuf_bytes = b_pp_scol.size;
                hbufs.pp0_scale_out_colbuf_iova = b_pp_sout.iova;
                hbufs.pp0_scale_out_colbuf_bytes = b_pp_sout.size;
            }
            hbufs.pp0_y_iova = b_py.iova;
            hbufs.pp0_y_bytes = b_py.size;
            hbufs.pp0_c_iova = b_pc.iova;
            hbufs.pp0_c_bytes = b_pc.size;
            hbufs.pp0_ystride = lay.pp0_ystride;
            hbufs.pp0_cstride = lay.pp0_cstride;

            if (!fr->is_keyframe && !fr->intra_only) {
                for (i = 0u; i < XRING_VPU_VP9_REFS_PER_FRAME; i++) {
                    int pi = dpb_map[fr->ref_frame_idx[i] & 7u];
                    if (pi < 0 || !pool[pi].allocated) {
                        release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                        rc = -EBADMSG;
                        goto cleanup_all;
                    }
                    hbufs.refs[i].valid = true;
                    hbufs.refs[i].width = pool[pi].width;
                    hbufs.refs[i].height = pool[pi].height;
                    hbufs.refs[i].bit_depth = pool[pi].bit_depth;
                    hbufs.refs[i].y_stride = pool[pi].recon_stride;
                    hbufs.refs[i].c_stride = pool[pi].recon_stride;
                    hbufs.refs[i].y_iova = pool[pi].recon_y.iova;
                    hbufs.refs[i].y_bytes = pool[pi].recon_y.size;
                    hbufs.refs[i].c_iova = pool[pi].recon_c.iova;
                    hbufs.refs[i].c_bytes = pool[pi].recon_c.size;
                    hbufs.refs[i].dmv_iova = pool[pi].dmv.iova;
                    hbufs.refs[i].dmv_bytes = pool[pi].dmv.size;
                }
                if (prev_pic_idx >= 0 && pool[prev_pic_idx].allocated) {
                    hbufs.prev_dmv_iova = pool[prev_pic_idx].dmv.iova;
                    hbufs.prev_dmv_bytes = pool[prev_pic_idx].dmv.size;
                }
            }

            rc = xring_vpu_vp9_build_frame_regs(fr, &hbufs, rimg);
            if (rc != 0) {
                release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                goto cleanup_all;
            }
            memcpy(res->last_swreg, rimg->swreg, sizeof(res->last_swreg));
            res->has_last_swreg = true;
            res->last_frame = *fr;
            res->layout = lay;
            res->out_fmt = lay.out_fmt;
            res->cut_8bits = lay.cut_8bits;
            res->out_width = lay.display_width;
            res->out_height = lay.display_height;
            res->out_ystride = lay.pp0_ystride;
            res->out_cstride = lay.pp0_cstride;
            res->frame_out_bytes = lay.pp0_packed_bytes;

            /* Reserve slot, emit slot-bound 820-word VCMD, submit, wait & read status pool. */
            {
                struct vp9_slot_build_ctx bctx;
                bctx.regs = rimg;
                bctx.axife_off = sess.cfg_param.submodule_axife_addr;
                bctx.main_off = sess.cfg_param.submodule_main_addr;

                memset(res->status_words, 0, sizeof(res->status_words));
                rc = xring_vpu_session_submit_slot_and_wait(
                    &sess, build_vp9_for_slot, &bctx,
                    status_fn, status_ctx,
                    (uint32_t)sess.cfg_param.submodule_main_addr / 2u,
                    res->status_words, XRING_VPU_VDEC_STATUS_WORDS,
                    opts->priority, opts->frequency_hz,
                    &res->cmdbuf_id, &res->vcmd_word_count, &res->exe_status);
                if (owned_mock) {
                    pthread_mutex_lock(&owned_mock->lock);
                    res->mock_audit_passed = owned_mock->last_audit_passed;
                    res->mock_verified_regs = owned_mock->last_verified_regs;
                    memcpy(res->mock_audit_msg, owned_mock->last_audit_msg,
                           sizeof(res->mock_audit_msg));
                    pthread_mutex_unlock(&owned_mock->lock);
                }
                if (rc != 0) {
                    release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                    goto cleanup_all;
                }
            }

            if ((res->status_words[1] & XRING_VPU_SWREG1_DEC_RDY_INT) == 0u ||
                (res->status_words[1] & (XRING_VPU_SWREG1_ERROR_MASK |
                                         XRING_VPU_SWREG1_DEC_BUFFER_INT)) != 0u) {
                res->dec_rdy_int = false;
                release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                rc = -EIO;
                goto cleanup_all;
            }
            res->dec_rdy_int = true;

            /* Sync & readback PP0 output planes when shown OR cached in DPB. */
            if (fr->show_frame || (!single_frame_mode && fr->refresh_frame_flags != 0u)) {
                size_t bpp = (lay.out_fmt == XRING_VPU_VP9_OUT_P010) ? 2u : 1u;
                frame_px = (uint8_t *)malloc(lay.pp0_packed_bytes);
                if (!frame_px) {
                    release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                    rc = -ENOMEM;
                    goto cleanup_all;
                }
                rc = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_py,
                                     XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_READ);
                if (rc == 0) {
                    int pc_rc = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_pc,
                                                XRING_VPU_DMA_BUF_SYNC_START |
                                                XRING_VPU_DMA_BUF_SYNC_READ);
                    if (pc_rc == 0) {
                        int end_c;
                        int end_y;
                        copy_pp0_to_packed((const uint8_t *)b_py.cpu_va, lay.pp0_ystride,
                                           (const uint8_t *)b_pc.cpu_va, lay.pp0_cstride,
                                           lay.display_width, lay.display_height, bpp, frame_px);
                        end_c = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_pc,
                                                XRING_VPU_DMA_BUF_SYNC_END |
                                                XRING_VPU_DMA_BUF_SYNC_READ);
                        end_y = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_py,
                                                XRING_VPU_DMA_BUF_SYNC_END |
                                                XRING_VPU_DMA_BUF_SYNC_READ);
                        rc = (end_c != 0) ? end_c : end_y;
                    } else {
                        (void)dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_py,
                                              XRING_VPU_DMA_BUF_SYNC_END |
                                              XRING_VPU_DMA_BUF_SYNC_READ);
                        rc = pc_rc;
                    }
                }
                if (rc != 0) {
                    free(frame_px);
                    release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                    goto cleanup_all;
                }
                if (lay.out_fmt == XRING_VPU_VP9_OUT_P010) {
                    size_t l6 = 0u;
                    (void)xring_vpu_p010_count_low6_nonzero(frame_px, lay.display_width,
                                                            lay.display_height, &l6);
                    res->p010_low6_nonzero += l6;
                }
            }

            /* Commit forward probs/metadata (snapshots pre_fc & prior prev_is_keyframe),
             * then apply Section 8.4 backward adaptation from pre_fc + hardware counts. */
            (void)xring_vpu_vp9_state_commit(pst, fr);
            if (fr->needs_backward_adapt) {
                rc = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_ctx,
                                     XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_READ);
                if (rc == 0) {
                    int src2;
                    rc = xring_vpu_vp9_adapt_probs(pst, fr, (const uint8_t *)b_ctx.cpu_va,
                                                   b_ctx.size);
                    if (rc == 0) {
                        adapted = true;
                        res->backward_adapt_count++;
                    }
                    src2 = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_ctx,
                                           XRING_VPU_DMA_BUF_SYNC_END |
                                           XRING_VPU_DMA_BUF_SYNC_READ);
                    if (rc == 0)
                        rc = src2;
                }
                if (rc != 0) {
                    free(frame_px);
                    release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                    goto cleanup_all;
                }
            }

            /* Append shown frame to output buffer. */
            if (fr->show_frame) {
                size_t new_len;
                if (!add_size_checked(accum_len, lay.pp0_packed_bytes, &new_len) ||
                    new_len > XRING_VPU_VP9_MAX_STREAM_OUT_BYTES) {
                    free(frame_px);
                    release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                    rc = -EOVERFLOW;
                    goto cleanup_all;
                }
                if (new_len > accum_cap) {
                    size_t nc = (accum_cap == 0u) ? new_len : accum_cap;
                    uint8_t *nb;
                    while (nc < new_len) {
                        if (!mul_size_checked(nc, 2u, &nc)) {
                            nc = new_len;
                            break;
                        }
                    }
                    if (nc > XRING_VPU_VP9_MAX_STREAM_OUT_BYTES)
                        nc = new_len;
                    nb = (uint8_t *)realloc(accum, nc);
                    if (!nb) {
                        free(frame_px);
                        release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                        rc = -ENOMEM;
                        goto cleanup_all;
                    }
                    accum = nb;
                    accum_cap = nc;
                }
                memcpy(accum + accum_len, frame_px, lay.pp0_packed_bytes);
                accum_len = new_len;
                res->frames_output++;
            }

            /* Update 8-slot DPB refcounts & cache pixels for show_existing_frame. */
            if (!single_frame_mode && fr->refresh_frame_flags != 0u) {
                cur_pic->packed_pixels = frame_px;
                cur_pic->packed_bytes = lay.pp0_packed_bytes;
                frame_px = NULL;
                for (i = 0u; i < XRING_VPU_VP9_DPB_SLOTS; i++) {
                    if ((fr->refresh_frame_flags & (1u << i)) != 0u) {
                        int old_i = dpb_map[i];
                        if (old_i >= 0 && pool[old_i].allocated) {
                            pool[old_i].ref_count--;
                            if (pool[old_i].ref_count == 0u)
                                release_dpb_pic(&dma_ops, dma_handle, &pool[old_i],
                                                &res->dmabufs_freed);
                        }
                        dpb_map[i] = cur_idx;
                        cur_pic->ref_count++;
                    }
                }
            }
            free(frame_px);
            frame_px = NULL;

            if (!single_frame_mode) {
                if (prev_pic_idx >= 0 && pool[prev_pic_idx].allocated) {
                    pool[prev_pic_idx].ref_count--;
                    if (pool[prev_pic_idx].ref_count == 0u)
                        release_dpb_pic(&dma_ops, dma_handle, &pool[prev_pic_idx],
                                        &res->dmabufs_freed);
                }
                prev_pic_idx = cur_idx;
                cur_pic->ref_count++;
            }
            if (cur_pic->ref_count == 0u)
                release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);

            res->frames_decoded++;
            if (fr->is_keyframe)
                res->keyframes++;
            else if (fr->intra_only)
                res->intra_only_frames++;
            else
                res->inter_frames++;

            if (res->frames_recorded < XRING_VPU_VP9_RESULT_MAX_FRAMES) {
                struct xring_vpu_vp9_frame_summary *sm = &res->frames[res->frames_recorded++];
                memset(sm, 0, sizeof(*sm));
                sm->frame_index = res->frames_decoded + res->show_existing_frames - 1u;
                sm->profile = fr->profile;
                sm->bit_depth = fr->bit_depth;
                sm->is_keyframe = fr->is_keyframe;
                sm->intra_only = fr->intra_only;
                sm->show_frame = fr->show_frame;
                sm->refresh_frame_flags = fr->refresh_frame_flags;
                memcpy(sm->ref_frame_idx, fr->ref_frame_idx, sizeof(sm->ref_frame_idx));
                sm->frame_context_idx = fr->frame_context_idx;
                sm->frame_parallel_decoding_mode = fr->frame_parallel_decoding_mode;
                sm->tx_mode = fr->tx_mode;
                sm->base_q_idx = fr->quant.base_q_idx;
                sm->lf_level = fr->lf.level;
                sm->seg_enabled = fr->seg.enabled;
                sm->lossless = fr->quant.lossless;
                sm->backward_adapted = adapted ? 1u : 0u;
                sm->width = fr->display_width;
                sm->height = fr->display_height;
                sm->tile_cols = fr->tile_cols;
                sm->tile_rows = fr->tile_rows;
                sm->header_bytes = fr->header_bytes;
                sm->tile_data_bytes = fr->tile_data_bytes;
                sm->bool_updates_applied = fr->bool_updates_applied;
                sm->swreg3 = rimg->swreg[3];
                sm->swreg8 = rimg->swreg[8];
                sm->swreg10 = rimg->swreg[10];
                sm->swreg30 = rimg->swreg[30];
                sm->swreg59 = rimg->swreg[59];
                sm->swreg314 = rimg->swreg[314];
                sm->swreg384 = rimg->swreg[384];
                sm->swreg391 = rimg->swreg[391];
                memcpy(sm->tile0_words, res->tile_info_head, sizeof(sm->tile0_words));
                sm->mock_verified_regs = res->mock_verified_regs;
            }

            if (single_frame_mode)
                break;
        }
        if (single_frame_mode)
            break;
    }

    if (rc == 0 && res->frames_decoded == 0u)
        rc = -EBADMSG;
    if (rc == 0 && res->frames_output == 0u)
        rc = -EBADMSG;

cleanup_all:
    /* Always close /dev/xring_vdec BEFORE unmapping DMA-BUFs (triggers vcmd abort on error). */
    if (sess_open)
        xring_vpu_session_close(&sess);
    if (sess_init)
        xring_vpu_session_destroy(&sess);
    if (dma_handle) {
        for (i = VP9_DPB_POOL_MAX; i > 0u; i--)
            release_dpb_pic(&dma_ops, dma_handle, &pool[i - 1u], &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_pc, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_py, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_pp_sout, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_pp_scol, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_pp_reord, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_fc, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_te, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_seg, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_strm, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_lan, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_sync, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_ctx, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_misc, &res->dmabufs_freed);
        dma_ops.close_ctx_fn(dma_ops.user_ctx, dma_handle);
        dma_handle = NULL;
    }

cleanup_mem:
    if (owned_mock) {
        xring_vpu_vp9_mock_vdec_destroy(owned_mock);
        free(owned_mock);
    }
    if (rc == 0) {
        if (first_w != 0u) {
            res->out_width = first_w;
            res->out_height = first_h;
            res->out_ystride = shown_ystride;
            res->out_cstride = shown_cstride;
            res->frame_out_bytes = shown_frame_bytes;
        }
        res->out_bytes = accum_len;
        *out_pixels = accum;
        *out_bytes = accum_len;
    } else {
        free(accum);
        *out_pixels = NULL;
        *out_bytes = 0u;
    }
    if (out_res && res)
        *out_res = *res;
    free(rimg);
    free(fr);
    free(pst);
    free(res);
    return rc;
}

XRING_VPU_API int xring_vpu_vp9_decode_frame(const uint8_t *data,
                                             size_t data_len,
                                             const struct xring_vpu_vp9_decode_opts *opts,
                                             uint8_t **out_pixels,
                                             size_t *out_bytes,
                                             struct xring_vpu_vp9_decode_result *out_res)
{
    return vp9_decode_internal(data, data_len, opts, true, out_pixels, out_bytes, out_res);
}

XRING_VPU_API int xring_vpu_vp9_decode_stream(const uint8_t *data,
                                              size_t data_len,
                                              const struct xring_vpu_vp9_decode_opts *opts,
                                              uint8_t **out_pixels,
                                              size_t *out_bytes,
                                              struct xring_vpu_vp9_decode_result *out_res)
{
    return vp9_decode_internal(data, data_len, opts, false, out_pixels, out_bytes, out_res);
}

/* =========================================================================
 * Minimal spec-valid VP9 P0 / P2 keyframe synthesizer (for unit self-tests)
 * ========================================================================= */

struct vp9_bitwriter {
    uint8_t *buf;
    size_t   cap;
    size_t   bit_pos;
    bool     err;
};

static void bw_write_bits(struct vp9_bitwriter *bw, uint32_t val, uint32_t n)
{
    uint32_t i;

    for (i = 0u; i < n; i++) {
        size_t byte_i = bw->bit_pos >> 3;
        uint32_t shift = 7u - (uint32_t)(bw->bit_pos & 7u);
        uint32_t bit = (val >> (n - 1u - i)) & 1u;
        if (byte_i >= bw->cap) {
            bw->err = true;
            return;
        }
        if ((bw->bit_pos & 7u) == 0u)
            bw->buf[byte_i] = 0u;
        bw->buf[byte_i] |= (uint8_t)(bit << shift);
        bw->bit_pos++;
    }
}

XRING_VPU_API int xring_vpu_vp9_synth_test_keyframe(uint32_t width,
                                                    uint32_t height,
                                                    bool profile2_10bit,
                                                    bool wrap_ivf,
                                                    uint8_t *out_buf,
                                                    size_t out_cap,
                                                    size_t *out_len)
{
    uint8_t raw[64];
    struct vp9_bitwriter bw;
    uint32_t sb_cols;
    uint8_t min_l2c = 0u, max_l2c = 0u;
    size_t hdr_len, raw_len, total_len;
    uint32_t tile_cols;
    uint32_t i;

    if (out_len)
        *out_len = 0u;
    if (!out_buf || !out_len)
        return -EINVAL;
    if (width < XRING_VPU_VP9_MIN_DIM || width > XRING_VPU_VP9_MAX_DIM ||
        height < XRING_VPU_VP9_MIN_DIM || height > XRING_VPU_VP9_MAX_DIM ||
        (width & 1u) != 0u || (height & 1u) != 0u)
        return -EINVAL;

    memset(raw, 0, sizeof(raw));
    bw.buf = raw;
    bw.cap = sizeof(raw);
    bw.bit_pos = 0u;
    bw.err = false;

    bw_write_bits(&bw, 2u, 2u);                         /* frame_marker = 2 */
    bw_write_bits(&bw, 0u, 1u);                         /* profile_low_bit = 0 */
    bw_write_bits(&bw, profile2_10bit ? 1u : 0u, 1u);   /* profile_high_bit = 0 or 1 */
    bw_write_bits(&bw, 0u, 1u);                         /* show_existing_frame = 0 */
    bw_write_bits(&bw, 0u, 1u);                         /* frame_type = KEY_FRAME */
    bw_write_bits(&bw, 1u, 1u);                         /* show_frame = 1 */
    bw_write_bits(&bw, 0u, 1u);                         /* error_resilient_mode = 0 */
    bw_write_bits(&bw, 0x49u, 8u);                      /* sync code 0 */
    bw_write_bits(&bw, 0x83u, 8u);                      /* sync code 1 */
    bw_write_bits(&bw, 0x42u, 8u);                      /* sync code 2 */
    if (profile2_10bit)
        bw_write_bits(&bw, 0u, 1u);                     /* ten_or_twelve_bit = 0 (10-bit) */
    bw_write_bits(&bw, 2u, 3u);                         /* color_space = CS_BT_709 */
    bw_write_bits(&bw, 0u, 1u);                         /* color_range = studio */
    bw_write_bits(&bw, width - 1u, 16u);                /* frame_width_minus_1 */
    bw_write_bits(&bw, height - 1u, 16u);               /* frame_height_minus_1 */
    bw_write_bits(&bw, 0u, 1u);                         /* render_and_frame_size_different = 0 */
    bw_write_bits(&bw, 1u, 1u);                         /* refresh_frame_context = 1 */
    bw_write_bits(&bw, 1u, 1u);                         /* frame_parallel_decoding_mode = 1 */
    bw_write_bits(&bw, 0u, 2u);                         /* frame_context_idx = 0 */
    bw_write_bits(&bw, 16u, 6u);                        /* loop_filter_level = 16 */
    bw_write_bits(&bw, 0u, 3u);                         /* loop_filter_sharpness = 0 */
    bw_write_bits(&bw, 1u, 1u);                         /* loop_filter_delta_enabled = 1 */
    bw_write_bits(&bw, 0u, 1u);                         /* loop_filter_delta_update = 0 */
    bw_write_bits(&bw, 128u, 8u);                       /* base_q_idx = 128 */
    bw_write_bits(&bw, 0u, 1u);                         /* delta_q_y_dc = 0 */
    bw_write_bits(&bw, 0u, 1u);                         /* delta_q_uv_dc = 0 */
    bw_write_bits(&bw, 0u, 1u);                         /* delta_q_uv_ac = 0 */
    bw_write_bits(&bw, 0u, 1u);                         /* segmentation_enabled = 0 */

    sb_cols = (width + 63u) >> 6;
    calc_tile_col_bounds(sb_cols, &min_l2c, &max_l2c);
    if (min_l2c < max_l2c)
        bw_write_bits(&bw, 0u, 1u);                     /* keep min_log2_tile_cols */
    bw_write_bits(&bw, 0u, 1u);                         /* log2_tile_rows = 0 */
    bw_write_bits(&bw, 2u, 16u);                        /* comp_hdr_bytes = 2 */
    while ((bw.bit_pos & 7u) != 0u)
        bw_write_bits(&bw, 0u, 1u);
    if (bw.err)
        return -EOVERFLOW;

    hdr_len = bw.bit_pos >> 3;
    /* 2-byte zero compressed header: marker=0, tx_mode=ONLY_4X4(0), update_coef[0]=0. */
    raw[hdr_len + 0u] = 0x00u;
    raw[hdr_len + 1u] = 0x00u;
    raw_len = hdr_len + 2u;

    tile_cols = 1u << min_l2c;
    for (i = 0u; i < tile_cols; i++) {
        if (i + 1u < tile_cols) {
            if (raw_len + 8u > sizeof(raw))
                return -ENOSPC;
            raw[raw_len + 0u] = 0u;
            raw[raw_len + 1u] = 0u;
            raw[raw_len + 2u] = 0u;
            raw[raw_len + 3u] = 4u; /* BE tile size = 4 */
            raw_len += 4u;
        } else if (raw_len + 4u > sizeof(raw)) {
            return -ENOSPC;
        }
        raw[raw_len + 0u] = 0x00u;
        raw[raw_len + 1u] = 0x01u;
        raw[raw_len + 2u] = 0x02u;
        raw[raw_len + 3u] = 0x03u;
        raw_len += 4u;
    }

    total_len = wrap_ivf ? (XRING_VPU_VP9_IVF_HDR_BYTES + XRING_VPU_VP9_IVF_FRAME_HDR_BYTES + raw_len)
                         : raw_len;
    if (out_cap < total_len)
        return -ENOSPC;

    if (wrap_ivf) {
        memset(out_buf, 0, XRING_VPU_VP9_IVF_HDR_BYTES);
        out_buf[0] = 'D'; out_buf[1] = 'K'; out_buf[2] = 'I'; out_buf[3] = 'F';
        write_le16(out_buf + 4u, 0u);
        write_le16(out_buf + 6u, XRING_VPU_VP9_IVF_HDR_BYTES);
        out_buf[8] = 'V'; out_buf[9] = 'P'; out_buf[10] = '9'; out_buf[11] = '0';
        write_le16(out_buf + 12u, (uint16_t)width);
        write_le16(out_buf + 14u, (uint16_t)height);
        write_le32(out_buf + 16u, 25u);
        write_le32(out_buf + 20u, 1u);
        write_le32(out_buf + 24u, 1u);
        write_le32(out_buf + 32u, (uint32_t)raw_len);
        write_le64(out_buf + 36u, 0u);
        memcpy(out_buf + 44u, raw, raw_len);
    } else {
        memcpy(out_buf, raw, raw_len);
    }
    *out_len = total_len;
    return 0;
}
