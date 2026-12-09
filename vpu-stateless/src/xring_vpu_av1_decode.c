/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_av1_decode.c - Independent AOMedia AV1 Main Profile 0 (8-bit NV12
 * and 10-bit P010LE MSB-aligned + cut_8bits) parser, XRING O1 VC9000D
 * (hw_id=0x90011033, hw_build_id=0x1fde, DEC_MODE_AV1=17) 768-register &
 * 820-word VCMD v1.5.0 encoder, 12,256 B IN_PROBTABLE + 138 B NDVC + 74 B
 * zeroed dummies, 2,048 B 16B/tile IN_AV1TILEINFO, 224 B IN_AV1GLOBAL_MODEL,
 * 8-slot DPB + per-slot CDF persistence, and strict 16-slot multi-FD isolated
 * Mock VDEC auditor.
 */
#include "xring_vpu_av1_decode.h"
#include "xring_vpu_av1_tables.h"
#include "xring_vpu_pp0.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Checked arithmetic, byte helpers, and AV1 bitreader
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
    rem = v & (align - 1u);
    if (rem == 0u) {
        *out = v;
        return true;
    }
    return add_size_checked(v, align - rem, out);
}

static bool iova_ranges_overlap(uint64_t a, size_t alen, uint64_t b, size_t blen)
{
    uint64_t aend;
    uint64_t bend;

    if (a == 0u || b == 0u || alen == 0u || blen == 0u)
        return false;
    if (a > UINT64_MAX - (uint64_t)alen || b > UINT64_MAX - (uint64_t)blen)
        return true;
    aend = a + (uint64_t)alen;
    bend = b + (uint64_t)blen;
    return (a < bend) && (b < aend);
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

static int32_t clip3_i32(int32_t lo, int32_t hi, int32_t v)
{
    if (v < lo)
        return lo;
    if (v > hi)
        return hi;
    return v;
}

static void set_iova_pair(uint32_t *swreg, uint32_t msb_idx, uint32_t lsb_idx, uint64_t iova)
{
    swreg[msb_idx] = (uint32_t)(iova >> 32);
    swreg[lsb_idx] = (uint32_t)(iova & 0xFFFFFFFFu);
}

static uint64_t get_iova_pair(const uint32_t *swreg, uint32_t msb_idx, uint32_t lsb_idx)
{
    return (((uint64_t)swreg[msb_idx]) << 32) | (uint64_t)swreg[lsb_idx];
}

static uint32_t av1_floor_log2(uint32_t x)
{
    uint32_t s = 0u;

    while (x > 1u) {
        x >>= 1;
        s++;
    }
    return s;
}

static uint32_t av1_tile_log2(uint32_t blk_size, uint32_t target)
{
    uint32_t k = 0u;

    while ((blk_size << k) < target && k < 16u)
        k++;
    return k;
}

static int32_t av1_get_relative_dist(int32_t a, int32_t b,
                                     uint8_t enable_order_hint,
                                     uint8_t order_hint_bits)
{
    int32_t diff;
    int32_t m;

    if (!enable_order_hint || order_hint_bits == 0u || order_hint_bits > 8u)
        return 0;
    diff = a - b;
    m = 1 << (order_hint_bits - 1u);
    return (diff & (m - 1)) - (diff & m);
}

struct av1_bitreader {
    const uint8_t *buf;
    size_t         len;
    size_t         bit_pos;
    bool           overflow;
};

static void br_init(struct av1_bitreader *br, const uint8_t *buf, size_t len)
{
    br->buf = buf;
    br->len = len;
    br->bit_pos = 0u;
    br->overflow = false;
}

static size_t br_bits_left(const struct av1_bitreader *br)
{
    size_t total;

    if (!br || br->overflow || br->len > SIZE_MAX / 8u)
        return 0u;
    total = br->len * 8u;
    return (br->bit_pos < total) ? (total - br->bit_pos) : 0u;
}

static uint32_t br_read_bits(struct av1_bitreader *br, uint32_t n)
{
    uint32_t val = 0u;
    uint32_t i;

    if (n == 0u)
        return 0u;
    if (n > 32u || br->overflow || br_bits_left(br) < (size_t)n) {
        br->overflow = true;
        return 0u;
    }
    for (i = 0u; i < n; i++) {
        size_t byte_idx = br->bit_pos >> 3;
        uint32_t shift = 7u - (uint32_t)(br->bit_pos & 7u);
        val = (val << 1) | (((uint32_t)br->buf[byte_idx] >> shift) & 1u);
        br->bit_pos++;
    }
    return val;
}

static int32_t br_read_su(struct av1_bitreader *br, uint32_t n)
{
    uint32_t u;
    uint32_t sign_mask;

    if (n == 0u || n > 31u) {
        br->overflow = true;
        return 0;
    }
    u = br_read_bits(br, n);
    sign_mask = 1u << (n - 1u);
    if ((u & sign_mask) != 0u)
        return (int32_t)(u - (sign_mask << 1));
    return (int32_t)u;
}

static uint32_t br_read_uvlc(struct av1_bitreader *br)
{
    uint32_t leading_zeros = 0u;
    uint32_t value;

    while (!br->overflow) {
        uint32_t done = br_read_bits(br, 1u);
        if (done != 0u)
            break;
        leading_zeros++;
        if (leading_zeros >= 32u)
            return UINT32_MAX;
    }
    if (br->overflow)
        return 0u;
    if (leading_zeros == 0u)
        return 0u;
    value = br_read_bits(br, leading_zeros);
    return value + ((1u << leading_zeros) - 1u);
}

static uint32_t br_read_ns(struct av1_bitreader *br, uint32_t n)
{
    uint32_t w;
    uint32_t m;
    uint32_t v;
    uint32_t extra_bit;

    if (n <= 1u)
        return 0u;
    w = av1_floor_log2(n) + 1u;
    m = (1u << w) - n;
    v = br_read_bits(br, w - 1u);
    if (v < m)
        return v;
    extra_bit = br_read_bits(br, 1u);
    return (v << 1) - m + extra_bit;
}

static int8_t br_read_delta_q(struct av1_bitreader *br)
{
    if (br_read_bits(br, 1u) != 0u)
        return (int8_t)br_read_su(br, 7u);
    return 0;
}

static uint32_t br_decode_unsigned_subexp(struct av1_bitreader *br,
                                          uint32_t num_syms,
                                          uint32_t k)
{
    uint32_t i = 0u;
    uint32_t mk = 0u;

    while (!br->overflow) {
        uint32_t b2 = (i != 0u) ? (k + i - 1u) : k;
        uint32_t a = 1u << b2;

        if (num_syms <= mk + 3u * a)
            return br_read_ns(br, num_syms - mk) + mk;
        if (br_read_bits(br, 1u) != 0u) {
            i++;
            mk += a;
        } else {
            return br_read_bits(br, b2) + mk;
        }
    }
    return 0u;
}

static int32_t br_decode_subexp_with_ref(struct av1_bitreader *br,
                                         int32_t low, int32_t high,
                                         int32_t r)
{
    uint32_t num_syms = (uint32_t)(high - low);
    uint32_t x = br_decode_unsigned_subexp(br, num_syms, 3u);
    int32_t ref_off = r - low;
    int32_t n = (int32_t)num_syms;
    int32_t v = (int32_t)x;
    int32_t rec;

    if (ref_off < 0)
        ref_off = 0;
    else if (ref_off >= n)
        ref_off = n - 1;

    if ((ref_off << 1) <= n) {
        if (v > (ref_off << 1))
            rec = v;
        else if ((v & 1) != 0)
            rec = ref_off - ((v + 1) >> 1);
        else
            rec = ref_off + (v >> 1);
    } else {
        int32_t rev_ref = n - 1 - ref_off;
        int32_t rev_rec;
        if (v > (rev_ref << 1))
            rev_rec = v;
        else if ((v & 1) != 0)
            rev_rec = rev_ref - ((v + 1) >> 1);
        else
            rev_rec = rev_ref + (v >> 1);
        rec = n - 1 - rev_rec;
    }
    return rec + low;
}

static int br_byte_align(struct av1_bitreader *br)
{
    while ((br->bit_pos & 7u) != 0u) {
        uint32_t z = br_read_bits(br, 1u);
        if (br->overflow || z != 0u)
            return -EBADMSG;
    }
    return 0;
}

static int br_consume_trailing_bits(struct av1_bitreader *br)
{
    uint32_t one;

    if (br->overflow || br_bits_left(br) == 0u)
        return -EBADMSG;
    one = br_read_bits(br, 1u);
    if (br->overflow || one != 1u)
        return -EBADMSG;
    while ((br->bit_pos & 7u) != 0u) {
        uint32_t z = br_read_bits(br, 1u);
        if (br->overflow || z != 0u)
            return -EBADMSG;
    }
    /* Remaining bytes in OBU trailing padding must be zero if present. */
    while ((br->bit_pos >> 3) < br->len) {
        if (br->buf[br->bit_pos >> 3] != 0u)
            return -EBADMSG;
        br->bit_pos += 8u;
    }
    return 0;
}

/* =========================================================================
 * Default CDF / NDVC assembly & Parser State lifecycle
 * ========================================================================= */

XRING_VPU_API uint8_t xring_vpu_av1_get_q_ctx(uint8_t base_q_idx)
{
    /* Verified against OS4 libvpudec.so av1_get_q_context @ 0x8ca7c:
     * <= 20 (<0x15) -> 0; 21..60 (<0x3d) -> 1; 61..120 (<0x79) -> 2; >= 121 -> 3. */
    if (base_q_idx <= 20u)
        return 0u;
    if (base_q_idx <= 60u)
        return 1u;
    if (base_q_idx <= 120u)
        return 2u;
    return 3u;
}

static void write_u16_le_slice(uint8_t *dst, size_t byte_off,
                               const uint16_t *src, size_t count)
{
    size_t i;

    for (i = 0u; i < count; i++)
        write_le16(dst + byte_off + i * 2u, src[i]);
}

XRING_VPU_API int xring_vpu_av1_fill_default_cdfs(uint8_t base_q_idx,
                                                  uint8_t *dst,
                                                  size_t dst_len)
{
    uint8_t q_ctx;

    if (!dst)
        return -EINVAL;
    if (dst_len < XRING_VPU_AV1_PROBTABLE_BYTES)
        return -ENOSPC;
    q_ctx = xring_vpu_av1_get_q_ctx(base_q_idx);

    /* Explicitly zero entire 12,256 B buffer first so all 4 dummy regions
     * (0x0FC4..0x0FE0 [28 B], 0x1936..0x1940 [10 B], 0x292C..0x2930 [4 B],
     * 0x2FC0..0x2FE0 [32 B], total 74 B) are deterministically 0x00. */
    memset(dst, 0, XRING_VPU_AV1_PROBTABLE_BYTES);

    write_u16_le_slice(dst, 0x0000u, av1_def_cdf_base_p0, 2018u);
    write_u16_le_slice(dst, 0x0FE0u, av1_def_cdf_base_p1, 1040u);
    write_u16_le_slice(dst, 0x1800u, av1_def_cdf_coeff_p0[q_ctx], 155u);
    write_u16_le_slice(dst, 0x1940u, av1_def_cdf_coeff_p1[q_ctx], 2038u);
    write_u16_le_slice(dst, 0x2930u, av1_def_cdf_coeff_p2[q_ctx], 840u);
    return 0;
}

XRING_VPU_API int xring_vpu_av1_fill_default_ndvc(uint8_t *dst, size_t dst_len)
{
    if (!dst)
        return -EINVAL;
    if (dst_len < XRING_VPU_AV1_NDVC_BYTES)
        return -ENOSPC;
    /* Default NDVC (69 u16 LE = 138 B) is identical to default mv_cdf at +0x890
     * (u16 index 1096 in av1_def_cdf_base_p0). */
    write_u16_le_slice(dst, 0u, &av1_def_cdf_base_p0[1096u], 69u);
    return 0;
}

static void init_default_lf_deltas(int8_t ref_deltas[8], int8_t mode_deltas[2])
{
    /* AV1 Spec Section 6.8.10 default_loop_filter_deltas. */
    ref_deltas[0] = 1;
    ref_deltas[1] = 0;
    ref_deltas[2] = 0;
    ref_deltas[3] = 0;
    ref_deltas[4] = -1;
    ref_deltas[5] = 0;
    ref_deltas[6] = -1;
    ref_deltas[7] = -1;
    mode_deltas[0] = 0;
    mode_deltas[1] = 0;
}

static void init_default_gm(struct xring_vpu_av1_gm_params *gm)
{
    uint32_t i;

    memset(gm, 0, sizeof(*gm));
    for (i = 0u; i < XRING_VPU_AV1_REFS_PER_FRAME; i++) {
        gm->ref[i].type = XRING_VPU_AV1_GM_IDENTITY;
        gm->ref[i].params[2] = 1 << 16;
        gm->ref[i].params[5] = 1 << 16;
    }
}

XRING_VPU_API void xring_vpu_av1_parser_state_init(struct xring_vpu_av1_parser_state *st)
{
    uint32_t i;

    if (!st)
        return;
    memset(st, 0, sizeof(*st));
    for (i = 0u; i < XRING_VPU_AV1_DPB_SLOTS; i++) {
        init_default_lf_deltas(st->slots[i].lf_ref_deltas, st->slots[i].lf_mode_deltas);
        init_default_gm(&st->slots[i].gm);
    }
}

/* =========================================================================
 * LEB128, IVF Container, and OBU framing parsers
 * ========================================================================= */

XRING_VPU_API int xring_vpu_av1_read_leb128(const uint8_t *buf,
                                            size_t len,
                                            size_t *out_consumed,
                                            uint32_t *out_value)
{
    uint64_t val = 0u;
    size_t i;

    if (out_consumed)
        *out_consumed = 0u;
    if (out_value)
        *out_value = 0u;
    if (!buf || !out_consumed || !out_value || len == 0u)
        return -EINVAL;

    for (i = 0u; i < 8u; i++) {
        uint8_t byte;
        if (i >= len)
            return -EBADMSG;
        byte = buf[i];
        val |= ((uint64_t)(byte & 0x7Fu)) << (i * 7u);
        if ((byte & 0x80u) == 0u) {
            if (val > UINT32_MAX)
                return -EBADMSG;
            *out_consumed = i + 1u;
            *out_value = (uint32_t)val;
            return 0;
        }
    }
    return -EBADMSG;
}

static bool looks_like_ivf(const uint8_t *buf, size_t len)
{
    return (buf != NULL && len >= 4u &&
            buf[0] == 'D' && buf[1] == 'K' && buf[2] == 'I' && buf[3] == 'F');
}

XRING_VPU_API int xring_vpu_av1_parse_ivf_header(const uint8_t *buf,
                                                 size_t len,
                                                 struct xring_vpu_av1_ivf_header *out)
{
    uint16_t ver;
    uint16_t hdr_len;

    if (out)
        memset(out, 0, sizeof(*out));
    if (!buf || !out || len < XRING_VPU_AV1_IVF_HDR_BYTES)
        return -EINVAL;
    if (!looks_like_ivf(buf, len))
        return -EBADMSG;

    ver = read_le16(buf + 4u);
    hdr_len = read_le16(buf + 6u);
    if (ver != 0u || hdr_len < XRING_VPU_AV1_IVF_HDR_BYTES || (size_t)hdr_len > len)
        return -EBADMSG;
    if (buf[8] != 'A' || buf[9] != 'V' || buf[10] != '0' || buf[11] != '1')
        return -ENOTSUP;

    out->version = ver;
    out->header_len = hdr_len;
    memcpy(out->fourcc, buf + 8u, 4u);
    out->fourcc[4] = '\0';
    out->width = read_le16(buf + 12u);
    out->height = read_le16(buf + 14u);
    out->rate = read_le32(buf + 16u);
    out->scale = read_le32(buf + 20u);
    out->num_frames = read_le32(buf + 24u);
    return 0;
}

XRING_VPU_API int xring_vpu_av1_next_ivf_frame(const uint8_t *buf,
                                               size_t len,
                                               size_t *cursor,
                                               struct xring_vpu_av1_ivf_frame_span *out)
{
    size_t pos;
    uint32_t fsz;
    size_t next_pos;

    if (out)
        memset(out, 0, sizeof(*out));
    if (!buf || !cursor || !out)
        return -EINVAL;
    pos = *cursor;
    if (pos == len)
        return 0;
    if (pos > len || len - pos < XRING_VPU_AV1_IVF_FRAME_HDR_BYTES)
        return -EBADMSG;

    fsz = read_le32(buf + pos);
    if (fsz == 0u || fsz > XRING_VPU_AV1_MAX_STREAM_BYTES)
        return -EBADMSG;
    if (!add_size_checked(pos + XRING_VPU_AV1_IVF_FRAME_HDR_BYTES, (size_t)fsz, &next_pos) ||
        next_pos > len)
        return -EBADMSG;

    out->offset = pos + XRING_VPU_AV1_IVF_FRAME_HDR_BYTES;
    out->size = fsz;
    out->pts = read_le64(buf + pos + 4u);
    *cursor = next_pos;
    return 1;
}

XRING_VPU_API int xring_vpu_av1_next_obu(const uint8_t *buf,
                                         size_t len,
                                         size_t *cursor,
                                         struct xring_vpu_av1_obu_span *out)
{
    size_t pos;
    size_t start;
    uint8_t hdr;
    uint8_t ext_flag;
    uint8_t has_size;
    uint8_t tid = 0u;
    uint8_t sid = 0u;
    uint32_t obu_size;
    size_t end_pos;

    if (out)
        memset(out, 0, sizeof(*out));
    if (!buf || !cursor || !out)
        return -EINVAL;
    pos = *cursor;
    if (pos == len)
        return 0;
    if (pos > len)
        return -EBADMSG;

    start = pos;
    hdr = buf[pos++];
    if ((hdr & 0x80u) != 0u) /* obu_forbidden_bit must be 0 */
        return -EBADMSG;
    ext_flag = (hdr >> 2) & 1u;
    has_size = (hdr >> 1) & 1u;

    if (ext_flag != 0u) {
        uint8_t ext;
        if (pos >= len)
            return -EBADMSG;
        ext = buf[pos++];
        if ((ext & 0x07u) != 0u) /* extension_header_reserved_3bits must be 0 */
            return -EBADMSG;
        tid = (ext >> 5) & 0x07u;
        sid = (ext >> 3) & 0x03u;
    }

    if (has_size != 0u) {
        size_t leb_n = 0u;
        int rc = xring_vpu_av1_read_leb128(buf + pos, len - pos, &leb_n, &obu_size);
        if (rc != 0)
            return rc;
        pos += leb_n;
    } else {
        size_t rem = len - pos;
        if (rem > UINT32_MAX)
            return -EBADMSG;
        obu_size = (uint32_t)rem;
    }

    if (!add_size_checked(pos, (size_t)obu_size, &end_pos) || end_pos > len)
        return -EBADMSG;

    out->obu_type = (hdr >> 3) & 0x0Fu;
    out->has_extension = ext_flag;
    out->has_size_field = has_size;
    out->temporal_id = tid;
    out->spatial_id = sid;
    out->obu_offset = start;
    out->payload_offset = pos;
    out->payload_size = (size_t)obu_size;
    out->total_size = end_pos - start;
    *cursor = end_pos;
    return 1;
}

/* =========================================================================
 * Sequence Header OBU parser (AV1 Spec Section 5.5.1 + 5.5.2)
 * ========================================================================= */

XRING_VPU_API int xring_vpu_av1_parse_seq_header(const uint8_t *payload,
                                                 size_t payload_len,
                                                 struct xring_vpu_av1_seq_hdr *out)
{
    struct av1_bitreader br;
    struct xring_vpu_av1_seq_hdr s;
    uint32_t i;
    uint32_t op_cnt;
    uint8_t color_desc_present;
    int rc;

    if (out)
        memset(out, 0, sizeof(*out));
    if (!payload || !out || payload_len == 0u || payload_len > 4096u)
        return -EINVAL;

    memset(&s, 0, sizeof(s));
    br_init(&br, payload, payload_len);

    s.seq_profile = (uint8_t)br_read_bits(&br, 3u);
    s.still_picture = (uint8_t)br_read_bits(&br, 1u);
    s.reduced_still_picture_header = (uint8_t)br_read_bits(&br, 1u);
    if (br.overflow)
        return -EBADMSG;
    if (s.seq_profile != 0u)
        return -ENOTSUP; /* VC9000D supports Main Profile 0 (8/10-bit 4:2:0) only */
    if (s.reduced_still_picture_header != 0u && s.still_picture == 0u)
        return -EBADMSG;

    if (s.reduced_still_picture_header != 0u) {
        (void)br_read_bits(&br, 5u); /* seq_level_idx[0] */
    } else {
        uint8_t init_disp_present;
        s.timing_info_present = (uint8_t)br_read_bits(&br, 1u);
        if (s.timing_info_present != 0u) {
            (void)br_read_bits(&br, 32u); /* num_units_in_display_tick */
            (void)br_read_bits(&br, 32u); /* time_scale */
            s.equal_picture_interval = (uint8_t)br_read_bits(&br, 1u);
            if (s.equal_picture_interval != 0u)
                (void)br_read_uvlc(&br);
            s.decoder_model_info_present = (uint8_t)br_read_bits(&br, 1u);
            if (s.decoder_model_info_present != 0u) {
                s.buffer_delay_length_minus_1 = (uint8_t)br_read_bits(&br, 5u);
                (void)br_read_bits(&br, 32u); /* num_units_in_decoding_tick */
                s.buffer_removal_time_length_minus_1 = (uint8_t)br_read_bits(&br, 5u);
                s.frame_presentation_time_length_minus_1 = (uint8_t)br_read_bits(&br, 5u);
            }
        }
        init_disp_present = (uint8_t)br_read_bits(&br, 1u);
        op_cnt = br_read_bits(&br, 5u) + 1u;
        for (i = 0u; i < op_cnt && !br.overflow; i++) {
            uint32_t level_idx;
            (void)br_read_bits(&br, 12u); /* operating_point_idc */
            level_idx = br_read_bits(&br, 5u);
            if (level_idx > 7u)
                (void)br_read_bits(&br, 1u); /* seq_tier */
            if (s.decoder_model_info_present != 0u) {
                uint8_t dm_flag = (uint8_t)br_read_bits(&br, 1u);
                if (i < 32u)
                    s.op_decoder_model_present[i] = dm_flag;
                if (dm_flag != 0u) {
                    uint32_t n = (uint32_t)s.buffer_delay_length_minus_1 + 1u;
                    (void)br_read_bits(&br, n); /* decoder_buffer_delay */
                    (void)br_read_bits(&br, n); /* encoder_buffer_delay */
                    (void)br_read_bits(&br, 1u); /* low_delay_mode_flag */
                }
            }
            if (init_disp_present != 0u) {
                if (br_read_bits(&br, 1u) != 0u)
                    (void)br_read_bits(&br, 4u);
            }
        }
    }

    s.frame_width_bits = (uint8_t)(br_read_bits(&br, 4u) + 1u);
    s.frame_height_bits = (uint8_t)(br_read_bits(&br, 4u) + 1u);
    s.max_frame_width = br_read_bits(&br, s.frame_width_bits) + 1u;
    s.max_frame_height = br_read_bits(&br, s.frame_height_bits) + 1u;

    if (s.reduced_still_picture_header == 0u) {
        s.frame_id_numbers_present = (uint8_t)br_read_bits(&br, 1u);
        if (s.frame_id_numbers_present != 0u) {
            s.delta_frame_id_length = (uint8_t)(br_read_bits(&br, 4u) + 2u);
            s.additional_frame_id_length = (uint8_t)(br_read_bits(&br, 3u) + 1u);
            if ((uint32_t)s.delta_frame_id_length + (uint32_t)s.additional_frame_id_length > 16u)
                return -EBADMSG; /* AV1 Spec 5.5.1 conformance: idLen <= 16 */
        }
    }

    s.use_128x128_superblock = (uint8_t)br_read_bits(&br, 1u);
    s.enable_filter_intra = (uint8_t)br_read_bits(&br, 1u);
    s.enable_intra_edge_filter = (uint8_t)br_read_bits(&br, 1u);

    if (s.reduced_still_picture_header != 0u) {
        s.seq_force_screen_content_tools = 2u; /* SELECT_SCREEN_CONTENT_TOOLS */
        s.seq_force_integer_mv = 2u;           /* SELECT_INTEGER_MV */
        s.order_hint_bits = 0u;
    } else {
        s.enable_interintra_compound = (uint8_t)br_read_bits(&br, 1u);
        s.enable_masked_compound = (uint8_t)br_read_bits(&br, 1u);
        s.enable_warped_motion = (uint8_t)br_read_bits(&br, 1u);
        s.enable_dual_filter = (uint8_t)br_read_bits(&br, 1u);
        s.enable_order_hint = (uint8_t)br_read_bits(&br, 1u);
        if (s.enable_order_hint != 0u) {
            s.enable_jnt_comp = (uint8_t)br_read_bits(&br, 1u);
            s.enable_ref_frame_mvs = (uint8_t)br_read_bits(&br, 1u);
        }
        if (br_read_bits(&br, 1u) != 0u) /* seq_choose_screen_content_tools */
            s.seq_force_screen_content_tools = 2u;
        else
            s.seq_force_screen_content_tools = (uint8_t)br_read_bits(&br, 1u);

        if (s.seq_force_screen_content_tools > 0u) {
            if (br_read_bits(&br, 1u) != 0u) /* seq_choose_integer_mv */
                s.seq_force_integer_mv = 2u;
            else
                s.seq_force_integer_mv = (uint8_t)br_read_bits(&br, 1u);
        } else {
            s.seq_force_integer_mv = 2u;
        }
        if (s.enable_order_hint != 0u)
            s.order_hint_bits = (uint8_t)(br_read_bits(&br, 3u) + 1u);
        else
            s.order_hint_bits = 0u;
    }

    s.enable_superres = (uint8_t)br_read_bits(&br, 1u);
    s.enable_cdef = (uint8_t)br_read_bits(&br, 1u);
    s.enable_restoration = (uint8_t)br_read_bits(&br, 1u);

    /* color_config() (Section 5.5.2) for seq_profile == 0. */
    s.bit_depth = (br_read_bits(&br, 1u) != 0u) ? 10u : 8u; /* high_bitdepth */
    s.mono_chrome = (uint8_t)br_read_bits(&br, 1u);
    color_desc_present = (uint8_t)br_read_bits(&br, 1u);
    if (color_desc_present != 0u) {
        s.color_primaries = (uint8_t)br_read_bits(&br, 8u);
        s.transfer_characteristics = (uint8_t)br_read_bits(&br, 8u);
        s.matrix_coefficients = (uint8_t)br_read_bits(&br, 8u);
    } else {
        s.color_primaries = 2u;          /* CP_UNSPECIFIED */
        s.transfer_characteristics = 2u; /* TC_UNSPECIFIED */
        s.matrix_coefficients = 2u;      /* MC_UNSPECIFIED */
    }
    if (s.mono_chrome != 0u) {
        s.color_range = (uint8_t)br_read_bits(&br, 1u);
        s.subsampling_x = 1u;
        s.subsampling_y = 1u;
        s.separate_uv_delta_q = 0u;
    } else if (s.color_primaries == 1u && s.transfer_characteristics == 13u &&
               s.matrix_coefficients == 0u) {
        /* sRGB identity matrix -> 4:4:4 RGB, unsupported on VC9000D Main 4:2:0. */
        s.color_range = 1u;
        s.subsampling_x = 0u;
        s.subsampling_y = 0u;
    } else {
        s.color_range = (uint8_t)br_read_bits(&br, 1u);
        s.subsampling_x = 1u;
        s.subsampling_y = 1u;
        s.chroma_sample_position = (uint8_t)br_read_bits(&br, 2u);
        s.separate_uv_delta_q = (uint8_t)br_read_bits(&br, 1u);
    }

    s.film_grain_params_present = (uint8_t)br_read_bits(&br, 1u);
    if (br.overflow)
        return -EBADMSG;

    rc = br_consume_trailing_bits(&br);
    if (rc != 0)
        return rc;

    if (s.mono_chrome != 0u || s.subsampling_x != 1u || s.subsampling_y != 1u)
        return -ENOTSUP;
    if (s.bit_depth != 8u && s.bit_depth != 10u)
        return -ENOTSUP;
    if (s.max_frame_width < XRING_VPU_AV1_MIN_DIM || s.max_frame_width > XRING_VPU_AV1_MAX_DIM ||
        s.max_frame_height < XRING_VPU_AV1_MIN_DIM || s.max_frame_height > XRING_VPU_AV1_MAX_DIM)
        return -ENOTSUP;

    s.valid = true;
    *out = s;
    return 0;
}

/* =========================================================================
 * Uncompressed Frame Header helpers (Superres, Tile Info, Quant, Seg, LF,
 * CDEF, LR, Skip Mode, Global Motion + setup_shear, Film Grain, MFMV)
 * ========================================================================= */

static void compute_superres_steps(struct xring_vpu_av1_frame *f)
{
    uint32_t uw = f->upscaled_width;
    uint32_t fw = f->frame_width;

    if (!f->use_superres || fw == uw || fw == 0u || uw == 0u) {
        /* Verified against OS4 libvpudec.so SetupSuperres @ 0x99b84..0x99ba8:
         * disabled superres STILL programs step=14 and invra=14! */
        f->use_superres = 0u;
        f->superres_denom = 8u;
        f->superres_luma_step = 14u;
        f->superres_chroma_step = 14u;
        f->superres_luma_step_invra = 14u;
        f->superres_chroma_step_invra = 14u;
        f->superres_init_luma_subpel_x = 0u;
        f->superres_init_chroma_subpel_x = 0u;
        return;
    }

    {
        uint32_t uw_c = (uw + 1u) >> 1;
        uint32_t fw_c = (fw + 1u) >> 1;
        uint32_t l_step = ((fw << 14) + (uw >> 1)) / uw;
        uint32_t c_step = ((fw_c << 14) + (uw_c >> 1)) / uw_c;
        uint32_t l_invra = ((uw << 14) + (fw >> 1)) / fw;
        uint32_t c_invra = ((uw_c << 14) + ((fw + 1u) >> 2)) / fw_c;
        int32_t l_err = (int32_t)((int64_t)l_step * (int64_t)uw - ((int64_t)fw * INT64_C(16384)));
        int32_t c_err = (int32_t)((int64_t)c_step * (int64_t)uw_c - ((int64_t)fw_c * INT64_C(16384)));
        int32_t l_base = (int32_t)((((int64_t)fw - (int64_t)uw) * INT64_C(8192)) + (int64_t)(uw >> 1)) /
                         (int32_t)uw;
        int32_t c_base = (int32_t)((((int64_t)fw_c - (int64_t)uw_c) * INT64_C(8192)) + (int64_t)(uw_c >> 1)) /
                         (int32_t)uw_c;
        int32_t l_init = (l_base - (l_err / 2) + 128) & 0x3FFF;
        int32_t c_init = (c_base - (c_err / 2) + 128) & 0x3FFF;

        f->superres_luma_step = l_step & 0x3FFFu;
        f->superres_chroma_step = c_step & 0x3FFFu;
        f->superres_luma_step_invra = l_invra & 0xFFFFu;
        f->superres_chroma_step_invra = c_invra & 0xFFFFu;
        f->superres_init_luma_subpel_x = (uint32_t)l_init;
        f->superres_init_chroma_subpel_x = (uint32_t)c_init;
    }
}

static void parse_superres_params(struct av1_bitreader *br,
                                  const struct xring_vpu_av1_seq_hdr *seq,
                                  struct xring_vpu_av1_frame *f)
{
    f->upscaled_width = f->frame_width;
    f->use_superres = 0u;
    f->superres_denom = 8u;

    if (seq->enable_superres != 0u) {
        f->use_superres = (uint8_t)br_read_bits(br, 1u);
        if (f->use_superres != 0u) {
            uint32_t coded_denom = br_read_bits(br, 3u);
            uint32_t denom = coded_denom + XRING_VPU_AV1_SUPERRES_SCALED_MIN;
            uint32_t min_w = (f->upscaled_width < 16u) ? f->upscaled_width : 16u;
            uint32_t w = (f->upscaled_width * XRING_VPU_AV1_SUPERRES_NUM + (denom / 2u)) / denom;
            if (w < min_w)
                w = min_w;
            f->superres_denom = (uint8_t)denom;
            f->frame_width = w;
        }
    }
    compute_superres_steps(f);
}

static void parse_frame_size_and_render(struct av1_bitreader *br,
                                        const struct xring_vpu_av1_seq_hdr *seq,
                                        bool override_flag,
                                        struct xring_vpu_av1_frame *f)
{
    if (override_flag) {
        f->frame_width = br_read_bits(br, seq->frame_width_bits) + 1u;
        f->frame_height = br_read_bits(br, seq->frame_height_bits) + 1u;
    } else {
        f->frame_width = seq->max_frame_width;
        f->frame_height = seq->max_frame_height;
    }
    parse_superres_params(br, seq, f);
    if (br_read_bits(br, 1u) != 0u) { /* render_and_frame_size_different */
        f->render_width = br_read_bits(br, 16u) + 1u;
        f->render_height = br_read_bits(br, 16u) + 1u;
    } else {
        f->render_width = f->upscaled_width;
        f->render_height = f->frame_height;
    }
}

static int parse_tile_info(struct av1_bitreader *br, struct xring_vpu_av1_frame *f)
{
    uint32_t mi_cols = 2u * ((f->frame_width + 7u) >> 3);
    uint32_t mi_rows = 2u * ((f->frame_height + 7u) >> 3);
    uint32_t sb_cols = f->use_128x128_superblock ? ((mi_cols + 31u) >> 5) : ((mi_cols + 15u) >> 4);
    uint32_t sb_rows = f->use_128x128_superblock ? ((mi_rows + 31u) >> 5) : ((mi_rows + 15u) >> 4);
    uint32_t sb_shift = f->use_128x128_superblock ? 5u : 4u;
    uint32_t sb_size = sb_shift + 2u; /* 7 for 128, 6 for 64 */
    uint32_t max_tile_w_sb = XRING_VPU_AV1_MAX_TILE_WIDTH >> sb_size;
    uint32_t max_tile_area_sb = XRING_VPU_AV1_MAX_TILE_AREA >> (2u * sb_size);
    uint32_t min_log2_tc = av1_tile_log2(max_tile_w_sb, sb_cols);
    uint32_t max_log2_tc = av1_tile_log2(1u, sb_cols < XRING_VPU_AV1_MAX_TILE_COLS
                                                 ? sb_cols
                                                 : XRING_VPU_AV1_MAX_TILE_COLS);
    uint32_t max_log2_tr = av1_tile_log2(1u, sb_rows < XRING_VPU_AV1_MAX_TILE_ROWS
                                                 ? sb_rows
                                                 : XRING_VPU_AV1_MAX_TILE_ROWS);
    uint32_t min_log2_tiles = av1_tile_log2(max_tile_area_sb, sb_cols * sb_rows);
    uint32_t min_log2_tr;
    uint32_t tc_log2;
    uint32_t tr_log2;
    uint32_t tile_cols = 0u;
    uint32_t tile_rows = 0u;
    uint32_t uniform;
    uint32_t max_w_sb = 0u;

    if (min_log2_tc > min_log2_tiles)
        min_log2_tiles = min_log2_tc;
    if (sb_cols == 0u || sb_rows == 0u || sb_cols > 255u || sb_rows > 255u)
        return -ENOTSUP;

    f->sb_cols = sb_cols;
    f->sb_rows = sb_rows;

    uniform = br_read_bits(br, 1u);
    if (uniform != 0u) {
        uint32_t tile_w_sb;
        uint32_t tile_h_sb;
        uint32_t start;

        tc_log2 = min_log2_tc;
        while (tc_log2 < max_log2_tc && !br->overflow) {
            if (br_read_bits(br, 1u) == 0u)
                break;
            tc_log2++;
        }
        tile_w_sb = (sb_cols + (1u << tc_log2) - 1u) >> tc_log2;
        if (tile_w_sb == 0u)
            return -EBADMSG;
        for (start = 0u; start < sb_cols; start += tile_w_sb) {
            if (tile_cols >= XRING_VPU_AV1_MAX_TILE_COLS)
                return -EBADMSG;
            f->tile_col_starts_sb[tile_cols++] = (uint8_t)start;
        }
        f->tile_col_starts_sb[tile_cols] = (uint8_t)sb_cols;

        min_log2_tr = (min_log2_tiles > tc_log2) ? (min_log2_tiles - tc_log2) : 0u;
        tr_log2 = min_log2_tr;
        while (tr_log2 < max_log2_tr && !br->overflow) {
            if (br_read_bits(br, 1u) == 0u)
                break;
            tr_log2++;
        }
        tile_h_sb = (sb_rows + (1u << tr_log2) - 1u) >> tr_log2;
        if (tile_h_sb == 0u)
            return -EBADMSG;
        for (start = 0u; start < sb_rows; start += tile_h_sb) {
            if (tile_rows >= XRING_VPU_AV1_MAX_TILE_ROWS)
                return -EBADMSG;
            f->tile_row_starts_sb[tile_rows++] = (uint8_t)start;
        }
        f->tile_row_starts_sb[tile_rows] = (uint8_t)sb_rows;
    } else {
        uint32_t widest = 0u;
        uint32_t start = 0u;
        uint32_t max_tile_h_sb;

        while (start < sb_cols && !br->overflow) {
            uint32_t rem = sb_cols - start;
            uint32_t max_w = (rem < max_tile_w_sb) ? rem : max_tile_w_sb;
            uint32_t size_sb = br_read_ns(br, max_w) + 1u;
            if (tile_cols >= XRING_VPU_AV1_MAX_TILE_COLS || size_sb > rem)
                return -EBADMSG;
            f->tile_col_starts_sb[tile_cols++] = (uint8_t)start;
            if (size_sb > widest)
                widest = size_sb;
            start += size_sb;
        }
        f->tile_col_starts_sb[tile_cols] = (uint8_t)sb_cols;
        tc_log2 = av1_tile_log2(1u, tile_cols);
        max_w_sb = widest;
        if (max_w_sb == 0u)
            return -EBADMSG;

        if (min_log2_tiles > 0u)
            max_tile_area_sb = (sb_rows * sb_cols) >> (min_log2_tiles + 1u);
        max_tile_h_sb = max_tile_area_sb / max_w_sb;
        if (max_tile_h_sb < 1u)
            max_tile_h_sb = 1u;

        start = 0u;
        while (start < sb_rows && !br->overflow) {
            uint32_t rem = sb_rows - start;
            uint32_t max_h = (rem < max_tile_h_sb) ? rem : max_tile_h_sb;
            uint32_t size_sb = br_read_ns(br, max_h) + 1u;
            if (tile_rows >= XRING_VPU_AV1_MAX_TILE_ROWS || size_sb > rem)
                return -EBADMSG;
            f->tile_row_starts_sb[tile_rows++] = (uint8_t)start;
            start += size_sb;
        }
        f->tile_row_starts_sb[tile_rows] = (uint8_t)sb_rows;
        tr_log2 = av1_tile_log2(1u, tile_rows);
    }

    if (br->overflow || tile_cols == 0u || tile_rows == 0u)
        return -EBADMSG;
    if (tile_cols * tile_rows > XRING_VPU_AV1_MAX_TILES)
        return -ENOTSUP; /* VC9000D IN_AV1TILEINFO fixed 2,048 B = max 128 tiles */

    f->tile_cols_log2 = (uint8_t)tc_log2;
    f->tile_rows_log2 = (uint8_t)tr_log2;
    f->tile_cols = tile_cols;
    f->tile_rows = tile_rows;
    f->num_tiles = tile_cols * tile_rows;

    if (tc_log2 > 0u || tr_log2 > 0u) {
        uint32_t ctx_id = br_read_bits(br, tc_log2 + tr_log2);
        uint32_t tsb_m1 = br_read_bits(br, 2u);
        if (br->overflow || ctx_id >= f->num_tiles)
            return -EBADMSG;
        f->context_update_tile_id = (uint16_t)ctx_id;
        f->dec_tile_size_mag = (uint8_t)tsb_m1;
        f->tile_size_bytes = (uint8_t)(tsb_m1 + 1u);
    } else {
        /* Verified OS4 libvpudec.so ReadTileInfo @ 0x9b494: 1x1 tile forces mag=3! */
        f->context_update_tile_id = 0u;
        f->dec_tile_size_mag = 3u;
        f->tile_size_bytes = 4u;
    }
    return 0;
}

static void parse_quantization_params(struct av1_bitreader *br,
                                      const struct xring_vpu_av1_seq_hdr *seq,
                                      struct xring_vpu_av1_quant_params *q)
{
    uint8_t diff_uv_delta = 0u;

    memset(q, 0, sizeof(*q));
    q->base_q_idx = (uint8_t)br_read_bits(br, 8u);
    q->delta_q_y_dc = br_read_delta_q(br);
    if (seq->mono_chrome == 0u) {
        if (seq->separate_uv_delta_q != 0u)
            diff_uv_delta = (uint8_t)br_read_bits(br, 1u);
        q->delta_q_u_dc = br_read_delta_q(br);
        q->delta_q_u_ac = br_read_delta_q(br);
        if (diff_uv_delta != 0u) {
            q->delta_q_v_dc = br_read_delta_q(br);
            q->delta_q_v_ac = br_read_delta_q(br);
        } else {
            q->delta_q_v_dc = q->delta_q_u_dc;
            q->delta_q_v_ac = q->delta_q_u_ac;
        }
    }
    q->using_qmatrix = (uint8_t)br_read_bits(br, 1u);
    if (q->using_qmatrix != 0u) {
        q->qm_y = (uint8_t)br_read_bits(br, 4u);
        q->qm_u = (uint8_t)br_read_bits(br, 4u);
        q->qm_v = (seq->separate_uv_delta_q != 0u) ? (uint8_t)br_read_bits(br, 4u) : q->qm_u;
    } else {
        /* Verified OS4 libvpudec.so @ 0x95d7c: !using_qmatrix writes 0xF to qm_y/u/v! */
        q->qm_y = 15u;
        q->qm_u = 15u;
        q->qm_v = 15u;
    }
}

static void parse_segmentation_params(struct av1_bitreader *br,
                                      const struct xring_vpu_av1_parser_state *st,
                                      struct xring_vpu_av1_frame *f)
{
    static const uint8_t seg_bits[XRING_VPU_AV1_SEG_LVL_MAX] = { 8u, 6u, 6u, 6u, 6u, 3u, 0u, 0u };
    static const uint8_t seg_signed[XRING_VPU_AV1_SEG_LVL_MAX] = { 1u, 1u, 1u, 1u, 1u, 0u, 0u, 0u };
    static const int16_t seg_max[XRING_VPU_AV1_SEG_LVL_MAX] = { 255, 63, 63, 63, 63, 7, 0, 0 };
    struct xring_vpu_av1_seg_params *seg = &f->seg;
    uint32_t i;
    uint32_t j;

    memset(seg, 0, sizeof(*seg));
    seg->enabled = (uint8_t)br_read_bits(br, 1u);
    if (seg->enabled == 0u)
        return;

    if (f->primary_ref_frame == XRING_VPU_AV1_PRIMARY_REF_NONE) {
        seg->update_map = 1u;
        seg->temporal_update = 0u;
        seg->update_data = 1u;
    } else {
        seg->update_map = (uint8_t)br_read_bits(br, 1u);
        if (seg->update_map != 0u)
            seg->temporal_update = (uint8_t)br_read_bits(br, 1u);
        seg->update_data = (uint8_t)br_read_bits(br, 1u);
    }

    if (seg->update_data != 0u) {
        for (i = 0u; i < XRING_VPU_AV1_SEG_COUNT; i++) {
            for (j = 0u; j < XRING_VPU_AV1_SEG_LVL_MAX; j++) {
                uint32_t feat_en = br_read_bits(br, 1u);
                int32_t val = 0;
                if (feat_en != 0u) {
                    seg->feature_mask[i] |= (uint8_t)(1u << j);
                    if (seg_bits[j] > 0u) {
                        if (seg_signed[j] != 0u) {
                            val = br_read_su(br, (uint32_t)seg_bits[j] + 1u);
                            val = clip3_i32(-seg_max[j], seg_max[j], val);
                        } else {
                            val = (int32_t)br_read_bits(br, seg_bits[j]);
                            val = clip3_i32(0, seg_max[j], val);
                        }
                    }
                }
                seg->feature_data[i][j] = (int16_t)val;
            }
        }
    } else if (f->primary_ref_frame < XRING_VPU_AV1_REFS_PER_FRAME) {
        uint8_t slot = f->ref_frame_idx[f->primary_ref_frame];
        if (slot < XRING_VPU_AV1_DPB_SLOTS && st->slots[slot].valid) {
            memcpy(seg->feature_mask, st->slots[slot].seg.feature_mask, sizeof(seg->feature_mask));
            memcpy(seg->feature_data, st->slots[slot].seg.feature_data, sizeof(seg->feature_data));
        }
    }

    seg->preskip_segid = 0u;
    seg->last_active_segid = 0u;
    for (i = 0u; i < XRING_VPU_AV1_SEG_COUNT; i++) {
        for (j = 0u; j < XRING_VPU_AV1_SEG_LVL_MAX; j++) {
            if ((seg->feature_mask[i] & (1u << j)) != 0u) {
                seg->last_active_segid = (uint8_t)i;
                if (j >= XRING_VPU_AV1_SEG_LVL_REF_FRAME)
                    seg->preskip_segid = 1u;
            }
        }
    }
}

static void compute_lossless_flags(struct xring_vpu_av1_frame *f)
{
    uint32_t i;
    uint8_t coded_ll = 1u;

    for (i = 0u; i < XRING_VPU_AV1_SEG_COUNT; i++) {
        int32_t qidx = (int32_t)f->quant.base_q_idx;
        if (f->seg.enabled && (f->seg.feature_mask[i] & (1u << XRING_VPU_AV1_SEG_LVL_ALT_Q)))
            qidx += (int32_t)f->seg.feature_data[i][XRING_VPU_AV1_SEG_LVL_ALT_Q];
        qidx = clip3_i32(0, 255, qidx);
        if (!(qidx == 0 && f->quant.delta_q_y_dc == 0 &&
              f->quant.delta_q_u_dc == 0 && f->quant.delta_q_u_ac == 0 &&
              f->quant.delta_q_v_dc == 0 && f->quant.delta_q_v_ac == 0)) {
            coded_ll = 0u;
            break;
        }
    }
    f->quant.coded_lossless = coded_ll;
    f->quant.all_lossless = (coded_ll != 0u && f->frame_width == f->upscaled_width) ? 1u : 0u;
}

static void parse_loop_filter_params(struct av1_bitreader *br,
                                     const struct xring_vpu_av1_parser_state *st,
                                     struct xring_vpu_av1_frame *f)
{
    struct xring_vpu_av1_lf_params *lf = &f->lf;
    uint32_t i;

    init_default_lf_deltas(lf->ref_deltas, lf->mode_deltas);
    if (f->primary_ref_frame < XRING_VPU_AV1_REFS_PER_FRAME) {
        uint8_t slot = f->ref_frame_idx[f->primary_ref_frame];
        if (slot < XRING_VPU_AV1_DPB_SLOTS && st->slots[slot].valid) {
            memcpy(lf->ref_deltas, st->slots[slot].lf_ref_deltas, sizeof(lf->ref_deltas));
            memcpy(lf->mode_deltas, st->slots[slot].lf_mode_deltas, sizeof(lf->mode_deltas));
        }
    }
    lf->level[0] = 0u;
    lf->level[1] = 0u;
    lf->level[2] = 0u;
    lf->level[3] = 0u;
    lf->sharpness = 0u;
    lf->delta_enabled = 0u;
    lf->delta_update = 0u;

    if (f->quant.coded_lossless != 0u || f->allow_intrabc != 0u)
        return;

    lf->level[0] = (uint8_t)br_read_bits(br, 6u);
    lf->level[1] = (uint8_t)br_read_bits(br, 6u);
    if (f->mono_chrome == 0u && (lf->level[0] != 0u || lf->level[1] != 0u)) {
        lf->level[2] = (uint8_t)br_read_bits(br, 6u);
        lf->level[3] = (uint8_t)br_read_bits(br, 6u);
    }
    lf->sharpness = (uint8_t)br_read_bits(br, 3u);
    lf->delta_enabled = (uint8_t)br_read_bits(br, 1u);
    if (lf->delta_enabled != 0u) {
        lf->delta_update = (uint8_t)br_read_bits(br, 1u);
        if (lf->delta_update != 0u) {
            for (i = 0u; i < 8u; i++) {
                if (br_read_bits(br, 1u) != 0u)
                    lf->ref_deltas[i] = (int8_t)br_read_su(br, 7u);
            }
            for (i = 0u; i < 2u; i++) {
                if (br_read_bits(br, 1u) != 0u)
                    lf->mode_deltas[i] = (int8_t)br_read_su(br, 7u);
            }
        }
    }
}

static void parse_cdef_params(struct av1_bitreader *br, struct xring_vpu_av1_frame *f)
{
    struct xring_vpu_av1_cdef_params *c = &f->cdef;
    uint32_t count;
    uint32_t i;

    memset(c, 0, sizeof(*c));
    if (f->quant.coded_lossless != 0u || f->allow_intrabc != 0u || f->enable_cdef_seq == 0u)
        return;

    c->damping_minus_3 = (uint8_t)br_read_bits(br, 2u);
    c->bits = (uint8_t)br_read_bits(br, 2u);
    count = 1u << c->bits;
    for (i = 0u; i < count; i++) {
        c->y_pri[i] = (uint8_t)br_read_bits(br, 4u);
        c->y_sec[i] = (uint8_t)br_read_bits(br, 2u);
        if (c->y_pri[i] != 0u || c->y_sec[i] != 0u)
            c->active_nonzero = 1u;
        if (f->mono_chrome == 0u) {
            c->uv_pri[i] = (uint8_t)br_read_bits(br, 4u);
            c->uv_sec[i] = (uint8_t)br_read_bits(br, 2u);
            if (c->uv_pri[i] != 0u || c->uv_sec[i] != 0u)
                c->active_nonzero = 1u;
        }
    }
}

static void parse_lr_params(struct av1_bitreader *br, struct xring_vpu_av1_frame *f)
{
    static const uint8_t lr_remap[4] = {
        XRING_VPU_AV1_LR_NONE,
        XRING_VPU_AV1_LR_SWITCHABLE,
        XRING_VPU_AV1_LR_WIENER,
        XRING_VPU_AV1_LR_SGRPROJ
    };
    struct xring_vpu_av1_lr_params *lr = &f->lr;
    uint32_t planes = (f->mono_chrome != 0u) ? 1u : 3u;
    uint32_t i;
    uint8_t lr_unit_shift;
    uint8_t lr_uv_shift = 0u;

    memset(lr, 0, sizeof(*lr));
    /* Verified OS4 libvpudec.so ReadLR @ 0x9dc4c / 0x9dff8: disabled LR sets unit_size={3,3,3}! */
    lr->unit_size[0] = 3u;
    lr->unit_size[1] = 3u;
    lr->unit_size[2] = 3u;

    if (f->quant.all_lossless != 0u || f->allow_intrabc != 0u || f->enable_restoration_seq == 0u)
        return;

    for (i = 0u; i < planes; i++) {
        uint32_t raw_t = br_read_bits(br, 2u);
        lr->type[i] = lr_remap[raw_t & 3u];
        if (lr->type[i] != XRING_VPU_AV1_LR_NONE) {
            lr->uses_lr = 1u;
            if (i > 0u)
                lr->uses_chroma_lr = 1u;
        }
    }
    if (lr->uses_lr == 0u)
        return;

    if (f->use_128x128_superblock != 0u) {
        lr_unit_shift = (uint8_t)(br_read_bits(br, 1u) + 1u);
    } else {
        lr_unit_shift = (uint8_t)br_read_bits(br, 1u);
        if (lr_unit_shift != 0u)
            lr_unit_shift = (uint8_t)(lr_unit_shift + br_read_bits(br, 1u));
    }
    if (lr->uses_chroma_lr != 0u)
        lr_uv_shift = (uint8_t)br_read_bits(br, 1u);

    lr->unit_size[0] = (uint8_t)(1u + lr_unit_shift);
    lr->unit_size[1] = (uint8_t)(1u + lr_unit_shift - lr_uv_shift);
    lr->unit_size[2] = lr->unit_size[1];
}

/* AV1 Spec Section 7.11.3.6 setup_shear() + OS4 libvpudec.so 0x83e60..0x83fe8. */
static int32_t av1_round_pow2_signed_shift6(int32_t v)
{
    int32_t q;

    if (v >= 0)
        q = (v + 32) >> 6;
    else
        q = -((-v + 32) >> 6);
    return q * 64;
}

static void av1_setup_shear(struct xring_vpu_av1_gm_entry *e)
{
    int32_t wm2 = e->params[2];
    int32_t wm3 = e->params[3];
    int32_t wm4 = e->params[4];
    int32_t wm5 = e->params[5];
    int32_t alpha;
    int32_t beta;
    int32_t gamma;
    int32_t delta;
    int32_t a32;
    int32_t b32;
    int32_t g32;
    int32_t d32;
    int32_t abs_a;
    int32_t abs_b;
    int32_t abs_g;
    int32_t abs_d;

    e->alpha = 0;
    e->beta = 0;
    e->gamma = 0;
    e->delta = 0;
    e->invalid = 0u;

    if (e->type <= XRING_VPU_AV1_GM_TRANSLATION)
        return;

    /* Shift from 16.16 down to 10.6 with rounding (WARP_PARAM_REDUCE_BITS = 6). */
    alpha = clip3_i32(-32768, 32767, wm2 - (1 << 16));
    beta = clip3_i32(-32768, 32767, wm3);

    if (wm2 == 0) {
        e->invalid = 1u;
        return;
    }

    {
        /* Exact AV1 Spec 7.11.3.6 resolve_divisor / shear division in int64 (zero signed << UB). */
        int64_t num_g = (int64_t)wm4 * INT64_C(65536);
        int64_t num_d = ((int64_t)wm5 * (int64_t)wm2 - (int64_t)wm3 * (int64_t)wm4);
        int64_t den = (int64_t)wm2;
        int64_t q_g;
        int64_t q_d;

        if (den < 0) {
            den = -den;
            num_g = -num_g;
            num_d = -num_d;
        }
        q_g = (num_g >= 0) ? ((num_g + den / 2) / den) : -((-num_g + den / 2) / den);
        q_d = (num_d >= 0) ? ((num_d + den / 2) / den) : -((-num_d + den / 2) / den);
        if (q_g > 32767)
            gamma = 32767;
        else if (q_g < -32768)
            gamma = -32768;
        else
            gamma = (int32_t)q_g;
        q_d -= INT64_C(65536);
        if (q_d > 32767)
            delta = 32767;
        else if (q_d < -32768)
            delta = -32768;
        else
            delta = (int32_t)q_d;
    }

    a32 = av1_round_pow2_signed_shift6(alpha);
    b32 = av1_round_pow2_signed_shift6(beta);
    g32 = av1_round_pow2_signed_shift6(gamma);
    d32 = av1_round_pow2_signed_shift6(delta);

    abs_a = (a32 < 0) ? -a32 : a32;
    abs_b = (b32 < 0) ? -b32 : b32;
    abs_g = (g32 < 0) ? -g32 : g32;
    abs_d = (d32 < 0) ? -d32 : d32;

    /* AV1 Spec Section 7.11.3.6 shear validity check (also verified 0x83f74..0x83fe4). */
    if ((4 * abs_a + 7 * abs_b) >= (1 << 16) || (4 * abs_g + 4 * abs_d) >= (1 << 16)) {
        e->alpha = 0;
        e->beta = 0;
        e->gamma = 0;
        e->delta = 0;
        e->invalid = 1u;
        return;
    }
    e->alpha = (int16_t)a32;
    e->beta = (int16_t)b32;
    e->gamma = (int16_t)g32;
    e->delta = (int16_t)d32;
}

static int32_t read_global_param(struct av1_bitreader *br,
                                 uint8_t gm_type,
                                 uint32_t idx,
                                 bool allow_hp_mv,
                                 int32_t prev_val)
{
    int32_t abs_bits;
    int32_t prec_bits;
    int32_t prec_diff;
    int32_t round_v;
    int32_t sub;
    int32_t mx;
    int32_t r;
    int32_t v;

    if (idx >= 2u) {
        abs_bits = 12;
        prec_bits = 15;
    } else if (gm_type == XRING_VPU_AV1_GM_TRANSLATION) {
        abs_bits = 9 - (allow_hp_mv ? 0 : 1);
        prec_bits = 3 - (allow_hp_mv ? 0 : 1);
    } else {
        abs_bits = 12;
        prec_bits = 6;
    }

    prec_diff = 16 - prec_bits;
    round_v = (idx % 3u == 2u) ? (1 << 16) : 0;
    sub = (idx % 3u == 2u) ? (1 << prec_bits) : 0;
    mx = 1 << abs_bits;
    r = (prev_val >> prec_diff) - sub;
    v = br_decode_subexp_with_ref(br, -mx, mx + 1, r);
    return (int32_t)((int64_t)v * (INT64_C(1) << prec_diff) + (int64_t)round_v);
}

static void parse_global_motion_params(struct av1_bitreader *br,
                                       const struct xring_vpu_av1_parser_state *st,
                                       struct xring_vpu_av1_frame *f)
{
    struct xring_vpu_av1_gm_params prev_gm;
    uint32_t i;

    init_default_gm(&f->gm);
    if (f->frame_is_intra != 0u)
        return;

    init_default_gm(&prev_gm);
    if (f->error_resilient_mode == 0u && f->primary_ref_frame < XRING_VPU_AV1_REFS_PER_FRAME) {
        uint8_t slot = f->ref_frame_idx[f->primary_ref_frame];
        if (slot < XRING_VPU_AV1_DPB_SLOTS && st->slots[slot].valid)
            prev_gm = st->slots[slot].gm;
    }

    for (i = 0u; i < XRING_VPU_AV1_REFS_PER_FRAME; i++) {
        struct xring_vpu_av1_gm_entry *e = &f->gm.ref[i];
        const struct xring_vpu_av1_gm_entry *pe = &prev_gm.ref[i];
        uint8_t t = XRING_VPU_AV1_GM_IDENTITY;

        if (br_read_bits(br, 1u) != 0u) { /* is_global */
            if (br_read_bits(br, 1u) != 0u) { /* is_rot_zoom */
                t = XRING_VPU_AV1_GM_ROTZOOM;
            } else {
                t = (br_read_bits(br, 1u) != 0u) ? XRING_VPU_AV1_GM_TRANSLATION
                                                 : XRING_VPU_AV1_GM_AFFINE;
            }
        }
        e->type = t;
        if (t >= XRING_VPU_AV1_GM_ROTZOOM) {
            e->params[2] = read_global_param(br, t, 2u, f->allow_high_precision_mv != 0u,
                                             pe->params[2]);
            e->params[3] = read_global_param(br, t, 3u, f->allow_high_precision_mv != 0u,
                                             pe->params[3]);
            if (t == XRING_VPU_AV1_GM_AFFINE) {
                e->params[4] = read_global_param(br, t, 4u, f->allow_high_precision_mv != 0u,
                                                 pe->params[4]);
                e->params[5] = read_global_param(br, t, 5u, f->allow_high_precision_mv != 0u,
                                                 pe->params[5]);
            } else {
                e->params[4] = -e->params[3];
                e->params[5] = e->params[2];
            }
        }
        if (t >= XRING_VPU_AV1_GM_TRANSLATION) {
            e->params[0] = read_global_param(br, t, 0u, f->allow_high_precision_mv != 0u,
                                             pe->params[0]);
            e->params[1] = read_global_param(br, t, 1u, f->allow_high_precision_mv != 0u,
                                             pe->params[1]);
        }
        av1_setup_shear(e);
    }
}

/* Complete bit-exact AV1 Spec Section 5.9.30 film_grain_params() parser. */
static int parse_film_grain_params(struct av1_bitreader *br,
                                   const struct xring_vpu_av1_seq_hdr *seq,
                                   const struct xring_vpu_av1_parser_state *st,
                                   struct xring_vpu_av1_frame *f)
{
    struct xring_vpu_av1_fgs_params *fg = &f->fgs;
    uint32_t i;
    uint32_t num_pos_luma;
    uint32_t num_pos_chroma;

    memset(fg, 0, sizeof(*fg));
    if (seq->film_grain_params_present == 0u ||
        (f->show_frame == 0u && f->showable_frame == 0u))
        return 0;

    fg->apply_grain = (uint8_t)br_read_bits(br, 1u);
    if (fg->apply_grain == 0u)
        return 0;

    fg->grain_seed = (uint16_t)br_read_bits(br, 16u);
    if (f->frame_type == XRING_VPU_AV1_INTER_FRAME)
        fg->update_grain = (uint8_t)br_read_bits(br, 1u);
    else
        fg->update_grain = 1u;

    if (fg->update_grain == 0u) {
        uint8_t ref_idx = (uint8_t)br_read_bits(br, 3u);
        uint16_t seed = fg->grain_seed;
        if (br->overflow)
            return -EBADMSG;
        if (ref_idx >= XRING_VPU_AV1_DPB_SLOTS || !st->slots[ref_idx].valid)
            return -EBADMSG;
        *fg = st->slots[ref_idx].fgs;
        fg->apply_grain = 1u;
        fg->grain_seed = seed;
        fg->update_grain = 0u;
        fg->film_grain_params_ref_idx = ref_idx;
        return 0;
    }

    fg->num_y_points = (uint8_t)br_read_bits(br, 4u);
    if (fg->num_y_points > 14u)
        return -EBADMSG;
    for (i = 0u; i < fg->num_y_points; i++) {
        fg->point_y_value[i] = (uint8_t)br_read_bits(br, 8u);
        fg->point_y_scaling[i] = (uint8_t)br_read_bits(br, 8u);
        if (i > 0u && fg->point_y_value[i] <= fg->point_y_value[i - 1u])
            return -EBADMSG;
    }

    if (seq->mono_chrome == 0u)
        fg->chroma_scaling_from_luma = (uint8_t)br_read_bits(br, 1u);

    if (seq->mono_chrome != 0u || fg->chroma_scaling_from_luma != 0u) {
        fg->num_cb_points = 0u;
        fg->num_cr_points = 0u;
    } else {
        fg->num_cb_points = (uint8_t)br_read_bits(br, 4u);
        if (fg->num_cb_points > 10u)
            return -EBADMSG;
        for (i = 0u; i < fg->num_cb_points; i++) {
            fg->point_cb_value[i] = (uint8_t)br_read_bits(br, 8u);
            fg->point_cb_scaling[i] = (uint8_t)br_read_bits(br, 8u);
            if (i > 0u && fg->point_cb_value[i] <= fg->point_cb_value[i - 1u])
                return -EBADMSG;
        }
        fg->num_cr_points = (uint8_t)br_read_bits(br, 4u);
        if (fg->num_cr_points > 10u)
            return -EBADMSG;
        for (i = 0u; i < fg->num_cr_points; i++) {
            fg->point_cr_value[i] = (uint8_t)br_read_bits(br, 8u);
            fg->point_cr_scaling[i] = (uint8_t)br_read_bits(br, 8u);
            if (i > 0u && fg->point_cr_value[i] <= fg->point_cr_value[i - 1u])
                return -EBADMSG;
        }
    }

    fg->grain_scaling_minus_8 = (uint8_t)br_read_bits(br, 2u);
    fg->ar_coeff_lag = (uint8_t)br_read_bits(br, 2u);
    num_pos_luma = 2u * (uint32_t)fg->ar_coeff_lag * ((uint32_t)fg->ar_coeff_lag + 1u);
    num_pos_chroma = num_pos_luma + ((fg->num_y_points > 0u) ? 1u : 0u);
    if (fg->num_y_points > 0u) {
        for (i = 0u; i < num_pos_luma && i < 24u; i++)
            fg->ar_coeffs_y[i] = (int8_t)((int32_t)br_read_bits(br, 8u) - 128);
    }
    if (fg->chroma_scaling_from_luma != 0u || fg->num_cb_points > 0u) {
        for (i = 0u; i < num_pos_chroma && i < 25u; i++)
            fg->ar_coeffs_cb[i] = (int8_t)((int32_t)br_read_bits(br, 8u) - 128);
    }
    if (fg->chroma_scaling_from_luma != 0u || fg->num_cr_points > 0u) {
        for (i = 0u; i < num_pos_chroma && i < 25u; i++)
            fg->ar_coeffs_cr[i] = (int8_t)((int32_t)br_read_bits(br, 8u) - 128);
    }

    fg->ar_coeff_shift_minus_6 = (uint8_t)br_read_bits(br, 2u);
    fg->grain_scale_shift = (uint8_t)br_read_bits(br, 2u);
    if (fg->num_cb_points > 0u) {
        fg->cb_mult = (uint8_t)br_read_bits(br, 8u);
        fg->cb_luma_mult = (uint8_t)br_read_bits(br, 8u);
        fg->cb_offset = (uint16_t)br_read_bits(br, 9u);
    }
    if (fg->num_cr_points > 0u) {
        fg->cr_mult = (uint8_t)br_read_bits(br, 8u);
        fg->cr_luma_mult = (uint8_t)br_read_bits(br, 8u);
        fg->cr_offset = (uint16_t)br_read_bits(br, 9u);
    }
    fg->overlap_flag = (uint8_t)br_read_bits(br, 1u);
    fg->clip_to_restricted_range = (uint8_t)br_read_bits(br, 1u);
    return br->overflow ? -EBADMSG : 0;
}

/* AV1 Spec Section 7.8 set_frame_refs() for frame_refs_short_signaling == 1. */
static int set_frame_refs_short(const struct xring_vpu_av1_parser_state *st,
                                uint8_t last_idx,
                                uint8_t gold_idx,
                                struct xring_vpu_av1_frame *f)
{
    static const uint8_t ref_order_prio[5] = {
        XRING_VPU_AV1_REF_LAST2,
        XRING_VPU_AV1_REF_LAST3,
        XRING_VPU_AV1_REF_BWDREF,
        XRING_VPU_AV1_REF_ALTREF2,
        XRING_VPU_AV1_REF_ALTREF
    };
    int32_t shifted_oh[XRING_VPU_AV1_DPB_SLOTS];
    uint8_t used[XRING_VPU_AV1_DPB_SLOTS];
    int32_t cur_oh = (int32_t)f->order_hint;
    int32_t cur_frame_hint;
    int32_t last_oh;
    int32_t gold_oh;
    int32_t i;

    if (last_idx >= XRING_VPU_AV1_DPB_SLOTS || gold_idx >= XRING_VPU_AV1_DPB_SLOTS)
        return -EBADMSG;

    for (i = 0; i < (int32_t)XRING_VPU_AV1_REFS_PER_FRAME; i++)
        f->ref_frame_idx[i] = 0xFFu;
    memset(used, 0, sizeof(used));

    f->ref_frame_idx[XRING_VPU_AV1_REF_LAST - 1u] = last_idx;
    f->ref_frame_idx[XRING_VPU_AV1_REF_GOLDEN - 1u] = gold_idx;
    used[last_idx] = 1u;
    used[gold_idx] = 1u;

    cur_frame_hint = 1 << (f->order_hint_bits - 1u);
    for (i = 0; i < (int32_t)XRING_VPU_AV1_DPB_SLOTS; i++) {
        int32_t oh = st->slots[i].valid ? (int32_t)st->slots[i].order_hint : 0;
        shifted_oh[i] = cur_frame_hint +
                        av1_get_relative_dist(oh, cur_oh, f->enable_order_hint, f->order_hint_bits);
    }
    last_oh = shifted_oh[last_idx];
    gold_oh = shifted_oh[gold_idx];
    if (last_oh >= cur_frame_hint || gold_oh >= cur_frame_hint)
        return -EBADMSG;

    /* Helper: find latest backward (> cur), earliest backward, latest forward (< cur). */
    {
        int32_t best = -1;
        int32_t best_h = -1;
        for (i = 0; i < 8; i++) {
            if (!used[i] && shifted_oh[i] > cur_frame_hint && (best < 0 || shifted_oh[i] >= best_h)) {
                best = i;
                best_h = shifted_oh[i];
            }
        }
        if (best >= 0) {
            f->ref_frame_idx[XRING_VPU_AV1_REF_ALTREF - 1u] = (uint8_t)best;
            used[best] = 1u;
        }
    }
    {
        int32_t best = -1;
        int32_t best_h = INT32_MAX;
        for (i = 0; i < 8; i++) {
            if (!used[i] && shifted_oh[i] > cur_frame_hint && (best < 0 || shifted_oh[i] < best_h)) {
                best = i;
                best_h = shifted_oh[i];
            }
        }
        if (best >= 0) {
            f->ref_frame_idx[XRING_VPU_AV1_REF_BWDREF - 1u] = (uint8_t)best;
            used[best] = 1u;
        }
    }
    {
        int32_t best = -1;
        int32_t best_h = INT32_MAX;
        for (i = 0; i < 8; i++) {
            if (!used[i] && shifted_oh[i] > cur_frame_hint && (best < 0 || shifted_oh[i] < best_h)) {
                best = i;
                best_h = shifted_oh[i];
            }
        }
        if (best >= 0) {
            f->ref_frame_idx[XRING_VPU_AV1_REF_ALTREF2 - 1u] = (uint8_t)best;
            used[best] = 1u;
        }
    }
    for (i = 0; i < 5; i++) {
        uint8_t rn = ref_order_prio[i] - 1u;
        if (f->ref_frame_idx[rn] == 0xFFu) {
            int32_t best = -1;
            int32_t best_h = -1;
            int32_t j;
            for (j = 0; j < 8; j++) {
                if (!used[j] && shifted_oh[j] < cur_frame_hint &&
                    (best < 0 || shifted_oh[j] >= best_h)) {
                    best = j;
                    best_h = shifted_oh[j];
                }
            }
            if (best >= 0) {
                f->ref_frame_idx[rn] = (uint8_t)best;
                used[best] = 1u;
            }
        }
    }
    {
        int32_t earliest = 0;
        int32_t earliest_h = shifted_oh[0];
        for (i = 1; i < 8; i++) {
            if (shifted_oh[i] < earliest_h) {
                earliest = i;
                earliest_h = shifted_oh[i];
            }
        }
        for (i = 0; i < (int32_t)XRING_VPU_AV1_REFS_PER_FRAME; i++) {
            if (f->ref_frame_idx[i] == 0xFFu)
                f->ref_frame_idx[i] = (uint8_t)earliest;
        }
    }
    return 0;
}

static void parse_skip_mode_params(struct av1_bitreader *br,
                                   struct xring_vpu_av1_frame *f)
{
    int32_t fwd_idx = -1;
    int32_t fwd_hint = 0;
    int32_t bwd_idx = -1;
    int32_t bwd_hint = 0;
    uint32_t i;
    bool allowed = false;

    f->skip_mode_present = 0u;
    f->skip_mode_frame[0] = 0u;
    f->skip_mode_frame[1] = 0u;

    if (f->frame_is_intra != 0u || f->reference_select == 0u || f->enable_order_hint == 0u)
        return;

    for (i = 0u; i < XRING_VPU_AV1_REFS_PER_FRAME; i++) {
        int32_t rh = (int32_t)f->ref_order_hint[f->ref_frame_idx[i]];
        if (av1_get_relative_dist(rh, (int32_t)f->order_hint,
                                  f->enable_order_hint, f->order_hint_bits) < 0) {
            if (fwd_idx < 0 ||
                av1_get_relative_dist(rh, fwd_hint, f->enable_order_hint, f->order_hint_bits) > 0) {
                fwd_idx = (int32_t)i;
                fwd_hint = rh;
            }
        } else if (av1_get_relative_dist(rh, (int32_t)f->order_hint,
                                         f->enable_order_hint, f->order_hint_bits) > 0) {
            if (bwd_idx < 0 ||
                av1_get_relative_dist(rh, bwd_hint, f->enable_order_hint, f->order_hint_bits) < 0) {
                bwd_idx = (int32_t)i;
                bwd_hint = rh;
            }
        }
    }

    if (fwd_idx >= 0 && bwd_idx >= 0) {
        allowed = true;
        f->skip_mode_frame[0] = (uint8_t)((fwd_idx < bwd_idx ? fwd_idx : bwd_idx) + 1);
        f->skip_mode_frame[1] = (uint8_t)((fwd_idx < bwd_idx ? bwd_idx : fwd_idx) + 1);
    } else if (fwd_idx >= 0) {
        int32_t sec_idx = -1;
        int32_t sec_hint = 0;
        for (i = 0u; i < XRING_VPU_AV1_REFS_PER_FRAME; i++) {
            int32_t rh = (int32_t)f->ref_order_hint[f->ref_frame_idx[i]];
            if (av1_get_relative_dist(rh, fwd_hint, f->enable_order_hint, f->order_hint_bits) < 0) {
                if (sec_idx < 0 ||
                    av1_get_relative_dist(rh, sec_hint,
                                          f->enable_order_hint, f->order_hint_bits) > 0) {
                    sec_idx = (int32_t)i;
                    sec_hint = rh;
                }
            }
        }
        if (sec_idx >= 0) {
            allowed = true;
            f->skip_mode_frame[0] = (uint8_t)((fwd_idx < sec_idx ? fwd_idx : sec_idx) + 1);
            f->skip_mode_frame[1] = (uint8_t)((fwd_idx < sec_idx ? sec_idx : fwd_idx) + 1);
        }
    }

    if (allowed)
        f->skip_mode_present = (uint8_t)br_read_bits(br, 1u);
}

/* Derive per-ref relative distances, unique ref count, and MFMV candidates
 * (AV1 Spec Section 7.9.2 + OS4 libvpudec.so Av1AsicInitPicture 0x94b70..0x955d4). */
static void compute_inter_ref_and_mfmv(const struct xring_vpu_av1_parser_state *st,
                                       struct xring_vpu_av1_frame *f)
{
    uint32_t i;
    uint32_t j;

    f->mf_count = 0u;
    f->mf_types[0] = 0u; f->mf_types[1] = 0u; f->mf_types[2] = 0u;
    f->mf_valid[0] = 0u; f->mf_valid[1] = 0u; f->mf_valid[2] = 0u;
    memset(f->mf_offsets, 0, sizeof(f->mf_offsets));
    memset(f->cur_offsets, 0, sizeof(f->cur_offsets));
    memset(f->cur_roffsets, 0, sizeof(f->cur_roffsets));
    f->prev_dim_mismatch = 0u;

    if (f->frame_is_intra != 0u) {
        f->unique_ref_count = (f->allow_intrabc != 0u) ? 1u : 0u;
        return;
    }

    /* Count unique DPB slots referenced by LAST..ALTREF (0x94bc4..0x94bfc). */
    {
        uint8_t seen = 0u;
        uint8_t cnt = 0u;
        for (i = 0u; i < XRING_VPU_AV1_REFS_PER_FRAME; i++) {
            uint8_t s = f->ref_frame_idx[i];
            if (s < XRING_VPU_AV1_DPB_SLOTS && (seen & (1u << s)) == 0u) {
                seen |= (uint8_t)(1u << s);
                cnt++;
            }
        }
        f->unique_ref_count = cnt;
    }

    /* Check primary_ref_frame dimension mismatch (0x95514..0x95564). */
    if (f->primary_ref_frame < XRING_VPU_AV1_REFS_PER_FRAME) {
        uint8_t ps = f->ref_frame_idx[f->primary_ref_frame];
        if (ps < XRING_VPU_AV1_DPB_SLOTS && st->slots[ps].valid) {
            uint32_t cur_wc = (f->upscaled_width + 7u) >> 3;
            uint32_t cur_hc = (f->frame_height + 7u) >> 3;
            uint32_t ref_wc = (st->slots[ps].width + 7u) >> 3;
            uint32_t ref_hc = (st->slots[ps].height + 7u) >> 3;
            if (cur_wc != ref_wc || cur_hc != ref_hc)
                f->prev_dim_mismatch = 1u;
        }
    }

    for (i = 0u; i < XRING_VPU_AV1_REFS_PER_FRAME; i++) {
        int32_t rh = (int32_t)f->ref_order_hint[f->ref_frame_idx[i]];
        int32_t d = av1_get_relative_dist((int32_t)f->order_hint, rh,
                                          f->enable_order_hint, f->order_hint_bits);
        int32_t rd = av1_get_relative_dist(rh, (int32_t)f->order_hint,
                                           f->enable_order_hint, f->order_hint_bits);
        f->cur_offsets[i] = (int16_t)d;
        f->cur_roffsets[i] = (int16_t)rd;
    }

    /* MFMV candidate selection (LAST, BWDREF, ALTREF2, ALTREF, LAST2). */
    if (f->enable_order_hint != 0u) {
        static const uint8_t cand_refs[5] = {
            XRING_VPU_AV1_REF_LAST,
            XRING_VPU_AV1_REF_BWDREF,
            XRING_VPU_AV1_REF_ALTREF2,
            XRING_VPU_AV1_REF_ALTREF,
            XRING_VPU_AV1_REF_LAST2
        };
        uint32_t cur_wc = (f->upscaled_width + 7u) >> 3;
        uint32_t cur_hc = (f->frame_height + 7u) >> 3;
        uint8_t gold_slot = f->ref_frame_idx[XRING_VPU_AV1_REF_GOLDEN - 1u];
        int32_t gold_oh = (gold_slot < 8u && st->slots[gold_slot].valid)
                              ? (int32_t)st->slots[gold_slot].order_hint
                              : -1;
        uint8_t mf_slots[3] = { 0u, 0u, 0u };

        for (i = 0u; i < 5u && f->mf_count < 3u; i++) {
            uint8_t rtype = cand_refs[i];
            uint8_t slot = f->ref_frame_idx[rtype - 1u];
            const struct xring_vpu_av1_ref_slot_state *rs;
            int32_t dist;

            if (slot >= XRING_VPU_AV1_DPB_SLOTS || !st->slots[slot].valid)
                continue;
            rs = &st->slots[slot];
            if (rs->frame_type == XRING_VPU_AV1_KEY_FRAME ||
                rs->frame_type == XRING_VPU_AV1_INTRA_ONLY_FRAME)
                continue;
            if (((rs->width + 7u) >> 3) != cur_wc || ((rs->height + 7u) >> 3) != cur_hc)
                continue;
            if (rtype == XRING_VPU_AV1_REF_LAST) {
                int32_t last_ref_alt = (int32_t)rs->saved_ref_order_hints[XRING_VPU_AV1_REF_ALTREF - 1u];
                if (gold_oh >= 0 && last_ref_alt == gold_oh)
                    continue;
            }
            dist = (int32_t)f->cur_offsets[rtype - 1u];
            if (i >= 1u && i <= 3u) {
                /* BWDREF/ALTREF2/ALTREF must be backward (ref_oh > cur_oh -> dist < 0). */
                if (dist >= 0)
                    continue;
            }
            if (dist < -XRING_VPU_AV1_MAX_FRAME_DISTANCE ||
                dist > XRING_VPU_AV1_MAX_FRAME_DISTANCE)
                continue;

            f->mf_types[f->mf_count] = rtype;
            mf_slots[f->mf_count] = slot;
            f->mf_count++;
        }

        if (f->use_ref_frame_mvs != 0u) {
            for (i = 0u; i < f->mf_count; i++) {
                const struct xring_vpu_av1_ref_slot_state *rs = &st->slots[mf_slots[i]];
                f->mf_valid[i] = 1u;
                for (j = 0u; j < XRING_VPU_AV1_REFS_PER_FRAME; j++) {
                    f->mf_offsets[i][j] = (int16_t)av1_get_relative_dist(
                        (int32_t)rs->order_hint,
                        (int32_t)rs->saved_ref_order_hints[j],
                        f->enable_order_hint, f->order_hint_bits);
                }
            }
        }
    }
}

/* Prepare 12,256 B IN_PROBTABLE + 138 B NDVC for frame before HW execution
 * (AV1 Spec Section 6.8.2 + OS4 libvpudec.so Av1AsicProbUpdate @ 0x97a10). */
static int prepare_frame_cdfs(const struct xring_vpu_av1_parser_state *st,
                              struct xring_vpu_av1_frame *f)
{
    int rc;

    f->q_ctx = xring_vpu_av1_get_q_ctx(f->quant.base_q_idx);
    if (f->primary_ref_frame == XRING_VPU_AV1_PRIMARY_REF_NONE) {
        rc = xring_vpu_av1_fill_default_cdfs(f->quant.base_q_idx, f->prob_tbl, sizeof(f->prob_tbl));
        if (rc != 0)
            return rc;
        rc = xring_vpu_av1_fill_default_ndvc(f->ndvc_tbl, sizeof(f->ndvc_tbl));
        if (rc != 0)
            return rc;
    } else {
        uint8_t slot = f->ref_frame_idx[f->primary_ref_frame];
        if (slot < XRING_VPU_AV1_DPB_SLOTS && st->slots[slot].valid) {
            memcpy(f->prob_tbl, st->slots[slot].cdfs, sizeof(f->prob_tbl));
            memcpy(f->ndvc_tbl, st->slots[slot].cdfs_ndvc, sizeof(f->ndvc_tbl));
            /* Ensure 4 dummy holes remain strictly zeroed. */
            memset(f->prob_tbl + XRING_VPU_AV1_DUMMY0_OFF, 0, XRING_VPU_AV1_DUMMY0_BYTES);
            memset(f->prob_tbl + XRING_VPU_AV1_DUMMY1_OFF, 0, XRING_VPU_AV1_DUMMY1_BYTES);
            memset(f->prob_tbl + XRING_VPU_AV1_DUMMY2_OFF, 0, XRING_VPU_AV1_DUMMY2_BYTES);
            memset(f->prob_tbl + XRING_VPU_AV1_DUMMY3_OFF, 0, XRING_VPU_AV1_DUMMY3_BYTES);
        } else {
            rc = xring_vpu_av1_fill_default_cdfs(f->quant.base_q_idx,
                                                 f->prob_tbl, sizeof(f->prob_tbl));
            if (rc != 0)
                return rc;
            rc = xring_vpu_av1_fill_default_ndvc(f->ndvc_tbl, sizeof(f->ndvc_tbl));
            if (rc != 0)
                return rc;
        }
    }

    /* Av1AsicProbUpdate @ 0x97a64..0x97ab4: on KEY_FRAME || INTRA_ONLY, overlay
     * 138 B NDVC into IN_PROBTABLE + 0x890..0x91A. */
    if (f->frame_is_intra != 0u) {
        memcpy(f->prob_tbl + XRING_VPU_AV1_NDVC_OFF, f->ndvc_tbl, XRING_VPU_AV1_NDVC_BYTES);
    }
    return 0;
}

static int parse_uncompressed_header(struct av1_bitreader *br,
                                     const struct xring_vpu_av1_parser_state *st,
                                     struct xring_vpu_av1_frame *f)
{
    const struct xring_vpu_av1_seq_hdr *seq = &st->seq;
    uint32_t i;
    int rc;

    if (!seq->valid)
        return -EBADMSG;

    memset(f, 0, sizeof(*f));
    f->seq_profile = seq->seq_profile;
    f->bit_depth = seq->bit_depth;
    f->use_128x128_superblock = seq->use_128x128_superblock;
    f->enable_order_hint = seq->enable_order_hint;
    f->order_hint_bits = seq->order_hint_bits;
    f->enable_filter_intra = seq->enable_filter_intra;
    f->enable_intra_edge_filter = seq->enable_intra_edge_filter;
    f->enable_interintra_compound = seq->enable_interintra_compound;
    f->enable_masked_compound = seq->enable_masked_compound;
    f->enable_dual_filter = seq->enable_dual_filter;
    f->enable_jnt_comp = seq->enable_jnt_comp;
    f->enable_cdef_seq = seq->enable_cdef;
    f->enable_restoration_seq = seq->enable_restoration;
    f->mono_chrome = seq->mono_chrome;

    for (i = 0u; i < XRING_VPU_AV1_DPB_SLOTS; i++)
        f->ref_order_hint[i] = st->slots[i].valid ? st->slots[i].order_hint : 0u;

    if (seq->reduced_still_picture_header != 0u) {
        f->show_existing_frame = 0u;
        f->frame_type = XRING_VPU_AV1_KEY_FRAME;
        f->frame_is_intra = 1u;
        f->show_frame = 1u;
        f->showable_frame = 0u;
        f->error_resilient_mode = 1u;
        f->disable_cdf_update = 0u;
        f->allow_screen_content_tools = 0u;
        f->force_integer_mv = 0u;
        f->primary_ref_frame = XRING_VPU_AV1_PRIMARY_REF_NONE;
        f->refresh_frame_flags = 0xFFu;
        f->disable_frame_end_update_cdf = 1u;
        parse_frame_size_and_render(br, seq, false, f);
    } else {
        uint8_t frame_size_override_flag = 0u;

        f->show_existing_frame = (uint8_t)br_read_bits(br, 1u);
        if (f->show_existing_frame != 0u) {
            f->frame_to_show_map_idx = (uint8_t)br_read_bits(br, 3u);
            if (seq->decoder_model_info_present != 0u && seq->equal_picture_interval == 0u)
                (void)br_read_bits(br, (uint32_t)seq->frame_presentation_time_length_minus_1 + 1u);
            if (seq->frame_id_numbers_present != 0u) {
                uint32_t id_len = (uint32_t)seq->additional_frame_id_length +
                                  (uint32_t)seq->delta_frame_id_length;
                (void)br_read_bits(br, id_len);
            }
            if (br->overflow || f->frame_to_show_map_idx >= XRING_VPU_AV1_DPB_SLOTS)
                return -EBADMSG;
            if (!st->slots[f->frame_to_show_map_idx].valid)
                return -EBADMSG;
            if (st->slots[f->frame_to_show_map_idx].bit_depth != seq->bit_depth)
                return -ENOTSUP;
            f->bit_depth = st->slots[f->frame_to_show_map_idx].bit_depth;
            f->show_frame = 1u;
            f->upscaled_width = st->slots[f->frame_to_show_map_idx].width;
            f->frame_width = f->upscaled_width;
            f->frame_height = st->slots[f->frame_to_show_map_idx].height;
            f->render_width = st->slots[f->frame_to_show_map_idx].render_width;
            f->render_height = st->slots[f->frame_to_show_map_idx].render_height;
            f->coded_width = (f->upscaled_width + 7u) & ~7u;
            f->coded_height = (f->frame_height + 7u) & ~7u;
            f->sb64_cols = (f->upscaled_width + 63u) >> 6;
            f->sb64_rows = (f->frame_height + 63u) >> 6;
            return 0;
        }

        f->frame_type = (uint8_t)br_read_bits(br, 2u);
        f->frame_is_intra = (f->frame_type == XRING_VPU_AV1_KEY_FRAME ||
                             f->frame_type == XRING_VPU_AV1_INTRA_ONLY_FRAME) ? 1u : 0u;
        f->show_frame = (uint8_t)br_read_bits(br, 1u);
        if (f->show_frame != 0u && seq->decoder_model_info_present != 0u &&
            seq->equal_picture_interval == 0u) {
            (void)br_read_bits(br, (uint32_t)seq->frame_presentation_time_length_minus_1 + 1u);
        }
        if (f->show_frame != 0u)
            f->showable_frame = (f->frame_type != XRING_VPU_AV1_KEY_FRAME) ? 1u : 0u;
        else
            f->showable_frame = (uint8_t)br_read_bits(br, 1u);

        if (f->frame_type == XRING_VPU_AV1_SWITCH_FRAME ||
            (f->frame_type == XRING_VPU_AV1_KEY_FRAME && f->show_frame != 0u)) {
            f->error_resilient_mode = 1u;
        } else {
            f->error_resilient_mode = (uint8_t)br_read_bits(br, 1u);
        }

        f->disable_cdf_update = (uint8_t)br_read_bits(br, 1u);
        if (seq->seq_force_screen_content_tools == 2u)
            f->allow_screen_content_tools = (uint8_t)br_read_bits(br, 1u);
        else
            f->allow_screen_content_tools = seq->seq_force_screen_content_tools;

        if (f->allow_screen_content_tools != 0u) {
            if (seq->seq_force_integer_mv == 2u)
                f->force_integer_mv = (uint8_t)br_read_bits(br, 1u);
            else
                f->force_integer_mv = seq->seq_force_integer_mv;
        } else {
            f->force_integer_mv = 0u;
        }

        if (seq->frame_id_numbers_present != 0u) {
            uint32_t id_len = (uint32_t)seq->additional_frame_id_length +
                              (uint32_t)seq->delta_frame_id_length;
            f->current_frame_id = br_read_bits(br, id_len);
        }

        if (f->frame_type == XRING_VPU_AV1_SWITCH_FRAME)
            frame_size_override_flag = 1u;
        else
            frame_size_override_flag = (uint8_t)br_read_bits(br, 1u);

        if (seq->enable_order_hint != 0u)
            f->order_hint = (uint8_t)br_read_bits(br, seq->order_hint_bits);

        if (f->frame_is_intra != 0u || f->error_resilient_mode != 0u)
            f->primary_ref_frame = XRING_VPU_AV1_PRIMARY_REF_NONE;
        else
            f->primary_ref_frame = (uint8_t)br_read_bits(br, 3u);

        if (seq->decoder_model_info_present != 0u) {
            if (br_read_bits(br, 1u) != 0u) { /* buffer_removal_time_present_flag */
                for (i = 0u; i < 32u; i++) {
                    if (seq->op_decoder_model_present[i] != 0u) {
                        (void)br_read_bits(br,
                            (uint32_t)seq->buffer_removal_time_length_minus_1 + 1u);
                    }
                }
            }
        }

        if (f->frame_type == XRING_VPU_AV1_SWITCH_FRAME ||
            (f->frame_type == XRING_VPU_AV1_KEY_FRAME && f->show_frame != 0u)) {
            f->refresh_frame_flags = 0xFFu;
        } else {
            f->refresh_frame_flags = (uint8_t)br_read_bits(br, 8u);
        }

        if ((f->frame_is_intra == 0u || f->refresh_frame_flags != 0xFFu) &&
            f->error_resilient_mode != 0u && seq->enable_order_hint != 0u) {
            for (i = 0u; i < XRING_VPU_AV1_DPB_SLOTS; i++)
                f->ref_order_hint[i] = (uint8_t)br_read_bits(br, seq->order_hint_bits);
        }

        if (f->frame_is_intra != 0u) {
            parse_frame_size_and_render(br, seq, frame_size_override_flag != 0u, f);
            if (f->allow_screen_content_tools != 0u && f->upscaled_width == f->frame_width)
                f->allow_intrabc = (uint8_t)br_read_bits(br, 1u);
        } else {
            uint8_t short_sig = 0u;
            bool found_ref = false;

            if (seq->enable_order_hint != 0u)
                short_sig = (uint8_t)br_read_bits(br, 1u);

            if (short_sig != 0u) {
                uint8_t last_idx = (uint8_t)br_read_bits(br, 3u);
                uint8_t gold_idx = (uint8_t)br_read_bits(br, 3u);
                if (br->overflow)
                    return -EBADMSG;
                rc = set_frame_refs_short(st, last_idx, gold_idx, f);
                if (rc != 0)
                    return rc;
            } else {
                for (i = 0u; i < XRING_VPU_AV1_REFS_PER_FRAME; i++) {
                    f->ref_frame_idx[i] = (uint8_t)br_read_bits(br, 3u);
                    if (seq->frame_id_numbers_present != 0u)
                        (void)br_read_bits(br, seq->delta_frame_id_length);
                }
            }

            if (frame_size_override_flag != 0u && f->error_resilient_mode == 0u) {
                for (i = 0u; i < XRING_VPU_AV1_REFS_PER_FRAME; i++) {
                    if (br_read_bits(br, 1u) != 0u) { /* found_ref */
                        uint8_t s = f->ref_frame_idx[i];
                        if (s >= XRING_VPU_AV1_DPB_SLOTS || !st->slots[s].valid)
                            return -EBADMSG;
                        f->frame_width = st->slots[s].width;
                        f->frame_height = st->slots[s].height;
                        f->render_width = st->slots[s].render_width;
                        f->render_height = st->slots[s].render_height;
                        parse_superres_params(br, seq, f);
                        found_ref = true;
                        break;
                    }
                }
                if (!found_ref)
                    parse_frame_size_and_render(br, seq, true, f);
            } else {
                parse_frame_size_and_render(br, seq, frame_size_override_flag != 0u, f);
            }

            if (f->force_integer_mv != 0u)
                f->allow_high_precision_mv = 0u;
            else
                f->allow_high_precision_mv = (uint8_t)br_read_bits(br, 1u);

            if (br_read_bits(br, 1u) != 0u) /* is_filter_switchable */
                f->interpolation_filter = XRING_VPU_AV1_FILT_SWITCHABLE;
            else
                f->interpolation_filter = (uint8_t)br_read_bits(br, 2u);

            f->is_motion_mode_switchable = (uint8_t)br_read_bits(br, 1u);
            if (f->error_resilient_mode != 0u || seq->enable_ref_frame_mvs == 0u)
                f->use_ref_frame_mvs = 0u;
            else
                f->use_ref_frame_mvs = (uint8_t)br_read_bits(br, 1u);
        }

        if (f->disable_cdf_update != 0u)
            f->disable_frame_end_update_cdf = 1u;
        else
            f->disable_frame_end_update_cdf = (uint8_t)br_read_bits(br, 1u);
    }

    if (br->overflow)
        return -EBADMSG;

    /* Validate decoded frame dimensions (VC9000D 64..8192, even for 4:2:0). */
    if (f->upscaled_width < XRING_VPU_AV1_MIN_DIM || f->upscaled_width > XRING_VPU_AV1_MAX_DIM ||
        f->frame_height < XRING_VPU_AV1_MIN_DIM || f->frame_height > XRING_VPU_AV1_MAX_DIM ||
        (f->upscaled_width & 1u) != 0u || (f->frame_height & 1u) != 0u)
        return -ENOTSUP;

    f->coded_width = (f->upscaled_width + 7u) & ~7u;
    f->coded_height = (f->frame_height + 7u) & ~7u;
    f->sb64_cols = (f->upscaled_width + 63u) >> 6;
    f->sb64_rows = (f->frame_height + 63u) >> 6;

    /* Compute ref_frame_sign_bias[0..6] before skip_mode_params & MFMV. */
    if (f->frame_is_intra == 0u) {
        for (i = 0u; i < XRING_VPU_AV1_REFS_PER_FRAME; i++) {
            int32_t rh = (int32_t)f->ref_order_hint[f->ref_frame_idx[i]];
            f->ref_frame_sign_bias[i] =
                (av1_get_relative_dist(rh, (int32_t)f->order_hint,
                                       f->enable_order_hint, f->order_hint_bits) > 0) ? 1u : 0u;
        }
    }

    rc = parse_tile_info(br, f);
    if (rc != 0)
        return rc;

    parse_quantization_params(br, seq, &f->quant);
    parse_segmentation_params(br, st, f);
    compute_lossless_flags(f);

    /* delta_q_params() & delta_lf_params() (Section 5.9.17..18). */
    if (f->quant.base_q_idx > 0u) {
        f->quant.delta_q_present = (uint8_t)br_read_bits(br, 1u);
        if (f->quant.delta_q_present != 0u)
            f->quant.delta_q_res = (uint8_t)br_read_bits(br, 2u);
    }
    if (f->quant.delta_q_present != 0u && f->allow_intrabc == 0u) {
        f->lf.delta_lf_present = (uint8_t)br_read_bits(br, 1u);
        if (f->lf.delta_lf_present != 0u) {
            f->lf.delta_lf_res = (uint8_t)br_read_bits(br, 2u);
            f->lf.delta_lf_multi = (uint8_t)br_read_bits(br, 1u);
        }
    }

    parse_loop_filter_params(br, st, f);
    parse_cdef_params(br, f);
    parse_lr_params(br, f);

    /* read_tx_mode() (Section 5.9.21 + OS4 libvpudec.so @ 0x9e058..0x9e080). */
    if (f->quant.coded_lossless != 0u)
        f->hw_tx_mode = XRING_VPU_AV1_HW_TX_ONLY_4X4;
    else
        f->hw_tx_mode = (br_read_bits(br, 1u) != 0u) ? XRING_VPU_AV1_HW_TX_SELECT
                                                     : XRING_VPU_AV1_HW_TX_LARGEST;

    /* frame_reference_mode() (Section 5.9.23). */
    if (f->frame_is_intra == 0u)
        f->reference_select = (uint8_t)br_read_bits(br, 1u);
    else
        f->reference_select = 0u;

    parse_skip_mode_params(br, f);

    if (f->frame_is_intra == 0u && f->error_resilient_mode == 0u && seq->enable_warped_motion != 0u)
        f->allow_warped_motion = (uint8_t)br_read_bits(br, 1u);
    else
        f->allow_warped_motion = 0u;

    f->reduced_tx_set = (uint8_t)br_read_bits(br, 1u);

    parse_global_motion_params(br, st, f);

    rc = parse_film_grain_params(br, seq, st, f);
    if (rc != 0)
        return rc;
    if (br->overflow)
        return -EBADMSG;

    compute_inter_ref_and_mfmv(st, f);
    rc = prepare_frame_cdfs(st, f);
    return rc;
}

/* Parse tile_group_obu payload starting at payload_off inside tu[0..tu_len). */
static int parse_tile_group_payload(const uint8_t *tu,
                                    size_t tu_len,
                                    size_t tg_payload_off,
                                    size_t tg_payload_size,
                                    struct xring_vpu_av1_frame *f,
                                    uint32_t *next_expected_tile)
{
    struct av1_bitreader br;
    uint32_t tile_bits;
    uint32_t tg_start = 0u;
    uint32_t tg_end = f->num_tiles - 1u;
    size_t hdr_bytes;
    size_t cur;
    size_t tg_end_abs;
    uint32_t tid;
    int rc;

    if (tg_payload_off > tu_len || tg_payload_size > tu_len - tg_payload_off || tg_payload_size == 0u)
        return -EBADMSG;

    br_init(&br, tu + tg_payload_off, tg_payload_size);
    tile_bits = (uint32_t)f->tile_cols_log2 + (uint32_t)f->tile_rows_log2;
    if (f->num_tiles > 1u) {
        if (br_read_bits(&br, 1u) != 0u) { /* tile_start_and_end_present_flag */
            tg_start = br_read_bits(&br, tile_bits);
            tg_end = br_read_bits(&br, tile_bits);
        }
    }
    if (br.overflow)
        return -EBADMSG;
    rc = br_byte_align(&br);
    if (rc != 0)
        return rc;

    if (tg_start != *next_expected_tile || tg_start > tg_end || tg_end >= f->num_tiles)
        return -EBADMSG;

    hdr_bytes = br.bit_pos >> 3;
    if (hdr_bytes >= tg_payload_size)
        return -EBADMSG;

    cur = tg_payload_off + hdr_bytes;
    tg_end_abs = tg_payload_off + tg_payload_size;

    if (*next_expected_tile == 0u)
        f->tile_group_base_off = cur;
    if (cur < f->tile_group_base_off)
        return -EBADMSG;

    for (tid = tg_start; tid <= tg_end; tid++) {
        uint32_t row = tid / f->tile_cols;
        uint32_t col = tid % f->tile_cols;
        size_t payload_start;
        size_t payload_sz;
        size_t payload_end;

        if (tid < tg_end) {
            uint32_t sz_m1 = 0u;
            uint32_t b;
            if (cur >= tg_end_abs || tg_end_abs - cur < (size_t)f->tile_size_bytes)
                return -EBADMSG;
            for (b = 0u; b < (uint32_t)f->tile_size_bytes; b++)
                sz_m1 |= ((uint32_t)tu[cur + b]) << (b * 8u);
            if (sz_m1 == UINT32_MAX)
                return -EBADMSG;
            payload_sz = (size_t)sz_m1 + 1u;
            payload_start = cur + (size_t)f->tile_size_bytes;
            if (payload_start > tg_end_abs || payload_sz > tg_end_abs - payload_start)
                return -EBADMSG;
            payload_end = payload_start + payload_sz;
            cur = payload_end;
        } else {
            payload_start = cur;
            if (payload_start >= tg_end_abs)
                return -EBADMSG;
            payload_sz = tg_end_abs - payload_start;
            payload_end = tg_end_abs;
            cur = tg_end_abs;
        }

        if (payload_start - f->tile_group_base_off > UINT32_MAX ||
            payload_end - f->tile_group_base_off > UINT32_MAX ||
            payload_sz > UINT32_MAX)
            return -EBADMSG;

        f->tiles[tid].col = (uint8_t)col;
        f->tiles[tid].row = (uint8_t)row;
        f->tiles[tid].width_sb = (uint8_t)(f->tile_col_starts_sb[col + 1u] -
                                           f->tile_col_starts_sb[col]);
        f->tiles[tid].height_sb = (uint8_t)(f->tile_row_starts_sb[row + 1u] -
                                            f->tile_row_starts_sb[row]);
        f->tiles[tid].start_off = (uint32_t)(payload_start - f->tile_group_base_off);
        f->tiles[tid].end_off = (uint32_t)(payload_end - f->tile_group_base_off);
        f->tiles[tid].payload_size = (uint32_t)payload_sz;
    }

    f->tile_group_end_off = tg_end_abs;
    *next_expected_tile = tg_end + 1u;
    return 0;
}

XRING_VPU_API int xring_vpu_av1_parse_temporal_unit(const uint8_t *tu,
                                                    size_t tu_len,
                                                    struct xring_vpu_av1_parser_state *st,
                                                    struct xring_vpu_av1_frame *out_frames,
                                                    size_t max_frames,
                                                    size_t *out_count)
{
    struct xring_vpu_av1_parser_state *st_work = NULL;
    size_t cursor = 0u;
    size_t count = 0u;
    bool in_frame = false;
    uint32_t next_tile = 0u;
    struct xring_vpu_av1_frame *cur_f = NULL;
    int rc = 0;

    if (out_count)
        *out_count = 0u;
    if (!tu || !st || !out_frames || !out_count || tu_len == 0u || max_frames == 0u)
        return -EINVAL;
    if (tu_len > XRING_VPU_AV1_MAX_STREAM_BYTES)
        return -E2BIG;

    /* Work on a cloned parser state so:
     * (1) multi-frame TUs (e.g. hidden ARF + shown Inter/show_existing in the same TU)
     *     see earlier frames' DPB slots/order_hints/gm/seg/fgs immediately, and
     * (2) any error leaves caller's st and out_frames atomically clean! */
    st_work = (struct xring_vpu_av1_parser_state *)malloc(sizeof(*st_work));
    if (!st_work)
        return -ENOMEM;
    *st_work = *st;

    while (cursor < tu_len) {
        struct xring_vpu_av1_obu_span obu;
        rc = xring_vpu_av1_next_obu(tu, tu_len, &cursor, &obu);
        if (rc < 0)
            goto fail;
        if (rc == 0)
            break;

        switch (obu.obu_type) {
        case XRING_VPU_AV1_OBU_TEMPORAL_DELIMITER:
            if (obu.payload_size != 0u || in_frame) {
                rc = -EBADMSG;
                goto fail;
            }
            break;

        case XRING_VPU_AV1_OBU_SEQUENCE_HEADER:
            if (in_frame) {
                rc = -EBADMSG;
                goto fail;
            }
            rc = xring_vpu_av1_parse_seq_header(tu + obu.payload_offset,
                                                obu.payload_size, &st_work->seq);
            if (rc != 0)
                goto fail;
            break;

        case XRING_VPU_AV1_OBU_METADATA:
        case XRING_VPU_AV1_OBU_PADDING:
        case XRING_VPU_AV1_OBU_REDUNDANT_FRAME_HEADER:
            break;

        case XRING_VPU_AV1_OBU_TILE_LIST:
            rc = -ENOTSUP;
            goto fail;

        case XRING_VPU_AV1_OBU_FRAME_HEADER:
        case XRING_VPU_AV1_OBU_FRAME: {
            struct av1_bitreader br;
            if (in_frame) {
                rc = -EBADMSG;
                goto fail;
            }
            if (count >= max_frames) {
                rc = -ENOSPC;
                goto fail;
            }
            if (obu.payload_size == 0u) {
                rc = -EBADMSG;
                goto fail;
            }

            cur_f = &out_frames[count];
            br_init(&br, tu + obu.payload_offset, obu.payload_size);
            rc = parse_uncompressed_header(&br, st_work, cur_f);
            if (rc != 0)
                goto fail;
            cur_f->tu_offset = obu.obu_offset;

            if (cur_f->show_existing_frame != 0u) {
                rc = br_consume_trailing_bits(&br);
                if (rc != 0)
                    goto fail;
                rc = xring_vpu_av1_state_commit(st_work, cur_f, NULL, 0u);
                if (rc != 0)
                    goto fail;
                count++;
                cur_f = NULL;
                in_frame = false;
                break;
            }

            if (obu.obu_type == XRING_VPU_AV1_OBU_FRAME_HEADER) {
                rc = br_consume_trailing_bits(&br);
                if (rc != 0)
                    goto fail;
                in_frame = true;
                next_tile = 0u;
            } else {
                /* OBU_FRAME: byte_alignment() directly followed by tile_group_obu(). */
                size_t fh_bytes;
                rc = br_byte_align(&br);
                if (rc != 0)
                    goto fail;
                fh_bytes = br.bit_pos >> 3;
                if (fh_bytes >= obu.payload_size) {
                    rc = -EBADMSG;
                    goto fail;
                }
                next_tile = 0u;
                rc = parse_tile_group_payload(tu, tu_len,
                                              obu.payload_offset + fh_bytes,
                                              obu.payload_size - fh_bytes,
                                              cur_f, &next_tile);
                if (rc != 0)
                    goto fail;
                if (next_tile != cur_f->num_tiles) {
                    rc = -EBADMSG;
                    goto fail;
                }
                rc = xring_vpu_av1_state_commit(st_work, cur_f, NULL, 0u);
                if (rc != 0)
                    goto fail;
                count++;
                cur_f = NULL;
                in_frame = false;
            }
            break;
        }

        case XRING_VPU_AV1_OBU_TILE_GROUP:
            if (!in_frame || !cur_f) {
                rc = -EBADMSG;
                goto fail;
            }
            rc = parse_tile_group_payload(tu, tu_len,
                                          obu.payload_offset,
                                          obu.payload_size,
                                          cur_f, &next_tile);
            if (rc != 0)
                goto fail;
            if (next_tile == cur_f->num_tiles) {
                rc = xring_vpu_av1_state_commit(st_work, cur_f, NULL, 0u);
                if (rc != 0)
                    goto fail;
                count++;
                cur_f = NULL;
                in_frame = false;
            }
            break;

        default:
            /* Reserved/unknown OBU types with size field are ignored per AV1 Spec Section 5.3.2. */
            if (obu.has_size_field == 0u) {
                rc = -EBADMSG;
                goto fail;
            }
            break;
        }
    }

    if (in_frame || count == 0u) {
        rc = -EBADMSG;
        goto fail;
    }

    st->seq = st_work->seq;
    free(st_work);
    *out_count = count;
    return 0;

fail:
    if (count > 0u || cur_f != NULL) {
        size_t clear_n = count + (cur_f != NULL ? 1u : 0u);
        if (clear_n > max_frames)
            clear_n = max_frames;
        memset(out_frames, 0, clear_n * sizeof(*out_frames));
    }
    free(st_work);
    return rc;
}

XRING_VPU_API int xring_vpu_av1_state_commit(struct xring_vpu_av1_parser_state *st,
                                             const struct xring_vpu_av1_frame *frame,
                                             const uint8_t *out_prob_tbl,
                                             size_t out_prob_len)
{
    uint8_t updated_cdfs[XRING_VPU_AV1_PROBTABLE_BYTES];
    uint8_t updated_ndvc[XRING_VPU_AV1_NDVC_BYTES];
    uint32_t i;
    uint32_t j;

    if (!st || !frame)
        return -EINVAL;
    if (out_prob_tbl && out_prob_len < XRING_VPU_AV1_PROBTABLE_BYTES)
        return -EINVAL;

    if (frame->show_existing_frame != 0u) {
        /* AV1 Spec 7.21: if show_existing_frame shows a KEY_FRAME, refresh all refs
         * without allocating a 13 KiB stack temporary (musl thread-stack safe). */
        uint8_t idx = frame->frame_to_show_map_idx;
        if (idx < XRING_VPU_AV1_DPB_SLOTS && st->slots[idx].valid &&
            st->slots[idx].frame_type == XRING_VPU_AV1_KEY_FRAME) {
            for (i = 0u; i < XRING_VPU_AV1_DPB_SLOTS; i++) {
                if (i != idx)
                    st->slots[i] = st->slots[idx];
            }
        }
        return 0;
    }

    /* Compute post-frame CDF table:
     * Verified OS4 libvpudec.so Av1ReadCDFFromMemory @ 0x92384..0x923dc:
     * - When !disable_frame_end_update_cdf && out_prob_tbl != NULL:
     *   - On inter frames: copy all 12,256 B from OUT_PROBTABLE;
     *   - On intra frames (KEY / INTRA_ONLY): skip [0x890..0x91A) NDVC so mv_cdf is preserved! */
    memcpy(updated_cdfs, frame->prob_tbl, sizeof(updated_cdfs));
    memcpy(updated_ndvc, frame->ndvc_tbl, sizeof(updated_ndvc));

    if (frame->disable_frame_end_update_cdf == 0u && out_prob_tbl != NULL) {
        if (frame->frame_is_intra != 0u) {
            memcpy(updated_cdfs, out_prob_tbl, XRING_VPU_AV1_NDVC_OFF);
            memcpy(updated_cdfs + XRING_VPU_AV1_NDVC_OFF + XRING_VPU_AV1_NDVC_BYTES,
                   out_prob_tbl + XRING_VPU_AV1_NDVC_OFF + XRING_VPU_AV1_NDVC_BYTES,
                   XRING_VPU_AV1_PROBTABLE_BYTES -
                       (XRING_VPU_AV1_NDVC_OFF + XRING_VPU_AV1_NDVC_BYTES));
            if (frame->allow_intrabc != 0u) {
                memcpy(updated_ndvc, out_prob_tbl + XRING_VPU_AV1_NDVC_OFF,
                       XRING_VPU_AV1_NDVC_BYTES);
            }
        } else {
            memcpy(updated_cdfs, out_prob_tbl, XRING_VPU_AV1_PROBTABLE_BYTES);
        }
    }

    /* Keep all 4 dummy regions strictly zeroed. */
    memset(updated_cdfs + XRING_VPU_AV1_DUMMY0_OFF, 0, XRING_VPU_AV1_DUMMY0_BYTES);
    memset(updated_cdfs + XRING_VPU_AV1_DUMMY1_OFF, 0, XRING_VPU_AV1_DUMMY1_BYTES);
    memset(updated_cdfs + XRING_VPU_AV1_DUMMY2_OFF, 0, XRING_VPU_AV1_DUMMY2_BYTES);
    memset(updated_cdfs + XRING_VPU_AV1_DUMMY3_OFF, 0, XRING_VPU_AV1_DUMMY3_BYTES);

    for (i = 0u; i < XRING_VPU_AV1_DPB_SLOTS; i++) {
        if ((frame->refresh_frame_flags & (1u << i)) != 0u) {
            struct xring_vpu_av1_ref_slot_state *ds = &st->slots[i];
            ds->valid = 1u;
            ds->frame_type = frame->frame_type;
            ds->bit_depth = frame->bit_depth;
            ds->order_hint = frame->order_hint;
            ds->frame_id = frame->current_frame_id;
            ds->width = frame->upscaled_width;
            ds->height = frame->frame_height;
            ds->render_width = frame->render_width;
            ds->render_height = frame->render_height;
            for (j = 0u; j < XRING_VPU_AV1_REFS_PER_FRAME; j++) {
                uint8_t rslot = frame->ref_frame_idx[j];
                ds->saved_ref_order_hints[j] =
                    (rslot < XRING_VPU_AV1_DPB_SLOTS) ? frame->ref_order_hint[rslot] : 0u;
            }
            memcpy(ds->lf_ref_deltas, frame->lf.ref_deltas, sizeof(ds->lf_ref_deltas));
            memcpy(ds->lf_mode_deltas, frame->lf.mode_deltas, sizeof(ds->lf_mode_deltas));
            ds->seg = frame->seg;
            ds->gm = frame->gm;
            ds->fgs = frame->fgs;
            memcpy(ds->cdfs, updated_cdfs, sizeof(ds->cdfs));
            memcpy(ds->cdfs_ndvc, updated_ndvc, sizeof(ds->cdfs_ndvc));
        }
    }

    st->has_prev_frame = 1u;
    st->prev_width = frame->upscaled_width;
    st->prev_height = frame->frame_height;
    return 0;
}

/* Split a raw OBU byte stream into Temporal Units (delimited by OBU_TEMPORAL_DELIMITER). */
static int next_raw_tu_span(const uint8_t *buf, size_t len, size_t *cursor,
                            size_t *out_off, size_t *out_size)
{
    size_t start;
    size_t pos;
    bool seen_non_td = false;

    if (*cursor == len)
        return 0;
    if (*cursor > len)
        return -EBADMSG;

    start = *cursor;
    pos = start;
    while (pos < len) {
        struct xring_vpu_av1_obu_span obu;
        size_t before = pos;
        int rc = xring_vpu_av1_next_obu(buf, len, &pos, &obu);
        if (rc < 0)
            return rc;
        if (rc == 0)
            break;
        if (obu.obu_type == XRING_VPU_AV1_OBU_TEMPORAL_DELIMITER) {
            if (seen_non_td) {
                pos = before;
                break;
            }
        } else {
            seen_non_td = true;
        }
    }
    if (pos == start)
        return -EBADMSG;
    *out_off = start;
    *out_size = pos - start;
    *cursor = pos;
    return 1;
}

XRING_VPU_API int xring_vpu_av1_inspect_stream(const uint8_t *data,
                                               size_t len,
                                               struct xring_vpu_av1_stream_inspect *out)
{
    struct xring_vpu_av1_parser_state *st;
    struct xring_vpu_av1_frame *tu_frames;
    size_t cursor = 0u;
    uint32_t first_w = 0u;
    uint32_t first_h = 0u;
    uint8_t first_bd = 0u;
    bool has_bd_change = false;
    int rc = 0;

    if (out)
        memset(out, 0, sizeof(*out));
    if (!data || !out || len == 0u)
        return -EINVAL;
    if (len > XRING_VPU_AV1_MAX_STREAM_BYTES)
        return -E2BIG;

    st = (struct xring_vpu_av1_parser_state *)calloc(1u, sizeof(*st));
    tu_frames = (struct xring_vpu_av1_frame *)calloc(XRING_VPU_AV1_MAX_TU_FRAMES,
                                                    sizeof(*tu_frames));
    if (!st || !tu_frames) {
        free(st);
        free(tu_frames);
        return -ENOMEM;
    }
    xring_vpu_av1_parser_state_init(st);

    if (looks_like_ivf(data, len)) {
        out->container = XRING_VPU_AV1_CONTAINER_IVF;
        rc = xring_vpu_av1_parse_ivf_header(data, len, &out->ivf);
        if (rc != 0) {
            out->reject_errno = rc;
            free(st);
            free(tu_frames);
            return rc;
        }
        cursor = out->ivf.header_len;
    } else {
        out->container = XRING_VPU_AV1_CONTAINER_RAW;
        cursor = 0u;
    }

    while (cursor < len) {
        size_t pkt_off = 0u;
        size_t pkt_sz = 0u;
        size_t tu_n = 0u;
        size_t fi;

        if (out->container == XRING_VPU_AV1_CONTAINER_IVF) {
            struct xring_vpu_av1_ivf_frame_span ivf_f;
            rc = xring_vpu_av1_next_ivf_frame(data, len, &cursor, &ivf_f);
            if (rc <= 0) {
                if (rc < 0)
                    out->reject_errno = rc;
                break;
            }
            pkt_off = ivf_f.offset;
            pkt_sz = ivf_f.size;
        } else {
            rc = next_raw_tu_span(data, len, &cursor, &pkt_off, &pkt_sz);
            if (rc <= 0) {
                if (rc < 0)
                    out->reject_errno = rc;
                break;
            }
        }

        /* Count OBUs inside packet for diagnostics. */
        {
            size_t oc = 0u;
            struct xring_vpu_av1_obu_span os;
            while (oc < pkt_sz &&
                   xring_vpu_av1_next_obu(data + pkt_off, pkt_sz, &oc, &os) == 1)
                out->obu_count++;
        }

        rc = xring_vpu_av1_parse_temporal_unit(data + pkt_off, pkt_sz, st,
                                               tu_frames, XRING_VPU_AV1_MAX_TU_FRAMES, &tu_n);
        if (rc != 0) {
            out->reject_errno = rc;
            break;
        }
        out->packet_count++;
        out->seq = st->seq;

        for (fi = 0u; fi < tu_n; fi++) {
            const struct xring_vpu_av1_frame *f = &tu_frames[fi];
            if (out->recorded < XRING_VPU_AV1_INSPECT_MAX_FRAMES) {
                struct xring_vpu_av1_inspect_entry *e = &out->entries[out->recorded++];
                e->packet_index = out->packet_count - 1u;
                e->tu_frame_index = (uint32_t)fi;
                e->seq_profile = f->seq_profile;
                e->bit_depth = f->bit_depth;
                e->frame_type = f->frame_type;
                e->show_existing_frame = f->show_existing_frame;
                e->show_frame = f->show_frame;
                e->allow_intrabc = f->allow_intrabc;
                e->q_ctx = f->q_ctx;
                e->base_q_idx = f->quant.base_q_idx;
                e->lf_level0 = f->lf.level[0];
                e->cdef_active = f->cdef.active_nonzero;
                e->lr_uses_lr = f->lr.uses_lr;
                e->seg_enabled = f->seg.enabled;
                e->use_superres = f->use_superres;
                e->apply_grain = f->fgs.apply_grain;
                e->order_hint = f->order_hint;
                e->refresh_frame_flags = f->refresh_frame_flags;
                e->width = f->upscaled_width;
                e->height = f->frame_height;
                e->tile_cols = f->tile_cols;
                e->tile_rows = f->tile_rows;
                e->frame_errno = f->fgs.apply_grain ? -ENOTSUP : 0;
            }
            out->frame_count++;
            if (first_bd == 0u) {
                first_bd = f->bit_depth;
            } else if (f->bit_depth != first_bd) {
                has_bd_change = true;
            }
            if (f->show_frame != 0u || f->show_existing_frame != 0u) {
                out->shown_frame_count++;
                if (first_w == 0u) {
                    first_w = f->upscaled_width;
                    first_h = f->frame_height;
                } else if (f->upscaled_width != first_w || f->frame_height != first_h) {
                    out->has_resolution_change = true;
                }
            }
            if (f->show_existing_frame != 0u)
                out->show_existing_count++;
            else if (f->frame_type == XRING_VPU_AV1_KEY_FRAME)
                out->keyframe_count++;
            else if (f->frame_type == XRING_VPU_AV1_INTRA_ONLY_FRAME)
                out->intra_only_count++;
            else if (f->frame_type == XRING_VPU_AV1_SWITCH_FRAME)
                out->switch_frame_count++;
            else
                out->inter_frame_count++;

            if (f->tile_cols > out->max_tile_cols)
                out->max_tile_cols = f->tile_cols;
            if (f->tile_rows > out->max_tile_rows)
                out->max_tile_rows = f->tile_rows;
            if (f->fgs.apply_grain != 0u)
                out->has_film_grain = true;

            rc = xring_vpu_av1_state_commit(st, f, NULL, 0u);
            if (rc != 0) {
                out->reject_errno = rc;
                break;
            }
        }
        if (rc != 0)
            break;
        if (out->frame_count >= XRING_VPU_AV1_MAX_STREAM_FRAMES)
            break;
    }

    if (rc == 0 && out->frame_count == 0u) {
        rc = -EBADMSG;
        out->reject_errno = rc;
    }

    if (rc == 0) {
        if (has_bd_change && out->reject_errno == 0)
            out->reject_errno = -ENOTSUP;
        out->stream_supported = !out->has_resolution_change && !has_bd_change &&
                                !out->has_film_grain && (out->shown_frame_count > 0u);
        out->single_frame_supported = out->stream_supported &&
                                      (out->frame_count == 1u) &&
                                      (out->shown_frame_count == 1u) &&
                                      (out->keyframe_count == 1u || out->intra_only_count == 1u);
    }

    free(st);
    free(tu_frames);
    return rc;
}


/* =========================================================================
 * Output format, buffer layout, IN_AV1TILEINFO (16B/tile), IN_AV1GLOBAL_MODEL
 * ========================================================================= */

static uint32_t calc_av1_recon_stride(uint32_t display_w, uint8_t bit_depth)
{
    uint32_t cw = (display_w + 7u) & ~7u;
    uint64_t bits = (uint64_t)cw * (uint64_t)bit_depth * 4u;
    uint64_t aligned_bits = (bits + 1023u) & ~UINT64_C(1023); /* align=7 -> 128B = 1024b */
    uint64_t stride_bytes = aligned_bits >> 3;

    if (stride_bytes > 0xFFFFu)
        return 0u;
    return (uint32_t)stride_bytes;
}

XRING_VPU_API int xring_vpu_av1_resolve_out_fmt(uint8_t bit_depth,
                                                enum xring_vpu_av1_out_fmt req_fmt,
                                                enum xring_vpu_av1_out_fmt *out_fmt,
                                                bool *out_cut_8bits)
{
    if (out_fmt)
        *out_fmt = XRING_VPU_AV1_OUT_NV12;
    if (out_cut_8bits)
        *out_cut_8bits = false;
    if (!out_fmt || !out_cut_8bits)
        return -EINVAL;
    if (bit_depth != 8u && bit_depth != 10u)
        return -ENOTSUP;

    switch (req_fmt) {
    case XRING_VPU_AV1_OUT_AUTO:
        if (bit_depth == 8u) {
            *out_fmt = XRING_VPU_AV1_OUT_NV12;
            *out_cut_8bits = false;
        } else {
            *out_fmt = XRING_VPU_AV1_OUT_P010;
            *out_cut_8bits = false;
        }
        return 0;
    case XRING_VPU_AV1_OUT_NV12:
        *out_fmt = XRING_VPU_AV1_OUT_NV12;
        *out_cut_8bits = (bit_depth == 10u);
        return 0;
    case XRING_VPU_AV1_OUT_P010:
        if (bit_depth != 10u)
            return -ENOTSUP;
        *out_fmt = XRING_VPU_AV1_OUT_P010;
        *out_cut_8bits = false;
        return 0;
    default:
        return -EINVAL;
    }
}

XRING_VPU_API int xring_vpu_av1_calc_buf_layout(const struct xring_vpu_av1_frame *frame,
                                                enum xring_vpu_av1_out_fmt req_fmt,
                                                uint32_t pp0_stride_align,
                                                struct xring_vpu_av1_buf_layout *out)
{
    struct xring_vpu_av1_buf_layout lay;
    enum xring_vpu_av1_out_fmt eff_fmt = XRING_VPU_AV1_OUT_NV12;
    bool cut8 = false;
    uint32_t align = (pp0_stride_align == 0u) ? 16u : pp0_stride_align;
    uint32_t disp_w, disp_h, coded_w, coded_h, sb64_cols, sb64_rows, h_sb64;
    size_t rstr, ry, rc_b, dmv_sbs, dmv_body, dmv_tot;
    size_t bpp, row_raw, pstr, py, pc, pk_y, pk_c;
    int rc;

    if (out)
        memset(out, 0, sizeof(*out));
    if (!frame || !out)
        return -EINVAL;
    if (frame->seq_profile != 0u || frame->mono_chrome != 0u)
        return -ENOTSUP;
    if (frame->bit_depth != 8u && frame->bit_depth != 10u)
        return -ENOTSUP;
    if (align < 16u || align > 2048u || (align & (align - 1u)) != 0u)
        return -EINVAL;

    disp_w = frame->upscaled_width;
    disp_h = frame->frame_height;
    if (disp_w < XRING_VPU_AV1_MIN_DIM || disp_w > XRING_VPU_AV1_MAX_DIM ||
        disp_h < XRING_VPU_AV1_MIN_DIM || disp_h > XRING_VPU_AV1_MAX_DIM)
        return -ENOTSUP;
    if ((disp_w & 1u) != 0u || (disp_h & 1u) != 0u)
        return -ENOTSUP;
    if (frame->tile_cols == 0u || frame->tile_cols > XRING_VPU_AV1_MAX_TILE_COLS ||
        frame->tile_rows == 0u || frame->tile_rows > XRING_VPU_AV1_MAX_TILE_ROWS ||
        frame->tile_cols_log2 > 6u || frame->tile_rows_log2 > 6u ||
        frame->num_tiles == 0u || frame->num_tiles > XRING_VPU_AV1_MAX_TILES ||
        frame->num_tiles != frame->tile_cols * frame->tile_rows)
        return -EINVAL;

    rc = xring_vpu_av1_resolve_out_fmt(frame->bit_depth, req_fmt, &eff_fmt, &cut8);
    if (rc != 0)
        return rc;

    coded_w = (disp_w + 7u) & ~7u;
    coded_h = (disp_h + 7u) & ~7u;
    sb64_cols = (disp_w + 63u) >> 6;
    sb64_rows = (disp_h + 63u) >> 6;
    h_sb64 = sb64_rows << 6;

    rstr = (size_t)calc_av1_recon_stride(disp_w, frame->bit_depth);
    if (rstr == 0u || rstr > 0xFFFFu)
        return -EOVERFLOW;

    memset(&lay, 0, sizeof(lay));
    lay.out_fmt = eff_fmt;
    lay.cut_8bits = cut8;
    lay.display_width = disp_w;
    lay.display_height = disp_h;
    lay.coded_width = coded_w;
    lay.coded_height = coded_h;
    lay.sb64_cols = sb64_cols;
    lay.sb64_rows = sb64_rows;
    lay.recon_stride_bytes = (uint32_t)rstr;

    /* 4x4 tiled internal recon Y & C (Av1GetRefFrmSize @ 0x916d8, align=7 -> 128 B). */
    if (!mul_size_checked(rstr, (size_t)(coded_h >> 2), &ry) ||
        !align_up_size(ry, XRING_VPU_AV1_RECON_ALIGN_BYTES, &lay.recon_y_bytes) ||
        !align_up_size(lay.recon_y_bytes, 4096u, &lay.recon_y_alloc_bytes) ||
        !mul_size_checked(rstr, (size_t)(coded_h >> 3), &rc_b) ||
        !align_up_size(rc_b, XRING_VPU_AV1_RECON_ALIGN_BYTES, &lay.recon_c_bytes) ||
        !align_up_size(lay.recon_c_bytes, 4096u, &lay.recon_c_alloc_bytes))
        return -EOVERFLOW;

    /* DIRMV (includes embedded SegMap): head=128 B + align_up((sb64_w+1)*(sb64_h+1)*384, 128). */
    lay.dmv_head_bytes = XRING_VPU_AV1_DMV_HEAD_BYTES;
    if (!mul_size_checked((size_t)(sb64_cols + 1u), (size_t)(sb64_rows + 1u), &dmv_sbs) ||
        !mul_size_checked(dmv_sbs, XRING_VPU_AV1_DMV_BYTES_PER_SB, &dmv_body) ||
        !align_up_size(dmv_body, XRING_VPU_AV1_RECON_ALIGN_BYTES, &lay.dmv_body_bytes) ||
        !add_size_checked(lay.dmv_head_bytes, lay.dmv_body_bytes, &dmv_tot) ||
        !align_up_size(dmv_tot, 4096u, &lay.dmv_alloc_bytes))
        return -EOVERFLOW;

    lay.prob_in_bytes = XRING_VPU_AV1_PROBTABLE_BYTES;
    lay.prob_in_alloc_bytes = 16384u;
    lay.prob_out_bytes = XRING_VPU_AV1_PROBTABLE_BYTES;
    lay.prob_out_alloc_bytes = 16384u;
    lay.tile_info_bytes = XRING_VPU_AV1_TILE_INFO_BYTES;
    lay.tile_info_alloc_bytes = 4096u;
    lay.global_model_bytes = XRING_VPU_AV1_GLOBAL_MODEL_BYTES;
    lay.global_model_alloc_bytes = 4096u;
    lay.film_grain_bytes = XRING_VPU_AV1_FILM_GRAIN_BYTES;
    lay.film_grain_alloc_bytes = 16384u;
    lay.multicore_sync_bytes = XRING_VPU_AV1_MULTICORE_SYNC_BYTES;

    /* TMP_FILTER_CONTROL (swreg[182/183]) and TMP_AV1FILTER 5-subregion pool:
     * OS4 Av1AsicAllocateFilterBlockMem (0x8ffa8..0x8ffac cbz tile_cols_log2) skips 1-col allocation (so
     * Av1AsicInitPicture's unconditional 6-pair writes emit 0 on tile_cols==1). R6 defaults to allocating,
     * zero-syncing, and binding all 6 pairs even on tile_cols==1 as a passing-VP9 SMMU prefetch guard, while
     * opt-in ab_zero_single_tile_aux restores OS4's 0 on tile_cols==1. */
    {
        size_t col_mul = (size_t)1u << frame->tile_cols_log2;
        size_t u_vf = 0u, u_cdef = 0u, u_sr = 0u, u_lr = 0u;
        size_t sz_vf = 0u, sz_cdef = 0u, sz_sr = 0u, sz_lr = 0u;
        size_t cur_off = 0u;
        size_t lr_units = (size_t)(((h_sb64 + 8u) + 63u) >> 6);

        if (col_mul < (size_t)frame->tile_cols)
            col_mul = (size_t)frame->tile_cols;

        if (!mul_size_checked((size_t)sb64_rows, 512u, &lay.filter_ctrl_bytes) ||
            !mul_size_checked(lay.filter_ctrl_bytes, col_mul, &lay.filter_ctrl_bytes) ||
            !align_up_size(lay.filter_ctrl_bytes, 4096u, &lay.filter_ctrl_alloc_bytes))
            return -EOVERFLOW;

        if (!mul_size_checked((size_t)sb64_rows, 960u, &u_vf) ||
            !align_up_size(u_vf, 128u, &u_vf) ||
            !mul_size_checked((size_t)sb64_rows, 960u, &u_cdef) ||
            !align_up_size(u_cdef, 128u, &u_cdef) ||
            !mul_size_checked((size_t)sb64_rows, 3840u, &u_sr) ||
            !mul_size_checked(lr_units, 1920u, &u_lr) ||
            !mul_size_checked(u_vf, col_mul, &sz_vf) ||
            !mul_size_checked(u_cdef, col_mul, &sz_cdef) ||
            !mul_size_checked(u_sr, col_mul, &sz_sr) ||
            !mul_size_checked(u_lr, col_mul, &sz_lr))
            return -EOVERFLOW;

        lay.filter_vf_off = 0u;
        if (!add_size_checked(cur_off, sz_vf, &cur_off))
            return -EOVERFLOW;
        lay.filter_cdef_off = cur_off;
        if (!add_size_checked(cur_off, sz_cdef, &cur_off))
            return -EOVERFLOW;
        lay.filter_sr_off = cur_off;
        if (!add_size_checked(cur_off, sz_sr, &cur_off))
            return -EOVERFLOW;
        lay.filter_lr_off = cur_off;
        if (!add_size_checked(cur_off, sz_lr, &cur_off) ||
            !align_up_size(cur_off, 4096u, &lay.filter_rfc_off) ||
            !add_size_checked(lay.filter_rfc_off, 4096u, &lay.filter_pool_bytes) ||
            !align_up_size(lay.filter_pool_bytes, 4096u, &lay.filter_pool_alloc_bytes))
            return -EOVERFLOW;
    }

    lay.pp0_lanczos_alloc_bytes = 4096u;

    /* Multi-tile PP reorder & scale column buffers (PPSetLancozsScaleRegs 0x6dd68..0x6df14). */
    if (frame->tile_cols > 1u) {
        size_t h16 = (size_t)((disp_h + 15u) & ~15u);
        size_t reord = 0u;
        if (!mul_size_checked(h16, (size_t)frame->bit_depth, &reord) ||
            !mul_size_checked(reord, 36u, &reord) ||
            !mul_size_checked(reord, (size_t)frame->tile_cols, &lay.pp_tile_reorder_bytes) ||
            !align_up_size(lay.pp_tile_reorder_bytes, 4096u, &lay.pp_tile_reorder_alloc_bytes) ||
            !mul_size_checked((size_t)XRING_VPU_AV1_PP0_SCALE_COLBUF_PER_COL,
                              (size_t)frame->tile_cols, &lay.pp0_scale_colbuf_alloc_bytes) ||
            !mul_size_checked((size_t)XRING_VPU_AV1_PP0_SCALE_OUT_COLBUF_PER_COL,
                              (size_t)frame->tile_cols, &lay.pp0_scale_out_colbuf_alloc_bytes))
            return -EOVERFLOW;
    }

    /* PP0 linear output (NV12 bpp=1, P010LE bpp=2). */
    bpp = (eff_fmt == XRING_VPU_AV1_OUT_P010) ? 2u : 1u;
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

XRING_VPU_API int xring_vpu_av1_fill_tile_info(const struct xring_vpu_av1_frame *frame,
                                               bool tile_transpose,
                                               size_t rem_strm_bytes,
                                               uint8_t *dst,
                                               size_t dst_len)
{
    uint32_t out_idx = 0u;
    uint32_t outer_lim;
    uint32_t inner_lim;
    uint32_t o, in;

    if (dst && dst_len >= XRING_VPU_AV1_TILE_INFO_BYTES)
        memset(dst, 0, XRING_VPU_AV1_TILE_INFO_BYTES);
    if (!frame || !dst)
        return -EINVAL;
    if (dst_len < XRING_VPU_AV1_TILE_INFO_BYTES)
        return -ENOSPC;
    if (frame->show_existing_frame != 0u ||
        frame->tile_cols == 0u || frame->tile_rows == 0u ||
        frame->num_tiles == 0u || frame->num_tiles > XRING_VPU_AV1_MAX_TILES ||
        frame->num_tiles != frame->tile_cols * frame->tile_rows)
        return -EINVAL;
    if (rem_strm_bytes == 0u || rem_strm_bytes > UINT32_MAX)
        return -EINVAL;

    /* Verified OS4 Av1AsicSetTileInfoMem @ 0x9610c..0x96458:
     * Fixed 16 B/tile {u32 w_sb, u32 h_sb, u32 start_off, u32 end_off}.
     * Column-major when tile_transpose != 0 (default OS4 frame mode);
     * Row-major when tile_transpose == 0 (low-latency A/B mode). */
    outer_lim = tile_transpose ? frame->tile_cols : frame->tile_rows;
    inner_lim = tile_transpose ? frame->tile_rows : frame->tile_cols;

    for (o = 0u; o < outer_lim; o++) {
        for (in = 0u; in < inner_lim; in++) {
            uint32_t col = tile_transpose ? o : in;
            uint32_t row = tile_transpose ? in : o;
            uint32_t tid = row * frame->tile_cols + col;
            const struct xring_vpu_av1_tile_entry *te = &frame->tiles[tid];
            uint8_t *p = dst + (size_t)out_idx * XRING_VPU_AV1_TILE_ENTRY_BYTES;

            if (out_idx >= XRING_VPU_AV1_MAX_TILES)
                return -ENOSPC;
            if (te->width_sb == 0u || te->height_sb == 0u ||
                te->end_off <= te->start_off ||
                (size_t)te->start_off + 1u > rem_strm_bytes ||
                (size_t)te->end_off > rem_strm_bytes) {
                memset(dst, 0, XRING_VPU_AV1_TILE_INFO_BYTES);
                return -EBADMSG;
            }
            write_le32(p + 0u, (uint32_t)te->width_sb);
            write_le32(p + 4u, (uint32_t)te->height_sb);
            write_le32(p + 8u, te->start_off);
            write_le32(p + 12u, te->end_off);
            out_idx++;
        }
    }
    return 0;
}

XRING_VPU_API int xring_vpu_av1_fill_global_model(const struct xring_vpu_av1_frame *frame,
                                                  uint8_t *dst,
                                                  size_t dst_len)
{
    uint32_t r;

    if (dst && dst_len >= XRING_VPU_AV1_GLOBAL_MODEL_BYTES)
        memset(dst, 0, XRING_VPU_AV1_GLOBAL_MODEL_BYTES);
    if (!frame || !dst)
        return -EINVAL;
    if (dst_len < XRING_VPU_AV1_GLOBAL_MODEL_BYTES)
        return -ENOSPC;

    /* Verified OS4 Av1MallocRefFrm (0x9099c) + Av1AsicInitPicture (0x93568..0x935c8):
     * All 7 ref slots initialize with identity affine (params[2]=0x10000, params[5]=0x10000)
     * and are copied unconditionally into IN_AV1GLOBAL_MODEL even on intra/keyframes. */
    if (frame->frame_is_intra != 0u) {
        for (r = 0u; r < XRING_VPU_AV1_REFS_PER_FRAME; r++) {
            uint8_t *p = dst + (size_t)r * XRING_VPU_AV1_GLOBAL_MODEL_ENTRY_B;
            write_le32(p + 12u, 0x00010000u);
            write_le32(p + 20u, 0x00010000u);
        }
        return 0;
    }

    /* Verified OS4 Av1AsicInitPicture @ 0x93568..0x935c8:
     * 7 refs x 32 B: params[0], params[1], params[3], params[2] (SWAPPED!),
     * params[4], params[5], i16 alpha, beta, gamma, delta. */
    for (r = 0u; r < XRING_VPU_AV1_REFS_PER_FRAME; r++) {
        const struct xring_vpu_av1_gm_entry *e = &frame->gm.ref[r];
        uint8_t *p = dst + (size_t)r * XRING_VPU_AV1_GLOBAL_MODEL_ENTRY_B;

        write_le32(p + 0u,  (uint32_t)e->params[0]);
        write_le32(p + 4u,  (uint32_t)e->params[1]);
        write_le32(p + 8u,  (uint32_t)e->params[3]);
        write_le32(p + 12u, (uint32_t)e->params[2]);
        write_le32(p + 16u, (uint32_t)e->params[4]);
        write_le32(p + 20u, (uint32_t)e->params[5]);
        write_le16(p + 24u, (uint16_t)e->alpha);
        write_le16(p + 26u, (uint16_t)e->beta);
        write_le16(p + 28u, (uint16_t)e->gamma);
        write_le16(p + 30u, (uint16_t)e->delta);
    }
    return 0;
}

/* =========================================================================
 * VC9000D AV1 (DEC_MODE=17, hw_id=0x90011033) 768-register & 820-word VCMD
 * ========================================================================= */

static bool av1_ab_opts_valid(const struct xring_vpu_av1_ab_opts *ab)
{
    if (!ab)
        return true;
    if ((ab->ab_low_latency_tile_order || ab->ab_swreg10_bit0_zero) && ab->ab_tile_transpose_1x1)
        return false;
    if (ab->ab_swreg3_bit6 && ab->ab_swreg3_bit6_zero)
        return false;
    if (ab->ab_swreg266_bit30 && ab->ab_swreg266_bit30_zero)
        return false;
    return true;
}

static bool av1_effective_tile_transpose(const struct xring_vpu_av1_frame *frame,
                                         const struct xring_vpu_av1_ab_opts *ab)
{
    (void)frame;
    /* R7: OS4 Av1DecInit 0x84314 unconditionally enables tile_transpose (swreg[10][0]=1)
     * on BOTH 1x1 (0x00020401) and multi-tile (e.g. 2x2 -> 0x00040803) frames. */
    return !(ab->ab_low_latency_tile_order || ab->ab_swreg10_bit0_zero);
}

static bool iova_equal_or_disjoint(uint64_t a, size_t alen, uint64_t b, size_t blen)
{
    if (a == b && alen == blen)
        return true;
    return !iova_ranges_overlap(a, alen, b, blen);
}

static uint32_t mask_signed_7b(int32_t v)
{
    return ((uint32_t)v) & 0x7Fu;
}

static uint32_t mask_signed_9b(int32_t v)
{
    return ((uint32_t)v) & 0x1FFu;
}

XRING_VPU_API int xring_vpu_av1_build_frame_regs(const struct xring_vpu_av1_frame *frame,
                                                 const struct xring_vpu_av1_hw_bufs *bufs,
                                                 struct xring_vpu_av1_reg_image *out_regs)
{
    static const uint16_t seg_swreg_idx[XRING_VPU_AV1_SEG_COUNT] = {
        14u, 15u, 16u, 17u, 18u, 19u, 31u, 32u
    };
    static const uint16_t ref_dim_swreg[XRING_VPU_AV1_REFS_PER_FRAME] = {
        33u, 34u, 35u, 43u, 44u, 45u, 46u
    };
    static const uint16_t gm_mf3_swreg[XRING_VPU_AV1_REFS_PER_FRAME] = {
        184u, 185u, 186u, 187u, 188u, 257u, 262u
    };
    struct xring_vpu_av1_reg_image img;
    struct xring_vpu_av1_buf_layout lay;
    bool is_intra;
    bool intrabc;
    bool tile_transpose;
    bool filt_aux_active;
    bool hw_enable_cdef;
    bool use_prev_seg;
    uint16_t hw_ctx_tile_id;
    uint64_t raw_tg_iova;
    uint64_t aligned_iova;
    uint64_t aligned_off;
    uint64_t end_iova;
    uint32_t lead_bytes;
    uint32_t start_bit;
    uint32_t strm_eff_len;
    size_t strm_rem_buf;
    size_t bpp, min_row, need_pp0_y, need_pp0_c;
    uint32_t seg_q_sign = 0u;
    uint32_t unique_refs = 0u;
    uint32_t i, j;
    int rc;

    if (out_regs)
        memset(out_regs, 0, sizeof(*out_regs));
    if (!frame || !bufs || !out_regs)
        return -EINVAL;
    if (frame->show_existing_frame != 0u)
        return -EINVAL;
    if (frame->fgs.apply_grain != 0u && !bufs->ab.ab_allow_film_grain_passthrough)
        return -ENOTSUP;

    rc = xring_vpu_av1_calc_buf_layout(frame, bufs->out_fmt, 16u, &lay);
    if (rc != 0)
        return rc;

    if (frame->hw_tx_mode != XRING_VPU_AV1_HW_TX_ONLY_4X4 &&
        frame->hw_tx_mode != XRING_VPU_AV1_HW_TX_LARGEST &&
        frame->hw_tx_mode != XRING_VPU_AV1_HW_TX_SELECT)
        return -EINVAL;
    if (frame->interpolation_filter > XRING_VPU_AV1_FILT_SWITCHABLE ||
        frame->dec_tile_size_mag > 3u ||
        frame->context_update_tile_id >= frame->num_tiles ||
        frame->lf.sharpness > 7u ||
        frame->cdef.bits > 3u || frame->cdef.damping_minus_3 > 3u ||
        frame->seg.last_active_segid > 7u ||
        frame->mf_count > 3u ||
        frame->tile_group_end_off <= frame->tile_group_base_off)
        return -EINVAL;
    for (i = 0u; i < 4u; i++) {
        if (frame->lf.level[i] > 63u)
            return -EINVAL;
    }
    for (i = 0u; i < 8u; i++) {
        if (frame->lf.ref_deltas[i] < -64 || frame->lf.ref_deltas[i] > 63)
            return -EINVAL;
    }
    for (i = 0u; i < 2u; i++) {
        if (frame->lf.mode_deltas[i] < -64 || frame->lf.mode_deltas[i] > 63)
            return -EINVAL;
    }
    if (frame->quant.delta_q_y_dc < -64 || frame->quant.delta_q_y_dc > 63 ||
        frame->quant.delta_q_u_dc < -64 || frame->quant.delta_q_u_dc > 63 ||
        frame->quant.delta_q_u_ac < -64 || frame->quant.delta_q_u_ac > 63 ||
        frame->quant.delta_q_v_dc < -64 || frame->quant.delta_q_v_dc > 63 ||
        frame->quant.delta_q_v_ac < -64 || frame->quant.delta_q_v_ac > 63)
        return -EINVAL;

    is_intra = (frame->frame_is_intra != 0u);
    intrabc = (is_intra && frame->allow_intrabc != 0u);
    if (!is_intra && frame->allow_intrabc != 0u)
        return -EINVAL;
    if (frame->comp_fixed_ref > 7u || frame->comp_var_ref[0] > 7u || frame->comp_var_ref[1] > 7u)
        return -EINVAL;
    if (!av1_ab_opts_valid(&bufs->ab))
        return -EINVAL;
    tile_transpose = av1_effective_tile_transpose(frame, &bufs->ab);
    filt_aux_active = (frame->tile_cols > 1u || !bufs->ab.ab_zero_single_tile_aux);

    /* Validate stream buffer & 16-byte downward alignment (#296 Sec 2, 0x96e68..0x96f54). */
    if (bufs->stream_buf_size == 0u || bufs->stream_buf_size > UINT32_MAX ||
        bufs->stream_data_len == 0u || bufs->stream_data_len > bufs->stream_buf_size ||
        xring_vpu_addr64_validate(bufs->stream_buf_iova, bufs->stream_buf_size, 16u, false) != 0)
        return -EINVAL;
    if (frame->tile_group_base_off >= bufs->stream_data_len ||
        frame->tile_group_end_off > bufs->stream_data_len)
        return -EINVAL;

    raw_tg_iova = bufs->stream_buf_iova + (uint64_t)frame->tile_group_base_off;
    aligned_iova = raw_tg_iova & ~UINT64_C(0xF);
    if (aligned_iova < bufs->stream_buf_iova)
        return -EINVAL;
    aligned_off = aligned_iova - bufs->stream_buf_iova;
    lead_bytes = (uint32_t)(raw_tg_iova & UINT64_C(0xF));
    start_bit = lead_bytes * 8u;
    end_iova = bufs->stream_buf_iova + (uint64_t)bufs->stream_data_len;
    if (end_iova <= aligned_iova || (end_iova - aligned_iova) > UINT32_MAX)
        return -EINVAL;
    strm_eff_len = (uint32_t)(end_iova - aligned_iova);
    strm_rem_buf = bufs->stream_buf_size - (size_t)aligned_off;
    if ((size_t)strm_eff_len > strm_rem_buf || strm_rem_buf > UINT32_MAX)
        return -EINVAL;

    /* Validate all required 64-bit DMA-BUF IOVAs. */
    if (bufs->recon_y_bytes < lay.recon_y_bytes ||
        bufs->recon_c_bytes < lay.recon_c_bytes ||
        xring_vpu_addr64_validate(bufs->recon_y_iova, bufs->recon_y_bytes, 128u, false) != 0 ||
        xring_vpu_addr64_validate(bufs->recon_c_iova, bufs->recon_c_bytes, 128u, false) != 0 ||
        bufs->dmv_bytes < (lay.dmv_head_bytes + lay.dmv_body_bytes) ||
        xring_vpu_addr64_validate(bufs->dmv_base_iova, bufs->dmv_bytes, 128u, false) != 0 ||
        bufs->prob_in_bytes < XRING_VPU_AV1_PROBTABLE_BYTES ||
        xring_vpu_addr64_validate(bufs->prob_in_iova, bufs->prob_in_bytes, 16u, false) != 0 ||
        bufs->prob_out_bytes < XRING_VPU_AV1_PROBTABLE_BYTES ||
        xring_vpu_addr64_validate(bufs->prob_out_iova, bufs->prob_out_bytes, 16u, false) != 0 ||
        bufs->tile_info_bytes < XRING_VPU_AV1_TILE_INFO_BYTES ||
        xring_vpu_addr64_validate(bufs->tile_info_iova, bufs->tile_info_bytes, 16u, false) != 0 ||
        bufs->global_model_bytes < XRING_VPU_AV1_GLOBAL_MODEL_BYTES ||
        xring_vpu_addr64_validate(bufs->global_model_iova, bufs->global_model_bytes, 16u, false) != 0 ||
        bufs->multicore_sync_bytes < XRING_VPU_AV1_MULTICORE_SYNC_BYTES ||
        xring_vpu_addr64_validate(bufs->multicore_sync_iova, bufs->multicore_sync_bytes, 64u, false) != 0 ||
        bufs->pp0_lanczos_bytes < XRING_VPU_AV1_PP0_LANCZOS_MIN_BYTES ||
        xring_vpu_addr64_validate(bufs->pp0_lanczos_iova, bufs->pp0_lanczos_bytes, 64u, false) != 0)
        return -EINVAL;

    /* OS4 Av1AsicSetFGS (0x92c58): swreg[94/95] stays strictly 0 when apply_grain == 0. */
    if (frame->fgs.apply_grain != 0u) {
        if (bufs->film_grain_bytes < XRING_VPU_AV1_FILM_GRAIN_BYTES ||
            xring_vpu_addr64_validate(bufs->film_grain_iova, bufs->film_grain_bytes, 16u, false) != 0)
            return -EINVAL;
    } else {
        if (bufs->film_grain_iova != 0u || bufs->film_grain_bytes != 0u)
            return -EINVAL;
    }

    if (filt_aux_active) {
        size_t need_fc = lay.filter_ctrl_bytes;
        if (bufs->filter_ctrl_bytes < need_fc ||
            bufs->filter_pool_bytes < lay.filter_pool_bytes ||
            xring_vpu_addr64_validate(bufs->filter_ctrl_iova, bufs->filter_ctrl_bytes, 16u, false) != 0 ||
            xring_vpu_addr64_validate(bufs->filter_pool_iova, bufs->filter_pool_bytes, 16u, false) != 0)
            return -EINVAL;
    } else {
        if (bufs->filter_ctrl_iova != 0u || bufs->filter_ctrl_bytes != 0u ||
            bufs->filter_pool_iova != 0u || bufs->filter_pool_bytes != 0u)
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

    bpp = (lay.out_fmt == XRING_VPU_AV1_OUT_P010) ? 2u : 1u;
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

    /* Strict anti-overlap across all primary DMA-BUF regions. */
    {
        uint64_t bases[20];
        size_t lens[20];
        size_t n = 0u;

        bases[n] = bufs->stream_buf_iova;     lens[n++] = bufs->stream_buf_size;
        bases[n] = bufs->recon_y_iova;        lens[n++] = bufs->recon_y_bytes;
        bases[n] = bufs->recon_c_iova;        lens[n++] = bufs->recon_c_bytes;
        bases[n] = bufs->dmv_base_iova;       lens[n++] = bufs->dmv_bytes;
        bases[n] = bufs->prob_in_iova;        lens[n++] = bufs->prob_in_bytes;
        bases[n] = bufs->prob_out_iova;       lens[n++] = bufs->prob_out_bytes;
        bases[n] = bufs->tile_info_iova;      lens[n++] = bufs->tile_info_bytes;
        bases[n] = bufs->global_model_iova;   lens[n++] = bufs->global_model_bytes;
        if (frame->fgs.apply_grain != 0u) {
            bases[n] = bufs->film_grain_iova; lens[n++] = bufs->film_grain_bytes;
        }
        bases[n] = bufs->multicore_sync_iova; lens[n++] = bufs->multicore_sync_bytes;
        bases[n] = bufs->pp0_lanczos_iova;    lens[n++] = bufs->pp0_lanczos_bytes;
        bases[n] = bufs->pp0_y_iova;          lens[n++] = bufs->pp0_y_bytes;
        bases[n] = bufs->pp0_c_iova;          lens[n++] = bufs->pp0_c_bytes;
        if (filt_aux_active) {
            bases[n] = bufs->filter_ctrl_iova; lens[n++] = bufs->filter_ctrl_bytes;
            bases[n] = bufs->filter_pool_iova; lens[n++] = bufs->filter_pool_bytes;
        }
        if (frame->tile_cols > 1u) {
            bases[n] = bufs->pp_tile_reorder_iova;      lens[n++] = bufs->pp_tile_reorder_bytes;
            bases[n] = bufs->pp0_scale_colbuf_iova;     lens[n++] = bufs->pp0_scale_colbuf_bytes;
            bases[n] = bufs->pp0_scale_out_colbuf_iova; lens[n++] = bufs->pp0_scale_out_colbuf_bytes;
        }
        for (i = 0u; i < (uint32_t)n; i++) {
            for (j = i + 1u; j < (uint32_t)n; j++) {
                if (iova_ranges_overlap(bases[i], lens[i], bases[j], lens[j]))
                    return -EINVAL;
            }
        }

        if (!is_intra) {
            uint64_t uniq_y[XRING_VPU_AV1_REFS_PER_FRAME];
            for (i = 0u; i < XRING_VPU_AV1_REFS_PER_FRAME; i++) {
                const struct xring_vpu_av1_ref_hw *rh = &bufs->refs[i];
                uint32_t r_rstr, r_ch, r_sbw, r_sbh;
                size_t min_ry, min_rc, min_dmv, r_dmv_sbs;
                bool dup = false;

                if (!rh->valid || rh->bit_depth != frame->bit_depth ||
                    rh->width < XRING_VPU_AV1_MIN_DIM || rh->width > XRING_VPU_AV1_MAX_DIM ||
                    rh->height < XRING_VPU_AV1_MIN_DIM || rh->height > XRING_VPU_AV1_MAX_DIM)
                    return -EINVAL;
                /* AV1 Spec 6.8.6 inter scaling ratio bounds: 1/2x .. 16x. */
                if ((uint64_t)lay.display_width * 2u < (uint64_t)rh->width ||
                    (uint64_t)lay.display_width > (uint64_t)rh->width * 16u ||
                    (uint64_t)lay.display_height * 2u < (uint64_t)rh->height ||
                    (uint64_t)lay.display_height > (uint64_t)rh->height * 16u)
                    return -EBADMSG;
                r_ch = (rh->height + 7u) & ~7u;
                r_sbw = (rh->width + 63u) >> 6;
                r_sbh = (rh->height + 63u) >> 6;
                r_rstr = calc_av1_recon_stride(rh->width, rh->bit_depth);
                if (r_rstr == 0u ||
                    !mul_size_checked((size_t)r_rstr, (size_t)(r_ch >> 2), &min_ry) ||
                    !align_up_size(min_ry, 128u, &min_ry) ||
                    !mul_size_checked((size_t)r_rstr, (size_t)(r_ch >> 3), &min_rc) ||
                    !align_up_size(min_rc, 128u, &min_rc) ||
                    !mul_size_checked((size_t)(r_sbw + 1u), (size_t)(r_sbh + 1u), &r_dmv_sbs) ||
                    !mul_size_checked(r_dmv_sbs, XRING_VPU_AV1_DMV_BYTES_PER_SB, &min_dmv) ||
                    !align_up_size(min_dmv, 128u, &min_dmv) ||
                    !add_size_checked(min_dmv, XRING_VPU_AV1_DMV_HEAD_BYTES, &min_dmv))
                    return -EOVERFLOW;
                if (rh->y_bytes < min_ry || rh->c_bytes < min_rc || rh->dmv_bytes < min_dmv ||
                    xring_vpu_addr64_validate(rh->y_iova, rh->y_bytes, 128u, false) != 0 ||
                    xring_vpu_addr64_validate(rh->c_iova, rh->c_bytes, 128u, false) != 0 ||
                    xring_vpu_addr64_validate(rh->dmv_base_iova, rh->dmv_bytes, 128u, false) != 0)
                    return -EINVAL;
                if (iova_ranges_overlap(rh->y_iova, rh->y_bytes, rh->c_iova, rh->c_bytes) ||
                    iova_ranges_overlap(rh->y_iova, rh->y_bytes, rh->dmv_base_iova, rh->dmv_bytes) ||
                    iova_ranges_overlap(rh->c_iova, rh->c_bytes, rh->dmv_base_iova, rh->dmv_bytes))
                    return -EINVAL;
                for (j = 0u; j < (uint32_t)n; j++) {
                    if (iova_ranges_overlap(rh->y_iova, rh->y_bytes, bases[j], lens[j]) ||
                        iova_ranges_overlap(rh->c_iova, rh->c_bytes, bases[j], lens[j]) ||
                        iova_ranges_overlap(rh->dmv_base_iova, rh->dmv_bytes, bases[j], lens[j]))
                        return -EINVAL;
                }
                for (j = i + 1u; j < XRING_VPU_AV1_REFS_PER_FRAME; j++) {
                    const struct xring_vpu_av1_ref_hw *rj = &bufs->refs[j];
                    if (!iova_equal_or_disjoint(rh->y_iova, rh->y_bytes, rj->y_iova, rj->y_bytes) ||
                        !iova_equal_or_disjoint(rh->c_iova, rh->c_bytes, rj->c_iova, rj->c_bytes) ||
                        !iova_equal_or_disjoint(rh->dmv_base_iova, rh->dmv_bytes,
                                                rj->dmv_base_iova, rj->dmv_bytes) ||
                        iova_ranges_overlap(rh->y_iova, rh->y_bytes, rj->c_iova, rj->c_bytes) ||
                        iova_ranges_overlap(rh->y_iova, rh->y_bytes, rj->dmv_base_iova, rj->dmv_bytes) ||
                        iova_ranges_overlap(rh->c_iova, rh->c_bytes, rj->y_iova, rj->y_bytes) ||
                        iova_ranges_overlap(rh->c_iova, rh->c_bytes, rj->dmv_base_iova, rj->dmv_bytes) ||
                        iova_ranges_overlap(rh->dmv_base_iova, rh->dmv_bytes, rj->y_iova, rj->y_bytes) ||
                        iova_ranges_overlap(rh->dmv_base_iova, rh->dmv_bytes, rj->c_iova, rj->c_bytes))
                        return -EINVAL;
                }
                for (j = 0u; j < unique_refs; j++) {
                    if (uniq_y[j] == rh->y_iova) {
                        dup = true;
                        break;
                    }
                }
                if (!dup)
                    uniq_y[unique_refs++] = rh->y_iova;
            }
            if (bufs->prev_seg_dmv_base_iova != 0u) {
                if (bufs->prev_seg_dmv_bytes < (lay.dmv_head_bytes + lay.dmv_body_bytes) ||
                    xring_vpu_addr64_validate(bufs->prev_seg_dmv_base_iova,
                                              bufs->prev_seg_dmv_bytes, 128u, false) != 0)
                    return -EINVAL;
                for (j = 0u; j < (uint32_t)n; j++) {
                    if (iova_ranges_overlap(bufs->prev_seg_dmv_base_iova,
                                            bufs->prev_seg_dmv_bytes, bases[j], lens[j]))
                        return -EINVAL;
                }
            }
        } else {
            unique_refs = intrabc ? 1u : 0u;
        }
    }

    memset(&img, 0, sizeof(img));

    /* swreg[2]: all 4 swap fields forced 0 for AV1 (DEC_MODE=17), clk_gate=1. */
    img.swreg[2] = XRING_VPU_AV1_SWREG2_VAL;

    /* swreg[3]: DEC_MODE=17, write_mvs=1, ec_bypass=1, [6]=1 (R7 OS4 DWLPrepareCmds 0x57ea4
     * default; cleared only by opt-in --ab-swreg3-bit6-zero), [2]=1,
     * [3]=!allow_intrabc (paired with swreg[317]=0x188 vs 0x1812),
     * [26]=skip_mode, [14]=(lf[0]==0 && lf[1]==0). */
    img.swreg[3] = (bufs->ab.ab_swreg3_bit6_zero
                        ? (XRING_VPU_AV1_SWREG3_BASE & ~XRING_VPU_AV1_SWREG3_BIT6_EC)
                        : XRING_VPU_AV1_SWREG3_BASE) |
                   ((frame->skip_mode_present != 0u) ? XRING_VPU_AV1_SWREG3_SKIP_MODE : 0u) |
                   ((frame->lf.level[0] == 0u && frame->lf.level[1] == 0u)
                        ? XRING_VPU_AV1_SWREG3_FILT_DIS : 0u) |
                   (intrabc ? 0u : XRING_VPU_AV1_SWREG3_BIT3_NO_INTRABC);

    /* swreg[4]: [31:19]=ceil(w/8), [18:6]=ceil(h/8), [4:0]=unique_ref_count. */
    img.swreg[4] = ((((lay.display_width + 7u) >> 3) & 0x1FFFu) << 19) |
                   ((((lay.display_height + 7u) >> 3) & 0x1FFFu) << 6) |
                   (unique_refs & 0x1Fu);

    /* swreg[5]: 22 AV1 feature bits (#296 + Av1AsicInitPicture verified). */
    hw_enable_cdef = (frame->cdef.damping_minus_3 != 0u ||
                      frame->cdef.bits != 0u ||
                      frame->cdef.y_pri[0] != 0u ||
                      frame->cdef.y_sec[0] != 0u ||
                      frame->cdef.uv_pri[0] != 0u ||
                      frame->cdef.uv_sec[0] != 0u);
    {
        bool lf_gt = bufs->ab.ab_lf_gt32_strict ? (frame->lf.level[0] > 32u)
                                                : (frame->lf.level[0] > 31u);
        bool err_res_hw = (frame->error_resilient_mode != 0u ||
                           frame->prev_dim_mismatch != 0u);
        img.swreg[5] = ((start_bit & 0x7Fu) << 25) |
                       (((uint32_t)frame->lf.delta_lf_res & 0x3u) << 23) |
                       (((uint32_t)(frame->lf.delta_lf_multi != 0u)) << 22) |
                       (((uint32_t)(frame->lf.delta_lf_present != 0u)) << 21) |
                       (((uint32_t)(frame->seg.enabled != 0u && frame->seg.preskip_segid != 0u)) << 20) |
                       (((uint32_t)(frame->disable_cdf_update != 0u)) << 19) |
                       (((uint32_t)(frame->allow_warped_motion != 0u)) << 18) |
                       (((uint32_t)(frame->use_superres != 0u)) << 17) |
                       (((uint32_t)(frame->show_frame != 0u)) << 16) |
                       (((uint32_t)(frame->is_motion_mode_switchable != 0u)) << 15) |
                       (((uint32_t)hw_enable_cdef) << 14) |
                       (((uint32_t)(frame->enable_masked_compound != 0u)) << 13) |
                       (((uint32_t)(frame->enable_interintra_compound != 0u)) << 12) |
                       (((uint32_t)(!is_intra && frame->use_ref_frame_mvs != 0u)) << 11) |
                       (((uint32_t)(frame->enable_intra_edge_filter != 0u)) << 10) |
                       (((uint32_t)(frame->enable_filter_intra != 0u)) << 9) |
                       (((uint32_t)(frame->enable_jnt_comp != 0u)) << 8) |
                       (((uint32_t)(frame->enable_dual_filter != 0u)) << 7) |
                       (((uint32_t)(frame->reduced_tx_set != 0u)) << 6) |
                       (((uint32_t)(frame->allow_screen_content_tools != 0u)) << 5) |
                       (((uint32_t)intrabc) << 4) |
                       (((uint32_t)(frame->force_integer_mv != 0u)) << 3) |
                       (((uint32_t)err_res_hw) << 2) |
                       (((uint32_t)lf_gt) << 1) |
                       ((uint32_t)(!is_intra || intrabc)); /* OS4 Av1AsicInit 0x8f3dc memset 0 + Av1AsicInitPicture 0x93768 cbz->0x955f0 skips 0x95590..0x955d4 on (is_intra && !allow_intrabc) */
    }

    /* swreg[6]: (stream_buf_iova + stream_data_len) - aligned_iova (includes lead_bytes!). */
    img.swreg[6] = strm_eff_len;

    /* swreg[7]: mono_chrome, film grain controls, CDEF bits/damping, delta_q. */
    img.swreg[7] = (((uint32_t)(frame->mono_chrome != 0u)) << 30) |
                   (((uint32_t)frame->cdef.bits & 0x3u) << 5) |
                   (((uint32_t)frame->cdef.damping_minus_3 & 0x3u) << 3) |
                   (((uint32_t)frame->quant.delta_q_res & 0x3u) << 1) |
                   ((uint32_t)(frame->quant.delta_q_present != 0u));
    if (frame->fgs.apply_grain != 0u) {
        img.swreg[7] |= (((uint32_t)frame->fgs.grain_seed & 0xFFFFu) << 14) |
                        (((uint32_t)(frame->fgs.chroma_scaling_from_luma != 0u)) << 13) |
                        (((uint32_t)(frame->fgs.clip_to_restricted_range != 0u)) << 12) |
                        (((uint32_t)(frame->fgs.overlap_flag != 0u)) << 11) |
                        (((uint32_t)(frame->fgs.num_cr_points > 0u)) << 10) |
                        (((uint32_t)(frame->fgs.num_cb_points > 0u)) << 9) |
                        (((uint32_t)(frame->fgs.num_y_points > 0u)) << 8) |
                        (1u << 7);
    }

    /* swreg[8]: [31:17]=upscaled_w, [16]=is_intra (strictly intra; force_integer_mv lives in swreg[5][3]),
     * [15:8]=base_q_idx, [7:6/5:4]=bd-8, [3:0]=fgs_shift. */
    {
        uint32_t bd_m8 = (uint32_t)(frame->bit_depth - 8u) & 0x3u;
        uint32_t fgs_shift = (frame->fgs.apply_grain != 0u)
                                 ? (((uint32_t)frame->fgs.grain_scaling_minus_8 + 8u) & 0xFu)
                                 : 0u;
        img.swreg[8] = ((lay.display_width & 0x7FFFu) << 17) |
                       ((is_intra ? 1u : 0u) << 16) |
                       (((uint32_t)frame->quant.base_q_idx & 0xFFu) << 8) |
                       (bd_m8 << 6) | (bd_m8 << 4) | fgs_shift;
    }

    /* swreg[9]: transposed context_update_tile_id (0x9697c..0x969a0), last_active_seg,
     * superres denom-9, mf3/mf2/mf1 types (OS4 Av1AsicInit 0x8f3dc clears sw_ctrl to 0;
     * Av1AsicInitPicture 0x93768 skips 0x9376c..0x955ec on (is_intra && !allow_intrabc),
     * leaving swreg[9][13:5]=0 on regular keyframes while (!is_intra || allow_intrabc)
     * reaches 0x95568..0x955cc and encodes unused mf_types slots as (0 - 1) & 7 = 7),
     * ref6/5/4 sign biases. */
    if (tile_transpose && frame->num_tiles > 1u) {
        uint32_t cid = (uint32_t)frame->context_update_tile_id;
        uint32_t r_id = cid / frame->tile_cols;
        uint32_t c_id = cid % frame->tile_cols;
        hw_ctx_tile_id = (uint16_t)(c_id * frame->tile_rows + r_id);
    } else {
        hw_ctx_tile_id = frame->context_update_tile_id;
    }
    {
        bool ref_cfg_active = (!is_intra || intrabc);
        uint32_t sr_dm9 = (frame->use_superres != 0u &&
                           frame->superres_denom >= XRING_VPU_AV1_SUPERRES_SCALED_MIN)
                              ? ((uint32_t)(frame->superres_denom - 9u) & 0x7u)
                              : 0u;
        uint32_t mf1_t = !ref_cfg_active ? 0u
                             : ((!is_intra && frame->mf_count >= 1u && frame->mf_types[0] >= 1u)
                                    ? ((uint32_t)(frame->mf_types[0] - 1u) & 0x7u) : 7u);
        uint32_t mf2_t = !ref_cfg_active ? 0u
                             : ((!is_intra && frame->mf_count >= 2u && frame->mf_types[1] >= 1u)
                                    ? ((uint32_t)(frame->mf_types[1] - 1u) & 0x7u) : 7u);
        uint32_t mf3_t = !ref_cfg_active ? 0u
                             : ((!is_intra && frame->mf_count >= 3u && frame->mf_types[2] >= 1u)
                                    ? ((uint32_t)(frame->mf_types[2] - 1u) & 0x7u) : 7u);
        img.swreg[9] = (((uint32_t)hw_ctx_tile_id & 0xFFFu) << 20) |
                       (((frame->seg.enabled != 0u) ? ((uint32_t)frame->seg.last_active_segid & 0x7u) : 0u) << 17) |
                       (sr_dm9 << 14) |
                       (mf3_t << 11) |
                       (mf2_t << 8) |
                       (mf1_t << 5) |
                       ((!is_intra && frame->ref_frame_sign_bias[6] != 0u) ? (1u << 4) : 0u) |
                       ((!is_intra && frame->ref_frame_sign_bias[5] != 0u) ? (1u << 3) : 0u) |
                       ((!is_intra && frame->ref_frame_sign_bias[4] != 0u) ? (1u << 2) : 0u);
    }

    /* swreg[10]: [23:17]=tile_cols, [16:10]=tile_rows, [1]=tile_enable, [0]=tile_transpose. */
    {
        uint32_t tile_en = (frame->tile_cols > 1u || frame->tile_rows > 1u) ? 1u : 0u;
        img.swreg[10] = ((frame->tile_cols & 0x7Fu) << 17) |
                        ((frame->tile_rows & 0x7Fu) << 10) |
                        (tile_en << 1) |
                        (tile_transpose ? 1u : 0u);
    }

    /* swreg[11]: dec_tile_size_mag, tx_mode, interp_filter, hp_mv, comp_pred_mode,
     * temporal0..2_mvs [3..1], use_prev_frame_segid [0]. */
    use_prev_seg = (!is_intra && frame->error_resilient_mode == 0u &&
                    frame->prev_dim_mismatch == 0u &&
                    frame->seg.enabled != 0u &&
                    frame->primary_ref_frame < XRING_VPU_AV1_REFS_PER_FRAME &&
                    bufs->prev_seg_dmv_base_iova != 0u);
    {
        uint32_t tile_mag = (frame->num_tiles == 1u && bufs->ab.ab_swreg11_tilemag0)
                                ? 0u
                                : ((uint32_t)frame->dec_tile_size_mag & 0x3u);
        img.swreg[11] = (tile_mag << 30) |
                        (((uint32_t)frame->hw_tx_mode & 0x7u) << 27) |
                        (is_intra ? 0u : (((uint32_t)frame->interpolation_filter & 0x7u) << 8)) |
                        ((!is_intra && frame->allow_high_precision_mv != 0u) ? (1u << 7) : 0u) |
                        ((!is_intra && frame->reference_select != 0u) ? (2u << 4) : 0u) |
                        ((!is_intra && frame->mf_valid[0] != 0u) ? (1u << 3) : 0u) |
                        ((!is_intra && frame->mf_valid[1] != 0u) ? (1u << 2) : 0u) |
                        ((!is_intra && frame->mf_valid[2] != 0u) ? (1u << 1) : 0u) |
                        (use_prev_seg ? 1u : 0u);
    }

    /* swreg[14..19, 31..32] & swreg[20..27]: segments 0..7 + LF levels + LR + skip_ref + mf1/mf2[0]. */
    if (frame->seg.enabled != 0u) {
        for (i = 0u; i < XRING_VPU_AV1_SEG_COUNT; i++) {
            uint8_t fm = frame->seg.feature_mask[i];
            uint32_t q_mag = 0u;
            int32_t lf_yv = 0, lf_yh = 0, lf_u = 0, lf_v = 0;
            uint32_t refpic = 0u;
            uint32_t skip = 0u;
            uint32_t gmv = 0u;

            if ((fm & (1u << XRING_VPU_AV1_SEG_LVL_ALT_Q)) != 0u) {
                int32_t d = (int32_t)frame->seg.feature_data[i][XRING_VPU_AV1_SEG_LVL_ALT_Q];
                if (d < 0) {
                    seg_q_sign |= (1u << i);
                    d = -d;
                }
                q_mag = (d > 255) ? 255u : (uint32_t)d;
            }
            if ((fm & (1u << XRING_VPU_AV1_SEG_LVL_ALT_LF_Y_V)) != 0u)
                lf_yv = clip3_i32(-63, 63, (int32_t)frame->seg.feature_data[i][XRING_VPU_AV1_SEG_LVL_ALT_LF_Y_V]);
            if ((fm & (1u << XRING_VPU_AV1_SEG_LVL_ALT_LF_Y_H)) != 0u)
                lf_yh = clip3_i32(-63, 63, (int32_t)frame->seg.feature_data[i][XRING_VPU_AV1_SEG_LVL_ALT_LF_Y_H]);
            if ((fm & (1u << XRING_VPU_AV1_SEG_LVL_ALT_LF_U)) != 0u)
                lf_u = clip3_i32(-63, 63, (int32_t)frame->seg.feature_data[i][XRING_VPU_AV1_SEG_LVL_ALT_LF_U]);
            if ((fm & (1u << XRING_VPU_AV1_SEG_LVL_ALT_LF_V)) != 0u)
                lf_v = clip3_i32(-63, 63, (int32_t)frame->seg.feature_data[i][XRING_VPU_AV1_SEG_LVL_ALT_LF_V]);
            if (frame->frame_type != XRING_VPU_AV1_KEY_FRAME &&
                (fm & (1u << XRING_VPU_AV1_SEG_LVL_REF_FRAME)) != 0u) {
                int32_t rf = (int32_t)frame->seg.feature_data[i][XRING_VPU_AV1_SEG_LVL_REF_FRAME];
                if (rf < 0 || rf > 7)
                    return -EINVAL;
                refpic = (uint32_t)(rf + 1);
            }
            if ((fm & (1u << XRING_VPU_AV1_SEG_LVL_SKIP)) != 0u)
                skip = 1u;
            if ((fm & (1u << XRING_VPU_AV1_SEG_LVL_GLOBALMV)) != 0u)
                gmv = 1u;

            img.swreg[seg_swreg_idx[i]] =
                (mask_signed_7b(lf_yv) << 19) |
                ((refpic & 0xFu) << 15) |
                ((skip & 0x1u) << 14) |
                (q_mag & 0xFFu);
            img.swreg[20u + i] =
                ((gmv & 0x1u) << 21) |
                (mask_signed_7b(lf_v) << 14) |
                (mask_signed_7b(lf_u) << 7) |
                mask_signed_7b(lf_yh);
        }
    }

    /* Overlay top fields of swreg[14..19, 31..32] and swreg[20..27]. */
    img.swreg[14] |= (((uint32_t)frame->lf.level[0] & 0x3Fu) << 26);
    img.swreg[15] |= (((uint32_t)frame->lf.level[1] & 0x3Fu) << 26);
    img.swreg[16] |= (((uint32_t)frame->lf.level[2] & 0x3Fu) << 26);
    img.swreg[17] |= (((uint32_t)frame->lf.level[3] & 0x3Fu) << 26);
    {
        uint32_t lr_t = ((uint32_t)(frame->lr.type[0] & 0x3u)) |
                        (((uint32_t)(frame->lr.type[1] & 0x3u)) << 2) |
                        (((uint32_t)(frame->lr.type[2] & 0x3u)) << 4);
        uint32_t lr_u = ((uint32_t)(frame->lr.unit_size[0] & 0x3u)) |
                        (((uint32_t)(frame->lr.unit_size[1] & 0x3u)) << 2) |
                        (((uint32_t)(frame->lr.unit_size[2] & 0x3u)) << 4);
        img.swreg[18] |= (lr_t << 26);
        img.swreg[19] |= (lr_u << 26); /* 0xFC000000 when LR disabled (ReadLR {3,3,3}) */
    }
    /* OS4 0x95f2c..0x95f48: skip_ref0 / skip_ref1 clamped >= 1 even on keyframes! */
    {
        uint32_t sr0 = (frame->skip_mode_frame[0] > 1u) ? (uint32_t)frame->skip_mode_frame[0] : 1u;
        uint32_t sr1 = (frame->skip_mode_frame[1] > 1u) ? (uint32_t)frame->skip_mode_frame[1] : 1u;
        img.swreg[31] |= ((sr0 & 0xFu) << 26);
        img.swreg[32] |= ((sr1 & 0xFu) << 26);
    }
    if (!is_intra) {
        for (i = 0u; i < XRING_VPU_AV1_REFS_PER_FRAME; i++)
            img.swreg[20u + i] |= (mask_signed_9b((int32_t)frame->mf_offsets[0][i]) << 22);
        img.swreg[27] |= (mask_signed_9b((int32_t)frame->mf_offsets[1][0]) << 22);
    }

    /* swreg[12]: pad_w [31:29], pad_h [28:26], comp_fixed_ref [18:16] (OS4 Av1AsicInitPicture
     * 0x95e50..0x95e70 rid=326, 0 on intra & default AV1 inter), min_cb=3 [15:13],
     * max_cb=6/7 [12:10], seg_q_sign [9:2]. */
    img.swreg[12] = (((lay.coded_width - lay.display_width) & 0x7u) << 29) |
                    (((lay.coded_height - lay.display_height) & 0x7u) << 26) |
                    ((!is_intra ? ((uint32_t)frame->comp_fixed_ref & 0x7u) : 0u) << 16) |
                    (3u << 13) |
                    ((frame->use_128x128_superblock ? 7u : 6u) << 10) |
                    ((seg_q_sign & 0xFFu) << 2);

    /* swreg[13]: dq_y_dc, dq_u_dc, dq_u_ac (7b signed), coded_lossless,
     * comp_var_ref[1] [8:6] & comp_var_ref[0] [5:3] (OS4 Av1AsicInitPicture 0x95e50..0x95e70
     * rid=353/354, 0 on intra & default AV1 inter), seg flags. */
    img.swreg[13] = (mask_signed_7b((int32_t)frame->quant.delta_q_y_dc) << 25) |
                    (mask_signed_7b((int32_t)frame->quant.delta_q_u_dc) << 18) |
                    (mask_signed_7b((int32_t)frame->quant.delta_q_u_ac) << 11) |
                    ((frame->quant.coded_lossless != 0u) ? (1u << 9) : 0u) |
                    ((!is_intra ? ((uint32_t)frame->comp_var_ref[1] & 0x7u) : 0u) << 6) |
                    ((!is_intra ? ((uint32_t)frame->comp_var_ref[0] & 0x7u) : 0u) << 3) |
                    ((frame->seg.enabled != 0u && frame->seg.temporal_update != 0u) ? (1u << 2) : 0u) |
                    ((frame->seg.enabled != 0u && frame->seg.update_map != 0u) ? (1u << 1) : 0u) |
                    ((frame->seg.enabled != 0u) ? 1u : 0u);

    /* swreg[28..29]: dq_v_dc / dq_v_ac + film grain chroma mult/offset. */
    img.swreg[28] = (mask_signed_7b((int32_t)frame->quant.delta_q_v_dc) << 25);
    img.swreg[29] = (mask_signed_7b((int32_t)frame->quant.delta_q_v_ac) << 25);
    if (frame->fgs.apply_grain != 0u) {
        img.swreg[28] |= (((uint32_t)frame->fgs.cb_mult & 0xFFu) << 17) |
                         (((uint32_t)frame->fgs.cb_luma_mult & 0xFFu) << 9) |
                         ((uint32_t)frame->fgs.cb_offset & 0x1FFu);
        img.swreg[29] |= (((uint32_t)frame->fgs.cr_mult & 0xFFu) << 17) |
                         (((uint32_t)frame->fgs.cr_luma_mult & 0xFFu) << 9) |
                         ((uint32_t)frame->fgs.cr_offset & 0x1FFu);
    }

    /* swreg[30]: lf.sharpness [30:28], mode_deltas[0..1], ref_deltas[4..5] (when delta_enabled). */
    img.swreg[30] = (((uint32_t)frame->lf.sharpness & 0x7u) << 28);
    if (frame->lf.delta_enabled != 0u) {
        img.swreg[30] |= (mask_signed_7b((int32_t)frame->lf.mode_deltas[0]) << 21) |
                         (mask_signed_7b((int32_t)frame->lf.mode_deltas[1]) << 14) |
                         (mask_signed_7b((int32_t)frame->lf.ref_deltas[4]) << 7) |
                         mask_signed_7b((int32_t)frame->lf.ref_deltas[5]);
    }

    /* swreg[33..46] & ref DMA pairs (inter: 7 refs; allow_intrabc: ref0 = self; pure intra: 0). */
    if (!is_intra) {
        for (i = 0u; i < XRING_VPU_AV1_REFS_PER_FRAME; i++) {
            const struct xring_vpu_av1_ref_hw *rh = &bufs->refs[i];
            uint32_t sx = (uint32_t)((((uint64_t)rh->width << 14) + ((uint64_t)lay.display_width >> 1)) /
                                     (uint64_t)lay.display_width);
            uint32_t sy = (uint32_t)((((uint64_t)rh->height << 14) + ((uint64_t)lay.display_height >> 1)) /
                                     (uint64_t)lay.display_height);
            if (sx > 0xFFFFu || sy > 0xFFFFu)
                return -EBADMSG;
            img.swreg[ref_dim_swreg[i]] = ((rh->width & 0xFFFFu) << 16) | (rh->height & 0xFFFFu);
            img.swreg[36u + i] = ((sx & 0xFFFFu) << 16) | (sy & 0xFFFFu);
            set_iova_pair(img.swreg, (uint16_t)(66u + i * 2u), (uint16_t)(67u + i * 2u), rh->y_iova);
            set_iova_pair(img.swreg, (uint16_t)(100u + i * 2u), (uint16_t)(101u + i * 2u), rh->c_iova);
            set_iova_pair(img.swreg, (uint16_t)(134u + i * 2u), (uint16_t)(135u + i * 2u),
                          rh->dmv_base_iova + XRING_VPU_AV1_DMV_HEAD_BYTES);
        }
        if (use_prev_seg) {
            set_iova_pair(img.swreg, 80u, 81u,
                          bufs->prev_seg_dmv_base_iova + XRING_VPU_AV1_DMV_HEAD_BYTES);
        }
    } else if (intrabc) {
        img.swreg[33] = ((lay.display_width & 0xFFFFu) << 16) | (lay.display_height & 0xFFFFu);
        img.swreg[36] = 0x40004000u;
        set_iova_pair(img.swreg, 66u, 67u, bufs->recon_y_iova);
        set_iova_pair(img.swreg, 100u, 101u, bufs->recon_c_iova);
        set_iova_pair(img.swreg, 134u, 135u, bufs->dmv_base_iova + XRING_VPU_AV1_DMV_HEAD_BYTES);
    }

    /* swreg[47..49]: qmlevel y/u/v (0xF when !using_qmatrix), mf2 offsets [1..6], ref_deltas[7,6]. */
    {
        uint32_t qm_y = frame->quant.using_qmatrix ? ((uint32_t)frame->quant.qm_y & 0xFu) : 0xFu;
        uint32_t qm_u = frame->quant.using_qmatrix ? ((uint32_t)frame->quant.qm_u & 0xFu) : 0xFu;
        uint32_t qm_v = frame->quant.using_qmatrix ? ((uint32_t)frame->quant.qm_v & 0xFu) : 0xFu;
        img.swreg[47] = (qm_y << 27);
        img.swreg[48] = (qm_u << 27);
        img.swreg[49] = (qm_v << 14);
        if (!is_intra) {
            img.swreg[47] |= (mask_signed_9b((int32_t)frame->mf_offsets[1][3]) << 18) |
                             (mask_signed_9b((int32_t)frame->mf_offsets[1][2]) << 9) |
                             mask_signed_9b((int32_t)frame->mf_offsets[1][1]);
            img.swreg[48] |= (mask_signed_9b((int32_t)frame->mf_offsets[1][6]) << 18) |
                             (mask_signed_9b((int32_t)frame->mf_offsets[1][5]) << 9) |
                             mask_signed_9b((int32_t)frame->mf_offsets[1][4]);
        }
        if (frame->lf.delta_enabled != 0u) {
            img.swreg[49] |= (mask_signed_7b((int32_t)frame->lf.ref_deltas[7]) << 7) |
                             mask_signed_7b((int32_t)frame->lf.ref_deltas[6]);
        }
    }

    /* swreg[51..52] & swreg[298]: Superres steps (14/14 when off -> 0x0003800E / 0x000E000E). */
    img.swreg[51] = ((frame->superres_luma_step & 0x3FFFu) << 14) |
                    (frame->superres_chroma_step & 0x3FFFu);
    img.swreg[52] = ((frame->superres_init_luma_subpel_x & 0x3FFFu) << 14) |
                    (frame->superres_init_chroma_subpel_x & 0x3FFFu);
    img.swreg[298] = ((frame->superres_luma_step_invra & 0xFFFFu) << 16) |
                     (frame->superres_chroma_step_invra & 0xFFFFu);

    /* swreg[53], swreg[263], swreg[264]: CDEF strengths (LSB-first per Av1AsicSetCDEF @ 0x9283c). */
    {
        uint32_t n_cdef = 1u << frame->cdef.bits;
        uint32_t y_pri = 0u, uv_pri = 0u, y_sec = 0u, uv_sec = 0u;
        for (i = 0u; i < n_cdef && i < 8u; i++) {
            y_pri  |= ((uint32_t)(frame->cdef.y_pri[i] & 0xFu)) << (i * 4u);
            uv_pri |= ((uint32_t)(frame->cdef.uv_pri[i] & 0xFu)) << (i * 4u);
            y_sec  |= ((uint32_t)(frame->cdef.y_sec[i] & 0x3u)) << (i * 2u);
            uv_sec |= ((uint32_t)(frame->cdef.uv_sec[i] & 0x3u)) << (i * 2u);
        }
        img.swreg[53] = ((y_sec & 0xFFFFu) << 16) | (uv_sec & 0xFFFFu);
        img.swreg[263] = y_pri;
        img.swreg[264] = uv_pri;
    }

    img.swreg[55] = XRING_VPU_AV1_SWREG55_VAL;
    img.swreg[58] = XRING_VPU_AV1_SWREG58_VAL;

    /* swreg[59]: ref3..0 sign biases [31:28], ref_deltas[0..3] [27:0]. */
    if (!is_intra) {
        img.swreg[59] |= ((frame->ref_frame_sign_bias[3] != 0u) ? (1u << 31) : 0u) |
                         ((frame->ref_frame_sign_bias[2] != 0u) ? (1u << 30) : 0u) |
                         ((frame->ref_frame_sign_bias[1] != 0u) ? (1u << 29) : 0u) |
                         ((frame->ref_frame_sign_bias[0] != 0u) ? (1u << 28) : 0u);
    }
    if (frame->lf.delta_enabled != 0u) {
        img.swreg[59] |= (mask_signed_7b((int32_t)frame->lf.ref_deltas[0]) << 21) |
                         (mask_signed_7b((int32_t)frame->lf.ref_deltas[1]) << 14) |
                         (mask_signed_7b((int32_t)frame->lf.ref_deltas[2]) << 7) |
                         mask_signed_7b((int32_t)frame->lf.ref_deltas[3]);
    }

    /* swreg[184..188, 257, 262]: ref0..6 gm_mode [28:27], mf3 [26:18], cur [17:9], cur_r [8:0]. */
    if (!is_intra) {
        for (i = 0u; i < XRING_VPU_AV1_REFS_PER_FRAME; i++) {
            uint32_t gm_t = (frame->gm.ref[i].invalid == 0u)
                                ? ((uint32_t)frame->gm.ref[i].type & 0x3u)
                                : 0u;
            img.swreg[gm_mf3_swreg[i]] =
                (gm_t << 27) |
                (mask_signed_9b((int32_t)frame->mf_offsets[2][i]) << 18) |
                (mask_signed_9b((int32_t)frame->cur_offsets[i]) << 9) |
                mask_signed_9b((int32_t)frame->cur_roffsets[i]);
        }
    }

    /* Core 64-bit DMA address pairs (even=MSB, odd=LSB). */
    set_iova_pair(img.swreg, 64u, 65u, bufs->recon_y_iova);
    set_iova_pair(img.swreg, 98u, 99u, bufs->recon_c_iova);
    set_iova_pair(img.swreg, 132u, 133u, bufs->dmv_base_iova + XRING_VPU_AV1_DMV_HEAD_BYTES);
    set_iova_pair(img.swreg, 82u, 83u, bufs->global_model_iova);
    if (frame->fgs.apply_grain != 0u)
        set_iova_pair(img.swreg, 94u, 95u, bufs->film_grain_iova);
    set_iova_pair(img.swreg, 166u, 167u, bufs->tile_info_iova);
    set_iova_pair(img.swreg, 168u, 169u, aligned_iova);
    set_iova_pair(img.swreg, 170u, 171u, bufs->prob_out_iova);
    set_iova_pair(img.swreg, 172u, 173u, bufs->prob_in_iova);
    set_iova_pair(img.swreg, 174u, 175u, bufs->multicore_sync_iova);
    set_iova_pair(img.swreg, 176u, 177u, bufs->multicore_sync_iova);

    if (filt_aux_active) {
        set_iova_pair(img.swreg, 182u, 183u, bufs->filter_ctrl_iova);
        set_iova_pair(img.swreg, 178u, 179u, bufs->filter_pool_iova + (uint64_t)lay.filter_vf_off);
        set_iova_pair(img.swreg, 84u, 85u, bufs->filter_pool_iova + (uint64_t)lay.filter_cdef_off);
        set_iova_pair(img.swreg, 88u, 89u, bufs->filter_pool_iova + (uint64_t)lay.filter_sr_off);
        set_iova_pair(img.swreg, 90u, 91u, bufs->filter_pool_iova + (uint64_t)lay.filter_lr_off);
        set_iova_pair(img.swreg, 271u, 272u, bufs->filter_pool_iova + (uint64_t)lay.filter_rfc_off);
    }

    img.swreg[258] = (uint32_t)strm_rem_buf;
    img.swreg[259] = 0u;
    img.swreg[265] = XRING_VPU_AV1_SWREG265_VAL;
    img.swreg[266] = bufs->ab.ab_swreg266_bit30_zero
                         ? XRING_VPU_AV1_SWREG266_ZERO
                         : XRING_VPU_AV1_SWREG266_VAL;
    img.swreg[275] = XRING_VPU_AV1_SWREG275_VAL;
    img.swreg[297] = XRING_VPU_AV1_SWREG297_VAL; /* 0x00402000 for DEC_MODE=17 */
    /* CRITICAL #296: AV1 swreg[314] is 1 << align = 0x00000080 (NOT recon_stride!). */
    img.swreg[314] = XRING_VPU_AV1_SWREG314_VAL;
    img.swreg[317] = intrabc ? XRING_VPU_AV1_SWREG317_INTRABC : XRING_VPU_AV1_SWREG317_NORMAL;
    img.swreg[318] = XRING_VPU_AV1_SWREG318_VAL;
    img.swreg[319] = XRING_VPU_AV1_SWREG319_VAL;

    /* PP0 linear output: identical contract to H.264 / HEVC / VP9 (NV12 / P010LE). */
    img.swreg[353] = bufs->ab.ab_swreg353_bit0_zero
                         ? XRING_VPU_AV1_SWREG353_PP0_ALT
                         : XRING_VPU_AV1_SWREG353_PP0_EN;
    img.swreg[384] = (lay.out_fmt == XRING_VPU_AV1_OUT_P010)
                         ? XRING_VPU_AV1_PP0_SWREG384_P010
                         : XRING_VPU_AV1_PP0_SWREG384_NV12;
    set_iova_pair(img.swreg, 385u, 386u, bufs->pp0_y_iova);
    set_iova_pair(img.swreg, 387u, 388u, bufs->pp0_c_iova);
    set_iova_pair(img.swreg, 389u, 390u, bufs->pp0_c_iova);
    img.swreg[391] = ((bufs->pp0_ystride & 0xFFFFu) << 16) | (bufs->pp0_cstride & 0xFFFFu);
    img.swreg[392] = 0u;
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
    img.hw_context_update_tile_id = hw_ctx_tile_id;

    *out_regs = img;
    return 0;
}

XRING_VPU_API int xring_vpu_av1_build_vcmd_ex(const struct xring_vpu_av1_reg_image *regs,
                                              uint16_t axife_off,
                                              uint16_t main_off,
                                              uint64_t status_slot_iova,
                                              bool probe_hwstate,
                                              uint32_t *out_words,
                                              size_t max_words,
                                              size_t *out_word_count)
{
    struct xring_vpu_vcmd_builder b;
    uint32_t intr_gate = XRING_VPU_VDEC_INTR_GATE_VAL;
    uint32_t trig_regs[2] = { 0u, XRING_VPU_SWREG1_DEC_E };
    uint64_t status_main_iova;
    uint32_t status_inner_off;
    size_t min_words;
    uint32_t min_status_bytes;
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
    min_words = probe_hwstate
                    ? ((axife_off != XRING_VPU_SUBMOD_NONE)
                           ? XRING_VPU_AV1_VCMD_PROBE_WORDS
                           : (XRING_VPU_AV1_VCMD_WORDS + 16u))
                    : XRING_VPU_AV1_VCMD_WORDS;
    if (max_words < min_words)
        return -ENOSPC;

    status_inner_off = (uint32_t)main_off / 2u;
    min_status_bytes = probe_hwstate
                           ? (XRING_VPU_AV1_STATUS_PROBE_WORDS * 4u)
                           : (XRING_VPU_VDEC_STATUS_WORDS * 4u);
    if ((status_inner_off & 0x3u) != 0u || status_inner_off + min_status_bytes > XRING_VPU_VDEC_SLOT_BYTES)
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
                                      &regs->swreg[2], XRING_VPU_AV1_SWREG_COUNT - 2u,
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
    if (rc == 0 && probe_hwstate) {
        /* Read-only Probe-AV1-HwState post-STALL capture (79 words at status_main_iova + 0x20..0x15B). */
        if (axife_off != XRING_VPU_SUBMOD_NONE) {
            rc = xring_vpu_vcmd_emit_rreg(&b, (uint32_t)axife_off + 0x0000u,
                                          XRING_VPU_AV1_HWSTATE_AXIFE_WORDS,
                                          status_main_iova + 0x20u, XRING_VCMD_ADDR_MODE_INC);
        }
        if (rc == 0) {
            rc = xring_vpu_vcmd_emit_rreg(&b, (uint32_t)main_off + (0u * 4u),
                                          XRING_VPU_AV1_HWSTATE_SW0_15_WORDS,
                                          status_main_iova + 0xB0u, XRING_VCMD_ADDR_MODE_INC);
        }
        if (rc == 0) {
            rc = xring_vpu_vcmd_emit_rreg(&b, (uint32_t)main_off + (50u * 4u),
                                          XRING_VPU_AV1_HWSTATE_SW50_57_WORDS,
                                          status_main_iova + 0xF0u, XRING_VCMD_ADDR_MODE_INC);
        }
        if (rc == 0) {
            rc = xring_vpu_vcmd_emit_rreg(&b, (uint32_t)main_off + (166u * 4u),
                                          XRING_VPU_AV1_HWSTATE_SW166_183_WORDS,
                                          status_main_iova + 0x110u, XRING_VCMD_ADDR_MODE_INC);
        }
        if (rc == 0) {
            rc = xring_vpu_vcmd_emit_rreg(&b, (uint32_t)main_off + (309u * 4u), 1u,
                                          status_main_iova + 0x158u, XRING_VCMD_ADDR_MODE_INC);
        }
    }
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

XRING_VPU_API int xring_vpu_av1_build_vcmd(const struct xring_vpu_av1_reg_image *regs,
                                           uint16_t axife_off,
                                           uint16_t main_off,
                                           uint64_t status_slot_iova,
                                           uint32_t *out_words,
                                           size_t max_words,
                                           size_t *out_word_count)
{
    return xring_vpu_av1_build_vcmd_ex(regs, axife_off, main_off, status_slot_iova,
                                       false, out_words, max_words, out_word_count);
}


/* =========================================================================
 * Strict 16-slot multi-FD isolated Mock VDEC + DMA-BUF auditor (AV1)
 * ========================================================================= */

static void mock_set_fail(struct xring_vpu_av1_mock_vdec *m, int err, const char *msg)
{
    m->last_audit_passed = false;
    m->last_audit_errno = err;
    (void)snprintf(m->last_audit_msg, sizeof(m->last_audit_msg), "%s", msg ? msg : "audit fail");
}

static bool av1_swreg_allowed_nonzero(uint32_t idx, bool is_intra, bool intrabc,
                                      bool multi_tile_col, bool apply_grain)
{
    switch (idx) {
    /* Core scalar & AV1 config registers. */
    case 1u: case 2u: case 3u: case 4u: case 5u: case 6u:
    case 7u: case 8u: case 9u: case 10u: case 11u: case 12u: case 13u:
    case 14u: case 15u: case 16u: case 17u: case 18u: case 19u:
    case 20u: case 21u: case 22u: case 23u: case 24u: case 25u: case 26u: case 27u:
    case 28u: case 29u: case 30u: case 31u: case 32u:
    case 47u: case 48u: case 49u:
    case 51u: case 52u: case 53u: case 55u: case 58u: case 59u:
    /* Primary DMA pairs (OUT_Y/C/MV, GM, Filter pool/ctrl, Tile, Strm, Prob, Sync, RFC). */
    case 64u: case 65u:
    case 82u: case 83u:
    case 84u: case 85u: case 88u: case 89u: case 90u: case 91u:
    case 98u: case 99u:
    case 132u: case 133u:
    case 166u: case 167u: case 168u: case 169u:
    case 170u: case 171u: case 172u: case 173u:
    case 174u: case 175u: case 176u: case 177u:
    case 178u: case 179u: case 182u: case 183u:
    /* CDEF primary, stream bounds, AXI/AV1 ctrl/timeout/VCMD/alignment, RFC colbuf, PP0. */
    case 258u: case 263u: case 264u: case 265u: case 266u:
    case 271u: case 272u:
    case 275u: case 297u: case 298u: case 314u: case 317u: case 318u: case 319u:
    case 353u:
    case 384u: case 385u: case 386u: case 387u: case 388u: case 389u: case 390u:
    case 391u: case 393u: case 394u: case 395u: case 397u: case 398u:
    case 401u: case 402u: case 415u:
        return true;

    /* Film Grain DMA base: strictly active iff apply_grain == 1 (OS4 Av1AsicSetFGS). */
    case 94u: case 95u:
        return apply_grain;

    /* Multi-tile PP reorder & scale column buffers: strictly active iff tile_cols > 1. */
    case 362u: case 363u: case 364u: case 365u:
    case 403u: case 404u: case 405u: case 406u:
    case 407u: case 408u: case 409u: case 410u:
        return multi_tile_col;

    /* Ref0 dims/scale/DMA: active on inter OR allow_intrabc. */
    case 33u: case 36u:
    case 66u: case 67u:
    case 100u: case 101u:
    case 134u: case 135u:
        return (!is_intra || intrabc);

    /* Refs 1..6 dims/scales/DMA, prev_seg, and GM/MFMV registers: inter only. */
    case 34u: case 35u:
    case 37u: case 38u: case 39u: case 40u: case 41u: case 42u:
    case 43u: case 44u: case 45u: case 46u:
    case 68u: case 69u: case 70u: case 71u: case 72u: case 73u:
    case 74u: case 75u: case 76u: case 77u: case 78u: case 79u:
    case 80u: case 81u:
    case 102u: case 103u: case 104u: case 105u: case 106u: case 107u:
    case 108u: case 109u: case 110u: case 111u: case 112u: case 113u:
    case 136u: case 137u: case 138u: case 139u: case 140u: case 141u:
    case 142u: case 143u: case 144u: case 145u: case 146u: case 147u:
    case 184u: case 185u: case 186u: case 187u: case 188u:
    case 257u: case 262u:
        return !is_intra;

    default:
        return false;
    }
}

static struct xring_vpu_av1_mock_buf *mock_find_buf_range(struct xring_vpu_av1_mock_vdec *m,
                                                          uint64_t iova, size_t need_len)
{
    uint32_t i;

    if (iova == 0u || need_len == 0u || (uint64_t)need_len > UINT64_MAX - iova)
        return NULL;
    for (i = 0u; i < XRING_VPU_AV1_MOCK_MAX_BUFS; i++) {
        struct xring_vpu_av1_mock_buf *b = &m->bufs[i];
        if (!b->in_use || !b->va)
            continue;
        if (iova >= b->iova &&
            (iova - b->iova) <= (uint64_t)b->size &&
            (uint64_t)need_len <= (uint64_t)b->size - (iova - b->iova))
            return b;
    }
    return NULL;
}

static bool mock_fd_valid(const struct xring_vpu_av1_mock_vdec *m, int fd)
{
    return (fd >= 200 && fd < (int)(200u + XRING_VPU_AV1_MOCK_MAX_FDS) &&
            m->fd_open[(uint32_t)(fd - 200)]);
}

static bool is_all_zero(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0u; i < n; i++) {
        if (p[i] != 0u)
            return false;
    }
    return true;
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
                row[c] = (uint8_t)(((c * 5u + r * 3u + frame_seq * 19u + seed) & 0xDFu) + 16u);
        }
        for (r = 0u; r < (h >> 1); r++) {
            uint8_t *row = c_va + (size_t)r * cstr;
            for (c = 0u; c < w; c += 2u) {
                row[c] = (uint8_t)((128u + ((c + frame_seq * 11u) & 0x1Fu)) & 0xFFu);
                row[c + 1u] = (uint8_t)((128u - ((r + seed) & 0x1Fu)) & 0xFFu);
            }
        }
    } else {
        for (r = 0u; r < h; r++) {
            uint8_t *row = y_va + (size_t)r * ystr;
            for (c = 0u; c < w; c++) {
                uint16_t s10 = (uint16_t)(64u + ((c * 11u + r * 7u + frame_seq * 31u + seed) % 876u));
                write_le16(row + (size_t)c * 2u, (uint16_t)(s10 << 6)); /* P010LE low 6 bits == 0 */
            }
        }
        for (r = 0u; r < (h >> 1); r++) {
            uint8_t *row = c_va + (size_t)r * cstr;
            for (c = 0u; c < w; c += 2u) {
                uint16_t u10 = (uint16_t)(512u + ((c + frame_seq * 7u) & 0x3Fu));
                uint16_t v10 = (uint16_t)(512u - ((r + seed) & 0x3Fu));
                write_le16(row + (size_t)c * 2u, (uint16_t)(u10 << 6));
                write_le16(row + (size_t)(c + 1u) * 2u, (uint16_t)(v10 << 6));
            }
        }
    }
}

static void mock_audit_and_execute_locked(struct xring_vpu_av1_mock_vdec *m, uint16_t slot)
{
    const uint32_t *w = m->slot_cmdbuf[slot];
    size_t nwords = m->slot_cmdbuf_words[slot];
    uint32_t r[XRING_VPU_AV1_SWREG_COUNT];
    bool wrote_reg[XRING_VPU_AV1_SWREG_COUNT];
    bool saw_intr_gate = false, saw_stall = false, saw_clrint = false, saw_end = false;
    uint32_t axife_hits = 0u;
    size_t pos = 0u;
    uint32_t k;
    uint32_t vregs = 0u;
    bool is_intra, intrabc, is_p010, apply_grain;
    uint32_t cbs_w, cbs_h, coded_w, coded_h, disp_w, disp_h;
    uint32_t sb64_cols, sb64_rows, bd_y_m8, bd_c_m8, bd, exp_rstr;
    uint32_t start_bit, lead_bytes, strm_len, strm_buf_len;
    uint32_t tile_cols, tile_rows, num_tiles, tile_en;
    uint32_t tx_mode, max_cb, pystr, pcstr;
    uint64_t i_strm, i_ry, i_rc, i_dmv, i_gm, i_fg, i_tile, i_pout, i_pin, i_sync, i_sync2;
    uint64_t i_fc, i_vf, i_cdef, i_sr, i_lr, i_rfc, i_lan, i_py, i_pc, i_pc2;
    struct xring_vpu_av1_mock_buf *b_strm, *b_ry, *b_rc, *b_dmv;
    struct xring_vpu_av1_mock_buf *b_gm, *b_fg, *b_tile, *b_pout, *b_pin, *b_sync;
    struct xring_vpu_av1_mock_buf *b_lan, *b_py, *b_pc;
    size_t min_ry, min_rc, min_dmv_body, need_py, need_pc;
    uint32_t seed = 0u;

    memset(r, 0, sizeof(r));
    memset(wrote_reg, 0, sizeof(wrote_reg));
    memset(m->last_swreg, 0, sizeof(m->last_swreg));
    memset(m->last_axife, 0, sizeof(m->last_axife));
    memset(m->last_tile_info_head, 0, sizeof(m->last_tile_info_head));
    m->last_probe_rreg_mask = 0u;
    m->last_verified_regs = 0u;

    if (nwords == 0u || (nwords & 1u) != 0u || nwords > XRING_VPU_AV1_VCMD_PROBE_WORDS) {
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
                    uint32_t aidx = (a - m->axife_off) >> 2;
                    if (aidx < XRING_VPU_AV1_HWSTATE_AXIFE_WORDS)
                        m->last_axife[aidx] = v;
                    axife_hits++;
                } else if (a >= m->main_off &&
                           a < (uint32_t)m->main_off + XRING_VPU_AV1_SWREG_COUNT * 4u) {
                    uint32_t ridx = (a - m->main_off) >> 2;
                    r[ridx] = v;
                    wrote_reg[ridx] = true;
                }
            }
            pos += need;
        } else if (op == XRING_VCMD_OPCODE_RREG) {
            uint32_t cnt = (((hdr >> 16) & 0x3FFu) - 1u) & 0x3FFu;
            uint32_t addr = hdr & 0xFFFFu;
            cnt += 1u;
            if (pos + 4u > nwords || w[pos + 3u] != 0u) {
                mock_set_fail(m, -EPROTO, "malformed RREG");
                return;
            }
            if (saw_stall && !saw_clrint) {
                if (m->axife_off != XRING_VPU_SUBMOD_NONE &&
                    addr == (uint32_t)m->axife_off && cnt == XRING_VPU_AV1_HWSTATE_AXIFE_WORDS)
                    m->last_probe_rreg_mask |= XRING_VPU_AV1_PROBE_HAS_AXIFE;
                else if (addr == (uint32_t)m->main_off && cnt == XRING_VPU_AV1_HWSTATE_SW0_15_WORDS)
                    m->last_probe_rreg_mask |= XRING_VPU_AV1_PROBE_HAS_SW0_15;
                else if (addr == (uint32_t)m->main_off + 50u * 4u &&
                         cnt == XRING_VPU_AV1_HWSTATE_SW50_57_WORDS)
                    m->last_probe_rreg_mask |= XRING_VPU_AV1_PROBE_HAS_SW50_57;
                else if (addr == (uint32_t)m->main_off + 166u * 4u &&
                         cnt == XRING_VPU_AV1_HWSTATE_SW166_183_WORDS)
                    m->last_probe_rreg_mask |= XRING_VPU_AV1_PROBE_HAS_SW166_183;
                else if (addr == (uint32_t)m->main_off + 309u * 4u && cnt == 1u)
                    m->last_probe_rreg_mask |= XRING_VPU_AV1_PROBE_HAS_SW309;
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

    if (!saw_intr_gate || !saw_stall || !saw_clrint || !saw_end ||
        (m->axife_off != XRING_VPU_SUBMOD_NONE && axife_hits < 4u)) {
        mock_set_fail(m, -EPROTO, "missing mandatory VCMD prologue/AXIFE/STALL/CLRINT/END");
        return;
    }
    if (nwords > XRING_VPU_VDEC_SLICE_CTRL_WORD &&
        (w[XRING_VPU_VDEC_SLICE_CTRL_WORD] & XRING_VPU_VDEC_SLICE_ENABLE_MASK) ==
            XRING_VPU_VDEC_SLICE_ENABLE_MASK) {
        mock_set_fail(m, -EBADMSG, "words[429] accidentally enables VDEC slice mode");
        return;
    }
    for (k = 1u; k < XRING_VPU_AV1_SWREG_COUNT; k++) {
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

    /* Phase B: Core AV1 registers + full 768 non-whitelist zero scan! */
    if (r[2] != XRING_VPU_AV1_SWREG2_VAL) {
        mock_set_fail(m, -EINVAL, "swreg[2] must be 0x00000400 (all swaps=0, clk_gate=1)");
        return;
    }
    is_intra = ((r[8] & (1u << 16)) != 0u);
    intrabc = ((r[5] & (1u << 4)) != 0u);
    apply_grain = (((r[7] >> 7) & 1u) != 0u);
    if (intrabc && !is_intra) {
        mock_set_fail(m, -EINVAL, "allow_intrabc=1 illegal on inter frame");
        return;
    }
    {
        uint32_t sw3_dyn_mask = XRING_VPU_AV1_SWREG3_SKIP_MODE | XRING_VPU_AV1_SWREG3_FILT_DIS |
                                XRING_VPU_AV1_SWREG3_BIT3_NO_INTRABC |
                                (m->allow_ab_swreg3_bit6_zero ? XRING_VPU_AV1_SWREG3_BIT6_EC : 0u);
        uint32_t exp_sw3_base = XRING_VPU_AV1_SWREG3_BASE & ~sw3_dyn_mask;
        if ((r[3] & ~sw3_dyn_mask) != exp_sw3_base) {
            mock_set_fail(m, -EINVAL, "swreg[3] DEC_MODE=17/write_mvs/ec_bypass/[6]=1/[2]=1 mismatch");
            return;
        }
    }
    /* Strict lockstep: allow_intrabc <-> swreg[3][3] and swreg[317]. */
    if (intrabc) {
        if ((r[3] & XRING_VPU_AV1_SWREG3_BIT3_NO_INTRABC) != 0u ||
            r[317] != XRING_VPU_AV1_SWREG317_INTRABC) {
            mock_set_fail(m, -EINVAL, "allow_intrabc=1 requires swreg[3][3]=0 and swreg[317]=0x188");
            return;
        }
    } else {
        if ((r[3] & XRING_VPU_AV1_SWREG3_BIT3_NO_INTRABC) == 0u ||
            r[317] != XRING_VPU_AV1_SWREG317_NORMAL) {
            mock_set_fail(m, -EINVAL, "allow_intrabc=0 requires swreg[3][3]=1 and swreg[317]=0x1812");
            return;
        }
    }

    {
        bool multi_tile_col = (((r[10] >> 17) & 0x7Fu) > 1u);
        for (k = 1u; k < XRING_VPU_AV1_SWREG_COUNT; k++) {
            if (!av1_swreg_allowed_nonzero(k, is_intra, intrabc, multi_tile_col, apply_grain) &&
                r[k] != 0u) {
                char msg[128];
                (void)snprintf(msg, sizeof(msg),
                               "non-whitelist swreg[%u]=0x%08x must be 0", k, r[k]);
                mock_set_fail(m, -EINVAL, msg);
                return;
            }
        }
    }
    vregs += 620u;

    /* Dimensions, bit depth, stream bounds, tile config, alignment & fixed constants. */
    if ((r[4] & 0x20u) != 0u) {
        mock_set_fail(m, -EINVAL, "swreg[4] reserved bit[5] non-zero");
        return;
    }
    {
        uint32_t urefs = r[4] & 0x1Fu;
        if (is_intra && !intrabc && urefs != 0u) {
            mock_set_fail(m, -EINVAL, "intra frame swreg[4][4:0] ref_frames must be 0");
            return;
        }
        if (intrabc && urefs != 1u) {
            mock_set_fail(m, -EINVAL, "intrabc frame swreg[4][4:0] ref_frames must be 1");
            return;
        }
        if (!is_intra && (urefs == 0u || urefs > XRING_VPU_AV1_REFS_PER_FRAME)) {
            mock_set_fail(m, -EINVAL, "inter frame swreg[4][4:0] ref_frames out of 1..7");
            return;
        }
    }
    cbs_w = (r[4] >> 19) & 0x1FFFu;
    cbs_h = (r[4] >> 6) & 0x1FFFu;
    coded_w = cbs_w << 3;
    coded_h = cbs_h << 3;
    disp_w = (r[8] >> 17) & 0x7FFFu;
    disp_h = r[395] & 0xFFFFu;
    if (disp_w < XRING_VPU_AV1_MIN_DIM || disp_w > XRING_VPU_AV1_MAX_DIM ||
        disp_h < XRING_VPU_AV1_MIN_DIM || disp_h > XRING_VPU_AV1_MAX_DIM ||
        (disp_w & 1u) != 0u || (disp_h & 1u) != 0u ||
        coded_w != ((disp_w + 7u) & ~7u) || coded_h != ((disp_h + 7u) & ~7u)) {
        mock_set_fail(m, -EINVAL, "swreg[4]/swreg[8]/swreg[395] dimensions inconsistent");
        return;
    }
    if ((r[12] >> 29) != (coded_w - disp_w) ||
        ((r[12] >> 26) & 0x7u) != (coded_h - disp_h) ||
        ((r[12] >> 13) & 0x7u) != 3u ||
        (is_intra && ((r[12] & (0x7u << 16)) != 0u || (r[13] & (0x3Fu << 3)) != 0u))) {
        mock_set_fail(m, -EINVAL, "swreg[12]/swreg[13] pad/min_cb_size/comp_ref mismatch");
        return;
    }
    max_cb = (r[12] >> 10) & 0x7u;
    if (max_cb != 6u && max_cb != 7u) {
        mock_set_fail(m, -EINVAL, "swreg[12] max_cb_size must be 6 (64) or 7 (128)");
        return;
    }

    start_bit = (r[5] >> 25) & 0x7Fu;
    if (start_bit > 120u || (start_bit & 7u) != 0u) {
        mock_set_fail(m, -EINVAL, "swreg[5][31:25] strm_start_bit invalid");
        return;
    }
    if ((r[5] & 1u) != ((!is_intra || intrabc) ? 1u : 0u)) {
        mock_set_fail(m, -EINVAL, "swreg[5][0] must match (!is_intra || allow_intrabc) (OS4 0x93768/0x95590)");
        return;
    }
    lead_bytes = start_bit >> 3;
    strm_len = r[6];
    strm_buf_len = r[258];
    if (strm_len == 0u || strm_len <= lead_bytes || strm_len > strm_buf_len || r[259] != 0u) {
        mock_set_fail(m, -EINVAL, "swreg[6]/swreg[258]/swreg[259] stream bounds invalid");
        return;
    }

    bd_y_m8 = (r[8] >> 6) & 0x3u;
    bd_c_m8 = (r[8] >> 4) & 0x3u;
    if (bd_y_m8 != bd_c_m8 || (bd_y_m8 != 0u && bd_y_m8 != 2u)) {
        mock_set_fail(m, -ENOTSUP, "swreg[8] bit_depth must be 8 (0) or 10 (2)");
        return;
    }
    bd = 8u + bd_y_m8;

    tile_cols = (r[10] >> 17) & 0x7Fu;
    tile_rows = (r[10] >> 10) & 0x7Fu;
    tile_en = (r[10] >> 1) & 1u;
    if ((r[10] & ~((0x7Fu << 17) | (0x7Fu << 10) | 3u)) != 0u ||
        tile_cols == 0u || tile_cols > XRING_VPU_AV1_MAX_TILE_COLS ||
        tile_rows == 0u || tile_rows > XRING_VPU_AV1_MAX_TILE_ROWS ||
        tile_cols * tile_rows > XRING_VPU_AV1_MAX_TILES ||
        tile_en != ((tile_cols > 1u || tile_rows > 1u) ? 1u : 0u)) {
        mock_set_fail(m, -EINVAL, "swreg[10] tile_cols/rows/enable invalid");
        return;
    }
    num_tiles = tile_cols * tile_rows;
    {
        uint32_t exp_tpose = (m->allow_ab_low_latency_tile_order || m->allow_ab_swreg10_bit0_zero) ? 0u : 1u;
        if ((r[10] & 1u) != exp_tpose) {
            mock_set_fail(m, -EINVAL, "swreg[10][0] tile_transpose mismatch (OS4 default=1)");
            return;
        }
    }
    if (((r[9] >> 20) & 0xFFFu) >= num_tiles) {
        mock_set_fail(m, -EINVAL, "swreg[9] context_update_tile_id >= num_tiles");
        return;
    }
    if (is_intra && !intrabc && (r[9] & XRING_VPU_AV1_SWREG9_MF_NONE_MASK) != 0u) {
        mock_set_fail(m, -EINVAL, "regular intra swreg[9][13:5] mf_types must be 0 (OS4 0x93768 skip)");
        return;
    }
    if (is_intra && intrabc && (r[9] & XRING_VPU_AV1_SWREG9_MF_NONE_MASK) != XRING_VPU_AV1_SWREG9_MF_NONE_MASK) {
        mock_set_fail(m, -EINVAL, "intrabc swreg[9][13:5] mf_types must be 7/7/7 (0x3fe0)");
        return;
    }
    tx_mode = (r[11] >> 27) & 0x7u;
    if (tx_mode != XRING_VPU_AV1_HW_TX_ONLY_4X4 &&
        tx_mode != XRING_VPU_AV1_HW_TX_LARGEST &&
        tx_mode != XRING_VPU_AV1_HW_TX_SELECT) {
        mock_set_fail(m, -EINVAL, "swreg[11] hw_tx_mode invalid");
        return;
    }
    if (num_tiles == 1u) {
        uint32_t exp_mag = m->allow_ab_swreg11_tilemag0 ? 0u : 3u;
        if (((r[11] >> 30) & 0x3u) != exp_mag) {
            mock_set_fail(m, -EINVAL, "swreg[11][31:30] dec_tile_size_mag mismatch for 1x1 tile");
            return;
        }
    }
    if (((r[31] >> 26) & 0xFu) == 0u || ((r[32] >> 26) & 0xFu) == 0u) {
        mock_set_fail(m, -EINVAL, "swreg[31/32] skip_ref0/1 must be clamped >= 1");
        return;
    }
    if ((r[51] & 0x3FFFu) == 0u || ((r[51] >> 14) & 0x3FFFu) == 0u ||
        (r[298] & 0xFFFFu) == 0u || (r[298] >> 16) == 0u) {
        mock_set_fail(m, -EINVAL, "swreg[51]/swreg[298] superres step cannot be 0");
        return;
    }
    if (r[55] != XRING_VPU_AV1_SWREG55_VAL ||
        r[58] != XRING_VPU_AV1_SWREG58_VAL ||
        r[265] != XRING_VPU_AV1_SWREG265_VAL ||
        (r[266] != XRING_VPU_AV1_SWREG266_VAL &&
         !(m->allow_ab_swreg266_bit30_zero && r[266] == XRING_VPU_AV1_SWREG266_ZERO)) ||
        r[275] != XRING_VPU_AV1_SWREG275_VAL ||
        r[297] != XRING_VPU_AV1_SWREG297_VAL ||
        r[314] != XRING_VPU_AV1_SWREG314_VAL ||
        r[318] != XRING_VPU_AV1_SWREG318_VAL ||
        r[319] != XRING_VPU_AV1_SWREG319_VAL) {
        mock_set_fail(m, -EINVAL, "swreg[55/58/265/266/275/297/314/318/319] constant mismatch");
        return;
    }
    vregs += 40u;

    /* PP0 checks (NV12 / P010LE). */
    if (r[353] != XRING_VPU_AV1_SWREG353_PP0_EN &&
        !(m->allow_ab_swreg353_bit0_zero && r[353] == XRING_VPU_AV1_SWREG353_PP0_ALT)) {
        mock_set_fail(m, -EINVAL, "swreg[353] PP0 enable mismatch");
        return;
    }
    if (r[384] == XRING_VPU_AV1_PP0_SWREG384_NV12) {
        is_p010 = false;
    } else if (r[384] == XRING_VPU_AV1_PP0_SWREG384_P010) {
        if (bd != 10u) {
            mock_set_fail(m, -ENOTSUP, "PP0 P010 requested for 8-bit AV1 stream");
            return;
        }
        is_p010 = true;
    } else {
        mock_set_fail(m, -EINVAL, "swreg[384] PP0 format must be NV12 or P010");
        return;
    }
    pystr = (r[391] >> 16) & 0xFFFFu;
    pcstr = r[391] & 0xFFFFu;
    if ((r[395] >> 16) != disp_w ||
        r[393] != ((((disp_w >> 1) & 0xFFFFu) << 16) | ((disp_h >> 1) & 0xFFFFu)) ||
        r[394] != 0x00000101u || r[397] != 0x01000000u || r[398] != 0x01000000u ||
        r[415] != r[393] ||
        pystr < disp_w * (is_p010 ? 2u : 1u) || pcstr < disp_w * (is_p010 ? 2u : 1u) ||
        (pystr & 15u) != 0u || (pcstr & 15u) != 0u) {
        mock_set_fail(m, -EINVAL, "PP0 swreg[391..415] geometry/stride mismatch");
        return;
    }
    vregs += 16u;

    /* Phase C: Resolve & audit all DMA-BUF IOVA pairs & payload invariants. */
    i_ry    = get_iova_pair(r, 64u, 65u);
    i_rc    = get_iova_pair(r, 98u, 99u);
    i_dmv   = get_iova_pair(r, 132u, 133u);
    i_gm    = get_iova_pair(r, 82u, 83u);
    i_fg    = get_iova_pair(r, 94u, 95u);
    i_tile  = get_iova_pair(r, 166u, 167u);
    i_strm  = get_iova_pair(r, 168u, 169u);
    i_pout  = get_iova_pair(r, 170u, 171u);
    i_pin   = get_iova_pair(r, 172u, 173u);
    i_sync  = get_iova_pair(r, 174u, 175u);
    i_sync2 = get_iova_pair(r, 176u, 177u);
    i_fc    = get_iova_pair(r, 182u, 183u);
    i_vf    = get_iova_pair(r, 178u, 179u);
    i_cdef  = get_iova_pair(r, 84u, 85u);
    i_sr    = get_iova_pair(r, 88u, 89u);
    i_lr    = get_iova_pair(r, 90u, 91u);
    i_rfc   = get_iova_pair(r, 271u, 272u);
    i_lan   = get_iova_pair(r, 401u, 402u);
    i_py    = get_iova_pair(r, 385u, 386u);
    i_pc    = get_iova_pair(r, 387u, 388u);
    i_pc2   = get_iova_pair(r, 389u, 390u);

    sb64_cols = (disp_w + 63u) >> 6;
    sb64_rows = (disp_h + 63u) >> 6;
    exp_rstr = calc_av1_recon_stride(disp_w, (uint8_t)bd);
    min_ry = ((size_t)exp_rstr * (size_t)(coded_h >> 2) + 127u) & ~(size_t)127u;
    min_rc = ((size_t)exp_rstr * (size_t)(coded_h >> 3) + 127u) & ~(size_t)127u;
    min_dmv_body = (((size_t)(sb64_cols + 1u) * (size_t)(sb64_rows + 1u) *
                     XRING_VPU_AV1_DMV_BYTES_PER_SB) + 127u) & ~(size_t)127u;
    need_py = (size_t)pystr * (size_t)disp_h;
    need_pc = (size_t)pcstr * (size_t)(disp_h >> 1);

    if ((i_strm & 0xFu) != 0u || i_sync != i_sync2 || i_pc != i_pc2 ||
        i_dmv < XRING_VPU_AV1_DMV_HEAD_BYTES) {
        mock_set_fail(m, -EINVAL, "DMA alignment/sync/chroma/dmv-head mismatch");
        return;
    }

    b_strm = mock_find_buf_range(m, i_strm, strm_len);
    b_ry   = mock_find_buf_range(m, i_ry, min_ry);
    b_rc   = mock_find_buf_range(m, i_rc, min_rc);
    b_dmv  = mock_find_buf_range(m, i_dmv - XRING_VPU_AV1_DMV_HEAD_BYTES,
                                 XRING_VPU_AV1_DMV_HEAD_BYTES + min_dmv_body);
    b_gm   = mock_find_buf_range(m, i_gm, XRING_VPU_AV1_GLOBAL_MODEL_BYTES);
    b_fg   = apply_grain ? mock_find_buf_range(m, i_fg, XRING_VPU_AV1_FILM_GRAIN_BYTES) : NULL;
    b_tile = mock_find_buf_range(m, i_tile, XRING_VPU_AV1_TILE_INFO_BYTES);
    b_pout = mock_find_buf_range(m, i_pout, XRING_VPU_AV1_PROBTABLE_BYTES);
    b_pin  = mock_find_buf_range(m, i_pin, XRING_VPU_AV1_PROBTABLE_BYTES);
    b_sync = mock_find_buf_range(m, i_sync, XRING_VPU_AV1_MULTICORE_SYNC_BYTES);
    b_lan  = mock_find_buf_range(m, i_lan, XRING_VPU_AV1_PP0_LANCZOS_MIN_BYTES);
    b_py   = mock_find_buf_range(m, i_py, need_py);
    b_pc   = mock_find_buf_range(m, i_pc, need_pc);

    if (!b_strm || !b_ry || !b_rc || !b_dmv || !b_gm ||
        !b_tile || !b_pout || !b_pin || !b_sync || !b_lan || !b_py || !b_pc) {
        mock_set_fail(m, -EFAULT, "unmapped or undersized mandatory AV1 DMA-BUF IOVA");
        return;
    }
    if (apply_grain) {
        if (!b_fg) {
            mock_set_fail(m, -EFAULT, "apply_grain=1 with unmapped or undersized swreg[94/95]");
            return;
        }
    } else if (i_fg != 0u) {
        mock_set_fail(m, -EINVAL, "apply_grain=0 requires swreg[94/95]=0 (OS4 Av1AsicSetFGS)");
        return;
    }
    if (b_pout == b_pin) {
        mock_set_fail(m, -EINVAL, "OUT_PROBTABLE and IN_PROBTABLE must be distinct buffers");
        return;
    }
    if (tile_cols > 1u) {
        uint64_t i_ppr_w = get_iova_pair(r, 362u, 363u);
        uint64_t i_ppr_r = get_iova_pair(r, 364u, 365u);
        uint64_t i_psc_w = get_iova_pair(r, 403u, 404u);
        uint64_t i_psc_r = get_iova_pair(r, 405u, 406u);
        uint64_t i_pso_w = get_iova_pair(r, 407u, 408u);
        uint64_t i_pso_r = get_iova_pair(r, 409u, 410u);
        size_t need_ppr = (size_t)((disp_h + 15u) & ~15u) * (size_t)bd * 36u * (size_t)tile_cols;
        size_t need_psc = (size_t)XRING_VPU_AV1_PP0_SCALE_COLBUF_PER_COL * (size_t)tile_cols;
        size_t need_pso = (size_t)XRING_VPU_AV1_PP0_SCALE_OUT_COLBUF_PER_COL * (size_t)tile_cols;
        if (!mock_find_buf_range(m, i_fc, 512u) ||
            !mock_find_buf_range(m, i_vf, 960u) ||
            !mock_find_buf_range(m, i_cdef, 960u) ||
            !mock_find_buf_range(m, i_sr, 3840u) ||
            !mock_find_buf_range(m, i_lr, 1920u) ||
            !mock_find_buf_range(m, i_rfc, 64u)) {
            mock_set_fail(m, -EFAULT, "multi-tile-col missing/undersized filter DMA-BUF");
            return;
        }
        if (i_ppr_w == 0u || i_ppr_w != i_ppr_r || (i_ppr_w & 63u) != 0u ||
            i_psc_w == 0u || i_psc_w != i_psc_r || (i_psc_w & 63u) != 0u ||
            i_pso_w == 0u || i_pso_w != i_pso_r || (i_pso_w & 63u) != 0u ||
            !mock_find_buf_range(m, i_ppr_w, need_ppr) ||
            !mock_find_buf_range(m, i_psc_w, need_psc) ||
            !mock_find_buf_range(m, i_pso_w, need_pso)) {
            mock_set_fail(m, -EFAULT, "multi-tile-col missing/unaligned/undersized PP reorder or colbuf DMA-BUF");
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
            mock_set_fail(m, -EINVAL, "multi-tile-col PP reorder/colbuf DMA-BUF overlap");
            return;
        }
    } else {
        bool any_f = (i_fc != 0u || i_vf != 0u || i_cdef != 0u ||
                      i_sr != 0u || i_lr != 0u || i_rfc != 0u);
        bool all_f = (i_fc != 0u && i_vf != 0u && i_cdef != 0u &&
                      i_sr != 0u && i_lr != 0u && i_rfc != 0u);
        if (m->allow_ab_zero_single_tile_aux) {
            if (any_f) {
                mock_set_fail(m, -EINVAL, "1-tile-col zero-aux mode requires all 6 filter pairs 0");
                return;
            }
        } else {
            if (!all_f) {
                mock_set_fail(m, -EINVAL, "1-tile-col default mode requires all 6 filter aux pairs bound");
                return;
            }
            if (!mock_find_buf_range(m, i_fc, 512u) ||
                !mock_find_buf_range(m, i_vf, 960u) ||
                !mock_find_buf_range(m, i_cdef, 960u) ||
                !mock_find_buf_range(m, i_sr, 3840u) ||
                !mock_find_buf_range(m, i_lr, 1920u) ||
                !mock_find_buf_range(m, i_rfc, 64u)) {
                mock_set_fail(m, -EFAULT, "1-tile-col filter guard DMA-BUF unmapped or undersized");
                return;
            }
            if (iova_ranges_overlap(i_fc, 512u, i_py, need_py) ||
                iova_ranges_overlap(i_fc, 512u, i_pc, need_pc) ||
                iova_ranges_overlap(i_fc, 512u, i_ry, min_ry) ||
                iova_ranges_overlap(i_fc, 512u, i_rc, min_rc) ||
                iova_ranges_overlap(i_vf, 960u, i_py, need_py) ||
                iova_ranges_overlap(i_vf, 960u, i_pc, need_pc) ||
                iova_ranges_overlap(i_vf, 960u, i_ry, min_ry) ||
                iova_ranges_overlap(i_vf, 960u, i_rc, min_rc)) {
                mock_set_fail(m, -EINVAL, "1-tile-col filter guard DMA-BUF overlaps recon/PP0");
                return;
            }
        }
    }

    if (!is_intra) {
        for (k = 0u; k < XRING_VPU_AV1_REFS_PER_FRAME; k++) {
            uint64_t r_y = get_iova_pair(r, (uint16_t)(66u + k * 2u), (uint16_t)(67u + k * 2u));
            uint64_t r_c = get_iova_pair(r, (uint16_t)(100u + k * 2u), (uint16_t)(101u + k * 2u));
            uint64_t r_m = get_iova_pair(r, (uint16_t)(134u + k * 2u), (uint16_t)(135u + k * 2u));
            if (r_m < XRING_VPU_AV1_DMV_HEAD_BYTES ||
                !mock_find_buf_range(m, r_y, 2048u) ||
                !mock_find_buf_range(m, r_c, 1024u) ||
                !mock_find_buf_range(m, r_m - XRING_VPU_AV1_DMV_HEAD_BYTES, 1024u)) {
                mock_set_fail(m, -EFAULT, "inter ref Y/C/DMV DMA-BUF unmapped");
                return;
            }
            if (r_y == i_ry || r_c == i_rc || r_m == i_dmv) {
                mock_set_fail(m, -EINVAL, "inter ref aliases current output recon/dmv");
                return;
            }
        }
        if ((r[11] & 1u) != 0u) {
            uint64_t i_pseg = get_iova_pair(r, 80u, 81u);
            if (i_pseg < XRING_VPU_AV1_DMV_HEAD_BYTES ||
                !mock_find_buf_range(m, i_pseg - XRING_VPU_AV1_DMV_HEAD_BYTES,
                                     XRING_VPU_AV1_DMV_HEAD_BYTES + min_dmv_body)) {
                mock_set_fail(m, -EFAULT, "use_prev_frame_segid=1 with unmapped swreg[80/81]");
                return;
            }
        }
    } else if (intrabc) {
        if (get_iova_pair(r, 66u, 67u) != i_ry ||
            get_iova_pair(r, 100u, 101u) != i_rc ||
            get_iova_pair(r, 134u, 135u) != i_dmv ||
            r[36] != 0x40004000u) {
            mock_set_fail(m, -EINVAL, "allow_intrabc=1 must bind ref0 to current recon/dmv at 1:1");
            return;
        }
    }
    vregs += 46u;

    /* Audit IN_PROBTABLE 4 dummy regions (74 B strictly zero, #296). */
    {
        const uint8_t *pin_va = b_pin->va + (size_t)(i_pin - b_pin->iova);
        uint8_t *pout_va = b_pout->va + (size_t)(i_pout - b_pout->iova);
        if (!is_all_zero(pin_va + XRING_VPU_AV1_DUMMY0_OFF, XRING_VPU_AV1_DUMMY0_BYTES) ||
            !is_all_zero(pin_va + XRING_VPU_AV1_DUMMY1_OFF, XRING_VPU_AV1_DUMMY1_BYTES) ||
            !is_all_zero(pin_va + XRING_VPU_AV1_DUMMY2_OFF, XRING_VPU_AV1_DUMMY2_BYTES) ||
            !is_all_zero(pin_va + XRING_VPU_AV1_DUMMY3_OFF, XRING_VPU_AV1_DUMMY3_BYTES)) {
            mock_set_fail(m, -EBADMSG, "IN_PROBTABLE 74B dummy holes contain non-zero bytes");
            return;
        }
        /* Audit full DMV 128B head (incl. 64B immediately preceding i_dmv) and MC_SYNC 4KiB zeroed. */
        {
            const uint8_t *dmv_head = b_dmv->va + (size_t)((i_dmv - XRING_VPU_AV1_DMV_HEAD_BYTES) - b_dmv->iova);
            const uint8_t *sync_va = b_sync->va + (size_t)(i_sync - b_sync->iova);
            if (!is_all_zero(dmv_head, XRING_VPU_AV1_DMV_HEAD_BYTES) ||
                !is_all_zero(sync_va, XRING_VPU_AV1_MULTICORE_SYNC_BYTES)) {
                mock_set_fail(m, -EBADMSG, "DMV 128B head or MC_SYNC 4KiB not zeroed before submit");
                return;
            }
        }
        /* Audit IN_AV1GLOBAL_MODEL 7x identity affine on intra frames
         * (OS4 Av1MallocRefFrm 0x9099c + Av1AsicInitPicture 0x93568..0x935c8). */
        if (is_intra) {
            const uint8_t *gm_va = b_gm->va + (size_t)(i_gm - b_gm->iova);
            for (k = 0u; k < XRING_VPU_AV1_REFS_PER_FRAME; k++) {
                const uint8_t *ge = gm_va + (size_t)k * XRING_VPU_AV1_GLOBAL_MODEL_ENTRY_B;
                if (read_le32(ge + 0u) != 0u || read_le32(ge + 4u) != 0u ||
                    read_le32(ge + 8u) != 0u || read_le32(ge + 12u) != 0x00010000u ||
                    read_le32(ge + 16u) != 0u || read_le32(ge + 20u) != 0x00010000u ||
                    read_le32(ge + 24u) != 0u || read_le32(ge + 28u) != 0u) {
                    mock_set_fail(m, -EBADMSG,
                                  "IN_AV1GLOBAL_MODEL must hold 7x identity affine on intra frame");
                    return;
                }
            }
        }
        /* Audit IN_AV1TILEINFO 16 B/tile entries and bounds (#296 Sec 2). */
        {
            const uint8_t *tva = b_tile->va + (size_t)(i_tile - b_tile->iova);
            uint32_t max_rel = strm_len - lead_bytes;
            for (k = 0u; k < num_tiles; k++) {
                const uint8_t *e = tva + (size_t)k * XRING_VPU_AV1_TILE_ENTRY_BYTES;
                uint32_t wsb = read_le32(e + 0u);
                uint32_t hsb = read_le32(e + 4u);
                uint32_t soff = read_le32(e + 8u);
                uint32_t eoff = read_le32(e + 12u);
                if (wsb == 0u || wsb > 64u || hsb == 0u || hsb > 64u ||
                    eoff <= soff || eoff > max_rel) {
                    mock_set_fail(m, -EBADMSG, "IN_AV1TILEINFO entry invalid or exceeds stream");
                    return;
                }
                if (k == 0u) {
                    m->last_tile_info_head[0] = wsb;
                    m->last_tile_info_head[1] = hsb;
                    m->last_tile_info_head[2] = soff;
                    m->last_tile_info_head[3] = eoff;
                }
            }
            if (num_tiles < XRING_VPU_AV1_MAX_TILES) {
                size_t used_b = (size_t)num_tiles * XRING_VPU_AV1_TILE_ENTRY_BYTES;
                if (!is_all_zero(tva + used_b, XRING_VPU_AV1_TILE_INFO_BYTES - used_b)) {
                    mock_set_fail(m, -EBADMSG, "IN_AV1TILEINFO trailing unused entries non-zero");
                    return;
                }
            }
        }
        /* Simulate HW CDF output writeback (OUT_PROBTABLE). */
        memcpy(pout_va, pin_va, XRING_VPU_AV1_PROBTABLE_BYTES);
        if (m->inject_cdf_writeback_delta && (r[5] & (1u << 19)) == 0u) {
            /* Toggle a valid non-dummy byte before NDVC (+0x10) and inside NDVC (+0x892)
             * so tests can verify intra frames skip NDVC while inter frames absorb full CDFs. */
            pout_va[0x10u] ^= 0x05u;
            pout_va[XRING_VPU_AV1_NDVC_OFF + 2u] ^= 0x0Au;
        }
        {
            const uint8_t *sva = b_strm->va + (size_t)(i_strm - b_strm->iova) + lead_bytes;
            size_t lim = ((strm_len - lead_bytes) < 32u) ? (strm_len - lead_bytes) : 32u;
            size_t si;
            for (si = 0u; si < lim; si++)
                seed = seed * 131u + sva[si];
        }
    }
    vregs += 40u;

    /* Synthesize deterministic PP0 NV12 / P010LE output planes. */
    mock_synth_output(b_py->va + (size_t)(i_py - b_py->iova), pystr,
                      b_pc->va + (size_t)(i_pc - b_pc->iova), pcstr,
                      disp_w, disp_h, is_p010, m->submit_count, seed);

    m->last_audit_passed = true;
    m->last_audit_errno = 0;
    m->last_verified_regs = vregs;
    (void)snprintf(m->last_audit_msg, sizeof(m->last_audit_msg),
                   "OK (DEC_MODE=17 %ux%u %ub %s tiles=%ux%u intrabc=%u)",
                   disp_w, disp_h, bd, is_p010 ? "P010" : "NV12",
                   tile_cols, tile_rows, intrabc ? 1u : 0u);
}

static int av1_mock_open(void *ctx, const char *path)
{
    struct xring_vpu_av1_mock_vdec *m = (struct xring_vpu_av1_mock_vdec *)ctx;
    uint32_t i;

    (void)path;
    if (!m || !m->initialized)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    for (i = 0u; i < XRING_VPU_AV1_MOCK_MAX_FDS; i++) {
        if (!m->fd_open[i]) {
            m->fd_open[i] = true;
            pthread_mutex_unlock(&m->lock);
            return (int)(200u + i);
        }
    }
    pthread_mutex_unlock(&m->lock);
    return -EMFILE;
}

static int av1_mock_close(void *ctx, int fd)
{
    struct xring_vpu_av1_mock_vdec *m = (struct xring_vpu_av1_mock_vdec *)ctx;
    uint32_t s;

    if (!m || !m->initialized)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    if (!mock_fd_valid(m, fd)) {
        pthread_mutex_unlock(&m->lock);
        return -EBADF;
    }
    for (s = 0u; s < XRING_VPU_AV1_MOCK_MAX_SLOTS; s++) {
        if (m->slot_reserved[s] && m->slot_owner_fd[s] == fd) {
            m->slot_reserved[s] = false;
            m->slot_owner_fd[s] = -1;
            m->release_count++;
        }
    }
    m->fd_open[(uint32_t)(fd - 200)] = false;
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int av1_mock_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    struct xring_vpu_av1_mock_vdec *m = (struct xring_vpu_av1_mock_vdec *)ctx;
    int rc = 0;

    if (!m || !m->initialized || !arg)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    if (!mock_fd_valid(m, fd)) {
        pthread_mutex_unlock(&m->lock);
        return -EBADF;
    }

    if (req == XRING_VPU_IOC_GET_CMDBUF_PARAM) {
        struct xring_vpu_cmdbuf_mem_param *p = (struct xring_vpu_cmdbuf_mem_param *)arg;
        uint16_t st_unit = m->inject_small_status_slot
                               ? (uint16_t)(m->main_off / 2u + XRING_VPU_VDEC_STATUS_WORDS * 4u)
                               : (uint16_t)XRING_VPU_VDEC_SLOT_BYTES;
        memset(p, 0, sizeof(*p));
        p->cmdbuf_unit_size = (uint16_t)XRING_VPU_VDEC_SLOT_BYTES;
        p->status_cmdbuf_unit_size = st_unit;
        p->cmdbuf_total_size = XRING_VPU_VDEC_SLOT_BYTES * XRING_VPU_AV1_MOCK_MAX_SLOTS;
        p->status_cmdbuf_total_size = (uint32_t)st_unit * XRING_VPU_AV1_MOCK_MAX_SLOTS;
        p->phy_status_cmdbuf_addr = UINT64_C(0x0000000190000000);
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
        for (s = 0u; s < XRING_VPU_AV1_MOCK_MAX_SLOTS; s++) {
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
        if (e->cmdbuf_id >= XRING_VPU_AV1_MOCK_MAX_SLOTS ||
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
            m->slot_status[e->cmdbuf_id][4] = m->last_swreg[168];
            m->slot_status[e->cmdbuf_id][5] = m->last_swreg[169];
            if (m->last_probe_rreg_mask != 0u) {
                uint32_t *st = m->slot_status[e->cmdbuf_id];
                uint32_t pi;
                if ((m->last_probe_rreg_mask & XRING_VPU_AV1_PROBE_HAS_AXIFE) != 0u) {
                    for (pi = 0u; pi < XRING_VPU_AV1_HWSTATE_AXIFE_WORDS; pi++)
                        st[8u + pi] = m->last_axife[pi];
                }
                if ((m->last_probe_rreg_mask & XRING_VPU_AV1_PROBE_HAS_SW0_15) != 0u) {
                    st[44u] = m->hw_id;
                    st[45u] = st[1u];
                    for (pi = 2u; pi < XRING_VPU_AV1_HWSTATE_SW0_15_WORDS; pi++)
                        st[44u + pi] = m->last_swreg[pi];
                }
                if ((m->last_probe_rreg_mask & XRING_VPU_AV1_PROBE_HAS_SW50_57) != 0u) {
                    for (pi = 0u; pi < XRING_VPU_AV1_HWSTATE_SW50_57_WORDS; pi++)
                        st[60u + pi] = m->mock_synth_cfg[pi];
                }
                if ((m->last_probe_rreg_mask & XRING_VPU_AV1_PROBE_HAS_SW166_183) != 0u) {
                    for (pi = 0u; pi < XRING_VPU_AV1_HWSTATE_SW166_183_WORDS; pi++)
                        st[68u + pi] = m->last_swreg[166u + pi];
                }
                if ((m->last_probe_rreg_mask & XRING_VPU_AV1_PROBE_HAS_SW309) != 0u)
                    st[86u] = m->hw_build_id;
            }
        }
    } else if (req == XRING_VPU_IOC_WAIT_CMDBUF) {
        struct xring_vpu_vcmd_wait_cmdbuf *w = (struct xring_vpu_vcmd_wait_cmdbuf *)arg;
        uint16_t id = w->id;
        if (id >= XRING_VPU_AV1_MOCK_MAX_SLOTS ||
            !m->slot_reserved[id] || m->slot_owner_fd[id] != fd) {
            rc = -EINVAL;
        } else if (m->inject_wait_errno != 0) {
            rc = m->inject_wait_errno;
        } else {
            w->exe_status = m->inject_exe_status;
            w->id = id;
            rc = 0;
        }
    } else if (req == XRING_VPU_IOC_RELEASE_CMDBUF) {
        uint16_t id = *(uint16_t *)arg;
        if (id >= XRING_VPU_AV1_MOCK_MAX_SLOTS ||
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

static int av1_mock_read_regbuf(void *ctx, int fd, uint32_t byte_off, uint32_t *out_val)
{
    struct xring_vpu_av1_mock_vdec *m = (struct xring_vpu_av1_mock_vdec *)ctx;
    uint32_t bid_off, id_off;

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

static int av1_mock_write_cmdbuf(void *ctx, int fd, uint16_t cmdbuf_id,
                                 const uint32_t *words, size_t word_count)
{
    struct xring_vpu_av1_mock_vdec *m = (struct xring_vpu_av1_mock_vdec *)ctx;

    if (!m || !m->initialized || !words || word_count == 0u ||
        word_count > XRING_VPU_AV1_VCMD_PROBE_WORDS)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    if (!mock_fd_valid(m, fd)) {
        pthread_mutex_unlock(&m->lock);
        return -EBADF;
    }
    if (cmdbuf_id >= XRING_VPU_AV1_MOCK_MAX_SLOTS ||
        !m->slot_reserved[cmdbuf_id] || m->slot_owner_fd[cmdbuf_id] != fd) {
        pthread_mutex_unlock(&m->lock);
        return -EINVAL;
    }
    memcpy(m->slot_cmdbuf[cmdbuf_id], words, word_count * sizeof(uint32_t));
    m->slot_cmdbuf_words[cmdbuf_id] = word_count;
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int av1_mock_read_status(void *ctx, int fd, uint16_t cmdbuf_id,
                                uint32_t status_inner_off,
                                uint32_t *out_words, size_t word_count)
{
    struct xring_vpu_av1_mock_vdec *m = (struct xring_vpu_av1_mock_vdec *)ctx;
    size_t n;

    (void)status_inner_off;
    if (!m || !m->initialized || !out_words || word_count == 0u ||
        cmdbuf_id >= XRING_VPU_AV1_MOCK_MAX_SLOTS)
        return -EINVAL;
    n = (word_count < XRING_VPU_AV1_STATUS_PROBE_WORDS)
            ? word_count
            : XRING_VPU_AV1_STATUS_PROBE_WORDS;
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

static int av1_mock_dma_open_ctx(void *ctx, const char *heap_path,
                                 const char *memmap_path, void **out_handle)
{
    struct xring_vpu_av1_mock_vdec *m = (struct xring_vpu_av1_mock_vdec *)ctx;

    (void)heap_path;
    (void)memmap_path;
    if (!m || !m->initialized || !out_handle)
        return -EINVAL;
    *out_handle = m;
    return 0;
}

static void av1_mock_dma_close_ctx(void *ctx, void *handle)
{
    (void)ctx;
    (void)handle;
}

static int av1_mock_dma_alloc(void *ctx, void *handle, size_t size,
                              uint32_t memmap_flag,
                              struct xring_vpu_dmabuf *out_buf)
{
    struct xring_vpu_av1_mock_vdec *m = (struct xring_vpu_av1_mock_vdec *)ctx;
    size_t alloc_sz = 0u;
    uint32_t i;
    uint8_t *va;

    if (out_buf) {
        memset(out_buf, 0, sizeof(*out_buf));
        out_buf->dmabuf_fd = -1;
    }
    if (!m || !m->initialized || handle != m || !out_buf || size == 0u ||
        !align_up_size(size, 4096u, &alloc_sz) || alloc_sz > XRING_VPU_AV1_MAX_DMABUF_BYTES)
        return -EINVAL;

    pthread_mutex_lock(&m->lock);
    m->alloc_count++;
    if (m->inject_alloc_fail_at != 0u && m->alloc_count == m->inject_alloc_fail_at) {
        m->alloc_count--;
        pthread_mutex_unlock(&m->lock);
        return -ENOMEM;
    }
    for (i = 0u; i < XRING_VPU_AV1_MOCK_MAX_BUFS; i++) {
        if (!m->bufs[i].in_use)
            break;
    }
    if (i >= XRING_VPU_AV1_MOCK_MAX_BUFS) {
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

static int av1_mock_dma_sync(void *ctx, void *handle,
                             struct xring_vpu_dmabuf *buf, uint64_t sync_flags)
{
    struct xring_vpu_av1_mock_vdec *m = (struct xring_vpu_av1_mock_vdec *)ctx;
    uint32_t i;

    if (!m || !m->initialized || handle != m || !buf || buf->dmabuf_fd < 0)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    m->sync_count++;
    if (m->inject_sync_fail_at != 0u && m->sync_count == m->inject_sync_fail_at) {
        pthread_mutex_unlock(&m->lock);
        return -EIO;
    }
    for (i = 0u; i < XRING_VPU_AV1_MOCK_MAX_BUFS; i++) {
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

static void av1_mock_dma_free(void *ctx, void *handle, struct xring_vpu_dmabuf *buf)
{
    struct xring_vpu_av1_mock_vdec *m = (struct xring_vpu_av1_mock_vdec *)ctx;
    uint32_t i;

    if (!m || !m->initialized || handle != m || !buf || buf->cpu_va == NULL)
        return;
    pthread_mutex_lock(&m->lock);
    for (i = 0u; i < XRING_VPU_AV1_MOCK_MAX_BUFS; i++) {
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

XRING_VPU_API int xring_vpu_av1_mock_vdec_init(struct xring_vpu_av1_mock_vdec *m)
{
    uint32_t s;

    if (!m)
        return -EINVAL;
    memset(m, 0, sizeof(*m));
    if (pthread_mutex_init(&m->lock, NULL) != 0)
        return -ENOMEM;
    m->initialized = true;
    m->hw_id = XRING_VPU_AV1_HW_ID;
    m->hw_build_id = XRING_VPU_HW_BUILD_ID_VC9000D;
    m->vcmd_hw_ver = XRING_VPU_VCMD_HW_VER_1_5_0;
    m->axife_off = XRING_VPU_VDEC_AXIFE_OFF;
    m->main_off = XRING_VPU_VDEC_MAIN_OFF;
    m->mock_synth_cfg[0] = 0x05003501u; /* simulated VC9000D swreg[50] synth_cfg */
    m->mock_synth_cfg[4] = 0x00001FDEu; /* simulated swreg[54] feature tag */
    m->next_iova = UINT64_C(0x0000000240000000);
    m->next_buf_fd = 2000;
    for (s = 0u; s < XRING_VPU_AV1_MOCK_MAX_SLOTS; s++)
        m->slot_owner_fd[s] = -1;
    return 0;
}

XRING_VPU_API void xring_vpu_av1_mock_vdec_destroy(struct xring_vpu_av1_mock_vdec *m)
{
    uint32_t i;

    if (!m || !m->initialized)
        return;
    pthread_mutex_lock(&m->lock);
    for (i = 0u; i < XRING_VPU_AV1_MOCK_MAX_BUFS; i++) {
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

XRING_VPU_API void xring_vpu_av1_mock_vdec_get_ops(struct xring_vpu_av1_mock_vdec *m,
                                                   struct xring_vpu_dev_ops *out_dev_ops,
                                                   xring_vpu_read_status_fn *out_status_fn,
                                                   void **out_status_ctx,
                                                   struct xring_vpu_dmabuf_ops *out_dmabuf_ops)
{
    if (out_dev_ops) {
        memset(out_dev_ops, 0, sizeof(*out_dev_ops));
        out_dev_ops->open_fn = av1_mock_open;
        out_dev_ops->close_fn = av1_mock_close;
        out_dev_ops->ioctl_fn = av1_mock_ioctl;
        out_dev_ops->read_regbuf_fn = av1_mock_read_regbuf;
        out_dev_ops->write_cmdbuf_fn = av1_mock_write_cmdbuf;
        out_dev_ops->user_ctx = m;
    }
    if (out_status_fn)
        *out_status_fn = av1_mock_read_status;
    if (out_status_ctx)
        *out_status_ctx = m;
    if (out_dmabuf_ops) {
        memset(out_dmabuf_ops, 0, sizeof(*out_dmabuf_ops));
        out_dmabuf_ops->open_ctx_fn = av1_mock_dma_open_ctx;
        out_dmabuf_ops->close_ctx_fn = av1_mock_dma_close_ctx;
        out_dmabuf_ops->alloc_and_map_fn = av1_mock_dma_alloc;
        out_dmabuf_ops->sync_fn = av1_mock_dma_sync;
        out_dmabuf_ops->unmap_and_free_fn = av1_mock_dma_free;
        out_dmabuf_ops->user_ctx = m;
    }
}

/* =========================================================================
 * End-to-end single-frame & multi-frame (8-slot DPB + CDF) AV1 decode
 * ========================================================================= */

struct av1_dpb_pic {
    bool     allocated;
    uint32_t ref_count;
    uint32_t width;
    uint32_t height;
    uint8_t  bit_depth;
    uint32_t pp0_ystride;
    uint32_t pp0_cstride;
    struct xring_vpu_dmabuf recon_y;
    struct xring_vpu_dmabuf recon_c;
    struct xring_vpu_dmabuf dmv;
    uint8_t *packed_pixels; /* cached packed NV12/P010LE for show_existing_frame */
    size_t   packed_bytes;
};

#define AV1_DPB_POOL_MAX 10u

struct av1_slot_build_ctx {
    const struct xring_vpu_av1_reg_image *regs;
    uint16_t axife_off;
    uint16_t main_off;
    bool     probe_hwstate;
};

static int build_av1_for_slot(void *build_ctx, uint16_t cmdbuf_id,
                              uint64_t status_slot_iova,
                              uint32_t *out_words, size_t max_words,
                              size_t *out_word_count)
{
    const struct av1_slot_build_ctx *bc = (const struct av1_slot_build_ctx *)build_ctx;

    (void)cmdbuf_id;
    return xring_vpu_av1_build_vcmd_ex(bc->regs, bc->axife_off, bc->main_off,
                                       status_slot_iova, bc->probe_hwstate,
                                       out_words, max_words, out_word_count);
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

static int validate_and_resolve_ops(const struct xring_vpu_av1_decode_opts *opts,
                                    struct xring_vpu_av1_mock_vdec **owned_mock,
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
            struct xring_vpu_av1_mock_vdec *m =
                (struct xring_vpu_av1_mock_vdec *)calloc(1u, sizeof(*m));
            if (!m)
                return -ENOMEM;
            if (xring_vpu_av1_mock_vdec_init(m) != 0) {
                free(m);
                return -ENOMEM;
            }
            m->allow_ab_swreg353_bit0_zero = opts->ab.ab_swreg353_bit0_zero;
            m->allow_ab_swreg3_bit6 = opts->ab.ab_swreg3_bit6;
            m->allow_ab_swreg3_bit6_zero = opts->ab.ab_swreg3_bit6_zero;
            m->allow_ab_swreg266_bit30 = opts->ab.ab_swreg266_bit30;
            m->allow_ab_swreg266_bit30_zero = opts->ab.ab_swreg266_bit30_zero;
            m->allow_ab_zero_single_tile_aux = opts->ab.ab_zero_single_tile_aux;
            m->allow_ab_tile_transpose_1x1 = opts->ab.ab_tile_transpose_1x1;
            m->allow_ab_swreg10_bit0_zero = opts->ab.ab_swreg10_bit0_zero;
            m->allow_ab_low_latency_tile_order = opts->ab.ab_low_latency_tile_order;
            m->allow_ab_swreg11_tilemag0 = opts->ab.ab_swreg11_tilemag0;
            xring_vpu_av1_mock_vdec_get_ops(m, dev_ops, status_fn, status_ctx, dma_ops);
            *owned_mock = m;
        }
        *out_mock_used = true;
        return 0;
    }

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
                            struct av1_dpb_pic *pic,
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

static int find_free_dpb_pic(struct av1_dpb_pic pool[AV1_DPB_POOL_MAX])
{
    int i;
    for (i = 0; i < (int)AV1_DPB_POOL_MAX; i++) {
        if (!pool[i].allocated)
            return i;
    }
    return -1;
}

static int append_output_bytes(uint8_t **accum, size_t *accum_len, size_t *accum_cap,
                               const uint8_t *src, size_t nbytes)
{
    size_t new_len = 0u;

    if (!add_size_checked(*accum_len, nbytes, &new_len) ||
        new_len > XRING_VPU_AV1_MAX_STREAM_OUT_BYTES)
        return -EOVERFLOW;
    if (new_len > *accum_cap) {
        size_t nc = (*accum_cap == 0u) ? new_len : *accum_cap;
        uint8_t *nb;
        while (nc < new_len) {
            if (!mul_size_checked(nc, 2u, &nc)) {
                nc = new_len;
                break;
            }
        }
        if (nc > XRING_VPU_AV1_MAX_STREAM_OUT_BYTES)
            nc = new_len;
        nb = (uint8_t *)realloc(*accum, nc);
        if (!nb)
            return -ENOMEM;
        *accum = nb;
        *accum_cap = nc;
    }
    memcpy(*accum + *accum_len, src, nbytes);
    *accum_len = new_len;
    return 0;
}

static int av1_decode_internal(const uint8_t *data, size_t data_len,
                               const struct xring_vpu_av1_decode_opts *opts,
                               bool single_frame_mode,
                               uint8_t **out_pixels, size_t *out_bytes,
                               struct xring_vpu_av1_decode_result *out_res)
{
    struct xring_vpu_av1_decode_opts def_opts;
    struct xring_vpu_av1_decode_result *res = NULL;
    struct xring_vpu_av1_parser_state *pst = NULL;
    struct xring_vpu_av1_frame *tu_frames = NULL;
    struct xring_vpu_av1_reg_image *rimg = NULL;
    struct xring_vpu_av1_mock_vdec *owned_mock = NULL;
    struct xring_vpu_dev_ops dev_ops;
    struct xring_vpu_dmabuf_ops dma_ops;
    void *dma_handle = NULL;
    xring_vpu_read_status_fn status_fn = NULL;
    void *status_ctx = NULL;
    struct xring_vpu_session sess;
    bool sess_init = false, sess_open = false;
    const char *vdec_path, *memmap_path, *heap_path;
    struct xring_vpu_dmabuf b_strm, b_pin, b_pout, b_tile, b_gm, b_fg, b_sync;
    struct xring_vpu_dmabuf b_fc, b_fpool, b_lan, b_py, b_pc;
    struct xring_vpu_dmabuf b_pp_reord, b_pp_scol, b_pp_sout;
    struct av1_dpb_pic pool[AV1_DPB_POOL_MAX];
    int dpb_map[XRING_VPU_AV1_DPB_SLOTS];
    uint8_t *accum = NULL;
    size_t accum_len = 0u, accum_cap = 0u;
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
    if (data_len > XRING_VPU_AV1_MAX_STREAM_BYTES)
        return -EFBIG;

    if (!opts) {
        memset(&def_opts, 0, sizeof(def_opts));
        opts = &def_opts;
    }
    if (!av1_ab_opts_valid(&opts->ab))
        return -EINVAL;

    memset(&sess, 0, sizeof(sess));
    memset(&b_strm, 0, sizeof(b_strm));
    memset(&b_pin, 0, sizeof(b_pin));
    memset(&b_pout, 0, sizeof(b_pout));
    memset(&b_tile, 0, sizeof(b_tile));
    memset(&b_gm, 0, sizeof(b_gm));
    memset(&b_fg, 0, sizeof(b_fg));
    memset(&b_sync, 0, sizeof(b_sync));
    memset(&b_fc, 0, sizeof(b_fc));
    memset(&b_fpool, 0, sizeof(b_fpool));
    memset(&b_lan, 0, sizeof(b_lan));
    memset(&b_py, 0, sizeof(b_py));
    memset(&b_pc, 0, sizeof(b_pc));
    memset(&b_pp_reord, 0, sizeof(b_pp_reord));
    memset(&b_pp_scol, 0, sizeof(b_pp_scol));
    memset(&b_pp_sout, 0, sizeof(b_pp_sout));
    memset(pool, 0, sizeof(pool));
    for (i = 0u; i < XRING_VPU_AV1_DPB_SLOTS; i++)
        dpb_map[i] = -1;

    res = (struct xring_vpu_av1_decode_result *)calloc(1u, sizeof(*res));
    pst = (struct xring_vpu_av1_parser_state *)calloc(1u, sizeof(*pst));
    tu_frames = (struct xring_vpu_av1_frame *)calloc(XRING_VPU_AV1_MAX_TU_FRAMES, sizeof(*tu_frames));
    rimg = (struct xring_vpu_av1_reg_image *)calloc(1u, sizeof(*rimg));
    if (!res || !pst || !tu_frames || !rimg) {
        rc = -ENOMEM;
        goto cleanup_mem;
    }
    xring_vpu_av1_parser_state_init(pst);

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
    if (!single_frame_mode && opts->max_frames > XRING_VPU_AV1_MAX_STREAM_FRAMES) {
        rc = -EINVAL;
        goto cleanup_mem;
    }
    max_frames = single_frame_mode
                     ? 1u
                     : ((opts->max_frames > 0u) ? opts->max_frames : XRING_VPU_AV1_MAX_STREAM_FRAMES);

    is_ivf = looks_like_ivf(data, data_len);
    if (is_ivf) {
        res->container = XRING_VPU_AV1_CONTAINER_IVF;
        rc = xring_vpu_av1_parse_ivf_header(data, data_len, &res->ivf);
        if (rc != 0)
            goto cleanup_mem;
        cursor = res->ivf.header_len;
    } else {
        res->container = XRING_VPU_AV1_CONTAINER_RAW;
        cursor = 0u;
    }

    /* Pre-flight validate first TU before touching device so bad files fail cleanly. */
    {
        struct xring_vpu_av1_parser_state *probe_st =
            (struct xring_vpu_av1_parser_state *)calloc(1u, sizeof(*probe_st));
        size_t probe_cur = cursor;
        size_t pkt_off = 0u, pkt_sz = 0u, tu_n = 0u;
        struct xring_vpu_av1_buf_layout probe_lay;
        int prc;

        if (!probe_st) {
            rc = -ENOMEM;
            goto cleanup_mem;
        }
        xring_vpu_av1_parser_state_init(probe_st);

        if (is_ivf) {
            struct xring_vpu_av1_ivf_frame_span sp;
            prc = xring_vpu_av1_next_ivf_frame(data, data_len, &probe_cur, &sp);
            if (prc <= 0) {
                rc = (prc == 0) ? -EBADMSG : prc;
                free(probe_st);
                goto cleanup_mem;
            }
            if (single_frame_mode && opts->strict_single_frame && probe_cur < data_len) {
                rc = -ENOTSUP;
                free(probe_st);
                goto cleanup_mem;
            }
            pkt_off = sp.offset;
            pkt_sz = sp.size;
        } else {
            prc = next_raw_tu_span(data, data_len, &probe_cur, &pkt_off, &pkt_sz);
            if (prc <= 0) {
                rc = (prc == 0) ? -EBADMSG : prc;
                free(probe_st);
                goto cleanup_mem;
            }
            if (single_frame_mode && opts->strict_single_frame && probe_cur < data_len) {
                rc = -ENOTSUP;
                free(probe_st);
                goto cleanup_mem;
            }
        }

        rc = xring_vpu_av1_parse_temporal_unit(data + pkt_off, pkt_sz, probe_st,
                                               tu_frames, XRING_VPU_AV1_MAX_TU_FRAMES, &tu_n);
        free(probe_st);
        if (rc != 0)
            goto cleanup_mem;
        if (single_frame_mode && tu_n != 1u) {
            rc = -ENOTSUP;
            goto cleanup_mem;
        }
        if (tu_frames[0].show_existing_frame != 0u || tu_frames[0].frame_is_intra == 0u) {
            rc = single_frame_mode ? -ENOTSUP : -EBADMSG;
            goto cleanup_mem;
        }
        if (single_frame_mode && tu_frames[0].show_frame == 0u) {
            rc = -ENOTSUP;
            goto cleanup_mem;
        }
        if (tu_frames[0].fgs.apply_grain != 0u && !opts->ab.ab_allow_film_grain_passthrough) {
            rc = -ENOTSUP;
            goto cleanup_mem;
        }
        rc = xring_vpu_av1_calc_buf_layout(&tu_frames[0], opts->out_fmt,
                                           opts->pp0_stride_align, &probe_lay);
        if (rc != 0)
            goto cleanup_mem;
        res->out_width = probe_lay.display_width;
        res->out_height = probe_lay.display_height;
        res->last_frame = tu_frames[0];
    }

    /* Open VDEC session & verify healthy hw_build_id (0x1fde). */
    rc = xring_vpu_session_init(&sess, &dev_ops,
                                opts->owner_tag ? opts->owner_tag : UINT64_C(0x4156313044454330));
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

    /* Allocate fixed-size shared AV1 auxiliary buffers once per stream. */
    rc = dma_alloc_tracked(&dma_ops, dma_handle, 16384u, &b_pin, &res->dmabufs_allocated);
    if (rc == 0)
        rc = dma_alloc_tracked(&dma_ops, dma_handle, 16384u, &b_pout, &res->dmabufs_allocated);
    if (rc == 0)
        rc = dma_alloc_tracked(&dma_ops, dma_handle, 4096u, &b_tile, &res->dmabufs_allocated);
    if (rc == 0)
        rc = dma_alloc_tracked(&dma_ops, dma_handle, 4096u, &b_gm, &res->dmabufs_allocated);
    if (rc == 0)
        rc = dma_alloc_tracked(&dma_ops, dma_handle, XRING_VPU_AV1_MULTICORE_SYNC_BYTES,
                               &b_sync, &res->dmabufs_allocated);
    if (rc == 0)
        rc = dma_alloc_tracked(&dma_ops, dma_handle, 4096u, &b_lan, &res->dmabufs_allocated);
    if (rc == 0)
        rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_lan, b_lan.size);
    if (rc != 0)
        goto cleanup_all;

    for (;;) {
        size_t pkt_off = 0u, pkt_sz = 0u, tu_n = 0u, fi;

        if (res->frames_output >= max_frames)
            break;

        if (is_ivf) {
            struct xring_vpu_av1_ivf_frame_span sp;
            int nrc = xring_vpu_av1_next_ivf_frame(data, data_len, &cursor, &sp);
            if (nrc == 0)
                break;
            if (nrc < 0) {
                rc = nrc;
                goto cleanup_all;
            }
            pkt_off = sp.offset;
            pkt_sz = sp.size;
        } else {
            int nrc = next_raw_tu_span(data, data_len, &cursor, &pkt_off, &pkt_sz);
            if (nrc == 0)
                break;
            if (nrc < 0) {
                rc = nrc;
                goto cleanup_all;
            }
        }
        res->packets_read++;

        rc = xring_vpu_av1_parse_temporal_unit(data + pkt_off, pkt_sz, pst,
                                               tu_frames, XRING_VPU_AV1_MAX_TU_FRAMES, &tu_n);
        if (rc != 0)
            goto cleanup_all;
        res->seq = pst->seq;

        for (fi = 0u; fi < tu_n; fi++) {
            struct xring_vpu_av1_frame *fr = &tu_frames[fi];
            struct xring_vpu_av1_buf_layout lay;
            struct xring_vpu_av1_hw_bufs hbufs;
            size_t need_strm = 0u;
            int cur_idx;
            struct av1_dpb_pic *cur_pic;
            uint8_t *frame_px = NULL;
            uint8_t out_prob_copy[XRING_VPU_AV1_PROBTABLE_BYTES];
            bool has_out_prob = false;
            bool filt_aux_active;
            bool tile_transpose = av1_effective_tile_transpose(fr, &opts->ab);

            if (res->frames_output >= max_frames)
                break;

            /* show_existing_frame: output cached DPB pixels without submitting HW job. */
            if (fr->show_existing_frame != 0u) {
                int slot_pic = dpb_map[fr->frame_to_show_map_idx & 7u];
                struct av1_dpb_pic *sp;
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
                } else if (sp->width != first_w || sp->height != first_h ||
                           (first_bd != 0u && sp->bit_depth != first_bd)) {
                    rc = -ENOTSUP;
                    goto cleanup_all;
                }
                rc = append_output_bytes(&accum, &accum_len, &accum_cap,
                                         sp->packed_pixels, sp->packed_bytes);
                if (rc != 0)
                    goto cleanup_all;
                rc = xring_vpu_av1_state_commit(pst, fr, NULL, 0u);
                if (rc != 0)
                    goto cleanup_all;
                if (pst->slots[fr->frame_to_show_map_idx & 7u].valid &&
                    pst->slots[fr->frame_to_show_map_idx & 7u].frame_type == XRING_VPU_AV1_KEY_FRAME) {
                    /* Refresh all 8 hardware DPB pointers to match spec KEY show_existing. */
                    for (i = 0u; i < XRING_VPU_AV1_DPB_SLOTS; i++) {
                        int old_p = dpb_map[i];
                        if (old_p != slot_pic) {
                            dpb_map[i] = slot_pic;
                            pool[slot_pic].ref_count++;
                            if (old_p >= 0 && pool[old_p].allocated && pool[old_p].ref_count > 0u) {
                                pool[old_p].ref_count--;
                                if (pool[old_p].ref_count == 0u)
                                    release_dpb_pic(&dma_ops, dma_handle, &pool[old_p], &res->dmabufs_freed);
                            }
                        }
                    }
                }
                res->show_existing_frames++;
                res->frames_output++;
                if (res->frames_recorded < XRING_VPU_AV1_RESULT_MAX_FRAMES) {
                    struct xring_vpu_av1_frame_summary *sm = &res->frames[res->frames_recorded++];
                    memset(sm, 0, sizeof(*sm));
                    sm->frame_index = res->frames_decoded + res->show_existing_frames - 1u;
                    sm->seq_profile = fr->seq_profile;
                    sm->bit_depth = sp->bit_depth;
                    sm->show_existing_frame = 1u;
                    sm->show_frame = 1u;
                    sm->width = sp->width;
                    sm->height = sp->height;
                }
                continue;
            }

            if (fi > 0u) {
                /* Multi-frame TU: refresh CDFs from live hardware OUT_PROBTABLE committed
                 * by earlier frames in the same TU. */
                rc = prepare_frame_cdfs(pst, fr);
                if (rc != 0)
                    goto cleanup_all;
            }
            if (single_frame_mode && (fr->frame_is_intra == 0u || fr->show_frame == 0u)) {
                rc = -ENOTSUP;
                goto cleanup_all;
            }
            if (fr->fgs.apply_grain != 0u && !opts->ab.ab_allow_film_grain_passthrough) {
                rc = -ENOTSUP;
                goto cleanup_all;
            }
            if (first_bd == 0u) {
                first_bd = fr->bit_depth;
            } else if (fr->bit_depth != first_bd) {
                rc = -ENOTSUP;
                goto cleanup_all;
            }

            rc = xring_vpu_av1_calc_buf_layout(fr, opts->out_fmt, opts->pp0_stride_align, &lay);
            if (rc != 0)
                goto cleanup_all;
            if (fr->show_frame != 0u) {
                if (first_w == 0u) {
                    first_w = fr->upscaled_width;
                    first_h = fr->frame_height;
                    shown_ystride = lay.pp0_ystride;
                    shown_cstride = lay.pp0_cstride;
                    shown_frame_bytes = lay.pp0_packed_bytes;
                } else if (!single_frame_mode &&
                           (fr->upscaled_width != first_w || fr->frame_height != first_h)) {
                    rc = -ENOTSUP;
                    goto cleanup_all;
                }
            }

            /* Grow dynamic per-stream DMA-BUFs on demand. */
            if (!add_size_checked(pkt_sz, XRING_VPU_AV1_STREAM_TAIL_GUARD, &need_strm) ||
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
            filt_aux_active = (fr->tile_cols > 1u || !opts->ab.ab_zero_single_tile_aux);
            if (filt_aux_active) {
                if (b_fc.size < lay.filter_ctrl_alloc_bytes) {
                    dma_free_tracked(&dma_ops, dma_handle, &b_fc, &res->dmabufs_freed);
                    rc = dma_alloc_tracked(&dma_ops, dma_handle, lay.filter_ctrl_alloc_bytes,
                                           &b_fc, &res->dmabufs_allocated);
                    if (rc != 0)
                        goto cleanup_all;
                    rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_fc, b_fc.size);
                    if (rc != 0)
                        goto cleanup_all;
                }
                if (b_fpool.size < lay.filter_pool_alloc_bytes) {
                    dma_free_tracked(&dma_ops, dma_handle, &b_fpool, &res->dmabufs_freed);
                    rc = dma_alloc_tracked(&dma_ops, dma_handle, lay.filter_pool_alloc_bytes,
                                           &b_fpool, &res->dmabufs_allocated);
                    if (rc != 0)
                        goto cleanup_all;
                    rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_fpool, b_fpool.size);
                    if (rc != 0)
                        goto cleanup_all;
                }
            }
            if (fr->tile_cols > 1u) {
                if (b_pp_reord.size < lay.pp_tile_reorder_alloc_bytes) {
                    dma_free_tracked(&dma_ops, dma_handle, &b_pp_reord, &res->dmabufs_freed);
                    rc = dma_alloc_tracked(&dma_ops, dma_handle, lay.pp_tile_reorder_alloc_bytes,
                                           &b_pp_reord, &res->dmabufs_allocated);
                    if (rc != 0)
                        goto cleanup_all;
                    rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_pp_reord, b_pp_reord.size);
                    if (rc != 0)
                        goto cleanup_all;
                }
                if (b_pp_scol.size < lay.pp0_scale_colbuf_alloc_bytes) {
                    dma_free_tracked(&dma_ops, dma_handle, &b_pp_scol, &res->dmabufs_freed);
                    rc = dma_alloc_tracked(&dma_ops, dma_handle, lay.pp0_scale_colbuf_alloc_bytes,
                                           &b_pp_scol, &res->dmabufs_allocated);
                    if (rc != 0)
                        goto cleanup_all;
                    rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_pp_scol, b_pp_scol.size);
                    if (rc != 0)
                        goto cleanup_all;
                }
                if (b_pp_sout.size < lay.pp0_scale_out_colbuf_alloc_bytes) {
                    dma_free_tracked(&dma_ops, dma_handle, &b_pp_sout, &res->dmabufs_freed);
                    rc = dma_alloc_tracked(&dma_ops, dma_handle, lay.pp0_scale_out_colbuf_alloc_bytes,
                                           &b_pp_sout, &res->dmabufs_allocated);
                    if (rc != 0)
                        goto cleanup_all;
                    rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_pp_sout, b_pp_sout.size);
                    if (rc != 0)
                        goto cleanup_all;
                }
            }
            if (fr->fgs.apply_grain != 0u && b_fg.size < 16384u) {
                dma_free_tracked(&dma_ops, dma_handle, &b_fg, &res->dmabufs_freed);
                rc = dma_alloc_tracked(&dma_ops, dma_handle, 16384u, &b_fg,
                                       &res->dmabufs_allocated);
                if (rc != 0)
                    goto cleanup_all;
                rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_fg, b_fg.size);
                if (rc != 0)
                    goto cleanup_all;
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

            /* Allocate current frame DPB entry (recon_y, recon_c, dmv). */
            cur_idx = find_free_dpb_pic(pool);
            if (cur_idx < 0) {
                rc = -ENOMEM;
                goto cleanup_all;
            }
            cur_pic = &pool[cur_idx];
            memset(cur_pic, 0, sizeof(*cur_pic));
            cur_pic->allocated = true;
            cur_pic->width = fr->upscaled_width;
            cur_pic->height = fr->frame_height;
            cur_pic->bit_depth = fr->bit_depth;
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

            /* Zero recon_y/recon_c, full DMV buffer (incl. 128 B head), OUT_PROBTABLE, MC_SYNC, PP0
             * with full DMA_BUF_IOCTL_SYNC pairing to eliminate non-coherent cache stale residue. */
            rc = dma_sync_write_zero(&dma_ops, dma_handle, &cur_pic->recon_y, cur_pic->recon_y.size);
            if (rc == 0)
                rc = dma_sync_write_zero(&dma_ops, dma_handle, &cur_pic->recon_c, cur_pic->recon_c.size);
            if (rc == 0)
                rc = dma_sync_write_zero(&dma_ops, dma_handle, &cur_pic->dmv, cur_pic->dmv.size);
            if (rc == 0)
                rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_pout, b_pout.size);
            if (rc == 0)
                rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_sync, b_sync.size);
            if (rc == 0)
                rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_py, b_py.size);
            if (rc == 0)
                rc = dma_sync_write_zero(&dma_ops, dma_handle, &b_pc, b_pc.size);
            if (rc != 0) {
                release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                goto cleanup_all;
            }

            /* Stage full TU packet + 64B zero guard in stream DMA-BUF. */
            rc = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_strm,
                                 XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_WRITE);
            if (rc == 0) {
                uint8_t *sva = (uint8_t *)b_strm.cpu_va;
                memcpy(sva, data + pkt_off, pkt_sz);
                memset(sva + pkt_sz, 0, b_strm.size - pkt_sz);
                rc = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_strm,
                                     XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
            }
            if (rc != 0) {
                release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                goto cleanup_all;
            }

            /* Stage 12,256 B IN_PROBTABLE (already carries NDVC overlay on intra frames). */
            rc = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_pin,
                                 XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_WRITE);
            if (rc == 0) {
                uint8_t *pva = (uint8_t *)b_pin.cpu_va;
                memcpy(pva, fr->prob_tbl, XRING_VPU_AV1_PROBTABLE_BYTES);
                memset(pva + XRING_VPU_AV1_PROBTABLE_BYTES, 0,
                       b_pin.size - XRING_VPU_AV1_PROBTABLE_BYTES);
                rc = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_pin,
                                     XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
            }
            if (rc != 0) {
                release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                goto cleanup_all;
            }

            /* Stage 2,048 B IN_AV1TILEINFO (16 B/tile, col-major if tile_transpose). */
            rc = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_tile,
                                 XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_WRITE);
            if (rc == 0) {
                uint8_t *tva = (uint8_t *)b_tile.cpu_va;
                size_t rem_bytes = pkt_sz - fr->tile_group_base_off;
                int src2;
                memset(tva, 0, b_tile.size);
                rc = xring_vpu_av1_fill_tile_info(fr, tile_transpose, rem_bytes, tva, b_tile.size);
                if (rc == 0) {
                    res->tile_info_head[0] = read_le32(tva + 0u);
                    res->tile_info_head[1] = read_le32(tva + 4u);
                    res->tile_info_head[2] = read_le32(tva + 8u);
                    res->tile_info_head[3] = read_le32(tva + 12u);
                }
                src2 = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_tile,
                                       XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
                if (rc == 0)
                    rc = src2;
            }
            if (rc != 0) {
                release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                goto cleanup_all;
            }

            /* Stage 224 B IN_AV1GLOBAL_MODEL. */
            rc = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_gm,
                                 XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_WRITE);
            if (rc == 0) {
                uint8_t *gva = (uint8_t *)b_gm.cpu_va;
                int src2;
                memset(gva, 0, b_gm.size);
                rc = xring_vpu_av1_fill_global_model(fr, gva, b_gm.size);
                src2 = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_gm,
                                       XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
                if (rc == 0)
                    rc = src2;
            }
            if (rc != 0) {
                release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                goto cleanup_all;
            }

            /* Populate hw_bufs (including 7 inter refs + prev_seg if active). */
            memset(&hbufs, 0, sizeof(hbufs));
            hbufs.out_fmt = opts->out_fmt;
            hbufs.ab = opts->ab;
            hbufs.stream_buf_iova = b_strm.iova;
            hbufs.stream_buf_size = b_strm.size;
            hbufs.stream_data_len = pkt_sz;
            hbufs.recon_y_iova = cur_pic->recon_y.iova;
            hbufs.recon_y_bytes = cur_pic->recon_y.size;
            hbufs.recon_c_iova = cur_pic->recon_c.iova;
            hbufs.recon_c_bytes = cur_pic->recon_c.size;
            hbufs.dmv_base_iova = cur_pic->dmv.iova;
            hbufs.dmv_bytes = cur_pic->dmv.size;
            hbufs.prob_in_iova = b_pin.iova;
            hbufs.prob_in_bytes = b_pin.size;
            hbufs.prob_out_iova = b_pout.iova;
            hbufs.prob_out_bytes = b_pout.size;
            hbufs.tile_info_iova = b_tile.iova;
            hbufs.tile_info_bytes = b_tile.size;
            hbufs.global_model_iova = b_gm.iova;
            hbufs.global_model_bytes = b_gm.size;
            if (fr->fgs.apply_grain != 0u) {
                hbufs.film_grain_iova = b_fg.iova;
                hbufs.film_grain_bytes = b_fg.size;
            }
            hbufs.multicore_sync_iova = b_sync.iova;
            hbufs.multicore_sync_bytes = b_sync.size;
            if (filt_aux_active) {
                hbufs.filter_ctrl_iova = b_fc.iova;
                hbufs.filter_ctrl_bytes = b_fc.size;
                hbufs.filter_pool_iova = b_fpool.iova;
                hbufs.filter_pool_bytes = b_fpool.size;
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

            if (fr->frame_is_intra == 0u) {
                for (i = 0u; i < XRING_VPU_AV1_REFS_PER_FRAME; i++) {
                    uint8_t slot = fr->ref_frame_idx[i] & 7u;
                    int r_idx = dpb_map[slot];
                    if (r_idx < 0 || !pool[r_idx].allocated) {
                        release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                        rc = -EBADMSG;
                        goto cleanup_all;
                    }
                    hbufs.refs[i].valid = true;
                    hbufs.refs[i].width = pool[r_idx].width;
                    hbufs.refs[i].height = pool[r_idx].height;
                    hbufs.refs[i].bit_depth = pool[r_idx].bit_depth;
                    hbufs.refs[i].y_iova = pool[r_idx].recon_y.iova;
                    hbufs.refs[i].y_bytes = pool[r_idx].recon_y.size;
                    hbufs.refs[i].c_iova = pool[r_idx].recon_c.iova;
                    hbufs.refs[i].c_bytes = pool[r_idx].recon_c.size;
                    hbufs.refs[i].dmv_base_iova = pool[r_idx].dmv.iova;
                    hbufs.refs[i].dmv_bytes = pool[r_idx].dmv.size;
                }
                if (fr->primary_ref_frame < XRING_VPU_AV1_REFS_PER_FRAME &&
                    fr->error_resilient_mode == 0u && fr->prev_dim_mismatch == 0u &&
                    fr->seg.enabled != 0u) {
                    uint8_t pslot = fr->ref_frame_idx[fr->primary_ref_frame] & 7u;
                    int p_idx = dpb_map[pslot];
                    if (p_idx >= 0 && pool[p_idx].allocated &&
                        pool[p_idx].width == fr->upscaled_width &&
                        pool[p_idx].height == fr->frame_height) {
                        hbufs.prev_seg_dmv_base_iova = pool[p_idx].dmv.iova;
                        hbufs.prev_seg_dmv_bytes = pool[p_idx].dmv.size;
                    }
                }
            }

            rc = xring_vpu_av1_build_frame_regs(fr, &hbufs, rimg);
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

            /* Submit VCMD v1.5.0 job to VC9000D (or Mock VDEC). */
            {
                struct av1_slot_build_ctx bc;
                uint32_t st_buf[XRING_VPU_AV1_STATUS_PROBE_WORDS];
                uint32_t st_inner = (uint32_t)sess.cfg_param.submodule_main_addr / 2u;
                bool can_vcmd_probe =
                    opts->probe_hwstate &&
                    sess.mem_param.cmdbuf_unit_size >= XRING_VPU_AV1_VCMD_PROBE_WORDS * 4u &&
                    st_inner + XRING_VPU_AV1_STATUS_PROBE_WORDS * 4u <=
                        sess.mem_param.status_cmdbuf_unit_size;
                size_t st_cnt = can_vcmd_probe
                                    ? (size_t)XRING_VPU_AV1_STATUS_PROBE_WORDS
                                    : (size_t)XRING_VPU_VDEC_STATUS_WORDS;

                bc.regs = rimg;
                bc.axife_off = sess.cfg_param.submodule_axife_addr;
                bc.main_off = sess.cfg_param.submodule_main_addr;
                bc.probe_hwstate = can_vcmd_probe;

                memset(st_buf, 0, sizeof(st_buf));
                memset(res->status_words, 0, sizeof(res->status_words));
                memset(&res->hwstate_probe, 0, sizeof(res->hwstate_probe));
                res->hwstate_probe.requested = opts->probe_hwstate;

                rc = xring_vpu_session_submit_slot_and_wait(
                    &sess, build_av1_for_slot, &bc,
                    status_fn, status_ctx,
                    st_inner, st_buf, st_cnt,
                    opts->priority, opts->frequency_hz,
                    &res->cmdbuf_id, &res->vcmd_word_count, &res->exe_status);
                memcpy(res->status_words, st_buf, sizeof(res->status_words));
                if (opts->probe_hwstate) {
                    /*
                     * Kernel hantro_vcmd.c never zeroes obj->status_va between jobs.
                     * Accept post-STALL probe RREG words ONLY when VCMD finished cleanly
                     * (rc == 0 && exe_status == XRING_VCMD_EXE_OK); VC9000D hardware
                     * timeout (swreg[1]=0x00040100) still completes STALL->RREG->END with
                     * exe_status==OK (failing below at swreg[1] check), whereas VCMD
                     * BUSERR/ABORTED/CMDERR must degrade safely rather than misreporting
                     * stale prior-job DMA words.
                     */
                    if (can_vcmd_probe && rc == 0 && res->exe_status == XRING_VCMD_EXE_OK) {
                        if (bc.axife_off != XRING_VPU_SUBMOD_NONE) {
                            memcpy(res->hwstate_probe.axife, &st_buf[8u],
                                   sizeof(res->hwstate_probe.axife));
                            res->hwstate_probe.readable_mask |= XRING_VPU_AV1_PROBE_HAS_AXIFE;
                        } else {
                            res->hwstate_probe.degraded = true;
                        }
                        memcpy(res->hwstate_probe.swreg_0_15, &st_buf[44u],
                               sizeof(res->hwstate_probe.swreg_0_15));
                        memcpy(res->hwstate_probe.swreg_50_57, &st_buf[60u],
                               sizeof(res->hwstate_probe.swreg_50_57));
                        memcpy(res->hwstate_probe.swreg_166_183, &st_buf[68u],
                               sizeof(res->hwstate_probe.swreg_166_183));
                        res->hwstate_probe.swreg_309 = st_buf[86u];
                        res->hwstate_probe.readable_mask |= XRING_VPU_AV1_PROBE_HAS_SW0_15 |
                                                            XRING_VPU_AV1_PROBE_HAS_SW50_57 |
                                                            XRING_VPU_AV1_PROBE_HAS_SW166_183 |
                                                            XRING_VPU_AV1_PROBE_HAS_SW309;
                        res->hwstate_probe.valid = true;
                    } else {
                        /* Safe degradation when kernel/hardware restricts extended status readback
                         * or VCMD aborted/bus-erred before post-STALL probe RREGs executed. */
                        res->hwstate_probe.degraded = true;
                        if (rc == 0 && res->exe_status == XRING_VCMD_EXE_OK) {
                            res->hwstate_probe.swreg_0_15[0] =
                                res->status_words[0] ? res->status_words[0] : res->health.vcd_hw_id;
                            res->hwstate_probe.swreg_0_15[1] = res->status_words[1];
                            res->hwstate_probe.swreg_166_183[2] = res->status_words[4];
                            res->hwstate_probe.swreg_166_183[3] = res->status_words[5];
                        } else {
                            res->hwstate_probe.swreg_0_15[0] = res->health.vcd_hw_id;
                        }
                        res->hwstate_probe.swreg_309 = res->health.hw_build_id;
                        if (res->health.hw_build_id != 0u) {
                            res->hwstate_probe.readable_mask |= XRING_VPU_AV1_PROBE_HAS_SW309;
                            res->hwstate_probe.valid = true;
                        }
                    }
                }
                {
                    struct xring_vpu_av1_mock_vdec *am = owned_mock;
                    if (!am && opts->dev_ops && opts->dev_ops->open_fn == av1_mock_open)
                        am = (struct xring_vpu_av1_mock_vdec *)opts->dev_ops->user_ctx;
                    if (am) {
                        pthread_mutex_lock(&am->lock);
                        res->mock_audit_passed = am->last_audit_passed;
                        res->mock_verified_regs = am->last_verified_regs;
                        memcpy(res->mock_audit_msg, am->last_audit_msg,
                               sizeof(res->mock_audit_msg));
                        pthread_mutex_unlock(&am->lock);
                    }
                }
                if (rc != 0) {
                    release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                    goto cleanup_all;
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
            }

            /* Read back OUT_PROBTABLE for hardware CDF persistence (with strict sync pairing). */
            if (fr->disable_frame_end_update_cdf == 0u && fr->refresh_frame_flags != 0u) {
                rc = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_pout,
                                     XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_READ);
                if (rc == 0) {
                    int src2;
                    memcpy(out_prob_copy, b_pout.cpu_va, XRING_VPU_AV1_PROBTABLE_BYTES);
                    has_out_prob = true;
                    src2 = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_pout,
                                           XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_READ);
                    if (src2 != 0)
                        rc = src2;
                }
                if (rc != 0) {
                    release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                    goto cleanup_all;
                }
            }

            /* Read back PP0 NV12 / P010LE pixels whenever frame is shown OR stored in DPB
             * (for potential later show_existing_frame). */
            if (fr->show_frame != 0u || fr->refresh_frame_flags != 0u) {
                bool y_started = false, c_started = false;
                size_t bpp = (lay.out_fmt == XRING_VPU_AV1_OUT_P010) ? 2u : 1u;

                frame_px = (uint8_t *)malloc(lay.pp0_packed_bytes);
                if (!frame_px) {
                    release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                    rc = -ENOMEM;
                    goto cleanup_all;
                }
                rc = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_py,
                                     XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_READ);
                if (rc == 0) {
                    y_started = true;
                    rc = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_pc,
                                         XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_READ);
                }
                if (rc == 0) {
                    c_started = true;
                    copy_pp0_to_packed((const uint8_t *)b_py.cpu_va, lay.pp0_ystride,
                                       (const uint8_t *)b_pc.cpu_va, lay.pp0_cstride,
                                       lay.display_width, lay.display_height, bpp, frame_px);
                }
                if (c_started) {
                    int s2 = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_pc,
                                             XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_READ);
                    if (rc == 0)
                        rc = s2;
                }
                if (y_started) {
                    int s1 = dma_ops.sync_fn(dma_ops.user_ctx, dma_handle, &b_py,
                                             XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_READ);
                    if (rc == 0)
                        rc = s1;
                }
                if (rc != 0) {
                    free(frame_px);
                    release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                    goto cleanup_all;
                }
                if (lay.out_fmt == XRING_VPU_AV1_OUT_P010 && fr->show_frame != 0u) {
                    size_t off;
                    for (off = 0u; off + 1u < lay.pp0_packed_bytes; off += 2u) {
                        uint16_t v16 = (uint16_t)frame_px[off] | ((uint16_t)frame_px[off + 1u] << 8);
                        if ((v16 & 0x3Fu) != 0u)
                            res->p010_low6_nonzero++;
                    }
                }
            }

            if (fr->show_frame != 0u) {
                rc = append_output_bytes(&accum, &accum_len, &accum_cap,
                                         frame_px, lay.pp0_packed_bytes);
                if (rc != 0) {
                    free(frame_px);
                    release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                    goto cleanup_all;
                }
                res->frames_output++;
            }

            /* Commit parser state (DPB metadata + OUT_PROBTABLE CDF writeback). */
            rc = xring_vpu_av1_state_commit(pst, fr,
                                            has_out_prob ? out_prob_copy : NULL,
                                            has_out_prob ? sizeof(out_prob_copy) : 0u);
            if (rc != 0) {
                free(frame_px);
                release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
                goto cleanup_all;
            }
            if (has_out_prob)
                res->cdf_updates_committed++;

            /* Update hardware 8-slot DPB ref counts & cache packed pixels if stored. */
            if (fr->refresh_frame_flags != 0u) {
                cur_pic->packed_pixels = frame_px;
                cur_pic->packed_bytes = lay.pp0_packed_bytes;
                frame_px = NULL;
                for (i = 0u; i < XRING_VPU_AV1_DPB_SLOTS; i++) {
                    if ((fr->refresh_frame_flags & (1u << i)) != 0u) {
                        int old_p = dpb_map[i];
                        dpb_map[i] = cur_idx;
                        cur_pic->ref_count++;
                        if (old_p >= 0 && old_p != cur_idx &&
                            pool[old_p].allocated && pool[old_p].ref_count > 0u) {
                            pool[old_p].ref_count--;
                            if (pool[old_p].ref_count == 0u)
                                release_dpb_pic(&dma_ops, dma_handle, &pool[old_p], &res->dmabufs_freed);
                        }
                    }
                }
            } else {
                free(frame_px);
                frame_px = NULL;
                release_dpb_pic(&dma_ops, dma_handle, cur_pic, &res->dmabufs_freed);
            }

            /* Record counters and per-frame summary. */
            res->frames_decoded++;
            if (fr->frame_type == XRING_VPU_AV1_KEY_FRAME)
                res->keyframes++;
            else if (fr->frame_type == XRING_VPU_AV1_INTRA_ONLY_FRAME)
                res->intra_only_frames++;
            else if (fr->frame_type == XRING_VPU_AV1_SWITCH_FRAME)
                res->switch_frames++;
            else
                res->inter_frames++;

            if (res->frames_recorded < XRING_VPU_AV1_RESULT_MAX_FRAMES) {
                struct xring_vpu_av1_frame_summary *sm = &res->frames[res->frames_recorded++];
                memset(sm, 0, sizeof(*sm));
                sm->frame_index = res->frames_decoded + res->show_existing_frames - 1u;
                sm->seq_profile = fr->seq_profile;
                sm->bit_depth = fr->bit_depth;
                sm->frame_type = fr->frame_type;
                sm->show_frame = fr->show_frame;
                sm->allow_intrabc = fr->allow_intrabc;
                sm->q_ctx = fr->q_ctx;
                sm->base_q_idx = fr->quant.base_q_idx;
                sm->lf_level0 = fr->lf.level[0];
                sm->cdef_active = fr->cdef.active_nonzero;
                sm->lr_uses_lr = fr->lr.uses_lr;
                sm->seg_enabled = fr->seg.enabled;
                sm->use_superres = fr->use_superres;
                sm->apply_grain = fr->fgs.apply_grain;
                sm->refresh_frame_flags = fr->refresh_frame_flags;
                sm->primary_ref_frame = fr->primary_ref_frame;
                sm->order_hint = fr->order_hint;
                sm->width = fr->upscaled_width;
                sm->height = fr->frame_height;
                sm->tile_cols = fr->tile_cols;
                sm->tile_rows = fr->tile_rows;
                sm->swreg3 = rimg->swreg[3];
                sm->swreg5 = rimg->swreg[5];
                sm->swreg8 = rimg->swreg[8];
                sm->swreg10 = rimg->swreg[10];
                sm->swreg19 = rimg->swreg[19];
                sm->swreg297 = rimg->swreg[297];
                sm->swreg314 = rimg->swreg[314];
                sm->swreg317 = rimg->swreg[317];
                sm->swreg353 = rimg->swreg[353];
                sm->swreg384 = rimg->swreg[384];
                memcpy(sm->tile0_words, res->tile_info_head, sizeof(sm->tile0_words));
                sm->mock_verified_regs = res->mock_verified_regs;
            }
        }
    }

    if (res->frames_output == 0u || accum == NULL ||
        accum_len != (size_t)res->frames_output * shown_frame_bytes) {
        rc = -EBADMSG;
        goto cleanup_all;
    }

    res->out_fmt = res->layout.out_fmt;
    res->cut_8bits = res->layout.cut_8bits;
    res->out_width = first_w;
    res->out_height = first_h;
    res->out_ystride = shown_ystride;
    res->out_cstride = shown_cstride;
    res->frame_out_bytes = shown_frame_bytes;
    res->out_bytes = accum_len;

    *out_pixels = accum;
    *out_bytes = accum_len;
    accum = NULL;
    rc = 0;

cleanup_all:
    free(accum);
    if (dma_handle != NULL) {
        for (i = 0u; i < AV1_DPB_POOL_MAX; i++)
            release_dpb_pic(&dma_ops, dma_handle, &pool[i], &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_pc, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_py, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_pp_sout, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_pp_scol, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_pp_reord, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_lan, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_fpool, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_fc, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_sync, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_fg, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_gm, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_tile, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_pout, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_pin, &res->dmabufs_freed);
        dma_free_tracked(&dma_ops, dma_handle, &b_strm, &res->dmabufs_freed);
        dma_ops.close_ctx_fn(dma_ops.user_ctx, dma_handle);
    }
    if (sess_open)
        xring_vpu_session_close(&sess);
    if (sess_init)
        xring_vpu_session_destroy(&sess);

cleanup_mem:
    if (owned_mock) {
        xring_vpu_av1_mock_vdec_destroy(owned_mock);
        free(owned_mock);
    }
    if (out_res && res)
        *out_res = *res;
    free(rimg);
    free(tu_frames);
    free(pst);
    free(res);
    return rc;
}

XRING_VPU_API int xring_vpu_av1_decode_frame(const uint8_t *data,
                                             size_t data_len,
                                             const struct xring_vpu_av1_decode_opts *opts,
                                             uint8_t **out_pixels,
                                             size_t *out_bytes,
                                             struct xring_vpu_av1_decode_result *out_res)
{
    return av1_decode_internal(data, data_len, opts, true, out_pixels, out_bytes, out_res);
}

XRING_VPU_API int xring_vpu_av1_decode_stream(const uint8_t *data,
                                              size_t data_len,
                                              const struct xring_vpu_av1_decode_opts *opts,
                                              uint8_t **out_pixels,
                                              size_t *out_bytes,
                                              struct xring_vpu_av1_decode_result *out_res)
{
    return av1_decode_internal(data, data_len, opts, false, out_pixels, out_bytes, out_res);
}

/* =========================================================================
 * Minimal spec-valid AV1 Main 8/10-bit Keyframe synthesizer (self-test)
 * ========================================================================= */

struct av1_bitwriter {
    uint8_t *buf;
    size_t   cap;
    size_t   bit_pos;
    bool     overflow;
};

static void bw_init(struct av1_bitwriter *bw, uint8_t *buf, size_t cap)
{
    bw->buf = buf;
    bw->cap = cap;
    bw->bit_pos = 0u;
    bw->overflow = false;
    if (buf && cap > 0u)
        memset(buf, 0, cap);
}

static void bw_put_bits(struct av1_bitwriter *bw, uint32_t val, uint32_t nbits)
{
    uint32_t i;
    for (i = 0u; i < nbits; i++) {
        size_t byte_i = bw->bit_pos >> 3;
        uint32_t bit_i = 7u - (uint32_t)(bw->bit_pos & 7u);
        uint32_t b = (val >> (nbits - 1u - i)) & 1u;
        if (byte_i >= bw->cap) {
            bw->overflow = true;
            return;
        }
        if (b != 0u)
            bw->buf[byte_i] |= (uint8_t)(1u << bit_i);
        bw->bit_pos++;
    }
}

static size_t bw_finish_trailing_bits(struct av1_bitwriter *bw)
{
    bw_put_bits(bw, 1u, 1u); /* trailing_one_bit */
    while ((bw->bit_pos & 7u) != 0u)
        bw_put_bits(bw, 0u, 1u);
    return bw->bit_pos >> 3;
}

static size_t bw_byte_align(struct av1_bitwriter *bw)
{
    while ((bw->bit_pos & 7u) != 0u)
        bw_put_bits(bw, 0u, 1u);
    return bw->bit_pos >> 3;
}

static size_t encode_leb128_u32(uint32_t v, uint8_t *dst, size_t cap)
{
    size_t n = 0u;
    do {
        uint8_t b = (uint8_t)(v & 0x7Fu);
        v >>= 7;
        if (v != 0u)
            b |= 0x80u;
        if (n >= cap)
            return 0u;
        dst[n++] = b;
    } while (v != 0u);
    return n;
}

XRING_VPU_API int xring_vpu_av1_synth_test_keyframe(uint32_t width,
                                                    uint32_t height,
                                                    bool high_bitdepth_10bit,
                                                    bool wrap_ivf,
                                                    uint8_t *out_buf,
                                                    size_t out_cap,
                                                    size_t *out_len)
{
    uint8_t seq_pl[32];
    uint8_t frm_pl[64];
    uint8_t tu_buf[128];
    struct av1_bitwriter bw;
    size_t seq_len, fh_len, frm_len, tu_pos = 0u, need_total;
    uint32_t w_bits = 16u, h_bits = 16u;
    uint32_t sb_cols, sb_rows;
    static const uint8_t dummy_tile_payload[8] = {
        24u, 0u, 165u, 90u, 60u, 195u, 128u, 0u
    };

    if (out_len)
        *out_len = 0u;
    if (!out_buf || !out_len)
        return -EINVAL;
    if (width < XRING_VPU_AV1_MIN_DIM || width > XRING_VPU_AV1_MAX_DIM ||
        height < XRING_VPU_AV1_MIN_DIM || height > XRING_VPU_AV1_MAX_DIM ||
        (width & 1u) != 0u || (height & 1u) != 0u)
        return -EINVAL;

    /* 1. Build OBU_SEQUENCE_HEADER payload (Main Profile 0, 64x64 SB, 8 or 10-bit 4:2:0). */
    bw_init(&bw, seq_pl, sizeof(seq_pl));
    bw_put_bits(&bw, 0u, 3u);  /* seq_profile = 0 (Main) */
    bw_put_bits(&bw, 0u, 1u);  /* still_picture = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* reduced_still_picture_header = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* timing_info_present_flag = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* initial_display_delay_present_flag = 0 */
    bw_put_bits(&bw, 0u, 5u);  /* operating_points_cnt_minus_1 = 0 */
    bw_put_bits(&bw, 0u, 12u); /* operating_point_idc[0] = 0 */
    bw_put_bits(&bw, 8u, 5u);  /* seq_level_idx[0] = 8 (4.0) */
    bw_put_bits(&bw, 0u, 1u);  /* seq_tier[0] = 0 */
    bw_put_bits(&bw, w_bits - 1u, 4u);
    bw_put_bits(&bw, h_bits - 1u, 4u);
    bw_put_bits(&bw, width - 1u, w_bits);
    bw_put_bits(&bw, height - 1u, h_bits);
    bw_put_bits(&bw, 0u, 1u);  /* frame_id_numbers_present_flag = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* use_128x128_superblock = 0 (64x64 SB) */
    bw_put_bits(&bw, 0u, 1u);  /* enable_filter_intra = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* enable_intra_edge_filter = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* enable_interintra_compound = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* enable_masked_compound = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* enable_warped_motion = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* enable_dual_filter = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* enable_order_hint = 0 */
    bw_put_bits(&bw, 1u, 1u);  /* seq_choose_screen_content_tools = 1 (SELECT) */
    bw_put_bits(&bw, 1u, 1u);  /* seq_choose_integer_mv = 1 (SELECT) */
    bw_put_bits(&bw, 0u, 1u);  /* enable_superres = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* enable_cdef = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* enable_restoration = 0 */
    /* color_config(): */
    bw_put_bits(&bw, high_bitdepth_10bit ? 1u : 0u, 1u); /* high_bitdepth */
    bw_put_bits(&bw, 0u, 1u);  /* mono_chrome = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* color_description_present_flag = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* color_range = 0 (studio) */
    bw_put_bits(&bw, 0u, 2u);  /* chroma_sample_position = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* separate_uv_delta_q = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* film_grain_params_present = 0 */
    seq_len = bw_finish_trailing_bits(&bw);
    if (bw.overflow || seq_len == 0u)
        return -EOVERFLOW;

    /* 2. Build OBU_FRAME payload (KEY_FRAME, show_frame=1, 1x1 tile, q=40, lf=0). */
    bw_init(&bw, frm_pl, sizeof(frm_pl));
    bw_put_bits(&bw, 0u, 1u);  /* show_existing_frame = 0 */
    bw_put_bits(&bw, 0u, 2u);  /* frame_type = KEY_FRAME (0) */
    bw_put_bits(&bw, 1u, 1u);  /* show_frame = 1 */
    bw_put_bits(&bw, 0u, 1u);  /* disable_cdf_update = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* allow_screen_content_tools = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* frame_size_override_flag = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* render_and_frame_size_different = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* disable_frame_end_update_cdf = 0 */
    /* tile_info(): uniform_tile_spacing_flag = 1, 1x1 tile (stop immediately when > min). */
    bw_put_bits(&bw, 1u, 1u);  /* uniform_tile_spacing_flag = 1 */
    sb_cols = (width + 63u) >> 6;
    sb_rows = (height + 63u) >> 6;
    {
        uint32_t max_tc_sb = (XRING_VPU_AV1_MAX_TILE_WIDTH) >> 6;
        uint32_t min_l2_tc = av1_tile_log2(max_tc_sb, sb_cols);
        uint32_t max_l2_tc = av1_tile_log2(1u, sb_cols < XRING_VPU_AV1_MAX_TILE_COLS
                                                   ? sb_cols : XRING_VPU_AV1_MAX_TILE_COLS);
        uint32_t max_l2_tr = av1_tile_log2(1u, sb_rows < XRING_VPU_AV1_MAX_TILE_ROWS
                                                   ? sb_rows : XRING_VPU_AV1_MAX_TILE_ROWS);
        uint32_t max_tile_area_sb = XRING_VPU_AV1_MAX_TILE_AREA >> 12;
        uint32_t max_l2_w = (sb_cols > 1u) ? av1_tile_log2(1u, sb_cols) : 0u;
        uint32_t widest_sb = (sb_cols + (1u << min_l2_tc) - 1u) >> min_l2_tc;
        uint32_t max_th_sb = (widest_sb > 0u) ? (max_tile_area_sb / widest_sb) : 1u;
        uint32_t min_l2_tr;
        if (max_th_sb == 0u)
            max_th_sb = 1u;
        (void)max_l2_w;
        min_l2_tr = av1_tile_log2(max_th_sb, sb_rows);
        if (min_l2_tc < max_l2_tc)
            bw_put_bits(&bw, 0u, 1u); /* increment_tile_cols_log2 = 0 */
        if (min_l2_tr < max_l2_tr)
            bw_put_bits(&bw, 0u, 1u); /* increment_tile_rows_log2 = 0 */
        /* Only supports 1x1 synthetic tile (dimensions up to 4096x2304). */
        if (min_l2_tc != 0u || min_l2_tr != 0u)
            return -ENOTSUP;
    }
    /* quantization_params(): base_q_idx=40, all deltas=0, using_qmatrix=0. */
    bw_put_bits(&bw, 40u, 8u); /* base_q_idx = 40 (q_ctx=1) */
    bw_put_bits(&bw, 0u, 1u);  /* diff_uv_delta_y_dc = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* diff_u_dc = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* diff_u_ac = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* using_qmatrix = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* segmentation_enabled = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* delta_q_present = 0 */
    /* loop_filter_params(): level[0]=0, level[1]=0, sharpness=0, delta_enabled=0. */
    bw_put_bits(&bw, 0u, 6u);  /* loop_filter_level[0] = 0 */
    bw_put_bits(&bw, 0u, 6u);  /* loop_filter_level[1] = 0 */
    bw_put_bits(&bw, 0u, 3u);  /* loop_filter_sharpness = 0 */
    bw_put_bits(&bw, 0u, 1u);  /* loop_filter_delta_enabled = 0 */
    /* cdef/lr disabled in sequence header -> 0 bits. tx_mode: tx_mode_select = 1 (SELECT). */
    bw_put_bits(&bw, 1u, 1u);  /* tx_mode_select = 1 -> HW_TX_SELECT (2) */
    bw_put_bits(&bw, 0u, 1u);  /* reduced_tx_set = 0 */
    fh_len = bw_byte_align(&bw);
    if (bw.overflow || fh_len + sizeof(dummy_tile_payload) > sizeof(frm_pl))
        return -EOVERFLOW;
    memcpy(frm_pl + fh_len, dummy_tile_payload, sizeof(dummy_tile_payload));
    frm_len = fh_len + sizeof(dummy_tile_payload);

    /* 3. Assemble Temporal Unit: OBU_TD + OBU_SEQUENCE_HEADER + OBU_FRAME. */
    tu_buf[tu_pos++] = (uint8_t)((XRING_VPU_AV1_OBU_TEMPORAL_DELIMITER << 3) | 0x02u);
    tu_buf[tu_pos++] = 0x00u; /* size = 0 */

    tu_buf[tu_pos++] = (uint8_t)((XRING_VPU_AV1_OBU_SEQUENCE_HEADER << 3) | 0x02u);
    tu_pos += encode_leb128_u32((uint32_t)seq_len, tu_buf + tu_pos, sizeof(tu_buf) - tu_pos);
    memcpy(tu_buf + tu_pos, seq_pl, seq_len);
    tu_pos += seq_len;

    tu_buf[tu_pos++] = (uint8_t)((XRING_VPU_AV1_OBU_FRAME << 3) | 0x02u);
    tu_pos += encode_leb128_u32((uint32_t)frm_len, tu_buf + tu_pos, sizeof(tu_buf) - tu_pos);
    memcpy(tu_buf + tu_pos, frm_pl, frm_len);
    tu_pos += frm_len;

    need_total = tu_pos + (wrap_ivf ? (XRING_VPU_AV1_IVF_HDR_BYTES + XRING_VPU_AV1_IVF_FRAME_HDR_BYTES) : 0u);
    if (need_total > out_cap)
        return -ENOSPC;

    if (wrap_ivf) {
        memset(out_buf, 0, XRING_VPU_AV1_IVF_HDR_BYTES + XRING_VPU_AV1_IVF_FRAME_HDR_BYTES);
        out_buf[0] = 'D'; out_buf[1] = 'K'; out_buf[2] = 'I'; out_buf[3] = 'F';
        write_le16(out_buf + 4u, 0u);
        write_le16(out_buf + 6u, (uint16_t)XRING_VPU_AV1_IVF_HDR_BYTES);
        out_buf[8] = 'A'; out_buf[9] = 'V'; out_buf[10] = '0'; out_buf[11] = '1';
        write_le16(out_buf + 12u, (uint16_t)width);
        write_le16(out_buf + 14u, (uint16_t)height);
        write_le32(out_buf + 16u, 25u);
        write_le32(out_buf + 20u, 1u);
        write_le32(out_buf + 24u, 1u);
        write_le32(out_buf + 32u, (uint32_t)tu_pos);
        memcpy(out_buf + 44u, tu_buf, tu_pos);
    } else {
        memcpy(out_buf, tu_buf, tu_pos);
    }
    *out_len = need_total;
    return 0;
}
