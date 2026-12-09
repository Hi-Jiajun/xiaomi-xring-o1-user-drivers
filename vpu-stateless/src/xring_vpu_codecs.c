/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_codecs.c - Independent stateless VC9000D codec register encoders
 * (H.264 up to swreg 353, HEVC, VP9, AV1), VC8000E/VC9000E minimal encoder
 * packet + ITU-R BT.709 VUI generator, and deterministic golden profiles.
 */
#include "xring_vpu_codecs.h"

#include <errno.h>
#include <string.h>

/* Simple MSB-first bitstream writer/reader for ITU-T Annex E VUI RBSP. */
struct bit_writer {
    uint8_t *buf;
    size_t   cap_bytes;
    uint32_t bit_pos;
};

struct bit_reader {
    const uint8_t *buf;
    size_t         len_bytes;
    uint32_t       bit_pos;
};

static int bw_put_bits(struct bit_writer *bw, uint32_t val, uint32_t nbits)
{
    uint32_t i;

    if (nbits == 0u || nbits > 32u)
        return -EINVAL;
    if (((size_t)bw->bit_pos + nbits + 7u) / 8u > bw->cap_bytes)
        return -ENOSPC;
    for (i = 0u; i < nbits; i++) {
        uint32_t shift = nbits - 1u - i;
        uint32_t bit = (val >> shift) & 1u;
        size_t byte_idx = bw->bit_pos >> 3;
        uint32_t bit_in_byte = 7u - (bw->bit_pos & 7u);
        if (bit)
            bw->buf[byte_idx] |= (uint8_t)(1u << bit_in_byte);
        bw->bit_pos++;
    }
    return 0;
}

static int br_get_bits(struct bit_reader *br, uint32_t nbits, uint32_t *out)
{
    uint32_t i;
    uint32_t v = 0u;

    if (nbits == 0u || nbits > 32u || !out)
        return -EINVAL;
    if ((size_t)br->bit_pos + nbits > br->len_bytes * 8u)
        return -EBADMSG;
    for (i = 0u; i < nbits; i++) {
        size_t byte_idx = br->bit_pos >> 3;
        uint32_t bit_in_byte = 7u - (br->bit_pos & 7u);
        uint32_t bit = ((uint32_t)br->buf[byte_idx] >> bit_in_byte) & 1u;
        v = (v << 1) | bit;
        br->bit_pos++;
    }
    *out = v;
    return 0;
}

static bool u64_ranges_overlap(uint64_t a_start, uint64_t a_len,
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

static uint32_t align16_u32(uint32_t v)
{
    return (v + 15u) & ~15u;
}

static int set_addr64(struct xring_vpu_reg_image *img, uint32_t msb_swreg,
                      uint64_t iova, uint64_t align_bytes, bool allow_zero)
{
    int rc;

    rc = xring_vpu_addr64_encode_pair(img->regs, XRING_VPU_SWREG_MAX_COUNT,
                                      msb_swreg, msb_swreg + 1u,
                                      iova, align_bytes, allow_zero);
    if (rc != 0)
        return rc;
    img->dirty[msb_swreg] = 1u;
    img->dirty[msb_swreg + 1u] = 1u;
    if (msb_swreg + 1u > img->max_swreg_written)
        img->max_swreg_written = msb_swreg + 1u;
    return 0;
}

static int encode_dec_common(const struct xring_vpu_dec_common *c,
                             enum xring_vpu_dec_codec expected_codec,
                             struct xring_vpu_reg_image *img)
{
    uint32_t bpp;
    uint32_t min_stride;
    uint32_t ys;
    uint32_t cs;
    uint32_t cw;
    uint32_t ch;
    uint32_t tmo;
    uint32_t ctrl0;
    int rc;

    if (!c || !img)
        return -EINVAL;
    if (c->codec != expected_codec)
        return -EINVAL;
    if (c->width < XRING_VPU_PP0_MIN_WIDTH || c->width > XRING_VPU_PP0_MAX_WIDTH ||
        c->height < XRING_VPU_PP0_MIN_HEIGHT || c->height > XRING_VPU_PP0_MAX_HEIGHT)
        return -EINVAL;
    if ((c->width & 1u) != 0u || (c->height & 1u) != 0u)
        return -EINVAL;
    if (c->bit_depth != 8u && c->bit_depth != 10u)
        return -EINVAL;
    if (c->chroma_format != 1u)
        return -EINVAL;
    if (c->stream_len == 0u || c->stream_len > XRING_VPU_STREAM_MAX_BYTES)
        return -EINVAL;

    rc = xring_vpu_addr64_validate(c->stream_iova, c->stream_len, 16u, false);
    if (rc != 0)
        return rc;
    /* Status buffer must fit VCMD v1.5.0 RREG(27) + RREG(1) at +0x6C (112 B, rounded to 128 B). */
    rc = xring_vpu_addr64_validate(c->status_iova, 128u, 8u, false);
    if (rc != 0)
        return rc;

    cw = align16_u32(c->width);
    ch = align16_u32(c->height);
    bpp = (c->bit_depth == 10u) ? 2u : 1u;
    min_stride = cw * bpp;
    ys = (c->dec_ystride == 0u) ? min_stride : c->dec_ystride;
    cs = (c->dec_cstride == 0u) ? ys : c->dec_cstride;
    if (ys < min_stride || cs < min_stride || ys > 0xFFF0u || cs > 0xFFF0u ||
        (ys & 0xFu) != 0u || (cs & 0xFu) != 0u)
        return -EINVAL;

    {
        uint64_t recon_span = (uint64_t)ys * (uint64_t)ch;
        rc = xring_vpu_addr64_validate(c->recon_y_iova, recon_span, 16u, false);
        if (rc != 0)
            return rc;
        if (u64_ranges_overlap(c->stream_iova, c->stream_len, c->recon_y_iova, recon_span) ||
            u64_ranges_overlap(c->stream_iova, c->stream_len, c->status_iova, 128u) ||
            u64_ranges_overlap(c->recon_y_iova, recon_span, c->status_iova, 128u))
            return -EINVAL;
    }

    xring_vpu_reg_image_init(img);

    /* swreg[3][31:27] DEC_MODE verified against XRING O1 silicon & Linux 6.18. */
    ctrl0 = (((uint32_t)c->codec & 0x1Fu) << 27) |
            ((c->bit_depth == 10u ? 1u : 0u) << 24) |
            (1u << 22); /* 64-bit addressing enabled */
    (void)xring_vpu_reg_image_set(img, XRING_VPU_SWREG_DEC_CTRL0, ctrl0);
    /* swreg[4]: picture dimensions in 8-pixel units / pixels + bit depth. */
    (void)xring_vpu_reg_image_set(img, XRING_VPU_SWREG_PIC_DIM,
                                  (((cw >> 3) & 0x1FFFu) << 19) |
                                  (((ch >> 3) & 0x1FFFu) << 6) |
                                  ((c->bit_depth == 10u ? 1u : 0u) << 5));
    /* swreg[6]: stream length bytes. */
    (void)xring_vpu_reg_image_set(img, 6u, c->stream_len);
    /* swreg[64/65]: 64-bit recon Y base (MSB at 64, LSB at 65). */
    rc = set_addr64(img, XRING_VPU_SWREG_OUT_Y_MSB, c->recon_y_iova, 16u, false);
    if (rc != 0)
        return rc;
    /* swreg[168/169]: 64-bit input stream base (MSB at 168, LSB at 169). */
    rc = set_addr64(img, XRING_VPU_SWREG_STRM_MSB, c->stream_iova, 16u, false);
    if (rc != 0)
        return rc;
    /* swreg[314]: mandatory VC9000D Y/C decode strides. */
    (void)xring_vpu_reg_image_set(img, XRING_VPU_SWREG_DEC_STRIDE,
                                  ((ys & 0xFFFFu) << 16) | (cs & 0xFFFFu));

    tmo = (c->timeout_cycles == 0u) ? XRING_VPU_DEFAULT_TIMEOUT_CYCLES : c->timeout_cycles;
    rc = xring_vpu_set_common_config_regs(img, tmo, c->enable_timeout);
    if (rc != 0)
        return rc;

    if (c->enable_pp0) {
        struct xring_vpu_pp0_regblk pp_blk;
        struct xring_vpu_pp0_layout pp_lay;
        uint64_t recon_span = (uint64_t)ys * (uint64_t)ch;
        uint64_t pp_y_span;
        uint64_t pp_c_span;

        if (c->pp0.width != c->width || c->pp0.height != c->height)
            return -EINVAL;
        if (c->pp0.src_bit_depth != 0u && c->pp0.src_bit_depth != c->bit_depth)
            return -EINVAL;
        if (c->bit_depth == 8u && (c->pp0.format == XRING_VPU_FMT_P010 || c->pp0.cut_8bits))
            return -EINVAL;

        rc = xring_vpu_pp0_encode_regs(&c->pp0, &pp_blk, &pp_lay);
        if (rc != 0)
            return rc;
        pp_y_span = c->pp0.afbc_16x16 ? pp_lay.afbc_header_bytes : pp_lay.y_plane_bytes;
        pp_c_span = c->pp0.afbc_16x16 ? (pp_lay.y_plane_bytes + pp_lay.c_plane_bytes)
                                      : pp_lay.c_plane_bytes;
        if (u64_ranges_overlap(c->pp0.y_iova, pp_y_span, c->stream_iova, c->stream_len) ||
            u64_ranges_overlap(c->pp0.y_iova, pp_y_span, c->recon_y_iova, recon_span) ||
            u64_ranges_overlap(c->pp0.y_iova, pp_y_span, c->status_iova, 128u) ||
            u64_ranges_overlap(c->pp0.c_iova, pp_c_span, c->stream_iova, c->stream_len) ||
            u64_ranges_overlap(c->pp0.c_iova, pp_c_span, c->recon_y_iova, recon_span) ||
            u64_ranges_overlap(c->pp0.c_iova, pp_c_span, c->status_iova, 128u))
            return -EINVAL;

        rc = xring_vpu_pp0_apply_to_bank(&pp_blk, img->regs, img->dirty,
                                         XRING_VPU_SWREG_MAX_COUNT);
        if (rc != 0)
            return rc;
        if (XRING_VPU_PP0_SWREG_OUT_EXT > img->max_swreg_written)
            img->max_swreg_written = XRING_VPU_PP0_SWREG_OUT_EXT;
    }
    return 0;
}

static int finalize_dec_job(struct xring_vpu_vcmd_builder *b,
                            const struct xring_vpu_dec_common *c,
                            const struct xring_vpu_reg_image *img)
{
    uint16_t main_off = (c->main_base_off == 0u) ? XRING_VPU_VDEC_MAIN_OFF : c->main_base_off;
    uint16_t axife_off = (c->axife_base_off == 0u) ? XRING_VPU_VDEC_AXIFE_OFF : c->axife_base_off;
    size_t saved_len;
    uint32_t saved_cnt;
    bool saved_term;
    int rc;

    if (!b)
        return -EINVAL;
    if (main_off == XRING_VPU_SUBMOD_NONE || (main_off & 0x3u) != 0u)
        return -EINVAL;
    if ((uint32_t)main_off + (XRING_VPU_SWREG_MAX_COUNT - 1u) * 4u > 0xFFFCu)
        return -EOVERFLOW;
    if (axife_off == XRING_VPU_SUBMOD_NONE || (axife_off & 0x3u) != 0u)
        return -EINVAL;
    if (u64_ranges_overlap(axife_off, XRING_VPU_AXIFE_OFF_CHN_MASK + 4u,
                           main_off, XRING_VPU_SWREG_MAX_COUNT * 4u))
        return -EINVAL;

    saved_len = b->len_words;
    saved_cnt = b->insn_count;
    saved_term = b->terminated;

    /*
     * VCMD v1.5.0 kernel-patched prologue RREG (hantro_vcmd.c::_set_rreg_addr):
     * reads swreg[26] (CMDBUF_EXE_ID @ 0x0068) to reg_mem_ba + 0x006C.
     */
    rc = xring_vpu_vcmd_emit_rreg(b, XRING_VCMD_REG_OFF_EXE_ID, 1u,
                                  c->status_iova + XRING_VCMD_REGBUF_OFF_EXE_ID,
                                  XRING_VCMD_ADDR_MODE_INC);
    if (rc == 0)
        rc = xring_vpu_axife_emit(b, axife_off, c->secure_axife);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_reg_bank(b, main_off, img->regs, img->dirty,
                                          XRING_VPU_SWREG_MAX_COUNT);
    /* Start decoder via swreg[1] bit 0 = 1. */
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_wreg1(b, (uint32_t)main_off + (XRING_VPU_SWREG_IRQ_STAT * 4u),
                                       0x00000001u);
    /* Wait for VC9000D frame ready interrupt (0x0100). */
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_stall(b, 0u, XRING_VCMD_VCD_FRAME_RDY_INT);
    /* Read back status registers swreg[0..15] to 64-bit status IOVA. */
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_rreg(b, main_off, 16u, c->status_iova,
                                      XRING_VCMD_ADDR_MODE_INC);
    /* Clear VC9000D swreg[1][25:8] IRQ flags via RW0C (verified DWLPrepareCmds). */
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_clrint(b, XRING_VCMD_CLRINT_RW0C,
                                        (uint32_t)main_off + (XRING_VPU_SWREG_IRQ_STAT * 4u),
                                        XRING_VPU_VDEC_CLRINT_MASK);
    /*
     * VCMD v1.5.0 kernel-patched epilogue RREG right before END:
     * reads VCMD swreg[0..26] (27 regs) to reg_mem_ba.
     */
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_rreg(b, 0x0000u, XRING_VCMD_REG_NUM_READ, c->status_iova,
                                      XRING_VCMD_ADDR_MODE_INC);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_end(b);

    if (rc != 0) {
        b->len_words = saved_len;
        b->insn_count = saved_cnt;
        b->terminated = saved_term;
    }
    return rc;
}

XRING_VPU_API void xring_vpu_reg_image_init(struct xring_vpu_reg_image *img)
{
    if (!img)
        return;
    memset(img, 0, sizeof(*img));
}

XRING_VPU_API int xring_vpu_reg_image_set(struct xring_vpu_reg_image *img,
                                          uint32_t swreg, uint32_t val)
{
    if (!img || swreg >= XRING_VPU_SWREG_MAX_COUNT)
        return -EINVAL;
    img->regs[swreg] = val;
    img->dirty[swreg] = 1u;
    if (swreg > img->max_swreg_written)
        img->max_swreg_written = swreg;
    return 0;
}

XRING_VPU_API int xring_vpu_set_common_config_regs(struct xring_vpu_reg_image *img,
                                                   uint32_t timeout_cycles,
                                                   bool enable_timeout)
{
    uint32_t cycles = timeout_cycles & 0x7FFFFFFFu;
    uint32_t cfg0_cycles;

    if (!img)
        return -EINVAL;
    if (enable_timeout && cycles == 0u)
        return -EINVAL;
    /*
     * Replaces legacy G2 swreg[45] with VC9000D swreg[275/318/319]
     * (verified against XRING O1 SetCommonConfigRegs: swreg[318/319]=cycles,
     *  swreg[275]=max(cycles - 64, 0) when enabled).
     */
    if (enable_timeout) {
        cfg0_cycles = (cycles > 63u) ? (cycles - 64u) : 0u;
        (void)xring_vpu_reg_image_set(img, XRING_VPU_SWREG_COMMON_CFG0, 0x80000000u | cfg0_cycles);
        (void)xring_vpu_reg_image_set(img, XRING_VPU_SWREG_COMMON_CFG1, 0x80000000u | cycles);
        (void)xring_vpu_reg_image_set(img, XRING_VPU_SWREG_TIMEOUT_CTRL, 0x80000000u | cycles);
    } else {
        (void)xring_vpu_reg_image_set(img, XRING_VPU_SWREG_COMMON_CFG0, 0u);
        (void)xring_vpu_reg_image_set(img, XRING_VPU_SWREG_COMMON_CFG1, 0u);
        (void)xring_vpu_reg_image_set(img, XRING_VPU_SWREG_TIMEOUT_CTRL, 0u);
    }
    return 0;
}

XRING_VPU_API int xring_vpu_encode_h264_regs(const struct xring_vpu_h264_params *p,
                                             struct xring_vpu_reg_image *img)
{
    uint32_t i;
    uint32_t sps_word;
    uint32_t pps_word;
    uint32_t ext353;
    int rc;

    if (!p || !img)
        return -EINVAL;
    if (p->profile_idc != 66u && p->profile_idc != 77u &&
        p->profile_idc != 100u && p->profile_idc != 110u)
        return -EINVAL;
    if (p->base.bit_depth == 10u && p->profile_idc != 110u)
        return -EINVAL;
    if (p->level_idc < 10u || p->level_idc > 62u)
        return -EINVAL;
    if (p->max_num_ref_frames > XRING_VPU_H264_MAX_DPB_FRAMES)
        return -EINVAL;
    if (p->log2_max_frame_num < 4u || p->log2_max_frame_num > 16u)
        return -EINVAL;
    if (p->pic_order_cnt_type > 2u || p->cabac_init_idc > 2u)
        return -EINVAL;
    if (p->chroma_qp_offset < -12 || p->chroma_qp_offset > 12 ||
        p->second_chroma_qp < -12 || p->second_chroma_qp > 12)
        return -EINVAL;
    if (p->init_qp > XRING_VPU_H264_MAX_QP)
        return -EINVAL;
    if (p->num_slice_groups == 0u || p->num_slice_groups > 8u)
        return -EINVAL;
    if (p->entropy_coding_cabac && p->cabac_table_iova == 0u)
        return -EINVAL;

    rc = encode_dec_common(&p->base, XRING_VPU_CODEC_H264, img);
    if (rc != 0)
        return rc;

    sps_word = ((uint32_t)p->profile_idc << 24) |
               (((uint32_t)p->max_num_ref_frames & 0x1Fu) << 19) |
               (((uint32_t)(p->log2_max_frame_num - 4u) & 0xFu) << 15) |
               (((uint32_t)p->pic_order_cnt_type & 0x3u) << 13) |
               ((p->frame_mbs_only ? 1u : 0u) << 12) |
               ((p->direct_8x8_inference ? 1u : 0u) << 11) |
               ((uint32_t)p->level_idc & 0xFFu);
    pps_word = ((p->entropy_coding_cabac ? 1u : 0u) << 31) |
               ((p->transform_8x8_mode ? 1u : 0u) << 30) |
               (((uint32_t)p->cabac_init_idc & 0x3u) << 28) |
               (((uint32_t)p->init_qp & 0x3Fu) << 22) |
               (((uint32_t)(p->chroma_qp_offset + 12) & 0x1Fu) << 17) |
               (((uint32_t)(p->second_chroma_qp + 12) & 0x1Fu) << 12) |
               (((uint32_t)(p->num_slice_groups - 1u) & 0x7u) << 9);

    (void)xring_vpu_reg_image_set(img, 7u, sps_word);
    (void)xring_vpu_reg_image_set(img, 8u, pps_word);

    /* 64-bit DPB reference frame address pairs (swreg[66..97], 16 x 2 regs). */
    for (i = 0u; i < XRING_VPU_H264_MAX_DPB_FRAMES; i++) {
        bool allow_z = (i >= p->max_num_ref_frames);
        rc = set_addr64(img, 66u + (i * 2u), p->dpb_iova[i], 16u, allow_z);
        if (rc != 0)
            return rc;
    }

    /* Optional direct MV buffer (swreg[132/133]) & CABAC table (swreg[196/197]). */
    rc = set_addr64(img, 132u, p->mv_iova, 16u, true);
    if (rc != 0)
        return rc;
    rc = set_addr64(img, 196u, p->cabac_table_iova, 16u, !p->entropy_coding_cabac);
    if (rc != 0)
        return rc;

    /*
     * VC9000D H.264 diverges from legacy G1 and writes extended high control
     * registers up through swreg[353] (0x584: fields 0x1f@27, 0xf@23, 0x7@16,
     * 0xff@8, 0xff@0 verified against hw_dec_reg_spec).
     */
    ext353 = (p->ext_ctrl_flags & 0x00780000u) |
             (((uint32_t)(p->max_num_ref_frames & 0x1Fu)) << 27) |
             (((uint32_t)(p->base.bit_depth == 10u ? 10u : 8u) & 0xFu) << 23) |
             (((uint32_t)(p->num_slice_groups - 1u) & 0x7u) << 16) |
             (((uint32_t)p->init_qp & 0xFFu) << 8) |
             ((uint32_t)p->level_idc & 0xFFu);
    (void)xring_vpu_reg_image_set(img, XRING_VPU_SWREG_H264_MAX, ext353);
    return 0;
}

XRING_VPU_API int xring_vpu_encode_hevc_regs(const struct xring_vpu_hevc_params *p,
                                             struct xring_vpu_reg_image *img)
{
    uint32_t tile_reg;
    uint32_t hevc_ctrl;
    int rc;

    if (!p || !img)
        return -EINVAL;
    if (p->profile_idc != 1u && p->profile_idc != 2u)
        return -EINVAL;
    if (p->base.bit_depth == 10u && p->profile_idc != 2u)
        return -EINVAL;
    if (p->level_idc < 30u || p->level_idc > 186u)
        return -EINVAL;
    if (p->log2_min_cb_size < 3u || p->log2_min_cb_size > 6u ||
        p->log2_diff_max_min_cb > 3u ||
        (uint32_t)p->log2_min_cb_size + p->log2_diff_max_min_cb > 6u)
        return -EINVAL;
    if (p->log2_min_tb_size < 2u || p->log2_min_tb_size > 5u ||
        p->log2_min_tb_size >= p->log2_min_cb_size)
        return -EINVAL;
    if (p->tile_cols == 0u || p->tile_cols > XRING_VPU_HEVC_MAX_TILE_COLS ||
        p->tile_rows == 0u || p->tile_rows > XRING_VPU_HEVC_MAX_TILE_ROWS)
        return -EINVAL;
    if (!p->tiles_enabled && (p->tile_cols != 1u || p->tile_rows != 1u))
        return -EINVAL;
    if (p->max_dec_pic_buffering == 0u || p->max_dec_pic_buffering > 16u)
        return -EINVAL;
    if (p->tiles_enabled && (p->tile_edge0_iova == 0u || p->tile_edge1_iova == 0u))
        return -EINVAL;

    rc = encode_dec_common(&p->base, XRING_VPU_CODEC_HEVC, img);
    if (rc != 0)
        return rc;

    /* VC9000D swreg[10]: 7-bit tile_cols at [23:17], 5-bit tile_rows at [16:12]. */
    tile_reg = (((uint32_t)p->tile_cols & 0x7Fu) << 17) |
               (((uint32_t)p->tile_rows & 0x1Fu) << 12) |
               ((p->tiles_enabled ? 1u : 0u) << 1) |
               (p->wpp_enabled ? 1u : 0u);
    (void)xring_vpu_reg_image_set(img, XRING_VPU_SWREG_TILE_INFO, tile_reg);

    hevc_ctrl = (((uint32_t)p->profile_idc & 0xFu) << 28) |
                (((uint32_t)p->log2_min_cb_size & 0x7u) << 24) |
                (((uint32_t)p->log2_diff_max_min_cb & 0x3u) << 22) |
                (((uint32_t)p->log2_min_tb_size & 0x7u) << 19) |
                (((uint32_t)p->max_dec_pic_buffering & 0x1Fu) << 14) |
                ((p->sao_enabled ? 1u : 0u) << 13) |
                ((p->amp_enabled ? 1u : 0u) << 12) |
                ((p->strong_intra_smooth ? 1u : 0u) << 11) |
                ((uint32_t)p->level_idc & 0xFFu);
    (void)xring_vpu_reg_image_set(img, 12u, hevc_ctrl);

    /* Extended tile edge buffers swreg[271..274]. */
    rc = set_addr64(img, XRING_VPU_SWREG_TILE_EDGE0_MSB, p->tile_edge0_iova, 16u,
                    !p->tiles_enabled);
    if (rc != 0)
        return rc;
    rc = set_addr64(img, XRING_VPU_SWREG_TILE_EDGE1_MSB, p->tile_edge1_iova, 16u,
                    !p->tiles_enabled);
    if (rc != 0)
        return rc;
    rc = set_addr64(img, 174u, p->scaling_list_iova, 16u, true);
    return rc;
}

XRING_VPU_API int xring_vpu_encode_vp9_regs(const struct xring_vpu_vp9_params *p,
                                            struct xring_vpu_reg_image *img)
{
    uint32_t filt59;
    uint32_t vp9_ctrl;
    uint32_t tile_cols;
    uint32_t tile_rows;
    int i;
    int rc;

    if (!p || !img)
        return -EINVAL;
    if (p->profile != 0u && p->profile != 2u)
        return -EINVAL;
    if (p->profile == 0u && p->base.bit_depth != 8u)
        return -EINVAL;
    if (p->profile == 2u && p->base.bit_depth != 10u)
        return -EINVAL;
    if (p->loop_filter_level > XRING_VPU_VP9_MAX_LOOP_FILTER || p->sharpness_level > 7u)
        return -EINVAL;
    if (p->log2_tile_cols > 6u || p->log2_tile_rows > 2u)
        return -EINVAL;
    if (p->active_segments > XRING_VPU_VP9_MAX_SEGMENTS)
        return -EINVAL;
    for (i = 0; i < 4; i++) {
        if (p->ref_deltas[i] < -64 || p->ref_deltas[i] > 63)
            return -EINVAL;
    }
    if (p->probs_size < XRING_VPU_VP9_ALL_PROBS_BYTES)
        return -EINVAL;
    rc = xring_vpu_addr64_validate(p->probs_iova, p->probs_size,
                                   XRING_VPU_ENTROPY_IOVA_ALIGN, false);
    if (rc != 0)
        return rc;

    rc = encode_dec_common(&p->base, XRING_VPU_CODEC_VP9, img);
    if (rc != 0)
        return rc;

    tile_cols = 1u << p->log2_tile_cols;
    tile_rows = 1u << p->log2_tile_rows;
    (void)xring_vpu_reg_image_set(img, XRING_VPU_SWREG_TILE_INFO,
                                  ((tile_cols & 0x7Fu) << 17) |
                                  ((tile_rows & 0x1Fu) << 12) |
                                  (((tile_cols > 1u || tile_rows > 1u) ? 1u : 0u) << 1));

    vp9_ctrl = (((uint32_t)p->profile & 0x3u) << 30) |
               ((p->keyframe ? 1u : 0u) << 29) |
               ((p->intra_only ? 1u : 0u) << 28) |
               ((p->error_resilient ? 1u : 0u) << 27) |
               (((uint32_t)p->loop_filter_level & 0x3Fu) << 16) |
               (((uint32_t)p->sharpness_level & 0x7u) << 12) |
               ((uint32_t)p->active_segments & 0xFu);
    (void)xring_vpu_reg_image_set(img, 13u, vp9_ctrl);

    /* VC9000D VP9 loop-filter deltas relocated to swreg[59][29:28, 27:0]. */
    filt59 = ((p->loop_filter_delta_enabled ? 1u : 0u) << 29) |
             ((p->loop_filter_delta_update ? 1u : 0u) << 28) |
             (((uint32_t)p->ref_deltas[0] & 0x7Fu) << 21) |
             (((uint32_t)p->ref_deltas[1] & 0x7Fu) << 14) |
             (((uint32_t)p->ref_deltas[2] & 0x7Fu) << 7) |
             ((uint32_t)p->ref_deltas[3] & 0x7Fu);
    (void)xring_vpu_reg_image_set(img, XRING_VPU_SWREG_VP9_FILTER, filt59);

    /* VC9000D VP9 probability table (3,744 B = 0x0EA0, zero byte-swap).
     * Verified against OS4 libvpudec.so (#286/#291): prob_tbl lives at swreg[172/173]
     * (swreg[178/179] is tile_filter edge memory). For full 0x103 768-register
     * silicon decode use xring_vpu_vp9_build_frame_regs() in xring_vpu_vp9_decode.h.
     * Note: legacy swreg[59][29:28] layout above is kept for synthetic helper API ABI. */
    rc = set_addr64(img, 172u, p->probs_iova, XRING_VPU_ENTROPY_IOVA_ALIGN, false);
    if (rc != 0)
        return rc;
    rc = set_addr64(img, XRING_VPU_SWREG_TILE_EDGE0_MSB, p->tile_edge0_iova, 16u, true);
    if (rc != 0)
        return rc;
    rc = set_addr64(img, XRING_VPU_SWREG_TILE_EDGE1_MSB, p->tile_edge1_iova, 16u, true);
    return rc;
}

XRING_VPU_API int xring_vpu_encode_av1_regs(const struct xring_vpu_av1_params *p,
                                            struct xring_vpu_reg_image *img)
{
    uint8_t sr_denom;
    uint32_t av1_ctrl;
    int rc;

    if (!p || !img)
        return -EINVAL;
    if (p->seq_profile != 0u)
        return -EINVAL;
    if (p->frame_type > 3u)
        return -EINVAL;
    if (p->tile_cols == 0u || p->tile_cols > XRING_VPU_AV1_MAX_TILE_COLS ||
        p->tile_rows == 0u || p->tile_rows > XRING_VPU_AV1_MAX_TILE_ROWS)
        return -EINVAL;

    sr_denom = p->enable_superres ? p->superres_denom : XRING_VPU_AV1_SUPERRES_DENOM_MIN;
    if (sr_denom < XRING_VPU_AV1_SUPERRES_DENOM_MIN ||
        sr_denom > XRING_VPU_AV1_SUPERRES_DENOM_MAX)
        return -EINVAL;

    if (p->cdfs_size < XRING_VPU_AV1_CDFS_BYTES)
        return -EINVAL;
    rc = xring_vpu_addr64_validate(p->cdfs_iova, p->cdfs_size,
                                   XRING_VPU_ENTROPY_IOVA_ALIGN, false);
    if (rc != 0)
        return rc;

    if (p->film_grain_enabled) {
        if (p->film_grain_size < XRING_VPU_AV1_FILM_GRAIN_BYTES)
            return -EINVAL;
        rc = xring_vpu_addr64_validate(p->film_grain_iova, p->film_grain_size,
                                       XRING_VPU_ENTROPY_IOVA_ALIGN, false);
        if (rc != 0)
            return rc;
    } else if (p->film_grain_iova != 0u) {
        rc = xring_vpu_addr64_validate(p->film_grain_iova, p->film_grain_size,
                                       XRING_VPU_ENTROPY_IOVA_ALIGN, false);
        if (rc != 0)
            return rc;
    }

    if (p->global_motion_enabled) {
        if (p->global_model_size < XRING_VPU_AV1_GLOBAL_MODEL_BYTES)
            return -EINVAL;
        rc = xring_vpu_addr64_validate(p->global_model_iova, p->global_model_size,
                                       XRING_VPU_ENTROPY_IOVA_ALIGN, false);
        if (rc != 0)
            return rc;
    } else if (p->global_model_iova != 0u) {
        rc = xring_vpu_addr64_validate(p->global_model_iova, p->global_model_size,
                                       XRING_VPU_ENTROPY_IOVA_ALIGN, false);
        if (rc != 0)
            return rc;
    }

    rc = encode_dec_common(&p->base, XRING_VPU_CODEC_AV1, img);
    if (rc != 0)
        return rc;

    /* VC9000D AV1 swreg[10]: 7-bit tile_cols [23:17] and 7-bit tile_rows [16:10] (1..64). */
    (void)xring_vpu_reg_image_set(img, XRING_VPU_SWREG_TILE_INFO,
                                  (((uint32_t)p->tile_cols & 0x7Fu) << 17) |
                                  (((uint32_t)p->tile_rows & 0x7Fu) << 10) |
                                  (((p->tile_cols > 1u || p->tile_rows > 1u) ? 1u : 0u) << 1));

    av1_ctrl = (((uint32_t)p->frame_type & 0x3u) << 29) |
               ((p->use_128x128_sb ? 1u : 0u) << 28) |
               ((p->enable_cdef ? 1u : 0u) << 27) |
               ((p->enable_restoration ? 1u : 0u) << 26) |
               ((p->enable_superres ? 1u : 0u) << 25) |
               (((uint32_t)sr_denom & 0x1Fu) << 20) |
               ((p->film_grain_enabled ? 1u : 0u) << 19) |
               ((p->global_motion_enabled ? 1u : 0u) << 18) |
               (((uint32_t)p->tile_rows & 0x7Fu) << 8) |
               ((uint32_t)p->tile_cols & 0x7Fu);
    (void)xring_vpu_reg_image_set(img, 14u, av1_ctrl);

    /* Standard Linux 6.18.33 matching AV1 entropy/grain/global DMA tables. */
    rc = set_addr64(img, 180u, p->cdfs_iova, XRING_VPU_ENTROPY_IOVA_ALIGN, false);
    if (rc != 0)
        return rc;
    rc = set_addr64(img, 182u, p->film_grain_iova, XRING_VPU_ENTROPY_IOVA_ALIGN,
                    !p->film_grain_enabled);
    if (rc != 0)
        return rc;
    rc = set_addr64(img, 184u, p->global_model_iova, XRING_VPU_ENTROPY_IOVA_ALIGN,
                    !p->global_motion_enabled);
    if (rc != 0)
        return rc;
    rc = set_addr64(img, XRING_VPU_SWREG_TILE_EDGE0_MSB, p->tile_edge0_iova, 16u, true);
    if (rc != 0)
        return rc;
    rc = set_addr64(img, XRING_VPU_SWREG_TILE_EDGE1_MSB, p->tile_edge1_iova, 16u, true);
    return rc;
}

XRING_VPU_API int xring_vpu_build_h264_job(struct xring_vpu_vcmd_builder *b,
                                           const struct xring_vpu_h264_params *p)
{
    struct xring_vpu_reg_image img;
    int rc;

    if (!b || !p)
        return -EINVAL;
    rc = xring_vpu_encode_h264_regs(p, &img);
    if (rc != 0)
        return rc;
    return finalize_dec_job(b, &p->base, &img);
}

XRING_VPU_API int xring_vpu_build_hevc_job(struct xring_vpu_vcmd_builder *b,
                                           const struct xring_vpu_hevc_params *p)
{
    struct xring_vpu_reg_image img;
    int rc;

    if (!b || !p)
        return -EINVAL;
    rc = xring_vpu_encode_hevc_regs(p, &img);
    if (rc != 0)
        return rc;
    return finalize_dec_job(b, &p->base, &img);
}

XRING_VPU_API int xring_vpu_build_vp9_job(struct xring_vpu_vcmd_builder *b,
                                          const struct xring_vpu_vp9_params *p)
{
    struct xring_vpu_reg_image img;
    int rc;

    if (!b || !p)
        return -EINVAL;
    rc = xring_vpu_encode_vp9_regs(p, &img);
    if (rc != 0)
        return rc;
    return finalize_dec_job(b, &p->base, &img);
}

XRING_VPU_API int xring_vpu_build_av1_job(struct xring_vpu_vcmd_builder *b,
                                          const struct xring_vpu_av1_params *p)
{
    struct xring_vpu_reg_image img;
    int rc;

    if (!b || !p)
        return -EINVAL;
    rc = xring_vpu_encode_av1_regs(p, &img);
    if (rc != 0)
        return rc;
    return finalize_dec_job(b, &p->base, &img);
}

/* Independent ITU-T H.264 Table E-1 / H.265 Table E.1 VUI encoder. */
XRING_VPU_API int xring_vpu_vui_encode(const struct xring_vpu_vui_params *vui,
                                       bool is_hevc,
                                       uint8_t *out_buf, size_t out_cap,
                                       size_t *out_bytes, uint32_t *out_bits)
{
    struct bit_writer bw;
    uint8_t primaries;
    uint8_t transfer;
    uint8_t matrix;
    int rc;

    if (!vui || !out_buf || !out_bytes || out_cap == 0u)
        return -EINVAL;

    switch (vui->color_space) {
    case XRING_VPU_COLOR_BT709:
        primaries = 1u; transfer = 1u; matrix = 1u;
        break;
    case XRING_VPU_COLOR_BT2020_PQ:
        primaries = 9u; transfer = 16u; matrix = 9u;
        break;
    case XRING_VPU_COLOR_BT2020_HLG:
        primaries = 9u; transfer = 18u; matrix = 9u;
        break;
    default:
        return -EINVAL;
    }

    if (vui->timing_info_present &&
        (vui->num_units_in_tick == 0u || vui->time_scale == 0u))
        return -EINVAL;

    memset(out_buf, 0, out_cap);
    bw.buf = out_buf;
    bw.cap_bytes = out_cap;
    bw.bit_pos = 0u;

    rc = bw_put_bits(&bw, 0u, 1u); /* aspect_ratio_info_present_flag */
    if (rc == 0) rc = bw_put_bits(&bw, 0u, 1u); /* overscan_info_present_flag */
    if (rc == 0) rc = bw_put_bits(&bw, 1u, 1u); /* video_signal_type_present_flag */
    if (rc == 0) rc = bw_put_bits(&bw, 5u, 3u); /* video_format = unspecified (5) */
    if (rc == 0) rc = bw_put_bits(&bw, vui->video_full_range ? 1u : 0u, 1u);
    if (rc == 0) rc = bw_put_bits(&bw, 1u, 1u); /* colour_description_present_flag */
    if (rc == 0) rc = bw_put_bits(&bw, primaries, 8u);
    if (rc == 0) rc = bw_put_bits(&bw, transfer, 8u);
    if (rc == 0) rc = bw_put_bits(&bw, matrix, 8u);
    if (rc == 0) rc = bw_put_bits(&bw, 0u, 1u); /* chroma_loc_info_present_flag */

    if (rc == 0 && is_hevc) {
        /* neutral_chroma, field_seq, frame_field_info, default_display_window */
        rc = bw_put_bits(&bw, 0u, 4u);
    }

    if (rc == 0)
        rc = bw_put_bits(&bw, vui->timing_info_present ? 1u : 0u, 1u);
    if (rc == 0 && vui->timing_info_present) {
        rc = bw_put_bits(&bw, vui->num_units_in_tick, 32u);
        if (rc == 0) rc = bw_put_bits(&bw, vui->time_scale, 32u);
        if (rc == 0) {
            if (is_hevc) {
                /* poc_proportional_to_timing_flag=0, vui_hrd_parameters_present_flag=0 */
                rc = bw_put_bits(&bw, 0u, 2u);
            } else {
                rc = bw_put_bits(&bw, vui->fixed_frame_rate ? 1u : 0u, 1u);
            }
        }
    }

    if (rc == 0) {
        if (is_hevc) {
            rc = bw_put_bits(&bw, 0u, 1u); /* bitstream_restriction_flag */
        } else {
            /* nal_hrd=0, vcl_hrd=0, pic_struct=0, bitstream_restriction=0 */
            rc = bw_put_bits(&bw, 0u, 4u);
        }
    }
    if (rc != 0)
        return rc;

    *out_bytes = (size_t)((bw.bit_pos + 7u) / 8u);
    if (out_bits)
        *out_bits = bw.bit_pos;
    return 0;
}

XRING_VPU_API int xring_vpu_vui_parse_bt709(const uint8_t *buf, size_t len,
                                            bool is_hevc,
                                            uint8_t *out_primaries,
                                            uint8_t *out_transfer,
                                            uint8_t *out_matrix,
                                            bool *out_full_range)
{
    struct bit_reader br;
    uint32_t flag = 0u;
    uint32_t vfmt = 0u;
    uint32_t full = 0u;
    uint32_t pri = 0u;
    uint32_t trc = 0u;
    uint32_t mat = 0u;
    uint32_t tail_bits;
    uint32_t timing = 0u;
    int rc;

    if (!buf || len < 5u || !out_primaries || !out_transfer || !out_matrix || !out_full_range)
        return -EINVAL;

    br.buf = buf;
    br.len_bytes = len;
    br.bit_pos = 0u;

    rc = br_get_bits(&br, 1u, &flag);
    if (rc != 0 || flag != 0u) return -EBADMSG; /* aspect_ratio */
    rc = br_get_bits(&br, 1u, &flag);
    if (rc != 0 || flag != 0u) return -EBADMSG; /* overscan */
    rc = br_get_bits(&br, 1u, &flag);
    if (rc != 0 || flag != 1u) return -EBADMSG; /* video_signal_type_present */
    rc = br_get_bits(&br, 3u, &vfmt);
    if (rc != 0 || vfmt > 5u) return -EBADMSG;
    rc = br_get_bits(&br, 1u, &full);
    if (rc != 0) return -EBADMSG;
    rc = br_get_bits(&br, 1u, &flag);
    if (rc != 0 || flag != 1u) return -EBADMSG; /* colour_description_present */
    rc = br_get_bits(&br, 8u, &pri);
    if (rc != 0) return -EBADMSG;
    rc = br_get_bits(&br, 8u, &trc);
    if (rc != 0) return -EBADMSG;
    rc = br_get_bits(&br, 8u, &mat);
    if (rc != 0) return -EBADMSG;
    rc = br_get_bits(&br, 1u, &flag);
    if (rc != 0 || flag != 0u) return -EBADMSG; /* chroma_loc */

    if (is_hevc) {
        rc = br_get_bits(&br, 4u, &flag);
        if (rc != 0) return -EBADMSG;
    }

    rc = br_get_bits(&br, 1u, &timing);
    if (rc != 0) return -EBADMSG;
    if (timing != 0u) {
        uint32_t units = 0u;
        uint32_t scale = 0u;
        rc = br_get_bits(&br, 32u, &units);
        if (rc != 0 || units == 0u) return -EBADMSG;
        rc = br_get_bits(&br, 32u, &scale);
        if (rc != 0 || scale == 0u) return -EBADMSG;
        rc = br_get_bits(&br, is_hevc ? 2u : 1u, &flag);
        if (rc != 0) return -EBADMSG;
        /* HEVC poc_proportional_to_timing / vui_hrd_parameters_present require extra syntax. */
        if (is_hevc && flag != 0u) return -EBADMSG;
    }

    tail_bits = is_hevc ? 1u : 4u;
    rc = br_get_bits(&br, tail_bits, &flag);
    if (rc != 0 || flag != 0u) return -EBADMSG;

    /* Reject excess trailing bytes or non-zero padding bits in final partial byte. */
    {
        size_t expected_len = (size_t)((br.bit_pos + 7u) / 8u);
        uint32_t rem_bits = (uint32_t)(expected_len * 8u) - br.bit_pos;
        if (len != expected_len)
            return -EBADMSG;
        if (rem_bits > 0u) {
            uint32_t pad = 0u;
            rc = br_get_bits(&br, rem_bits, &pad);
            if (rc != 0 || pad != 0u)
                return -EBADMSG;
        }
    }

    *out_primaries = (uint8_t)pri;
    *out_transfer = (uint8_t)trc;
    *out_matrix = (uint8_t)mat;
    *out_full_range = (full != 0u);
    return 0;
}

XRING_VPU_API int xring_vpu_venc_reg_wr_cfg_validate(
    const struct xring_vpu_venc_core_reg_wr_cfg *cfg,
    uint32_t core_io_size_bytes)
{
    uint32_t max_regs;

    if (!cfg || core_io_size_bytes < 4u)
        return -EINVAL;
    if (cfg->id >= XRING_VPU_VENC_MAX_CORE_ID)
        return -EINVAL;
    if (cfg->type >= XRING_VPU_VENC_MAX_CORE_TYPE)
        return -EINVAL;
    if ((XRING_VPU_VENC_CORE_TYPE_MASK & (1u << cfg->type)) == 0u)
        return -EINVAL;
    if (cfg->reg_num == 0u || cfg->reg_num > XRING_VPU_VENC_MAX_WRITE_REGS)
        return -EINVAL;
    max_regs = core_io_size_bytes >> 2;
    if ((uint64_t)cfg->reg_id + (uint64_t)cfg->reg_num > (uint64_t)max_regs)
        return -EOVERFLOW;
    return 0;
}

XRING_VPU_API int xring_vpu_venc_reg_wr_cfg_init(struct xring_vpu_venc_core_reg_wr_cfg *cfg,
                                                 uint32_t core_id,
                                                 uint32_t core_type,
                                                 uint32_t start_reg_id,
                                                 const uint32_t *vals,
                                                 uint32_t reg_num,
                                                 uint32_t core_io_size_bytes)
{
    struct xring_vpu_venc_core_reg_wr_cfg tmp;
    int rc;

    if (!cfg || !vals)
        return -EINVAL;
    if (reg_num == 0u || reg_num > XRING_VPU_VENC_MAX_WRITE_REGS)
        return -EINVAL;

    memset(&tmp, 0, sizeof(tmp));
    tmp.id = core_id;
    tmp.type = core_type;
    tmp.reg_num = reg_num;
    tmp.reg_id = start_reg_id;
    memcpy(tmp.regs, vals, (size_t)reg_num * sizeof(uint32_t));

    rc = xring_vpu_venc_reg_wr_cfg_validate(&tmp, core_io_size_bytes);
    if (rc != 0)
        return rc;
    *cfg = tmp;
    return 0;
}

/*
 * Minimal independent Apache-2.0/MIT VC8000E/VC9000E VCMD job packet builder.
 * Uses documented DT submodule offsets (main=0x1000, efbc=0x1c00, axife=0x2000)
 * and standard ITU-T VUI RBSP encoding with zero GPL code imported.
 */
XRING_VPU_API int xring_vpu_build_venc_job(struct xring_vpu_vcmd_builder *b,
                                           const struct xring_vpu_venc_params *p,
                                           uint8_t *vui_out, size_t vui_cap,
                                           size_t *vui_len)
{
    struct xring_vpu_reg_image img;
    uint8_t vui_local[32];
    size_t vui_sz = 0u;
    uint32_t vui_bits = 0u;
    uint32_t bpp;
    uint32_t min_stride;
    uint32_t ys;
    uint32_t cs;
    uint16_t main_off;
    uint16_t axife_off;
    size_t saved_len;
    uint32_t saved_cnt;
    bool saved_term;
    bool is_hevc;
    uint32_t vui_word0 = 0u;
    int rc;

    if (!b || !p)
        return -EINVAL;
    if (p->codec != XRING_VPU_ENC_H264 && p->codec != XRING_VPU_ENC_HEVC)
        return -EINVAL;
    if (p->width < 64u || p->width > XRING_VPU_PP0_MAX_WIDTH ||
        p->height < 64u || p->height > XRING_VPU_PP0_MAX_HEIGHT ||
        (p->width & 1u) != 0u || (p->height & 1u) != 0u)
        return -EINVAL;
    if (p->input_fmt != XRING_VPU_FMT_NV12 && p->input_fmt != XRING_VPU_FMT_P010)
        return -EINVAL;
    if (p->codec == XRING_VPU_ENC_H264 && p->input_fmt == XRING_VPU_FMT_P010)
        return -EINVAL;
    if (p->qp_min > 51u || p->qp_max > 51u || p->qp_min > p->qp_max ||
        p->qp_init < p->qp_min || p->qp_init > p->qp_max)
        return -EINVAL;
    if (p->bitrate_bps < 10000u || p->bitrate_bps > 240000000u)
        return -EINVAL;
    if (p->gop_size == 0u || p->gop_size > 600u)
        return -EINVAL;
    if (p->out_strm_cap < 4096u || p->out_strm_cap > XRING_VPU_STREAM_MAX_BYTES)
        return -EINVAL;

    bpp = (p->input_fmt == XRING_VPU_FMT_P010) ? 2u : 1u;
    min_stride = align16_u32(p->width) * bpp;
    ys = (p->input_ystride == 0u) ? ((min_stride + 127u) & ~127u) : p->input_ystride;
    cs = (p->input_cstride == 0u) ? ys : p->input_cstride;
    if (ys < min_stride || cs < min_stride || ys > 0xFFF0u || cs > 0xFFF0u ||
        (ys & 0xFu) != 0u || (cs & 0xFu) != 0u)
        return -EINVAL;

    {
        uint64_t y_span = (uint64_t)ys * align16_u32(p->height);
        uint64_t c_span = (uint64_t)cs * (align16_u32(p->height) / 2u);
        rc = xring_vpu_addr64_validate(p->in_y_iova, y_span, 16u, false);
        if (rc != 0)
            return rc;
        rc = xring_vpu_addr64_validate(p->in_c_iova, c_span, 16u, false);
        if (rc != 0)
            return rc;
        rc = xring_vpu_addr64_validate(p->recon_y_iova, y_span, 16u, false);
        if (rc != 0)
            return rc;
        rc = xring_vpu_addr64_validate(p->out_strm_iova, p->out_strm_cap, 16u, false);
        if (rc != 0)
            return rc;
        rc = xring_vpu_addr64_validate(p->status_iova, 128u, 8u, false);
        if (rc != 0)
            return rc;
        if (u64_ranges_overlap(p->in_y_iova, y_span, p->in_c_iova, c_span) ||
            u64_ranges_overlap(p->in_y_iova, y_span, p->recon_y_iova, y_span) ||
            u64_ranges_overlap(p->in_c_iova, c_span, p->recon_y_iova, y_span) ||
            u64_ranges_overlap(p->in_y_iova, y_span, p->out_strm_iova, p->out_strm_cap) ||
            u64_ranges_overlap(p->in_c_iova, c_span, p->out_strm_iova, p->out_strm_cap) ||
            u64_ranges_overlap(p->recon_y_iova, y_span, p->out_strm_iova, p->out_strm_cap) ||
            u64_ranges_overlap(p->status_iova, 128u, p->in_y_iova, y_span) ||
            u64_ranges_overlap(p->status_iova, 128u, p->in_c_iova, c_span) ||
            u64_ranges_overlap(p->status_iova, 128u, p->recon_y_iova, y_span) ||
            u64_ranges_overlap(p->status_iova, 128u, p->out_strm_iova, p->out_strm_cap))
            return -EINVAL;
    }

    is_hevc = (p->codec == XRING_VPU_ENC_HEVC);
    rc = xring_vpu_vui_encode(&p->vui, is_hevc, vui_local, sizeof(vui_local), &vui_sz, &vui_bits);
    if (rc != 0)
        return rc;
    if (vui_out) {
        if (vui_cap < vui_sz)
            return -ENOSPC;
        memcpy(vui_out, vui_local, vui_sz);
    }
    if (vui_len)
        *vui_len = vui_sz;

    main_off = (p->main_base_off == 0u) ? XRING_VPU_VENC_MAIN_OFF : p->main_base_off;
    axife_off = (p->axife_base_off == 0u) ? XRING_VPU_VENC_AXIFE0_OFF : p->axife_base_off;
    if (main_off == XRING_VPU_SUBMOD_NONE || (main_off & 0x3u) != 0u ||
        (uint32_t)main_off + 256u * 4u > 0xFFFCu)
        return -EINVAL;
    if (axife_off == XRING_VPU_SUBMOD_NONE || (axife_off & 0x3u) != 0u ||
        u64_ranges_overlap(axife_off, XRING_VPU_AXIFE_OFF_CHN_MASK + 4u, main_off, 256u * 4u))
        return -EINVAL;
    if (p->ufbc_input &&
        (u64_ranges_overlap(XRING_VPU_VENC_EFBC_OFF, 40u, main_off, 256u * 4u) ||
         u64_ranges_overlap(XRING_VPU_VENC_EFBC_OFF, 40u, axife_off, XRING_VPU_AXIFE_OFF_CHN_MASK + 4u)))
        return -EINVAL;

    xring_vpu_reg_image_init(&img);
    /* Independent canonical encoder job registers (see docs/PROTOCOL.md). */
    (void)xring_vpu_reg_image_set(&img, 4u,
                                  ((is_hevc ? 1u : 2u) << 28) |
                                  ((p->idr_frame ? 1u : 0u) << 27) |
                                  ((p->ufbc_input ? 1u : 0u) << 26) |
                                  ((p->input_fmt == XRING_VPU_FMT_P010 ? 1u : 0u) << 25));
    (void)xring_vpu_reg_image_set(&img, 5u,
                                  ((p->width & 0xFFFFu) << 16) | (p->height & 0xFFFFu));
    (void)xring_vpu_reg_image_set(&img, 6u,
                                  ((ys & 0xFFFFu) << 16) | (cs & 0xFFFFu));
    (void)xring_vpu_reg_image_set(&img, 7u, p->out_strm_cap);
    (void)set_addr64(&img, 8u, p->out_strm_iova, 16u, false);
    (void)set_addr64(&img, 10u, p->in_y_iova, 16u, false);
    (void)set_addr64(&img, 12u, p->in_c_iova, 16u, false);
    (void)set_addr64(&img, 14u, p->recon_y_iova, 16u, false);
    (void)xring_vpu_reg_image_set(&img, 16u,
                                  (((uint32_t)p->qp_init & 0x3Fu) << 16) |
                                  (((uint32_t)p->qp_min & 0x3Fu) << 8) |
                                  ((uint32_t)p->qp_max & 0x3Fu));
    (void)xring_vpu_reg_image_set(&img, 17u, p->bitrate_bps);
    (void)xring_vpu_reg_image_set(&img, 18u, p->gop_size);

    vui_word0 = ((uint32_t)vui_local[0] << 24) |
                ((uint32_t)vui_local[1] << 16) |
                ((uint32_t)vui_local[2] << 8) |
                (uint32_t)vui_local[3];
    (void)xring_vpu_reg_image_set(&img, 20u, vui_word0);
    (void)xring_vpu_reg_image_set(&img, 21u, vui_bits);

    saved_len = b->len_words;
    saved_cnt = b->insn_count;
    saved_term = b->terminated;

    /* VCMD v1.5.0 kernel-patched prologue RREG (vcx_vcmd_driver.c::_set_rreg_addr). */
    rc = xring_vpu_vcmd_emit_rreg(b, XRING_VCMD_REG_OFF_EXE_ID, 1u,
                                  p->status_iova + XRING_VCMD_REGBUF_OFF_EXE_ID,
                                  XRING_VCMD_ADDR_MODE_INC);
    if (rc == 0)
        rc = xring_vpu_axife_emit(b, axife_off, false);
    if (rc == 0 && p->ufbc_input)
        rc = xring_vpu_vcmd_emit_wreg1(b, XRING_VPU_VENC_EFBC_OFF, 0x00000001u);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_reg_bank(b, main_off, img.regs, img.dirty, 32u);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_wreg1(b, (uint32_t)main_off + 0x10u, img.regs[4] | 1u);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_stall(b, 0u, XRING_VCMD_VCE_FRAME_RDY_INT);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_rreg(b, main_off, 16u, p->status_iova,
                                      XRING_VCMD_ADDR_MODE_INC);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_clrint(b, XRING_VCMD_CLRINT_RW1C,
                                        (uint32_t)main_off + 0x04u, 0x00000005u);
    /* VCMD v1.5.0 kernel-patched epilogue RREG right before END. */
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_rreg(b, 0x0000u, XRING_VCMD_REG_NUM_READ, p->status_iova,
                                      XRING_VCMD_ADDR_MODE_INC);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_end(b);

    if (rc != 0) {
        b->len_words = saved_len;
        b->insn_count = saved_cnt;
        b->terminated = saved_term;
    }
    return rc;
}

XRING_VPU_API const char *xring_vpu_golden_profile_name(enum xring_vpu_golden_profile prof)
{
    switch (prof) {
    case XRING_VPU_GOLDEN_H264_1080P:      return "h264-1080p";
    case XRING_VPU_GOLDEN_HEVC_4K_P010:    return "hevc-4k-p010";
    case XRING_VPU_GOLDEN_HEVC_1440X810:   return "hevc-1440x810";
    case XRING_VPU_GOLDEN_VP9_1080X1920:   return "vp9-1080x1920";
    case XRING_VPU_GOLDEN_AV1_1080X1920:   return "av1-1080x1920";
    case XRING_VPU_GOLDEN_VENC_H264_BT709: return "venc-h264-bt709";
    case XRING_VPU_GOLDEN_VENC_HEVC_BT709: return "venc-hevc-bt709";
    default:                               return "unknown";
    }
}

XRING_VPU_API int xring_vpu_golden_profile_from_name(const char *name,
                                                     enum xring_vpu_golden_profile *out)
{
    int i;

    if (!name || !out)
        return -EINVAL;
    for (i = 0; i < (int)XRING_VPU_GOLDEN_MAX; i++) {
        enum xring_vpu_golden_profile p = (enum xring_vpu_golden_profile)i;
        if (strcmp(name, xring_vpu_golden_profile_name(p)) == 0) {
            *out = p;
            return 0;
        }
    }
    return -EINVAL;
}

XRING_VPU_API int xring_vpu_build_golden_profile(enum xring_vpu_golden_profile prof,
                                                 bool afbc_override,
                                                 bool secure_axife,
                                                 struct xring_vpu_vcmd_builder *b,
                                                 struct xring_vpu_ppu0_user_cfg *opt_ppu0,
                                                 uint8_t *opt_vui, size_t vui_cap,
                                                 size_t *opt_vui_len)
{
    if (!b)
        return -EINVAL;
    if (opt_vui_len)
        *opt_vui_len = 0u;
    if (opt_ppu0)
        memset(opt_ppu0, 0, sizeof(*opt_ppu0));

    switch (prof) {
    case XRING_VPU_GOLDEN_H264_1080P: {
        struct xring_vpu_h264_params p;
        memset(&p, 0, sizeof(p));
        p.base.codec = XRING_VPU_CODEC_H264;
        p.base.width = 1920u;
        p.base.height = 1080u;
        p.base.bit_depth = 8u;
        p.base.chroma_format = 1u;
        p.base.stream_len = 65536u;
        p.base.stream_iova = UINT64_C(0x0000000180001000);
        p.base.recon_y_iova = UINT64_C(0x0000000181000000);
        p.base.status_iova = UINT64_C(0x000000018F000000);
        p.base.enable_timeout = true;
        p.base.secure_axife = secure_axife;
        p.base.enable_pp0 = true;
        p.base.pp0.width = 1920u;
        p.base.pp0.height = 1080u;
        p.base.pp0.format = XRING_VPU_FMT_NV12;
        p.base.pp0.src_bit_depth = 8u;
        p.base.pp0.afbc_16x16 = afbc_override;
        p.base.pp0.stride_align = XRING_VPU_PP0_STRIDE_ALIGN_OHOS;
        p.base.pp0.y_iova = UINT64_C(0x0000000240000000);
        p.base.pp0.c_iova = UINT64_C(0x0000000240400000);
        p.profile_idc = 100u;
        p.level_idc = 41u;
        p.max_num_ref_frames = 4u;
        p.log2_max_frame_num = 8u;
        p.init_qp = 26u;
        p.entropy_coding_cabac = true;
        p.transform_8x8_mode = true;
        p.direct_8x8_inference = true;
        p.frame_mbs_only = true;
        p.num_slice_groups = 1u;
        p.dpb_iova[0] = UINT64_C(0x0000000190000000);
        p.dpb_iova[1] = UINT64_C(0x0000000190400000);
        p.dpb_iova[2] = UINT64_C(0x0000000190800000);
        p.dpb_iova[3] = UINT64_C(0x0000000190C00000);
        p.mv_iova = UINT64_C(0x0000000192000000);
        p.cabac_table_iova = UINT64_C(0x0000000192100000);
        if (opt_ppu0) {
            int rc = xring_vpu_ppu0_user_cfg_encode(&p.base.pp0, opt_ppu0);
            if (rc != 0)
                return rc;
        }
        return xring_vpu_build_h264_job(b, &p);
    }
    case XRING_VPU_GOLDEN_HEVC_4K_P010: {
        struct xring_vpu_hevc_params p;
        memset(&p, 0, sizeof(p));
        p.base.codec = XRING_VPU_CODEC_HEVC;
        p.base.width = 3840u;
        p.base.height = 2160u;
        p.base.bit_depth = 10u;
        p.base.chroma_format = 1u;
        p.base.stream_len = 262144u;
        p.base.stream_iova = UINT64_C(0x0000000310000000);
        p.base.recon_y_iova = UINT64_C(0x0000000320000000);
        p.base.status_iova = UINT64_C(0x00000003F0000000);
        p.base.enable_timeout = true;
        p.base.secure_axife = secure_axife;
        p.base.enable_pp0 = true;
        p.base.pp0.width = 3840u;
        p.base.pp0.height = 2160u;
        p.base.pp0.format = XRING_VPU_FMT_P010;
        p.base.pp0.src_bit_depth = 10u;
        p.base.pp0.afbc_16x16 = afbc_override;
        p.base.pp0.stride_align = XRING_VPU_PP0_STRIDE_ALIGN_OHOS;
        p.base.pp0.y_iova = UINT64_C(0x0000000480000000);
        p.base.pp0.c_iova = UINT64_C(0x0000000482000000);
        p.profile_idc = 2u;
        p.level_idc = 153u; /* Level 5.1 (4K60) */
        p.log2_min_cb_size = 3u;
        p.log2_diff_max_min_cb = 3u;
        p.log2_min_tb_size = 2u;
        p.tiles_enabled = true;
        p.tile_cols = 4u;
        p.tile_rows = 2u;
        p.max_dec_pic_buffering = 6u;
        p.sao_enabled = true;
        p.amp_enabled = true;
        p.strong_intra_smooth = true;
        p.tile_edge0_iova = UINT64_C(0x0000000330000000);
        p.tile_edge1_iova = UINT64_C(0x0000000330100000);
        if (opt_ppu0) {
            int rc = xring_vpu_ppu0_user_cfg_encode(&p.base.pp0, opt_ppu0);
            if (rc != 0)
                return rc;
        }
        return xring_vpu_build_hevc_job(b, &p);
    }
    case XRING_VPU_GOLDEN_HEVC_1440X810: {
        /* R3.7 regression case: non-128B width 1440x810 -> sb=1536, coded_h=816, size=1880064. */
        struct xring_vpu_hevc_params p;
        memset(&p, 0, sizeof(p));
        p.base.codec = XRING_VPU_CODEC_HEVC;
        p.base.width = 1440u;
        p.base.height = 810u;
        p.base.bit_depth = 10u;
        p.base.chroma_format = 1u;
        p.base.stream_len = 49152u;
        p.base.stream_iova = UINT64_C(0x0000000210000000);
        p.base.recon_y_iova = UINT64_C(0x0000000211000000);
        p.base.status_iova = UINT64_C(0x000000021F000000);
        p.base.enable_timeout = true;
        p.base.secure_axife = secure_axife;
        p.base.enable_pp0 = true;
        p.base.pp0.width = 1440u;
        p.base.pp0.height = 810u;
        p.base.pp0.format = XRING_VPU_FMT_NV12;
        p.base.pp0.src_bit_depth = 10u;
        p.base.pp0.cut_8bits = true; /* verifies PPU0_CUT_8BITS @ 0x114 */
        p.base.pp0.afbc_16x16 = afbc_override;
        p.base.pp0.stride_align = XRING_VPU_PP0_STRIDE_ALIGN_OHOS;
        p.base.pp0.y_iova = UINT64_C(0x0000000260000000);
        p.base.pp0.c_iova = UINT64_C(0x0000000260200000);
        p.profile_idc = 2u;
        p.level_idc = 120u;
        p.log2_min_cb_size = 3u;
        p.log2_diff_max_min_cb = 3u;
        p.log2_min_tb_size = 2u;
        p.tile_cols = 1u;
        p.tile_rows = 1u;
        p.max_dec_pic_buffering = 4u;
        p.sao_enabled = true;
        if (opt_ppu0) {
            int rc = xring_vpu_ppu0_user_cfg_encode(&p.base.pp0, opt_ppu0);
            if (rc != 0)
                return rc;
        }
        return xring_vpu_build_hevc_job(b, &p);
    }
    case XRING_VPU_GOLDEN_VP9_1080X1920: {
        /* R3.7 portrait case: 1080x1920 -> coded 1088x1920, sb=1152, size=3317760. */
        struct xring_vpu_vp9_params p;
        memset(&p, 0, sizeof(p));
        p.base.codec = XRING_VPU_CODEC_VP9;
        p.base.width = 1080u;
        p.base.height = 1920u;
        p.base.bit_depth = 8u;
        p.base.chroma_format = 1u;
        p.base.stream_len = 81920u;
        p.base.stream_iova = UINT64_C(0x0000000510000000);
        p.base.recon_y_iova = UINT64_C(0x0000000512000000);
        p.base.status_iova = UINT64_C(0x000000051F000000);
        p.base.enable_timeout = true;
        p.base.secure_axife = secure_axife;
        p.base.enable_pp0 = true;
        p.base.pp0.width = 1080u;
        p.base.pp0.height = 1920u;
        p.base.pp0.format = XRING_VPU_FMT_NV12;
        p.base.pp0.src_bit_depth = 8u;
        p.base.pp0.afbc_16x16 = afbc_override;
        p.base.pp0.stride_align = XRING_VPU_PP0_STRIDE_ALIGN_OHOS;
        p.base.pp0.y_iova = UINT64_C(0x0000000540000000);
        p.base.pp0.c_iova = UINT64_C(0x0000000540400000);
        p.profile = 0u;
        p.keyframe = true;
        p.loop_filter_delta_enabled = true;
        p.loop_filter_level = 20u;
        p.sharpness_level = 1u;
        p.ref_deltas[0] = 1;
        p.ref_deltas[1] = 0;
        p.ref_deltas[2] = -1;
        p.ref_deltas[3] = -1;
        p.log2_tile_cols = 1u;
        p.log2_tile_rows = 0u;
        p.probs_iova = UINT64_C(0x0000000518000000);
        p.probs_size = XRING_VPU_VP9_ALL_PROBS_BYTES;
        p.tile_edge0_iova = UINT64_C(0x0000000518100000);
        p.tile_edge1_iova = UINT64_C(0x0000000518200000);
        if (opt_ppu0) {
            int rc = xring_vpu_ppu0_user_cfg_encode(&p.base.pp0, opt_ppu0);
            if (rc != 0)
                return rc;
        }
        return xring_vpu_build_vp9_job(b, &p);
    }
    case XRING_VPU_GOLDEN_AV1_1080X1920: {
        struct xring_vpu_av1_params p;
        memset(&p, 0, sizeof(p));
        p.base.codec = XRING_VPU_CODEC_AV1;
        p.base.width = 1080u;
        p.base.height = 1920u;
        p.base.bit_depth = 8u;
        p.base.chroma_format = 1u;
        p.base.stream_len = 98304u;
        p.base.stream_iova = UINT64_C(0x0000000610000000);
        p.base.recon_y_iova = UINT64_C(0x0000000612000000);
        p.base.status_iova = UINT64_C(0x000000061F000000);
        p.base.enable_timeout = true;
        p.base.secure_axife = secure_axife;
        p.base.enable_pp0 = true;
        p.base.pp0.width = 1080u;
        p.base.pp0.height = 1920u;
        p.base.pp0.format = XRING_VPU_FMT_NV12;
        p.base.pp0.src_bit_depth = 8u;
        p.base.pp0.afbc_16x16 = afbc_override;
        p.base.pp0.stride_align = XRING_VPU_PP0_STRIDE_ALIGN_OHOS;
        p.base.pp0.y_iova = UINT64_C(0x0000000640000000);
        p.base.pp0.c_iova = UINT64_C(0x0000000640400000);
        p.seq_profile = 0u;
        p.frame_type = 0u;
        p.use_128x128_sb = true;
        p.enable_cdef = true;
        p.enable_restoration = true;
        p.tile_cols = 2u;
        p.tile_rows = 2u;
        p.film_grain_enabled = true;
        p.global_motion_enabled = true;
        p.cdfs_iova = UINT64_C(0x0000000618000000);
        p.cdfs_size = XRING_VPU_AV1_CDFS_BYTES;
        p.film_grain_iova = UINT64_C(0x0000000618010000);
        p.film_grain_size = XRING_VPU_AV1_FILM_GRAIN_BYTES;
        p.global_model_iova = UINT64_C(0x0000000618020000);
        p.global_model_size = XRING_VPU_AV1_GLOBAL_MODEL_BYTES;
        p.tile_edge0_iova = UINT64_C(0x0000000618100000);
        p.tile_edge1_iova = UINT64_C(0x0000000618200000);
        if (opt_ppu0) {
            int rc = xring_vpu_ppu0_user_cfg_encode(&p.base.pp0, opt_ppu0);
            if (rc != 0)
                return rc;
        }
        return xring_vpu_build_av1_job(b, &p);
    }
    case XRING_VPU_GOLDEN_VENC_H264_BT709:
    case XRING_VPU_GOLDEN_VENC_HEVC_BT709: {
        struct xring_vpu_venc_params p;
        memset(&p, 0, sizeof(p));
        p.codec = (prof == XRING_VPU_GOLDEN_VENC_HEVC_BT709)
                      ? XRING_VPU_ENC_HEVC
                      : XRING_VPU_ENC_H264;
        p.width = 1920u;
        p.height = 1080u;
        p.input_fmt = XRING_VPU_FMT_NV12;
        p.qp_init = 24u;
        p.qp_min = 12u;
        p.qp_max = 46u;
        p.bitrate_bps = 12000000u;
        p.gop_size = 60u;
        p.idr_frame = true;
        p.ufbc_input = afbc_override;
        p.in_y_iova = UINT64_C(0x0000000710000000);
        p.in_c_iova = UINT64_C(0x0000000710400000);
        p.recon_y_iova = UINT64_C(0x0000000711000000);
        p.out_strm_iova = UINT64_C(0x0000000720000000);
        p.out_strm_cap = 2u * 1024u * 1024u;
        p.status_iova = UINT64_C(0x000000072F000000);
        p.vui.color_space = XRING_VPU_COLOR_BT709;
        p.vui.video_full_range = false;
        p.vui.timing_info_present = true;
        p.vui.num_units_in_tick = 1u;
        p.vui.time_scale = (p.codec == XRING_VPU_ENC_H264) ? 120u : 60u;
        p.vui.fixed_frame_rate = true;
        return xring_vpu_build_venc_job(b, &p, opt_vui, vui_cap, opt_vui_len);
    }
    default:
        return -EINVAL;
    }
}
