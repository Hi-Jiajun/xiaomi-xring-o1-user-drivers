/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_pp0.c - Dual-layer XRING O1 VC9000D PP0 encoder:
 *   Layer A: PpUnitConfig user-space layout (PPU0_YSTRIDE=0x034, CSTRIDE=0x038,
 *            STRIDE_USER=0x03c, OUT_P010=0x0f8, CUT_8BITS=0x114).
 *   Layer B: 32-register hardware vc9000d_pp0 swreg bank (swreg 354..417).
 */
#include "xring_vpu_pp0.h"

#include <errno.h>
#include <string.h>

/* Canonical 32 hardware swreg indices in VC9000D PP0 channel bank. */
static const uint16_t k_pp0_swregs[XRING_VPU_PP0_REG_COUNT] = {
    354u,
    362u, 363u,
    368u, 369u, 370u, 371u,
    384u, 385u, 386u, 387u, 388u, 389u, 390u, 391u, 392u,
    393u, 394u, 395u, 396u, 397u, 398u, 399u, 400u, 401u, 402u,
    404u,
    412u,
    414u, 415u, 416u, 417u
};

_Static_assert(sizeof(k_pp0_swregs) / sizeof(k_pp0_swregs[0]) == XRING_VPU_PP0_REG_COUNT,
               "k_pp0_swregs must contain exactly 32 registers");

static bool is_pow2_u32(uint32_t v)
{
    return v != 0u && (v & (v - 1u)) == 0u;
}

static int align_up_u64(uint64_t v, uint64_t align, uint64_t *out)
{
    uint64_t mask;

    if (align == 0u || (align & (align - 1u)) != 0u)
        return -EINVAL;
    mask = align - 1u;
    if (UINT64_MAX - v < mask)
        return -EOVERFLOW;
    *out = (v + mask) & ~mask;
    return 0;
}

static bool ranges_overlap(uint64_t a_start, uint64_t a_len,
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

static int set_slot(struct xring_vpu_pp0_regblk *blk, uint16_t swreg, uint32_t val)
{
    size_t i;

    for (i = 0u; i < XRING_VPU_PP0_REG_COUNT; i++) {
        if (blk->swreg[i] == swreg) {
            blk->value[i] = val;
            return 0;
        }
    }
    return -EINVAL;
}

static int get_slot(const struct xring_vpu_pp0_regblk *blk, uint16_t swreg, uint32_t *out)
{
    size_t i;

    for (i = 0u; i < XRING_VPU_PP0_REG_COUNT; i++) {
        if (blk->swreg[i] == swreg) {
            *out = blk->value[i];
            return 0;
        }
    }
    return -EINVAL;
}

static void write_le32_pp(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static int resolve_crop_and_depth(const struct xring_vpu_pp0_params *p,
                                  uint32_t *out_crop_w, uint32_t *out_crop_h,
                                  uint32_t *out_w, uint32_t *out_h,
                                  uint8_t *out_src_depth)
{
    uint32_t cw;
    uint32_t ch;
    uint32_t ow;
    uint32_t oh;
    uint8_t depth;

    if (!p)
        return -EINVAL;
    if (p->width < XRING_VPU_PP0_MIN_WIDTH || p->width > XRING_VPU_PP0_MAX_WIDTH ||
        p->height < XRING_VPU_PP0_MIN_HEIGHT || p->height > XRING_VPU_PP0_MAX_HEIGHT)
        return -EINVAL;
    if ((p->width & 1u) != 0u || (p->height & 1u) != 0u)
        return -EINVAL;

    if (p->format != XRING_VPU_FMT_NV12 && p->format != XRING_VPU_FMT_P010)
        return -EINVAL;
    if (p->format == XRING_VPU_FMT_P010 && p->cut_8bits)
        return -EINVAL;

    depth = p->src_bit_depth;
    if (depth == 0u)
        depth = (p->format == XRING_VPU_FMT_P010 || p->cut_8bits) ? 10u : 8u;
    if (depth != 8u && depth != 10u)
        return -EINVAL;
    if (p->format == XRING_VPU_FMT_P010 && depth != 10u)
        return -EINVAL;
    if (p->cut_8bits && depth != 10u)
        return -EINVAL;

    if ((p->crop_x & 1u) != 0u || (p->crop_y & 1u) != 0u)
        return -EINVAL;
    if (p->crop_x >= p->width || p->crop_y >= p->height)
        return -EINVAL;

    cw = (p->crop_w == 0u) ? (p->width - p->crop_x) : p->crop_w;
    ch = (p->crop_h == 0u) ? (p->height - p->crop_y) : p->crop_h;
    if (cw < XRING_VPU_PP0_MIN_WIDTH || ch < XRING_VPU_PP0_MIN_HEIGHT ||
        (cw & 1u) != 0u || (ch & 1u) != 0u)
        return -EINVAL;
    if (cw > p->width - p->crop_x || ch > p->height - p->crop_y)
        return -EINVAL;

    ow = (p->out_width == 0u) ? cw : p->out_width;
    oh = (p->out_height == 0u) ? ch : p->out_height;
    if (ow < XRING_VPU_PP0_MIN_WIDTH || ow > XRING_VPU_PP0_MAX_WIDTH ||
        oh < XRING_VPU_PP0_MIN_HEIGHT || oh > XRING_VPU_PP0_MAX_HEIGHT)
        return -EINVAL;
    if ((ow & 1u) != 0u || (oh & 1u) != 0u)
        return -EINVAL;
    /* VC9000D PP0 performs 1:1 or downscale up to 8x; reject unsupported upscale. */
    if (ow > cw || oh > ch)
        return -EINVAL;
    if (cw > ow * 8u || ch > oh * 8u)
        return -EINVAL;

    *out_crop_w = cw;
    *out_crop_h = ch;
    *out_w = ow;
    *out_h = oh;
    *out_src_depth = depth;
    return 0;
}

XRING_VPU_API const uint16_t *xring_vpu_pp0_swreg_table(size_t *out_count)
{
    if (out_count)
        *out_count = XRING_VPU_PP0_REG_COUNT;
    return k_pp0_swregs;
}

XRING_VPU_API int xring_vpu_pp0_calc_layout(const struct xring_vpu_pp0_params *p,
                                            struct xring_vpu_pp0_layout *out)
{
    uint32_t crop_w;
    uint32_t crop_h;
    uint32_t out_w;
    uint32_t out_h;
    uint8_t src_depth;
    uint64_t cw_u64;
    uint64_t ch_u64;
    uint64_t out_cw_u64;
    uint64_t out_ch_u64;
    uint32_t align;
    uint32_t bpp;
    uint64_t min_row;
    uint64_t auto_stride;
    uint32_t ys;
    uint32_t cs;
    uint64_t y_bytes;
    uint64_t c_bytes;
    uint64_t total;
    int rc;

    if (!p || !out)
        return -EINVAL;
    rc = resolve_crop_and_depth(p, &crop_w, &crop_h, &out_w, &out_h, &src_depth);
    if (rc != 0)
        return rc;
    (void)src_depth;

    if (p->coded_width == 0u) {
        rc = align_up_u64(p->width, XRING_VPU_PP0_HEIGHT_ALIGN_MACRO, &cw_u64);
        if (rc != 0)
            return rc;
    } else {
        cw_u64 = p->coded_width;
        if (cw_u64 < p->width || cw_u64 > XRING_VPU_PP0_MAX_WIDTH ||
            (cw_u64 % XRING_VPU_PP0_HEIGHT_ALIGN_MACRO) != 0u)
            return -EINVAL;
    }
    if (p->coded_height == 0u) {
        rc = align_up_u64(p->height, XRING_VPU_PP0_HEIGHT_ALIGN_MACRO, &ch_u64);
        if (rc != 0)
            return rc;
    } else {
        ch_u64 = p->coded_height;
        if (ch_u64 < p->height || ch_u64 > XRING_VPU_PP0_MAX_HEIGHT ||
            (ch_u64 % XRING_VPU_PP0_HEIGHT_ALIGN_MACRO) != 0u)
            return -EINVAL;
    }

    if (out_w == p->width) {
        out_cw_u64 = cw_u64;
    } else {
        rc = align_up_u64(out_w, XRING_VPU_PP0_HEIGHT_ALIGN_MACRO, &out_cw_u64);
        if (rc != 0)
            return rc;
    }
    if (out_h == p->height) {
        out_ch_u64 = ch_u64;
    } else {
        rc = align_up_u64(out_h, XRING_VPU_PP0_HEIGHT_ALIGN_MACRO, &out_ch_u64);
        if (rc != 0)
            return rc;
    }

    align = (p->stride_align == 0u) ? XRING_VPU_PP0_STRIDE_ALIGN_OHOS : p->stride_align;
    if (!is_pow2_u32(align) || align < XRING_VPU_PP0_STRIDE_ALIGN_HW_MIN || align > 4096u)
        return -EINVAL;

    bpp = (p->format == XRING_VPU_FMT_P010) ? 2u : 1u;
    min_row = out_cw_u64 * (uint64_t)bpp;
    rc = align_up_u64(min_row, align, &auto_stride);
    if (rc != 0 || auto_stride > 0xFFF0u)
        return -EOVERFLOW;

    if (p->user_ystride != 0u) {
        if ((uint64_t)p->user_ystride < min_row ||
            (p->user_ystride % XRING_VPU_PP0_STRIDE_ALIGN_HW_MIN) != 0u ||
            p->user_ystride > 0xFFF0u)
            return -EINVAL;
        ys = p->user_ystride;
    } else {
        ys = (uint32_t)auto_stride;
    }

    if (p->user_cstride != 0u) {
        if ((uint64_t)p->user_cstride < min_row ||
            (p->user_cstride % XRING_VPU_PP0_STRIDE_ALIGN_HW_MIN) != 0u ||
            p->user_cstride > 0xFFF0u)
            return -EINVAL;
        cs = p->user_cstride;
    } else {
        cs = ys;
    }

    y_bytes = (uint64_t)ys * out_ch_u64;
    c_bytes = (uint64_t)cs * (out_ch_u64 / 2u);
    if (UINT64_MAX - y_bytes < c_bytes)
        return -EOVERFLOW;
    total = y_bytes + c_bytes;

    memset(out, 0, sizeof(*out));
    out->coded_width = (uint32_t)cw_u64;
    out->coded_height = (uint32_t)ch_u64;
    out->out_width = out_w;
    out->out_height = out_h;
    out->ystride = ys;
    out->cstride = cs;
    /* Explicitly assert PPU0_STRIDE_USER (0x03c) whenever user/OHOS 128B stride applies. */
    out->stride_user = (ys != (uint32_t)min_row || cs != (uint32_t)min_row ||
                        p->user_ystride != 0u || p->user_cstride != 0u ||
                        align >= XRING_VPU_PP0_STRIDE_ALIGN_OHOS) ? 1u : 0u;
    out->y_plane_bytes = y_bytes;
    out->c_plane_bytes = c_bytes;

    if (p->afbc_16x16) {
        uint64_t bx;
        uint64_t by;
        uint64_t hdr;
        uint64_t body_off;

        bx = out_cw_u64 / XRING_VPU_PP0_AFBC_BLOCK_W;
        by = out_ch_u64 / XRING_VPU_PP0_AFBC_BLOCK_H;
        hdr = bx * by * XRING_VPU_PP0_AFBC_HDR_BYTES_BLK;
        rc = align_up_u64(hdr, XRING_VPU_PP0_AFBC_BODY_ALIGN, &body_off);
        if (rc != 0)
            return rc;
        if (UINT64_MAX - body_off < total)
            return -EOVERFLOW;
        out->afbc_blocks_x = (uint32_t)bx;
        out->afbc_blocks_y = (uint32_t)by;
        out->afbc_header_bytes = hdr;
        out->afbc_body_offset = body_off;
        out->total_bytes = body_off + total;
    } else {
        out->total_bytes = total;
    }
    return 0;
}

XRING_VPU_API int xring_vpu_ppu0_user_cfg_encode(const struct xring_vpu_pp0_params *p,
                                                 struct xring_vpu_ppu0_user_cfg *out_cfg)
{
    struct xring_vpu_pp0_layout lay;
    uint32_t crop_w;
    uint32_t crop_h;
    uint32_t out_w;
    uint32_t out_h;
    uint8_t src_depth;
    int rc;

    if (!p || !out_cfg)
        return -EINVAL;
    rc = resolve_crop_and_depth(p, &crop_w, &crop_h, &out_w, &out_h, &src_depth);
    if (rc != 0)
        return rc;
    (void)src_depth;
    rc = xring_vpu_pp0_calc_layout(p, &lay);
    if (rc != 0)
        return rc;

    memset(out_cfg, 0, sizeof(*out_cfg));
    out_cfg->enabled = 1u;
    out_cfg->tiled_e = p->tiled ? 1u : 0u;
    out_cfg->ystride = lay.ystride;         /* +0x034 */
    out_cfg->cstride = lay.cstride;         /* +0x038 */
    out_cfg->stride_user = lay.stride_user; /* +0x03c */
    out_cfg->out_afbc_16x16 = p->afbc_16x16 ? 1u : 0u;
    if (out_w != crop_w || out_h != crop_h) {
        out_cfg->scale_width = out_w;       /* +0x0c8 (actual scale width, never stride!) */
        out_cfg->scale_height = out_h;      /* +0x0cc (actual scale height, never stride!) */
    }
    out_cfg->out_p010 = (p->format == XRING_VPU_FMT_P010) ? 1u : 0u; /* +0x0f8 */
    out_cfg->out_i010 = 0u;                                          /* +0x100 (never cut_8bits!) */
    out_cfg->cut_8bits = p->cut_8bits ? 1u : 0u;                     /* +0x114 */
    return 0;
}

XRING_VPU_API int xring_vpu_ppu0_user_cfg_validate(const struct xring_vpu_ppu0_user_cfg *cfg)
{
    if (!cfg)
        return -EINVAL;
    if (cfg->enabled > 1u || cfg->tiled_e > 1u || cfg->stride_user > 1u ||
        cfg->out_afbc_16x16 > 1u || cfg->out_p010 > 1u || cfg->out_i010 > 1u ||
        cfg->cut_8bits > 1u)
        return -EINVAL;
    if (cfg->enabled == 0u)
        return 0;
    if (cfg->out_p010 != 0u && cfg->cut_8bits != 0u)
        return -EINVAL;
    if (cfg->out_p010 != 0u && cfg->out_i010 != 0u)
        return -EINVAL;
    if (cfg->ystride < XRING_VPU_PP0_STRIDE_ALIGN_HW_MIN || cfg->ystride > 0xFFF0u ||
        (cfg->ystride % XRING_VPU_PP0_STRIDE_ALIGN_HW_MIN) != 0u)
        return -EINVAL;
    if (cfg->cstride < XRING_VPU_PP0_STRIDE_ALIGN_HW_MIN || cfg->cstride > 0xFFF0u ||
        (cfg->cstride % XRING_VPU_PP0_STRIDE_ALIGN_HW_MIN) != 0u)
        return -EINVAL;
    if (cfg->scale_width != 0u &&
        (cfg->scale_width < XRING_VPU_PP0_MIN_WIDTH || cfg->scale_width > XRING_VPU_PP0_MAX_WIDTH ||
         (cfg->scale_width & 1u) != 0u))
        return -EINVAL;
    if (cfg->scale_height != 0u &&
        (cfg->scale_height < XRING_VPU_PP0_MIN_HEIGHT || cfg->scale_height > XRING_VPU_PP0_MAX_HEIGHT ||
         (cfg->scale_height & 1u) != 0u))
        return -EINVAL;
    return 0;
}

XRING_VPU_API int xring_vpu_ppu0_user_cfg_to_bytes(const struct xring_vpu_ppu0_user_cfg *cfg,
                                                   uint8_t *out, size_t out_cap)
{
    uint32_t words[XRING_VPU_PPU0_USER_CFG_SIZE / 4u];
    size_t i;
    int rc;

    if (!cfg || !out)
        return -EINVAL;
    if (out_cap < XRING_VPU_PPU0_USER_CFG_SIZE)
        return -ENOSPC;
    rc = xring_vpu_ppu0_user_cfg_validate(cfg);
    if (rc != 0)
        return rc;

    memcpy(words, cfg, sizeof(words));
    for (i = 0u; i < sizeof(words) / sizeof(words[0]); i++)
        write_le32_pp(&out[i * 4u], words[i]);
    return 0;
}

XRING_VPU_API int xring_vpu_pp0_encode_regs(const struct xring_vpu_pp0_params *p,
                                            struct xring_vpu_pp0_regblk *out_blk,
                                            struct xring_vpu_pp0_layout *out_layout)
{
    struct xring_vpu_pp0_layout lay;
    struct xring_vpu_pp0_regblk blk;
    uint32_t crop_w;
    uint32_t crop_h;
    uint32_t out_w;
    uint32_t out_h;
    uint8_t src_depth;
    uint32_t gctrl = 0u;
    uint32_t chctrl = 0u;
    uint32_t h_ratio;
    uint32_t v_ratio;
    uint32_t y_span;
    size_t i;
    int rc;

    if (!p || !out_blk)
        return -EINVAL;
    rc = resolve_crop_and_depth(p, &crop_w, &crop_h, &out_w, &out_h, &src_depth);
    if (rc != 0)
        return rc;
    rc = xring_vpu_pp0_calc_layout(p, &lay);
    if (rc != 0)
        return rc;

    if (p->afbc_16x16) {
        rc = xring_vpu_addr64_validate(p->y_iova, lay.afbc_header_bytes,
                                       XRING_VPU_PP0_AFBC_BODY_ALIGN, false);
        if (rc != 0)
            return rc;
        rc = xring_vpu_addr64_validate(p->c_iova, lay.y_plane_bytes + lay.c_plane_bytes,
                                       XRING_VPU_PP0_AFBC_BODY_ALIGN, false);
        if (rc != 0)
            return rc;
        if (ranges_overlap(p->y_iova, lay.afbc_header_bytes,
                           p->c_iova, lay.y_plane_bytes + lay.c_plane_bytes))
            return -EINVAL;
    } else {
        rc = xring_vpu_addr64_validate(p->y_iova, lay.y_plane_bytes,
                                       XRING_VPU_PP0_IOVA_ALIGN, false);
        if (rc != 0)
            return rc;
        rc = xring_vpu_addr64_validate(p->c_iova, lay.c_plane_bytes,
                                       XRING_VPU_PP0_IOVA_ALIGN, false);
        if (rc != 0)
            return rc;
        if (ranges_overlap(p->y_iova, lay.y_plane_bytes, p->c_iova, lay.c_plane_bytes))
            return -EINVAL;
    }

    if (p->aux_iova != 0u) {
        rc = xring_vpu_addr64_validate(p->aux_iova, 64u, XRING_VPU_PP0_IOVA_ALIGN, false);
        if (rc != 0)
            return rc;
    }

    memset(&blk, 0, sizeof(blk));
    for (i = 0u; i < XRING_VPU_PP0_REG_COUNT; i++)
        blk.swreg[i] = k_pp0_swregs[i];

    gctrl = XRING_VPU_PP0_GCTRL_ENABLE;
    if (lay.stride_user)
        gctrl |= XRING_VPU_PP0_GCTRL_STRIDE_USER;
    if (p->afbc_16x16)
        gctrl |= XRING_VPU_PP0_GCTRL_AFBC_EN;
    if (p->cut_8bits)
        gctrl |= XRING_VPU_PP0_GCTRL_CUT_8BITS;
    gctrl |= ((uint32_t)(src_depth & 0x1Fu) << 23);

    if (p->format == XRING_VPU_FMT_P010)
        chctrl |= XRING_VPU_PP0_CHCTRL_OUT_P010;
    if (p->afbc_16x16)
        chctrl |= XRING_VPU_PP0_CHCTRL_AFBC_16X16;
    if (p->tiled)
        chctrl |= XRING_VPU_PP0_CHCTRL_TILED;
    chctrl |= (((uint32_t)(p->format & 0x7u)) << 7);

    /* 8.16 fixed-point downscale ratio (0x010000 for 1:1, max 8x = 0x080000). */
    h_ratio = (uint32_t)(((uint64_t)crop_w << 16) / (uint64_t)out_w) & 0x00FFFFFFu;
    v_ratio = (uint32_t)(((uint64_t)crop_h << 16) / (uint64_t)out_h) & 0x00FFFFFFu;
    y_span = (lay.afbc_body_offset <= 0xFFFFFFFFu) ? (uint32_t)lay.afbc_body_offset : 0xFFFFFFFFu;

    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_GLOBAL_CTRL, gctrl);
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_AUX_MSB, (uint32_t)(p->aux_iova >> 32));
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_AUX_LSB, (uint32_t)(p->aux_iova & 0xFFFFFFFFu));
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_IN_WIN,
                   ((p->width & 0xFFFFu) << 16) | (p->height & 0xFFFFu));
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_CROP_DIM,
                   ((crop_w & 0xFFFFu) << 16) | (crop_h & 0xFFFFu));
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_SCALE_DIM,
                   ((out_w & 0xFFFFu) << 16) | (out_h & 0xFFFFu));
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_SCALE_STEP,
                   ((((lay.coded_width >> 4) - 1u) & 0xFFFu) << 18) |
                   (((lay.coded_height >> 4) - 1u) & 0x1FFu));
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_CH_CTRL, chctrl);
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_Y_MSB, (uint32_t)(p->y_iova >> 32));
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_Y_LSB, (uint32_t)(p->y_iova & 0xFFFFFFFFu));
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_C_MSB, (uint32_t)(p->c_iova >> 32));
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_C_LSB, (uint32_t)(p->c_iova & 0xFFFFFFFFu));
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_AUX2_MSB, 0u);
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_AUX2_LSB, y_span);
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_AFBC_CTRL,
                   ((lay.afbc_blocks_x & 0xFFFFu) << 16) | (lay.afbc_blocks_y & 0xFFFFu));
    /* Store (out_w - 1) and (out_h - 1) in 13-bit fields so 8192 encodes cleanly as 8191. */
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_OUT_DIM,
                   XRING_VPU_PP0_OUTDIM_ENABLE |
                   (((out_w - 1u) & 0x1FFFu) << 16) | ((out_h - 1u) & 0x1FFFu));
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_STRIDE,
                   ((lay.ystride & 0xFFFFu) << 16) | (lay.cstride & 0xFFFFu));
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_FMT_ATTR,
                   (((uint32_t)(p->format == XRING_VPU_FMT_P010 ? 10u : 8u)) << 16) |
                   (((uint32_t)(p->format == XRING_VPU_FMT_P010 ? 2u : 1u)) << 8) |
                   (lay.stride_user & 0xFFu));
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_CROP_ORIG,
                   ((p->crop_x & 0xFFFFu) << 16) | (p->crop_y & 0xFFFFu));
    (void)set_slot(&blk, 397u, h_ratio);
    (void)set_slot(&blk, 398u, v_ratio);
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_TAIL_CTRL,
                   (1u << 31) |
                   ((lay.stride_user ? 1u : 0u) << 30) |
                   ((p->afbc_16x16 ? 1u : 0u) << 16) |
                   ((uint32_t)(p->afbc_16x16 ? XRING_VPU_PP0_AFBC_BODY_ALIGN : 0u) & 0xFFFFu));
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_SEC_DIM,
                   (((out_w - 1u) & 0x1FFFu) << 16) | ((out_h - 1u) & 0x1FFFu));
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_SEC_STRIDE,
                   ((lay.ystride & 0xFFFFu) << 16) | (lay.cstride & 0xFFFFu));
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_BIT_PACK,
                   (((uint32_t)src_depth) << 24) |
                   (((uint32_t)(p->cut_8bits ? 8u : src_depth)) << 16) |
                   (((uint32_t)(p->format == XRING_VPU_FMT_P010 ? 6u : 0u)) << 8) |
                   (p->afbc_16x16 ? 0x10u : 0x00u));
    (void)set_slot(&blk, XRING_VPU_PP0_SWREG_OUT_EXT,
                   (p->afbc_16x16 ? ((16u << 16) | (16u << 8) | 1u) : 0u));

    *out_blk = blk;
    if (out_layout)
        *out_layout = lay;
    return 0;
}

XRING_VPU_API int xring_vpu_pp0_decode_regs(const struct xring_vpu_pp0_regblk *blk,
                                            struct xring_vpu_pp0_params *out_params)
{
    uint32_t gctrl, chctrl, in_win, crop_dim, crop_orig, scale_dim, out_dim, sec_dim, stride;
    uint32_t step, y_hi, y_lo, c_hi, c_lo, aux_hi, aux_lo, sec_stride;
    uint32_t aux2_hi, aux2_lo, afbc_ctrl, fmt_attr, h_rat, v_rat, tail_ctrl, bit_pack, out_ext;
    uint32_t exp_h_rat, exp_v_rat, exp_fmt, exp_tail, exp_pack, exp_ext, exp_afbc, exp_span;
    struct xring_vpu_pp0_params p;
    struct xring_vpu_pp0_layout lay;
    size_t i;

    if (!blk || !out_params)
        return -EINVAL;

    /* Enforce exact canonical 32-register table identity. */
    for (i = 0u; i < XRING_VPU_PP0_REG_COUNT; i++) {
        if (blk->swreg[i] != k_pp0_swregs[i])
            return -EBADMSG;
    }

    if (get_slot(blk, XRING_VPU_PP0_SWREG_GLOBAL_CTRL, &gctrl) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_CH_CTRL, &chctrl) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_IN_WIN, &in_win) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_CROP_DIM, &crop_dim) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_CROP_ORIG, &crop_orig) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_SCALE_DIM, &scale_dim) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_OUT_DIM, &out_dim) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_SEC_DIM, &sec_dim) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_STRIDE, &stride) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_SEC_STRIDE, &sec_stride) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_SCALE_STEP, &step) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_Y_MSB, &y_hi) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_Y_LSB, &y_lo) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_C_MSB, &c_hi) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_C_LSB, &c_lo) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_AUX_MSB, &aux_hi) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_AUX_LSB, &aux_lo) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_AUX2_MSB, &aux2_hi) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_AUX2_LSB, &aux2_lo) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_AFBC_CTRL, &afbc_ctrl) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_FMT_ATTR, &fmt_attr) != 0 ||
        get_slot(blk, 397u, &h_rat) != 0 ||
        get_slot(blk, 398u, &v_rat) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_TAIL_CTRL, &tail_ctrl) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_BIT_PACK, &bit_pack) != 0 ||
        get_slot(blk, XRING_VPU_PP0_SWREG_OUT_EXT, &out_ext) != 0)
        return -EBADMSG;

    if ((gctrl & XRING_VPU_PP0_GCTRL_ENABLE) == 0u ||
        (out_dim & XRING_VPU_PP0_OUTDIM_ENABLE) == 0u)
        return -EBADMSG;
    if (stride != sec_stride)
        return -EBADMSG;
    if ((out_dim & 0x1FFF1FFFu) != sec_dim)
        return -EBADMSG;

    memset(&p, 0, sizeof(p));
    p.width = (in_win >> 16) & 0xFFFFu;
    p.height = in_win & 0xFFFFu;
    p.coded_width = (((step >> 18) & 0xFFFu) + 1u) << 4;
    p.coded_height = ((step & 0x1FFu) + 1u) << 4;
    p.crop_x = (crop_orig >> 16) & 0xFFFFu;
    p.crop_y = crop_orig & 0xFFFFu;
    p.crop_w = (crop_dim >> 16) & 0xFFFFu;
    p.crop_h = crop_dim & 0xFFFFu;
    p.out_width = ((out_dim >> 16) & 0x1FFFu) + 1u;
    p.out_height = (out_dim & 0x1FFFu) + 1u;
    if (scale_dim != (((p.out_width & 0xFFFFu) << 16) | (p.out_height & 0xFFFFu)))
        return -EBADMSG;
    p.format = ((chctrl & XRING_VPU_PP0_CHCTRL_OUT_P010) != 0u)
                   ? XRING_VPU_FMT_P010
                   : XRING_VPU_FMT_NV12;
    p.src_bit_depth = (uint8_t)((gctrl >> 23) & 0x1Fu);
    p.cut_8bits = (gctrl & XRING_VPU_PP0_GCTRL_CUT_8BITS) != 0u;
    p.afbc_16x16 = (gctrl & XRING_VPU_PP0_GCTRL_AFBC_EN) != 0u;
    if (p.afbc_16x16 != ((chctrl & XRING_VPU_PP0_CHCTRL_AFBC_16X16) != 0u))
        return -EBADMSG;
    p.tiled = (chctrl & XRING_VPU_PP0_CHCTRL_TILED) != 0u;
    p.user_ystride = (stride >> 16) & 0xFFFFu;
    p.user_cstride = stride & 0xFFFFu;
    p.y_iova = ((uint64_t)y_hi << 32) | (uint64_t)y_lo;
    p.c_iova = ((uint64_t)c_hi << 32) | (uint64_t)c_lo;
    p.aux_iova = ((uint64_t)aux_hi << 32) | (uint64_t)aux_lo;

    if (xring_vpu_pp0_calc_layout(&p, &lay) != 0)
        return -EBADMSG;
    if (p.afbc_16x16) {
        if (xring_vpu_addr64_validate(p.y_iova, lay.afbc_header_bytes,
                                      XRING_VPU_PP0_AFBC_BODY_ALIGN, false) != 0 ||
            xring_vpu_addr64_validate(p.c_iova, lay.y_plane_bytes + lay.c_plane_bytes,
                                      XRING_VPU_PP0_AFBC_BODY_ALIGN, false) != 0 ||
            ranges_overlap(p.y_iova, lay.afbc_header_bytes,
                           p.c_iova, lay.y_plane_bytes + lay.c_plane_bytes))
            return -EBADMSG;
    } else {
        if (xring_vpu_addr64_validate(p.y_iova, lay.y_plane_bytes,
                                      XRING_VPU_PP0_IOVA_ALIGN, false) != 0 ||
            xring_vpu_addr64_validate(p.c_iova, lay.c_plane_bytes,
                                      XRING_VPU_PP0_IOVA_ALIGN, false) != 0 ||
            ranges_overlap(p.y_iova, lay.y_plane_bytes, p.c_iova, lay.c_plane_bytes))
            return -EBADMSG;
    }
    if (p.aux_iova != 0u &&
        xring_vpu_addr64_validate(p.aux_iova, 64u, XRING_VPU_PP0_IOVA_ALIGN, false) != 0)
        return -EBADMSG;

    /* Cross-verify remaining PP0 auxiliary / ratio / AFBC / bit-pack registers. */
    exp_h_rat = (uint32_t)(((uint64_t)p.crop_w << 16) / (uint64_t)p.out_width) & 0x00FFFFFFu;
    exp_v_rat = (uint32_t)(((uint64_t)p.crop_h << 16) / (uint64_t)p.out_height) & 0x00FFFFFFu;
    exp_afbc = ((lay.afbc_blocks_x & 0xFFFFu) << 16) | (lay.afbc_blocks_y & 0xFFFFu);
    exp_span = (lay.afbc_body_offset <= 0xFFFFFFFFu) ? (uint32_t)lay.afbc_body_offset : 0xFFFFFFFFu;
    exp_fmt = (((uint32_t)(p.format == XRING_VPU_FMT_P010 ? 10u : 8u)) << 16) |
              (((uint32_t)(p.format == XRING_VPU_FMT_P010 ? 2u : 1u)) << 8) |
              (((gctrl & XRING_VPU_PP0_GCTRL_STRIDE_USER) != 0u) ? 1u : 0u);
    exp_tail = (1u << 31) |
               (((gctrl & XRING_VPU_PP0_GCTRL_STRIDE_USER) != 0u) ? (1u << 30) : 0u) |
               ((p.afbc_16x16 ? 1u : 0u) << 16) |
               ((uint32_t)(p.afbc_16x16 ? XRING_VPU_PP0_AFBC_BODY_ALIGN : 0u) & 0xFFFFu);
    exp_pack = (((uint32_t)p.src_bit_depth) << 24) |
               (((uint32_t)(p.cut_8bits ? 8u : p.src_bit_depth)) << 16) |
               (((uint32_t)(p.format == XRING_VPU_FMT_P010 ? 6u : 0u)) << 8) |
               (p.afbc_16x16 ? 0x10u : 0x00u);
    exp_ext = p.afbc_16x16 ? ((16u << 16) | (16u << 8) | 1u) : 0u;

    if (aux2_hi != 0u || aux2_lo != exp_span || afbc_ctrl != exp_afbc ||
        fmt_attr != exp_fmt || h_rat != exp_h_rat || v_rat != exp_v_rat ||
        tail_ctrl != exp_tail || bit_pack != exp_pack || out_ext != exp_ext)
        return -EBADMSG;

    *out_params = p;
    return 0;
}

XRING_VPU_API int xring_vpu_pp0_apply_to_bank(const struct xring_vpu_pp0_regblk *blk,
                                              uint32_t *regs, uint8_t *dirty,
                                              uint32_t max_regs)
{
    size_t i;

    if (!blk || !regs || !dirty)
        return -EINVAL;
    for (i = 0u; i < XRING_VPU_PP0_REG_COUNT; i++) {
        if (blk->swreg[i] != k_pp0_swregs[i] || blk->swreg[i] >= max_regs)
            return -EINVAL;
    }
    for (i = 0u; i < XRING_VPU_PP0_REG_COUNT; i++) {
        regs[blk->swreg[i]] = blk->value[i];
        dirty[blk->swreg[i]] = 1u;
    }
    return 0;
}

XRING_VPU_API int xring_vpu_pp0_emit_vcmd(struct xring_vpu_vcmd_builder *b,
                                          uint16_t main_base_byte_addr,
                                          const struct xring_vpu_pp0_regblk *blk)
{
    size_t saved_len;
    uint32_t saved_cnt;
    bool saved_term;
    size_t i = 0u;

    if (!b || !blk)
        return -EINVAL;
    if (main_base_byte_addr == XRING_VPU_SUBMOD_NONE || (main_base_byte_addr & 0x3u) != 0u)
        return -EINVAL;
    for (i = 0u; i < XRING_VPU_PP0_REG_COUNT; i++) {
        if (blk->swreg[i] != k_pp0_swregs[i])
            return -EINVAL;
    }
    if ((uint32_t)main_base_byte_addr + (417u * 4u) > 0xFFFCu)
        return -EOVERFLOW;

    saved_len = b->len_words;
    saved_cnt = b->insn_count;
    saved_term = b->terminated;

    i = 0u;
    while (i < XRING_VPU_PP0_REG_COUNT) {
        size_t start = i;
        uint32_t run = 1u;
        int rc;

        while (i + 1u < XRING_VPU_PP0_REG_COUNT &&
               blk->swreg[i + 1u] == blk->swreg[i] + 1u) {
            i++;
            run++;
        }
        rc = xring_vpu_vcmd_emit_wreg(b,
                                      (uint32_t)main_base_byte_addr +
                                          ((uint32_t)blk->swreg[start] * 4u),
                                      &blk->value[start], run, XRING_VCMD_ADDR_MODE_INC);
        if (rc != 0) {
            b->len_words = saved_len;
            b->insn_count = saved_cnt;
            b->terminated = saved_term;
            return rc;
        }
        i++;
    }
    return 0;
}
