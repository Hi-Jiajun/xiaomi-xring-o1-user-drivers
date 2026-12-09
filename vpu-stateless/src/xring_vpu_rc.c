/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_rc.c - Independent deterministic 64-bit integer HRD/VBV rate
 * control for VC8000E / VC9000E H.264/HEVC encoding (zero float, zero libm).
 */
#include "xring_vpu_rc.h"

#include <errno.h>
#include <limits.h>
#include <string.h>

struct u128_pair {
    uint64_t hi;
    uint64_t lo;
};

static struct u128_pair mul_u64_u64(uint64_t a, uint64_t b)
{
    uint64_t a0 = a & 0xFFFFFFFFu;
    uint64_t a1 = a >> 32;
    uint64_t b0 = b & 0xFFFFFFFFu;
    uint64_t b1 = b >> 32;
    uint64_t p00 = a0 * b0;
    uint64_t p01 = a0 * b1;
    uint64_t p10 = a1 * b0;
    uint64_t p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (p01 & 0xFFFFFFFFu) + (p10 & 0xFFFFFFFFu);
    struct u128_pair r;

    r.lo = (p00 & 0xFFFFFFFFu) | (mid << 32);
    r.hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return r;
}

static bool u128_ge(struct u128_pair a, struct u128_pair b)
{
    return (a.hi > b.hi) || (a.hi == b.hi && a.lo >= b.lo);
}

static struct u128_pair u128_sub(struct u128_pair a, struct u128_pair b)
{
    struct u128_pair r;
    uint64_t borrow = (a.lo < b.lo) ? 1u : 0u;

    r.lo = a.lo - b.lo;
    r.hi = a.hi - b.hi - borrow;
    return r;
}

/* Pure 64-bit 128/128 saturating division (avoids __udivti3 compiler-rt helper). */
static uint64_t div_u128_u128_sat(struct u128_pair num, struct u128_pair den)
{
    struct u128_pair rem = { 0u, 0u };
    struct u128_pair quot = { 0u, 0u };
    int i;

    if (den.hi == 0u && den.lo == 0u)
        return UINT64_MAX;
    if (den.hi == 0u && num.hi == 0u)
        return num.lo / den.lo;

    for (i = 127; i >= 0; i--) {
        uint64_t bit = (i >= 64) ? ((num.hi >> (i - 64)) & 1u) : ((num.lo >> i) & 1u);
        uint64_t carry = rem.hi >> 63;
        rem.hi = (rem.hi << 1) | (rem.lo >> 63);
        rem.lo = (rem.lo << 1) | bit;
        quot.hi = (quot.hi << 1) | (quot.lo >> 63);
        quot.lo <<= 1;
        if (carry != 0u || u128_ge(rem, den)) {
            rem = u128_sub(rem, den);
            quot.lo |= 1u;
        }
    }
    return (quot.hi != 0u) ? UINT64_MAX : quot.lo;
}

static uint64_t mul_div_u64_sat(uint64_t a, uint64_t b, uint64_t d)
{
    struct u128_pair den = { 0u, d };

    return div_u128_u128_sat(mul_u64_u64(a, b), den);
}

static uint8_t clamp_qp_i32(int32_t v, uint8_t lo, uint8_t hi)
{
    if (v < (int32_t)lo)
        return lo;
    if (v > (int32_t)hi)
        return hi;
    return (uint8_t)v;
}

static int64_t sat_add_i64(int64_t a, int64_t b)
{
    if (b > 0 && a > INT64_MAX - b)
        return INT64_MAX;
    if (b < 0 && a < INT64_MIN - b)
        return INT64_MIN;
    return a + b;
}

static int validate_rc_config(const struct xring_vpu_rc_config *cfg,
                              struct xring_vpu_rc_config *norm)
{
    uint64_t fps_check;

    if (!cfg || !norm)
        return -EINVAL;
    if (cfg->mode != XRING_VPU_RC_CQP &&
        cfg->mode != XRING_VPU_RC_CBR &&
        cfg->mode != XRING_VPU_RC_VBR)
        return -EINVAL;
    if (cfg->codec != XRING_VPU_ENC_H264 && cfg->codec != XRING_VPU_ENC_HEVC)
        return -EINVAL;
    if (cfg->width < 64u || cfg->width > XRING_VPU_PP0_MAX_WIDTH ||
        cfg->height < 64u || cfg->height > XRING_VPU_PP0_MAX_HEIGHT ||
        (cfg->width & 1u) != 0u || (cfg->height & 1u) != 0u)
        return -EINVAL;
    if (cfg->bit_depth != 8u && cfg->bit_depth != 10u)
        return -EINVAL;
    if (cfg->codec == XRING_VPU_ENC_H264 && cfg->bit_depth == 10u)
        return -EINVAL;
    if (cfg->fps_num == 0u || cfg->fps_den == 0u)
        return -EINVAL;
    /* Reject absurd frame rates (< 1 fps or > 240 fps; u32 * 240 fits in u64). */
    if ((uint64_t)cfg->fps_num < (uint64_t)cfg->fps_den)
        return -EINVAL;
    fps_check = (uint64_t)cfg->fps_den * 240u;
    if ((uint64_t)cfg->fps_num > fps_check)
        return -EINVAL;

    if (cfg->target_bitrate_bps < XRING_VPU_RC_MIN_BITRATE_BPS ||
        cfg->target_bitrate_bps > XRING_VPU_RC_MAX_BITRATE_BPS)
        return -EINVAL;
    if (cfg->gop_size == 0u || cfg->gop_size > XRING_VPU_RC_MAX_GOP)
        return -EINVAL;
    if (cfg->qp_min > XRING_VPU_RC_MAX_QP || cfg->qp_max > XRING_VPU_RC_MAX_QP ||
        cfg->qp_min > cfg->qp_max)
        return -EINVAL;
    if (cfg->init_qp != XRING_VPU_RC_AUTO_INIT_QP &&
        (cfg->init_qp < cfg->qp_min || cfg->init_qp > cfg->qp_max))
        return -EINVAL;
    if (cfg->max_qp_step > XRING_VPU_RC_MAX_QP_STEP_LIMIT)
        return -EINVAL;
    if (cfg->i_qp_delta > 0 || cfg->i_qp_delta < -12)
        return -EINVAL;
    if (cfg->scene_cut_ratio_pm != 0u &&
        (cfg->scene_cut_ratio_pm < 1100u || cfg->scene_cut_ratio_pm > 10000u))
        return -EINVAL;

    *norm = *cfg;
    if (norm->vbv_buffer_ms == 0u)
        norm->vbv_buffer_ms = 1000u;
    if (norm->vbv_buffer_ms < XRING_VPU_RC_MIN_VBV_MS ||
        norm->vbv_buffer_ms > XRING_VPU_RC_MAX_VBV_MS)
        return -EINVAL;

    if (norm->max_bitrate_bps == 0u)
        norm->max_bitrate_bps = norm->target_bitrate_bps;
    if (norm->max_bitrate_bps > XRING_VPU_RC_MAX_BITRATE_BPS)
        return -EINVAL;
    if (norm->mode == XRING_VPU_RC_CBR) {
        if (norm->max_bitrate_bps != norm->target_bitrate_bps)
            return -EINVAL;
    } else if (norm->mode == XRING_VPU_RC_VBR) {
        if (norm->max_bitrate_bps < norm->target_bitrate_bps)
            return -EINVAL;
    }

    if (norm->max_qp_step == 0u)
        norm->max_qp_step = 4u;
    return 0;
}

/* Integer BPP * 1000 (permille) approximation without OEM QP>=26 floor. */
XRING_VPU_API uint8_t xring_vpu_rc_estimate_init_qp(const struct xring_vpu_rc_config *cfg)
{
    uint64_t pixels;
    uint64_t frame_bits;
    uint64_t bpp_x1000;
    int32_t qp;

    if (!cfg || cfg->width == 0u || cfg->height == 0u ||
        cfg->fps_num == 0u || cfg->fps_den == 0u ||
        cfg->qp_min > XRING_VPU_RC_MAX_QP || cfg->qp_max > XRING_VPU_RC_MAX_QP ||
        cfg->qp_min > cfg->qp_max)
        return 26u;

    pixels = (uint64_t)cfg->width * (uint64_t)cfg->height;
    /* frame_bits = target_bitrate_bps * fps_den / fps_num (pure 64-bit, zero __udivti3) */
    frame_bits = mul_div_u64_sat((uint64_t)cfg->target_bitrate_bps,
                                 (uint64_t)cfg->fps_den,
                                 (uint64_t)cfg->fps_num);
    if (frame_bits == 0u)
        frame_bits = 1u;
    bpp_x1000 = (frame_bits > UINT64_MAX / 1000u)
                ? 10000u : ((frame_bits * 1000u) / pixels);

    /* Piecewise monotonic BPP -> QP curve allowing low QP (< 26) at high bitrates. */
    if (bpp_x1000 >= 1000u)      qp = 12;
    else if (bpp_x1000 >= 600u)  qp = 15;
    else if (bpp_x1000 >= 350u)  qp = 18;
    else if (bpp_x1000 >= 200u)  qp = 21;
    else if (bpp_x1000 >= 120u)  qp = 24;
    else if (bpp_x1000 >= 70u)   qp = 28;
    else if (bpp_x1000 >= 40u)   qp = 32;
    else if (bpp_x1000 >= 20u)   qp = 36;
    else if (bpp_x1000 >= 10u)   qp = 40;
    else                         qp = 44;

    if (cfg->codec == XRING_VPU_ENC_HEVC)
        qp -= 1; /* HEVC efficiency allowance */
    if (cfg->bit_depth == 10u)
        qp -= 1;
    return clamp_qp_i32(qp, cfg->qp_min, cfg->qp_max);
}

static void reset_dynamic_state(struct xring_vpu_rc_ctx *ctx)
{
    uint8_t start_qp;
    uint64_t vbv_rate;

    ctx->in_frame = false;
    ctx->pending_is_idr = false;
    ctx->pending_scene_cut = false;
    ctx->frame_index = 0u;
    ctx->frames_since_idr = 0u;
    ctx->avg_frame_bits = mul_div_u64_sat((uint64_t)ctx->cfg.target_bitrate_bps,
                                          (uint64_t)ctx->cfg.fps_den,
                                          (uint64_t)ctx->cfg.fps_num);
    if (ctx->avg_frame_bits == 0u)
        ctx->avg_frame_bits = 1u;

    ctx->max_frame_bits = mul_div_u64_sat((uint64_t)ctx->cfg.max_bitrate_bps,
                                          (uint64_t)ctx->cfg.fps_den,
                                          (uint64_t)ctx->cfg.fps_num);
    if (ctx->max_frame_bits < ctx->avg_frame_bits)
        ctx->max_frame_bits = ctx->avg_frame_bits;

    vbv_rate = (ctx->cfg.mode == XRING_VPU_RC_VBR)
               ? ctx->cfg.max_bitrate_bps : ctx->cfg.target_bitrate_bps;
    ctx->vbv_capacity_bits = mul_div_u64_sat(vbv_rate,
                                             (uint64_t)ctx->cfg.vbv_buffer_ms,
                                             1000u);
    if (ctx->vbv_capacity_bits < ctx->avg_frame_bits * 2u)
        ctx->vbv_capacity_bits = ctx->avg_frame_bits * 2u;

    /* Start leaky bucket half-full for symmetric headroom. */
    ctx->vbv_fullness_bits = (int64_t)(ctx->vbv_capacity_bits / 2u);

    start_qp = (ctx->cfg.init_qp == XRING_VPU_RC_AUTO_INIT_QP)
               ? xring_vpu_rc_estimate_init_qp(&ctx->cfg) : ctx->cfg.init_qp;
    ctx->last_p_qp = start_qp;
    ctx->last_qp = start_qp;
    ctx->pending_qp = start_qp;
    ctx->i_cplx_q8 = 0u;
    ctx->p_cplx_q8 = 0u;
    ctx->mad_ema_q8 = 0u;
    ctx->qp_sum = 0u;
    ctx->frames_coded = 0u;
    ctx->frames_skipped = 0u;
    ctx->idr_frames = 0u;
    ctx->scene_cut_idrs = 0u;
    ctx->total_bits = 0u;
}

XRING_VPU_API int xring_vpu_rc_init(struct xring_vpu_rc_ctx *ctx,
                                    const struct xring_vpu_rc_config *cfg)
{
    struct xring_vpu_rc_config norm;
    int rc;

    if (!ctx)
        return -EINVAL;
    memset(ctx, 0, sizeof(*ctx));
    rc = validate_rc_config(cfg, &norm);
    if (rc != 0)
        return rc;
    ctx->cfg = norm;
    ctx->initialized = true;
    reset_dynamic_state(ctx);
    return 0;
}

XRING_VPU_API int xring_vpu_rc_reset(struct xring_vpu_rc_ctx *ctx)
{
    if (!ctx || !ctx->initialized)
        return -EINVAL;
    reset_dynamic_state(ctx);
    return 0;
}

XRING_VPU_API int xring_vpu_rc_begin_frame(struct xring_vpu_rc_ctx *ctx,
                                           const struct xring_vpu_rc_frame_in *in,
                                           struct xring_vpu_rc_decision *out)
{
    bool force_idr = in ? in->force_idr : false;
    uint32_t mad = in ? in->mad_metric : 0u;
    bool scene_cut = false;
    bool is_idr;
    uint64_t target_bits;
    int32_t qp;
    int64_t half_cap;
    int64_t err_bits;
    bool ov_risk = false;
    bool uv_risk = false;

    if (!ctx || !ctx->initialized || !out)
        return -EINVAL;
    if (ctx->in_frame)
        return -EBUSY;

    memset(out, 0, sizeof(*out));
    if (ctx->cfg.scene_cut_ratio_pm > 0u && mad > 0u && ctx->mad_ema_q8 > 0u &&
        ctx->frames_since_idr >= 2u) {
        struct u128_pair lhs = mul_u64_u64((uint64_t)mad, 256000u);
        struct u128_pair rhs = mul_u64_u64(ctx->mad_ema_q8,
                                           (uint64_t)ctx->cfg.scene_cut_ratio_pm);
        if (u128_ge(lhs, rhs))
            scene_cut = true;
    }

    is_idr = (ctx->idr_frames == 0u) || force_idr || scene_cut ||
             (ctx->frames_since_idr >= ctx->cfg.gop_size);

    target_bits = ctx->avg_frame_bits;
    if (is_idr && ctx->cfg.gop_size > 1u) {
        uint64_t mult = (ctx->cfg.gop_size >= 30u) ? 3u : 2u;
        target_bits = (ctx->avg_frame_bits <= UINT64_MAX / mult)
                      ? (ctx->avg_frame_bits * mult) : UINT64_MAX;
    }

    half_cap = (int64_t)(ctx->vbv_capacity_bits / 2u);
    err_bits = ctx->vbv_fullness_bits - half_cap; /* >0: over budget, raise QP */
    ov_risk = (ctx->vbv_fullness_bits >= (int64_t)((ctx->vbv_capacity_bits * 85u) / 100u));
    uv_risk = (ctx->vbv_fullness_bits <= (int64_t)((ctx->vbv_capacity_bits * 15u) / 100u));

    if (ctx->cfg.mode == XRING_VPU_RC_CQP) {
        qp = (int32_t)ctx->last_p_qp;
        if (is_idr)
            qp += (int32_t)ctx->cfg.i_qp_delta;
    } else if (ctx->frames_coded == 0u) {
        /* First coded frame: honour configured/estimated QP (explicitly NO QP>=26 OEM floor!). */
        qp = (int32_t)ctx->last_p_qp;
        if (ctx->cfg.init_qp == XRING_VPU_RC_AUTO_INIT_QP)
            qp += (int32_t)ctx->cfg.i_qp_delta;
    } else {
        int32_t step = 0;
        int32_t max_step = (int32_t)ctx->cfg.max_qp_step;
        uint64_t scale_div = (ctx->vbv_capacity_bits / 16u);
        if (scale_div == 0u)
            scale_div = 1u;

        /* Proportional VBV fullness feedback */
        if (ctx->cfg.mode == XRING_VPU_RC_VBR) {
            /* VBR reacts gently around half-full to preserve quality during bursts. */
            scale_div = (scale_div <= UINT64_MAX / 2u) ? (scale_div * 2u) : UINT64_MAX;
        }
        {
            int64_t raw_step = err_bits / (int64_t)scale_div;
            if (raw_step > max_step) raw_step = max_step;
            if (raw_step < -max_step) raw_step = -max_step;
            step = (int32_t)raw_step;
        }
        qp = (int32_t)ctx->last_p_qp + step;

        if (is_idr) {
            qp += (int32_t)ctx->cfg.i_qp_delta;
            if (scene_cut && ov_risk)
                qp += 2;
        }

        /* Optional complexity EMA refinement for P-frames */
        if (!is_idr && ctx->p_cplx_q8 > 0u && target_bits > 0u) {
            uint64_t est_q_plus12 = ctx->p_cplx_q8 / target_bits;
            int32_t est_qp;
            int32_t diff;
            if (est_q_plus12 >= (uint64_t)XRING_VPU_RC_MAX_QP + 12u)
                est_qp = (int32_t)XRING_VPU_RC_MAX_QP;
            else if (est_q_plus12 > 12u)
                est_qp = (int32_t)(est_q_plus12 - 12u);
            else
                est_qp = 0;
            diff = est_qp - qp;
            if (diff > 2) diff = 2;
            if (diff < -2) diff = -2;
            qp += diff / 2;
            /* Preserve configured max_qp_step bound after EMA refinement. */
            if (qp > (int32_t)ctx->last_p_qp + max_step)
                qp = (int32_t)ctx->last_p_qp + max_step;
            if (qp < (int32_t)ctx->last_p_qp - max_step)
                qp = (int32_t)ctx->last_p_qp - max_step;
        }
    }

    out->frame_index = ctx->frame_index;
    out->is_idr = is_idr;
    out->scene_cut_detected = scene_cut;
    out->skip_frame = (ctx->cfg.mode == XRING_VPU_RC_CBR) &&
                      ctx->cfg.allow_frame_skip &&
                      !is_idr &&
                      (ctx->vbv_fullness_bits >= (int64_t)ctx->vbv_capacity_bits);
    out->qp = clamp_qp_i32(qp, ctx->cfg.qp_min, ctx->cfg.qp_max);
    out->qp_bd_offset = (ctx->cfg.bit_depth == 10u) ? 12u : 0u;
    out->target_bits = out->skip_frame ? 0u : target_bits;
    out->vbv_fullness_bits = ctx->vbv_fullness_bits;
    out->vbv_capacity_bits = ctx->vbv_capacity_bits;
    out->vbv_overflow_risk = ov_risk;
    out->vbv_underflow_risk = uv_risk;

    ctx->in_frame = true;
    ctx->pending_is_idr = is_idr;
    ctx->pending_scene_cut = (scene_cut && is_idr);
    ctx->pending_qp = out->qp;
    return 0;
}

XRING_VPU_API int xring_vpu_rc_end_frame(struct xring_vpu_rc_ctx *ctx,
                                         uint32_t actual_bytes,
                                         uint8_t actual_qp,
                                         uint32_t mad_metric)
{
    uint64_t actual_bits;
    uint64_t drain_bits;

    if (!ctx || !ctx->initialized)
        return -EINVAL;
    if (!ctx->in_frame)
        return -EINVAL;
    if (actual_qp > XRING_VPU_RC_MAX_QP)
        return -EINVAL;

    actual_bits = (uint64_t)actual_bytes * 8u;
    drain_bits = ctx->avg_frame_bits;

    if (actual_bytes == 0u) {
        ctx->frames_skipped++;
    } else {
        uint64_t cplx = actual_bits * (uint64_t)((uint32_t)actual_qp + 12u);
        ctx->frames_coded++;
        ctx->qp_sum += (uint64_t)actual_qp;
        ctx->last_qp = actual_qp;
        if (ctx->pending_is_idr) {
            ctx->idr_frames++;
            if (ctx->pending_scene_cut)
                ctx->scene_cut_idrs++;
            ctx->i_cplx_q8 = (ctx->i_cplx_q8 == 0u) ? cplx : ((ctx->i_cplx_q8 * 3u + cplx) / 4u);
        } else {
            ctx->last_p_qp = actual_qp;
            ctx->p_cplx_q8 = (ctx->p_cplx_q8 == 0u) ? cplx : ((ctx->p_cplx_q8 * 3u + cplx) / 4u);
        }
    }

    if (ctx->total_bits <= UINT64_MAX - actual_bits)
        ctx->total_bits += actual_bits;
    else
        ctx->total_bits = UINT64_MAX;

    if (ctx->cfg.mode != XRING_VPU_RC_CQP) {
        int64_t delta = (actual_bits <= (uint64_t)INT64_MAX)
                        ? (int64_t)actual_bits : INT64_MAX;
        int64_t nf = sat_add_i64(ctx->vbv_fullness_bits, delta);
        int64_t dr = (drain_bits <= (uint64_t)INT64_MAX)
                     ? (int64_t)drain_bits : INT64_MAX;
        int64_t upper_clamp = (ctx->vbv_capacity_bits <= (uint64_t)INT64_MAX / 2u)
                              ? (int64_t)(ctx->vbv_capacity_bits * 2u) : INT64_MAX;
        nf = sat_add_i64(nf, -dr);
        if (nf < 0)
            nf = 0;
        if (nf > upper_clamp)
            nf = upper_clamp;
        ctx->vbv_fullness_bits = nf;
    }

    if (mad_metric > 0u) {
        uint64_t mq8 = (uint64_t)mad_metric << 8;
        ctx->mad_ema_q8 = (ctx->mad_ema_q8 == 0u) ? mq8 : ((ctx->mad_ema_q8 * 7u + mq8) / 8u);
    }

    ctx->frame_index++;
    if (ctx->pending_is_idr && actual_bytes > 0u)
        ctx->frames_since_idr = 1u;
    else if (ctx->frames_since_idr < UINT32_MAX)
        ctx->frames_since_idr++;

    ctx->in_frame = false;
    ctx->pending_scene_cut = false;
    return 0;
}

XRING_VPU_API int xring_vpu_rc_apply_to_venc_params(const struct xring_vpu_rc_decision *dec,
                                                    const struct xring_vpu_rc_config *cfg,
                                                    struct xring_vpu_venc_params *params)
{
    struct xring_vpu_rc_config norm;
    int rc;

    if (!dec || !cfg || !params)
        return -EINVAL;
    rc = validate_rc_config(cfg, &norm);
    if (rc != 0)
        return rc;
    if (dec->qp < norm.qp_min || dec->qp > norm.qp_max)
        return -EINVAL;
    params->codec = norm.codec;
    params->width = norm.width;
    params->height = norm.height;
    params->input_fmt = (norm.bit_depth == 10u) ? XRING_VPU_FMT_P010 : XRING_VPU_FMT_NV12;
    params->qp_min = norm.qp_min;
    params->qp_max = norm.qp_max;
    params->qp_init = dec->qp;
    params->bitrate_bps = norm.target_bitrate_bps;
    params->gop_size = norm.gop_size;
    params->idr_frame = dec->is_idr;
    return 0;
}

XRING_VPU_API int xring_vpu_rc_get_stats(const struct xring_vpu_rc_ctx *ctx,
                                         struct xring_vpu_rc_stats *out)
{
    uint64_t total_frames;

    if (!ctx || !ctx->initialized || !out)
        return -EINVAL;
    memset(out, 0, sizeof(*out));
    out->frames_coded = ctx->frames_coded;
    out->frames_skipped = ctx->frames_skipped;
    out->idr_frames = ctx->idr_frames;
    out->scene_cut_idrs = ctx->scene_cut_idrs;
    out->total_bits = ctx->total_bits;
    out->vbv_fullness_bits = ctx->vbv_fullness_bits;
    out->vbv_capacity_bits = ctx->vbv_capacity_bits;
    out->last_qp = ctx->last_qp;

    total_frames = (ctx->frames_coded <= UINT64_MAX - ctx->frames_skipped)
                   ? (ctx->frames_coded + ctx->frames_skipped) : UINT64_MAX;
    if (total_frames > 0u) {
        struct u128_pair num = mul_u64_u64(ctx->total_bits, (uint64_t)ctx->cfg.fps_num);
        struct u128_pair den = mul_u64_u64(total_frames, (uint64_t)ctx->cfg.fps_den);
        if (den.hi != 0u || den.lo != 0u)
            out->avg_bitrate_bps = div_u128_u128_sat(num, den);
    }
    if (ctx->frames_coded > 0u)
        out->avg_qp_x100 = mul_div_u64_sat(ctx->qp_sum, 100u, ctx->frames_coded);
    return 0;
}
