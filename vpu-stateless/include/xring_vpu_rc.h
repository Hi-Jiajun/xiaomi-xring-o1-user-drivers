/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_rc.h - Independent deterministic fixed-point rate-control (RC)
 * extension for VC8000E / VC9000E stateless H.264/HEVC encoding (U-3b).
 *
 * Explicitly unlocks first-frame QP below the legacy vendor VCEncInitRc
 * hardcoded QP>=26 floor via caller-configured [qp_min, qp_max] (down to 0).
 * Uses strictly 64-bit integer arithmetic (zero float, zero libm, zero NaN).
 */
#ifndef XRING_VPU_RC_H
#define XRING_VPU_RC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "xring_vpu_codecs.h"

#ifdef __cplusplus
extern "C" {
#endif

#define XRING_VPU_RC_MIN_BITRATE_BPS     10000u
#define XRING_VPU_RC_MAX_BITRATE_BPS     240000000u
#define XRING_VPU_RC_MAX_GOP             600u
#define XRING_VPU_RC_MIN_VBV_MS          100u
#define XRING_VPU_RC_MAX_VBV_MS          10000u
#define XRING_VPU_RC_MAX_QP              51u
#define XRING_VPU_RC_AUTO_INIT_QP        0xFFu
#define XRING_VPU_RC_MAX_QP_STEP_LIMIT   12u
#define XRING_VPU_RC_LEGACY_OEM_QP_FLOOR 26u /* Documented stock floor bypassed here */

enum xring_vpu_rc_mode {
    XRING_VPU_RC_CQP = 0u, /* Constant QP (no VBV feedback) */
    XRING_VPU_RC_CBR = 1u, /* Strict constant bitrate with HRD/VBV leaky bucket */
    XRING_VPU_RC_VBR = 2u  /* Variable bitrate bounded by target & max_bitrate_bps */
};

struct xring_vpu_rc_config {
    enum xring_vpu_rc_mode   mode;
    enum xring_vpu_enc_codec codec;
    uint32_t                 width;
    uint32_t                 height;
    uint8_t                  bit_depth;           /* 8 or 10 (10 requires HEVC) */
    uint32_t                 fps_num;             /* e.g. 60 or 60000 */
    uint32_t                 fps_den;             /* e.g. 1 or 1001 */
    uint32_t                 target_bitrate_bps;  /* 10,000..240,000,000 */
    uint32_t                 max_bitrate_bps;     /* 0 -> target (VBR: >= target) */
    uint32_t                 gop_size;            /* 1..600 */
    uint32_t                 vbv_buffer_ms;       /* 0 -> 1000 ms (100..10000) */
    uint8_t                  qp_min;              /* 0..51 (allows < 26!) */
    uint8_t                  qp_max;              /* qp_min..51 */
    uint8_t                  init_qp;             /* 0..51 or XRING_VPU_RC_AUTO_INIT_QP */
    uint8_t                  max_qp_step;         /* 0 -> 4 (1..12) */
    int8_t                   i_qp_delta;          /* -12..0 (relative to P-frame QP) */
    uint32_t                 scene_cut_ratio_pm;  /* 0 -> disabled; e.g. 2200 = 2.2x MAD EMA */
    bool                     allow_frame_skip;    /* optional CBR overflow drop */
};

struct xring_vpu_rc_frame_in {
    bool     force_idr;
    uint32_t mad_metric; /* Mean absolute diff complexity hint (0 = unavailable) */
};

struct xring_vpu_rc_decision {
    uint64_t frame_index;
    bool     is_idr;
    bool     scene_cut_detected;
    bool     skip_frame;
    uint8_t  qp;
    uint8_t  qp_bd_offset;       /* 0 for 8-bit, 12 for 10-bit HEVC (ITU-T H.265) */
    uint64_t target_bits;
    int64_t  vbv_fullness_bits;
    uint64_t vbv_capacity_bits;
    bool     vbv_overflow_risk;
    bool     vbv_underflow_risk;
};

struct xring_vpu_rc_stats {
    uint64_t frames_coded;
    uint64_t frames_skipped;
    uint64_t idr_frames;
    uint64_t scene_cut_idrs;
    uint64_t total_bits;
    uint64_t avg_bitrate_bps;
    uint64_t avg_qp_x100;
    int64_t  vbv_fullness_bits;
    uint64_t vbv_capacity_bits;
    uint8_t  last_qp;
};

struct xring_vpu_rc_ctx {
    struct xring_vpu_rc_config cfg;
    bool                       initialized;
    bool                       in_frame;
    bool                       pending_is_idr;
    bool                       pending_scene_cut;
    uint8_t                    pending_qp;
    uint64_t                   frame_index;
    uint32_t                   frames_since_idr;
    uint64_t                   avg_frame_bits;
    uint64_t                   max_frame_bits;
    uint64_t                   vbv_capacity_bits;
    int64_t                    vbv_fullness_bits;
    uint64_t                   i_cplx_q8;  /* EMA of (actual_bits * (qp + 12)) */
    uint64_t                   p_cplx_q8;
    uint64_t                   mad_ema_q8;
    uint8_t                    last_p_qp;
    uint8_t                    last_qp;
    uint64_t                   qp_sum;
    uint64_t                   frames_coded;
    uint64_t                   frames_skipped;
    uint64_t                   idr_frames;
    uint64_t                   scene_cut_idrs;
    uint64_t                   total_bits;
};

/* Validate config and initialize deterministic fixed-point RC state. */
XRING_VPU_API int xring_vpu_rc_init(struct xring_vpu_rc_ctx *ctx,
                                    const struct xring_vpu_rc_config *cfg);

/* Reset dynamic state while preserving validated configuration. */
XRING_VPU_API int xring_vpu_rc_reset(struct xring_vpu_rc_ctx *ctx);

/* Compute initial BPP-based QP in [qp_min, qp_max] without OEM QP>=26 floor. */
XRING_VPU_API uint8_t xring_vpu_rc_estimate_init_qp(const struct xring_vpu_rc_config *cfg);

/* Plan QP, IDR/scene-cut flag, and target bits for the next frame. */
XRING_VPU_API int xring_vpu_rc_begin_frame(struct xring_vpu_rc_ctx *ctx,
                                           const struct xring_vpu_rc_frame_in *in,
                                           struct xring_vpu_rc_decision *out);

/* Feed actual encoded byte size & QP back into the HRD/VBV leaky bucket & EMA. */
XRING_VPU_API int xring_vpu_rc_end_frame(struct xring_vpu_rc_ctx *ctx,
                                         uint32_t actual_bytes,
                                         uint8_t actual_qp,
                                         uint32_t mad_metric);

/* Apply an RC frame decision directly onto struct xring_vpu_venc_params. */
XRING_VPU_API int xring_vpu_rc_apply_to_venc_params(const struct xring_vpu_rc_decision *dec,
                                                    const struct xring_vpu_rc_config *cfg,
                                                    struct xring_vpu_venc_params *params);

/* Retrieve cumulative RC telemetry snapshot. */
XRING_VPU_API int xring_vpu_rc_get_stats(const struct xring_vpu_rc_ctx *ctx,
                                         struct xring_vpu_rc_stats *out);

#ifdef __cplusplus
}
#endif

#endif /* XRING_VPU_RC_H */
