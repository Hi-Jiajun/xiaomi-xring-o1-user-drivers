/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_codecs.h - Independent stateless decoder register generators for
 * VC9000D (H.264 up to swreg 353, HEVC, VP9, AV1), standard public-spec
 * entropy table size validators, and minimal independent VC8000E/VC9000E
 * H.264/HEVC encoder VCMD packet + ITU-R BT.709 VUI bitstream helpers.
 *
 * All definitions are pure independent Apache-2.0 OR MIT derived strictly from
 * public video specifications (ITU-T H.264, ITU-T H.265, VP9 Bitstream v0.6,
 * AV1 Bitstream v1.0.0 Errata 1, ITU-R BT.709-6) and documented hardware
 * interoperability constants. Zero proprietary headers and zero GPL code.
 */
#ifndef XRING_VPU_CODECS_H
#define XRING_VPU_CODECS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "xring_vpu_pp0.h"
#include "xring_vpu_vcmd.h"

#ifdef __cplusplus
extern "C" {
#endif

/* VC9000D swreg[3][31:27] DEC_MODE hardware constants (verified on XRING O1). */
enum xring_vpu_dec_codec {
    XRING_VPU_CODEC_H264 = 0u,  /* H264DecInit / H264RunAsic -> 0x00 */
    XRING_VPU_CODEC_HEVC = 12u, /* HevcDecInit / mainline G2 -> 0x0c */
    XRING_VPU_CODEC_VP9  = 13u, /* Vp9AsicInit / mainline G2 -> 0x0d */
    XRING_VPU_CODEC_AV1  = 17u  /* Av1AsicInit / VPU981      -> 0x11 */
};

/*
 * Standard DMA entropy / auxiliary table byte sizes (matching Linux 6.18.33
 * mainline Verisilicon layouts and XRING O1 VC9000D DMA expectations).
 */
#define XRING_VPU_AV1_CDFS_BYTES          0x2FE0u /* 12,256 B */
#define XRING_VPU_AV1_FILM_GRAIN_BYTES    0x3300u /* 13,056 B */
#define XRING_VPU_AV1_GLOBAL_MODEL_BYTES  0x00E0u /*    224 B */
#define XRING_VPU_VP9_ALL_PROBS_BYTES     0x0EA0u /*  3,744 B */
#define XRING_VPU_ENTROPY_IOVA_ALIGN      16u
#define XRING_VPU_STREAM_MAX_BYTES        (64u * 1024u * 1024u)

/* Public specification coding bounds. */
#define XRING_VPU_H264_MAX_DPB_FRAMES     16u
#define XRING_VPU_H264_MAX_QP             51u
#define XRING_VPU_HEVC_MAX_TILE_COLS      64u /* 7-bit swreg[10][23:17] */
#define XRING_VPU_HEVC_MAX_TILE_ROWS      31u /* 5-bit swreg[10][16:12] */
#define XRING_VPU_VP9_MAX_LOOP_FILTER     63u
#define XRING_VPU_VP9_MAX_SEGMENTS        8u
#define XRING_VPU_AV1_MAX_TILE_COLS       64u
#define XRING_VPU_AV1_MAX_TILE_ROWS       64u
#define XRING_VPU_AV1_SUPERRES_DENOM_MIN  8u
#define XRING_VPU_AV1_SUPERRES_DENOM_MAX  16u

/* Common VC9000D swreg[275/318/319] config defaults (replacing G2 swreg[45]). */
#define XRING_VPU_DEFAULT_TIMEOUT_CYCLES  0x00FFFFFFu

/* Full 512-word VC9000D register image with per-register dirty tracking. */
struct xring_vpu_reg_image {
    uint32_t regs[XRING_VPU_SWREG_MAX_COUNT];
    uint8_t  dirty[XRING_VPU_SWREG_MAX_COUNT];
    uint32_t max_swreg_written;
};

/* Common frame decode descriptor shared across codecs. */
struct xring_vpu_dec_common {
    enum xring_vpu_dec_codec codec;
    uint32_t                 width;
    uint32_t                 height;
    uint8_t                  bit_depth;       /* 8 or 10 */
    uint8_t                  chroma_format;   /* 1 = 4:2:0 */
    uint32_t                 stream_len;      /* bytes */
    uint64_t                 stream_iova;     /* 64-bit bitstream IOVA */
    uint64_t                 recon_y_iova;    /* 64-bit internal recon Y IOVA */
    uint64_t                 status_iova;     /* 64-bit RREG status writeback IOVA */
    uint32_t                 dec_ystride;     /* swreg[314][31:16] (0 -> auto) */
    uint32_t                 dec_cstride;     /* swreg[314][15:0]  (0 -> auto) */
    uint32_t                 timeout_cycles;  /* 0 -> XRING_VPU_DEFAULT_TIMEOUT_CYCLES */
    bool                     enable_timeout;
    bool                     secure_axife;
    uint16_t                 main_base_off;   /* 0 -> XRING_VPU_VDEC_MAIN_OFF (0x800) */
    uint16_t                 axife_base_off;  /* 0 -> XRING_VPU_VDEC_AXIFE_OFF (0x400) */
    bool                     enable_pp0;
    struct xring_vpu_pp0_params pp0;
};

/* H.264 stateless parameters (ITU-T H.264, writes up through swreg 353). */
struct xring_vpu_h264_params {
    struct xring_vpu_dec_common base;
    uint8_t  profile_idc;         /* 66 Baseline, 77 Main, 100 High, 110 High10 */
    uint8_t  level_idc;           /* 10..62 */
    uint8_t  max_num_ref_frames;  /* 0..16 */
    uint8_t  log2_max_frame_num;  /* 4..16 */
    uint8_t  pic_order_cnt_type;  /* 0..2 */
    uint8_t  cabac_init_idc;      /* 0..2 */
    int8_t   chroma_qp_offset;    /* -12..12 */
    int8_t   second_chroma_qp;    /* -12..12 */
    uint8_t  init_qp;             /* 0..51 */
    bool     entropy_coding_cabac;
    bool     transform_8x8_mode;
    bool     direct_8x8_inference;
    bool     frame_mbs_only;
    uint8_t  num_slice_groups;    /* 1..8 */
    uint64_t dpb_iova[XRING_VPU_H264_MAX_DPB_FRAMES];
    uint64_t mv_iova;             /* optional direct MV buffer (0 allowed if I-frame) */
    uint64_t cabac_table_iova;    /* required if entropy_coding_cabac */
    uint32_t ext_ctrl_flags;      /* packed into VC9000D high extension swreg[353] */
};

/* HEVC stateless parameters (ITU-T H.265). */
struct xring_vpu_hevc_params {
    struct xring_vpu_dec_common base;
    uint8_t  profile_idc;         /* 1 Main, 2 Main10 */
    uint8_t  level_idc;           /* 30..186 */
    uint8_t  log2_min_cb_size;    /* 3..6 */
    uint8_t  log2_diff_max_min_cb;/* 0..3 */
    uint8_t  log2_min_tb_size;    /* 2..5 */
    uint8_t  tile_cols;           /* 1..64 -> swreg[10][23:17] */
    uint8_t  tile_rows;           /* 1..31 -> swreg[10][16:12] */
    uint8_t  max_dec_pic_buffering; /* 1..16 */
    bool     sao_enabled;
    bool     amp_enabled;
    bool     strong_intra_smooth;
    bool     tiles_enabled;
    bool     wpp_enabled;
    uint64_t tile_edge0_iova;     /* swreg[271/272] */
    uint64_t tile_edge1_iova;     /* swreg[273/274] */
    uint64_t scaling_list_iova;   /* optional */
};

/* VP9 stateless parameters (VP9 Bitstream v0.6). */
struct xring_vpu_vp9_params {
    struct xring_vpu_dec_common base;
    uint8_t  profile;             /* 0 (8-bit 4:2:0) or 2 (10-bit 4:2:0) */
    bool     keyframe;
    bool     intra_only;
    bool     error_resilient;
    bool     loop_filter_delta_enabled;
    bool     loop_filter_delta_update;
    uint8_t  loop_filter_level;   /* 0..63 */
    uint8_t  sharpness_level;     /* 0..7 */
    int8_t   ref_deltas[4];       /* -64..63 -> swreg[59][27:0] */
    uint8_t  log2_tile_cols;      /* 0..6 */
    uint8_t  log2_tile_rows;      /* 0..2 */
    uint8_t  active_segments;     /* 0..8 */
    uint64_t probs_iova;          /* required, >= 3744 B (0x0EA0) */
    uint32_t probs_size;
    uint64_t tile_edge0_iova;     /* swreg[271/272] */
    uint64_t tile_edge1_iova;     /* swreg[273/274] */
};

/* AV1 stateless parameters (AV1 Bitstream v1.0.0 Errata 1). */
struct xring_vpu_av1_params {
    struct xring_vpu_dec_common base;
    uint8_t  seq_profile;         /* 0 (Main 8/10-bit 4:2:0) */
    uint8_t  frame_type;          /* 0 KEY, 1 INTER, 2 INTRA_ONLY, 3 SWITCH */
    bool     use_128x128_sb;
    bool     enable_cdef;
    bool     enable_restoration;
    bool     enable_superres;
    uint8_t  superres_denom;      /* 8..16 (8 if !enable_superres) */
    uint8_t  tile_cols;           /* 1..64 */
    uint8_t  tile_rows;           /* 1..64 */
    bool     film_grain_enabled;
    bool     global_motion_enabled;
    uint64_t cdfs_iova;           /* required, >= 12256 B (0x2FE0) */
    uint32_t cdfs_size;
    uint64_t film_grain_iova;     /* required if film_grain_enabled, >= 13056 B */
    uint32_t film_grain_size;
    uint64_t global_model_iova;   /* required if global_motion_enabled, >= 224 B */
    uint32_t global_model_size;
    uint64_t tile_edge0_iova;
    uint64_t tile_edge1_iova;
};

/* Minimal independent VC8000E / VC9000E encoder & ITU-R BT.709 VUI descriptor. */
enum xring_vpu_enc_codec {
    XRING_VPU_ENC_H264 = 0u,
    XRING_VPU_ENC_HEVC = 1u
};

enum xring_vpu_color_space {
    XRING_VPU_COLOR_BT709       = 0u, /* primaries=1, transfer=1, matrix=1 */
    XRING_VPU_COLOR_BT2020_PQ   = 1u, /* primaries=9, transfer=16, matrix=9 */
    XRING_VPU_COLOR_BT2020_HLG  = 2u  /* primaries=9, transfer=18, matrix=9 */
};

struct xring_vpu_vui_params {
    enum xring_vpu_color_space color_space;
    bool                       video_full_range;
    bool                       timing_info_present;
    uint32_t                   num_units_in_tick; /* e.g. 1001 or 1 */
    uint32_t                   time_scale;        /* e.g. 60000 or 60 */
    bool                       fixed_frame_rate;
};

struct xring_vpu_venc_params {
    enum xring_vpu_enc_codec    codec;
    uint32_t                    width;
    uint32_t                    height;
    enum xring_vpu_pixfmt       input_fmt;
    uint32_t                    input_ystride;
    uint32_t                    input_cstride;
    uint8_t                     qp_init;       /* 0..51 */
    uint8_t                     qp_min;        /* 0..51 */
    uint8_t                     qp_max;        /* 0..51 */
    uint32_t                    bitrate_bps;   /* 10000..240000000 */
    uint32_t                    gop_size;      /* 1..600 */
    bool                        idr_frame;
    bool                        ufbc_input;    /* +0x1C00 EFBC/UFBC input */
    uint64_t                    in_y_iova;
    uint64_t                    in_c_iova;
    uint64_t                    recon_y_iova;
    uint64_t                    out_strm_iova;
    uint32_t                    out_strm_cap;
    uint64_t                    status_iova;
    uint16_t                    main_base_off; /* 0 -> 0x1000 */
    uint16_t                    axife_base_off;/* 0 -> 0x2000 */
    struct xring_vpu_vui_params vui;
};

/* Register image utility functions. */
XRING_VPU_API void xring_vpu_reg_image_init(struct xring_vpu_reg_image *img);
XRING_VPU_API int xring_vpu_reg_image_set(struct xring_vpu_reg_image *img,
                                          uint32_t swreg, uint32_t val);

/* Populate common VC9000D swreg[275/318/319] config registers. */
XRING_VPU_API int xring_vpu_set_common_config_regs(struct xring_vpu_reg_image *img,
                                                   uint32_t timeout_cycles,
                                                   bool enable_timeout);

/* Stateless codec register image encoders. */
XRING_VPU_API int xring_vpu_encode_h264_regs(const struct xring_vpu_h264_params *p,
                                             struct xring_vpu_reg_image *img);
XRING_VPU_API int xring_vpu_encode_hevc_regs(const struct xring_vpu_hevc_params *p,
                                             struct xring_vpu_reg_image *img);
XRING_VPU_API int xring_vpu_encode_vp9_regs(const struct xring_vpu_vp9_params *p,
                                            struct xring_vpu_reg_image *img);
XRING_VPU_API int xring_vpu_encode_av1_regs(const struct xring_vpu_av1_params *p,
                                            struct xring_vpu_reg_image *img);

/* Full VCMD job builders (AXIFE + codec WREG + optional PP0 WREG + STALL + RREG + CLRINT + END). */
XRING_VPU_API int xring_vpu_build_h264_job(struct xring_vpu_vcmd_builder *b,
                                           const struct xring_vpu_h264_params *p);
XRING_VPU_API int xring_vpu_build_hevc_job(struct xring_vpu_vcmd_builder *b,
                                           const struct xring_vpu_hevc_params *p);
XRING_VPU_API int xring_vpu_build_vp9_job(struct xring_vpu_vcmd_builder *b,
                                          const struct xring_vpu_vp9_params *p);
XRING_VPU_API int xring_vpu_build_av1_job(struct xring_vpu_vcmd_builder *b,
                                          const struct xring_vpu_av1_params *p);

/* Independent ITU-T H.264/H.265 Annex E VUI encoder/parser (BT.709 / BT.2020). */
XRING_VPU_API int xring_vpu_vui_encode(const struct xring_vpu_vui_params *vui,
                                       bool is_hevc,
                                       uint8_t *out_buf, size_t out_cap,
                                       size_t *out_bytes, uint32_t *out_bits);
XRING_VPU_API int xring_vpu_vui_parse_bt709(const uint8_t *buf, size_t len,
                                            bool is_hevc,
                                            uint8_t *out_primaries,
                                            uint8_t *out_transfer,
                                            uint8_t *out_matrix,
                                            bool *out_full_range);

/* Independent VC8000E/VC9000E VCMD job builder & 80B ioctl 0x40086b36 validator. */
XRING_VPU_API int xring_vpu_build_venc_job(struct xring_vpu_vcmd_builder *b,
                                           const struct xring_vpu_venc_params *p,
                                           uint8_t *vui_out, size_t vui_cap,
                                           size_t *vui_len);
XRING_VPU_API int xring_vpu_venc_reg_wr_cfg_init(struct xring_vpu_venc_core_reg_wr_cfg *cfg,
                                                 uint32_t core_id,
                                                 uint32_t core_type,
                                                 uint32_t start_reg_id,
                                                 const uint32_t *vals,
                                                 uint32_t reg_num,
                                                 uint32_t core_io_size_bytes);
XRING_VPU_API int xring_vpu_venc_reg_wr_cfg_validate(const struct xring_vpu_venc_core_reg_wr_cfg *cfg,
                                                     uint32_t core_io_size_bytes);

/* Deterministic golden profile helper shared by CLI & L1/L3 suites. */
enum xring_vpu_golden_profile {
    XRING_VPU_GOLDEN_H264_1080P      = 0,
    XRING_VPU_GOLDEN_HEVC_4K_P010    = 1,
    XRING_VPU_GOLDEN_HEVC_1440X810   = 2,
    XRING_VPU_GOLDEN_VP9_1080X1920   = 3,
    XRING_VPU_GOLDEN_AV1_1080X1920   = 4,
    XRING_VPU_GOLDEN_VENC_H264_BT709 = 5,
    XRING_VPU_GOLDEN_VENC_HEVC_BT709 = 6,
    XRING_VPU_GOLDEN_MAX             = 7
};

XRING_VPU_API const char *xring_vpu_golden_profile_name(enum xring_vpu_golden_profile prof);
XRING_VPU_API int xring_vpu_golden_profile_from_name(const char *name,
                                                     enum xring_vpu_golden_profile *out);
XRING_VPU_API int xring_vpu_build_golden_profile(enum xring_vpu_golden_profile prof,
                                                 bool afbc_override,
                                                 bool secure_axife,
                                                 struct xring_vpu_vcmd_builder *b,
                                                 struct xring_vpu_ppu0_user_cfg *opt_ppu0,
                                                 uint8_t *opt_vui, size_t vui_cap,
                                                 size_t *opt_vui_len);

#ifdef __cplusplus
}
#endif

#endif /* XRING_VPU_CODECS_H */
