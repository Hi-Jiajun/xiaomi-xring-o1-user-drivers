/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_vp9_decode.h - Independent VP9 (Bitstream & Decoding Process v0.6)
 * Profile 0 (8-bit 4:2:0 NV12) and Profile 2 (10-bit 4:2:0 P010LE MSB-aligned
 * + optional 8-bit NV12 cut_8bits) parser (IVF container, raw frames, Annex B
 * superframes, uncompressed + Boolean-coded compressed headers, forward &
 * backward probability adaptation), XRING O1 VC9000D (hw_id=0x90011033,
 * hw_build_id=0x1fde, DEC_MODE_VP9=13 / 0x0d, 0x103 16-byte tile_info format)
 * register & VCMD v1.5.0 command buffer generator, 8-slot DPB inter-frame
 * pipeline, DMA-BUF + /dev/xring_vpu_memmap SMMU IOVA adapter, and strict
 * 16-slot multi-FD isolated Mock VDEC auditor.
 */
#ifndef XRING_VPU_VP9_DECODE_H
#define XRING_VPU_VP9_DECODE_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "xring_vpu_device.h"
#include "xring_vpu_h264_decode.h"
#include "xring_vpu_hevc_decode.h"
#include "xring_vpu_uapi.h"
#include "xring_vpu_vcmd.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef XRING_VPU_API
#if defined(__GNUC__) || defined(__clang__)
#define XRING_VPU_API __attribute__((visibility("default")))
#else
#define XRING_VPU_API
#endif
#endif

/* Hardware limits & container bounds (XRING O1 VC9000D hw_build_id=0x1fde). */
#define XRING_VPU_VP9_DEC_MODE               13u   /* 0x0d in swreg[3][31:27] */
#define XRING_VPU_VP9_HW_ID_VER_103          0x90011033u /* (id>>4)&0xfff = 0x103 > 0x102 */
#define XRING_VPU_VP9_MIN_DIM                64u
#define XRING_VPU_VP9_MAX_DIM                8192u
#define XRING_VPU_VP9_MAX_STREAM_BYTES       (16u * 1024u * 1024u)
#define XRING_VPU_VP9_MAX_STREAM_OUT_BYTES   (256u * 1024u * 1024u)
#define XRING_VPU_VP9_MAX_DMABUF_BYTES       (128u * 1024u * 1024u)
#define XRING_VPU_VP9_POSIX_DMABUF_CAP       (64u * 1024u * 1024u)
#define XRING_VPU_VP9_MAX_STREAM_FRAMES      256u
#define XRING_VPU_VP9_RESULT_MAX_FRAMES      32u
#define XRING_VPU_VP9_INSPECT_MAX_FRAMES     64u
#define XRING_VPU_VP9_MAX_SUPERFRAME_FRAMES  8u

#define XRING_VPU_VP9_DPB_SLOTS              8u
#define XRING_VPU_VP9_REFS_PER_FRAME         3u    /* LAST=0, GOLDEN=1, ALTREF=2 */
#define XRING_VPU_VP9_FRAME_CONTEXTS         4u
#define XRING_VPU_VP9_SEG_COUNT              8u
#define XRING_VPU_VP9_SEG_FEAT_MAX           4u    /* ALT_Q, ALT_L, REF_FRAME, SKIP */
#define XRING_VPU_VP9_MAX_LOG2_TILE_COLS     6u    /* up to 64 tile columns */
#define XRING_VPU_VP9_MAX_LOG2_TILE_ROWS     2u    /* up to 4 tile rows */
#define XRING_VPU_VP9_MAX_TILE_COLS          64u
#define XRING_VPU_VP9_MAX_TILE_ROWS          4u
#define XRING_VPU_VP9_MAX_TILES              256u  /* 64 * 4 */

/* VP9 reference frame enum (VP9 spec v0.6 Section 6.2). */
#define XRING_VPU_VP9_REF_NONE               0u
#define XRING_VPU_VP9_REF_LAST               1u
#define XRING_VPU_VP9_REF_GOLDEN             2u
#define XRING_VPU_VP9_REF_ALTREF             3u

/* VP9 segment feature indices (VP9 spec v0.6 Section 6.2.10). */
#define XRING_VPU_VP9_SEG_LVL_ALT_Q          0u
#define XRING_VPU_VP9_SEG_LVL_ALT_L          1u
#define XRING_VPU_VP9_SEG_LVL_REF_FRAME      2u
#define XRING_VPU_VP9_SEG_LVL_SKIP           3u

/* VP9 tx_mode enum (swreg[11][29:27]). */
#define XRING_VPU_VP9_TX_ONLY_4X4            0u
#define XRING_VPU_VP9_TX_ALLOW_8X8           1u
#define XRING_VPU_VP9_TX_ALLOW_16X16         2u
#define XRING_VPU_VP9_TX_ALLOW_32X32         3u
#define XRING_VPU_VP9_TX_MODE_SELECT         4u

/* VP9 compound prediction mode enum (swreg[11][5:4]). */
#define XRING_VPU_VP9_REF_MODE_SINGLE        0u
#define XRING_VPU_VP9_REF_MODE_COMPOUND      1u
#define XRING_VPU_VP9_REF_MODE_SELECT        2u

/* VC9000D hardware swreg[11][10:8] mcomp_filt_type (raw 2-bit literal or 4). */
#define XRING_VPU_VP9_HW_FILT_SMOOTH         0u
#define XRING_VPU_VP9_HW_FILT_EIGHTTAP       1u
#define XRING_VPU_VP9_HW_FILT_SHARP          2u
#define XRING_VPU_VP9_HW_FILT_BILINEAR       3u
#define XRING_VPU_VP9_HW_FILT_SWITCHABLE     4u

/* IVF container constants. */
#define XRING_VPU_VP9_IVF_HDR_BYTES          32u
#define XRING_VPU_VP9_IVF_FRAME_HDR_BYTES    12u

/* VC9000D VP9 auxiliary buffer layout constants (#286 + #291 verified). */
#define XRING_VPU_VP9_SWREG_COUNT            768u
#define XRING_VPU_VP9_VCMD_WORDS             820u
#define XRING_VPU_VP9_STREAM_TAIL_GUARD      64u
#define XRING_VPU_VP9_RECON_ALIGN_BYTES      128u  /* dpb_align = 7 (128 B) */
/* DIRMV register pairs (swreg[132/133, 134/135, 136/137, 142/143, 144/145]) are
 * reverted to +0 dmv.iova based on #429/#451 silicon results (where #429 +0 had
 * p2_10b_ip_4f=0 B & altref_sf_18f=1,648 B while #451 +128 B regressed to 475 B &
 * 3,500 B; note OS4 Vp9CalculateBufSize 0xf73e0 / Vp9AsicInitPicture 0xf8490 uses
 * +128 B). Layout keeps +128 B tail pad and full cur_pic->dmv.size zeroing. */

/* misc_linear: prob_tbl (3,744 B) + tile_info (11,280 B) = 15,024 B (0x3AB0). */
#define XRING_VPU_VP9_PROB_TBL_OFF           0x0000u
#define XRING_VPU_VP9_PROB_TBL_BYTES         0x0EA0u /* 3,744 B, zero byte-swap */
#define XRING_VPU_VP9_ADAPT_PROB_OFF         0x0400u
#define XRING_VPU_VP9_ADAPT_PROB_BYTES       0x0AA0u /* 2,720 B adaptive context */
#define XRING_VPU_VP9_TILE_INFO_OFF          0x0EA0u
#define XRING_VPU_VP9_TILE_INFO_BYTES        0x2C10u /* 11,280 B */
#define XRING_VPU_VP9_MISC_LINEAR_BYTES      0x3AB0u /* 15,024 B -> 16 KiB page */
#define XRING_VPU_VP9_TILE_ENTRY_BYTES       16u     /* 0x103 > 0x102 16B/tile */

/* Entropy symbol counts buffer (swreg[170/171]): 13,264 B active + 16 B pad. */
#define XRING_VPU_VP9_CTX_COUNTS_ACTIVE      0x33D0u /* 13,264 B (3,316 u32) */
#define XRING_VPU_VP9_CTX_COUNTER_BYTES      0x33E0u /* 13,280 B -> 16 KiB page */

/* Single-core mandatory VP9MULTICORE_SYNC (swreg[174/175] & swreg[176/177]). */
#define XRING_VPU_VP9_MULTICORE_SYNC_BYTES         0x2000u /* 8,192 B */
#define XRING_VPU_VP9_PP0_LANCZOS_MIN_BYTES        1088u   /* 17 * 64 B -> 4 KiB page */
#define XRING_VPU_VP9_PP0_SCALE_COLBUF_PER_COL     0x00100000u /* 1 MiB * tile_cols (swreg[403..406]) */
#define XRING_VPU_VP9_PP0_SCALE_OUT_COLBUF_PER_COL 0x00060000u /* 384 KiB * tile_cols (swreg[407..410]) */
#define XRING_VPU_VP9_SEG_MAP_BYTES_PER_SB         32u
#define XRING_VPU_VP9_DMV_BYTES_PER_SB             1024u

/* Verified OS4 VC9000D VP9 scalar register constants (swreg[0]=0x90011033). */
#define XRING_VPU_VP9_SWREG2_VAL             0x00000400u /* tab_swap=0, clk_gate=1, bit[7]=0 */
#define XRING_VPU_VP9_SWREG3_BASE            0x6800010Cu /* DEC_MODE=13, [8]=1,[6]=0(no SLICE_LEVEL_EC),[3]=1,[2]=1 */
#define XRING_VPU_VP9_SWREG3_FILT_DIS        0x00004000u /* bit[14] = (lf.level == 0) */
#define XRING_VPU_VP9_SWREG3_WRITE_MVS       0x00001000u /* bit[12] = !keyframe */
#define XRING_VPU_VP9_SWREG10_SINGLE_TILE    0x00021000u /* cols=1[23:17], rows=1[16:12] */
#define XRING_VPU_VP9_SWREG12_VAL            0x00007800u /* min_cb=3[15:13], max_cb=6[12:10] */
#define XRING_VPU_VP9_SWREG55_VAL            0x00000001u /* apf_thr=1 */
#define XRING_VPU_VP9_SWREG58_VAL            0x00006210u /* single-core, rd/wr uniq, 128b, burst=16 */
#define XRING_VPU_VP9_SWREG265_VAL           0x04010000u /* axi_rd/wr=256 */
#define XRING_VPU_VP9_SWREG275_VAL           0x84FFFFC0u /* timeout override */
#define XRING_VPU_VP9_SWREG297_VAL           0x00402000u /* DEC_MODE=13 (NOT 0x00406000!) */
#define XRING_VPU_VP9_SWREG317_VAL           0x00001812u /* single/multi-core constant */
#define XRING_VPU_VP9_SWREG318_VAL           0x85000000u
#define XRING_VPU_VP9_SWREG319_VAL           0x85000000u
#define XRING_VPU_VP9_SWREG353_PP0_EN        0x08000001u
#define XRING_VPU_VP9_PP0_SWREG384_NV12      0x080C0004u /* fmt=3 (NV12 / cut_8bits) */
#define XRING_VPU_VP9_PP0_SWREG384_P010      0x08040004u /* fmt=1 (P010LE MSB-aligned) */

/* Mock VDEC multi-FD isolation limits. */
#define XRING_VPU_VP9_MOCK_MAX_FDS           16u
#define XRING_VPU_VP9_MOCK_MAX_BUFS          64u
#define XRING_VPU_VP9_MOCK_MAX_SLOTS         8u

enum xring_vpu_vp9_out_fmt {
    XRING_VPU_VP9_OUT_AUTO = 0, /* P0 8-bit -> NV12, P2 10-bit -> P010LE */
    XRING_VPU_VP9_OUT_NV12 = 1, /* 8-bit NV12 (native 8-bit or 10-bit cut_8bits) */
    XRING_VPU_VP9_OUT_P010 = 2  /* 10-bit P010LE MSB-aligned (10-bit stream only) */
};

enum xring_vpu_vp9_container {
    XRING_VPU_VP9_CONTAINER_RAW = 0,
    XRING_VPU_VP9_CONTAINER_IVF = 1
};

struct xring_vpu_vp9_ivf_header {
    uint16_t version;
    uint16_t header_len;
    char     fourcc[5];
    uint16_t width;
    uint16_t height;
    uint32_t rate;
    uint32_t scale;
    uint32_t num_frames;
};

struct xring_vpu_vp9_ivf_frame_span {
    size_t   offset;
    uint32_t size;
    uint64_t pts;
};

struct xring_vpu_vp9_subframe_span {
    size_t offset;
    size_t size;
};

struct xring_vpu_vp9_tile_entry {
    uint8_t  tile_w_sb;    /* width in 64x64 superblocks (+0x00) */
    uint8_t  tile_h_sb;    /* height in 64x64 superblocks (+0x04) */
    uint32_t start_off;    /* hardware 0x103 +0x08 (incl. 4B BE size prefix on non-last) */
    uint32_t end_off;      /* hardware 0x103 +0x0C (cumulative end relative to tile base) */
    uint32_t payload_off;  /* tile entropy bytes start offset relative to tile base */
    uint32_t payload_size; /* tile entropy bytes length */
};

struct xring_vpu_vp9_seg_params {
    uint8_t enabled;
    uint8_t update_map;
    uint8_t tree_probs[7];
    uint8_t temporal_update;
    uint8_t pred_probs[3];
    uint8_t update_data;
    uint8_t abs_or_delta_update;
    uint8_t feature_enabled[XRING_VPU_VP9_SEG_COUNT];
    int16_t feature_data[XRING_VPU_VP9_SEG_COUNT][XRING_VPU_VP9_SEG_FEAT_MAX];
};

struct xring_vpu_vp9_lf_params {
    uint8_t level;
    uint8_t sharpness;
    uint8_t delta_enabled;
    uint8_t delta_update;
    int8_t  ref_deltas[4];
    int8_t  mode_deltas[2];
};

struct xring_vpu_vp9_quant_params {
    uint8_t base_q_idx;
    int8_t  delta_q_y_dc;
    int8_t  delta_q_uv_dc;
    int8_t  delta_q_uv_ac;
    uint8_t lossless;
};

struct xring_vpu_vp9_parser_state {
    uint8_t  frame_contexts[XRING_VPU_VP9_FRAME_CONTEXTS][XRING_VPU_VP9_ADAPT_PROB_BYTES];
    uint8_t  ref_valid[XRING_VPU_VP9_DPB_SLOTS];
    uint32_t ref_width[XRING_VPU_VP9_DPB_SLOTS];
    uint32_t ref_height[XRING_VPU_VP9_DPB_SLOTS];
    uint8_t  ref_bit_depth[XRING_VPU_VP9_DPB_SLOTS];
    uint8_t  ref_subsampling_x[XRING_VPU_VP9_DPB_SLOTS];
    uint8_t  ref_subsampling_y[XRING_VPU_VP9_DPB_SLOTS];
    int8_t   lf_ref_deltas[4];
    int8_t   lf_mode_deltas[2];
    struct xring_vpu_vp9_seg_params seg;
    uint8_t  has_prev_frame;
    uint8_t  prev_is_keyframe;
    uint8_t  prev_show_frame;
    uint32_t prev_width;
    uint32_t prev_height;
    uint8_t  active_seg_map; /* 0 or 1 ping-pong slot index */
    /* Pre-frame adaptive context snapshot before forward updates (Sec 6.1.2 / 8.4). */
    uint8_t  pre_frame_context[XRING_VPU_VP9_ADAPT_PROB_BYTES];
    uint8_t  has_pre_frame_context;
    uint8_t  pre_frame_context_idx;
    uint8_t  pre_has_prev_frame;
    uint8_t  pre_prev_is_keyframe;
};

struct xring_vpu_vp9_frame {
    uint8_t  profile;                   /* 0 or 2 supported */
    uint8_t  show_existing_frame;
    uint8_t  frame_to_show_map_idx;     /* 0..7 */
    uint8_t  frame_type;                /* 0=keyframe, 1=non-keyframe */
    uint8_t  is_keyframe;
    uint8_t  show_frame;
    uint8_t  error_resilient_mode;
    uint8_t  intra_only;
    uint8_t  reset_frame_context;       /* 0..3 */
    uint8_t  refresh_frame_flags;       /* 8-bit DPB refresh mask */
    uint8_t  ref_frame_idx[XRING_VPU_VP9_REFS_PER_FRAME];       /* 0..7 */
    uint8_t  ref_frame_sign_bias[XRING_VPU_VP9_REFS_PER_FRAME]; /* 0 or 1 */
    uint8_t  allow_high_precision_mv;
    uint8_t  interp_filter_raw;         /* 0..4 for swreg[11][10:8] */
    uint8_t  interp_filter_spec;        /* VP9 v0.6 enum (0=8tap,1=smooth,2=sharp,3=bilin,4=switch) */
    uint8_t  refresh_frame_context;
    uint8_t  frame_parallel_decoding_mode;
    uint8_t  frame_context_idx;         /* 0..3 (effective after intra/err_res reset) */
    uint8_t  reset_ctx_idx;             /* 0..3 (bitstream ctx idx for reset_frame_context==2) */
    uint8_t  bit_depth;                 /* 8 or 10 supported */
    uint8_t  color_space;               /* 0..7 */
    uint8_t  color_range;               /* 0=studio, 1=full */
    uint8_t  subsampling_x;             /* 1 for 4:2:0 */
    uint8_t  subsampling_y;             /* 1 for 4:2:0 */
    uint8_t  has_render_size;
    uint32_t display_width;             /* frame_width */
    uint32_t display_height;            /* frame_height */
    uint32_t render_width;
    uint32_t render_height;
    uint32_t coded_width;               /* align_up(display_width, 8) */
    uint32_t coded_height;              /* align_up(display_height, 8) */
    uint32_t sb_cols;                   /* ceil(display_width / 64) */
    uint32_t sb_rows;                   /* ceil(display_height / 64) */
    uint8_t  log2_tile_cols;            /* 0..6 */
    uint8_t  log2_tile_rows;            /* 0..2 */
    uint32_t tile_cols;                 /* 1 << log2_tile_cols */
    uint32_t tile_rows;                 /* 1 << log2_tile_rows */
    uint32_t hw_tile_rows;              /* swreg[10][16:12] effective rows per Vp9AsicRun */
    uint32_t uncomp_hdr_bytes;
    uint32_t comp_hdr_bytes;
    uint32_t header_bytes;              /* uncomp_hdr_bytes + comp_hdr_bytes */
    uint32_t frame_bytes;               /* full raw VP9 subframe bytes */
    uint32_t tile_data_bytes;           /* frame_bytes - header_bytes */
    uint8_t  tx_mode;                   /* 0..4 */
    uint8_t  comp_ref_allowed;
    uint8_t  comp_pred_mode;            /* 0..2 */
    uint8_t  comp_fixed_ref;            /* 0..3 */
    uint8_t  comp_var_ref[2];           /* 0..3 */
    uint8_t  tempor_mvp_enable;         /* swreg[5][11] */
    uint8_t  active_seg_map;            /* 0 or 1 ping-pong slot */
    uint8_t  needs_backward_adapt;      /* refresh_frame_context && !frame_parallel && !err_res */
    uint32_t bool_updates_applied;      /* count of forward prob diffs applied */
    struct xring_vpu_vp9_quant_params quant;
    struct xring_vpu_vp9_lf_params    lf;
    struct xring_vpu_vp9_seg_params   seg;
    uint32_t num_tile_entries;          /* 1..256 */
    struct xring_vpu_vp9_tile_entry   tiles[XRING_VPU_VP9_MAX_TILES];
    uint8_t  prob_tbl[XRING_VPU_VP9_PROB_TBL_BYTES]; /* 3,744 B zero-swap VC9000D layout */
};

struct xring_vpu_vp9_buf_layout {
    enum xring_vpu_vp9_out_fmt out_fmt;
    bool     cut_8bits;
    uint32_t display_width;
    uint32_t display_height;
    uint32_t coded_width;
    uint32_t coded_height;
    uint32_t sb_cols;
    uint32_t sb_rows;
    uint32_t recon_stride_bytes;        /* 4x4 tiled 128B aligned packed 8/10-bit stride */
    size_t   recon_y_bytes;             /* 128B aligned logical */
    size_t   recon_c_bytes;             /* 128B aligned logical */
    size_t   recon_y_alloc_bytes;       /* 4 KiB page aligned */
    size_t   recon_c_alloc_bytes;       /* 4 KiB page aligned */
    size_t   dmv_bytes;                 /* align_up(sb_cols*sb_rows*1024,128)+128 */
    size_t   dmv_alloc_bytes;           /* 4 KiB page aligned */
    size_t   misc_linear_bytes;         /* 0x3AB0 (15,024 B) */
    size_t   misc_linear_alloc_bytes;   /* 16,384 B */
    size_t   ctx_counter_bytes;         /* 0x33E0 (13,280 B) */
    size_t   ctx_counter_alloc_bytes;   /* 16,384 B */
    size_t   seg_map_slot_bytes;        /* sb_cols * sb_rows * 32 */
    size_t   seg_map_total_bytes;       /* 2 * seg_map_slot_bytes */
    size_t   seg_map_alloc_bytes;       /* 4 KiB page aligned */
    size_t   multicore_sync_bytes;      /* 8,192 B */
    size_t   tile_filter_bytes;         /* (tile_cols-1)*align64(h)*20 (0 if 1 col) */
    size_t   tile_edge_rfc_off;         /* swreg[271..274] offset in tile_edge buffer */
    size_t   tile_edge_alloc_bytes;     /* tile_filter + 4 KiB guard page */
    size_t   filter_ctrl_bytes;         /* (tile_cols-1)*align64(h)*32 (0 if 1 col) */
    size_t   filter_ctrl_alloc_bytes;   /* max(4096, align4096(filter_ctrl_bytes)) */
    size_t   pp0_lanczos_alloc_bytes;   /* 4,096 B */
    size_t   pp_tile_reorder_bytes;     /* tile_cols>1: align16(h)*bd*36*tile_cols, else 0 */
    size_t   pp_tile_reorder_alloc_bytes;
    size_t   pp0_scale_colbuf_alloc_bytes;     /* tile_cols>1: 1 MiB * tile_cols, else 0 */
    size_t   pp0_scale_out_colbuf_alloc_bytes; /* tile_cols>1: 384 KiB * tile_cols, else 0 */
    uint32_t pp0_ystride;
    uint32_t pp0_cstride;
    size_t   pp0_y_bytes;
    size_t   pp0_c_bytes;
    size_t   pp0_y_alloc_bytes;
    size_t   pp0_c_alloc_bytes;
    size_t   pp0_packed_bytes;          /* tight unpadded NV12 or P010LE frame size */
};

struct xring_vpu_vp9_ref_hw {
    bool     valid;
    uint32_t width;
    uint32_t height;
    uint8_t  bit_depth;
    uint32_t y_stride;
    uint32_t c_stride;
    uint64_t y_iova;
    size_t   y_bytes;
    uint64_t c_iova;
    size_t   c_bytes;
    uint64_t dmv_iova;
    size_t   dmv_bytes;
};

struct xring_vpu_vp9_hw_bufs {
    enum xring_vpu_vp9_out_fmt out_fmt;
    uint64_t stream_buf_iova;           /* base of allocated stream DMA-BUF (16B aligned) */
    size_t   stream_buf_size;           /* total stream DMA-BUF size */
    uint64_t stream_frame_off;          /* byte offset of raw VP9 frame inside stream_buf */
    uint64_t recon_y_iova;
    size_t   recon_y_bytes;
    uint64_t recon_c_iova;
    size_t   recon_c_bytes;
    uint64_t dmv_iova;
    size_t   dmv_bytes;
    uint64_t misc_prob_iova;            /* swreg[172/173] (3,744 B) */
    uint64_t misc_tile_iova;            /* swreg[166/167] (11,280 B) */
    size_t   misc_total_bytes;
    uint64_t ctx_counter_iova;          /* swreg[170/171] (13,280 B) */
    size_t   ctx_counter_bytes;
    uint64_t seg_map_iova;              /* double-buffered ping-pong base (78/79 write, 80/81 read) */
    size_t   seg_map_slot_bytes;
    size_t   seg_map_total_bytes;
    uint64_t multicore_sync_iova;       /* swreg[174/175] & swreg[176/177] (8,192 B) */
    size_t   multicore_sync_bytes;
    uint64_t tile_edge_iova;            /* swreg[178/179] (filter) + rfc_off -> swreg[271..274] */
    size_t   tile_edge_bytes;
    uint64_t filter_ctrl_iova;          /* swreg[182/183] */
    size_t   filter_ctrl_bytes;
    bool     zero_single_tile_aux_regs; /* false = map 4K guard (anti-SMMU prefetch); true = OS4 0 */
    uint64_t pp0_lanczos_iova;          /* swreg[401/402] */
    size_t   pp0_lanczos_bytes;
    uint64_t pp_tile_reorder_iova;      /* tile_cols>1: swreg[362/363] & swreg[364/365] */
    size_t   pp_tile_reorder_bytes;
    uint64_t pp0_scale_colbuf_iova;     /* tile_cols>1: swreg[403/404] & swreg[405/406] */
    size_t   pp0_scale_colbuf_bytes;
    uint64_t pp0_scale_out_colbuf_iova; /* tile_cols>1: swreg[407/408] & swreg[409/410] */
    size_t   pp0_scale_out_colbuf_bytes;
    uint64_t pp0_y_iova;                /* swreg[385/386] */
    size_t   pp0_y_bytes;
    uint64_t pp0_c_iova;                /* swreg[387/388] & swreg[389/390] */
    size_t   pp0_c_bytes;
    uint32_t pp0_ystride;
    uint32_t pp0_cstride;
    /* Optional inter-frame references (required when !is_keyframe && !intra_only). */
    struct xring_vpu_vp9_ref_hw refs[XRING_VPU_VP9_REFS_PER_FRAME];
    uint64_t prev_dmv_iova;             /* swreg[134/135] (fallback to refs[0].dmv if 0) */
    size_t   prev_dmv_bytes;
};

struct xring_vpu_vp9_reg_image {
    uint32_t swreg[XRING_VPU_VP9_SWREG_COUNT];
    uint32_t recon_stride_bytes;
    uint32_t pp0_ystride;
    uint32_t pp0_cstride;
    uint32_t out_width;
    uint32_t out_height;
    enum xring_vpu_vp9_out_fmt out_fmt;
    bool     cut_8bits;
    uint64_t aligned_stream_iova;
    uint32_t stream_start_bit;
    uint32_t stream_eff_len;
    uint32_t stream_rem_buf;
};

struct xring_vpu_vp9_mock_buf {
    bool     in_use;
    int      fd;
    uint64_t iova;
    uint8_t *va;
    size_t   size;
    uint32_t flags;
    uint32_t sync_start_cnt;
    uint32_t sync_end_cnt;
};

struct xring_vpu_vp9_mock_vdec {
    pthread_mutex_t lock;
    bool     initialized;
    uint32_t hw_id;          /* default 0x90011033 */
    uint32_t hw_build_id;    /* default 0x00001FDE */
    uint32_t vcmd_hw_ver;    /* default 0x43421500 */
    uint16_t axife_off;      /* default 0x0400 */
    uint16_t main_off;       /* default 0x0800 */
    uint64_t next_iova;
    int      next_buf_fd;
    bool     fd_open[XRING_VPU_VP9_MOCK_MAX_FDS];
    int      slot_owner_fd[XRING_VPU_VP9_MOCK_MAX_SLOTS];
    bool     slot_reserved[XRING_VPU_VP9_MOCK_MAX_SLOTS];
    uint32_t slot_cmdbuf[XRING_VPU_VP9_MOCK_MAX_SLOTS][XRING_VPU_VP9_VCMD_WORDS];
    size_t   slot_cmdbuf_words[XRING_VPU_VP9_MOCK_MAX_SLOTS];
    uint32_t slot_status[XRING_VPU_VP9_MOCK_MAX_SLOTS][XRING_VPU_VDEC_STATUS_WORDS];
    uint32_t last_swreg[XRING_VPU_VP9_SWREG_COUNT];
    uint32_t last_tile_info_head[4];
    uint32_t submit_count;
    uint32_t reserve_count;
    uint32_t release_count;
    uint32_t alloc_count;
    uint32_t free_count;
    uint32_t sync_count;
    /* Fault injection knobs (0 = disabled). */
    int      inject_wait_errno;
    uint32_t inject_swreg1;
    uint32_t inject_alloc_fail_at;
    uint32_t inject_sync_fail_at;
    bool     inject_nonzero_ctx_counts;
    /* Last audit outcome. */
    bool     last_audit_passed;
    int      last_audit_errno;
    uint32_t last_verified_regs;
    char     last_audit_msg[160];
    struct xring_vpu_vp9_mock_buf bufs[XRING_VPU_VP9_MOCK_MAX_BUFS];
};

struct xring_vpu_vp9_decode_opts {
    const char                        *vdec_dev_path;
    const char                        *memmap_dev_path;
    const char                        *dma_heap_path;
    enum xring_vpu_vp9_out_fmt         out_fmt;
    uint32_t                           pp0_stride_align; /* 0 -> 16; pow2 in 16..2048 */
    uint32_t                           max_frames;       /* 0 -> default (256 for stream) */
    uint16_t                           priority;
    uint64_t                           frequency_hz;
    uint64_t                           owner_tag;
    bool                               mock_mode;
    bool                               strict_single_frame; /* reject multi-frame in decode_frame */
    bool                               zero_single_tile_aux_regs;
    const struct xring_vpu_dev_ops    *dev_ops;
    xring_vpu_read_status_fn           read_status_fn;
    void                              *status_ctx;
    const struct xring_vpu_dmabuf_ops *dmabuf_ops;
};

struct xring_vpu_vp9_frame_summary {
    uint32_t frame_index;
    uint8_t  profile;
    uint8_t  bit_depth;
    uint8_t  is_keyframe;
    uint8_t  intra_only;
    uint8_t  show_existing_frame;
    uint8_t  show_frame;
    uint8_t  frame_to_show_map_idx;
    uint8_t  refresh_frame_flags;
    uint8_t  ref_frame_idx[XRING_VPU_VP9_REFS_PER_FRAME];
    uint8_t  frame_context_idx;
    uint8_t  frame_parallel_decoding_mode;
    uint8_t  tx_mode;
    uint8_t  base_q_idx;
    uint8_t  lf_level;
    uint8_t  seg_enabled;
    uint8_t  lossless;
    uint8_t  backward_adapted;
    uint32_t width;
    uint32_t height;
    uint32_t tile_cols;
    uint32_t tile_rows;
    uint32_t header_bytes;
    uint32_t tile_data_bytes;
    uint32_t bool_updates_applied;
    uint32_t swreg3;
    uint32_t swreg8;
    uint32_t swreg10;
    uint32_t swreg30;
    uint32_t swreg59;
    uint32_t swreg314;
    uint32_t swreg384;
    uint32_t swreg391;
    uint32_t tile0_words[4];
    uint32_t mock_verified_regs;
};

struct xring_vpu_vp9_decode_result {
    enum xring_vpu_vp9_container container;
    struct xring_vpu_vp9_ivf_header ivf;
    struct xring_vpu_vp9_frame      last_frame;
    struct xring_vpu_vp9_buf_layout layout;
    struct xring_vpu_health_report  health;
    uint16_t                        cmdbuf_id;
    uint32_t                        vcmd_word_count;
    uint32_t                        exe_status;
    uint32_t                        status_words[XRING_VPU_VDEC_STATUS_WORDS];
    uint32_t                        last_swreg[XRING_VPU_VP9_SWREG_COUNT];
    bool                            has_last_swreg;
    uint32_t                        tile_info_head[4];
    enum xring_vpu_vp9_out_fmt      out_fmt;
    bool                            cut_8bits;
    uint32_t                        out_width;
    uint32_t                        out_height;
    uint32_t                        out_ystride;
    uint32_t                        out_cstride;
    size_t                          frame_out_bytes;
    size_t                          out_bytes;
    uint32_t                        packets_read;
    uint32_t                        superframes_unpacked;
    uint32_t                        frames_decoded;      /* hardware submits */
    uint32_t                        frames_output;       /* shown frames written */
    uint32_t                        keyframes;
    uint32_t                        intra_only_frames;
    uint32_t                        inter_frames;
    uint32_t                        show_existing_frames;
    uint32_t                        backward_adapt_count;
    uint32_t                        dmabufs_allocated;
    uint32_t                        dmabufs_freed;
    uint32_t                        frames_recorded;
    struct xring_vpu_vp9_frame_summary frames[XRING_VPU_VP9_RESULT_MAX_FRAMES];
    size_t                          p010_low6_nonzero;
    bool                            dec_rdy_int;
    bool                            mock_used;
    bool                            mock_audit_passed;
    uint32_t                        mock_verified_regs;
    char                            mock_audit_msg[160];
};

struct xring_vpu_vp9_inspect_entry {
    uint32_t packet_index;
    uint32_t subframe_index;
    size_t   byte_offset;
    uint32_t byte_size;
    uint64_t pts;
    uint8_t  profile;
    uint8_t  bit_depth;
    uint8_t  subsampling_x;
    uint8_t  subsampling_y;
    uint8_t  is_keyframe;
    uint8_t  intra_only;
    uint8_t  show_existing_frame;
    uint8_t  show_frame;
    uint8_t  error_resilient_mode;
    uint8_t  frame_parallel_decoding_mode;
    uint8_t  frame_context_idx;
    uint8_t  refresh_frame_flags;
    uint8_t  ref_frame_idx[XRING_VPU_VP9_REFS_PER_FRAME];
    uint8_t  tx_mode;
    uint8_t  base_q_idx;
    uint8_t  lf_level;
    uint8_t  lf_sharpness;
    uint8_t  seg_enabled;
    uint8_t  lossless;
    uint32_t width;
    uint32_t height;
    uint32_t tile_cols;
    uint32_t tile_rows;
    uint32_t header_bytes;
    uint32_t tile_data_bytes;
    uint32_t bool_updates_applied;
    int      frame_errno;
};

struct xring_vpu_vp9_stream_inspect {
    enum xring_vpu_vp9_container container;
    struct xring_vpu_vp9_ivf_header ivf;
    uint32_t packet_count;
    uint32_t superframe_count;
    uint32_t subframe_count;
    uint32_t shown_frame_count;
    uint32_t keyframe_count;
    uint32_t intra_only_count;
    uint32_t inter_frame_count;
    uint32_t show_existing_count;
    uint32_t max_tile_cols;
    uint32_t max_tile_rows;
    bool     has_resolution_change;
    bool     single_frame_supported;
    bool     stream_supported;
    int      reject_errno;
    uint32_t recorded;
    struct xring_vpu_vp9_inspect_entry entries[XRING_VPU_VP9_INSPECT_MAX_FRAMES];
};

/* Initialize persistent VP9 parser state (4 default prob contexts, 8 empty ref slots). */
XRING_VPU_API void xring_vpu_vp9_parser_state_init(struct xring_vpu_vp9_parser_state *st);

/* Populate exact 3,744 B (0x0EA0) zero-swap VC9000D default VP9 probability table. */
XRING_VPU_API int xring_vpu_vp9_fill_default_probs(uint8_t *dst, size_t dst_len);

/* Parse 32-byte IVF header (requires "DKIF" magic, version 0, header_len >= 32, "VP90"). */
XRING_VPU_API int xring_vpu_vp9_parse_ivf_header(const uint8_t *buf,
                                                 size_t len,
                                                 struct xring_vpu_vp9_ivf_header *out);

/* Read next 12-byte IVF frame header + bounds-checked span; returns 1 on frame, 0 on EOF, <0 err. */
XRING_VPU_API int xring_vpu_vp9_next_ivf_frame(const uint8_t *buf,
                                               size_t len,
                                               size_t *cursor,
                                               struct xring_vpu_vp9_ivf_frame_span *out);

/* Unpack a raw VP9 packet into 1..8 subframe spans (handles Annex B superframe index). */
XRING_VPU_API int xring_vpu_vp9_unpack_superframe(const uint8_t *pkt,
                                                  size_t pkt_len,
                                                  struct xring_vpu_vp9_subframe_span *out_spans,
                                                  size_t max_spans,
                                                  size_t *out_count,
                                                  bool *out_was_superframe);

/* Parse one raw VP9 subframe (uncompressed header + bool compressed header + tile table). */
XRING_VPU_API int xring_vpu_vp9_parse_frame(const uint8_t *raw,
                                            size_t raw_len,
                                            struct xring_vpu_vp9_parser_state *opt_state,
                                            struct xring_vpu_vp9_frame *out);

/* Commit parser state DPB slot metadata / prev-frame / seg ping-pong after frame decode. */
XRING_VPU_API int xring_vpu_vp9_state_commit(struct xring_vpu_vp9_parser_state *st,
                                             const struct xring_vpu_vp9_frame *frame);

/* Apply VP9 v0.6 Section 8.4 backward probability adaptation from 13,280 B ctx_counter. */
XRING_VPU_API int xring_vpu_vp9_adapt_probs(struct xring_vpu_vp9_parser_state *st,
                                            const struct xring_vpu_vp9_frame *frame,
                                            const uint8_t *ctx_counter,
                                            size_t ctx_counter_len);

/* Inspect an IVF or raw VP9 stream/packet and report all frames and Fail-Closed status. */
XRING_VPU_API int xring_vpu_vp9_inspect_stream(const uint8_t *data,
                                               size_t len,
                                               struct xring_vpu_vp9_stream_inspect *out);

/* Resolve effective PP0 output format (NV12 or P010); rejects 8-bit -> P010 with -ENOTSUP. */
XRING_VPU_API int xring_vpu_vp9_resolve_out_fmt(uint8_t bit_depth,
                                                enum xring_vpu_vp9_out_fmt req_fmt,
                                                enum xring_vpu_vp9_out_fmt *out_fmt,
                                                bool *out_cut_8bits);

/* Calculate aligned DMA-BUF sizes, 4x4 tiled packed 8/10-bit recon stride, and PP0 strides. */
XRING_VPU_API int xring_vpu_vp9_calc_buf_layout(const struct xring_vpu_vp9_frame *frame,
                                                enum xring_vpu_vp9_out_fmt req_fmt,
                                                uint32_t pp0_stride_align,
                                                struct xring_vpu_vp9_buf_layout *out);

/* Fill 11,280 B (0x2C10) VC9000D 0x103 (>0x102) 16-byte/tile table (zeros unused tail). */
XRING_VPU_API int xring_vpu_vp9_fill_tile_info(const struct xring_vpu_vp9_frame *frame,
                                               size_t strm_buf_cap,
                                               uint8_t *dst,
                                               size_t dst_len);

/* Fill 15,024 B (0x3AB0) misc_linear DMA-BUF: prob_tbl (+0x0) + tile_info (+0xEA0). */
XRING_VPU_API int xring_vpu_vp9_fill_misc_linear(const struct xring_vpu_vp9_frame *frame,
                                                 size_t strm_buf_cap,
                                                 uint8_t *dst,
                                                 size_t dst_len);

/* Build full 768-register XRING O1 VC9000D (hw_id=0x90011033, DEC_MODE=13) register bank. */
XRING_VPU_API int xring_vpu_vp9_build_frame_regs(const struct xring_vpu_vp9_frame *frame,
                                                 const struct xring_vpu_vp9_hw_bufs *bufs,
                                                 struct xring_vpu_vp9_reg_image *out_regs);

/* Serialize VC9000D VP9 register bank into an 820-word VCMD v1.5.0 command buffer. */
XRING_VPU_API int xring_vpu_vp9_build_vcmd(const struct xring_vpu_vp9_reg_image *regs,
                                           uint16_t axife_off,
                                           uint16_t main_off,
                                           uint64_t status_slot_iova,
                                           uint32_t *out_words,
                                           size_t max_words,
                                           size_t *out_word_count);

/* Thread-safe 16-slot multi-FD isolated Mock VDEC + DMA-BUF backend lifecycle. */
XRING_VPU_API int  xring_vpu_vp9_mock_vdec_init(struct xring_vpu_vp9_mock_vdec *m);
XRING_VPU_API void xring_vpu_vp9_mock_vdec_destroy(struct xring_vpu_vp9_mock_vdec *m);
XRING_VPU_API void xring_vpu_vp9_mock_vdec_get_ops(struct xring_vpu_vp9_mock_vdec *m,
                                                   struct xring_vpu_dev_ops *out_dev_ops,
                                                   xring_vpu_read_status_fn *out_status_fn,
                                                   void **out_status_ctx,
                                                   struct xring_vpu_dmabuf_ops *out_dmabuf_ops);

/* End-to-end single-frame VP9 P0/P2 keyframe (or intra-only) decode (IVF or raw). */
XRING_VPU_API int xring_vpu_vp9_decode_frame(const uint8_t *data,
                                             size_t data_len,
                                             const struct xring_vpu_vp9_decode_opts *opts,
                                             uint8_t **out_pixels,
                                             size_t *out_bytes,
                                             struct xring_vpu_vp9_decode_result *out_res);

/* End-to-end multi-frame VP9 P0/P2 stream decode with 8-slot DPB & inter/superframe support. */
XRING_VPU_API int xring_vpu_vp9_decode_stream(const uint8_t *data,
                                              size_t data_len,
                                              const struct xring_vpu_vp9_decode_opts *opts,
                                              uint8_t **out_pixels,
                                              size_t *out_bytes,
                                              struct xring_vpu_vp9_decode_result *out_res);

/* Synthesize a minimal spec-valid VP9 P0 (8-bit) or P2 (10-bit) keyframe (raw or IVF). */
XRING_VPU_API int xring_vpu_vp9_synth_test_keyframe(uint32_t width,
                                                    uint32_t height,
                                                    bool profile2_10bit,
                                                    bool wrap_ivf,
                                                    uint8_t *out_buf,
                                                    size_t out_cap,
                                                    size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* XRING_VPU_VP9_DECODE_H */
