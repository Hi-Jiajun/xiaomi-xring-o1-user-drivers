/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_hevc_decode.h - Independent HEVC (ITU-T H.265) Main (8-bit NV12)
 * and Main10 (10-bit P010LE MSB-aligned + optional 8-bit NV12 cut_8bits)
 * progressive 4:2:0 single-tile single-slice IRAP (IDR_W_RADL / IDR_N_LP /
 * CRA) parser, XRING O1 VC9000D (hw_build_id=0x1fde, DEC_MODE_HEVC=12)
 * register & VCMD v1.5.0 command buffer generator, DMA-BUF +
 * /dev/xring_vpu_memmap SMMU IOVA adapter, strict Mock VDEC auditor, and
 * NV12/P010LE golden comparator.
 */
#ifndef XRING_VPU_HEVC_DECODE_H
#define XRING_VPU_HEVC_DECODE_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "xring_vpu_device.h"
#include "xring_vpu_h264_decode.h"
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

#define XRING_VPU_HEVC_MAX_STREAM_BYTES      (16u * 1024u * 1024u)
#define XRING_VPU_HEVC_MIN_DIM               64u
#define XRING_VPU_HEVC_MIN_DISP_DIM          48u
#define XRING_VPU_HEVC_MAX_DIM               4096u
#define XRING_VPU_HEVC_DEC_MODE              12u   /* 0x0c in swreg[3][31:27] */

#define XRING_VPU_HEVC_PROFILE_MAIN          1u
#define XRING_VPU_HEVC_PROFILE_MAIN10        2u

#define XRING_VPU_HEVC_NAL_TRAIL_N           0u
#define XRING_VPU_HEVC_NAL_TRAIL_R           1u
#define XRING_VPU_HEVC_NAL_TSA_N             2u
#define XRING_VPU_HEVC_NAL_TSA_R             3u
#define XRING_VPU_HEVC_NAL_STSA_N            4u
#define XRING_VPU_HEVC_NAL_STSA_R            5u
#define XRING_VPU_HEVC_NAL_RADL_N            6u
#define XRING_VPU_HEVC_NAL_RADL_R            7u
#define XRING_VPU_HEVC_NAL_RASL_N            8u
#define XRING_VPU_HEVC_NAL_RASL_R            9u
#define XRING_VPU_HEVC_NAL_BLA_W_LP          16u
#define XRING_VPU_HEVC_NAL_BLA_W_RADL        17u
#define XRING_VPU_HEVC_NAL_BLA_N_LP          18u
#define XRING_VPU_HEVC_NAL_IDR_W_RADL        19u
#define XRING_VPU_HEVC_NAL_IDR_N_LP          20u
#define XRING_VPU_HEVC_NAL_CRA_NUT           21u
#define XRING_VPU_HEVC_NAL_VPS               32u
#define XRING_VPU_HEVC_NAL_SPS               33u
#define XRING_VPU_HEVC_NAL_PPS               34u
#define XRING_VPU_HEVC_NAL_AUD               35u
#define XRING_VPU_HEVC_NAL_EOS               36u
#define XRING_VPU_HEVC_NAL_EOB               37u
#define XRING_VPU_HEVC_NAL_FD                38u
#define XRING_VPU_HEVC_NAL_PREFIX_SEI        39u
#define XRING_VPU_HEVC_NAL_SUFFIX_SEI        40u

#define XRING_VPU_HEVC_SLICE_TYPE_B          0u
#define XRING_VPU_HEVC_SLICE_TYPE_P          1u
#define XRING_VPU_HEVC_SLICE_TYPE_I          2u

#define XRING_VPU_HEVC_SWREG_COUNT           768u
#define XRING_VPU_HEVC_VCMD_WORDS            820u
#define XRING_VPU_HEVC_STREAM_TAIL_GUARD     64u

/* misc_linear DMA-BUF layout (SwLogHevcBufInfo / OS4 0xa59c8): 0x1200 -> 8 KiB. */
#define XRING_VPU_HEVC_MISC_SL_OFF           0x0000u
#define XRING_VPU_HEVC_MISC_SL_BYTES         0x0400u /* 1024 B (128B aligned) */
#define XRING_VPU_HEVC_MISC_TILE_OFF         0x0400u
#define XRING_VPU_HEVC_MISC_TILE_BYTES       0x0E00u /* 3584 B (align_up(0xdd0, 128)) */
#define XRING_VPU_HEVC_MISC_MIN_BYTES        0x1200u /* 4608 B -> 8192 B page-aligned */

#define XRING_VPU_HEVC_PP0_LANCZOS_MIN_BYTES 1088u   /* 17 * 64 B -> 4 KiB page-aligned */
#define XRING_VPU_HEVC_STRM_STATUS_MIN_BYTES 64u     /* 64 B -> 4 KiB page-aligned */
#define XRING_VPU_HEVC_RECON_ALIGN_BYTES     128u    /* dpb_align = 7 (DEC_ALIGN_128B) */
#define XRING_VPU_HEVC_REF_SLOTS             16u
#define XRING_VPU_HEVC_MAX_VPS               16u
#define XRING_VPU_HEVC_MAX_SPS               16u
#define XRING_VPU_HEVC_MAX_PPS               64u
#define XRING_VPU_HEVC_MAX_ST_RPS            64u
#define XRING_VPU_HEVC_MAX_LT_RPS_SPS        32u
#define XRING_VPU_HEVC_MAX_TILE_COLS_HW      64u
#define XRING_VPU_HEVC_MAX_TILE_ROWS_HW      31u
#define XRING_VPU_HEVC_INSPECT_MAX_VCL       64u
#define XRING_VPU_HEVC_MOCK_MAX_BUFS         32u

/* Verified OS4 PP0 swreg[384] control words (PP_OUT_FMT @ 0x120008). */
#define XRING_VPU_HEVC_PP0_SWREG384_NV12     0x080C0004u /* fmt=3 (YUV420_8BIT / cut_8bits) */
#define XRING_VPU_HEVC_PP0_SWREG384_P010     0x08040004u /* fmt=1 (YUV420_P010 MSB-aligned) */

/* Verified OS4 common HEVC register constants (hw_build_id=0x1fde, single-core). */
#define XRING_VPU_HEVC_SWREG2_VAL            0x00003400u /* bit[7]=0 (unlike H.264 0x3480) */
#define XRING_VPU_HEVC_SWREG10_SINGLE_TILE   0x00021000u /* tile_cols=1, tile_rows=1 */
#define XRING_VPU_HEVC_SWREG55_VAL           0x00000001u
#define XRING_VPU_HEVC_SWREG58_VAL           0x00006210u /* single-core ([30:29]=0) */
#define XRING_VPU_HEVC_SWREG265_VAL          0x04010000u
#define XRING_VPU_HEVC_SWREG275_VAL          0x84FFFFC0u
#define XRING_VPU_HEVC_SWREG297_VAL          0x00406000u /* DEC_MODE=12 */
#define XRING_VPU_HEVC_SWREG317_VAL          0x00001812u /* single-core */
#define XRING_VPU_HEVC_SWREG318_VAL          0x85000000u
#define XRING_VPU_HEVC_SWREG319_VAL          0x85000000u
#define XRING_VPU_HEVC_SWREG353_PP0_EN       0x08000001u

enum xring_vpu_hevc_out_fmt {
    XRING_VPU_HEVC_OUT_AUTO = 0, /* 8-bit stream -> NV12, 10-bit stream -> P010LE */
    XRING_VPU_HEVC_OUT_NV12 = 1, /* 8-bit NV12 (native 8-bit, or 10-bit cut_8bits) */
    XRING_VPU_HEVC_OUT_P010 = 2  /* 10-bit P010LE MSB-aligned (10-bit stream only) */
};

struct xring_vpu_hevc_vps {
    uint8_t  vps_id;
    uint8_t  base_layer_internal_flag;
    uint8_t  base_layer_available_flag;
    uint8_t  max_layers_minus1;
    uint8_t  max_sub_layers_minus1;
    uint8_t  temporal_id_nesting_flag;
    uint8_t  general_profile_space;
    uint8_t  general_tier_flag;
    uint8_t  general_profile_idc;
    uint8_t  general_level_idc;
    uint8_t  general_progressive_source_flag;
    uint8_t  general_interlaced_source_flag;
    uint32_t general_profile_compatibility_flags;
};

struct xring_vpu_hevc_sps {
    uint8_t  vps_id;
    uint8_t  sps_id;
    uint8_t  max_sub_layers_minus1;
    uint8_t  temporal_id_nesting_flag;
    uint8_t  general_profile_space;
    uint8_t  general_tier_flag;
    uint8_t  general_profile_idc;
    uint8_t  general_level_idc;
    uint8_t  general_progressive_source_flag;
    uint8_t  general_interlaced_source_flag;
    uint32_t general_profile_compatibility_flags;
    uint8_t  chroma_format_idc;
    uint8_t  separate_colour_plane_flag;
    uint32_t pic_width_in_luma_samples;
    uint32_t pic_height_in_luma_samples;
    uint8_t  conformance_window_flag;
    uint32_t conf_win_left_offset;
    uint32_t conf_win_right_offset;
    uint32_t conf_win_top_offset;
    uint32_t conf_win_bottom_offset;
    uint32_t crop_x;
    uint32_t crop_y;
    uint32_t display_width;
    uint32_t display_height;
    uint8_t  bit_depth_luma_minus8;
    uint8_t  bit_depth_chroma_minus8;
    uint8_t  log2_max_pic_order_cnt_lsb_minus4;
    uint8_t  max_dec_pic_buffering_minus1;
    uint8_t  log2_min_cb_size;   /* minus3 + 3 (3..6) */
    uint8_t  log2_max_cb_size;   /* log2_min_cb + diff (4..6, absolute) */
    uint8_t  log2_min_tb_size;   /* minus2 + 2 (2..5) */
    uint8_t  log2_max_tb_size;   /* log2_min_tb + diff (2..5, absolute) */
    uint8_t  max_transform_hierarchy_depth_inter;
    uint8_t  max_transform_hierarchy_depth_intra;
    uint8_t  scaling_list_enabled_flag;
    uint8_t  amp_enabled_flag;
    uint8_t  sample_adaptive_offset_enabled_flag;
    uint8_t  pcm_enabled_flag;
    uint8_t  pcm_sample_bit_depth_luma;   /* 0 when pcm=0, else minus1+1 */
    uint8_t  pcm_sample_bit_depth_chroma; /* 0 when pcm=0, else minus1+1 */
    uint8_t  log2_min_pcm_cb_size;        /* 0 when pcm=0, else minus3+3 */
    uint8_t  log2_max_pcm_cb_size;        /* 0 when pcm=0, else min+diff */
    uint8_t  pcm_loop_filter_disabled_flag;
    uint8_t  num_short_term_ref_pic_sets;
    uint8_t  long_term_ref_pics_present_flag;
    uint8_t  num_long_term_ref_pics_sps;
    uint8_t  sps_temporal_mvp_enabled_flag;
    uint8_t  strong_intra_smoothing_enabled_flag;
    uint8_t  vui_parameters_present_flag;
    uint8_t  vui_field_seq_flag;
    uint32_t pic_width_in_cbs;
    uint32_t pic_height_in_cbs;
    uint32_t pic_width_in_ctbs;
    uint32_t pic_height_in_ctbs;
    uint8_t  partial_ctb_x;
    uint8_t  partial_ctb_y;
};

struct xring_vpu_hevc_pps {
    uint8_t pps_id;
    uint8_t sps_id;
    uint8_t dependent_slice_segments_enabled_flag;
    uint8_t output_flag_present_flag;
    uint8_t num_extra_slice_header_bits;
    uint8_t sign_data_hiding_enabled_flag;
    uint8_t cabac_init_present_flag;
    uint8_t num_ref_idx_l0_default_active_minus1;
    uint8_t num_ref_idx_l1_default_active_minus1;
    int8_t  init_qp_minus26;
    uint8_t constrained_intra_pred_flag;
    uint8_t transform_skip_enabled_flag;
    uint8_t cu_qp_delta_enabled_flag;
    uint8_t diff_cu_qp_delta_depth;
    int8_t  pps_cb_qp_offset;
    int8_t  pps_cr_qp_offset;
    uint8_t pps_slice_chroma_qp_offsets_present_flag;
    uint8_t weighted_pred_flag;
    uint8_t weighted_bipred_flag;
    uint8_t transquant_bypass_enabled_flag;
    uint8_t tiles_enabled_flag;
    uint8_t num_tile_columns_minus1;
    uint8_t num_tile_rows_minus1;
    uint8_t uniform_spacing_flag;
    uint16_t tile_col_width_sum;
    uint16_t tile_row_height_sum;
    uint8_t entropy_coding_sync_enabled_flag;
    uint8_t loop_filter_across_tiles_enabled_flag; /* 0 when tiles_enabled=0 per OS4 */
    uint8_t pps_loop_filter_across_slices_enabled_flag;
    uint8_t deblocking_filter_control_present_flag;
    uint8_t deblocking_filter_override_enabled_flag;
    uint8_t pps_deblocking_filter_disabled_flag;
    int8_t  pps_beta_offset_div2;
    int8_t  pps_tc_offset_div2;
    uint8_t pps_scaling_list_data_present_flag;
    uint8_t lists_modification_present_flag;
    uint8_t log2_parallel_merge_level_minus2;
    uint8_t slice_segment_header_extension_present_flag;
    uint8_t pps_extension_present_flag;
};

struct xring_vpu_hevc_slice {
    uint8_t  nal_unit_type; /* 19=IDR_W_RADL, 20=IDR_N_LP, 21=CRA_NUT */
    uint8_t  nuh_layer_id;
    uint8_t  nuh_temporal_id_plus1;
    uint8_t  first_slice_segment_in_pic_flag;
    uint8_t  no_output_of_prior_pics_flag;
    uint8_t  pps_id;
    uint8_t  slice_type;    /* 2 = I */
    uint8_t  pic_output_flag;
    uint32_t slice_pic_order_cnt_lsb;
    uint8_t  short_term_ref_pic_set_sps_flag;
    uint8_t  short_term_ref_pic_set_idx;
    uint8_t  num_long_term_sps;
    uint8_t  num_long_term_pics;
    uint8_t  slice_temporal_mvp_enabled_flag;
    uint8_t  slice_sao_luma_flag;
    uint8_t  slice_sao_chroma_flag;
    int8_t   slice_qp_delta;
    int8_t   slice_cb_qp_offset;
    int8_t   slice_cr_qp_offset;
    uint8_t  deblocking_filter_override_flag;
    uint8_t  slice_deblocking_filter_disabled_flag;
    int8_t   slice_beta_offset_div2;
    int8_t   slice_tc_offset_div2;
    uint8_t  slice_loop_filter_across_slices_enabled_flag;
    uint16_t hdr_skip_bits; /* pure RBSP bits after slice_type before slice_temporal_mvp */
    uint32_t hdr_emul_bytes;
    size_t   nal_sc_offset;
    size_t   nal_sc_len;
    size_t   nal_total_len;
    bool     is_idr;        /* nal_unit_type == 19 || nal_unit_type == 20 */
    bool     is_cra;        /* nal_unit_type == 21 */
};

struct xring_vpu_hevc_frame {
    struct xring_vpu_hevc_vps   vps;
    struct xring_vpu_hevc_sps   sps;
    struct xring_vpu_hevc_pps   pps;
    struct xring_vpu_hevc_slice slice;
    uint32_t                    nal_count;
    bool                        has_vps;
    bool                        has_sps;
    bool                        has_pps;
    bool                        has_slice;
};

struct xring_vpu_hevc_buf_layout {
    enum xring_vpu_hevc_out_fmt out_fmt; /* resolved NV12 or P010 */
    bool                        cut_8bits;
    uint8_t                     pixel_width_bits; /* 8 or 10 (packed internal tiled) */
    size_t                      stream_buf_bytes;
    uint32_t                    recon_stride_bytes;
    size_t                      recon_y_bytes;
    size_t                      recon_c_offset;
    size_t                      recon_c_bytes;
    size_t                      recon_total_bytes;
    size_t                      dmv_bytes;
    size_t                      misc_sl_offset;
    size_t                      misc_tile_offset;
    size_t                      misc_total_bytes;
    size_t                      strm_status_bytes;
    size_t                      qp_out_bytes;
    size_t                      pp0_lanczos_bytes;
    uint32_t                    pp0_ystride;
    uint32_t                    pp0_cstride;
    size_t                      pp0_y_bytes;
    size_t                      pp0_c_offset;
    size_t                      pp0_c_bytes;
    size_t                      pp0_total_bytes;
    size_t                      tight_out_bytes;
};

struct xring_vpu_hevc_hw_bufs {
    uint64_t                    stream_iova;
    size_t                      stream_buf_size;
    uint32_t                    stream_len_bytes; /* raw slice NAL length excluding start_bit lead */
    uint32_t                    stream_start_bit; /* 0..120, multiple of 8 */
    uint64_t                    recon_y_iova;
    uint64_t                    recon_c_iova;
    size_t                      recon_y_bytes;
    size_t                      recon_c_bytes;
    uint64_t                    dmv_iova;
    size_t                      dmv_bytes;
    uint64_t                    misc_sl_iova;     /* swreg[170/171]: misc_linear + 0x000 */
    uint64_t                    misc_tile_iova;   /* swreg[166/167]: misc_linear + 0x400 */
    size_t                      misc_total_bytes;
    uint64_t                    strm_status_iova; /* swreg[176/177]: 4 KiB zero guard */
    size_t                      strm_status_bytes;
    uint64_t                    qp_out_iova;      /* swreg[268/269]: zero guard */
    size_t                      qp_out_bytes;
    uint64_t                    pp0_y_iova;
    uint64_t                    pp0_c_iova;
    size_t                      pp0_y_bytes;
    size_t                      pp0_c_bytes;
    uint32_t                    pp0_ystride;
    uint32_t                    pp0_cstride;
    uint64_t                    pp0_lanczos_iova; /* swreg[401/402]: 4 KiB zero */
    size_t                      pp0_lanczos_bytes;
    enum xring_vpu_hevc_out_fmt out_fmt;          /* AUTO / NV12 / P010 */
};

struct xring_vpu_hevc_reg_image {
    uint32_t                    swreg[XRING_VPU_HEVC_SWREG_COUNT];
    uint32_t                    recon_stride_bytes;
    uint32_t                    pp0_ystride;
    uint32_t                    pp0_cstride;
    uint32_t                    out_width;
    uint32_t                    out_height;
    enum xring_vpu_hevc_out_fmt out_fmt;
    bool                        cut_8bits;
};

struct xring_vpu_hevc_mock_buf_entry {
    bool     in_use;
    uint64_t iova;
    uint8_t *host_mem;
    size_t   size;
    uint32_t memmap_flag;
};

struct xring_vpu_hevc_mock_vdec {
    pthread_mutex_t                      lock;
    bool                                 lock_init;
    uint16_t                             next_cmdbuf_id;
    uint16_t                             reserved_id;
    bool                                 has_reserved;
    uint64_t                             next_iova;
    uint64_t                             status_pool_base_iova;
    uint32_t                             hw_build_id;
    uint32_t                             vcd_hw_id;
    uint32_t                             post_job_hw_build_id;
    bool                                 inject_post_poison;
    int                                  inject_wait_rc;
    uint32_t                             inject_exe_status;
    bool                                 override_status_swreg1;
    uint32_t                             inject_status_swreg1;
    bool                                 inject_dirty_p010_low6;
    uint32_t                             reserve_count;
    uint32_t                             link_run_count;
    uint32_t                             wait_count;
    uint32_t                             release_count;
    uint32_t                             alloc_count;
    uint32_t                             free_count;
    uint32_t                             sync_count;
    uint32_t                             last_cmdbuf[XRING_VPU_VDEC_SLOT_BYTES / 4u];
    size_t                               last_cmdbuf_words;
    uint32_t                             last_swreg[XRING_VPU_HEVC_SWREG_COUNT];
    uint32_t                             status_words[XRING_VPU_VDEC_STATUS_WORDS];
    bool                                 audit_passed;
    int                                  audit_errno;
    uint32_t                             verified_regs;
    char                                 audit_msg[160];
    struct xring_vpu_hevc_mock_buf_entry bufs[XRING_VPU_HEVC_MOCK_MAX_BUFS];
};

struct xring_vpu_hevc_decode_opts {
    const char                        *vdec_dev_path;
    const char                        *memmap_dev_path;
    const char                        *dma_heap_path;
    enum xring_vpu_hevc_out_fmt        out_fmt;          /* AUTO / NV12 / P010 */
    uint32_t                           pp0_stride_align; /* 0 -> 16; pow2 in 16..2048 */
    uint16_t                           priority;
    uint64_t                           frequency_hz;
    uint64_t                           owner_tag;
    bool                               mock_mode;
    const struct xring_vpu_dev_ops    *dev_ops;
    xring_vpu_read_status_fn           read_status_fn;
    void                              *status_ctx;
    const struct xring_vpu_dmabuf_ops *dmabuf_ops;
};

struct xring_vpu_hevc_decode_result {
    struct xring_vpu_hevc_frame      frame;
    struct xring_vpu_hevc_buf_layout layout;
    struct xring_vpu_health_report   health;
    uint16_t                         cmdbuf_id;
    uint32_t                         vcmd_word_count;
    uint32_t                         exe_status;
    uint32_t                         status_words[XRING_VPU_VDEC_STATUS_WORDS];
    enum xring_vpu_hevc_out_fmt      out_fmt;
    bool                             cut_8bits;
    uint32_t                         out_width;
    uint32_t                         out_height;
    uint32_t                         out_ystride;
    uint32_t                         out_cstride;
    size_t                           out_bytes;
    uint64_t                         stream_iova;
    uint64_t                         recon_y_iova;
    uint64_t                         recon_c_iova;
    uint64_t                         dmv_iova;
    uint64_t                         misc_sl_iova;
    uint64_t                         misc_tile_iova;
    uint64_t                         strm_status_iova;
    uint64_t                         qp_out_iova;
    uint64_t                         pp0_y_iova;
    uint64_t                         pp0_c_iova;
    uint64_t                         pp0_lanczos_iova;
    uint32_t                         swreg2;
    uint32_t                         swreg3;
    uint32_t                         swreg8;
    uint32_t                         swreg10;
    uint32_t                         swreg314;
    uint32_t                         swreg384;
    uint32_t                         swreg391;
    uint16_t                         tile_info_ctb_w;
    uint16_t                         tile_info_ctb_h;
    size_t                           p010_low6_nonzero;
    bool                             dec_rdy_int;
    bool                             mock_used;
    bool                             mock_audit_passed;
    uint32_t                         mock_verified_regs;
    char                             mock_audit_msg[160];
};

struct xring_vpu_p010_diff {
    size_t   total_bytes;
    size_t   total_samples;
    size_t   mismatch_bytes;
    size_t   mismatch_samples;
    size_t   got_low6_nonzero;
    size_t   ref_low6_nonzero;
    uint16_t max_abs_diff_y10;
    uint16_t max_abs_diff_uv10;
    uint16_t max_abs_diff_raw;
    uint32_t mean_abs_diff_x1000;
    uint16_t got_min_u16;
    uint16_t got_max_u16;
    bool     exact_match;
};

struct xring_vpu_hevc_vcl_info {
    uint8_t  nal_unit_type;
    uint8_t  nuh_layer_id;
    uint8_t  nuh_temporal_id_plus1;
    uint8_t  first_slice_segment_in_pic_flag;
    uint8_t  pps_id;
    uint8_t  slice_type;       /* 0=B, 1=P, 2=I */
    uint8_t  pic_output_flag;
    uint32_t slice_pic_order_cnt_lsb;
    uint16_t hdr_skip_bits;    /* pure RBSP bits after slice_type before temporal_mvp */
    uint32_t hdr_emul_bytes;   /* EPB 0x03 bytes removed within slice header */
    bool     is_irap;          /* 16..23 */
    bool     is_idr;           /* 19..20 */
    bool     is_p_or_b_slice;  /* slice_type == 0 || slice_type == 1 */
    bool     is_non_ref;       /* SLNR: 0,2,4,6,8 */
    size_t   nal_sc_offset;
    size_t   nal_total_len;
};

struct xring_vpu_hevc_stream_inspect {
    uint32_t                       nal_count;
    uint32_t                       vps_count;
    uint32_t                       sps_count;
    uint32_t                       pps_count;
    uint32_t                       vcl_count;
    uint32_t                       vcl_recorded;
    uint32_t                       i_slice_count;
    uint32_t                       p_slice_count;
    uint32_t                       b_slice_count;
    uint32_t                       non_first_slice_count;
    uint32_t                       non_irap_vcl_count;
    bool                           single_frame_supported;
    int                            reject_errno; /* 0 if supported, else -ENOTSUP/-EBADMSG */
    struct xring_vpu_hevc_vcl_info vcl[XRING_VPU_HEVC_INSPECT_MAX_VCL];
};

/* Parse & validate an Annex-B HEVC Main/Main10 progressive 4:2:0 single-tile single-slice IRAP frame. */
XRING_VPU_API int xring_vpu_hevc_parse_frame(const uint8_t *annexb,
                                             size_t len,
                                             struct xring_vpu_hevc_frame *out);

/* Inspect Annex-B HEVC stream NALs including P/B slice header skip bits and Fail-Closed status. */
XRING_VPU_API int xring_vpu_hevc_inspect_stream(const uint8_t *annexb,
                                                size_t len,
                                                struct xring_vpu_hevc_stream_inspect *out);

/* Resolve effective output format (NV12 or P010); rejects unsupported combinations with -ENOTSUP. */
XRING_VPU_API int xring_vpu_hevc_resolve_out_fmt(const struct xring_vpu_hevc_sps *sps,
                                                 enum xring_vpu_hevc_out_fmt req_fmt,
                                                 enum xring_vpu_hevc_out_fmt *out_fmt,
                                                 bool *out_cut_8bits);

/* Calculate aligned DMA-BUF sizes, packed 4x4 tiled recon stride, and PP0 strides. */
XRING_VPU_API int xring_vpu_hevc_calc_buf_layout(const struct xring_vpu_hevc_frame *frame,
                                                 enum xring_vpu_hevc_out_fmt req_fmt,
                                                 uint32_t pp0_stride_align,
                                                 struct xring_vpu_hevc_buf_layout *out);

/* Stage misc_linear buffer: zero + mandatory single-tile {u16(ctb_w), u16(ctb_h)} at +0x400. */
XRING_VPU_API int xring_vpu_hevc_fill_misc_linear(const struct xring_vpu_hevc_sps *sps,
                                                  uint8_t *dst,
                                                  size_t dst_len);

/* Populate exact XRING O1 VC9000D (hw_build_id=0x1fde, DEC_MODE=12) HEVC + PP0 registers. */
XRING_VPU_API int xring_vpu_hevc_build_frame_regs(const struct xring_vpu_hevc_frame *frame,
                                                  const struct xring_vpu_hevc_hw_bufs *bufs,
                                                  struct xring_vpu_hevc_reg_image *out_regs);

/* Serialize VC9000D HEVC register image into an 820-word VCMD v1.5.0 command buffer. */
XRING_VPU_API int xring_vpu_hevc_build_vcmd(const struct xring_vpu_hevc_reg_image *regs,
                                            uint16_t axife_off,
                                            uint16_t main_off,
                                            uint64_t status_slot_iova,
                                            uint32_t *out_words,
                                            size_t max_words,
                                            size_t *out_word_count);

/* Strict injectable Mock VDEC + Mock DMA-BUF backend lifecycle for HEVC. */
XRING_VPU_API int  xring_vpu_hevc_mock_vdec_init(struct xring_vpu_hevc_mock_vdec *m);
XRING_VPU_API void xring_vpu_hevc_mock_vdec_destroy(struct xring_vpu_hevc_mock_vdec *m);
XRING_VPU_API void xring_vpu_hevc_mock_vdec_get_ops(struct xring_vpu_hevc_mock_vdec *m,
                                                    struct xring_vpu_dev_ops *out_dev_ops,
                                                    xring_vpu_read_status_fn *out_status_fn,
                                                    void **out_status_ctx,
                                                    struct xring_vpu_dmabuf_ops *out_dmabuf_ops);

/* Execute end-to-end single-frame HEVC Main/Main10 IRAP hardware (or mock) decode. */
XRING_VPU_API int xring_vpu_hevc_decode_frame(const uint8_t *annexb,
                                              size_t annexb_len,
                                              const struct xring_vpu_hevc_decode_opts *opts,
                                              uint8_t **out_pixels,
                                              size_t *out_bytes,
                                              struct xring_vpu_hevc_decode_result *out_res);

/* Count LE u16 samples in a packed P010LE frame with non-zero low 6 bits ((v & 0x003F) != 0). */
XRING_VPU_API int xring_vpu_p010_count_low6_nonzero(const uint8_t *buf,
                                                    uint32_t width,
                                                    uint32_t height,
                                                    size_t *out_count);

/* Compare two packed P010LE MSB-aligned frames (zero-libm integer metrics + low6 check). */
XRING_VPU_API int xring_vpu_p010_compare(const uint8_t *got,
                                         const uint8_t *ref,
                                         uint32_t width,
                                         uint32_t height,
                                         struct xring_vpu_p010_diff *out_diff);

/* Synthesize a minimal valid Annex-B HEVC Main (main10=false) or Main10 (main10=true) IDR stream. */
XRING_VPU_API int xring_vpu_hevc_synth_test_idr(uint32_t width,
                                                uint32_t height,
                                                bool main10,
                                                uint8_t *out_buf,
                                                size_t out_cap,
                                                size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* XRING_VPU_HEVC_DECODE_H */
