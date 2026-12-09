/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_h264_decode.h - Independent H.264 Baseline/Main/High (8-bit 4:2:0)
 * CAVLC/CABAC + 8x8 + scaling list + multi-frame I+P DPB parser, XRING O1
 * VC9000D (hw_build_id=0x1fde, DEC_MODE_H264_H10P=15) register & VCMD v1.5.0
 * command buffer generator, DMA-BUF + /dev/xring_vpu_memmap SMMU IOVA adapter,
 * high-fidelity Mock VDEC auditor, and NV12 golden comparator.
 */
#ifndef XRING_VPU_H264_DECODE_H
#define XRING_VPU_H264_DECODE_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "xring_vpu_device.h"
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

#define XRING_VPU_H264_MAX_STREAM_BYTES      (16u * 1024u * 1024u)
#define XRING_VPU_H264_MIN_DIM               16u
#define XRING_VPU_H264_MAX_DIM               4096u
#define XRING_VPU_H264_PROFILE_BASELINE      66u
#define XRING_VPU_H264_PROFILE_MAIN          77u
#define XRING_VPU_H264_PROFILE_HIGH          100u
#define XRING_VPU_H264_SLICE_TYPE_P          0u
#define XRING_VPU_H264_SLICE_TYPE_B          1u
#define XRING_VPU_H264_SLICE_TYPE_I          2u
#define XRING_VPU_H264_SWREG_COUNT           768u
#define XRING_VPU_H264_QTABLE_CABAC_BYTES    3680u /* 0x0E60: 4 x 460 x 2 (m,n) bswap32 */
#define XRING_VPU_H264_QTABLE_POC_OFF        0x0E60u
#define XRING_VPU_H264_QTABLE_SL_OFF         0x0EF0u
#define XRING_VPU_H264_QTABLE_SL_BYTES       224u  /* 0x00E0: 6x16 + 2x64 raster bswap32 */
#define XRING_VPU_H264_QTABLE_MIN_BYTES      4048u /* 0x0FD0: CABAC+POC+pad(8)+SL */
#define XRING_VPU_H264_PP0_LANCZOS_MIN_BYTES 1088u /* 17 * 64 B per PP channel (4K page aligned) */
#define XRING_VPU_H264_IDR_VCMD_WORDS        820u
#define XRING_VPU_H264_MOCK_MAX_BUFS         64u   /* Supports up to 17 DPB pairs + 7 shared bufs */
#define XRING_VPU_H264_STREAM_TAIL_GUARD     64u
#define XRING_VPU_H264_MAX_DPB_SLOTS         16u
#define XRING_VPU_H264_MAX_POOL_SLOTS        17u   /* max_num_ref_frames(16) + 1 current output */
#define XRING_VPU_H264_MAX_MMCO_OPS          32u
#define XRING_VPU_H264_MAX_POC_CYCLE         255u
#define XRING_VPU_H264_MAX_STREAM_FRAMES     256u
#define XRING_VPU_H264_RESULT_MAX_FRAMES     32u

struct xring_vpu_h264_sps {
    uint8_t  profile_idc;
    uint8_t  constraint_flags;
    uint8_t  level_idc;
    uint8_t  sps_id;
    uint8_t  chroma_format_idc;
    uint8_t  bit_depth_luma_minus8;
    uint8_t  bit_depth_chroma_minus8;
    uint8_t  log2_max_frame_num_minus4;
    uint8_t  pic_order_cnt_type;
    uint8_t  log2_max_pic_order_cnt_lsb_minus4;
    uint8_t  delta_pic_order_always_zero_flag;
    uint8_t  max_num_ref_frames;
    uint8_t  gaps_in_frame_num_allowed;
    uint16_t pic_width_in_mbs;
    uint16_t pic_height_in_map_units;
    uint8_t  frame_mbs_only_flag;
    uint8_t  mb_adaptive_frame_field_flag;
    uint8_t  direct_8x8_inference_flag;
    uint8_t  frame_cropping_flag;
    uint16_t crop_left;
    uint16_t crop_right;
    uint16_t crop_top;
    uint16_t crop_bottom;
    uint32_t coded_width;
    uint32_t coded_height;
    uint32_t crop_x;
    uint32_t crop_y;
    uint32_t display_width;
    uint32_t display_height;
    int32_t  offset_for_top_to_bottom_field;
    int32_t  offset_for_non_ref_pic;
    uint8_t  num_ref_frames_in_poc_cycle;
    uint8_t  qpprime_y_zero_transform_bypass_flag;
    uint8_t  seq_scaling_matrix_present_flag;
    uint8_t  seq_scaling_list_present_flag[8];
    uint8_t  scaling_list_4x4[6][16];
    uint8_t  scaling_list_8x8[2][64];
    int32_t  offset_for_ref_frame[256];
};

struct xring_vpu_h264_pps {
    uint8_t pps_id;
    uint8_t sps_id;
    uint8_t entropy_coding_mode_flag;
    uint8_t bottom_field_pic_order_in_frame_present_flag;
    uint8_t num_slice_groups_minus1;
    uint8_t num_ref_idx_l0_default_active_minus1;
    uint8_t num_ref_idx_l1_default_active_minus1;
    uint8_t weighted_pred_flag;
    uint8_t weighted_bipred_idc;
    int8_t  pic_init_qp_minus26;
    int8_t  pic_init_qs_minus26;
    int8_t  chroma_qp_index_offset;
    uint8_t deblocking_filter_control_present_flag;
    uint8_t constrained_intra_pred_flag;
    uint8_t redundant_pic_cnt_present_flag;
    uint8_t has_high_ext;
    uint8_t transform_8x8_mode_flag;
    uint8_t pic_scaling_matrix_present_flag;
    uint8_t pic_scaling_list_present_flag[8];
    int8_t  second_chroma_qp_index_offset;
    uint8_t scaling_list_4x4[6][16];
    uint8_t scaling_list_8x8[2][64];
};

struct xring_vpu_h264_mmco_op {
    uint8_t  opcode;
    uint32_t arg1;
    uint32_t arg2;
};

struct xring_vpu_h264_idr_slice {
    uint8_t  nal_ref_idc;
    uint8_t  nal_unit_type;
    uint32_t first_mb_in_slice;
    uint32_t slice_type;
    uint8_t  pps_id;
    uint16_t frame_num;
    uint16_t idr_pic_id;
    uint32_t pic_order_cnt_lsb;
    int32_t  delta_pic_order_cnt_bottom;
    int32_t  delta_pic_order_cnt[2];
    uint8_t  no_output_of_prior_pics_flag;
    uint8_t  long_term_reference_flag;
    int8_t   slice_qp_delta;
    uint8_t  disable_deblocking_filter_idc;
    int8_t   slice_alpha_c0_offset_div2;
    int8_t   slice_beta_offset_div2;
    uint16_t poc_bit_len;
    uint16_t refpic_mk_bit_len;
    size_t   nal_sc_offset;
    size_t   nal_sc_len;
    size_t   nal_total_len;
    uint8_t  num_ref_idx_active_override_flag;
    uint8_t  num_ref_idx_l0_active_minus1;
    uint8_t  ref_pic_list_modification_flag_l0;
    uint8_t  ref_pic_list_mod_count_l0;
    uint8_t  adaptive_ref_pic_marking_mode_flag;
    uint8_t  mmco_count;
    struct xring_vpu_h264_mmco_op mmco[XRING_VPU_H264_MAX_MMCO_OPS];
    uint8_t  cabac_init_idc;
    uint8_t  is_p_slice;
    uint8_t  is_idr;
    int32_t  top_poc;
    int32_t  bot_poc;
    int32_t  pic_poc;
};

struct xring_vpu_h264_idr_frame {
    struct xring_vpu_h264_sps       sps;
    struct xring_vpu_h264_pps       pps;
    struct xring_vpu_h264_idr_slice slice;
    uint32_t                        nal_count;
    bool                            has_sps;
    bool                            has_pps;
    bool                            has_idr;
};

struct xring_vpu_h264_dpb_entry {
    bool     in_use;
    bool     is_long_term;
    uint8_t  pool_idx;
    uint16_t frame_num;
    int32_t  frame_num_wrap;
    int32_t  pic_num;
    uint32_t long_term_frame_idx;
    int32_t  top_poc;
    int32_t  bot_poc;
    uint64_t recon_y_iova;
    uint64_t recon_c_iova;
    uint64_t dmv_iova;
};

struct xring_vpu_h264_dpb {
    struct xring_vpu_h264_dpb_entry slots[XRING_VPU_H264_MAX_DPB_SLOTS];
    uint8_t  max_num_ref_frames;
    int32_t  max_long_term_frame_idx;
    uint32_t prev_poc_msb;
    uint32_t prev_poc_lsb;
    uint32_t prev_frame_num_offset;
    uint16_t prev_frame_num;
    uint16_t prev_ref_frame_num;
    bool     prev_ref_had_mmco5;
    int32_t  prev_top_poc;
    bool     has_prev_frame;
    uint32_t decoded_frames;
};

struct xring_vpu_h264_ref_state {
    uint8_t  valid_ref_count;
    uint32_t refer_valid_mask; /* swreg[39]: bit (31 - slot) for progressive frame */
    uint32_t refer_lterm_mask; /* swreg[38]: bit (31 - slot) for long-term ref */
    uint16_t refer_nbr[XRING_VPU_H264_MAX_DPB_SLOTS]; /* swreg[30..37] */
    uint8_t  p_list0[XRING_VPU_H264_MAX_DPB_SLOTS];   /* swreg[47,10,11] */
    uint8_t  b_list0[XRING_VPU_H264_MAX_DPB_SLOTS];   /* swreg[14..19] low 5b */
    uint8_t  b_list1[XRING_VPU_H264_MAX_DPB_SLOTS];   /* swreg[14..19] high 5b */
    uint64_t ref_y_iova[XRING_VPU_H264_MAX_DPB_SLOTS];
    uint64_t ref_c_iova[XRING_VPU_H264_MAX_DPB_SLOTS];
    uint64_t ref_dmv_iova[XRING_VPU_H264_MAX_DPB_SLOTS];
    int32_t  poc_table[34]; /* 0..31: slot top/bot POC, 32: cur min POC, 33: 0 */
};

struct xring_vpu_h264_buf_layout {
    size_t   stream_buf_bytes;
    uint32_t recon_stride_bytes;
    size_t   recon_y_bytes;
    size_t   recon_c_offset;
    size_t   recon_c_bytes;
    size_t   recon_total_bytes;
    size_t   dmv_bytes;
    size_t   aux_qtable_offset;
    size_t   aux_poc_offset;
    size_t   aux_total_bytes;
    size_t   diff_mv_bytes;
    size_t   strm_status_bytes;
    size_t   qp_out_bytes;
    size_t   pp0_lanczos_bytes;
    uint32_t pp0_ystride;
    uint32_t pp0_cstride;
    size_t   pp0_y_bytes;
    size_t   pp0_c_offset;
    size_t   pp0_c_bytes;
    size_t   pp0_total_bytes;
    size_t   tight_nv12_bytes;
};

struct xring_vpu_h264_hw_bufs {
    uint64_t stream_iova;
    size_t   stream_buf_size;
    uint32_t stream_len_bytes;
    uint32_t stream_start_bit;
    uint64_t recon_y_iova;
    uint64_t recon_c_iova;
    size_t   recon_y_bytes;
    size_t   recon_c_bytes;
    uint64_t dmv_iova;
    size_t   dmv_bytes;
    uint64_t aux_qtable_iova;
    uint64_t aux_poc_iova;
    size_t   aux_bytes;
    uint64_t diff_mv_iova;
    size_t   diff_mv_bytes;
    uint64_t strm_status_iova;
    size_t   strm_status_bytes;
    uint64_t qp_out_iova;
    size_t   qp_out_bytes;
    uint64_t pp0_y_iova;
    uint64_t pp0_c_iova;
    size_t   pp0_y_bytes;
    size_t   pp0_c_bytes;
    uint32_t pp0_ystride;
    uint32_t pp0_cstride;
    uint64_t pp0_lanczos_iova;
    size_t   pp0_lanczos_bytes;
};

struct xring_vpu_h264_reg_image {
    uint32_t swreg[XRING_VPU_H264_SWREG_COUNT];
    uint32_t recon_stride_bytes;
    uint32_t pp0_ystride;
    uint32_t pp0_cstride;
    uint32_t out_width;
    uint32_t out_height;
};

struct xring_vpu_dmabuf {
    int      dmabuf_fd;
    uint64_t iova;
    void    *cpu_va;
    size_t   size;
    bool     mapped_iova;
    uint32_t memmap_flag;
};

struct xring_vpu_dmabuf_ops {
    int  (*open_ctx_fn)(void *user_ctx, const char *heap_path,
                        const char *memmap_path, void **out_handle);
    void (*close_ctx_fn)(void *user_ctx, void *handle);
    int  (*alloc_and_map_fn)(void *user_ctx, void *handle, size_t size,
                             uint32_t memmap_flag, struct xring_vpu_dmabuf *out_buf);
    int  (*sync_fn)(void *user_ctx, void *handle,
                    struct xring_vpu_dmabuf *buf, uint64_t sync_flags);
    void (*unmap_and_free_fn)(void *user_ctx, void *handle,
                              struct xring_vpu_dmabuf *buf);
    void *user_ctx;
};

struct xring_vpu_h264_mock_buf_entry {
    bool     in_use;
    uint64_t iova;
    uint8_t *host_mem;
    size_t   size;
    uint32_t memmap_flag;
};

struct xring_vpu_h264_mock_vdec {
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
    uint32_t                             reserve_count;
    uint32_t                             link_run_count;
    uint32_t                             wait_count;
    uint32_t                             release_count;
    uint32_t                             alloc_count;
    uint32_t                             free_count;
    uint32_t                             sync_count;
    uint32_t                             last_cmdbuf[XRING_VPU_VDEC_SLOT_BYTES / 4u];
    size_t                               last_cmdbuf_words;
    uint32_t                             last_swreg[XRING_VPU_H264_SWREG_COUNT];
    uint32_t                             status_words[XRING_VPU_VDEC_STATUS_WORDS];
    bool                                 audit_passed;
    int                                  audit_errno;
    uint32_t                             verified_regs;
    char                                 audit_msg[160];
    struct xring_vpu_h264_mock_buf_entry bufs[XRING_VPU_H264_MOCK_MAX_BUFS];
};

struct xring_vpu_h264_decode_opts {
    const char                         *vdec_dev_path;
    const char                         *memmap_dev_path;
    const char                         *dma_heap_path;
    uint32_t                            pp0_stride_align;
    uint16_t                            priority;
    uint64_t                            frequency_hz;
    uint64_t                            owner_tag;
    bool                                mock_mode;
    const struct xring_vpu_dev_ops     *dev_ops;
    xring_vpu_read_status_fn            read_status_fn;
    void                               *status_ctx;
    const struct xring_vpu_dmabuf_ops  *dmabuf_ops;
    uint32_t                            max_frames; /* 0 = decode all frames in stream */
};

struct xring_vpu_h264_decode_result {
    struct xring_vpu_h264_idr_frame  frame;
    struct xring_vpu_h264_buf_layout layout;
    struct xring_vpu_health_report   health;
    uint16_t                         cmdbuf_id;
    uint32_t                         vcmd_word_count;
    uint32_t                         exe_status;
    uint32_t                         status_words[XRING_VPU_VDEC_STATUS_WORDS];
    uint32_t                         out_width;
    uint32_t                         out_height;
    uint32_t                         out_ystride;
    uint32_t                         out_cstride;
    size_t                           nv12_size;
    uint64_t                         stream_iova;
    uint64_t                         recon_y_iova;
    uint64_t                         dmv_iova;
    uint64_t                         aux_qtable_iova;
    uint64_t                         diff_mv_iova;
    uint64_t                         strm_status_iova;
    uint64_t                         qp_out_iova;
    uint64_t                         pp0_y_iova;
    uint64_t                         pp0_c_iova;
    uint64_t                         pp0_lanczos_iova;
    bool                             dec_rdy_int;
    bool                             mock_used;
    bool                             mock_audit_passed;
    uint32_t                         mock_verified_regs;
    char                             mock_audit_msg[160];
    uint32_t                         swreg3;
    bool                             cabac_enabled;
    bool                             trans8x8_enabled;
    bool                             scaling_list_enabled;
    bool                             enable_dmv_and_poc;
};

struct xring_vpu_h264_frame_summary {
    uint32_t frame_index;
    uint32_t slice_type;
    uint16_t frame_num;
    int32_t  poc;
    bool     is_idr;
    bool     is_ref;
    uint8_t  valid_ref_count;
    uint8_t  dpb_slot_used;
    uint16_t cmdbuf_id;
    uint32_t vcmd_word_count;
    uint32_t exe_status;
    uint32_t swreg1_irq_status;
    uint32_t swreg3;
    uint32_t swreg38_lterm_mask;
    uint32_t swreg39_valid_mask;
    uint64_t recon_y_iova;
    uint64_t dmv_iova;
    bool     dec_rdy_int;
    bool     mock_audit_passed;
    uint32_t mock_verified_regs;
};

struct xring_vpu_h264_stream_result {
    struct xring_vpu_h264_sps           sps;
    struct xring_vpu_h264_pps           pps;
    struct xring_vpu_h264_buf_layout    layout;
    struct xring_vpu_health_report      health;
    uint32_t                            frames_decoded;
    uint32_t                            frames_recorded;
    uint32_t                            dpb_pool_slots;
    uint32_t                            dmabufs_allocated;
    uint32_t                            out_width;
    uint32_t                            out_height;
    uint32_t                            out_ystride;
    uint32_t                            out_cstride;
    size_t                              frame_nv12_bytes;
    size_t                              total_nv12_bytes;
    uint32_t                            last_exe_status;
    uint32_t                            last_swreg0_hw_id;
    uint32_t                            last_swreg1_irq_status;
    bool                                cabac_enabled;
    bool                                trans8x8_enabled;
    bool                                scaling_list_enabled;
    bool                                weighted_pred_enabled;
    bool                                enable_dmv_and_poc;
    bool                                mock_used;
    bool                                all_mock_audits_passed;
    uint32_t                            min_mock_verified_regs;
    char                                mock_audit_msg[160];
    struct xring_vpu_h264_frame_summary frames[XRING_VPU_H264_RESULT_MAX_FRAMES];
};

struct xring_vpu_nv12_diff {
    size_t   total_bytes;
    size_t   mismatch_bytes;
    uint8_t  max_abs_diff_y;
    uint8_t  max_abs_diff_uv;
    uint32_t mean_abs_diff_x1000;
    bool     exact_match;
};

/* Parse & validate an Annex-B H.264 Constrained Baseline single-slice IDR stream (strict legacy API). */
XRING_VPU_API int xring_vpu_h264_parse_baseline_idr(const uint8_t *annexb,
                                                    size_t len,
                                                    struct xring_vpu_h264_idr_frame *out);

/* Parse & validate an Annex-B H.264 Baseline/Main/High (8-bit 4:2:0) single-slice IDR stream. */
XRING_VPU_API int xring_vpu_h264_parse_idr_frame(const uint8_t *annexb,
                                                 size_t len,
                                                 struct xring_vpu_h264_idr_frame *out);

/* Parse an Annex-B H.264 Baseline/Main/High multi-frame I+P sequence (starting at IDR). */
XRING_VPU_API int xring_vpu_h264_parse_stream_frames(const uint8_t *annexb,
                                                     size_t len,
                                                     struct xring_vpu_h264_idr_frame *out_frames,
                                                     size_t max_frames,
                                                     size_t *out_count);

/* Predicate matching OS4 h264CheckStrmAndDMV_POC (enables swreg[3][9] & ref swreg[3][12]). */
XRING_VPU_API bool xring_vpu_h264_enable_dmv_and_poc(const struct xring_vpu_h264_sps *sps,
                                                     const struct xring_vpu_h264_pps *pps);

/* Fill 3680-byte QTABLE+0x000 CABAC init table (ITU-T H.264 Tables 9-11..9-23, bswap32). */
XRING_VPU_API int xring_vpu_h264_fill_cabac_table(uint8_t *dst, size_t dst_len);

/* Fill 224-byte QTABLE+0xEF0 scaling lists (6x4x4 + 2x8x8 raster, bswap32). */
XRING_VPU_API int xring_vpu_h264_fill_scaling_lists(const struct xring_vpu_h264_sps *sps,
                                                    const struct xring_vpu_h264_pps *pps,
                                                    uint8_t *dst,
                                                    size_t dst_len);

/* Initialize DPB state for progressive I+P multi-frame decoding. */
XRING_VPU_API int xring_vpu_h264_dpb_init(struct xring_vpu_h264_dpb *dpb,
                                          uint8_t max_num_ref_frames);

/* Derive progressive frame POC (ITU-T H.264 8.2.1, wrapping uint32_t math, zero UB). */
XRING_VPU_API int xring_vpu_h264_dpb_compute_poc(const struct xring_vpu_h264_dpb *dpb,
                                                 const struct xring_vpu_h264_sps *sps,
                                                 const struct xring_vpu_h264_pps *pps,
                                                 struct xring_vpu_h264_idr_slice *slice);

/* Build pre-decode VC9000D reference list/bitmap/NBR/IOVA/POC snapshot from DPB. */
XRING_VPU_API int xring_vpu_h264_dpb_build_ref_state(struct xring_vpu_h264_dpb *dpb,
                                                     const struct xring_vpu_h264_idr_frame *frame,
                                                     uint64_t cur_recon_y_iova,
                                                     uint64_t cur_recon_c_iova,
                                                     uint64_t cur_dmv_iova,
                                                     struct xring_vpu_h264_ref_state *out_ref);

/* Execute post-decode DPB reference marking (IDR flush, sliding window, or MMCO 1..6). */
XRING_VPU_API int xring_vpu_h264_dpb_mark_after_decode(struct xring_vpu_h264_dpb *dpb,
                                                       const struct xring_vpu_h264_sps *sps,
                                                       const struct xring_vpu_h264_idr_slice *slice,
                                                       uint8_t cur_pool_idx,
                                                       uint64_t cur_recon_y_iova,
                                                       uint64_t cur_recon_c_iova,
                                                       uint64_t cur_dmv_iova,
                                                       uint8_t *out_slot_idx);

/* Calculate aligned DMA-BUF sizes and PP0/recon strides for an I or P frame. */
XRING_VPU_API int xring_vpu_h264_calc_buf_layout(const struct xring_vpu_h264_idr_frame *frame,
                                                 uint32_t pp0_stride_align,
                                                 struct xring_vpu_h264_buf_layout *out);

/* Populate exact XRING O1 VC9000D (hw_build_id=0x1fde) H.264 H10P + PP0 registers (IDR or P). */
XRING_VPU_API int xring_vpu_h264_build_frame_regs(const struct xring_vpu_h264_idr_frame *frame,
                                                  const struct xring_vpu_h264_hw_bufs *bufs,
                                                  const struct xring_vpu_h264_ref_state *ref_state,
                                                  struct xring_vpu_h264_reg_image *out_regs);

/* Populate exact XRING O1 VC9000D (hw_build_id=0x1fde) H.264 H10P + PP0 registers (empty-DPB IDR). */
XRING_VPU_API int xring_vpu_h264_build_idr_regs(const struct xring_vpu_h264_idr_frame *frame,
                                                const struct xring_vpu_h264_hw_bufs *bufs,
                                                struct xring_vpu_h264_reg_image *out_regs);

/* Serialize VC9000D H.264 register image into a VCMD v1.5.0 command buffer. */
XRING_VPU_API int xring_vpu_h264_build_idr_vcmd(const struct xring_vpu_h264_reg_image *regs,
                                                uint16_t axife_off,
                                                uint16_t main_off,
                                                uint64_t status_slot_iova,
                                                uint32_t *out_words,
                                                size_t max_words,
                                                size_t *out_word_count);

/* Default DMA-BUF heap probe order when opts->dma_heap_path is NULL/empty:
 * prefer non-cached heap to prevent non-coherent VPU DMA cache stale reads/writes,
 * falling back to system heap ONLY on ENOENT/ENODEV (never on EACCES or explicit --heap). */
#define XRING_VPU_DMA_HEAP_DEFAULT_PRIMARY   "/dev/dma_heap/system-uncached"
#define XRING_VPU_DMA_HEAP_DEFAULT_FALLBACK  "/dev/dma_heap/system"

/* Default POSIX DMA-BUF (/dev/dma_heap/system-uncached -> /dev/dma_heap/system) +
 * /dev/xring_vpu_memmap backend ops with full DMA_BUF_IOCTL_SYNC support. */
XRING_VPU_API void xring_vpu_posix_dmabuf_ops(struct xring_vpu_dmabuf_ops *out_ops);

/* High-fidelity injectable Mock VDEC + Mock DMA-BUF backend lifecycle. */
XRING_VPU_API int  xring_vpu_h264_mock_vdec_init(struct xring_vpu_h264_mock_vdec *m);
XRING_VPU_API void xring_vpu_h264_mock_vdec_destroy(struct xring_vpu_h264_mock_vdec *m);
XRING_VPU_API void xring_vpu_h264_mock_vdec_get_ops(struct xring_vpu_h264_mock_vdec *m,
                                                    struct xring_vpu_dev_ops *out_dev_ops,
                                                    xring_vpu_read_status_fn *out_status_fn,
                                                    void **out_status_ctx,
                                                    struct xring_vpu_dmabuf_ops *out_dmabuf_ops);

/* Execute end-to-end single-frame H.264 Baseline/Main/High IDR hardware (or mock) decode. */
XRING_VPU_API int xring_vpu_h264_decode_idr_frame(const uint8_t *annexb,
                                                  size_t annexb_len,
                                                  const struct xring_vpu_h264_decode_opts *opts,
                                                  uint8_t **out_nv12,
                                                  size_t *out_nv12_len,
                                                  struct xring_vpu_h264_decode_result *out_res);

/* Execute end-to-end multi-frame H.264 Baseline/Main/High I+P hardware (or mock) decode. */
XRING_VPU_API int xring_vpu_h264_decode_stream(const uint8_t *annexb,
                                               size_t annexb_len,
                                               const struct xring_vpu_h264_decode_opts *opts,
                                               uint8_t **out_nv12,
                                               size_t *out_nv12_len,
                                               struct xring_vpu_h264_stream_result *out_res);

/* Compare two packed NV12 frames (exact zero-libm integer metrics). */
XRING_VPU_API int xring_vpu_nv12_compare(const uint8_t *got,
                                         const uint8_t *ref,
                                         uint32_t width,
                                         uint32_t height,
                                         struct xring_vpu_nv12_diff *out_diff);

/* Programmatically synthesize a valid minimal H.264 Baseline IDR bitstream for self-tests. */
XRING_VPU_API int xring_vpu_h264_synth_test_idr(uint32_t width,
                                                uint32_t height,
                                                uint8_t *out_buf,
                                                size_t out_cap,
                                                size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* XRING_VPU_H264_DECODE_H */
