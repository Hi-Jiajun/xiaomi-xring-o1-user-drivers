/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_h264_encode.h - Independent XRING O1 VC9000E (hw_id=0x90009100,
 * hw_build_id=0x40e28000) H.264 8-bit NV12 Constrained Baseline CAVLC IDR
 * single-frame hardware encoder control plane:
 *   - Pure-software Annex-B SPS + PPS emission with strict EPB escaping
 *   - Exact swreg[1..530] bitfield builder & 10-step VCMD v1.5.0 framing
 *   - 48B legacy / 64B OS4 dual-ABI probing & session slot submission
 *   - 10 mandatory DMA-BUF pairs mapped with XRING_VPU_MEMMAP_FLAG_ENC (1),
 *     including the 4 implicit auxiliary pairs (recon_luma_4n [72/73],
 *     size_tbl [10/58], colctbs_store [114/115], colctbs_load [116/117])
 *   - High-fidelity Mock VENC auditor & Fail-Closed #282 IRQ gate probe
 */
#ifndef XRING_VPU_H264_ENCODE_H
#define XRING_VPU_H264_ENCODE_H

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

#define XRING_VPU_H264_ENC_MIN_DIM              64u
#define XRING_VPU_H264_ENC_MAX_DIM              4096u
#define XRING_VPU_H264_ENC_DIM_ALIGN            8u
#define XRING_VPU_H264_ENC_MAX_STRIDE           16384u
#define XRING_VPU_H264_ENC_MAX_DS_STRIDE        262143u
#define XRING_VPU_H264_ENC_MAX_QP               51u
#define XRING_VPU_H264_ENC_DEFAULT_QP           26u
#define XRING_VPU_H264_ENC_MODE_H264            2u
#define XRING_VPU_H264_ENC_FMT_NV12             1u
#define XRING_VPU_H264_ENC_SWREG_COUNT          531u /* swreg[0..530] */
#define XRING_VPU_H264_ENC_WREG_COUNT           530u /* WREG swreg[1..530] */
#define XRING_VPU_H264_ENC_STATUS_WORDS         530u /* RREG swreg[0..529] */
#define XRING_VPU_H264_ENC_VCMD_END_WORDS       556u /* 2,224 B (END-terminated) */
#define XRING_VPU_H264_ENC_VCMD_JMP_150_WORDS   562u /* 2,248 B (JMP v1.5.0 leading+trailing) */
#define XRING_VPU_H264_ENC_VCMD_JMP_155_WORDS   558u /* 2,232 B (JMP >=v1.5.5 trailing only) */
#define XRING_VPU_H264_ENC_MIN_STRM_BUF         16384u
#define XRING_VPU_H264_ENC_DEFAULT_STRM_BUF     65536u
#define XRING_VPU_H264_ENC_MAX_STRM_BUF         (16u * 1024u * 1024u)
#define XRING_VPU_H264_ENC_PAGE_BYTES           4096u
#define XRING_VPU_H264_ENC_IOVA_ALIGN           64u
#define XRING_VPU_H264_ENC_MAX_HDR_BYTES        128u
#define XRING_VPU_H264_ENC_DMA_BUF_COUNT        10u
#define XRING_VPU_H264_ENC_MOCK_MAX_BUFS        32u
#define XRING_VPU_H264_ENC_MOCK_MAX_FDS         16u
#define XRING_VPU_H264_ENC_MAX_FREEZER_RETRIES  64u
#define XRING_VPU_H264_ENC_STATUS_MAIN_DEFAULT  0u

/* VENC exchange_parameter ABI selection (48B legacy/U-3a vs 64B OS4 libvpuenc). */
enum xring_vpu_venc_abi_mode {
    XRING_VPU_VENC_ABI_AUTO       = 0, /* Probe; prefer 48B if available, else 64B OS4 */
    XRING_VPU_VENC_ABI_LEGACY_48B = 1, /* 48B exchange_parameter, has_end_cmd=1 */
    XRING_VPU_VENC_ABI_OS4_64B    = 2, /* 64B exchange_parameter_os4, has_end_cmd=1 */
    XRING_VPU_VENC_ABI_OS4_64B_JMP = 3 /* 64B exchange_parameter_os4, has_end_cmd=0 (JMP) */
};

/* Mock VENC kernel ABI emulation profile. */
enum xring_vpu_venc_mock_kernel_abi {
    XRING_VPU_VENC_MOCK_KERNEL_DUAL       = 0, /* #217/#282 dual-ABI (48B + 64B) */
    XRING_VPU_VENC_MOCK_KERNEL_LEGACY_48B = 1, /* Legacy 48B-only */
    XRING_VPU_VENC_MOCK_KERNEL_OS4_64B    = 2  /* Stock OS4 64B-only */
};

/* VC9000E H.264 8-bit NV12 IDR encode parameters (+ first-silicon A/B knobs). */
struct xring_vpu_h264_enc_params {
    uint32_t width;
    uint32_t height;
    uint32_t qp;
    uint32_t input_lu_stride;         /* 0 = width; else >= width, 8-byte aligned */
    uint32_t input_ch_stride;         /* 0 = input_lu_stride; else >= width (or width/2 if ab_half_ch_stride) */
    uint32_t out_strm_buf_bytes;      /* 0 = auto (max(64K, tight_nv12), 4K aligned) */
    uint32_t ref_ds_lu_stride;        /* swreg[213][31:14], default 0 (A/B knob: align16(w)) */
    uint8_t  strm_swap;               /* swreg[2][15:12], 0..15, default 0x0 (OS4 libvpuenc) */
    uint8_t  pic_swap;                /* swreg[2][11:8],  0..15, default 0x0 (OS4 hw_id invert) */
    uint8_t  roi_swap;                /* swreg[2][7:4],   0..15, default 0xF (OS4 .rodata 0xce60) */
    uint8_t  ctb_rc_swap;             /* swreg[2][3:0],   0..15, default 0x0 */
    uint8_t  output_strm_mode;        /* swreg[4][18], 0=Annex-B, 1=raw NAL */
    uint8_t  max_trb_size;            /* swreg[4][20:19], 0..3, default 2 */
    bool     nal_size_write;          /* swreg[6][1], default true */
    bool     pic_height_coded_align16;/* default true when height%16!=0 (#400 1080p); false when %16==0 */
    bool     ab_half_ch_stride;       /* allow input_ch_stride == width/2 for A/B probe */
    bool     route_bus_err_abn;       /* swreg[1][21]; must stay false in normal encode */
};

/* Computed buffer sizes, strides, and SPS geometry for a single IDR frame. */
struct xring_vpu_h264_enc_buf_layout {
    uint32_t width;
    uint32_t height;
    uint32_t coded_width;
    uint32_t coded_height;
    uint32_t aligned64_width;
    uint32_t aligned64_height;
    uint16_t mb_width;
    uint16_t mb_height;
    uint16_t crop_right;
    uint16_t crop_bottom;
    uint8_t  level_idc;
    uint32_t input_lu_stride;
    uint32_t input_ch_stride;
    uint32_t ref_lu_stride;
    uint32_t ref_ch_stride;
    uint32_t ref_ds_lu_stride;
    size_t   tight_nv12_bytes;
    size_t   in_y_bytes;
    size_t   in_uv_bytes;
    size_t   in_cr_guard_bytes;
    size_t   out_strm_bytes;
    size_t   size_tbl_bytes;
    size_t   rec_y_bytes;
    size_t   rec_c_bytes;
    size_t   rec_4n_bytes;
    size_t   colctbs_store_bytes;
    size_t   colctbs_load_bytes;
};

/* All 10 mandatory 64-bit DMA-BUF IOVA + size descriptors (mapped with FLAG_ENC=1). */
struct xring_vpu_h264_enc_hw_bufs {
    uint64_t in_y_iova;
    size_t   in_y_bytes;
    uint64_t in_uv_iova;
    size_t   in_uv_bytes;
    uint64_t in_cr_iova;
    size_t   in_cr_bytes;
    uint64_t out_strm_iova;
    size_t   out_strm_bytes;
    uint32_t out_strm_limit;
    uint64_t size_tbl_iova;
    size_t   size_tbl_bytes;
    uint64_t rec_y_iova;
    size_t   rec_y_bytes;
    uint64_t rec_c_iova;
    size_t   rec_c_bytes;
    uint64_t rec_4n_iova;
    size_t   rec_4n_bytes;
    uint64_t colctbs_store_iova;
    size_t   colctbs_store_bytes;
    uint64_t colctbs_load_iova;
    size_t   colctbs_load_bytes;
};

/* Full VC9000E register image (swreg[0..530]) plus swreg[5] | 1 trigger word. */
struct xring_vpu_h264_enc_reg_image {
    uint32_t                             swreg[XRING_VPU_H264_ENC_SWREG_COUNT];
    uint32_t                             swreg5_trigger;
    struct xring_vpu_h264_enc_buf_layout layout;
};

/* Dedicated thread-safe VENC session preserving full 64-bit status_hw_addr & dual ABI. */
struct xring_vpu_venc_session {
    pthread_mutex_t                        lock;
    bool                                   lock_init;
    struct xring_vpu_dev_ops               ops;
    int                                    fd;
    enum xring_vpu_dev_state               state;
    enum xring_vpu_venc_abi_mode           abi_mode;
    struct xring_vpu_venc_cmdbuf_mem_param mem_param;
    struct xring_vpu_venc_config_param     cfg_param;
    uint32_t                               latched_hw_build_id;
    uint32_t                               latched_vce_hw_id;
    uint32_t                               last_bad_bid;
    uint64_t                               jobs_submitted;
    uint64_t                               jobs_completed;
    uint64_t                               jobs_rejected_poison;
    uint64_t                               freezer_retries;
    uint64_t                               bus_errors;
};

struct xring_vpu_venc_mock_buf_entry {
    bool     in_use;
    uint64_t iova;
    uint8_t *host_mem;
    size_t   size;
    uint32_t memmap_flag;
};

/* High-fidelity injectable Mock VENC + #282 EXT_INT_GATE state machine. */
struct xring_vpu_h264_mock_venc {
    pthread_mutex_t                      lock;
    bool                                 lock_init;
    enum xring_vpu_venc_mock_kernel_abi  kernel_abi;
    uint8_t                              latched_fd_abi; /* mirrored last active fd ABI: 0=unknown, 1=48B, 2=64B */
    bool                                 fd_open[XRING_VPU_H264_ENC_MOCK_MAX_FDS];
    uint8_t                              fd_abi[XRING_VPU_H264_ENC_MOCK_MAX_FDS];
    int                                  reserved_fd;    /* owning fd for reserved_id, or -1 */
    uint64_t                             last_link_interrupt_ctrl;
    uint32_t                             vcmd_hw_ver;
    uint32_t                             vce_hw_id;
    uint32_t                             hw_build_id;
    uint32_t                             post_job_hw_build_id;
    bool                                 inject_post_poison;
    uint16_t                             next_cmdbuf_id;
    uint16_t                             reserved_id;
    bool                                 has_reserved;
    bool                                 linked_active;
    bool                                 last_has_end_cmd;
    uint16_t                             last_link_cmdbuf_size;
    uint64_t                             next_iova;
    uint64_t                             status_pool_base_iova; /* may exceed 4 GiB */
    uint16_t                             status_main_addr;
    uint32_t                             ext_int_gate;          /* VCMD 0x64 */
    uint32_t                             irq_count;
    uint32_t                             gate_trip_count;
    uint32_t                             gate_restore_count;
    int                                  inject_wait_rc;
    uint32_t                             inject_freezer_retries;
    bool                                 override_wait_id;
    uint16_t                             inject_wait_id;
    bool                                 inject_bus_error_abn;  /* simulate #282 0x008 gate */
    bool                                 override_status_swreg1;
    uint32_t                             inject_status_swreg1;
    bool                                 override_status_swreg9;
    uint32_t                             inject_status_swreg9;
    bool                                 override_size_tbl0;
    uint32_t                             inject_size_tbl0;
    bool                                 emit_raw_nal_no_sc;
    bool                                 inject_corrupt_nal;
    uint8_t                              inject_corrupt_nal_byte;
    bool                                 inject_dirty_slot_pad;
    uint32_t                             open_count;
    uint32_t                             close_count;
    uint32_t                             reserve_count;
    uint32_t                             reserve_48b_count;
    uint32_t                             reserve_64b_count;
    uint32_t                             link_run_count;
    uint32_t                             wait_count;
    uint32_t                             release_count;
    uint32_t                             null_ioctl_rejected;
    uint32_t                             alloc_count;
    uint32_t                             free_count;
    uint32_t                             sync_count;
    uint32_t                             fail_alloc_at; /* 1-based; 0 = disabled */
    uint32_t                             fail_sync_at;  /* 1-based; 0 = disabled */
    uint32_t                             last_cmdbuf[XRING_VPU_VDEC_SLOT_BYTES / 4u];
    size_t                               last_cmdbuf_words;
    uint32_t                             last_swreg[XRING_VPU_H264_ENC_SWREG_COUNT];
    uint32_t                             last_swreg5_trigger;
    uint32_t                             status_words[XRING_VPU_H264_ENC_STATUS_WORDS];
    bool                                 audit_passed;
    int                                  audit_errno;
    uint32_t                             verified_checks;
    char                                 audit_msg[160];
    struct xring_vpu_venc_mock_buf_entry bufs[XRING_VPU_H264_ENC_MOCK_MAX_BUFS];
};

struct xring_vpu_h264_encode_opts {
    const char                        *venc_dev_path;
    const char                        *vdec_dev_path;    /* used if verify_loopback && !mock_mode */
    const char                        *memmap_dev_path;
    const char                        *dma_heap_path;
    enum xring_vpu_venc_abi_mode       abi_mode;
    uint16_t                           priority;
    uint64_t                           frequency_hz;
    uint32_t                           fps_hint;         /* OS4 clk_info.fps (default 30) */
    bool                               boost_hint;       /* OS4 clk_info.boost */
    bool                               mock_mode;
    enum xring_vpu_venc_mock_kernel_abi mock_kernel_abi;
    bool                               verify_loopback;
    const struct xring_vpu_dev_ops    *dev_ops;
    const struct xring_vpu_dev_ops    *vdec_dev_ops;     /* optional VDEC ops for loopback when !mock_mode */
    xring_vpu_read_status_fn           read_status_fn;
    void                              *status_ctx;
    const struct xring_vpu_dmabuf_ops *dmabuf_ops;
};

struct xring_vpu_h264_encode_result {
    struct xring_vpu_h264_enc_buf_layout layout;
    struct xring_vpu_health_report       health;
    enum xring_vpu_venc_abi_mode         abi_used;
    bool                                 has_end_cmd;
    uint16_t                             cmdbuf_id;
    uint32_t                             vcmd_word_count;
    uint32_t                             vcmd_byte_len;
    uint32_t                             status_swreg0;
    uint32_t                             status_swreg1;
    uint32_t                             status_swreg9_strm_size;
    uint32_t                             size_tbl0;
    bool                                 frame_rdy;
    bool                                 start_code_inserted;
    size_t                               sps_bytes;
    size_t                               pps_bytes;
    size_t                               idr_bytes;
    size_t                               annexb_total_bytes;
    uint64_t                             in_y_iova;
    uint64_t                             in_uv_iova;
    uint64_t                             in_cr_iova;
    uint64_t                             out_strm_iova;
    uint64_t                             size_tbl_iova;
    uint64_t                             rec_y_iova;
    uint64_t                             rec_c_iova;
    uint64_t                             rec_4n_iova;
    uint64_t                             colctbs_store_iova;
    uint64_t                             colctbs_load_iova;
    uint64_t                             status_slot_iova;
    uint32_t                             freezer_retries;
    uint32_t                             dmabufs_allocated;
    uint32_t                             dmabufs_freed;
    uint32_t                             swreg_snapshot[XRING_VPU_H264_ENC_SWREG_COUNT];
    uint32_t                             swreg5_trigger;
    uint32_t                             status_words[XRING_VPU_H264_ENC_STATUS_WORDS];
    uint8_t                              sps_pps_buf[XRING_VPU_H264_ENC_MAX_HDR_BYTES];
    size_t                               sps_pps_len;
    bool                                 mock_used;
    bool                                 mock_audit_passed;
    uint32_t                             mock_verified_checks;
    char                                 mock_audit_msg[160];
    bool                                 loopback_requested;
    bool                                 loopback_passed;
    int                                  loopback_rc;
    uint32_t                             loopback_out_width;
    uint32_t                             loopback_out_height;
    size_t                               loopback_nv12_bytes;
    uint32_t                             loopback_vdec_swreg1;
    uint32_t                             loopback_mock_verified_regs;
};

struct xring_vpu_venc_gate_probe_opts {
    const char                         *venc_dev_path;
    enum xring_vpu_venc_abi_mode        abi_mode;
    bool                                mock_mode;
    enum xring_vpu_venc_mock_kernel_abi mock_kernel_abi;
    bool                                inject_bus_error;
    bool                                i_understand_fault_test;
    const struct xring_vpu_dev_ops     *dev_ops;
    xring_vpu_read_status_fn            read_status_fn;
    void                               *status_ctx;
    const struct xring_vpu_dmabuf_ops  *dmabuf_ops;
};

struct xring_vpu_venc_gate_probe_result {
    struct xring_vpu_health_report health;
    bool                           supports_48b_abi;
    bool                           supports_64b_abi;
    enum xring_vpu_venc_abi_mode   selected_abi;
    uint64_t                       cmd_hw_addr;
    uint64_t                       status_hw_addr;
    uint64_t                       reg_hw_addr;
    uint16_t                       status_main_addr;
    uint16_t                       cmd_unit_size;
    uint16_t                       status_unit_size;
    bool                           noop_passed;
    bool                           bus_error_hw_inject_safe;
    bool                           fault_test_requested;
    bool                           fault_test_executed;
    bool                           fault_test_recovered;
    int                            fault_wait_rc;
    uint32_t                       fault_irq_delta;
    uint32_t                       fault_premature_releases;
    uint32_t                       gate_before;
    uint32_t                       gate_after_fault;
    uint32_t                       gate_after_recovery;
    bool                           mock_used;
    char                           safety_reason[256];
};

/* Fill params with verified #254 VC9000E 0x40e28000 H.264 NV12 Baseline IDR defaults. */
XRING_VPU_API void xring_vpu_h264_enc_params_default(struct xring_vpu_h264_enc_params *out,
                                                     uint32_t width,
                                                     uint32_t height,
                                                     uint32_t qp);

/* Compute aligned DMA-BUF sizes, tiled recon strides, and SPS crop/level geometry. */
XRING_VPU_API int xring_vpu_h264_enc_calc_buf_layout(const struct xring_vpu_h264_enc_params *params,
                                                     struct xring_vpu_h264_enc_buf_layout *out);

/* Emit ITU-T H.264 Constrained Baseline Annex-B SPS + PPS (strict EPB escaping). */
XRING_VPU_API int xring_vpu_h264_enc_emit_sps_pps_annexb(uint32_t width,
                                                         uint32_t height,
                                                         uint32_t qp,
                                                         uint8_t *out_buf,
                                                         size_t out_cap,
                                                         size_t *out_len,
                                                         size_t *opt_sps_len,
                                                         size_t *opt_pps_len);

/* Populate verified VC9000E swreg[0..530] image with 10-buffer non-overlap anti-aliasing. */
XRING_VPU_API int xring_vpu_h264_enc_build_idr_swregs(const struct xring_vpu_h264_enc_params *params,
                                                      const struct xring_vpu_h264_enc_hw_bufs *bufs,
                                                      struct xring_vpu_h264_enc_reg_image *out_regs);

/* Serialize VC9000E register image into exact 10-step VCMD v1.5.0 command buffer. */
XRING_VPU_API int xring_vpu_h264_enc_build_idr_vcmd(const struct xring_vpu_h264_enc_reg_image *regs,
                                                    uint16_t main_off,
                                                    uint64_t status_dst_iova,
                                                    uint32_t vcmd_hw_ver,
                                                    bool has_end_cmd,
                                                    uint32_t *out_words,
                                                    size_t max_words,
                                                    size_t *out_word_count);

/* Assemble final Annex-B bitstream: SPS || PPS || (optional 4B SC) || hw_idr[0..hw_len). */
XRING_VPU_API int xring_vpu_h264_enc_assemble_annexb(const uint8_t *sps_pps,
                                                     size_t sps_pps_len,
                                                     const uint8_t *hw_idr,
                                                     size_t hw_idr_len,
                                                     size_t hw_buf_limit,
                                                     uint8_t **out_annexb,
                                                     size_t *out_annexb_len,
                                                     bool *opt_sc_inserted);

/* Synthesize a spec-compliant Constrained Baseline CAVLC I_16x16 DC IDR slice NAL. */
XRING_VPU_API int xring_vpu_h264_enc_synth_mock_idr_slice(uint32_t width,
                                                          uint32_t height,
                                                          bool include_start_code,
                                                          uint8_t *out_buf,
                                                          size_t out_cap,
                                                          size_t *out_len);

/* Synthesize a deterministic tight NV12 test frame (gradient + checkerboard). */
XRING_VPU_API int xring_vpu_h264_enc_synth_nv12_pattern(uint32_t width,
                                                        uint32_t height,
                                                        uint32_t seed,
                                                        uint8_t *out_nv12,
                                                        size_t out_cap,
                                                        size_t *out_len);

/* Classify a 48-byte RESERVE_CMDBUF prefix matching #217 dual-ABI kernel rules. */
XRING_VPU_API enum xring_vpu_venc_abi_mode xring_vpu_venc_detect_abi_raw48(const uint8_t raw48[48]);

/* Human-readable VENC ABI name string. */
XRING_VPU_API const char *xring_vpu_venc_abi_name(enum xring_vpu_venc_abi_mode abi);

/* Dedicated VENC session lifecycle (supports 48B & 64B dual ABI and full 64-bit status IOVA). */
XRING_VPU_API int xring_vpu_venc_session_init(struct xring_vpu_venc_session *s,
                                              const struct xring_vpu_dev_ops *ops,
                                              enum xring_vpu_venc_abi_mode abi_mode);
XRING_VPU_API int xring_vpu_venc_session_open(struct xring_vpu_venc_session *s,
                                              const char *dev_path,
                                              struct xring_vpu_health_report *opt_health);
XRING_VPU_API int xring_vpu_venc_session_submit_slot_and_wait(
    struct xring_vpu_venc_session *s,
    xring_vpu_build_for_slot_fn build_fn,
    void *build_ctx,
    xring_vpu_read_status_fn opt_read_status_fn,
    void *opt_status_ctx,
    uint32_t status_inner_off,
    uint32_t *opt_status_words,
    size_t status_word_count,
    uint16_t priority,
    uint64_t frequency_hz,
    const struct xring_vpu_venc_clk_info *opt_clk_info,
    uint16_t *opt_out_cmdbuf_id,
    uint32_t *opt_out_word_count,
    uint64_t *opt_out_status_iova);
XRING_VPU_API int xring_vpu_venc_session_close(struct xring_vpu_venc_session *s);
XRING_VPU_API void xring_vpu_venc_session_destroy(struct xring_vpu_venc_session *s);

/* High-fidelity injectable Mock VENC backend lifecycle. */
XRING_VPU_API int  xring_vpu_h264_mock_venc_init(struct xring_vpu_h264_mock_venc *m);
XRING_VPU_API void xring_vpu_h264_mock_venc_destroy(struct xring_vpu_h264_mock_venc *m);
XRING_VPU_API void xring_vpu_h264_mock_venc_get_ops(struct xring_vpu_h264_mock_venc *m,
                                                    struct xring_vpu_dev_ops *out_dev_ops,
                                                    xring_vpu_read_status_fn *out_status_fn,
                                                    void **out_status_ctx,
                                                    struct xring_vpu_dmabuf_ops *out_dmabuf_ops);

/* Execute end-to-end single-frame H.264 8-bit NV12 IDR hardware (or mock) encode. */
XRING_VPU_API int xring_vpu_h264_encode_idr_frame(const uint8_t *nv12,
                                                  size_t nv12_len,
                                                  const struct xring_vpu_h264_enc_params *params,
                                                  const struct xring_vpu_h264_encode_opts *opts,
                                                  uint8_t **out_h264,
                                                  size_t *out_h264_len,
                                                  struct xring_vpu_h264_encode_result *out_res);

/* Safe VENC device / dual-ABI / noop probe + Fail-Closed #282 bus_error gate verifier. */
XRING_VPU_API int xring_vpu_venc_probe_gate(const struct xring_vpu_venc_gate_probe_opts *opts,
                                            struct xring_vpu_venc_gate_probe_result *out_res);

#ifdef __cplusplus
}
#endif

#endif /* XRING_VPU_H264_ENCODE_H */
