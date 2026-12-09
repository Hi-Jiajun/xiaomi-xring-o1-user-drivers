/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_hevc_encode.h - Independent XRING O1 VC9000E (hw_id=0x90009100,
 * hw_build_id=0x40e28000) HEVC (ITU-T H.265) Main (8-bit NV12/NV21) and
 * Main 10 (10-bit P010LE / BT.2020 VUI / HDR10 + HDR Vivid CUVA 005.1 SEI)
 * hardware encoder control plane:
 *   - Pure-software Annex-B VPS + SPS (with BT.709 / BT.2020 PQ/HLG VUI) +
 *     PPS + PREFIX_SEI (HDR10 MDCV/CLL + HDR Vivid T/UWA 005.1 T.35) with
 *     strict EPB (0x00 0x00 0x03) injection
 *   - Exact VC9000E swreg[1..530] bitfield builder (codingMode=1, P010 pixel
 *     stride = byte_stride / 2, 10-bit split r[38][25:24] / r[36][1:0],
 *     packed 4x4 tiled recon stride align64(a64_w * 5), 36 KiB TMP_COEFF
 *     r[46/47], mod-8 xfill/yfill, and all 7 first-silicon A/B switches)
 *   - Exact 10-step VCMD v1.5.0 framing (556/562/558 words, CLRINT x2)
 *   - Reuses dedicated dual-ABI xring_vpu_venc_session (48B / 64B / 64B-JMP)
 *   - High-fidelity 16-slot multi-FD Mock VENC auditor + ITU-T H.265 CABAC
 *     IDR slice synthesizer verified against host ffmpeg/ffprobe & VC9000D
 */
#ifndef XRING_VPU_HEVC_ENCODE_H
#define XRING_VPU_HEVC_ENCODE_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "xring_vpu_device.h"
#include "xring_vpu_h264_encode.h"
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

#define XRING_VPU_HEVC_ENC_MIN_DIM              64u
#define XRING_VPU_HEVC_ENC_MAX_DIM              4096u
#define XRING_VPU_HEVC_ENC_DIM_ALIGN            2u     /* 4:2:0 even dims; mod-8 padded internally */
#define XRING_VPU_HEVC_ENC_MAX_REG_STRIDE       16384u /* swreg[38][19:6] clears to 0 at >=16384 */
#define XRING_VPU_HEVC_ENC_MAX_BYTE_STRIDE      32768u /* P010: up to 16384 px = 32768 B */
#define XRING_VPU_HEVC_ENC_MAX_DS_STRIDE        262143u
#define XRING_VPU_HEVC_ENC_MAX_QP               51u
#define XRING_VPU_HEVC_ENC_DEFAULT_QP           26u
#define XRING_VPU_HEVC_ENC_MODE_HEVC            1u     /* EncGetCodingMode: HEVC=1, H264=2 */
#define XRING_VPU_HEVC_ENC_CLK_FMT_HEVC         1u     /* exchange_parameter_os4.clk_info.format */
#define XRING_VPU_HEVC_ENC_HW_FMT_NV12          1u     /* swreg[38][31:28]=0x1 */
#define XRING_VPU_HEVC_ENC_HW_FMT_P010          10u    /* swreg[38][31:28]=0xA */
#define XRING_VPU_HEVC_ENC_SWREG_COUNT          531u   /* swreg[0..530] */
#define XRING_VPU_HEVC_ENC_WREG_COUNT           530u   /* WREG swreg[1..530] */
#define XRING_VPU_HEVC_ENC_STATUS_WORDS         530u   /* RREG swreg[0..529] */
#define XRING_VPU_HEVC_ENC_VCMD_END_WORDS       556u   /* 2,224 B (END-terminated) */
#define XRING_VPU_HEVC_ENC_VCMD_JMP_150_WORDS   562u   /* 2,248 B (OS4 JMP v1.5.0) */
#define XRING_VPU_HEVC_ENC_VCMD_JMP_155_WORDS   558u   /* 2,232 B (OS4 JMP >=v1.5.5) */
#define XRING_VPU_HEVC_ENC_MIN_STRM_BUF         16384u
#define XRING_VPU_HEVC_ENC_DEFAULT_STRM_BUF     65536u
#define XRING_VPU_HEVC_ENC_MAX_STRM_BUF         (32u * 1024u * 1024u)
#define XRING_VPU_HEVC_ENC_PAGE_BYTES           4096u
#define XRING_VPU_HEVC_ENC_IOVA_ALIGN           64u
#define XRING_VPU_HEVC_ENC_TMP_COEFF_BYTES      36864u /* 0x9000 = 36 KiB unconditional OS4 alloc */
#define XRING_VPU_HEVC_ENC_MAX_HDR_BYTES        1024u  /* VPS+SPS+PPS+HDR10 SEI+HDR Vivid SEI */
#define XRING_VPU_HEVC_ENC_MAX_EXT_CUVA_BYTES   256u
#define XRING_VPU_HEVC_ENC_DMA_BUF_COUNT        9u     /* in_y/uv/cr, out, st, rec_y/c/4n, tmp_coeff */
#define XRING_VPU_HEVC_ENC_MOCK_MAX_BUFS        32u
#define XRING_VPU_HEVC_ENC_MOCK_MAX_FDS         16u

/* HEVC hardware input pixel formats (verified against OS4 libvpuenc.so @ 0x1f4b0). */
enum xring_vpu_hevc_enc_pix_fmt {
    XRING_VPU_HEVC_ENC_FMT_NV12    = 0, /* 8-bit 4:2:0 semi-planar Y + CbCr (hw_v1=1, uv_swap=0) */
    XRING_VPU_HEVC_ENC_FMT_NV21    = 1, /* 8-bit 4:2:0 semi-planar Y + CrCb (hw_v1=1, uv_swap=1) */
    XRING_VPU_HEVC_ENC_FMT_P010    = 2, /* 10-bit LE MSb-aligned Y + CbCr (hw_v1=10, uv_swap=0) */
    XRING_VPU_HEVC_ENC_FMT_P010_VU = 3  /* 10-bit LE MSb-aligned Y + CrCb (hw_v1=10, uv_swap=1) */
};

/* HEVC VUI / HDR static & dynamic SEI profile selection. */
enum xring_vpu_hevc_enc_hdr_mode {
    XRING_VPU_HEVC_HDR_NONE      = 0, /* No VUI / no HDR SEI */
    XRING_VPU_HEVC_HDR_SDR_BT709 = 1, /* BT.709 VUI (prim=1, trc=1, mat=1) */
    XRING_VPU_HEVC_HDR_HDR10_PQ  = 2, /* 10-bit BT.2020 PQ VUI (9/16/9) + SEI 137 & 144 */
    XRING_VPU_HEVC_HDR_HLG       = 3, /* 10-bit BT.2020 HLG VUI (9/18/9) */
    XRING_VPU_HEVC_HDR_VIVID_PQ  = 4, /* 10-bit BT.2020 PQ + SEI 137 & 144 + HDR Vivid CUVA SEI 4 */
    XRING_VPU_HEVC_HDR_VIVID_HLG = 5  /* 10-bit BT.2020 HLG + HDR Vivid CUVA SEI 4 */
};

/* HDR10 static SEI metadata (ITU-T H.265 D.2.28 type 137 + D.2.35 type 144). */
struct xring_vpu_hevc_hdr10_meta {
    /* Display primaries in 0.00002 units, order: G(0), B(1), R(2) per SMPTE ST 2086. */
    uint16_t display_primaries_x[3];
    uint16_t display_primaries_y[3];
    uint16_t white_point_x;
    uint16_t white_point_y;
    uint32_t max_display_mastering_luminance; /* 0.0001 cd/m^2 units (e.g. 10000000 = 1000 nit) */
    uint32_t min_display_mastering_luminance; /* 0.0001 cd/m^2 units (e.g. 50 = 0.005 nit) */
    uint16_t max_content_light_level;         /* MaxCLL in cd/m^2 (e.g. 1000) */
    uint16_t max_pic_average_light_level;     /* MaxFALL in cd/m^2 (e.g. 400) */
};

/* HDR Vivid (T/UWA 005.1 CUVA) dynamic metadata SEI (type 4, T.35 0x26/0x0004/0x0005). */
struct xring_vpu_hevc_vivid_meta {
    uint8_t  system_start_code;              /* 0x01 per T/UWA 005.1 */
    uint16_t minimum_maxrgb;                 /* 12-bit (0..4095) */
    uint16_t average_maxrgb;                 /* 12-bit (0..4095) */
    uint16_t variance_maxrgb;                /* 12-bit (0..4095) */
    uint16_t maximum_maxrgb;                 /* 12-bit (0..4095) */
    uint8_t  tone_mapping_mode_flag;         /* 0 = pass-through minimal T/UWA 005.1 */
    uint8_t  color_saturation_mapping_flag;  /* 0 = disabled */
    /* Optional raw CUVA payload override (after country/provider/oriented 5-byte prefix).
     * When ext_cuva_len > 0, replaces the synthesized system_start_code..flags tail. */
    uint8_t  ext_cuva_payload[XRING_VPU_HEVC_ENC_MAX_EXT_CUVA_BYTES];
    size_t   ext_cuva_len;
};

/* R6 H-1: VC9000E swreg[320] AXI alignment mode (OS4 VCEncInit 0x672b4..0x673e0 + EncAsicFrameStart 0x40318). */
enum xring_vpu_hevc_enc_axi_align_mode {
    XRING_VPU_HEVC_ENC_AXI_ALIGN_ZERO  = 0, /* default: 0x00000000 (OS4 axiAlignment==0 & passing H.264) */
    XRING_VPU_HEVC_ENC_AXI_ALIGN_CLAMP = 1, /* OS4 EncAsicFrameStart 0x40318 VSIAPIlog2i clamp (tiled): 0x77707777 | (floor_log2((bd*tile_w_8px)>>1)<<16) */
    XRING_VPU_HEVC_ENC_AXI_ALIGN_RAW7  = 2  /* R5 legacy A/B: raw 0x77777777 (OS4 axiAlignment==-1 non-tiled) */
};

/* VC9000E HEVC 8-bit/10-bit encode parameters (+ all #338/R5/R6 first-silicon A/B switches). */
struct xring_vpu_hevc_enc_params {
    uint32_t                        width;
    uint32_t                        height;
    uint32_t                        qp;
    enum xring_vpu_hevc_enc_pix_fmt pix_fmt;
    enum xring_vpu_hevc_enc_hdr_mode hdr_mode;
    bool                            full_range;         /* VUI video_full_range_flag (default 0) */
    bool                            chroma_loc_present; /* VUI chroma_loc_info_present_flag */
    uint8_t                         chroma_loc_type;    /* 0..5 (default 2 top-left for 10b BT.2020) */
    uint32_t                        input_lu_byte_stride; /* 0 = tight (w for 8b, w*2 for 10b) */
    uint32_t                        input_ch_byte_stride; /* 0 = input_lu_byte_stride */
    uint32_t                        out_strm_buf_bytes;   /* 0 = auto */
    uint32_t                        ref_ds_lu_stride_override; /* 0 = auto formula */
    uint8_t                         strm_swap;          /* swreg[2][15:12], default 0x0 */
    uint8_t                         pic_swap;           /* swreg[2][11:8],  default 0x0 */
    uint8_t                         roi_swap;           /* swreg[2][7:4],   default 0xF */
    uint8_t                         ctb_rc_swap;        /* swreg[2][3:0],   default 0x0 */
    uint8_t                         output_strm_mode;   /* swreg[4][18]: 0=Annex-B, 1=raw NAL */
    bool                            nal_size_write;     /* swreg[6][1], default true */
    bool                            disable_deblock;    /* swreg[6][25], default false */
    bool                            route_bus_err_abn;  /* swreg[1][21], must stay false in normal enc */
    /* --- #338 First-Silicon A/B Switches (1..7) + R5/R6/R7 A/B --- */
    bool                            ab_p010_byte_stride;/* #1: pass P010 byte stride instead of px (byte/2) */
    bool                            ab_r193_bit3;       /* #2: r[193]=0x00100109 vs default 0x00100101 (enableCabac=1) */
    bool                            ab_swreg194_h264;   /* R7: false=OS4 HEVC r[194]=0x00100100; true=H.264 r[194]=0x0010011C A/B */
    bool                            ab_tmp_coeff_zero;  /* #3: false=OS4 36 KiB TMP_COEFF r[46/47] (default); true=zero A/B */
    bool                            ab_swreg118_legacy; /* R5: false=OS4 r[118]=0x00C00007/r[121]=0x4000; true=r[118]=1/r[121]=0 */
    enum xring_vpu_hevc_enc_axi_align_mode ab_axi_align_mode; /* R6 H-1: 0=zero (def), 1=OS4 clamped, 2=raw 0x77777777 */
    bool                            ab_swreg261_tilew;  /* R6 H-2: false=r[261]=0x400/r[350]=0 (def); true=r[261][31:19]=a8_w>>3, r[350]=0 (tileId=0) */
    bool                            ab_swreg224_zero;   /* R6 H-3: false=0x42800000 (OS4 def); true=0x00000000 A/B */
    bool                            ab_swreg213_zero;   /* R6 H-4: explicit default r[213][31:14]=0 (passing H.264; rec_4n still bound) */
    bool                            ab_swreg213_auto;   /* R6 H-4: opt-in OS4 EncAsicFrameStart 0x3fd2c / R5 auto ref_ds_lu_stride in r[213][31:14] */
    uint8_t                         max_trb_size;       /* #4a: 2 (16x16 default) or 3 (32x32 --ab-r4-trb32) */
    bool                            sao_enable;         /* #4b: swreg[4][6] & swreg[236][1:0] (--ab-sao) */
    uint8_t                         depth_intra;        /* #4c: swreg[4][5:3], default 2 (0..4) */
    uint8_t                         depth_inter;        /* #4d: swreg[4][2:0], default 4 (0..4) */
    bool                            ab_ds_a16;          /* default true: ds_w=align16(w)>>2 (0x2115 hw); false: a64_w>>2 */
    uint32_t                        clk_format;         /* #6: OS4 clk_info.format (default 1 = HEVC) */
    uint8_t                         nal_unit_type;      /* #7a: 19=IDR_W_RADL (def), 20=IDR_N_LP, 21=CRA, 1=TRAIL_R */
    bool                            frame_is_p;         /* #7b: experimental P-frame TRAIL_R swreg mode */
    struct xring_vpu_hevc_hdr10_meta hdr10_meta;
    struct xring_vpu_hevc_vivid_meta vivid_meta;
};

/* Computed buffer sizes, strides, mod-8 fill/crop, and level geometry for HEVC encode. */
struct xring_vpu_hevc_enc_buf_layout {
    uint32_t width;
    uint32_t height;
    uint32_t a8_width;
    uint32_t a8_height;
    uint32_t a64_width;
    uint32_t a64_height;
    uint8_t  bit_depth;         /* 8 or 10 */
    uint8_t  profile_idc;       /* 1 (Main) or 2 (Main 10) */
    uint8_t  level_idc;         /* level * 30 (e.g. 30, 90, 120, 150, 180) */
    uint8_t  hw_input_fmt;      /* 1 (NV12/NV21) or 10 (P010/P010_VU) */
    bool     input_uv_swap;     /* swreg[45][27] */
    uint8_t  xfill;             /* swreg[38][5:4], 0..3 (in 2-pixel units) */
    uint8_t  yfill;             /* swreg[38][3:1], 0..7 (in 1-pixel units) */
    uint16_t conf_win_right;    /* (a8_w - w) >> 1 */
    uint16_t conf_win_bottom;   /* (a8_h - h) >> 1 */
    uint32_t in_lu_byte_stride; /* DMA-BUF byte stride for Y plane */
    uint32_t in_ch_byte_stride; /* DMA-BUF byte stride for UV plane */
    uint32_t in_lu_reg_stride;  /* Value written to swreg[210][31:12] & swreg[38][19:6] */
    uint32_t in_ch_reg_stride;  /* Value written to swreg[211][31:12] */
    uint32_t ref_lu_stride;     /* swreg[212][31:12]: align64((a64_w * 4 * bd) >> 3) */
    uint32_t ref_ch_stride;     /* swreg[237][31:12]: align64((a64_w >> 1) * bd) */
    uint32_t ref_ds_lu_stride;  /* swreg[213][31:14]: align64(align16((ds_w*4*bd)>>3)) */
    size_t   tight_input_bytes; /* w*h*3/2 (8b) or w*h*3 (10b) */
    size_t   in_y_bytes;        /* 4 KiB page-aligned */
    size_t   in_uv_bytes;       /* 4 KiB page-aligned */
    size_t   in_cr_guard_bytes; /* 4 KiB page-aligned */
    size_t   out_strm_bytes;    /* 4 KiB page-aligned */
    size_t   size_tbl_raw_bytes;/* #338 exact formula before 4K rounding */
    size_t   size_tbl_bytes;    /* 4 KiB page-aligned */
    size_t   rec_y_raw_bytes;   /* (ref_lu * a64_h) >> 2 */
    size_t   rec_y_bytes;       /* 4 KiB page-aligned */
    size_t   rec_c_raw_bytes;   /* (ref_ch * (a64_h >> 1)) >> 2 */
    size_t   rec_c_bytes;       /* 4 KiB page-aligned */
    size_t   rec_4n_raw_bytes;  /* (ref_ds * (a64_h >> 2)) >> 2 */
    size_t   rec_4n_bytes;      /* 4 KiB page-aligned */
    size_t   tmp_coeff_bytes;   /* 36,864 B (0x9000) or 0 when ab_tmp_coeff_zero */
};

/* All 9 HEVC DMA-BUF IOVA + size descriptors (mapped with FLAG_ENC=1) + optional P-frame L0 ref. */
struct xring_vpu_hevc_enc_hw_bufs {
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
    uint64_t tmp_coeff_iova;    /* r[46/47]: 36 KiB zeroed DMA, or 0 if ab_tmp_coeff_zero */
    size_t   tmp_coeff_bytes;
    /* Optional A/B #7 P-frame L0 reference buffers (only used when params->frame_is_p == true). */
    uint64_t ref_l0_y_iova;
    size_t   ref_l0_y_bytes;
    uint64_t ref_l0_c_iova;
    size_t   ref_l0_c_bytes;
};

/* Full VC9000E HEVC register image (swreg[0..530]) plus swreg[5] | 1 trigger word. */
struct xring_vpu_hevc_enc_reg_image {
    uint32_t                             swreg[XRING_VPU_HEVC_ENC_SWREG_COUNT];
    uint32_t                             swreg5_trigger;
    struct xring_vpu_hevc_enc_buf_layout layout;
};

/* High-fidelity injectable Mock VENC auditor for HEVC 8-bit/10-bit encode. */
struct xring_vpu_hevc_mock_venc {
    pthread_mutex_t                      lock;
    bool                                 lock_init;
    enum xring_vpu_venc_mock_kernel_abi  kernel_abi;
    uint8_t                              latched_fd_abi;
    bool                                 fd_open[XRING_VPU_HEVC_ENC_MOCK_MAX_FDS];
    uint8_t                              fd_abi[XRING_VPU_HEVC_ENC_MOCK_MAX_FDS];
    int                                  reserved_fd;
    uint64_t                             last_link_interrupt_ctrl;
    uint32_t                             last_clk_format;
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
    uint64_t                             status_pool_base_iova;
    uint16_t                             status_main_addr;
    int                                  inject_wait_rc;
    uint32_t                             inject_freezer_retries;
    bool                                 override_wait_id;
    uint16_t                             inject_wait_id;
    bool                                 override_status_swreg1;
    uint32_t                             inject_status_swreg1;
    bool                                 override_status_swreg9;
    uint32_t                             inject_status_swreg9;
    bool                                 override_size_tbl0;
    uint32_t                             inject_size_tbl0;
    bool                                 emit_raw_nal_no_sc;
    bool                                 inject_corrupt_nal;
    uint8_t                              inject_corrupt_nal_b0;
    uint8_t                              inject_corrupt_nal_b1;
    bool                                 inject_dirty_slot_pad;
    bool                                 allow_p010_byte_stride;
    bool                                 allow_r193_bit3;
    bool                                 allow_swreg194_h264;
    bool                                 allow_tmp_coeff_zero;
    bool                                 allow_swreg118_legacy;
    enum xring_vpu_hevc_enc_axi_align_mode allow_axi_align_mode;
    bool                                 allow_swreg261_tilew;
    bool                                 allow_swreg224_zero;
    bool                                 allow_swreg213_auto;
    bool                                 allow_ds_a16;
    uint32_t                             expected_ref_ds_override;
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
    uint32_t                             fail_alloc_at;
    uint32_t                             fail_sync_at;
    uint32_t                             last_cmdbuf[XRING_VPU_VDEC_SLOT_BYTES / 4u];
    size_t                               last_cmdbuf_words;
    uint32_t                             last_swreg[XRING_VPU_HEVC_ENC_SWREG_COUNT];
    uint32_t                             last_swreg5_trigger;
    uint32_t                             status_words[XRING_VPU_HEVC_ENC_STATUS_WORDS];
    bool                                 audit_passed;
    int                                  audit_errno;
    uint32_t                             verified_checks;
    char                                 audit_msg[160];
    struct xring_vpu_venc_mock_buf_entry bufs[XRING_VPU_HEVC_ENC_MOCK_MAX_BUFS];
};

struct xring_vpu_hevc_encode_opts {
    const char                        *venc_dev_path;
    const char                        *vdec_dev_path;
    const char                        *memmap_dev_path;
    const char                        *dma_heap_path;
    enum xring_vpu_venc_abi_mode       abi_mode;
    uint16_t                           priority;
    uint64_t                           frequency_hz;
    uint32_t                           fps_hint;         /* OS4 clk_info.fps (default 30) */
    bool                               boost_hint;       /* OS4 clk_info.boost */
    bool                               mock_mode;
    enum xring_vpu_venc_mock_kernel_abi mock_kernel_abi;
    bool                               verify_loopback;  /* VC9000E -> VC9000D HEVC loopback */
    const struct xring_vpu_dev_ops    *dev_ops;
    const struct xring_vpu_dev_ops    *vdec_dev_ops;
    xring_vpu_read_status_fn           read_status_fn;
    void                              *status_ctx;
    const struct xring_vpu_dmabuf_ops *dmabuf_ops;
};

struct xring_vpu_hevc_encode_result {
    struct xring_vpu_hevc_enc_buf_layout layout;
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
    size_t                               vps_bytes;
    size_t                               sps_bytes;
    size_t                               pps_bytes;
    size_t                               sei_bytes;
    size_t                               hdr_total_bytes;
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
    uint64_t                             tmp_coeff_iova;
    uint64_t                             status_slot_iova;
    uint32_t                             freezer_retries;
    uint32_t                             dmabufs_allocated;
    uint32_t                             dmabufs_freed;
    uint32_t                             swreg_snapshot[XRING_VPU_HEVC_ENC_SWREG_COUNT];
    uint32_t                             swreg5_trigger;
    uint32_t                             status_words[XRING_VPU_HEVC_ENC_STATUS_WORDS];
    uint8_t                              hdr_buf[XRING_VPU_HEVC_ENC_MAX_HDR_BYTES];
    size_t                               hdr_buf_len;
    bool                                 mock_used;
    bool                                 mock_audit_passed;
    uint32_t                             mock_verified_checks;
    char                                 mock_audit_msg[160];
    bool                                 loopback_requested;
    bool                                 loopback_passed;
    int                                  loopback_rc;
    uint32_t                             loopback_out_width;
    uint32_t                             loopback_out_height;
    enum xring_vpu_hevc_out_fmt          loopback_out_fmt;
    size_t                               loopback_out_bytes;
    size_t                               loopback_p010_low6_nonzero;
    uint32_t                             loopback_vdec_swreg1;
    uint32_t                             loopback_mock_verified_regs;
};

/* Populate default HDR10 static metadata (BT.2020 mastering display, 1000/0.005 nit, 1000/400). */
XRING_VPU_API void xring_vpu_hevc_enc_hdr10_meta_default(struct xring_vpu_hevc_hdr10_meta *out);

/* Populate default HDR Vivid (T/UWA 005.1 CUVA) dynamic metadata. */
XRING_VPU_API void xring_vpu_hevc_enc_vivid_meta_default(struct xring_vpu_hevc_vivid_meta *out);

/* Fill params with verified #338 VC9000E 0x40e28000 HEVC 8-bit/10-bit IDR defaults. */
XRING_VPU_API void xring_vpu_hevc_enc_params_default(struct xring_vpu_hevc_enc_params *out,
                                                     uint32_t width,
                                                     uint32_t height,
                                                     uint32_t qp,
                                                     enum xring_vpu_hevc_enc_pix_fmt pix_fmt);

/* Human-readable pixel format and HDR mode names. */
XRING_VPU_API const char *xring_vpu_hevc_enc_pix_fmt_name(enum xring_vpu_hevc_enc_pix_fmt fmt);
XRING_VPU_API const char *xring_vpu_hevc_enc_hdr_mode_name(enum xring_vpu_hevc_enc_hdr_mode mode);

/* Compute aligned DMA-BUF sizes, packed 4x4 tiled recon strides, mod-8 fill/crop, and level. */
XRING_VPU_API int xring_vpu_hevc_enc_calc_buf_layout(const struct xring_vpu_hevc_enc_params *params,
                                                     struct xring_vpu_hevc_enc_buf_layout *out);

/* Emit PREFIX_SEI (NAL=39) with HDR10 MDCV(137)/CLL(144) and/or HDR Vivid CUVA(4) with EPB. */
XRING_VPU_API int xring_vpu_hevc_enc_emit_hdr_sei_annexb(
    const struct xring_vpu_hevc_enc_params *params,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len);

/* Emit ITU-T H.265 Annex-B VPS + SPS (with optional VUI) + PPS + optional HDR PREFIX_SEI. */
XRING_VPU_API int xring_vpu_hevc_enc_emit_headers_annexb(
    const struct xring_vpu_hevc_enc_params *params,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len,
    size_t *opt_vps_len,
    size_t *opt_sps_len,
    size_t *opt_pps_len,
    size_t *opt_sei_len);

/* Populate verified VC9000E HEVC swreg[0..530] image with 9-buffer non-overlap validation. */
XRING_VPU_API int xring_vpu_hevc_enc_build_swregs(const struct xring_vpu_hevc_enc_params *params,
                                                  const struct xring_vpu_hevc_enc_hw_bufs *bufs,
                                                  struct xring_vpu_hevc_enc_reg_image *out_regs);

/* Serialize VC9000E HEVC register image into exact 10-step VCMD v1.5.0 command buffer. */
XRING_VPU_API int xring_vpu_hevc_enc_build_vcmd(const struct xring_vpu_hevc_enc_reg_image *regs,
                                                uint16_t main_off,
                                                uint64_t status_dst_iova,
                                                uint32_t vcmd_hw_ver,
                                                bool has_end_cmd,
                                                uint32_t *out_words,
                                                size_t max_words,
                                                size_t *out_word_count);

/* Assemble final Annex-B bitstream: VPS || SPS || PPS || [SEI] || (opt 4B SC) || hw_slice. */
XRING_VPU_API int xring_vpu_hevc_enc_assemble_annexb(const uint8_t *headers,
                                                     size_t headers_len,
                                                     const uint8_t *hw_slice,
                                                     size_t hw_slice_len,
                                                     size_t hw_buf_limit,
                                                     uint8_t **out_annexb,
                                                     size_t *out_annexb_len,
                                                     bool *opt_sc_inserted);

/* Synthesize a spec-compliant ITU-T H.265 CABAC I-slice NAL (decodable by ffmpeg & VC9000D). */
XRING_VPU_API int xring_vpu_hevc_enc_synth_mock_idr_slice(
    const struct xring_vpu_hevc_enc_params *params,
    bool include_start_code,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len);

/* Synthesize deterministic tight NV12/NV21 (8-bit) or P010LE/P010_VU (10-bit, low6==0) input. */
XRING_VPU_API int xring_vpu_hevc_enc_synth_input_pattern(uint32_t width,
                                                         uint32_t height,
                                                         enum xring_vpu_hevc_enc_pix_fmt pix_fmt,
                                                         uint32_t seed,
                                                         uint8_t *out_buf,
                                                         size_t out_cap,
                                                         size_t *out_len);

/* High-fidelity injectable Mock VENC backend lifecycle for HEVC. */
XRING_VPU_API int  xring_vpu_hevc_mock_venc_init(struct xring_vpu_hevc_mock_venc *m);
XRING_VPU_API void xring_vpu_hevc_mock_venc_destroy(struct xring_vpu_hevc_mock_venc *m);
XRING_VPU_API void xring_vpu_hevc_mock_venc_get_ops(struct xring_vpu_hevc_mock_venc *m,
                                                    struct xring_vpu_dev_ops *out_dev_ops,
                                                    xring_vpu_read_status_fn *out_status_fn,
                                                    void **out_status_ctx,
                                                    struct xring_vpu_dmabuf_ops *out_dmabuf_ops);

/* Execute end-to-end single-frame HEVC 8-bit/10-bit IDR hardware (or mock) encode. */
XRING_VPU_API int xring_vpu_hevc_encode_idr_frame(const uint8_t *raw_input,
                                                  size_t raw_input_len,
                                                  const struct xring_vpu_hevc_enc_params *params,
                                                  const struct xring_vpu_hevc_encode_opts *opts,
                                                  uint8_t **out_hevc,
                                                  size_t *out_hevc_len,
                                                  struct xring_vpu_hevc_encode_result *out_res);

#ifdef __cplusplus
}
#endif

#endif /* XRING_VPU_HEVC_ENCODE_H */
