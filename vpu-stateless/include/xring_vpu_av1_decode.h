/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_av1_decode.h - Independent AOMedia AV1 (Bitstream Specification
 * v1.0.0 with Errata 1) Main Profile 0 (8-bit 4:2:0 NV12 and 10-bit 4:2:0
 * P010LE MSB-aligned + optional 8-bit NV12 cut_8bits) parser (IVF container
 * and raw OBU streams: TD, Sequence Header, Frame Header, Tile Group, Frame,
 * Tile List, Metadata, Padding; LEB128; trailing bits; multi-tile; Loop
 * Filter; CDEF; Loop Restoration; Segmentation; Quantization; Global Motion;
 * Superres; Order Hints / MFMV; Film Grain parser & compatibility gate),
 * XRING O1 VC9000D (hw_id=0x90011033, hw_build_id=0x1fde, DEC_MODE_AV1=17 /
 * 0x11) 768-register & 820-word VCMD v1.5.0 command buffer generator,
 * 12,256-byte (0x2FE0) IN_PROBTABLE + 138-byte NDVC + 74-byte zeroed dummy
 * layout, 2,048-byte (16 B/tile, max 128 tiles) IN_AV1TILEINFO, 224-byte
 * IN_AV1GLOBAL_MODEL, 8-slot DPB + per-slot CDF persistence, DMA-BUF +
 * /dev/xring_vpu_memmap SMMU IOVA adapter, real-silicon A/B calibration
 * switches, and strict 16-slot multi-FD isolated Mock VDEC auditor.
 */
#ifndef XRING_VPU_AV1_DECODE_H
#define XRING_VPU_AV1_DECODE_H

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
#define XRING_VPU_AV1_DEC_MODE               17u         /* 0x11 in swreg[3][31:27] */
#define XRING_VPU_AV1_HW_ID                  0x90011033u
#define XRING_VPU_AV1_MIN_DIM                64u
#define XRING_VPU_AV1_OS4_MIN_DIM            72u         /* OS4 Av1DecInit 0x845dc min_dec_pic_w/h=0x48 (72x72); CLI warns <72 without blocking 64x64 control */
#define XRING_VPU_AV1_MAX_DIM                8192u
#define XRING_VPU_AV1_MAX_STREAM_BYTES       (16u * 1024u * 1024u)
#define XRING_VPU_AV1_MAX_STREAM_OUT_BYTES   (256u * 1024u * 1024u)
#define XRING_VPU_AV1_MAX_DMABUF_BYTES       (128u * 1024u * 1024u)
#define XRING_VPU_AV1_POSIX_DMABUF_CAP       (64u * 1024u * 1024u)
#define XRING_VPU_AV1_MAX_STREAM_FRAMES      256u
#define XRING_VPU_AV1_MAX_TU_FRAMES          8u
#define XRING_VPU_AV1_RESULT_MAX_FRAMES      32u
#define XRING_VPU_AV1_INSPECT_MAX_FRAMES     64u

#define XRING_VPU_AV1_DPB_SLOTS              8u
#define XRING_VPU_AV1_REFS_PER_FRAME         7u          /* LAST..ALTREF (refs 1..7) */
#define XRING_VPU_AV1_SEG_COUNT              8u
#define XRING_VPU_AV1_SEG_LVL_MAX            8u
#ifndef XRING_VPU_AV1_MAX_TILE_COLS
#define XRING_VPU_AV1_MAX_TILE_COLS          64u
#endif
#ifndef XRING_VPU_AV1_MAX_TILE_ROWS
#define XRING_VPU_AV1_MAX_TILE_ROWS          64u
#endif
#define XRING_VPU_AV1_MAX_TILES              128u        /* IN_AV1TILEINFO = 128 * 16 B */
#define XRING_VPU_AV1_MAX_TILE_WIDTH         4096u
#define XRING_VPU_AV1_MAX_TILE_AREA          (4096u * 2304u)
#define XRING_VPU_AV1_PRIMARY_REF_NONE       7u
#define XRING_VPU_AV1_SUPERRES_NUM           8u
#define XRING_VPU_AV1_SUPERRES_SCALED_MIN    9u
#ifndef XRING_VPU_AV1_SUPERRES_DENOM_MAX
#define XRING_VPU_AV1_SUPERRES_DENOM_MAX     16u
#endif
#define XRING_VPU_AV1_MAX_FRAME_DISTANCE     31

/* AV1 OBU types (AV1 Spec Section 6.2.2). */
#define XRING_VPU_AV1_OBU_SEQUENCE_HEADER        1u
#define XRING_VPU_AV1_OBU_TEMPORAL_DELIMITER     2u
#define XRING_VPU_AV1_OBU_FRAME_HEADER           3u
#define XRING_VPU_AV1_OBU_TILE_GROUP             4u
#define XRING_VPU_AV1_OBU_METADATA               5u
#define XRING_VPU_AV1_OBU_FRAME                  6u
#define XRING_VPU_AV1_OBU_REDUNDANT_FRAME_HEADER 7u
#define XRING_VPU_AV1_OBU_TILE_LIST              8u
#define XRING_VPU_AV1_OBU_PADDING                15u

/* AV1 frame types (AV1 Spec Section 6.8.2). */
#define XRING_VPU_AV1_KEY_FRAME              0u
#define XRING_VPU_AV1_INTER_FRAME            1u
#define XRING_VPU_AV1_INTRA_ONLY_FRAME       2u
#define XRING_VPU_AV1_SWITCH_FRAME           3u

/* AV1 reference frame names (AV1 Spec Section 6.10.24). */
#define XRING_VPU_AV1_REF_INTRA              0u
#define XRING_VPU_AV1_REF_LAST               1u
#define XRING_VPU_AV1_REF_LAST2              2u
#define XRING_VPU_AV1_REF_LAST3              3u
#define XRING_VPU_AV1_REF_GOLDEN             4u
#define XRING_VPU_AV1_REF_BWDREF             5u
#define XRING_VPU_AV1_REF_ALTREF2            6u
#define XRING_VPU_AV1_REF_ALTREF             7u

/* AV1 segmentation feature indices (AV1 Spec Section 5.9.14). */
#define XRING_VPU_AV1_SEG_LVL_ALT_Q          0u
#define XRING_VPU_AV1_SEG_LVL_ALT_LF_Y_V     1u
#define XRING_VPU_AV1_SEG_LVL_ALT_LF_Y_H     2u
#define XRING_VPU_AV1_SEG_LVL_ALT_LF_U       3u
#define XRING_VPU_AV1_SEG_LVL_ALT_LF_V       4u
#define XRING_VPU_AV1_SEG_LVL_REF_FRAME      5u
#define XRING_VPU_AV1_SEG_LVL_SKIP           6u
#define XRING_VPU_AV1_SEG_LVL_GLOBALMV       7u

/* AV1 transform modes written to VC9000D swreg[11][29:27]. */
#define XRING_VPU_AV1_HW_TX_ONLY_4X4         0u
#define XRING_VPU_AV1_HW_TX_LARGEST          3u
#define XRING_VPU_AV1_HW_TX_SELECT           4u

/* AV1 interpolation filters written to VC9000D swreg[11][10:8]. */
#define XRING_VPU_AV1_FILT_EIGHTTAP          0u
#define XRING_VPU_AV1_FILT_EIGHTTAP_SMOOTH   1u
#define XRING_VPU_AV1_FILT_EIGHTTAP_SHARP    2u
#define XRING_VPU_AV1_FILT_BILINEAR          3u
#define XRING_VPU_AV1_FILT_SWITCHABLE        4u

/* AV1 global motion model types (AV1 Spec Section 6.8.17). */
#define XRING_VPU_AV1_GM_IDENTITY            0u
#define XRING_VPU_AV1_GM_TRANSLATION         1u
#define XRING_VPU_AV1_GM_ROTZOOM             2u
#define XRING_VPU_AV1_GM_AFFINE              3u

/* AV1 loop restoration types (AV1 Spec Section 6.10.15). */
#define XRING_VPU_AV1_LR_NONE                0u
#define XRING_VPU_AV1_LR_WIENER              1u
#define XRING_VPU_AV1_LR_SGRPROJ             2u
#define XRING_VPU_AV1_LR_SWITCHABLE          3u

/* IVF container constants. */
#define XRING_VPU_AV1_IVF_HDR_BYTES          32u
#define XRING_VPU_AV1_IVF_FRAME_HDR_BYTES    12u

/* VC9000D AV1 auxiliary buffer layout constants (#286 + #296 verified). */
#define XRING_VPU_AV1_SWREG_COUNT            768u
#define XRING_VPU_AV1_VCMD_WORDS             820u
#define XRING_VPU_AV1_HWSTATE_AXIFE_WORDS    36u
#define XRING_VPU_AV1_HWSTATE_SW0_15_WORDS   16u
#define XRING_VPU_AV1_HWSTATE_SW50_57_WORDS  8u
#define XRING_VPU_AV1_HWSTATE_SW166_183_WORDS 18u
#define XRING_VPU_AV1_HWSTATE_TOTAL_WORDS    (XRING_VPU_AV1_HWSTATE_AXIFE_WORDS + \
                                              XRING_VPU_AV1_HWSTATE_SW0_15_WORDS + \
                                              XRING_VPU_AV1_HWSTATE_SW50_57_WORDS + \
                                              XRING_VPU_AV1_HWSTATE_SW166_183_WORDS + 1u) /* 79 */
#define XRING_VPU_AV1_STATUS_PROBE_WORDS     (XRING_VPU_VDEC_STATUS_WORDS + XRING_VPU_AV1_HWSTATE_TOTAL_WORDS) /* 87 */
#define XRING_VPU_AV1_VCMD_PROBE_WORDS       (XRING_VPU_AV1_VCMD_WORDS + 20u) /* 840 */
#define XRING_VPU_AV1_PROBE_HAS_AXIFE        (1u << 0)
#define XRING_VPU_AV1_PROBE_HAS_SW0_15       (1u << 1)
#define XRING_VPU_AV1_PROBE_HAS_SW50_57      (1u << 2)
#define XRING_VPU_AV1_PROBE_HAS_SW166_183    (1u << 3)
#define XRING_VPU_AV1_PROBE_HAS_SW309        (1u << 4)
#define XRING_VPU_AV1_STREAM_TAIL_GUARD      64u
#define XRING_VPU_AV1_RECON_ALIGN_BYTES      128u        /* align = 7 -> 128 B */
#define XRING_VPU_AV1_DMV_HEAD_BYTES         128u        /* align_up(64, 128) */
#define XRING_VPU_AV1_DMV_BYTES_PER_SB       384u        /* (sb_w+1)*(sb_h+1)*384 */

/* IN_PROBTABLE / OUT_PROBTABLE: 12,256 B (0x2FE0), 138 B NDVC at +0x890, 74 B zero dummies. */
#define XRING_VPU_AV1_PROBTABLE_BYTES        0x2FE0u     /* 12,256 B */
#define XRING_VPU_AV1_NDVC_OFF               0x0890u     /* 2,192 B */
#define XRING_VPU_AV1_NDVC_BYTES             0x008Au     /* 138 B (69 u16 LE) */
#define XRING_VPU_AV1_DUMMY0_OFF             0x0FC4u
#define XRING_VPU_AV1_DUMMY0_BYTES           28u
#define XRING_VPU_AV1_DUMMY1_OFF             0x1936u
#define XRING_VPU_AV1_DUMMY1_BYTES           10u
#define XRING_VPU_AV1_DUMMY2_OFF             0x292Cu
#define XRING_VPU_AV1_DUMMY2_BYTES           4u
#define XRING_VPU_AV1_DUMMY3_OFF             0x2FC0u
#define XRING_VPU_AV1_DUMMY3_BYTES           32u
#define XRING_VPU_AV1_DUMMY_TOTAL_BYTES      74u

/* IN_AV1TILEINFO (swreg[166/167]): 2,048 B = 128 tiles * 16 B/tile. */
#define XRING_VPU_AV1_TILE_INFO_BYTES        0x0800u     /* 2,048 B */
#define XRING_VPU_AV1_TILE_ENTRY_BYTES       16u

/* IN_AV1GLOBAL_MODEL (swreg[82/83]): 224 B = 7 refs * 32 B/ref. */
#ifndef XRING_VPU_AV1_GLOBAL_MODEL_BYTES
#define XRING_VPU_AV1_GLOBAL_MODEL_BYTES     0x00E0u     /* 224 B */
#endif
#define XRING_VPU_AV1_GLOBAL_MODEL_ENTRY_B   32u

/* IN_AV1FILM_GRAIN (swreg[94/95]): 13,056 B (0x3300). */
#ifndef XRING_VPU_AV1_FILM_GRAIN_BYTES
#define XRING_VPU_AV1_FILM_GRAIN_BYTES       0x3300u     /* 13,056 B */
#endif

/* TMP_AV1MULTICORE_SYNC (swreg[174/175] & swreg[176/177]): 4,096 B. */
#define XRING_VPU_AV1_MULTICORE_SYNC_BYTES         0x2000u     /* 8,192 B (matches hardware alloc) */
#define XRING_VPU_AV1_PP0_LANCZOS_MIN_BYTES        1088u       /* 17 * 64 B -> 4 KiB */
#define XRING_VPU_AV1_PP0_SCALE_COLBUF_PER_COL     0x00100000u /* 1 MiB * tile_cols (swreg[403..406]) */
#define XRING_VPU_AV1_PP0_SCALE_OUT_COLBUF_PER_COL 0x00060000u /* 384 KiB * tile_cols (swreg[407..410]) */

/* Verified XRING O1 VC9000D AV1 scalar register constants. */
#define XRING_VPU_AV1_SWREG2_VAL             0x00000400u /* all swap=0, clk_gate=1 */
#define XRING_VPU_AV1_SWREG3_BASE            0x88001144u /* R7: DEC_MODE=17, write_mvs=1, ec_bypass=1, [6]=1 (OS4 DWLPrepareCmds 0x57ea4), [2]=1 */
#define XRING_VPU_AV1_SWREG3_BIT6_EC         0x00000040u /* bit[6]=1 (OS4 default; cleared only via ab_swreg3_bit6_zero) */
#define XRING_VPU_AV1_SWREG3_SKIP_MODE       0x04000000u /* bit[26] skip_mode_present */
#define XRING_VPU_AV1_SWREG3_FILT_DIS        0x00004000u /* bit[14] lf[0]==0 && lf[1]==0 */
#define XRING_VPU_AV1_SWREG3_BIT3_NO_INTRABC 0x00000008u /* bit[3]=1 when allow_intrabc==0, 0 when allow_intrabc==1 */
#define XRING_VPU_AV1_SWREG9_MF_NONE_MASK    0x00003FE0u /* mf3/2/1=(0-1)&7=7 on (!is_intra || allow_intrabc) (OS4 0x93768/0x95568..0x955cc); 0 on (is_intra && !allow_intrabc) */
#define XRING_VPU_AV1_SWREG19_LR_DISABLED    0xFC000000u /* lr_unit_size={3,3,3} -> 0x3F << 26 */
#define XRING_VPU_AV1_SWREG31_SKIP_REF0_MIN  0x04000000u /* skip_ref0 clamped >= 1 */
#define XRING_VPU_AV1_SWREG32_SKIP_REF1_MIN  0x04000000u /* skip_ref1 clamped >= 1 */
#define XRING_VPU_AV1_SWREG47_QM_OFF         0x78000000u /* qmlevel_y=0xf << 27 */
#define XRING_VPU_AV1_SWREG48_QM_OFF         0x78000000u /* qmlevel_u=0xf << 27 */
#define XRING_VPU_AV1_SWREG49_QM_OFF         0x0003C000u /* qmlevel_v=0xf << 14 */
#define XRING_VPU_AV1_SWREG51_SR_OFF         0x0003800Eu /* luma_step=14, chroma_step=14 */
#define XRING_VPU_AV1_SWREG55_VAL            0x00000001u /* apf_disable=0, apf_thr=1 */
#define XRING_VPU_AV1_SWREG58_VAL            0x00006210u /* axi_rd/wr_id=1, bus=128b, burst=16 */
#define XRING_VPU_AV1_SWREG265_VAL           0x04010000u /* axi_rd/wr_ostd=256 */
#define XRING_VPU_AV1_SWREG266_VAL           0x40000000u /* R7: bit[30]=1 unconditional OS4 Av1DecSetInfo 0x8b954 -> Av1AsicInitPicture 0x95f88 */
#define XRING_VPU_AV1_SWREG266_AB_BIT30      0x40000000u /* explicit OS4 bit[30]=1 alias */
#define XRING_VPU_AV1_SWREG266_ZERO          0x00000000u /* opt-in zero A/B probe (--ab-swreg266-bit30-zero) */
#define XRING_VPU_AV1_SWREG275_VAL           0x84FFFFC0u /* timeout override */
#define XRING_VPU_AV1_SWREG297_VAL           0x00402000u /* DEC_MODE=17 (NOT 0x00406000!) */
#define XRING_VPU_AV1_SWREG298_SR_OFF        0x000E000Eu /* invra_y=14, invra_c=14 */
#define XRING_VPU_AV1_SWREG314_VAL           0x00000080u /* align=128 B (1<<7), NOT 0x40! */
#define XRING_VPU_AV1_SWREG317_NORMAL        0x00001812u /* allow_intrabc == 0 */
#define XRING_VPU_AV1_SWREG317_INTRABC       0x00000188u /* allow_intrabc == 1 */
#define XRING_VPU_AV1_SWREG318_VAL           0x85000000u
#define XRING_VPU_AV1_SWREG319_VAL           0x85000000u
#define XRING_VPU_AV1_SWREG353_PP0_EN        0x08000001u /* [31:27]=1 + PPSetRegs [7:0]=1 */
#define XRING_VPU_AV1_SWREG353_PP0_ALT       0x08000000u /* A/B probe without bit[0] */
#define XRING_VPU_AV1_PP0_SWREG384_NV12      0x080C0004u /* fmt=3 (NV12 / cut_8bits) */
#define XRING_VPU_AV1_PP0_SWREG384_P010      0x08040004u /* fmt=1 (P010LE MSB-aligned) */

/* Mock VDEC multi-FD isolation limits. */
#define XRING_VPU_AV1_MOCK_MAX_FDS           16u
#define XRING_VPU_AV1_MOCK_MAX_BUFS          96u
#define XRING_VPU_AV1_MOCK_MAX_SLOTS         8u

enum xring_vpu_av1_out_fmt {
    XRING_VPU_AV1_OUT_AUTO = 0, /* 8-bit Main -> NV12, 10-bit Main -> P010LE */
    XRING_VPU_AV1_OUT_NV12 = 1, /* 8-bit NV12 (native 8-bit or 10-bit cut_8bits) */
    XRING_VPU_AV1_OUT_P010 = 2  /* 10-bit P010LE MSB-aligned (10-bit stream only) */
};

enum xring_vpu_av1_container {
    XRING_VPU_AV1_CONTAINER_RAW = 0,
    XRING_VPU_AV1_CONTAINER_IVF = 1
};

/* Real-silicon A/B calibration switches (zero-initialized defaults are 100% R7 OS4-aligned). */
struct xring_vpu_av1_ab_opts {
    bool ab_zero_single_tile_aux;        /* false=always bind all 6 zeroed filter aux pairs even on tile_cols==1 (VP9 SMMU guard); true=opt-in 0 on tile_cols==1 (--zero-single-tile-aux / --ab-zero-single-tile-aux / --ab-no-single-tile-aux) */
    bool ab_tile_transpose_1x1;          /* explicit OS4 default swreg[10][0]=1 (R7 restored bit[0]=1 on 1x1 & multi-tile; conflicts with ab_low_latency_tile_order / ab_swreg10_bit0_zero) */
    bool ab_swreg10_bit0_zero;           /* opt-in A/B clearing swreg[10][0]=0 (1x1 -> 0x00020400, 2x2 -> 0x00040802) */
    bool ab_swreg11_tilemag0;            /* false=swreg[11][31:30]=3 on 1x1 (OS4 ReadTileInfo 0x9b484); true=opt-in 0 on 1x1 */
    bool ab_low_latency_tile_order;      /* false=tile_transpose=1 (OS4 default, col-major); true=0 (row-major) */
    bool ab_lf_gt32_strict;              /* false=OS4 lf[0]>31 (>=32); true=lf[0]>32 */
    bool ab_swreg353_bit0_zero;          /* false=0x08000001 (PPSetRegs); true=0x08000000 */
    bool ab_allow_film_grain_passthrough;/* false=Fail-Closed -ENOTSUP on apply_grain=1; true=pass */
    bool ab_swreg3_bit6;                 /* explicit OS4 default swreg[3][6]=1 (conflicts with ab_swreg3_bit6_zero) */
    bool ab_swreg3_bit6_zero;            /* opt-in A/B clearing swreg[3][6]=0 (VP9-style) */
    bool ab_swreg266_bit30;              /* explicit OS4 default swreg[266]=0x40000000 (conflicts with ab_swreg266_bit30_zero) */
    bool ab_swreg266_bit30_zero;         /* opt-in A/B clearing swreg[266]=0x00000000 */
};

struct xring_vpu_av1_ivf_header {
    uint16_t version;
    uint16_t header_len;
    char     fourcc[5];
    uint16_t width;
    uint16_t height;
    uint32_t rate;
    uint32_t scale;
    uint32_t num_frames;
};

struct xring_vpu_av1_ivf_frame_span {
    size_t   offset;
    uint32_t size;
    uint64_t pts;
};

struct xring_vpu_av1_obu_span {
    uint8_t obu_type;
    uint8_t has_extension;
    uint8_t has_size_field;
    uint8_t temporal_id;
    uint8_t spatial_id;
    size_t  obu_offset;     /* start of OBU header in buffer */
    size_t  payload_offset; /* start of OBU payload in buffer */
    size_t  payload_size;   /* OBU payload byte length */
    size_t  total_size;     /* header + payload bytes */
};

struct xring_vpu_av1_seq_hdr {
    bool     valid;
    uint8_t  seq_profile;                   /* 0 = Main (only supported) */
    uint8_t  still_picture;
    uint8_t  reduced_still_picture_header;
    uint8_t  timing_info_present;
    uint8_t  decoder_model_info_present;
    uint8_t  buffer_delay_length_minus_1;
    uint8_t  buffer_removal_time_length_minus_1;
    uint8_t  frame_presentation_time_length_minus_1;
    uint8_t  equal_picture_interval;
    uint8_t  frame_width_bits;
    uint8_t  frame_height_bits;
    uint32_t max_frame_width;
    uint32_t max_frame_height;
    uint8_t  frame_id_numbers_present;
    uint8_t  delta_frame_id_length;
    uint8_t  additional_frame_id_length;
    uint8_t  use_128x128_superblock;
    uint8_t  enable_filter_intra;
    uint8_t  enable_intra_edge_filter;
    uint8_t  enable_interintra_compound;
    uint8_t  enable_masked_compound;
    uint8_t  enable_warped_motion;
    uint8_t  enable_dual_filter;
    uint8_t  enable_order_hint;
    uint8_t  enable_jnt_comp;
    uint8_t  enable_ref_frame_mvs;
    uint8_t  seq_force_screen_content_tools; /* 0, 1, or 2 (SELECT) */
    uint8_t  seq_force_integer_mv;           /* 0, 1, or 2 (SELECT) */
    uint8_t  order_hint_bits;                /* 0 when !enable_order_hint, else 1..8 */
    uint8_t  enable_superres;
    uint8_t  enable_cdef;
    uint8_t  enable_restoration;
    uint8_t  bit_depth;                      /* 8 or 10 supported */
    uint8_t  mono_chrome;
    uint8_t  color_primaries;
    uint8_t  transfer_characteristics;
    uint8_t  matrix_coefficients;
    uint8_t  color_range;
    uint8_t  subsampling_x;
    uint8_t  subsampling_y;
    uint8_t  chroma_sample_position;
    uint8_t  separate_uv_delta_q;
    uint8_t  film_grain_params_present;
    uint8_t  op_decoder_model_present[32];
};

struct xring_vpu_av1_quant_params {
    uint8_t base_q_idx;
    int8_t  delta_q_y_dc;
    int8_t  delta_q_u_dc;
    int8_t  delta_q_u_ac;
    int8_t  delta_q_v_dc;
    int8_t  delta_q_v_ac;
    uint8_t using_qmatrix;
    uint8_t qm_y;           /* 0..15; 15 when !using_qmatrix */
    uint8_t qm_u;
    uint8_t qm_v;
    uint8_t delta_q_present;
    uint8_t delta_q_res;
    uint8_t coded_lossless;
    uint8_t all_lossless;
};

struct xring_vpu_av1_seg_params {
    uint8_t enabled;
    uint8_t update_map;
    uint8_t temporal_update;
    uint8_t update_data;
    uint8_t preskip_segid;
    uint8_t last_active_segid;
    uint8_t feature_mask[XRING_VPU_AV1_SEG_COUNT];
    int16_t feature_data[XRING_VPU_AV1_SEG_COUNT][XRING_VPU_AV1_SEG_LVL_MAX];
};

struct xring_vpu_av1_lf_params {
    uint8_t level[4];       /* Y_V, Y_H, U, V (0..63) */
    uint8_t sharpness;      /* 0..7 */
    uint8_t delta_enabled;
    uint8_t delta_update;
    int8_t  ref_deltas[8];  /* -64..63 */
    int8_t  mode_deltas[2]; /* -64..63 */
    uint8_t delta_lf_present;
    uint8_t delta_lf_res;
    uint8_t delta_lf_multi;
};

struct xring_vpu_av1_cdef_params {
    uint8_t damping_minus_3; /* 0..3 */
    uint8_t bits;            /* 0..3 -> 1..8 entries */
    uint8_t y_pri[8];        /* 0..15 */
    uint8_t y_sec[8];        /* raw 2-bit 0..3 for hardware swreg[53] */
    uint8_t uv_pri[8];       /* 0..15 */
    uint8_t uv_sec[8];       /* raw 2-bit 0..3 for hardware swreg[53] */
    uint8_t active_nonzero;  /* 1 if any strength non-zero */
};

struct xring_vpu_av1_lr_params {
    uint8_t type[3];         /* 0=NONE, 1=WIENER, 2=SGRPROJ, 3=SWITCHABLE */
    uint8_t unit_size[3];    /* hw 2-bit log2-5: 0=32,1=64,2=128,3=256 (3,3,3 when off) */
    uint8_t uses_lr;
    uint8_t uses_chroma_lr;
};

struct xring_vpu_av1_gm_entry {
    uint8_t type;            /* 0=IDENTITY..3=AFFINE */
    int32_t params[6];       /* AV1 wmmat[0..5] (16.16 fixed-point) */
    int16_t alpha;           /* setup_shear() 10.6 fixed-point (multiple of 64) */
    int16_t beta;
    int16_t gamma;
    int16_t delta;
    uint8_t invalid;
};

struct xring_vpu_av1_gm_params {
    struct xring_vpu_av1_gm_entry ref[XRING_VPU_AV1_REFS_PER_FRAME]; /* LAST..ALTREF */
};

struct xring_vpu_av1_fgs_params {
    uint8_t  apply_grain;
    uint16_t grain_seed;
    uint8_t  update_grain;
    uint8_t  film_grain_params_ref_idx;
    uint8_t  num_y_points;
    uint8_t  point_y_value[14];
    uint8_t  point_y_scaling[14];
    uint8_t  chroma_scaling_from_luma;
    uint8_t  num_cb_points;
    uint8_t  point_cb_value[10];
    uint8_t  point_cb_scaling[10];
    uint8_t  num_cr_points;
    uint8_t  point_cr_value[10];
    uint8_t  point_cr_scaling[10];
    uint8_t  grain_scaling_minus_8;
    uint8_t  ar_coeff_lag;
    int8_t   ar_coeffs_y[24];
    int8_t   ar_coeffs_cb[25];
    int8_t   ar_coeffs_cr[25];
    uint8_t  ar_coeff_shift_minus_6;
    uint8_t  grain_scale_shift;
    uint8_t  cb_mult;
    uint8_t  cb_luma_mult;
    uint16_t cb_offset;
    uint8_t  cr_mult;
    uint8_t  cr_luma_mult;
    uint16_t cr_offset;
    uint8_t  overlap_flag;
    uint8_t  clip_to_restricted_range;
};

struct xring_vpu_av1_tile_entry {
    uint8_t  col;
    uint8_t  row;
    uint8_t  width_sb;      /* superblocks wide (+0x00) */
    uint8_t  height_sb;     /* superblocks high (+0x04) */
    uint32_t start_off;     /* payload start relative to tile_group_base (+0x08) */
    uint32_t end_off;       /* payload end relative to tile_group_base (+0x0C) */
    uint32_t payload_size;
};

struct xring_vpu_av1_ref_slot_state {
    uint8_t  valid;
    uint8_t  frame_type;
    uint8_t  bit_depth;
    uint8_t  order_hint;
    uint32_t frame_id;
    uint32_t width;         /* UpscaledWidth */
    uint32_t height;        /* FrameHeight */
    uint32_t render_width;
    uint32_t render_height;
    uint8_t  saved_ref_order_hints[XRING_VPU_AV1_REFS_PER_FRAME];
    int8_t   lf_ref_deltas[8];
    int8_t   lf_mode_deltas[2];
    struct xring_vpu_av1_seg_params seg;
    struct xring_vpu_av1_gm_params  gm;
    struct xring_vpu_av1_fgs_params fgs;
    uint8_t  cdfs[XRING_VPU_AV1_PROBTABLE_BYTES];
    uint8_t  cdfs_ndvc[XRING_VPU_AV1_NDVC_BYTES];
};

struct xring_vpu_av1_parser_state {
    struct xring_vpu_av1_seq_hdr        seq;
    struct xring_vpu_av1_ref_slot_state slots[XRING_VPU_AV1_DPB_SLOTS];
    uint8_t  has_prev_frame;
    uint32_t prev_width;
    uint32_t prev_height;
};

struct xring_vpu_av1_frame {
    uint8_t  seq_profile;
    uint8_t  bit_depth;
    uint8_t  use_128x128_superblock;
    uint8_t  show_existing_frame;
    uint8_t  frame_to_show_map_idx;
    uint8_t  frame_type;                /* 0=KEY, 1=INTER, 2=INTRA_ONLY, 3=SWITCH */
    uint8_t  frame_is_intra;            /* KEY or INTRA_ONLY */
    uint8_t  show_frame;
    uint8_t  showable_frame;
    uint8_t  error_resilient_mode;
    uint8_t  disable_cdf_update;
    uint8_t  disable_frame_end_update_cdf;
    uint8_t  allow_screen_content_tools;
    uint8_t  force_integer_mv;
    uint8_t  allow_intrabc;
    uint8_t  allow_high_precision_mv;
    uint8_t  is_motion_mode_switchable;
    uint8_t  use_ref_frame_mvs;
    uint8_t  allow_warped_motion;
    uint8_t  reduced_tx_set;
    uint8_t  reference_select;          /* swreg[11][5:4]: 2 if 1 else 0 */
    uint8_t  skip_mode_present;         /* swreg[3][26] */
    uint8_t  skip_mode_frame[2];        /* 1..7 when skip_mode_present, clamped >=1 in hw */
    uint8_t  interpolation_filter;      /* 0..4 */
    uint8_t  hw_tx_mode;                /* 0=ONLY_4X4, 3=LARGEST, 4=SELECT */
    uint8_t  order_hint;
    uint8_t  order_hint_bits;
    uint8_t  enable_order_hint;
    uint8_t  enable_filter_intra;
    uint8_t  enable_intra_edge_filter;
    uint8_t  enable_interintra_compound;
    uint8_t  enable_masked_compound;
    uint8_t  enable_dual_filter;
    uint8_t  enable_jnt_comp;
    uint8_t  enable_cdef_seq;
    uint8_t  enable_restoration_seq;
    uint8_t  mono_chrome;
    uint8_t  primary_ref_frame;         /* 0..6 or 7 (PRIMARY_REF_NONE) */
    uint8_t  refresh_frame_flags;       /* 8-bit DPB refresh mask */
    uint32_t current_frame_id;
    uint8_t  ref_frame_idx[XRING_VPU_AV1_REFS_PER_FRAME];       /* 0..7 DPB slot */
    uint8_t  ref_order_hint[XRING_VPU_AV1_DPB_SLOTS];
    uint8_t  ref_frame_sign_bias[XRING_VPU_AV1_REFS_PER_FRAME]; /* 0 or 1 */
    uint8_t  prev_dim_mismatch;         /* triggers swreg[5][2] and clears prev_seg */
    uint32_t frame_width;               /* coded width before superres */
    uint32_t upscaled_width;            /* display width after superres */
    uint32_t frame_height;
    uint32_t render_width;
    uint32_t render_height;
    uint32_t coded_width;               /* align_up(upscaled_width, 8) */
    uint32_t coded_height;              /* align_up(frame_height, 8) */
    uint32_t sb_cols;                   /* in 64x64 or 128x128 SBs */
    uint32_t sb_rows;
    uint32_t sb64_cols;                 /* ceil(upscaled_width / 64) for aux sizing */
    uint32_t sb64_rows;                 /* ceil(frame_height / 64) for aux sizing */
    uint8_t  use_superres;
    uint8_t  superres_denom;            /* 8 (off) or 9..16 */
    uint32_t superres_luma_step;
    uint32_t superres_chroma_step;
    uint32_t superres_luma_step_invra;
    uint32_t superres_chroma_step_invra;
    uint32_t superres_init_luma_subpel_x;
    uint32_t superres_init_chroma_subpel_x;
    uint8_t  tile_cols_log2;
    uint8_t  tile_rows_log2;
    uint32_t tile_cols;                 /* 1..64 */
    uint32_t tile_rows;                 /* 1..64 */
    uint32_t num_tiles;                 /* tile_cols * tile_rows <= 128 */
    uint16_t context_update_tile_id;    /* bitstream raster tile id */
    uint8_t  dec_tile_size_mag;         /* 3 if 1x1, else tile_size_bytes_minus_1 */
    uint8_t  tile_size_bytes;           /* 1..4 */
    uint8_t  tile_col_starts_sb[XRING_VPU_AV1_MAX_TILE_COLS + 1];
    uint8_t  tile_row_starts_sb[XRING_VPU_AV1_MAX_TILE_ROWS + 1];
    struct xring_vpu_av1_tile_entry tiles[XRING_VPU_AV1_MAX_TILES];
    size_t   tu_offset;                 /* byte offset of frame start in packet */
    size_t   tile_group_base_off;       /* byte offset of tile_group[0] data in packet */
    size_t   tile_group_end_off;        /* exclusive end of last tile_group in packet */
    uint8_t  q_ctx;                     /* 0..3 from base_q_idx */
    struct xring_vpu_av1_quant_params quant;
    struct xring_vpu_av1_seg_params   seg;
    struct xring_vpu_av1_lf_params    lf;
    struct xring_vpu_av1_cdef_params  cdef;
    struct xring_vpu_av1_lr_params    lr;
    struct xring_vpu_av1_gm_params    gm;
    struct xring_vpu_av1_fgs_params   fgs;
    /* Prepared 12,256 B IN_PROBTABLE (already includes NDVC overlay on intra frames). */
    uint8_t  prob_tbl[XRING_VPU_AV1_PROBTABLE_BYTES];
    uint8_t  ndvc_tbl[XRING_VPU_AV1_NDVC_BYTES];
    /* Temporal MFMV selection derived from parser state DPB slots. */
    uint8_t  mf_count;                  /* 0..3 */
    uint8_t  mf_types[3];               /* AV1 ref type 1..7 */
    uint8_t  mf_valid[3];               /* swreg[11][3:1] */
    int16_t  mf_offsets[3][XRING_VPU_AV1_REFS_PER_FRAME];
    int16_t  cur_offsets[XRING_VPU_AV1_REFS_PER_FRAME];
    int16_t  cur_roffsets[XRING_VPU_AV1_REFS_PER_FRAME];
    uint8_t  unique_ref_count;          /* swreg[4][4:0]: 0 intra, 1 intrabc, 1..7 inter */
    /* OS4 Av1AsicInitPicture 0x95e50..0x95e70 rid=326/353/354 (swreg[12][18:16] & swreg[13][8:3]):
     * VP9-inherited compound ref fields; zero-initialized on AV1 in OS4 libvpudec.so. */
    uint8_t  comp_fixed_ref;            /* swreg[12][18:16] (0..7, default 0) */
    uint8_t  comp_var_ref[2];           /* [0]->swreg[13][5:3], [1]->swreg[13][8:6] (0..7, default 0) */
};

struct xring_vpu_av1_buf_layout {
    enum xring_vpu_av1_out_fmt out_fmt;
    bool     cut_8bits;
    uint32_t display_width;             /* upscaled_width */
    uint32_t display_height;            /* frame_height */
    uint32_t coded_width;               /* align_up(upscaled_width, 8) */
    uint32_t coded_height;              /* align_up(frame_height, 8) */
    uint32_t sb64_cols;
    uint32_t sb64_rows;
    uint32_t recon_stride_bytes;        /* 4x4 tiled 128B aligned packed 8/10-bit stride */
    size_t   recon_y_bytes;
    size_t   recon_c_bytes;
    size_t   recon_y_alloc_bytes;
    size_t   recon_c_alloc_bytes;
    size_t   dmv_head_bytes;            /* 128 B */
    size_t   dmv_body_bytes;            /* align_up((sb64_cols+1)*(sb64_rows+1)*384, 128) */
    size_t   dmv_alloc_bytes;           /* 4 KiB page aligned */
    size_t   prob_in_bytes;             /* 12,256 B */
    size_t   prob_in_alloc_bytes;       /* 16,384 B */
    size_t   prob_out_bytes;            /* 12,256 B */
    size_t   prob_out_alloc_bytes;      /* 16,384 B */
    size_t   tile_info_bytes;           /* 2,048 B */
    size_t   tile_info_alloc_bytes;     /* 4,096 B */
    size_t   global_model_bytes;        /* 224 B */
    size_t   global_model_alloc_bytes;  /* 4,096 B */
    size_t   film_grain_bytes;          /* 13,056 B */
    size_t   film_grain_alloc_bytes;    /* 16,384 B */
    size_t   multicore_sync_bytes;      /* 4,096 B */
    /* TMP_FILTER_CONTROL (swreg[182/183]) and TMP_AV1FILTER 5-subregion pool. */
    size_t   filter_ctrl_bytes;
    size_t   filter_ctrl_alloc_bytes;
    size_t   filter_vf_off;             /* swreg[178/179] = 0 */
    size_t   filter_cdef_off;           /* swreg[84/85] */
    size_t   filter_sr_off;             /* swreg[88/89] */
    size_t   filter_lr_off;             /* swreg[90/91] */
    size_t   filter_rfc_off;            /* swreg[271/272] */
    size_t   filter_pool_bytes;
    size_t   filter_pool_alloc_bytes;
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
    size_t   pp0_packed_bytes;
};

struct xring_vpu_av1_ref_hw {
    bool     valid;
    uint32_t width;                     /* UpscaledWidth */
    uint32_t height;                    /* FrameHeight */
    uint8_t  bit_depth;
    uint64_t y_iova;
    size_t   y_bytes;
    uint64_t c_iova;
    size_t   c_bytes;
    uint64_t dmv_base_iova;             /* DMA-BUF base; hw reg gets base + dmv_head_bytes */
    size_t   dmv_bytes;
};

struct xring_vpu_av1_hw_bufs {
    enum xring_vpu_av1_out_fmt   out_fmt;
    struct xring_vpu_av1_ab_opts ab;
    uint64_t stream_buf_iova;
    size_t   stream_buf_size;
    size_t   stream_data_len;           /* valid bytes in stream_buf from base */
    uint64_t recon_y_iova;
    size_t   recon_y_bytes;
    uint64_t recon_c_iova;
    size_t   recon_c_bytes;
    uint64_t dmv_base_iova;             /* hw swreg[132/133] gets base + 128 */
    size_t   dmv_bytes;
    uint64_t prob_in_iova;              /* swreg[172/173] */
    size_t   prob_in_bytes;
    uint64_t prob_out_iova;             /* swreg[170/171] */
    size_t   prob_out_bytes;
    uint64_t tile_info_iova;            /* swreg[166/167] */
    size_t   tile_info_bytes;
    uint64_t global_model_iova;         /* swreg[82/83] */
    size_t   global_model_bytes;
    uint64_t film_grain_iova;           /* swreg[94/95] (0 when apply_grain == 0) */
    size_t   film_grain_bytes;
    uint64_t multicore_sync_iova;       /* swreg[174/175] & swreg[176/177] */
    size_t   multicore_sync_bytes;
    uint64_t filter_ctrl_iova;          /* swreg[182/183] */
    size_t   filter_ctrl_bytes;
    uint64_t filter_pool_iova;          /* 178/179, 84/85, 88/89, 90/91, 271/272 */
    size_t   filter_pool_bytes;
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
    struct xring_vpu_av1_ref_hw refs[XRING_VPU_AV1_REFS_PER_FRAME];
    uint64_t prev_seg_dmv_base_iova;    /* swreg[80/81] gets base + 128 when active */
    size_t   prev_seg_dmv_bytes;
};

struct xring_vpu_av1_reg_image {
    uint32_t swreg[XRING_VPU_AV1_SWREG_COUNT];
    uint32_t recon_stride_bytes;
    uint32_t pp0_ystride;
    uint32_t pp0_cstride;
    uint32_t out_width;
    uint32_t out_height;
    enum xring_vpu_av1_out_fmt out_fmt;
    bool     cut_8bits;
    uint64_t aligned_stream_iova;
    uint32_t stream_start_bit;
    uint32_t stream_eff_len;
    uint32_t stream_rem_buf;
    uint16_t hw_context_update_tile_id;
};

struct xring_vpu_av1_mock_buf {
    bool     in_use;
    int      fd;
    uint64_t iova;
    uint8_t *va;
    size_t   size;
    uint32_t flags;
    uint32_t sync_start_cnt;
    uint32_t sync_end_cnt;
};

struct xring_vpu_av1_hwstate_probe {
    bool     requested;
    bool     valid;
    bool     degraded;
    uint32_t readable_mask;
    uint32_t axife[XRING_VPU_AV1_HWSTATE_AXIFE_WORDS];
    uint32_t swreg_0_15[XRING_VPU_AV1_HWSTATE_SW0_15_WORDS];
    uint32_t swreg_50_57[XRING_VPU_AV1_HWSTATE_SW50_57_WORDS];
    uint32_t swreg_166_183[XRING_VPU_AV1_HWSTATE_SW166_183_WORDS];
    uint32_t swreg_309;
};

struct xring_vpu_av1_mock_vdec {
    pthread_mutex_t lock;
    bool     initialized;
    uint32_t hw_id;          /* default 0x90011033 */
    uint32_t hw_build_id;    /* default 0x00001FDE */
    uint32_t vcmd_hw_ver;    /* default 0x43421500 */
    uint16_t axife_off;      /* default 0x0400 */
    uint16_t main_off;       /* default 0x0800 */
    uint64_t next_iova;
    int      next_buf_fd;
    bool     fd_open[XRING_VPU_AV1_MOCK_MAX_FDS];
    int      slot_owner_fd[XRING_VPU_AV1_MOCK_MAX_SLOTS];
    bool     slot_reserved[XRING_VPU_AV1_MOCK_MAX_SLOTS];
    uint32_t slot_cmdbuf[XRING_VPU_AV1_MOCK_MAX_SLOTS][XRING_VPU_AV1_VCMD_PROBE_WORDS];
    size_t   slot_cmdbuf_words[XRING_VPU_AV1_MOCK_MAX_SLOTS];
    uint32_t slot_status[XRING_VPU_AV1_MOCK_MAX_SLOTS][XRING_VPU_AV1_STATUS_PROBE_WORDS];
    uint32_t last_swreg[XRING_VPU_AV1_SWREG_COUNT];
    uint32_t last_axife[XRING_VPU_AV1_HWSTATE_AXIFE_WORDS];
    uint32_t mock_synth_cfg[XRING_VPU_AV1_HWSTATE_SW50_57_WORDS];
    uint32_t last_probe_rreg_mask;
    uint32_t last_tile_info_head[4];
    uint32_t submit_count;
    uint32_t reserve_count;
    uint32_t release_count;
    uint32_t alloc_count;
    uint32_t free_count;
    uint32_t sync_count;
    /* Fault injection & calibration knobs. */
    int      inject_wait_errno;
    uint32_t inject_exe_status;
    uint32_t inject_swreg1;
    uint32_t inject_alloc_fail_at;
    uint32_t inject_sync_fail_at;
    bool     inject_cdf_writeback_delta;
    bool     inject_small_status_slot;
    bool     allow_ab_swreg353_bit0_zero;
    bool     allow_ab_swreg3_bit6;
    bool     allow_ab_swreg3_bit6_zero;
    bool     allow_ab_swreg266_bit30;
    bool     allow_ab_swreg266_bit30_zero;
    bool     allow_ab_zero_single_tile_aux;
    bool     allow_ab_tile_transpose_1x1;
    bool     allow_ab_swreg10_bit0_zero;
    bool     allow_ab_low_latency_tile_order;
    bool     allow_ab_swreg11_tilemag0;
    /* Last audit outcome. */
    bool     last_audit_passed;
    int      last_audit_errno;
    uint32_t last_verified_regs;
    char     last_audit_msg[160];
    struct xring_vpu_av1_mock_buf bufs[XRING_VPU_AV1_MOCK_MAX_BUFS];
};

struct xring_vpu_av1_decode_opts {
    const char                        *vdec_dev_path;
    const char                        *memmap_dev_path;
    const char                        *dma_heap_path;
    enum xring_vpu_av1_out_fmt         out_fmt;
    uint32_t                           pp0_stride_align; /* 0 -> 16; pow2 in 16..2048 */
    uint32_t                           max_frames;       /* 0 -> default (256 for stream) */
    uint16_t                           priority;
    uint64_t                           frequency_hz;
    uint64_t                           owner_tag;
    bool                               mock_mode;
    bool                               strict_single_frame;
    bool                               probe_hwstate;    /* R7: read-only post-STALL Probe-AV1-HwState */
    struct xring_vpu_av1_ab_opts       ab;
    const struct xring_vpu_dev_ops    *dev_ops;
    xring_vpu_read_status_fn           read_status_fn;
    void                              *status_ctx;
    const struct xring_vpu_dmabuf_ops *dmabuf_ops;
};

struct xring_vpu_av1_frame_summary {
    uint32_t frame_index;
    uint8_t  seq_profile;
    uint8_t  bit_depth;
    uint8_t  frame_type;
    uint8_t  show_existing_frame;
    uint8_t  show_frame;
    uint8_t  allow_intrabc;
    uint8_t  q_ctx;
    uint8_t  base_q_idx;
    uint8_t  lf_level0;
    uint8_t  cdef_active;
    uint8_t  lr_uses_lr;
    uint8_t  seg_enabled;
    uint8_t  use_superres;
    uint8_t  apply_grain;
    uint8_t  refresh_frame_flags;
    uint8_t  primary_ref_frame;
    uint8_t  order_hint;
    uint32_t width;
    uint32_t height;
    uint32_t tile_cols;
    uint32_t tile_rows;
    uint32_t swreg3;
    uint32_t swreg5;
    uint32_t swreg8;
    uint32_t swreg10;
    uint32_t swreg19;
    uint32_t swreg297;
    uint32_t swreg314;
    uint32_t swreg317;
    uint32_t swreg353;
    uint32_t swreg384;
    uint32_t tile0_words[4];
    uint32_t mock_verified_regs;
};

struct xring_vpu_av1_decode_result {
    enum xring_vpu_av1_container     container;
    struct xring_vpu_av1_ivf_header  ivf;
    struct xring_vpu_av1_seq_hdr     seq;
    struct xring_vpu_av1_frame       last_frame;
    struct xring_vpu_av1_buf_layout  layout;
    struct xring_vpu_health_report   health;
    uint16_t                         cmdbuf_id;
    uint32_t                         vcmd_word_count;
    uint32_t                         exe_status;
    uint32_t                         status_words[XRING_VPU_VDEC_STATUS_WORDS];
    uint32_t                         last_swreg[XRING_VPU_AV1_SWREG_COUNT];
    bool                             has_last_swreg;
    uint32_t                         tile_info_head[4];
    enum xring_vpu_av1_out_fmt       out_fmt;
    bool                             cut_8bits;
    uint32_t                         out_width;
    uint32_t                         out_height;
    uint32_t                         out_ystride;
    uint32_t                         out_cstride;
    size_t                           frame_out_bytes;
    size_t                           out_bytes;
    uint32_t                         packets_read;
    uint32_t                         frames_decoded;
    uint32_t                         frames_output;
    uint32_t                         keyframes;
    uint32_t                         intra_only_frames;
    uint32_t                         inter_frames;
    uint32_t                         switch_frames;
    uint32_t                         show_existing_frames;
    uint32_t                         cdf_updates_committed;
    uint32_t                         dmabufs_allocated;
    uint32_t                         dmabufs_freed;
    uint32_t                         frames_recorded;
    struct xring_vpu_av1_frame_summary frames[XRING_VPU_AV1_RESULT_MAX_FRAMES];
    size_t                           p010_low6_nonzero;
    bool                             dec_rdy_int;
    bool                             mock_used;
    bool                             mock_audit_passed;
    uint32_t                         mock_verified_regs;
    char                             mock_audit_msg[160];
    struct xring_vpu_av1_hwstate_probe hwstate_probe;
};

struct xring_vpu_av1_inspect_entry {
    uint32_t packet_index;
    uint32_t tu_frame_index;
    uint8_t  seq_profile;
    uint8_t  bit_depth;
    uint8_t  frame_type;
    uint8_t  show_existing_frame;
    uint8_t  show_frame;
    uint8_t  allow_intrabc;
    uint8_t  q_ctx;
    uint8_t  base_q_idx;
    uint8_t  lf_level0;
    uint8_t  cdef_active;
    uint8_t  lr_uses_lr;
    uint8_t  seg_enabled;
    uint8_t  use_superres;
    uint8_t  apply_grain;
    uint8_t  order_hint;
    uint8_t  refresh_frame_flags;
    uint32_t width;
    uint32_t height;
    uint32_t tile_cols;
    uint32_t tile_rows;
    int      frame_errno;
};

struct xring_vpu_av1_stream_inspect {
    enum xring_vpu_av1_container    container;
    struct xring_vpu_av1_ivf_header ivf;
    struct xring_vpu_av1_seq_hdr    seq;
    uint32_t packet_count;
    uint32_t obu_count;
    uint32_t frame_count;
    uint32_t shown_frame_count;
    uint32_t keyframe_count;
    uint32_t intra_only_count;
    uint32_t inter_frame_count;
    uint32_t switch_frame_count;
    uint32_t show_existing_count;
    uint32_t max_tile_cols;
    uint32_t max_tile_rows;
    bool     has_film_grain;
    bool     has_resolution_change;
    bool     single_frame_supported;
    bool     stream_supported;
    int      reject_errno;
    uint32_t recorded;
    struct xring_vpu_av1_inspect_entry entries[XRING_VPU_AV1_INSPECT_MAX_FRAMES];
};

/* Initialize persistent AV1 parser state (clears sequence header and 8 DPB slots). */
XRING_VPU_API void xring_vpu_av1_parser_state_init(struct xring_vpu_av1_parser_state *st);

/* Map AV1 base_q_idx (0..255) to VC9000D/AV1 coeff CDF q_ctx bucket (0..3). */
XRING_VPU_API uint8_t xring_vpu_av1_get_q_ctx(uint8_t base_q_idx);

/* Fill 12,256 B (0x2FE0) IN_PROBTABLE for base_q_idx (zeros all 4 dummy holes = 74 B). */
XRING_VPU_API int xring_vpu_av1_fill_default_cdfs(uint8_t base_q_idx,
                                                  uint8_t *dst,
                                                  size_t dst_len);

/* Fill 138 B (0x8A) default NDVC (intrabc/dv MV CDF overlay at IN_PROBTABLE+0x890). */
XRING_VPU_API int xring_vpu_av1_fill_default_ndvc(uint8_t *dst, size_t dst_len);

/* Decode AV1 Section 4.10.5 unsigned LEB128 (max 8 bytes, value <= UINT32_MAX). */
XRING_VPU_API int xring_vpu_av1_read_leb128(const uint8_t *buf,
                                            size_t len,
                                            size_t *out_consumed,
                                            uint32_t *out_value);

/* Parse 32-byte IVF header (requires "DKIF", version 0, header_len >= 32, "AV01"). */
XRING_VPU_API int xring_vpu_av1_parse_ivf_header(const uint8_t *buf,
                                                 size_t len,
                                                 struct xring_vpu_av1_ivf_header *out);

/* Read next 12-byte IVF frame header + bounds-checked span (1=frame, 0=EOF, <0=err). */
XRING_VPU_API int xring_vpu_av1_next_ivf_frame(const uint8_t *buf,
                                               size_t len,
                                               size_t *cursor,
                                               struct xring_vpu_av1_ivf_frame_span *out);

/* Parse next OBU header + size from buffer (1=OBU, 0=EOF, <0=err). */
XRING_VPU_API int xring_vpu_av1_next_obu(const uint8_t *buf,
                                         size_t len,
                                         size_t *cursor,
                                         struct xring_vpu_av1_obu_span *out);

/* Parse OBU_SEQUENCE_HEADER payload (AV1 Spec Section 5.5.1 + 5.5.2). */
XRING_VPU_API int xring_vpu_av1_parse_seq_header(const uint8_t *payload,
                                                 size_t payload_len,
                                                 struct xring_vpu_av1_seq_hdr *out);

/* Parse one AV1 temporal unit / packet into 1..8 frame descriptors (handles multi-OBU frames). */
XRING_VPU_API int xring_vpu_av1_parse_temporal_unit(const uint8_t *tu,
                                                    size_t tu_len,
                                                    struct xring_vpu_av1_parser_state *st,
                                                    struct xring_vpu_av1_frame *out_frames,
                                                    size_t max_frames,
                                                    size_t *out_count);

/* Commit DPB slot metadata and optional OUT_PROBTABLE CDF writeback (skips NDVC on intra). */
XRING_VPU_API int xring_vpu_av1_state_commit(struct xring_vpu_av1_parser_state *st,
                                             const struct xring_vpu_av1_frame *frame,
                                             const uint8_t *out_prob_tbl,
                                             size_t out_prob_len);

/* Inspect an IVF or raw OBU AV1 stream and report all frames and Fail-Closed status. */
XRING_VPU_API int xring_vpu_av1_inspect_stream(const uint8_t *data,
                                               size_t len,
                                               struct xring_vpu_av1_stream_inspect *out);

/* Resolve effective PP0 output format (NV12 or P010); rejects 8-bit -> P010 with -ENOTSUP. */
XRING_VPU_API int xring_vpu_av1_resolve_out_fmt(uint8_t bit_depth,
                                                enum xring_vpu_av1_out_fmt req_fmt,
                                                enum xring_vpu_av1_out_fmt *out_fmt,
                                                bool *out_cut_8bits);

/* Calculate aligned DMA-BUF sizes, 4x4 tiled packed 8/10-bit recon stride, and PP0 strides. */
XRING_VPU_API int xring_vpu_av1_calc_buf_layout(const struct xring_vpu_av1_frame *frame,
                                                enum xring_vpu_av1_out_fmt req_fmt,
                                                uint32_t pp0_stride_align,
                                                struct xring_vpu_av1_buf_layout *out);

/* Fill 2,048 B (0x0800) IN_AV1TILEINFO (fixed 16 B/tile, col-major if tile_transpose!=0). */
XRING_VPU_API int xring_vpu_av1_fill_tile_info(const struct xring_vpu_av1_frame *frame,
                                               bool tile_transpose,
                                               size_t rem_strm_bytes,
                                               uint8_t *dst,
                                               size_t dst_len);

/* Fill 224 B (0x00E0) IN_AV1GLOBAL_MODEL (7 x 32 B: params[0,1,3,2,4,5], alpha..delta). */
XRING_VPU_API int xring_vpu_av1_fill_global_model(const struct xring_vpu_av1_frame *frame,
                                                  uint8_t *dst,
                                                  size_t dst_len);

/* Build full 768-register XRING O1 VC9000D (hw_id=0x90011033, DEC_MODE=17) register bank. */
XRING_VPU_API int xring_vpu_av1_build_frame_regs(const struct xring_vpu_av1_frame *frame,
                                                 const struct xring_vpu_av1_hw_bufs *bufs,
                                                 struct xring_vpu_av1_reg_image *out_regs);

/* Serialize VC9000D AV1 register bank into an 820-word VCMD v1.5.0 command buffer. */
XRING_VPU_API int xring_vpu_av1_build_vcmd(const struct xring_vpu_av1_reg_image *regs,
                                           uint16_t axife_off,
                                           uint16_t main_off,
                                           uint64_t status_slot_iova,
                                           uint32_t *out_words,
                                           size_t max_words,
                                           size_t *out_word_count);

/* Extended VCMD builder supporting optional read-only post-STALL Probe-AV1-HwState RREGs (840 words). */
XRING_VPU_API int xring_vpu_av1_build_vcmd_ex(const struct xring_vpu_av1_reg_image *regs,
                                              uint16_t axife_off,
                                              uint16_t main_off,
                                              uint64_t status_slot_iova,
                                              bool probe_hwstate,
                                              uint32_t *out_words,
                                              size_t max_words,
                                              size_t *out_word_count);

/* Thread-safe 16-slot multi-FD isolated Mock VDEC + DMA-BUF backend lifecycle. */
XRING_VPU_API int  xring_vpu_av1_mock_vdec_init(struct xring_vpu_av1_mock_vdec *m);
XRING_VPU_API void xring_vpu_av1_mock_vdec_destroy(struct xring_vpu_av1_mock_vdec *m);
XRING_VPU_API void xring_vpu_av1_mock_vdec_get_ops(struct xring_vpu_av1_mock_vdec *m,
                                                   struct xring_vpu_dev_ops *out_dev_ops,
                                                   xring_vpu_read_status_fn *out_status_fn,
                                                   void **out_status_ctx,
                                                   struct xring_vpu_dmabuf_ops *out_dmabuf_ops);

/* End-to-end single-frame AV1 Main 8/10-bit keyframe (or intra-only) decode (IVF or raw OBU). */
XRING_VPU_API int xring_vpu_av1_decode_frame(const uint8_t *data,
                                             size_t data_len,
                                             const struct xring_vpu_av1_decode_opts *opts,
                                             uint8_t **out_pixels,
                                             size_t *out_bytes,
                                             struct xring_vpu_av1_decode_result *out_res);

/* End-to-end multi-frame AV1 Main 8/10-bit stream decode with 8-slot DPB & CDF persistence. */
XRING_VPU_API int xring_vpu_av1_decode_stream(const uint8_t *data,
                                              size_t data_len,
                                              const struct xring_vpu_av1_decode_opts *opts,
                                              uint8_t **out_pixels,
                                              size_t *out_bytes,
                                              struct xring_vpu_av1_decode_result *out_res);

/* Synthesize a minimal spec-valid AV1 Main 8-bit or 10-bit keyframe (raw OBU or IVF). */
XRING_VPU_API int xring_vpu_av1_synth_test_keyframe(uint32_t width,
                                                    uint32_t height,
                                                    bool high_bitdepth_10bit,
                                                    bool wrap_ivf,
                                                    uint8_t *out_buf,
                                                    size_t out_cap,
                                                    size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* XRING_VPU_AV1_DECODE_H */
