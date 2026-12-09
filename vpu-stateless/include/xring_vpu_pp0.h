/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_pp0.h - Dual-layer XRING O1 VC9000D PP0 encoder:
 *   Layer A: Verified user-space PpUnitConfig struct offsets from OS4.0.5.0
 *            disassembly & R3.7 stride fix (PPU0_YSTRIDE=0x034, CSTRIDE=0x038,
 *            STRIDE_USER=0x03c, OUT_P010=0x0f8, CUT_8BITS=0x114).
 *   Layer B: 32-register hardware vc9000d_pp0 swreg bank (swreg 354..417),
 *            distinct from legacy G2 / VPU981 (+64 shifted) post-processors.
 */
#ifndef XRING_VPU_PP0_H
#define XRING_VPU_PP0_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "xring_vpu_vcmd.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Output geometry & alignment limits (XRING O1 VC9000D real silicon). */
#define XRING_VPU_PP0_MIN_WIDTH           16u
#define XRING_VPU_PP0_MIN_HEIGHT          16u
#define XRING_VPU_PP0_MAX_WIDTH           8192u
#define XRING_VPU_PP0_MAX_HEIGHT          8192u
#define XRING_VPU_PP0_4K_WIDTH            3840u
#define XRING_VPU_PP0_4K_HEIGHT           2160u
#define XRING_VPU_PP0_8K_WIDTH            7680u
#define XRING_VPU_PP0_8K_HEIGHT           4320u
#define XRING_VPU_PP0_STRIDE_ALIGN_OHOS   128u  /* OHOS BufferVDI YUV_SP_ALIGNMENT */
#define XRING_VPU_PP0_STRIDE_ALIGN_HW_MIN 16u   /* VC9000D minimum AXI stride quantum */
#define XRING_VPU_PP0_HEIGHT_ALIGN_MACRO  16u
#define XRING_VPU_PP0_IOVA_ALIGN          16u
#define XRING_VPU_PP0_AFBC_BODY_ALIGN     4096u /* XRING O1 4K-aligned AFBC body */
#define XRING_VPU_PP0_AFBC_BLOCK_W        16u
#define XRING_VPU_PP0_AFBC_BLOCK_H        16u
#define XRING_VPU_PP0_AFBC_HDR_BYTES_BLK  16u

/* Layer A: Verified XRING O1 PpUnitConfig byte offsets (R3.7). */
#define XRING_VPU_PPU0_USER_CFG_SIZE      0x140u /* 320 B independent slice */
#define XRING_VPU_PPU0_OFF_ENABLED        0x000u
#define XRING_VPU_PPU0_OFF_TILED_E        0x004u
#define XRING_VPU_PPU0_OFF_YSTRIDE        0x034u
#define XRING_VPU_PPU0_OFF_CSTRIDE        0x038u
#define XRING_VPU_PPU0_OFF_STRIDE_USER    0x03Cu
#define XRING_VPU_PPU0_OFF_OUT_AFBC       0x040u
#define XRING_VPU_PPU0_OFF_SCALE_W        0x0C8u /* Legacy erroneous YSTRIDE slot */
#define XRING_VPU_PPU0_OFF_SCALE_H        0x0CCu /* Legacy erroneous CSTRIDE slot */
#define XRING_VPU_PPU0_OFF_OUT_P010       0x0F8u
#define XRING_VPU_PPU0_OFF_OUT_I010       0x100u /* Legacy erroneous CUT_8BITS slot */
#define XRING_VPU_PPU0_OFF_CUT_8BITS      0x114u

/* Layer B: Exact 32-register vc9000d_pp0 hardware swreg count. */
#define XRING_VPU_PP0_REG_COUNT           32u

/* Verified key hardware swreg indices inside vc9000d_pp0. */
#define XRING_VPU_PP0_SWREG_GLOBAL_CTRL   354u
#define XRING_VPU_PP0_SWREG_AUX_MSB       362u
#define XRING_VPU_PP0_SWREG_AUX_LSB       363u
#define XRING_VPU_PP0_SWREG_IN_WIN        368u
#define XRING_VPU_PP0_SWREG_CROP_DIM      369u
#define XRING_VPU_PP0_SWREG_SCALE_DIM     370u
#define XRING_VPU_PP0_SWREG_SCALE_STEP    371u
#define XRING_VPU_PP0_SWREG_CH_CTRL       384u
#define XRING_VPU_PP0_SWREG_Y_MSB         385u
#define XRING_VPU_PP0_SWREG_Y_LSB         386u
#define XRING_VPU_PP0_SWREG_C_MSB         387u
#define XRING_VPU_PP0_SWREG_C_LSB         388u
#define XRING_VPU_PP0_SWREG_AUX2_MSB      389u
#define XRING_VPU_PP0_SWREG_AUX2_LSB      390u
#define XRING_VPU_PP0_SWREG_AFBC_CTRL     391u
#define XRING_VPU_PP0_SWREG_OUT_DIM       392u
#define XRING_VPU_PP0_SWREG_STRIDE        393u
#define XRING_VPU_PP0_SWREG_FMT_ATTR      394u
#define XRING_VPU_PP0_SWREG_CROP_ORIG     395u
#define XRING_VPU_PP0_SWREG_TAIL_CTRL     412u
#define XRING_VPU_PP0_SWREG_SEC_DIM       414u
#define XRING_VPU_PP0_SWREG_SEC_STRIDE    415u
#define XRING_VPU_PP0_SWREG_BIT_PACK      416u
#define XRING_VPU_PP0_SWREG_OUT_EXT       417u

/* Independent canonical PP0 control bits (see docs/PROTOCOL.md for L4 boundary). */
#define XRING_VPU_PP0_GCTRL_ENABLE        (1u << 31)
#define XRING_VPU_PP0_GCTRL_STRIDE_USER   (1u << 30)
#define XRING_VPU_PP0_GCTRL_AFBC_EN       (1u << 29)
#define XRING_VPU_PP0_GCTRL_CUT_8BITS     (1u << 28)

#define XRING_VPU_PP0_CHCTRL_OUT_P010     (1u << 27)
#define XRING_VPU_PP0_CHCTRL_AFBC_16X16   (1u << 26)
#define XRING_VPU_PP0_CHCTRL_TILED        (1u << 11)
#define XRING_VPU_PP0_OUTDIM_ENABLE       (1u << 31)

enum xring_vpu_pixfmt {
    XRING_VPU_FMT_NV12 = 0, /* 8-bit 4:2:0 semi-planar */
    XRING_VPU_FMT_P010 = 1  /* 10-bit (MSB-aligned in u16) 4:2:0 semi-planar */
};

/* Layer A: Struct matching exact XRING O1 PpUnitConfig byte offsets. */
struct xring_vpu_ppu0_user_cfg {
    uint32_t enabled;          /* +0x000 */
    uint32_t tiled_e;          /* +0x004 */
    uint32_t rsv0[11];         /* +0x008..+0x033 */
    uint32_t ystride;          /* +0x034 (verified R3.7) */
    uint32_t cstride;          /* +0x038 (verified R3.7) */
    uint32_t stride_user;      /* +0x03c (verified R3.7) */
    uint32_t out_afbc_16x16;   /* +0x040 */
    uint32_t rsv1[33];         /* +0x044..+0x0c7 */
    uint32_t scale_width;      /* +0x0c8 (NOT ystride!) */
    uint32_t scale_height;     /* +0x0cc (NOT cstride!) */
    uint32_t rsv2[10];         /* +0x0d0..+0x0f7 */
    uint32_t out_p010;         /* +0x0f8 (verified R3.7) */
    uint32_t rsv3;             /* +0x0fc */
    uint32_t out_i010;         /* +0x100 (NOT cut_8bits!) */
    uint32_t rsv4[4];          /* +0x104..+0x113 */
    uint32_t cut_8bits;        /* +0x114 (verified R3.7) */
    uint32_t rsv5[10];         /* +0x118..+0x13f */
};

_Static_assert(sizeof(struct xring_vpu_ppu0_user_cfg) == XRING_VPU_PPU0_USER_CFG_SIZE,
               "ppu0_user_cfg size must be 0x140 bytes");
_Static_assert(offsetof(struct xring_vpu_ppu0_user_cfg, ystride) == 0x034u,
               "PPU0_YSTRIDE must be at offset 0x034");
_Static_assert(offsetof(struct xring_vpu_ppu0_user_cfg, cstride) == 0x038u,
               "PPU0_CSTRIDE must be at offset 0x038");
_Static_assert(offsetof(struct xring_vpu_ppu0_user_cfg, stride_user) == 0x03Cu,
               "PPU0_STRIDE_USER must be at offset 0x03c");
_Static_assert(offsetof(struct xring_vpu_ppu0_user_cfg, scale_width) == 0x0C8u,
               "scale_width must stay distinct at 0x0c8");
_Static_assert(offsetof(struct xring_vpu_ppu0_user_cfg, scale_height) == 0x0CCu,
               "scale_height must stay distinct at 0x0cc");
_Static_assert(offsetof(struct xring_vpu_ppu0_user_cfg, out_p010) == 0x0F8u,
               "PPU0_OUT_P010 must be at offset 0x0f8");
_Static_assert(offsetof(struct xring_vpu_ppu0_user_cfg, out_i010) == 0x100u,
               "out_i010 must stay distinct at 0x100");
_Static_assert(offsetof(struct xring_vpu_ppu0_user_cfg, cut_8bits) == 0x114u,
               "PPU0_CUT_8BITS must be at offset 0x114");

/* High-level PP0 configuration input. */
struct xring_vpu_pp0_params {
    uint32_t              width;            /* visible width (16..8192, even) */
    uint32_t              height;           /* visible height (16..8192, even) */
    uint32_t              coded_width;      /* 0 -> auto align16(width) */
    uint32_t              coded_height;     /* 0 -> auto align16(height) */
    uint32_t              crop_x;           /* 0..width-2, even */
    uint32_t              crop_y;           /* 0..height-2, even */
    uint32_t              crop_w;           /* 0 -> width - crop_x */
    uint32_t              crop_h;           /* 0 -> height - crop_y */
    uint32_t              out_width;        /* 0 -> crop_w */
    uint32_t              out_height;       /* 0 -> crop_h */
    enum xring_vpu_pixfmt format;           /* NV12 or P010 */
    uint8_t               src_bit_depth;    /* 8 or 10 (0 -> infer from format) */
    bool                  cut_8bits;        /* true for 10-bit -> NV12 truncation */
    bool                  afbc_16x16;       /* true to enable AFBC 16x16 output */
    bool                  tiled;            /* true for tiled raster */
    uint32_t              stride_align;     /* 0 -> 128 B (OHOS default) */
    uint32_t              user_ystride;     /* 0 -> auto calc from align */
    uint32_t              user_cstride;     /* 0 -> match ystride */
    uint64_t              y_iova;           /* 64-bit Y (or AFBC header) IOVA */
    uint64_t              c_iova;           /* 64-bit UV (or AFBC body) IOVA */
    uint64_t              aux_iova;         /* optional secondary table IOVA (0 ok) */
};

/* Calculated geometry & overflow-checked plane sizes. */
struct xring_vpu_pp0_layout {
    uint32_t coded_width;
    uint32_t coded_height;
    uint32_t out_width;
    uint32_t out_height;
    uint32_t ystride;
    uint32_t cstride;
    uint32_t stride_user;
    uint32_t afbc_blocks_x;
    uint32_t afbc_blocks_y;
    uint64_t y_plane_bytes;
    uint64_t c_plane_bytes;
    uint64_t afbc_header_bytes;
    uint64_t afbc_body_offset; /* 4K aligned for XRING O1 */
    uint64_t total_bytes;
};

/* Layer B: 32-register hardware vc9000d_pp0 block. */
struct xring_vpu_pp0_regblk {
    uint16_t swreg[XRING_VPU_PP0_REG_COUNT];
    uint32_t value[XRING_VPU_PP0_REG_COUNT];
};

_Static_assert(sizeof(((struct xring_vpu_pp0_regblk *)0)->swreg) ==
                   XRING_VPU_PP0_REG_COUNT * sizeof(uint16_t),
               "pp0_regblk must contain exactly 32 swreg slots");

/* Canonical list of the 32 vc9000d_pp0 hardware swreg indices. */
XRING_VPU_API const uint16_t *xring_vpu_pp0_swreg_table(size_t *out_count);

/* Overflow-safe stride and buffer size calculator (supports 1440x810 -> 1536, 1080x1920 -> 1152). */
XRING_VPU_API int xring_vpu_pp0_calc_layout(const struct xring_vpu_pp0_params *p,
                                            struct xring_vpu_pp0_layout *out);

/* Layer A: Build and strictly validate PpUnitConfig user-space layout bytes. */
XRING_VPU_API int xring_vpu_ppu0_user_cfg_encode(const struct xring_vpu_pp0_params *p,
                                                 struct xring_vpu_ppu0_user_cfg *out_cfg);
XRING_VPU_API int xring_vpu_ppu0_user_cfg_validate(const struct xring_vpu_ppu0_user_cfg *cfg);
XRING_VPU_API int xring_vpu_ppu0_user_cfg_to_bytes(const struct xring_vpu_ppu0_user_cfg *cfg,
                                                   uint8_t *out, size_t out_cap);

/* Layer B: Encode, decode, and emit the 32 vc9000d_pp0 hardware registers. */
XRING_VPU_API int xring_vpu_pp0_encode_regs(const struct xring_vpu_pp0_params *p,
                                            struct xring_vpu_pp0_regblk *out_blk,
                                            struct xring_vpu_pp0_layout *out_layout);
XRING_VPU_API int xring_vpu_pp0_decode_regs(const struct xring_vpu_pp0_regblk *blk,
                                            struct xring_vpu_pp0_params *out_params);
XRING_VPU_API int xring_vpu_pp0_apply_to_bank(const struct xring_vpu_pp0_regblk *blk,
                                              uint32_t *regs, uint8_t *dirty,
                                              uint32_t max_regs);
XRING_VPU_API int xring_vpu_pp0_emit_vcmd(struct xring_vpu_vcmd_builder *b,
                                          uint16_t main_base_byte_addr,
                                          const struct xring_vpu_pp0_regblk *blk);

#ifdef __cplusplus
}
#endif

#endif /* XRING_VPU_PP0_H */
