/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_hevc_encode.c - Independent XRING O1 VC9000E (hw_id=0x90009100,
 * hw_build_id=0x40e28000) HEVC (ITU-T H.265) 8-bit Main (NV12/NV21) and
 * 10-bit Main 10 (P010LE / BT.2020 VUI / HDR10 + HDR Vivid CUVA 005.1 SEI)
 * hardware encoder control plane, CABAC IDR slice synthesizer, 16-slot
 * multi-FD Mock VENC auditor, and end-to-end encode/loopback pipeline.
 */
#define _POSIX_C_SOURCE 200809L

#include "xring_vpu_hevc_encode.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HEVC_VENC_RREG_PLACEHOLDER_IOVA UINT64_C(0x0000000010000000)
#define HEVC_VENC_MOCK_FD_BASE          5101
#define HEVC_VENC_MOCK_DMABUF_FD_BASE   5200
#define HEVC_VENC_MOCK_STATUS_IOVA      UINT64_C(0x000000041FE00000) /* > 4 GiB tests 64-bit MSB */
#define HEVC_VENC_MOCK_IOVA_BASE        UINT64_C(0x0000000240000000)
#define HEVC_VENC_MOCK_IOVA_GAP         UINT64_C(0x0000000000010000)
#define HEVC_VENC_MAX_DMABUF_BYTES      (64u * 1024u * 1024u) /* matches posix_dmabuf limit */
#define HEVC_VENC_MIN_MAIN_SUBMOD_OFF   0x0100u               /* protect VCMD MMIO 0x000..0x0FF */

/* Verified XRING O1 VC9000E HEVC register constants (OS4 libvpuenc.so). */
#define HEVC_SWREG3_CLK_GATE_INIT       0x3C110000u
#define HEVC_SWREG23_25_DISABLE_LOW     0xFFFFFFFFu
#define HEVC_SWREG26_INTRA_FACTORS      0x7E9FAB14u /* (506, 506, 709) */
#define HEVC_SWREG27_INTRA_FACTORS      0xB1712CE0u /* (709, 24, 37, 78) HEVC-specific */
#define HEVC_SWREG81_MAX_BURST_16       0x10000000u
#define HEVC_SWREG118_SLICE_INFO_O1     0x00C00007u /* OS4 EncAsicControllerInit 0x3e00c + VCEncSetSliceInfoCfg 0x3e290 + FrameStart 0x3e870..0x3e8f4 (incl. 0x2115 bit[2]=1) */
#define HEVC_SWREG118_LEGACY_PRECLR     0x00000001u /* legacy A/B fallback (--ab-swreg118-legacy) */
#define HEVC_SWREG121_SLICE_INFO_CFG    0x00004000u /* OS4 [asic+0x2618]=0x4000 -> swreg[121] (0x3e028 / 0x3e2b0 / 0x3e8cc..0x3e8f0) */
#define HEVC_SWREG135_MEQN_BIN_COST     0x0000000Du /* codecFormat=0 HEVC entry in {13,9,13,15} */
#define HEVC_SWREG170_171_ROI_ABS       0x00000001u
#define HEVC_SWREG173_QPDELTA_RANGE     10u
#define HEVC_SWREG193_HEVC_DEFAULT      0x00100101u /* R7: OS4 HEVC 8b/10b enableCabac bit[0]=1 (eliminates 0x00000841) */
#define HEVC_SWREG193_HEVC_AB_BIT3      0x00100109u /* R7: bit[3] A/B with enableCabac bit[0]=1 preserved */
#define HEVC_SWREG194_HEVC_DEFAULT      0x00100100u /* R7: OS4 HEVC bits[4:2]=0 (VCEncStrmEncodeExt 0x804b8 -> FrameStart 0x3f324) */
#define HEVC_SWREG194_AB_H264           0x0010011Cu /* H.264 L1_LTIDX7 A/B fallback (--ab-swreg194-h264) */
#define HEVC_SWREG195_AREA_MSB_DIS      0x0000FFF0u
#define HEVC_SWREG196_CTB_ROWS_SYNC1    0x00100000u
#define HEVC_SWREG201_MEAN_THR_5        0x05050505u
/* XRING O1 VC9000E (hw_id=0x90009100, hw_build_sig=0x2115) HEVC constants:
 * - r[6] = 0x00000002 (nal_size_write=1): OS4 VCEncStrmEncodeExt 0x80518 clears [inst+0x17c] on IDR.
 * - r[46/47]: 36 KiB TMP_COEFF DMA-BUF (OS4 EncAsicMemAlloc_V2 0x3cc5c -> VCEncStrmEncodeExt 0x80848/0x80868 -> FrameStart 0x3ff48/0x3ffa8).
 * - r[118] = 0x00C00007 & r[121] = 0x00004000: OS4 EncAsicControllerInit 0x3e00c..0x3e03c + VCEncSetSliceInfoCfg 0x3e290..0x3e2c4
 *   + EncAsicFrameStart 0x3e860..0x3e8f4 (explicit hw_build_sig==0x2115 gate sets bit[2]=1, bits[23:22]=3, bit[1]=1, bit[0]=1).
 * - r[134][15:0]: (0x100000 / ((align64(w) * align64(h)) >> 8)) & 0xFFFF.
 * - r[135][4:0] = 0x0D: HEVC simple bin cost (codecFormat=0 entry in {13,9,13,15}; 0x09 is H.264).
 * - r[202..207]: HEVC CU/TU threshold defaults.
 * - r[208] = 0x79E01FF0: IPCM1 disable with smart_skip_en bit[13] = 0.
 * - r[213] = 0x00003FE0 default (ref_ds_lu_stride bitfield [31:14]=0 matching silicon-passing H.264 while rec_4n
 *   remains allocated/bound in r[72/73]; OS4 EncAsicFrameStart 0x3fcfc..0x3fde8 writes ref_ds_lu_stride<<14 via NEON
 *   store to regMirror[210..213] and --ab-swreg213-auto restores that auto stride for single-variable A/B).
 * - r[224] = 0x42800000: OS4 VCEncStrmEncodeExt 0x804e4..0x804e8 (0x85 -> [inst+0x154] = [asic.regs+0x12c]) ->
 *   EncAsicFrameStart 0x40dc0..0x40dcc on codingType==1 (HEVC) (--ab-swreg224-zero selects 0x00000000 for A/B).
 * - r[250..251] = 0x00000004: HEVC default control words.
 * - r[259] = 0xFFFFFFFE: ROI8 disable with tu32_disable bit[1] = 1 (hw_build_sig
 *   0x2115 has intraTU32Enable=0 and dynamicMaxTuSize=1).
 * - r[261] = 0x00000400 & r[350] = 0x00000000 default (matching silicon-passing H.264 and OS4 EWLcalloc zero state
 *   when num_tile_columns==0; OS4 VCEncInit 0x66518..0x66568 + TileInfoConfig 0x8f144..0x8f1a8 + EncAsicFrameStart
 *   0x40d04..0x40d88 prove r[261][31:19]=tileWidth (8px units) and r[350][31:27]=5-bit tileId (always 0 on single-tile);
 *   --ab-swreg261-tilew restores OS4 TileInfoConfig(tile_id=0) r[261][31:19]=a8_w>>3 while keeping r[350]=0).
 * - r[320] = 0x00000000 default (OS4 VCEncInit 0x672b4..0x673e0 axiAlignment==0, matching passing H.264;
 *   --ab-swreg320-clamp applies OS4 EncAsicFrameStart 0x40318..0x403f0 VSIAPIlog2i clamp [gated on tiles_enabled in OS4];
 *   --ab-swreg320-raw7 writes OS4 axiAlignment==-1 non-tiled 0x77777777). */
#define HEVC_SWREG202_204_HEVC_COST     0x00020002u
#define HEVC_SWREG205_HEVC_COST         0x000C0003u
#define HEVC_SWREG206_HEVC_COST         0x0033000Cu
#define HEVC_SWREG207_HEVC_COST         0x00CC0033u
#define HEVC_SWREG208_IPCM1_DIS         0x79E01FF0u
#define HEVC_SWREG209_IPCM1_DIS         0xFFFFFFE0u
#define HEVC_SWREG210_212_IPCM2_LOW     0x00000FF8u
#define HEVC_SWREG213_IPCM2_BOT_LOW     0x00003FE0u
#define HEVC_SWREG224_HEVC_MODE_CTRL    0x42800000u
#define HEVC_SWREG236_STRPS_SPS_FLAG    0x00002000u
#define HEVC_SWREG236_SLICE_SAO_YC      0x00000003u
#define HEVC_SWREG244_ROI3_ABS          0x00000004u
#define HEVC_SWREG246_AXI_WR_OUT64      0x00001000u
#define HEVC_SWREG248_ROI4_ABS          0x00000001u
#define HEVC_SWREG249_MSB2_DIS          0x00FFF7F8u
#define HEVC_SWREG250_251_INIT          0x00000004u
#define HEVC_SWREG252_258_ROI3_7_DIS    0xFFFFFFFCu
#define HEVC_SWREG259_ROI8_TU32_DIS     0xFFFFFFFEu
#define HEVC_SWREG260_ROI5_8_ABS        0x01010101u
#define HEVC_SWREG261_AXI_RD_OUT64      0x00000400u
#define HEVC_SWREG272_URGENT_DIS        0xFFFFFFFFu
#define HEVC_SWREG277_LOG2_MAX_4        0x21000000u
#define HEVC_SWREG281_CHROMA_420        0x00000004u
#define HEVC_SWREG320_AXI_OUT           0x77777777u

/* ITU-T H.265 Table 9-40 rangeTabLps[64][4] (decimal). */
static const uint8_t hevc_range_tab_lps[64][4] = {
    { 128, 176, 208, 240 }, { 128, 167, 197, 227 }, { 128, 158, 187, 216 }, { 123, 150, 178, 205 },
    { 116, 142, 169, 195 }, { 111, 135, 160, 185 }, { 105, 128, 152, 175 }, { 100, 122, 144, 166 },
    {  95, 116, 137, 158 }, {  90, 110, 130, 150 }, {  85, 104, 123, 142 }, {  81,  99, 117, 135 },
    {  77,  94, 111, 128 }, {  73,  89, 105, 122 }, {  69,  85, 100, 116 }, {  66,  80,  95, 110 },
    {  62,  76,  90, 104 }, {  59,  72,  86,  99 }, {  56,  69,  81,  94 }, {  53,  65,  77,  89 },
    {  51,  62,  73,  85 }, {  48,  59,  69,  80 }, {  46,  56,  66,  76 }, {  43,  53,  63,  72 },
    {  41,  50,  59,  69 }, {  39,  48,  56,  65 }, {  37,  45,  54,  62 }, {  35,  43,  51,  59 },
    {  33,  41,  48,  56 }, {  32,  39,  46,  53 }, {  30,  37,  43,  50 }, {  29,  35,  41,  48 },
    {  27,  33,  39,  45 }, {  26,  31,  37,  43 }, {  24,  30,  35,  41 }, {  23,  28,  33,  39 },
    {  22,  27,  32,  37 }, {  21,  26,  30,  35 }, {  20,  24,  29,  33 }, {  19,  23,  27,  31 },
    {  18,  22,  26,  30 }, {  17,  21,  25,  28 }, {  16,  20,  23,  27 }, {  15,  19,  22,  25 },
    {  14,  18,  21,  24 }, {  14,  17,  20,  23 }, {  13,  16,  19,  22 }, {  12,  15,  18,  21 },
    {  12,  14,  17,  20 }, {  11,  14,  16,  19 }, {  11,  13,  15,  18 }, {  10,  12,  15,  17 },
    {  10,  12,  14,  16 }, {   9,  11,  13,  15 }, {   9,  11,  12,  14 }, {   8,  10,  12,  14 },
    {   8,   9,  11,  13 }, {   7,   9,  11,  12 }, {   7,   9,  10,  12 }, {   7,   8,  10,  11 },
    {   6,   8,   9,  11 }, {   6,   7,   9,  10 }, {   6,   7,   8,   9 }, {   2,   2,   2,   2 }
};

/* ITU-T H.265 Table 9-41 transIdxLps[64] (decimal). */
static const uint8_t hevc_trans_idx_lps[64] = {
     0,  0,  1,  2,  2,  4,  4,  5,  6,  7,  8,  9,  9, 11, 11, 12,
    13, 13, 15, 15, 16, 16, 18, 18, 19, 19, 21, 21, 22, 22, 23, 24,
    24, 25, 26, 26, 27, 27, 28, 29, 29, 30, 30, 30, 31, 32, 32, 33,
    33, 33, 34, 34, 35, 35, 35, 36, 36, 36, 37, 37, 37, 38, 38, 63
};

/* =========================================================================
 * Internal little-endian, arithmetic, bit-writer, and EPB helpers
 * ========================================================================= */

static uint32_t hevc_calc_clamped_swreg320(uint32_t tile_w_8px, uint8_t bit_depth)
{
    uint32_t val = ((uint32_t)bit_depth * tile_w_8px) >> 1;
    uint32_t lg = 0u;

    while (val > 1u && lg < 7u) {
        val >>= 1;
        lg++;
    }
    return 0x77707777u | ((lg & 0x7u) << 16);
}

static uint16_t read_le16_hevc(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_le32_hevc(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void write_le16_hevc(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void write_le32_hevc(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void write_be16_hevc(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void write_be32_hevc(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static bool align_up_u64(uint64_t v, uint64_t align, uint64_t *out)
{
    if (!out || align == 0u || (align & (align - 1u)) != 0u)
        return false;
    if (v > UINT64_MAX - (align - 1u))
        return false;
    *out = (v + (align - 1u)) & ~(align - 1u);
    return true;
}

static bool intervals_overlap_u64(uint64_t a, uint64_t asz, uint64_t b, uint64_t bsz)
{
    uint64_t a_end;
    uint64_t b_end;

    if (asz == 0u || bsz == 0u)
        return false;
    if (UINT64_MAX - a < asz - 1u || UINT64_MAX - b < bsz - 1u)
        return true;
    a_end = a + (asz - 1u);
    b_end = b + (bsz - 1u);
    return (a <= b_end) && (b <= a_end);
}

static bool hevc_pix_fmt_is_10bit(enum xring_vpu_hevc_enc_pix_fmt fmt)
{
    return (fmt == XRING_VPU_HEVC_ENC_FMT_P010 ||
            fmt == XRING_VPU_HEVC_ENC_FMT_P010_VU);
}

static bool hevc_pix_fmt_is_uv_swap(enum xring_vpu_hevc_enc_pix_fmt fmt)
{
    return (fmt == XRING_VPU_HEVC_ENC_FMT_NV21 ||
            fmt == XRING_VPU_HEVC_ENC_FMT_P010_VU);
}

static bool hevc_pix_fmt_valid(enum xring_vpu_hevc_enc_pix_fmt fmt)
{
    return (fmt == XRING_VPU_HEVC_ENC_FMT_NV12 ||
            fmt == XRING_VPU_HEVC_ENC_FMT_NV21 ||
            fmt == XRING_VPU_HEVC_ENC_FMT_P010 ||
            fmt == XRING_VPU_HEVC_ENC_FMT_P010_VU);
}

static bool hevc_hdr_mode_valid(enum xring_vpu_hevc_enc_hdr_mode mode)
{
    return (mode >= XRING_VPU_HEVC_HDR_NONE &&
            mode <= XRING_VPU_HEVC_HDR_VIVID_HLG);
}

static bool hevc_hdr_mode_requires_10bit(enum xring_vpu_hevc_enc_hdr_mode mode)
{
    return (mode == XRING_VPU_HEVC_HDR_HDR10_PQ ||
            mode == XRING_VPU_HEVC_HDR_HLG ||
            mode == XRING_VPU_HEVC_HDR_VIVID_PQ ||
            mode == XRING_VPU_HEVC_HDR_VIVID_HLG);
}

static uint8_t pick_hevc_level_idc(uint32_t a8_w, uint32_t a8_h)
{
    /* ITU-T H.265 Table A.8 / VCEncMaxPicSizeHevc (@ 0x21030) + Annex A.4.1 single-side limit. */
    static const struct {
        uint64_t max_luma_ps;
        uint8_t  level_idc;
    } tbl[] = {
        {    36864u,  30u }, /* Level 1.0 (64x64, 128x128) */
        {   122880u,  60u }, /* Level 2.0 */
        {   245760u,  63u }, /* Level 2.1 */
        {   552960u,  90u }, /* Level 3.0 (854x480) */
        {   983040u,  93u }, /* Level 3.1 (1280x720) */
        {  2228224u, 120u }, /* Level 4.0 (1920x1080, 1920x1082, 4096x64) */
        {  8912896u, 150u }, /* Level 5.0 (3840x2160, 4096x2160) */
        { 35651584u, 180u }  /* Level 6.0 (4096x4096, 8K) */
    };
    uint64_t ps = (uint64_t)a8_w * (uint64_t)a8_h;
    uint64_t max_side = (a8_w > a8_h) ? (uint64_t)a8_w : (uint64_t)a8_h;
    uint64_t side_sq = max_side * max_side;
    size_t i;

    for (i = 0u; i < sizeof(tbl) / sizeof(tbl[0]); i++) {
        if (ps <= tbl[i].max_luma_ps && side_sq <= tbl[i].max_luma_ps * 8u)
            return tbl[i].level_idc;
    }
    return 186u; /* Level 6.2 */
}

struct hevc_enc_bw {
    uint8_t *buf;
    size_t   cap_bytes;
    size_t   bit_pos;
    bool     overflow;
};

static void hbw_init(struct hevc_enc_bw *bw, uint8_t *buf, size_t cap_bytes)
{
    bw->buf = buf;
    bw->cap_bytes = cap_bytes;
    bw->bit_pos = 0u;
    bw->overflow = false;
    if (buf && cap_bytes > 0u)
        memset(buf, 0, cap_bytes);
}

static void hbw_put_bit(struct hevc_enc_bw *bw, uint32_t bit)
{
    size_t byte_idx = bw->bit_pos >> 3;
    uint32_t shift = 7u - (uint32_t)(bw->bit_pos & 7u);

    if (bw->overflow || !bw->buf || byte_idx >= bw->cap_bytes) {
        bw->overflow = true;
        return;
    }
    if ((bit & 1u) != 0u)
        bw->buf[byte_idx] |= (uint8_t)(1u << shift);
    bw->bit_pos++;
}

static void hbw_put_bits(struct hevc_enc_bw *bw, uint32_t val, uint32_t nbits)
{
    uint32_t i;

    if (nbits > 32u) {
        bw->overflow = true;
        return;
    }
    for (i = nbits; i > 0u; i--)
        hbw_put_bit(bw, (val >> (i - 1u)) & 1u);
}

static void hbw_put_ue(struct hevc_enc_bw *bw, uint32_t val)
{
    uint64_t code = (uint64_t)val + 1u;
    uint32_t nbits = 0u;
    uint64_t tmp = code;
    uint32_t i;

    while (tmp > 0u) {
        nbits++;
        tmp >>= 1;
    }
    for (i = 0u; i + 1u < nbits; i++)
        hbw_put_bit(bw, 0u);
    for (i = nbits; i > 0u; i--)
        hbw_put_bit(bw, (uint32_t)((code >> (i - 1u)) & 1u));
}

static void hbw_put_se(struct hevc_enc_bw *bw, int32_t val)
{
    uint64_t mapped;

    if (val <= 0) {
        uint64_t mag = (uint64_t)(-(int64_t)val);
        mapped = mag * 2u;
    } else {
        mapped = (uint64_t)val * 2u - 1u;
    }
    if (mapped > UINT32_MAX) {
        bw->overflow = true;
        return;
    }
    hbw_put_ue(bw, (uint32_t)mapped);
}

static int hbw_rbsp_trailing(struct hevc_enc_bw *bw, size_t *out_bytes)
{
    hbw_put_bit(bw, 1u);
    while ((bw->bit_pos & 7u) != 0u)
        hbw_put_bit(bw, 0u);
    if (bw->overflow)
        return -ENOSPC;
    *out_bytes = bw->bit_pos >> 3;
    return 0;
}

/* Convert raw RBSP into HEVC 2-byte NAL header + Annex-B start code + EPB (0x00 0x00 0x03). */
static int hevc_rbsp_to_annexb_nal(uint8_t nal_type,
                                   uint8_t layer_id,
                                   uint8_t tid_p1,
                                   bool include_start_code,
                                   const uint8_t *rbsp,
                                   size_t rbsp_len,
                                   uint8_t *out,
                                   size_t out_cap,
                                   size_t *out_len)
{
    size_t pos = 0u;
    size_t i;
    uint32_t zeros = 0u;
    uint8_t hdr0;
    uint8_t hdr1;

    if (out_len)
        *out_len = 0u;
    if (!rbsp || rbsp_len == 0u || !out || !out_len)
        return -EINVAL;
    if (nal_type > 63u || layer_id > 63u || tid_p1 == 0u || tid_p1 > 7u)
        return -EINVAL;

    hdr0 = (uint8_t)((nal_type << 1) | ((layer_id >> 5) & 1u));
    hdr1 = (uint8_t)(((layer_id & 0x1Fu) << 3) | (tid_p1 & 7u));

    if (include_start_code) {
        if (out_cap < 6u)
            return -ENOSPC;
        out[pos++] = 0x00u;
        out[pos++] = 0x00u;
        out[pos++] = 0x00u;
        out[pos++] = 0x01u;
    } else if (out_cap < 2u) {
        return -ENOSPC;
    }
    out[pos++] = hdr0;
    out[pos++] = hdr1;

    for (i = 0u; i < rbsp_len; i++) {
        uint8_t b = rbsp[i];
        if (zeros == 2u && b <= 0x03u) {
            if (pos >= out_cap) {
                memset(out, 0, pos);
                return -ENOSPC;
            }
            out[pos++] = 0x03u;
            zeros = 0u;
        }
        if (pos >= out_cap) {
            memset(out, 0, pos);
            return -ENOSPC;
        }
        out[pos++] = b;
        zeros = (b == 0x00u) ? (zeros + 1u) : 0u;
    }
    *out_len = pos;
    return 0;
}

static int hevc_sei_append_msg(uint8_t *dst,
                               size_t cap,
                               size_t *pos,
                               uint32_t payload_type,
                               const uint8_t *payload,
                               size_t payload_len)
{
    uint32_t pt = payload_type;
    size_t pl = payload_len;

    if (!dst || !pos || (payload_len > 0u && !payload))
        return -EINVAL;

    while (pt >= 255u) {
        if (*pos >= cap)
            return -ENOSPC;
        dst[(*pos)++] = 0xFFu;
        pt -= 255u;
    }
    if (*pos >= cap)
        return -ENOSPC;
    dst[(*pos)++] = (uint8_t)pt;

    while (pl >= 255u) {
        if (*pos >= cap)
            return -ENOSPC;
        dst[(*pos)++] = 0xFFu;
        pl -= 255u;
    }
    if (*pos >= cap)
        return -ENOSPC;
    dst[(*pos)++] = (uint8_t)pl;

    if (payload_len > 0u) {
        if (payload_len > cap - *pos)
            return -ENOSPC;
        memcpy(dst + *pos, payload, payload_len);
        *pos += payload_len;
    }
    return 0;
}

static int hevc_validate_params(const struct xring_vpu_hevc_enc_params *p)
{
    bool is10;

    if (!p)
        return -EINVAL;
    if (p->width < XRING_VPU_HEVC_ENC_MIN_DIM || p->width > XRING_VPU_HEVC_ENC_MAX_DIM ||
        p->height < XRING_VPU_HEVC_ENC_MIN_DIM || p->height > XRING_VPU_HEVC_ENC_MAX_DIM)
        return -EINVAL;
    if ((p->width & (XRING_VPU_HEVC_ENC_DIM_ALIGN - 1u)) != 0u ||
        (p->height & (XRING_VPU_HEVC_ENC_DIM_ALIGN - 1u)) != 0u)
        return -EINVAL;
    if (p->qp > XRING_VPU_HEVC_ENC_MAX_QP)
        return -EINVAL;
    if (!hevc_pix_fmt_valid(p->pix_fmt) || !hevc_hdr_mode_valid(p->hdr_mode))
        return -EINVAL;

    is10 = hevc_pix_fmt_is_10bit(p->pix_fmt);
    if (!is10 && hevc_hdr_mode_requires_10bit(p->hdr_mode))
        return -ENOTSUP;
    if (p->chroma_loc_type > 5u)
        return -EINVAL;
    if (p->strm_swap > 15u || p->pic_swap > 15u ||
        p->roi_swap > 15u || p->ctb_rc_swap > 15u ||
        p->output_strm_mode > 1u)
        return -EINVAL;
    if (p->max_trb_size < 2u || p->max_trb_size > 3u)
        return -EINVAL;
    if (p->depth_intra > 4u || p->depth_inter > 4u)
        return -EINVAL;
    if (p->clk_format > 7u)
        return -EINVAL;
    if (p->ref_ds_lu_stride_override > XRING_VPU_HEVC_ENC_MAX_DS_STRIDE)
        return -EINVAL;
    if (p->ref_ds_lu_stride_override != 0u && (p->ref_ds_lu_stride_override & 63u) != 0u)
        return -EINVAL;
    if ((uint32_t)p->ab_axi_align_mode > (uint32_t)XRING_VPU_HEVC_ENC_AXI_ALIGN_RAW7)
        return -EINVAL;
    if (p->ab_swreg213_zero && p->ab_swreg213_auto)
        return -EINVAL;
    if ((p->ab_swreg213_zero || p->ab_swreg213_auto) && p->ref_ds_lu_stride_override != 0u)
        return -EINVAL;
    if (p->frame_is_p) {
        if (p->nal_unit_type != XRING_VPU_HEVC_NAL_TRAIL_R &&
            p->nal_unit_type != XRING_VPU_HEVC_NAL_TSA_R)
            return -EINVAL;
    } else {
        if (p->nal_unit_type != XRING_VPU_HEVC_NAL_IDR_W_RADL &&
            p->nal_unit_type != XRING_VPU_HEVC_NAL_IDR_N_LP &&
            p->nal_unit_type != XRING_VPU_HEVC_NAL_CRA_NUT)
            return -EINVAL;
    }
    if (!is10 && p->ab_p010_byte_stride)
        return -EINVAL;
    if (p->hdr10_meta.max_display_mastering_luminance <
        p->hdr10_meta.min_display_mastering_luminance)
        return -EINVAL;
    if (p->vivid_meta.ext_cuva_len > XRING_VPU_HEVC_ENC_MAX_EXT_CUVA_BYTES)
        return -EINVAL;
    if (p->vivid_meta.ext_cuva_len == 0u &&
        (p->hdr_mode == XRING_VPU_HEVC_HDR_VIVID_PQ ||
         p->hdr_mode == XRING_VPU_HEVC_HDR_VIVID_HLG)) {
        if (p->vivid_meta.system_start_code != 0x01u)
            return -EINVAL;
        if (p->vivid_meta.minimum_maxrgb > 4095u ||
            p->vivid_meta.average_maxrgb > 4095u ||
            p->vivid_meta.variance_maxrgb > 4095u ||
            p->vivid_meta.maximum_maxrgb > 4095u ||
            p->vivid_meta.minimum_maxrgb > p->vivid_meta.maximum_maxrgb)
            return -EINVAL;
        if (p->vivid_meta.tone_mapping_mode_flag != 0u ||
            p->vivid_meta.color_saturation_mapping_flag != 0u)
            return -ENOTSUP; /* Custom tone/saturation curves must use ext_cuva_payload */
    }
    return 0;
}

/* =========================================================================
 * Part 1: Defaults, Buffer Layout, Headers (VPS/SPS/PPS/VUI/HDR SEI),
 *         Register Image, VCMD Framing, and Annex-B Assembly
 * ========================================================================= */

XRING_VPU_API void xring_vpu_hevc_enc_hdr10_meta_default(struct xring_vpu_hevc_hdr10_meta *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    /* ITU-R BT.2020 mastering display primaries (G, B, R) + D65 white point (0.00002 units). */
    out->display_primaries_x[0] = 8500u;  /* Green x = 0.170 */
    out->display_primaries_y[0] = 39850u; /* Green y = 0.797 */
    out->display_primaries_x[1] = 6550u;  /* Blue  x = 0.131 */
    out->display_primaries_y[1] = 2300u;  /* Blue  y = 0.046 */
    out->display_primaries_x[2] = 35400u; /* Red   x = 0.708 */
    out->display_primaries_y[2] = 14600u; /* Red   y = 0.292 */
    out->white_point_x = 15635u;          /* D65   x = 0.3127 */
    out->white_point_y = 16450u;          /* D65   y = 0.3290 */
    out->max_display_mastering_luminance = 10000000u; /* 1000.0 cd/m^2 */
    out->min_display_mastering_luminance = 50u;       /* 0.0050 cd/m^2 */
    out->max_content_light_level = 1000u;             /* 1000 cd/m^2 */
    out->max_pic_average_light_level = 400u;          /* 400 cd/m^2 */
}

XRING_VPU_API void xring_vpu_hevc_enc_vivid_meta_default(struct xring_vpu_hevc_vivid_meta *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    out->system_start_code = 0x01u; /* T/UWA 005.1 */
    out->minimum_maxrgb = 0u;
    out->average_maxrgb = 1024u;
    out->variance_maxrgb = 512u;
    out->maximum_maxrgb = 3072u;
    out->tone_mapping_mode_flag = 0u;
    out->color_saturation_mapping_flag = 0u;
    out->ext_cuva_len = 0u;
}

XRING_VPU_API void xring_vpu_hevc_enc_params_default(struct xring_vpu_hevc_enc_params *out,
                                                     uint32_t width,
                                                     uint32_t height,
                                                     uint32_t qp,
                                                     enum xring_vpu_hevc_enc_pix_fmt pix_fmt)
{
    bool is10 = hevc_pix_fmt_is_10bit(pix_fmt);

    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    out->width = width;
    out->height = height;
    out->qp = qp;
    out->pix_fmt = pix_fmt;
    out->hdr_mode = is10 ? XRING_VPU_HEVC_HDR_VIVID_PQ : XRING_VPU_HEVC_HDR_SDR_BT709;
    out->full_range = false;
    out->chroma_loc_present = is10;
    out->chroma_loc_type = is10 ? 2u : 0u; /* BT.2020 PQ top-left */
    out->input_lu_byte_stride = 0u;
    out->input_ch_byte_stride = 0u;
    out->out_strm_buf_bytes = 0u;
    out->ref_ds_lu_stride_override = 0u;
    out->strm_swap = 0x00u;
    out->pic_swap = 0x00u; /* OS4 bic #0xf yields 0 for both NV12 and P010 */
    out->roi_swap = 0x0Fu; /* OS4 .rodata 0xce60 -> swreg[2] = 0x000000F0 */
    out->ctb_rc_swap = 0x00u;
    out->output_strm_mode = 0u; /* Annex-B */
    out->nal_size_write = true; /* swreg[6] = 0x00000002 */
    out->disable_deblock = false;
    out->route_bus_err_abn = false;
    /* #338 + R5/R6/R7 first-silicon A/B switch defaults (aligned with OS4 libvpuenc.so) */
    out->ab_p010_byte_stride = false;
    out->ab_r193_bit3 = false;
    out->ab_swreg194_h264 = false; /* R7: OS4 HEVC swreg[194]=0x00100100 */
    out->ab_tmp_coeff_zero = false; /* OS4 EncAsicMemAlloc_V2 0x3cc5c binds 36 KiB to r[46/47] */
    out->ab_swreg118_legacy = false; /* OS4 r[118]=0x00C00007, r[121]=0x00004000 */
    out->ab_axi_align_mode = XRING_VPU_HEVC_ENC_AXI_ALIGN_ZERO; /* OS4 VCEncInit 0x672b4 axiAlignment==0 -> r[320]=0 */
    out->ab_swreg261_tilew = false; /* passing H.264 / OS4 non-tiled zero: r[261]=0x400, r[350]=0 (tileId=0) */
    out->ab_swreg224_zero = false; /* OS4 VCEncStrmEncodeExt 0x804e4 r[224]=0x42800000 */
    out->ab_swreg213_zero = false;
    out->ab_swreg213_auto = false; /* passing H.264 leaves r[213][31:14]=0; --ab-swreg213-auto restores OS4 0x3fd2c stride */
    out->max_trb_size = 2u; /* 16x16 default */
    out->sao_enable = false;
    out->depth_intra = 2u; /* 64x64 CTU -> 16x16 max TB requires depth_intra >= 2 */
    out->depth_inter = 4u;
    out->ab_ds_a16 = true; /* hw_build_sig=0x2115 uses align16(w)>>2 for 4N DS stride */
    out->clk_format = XRING_VPU_HEVC_ENC_CLK_FMT_HEVC;
    out->nal_unit_type = XRING_VPU_HEVC_NAL_IDR_W_RADL; /* 19 */
    out->frame_is_p = false;
    xring_vpu_hevc_enc_hdr10_meta_default(&out->hdr10_meta);
    xring_vpu_hevc_enc_vivid_meta_default(&out->vivid_meta);
}

XRING_VPU_API const char *xring_vpu_hevc_enc_pix_fmt_name(enum xring_vpu_hevc_enc_pix_fmt fmt)
{
    switch (fmt) {
    case XRING_VPU_HEVC_ENC_FMT_NV12:    return "nv12";
    case XRING_VPU_HEVC_ENC_FMT_NV21:    return "nv21";
    case XRING_VPU_HEVC_ENC_FMT_P010:    return "p010";
    case XRING_VPU_HEVC_ENC_FMT_P010_VU: return "p010-vu";
    default:                             return "unknown";
    }
}

XRING_VPU_API const char *xring_vpu_hevc_enc_hdr_mode_name(enum xring_vpu_hevc_enc_hdr_mode mode)
{
    switch (mode) {
    case XRING_VPU_HEVC_HDR_NONE:      return "none";
    case XRING_VPU_HEVC_HDR_SDR_BT709: return "sdr-bt709";
    case XRING_VPU_HEVC_HDR_HDR10_PQ:  return "hdr10-pq";
    case XRING_VPU_HEVC_HDR_HLG:       return "hlg";
    case XRING_VPU_HEVC_HDR_VIVID_PQ:  return "vivid-pq";
    case XRING_VPU_HEVC_HDR_VIVID_HLG: return "vivid-hlg";
    default:                           return "unknown";
    }
}

XRING_VPU_API int xring_vpu_hevc_enc_calc_buf_layout(const struct xring_vpu_hevc_enc_params *params,
                                                     struct xring_vpu_hevc_enc_buf_layout *out)
{
    struct xring_vpu_hevc_enc_buf_layout l;
    bool is10;
    uint64_t bd;
    uint64_t bpp_bytes;
    uint64_t min_row_bytes;
    uint64_t row_align;
    uint64_t lu_bstride;
    uint64_t ch_bstride;
    uint64_t lu_rstride;
    uint64_t ch_rstride;
    uint64_t a8_w = 0u;
    uint64_t a8_h = 0u;
    uint64_t a16_w = 0u;
    uint64_t a16_h = 0u;
    uint64_t a64_w = 0u;
    uint64_t a64_h = 0u;
    uint64_t ref_lu = 0u;
    uint64_t ref_ch = 0u;
    uint64_t ds_w;
    uint64_t ds_raw16 = 0u;
    uint64_t ref_ds = 0u;
    uint64_t st_step8 = 0u;
    uint64_t st_raw = 0u;
    uint64_t rec_y_raw;
    uint64_t rec_c_raw;
    uint64_t rec_4n_raw;
    uint64_t tight_in;
    uint64_t tmp = 0u;
    int rc;

    if (out)
        memset(out, 0, sizeof(*out));
    if (!params || !out)
        return -EINVAL;
    rc = hevc_validate_params(params);
    if (rc != 0)
        return rc;

    is10 = hevc_pix_fmt_is_10bit(params->pix_fmt);
    bd = is10 ? 10u : 8u;
    bpp_bytes = is10 ? 2u : 1u;
    min_row_bytes = (uint64_t)params->width * bpp_bytes;
    /* 8-bit 4:2:0 requires even byte stride (e.g. 854); 10-bit P010 requires 4-byte aligned
     * byte stride so pixel stride = byte_stride / 2 stays even and UV pairs (4 B) stay intact. */
    row_align = is10 ? 4u : 2u;

    lu_bstride = (params->input_lu_byte_stride == 0u)
                     ? min_row_bytes
                     : (uint64_t)params->input_lu_byte_stride;
    ch_bstride = (params->input_ch_byte_stride == 0u)
                     ? lu_bstride
                     : (uint64_t)params->input_ch_byte_stride;
    if (lu_bstride < min_row_bytes || lu_bstride > XRING_VPU_HEVC_ENC_MAX_BYTE_STRIDE ||
        (lu_bstride & (row_align - 1u)) != 0u)
        return -EINVAL;
    if (ch_bstride < min_row_bytes || ch_bstride > XRING_VPU_HEVC_ENC_MAX_BYTE_STRIDE ||
        (ch_bstride & (row_align - 1u)) != 0u)
        return -EINVAL;

    /* #338 Finding #2: P010 hardware stride / rowlength register unit is PIXELS (byte_stride / 2)
     * unless overridden via A/B switch #1 (ab_p010_byte_stride). */
    if (is10 && !params->ab_p010_byte_stride) {
        lu_rstride = lu_bstride / 2u;
        ch_rstride = ch_bstride / 2u;
    } else {
        lu_rstride = lu_bstride;
        ch_rstride = ch_bstride;
    }
    if (lu_rstride == 0u || lu_rstride > 0xFFFFFu || ch_rstride == 0u || ch_rstride > 0xFFFFFu)
        return -EINVAL;

    if (!align_up_u64(params->width, 8u, &a8_w) ||
        !align_up_u64(params->height, 8u, &a8_h) ||
        !align_up_u64(params->width, 16u, &a16_w) ||
        !align_up_u64(params->height, 16u, &a16_h) ||
        !align_up_u64(params->width, 64u, &a64_w) ||
        !align_up_u64(params->height, 64u, &a64_h))
        return -EOVERFLOW;

    /* #338 Finding #4: 4x4 tiled recon stride with ref_align=64:
     * 8-bit: align64(a64_w * 4), 10-bit: align64(a64_w * 5). */
    if (!align_up_u64((a64_w * 4u * bd) >> 3, 64u, &ref_lu) ||
        !align_up_u64((a64_w >> 1) * bd, 64u, &ref_ch))
        return -EOVERFLOW;
    if (ref_lu > 0xFFFFFu || ref_ch > 0xFFFFFu)
        return -EOVERFLOW;

    /* 0x2115 hardware uses ds_w = align16(w) >> 2 by default (ab_ds_a16=true). */
    ds_w = params->ab_ds_a16 ? (a16_w >> 2) : (a64_w >> 2);
    if (!align_up_u64((ds_w * 4u * bd) >> 3, 16u, &ds_raw16) ||
        !align_up_u64(ds_raw16, 64u, &ref_ds))
        return -EOVERFLOW;
    if (params->ref_ds_lu_stride_override != 0u) {
        if ((uint64_t)params->ref_ds_lu_stride_override < ref_ds)
            return -EINVAL; /* Reject undersized override that would under-allocate rec_4n */
        ref_ds = (uint64_t)params->ref_ds_lu_stride_override;
    }
    if (ref_ds == 0u || ref_ds > XRING_VPU_HEVC_ENC_MAX_DS_STRIDE)
        return -EOVERFLOW;

    memset(&l, 0, sizeof(l));
    l.width = params->width;
    l.height = params->height;
    l.a8_width = (uint32_t)a8_w;
    l.a8_height = (uint32_t)a8_h;
    l.a64_width = (uint32_t)a64_w;
    l.a64_height = (uint32_t)a64_h;
    l.bit_depth = (uint8_t)bd;
    l.profile_idc = is10 ? (uint8_t)XRING_VPU_HEVC_PROFILE_MAIN10
                         : (uint8_t)XRING_VPU_HEVC_PROFILE_MAIN;
    l.level_idc = pick_hevc_level_idc(l.a8_width, l.a8_height);
    l.hw_input_fmt = is10 ? (uint8_t)XRING_VPU_HEVC_ENC_HW_FMT_P010
                          : (uint8_t)XRING_VPU_HEVC_ENC_HW_FMT_NV12;
    l.input_uv_swap = hevc_pix_fmt_is_uv_swap(params->pix_fmt);
    /* #338 Section 3.2: HEVC mod-8 xfill/yfill and 4:2:0 conformance_window. */
    l.xfill = (uint8_t)(((params->width & 7u) != 0u) ? ((8u - (params->width & 7u)) >> 1) : 0u);
    l.yfill = (uint8_t)(((params->height & 7u) != 0u) ? (8u - (params->height & 7u)) : 0u);
    l.conf_win_right = (uint16_t)((a8_w - params->width) >> 1);
    l.conf_win_bottom = (uint16_t)((a8_h - params->height) >> 1);
    l.in_lu_byte_stride = (uint32_t)lu_bstride;
    l.in_ch_byte_stride = (uint32_t)ch_bstride;
    l.in_lu_reg_stride = (uint32_t)lu_rstride;
    l.in_ch_reg_stride = (uint32_t)ch_rstride;
    l.ref_lu_stride = (uint32_t)ref_lu;
    l.ref_ch_stride = (uint32_t)ref_ch;
    l.ref_ds_lu_stride = (uint32_t)ref_ds;

    tight_in = ((uint64_t)params->width * (uint64_t)params->height * 3u * bpp_bytes) / 2u;
    if (tight_in > (uint64_t)SIZE_MAX)
        return -EOVERFLOW;
    l.tight_input_bytes = (size_t)tight_in;

    /* Allocate input planes covering mod-8 padded height (a8_h) to guarantee safe HW reads. */
    if (!align_up_u64(lu_bstride * a8_h, XRING_VPU_HEVC_ENC_PAGE_BYTES, &tmp) ||
        tmp > (uint64_t)SIZE_MAX || tmp > (uint64_t)HEVC_VENC_MAX_DMABUF_BYTES)
        return -EOVERFLOW;
    l.in_y_bytes = (size_t)tmp;

    if (!align_up_u64(ch_bstride * (a8_h >> 1), XRING_VPU_HEVC_ENC_PAGE_BYTES, &tmp) ||
        tmp > (uint64_t)SIZE_MAX || tmp > (uint64_t)HEVC_VENC_MAX_DMABUF_BYTES)
        return -EOVERFLOW;
    l.in_uv_bytes = (size_t)tmp;
    l.in_cr_guard_bytes = XRING_VPU_HEVC_ENC_PAGE_BYTES;

    /* Output stream buffer: #338 >= max(64 KiB, a64_w * a64_h * (is10 ? 3 : 2)), clamped. */
    if (params->out_strm_buf_bytes == 0u) {
        uint64_t auto_want = a64_w * a64_h * (is10 ? 3u : 2u);
        if (auto_want < XRING_VPU_HEVC_ENC_DEFAULT_STRM_BUF)
            auto_want = XRING_VPU_HEVC_ENC_DEFAULT_STRM_BUF;
        if (!align_up_u64(auto_want, XRING_VPU_HEVC_ENC_PAGE_BYTES, &tmp))
            return -EOVERFLOW;
        if (tmp > XRING_VPU_HEVC_ENC_MAX_STRM_BUF)
            tmp = XRING_VPU_HEVC_ENC_MAX_STRM_BUF;
        l.out_strm_bytes = (size_t)tmp;
    } else {
        if (params->out_strm_buf_bytes < XRING_VPU_HEVC_ENC_MIN_STRM_BUF ||
            params->out_strm_buf_bytes > XRING_VPU_HEVC_ENC_MAX_STRM_BUF ||
            (params->out_strm_buf_bytes & (XRING_VPU_HEVC_ENC_PAGE_BYTES - 1u)) != 0u)
            return -EINVAL;
        l.out_strm_bytes = (size_t)params->out_strm_buf_bytes;
    }

    /* #338 Section 5: size_tbl = align64(align8((align16(h)>>4)*4 + 11) + 0x27). */
    if (!align_up_u64(((a16_h >> 4) * 4u) + 11u, 8u, &st_step8) ||
        !align_up_u64(st_step8 + 0x27u, 64u, &st_raw) ||
        !align_up_u64(st_raw, XRING_VPU_HEVC_ENC_PAGE_BYTES, &tmp) ||
        tmp > (uint64_t)HEVC_VENC_MAX_DMABUF_BYTES)
        return -EOVERFLOW;
    l.size_tbl_raw_bytes = (size_t)st_raw;
    l.size_tbl_bytes = (size_t)tmp;

    /* #338 Section 5: packed 4x4 tiled recon Y, C, and 1/4x downscaled luma. */
    rec_y_raw = (ref_lu * a64_h) >> 2;
    if (rec_y_raw == 0u ||
        !align_up_u64(rec_y_raw, XRING_VPU_HEVC_ENC_PAGE_BYTES, &tmp) ||
        tmp > (uint64_t)SIZE_MAX || tmp > (uint64_t)HEVC_VENC_MAX_DMABUF_BYTES)
        return -EOVERFLOW;
    l.rec_y_raw_bytes = (size_t)rec_y_raw;
    l.rec_y_bytes = (size_t)tmp;

    rec_c_raw = (ref_ch * (a64_h >> 1)) >> 2;
    if (rec_c_raw == 0u ||
        !align_up_u64(rec_c_raw, XRING_VPU_HEVC_ENC_PAGE_BYTES, &tmp) ||
        tmp > (uint64_t)SIZE_MAX || tmp > (uint64_t)HEVC_VENC_MAX_DMABUF_BYTES)
        return -EOVERFLOW;
    l.rec_c_raw_bytes = (size_t)rec_c_raw;
    l.rec_c_bytes = (size_t)tmp;

    rec_4n_raw = (ref_ds * (a64_h >> 2)) >> 2;
    if (rec_4n_raw == 0u ||
        !align_up_u64(rec_4n_raw, XRING_VPU_HEVC_ENC_PAGE_BYTES, &tmp) ||
        tmp > (uint64_t)SIZE_MAX || tmp > (uint64_t)HEVC_VENC_MAX_DMABUF_BYTES)
        return -EOVERFLOW;
    l.rec_4n_raw_bytes = (size_t)rec_4n_raw;
    l.rec_4n_bytes = (size_t)tmp;

    /* #338 Finding #5: unconditional 36 KiB TMP_COEFF (r[46/47]) unless A/B #3 sets zero. */
    l.tmp_coeff_bytes = params->ab_tmp_coeff_zero ? 0u : XRING_VPU_HEVC_ENC_TMP_COEFF_BYTES;

    *out = l;
    return 0;
}

static void hbw_put_ptl(struct hevc_enc_bw *bw, bool is10, uint8_t level_idc)
{
    uint32_t compat;

    hbw_put_bits(bw, 0u, 2u);            /* general_profile_space = 0 */
    hbw_put_bits(bw, 0u, 1u);            /* general_tier_flag = 0 (Main Tier) */
    hbw_put_bits(bw, is10 ? 2u : 1u, 5u);/* general_profile_idc: 1=Main, 2=Main 10 */
    compat = is10 ? (1u << (31u - 2u))
                  : ((1u << (31u - 1u)) | (1u << (31u - 2u)));
    hbw_put_bits(bw, compat, 32u);       /* general_profile_compatibility_flag[0..31] */
    hbw_put_bits(bw, 1u, 1u);            /* general_progressive_source_flag = 1 */
    hbw_put_bits(bw, 0u, 1u);            /* general_interlaced_source_flag = 0 */
    hbw_put_bits(bw, 1u, 1u);            /* general_non_packed_constraint_flag = 1 */
    hbw_put_bits(bw, 1u, 1u);            /* general_frame_only_constraint_flag = 1 */
    hbw_put_bits(bw, 0u, 32u);           /* general_reserved_zero_44bits [43:12] */
    hbw_put_bits(bw, 0u, 12u);           /* general_reserved_zero_44bits [11:0] */
    hbw_put_bits(bw, level_idc, 8u);     /* general_level_idc */
}

XRING_VPU_API int xring_vpu_hevc_enc_emit_hdr_sei_annexb(
    const struct xring_vpu_hevc_enc_params *params,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len)
{
    uint8_t sei_rbsp[384];
    size_t pos = 0u;
    bool emit_hdr10;
    bool emit_vivid;
    int rc;

    if (out_len)
        *out_len = 0u;
    if (!params || !out_buf || !out_len)
        return -EINVAL;
    rc = hevc_validate_params(params);
    if (rc != 0)
        return rc;

    emit_hdr10 = (params->hdr_mode == XRING_VPU_HEVC_HDR_HDR10_PQ ||
                  params->hdr_mode == XRING_VPU_HEVC_HDR_VIVID_PQ);
    emit_vivid = (params->hdr_mode == XRING_VPU_HEVC_HDR_VIVID_PQ ||
                  params->hdr_mode == XRING_VPU_HEVC_HDR_VIVID_HLG);
    if (!emit_hdr10 && !emit_vivid) {
        *out_len = 0u;
        return 0;
    }

    if (emit_hdr10) {
        uint8_t mdcv[24];
        uint8_t cll[4];
        uint32_t k;

        for (k = 0u; k < 3u; k++) {
            write_be16_hevc(mdcv + k * 4u + 0u, params->hdr10_meta.display_primaries_x[k]);
            write_be16_hevc(mdcv + k * 4u + 2u, params->hdr10_meta.display_primaries_y[k]);
        }
        write_be16_hevc(mdcv + 12u, params->hdr10_meta.white_point_x);
        write_be16_hevc(mdcv + 14u, params->hdr10_meta.white_point_y);
        write_be32_hevc(mdcv + 16u, params->hdr10_meta.max_display_mastering_luminance);
        write_be32_hevc(mdcv + 20u, params->hdr10_meta.min_display_mastering_luminance);
        rc = hevc_sei_append_msg(sei_rbsp, sizeof(sei_rbsp), &pos, 137u, mdcv, sizeof(mdcv));
        if (rc != 0)
            return rc;

        write_be16_hevc(cll + 0u, params->hdr10_meta.max_content_light_level);
        write_be16_hevc(cll + 2u, params->hdr10_meta.max_pic_average_light_level);
        rc = hevc_sei_append_msg(sei_rbsp, sizeof(sei_rbsp), &pos, 144u, cll, sizeof(cll));
        if (rc != 0)
            return rc;
    }

    if (emit_vivid) {
        /* HDR Vivid (T/UWA 005.1 CUVA) user_data_registered_itu_t_t35 (SEI type 4):
         * country_code=0x26, terminal_provider_code=0x0004, provider_oriented_code=0x0005. */
        uint8_t cuva[5u + XRING_VPU_HEVC_ENC_MAX_EXT_CUVA_BYTES];
        size_t cuva_len = 0u;

        cuva[0] = 0x26u;
        cuva[1] = 0x00u;
        cuva[2] = 0x04u;
        cuva[3] = 0x00u;
        cuva[4] = 0x05u;
        if (params->vivid_meta.ext_cuva_len > 0u) {
            memcpy(cuva + 5u, params->vivid_meta.ext_cuva_payload,
                   params->vivid_meta.ext_cuva_len);
            cuva_len = 5u + params->vivid_meta.ext_cuva_len;
        } else {
            struct hevc_enc_bw cbw;
            hbw_init(&cbw, cuva + 5u, 16u);
            hbw_put_bits(&cbw, params->vivid_meta.system_start_code, 8u);
            hbw_put_bits(&cbw, params->vivid_meta.minimum_maxrgb, 12u);
            hbw_put_bits(&cbw, params->vivid_meta.average_maxrgb, 12u);
            hbw_put_bits(&cbw, params->vivid_meta.variance_maxrgb, 12u);
            hbw_put_bits(&cbw, params->vivid_meta.maximum_maxrgb, 12u);
            hbw_put_bit(&cbw, params->vivid_meta.tone_mapping_mode_flag ? 1u : 0u);
            hbw_put_bit(&cbw, params->vivid_meta.color_saturation_mapping_flag ? 1u : 0u);
            while ((cbw.bit_pos & 7u) != 0u)
                hbw_put_bit(&cbw, 0u);
            if (cbw.overflow)
                return -ENOSPC;
            cuva_len = 5u + (cbw.bit_pos >> 3);
        }
        rc = hevc_sei_append_msg(sei_rbsp, sizeof(sei_rbsp), &pos, 4u, cuva, cuva_len);
        if (rc != 0)
            return rc;
    }

    if (pos >= sizeof(sei_rbsp))
        return -ENOSPC;
    sei_rbsp[pos++] = 0x80u; /* rbsp_trailing_bits */

    return hevc_rbsp_to_annexb_nal(XRING_VPU_HEVC_NAL_PREFIX_SEI, 0u, 1u, true,
                                   sei_rbsp, pos, out_buf, out_cap, out_len);
}

XRING_VPU_API int xring_vpu_hevc_enc_emit_headers_annexb(
    const struct xring_vpu_hevc_enc_params *params,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len,
    size_t *opt_vps_len,
    size_t *opt_sps_len,
    size_t *opt_pps_len,
    size_t *opt_sei_len)
{
    struct xring_vpu_hevc_enc_buf_layout l;
    struct hevc_enc_bw bw;
    uint8_t rbsp[160];
    size_t rbsp_len = 0u;
    size_t vps_len = 0u;
    size_t sps_len = 0u;
    size_t pps_len = 0u;
    size_t sei_len = 0u;
    size_t pos = 0u;
    bool is10;
    bool emit_vui;
    int rc;

    if (out_len)
        *out_len = 0u;
    if (opt_vps_len)
        *opt_vps_len = 0u;
    if (opt_sps_len)
        *opt_sps_len = 0u;
    if (opt_pps_len)
        *opt_pps_len = 0u;
    if (opt_sei_len)
        *opt_sei_len = 0u;
    if (!params || !out_buf || !out_len)
        return -EINVAL;

    rc = xring_vpu_hevc_enc_calc_buf_layout(params, &l);
    if (rc != 0)
        return rc;
    is10 = (l.bit_depth == 10u);
    emit_vui = (params->hdr_mode != XRING_VPU_HEVC_HDR_NONE);

    /* 1. VPS (NAL=32, 00 00 00 01 40 01). */
    hbw_init(&bw, rbsp, sizeof(rbsp));
    hbw_put_bits(&bw, 0u, 4u);       /* vps_video_parameter_set_id = 0 */
    hbw_put_bit(&bw, 1u);            /* vps_base_layer_internal_flag = 1 */
    hbw_put_bit(&bw, 1u);            /* vps_base_layer_available_flag = 1 */
    hbw_put_bits(&bw, 0u, 6u);       /* vps_max_layers_minus1 = 0 */
    hbw_put_bits(&bw, 0u, 3u);       /* vps_max_sub_layers_minus1 = 0 */
    hbw_put_bit(&bw, 1u);            /* vps_temporal_id_nesting_flag = 1 */
    hbw_put_bits(&bw, 0xFFFFu, 16u); /* vps_reserved_0xffff_16bits */
    hbw_put_ptl(&bw, is10, l.level_idc);
    hbw_put_bit(&bw, 0u);            /* vps_sub_layer_ordering_info_present_flag = 0 */
    hbw_put_ue(&bw, 1u);             /* vps_max_dec_pic_buffering_minus1[0] = 1 */
    hbw_put_ue(&bw, 0u);             /* vps_max_num_reorder_pics[0] = 0 */
    hbw_put_ue(&bw, 0u);             /* vps_max_latency_increase_plus1[0] = 0 */
    hbw_put_bits(&bw, 0u, 6u);       /* vps_max_layer_id = 0 */
    hbw_put_ue(&bw, 0u);             /* vps_num_layer_sets_minus1 = 0 */
    hbw_put_bit(&bw, 0u);            /* vps_timing_info_present_flag = 0 */
    hbw_put_bit(&bw, 0u);            /* vps_extension_flag = 0 */
    rc = hbw_rbsp_trailing(&bw, &rbsp_len);
    if (rc != 0)
        return rc;
    rc = hevc_rbsp_to_annexb_nal(XRING_VPU_HEVC_NAL_VPS, 0u, 1u, true,
                                 rbsp, rbsp_len, out_buf + pos, out_cap - pos, &vps_len);
    if (rc != 0)
        return rc;
    pos += vps_len;

    /* 2. SPS (NAL=33, 00 00 00 01 42 01), field-by-field locked to VC9000E swreg[]. */
    hbw_init(&bw, rbsp, sizeof(rbsp));
    hbw_put_bits(&bw, 0u, 4u); /* sps_video_parameter_set_id = 0 */
    hbw_put_bits(&bw, 0u, 3u); /* sps_max_sub_layers_minus1 = 0 */
    hbw_put_bit(&bw, 1u);      /* sps_temporal_id_nesting_flag = 1 */
    hbw_put_ptl(&bw, is10, l.level_idc);
    hbw_put_ue(&bw, 0u);       /* sps_seq_parameter_set_id = 0 */
    hbw_put_ue(&bw, 1u);       /* chroma_format_idc = 1 (4:2:0) */
    hbw_put_ue(&bw, l.a8_width);
    hbw_put_ue(&bw, l.a8_height);
    if (l.conf_win_right != 0u || l.conf_win_bottom != 0u) {
        hbw_put_bit(&bw, 1u); /* conformance_window_flag */
        hbw_put_ue(&bw, 0u);  /* conf_win_left_offset */
        hbw_put_ue(&bw, l.conf_win_right);
        hbw_put_ue(&bw, 0u);  /* conf_win_top_offset */
        hbw_put_ue(&bw, l.conf_win_bottom);
    } else {
        hbw_put_bit(&bw, 0u);
    }
    hbw_put_ue(&bw, is10 ? 2u : 0u); /* bit_depth_luma_minus8 (matches r[38][25:24]) */
    hbw_put_ue(&bw, is10 ? 2u : 0u); /* bit_depth_chroma_minus8 (matches r[36][1:0]) */
    hbw_put_ue(&bw, 0u);             /* log2_max_pic_order_cnt_lsb_minus4 = 0 (r[277]) */
    hbw_put_bit(&bw, 0u);            /* sps_sub_layer_ordering_info_present_flag = 0 */
    hbw_put_ue(&bw, 1u);             /* sps_max_dec_pic_buffering_minus1[0] = 1 */
    hbw_put_ue(&bw, 0u);             /* sps_max_num_reorder_pics[0] = 0 */
    hbw_put_ue(&bw, 0u);             /* sps_max_latency_increase_plus1[0] = 0 */
    hbw_put_ue(&bw, 0u);             /* log2_min_luma_coding_block_size_minus3 = 0 (8x8) */
    hbw_put_ue(&bw, 3u);             /* log2_diff_max_min_luma_cb_size = 3 (64x64, r[4]) */
    hbw_put_ue(&bw, 0u);             /* log2_min_luma_transform_block_size_minus2 = 0 (4x4) */
    hbw_put_ue(&bw, params->max_trb_size); /* 2=16x16 or 3=32x32 (matches r[4][20:19]) */
    hbw_put_ue(&bw, params->depth_inter);  /* matches r[4][2:0] */
    hbw_put_ue(&bw, params->depth_intra);  /* matches r[4][5:3] */
    hbw_put_bit(&bw, 0u);            /* scaling_list_enabled_flag = 0 */
    hbw_put_bit(&bw, 0u);            /* amp_enabled_flag = 0 */
    hbw_put_bit(&bw, params->sao_enable ? 1u : 0u); /* matches r[4][6] & r[236][1:0] */
    hbw_put_bit(&bw, 0u);            /* pcm_enabled_flag = 0 */
    if (params->frame_is_p) {
        hbw_put_ue(&bw, 1u);  /* num_short_term_ref_pic_sets = 1 */
        hbw_put_ue(&bw, 1u);  /* num_negative_pics = 1 */
        hbw_put_ue(&bw, 0u);  /* num_positive_pics = 0 */
        hbw_put_ue(&bw, 0u);  /* delta_poc_s0_minus1[0] = 0 (-1) */
        hbw_put_bit(&bw, 1u); /* used_by_curr_pic_s0_flag[0] = 1 */
    } else {
        hbw_put_ue(&bw, 0u);  /* num_short_term_ref_pic_sets = 0 */
    }
    hbw_put_bit(&bw, 0u);            /* long_term_ref_pics_present_flag = 0 */
    hbw_put_bit(&bw, 0u);            /* sps_temporal_mvp_enabled_flag = 0 (r[237][0]=0) */
    hbw_put_bit(&bw, 0u);            /* strong_intra_smoothing_enabled_flag = 0 */
    hbw_put_bit(&bw, emit_vui ? 1u : 0u); /* vui_parameters_present_flag */
    if (emit_vui) {
        uint8_t prim = 1u;
        uint8_t trc = 1u;
        uint8_t mat = 1u;

        if (params->hdr_mode == XRING_VPU_HEVC_HDR_HDR10_PQ ||
            params->hdr_mode == XRING_VPU_HEVC_HDR_VIVID_PQ) {
            prim = 9u;  /* ITU-R BT.2020 */
            trc = 16u;  /* SMPTE ST 2084 PQ */
            mat = 9u;   /* BT.2020 NCL */
        } else if (params->hdr_mode == XRING_VPU_HEVC_HDR_HLG ||
                   params->hdr_mode == XRING_VPU_HEVC_HDR_VIVID_HLG) {
            prim = 9u;  /* ITU-R BT.2020 */
            trc = 18u;  /* ARIB STD-B67 HLG */
            mat = 9u;   /* BT.2020 NCL */
        }
        hbw_put_bit(&bw, 0u); /* aspect_ratio_info_present_flag */
        hbw_put_bit(&bw, 0u); /* overscan_info_present_flag */
        hbw_put_bit(&bw, 1u); /* video_signal_type_present_flag */
        hbw_put_bits(&bw, 5u, 3u); /* video_format = 5 (unspecified) */
        hbw_put_bit(&bw, params->full_range ? 1u : 0u);
        hbw_put_bit(&bw, 1u); /* colour_description_present_flag */
        hbw_put_bits(&bw, prim, 8u);
        hbw_put_bits(&bw, trc, 8u);
        hbw_put_bits(&bw, mat, 8u);
        if (params->chroma_loc_present) {
            hbw_put_bit(&bw, 1u);
            hbw_put_ue(&bw, params->chroma_loc_type);
            hbw_put_ue(&bw, params->chroma_loc_type);
        } else {
            hbw_put_bit(&bw, 0u);
        }
        hbw_put_bit(&bw, 0u); /* neutral_chroma_indication_flag */
        hbw_put_bit(&bw, 0u); /* field_seq_flag */
        hbw_put_bit(&bw, 0u); /* frame_field_info_present_flag */
        hbw_put_bit(&bw, 0u); /* default_display_window_flag */
        hbw_put_bit(&bw, 0u); /* vui_timing_info_present_flag */
        hbw_put_bit(&bw, 0u); /* bitstream_restriction_flag */
    }
    hbw_put_bit(&bw, 0u); /* sps_extension_present_flag */
    rc = hbw_rbsp_trailing(&bw, &rbsp_len);
    if (rc != 0) {
        memset(out_buf, 0, pos);
        return rc;
    }
    rc = hevc_rbsp_to_annexb_nal(XRING_VPU_HEVC_NAL_SPS, 0u, 1u, true,
                                 rbsp, rbsp_len, out_buf + pos, out_cap - pos, &sps_len);
    if (rc != 0) {
        memset(out_buf, 0, pos);
        return rc;
    }
    pos += sps_len;

    /* 3. PPS (NAL=34, 00 00 00 01 44 01). */
    hbw_init(&bw, rbsp, sizeof(rbsp));
    hbw_put_ue(&bw, 0u); /* pps_pic_parameter_set_id */
    hbw_put_ue(&bw, 0u); /* pps_seq_parameter_set_id */
    hbw_put_bit(&bw, 0u); /* dependent_slice_segments_enabled_flag */
    hbw_put_bit(&bw, 0u); /* output_flag_present_flag */
    hbw_put_bits(&bw, 0u, 3u); /* num_extra_slice_header_bits */
    hbw_put_bit(&bw, 0u); /* sign_data_hiding_enabled_flag */
    hbw_put_bit(&bw, 0u); /* cabac_init_present_flag (r[7][25]=0) */
    hbw_put_ue(&bw, 0u); /* num_ref_idx_l0_default_active_minus1 */
    hbw_put_ue(&bw, 0u); /* num_ref_idx_l1_default_active_minus1 */
    hbw_put_se(&bw, (int32_t)params->qp - 26); /* init_qp_minus26 (matches r[7][31:26]) */
    hbw_put_bit(&bw, 0u); /* constrained_intra_pred_flag */
    hbw_put_bit(&bw, 0u); /* transform_skip_enabled_flag */
    hbw_put_bit(&bw, 0u); /* cu_qp_delta_enabled_flag */
    hbw_put_se(&bw, 0);   /* pps_cb_qp_offset */
    hbw_put_se(&bw, 0);   /* pps_cr_qp_offset */
    hbw_put_bit(&bw, 0u); /* pps_slice_chroma_qp_offsets_present_flag */
    hbw_put_bit(&bw, 0u); /* weighted_pred_flag */
    hbw_put_bit(&bw, 0u); /* weighted_bipred_flag */
    hbw_put_bit(&bw, 0u); /* transquant_bypass_enabled_flag */
    hbw_put_bit(&bw, 0u); /* tiles_enabled_flag */
    hbw_put_bit(&bw, 0u); /* entropy_coding_sync_enabled_flag */
    hbw_put_bit(&bw, 1u); /* pps_loop_filter_across_slices_enabled_flag */
    hbw_put_bit(&bw, 1u); /* deblocking_filter_control_present_flag (r[5][8]=1) */
    hbw_put_bit(&bw, 1u); /* deblocking_filter_override_enabled_flag */
    hbw_put_bit(&bw, params->disable_deblock ? 1u : 0u); /* pps_deblocking_filter_disabled_flag */
    if (!params->disable_deblock) {
        hbw_put_se(&bw, 0); /* pps_beta_offset_div2 */
        hbw_put_se(&bw, 0); /* pps_tc_offset_div2 */
    }
    hbw_put_bit(&bw, 0u); /* pps_scaling_list_data_present_flag */
    hbw_put_bit(&bw, 0u); /* lists_modification_present_flag */
    hbw_put_ue(&bw, 0u);  /* log2_parallel_merge_level_minus2 */
    hbw_put_bit(&bw, 0u); /* slice_segment_header_extension_present_flag */
    hbw_put_bit(&bw, 0u); /* pps_extension_present_flag */
    rc = hbw_rbsp_trailing(&bw, &rbsp_len);
    if (rc != 0) {
        memset(out_buf, 0, pos);
        return rc;
    }
    rc = hevc_rbsp_to_annexb_nal(XRING_VPU_HEVC_NAL_PPS, 0u, 1u, true,
                                 rbsp, rbsp_len, out_buf + pos, out_cap - pos, &pps_len);
    if (rc != 0) {
        memset(out_buf, 0, pos);
        return rc;
    }
    pos += pps_len;

    /* 4. Optional PREFIX_SEI (HDR10 MDCV/CLL and/or HDR Vivid CUVA 005.1 T.35). */
    rc = xring_vpu_hevc_enc_emit_hdr_sei_annexb(params, out_buf + pos, out_cap - pos, &sei_len);
    if (rc != 0) {
        memset(out_buf, 0, pos);
        return rc;
    }
    pos += sei_len;

    *out_len = pos;
    if (opt_vps_len)
        *opt_vps_len = vps_len;
    if (opt_sps_len)
        *opt_sps_len = sps_len;
    if (opt_pps_len)
        *opt_pps_len = pps_len;
    if (opt_sei_len)
        *opt_sei_len = sei_len;
    return 0;
}

static int validate_hevc_enc_hw_bufs(const struct xring_vpu_hevc_enc_params *p,
                                     const struct xring_vpu_hevc_enc_buf_layout *l,
                                     const struct xring_vpu_hevc_enc_hw_bufs *b)
{
    uint64_t addrs[XRING_VPU_HEVC_ENC_DMA_BUF_COUNT + 2u];
    uint64_t sizes[XRING_VPU_HEVC_ENC_DMA_BUF_COUNT + 2u];
    uint64_t mins[XRING_VPU_HEVC_ENC_DMA_BUF_COUNT + 2u];
    bool     allow_zero[XRING_VPU_HEVC_ENC_DMA_BUF_COUNT + 2u];
    size_t count = XRING_VPU_HEVC_ENC_DMA_BUF_COUNT;
    size_t i;
    size_t j;

    if (!p || !l || !b)
        return -EINVAL;

    if (b->out_strm_limit < XRING_VPU_HEVC_ENC_MIN_STRM_BUF ||
        b->out_strm_limit > XRING_VPU_HEVC_ENC_MAX_STRM_BUF ||
        (size_t)b->out_strm_limit > b->out_strm_bytes ||
        (b->out_strm_limit & 7u) != 0u)
        return -EINVAL;
    if (b->out_strm_bytes > XRING_VPU_HEVC_ENC_MAX_STRM_BUF)
        return -EINVAL;

    memset(allow_zero, 0, sizeof(allow_zero));
    addrs[0] = b->in_y_iova;      sizes[0] = b->in_y_bytes;      mins[0] = l->in_y_bytes;
    addrs[1] = b->in_uv_iova;     sizes[1] = b->in_uv_bytes;     mins[1] = l->in_uv_bytes;
    addrs[2] = b->in_cr_iova;     sizes[2] = b->in_cr_bytes;     mins[2] = l->in_cr_guard_bytes;
    addrs[3] = b->out_strm_iova;  sizes[3] = b->out_strm_bytes;  mins[3] = l->out_strm_bytes;
    addrs[4] = b->size_tbl_iova;  sizes[4] = b->size_tbl_bytes;  mins[4] = l->size_tbl_bytes;
    addrs[5] = b->rec_y_iova;     sizes[5] = b->rec_y_bytes;     mins[5] = l->rec_y_bytes;
    addrs[6] = b->rec_c_iova;     sizes[6] = b->rec_c_bytes;     mins[6] = l->rec_c_bytes;
    addrs[7] = b->rec_4n_iova;    sizes[7] = b->rec_4n_bytes;    mins[7] = l->rec_4n_bytes;
    addrs[8] = b->tmp_coeff_iova; sizes[8] = b->tmp_coeff_bytes; mins[8] = l->tmp_coeff_bytes;
    allow_zero[8] = p->ab_tmp_coeff_zero;

    if (p->ab_tmp_coeff_zero && (b->tmp_coeff_iova != 0u || b->tmp_coeff_bytes != 0u))
        return -EINVAL;

    if (p->frame_is_p) {
        addrs[9] = b->ref_l0_y_iova;  sizes[9] = b->ref_l0_y_bytes;  mins[9] = l->rec_y_bytes;
        addrs[10] = b->ref_l0_c_iova; sizes[10] = b->ref_l0_c_bytes; mins[10] = l->rec_c_bytes;
        count = 11u;
    }

    for (i = 0u; i < count; i++) {
        int rc;
        if (allow_zero[i]) {
            if (addrs[i] == 0u && sizes[i] == 0u)
                continue;
            return -EINVAL;
        }
        if (sizes[i] < mins[i] || sizes[i] == 0u || sizes[i] > (uint64_t)HEVC_VENC_MAX_DMABUF_BYTES)
            return -EINVAL;
        rc = xring_vpu_addr64_validate(addrs[i], sizes[i], XRING_VPU_HEVC_ENC_IOVA_ALIGN, false);
        if (rc != 0)
            return rc;
    }

    for (i = 0u; i < count; i++) {
        if (allow_zero[i] && addrs[i] == 0u)
            continue;
        for (j = i + 1u; j < count; j++) {
            if (allow_zero[j] && addrs[j] == 0u)
                continue;
            if (i == 1u && j == 2u && addrs[1] == addrs[2] && sizes[1] == sizes[2])
                continue; /* Explicit full alias of unused semi-planar in_cr -> in_uv allowed */
            if (intervals_overlap_u64(addrs[i], sizes[i], addrs[j], sizes[j]))
                return -EINVAL;
        }
    }
    return 0;
}

XRING_VPU_API int xring_vpu_hevc_enc_build_swregs(const struct xring_vpu_hevc_enc_params *params,
                                                  const struct xring_vpu_hevc_enc_hw_bufs *bufs,
                                                  struct xring_vpu_hevc_enc_reg_image *out_regs)
{
    struct xring_vpu_hevc_enc_buf_layout l;
    uint32_t *r;
    uint32_t bd_m8;
    uint32_t rowlen;
    uint32_t i;
    int rc;

    if (out_regs)
        memset(out_regs, 0, sizeof(*out_regs));
    if (!params || !bufs || !out_regs)
        return -EINVAL;
    rc = xring_vpu_hevc_enc_calc_buf_layout(params, &l);
    if (rc != 0)
        return rc;
    rc = validate_hevc_enc_hw_bufs(params, &l, bufs);
    if (rc != 0)
        return rc;

    memset(out_regs, 0, sizeof(*out_regs));
    out_regs->layout = l;
    r = out_regs->swreg;
    bd_m8 = (l.bit_depth == 10u) ? 2u : 0u;

    /* swreg[1]: pre-clear RW1C IRQ bits (0x1fd) + timeout_int_en (bit 11). */
    r[1] = XRING_VPU_VENC_SWREG1_PRECLR_INIT |
           (params->route_bus_err_abn ? XRING_VPU_VENC_SWREG1_IRQ_TYPE_BUSERR : 0u);

    /* swreg[2]: identical 0x000000F0 default for NV12 and P010 (hw_id 0x90009100 inverts 0xF->0). */
    r[2] = (((uint32_t)params->strm_swap & 0xFu) << 12) |
           (((uint32_t)params->pic_swap & 0xFu) << 8) |
           (((uint32_t)params->roi_swap & 0xFu) << 4) |
           ((uint32_t)params->ctb_rc_swap & 0xFu);

    /* swreg[3]: clock gating + cu_info_swap defaults. */
    r[3] = HEVC_SWREG3_CLK_GATE_INIT;

    /* swreg[4]: codingMode=1 (HEVC), min_cb=0 (8x8), max_cb=3 (64x64 CTU), min_trb=0 (4x4),
     * max_trb_size (2=16x16 / 3=32x32), strmMode, saoEnable[6], depth_intra[5:3], depth_inter[2:0]. */
    r[4] = ((uint32_t)XRING_VPU_HEVC_ENC_MODE_HEVC << 29) |
           (3u << 23) |
           (((uint32_t)params->max_trb_size & 0x3u) << 19) |
           (((uint32_t)params->output_strm_mode & 0x1u) << 18) |
           (params->sao_enable ? (1u << 6) : 0u) |
           (((uint32_t)params->depth_intra & 0x7u) << 3) |
           ((uint32_t)params->depth_inter & 0x7u);

    /* swreg[5]: align8(w)/8 [31:22], align8(h)/8 [21:11], deblock_ovr[8]=1,
     * frame_coding_type[2:1] = 1 (I) or 0 (P), enc_e[0]=0 (triggered separately). */
    if ((l.a8_width >> 3) > 0x3FFu || (l.a8_height >> 3) > 0x7FFu)
        return -EINVAL;
    r[5] = ((l.a8_width >> 3) << 22) |
           ((l.a8_height >> 3) << 11) |
           (1u << 8) |
           (params->frame_is_p ? 0u : (1u << 1));
    out_regs->swreg5_trigger = r[5] | 1u;

    /* swreg[6]: deblock disable [25], nal_size_write [1] (OS4 VCEncStrmEncodeExt 0x80518 clears [19:18] on IDR). */
    r[6] = (params->disable_deblock ? (1u << 25) : 0u) |
           (params->nal_size_write ? 0x00000002u : 0x00000000u);

    /* swreg[7]: pic_init_qp[31:26] = qp, pic_qp[13:8] = qp. */
    r[7] = ((params->qp & 0x3Fu) << 26) | ((params->qp & 0x3Fu) << 8);

    /* Mandatory 64-bit DMA address pairs (HEVC skips H.264 colctbs r[114..117]). */
    if (xring_vpu_addr64_encode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT,
                                     59u, 8u, bufs->out_strm_iova,
                                     XRING_VPU_HEVC_ENC_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_encode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT,
                                     58u, 10u, bufs->size_tbl_iova,
                                     XRING_VPU_HEVC_ENC_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_encode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT,
                                     53u, 12u, bufs->in_y_iova,
                                     XRING_VPU_HEVC_ENC_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_encode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT,
                                     54u, 13u, bufs->in_uv_iova,
                                     XRING_VPU_HEVC_ENC_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_encode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT,
                                     55u, 14u, bufs->in_cr_iova,
                                     XRING_VPU_HEVC_ENC_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_encode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT,
                                     56u, 15u, bufs->rec_y_iova,
                                     XRING_VPU_HEVC_ENC_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_encode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT,
                                     57u, 16u, bufs->rec_c_iova,
                                     XRING_VPU_HEVC_ENC_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_encode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT,
                                     73u, 72u, bufs->rec_4n_iova,
                                     XRING_VPU_HEVC_ENC_IOVA_ALIGN, false) != 0)
        return -EINVAL;

    /* #338 Finding #5: TMP_COEFF 36 KiB DMA buffer in r[47] (MSB) / r[46] (LSB). */
    if (!params->ab_tmp_coeff_zero) {
        if (xring_vpu_addr64_encode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT,
                                         47u, 46u, bufs->tmp_coeff_iova,
                                         XRING_VPU_HEVC_ENC_IOVA_ALIGN, false) != 0)
            return -EINVAL;
    }

    /* Optional A/B #7 experimental P-frame L0 reference base addresses (pending silicon verify). */
    if (params->frame_is_p) {
        if (xring_vpu_addr64_encode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT,
                                         60u, 18u, bufs->ref_l0_y_iova,
                                         XRING_VPU_HEVC_ENC_IOVA_ALIGN, false) != 0 ||
            xring_vpu_addr64_encode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT,
                                         61u, 19u, bufs->ref_l0_c_iova,
                                         XRING_VPU_HEVC_ENC_IOVA_ALIGN, false) != 0)
            return -EINVAL;
    }

    /* swreg[9]: output_strm_buffer_limit (HW overwrites with coded bytes). */
    r[9] = bufs->out_strm_limit;

    /* Area / ROI disable coordinates (0xFF low bits). */
    r[23] = HEVC_SWREG23_25_DISABLE_LOW;
    r[24] = HEVC_SWREG23_25_DISABLE_LOW;
    r[25] = HEVC_SWREG23_25_DISABLE_LOW;

    /* HEVC intra size/mode cost factors (r[27] = 0xB1712CE0 differs from H.264). */
    r[26] = HEVC_SWREG26_INTRA_FACTORS;
    r[27] = HEVC_SWREG27_INTRA_FACTORS;

    /* #338 Finding #3: 10-bit depth split across r[36][1:0] (chroma) and r[38][25:24] (luma). */
    r[36] = bd_m8;

    /* swreg[38]: inputFmt[31:28], bitDepthLumaMinus8[25:24], rowlength[19:6] (0 if >=16384),
     * mod-8 xfill[5:4] and yfill[3:1]. */
    rowlen = (l.in_lu_reg_stride <= 0x3FFFu) ? l.in_lu_reg_stride : 0u;
    r[38] = (((uint32_t)l.hw_input_fmt & 0xFu) << 28) |
            ((bd_m8 & 0x3u) << 24) |
            ((rowlen & 0x3FFFu) << 6) |
            (((uint32_t)l.xfill & 0x3u) << 4) |
            (((uint32_t)l.yfill & 0x7u) << 1);

    /* swreg[44]: inputFmt[5:4] = 0 for NV12/NV21/P010/P010_VU.
     * swreg[45]: inputChromaSwap[27] = 1 for NV21 / P010_VU. */
    r[44] = 0u;
    r[45] = l.input_uv_swap ? (1u << 27) : 0u;

    /* swreg[81]: AXI max_burst = 16;
     * swreg[118]/swreg[121]: OS4 EncAsicControllerInit 0x3e00c..0x3e03c + VCEncSetSliceInfoCfg 0x3e290..0x3e2c4
     * + EncAsicFrameStart 0x3e860..0x3e8f4 (hw_build_sig==0x2115 sets bit[2]=1 -> r[118]=0x00C00007, r[121]=0x4000);
     * swreg[134][15:0]: reciprocal 16x16 MB area factor (on 64x64, mb_area=16 so
     * 0x100000/16=0x10000 truncates to 0x0000 in 16 bits, matching OS4 EncAsicFrameStart
     * 0x407e4..0x407fc); swreg[135]: HEVC bin cost (0x0D for codecFormat=0). */
    r[81] = HEVC_SWREG81_MAX_BURST_16;
    r[118] = params->ab_swreg118_legacy ? HEVC_SWREG118_LEGACY_PRECLR : HEVC_SWREG118_SLICE_INFO_O1;
    r[121] = params->ab_swreg118_legacy ? 0u : HEVC_SWREG121_SLICE_INFO_CFG;
    {
        uint32_t mb_area = (uint32_t)(((uint64_t)l.a64_width * (uint64_t)l.a64_height) >> 8);
        r[134] = (mb_area > 0u) ? ((0x100000u / mb_area) & 0xFFFFu) : 0u;
    }
    r[135] = HEVC_SWREG135_MEQN_BIN_COST;

    /* ROI1/2 abs QP + fixed QP min/max bounds. */
    r[170] = HEVC_SWREG170_171_ROI_ABS;
    r[171] = HEVC_SWREG170_171_ROI_ABS;
    r[172] = (params->qp & 0x3Fu) << 5;
    r[173] = ((params->qp & 0x3Fu) << 5) | HEVC_SWREG173_QPDELTA_RANGE;

    /* HEVC NAL control: r[190]=0 (no H.264 nal_ref_idc), r[191]=(nal_type<<26)|(tid=0<<23). */
    r[190] = 0u;
    r[191] = ((uint32_t)params->nal_unit_type & 0x3Fu) << 26;
    r[193] = (params->ab_r193_bit3 ? HEVC_SWREG193_HEVC_AB_BIT3 : HEVC_SWREG193_HEVC_DEFAULT) |
             ((((uint32_t)l.xfill >> 2) & 0x3u) << 6) |
             ((((uint32_t)l.yfill >> 3) & 0x3u) << 4);
    r[194] = params->ab_swreg194_h264 ? HEVC_SWREG194_AB_H264 : HEVC_SWREG194_HEVC_DEFAULT;
    r[195] = HEVC_SWREG195_AREA_MSB_DIS;
    r[196] = HEVC_SWREG196_CTB_ROWS_SYNC1;

    /* Mean threshold + HEVC CU/TU threshold defaults (r[202..207]). */
    r[201] = HEVC_SWREG201_MEAN_THR_5;
    r[202] = HEVC_SWREG202_204_HEVC_COST;
    r[203] = HEVC_SWREG202_204_HEVC_COST;
    r[204] = HEVC_SWREG202_204_HEVC_COST;
    r[205] = HEVC_SWREG205_HEVC_COST;
    r[206] = HEVC_SWREG206_HEVC_COST;
    r[207] = HEVC_SWREG207_HEVC_COST;

    /* IPCM1/2 disable coordinates (smart_skip_en=0) + input & tiled recon strides. */
    r[208] = HEVC_SWREG208_IPCM1_DIS;
    r[209] = HEVC_SWREG209_IPCM1_DIS;
    r[210] = (l.in_lu_reg_stride << 12) | HEVC_SWREG210_212_IPCM2_LOW;
    r[211] = (l.in_ch_reg_stride << 12) | HEVC_SWREG210_212_IPCM2_LOW;
    r[212] = (l.ref_lu_stride << 12) | HEVC_SWREG210_212_IPCM2_LOW;
    {
        uint32_t ds_reg = (params->ref_ds_lu_stride_override != 0u || params->ab_swreg213_auto)
                              ? l.ref_ds_lu_stride
                              : 0u;
        r[213] = (ds_reg << 14) | HEVC_SWREG213_IPCM2_BOT_LOW;
    }
    r[224] = params->ab_swreg224_zero ? 0u : HEVC_SWREG224_HEVC_MODE_CTRL;

    /* CRA_NUT (21) slice headers carry short_term_ref_pic_set_sps_flag; clear bit[13] when
     * SPS emits num_short_term_ref_pic_sets=0 (intra) to stay compliant with H.265 7.4.7.1. */
    r[236] = ((params->frame_is_p || params->nal_unit_type != XRING_VPU_HEVC_NAL_CRA_NUT)
                  ? HEVC_SWREG236_STRPS_SPS_FLAG
                  : 0u) |
             (params->sao_enable ? HEVC_SWREG236_SLICE_SAO_YC : 0u);
    r[237] = (l.ref_ch_stride << 12); /* sps_tmvp_enable[0] = 0 */

    r[244] = HEVC_SWREG244_ROI3_ABS;
    r[246] = HEVC_SWREG246_AXI_WR_OUT64;
    r[248] = HEVC_SWREG248_ROI4_ABS;
    r[249] = HEVC_SWREG249_MSB2_DIS;
    r[250] = HEVC_SWREG250_251_INIT;
    r[251] = HEVC_SWREG250_251_INIT;
    for (i = 252u; i <= 258u; i++)
        r[i] = HEVC_SWREG252_258_ROI3_7_DIS;
    /* Disable 32x32 TU whenever max_trb<=16x16 or intra frame (0x2115 intraTU32Enable=0). */
    r[259] = (params->frame_is_p && params->max_trb_size == 3u)
                 ? HEVC_SWREG252_258_ROI3_7_DIS
                 : HEVC_SWREG259_ROI8_TU32_DIS;
    r[260] = HEVC_SWREG260_ROI5_8_ABS;
    /* R6 H-2: default r[261]=0x00000400 & r[350]=0x00000000 (matching passing H.264 & OS4 num_tile_columns==0).
     * OS4 VCEncInit 0x66518..0x66568 + TileInfoConfig 0x8f144..0x8f1a8 + EncAsicFrameStart 0x40d04..0x40d88
     * prove r[261][31:19]=tileWidth (8px) and r[350][31:27]=tileId (5-bit, always 0 on single-tile frames);
     * opt-in --ab-swreg261-tilew restores OS4 TileInfoConfig(tile_id=0) r[261][31:19]=a8_w>>3 while keeping r[350]=0. */
    if (params->ab_swreg261_tilew) {
        r[261] = (((l.a8_width >> 3) & 0x1FFFu) << 19) | HEVC_SWREG261_AXI_RD_OUT64;
    } else {
        r[261] = HEVC_SWREG261_AXI_RD_OUT64;
    }
    r[350] = 0u;
    r[272] = HEVC_SWREG272_URGENT_DIS;
    r[277] = HEVC_SWREG277_LOG2_MAX_4;
    r[281] = HEVC_SWREG281_CHROMA_420;
    /* R6 H-1: OS4 VCEncInit 0x672b4 sets r[320]=0 by default; --ab-swreg320-clamp applies VSIAPIlog2i
     * clamp at nibble [19:16] (EncAsicFrameStart 0x40318..0x403f0); --ab-swreg320-raw7 writes 0x77777777. */
    if (params->ab_axi_align_mode == XRING_VPU_HEVC_ENC_AXI_ALIGN_CLAMP)
        r[320] = hevc_calc_clamped_swreg320(l.a8_width >> 3, l.bit_depth);
    else if (params->ab_axi_align_mode == XRING_VPU_HEVC_ENC_AXI_ALIGN_RAW7)
        r[320] = HEVC_SWREG320_AXI_OUT;
    else
        r[320] = 0u;

    return 0;
}

XRING_VPU_API int xring_vpu_hevc_enc_build_vcmd(const struct xring_vpu_hevc_enc_reg_image *regs,
                                                uint16_t main_off,
                                                uint64_t status_dst_iova,
                                                uint32_t vcmd_hw_ver,
                                                bool has_end_cmd,
                                                uint32_t *out_words,
                                                size_t max_words,
                                                size_t *out_word_count)
{
    struct xring_vpu_vcmd_builder b;
    bool leading_jmp = (!has_end_cmd && vcmd_hw_ver < XRING_VPU_VCMD_HW_VER_1_5_5);
    size_t prefix_words = leading_jmp ? 4u : 0u;
    size_t expect_words = has_end_cmd
                              ? XRING_VPU_HEVC_ENC_VCMD_END_WORDS
                              : (leading_jmp ? XRING_VPU_HEVC_ENC_VCMD_JMP_150_WORDS
                                             : XRING_VPU_HEVC_ENC_VCMD_JMP_155_WORDS);
    size_t total_words;
    int rc;

    if (!regs || !out_words || !out_word_count)
        return -EINVAL;
    *out_word_count = 0u;
    if (main_off == XRING_VPU_SUBMOD_NONE || main_off < HEVC_VENC_MIN_MAIN_SUBMOD_OFF ||
        (main_off & 0x3u) != 0u || main_off > 0xE000u)
        return -EINVAL;
    if ((vcmd_hw_ver >> 16) != XRING_VPU_VCMD_HW_ID)
        return -EINVAL;
    if ((regs->swreg[5] & 1u) != 0u || regs->swreg5_trigger != (regs->swreg[5] | 1u))
        return -EINVAL;
    if (((regs->swreg[4] >> 29) & 0x7u) != XRING_VPU_HEVC_ENC_MODE_HEVC)
        return -EINVAL;
    if (max_words < expect_words)
        return -ENOSPC;
    rc = xring_vpu_addr64_validate(status_dst_iova,
                                   (uint64_t)XRING_VPU_HEVC_ENC_STATUS_WORDS * 4u,
                                   4u, false);
    if (rc != 0)
        return rc;

    memset(out_words, 0, expect_words * sizeof(uint32_t));
    if (leading_jmp) {
        out_words[0] = XRING_VCMD_OPCODE_JMP;
        out_words[1] = 0u;
        out_words[2] = 0u;
        out_words[3] = 0u;
    }

    rc = xring_vpu_vcmd_init(&b, out_words + prefix_words, expect_words - prefix_words);
    if (rc != 0)
        return rc;

    /* Step 1: Prologue RREG(1, 0x0068). */
    rc = xring_vpu_vcmd_emit_rreg(&b, XRING_VCMD_REG_OFF_EXE_ID, 1u,
                                  HEVC_VENC_RREG_PLACEHOLDER_IOVA, XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;

    /* Step 3: Main WREG swreg[1..530] (count=530, enc_e=0). */
    rc = xring_vpu_vcmd_emit_wreg(&b, (uint32_t)main_off + 0x004u,
                                  &regs->swreg[1], XRING_VPU_HEVC_ENC_WREG_COUNT,
                                  XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;

    /* Step 4: Trigger WREG swreg[5] = swreg[5] | 1. */
    rc = xring_vpu_vcmd_emit_wreg1(&b, (uint32_t)main_off + 0x014u, regs->swreg5_trigger);
    if (rc != 0)
        return rc;

    /* Step 5: STALL waiting for VCE_FRAME_RDY_INT (0x0001). */
    rc = xring_vpu_vcmd_emit_stall(&b, 0u, XRING_VCMD_VCE_FRAME_RDY_INT);
    if (rc != 0)
        return rc;

    /* Step 6: Status readback RREG swreg[0..529] -> status_dst_iova. */
    rc = xring_vpu_vcmd_emit_rreg(&b, (uint32_t)main_off + 0x000u,
                                  XRING_VPU_HEVC_ENC_STATUS_WORDS,
                                  status_dst_iova, XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;

    /* Step 7: STOP_HW CLRINT swreg[5] mask 0xFFFFFFFE. */
    rc = xring_vpu_vcmd_emit_clrint(&b, XRING_VCMD_CLRINT_RW1C,
                                    (uint32_t)main_off + 0x014u, 0xFFFFFFFEu);
    if (rc != 0)
        return rc;

    /* Step 8: CLRINT x2 (swreg[1] 0x1004 & swreg[118] 0x11D8). */
    rc = xring_vpu_vcmd_emit_clrint(&b, XRING_VCMD_CLRINT_RW1C,
                                    (uint32_t)main_off + 0x004u, 0xFFFFFFFFu);
    if (rc != 0)
        return rc;
    rc = xring_vpu_vcmd_emit_clrint(&b, XRING_VCMD_CLRINT_RW1C,
                                    (uint32_t)main_off + 0x1D8u, 0xFFFFFFFFu);
    if (rc != 0)
        return rc;

    /* Step 9: Epilogue RREG(27, 0x0000). */
    rc = xring_vpu_vcmd_emit_rreg(&b, 0x0000u, XRING_VCMD_REG_NUM_READ,
                                  HEVC_VENC_RREG_PLACEHOLDER_IOVA, XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;

    /* Step 10: END (has_end_cmd=1) or JMP (has_end_cmd=0). */
    if (has_end_cmd)
        rc = xring_vpu_vcmd_emit_end(&b);
    else
        rc = xring_vpu_vcmd_emit_jmp(&b, 0u, 0u, 0u, 0u, 0u);
    if (rc != 0)
        return rc;

    total_words = prefix_words + b.len_words;
    if (total_words != expect_words)
        return -EIO;

    if (has_end_cmd) {
        rc = xring_vpu_vcmd_validate_stream(
            out_words, total_words,
            XRING_VCMD_VAL_REQUIRE_END | XRING_VCMD_VAL_REQUIRE_ZERO_PAD |
                XRING_VCMD_VAL_STRICT_IOVA,
            NULL);
        if (rc != 0)
            return rc;
        rc = xring_vpu_vcmd_verify_kernel_v150_framing(out_words, total_words, true);
        if (rc != 0)
            return rc;
    } else if (leading_jmp) {
        rc = xring_vpu_vcmd_verify_kernel_v150_framing(out_words, total_words, false);
        if (rc != 0)
            return rc;
    } else {
        rc = xring_vpu_vcmd_validate_stream(
            out_words, total_words,
            XRING_VCMD_VAL_REQUIRE_END | XRING_VCMD_VAL_REQUIRE_ZERO_PAD |
                XRING_VCMD_VAL_STRICT_IOVA,
            NULL);
        if (rc != 0)
            return rc;
    }

    *out_word_count = total_words;
    return 0;
}

static bool hevc_find_sc_at(const uint8_t *buf, size_t len, size_t off, size_t *out_sc_len)
{
    if (off + 4u <= len &&
        buf[off] == 0x00u && buf[off + 1u] == 0x00u &&
        buf[off + 2u] == 0x00u && buf[off + 3u] == 0x01u) {
        *out_sc_len = 4u;
        return true;
    }
    if (off + 3u <= len &&
        buf[off] == 0x00u && buf[off + 1u] == 0x00u && buf[off + 2u] == 0x01u) {
        *out_sc_len = 3u;
        return true;
    }
    return false;
}

/* Strict ITU-T H.265 7.4.1 EBSP check: forbid unescaped 00 00 00/01/02 and bad 00 00 03 xx. */
static bool hevc_ebsp_body_valid(const uint8_t *body, size_t len, bool allow_trailing_zeros)
{
    size_t eff_len = len;
    size_t i;
    uint32_t zeros = 0u;

    if (!body || len == 0u)
        return false;
    if (allow_trailing_zeros) {
        while (eff_len > 0u && body[eff_len - 1u] == 0x00u)
            eff_len--;
        if (eff_len == 0u)
            return false;
    }
    for (i = 0u; i < eff_len; i++) {
        uint8_t b = body[i];
        if (zeros >= 2u) {
            if (b <= 0x02u)
                return false;
            if (b == 0x03u) {
                if (i + 1u >= eff_len || body[i + 1u] > 0x03u)
                    return false;
                zeros = 0u;
                continue;
            }
        }
        zeros = (b == 0x00u) ? (zeros + 1u) : 0u;
    }
    return true;
}

XRING_VPU_API int xring_vpu_hevc_enc_assemble_annexb(const uint8_t *headers,
                                                     size_t headers_len,
                                                     const uint8_t *hw_slice,
                                                     size_t hw_slice_len,
                                                     size_t hw_buf_limit,
                                                     uint8_t **out_annexb,
                                                     size_t *out_annexb_len,
                                                     bool *opt_sc_inserted)
{
    size_t pos = 0u;
    size_t sc_len = 0u;
    bool has_vps = false;
    bool has_sps = false;
    bool has_pps = false;
    bool has_sc = false;
    size_t slice_sc = 0u;
    uint8_t b0;
    uint8_t b1;
    uint8_t nt;
    uint8_t tid_p1;
    size_t total;
    uint8_t *out;

    if (out_annexb)
        *out_annexb = NULL;
    if (out_annexb_len)
        *out_annexb_len = 0u;
    if (opt_sc_inserted)
        *opt_sc_inserted = false;
    if (!headers || headers_len < 18u || !hw_slice || hw_slice_len < 3u ||
        !out_annexb || !out_annexb_len)
        return -EINVAL;
    if (hw_buf_limit == 0u || hw_slice_len > hw_buf_limit ||
        hw_buf_limit > XRING_VPU_HEVC_ENC_MAX_STRM_BUF)
        return -EOVERFLOW;

    /* Strictly scan headers: require leading VPS, valid SPS, valid PPS, optional PREFIX_SEI/AUD. */
    if (!hevc_find_sc_at(headers, headers_len, 0u, &sc_len))
        return -EBADMSG;
    while (pos < headers_len) {
        size_t nal_start;
        size_t next_pos;
        uint8_t h0;
        uint8_t h1;
        uint8_t hnt;
        uint8_t htid;

        if (!hevc_find_sc_at(headers, headers_len, pos, &sc_len))
            return -EBADMSG;
        nal_start = pos + sc_len;
        if (nal_start + 3u > headers_len)
            return -EBADMSG;
        next_pos = nal_start + 2u;
        while (next_pos < headers_len) {
            size_t tmp_sc = 0u;
            if (hevc_find_sc_at(headers, headers_len, next_pos, &tmp_sc))
                break;
            next_pos++;
        }
        if (next_pos <= nal_start + 2u)
            return -EBADMSG;
        if (!hevc_ebsp_body_valid(headers + nal_start + 2u, next_pos - (nal_start + 2u), false))
            return -EBADMSG;

        h0 = headers[nal_start];
        h1 = headers[nal_start + 1u];
        if ((h0 & 0x80u) != 0u)
            return -EBADMSG;
        hnt = (uint8_t)((h0 >> 1) & 0x3Fu);
        htid = (uint8_t)(h1 & 0x07u);
        if (htid == 0u)
            return -EBADMSG;

        if (pos == 0u && hnt != XRING_VPU_HEVC_NAL_VPS)
            return -EBADMSG;
        if (hnt == XRING_VPU_HEVC_NAL_VPS)
            has_vps = true;
        else if (hnt == XRING_VPU_HEVC_NAL_SPS)
            has_sps = true;
        else if (hnt == XRING_VPU_HEVC_NAL_PPS)
            has_pps = true;
        else if (hnt != XRING_VPU_HEVC_NAL_PREFIX_SEI &&
                 hnt != XRING_VPU_HEVC_NAL_AUD)
            return -EBADMSG;
        pos = next_pos;
    }
    if (!has_vps || !has_sps || !has_pps)
        return -EBADMSG;

    /* Validate hardware slice NAL header (either Annex-B start code or raw 2-byte HEVC NAL). */
    if (hevc_find_sc_at(hw_slice, hw_slice_len, 0u, &slice_sc)) {
        has_sc = true;
        if (slice_sc + 3u > hw_slice_len)
            return -EBADMSG;
        b0 = hw_slice[slice_sc];
        b1 = hw_slice[slice_sc + 1u];
        if (!hevc_ebsp_body_valid(hw_slice + slice_sc + 2u, hw_slice_len - (slice_sc + 2u), true))
            return -EBADMSG;
    } else {
        has_sc = false;
        b0 = hw_slice[0];
        b1 = hw_slice[1];
        if (!hevc_ebsp_body_valid(hw_slice + 2u, hw_slice_len - 2u, true))
            return -EBADMSG;
    }
    if ((b0 & 0x80u) != 0u)
        return -EBADMSG;
    nt = (uint8_t)((b0 >> 1) & 0x3Fu);
    tid_p1 = (uint8_t)(b1 & 0x07u);
    if (tid_p1 == 0u)
        return -EBADMSG;
    /* Accept VCL IRAP (19=IDR_W_RADL, 20=IDR_N_LP, 21=CRA) or TRAIL_R(1)/TSA_R(3). */
    if (nt != XRING_VPU_HEVC_NAL_IDR_W_RADL &&
        nt != XRING_VPU_HEVC_NAL_IDR_N_LP &&
        nt != XRING_VPU_HEVC_NAL_CRA_NUT &&
        nt != XRING_VPU_HEVC_NAL_TRAIL_R &&
        nt != XRING_VPU_HEVC_NAL_TSA_R)
        return -EBADMSG;

    if (headers_len > SIZE_MAX - hw_slice_len - (has_sc ? 0u : 4u))
        return -EOVERFLOW;
    total = headers_len + hw_slice_len + (has_sc ? 0u : 4u);
    out = (uint8_t *)malloc(total);
    if (!out)
        return -ENOMEM;

    memcpy(out, headers, headers_len);
    pos = headers_len;
    if (!has_sc) {
        out[pos++] = 0x00u;
        out[pos++] = 0x00u;
        out[pos++] = 0x00u;
        out[pos++] = 0x01u;
    }
    memcpy(out + pos, hw_slice, hw_slice_len);

    *out_annexb = out;
    *out_annexb_len = total;
    if (opt_sc_inserted)
        *opt_sc_inserted = !has_sc;
    return 0;
}

/* =========================================================================
 * Part 2: Spec-Compliant ITU-T H.265 CABAC IDR Slice & Test Input Synth
 * ========================================================================= */

struct hevc_cabac_ctx {
    uint8_t state;
    uint8_t mps;
};

struct hevc_cabac_enc {
    uint32_t              low;
    uint32_t              range;
    uint32_t              outstanding;
    bool                  first_bit;
    struct hevc_enc_bw    bw;
    struct hevc_cabac_ctx ctx_sao_merge;
    struct hevc_cabac_ctx ctx_sao_type;
    struct hevc_cabac_ctx ctx_split_cu[3];
    struct hevc_cabac_ctx ctx_part_mode;
    struct hevc_cabac_ctx ctx_prev_intra;
    struct hevc_cabac_ctx ctx_chroma_mode;
    struct hevc_cabac_ctx ctx_split_tf[3];
    struct hevc_cabac_ctx ctx_cbf_luma[2];
    struct hevc_cabac_ctx ctx_cbf_cbcr[4];
    uint32_t              a8_w;
    uint32_t              a8_h;
    uint32_t              max_tb_log2;
    uint32_t              depth_intra;
    uint32_t              ctu_x;
    uint32_t              ctu_y;
    uint8_t               above_depth[XRING_VPU_HEVC_ENC_MAX_DIM / 8u];
    uint8_t               left_depth[8];
    uint8_t               ctu_depth[8][8];
};

static struct hevc_cabac_ctx hevc_cabac_init_ctx(uint8_t init_val, uint32_t qp)
{
    struct hevc_cabac_ctx c;
    int32_t slope = (int32_t)(init_val >> 4);
    int32_t off = (int32_t)(init_val & 15u);
    int32_t m = slope * 5 - 45;
    int32_t n = (off << 3) - 16;
    int32_t qp_c = (qp > 51u) ? 51 : (int32_t)qp;
    int32_t pre = ((m * qp_c) >> 4) + n;

    if (pre < 1)
        pre = 1;
    else if (pre > 126)
        pre = 126;
    if (pre <= 63) {
        c.state = (uint8_t)(63 - pre);
        c.mps = 0u;
    } else {
        c.state = (uint8_t)(pre - 64);
        c.mps = 1u;
    }
    return c;
}

static void cabac_put_bit_plus_follow(struct hevc_cabac_enc *e, uint32_t b)
{
    if (e->first_bit) {
        e->first_bit = false;
    } else {
        hbw_put_bit(&e->bw, b);
    }
    while (e->outstanding > 0u) {
        hbw_put_bit(&e->bw, 1u - (b & 1u));
        e->outstanding--;
    }
}

static void cabac_renorm(struct hevc_cabac_enc *e)
{
    while (e->range < 256u) {
        if (e->low < 256u) {
            cabac_put_bit_plus_follow(e, 0u);
        } else if (e->low >= 512u) {
            e->low -= 512u;
            cabac_put_bit_plus_follow(e, 1u);
        } else {
            e->low -= 256u;
            e->outstanding++;
        }
        e->range <<= 1;
        e->low <<= 1;
    }
}

static void cabac_enc_bin(struct hevc_cabac_enc *e, struct hevc_cabac_ctx *ctx, uint32_t bin)
{
    uint32_t q_idx = (e->range >> 6) & 3u;
    uint32_t r_lps = hevc_range_tab_lps[ctx->state][q_idx];

    e->range -= r_lps;
    if ((bin & 1u) != ctx->mps) {
        e->low += e->range;
        e->range = r_lps;
        if (ctx->state == 0u)
            ctx->mps = (uint8_t)(1u - ctx->mps);
        ctx->state = hevc_trans_idx_lps[ctx->state];
    } else if (ctx->state < 62u) {
        ctx->state++;
    }
    cabac_renorm(e);
}

static void cabac_enc_bypass(struct hevc_cabac_enc *e, uint32_t bin)
{
    e->low <<= 1;
    if ((bin & 1u) != 0u)
        e->low += e->range;
    if (e->low >= 1024u) {
        cabac_put_bit_plus_follow(e, 1u);
        e->low -= 1024u;
    } else if (e->low < 512u) {
        cabac_put_bit_plus_follow(e, 0u);
    } else {
        e->low -= 512u;
        e->outstanding++;
    }
}

static void cabac_enc_terminate(struct hevc_cabac_enc *e, uint32_t bin)
{
    e->range -= 2u;
    if ((bin & 1u) != 0u) {
        e->low += e->range;
        e->range = 2u;
        cabac_renorm(e);
        cabac_put_bit_plus_follow(e, (e->low >> 9) & 1u);
        hbw_put_bit(&e->bw, (e->low >> 8) & 1u);
        hbw_put_bit(&e->bw, 1u); /* rbsp_stop_one_bit */
        while ((e->bw.bit_pos & 7u) != 0u)
            hbw_put_bit(&e->bw, 0u);
    } else {
        cabac_renorm(e);
    }
}

static uint8_t cabac_get_depth(const struct hevc_cabac_enc *e, uint32_t bx, uint32_t by)
{
    uint32_t ctu_bx0 = e->ctu_x >> 3;
    uint32_t ctu_by0 = e->ctu_y >> 3;

    if (by < ctu_by0)
        return e->above_depth[bx];
    if (bx < ctu_bx0)
        return e->left_depth[by - ctu_by0];
    return e->ctu_depth[by - ctu_by0][bx - ctu_bx0];
}

static void cabac_encode_tu_tree(struct hevc_cabac_enc *e,
                                 uint32_t x0,
                                 uint32_t y0,
                                 uint32_t log2_sz,
                                 uint32_t td)
{
    bool split_tf;

    if (e->bw.overflow)
        return;
    if (log2_sz <= e->max_tb_log2 && log2_sz > 2u && td < e->depth_intra) {
        uint32_t ctx_idx = (log2_sz <= 5u) ? (5u - log2_sz) : 0u;
        cabac_enc_bin(e, &e->ctx_split_tf[ctx_idx], 0u);
        split_tf = false;
    } else {
        split_tf = (log2_sz > e->max_tb_log2);
    }

    /* Emit cbf_cb=0, cbf_cr=0 at trafoDepth==0 so deeper TUs never code chroma CBFs. */
    if (log2_sz > 2u && td == 0u) {
        cabac_enc_bin(e, &e->ctx_cbf_cbcr[0], 0u);
        cabac_enc_bin(e, &e->ctx_cbf_cbcr[0], 0u);
    }

    if (split_tf) {
        uint32_t half = 1u << (log2_sz - 1u);
        cabac_encode_tu_tree(e, x0, y0, log2_sz - 1u, td + 1u);
        cabac_encode_tu_tree(e, x0 + half, y0, log2_sz - 1u, td + 1u);
        cabac_encode_tu_tree(e, x0, y0 + half, log2_sz - 1u, td + 1u);
        cabac_encode_tu_tree(e, x0 + half, y0 + half, log2_sz - 1u, td + 1u);
    } else {
        cabac_enc_bin(e, &e->ctx_cbf_luma[(td == 0u) ? 1u : 0u], 0u);
    }
}

static void cabac_encode_qt(struct hevc_cabac_enc *e,
                            uint32_t x0,
                            uint32_t y0,
                            uint32_t log2_sz,
                            uint32_t depth)
{
    uint32_t sz = 1u << log2_sz;
    bool split;

    if (e->bw.overflow)
        return;
    if (x0 + sz <= e->a8_w && y0 + sz <= e->a8_h && log2_sz > 3u) {
        uint32_t bx = x0 >> 3;
        uint32_t by = y0 >> 3;
        uint32_t inc = 0u;

        if (bx > 0u && cabac_get_depth(e, bx - 1u, by) > depth)
            inc++;
        if (by > 0u && cabac_get_depth(e, bx, by - 1u) > depth)
            inc++;
        cabac_enc_bin(e, &e->ctx_split_cu[inc], 0u);
        split = false;
    } else {
        split = (log2_sz > 3u);
    }

    if (split) {
        uint32_t half = sz >> 1;
        cabac_encode_qt(e, x0, y0, log2_sz - 1u, depth + 1u);
        if (x0 + half < e->a8_w)
            cabac_encode_qt(e, x0 + half, y0, log2_sz - 1u, depth + 1u);
        if (y0 + half < e->a8_h)
            cabac_encode_qt(e, x0, y0 + half, log2_sz - 1u, depth + 1u);
        if (x0 + half < e->a8_w && y0 + half < e->a8_h)
            cabac_encode_qt(e, x0 + half, y0 + half, log2_sz - 1u, depth + 1u);
    } else {
        uint32_t lx = (x0 - e->ctu_x) >> 3;
        uint32_t ly = (y0 - e->ctu_y) >> 3;
        uint32_t cnt = sz >> 3;
        uint32_t dy;
        uint32_t dx;

        for (dy = 0u; dy < cnt; dy++) {
            for (dx = 0u; dx < cnt; dx++)
                e->ctu_depth[ly + dy][lx + dx] = (uint8_t)depth;
        }
        if (log2_sz == 3u)
            cabac_enc_bin(e, &e->ctx_part_mode, 1u); /* PART_2Nx2N */
        cabac_enc_bin(e, &e->ctx_prev_intra, 1u);    /* prev_intra_luma_pred_flag = 1 */
        cabac_enc_bypass(e, 0u);                     /* mpm_idx = 0 (Planar/DC) */
        cabac_enc_bin(e, &e->ctx_chroma_mode, 0u);   /* intra_chroma_pred_mode = 4 (DM) */
        cabac_encode_tu_tree(e, x0, y0, log2_sz, 0u);
    }
}

XRING_VPU_API int xring_vpu_hevc_enc_synth_mock_idr_slice(
    const struct xring_vpu_hevc_enc_params *params,
    bool include_start_code,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len)
{
    struct xring_vpu_hevc_enc_buf_layout l;
    struct hevc_cabac_enc *enc = NULL;
    uint8_t *rbsp = NULL;
    size_t rbsp_cap;
    size_t hdr_bytes = 0u;
    size_t cabac_bytes = 0u;
    uint32_t ctb_w;
    uint32_t ctb_h;
    uint32_t total_ctb;
    uint32_t cy;
    uint32_t cx;
    uint32_t done = 0u;
    int rc;

    if (out_len)
        *out_len = 0u;
    if (!params || !out_buf || !out_len)
        return -EINVAL;
    rc = xring_vpu_hevc_enc_calc_buf_layout(params, &l);
    if (rc != 0)
        return rc;
    if (params->frame_is_p)
        return -ENOTSUP;

    ctb_w = (l.a8_width + 63u) >> 6;
    ctb_h = (l.a8_height + 63u) >> 6;
    total_ctb = ctb_w * ctb_h;
    /* Worst-case RBSP size: slice header (~16 B) + ~48 B/CTU (conservative upper bound). */
    rbsp_cap = 64u + (size_t)total_ctb * 64u;
    if (rbsp_cap > XRING_VPU_HEVC_ENC_MAX_STRM_BUF)
        return -EOVERFLOW;

    rbsp = (uint8_t *)calloc(1u, rbsp_cap);
    enc = (struct hevc_cabac_enc *)calloc(1u, sizeof(*enc));
    if (!rbsp || !enc) {
        free(rbsp);
        free(enc);
        return -ENOMEM;
    }

    /* 1. Slice segment header (matches SPS/PPS generated by emit_headers_annexb). */
    hbw_init(&enc->bw, rbsp, rbsp_cap);
    hbw_put_bit(&enc->bw, 1u); /* first_slice_segment_in_pic_flag = 1 */
    hbw_put_bit(&enc->bw, 0u); /* no_output_of_prior_pics_flag = 0 (IRAP 16..23) */
    hbw_put_ue(&enc->bw, 0u);  /* slice_pic_parameter_set_id = 0 */
    hbw_put_ue(&enc->bw, 2u);  /* slice_type = 2 (I) */
    if (params->nal_unit_type != XRING_VPU_HEVC_NAL_IDR_W_RADL &&
        params->nal_unit_type != XRING_VPU_HEVC_NAL_IDR_N_LP) {
        /* Non-IDR IRAP (e.g. CRA_NUT=21) requires POC LSB (4 bits) + inline empty ST-RPS. */
        hbw_put_bits(&enc->bw, 0u, 4u); /* slice_pic_order_cnt_lsb (log2_max_poc=4) */
        hbw_put_bit(&enc->bw, 0u);      /* short_term_ref_pic_set_sps_flag = 0 */
        hbw_put_ue(&enc->bw, 0u);       /* num_negative_pics = 0 */
        hbw_put_ue(&enc->bw, 0u);       /* num_positive_pics = 0 */
    }
    if (params->sao_enable) {
        hbw_put_bit(&enc->bw, 1u); /* slice_sao_luma_flag */
        hbw_put_bit(&enc->bw, 1u); /* slice_sao_chroma_flag */
    }
    hbw_put_se(&enc->bw, 0);   /* slice_qp_delta = 0 */
    hbw_put_bit(&enc->bw, 0u); /* deblocking_filter_override_flag = 0 */
    if (params->sao_enable || !params->disable_deblock)
        hbw_put_bit(&enc->bw, 1u); /* slice_loop_filter_across_slices_enabled_flag */
    rc = hbw_rbsp_trailing(&enc->bw, &hdr_bytes);
    if (rc != 0)
        goto out;

    /* 2. CABAC slice_segment_data (ITU-T H.265 Table 9-4 I-slice init values). */
    enc->low = 0u;
    enc->range = 510u;
    enc->outstanding = 0u;
    enc->first_bit = true;
    hbw_init(&enc->bw, rbsp + hdr_bytes, rbsp_cap - hdr_bytes);
    enc->ctx_sao_merge = hevc_cabac_init_ctx(153u, params->qp);
    enc->ctx_sao_type = hevc_cabac_init_ctx(200u, params->qp);
    enc->ctx_split_cu[0] = hevc_cabac_init_ctx(139u, params->qp);
    enc->ctx_split_cu[1] = hevc_cabac_init_ctx(141u, params->qp);
    enc->ctx_split_cu[2] = hevc_cabac_init_ctx(157u, params->qp);
    enc->ctx_part_mode = hevc_cabac_init_ctx(184u, params->qp);
    enc->ctx_prev_intra = hevc_cabac_init_ctx(184u, params->qp);
    enc->ctx_chroma_mode = hevc_cabac_init_ctx(63u, params->qp);
    enc->ctx_split_tf[0] = hevc_cabac_init_ctx(153u, params->qp);
    enc->ctx_split_tf[1] = hevc_cabac_init_ctx(138u, params->qp);
    enc->ctx_split_tf[2] = hevc_cabac_init_ctx(138u, params->qp);
    enc->ctx_cbf_luma[0] = hevc_cabac_init_ctx(111u, params->qp);
    enc->ctx_cbf_luma[1] = hevc_cabac_init_ctx(141u, params->qp);
    enc->ctx_cbf_cbcr[0] = hevc_cabac_init_ctx(94u, params->qp);
    enc->ctx_cbf_cbcr[1] = hevc_cabac_init_ctx(138u, params->qp);
    enc->ctx_cbf_cbcr[2] = hevc_cabac_init_ctx(182u, params->qp);
    enc->ctx_cbf_cbcr[3] = hevc_cabac_init_ctx(154u, params->qp);
    enc->a8_w = l.a8_width;
    enc->a8_h = l.a8_height;
    enc->max_tb_log2 = 2u + (uint32_t)params->max_trb_size;
    enc->depth_intra = params->depth_intra;

    for (cy = 0u; cy < ctb_h; cy++) {
        memset(enc->left_depth, 0, sizeof(enc->left_depth));
        for (cx = 0u; cx < ctb_w; cx++) {
            uint32_t bx0 = cx << 3;
            uint32_t dy;
            uint32_t dx;

            enc->ctu_x = cx << 6;
            enc->ctu_y = cy << 6;
            memset(enc->ctu_depth, 0, sizeof(enc->ctu_depth));

            if (params->sao_enable) {
                if (cx > 0u)
                    cabac_enc_bin(enc, &enc->ctx_sao_merge, 0u);
                if (cy > 0u)
                    cabac_enc_bin(enc, &enc->ctx_sao_merge, 0u);
                cabac_enc_bin(enc, &enc->ctx_sao_type, 0u); /* luma off */
                cabac_enc_bin(enc, &enc->ctx_sao_type, 0u); /* chroma off */
            }
            cabac_encode_qt(enc, enc->ctu_x, enc->ctu_y, 6u, 0u);
            done++;
            cabac_enc_terminate(enc, (done == total_ctb) ? 1u : 0u);
            if (enc->bw.overflow) {
                rc = -ENOSPC;
                goto out;
            }

            /* Update left edge (col 7 of this CTU) and bottom edge (row 7 into above_depth). */
            for (dy = 0u; dy < 8u; dy++)
                enc->left_depth[dy] = enc->ctu_depth[dy][7];
            for (dx = 0u; dx < 8u && (bx0 + dx) < (l.a8_width >> 3); dx++)
                enc->above_depth[bx0 + dx] = enc->ctu_depth[7][dx];
        }
    }

    cabac_bytes = enc->bw.bit_pos >> 3;
    rc = hevc_rbsp_to_annexb_nal(params->nal_unit_type, 0u, 1u, include_start_code,
                                 rbsp, hdr_bytes + cabac_bytes, out_buf, out_cap, out_len);

out:
    free(rbsp);
    free(enc);
    return rc;
}

XRING_VPU_API int xring_vpu_hevc_enc_synth_input_pattern(uint32_t width,
                                                         uint32_t height,
                                                         enum xring_vpu_hevc_enc_pix_fmt pix_fmt,
                                                         uint32_t seed,
                                                         uint8_t *out_buf,
                                                         size_t out_cap,
                                                         size_t *out_len)
{
    bool is10;
    uint64_t need;
    uint32_t y;
    uint32_t x;

    if (out_len)
        *out_len = 0u;
    if (!out_buf || !out_len || !hevc_pix_fmt_valid(pix_fmt))
        return -EINVAL;
    if (width < XRING_VPU_HEVC_ENC_MIN_DIM || width > XRING_VPU_HEVC_ENC_MAX_DIM ||
        height < XRING_VPU_HEVC_ENC_MIN_DIM || height > XRING_VPU_HEVC_ENC_MAX_DIM ||
        (width & 1u) != 0u || (height & 1u) != 0u)
        return -EINVAL;

    is10 = hevc_pix_fmt_is_10bit(pix_fmt);
    need = ((uint64_t)width * (uint64_t)height * 3u * (is10 ? 2u : 1u)) / 2u;
    if (need > (uint64_t)SIZE_MAX)
        return -EOVERFLOW;
    if (out_cap < (size_t)need)
        return -ENOSPC;

    if (!is10) {
        uint8_t *uv = out_buf + (size_t)width * (size_t)height;
        bool swap_uv = hevc_pix_fmt_is_uv_swap(pix_fmt);

        for (y = 0u; y < height; y++) {
            uint8_t *row = out_buf + (size_t)y * (size_t)width;
            for (x = 0u; x < width; x++) {
                uint32_t tile = (((x >> 3) ^ (y >> 3)) & 1u) ? 40u : 0u;
                row[x] = (uint8_t)(16u + ((x * 3u + y * 5u + seed * 17u + tile) % 219u));
            }
        }
        for (y = 0u; y < height / 2u; y++) {
            uint8_t *row = uv + (size_t)y * (size_t)width;
            for (x = 0u; x < width; x += 2u) {
                uint8_t cb = (uint8_t)(16u + ((x + y * 3u + seed * 11u) % 224u));
                uint8_t cr = (uint8_t)(16u + ((x * 2u + y + seed * 13u + 64u) % 224u));
                row[x + 0u] = swap_uv ? cr : cb;
                row[x + 1u] = swap_uv ? cb : cr;
            }
        }
    } else {
        uint8_t *uv = out_buf + (size_t)width * (size_t)height * 2u;
        bool swap_uv = hevc_pix_fmt_is_uv_swap(pix_fmt);

        /* P010LE: 10-bit sample in bits [15:6], low 6 bits strictly 0 (limited range 64..940). */
        for (y = 0u; y < height; y++) {
            uint8_t *row = out_buf + (size_t)y * (size_t)width * 2u;
            for (x = 0u; x < width; x++) {
                uint32_t tile = (((x >> 4) ^ (y >> 4)) & 1u) ? 160u : 0u;
                uint16_t v10 = (uint16_t)(64u + ((x * 5u + y * 7u + seed * 29u + tile) % 876u));
                write_le16_hevc(row + (size_t)x * 2u, (uint16_t)(v10 << 6));
            }
        }
        for (y = 0u; y < height / 2u; y++) {
            uint8_t *row = uv + (size_t)y * (size_t)width * 2u;
            for (x = 0u; x < width; x += 2u) {
                uint16_t cb10 = (uint16_t)(64u + ((x * 3u + y * 5u + seed * 19u) % 896u));
                uint16_t cr10 = (uint16_t)(64u + ((x * 2u + y * 3u + seed * 23u + 256u) % 896u));
                uint16_t s0 = (uint16_t)((swap_uv ? cr10 : cb10) << 6);
                uint16_t s1 = (uint16_t)((swap_uv ? cb10 : cr10) << 6);
                write_le16_hevc(row + (size_t)x * 2u + 0u, s0);
                write_le16_hevc(row + (size_t)x * 2u + 2u, s1);
            }
        }
    }

    *out_len = (size_t)need;
    return 0;
}

/* =========================================================================
 * Part 3: High-Fidelity 16-Slot Multi-FD Mock VENC Auditor for HEVC
 * ========================================================================= */

static void hevc_mock_fail(struct xring_vpu_hevc_mock_venc *m, int err, const char *msg)
{
    m->audit_passed = false;
    m->audit_errno = err;
    snprintf(m->audit_msg, sizeof(m->audit_msg), "%s", msg ? msg : "unknown");
}

static struct xring_vpu_venc_mock_buf_entry *hevc_mock_find_buf_locked(
    struct xring_vpu_hevc_mock_venc *m,
    uint64_t iova,
    size_t need_bytes,
    bool require_enc_flag)
{
    size_t i;

    for (i = 0u; i < XRING_VPU_HEVC_ENC_MOCK_MAX_BUFS; i++) {
        struct xring_vpu_venc_mock_buf_entry *e = &m->bufs[i];
        if (!e->in_use)
            continue;
        if (iova >= e->iova && iova < e->iova + (uint64_t)e->size) {
            uint64_t off = iova - e->iova;
            if ((uint64_t)need_bytes > (uint64_t)e->size - off)
                return NULL;
            if (require_enc_flag && e->memmap_flag != XRING_VPU_MEMMAP_FLAG_ENC)
                return NULL;
            return e;
        }
    }
    return NULL;
}

static bool hevc_swreg_allowed_nonzero(uint32_t idx, bool allow_p_l0,
                                       bool allow_tmp_coeff, bool allow_swreg121,
                                       bool allow_swreg224, bool allow_swreg320)
{
    switch (idx) {
    case 1u: case 2u: case 3u: case 4u: case 5u: case 6u: case 7u:
    case 8u: case 9u: case 10u: case 12u: case 13u: case 14u: case 15u: case 16u:
    case 23u: case 24u: case 25u: case 26u: case 27u:
    case 36u: case 38u: case 44u: case 45u:
    case 53u: case 54u: case 55u: case 56u: case 57u: case 58u: case 59u:
    case 72u: case 73u:
    case 81u:
    case 118u:
    case 134u: case 135u:
    case 170u: case 171u: case 172u: case 173u:
    case 191u: case 193u: case 194u: case 195u: case 196u:
    case 201u: case 202u: case 203u: case 204u: case 205u: case 206u: case 207u:
    case 208u: case 209u: case 210u: case 211u: case 212u: case 213u:
    case 236u: case 237u:
    case 244u: case 246u: case 248u: case 249u: case 250u: case 251u:
    case 252u: case 253u: case 254u: case 255u: case 256u: case 257u:
    case 258u: case 259u: case 260u: case 261u:
    case 272u: case 277u: case 281u:
        return true;
    case 46u: case 47u:
        return allow_tmp_coeff;
    case 121u:
        return allow_swreg121;
    case 224u:
        return allow_swreg224;
    case 320u:
        return allow_swreg320;
    case 18u: case 19u: case 60u: case 61u:
        return allow_p_l0;
    default:
        return false;
    }
}

static int hevc_mock_audit_and_run_locked(struct xring_vpu_hevc_mock_venc *m)
{
    const uint32_t *w = m->last_cmdbuf;
    size_t wc = m->last_cmdbuf_words;
    size_t slot_words = XRING_VPU_VDEC_SLOT_BYTES / sizeof(uint32_t);
    size_t pos = 0u;
    size_t i;
    size_t j;
    struct xring_vpu_vcmd_insn insn;
    uint32_t r[XRING_VPU_HEVC_ENC_SWREG_COUNT];
    uint32_t main_off = XRING_VPU_VENC_MAIN_OFF;
    uint64_t expect_status_iova;
    uint32_t checks = 0u;
    uint32_t a8_w;
    uint32_t a8_h;
    uint32_t xfill;
    uint32_t yfill;
    uint32_t w_disp;
    uint32_t h_disp;
    uint32_t a16_w;
    uint32_t a64_w;
    uint32_t a64_h;
    uint32_t hw_fmt;
    uint32_t bd_luma;
    uint32_t bd_chroma;
    bool is10;
    bool is_p;
    bool sao_en;
    bool dis_dblk;
    bool nal_sz_en;
    uint32_t max_trb;
    uint32_t d_intra;
    uint32_t d_inter;
    uint32_t nal_type;
    uint32_t qp_init;
    uint32_t qp_cur;
    uint32_t out_limit;
    uint32_t lu_reg;
    uint32_t ch_reg;
    uint32_t ref_lu;
    uint32_t ref_ch;
    uint32_t ref_ds;
    uint32_t exp_ref_lu;
    uint32_t exp_ref_ds_64;
    uint32_t exp_ref_ds_16;
    uint32_t exp_rowlen;
    uint64_t dma_iova[XRING_VPU_HEVC_ENC_DMA_BUF_COUNT];
    uint64_t dma_need[XRING_VPU_HEVC_ENC_DMA_BUF_COUNT];
    struct xring_vpu_venc_mock_buf_entry *dma_ent[XRING_VPU_HEVC_ENC_DMA_BUF_COUNT];
    size_t coded_len = 0u;
    uint8_t *out_ptr;
    int rc;

    m->audit_passed = false;
    m->audit_errno = 0;
    m->verified_checks = 0u;
    m->audit_msg[0] = '\0';
    memset(m->status_words, 0, sizeof(m->status_words));

    if (wc == 0u || wc > slot_words || (wc & 1u) != 0u) {
        hevc_mock_fail(m, -EBADMSG, "invalid_cmdbuf_word_count");
        return -EBADMSG;
    }
    if ((size_t)m->last_link_cmdbuf_size != wc * sizeof(uint32_t)) {
        hevc_mock_fail(m, -EBADMSG, "link_cmdbuf_size_mismatch");
        return -EBADMSG;
    }
    for (i = wc; i < slot_words; i++) {
        if (w[i] != 0u) {
            hevc_mock_fail(m, -EBADMSG, "dirty_cmdbuf_tail_padding");
            return -EBADMSG;
        }
    }
    checks++;

    /* Step 0 (optional leading JMP for OS4 64B JMP-chained VCMD < v1.5.5). */
    if (!m->last_has_end_cmd && m->vcmd_hw_ver < XRING_VPU_VCMD_HW_VER_1_5_5) {
        if (xring_vpu_vcmd_parse_next(w, wc, &pos, XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) != 0 ||
            insn.opcode != XRING_VCMD_OPCODE_JMP) {
            hevc_mock_fail(m, -EBADMSG, "missing_leading_jmp");
            return -EBADMSG;
        }
        checks++;
    }

    /* Step 1: Prologue RREG(1, 0x0068). */
    if (xring_vpu_vcmd_parse_next(w, wc, &pos,
                                  XRING_VCMD_VAL_REQUIRE_ZERO_PAD | XRING_VCMD_VAL_STRICT_IOVA,
                                  &insn) != 0 ||
        insn.opcode != XRING_VCMD_OPCODE_RREG ||
        insn.reg_byte_addr != XRING_VCMD_REG_OFF_EXE_ID || insn.reg_count != 1u ||
        insn.addr_mode != XRING_VCMD_ADDR_MODE_INC) {
        hevc_mock_fail(m, -EBADMSG, "bad_prologue_rreg");
        return -EBADMSG;
    }
    checks++;

    /* Step 3: Main WREG(main_off + 0x004, count=530). */
    if (xring_vpu_vcmd_parse_next(w, wc, &pos,
                                  XRING_VCMD_VAL_REQUIRE_ZERO_PAD | XRING_VCMD_VAL_STRICT_IOVA,
                                  &insn) != 0 ||
        insn.opcode != XRING_VCMD_OPCODE_WREG ||
        insn.reg_byte_addr != main_off + 0x004u ||
        insn.reg_count != XRING_VPU_HEVC_ENC_WREG_COUNT ||
        insn.addr_mode != XRING_VCMD_ADDR_MODE_INC) {
        hevc_mock_fail(m, -EBADMSG, "bad_main_wreg_530");
        return -EBADMSG;
    }
    memset(r, 0, sizeof(r));
    memcpy(&r[1], insn.wreg_data, XRING_VPU_HEVC_ENC_WREG_COUNT * sizeof(uint32_t));
    memcpy(m->last_swreg, r, sizeof(r));
    checks++;

    if ((r[5] & 1u) != 0u) {
        hevc_mock_fail(m, -EINVAL, "swreg5_enc_e_must_be_0_in_main_wreg");
        return -EINVAL;
    }
    checks++;

    /* Step 4: Trigger WREG(main_off + 0x014, count=1, swreg[5] | 1). */
    if (xring_vpu_vcmd_parse_next(w, wc, &pos,
                                  XRING_VCMD_VAL_REQUIRE_ZERO_PAD | XRING_VCMD_VAL_STRICT_IOVA,
                                  &insn) != 0 ||
        insn.opcode != XRING_VCMD_OPCODE_WREG ||
        insn.reg_byte_addr != main_off + 0x014u || insn.reg_count != 1u ||
        insn.wreg_data[0] != (r[5] | 1u)) {
        hevc_mock_fail(m, -EBADMSG, "bad_trigger_wreg_swreg5");
        return -EBADMSG;
    }
    m->last_swreg5_trigger = insn.wreg_data[0];
    checks++;

    /* Step 5: STALL(immediate=0, int_mask=0x0001). */
    if (xring_vpu_vcmd_parse_next(w, wc, &pos, XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) != 0 ||
        insn.opcode != XRING_VCMD_OPCODE_STALL ||
        insn.flag_im != 0u || insn.intr_mask != XRING_VCMD_VCE_FRAME_RDY_INT) {
        hevc_mock_fail(m, -EBADMSG, "bad_stall_vce_mask");
        return -EBADMSG;
    }
    checks++;

    /* Step 6: Status readback RREG(main_off + 0x000, count=530) -> status_slot_iova. */
    expect_status_iova = m->status_pool_base_iova +
                         (uint64_t)m->reserved_id * (uint64_t)XRING_VPU_VDEC_SLOT_BYTES +
                         (uint64_t)m->status_main_addr;
    if (xring_vpu_vcmd_parse_next(w, wc, &pos,
                                  XRING_VCMD_VAL_REQUIRE_ZERO_PAD | XRING_VCMD_VAL_STRICT_IOVA,
                                  &insn) != 0 ||
        insn.opcode != XRING_VCMD_OPCODE_RREG ||
        insn.reg_byte_addr != main_off ||
        insn.reg_count != XRING_VPU_HEVC_ENC_STATUS_WORDS ||
        insn.dma_addr != expect_status_iova) {
        hevc_mock_fail(m, -EBADMSG, "bad_status_rreg_target");
        return -EBADMSG;
    }
    checks++;

    /* Step 7: STOP_HW CLRINT(0, main_off + 0x014, 0xFFFFFFFE). */
    if (xring_vpu_vcmd_parse_next(w, wc, &pos, XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) != 0 ||
        insn.opcode != XRING_VCMD_OPCODE_CLRINT || insn.clrint_optype != 0u ||
        insn.reg_byte_addr != main_off + 0x014u || insn.clrint_mask != 0xFFFFFFFEu) {
        hevc_mock_fail(m, -EBADMSG, "bad_stop_hw_clrint");
        return -EBADMSG;
    }
    checks++;

    /* Step 8a & 8b: CLRINT x2 (swreg[1] 0x1004 & swreg[118] 0x11D8). */
    if (xring_vpu_vcmd_parse_next(w, wc, &pos, XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) != 0 ||
        insn.opcode != XRING_VCMD_OPCODE_CLRINT || insn.clrint_optype != 0u ||
        insn.reg_byte_addr != main_off + 0x004u || insn.clrint_mask != 0xFFFFFFFFu) {
        hevc_mock_fail(m, -EBADMSG, "bad_clrint_swreg1");
        return -EBADMSG;
    }
    if (xring_vpu_vcmd_parse_next(w, wc, &pos, XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) != 0 ||
        insn.opcode != XRING_VCMD_OPCODE_CLRINT || insn.clrint_optype != 0u ||
        insn.reg_byte_addr != main_off + 0x1D8u || insn.clrint_mask != 0xFFFFFFFFu) {
        hevc_mock_fail(m, -EBADMSG, "bad_clrint_swreg118");
        return -EBADMSG;
    }
    checks += 2u;

    /* Step 9: Epilogue RREG(27, 0x0000). */
    if (xring_vpu_vcmd_parse_next(w, wc, &pos,
                                  XRING_VCMD_VAL_REQUIRE_ZERO_PAD | XRING_VCMD_VAL_STRICT_IOVA,
                                  &insn) != 0 ||
        insn.opcode != XRING_VCMD_OPCODE_RREG ||
        insn.reg_byte_addr != 0x0000u || insn.reg_count != XRING_VCMD_REG_NUM_READ) {
        hevc_mock_fail(m, -EBADMSG, "bad_epilogue_rreg27");
        return -EBADMSG;
    }
    checks++;

    /* Step 10: Terminator END or JMP. */
    if (xring_vpu_vcmd_parse_next(w, wc, &pos, XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) != 0 ||
        pos != wc ||
        (m->last_has_end_cmd && insn.opcode != XRING_VCMD_OPCODE_END) ||
        (!m->last_has_end_cmd && insn.opcode != XRING_VCMD_OPCODE_JMP)) {
        hevc_mock_fail(m, -EBADMSG, "bad_vcmd_terminator");
        return -EBADMSG;
    }
    checks++;

    /* Core HEVC control register audit. */
    if ((r[1] & 0x000009FDu) != 0x000009FDu ||
        (r[1] & XRING_VPU_VENC_SWREG1_IRQ_DISABLE) != 0u ||
        (r[1] & XRING_VPU_VENC_SWREG1_IRQ_TYPE_MASK) != 0u) {
        hevc_mock_fail(m, -EINVAL, "swreg1_preclr_or_irq_mask_bad");
        return -EINVAL;
    }
    if ((r[2] & 0xFFFF0000u) != 0u || r[3] != HEVC_SWREG3_CLK_GATE_INIT) {
        hevc_mock_fail(m, -EINVAL, "swreg2_or_swreg3_bad");
        return -EINVAL;
    }
    checks += 2u;

    /* swreg[4]: HEVC codingMode=1, min_cb=0 (8x8), max_cb=3 (64x64 CTU), min_trb=0 (4x4). */
    max_trb = (r[4] >> 19) & 0x3u;
    sao_en = ((r[4] >> 6) & 1u) != 0u;
    d_intra = (r[4] >> 3) & 0x7u;
    d_inter = r[4] & 0x7u;
    if (((r[4] >> 29) & 0x7u) != XRING_VPU_HEVC_ENC_MODE_HEVC ||
        ((r[4] >> 25) & 0x3u) != 0u ||
        ((r[4] >> 23) & 0x3u) != 3u ||
        ((r[4] >> 21) & 0x3u) != 0u ||
        max_trb < 2u || max_trb > 3u ||
        d_intra > 4u || d_inter > 4u ||
        (r[4] & 0x1803FF80u) != 0u) {
        hevc_mock_fail(m, -EINVAL, "swreg4_hevc_mode_or_ctu_bad");
        return -EINVAL;
    }
    checks++;

    /* swreg[5]: align8 dims, deblock_ovr=1, I (1) or P (0). */
    a8_w = ((r[5] >> 22) & 0x3FFu) << 3;
    a8_h = ((r[5] >> 11) & 0x7FFu) << 3;
    is_p = (((r[5] >> 1) & 0x3u) == 0u);
    if (a8_w < XRING_VPU_HEVC_ENC_MIN_DIM || a8_w > XRING_VPU_HEVC_ENC_MAX_DIM ||
        a8_h < XRING_VPU_HEVC_ENC_MIN_DIM || a8_h > XRING_VPU_HEVC_ENC_MAX_DIM ||
        (((r[5] >> 1) & 0x3u) > 1u) ||
        ((r[5] >> 8) & 1u) != 1u ||
        (r[5] & 0x000006F9u) != 0u) {
        hevc_mock_fail(m, -EINVAL, "swreg5_hevc_dims_or_type_bad");
        return -EINVAL;
    }
    checks++;

    dis_dblk = ((r[6] >> 25) & 1u) != 0u;
    nal_sz_en = ((r[6] >> 1) & 1u) != 0u;
    if ((r[6] & ~((1u << 25) | 0x00000002u)) != 0u) {
        hevc_mock_fail(m, -EINVAL, "swreg6_bad");
        return -EINVAL;
    }
    qp_init = (r[7] >> 26) & 0x3Fu;
    qp_cur = (r[7] >> 8) & 0x3Fu;
    if (qp_init > XRING_VPU_HEVC_ENC_MAX_QP || qp_cur != qp_init ||
        ((r[7] >> 25) & 1u) != 0u ||
        r[172] != (qp_init << 5) ||
        r[173] != ((qp_init << 5) | HEVC_SWREG173_QPDELTA_RANGE)) {
        hevc_mock_fail(m, -EINVAL, "swreg7_172_173_qp_bad");
        return -EINVAL;
    }
    out_limit = r[9];
    if (out_limit < 4096u || out_limit > XRING_VPU_HEVC_ENC_MAX_STRM_BUF) {
        hevc_mock_fail(m, -EINVAL, "swreg9_out_strm_limit_bad");
        return -EINVAL;
    }
    checks += 3u;

    /* 10-bit depth split (r[36][1:0] & r[38][25:24]) + input format + mod-8 xfill/yfill. */
    hw_fmt = (r[38] >> 28) & 0xFu;
    bd_luma = (r[38] >> 24) & 0x3u;
    bd_chroma = r[36] & 0x3u;
    xfill = (r[38] >> 4) & 0x3u;
    yfill = (r[38] >> 1) & 0x7u;
    if ((r[36] & ~0x3u) != 0u || (r[38] & 0x0CF00001u) != 0u ||
        r[44] != 0u || (r[45] & ~(1u << 27)) != 0u) {
        hevc_mock_fail(m, -EINVAL, "swreg36_38_44_45_reserved_bits_nonzero");
        return -EINVAL;
    }
    if (hw_fmt == XRING_VPU_HEVC_ENC_HW_FMT_NV12) {
        is10 = false;
        if (bd_luma != 0u || bd_chroma != 0u) {
            hevc_mock_fail(m, -EINVAL, "nv12_bitdepth_must_be_8");
            return -EINVAL;
        }
    } else if (hw_fmt == XRING_VPU_HEVC_ENC_HW_FMT_P010) {
        is10 = true;
        if (bd_luma != 2u || bd_chroma != 2u) {
            hevc_mock_fail(m, -EINVAL, "p010_bitdepth_must_be_10");
            return -EINVAL;
        }
    } else {
        hevc_mock_fail(m, -EINVAL, "unsupported_hevc_input_fmt");
        return -EINVAL;
    }
    if (a8_w <= xfill * 2u || a8_h <= yfill) {
        hevc_mock_fail(m, -EINVAL, "invalid_xfill_yfill");
        return -EINVAL;
    }
    w_disp = a8_w - xfill * 2u;
    h_disp = a8_h - yfill;
    if (w_disp < XRING_VPU_HEVC_ENC_MIN_DIM || h_disp < XRING_VPU_HEVC_ENC_MIN_DIM ||
        (w_disp & 1u) != 0u || (h_disp & 1u) != 0u) {
        hevc_mock_fail(m, -EINVAL, "reconstructed_disp_dims_invalid");
        return -EINVAL;
    }
    checks += 3u;

    /* Disabled optional engines + 0x3ff area/ROI/IPCM disable coordinates. */
    if ((r[17] & 0x000000FFu) != 0u ||
        r[114] != 0u || r[115] != 0u || r[116] != 0u || r[117] != 0u ||
        r[190] != 0u ||
        (r[195] & (1u << 1)) != 0u ||
        (r[237] & 1u) != 0u ||
        (r[281] & (1u << 30)) != 0u || ((r[281] >> 2) & 0x3u) != 1u) {
        hevc_mock_fail(m, -EINVAL, "hevc_disabled_engine_or_colctbs_nonzero");
        return -EINVAL;
    }
    if (m->allow_swreg118_legacy) {
        if (r[118] != HEVC_SWREG118_LEGACY_PRECLR || r[121] != 0u) {
            hevc_mock_fail(m, -EINVAL, "swreg118_121_legacy_mismatch");
            return -EINVAL;
        }
    } else {
        if (r[118] != HEVC_SWREG118_SLICE_INFO_O1 || r[121] != HEVC_SWREG121_SLICE_INFO_CFG) {
            hevc_mock_fail(m, -EINVAL, "swreg118_121_o1_slice_info_mismatch");
            return -EINVAL;
        }
    }
    if (r[23] != HEVC_SWREG23_25_DISABLE_LOW ||
        r[24] != HEVC_SWREG23_25_DISABLE_LOW ||
        r[25] != HEVC_SWREG23_25_DISABLE_LOW ||
        r[26] != HEVC_SWREG26_INTRA_FACTORS ||
        r[27] != HEVC_SWREG27_INTRA_FACTORS ||
        r[81] != HEVC_SWREG81_MAX_BURST_16 ||
        r[135] != HEVC_SWREG135_MEQN_BIN_COST ||
        r[170] != 1u || r[171] != 1u ||
        (r[194] != HEVC_SWREG194_HEVC_DEFAULT &&
         !(m->allow_swreg194_h264 && r[194] == HEVC_SWREG194_AB_H264)) ||
        r[195] != HEVC_SWREG195_AREA_MSB_DIS ||
        r[196] != HEVC_SWREG196_CTB_ROWS_SYNC1 ||
        r[201] != HEVC_SWREG201_MEAN_THR_5 ||
        r[202] != HEVC_SWREG202_204_HEVC_COST ||
        r[203] != HEVC_SWREG202_204_HEVC_COST ||
        r[204] != HEVC_SWREG202_204_HEVC_COST ||
        r[205] != HEVC_SWREG205_HEVC_COST ||
        r[206] != HEVC_SWREG206_HEVC_COST ||
        r[207] != HEVC_SWREG207_HEVC_COST ||
        r[208] != HEVC_SWREG208_IPCM1_DIS ||
        (r[208] & (1u << 13)) != 0u ||
        r[209] != HEVC_SWREG209_IPCM1_DIS ||
        (r[210] & 0xFFFu) != HEVC_SWREG210_212_IPCM2_LOW ||
        (r[211] & 0xFFFu) != HEVC_SWREG210_212_IPCM2_LOW ||
        (r[212] & 0xFFFu) != HEVC_SWREG210_212_IPCM2_LOW ||
        (r[213] & 0x3FFFu) != HEVC_SWREG213_IPCM2_BOT_LOW ||
        r[224] != (m->allow_swreg224_zero ? 0u : HEVC_SWREG224_HEVC_MODE_CTRL) ||
        r[244] != HEVC_SWREG244_ROI3_ABS ||
        r[246] != HEVC_SWREG246_AXI_WR_OUT64 ||
        r[248] != HEVC_SWREG248_ROI4_ABS ||
        r[249] != HEVC_SWREG249_MSB2_DIS ||
        r[250] != HEVC_SWREG250_251_INIT ||
        r[251] != HEVC_SWREG250_251_INIT ||
        r[260] != HEVC_SWREG260_ROI5_8_ABS ||
        r[272] != HEVC_SWREG272_URGENT_DIS ||
        r[277] != HEVC_SWREG277_LOG2_MAX_4) {
        hevc_mock_fail(m, -EINVAL, "hevc_const_or_disable_reg_corrupt");
        return -EINVAL;
    }
    for (i = 252u; i <= 258u; i++) {
        if (r[i] != HEVC_SWREG252_258_ROI3_7_DIS) {
            hevc_mock_fail(m, -EINVAL, "roi3_7_0x3ff_disable_corrupt");
            return -EINVAL;
        }
    }
    if (r[259] != ((is_p && max_trb == 3u)
                       ? HEVC_SWREG252_258_ROI3_7_DIS
                       : HEVC_SWREG259_ROI8_TU32_DIS)) {
        hevc_mock_fail(m, -EINVAL, "swreg259_tu32_disable_corrupt");
        return -EINVAL;
    }
    checks += 20u;

    /* NAL unit type, r[193], and SAO consistency in r[236]. */
    nal_type = (r[191] >> 26) & 0x3Fu;
    if ((r[191] & 0x03FFFFFFu) != 0u) {
        hevc_mock_fail(m, -EINVAL, "swreg191_reserved_or_tid_bad");
        return -EINVAL;
    }
    if (is_p) {
        if (nal_type != XRING_VPU_HEVC_NAL_TRAIL_R && nal_type != XRING_VPU_HEVC_NAL_TSA_R) {
            hevc_mock_fail(m, -EINVAL, "pframe_nal_type_bad");
            return -EINVAL;
        }
    } else {
        if (nal_type != XRING_VPU_HEVC_NAL_IDR_W_RADL &&
            nal_type != XRING_VPU_HEVC_NAL_IDR_N_LP &&
            nal_type != XRING_VPU_HEVC_NAL_CRA_NUT) {
            hevc_mock_fail(m, -EINVAL, "idr_nal_type_bad");
            return -EINVAL;
        }
    }
    if (r[193] != HEVC_SWREG193_HEVC_DEFAULT &&
        !(m->allow_r193_bit3 && r[193] == HEVC_SWREG193_HEVC_AB_BIT3)) {
        hevc_mock_fail(m, -EINVAL, "swreg193_hevc_mismatch");
        return -EINVAL;
    }
    {
        uint32_t exp_r236 = ((is_p || nal_type != XRING_VPU_HEVC_NAL_CRA_NUT)
                                 ? HEVC_SWREG236_STRPS_SPS_FLAG
                                 : 0u) |
                            (sao_en ? HEVC_SWREG236_SLICE_SAO_YC : 0u);
        if (r[236] != exp_r236) {
            hevc_mock_fail(m, -EINVAL, "swreg236_sao_or_strps_mismatch");
            return -EINVAL;
        }
    }
    checks += 3u;

    /* Stride & rowlength checks (including P010 pixel stride vs A/B byte stride)
     * plus R6 H-1/H-2/H-4 audits on r[320], r[261]/r[350], and r[213]. */
    a16_w = (w_disp + 15u) & ~15u;
    a64_w = (w_disp + 63u) & ~63u;
    a64_h = (h_disp + 63u) & ~63u;
    {
        uint32_t exp_r261 = m->allow_swreg261_tilew
                                ? ((((a8_w >> 3) & 0x1FFFu) << 19) | HEVC_SWREG261_AXI_RD_OUT64)
                                : HEVC_SWREG261_AXI_RD_OUT64;
        uint32_t exp_r320;
        if (r[261] != exp_r261 || r[350] != 0u) {
            hevc_mock_fail(m, -EINVAL, "swreg261_350_tile_mismatch");
            return -EINVAL;
        }
        if (m->allow_axi_align_mode == XRING_VPU_HEVC_ENC_AXI_ALIGN_CLAMP)
            exp_r320 = hevc_calc_clamped_swreg320(a8_w >> 3, is10 ? 10u : 8u);
        else if (m->allow_axi_align_mode == XRING_VPU_HEVC_ENC_AXI_ALIGN_RAW7)
            exp_r320 = HEVC_SWREG320_AXI_OUT;
        else
            exp_r320 = 0u;
        if (r[320] != exp_r320) {
            hevc_mock_fail(m, -EINVAL, "swreg320_axi_align_mismatch");
            return -EINVAL;
        }
    }
    {
        uint32_t exp_mb_area = (uint32_t)(((uint64_t)a64_w * (uint64_t)a64_h) >> 8);
        uint32_t exp_r134 = (exp_mb_area > 0u) ? ((0x100000u / exp_mb_area) & 0xFFFFu) : 0u;
        if (r[134] != exp_r134) {
            hevc_mock_fail(m, -EINVAL, "swreg134_mb_area_factor_mismatch");
            return -EINVAL;
        }
    }
    lu_reg = r[210] >> 12;
    ch_reg = r[211] >> 12;
    ref_lu = r[212] >> 12;
    ref_ds = r[213] >> 14;
    ref_ch = r[237] >> 12;
    exp_rowlen = (lu_reg <= 0x3FFFu) ? lu_reg : 0u;
    if (((r[38] >> 6) & 0x3FFFu) != exp_rowlen) {
        hevc_mock_fail(m, -EINVAL, "swreg38_rowlength_mismatch");
        return -EINVAL;
    }
    if (is10 && m->allow_p010_byte_stride) {
        if (lu_reg < w_disp * 2u || ch_reg < w_disp * 2u ||
            lu_reg > XRING_VPU_HEVC_ENC_MAX_BYTE_STRIDE ||
            ch_reg > XRING_VPU_HEVC_ENC_MAX_BYTE_STRIDE ||
            (lu_reg & 3u) != 0u || (ch_reg & 3u) != 0u) {
            hevc_mock_fail(m, -EINVAL, "p010_ab_byte_stride_invalid");
            return -EINVAL;
        }
    } else {
        if (lu_reg < w_disp || ch_reg < w_disp ||
            lu_reg > XRING_VPU_HEVC_ENC_MAX_REG_STRIDE ||
            ch_reg > XRING_VPU_HEVC_ENC_MAX_REG_STRIDE ||
            (lu_reg & 1u) != 0u || (ch_reg & 1u) != 0u) {
            hevc_mock_fail(m, -EINVAL, "input_reg_stride_invalid");
            return -EINVAL;
        }
    }

    exp_ref_lu = (uint32_t)(((uint64_t)a64_w * (is10 ? 5u : 4u) + 63u) & ~UINT64_C(63));
    exp_ref_ds_64 = (uint32_t)((((((uint64_t)(a64_w >> 2) * (is10 ? 5u : 4u)) + 15u) & ~UINT64_C(15)) + 63u) & ~UINT64_C(63));
    exp_ref_ds_16 = (uint32_t)((((((uint64_t)(a16_w >> 2) * (is10 ? 5u : 4u)) + 15u) & ~UINT64_C(15)) + 63u) & ~UINT64_C(63));
    if (ref_lu != exp_ref_lu || ref_ch != exp_ref_lu) {
        hevc_mock_fail(m, -EINVAL, "ref_lu_or_ch_stride_mismatch");
        return -EINVAL;
    }
    {
        uint32_t min_ref_ds = m->allow_ds_a16 ? exp_ref_ds_16 : exp_ref_ds_64;
        uint32_t exp_ref_ds = (m->expected_ref_ds_override != 0u)
                                  ? m->expected_ref_ds_override
                                  : (m->allow_swreg213_auto ? min_ref_ds : 0u);
        if (ref_ds != exp_ref_ds || (exp_ref_ds != 0u && ref_ds < min_ref_ds)) {
            hevc_mock_fail(m, -EINVAL, "ref_ds_lu_stride_mismatch");
            return -EINVAL;
        }
    }
    checks += 5u;

    /* Audit all 9 HEVC DMA pairs (64B aligned, mapped with FLAG_ENC=1, disjoint). */
    (void)xring_vpu_addr64_decode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT, 53u, 12u, &dma_iova[0]);
    (void)xring_vpu_addr64_decode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT, 54u, 13u, &dma_iova[1]);
    (void)xring_vpu_addr64_decode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT, 55u, 14u, &dma_iova[2]);
    (void)xring_vpu_addr64_decode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT, 59u, 8u,  &dma_iova[3]);
    (void)xring_vpu_addr64_decode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT, 58u, 10u, &dma_iova[4]);
    (void)xring_vpu_addr64_decode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT, 56u, 15u, &dma_iova[5]);
    (void)xring_vpu_addr64_decode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT, 57u, 16u, &dma_iova[6]);
    (void)xring_vpu_addr64_decode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT, 73u, 72u, &dma_iova[7]);
    (void)xring_vpu_addr64_decode_pair(r, XRING_VPU_HEVC_ENC_SWREG_COUNT, 47u, 46u, &dma_iova[8]);

    {
        uint64_t in_lu_b = (is10 && !m->allow_p010_byte_stride) ? ((uint64_t)lu_reg * 2u) : (uint64_t)lu_reg;
        uint64_t in_ch_b = (is10 && !m->allow_p010_byte_stride) ? ((uint64_t)ch_reg * 2u) : (uint64_t)ch_reg;
        if (is10 && m->allow_p010_byte_stride && in_lu_b < (uint64_t)w_disp * 2u)
            in_lu_b = (uint64_t)w_disp * 2u;
        if (is10 && m->allow_p010_byte_stride && in_ch_b < (uint64_t)w_disp * 2u)
            in_ch_b = (uint64_t)w_disp * 2u;

        dma_need[0] = in_lu_b * (uint64_t)a8_h;
        dma_need[1] = in_ch_b * (uint64_t)(a8_h >> 1);
        dma_need[2] = XRING_VPU_HEVC_ENC_PAGE_BYTES;
        dma_need[3] = (uint64_t)out_limit;
        dma_need[4] = XRING_VPU_HEVC_ENC_PAGE_BYTES;
        uint32_t eff_ref_ds = (ref_ds != 0u)
                                  ? ref_ds
                                  : (m->allow_ds_a16 ? exp_ref_ds_16 : exp_ref_ds_64);
        dma_need[5] = ((uint64_t)ref_lu * (uint64_t)a64_h) >> 2;
        dma_need[6] = ((uint64_t)ref_ch * (uint64_t)(a64_h >> 1)) >> 2;
        dma_need[7] = ((uint64_t)eff_ref_ds * (uint64_t)(a64_h >> 2)) >> 2;
        dma_need[8] = XRING_VPU_HEVC_ENC_TMP_COEFF_BYTES;
    }

    memset(dma_ent, 0, sizeof(dma_ent));
    for (i = 0u; i < XRING_VPU_HEVC_ENC_DMA_BUF_COUNT; i++) {
        if (i == 8u && m->allow_tmp_coeff_zero) {
            if (dma_iova[8] != 0u) {
                hevc_mock_fail(m, -EINVAL, "swreg46_47_ro_must_be_zero");
                return -EINVAL;
            }
            continue;
        }
        if (dma_iova[i] == 0u || (dma_iova[i] & (XRING_VPU_HEVC_ENC_IOVA_ALIGN - 1u)) != 0u) {
            hevc_mock_fail(m, -EFAULT, "dma_iova_zero_or_unaligned");
            return -EFAULT;
        }
        dma_ent[i] = hevc_mock_find_buf_locked(m, dma_iova[i], (size_t)dma_need[i], true);
        if (!dma_ent[i]) {
            hevc_mock_fail(m, -EFAULT, "dma_iova_unmapped_undersized_or_wrong_flag");
            return -EFAULT;
        }
        checks += 2u;
    }

    for (i = 0u; i < XRING_VPU_HEVC_ENC_DMA_BUF_COUNT; i++) {
        if (i == 8u && dma_iova[8] == 0u)
            continue;
        for (j = i + 1u; j < XRING_VPU_HEVC_ENC_DMA_BUF_COUNT; j++) {
            if (j == 8u && dma_iova[8] == 0u)
                continue;
            if (i == 1u && j == 2u && dma_iova[1] == dma_iova[2])
                continue;
            if (intervals_overlap_u64(dma_iova[i], dma_need[i], dma_iova[j], dma_need[j])) {
                hevc_mock_fail(m, -EINVAL, "dma_buffer_overlap_detected");
                return -EINVAL;
            }
        }
    }
    checks++;

    /* Strict full-array whitelist audit: ALL non-whitelisted swreg[1..530] must be zero. */
    for (i = 1u; i <= XRING_VPU_HEVC_ENC_WREG_COUNT; i++) {
        if (!hevc_swreg_allowed_nonzero((uint32_t)i, is_p, !m->allow_tmp_coeff_zero,
                                        !m->allow_swreg118_legacy, !m->allow_swreg224_zero,
                                        (m->allow_axi_align_mode != XRING_VPU_HEVC_ENC_AXI_ALIGN_ZERO)) &&
            r[i] != 0u) {
            hevc_mock_fail(m, -EINVAL, "non_whitelisted_swreg_nonzero");
            return -EINVAL;
        }
    }
    checks++;

    /* Emit deterministic valid ITU-T H.265 CABAC IDR slice into out_strm (for IDR/CRA). */
    out_ptr = dma_ent[3]->host_mem + (size_t)(dma_iova[3] - dma_ent[3]->iova);
    if (!is_p) {
        struct xring_vpu_hevc_enc_params sp;
        bool with_sc = !m->emit_raw_nal_no_sc && (((r[4] >> 18) & 1u) == 0u);

        xring_vpu_hevc_enc_params_default(
            &sp, w_disp, h_disp, qp_init,
            is10 ? XRING_VPU_HEVC_ENC_FMT_P010 : XRING_VPU_HEVC_ENC_FMT_NV12);
        sp.hdr_mode = XRING_VPU_HEVC_HDR_NONE;
        sp.sao_enable = sao_en;
        sp.max_trb_size = (uint8_t)max_trb;
        sp.depth_intra = (uint8_t)d_intra;
        sp.depth_inter = (uint8_t)d_inter;
        sp.disable_deblock = dis_dblk;
        sp.nal_unit_type = (uint8_t)nal_type;

        rc = xring_vpu_hevc_enc_synth_mock_idr_slice(&sp, with_sc,
                                                     out_ptr, (size_t)out_limit, &coded_len);
        if (rc == -ENOSPC) {
            memset(m->status_words, 0, sizeof(m->status_words));
            m->status_words[0] = m->vce_hw_id;
            m->status_words[1] = XRING_VPU_VENC_SWREG1_IRQ | XRING_VPU_VENC_SWREG1_BUFF_FULL;
            m->status_words[9] = out_limit;
            m->audit_passed = true;
            m->verified_checks = checks;
            snprintf(m->audit_msg, sizeof(m->audit_msg), "SIM_BUFF_FULL");
            return 0;
        }
        if (rc != 0) {
            hevc_mock_fail(m, rc, "mock_hevc_idr_synth_failed");
            return rc;
        }
        if (m->inject_corrupt_nal && coded_len >= 6u) {
            size_t off = with_sc ? 4u : 0u;
            out_ptr[off + 0u] = m->inject_corrupt_nal_b0;
            out_ptr[off + 1u] = m->inject_corrupt_nal_b1;
        }
    } else {
        /* Experimental P-frame dry-run: write minimal TRAIL_R NAL header placeholder. */
        if (out_limit < 8u) {
            hevc_mock_fail(m, -ENOSPC, "pframe_out_limit_too_small");
            return -ENOSPC;
        }
        out_ptr[0] = 0x00u; out_ptr[1] = 0x00u; out_ptr[2] = 0x00u; out_ptr[3] = 0x01u;
        out_ptr[4] = (uint8_t)((nal_type & 0x3Fu) << 1);
        out_ptr[5] = 0x01u;
        out_ptr[6] = 0x80u;
        coded_len = 7u;
    }

    if (nal_sz_en) {
        uint8_t *st_ptr = dma_ent[4]->host_mem + (size_t)(dma_iova[4] - dma_ent[4]->iova);
        uint32_t tbl_val = m->override_size_tbl0 ? m->inject_size_tbl0 : (uint32_t)coded_len;
        write_le32_hevc(st_ptr, tbl_val);
    }

    memcpy(m->status_words, r, XRING_VPU_HEVC_ENC_STATUS_WORDS * sizeof(uint32_t));
    m->status_words[0] = m->vce_hw_id;
    m->status_words[1] = m->override_status_swreg1
                             ? m->inject_status_swreg1
                             : (XRING_VPU_VENC_SWREG1_IRQ | XRING_VPU_VENC_SWREG1_FRAME_RDY);
    m->status_words[9] = m->override_status_swreg9
                             ? m->inject_status_swreg9
                             : (uint32_t)coded_len;
    m->status_words[287] = m->inject_post_poison ? m->post_job_hw_build_id : m->hw_build_id;

    m->audit_passed = true;
    m->audit_errno = 0;
    m->verified_checks = checks;
    snprintf(m->audit_msg, sizeof(m->audit_msg), "OK");
    return 0;
}

static int hevc_mock_fd_slot_locked(const struct xring_vpu_hevc_mock_venc *m, int fd)
{
    int slot = fd - HEVC_VENC_MOCK_FD_BASE;

    if (slot < 0 || slot >= (int)XRING_VPU_HEVC_ENC_MOCK_MAX_FDS || !m->fd_open[slot])
        return -1;
    return slot;
}

static int hevc_mock_open(void *user_ctx, const char *path)
{
    struct xring_vpu_hevc_mock_venc *m = (struct xring_vpu_hevc_mock_venc *)user_ctx;
    int slot = -1;
    uint32_t i;

    if (!m || !path || path[0] == '\0')
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    for (i = 0u; i < XRING_VPU_HEVC_ENC_MOCK_MAX_FDS; i++) {
        if (!m->fd_open[i]) {
            m->fd_open[i] = true;
            m->fd_abi[i] = 0u;
            slot = (int)i;
            break;
        }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&m->lock);
        return -EMFILE;
    }
    m->open_count++;
    pthread_mutex_unlock(&m->lock);
    return HEVC_VENC_MOCK_FD_BASE + slot;
}

static int hevc_mock_close(void *user_ctx, int fd)
{
    struct xring_vpu_hevc_mock_venc *m = (struct xring_vpu_hevc_mock_venc *)user_ctx;
    int slot;
    size_t i;
    bool any_open = false;

    if (!m)
        return -EBADF;
    pthread_mutex_lock(&m->lock);
    slot = hevc_mock_fd_slot_locked(m, fd);
    if (slot < 0) {
        pthread_mutex_unlock(&m->lock);
        return -EBADF;
    }
    m->close_count++;
    m->fd_open[slot] = false;
    m->fd_abi[slot] = 0u;
    if (m->has_reserved && m->reserved_fd == fd) {
        m->has_reserved = false;
        m->linked_active = false;
        m->reserved_fd = -1;
    }
    if (m->has_reserved) {
        int rslot = hevc_mock_fd_slot_locked(m, m->reserved_fd);
        m->latched_fd_abi = (rslot >= 0) ? m->fd_abi[rslot] : 0u;
    } else {
        for (i = 0u; i < XRING_VPU_HEVC_ENC_MOCK_MAX_FDS; i++) {
            if (m->fd_open[i]) {
                any_open = true;
                m->latched_fd_abi = m->fd_abi[i];
                break;
            }
        }
        if (!any_open)
            m->latched_fd_abi = 0u;
    }
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int hevc_mock_ioctl(void *user_ctx, int fd, uint32_t req, void *arg)
{
    struct xring_vpu_hevc_mock_venc *m = (struct xring_vpu_hevc_mock_venc *)user_ctx;
    int slot;
    int rc = 0;

    if (!m)
        return -EBADF;

    pthread_mutex_lock(&m->lock);
    slot = hevc_mock_fd_slot_locked(m, fd);
    if (slot < 0) {
        pthread_mutex_unlock(&m->lock);
        return -EBADF;
    }
    if (!arg) {
        m->null_ioctl_rejected++;
        pthread_mutex_unlock(&m->lock);
        return -EINVAL;
    }

    switch (req) {
    case XRING_VPU_VENC_IOC_GET_CMDBUF: {
        struct xring_vpu_venc_cmdbuf_mem_param *p =
            (struct xring_vpu_venc_cmdbuf_mem_param *)arg;
        memset(p, 0, sizeof(*p));
        p->cmd_phy_addr = m->status_pool_base_iova - XRING_VPU_VDEC_CMDBUF_POOL_SIZE;
        p->cmd_hw_addr = p->cmd_phy_addr;
        p->cmd_total_size = XRING_VPU_VDEC_CMDBUF_POOL_SIZE;
        p->cmd_unit_size = XRING_VPU_VDEC_SLOT_BYTES;
        p->status_phy_addr = m->status_pool_base_iova;
        p->status_hw_addr = m->status_pool_base_iova;
        p->status_total_size = XRING_VPU_VDEC_STATUS_POOL_SIZE;
        p->status_unit_size = XRING_VPU_VDEC_SLOT_BYTES;
        p->base_ddr_addr = 0u;
        p->reg_phy_addr = m->status_pool_base_iova + XRING_VPU_VDEC_STATUS_POOL_SIZE;
        p->reg_hw_addr = p->reg_phy_addr;
        p->reg_total_size = XRING_VPU_VDEC_REGBUF_POOL_SIZE;
        p->reg_unit_size = XRING_VPU_VDEC_REGBUF_POOL_SIZE;
        break;
    }
    case XRING_VPU_VENC_IOC_GET_VCMD: {
        struct xring_vpu_venc_config_param *cfg = (struct xring_vpu_venc_config_param *)arg;
        if (cfg->module_type != XRING_VCMD_MOD_ENCODER) {
            rc = -EINVAL;
            break;
        }
        memset(cfg, 0, sizeof(*cfg));
        cfg->module_type = XRING_VCMD_MOD_ENCODER;
        cfg->vcmd_core_num = 1u;
        cfg->submodule_main_addr = XRING_VPU_VENC_MAIN_OFF;
        cfg->status_main_addr = m->status_main_addr;
        cfg->submodule_dec400_addr = XRING_VPU_SUBMOD_NONE;
        cfg->submodule_l2cache_addr = XRING_VPU_SUBMOD_NONE;
        cfg->submodule_mmu_addr[0] = XRING_VPU_SUBMOD_NONE;
        cfg->submodule_mmu_addr[1] = XRING_VPU_SUBMOD_NONE;
        cfg->submodule_axife_addr[0] = XRING_VPU_VENC_AXIFE0_OFF;
        cfg->status_axife_addr[0] = 0x0800u;
        cfg->submodule_axife_addr[1] = XRING_VPU_SUBMOD_NONE;
        cfg->submodule_ufbc_addr = XRING_VPU_VENC_EFBC_OFF;
        cfg->status_ufbc_addr = 0x1800u;
        cfg->vcmd_hw_version_id = m->vcmd_hw_ver;
        break;
    }
    case XRING_VPU_VENC_IOC_RESERVE: {
        uint8_t *raw = (uint8_t *)arg;
        uint8_t mode = m->fd_abi[slot];
        uint16_t id;

        if (m->kernel_abi == XRING_VPU_VENC_MOCK_KERNEL_LEGACY_48B) {
            mode = 1u;
        } else if (m->kernel_abi == XRING_VPU_VENC_MOCK_KERNEL_OS4_64B) {
            mode = 2u;
        } else if (mode == 0u) {
            enum xring_vpu_venc_abi_mode det = xring_vpu_venc_detect_abi_raw48(raw);
            mode = (det == XRING_VPU_VENC_ABI_OS4_64B) ? 2u : 1u;
        }
        m->fd_abi[slot] = mode;
        m->latched_fd_abi = mode;

        if (m->has_reserved) {
            rc = -EBUSY;
            break;
        }
        id = (uint16_t)(m->next_cmdbuf_id % XRING_VPU_VDEC_SLOT_COUNT);
        m->next_cmdbuf_id++;
        m->reserved_id = id;
        m->reserved_fd = fd;
        m->has_reserved = true;
        m->linked_active = false;
        m->reserve_count++;

        if (mode == 2u) {
            struct xring_vpu_venc_exchange_param_os4 os4;
            memcpy(&os4, raw, sizeof(os4));
            if (os4.module_type != XRING_VCMD_MOD_ENCODER ||
                os4.cmdbuf_size > XRING_VPU_VDEC_SLOT_BYTES) {
                m->has_reserved = false;
                m->reserved_fd = -1;
                rc = -EINVAL;
                break;
            }
            m->last_clk_format = os4.clk_info.format;
            os4.cmdbuf_id = id;
            os4.cmdbuf_size = (m->vcmd_hw_ver < XRING_VPU_VCMD_HW_VER_1_5_5) ? 8u : 4u;
            memcpy(raw, &os4, sizeof(os4));
            m->reserve_64b_count++;
        } else {
            struct xring_vpu_venc_exchange_param ex;
            memcpy(&ex, raw, sizeof(ex));
            if (ex.module_type != XRING_VCMD_MOD_ENCODER ||
                ex.cmdbuf_size > XRING_VPU_VDEC_SLOT_BYTES) {
                m->has_reserved = false;
                m->reserved_fd = -1;
                rc = -EINVAL;
                break;
            }
            ex.cmdbuf_id = id;
            ex.cmdbuf_size = XRING_VPU_VDEC_SLOT_BYTES;
            memcpy(raw, &ex, sizeof(ex));
            m->reserve_48b_count++;
        }
        break;
    }
    case XRING_VPU_VENC_IOC_LINK_RUN: {
        uint8_t *raw = (uint8_t *)arg;
        uint16_t cid;
        uint16_t csz;
        uint64_t intr_ctrl = 0u;
        bool end_cmd;

        if (!m->has_reserved || m->reserved_fd != fd) {
            rc = -EINVAL;
            break;
        }
        if (m->fd_abi[slot] == 2u) {
            struct xring_vpu_venc_exchange_param_os4 os4;
            memcpy(&os4, raw, sizeof(os4));
            cid = os4.cmdbuf_id;
            csz = os4.cmdbuf_size;
            intr_ctrl = os4.interrupt_ctrl;
            end_cmd = (os4.flags & XRING_VPU_VENC_OS4_FLAG_HAS_END_CMD) != 0u;
            m->last_clk_format = os4.clk_info.format;
            os4.core_id = 0u;
            memcpy(raw, &os4, sizeof(os4));
        } else {
            struct xring_vpu_venc_exchange_param ex;
            memcpy(&ex, raw, sizeof(ex));
            cid = ex.cmdbuf_id;
            csz = ex.cmdbuf_size;
            end_cmd = (ex.has_end_cmd != 0u);
            ex.core_id = 0u;
            memcpy(raw, &ex, sizeof(ex));
        }
        if (cid != m->reserved_id || csz < XRING_VPU_VDEC_SLOT_MIN_BYTES ||
            csz > XRING_VPU_VDEC_SLOT_BYTES) {
            rc = -EINVAL;
            break;
        }
        m->last_has_end_cmd = end_cmd;
        m->last_link_cmdbuf_size = csz;
        m->last_link_interrupt_ctrl = intr_ctrl;
        m->link_run_count++;
        m->linked_active = true;
        rc = hevc_mock_audit_and_run_locked(m);
        break;
    }
    case XRING_VPU_VENC_IOC_WAIT: {
        uint16_t *id_ptr = (uint16_t *)arg;
        m->wait_count++;
        if (!m->has_reserved || m->reserved_fd != fd || !m->linked_active ||
            *id_ptr != m->reserved_id) {
            rc = -EINVAL;
            break;
        }
        if (m->fd_abi[slot] == 2u && m->inject_freezer_retries > 0u) {
            m->inject_freezer_retries--;
            rc = XRING_VPU_VENC_WAIT_FREEZING_RET;
            break;
        }
        if (m->inject_wait_rc != 0) {
            rc = m->inject_wait_rc;
            break;
        }
        *id_ptr = m->override_wait_id ? m->inject_wait_id : m->reserved_id;
        if (m->inject_post_poison)
            m->hw_build_id = m->post_job_hw_build_id;
        m->linked_active = false;
        break;
    }
    case XRING_VPU_VENC_IOC_RELEASE: {
        uint16_t cid = *(const uint16_t *)arg;
        if (!m->has_reserved || m->reserved_fd != fd || cid != m->reserved_id) {
            rc = -EINVAL;
            break;
        }
        m->has_reserved = false;
        m->linked_active = false;
        m->reserved_fd = -1;
        m->release_count++;
        break;
    }
    default:
        rc = -ENOTTY;
        break;
    }

    pthread_mutex_unlock(&m->lock);
    return rc;
}

static int hevc_mock_read_regbuf(void *user_ctx, int fd, uint32_t off, uint32_t *out_word)
{
    struct xring_vpu_hevc_mock_venc *m = (struct xring_vpu_hevc_mock_venc *)user_ctx;

    if (!m || !out_word || (off & 0x3u) != 0u)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    if (hevc_mock_fd_slot_locked(m, fd) < 0) {
        pthread_mutex_unlock(&m->lock);
        return -EBADF;
    }
    if (off == 0u)
        *out_word = m->vcmd_hw_ver;
    else if (off == XRING_VPU_VENC_MAIN_OFF)
        *out_word = m->vce_hw_id;
    else if (off == XRING_VPU_VENC_MAIN_OFF + XRING_VPU_VENC_HW_BUILD_ID_OFF)
        *out_word = m->hw_build_id;
    else if (off < XRING_VPU_VDEC_REGBUF_POOL_SIZE)
        *out_word = 0u;
    else {
        pthread_mutex_unlock(&m->lock);
        return -EINVAL;
    }
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int hevc_mock_write_cmdbuf(void *user_ctx,
                                  int fd,
                                  uint16_t cmdbuf_id,
                                  const uint32_t *words,
                                  size_t word_count)
{
    struct xring_vpu_hevc_mock_venc *m = (struct xring_vpu_hevc_mock_venc *)user_ctx;
    size_t slot_words = XRING_VPU_VDEC_SLOT_BYTES / sizeof(uint32_t);

    if (!m || !words || word_count == 0u || word_count > slot_words)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    if (hevc_mock_fd_slot_locked(m, fd) < 0) {
        pthread_mutex_unlock(&m->lock);
        return -EBADF;
    }
    if (!m->has_reserved || m->reserved_fd != fd || cmdbuf_id != m->reserved_id) {
        pthread_mutex_unlock(&m->lock);
        return -EINVAL;
    }
    memset(m->last_cmdbuf, 0, sizeof(m->last_cmdbuf));
    memcpy(m->last_cmdbuf, words, word_count * sizeof(uint32_t));
    if (m->inject_dirty_slot_pad && word_count < slot_words)
        m->last_cmdbuf[slot_words - 1u] = 0xDEADC0DEu;
    m->last_cmdbuf_words = word_count;
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int hevc_mock_read_status(void *user_ctx,
                                 int fd,
                                 uint16_t cmdbuf_id,
                                 uint32_t status_inner_off,
                                 uint32_t *out_words,
                                 size_t word_count)
{
    struct xring_vpu_hevc_mock_venc *m = (struct xring_vpu_hevc_mock_venc *)user_ctx;

    if (!m || !out_words || word_count == 0u || word_count > XRING_VPU_HEVC_ENC_STATUS_WORDS)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    if (hevc_mock_fd_slot_locked(m, fd) < 0) {
        pthread_mutex_unlock(&m->lock);
        return -EBADF;
    }
    if (!m->has_reserved || m->reserved_fd != fd || cmdbuf_id != m->reserved_id ||
        status_inner_off != m->status_main_addr) {
        pthread_mutex_unlock(&m->lock);
        return -EINVAL;
    }
    memcpy(out_words, m->status_words, word_count * sizeof(uint32_t));
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int hevc_mock_dma_open(void *user_ctx, const char *heap, const char *memmap, void **out_h)
{
    (void)heap;
    (void)memmap;
    if (!user_ctx || !out_h)
        return -EINVAL;
    *out_h = user_ctx;
    return 0;
}

static void hevc_mock_dma_close(void *user_ctx, void *handle)
{
    (void)user_ctx;
    (void)handle;
}

static int hevc_mock_dma_alloc(void *user_ctx,
                               void *handle,
                               size_t size,
                               uint32_t memmap_flag,
                               struct xring_vpu_dmabuf *out)
{
    struct xring_vpu_hevc_mock_venc *m = (struct xring_vpu_hevc_mock_venc *)user_ctx;
    uint64_t aligned = 0u;
    size_t i;

    (void)handle;
    if (!m || !out || size == 0u || size > HEVC_VENC_MAX_DMABUF_BYTES)
        return -EINVAL;
    if (!align_up_u64((uint64_t)size, XRING_VPU_HEVC_ENC_PAGE_BYTES, &aligned) ||
        aligned > HEVC_VENC_MAX_DMABUF_BYTES)
        return -EINVAL;

    pthread_mutex_lock(&m->lock);
    m->alloc_count++;
    if (m->fail_alloc_at != 0u && m->alloc_count == m->fail_alloc_at) {
        pthread_mutex_unlock(&m->lock);
        return -ENOMEM;
    }
    for (i = 0u; i < XRING_VPU_HEVC_ENC_MOCK_MAX_BUFS; i++) {
        if (!m->bufs[i].in_use) {
            uint8_t *mem = (uint8_t *)calloc(1u, (size_t)aligned);
            if (!mem) {
                pthread_mutex_unlock(&m->lock);
                return -ENOMEM;
            }
            m->bufs[i].in_use = true;
            m->bufs[i].iova = m->next_iova;
            m->bufs[i].host_mem = mem;
            m->bufs[i].size = (size_t)aligned;
            m->bufs[i].memmap_flag = memmap_flag;
            m->next_iova += aligned + HEVC_VENC_MOCK_IOVA_GAP;

            memset(out, 0, sizeof(*out));
            out->dmabuf_fd = HEVC_VENC_MOCK_DMABUF_FD_BASE + (int)i;
            out->size = (size_t)aligned;
            out->iova = m->bufs[i].iova;
            out->cpu_va = mem;
            out->memmap_flag = memmap_flag;
            pthread_mutex_unlock(&m->lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&m->lock);
    return -ENOSPC;
}

static int hevc_mock_dma_sync(void *user_ctx,
                              void *handle,
                              struct xring_vpu_dmabuf *buf,
                              uint64_t flags)
{
    struct xring_vpu_hevc_mock_venc *m = (struct xring_vpu_hevc_mock_venc *)user_ctx;

    (void)handle;
    (void)flags;
    if (!m || !buf)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    m->sync_count++;
    if (m->fail_sync_at != 0u && m->sync_count == m->fail_sync_at) {
        pthread_mutex_unlock(&m->lock);
        return -EIO;
    }
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static void hevc_mock_dma_free(void *user_ctx, void *handle, struct xring_vpu_dmabuf *buf)
{
    struct xring_vpu_hevc_mock_venc *m = (struct xring_vpu_hevc_mock_venc *)user_ctx;
    size_t i;

    (void)handle;
    if (!m || !buf)
        return;
    pthread_mutex_lock(&m->lock);
    for (i = 0u; i < XRING_VPU_HEVC_ENC_MOCK_MAX_BUFS; i++) {
        if (m->bufs[i].in_use && m->bufs[i].iova == buf->iova) {
            free(m->bufs[i].host_mem);
            memset(&m->bufs[i], 0, sizeof(m->bufs[i]));
            m->free_count++;
            break;
        }
    }
    pthread_mutex_unlock(&m->lock);
    memset(buf, 0, sizeof(*buf));
    buf->dmabuf_fd = -1;
}

XRING_VPU_API int xring_vpu_hevc_mock_venc_init(struct xring_vpu_hevc_mock_venc *m)
{
    if (!m)
        return -EINVAL;
    memset(m, 0, sizeof(*m));
    if (pthread_mutex_init(&m->lock, NULL) != 0)
        return -EAGAIN;
    m->lock_init = true;
    m->kernel_abi = XRING_VPU_VENC_MOCK_KERNEL_DUAL;
    m->reserved_fd = -1;
    m->vcmd_hw_ver = XRING_VPU_VCMD_HW_VER_1_5_0;
    m->vce_hw_id = XRING_VPU_VCE_HW_VER_O1;
    m->hw_build_id = XRING_VPU_HW_BUILD_ID_VC9000E;
    m->allow_ds_a16 = true;
    m->allow_tmp_coeff_zero = false;
    m->allow_swreg118_legacy = false;
    m->allow_axi_align_mode = XRING_VPU_HEVC_ENC_AXI_ALIGN_ZERO;
    m->allow_swreg261_tilew = false;
    m->allow_swreg224_zero = false;
    m->allow_swreg213_auto = false;
    m->post_job_hw_build_id = XRING_VPU_HW_BUILD_ID_VC9000E;
    m->next_iova = HEVC_VENC_MOCK_IOVA_BASE;
    m->status_pool_base_iova = HEVC_VENC_MOCK_STATUS_IOVA;
    m->status_main_addr = 0u;
    return 0;
}

XRING_VPU_API void xring_vpu_hevc_mock_venc_destroy(struct xring_vpu_hevc_mock_venc *m)
{
    size_t i;

    if (!m)
        return;
    if (m->lock_init)
        pthread_mutex_lock(&m->lock);
    for (i = 0u; i < XRING_VPU_HEVC_ENC_MOCK_MAX_BUFS; i++) {
        if (m->bufs[i].in_use) {
            free(m->bufs[i].host_mem);
            memset(&m->bufs[i], 0, sizeof(m->bufs[i]));
        }
    }
    if (m->lock_init) {
        pthread_mutex_unlock(&m->lock);
        pthread_mutex_destroy(&m->lock);
        m->lock_init = false;
    }
}

XRING_VPU_API void xring_vpu_hevc_mock_venc_get_ops(struct xring_vpu_hevc_mock_venc *m,
                                                    struct xring_vpu_dev_ops *out_dev_ops,
                                                    xring_vpu_read_status_fn *out_status_fn,
                                                    void **out_status_ctx,
                                                    struct xring_vpu_dmabuf_ops *out_dmabuf_ops)
{
    if (out_dev_ops) {
        memset(out_dev_ops, 0, sizeof(*out_dev_ops));
        out_dev_ops->user_ctx = m;
        out_dev_ops->open_fn = hevc_mock_open;
        out_dev_ops->close_fn = hevc_mock_close;
        out_dev_ops->ioctl_fn = hevc_mock_ioctl;
        out_dev_ops->read_regbuf_fn = hevc_mock_read_regbuf;
        out_dev_ops->write_cmdbuf_fn = hevc_mock_write_cmdbuf;
    }
    if (out_status_fn)
        *out_status_fn = hevc_mock_read_status;
    if (out_status_ctx)
        *out_status_ctx = m;
    if (out_dmabuf_ops) {
        memset(out_dmabuf_ops, 0, sizeof(*out_dmabuf_ops));
        out_dmabuf_ops->user_ctx = m;
        out_dmabuf_ops->open_ctx_fn = hevc_mock_dma_open;
        out_dmabuf_ops->close_ctx_fn = hevc_mock_dma_close;
        out_dmabuf_ops->alloc_and_map_fn = hevc_mock_dma_alloc;
        out_dmabuf_ops->sync_fn = hevc_mock_dma_sync;
        out_dmabuf_ops->unmap_and_free_fn = hevc_mock_dma_free;
    }
}

/* =========================================================================
 * Part 4: End-to-End Single-Frame HEVC 8-bit/10-bit IDR Encode Pipeline
 * ========================================================================= */

struct hevc_enc_slot_ctx {
    const struct xring_vpu_hevc_enc_reg_image *regs;
    uint16_t                                   main_off;
    uint32_t                                   vcmd_hw_ver;
    bool                                       has_end_cmd;
};

static int hevc_enc_build_for_slot(void *ctx,
                                   uint16_t cmdbuf_id,
                                   uint64_t status_dst_iova,
                                   uint32_t *out_words,
                                   size_t max_words,
                                   size_t *out_word_count)
{
    const struct hevc_enc_slot_ctx *bc = (const struct hevc_enc_slot_ctx *)ctx;

    (void)cmdbuf_id;
    return xring_vpu_hevc_enc_build_vcmd(bc->regs, bc->main_off, status_dst_iova,
                                         bc->vcmd_hw_ver, bc->has_end_cmd,
                                         out_words, max_words, out_word_count);
}

static int hevc_sync_if_set(const struct xring_vpu_dmabuf_ops *ops,
                            void *handle,
                            struct xring_vpu_dmabuf *buf,
                            uint64_t flags)
{
    if (!ops->sync_fn)
        return 0;
    return ops->sync_fn(ops->user_ctx, handle, buf, flags);
}

static void copy_tight_input_to_planes(const uint8_t *raw,
                                       const struct xring_vpu_hevc_enc_buf_layout *l,
                                       uint8_t *dst_y,
                                       uint8_t *dst_uv)
{
    bool is10 = (l->bit_depth == 10u);
    size_t row_bytes = (size_t)l->width * (is10 ? 2u : 1u);
    const uint8_t *src_uv = raw + row_bytes * (size_t)l->height;
    uint32_t uv_h = l->height >> 1;
    uint32_t a8_uv_h = l->a8_height >> 1;
    uint32_t y;

    memset(dst_y, 0, l->in_y_bytes);
    for (y = 0u; y < l->height; y++) {
        const uint8_t *sr = raw + (size_t)y * row_bytes;
        uint8_t *dr = dst_y + (size_t)y * (size_t)l->in_lu_byte_stride;
        memcpy(dr, sr, row_bytes);
        if (l->in_lu_byte_stride > row_bytes) {
            if (!is10) {
                memset(dr + row_bytes, sr[row_bytes - 1u], l->in_lu_byte_stride - row_bytes);
            } else {
                uint16_t last_px = read_le16_hevc(sr + row_bytes - 2u);
                size_t x;
                for (x = row_bytes; x + 1u < l->in_lu_byte_stride; x += 2u)
                    write_le16_hevc(dr + x, last_px);
            }
        }
    }
    for (y = l->height; y < l->a8_height; y++) {
        const uint8_t *prev = dst_y + (size_t)(l->height - 1u) * (size_t)l->in_lu_byte_stride;
        uint8_t *dr = dst_y + (size_t)y * (size_t)l->in_lu_byte_stride;
        memcpy(dr, prev, l->in_lu_byte_stride);
    }

    memset(dst_uv, 0, l->in_uv_bytes);
    for (y = 0u; y < uv_h; y++) {
        const uint8_t *sr = src_uv + (size_t)y * row_bytes;
        uint8_t *dr = dst_uv + (size_t)y * (size_t)l->in_ch_byte_stride;
        memcpy(dr, sr, row_bytes);
        if (l->in_ch_byte_stride > row_bytes) {
            if (!is10) {
                uint8_t last_u = sr[row_bytes - 2u];
                uint8_t last_v = sr[row_bytes - 1u];
                size_t x;
                for (x = row_bytes; x + 1u < l->in_ch_byte_stride; x += 2u) {
                    dr[x + 0u] = last_u;
                    dr[x + 1u] = last_v;
                }
            } else {
                uint16_t last_u = read_le16_hevc(sr + row_bytes - 4u);
                uint16_t last_v = read_le16_hevc(sr + row_bytes - 2u);
                size_t x;
                for (x = row_bytes; x + 3u < l->in_ch_byte_stride; x += 4u) {
                    write_le16_hevc(dr + x + 0u, last_u);
                    write_le16_hevc(dr + x + 2u, last_v);
                }
            }
        }
    }
    for (y = uv_h; y < a8_uv_h; y++) {
        const uint8_t *prev = dst_uv + (size_t)(uv_h - 1u) * (size_t)l->in_ch_byte_stride;
        uint8_t *dr = dst_uv + (size_t)y * (size_t)l->in_ch_byte_stride;
        memcpy(dr, prev, l->in_ch_byte_stride);
    }
}

XRING_VPU_API int xring_vpu_hevc_encode_idr_frame(const uint8_t *raw_input,
                                                  size_t raw_input_len,
                                                  const struct xring_vpu_hevc_enc_params *params,
                                                  const struct xring_vpu_hevc_encode_opts *opts,
                                                  uint8_t **out_hevc,
                                                  size_t *out_hevc_len,
                                                  struct xring_vpu_hevc_encode_result *out_res)
{
    struct xring_vpu_hevc_encode_opts local_opts;
    struct xring_vpu_hevc_encode_result *res = NULL;
    struct xring_vpu_hevc_enc_reg_image *reg_img = NULL;
    struct xring_vpu_hevc_mock_venc *owned_mock = NULL;
    struct xring_vpu_hevc_mock_venc *audit_mock = NULL;
    struct xring_vpu_dev_ops dev_ops;
    struct xring_vpu_dmabuf_ops dma_ops;
    xring_vpu_read_status_fn status_fn = NULL;
    void *status_ctx = NULL;
    void *dma_handle = NULL;
    struct xring_vpu_venc_session sess;
    bool sess_init = false;
    struct xring_vpu_dmabuf dmabufs[XRING_VPU_HEVC_ENC_DMA_BUF_COUNT];
    bool dmabuf_alloc[XRING_VPU_HEVC_ENC_DMA_BUF_COUNT];
    size_t dmabuf_sizes[XRING_VPU_HEVC_ENC_DMA_BUF_COUNT];
    struct xring_vpu_hevc_enc_hw_bufs hw_bufs;
    struct xring_vpu_venc_clk_info clk_info;
    struct hevc_enc_slot_ctx bctx;
    const char *dev_path;
    uint8_t *annexb = NULL;
    size_t annexb_len = 0u;
    size_t alloc_count;
    size_t i;
    int rc;

    if (out_hevc)
        *out_hevc = NULL;
    if (out_hevc_len)
        *out_hevc_len = 0u;
    if (out_res)
        memset(out_res, 0, sizeof(*out_res));
    if (!raw_input || !params || !out_hevc || !out_hevc_len)
        return -EINVAL;
    if (params->frame_is_p)
        return -ENOTSUP;

    memset(&local_opts, 0, sizeof(local_opts));
    if (opts)
        local_opts = *opts;

    res = (struct xring_vpu_hevc_encode_result *)calloc(1u, sizeof(*res));
    reg_img = (struct xring_vpu_hevc_enc_reg_image *)calloc(1u, sizeof(*reg_img));
    if (!res || !reg_img) {
        free(res);
        free(reg_img);
        return -ENOMEM;
    }

    memset(dmabufs, 0, sizeof(dmabufs));
    memset(dmabuf_alloc, 0, sizeof(dmabuf_alloc));
    for (i = 0u; i < XRING_VPU_HEVC_ENC_DMA_BUF_COUNT; i++)
        dmabufs[i].dmabuf_fd = -1;

    rc = xring_vpu_hevc_enc_calc_buf_layout(params, &res->layout);
    if (rc != 0)
        goto cleanup;
    if (raw_input_len != res->layout.tight_input_bytes) {
        rc = -EINVAL;
        goto cleanup;
    }

    rc = xring_vpu_hevc_enc_emit_headers_annexb(params,
                                                res->hdr_buf, sizeof(res->hdr_buf),
                                                &res->hdr_buf_len,
                                                &res->vps_bytes, &res->sps_bytes,
                                                &res->pps_bytes, &res->sei_bytes);
    if (rc != 0)
        goto cleanup;
    res->hdr_total_bytes = res->hdr_buf_len;

    if (local_opts.mock_mode) {
        bool any_custom = (local_opts.dev_ops != NULL) ||
                          (local_opts.dmabuf_ops != NULL) ||
                          (local_opts.read_status_fn != NULL);
        bool all_custom = (local_opts.dev_ops != NULL) &&
                          (local_opts.dmabuf_ops != NULL) &&
                          (local_opts.read_status_fn != NULL);
        if (any_custom && !all_custom) {
            rc = -EINVAL;
            goto cleanup;
        }
    }

    if (local_opts.mock_mode && !local_opts.dev_ops && !local_opts.dmabuf_ops) {
        owned_mock = (struct xring_vpu_hevc_mock_venc *)calloc(1u, sizeof(*owned_mock));
        if (!owned_mock) {
            rc = -ENOMEM;
            goto cleanup;
        }
        rc = xring_vpu_hevc_mock_venc_init(owned_mock);
        if (rc != 0) {
            free(owned_mock);
            owned_mock = NULL;
            goto cleanup;
        }
        owned_mock->kernel_abi = local_opts.mock_kernel_abi;
        owned_mock->allow_p010_byte_stride = params->ab_p010_byte_stride;
        owned_mock->allow_r193_bit3 = params->ab_r193_bit3;
        owned_mock->allow_swreg194_h264 = params->ab_swreg194_h264;
        owned_mock->allow_tmp_coeff_zero = params->ab_tmp_coeff_zero;
        owned_mock->allow_swreg118_legacy = params->ab_swreg118_legacy;
        owned_mock->allow_axi_align_mode = params->ab_axi_align_mode;
        owned_mock->allow_swreg261_tilew = params->ab_swreg261_tilew;
        owned_mock->allow_swreg224_zero = params->ab_swreg224_zero;
        owned_mock->allow_swreg213_auto = params->ab_swreg213_auto;
        owned_mock->allow_ds_a16 = params->ab_ds_a16;
        owned_mock->expected_ref_ds_override = params->ref_ds_lu_stride_override;
        xring_vpu_hevc_mock_venc_get_ops(owned_mock, &dev_ops, &status_fn, &status_ctx, &dma_ops);
        audit_mock = owned_mock;
        res->mock_used = true;
    } else {
        if (local_opts.dev_ops)
            dev_ops = *local_opts.dev_ops;
        else
            xring_vpu_posix_dev_ops(&dev_ops);
        if (local_opts.dmabuf_ops)
            dma_ops = *local_opts.dmabuf_ops;
        else
            xring_vpu_posix_dmabuf_ops(&dma_ops);
        status_fn = local_opts.read_status_fn;
        status_ctx = local_opts.status_ctx;
        res->mock_used = local_opts.mock_mode;
        if (local_opts.mock_mode && dev_ops.ioctl_fn == hevc_mock_ioctl)
            audit_mock = (struct xring_vpu_hevc_mock_venc *)dev_ops.user_ctx;
    }

    if (!dma_ops.open_ctx_fn || !dma_ops.close_ctx_fn ||
        !dma_ops.alloc_and_map_fn || !dma_ops.sync_fn || !dma_ops.unmap_and_free_fn) {
        rc = -EINVAL;
        goto cleanup;
    }

    dev_path = (local_opts.venc_dev_path && local_opts.venc_dev_path[0] != '\0')
                   ? local_opts.venc_dev_path
                   : "/dev/xring_venc";

    rc = xring_vpu_venc_session_init(&sess, &dev_ops, local_opts.abi_mode);
    if (rc != 0)
        goto cleanup;
    sess_init = true;

    rc = xring_vpu_venc_session_open(&sess, dev_path, &res->health);
    if (rc != 0)
        goto cleanup;
    res->abi_used = sess.abi_mode;
    res->has_end_cmd = (sess.abi_mode != XRING_VPU_VENC_ABI_OS4_64B_JMP);

    rc = dma_ops.open_ctx_fn(dma_ops.user_ctx, local_opts.dma_heap_path,
                             local_opts.memmap_dev_path, &dma_handle);
    if (rc != 0)
        goto cleanup;

    dmabuf_sizes[0] = res->layout.in_y_bytes;
    dmabuf_sizes[1] = res->layout.in_uv_bytes;
    dmabuf_sizes[2] = res->layout.in_cr_guard_bytes;
    dmabuf_sizes[3] = res->layout.out_strm_bytes;
    dmabuf_sizes[4] = res->layout.size_tbl_bytes;
    dmabuf_sizes[5] = res->layout.rec_y_bytes;
    dmabuf_sizes[6] = res->layout.rec_c_bytes;
    dmabuf_sizes[7] = res->layout.rec_4n_bytes;
    dmabuf_sizes[8] = res->layout.tmp_coeff_bytes;
    alloc_count = params->ab_tmp_coeff_zero ? 8u : XRING_VPU_HEVC_ENC_DMA_BUF_COUNT;

    for (i = 0u; i < alloc_count; i++) {
        rc = dma_ops.alloc_and_map_fn(dma_ops.user_ctx, dma_handle, dmabuf_sizes[i],
                                      XRING_VPU_MEMMAP_FLAG_ENC, &dmabufs[i]);
        if (rc != 0)
            goto cleanup;
        dmabuf_alloc[i] = true;
        res->dmabufs_allocated++;
        if (!dmabufs[i].cpu_va || dmabufs[i].size < dmabuf_sizes[i] ||
            dmabufs[i].iova == 0u || dmabufs[i].memmap_flag != XRING_VPU_MEMMAP_FLAG_ENC) {
            rc = -EFAULT;
            goto cleanup;
        }
    }

    /* Populate Y and UV input planes with proper cache sync pairing. */
    rc = hevc_sync_if_set(&dma_ops, dma_handle, &dmabufs[0],
                          XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_WRITE);
    if (rc != 0)
        goto cleanup;
    rc = hevc_sync_if_set(&dma_ops, dma_handle, &dmabufs[1],
                          XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_WRITE);
    if (rc != 0) {
        (void)hevc_sync_if_set(&dma_ops, dma_handle, &dmabufs[0],
                               XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
        goto cleanup;
    }
    memset(dmabufs[0].cpu_va, 0, dmabuf_sizes[0]);
    memset(dmabufs[1].cpu_va, 0, dmabuf_sizes[1]);
    copy_tight_input_to_planes(raw_input, &res->layout,
                               (uint8_t *)dmabufs[0].cpu_va,
                               (uint8_t *)dmabufs[1].cpu_va);
    rc = hevc_sync_if_set(&dma_ops, dma_handle, &dmabufs[1],
                          XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
    {
        int rc0 = hevc_sync_if_set(&dma_ops, dma_handle, &dmabufs[0],
                                   XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
        if (rc == 0)
            rc = rc0;
    }
    if (rc != 0)
        goto cleanup;

    /* Zero-initialize output, size_tbl, recon, and TMP_COEFF DMA-BUFs. */
    for (i = 2u; i < alloc_count; i++) {
        rc = hevc_sync_if_set(&dma_ops, dma_handle, &dmabufs[i],
                              XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_WRITE);
        if (rc != 0)
            goto cleanup;
        memset(dmabufs[i].cpu_va, 0, dmabuf_sizes[i]);
        rc = hevc_sync_if_set(&dma_ops, dma_handle, &dmabufs[i],
                              XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
        if (rc != 0)
            goto cleanup;
    }

    memset(&hw_bufs, 0, sizeof(hw_bufs));
    hw_bufs.in_y_iova = dmabufs[0].iova;      hw_bufs.in_y_bytes = dmabuf_sizes[0];
    hw_bufs.in_uv_iova = dmabufs[1].iova;     hw_bufs.in_uv_bytes = dmabuf_sizes[1];
    hw_bufs.in_cr_iova = dmabufs[2].iova;     hw_bufs.in_cr_bytes = dmabuf_sizes[2];
    hw_bufs.out_strm_iova = dmabufs[3].iova;  hw_bufs.out_strm_bytes = dmabuf_sizes[3];
    hw_bufs.out_strm_limit = (uint32_t)dmabuf_sizes[3];
    hw_bufs.size_tbl_iova = dmabufs[4].iova;  hw_bufs.size_tbl_bytes = dmabuf_sizes[4];
    hw_bufs.rec_y_iova = dmabufs[5].iova;     hw_bufs.rec_y_bytes = dmabuf_sizes[5];
    hw_bufs.rec_c_iova = dmabufs[6].iova;     hw_bufs.rec_c_bytes = dmabuf_sizes[6];
    hw_bufs.rec_4n_iova = dmabufs[7].iova;    hw_bufs.rec_4n_bytes = dmabuf_sizes[7];
    if (!params->ab_tmp_coeff_zero) {
        hw_bufs.tmp_coeff_iova = dmabufs[8].iova;
        hw_bufs.tmp_coeff_bytes = dmabuf_sizes[8];
    }

    res->in_y_iova = hw_bufs.in_y_iova;
    res->in_uv_iova = hw_bufs.in_uv_iova;
    res->in_cr_iova = hw_bufs.in_cr_iova;
    res->out_strm_iova = hw_bufs.out_strm_iova;
    res->size_tbl_iova = hw_bufs.size_tbl_iova;
    res->rec_y_iova = hw_bufs.rec_y_iova;
    res->rec_c_iova = hw_bufs.rec_c_iova;
    res->rec_4n_iova = hw_bufs.rec_4n_iova;
    res->tmp_coeff_iova = hw_bufs.tmp_coeff_iova;

    rc = xring_vpu_hevc_enc_build_swregs(params, &hw_bufs, reg_img);
    if (rc != 0)
        goto cleanup;
    memcpy(res->swreg_snapshot, reg_img->swreg, sizeof(res->swreg_snapshot));
    res->swreg5_trigger = reg_img->swreg5_trigger;

    memset(&clk_info, 0, sizeof(clk_info));
    clk_info.format = params->clk_format;
    clk_info.width = params->width;
    clk_info.height = params->height;
    clk_info.fps = (local_opts.fps_hint > 0u) ? local_opts.fps_hint : 30u;
    clk_info.boost = local_opts.boost_hint ? 1u : 0u;

    bctx.regs = reg_img;
    bctx.main_off = sess.cfg_param.submodule_main_addr;
    bctx.vcmd_hw_ver = sess.cfg_param.vcmd_hw_version_id;
    bctx.has_end_cmd = res->has_end_cmd;

    rc = xring_vpu_venc_session_submit_slot_and_wait(
        &sess, hevc_enc_build_for_slot, &bctx,
        status_fn, status_ctx,
        sess.cfg_param.status_main_addr,
        res->status_words, XRING_VPU_HEVC_ENC_STATUS_WORDS,
        local_opts.priority, local_opts.frequency_hz, &clk_info,
        &res->cmdbuf_id, &res->vcmd_word_count, &res->status_slot_iova);
    res->vcmd_byte_len = res->vcmd_word_count * (uint32_t)sizeof(uint32_t);
    res->freezer_retries = (uint32_t)sess.freezer_retries;

    if (audit_mock) {
        pthread_mutex_lock(&audit_mock->lock);
        res->mock_audit_passed = audit_mock->audit_passed;
        res->mock_verified_checks = audit_mock->verified_checks;
        snprintf(res->mock_audit_msg, sizeof(res->mock_audit_msg), "%s", audit_mock->audit_msg);
        pthread_mutex_unlock(&audit_mock->lock);
    }
    if (rc != 0)
        goto cleanup;

    res->status_swreg0 = res->status_words[0];
    res->status_swreg1 = res->status_words[1];
    res->status_swreg9_strm_size = res->status_words[9];
    res->frame_rdy = ((res->status_swreg1 & XRING_VPU_VENC_SWREG1_FRAME_RDY) != 0u);

    if ((res->status_swreg1 & XRING_VPU_VENC_SWREG1_BUFF_FULL) != 0u) {
        rc = -ENOSPC;
        goto cleanup;
    }
    if ((res->status_swreg1 & XRING_VPU_VENC_SWREG1_TIMEOUT) != 0u) {
        rc = -ETIMEDOUT;
        goto cleanup;
    }
    if ((res->status_swreg1 & XRING_VPU_VENC_SWREG1_ERROR_MASK) != 0u || !res->frame_rdy) {
        rc = -EIO;
        goto cleanup;
    }
    if (res->status_swreg9_strm_size == 0u) {
        rc = -EBADMSG;
        goto cleanup;
    }
    if (res->status_swreg9_strm_size > hw_bufs.out_strm_limit) {
        rc = -EOVERFLOW;
        goto cleanup;
    }

    if (params->nal_size_write) {
        rc = hevc_sync_if_set(&dma_ops, dma_handle, &dmabufs[4],
                              XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_READ);
        if (rc != 0)
            goto cleanup;
        res->size_tbl0 = read_le32_hevc((const uint8_t *)dmabufs[4].cpu_va);
        rc = hevc_sync_if_set(&dma_ops, dma_handle, &dmabufs[4],
                              XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_READ);
        if (rc != 0)
            goto cleanup;
        if (res->size_tbl0 != res->status_swreg9_strm_size) {
            rc = -EBADMSG;
            goto cleanup;
        }
    }

    rc = hevc_sync_if_set(&dma_ops, dma_handle, &dmabufs[3],
                          XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_READ);
    if (rc != 0)
        goto cleanup;
    rc = xring_vpu_hevc_enc_assemble_annexb(res->hdr_buf, res->hdr_buf_len,
                                            (const uint8_t *)dmabufs[3].cpu_va,
                                            (size_t)res->status_swreg9_strm_size,
                                            (size_t)hw_bufs.out_strm_limit,
                                            &annexb, &annexb_len, &res->start_code_inserted);
    {
        int rcs = hevc_sync_if_set(&dma_ops, dma_handle, &dmabufs[3],
                                   XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_READ);
        if (rc == 0)
            rc = rcs;
    }
    if (rc != 0)
        goto cleanup;

    res->idr_bytes = (size_t)res->status_swreg9_strm_size + (res->start_code_inserted ? 4u : 0u);
    res->annexb_total_bytes = annexb_len;

cleanup:
    /* Close VENC fd FIRST so any failed in-flight job invokes vcmd_abort() before
     * unmapping DMA-BUFs from media2_smmu! */
    if (sess_init)
        xring_vpu_venc_session_destroy(&sess);

    for (i = XRING_VPU_HEVC_ENC_DMA_BUF_COUNT; i > 0u; i--) {
        size_t idx = i - 1u;
        if (dmabuf_alloc[idx]) {
            dma_ops.unmap_and_free_fn(dma_ops.user_ctx, dma_handle, &dmabufs[idx]);
            dmabuf_alloc[idx] = false;
            res->dmabufs_freed++;
        }
    }
    if (dma_handle)
        dma_ops.close_ctx_fn(dma_ops.user_ctx, dma_handle);
    if (owned_mock) {
        xring_vpu_hevc_mock_venc_destroy(owned_mock);
        free(owned_mock);
    }
    free(reg_img);

    /* Optional VC9000E -> VC9000D HEVC loopback verification (independent memmap fd). */
    if (rc == 0 && local_opts.verify_loopback) {
        struct xring_vpu_hevc_decode_opts dopts;
        struct xring_vpu_hevc_decode_result *dres =
            (struct xring_vpu_hevc_decode_result *)calloc(1u, sizeof(*dres));
        uint8_t *dec_pix = NULL;
        size_t dec_bytes = 0u;
        int lrc;

        res->loopback_requested = true;
        if (!dres) {
            lrc = -ENOMEM;
        } else {
            enum xring_vpu_hevc_out_fmt expect_fmt =
                (res->layout.bit_depth == 10u) ? XRING_VPU_HEVC_OUT_P010 : XRING_VPU_HEVC_OUT_NV12;

            memset(&dopts, 0, sizeof(dopts));
            dopts.mock_mode = local_opts.mock_mode;
            dopts.out_fmt = XRING_VPU_HEVC_OUT_AUTO;
            dopts.vdec_dev_path = local_opts.vdec_dev_path;
            dopts.memmap_dev_path = local_opts.memmap_dev_path;
            dopts.dma_heap_path = local_opts.dma_heap_path;
            if (!local_opts.mock_mode) {
                dopts.dev_ops = local_opts.vdec_dev_ops;
                dopts.dmabuf_ops = local_opts.dmabuf_ops;
            }
            lrc = xring_vpu_hevc_decode_frame(annexb, annexb_len, &dopts,
                                              &dec_pix, &dec_bytes, dres);
            if (lrc == 0) {
                res->loopback_out_width = dres->out_width;
                res->loopback_out_height = dres->out_height;
                res->loopback_out_fmt = dres->out_fmt;
                res->loopback_out_bytes = dec_bytes;
                res->loopback_p010_low6_nonzero = dres->p010_low6_nonzero;
                res->loopback_vdec_swreg1 = dres->status_words[1];
                res->loopback_mock_verified_regs = dres->mock_verified_regs;
                if (dres->out_width != params->width ||
                    dres->out_height != params->height ||
                    dres->out_fmt != expect_fmt ||
                    dec_bytes != res->layout.tight_input_bytes ||
                    (expect_fmt == XRING_VPU_HEVC_OUT_P010 && dres->p010_low6_nonzero != 0u)) {
                    lrc = -EBADMSG;
                }
            }
            free(dec_pix);
            free(dres);
        }
        res->loopback_rc = lrc;
        res->loopback_passed = (lrc == 0);
        if (lrc != 0)
            rc = lrc;
    }

    if (out_res)
        *out_res = *res;
    free(res);

    if (rc != 0) {
        free(annexb);
        return rc;
    }
    *out_hevc = annexb;
    *out_hevc_len = annexb_len;
    return 0;
}
