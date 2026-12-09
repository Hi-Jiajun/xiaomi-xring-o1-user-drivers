/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_h264_encode.c - Independent XRING O1 VC9000E (hw_id=0x90009100,
 * hw_build_id=0x40e28000) H.264 8-bit NV12 Constrained Baseline CAVLC IDR
 * single-frame hardware encoder control plane, 48B/64B dual-ABI session layer,
 * high-fidelity Mock VENC auditor, and Fail-Closed #282 IRQ storm gate probe.
 */
#define _POSIX_C_SOURCE 200809L

#include "xring_vpu_h264_encode.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VENC_MAX_EINTR_RETRIES    16u
#define VENC_RREG_PLACEHOLDER_IOVA UINT64_C(0x0000000010000000)
#define VENC_MOCK_FD              4101
#define VENC_MOCK_DMABUF_FD_BASE  4200
#define VENC_MOCK_DEFAULT_STATUS_IOVA UINT64_C(0x000000040FE00000) /* > 4 GiB exercises 64-bit MSB */
#define VENC_MOCK_DEFAULT_IOVA_BASE   UINT64_C(0x0000000200000000)
#define VENC_MOCK_IOVA_GAP            UINT64_C(0x0000000000010000)
#define VENC_HW_FORMAT_H264_CLK       2u
#define VENC_MAX_DMABUF_BYTES         (64u * 1024u * 1024u) /* matches posix_dmabuf_alloc_and_map */
#define VENC_MIN_MAIN_SUBMOD_OFF      0x0100u               /* protect VCMD controller MMIO 0x000..0x0FF */

/* Non-zero control register constants verified against XRING O1 VC9000E. */
#define VENC_SWREG3_CLK_GATE_INIT     0x3C110000u
#define VENC_SWREG23_25_DISABLE_LOW   0xFFFFFFFFu
#define VENC_SWREG26_INTRA_FACTORS    0x7E9FAB14u
#define VENC_SWREG27_INTRA_FACTORS    0xB1706300u
#define VENC_SWREG81_MAX_BURST_16     0x10000000u
#define VENC_SWREG118_RW1C_PRECLR     0x00000001u
#define VENC_SWREG170_171_ROI_ABS     0x00000001u
#define VENC_SWREG173_QPDELTA_RANGE   10u
#define VENC_SWREG190_NAL_REF_IDC_3   0x0C000000u
#define VENC_SWREG191_NAL_TYPE_IDR    0x14000000u
#define VENC_SWREG193_H264_CAVLC_IDR  0x00100108u
#define VENC_SWREG194_L1_LTIDX7       0x0010011Cu
#define VENC_SWREG195_AREA_MSB_DIS    0x0000FFF0u
#define VENC_SWREG196_CTB_ROWS_SYNC1  0x00100000u
#define VENC_SWREG201_MEAN_THR_5      0x05050505u
#define VENC_SWREG203_DC_THR          0x05000101u
#define VENC_SWREG208_IPCM1_DIS       0x78001FF0u
#define VENC_SWREG209_IPCM1_DIS       0xFFFFFFE0u
#define VENC_SWREG210_212_IPCM2_LOW   0x00000FF8u
#define VENC_SWREG213_IPCM2_BOT_LOW   0x00003FE0u
#define VENC_SWREG236_STRPS_SPS_FLAG  0x00002000u
#define VENC_SWREG244_ROI3_ABS        0x00000004u
#define VENC_SWREG246_AXI_WR_OUT64    0x00001000u
#define VENC_SWREG248_ROI4_ABS        0x00000001u
#define VENC_SWREG249_MSB2_DIS        0x00FFF7F8u
#define VENC_SWREG252_259_ROI3_8_DIS  0xFFFFFFFCu
#define VENC_SWREG260_ROI5_8_ABS      0x01010101u
#define VENC_SWREG261_AXI_RD_OUT64    0x00000400u
#define VENC_SWREG272_URGENT_DIS      0xFFFFFFFFu
#define VENC_SWREG277_LOG2_MAX_4      0x21000000u
#define VENC_SWREG281_CHROMA_420      0x00000004u

/* =========================================================================
 * Internal little-endian, arithmetic, and bit-writer helpers
 * ========================================================================= */

static uint16_t read_le16_enc(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_le32_enc(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void write_le32_enc(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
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

static uint8_t pick_h264_level_idc(uint32_t mb_w, uint32_t mb_h)
{
    static const struct {
        uint64_t max_fs;
        uint8_t  idc;
    } tbl[] = {
        { 99u,    10u }, /* Level 1.0 (matches #254 64x64 golden 0x0a) */
        { 396u,   20u }, /* Level 2.0 (320x240 = 300 MBs) */
        { 792u,   21u },
        { 1620u,  30u },
        { 3600u,  31u }, /* Level 3.1 (1280x720 = 3600 MBs) */
        { 5120u,  32u },
        { 8192u,  40u }, /* Level 4.0 (1920x1080 coded 1920x1088 = 8160 MBs) */
        { 8704u,  42u },
        { 22080u, 50u },
        { 36864u, 51u }  /* Level 5.1 (4096x2160 = 34560 MBs; max 36864 MBs) */
    };
    uint64_t fs = (uint64_t)mb_w * (uint64_t)mb_h;
    uint64_t max_side = (mb_w > mb_h) ? (uint64_t)mb_w : (uint64_t)mb_h;
    uint64_t side_sq = max_side * max_side;
    size_t i;

    /* ITU-T H.264 Table A-1 + Annex A.3.1 (f)/(g): mb_w^2 <= MaxFS*8 and mb_h^2 <= MaxFS*8. */
    for (i = 0u; i < sizeof(tbl) / sizeof(tbl[0]); i++) {
        if (fs <= tbl[i].max_fs && side_sq <= tbl[i].max_fs * 8u)
            return tbl[i].idc;
    }
    return 60u; /* Level 6.0 (ITU-T H.264 Table A-1: max 139264 MBs, covers 4096x4096) */
}

struct enc_bitwriter {
    uint8_t *buf;
    size_t   cap_bytes;
    size_t   bit_pos;
    bool     overflow;
};

static void bw_init(struct enc_bitwriter *bw, uint8_t *buf, size_t cap_bytes)
{
    bw->buf = buf;
    bw->cap_bytes = cap_bytes;
    bw->bit_pos = 0u;
    bw->overflow = false;
    if (buf && cap_bytes > 0u)
        memset(buf, 0, cap_bytes);
}

static void bw_put_bit(struct enc_bitwriter *bw, uint32_t bit)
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

static void bw_put_bits(struct enc_bitwriter *bw, uint32_t val, uint32_t nbits)
{
    uint32_t i;

    for (i = nbits; i > 0u; i--)
        bw_put_bit(bw, (val >> (i - 1u)) & 1u);
}

static void bw_put_ue(struct enc_bitwriter *bw, uint32_t val)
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
        bw_put_bit(bw, 0u);
    for (i = nbits; i > 0u; i--)
        bw_put_bit(bw, (uint32_t)((code >> (i - 1u)) & 1u));
}

static void bw_put_se(struct enc_bitwriter *bw, int32_t val)
{
    uint32_t mapped;

    if (val <= 0) {
        uint64_t mag = (uint64_t)(-(int64_t)val);
        mapped = (uint32_t)(mag * 2u);
    } else {
        mapped = (uint32_t)((uint64_t)val * 2u - 1u);
    }
    bw_put_ue(bw, mapped);
}

static int bw_rbsp_trailing(struct enc_bitwriter *bw, size_t *out_bytes)
{
    bw_put_bit(bw, 1u);
    while ((bw->bit_pos & 7u) != 0u)
        bw_put_bit(bw, 0u);
    if (bw->overflow)
        return -ENOSPC;
    *out_bytes = bw->bit_pos >> 3;
    return 0;
}

static int rbsp_to_annexb_nal(uint8_t nal_hdr,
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

    if (!rbsp || rbsp_len == 0u || !out || !out_len)
        return -EINVAL;
    if ((nal_hdr & 0x80u) != 0u)
        return -EINVAL;

    if (include_start_code) {
        if (out_cap < 5u)
            return -ENOSPC;
        out[pos++] = 0x00u;
        out[pos++] = 0x00u;
        out[pos++] = 0x00u;
        out[pos++] = 0x01u;
    } else if (out_cap < 1u) {
        return -ENOSPC;
    }
    out[pos++] = nal_hdr;

    for (i = 0u; i < rbsp_len; i++) {
        uint8_t b = rbsp[i];
        if (zeros == 2u && b <= 0x03u) {
            if (pos >= out_cap)
                return -ENOSPC;
            out[pos++] = 0x03u;
            zeros = 0u;
        }
        if (pos >= out_cap)
            return -ENOSPC;
        out[pos++] = b;
        zeros = (b == 0x00u) ? (zeros + 1u) : 0u;
    }
    *out_len = pos;
    return 0;
}

static int validate_dims_and_qp(uint32_t width, uint32_t height, uint32_t qp)
{
    if (width < XRING_VPU_H264_ENC_MIN_DIM || width > XRING_VPU_H264_ENC_MAX_DIM ||
        height < XRING_VPU_H264_ENC_MIN_DIM || height > XRING_VPU_H264_ENC_MAX_DIM)
        return -EINVAL;
    if ((width & (XRING_VPU_H264_ENC_DIM_ALIGN - 1u)) != 0u ||
        (height & (XRING_VPU_H264_ENC_DIM_ALIGN - 1u)) != 0u)
        return -EINVAL;
    if (qp > XRING_VPU_H264_ENC_MAX_QP)
        return -EINVAL;
    return 0;
}

static bool intervals_overlap_u64(uint64_t a, uint64_t asz, uint64_t b, uint64_t bsz)
{
    uint64_t a_end;
    uint64_t b_end;

    if (asz == 0u || bsz == 0u)
        return false;
    if (UINT64_MAX - a < asz - 1u || UINT64_MAX - b < bsz - 1u)
        return true; /* Treat wraparound conservatively as overlap */
    a_end = a + (asz - 1u);
    b_end = b + (bsz - 1u);
    return (a <= b_end) && (b <= a_end);
}

static int call_venc_ioctl_retry(const struct xring_vpu_dev_ops *ops,
                                 int fd,
                                 uint32_t req,
                                 void *arg)
{
    uint32_t tries;

    for (tries = 0u; tries < VENC_MAX_EINTR_RETRIES; tries++) {
        int rc = ops->ioctl_fn(ops->user_ctx, fd, req, arg);
        if (rc != -EINTR)
            return rc;
    }
    return -EINTR;
}

static bool is_venc_hw_healthy(uint32_t vce_hw_id, uint32_t hw_build_id,
                               enum xring_vpu_bid_status *out_st)
{
    enum xring_vpu_bid_status st = xring_vpu_hw_build_id_classify(hw_build_id);
    bool poisoned = (st == XRING_VPU_BID_POISON_ZERO ||
                     st == XRING_VPU_BID_POISON_ONES ||
                     st == XRING_VPU_BID_POISON_7D ||
                     st == XRING_VPU_BID_POISON_DEAD);

    if (out_st)
        *out_st = st;
    return ((vce_hw_id >> 16) == XRING_VPU_VCE_HW_ID) && !poisoned;
}

/* =========================================================================
 * Part 1: Parameters, Buffer Layout, SPS/PPS Emission, Register & VCMD Build
 * ========================================================================= */

XRING_VPU_API void xring_vpu_h264_enc_params_default(struct xring_vpu_h264_enc_params *out,
                                                     uint32_t width,
                                                     uint32_t height,
                                                     uint32_t qp)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    out->width = width;
    out->height = height;
    out->qp = qp;
    out->input_lu_stride = 0u;
    out->input_ch_stride = 0u;
    out->out_strm_buf_bytes = 0u;
    out->ref_ds_lu_stride = 0u;
    out->strm_swap = 0x00u; /* OS4 EncAsicControllerInit: regs+0x10 = 0 */
    out->pic_swap = 0x00u;  /* OS4 EncAsicFrameStart: hw_id 0x90009100 inverts NV12 0xF -> 0x0 */
    out->roi_swap = 0x0Fu;  /* OS4 EncAsicControllerInit: .rodata[0xce60] = 0xF */
    out->ctb_rc_swap = 0x00u;
    out->output_strm_mode = 0u; /* Annex-B */
    out->max_trb_size = 2u;     /* matches #254 swreg[4]=0x4090000a */
    out->nal_size_write = true; /* matches #254 swreg[6]=0x00000002 */
    out->pic_height_coded_align16 = ((height & 15u) != 0u);
    out->ab_half_ch_stride = false;
    out->route_bus_err_abn = false;
}

XRING_VPU_API int xring_vpu_h264_enc_calc_buf_layout(const struct xring_vpu_h264_enc_params *params,
                                                     struct xring_vpu_h264_enc_buf_layout *out)
{
    struct xring_vpu_h264_enc_buf_layout l;
    uint64_t coded_w = 0u;
    uint64_t coded_h = 0u;
    uint64_t a64_w = 0u;
    uint64_t a64_h = 0u;
    uint64_t lu_stride;
    uint64_t ch_stride;
    uint64_t tight_nv12;
    uint64_t tmp = 0u;
    uint64_t ds_stride;
    uint64_t mb_h_64;
    uint64_t st_raw;
    uint64_t col_raw;
    int rc;

    if (!params || !out)
        return -EINVAL;
    rc = validate_dims_and_qp(params->width, params->height, params->qp);
    if (rc != 0)
        return rc;
    if (params->strm_swap > 15u || params->pic_swap > 15u ||
        params->roi_swap > 15u || params->ctb_rc_swap > 15u ||
        params->output_strm_mode > 1u || params->max_trb_size > 3u)
        return -EINVAL;
    if (params->ref_ds_lu_stride > XRING_VPU_H264_ENC_MAX_DS_STRIDE)
        return -EINVAL;
    if (params->ref_ds_lu_stride != 0u && (params->ref_ds_lu_stride & 15u) != 0u)
        return -EINVAL;

    lu_stride = (params->input_lu_stride == 0u) ? (uint64_t)params->width
                                                : (uint64_t)params->input_lu_stride;
    if (lu_stride < (uint64_t)params->width || lu_stride > XRING_VPU_H264_ENC_MAX_STRIDE ||
        (lu_stride & 7u) != 0u)
        return -EINVAL;

    if (params->ab_half_ch_stride) {
        if ((uint64_t)params->input_ch_stride != (uint64_t)params->width / 2u ||
            (params->input_ch_stride & 3u) != 0u)
            return -EINVAL;
        ch_stride = (uint64_t)params->input_ch_stride;
    } else {
        ch_stride = (params->input_ch_stride == 0u) ? lu_stride
                                                    : (uint64_t)params->input_ch_stride;
        if (ch_stride < (uint64_t)params->width || ch_stride > XRING_VPU_H264_ENC_MAX_STRIDE ||
            (ch_stride & 7u) != 0u)
            return -EINVAL;
    }

    if (!align_up_u64(params->width, 16u, &coded_w) ||
        !align_up_u64(params->height, 16u, &coded_h) ||
        !align_up_u64(params->width, 64u, &a64_w) ||
        !align_up_u64(params->height, 64u, &a64_h))
        return -EOVERFLOW;

    memset(&l, 0, sizeof(l));
    l.width = params->width;
    l.height = params->height;
    l.coded_width = (uint32_t)coded_w;
    l.coded_height = (uint32_t)coded_h;
    l.aligned64_width = (uint32_t)a64_w;
    l.aligned64_height = (uint32_t)a64_h;
    l.mb_width = (uint16_t)(coded_w / 16u);
    l.mb_height = (uint16_t)(coded_h / 16u);
    l.crop_right = (uint16_t)((coded_w - params->width) / 2u);
    l.crop_bottom = (uint16_t)((coded_h - params->height) / 2u);
    l.level_idc = pick_h264_level_idc(l.mb_width, l.mb_height);
    l.input_lu_stride = (uint32_t)lu_stride;
    l.input_ch_stride = (uint32_t)ch_stride;
    l.ref_lu_stride = (uint32_t)(a64_w * 4u); /* 4x4 tiled luma: align64(w) * 4 */
    l.ref_ch_stride = (uint32_t)(a64_w * 4u); /* 4x4 tiled chroma: (align64(w)>>1) * 8 */
    l.ref_ds_lu_stride = params->ref_ds_lu_stride;

    tight_nv12 = ((uint64_t)params->width * (uint64_t)params->height * 3u) / 2u;
    if (tight_nv12 > (uint64_t)SIZE_MAX)
        return -EOVERFLOW;
    l.tight_nv12_bytes = (size_t)tight_nv12;

    if (!align_up_u64(lu_stride * coded_h, XRING_VPU_H264_ENC_PAGE_BYTES, &tmp) ||
        tmp > (uint64_t)SIZE_MAX || tmp > (uint64_t)VENC_MAX_DMABUF_BYTES)
        return -EOVERFLOW;
    l.in_y_bytes = (size_t)tmp;

    /* For ab_half_ch_stride (swreg[211]=width/2 UV-pair A/B probe), allocate full NV12 UV
     * row width so hardware reading width bytes/row never triggers an SMMU OOB fault. */
    {
        uint64_t eff_uv_row = (ch_stride < (uint64_t)params->width)
                                  ? (uint64_t)params->width
                                  : ch_stride;
        if (!align_up_u64(eff_uv_row * (coded_h / 2u), XRING_VPU_H264_ENC_PAGE_BYTES, &tmp) ||
            tmp > (uint64_t)SIZE_MAX || tmp > (uint64_t)VENC_MAX_DMABUF_BYTES)
            return -EOVERFLOW;
        l.in_uv_bytes = (size_t)tmp;
    }
    l.in_cr_guard_bytes = XRING_VPU_H264_ENC_PAGE_BYTES;

    if (params->out_strm_buf_bytes == 0u) {
        uint64_t want = (tight_nv12 > XRING_VPU_H264_ENC_DEFAULT_STRM_BUF)
                            ? tight_nv12
                            : (uint64_t)XRING_VPU_H264_ENC_DEFAULT_STRM_BUF;
        if (!align_up_u64(want, XRING_VPU_H264_ENC_PAGE_BYTES, &tmp))
            return -EOVERFLOW;
        if (tmp > XRING_VPU_H264_ENC_MAX_STRM_BUF)
            tmp = XRING_VPU_H264_ENC_MAX_STRM_BUF;
        l.out_strm_bytes = (size_t)tmp;
    } else {
        if (params->out_strm_buf_bytes < XRING_VPU_H264_ENC_MIN_STRM_BUF ||
            params->out_strm_buf_bytes > XRING_VPU_H264_ENC_MAX_STRM_BUF ||
            (params->out_strm_buf_bytes & (XRING_VPU_H264_ENC_PAGE_BYTES - 1u)) != 0u)
            return -EINVAL;
        l.out_strm_bytes = (size_t)params->out_strm_buf_bytes;
    }

    /* EncGetSizeTblSize verified formula rounded up to full 4 KiB page(s). */
    mb_h_64 = a64_h >> 4;
    st_raw = ((((mb_h_64 << 1) * 4u) + 11u) & ~UINT64_C(7)) + 64u;
    if (!align_up_u64(st_raw, XRING_VPU_H264_ENC_PAGE_BYTES, &tmp) ||
        tmp > (uint64_t)VENC_MAX_DMABUF_BYTES)
        return -EOVERFLOW;
    l.size_tbl_bytes = (size_t)tmp;

    /* 4x4 tiled reconstructed Y and interleaved UV planes. */
    if (!align_up_u64(a64_w * a64_h, XRING_VPU_H264_ENC_PAGE_BYTES, &tmp) ||
        tmp > (uint64_t)SIZE_MAX || tmp > (uint64_t)VENC_MAX_DMABUF_BYTES)
        return -EOVERFLOW;
    l.rec_y_bytes = (size_t)tmp;

    if (!align_up_u64((a64_w * a64_h) / 2u, XRING_VPU_H264_ENC_PAGE_BYTES, &tmp) ||
        tmp > (uint64_t)SIZE_MAX || tmp > (uint64_t)VENC_MAX_DMABUF_BYTES)
        return -EOVERFLOW;
    l.rec_c_bytes = (size_t)tmp;

    /* Implicit mandatory 4x4 downscaled recon luma buffer (swreg[72/73]). */
    ds_stride = (params->ref_ds_lu_stride > a64_w) ? (uint64_t)params->ref_ds_lu_stride : a64_w;
    if (!align_up_u64((ds_stride * (a64_h >> 2)) >> 2, XRING_VPU_H264_ENC_PAGE_BYTES, &tmp) ||
        tmp > (uint64_t)SIZE_MAX || tmp > (uint64_t)VENC_MAX_DMABUF_BYTES)
        return -EOVERFLOW;
    l.rec_4n_bytes = (size_t)tmp;

    /* Implicit mandatory colctbs store/load buffers (swreg[114/115], [116/117]).
     * Allocates 8 bytes per 16x16 MB in align64(w) x align64(h), covering both
     * 0.5 B/MB H.264 colctb and 4/8 B/MB TMVP hardware configurations. */
    col_raw = (a64_w >> 4) * (a64_h >> 4) * 8u;
    if (!align_up_u64(col_raw, XRING_VPU_H264_ENC_PAGE_BYTES, &tmp) ||
        tmp > (uint64_t)SIZE_MAX || tmp > (uint64_t)VENC_MAX_DMABUF_BYTES)
        return -EOVERFLOW;
    l.colctbs_store_bytes = (size_t)tmp;
    l.colctbs_load_bytes = (size_t)tmp;

    *out = l;
    return 0;
}

XRING_VPU_API int xring_vpu_h264_enc_emit_sps_pps_annexb(uint32_t width,
                                                         uint32_t height,
                                                         uint32_t qp,
                                                         uint8_t *out_buf,
                                                         size_t out_cap,
                                                         size_t *out_len,
                                                         size_t *opt_sps_len,
                                                         size_t *opt_pps_len)
{
    struct enc_bitwriter bw;
    uint8_t sps_rbsp[48];
    uint8_t pps_rbsp[32];
    size_t sps_rbsp_len = 0u;
    size_t pps_rbsp_len = 0u;
    size_t sps_nal_len = 0u;
    size_t pps_nal_len = 0u;
    uint32_t coded_w;
    uint32_t coded_h;
    uint32_t mb_w;
    uint32_t mb_h;
    uint32_t crop_r;
    uint32_t crop_b;
    int rc;

    if (out_len)
        *out_len = 0u;
    if (opt_sps_len)
        *opt_sps_len = 0u;
    if (opt_pps_len)
        *opt_pps_len = 0u;
    if (!out_buf || !out_len)
        return -EINVAL;
    rc = validate_dims_and_qp(width, height, qp);
    if (rc != 0)
        return rc;

    coded_w = (width + 15u) & ~15u;
    coded_h = (height + 15u) & ~15u;
    mb_w = coded_w / 16u;
    mb_h = coded_h / 16u;
    crop_r = (coded_w - width) / 2u;
    crop_b = (coded_h - height) / 2u;

    /* SPS: Constrained Baseline (profile_idc=66, constraint_set0|1=0xC0),
     * poc_type=0, log2_max_frame_num=4, log2_max_poc_lsb=4, max_num_ref_frames=1. */
    bw_init(&bw, sps_rbsp, sizeof(sps_rbsp));
    bw_put_bits(&bw, XRING_VPU_H264_PROFILE_BASELINE, 8u);
    bw_put_bits(&bw, 0xC0u, 8u);
    bw_put_bits(&bw, pick_h264_level_idc(mb_w, mb_h), 8u);
    bw_put_ue(&bw, 0u); /* seq_parameter_set_id */
    bw_put_ue(&bw, 0u); /* log2_max_frame_num_minus4 (4 bits, matches swreg[277]) */
    bw_put_ue(&bw, 0u); /* pic_order_cnt_type = 0 */
    bw_put_ue(&bw, 0u); /* log2_max_pic_order_cnt_lsb_minus4 (4 bits, matches swreg[277]) */
    bw_put_ue(&bw, 1u); /* max_num_ref_frames = 1 */
    bw_put_bit(&bw, 0u); /* gaps_in_frame_num_value_allowed_flag */
    bw_put_ue(&bw, mb_w - 1u);
    bw_put_ue(&bw, mb_h - 1u);
    bw_put_bit(&bw, 1u); /* frame_mbs_only_flag = 1 (progressive) */
    bw_put_bit(&bw, 1u); /* direct_8x8_inference_flag = 1 (required for Level >= 3.0) */
    if (crop_r != 0u || crop_b != 0u) {
        bw_put_bit(&bw, 1u); /* frame_cropping_flag */
        bw_put_ue(&bw, 0u);  /* frame_crop_left_offset */
        bw_put_ue(&bw, crop_r);
        bw_put_ue(&bw, 0u);  /* frame_crop_top_offset */
        bw_put_ue(&bw, crop_b);
    } else {
        bw_put_bit(&bw, 0u);
    }
    bw_put_bit(&bw, 0u); /* vui_parameters_present_flag */
    rc = bw_rbsp_trailing(&bw, &sps_rbsp_len);
    if (rc != 0)
        return rc;

    /* PPS: pps_id=0, sps_id=0, CAVLC (entropy=0), pic_init_qp_minus26 = qp-26,
     * deblocking_filter_control_present_flag=1 (matches swreg[5][8]=1). */
    bw_init(&bw, pps_rbsp, sizeof(pps_rbsp));
    bw_put_ue(&bw, 0u); /* pic_parameter_set_id */
    bw_put_ue(&bw, 0u); /* seq_parameter_set_id */
    bw_put_bit(&bw, 0u); /* entropy_coding_mode_flag = 0 (CAVLC) */
    bw_put_bit(&bw, 0u); /* bottom_field_pic_order_in_frame_present_flag */
    bw_put_ue(&bw, 0u); /* num_slice_groups_minus1 */
    bw_put_ue(&bw, 0u); /* num_ref_idx_l0_default_active_minus1 */
    bw_put_ue(&bw, 0u); /* num_ref_idx_l1_default_active_minus1 */
    bw_put_bit(&bw, 0u); /* weighted_pred_flag */
    bw_put_bits(&bw, 0u, 2u); /* weighted_bipred_idc */
    bw_put_se(&bw, (int32_t)qp - 26); /* pic_init_qp_minus26 */
    bw_put_se(&bw, 0);  /* pic_init_qs_minus26 */
    bw_put_se(&bw, 0);  /* chroma_qp_index_offset */
    bw_put_bit(&bw, 1u); /* deblocking_filter_control_present_flag */
    bw_put_bit(&bw, 0u); /* constrained_intra_pred_flag */
    bw_put_bit(&bw, 0u); /* redundant_pic_cnt_present_flag */
    rc = bw_rbsp_trailing(&bw, &pps_rbsp_len);
    if (rc != 0)
        return rc;

    rc = rbsp_to_annexb_nal(0x67u, true, sps_rbsp, sps_rbsp_len,
                            out_buf, out_cap, &sps_nal_len);
    if (rc != 0)
        return rc;

    rc = rbsp_to_annexb_nal(0x68u, true, pps_rbsp, pps_rbsp_len,
                            out_buf + sps_nal_len, out_cap - sps_nal_len, &pps_nal_len);
    if (rc != 0) {
        memset(out_buf, 0, sps_nal_len);
        return rc;
    }

    *out_len = sps_nal_len + pps_nal_len;
    if (opt_sps_len)
        *opt_sps_len = sps_nal_len;
    if (opt_pps_len)
        *opt_pps_len = pps_nal_len;
    return 0;
}

static int validate_enc_hw_bufs(const struct xring_vpu_h264_enc_buf_layout *l,
                                const struct xring_vpu_h264_enc_hw_bufs *b)
{
    uint64_t addrs[XRING_VPU_H264_ENC_DMA_BUF_COUNT];
    uint64_t sizes[XRING_VPU_H264_ENC_DMA_BUF_COUNT];
    uint64_t mins[XRING_VPU_H264_ENC_DMA_BUF_COUNT];
    size_t i;
    size_t j;

    if (!l || !b)
        return -EINVAL;

    if (b->out_strm_limit < XRING_VPU_H264_ENC_MIN_STRM_BUF ||
        b->out_strm_limit > XRING_VPU_H264_ENC_MAX_STRM_BUF ||
        (size_t)b->out_strm_limit > b->out_strm_bytes ||
        (b->out_strm_limit & 7u) != 0u)
        return -EINVAL;
    if (b->out_strm_bytes > XRING_VPU_H264_ENC_MAX_STRM_BUF)
        return -EINVAL;

    /* Index 1 = in_uv, index 2 = in_cr (may exactly alias in_uv or be distinct guard). */
    addrs[0] = b->in_y_iova;          sizes[0] = b->in_y_bytes;          mins[0] = l->in_y_bytes;
    addrs[1] = b->in_uv_iova;         sizes[1] = b->in_uv_bytes;         mins[1] = l->in_uv_bytes;
    addrs[2] = b->in_cr_iova;         sizes[2] = b->in_cr_bytes;         mins[2] = l->in_cr_guard_bytes;
    addrs[3] = b->out_strm_iova;      sizes[3] = b->out_strm_bytes;      mins[3] = l->out_strm_bytes;
    addrs[4] = b->size_tbl_iova;      sizes[4] = b->size_tbl_bytes;      mins[4] = l->size_tbl_bytes;
    addrs[5] = b->rec_y_iova;         sizes[5] = b->rec_y_bytes;         mins[5] = l->rec_y_bytes;
    addrs[6] = b->rec_c_iova;         sizes[6] = b->rec_c_bytes;         mins[6] = l->rec_c_bytes;
    addrs[7] = b->rec_4n_iova;        sizes[7] = b->rec_4n_bytes;        mins[7] = l->rec_4n_bytes;
    addrs[8] = b->colctbs_store_iova; sizes[8] = b->colctbs_store_bytes; mins[8] = l->colctbs_store_bytes;
    addrs[9] = b->colctbs_load_iova;  sizes[9] = b->colctbs_load_bytes;  mins[9] = l->colctbs_load_bytes;

    for (i = 0u; i < XRING_VPU_H264_ENC_DMA_BUF_COUNT; i++) {
        int rc;
        if (sizes[i] < mins[i] || sizes[i] == 0u || sizes[i] > (uint64_t)VENC_MAX_DMABUF_BYTES)
            return -EINVAL;
        rc = xring_vpu_addr64_validate(addrs[i], sizes[i], XRING_VPU_H264_ENC_IOVA_ALIGN, false);
        if (rc != 0)
            return rc;
    }

    for (i = 0u; i < XRING_VPU_H264_ENC_DMA_BUF_COUNT; i++) {
        for (j = i + 1u; j < XRING_VPU_H264_ENC_DMA_BUF_COUNT; j++) {
            if (i == 1u && j == 2u &&
                addrs[1] == addrs[2] && sizes[1] == sizes[2]) {
                continue; /* Explicit full alias of unused NV12 input_cr -> input_cb allowed */
            }
            if (intervals_overlap_u64(addrs[i], sizes[i], addrs[j], sizes[j]))
                return -EINVAL;
        }
    }
    return 0;
}

XRING_VPU_API int xring_vpu_h264_enc_build_idr_swregs(const struct xring_vpu_h264_enc_params *params,
                                                      const struct xring_vpu_h264_enc_hw_bufs *bufs,
                                                      struct xring_vpu_h264_enc_reg_image *out_regs)
{
    struct xring_vpu_h264_enc_buf_layout l;
    uint32_t *r;
    uint32_t hw_h;
    uint32_t i;
    int rc;

    if (!params || !bufs || !out_regs)
        return -EINVAL;
    rc = xring_vpu_h264_enc_calc_buf_layout(params, &l);
    if (rc != 0)
        return rc;
    rc = validate_enc_hw_bufs(&l, bufs);
    if (rc != 0)
        return rc;

    memset(out_regs, 0, sizeof(*out_regs));
    out_regs->layout = l;
    r = out_regs->swreg;

    /* swreg[1]: pre-clear RW1C IRQ bits (0x1fd) + timeout_int_en (bit 11).
     * irq_type_* bits [24:16] stay 0 in normal encode so completion wakes STALL. */
    r[1] = XRING_VPU_VENC_SWREG1_PRECLR_INIT |
           (params->route_bus_err_abn ? XRING_VPU_VENC_SWREG1_IRQ_TYPE_BUSERR : 0u);

    /* swreg[2]: stream/picture/roi/ctb_rc byte swap (OS4 NV12 default 0x000000F0). */
    r[2] = (((uint32_t)params->strm_swap & 0xFu) << 12) |
           (((uint32_t)params->pic_swap & 0xFu) << 8) |
           (((uint32_t)params->roi_swap & 0xFu) << 4) |
           ((uint32_t)params->ctb_rc_swap & 0xFu);

    /* swreg[3]: clock gating + cu_info_swap defaults from EncAsicControllerInit. */
    r[3] = VENC_SWREG3_CLK_GATE_INIT;

    /* swreg[4]: mode=2 (H.264), min_cb=0, max_cb=1 (16x16), min_trb=0,
     * max_trb_size (default 2), output_strm_mode (0=Annex-B), depth_intra=1, depth_inter=2. */
    r[4] = ((uint32_t)XRING_VPU_H264_ENC_MODE_H264 << 29) |
           (1u << 23) |
           (((uint32_t)params->max_trb_size & 0x3u) << 19) |
           (((uint32_t)params->output_strm_mode & 0x1u) << 18) |
           (1u << 3) |
           2u;

    /* swreg[5]: pic_width/8 [31:22], pic_height/8 [21:11], slice_deblock_override[8]=1,
     * frame_coding_type[2:1]=1 (I-frame), enc_e[0]=0 (triggered separately in step 4). */
    hw_h = params->pic_height_coded_align16 ? l.coded_height : l.height;
    if ((l.width >> 3) > 0x3FFu || (hw_h >> 3) > 0x7FFu)
        return -EINVAL;
    r[5] = ((l.width >> 3) << 22) |
           ((hw_h >> 3) << 11) |
           (1u << 8) |
           (1u << 1);
    out_regs->swreg5_trigger = r[5] | 1u;

    /* swreg[6]: single slice, deblocking enabled, nal_size_write[1]. */
    r[6] = params->nal_size_write ? 0x00000002u : 0x00000000u;

    /* swreg[7]: pic_init_qp[31:26] = qp, cabac_init[25] = 0, pic_qp[13:8] = qp. */
    r[7] = ((params->qp & 0x3Fu) << 26) | ((params->qp & 0x3Fu) << 8);

    /* Mandatory 64-bit DMA address pairs (all verified against libvpuenc.so):
     * encode_pair(regs, max, msb_swreg, lsb_swreg, iova, align, allow_zero). */
    if (xring_vpu_addr64_encode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT,
                                     59u, 8u, bufs->out_strm_iova,
                                     XRING_VPU_H264_ENC_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_encode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT,
                                     58u, 10u, bufs->size_tbl_iova,
                                     XRING_VPU_H264_ENC_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_encode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT,
                                     53u, 12u, bufs->in_y_iova,
                                     XRING_VPU_H264_ENC_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_encode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT,
                                     54u, 13u, bufs->in_uv_iova,
                                     XRING_VPU_H264_ENC_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_encode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT,
                                     55u, 14u, bufs->in_cr_iova,
                                     XRING_VPU_H264_ENC_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_encode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT,
                                     56u, 15u, bufs->rec_y_iova,
                                     XRING_VPU_H264_ENC_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_encode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT,
                                     57u, 16u, bufs->rec_c_iova,
                                     XRING_VPU_H264_ENC_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_encode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT,
                                     73u, 72u, bufs->rec_4n_iova,
                                     XRING_VPU_H264_ENC_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_encode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT,
                                     115u, 114u, bufs->colctbs_store_iova,
                                     XRING_VPU_H264_ENC_IOVA_ALIGN, false) != 0 ||
        xring_vpu_addr64_encode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT,
                                     117u, 116u, bufs->colctbs_load_iova,
                                     XRING_VPU_H264_ENC_IOVA_ALIGN, false) != 0)
        return -EINVAL;

    /* swreg[9]: input = output_strm_buffer_limit; HW overwrites with strm_size. */
    r[9] = bufs->out_strm_limit;

    /* swreg[17] kept 0 (RFC compressor disabled, L0 ref disabled). */

    /* Non-zero disable trap: intra_area / roi1 / roi2 low 8-bit coordinates = 0xFF. */
    r[23] = VENC_SWREG23_25_DISABLE_LOW;
    r[24] = VENC_SWREG23_25_DISABLE_LOW;
    r[25] = VENC_SWREG23_25_DISABLE_LOW;

    /* Intra size/mode cost factors. */
    r[26] = VENC_SWREG26_INTRA_FACTORS;
    r[27] = VENC_SWREG27_INTRA_FACTORS;

    /* swreg[38]: input_format[31:28]=1 (NV12), rowlength[19:6]=input_lu_stride when <=16383
     * (OS4 EncPreProcess/EncAsicFrameStart clears rowlength to 0 when >= 16384),
     * plus H.264 right/bottom fill counts xfill_lsb[5:4] and yfill_lsb[3:1]. */
    {
        uint32_t rowlen = (l.input_lu_stride <= 0x3FFFu) ? l.input_lu_stride : 0u;
        uint32_t xfill = ((l.width & 15u) != 0u) ? ((16u - (l.width & 15u)) >> 1) : 0u;
        uint32_t yfill = ((l.height & 15u) != 0u) ? (16u - (l.height & 15u)) : 0u;
        r[38] = ((uint32_t)XRING_VPU_H264_ENC_FMT_NV12 << 28) |
                ((rowlen & 0x3FFFu) << 6) |
                ((xfill & 0x3u) << 4) |
                ((yfill & 0x7u) << 1);
        /* swreg[193] gets xfill_msb[7:6] and yfill_msb[5:4] below. */
        r[193] = VENC_SWREG193_H264_CAVLC_IDR |
                 (((xfill >> 2) & 0x3u) << 6) |
                 (((yfill >> 3) & 0x3u) << 4);
    }

    /* swreg[81]: AXI max_burst = 16. */
    r[81] = VENC_SWREG81_MAX_BURST_16;

    /* swreg[118]: RW1C pre-clear bit 0, sliceinfo polling bits [3:1] = 0. */
    r[118] = VENC_SWREG118_RW1C_PRECLR;

    /* ROI1/2 absolute QP type + fixed QP min/max bounds. */
    r[170] = VENC_SWREG170_171_ROI_ABS;
    r[171] = VENC_SWREG170_171_ROI_ABS;
    r[172] = (params->qp & 0x3Fu) << 5;
    r[173] = ((params->qp & 0x3Fu) << 5) | VENC_SWREG173_QPDELTA_RANGE;

    /* NAL header & H.264 Constrained Baseline CAVLC IDR control (r[193] populated above). */
    r[190] = VENC_SWREG190_NAL_REF_IDC_3;
    r[191] = VENC_SWREG191_NAL_TYPE_IDR;
    r[194] = VENC_SWREG194_L1_LTIDX7;
    r[195] = VENC_SWREG195_AREA_MSB_DIS; /* ref_ringbuf_en[1] = 0 */
    r[196] = VENC_SWREG196_CTB_ROWS_SYNC1;

    /* Mean/DC thresholds. */
    r[201] = VENC_SWREG201_MEAN_THR_5;
    r[203] = VENC_SWREG203_DC_THR;

    /* IPCM1/2 disable coordinates (0x3ff combined with swreg[249]) + strides. */
    if (l.input_lu_stride > 0xFFFFFu || l.input_ch_stride > 0xFFFFFu ||
        l.ref_lu_stride > 0xFFFFFu || l.ref_ch_stride > 0xFFFFFu ||
        l.ref_ds_lu_stride > 0x3FFFFu)
        return -EINVAL;
    r[208] = VENC_SWREG208_IPCM1_DIS;
    r[209] = VENC_SWREG209_IPCM1_DIS;
    r[210] = (l.input_lu_stride << 12) | VENC_SWREG210_212_IPCM2_LOW;
    r[211] = (l.input_ch_stride << 12) | VENC_SWREG210_212_IPCM2_LOW;
    r[212] = (l.ref_lu_stride << 12) | VENC_SWREG210_212_IPCM2_LOW;
    r[213] = (l.ref_ds_lu_stride << 14) | VENC_SWREG213_IPCM2_BOT_LOW;

    r[236] = VENC_SWREG236_STRPS_SPS_FLAG;
    r[237] = (l.ref_ch_stride << 12); /* sps_tmvp_enable[0] = 0 */

    r[244] = VENC_SWREG244_ROI3_ABS;
    r[246] = VENC_SWREG246_AXI_WR_OUT64;
    r[248] = VENC_SWREG248_ROI4_ABS;
    r[249] = VENC_SWREG249_MSB2_DIS;
    for (i = 252u; i <= 259u; i++)
        r[i] = VENC_SWREG252_259_ROI3_8_DIS;
    r[260] = VENC_SWREG260_ROI5_8_ABS;
    r[261] = VENC_SWREG261_AXI_RD_OUT64;
    r[272] = VENC_SWREG272_URGENT_DIS;
    r[277] = VENC_SWREG277_LOG2_MAX_4;
    r[281] = VENC_SWREG281_CHROMA_420; /* strm_segment_en[30] = 0 */

    return 0;
}

XRING_VPU_API int xring_vpu_h264_enc_build_idr_vcmd(const struct xring_vpu_h264_enc_reg_image *regs,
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
                              ? XRING_VPU_H264_ENC_VCMD_END_WORDS
                              : (leading_jmp ? XRING_VPU_H264_ENC_VCMD_JMP_150_WORDS
                                             : XRING_VPU_H264_ENC_VCMD_JMP_155_WORDS);
    size_t total_words;
    int rc;

    if (!regs || !out_words || !out_word_count)
        return -EINVAL;
    *out_word_count = 0u;
    if (main_off == XRING_VPU_SUBMOD_NONE || main_off < VENC_MIN_MAIN_SUBMOD_OFF ||
        (main_off & 0x3u) != 0u || main_off > 0xE000u)
        return -EINVAL;
    if ((vcmd_hw_ver >> 16) != XRING_VPU_VCMD_HW_ID)
        return -EINVAL;
    if ((regs->swreg[5] & 1u) != 0u || regs->swreg5_trigger != (regs->swreg[5] | 1u))
        return -EINVAL;
    if (max_words < expect_words)
        return -ENOSPC;
    rc = xring_vpu_addr64_validate(status_dst_iova,
                                   (uint64_t)XRING_VPU_H264_ENC_STATUS_WORDS * 4u,
                                   4u, false);
    if (rc != 0)
        return rc;

    memset(out_words, 0, expect_words * sizeof(uint32_t));
    if (leading_jmp) {
        /* Step 0 (OS4 JMP-chained on VCMD < v1.5.5): kernel _set_jmp_cmd() patches slot. */
        out_words[0] = XRING_VCMD_OPCODE_JMP; /* 0xC8000000 */
        out_words[1] = 0u;
        out_words[2] = 0u;
        out_words[3] = 0u;
    }

    rc = xring_vpu_vcmd_init(&b, out_words + prefix_words, expect_words - prefix_words);
    if (rc != 0)
        return rc;

    /* Step 1: Prologue RREG(1, 0x0068) -> kernel _set_rreg_addr() patches reg_mem_ba+0x6C. */
    rc = xring_vpu_vcmd_emit_rreg(&b, XRING_VCMD_REG_OFF_EXE_ID, 1u,
                                  VENC_RREG_PLACEHOLDER_IOVA, XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;

    /* Step 2: AXIFE (non-secure mode==0) & UFBC (linear NV12) intentionally skipped. */

    /* Step 3: Main WREG swreg[1..530] (count=530, enc_e bit 0 == 0), 532 words w/ pad. */
    rc = xring_vpu_vcmd_emit_wreg(&b, (uint32_t)main_off + 0x004u,
                                  &regs->swreg[1], XRING_VPU_H264_ENC_WREG_COUNT,
                                  XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;

    /* Step 4: Trigger WREG swreg[5] = swreg[5] | 1 (enc_e = 1). */
    rc = xring_vpu_vcmd_emit_wreg1(&b, (uint32_t)main_off + 0x014u, regs->swreg5_trigger);
    if (rc != 0)
        return rc;

    /* Step 5: STALL waiting for EXT_NORM_INT_SRC_VCE (0x0001). */
    rc = xring_vpu_vcmd_emit_stall(&b, 0u, XRING_VCMD_VCE_FRAME_RDY_INT);
    if (rc != 0)
        return rc;

    /* Step 6: Status readback RREG swreg[0..529] (count=530) -> status_dst_iova. */
    rc = xring_vpu_vcmd_emit_rreg(&b, (uint32_t)main_off + 0x000u,
                                  XRING_VPU_H264_ENC_STATUS_WORDS,
                                  status_dst_iova, XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;

    /* Step 7: STOP_HW CLRINT(optype=0, swreg[5], 0xFFFFFFFE) clears enc_e bit 0. */
    rc = xring_vpu_vcmd_emit_clrint(&b, XRING_VCMD_CLRINT_RW1C,
                                    (uint32_t)main_off + 0x014u, 0xFFFFFFFEu);
    if (rc != 0)
        return rc;

    /* Step 8: CLRINT x2 (VcmdbufCollectClrIntData): swreg[1] & swreg[118] RW1C clear. */
    rc = xring_vpu_vcmd_emit_clrint(&b, XRING_VCMD_CLRINT_RW1C,
                                    (uint32_t)main_off + 0x004u, 0xFFFFFFFFu);
    if (rc != 0)
        return rc;
    rc = xring_vpu_vcmd_emit_clrint(&b, XRING_VCMD_CLRINT_RW1C,
                                    (uint32_t)main_off + 0x1D8u, 0xFFFFFFFFu);
    if (rc != 0)
        return rc;

    /* Step 9: Epilogue RREG(27, 0x0000) -> kernel patches reg_mem_ba. */
    rc = xring_vpu_vcmd_emit_rreg(&b, 0x0000u, XRING_VCMD_REG_NUM_READ,
                                  VENC_RREG_PLACEHOLDER_IOVA, XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;

    /* Step 10: END (has_end_cmd=1) or JMP (has_end_cmd=0, OS4 chain). */
    if (has_end_cmd)
        rc = xring_vpu_vcmd_emit_end(&b);
    else
        rc = xring_vpu_vcmd_emit_jmp(&b, 0u, 0u, 0u, 0u, 0u);
    if (rc != 0)
        return rc;

    total_words = prefix_words + b.len_words;
    if (total_words != expect_words)
        return -EIO;

    /* Self-verify stream framing before returning. */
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

XRING_VPU_API int xring_vpu_h264_enc_assemble_annexb(const uint8_t *sps_pps,
                                                     size_t sps_pps_len,
                                                     const uint8_t *hw_idr,
                                                     size_t hw_idr_len,
                                                     size_t hw_buf_limit,
                                                     uint8_t **out_annexb,
                                                     size_t *out_annexb_len,
                                                     bool *opt_sc_inserted)
{
    bool insert_sc = false;
    size_t sc_len = 0u;
    uint8_t nal_hdr;
    size_t total;
    uint8_t *buf;

    if (out_annexb)
        *out_annexb = NULL;
    if (out_annexb_len)
        *out_annexb_len = 0u;
    if (opt_sc_inserted)
        *opt_sc_inserted = false;
    if (!sps_pps || sps_pps_len == 0u || sps_pps_len > XRING_VPU_H264_ENC_MAX_HDR_BYTES ||
        !hw_idr || !out_annexb || !out_annexb_len)
        return -EINVAL;
    if (hw_buf_limit == 0u || hw_buf_limit > XRING_VPU_H264_ENC_MAX_STRM_BUF)
        return -EINVAL;
    if (hw_idr_len == 0u)
        return -EBADMSG;
    if (hw_idr_len > hw_buf_limit)
        return -EOVERFLOW;

    /* Validate sps_pps is a well-formed Annex-B sequence starting with SPS (type 7, nri!=0),
     * containing at least one valid PPS (type 8, nri!=0), with no empty or f=1 NAL units. */
    {
        size_t pos = 0u;
        size_t nal_idx = 0u;
        bool saw_pps = false;

        while (pos < sps_pps_len) {
            size_t h_sc = 0u;
            size_t nal_start;
            size_t scan;
            uint8_t hdr;
            uint8_t ntype;

            if (pos + 4u <= sps_pps_len &&
                sps_pps[pos] == 0x00u && sps_pps[pos + 1u] == 0x00u &&
                sps_pps[pos + 2u] == 0x00u && sps_pps[pos + 3u] == 0x01u) {
                h_sc = 4u;
            } else if (pos + 3u <= sps_pps_len &&
                       sps_pps[pos] == 0x00u && sps_pps[pos + 1u] == 0x00u &&
                       sps_pps[pos + 2u] == 0x01u) {
                h_sc = 3u;
            } else {
                return -EBADMSG;
            }

            nal_start = pos + h_sc;
            scan = nal_start;
            while (scan < sps_pps_len) {
                if (scan + 4u <= sps_pps_len &&
                    sps_pps[scan] == 0x00u && sps_pps[scan + 1u] == 0x00u &&
                    sps_pps[scan + 2u] == 0x00u && sps_pps[scan + 3u] == 0x01u)
                    break;
                if (scan + 3u <= sps_pps_len &&
                    sps_pps[scan] == 0x00u && sps_pps[scan + 1u] == 0x00u &&
                    sps_pps[scan + 2u] == 0x01u)
                    break;
                scan++;
            }

            if (scan - nal_start < 2u)
                return -EBADMSG;
            hdr = sps_pps[nal_start];
            ntype = hdr & 0x1Fu;
            if ((hdr & 0x80u) != 0u || ntype == 0u)
                return -EBADMSG;
            if (nal_idx == 0u) {
                if (ntype != 7u || (hdr & 0x60u) == 0u)
                    return -EBADMSG;
            } else if (ntype == 7u) {
                if ((hdr & 0x60u) == 0u)
                    return -EBADMSG;
            } else if (ntype == 8u) {
                if ((hdr & 0x60u) == 0u)
                    return -EBADMSG;
                saw_pps = true;
            }
            nal_idx++;
            pos = scan;
        }
        if (nal_idx < 2u || !saw_pps)
            return -EBADMSG;
    }

    if (hw_idr_len >= 5u &&
        hw_idr[0] == 0x00u && hw_idr[1] == 0x00u &&
        hw_idr[2] == 0x00u && hw_idr[3] == 0x01u) {
        sc_len = 4u;
        nal_hdr = hw_idr[4];
    } else if (hw_idr_len >= 4u &&
               hw_idr[0] == 0x00u && hw_idr[1] == 0x00u && hw_idr[2] == 0x01u) {
        sc_len = 3u;
        nal_hdr = hw_idr[3];
    } else if (hw_idr_len >= 2u && (hw_idr[0] & 0x9Fu) == 0x05u) {
        insert_sc = true;
        nal_hdr = hw_idr[0];
    } else {
        return -EBADMSG;
    }

    /* Require forbidden_zero_bit == 0, nal_ref_idc != 0, nal_unit_type == 5 (IDR). */
    if ((nal_hdr & 0x80u) != 0u || (nal_hdr & 0x60u) == 0u || (nal_hdr & 0x1Fu) != 5u)
        return -EBADMSG;
    if (!insert_sc && hw_idr_len <= sc_len + 1u)
        return -EBADMSG;

    if (hw_idr_len > SIZE_MAX - sps_pps_len - (insert_sc ? 4u : 0u))
        return -EOVERFLOW;
    total = sps_pps_len + (insert_sc ? 4u : 0u) + hw_idr_len;
    buf = (uint8_t *)malloc(total);
    if (!buf)
        return -ENOMEM;

    memcpy(buf, sps_pps, sps_pps_len);
    if (insert_sc) {
        buf[sps_pps_len + 0u] = 0x00u;
        buf[sps_pps_len + 1u] = 0x00u;
        buf[sps_pps_len + 2u] = 0x00u;
        buf[sps_pps_len + 3u] = 0x01u;
        memcpy(buf + sps_pps_len + 4u, hw_idr, hw_idr_len);
    } else {
        memcpy(buf + sps_pps_len, hw_idr, hw_idr_len);
    }

    *out_annexb = buf;
    *out_annexb_len = total;
    if (opt_sc_inserted)
        *opt_sc_inserted = insert_sc;
    return 0;
}

XRING_VPU_API int xring_vpu_h264_enc_synth_mock_idr_slice(uint32_t width,
                                                          uint32_t height,
                                                          bool include_start_code,
                                                          uint8_t *out_buf,
                                                          size_t out_cap,
                                                          size_t *out_len)
{
    struct enc_bitwriter bw;
    uint32_t mb_w;
    uint32_t mb_h;
    uint32_t total_mbs;
    uint32_t i;
    size_t rbsp_cap;
    size_t rbsp_len = 0u;
    uint8_t *rbsp;
    int rc;

    if (out_len)
        *out_len = 0u;
    if (!out_buf || !out_len)
        return -EINVAL;
    rc = validate_dims_and_qp(width, height, XRING_VPU_H264_ENC_DEFAULT_QP);
    if (rc != 0)
        return rc;

    mb_w = ((width + 15u) & ~15u) / 16u;
    mb_h = ((height + 15u) & ~15u) / 16u;
    total_mbs = mb_w * mb_h;

    /* Slice header is 24 bits (3 B); each I_16x16_2_0_0 CAVLC MB is exactly 8 bits (1 B). */
    rbsp_cap = (size_t)total_mbs + 16u;
    rbsp = (uint8_t *)calloc(1u, rbsp_cap);
    if (!rbsp)
        return -ENOMEM;

    bw_init(&bw, rbsp, rbsp_cap);
    bw_put_ue(&bw, 0u);     /* first_mb_in_slice = 0 */
    bw_put_ue(&bw, 7u);     /* slice_type = 7 (all-I slice) */
    bw_put_ue(&bw, 0u);     /* pic_parameter_set_id = 0 */
    bw_put_bits(&bw, 0u, 4u); /* frame_num (4 bits, matches SPS minus4=0) */
    bw_put_ue(&bw, 0u);     /* idr_pic_id = 0 */
    bw_put_bits(&bw, 0u, 4u); /* pic_order_cnt_lsb (4 bits, matches SPS minus4=0) */
    bw_put_bit(&bw, 0u);    /* no_output_of_prior_pics_flag */
    bw_put_bit(&bw, 0u);    /* long_term_reference_flag */
    bw_put_se(&bw, 0);      /* slice_qp_delta = 0 (pic_qp == pic_init_qp) */
    bw_put_ue(&bw, 0u);     /* disable_deblocking_filter_idc = 0 (enabled) */
    bw_put_se(&bw, 0);      /* slice_alpha_c0_offset_div2 = 0 */
    bw_put_se(&bw, 0);      /* slice_beta_offset_div2 = 0 */

    for (i = 0u; i < total_mbs; i++) {
        /* I_16x16_2_0_0 (DC, cbp_c=0, cbp_l=0): ue(3)=00100, chroma_dc ue(0)=1,
         * mb_qp_delta se(0)=1, Intra16x16DCLevel coeff_token(nC=0,tc=0)=1 -> 0x27. */
        bw_put_bits(&bw, 0x27u, 8u);
    }

    rc = bw_rbsp_trailing(&bw, &rbsp_len);
    if (rc == 0) {
        rc = rbsp_to_annexb_nal(0x65u, include_start_code, rbsp, rbsp_len,
                                out_buf, out_cap, out_len);
    }
    free(rbsp);
    return rc;
}

XRING_VPU_API int xring_vpu_h264_enc_synth_nv12_pattern(uint32_t width,
                                                        uint32_t height,
                                                        uint32_t seed,
                                                        uint8_t *out_nv12,
                                                        size_t out_cap,
                                                        size_t *out_len)
{
    uint64_t y_bytes;
    uint64_t uv_bytes;
    uint64_t total;
    uint32_t x;
    uint32_t y;
    uint8_t *uv;
    int rc;

    if (out_len)
        *out_len = 0u;
    if (!out_nv12 || !out_len)
        return -EINVAL;
    rc = validate_dims_and_qp(width, height, XRING_VPU_H264_ENC_DEFAULT_QP);
    if (rc != 0)
        return rc;

    y_bytes = (uint64_t)width * (uint64_t)height;
    uv_bytes = y_bytes / 2u;
    total = y_bytes + uv_bytes;
    if (total > (uint64_t)out_cap)
        return -ENOSPC;

    for (y = 0u; y < height; y++) {
        uint8_t *row = out_nv12 + (size_t)y * (size_t)width;
        for (x = 0u; x < width; x++) {
            uint32_t checker = (((x >> 4) ^ (y >> 4)) & 1u) ? 48u : 0u;
            uint32_t grad = ((x * 160u) / width + (y * 64u) / height + (seed * 17u)) & 0xFFu;
            uint32_t luma = 16u + ((grad + checker) % 220u);
            row[x] = (uint8_t)luma;
        }
    }

    uv = out_nv12 + (size_t)y_bytes;
    for (y = 0u; y < height / 2u; y++) {
        uint8_t *row = uv + (size_t)y * (size_t)width;
        for (x = 0u; x < width; x += 2u) {
            uint32_t u_val = 64u + (((x * 128u) / width + seed * 11u) % 128u);
            uint32_t v_val = 64u + (((y * 128u) / (height / 2u) + seed * 23u) % 128u);
            row[x + 0u] = (uint8_t)u_val;
            row[x + 1u] = (uint8_t)v_val;
        }
    }

    *out_len = (size_t)total;
    return 0;
}

/* =========================================================================
 * Part 2: Dual-ABI 48B/64B Detection & Dedicated VENC Session Layer
 * ========================================================================= */

XRING_VPU_API enum xring_vpu_venc_abi_mode xring_vpu_venc_detect_abi_raw48(const uint8_t raw48[48])
{
    uint16_t field_0c;
    uint16_t field_10;
    uint16_t field_12;

    if (!raw48)
        return XRING_VPU_VENC_ABI_AUTO;

    field_0c = read_le16_enc(raw48 + 0x0Cu);
    field_10 = read_le16_enc(raw48 + 0x10u);
    field_12 = read_le16_enc(raw48 + 0x12u);

    if (field_0c >= 2u)
        return XRING_VPU_VENC_ABI_OS4_64B;
    if (field_10 != 0u && field_12 <= 3u)
        return XRING_VPU_VENC_ABI_OS4_64B;
    return XRING_VPU_VENC_ABI_LEGACY_48B;
}

XRING_VPU_API const char *xring_vpu_venc_abi_name(enum xring_vpu_venc_abi_mode abi)
{
    switch (abi) {
    case XRING_VPU_VENC_ABI_AUTO:        return "auto";
    case XRING_VPU_VENC_ABI_LEGACY_48B:  return "legacy-48b";
    case XRING_VPU_VENC_ABI_OS4_64B:     return "os4-64b";
    case XRING_VPU_VENC_ABI_OS4_64B_JMP: return "os4-64b-jmp";
    default:                             return "unknown";
    }
}

static bool venc_abi_is_64b(enum xring_vpu_venc_abi_mode abi)
{
    return (abi == XRING_VPU_VENC_ABI_OS4_64B || abi == XRING_VPU_VENC_ABI_OS4_64B_JMP);
}

static int venc_check_health_locked(struct xring_vpu_venc_session *s,
                                    bool initial_latch,
                                    struct xring_vpu_health_report *out)
{
    struct xring_vpu_health_report rep;
    uint32_t main_off = s->cfg_param.submodule_main_addr;
    uint32_t vce_id = 0u;
    uint32_t bid = 0u;
    int rc;

    memset(&rep, 0, sizeof(rep));
    rep.vcmd_hw_ver = s->cfg_param.vcmd_hw_version_id;
    rep.regbuf_bid_offset = main_off + XRING_VPU_VENC_HW_BUILD_ID_OFF;
    rep.pool_bid_offset = XRING_VPU_VDEC_REGBUF_POOL_OFF + rep.regbuf_bid_offset;

    if ((main_off & 0x3u) != 0u || main_off == XRING_VPU_SUBMOD_NONE ||
        main_off < VENC_MIN_MAIN_SUBMOD_OFF || main_off > 0xE000u ||
        (uint64_t)rep.regbuf_bid_offset + 4u > (uint64_t)s->mem_param.reg_total_size ||
        !s->ops.read_regbuf_fn) {
        s->state = XRING_VPU_DEV_FAULT;
        rep.bid_status = XRING_VPU_BID_UNKNOWN;
        if (out)
            *out = rep;
        return -EIO;
    }

    rc = s->ops.read_regbuf_fn(s->ops.user_ctx, s->fd, main_off, &vce_id);
    if (rc != 0) {
        s->state = XRING_VPU_DEV_FAULT;
        if (out)
            *out = rep;
        return -EIO;
    }
    rc = s->ops.read_regbuf_fn(s->ops.user_ctx, s->fd, rep.regbuf_bid_offset, &bid);
    if (rc != 0) {
        s->state = XRING_VPU_DEV_FAULT;
        if (out)
            *out = rep;
        return -EIO;
    }

    rep.vcd_hw_id = vce_id;
    rep.hw_build_id = bid;
    rep.healthy = is_venc_hw_healthy(vce_id, bid, &rep.bid_status);
    if (rep.healthy && !initial_latch) {
        if (bid != s->latched_hw_build_id || vce_id != s->latched_vce_hw_id)
            rep.healthy = false;
    }

    if (!rep.healthy) {
        s->last_bad_bid = bid;
        s->state = XRING_VPU_DEV_POISONED;
        if (out)
            *out = rep;
        return -EIO;
    }
    if (initial_latch) {
        s->latched_hw_build_id = bid;
        s->latched_vce_hw_id = vce_id;
    }
    if (out)
        *out = rep;
    return 0;
}

static int probe_single_abi_on_temp_fd(const struct xring_vpu_dev_ops *ops,
                                       const char *dev_path,
                                       bool test_64b,
                                       uint16_t cmd_unit_size,
                                       uint32_t slot_limit,
                                       bool *out_supported)
{
    uint8_t raw[64];
    int fd;
    int rc;

    *out_supported = false;
    fd = ops->open_fn(ops->user_ctx, dev_path);
    if (fd < 0)
        return fd;

    memset(raw, 0, sizeof(raw));
    if (!test_64b) {
        /* 48B legacy payload zero-padded to 64B so a 64B-only kernel never faults. */
        struct xring_vpu_venc_exchange_param ex;
        memset(&ex, 0, sizeof(ex));
        ex.module_type = XRING_VCMD_MOD_ENCODER;
        ex.cmdbuf_size = cmd_unit_size;
        ex.priority = XRING_VCMD_PRIO_NORMAL;
        ex.cmdbuf_id = 0xFFFFu; /* sentinel to detect whether kernel wrote +0x0e */
        ex.core_id = 0u;
        ex.core_mask = 0x0001u;
        ex.has_end_cmd = 1u;
        memcpy(raw, &ex, sizeof(ex));
    } else {
        struct xring_vpu_venc_exchange_param_os4 os4;
        memset(&os4, 0, sizeof(os4));
        os4.module_type = XRING_VCMD_MOD_ENCODER;
        os4.cmdbuf_size = cmd_unit_size;
        os4.cmdbuf_id = XRING_VPU_VENC_OS4_RESERVE_ID_INIT; /* 0xFFFF at +0x0c */
        os4.core_id = 0xFFFFu;                              /* sentinel at +0x0e */
        os4.core_mask = 0x0001u;
        os4.flags = XRING_VPU_VENC_OS4_FLAG_HAS_END_CMD;
        os4.clk_info.format = VENC_HW_FORMAT_H264_CLK;
        os4.clk_info.width = XRING_VPU_H264_ENC_MIN_DIM;
        os4.clk_info.height = XRING_VPU_H264_ENC_MIN_DIM;
        os4.clk_info.fps = 30u;
        memcpy(raw, &os4, sizeof(os4));
    }

    rc = call_venc_ioctl_retry(ops, fd, XRING_VPU_VENC_IOC_RESERVE, raw);
    if (rc == 0) {
        uint16_t ret_size = read_le16_enc(raw + 0x0Au);
        uint16_t f0c = read_le16_enc(raw + 0x0Cu);
        uint16_t f0e = read_le16_enc(raw + 0x0Eu);

        if (!test_64b) {
            if (f0e != 0xFFFFu && f0e < slot_limit && f0c == 0u &&
                ret_size >= XRING_VPU_VDEC_SLOT_MIN_BYTES) {
                uint16_t rel_id = f0e;
                (void)call_venc_ioctl_retry(ops, fd, XRING_VPU_VENC_IOC_RELEASE, &rel_id);
                *out_supported = true;
            } else if (f0c != 0xFFFFu && f0c < slot_limit &&
                       (ret_size == 4u || ret_size == 8u)) {
                /* 64B-only kernel interpreted +0x0c as cmdbuf_id; release cleanly. */
                uint16_t rel_id = f0c;
                (void)call_venc_ioctl_retry(ops, fd, XRING_VPU_VENC_IOC_RELEASE, &rel_id);
                *out_supported = false;
            }
        } else {
            if (f0c != 0xFFFFu && f0c < slot_limit && (ret_size == 4u || ret_size == 8u)) {
                uint16_t rel_id = f0c;
                (void)call_venc_ioctl_retry(ops, fd, XRING_VPU_VENC_IOC_RELEASE, &rel_id);
                *out_supported = true;
            } else if (f0c == 0xFFFFu && f0e != 0xFFFFu && f0e < slot_limit) {
                /* 48B-only kernel wrote slot at +0x0e; release cleanly. */
                uint16_t rel_id = f0e;
                (void)call_venc_ioctl_retry(ops, fd, XRING_VPU_VENC_IOC_RELEASE, &rel_id);
                *out_supported = false;
            }
        }
    } else if (rc == -EINVAL || rc == -ENOTTY || rc == -ENOTSUP
#if defined(EOPNOTSUPP) && (EOPNOTSUPP != ENOTSUP)
               || rc == -EOPNOTSUPP
#endif
    ) {
        rc = 0;
    }

    (void)ops->close_fn(ops->user_ctx, fd);
    return rc;
}

XRING_VPU_API int xring_vpu_venc_session_init(struct xring_vpu_venc_session *s,
                                              const struct xring_vpu_dev_ops *ops,
                                              enum xring_vpu_venc_abi_mode abi_mode)
{
    if (!s)
        return -EINVAL;
    if (abi_mode != XRING_VPU_VENC_ABI_AUTO &&
        abi_mode != XRING_VPU_VENC_ABI_LEGACY_48B &&
        abi_mode != XRING_VPU_VENC_ABI_OS4_64B &&
        abi_mode != XRING_VPU_VENC_ABI_OS4_64B_JMP)
        return -EINVAL;

    memset(s, 0, sizeof(*s));
    s->fd = -1;
    s->state = XRING_VPU_DEV_CLOSED;
    s->abi_mode = abi_mode;

    if (ops) {
        if (!ops->open_fn || !ops->close_fn || !ops->ioctl_fn)
            return -EINVAL;
        s->ops = *ops;
    } else {
        xring_vpu_posix_dev_ops(&s->ops);
    }

    if (pthread_mutex_init(&s->lock, NULL) != 0)
        return -EAGAIN;
    s->lock_init = true;
    return 0;
}

XRING_VPU_API int xring_vpu_venc_session_open(struct xring_vpu_venc_session *s,
                                              const char *dev_path,
                                              struct xring_vpu_health_report *opt_health)
{
    struct xring_vpu_venc_cmdbuf_mem_param vmp;
    struct xring_vpu_venc_config_param vcp;
    struct xring_vpu_dev_ops def_posix;
    uint32_t slot_limit;
    int fd;
    int rc;

    if (!s || !s->lock_init || !dev_path || dev_path[0] == '\0')
        return -EINVAL;

    xring_vpu_posix_dev_ops(&def_posix);

    pthread_mutex_lock(&s->lock);
    if (s->fd >= 0) {
        pthread_mutex_unlock(&s->lock);
        return -EBUSY;
    }

    fd = s->ops.open_fn(s->ops.user_ctx, dev_path);
    if (fd < 0) {
        pthread_mutex_unlock(&s->lock);
        return fd;
    }

    memset(&vmp, 0, sizeof(vmp));
    memset(&vcp, 0, sizeof(vcp));
    vcp.module_type = XRING_VCMD_MOD_ENCODER;

    rc = call_venc_ioctl_retry(&s->ops, fd, XRING_VPU_VENC_IOC_GET_CMDBUF, &vmp);
    if (rc < 0)
        goto fail_close;
    rc = call_venc_ioctl_retry(&s->ops, fd, XRING_VPU_VENC_IOC_GET_VCMD, &vcp);
    if (rc < 0)
        goto fail_close;

    if (vcp.module_type != XRING_VCMD_MOD_ENCODER ||
        (vcp.vcmd_hw_version_id >> 16) != XRING_VPU_VCMD_HW_ID ||
        vcp.vcmd_core_num == 0u ||
        vcp.submodule_main_addr == XRING_VPU_SUBMOD_NONE ||
        vcp.submodule_main_addr < VENC_MIN_MAIN_SUBMOD_OFF ||
        vcp.submodule_main_addr > 0xE000u ||
        (vcp.submodule_main_addr & 0x3u) != 0u ||
        (vcp.status_main_addr & 0x3u) != 0u ||
        vmp.cmd_unit_size < XRING_VPU_VDEC_SLOT_MIN_BYTES ||
        vmp.cmd_unit_size > XRING_VPU_VDEC_SLOT_BYTES ||
        vmp.status_unit_size < XRING_VPU_VDEC_SLOT_MIN_BYTES ||
        vmp.status_unit_size > XRING_VPU_VDEC_SLOT_BYTES ||
        vmp.reg_total_size < (uint32_t)vcp.submodule_main_addr + XRING_VPU_VENC_HW_BUILD_ID_OFF + 4u) {
        rc = -EIO;
        s->state = XRING_VPU_DEV_FAULT;
        goto fail_close;
    }
    if (vmp.status_hw_addr == 0u && vmp.status_phy_addr < vmp.base_ddr_addr) {
        rc = -EIO;
        s->state = XRING_VPU_DEV_FAULT;
        goto fail_close;
    }
    if (s->ops.write_cmdbuf_fn == def_posix.write_cmdbuf_fn &&
        (vmp.cmd_unit_size != XRING_VPU_VDEC_SLOT_BYTES ||
         vmp.cmd_total_size < XRING_VPU_VDEC_SLOT_BYTES ||
         vmp.cmd_total_size > XRING_VPU_VDEC_CMDBUF_POOL_SIZE ||
         vmp.status_unit_size != XRING_VPU_VDEC_SLOT_BYTES ||
         vmp.status_total_size < XRING_VPU_VDEC_SLOT_BYTES ||
         vmp.status_total_size > XRING_VPU_VDEC_STATUS_POOL_SIZE)) {
        rc = -EIO;
        s->state = XRING_VPU_DEV_FAULT;
        goto fail_close;
    }

    s->fd = fd;
    s->mem_param = vmp;
    s->cfg_param = vcp;

    rc = venc_check_health_locked(s, true, opt_health);
    if (rc != 0) {
        (void)s->ops.close_fn(s->ops.user_ctx, s->fd);
        s->fd = -1;
        pthread_mutex_unlock(&s->lock);
        return rc;
    }

    if (s->abi_mode == XRING_VPU_VENC_ABI_AUTO) {
        bool has_48 = false;
        bool has_64 = false;
        slot_limit = (vmp.cmd_total_size > 0u)
                         ? (vmp.cmd_total_size / vmp.cmd_unit_size)
                         : XRING_VPU_VDEC_SLOT_COUNT;
        if (slot_limit == 0u)
            slot_limit = XRING_VPU_VDEC_SLOT_COUNT;

        int prc48 = probe_single_abi_on_temp_fd(&s->ops, dev_path, false,
                                                vmp.cmd_unit_size, slot_limit, &has_48);
        if (has_48) {
            s->abi_mode = XRING_VPU_VENC_ABI_LEGACY_48B;
        } else {
            int prc64 = probe_single_abi_on_temp_fd(&s->ops, dev_path, true,
                                                    vmp.cmd_unit_size, slot_limit, &has_64);
            if (!has_64) {
                (void)s->ops.close_fn(s->ops.user_ctx, s->fd);
                s->fd = -1;
                s->state = XRING_VPU_DEV_FAULT;
                pthread_mutex_unlock(&s->lock);
                return (prc64 < 0) ? prc64 : ((prc48 < 0) ? prc48 : -ENOTSUP);
            }
            s->abi_mode = XRING_VPU_VENC_ABI_OS4_64B;
        }
    }

    s->state = XRING_VPU_DEV_READY;
    pthread_mutex_unlock(&s->lock);
    return 0;

fail_close:
    (void)s->ops.close_fn(s->ops.user_ctx, fd);
    pthread_mutex_unlock(&s->lock);
    return rc;
}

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
    uint64_t *opt_out_status_iova)
{
    struct xring_vpu_health_report hrep;
    uint32_t words[XRING_VPU_VDEC_SLOT_BYTES / sizeof(uint32_t)];
    size_t word_count = 0u;
    size_t max_words;
    size_t byte_len;
    uint64_t status_base_iova;
    uint64_t status_slot_iova;
    uint64_t status_dst_iova;
    uint16_t cmdbuf_id = 0u;
    bool reserved = false;
    bool use_64b;
    bool has_end_cmd;
    bool leading_jmp;
    union {
        struct xring_vpu_venc_exchange_param ex;
        uint8_t                              pad64[64];
    } ex48_u;
    struct xring_vpu_venc_exchange_param_os4 ex64;
    uint32_t slot_limit;
    uint32_t retries;
    int rc;

    if (opt_out_cmdbuf_id)
        *opt_out_cmdbuf_id = 0u;
    if (opt_out_word_count)
        *opt_out_word_count = 0u;
    if (opt_out_status_iova)
        *opt_out_status_iova = 0u;
    if (!s || !s->lock_init || !build_fn || priority > XRING_VCMD_PRIO_HIGH)
        return -EINVAL;
    if (status_word_count > 0u && !opt_status_words)
        return -EINVAL;
    if ((status_inner_off & 0x3u) != 0u)
        return -EINVAL;
    if (status_word_count > 0u)
        memset(opt_status_words, 0, status_word_count * sizeof(uint32_t));

    pthread_mutex_lock(&s->lock);
    if (s->state == XRING_VPU_DEV_POISONED) {
        s->jobs_rejected_poison++;
        pthread_mutex_unlock(&s->lock);
        return -EIO;
    }
    if (s->state != XRING_VPU_DEV_READY || s->fd < 0) {
        pthread_mutex_unlock(&s->lock);
        return (s->fd < 0) ? -EBADF : -EIO;
    }
    if (!s->ops.write_cmdbuf_fn) {
        pthread_mutex_unlock(&s->lock);
        return -EPERM;
    }
    if (s->abi_mode == XRING_VPU_VENC_ABI_AUTO) {
        pthread_mutex_unlock(&s->lock);
        return -EINVAL;
    }
    if (status_word_count > 0u &&
        ((uint64_t)status_inner_off + (uint64_t)status_word_count * 4u >
         (uint64_t)s->mem_param.status_unit_size)) {
        pthread_mutex_unlock(&s->lock);
        return -EOVERFLOW;
    }

    rc = venc_check_health_locked(s, false, &hrep);
    if (rc != 0) {
        s->jobs_rejected_poison++;
        pthread_mutex_unlock(&s->lock);
        return -EIO;
    }

    use_64b = venc_abi_is_64b(s->abi_mode);
    has_end_cmd = (s->abi_mode != XRING_VPU_VENC_ABI_OS4_64B_JMP);
    leading_jmp = (!has_end_cmd &&
                   s->cfg_param.vcmd_hw_version_id < XRING_VPU_VCMD_HW_VER_1_5_5);

    memset(&ex48_u, 0, sizeof(ex48_u));
    memset(&ex64, 0, sizeof(ex64));
    slot_limit = (s->mem_param.cmd_total_size > 0u)
                     ? (s->mem_param.cmd_total_size / s->mem_param.cmd_unit_size)
                     : XRING_VPU_VDEC_SLOT_COUNT;
    if (slot_limit == 0u)
        slot_limit = XRING_VPU_VDEC_SLOT_COUNT;

    if (use_64b) {
        ex64.module_type = XRING_VCMD_MOD_ENCODER;
        ex64.cmdbuf_size = s->mem_param.cmd_unit_size;
        ex64.cmdbuf_id = XRING_VPU_VENC_OS4_RESERVE_ID_INIT;
        ex64.core_id = 0xFFFFu; /* sentinel to detect accidental 48B-only kernel */
        ex64.core_mask = 0x0001u;
        ex64.flags = (uint16_t)(((priority != 0u) ? XRING_VPU_VENC_OS4_FLAG_PRIORITY : 0u) |
                                (has_end_cmd ? XRING_VPU_VENC_OS4_FLAG_HAS_END_CMD : 0u));
        if (opt_clk_info) {
            ex64.clk_info = *opt_clk_info;
        } else {
            ex64.clk_info.format = VENC_HW_FORMAT_H264_CLK;
            ex64.clk_info.width = XRING_VPU_H264_ENC_MIN_DIM;
            ex64.clk_info.height = XRING_VPU_H264_ENC_MIN_DIM;
            ex64.clk_info.fps = 30u;
        }
        rc = call_venc_ioctl_retry(&s->ops, s->fd, XRING_VPU_VENC_IOC_RESERVE, &ex64);
        if (rc < 0)
            goto out_unlock;
        if (ex64.cmdbuf_id == XRING_VPU_VENC_OS4_RESERVE_ID_INIT ||
            (ex64.cmdbuf_size != 4u && ex64.cmdbuf_size != 8u)) {
            if (ex64.cmdbuf_id != XRING_VPU_VENC_OS4_RESERVE_ID_INIT &&
                ex64.cmdbuf_id < slot_limit) {
                uint16_t rel_id = ex64.cmdbuf_id;
                (void)call_venc_ioctl_retry(&s->ops, s->fd, XRING_VPU_VENC_IOC_RELEASE, &rel_id);
            } else if (ex64.cmdbuf_id == XRING_VPU_VENC_OS4_RESERVE_ID_INIT &&
                       ex64.core_id != 0xFFFFu && ex64.core_id < slot_limit) {
                uint16_t rel_id = ex64.core_id;
                (void)call_venc_ioctl_retry(&s->ops, s->fd, XRING_VPU_VENC_IOC_RELEASE, &rel_id);
            }
            s->state = XRING_VPU_DEV_FAULT;
            rc = -EPROTO;
            goto out_unlock;
        }
        cmdbuf_id = ex64.cmdbuf_id;
    } else {
        ex48_u.ex.module_type = XRING_VCMD_MOD_ENCODER;
        ex48_u.ex.cmdbuf_size = s->mem_param.cmd_unit_size;
        ex48_u.ex.priority = priority;
        ex48_u.ex.cmdbuf_id = 0xFFFFu;
        ex48_u.ex.core_id = 0u;
        ex48_u.ex.core_mask = 0x0001u;
        ex48_u.ex.has_end_cmd = 1u;
        ex48_u.ex.frequency = frequency_hz;
        /* Pass 64-byte zero-padded union so a 64B-only kernel never reads past stack object. */
        rc = call_venc_ioctl_retry(&s->ops, s->fd, XRING_VPU_VENC_IOC_RESERVE, ex48_u.pad64);
        if (rc < 0)
            goto out_unlock;
        if (ex48_u.ex.cmdbuf_id == 0xFFFFu ||
            ex48_u.ex.cmdbuf_size < XRING_VPU_VDEC_SLOT_MIN_BYTES) {
            if (ex48_u.ex.cmdbuf_id != 0xFFFFu && ex48_u.ex.cmdbuf_id < slot_limit) {
                uint16_t rel_id = ex48_u.ex.cmdbuf_id;
                (void)call_venc_ioctl_retry(&s->ops, s->fd, XRING_VPU_VENC_IOC_RELEASE, &rel_id);
            } else if (ex48_u.ex.cmdbuf_id == 0xFFFFu && ex48_u.ex.priority < slot_limit &&
                       (ex48_u.ex.cmdbuf_size == 4u || ex48_u.ex.cmdbuf_size == 8u)) {
                uint16_t rel_id = ex48_u.ex.priority;
                (void)call_venc_ioctl_retry(&s->ops, s->fd, XRING_VPU_VENC_IOC_RELEASE, &rel_id);
            }
            s->state = XRING_VPU_DEV_FAULT;
            rc = -EPROTO;
            goto out_unlock;
        }
        cmdbuf_id = ex48_u.ex.cmdbuf_id;
    }
    reserved = true;
    if (opt_out_cmdbuf_id)
        *opt_out_cmdbuf_id = cmdbuf_id;

    if ((s->mem_param.cmd_total_size > 0u &&
         ((uint64_t)cmdbuf_id + 1u) * (uint64_t)s->mem_param.cmd_unit_size >
             (uint64_t)s->mem_param.cmd_total_size) ||
        (s->mem_param.status_total_size > 0u &&
         ((uint64_t)cmdbuf_id + 1u) * (uint64_t)s->mem_param.status_unit_size >
             (uint64_t)s->mem_param.status_total_size)) {
        rc = -EOVERFLOW;
        goto out_release;
    }

    /* Full 64-bit status_hw_addr (never truncated to 32-bit!). */
    status_base_iova = (s->mem_param.status_hw_addr != 0u)
                           ? s->mem_param.status_hw_addr
                           : (s->mem_param.status_phy_addr - s->mem_param.base_ddr_addr);
    if ((uint64_t)cmdbuf_id * (uint64_t)s->mem_param.status_unit_size >
        UINT64_MAX - status_base_iova) {
        rc = -EOVERFLOW;
        goto out_release;
    }
    status_slot_iova = status_base_iova +
                       (uint64_t)cmdbuf_id * (uint64_t)s->mem_param.status_unit_size;
    if ((uint64_t)status_inner_off > UINT64_MAX - status_slot_iova) {
        rc = -EOVERFLOW;
        goto out_release;
    }
    status_dst_iova = status_slot_iova + (uint64_t)status_inner_off;
    if (status_dst_iova == 0u) {
        rc = -EFAULT;
        goto out_release;
    }
    if (opt_out_status_iova)
        *opt_out_status_iova = status_dst_iova;

    max_words = (size_t)s->mem_param.cmd_unit_size / sizeof(uint32_t);
    if (max_words > sizeof(words) / sizeof(words[0]))
        max_words = sizeof(words) / sizeof(words[0]);
    memset(words, 0, sizeof(words));

    rc = build_fn(build_ctx, cmdbuf_id, status_dst_iova, words, max_words, &word_count);
    if (rc != 0)
        goto out_release;
    if (word_count == 0u || word_count > max_words || (word_count & 1u) != 0u) {
        rc = -EINVAL;
        goto out_release;
    }
    byte_len = word_count * sizeof(uint32_t);
    if (byte_len < XRING_VPU_VDEC_SLOT_MIN_BYTES || byte_len > s->mem_param.cmd_unit_size) {
        rc = -EFBIG;
        goto out_release;
    }

    if (has_end_cmd) {
        struct xring_vpu_vcmd_stats st;
        rc = xring_vpu_vcmd_validate_stream(
            words, word_count,
            XRING_VCMD_VAL_REQUIRE_END | XRING_VCMD_VAL_REQUIRE_ZERO_PAD |
                XRING_VCMD_VAL_STRICT_IOVA,
            &st);
        if (rc != 0 || st.end_count == 0u) {
            rc = (rc != 0) ? rc : -EBADMSG;
            goto out_release;
        }
        if (s->cfg_param.vcmd_hw_version_id > XRING_VCMD_HW_VER_1_0_C) {
            rc = xring_vpu_vcmd_verify_kernel_v150_framing(words, word_count, true);
            if (rc != 0)
                goto out_release;
        }
    } else if (leading_jmp) {
        rc = xring_vpu_vcmd_verify_kernel_v150_framing(words, word_count, false);
        if (rc != 0)
            goto out_release;
    } else {
        struct xring_vpu_vcmd_stats st;
        rc = xring_vpu_vcmd_validate_stream(
            words, word_count,
            XRING_VCMD_VAL_REQUIRE_END | XRING_VCMD_VAL_REQUIRE_ZERO_PAD |
                XRING_VCMD_VAL_STRICT_IOVA,
            &st);
        if (rc != 0 || st.jmp_count == 0u) {
            rc = (rc != 0) ? rc : -EBADMSG;
            goto out_release;
        }
    }

    if (opt_out_word_count)
        *opt_out_word_count = (uint32_t)word_count;

    rc = s->ops.write_cmdbuf_fn(s->ops.user_ctx, s->fd, cmdbuf_id, words, word_count);
    if (rc != 0)
        goto out_release;

    if (use_64b) {
        ex64.cmdbuf_size = (uint16_t)byte_len;
        /* In OS4 JMP mode (!has_end_cmd), vcx_vcmd_driver.c:3082 checks (interrupt_ctrl >> 31)
         * and copies bit 0 into obj->jmp_ie and cmd_jmp->opcode JMP_IE so WAIT_CMDBUF wakes. */
        if (!has_end_cmd)
            ex64.interrupt_ctrl = UINT64_C(0x80000001);
        rc = call_venc_ioctl_retry(&s->ops, s->fd, XRING_VPU_VENC_IOC_LINK_RUN, &ex64);
    } else {
        ex48_u.ex.cmdbuf_size = (uint16_t)byte_len;
        rc = call_venc_ioctl_retry(&s->ops, s->fd, XRING_VPU_VENC_IOC_LINK_RUN, ex48_u.pad64);
    }
    if (rc < 0)
        goto out_release;
    s->jobs_submitted++;

    /* Separate wait_id prevents kernel __put_user() from clobbering cmdbuf_id. */
    for (retries = 0u; ; retries++) {
        uint16_t wait_id = cmdbuf_id;
        rc = call_venc_ioctl_retry(&s->ops, s->fd, XRING_VPU_VENC_IOC_WAIT, &wait_id);
        if (use_64b && rc == XRING_VPU_VENC_WAIT_FREEZING_RET) {
            if (retries >= XRING_VPU_H264_ENC_MAX_FREEZER_RETRIES) {
                s->state = XRING_VPU_DEV_FAULT;
                reserved = false; /* NEVER release an active in-flight slot! */
                rc = -EAGAIN;
                goto out_release;
            }
            s->freezer_retries++;
            continue;
        }
        if (rc != 0) {
            /* Strict #254/#282 safety rule: after LINK_RUN, NEVER call RELEASE_CMDBUF
             * when WAIT fails or returns +1 (run_done==0). Closing fd lets kernel
             * trigger vcmd_abort() cleanly without wedging VCMD_STATE_WORKING. */
            if (rc == -EIO)
                s->bus_errors++;
            s->state = XRING_VPU_DEV_FAULT;
            reserved = false;
            rc = (rc < 0) ? rc : -EIO;
            goto out_release;
        }
        if (wait_id != cmdbuf_id) {
            s->state = XRING_VPU_DEV_FAULT;
            reserved = false;
            rc = -EIO;
            goto out_release;
        }
        break;
    }

    /* Read status slot BEFORE RELEASE_CMDBUF so another client cannot reuse it. */
    if (status_word_count > 0u) {
        if (opt_read_status_fn) {
            rc = opt_read_status_fn(opt_status_ctx, s->fd, cmdbuf_id, status_inner_off,
                                    opt_status_words, status_word_count);
        } else {
            rc = xring_vpu_read_status_mmap(s->fd, cmdbuf_id,
                                            s->mem_param.cmd_total_size,
                                            s->mem_param.status_unit_size,
                                            status_inner_off,
                                            opt_status_words, status_word_count);
        }
        if (rc != 0)
            goto out_release;
    }

    if (venc_check_health_locked(s, false, &hrep) != 0) {
        rc = -EIO;
        goto out_release;
    }

    s->jobs_completed++;
    rc = 0;

out_release:
    if (reserved)
        (void)call_venc_ioctl_retry(&s->ops, s->fd, XRING_VPU_VENC_IOC_RELEASE, &cmdbuf_id);
out_unlock:
    pthread_mutex_unlock(&s->lock);
    return rc;
}

XRING_VPU_API int xring_vpu_venc_session_close(struct xring_vpu_venc_session *s)
{
    int rc = 0;

    if (!s || !s->lock_init)
        return -EINVAL;
    pthread_mutex_lock(&s->lock);
    if (s->fd >= 0) {
        rc = s->ops.close_fn(s->ops.user_ctx, s->fd);
        s->fd = -1;
    }
    s->state = XRING_VPU_DEV_CLOSED;
    pthread_mutex_unlock(&s->lock);
    return rc;
}

XRING_VPU_API void xring_vpu_venc_session_destroy(struct xring_vpu_venc_session *s)
{
    if (!s || !s->lock_init)
        return;
    (void)xring_vpu_venc_session_close(s);
    pthread_mutex_destroy(&s->lock);
    s->lock_init = false;
}

/* =========================================================================
 * Part 3: High-Fidelity Mock VENC Auditor Backend (+ #282 Gate Emulation)
 * ========================================================================= */

static void mock_venc_fail(struct xring_vpu_h264_mock_venc *m, int err, const char *msg)
{
    m->audit_passed = false;
    m->audit_errno = err;
    snprintf(m->audit_msg, sizeof(m->audit_msg), "%s", msg ? msg : "audit_failed");
}

static struct xring_vpu_venc_mock_buf_entry *
mock_venc_find_buf_locked(struct xring_vpu_h264_mock_venc *m,
                          uint64_t iova,
                          size_t need_bytes,
                          bool require_enc_flag)
{
    size_t i;

    if (iova == 0u || need_bytes == 0u)
        return NULL;
    for (i = 0u; i < XRING_VPU_H264_ENC_MOCK_MAX_BUFS; i++) {
        struct xring_vpu_venc_mock_buf_entry *e = &m->bufs[i];
        if (!e->in_use || !e->host_mem)
            continue;
        if (iova < e->iova)
            continue;
        if ((iova - e->iova) > e->size)
            continue;
        if (need_bytes > e->size - (size_t)(iova - e->iova))
            continue;
        if (require_enc_flag && e->memmap_flag != XRING_VPU_MEMMAP_FLAG_ENC)
            return NULL;
        return e;
    }
    return NULL;
}

static bool mock_venc_check_noop_locked(struct xring_vpu_h264_mock_venc *m,
                                        const uint32_t *w,
                                        size_t wc)
{
    size_t pos = 0u;
    struct xring_vpu_vcmd_insn insn;

    if (!m->last_has_end_cmd && m->vcmd_hw_ver < XRING_VPU_VCMD_HW_VER_1_5_5) {
        if (wc < 16u || xring_vpu_vcmd_parse_next(w, wc, &pos, XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) != 0 ||
            insn.opcode != XRING_VCMD_OPCODE_JMP)
            return false;
    }
    if (xring_vpu_vcmd_parse_next(w, wc, &pos, XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) != 0 ||
        insn.opcode != XRING_VCMD_OPCODE_RREG ||
        insn.reg_byte_addr != XRING_VCMD_REG_OFF_EXE_ID || insn.reg_count != 1u)
        return false;
    if (xring_vpu_vcmd_parse_next(w, wc, &pos, XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) != 0 ||
        insn.opcode != XRING_VCMD_OPCODE_NOP)
        return false;
    if (xring_vpu_vcmd_parse_next(w, wc, &pos, XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) != 0 ||
        insn.opcode != XRING_VCMD_OPCODE_RREG ||
        insn.reg_byte_addr != 0u || insn.reg_count != XRING_VCMD_REG_NUM_READ)
        return false;
    if (xring_vpu_vcmd_parse_next(w, wc, &pos, XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) != 0)
        return false;
    if (m->last_has_end_cmd && insn.opcode != XRING_VCMD_OPCODE_END)
        return false;
    if (!m->last_has_end_cmd && insn.opcode != XRING_VCMD_OPCODE_JMP)
        return false;
    return pos == wc;
}

static bool venc_swreg_allowed_nonzero(uint32_t idx)
{
    switch (idx) {
    case 1u: case 2u: case 3u: case 4u: case 5u: case 6u: case 7u:
    case 8u: case 9u: case 10u: case 12u: case 13u: case 14u: case 15u: case 16u:
    case 23u: case 24u: case 25u: case 26u: case 27u:
    case 38u:
    case 53u: case 54u: case 55u: case 56u: case 57u: case 58u: case 59u:
    case 72u: case 73u:
    case 81u:
    case 114u: case 115u: case 116u: case 117u: case 118u:
    case 170u: case 171u: case 172u: case 173u:
    case 190u: case 191u: case 193u: case 194u: case 195u: case 196u:
    case 201u: case 203u:
    case 208u: case 209u: case 210u: case 211u: case 212u: case 213u:
    case 236u: case 237u:
    case 244u: case 246u: case 248u: case 249u:
    case 252u: case 253u: case 254u: case 255u: case 256u: case 257u:
    case 258u: case 259u: case 260u: case 261u:
    case 272u: case 277u: case 281u:
        return true;
    default:
        return false;
    }
}

static int mock_venc_audit_and_run_locked(struct xring_vpu_h264_mock_venc *m)
{
    const uint32_t *w = m->last_cmdbuf;
    size_t wc = m->last_cmdbuf_words;
    size_t slot_words = XRING_VPU_VDEC_SLOT_BYTES / sizeof(uint32_t);
    size_t pos = 0u;
    size_t i;
    size_t j;
    struct xring_vpu_vcmd_insn insn;
    uint32_t r[XRING_VPU_H264_ENC_SWREG_COUNT];
    uint32_t main_off = XRING_VPU_VENC_MAIN_OFF;
    uint64_t expect_status_iova;
    uint32_t checks = 0u;
    uint32_t w_px;
    uint32_t h_px;
    uint32_t a64_w;
    uint32_t a64_h;
    uint32_t out_limit;
    uint32_t qp_init;
    uint32_t qp_cur;
    uint32_t lu_stride;
    uint32_t ch_stride;
    uint32_t ref_lu_stride;
    uint32_t ref_ch_stride;
    uint64_t dma_iova[XRING_VPU_H264_ENC_DMA_BUF_COUNT];
    uint64_t dma_need[XRING_VPU_H264_ENC_DMA_BUF_COUNT];
    struct xring_vpu_venc_mock_buf_entry *dma_ent[XRING_VPU_H264_ENC_DMA_BUF_COUNT];
    bool nal_sz_en;
    size_t coded_len = 0u;
    uint8_t *out_ptr;
    int rc;

    m->audit_passed = false;
    m->audit_errno = 0;
    m->verified_checks = 0u;
    m->audit_msg[0] = '\0';
    memset(m->status_words, 0, sizeof(m->status_words));

    /* vcmd_start() unconditionally restores EXT_INT_GATE = 0xEFFEFFFF (#282). */
    if (m->ext_int_gate != XRING_VPU_VENC_INTR_GATE_VAL) {
        m->ext_int_gate = XRING_VPU_VENC_INTR_GATE_VAL;
        m->gate_restore_count++;
    }

    if (wc == 0u || wc > slot_words || (wc & 1u) != 0u) {
        mock_venc_fail(m, -EBADMSG, "invalid_cmdbuf_word_count");
        return -EBADMSG;
    }
    if ((size_t)m->last_link_cmdbuf_size != wc * sizeof(uint32_t)) {
        mock_venc_fail(m, -EBADMSG, "link_cmdbuf_size_mismatch");
        return -EBADMSG;
    }
    /* Verify zero-padding across [byte_len, 8192) to guard stale word 140. */
    for (i = wc; i < slot_words; i++) {
        if (w[i] != 0u) {
            mock_venc_fail(m, -EBADMSG, "dirty_cmdbuf_tail_padding");
            return -EBADMSG;
        }
    }
    checks++;

    /* Harmless framed no-op probe support. */
    if (mock_venc_check_noop_locked(m, w, wc)) {
        m->audit_passed = true;
        m->verified_checks = 6u;
        snprintf(m->audit_msg, sizeof(m->audit_msg), "OK_NOOP");
        m->status_words[0] = m->vce_hw_id;
        return 0;
    }

    /* Step 0 (optional leading JMP for OS4 64B JMP-chained VCMD < v1.5.5). */
    if (!m->last_has_end_cmd && m->vcmd_hw_ver < XRING_VPU_VCMD_HW_VER_1_5_5) {
        if (xring_vpu_vcmd_parse_next(w, wc, &pos, XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) != 0 ||
            insn.opcode != XRING_VCMD_OPCODE_JMP) {
            mock_venc_fail(m, -EBADMSG, "missing_leading_jmp");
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
        mock_venc_fail(m, -EBADMSG, "bad_prologue_rreg");
        return -EBADMSG;
    }
    checks++;

    /* Step 3: Main WREG(main_off + 0x004, count=530). */
    if (xring_vpu_vcmd_parse_next(w, wc, &pos,
                                  XRING_VCMD_VAL_REQUIRE_ZERO_PAD | XRING_VCMD_VAL_STRICT_IOVA,
                                  &insn) != 0 ||
        insn.opcode != XRING_VCMD_OPCODE_WREG ||
        insn.reg_byte_addr != main_off + 0x004u ||
        insn.reg_count != XRING_VPU_H264_ENC_WREG_COUNT ||
        insn.addr_mode != XRING_VCMD_ADDR_MODE_INC) {
        mock_venc_fail(m, -EBADMSG, "bad_main_wreg_530");
        return -EBADMSG;
    }
    memset(r, 0, sizeof(r));
    memcpy(&r[1], insn.wreg_data, XRING_VPU_H264_ENC_WREG_COUNT * sizeof(uint32_t));
    memcpy(m->last_swreg, r, sizeof(r));
    checks++;

    if ((r[5] & 1u) != 0u) {
        mock_venc_fail(m, -EINVAL, "swreg5_enc_e_must_be_0_in_main_wreg");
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
        mock_venc_fail(m, -EBADMSG, "bad_trigger_wreg_swreg5");
        return -EBADMSG;
    }
    m->last_swreg5_trigger = insn.wreg_data[0];
    checks++;

    /* Step 5: STALL(immediate=0, int_mask=0x0001). */
    if (xring_vpu_vcmd_parse_next(w, wc, &pos, XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) != 0 ||
        insn.opcode != XRING_VCMD_OPCODE_STALL ||
        insn.flag_im != 0u || insn.intr_mask != XRING_VCMD_VCE_FRAME_RDY_INT) {
        mock_venc_fail(m, -EBADMSG, "bad_stall_vce_mask");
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
        insn.reg_count != XRING_VPU_H264_ENC_STATUS_WORDS ||
        insn.dma_addr != expect_status_iova) {
        mock_venc_fail(m, -EBADMSG, "bad_status_rreg_target");
        return -EBADMSG;
    }
    checks++;

    /* Step 7: STOP_HW CLRINT(0, main_off + 0x014, 0xFFFFFFFE). */
    if (xring_vpu_vcmd_parse_next(w, wc, &pos, XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) != 0 ||
        insn.opcode != XRING_VCMD_OPCODE_CLRINT || insn.clrint_optype != 0u ||
        insn.reg_byte_addr != main_off + 0x014u || insn.clrint_mask != 0xFFFFFFFEu) {
        mock_venc_fail(m, -EBADMSG, "bad_stop_hw_clrint");
        return -EBADMSG;
    }
    checks++;

    /* Step 8a: CLRINT(0, main_off + 0x004, 0xFFFFFFFF). */
    if (xring_vpu_vcmd_parse_next(w, wc, &pos, XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) != 0 ||
        insn.opcode != XRING_VCMD_OPCODE_CLRINT || insn.clrint_optype != 0u ||
        insn.reg_byte_addr != main_off + 0x004u || insn.clrint_mask != 0xFFFFFFFFu) {
        mock_venc_fail(m, -EBADMSG, "bad_clrint_swreg1");
        return -EBADMSG;
    }
    checks++;

    /* Step 8b: CLRINT(0, main_off + 0x1D8, 0xFFFFFFFF). */
    if (xring_vpu_vcmd_parse_next(w, wc, &pos, XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) != 0 ||
        insn.opcode != XRING_VCMD_OPCODE_CLRINT || insn.clrint_optype != 0u ||
        insn.reg_byte_addr != main_off + 0x1D8u || insn.clrint_mask != 0xFFFFFFFFu) {
        mock_venc_fail(m, -EBADMSG, "bad_clrint_swreg118");
        return -EBADMSG;
    }
    checks++;

    /* Step 9: Epilogue RREG(27, 0x0000). */
    if (xring_vpu_vcmd_parse_next(w, wc, &pos,
                                  XRING_VCMD_VAL_REQUIRE_ZERO_PAD | XRING_VCMD_VAL_STRICT_IOVA,
                                  &insn) != 0 ||
        insn.opcode != XRING_VCMD_OPCODE_RREG ||
        insn.reg_byte_addr != 0x0000u || insn.reg_count != XRING_VCMD_REG_NUM_READ) {
        mock_venc_fail(m, -EBADMSG, "bad_epilogue_rreg27");
        return -EBADMSG;
    }
    checks++;

    /* Step 10: Terminator END (has_end_cmd) or JMP (!has_end_cmd). */
    if (xring_vpu_vcmd_parse_next(w, wc, &pos, XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) != 0 ||
        pos != wc ||
        (m->last_has_end_cmd && insn.opcode != XRING_VCMD_OPCODE_END) ||
        (!m->last_has_end_cmd && insn.opcode != XRING_VCMD_OPCODE_JMP)) {
        mock_venc_fail(m, -EBADMSG, "bad_vcmd_terminator");
        return -EBADMSG;
    }
    checks++;

    /* Simulate #282 GICv3 312 Level venc_irq bus_error (0x008) gating if requested. */
    if (m->inject_bus_error_abn &&
        (r[1] & XRING_VPU_VENC_SWREG1_IRQ_TYPE_BUSERR) != 0u) {
        m->irq_count++; /* single bounded IRQ thanks to 0x64 gate */
        m->ext_int_gate |= (XRING_VPU_VENC_INTR_GATE_VAL | XRING_VPU_VENC_ABN_IRQ_VCE);
        m->gate_trip_count++;
        m->status_words[0] = m->vce_hw_id;
        m->status_words[1] = XRING_VPU_VENC_SWREG1_IRQ | XRING_VPU_VENC_SWREG1_BUS_ERROR;
        m->audit_passed = true;
        m->verified_checks = checks;
        snprintf(m->audit_msg, sizeof(m->audit_msg), "SIM_BUSERR_0x008_GATED");
        return -EIO;
    }

    /* Core control register audit. */
    if ((r[1] & 0x000009FDu) != 0x000009FDu || (r[1] & XRING_VPU_VENC_SWREG1_IRQ_DISABLE) != 0u) {
        mock_venc_fail(m, -EINVAL, "swreg1_preclr_or_irq_disable_bad");
        return -EINVAL;
    }
    if ((r[1] & XRING_VPU_VENC_SWREG1_IRQ_TYPE_MASK) != 0u) {
        mock_venc_fail(m, -EINVAL, "swreg1_irq_type_must_be_0_normal_encode");
        return -EINVAL;
    }
    checks += 2u;

    if ((r[2] & 0xFFFF0000u) != 0u || r[3] != VENC_SWREG3_CLK_GATE_INIT) {
        mock_venc_fail(m, -EINVAL, "swreg2_or_swreg3_bad");
        return -EINVAL;
    }
    if (((r[4] >> 29) & 0x7u) != XRING_VPU_H264_ENC_MODE_H264 ||
        ((r[4] >> 23) & 0x3u) != 1u || ((r[4] >> 25) & 0x3u) != 0u ||
        (r[4] & 0x3Fu) != 0x0Au || ((r[4] >> 9) & 1u) != 0u) {
        mock_venc_fail(m, -EINVAL, "swreg4_h264_mode_bad");
        return -EINVAL;
    }
    checks += 2u;

    w_px = ((r[5] >> 22) & 0x3FFu) << 3;
    h_px = ((r[5] >> 11) & 0x7FFu) << 3;
    if (w_px < XRING_VPU_H264_ENC_MIN_DIM || w_px > XRING_VPU_H264_ENC_MAX_DIM ||
        h_px < XRING_VPU_H264_ENC_MIN_DIM || h_px > XRING_VPU_H264_ENC_MAX_DIM ||
        ((r[5] >> 1) & 0x3u) != 1u || ((r[5] >> 8) & 1u) != 1u ||
        ((r[5] >> 6) & 1u) != 0u) {
        mock_venc_fail(m, -EINVAL, "swreg5_dims_type_or_cuinfo_bad");
        return -EINVAL;
    }
    checks += 2u;

    nal_sz_en = ((r[6] >> 1) & 1u) != 0u;
    if ((r[6] & ~0x00000002u) != 0u) {
        mock_venc_fail(m, -EINVAL, "swreg6_slice_or_deblock_bad");
        return -EINVAL;
    }
    qp_init = (r[7] >> 26) & 0x3Fu;
    qp_cur = (r[7] >> 8) & 0x3Fu;
    if (qp_init > XRING_VPU_H264_ENC_MAX_QP || qp_cur != qp_init ||
        ((r[7] >> 25) & 1u) != 0u ||
        r[172] != (qp_init << 5) ||
        r[173] != ((qp_init << 5) | VENC_SWREG173_QPDELTA_RANGE)) {
        mock_venc_fail(m, -EINVAL, "swreg7_172_173_qp_bad");
        return -EINVAL;
    }
    checks += 2u;

    out_limit = r[9];
    if (out_limit < 4096u || out_limit > XRING_VPU_H264_ENC_MAX_STRM_BUF) {
        mock_venc_fail(m, -EINVAL, "swreg9_out_strm_limit_bad");
        return -EINVAL;
    }
    checks++;

    /* Disabled optional hardware engine bits must all be 0 (anti-IOVA=0 gate). */
    if ((r[17] & 0x000000FFu) != 0u) {
        mock_venc_fail(m, -EINVAL, "swreg17_rfc_or_l0ref_not_disabled");
        return -EINVAL;
    }
    if ((r[22] & 0x0000000Fu) != 0u || (r[124] & (1u << 11)) != 0u ||
        (r[209] & (1u << 3)) != 0u || (r[225] & 0x0000B000u) != 0u) {
        mock_venc_fail(m, -EINVAL, "roimap_cuctrl_or_tile_not_disabled");
        return -EINVAL;
    }
    if ((r[118] & 0x0000000Eu) != 0u || (r[118] & 1u) != 1u) {
        mock_venc_fail(m, -EINVAL, "swreg118_sliceinfo_poll_bad");
        return -EINVAL;
    }
    if ((r[195] & (1u << 1)) != 0u) {
        mock_venc_fail(m, -EINVAL, "swreg195_ref_ringbuf_not_disabled");
        return -EINVAL;
    }
    if ((r[237] & 1u) != 0u || (r[349] & (1u << 27)) != 0u) {
        mock_venc_fail(m, -EINVAL, "tmvp_not_disabled");
        return -EINVAL;
    }
    if ((r[281] & (1u << 30)) != 0u || ((r[281] >> 2) & 0x3u) != 1u) {
        mock_venc_fail(m, -EINVAL, "swreg281_chroma_or_segment_bad");
        return -EINVAL;
    }
    if ((r[367] & 0xC0000000u) != 0u || (r[448] & 0xE0000000u) != 0u ||
        (r[438] & 0x00000078u) != 0u || r[280] != 0u) {
        mock_venc_fail(m, -EINVAL, "stab_aq_overlay_or_strm2_not_disabled");
        return -EINVAL;
    }
    for (i = 341u; i <= 348u; i++) {
        if ((r[i] & 1u) != 0u) {
            mock_venc_fail(m, -EINVAL, "overlay_swreg341_348_not_disabled");
            return -EINVAL;
        }
    }
    checks += 8u;

    /* Non-zero 0x3ff disable coordinates check (#254 trap). */
    if (r[23] != VENC_SWREG23_25_DISABLE_LOW ||
        r[24] != VENC_SWREG23_25_DISABLE_LOW ||
        r[25] != VENC_SWREG23_25_DISABLE_LOW ||
        (r[195] & 0x0000FFF0u) != VENC_SWREG195_AREA_MSB_DIS ||
        r[208] != VENC_SWREG208_IPCM1_DIS ||
        r[209] != VENC_SWREG209_IPCM1_DIS ||
        (r[210] & 0xFFFu) != VENC_SWREG210_212_IPCM2_LOW ||
        (r[211] & 0xFFFu) != VENC_SWREG210_212_IPCM2_LOW ||
        (r[212] & 0xFFFu) != VENC_SWREG210_212_IPCM2_LOW ||
        (r[213] & 0x3FFFu) != VENC_SWREG213_IPCM2_BOT_LOW ||
        r[249] != VENC_SWREG249_MSB2_DIS) {
        mock_venc_fail(m, -EINVAL, "area_roi_ipcm_0x3ff_disable_corrupt");
        return -EINVAL;
    }
    for (i = 252u; i <= 259u; i++) {
        if (r[i] != VENC_SWREG252_259_ROI3_8_DIS) {
            mock_venc_fail(m, -EINVAL, "roi3_8_0x3ff_disable_corrupt");
            return -EINVAL;
        }
    }
    checks += 12u;

    a64_w = (w_px + 63u) & ~63u;
    a64_h = (h_px + 63u) & ~63u;
    lu_stride = r[210] >> 12;
    ch_stride = r[211] >> 12;
    ref_lu_stride = r[212] >> 12;
    ref_ch_stride = r[237] >> 12;
    if (lu_stride < w_px || lu_stride > XRING_VPU_H264_ENC_MAX_STRIDE ||
        (ch_stride < w_px && ch_stride != (w_px / 2u)) ||
        ch_stride > XRING_VPU_H264_ENC_MAX_STRIDE ||
        ref_lu_stride != a64_w * 4u || ref_ch_stride != a64_w * 4u) {
        mock_venc_fail(m, -EINVAL, "stride_register_mismatch");
        return -EINVAL;
    }
    checks += 4u;

    /* Key H.264 NAL/stride/fill/AXI registers. */
    {
        uint32_t exp_rowlen = (lu_stride <= 0x3FFFu) ? lu_stride : 0u;
        uint32_t exp_xfill = ((w_px & 15u) != 0u) ? ((16u - (w_px & 15u)) >> 1) : 0u;
        uint32_t exp_yfill = ((h_px & 15u) != 0u) ? (16u - (h_px & 15u)) : 0u;
        uint32_t yfill_msb = (r[193] >> 4) & 0x3u;
        bool yfill_msb_ok = ((h_px & 15u) != 0u)
                                ? (yfill_msb == ((exp_yfill >> 3) & 0x3u))
                                : (yfill_msb == 0u || yfill_msb == 1u);

        if (r[26] != VENC_SWREG26_INTRA_FACTORS || r[27] != VENC_SWREG27_INTRA_FACTORS ||
            ((r[38] >> 28) & 0xFu) != XRING_VPU_H264_ENC_FMT_NV12 ||
            ((r[38] >> 6) & 0x3FFFu) != exp_rowlen ||
            ((r[38] >> 4) & 0x3u) != (exp_xfill & 0x3u) ||
            ((r[38] >> 1) & 0x7u) != (exp_yfill & 0x7u) ||
            (r[38] & 0x0FF00001u) != 0u ||
            r[81] != VENC_SWREG81_MAX_BURST_16 ||
            r[170] != 1u || r[171] != 1u ||
            r[190] != VENC_SWREG190_NAL_REF_IDC_3 ||
            r[191] != VENC_SWREG191_NAL_TYPE_IDR ||
            (r[193] & ~0xF0u) != VENC_SWREG193_H264_CAVLC_IDR ||
            ((r[193] >> 6) & 0x3u) != ((exp_xfill >> 2) & 0x3u) ||
            !yfill_msb_ok ||
            r[194] != VENC_SWREG194_L1_LTIDX7 ||
            r[196] != VENC_SWREG196_CTB_ROWS_SYNC1 ||
            r[201] != VENC_SWREG201_MEAN_THR_5 ||
            r[203] != VENC_SWREG203_DC_THR ||
            r[236] != VENC_SWREG236_STRPS_SPS_FLAG ||
            r[244] != VENC_SWREG244_ROI3_ABS ||
            r[246] != VENC_SWREG246_AXI_WR_OUT64 ||
            r[248] != VENC_SWREG248_ROI4_ABS ||
            r[260] != VENC_SWREG260_ROI5_8_ABS ||
            r[261] != VENC_SWREG261_AXI_RD_OUT64 ||
            r[272] != VENC_SWREG272_URGENT_DIS ||
            r[277] != VENC_SWREG277_LOG2_MAX_4) {
            mock_venc_fail(m, -EINVAL, "h264_nal_or_axi_const_reg_bad");
            return -EINVAL;
        }
    }
    checks += 22u;

    /* Audit all 10 mandatory 64-bit DMA pairs (incl. 4 implicit aux pairs). */
    (void)xring_vpu_addr64_decode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT, 53u, 12u, &dma_iova[0]);
    (void)xring_vpu_addr64_decode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT, 54u, 13u, &dma_iova[1]);
    (void)xring_vpu_addr64_decode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT, 55u, 14u, &dma_iova[2]);
    (void)xring_vpu_addr64_decode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT, 59u, 8u,  &dma_iova[3]);
    (void)xring_vpu_addr64_decode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT, 58u, 10u, &dma_iova[4]);
    (void)xring_vpu_addr64_decode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT, 56u, 15u, &dma_iova[5]);
    (void)xring_vpu_addr64_decode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT, 57u, 16u, &dma_iova[6]);
    (void)xring_vpu_addr64_decode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT, 73u, 72u, &dma_iova[7]);
    (void)xring_vpu_addr64_decode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT, 115u, 114u, &dma_iova[8]);
    (void)xring_vpu_addr64_decode_pair(r, XRING_VPU_H264_ENC_SWREG_COUNT, 117u, 116u, &dma_iova[9]);

    {
        uint32_t coded_h = (h_px + 15u) & ~15u;
        uint32_t ds_stride = r[213] >> 14;
        uint32_t eff_ds = (ds_stride > a64_w) ? ds_stride : a64_w;
        uint32_t eff_ch = (ch_stride < w_px) ? w_px : ch_stride;
        dma_need[0] = (uint64_t)lu_stride * (uint64_t)coded_h;
        dma_need[1] = (uint64_t)eff_ch * (uint64_t)(coded_h / 2u);
        dma_need[2] = XRING_VPU_H264_ENC_PAGE_BYTES;
        dma_need[3] = (uint64_t)out_limit;
        dma_need[4] = XRING_VPU_H264_ENC_PAGE_BYTES;
        dma_need[5] = (uint64_t)a64_w * (uint64_t)a64_h;
        dma_need[6] = ((uint64_t)a64_w * (uint64_t)a64_h) / 2u;
        dma_need[7] = ((uint64_t)eff_ds * (uint64_t)(a64_h >> 2)) >> 2;
        if (dma_need[7] < 64u)
            dma_need[7] = 64u;
        dma_need[8] = (uint64_t)(a64_w >> 4) * (uint64_t)(a64_h >> 4) * 4u;
        dma_need[9] = dma_need[8];
    }

    for (i = 0u; i < XRING_VPU_H264_ENC_DMA_BUF_COUNT; i++) {
        if (dma_iova[i] == 0u || (dma_iova[i] & (XRING_VPU_H264_ENC_IOVA_ALIGN - 1u)) != 0u) {
            mock_venc_fail(m, -EFAULT, "dma_iova_zero_or_unaligned");
            return -EFAULT;
        }
        dma_ent[i] = mock_venc_find_buf_locked(m, dma_iova[i], (size_t)dma_need[i], true);
        if (!dma_ent[i]) {
            mock_venc_fail(m, -EFAULT, "dma_iova_unmapped_undersized_or_wrong_flag");
            return -EFAULT;
        }
        checks += 2u;
    }

    for (i = 0u; i < XRING_VPU_H264_ENC_DMA_BUF_COUNT; i++) {
        for (j = i + 1u; j < XRING_VPU_H264_ENC_DMA_BUF_COUNT; j++) {
            if (i == 1u && j == 2u && dma_iova[1] == dma_iova[2])
                continue;
            if (intervals_overlap_u64(dma_iova[i], dma_need[i], dma_iova[j], dma_need[j])) {
                mock_venc_fail(m, -EINVAL, "dma_buffer_overlap_detected");
                return -EINVAL;
            }
        }
    }
    checks++;

    /* Full whitelist audit: ALL 457 non-whitelisted swreg[1..530] (incl. every disabled
     * optional DMA pair) must remain strictly zero. */
    for (i = 1u; i <= XRING_VPU_H264_ENC_WREG_COUNT; i++) {
        if (!venc_swreg_allowed_nonzero((uint32_t)i) && r[i] != 0u) {
            mock_venc_fail(m, -EINVAL, "non_whitelisted_swreg_nonzero");
            return -EINVAL;
        }
    }
    checks++;

    /* Emit deterministic valid H.264 Constrained Baseline CAVLC IDR slice into out_strm. */
    out_ptr = dma_ent[3]->host_mem + (size_t)(dma_iova[3] - dma_ent[3]->iova);
    {
        bool with_sc = !m->emit_raw_nal_no_sc && (((r[4] >> 18) & 1u) == 0u);
        rc = xring_vpu_h264_enc_synth_mock_idr_slice(w_px, h_px, with_sc,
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
            mock_venc_fail(m, rc, "mock_idr_synth_failed");
            return rc;
        }
        if (m->inject_corrupt_nal && coded_len >= 5u) {
            if (with_sc)
                out_ptr[4] = m->inject_corrupt_nal_byte;
            else
                out_ptr[0] = m->inject_corrupt_nal_byte;
        }
    }

    /* Populate size_tbl[0] when nal_size_write (swreg[6][1]) is enabled. */
    if (nal_sz_en) {
        uint8_t *st_ptr = dma_ent[4]->host_mem + (size_t)(dma_iova[4] - dma_ent[4]->iova);
        uint32_t tbl_val = m->override_size_tbl0 ? m->inject_size_tbl0 : (uint32_t)coded_len;
        write_le32_enc(st_ptr, tbl_val);
    }

    /* Simulate status readback swreg[0..529]. */
    memcpy(m->status_words, r, XRING_VPU_H264_ENC_STATUS_WORDS * sizeof(uint32_t));
    m->status_words[0] = m->vce_hw_id;
    m->status_words[1] = m->override_status_swreg1
                             ? m->inject_status_swreg1
                             : (XRING_VPU_VENC_SWREG1_IRQ | XRING_VPU_VENC_SWREG1_FRAME_RDY);
    m->status_words[9] = m->override_status_swreg9
                             ? m->inject_status_swreg9
                             : (uint32_t)coded_len;
    m->status_words[287] = m->inject_post_poison ? m->post_job_hw_build_id : m->hw_build_id;
    m->irq_count++;

    m->audit_passed = true;
    m->audit_errno = 0;
    m->verified_checks = checks;
    snprintf(m->audit_msg, sizeof(m->audit_msg), "OK");
    return 0;
}

static int mock_venc_fd_slot_locked(const struct xring_vpu_h264_mock_venc *m, int fd)
{
    int idx = fd - VENC_MOCK_FD;

    if (idx < 0 || (size_t)idx >= XRING_VPU_H264_ENC_MOCK_MAX_FDS || !m->fd_open[idx])
        return -1;
    return idx;
}

static int mock_venc_open(void *ctx, const char *path)
{
    struct xring_vpu_h264_mock_venc *m = (struct xring_vpu_h264_mock_venc *)ctx;
    size_t i;

    if (!m || !path || path[0] == '\0')
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    for (i = 0u; i < XRING_VPU_H264_ENC_MOCK_MAX_FDS; i++) {
        if (!m->fd_open[i])
            break;
    }
    if (i == XRING_VPU_H264_ENC_MOCK_MAX_FDS) {
        pthread_mutex_unlock(&m->lock);
        return -EMFILE;
    }
    m->fd_open[i] = true;
    m->fd_abi[i] = 0u;
    m->open_count++;
    pthread_mutex_unlock(&m->lock);
    return VENC_MOCK_FD + (int)i;
}

static int mock_venc_close(void *ctx, int fd)
{
    struct xring_vpu_h264_mock_venc *m = (struct xring_vpu_h264_mock_venc *)ctx;
    int slot;
    size_t i;
    bool any_open = false;

    if (!m)
        return -EBADF;
    pthread_mutex_lock(&m->lock);
    slot = mock_venc_fd_slot_locked(m, fd);
    if (slot < 0) {
        pthread_mutex_unlock(&m->lock);
        return -EBADF;
    }
    m->close_count++;
    m->fd_open[slot] = false;
    m->fd_abi[slot] = 0u;
    /* Simulates kernel drop_release_cmdbufs() -> vcmd_abort() only for the closing fd. */
    if (m->has_reserved && m->reserved_fd == fd) {
        m->has_reserved = false;
        m->linked_active = false;
        m->reserved_fd = -1;
    }
    if (m->has_reserved) {
        int rslot = mock_venc_fd_slot_locked(m, m->reserved_fd);
        m->latched_fd_abi = (rslot >= 0) ? m->fd_abi[rslot] : 0u;
    } else {
        for (i = 0u; i < XRING_VPU_H264_ENC_MOCK_MAX_FDS; i++) {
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

static int mock_venc_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    struct xring_vpu_h264_mock_venc *m = (struct xring_vpu_h264_mock_venc *)ctx;
    int slot;
    int rc = 0;

    if (!m)
        return -EBADF;

    pthread_mutex_lock(&m->lock);
    slot = mock_venc_fd_slot_locked(m, fd);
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
        struct xring_vpu_venc_config_param *c =
            (struct xring_vpu_venc_config_param *)arg;
        if (c->module_type != XRING_VCMD_MOD_ENCODER) {
            rc = -EINVAL;
            break;
        }
        memset(c, 0, sizeof(*c));
        c->module_type = XRING_VCMD_MOD_ENCODER;
        c->vcmd_core_num = 1u;
        c->submodule_main_addr = XRING_VPU_VENC_MAIN_OFF;
        c->status_main_addr = m->status_main_addr;
        c->submodule_dec400_addr = XRING_VPU_SUBMOD_NONE;
        c->submodule_l2cache_addr = XRING_VPU_SUBMOD_NONE;
        c->submodule_mmu_addr[0] = XRING_VPU_SUBMOD_NONE;
        c->submodule_mmu_addr[1] = XRING_VPU_SUBMOD_NONE;
        c->submodule_axife_addr[0] = XRING_VPU_VENC_AXIFE0_OFF;
        c->status_axife_addr[0] = 0x0800u;
        c->submodule_axife_addr[1] = XRING_VPU_SUBMOD_NONE;
        c->submodule_ufbc_addr = XRING_VPU_VENC_EFBC_OFF;
        c->status_ufbc_addr = 0x1800u;
        c->vcmd_hw_version_id = m->vcmd_hw_ver;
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
        uint16_t id;
        uint16_t sz;
        uint64_t intr_ctrl = 0u;
        bool end_cmd;

        if (!m->has_reserved || m->reserved_fd != fd) {
            rc = -EINVAL;
            break;
        }
        if (m->fd_abi[slot] == 2u) {
            struct xring_vpu_venc_exchange_param_os4 os4;
            memcpy(&os4, raw, sizeof(os4));
            id = os4.cmdbuf_id;
            sz = os4.cmdbuf_size;
            intr_ctrl = os4.interrupt_ctrl;
            end_cmd = (os4.flags & XRING_VPU_VENC_OS4_FLAG_HAS_END_CMD) != 0u;
            os4.core_id = 0u;
            memcpy(raw, &os4, sizeof(os4));
        } else {
            struct xring_vpu_venc_exchange_param ex;
            memcpy(&ex, raw, sizeof(ex));
            id = ex.cmdbuf_id;
            sz = ex.cmdbuf_size;
            end_cmd = (ex.has_end_cmd != 0u);
            ex.core_id = 0u;
            memcpy(raw, &ex, sizeof(ex));
        }
        if (id != m->reserved_id || sz < XRING_VPU_VDEC_SLOT_MIN_BYTES ||
            sz > XRING_VPU_VDEC_SLOT_BYTES) {
            rc = -EINVAL;
            break;
        }
        m->last_has_end_cmd = end_cmd;
        m->last_link_cmdbuf_size = sz;
        m->last_link_interrupt_ctrl = intr_ctrl;
        m->link_run_count++;
        m->linked_active = true;

        rc = mock_venc_audit_and_run_locked(m);
        if (rc == -EIO && m->inject_bus_error_abn) {
            /* #282: LINK_RUN itself succeeds; WAIT_CMDBUF returns -EIO from BH recovery. */
            m->inject_wait_rc = -EIO;
            rc = 0;
        }
        break;
    }
    case XRING_VPU_VENC_IOC_WAIT: {
        uint16_t *id_p = (uint16_t *)arg;
        m->wait_count++;
        if (!m->has_reserved || m->reserved_fd != fd || !m->linked_active ||
            *id_p != m->reserved_id) {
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
            if (m->inject_bus_error_abn && rc == -EIO) {
                /* #282 put_user(cmdbuf_id, arg) before returning -EIO. */
                *id_p = m->reserved_id;
                m->inject_wait_rc = 0;
            }
            break;
        }
        if (m->override_wait_id)
            *id_p = m->inject_wait_id;
        else
            *id_p = m->reserved_id;
        if (m->inject_post_poison)
            m->hw_build_id = m->post_job_hw_build_id;
        m->linked_active = false;
        rc = 0;
        break;
    }
    case XRING_VPU_VENC_IOC_RELEASE: {
        uint16_t *id_p = (uint16_t *)arg;
        if (!m->has_reserved || m->reserved_fd != fd || *id_p != m->reserved_id) {
            rc = -EINVAL;
            break;
        }
        m->release_count++;
        m->has_reserved = false;
        m->linked_active = false;
        m->reserved_fd = -1;
        break;
    }
    default:
        rc = -ENOTTY;
        break;
    }
    pthread_mutex_unlock(&m->lock);
    return rc;
}

static int mock_venc_read_regbuf(void *ctx, int fd, uint32_t off, uint32_t *out_word)
{
    struct xring_vpu_h264_mock_venc *m = (struct xring_vpu_h264_mock_venc *)ctx;

    if (!m || !out_word || (off & 0x3u) != 0u)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    if (mock_venc_fd_slot_locked(m, fd) < 0) {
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

static int mock_venc_write_cmdbuf(void *ctx, int fd, uint16_t cmdbuf_id,
                                  const uint32_t *words, size_t word_count)
{
    struct xring_vpu_h264_mock_venc *m = (struct xring_vpu_h264_mock_venc *)ctx;
    size_t cap = sizeof(m->last_cmdbuf) / sizeof(m->last_cmdbuf[0]);

    if (!m || !words || word_count == 0u || word_count > cap)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    if (mock_venc_fd_slot_locked(m, fd) < 0) {
        pthread_mutex_unlock(&m->lock);
        return -EBADF;
    }
    if (!m->has_reserved || m->reserved_fd != fd || cmdbuf_id != m->reserved_id) {
        pthread_mutex_unlock(&m->lock);
        return -EINVAL;
    }
    memset(m->last_cmdbuf, 0, sizeof(m->last_cmdbuf));
    memcpy(m->last_cmdbuf, words, word_count * sizeof(uint32_t));
    if (m->inject_dirty_slot_pad && word_count < cap)
        m->last_cmdbuf[cap - 1u] = 0xDEADC0DEu;
    m->last_cmdbuf_words = word_count;
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int mock_venc_read_status(void *ctx, int fd, uint16_t cmdbuf_id,
                                 uint32_t status_inner_off,
                                 uint32_t *out_words, size_t word_count)
{
    struct xring_vpu_h264_mock_venc *m = (struct xring_vpu_h264_mock_venc *)ctx;

    if (!m || !out_words || word_count == 0u ||
        word_count > XRING_VPU_H264_ENC_STATUS_WORDS)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    if (mock_venc_fd_slot_locked(m, fd) < 0) {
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

static int mock_venc_dma_open(void *ctx, const char *heap_path,
                              const char *memmap_path, void **out_handle)
{
    (void)heap_path;
    (void)memmap_path;
    if (!ctx || !out_handle)
        return -EINVAL;
    *out_handle = ctx;
    return 0;
}

static void mock_venc_dma_close(void *ctx, void *handle)
{
    (void)ctx;
    (void)handle;
}

static int mock_venc_dma_alloc(void *ctx, void *handle, size_t size,
                               uint32_t memmap_flag, struct xring_vpu_dmabuf *out_buf)
{
    struct xring_vpu_h264_mock_venc *m = (struct xring_vpu_h264_mock_venc *)ctx;
    uint8_t *mem;
    size_t i;
    uint64_t step = 0u;

    (void)handle;
    if (!m || !out_buf || size == 0u || size > VENC_MAX_DMABUF_BYTES)
        return -EINVAL;

    memset(out_buf, 0, sizeof(*out_buf));
    out_buf->dmabuf_fd = -1;

    pthread_mutex_lock(&m->lock);
    if (m->fail_alloc_at != 0u && (m->alloc_count + 1u) == m->fail_alloc_at) {
        pthread_mutex_unlock(&m->lock);
        return -ENOMEM;
    }
    for (i = 0u; i < XRING_VPU_H264_ENC_MOCK_MAX_BUFS; i++) {
        if (!m->bufs[i].in_use)
            break;
    }
    if (i == XRING_VPU_H264_ENC_MOCK_MAX_BUFS) {
        pthread_mutex_unlock(&m->lock);
        return -ENOMEM;
    }
    if (!align_up_u64(size, XRING_VPU_H264_ENC_PAGE_BYTES, &step) ||
        step > UINT64_MAX - VENC_MOCK_IOVA_GAP ||
        m->next_iova > UINT64_MAX - (step + VENC_MOCK_IOVA_GAP)) {
        pthread_mutex_unlock(&m->lock);
        return -EOVERFLOW;
    }
    mem = (uint8_t *)malloc(size);
    if (!mem) {
        pthread_mutex_unlock(&m->lock);
        return -ENOMEM;
    }
    /* Poison newly allocated mock buffer so missing zero-init is caught immediately. */
    memset(mem, 0xA5, size);

    m->bufs[i].in_use = true;
    m->bufs[i].iova = m->next_iova;
    m->bufs[i].host_mem = mem;
    m->bufs[i].size = size;
    m->bufs[i].memmap_flag = memmap_flag;
    m->next_iova += step + VENC_MOCK_IOVA_GAP;
    m->alloc_count++;

    out_buf->dmabuf_fd = VENC_MOCK_DMABUF_FD_BASE + (int)i;
    out_buf->iova = m->bufs[i].iova;
    out_buf->cpu_va = mem;
    out_buf->size = size;
    out_buf->mapped_iova = true;
    out_buf->memmap_flag = memmap_flag;
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int mock_venc_dma_sync(void *ctx, void *handle,
                              struct xring_vpu_dmabuf *buf, uint64_t sync_flags)
{
    struct xring_vpu_h264_mock_venc *m = (struct xring_vpu_h264_mock_venc *)ctx;

    (void)handle;
    (void)sync_flags;
    if (!m || !buf || buf->dmabuf_fd < VENC_MOCK_DMABUF_FD_BASE)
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

static void mock_venc_dma_free(void *ctx, void *handle, struct xring_vpu_dmabuf *buf)
{
    struct xring_vpu_h264_mock_venc *m = (struct xring_vpu_h264_mock_venc *)ctx;
    int idx;

    (void)handle;
    if (!m || !buf)
        return;
    pthread_mutex_lock(&m->lock);
    idx = buf->dmabuf_fd - VENC_MOCK_DMABUF_FD_BASE;
    if (idx >= 0 && (size_t)idx < XRING_VPU_H264_ENC_MOCK_MAX_BUFS && m->bufs[idx].in_use) {
        free(m->bufs[idx].host_mem);
        memset(&m->bufs[idx], 0, sizeof(m->bufs[idx]));
        m->free_count++;
    }
    pthread_mutex_unlock(&m->lock);
    memset(buf, 0, sizeof(*buf));
    buf->dmabuf_fd = -1;
}

XRING_VPU_API int xring_vpu_h264_mock_venc_init(struct xring_vpu_h264_mock_venc *m)
{
    if (!m)
        return -EINVAL;
    memset(m, 0, sizeof(*m));
    m->reserved_fd = -1;
    m->kernel_abi = XRING_VPU_VENC_MOCK_KERNEL_DUAL;
    m->vcmd_hw_ver = XRING_VPU_VCMD_HW_VER_1_5_0;
    m->vce_hw_id = XRING_VPU_VCE_HW_VER_O1;
    m->hw_build_id = XRING_VPU_HW_BUILD_ID_VC9000E;
    m->post_job_hw_build_id = XRING_VPU_HW_BUILD_ID_VC9000E;
    m->next_iova = VENC_MOCK_DEFAULT_IOVA_BASE;
    m->status_pool_base_iova = VENC_MOCK_DEFAULT_STATUS_IOVA;
    m->status_main_addr = XRING_VPU_H264_ENC_STATUS_MAIN_DEFAULT;
    m->ext_int_gate = XRING_VPU_VENC_INTR_GATE_VAL;
    if (pthread_mutex_init(&m->lock, NULL) != 0)
        return -EAGAIN;
    m->lock_init = true;
    return 0;
}

XRING_VPU_API void xring_vpu_h264_mock_venc_destroy(struct xring_vpu_h264_mock_venc *m)
{
    size_t i;

    if (!m || !m->lock_init)
        return;
    pthread_mutex_lock(&m->lock);
    for (i = 0u; i < XRING_VPU_H264_ENC_MOCK_MAX_BUFS; i++) {
        if (m->bufs[i].in_use) {
            free(m->bufs[i].host_mem);
            memset(&m->bufs[i], 0, sizeof(m->bufs[i]));
        }
    }
    pthread_mutex_unlock(&m->lock);
    pthread_mutex_destroy(&m->lock);
    m->lock_init = false;
}

XRING_VPU_API void xring_vpu_h264_mock_venc_get_ops(struct xring_vpu_h264_mock_venc *m,
                                                    struct xring_vpu_dev_ops *out_dev_ops,
                                                    xring_vpu_read_status_fn *out_status_fn,
                                                    void **out_status_ctx,
                                                    struct xring_vpu_dmabuf_ops *out_dmabuf_ops)
{
    if (out_dev_ops) {
        memset(out_dev_ops, 0, sizeof(*out_dev_ops));
        out_dev_ops->open_fn = mock_venc_open;
        out_dev_ops->close_fn = mock_venc_close;
        out_dev_ops->ioctl_fn = mock_venc_ioctl;
        out_dev_ops->read_regbuf_fn = mock_venc_read_regbuf;
        out_dev_ops->write_cmdbuf_fn = mock_venc_write_cmdbuf;
        out_dev_ops->user_ctx = m;
    }
    if (out_status_fn)
        *out_status_fn = mock_venc_read_status;
    if (out_status_ctx)
        *out_status_ctx = m;
    if (out_dmabuf_ops) {
        memset(out_dmabuf_ops, 0, sizeof(*out_dmabuf_ops));
        out_dmabuf_ops->open_ctx_fn = mock_venc_dma_open;
        out_dmabuf_ops->close_ctx_fn = mock_venc_dma_close;
        out_dmabuf_ops->alloc_and_map_fn = mock_venc_dma_alloc;
        out_dmabuf_ops->sync_fn = mock_venc_dma_sync;
        out_dmabuf_ops->unmap_and_free_fn = mock_venc_dma_free;
        out_dmabuf_ops->user_ctx = m;
    }
}

/* =========================================================================
 * Part 4: End-to-End Single-Frame H.264 IDR Encode & #282 Gate Probe
 * ========================================================================= */

struct enc_slot_build_ctx {
    const struct xring_vpu_h264_enc_reg_image *regs;
    uint16_t                                   main_off;
    uint32_t                                   vcmd_hw_ver;
    bool                                       has_end_cmd;
};

static int enc_build_for_slot(void *ctx,
                              uint16_t cmdbuf_id,
                              uint64_t status_dst_iova,
                              uint32_t *out_words,
                              size_t max_words,
                              size_t *out_word_count)
{
    const struct enc_slot_build_ctx *bc = (const struct enc_slot_build_ctx *)ctx;

    (void)cmdbuf_id;
    return xring_vpu_h264_enc_build_idr_vcmd(bc->regs, bc->main_off, status_dst_iova,
                                             bc->vcmd_hw_ver, bc->has_end_cmd,
                                             out_words, max_words, out_word_count);
}

struct noop_slot_build_ctx {
    uint32_t vcmd_hw_ver;
    bool     has_end_cmd;
};

static int noop_build_for_slot(void *ctx,
                               uint16_t cmdbuf_id,
                               uint64_t status_dst_iova,
                               uint32_t *out_words,
                               size_t max_words,
                               size_t *out_word_count)
{
    const struct noop_slot_build_ctx *nc = (const struct noop_slot_build_ctx *)ctx;
    struct xring_vpu_vcmd_builder b;
    bool leading_jmp = (!nc->has_end_cmd && nc->vcmd_hw_ver < XRING_VPU_VCMD_HW_VER_1_5_5);
    size_t prefix = leading_jmp ? 4u : 0u;
    int rc;

    (void)cmdbuf_id;
    (void)status_dst_iova;
    if (max_words < prefix + 14u)
        return -ENOSPC;
    if (leading_jmp) {
        out_words[0] = XRING_VCMD_OPCODE_JMP;
        out_words[1] = 0u;
        out_words[2] = 0u;
        out_words[3] = 0u;
    }
    rc = xring_vpu_vcmd_init(&b, out_words + prefix, max_words - prefix);
    if (rc != 0)
        return rc;
    rc = xring_vpu_vcmd_emit_rreg(&b, XRING_VCMD_REG_OFF_EXE_ID, 1u,
                                  VENC_RREG_PLACEHOLDER_IOVA, XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;
    rc = xring_vpu_vcmd_emit_nop(&b);
    if (rc != 0)
        return rc;
    rc = xring_vpu_vcmd_emit_rreg(&b, 0x0000u, XRING_VCMD_REG_NUM_READ,
                                  VENC_RREG_PLACEHOLDER_IOVA, XRING_VCMD_ADDR_MODE_INC);
    if (rc != 0)
        return rc;
    if (nc->has_end_cmd)
        rc = xring_vpu_vcmd_emit_end(&b);
    else
        rc = xring_vpu_vcmd_emit_jmp(&b, 0u, 0u, 0u, 0u, 0u);
    if (rc != 0)
        return rc;
    *out_word_count = prefix + b.len_words;
    return 0;
}

static int sync_buf_if_set(const struct xring_vpu_dmabuf_ops *ops,
                           void *handle,
                           struct xring_vpu_dmabuf *buf,
                           uint64_t flags)
{
    if (!ops->sync_fn)
        return 0;
    return ops->sync_fn(ops->user_ctx, handle, buf, flags);
}

static void copy_tight_nv12_to_planes(const uint8_t *nv12,
                                      const struct xring_vpu_h264_enc_buf_layout *l,
                                      uint8_t *dst_y,
                                      uint8_t *dst_uv)
{
    uint32_t y;
    const uint8_t *src_uv = nv12 + (size_t)l->width * (size_t)l->height;
    uint32_t uv_h = l->height / 2u;
    uint32_t coded_uv_h = l->coded_height / 2u;
    size_t eff_uv_stride = (l->input_ch_stride < l->width) ? (size_t)l->width
                                                           : (size_t)l->input_ch_stride;

    memset(dst_y, 0, l->in_y_bytes);
    for (y = 0u; y < l->height; y++) {
        const uint8_t *sr = nv12 + (size_t)y * (size_t)l->width;
        uint8_t *dr = dst_y + (size_t)y * (size_t)l->input_lu_stride;
        memcpy(dr, sr, l->width);
        if (l->input_lu_stride > l->width)
            memset(dr + l->width, sr[l->width - 1u], l->input_lu_stride - l->width);
    }
    /* Edge-replicate bottom Y row into macroblock-aligned padding (e.g. 1080 -> 1088). */
    for (y = l->height; y < l->coded_height; y++) {
        const uint8_t *prev = dst_y + (size_t)(l->height - 1u) * (size_t)l->input_lu_stride;
        uint8_t *dr = dst_y + (size_t)y * (size_t)l->input_lu_stride;
        memcpy(dr, prev, l->input_lu_stride);
    }

    memset(dst_uv, 0, l->in_uv_bytes);
    for (y = 0u; y < uv_h; y++) {
        const uint8_t *sr = src_uv + (size_t)y * (size_t)l->width;
        uint8_t *dr = dst_uv + (size_t)y * eff_uv_stride;
        memcpy(dr, sr, l->width);
        if (eff_uv_stride > l->width) {
            size_t x;
            uint8_t last_u = sr[l->width - 2u];
            uint8_t last_v = sr[l->width - 1u];
            for (x = l->width; x + 1u < eff_uv_stride; x += 2u) {
                dr[x + 0u] = last_u;
                dr[x + 1u] = last_v;
            }
        }
    }
    for (y = uv_h; y < coded_uv_h; y++) {
        const uint8_t *prev = dst_uv + (size_t)(uv_h - 1u) * eff_uv_stride;
        uint8_t *dr = dst_uv + (size_t)y * eff_uv_stride;
        memcpy(dr, prev, eff_uv_stride);
    }
}

XRING_VPU_API int xring_vpu_h264_encode_idr_frame(const uint8_t *nv12,
                                                  size_t nv12_len,
                                                  const struct xring_vpu_h264_enc_params *params,
                                                  const struct xring_vpu_h264_encode_opts *opts,
                                                  uint8_t **out_h264,
                                                  size_t *out_h264_len,
                                                  struct xring_vpu_h264_encode_result *out_res)
{
    struct xring_vpu_h264_encode_opts local_opts;
    struct xring_vpu_h264_encode_result *res = NULL;
    struct xring_vpu_h264_enc_reg_image *reg_img = NULL;
    struct xring_vpu_h264_mock_venc *owned_mock = NULL;
    struct xring_vpu_h264_mock_venc *audit_mock = NULL;
    struct xring_vpu_dev_ops dev_ops;
    struct xring_vpu_dmabuf_ops dma_ops;
    xring_vpu_read_status_fn status_fn = NULL;
    void *status_ctx = NULL;
    void *dma_handle = NULL;
    struct xring_vpu_venc_session sess;
    bool sess_init = false;
    struct xring_vpu_dmabuf dmabufs[XRING_VPU_H264_ENC_DMA_BUF_COUNT];
    bool dmabuf_alloc[XRING_VPU_H264_ENC_DMA_BUF_COUNT];
    size_t dmabuf_sizes[XRING_VPU_H264_ENC_DMA_BUF_COUNT];
    struct xring_vpu_h264_enc_hw_bufs hw_bufs;
    struct xring_vpu_venc_clk_info clk_info;
    struct enc_slot_build_ctx bctx;
    const char *dev_path;
    uint8_t *annexb = NULL;
    size_t annexb_len = 0u;
    size_t i;
    int rc;

    if (out_h264)
        *out_h264 = NULL;
    if (out_h264_len)
        *out_h264_len = 0u;
    if (out_res)
        memset(out_res, 0, sizeof(*out_res));
    if (!nv12 || !params || !out_h264 || !out_h264_len)
        return -EINVAL;

    memset(&local_opts, 0, sizeof(local_opts));
    if (opts)
        local_opts = *opts;

    res = (struct xring_vpu_h264_encode_result *)calloc(1u, sizeof(*res));
    reg_img = (struct xring_vpu_h264_enc_reg_image *)calloc(1u, sizeof(*reg_img));
    if (!res || !reg_img) {
        free(res);
        free(reg_img);
        return -ENOMEM;
    }

    memset(dmabufs, 0, sizeof(dmabufs));
    memset(dmabuf_alloc, 0, sizeof(dmabuf_alloc));
    for (i = 0u; i < XRING_VPU_H264_ENC_DMA_BUF_COUNT; i++)
        dmabufs[i].dmabuf_fd = -1;

    rc = xring_vpu_h264_enc_calc_buf_layout(params, &res->layout);
    if (rc != 0)
        goto cleanup;
    if (nv12_len != res->layout.tight_nv12_bytes) {
        rc = -EINVAL;
        goto cleanup;
    }

    rc = xring_vpu_h264_enc_emit_sps_pps_annexb(params->width, params->height, params->qp,
                                                res->sps_pps_buf, sizeof(res->sps_pps_buf),
                                                &res->sps_pps_len, &res->sps_bytes, &res->pps_bytes);
    if (rc != 0)
        goto cleanup;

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
        owned_mock = (struct xring_vpu_h264_mock_venc *)calloc(1u, sizeof(*owned_mock));
        if (!owned_mock) {
            rc = -ENOMEM;
            goto cleanup;
        }
        rc = xring_vpu_h264_mock_venc_init(owned_mock);
        if (rc != 0) {
            free(owned_mock);
            owned_mock = NULL;
            goto cleanup;
        }
        owned_mock->kernel_abi = local_opts.mock_kernel_abi;
        xring_vpu_h264_mock_venc_get_ops(owned_mock, &dev_ops, &status_fn, &status_ctx, &dma_ops);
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
        if (local_opts.mock_mode && dev_ops.ioctl_fn == mock_venc_ioctl)
            audit_mock = (struct xring_vpu_h264_mock_venc *)dev_ops.user_ctx;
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

    /* Allocate 10 distinct DMA-BUFs mapped with XRING_VPU_MEMMAP_FLAG_ENC (1). */
    dmabuf_sizes[0] = res->layout.in_y_bytes;
    dmabuf_sizes[1] = res->layout.in_uv_bytes;
    dmabuf_sizes[2] = res->layout.in_cr_guard_bytes;
    dmabuf_sizes[3] = res->layout.out_strm_bytes;
    dmabuf_sizes[4] = res->layout.size_tbl_bytes;
    dmabuf_sizes[5] = res->layout.rec_y_bytes;
    dmabuf_sizes[6] = res->layout.rec_c_bytes;
    dmabuf_sizes[7] = res->layout.rec_4n_bytes;
    dmabuf_sizes[8] = res->layout.colctbs_store_bytes;
    dmabuf_sizes[9] = res->layout.colctbs_load_bytes;

    for (i = 0u; i < XRING_VPU_H264_ENC_DMA_BUF_COUNT; i++) {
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

    /* Populate input Y/UV planes and zero-initialize all output & aux buffers. */
    rc = sync_buf_if_set(&dma_ops, dma_handle, &dmabufs[0],
                         XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_WRITE);
    if (rc != 0)
        goto cleanup;
    rc = sync_buf_if_set(&dma_ops, dma_handle, &dmabufs[1],
                         XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_WRITE);
    if (rc != 0) {
        (void)sync_buf_if_set(&dma_ops, dma_handle, &dmabufs[0],
                              XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
        goto cleanup;
    }
    memset(dmabufs[0].cpu_va, 0, dmabuf_sizes[0]);
    memset(dmabufs[1].cpu_va, 0, dmabuf_sizes[1]);
    copy_tight_nv12_to_planes(nv12, &res->layout,
                              (uint8_t *)dmabufs[0].cpu_va,
                              (uint8_t *)dmabufs[1].cpu_va);
    rc = sync_buf_if_set(&dma_ops, dma_handle, &dmabufs[1],
                         XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
    {
        int rc0 = sync_buf_if_set(&dma_ops, dma_handle, &dmabufs[0],
                                  XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
        if (rc == 0)
            rc = rc0;
    }
    if (rc != 0)
        goto cleanup;

    for (i = 2u; i < XRING_VPU_H264_ENC_DMA_BUF_COUNT; i++) {
        rc = sync_buf_if_set(&dma_ops, dma_handle, &dmabufs[i],
                             XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_WRITE);
        if (rc != 0)
            goto cleanup;
        memset(dmabufs[i].cpu_va, 0, dmabuf_sizes[i]);
        rc = sync_buf_if_set(&dma_ops, dma_handle, &dmabufs[i],
                             XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE);
        if (rc != 0)
            goto cleanup;
    }

    memset(&hw_bufs, 0, sizeof(hw_bufs));
    hw_bufs.in_y_iova = dmabufs[0].iova;          hw_bufs.in_y_bytes = dmabuf_sizes[0];
    hw_bufs.in_uv_iova = dmabufs[1].iova;         hw_bufs.in_uv_bytes = dmabuf_sizes[1];
    hw_bufs.in_cr_iova = dmabufs[2].iova;         hw_bufs.in_cr_bytes = dmabuf_sizes[2];
    hw_bufs.out_strm_iova = dmabufs[3].iova;      hw_bufs.out_strm_bytes = dmabuf_sizes[3];
    hw_bufs.out_strm_limit = (uint32_t)dmabuf_sizes[3];
    hw_bufs.size_tbl_iova = dmabufs[4].iova;      hw_bufs.size_tbl_bytes = dmabuf_sizes[4];
    hw_bufs.rec_y_iova = dmabufs[5].iova;         hw_bufs.rec_y_bytes = dmabuf_sizes[5];
    hw_bufs.rec_c_iova = dmabufs[6].iova;         hw_bufs.rec_c_bytes = dmabuf_sizes[6];
    hw_bufs.rec_4n_iova = dmabufs[7].iova;        hw_bufs.rec_4n_bytes = dmabuf_sizes[7];
    hw_bufs.colctbs_store_iova = dmabufs[8].iova; hw_bufs.colctbs_store_bytes = dmabuf_sizes[8];
    hw_bufs.colctbs_load_iova = dmabufs[9].iova;  hw_bufs.colctbs_load_bytes = dmabuf_sizes[9];

    res->in_y_iova = hw_bufs.in_y_iova;
    res->in_uv_iova = hw_bufs.in_uv_iova;
    res->in_cr_iova = hw_bufs.in_cr_iova;
    res->out_strm_iova = hw_bufs.out_strm_iova;
    res->size_tbl_iova = hw_bufs.size_tbl_iova;
    res->rec_y_iova = hw_bufs.rec_y_iova;
    res->rec_c_iova = hw_bufs.rec_c_iova;
    res->rec_4n_iova = hw_bufs.rec_4n_iova;
    res->colctbs_store_iova = hw_bufs.colctbs_store_iova;
    res->colctbs_load_iova = hw_bufs.colctbs_load_iova;

    rc = xring_vpu_h264_enc_build_idr_swregs(params, &hw_bufs, reg_img);
    if (rc != 0)
        goto cleanup;
    memcpy(res->swreg_snapshot, reg_img->swreg, sizeof(res->swreg_snapshot));
    res->swreg5_trigger = reg_img->swreg5_trigger;

    memset(&clk_info, 0, sizeof(clk_info));
    clk_info.format = VENC_HW_FORMAT_H264_CLK;
    clk_info.width = params->width;
    clk_info.height = params->height;
    clk_info.fps = (local_opts.fps_hint > 0u) ? local_opts.fps_hint : 30u;
    clk_info.boost = local_opts.boost_hint ? 1u : 0u;

    bctx.regs = reg_img;
    bctx.main_off = sess.cfg_param.submodule_main_addr;
    bctx.vcmd_hw_ver = sess.cfg_param.vcmd_hw_version_id;
    bctx.has_end_cmd = res->has_end_cmd;

    rc = xring_vpu_venc_session_submit_slot_and_wait(
        &sess, enc_build_for_slot, &bctx,
        status_fn, status_ctx,
        sess.cfg_param.status_main_addr,
        res->status_words, XRING_VPU_H264_ENC_STATUS_WORDS,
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
        rc = sync_buf_if_set(&dma_ops, dma_handle, &dmabufs[4],
                             XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_READ);
        if (rc != 0)
            goto cleanup;
        res->size_tbl0 = read_le32_enc((const uint8_t *)dmabufs[4].cpu_va);
        rc = sync_buf_if_set(&dma_ops, dma_handle, &dmabufs[4],
                             XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_READ);
        if (rc != 0)
            goto cleanup;
        if (res->size_tbl0 != res->status_swreg9_strm_size) {
            rc = -EBADMSG;
            goto cleanup;
        }
    }

    rc = sync_buf_if_set(&dma_ops, dma_handle, &dmabufs[3],
                         XRING_VPU_DMA_BUF_SYNC_START | XRING_VPU_DMA_BUF_SYNC_READ);
    if (rc != 0)
        goto cleanup;
    rc = xring_vpu_h264_enc_assemble_annexb(res->sps_pps_buf, res->sps_pps_len,
                                            (const uint8_t *)dmabufs[3].cpu_va,
                                            (size_t)res->status_swreg9_strm_size,
                                            (size_t)hw_bufs.out_strm_limit,
                                            &annexb, &annexb_len, &res->start_code_inserted);
    {
        int rcs = sync_buf_if_set(&dma_ops, dma_handle, &dmabufs[3],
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

    for (i = XRING_VPU_H264_ENC_DMA_BUF_COUNT; i > 0u; i--) {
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
        xring_vpu_h264_mock_venc_destroy(owned_mock);
        free(owned_mock);
    }
    free(reg_img);

    /* Optional VC9000E -> VC9000D loopback verification using an independent memmap fd! */
    if (rc == 0 && local_opts.verify_loopback) {
        struct xring_vpu_h264_decode_opts dopts;
        struct xring_vpu_h264_decode_result *dres =
            (struct xring_vpu_h264_decode_result *)calloc(1u, sizeof(*dres));
        uint8_t *dec_nv12 = NULL;
        size_t dec_nv12_len = 0u;
        int lrc;

        res->loopback_requested = true;
        if (!dres) {
            lrc = -ENOMEM;
        } else {
            memset(&dopts, 0, sizeof(dopts));
            dopts.mock_mode = local_opts.mock_mode;
            dopts.vdec_dev_path = local_opts.vdec_dev_path;
            dopts.memmap_dev_path = local_opts.memmap_dev_path;
            dopts.dma_heap_path = local_opts.dma_heap_path;
            if (!local_opts.mock_mode) {
                dopts.dev_ops = local_opts.vdec_dev_ops;
                dopts.dmabuf_ops = local_opts.dmabuf_ops;
            }
            lrc = xring_vpu_h264_decode_idr_frame(annexb, annexb_len, &dopts,
                                                  &dec_nv12, &dec_nv12_len, dres);
            if (lrc == 0) {
                res->loopback_out_width = dres->out_width;
                res->loopback_out_height = dres->out_height;
                res->loopback_nv12_bytes = dec_nv12_len;
                res->loopback_vdec_swreg1 = dres->status_words[1];
                res->loopback_mock_verified_regs = dres->mock_verified_regs;
                if (dres->out_width != params->width ||
                    dres->out_height != params->height ||
                    dec_nv12_len != res->layout.tight_nv12_bytes) {
                    lrc = -EBADMSG;
                }
            }
            free(dec_nv12);
            free(dres);
        }
        res->loopback_rc = lrc;
        res->loopback_passed = (lrc == 0);
        if (lrc != 0)
            rc = lrc;
    }

    if (rc == 0) {
        *out_h264 = annexb;
        *out_h264_len = annexb_len;
    } else {
        free(annexb);
    }
    if (out_res)
        *out_res = *res;
    free(res);
    return rc;
}

XRING_VPU_API int xring_vpu_venc_probe_gate(const struct xring_vpu_venc_gate_probe_opts *opts,
                                            struct xring_vpu_venc_gate_probe_result *out_res)
{
    struct xring_vpu_venc_gate_probe_opts local_opts;
    struct xring_vpu_venc_gate_probe_result rep;
    struct xring_vpu_h264_mock_venc *owned_mock = NULL;
    struct xring_vpu_h264_mock_venc *active_mock = NULL;
    struct xring_vpu_dev_ops dev_ops;
    struct xring_vpu_dmabuf_ops dma_ops;
    xring_vpu_read_status_fn status_fn = NULL;
    void *status_ctx = NULL;
    struct xring_vpu_venc_session sess;
    bool sess_init = false;
    const char *dev_path;
    uint32_t slot_limit;
    int rc;

    if (!out_res)
        return -EINVAL;
    memset(&rep, 0, sizeof(rep));
    memset(&local_opts, 0, sizeof(local_opts));
    if (opts)
        local_opts = *opts;

    rep.bus_error_hw_inject_safe = false;
    rep.fault_test_requested = local_opts.inject_bus_error;
    snprintf(rep.safety_reason, sizeof(rep.safety_reason),
             "HW bus_error(0x008) injection Fail-Closed: xring_venc.ko exposes no "
             "driver version/gate capability ioctl to distinguish #282 from stock/#217 "
             "(level IRQ 312 storm risk), and swreg[1] is RW1C (requires unmapped SMMU IOVA).");

    if (local_opts.inject_bus_error && !local_opts.i_understand_fault_test) {
        *out_res = rep;
        return -EINVAL;
    }

    /* Strictly refuse real-hardware bus_error fault injection before touching device. */
    if (local_opts.inject_bus_error && !local_opts.mock_mode) {
        *out_res = rep;
        return -ENOTSUP;
    }

    if (local_opts.mock_mode) {
        if ((!local_opts.dev_ops && (local_opts.dmabuf_ops || local_opts.read_status_fn)) ||
            (local_opts.inject_bus_error && local_opts.dev_ops &&
             (!local_opts.dmabuf_ops || !local_opts.read_status_fn))) {
            *out_res = rep;
            return -EINVAL;
        }
    }

    if (local_opts.mock_mode && !local_opts.dev_ops) {
        owned_mock = (struct xring_vpu_h264_mock_venc *)calloc(1u, sizeof(*owned_mock));
        if (!owned_mock) {
            *out_res = rep;
            return -ENOMEM;
        }
        rc = xring_vpu_h264_mock_venc_init(owned_mock);
        if (rc != 0) {
            free(owned_mock);
            *out_res = rep;
            return rc;
        }
        owned_mock->kernel_abi = local_opts.mock_kernel_abi;
        xring_vpu_h264_mock_venc_get_ops(owned_mock, &dev_ops, &status_fn, &status_ctx, &dma_ops);
        active_mock = owned_mock;
        rep.mock_used = true;
    } else {
        if (local_opts.dev_ops)
            dev_ops = *local_opts.dev_ops;
        else
            xring_vpu_posix_dev_ops(&dev_ops);
        if (local_opts.dmabuf_ops)
            dma_ops = *local_opts.dmabuf_ops;
        else if (!local_opts.mock_mode)
            xring_vpu_posix_dmabuf_ops(&dma_ops);
        else
            memset(&dma_ops, 0, sizeof(dma_ops));
        status_fn = local_opts.read_status_fn;
        status_ctx = local_opts.status_ctx;
        rep.mock_used = local_opts.mock_mode;
        if (local_opts.mock_mode && dev_ops.ioctl_fn == mock_venc_ioctl)
            active_mock = (struct xring_vpu_h264_mock_venc *)dev_ops.user_ctx;
    }

    dev_path = (local_opts.venc_dev_path && local_opts.venc_dev_path[0] != '\0')
                   ? local_opts.venc_dev_path
                   : "/dev/xring_venc";

    rc = xring_vpu_venc_session_init(&sess, &dev_ops, local_opts.abi_mode);
    if (rc != 0)
        goto cleanup;
    sess_init = true;

    rc = xring_vpu_venc_session_open(&sess, dev_path, &rep.health);
    if (rc != 0)
        goto cleanup;

    rep.selected_abi = sess.abi_mode;
    rep.cmd_hw_addr = sess.mem_param.cmd_hw_addr;
    rep.status_hw_addr = sess.mem_param.status_hw_addr;
    rep.reg_hw_addr = sess.mem_param.reg_hw_addr;
    rep.status_main_addr = sess.cfg_param.status_main_addr;
    rep.cmd_unit_size = sess.mem_param.cmd_unit_size;
    rep.status_unit_size = sess.mem_param.status_unit_size;

    slot_limit = (sess.mem_param.cmd_total_size > 0u)
                     ? (sess.mem_param.cmd_total_size / sess.mem_param.cmd_unit_size)
                     : XRING_VPU_VDEC_SLOT_COUNT;
    if (slot_limit == 0u)
        slot_limit = XRING_VPU_VDEC_SLOT_COUNT;

    rc = probe_single_abi_on_temp_fd(&dev_ops, dev_path, false,
                                     sess.mem_param.cmd_unit_size, slot_limit,
                                     &rep.supports_48b_abi);
    if (rc < 0)
        goto cleanup;
    rc = probe_single_abi_on_temp_fd(&dev_ops, dev_path, true,
                                     sess.mem_param.cmd_unit_size, slot_limit,
                                     &rep.supports_64b_abi);
    if (rc < 0)
        goto cleanup;

    {
        struct noop_slot_build_ctx nctx;
        nctx.vcmd_hw_ver = sess.cfg_param.vcmd_hw_version_id;
        nctx.has_end_cmd = (sess.abi_mode != XRING_VPU_VENC_ABI_OS4_64B_JMP);
        rc = xring_vpu_venc_session_submit_slot_and_wait(
            &sess, noop_build_for_slot, &nctx,
            status_fn, status_ctx, 0u, NULL, 0u,
            XRING_VCMD_PRIO_NORMAL, 0u, NULL, NULL, NULL, NULL);
        if (rc != 0)
            goto cleanup;
        rep.noop_passed = true;
    }

    xring_vpu_venc_session_destroy(&sess);
    sess_init = false;

    /* Safe Mock-only #282 bus_error (0x008) IRQ storm gate verification. */
    if (local_opts.inject_bus_error && local_opts.mock_mode) {
        struct xring_vpu_h264_enc_params ep;
        struct xring_vpu_h264_encode_opts eopts;
        uint8_t *nv12 = NULL;
        size_t nv12_len = 0u;
        uint8_t *h264 = NULL;
        size_t h264_len = 0u;
        uint32_t irq_before;
        uint32_t rel_before;
        int frc;

        if (!active_mock) {
            rc = -ENOTSUP;
            goto cleanup;
        }
        nv12 = (uint8_t *)malloc(6144u);
        if (!nv12) {
            rc = -ENOMEM;
            goto cleanup;
        }
        rc = xring_vpu_h264_enc_synth_nv12_pattern(64u, 64u, 1u, nv12, 6144u, &nv12_len);
        if (rc != 0) {
            free(nv12);
            goto cleanup;
        }

        pthread_mutex_lock(&active_mock->lock);
        rep.gate_before = active_mock->ext_int_gate;
        irq_before = active_mock->irq_count;
        rel_before = active_mock->release_count;
        active_mock->inject_bus_error_abn = true;
        pthread_mutex_unlock(&active_mock->lock);

        xring_vpu_h264_enc_params_default(&ep, 64u, 64u, 26u);
        ep.route_bus_err_abn = true; /* swreg[1][21] = 1 -> IRQ 312 path */
        memset(&eopts, 0, sizeof(eopts));
        eopts.venc_dev_path = dev_path;
        eopts.abi_mode = rep.selected_abi;
        eopts.mock_mode = true;
        eopts.dev_ops = &dev_ops;
        eopts.read_status_fn = status_fn;
        eopts.status_ctx = status_ctx;
        eopts.dmabuf_ops = &dma_ops;

        rep.fault_test_executed = true;
        frc = xring_vpu_h264_encode_idr_frame(nv12, nv12_len, &ep, &eopts,
                                              &h264, &h264_len, NULL);
        free(h264);
        h264 = NULL;
        h264_len = 0u;
        rep.fault_wait_rc = frc;

        pthread_mutex_lock(&active_mock->lock);
        rep.fault_irq_delta = active_mock->irq_count - irq_before;
        rep.fault_premature_releases = active_mock->release_count - rel_before;
        rep.gate_after_fault = active_mock->ext_int_gate;
        active_mock->inject_bus_error_abn = false;
        pthread_mutex_unlock(&active_mock->lock);

        /* Re-open fresh session & execute healthy encode to confirm vcmd_start() gate restore. */
        ep.route_bus_err_abn = false;
        rc = xring_vpu_h264_encode_idr_frame(nv12, nv12_len, &ep, &eopts,
                                             &h264, &h264_len, NULL);
        free(h264);
        free(nv12);

        pthread_mutex_lock(&active_mock->lock);
        rep.gate_after_recovery = active_mock->ext_int_gate;
        pthread_mutex_unlock(&active_mock->lock);

        rep.fault_test_recovered =
            (frc == -EIO &&
             rep.fault_irq_delta == 1u &&
             rep.fault_premature_releases == 0u &&
             rep.gate_after_fault == (XRING_VPU_VENC_INTR_GATE_VAL | XRING_VPU_VENC_ABN_IRQ_VCE) &&
             rc == 0 &&
             rep.gate_after_recovery == XRING_VPU_VENC_INTR_GATE_VAL);
        if (!rep.fault_test_recovered)
            rc = -EIO;
    }

cleanup:
    if (sess_init)
        xring_vpu_venc_session_destroy(&sess);
    if (owned_mock) {
        xring_vpu_h264_mock_venc_destroy(owned_mock);
        free(owned_mock);
    }
    *out_res = rep;
    return rc;
}
