/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_npu_nbg.c - Independent VPMN v0x00010020 NBG parser, strict validator,
 * IEEE 802.3 CRC-32, FIPS 180-4 SHA-256, and deterministic synthesizer.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "xring_npu_nbg.h"
#include "xring_npu_uapi.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Standard FIPS 180-4 SHA-256 round constants (fractional cube roots of first 64 primes). */
static const uint32_t kSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static const uint32_t kVipSramPerCore[XRING_NPU_CORE_COUNT] = {
    XRING_NPU_VIP_SRAM_CORE0_BYTES,
    XRING_NPU_VIP_SRAM_CORE1_BYTES,
    XRING_NPU_VIP_SRAM_CORE2_BYTES,
    XRING_NPU_VIP_SRAM_CORE3_BYTES,
    XRING_NPU_VIP_SRAM_CORE4_BYTES,
    XRING_NPU_VIP_SRAM_CORE5_BYTES
};

static inline uint32_t read_le32(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void write_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           ((uint32_t)p[3]);
}

static inline void write_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static inline uint32_t rotr32(uint32_t x, unsigned int n)
{
    return (x >> n) | (x << (32u - n));
}

static uint32_t crc32_update(uint32_t crc, const uint8_t *data, size_t len)
{
    size_t i;
    unsigned int b;

    for (i = 0u; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (b = 0u; b < 8u; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return crc;
}

XRING_NPU_API uint32_t xring_npu_crc32(const uint8_t *data, size_t len)
{
    if (!data || len == 0u)
        return 0u;
    return ~crc32_update(0xFFFFFFFFu, data, len);
}

static uint32_t compute_xcrc32_over_nbg(const uint8_t *buf, size_t len)
{
    static const uint8_t zeros[4] = { 0u, 0u, 0u, 0u };
    uint32_t c = 0xFFFFFFFFu;

    c = crc32_update(c, buf, XRING_NPU_NBG_XCRC_VALUE_OFF);
    c = crc32_update(c, zeros, sizeof(zeros));
    c = crc32_update(c, buf + XRING_NPU_NBG_XCRC_VALUE_OFF + 4u,
                     len - (XRING_NPU_NBG_XCRC_VALUE_OFF + 4u));
    return ~c;
}

static void sha256_transform(uint32_t state[8], const uint8_t block[64])
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    unsigned int i;

    for (i = 0u; i < 16u; i++)
        w[i] = read_be32(block + (size_t)i * 4u);
    for (i = 16u; i < 64u; i++) {
        uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];

    for (i = 0u; i < 64u; i++) {
        uint32_t s1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + kSha256K[i] + w[i];
        uint32_t s0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = s0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

XRING_NPU_API void xring_npu_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    uint32_t state[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    uint8_t tail[64];
    size_t off = 0u;
    size_t rem;
    uint64_t bit_len;
    unsigned int i;

    if (!out)
        return;
    if (!data)
        len = 0u;

    while (len - off >= 64u) {
        sha256_transform(state, data + off);
        off += 64u;
    }

    rem = len - off;
    memset(tail, 0, sizeof(tail));
    if (rem > 0u)
        memcpy(tail, data + off, rem);
    tail[rem] = 0x80u;
    if (rem >= 56u) {
        sha256_transform(state, tail);
        memset(tail, 0, sizeof(tail));
    }

    bit_len = (uint64_t)len * 8u;
    write_be32(tail + 56u, (uint32_t)(bit_len >> 32));
    write_be32(tail + 60u, (uint32_t)(bit_len & 0xFFFFFFFFu));
    sha256_transform(state, tail);

    for (i = 0u; i < 8u; i++)
        write_be32(out + (size_t)i * 4u, state[i]);
}

static int ct_memcmp(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t diff = 0u;
    size_t i;

    for (i = 0u; i < n; i++)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return (diff == 0u) ? 0 : 1;
}

XRING_NPU_API int xring_npu_hex_encode(const uint8_t *src, size_t src_len,
                                       char *out, size_t out_cap)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    if (!out || (!src && src_len > 0u))
        return -EINVAL;
    if (src_len > (SIZE_MAX - 1u) / 2u || out_cap < src_len * 2u + 1u)
        return -ENOSPC;
    for (i = 0u; i < src_len; i++) {
        out[i * 2u]      = hex[(src[i] >> 4) & 0xFu];
        out[i * 2u + 1u] = hex[src[i] & 0xFu];
    }
    out[src_len * 2u] = '\0';
    return 0;
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

XRING_NPU_API int xring_npu_hex_decode(const char *hex, uint8_t *out, size_t out_len)
{
    size_t i;

    if (!hex || (!out && out_len > 0u))
        return -EINVAL;
    if (out_len > SIZE_MAX / 2u)
        return -EINVAL;
    if (strlen(hex) != out_len * 2u)
        return -EINVAL;
    for (i = 0u; i < out_len; i++) {
        int hi = hex_nibble(hex[i * 2u]);
        int lo = hex_nibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0)
            return -EINVAL;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

XRING_NPU_API uint32_t xring_npu_format_bits(enum xring_npu_tensor_format fmt)
{
    switch (fmt) {
    case XRING_NPU_FMT_INT4:
    case XRING_NPU_FMT_UINT4:
        return 4u;
    case XRING_NPU_FMT_UINT8:
    case XRING_NPU_FMT_INT8:
    case XRING_NPU_FMT_CHAR:
    case XRING_NPU_FMT_BOOL8:
        return 8u;
    case XRING_NPU_FMT_FP16:
    case XRING_NPU_FMT_UINT16:
    case XRING_NPU_FMT_INT16:
    case XRING_NPU_FMT_BF16:
        return 16u;
    case XRING_NPU_FMT_FP32:
    case XRING_NPU_FMT_INT32:
    case XRING_NPU_FMT_UINT32:
        return 32u;
    case XRING_NPU_FMT_INT64:
    case XRING_NPU_FMT_UINT64:
    case XRING_NPU_FMT_FP64:
        return 64u;
    default:
        return 0u;
    }
}

XRING_NPU_API const char *xring_npu_format_name(enum xring_npu_tensor_format fmt)
{
    switch (fmt) {
    case XRING_NPU_FMT_FP32:   return "fp32";
    case XRING_NPU_FMT_FP16:   return "fp16";
    case XRING_NPU_FMT_UINT8:  return "uint8";
    case XRING_NPU_FMT_INT8:   return "int8";
    case XRING_NPU_FMT_UINT16: return "uint16";
    case XRING_NPU_FMT_INT16:  return "int16";
    case XRING_NPU_FMT_CHAR:   return "char";
    case XRING_NPU_FMT_BF16:   return "bf16";
    case XRING_NPU_FMT_INT32:  return "int32";
    case XRING_NPU_FMT_UINT32: return "uint32";
    case XRING_NPU_FMT_INT64:  return "int64";
    case XRING_NPU_FMT_UINT64: return "uint64";
    case XRING_NPU_FMT_FP64:   return "fp64";
    case XRING_NPU_FMT_INT4:   return "int4";
    case XRING_NPU_FMT_UINT4:  return "uint4";
    case XRING_NPU_FMT_BOOL8:  return "bool8";
    default:                   return "unknown";
    }
}

XRING_NPU_API const char *xring_npu_quant_name(enum xring_npu_quant_format qfmt)
{
    switch (qfmt) {
    case XRING_NPU_QUANT_NONE:          return "none";
    case XRING_NPU_QUANT_DFP:           return "dfp";
    case XRING_NPU_QUANT_AFFINE_ASYM:   return "affine";
    case XRING_NPU_QUANT_AFFINE_SYM_PC: return "sym_pc";
    default:                            return "unknown";
    }
}

XRING_NPU_API int xring_npu_format_from_name(const char *name,
                                             enum xring_npu_tensor_format *out)
{
    uint32_t i;

    if (!name || !out)
        return -EINVAL;
    for (i = 0u; i < (uint32_t)XRING_NPU_FMT_MAX; i++) {
        if (strcmp(name, xring_npu_format_name((enum xring_npu_tensor_format)i)) == 0) {
            *out = (enum xring_npu_tensor_format)i;
            return 0;
        }
    }
    return -EINVAL;
}

XRING_NPU_API int xring_npu_quant_from_name(const char *name,
                                            enum xring_npu_quant_format *out)
{
    uint32_t i;

    if (!name || !out)
        return -EINVAL;
    for (i = 0u; i < (uint32_t)XRING_NPU_QUANT_MAX; i++) {
        if (strcmp(name, xring_npu_quant_name((enum xring_npu_quant_format)i)) == 0) {
            *out = (enum xring_npu_quant_format)i;
            return 0;
        }
    }
    return -EINVAL;
}

XRING_NPU_API uint32_t xring_npu_vip_sram_quota_for_cores(uint32_t core_count)
{
    uint32_t sum = 0u;
    uint32_t i;

    if (core_count == 0u || core_count > XRING_NPU_CORE_COUNT)
        return 0u;
    for (i = 0u; i < core_count; i++)
        sum += kVipSramPerCore[i];
    return sum;
}

XRING_NPU_API int xring_npu_calc_tensor_bytes(enum xring_npu_tensor_format fmt,
                                              const uint32_t *dims, uint32_t dim_count,
                                              uint64_t *out_elems, uint64_t *out_bytes)
{
    uint32_t bits;
    uint64_t elems = 1u;
    uint64_t bytes = 0u;
    uint32_t i;

    if (!dims || dim_count == 0u || dim_count > XRING_NPU_NBG_MAX_DIMS)
        return -EINVAL;
    bits = xring_npu_format_bits(fmt);
    if (bits == 0u)
        return -EINVAL;

    for (i = 0u; i < dim_count; i++) {
        uint64_t d = (uint64_t)dims[i];
        if (d == 0u)
            return -EINVAL;
        if (elems > UINT64_MAX / d)
            return -EOVERFLOW;
        elems *= d;
    }

    if (bits == 4u) {
        if (elems == UINT64_MAX)
            return -EOVERFLOW;
        bytes = (elems + 1u) / 2u;
    } else {
        uint64_t bpe = (uint64_t)(bits / 8u);
        if (elems > UINT64_MAX / bpe)
            return -EOVERFLOW;
        bytes = elems * bpe;
    }

    if (out_elems)
        *out_elems = elems;
    if (out_bytes)
        *out_bytes = bytes;
    return 0;
}

XRING_NPU_API bool xring_npu_f32_bits_is_pos_finite(uint32_t bits)
{
    uint32_t sign = (bits >> 31) & 1u;
    uint32_t exp  = (bits >> 23) & 0xFFu;
    uint32_t mag  = bits & 0x7FFFFFFFu;

    if (sign != 0u)
        return false;
    if (exp == 0xFFu) /* Inf or NaN */
        return false;
    if (mag == 0u)    /* +0.0f */
        return false;
    return true;
}

static bool f32_bits_is_nan_or_inf(uint32_t bits)
{
    return ((bits >> 23) & 0xFFu) == 0xFFu;
}

static bool validate_padded_ascii_name(const uint8_t *field, size_t field_len,
                                       char *out, bool require_non_empty)
{
    size_t i;
    bool seen_nul = false;
    size_t str_len = 0u;

    for (i = 0u; i < field_len; i++) {
        uint8_t ch = field[i];
        if (!seen_nul) {
            if (ch == 0u) {
                seen_nul = true;
                str_len = i;
            } else if (ch < 0x20u || ch > 0x7Eu) {
                return false;
            }
        } else if (ch != 0u) {
            /* Reject non-zero trailing garbage after NUL terminator. */
            return false;
        }
    }
    if (!seen_nul)
        return false;
    if (require_non_empty && str_len == 0u)
        return false;
    if (out) {
        memset(out, 0, field_len);
        memcpy(out, field, str_len);
    }
    return true;
}

static bool is_pow2_u32(uint32_t v)
{
    return (v != 0u) && ((v & (v - 1u)) == 0u);
}

static int parse_io_entry(const uint8_t *raw, struct xring_npu_tensor_info *out)
{
    uint32_t dim_count;
    uint32_t dims[XRING_NPU_NBG_MAX_DIMS];
    uint32_t fmt;
    uint32_t dtype;
    uint32_t qfmt;
    int32_t zp;
    int32_t affine_zp = 0;
    uint32_t scale_bits;
    uint32_t rsv;
    uint64_t elems = 0u;
    uint64_t bytes = 0u;
    float scale_f = 0.0f;
    uint32_t i;
    int rc;

    memset(out, 0, sizeof(*out));
    dim_count = read_le32(raw + 0x00u);
    if (dim_count == 0u || dim_count > XRING_NPU_NBG_MAX_DIMS)
        return -EBADMSG;

    for (i = 0u; i < XRING_NPU_NBG_MAX_DIMS; i++)
        dims[i] = read_le32(raw + 0x04u + (size_t)i * 4u);

    for (i = dim_count; i < XRING_NPU_NBG_MAX_DIMS; i++) {
        if (dims[i] != 0u && dims[i] != 1u)
            return -EBADMSG;
    }

    fmt = read_le32(raw + 0x1Cu);
    dtype = read_le32(raw + 0x20u);
    qfmt = read_le32(raw + 0x24u);
    {
        uint32_t zp_u = read_le32(raw + 0x28u);
        memcpy(&zp, &zp_u, sizeof(zp));
    }
    scale_bits = read_le32(raw + 0x2Cu);
    rsv = read_le32(raw + 0x30u);
    memcpy(&affine_zp, &rsv, sizeof(affine_zp));

    if (fmt >= (uint32_t)XRING_NPU_FMT_MAX)
        return -EBADMSG;
    if (qfmt >= (uint32_t)XRING_NPU_QUANT_MAX)
        return -EBADMSG;
    /* Empirically verified on OS4 v20/v21 models: +0x30 holds tf_zero_point for AFFINE_ASYM. */
    if (qfmt != (uint32_t)XRING_NPU_QUANT_AFFINE_ASYM && rsv != 0u)
        return -EBADMSG;
    if (qfmt == (uint32_t)XRING_NPU_QUANT_NONE && zp != 0)
        return -EBADMSG;

    if (qfmt == (uint32_t)XRING_NPU_QUANT_AFFINE_ASYM) {
        if (!xring_npu_f32_bits_is_pos_finite(scale_bits))
            return -EBADMSG;
    } else if (qfmt == (uint32_t)XRING_NPU_QUANT_AFFINE_SYM_PC) {
        if (scale_bits != 0u && !xring_npu_f32_bits_is_pos_finite(scale_bits))
            return -EBADMSG;
    } else if (f32_bits_is_nan_or_inf(scale_bits)) {
        return -EBADMSG;
    } else if (scale_bits != 0u && !xring_npu_f32_bits_is_pos_finite(scale_bits)) {
        return -EBADMSG;
    }

    rc = xring_npu_calc_tensor_bytes((enum xring_npu_tensor_format)fmt,
                                     dims, dim_count, &elems, &bytes);
    if (rc != 0)
        return (rc == -EOVERFLOW) ? -EOVERFLOW : -EBADMSG;
    if (bytes == 0u || bytes > XRING_NPU_NBG_MAX_TENSOR_BYTES)
        return -ENOMEM;

    if (!validate_padded_ascii_name(raw + 0x34u, XRING_NPU_NBG_NAME_LEN,
                                    out->name, true))
        return -EBADMSG;

    memcpy(&scale_f, &scale_bits, sizeof(scale_f));
    out->dim_count = dim_count;
    memcpy(out->dims, dims, sizeof(dims));
    out->format = (enum xring_npu_tensor_format)fmt;
    out->data_type = dtype;
    out->quant_format = (enum xring_npu_quant_format)qfmt;
    out->zero_point_or_fl = zp;
    out->scale_f32_bits = scale_bits;
    out->scale_f32 = scale_f;
    out->affine_zero_point = (qfmt == (uint32_t)XRING_NPU_QUANT_AFFINE_ASYM) ? affine_zp : 0;
    out->element_count = elems;
    out->byte_size = bytes;
    return 0;
}

XRING_NPU_API const char *xring_npu_nbg_section_name(uint32_t sec_idx)
{
    static const char *const k_sec_names[XRING_NPU_NBG_SEC_COUNT_V33] = {
        "INPUTS",
        "OUTPUTS",
        "ORIG_LAYERS",
        "OPERATIONS",
        "COEFF_HEADER_TABLE",
        "COEFF_HEADER_DATA",
        "NN_OP_DATA",
        "TP_OP_DATA",
        "SH_OP_DATA",
        "PATCH_DATA_TABLE",
        "LAYER_PARAM",
        "SW_OP_DATA",
        "HW_INIT_OP",
        "ICD_TABLE",
        "ICD_DATA",
        "INPUT_META",
        "OUTPUT_META",
        "EXT_PARAM",
        "SH_INSTR_DATA",
        "PPU_INSTR_DATA",
        "DYNA_STATES_DATA",
        "NPU_PROFILE_DATA",
        "LCD_TABLE",
        "LCD_DATA",
        "SH_INSTR_TABLE",
        "PPU_INSTR_TABLE",
        "STATES_TABLE",
        "PP_OP_DATA",
        "PP_INSTR_TABLE",
        "PP_INSTR_DATA",
        "LOAD_STATES_AUX",
        "RESERVED_31",
        "RESERVED_32",
        "RESERVED_33",
        "V33_EXT_34",
        "V33_EXT_35",
    };
    if (sec_idx >= XRING_NPU_NBG_SEC_COUNT_V33)
        return "UNKNOWN";
    return k_sec_names[sec_idx];
}

XRING_NPU_API int xring_npu_nbg_parse(const uint8_t *buf, size_t len,
                                      const struct xring_npu_nbg_parse_opts *opts,
                                      struct xring_npu_nbg_info *out_info)
{
    struct xring_npu_nbg_info parsed;
    uint32_t flags = opts ? opts->flags : 0u;
    uint32_t magic;
    uint32_t axi_base;
    uint32_t vip_base;
    uint32_t vip_rsv;
    uint32_t xcrc_magic;
    uint32_t xcrc_val;
    uint32_t core_quota;
    uint32_t eff_sram_limit;
    uint64_t max_pool;
    uint64_t covered = 0u;
    uint32_t non_empty = 0u;
    uint32_t off;
    uint32_t i, j;
    int rc;

    if (out_info)
        memset(out_info, 0, sizeof(*out_info));
    if (!buf || !out_info)
        return -EINVAL;
    if ((flags & ~XRING_NPU_NBG_F_ALL_MASK) != 0u)
        return -EINVAL;
    if (len < XRING_NPU_NBG_HEADER_BYTES)
        return -EBADMSG;
    if (len > XRING_NPU_NBG_MAX_FILE_BYTES)
        return -EFBIG;

    if (opts && opts->max_vip_sram_bytes > XRING_NPU_VIP_SRAM_TOTAL_BYTES)
        return -EINVAL;

    memset(&parsed, 0, sizeof(parsed));
    parsed.file_size = (uint64_t)len;

    magic = read_le32(buf + 0x000u);
    if (magic != XRING_NPU_NBG_MAGIC_LE)
        return -EBADMSG;

    parsed.version = read_le32(buf + 0x004u);
    if (parsed.version != XRING_NPU_NBG_VERSION_O1 &&
        parsed.version != XRING_NPU_NBG_VERSION_O1_33)
        return -EBADMSG;

    parsed.hw_target = read_le32(buf + 0x008u);
    if ((flags & XRING_NPU_NBG_F_ALLOW_ANY_TARGET) != 0u) {
        if (parsed.hw_target == 0u || parsed.hw_target == 0xFFFFFFFFu)
            return -EBADMSG;
    } else if (parsed.hw_target != XRING_NPU_NBG_HW_TARGET_O1) {
        return -EBADMSG;
    }

    if (!validate_padded_ascii_name(buf + 0x00Cu, XRING_NPU_NBG_NAME_LEN,
                                    parsed.network_name, true))
        return -EBADMSG;

    parsed.layer_count = read_le32(buf + 0x04Cu);
    parsed.operation_count = read_le32(buf + 0x050u);
    parsed.input_count = read_le32(buf + 0x054u);
    parsed.output_count = read_le32(buf + 0x058u);
    parsed.feature_db_flags = read_le32(buf + 0x05Cu);
    parsed.core_count = read_le32(buf + 0x060u);
    parsed.nn_version_packed = read_le32(buf + 0x064u);
    parsed.nn_core_count = read_le32(buf + 0x068u);
    parsed.vendor_feature_tag = read_le32(buf + 0x06Cu);

    if (parsed.input_count == 0u || parsed.input_count > XRING_NPU_NBG_MAX_TENSORS)
        return -EBADMSG;
    if (parsed.output_count == 0u || parsed.output_count > XRING_NPU_NBG_MAX_TENSORS)
        return -EBADMSG;
    if (parsed.layer_count > XRING_NPU_NBG_MAX_LAYERS)
        return -EBADMSG;
    if (parsed.operation_count == 0u || parsed.operation_count > XRING_NPU_NBG_MAX_OPS)
        return -EBADMSG;

    /*
     * Empirical VPMN header layout on XRING O1:
     *  +0x60 holds cluster/legacy core_count (1 on real AOT/OS4 .nb, 1..6 on synth .nb);
     *  +0x64 low byte (nn_version_packed & 0xFF) holds the real compiled NBG core_count
     *  (e.g. 6 for 6-core MP6 AOT models, 4 for sr_2x, 2 for mc/me/text).
     */
    if (xring_npu_vip_sram_quota_for_cores(parsed.core_count) == 0u)
        return -EBADMSG;
    {
        uint32_t packed_cores = parsed.nn_version_packed & 0xFFu;
        uint32_t eff_cores = parsed.core_count;
        if (packed_cores >= 1u && packed_cores <= XRING_NPU_CORE_COUNT) {
            parsed.nbg_core_count = packed_cores;
            if (packed_cores > eff_cores)
                eff_cores = packed_cores;
        } else {
            parsed.nbg_core_count = parsed.core_count;
        }
        core_quota = xring_npu_vip_sram_quota_for_cores(eff_cores);
        if (core_quota == 0u)
            return -EBADMSG;
        parsed.vip_sram_quota_bytes = core_quota;
    }

    /* Enforce strictly zero reserved region (+0x074..+0x15B) except optional XCRC tag. */
    for (off = XRING_NPU_NBG_RSV_START_OFF; off < XRING_NPU_NBG_MEM_POOL_OFF; off += 4u) {
        if (off == XRING_NPU_NBG_XCRC_MAGIC_OFF || off == XRING_NPU_NBG_XCRC_VALUE_OFF)
            continue;
        if (read_le32(buf + off) != 0u)
            return -EBADMSG;
    }

    xcrc_magic = read_le32(buf + XRING_NPU_NBG_XCRC_MAGIC_OFF);
    xcrc_val = read_le32(buf + XRING_NPU_NBG_XCRC_VALUE_OFF);
    if ((flags & XRING_NPU_NBG_F_FORBID_XCRC) != 0u &&
        (xcrc_magic != 0u || xcrc_val != 0u))
        return -EBADMSG;
    if (xcrc_magic == 0u) {
        if (xcrc_val != 0u)
            return -EBADMSG;
        parsed.has_xcrc = false;
    } else if (xcrc_magic == XRING_NPU_NBG_XCRC_MAGIC_LE) {
        uint32_t calc = compute_xcrc32_over_nbg(buf, len);
        if (calc != xcrc_val)
            return -EBADMSG;
        parsed.has_xcrc = true;
        parsed.xcrc_stored = xcrc_val;
    } else {
        return -EBADMSG;
    }

    parsed.file_crc32 = xring_npu_crc32(buf, len);
    xring_npu_sha256(buf, len, parsed.file_sha256);

    if ((flags & XRING_NPU_NBG_F_CHECK_CRC32) != 0u) {
        if (!opts || parsed.file_crc32 != opts->expected_crc32)
            return -EBADMSG;
    }
    if ((flags & XRING_NPU_NBG_F_CHECK_SHA256) != 0u) {
        if (!opts || ct_memcmp(parsed.file_sha256, opts->expected_sha256, 32u) != 0)
            return -EBADMSG;
    }
    if ((flags & XRING_NPU_NBG_F_REQUIRE_INTEGRITY) != 0u) {
        bool has_ext = ((flags & (XRING_NPU_NBG_F_CHECK_CRC32 | XRING_NPU_NBG_F_CHECK_SHA256)) != 0u);
        if (!parsed.has_xcrc && !has_ext)
            return -EBADMSG;
    }

    /* Validate memory pool and dedicated VIP-SRAM quota (10 MiB total, AXI-SRAM == 0). */
    parsed.pool_size = read_le32(buf + 0x15Cu);
    parsed.pool_align = read_le32(buf + 0x160u);
    axi_base = read_le32(buf + 0x164u);
    parsed.axi_sram_size = read_le32(buf + 0x168u);
    vip_base = read_le32(buf + 0x16Cu);
    vip_rsv = read_le32(buf + 0x170u);
    parsed.vip_sram_size = read_le32(buf + 0x174u);

    if (parsed.pool_align != 0u &&
        (!is_pow2_u32(parsed.pool_align) || parsed.pool_align > XRING_NPU_PAGE_SIZE))
        return -EBADMSG;

    max_pool = XRING_NPU_NBG_MAX_POOL_BYTES;
    if (opts && opts->max_pool_bytes > 0u && opts->max_pool_bytes < max_pool)
        max_pool = opts->max_pool_bytes;
    if ((uint64_t)parsed.pool_size > max_pool)
        return -ENOMEM;

    if (axi_base != 0u || parsed.axi_sram_size != XRING_NPU_AXI_SRAM_TOTAL_BYTES)
        return -EBADMSG;
    if (vip_base != 0u || vip_rsv != 0u)
        return -EBADMSG;

    eff_sram_limit = core_quota;
    if (opts && opts->max_vip_sram_bytes > 0u && opts->max_vip_sram_bytes < eff_sram_limit)
        eff_sram_limit = opts->max_vip_sram_bytes;
    if (parsed.vip_sram_size > eff_sram_limit)
        return -ENOMEM;

    /*
     * Determine exact section count and header boundary:
     *  - v0x00010020: 34 sections ([0x178..0x288)), hdr_bytes 0x288 or 0x398.
     *  - v0x00010021: 36 sections ([0x178..0x298)), hdr_bytes 0x3B8.
     * All bytes in extended header tail [sec_table_end..hdr_bytes) MUST be zero.
     */
    {
        uint32_t sec_count = (parsed.version == XRING_NPU_NBG_VERSION_O1_33)
                                 ? XRING_NPU_NBG_SEC_COUNT_V33
                                 : XRING_NPU_NBG_SEC_COUNT;
        uint32_t sec_table_end = XRING_NPU_NBG_SEC_TABLE_OFF + sec_count * 8u;
        uint32_t hdr_bytes = read_le32(buf + XRING_NPU_NBG_SEC_TABLE_OFF);
        struct xring_npu_nbg_section all_secs[XRING_NPU_NBG_SEC_COUNT_V33];
        uint64_t span_starts[XRING_NPU_NBG_SEC_COUNT_V33];
        uint64_t span_ends[XRING_NPU_NBG_SEC_COUNT_V33];
        uint32_t nspans = 0u;
        uint32_t tail_off;

        if (hdr_bytes < sec_table_end ||
            hdr_bytes > XRING_NPU_NBG_MAX_HEADER_BYTES ||
            (size_t)hdr_bytes > len ||
            ((hdr_bytes - XRING_NPU_NBG_SEC_TABLE_OFF) & 7u) != 0u)
            return -EBADMSG;

        for (tail_off = sec_table_end; tail_off < hdr_bytes; tail_off++) {
            if (buf[tail_off] != 0u)
                return -EBADMSG;
        }

        for (i = 0u; i < sec_count; i++) {
            size_t s_off = (size_t)XRING_NPU_NBG_SEC_TABLE_OFF + (size_t)i * 8u;
            uint32_t so = read_le32(buf + s_off);
            uint32_t ss = read_le32(buf + s_off + 4u);
            uint64_t end = (uint64_t)so + (uint64_t)ss;

            if (end < (uint64_t)so)
                return -EOVERFLOW;
            if ((uint64_t)so > (uint64_t)len || end > (uint64_t)len)
                return -EBADMSG;
            if (ss > 0u) {
                if (so < hdr_bytes)
                    return -EBADMSG;
                if (covered > UINT64_MAX - (uint64_t)ss)
                    return -EOVERFLOW;
                covered += (uint64_t)ss;
                span_starts[nspans] = (uint64_t)so;
                span_ends[nspans] = end;
                nspans++;
                non_empty++;
            } else if (so != 0u && so < hdr_bytes) {
                return -EBADMSG;
            }
            all_secs[i].offset = so;
            all_secs[i].size = ss;
            parsed.sections[i] = all_secs[i];
        }
        parsed.section_count = sec_count;
        parsed.hdr_bytes = hdr_bytes;

        /* Sort spans by offset and reject any overlap, >=64B/non-zero alignment gap, or trailing junk. */
        for (i = 1u; i < nspans; i++) {
            uint64_t ks = span_starts[i];
            uint64_t ke = span_ends[i];
            j = i;
            while (j > 0u && span_starts[j - 1u] > ks) {
                span_starts[j] = span_starts[j - 1u];
                span_ends[j] = span_ends[j - 1u];
                j--;
            }
            span_starts[j] = ks;
            span_ends[j] = ke;
        }
        {
            uint64_t cur = (uint64_t)hdr_bytes;
            for (i = 0u; i < nspans; i++) {
                if (span_starts[i] < cur)
                    return -EBADMSG;
                if ((flags & XRING_NPU_NBG_F_ALLOW_GAPS) == 0u && span_starts[i] > cur) {
                    uint64_t gap = span_starts[i] - cur;
                    uint64_t g;
                    if (gap >= 64u)
                        return -EBADMSG;
                    for (g = cur; g < span_starts[i]; g++) {
                        if (buf[g] != 0u)
                            return -EBADMSG;
                    }
                }
                cur = span_ends[i];
            }
            if ((flags & XRING_NPU_NBG_F_ALLOW_GAPS) == 0u && cur != (uint64_t)len)
                return -EBADMSG;
        }
    }
    parsed.non_empty_sections = non_empty;
    parsed.covered_bytes = covered;

    /* Verify exact section sizes for inputs, outputs, layers, and operations. */
    if ((uint64_t)parsed.sections[XRING_NPU_NBG_SEC_INPUTS].size !=
        (uint64_t)parsed.input_count * (uint64_t)XRING_NPU_NBG_IO_ENTRY_BYTES)
        return -EBADMSG;
    if ((uint64_t)parsed.sections[XRING_NPU_NBG_SEC_OUTPUTS].size !=
        (uint64_t)parsed.output_count * (uint64_t)XRING_NPU_NBG_IO_ENTRY_BYTES)
        return -EBADMSG;
    if ((uint64_t)parsed.sections[XRING_NPU_NBG_SEC_ORIG_LAYERS].size !=
        (uint64_t)parsed.layer_count * (uint64_t)XRING_NPU_NBG_LAYER_ENTRY_BYTES)
        return -EBADMSG;
    if ((uint64_t)parsed.sections[XRING_NPU_NBG_SEC_OPERATIONS].size !=
        (uint64_t)parsed.operation_count * (uint64_t)XRING_NPU_NBG_OP_ENTRY_BYTES)
        return -EBADMSG;

    /* Validate authoritative record-stride alignment on populated linker tables. */
    if ((parsed.sections[XRING_NPU_NBG_SEC_PATCH_DATA_TABLE].size %
         XRING_NPU_NBG_PATCH_ENTRY_BYTES) != 0u)
        return -EBADMSG;
    if ((parsed.sections[XRING_NPU_NBG_SEC_COEFF_HEADER_TABLE].size %
         XRING_NPU_NBG_TBL_ENTRY_BYTES) != 0u)
        return -EBADMSG;
    if ((parsed.sections[XRING_NPU_NBG_SEC_SH_OP_DATA].size %
         XRING_NPU_NBG_SH_OP_ENTRY_BYTES) != 0u)
        return -EBADMSG;
    if ((parsed.sections[XRING_NPU_NBG_SEC_LCD_TABLE].size %
         XRING_NPU_NBG_TBL_ENTRY_BYTES) != 0u)
        return -EBADMSG;
    if ((parsed.sections[XRING_NPU_NBG_SEC_SH_INSTR_TABLE].size %
         XRING_NPU_NBG_TBL_ENTRY_BYTES) != 0u)
        return -EBADMSG;
    if ((parsed.sections[XRING_NPU_NBG_SEC_PPU_INSTR_TABLE].size %
         XRING_NPU_NBG_TBL_ENTRY_BYTES) != 0u)
        return -EBADMSG;
    if ((parsed.sections[XRING_NPU_NBG_SEC_STATES_TABLE].size %
         XRING_NPU_NBG_TBL_ENTRY_BYTES) != 0u)
        return -EBADMSG;
    if (parsed.sections[XRING_NPU_NBG_SEC_NN_OP_DATA].size > 0u) {
        uint32_t nn_stride = ((parsed.feature_db_flags & 0xCu) == 4u)
                                 ? XRING_NPU_NBG_NN_OP_BYTES_192
                                 : XRING_NPU_NBG_NN_OP_BYTES_128;
        if ((parsed.sections[XRING_NPU_NBG_SEC_NN_OP_DATA].size % nn_stride) != 0u)
            return -EBADMSG;
    }

    /* Parse and validate all input and output tensor descriptors. */
    for (i = 0u; i < parsed.input_count; i++) {
        size_t pos = (size_t)parsed.sections[XRING_NPU_NBG_SEC_INPUTS].offset +
                     (size_t)i * XRING_NPU_NBG_IO_ENTRY_BYTES;
        rc = parse_io_entry(buf + pos, &parsed.inputs[i]);
        if (rc != 0)
            return rc;
    }
    for (i = 0u; i < parsed.output_count; i++) {
        size_t pos = (size_t)parsed.sections[XRING_NPU_NBG_SEC_OUTPUTS].offset +
                     (size_t)i * XRING_NPU_NBG_IO_ENTRY_BYTES;
        rc = parse_io_entry(buf + pos, &parsed.outputs[i]);
        if (rc != 0)
            return rc;
    }

    *out_info = parsed;
    return 0;
}

static int encode_synth_io(const struct xring_npu_nbg_synth_tensor *t,
                           const char *fallback_prefix, uint32_t idx,
                           uint8_t *dst)
{
    uint32_t i;
    uint64_t elems = 0u;
    uint64_t bytes = 0u;
    char name_buf[XRING_NPU_NBG_NAME_LEN];
    int rc;

    memset(dst, 0, XRING_NPU_NBG_IO_ENTRY_BYTES);
    if (t->dim_count == 0u || t->dim_count > XRING_NPU_NBG_MAX_DIMS)
        return -EINVAL;
    if (t->format >= XRING_NPU_FMT_MAX || t->quant_format >= XRING_NPU_QUANT_MAX)
        return -EINVAL;
    if (t->quant_format == XRING_NPU_QUANT_NONE && t->zero_point_or_fl != 0)
        return -EINVAL;
    if (t->quant_format == XRING_NPU_QUANT_AFFINE_ASYM &&
        !xring_npu_f32_bits_is_pos_finite(t->scale_f32_bits))
        return -EINVAL;
    if (t->quant_format != XRING_NPU_QUANT_AFFINE_ASYM &&
        t->scale_f32_bits != 0u &&
        !xring_npu_f32_bits_is_pos_finite(t->scale_f32_bits))
        return -EINVAL;

    rc = xring_npu_calc_tensor_bytes(t->format, t->dims, t->dim_count, &elems, &bytes);
    if (rc != 0)
        return rc;
    if (bytes == 0u || bytes > XRING_NPU_NBG_MAX_TENSOR_BYTES)
        return -ENOMEM;

    write_le32(dst + 0x00u, t->dim_count);
    for (i = 0u; i < XRING_NPU_NBG_MAX_DIMS; i++)
        write_le32(dst + 0x04u + (size_t)i * 4u, (i < t->dim_count) ? t->dims[i] : 1u);
    write_le32(dst + 0x1Cu, (uint32_t)t->format);
    write_le32(dst + 0x20u, 0u);
    write_le32(dst + 0x24u, (uint32_t)t->quant_format);
    {
        uint32_t zp_u = 0u;
        memcpy(&zp_u, &t->zero_point_or_fl, sizeof(zp_u));
        write_le32(dst + 0x28u, zp_u);
    }
    write_le32(dst + 0x2Cu, t->scale_f32_bits);
    write_le32(dst + 0x30u, 0u);

    memset(name_buf, 0, sizeof(name_buf));
    if (t->name[0] != '\0') {
        size_t nlen = strnlen(t->name, XRING_NPU_NBG_NAME_LEN);
        if (nlen == 0u || nlen >= XRING_NPU_NBG_NAME_LEN)
            return -EINVAL;
        memcpy(name_buf, t->name, nlen);
    } else {
        int n = snprintf(name_buf, sizeof(name_buf), "%s_%u", fallback_prefix, idx);
        if (n <= 0 || (size_t)n >= sizeof(name_buf))
            return -EINVAL;
    }
    if (!validate_padded_ascii_name((const uint8_t *)name_buf, sizeof(name_buf), NULL, true))
        return -EINVAL;
    memcpy(dst + 0x34u, name_buf, XRING_NPU_NBG_NAME_LEN);
    return 0;
}

XRING_NPU_API int xring_npu_nbg_synth(const struct xring_npu_nbg_synth_spec *spec,
                                      uint8_t **out_buf, size_t *out_len)
{
    const char *net_name;
    size_t net_name_len;
    uint32_t hw_target;
    uint32_t core_count;
    uint32_t core_quota;
    uint32_t pool_size;
    uint32_t pool_align;
    uint32_t layer_count;
    uint32_t op_count;
    uint32_t cmd_bytes;
    uint64_t in_bytes, out_bytes, layer_bytes, op_bytes, total;
    uint32_t off_in, off_out, off_layer, off_op, off_cmd;
    uint8_t *buf;
    uint32_t i;
    int rc;

    if (!spec || !out_buf || !out_len)
        return -EINVAL;
    *out_buf = NULL;
    *out_len = 0u;

    if (spec->input_count == 0u || spec->input_count > XRING_NPU_NBG_MAX_TENSORS || !spec->inputs)
        return -EINVAL;
    if (spec->output_count == 0u || spec->output_count > XRING_NPU_NBG_MAX_TENSORS || !spec->outputs)
        return -EINVAL;

    net_name = spec->network_name ? spec->network_name : "xring_synth_net";
    net_name_len = strnlen(net_name, XRING_NPU_NBG_NAME_LEN);
    if (net_name_len == 0u || net_name_len >= XRING_NPU_NBG_NAME_LEN)
        return -EINVAL;
    for (i = 0u; i < (uint32_t)net_name_len; i++) {
        uint8_t ch = (uint8_t)net_name[i];
        if (ch < 0x20u || ch > 0x7Eu)
            return -EINVAL;
    }

    hw_target = (spec->hw_target == 0u) ? XRING_NPU_NBG_HW_TARGET_O1 : spec->hw_target;
    if (hw_target == 0xFFFFFFFFu)
        return -EINVAL;

    core_count = (spec->core_count == 0u) ? 1u : spec->core_count;
    core_quota = xring_npu_vip_sram_quota_for_cores(core_count);
    if (core_quota == 0u)
        return -EINVAL;
    if (spec->vip_sram_size > core_quota)
        return -ENOMEM;

    pool_size = (spec->pool_size == 0u) ? 4096u : spec->pool_size;
    if (pool_size > XRING_NPU_NBG_MAX_POOL_BYTES)
        return -ENOMEM;

    pool_align = (spec->pool_align == 0u) ? 64u : spec->pool_align;
    if (!is_pow2_u32(pool_align) || pool_align > XRING_NPU_PAGE_SIZE)
        return -EINVAL;

    layer_count = (spec->layer_count == 0u) ? 1u : spec->layer_count;
    op_count = (spec->op_count == 0u) ? 1u : spec->op_count;
    if (layer_count > XRING_NPU_NBG_MAX_LAYERS || op_count > XRING_NPU_NBG_MAX_OPS)
        return -EINVAL;

    cmd_bytes = (spec->cmd_payload_bytes == 0u) ? 64u : spec->cmd_payload_bytes;
    if ((cmd_bytes & 3u) != 0u || cmd_bytes > 16u * XRING_NPU_MIB)
        return -EINVAL;

    in_bytes    = (uint64_t)spec->input_count * XRING_NPU_NBG_IO_ENTRY_BYTES;
    out_bytes   = (uint64_t)spec->output_count * XRING_NPU_NBG_IO_ENTRY_BYTES;
    layer_bytes = (uint64_t)layer_count * XRING_NPU_NBG_LAYER_ENTRY_BYTES;
    op_bytes    = (uint64_t)op_count * XRING_NPU_NBG_OP_ENTRY_BYTES;
    total = (uint64_t)XRING_NPU_NBG_HEADER_BYTES + in_bytes + out_bytes +
            layer_bytes + op_bytes + (uint64_t)cmd_bytes;
    if (total > XRING_NPU_NBG_MAX_FILE_BYTES)
        return -EFBIG;

    buf = (uint8_t *)calloc(1u, (size_t)total);
    if (!buf)
        return -ENOMEM;

    write_le32(buf + 0x000u, XRING_NPU_NBG_MAGIC_LE);
    write_le32(buf + 0x004u, XRING_NPU_NBG_VERSION_O1);
    write_le32(buf + 0x008u, hw_target);
    memcpy(buf + 0x00Cu, net_name, net_name_len);
    write_le32(buf + 0x04Cu, layer_count);
    write_le32(buf + 0x050u, op_count);
    write_le32(buf + 0x054u, spec->input_count);
    write_le32(buf + 0x058u, spec->output_count);
    write_le32(buf + 0x05Cu, 0x00000001u); /* independent feature marker */
    write_le32(buf + 0x060u, core_count);
    write_le32(buf + 0x064u, 0x00020001u); /* NNRT HDI 2.1 independent synth tag */
    write_le32(buf + 0x068u, XRING_NPU_NN_CORES_PER_CORE);
    write_le32(buf + 0x06Cu, 0u);
    write_le32(buf + 0x070u, 0x00000100u);

    write_le32(buf + 0x15Cu, pool_size);
    write_le32(buf + 0x160u, pool_align);
    write_le32(buf + 0x164u, 0u);
    write_le32(buf + 0x168u, 0u); /* AXI-SRAM == 0 on XRING O1 */
    write_le32(buf + 0x16Cu, 0u);
    write_le32(buf + 0x170u, 0u);
    write_le32(buf + 0x174u, spec->vip_sram_size);

    off_in    = XRING_NPU_NBG_HEADER_BYTES;
    off_out   = off_in + (uint32_t)in_bytes;
    off_layer = off_out + (uint32_t)out_bytes;
    off_op    = off_layer + (uint32_t)layer_bytes;
    off_cmd   = off_op + (uint32_t)op_bytes;

    for (i = 0u; i < XRING_NPU_NBG_SEC_COUNT; i++) {
        size_t so = (size_t)XRING_NPU_NBG_SEC_TABLE_OFF + (size_t)i * 8u;
        write_le32(buf + so, (uint32_t)total);
        write_le32(buf + so + 4u, 0u);
    }
    write_le32(buf + XRING_NPU_NBG_SEC_TABLE_OFF + XRING_NPU_NBG_SEC_INPUTS * 8u, off_in);
    write_le32(buf + XRING_NPU_NBG_SEC_TABLE_OFF + XRING_NPU_NBG_SEC_INPUTS * 8u + 4u, (uint32_t)in_bytes);
    write_le32(buf + XRING_NPU_NBG_SEC_TABLE_OFF + XRING_NPU_NBG_SEC_OUTPUTS * 8u, off_out);
    write_le32(buf + XRING_NPU_NBG_SEC_TABLE_OFF + XRING_NPU_NBG_SEC_OUTPUTS * 8u + 4u, (uint32_t)out_bytes);
    write_le32(buf + XRING_NPU_NBG_SEC_TABLE_OFF + XRING_NPU_NBG_SEC_ORIG_LAYERS * 8u, off_layer);
    write_le32(buf + XRING_NPU_NBG_SEC_TABLE_OFF + XRING_NPU_NBG_SEC_ORIG_LAYERS * 8u + 4u, (uint32_t)layer_bytes);
    write_le32(buf + XRING_NPU_NBG_SEC_TABLE_OFF + XRING_NPU_NBG_SEC_OPERATIONS * 8u, off_op);
    write_le32(buf + XRING_NPU_NBG_SEC_TABLE_OFF + XRING_NPU_NBG_SEC_OPERATIONS * 8u + 4u, (uint32_t)op_bytes);
    write_le32(buf + XRING_NPU_NBG_SEC_TABLE_OFF + XRING_NPU_NBG_SEC_DYNA_DATA * 8u, off_cmd);
    write_le32(buf + XRING_NPU_NBG_SEC_TABLE_OFF + XRING_NPU_NBG_SEC_DYNA_DATA * 8u + 4u, cmd_bytes);

    for (i = 0u; i < spec->input_count; i++) {
        rc = encode_synth_io(&spec->inputs[i], "input", i,
                             buf + off_in + (size_t)i * XRING_NPU_NBG_IO_ENTRY_BYTES);
        if (rc != 0) {
            free(buf);
            return rc;
        }
    }
    for (i = 0u; i < spec->output_count; i++) {
        rc = encode_synth_io(&spec->outputs[i], "output", i,
                             buf + off_out + (size_t)i * XRING_NPU_NBG_IO_ENTRY_BYTES);
        if (rc != 0) {
            free(buf);
            return rc;
        }
    }

    /* Deterministic independent layer & operation descriptors (non-executable test graph). */
    for (i = 0u; i < layer_count; i++) {
        uint8_t *lp = buf + off_layer + (size_t)i * XRING_NPU_NBG_LAYER_ENTRY_BYTES;
        (void)snprintf((char *)lp, XRING_NPU_NBG_NAME_LEN, "synth_layer_%u", i);
        write_le32(lp + 64u, i);
        write_le32(lp + 68u, spec->input_count);
        write_le32(lp + 72u, spec->output_count);
    }
    for (i = 0u; i < op_count; i++) {
        uint8_t *op = buf + off_op + (size_t)i * XRING_NPU_NBG_OP_ENTRY_BYTES;
        write_le32(op + 0u, i);
        write_le32(op + 4u, 0u);
        write_le32(op + 8u, i % layer_count);
        write_le32(op + 12u, 0u);
    }
    for (i = 0u; i < cmd_bytes; i += 4u)
        write_le32(buf + off_cmd + i, 0x18000000u ^ (i << 2));

    if (spec->embed_xcrc) {
        uint32_t c;
        write_le32(buf + XRING_NPU_NBG_XCRC_MAGIC_OFF, XRING_NPU_NBG_XCRC_MAGIC_LE);
        write_le32(buf + XRING_NPU_NBG_XCRC_VALUE_OFF, 0u);
        c = compute_xcrc32_over_nbg(buf, (size_t)total);
        write_le32(buf + XRING_NPU_NBG_XCRC_VALUE_OFF, c);
    }

    *out_buf = buf;
    *out_len = (size_t)total;
    return 0;
}
