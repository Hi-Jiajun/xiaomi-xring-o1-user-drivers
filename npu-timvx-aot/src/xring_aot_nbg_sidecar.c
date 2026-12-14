/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_aot_nbg_sidecar.c - Independent VPMN (v0x00010020 & v0x00010021)
 * Fail-Closed validator and external atomic FIPS 180-4 SHA-256 sidecar.
 *
 * Enforces Errata P0-6: NEVER writes "XCRC" into +0x148/+0x14C of .nb files.
 * Zero chmod/fchmod calls; zero abort/assert; zero closed dependencies.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_aot_nbg_sidecar.h"
#include "xring_aot_sandbox_seccomp.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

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

static const uint32_t kVipSramPerCore[6] = {
    2u * 1024u * 1024u, 2u * 1024u * 1024u, 2u * 1024u * 1024u,
    2u * 1024u * 1024u, 1u * 1024u * 1024u, 1u * 1024u * 1024u
};

static inline uint32_t rd_le32(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           ((uint32_t)p[3]);
}

static inline void wr_be32(uint8_t *p, uint32_t v)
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

static void sha256_block(uint32_t st[8], const uint8_t blk[64])
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    unsigned int i;

    for (i = 0u; i < 16u; i++)
        w[i] = rd_be32(blk + (size_t)i * 4u);
    for (i = 16u; i < 64u; i++) {
        uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    a = st[0]; b = st[1]; c = st[2]; d = st[3];
    e = st[4]; f = st[5]; g = st[6]; h = st[7];

    for (i = 0u; i < 64u; i++) {
        uint32_t s1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + kSha256K[i] + w[i];
        uint32_t s0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

XRING_AOT_API void xring_aot_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    uint32_t st[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    uint8_t tail[64];
    size_t off = 0u;
    size_t rem;
    uint64_t bits;
    unsigned int i;

    if (!out)
        return;
    if (!data)
        len = 0u;

    while (len - off >= 64u) {
        sha256_block(st, data + off);
        off += 64u;
    }
    rem = len - off;
    memset(tail, 0, sizeof(tail));
    if (rem > 0u)
        memcpy(tail, data + off, rem);
    tail[rem] = 0x80u;
    if (rem >= 56u) {
        sha256_block(st, tail);
        memset(tail, 0, sizeof(tail));
    }
    bits = (uint64_t)len * 8u;
    wr_be32(tail + 56u, (uint32_t)(bits >> 32));
    wr_be32(tail + 60u, (uint32_t)(bits & 0xFFFFFFFFu));
    sha256_block(st, tail);
    for (i = 0u; i < 8u; i++)
        wr_be32(out + (size_t)i * 4u, st[i]);
}

static int ct_memcmp(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t diff = 0u;
    size_t i;

    for (i = 0u; i < n; i++)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return (diff == 0u) ? 0 : 1;
}

XRING_AOT_API int xring_aot_hex_encode(const uint8_t *src, size_t src_len,
                                       char *out, size_t out_cap)
{
    static const char kHex[] = "0123456789abcdef";
    size_t i;

    if (!out || (!src && src_len > 0u))
        return -EINVAL;
    if (src_len > (SIZE_MAX - 1u) / 2u || out_cap < src_len * 2u + 1u)
        return -ENOSPC;
    for (i = 0u; i < src_len; i++) {
        out[i * 2u]      = kHex[(src[i] >> 4) & 0xFu];
        out[i * 2u + 1u] = kHex[src[i] & 0xFu];
    }
    out[src_len * 2u] = '\0';
    return 0;
}

static int hex_nib(char c)
{
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

XRING_AOT_API int xring_aot_hex_decode(const char *hex, uint8_t *out, size_t out_len)
{
    size_t i;

    if (!hex || (!out && out_len > 0u))
        return -EINVAL;
    if (out_len > SIZE_MAX / 2u)
        return -EINVAL;
    if (strlen(hex) != out_len * 2u)
        return -EINVAL;
    for (i = 0u; i < out_len; i++) {
        int hi = hex_nib(hex[i * 2u]);
        int lo = hex_nib(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0)
            return -EINVAL;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static bool valid_padded_ascii(const uint8_t *field, size_t n, char *dst, bool req_nonempty)
{
    size_t i;
    bool seen_nul = false;
    size_t slen = 0u;

    for (i = 0u; i < n; i++) {
        uint8_t ch = field[i];
        if (!seen_nul) {
            if (ch == 0u) {
                seen_nul = true;
                slen = i;
            } else if (ch < 0x20u || ch > 0x7Eu) {
                return false;
            }
        } else if (ch != 0u) {
            return false;
        }
    }
    if (!seen_nul || (req_nonempty && slen == 0u))
        return false;
    if (dst) {
        memset(dst, 0, n);
        memcpy(dst, field, slen);
    }
    return true;
}

static bool is_pow2(uint32_t v)
{
    return (v != 0u) && ((v & (v - 1u)) == 0u);
}

static bool f32_is_pos_finite(uint32_t bits)
{
    if (((bits >> 31) & 1u) != 0u) return false;
    if (((bits >> 23) & 0xFFu) == 0xFFu) return false;
    return (bits & 0x7FFFFFFFu) != 0u;
}

static uint32_t tensor_format_bits(uint32_t fmt)
{
    switch (fmt) {
    case 13u: /* INT4 */
    case 14u: /* UINT4 */
        return 4u;
    case 2u:  /* UINT8 */
    case 3u:  /* INT8 */
    case 6u:  /* CHAR */
    case 15u: /* BOOL8 */
        return 8u;
    case 1u:  /* FP16 */
    case 4u:  /* UINT16 */
    case 5u:  /* INT16 */
    case 7u:  /* BF16 */
        return 16u;
    case 0u:  /* FP32 */
    case 8u:  /* INT32 */
    case 9u:  /* UINT32 */
        return 32u;
    case 10u: /* INT64 */
    case 11u: /* UINT64 */
    case 12u: /* FP64 */
        return 64u;
    default:
        return 0u;
    }
}

static int validate_io_entry(const uint8_t *raw)
{
    uint32_t dcnt = rd_le32(raw + 0x00u);
    uint32_t fmt  = rd_le32(raw + 0x1Cu);
    uint32_t qfmt = rd_le32(raw + 0x24u);
    uint32_t fpos = rd_le32(raw + 0x28u); /* DFP fixed_point_pos or Vivante affine aux hint */
    uint32_t sc   = rd_le32(raw + 0x2Cu); /* AFFINE tf_scale (qfmt == 2) */
    uint32_t zp   = rd_le32(raw + 0x30u); /* AFFINE tf_zero_point (qfmt == 2; 0 otherwise) */
    uint32_t bits;
    uint64_t elems = 1u;
    uint64_t bytes = 0u;
    uint32_t i;

    if (dcnt == 0u || dcnt > 6u || fmt >= 16u || qfmt >= 4u)
        return -EBADMSG;
    bits = tensor_format_bits(fmt);
    if (bits == 0u)
        return -EBADMSG;

    /*
     * Empirically verified against all 20 OS4 vendor.img v20/v21 display .nb
     * models and 5 qemu-aarch64 OS4 libOpenVX.so AOT outputs:
     *  - qfmt == 0 (NONE): +0x28 and +0x30 must both be 0.
     *  - qfmt == 1 (DFP):  +0x28 carries fixed_point_pos; +0x30 must be 0.
     *  - qfmt == 2 (AFFINE_ASYM): +0x2C must be positive finite scale; +0x30
     *    carries tf_zero_point (e.g. 0/127/128), and +0x28 may carry Vivante
     *    auxiliary fixed_pos (observed -127..+60 in OS4 mc/me/text .nb) or
     *    xring_npu_nbg_synth legacy zero_point.
     *  - qfmt == 3 (AFFINE_SYM_PC): +0x30 must be 0.
     */
    if (qfmt != 2u && zp != 0u)
        return -EBADMSG;
    if (qfmt == 0u && fpos != 0u)
        return -EBADMSG;

    for (i = 0u; i < 6u; i++) {
        uint32_t d = rd_le32(raw + 0x04u + (size_t)i * 4u);
        if (i < dcnt) {
            if (d == 0u)
                return -EBADMSG;
            if (elems > UINT64_MAX / (uint64_t)d)
                return -EOVERFLOW;
            elems *= (uint64_t)d;
        } else if (d != 0u && d != 1u) {
            return -EBADMSG;
        }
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
    if (bytes == 0u || bytes > XRING_AOT_VPMN_MAX_TENSOR_BYTES)
        return -ENOMEM;

    if (qfmt == 2u) {
        if (!f32_is_pos_finite(sc))
            return -EBADMSG;
    } else if (((sc >> 23) & 0xFFu) == 0xFFu) {
        return -EBADMSG;
    } else if (sc != 0u && !f32_is_pos_finite(sc)) {
        return -EBADMSG;
    }
    if (!valid_padded_ascii(raw + 0x34u, 64u, NULL, true))
        return -EBADMSG;
    return 0;
}

struct sec_span {
    uint64_t start;
    uint64_t end;
};

XRING_AOT_API int xring_aot_nbg_validate(const uint8_t *buf, size_t len,
                                         uint32_t flags,
                                         struct xring_aot_nbg_summary *out)
{
    struct xring_aot_nbg_summary s;
    uint32_t magic, axi_b, vip_b, vip_r, pool_al;
    uint32_t core_quota = 0u;
    uint32_t off;
    uint32_t hdr_bytes;
    uint32_t sec_count;
    uint32_t i, j;
    struct sec_span spans[XRING_AOT_VPMN_MAX_SEC_COUNT];
    size_t nspans = 0u;
    uint64_t cur;

    if (out)
        memset(out, 0, sizeof(*out));
    if (!buf || !out)
        return -EINVAL;
    if ((flags & ~(XRING_AOT_NBG_F_ALLOW_ANY_TARGET | XRING_AOT_NBG_F_ALLOW_XCRC_TAG)) != 0u)
        return -EINVAL;
    if (len < XRING_AOT_VPMN_MIN_HDR_BYTES)
        return -EBADMSG;
    if (len > XRING_AOT_VPMN_MAX_FILE_BYTES)
        return -EFBIG;

    memset(&s, 0, sizeof(s));
    s.file_size = (uint64_t)len;

    magic = rd_le32(buf + 0x000u);
    if (magic != XRING_AOT_VPMN_MAGIC_LE)
        return -EBADMSG;

    s.version = rd_le32(buf + 0x004u);
    if (s.version != XRING_AOT_VPMN_VER_1_0_32 &&
        s.version != XRING_AOT_VPMN_VER_1_0_33)
        return -EBADMSG;

    s.hw_target = rd_le32(buf + 0x008u);
    if ((flags & XRING_AOT_NBG_F_ALLOW_ANY_TARGET) != 0u) {
        if (s.hw_target == 0u || s.hw_target == 0xFFFFFFFFu)
            return -EBADMSG;
    } else if (s.hw_target != XRING_AOT_VPMN_HW_TARGET_O1) {
        return -EBADMSG;
    }

    if (!valid_padded_ascii(buf + 0x00Cu, 64u, s.network_name, true))
        return -EBADMSG;

    s.layer_count     = rd_le32(buf + 0x04Cu);
    s.operation_count = rd_le32(buf + 0x050u);
    s.input_count     = rd_le32(buf + 0x054u);
    s.output_count    = rd_le32(buf + 0x058u);
    s.core_count      = rd_le32(buf + 0x060u);

    if (s.input_count == 0u || s.input_count > 64u ||
        s.output_count == 0u || s.output_count > 64u ||
        s.layer_count > 65536u ||
        s.operation_count == 0u || s.operation_count > 131072u ||
        s.core_count == 0u || s.core_count > 6u)
        return -EBADMSG;

    for (i = 0u; i < s.core_count; i++)
        core_quota += kVipSramPerCore[i];

    /* Reserved area +0x074..+0x15B: enforce P0-6 zero +0x148/+0x14C unless opt-in. */
    s.xcrc_magic_raw = rd_le32(buf + XRING_AOT_VPMN_XCRC_OFF);
    s.xcrc_value_raw = rd_le32(buf + XRING_AOT_VPMN_XCRC_OFF + 4u);
    for (off = 0x074u; off < 0x15Cu; off += 4u) {
        if (off == XRING_AOT_VPMN_XCRC_OFF || off == XRING_AOT_VPMN_XCRC_OFF + 4u) {
            if ((flags & XRING_AOT_NBG_F_ALLOW_XCRC_TAG) == 0u && rd_le32(buf + off) != 0u)
                return -EBADMSG;
            continue;
        }
        if (rd_le32(buf + off) != 0u)
            return -EBADMSG;
    }

    s.pool_size     = rd_le32(buf + 0x15Cu);
    pool_al         = rd_le32(buf + 0x160u);
    axi_b           = rd_le32(buf + 0x164u);
    s.axi_sram_size = rd_le32(buf + 0x168u);
    vip_b           = rd_le32(buf + 0x16Cu);
    vip_r           = rd_le32(buf + 0x170u);
    s.vip_sram_size = rd_le32(buf + 0x174u);

    if (pool_al != 0u && (!is_pow2(pool_al) || pool_al > 4096u))
        return -EBADMSG;
    if ((uint64_t)s.pool_size > (1024u * 1024u * 1024u))
        return -ENOMEM;
    if (axi_b != 0u || s.axi_sram_size != 0u || vip_b != 0u || vip_r != 0u)
        return -EBADMSG;
    if (s.vip_sram_size > core_quota || s.vip_sram_size > XRING_AOT_VPMN_VIP_SRAM_MAX)
        return -ENOMEM;

    /*
     * Determine exact section directory count and header boundary from version
     * and sec[0].offset:
     *  - v0x00010020: 34 section entries ([0x178..0x288)); hdr_bytes is 0x288
     *    (independent synth) or 0x398 (OS4 display .nb), tail [0x288..hdr_bytes) MUST be 0.
     *  - v0x00010021: 36 section entries ([0x178..0x298)); hdr_bytes is 0x3b8
     *    (OS4 AOT/display .nb), tail [0x298..hdr_bytes) MUST be 0.
     * Never silently clamp sec_count; every single byte in [sec_end..hdr_bytes) is audited!
     */
    sec_count = (s.version == XRING_AOT_VPMN_VER_1_0_33)
                    ? XRING_AOT_VPMN_V33_SEC_COUNT
                    : XRING_AOT_VPMN_V32_SEC_COUNT;
    {
        uint32_t sec_table_end = XRING_AOT_VPMN_SEC_TABLE_OFF + sec_count * 8u;
        uint32_t tail_off;

        hdr_bytes = rd_le32(buf + XRING_AOT_VPMN_SEC_TABLE_OFF);
        if (hdr_bytes < sec_table_end ||
            hdr_bytes > XRING_AOT_VPMN_MAX_HDR_BYTES ||
            hdr_bytes > len ||
            ((hdr_bytes - XRING_AOT_VPMN_SEC_TABLE_OFF) & 7u) != 0u)
            return -EBADMSG;
        s.header_bytes = hdr_bytes;

        /* Strictly forbid non-zero smuggled bytes in extended header tail [sec_table_end..hdr_bytes). */
        for (tail_off = sec_table_end; tail_off < hdr_bytes; tail_off++) {
            if (buf[tail_off] != 0u)
                return -EBADMSG;
        }
    }

    /* Validate primary 4 section sizes: inputs, outputs, orig_layers, operations. */
    if ((uint64_t)rd_le32(buf + XRING_AOT_VPMN_SEC_TABLE_OFF + 0u * 8u + 4u) !=
        (uint64_t)s.input_count * XRING_AOT_VPMN_IO_ENTRY_BYTES)
        return -EBADMSG;
    if ((uint64_t)rd_le32(buf + XRING_AOT_VPMN_SEC_TABLE_OFF + 1u * 8u + 4u) !=
        (uint64_t)s.output_count * XRING_AOT_VPMN_IO_ENTRY_BYTES)
        return -EBADMSG;
    if ((uint64_t)rd_le32(buf + XRING_AOT_VPMN_SEC_TABLE_OFF + 2u * 8u + 4u) !=
        (uint64_t)s.layer_count * XRING_AOT_VPMN_LAYER_ENTRY_BYTES)
        return -EBADMSG;
    if ((uint64_t)rd_le32(buf + XRING_AOT_VPMN_SEC_TABLE_OFF + 3u * 8u + 4u) !=
        (uint64_t)s.operation_count * XRING_AOT_VPMN_OP_ENTRY_BYTES)
        return -EBADMSG;

    /* Collect and bounds-check all section directory entries. */
    for (i = 0u; i < sec_count; i++) {
        size_t pos = XRING_AOT_VPMN_SEC_TABLE_OFF + (size_t)i * 8u;
        uint32_t so = rd_le32(buf + pos);
        uint32_t ss = rd_le32(buf + pos + 4u);
        uint64_t end = (uint64_t)so + (uint64_t)ss;
        if (end < (uint64_t)so)
            return -EOVERFLOW;
        if ((uint64_t)so > (uint64_t)len || end > (uint64_t)len)
            return -EBADMSG;
        if (ss > 0u) {
            if (so < hdr_bytes)
                return -EBADMSG;
            spans[nspans].start = (uint64_t)so;
            spans[nspans].end = end;
            nspans++;
        } else if (so != 0u && so < hdr_bytes) {
            return -EBADMSG;
        }
    }
    if (nspans == 0u)
        return -EBADMSG;

    /* Insertion-sort spans by start and reject any overlap, large/non-zero gap, or tail junk. */
    for (i = 1u; i < (uint32_t)nspans; i++) {
        struct sec_span key = spans[i];
        j = i;
        while (j > 0u && spans[j - 1u].start > key.start) {
            spans[j] = spans[j - 1u];
            j--;
        }
        spans[j] = key;
    }

    cur = (uint64_t)hdr_bytes;
    for (i = 0u; i < (uint32_t)nspans; i++) {
        if (spans[i].start < cur)
            return -EBADMSG; /* overlap */
        if (spans[i].start > cur) {
            uint64_t gap = spans[i].start - cur;
            uint64_t g;
            if (gap >= 64u)
                return -EBADMSG; /* only <64B alignment padding allowed */
            for (g = cur; g < spans[i].start; g++) {
                if (buf[g] != 0u)
                    return -EBADMSG; /* padding must be strictly zero */
            }
        }
        cur = spans[i].end;
    }
    if (cur != (uint64_t)len)
        return -EBADMSG; /* unreferenced trailing bytes forbidden */

    /* Validate all input & output 116B tensor descriptors. */
    {
        uint32_t in_off  = rd_le32(buf + XRING_AOT_VPMN_SEC_TABLE_OFF + 0u * 8u);
        uint32_t out_off = rd_le32(buf + XRING_AOT_VPMN_SEC_TABLE_OFF + 1u * 8u);
        for (i = 0u; i < s.input_count; i++) {
            int rc = validate_io_entry(buf + in_off + (size_t)i * XRING_AOT_VPMN_IO_ENTRY_BYTES);
            if (rc != 0)
                return rc;
        }
        for (i = 0u; i < s.output_count; i++) {
            int rc = validate_io_entry(buf + out_off + (size_t)i * XRING_AOT_VPMN_IO_ENTRY_BYTES);
            if (rc != 0)
                return rc;
        }
    }

    xring_aot_sha256(buf, len, s.sha256);
    (void)xring_aot_hex_encode(s.sha256, 32u, s.sha256_hex, sizeof(s.sha256_hex));
    *out = s;
    return 0;
}

XRING_AOT_API int xring_aot_read_file_safe(const char *path, size_t max_bytes,
                                           uint8_t **out_buf, size_t *out_len)
{
    int fd;
    struct stat st;
    uint8_t *buf;
    size_t got = 0u;
    size_t want;
    int rc;

    if (!path || !out_buf || !out_len || max_bytes == 0u)
        return -EINVAL;
    *out_buf = NULL;
    *out_len = 0u;

    rc = xring_aot_check_path(path, true, true);
    if (rc != 0)
        return rc;

    fd = openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -errno;
    if (fstat(fd, &st) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)max_bytes) {
        close(fd);
        return -EFBIG;
    }
    want = (size_t)st.st_size;
    buf = (uint8_t *)malloc(want > 0u ? want : 1u);
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }
    while (got < want) {
        ssize_t n = read(fd, buf + got, want - got);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            int e = errno;
            free(buf);
            close(fd);
            return -e;
        }
        if (n == 0)
            break;
        got += (size_t)n;
    }
    /* Probe for concurrent growth beyond max_bytes. */
    {
        uint8_t extra;
        ssize_t n = read(fd, &extra, 1u);
        if (n > 0) {
            free(buf);
            close(fd);
            return -EFBIG;
        }
    }
    close(fd);
    if (got != want) {
        free(buf);
        return -EIO;
    }
    *out_buf = buf;
    *out_len = got;
    return 0;
}

XRING_AOT_API int xring_aot_write_all_with_fn(int fd,
                                              const uint8_t *data, size_t len,
                                              ssize_t (*write_fn)(int, const void *, size_t))
{
    size_t written = 0u;
    ssize_t (*fn)(int, const void *, size_t) = write_fn ? write_fn : write;

    if (fd < 0 || (!data && len > 0u))
        return -EINVAL;
    while (written < len) {
        ssize_t n = fn(fd, data + written, len - written);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (n == 0)
            return -EIO;
        written += (size_t)n;
    }
    return 0;
}

static int verify_fd_contents(int fd, const uint8_t *data, size_t len)
{
    struct stat st;
    uint8_t chunk[4096];
    size_t off = 0u;

    if (fstat(fd, &st) != 0)
        return -errno;
    if (!S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size != (uint64_t)len)
        return -EIO;

    while (off < len) {
        size_t want = (len - off > sizeof(chunk)) ? sizeof(chunk) : (len - off);
        ssize_t r = pread(fd, chunk, want, (off_t)off);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (r == 0)
            return -EIO;
        if (memcmp(chunk, data + off, (size_t)r) != 0)
            return -EIO;
        off += (size_t)r;
    }
    return 0;
}

XRING_AOT_API int xring_aot_write_file_atomic(const char *path,
                                              const uint8_t *data, size_t len)
{
    char dir_path[1024];
    char tmp_name[256];
    const char *slash;
    const char *base;
    struct stat tst;
    int dirfd = -1;
    int fd = -1;
    unsigned int attempt;
    int rc;

    if (!path || (!data && len > 0u))
        return -EINVAL;
    rc = xring_aot_check_path(path, true, true);
    if (rc != 0)
        return rc;

    slash = strrchr(path, '/');
    if (!slash || slash[1] == '\0')
        return -EINVAL;
    base = slash + 1;
    if (strlen(base) > XRING_AOT_MAX_BASENAME_LEN)
        return -ENAMETOOLONG;

    if (slash == path) {
        dir_path[0] = '/';
        dir_path[1] = '\0';
    } else {
        size_t dlen = (size_t)(slash - path);
        if (dlen >= sizeof(dir_path))
            return -ENAMETOOLONG;
        memcpy(dir_path, path, dlen);
        dir_path[dlen] = '\0';
    }

    dirfd = openat(AT_FDCWD, dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dirfd < 0)
        return -errno;

    if (fstatat(dirfd, base, &tst, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(tst.st_mode)) {
            close(dirfd);
            return -ELOOP;
        }
        if (!S_ISREG(tst.st_mode)) {
            close(dirfd);
            return -EINVAL;
        }
    } else if (errno != ENOENT) {
        rc = -errno;
        close(dirfd);
        return rc;
    }

    for (attempt = 0u; attempt < 64u; attempt++) {
        (void)snprintf(tmp_name, sizeof(tmp_name), ".%s.tmp.%lu.%u",
                       base, (unsigned long)getpid(), attempt);
        /* Mode 0644 passed directly at openat: strictly ZERO fchmod/chmod. */
        fd = openat(dirfd, tmp_name, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0644);
        if (fd >= 0)
            break;
        if (errno != EEXIST) {
            int e = errno;
            close(dirfd);
            return -e;
        }
    }
    if (fd < 0) {
        close(dirfd);
        return -EEXIST;
    }

    rc = xring_aot_write_all_with_fn(fd, data, len, write);
    if (rc != 0) {
        close(fd);
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return rc;
    }

    if (fsync(fd) != 0) {
        rc = -errno;
        close(fd);
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return rc;
    }

    rc = verify_fd_contents(fd, data, len);
    if (rc != 0) {
        close(fd);
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return rc;
    }

    if (close(fd) != 0) {
        rc = -errno;
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return rc;
    }
    if (renameat(dirfd, tmp_name, dirfd, base) != 0) {
        rc = -errno;
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return rc;
    }
    (void)fsync(dirfd);
    close(dirfd);
    return 0;
}

static int resolve_sidecar_path(const char *nb_path, const char *sidecar_path,
                                char *out, size_t cap)
{
    int n;

    if (sidecar_path) {
        size_t l = strlen(sidecar_path);
        if (l == 0u || l >= cap)
            return -ENAMETOOLONG;
        memcpy(out, sidecar_path, l + 1u);
        return 0;
    }
    n = snprintf(out, cap, "%s.sha256", nb_path);
    if (n <= 0 || (size_t)n >= cap)
        return -ENAMETOOLONG;
    return 0;
}

XRING_AOT_API int xring_aot_nbg_seal_sidecar(const char *nb_path,
                                             const char *sidecar_path,
                                             uint32_t flags,
                                             struct xring_aot_nbg_summary *out)
{
    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    struct xring_aot_nbg_summary s;
    char sc_path[1024];
    char line[384];
    const char *base;
    int n;
    int rc;

    if (!nb_path)
        return -EINVAL;
    rc = xring_aot_check_path(nb_path, true, true);
    if (rc != 0)
        return rc;
    rc = resolve_sidecar_path(nb_path, sidecar_path, sc_path, sizeof(sc_path));
    if (rc != 0)
        return rc;
    rc = xring_aot_check_path(sc_path, true, true);
    if (rc != 0)
        return rc;
    /* P0-6: NEVER allow sidecar path to equal or alias nb_path (would clobber raw .nb!). */
    if (strcmp(sc_path, nb_path) == 0)
        return -EINVAL;
    {
        struct stat st_nb, st_sc;
        if (fstatat(AT_FDCWD, nb_path, &st_nb, AT_SYMLINK_NOFOLLOW) == 0 &&
            fstatat(AT_FDCWD, sc_path, &st_sc, AT_SYMLINK_NOFOLLOW) == 0) {
            if (st_nb.st_dev == st_sc.st_dev && st_nb.st_ino == st_sc.st_ino)
                return -EINVAL;
        }
    }

    /* Read-only validation of .nb: NEVER opens nb_path for write! */
    rc = xring_aot_read_file_safe(nb_path, XRING_AOT_VPMN_MAX_FILE_BYTES, &raw, &raw_len);
    if (rc != 0)
        return rc;

    rc = xring_aot_nbg_validate(raw, raw_len, flags, &s);
    free(raw);
    if (rc != 0)
        return rc;

    base = strrchr(nb_path, '/');
    base = base ? (base + 1) : nb_path;
    n = snprintf(line, sizeof(line), "%s  %s\n", s.sha256_hex, base);
    if (n <= 0 || (size_t)n >= sizeof(line))
        return -ENAMETOOLONG;

    rc = xring_aot_write_file_atomic(sc_path, (const uint8_t *)line, (size_t)n);
    if (rc != 0)
        return rc;
    if (out)
        *out = s;
    return 0;
}

XRING_AOT_API int xring_aot_nbg_verify_sidecar(const char *nb_path,
                                               const char *sidecar_path,
                                               uint32_t flags,
                                               struct xring_aot_nbg_summary *out)
{
    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    uint8_t *sc_raw = NULL;
    size_t sc_len = 0u;
    char sc_path[1024];
    char hex_buf[65];
    uint8_t expected[32];
    struct xring_aot_nbg_summary s;
    int rc;

    if (!nb_path)
        return -EINVAL;
    rc = xring_aot_check_path(nb_path, true, true);
    if (rc != 0)
        return rc;
    rc = resolve_sidecar_path(nb_path, sidecar_path, sc_path, sizeof(sc_path));
    if (rc != 0)
        return rc;
    if (strcmp(sc_path, nb_path) == 0)
        return -EINVAL;
    {
        struct stat st_nb, st_sc;
        if (fstatat(AT_FDCWD, nb_path, &st_nb, AT_SYMLINK_NOFOLLOW) == 0 &&
            fstatat(AT_FDCWD, sc_path, &st_sc, AT_SYMLINK_NOFOLLOW) == 0) {
            if (st_nb.st_dev == st_sc.st_dev && st_nb.st_ino == st_sc.st_ino)
                return -EINVAL;
        }
    }

    rc = xring_aot_read_file_safe(sc_path, 4096u, &sc_raw, &sc_len);
    if (rc != 0)
        return rc;
    {
        size_t end = sc_len;
        size_t fn_pos = 65u;
        size_t fn_len;
        size_t k;
        const char *nb_base = strrchr(nb_path, '/');
        nb_base = nb_base ? (nb_base + 1) : nb_path;

        while (end > 0u && (sc_raw[end - 1u] == '\n' || sc_raw[end - 1u] == '\r'))
            end--;
        if (end < 66u || sc_raw[64] != ' ') {
            free(sc_raw);
            return -EBADMSG;
        }
        if (sc_raw[65] == ' ' || sc_raw[65] == '*')
            fn_pos = 66u;
        if (end <= fn_pos) {
            free(sc_raw);
            return -EBADMSG;
        }
        fn_len = end - fn_pos;
        for (k = 0u; k < end; k++) {
            if (sc_raw[k] < 0x20u || sc_raw[k] > 0x7Eu) {
                free(sc_raw);
                return -EBADMSG;
            }
        }
        /* Prevent cross-file sidecar replay: recorded basename must match nb_path basename. */
        if (strlen(nb_base) != fn_len || memcmp(sc_raw + fn_pos, nb_base, fn_len) != 0) {
            free(sc_raw);
            return -EBADMSG;
        }
    }
    memcpy(hex_buf, sc_raw, 64u);
    hex_buf[64] = '\0';
    free(sc_raw);

    if (xring_aot_hex_decode(hex_buf, expected, 32u) != 0)
        return -EBADMSG;

    rc = xring_aot_read_file_safe(nb_path, XRING_AOT_VPMN_MAX_FILE_BYTES, &raw, &raw_len);
    if (rc != 0)
        return rc;

    rc = xring_aot_nbg_validate(raw, raw_len, flags, &s);
    free(raw);
    if (rc != 0)
        return rc;

    if (ct_memcmp(s.sha256, expected, 32u) != 0)
        return -EBADMSG;

    if (out)
        *out = s;
    return 0;
}
