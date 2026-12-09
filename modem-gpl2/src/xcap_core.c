/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * xcap_core.c - Independent RFC 4825 / 3GPP TS 24.623 XCAP supplementary
 * services engine (zero external XML dependencies, zero hardcoded secrets).
 *
 * Security invariants:
 *   - Pure iterative XML parser (zero C recursion, depth <= 16, nodes <= 256)
 *   - Fail-Closed XXE/DTD ban (rejects <!DOCTYPE, <!ENTITY, <!ELEMENT, etc.)
 *   - Single-pass entity decoder (5 XML 1.0 predefined + bounded numeric refs)
 *   - Strict RFC 3629 UTF-8 & control-character rejection
 *   - Strict CRLF / header-injection / HTTP response-smuggling guards
 *   - Strict path-traversal guard (incl. %2e, %2f, %5c, %25 double-encoding)
 *   - Closed-interval buffer-overlap rejection across all codec APIs
 *   - Constant-time auth digest checks + modem_secure_zero() on secret buffers
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xcap_proto.h"
#include "modem_common.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Low-level locale-independent ASCII, overlap, and hex helpers
 * ========================================================================= */

static inline bool bufs_overlap(const void *a, size_t alen, const void *b, size_t blen)
{
    if (!a || !b || alen == 0u || blen == 0u) {
        return false;
    }
    uintptr_t a0 = (uintptr_t)a;
    uintptr_t b0 = (uintptr_t)b;
    uintptr_t a1 = (alen - 1u > UINTPTR_MAX - a0) ? UINTPTR_MAX : (a0 + (alen - 1u));
    uintptr_t b1 = (blen - 1u > UINTPTR_MAX - b0) ? UINTPTR_MAX : (b0 + (blen - 1u));
    return (a0 <= b1) && (b0 <= a1);
}

static inline bool is_ascii_ws(unsigned char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static inline bool is_ascii_digit(unsigned char c)
{
    return c >= '0' && c <= '9';
}

static inline bool is_ascii_alpha(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static inline bool is_ascii_alnum(unsigned char c)
{
    return is_ascii_alpha(c) || is_ascii_digit(c);
}

static inline unsigned char ascii_tolower(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') {
        return (unsigned char)(c + ('a' - 'A'));
    }
    return c;
}

static int hex_val(unsigned char c)
{
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return (int)(c - 'a' + 10);
    }
    if (c >= 'A' && c <= 'F') {
        return (int)(c - 'A' + 10);
    }
    return -1;
}

static void hex_encode_lower(const uint8_t *src, size_t len, char *dst)
{
    static const char kHex[17] = "0123456789abcdef";
    for (size_t i = 0u; i < len; i++) {
        dst[i * 2u]      = kHex[(src[i] >> 4) & 0x0Fu];
        dst[i * 2u + 1u] = kHex[src[i] & 0x0Fu];
    }
    dst[len * 2u] = '\0';
}

static bool ascii_ieq(const char *a, const char *b)
{
    if (!a || !b) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        if (ascii_tolower((unsigned char)*a) != ascii_tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool ascii_ieq_n(const char *a, size_t alen, const char *b)
{
    size_t blen = strlen(b);
    if (alen != blen) {
        return false;
    }
    for (size_t i = 0u; i < alen; i++) {
        if (ascii_tolower((unsigned char)a[i]) != ascii_tolower((unsigned char)b[i])) {
            return false;
        }
    }
    return true;
}

/* Safe append writer targeting caller-provided buffer */
typedef struct {
    char  *buf;
    size_t cap;
    size_t pos;
    int    err;
} str_writer_t;

static void sw_init(str_writer_t *w, char *buf, size_t cap)
{
    w->buf = buf;
    w->cap = cap;
    w->pos = 0u;
    w->err = (!buf || cap == 0u) ? -ENOSPC : 0;
    if (buf && cap > 0u) {
        buf[0] = '\0';
    }
}

static void sw_putc(str_writer_t *w, char c)
{
    if (w->err != 0) {
        return;
    }
    if (w->pos + 1u >= w->cap) {
        w->err = -ENOSPC;
        return;
    }
    w->buf[w->pos++] = c;
    w->buf[w->pos] = '\0';
}

static void sw_putn(str_writer_t *w, const char *s, size_t n)
{
    if (w->err != 0 || n == 0u) {
        return;
    }
    if (!s) {
        w->err = -EINVAL;
        return;
    }
    if (n >= w->cap - w->pos) {
        w->err = -ENOSPC;
        return;
    }
    memcpy(w->buf + w->pos, s, n);
    w->pos += n;
    w->buf[w->pos] = '\0';
}

static void sw_puts(str_writer_t *w, const char *s)
{
    if (!s) {
        w->err = -EINVAL;
        return;
    }
    sw_putn(w, s, strlen(s));
}

static void sw_put_u64(str_writer_t *w, uint64_t v)
{
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) {
        w->err = -EIO;
        return;
    }
    sw_putn(w, tmp, (size_t)n);
}

static void sw_put_xml_escaped(str_writer_t *w, const char *s)
{
    if (!s) {
        w->err = -EINVAL;
        return;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        if (*p < 0x20u || *p == 0x7Fu) {
            w->err = -EINVAL;
            return;
        }
        switch (*p) {
        case '&':  sw_puts(w, "&amp;");  break;
        case '<':  sw_puts(w, "&lt;");   break;
        case '>':  sw_puts(w, "&gt;");   break;
        case '"':  sw_puts(w, "&quot;"); break;
        case '\'': sw_puts(w, "&apos;"); break;
        default:   sw_putc(w, (char)*p); break;
        }
    }
}

/* =========================================================================
 * Self-contained FIPS 180-4 SHA-256 & RFC 1321 MD5 (GPL-2.0-only)
 * ========================================================================= */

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

static inline uint32_t rotr32(uint32_t x, unsigned int n)
{
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t rotl32(uint32_t x, unsigned int n)
{
    return (x << n) | (x >> (32u - n));
}

static inline uint32_t load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static inline void store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

typedef struct {
    uint32_t state[8];
    uint64_t total_bytes;
    uint8_t  block[64];
    size_t   block_len;
} sha256_ctx_t;

static void sha256_compress(uint32_t st[8], const uint8_t blk[64])
{
    uint32_t w[64];
    for (size_t i = 0u; i < 16u; i++) {
        w[i] = load_be32(blk + i * 4u);
    }
    for (size_t i = 16u; i < 64u; i++) {
        uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
    for (size_t i = 0u; i < 64u; i++) {
        uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + kSha256K[i] + w[i];
        uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
    modem_secure_zero(w, sizeof(w));
}

static void sha256_init(sha256_ctx_t *c)
{
    c->state[0] = 0x6a09e667u; c->state[1] = 0xbb67ae85u;
    c->state[2] = 0x3c6ef372u; c->state[3] = 0xa54ff53au;
    c->state[4] = 0x510e527fu; c->state[5] = 0x9b05688cu;
    c->state[6] = 0x1f83d9abu; c->state[7] = 0x5be0cd19u;
    c->total_bytes = 0u;
    c->block_len = 0u;
    memset(c->block, 0, sizeof(c->block));
}

static void sha256_update(sha256_ctx_t *c, const uint8_t *data, size_t len)
{
    size_t off = 0u;
    if (!data || len == 0u) {
        return;
    }
    c->total_bytes += (uint64_t)len;
    if (c->block_len > 0u) {
        size_t take = 64u - c->block_len;
        if (take > len) {
            take = len;
        }
        memcpy(c->block + c->block_len, data, take);
        c->block_len += take;
        off += take;
        if (c->block_len == 64u) {
            sha256_compress(c->state, c->block);
            c->block_len = 0u;
        }
    }
    while (len - off >= 64u) {
        sha256_compress(c->state, data + off);
        off += 64u;
    }
    if (off < len) {
        size_t rem = len - off;
        memcpy(c->block, data + off, rem);
        c->block_len = rem;
    }
}

static void sha256_final(sha256_ctx_t *c, uint8_t out[32])
{
    uint64_t bitlen = c->total_bytes * 8u;
    c->block[c->block_len++] = 0x80u;
    if (c->block_len > 56u) {
        memset(c->block + c->block_len, 0, 64u - c->block_len);
        sha256_compress(c->state, c->block);
        c->block_len = 0u;
    }
    memset(c->block + c->block_len, 0, 56u - c->block_len);
    store_be32(c->block + 56u, (uint32_t)(bitlen >> 32));
    store_be32(c->block + 60u, (uint32_t)(bitlen & 0xFFFFFFFFu));
    sha256_compress(c->state, c->block);
    for (size_t i = 0u; i < 8u; i++) {
        store_be32(out + i * 4u, c->state[i]);
    }
    modem_secure_zero(c, sizeof(*c));
}

void xcap_sha256(const uint8_t *data, size_t len, uint8_t out_digest[32])
{
    sha256_ctx_t ctx;
    if (!out_digest) {
        return;
    }
    sha256_init(&ctx);
    if (data && len > 0u) {
        sha256_update(&ctx, data, len);
    }
    sha256_final(&ctx, out_digest);
}

static const uint32_t kMd5K[64] = {
    0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu,
    0xf57c0fafu, 0x4787c62au, 0xa8304613u, 0xfd469501u,
    0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu,
    0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u,
    0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau,
    0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
    0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu,
    0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au,
    0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu,
    0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u,
    0x289b7ec6u, 0xeaa127fau, 0xd4ef3085u, 0x04881d05u,
    0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
    0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u,
    0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
    0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u,
    0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u
};

static const uint8_t kMd5Shift[64] = {
    7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,
    5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,
    4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,
    6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21
};

typedef struct {
    uint32_t state[4];
    uint64_t total_bytes;
    uint8_t  block[64];
    size_t   block_len;
} md5_ctx_t;

static void md5_compress(uint32_t st[4], const uint8_t blk[64])
{
    uint32_t m[16];
    for (size_t i = 0u; i < 16u; i++) {
        m[i] = modem_get_le32(blk + i * 4u);
    }
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    for (size_t i = 0u; i < 64u; i++) {
        uint32_t f, g;
        if (i < 16u) {
            f = (b & c) | ((~b) & d);
            g = (uint32_t)i;
        } else if (i < 32u) {
            f = (d & b) | ((~d) & c);
            g = (uint32_t)((5u * i + 1u) & 15u);
        } else if (i < 48u) {
            f = b ^ c ^ d;
            g = (uint32_t)((3u * i + 5u) & 15u);
        } else {
            f = c ^ (b | (~d));
            g = (uint32_t)((7u * i) & 15u);
        }
        uint32_t tmp = d;
        d = c;
        c = b;
        b = b + rotl32(a + f + kMd5K[i] + m[g], (unsigned int)kMd5Shift[i]);
        a = tmp;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    modem_secure_zero(m, sizeof(m));
}

static void md5_init(md5_ctx_t *c)
{
    c->state[0] = 0x67452301u;
    c->state[1] = 0xefcdab89u;
    c->state[2] = 0x98badcfeu;
    c->state[3] = 0x10325476u;
    c->total_bytes = 0u;
    c->block_len = 0u;
    memset(c->block, 0, sizeof(c->block));
}

static void md5_update(md5_ctx_t *c, const uint8_t *data, size_t len)
{
    size_t off = 0u;
    if (!data || len == 0u) {
        return;
    }
    c->total_bytes += (uint64_t)len;
    if (c->block_len > 0u) {
        size_t take = 64u - c->block_len;
        if (take > len) {
            take = len;
        }
        memcpy(c->block + c->block_len, data, take);
        c->block_len += take;
        off += take;
        if (c->block_len == 64u) {
            md5_compress(c->state, c->block);
            c->block_len = 0u;
        }
    }
    while (len - off >= 64u) {
        md5_compress(c->state, data + off);
        off += 64u;
    }
    if (off < len) {
        size_t rem = len - off;
        memcpy(c->block, data + off, rem);
        c->block_len = rem;
    }
}

static void md5_final(md5_ctx_t *c, uint8_t out[16])
{
    uint64_t bitlen = c->total_bytes * 8u;
    c->block[c->block_len++] = 0x80u;
    if (c->block_len > 56u) {
        memset(c->block + c->block_len, 0, 64u - c->block_len);
        md5_compress(c->state, c->block);
        c->block_len = 0u;
    }
    memset(c->block + c->block_len, 0, 56u - c->block_len);
    modem_put_le32(c->block + 56u, (uint32_t)(bitlen & 0xFFFFFFFFu));
    modem_put_le32(c->block + 60u, (uint32_t)(bitlen >> 32));
    md5_compress(c->state, c->block);
    for (size_t i = 0u; i < 4u; i++) {
        modem_put_le32(out + i * 4u, c->state[i]);
    }
    modem_secure_zero(c, sizeof(*c));
}

void xcap_md5(const uint8_t *data, size_t len, uint8_t out_digest[16])
{
    md5_ctx_t ctx;
    if (!out_digest) {
        return;
    }
    md5_init(&ctx);
    if (data && len > 0u) {
        md5_update(&ctx, data, len);
    }
    md5_final(&ctx, out_digest);
}

int xcap_ct_streq(const char *a, const char *b)
{
    size_t la, lb, n;
    uint8_t diff = 0u;
    if (!a || !b) {
        return -1;
    }
    la = strlen(a);
    lb = strlen(b);
    diff = (la == lb) ? 0u : 1u;
    n = (la < lb) ? la : lb;
    for (size_t i = 0u; i < n; i++) {
        diff |= (uint8_t)((unsigned char)a[i] ^ (unsigned char)b[i]);
    }
    return (diff == 0u) ? 0 : 1;
}

/* =========================================================================
 * Validation helpers (CRLF, UTF-8, Target URI, ETag)
 * ========================================================================= */

bool xcap_str_has_ctl_or_crlf(const char *s, size_t len)
{
    if (!s) {
        return len > 0u;
    }
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c == 0x7Fu) {
            return true;
        }
    }
    return false;
}

static bool str_has_ctl_or_quotes(const char *s)
{
    if (!s) {
        return true;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        if (*p < 0x20u || *p == 0x7Fu || *p == '"' || *p == '\\') {
            return true;
        }
    }
    return false;
}

static bool validate_utf8_and_xml_chars(const uint8_t *buf, size_t len)
{
    size_t i = 0u;
    while (i < len) {
        uint8_t b0 = buf[i];
        if (b0 < 0x80u) {
            if (b0 == 0x00u || b0 == 0x7Fu ||
                (b0 < 0x20u && b0 != 0x09u && b0 != 0x0Au && b0 != 0x0Du)) {
                return false;
            }
            i += 1u;
        } else if ((b0 & 0xE0u) == 0xC0u) {
            if (i + 1u >= len) {
                return false;
            }
            uint8_t b1 = buf[i + 1u];
            if ((b1 & 0xC0u) != 0x80u) {
                return false;
            }
            uint32_t cp = ((uint32_t)(b0 & 0x1Fu) << 6) | (uint32_t)(b1 & 0x3Fu);
            if (cp < 0x80u) {
                return false; /* overlong */
            }
            i += 2u;
        } else if ((b0 & 0xF0u) == 0xE0u) {
            if (i + 2u >= len) {
                return false;
            }
            uint8_t b1 = buf[i + 1u], b2 = buf[i + 2u];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) {
                return false;
            }
            uint32_t cp = ((uint32_t)(b0 & 0x0Fu) << 12)
                        | ((uint32_t)(b1 & 0x3Fu) << 6)
                        | (uint32_t)(b2 & 0x3Fu);
            if (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu) ||
                cp == 0xFFFEu || cp == 0xFFFFu) {
                return false;
            }
            i += 3u;
        } else if ((b0 & 0xF8u) == 0xF0u) {
            if (i + 3u >= len) {
                return false;
            }
            uint8_t b1 = buf[i + 1u], b2 = buf[i + 2u], b3 = buf[i + 3u];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) {
                return false;
            }
            uint32_t cp = ((uint32_t)(b0 & 0x07u) << 18)
                        | ((uint32_t)(b1 & 0x3Fu) << 12)
                        | ((uint32_t)(b2 & 0x3Fu) << 6)
                        | (uint32_t)(b3 & 0x3Fu);
            if (cp < 0x10000u || cp > 0x10FFFFu) {
                return false;
            }
            i += 4u;
        } else {
            return false;
        }
    }
    return true;
}

static bool is_http_tchar(unsigned char c)
{
    if (is_ascii_alnum(c)) {
        return true;
    }
    switch (c) {
    case '!': case '#': case '$': case '%': case '&': case '\'': case '*':
    case '+': case '-': case '.': case '^': case '_': case '`':  case '|':
    case '~':
        return true;
    default:
        return false;
    }
}

static bool validate_ipv4_quad(const char *s, size_t len)
{
    size_t pos = 0u;
    for (unsigned int oct = 0u; oct < 4u; oct++) {
        if (oct > 0u) {
            if (pos >= len || s[pos] != '.') {
                return false;
            }
            pos++;
        }
        size_t start = pos;
        uint32_t val = 0u;
        while (pos < len && is_ascii_digit((unsigned char)s[pos])) {
            val = val * 10u + (uint32_t)(s[pos] - '0');
            if (val > 255u) {
                return false;
            }
            pos++;
        }
        size_t dlen = pos - start;
        if (dlen == 0u || dlen > 3u || (dlen > 1u && s[start] == '0')) {
            return false;
        }
    }
    return pos == len;
}

static bool validate_ipv6_inner(const char *s, size_t len)
{
    size_t pos = 0u;
    unsigned int groups = 0u;
    bool seen_dcolon = false;

    if (len < 2u || len > 45u) {
        return false;
    }
    if (s[0] == ':') {
        if (s[1] != ':') {
            return false; /* leading single ':' invalid */
        }
        seen_dcolon = true;
        pos = 2u;
        if (pos == len) {
            return true; /* "::" */
        }
    }
    while (pos < len) {
        if (groups >= 8u) {
            return false;
        }
        /* Check if remaining segment is an embedded IPv4 dotted quad */
        const char *dot = (const char *)memchr(s + pos, '.', len - pos);
        const char *col = (const char *)memchr(s + pos, ':', len - pos);
        if (dot && (!col || dot < col)) {
            if (col != NULL || groups > 6u) {
                return false;
            }
            if (!validate_ipv4_quad(s + pos, len - pos)) {
                return false;
            }
            groups += 2u;
            pos = len;
            break;
        }
        size_t gstart = pos;
        while (pos < len && hex_val((unsigned char)s[pos]) >= 0) {
            pos++;
        }
        size_t glen = pos - gstart;
        if (glen == 0u || glen > 4u) {
            return false;
        }
        groups++;
        if (pos == len) {
            break;
        }
        if (s[pos] != ':') {
            return false;
        }
        pos++;
        if (pos == len) {
            return false; /* trailing single ':' invalid */
        }
        if (s[pos] == ':') {
            if (seen_dcolon) {
                return false;
            }
            seen_dcolon = true;
            pos++;
            if (pos == len) {
                break; /* trailing "::" */
            }
        }
    }
    return seen_dcolon ? (groups < 8u) : (groups == 8u);
}

static bool validate_host(const char *host, size_t len)
{
    if (!host || len == 0u || len >= XCAP_MAX_HOST_LEN) {
        return false;
    }
    if (host[0] == '[') {
        if (len < 4u || host[len - 1u] != ']') {
            return false;
        }
        return validate_ipv6_inner(host + 1u, len - 2u);
    }
    if (len > 253u || host[0] == '.' || host[0] == '-' ||
        host[len - 1u] == '-' || host[len - 1u] == '.') {
        return false;
    }
    size_t label_len = 0u;
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)host[i];
        if (c == '.') {
            if (label_len == 0u || label_len > 63u || host[i - 1u] == '-') {
                return false;
            }
            label_len = 0u;
            continue;
        }
        if (!(is_ascii_alnum(c) || c == '-')) {
            return false;
        }
        if (label_len == 0u && c == '-') {
            return false;
        }
        label_len++;
        if (label_len > 63u) {
            return false;
        }
    }
    return label_len > 0u && label_len <= 63u;
}

static bool validate_port_slice(const char *s, size_t len, uint16_t *out_port)
{
    char pbuf[16];
    uint64_t pv = 0u;
    if (!s || len == 0u || len >= sizeof(pbuf) || s[0] == '0') {
        return false;
    }
    memcpy(pbuf, s, len);
    pbuf[len] = '\0';
    if (modem_parse_u64_range(pbuf, 1u, 65535u, &pv) != 0) {
        return false;
    }
    if (out_port) {
        *out_port = (uint16_t)pv;
    }
    return true;
}

static bool validate_rule_id(const char *id)
{
    size_t len;
    if (!id || id[0] == '\0') {
        return false;
    }
    len = strnlen(id, XCAP_MAX_RULE_ID_LEN);
    if (len == 0u || len >= XCAP_MAX_RULE_ID_LEN) {
        return false;
    }
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)id[i];
        if (c <= 0x20u || c >= 0x7Fu || c == '<' || c == '>' || c == '"' || c == '\'' || c == '&') {
            return false;
        }
    }
    return true;
}

bool xcap_validate_target_uri(const char *uri)
{
    size_t len;
    size_t body_off;
    if (!uri || uri[0] == '\0') {
        return false;
    }
    len = strnlen(uri, XCAP_MAX_TARGET_LEN);
    if (len == 0u || len >= XCAP_MAX_TARGET_LEN) {
        return false;
    }
    if (strncmp(uri, "tel:", 4u) == 0) {
        body_off = 4u;
        if (len <= body_off) {
            return false;
        }
        bool has_phone_digit = false;
        bool in_params = false;
        for (size_t i = body_off; i < len; i++) {
            unsigned char c = (unsigned char)uri[i];
            if (c == ';') {
                if (i == body_off || i + 1u >= len || uri[i + 1u] == ';' || uri[i + 1u] == '=') {
                    return false;
                }
                in_params = true;
            } else if (!in_params) {
                if (c == '+') {
                    if (i != body_off) {
                        return false;
                    }
                } else if (is_ascii_digit(c)) {
                    has_phone_digit = true;
                } else if (!(c == '-' || c == '.' || c == '(' || c == ')')) {
                    return false;
                }
            } else {
                if (c == '+') {
                    if (uri[i - 1u] != '=') {
                        return false;
                    }
                } else if (!(is_ascii_alnum(c) || c == '-' || c == '.' ||
                             c == '(' || c == ')' || c == '=')) {
                    return false;
                }
            }
        }
        return has_phone_digit;
    }
    if (strncmp(uri, "sip:", 4u) == 0) {
        body_off = 4u;
    } else if (strncmp(uri, "sips:", 5u) == 0) {
        body_off = 5u;
    } else {
        return false;
    }
    if (len <= body_off || uri[body_off] == ';') {
        return false;
    }
    bool saw_at = false;
    size_t at_pos = 0u;
    for (size_t i = body_off; i < len; i++) {
        unsigned char c = (unsigned char)uri[i];
        if (c <= 0x20u || c >= 0x7Fu || c == '<' || c == '>' || c == '"' || c == '\'' ||
            c == '\\' || c == '/' || c == '#' || c == '?') {
            return false;
        }
        if (c == '%') {
            if (i + 2u >= len) {
                return false;
            }
            int hi = hex_val((unsigned char)uri[i + 1u]);
            int lo = hex_val((unsigned char)uri[i + 2u]);
            if (hi < 0 || lo < 0) {
                return false;
            }
            unsigned char dec = (unsigned char)((hi << 4) | lo);
            if (dec < 0x20u || dec == 0x7Fu) {
                return false; /* forbid encoded NUL/CRLF/CTL inside SIP URI */
            }
            i += 2u;
            continue;
        }
        if (c == ';') {
            if (i + 1u >= len || uri[i + 1u] == ';' || uri[i + 1u] == '@' || uri[i + 1u] == '=') {
                return false;
            }
        }
        if (c == '@') {
            if (saw_at || i == body_off || i + 1u >= len) {
                return false;
            }
            saw_at = true;
            at_pos = i;
        }
    }
    /* Validate RFC 3261 host[:port] portion strictly */
    size_t hp_start = saw_at ? (at_pos + 1u) : body_off;
    const char *semi = (const char *)memchr(uri + hp_start, ';', len - hp_start);
    size_t hp_len = semi ? (size_t)(semi - (uri + hp_start)) : (len - hp_start);
    if (hp_len == 0u) {
        return false;
    }
    const char *hp = uri + hp_start;
    if (hp[0] == '[') {
        const char *rb = (const char *)memchr(hp, ']', hp_len);
        if (!rb) {
            return false;
        }
        size_t hlen = (size_t)(rb - hp) + 1u;
        if (!validate_host(hp, hlen)) {
            return false;
        }
        if (hlen < hp_len) {
            if (hp[hlen] != ':' || !validate_port_slice(hp + hlen + 1u, hp_len - hlen - 1u, NULL)) {
                return false;
            }
        }
    } else {
        const char *col = (const char *)memchr(hp, ':', hp_len);
        size_t hlen = col ? (size_t)(col - hp) : hp_len;
        if (!validate_host(hp, hlen)) {
            return false;
        }
        if (col && !validate_port_slice(col + 1u, hp_len - hlen - 1u, NULL)) {
            return false;
        }
    }
    return true;
}

bool xcap_validate_etag(const char *etag, bool allow_star, bool *out_weak)
{
    size_t len;
    bool weak = false;
    size_t start = 0u;
    if (out_weak) {
        *out_weak = false;
    }
    if (!etag || etag[0] == '\0') {
        return false;
    }
    len = strnlen(etag, XCAP_MAX_ETAG_LEN);
    if (len == 0u || len >= XCAP_MAX_ETAG_LEN) {
        return false;
    }
    if (allow_star && strcmp(etag, "*") == 0) {
        return true;
    }
    if (len >= 4u && etag[0] == 'W' && etag[1] == '/') {
        weak = true;
        start = 2u;
    }
    if (len - start < 2u || etag[start] != '"' || etag[len - 1u] != '"') {
        return false;
    }
    /* RFC 7232 etagc = %x21 / %x23-7E / obs-text (strictly reject CTL, space, DQUOTE, '\\') */
    for (size_t i = start + 1u; i + 1u < len; i++) {
        unsigned char c = (unsigned char)etag[i];
        if (c < 0x21u || c == '"' || c == '\\' || c == 0x7Fu) {
            return false;
        }
    }
    if (out_weak) {
        *out_weak = weak;
    }
    return true;
}

/* =========================================================================
 * Single-pass XML entity decoder (zero re-expansion, XXE-safe)
 * ========================================================================= */

static int encode_utf8_cp(uint32_t cp, char *out, size_t cap, size_t *out_n)
{
    if (cp <= 0x7Fu) {
        if (cap < 1u) {
            return -E2BIG;
        }
        out[0] = (char)cp;
        *out_n = 1u;
        return 0;
    }
    if (cp <= 0x7FFu) {
        if (cap < 2u) {
            return -E2BIG;
        }
        out[0] = (char)(0xC0u | (cp >> 6));
        out[1] = (char)(0x80u | (cp & 0x3Fu));
        *out_n = 2u;
        return 0;
    }
    if (cp <= 0xFFFFu) {
        if (cap < 3u) {
            return -E2BIG;
        }
        out[0] = (char)(0xE0u | (cp >> 12));
        out[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        out[2] = (char)(0x80u | (cp & 0x3Fu));
        *out_n = 3u;
        return 0;
    }
    if (cp <= 0x10FFFFu) {
        if (cap < 4u) {
            return -E2BIG;
        }
        out[0] = (char)(0xF0u | (cp >> 18));
        out[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
        out[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        out[3] = (char)(0x80u | (cp & 0x3Fu));
        *out_n = 4u;
        return 0;
    }
    return -EBADMSG;
}

static int decode_xml_entity(const char *src, size_t len, size_t *consumed,
                             char out[4], size_t *out_n)
{
    size_t semi = 1u;
    while (semi < len && semi <= 12u && src[semi] != ';') {
        semi++;
    }
    if (semi >= len || src[semi] != ';' || semi < 2u) {
        return -EBADMSG;
    }
    const char *body = src + 1u;
    size_t blen = semi - 1u;
    *consumed = semi + 1u;

    if (blen == 2u && memcmp(body, "lt", 2u) == 0)   { out[0] = '<';  *out_n = 1u; return 0; }
    if (blen == 2u && memcmp(body, "gt", 2u) == 0)   { out[0] = '>';  *out_n = 1u; return 0; }
    if (blen == 3u && memcmp(body, "amp", 3u) == 0)  { out[0] = '&';  *out_n = 1u; return 0; }
    if (blen == 4u && memcmp(body, "quot", 4u) == 0) { out[0] = '"';  *out_n = 1u; return 0; }
    if (blen == 4u && memcmp(body, "apos", 4u) == 0) { out[0] = '\''; *out_n = 1u; return 0; }

    if (body[0] == '#') {
        uint32_t cp = 0u;
        size_t i = 1u;
        if (blen >= 2u && body[1] == 'x') {
            i = 2u;
            if (i >= blen) {
                return -EBADMSG;
            }
            for (; i < blen; i++) {
                int hv = hex_val((unsigned char)body[i]);
                if (hv < 0) {
                    return -EBADMSG;
                }
                if (cp > 0x10FFFFu / 16u) {
                    return -EBADMSG;
                }
                cp = (cp * 16u) + (uint32_t)hv;
                if (cp > 0x10FFFFu) {
                    return -EBADMSG;
                }
            }
        } else {
            if (i >= blen) {
                return -EBADMSG;
            }
            for (; i < blen; i++) {
                if (!is_ascii_digit((unsigned char)body[i])) {
                    return -EBADMSG;
                }
                uint32_t d = (uint32_t)(body[i] - '0');
                if (cp > (0x10FFFFu - d) / 10u) {
                    return -EBADMSG;
                }
                cp = cp * 10u + d;
            }
        }
        /* Reject NUL, illegal XML 1.0 controls, DEL, UTF-16 surrogates, non-chars */
        if (cp == 0u || cp == 0x7Fu ||
            (cp < 0x20u && cp != 0x09u && cp != 0x0Au && cp != 0x0Du) ||
            (cp >= 0xD800u && cp <= 0xDFFFu) ||
            cp == 0xFFFEu || cp == 0xFFFFu || cp > 0x10FFFFu) {
            return -EPERM;
        }
        return encode_utf8_cp(cp, out, 4u, out_n);
    }

    /* Any non-predefined entity (&xxe;, &lol;, etc.) is strictly forbidden */
    return -EPERM;
}

static bool is_xml_name_start(unsigned char c)
{
    return is_ascii_alpha(c) || c == '_';
}

static bool is_xml_name_char(unsigned char c)
{
    return is_ascii_alnum(c) || c == '_' || c == '-' || c == '.' || c == ':';
}

static int parse_xml_qname(const char *xml, size_t xml_len, size_t *pos,
                           char *out_full, size_t full_cap,
                           const char **out_local)
{
    size_t start = *pos;
    size_t colon_cnt = 0u;
    size_t colon_idx = 0u;

    if (start >= xml_len || !is_xml_name_start((unsigned char)xml[start])) {
        return -EBADMSG;
    }
    size_t p = start + 1u;
    while (p < xml_len && is_xml_name_char((unsigned char)xml[p])) {
        if (xml[p] == ':') {
            colon_cnt++;
            colon_idx = p - start;
            if (colon_cnt > 1u) {
                return -EBADMSG;
            }
        }
        p++;
    }
    size_t n = p - start;
    if (n >= full_cap) {
        return -E2BIG;
    }
    if (colon_cnt == 1u) {
        if (colon_idx == 0u || colon_idx + 1u >= n ||
            !is_xml_name_start((unsigned char)xml[start + colon_idx + 1u])) {
            return -EBADMSG;
        }
    }
    memcpy(out_full, xml + start, n);
    out_full[n] = '\0';
    *pos = p;
    if (out_local) {
        *out_local = (colon_cnt == 1u) ? (out_full + colon_idx + 1u) : out_full;
    }
    return 0;
}

typedef struct {
    char name[XCAP_MAX_ATTR_NAME_LEN];
    char val[XCAP_MAX_ATTR_VAL_LEN];
} xml_attr_t;

static const char *find_attr(const xml_attr_t *attrs, size_t count, const char *name)
{
    for (size_t i = 0u; i < count; i++) {
        if (strcmp(attrs[i].name, name) == 0) {
            return attrs[i].val;
        }
    }
    return NULL;
}

static int parse_xml_bool(const char *s, bool *out)
{
    if (!s || !out) {
        return -EINVAL;
    }
    if (strcmp(s, "true") == 0) {
        *out = true;
        return 0;
    }
    if (strcmp(s, "false") == 0) {
        *out = false;
        return 0;
    }
    return -EBADMSG;
}

static void trim_ascii_ws(char *s)
{
    size_t len = strlen(s);
    size_t start = 0u;
    while (start < len && is_ascii_ws((unsigned char)s[start])) {
        start++;
    }
    size_t end = len;
    while (end > start && is_ascii_ws((unsigned char)s[end - 1u])) {
        end--;
    }
    if (start > 0u && end > start) {
        memmove(s, s + start, end - start);
    }
    s[end - start] = '\0';
}

/* =========================================================================
 * simservs XML iterative parser state
 * ========================================================================= */

typedef enum {
    SVC_NONE = 0,
    SVC_CDIV = 1,
    SVC_CW   = 2,
    SVC_OIP  = 3,
    SVC_OIR  = 4,
    SVC_TIP  = 5,
    SVC_TIR  = 6,
    SVC_ICB  = 7,
    SVC_OCB  = 8
} active_svc_t;

typedef struct {
    char   full_name[XCAP_MAX_TAG_NAME_LEN];
    size_t local_off;
    bool   capture_text;
    bool   known_container;
    bool   known_empty;
    char   text[XCAP_MAX_TEXT_LEN];
    size_t text_len;
} xml_frame_t;

typedef struct {
    xcap_simservs_t *doc;
    xml_frame_t      stack[XCAP_MAX_DEPTH];
    size_t           depth;
    uint32_t         node_count;
    uint32_t         max_depth;
    active_svc_t     cur_svc;
    bool             svc_has_ruleset;
    bool             in_ruleset;
    bool             in_rule;
    bool             rule_has_conditions;
    bool             rule_has_actions;
    bool             rule_has_media;
    bool             rule_has_deactivated;
    bool             in_conditions;
    bool             in_actions;
    bool             cdiv_has_forward_to;
    bool             in_forward_to;
    bool             bar_has_identity;
    bool             in_identity;
    /* Staging for current CDIV rule */
    xcap_cdiv_rule_t cur_cdiv_rule;
    int              cdiv_cond_mask; /* bit0=busy, bit1=no-answer, bit2=not-reachable */
    bool             cdiv_has_target;
    /* Staging for current ICB/OCB rule */
    xcap_barring_rule_t cur_bar_rule;
    bool                bar_has_allow;
} simservs_parser_t;

static const char *frame_local(const xml_frame_t *f)
{
    return f->full_name + f->local_off;
}

static int simservs_on_start(simservs_parser_t *p, xml_frame_t *fr,
                             const xml_attr_t *attrs, size_t attr_cnt)
{
    const char *loc = frame_local(fr);
    bool active_val = true;
    const char *act_str = find_attr(attrs, attr_cnt, "active");

    /* Forbid child elements inside simple text leaf or empty marker elements */
    if (p->depth >= 2u) {
        const xml_frame_t *parent = &p->stack[p->depth - 2u];
        if (parent->capture_text || parent->known_empty) {
            return -EBADMSG;
        }
    }

    if (p->depth == 1u) {
        if (strcmp(loc, "simservs") != 0) {
            return -EBADMSG;
        }
        fr->known_container = true;
        return 0;
    }

    if (p->depth == 2u) {
        p->svc_has_ruleset = false;
        if (act_str && parse_xml_bool(act_str, &active_val) != 0) {
            return -EBADMSG;
        }
        if (strcmp(loc, "communication-diversion") == 0) {
            if (p->doc->cdiv.present) {
                return -EBADMSG;
            }
            p->doc->cdiv.present = true;
            p->doc->cdiv.active = active_val;
            p->cur_svc = SVC_CDIV;
            fr->known_container = true;
        } else if (strcmp(loc, "communication-waiting") == 0) {
            if (p->doc->cw.present) {
                return -EBADMSG;
            }
            p->doc->cw.present = true;
            p->doc->cw.active = active_val;
            p->cur_svc = SVC_CW;
            fr->known_empty = true;
        } else if (strcmp(loc, "originating-identity-presentation") == 0) {
            if (p->doc->oip.present) {
                return -EBADMSG;
            }
            p->doc->oip.present = true;
            p->doc->oip.active = active_val;
            p->cur_svc = SVC_OIP;
            fr->known_empty = true;
        } else if (strcmp(loc, "originating-identity-presentation-restriction") == 0) {
            if (p->doc->oir.present) {
                return -EBADMSG;
            }
            p->doc->oir.present = true;
            p->doc->oir.active = active_val;
            p->cur_svc = SVC_OIR;
            fr->known_container = true;
        } else if (strcmp(loc, "terminating-identity-presentation") == 0) {
            if (p->doc->tip.present) {
                return -EBADMSG;
            }
            p->doc->tip.present = true;
            p->doc->tip.active = active_val;
            p->cur_svc = SVC_TIP;
            fr->known_empty = true;
        } else if (strcmp(loc, "terminating-identity-presentation-restriction") == 0) {
            if (p->doc->tir.present) {
                return -EBADMSG;
            }
            p->doc->tir.present = true;
            p->doc->tir.active = active_val;
            p->cur_svc = SVC_TIR;
            fr->known_container = true;
        } else if (strcmp(loc, "incoming-communication-barring") == 0) {
            if (p->doc->icb.present) {
                return -EBADMSG;
            }
            p->doc->icb.present = true;
            p->doc->icb.active = active_val;
            p->cur_svc = SVC_ICB;
            fr->known_container = true;
        } else if (strcmp(loc, "outgoing-communication-barring") == 0) {
            if (p->doc->ocb.present) {
                return -EBADMSG;
            }
            p->doc->ocb.present = true;
            p->doc->ocb.active = active_val;
            p->cur_svc = SVC_OCB;
            fr->known_container = true;
        } else {
            p->cur_svc = SVC_NONE;
        }
        return 0;
    }

    if (p->depth == 3u) {
        if ((p->cur_svc == SVC_OIR || p->cur_svc == SVC_TIR) &&
            strcmp(loc, "default-behaviour") == 0) {
            fr->capture_text = true;
            return 0;
        }
        if (p->cur_svc == SVC_CDIV &&
            (strcmp(loc, "NoReplyTimer") == 0 || strcmp(loc, "no-reply-timer") == 0)) {
            if (p->doc->cdiv.has_no_reply_timer) {
                return -EBADMSG;
            }
            fr->capture_text = true;
            return 0;
        }
        if ((p->cur_svc == SVC_CDIV || p->cur_svc == SVC_ICB || p->cur_svc == SVC_OCB) &&
            strcmp(loc, "ruleset") == 0) {
            if (p->svc_has_ruleset) {
                return -EBADMSG;
            }
            p->svc_has_ruleset = true;
            p->in_ruleset = true;
            fr->known_container = true;
            return 0;
        }
        return 0;
    }

    if (p->depth == 4u && p->in_ruleset && strcmp(loc, "rule") == 0) {
        const char *rid = find_attr(attrs, attr_cnt, "id");
        if (!validate_rule_id(rid)) {
            return -EBADMSG;
        }
        p->in_rule = true;
        p->rule_has_conditions = false;
        p->rule_has_actions = false;
        p->rule_has_media = false;
        p->rule_has_deactivated = false;
        p->cdiv_has_forward_to = false;
        p->bar_has_identity = false;
        fr->known_container = true;
        if (p->cur_svc == SVC_CDIV) {
            memset(&p->cur_cdiv_rule, 0, sizeof(p->cur_cdiv_rule));
            p->cur_cdiv_rule.present = true;
            p->cur_cdiv_rule.active = true;
            p->cur_cdiv_rule.media = XCAP_MEDIA_ALL;
            (void)modem_copy_str(p->cur_cdiv_rule.id, sizeof(p->cur_cdiv_rule.id), rid);
            p->cdiv_cond_mask = 0;
            p->cdiv_has_target = false;
        } else if (p->cur_svc == SVC_ICB || p->cur_svc == SVC_OCB) {
            memset(&p->cur_bar_rule, 0, sizeof(p->cur_bar_rule));
            p->cur_bar_rule.active = true;
            p->cur_bar_rule.allow = false;
            p->cur_bar_rule.media = XCAP_MEDIA_ALL;
            (void)modem_copy_str(p->cur_bar_rule.id, sizeof(p->cur_bar_rule.id), rid);
            p->bar_has_allow = false;
        }
        return 0;
    }

    if (p->depth == 5u && p->in_rule) {
        if (strcmp(loc, "conditions") == 0) {
            if (p->rule_has_conditions) {
                return -EBADMSG;
            }
            p->rule_has_conditions = true;
            p->in_conditions = true;
            fr->known_container = true;
        } else if (strcmp(loc, "actions") == 0) {
            if (p->rule_has_actions) {
                return -EBADMSG;
            }
            p->rule_has_actions = true;
            p->in_actions = true;
            fr->known_container = true;
        }
        return 0;
    }

    if (p->depth == 6u && p->in_rule && p->in_conditions) {
        if (p->cur_svc == SVC_CDIV) {
            if (strcmp(loc, "busy") == 0) {
                if ((p->cdiv_cond_mask & 1) != 0) return -EBADMSG;
                p->cdiv_cond_mask |= 1;
                fr->known_empty = true;
            } else if (strcmp(loc, "no-answer") == 0) {
                if ((p->cdiv_cond_mask & 2) != 0) return -EBADMSG;
                p->cdiv_cond_mask |= 2;
                fr->known_empty = true;
            } else if (strcmp(loc, "not-reachable") == 0) {
                if ((p->cdiv_cond_mask & 4) != 0) return -EBADMSG;
                p->cdiv_cond_mask |= 4;
                fr->known_empty = true;
            } else if (strcmp(loc, "rule-deactivated") == 0) {
                if (p->rule_has_deactivated) return -EBADMSG;
                p->rule_has_deactivated = true;
                p->cur_cdiv_rule.active = false;
                fr->known_empty = true;
            } else if (strcmp(loc, "media") == 0) {
                if (p->rule_has_media) return -EBADMSG;
                p->rule_has_media = true;
                fr->capture_text = true;
            }
        } else if (p->cur_svc == SVC_ICB || p->cur_svc == SVC_OCB) {
            if (strcmp(loc, "anonymous") == 0) {
                if (p->cur_bar_rule.cond_anonymous) return -EBADMSG;
                p->cur_bar_rule.cond_anonymous = true;
                fr->known_empty = true;
            } else if (strcmp(loc, "roaming") == 0) {
                if (p->cur_bar_rule.cond_roaming) return -EBADMSG;
                p->cur_bar_rule.cond_roaming = true;
                fr->known_empty = true;
            } else if (strcmp(loc, "international") == 0) {
                if (p->cur_bar_rule.cond_international) return -EBADMSG;
                p->cur_bar_rule.cond_international = true;
                fr->known_empty = true;
            } else if (strcmp(loc, "international-exHC") == 0) {
                if (p->cur_bar_rule.cond_international_ex_hc) return -EBADMSG;
                p->cur_bar_rule.cond_international_ex_hc = true;
                fr->known_empty = true;
            } else if (strcmp(loc, "rule-deactivated") == 0) {
                if (p->rule_has_deactivated) return -EBADMSG;
                p->rule_has_deactivated = true;
                p->cur_bar_rule.active = false;
                fr->known_empty = true;
            } else if (strcmp(loc, "identity") == 0) {
                if (p->bar_has_identity) return -EBADMSG;
                p->bar_has_identity = true;
                p->in_identity = true;
                fr->known_container = true;
            } else if (strcmp(loc, "media") == 0) {
                if (p->rule_has_media) return -EBADMSG;
                p->rule_has_media = true;
                fr->capture_text = true;
            }
        }
        return 0;
    }

    if (p->depth == 7u && p->in_rule && p->in_conditions && p->in_identity &&
        (p->cur_svc == SVC_ICB || p->cur_svc == SVC_OCB) &&
        strcmp(loc, "one") == 0) {
        if (p->cur_bar_rule.has_identity) {
            return -EBADMSG;
        }
        const char *id_uri = find_attr(attrs, attr_cnt, "id");
        if (!xcap_validate_target_uri(id_uri)) {
            return -EBADMSG;
        }
        p->cur_bar_rule.has_identity = true;
        fr->known_empty = true;
        return modem_copy_str(p->cur_bar_rule.identity, sizeof(p->cur_bar_rule.identity), id_uri);
    }

    if (p->depth == 6u && p->in_rule && p->in_actions) {
        if (p->cur_svc == SVC_CDIV && strcmp(loc, "forward-to") == 0) {
            if (p->cdiv_has_forward_to) {
                return -EBADMSG;
            }
            p->cdiv_has_forward_to = true;
            p->in_forward_to = true;
            fr->known_container = true;
        } else if ((p->cur_svc == SVC_ICB || p->cur_svc == SVC_OCB) &&
                   strcmp(loc, "allow") == 0) {
            if (p->bar_has_allow) {
                return -EBADMSG;
            }
            fr->capture_text = true;
        }
        return 0;
    }

    if (p->depth == 7u && p->cur_svc == SVC_CDIV && p->in_forward_to) {
        if (strcmp(loc, "target") == 0 ||
            strcmp(loc, "notify-caller") == 0 ||
            strcmp(loc, "notify-served-user") == 0 ||
            strcmp(loc, "reveal-identity-to-caller") == 0) {
            fr->capture_text = true;
        }
    }
    return 0;
}

static int parse_media_str(const char *s, xcap_media_t *out)
{
    if (strcmp(s, "audio") == 0) {
        *out = XCAP_MEDIA_AUDIO;
        return 0;
    }
    if (strcmp(s, "video") == 0) {
        *out = XCAP_MEDIA_VIDEO;
        return 0;
    }
    return -EBADMSG;
}

static int simservs_on_end(simservs_parser_t *p, xml_frame_t *fr)
{
    const char *loc = frame_local(fr);
    if (fr->capture_text) {
        trim_ascii_ws(fr->text);
    }

    if (p->depth == 2u) {
        p->cur_svc = SVC_NONE;
        return 0;
    }

    if (p->depth == 3u) {
        if ((p->cur_svc == SVC_OIR || p->cur_svc == SVC_TIR) &&
            strcmp(loc, "default-behaviour") == 0) {
            xcap_id_restriction_t *ir = (p->cur_svc == SVC_OIR) ? &p->doc->oir : &p->doc->tir;
            if (ir->default_behaviour != XCAP_BEHAVIOUR_UNSPECIFIED) {
                return -EBADMSG;
            }
            if (strcmp(fr->text, "presentation-restricted") == 0) {
                ir->default_behaviour = XCAP_BEHAVIOUR_RESTRICTED;
            } else if (strcmp(fr->text, "presentation-not-restricted") == 0) {
                ir->default_behaviour = XCAP_BEHAVIOUR_NOT_RESTRICTED;
            } else {
                return -EBADMSG;
            }
        } else if (p->cur_svc == SVC_CDIV &&
                   (strcmp(loc, "NoReplyTimer") == 0 || strcmp(loc, "no-reply-timer") == 0)) {
            uint64_t tv = 0u;
            if (modem_parse_u64_range(fr->text, XCAP_NO_REPLY_TIMER_MIN,
                                      XCAP_NO_REPLY_TIMER_MAX, &tv) != 0) {
                return -EBADMSG;
            }
            p->doc->cdiv.has_no_reply_timer = true;
            p->doc->cdiv.no_reply_timer_sec = (uint16_t)tv;
        } else if (p->in_ruleset && strcmp(loc, "ruleset") == 0) {
            p->in_ruleset = false;
        }
        return 0;
    }

    if (p->depth == 4u && p->in_rule && strcmp(loc, "rule") == 0) {
        p->in_rule = false;
        if (p->cur_svc == SVC_CDIV) {
            xcap_cdiv_kind_t kind;
            switch (p->cdiv_cond_mask) {
            case 0: kind = XCAP_CDIV_CFU;   break;
            case 1: kind = XCAP_CDIV_CFB;   break;
            case 2: kind = XCAP_CDIV_CFNRY; break;
            case 4: kind = XCAP_CDIV_CFNRC; break;
            default: return -EBADMSG; /* contradictory multi-condition rule */
            }
            if (p->doc->cdiv.rules[kind].present) {
                return -EBADMSG; /* duplicate CDIV rule kind */
            }
            for (int k = 0; k < XCAP_CDIV_COUNT; k++) {
                if (p->doc->cdiv.rules[k].present &&
                    strcmp(p->doc->cdiv.rules[k].id, p->cur_cdiv_rule.id) == 0) {
                    return -EBADMSG; /* duplicate CDIV rule id (RFC 4745 xs:ID) */
                }
            }
            if (p->cur_cdiv_rule.active && !p->cdiv_has_target) {
                return -EBADMSG; /* active forward rule must specify valid target */
            }
            p->doc->cdiv.rules[kind] = p->cur_cdiv_rule;
        } else if (p->cur_svc == SVC_ICB || p->cur_svc == SVC_OCB) {
            xcap_barring_t *bar = (p->cur_svc == SVC_ICB) ? &p->doc->icb : &p->doc->ocb;
            for (size_t i = 0u; i < bar->rule_count; i++) {
                if (strcmp(bar->rules[i].id, p->cur_bar_rule.id) == 0) {
                    return -EBADMSG; /* duplicate rule id */
                }
            }
            if (bar->rule_count >= XCAP_MAX_BARRING_RULES) {
                return -E2BIG;
            }
            bar->rules[bar->rule_count++] = p->cur_bar_rule;
        }
        return 0;
    }

    if (p->depth == 5u && p->in_rule) {
        if (strcmp(loc, "conditions") == 0) {
            p->in_conditions = false;
        } else if (strcmp(loc, "actions") == 0) {
            p->in_actions = false;
        }
        return 0;
    }

    if (p->depth == 6u && p->in_rule) {
        if (p->in_conditions) {
            if (strcmp(loc, "identity") == 0) {
                p->in_identity = false;
            } else if (strcmp(loc, "media") == 0) {
                xcap_media_t m = XCAP_MEDIA_ALL;
                if (parse_media_str(fr->text, &m) != 0) {
                    return -EBADMSG;
                }
                if (p->cur_svc == SVC_CDIV) {
                    p->cur_cdiv_rule.media = m;
                } else {
                    p->cur_bar_rule.media = m;
                }
            }
        } else if (p->in_actions) {
            if (p->cur_svc == SVC_CDIV && strcmp(loc, "forward-to") == 0) {
                p->in_forward_to = false;
                if (!p->cdiv_has_target) {
                    return -EBADMSG; /* TS 24.604 XSD: forward-to requires <target> */
                }
            } else if ((p->cur_svc == SVC_ICB || p->cur_svc == SVC_OCB) &&
                       strcmp(loc, "allow") == 0) {
                bool bv = false;
                if (p->bar_has_allow || parse_xml_bool(fr->text, &bv) != 0) {
                    return -EBADMSG;
                }
                p->cur_bar_rule.allow = bv;
                p->bar_has_allow = true;
            }
        }
        return 0;
    }

    if (p->depth == 7u && p->cur_svc == SVC_CDIV && p->in_forward_to && fr->capture_text) {
        if (strcmp(loc, "target") == 0) {
            if (p->cdiv_has_target || !xcap_validate_target_uri(fr->text)) {
                return -EBADMSG;
            }
            p->cdiv_has_target = true;
            return modem_copy_str(p->cur_cdiv_rule.target, sizeof(p->cur_cdiv_rule.target),
                                  fr->text);
        }
        bool bv = false;
        if (parse_xml_bool(fr->text, &bv) != 0) {
            return -EBADMSG;
        }
        if (strcmp(loc, "notify-caller") == 0) {
            if (p->cur_cdiv_rule.has_notify_caller) return -EBADMSG;
            p->cur_cdiv_rule.has_notify_caller = true;
            p->cur_cdiv_rule.notify_caller = bv;
        } else if (strcmp(loc, "notify-served-user") == 0) {
            if (p->cur_cdiv_rule.has_notify_served_user) return -EBADMSG;
            p->cur_cdiv_rule.has_notify_served_user = true;
            p->cur_cdiv_rule.notify_served_user = bv;
        } else if (strcmp(loc, "reveal-identity-to-caller") == 0) {
            if (p->cur_cdiv_rule.has_reveal_id_to_caller) return -EBADMSG;
            p->cur_cdiv_rule.has_reveal_id_to_caller = true;
            p->cur_cdiv_rule.reveal_id_to_caller = bv;
        }
    }
    return 0;
}

void xcap_simservs_init(xcap_simservs_t *doc)
{
    if (!doc) {
        return;
    }
    memset(doc, 0, sizeof(*doc));
}

int xcap_simservs_parse(const char *xml, size_t xml_len, xcap_simservs_t *out_doc)
{
    simservs_parser_t *p = NULL;
    size_t pos = 0u;
    bool root_seen = false;
    bool root_closed = false;
    int rc = 0;

    if (!xml || !out_doc || xml_len == 0u) {
        return -EINVAL;
    }
    if (xml_len > XCAP_MAX_XML_BYTES) {
        return -E2BIG;
    }
    if (bufs_overlap(xml, xml_len, out_doc, sizeof(*out_doc))) {
        return -EINVAL;
    }
    if (!validate_utf8_and_xml_chars((const uint8_t *)xml, xml_len)) {
        return -EBADMSG;
    }

    xcap_simservs_init(out_doc);

    /* Optional UTF-8 BOM at offset 0 */
    if (xml_len >= 3u &&
        (uint8_t)xml[0] == 0xEFu && (uint8_t)xml[1] == 0xBBu && (uint8_t)xml[2] == 0xBFu) {
        pos = 3u;
    }

    /* Optional single <?xml version="1.0" [encoding="UTF-8"] [standalone="yes"|"no"]?> */
    if (xml_len - pos >= 5u && memcmp(xml + pos, "<?xml", 5u) == 0 &&
        (xml_len - pos == 5u || is_ascii_ws((unsigned char)xml[pos + 5u]))) {
        size_t q = pos + 5u;
        bool closed = false;
        bool got_ver = false, got_enc = false, got_sa = false;
        for (;;) {
            bool ws = false;
            while (q < xml_len && is_ascii_ws((unsigned char)xml[q])) {
                ws = true;
                q++;
            }
            if (q + 1u < xml_len && xml[q] == '?' && xml[q + 1u] == '>') {
                q += 2u;
                closed = true;
                break;
            }
            if (!ws || q >= xml_len) {
                return -EBADMSG;
            }
            char kname[32];
            if (parse_xml_qname(xml, xml_len, &q, kname, sizeof(kname), NULL) != 0) {
                return -EBADMSG;
            }
            while (q < xml_len && is_ascii_ws((unsigned char)xml[q])) {
                q++;
            }
            if (q >= xml_len || xml[q] != '=') {
                return -EBADMSG;
            }
            q++;
            while (q < xml_len && is_ascii_ws((unsigned char)xml[q])) {
                q++;
            }
            if (q >= xml_len || (xml[q] != '"' && xml[q] != '\'')) {
                return -EBADMSG;
            }
            char qt = xml[q++];
            size_t vs = q;
            while (q < xml_len && xml[q] != qt) {
                if (xml[q] == '<' || xml[q] == '?' || xml[q] == '>') {
                    return -EBADMSG;
                }
                q++;
            }
            if (q >= xml_len || xml[q] != qt) {
                return -EBADMSG;
            }
            size_t vl = q - vs;
            q++;
            if (strcmp(kname, "version") == 0) {
                if (got_ver || got_enc || got_sa || vl != 3u || memcmp(xml + vs, "1.0", 3u) != 0) {
                    return -EBADMSG;
                }
                got_ver = true;
            } else if (strcmp(kname, "encoding") == 0) {
                if (!got_ver || got_enc || got_sa) {
                    return -EBADMSG;
                }
                if (!ascii_ieq_n(xml + vs, vl, "UTF-8")) {
                    return -ENOTSUP;
                }
                got_enc = true;
            } else if (strcmp(kname, "standalone") == 0) {
                if (!got_ver || got_sa ||
                    !((vl == 3u && memcmp(xml + vs, "yes", 3u) == 0) ||
                      (vl == 2u && memcmp(xml + vs, "no", 2u) == 0))) {
                    return -EBADMSG;
                }
                got_sa = true;
            } else {
                return -EBADMSG;
            }
        }
        if (!closed || !got_ver) {
            return -EBADMSG;
        }
        pos = q;
    }

    p = (simservs_parser_t *)calloc(1u, sizeof(*p));
    if (!p) {
        return -ENOMEM;
    }
    p->doc = out_doc;

    while (pos < xml_len) {
        if (xml[pos] == '<') {
            if (pos + 1u >= xml_len) {
                rc = -EBADMSG;
                goto fail;
            }
            /* XML Comment <!-- ... --> */
            if (xml_len - pos >= 4u && memcmp(xml + pos, "<!--", 4u) == 0) {
                size_t c = pos + 4u;
                bool closed = false;
                while (c + 2u < xml_len) {
                    if (xml[c] == '-' && xml[c + 1u] == '-') {
                        if (xml[c + 2u] == '>') {
                            c += 3u;
                            closed = true;
                            break;
                        }
                        rc = -EBADMSG; /* '--' forbidden inside XML 1.0 comment */
                        goto fail;
                    }
                    c++;
                }
                if (!closed) {
                    rc = -EBADMSG;
                    goto fail;
                }
                pos = c;
                continue;
            }
            /* Reject ALL <! declarations (<!DOCTYPE, <!ENTITY, <!ELEMENT, <![CDATA[, etc.) */
            if (xml[pos + 1u] == '!') {
                rc = -EPERM;
                goto fail;
            }
            /* Reject any other <? processing instruction (incl. duplicate <?xml) */
            if (xml[pos + 1u] == '?') {
                rc = -EPERM;
                goto fail;
            }
            /* Closing tag </name> */
            if (xml[pos + 1u] == '/') {
                char close_name[XCAP_MAX_TAG_NAME_LEN];
                pos += 2u;
                rc = parse_xml_qname(xml, xml_len, &pos, close_name, sizeof(close_name), NULL);
                if (rc != 0) {
                    goto fail;
                }
                while (pos < xml_len && is_ascii_ws((unsigned char)xml[pos])) {
                    pos++;
                }
                if (pos >= xml_len || xml[pos] != '>') {
                    rc = -EBADMSG;
                    goto fail;
                }
                pos++;
                if (p->depth == 0u || strcmp(p->stack[p->depth - 1u].full_name, close_name) != 0) {
                    rc = -EBADMSG;
                    goto fail;
                }
                rc = simservs_on_end(p, &p->stack[p->depth - 1u]);
                if (rc != 0) {
                    goto fail;
                }
                p->depth--;
                if (p->depth == 0u) {
                    root_closed = true;
                }
                continue;
            }
            /* Opening / self-closing tag */
            if (root_closed) {
                rc = -EBADMSG; /* multiple root elements */
                goto fail;
            }
            if (p->node_count >= XCAP_MAX_NODES) {
                rc = -E2BIG;
                goto fail;
            }
            if (p->depth >= XCAP_MAX_DEPTH) {
                rc = -E2BIG;
                goto fail;
            }
            pos++; /* skip '<' */
            xml_frame_t *fr = &p->stack[p->depth];
            memset(fr, 0, sizeof(*fr));
            const char *loc = NULL;
            rc = parse_xml_qname(xml, xml_len, &pos, fr->full_name, sizeof(fr->full_name), &loc);
            if (rc != 0) {
                goto fail;
            }
            fr->local_off = (size_t)(loc - fr->full_name);

            xml_attr_t attrs[XCAP_MAX_ATTRS_PER_TAG];
            size_t attr_cnt = 0u;
            bool self_close = false;

            for (;;) {
                bool saw_ws = false;
                while (pos < xml_len && is_ascii_ws((unsigned char)xml[pos])) {
                    saw_ws = true;
                    pos++;
                }
                if (pos >= xml_len) {
                    rc = -EBADMSG;
                    goto fail;
                }
                if (xml[pos] == '>') {
                    pos++;
                    break;
                }
                if (xml[pos] == '/') {
                    if (pos + 1u >= xml_len || xml[pos + 1u] != '>') {
                        rc = -EBADMSG;
                        goto fail;
                    }
                    self_close = true;
                    pos += 2u;
                    break;
                }
                if (!saw_ws) {
                    rc = -EBADMSG; /* whitespace required before attribute */
                    goto fail;
                }
                if (attr_cnt >= XCAP_MAX_ATTRS_PER_TAG) {
                    rc = -E2BIG;
                    goto fail;
                }
                xml_attr_t *at = &attrs[attr_cnt];
                memset(at, 0, sizeof(*at));
                rc = parse_xml_qname(xml, xml_len, &pos, at->name, sizeof(at->name), NULL);
                if (rc != 0) {
                    goto fail;
                }
                for (size_t k = 0u; k < attr_cnt; k++) {
                    if (strcmp(attrs[k].name, at->name) == 0) {
                        rc = -EBADMSG; /* duplicate attribute */
                        goto fail;
                    }
                }
                while (pos < xml_len && is_ascii_ws((unsigned char)xml[pos])) {
                    pos++;
                }
                if (pos >= xml_len || xml[pos] != '=') {
                    rc = -EBADMSG;
                    goto fail;
                }
                pos++;
                while (pos < xml_len && is_ascii_ws((unsigned char)xml[pos])) {
                    pos++;
                }
                if (pos >= xml_len || (xml[pos] != '"' && xml[pos] != '\'')) {
                    rc = -EBADMSG;
                    goto fail;
                }
                char quote = xml[pos++];
                size_t vlen = 0u;
                while (pos < xml_len && xml[pos] != quote) {
                    if (xml[pos] == '<') {
                        rc = -EBADMSG;
                        goto fail;
                    }
                    if (xml[pos] == '&') {
                        char dec[4];
                        size_t cons = 0u, dn = 0u;
                        rc = decode_xml_entity(xml + pos, xml_len - pos, &cons, dec, &dn);
                        if (rc != 0) {
                            goto fail;
                        }
                        if (vlen + dn >= sizeof(at->val)) {
                            rc = -E2BIG;
                            goto fail;
                        }
                        memcpy(at->val + vlen, dec, dn);
                        vlen += dn;
                        pos += cons;
                    } else {
                        if (vlen + 1u >= sizeof(at->val)) {
                            rc = -E2BIG;
                            goto fail;
                        }
                        at->val[vlen++] = xml[pos++];
                    }
                }
                if (pos >= xml_len || xml[pos] != quote) {
                    rc = -EBADMSG;
                    goto fail;
                }
                pos++; /* skip closing quote */
                at->val[vlen] = '\0';
                /* Reject CRLF / control characters inside attribute values */
                if (xcap_str_has_ctl_or_crlf(at->val, vlen)) {
                    rc = -EPERM;
                    goto fail;
                }
                attr_cnt++;
            }

            p->node_count++;
            p->depth++;
            if (p->depth > p->max_depth) {
                p->max_depth = (uint32_t)p->depth;
            }
            root_seen = true;

            rc = simservs_on_start(p, fr, attrs, attr_cnt);
            if (rc != 0) {
                goto fail;
            }
            if (self_close) {
                rc = simservs_on_end(p, fr);
                if (rc != 0) {
                    goto fail;
                }
                p->depth--;
                if (p->depth == 0u) {
                    root_closed = true;
                }
            }
        } else {
            /* Character data up to next '<' */
            size_t seg_start = pos;
            while (pos < xml_len && xml[pos] != '<') {
                if (pos + 2u < xml_len && xml[pos] == ']' && xml[pos + 1u] == ']' &&
                    xml[pos + 2u] == '>') {
                    rc = -EBADMSG; /* literal ']]>' prohibited in XML 1.0 text */
                    goto fail;
                }
                if (p->depth == 0u) {
                    if (!is_ascii_ws((unsigned char)xml[pos])) {
                        rc = -EBADMSG;
                        goto fail;
                    }
                    pos++;
                    continue;
                }
                xml_frame_t *top = &p->stack[p->depth - 1u];
                if (xml[pos] == '&') {
                    char dec[4];
                    size_t cons = 0u, dn = 0u;
                    rc = decode_xml_entity(xml + pos, xml_len - pos, &cons, dec, &dn);
                    if (rc != 0) {
                        goto fail;
                    }
                    if (top->capture_text) {
                        if (top->text_len + dn >= sizeof(top->text)) {
                            rc = -E2BIG;
                            goto fail;
                        }
                        memcpy(top->text + top->text_len, dec, dn);
                        top->text_len += dn;
                        top->text[top->text_len] = '\0';
                    } else if (top->known_container || top->known_empty) {
                        for (size_t di = 0u; di < dn; di++) {
                            if (!is_ascii_ws((unsigned char)dec[di])) {
                                rc = -EBADMSG;
                                goto fail;
                            }
                        }
                    }
                    pos += cons;
                } else {
                    if (top->capture_text) {
                        if (top->text_len + 1u >= sizeof(top->text)) {
                            rc = -E2BIG;
                            goto fail;
                        }
                        top->text[top->text_len++] = xml[pos];
                        top->text[top->text_len] = '\0';
                    } else if ((top->known_container || top->known_empty) &&
                               !is_ascii_ws((unsigned char)xml[pos])) {
                        rc = -EBADMSG;
                        goto fail;
                    }
                    pos++;
                }
            }
            (void)seg_start;
        }
    }

    if (!root_seen || !root_closed || p->depth != 0u) {
        rc = -EBADMSG;
        goto fail;
    }

    out_doc->parsed_node_count = p->node_count;
    out_doc->max_depth_seen = p->max_depth;
    free(p);
    return 0;

fail:
    free(p);
    xcap_simservs_init(out_doc);
    return rc;
}

/* =========================================================================
 * Canonical simservs XML generator
 * ========================================================================= */

static int emit_barring_block(str_writer_t *w, const char *elem_name, const xcap_barring_t *b)
{
    if (!b->present) {
        return 0;
    }
    if (b->rule_count > XCAP_MAX_BARRING_RULES) {
        return -EINVAL;
    }
    for (size_t i = 0u; i < b->rule_count; i++) {
        if (!validate_rule_id(b->rules[i].id)) {
            return -EINVAL;
        }
        for (size_t j = 0u; j < i; j++) {
            if (strcmp(b->rules[i].id, b->rules[j].id) == 0) {
                return -EINVAL;
            }
        }
        if (b->rules[i].has_identity && !xcap_validate_target_uri(b->rules[i].identity)) {
            return -EINVAL;
        }
        if (b->rules[i].media != XCAP_MEDIA_ALL &&
            b->rules[i].media != XCAP_MEDIA_AUDIO &&
            b->rules[i].media != XCAP_MEDIA_VIDEO) {
            return -EINVAL;
        }
    }
    sw_puts(w, "  <");
    sw_puts(w, elem_name);
    sw_puts(w, " active=\"");
    sw_puts(w, b->active ? "true" : "false");
    if (b->rule_count == 0u) {
        sw_puts(w, "\"/>\n");
        return w->err;
    }
    sw_puts(w, "\">\n    <cp:ruleset>\n");
    for (size_t i = 0u; i < b->rule_count; i++) {
        const xcap_barring_rule_t *r = &b->rules[i];
        sw_puts(w, "      <cp:rule id=\"");
        sw_put_xml_escaped(w, r->id);
        sw_puts(w, "\">\n        <cp:conditions>\n");
        if (!r->active) {
            sw_puts(w, "          <rule-deactivated/>\n");
        }
        if (r->cond_anonymous) {
            sw_puts(w, "          <anonymous/>\n");
        }
        if (r->cond_roaming) {
            sw_puts(w, "          <roaming/>\n");
        }
        if (r->cond_international) {
            sw_puts(w, "          <international/>\n");
        }
        if (r->cond_international_ex_hc) {
            sw_puts(w, "          <international-exHC/>\n");
        }
        if (r->media == XCAP_MEDIA_AUDIO) {
            sw_puts(w, "          <media>audio</media>\n");
        } else if (r->media == XCAP_MEDIA_VIDEO) {
            sw_puts(w, "          <media>video</media>\n");
        }
        if (r->has_identity) {
            sw_puts(w, "          <cp:identity><cp:one id=\"");
            sw_put_xml_escaped(w, r->identity);
            sw_puts(w, "\"/></cp:identity>\n");
        }
        sw_puts(w, "        </cp:conditions>\n        <cp:actions>\n          <allow>");
        sw_puts(w, r->allow ? "true" : "false");
        sw_puts(w, "</allow>\n        </cp:actions>\n      </cp:rule>\n");
    }
    sw_puts(w, "    </cp:ruleset>\n  </");
    sw_puts(w, elem_name);
    sw_puts(w, ">\n");
    return w->err;
}

static int emit_id_restriction(str_writer_t *w, const char *elem_name,
                               const xcap_id_restriction_t *ir)
{
    if (!ir->present) {
        return 0;
    }
    if (ir->default_behaviour != XCAP_BEHAVIOUR_UNSPECIFIED &&
        ir->default_behaviour != XCAP_BEHAVIOUR_RESTRICTED &&
        ir->default_behaviour != XCAP_BEHAVIOUR_NOT_RESTRICTED) {
        return -EINVAL;
    }
    sw_puts(w, "  <");
    sw_puts(w, elem_name);
    sw_puts(w, " active=\"");
    sw_puts(w, ir->active ? "true" : "false");
    if (ir->default_behaviour == XCAP_BEHAVIOUR_UNSPECIFIED) {
        sw_puts(w, "\"/>\n");
        return w->err;
    }
    sw_puts(w, "\">\n    <default-behaviour>");
    sw_puts(w, (ir->default_behaviour == XCAP_BEHAVIOUR_RESTRICTED)
               ? "presentation-restricted" : "presentation-not-restricted");
    sw_puts(w, "</default-behaviour>\n  </");
    sw_puts(w, elem_name);
    sw_puts(w, ">\n");
    return w->err;
}

int xcap_simservs_build(const xcap_simservs_t *doc, char *out_buf, size_t out_cap,
                        size_t *out_len)
{
    str_writer_t w;
    int rc;

    if (!doc || !out_buf || out_cap == 0u) {
        return -EINVAL;
    }
    if (bufs_overlap(doc, sizeof(*doc), out_buf, out_cap)) {
        return -EINVAL;
    }

    sw_init(&w, out_buf, out_cap);
    sw_puts(&w, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    sw_puts(&w, "<simservs xmlns=\"" XCAP_NS_SIMSERVS "\" xmlns:cp=\"" XCAP_NS_COMMON_POLICY "\">\n");

    if (doc->cdiv.present) {
        bool has_any_rule = false;
        if (doc->cdiv.has_no_reply_timer &&
            (doc->cdiv.no_reply_timer_sec < XCAP_NO_REPLY_TIMER_MIN ||
             doc->cdiv.no_reply_timer_sec > XCAP_NO_REPLY_TIMER_MAX)) {
            out_buf[0] = '\0';
            return -EINVAL;
        }
        for (int k = 0; k < XCAP_CDIV_COUNT; k++) {
            const xcap_cdiv_rule_t *r = &doc->cdiv.rules[k];
            if (!r->present) {
                continue;
            }
            has_any_rule = true;
            if (!validate_rule_id(r->id)) {
                out_buf[0] = '\0';
                return -EINVAL;
            }
            for (int j = 0; j < k; j++) {
                if (doc->cdiv.rules[j].present &&
                    strcmp(doc->cdiv.rules[j].id, r->id) == 0) {
                    out_buf[0] = '\0';
                    return -EINVAL;
                }
            }
            if (r->active && !xcap_validate_target_uri(r->target)) {
                out_buf[0] = '\0';
                return -EINVAL;
            }
            if (!r->active && r->target[0] != '\0' && !xcap_validate_target_uri(r->target)) {
                out_buf[0] = '\0';
                return -EINVAL;
            }
            if (r->target[0] == '\0' &&
                (r->has_notify_caller || r->has_notify_served_user || r->has_reveal_id_to_caller)) {
                out_buf[0] = '\0';
                return -EINVAL;
            }
            if (r->media != XCAP_MEDIA_ALL && r->media != XCAP_MEDIA_AUDIO &&
                r->media != XCAP_MEDIA_VIDEO) {
                out_buf[0] = '\0';
                return -EINVAL;
            }
        }
        sw_puts(&w, "  <communication-diversion active=\"");
        sw_puts(&w, doc->cdiv.active ? "true" : "false");
        if (!doc->cdiv.has_no_reply_timer && !has_any_rule) {
            sw_puts(&w, "\"/>\n");
        } else {
            sw_puts(&w, "\">\n");
            if (doc->cdiv.has_no_reply_timer) {
                sw_puts(&w, "    <NoReplyTimer>");
                sw_put_u64(&w, doc->cdiv.no_reply_timer_sec);
                sw_puts(&w, "</NoReplyTimer>\n");
            }
            if (has_any_rule) {
                sw_puts(&w, "    <cp:ruleset>\n");
                for (int k = 0; k < XCAP_CDIV_COUNT; k++) {
                    const xcap_cdiv_rule_t *r = &doc->cdiv.rules[k];
                    if (!r->present) {
                        continue;
                    }
                    sw_puts(&w, "      <cp:rule id=\"");
                    sw_put_xml_escaped(&w, r->id);
                    sw_puts(&w, "\">\n        <cp:conditions>\n");
                    if (!r->active) {
                        sw_puts(&w, "          <rule-deactivated/>\n");
                    }
                    if (k == XCAP_CDIV_CFB) {
                        sw_puts(&w, "          <busy/>\n");
                    } else if (k == XCAP_CDIV_CFNRY) {
                        sw_puts(&w, "          <no-answer/>\n");
                    } else if (k == XCAP_CDIV_CFNRC) {
                        sw_puts(&w, "          <not-reachable/>\n");
                    }
                    if (r->media == XCAP_MEDIA_AUDIO) {
                        sw_puts(&w, "          <media>audio</media>\n");
                    } else if (r->media == XCAP_MEDIA_VIDEO) {
                        sw_puts(&w, "          <media>video</media>\n");
                    }
                    sw_puts(&w, "        </cp:conditions>\n        <cp:actions>\n");
                    if (r->target[0] != '\0') {
                        sw_puts(&w, "          <forward-to>\n            <target>");
                        sw_put_xml_escaped(&w, r->target);
                        sw_puts(&w, "</target>\n");
                        if (r->has_notify_caller) {
                            sw_puts(&w, "            <notify-caller>");
                            sw_puts(&w, r->notify_caller ? "true" : "false");
                            sw_puts(&w, "</notify-caller>\n");
                        }
                        if (r->has_notify_served_user) {
                            sw_puts(&w, "            <notify-served-user>");
                            sw_puts(&w, r->notify_served_user ? "true" : "false");
                            sw_puts(&w, "</notify-served-user>\n");
                        }
                        if (r->has_reveal_id_to_caller) {
                            sw_puts(&w, "            <reveal-identity-to-caller>");
                            sw_puts(&w, r->reveal_id_to_caller ? "true" : "false");
                            sw_puts(&w, "</reveal-identity-to-caller>\n");
                        }
                        sw_puts(&w, "          </forward-to>\n");
                    }
                    sw_puts(&w, "        </cp:actions>\n      </cp:rule>\n");
                }
                sw_puts(&w, "    </cp:ruleset>\n");
            }
            sw_puts(&w, "  </communication-diversion>\n");
        }
    }

    if (doc->cw.present) {
        sw_puts(&w, "  <communication-waiting active=\"");
        sw_puts(&w, doc->cw.active ? "true" : "false");
        sw_puts(&w, "\"/>\n");
    }
    if (doc->oip.present) {
        sw_puts(&w, "  <originating-identity-presentation active=\"");
        sw_puts(&w, doc->oip.active ? "true" : "false");
        sw_puts(&w, "\"/>\n");
    }
    rc = emit_id_restriction(&w, "originating-identity-presentation-restriction", &doc->oir);
    if (rc != 0) {
        out_buf[0] = '\0';
        return rc;
    }
    if (doc->tip.present) {
        sw_puts(&w, "  <terminating-identity-presentation active=\"");
        sw_puts(&w, doc->tip.active ? "true" : "false");
        sw_puts(&w, "\"/>\n");
    }
    rc = emit_id_restriction(&w, "terminating-identity-presentation-restriction", &doc->tir);
    if (rc != 0) {
        out_buf[0] = '\0';
        return rc;
    }
    rc = emit_barring_block(&w, "incoming-communication-barring", &doc->icb);
    if (rc != 0) {
        out_buf[0] = '\0';
        return rc;
    }
    rc = emit_barring_block(&w, "outgoing-communication-barring", &doc->ocb);
    if (rc != 0) {
        out_buf[0] = '\0';
        return rc;
    }

    sw_puts(&w, "</simservs>\n");
    if (w.err != 0) {
        out_buf[0] = '\0';
        return w.err;
    }
    if (w.pos > XCAP_MAX_XML_BYTES) {
        out_buf[0] = '\0';
        return -E2BIG;
    }
    if (out_len) {
        *out_len = w.pos;
    }
    return 0;
}

static bool barring_equal(const xcap_barring_t *a, const xcap_barring_t *b)
{
    if (a->present != b->present) {
        return false;
    }
    if (!a->present) {
        return true;
    }
    if (a->active != b->active || a->rule_count != b->rule_count) {
        return false;
    }
    for (size_t i = 0u; i < a->rule_count; i++) {
        const xcap_barring_rule_t *ra = &a->rules[i];
        const xcap_barring_rule_t *rb = &b->rules[i];
        if (strcmp(ra->id, rb->id) != 0 ||
            ra->active != rb->active || ra->allow != rb->allow ||
            ra->cond_anonymous != rb->cond_anonymous ||
            ra->cond_roaming != rb->cond_roaming ||
            ra->cond_international != rb->cond_international ||
            ra->cond_international_ex_hc != rb->cond_international_ex_hc ||
            ra->has_identity != rb->has_identity ||
            (ra->has_identity && strcmp(ra->identity, rb->identity) != 0) ||
            ra->media != rb->media) {
            return false;
        }
    }
    return true;
}

bool xcap_simservs_equal(const xcap_simservs_t *a, const xcap_simservs_t *b)
{
    if (!a || !b) {
        return false;
    }
    if (a->cdiv.present != b->cdiv.present) {
        return false;
    }
    if (a->cdiv.present) {
        if (a->cdiv.active != b->cdiv.active ||
            a->cdiv.has_no_reply_timer != b->cdiv.has_no_reply_timer ||
            (a->cdiv.has_no_reply_timer &&
             a->cdiv.no_reply_timer_sec != b->cdiv.no_reply_timer_sec)) {
            return false;
        }
        for (int k = 0; k < XCAP_CDIV_COUNT; k++) {
            const xcap_cdiv_rule_t *ra = &a->cdiv.rules[k];
            const xcap_cdiv_rule_t *rb = &b->cdiv.rules[k];
            if (ra->present != rb->present) {
                return false;
            }
            if (!ra->present) {
                continue;
            }
            if (ra->active != rb->active || strcmp(ra->id, rb->id) != 0 ||
                strcmp(ra->target, rb->target) != 0 || ra->media != rb->media ||
                ra->has_notify_caller != rb->has_notify_caller ||
                (ra->has_notify_caller && ra->notify_caller != rb->notify_caller) ||
                ra->has_notify_served_user != rb->has_notify_served_user ||
                (ra->has_notify_served_user && ra->notify_served_user != rb->notify_served_user) ||
                ra->has_reveal_id_to_caller != rb->has_reveal_id_to_caller ||
                (ra->has_reveal_id_to_caller &&
                 ra->reveal_id_to_caller != rb->reveal_id_to_caller)) {
                return false;
            }
        }
    }
    if (a->cw.present != b->cw.present || (a->cw.present && a->cw.active != b->cw.active)) {
        return false;
    }
    if (a->oip.present != b->oip.present || (a->oip.present && a->oip.active != b->oip.active)) {
        return false;
    }
    if (a->oir.present != b->oir.present ||
        (a->oir.present && (a->oir.active != b->oir.active ||
                            a->oir.default_behaviour != b->oir.default_behaviour))) {
        return false;
    }
    if (a->tip.present != b->tip.present || (a->tip.present && a->tip.active != b->tip.active)) {
        return false;
    }
    if (a->tir.present != b->tir.present ||
        (a->tir.present && (a->tir.active != b->tir.active ||
                            a->tir.default_behaviour != b->tir.default_behaviour))) {
        return false;
    }
    return barring_equal(&a->icb, &b->icb) && barring_equal(&a->ocb, &b->ocb);
}

/* =========================================================================
 * RFC 4825 XCAP URI Codec & Percent-Encoding Validator
 * ========================================================================= */

static bool is_rfc3986_unreserved(unsigned char c)
{
    return is_ascii_alnum(c) || c == '-' || c == '.' || c == '_' || c == '~';
}

static bool validate_simple_segment(const char *s, size_t len)
{
    if (!s || len == 0u) {
        return false;
    }
    if ((len == 1u && s[0] == '.') ||
        (len == 2u && s[0] == '.' && s[1] == '.') ||
        (len == 2u && s[0] == '~' && s[1] == '~')) {
        return false;
    }
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(is_ascii_alnum(c) || c == '-' || c == '.' || c == '_' || c == '~')) {
            return false;
        }
    }
    return true;
}

static bool validate_root_prefix(const char *prefix)
{
    size_t len;
    if (!prefix || prefix[0] == '\0') {
        return true; /* optional */
    }
    len = strnlen(prefix, XCAP_MAX_PREFIX_LEN);
    if (len >= XCAP_MAX_PREFIX_LEN || prefix[0] == '/' || prefix[len - 1u] == '/') {
        return false;
    }
    size_t pos = 0u;
    while (pos < len) {
        const char *sl = (const char *)memchr(prefix + pos, '/', len - pos);
        size_t slen = sl ? (size_t)(sl - (prefix + pos)) : (len - pos);
        if (!validate_simple_segment(prefix + pos, slen)) {
            return false;
        }
        pos += slen + (sl ? 1u : 0u);
    }
    return true;
}

static bool validate_node_selector(const char *ns, size_t len)
{
    if (!ns || len == 0u) {
        return true;
    }
    if (len >= XCAP_MAX_NODE_SEL_LEN || ns[0] == '/' || ns[len - 1u] == '/') {
        return false;
    }
    size_t seg_start = 0u;
    for (size_t i = 0u; i <= len; i++) {
        unsigned char c = (i < len) ? (unsigned char)ns[i] : '/';
        if (c == '/') {
            size_t slen = i - seg_start;
            if (slen == 0u) {
                return false; /* reject '//' */
            }
            if ((slen == 1u && ns[seg_start] == '.') ||
                (slen == 2u && ns[seg_start] == '.' && ns[seg_start + 1u] == '.') ||
                (slen == 2u && ns[seg_start] == '~' && ns[seg_start + 1u] == '~')) {
                return false; /* reject '.', '..', and duplicate '~~' separator */
            }
            seg_start = i + 1u;
            continue;
        }
        if (c <= 0x20u || c >= 0x7Fu || c == '\\' || c == '?' || c == '#' ||
            c == '<' || c == '>') {
            return false;
        }
        if (c == '%') {
            if (i + 2u >= len) {
                return false;
            }
            int hi = hex_val((unsigned char)ns[i + 1u]);
            int lo = hex_val((unsigned char)ns[i + 2u]);
            if (hi < 0 || lo < 0) {
                return false;
            }
            unsigned char dec = (unsigned char)((hi << 4) | lo);
            /* Forbid encoded traversal, slashes, NUL, CRLF, controls, and double-encoding '%' */
            if (dec < 0x20u || dec == 0x7Fu || dec == '.' || dec == '/' ||
                dec == '\\' || dec == '%') {
                return false;
            }
            i += 2u;
        }
    }
    return true;
}

static bool validate_ns_bindings(const char *q, size_t len)
{
    if (!q || len == 0u) {
        return true;
    }
    if (len >= XCAP_MAX_NS_BIND_LEN) {
        return false;
    }
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)q[i];
        if (c <= 0x20u || c >= 0x7Fu || c == '#' || c == '\\' || c == '<' || c == '>') {
            return false;
        }
        if (c == '%') {
            if (i + 2u >= len) {
                return false;
            }
            int hi = hex_val((unsigned char)q[i + 1u]);
            int lo = hex_val((unsigned char)q[i + 2u]);
            if (hi < 0 || lo < 0) {
                return false;
            }
            unsigned char dec = (unsigned char)((hi << 4) | lo);
            if (dec < 0x20u || dec == 0x7Fu) {
                return false;
            }
            i += 2u;
        }
    }
    return true;
}

int xcap_pct_encode_xui(const char *xui, char *out_buf, size_t out_cap, size_t *out_len)
{
    static const char kHexUp[17] = "0123456789ABCDEF";
    str_writer_t w;
    size_t len;

    if (!xui || !out_buf || out_cap == 0u) {
        return -EINVAL;
    }
    len = strnlen(xui, XCAP_MAX_XUI_LEN);
    if (len == 0u || len >= XCAP_MAX_XUI_LEN) {
        return (len == 0u) ? -EINVAL : -ENAMETOOLONG;
    }
    if (bufs_overlap(xui, len + 1u, out_buf, out_cap)) {
        return -EINVAL;
    }
    if (strcmp(xui, ".") == 0 || strcmp(xui, "..") == 0 || strcmp(xui, "~~") == 0) {
        return -EPERM;
    }
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)xui[i];
        if (c <= 0x20u || c >= 0x7Fu || c == '/' || c == '\\' || c == '?' ||
            c == '#' || c == '%') {
            return -EPERM;
        }
    }
    sw_init(&w, out_buf, out_cap);
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)xui[i];
        if (is_rfc3986_unreserved(c)) {
            sw_putc(&w, (char)c);
        } else {
            char esc[3];
            esc[0] = '%';
            esc[1] = kHexUp[(c >> 4) & 0x0Fu];
            esc[2] = kHexUp[c & 0x0Fu];
            sw_putn(&w, esc, 3u);
        }
    }
    if (w.err != 0) {
        out_buf[0] = '\0';
        return w.err;
    }
    if (out_len) {
        *out_len = w.pos;
    }
    return 0;
}

int xcap_pct_decode_xui(const char *enc, size_t enc_len, char *out_buf, size_t out_cap,
                        size_t *out_len)
{
    size_t o = 0u;
    if (!enc || !out_buf || out_cap == 0u || enc_len == 0u) {
        return -EINVAL;
    }
    if (bufs_overlap(enc, enc_len, out_buf, out_cap)) {
        return -EINVAL;
    }
    for (size_t i = 0u; i < enc_len; i++) {
        unsigned char c = (unsigned char)enc[i];
        if (c <= 0x20u || c >= 0x7Fu || c == '/' || c == '\\' || c == '?' || c == '#') {
            out_buf[0] = '\0';
            return -EPERM;
        }
        if (c == '%') {
            if (i + 2u >= enc_len) {
                out_buf[0] = '\0';
                return -EBADMSG;
            }
            int hi = hex_val((unsigned char)enc[i + 1u]);
            int lo = hex_val((unsigned char)enc[i + 2u]);
            if (hi < 0 || lo < 0) {
                out_buf[0] = '\0';
                return -EBADMSG;
            }
            c = (unsigned char)((hi << 4) | lo);
            /* Reject encoded NUL, CRLF, control chars, slashes, backslash, double '%' */
            if (c <= 0x20u || c >= 0x7Fu || c == '/' || c == '\\' || c == '?' ||
                c == '#' || c == '%') {
                out_buf[0] = '\0';
                return -EPERM;
            }
            i += 2u;
        }
        if (o + 1u >= out_cap || o + 1u >= XCAP_MAX_XUI_LEN) {
            out_buf[0] = '\0';
            return -ENOSPC;
        }
        out_buf[o++] = (char)c;
    }
    out_buf[o] = '\0';
    if (o == 0u || strcmp(out_buf, ".") == 0 || strcmp(out_buf, "..") == 0 ||
        strcmp(out_buf, "~~") == 0) {
        out_buf[0] = '\0';
        return -EPERM;
    }
    if (out_len) {
        *out_len = o;
    }
    return 0;
}

static int write_uri_target_into(str_writer_t *w, const xcap_uri_t *uri)
{
    size_t auid_len = strnlen(uri->auid, XCAP_MAX_AUID_LEN);
    size_t doc_len = strnlen(uri->document, XCAP_MAX_DOC_LEN);
    size_t ns_len = strnlen(uri->node_selector, XCAP_MAX_NODE_SEL_LEN);
    size_t q_len = strnlen(uri->ns_bindings, XCAP_MAX_NS_BIND_LEN);

    if (!validate_root_prefix(uri->root_prefix)) {
        return -EPERM;
    }
    if (auid_len == 0u || auid_len >= XCAP_MAX_AUID_LEN ||
        !validate_simple_segment(uri->auid, auid_len)) {
        return -EINVAL;
    }
    if (doc_len == 0u || doc_len >= XCAP_MAX_DOC_LEN ||
        !validate_simple_segment(uri->document, doc_len)) {
        return -EINVAL;
    }
    if (ns_len >= XCAP_MAX_NODE_SEL_LEN || !validate_node_selector(uri->node_selector, ns_len)) {
        return -EPERM;
    }
    if (q_len >= XCAP_MAX_NS_BIND_LEN || !validate_ns_bindings(uri->ns_bindings, q_len)) {
        return -EPERM;
    }

    sw_putc(w, '/');
    if (uri->root_prefix[0] != '\0') {
        sw_puts(w, uri->root_prefix);
        sw_putc(w, '/');
    }
    sw_putn(w, uri->auid, auid_len);
    if (uri->is_global) {
        sw_puts(w, "/global/");
    } else {
        char enc_xui[XCAP_MAX_XUI_LEN * 3u];
        size_t enc_len = 0u;
        int rc = xcap_pct_encode_xui(uri->xui, enc_xui, sizeof(enc_xui), &enc_len);
        if (rc != 0) {
            return rc;
        }
        sw_puts(w, "/users/");
        sw_putn(w, enc_xui, enc_len);
        sw_putc(w, '/');
    }
    sw_putn(w, uri->document, doc_len);
    if (ns_len > 0u) {
        sw_puts(w, "/~~/");
        sw_putn(w, uri->node_selector, ns_len);
    }
    if (q_len > 0u) {
        sw_putc(w, '?');
        sw_putn(w, uri->ns_bindings, q_len);
    }
    return w->err;
}

int xcap_uri_build_request_target(const xcap_uri_t *uri, char *out_buf, size_t out_cap,
                                  size_t *out_len)
{
    char tmp[XCAP_MAX_URI_LEN];
    str_writer_t w;
    int rc;
    if (!uri || !out_buf || out_cap == 0u) {
        return -EINVAL;
    }
    if (bufs_overlap(uri, sizeof(*uri), out_buf, out_cap)) {
        return -EINVAL;
    }
    sw_init(&w, tmp, sizeof(tmp));
    rc = write_uri_target_into(&w, uri);
    if (rc != 0) {
        out_buf[0] = '\0';
        return (rc == -ENOSPC) ? -ENAMETOOLONG : rc;
    }
    if (w.pos >= out_cap) {
        out_buf[0] = '\0';
        return -ENOSPC;
    }
    memcpy(out_buf, tmp, w.pos + 1u);
    if (out_len) {
        *out_len = w.pos;
    }
    return 0;
}

int xcap_uri_build(const xcap_uri_t *uri, char *out_buf, size_t out_cap, size_t *out_len)
{
    char tmp[XCAP_MAX_URI_LEN];
    str_writer_t w;
    size_t hlen;
    int rc;

    if (!uri || !out_buf || out_cap == 0u) {
        return -EINVAL;
    }
    if (bufs_overlap(uri, sizeof(*uri), out_buf, out_cap)) {
        return -EINVAL;
    }
    if (uri->scheme != XCAP_SCHEME_HTTP && uri->scheme != XCAP_SCHEME_HTTPS) {
        out_buf[0] = '\0';
        return -EINVAL;
    }
    hlen = strnlen(uri->host, XCAP_MAX_HOST_LEN);
    if (!validate_host(uri->host, hlen)) {
        out_buf[0] = '\0';
        return -EINVAL;
    }
    sw_init(&w, tmp, sizeof(tmp));
    sw_puts(&w, (uri->scheme == XCAP_SCHEME_HTTPS) ? "https://" : "http://");
    sw_putn(&w, uri->host, hlen);
    if (uri->port != 0u) {
        sw_putc(&w, ':');
        sw_put_u64(&w, uri->port);
    }
    rc = write_uri_target_into(&w, uri);
    if (rc != 0) {
        out_buf[0] = '\0';
        return (rc == -ENOSPC) ? -ENAMETOOLONG : rc;
    }
    if (w.pos >= out_cap) {
        out_buf[0] = '\0';
        return -ENOSPC;
    }
    memcpy(out_buf, tmp, w.pos + 1u);
    if (out_len) {
        *out_len = w.pos;
    }
    return 0;
}

int xcap_uri_parse(const char *uri_str, size_t uri_len, xcap_uri_t *out_uri)
{
    size_t pos = 0u;
    int fail_rc = -EBADMSG;
    if (!uri_str || !out_uri || uri_len == 0u) {
        return -EINVAL;
    }
    if (uri_len >= XCAP_MAX_URI_LEN) {
        return -ENAMETOOLONG;
    }
    if (bufs_overlap(uri_str, uri_len, out_uri, sizeof(*out_uri))) {
        return -EINVAL;
    }
    for (size_t i = 0u; i < uri_len; i++) {
        unsigned char c = (unsigned char)uri_str[i];
        if (c <= 0x20u || c >= 0x7Fu || c == '\\' || c == '#') {
            return -EPERM;
        }
    }

    memset(out_uri, 0, sizeof(*out_uri));
    if (uri_len > 8u && ascii_ieq_n(uri_str, 8u, "https://")) {
        out_uri->scheme = XCAP_SCHEME_HTTPS;
        pos = 8u;
    } else if (uri_len > 7u && ascii_ieq_n(uri_str, 7u, "http://")) {
        out_uri->scheme = XCAP_SCHEME_HTTP;
        pos = 7u;
    } else {
        fail_rc = -EINVAL;
        goto fail;
    }

    /* Authority ends at first '/' */
    const char *path_ptr = (const char *)memchr(uri_str + pos, '/', uri_len - pos);
    if (!path_ptr) {
        fail_rc = -EBADMSG;
        goto fail;
    }
    size_t auth_len = (size_t)(path_ptr - (uri_str + pos));
    if (auth_len == 0u || memchr(uri_str + pos, '@', auth_len) != NULL ||
        memchr(uri_str + pos, '?', auth_len) != NULL) {
        fail_rc = -EPERM;
        goto fail;
    }

    const char *auth = uri_str + pos;
    size_t host_len = auth_len;
    if (auth[0] == '[') {
        const char *rb = (const char *)memchr(auth, ']', auth_len);
        if (!rb) {
            fail_rc = -EBADMSG;
            goto fail;
        }
        host_len = (size_t)(rb - auth) + 1u;
        if (host_len < auth_len) {
            if (auth[host_len] != ':') {
                fail_rc = -EBADMSG;
                goto fail;
            }
            size_t plen = auth_len - host_len - 1u;
            if (plen == 0u || plen >= 16u || auth[host_len + 1u] == '0') {
                fail_rc = -EBADMSG;
                goto fail;
            }
            if (!validate_port_slice(auth + host_len + 1u, plen, &out_uri->port)) {
                fail_rc = -ERANGE;
                goto fail;
            }
        }
    } else {
        const char *col = (const char *)memchr(auth, ':', auth_len);
        if (col) {
            host_len = (size_t)(col - auth);
            size_t plen = auth_len - host_len - 1u;
            if (plen == 0u || plen >= 16u || col[1] == '0') {
                fail_rc = -EBADMSG;
                goto fail;
            }
            if (!validate_port_slice(col + 1u, plen, &out_uri->port)) {
                fail_rc = -ERANGE;
                goto fail;
            }
        }
    }
    if (!validate_host(auth, host_len)) {
        fail_rc = -EINVAL;
        goto fail;
    }
    memcpy(out_uri->host, auth, host_len);
    out_uri->host[host_len] = '\0';

    /* Split optional ?query */
    const char *path = path_ptr + 1u; /* skip leading '/' */
    size_t path_len = uri_len - (size_t)(path - uri_str);
    const char *qptr = (const char *)memchr(path, '?', path_len);
    if (qptr) {
        size_t qlen = path_len - (size_t)(qptr - path) - 1u;
        if (qlen == 0u || !validate_ns_bindings(qptr + 1u, qlen)) {
            fail_rc = -EPERM;
            goto fail;
        }
        memcpy(out_uri->ns_bindings, qptr + 1u, qlen);
        out_uri->ns_bindings[qlen] = '\0';
        path_len = (size_t)(qptr - path);
    }

    /* Split optional /~~/<node-selector> */
    const char *sep = NULL;
    for (size_t i = 0u; i + 4u <= path_len; i++) {
        if (memcmp(path + i, "/~~/", 4u) == 0) {
            sep = path + i;
            break;
        }
    }
    if (sep) {
        const char *ns = sep + 4u;
        size_t ns_len = path_len - (size_t)(ns - path);
        if (ns_len == 0u || !validate_node_selector(ns, ns_len)) {
            fail_rc = -EPERM;
            goto fail;
        }
        memcpy(out_uri->node_selector, ns, ns_len);
        out_uri->node_selector[ns_len] = '\0';
        path_len = (size_t)(sep - path);
    }

    /* Split document selector into segments (max 68: 64 for 127B root_prefix + 4 trailing) */
    const char *segs[68];
    size_t slens[68];
    size_t nseg = 0u;
    size_t sp = 0u;
    if (path_len == 0u || path[path_len - 1u] == '/') {
        fail_rc = -EBADMSG;
        goto fail;
    }
    while (sp < path_len) {
        if (nseg >= 68u) {
            fail_rc = -E2BIG;
            goto fail;
        }
        const char *sl = (const char *)memchr(path + sp, '/', path_len - sp);
        size_t slen = sl ? (size_t)(sl - (path + sp)) : (path_len - sp);
        if (slen == 0u) {
            fail_rc = -EPERM; /* empty segment '//' */
            goto fail;
        }
        segs[nseg] = path + sp;
        slens[nseg] = slen;
        nseg++;
        sp += slen + (sl ? 1u : 0u);
    }

    /* Locate last tree selector: "users" (nseg-3) or "global" (nseg-2) */
    size_t tree_idx = 0u;
    if (nseg >= 4u && slens[nseg - 3u] == 5u && memcmp(segs[nseg - 3u], "users", 5u) == 0) {
        out_uri->is_global = false;
        tree_idx = nseg - 3u;
        int rc = xcap_pct_decode_xui(segs[nseg - 2u], slens[nseg - 2u],
                                     out_uri->xui, sizeof(out_uri->xui), NULL);
        if (rc != 0) {
            fail_rc = rc;
            goto fail;
        }
    } else if (nseg >= 3u && slens[nseg - 2u] == 6u &&
               memcmp(segs[nseg - 2u], "global", 6u) == 0) {
        out_uri->is_global = true;
        tree_idx = nseg - 2u;
    } else {
        fail_rc = -EBADMSG;
        goto fail;
    }

    /* Document segment */
    size_t doc_len = slens[nseg - 1u];
    if (doc_len >= XCAP_MAX_DOC_LEN || !validate_simple_segment(segs[nseg - 1u], doc_len)) {
        fail_rc = -EPERM;
        goto fail;
    }
    memcpy(out_uri->document, segs[nseg - 1u], doc_len);
    out_uri->document[doc_len] = '\0';

    /* AUID segment right before users/global */
    size_t auid_idx = tree_idx - 1u;
    size_t auid_len = slens[auid_idx];
    if (auid_len >= XCAP_MAX_AUID_LEN || !validate_simple_segment(segs[auid_idx], auid_len)) {
        fail_rc = -EPERM;
        goto fail;
    }
    memcpy(out_uri->auid, segs[auid_idx], auid_len);
    out_uri->auid[auid_len] = '\0';

    /* Optional root_prefix segments [0..auid_idx) */
    if (auid_idx > 0u) {
        str_writer_t pw;
        sw_init(&pw, out_uri->root_prefix, sizeof(out_uri->root_prefix));
        for (size_t i = 0u; i < auid_idx; i++) {
            if (!validate_simple_segment(segs[i], slens[i])) {
                fail_rc = -EPERM;
                goto fail;
            }
            if (i > 0u) {
                sw_putc(&pw, '/');
            }
            sw_putn(&pw, segs[i], slens[i]);
        }
        if (pw.err != 0) {
            fail_rc = pw.err;
            goto fail;
        }
    }
    return 0;

fail:
    memset(out_uri, 0, sizeof(*out_uri));
    return fail_rc;
}

/* =========================================================================
 * HTTP Digest (RFC 7616 / RFC 2617) & 3GPP TS 33.222 GBA-U Auth Machine
 * ========================================================================= */

static void digest_hash_hex(xcap_auth_alg_t alg, const uint8_t *data, size_t len, char out_hex[65])
{
    if (alg == XCAP_AUTH_ALG_SHA256 || alg == XCAP_AUTH_ALG_SHA256_SESS) {
        uint8_t d[32];
        xcap_sha256(data, len, d);
        hex_encode_lower(d, 32u, out_hex);
        modem_secure_zero(d, sizeof(d));
    } else {
        uint8_t d[16];
        xcap_md5(data, len, d);
        hex_encode_lower(d, 16u, out_hex);
        modem_secure_zero(d, sizeof(d));
    }
}

static bool qop_list_has_auth(const char *qop_str)
{
    const char *p = qop_str;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == ',') {
            p++;
        }
        const char *st = p;
        while (*p != '\0' && *p != ',' && *p != ' ' && *p != '\t') {
            p++;
        }
        size_t n = (size_t)(p - st);
        if (n == 4u && ascii_ieq_n(st, 4u, "auth")) {
            return true;
        }
    }
    return false;
}

static int parse_kv_params(const char *s,
                           char keys[][32], char vals[][XCAP_MAX_AUTH_FIELD_LEN],
                           size_t max_pairs, size_t *out_cnt)
{
    size_t cnt = 0u;
    const char *p = s;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == ',') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        if (cnt >= max_pairs) {
            return -E2BIG;
        }
        const char *ks = p;
        while (*p != '\0' && *p != '=' && *p != ' ' && *p != '\t' && *p != ',') {
            if (!is_ascii_alnum((unsigned char)*p) && *p != '-' && *p != '_') {
                return -EBADMSG;
            }
            p++;
        }
        size_t klen = (size_t)(p - ks);
        if (klen == 0u || klen >= 32u) {
            return -EBADMSG;
        }
        memcpy(keys[cnt], ks, klen);
        keys[cnt][klen] = '\0';
        for (size_t j = 0u; j < cnt; j++) {
            if (ascii_ieq(keys[j], keys[cnt])) {
                return -EBADMSG; /* reject duplicate parameter */
            }
        }
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (*p != '=') {
            return -EBADMSG;
        }
        p++;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        size_t vlen = 0u;
        if (*p == '"') {
            p++;
            while (*p != '\0' && *p != '"') {
                if (*p == '\\') {
                    p++;
                    if (*p == '\0') {
                        return -EBADMSG;
                    }
                }
                if ((unsigned char)*p < 0x20u || (unsigned char)*p == 0x7Fu) {
                    return -EPERM;
                }
                if (vlen + 1u >= XCAP_MAX_AUTH_FIELD_LEN) {
                    return -E2BIG;
                }
                vals[cnt][vlen++] = *p++;
            }
            if (*p != '"') {
                return -EBADMSG;
            }
            p++;
        } else {
            const char *vs = p;
            while (*p != '\0' && *p != ',' && *p != ' ' && *p != '\t') {
                if (!is_http_tchar((unsigned char)*p)) {
                    return -EBADMSG;
                }
                p++;
            }
            vlen = (size_t)(p - vs);
            if (vlen == 0u || vlen >= XCAP_MAX_AUTH_FIELD_LEN) {
                return -EBADMSG;
            }
            memcpy(vals[cnt], vs, vlen);
        }
        vals[cnt][vlen] = '\0';
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (*p != '\0' && *p != ',') {
            return -EBADMSG;
        }
        if (*p == ',') {
            p++;
        }
        cnt++;
    }
    *out_cnt = cnt;
    return 0;
}

void xcap_auth_init(xcap_auth_ctx_t *ctx, xcap_auth_mode_t mode)
{
    if (!ctx) {
        return;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->state = XCAP_AUTH_STATE_INIT;
    ctx->mode = (mode == XCAP_AUTH_MODE_GBA_U) ? XCAP_AUTH_MODE_GBA_U : XCAP_AUTH_MODE_DIGEST;
    ctx->max_stale_retries = XCAP_MAX_STALE_RETRIES;
}

void xcap_auth_clear(xcap_auth_ctx_t *ctx)
{
    if (!ctx) {
        return;
    }
    modem_secure_zero(ctx, sizeof(*ctx));
}

int xcap_auth_parse_challenge(const char *hdr_val, xcap_digest_challenge_t *out_ch)
{
    char keys[12][32];
    char vals[12][XCAP_MAX_AUTH_FIELD_LEN];
    size_t cnt = 0u;
    size_t hlen;
    const char *p;

    if (!hdr_val || !out_ch) {
        return -EINVAL;
    }
    hlen = strnlen(hdr_val, XCAP_MAX_HTTP_HDR_BYTES);
    if (hlen == 0u || hlen >= XCAP_MAX_HTTP_HDR_BYTES) {
        return -EINVAL;
    }
    if (bufs_overlap(hdr_val, hlen + 1u, out_ch, sizeof(*out_ch))) {
        return -EINVAL;
    }
    if (xcap_str_has_ctl_or_crlf(hdr_val, hlen)) {
        return -EPERM;
    }
    p = hdr_val;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (strlen(p) < 7u || !ascii_ieq_n(p, 6u, "Digest") || (p[6] != ' ' && p[6] != '\t')) {
        return -ENOTSUP;
    }
    p += 7u;

    memset(out_ch, 0, sizeof(*out_ch));
    out_ch->algorithm = XCAP_AUTH_ALG_MD5; /* RFC 2617/7616 default when omitted */

    int rc = parse_kv_params(p, keys, vals, 12u, &cnt);
    if (rc != 0) {
        memset(out_ch, 0, sizeof(*out_ch));
        return rc;
    }

    bool got_realm = false, got_nonce = false;
    for (size_t i = 0u; i < cnt; i++) {
        if (ascii_ieq(keys[i], "realm")) {
            if (vals[i][0] == '\0' || str_has_ctl_or_quotes(vals[i])) {
                goto bad;
            }
            (void)modem_copy_str(out_ch->realm, sizeof(out_ch->realm), vals[i]);
            got_realm = true;
        } else if (ascii_ieq(keys[i], "nonce")) {
            if (vals[i][0] == '\0' || str_has_ctl_or_quotes(vals[i])) {
                goto bad;
            }
            (void)modem_copy_str(out_ch->nonce, sizeof(out_ch->nonce), vals[i]);
            got_nonce = true;
        } else if (ascii_ieq(keys[i], "opaque")) {
            if (str_has_ctl_or_quotes(vals[i])) {
                goto bad;
            }
            (void)modem_copy_str(out_ch->opaque, sizeof(out_ch->opaque), vals[i]);
            out_ch->has_opaque = true;
        } else if (ascii_ieq(keys[i], "domain")) {
            if (str_has_ctl_or_quotes(vals[i])) {
                goto bad;
            }
            (void)modem_copy_str(out_ch->domain, sizeof(out_ch->domain), vals[i]);
        } else if (ascii_ieq(keys[i], "qop")) {
            out_ch->qop_present = true;
            out_ch->has_qop_auth = qop_list_has_auth(vals[i]);
            if (!out_ch->has_qop_auth) {
                memset(out_ch, 0, sizeof(*out_ch));
                return -ENOTSUP;
            }
        } else if (ascii_ieq(keys[i], "stale")) {
            if (ascii_ieq(vals[i], "true")) {
                out_ch->stale = true;
            } else if (ascii_ieq(vals[i], "false")) {
                out_ch->stale = false;
            } else {
                goto bad;
            }
        } else if (ascii_ieq(keys[i], "algorithm")) {
            if (ascii_ieq(vals[i], "MD5")) {
                out_ch->algorithm = XCAP_AUTH_ALG_MD5;
            } else if (ascii_ieq(vals[i], "MD5-sess")) {
                out_ch->algorithm = XCAP_AUTH_ALG_MD5_SESS;
            } else if (ascii_ieq(vals[i], "SHA-256")) {
                out_ch->algorithm = XCAP_AUTH_ALG_SHA256;
            } else if (ascii_ieq(vals[i], "SHA-256-sess")) {
                out_ch->algorithm = XCAP_AUTH_ALG_SHA256_SESS;
            } else if (ascii_ieq(vals[i], "AKAv1-MD5")) {
                out_ch->algorithm = XCAP_AUTH_ALG_AKAV1_MD5;
            } else {
                memset(out_ch, 0, sizeof(*out_ch));
                return -ENOTSUP;
            }
        }
    }
    if (!got_realm || !got_nonce) {
        goto bad;
    }
    return 0;

bad:
    memset(out_ch, 0, sizeof(*out_ch));
    return -EBADMSG;
}

static void auth_wipe_tx_secrets(xcap_auth_ctx_t *ctx)
{
    modem_secure_zero(ctx->last_ha1_hex, sizeof(ctx->last_ha1_hex));
    modem_secure_zero(ctx->last_cnonce, sizeof(ctx->last_cnonce));
    modem_secure_zero(ctx->sess_cnonce, sizeof(ctx->sess_cnonce));
    ctx->has_last_tx = false;
    ctx->has_sess_cnonce = false;
}

static void auth_fail_wipe(xcap_auth_ctx_t *ctx)
{
    auth_wipe_tx_secrets(ctx);
    ctx->state = XCAP_AUTH_STATE_FAILED;
}

int xcap_auth_on_challenge(xcap_auth_ctx_t *ctx, const char *www_auth_val)
{
    xcap_digest_challenge_t ch;
    int rc;

    if (!ctx || !www_auth_val) {
        return -EINVAL;
    }
    rc = xcap_auth_parse_challenge(www_auth_val, &ch);
    if (rc != 0) {
        auth_fail_wipe(ctx);
        return rc;
    }
    if (ch.stale && ctx->has_last_tx) {
        if (ctx->stale_retries >= ctx->max_stale_retries) {
            auth_fail_wipe(ctx);
            return -EACCES;
        }
        ctx->stale_retries++;
        ctx->state = XCAP_AUTH_STATE_STALE_RETRY;
    } else if (!ch.stale && ctx->has_last_tx &&
               ctx->state != XCAP_AUTH_STATE_INIT) {
        /* Non-stale 401 after credentials were sent => credential failure */
        auth_fail_wipe(ctx);
        return -EACCES;
    } else {
        ctx->state = XCAP_AUTH_STATE_CHALLENGED;
    }

    ctx->challenge = ch;
    ctx->nc = 0u;
    auth_wipe_tx_secrets(ctx);
    return 0;
}

int xcap_auth_build_authorization(xcap_auth_ctx_t *ctx,
                                  const char *method,
                                  const char *request_uri,
                                  const char *username,
                                  const uint8_t *secret,
                                  size_t secret_len,
                                  const char *cnonce,
                                  char *out_hdr_val,
                                  size_t out_cap,
                                  size_t *out_len)
{
    if (!ctx || !method || !request_uri || !username || !out_hdr_val || out_cap == 0u) {
        return -EINVAL;
    }
    if (secret_len > 0u && !secret) {
        return -EINVAL;
    }
    if (secret_len > 1024u) {
        return -E2BIG;
    }
    if (ctx->state != XCAP_AUTH_STATE_CHALLENGED &&
        ctx->state != XCAP_AUTH_STATE_AUTHENTICATED &&
        ctx->state != XCAP_AUTH_STATE_STALE_RETRY) {
        return -EPERM;
    }
    if (ctx->nc == UINT32_MAX) {
        auth_fail_wipe(ctx);
        return -EOVERFLOW; /* refuse nonce-count wraparound */
    }
    if (strcmp(method, "GET") != 0 && strcmp(method, "PUT") != 0 &&
        strcmp(method, "DELETE") != 0) {
        return -EINVAL;
    }
    if (username[0] == '\0' || strlen(username) >= XCAP_MAX_AUTH_FIELD_LEN ||
        str_has_ctl_or_quotes(username)) {
        return -EPERM;
    }
    if (request_uri[0] == '\0' || strlen(request_uri) >= XCAP_MAX_URI_LEN ||
        str_has_ctl_or_quotes(request_uri) || strchr(request_uri, ' ') != NULL) {
        return -EPERM;
    }
    if (bufs_overlap(ctx, sizeof(*ctx), out_hdr_val, out_cap) ||
        bufs_overlap(method, strlen(method) + 1u, out_hdr_val, out_cap) ||
        bufs_overlap(username, strlen(username) + 1u, out_hdr_val, out_cap) ||
        bufs_overlap(request_uri, strlen(request_uri) + 1u, out_hdr_val, out_cap) ||
        (cnonce && bufs_overlap(cnonce, strlen(cnonce) + 1u, out_hdr_val, out_cap)) ||
        (secret && secret_len > 0u && bufs_overlap(secret, secret_len, out_hdr_val, out_cap))) {
        return -EINVAL;
    }

    const xcap_digest_challenge_t *ch = &ctx->challenge;
    bool need_cnonce = ch->has_qop_auth ||
                       ch->algorithm == XCAP_AUTH_ALG_MD5_SESS ||
                       ch->algorithm == XCAP_AUTH_ALG_SHA256_SESS;
    if (need_cnonce) {
        if (!cnonce || cnonce[0] == '\0' || strlen(cnonce) >= XCAP_MAX_AUTH_FIELD_LEN ||
            str_has_ctl_or_quotes(cnonce)) {
            return -EINVAL;
        }
    }

    /* Compute HA1 (supports arbitrary binary secret, e.g. 3GPP GBA-U Ks_int_NAF) */
    size_t ulen = strlen(username);
    size_t rlen = strlen(ch->realm);
    size_t a1_len = ulen + 1u + rlen + 1u + secret_len;
    uint8_t *a1_buf = (uint8_t *)malloc(a1_len);
    if (!a1_buf) {
        return -ENOMEM;
    }
    memcpy(a1_buf, username, ulen);
    a1_buf[ulen] = ':';
    memcpy(a1_buf + ulen + 1u, ch->realm, rlen);
    a1_buf[ulen + 1u + rlen] = ':';
    if (secret_len > 0u) {
        memcpy(a1_buf + ulen + 1u + rlen + 1u, secret, secret_len);
    }

    char ha1_hex[65];
    digest_hash_hex(ch->algorithm, a1_buf, a1_len, ha1_hex);
    modem_secure_zero(a1_buf, a1_len);
    free(a1_buf);

    bool is_sess = (ch->algorithm == XCAP_AUTH_ALG_MD5_SESS ||
                    ch->algorithm == XCAP_AUTH_ALG_SHA256_SESS);
    if (is_sess) {
        /* RFC 7616 Sec. 3.4.2 / RFC 2617: -sess HA1 binds cnonce-prime from first request (nc=1) */
        const char *cnonce_prime = ctx->has_sess_cnonce ? ctx->sess_cnonce : cnonce;
        char sess_buf[65 + 1 + XCAP_MAX_AUTH_FIELD_LEN + 1 + XCAP_MAX_AUTH_FIELD_LEN];
        int sn = snprintf(sess_buf, sizeof(sess_buf), "%s:%s:%s", ha1_hex, ch->nonce, cnonce_prime);
        if (sn <= 0 || (size_t)sn >= sizeof(sess_buf)) {
            modem_secure_zero(sess_buf, sizeof(sess_buf));
            modem_secure_zero(ha1_hex, sizeof(ha1_hex));
            return -EOVERFLOW;
        }
        digest_hash_hex(ch->algorithm, (const uint8_t *)sess_buf, (size_t)sn, ha1_hex);
        modem_secure_zero(sess_buf, sizeof(sess_buf));
    }

    /* Compute HA2 = H(method ":" request_uri) */
    char a2_buf[16 + XCAP_MAX_URI_LEN];
    int a2n = snprintf(a2_buf, sizeof(a2_buf), "%s:%s", method, request_uri);
    if (a2n <= 0 || (size_t)a2n >= sizeof(a2_buf)) {
        modem_secure_zero(ha1_hex, sizeof(ha1_hex));
        return -EOVERFLOW;
    }
    char ha2_hex[65];
    digest_hash_hex(ch->algorithm, (const uint8_t *)a2_buf, (size_t)a2n, ha2_hex);

    uint32_t next_nc = ctx->nc + 1u;
    char nc_hex[16];
    snprintf(nc_hex, sizeof(nc_hex), "%08x", next_nc);

    char kd_buf[65 + 1 + XCAP_MAX_AUTH_FIELD_LEN + 1 + 8 + 1 + XCAP_MAX_AUTH_FIELD_LEN + 6 + 65 + 4];
    int kdn;
    if (ch->has_qop_auth) {
        kdn = snprintf(kd_buf, sizeof(kd_buf), "%s:%s:%s:%s:auth:%s",
                       ha1_hex, ch->nonce, nc_hex, cnonce, ha2_hex);
    } else {
        kdn = snprintf(kd_buf, sizeof(kd_buf), "%s:%s:%s", ha1_hex, ch->nonce, ha2_hex);
    }
    if (kdn <= 0 || (size_t)kdn >= sizeof(kd_buf)) {
        modem_secure_zero(ha1_hex, sizeof(ha1_hex));
        modem_secure_zero(kd_buf, sizeof(kd_buf));
        return -EOVERFLOW;
    }
    char resp_hex[65];
    digest_hash_hex(ch->algorithm, (const uint8_t *)kd_buf, (size_t)kdn, resp_hex);
    modem_secure_zero(kd_buf, sizeof(kd_buf));

    str_writer_t w;
    sw_init(&w, out_hdr_val, out_cap);
    sw_puts(&w, "Digest username=\"");
    sw_puts(&w, username);
    sw_puts(&w, "\", realm=\"");
    sw_puts(&w, ch->realm);
    sw_puts(&w, "\", nonce=\"");
    sw_puts(&w, ch->nonce);
    sw_puts(&w, "\", uri=\"");
    sw_puts(&w, request_uri);
    sw_puts(&w, "\", algorithm=");
    sw_puts(&w, xcap_auth_alg_name(ch->algorithm));
    sw_puts(&w, ", response=\"");
    sw_puts(&w, resp_hex);
    sw_putc(&w, '"');
    if (ch->has_opaque) {
        sw_puts(&w, ", opaque=\"");
        sw_puts(&w, ch->opaque);
        sw_putc(&w, '"');
    }
    if (ch->has_qop_auth) {
        sw_puts(&w, ", qop=auth, nc=");
        sw_puts(&w, nc_hex);
        sw_puts(&w, ", cnonce=\"");
        sw_puts(&w, cnonce);
        sw_putc(&w, '"');
    } else if (need_cnonce) {
        sw_puts(&w, ", cnonce=\"");
        sw_puts(&w, cnonce);
        sw_putc(&w, '"');
    }
    modem_secure_zero(resp_hex, sizeof(resp_hex));
    if (w.err != 0) {
        modem_secure_zero(ha1_hex, sizeof(ha1_hex));
        modem_secure_zero(out_hdr_val, out_cap);
        return w.err;
    }

    /* Commit state only after output formatting succeeds */
    ctx->nc = next_nc;
    ctx->last_nc = next_nc;
    memcpy(ctx->last_ha1_hex, ha1_hex, sizeof(ctx->last_ha1_hex));
    modem_secure_zero(ha1_hex, sizeof(ha1_hex));
    if (need_cnonce && cnonce) {
        (void)modem_copy_str(ctx->last_cnonce, sizeof(ctx->last_cnonce), cnonce);
        if (is_sess && !ctx->has_sess_cnonce) {
            (void)modem_copy_str(ctx->sess_cnonce, sizeof(ctx->sess_cnonce), cnonce);
            ctx->has_sess_cnonce = true;
        }
    } else {
        ctx->last_cnonce[0] = '\0';
    }
    (void)modem_copy_str(ctx->last_uri, sizeof(ctx->last_uri), request_uri);
    ctx->has_last_tx = true;

    if (out_len) {
        *out_len = w.pos;
    }
    return 0;
}

int xcap_auth_on_response(xcap_auth_ctx_t *ctx, uint16_t status_code,
                          const char *www_auth_val, const char *auth_info_val)
{
    if (!ctx) {
        return -EINVAL;
    }
    if (status_code == 401u) {
        if (!www_auth_val || www_auth_val[0] == '\0') {
            auth_fail_wipe(ctx);
            return -EACCES;
        }
        return xcap_auth_on_challenge(ctx, www_auth_val);
    }
    if (status_code == 403u) {
        auth_fail_wipe(ctx);
        return -EACCES;
    }
    if (status_code >= 200u && status_code < 300u) {
        if (ctx->state == XCAP_AUTH_STATE_FAILED) {
            return -EPERM;
        }
        if (auth_info_val && auth_info_val[0] != '\0') {
            char keys[8][32];
            char vals[8][XCAP_MAX_AUTH_FIELD_LEN];
            size_t cnt = 0u;
            if (!ctx->has_last_tx) {
                auth_fail_wipe(ctx);
                return -EACCES;
            }
            if (xcap_str_has_ctl_or_crlf(auth_info_val, strlen(auth_info_val))) {
                auth_fail_wipe(ctx);
                return -EPERM;
            }
            int rc = parse_kv_params(auth_info_val, keys, vals, 8u, &cnt);
            if (rc != 0 || cnt == 0u) {
                auth_fail_wipe(ctx);
                return (rc != 0) ? rc : -EBADMSG;
            }
            const char *nextnonce = NULL;
            const char *rspauth = NULL;
            const char *ai_qop = NULL;
            const char *ai_cnonce = NULL;
            const char *ai_nc = NULL;
            for (size_t i = 0u; i < cnt; i++) {
                if (ascii_ieq(keys[i], "nextnonce")) {
                    nextnonce = vals[i];
                } else if (ascii_ieq(keys[i], "rspauth")) {
                    rspauth = vals[i];
                } else if (ascii_ieq(keys[i], "qop")) {
                    ai_qop = vals[i];
                } else if (ascii_ieq(keys[i], "cnonce")) {
                    ai_cnonce = vals[i];
                } else if (ascii_ieq(keys[i], "nc")) {
                    ai_nc = vals[i];
                } else {
                    /* Strict RFC 7616 Sec. 3.5 key whitelist */
                    auth_fail_wipe(ctx);
                    return -EBADMSG;
                }
            }
            if (ai_qop && (!ctx->challenge.has_qop_auth || !ascii_ieq(ai_qop, "auth"))) {
                auth_fail_wipe(ctx);
                return -EACCES;
            }
            if (ai_cnonce &&
                (ctx->last_cnonce[0] == '\0' || xcap_ct_streq(ai_cnonce, ctx->last_cnonce) != 0)) {
                auth_fail_wipe(ctx);
                return -EACCES;
            }
            if (ai_nc) {
                char exp_nc[16];
                if (!ctx->challenge.has_qop_auth) {
                    auth_fail_wipe(ctx);
                    return -EACCES;
                }
                snprintf(exp_nc, sizeof(exp_nc), "%08x", ctx->last_nc);
                if (!ascii_ieq(ai_nc, exp_nc)) {
                    auth_fail_wipe(ctx);
                    return -EACCES;
                }
            }
            if (rspauth) {
                char a2r[2 + XCAP_MAX_URI_LEN];
                char ha2r[65];
                char nc_hex[16];
                char kd[65 + 1 + XCAP_MAX_AUTH_FIELD_LEN + 1 + 8 + 1 + XCAP_MAX_AUTH_FIELD_LEN + 6 + 65 + 4];
                char expect[65];
                int an = snprintf(a2r, sizeof(a2r), ":%s", ctx->last_uri);
                if (an <= 0 || (size_t)an >= sizeof(a2r)) {
                    auth_fail_wipe(ctx);
                    return -EOVERFLOW;
                }
                digest_hash_hex(ctx->challenge.algorithm, (const uint8_t *)a2r, (size_t)an, ha2r);
                snprintf(nc_hex, sizeof(nc_hex), "%08x", ctx->last_nc);
                int kn;
                if (ctx->challenge.has_qop_auth) {
                    kn = snprintf(kd, sizeof(kd), "%s:%s:%s:%s:auth:%s",
                                  ctx->last_ha1_hex, ctx->challenge.nonce, nc_hex,
                                  ctx->last_cnonce, ha2r);
                } else {
                    kn = snprintf(kd, sizeof(kd), "%s:%s:%s",
                                  ctx->last_ha1_hex, ctx->challenge.nonce, ha2r);
                }
                if (kn <= 0 || (size_t)kn >= sizeof(kd)) {
                    modem_secure_zero(kd, sizeof(kd));
                    auth_fail_wipe(ctx);
                    return -EOVERFLOW;
                }
                digest_hash_hex(ctx->challenge.algorithm, (const uint8_t *)kd, (size_t)kn, expect);
                modem_secure_zero(kd, sizeof(kd));
                /* Constant-time lowercase comparison */
                char got_low[65];
                size_t rlen = strlen(rspauth);
                if (rlen >= sizeof(got_low)) {
                    modem_secure_zero(expect, sizeof(expect));
                    auth_fail_wipe(ctx);
                    return -EACCES;
                }
                for (size_t i = 0u; i < rlen; i++) {
                    got_low[i] = (char)ascii_tolower((unsigned char)rspauth[i]);
                }
                got_low[rlen] = '\0';
                if (xcap_ct_streq(expect, got_low) != 0) {
                    modem_secure_zero(expect, sizeof(expect));
                    modem_secure_zero(got_low, sizeof(got_low));
                    auth_fail_wipe(ctx);
                    return -EACCES;
                }
                modem_secure_zero(expect, sizeof(expect));
                modem_secure_zero(got_low, sizeof(got_low));
            }
            if (nextnonce) {
                if (nextnonce[0] == '\0' || str_has_ctl_or_quotes(nextnonce)) {
                    auth_fail_wipe(ctx);
                    return -EBADMSG;
                }
                (void)modem_copy_str(ctx->challenge.nonce, sizeof(ctx->challenge.nonce), nextnonce);
                ctx->nc = 0u;
                auth_wipe_tx_secrets(ctx);
            }
        }
        ctx->stale_retries = 0u;
        ctx->state = XCAP_AUTH_STATE_AUTHENTICATED;
        return 0;
    }
    return 0;
}

/* =========================================================================
 * ETag Optimistic Lock & HTTP/1.1 Header Framing
 * ========================================================================= */

void xcap_etag_init(xcap_etag_state_t *st)
{
    if (!st) {
        return;
    }
    memset(st, 0, sizeof(*st));
}

int xcap_etag_on_response(xcap_etag_state_t *st, uint16_t status_code, const char *etag_hdr_val)
{
    if (!st) {
        return -EINVAL;
    }
    if (status_code == 412u) {
        st->conflict = true;
        return -EAGAIN; /* optimistic lock mismatch; caller must re-fetch */
    }
    if (etag_hdr_val && etag_hdr_val[0] != '\0') {
        bool weak = false;
        if (!xcap_validate_etag(etag_hdr_val, false, &weak)) {
            return -EBADMSG;
        }
        (void)modem_copy_str(st->etag, sizeof(st->etag), etag_hdr_val);
        st->has_etag = true;
        st->is_weak = weak;
        st->conflict = false;
        if (st->generation < UINT32_MAX) {
            st->generation++;
        }
    } else if (status_code >= 200u && status_code < 300u) {
        st->conflict = false;
    }
    return 0;
}

int xcap_http_build_request(const xcap_http_req_t *req, char *out_buf, size_t out_cap,
                            size_t *out_len)
{
    char target[XCAP_MAX_URI_LEN];
    size_t tlen = 0u;
    str_writer_t w;
    int rc;

    if (!req || !req->uri || !out_buf || out_cap == 0u) {
        return -EINVAL;
    }
    if (bufs_overlap(req, sizeof(*req), out_buf, out_cap) ||
        bufs_overlap(req->uri, sizeof(*req->uri), out_buf, out_cap) ||
        (req->user_agent && bufs_overlap(req->user_agent, strlen(req->user_agent) + 1u, out_buf, out_cap)) ||
        (req->intended_identity && bufs_overlap(req->intended_identity, strlen(req->intended_identity) + 1u, out_buf, out_cap)) ||
        (req->etag_value && bufs_overlap(req->etag_value, strlen(req->etag_value) + 1u, out_buf, out_cap)) ||
        (req->authorization_hdr && bufs_overlap(req->authorization_hdr, strlen(req->authorization_hdr) + 1u, out_buf, out_cap)) ||
        (req->content_type && bufs_overlap(req->content_type, strlen(req->content_type) + 1u, out_buf, out_cap))) {
        return -EINVAL;
    }
    if (req->method != XCAP_HTTP_GET && req->method != XCAP_HTTP_PUT &&
        req->method != XCAP_HTTP_DELETE) {
        return -EINVAL;
    }
    if (req->method != XCAP_HTTP_PUT && req->body_len != 0u) {
        return -EINVAL;
    }
    if (req->body_len > XCAP_MAX_XML_BYTES) {
        return -E2BIG;
    }
    size_t hlen = strnlen(req->uri->host, XCAP_MAX_HOST_LEN);
    if (!validate_host(req->uri->host, hlen)) {
        return -EINVAL;
    }
    rc = xcap_uri_build_request_target(req->uri, target, sizeof(target), &tlen);
    if (rc != 0) {
        return rc;
    }
    if (req->user_agent && xcap_str_has_ctl_or_crlf(req->user_agent, strlen(req->user_agent))) {
        return -EPERM;
    }
    if (req->intended_identity) {
        if (req->intended_identity[0] == '\0' || str_has_ctl_or_quotes(req->intended_identity)) {
            return -EPERM;
        }
    }
    if (req->authorization_hdr &&
        xcap_str_has_ctl_or_crlf(req->authorization_hdr, strlen(req->authorization_hdr))) {
        return -EPERM;
    }
    if (req->content_type &&
        xcap_str_has_ctl_or_crlf(req->content_type, strlen(req->content_type))) {
        return -EPERM;
    }
    if (req->etag_cond != XCAP_COND_NONE) {
        if (req->etag_cond != XCAP_COND_IF_MATCH && req->etag_cond != XCAP_COND_IF_NONE_MATCH) {
            return -EINVAL;
        }
        if (!xcap_validate_etag(req->etag_value, true, NULL)) {
            return -EPERM;
        }
    }

    sw_init(&w, out_buf, out_cap);
    sw_puts(&w, xcap_http_method_name(req->method));
    sw_putc(&w, ' ');
    sw_putn(&w, target, tlen);
    sw_puts(&w, " HTTP/1.1\r\nHost: ");
    sw_putn(&w, req->uri->host, hlen);
    if (req->uri->port != 0u) {
        sw_putc(&w, ':');
        sw_put_u64(&w, req->uri->port);
    }
    sw_puts(&w, "\r\nUser-Agent: ");
    sw_puts(&w, (req->user_agent && req->user_agent[0] != '\0')
                ? req->user_agent : "XringOpenXCAP/1.0");
    if (req->gba_u_token) {
        sw_puts(&w, " 3gpp-gba-uicc");
    }
    sw_puts(&w, "\r\n");

    if (req->intended_identity) {
        sw_puts(&w, "X-3GPP-Intended-Identity: \"");
        sw_puts(&w, req->intended_identity);
        sw_puts(&w, "\"\r\n");
    }
    if (req->etag_cond == XCAP_COND_IF_MATCH) {
        sw_puts(&w, "If-Match: ");
        sw_puts(&w, req->etag_value);
        sw_puts(&w, "\r\n");
    } else if (req->etag_cond == XCAP_COND_IF_NONE_MATCH) {
        sw_puts(&w, "If-None-Match: ");
        sw_puts(&w, req->etag_value);
        sw_puts(&w, "\r\n");
    }
    if (req->authorization_hdr && req->authorization_hdr[0] != '\0') {
        sw_puts(&w, "Authorization: ");
        sw_puts(&w, req->authorization_hdr);
        sw_puts(&w, "\r\n");
    }
    if (req->method == XCAP_HTTP_PUT) {
        sw_puts(&w, "Content-Type: ");
        sw_puts(&w, (req->content_type && req->content_type[0] != '\0')
                    ? req->content_type : XCAP_MIME_SIMSERVS);
        sw_puts(&w, "\r\nContent-Length: ");
        sw_put_u64(&w, (uint64_t)req->body_len);
        sw_puts(&w, "\r\n");
    } else {
        sw_puts(&w, "Accept: application/simservs+xml, application/xcap-error+xml\r\n");
    }
    sw_puts(&w, "Connection: keep-alive\r\n\r\n");

    if (w.err != 0) {
        modem_secure_zero(out_buf, out_cap);
        return w.err;
    }
    if (w.pos > XCAP_MAX_HTTP_HDR_BYTES) {
        modem_secure_zero(out_buf, out_cap);
        return -E2BIG;
    }
    if (out_len) {
        *out_len = w.pos;
    }
    return 0;
}

int xcap_http_parse_response_hdrs(const char *raw, size_t raw_len, xcap_http_resp_t *out_resp)
{
    if (!raw || !out_resp || raw_len == 0u) {
        return -EINVAL;
    }
    if (raw_len > XCAP_MAX_HTTP_HDR_BYTES) {
        return -E2BIG;
    }
    if (bufs_overlap(raw, raw_len, out_resp, sizeof(*out_resp))) {
        return -EINVAL;
    }
    memset(out_resp, 0, sizeof(*out_resp));

    /* Find terminating \r\n\r\n */
    size_t hdr_end = 0u;
    bool found_end = false;
    for (size_t i = 0u; i + 4u <= raw_len; i++) {
        if (raw[i] == '\r' && raw[i + 1u] == '\n' && raw[i + 2u] == '\r' && raw[i + 3u] == '\n') {
            hdr_end = i + 4u;
            found_end = true;
            break;
        }
    }
    if (!found_end) {
        return -EBADMSG;
    }

    /* Check for embedded NUL or bare CR/LF inside header block */
    for (size_t i = 0u; i < hdr_end; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (c == 0x00u || c == 0x7Fu) {
            return -EPERM;
        }
        if (c == '\r') {
            if (i + 1u >= hdr_end || raw[i + 1u] != '\n') {
                return -EPERM;
            }
            i++;
        } else if (c == '\n') {
            return -EPERM; /* bare LF forbidden (RFC 7230 smuggling guard) */
        } else if (c < 0x20u && c != '\t') {
            return -EPERM;
        }
    }

    /* Parse status line: HTTP/1.1 200 OK\r\n */
    size_t line_end = 0u;
    while (line_end + 1u < hdr_end && !(raw[line_end] == '\r' && raw[line_end + 1u] == '\n')) {
        line_end++;
    }
    if (line_end < 12u || memcmp(raw, "HTTP/1.", 7u) != 0 ||
        (raw[7] != '0' && raw[7] != '1') || raw[8] != ' ' ||
        !is_ascii_digit((unsigned char)raw[9]) ||
        !is_ascii_digit((unsigned char)raw[10]) ||
        !is_ascii_digit((unsigned char)raw[11]) ||
        (line_end > 12u && raw[12] != ' ')) {
        return -EBADMSG;
    }
    uint16_t code = (uint16_t)((raw[9] - '0') * 100 + (raw[10] - '0') * 10 + (raw[11] - '0'));
    if (code < 100u || code > 599u) {
        return -EBADMSG;
    }
    out_resp->status_code = code;

    size_t pos = line_end + 2u;
    while (pos + 2u < hdr_end) {
        size_t le = pos;
        while (le + 1u < hdr_end && !(raw[le] == '\r' && raw[le + 1u] == '\n')) {
            le++;
        }
        if (le == pos) {
            break;
        }
        /* Reject obs-fold (leading SP/HTAB) per RFC 7230 Sec. 3.2.4 */
        if (raw[pos] == ' ' || raw[pos] == '\t') {
            memset(out_resp, 0, sizeof(*out_resp));
            return -EPERM;
        }
        const char *colon = (const char *)memchr(raw + pos, ':', le - pos);
        if (!colon || colon == raw + pos) {
            memset(out_resp, 0, sizeof(*out_resp));
            return -EBADMSG;
        }
        size_t nlen = (size_t)(colon - (raw + pos));
        /* RFC 7230 field-name = 1*tchar (reject whitespace & delimiters) */
        for (size_t i = 0u; i < nlen; i++) {
            if (!is_http_tchar((unsigned char)raw[pos + i])) {
                memset(out_resp, 0, sizeof(*out_resp));
                return -EPERM;
            }
        }
        const char *vs = colon + 1u;
        const char *ve = raw + le;
        while (vs < ve && (*vs == ' ' || *vs == '\t')) {
            vs++;
        }
        while (ve > vs && (ve[-1] == ' ' || ve[-1] == '\t')) {
            ve--;
        }
        size_t vlen = (size_t)(ve - vs);

        if (ascii_ieq_n(raw + pos, nlen, "ETag")) {
            char et_tmp[XCAP_MAX_ETAG_LEN];
            if (vlen >= sizeof(et_tmp)) {
                memset(out_resp, 0, sizeof(*out_resp));
                return -E2BIG;
            }
            memcpy(et_tmp, vs, vlen);
            et_tmp[vlen] = '\0';
            if (!xcap_validate_etag(et_tmp, false, NULL)) {
                memset(out_resp, 0, sizeof(*out_resp));
                return -EBADMSG;
            }
            if (out_resp->has_etag && strcmp(out_resp->etag, et_tmp) != 0) {
                memset(out_resp, 0, sizeof(*out_resp));
                return -EPERM; /* reject conflicting duplicate ETag headers */
            }
            memcpy(out_resp->etag, et_tmp, vlen + 1u);
            out_resp->has_etag = true;
        } else if (ascii_ieq_n(raw + pos, nlen, "WWW-Authenticate")) {
            if (vlen == 0u) {
                memset(out_resp, 0, sizeof(*out_resp));
                return -EBADMSG;
            }
            if (vlen >= sizeof(out_resp->www_authenticate)) {
                memset(out_resp, 0, sizeof(*out_resp));
                return -E2BIG;
            }
            /* RFC 7616 Sec. 3.3: prefer Digest SHA-256 over weaker schemes when multiple exist */
            bool keep_prev = false;
            if (out_resp->has_www_authenticate) {
                xcap_digest_challenge_t prev_c, cur_c;
                char tmp_wa[XCAP_MAX_HTTP_HDR_BYTES / 4u];
                memcpy(tmp_wa, vs, vlen);
                tmp_wa[vlen] = '\0';
                bool prev_ok = (xcap_auth_parse_challenge(out_resp->www_authenticate, &prev_c) == 0);
                bool cur_ok = (xcap_auth_parse_challenge(tmp_wa, &cur_c) == 0);
                if (prev_ok && !cur_ok) {
                    keep_prev = true;
                } else if (prev_ok && cur_ok &&
                           (prev_c.algorithm == XCAP_AUTH_ALG_SHA256 ||
                            prev_c.algorithm == XCAP_AUTH_ALG_SHA256_SESS) &&
                           cur_c.algorithm != XCAP_AUTH_ALG_SHA256 &&
                           cur_c.algorithm != XCAP_AUTH_ALG_SHA256_SESS) {
                    keep_prev = true;
                }
            }
            if (!keep_prev) {
                memcpy(out_resp->www_authenticate, vs, vlen);
                out_resp->www_authenticate[vlen] = '\0';
                out_resp->has_www_authenticate = true;
            }
        } else if (ascii_ieq_n(raw + pos, nlen, "Authentication-Info")) {
            if (vlen == 0u) {
                memset(out_resp, 0, sizeof(*out_resp));
                return -EBADMSG;
            }
            if (vlen >= sizeof(out_resp->auth_info)) {
                memset(out_resp, 0, sizeof(*out_resp));
                return -E2BIG;
            }
            if (out_resp->has_auth_info &&
                (strlen(out_resp->auth_info) != vlen ||
                 memcmp(out_resp->auth_info, vs, vlen) != 0)) {
                memset(out_resp, 0, sizeof(*out_resp));
                return -EPERM; /* reject conflicting duplicate Authentication-Info headers */
            }
            memcpy(out_resp->auth_info, vs, vlen);
            out_resp->auth_info[vlen] = '\0';
            out_resp->has_auth_info = true;
        } else if (ascii_ieq_n(raw + pos, nlen, "Content-Length")) {
            char clbuf[32];
            uint64_t clv = 0u;
            if (vlen == 0u || vlen >= sizeof(clbuf)) {
                memset(out_resp, 0, sizeof(*out_resp));
                return -EBADMSG;
            }
            memcpy(clbuf, vs, vlen);
            clbuf[vlen] = '\0';
            if (modem_parse_u64_range(clbuf, 0u, (uint64_t)XCAP_MAX_XML_BYTES * 16u, &clv) != 0) {
                memset(out_resp, 0, sizeof(*out_resp));
                return -EBADMSG;
            }
            if (out_resp->has_content_length && out_resp->content_length != clv) {
                memset(out_resp, 0, sizeof(*out_resp));
                return -EPERM; /* conflicting duplicate Content-Length */
            }
            out_resp->has_content_length = true;
            out_resp->content_length = clv;
        } else if (ascii_ieq_n(raw + pos, nlen, "Transfer-Encoding")) {
            if (vlen == 0u) {
                memset(out_resp, 0, sizeof(*out_resp));
                return -EBADMSG;
            }
            out_resp->has_transfer_encoding = true;
        } else if (ascii_ieq_n(raw + pos, nlen, "Retry-After")) {
            char rabuf[16];
            uint64_t rav = 0u;
            if (vlen > 0u && vlen < sizeof(rabuf)) {
                memcpy(rabuf, vs, vlen);
                rabuf[vlen] = '\0';
                if (modem_parse_u64_range(rabuf, 0u, 86400u, &rav) == 0) {
                    out_resp->has_retry_after = true;
                    out_resp->retry_after_sec = (uint32_t)rav;
                }
            }
        } else if (ascii_ieq_n(raw + pos, nlen, "Content-Type")) {
            if (vlen == 0u) {
                memset(out_resp, 0, sizeof(*out_resp));
                return -EBADMSG;
            }
            if (vlen >= sizeof(out_resp->content_type)) {
                memset(out_resp, 0, sizeof(*out_resp));
                return -E2BIG;
            }
            memcpy(out_resp->content_type, vs, vlen);
            out_resp->content_type[vlen] = '\0';
            out_resp->has_content_type = true;
        }
        pos = le + 2u;
    }

    /* RFC 7230 Sec. 3.3.3 anti-smuggling: reject simultaneous TE + CL */
    if (out_resp->has_content_length && out_resp->has_transfer_encoding) {
        memset(out_resp, 0, sizeof(*out_resp));
        return -EPERM;
    }

    out_resp->header_bytes = hdr_end;
    return 0;
}

/* =========================================================================
 * Enum string helpers
 * ========================================================================= */

const char *xcap_cdiv_kind_name(xcap_cdiv_kind_t k)
{
    switch (k) {
    case XCAP_CDIV_CFU:   return "CFU";
    case XCAP_CDIV_CFB:   return "CFB";
    case XCAP_CDIV_CFNRY: return "CFNRy";
    case XCAP_CDIV_CFNRC: return "CFNRc";
    default:              return "UNKNOWN";
    }
}

const char *xcap_media_name(xcap_media_t m)
{
    switch (m) {
    case XCAP_MEDIA_ALL:   return "all";
    case XCAP_MEDIA_AUDIO: return "audio";
    case XCAP_MEDIA_VIDEO: return "video";
    default:               return "unknown";
    }
}

const char *xcap_behaviour_name(xcap_default_behaviour_t b)
{
    switch (b) {
    case XCAP_BEHAVIOUR_UNSPECIFIED:    return "unspecified";
    case XCAP_BEHAVIOUR_RESTRICTED:     return "presentation-restricted";
    case XCAP_BEHAVIOUR_NOT_RESTRICTED: return "presentation-not-restricted";
    default:                            return "unknown";
    }
}

const char *xcap_auth_alg_name(xcap_auth_alg_t alg)
{
    switch (alg) {
    case XCAP_AUTH_ALG_MD5:         return "MD5";
    case XCAP_AUTH_ALG_MD5_SESS:    return "MD5-sess";
    case XCAP_AUTH_ALG_SHA256:      return "SHA-256";
    case XCAP_AUTH_ALG_SHA256_SESS: return "SHA-256-sess";
    case XCAP_AUTH_ALG_AKAV1_MD5:   return "AKAv1-MD5";
    default:                        return "UNKNOWN";
    }
}

const char *xcap_auth_state_name(xcap_auth_state_t st)
{
    switch (st) {
    case XCAP_AUTH_STATE_INIT:          return "INIT";
    case XCAP_AUTH_STATE_CHALLENGED:    return "CHALLENGED";
    case XCAP_AUTH_STATE_AUTHENTICATED: return "AUTHENTICATED";
    case XCAP_AUTH_STATE_STALE_RETRY:   return "STALE_RETRY";
    case XCAP_AUTH_STATE_FAILED:        return "FAILED";
    default:                            return "UNKNOWN";
    }
}

const char *xcap_http_method_name(xcap_http_method_t m)
{
    switch (m) {
    case XCAP_HTTP_GET:    return "GET";
    case XCAP_HTTP_PUT:    return "PUT";
    case XCAP_HTTP_DELETE: return "DELETE";
    default:               return "INVALID";
    }
}
