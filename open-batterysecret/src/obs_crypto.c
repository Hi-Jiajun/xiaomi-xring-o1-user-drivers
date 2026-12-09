/* SPDX-License-Identifier: Apache-2.0 */
/*
 * obs_crypto.c - Pure C11 FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA256.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "obs_crypto.h"

#include <errno.h>
#include <fcntl.h>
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

static inline uint32_t rotr32(uint32_t x, unsigned int n)
{
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t load_be32(const uint8_t p[4])
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline void store_be32(uint8_t p[4], uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

void obs_secure_zero(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    if (!p) {
        return;
    }
    while (len--) {
        *p++ = 0u;
    }
}

int obs_ct_memcmp(const void *a, const void *b, size_t len)
{
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0u;

    if (!pa || !pb) {
        return -1;
    }
    for (size_t i = 0; i < len; ++i) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return (diff == 0u) ? 0 : 1;
}

static void sha256_transform(obs_sha256_ctx_t *ctx, const uint8_t block[OBS_SHA256_BLOCK_SIZE])
{
    uint32_t w[64];
    for (size_t i = 0; i < 16u; ++i) {
        w[i] = load_be32(block + (i * 4u));
    }
    for (size_t i = 16u; i < 64u; ++i) {
        uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (size_t i = 0; i < 64u; ++i) {
        uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + kSha256K[i] + w[i];
        uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;

    obs_secure_zero(w, sizeof(w));
}

void obs_sha256_init(obs_sha256_ctx_t *ctx)
{
    if (!ctx) {
        return;
    }
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->bitlen = 0u;
    ctx->buf_len = 0u;
    memset(ctx->buf, 0, sizeof(ctx->buf));
}

void obs_sha256_update(obs_sha256_ctx_t *ctx, const uint8_t *data, size_t len)
{
    if (!ctx || (!data && len > 0u)) {
        return;
    }
    if (len == 0u) {
        return;
    }

    size_t offset = 0u;
    if (ctx->buf_len > 0u) {
        size_t need = OBS_SHA256_BLOCK_SIZE - ctx->buf_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        offset += take;
        if (ctx->buf_len == OBS_SHA256_BLOCK_SIZE) {
            sha256_transform(ctx, ctx->buf);
            ctx->bitlen += 512u;
            ctx->buf_len = 0u;
        }
    }

    while (offset + OBS_SHA256_BLOCK_SIZE <= len) {
        sha256_transform(ctx, data + offset);
        ctx->bitlen += 512u;
        offset += OBS_SHA256_BLOCK_SIZE;
    }

    if (offset < len) {
        size_t rem = len - offset;
        memcpy(ctx->buf, data + offset, rem);
        ctx->buf_len = rem;
    }
}

void obs_sha256_final(obs_sha256_ctx_t *ctx, uint8_t out[OBS_SHA256_DIGEST_SIZE])
{
    if (!ctx || !out) {
        return;
    }

    uint64_t total_bits = ctx->bitlen + ((uint64_t)ctx->buf_len * 8u);
    size_t i = ctx->buf_len;
    ctx->buf[i++] = 0x80u;

    if (i > 56u) {
        while (i < OBS_SHA256_BLOCK_SIZE) {
            ctx->buf[i++] = 0u;
        }
        sha256_transform(ctx, ctx->buf);
        i = 0u;
    }
    while (i < 56u) {
        ctx->buf[i++] = 0u;
    }

    for (size_t j = 0u; j < 8u; ++j) {
        ctx->buf[56u + j] = (uint8_t)(total_bits >> (56u - (j * 8u)));
    }
    sha256_transform(ctx, ctx->buf);

    for (size_t j = 0u; j < 8u; ++j) {
        store_be32(out + (j * 4u), ctx->state[j]);
    }
    obs_secure_zero(ctx, sizeof(*ctx));
}

void obs_sha256(const uint8_t *data, size_t len, uint8_t out[OBS_SHA256_DIGEST_SIZE])
{
    obs_sha256_ctx_t ctx;
    obs_sha256_init(&ctx);
    obs_sha256_update(&ctx, data, len);
    obs_sha256_final(&ctx, out);
}

void obs_hmac_sha256(const uint8_t *key, size_t key_len,
                     const uint8_t *msg, size_t msg_len,
                     uint8_t out[OBS_SHA256_DIGEST_SIZE])
{
    uint8_t k_block[OBS_SHA256_BLOCK_SIZE];
    uint8_t ipad[OBS_SHA256_BLOCK_SIZE];
    uint8_t opad[OBS_SHA256_BLOCK_SIZE];
    uint8_t inner_hash[OBS_SHA256_DIGEST_SIZE];
    obs_sha256_ctx_t ctx;

    if (!out) {
        return;
    }

    memset(k_block, 0, sizeof(k_block));
    if (key && key_len > 0u) {
        if (key_len > OBS_SHA256_BLOCK_SIZE) {
            obs_sha256(key, key_len, k_block);
        } else {
            memcpy(k_block, key, key_len);
        }
    }

    for (size_t i = 0u; i < OBS_SHA256_BLOCK_SIZE; ++i) {
        ipad[i] = (uint8_t)(k_block[i] ^ 0x36u);
        opad[i] = (uint8_t)(k_block[i] ^ 0x5cu);
    }

    obs_sha256_init(&ctx);
    obs_sha256_update(&ctx, ipad, sizeof(ipad));
    if (msg && msg_len > 0u) {
        obs_sha256_update(&ctx, msg, msg_len);
    }
    obs_sha256_final(&ctx, inner_hash);

    obs_sha256_init(&ctx);
    obs_sha256_update(&ctx, opad, sizeof(opad));
    obs_sha256_update(&ctx, inner_hash, sizeof(inner_hash));
    obs_sha256_final(&ctx, out);

    obs_secure_zero(k_block, sizeof(k_block));
    obs_secure_zero(ipad, sizeof(ipad));
    obs_secure_zero(opad, sizeof(opad));
    obs_secure_zero(inner_hash, sizeof(inner_hash));
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

int obs_hex_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap)
{
    static const char kHexDigits[16] = {
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'
    };
    if (!out || (!in && in_len > 0u)) {
        return -EINVAL;
    }
    if (in_len > (SIZE_MAX - 1u) / 2u || out_cap < (in_len * 2u) + 1u) {
        return -ENOSPC;
    }
    for (size_t i = 0u; i < in_len; ++i) {
        out[i * 2u] = kHexDigits[(in[i] >> 4) & 0x0fu];
        out[(i * 2u) + 1u] = kHexDigits[in[i] & 0x0fu];
    }
    out[in_len * 2u] = '\0';
    return 0;
}

int obs_hex_decode(const char *hex, uint8_t *out, size_t expected_bytes)
{
    if (!hex || (!out && expected_bytes > 0u)) {
        return -EINVAL;
    }
    size_t len = strlen(hex);
    if (len != expected_bytes * 2u) {
        return -EINVAL;
    }
    for (size_t i = 0u; i < expected_bytes; ++i) {
        int hi = hex_nibble(hex[i * 2u]);
        int lo = hex_nibble(hex[(i * 2u) + 1u]);
        if (hi < 0 || lo < 0) {
            obs_secure_zero(out, expected_bytes);
            return -EINVAL;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

int obs_parse_hex_u32(const char *str, uint32_t *out)
{
    if (!str || !out) {
        return -EINVAL;
    }
    while (*str == ' ' || *str == '\t' || *str == '\r' || *str == '\n') {
        str++;
    }
    if (str[0] == '0' && (str[1] == 'x' || str[1] == 'X')) {
        str += 2;
    }

    uint32_t val = 0u;
    size_t digits = 0u;
    while (*str != '\0') {
        if (*str == ' ' || *str == '\t' || *str == '\r' || *str == '\n') {
            break;
        }
        int nib = hex_nibble(*str);
        if (nib < 0 || digits >= 8u) {
            return -EINVAL;
        }
        val = (val << 4) | (uint32_t)nib;
        digits++;
        str++;
    }
    while (*str == ' ' || *str == '\t' || *str == '\r' || *str == '\n') {
        str++;
    }
    if (digits == 0u || *str != '\0') {
        return -EINVAL;
    }
    *out = val;
    return 0;
}

int obs_fill_random(uint8_t *buf, size_t len)
{
    if (!buf && len > 0u) {
        return -EINVAL;
    }
    if (len == 0u) {
        return 0;
    }

    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return -errno;
    }
    {
        struct stat st;
        if (fstat(fd, &st) != 0) {
            int saved = errno;
            close(fd);
            return -saved;
        }
        if (!S_ISCHR(st.st_mode)) {
            close(fd);
            return -ENODEV;
        }
    }

    size_t got = 0u;
    while (got < len) {
        ssize_t r = read(fd, buf + got, len - got);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            int saved = errno;
            close(fd);
            obs_secure_zero(buf, len);
            return -saved;
        }
        if (r == 0) {
            close(fd);
            obs_secure_zero(buf, len);
            return -EIO;
        }
        got += (size_t)r;
    }
    close(fd);
    return 0;
}
