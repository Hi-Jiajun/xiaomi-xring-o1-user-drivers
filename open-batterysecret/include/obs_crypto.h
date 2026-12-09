/* SPDX-License-Identifier: Apache-2.0 */
/*
 * obs_crypto.h - Self-contained pure C11 SHA-256, RFC 2104 HMAC-SHA256,
 * constant-time comparison, secure zeroization, and strict hex codecs.
 *
 * Zero external cryptographic dependencies; zero vendor key material.
 */
#ifndef OBS_CRYPTO_H
#define OBS_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OBS_SHA256_BLOCK_SIZE   64u
#define OBS_SHA256_DIGEST_SIZE  32u
#define OBS_FG_CHALLENGE_SIZE   32u
#define OBS_PD_SEED_SIZE        16u
#define OBS_PD_CHALLENGE_SIZE   16u
#define OBS_PD_AUTH_MSG_SIZE    20u
#define OBS_PD_DIGEST_CMP_SIZE  16u

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[OBS_SHA256_BLOCK_SIZE];
    size_t   buf_len;
} obs_sha256_ctx_t;

void obs_secure_zero(void *ptr, size_t len);
int obs_ct_memcmp(const void *a, const void *b, size_t len);

void obs_sha256_init(obs_sha256_ctx_t *ctx);
void obs_sha256_update(obs_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void obs_sha256_final(obs_sha256_ctx_t *ctx, uint8_t out[OBS_SHA256_DIGEST_SIZE]);
void obs_sha256(const uint8_t *data, size_t len, uint8_t out[OBS_SHA256_DIGEST_SIZE]);

void obs_hmac_sha256(const uint8_t *key, size_t key_len,
                     const uint8_t *msg, size_t msg_len,
                     uint8_t out[OBS_SHA256_DIGEST_SIZE]);

int obs_hex_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap);
int obs_hex_decode(const char *hex, uint8_t *out, size_t expected_bytes);
int obs_parse_hex_u32(const char *str, uint32_t *out);

int obs_fill_random(uint8_t *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* OBS_CRYPTO_H */
