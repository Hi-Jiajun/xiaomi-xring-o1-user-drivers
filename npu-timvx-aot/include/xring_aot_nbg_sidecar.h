/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_aot_nbg_sidecar.h - Independent VPMN (v0x00010020 & v0x00010021)
 * verifier and external FIPS 180-4 SHA-256 sidecar manager.
 *
 * Enforces Errata P0-6: NEVER writes "XCRC" into +0x148/+0x14C of a .nb
 * container (preserving byte-exact MCU compatibility with encrypted npu.img).
 * Integrity is sealed exclusively via an external atomic `<model>.nb.sha256`
 * sidecar file.
 */
#ifndef XRING_AOT_NBG_SIDECAR_H
#define XRING_AOT_NBG_SIDECAR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef XRING_AOT_API
#if defined(__GNUC__) || defined(__clang__)
#define XRING_AOT_API __attribute__((visibility("default")))
#else
#define XRING_AOT_API
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define XRING_AOT_VPMN_MAGIC_LE          0x4E4D5056u /* "VPMN" */
#define XRING_AOT_VPMN_VER_1_0_32        0x00010020u
#define XRING_AOT_VPMN_VER_1_0_33        0x00010021u
#define XRING_AOT_VPMN_HW_TARGET_O1      0x1000002Bu /* VIP9000 NanoQI MP6 */

#define XRING_AOT_VPMN_MIN_HDR_BYTES     0x288u      /* 648 B (34 sections, v0x00010020) */
#define XRING_AOT_VPMN_V33_MIN_HDR_BYTES 0x298u      /* 664 B (36 sections, v0x00010021) */
#define XRING_AOT_VPMN_MAX_HDR_BYTES     0x800u      /* bounded header ceiling */
#define XRING_AOT_VPMN_SEC_TABLE_OFF     0x178u
#define XRING_AOT_VPMN_V32_SEC_COUNT     34u
#define XRING_AOT_VPMN_V33_SEC_COUNT     36u
#define XRING_AOT_VPMN_MAX_SEC_COUNT     36u
#define XRING_AOT_VPMN_IO_ENTRY_BYTES    0x74u       /* 116 B */
#define XRING_AOT_VPMN_LAYER_ENTRY_BYTES 0x4Cu       /*  76 B */
#define XRING_AOT_VPMN_OP_ENTRY_BYTES    0x20u       /*  32 B */
#define XRING_AOT_VPMN_XCRC_OFF          0x148u      /* MUST stay zero per P0-6 */
#define XRING_AOT_VPMN_MAX_FILE_BYTES    (128u * 1024u * 1024u)
#define XRING_AOT_VPMN_MAX_TENSOR_BYTES  (256u * 1024u * 1024u)
#define XRING_AOT_VPMN_VIP_SRAM_MAX      (10u * 1024u * 1024u)
#define XRING_AOT_MAX_BASENAME_LEN       180u

#define XRING_AOT_NBG_F_ALLOW_ANY_TARGET (1u << 0)
#define XRING_AOT_NBG_F_ALLOW_XCRC_TAG   (1u << 1)   /* default OFF: forbid +0x148/+0x14C mutation */

struct xring_aot_nbg_summary {
    uint32_t version;
    uint32_t hw_target;
    char     network_name[64];
    uint32_t layer_count;
    uint32_t operation_count;
    uint32_t input_count;
    uint32_t output_count;
    uint32_t core_count;
    uint32_t pool_size;
    uint32_t axi_sram_size;
    uint32_t vip_sram_size;
    uint32_t header_bytes;
    uint32_t xcrc_magic_raw;
    uint32_t xcrc_value_raw;
    uint64_t file_size;
    uint8_t  sha256[32];
    char     sha256_hex[65];
};

/* FIPS 180-4 SHA-256 (self-contained, zero OpenSSL/closed dependencies). */
XRING_AOT_API void xring_aot_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
XRING_AOT_API int  xring_aot_hex_encode(const uint8_t *src, size_t src_len,
                                        char *out, size_t out_cap);
XRING_AOT_API int  xring_aot_hex_decode(const char *hex, uint8_t *out, size_t out_len);

/*
 * Fail-Closed validator for VPMN v0x00010020 and v0x00010021 containers.
 * Enforces +0x148..+0x14F == 0 unless XRING_AOT_NBG_F_ALLOW_XCRC_TAG is set.
 * Handles 0x288, 0x398 (OS4 v0x00010020), and 0x3b8 (OS4 v0x00010021) headers
 * and 64-byte LCD alignment padding while rejecting any section overlap or OOB.
 */
XRING_AOT_API int xring_aot_nbg_validate(const uint8_t *buf, size_t len,
                                         uint32_t flags,
                                         struct xring_aot_nbg_summary *out);

/*
 * Symlink-safe bounded regular-file reader (O_NOFOLLOW + parent walk).
 */
XRING_AOT_API int xring_aot_read_file_safe(const char *path, size_t max_bytes,
                                           uint8_t **out_buf, size_t *out_len);

#include <sys/types.h>

/*
 * Write all bytes to fd using caller-supplied write callback (or POSIX write
 * when write_fn is NULL). Retries EINTR and returns -EIO immediately if
 * write_fn returns 0 (preventing zero-progress infinite loops).
 */
XRING_AOT_API int xring_aot_write_all_with_fn(int fd,
                                              const uint8_t *data, size_t len,
                                              ssize_t (*write_fn)(int, const void *, size_t));

/*
 * Atomic regular-file writer using same-directory O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC
 * (mode 0644), write()==0 -> -EIO guard, fsync(), readback integrity check,
 * close(), and renameat(). Preserves any existing target on failure.
 * Strictly ZERO chmod/fchmod calls.
 */
XRING_AOT_API int xring_aot_write_file_atomic(const char *path,
                                              const uint8_t *data, size_t len);

/*
 * Validate an on-disk .nb without modifying a single byte of it, then write
 * `<nb_path>.sha256` (or `sidecar_path` if non-NULL) atomically.
 */
XRING_AOT_API int xring_aot_nbg_seal_sidecar(const char *nb_path,
                                             const char *sidecar_path,
                                             uint32_t flags,
                                             struct xring_aot_nbg_summary *out);

/*
 * Verify an on-disk .nb against its external `.sha256` sidecar using constant-time
 * digest comparison AND full structural VPMN validation (+0x148..+0x14F == 0).
 */
XRING_AOT_API int xring_aot_nbg_verify_sidecar(const char *nb_path,
                                               const char *sidecar_path,
                                               uint32_t flags,
                                               struct xring_aot_nbg_summary *out);

#ifdef __cplusplus
}
#endif

#endif /* XRING_AOT_NBG_SIDECAR_H */
