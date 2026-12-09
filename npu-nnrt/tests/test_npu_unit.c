/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * test_npu_unit.c - L1 host unit test suite, multi-threaded TSan concurrency
 * stress test, and 20,000-round deterministic boundary fuzzer for npu-nnrt.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_npu.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Verify kernel native `bool` struct matches explicit-padding UAPI struct. */
struct kernel_bool_mem_map_ref {
    bool     flag;
    bool     flag4k;
    int32_t  prot;
    int32_t  sid;
    int32_t  ssid;
    uint32_t da;
};
_Static_assert(sizeof(struct kernel_bool_mem_map_ref) ==
               sizeof(struct xring_npu_hpc_rpmsg_mem_map_info),
               "bool ref size mismatch");
_Static_assert(offsetof(struct kernel_bool_mem_map_ref, prot) ==
               offsetof(struct xring_npu_hpc_rpmsg_mem_map_info, prot),
               "bool ref prot offset mismatch");
_Static_assert(offsetof(struct kernel_bool_mem_map_ref, da) ==
               offsetof(struct xring_npu_hpc_rpmsg_mem_map_info, da),
               "bool ref da offset mismatch");

static uint64_t g_checks = 0u;
static uint64_t g_failures = 0u;

#define CHECK(cond) do {                                                        \
    g_checks++;                                                                 \
    if (!(cond)) {                                                              \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
        g_failures++;                                                           \
    }                                                                           \
} while (0)

static uint64_t splitmix64(uint64_t *state)
{
    uint64_t z = (*state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31);
}

static void write_le32_u(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void make_simple_nbg(uint32_t cores, uint32_t vip_sram,
                            uint32_t n_in, uint32_t n_out,
                            enum xring_npu_tensor_format fmt,
                            uint32_t d0, uint32_t d1,
                            bool embed_xcrc,
                            uint8_t **out_buf, size_t *out_len)
{
    struct xring_npu_nbg_synth_tensor ins[8];
    struct xring_npu_nbg_synth_tensor outs[8];
    struct xring_npu_nbg_synth_spec spec;
    uint32_t i;

    memset(ins, 0, sizeof(ins));
    memset(outs, 0, sizeof(outs));
    for (i = 0u; i < n_in; i++) {
        ins[i].dim_count = 2u;
        ins[i].dims[0] = d0;
        ins[i].dims[1] = d1;
        ins[i].format = fmt;
        ins[i].quant_format = XRING_NPU_QUANT_AFFINE_ASYM;
        ins[i].zero_point_or_fl = -128;
        ins[i].scale_f32_bits = 0x3B808081u;
    }
    for (i = 0u; i < n_out; i++) {
        outs[i].dim_count = 2u;
        outs[i].dims[0] = d0;
        outs[i].dims[1] = d1;
        outs[i].format = fmt;
        outs[i].quant_format = XRING_NPU_QUANT_AFFINE_ASYM;
        outs[i].zero_point_or_fl = -128;
        outs[i].scale_f32_bits = 0x3B808081u;
    }
    memset(&spec, 0, sizeof(spec));
    spec.network_name = "ut_model";
    spec.core_count = cores;
    spec.vip_sram_size = vip_sram;
    spec.pool_size = 8192u;
    spec.pool_align = 64u;
    spec.layer_count = 2u;
    spec.op_count = 3u;
    spec.input_count = n_in;
    spec.output_count = n_out;
    spec.inputs = ins;
    spec.outputs = outs;
    spec.cmd_payload_bytes = 64u;
    spec.embed_xcrc = embed_xcrc;

    CHECK(xring_npu_nbg_synth(&spec, out_buf, out_len) == 0);
}

static void test_crypto_and_hex(void)
{
    uint8_t digest[32];
    uint8_t dec[32];
    char hex[65];
    static const char kMsgLong[] =
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    uint8_t blk64[64];

    /* CRC-32 standard check vectors */
    CHECK(xring_npu_crc32(NULL, 0u) == 0u);
    CHECK(xring_npu_crc32((const uint8_t *)"", 0u) == 0u);
    CHECK(xring_npu_crc32((const uint8_t *)"123456789", 9u) == 0xCBF43926u);

    /* NIST FIPS 180-4 SHA-256 vectors */
    xring_npu_sha256((const uint8_t *)"", 0u, digest);
    CHECK(xring_npu_hex_encode(digest, 32u, hex, sizeof(hex)) == 0);
    CHECK(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

    xring_npu_sha256((const uint8_t *)"abc", 3u, digest);
    CHECK(xring_npu_hex_encode(digest, 32u, hex, sizeof(hex)) == 0);
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    xring_npu_sha256((const uint8_t *)kMsgLong, strlen(kMsgLong), digest);
    CHECK(xring_npu_hex_encode(digest, 32u, hex, sizeof(hex)) == 0);
    CHECK(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);

    /* Exact 55 / 56 / 63 / 64 block boundary lengths */
    memset(blk64, 'a', sizeof(blk64));
    xring_npu_sha256(blk64, 55u, digest);
    CHECK(xring_npu_hex_encode(digest, 32u, hex, sizeof(hex)) == 0);
    CHECK(strcmp(hex, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318") == 0);
    xring_npu_sha256(blk64, 56u, digest);
    CHECK(xring_npu_hex_encode(digest, 32u, hex, sizeof(hex)) == 0);
    CHECK(strcmp(hex, "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a") == 0);
    xring_npu_sha256(blk64, 64u, digest);
    CHECK(xring_npu_hex_encode(digest, 32u, hex, sizeof(hex)) == 0);
    CHECK(strcmp(hex, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb") == 0);

    /* Hex decode edge cases */
    CHECK(xring_npu_hex_decode("FFE0", dec, 2u) == 0 && dec[0] == 0xFFu && dec[1] == 0xE0u);
    CHECK(xring_npu_hex_decode("abc", dec, 2u) == -EINVAL);
    CHECK(xring_npu_hex_decode("zzzz", dec, 2u) == -EINVAL);
    CHECK(xring_npu_hex_decode("", dec, (SIZE_MAX / 2u) + 1u) == -EINVAL);
    CHECK(xring_npu_hex_decode("", dec, SIZE_MAX) == -EINVAL);
    CHECK(xring_npu_hex_encode(digest, 32u, hex, 64u) == -ENOSPC);
    CHECK(strcmp(xring_npu_version_string(), "0.1.0") == 0);
    CHECK(xring_npu_strerror(-EADDRINUSE) != NULL);
}

static void test_formats_and_quotas(void)
{
    uint32_t dims[6] = { 3u, 5u, 1u, 1u, 1u, 1u };
    uint32_t big[2] = { 0xFFFFFFFFu, 0xFFFFFFFFu };
    uint32_t huge3[3] = { 0x1000000u, 0x1000000u, 0x1000000u };
    uint64_t elems = 0u, bytes = 0u;
    enum xring_npu_tensor_format fmt;
    enum xring_npu_quant_format qfmt;
    uint32_t i;

    /* VIP-SRAM quota for [2, 2, 2, 2, 1, 1] MiB */
    CHECK(xring_npu_vip_sram_quota_for_cores(0u) == 0u);
    CHECK(xring_npu_vip_sram_quota_for_cores(1u) == 2u * XRING_NPU_MIB);
    CHECK(xring_npu_vip_sram_quota_for_cores(2u) == 4u * XRING_NPU_MIB);
    CHECK(xring_npu_vip_sram_quota_for_cores(3u) == 6u * XRING_NPU_MIB);
    CHECK(xring_npu_vip_sram_quota_for_cores(4u) == 8u * XRING_NPU_MIB);
    CHECK(xring_npu_vip_sram_quota_for_cores(5u) == 9u * XRING_NPU_MIB);
    CHECK(xring_npu_vip_sram_quota_for_cores(6u) == 10u * XRING_NPU_MIB);
    CHECK(xring_npu_vip_sram_quota_for_cores(7u) == 0u);

    /* Sub-byte INT4/UINT4 odd element rounding: 15 elems -> 8 bytes */
    CHECK(xring_npu_calc_tensor_bytes(XRING_NPU_FMT_INT4, dims, 2u, &elems, &bytes) == 0);
    CHECK(elems == 15u && bytes == 8u);
    CHECK(xring_npu_calc_tensor_bytes(XRING_NPU_FMT_UINT4, dims, 2u, &elems, &bytes) == 0);
    CHECK(elems == 15u && bytes == 8u);
    CHECK(xring_npu_calc_tensor_bytes(XRING_NPU_FMT_FP64, dims, 2u, &elems, &bytes) == 0);
    CHECK(elems == 15u && bytes == 120u);

    /* Overflow checks */
    CHECK(xring_npu_calc_tensor_bytes(XRING_NPU_FMT_FP64, big, 2u, &elems, &bytes) == -EOVERFLOW);
    CHECK(xring_npu_calc_tensor_bytes(XRING_NPU_FMT_UINT8, huge3, 3u, &elems, &bytes) == -EOVERFLOW);
    dims[1] = 0u;
    CHECK(xring_npu_calc_tensor_bytes(XRING_NPU_FMT_UINT8, dims, 2u, &elems, &bytes) == -EINVAL);
    CHECK(xring_npu_calc_tensor_bytes(XRING_NPU_FMT_UINT8, dims, 0u, &elems, &bytes) == -EINVAL);
    CHECK(xring_npu_calc_tensor_bytes(XRING_NPU_FMT_UINT8, dims, 7u, &elems, &bytes) == -EINVAL);
    CHECK(xring_npu_calc_tensor_bytes(XRING_NPU_FMT_MAX, dims, 1u, &elems, &bytes) == -EINVAL);

    /* Name roundtrip for all formats & quants */
    for (i = 0u; i < (uint32_t)XRING_NPU_FMT_MAX; i++) {
        const char *nm = xring_npu_format_name((enum xring_npu_tensor_format)i);
        CHECK(xring_npu_format_from_name(nm, &fmt) == 0 && (uint32_t)fmt == i);
        CHECK(xring_npu_format_bits(fmt) > 0u);
    }
    for (i = 0u; i < (uint32_t)XRING_NPU_QUANT_MAX; i++) {
        const char *nm = xring_npu_quant_name((enum xring_npu_quant_format)i);
        CHECK(xring_npu_quant_from_name(nm, &qfmt) == 0 && (uint32_t)qfmt == i);
    }
    CHECK(xring_npu_format_from_name("bad", &fmt) == -EINVAL);
    CHECK(xring_npu_quant_from_name("bad", &qfmt) == -EINVAL);

    /* IEEE 754 binary32 scale checks */
    CHECK(!xring_npu_f32_bits_is_pos_finite(0x00000000u)); /* +0.0 */
    CHECK(!xring_npu_f32_bits_is_pos_finite(0x80000000u)); /* -0.0 */
    CHECK(!xring_npu_f32_bits_is_pos_finite(0xBF800000u)); /* -1.0 */
    CHECK(!xring_npu_f32_bits_is_pos_finite(0x7F800000u)); /* +Inf */
    CHECK(!xring_npu_f32_bits_is_pos_finite(0xFF800000u)); /* -Inf */
    CHECK(!xring_npu_f32_bits_is_pos_finite(0x7FC00000u)); /* qNaN */
    CHECK(!xring_npu_f32_bits_is_pos_finite(0x7F800001u)); /* sNaN */
    CHECK(xring_npu_f32_bits_is_pos_finite(0x00000001u));  /* min subnormal > 0 */
    CHECK(xring_npu_f32_bits_is_pos_finite(0x3F800000u));  /* 1.0 */
    CHECK(xring_npu_f32_bits_is_pos_finite(0x7F7FFFFFu));  /* FLT_MAX */
}

static void test_nbg_parse_and_every_byte_tamper(void)
{
    uint8_t *b1 = NULL, *b2 = NULL, *plain = NULL;
    size_t l1 = 0u, l2 = 0u, lp = 0u;
    struct xring_npu_nbg_info info;
    struct xring_npu_nbg_parse_opts opts;
    size_t pos;

    /* Dual synth determinism */
    make_simple_nbg(2u, 4u * XRING_NPU_MIB, 2u, 1u, XRING_NPU_FMT_UINT8, 8u, 16u, true, &b1, &l1);
    make_simple_nbg(2u, 4u * XRING_NPU_MIB, 2u, 1u, XRING_NPU_FMT_UINT8, 8u, 16u, true, &b2, &l2);
    CHECK(l1 == l2 && memcmp(b1, b2, l1) == 0);
    xring_npu_free(b2);

    memset(&opts, 0, sizeof(opts));
    opts.flags = XRING_NPU_NBG_F_REQUIRE_INTEGRITY;
    CHECK(xring_npu_nbg_parse(b1, l1, &opts, &info) == 0);
    CHECK(info.has_xcrc);
    CHECK(info.core_count == 2u && info.vip_sram_size == 4u * XRING_NPU_MIB);
    CHECK(info.input_count == 2u && info.output_count == 1u);
    CHECK(info.inputs[0].byte_size == 128u);

    /* EXHAUSTIVE single-byte tamper test: flip EVERY byte in [0, l1) */
    for (pos = 0u; pos < l1; pos++) {
        struct xring_npu_nbg_info bad_info;
        b1[pos] ^= 0x01u;
        int rc = xring_npu_nbg_parse(b1, l1, NULL, &bad_info);
        CHECK(rc != 0);
        b1[pos] ^= 0x01u;
    }

    /* Stripping XCRC to (0,0) passes structural mode but fails REQUIRE_INTEGRITY */
    {
        struct xring_npu_nbg_info bad_info;
        write_le32_u(b1 + XRING_NPU_NBG_XCRC_MAGIC_OFF, 0u);
        write_le32_u(b1 + XRING_NPU_NBG_XCRC_VALUE_OFF, 0u);
        CHECK(xring_npu_nbg_parse(b1, l1, NULL, &info) == 0 && !info.has_xcrc);
        CHECK(xring_npu_nbg_parse(b1, l1, &opts, &bad_info) == -EBADMSG);
        CHECK(bad_info.file_size == 0u); /* Verify Fail-Closed zeroed output on error */
    }

    /* Supplying external SHA-256 / CRC-32 satisfies REQUIRE_INTEGRITY */
    opts.flags = XRING_NPU_NBG_F_REQUIRE_INTEGRITY | XRING_NPU_NBG_F_CHECK_SHA256 | XRING_NPU_NBG_F_CHECK_CRC32;
    opts.expected_crc32 = info.file_crc32;
    memcpy(opts.expected_sha256, info.file_sha256, 32u);
    CHECK(xring_npu_nbg_parse(b1, l1, &opts, &info) == 0);
    opts.expected_sha256[31] ^= 0x80u;
    CHECK(xring_npu_nbg_parse(b1, l1, &opts, &info) == -EBADMSG);

    /* Structural negative mutations on plain (no XCRC) NBG */
    make_simple_nbg(1u, 2u * XRING_NPU_MIB, 1u, 1u, XRING_NPU_FMT_FP16, 4u, 4u, false, &plain, &lp);
    CHECK(xring_npu_nbg_parse(plain, lp, NULL, &info) == 0);
    CHECK(xring_npu_nbg_parse(plain, XRING_NPU_NBG_HEADER_BYTES - 1u, NULL, &info) == -EBADMSG);

    /* Exceed VIP-SRAM per-core quota (1 core max = 2 MiB) */
    write_le32_u(plain + 0x174u, 2u * XRING_NPU_MIB + 1u);
    CHECK(xring_npu_nbg_parse(plain, lp, NULL, &info) == -ENOMEM);
    write_le32_u(plain + 0x174u, 2u * XRING_NPU_MIB);

    /* Non-zero AXI-SRAM rejected */
    write_le32_u(plain + 0x168u, 4096u);
    CHECK(xring_npu_nbg_parse(plain, lp, NULL, &info) == -EBADMSG);
    write_le32_u(plain + 0x168u, 0u);

    /* Non-power-of-two pool alignment rejected */
    write_le32_u(plain + 0x160u, 48u);
    CHECK(xring_npu_nbg_parse(plain, lp, NULL, &info) == -EBADMSG);
    write_le32_u(plain + 0x160u, 64u);

    /* Non-zero reserved byte rejected */
    plain[0x100u] = 0x5Au;
    CHECK(xring_npu_nbg_parse(plain, lp, NULL, &info) == -EBADMSG);
    plain[0x100u] = 0u;

    /* Bad hw_target rejected unless ALLOW_ANY_TARGET; 0 / 0xFFFFFFFF always rejected */
    write_le32_u(plain + 0x008u, 0x12345678u);
    CHECK(xring_npu_nbg_parse(plain, lp, NULL, &info) == -EBADMSG);
    memset(&opts, 0, sizeof(opts));
    opts.flags = XRING_NPU_NBG_F_ALLOW_ANY_TARGET;
    CHECK(xring_npu_nbg_parse(plain, lp, &opts, &info) == 0);
    write_le32_u(plain + 0x008u, 0xFFFFFFFFu);
    CHECK(xring_npu_nbg_parse(plain, lp, &opts, &info) == -EBADMSG);
    write_le32_u(plain + 0x008u, 0u);
    CHECK(xring_npu_nbg_parse(plain, lp, &opts, &info) == -EBADMSG);
    write_le32_u(plain + 0x008u, XRING_NPU_NBG_HW_TARGET_O1);

    /* Overlapping section rejected */
    write_le32_u(plain + XRING_NPU_NBG_SEC_TABLE_OFF + 8u, XRING_NPU_NBG_HEADER_BYTES);
    CHECK(xring_npu_nbg_parse(plain, lp, NULL, &info) == -EBADMSG);
    write_le32_u(plain + XRING_NPU_NBG_SEC_TABLE_OFF + 8u,
                 XRING_NPU_NBG_HEADER_BYTES + XRING_NPU_NBG_IO_ENTRY_BYTES);

    /* 32-bit section offset+size wraparound rejected */
    write_le32_u(plain + XRING_NPU_NBG_SEC_TABLE_OFF + 10u * 8u, 0xFFFFF000u);
    write_le32_u(plain + XRING_NPU_NBG_SEC_TABLE_OFF + 10u * 8u + 4u, 0x00002000u);
    CHECK(xring_npu_nbg_parse(plain, lp, NULL, &info) == -EBADMSG);
    write_le32_u(plain + XRING_NPU_NBG_SEC_TABLE_OFF + 10u * 8u, (uint32_t)lp);
    write_le32_u(plain + XRING_NPU_NBG_SEC_TABLE_OFF + 10u * 8u + 4u, 0u);

    /* NaN quantization scale rejected */
    write_le32_u(plain + XRING_NPU_NBG_HEADER_BYTES + 0x2Cu, 0x7FC00000u);
    CHECK(xring_npu_nbg_parse(plain, lp, NULL, &info) == -EBADMSG);
    write_le32_u(plain + XRING_NPU_NBG_HEADER_BYTES + 0x2Cu, 0x3B808081u);

    /* Exact half-open interval overlap oracle at UINT64_MAX boundary */
    CHECK(xring_npu_ranges_overlap_u64(UINT64_MAX, 1u, UINT64_MAX, 1u));
    CHECK(xring_npu_ranges_overlap_u64(UINT64_MAX - 10u, 20u, UINT64_MAX, 1u));
    CHECK(xring_npu_ranges_overlap_u64(UINT64_MAX, 1u, UINT64_MAX - 10u, 11u));
    CHECK(!xring_npu_ranges_overlap_u64(UINT64_MAX - 10u, 10u, UINT64_MAX, 1u));
    CHECK(xring_npu_ranges_overlap_u64(UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX));
    CHECK(!xring_npu_ranges_overlap_u64(UINT64_MAX, 0u, UINT64_MAX, 1u));

    /* Unknown NBG parse flag bits must fail closed with -EINVAL */
    memset(&opts, 0, sizeof(opts));
    opts.flags = 0x80000000u;
    CHECK(xring_npu_nbg_parse(b1, l1, &opts, &info) == -EINVAL);

    /* Trailing gap byte rejected by default, accepted with ALLOW_GAPS */
    {
        uint8_t *gap = (uint8_t *)calloc(1u, lp + 4u);
        CHECK(gap != NULL);
        memcpy(gap, plain, lp);
        CHECK(xring_npu_nbg_parse(gap, lp + 4u, NULL, &info) == -EBADMSG);
        opts.flags = XRING_NPU_NBG_F_ALLOW_GAPS;
        CHECK(xring_npu_nbg_parse(gap, lp + 4u, &opts, &info) == 0);
        free(gap);
    }

    xring_npu_free(b1);
    xring_npu_free(plain);
}

static uint8_t *make_os4_ext_nbg(uint32_t version, uint32_t hdr_bytes, uint32_t gap_bytes,
                                 size_t *out_len)
{
    uint32_t in_off  = hdr_bytes;
    uint32_t out_off = in_off + XRING_NPU_NBG_IO_ENTRY_BYTES;
    uint32_t lay_off = out_off + XRING_NPU_NBG_IO_ENTRY_BYTES;
    uint32_t op_off  = lay_off + XRING_NPU_NBG_LAYER_ENTRY_BYTES;
    uint32_t lcd_off = op_off + XRING_NPU_NBG_OP_ENTRY_BYTES + gap_bytes;
    uint32_t lcd_sz  = 64u;
    size_t total     = (size_t)lcd_off + (size_t)lcd_sz;
    uint8_t *buf     = (uint8_t *)calloc(1u, total);

    if (!buf)
        return NULL;

    write_le32_u(buf + 0x000u, XRING_NPU_NBG_MAGIC_LE);
    write_le32_u(buf + 0x004u, version);
    write_le32_u(buf + 0x008u, XRING_NPU_NBG_HW_TARGET_O1);
    memcpy(buf + 0x00Cu, "os4_ext_vpmn", 12u);
    write_le32_u(buf + 0x04Cu, 1u);     /* layer_count */
    write_le32_u(buf + 0x050u, 1u);     /* operation_count */
    write_le32_u(buf + 0x054u, 1u);     /* input_count */
    write_le32_u(buf + 0x058u, 1u);     /* output_count */
    write_le32_u(buf + 0x060u, 1u);     /* core_count */
    write_le32_u(buf + 0x15Cu, 4096u);  /* pool_size */
    write_le32_u(buf + 0x160u, 64u);    /* pool_align */
    write_le32_u(buf + 0x168u, 0u);     /* axi_sram_size == 0 */
    write_le32_u(buf + 0x174u, 65536u); /* vip_sram_size */

    write_le32_u(buf + XRING_NPU_NBG_SEC_TABLE_OFF + 0u * 8u, in_off);
    write_le32_u(buf + XRING_NPU_NBG_SEC_TABLE_OFF + 0u * 8u + 4u, XRING_NPU_NBG_IO_ENTRY_BYTES);
    write_le32_u(buf + XRING_NPU_NBG_SEC_TABLE_OFF + 1u * 8u, out_off);
    write_le32_u(buf + XRING_NPU_NBG_SEC_TABLE_OFF + 1u * 8u + 4u, XRING_NPU_NBG_IO_ENTRY_BYTES);
    write_le32_u(buf + XRING_NPU_NBG_SEC_TABLE_OFF + 2u * 8u, lay_off);
    write_le32_u(buf + XRING_NPU_NBG_SEC_TABLE_OFF + 2u * 8u + 4u, XRING_NPU_NBG_LAYER_ENTRY_BYTES);
    write_le32_u(buf + XRING_NPU_NBG_SEC_TABLE_OFF + 3u * 8u, op_off);
    write_le32_u(buf + XRING_NPU_NBG_SEC_TABLE_OFF + 3u * 8u + 4u, XRING_NPU_NBG_OP_ENTRY_BYTES);
    write_le32_u(buf + XRING_NPU_NBG_SEC_TABLE_OFF + 5u * 8u, lcd_off);
    write_le32_u(buf + XRING_NPU_NBG_SEC_TABLE_OFF + 5u * 8u + 4u, lcd_sz);

    /* Input: UINT8 16x16x4x1, default QUANT_NONE (scale=0, +0x28=0, +0x30=0) */
    write_le32_u(buf + in_off + 0x00u, 4u);
    write_le32_u(buf + in_off + 0x04u, 16u);
    write_le32_u(buf + in_off + 0x08u, 16u);
    write_le32_u(buf + in_off + 0x0Cu, 4u);
    write_le32_u(buf + in_off + 0x10u, 1u);
    write_le32_u(buf + in_off + 0x1Cu, (uint32_t)XRING_NPU_FMT_UINT8);
    write_le32_u(buf + in_off + 0x24u, (uint32_t)XRING_NPU_QUANT_NONE);
    memcpy(buf + in_off + 0x34u, "in0", 3u);

    /* Output: UINT8 16x16x4x1, QUANT_NONE */
    write_le32_u(buf + out_off + 0x00u, 4u);
    write_le32_u(buf + out_off + 0x04u, 16u);
    write_le32_u(buf + out_off + 0x08u, 16u);
    write_le32_u(buf + out_off + 0x0Cu, 4u);
    write_le32_u(buf + out_off + 0x10u, 1u);
    write_le32_u(buf + out_off + 0x1Cu, (uint32_t)XRING_NPU_FMT_UINT8);
    write_le32_u(buf + out_off + 0x24u, (uint32_t)XRING_NPU_QUANT_NONE);
    memcpy(buf + out_off + 0x34u, "out0", 4u);

    buf[lcd_off] = 0x5Au;
    *out_len = total;
    return buf;
}

static void test_nbg_v21_forbid_xcrc_and_os4_quant(void)
{
    uint8_t *xcrc_nb = NULL, *clean_nb = NULL;
    size_t xcrc_len = 0u, clean_len = 0u;
    uint8_t *v20_ext = NULL, *v21_ext = NULL, *gap64 = NULL;
    size_t v20_len = 0u, v21_len = 0u, gap64_len = 0u;
    struct xring_npu_nbg_parse_opts opts;
    struct xring_npu_nbg_info info;

    /* 1. XRING_NPU_NBG_F_FORBID_XCRC enforcement (P0-6) */
    make_simple_nbg(1u, 65536u, 1u, 1u, XRING_NPU_FMT_FP16, 4u, 4u, true, &xcrc_nb, &xcrc_len);
    make_simple_nbg(1u, 65536u, 1u, 1u, XRING_NPU_FMT_FP16, 4u, 4u, false, &clean_nb, &clean_len);

    CHECK(xring_npu_nbg_parse(xcrc_nb, xcrc_len, NULL, &info) == 0 && info.has_xcrc);
    memset(&opts, 0, sizeof(opts));
    opts.flags = XRING_NPU_NBG_F_FORBID_XCRC;
    CHECK(xring_npu_nbg_parse(xcrc_nb, xcrc_len, &opts, &info) == -EBADMSG);
    CHECK(info.file_size == 0u);

    /* Even with valid external SHA-256, FORBID_XCRC MUST reject in-place XCRC */
    xring_npu_sha256(xcrc_nb, xcrc_len, opts.expected_sha256);
    opts.flags = XRING_NPU_NBG_F_FORBID_XCRC | XRING_NPU_NBG_F_REQUIRE_INTEGRITY |
                 XRING_NPU_NBG_F_CHECK_SHA256;
    CHECK(xring_npu_nbg_parse(xcrc_nb, xcrc_len, &opts, &info) == -EBADMSG);

    /* Clean (0, 0) container passes FORBID_XCRC and FORBID_XCRC + external SHA-256 */
    memset(&opts, 0, sizeof(opts));
    opts.flags = XRING_NPU_NBG_F_FORBID_XCRC;
    CHECK(xring_npu_nbg_parse(clean_nb, clean_len, &opts, &info) == 0 && !info.has_xcrc);
    memcpy(opts.expected_sha256, info.file_sha256, 32u);
    opts.flags = XRING_NPU_NBG_F_FORBID_XCRC | XRING_NPU_NBG_F_REQUIRE_INTEGRITY |
                 XRING_NPU_NBG_F_CHECK_SHA256;
    CHECK(xring_npu_nbg_parse(clean_nb, clean_len, &opts, &info) == 0 && !info.has_xcrc);

    /* FORBID_XCRC + REQUIRE_INTEGRITY without external digest MUST fail closed */
    opts.flags = XRING_NPU_NBG_F_FORBID_XCRC | XRING_NPU_NBG_F_REQUIRE_INTEGRITY;
    CHECK(xring_npu_nbg_parse(clean_nb, clean_len, &opts, &info) == -EBADMSG);

    /* Non-zero +0x14C value alone rejected by FORBID_XCRC */
    write_le32_u(clean_nb + XRING_NPU_NBG_XCRC_VALUE_OFF, 0x12345678u);
    opts.flags = XRING_NPU_NBG_F_FORBID_XCRC;
    CHECK(xring_npu_nbg_parse(clean_nb, clean_len, &opts, &info) == -EBADMSG);
    xring_npu_free(xcrc_nb);
    xring_npu_free(clean_nb);

    /* 2. OS4 v0x00010020 (0x398 extended header) + qfmt==2 quantization head */
    v20_ext = make_os4_ext_nbg(XRING_NPU_NBG_VERSION_O1, XRING_NPU_NBG_HDR_OS4_V32_BYTES, 12u, &v20_len);
    CHECK(v20_ext != NULL);
    memset(&opts, 0, sizeof(opts));
    opts.flags = XRING_NPU_NBG_F_FORBID_XCRC;
    CHECK(xring_npu_nbg_parse(v20_ext, v20_len, &opts, &info) == 0);
    CHECK(info.version == XRING_NPU_NBG_VERSION_O1 && info.input_count == 1u && info.output_count == 1u);

    /* Extended header tail smuggling [0x288..0x398) rejected */
    v20_ext[0x288u] = 0x01u;
    CHECK(xring_npu_nbg_parse(v20_ext, v20_len, &opts, &info) == -EBADMSG);
    v20_ext[0x288u] = 0x00u;
    v20_ext[0x397u] = 0xFFu;
    CHECK(xring_npu_nbg_parse(v20_ext, v20_len, &opts, &info) == -EBADMSG);
    v20_ext[0x397u] = 0x00u;

    /* OS4 v0x00010020 qfmt==2 (AFFINE_ASYM): +0x30=tf_zero_point(128) & +0x28=aux(-93) */
    write_le32_u(v20_ext + XRING_NPU_NBG_HDR_OS4_V32_BYTES + 0x24u, (uint32_t)XRING_NPU_QUANT_AFFINE_ASYM);
    write_le32_u(v20_ext + XRING_NPU_NBG_HDR_OS4_V32_BYTES + 0x28u, (uint32_t)-93);
    write_le32_u(v20_ext + XRING_NPU_NBG_HDR_OS4_V32_BYTES + 0x2Cu, 0x3C000000u); /* 1/128 */
    write_le32_u(v20_ext + XRING_NPU_NBG_HDR_OS4_V32_BYTES + 0x30u, 128u);
    CHECK(xring_npu_nbg_parse(v20_ext, v20_len, &opts, &info) == 0);
    CHECK(info.inputs[0].quant_format == XRING_NPU_QUANT_AFFINE_ASYM &&
          info.inputs[0].zero_point_or_fl == -93 &&
          info.inputs[0].affine_zero_point == 128 &&
          info.inputs[0].scale_f32_bits == 0x3C000000u &&
          info.outputs[0].affine_zero_point == 0);
    free(v20_ext);

    /* 3. OS4 v0x00010021 (0x3B8 extended header, 36 sections, 20B zero alignment gap) */
    v21_ext = make_os4_ext_nbg(XRING_NPU_NBG_VERSION_O1_33, XRING_NPU_NBG_HDR_OS4_V33_BYTES, 20u, &v21_len);
    CHECK(v21_ext != NULL);
    CHECK(xring_npu_nbg_parse(v21_ext, v21_len, &opts, &info) == 0);
    CHECK(info.version == XRING_NPU_NBG_VERSION_O1_33 && !info.has_xcrc);

    /* Truncated v0x00010021 buffer between 0x288 and 0x298 MUST fail closed safely */
    CHECK(xring_npu_nbg_parse(v21_ext, 0x290u, &opts, &info) == -EBADMSG);

    /* Extended header tail smuggling [0x298..0x3B8) rejected */
    v21_ext[0x298u] = 0x01u;
    CHECK(xring_npu_nbg_parse(v21_ext, v21_len, &opts, &info) == -EBADMSG);
    v21_ext[0x298u] = 0x00u;
    v21_ext[0x3B7u] = 0x5Au;
    CHECK(xring_npu_nbg_parse(v21_ext, v21_len, &opts, &info) == -EBADMSG);
    v21_ext[0x3B7u] = 0x00u;

    /* Non-zero byte in <64B alignment gap rejected */
    {
        uint32_t gap_pos = XRING_NPU_NBG_HDR_OS4_V33_BYTES +
                           2u * XRING_NPU_NBG_IO_ENTRY_BYTES +
                           XRING_NPU_NBG_LAYER_ENTRY_BYTES +
                           XRING_NPU_NBG_OP_ENTRY_BYTES + 4u;
        v21_ext[gap_pos] = 0x01u;
        CHECK(xring_npu_nbg_parse(v21_ext, v21_len, &opts, &info) == -EBADMSG);
        v21_ext[gap_pos] = 0x00u;
    }

    /* Section 35 (v33-only slot) overlap with LCD section rejected */
    {
        uint32_t lcd_off = XRING_NPU_NBG_HDR_OS4_V33_BYTES +
                           2u * XRING_NPU_NBG_IO_ENTRY_BYTES +
                           XRING_NPU_NBG_LAYER_ENTRY_BYTES +
                           XRING_NPU_NBG_OP_ENTRY_BYTES + 20u;
        write_le32_u(v21_ext + XRING_NPU_NBG_SEC_TABLE_OFF + 35u * 8u, lcd_off);
        write_le32_u(v21_ext + XRING_NPU_NBG_SEC_TABLE_OFF + 35u * 8u + 4u, 8u);
        CHECK(xring_npu_nbg_parse(v21_ext, v21_len, &opts, &info) == -EBADMSG);
        write_le32_u(v21_ext + XRING_NPU_NBG_SEC_TABLE_OFF + 35u * 8u, 0u);
        write_le32_u(v21_ext + XRING_NPU_NBG_SEC_TABLE_OFF + 35u * 8u + 4u, 0u);
    }

    /* Quantization header rules across qfmt 0/1/2/3 on v0x00010021 */
    {
        uint8_t *io0 = v21_ext + XRING_NPU_NBG_HDR_OS4_V33_BYTES;
        /* qfmt==NONE forbids non-zero +0x30 and non-zero +0x28 */
        write_le32_u(io0 + 0x30u, 128u);
        CHECK(xring_npu_nbg_parse(v21_ext, v21_len, &opts, &info) == -EBADMSG);
        write_le32_u(io0 + 0x30u, 0u);
        write_le32_u(io0 + 0x28u, (uint32_t)-7);
        CHECK(xring_npu_nbg_parse(v21_ext, v21_len, &opts, &info) == -EBADMSG);
        /* qfmt==DFP allows +0x28 fixed_pos, forbids non-zero +0x30 */
        write_le32_u(io0 + 0x24u, (uint32_t)XRING_NPU_QUANT_DFP);
        CHECK(xring_npu_nbg_parse(v21_ext, v21_len, &opts, &info) == 0);
        write_le32_u(io0 + 0x30u, 1u);
        CHECK(xring_npu_nbg_parse(v21_ext, v21_len, &opts, &info) == -EBADMSG);
        /* qfmt==AFFINE_SYM_PC forbids non-zero +0x30 */
        write_le32_u(io0 + 0x24u, (uint32_t)XRING_NPU_QUANT_AFFINE_SYM_PC);
        CHECK(xring_npu_nbg_parse(v21_ext, v21_len, &opts, &info) == -EBADMSG);
        /* qfmt==AFFINE_ASYM accepts +0x28=-127 and +0x30=128 with positive finite scale */
        write_le32_u(io0 + 0x24u, (uint32_t)XRING_NPU_QUANT_AFFINE_ASYM);
        write_le32_u(io0 + 0x28u, (uint32_t)-127);
        write_le32_u(io0 + 0x2Cu, 0x3B808081u);
        write_le32_u(io0 + 0x30u, 128u);
        CHECK(xring_npu_nbg_parse(v21_ext, v21_len, &opts, &info) == 0);
        CHECK(info.inputs[0].quant_format == XRING_NPU_QUANT_AFFINE_ASYM &&
              info.inputs[0].zero_point_or_fl == -127 &&
              info.inputs[0].affine_zero_point == 128);
    }
    free(v21_ext);

    /* 4. Synth/parse consistency: QUANT_NONE with non-zero zero_point_or_fl rejected (-EINVAL) */
    {
        struct xring_npu_nbg_synth_tensor st;
        struct xring_npu_nbg_synth_spec sp;
        uint8_t *bad_b = NULL;
        size_t bad_l = 0u;
        memset(&st, 0, sizeof(st));
        memset(&sp, 0, sizeof(sp));
        st.dim_count = 4u;
        st.dims[0] = 1u; st.dims[1] = 4u; st.dims[2] = 4u; st.dims[3] = 1u;
        st.format = XRING_NPU_FMT_FP16;
        st.quant_format = XRING_NPU_QUANT_NONE;
        st.zero_point_or_fl = 7;
        sp.input_count = 1u; sp.output_count = 1u;
        sp.inputs = &st; sp.outputs = &st;
        CHECK(xring_npu_nbg_synth(&sp, &bad_b, &bad_l) == -EINVAL && bad_b == NULL);
    }

    /* 5. v0x00010021 extended sections 34 & 35 boundary tests (valid, overlap+ALLOW_GAPS, OOB, low empty off) */
    {
        uint32_t hdr = XRING_NPU_NBG_HDR_OS4_V33_BYTES;
        uint32_t o0 = hdr;
        uint32_t o1 = o0 + XRING_NPU_NBG_IO_ENTRY_BYTES;
        uint32_t o2 = o1 + XRING_NPU_NBG_IO_ENTRY_BYTES;
        uint32_t o3 = o2 + XRING_NPU_NBG_LAYER_ENTRY_BYTES;
        uint32_t o5 = o3 + XRING_NPU_NBG_OP_ENTRY_BYTES;
        uint32_t o34 = o5 + 64u + 16u; /* 16B zero alignment gap */
        uint32_t o35 = o34 + 32u;      /* contiguous sec 35 to EOF */
        size_t tot = (size_t)o35 + 48u;
        uint8_t *ext = (uint8_t *)calloc(1u, tot);
        CHECK(ext != NULL);
        if (ext) {
            write_le32_u(ext + 0x000u, XRING_NPU_NBG_MAGIC_LE);
            write_le32_u(ext + 0x004u, XRING_NPU_NBG_VERSION_O1_33);
            write_le32_u(ext + 0x008u, XRING_NPU_NBG_HW_TARGET_O1);
            memcpy(ext + 0x00Cu, "v21_sec34_35", 12u);
            write_le32_u(ext + 0x04Cu, 1u);
            write_le32_u(ext + 0x050u, 1u);
            write_le32_u(ext + 0x054u, 1u);
            write_le32_u(ext + 0x058u, 1u);
            write_le32_u(ext + 0x060u, 1u);
            write_le32_u(ext + 0x15Cu, 4096u);
            write_le32_u(ext + 0x160u, 64u);
            write_le32_u(ext + 0x174u, 65536u);
            write_le32_u(ext + XRING_NPU_NBG_SEC_TABLE_OFF + 0u * 8u, o0);
            write_le32_u(ext + XRING_NPU_NBG_SEC_TABLE_OFF + 0u * 8u + 4u, XRING_NPU_NBG_IO_ENTRY_BYTES);
            write_le32_u(ext + XRING_NPU_NBG_SEC_TABLE_OFF + 1u * 8u, o1);
            write_le32_u(ext + XRING_NPU_NBG_SEC_TABLE_OFF + 1u * 8u + 4u, XRING_NPU_NBG_IO_ENTRY_BYTES);
            write_le32_u(ext + XRING_NPU_NBG_SEC_TABLE_OFF + 2u * 8u, o2);
            write_le32_u(ext + XRING_NPU_NBG_SEC_TABLE_OFF + 2u * 8u + 4u, XRING_NPU_NBG_LAYER_ENTRY_BYTES);
            write_le32_u(ext + XRING_NPU_NBG_SEC_TABLE_OFF + 3u * 8u, o3);
            write_le32_u(ext + XRING_NPU_NBG_SEC_TABLE_OFF + 3u * 8u + 4u, XRING_NPU_NBG_OP_ENTRY_BYTES);
            write_le32_u(ext + XRING_NPU_NBG_SEC_TABLE_OFF + 5u * 8u, o5);
            write_le32_u(ext + XRING_NPU_NBG_SEC_TABLE_OFF + 5u * 8u + 4u, 64u);
            write_le32_u(ext + XRING_NPU_NBG_SEC_TABLE_OFF + 34u * 8u, o34);
            write_le32_u(ext + XRING_NPU_NBG_SEC_TABLE_OFF + 34u * 8u + 4u, 32u);
            write_le32_u(ext + XRING_NPU_NBG_SEC_TABLE_OFF + 35u * 8u, o35);
            write_le32_u(ext + XRING_NPU_NBG_SEC_TABLE_OFF + 35u * 8u + 4u, 48u);
            write_le32_u(ext + o0 + 0x00u, 4u);
            write_le32_u(ext + o0 + 0x04u, 16u); write_le32_u(ext + o0 + 0x08u, 16u);
            write_le32_u(ext + o0 + 0x0Cu, 4u); write_le32_u(ext + o0 + 0x10u, 1u);
            write_le32_u(ext + o0 + 0x1Cu, (uint32_t)XRING_NPU_FMT_UINT8);
            memcpy(ext + o0 + 0x34u, "in0", 3u);
            write_le32_u(ext + o1 + 0x00u, 4u);
            write_le32_u(ext + o1 + 0x04u, 16u); write_le32_u(ext + o1 + 0x08u, 16u);
            write_le32_u(ext + o1 + 0x0Cu, 4u); write_le32_u(ext + o1 + 0x10u, 1u);
            write_le32_u(ext + o1 + 0x1Cu, (uint32_t)XRING_NPU_FMT_UINT8);
            memcpy(ext + o1 + 0x34u, "out0", 4u);

            opts.flags = XRING_NPU_NBG_F_FORBID_XCRC;
            CHECK(xring_npu_nbg_parse(ext, tot, &opts, &info) == 0 &&
                  info.non_empty_sections == 7u &&
                  info.covered_bytes == 116u + 116u + 76u + 32u + 64u + 32u + 48u);

            /* Non-zero byte in 16B gap before sec 34 fails without ALLOW_GAPS, passes with ALLOW_GAPS */
            ext[o5 + 64u + 2u] = 0xAAu;
            CHECK(xring_npu_nbg_parse(ext, tot, &opts, &info) == -EBADMSG);
            opts.flags = XRING_NPU_NBG_F_FORBID_XCRC | XRING_NPU_NBG_F_ALLOW_GAPS;
            CHECK(xring_npu_nbg_parse(ext, tot, &opts, &info) == 0);
            ext[o5 + 64u + 2u] = 0x00u;

            /* Overlap between sec 34 & sec 35 MUST still fail even with ALLOW_GAPS */
            write_le32_u(ext + XRING_NPU_NBG_SEC_TABLE_OFF + 35u * 8u, o34 + 16u);
            CHECK(xring_npu_nbg_parse(ext, tot, &opts, &info) == -EBADMSG);

            /* sec 35 OOB by 1 byte rejected */
            write_le32_u(ext + XRING_NPU_NBG_SEC_TABLE_OFF + 35u * 8u, o35);
            write_le32_u(ext + XRING_NPU_NBG_SEC_TABLE_OFF + 35u * 8u + 4u, 49u);
            CHECK(xring_npu_nbg_parse(ext, tot, &opts, &info) == -EBADMSG);

            /* sec 35 empty with offset < hdr_bytes rejected */
            write_le32_u(ext + XRING_NPU_NBG_SEC_TABLE_OFF + 35u * 8u, 0x200u);
            write_le32_u(ext + XRING_NPU_NBG_SEC_TABLE_OFF + 35u * 8u + 4u, 0u);
            CHECK(xring_npu_nbg_parse(ext, tot, &opts, &info) == -EBADMSG);
            free(ext);
        }
    }

    /* >=64B zero alignment gap rejected by default, accepted with ALLOW_GAPS */
    gap64 = make_os4_ext_nbg(XRING_NPU_NBG_VERSION_O1_33, XRING_NPU_NBG_HDR_OS4_V33_BYTES, 64u, &gap64_len);
    CHECK(gap64 != NULL);
    opts.flags = XRING_NPU_NBG_F_FORBID_XCRC;
    CHECK(xring_npu_nbg_parse(gap64, gap64_len, &opts, &info) == -EBADMSG);
    opts.flags = XRING_NPU_NBG_F_FORBID_XCRC | XRING_NPU_NBG_F_ALLOW_GAPS;
    CHECK(xring_npu_nbg_parse(gap64, gap64_len, &opts, &info) == 0);
    free(gap64);
}

static void test_runtime_lifecycle_overlap_and_power(const char *tmp_dir)
{
    struct xring_npu_mock_dev mock;
    struct xring_npu_dev_ops mops;
    struct xring_npu_session_cfg scfg;
    struct xring_npu_session *sess = NULL;
    struct xring_npu_device_info dinfo;
    struct xring_npu_buf_info b0, b1, b2, bro, bocm, bdup;
    struct xring_npu_tensor_binding in_b[2], out_b[2];
    struct xring_npu_submit_req req;
    struct xring_npu_job_info jinfo;
    uint8_t *nbg22 = NULL, *nbg4m = NULL;
    size_t l22 = 0u, l4m = 0u;
    uint32_t m22 = 0u, m_a = 0u, m_b = 0u, m_c = 0u, m_over = 0u;
    uint32_t jid = 0u, jid2 = 0u, cancelled = 0u, applied_hz = 0u;
    bool released = false;
    char sysfs_dir[512], fp[600];

    /* Prepare mock sysfs devfreq dir */
    (void)snprintf(sysfs_dir, sizeof(sysfs_dir), "%s/mock_devfreq", tmp_dir);
    (void)mkdir(sysfs_dir, 0755);
    (void)snprintf(fp, sizeof(fp), "%s/cur_freq", sysfs_dir);
    CHECK(xring_npu_write_file_atomic(fp, (const uint8_t *)"538000000\n", 10u) == 0);
    (void)snprintf(fp, sizeof(fp), "%s/min_freq", sysfs_dir);
    CHECK(xring_npu_write_file_atomic(fp, (const uint8_t *)"177000000\n", 10u) == 0);
    (void)snprintf(fp, sizeof(fp), "%s/max_freq", sysfs_dir);
    CHECK(xring_npu_write_file_atomic(fp, (const uint8_t *)"1200000000\n", 11u) == 0);

    CHECK(xring_npu_mock_dev_init(&mock) == 0);
    xring_npu_mock_dev_ops(&mock, &mops);
    memset(&scfg, 0, sizeof(scfg));
    scfg.ops = &mops;
    scfg.sysfs_devfreq_dir = sysfs_dir;
    scfg.rpmsg_retry_max = 6u;
    scfg.idle_grace_ms = 1000u;

    /* Illegal ioctl on mock fd fails cleanly */
    CHECK(mops.ioctl_fn(&mock, 999, 0xDEAD0000u, NULL) == -EBADF);
    CHECK(mock.illegal_ioctl_count == 1u);

    /* Boot failure leaves 0 open fds */
    mock.inject_boot_fail = true;
    CHECK(xring_npu_session_create(&scfg, &sess) == 0);
    CHECK(xring_npu_session_power_up(sess) == -EIO);
    CHECK(mock.open_fd_count == 0u && !mock.powered_on);
    mock.inject_boot_fail = false;

    /* Exceeding rpmsg open retry limit rolls back cdev_fd */
    mock.rpmsg_open_enodev_count = 10u;
    CHECK(xring_npu_session_power_up(sess) == -ENODEV);
    CHECK(mock.open_fd_count == 0u && !mock.powered_on);

    /* Bounded rpmsg open retry succeeds after 4 ENODEVs */
    mock.rpmsg_open_enodev_count = 4u;
    CHECK(xring_npu_session_power_up(sess) == 0);
    CHECK(mock.powered_on && mock.open_fd_count == 3u);

    /* Illegal ioctl on open mock cdev returns -EINVAL */
    CHECK(mops.ioctl_fn(&mock, 100, 0xC00458FFu, NULL) == -EINVAL);
    CHECK(mock.illegal_ioctl_count == 2u);

    /* Probe sysfs & device info */
    CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0);
    CHECK(dinfo.sysfs_cur_freq_hz == 538000000u);
    CHECK(dinfo.sysfs_min_freq_hz == 177000000u);
    CHECK(dinfo.sysfs_max_freq_hz == 1200000000u);
    CHECK(dinfo.temp_mc == 32500 && dinfo.heap_idr >= 1 && dinfo.heap_idr <= 7);

    /* Memory::Map flag guard (must include MCU or NPU) */
    CHECK(xring_npu_buf_map_dmabuf(sess, 10, 4096u, 0u, XRING_NPU_IOMMU_READ, false, &b0) == -EINVAL);
    CHECK(xring_npu_buf_map_dmabuf(sess, 10, 4096u, XRING_NPU_MAP_FLAG_CPU, XRING_NPU_IOMMU_READ, false, &b0) == -EINVAL);
    CHECK(xring_npu_buf_map_dmabuf(sess, 10, 4096u, 0x8u, XRING_NPU_IOMMU_READ, false, &b0) == -EINVAL);
    CHECK(xring_npu_buf_map_dmabuf(sess, 10, 4096u, XRING_NPU_MAP_FLAG_ALL, 0u, false, &b0) == -EINVAL);

    /* Injected map failure tracks kernel if_memmap quirk */
    mock.inject_map_fail = true;
    CHECK(xring_npu_buf_map_dmabuf(sess, 10, 4096u, XRING_NPU_MAP_FLAG_ALL, XRING_NPU_IOMMU_READ, false, &b0) == -ENOMEM);
    mock.inject_map_fail = false;
    CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0 && dinfo.kernel_if_memmap_shadow == 1u);

    /* Map normal buffers + read-only buffer + duplicate rejection */
    CHECK(xring_npu_buf_map_dmabuf(sess, 10, 4096u, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, true, &b0) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, 10, 4096u, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ, false, &b1) == -EEXIST);
    /* Same fd with different size allowed to test fd-level overlap detection */
    CHECK(xring_npu_buf_map_dmabuf(sess, 10, 8192u, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, false, &bdup) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, 11, 4096u, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, false, &b1) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, 12, 4096u, XRING_NPU_MAP_FLAG_NPU,
                                   XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, false, &b2) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, 13, 4096u, XRING_NPU_MAP_FLAG_NPU,
                                   XRING_NPU_IOMMU_READ, false, &bro) == 0);

    /* OCM 252 KiB exact quota after DPU 4 MiB carve-out */
    CHECK(xring_npu_buf_alloc_ocm(sess, 256u * 1024u, XRING_NPU_IOMMU_READ, &bocm) == -ENOMEM);
    CHECK(xring_npu_buf_alloc_ocm(sess, XRING_NPU_OCM_USABLE_PAGE_BYTES,
                                  XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, &bocm) == 0);
    CHECK(xring_npu_buf_alloc_ocm(sess, 4096u, XRING_NPU_IOMMU_READ, &b1) == -ENOMEM);
    CHECK(xring_npu_buf_unmap(sess, bocm.handle) == 0);

    /* Cumulative 10 MiB VIP-SRAM quota enforcement across models */
    make_simple_nbg(2u, 4u * XRING_NPU_MIB, 2u, 2u, XRING_NPU_FMT_UINT8, 8u, 16u, true, &nbg4m, &l4m);
    make_simple_nbg(1u, 2u * XRING_NPU_MIB, 2u, 2u, XRING_NPU_FMT_UINT8, 8u, 16u, true, &nbg22, &l22);
    CHECK(xring_npu_model_load(sess, nbg4m, l4m, NULL, &m_a, NULL) == 0);
    CHECK(xring_npu_model_load(sess, nbg4m, l4m, NULL, &m_b, NULL) == 0);
    CHECK(xring_npu_model_load(sess, nbg22, l22, NULL, &m22, NULL) == 0); /* 4+4+2 = 10 MiB */
    CHECK(xring_npu_model_load(sess, nbg22, l22, NULL, &m_over, NULL) == -ENOMEM);
    CHECK(xring_npu_model_unload(sess, m_a) == 0);
    CHECK(xring_npu_model_unload(sess, m_b) == 0);
    CHECK(xring_npu_model_load(sess, nbg4m, l4m, NULL, &m_c, NULL) == 0);
    CHECK(xring_npu_model_unload(sess, m_c) == 0);
    xring_npu_free(nbg4m);
    xring_npu_free(nbg22);

    /* Prepare base 2-in / 2-out request (128 B each) */
    memset(&req, 0, sizeof(req));
    req.model_handle = m22;
    req.perf_level = XRING_NPU_PERF_HIGH;
    req.priority = 2u;
    req.num_inputs = 2u;
    req.num_outputs = 2u;
    req.inputs = in_b;
    req.outputs = out_b;

    /* R/R input sharing allowed + adjacent non-overlapping outputs allowed */
    in_b[0] = (struct xring_npu_tensor_binding){ b0.handle, 0u, 128u };
    in_b[1] = (struct xring_npu_tensor_binding){ b0.handle, 0u, 128u };
    out_b[0] = (struct xring_npu_tensor_binding){ b1.handle, 0u, 128u };
    out_b[1] = (struct xring_npu_tensor_binding){ b1.handle, 128u, 128u };
    CHECK(xring_npu_job_run_sync(sess, &req, &jinfo) == 0);
    CHECK(jinfo.state == XRING_NPU_JOB_COMPLETED && jinfo.voted_freq_hz == XRING_NPU_OPP3_HZ);
    CHECK(xring_npu_buf_query(sess, b0.handle, &b0) == 0 && b0.refcount == 0u);

    /* W/W overlapping outputs (1-byte overlap) rejected */
    out_b[1] = (struct xring_npu_tensor_binding){ b1.handle, 127u, 128u };
    CHECK(xring_npu_job_run_sync(sess, &req, &jinfo) == -EADDRINUSE);

    /* R/W overlapping same handle rejected */
    out_b[0] = (struct xring_npu_tensor_binding){ b0.handle, 127u, 128u };
    out_b[1] = (struct xring_npu_tensor_binding){ b1.handle, 0u, 128u };
    CHECK(xring_npu_job_run_sync(sess, &req, &jinfo) == -EADDRINUSE);

    /* R/W overlapping via DIFFERENT handle aliasing SAME dmabuf_fd=10 rejected */
    out_b[0] = (struct xring_npu_tensor_binding){ bdup.handle, 64u, 128u };
    CHECK(xring_npu_job_run_sync(sess, &req, &jinfo) == -EADDRINUSE);

    /* R/W adjacent non-overlapping on same handle allowed */
    out_b[0] = (struct xring_npu_tensor_binding){ b0.handle, 128u, 128u };
    CHECK(xring_npu_job_run_sync(sess, &req, &jinfo) == 0);

    /* Output on read-only IOMMU slot rejected -EACCES */
    out_b[0] = (struct xring_npu_tensor_binding){ bro.handle, 0u, 128u };
    CHECK(xring_npu_job_run_sync(sess, &req, &jinfo) == -EACCES);

    /* u32 offset + length overflow rejected -EOVERFLOW */
    out_b[0] = (struct xring_npu_tensor_binding){ b2.handle, 0xFFFFFFC0u, 128u };
    CHECK(xring_npu_job_run_sync(sess, &req, &jinfo) == -EOVERFLOW);

    /* Submit queued job -> busy checks -> cancel -> reap */
    out_b[0] = (struct xring_npu_tensor_binding){ b2.handle, 0u, 128u };
    CHECK(xring_npu_job_submit(sess, &req, &jid) == 0);
    CHECK(xring_npu_model_unload(sess, m22) == -EBUSY);
    CHECK(xring_npu_buf_unmap(sess, b0.handle) == -EBUSY);
    CHECK(xring_npu_buf_unmap(sess, b2.handle) == -EBUSY);
    CHECK(xring_npu_job_reap(sess, jid) == -EBUSY);
    CHECK(xring_npu_job_cancel(sess, jid) == 0);
    CHECK(mock.cancel_msg_count == 1u);
    CHECK(xring_npu_job_cancel(sess, jid) == -EALREADY);
    CHECK(xring_npu_job_reap(sess, jid) == 0);

    /* cancel_all drains multiple queued jobs */
    CHECK(xring_npu_job_submit(sess, &req, &jid) == 0);
    CHECK(xring_npu_job_submit(sess, &req, &jid2) == 0);
    CHECK(xring_npu_job_cancel_all(sess, &cancelled) == 0 && cancelled == 2u);
    CHECK(xring_npu_job_reap(sess, jid) == 0 && xring_npu_job_reap(sess, jid2) == 0);

    /* RPMSG I/O error releases all buffer/model refcounts */
    mock.inject_rpmsg_io_fail = true;
    CHECK(xring_npu_job_run_sync(sess, &req, &jinfo) == -EIO);
    CHECK(jinfo.state == XRING_NPU_JOB_FAILED);
    mock.inject_rpmsg_io_fail = false;

    /* Explicit OPP snapping check (355 MHz intermediate OPP) */
    CHECK(xring_npu_session_set_freq(sess, XRING_NPU_PERF_IDLE, 300000000u, &applied_hz) == 0);
    CHECK(applied_hz == XRING_NPU_OPP1_HZ && mock.voted_min_hz == XRING_NPU_OPP1_HZ);

    /* Unmap & unload -> idle grace timer enforcement */
    CHECK(xring_npu_session_release_idle(sess, true, &released) == -EBUSY);
    CHECK(xring_npu_buf_unmap(sess, b0.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess, bdup.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess, b1.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess, b2.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess, bro.handle) == 0);
    CHECK(xring_npu_model_unload(sess, m22) == 0);

    xring_npu_mock_dev_advance_ms(&mock, 999u);
    CHECK(xring_npu_session_release_idle(sess, false, &released) == 0 && !released);
    CHECK(mock.powered_on);

    xring_npu_mock_dev_advance_ms(&mock, 1u);
    CHECK(xring_npu_session_release_idle(sess, false, &released) == 0 && released);
    CHECK(!mock.powered_on && mock.open_fd_count == 0u && mock.voted_min_hz == 0u);
    CHECK(mock.rpmsg_fd_closed_flag);
    CHECK(mock.boot_count == mock.shutdown_count);

    CHECK(xring_npu_session_destroy(sess) == 0);
    CHECK(mock.open_fd_count == 0u);
    xring_npu_mock_dev_destroy(&mock);
}

static void test_nnrt_hdi_adapter(void)
{
    struct xring_npu_mock_dev mock;
    struct xring_npu_dev_ops mops;
    struct xring_npu_session_cfg scfg;
    struct xring_npu_nnrt_device *dev = NULL;
    struct xring_npu_nnrt_prepared_model *pm = NULL;
    struct xring_npu_nnrt_model_config mcfg;
    struct xring_npu_nnrt_caps caps;
    struct xring_npu_buf_info bi, bo;
    struct xring_npu_nnrt_io_tensor tin, tout;
    struct xring_npu_job_info jinfo;
    uint32_t op_ids[6] = { 0u, 202u, 203u, 211u, 212u, UINT32_MAX };
    bool sup[6];
    uint8_t *nbg = NULL, *exp_buf = NULL;
    size_t nbg_len = 0u, exp_len = 0u;
    uint32_t i;

    CHECK(xring_npu_nnrt_get_supported_ops(op_ids, 6u, sup) == 0);
    CHECK(sup[0] && sup[1] && sup[2] && sup[3] && !sup[4] && !sup[5]);
    CHECK(xring_npu_nnrt_custom_op_name(202u) == NULL);
    CHECK(strcmp(xring_npu_nnrt_custom_op_name(203u), "CUSTOM_RMSNORM") == 0);
    CHECK(xring_npu_nnrt_custom_op_name(211u) != NULL);
    CHECK(xring_npu_nnrt_custom_op_name(212u) == NULL);

    for (i = 1u; i <= (uint32_t)XRING_NPU_NNRT_DTYPE_UINT4; i++) {
        enum xring_npu_tensor_format fmt;
        CHECK(xring_npu_nnrt_dtype_to_format((enum xring_npu_nnrt_data_type)i, &fmt) == 0);
        CHECK((uint32_t)xring_npu_format_to_nnrt_dtype(fmt) == i);
    }

    CHECK(xring_npu_mock_dev_init(&mock) == 0);
    xring_npu_mock_dev_ops(&mock, &mops);
    memset(&scfg, 0, sizeof(scfg));
    scfg.ops = &mops;
    CHECK(xring_npu_nnrt_device_open(&scfg, &dev) == 0);
    CHECK(xring_npu_nnrt_query_caps(dev, &caps) == 0);
    CHECK(caps.hdi_major == 2u && caps.hdi_minor == 1u);
    CHECK(caps.primary_op_count == 203u && caps.custom_op_count == 9u && caps.total_op_count == 212u);
    CHECK(!caps.dynamic_input_supported && caps.model_cache_supported && caps.offline_aot_only);

    make_simple_nbg(1u, 1048576u, 1u, 1u, XRING_NPU_FMT_INT8, 4u, 32u, true, &nbg, &nbg_len);
    memset(&mcfg, 0, sizeof(mcfg));
    mcfg.enable_float16 = true;
    mcfg.mode = XRING_NPU_NNRT_PERF_EXTREME;
    mcfg.priority = XRING_NPU_NNRT_PRIO_HIGH;
    mcfg.require_nbg_integrity = true;

    CHECK(xring_npu_nnrt_prepare_from_cache(dev, nbg, nbg_len, &mcfg, &pm) == 0);
    CHECK(xring_npu_nnrt_device_close(dev) == -EBUSY);

    /* Export cache byte-exact match */
    CHECK(xring_npu_nnrt_export_cache(pm, NULL, 0u, &exp_len) == 0 && exp_len == nbg_len);
    exp_buf = (uint8_t *)malloc(exp_len);
    CHECK(exp_buf != NULL);
    CHECK(xring_npu_nnrt_export_cache(pm, exp_buf, exp_len - 1u, &exp_len) == -ENOSPC);
    CHECK(xring_npu_nnrt_export_cache(pm, exp_buf, exp_len, &exp_len) == 0);
    CHECK(memcmp(exp_buf, nbg, nbg_len) == 0);
    free(exp_buf);
    xring_npu_free(nbg);

    CHECK(xring_npu_buf_map_dmabuf(xring_npu_nnrt_device_session(dev), 20, 4096u,
                                   XRING_NPU_MAP_FLAG_ALL, XRING_NPU_IOMMU_READ, false, &bi) == 0);
    CHECK(xring_npu_buf_map_dmabuf(xring_npu_nnrt_device_session(dev), 21, 4096u,
                                   XRING_NPU_MAP_FLAG_ALL, XRING_NPU_IOMMU_WRITE, false, &bo) == 0);

    memset(&tin, 0, sizeof(tin));
    tin.data_type = XRING_NPU_NNRT_DTYPE_INT8;
    tin.layout = XRING_NPU_NNRT_LAYOUT_NHWC;
    tin.dim_count = 2u; tin.dims[0] = 4u; tin.dims[1] = 32u;
    tin.buf_handle = bi.handle; tin.data_length = 128u;

    tout = tin;
    tout.buf_handle = bo.handle;
    CHECK(xring_npu_nnrt_run(pm, &tin, 1u, &tout, 1u, &jinfo) == 0);
    CHECK(jinfo.voted_freq_hz == XRING_NPU_OPP4_HZ);

    /* Mismatched dtype, dim, and length fail closed */
    tin.data_type = XRING_NPU_NNRT_DTYPE_UINT8;
    CHECK(xring_npu_nnrt_run(pm, &tin, 1u, &tout, 1u, &jinfo) == -EINVAL);
    tin.data_type = XRING_NPU_NNRT_DTYPE_INT8;
    tin.dims[1] = 31u;
    CHECK(xring_npu_nnrt_run(pm, &tin, 1u, &tout, 1u, &jinfo) == -EINVAL);
    tin.dims[1] = 32u;
    tin.data_length = 127u;
    CHECK(xring_npu_nnrt_run(pm, &tin, 1u, &tout, 1u, &jinfo) == -EINVAL);

    CHECK(xring_npu_nnrt_prepared_destroy(pm) == 0);
    CHECK(xring_npu_nnrt_device_close(dev) == 0);
    CHECK(mock.open_fd_count == 0u && !mock.powered_on && mock.voted_min_hz == 0u);
    xring_npu_mock_dev_destroy(&mock);
}

static void test_sandbox_and_safe_file_io(const char *tmp_dir)
{
    struct xring_npu_sandbox_policy base, p;
    struct xring_npu_sandbox_audit aud;
    const char *good_env[2] = { "LC_ALL=C", "TMPDIR=/var/cache/aot/tmp" };
    const char *bad_env1[1] = { "LD_PRELOAD=/opt/evil.so" };
    const char *bad_env2[1] = { "TMPDIR=/dev/shm" };
    char real_dir[512], link_dir[512], real_file[600], link_file[600], fifo_path[600];
    char via_link_dir[640], out_path[600];
    uint8_t *rbuf = NULL;
    size_t rlen = 0u;

    memset(&base, 0, sizeof(base));
    base.compiler_bin_path = "/opt/aot/bin/compiler";
    base.input_model_path = "/opt/aot/models/in.onnx";
    base.work_dir = "/var/cache/aot/work";
    base.output_nbg_path = "/var/cache/aot/work/out.nb";
    base.compiler_ro_mount = true;
    base.input_ro_mount = true;
    base.no_new_privs = true;
    base.seccomp_zero_ioctl = true;
    base.uid = 65534u;
    base.gid = 65534u;
    base.timeout_sec = 60u;
    base.mem_limit_mib = 512u;
    base.env_count = 2u;
    base.envp = good_env;

    CHECK(xring_npu_sandbox_audit(&base, &aud) == 0 && aud.compliant && aud.violation_count == 0u);

    p = base; p.allow_dev_ioctl = true;
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_DEV_ACCESS));
    p = base; p.allow_network = true;
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_NETWORK));
    p = base; p.no_new_privs = false;
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_NO_NEW_PRIVS));
    p = base; p.seccomp_zero_ioctl = false;
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_NO_SECCOMP));
    p = base; p.compiler_ro_mount = false;
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_RO_VIOLATION));
    p = base; p.uid = 0u;
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_PRIV_UID));
    p = base; p.timeout_sec = 0u;
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_LIMITS));
    CHECK(XRING_NPU_SBX_MAX_MEM_MIB == 65536u && XRING_NPU_SBX_DEFAULT_MEM_MIB == 16384u);
    p = base; p.mem_limit_mib = 0u;
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_LIMITS));
    p = base; p.mem_limit_mib = 15u;
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_LIMITS));
    p = base; p.mem_limit_mib = 16u;
    CHECK(xring_npu_sandbox_audit(&p, &aud) == 0 && aud.compliant);
    p = base; p.mem_limit_mib = XRING_NPU_SBX_DEFAULT_MEM_MIB;
    CHECK(xring_npu_sandbox_audit(&p, &aud) == 0 && aud.compliant);
    p = base; p.mem_limit_mib = XRING_NPU_SBX_MAX_MEM_MIB;
    CHECK(xring_npu_sandbox_audit(&p, &aud) == 0 && aud.compliant);
    p = base; p.mem_limit_mib = XRING_NPU_SBX_MAX_MEM_MIB + 1u;
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_LIMITS));
    p = base; p.mem_limit_mib = 0xFFFFFFFFu;
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_LIMITS));
    p = base; p.input_model_path = "/dev/hpc-cdev";
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_DEV_ACCESS));
    p = base; p.input_model_path = "/opt/aot/../etc/passwd";
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_PATH_TRAVERSAL));
    p = base; p.output_nbg_path = "/var/cache/aot/work2/out.nb"; /* prefix trick */
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_OUTPUT_ESCAPE));
    p = base; p.env_count = 1u; p.envp = bad_env1;
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_UNSAFE_ENV));
    p = base; p.env_count = 1u; p.envp = bad_env2;
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_UNSAFE_ENV));
    p = base; p.compiler_bin_path = "/";
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_PATH_TRAVERSAL));
    p = base; p.input_model_path = "/var/cache/aot/work/out.nb"; /* aliases output */
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_RO_VIOLATION));
    p = base; p.compiler_bin_path = "/var/cache/aot/work/out.nb"; /* aliases output */
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_RO_VIOLATION));
    p = base; p.compiler_bin_path = "/var/cache/aot/work/vcompiler"; /* RO inside writable work_dir */
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_RO_VIOLATION));
    p = base; p.input_model_path = "/var/cache/aot/work/in.onnx"; /* RO inside writable work_dir */
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_RO_VIOLATION));
    {
        const char *env_root[1] = { "TMPDIR=/" };
        const char *env_cache_root[1] = { "XRING_AOT_CACHE_DIR=/" };
        const char *env_dup[2] = { "LC_ALL=C", "LC_ALL=C" };
        p = base; p.env_count = 1u; p.envp = env_root;
        CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_UNSAFE_ENV));
        p = base; p.env_count = 1u; p.envp = env_cache_root;
        CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_UNSAFE_ENV));
        p = base; p.env_count = 2u; p.envp = env_dup;
        CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM && (aud.violation_mask & XRING_NPU_SBX_ERR_UNSAFE_ENV));
    }

    CHECK(!xring_npu_sandbox_op_allowed("ioctl"));
    CHECK(!xring_npu_sandbox_op_allowed("socket"));
    CHECK(!xring_npu_sandbox_op_allowed("ptrace"));
    CHECK(!xring_npu_sandbox_op_allowed("clone"));
    CHECK(!xring_npu_sandbox_op_allowed("clone3"));
    CHECK(!xring_npu_sandbox_op_allowed("execve"));
    CHECK(!xring_npu_sandbox_op_allowed("execveat"));
    CHECK(!xring_npu_sandbox_op_allowed("kexec_file_load"));
    CHECK(!xring_npu_sandbox_op_allowed("memfd_create"));
    CHECK(!xring_npu_sandbox_op_allowed("unknown_syscall"));
    CHECK(xring_npu_sandbox_op_allowed("read"));
    CHECK(xring_npu_sandbox_op_allowed("mmap"));
    /* P0-6 Bionic+musl minimal seccomp allowlist parity (incl. statx/rseq/ioctl_tcgets) */
    CHECK(xring_npu_sandbox_op_allowed("statx"));
    CHECK(xring_npu_sandbox_op_allowed("rseq"));
    CHECK(xring_npu_sandbox_op_allowed("ioctl_tcgets"));
    CHECK(xring_npu_sandbox_op_allowed("prctl"));
    CHECK(xring_npu_sandbox_op_allowed("madvise"));
    CHECK(xring_npu_sandbox_op_allowed("mremap"));
    CHECK(xring_npu_sandbox_op_allowed("fstatfs"));
    CHECK(xring_npu_sandbox_op_allowed("faccessat"));
    CHECK(xring_npu_sandbox_op_allowed("readlinkat"));
    CHECK(xring_npu_sandbox_op_allowed("fcntl"));
    CHECK(xring_npu_sandbox_op_allowed("rt_sigaction"));
    CHECK(xring_npu_sandbox_op_allowed("rt_sigprocmask"));
    CHECK(xring_npu_sandbox_op_allowed("sigaltstack"));
    CHECK(xring_npu_sandbox_op_allowed("set_tid_address"));
    CHECK(xring_npu_sandbox_op_allowed("set_robust_list"));
    CHECK(xring_npu_sandbox_op_allowed("sched_getaffinity"));
    CHECK(xring_npu_sandbox_op_allowed("sched_getscheduler"));
    CHECK(xring_npu_sandbox_op_allowed("getuid"));
    CHECK(xring_npu_sandbox_op_allowed("geteuid"));
    CHECK(xring_npu_sandbox_op_allowed("getgid"));
    CHECK(xring_npu_sandbox_op_allowed("getegid"));

    /* VIV_GPU_FILE canonical non-/dev path allowlist check */
    CHECK(xring_npu_sandbox_env_allowed("VIV_GPU_FILE=/vendor/etc/npu/compiler/o1.config"));
    CHECK(!xring_npu_sandbox_env_allowed("VIV_GPU_FILE=/"));
    CHECK(!xring_npu_sandbox_env_allowed("VIV_GPU_FILE=/dev/null"));
    CHECK(!xring_npu_sandbox_env_allowed("VIV_GPU_FILE=/opt/../etc/passwd"));

    /* Safe file I/O: symlink target, symlink parent, FIFO, empty, oversize */
    (void)snprintf(real_dir, sizeof(real_dir), "%s/real_d", tmp_dir);
    (void)snprintf(link_dir, sizeof(link_dir), "%s/link_d", tmp_dir);
    (void)snprintf(real_file, sizeof(real_file), "%s/data.bin", real_dir);
    (void)snprintf(link_file, sizeof(link_file), "%s/data.lnk", real_dir);
    (void)snprintf(fifo_path, sizeof(fifo_path), "%s/pipe.fifo", real_dir);
    (void)snprintf(via_link_dir, sizeof(via_link_dir), "%s/data.bin", link_dir);
    (void)snprintf(out_path, sizeof(out_path), "%s/out.nb", link_dir);

    (void)mkdir(real_dir, 0755);
    CHECK(xring_npu_write_file_atomic(real_file, (const uint8_t *)"hello", 5u) == 0);
    CHECK(xring_npu_read_file_bounded(real_file, 16u, &rbuf, &rlen) == 0 && rlen == 5u);
    xring_npu_free(rbuf);
    CHECK(xring_npu_read_file_bounded(real_file, 4u, &rbuf, &rlen) == -EFBIG);

    (void)unlink(link_dir);
    (void)unlink(link_file);
    (void)unlink(fifo_path);
    CHECK(symlink(real_dir, link_dir) == 0);
    CHECK(symlink(real_file, link_file) == 0);
    CHECK(mkfifo(fifo_path, 0644) == 0);

    CHECK(xring_npu_read_file_bounded(link_file, 16u, &rbuf, &rlen) == -ELOOP);
    CHECK(xring_npu_read_file_bounded(via_link_dir, 16u, &rbuf, &rlen) == -ELOOP);
    CHECK(xring_npu_read_file_bounded(fifo_path, 16u, &rbuf, &rlen) == -EINVAL);
    CHECK(xring_npu_read_file_bounded(real_dir, 16u, &rbuf, &rlen) == -EINVAL);
    CHECK(xring_npu_write_file_atomic(link_file, (const uint8_t *)"x", 1u) == -ELOOP);
    CHECK(xring_npu_write_file_atomic(out_path, (const uint8_t *)"x", 1u) == -ELOOP);
    CHECK(xring_npu_write_file_atomic(fifo_path, (const uint8_t *)"x", 1u) == -EINVAL);

    /* Sandbox filesystem symlink detection */
    p = base;
    p.work_dir = link_dir;
    p.output_nbg_path = out_path;
    p.check_fs_symlinks = true;
    CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM &&
          aud.violation_mask == XRING_NPU_SBX_ERR_SYMLINK_PATH);

    /* Sandbox rejects symlink TMPDIR and existing FIFO output when check_fs_symlinks=true */
    {
        char tmp_env[640];
        const char *sym_env[1];
        (void)snprintf(tmp_env, sizeof(tmp_env), "TMPDIR=%s", link_dir);
        sym_env[0] = tmp_env;
        p = base;
        p.env_count = 1u;
        p.envp = sym_env;
        p.check_fs_symlinks = true;
        CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM &&
              (aud.violation_mask & XRING_NPU_SBX_ERR_SYMLINK_PATH));

        (void)snprintf(tmp_env, sizeof(tmp_env), "VIV_GPU_FILE=%s", link_file);
        sym_env[0] = tmp_env;
        p = base;
        p.env_count = 1u;
        p.envp = sym_env;
        p.check_fs_symlinks = true;
        CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM &&
              (aud.violation_mask & XRING_NPU_SBX_ERR_SYMLINK_PATH));

        p = base;
        p.work_dir = real_dir;
        p.output_nbg_path = fifo_path;
        p.check_fs_symlinks = true;
        CHECK(xring_npu_sandbox_audit(&p, &aud) == -EPERM &&
              (aud.violation_mask & XRING_NPU_SBX_ERR_OUTPUT_ESCAPE));
    }

    /* POSIX chardev opener rejects symlink parent in dev_root */
    {
        struct xring_npu_session_cfg pcfg;
        struct xring_npu_session *psess = NULL;
        memset(&pcfg, 0, sizeof(pcfg));
        pcfg.dev_root = link_dir;
        CHECK(xring_npu_session_create(&pcfg, &psess) == 0);
        CHECK(xring_npu_session_power_up(psess) == -ELOOP);
        CHECK(xring_npu_session_destroy(psess) == 0);
    }

    /* Sysfs reader rejects symlink dir and >64B values */
    {
        char big_sysfs[512], big_fp[600];
        uint8_t digits[70];
        uint32_t hz = 0u;
        memset(digits, '1', sizeof(digits));
        CHECK(xring_npu_read_sysfs_devfreq(link_dir, &hz, NULL, NULL) == -ELOOP);
        (void)snprintf(big_sysfs, sizeof(big_sysfs), "%s/big_sysfs", tmp_dir);
        (void)mkdir(big_sysfs, 0755);
        (void)snprintf(big_fp, sizeof(big_fp), "%s/cur_freq", big_sysfs);
        CHECK(xring_npu_write_file_atomic(big_fp, digits, sizeof(digits)) == 0);
        CHECK(xring_npu_read_sysfs_devfreq(big_sysfs, &hz, NULL, NULL) == -EFBIG);

        /* Embedded NUL truncation regression ("1200000000\0JUNK" MUST be rejected) */
        {
            static const uint8_t nul_val[] = "1200000000\0JUNK";
            CHECK(xring_npu_write_file_atomic(big_fp, nul_val, sizeof(nul_val) - 1u) == 0);
            CHECK(xring_npu_read_sysfs_devfreq(big_sysfs, &hz, NULL, NULL) == -EBADMSG);
        }

        /* Reject sym//file, sym/./file, trailing slash */
        {
            char dbl[640], dot[640], trl[640];
            CHECK(snprintf(dbl, sizeof(dbl), "%s//data.bin", link_dir) < (int)sizeof(dbl));
            CHECK(snprintf(dot, sizeof(dot), "%s/./data.bin", link_dir) < (int)sizeof(dot));
            CHECK(snprintf(trl, sizeof(trl), "%s/", real_file) < (int)sizeof(trl));
            CHECK(xring_npu_read_file_bounded(dbl, 16u, &rbuf, &rlen) == -ELOOP);
            CHECK(xring_npu_read_file_bounded(dot, 16u, &rbuf, &rlen) == -ELOOP);
            CHECK(xring_npu_write_file_atomic(dbl, (const uint8_t *)"x", 1u) == -ELOOP);
            CHECK(xring_npu_write_file_atomic(dot, (const uint8_t *)"x", 1u) == -ELOOP);
            CHECK(xring_npu_read_file_bounded(trl, 16u, &rbuf, &rlen) == -EINVAL);
            CHECK(xring_npu_write_file_atomic(trl, (const uint8_t *)"x", 1u) == -EINVAL);
        }

        /* Execute-only (0111, simulating non-owner 0711/0771) ancestor dir MUST succeed via O_PATH */
        {
            char x_anc[560], x_sub[600], x_file[640];
            CHECK(snprintf(x_anc, sizeof(x_anc), "%s/xonly_anc", tmp_dir) < (int)sizeof(x_anc));
            CHECK(snprintf(x_sub, sizeof(x_sub), "%s/sub", x_anc) < (int)sizeof(x_sub));
            CHECK(snprintf(x_file, sizeof(x_file), "%s/data.bin", x_sub) < (int)sizeof(x_file));
            (void)chmod(x_anc, 0755);
            (void)unlink(x_file); (void)rmdir(x_sub); (void)rmdir(x_anc);
            CHECK(mkdir(x_anc, 0755) == 0);
            CHECK(mkdir(x_sub, 0755) == 0);
            CHECK(chmod(x_anc, 0111) == 0);
            CHECK(xring_npu_write_file_atomic(x_file, (const uint8_t *)"hello", 5u) == 0);
            CHECK(xring_npu_read_file_bounded(x_file, 16u, &rbuf, &rlen) == 0 && rlen == 5u);
            xring_npu_free(rbuf);
            rbuf = NULL;
            CHECK(chmod(x_anc, 0755) == 0);
            (void)unlink(x_file); (void)rmdir(x_sub); (void)rmdir(x_anc);
        }

        /*
         * Realistic Linux sysfs devfreq symlink confinement tests:
         *  - Valid /sys/class/devfreq/npu_freq -> ../../devices/platform/npu_freq/devfreq/npu_freq PASS
         *  - Escape symlink (-> /etc, -> /etc/passwd, -> outside dir) FAIL-CLOSED -ELOOP
         *  - Prefix-confusion symlink (-> ../../devices_evil/npu_freq) & devices root FAIL-CLOSED -ELOOP
         *  - Symlinked leaf attributes (cur_freq / min_freq) inside valid devfreq dir FAIL-CLOSED -ELOOP
         *  - Symlinked sysfs ancestor (/sys/class symlink) & .. traversal FAIL-CLOSED
         */
        {
            char sr[520], p1[600], p2[640], p3[680], p4[720], p5[760];
            char dev_real[760], dev_leaf[800], cls_link[760], cls_link_slash[770];
            char esc_etc[760], esc_passwd[760], esc_out[760], esc_pfx[760], esc_root[760];
            char evil_dev[720], evil_sub[760], evil_cur[800];
            char out_dir[640], out_cur[680];
            char leaf_dir[760], leaf_real_cur[800], leaf_cur_lnk[800], leaf_min_lnk[800];
            char cls_leaf_link[760];
            char bad_anc_sr[600], bad_anc_sys[640], bad_anc_cls[680], bad_anc_path[760];
            char dotdot_path[760];
            uint32_t c_hz = 0u, mn_hz = 0u, mx_hz = 0u;

            CHECK(snprintf(sr, sizeof(sr), "%s/sysroot_df", tmp_dir) < (int)sizeof(sr));
            CHECK(mkdir(sr, 0755) == 0);
            CHECK(snprintf(p1, sizeof(p1), "%s/sys", sr) < (int)sizeof(p1));
            CHECK(mkdir(p1, 0755) == 0);
            CHECK(snprintf(p2, sizeof(p2), "%s/class", p1) < (int)sizeof(p2));
            CHECK(mkdir(p2, 0755) == 0);
            CHECK(snprintf(p3, sizeof(p3), "%s/devfreq", p2) < (int)sizeof(p3));
            CHECK(mkdir(p3, 0755) == 0);

            CHECK(snprintf(p4, sizeof(p4), "%s/devices", p1) < (int)sizeof(p4));
            CHECK(mkdir(p4, 0755) == 0);
            CHECK(snprintf(p5, sizeof(p5), "%s/platform", p4) < (int)sizeof(p5));
            CHECK(mkdir(p5, 0755) == 0);
            CHECK(snprintf(dev_real, sizeof(dev_real), "%s/npu_freq", p5) < (int)sizeof(dev_real));
            CHECK(mkdir(dev_real, 0755) == 0);
            CHECK(snprintf(p5, sizeof(p5), "%s/devfreq", dev_real) < (int)sizeof(p5));
            CHECK(mkdir(p5, 0755) == 0);
            CHECK(snprintf(dev_real, sizeof(dev_real), "%s/npu_freq", p5) < (int)sizeof(dev_real));
            CHECK(mkdir(dev_real, 0755) == 0);

            CHECK(snprintf(dev_leaf, sizeof(dev_leaf), "%s/cur_freq", dev_real) < (int)sizeof(dev_leaf));
            CHECK(xring_npu_write_file_atomic(dev_leaf, (const uint8_t *)"355000000\n", 10u) == 0);
            CHECK(snprintf(dev_leaf, sizeof(dev_leaf), "%s/min_freq", dev_real) < (int)sizeof(dev_leaf));
            CHECK(xring_npu_write_file_atomic(dev_leaf, (const uint8_t *)"177000000\n", 10u) == 0);
            CHECK(snprintf(dev_leaf, sizeof(dev_leaf), "%s/max_freq", dev_real) < (int)sizeof(dev_leaf));
            CHECK(xring_npu_write_file_atomic(dev_leaf, (const uint8_t *)"1200000000\n", 11u) == 0);

            /* 1. Standard Linux devfreq symlink (+ trailing slash variant) MUST succeed */
            CHECK(snprintf(cls_link, sizeof(cls_link), "%s/npu_freq", p3) < (int)sizeof(cls_link));
            CHECK(symlink("../../devices/platform/npu_freq/devfreq/npu_freq", cls_link) == 0);
            CHECK(xring_npu_read_sysfs_devfreq(cls_link, &c_hz, &mn_hz, &mx_hz) == 0);
            CHECK(c_hz == 355000000u && mn_hz == 177000000u && mx_hz == 1200000000u);

            c_hz = mn_hz = mx_hz = 0u;
            CHECK(snprintf(cls_link_slash, sizeof(cls_link_slash), "%s/", cls_link) < (int)sizeof(cls_link_slash));
            CHECK(xring_npu_read_sysfs_devfreq(cls_link_slash, &c_hz, &mn_hz, &mx_hz) == 0);
            CHECK(c_hz == 355000000u && mn_hz == 177000000u && mx_hz == 1200000000u);

            /* 2. Escaped symlinks (-> /etc, -> /etc/passwd, -> outside dir) MUST fail closed -ELOOP */
            CHECK(snprintf(esc_etc, sizeof(esc_etc), "%s/esc_etc", p3) < (int)sizeof(esc_etc));
            CHECK(symlink("/etc", esc_etc) == 0);
            CHECK(xring_npu_read_sysfs_devfreq(esc_etc, &c_hz, NULL, NULL) == -ELOOP);

            CHECK(snprintf(esc_passwd, sizeof(esc_passwd), "%s/esc_passwd", p3) < (int)sizeof(esc_passwd));
            CHECK(symlink("/etc/passwd", esc_passwd) == 0);
            CHECK(xring_npu_read_sysfs_devfreq(esc_passwd, &c_hz, NULL, NULL) == -ELOOP);

            CHECK(snprintf(out_dir, sizeof(out_dir), "%s/outside_fake", tmp_dir) < (int)sizeof(out_dir));
            CHECK(mkdir(out_dir, 0755) == 0);
            CHECK(snprintf(out_cur, sizeof(out_cur), "%s/cur_freq", out_dir) < (int)sizeof(out_cur));
            CHECK(xring_npu_write_file_atomic(out_cur, (const uint8_t *)"999000000\n", 10u) == 0);
            CHECK(snprintf(esc_out, sizeof(esc_out), "%s/esc_out", p3) < (int)sizeof(esc_out));
            CHECK(symlink(out_dir, esc_out) == 0);
            CHECK(xring_npu_read_sysfs_devfreq(esc_out, &c_hz, NULL, NULL) == -ELOOP);

            /* 3. Prefix confusion (../devices_evil/...) and devices root itself MUST fail closed -ELOOP */
            CHECK(snprintf(evil_dev, sizeof(evil_dev), "%s/devices_evil", p1) < (int)sizeof(evil_dev));
            CHECK(mkdir(evil_dev, 0755) == 0);
            CHECK(snprintf(evil_sub, sizeof(evil_sub), "%s/npu_freq", evil_dev) < (int)sizeof(evil_sub));
            CHECK(mkdir(evil_sub, 0755) == 0);
            CHECK(snprintf(evil_cur, sizeof(evil_cur), "%s/cur_freq", evil_sub) < (int)sizeof(evil_cur));
            CHECK(xring_npu_write_file_atomic(evil_cur, (const uint8_t *)"888000000\n", 10u) == 0);
            CHECK(snprintf(esc_pfx, sizeof(esc_pfx), "%s/esc_pfx", p3) < (int)sizeof(esc_pfx));
            CHECK(symlink("../../devices_evil/npu_freq", esc_pfx) == 0);
            CHECK(xring_npu_read_sysfs_devfreq(esc_pfx, &c_hz, NULL, NULL) == -ELOOP);

            CHECK(snprintf(esc_root, sizeof(esc_root), "%s/esc_root", p3) < (int)sizeof(esc_root));
            CHECK(symlink("../../devices", esc_root) == 0);
            CHECK(xring_npu_read_sysfs_devfreq(esc_root, &c_hz, NULL, NULL) == -ELOOP);

            /* 4. Leaf attribute symlinks (cur_freq and optional min_freq) MUST fail closed -ELOOP */
            CHECK(snprintf(leaf_dir, sizeof(leaf_dir), "%s/leaf_sym_test", p4) < (int)sizeof(leaf_dir));
            CHECK(mkdir(leaf_dir, 0755) == 0);
            CHECK(snprintf(leaf_real_cur, sizeof(leaf_real_cur), "%s/real_val", leaf_dir) < (int)sizeof(leaf_real_cur));
            CHECK(xring_npu_write_file_atomic(leaf_real_cur, (const uint8_t *)"538000000\n", 10u) == 0);
            CHECK(snprintf(leaf_cur_lnk, sizeof(leaf_cur_lnk), "%s/cur_freq", leaf_dir) < (int)sizeof(leaf_cur_lnk));
            CHECK(symlink("real_val", leaf_cur_lnk) == 0);
            CHECK(snprintf(cls_leaf_link, sizeof(cls_leaf_link), "%s/npu_leaf_sym", p3) < (int)sizeof(cls_leaf_link));
            CHECK(symlink("../../devices/leaf_sym_test", cls_leaf_link) == 0);
            CHECK(xring_npu_read_sysfs_devfreq(cls_leaf_link, &c_hz, NULL, NULL) == -ELOOP);
            CHECK(xring_npu_read_sysfs_devfreq(leaf_dir, &c_hz, NULL, NULL) == -ELOOP);

            CHECK(unlink(leaf_cur_lnk) == 0);
            CHECK(xring_npu_write_file_atomic(leaf_cur_lnk, (const uint8_t *)"538000000\n", 10u) == 0);
            CHECK(snprintf(leaf_min_lnk, sizeof(leaf_min_lnk), "%s/min_freq", leaf_dir) < (int)sizeof(leaf_min_lnk));
            CHECK(symlink("/etc/passwd", leaf_min_lnk) == 0);
            CHECK(xring_npu_read_sysfs_devfreq(cls_leaf_link, &c_hz, &mn_hz, NULL) == -ELOOP);

            /* 4b. Optional max_freq symlink -> -ELOOP, FIFO on cur_freq/min_freq -> -EINVAL,
             *     and Linux devfreq uncapped ULONG_MAX on optional max_freq -> succeeds with max=0 */
            {
                char leaf_max_p[800], reg_file_p[800], cls_reg_lnk[760];
                CHECK(unlink(leaf_min_lnk) == 0);
                CHECK(snprintf(leaf_max_p, sizeof(leaf_max_p), "%s/max_freq", leaf_dir) < (int)sizeof(leaf_max_p));
                CHECK(symlink("/etc/passwd", leaf_max_p) == 0);
                CHECK(xring_npu_read_sysfs_devfreq(cls_leaf_link, &c_hz, &mn_hz, &mx_hz) == -ELOOP);

                CHECK(unlink(leaf_max_p) == 0);
                CHECK(xring_npu_write_file_atomic(leaf_max_p, (const uint8_t *)"18446744073709551615\n", 21u) == 0);
                c_hz = mn_hz = mx_hz = 123u;
                CHECK(xring_npu_read_sysfs_devfreq(cls_leaf_link, &c_hz, &mn_hz, &mx_hz) == 0);
                CHECK(c_hz == 538000000u && mn_hz == 0u && mx_hz == 0u);

                CHECK(mkfifo(leaf_min_lnk, 0644) == 0);
                CHECK(xring_npu_read_sysfs_devfreq(cls_leaf_link, &c_hz, &mn_hz, &mx_hz) == -EINVAL);
                CHECK(unlink(leaf_min_lnk) == 0);

                CHECK(unlink(leaf_cur_lnk) == 0);
                CHECK(mkfifo(leaf_cur_lnk, 0644) == 0);
                CHECK(xring_npu_read_sysfs_devfreq(cls_leaf_link, &c_hz, NULL, NULL) == -EINVAL);
                CHECK(unlink(leaf_cur_lnk) == 0);
                CHECK(xring_npu_write_file_atomic(leaf_cur_lnk, (const uint8_t *)"538000000\n", 10u) == 0);

                /* Symlink pointing to a regular file inside /sys/devices MUST fail closed -ENOTDIR */
                CHECK(snprintf(reg_file_p, sizeof(reg_file_p), "%s/not_a_dir", p4) < (int)sizeof(reg_file_p));
                CHECK(xring_npu_write_file_atomic(reg_file_p, (const uint8_t *)"x\n", 2u) == 0);
                CHECK(snprintf(cls_reg_lnk, sizeof(cls_reg_lnk), "%s/npu_regfile", p3) < (int)sizeof(cls_reg_lnk));
                CHECK(symlink("../../devices/not_a_dir", cls_reg_lnk) == 0);
                CHECK(xring_npu_read_sysfs_devfreq(cls_reg_lnk, &c_hz, NULL, NULL) == -ENOTDIR);

                /* Execute-only (0111) sysroot ancestor with valid devfreq symlink MUST succeed */
                CHECK(chmod(sr, 0111) == 0);
                c_hz = mn_hz = mx_hz = 0u;
                CHECK(xring_npu_read_sysfs_devfreq(cls_link, &c_hz, &mn_hz, &mx_hz) == 0);
                CHECK(c_hz == 355000000u && mn_hz == 177000000u && mx_hz == 1200000000u);
                CHECK(chmod(sr, 0755) == 0);
            }

            /* 5. Symlinked ancestor /sys/class and .. traversal MUST fail closed */
            CHECK(snprintf(bad_anc_sr, sizeof(bad_anc_sr), "%s/sysroot_bad_anc", tmp_dir) < (int)sizeof(bad_anc_sr));
            CHECK(mkdir(bad_anc_sr, 0755) == 0);
            CHECK(snprintf(bad_anc_sys, sizeof(bad_anc_sys), "%s/sys", bad_anc_sr) < (int)sizeof(bad_anc_sys));
            CHECK(mkdir(bad_anc_sys, 0755) == 0);
            CHECK(snprintf(bad_anc_cls, sizeof(bad_anc_cls), "%s/class", bad_anc_sys) < (int)sizeof(bad_anc_cls));
            CHECK(symlink(p2, bad_anc_cls) == 0);
            CHECK(snprintf(bad_anc_path, sizeof(bad_anc_path), "%s/devfreq/npu_freq", bad_anc_cls) < (int)sizeof(bad_anc_path));
            CHECK(xring_npu_read_sysfs_devfreq(bad_anc_path, &c_hz, NULL, NULL) == -ELOOP);

            CHECK(snprintf(dotdot_path, sizeof(dotdot_path), "%s/class/devfreq/../devices/platform/npu_freq/devfreq/npu_freq", p1) < (int)sizeof(dotdot_path));
            CHECK(xring_npu_read_sysfs_devfreq(dotdot_path, &c_hz, NULL, NULL) == -EACCES);
        }
    }
}

struct tsan_worker_arg {
    struct xring_npu_session *sess;
    uint32_t                  model_handle;
    uint32_t                  tid;
    uint32_t                  iters;
    uint32_t                  errors;
};

static void *tsan_worker(void *raw)
{
    struct tsan_worker_arg *a = (struct tsan_worker_arg *)raw;
    uint32_t i;

    for (i = 0u; i < a->iters; i++) {
        struct xring_npu_buf_info bi, bo;
        struct xring_npu_tensor_binding bind_in, bind_out;
        struct xring_npu_submit_req req;
        struct xring_npu_job_info jinfo;
        struct xring_npu_device_info dinfo;
        int32_t fd_in = (int32_t)(10000u + a->tid * 1000u + i * 2u);
        int32_t fd_out = fd_in + 1;
        uint32_t jid = 0u;
        int rc;

        rc = xring_npu_buf_map_dmabuf(a->sess, fd_in, 4096u, XRING_NPU_MAP_FLAG_ALL,
                                      XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, false, &bi);
        if (rc != 0) { a->errors++; continue; }
        rc = xring_npu_buf_map_dmabuf(a->sess, fd_out, 4096u, XRING_NPU_MAP_FLAG_ALL,
                                      XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, false, &bo);
        if (rc != 0) {
            (void)xring_npu_buf_unmap(a->sess, bi.handle);
            a->errors++;
            continue;
        }

        bind_in = (struct xring_npu_tensor_binding){ bi.handle, 0u, 64u };
        bind_out = (struct xring_npu_tensor_binding){ bo.handle, 0u, 64u };
        memset(&req, 0, sizeof(req));
        req.model_handle = a->model_handle;
        req.perf_level = (enum xring_npu_perf_level)((i % 4u) + 1u);
        req.priority = i % 4u;
        req.num_inputs = 1u;
        req.num_outputs = 1u;
        req.inputs = &bind_in;
        req.outputs = &bind_out;

        if ((i % 3u) == 0u) {
            if (xring_npu_job_submit(a->sess, &req, &jid) != 0 ||
                xring_npu_job_cancel(a->sess, jid) != 0 ||
                xring_npu_job_reap(a->sess, jid) != 0)
                a->errors++;
        } else if ((i % 5u) == 0u) {
            bind_out.buf_handle = bi.handle;
            if (xring_npu_job_run_sync(a->sess, &req, &jinfo) != -EADDRINUSE)
                a->errors++;
        } else {
            if (xring_npu_job_run_sync(a->sess, &req, &jinfo) != 0)
                a->errors++;
        }

        if ((i % 7u) == 0u)
            (void)xring_npu_session_probe_info(a->sess, &dinfo);

        if (xring_npu_buf_unmap(a->sess, bi.handle) != 0) a->errors++;
        if (xring_npu_buf_unmap(a->sess, bo.handle) != 0) a->errors++;
    }
    return NULL;
}

static void test_tsan_concurrency(void)
{
    struct xring_npu_mock_dev mock;
    struct xring_npu_dev_ops mops;
    struct xring_npu_session_cfg scfg;
    struct xring_npu_session *sess = NULL;
    struct xring_npu_device_info dinfo;
    uint8_t *nbg = NULL;
    size_t nbg_len = 0u;
    uint32_t mh = 0u;
    pthread_t th[4];
    struct tsan_worker_arg args[4];
    uint32_t i;

    CHECK(xring_npu_mock_dev_init(&mock) == 0);
    xring_npu_mock_dev_ops(&mock, &mops);
    memset(&scfg, 0, sizeof(scfg));
    scfg.ops = &mops;
    CHECK(xring_npu_session_create(&scfg, &sess) == 0);

    make_simple_nbg(2u, 262144u, 1u, 1u, XRING_NPU_FMT_UINT8, 8u, 8u, true, &nbg, &nbg_len);
    CHECK(xring_npu_model_load(sess, nbg, nbg_len, NULL, &mh, NULL) == 0);
    xring_npu_free(nbg);

    for (i = 0u; i < 4u; i++) {
        args[i].sess = sess;
        args[i].model_handle = mh;
        args[i].tid = i;
        args[i].iters = 40u;
        args[i].errors = 0u;
        CHECK(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0);
    }
    for (i = 0u; i < 4u; i++) {
        CHECK(pthread_join(th[i], NULL) == 0);
        CHECK(args[i].errors == 0u);
    }

    CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0);
    CHECK(dinfo.active_buffers == 0u && dinfo.inflight_jobs == 0u && dinfo.active_models == 1u);
    CHECK(xring_npu_model_unload(sess, mh) == 0);
    CHECK(xring_npu_session_destroy(sess) == 0);
    CHECK(mock.open_fd_count == 0u && !mock.powered_on && mock.voted_min_hz == 0u);
    xring_npu_mock_dev_destroy(&mock);
}

static void test_rpmsg_protocol_ntd_patchio_and_faults(void)
{
    /* 1. Runtime protocol size, offset, opcode, ioctl, and 64-bit timestamp locks */
    CHECK(XRING_NPU_IOMMU_PROT_DEFAULT == 0x7u);
    CHECK(XRING_NPU_IOC_DMA_BUF_SYNC == 0x40086200u);
    CHECK(XRING_NPU_DMA_BUF_SYNC_READ == 1u && XRING_NPU_DMA_BUF_SYNC_WRITE == 2u);
    CHECK(XRING_NPU_DMA_BUF_SYNC_START == 0u && XRING_NPU_DMA_BUF_SYNC_END == 4u);
    CHECK(XRING_NPU_RPMSG_CMD_SUBMIT_TASK == 0x04u);
    CHECK(XRING_NPU_RPMSG_CMD_LAUNCH_TASK == 0x05u);
    CHECK(XRING_NPU_RPMSG_CMD_RELEASE_FREQ == 0x10u);
    CHECK(XRING_NPU_RPMSG_CMD_CREATE_STREAM == 0x12u);
    CHECK(XRING_NPU_RPMSG_CMD_EXIT_STREAM == 0x14u);
    CHECK(XRING_NPU_RPMSG_CMD_CANCEL_TASK == 0x15u);
    CHECK(XRING_NPU_RPMSG_CMD_SET_POWER_MODE == 0x18u);
    CHECK(XRING_NPU_RPMSG_CMD_RELEASE_ALL == 0x19u);
    CHECK(XRING_NPU_RPMSG_CMD_CANCEL_PID == 0x64u);
    CHECK(sizeof(struct xring_npu_rpmsg_hdr) == 16u);
    CHECK(sizeof(struct xring_npu_rpmsg_rsp_hdr) == 44u);
    CHECK(offsetof(struct xring_npu_rpmsg_rsp_hdr, status) == 0x10u);
    CHECK(offsetof(struct xring_npu_rpmsg_rsp_hdr, ts_recv_lo) == 0x14u);
    CHECK(offsetof(struct xring_npu_rpmsg_rsp_hdr, ts_fw_lo) == 0x1Cu);
    CHECK(offsetof(struct xring_npu_rpmsg_rsp_hdr, ts_hw_lo) == 0x24u);
    CHECK(sizeof(struct xring_npu_rpmsg_create_stream_req) == 24u);
    CHECK(sizeof(struct xring_npu_rpmsg_create_stream_rsp) == 48u);
    CHECK(offsetof(struct xring_npu_rpmsg_create_stream_rsp, stream_id) == 0x2Cu);
    CHECK(sizeof(struct xring_npu_rpmsg_submit_task_req) == 48u);
    CHECK(sizeof(struct xring_npu_rpmsg_submit_task_rsp) == 48u);
    CHECK(offsetof(struct xring_npu_rpmsg_submit_task_rsp, task_id) == 0x2Cu);
    CHECK(sizeof(struct xring_npu_rpmsg_launch_task_req) == 156u);
    CHECK(offsetof(struct xring_npu_rpmsg_launch_task_req, vtd_ids) == 0x20u);
    CHECK(offsetof(struct xring_npu_rpmsg_launch_task_req, patch_io_flag) == 0x80u);
    CHECK(offsetof(struct xring_npu_rpmsg_launch_task_req, npu_freq) == 0x98u);
    CHECK(sizeof(struct xring_npu_rpmsg_cancel_task_req) == 20u);
    CHECK(sizeof(struct xring_npu_rpmsg_exit_stream_req) == 20u);
    CHECK(sizeof(struct xring_npu_rpmsg_set_power_mode_req) == 20u);
    CHECK(sizeof(struct xring_npu_rpmsg_set_power_mode_rsp) == 48u);
    CHECK(sizeof(struct xring_npu_rpmsg_release_freq_req) == 24u);
    CHECK(sizeof(struct xring_npu_rpmsg_release_all_req) == 32u);
    CHECK(sizeof(struct xring_npu_ntd_wire_hdr) == 3564u);
    CHECK(offsetof(struct xring_npu_ntd_wire_hdr, cmd_para_arr_mcu_va) == 0xDE4u);
    CHECK(offsetof(struct xring_npu_ntd_wire_hdr, vtd_ptr_arr_mcu_va) == 0xDE8u);
    CHECK(sizeof(struct xring_npu_ntd_cmd_para_wire) == 28u);
    CHECK(sizeof(struct xring_npu_cmd_desc_wire) == 20u);
    CHECK(sizeof(struct xring_npu_vtd_wire) == 128u);
    CHECK(offsetof(struct xring_npu_vtd_wire, cmd_desc) == 0x3Cu);
    CHECK(offsetof(struct xring_npu_vtd_wire, subtasks_mcu_va) == 0x7Cu);
    CHECK(sizeof(struct xring_npu_subtask_wire) == 72u);
    CHECK(offsetof(struct xring_npu_subtask_wire, io_patches_mcu_va) == 0x44u);
    CHECK(sizeof(struct xring_npu_iopatch_wire) == 28u);
    CHECK(offsetof(struct xring_npu_iopatch_wire, size_align64) == 0x08u);
    CHECK(offsetof(struct xring_npu_iopatch_wire, offsets_mcu_va) == 0x10u);
    CHECK(offsetof(struct xring_npu_iopatch_wire, src_offsets_mcu_va) == 0x14u);
    CHECK(offsetof(struct xring_npu_iopatch_wire, transformed_mcu_va) == 0x18u);
    CHECK(XRING_NPU_IOPATCH_TYPE_INPUT == 3u && XRING_NPU_IOPATCH_TYPE_OUTPUT == 4u);

    /* Unaligned-safe 64-bit timestamp pack/unpack at +0x14/+0x1C/+0x24 */
    {
        struct xring_npu_rpmsg_rsp_hdr rh;
        memset(&rh, 0, sizeof(rh));
        xring_npu_rpmsg_rsp_set_ts(&rh, UINT64_C(0x1122334455667788),
                                   UINT64_C(0x99AABBCCDDEEFF01),
                                   UINT64_C(0x0102030405060708));
        CHECK(xring_npu_rpmsg_rsp_ts_recv(&rh) == UINT64_C(0x1122334455667788));
        CHECK(xring_npu_rpmsg_rsp_ts_fw(&rh) == UINT64_C(0x99AABBCCDDEEFF01));
        CHECK(xring_npu_rpmsg_rsp_ts_hw(&rh) == UINT64_C(0x0102030405060708));
    }

    /* 2. Multi-network NTD 32-bit mcu_va relocation & full deserialization verification */
    {
        uint32_t mvas0[2] = { 0xA0010000u, 0xA0020000u };
        uint32_t szs0[2]  = { 4096u, 8192u };
        int32_t  msid0[2] = { 0xC, 0xC };
        int32_t  mss0[2]  = { 0x12, 0x12 };
        int32_t  nsid0[2] = { 0x5, 0x5 };
        int32_t  nss0[2]  = { 0xB, 0xB };
        uint32_t mvas1[1] = { 0xA0030000u };
        uint32_t szs1[1]  = { 16384u };
        int32_t  msid1[1] = { 0xC };
        int32_t  mss1[1]  = { 0x12 };
        int32_t  nsid1[1] = { 0x6 };
        int32_t  nss1[1]  = { 0xC };
        struct xring_npu_ntd_cmd_para_spec cps[2];
        uint8_t inline_p[48]; /* strictly patch_cnt(3) * 16 B */
        uint32_t ip_offs[2]  = { 0xA0010010u, 0xA0010024u };
        uint32_t ip_srcs[2]  = { 0x00000000u, 0x00000040u };
        uint32_t ip_xfm[2]   = { XRING_NPU_IOPATCH_TRANSFORM_DIRECT, XRING_NPU_IOPATCH_TRANSFORM_SHIFT6 };
        struct xring_npu_iopatch_spec ips[1];
        struct xring_npu_subtask_spec sts[1];
        struct xring_npu_vtd_spec vtds[2];
        struct xring_npu_ntd_spec spec;
        uint32_t raw_len = 0u, aligned_len = 0u;
        uint32_t base_va = 0xA0123000u;
        uint8_t *buf = NULL;
        struct xring_npu_ntd_wire_hdr wh;
        struct xring_npu_ntd_cmd_para_wire cpw0;
        struct xring_npu_vtd_wire vw0, vw1;
        struct xring_npu_subtask_wire sw0;
        struct xring_npu_iopatch_wire ipw0;
        uint32_t vptr0 = 0u, vptr1 = 0u;
        uint32_t rd_val = 0u;
        uint32_t k;

        memset(cps, 0, sizeof(cps));
        for (k = 0u; k < sizeof(inline_p); k++) inline_p[k] = (uint8_t)(0x10u + k);
        cps[0].num = 2u; cps[0].mcu_vas = mvas0; cps[0].sizes = szs0;
        cps[0].mcu_sids = msid0; cps[0].mcu_ssids = mss0;
        cps[0].npu_sids = nsid0; cps[0].npu_ssids = nss0;
        cps[1].num = 1u; cps[1].mcu_vas = mvas1; cps[1].sizes = szs1;
        cps[1].mcu_sids = msid1; cps[1].mcu_ssids = mss1;
        cps[1].npu_sids = nsid1; cps[1].npu_ssids = nss1;

        memset(ips, 0, sizeof(ips));
        ips[0].type = XRING_NPU_IOPATCH_TYPE_OUTPUT;
        ips[0].index = 0u;
        ips[0].size_align64 = (100u + 63u) & ~63u;
        ips[0].count = 2u;
        ips[0].offsets = ip_offs;
        ips[0].src_offsets = ip_srcs;
        ips[0].transformed = ip_xfm;

        memset(sts, 0, sizeof(sts));
        sts[0].cmd_desc[0].id_or_addr = 7u;
        sts[0].cmd_desc[0].physical_vip_da = 0x00900000u;
        sts[0].cmd_desc[0].size = 256u;
        sts[0].flags = 0x3u;
        sts[0].io_patch_count = 1u;
        sts[0].io_patches = ips;

        memset(vtds, 0, sizeof(vtds));
        vtds[0].core_count = 6u;
        for (k = 0u; k < 6u; k++) vtds[0].core_id[k] = k;
        vtds[0].vip_sram_size = 10u * XRING_NPU_MIB;
        vtds[0].priority = 2u; vtds[0].timeout = 4000u; vtds[0].task_type = 1u;
        vtds[0].cycle = 100u; vtds[0].fps = 60u; vtds[0].bw = 500u;
        vtds[0].cmd_desc[0].id_or_addr = 1u;
        vtds[0].cmd_desc[0].physical_vip_da = 0x00810000u;
        vtds[0].cmd_desc[0].size = 512u;
        vtds[0].cmd_desc[0].patch_cnt = 3u;
        vtds[0].cmd_desc[0].patch_bytes = inline_p;
        vtds[0].cmd_desc[0].patch_bytes_len = sizeof(inline_p);
        vtds[0].subtask_count = 1u;
        vtds[0].subtasks = sts;

        vtds[1].core_count = 1u; vtds[1].core_id[0] = 0u;
        vtds[1].vip_sram_size = 65536u;

        memset(&spec, 0, sizeof(spec));
        spec.work_mode = 1u; spec.priority = 2u; spec.debug = 0u; spec.profiling = 1u;
        spec.network_num = 2u; spec.set_core = 6u;
        spec.cmd_paras = cps; spec.vtds = vtds;

        /* Sizing pass + boundary rejections */
        {
            uint32_t tmp_raw = 0u, tmp_aln = 0u;
            CHECK(xring_npu_ntd_serialize(&spec, 0u, NULL, 0u, &raw_len, &aligned_len) == 0);
            CHECK(raw_len > sizeof(wh) && aligned_len >= raw_len && (aligned_len % 4096u) == 0u);
            CHECK(xring_npu_ntd_serialize(&spec, 0xA0000001u, NULL, 0u, &tmp_raw, &tmp_aln) == -EINVAL);
            CHECK(xring_npu_ntd_serialize(&spec, 0xFFFFF000u, NULL, 0u, &tmp_raw, &tmp_aln) == -EOVERFLOW);

            buf = (uint8_t *)malloc(aligned_len);
            CHECK(buf != NULL);
            CHECK(xring_npu_ntd_serialize(&spec, 0u, buf, aligned_len, &tmp_raw, &tmp_aln) == -EINVAL);
            CHECK(xring_npu_ntd_serialize(&spec, base_va, buf, aligned_len - 1u, &tmp_raw, &tmp_aln) == -ENOSPC);
            CHECK(xring_npu_ntd_serialize(&spec, base_va, buf, aligned_len, &raw_len, &aligned_len) == 0);
        }

        /* Reverse-walk EVERY 32-bit mcu_va pointer inside serialized NTD */
        memcpy(&wh, buf, sizeof(wh));
        CHECK(wh.work_mode == 1u && wh.priority == 2u && wh.profiling == 1u && wh.network_num == 2u && wh.set_core == 6u);
        for (k = 0u; k < XRING_NPU_NTD_USERCASE_BYTES; k++)
            CHECK(wh.usercase_para[k] == 0u);
        CHECK(wh.cmd_para_arr_mcu_va == base_va + sizeof(wh));

        memcpy(&cpw0, buf + (wh.cmd_para_arr_mcu_va - base_va), sizeof(cpw0));
        CHECK(cpw0.num == 2u);
        /* Block order: hdr -> cmd_para[N] -> cmd_para 6 arrays -> vtd_ptr_arr[N] -> contiguous vtd[N] */
        CHECK(wh.vtd_ptr_arr_mcu_va > cpw0.npu_ssid_arr);
        memcpy(&rd_val, buf + (cpw0.mcu_va_arr - base_va) + 4u, 4u); CHECK(rd_val == 0xA0020000u);
        memcpy(&rd_val, buf + (cpw0.size_arr - base_va) + 4u, 4u); CHECK(rd_val == 8192u);
        memcpy(&rd_val, buf + (cpw0.npu_sid_arr - base_va), 4u); CHECK(rd_val == 5u);

        memcpy(&vptr0, buf + (wh.vtd_ptr_arr_mcu_va - base_va), 4u);
        memcpy(&vptr1, buf + (wh.vtd_ptr_arr_mcu_va - base_va) + 4u, 4u);
        CHECK(vptr0 == wh.vtd_ptr_arr_mcu_va + 2u * sizeof(uint32_t));
        CHECK(vptr1 == vptr0 + sizeof(vw0) && (vptr1 - base_va) + sizeof(vw1) <= raw_len);
        memcpy(&vw0, buf + (vptr0 - base_va), sizeof(vw0));
        memcpy(&vw1, buf + (vptr1 - base_va), sizeof(vw1));
        CHECK(vw0.version == XRING_NPU_VTD_WIRE_VERSION && vw1.version == XRING_NPU_VTD_WIRE_VERSION);
        CHECK(vw0.core_count == 6u && vw0.core_id[5] == 5u && vw0.vip_sram_size == 10u * XRING_NPU_MIB);
        CHECK(vw0.cmd_desc[0].patch_cnt == 3u && vw0.cmd_desc[0].patch16_mcu_va >= base_va);
        CHECK(memcmp(buf + (vw0.cmd_desc[0].patch16_mcu_va - base_va), inline_p, sizeof(inline_p)) == 0);
        CHECK(vw0.subtask_count == 1u && vw0.subtasks_mcu_va >= base_va);

        memcpy(&sw0, buf + (vw0.subtasks_mcu_va - base_va), sizeof(sw0));
        CHECK(sw0.flags == 0x3u && sw0.cmd_desc[0].physical_vip_da == 0x00900000u);
        CHECK(sw0.io_patch_count == 1u && sw0.io_patches_mcu_va >= base_va);

        memcpy(&ipw0, buf + (sw0.io_patches_mcu_va - base_va), sizeof(ipw0));
        CHECK(ipw0.type == XRING_NPU_IOPATCH_TYPE_OUTPUT && ipw0.size_align64 == 128u && ipw0.count == 2u);
        memcpy(&rd_val, buf + (ipw0.offsets_mcu_va - base_va) + 4u, 4u); CHECK(rd_val == 0xA0010024u);
        memcpy(&rd_val, buf + (ipw0.src_offsets_mcu_va - base_va) + 4u, 4u); CHECK(rd_val == 0x40u);
        memcpy(&rd_val, buf + (ipw0.transformed_mcu_va - base_va) + 4u, 4u); CHECK(rd_val == XRING_NPU_IOPATCH_TRANSFORM_SHIFT6);

        /* Verify trailing page padding bytes are strictly zero */
        for (k = raw_len; k < aligned_len; k++)
            CHECK(buf[k] == 0u);
        free(buf);

        /* Negative NTD guards: inconsistent patch_cnt / patch16 len / bad iopatch / over-quota vip_sram */
        vtds[0].cmd_desc[0].patch_cnt = 0u;
        CHECK(xring_npu_ntd_serialize(&spec, 0u, NULL, 0u, &raw_len, &aligned_len) == -EINVAL);
        vtds[0].cmd_desc[0].patch_cnt = 3u;
        vtds[0].cmd_desc[0].patch_bytes_len = 6u; /* must be patch_cnt * 16 == 48 */
        CHECK(xring_npu_ntd_serialize(&spec, 0u, NULL, 0u, &raw_len, &aligned_len) == -EINVAL);
        vtds[0].cmd_desc[0].patch_bytes_len = sizeof(inline_p);

        ips[0].type = 99u;
        CHECK(xring_npu_ntd_serialize(&spec, 0u, NULL, 0u, &raw_len, &aligned_len) == -EINVAL);
        ips[0].type = XRING_NPU_IOPATCH_TYPE_OUTPUT;
        ips[0].size_align64 = 13u; /* not 64B aligned */
        CHECK(xring_npu_ntd_serialize(&spec, 0u, NULL, 0u, &raw_len, &aligned_len) == -EINVAL);
        ips[0].size_align64 = 128u;
        ip_offs[0] = 0xA0010011u; /* not 4B aligned */
        CHECK(xring_npu_ntd_serialize(&spec, 0u, NULL, 0u, &raw_len, &aligned_len) == -EINVAL);
        ip_offs[0] = 0u; /* zero target va */
        CHECK(xring_npu_ntd_serialize(&spec, 0u, NULL, 0u, &raw_len, &aligned_len) == -EINVAL);
        ip_offs[0] = 0xA0010010u;
        ip_xfm[0] = 2u; /* invalid transform mode */
        CHECK(xring_npu_ntd_serialize(&spec, 0u, NULL, 0u, &raw_len, &aligned_len) == -EINVAL);
        ip_xfm[0] = XRING_NPU_IOPATCH_TRANSFORM_DIRECT;

        vtds[1].vip_sram_size = 2u * XRING_NPU_MIB + 1u;
        CHECK(xring_npu_ntd_serialize(&spec, 0u, NULL, 0u, &raw_len, &aligned_len) == -ENOMEM);
    }

    /* 3. Multi-network PatchIO encoding & overflow/page-alignment verification */
    {
        uint32_t n0_in[2]  = { 0x00801000u, 0x00802000u };
        uint32_t n0_out[1] = { 0x00803000u };
        uint32_t n1_in[1]  = { 0x00804000u };
        uint32_t n1_out[3] = { 0x00805000u, 0x00806000u, 0x00807000u };
        struct xring_npu_patchio_net nets[2];
        uint32_t raw_len = 0u, aligned_len = 0u;
        uint8_t page[4096];
        uint32_t words[11];
        uint32_t k;

        {
            uint32_t tmp_raw = 0u, tmp_aln = 0u;
            nets[0] = (struct xring_npu_patchio_net){ 2u, n0_in, 1u, n0_out };
            nets[1] = (struct xring_npu_patchio_net){ 1u, n1_in, 3u, n1_out };
            CHECK(xring_npu_patchio_serialize(nets, 0u, NULL, 0u, &tmp_raw, &tmp_aln) == -EINVAL);
            CHECK(xring_npu_patchio_serialize(nets, 2u, NULL, 0u, &raw_len, &aligned_len) == 0);
            CHECK(raw_len == 44u && aligned_len == 4096u);
            CHECK(xring_npu_patchio_serialize(nets, 2u, page, 4095u, &tmp_raw, &tmp_aln) == -ENOSPC);
            CHECK(xring_npu_patchio_serialize(nets, 2u, page, sizeof(page), &raw_len, &aligned_len) == 0);
        }
        memcpy(words, page, sizeof(words));
        CHECK(words[0] == 2u && words[1] == 0x00801000u && words[2] == 0x00802000u);
        CHECK(words[3] == 1u && words[4] == 0x00803000u);
        CHECK(words[5] == 1u && words[6] == 0x00804000u);
        CHECK(words[7] == 3u && words[8] == 0x00805000u && words[9] == 0x00806000u && words[10] == 0x00807000u);
        for (k = raw_len; k < aligned_len; k++)
            CHECK(page[k] == 0u);
        nets[0].in_cnt = XRING_NPU_NBG_MAX_TENSORS + 1u;
        CHECK(xring_npu_patchio_serialize(nets, 2u, NULL, 0u, &raw_len, &aligned_len) == -EINVAL);
    }

    /* 4. 4-phase RPMSG round-trip, auxiliary cmds, DMA-BUF alloc/sync, bundle exec & fault injection */
    {
        struct xring_npu_mock_dev mock;
        struct xring_npu_dev_ops mops;
        struct xring_npu_session_cfg scfg;
        struct xring_npu_session *sess = NULL;
        struct xring_npu_dmabuf db;
        struct xring_npu_nbg_info ninfo;
        struct xring_npu_nbg_parse_opts popts;
        uint8_t *nbg = NULL, *bundle = NULL;
        size_t nbg_len = 0u, bundle_len = 0u;
        uint8_t cmd_pay[32];
        uint8_t in0[64], in1[64], out0[64], out1[64], out0_ref[64];
        struct xring_npu_hw_io_slice in_sl[2];
        struct xring_npu_hw_out_slice out_sl[2];
        struct xring_npu_hw_exec_req hreq;
        struct xring_npu_hw_exec_result hres;
        struct xring_npu_device_info dinfo;
        uint32_t pstate = 0u;
        uint64_t fd_base;
        uint32_t k;

        CHECK(xring_npu_mock_dev_init(&mock) == 0);
        xring_npu_mock_dev_ops(&mock, &mops);
        memset(&scfg, 0, sizeof(scfg));
        scfg.ops = &mops;
        CHECK(xring_npu_session_create(&scfg, &sess) == 0);

        /* DMA-BUF alloc + sync validation + free (fd_delta == 0) */
        CHECK(xring_npu_dmabuf_alloc(sess, 0u, &db) == -EINVAL);
        CHECK(xring_npu_dmabuf_alloc(sess, 100u, &db) == 0);
        CHECK(db.fd >= 0 && db.size == 4096u && db.cpu_ptr != NULL);
        CHECK(xring_npu_dmabuf_sync(sess, db.fd, 0u) == -EINVAL);
        CHECK(xring_npu_dmabuf_sync(sess, db.fd, XRING_NPU_DMA_BUF_SYNC_END) == -EINVAL);
        CHECK(xring_npu_dmabuf_sync(sess, db.fd, 0x10u) == -EINVAL);
        CHECK(xring_npu_dmabuf_sync(sess, db.fd, XRING_NPU_DMA_BUF_SYNC_START | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);
        CHECK(xring_npu_dmabuf_sync(sess, db.fd, XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);
        CHECK(xring_npu_dmabuf_sync(sess, db.fd, XRING_NPU_DMA_BUF_SYNC_START | XRING_NPU_DMA_BUF_SYNC_READ) == 0);
        CHECK(mock.dmabuf_sync_start_count == 2u && mock.dmabuf_sync_end_count == 1u);
        CHECK(xring_npu_dmabuf_free(sess, &db) == 0);
        CHECK(db.fd == -1 && db.cpu_ptr == NULL && mock.open_fd_count == 0u);

        /* Auxiliary RPMSG control commands: 0x18 SET_POWER_MODE, 0x10 RELEASE_FREQ, 0x19 RELEASE_ALL */
        CHECK(xring_npu_session_set_power_mode(sess, 2u, &pstate) == 0 && pstate == 2u);
        CHECK(mock.set_power_mode_count == 1u && mock.last_power_mode == 2u);
        CHECK(xring_npu_session_release_freq(sess, 4266u, 1200u) == 0);
        CHECK(mock.release_freq_count == 1u && mock.last_rel_ddr_freq == 4266u && mock.last_rel_npu_freq == 1200u);
        CHECK(xring_npu_session_release_all(sess) == 0 && mock.release_all_count == 1u);

        /* Build plain (--no-crc) 2-in / 2-out NBG + linked XNCB command bundle */
        make_simple_nbg(2u, 131072u, 2u, 2u, XRING_NPU_FMT_UINT8, 8u, 8u, false, &nbg, &nbg_len);
        memset(&popts, 0, sizeof(popts));
        popts.flags = XRING_NPU_NBG_F_FORBID_XCRC;
        CHECK(xring_npu_nbg_parse(nbg, nbg_len, &popts, &ninfo) == 0);
        xring_npu_free(nbg);

        for (k = 0u; k < sizeof(cmd_pay); k++) cmd_pay[k] = (uint8_t)(0xA0u + k);
        for (k = 0u; k < sizeof(in0); k++) { in0[k] = (uint8_t)(k + 1u); in1[k] = (uint8_t)(255u - k); }
        CHECK(xring_npu_cmd_bundle_synth_simple(&ninfo, cmd_pay, sizeof(cmd_pay), &bundle, &bundle_len) == 0);

        in_sl[0] = (struct xring_npu_hw_io_slice){ in0, sizeof(in0) };
        in_sl[1] = (struct xring_npu_hw_io_slice){ in1, sizeof(in1) };
        out_sl[0] = (struct xring_npu_hw_out_slice){ out0, sizeof(out0) };
        out_sl[1] = (struct xring_npu_hw_out_slice){ out1, sizeof(out1) };
        memset(&hreq, 0, sizeof(hreq));
        hreq.nbg_info = &ninfo;
        hreq.perf_level = XRING_NPU_PERF_MAX;
        hreq.priority = 1u;
        hreq.num_inputs = 2u;
        hreq.num_outputs = 2u;
        hreq.inputs = in_sl;
        hreq.outputs = out_sl;

        /* Bare .nb without cmd_bundle MUST Fail-Closed with -ENOTSUP */
        CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -ENOTSUP);

        /* Full 4-phase RPMSG execution with linked cmd_bundle */
        hreq.cmd_bundle = bundle;
        hreq.cmd_bundle_len = bundle_len;
        fd_base = mock.open_fd_count;
        CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == 0);
        CHECK(hres.stream_id != 0u && hres.task_id != 0u && hres.fw_status == 0);
        CHECK(hres.hw_time_us == 370u && hres.voted_freq_hz == XRING_NPU_OPP4_HZ);
        CHECK(hres.ntd_mcu_va != 0u && hres.ntd_len >= sizeof(struct xring_npu_ntd_wire_hdr) &&
              (hres.ntd_len % XRING_NPU_PAGE_SIZE) == 0u);
        CHECK(hres.patchio_mcu_va != 0u && hres.patchio_len == XRING_NPU_PAGE_SIZE);
        CHECK(mock.last_submit_npu_freq == 1200u && mock.last_launch_npu_freq == 1200u);
        CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0 && dinfo.jobs_completed == 1u);
        CHECK(mock.create_stream_count == 1u && mock.submit_task_count == 1u &&
              mock.launch_task_count == 1u && mock.cancel_task_count == 1u &&
              mock.exit_stream_count == 1u);
        CHECK(mock.open_fd_count == fd_base + 1u); /* +1 is qos_min_fd retained until idle release */
        fd_base = mock.open_fd_count;
        memcpy(out0_ref, out0, sizeof(out0));

        /* Determinism + input sensitivity check */
        memset(out0, 0, sizeof(out0));
        CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == 0);
        CHECK(memcmp(out0, out0_ref, sizeof(out0)) == 0);
        in0[0] ^= 0xFFu;
        CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == 0);
        CHECK(memcmp(out0, out0_ref, sizeof(out0)) != 0);
        in0[0] ^= 0xFFu;
        CHECK(mock.open_fd_count == fd_base);

        /* Negative fault injections across all 4 phases: verify error codes, rollback, and fd_delta == 0 */
        /* (a) fw_status != 0 at CREATE_STREAM, SUBMIT_TASK, LAUNCH_TASK, CANCEL_TASK */
        {
            static const uint32_t kCmds[4] = {
                XRING_NPU_RPMSG_CMD_CREATE_STREAM,
                XRING_NPU_RPMSG_CMD_SUBMIT_TASK,
                XRING_NPU_RPMSG_CMD_LAUNCH_TASK,
                XRING_NPU_RPMSG_CMD_CANCEL_TASK
            };
            static const int32_t kErrs[4] = { -22, -12, -110, -16 };
            uint32_t ci;
            for (ci = 0u; ci < 4u; ci++) {
                uint64_t prev_cancel = mock.cancel_task_count;
                uint64_t prev_exit = mock.exit_stream_count;
                mock.inject_fw_status = kErrs[ci];
                mock.inject_fw_status_cmd = kCmds[ci];
                CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EIO);
                CHECK(hres.fw_status == kErrs[ci]);
                if (ci >= 1u) CHECK(mock.exit_stream_count == prev_exit + 1u);
                if (ci >= 2u) CHECK(mock.cancel_task_count == prev_cancel + 1u);
                CHECK(mock.open_fd_count == fd_base);
                CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0 && dinfo.active_buffers == 0u);
            }
            mock.inject_fw_status = 0;
            mock.inject_fw_status_cmd = 0u;
        }

        /* (b) <44 B truncation (43 B & 16 B on LAUNCH_TASK, 47 B on CREATE_STREAM & SUBMIT_TASK) */
        mock.inject_rx_fault_cmd = XRING_NPU_RPMSG_CMD_LAUNCH_TASK;
        mock.inject_rx_trunc_len = 43u;
        CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EBADMSG);
        CHECK(mock.open_fd_count == fd_base);
        mock.inject_rx_trunc_len = 16u;
        CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EBADMSG);
        CHECK(mock.open_fd_count == fd_base);
        mock.inject_rx_fault_cmd = XRING_NPU_RPMSG_CMD_CREATE_STREAM;
        mock.inject_rx_trunc_len = 47u;
        CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EBADMSG);
        CHECK(mock.open_fd_count == fd_base);
        mock.inject_rx_fault_cmd = XRING_NPU_RPMSG_CMD_SUBMIT_TASK;
        mock.inject_rx_trunc_len = 47u;
        CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EBADMSG);
        CHECK(mock.open_fd_count == fd_base);
        mock.inject_rx_trunc_len = 0u;

        /* (c) cmd, msg_id, and process_id mismatch rejection + clean rollback */
        mock.inject_rx_fault_cmd = XRING_NPU_RPMSG_CMD_LAUNCH_TASK;
        mock.inject_rx_bad_cmd = true;
        CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EBADMSG);
        CHECK(mock.open_fd_count == fd_base);
        mock.inject_rx_bad_cmd = false;

        mock.inject_rx_bad_msg_id = true;
        CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EBADMSG);
        CHECK(mock.open_fd_count == fd_base);
        mock.inject_rx_bad_msg_id = false;

        mock.inject_rx_bad_pid = true;
        CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EBADMSG);
        CHECK(mock.open_fd_count == fd_base);
        mock.inject_rx_bad_pid = false;
        mock.inject_rx_fault_cmd = 0u;

        /* (d) stream_fd open failure, mid-state write failure, and map failure rollback (fd_delta == 0) */
        mock.inject_stream_open_fail = true;
        CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EIO);
        CHECK(mock.open_fd_count == fd_base);
        mock.inject_stream_open_fail = false;

        mock.inject_rpmsg_fail_cmd = XRING_NPU_RPMSG_CMD_EXIT_STREAM;
        CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EIO);
        CHECK(mock.open_fd_count == fd_base);
        mock.inject_rpmsg_fail_cmd = 0u;

        mock.inject_map_fail = true;
        CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -ENOMEM);
        CHECK(mock.open_fd_count == fd_base);
        mock.inject_map_fail = false;

        /* (e) Corrupted XNCB bundle CRC-32 and unaligned cmd_byte_offset rejection */
        bundle[bundle_len - 1u] ^= 0x01u;
        CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EBADMSG);
        CHECK(mock.open_fd_count == fd_base);
        bundle[bundle_len - 1u] ^= 0x01u;

        /* (f) Valid stream_id == 0 and task_id == 0 accepted & cleanly torn down */
        {
            uint64_t prev_cancel = mock.cancel_task_count;
            uint64_t prev_exit = mock.exit_stream_count;
            mock.inject_zero_ids = true;
            CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == 0);
            CHECK(hres.stream_id == 0u && hres.task_id == 0u && hres.fw_status == 0);
            CHECK(mock.cancel_task_count == prev_cancel + 1u &&
                  mock.exit_stream_count == prev_exit + 1u);
            CHECK(mock.open_fd_count == fd_base);
            mock.inject_zero_ids = false;
        }

        /* (g) 44 B error reply on 48 B commands preserves fw_status and returns -EIO */
        mock.inject_44b_err_reply = true;
        mock.inject_fw_status = -17;
        mock.inject_fw_status_cmd = XRING_NPU_RPMSG_CMD_SUBMIT_TASK;
        CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EIO);
        CHECK(hres.fw_status == -17 && mock.open_fd_count == fd_base);
        mock.inject_fw_status_cmd = XRING_NPU_RPMSG_CMD_CREATE_STREAM;
        CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EIO);
        CHECK(hres.fw_status == -17 && mock.open_fd_count == fd_base);
        mock.inject_fw_status = 0;
        mock.inject_fw_status_cmd = 0u;
        mock.inject_44b_err_reply = false;

        /* (h) NuttX timespec {tv_sec=1, tv_nsec=250000000} -> hw_time_us == 1250000 */
        mock.inject_nuttx_timespec = true;
        CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == 0);
        CHECK(hres.hw_time_us == 1250000u && mock.open_fd_count == fd_base);
        mock.inject_nuttx_timespec = false;

        /* (i) CANCEL_PID (0x64) produces no fake RX on ctrl_fd */
        {
            struct xring_npu_cancel_all_stream_msg cm;
            uint8_t rx_probe[64];
            xring_npu_cancel_msg_init(&cm, 42u, 42u, 42u);
            CHECK(mops.write_fn(&mock, 101, &cm, sizeof(cm)) == (int64_t)sizeof(cm));
            CHECK(mops.read_fn(&mock, 101, rx_probe, sizeof(rx_probe)) == -EAGAIN);
            /* Next normal RPMSG round-trip remains completely unpolluted */
            CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == 0);
        }

        /* (j) synth_simple rejects undersized payload / over-quota VIP-SRAM; bundle accepts cmd_desc[2]-only */
        {
            struct xring_npu_nbg_info nbg8 = ninfo;
            uint8_t tiny[16];
            uint8_t *b_tmp = NULL;
            size_t b_tmp_len = 0u;
            memset(tiny, 0, sizeof(tiny));
            nbg8.input_count = 4u;
            nbg8.output_count = 4u;
            CHECK(xring_npu_cmd_bundle_synth_simple(&nbg8, tiny, sizeof(tiny), &b_tmp, &b_tmp_len) == -EINVAL);
            nbg8.input_count = 1u;
            nbg8.output_count = 1u;
            nbg8.core_count = 1u;
            nbg8.vip_sram_size = 2u * XRING_NPU_MIB + 1u;
            CHECK(xring_npu_cmd_bundle_synth_simple(&nbg8, tiny, sizeof(tiny), &b_tmp, &b_tmp_len) == -ENOMEM);

            /* Unaligned cmd_byte_offset in bundle rejected -EBADMSG */
            uint8_t *mut_b = (uint8_t *)malloc(bundle_len);
            CHECK(mut_b != NULL);
            memcpy(mut_b, bundle, bundle_len);
            /* Header(64) + seg(16) + subtask(24) = 104; first iopatch cmd_byte_offset at +12 */
            {
                uint32_t bad_off = 1u;
                uint32_t zero_u = 0u;
                uint32_t crc;
                memcpy(mut_b + 104u + 12u, &bad_off, 4u);
                memcpy(mut_b + 0x3Cu, &zero_u, 4u);
                crc = xring_npu_crc32(mut_b, bundle_len);
                memcpy(mut_b + 0x3Cu, &crc, 4u);
            }
            hreq.cmd_bundle = mut_b;
            CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EBADMSG);

            /* Subtask with cmd_seg_idx[0]==UNUSED and cmd_seg_idx[2]==0 accepted */
            memcpy(mut_b, bundle, bundle_len);
            {
                uint32_t unused_u = XRING_NPU_CMD_BUNDLE_SEG_UNUSED;
                uint32_t zero_u = 0u;
                uint32_t crc;
                /* subtask at offset 64 + 16 = 80; cmd_seg_idx[0] at +4, [2] at +12 */
                memcpy(mut_b + 80u + 4u, &unused_u, 4u);
                memcpy(mut_b + 80u + 12u, &zero_u, 4u);
                memcpy(mut_b + 0x3Cu, &zero_u, 4u);
                crc = xring_npu_crc32(mut_b, bundle_len);
                memcpy(mut_b + 0x3Cu, &crc, 4u);
            }
            CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == 0);
            hreq.cmd_bundle = bundle;
            free(mut_b);
        }

        xring_npu_free(bundle);
        CHECK(xring_npu_session_destroy(sess) == 0);
        CHECK(mock.open_fd_count == 0u && !mock.powered_on && mock.voted_min_hz == 0u);
        xring_npu_mock_dev_destroy(&mock);
    }
}

struct tsan_hw_worker_arg {
    struct xring_npu_session        *sess;
    const struct xring_npu_nbg_info *ninfo;
    const uint8_t                   *bundle;
    size_t                           bundle_len;
    uint32_t                         tid;
    uint32_t                         iters;
    uint32_t                         errors;
};

static void *tsan_hw_worker(void *raw)
{
    struct tsan_hw_worker_arg *a = (struct tsan_hw_worker_arg *)raw;
    uint32_t i, k;

    for (i = 0u; i < a->iters; i++) {
        uint8_t in0[64], out0[64];
        struct xring_npu_hw_io_slice in_sl = { in0, sizeof(in0) };
        struct xring_npu_hw_out_slice out_sl = { out0, sizeof(out0) };
        struct xring_npu_hw_exec_req hreq;
        struct xring_npu_hw_exec_result hres;

        for (k = 0u; k < sizeof(in0); k++)
            in0[k] = (uint8_t)((a->tid * 37u + i + k) & 0xFFu);
        memset(&hreq, 0, sizeof(hreq));
        hreq.nbg_info = a->ninfo;
        hreq.cmd_bundle = a->bundle;
        hreq.cmd_bundle_len = a->bundle_len;
        hreq.perf_level = (enum xring_npu_perf_level)((i % 4u) + 1u);
        hreq.priority = i % 4u;
        hreq.num_inputs = 1u;
        hreq.num_outputs = 1u;
        hreq.inputs = &in_sl;
        hreq.outputs = &out_sl;
        if (xring_npu_session_exec_hw_bundle(a->sess, &hreq, &hres) != 0 ||
            hres.stream_id == 0u || hres.task_id == 0u || hres.fw_status != 0)
            a->errors++;
    }
    return NULL;
}

static void test_tsan_hw_bundle_concurrency(void)
{
    struct xring_npu_mock_dev mock;
    struct xring_npu_dev_ops mops;
    struct xring_npu_session_cfg scfg;
    struct xring_npu_session *sess = NULL;
    struct xring_npu_nbg_info ninfo;
    struct xring_npu_nbg_parse_opts popts;
    struct xring_npu_device_info dinfo;
    uint8_t *nbg = NULL, *bundle = NULL;
    size_t nbg_len = 0u, bundle_len = 0u;
    uint8_t cmd_pay[32];
    pthread_t th[4];
    struct tsan_hw_worker_arg args[4];
    uint32_t i;

    memset(cmd_pay, 0x5Au, sizeof(cmd_pay));
    make_simple_nbg(1u, 65536u, 1u, 1u, XRING_NPU_FMT_UINT8, 8u, 8u, false, &nbg, &nbg_len);
    memset(&popts, 0, sizeof(popts));
    popts.flags = XRING_NPU_NBG_F_FORBID_XCRC;
    CHECK(xring_npu_nbg_parse(nbg, nbg_len, &popts, &ninfo) == 0);
    xring_npu_free(nbg);
    CHECK(xring_npu_cmd_bundle_synth_simple(&ninfo, cmd_pay, sizeof(cmd_pay), &bundle, &bundle_len) == 0);

    CHECK(xring_npu_mock_dev_init(&mock) == 0);
    xring_npu_mock_dev_ops(&mock, &mops);
    memset(&scfg, 0, sizeof(scfg));
    scfg.ops = &mops;
    CHECK(xring_npu_session_create(&scfg, &sess) == 0);

    for (i = 0u; i < 4u; i++) {
        args[i].sess = sess;
        args[i].ninfo = &ninfo;
        args[i].bundle = bundle;
        args[i].bundle_len = bundle_len;
        args[i].tid = i;
        args[i].iters = 25u;
        args[i].errors = 0u;
        CHECK(pthread_create(&th[i], NULL, tsan_hw_worker, &args[i]) == 0);
    }
    for (i = 0u; i < 4u; i++) {
        CHECK(pthread_join(th[i], NULL) == 0);
        CHECK(args[i].errors == 0u);
    }

    CHECK(mock.create_stream_count == 100u && mock.submit_task_count == 100u &&
          mock.launch_task_count == 100u && mock.cancel_task_count == 100u &&
          mock.exit_stream_count == 100u);
    CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0 && dinfo.active_buffers == 0u);
    CHECK(xring_npu_session_destroy(sess) == 0);
    CHECK(mock.open_fd_count == 0u && !mock.powered_on);
    xring_npu_mock_dev_destroy(&mock);
    xring_npu_free(bundle);
}

static void test_fuzz_20000(void)
{
    uint64_t rng = UINT64_C(0x58524E5055334201);
    uint8_t *base = NULL;
    size_t base_len = 0u;
    uint8_t *mut = NULL;
    struct xring_npu_mock_dev mock;
    struct xring_npu_dev_ops mops;
    struct xring_npu_session_cfg scfg;
    struct xring_npu_session *sess = NULL;
    struct xring_npu_buf_info b0, b1;
    uint32_t mh = 0u;
    uint32_t r;

    make_simple_nbg(1u, 65536u, 1u, 1u, XRING_NPU_FMT_UINT8, 4u, 16u, true, &base, &base_len);
    mut = (uint8_t *)malloc(base_len + 16u);
    CHECK(mut != NULL);

    CHECK(xring_npu_mock_dev_init(&mock) == 0);
    xring_npu_mock_dev_ops(&mock, &mops);
    memset(&scfg, 0, sizeof(scfg));
    scfg.ops = &mops;
    CHECK(xring_npu_session_create(&scfg, &sess) == 0);
    CHECK(xring_npu_model_load(sess, base, base_len, NULL, &mh, NULL) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, 50, 4096u, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, false, &b0) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, 51, 4096u, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, false, &b1) == 0);

    for (r = 0u; r < 20000u; r++) {
        uint64_t x = splitmix64(&rng);
        unsigned int kind = (unsigned int)(r % 5u);

        if (kind == 0u) {
            /* Mutated NBG container (1..4 byte flips or truncation) */
            struct xring_npu_nbg_info info;
            size_t mlen = base_len;
            uint32_t flips = (uint32_t)((x & 3u) + 1u);
            uint32_t k;
            bool changed = false;
            memcpy(mut, base, base_len);
            if ((x & 0x10u) != 0u) {
                mlen = (size_t)(splitmix64(&rng) % base_len);
                changed = true;
            } else {
                for (k = 0u; k < flips; k++) {
                    size_t p = (size_t)(splitmix64(&rng) % base_len);
                    uint8_t mask = (uint8_t)((splitmix64(&rng) % 255u) + 1u);
                    mut[p] ^= mask;
                }
                changed = (memcmp(mut, base, base_len) != 0);
            }
            if (changed) {
                int rc = xring_npu_nbg_parse(mut, mlen, NULL, &info);
                if (rc == 0) {
                    /* Must never accept a mutated XCRC container. */
                    CHECK(rc != 0);
                }
            }
        } else if (kind == 1u) {
            /* Tensor byte calculation + NaN/Inf scale fuzzing */
            uint32_t dims[6];
            uint32_t dc = (uint32_t)(splitmix64(&rng) % 8u);
            uint32_t fmt = (uint32_t)(splitmix64(&rng) % 20u);
            uint64_t el = 0u, by = 0u;
            uint32_t bits = (uint32_t)splitmix64(&rng);
            uint32_t k;
            for (k = 0u; k < 6u; k++)
                dims[k] = (uint32_t)splitmix64(&rng);
            (void)xring_npu_calc_tensor_bytes((enum xring_npu_tensor_format)fmt, dims, dc, &el, &by);
            if (((bits >> 23) & 0xFFu) == 0xFFu || (bits >> 31) != 0u || (bits & 0x7FFFFFFFu) == 0u)
                CHECK(!xring_npu_f32_bits_is_pos_finite(bits));
            else
                CHECK(xring_npu_f32_bits_is_pos_finite(bits));
        } else if (kind == 2u) {
            /* 64-bit interval overlap vs exact unbounded unsigned __int128 oracle */
            uint64_t a0 = splitmix64(&rng);
            uint64_t al = splitmix64(&rng);
            uint64_t b0 = splitmix64(&rng);
            uint64_t bl = splitmix64(&rng);
            if ((x & 3u) == 1u) {
                a0 &= 0xFFFFu; al &= 0xFFFu; b0 &= 0xFFFFu; bl &= 0xFFFu;
            } else if ((x & 3u) == 2u) {
                a0 = UINT64_MAX - (a0 & 0xFu); al &= 0x1Fu;
                b0 = UINT64_MAX - (b0 & 0xFu); bl &= 0x1Fu;
            }
            bool got = xring_npu_ranges_overlap_u64(a0, al, b0, bl);
            unsigned __int128 ae = (unsigned __int128)a0 + (unsigned __int128)al;
            unsigned __int128 be = (unsigned __int128)b0 + (unsigned __int128)bl;
            bool exp = (al != 0u && bl != 0u) && ((unsigned __int128)a0 < be) && ((unsigned __int128)b0 < ae);
            CHECK(got == exp);
        } else if (kind == 3u) {
            /* Random submit bindings + overlap / overflow / cancel / sync run */
            struct xring_npu_tensor_binding bi_t, bo_t;
            struct xring_npu_submit_req req;
            struct xring_npu_job_info ji;
            uint32_t o0 = (uint32_t)(splitmix64(&rng) % 4200u);
            uint32_t o1 = (uint32_t)(splitmix64(&rng) % 4200u);
            uint32_t l0 = (uint32_t)(splitmix64(&rng) % 256u);
            uint32_t l1 = (uint32_t)(splitmix64(&rng) % 256u);
            bool same = ((x & 1u) != 0u);
            if ((x & 2u) != 0u) o0 = 0xFFFFFFE0u;
            bi_t = (struct xring_npu_tensor_binding){ b0.handle, o0, l0 };
            bo_t = (struct xring_npu_tensor_binding){ same ? b0.handle : b1.handle, o1, l1 };
            memset(&req, 0, sizeof(req));
            req.model_handle = mh;
            req.perf_level = (enum xring_npu_perf_level)(splitmix64(&rng) % 6u);
            req.priority = (uint32_t)(splitmix64(&rng) % 5u);
            req.num_inputs = 1u;
            req.num_outputs = 1u;
            req.inputs = &bi_t;
            req.outputs = &bo_t;
            (void)xring_npu_job_run_sync(sess, &req, &ji);
        } else {
            /* Random illegal ioctl + sandbox path fuzzing */
            uint32_t bad_req = (uint32_t)splitmix64(&rng) | 0x000000F0u;
            int fd = 100 + (int)(splitmix64(&rng) % 6u);
            char pbuf[48];
            uint32_t plen = (uint32_t)(splitmix64(&rng) % 40u);
            uint32_t k;
            (void)mops.ioctl_fn(&mock, fd, bad_req, NULL);
            for (k = 0u; k < plen; k++) {
                static const char kAlf[] = "/.ab01_\\..dev";
                pbuf[k] = kAlf[splitmix64(&rng) % (sizeof(kAlf) - 1u)];
            }
            pbuf[plen] = '\0';
            (void)xring_npu_sandbox_check_path(pbuf, true, false);
            (void)xring_npu_sandbox_env_allowed(pbuf);
        }
    }

    CHECK(xring_npu_buf_unmap(sess, b0.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess, b1.handle) == 0);
    CHECK(xring_npu_model_unload(sess, mh) == 0);
    CHECK(xring_npu_session_destroy(sess) == 0);
    CHECK(mock.open_fd_count == 0u);
    xring_npu_mock_dev_destroy(&mock);
    free(mut);
    xring_npu_free(base);
}

static int ocm_zero_fd_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    struct xring_npu_dev_ops base_ops;
    if (req == XRING_NPU_IOC_OCM_ALLOC && arg) {
        struct xring_npu_ocm_buf_info *oi = (struct xring_npu_ocm_buf_info *)arg;
        /* Simulate stock xring_ocm.c:522-525 swallowed alloc error (rc=0, fd=0). */
        oi->fd = 0;
        return 0;
    }
    xring_npu_mock_dev_ops((struct xring_npu_mock_dev *)ctx, &base_ops);
    return base_ops.ioctl_fn(ctx, fd, req, arg);
}

static void test_adversarial_regressions(void)
{
    struct xring_npu_nbg_synth_tensor t;
    struct xring_npu_nbg_synth_spec spec;
    struct xring_npu_nbg_info info;
    uint8_t *buf = NULL;
    size_t len = 0u;
    struct xring_npu_mock_dev mock;
    struct xring_npu_dev_ops mops;
    struct xring_npu_session_cfg scfg;
    struct xring_npu_session *sess = NULL;
    struct xring_npu_buf_info ob;

    /* Non-XCRC NBG must reject non-zero +0x16C (vip_sram_base) */
    memset(&t, 0, sizeof(t));
    t.dim_count = 2u; t.dims[0] = 1u; t.dims[1] = 16u;
    t.format = XRING_NPU_FMT_INT8; t.quant_format = XRING_NPU_QUANT_NONE;
    memset(&spec, 0, sizeof(spec));
    spec.network_name = "adv_reg";
    spec.core_count = 1u; spec.vip_sram_size = 4096u;
    spec.input_count = 1u; spec.output_count = 1u;
    spec.inputs = &t; spec.outputs = &t;
    spec.embed_xcrc = false;
    CHECK(xring_npu_nbg_synth(&spec, &buf, &len) == 0);
    CHECK(xring_npu_nbg_parse(buf, len, NULL, &info) == 0);
    buf[0x16Cu] = 0x10u;
    CHECK(xring_npu_nbg_parse(buf, len, NULL, &info) == -EBADMSG);
    xring_npu_free(buf);

    /* OCM alloc followed by injected MAP failure must recover ocm_used_bytes via ocm_fd close */
    CHECK(xring_npu_mock_dev_init(&mock) == 0);
    xring_npu_mock_dev_ops(&mock, &mops);
    memset(&scfg, 0, sizeof(scfg));
    scfg.ops = &mops;
    CHECK(xring_npu_session_create(&scfg, &sess) == 0);
    mock.inject_map_fail = true;
    CHECK(xring_npu_buf_alloc_ocm(sess, 65536u, XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, &ob) == -ENOMEM);
    CHECK(mock.ocm_used_bytes == 0u && !mock.ocm_open);
    mock.inject_map_fail = false;
    CHECK(xring_npu_buf_alloc_ocm(sess, XRING_NPU_OCM_USABLE_PAGE_BYTES,
                                  XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, &ob) == 0);
    CHECK(xring_npu_buf_unmap(sess, ob.handle) == 0);

    /* Mock MCU IOVA overflow must NOT advance next_vip_da on failed MAP */
    {
        uint32_t saved_vip_da = mock.next_vip_da;
        mock.next_mcu_da = XRING_NPU_MCU_IOVA_START + XRING_NPU_MCU_IOVA_LEN - 4096u;
        CHECK(xring_npu_buf_map_dmabuf(sess, 99, 8192u, XRING_NPU_MAP_FLAG_ALL,
                                       XRING_NPU_IOMMU_READ, true, &ob) == -ENOMEM);
        CHECK(mock.next_vip_da == saved_vip_da);
        mock.next_mcu_da = XRING_NPU_MCU_IOVA_START;
    }

    /* Multi-buffer OCM map failure keeps sess.ocm_used_bytes == mock.ocm_used_bytes */
    {
        struct xring_npu_buf_info ob1, ob2;
        struct xring_npu_device_info di;
        CHECK(xring_npu_buf_alloc_ocm(sess, 4096u, XRING_NPU_IOMMU_READ, &ob1) == 0);
        mock.inject_map_fail = true;
        CHECK(xring_npu_buf_alloc_ocm(sess, 65536u, XRING_NPU_IOMMU_READ, &ob2) == -ENOMEM);
        mock.inject_map_fail = false;
        CHECK(xring_npu_session_probe_info(sess, &di) == 0);
        CHECK(di.ocm_used_bytes == 69632u && mock.ocm_used_bytes == 69632u);
        /* Over-commit rejected using synchronized quota */
        CHECK(xring_npu_buf_alloc_ocm(sess, XRING_NPU_OCM_USABLE_PAGE_BYTES - 4096u,
                                      XRING_NPU_IOMMU_READ, &ob2) == -ENOMEM);
        /* Unmapping last live OCM buffer retires orphan ocm_fd and resets both quotas */
        CHECK(xring_npu_buf_unmap(sess, ob1.handle) == 0);
        CHECK(xring_npu_session_probe_info(sess, &di) == 0);
        CHECK(di.ocm_used_bytes == 0u && mock.ocm_used_bytes == 0u && !mock.ocm_open);
    }

    /* OCM IDR 1..15 wrap must skip active IDR (never collide) and return -ENOMEM when full */
    {
        struct xring_npu_buf_info oarr[15], oextra;
        int k;
        CHECK(xring_npu_buf_alloc_ocm(sess, 4096u, XRING_NPU_IOMMU_READ, &oarr[0]) == 0);
        for (k = 0; k < 14; k++) {
            CHECK(xring_npu_buf_alloc_ocm(sess, 4096u, XRING_NPU_IOMMU_READ, &oextra) == 0);
            CHECK(oextra.fd != oarr[0].fd);
            CHECK(xring_npu_buf_unmap(sess, oextra.handle) == 0);
        }
        CHECK(xring_npu_buf_alloc_ocm(sess, 4096u, XRING_NPU_IOMMU_READ, &oarr[1]) == 0);
        CHECK(oarr[1].fd != oarr[0].fd);
        for (k = 2; k < 15; k++)
            CHECK(xring_npu_buf_alloc_ocm(sess, 4096u, XRING_NPU_IOMMU_READ, &oarr[k]) == 0);
        CHECK(xring_npu_buf_alloc_ocm(sess, 4096u, XRING_NPU_IOMMU_READ, &oextra) == -ENOMEM);
        for (k = 0; k < 15; k++)
            CHECK(xring_npu_buf_unmap(sess, oarr[k].handle) == 0);
    }

    /* Cross-type (fd, size) unmap collision guard (hpc_rpmsg.c:477) */
    {
        struct xring_npu_buf_info bdma, bocm;
        int32_t next_id = mock.next_ocm_fd;
        CHECK(xring_npu_buf_map_dmabuf(sess, next_id, 4096u, XRING_NPU_MAP_FLAG_ALL,
                                       XRING_NPU_IOMMU_READ, false, &bdma) == 0);
        CHECK(xring_npu_buf_alloc_ocm(sess, 4096u, XRING_NPU_IOMMU_READ, &bocm) == -EEXIST);
        CHECK(mock.ocm_used_bytes == 0u);
        CHECK(xring_npu_buf_unmap(sess, bdma.handle) == 0);
        /* Reverse direction: OCM first, then DMA with same (fd, size) rejected -EEXIST */
        CHECK(xring_npu_buf_alloc_ocm(sess, 4096u, XRING_NPU_IOMMU_READ, &bocm) == 0);
        CHECK(xring_npu_buf_map_dmabuf(sess, bocm.fd, 4096u, XRING_NPU_MAP_FLAG_ALL,
                                       XRING_NPU_IOMMU_READ, false, &bdma) == -EEXIST);
        CHECK(xring_npu_buf_unmap(sess, bocm.handle) == 0);
    }

    CHECK(xring_npu_session_destroy(sess) == 0);
    CHECK(mock.open_fd_count == 0u);
    xring_npu_mock_dev_destroy(&mock);

    /* Stock xring_ocm.c:522-525 swallowed OCM_ALLOC error (rc=0, fd=0) -> -ENOMEM & fd closed */
    {
        struct xring_npu_mock_dev zm;
        struct xring_npu_dev_ops zops;
        struct xring_npu_session_cfg zcfg;
        struct xring_npu_session *zs = NULL;
        struct xring_npu_buf_info zob;
        CHECK(xring_npu_mock_dev_init(&zm) == 0);
        xring_npu_mock_dev_ops(&zm, &zops);
        zops.ioctl_fn = ocm_zero_fd_ioctl;
        memset(&zcfg, 0, sizeof(zcfg));
        zcfg.ops = &zops;
        CHECK(xring_npu_session_create(&zcfg, &zs) == 0);
        CHECK(xring_npu_buf_alloc_ocm(zs, 4096u, XRING_NPU_IOMMU_READ, &zob) == -ENOMEM);
        CHECK(!zm.ocm_open);
        CHECK(xring_npu_session_destroy(zs) == 0);
        CHECK(zm.open_fd_count == 0u);
        xring_npu_mock_dev_destroy(&zm);
    }

    /* NNRT prepared_destroy must not leak or lock device_close if model already unloaded */
    {
        struct xring_npu_mock_dev nm;
        struct xring_npu_dev_ops nops;
        struct xring_npu_session_cfg ncfg;
        struct xring_npu_nnrt_device *ndev = NULL;
        struct xring_npu_nnrt_prepared_model *npm = NULL;
        uint8_t *nbg = NULL;
        size_t nlen = 0u;
        make_simple_nbg(1u, 4096u, 1u, 1u, XRING_NPU_FMT_INT8, 2u, 8u, true, &nbg, &nlen);
        CHECK(xring_npu_mock_dev_init(&nm) == 0);
        xring_npu_mock_dev_ops(&nm, &nops);
        memset(&ncfg, 0, sizeof(ncfg));
        ncfg.ops = &nops;
        CHECK(xring_npu_nnrt_device_open(&ncfg, &ndev) == 0);
        CHECK(xring_npu_nnrt_prepare_from_cache(ndev, nbg, nlen, NULL, &npm) == 0);
        xring_npu_free(nbg);
        CHECK(xring_npu_model_unload(xring_npu_nnrt_device_session(ndev),
                                     xring_npu_nnrt_prepared_handle(npm)) == 0);
        CHECK(xring_npu_nnrt_prepared_destroy(npm) == 0);
        CHECK(xring_npu_nnrt_device_close(ndev) == 0);
        CHECK(nm.open_fd_count == 0u);
        xring_npu_mock_dev_destroy(&nm);
    }
}

/* ---------------- Stage 2 Independent VIP9000 Linker Tests & 20,000-Round Fuzzer ---------------- */

static uint32_t read_le32_u(const uint8_t *p)
{
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/*
 * Synthesize a complete, executable VPMN v0x00010020 or v0x00010021 NBG in memory
 * containing:
 *  - Multi-core NN op (192 B desc) + SH op (64 B SH_CODE + 128 B command stream)
 *  - Coeff header (64 B) + LCD (64 B, dest=1 src=5 + dest=2 src=9)
 *  - Patches covering: SH_CODE(0), INPUT(1) direct+bfxil6, OUTPUT(2) direct+bfxil6,
 *    MEM_POOL(3), AXI_SRAM(4), COEFF_DATA(5), NN_CMD(6), COEFF_HDR(7),
 *    VIP_SRAM(8), LCD(9), CHIP_SELECT(100), MULTIVIP_SYNC(101).
 */
static int make_exec_vpmn_nbg(uint32_t version, uint32_t cores, uint32_t fdb_flags,
                              bool with_coeff, uint32_t pool_size,
                              uint8_t **out_buf, size_t *out_len)
{
    uint32_t sec_cnt = (version == XRING_NPU_NBG_VERSION_O1_33) ? 36u : 34u;
    uint32_t hdr_sz = 0x178u + sec_cnt * 8u;
    uint32_t io_sz = XRING_NPU_NBG_IO_ENTRY_BYTES;
    uint32_t op_cnt = 4u; /* INIT, NN, SH, END */
    uint32_t op_sz = op_cnt * 32u;
    uint32_t sync_sz = (cores > 1u) ? (16u + (cores - 1u) * 32u) : 0u;
    uint32_t sh_cmd_sz = 64u + sync_sz;
    uint32_t nn_cmd_sz = 64u;
    uint32_t state_tbl_sz = 2u * 8u; /* 2 state entries: [0]=nn_cmd, [1]=sh_cmd */
    uint32_t state_data_sz = nn_cmd_sz + sh_cmd_sz;
    uint32_t nn_data_sz = 192u;
    uint32_t sh_op_sz = 8u;
    uint32_t sh_tbl_sz = 8u;
    uint32_t sh_code_sz = 64u;
    uint32_t chdr_tbl_sz = with_coeff ? 8u : 0u;
    uint32_t chdr_data_sz = with_coeff ? 64u : 0u;
    uint32_t lcd_tbl_sz = with_coeff ? 8u : 0u;
    uint32_t lcd_data_sz = with_coeff ? 64u : 0u;
    uint32_t patch_cnt = 9u + (with_coeff ? 3u : 0u) + ((cores > 1u) ? 2u : 0u);
    uint32_t patch_sz = patch_cnt * 40u;
    uint32_t total = hdr_sz + io_sz + io_sz + op_sz +
                     chdr_tbl_sz + chdr_data_sz + nn_data_sz + sh_op_sz + patch_sz +
                     sh_code_sz + state_data_sz + lcd_tbl_sz + lcd_data_sz +
                     sh_tbl_sz + state_tbl_sz;
    uint8_t *buf;
    uint32_t off = hdr_sz;
    uint32_t op_off, p_off, s_nn_dat, s_sh_op, s_sh_tbl, s_sh_code;
    uint32_t s_ch_tbl = 0u, s_ch_dat = 0u, s_lcd_tbl = 0u, s_lcd_dat = 0u;
    uint32_t s_st_tbl, s_st_dat;
    uint32_t pi = 0u;
    uint32_t nn_p_start, nn_p_cnt, sh_p_start, sh_p_cnt;

    buf = (uint8_t *)calloc(1u, total);
    if (!buf)
        return -ENOMEM;

    write_le32_u(buf + 0x000u, XRING_NPU_NBG_MAGIC_LE);
    write_le32_u(buf + 0x004u, version);
    write_le32_u(buf + 0x008u, XRING_NPU_NBG_HW_TARGET_O1);
    memcpy(buf + 0x00Cu, "cleanroom_exec_test", 19u);
    write_le32_u(buf + 0x04Cu, 0u);       /* layer_count */
    write_le32_u(buf + 0x050u, op_cnt);   /* operation_count */
    write_le32_u(buf + 0x054u, 1u);       /* input_count */
    write_le32_u(buf + 0x058u, 1u);       /* output_count */
    write_le32_u(buf + 0x05Cu, fdb_flags);
    write_le32_u(buf + 0x060u, 1u);       /* raw +0x60 = 1 like stock OS4 */
    write_le32_u(buf + 0x064u, (0x00080200u) | (cores & 0xFFu));
    write_le32_u(buf + 0x15Cu, pool_size);
    write_le32_u(buf + 0x160u, 64u);
    write_le32_u(buf + 0x174u, 0x14800u); /* vip_sram_size */

    /* sec[0]: INPUTS */
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_INPUTS * 8u, off);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_INPUTS * 8u + 4u, io_sz);
    write_le32_u(buf + off + 0x00u, 2u);
    write_le32_u(buf + off + 0x04u, 4u);
    write_le32_u(buf + off + 0x08u, 32u); /* 128 B UINT8 */
    write_le32_u(buf + off + 0x1Cu, XRING_NPU_FMT_UINT8);
    memcpy(buf + off + 0x34u, "in0", 3u);
    off += io_sz;

    /* sec[1]: OUTPUTS */
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_OUTPUTS * 8u, off);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_OUTPUTS * 8u + 4u, io_sz);
    write_le32_u(buf + off + 0x00u, 2u);
    write_le32_u(buf + off + 0x04u, 4u);
    write_le32_u(buf + off + 0x08u, 32u); /* 128 B UINT8 */
    write_le32_u(buf + off + 0x1Cu, XRING_NPU_FMT_UINT8);
    memcpy(buf + off + 0x34u, "out0", 4u);
    off += io_sz;

    /* sec[3]: OPERATIONS */
    op_off = off;
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_OPERATIONS * 8u, op_off);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_OPERATIONS * 8u + 4u, op_sz);
    off += op_sz;

    if (with_coeff) {
        /* sec[4]: COEFF_HEADER_TABLE */
        s_ch_tbl = off;
        write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_COEFF_HEADER_TABLE * 8u, s_ch_tbl);
        write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_COEFF_HEADER_TABLE * 8u + 4u, chdr_tbl_sz);
        write_le32_u(buf + s_ch_tbl + 0u, 0u);
        write_le32_u(buf + s_ch_tbl + 4u, chdr_data_sz);
        off += chdr_tbl_sz;

        /* sec[5]: COEFF_HEADER_DATA */
        s_ch_dat = off;
        write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_COEFF_HEADER_DATA * 8u, s_ch_dat);
        write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_COEFF_HEADER_DATA * 8u + 4u, chdr_data_sz);
        write_le32_u(buf + s_ch_dat + 0x04u, 0xCC000000u); /* dest=2 src=9 bfxil>>6 target */
        write_le32_u(buf + s_ch_dat + 0x08u, 0x44000000u); /* dest=2 src=9 direct target */
        off += chdr_data_sz;
    }

    /* sec[6]: NN_OP_DATA (192 B descriptor) */
    s_nn_dat = off;
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_NN_OP_DATA * 8u, s_nn_dat);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_NN_OP_DATA * 8u + 4u, nn_data_sz);
    write_le32_u(buf + s_nn_dat + 0x18u, 0x54000000u); /* input bfxil>>6 target */
    write_le32_u(buf + s_nn_dat + 0x1Cu, 0xA8000000u); /* output bfxil>>6 target */
    write_le32_u(buf + s_nn_dat + 0x20u, 0x3C000000u); /* coeff_hdr bfxil>>6 target */
    write_le32_u(buf + s_nn_dat + 0x24u, 0xFC000000u); /* pool direct target */
    write_le32_u(buf + s_nn_dat + 0x28u, 0x00000000u); /* axi_sram direct target */
    write_le32_u(buf + s_nn_dat + 0x2Cu, 0x00000000u); /* vip_sram direct target */
    off += nn_data_sz;

    /* sec[8]: SH_OP_DATA (8 B: instr_index=0, loop=0) */
    s_sh_op = off;
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_SH_OP_DATA * 8u, s_sh_op);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_SH_OP_DATA * 8u + 4u, sh_op_sz);
    write_le32_u(buf + s_sh_op + 0u, 0u);
    write_le32_u(buf + s_sh_op + 4u, 0u);
    off += sh_op_sz;

    /* sec[9]: PATCH_DATA_TABLE (40 B each) */
    p_off = off;
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_PATCH_DATA_TABLE * 8u, p_off);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_PATCH_DATA_TABLE * 8u + 4u, patch_sz);
    off += patch_sz;

    /* sec[18]: SH_INSTR_DATA */
    s_sh_code = off;
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_SH_INSTR_DATA * 8u, s_sh_code);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_SH_INSTR_DATA * 8u + 4u, sh_code_sz);
    memset(buf + s_sh_code, 0x3Cu, sh_code_sz);
    off += sh_code_sz;

    /* sec[20]: DYNA_STATES_DATA */
    s_st_dat = off;
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_DYNA_STATES_DATA * 8u, s_st_dat);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_DYNA_STATES_DATA * 8u + 4u, state_data_sz);
    /* State 0 (NN cmd): 64 B */
    write_le32_u(buf + s_st_dat + 0x00u, 0x08010E00u);
    write_le32_u(buf + s_st_dat + 0x0Cu, 0x00000015u); /* NN ptr low 6 flag bits preserved on xform=1 */
    /* State 1 (SH cmd): 64 B + optional MULTIVIP_SYNC template */
    write_le32_u(buf + s_st_dat + nn_cmd_sz + 0x00u, 0x08010E04u);
    write_le32_u(buf + s_st_dat + nn_cmd_sz + 0x10u, 0x00000000u); /* SH_CODE addr */
    write_le32_u(buf + s_st_dat + nn_cmd_sz + 0x18u, 0x00000000u); /* direct in0 */
    write_le32_u(buf + s_st_dat + nn_cmd_sz + 0x1Cu, 0x00000000u); /* direct out0 */
    if (cores > 1u) {
        uint32_t cids[XRING_NPU_VIP_MAX_CORES] = { 0u, 1u, 2u, 3u, 4u, 5u, 0u, 0u };
        uint32_t built_sz = 0u;
        CHECK(xring_npu_vip_build_multivip_sync(cids, cores,
                                                buf + s_st_dat + nn_cmd_sz + 64u,
                                                sync_sz, &built_sz) == 0 && built_sz == sync_sz);
    }
    off += state_data_sz;

    if (with_coeff) {
        /* sec[22]: LCD_TABLE */
        s_lcd_tbl = off;
        write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_LCD_TABLE * 8u, s_lcd_tbl);
        write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_LCD_TABLE * 8u + 4u, lcd_tbl_sz);
        write_le32_u(buf + s_lcd_tbl + 0u, 0u);
        write_le32_u(buf + s_lcd_tbl + 4u, lcd_data_sz);
        off += lcd_tbl_sz;

        /* sec[23]: LCD_DATA */
        s_lcd_dat = off;
        write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_LCD_DATA * 8u, s_lcd_dat);
        write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_LCD_DATA * 8u + 4u, lcd_data_sz);
        memset(buf + s_lcd_dat, 0x77u, lcd_data_sz);
        off += lcd_data_sz;
    }

    /* sec[24]: SH_INSTR_TABLE */
    s_sh_tbl = off;
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_SH_INSTR_TABLE * 8u, s_sh_tbl);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_SH_INSTR_TABLE * 8u + 4u, sh_tbl_sz);
    write_le32_u(buf + s_sh_tbl + 0u, 0u);
    write_le32_u(buf + s_sh_tbl + 4u, sh_code_sz);
    off += sh_tbl_sz;

    /* sec[26]: STATES_TABLE */
    s_st_tbl = off;
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_STATES_TABLE * 8u, s_st_tbl);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_STATES_TABLE * 8u + 4u, state_tbl_sz);
    write_le32_u(buf + s_st_tbl + 0u, 0u);
    write_le32_u(buf + s_st_tbl + 4u, nn_cmd_sz);
    write_le32_u(buf + s_st_tbl + 8u, nn_cmd_sz);
    write_le32_u(buf + s_st_tbl + 12u, sh_cmd_sz);
    off += state_tbl_sz;

    /* Populate PATCH_DATA_TABLE (40 B: dest_type, dest_offset, source_type, index, src_off, xform) */
#define EMIT_PATCH(dt, doff, st, idx, soff, xfm) do { \
    uint8_t *pp = buf + p_off + pi * 40u; \
    write_le32_u(pp + 0x00u, (dt)); \
    write_le32_u(pp + 0x04u, (doff)); \
    write_le32_u(pp + 0x08u, (st)); \
    write_le32_u(pp + 0x0Cu, (idx)); \
    write_le32_u(pp + 0x10u, (soff)); \
    write_le32_u(pp + 0x14u, (xfm)); \
    pi++; \
} while (0)

    /* NN op patches */
    nn_p_start = pi;
    EMIT_PATCH(XRING_NPU_VIP_DEST_MAIN_CMD, 0x0Cu, XRING_NPU_VIP_SRC_CMD_OR_SH, 0u, 0u, 1u);
    EMIT_PATCH(XRING_NPU_VIP_DEST_NN_CMD,   0x18u, XRING_NPU_VIP_SRC_INPUT,     0u, 0x40u, 1u);
    EMIT_PATCH(XRING_NPU_VIP_DEST_NN_CMD,   0x1Cu, XRING_NPU_VIP_SRC_OUTPUT,    0u, 0x40u, 1u);
    EMIT_PATCH(XRING_NPU_VIP_DEST_NN_CMD,   0x24u, XRING_NPU_VIP_SRC_MEM_POOL,  0u, 0x100u, 0u);
    EMIT_PATCH(XRING_NPU_VIP_DEST_NN_CMD,   0x28u, XRING_NPU_VIP_SRC_AXI_SRAM,  0u, 0x200u, 0u);
    EMIT_PATCH(XRING_NPU_VIP_DEST_NN_CMD,   0x2Cu, XRING_NPU_VIP_SRC_VIP_SRAM,  0u, 0x300u, 0u);
    if (with_coeff) {
        EMIT_PATCH(XRING_NPU_VIP_DEST_NN_CMD,    0x20u, XRING_NPU_VIP_SRC_COEFF_HDR, 0u, 0x40u, 1u);
        EMIT_PATCH(XRING_NPU_VIP_DEST_COEFF_HDR, 0x04u, XRING_NPU_VIP_SRC_LCD_DATA,  0u, 0x00u, 1u);
        EMIT_PATCH(XRING_NPU_VIP_DEST_COEFF_HDR, 0x08u, XRING_NPU_VIP_SRC_LCD_DATA,  0u, 0x00u, 0u);
    }
    nn_p_cnt = pi - nn_p_start;

    /* SH op patches */
    sh_p_start = pi;
    EMIT_PATCH(XRING_NPU_VIP_DEST_MAIN_CMD, 0x10u, XRING_NPU_VIP_SRC_CMD_OR_SH, 0u, 0u, 0u);
    EMIT_PATCH(XRING_NPU_VIP_DEST_MAIN_CMD, 0x18u, XRING_NPU_VIP_SRC_INPUT,     0u, 0u, 0u);
    EMIT_PATCH(XRING_NPU_VIP_DEST_MAIN_CMD, 0x1Cu, XRING_NPU_VIP_SRC_OUTPUT,    0u, 0u, 0u);
    if (cores > 1u) {
        EMIT_PATCH(XRING_NPU_VIP_DEST_MAIN_CMD, 0x00u, XRING_NPU_VIP_SRC_CHIP_SELECT,   0u, 0x08010E00u, 0u);
        EMIT_PATCH(XRING_NPU_VIP_DEST_MAIN_CMD, 64u,   XRING_NPU_VIP_SRC_MULTIVIP_SYNC, 0u, sync_sz, 0u);
    }
    sh_p_cnt = pi - sh_p_start;
#undef EMIT_PATCH

    /* Populate OPERATION_TABLE (32 B each): INIT, NN, SH, END */
    write_le32_u(buf + op_off + 0u * 32u + 0x00u, XRING_NPU_VIP_OP_INIT);
    write_le32_u(buf + op_off + 1u * 32u + 0x00u, XRING_NPU_VIP_OP_NN);
    write_le32_u(buf + op_off + 1u * 32u + 0x04u, 0u);
    write_le32_u(buf + op_off + 1u * 32u + 0x0Cu, 0u); /* state_id=0 */
    write_le32_u(buf + op_off + 1u * 32u + 0x10u, nn_p_start);
    write_le32_u(buf + op_off + 1u * 32u + 0x14u, nn_p_cnt);
    write_le32_u(buf + op_off + 2u * 32u + 0x00u, XRING_NPU_VIP_OP_SH);
    write_le32_u(buf + op_off + 2u * 32u + 0x04u, 0u);
    write_le32_u(buf + op_off + 2u * 32u + 0x0Cu, 1u); /* state_id=1 */
    write_le32_u(buf + op_off + 2u * 32u + 0x10u, sh_p_start);
    write_le32_u(buf + op_off + 2u * 32u + 0x14u, sh_p_cnt);
    write_le32_u(buf + op_off + 3u * 32u + 0x00u, XRING_NPU_VIP_OP_END);

    CHECK(off == total);
    *out_buf = buf;
    *out_len = total;
    return 0;
}

/* Silicon 128-byte fixed RX + NuttX elapsed-duration timespec wrapper for testing */
struct silicon_rx128_ctx {
    struct xring_npu_mock_dev *mock;
    struct xring_npu_dev_ops   base_ops;
    uint32_t                   recv_sec;
    uint32_t                   recv_nsec;
    uint32_t                   fw_sec;
    uint32_t                   fw_nsec;
    uint32_t                   hw_sec;
    uint32_t                   hw_nsec;
    uint32_t                   rx128_calls;
};

static int64_t silicon_rx128_read(void *raw, int fd, void *buf, size_t len)
{
    struct silicon_rx128_ctx *sc = (struct silicon_rx128_ctx *)raw;
    int64_t n = sc->base_ops.read_fn(sc->mock, fd, buf, len);
    if (n >= (int64_t)sizeof(struct xring_npu_rpmsg_rsp_hdr) &&
        len >= XRING_NPU_RPMSG_SILICON_RX_BYTES) {
        struct xring_npu_rpmsg_rsp_hdr hdr;
        memcpy(&hdr, buf, sizeof(hdr));
        /* Caller-configured NuttX elapsed durations / #231 wall-clock ts_hw vectors */
        hdr.ts_recv_lo = sc->recv_sec; hdr.ts_recv_hi = sc->recv_nsec;
        hdr.ts_fw_lo   = sc->fw_sec;   hdr.ts_fw_hi   = sc->fw_nsec;
        hdr.ts_hw_lo   = sc->hw_sec;   hdr.ts_hw_hi   = sc->hw_nsec;
        memcpy(buf, &hdr, sizeof(hdr));
        if ((size_t)n < XRING_NPU_RPMSG_SILICON_RX_BYTES)
            memset((uint8_t *)buf + n, 0, XRING_NPU_RPMSG_SILICON_RX_BYTES - (size_t)n);
        sc->rx128_calls++;
        return (int64_t)XRING_NPU_RPMSG_SILICON_RX_BYTES;
    }
    return n;
}

static int silicon_rx128_open(void *raw, const char *p, int f)
{
    struct silicon_rx128_ctx *sc = (struct silicon_rx128_ctx *)raw;
    return sc->base_ops.open_fn(sc->mock, p, f);
}
static int silicon_rx128_close(void *raw, int fd)
{
    struct silicon_rx128_ctx *sc = (struct silicon_rx128_ctx *)raw;
    return sc->base_ops.close_fn(sc->mock, fd);
}
static int silicon_rx128_ioctl(void *raw, int fd, uint32_t req, void *arg)
{
    struct silicon_rx128_ctx *sc = (struct silicon_rx128_ctx *)raw;
    return sc->base_ops.ioctl_fn(sc->mock, fd, req, arg);
}
static int64_t silicon_rx128_write(void *raw, int fd, const void *buf, size_t len)
{
    struct silicon_rx128_ctx *sc = (struct silicon_rx128_ctx *)raw;
    return sc->base_ops.write_fn(sc->mock, fd, buf, len);
}
static void *silicon_rx128_mmap(void *raw, int fd, size_t len)
{
    struct silicon_rx128_ctx *sc = (struct silicon_rx128_ctx *)raw;
    return sc->base_ops.mmap_fn(sc->mock, fd, len);
}
static int silicon_rx128_munmap(void *raw, void *addr, size_t len)
{
    struct silicon_rx128_ctx *sc = (struct silicon_rx128_ctx *)raw;
    return sc->base_ops.munmap_fn(sc->mock, addr, len);
}
static uint64_t silicon_rx128_now(void *raw)
{
    struct silicon_rx128_ctx *sc = (struct silicon_rx128_ctx *)raw;
    return sc->base_ops.now_ms_fn(sc->mock);
}

struct tsan_nbg_worker_arg {
    struct xring_npu_session *sess;
    const uint8_t            *nbg;
    size_t                    nbg_len;
    uint32_t                  tid;
    uint32_t                  iters;
    uint32_t                  errors;
};

static void *tsan_nbg_worker(void *raw)
{
    struct tsan_nbg_worker_arg *a = (struct tsan_nbg_worker_arg *)raw;
    uint32_t i, k;

    for (i = 0u; i < a->iters; i++) {
        uint8_t in0[128], out0[128];
        struct xring_npu_hw_io_slice in_sl = { in0, sizeof(in0) };
        struct xring_npu_hw_out_slice out_sl = { out0, sizeof(out0) };
        struct xring_npu_hw_nbg_exec_req nreq;
        struct xring_npu_hw_exec_result hres;

        for (k = 0u; k < sizeof(in0); k++)
            in0[k] = (uint8_t)((a->tid * 41u + i * 7u + k) & 0xFFu);
        memset(&nreq, 0, sizeof(nreq));
        nreq.nbg_buf = a->nbg;
        nreq.nbg_len = a->nbg_len;
        nreq.perf_level = (enum xring_npu_perf_level)((i % 4u) + 1u);
        nreq.priority = i % 4u;
        nreq.num_inputs = 1u;
        nreq.num_outputs = 1u;
        nreq.inputs = &in_sl;
        nreq.outputs = &out_sl;
        if (xring_npu_session_exec_hw_nbg(a->sess, &nreq, &hres) != 0 ||
            hres.stream_id == 0u || hres.task_id == 0u || hres.fw_status != 0)
            a->errors++;
    }
    return NULL;
}

static void test_vip9000_cleanroom_linker_and_exec(void)
{
    struct xring_npu_vip_hw_cfg hw;
    uint8_t *nbg = NULL;
    size_t nbg_len = 0u;
    struct xring_npu_nbg_info info;
    struct xring_npu_vip_mem_sizes sz;
    struct xring_npu_vip_buf_addrs addrs;
    struct xring_npu_vip_layout layout;
    struct xring_npu_vip_link_opts lopts;
    struct xring_npu_vip_link_result r1, r2, r_v2;
    uint8_t *xncb1 = NULL, *xncb2 = NULL;
    size_t xncb1_len = 0u, xncb2_len = 0u;

    /* 1. Authoritative 36-section names & role names */
    CHECK(strcmp(xring_npu_nbg_section_name(XRING_NPU_NBG_SEC_PATCH_DATA_TABLE), "PATCH_DATA_TABLE") == 0);
    CHECK(strcmp(xring_npu_nbg_section_name(XRING_NPU_NBG_SEC_LCD_TABLE), "LCD_TABLE") == 0);
    CHECK(strcmp(xring_npu_nbg_section_name(XRING_NPU_NBG_SEC_LCD_DATA), "LCD_DATA") == 0);
    CHECK(strcmp(xring_npu_nbg_section_name(XRING_NPU_NBG_SEC_STATES_TABLE), "STATES_TABLE") == 0);
    CHECK(strcmp(xring_npu_nbg_section_name(XRING_NPU_NBG_SEC_V33_EXT_35), "V33_EXT_35") == 0);
    CHECK(strcmp(xring_npu_nbg_section_name(36u), "UNKNOWN") == 0);
    CHECK(strcmp(xring_npu_vip_role_name(XRING_NPU_VIP_ROLE_CMD_MEM), "cmd_mem") == 0);
    CHECK(strcmp(xring_npu_vip_role_name(99u), "unknown") == 0);

    /* 2. hw_cfg defaults & validation */
    xring_npu_vip_hw_cfg_o1_default(&hw);
    CHECK(xring_npu_vip_hw_cfg_validate(&hw) == 0);
    CHECK(hw.vip_sram_base == XRING_NPU_VIP_O1_VIP_SRAM_BASE &&
          hw.axi_sram_base == XRING_NPU_VIP_O1_AXI_SRAM_BASE &&
          hw.hw_target == XRING_NPU_NBG_HW_TARGET_O1 && hw.core_count == 6u);
    {
        struct xring_npu_vip_hw_cfg bad = hw;
        bad.core_count = 0u; CHECK(xring_npu_vip_hw_cfg_validate(&bad) == -EINVAL);
        bad = hw; bad.core_count = XRING_NPU_VIP_MAX_CORES + 1u; CHECK(xring_npu_vip_hw_cfg_validate(&bad) == -EINVAL);
        bad = hw; bad.hw_target = 0u; CHECK(xring_npu_vip_hw_cfg_validate(&bad) == -EINVAL);
        bad = hw; bad.vip_sram_base = 0x400001u; CHECK(xring_npu_vip_hw_cfg_validate(&bad) == -EINVAL);
        bad = hw; bad.vip_sram_size[0] = 0x20u; CHECK(xring_npu_vip_hw_cfg_validate(&bad) == -EINVAL);
    }

    /* 3. Preamble selector check across all 4 (fdb >> 12) & 3 coeff-base registers */
    {
        static const uint32_t kExpReg[4] = {
            0x08010E5Fu, 0x08010E68u, 0x08010E69u, 0x08010E6Au
        };
        uint32_t sel;
        for (sel = 0u; sel < 4u; sel++) {
            uint8_t pre[XRING_NPU_VIP_INIT_STATES_ALLOC];
            uint32_t fdb = (sel << 12) | 0x27u;
            CHECK(xring_npu_vip_emit_preamble(&hw, fdb, 0x00804000u, false,
                                              0x00801000u, 0x3E0u, pre, sizeof(pre)) == 0);
            CHECK(read_le32_u(pre + 0x90u) == kExpReg[sel]);
            CHECK(read_le32_u(pre + 0x94u) == 0u);
            CHECK(read_le32_u(pre + 0x98u) == (0x40000000u | ((0x3E0u + 7u) >> 3)));
            CHECK(read_le32_u(pre + 0x9Cu) == 0x00801000u);

            CHECK(xring_npu_vip_emit_preamble(&hw, fdb, 0x00804000u, true,
                                              0x00801000u, 0x3E0u, pre, sizeof(pre)) == 0);
            CHECK(read_le32_u(pre + 0x90u) == kExpReg[sel]);
            CHECK(read_le32_u(pre + 0x94u) == (0x00804000u >> 6));
        }
    }

    /* 4. Non-executable nbg-synth container fails closed with -ENOTSUP */
    {
        uint8_t *syn = NULL;
        size_t syn_len = 0u;
        make_simple_nbg(2u, 65536u, 1u, 1u, XRING_NPU_FMT_UINT8, 4u, 8u, false, &syn, &syn_len);
        CHECK(xring_npu_vip_calc_sizes(syn, syn_len, &hw, 0u, NULL, &sz) == -ENOTSUP);
        xring_npu_free(syn);
    }

    /* 5. Full multi-core (6-core) executable v0x00010021 NBG link with real silicon IOVA bases */
    CHECK(make_exec_vpmn_nbg(XRING_NPU_NBG_VERSION_O1_33, 6u, 0x03F93027u, true, 0x1000u,
                             &nbg, &nbg_len) == 0);
    CHECK(xring_npu_vip_calc_sizes(nbg, nbg_len, &hw, 0u, &info, &sz) == 0);
    CHECK(info.version == XRING_NPU_NBG_VERSION_O1_33 && info.section_count == 36u &&
          info.nbg_core_count == 6u && sz.core_count == 6u);
    CHECK(sz.init_states_size == XRING_NPU_VIP_INIT_STATES_ALLOC &&
          sz.coeff_hdr_size == 64u && sz.coeff_mem_size == 64u && sz.pool_size == 0x1000u);

    /* Real silicon SMMU base addresses from #209 (vip=0x00800000, mcu=0xA0000000) */
    memset(&addrs, 0, sizeof(addrs));
    addrs.vip_da[XRING_NPU_VIP_ROLE_CMD_MEM]     = 0x00800000u;
    addrs.mcu_va[XRING_NPU_VIP_ROLE_CMD_MEM]     = 0xA0000000u;
    addrs.vip_da[XRING_NPU_VIP_ROLE_INIT_STATES] = 0x00810000u;
    addrs.mcu_va[XRING_NPU_VIP_ROLE_INIT_STATES] = 0xA0010000u;
    addrs.vip_da[XRING_NPU_VIP_ROLE_COEFF_HDR]   = 0x00820000u;
    addrs.mcu_va[XRING_NPU_VIP_ROLE_COEFF_HDR]   = 0xA0020000u;
    addrs.vip_da[XRING_NPU_VIP_ROLE_COEFF_MEM]   = 0x00830000u;
    addrs.mcu_va[XRING_NPU_VIP_ROLE_COEFF_MEM]   = 0xA0030000u;
    addrs.vip_da[XRING_NPU_VIP_ROLE_MEM_POOL]    = 0x00840000u;
    addrs.mcu_va[XRING_NPU_VIP_ROLE_MEM_POOL]    = 0xA0040000u;

    CHECK(xring_npu_vip_partition_cmd_mem(&sz, &hw, &addrs, 0u, &layout) == 0);
    memset(&lopts, 0, sizeof(lopts));
    lopts.hw_cfg = &hw;
    CHECK(xring_npu_vip_link_nbg(nbg, nbg_len, &addrs, &lopts, &r1) == 0);
    CHECK(xring_npu_vip_link_nbg(nbg, nbg_len, &addrs, &lopts, &r2) == 0);

    /* Verify exact patch results in NN desc (offset 0 in cmd_mem) and coeff_hdr */
    {
        const uint8_t *cm = r1.bufs[XRING_NPU_VIP_ROLE_CMD_MEM];
        const uint8_t *ch = r1.bufs[XRING_NPU_VIP_ROLE_COEFF_HDR];
        uint32_t expected_chdr_w = (0x3C000000u & 0xFC000000u) | (((0x00820000u + 0x40u) >> 6) & 0x03FFFFFFu);
        uint32_t expected_lcd_w  = (0xCC000000u & 0xFC000000u) | ((0x00830000u >> 6) & 0x03FFFFFFu);
        uint32_t sh_cmd_off = r1.layout.sizes.main_cmd_off + 64u;
        uint32_t ep_off = r1.layout.sizes.main_cmd_off + 64u + (64u + 16u + 5u * 32u);

        /* NN desc bfxil>>6 for coeff_hdr, direct for pool/axi/vip_sram, input/output src_off */
        CHECK(read_le32_u(cm + 0x18u) == ((0x54000000u & 0xFC000000u) | ((0x40u >> 6) & 0x03FFFFFFu)));
        CHECK(read_le32_u(cm + 0x1Cu) == ((0xA8000000u & 0xFC000000u) | ((0x40u >> 6) & 0x03FFFFFFu)));
        CHECK(read_le32_u(cm + 0x20u) == expected_chdr_w);
        CHECK(read_le32_u(cm + 0x24u) == 0x00840100u); /* MEM_POOL + 0x100 */
        CHECK(read_le32_u(cm + 0x28u) == XRING_NPU_VIP_O1_AXI_SRAM_BASE + 0x200u);
        CHECK(read_le32_u(cm + 0x2Cu) == XRING_NPU_VIP_O1_VIP_SRAM_BASE + 0x300u);
        /* main_cmd NN pointer (low 6 flag bits 0x15 preserved) + SH_CODE pointer */
        CHECK(read_le32_u(cm + r1.layout.sizes.main_cmd_off + 0x0Cu) == (0x00800000u | 0x15u));
        CHECK(read_le32_u(cm + sh_cmd_off + 0x10u) == r1.layout.sh_instr_vip_da);
        /* coeff_hdr patched by LCD dest=1 src=5 (bfxil>>6) & dest=2 src=9 (direct) */
        CHECK(read_le32_u(ch + 0x04u) == expected_lcd_w);
        CHECK(read_le32_u(ch + 0x08u) == 0x00830000u);
        /* 24B Epilogue + 16B NOP */
        CHECK(read_le32_u(cm + ep_off + 0x00u) == 0x08010E02u);
        CHECK(read_le32_u(cm + ep_off + 0x14u) == 0x00000C23u);
        CHECK(read_le32_u(cm + ep_off + 0x18u) == 0x18000000u);
        CHECK(read_le32_u(cm + ep_off + 0x20u) == 0x18000000u);
    }

    /* Verify VTD, Subtask, patch16[], grouped io_patch[], and R1 == R2 determinism */
    CHECK(r1.vtd.version == XRING_NPU_VIP_VTD_HEADER_MAGIC && r1.vtd.core_count == 6u);
    CHECK(r1.subtask.flags == 1u && r1.subtask.io_patch_count == 2u);
    CHECK(r1.subtask.cmd_desc[0].id_or_addr == 0x00810000u &&
          r1.subtask.cmd_desc[0].physical_vip_da == 0xA0010000u &&
          r1.subtask.cmd_desc[0].size == XRING_NPU_VIP_PREAMBLE_BYTES);
    CHECK(r1.patch16_count == 2u && r1.patch16[0].type == 1u && r1.patch16[1].type == 2u &&
          r1.patch16[1].size == 0xB0u && r1.patch16[1].core_idx == 0xFFFFFFFFu);
    CHECK(r1.io_group_count == 2u &&
          r1.io_groups[0].type == XRING_NPU_IOPATCH_TYPE_INPUT && r1.io_groups[0].hit_count == 2u &&
          r1.io_groups[0].hits[0].transformed == 1u && r1.io_groups[0].hits[1].transformed == 0u &&
          r1.io_groups[1].type == XRING_NPU_IOPATCH_TYPE_OUTPUT && r1.io_groups[1].hit_count == 2u &&
          r1.io_groups[1].hits[0].transformed == 1u && r1.io_groups[1].hits[1].transformed == 0u);
    CHECK(memcmp(r1.bufs[0], r2.bufs[0], r1.buf_sizes[0]) == 0);
    CHECK(memcmp(r1.bufs[1], r2.bufs[1], r1.buf_sizes[1]) == 0);

    /* 6. XNCB v2 export, parse, R1 == R2, and single-byte tamper rejection */
    CHECK(xring_npu_vip_export_xncb(&r1, &xncb1, &xncb1_len) == 0);
    CHECK(xring_npu_vip_export_xncb(&r2, &xncb2, &xncb2_len) == 0);
    CHECK(xncb1_len == xncb2_len && memcmp(xncb1, xncb2, xncb1_len) == 0);
    CHECK(xring_npu_vip_parse_xncb_v2(xncb1, xncb1_len, &r_v2) == 0);
    CHECK(r_v2.vtd.version == XRING_NPU_VIP_VTD_HEADER_MAGIC &&
          r_v2.vtd.core_count == 6u && r_v2.patch16_count == 2u &&
          r_v2.io_group_count == 2u &&
          r_v2.buf_sizes[0] == r1.buf_sizes[0] &&
          memcmp(r_v2.bufs[0], r1.bufs[0], r1.buf_sizes[0]) == 0 &&
          memcmp(r_v2.nbg_info.file_sha256, r1.nbg_info.file_sha256, 32u) == 0);
    xring_npu_vip_link_result_free(&r_v2);
    {
        uint32_t probes[6] = { 0u, 8u, 64u, (uint32_t)(xncb1_len / 2u), (uint32_t)(xncb1_len - 1u), 0x7Cu };
        uint32_t k;
        for (k = 0u; k < 6u; k++) {
            uint8_t *tm = (uint8_t *)malloc(xncb1_len);
            struct xring_npu_vip_link_result r_bad;
            CHECK(tm != NULL);
            memcpy(tm, xncb1, xncb1_len);
            tm[probes[k]] ^= 0x01u;
            CHECK(xring_npu_vip_parse_xncb_v2(tm, xncb1_len, &r_bad) == -EBADMSG);
            free(tm);
        }
    }
    xring_npu_free(xncb1);
    xring_npu_free(xncb2);
    xring_npu_vip_link_result_free(&r1);
    xring_npu_vip_link_result_free(&r2);

    /* 7. Negative Fail-Closed alignment, overflow, and coeff_base_rel checks */
    {
        struct xring_npu_vip_buf_addrs bad_a = addrs;
        struct xring_npu_vip_link_result tmp;
        bad_a.vip_da[0] = 0x00800020u; /* not 64B aligned */
        CHECK(xring_npu_vip_link_nbg(nbg, nbg_len, &bad_a, &lopts, &tmp) == -EINVAL);
        bad_a = addrs;
        bad_a.mcu_va[0] = 0xFFFFFFC0u; /* 32-bit wrap */
        CHECK(xring_npu_vip_link_nbg(nbg, nbg_len, &bad_a, &lopts, &tmp) == -EOVERFLOW);
        lopts.flags = XRING_NPU_VIP_LINK_F_COEFF_BASE_REL;
        CHECK(xring_npu_vip_link_nbg(nbg, nbg_len, &addrs, &lopts, &tmp) == 0);
        CHECK(read_le32_u(tmp.bufs[1] + 0x94u) == (0x00820000u >> 6));
        /* Relative coeff_hdr offset (0x40 >> 6 = 1) inside NN desc +0x20 */
        CHECK(read_le32_u(tmp.bufs[0] + 0x20u) == ((0x3C000000u & 0xFC000000u) | 1u));
        xring_npu_vip_link_result_free(&tmp);
        lopts.flags = 0u;
    }

    /* 8. End-to-end xring_npu_session_exec_hw_nbg() on mock backend + #209 128B RX & duration timespec */
    {
        struct xring_npu_mock_dev mock;
        struct xring_npu_dev_ops mops;
        struct silicon_rx128_ctx sctx;
        struct xring_npu_session_cfg scfg;
        struct xring_npu_session *sess = NULL;
        uint8_t in0[128], out0_a[128], out0_b[128], out0_mut[128];
        struct xring_npu_hw_io_slice in_sl = { in0, sizeof(in0) };
        struct xring_npu_hw_out_slice out_sl;
        struct xring_npu_hw_nbg_exec_req nreq;
        struct xring_npu_hw_exec_result hres;
        uint32_t k;

        for (k = 0u; k < sizeof(in0); k++)
            in0[k] = (uint8_t)(k ^ 0x5Au);

        CHECK(xring_npu_mock_dev_init(&mock) == 0);
        memset(&sctx, 0, sizeof(sctx));
        sctx.mock = &mock;
        xring_npu_mock_dev_ops(&mock, &sctx.base_ops);
        sctx.recv_sec = 0u; sctx.recv_nsec = 800000u; /* 800 us total recv > 780 us fw >= 450 us hw */
        sctx.fw_sec   = 0u; sctx.fw_nsec   = 780000u;
        sctx.hw_sec   = 0u; sctx.hw_nsec   = 450000u;

        memset(&mops, 0, sizeof(mops));
        mops.user_ctx = &sctx;
        mops.open_fn = silicon_rx128_open;
        mops.close_fn = silicon_rx128_close;
        mops.ioctl_fn = silicon_rx128_ioctl;
        mops.read_fn = silicon_rx128_read;
        mops.write_fn = silicon_rx128_write;
        mops.mmap_fn = silicon_rx128_mmap;
        mops.munmap_fn = silicon_rx128_munmap;
        mops.now_ms_fn = silicon_rx128_now;

        memset(&scfg, 0, sizeof(scfg));
        scfg.ops = &mops;
        CHECK(xring_npu_session_create(&scfg, &sess) == 0);

        memset(&nreq, 0, sizeof(nreq));
        nreq.nbg_buf = nbg;
        nreq.nbg_len = nbg_len;
        nreq.perf_level = XRING_NPU_PERF_MAX;
        nreq.priority = 1u;
        nreq.num_inputs = 1u;
        nreq.num_outputs = 1u;
        nreq.inputs = &in_sl;
        out_sl = (struct xring_npu_hw_out_slice){ out0_a, sizeof(out0_a) };
        nreq.outputs = &out_sl;
        CHECK(xring_npu_session_exec_hw_nbg(sess, &nreq, &hres) == 0);
        CHECK(hres.fw_status == 0 && hres.stream_id >= 1u && hres.task_id >= 1u &&
              hres.voted_freq_hz == XRING_NPU_OPP4_HZ && hres.hw_time_us == 450u &&
              sctx.rx128_calls == 5u);

        /* Zero hw duration with non-zero ts_recv/ts_fw decodes to 0 us (not underflow) */
        sctx.recv_sec = 0u; sctx.recv_nsec = 61897u;
        sctx.fw_sec   = 0u; sctx.fw_nsec   = 32230u;
        sctx.hw_sec   = 0u; sctx.hw_nsec   = 0u;
        out_sl = (struct xring_npu_hw_out_slice){ out0_b, sizeof(out0_b) };
        CHECK(xring_npu_session_exec_hw_nbg(sess, &nreq, &hres) == 0);
        CHECK(hres.hw_time_us == 0u && memcmp(out0_a, out0_b, sizeof(out0_a)) == 0);

        /* Exact 1.000000s hw duration (tv_sec=1, tv_nsec=0) within enclosing ts_recv decodes to 1000000 us */
        sctx.recv_sec = 1u; sctx.recv_nsec = 100000000u;
        sctx.fw_sec   = 1u; sctx.fw_nsec   = 50000000u;
        sctx.hw_sec   = 1u; sctx.hw_nsec   = 0u;
        in0[0] ^= 0xFFu;
        out_sl = (struct xring_npu_hw_out_slice){ out0_mut, sizeof(out0_mut) };
        CHECK(xring_npu_session_exec_hw_nbg(sess, &nreq, &hres) == 0);
        CHECK(hres.hw_time_us == 1000000u && memcmp(out0_a, out0_mut, sizeof(out0_a)) != 0);

        /* #231 real silicon 5-op captures + ts_hw > ts_recv wall-clock fallback boundaries */
        {
            static const struct {
                uint32_t r_s, r_ns, f_s, f_ns, h_s, h_ns;
                uint64_t exp_us;
            } kTsCases[] = {
                /* relu (#231 wall-clock ts_hw = 133.534743s -> fallback ts_fw 765 us) */
                { 0u, 775351u, 0u, 765096u, 133u, 534743396u, 765u },
                /* sigmoid (#231 valid ts_hw = 9.157 us) */
                { 0u, 791466u, 0u, 780845u, 0u, 9157u, 9u },
                /* softmax (#231 valid ts_hw = 13.551 us) */
                { 0u, 792565u, 0u, 781944u, 0u, 13551u, 13u },
                /* maxpool (#231 wall-clock ts_hw = 154.146330s -> fallback ts_fw 745 us) */
                { 0u, 756673u, 0u, 745319u, 154u, 146330082u, 745u },
                /* add_u8 (#231 wall-clock ts_hw = 154.407487s -> fallback ts_fw 782 us) */
                { 0u, 792198u, 0u, 782676u, 154u, 407487249u, 782u },
                /* Decoded (sec, nsec) vs raw uint64: hw_nsec < recv_nsec but hw_sec > recv_sec */
                { 0u, 775351u, 0u, 765096u, 133u, 100u, 765u },
                /* Sub-second ts_hw > ts_recv (#209 control ts_recv=61.9 us, ts_hw=450 us -> 32 us) */
                { 0u, 61897u, 0u, 32230u, 0u, 450000u, 32u },
                /* Boundary ts_hw == ts_recv keeps ts_hw (no fallback) */
                { 0u, 450000u, 0u, 400000u, 0u, 450000u, 450u },
                /* Boundary ts_hw == ts_recv + 1 ns falls back to ts_fw */
                { 0u, 450000u, 0u, 400000u, 0u, 450001u, 400u },
                /* Absent ts_recv (0,0) keeps ts_hw unchanged */
                { 0u, 0u, 0u, 0u, 1u, 250000000u, 1250000u },
                /* ts_hw > ts_recv with zero ts_fw returns 0 (ts_fw) */
                { 0u, 775351u, 0u, 0u, 133u, 534743396u, 0u },
                /* Both ts_hw and ts_fw > ts_recv clamps safely to ts_recv */
                { 0u, 775351u, 133u, 534700000u, 133u, 534743396u, 775u },
                /* Malformed hw_nsec >= 1e9 with valid ts_recv falls back to ts_fw */
                { 0u, 775351u, 0u, 765096u, 0u, 1000000000u, 765u },
                /* Exact whole-second ts_recv (1,0) vs wall-clock ts_hw falls back to ts_fw */
                { 1u, 0u, 0u, 900000000u, 133u, 500000u, 900000u },
                /* Absent ts_recv (0,0) + valid ts_fw + malformed hw_nsec >= 1e9 -> fallback ts_fw */
                { 0u, 0u, 0u, 765096u, 133u, 0xFFFFFFFFu, 765u },
                /* Absent ts_recv (0,0) + valid ts_fw + wall-clock ts_hw -> fallback ts_fw */
                { 0u, 0u, 0u, 765096u, 133u, 534743396u, 765u },
                /* Absent ts_recv (0,0) + valid ts_fw + valid ts_hw <= ts_fw -> keep ts_hw */
                { 0u, 0u, 0u, 765096u, 0u, 9157u, 9u },
                /* Malformed recv_nsec >= 1e9 + valid ts_fw + wall-clock ts_hw -> fallback ts_fw */
                { 0u, 1000000000u, 0u, 765096u, 133u, 534743396u, 765u },
                /* Malformed recv_nsec >= 1e9 + valid ts_fw + malformed hw_nsec -> fallback ts_fw */
                { 0u, 1000000000u, 0u, 765096u, 5u, 1000000000u, 765u },
                /* Valid ts_recv + malformed fw_nsec >= 1e9 + wall-clock ts_hw -> clamp ts_recv */
                { 0u, 775351u, 99u, 1000000000u, 133u, 534743396u, 775u },
                /* Valid ts_recv/ts_fw + exact whole-second wall-clock ts_hw (133,0) -> fallback ts_fw */
                { 0u, 775351u, 0u, 765096u, 133u, 0u, 765u },
                /* Clock jitter ts_fw < ts_hw <= ts_recv preserves ts_hw */
                { 0u, 775351u, 0u, 765096u, 0u, 770000u, 770u },
                /* Malformed recv & fw with valid ts_hw keeps ts_hw (no bogus clamp) */
                { 0u, 1000000000u, 0u, 1000000000u, 0u, 9157u, 9u },
            };
            size_t ti;
            for (ti = 0u; ti < sizeof(kTsCases) / sizeof(kTsCases[0]); ti++) {
                uint64_t exp_raw_hw = ((uint64_t)kTsCases[ti].h_ns << 32) | kTsCases[ti].h_s;
                sctx.recv_sec  = kTsCases[ti].r_s;
                sctx.recv_nsec = kTsCases[ti].r_ns;
                sctx.fw_sec    = kTsCases[ti].f_s;
                sctx.fw_nsec   = kTsCases[ti].f_ns;
                sctx.hw_sec    = kTsCases[ti].h_s;
                sctx.hw_nsec   = kTsCases[ti].h_ns;
                out_sl = (struct xring_npu_hw_out_slice){ out0_b, sizeof(out0_b) };
                CHECK(xring_npu_session_exec_hw_nbg(sess, &nreq, &hres) == 0);
                CHECK(hres.hw_time_us == kTsCases[ti].exp_us);
                /* Raw firmware telemetry fields remain unmodified */
                CHECK(hres.ts_hw == exp_raw_hw);
            }
        }

        CHECK(xring_npu_session_destroy(sess) == 0);
        CHECK(mock.open_fd_count == 0u && !mock.powered_on);
        xring_npu_mock_dev_destroy(&mock);
    }

    /* 9. Multi-threaded TSan concurrency test on xring_npu_session_exec_hw_nbg() */
    {
        struct xring_npu_mock_dev mock;
        struct xring_npu_dev_ops mops;
        struct xring_npu_session_cfg scfg;
        struct xring_npu_session *sess = NULL;
        pthread_t th[4];
        struct tsan_nbg_worker_arg args[4];
        uint32_t i;

        CHECK(xring_npu_mock_dev_init(&mock) == 0);
        xring_npu_mock_dev_ops(&mock, &mops);
        memset(&scfg, 0, sizeof(scfg));
        scfg.ops = &mops;
        CHECK(xring_npu_session_create(&scfg, &sess) == 0);
        for (i = 0u; i < 4u; i++) {
            args[i].sess = sess;
            args[i].nbg = nbg;
            args[i].nbg_len = nbg_len;
            args[i].tid = i;
            args[i].iters = 15u;
            args[i].errors = 0u;
            CHECK(pthread_create(&th[i], NULL, tsan_nbg_worker, &args[i]) == 0);
        }
        for (i = 0u; i < 4u; i++) {
            CHECK(pthread_join(th[i], NULL) == 0);
            CHECK(args[i].errors == 0u);
        }
        CHECK(mock.launch_task_count == 60u);
        CHECK(xring_npu_session_destroy(sess) == 0);
        CHECK(mock.open_fd_count == 0u && !mock.powered_on);
        xring_npu_mock_dev_destroy(&mock);
    }

    free(nbg);
}

static uint32_t test_crc32_xncb_v2(const uint8_t *buf, size_t len)
{
    uint32_t crc = 0xFFFFFFFFu;
    size_t i;
    for (i = 0u; i < len; i++) {
        uint8_t b = (i >= 0x7Cu && i < 0x80u) ? 0u : buf[i];
        uint32_t bit;
        crc ^= (uint32_t)b;
        for (bit = 0u; bit < 8u; bit++) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

struct ntd_submit_spy_state {
    int64_t (*orig_write_fn)(void *ctx, int fd, const void *buf, size_t len);
    bool     checked_ntd;
    bool     saw_release_all;
    uint32_t observed_set_core;
    uint32_t observed_cmd_para_num;
    uint32_t observed_unaligned_sizes;
    uint32_t observed_rel_da;
    uint32_t observed_rel_len;
};

static struct ntd_submit_spy_state g_ntd_spy;

static int64_t spy_mock_write_fn(void *ctx, int fd, const void *buf, size_t len)
{
    struct xring_npu_mock_dev *mock = (struct xring_npu_mock_dev *)ctx;

    if (mock && buf && len >= sizeof(struct xring_npu_rpmsg_hdr)) {
        struct xring_npu_rpmsg_hdr hdr;
        memcpy(&hdr, buf, sizeof(hdr));
        if (hdr.cmd == XRING_NPU_RPMSG_CMD_RELEASE_ALL &&
            len == sizeof(struct xring_npu_rpmsg_release_all_req)) {
            struct xring_npu_rpmsg_release_all_req rreq;
            memcpy(&rreq, buf, sizeof(rreq));
            g_ntd_spy.saw_release_all = true;
            g_ntd_spy.observed_rel_da = rreq.payload[0];
            g_ntd_spy.observed_rel_len = rreq.payload[1];
        } else if (hdr.cmd == XRING_NPU_RPMSG_CMD_SUBMIT_TASK &&
                   len == sizeof(struct xring_npu_rpmsg_submit_task_req)) {
            struct xring_npu_rpmsg_submit_task_req sreq;
            uint32_t m, j;
            memcpy(&sreq, buf, sizeof(sreq));
            for (m = 0u; m < XRING_NPU_MAX_BUF_SLOTS && !g_ntd_spy.checked_ntd; m++) {
                if (!mock->maps[m].active || mock->maps[m].mcu_da != sreq.ntd_mcu_va ||
                    mock->maps[m].size != sreq.ntd_len)
                    continue;
                for (j = 0u; j < XRING_NPU_MOCK_MAX_DMABUFS; j++) {
                    if (mock->dmabufs[j].active && mock->dmabufs[j].fd == mock->maps[m].fd &&
                        mock->dmabufs[j].backing &&
                        sreq.ntd_len >= sizeof(struct xring_npu_ntd_wire_hdr) +
                                        sizeof(struct xring_npu_ntd_cmd_para_wire)) {
                        const uint8_t *nb = (const uint8_t *)mock->dmabufs[j].backing;
                        struct xring_npu_ntd_wire_hdr nh;
                        struct xring_npu_ntd_cmd_para_wire cpw;
                        uint32_t k, sz_off;
                        memcpy(&nh, nb, sizeof(nh));
                        memcpy(&cpw, nb + sizeof(nh), sizeof(cpw));
                        g_ntd_spy.checked_ntd = true;
                        g_ntd_spy.observed_set_core = nh.set_core;
                        g_ntd_spy.observed_cmd_para_num = cpw.num;
                        g_ntd_spy.observed_unaligned_sizes = 0u;
                        sz_off = cpw.size_arr - sreq.ntd_mcu_va;
                        if (cpw.size_arr >= sreq.ntd_mcu_va &&
                            (uint64_t)sz_off + (uint64_t)cpw.num * 4u <= (uint64_t)sreq.ntd_len) {
                            for (k = 0u; k < cpw.num; k++) {
                                uint32_t csz = read_le32_u(nb + sz_off + k * 4u);
                                if (csz == 0u || (csz & (XRING_NPU_PAGE_SIZE - 1u)) != 0u)
                                    g_ntd_spy.observed_unaligned_sizes++;
                            }
                        } else {
                            g_ntd_spy.observed_unaligned_sizes = 0xFFFFFFFFu;
                        }
                        break;
                    }
                }
            }
        }
    }
    return g_ntd_spy.orig_write_fn(ctx, fd, buf, len);
}

static void test_vip9000_adversarial_linker_and_protocol_regressions(void)
{
    struct xring_npu_vip_hw_cfg hw;
    struct xring_npu_vip_buf_addrs addrs;
    struct xring_npu_vip_link_opts lopts;

    xring_npu_vip_hw_cfg_o1_default(&hw);
    memset(&addrs, 0, sizeof(addrs));
    addrs.vip_da[XRING_NPU_VIP_ROLE_CMD_MEM]     = 0x00800000u;
    addrs.mcu_va[XRING_NPU_VIP_ROLE_CMD_MEM]     = 0xA0000000u;
    addrs.vip_da[XRING_NPU_VIP_ROLE_INIT_STATES] = 0x00810000u;
    addrs.mcu_va[XRING_NPU_VIP_ROLE_INIT_STATES] = 0xA0010000u;
    addrs.vip_da[XRING_NPU_VIP_ROLE_COEFF_HDR]   = 0x00820000u;
    addrs.mcu_va[XRING_NPU_VIP_ROLE_COEFF_HDR]   = 0xA0020000u;
    addrs.vip_da[XRING_NPU_VIP_ROLE_COEFF_MEM]   = 0x00830000u;
    addrs.mcu_va[XRING_NPU_VIP_ROLE_COEFF_MEM]   = 0xA0030000u;
    addrs.vip_da[XRING_NPU_VIP_ROLE_MEM_POOL]    = 0x00840000u;
    addrs.mcu_va[XRING_NPU_VIP_ROLE_MEM_POOL]    = 0xA0040000u;
    addrs.vip_da[XRING_NPU_VIP_ROLE_PPU]         = 0x00970000u;
    addrs.mcu_va[XRING_NPU_VIP_ROLE_PPU]         = 0xA0970000u;
    memset(&lopts, 0, sizeof(lopts));
    lopts.hw_cfg = &hw;

    /* 1. OP_SH src=5 -> LCD/COEFF_MEM (m002_codec_encoder) AND src=6/7 -> PPU_Mem (sr_3x_uv/aiawb/aisync) */
    {
        uint32_t hdr_sz = 0x178u + 36u * 8u;
        uint32_t io_sz = XRING_NPU_NBG_IO_ENTRY_BYTES;
        uint32_t op_sz = 4u * 32u; /* INIT, NN, SH, END */
        uint32_t ch_tbl_sz = 8u, ch_dat_sz = 64u;
        uint32_t nn_dat_sz = 192u, sh_op_sz = 8u, sh_tbl_sz = 8u, sh_code_sz = 64u;
        uint32_t ppu_tbl_sz = 16u, ppu_dat_sz = 128u;
        uint32_t lcd_tbl_sz = 16u, lcd_dat_sz = 128u;
        uint32_t st_tbl_sz = 16u, st_dat_sz = 128u; /* 64B NN state + 64B SH state */
        uint32_t pa_sz = 10u * 40u;
        uint32_t total = hdr_sz + io_sz * 2u + op_sz + ch_tbl_sz + ch_dat_sz +
                         nn_dat_sz + sh_op_sz + pa_sz + sh_code_sz + ppu_dat_sz +
                         st_dat_sz + lcd_tbl_sz + lcd_dat_sz + sh_tbl_sz + ppu_tbl_sz + st_tbl_sz;
        uint8_t *b = (uint8_t *)calloc(1u, total);
        uint32_t off = hdr_sz, op_off, p_off, s_nn, s_st;
        uint32_t pi = 0u;
        struct xring_npu_vip_link_result res;
        CHECK(b != NULL);
        write_le32_u(b + 0x000u, XRING_NPU_NBG_MAGIC_LE);
        write_le32_u(b + 0x004u, XRING_NPU_NBG_VERSION_O1_33);
        write_le32_u(b + 0x008u, XRING_NPU_NBG_HW_TARGET_O1);
        memcpy(b + 0x00Cu, "ppu_sh5_reg", 11u);
        write_le32_u(b + 0x050u, 4u);
        write_le32_u(b + 0x054u, 1u);
        write_le32_u(b + 0x058u, 1u);
        write_le32_u(b + 0x05Cu, 0x03F93027u);
        write_le32_u(b + 0x060u, 1u);
        write_le32_u(b + 0x064u, 0x00080201u); /* 1 core */
        write_le32_u(b + 0x160u, 64u);
        write_le32_u(b + 0x174u, 0x14800u);

        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_INPUTS * 8u, off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_INPUTS * 8u + 4u, io_sz);
        write_le32_u(b + off, 2u); write_le32_u(b + off + 4u, 1u); write_le32_u(b + off + 8u, 64u);
        write_le32_u(b + off + 0x1Cu, XRING_NPU_FMT_UINT8);
        memcpy(b + off + 0x34u, "in0", 3u); off += io_sz;

        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_OUTPUTS * 8u, off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_OUTPUTS * 8u + 4u, io_sz);
        write_le32_u(b + off, 2u); write_le32_u(b + off + 4u, 1u); write_le32_u(b + off + 8u, 64u);
        write_le32_u(b + off + 0x1Cu, XRING_NPU_FMT_UINT8);
        memcpy(b + off + 0x34u, "out0", 4u); off += io_sz;

        op_off = off;
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_OPERATIONS * 8u, op_off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_OPERATIONS * 8u + 4u, op_sz); off += op_sz;

        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_COEFF_HEADER_TABLE * 8u, off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_COEFF_HEADER_TABLE * 8u + 4u, ch_tbl_sz);
        write_le32_u(b + off, 0u); write_le32_u(b + off + 4u, ch_dat_sz); off += ch_tbl_sz;

        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_COEFF_HEADER_DATA * 8u, off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_COEFF_HEADER_DATA * 8u + 4u, ch_dat_sz); off += ch_dat_sz;

        s_nn = off;
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_NN_OP_DATA * 8u, s_nn);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_NN_OP_DATA * 8u + 4u, nn_dat_sz);
        write_le32_u(b + s_nn + 0x20u, 0x14000000u); /* NN src=6 xform=1 bfxil>>6 */
        off += nn_dat_sz;

        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_SH_OP_DATA * 8u, off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_SH_OP_DATA * 8u + 4u, sh_op_sz); off += sh_op_sz;

        p_off = off;
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_PATCH_DATA_TABLE * 8u, p_off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_PATCH_DATA_TABLE * 8u + 4u, pa_sz); off += pa_sz;

        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_SH_INSTR_DATA * 8u, off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_SH_INSTR_DATA * 8u + 4u, sh_code_sz); off += sh_code_sz;

        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_PPU_INSTR_DATA * 8u, off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_PPU_INSTR_DATA * 8u + 4u, ppu_dat_sz); off += ppu_dat_sz;

        s_st = off;
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_DYNA_STATES_DATA * 8u, s_st);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_DYNA_STATES_DATA * 8u + 4u, st_dat_sz); off += st_dat_sz;

        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_LCD_TABLE * 8u, off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_LCD_TABLE * 8u + 4u, lcd_tbl_sz);
        write_le32_u(b + off + 0u, 0u); write_le32_u(b + off + 4u, 64u);
        write_le32_u(b + off + 8u, 64u); write_le32_u(b + off + 12u, 64u);
        off += lcd_tbl_sz;

        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_LCD_DATA * 8u, off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_LCD_DATA * 8u + 4u, lcd_dat_sz); off += lcd_dat_sz;

        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_SH_INSTR_TABLE * 8u, off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_SH_INSTR_TABLE * 8u + 4u, sh_tbl_sz);
        write_le32_u(b + off, 0u); write_le32_u(b + off + 4u, sh_code_sz); off += sh_tbl_sz;

        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_PPU_INSTR_TABLE * 8u, off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_PPU_INSTR_TABLE * 8u + 4u, ppu_tbl_sz);
        write_le32_u(b + off + 0u, 0u); write_le32_u(b + off + 4u, 64u);
        write_le32_u(b + off + 8u, 64u); write_le32_u(b + off + 12u, 64u);
        off += ppu_tbl_sz;

        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_STATES_TABLE * 8u, off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_STATES_TABLE * 8u + 4u, st_tbl_sz);
        write_le32_u(b + off + 0u, 0u); write_le32_u(b + off + 4u, 64u);
        write_le32_u(b + off + 8u, 64u); write_le32_u(b + off + 12u, 64u);
        off += st_tbl_sz;
        CHECK(off == total);

#define EP_REG(dt, doff, st, idx, soff, xf) do { \
    uint8_t *pp = b + p_off + pi * 40u; \
    write_le32_u(pp + 0x00u, (dt)); write_le32_u(pp + 0x04u, (doff)); \
    write_le32_u(pp + 0x08u, (st)); write_le32_u(pp + 0x0Cu, (idx)); \
    write_le32_u(pp + 0x10u, (soff)); write_le32_u(pp + 0x14u, (xf)); \
    pi++; \
} while (0)
        /* NN op patches (0..4) */
        EP_REG(0u, 0x08u, XRING_NPU_VIP_SRC_CMD_OR_SH, 0u, 0u, 1u);
        EP_REG(1u, 0x18u, XRING_NPU_VIP_SRC_INPUT,     0u, 0u, 0u);
        EP_REG(1u, 0x1Cu, XRING_NPU_VIP_SRC_PPU_ALT,   1u, 0u, 0u);     /* src=6 direct -> PPU + 0x40 */
        EP_REG(1u, 0x20u, XRING_NPU_VIP_SRC_PPU_ALT,   1u, 0x100u, 1u); /* src=6 bfxil>>6 -> (PPU + 0x140)>>6 */
        EP_REG(1u, 0x24u, XRING_NPU_VIP_SRC_PPU,       0u, 0u, 0u);     /* src=7 direct -> PPU + 0x00 */
        /* SH op patches (5..9) */
        EP_REG(0u, 0x10u, XRING_NPU_VIP_SRC_CMD_OR_SH, 0u, 0u, 0u);
        EP_REG(0u, 0x14u, XRING_NPU_VIP_SRC_OUTPUT,    0u, 0u, 0u);
        EP_REG(0u, 0x18u, XRING_NPU_VIP_SRC_COEFF_HDR, 1u, 0u, 0u);     /* SH src=5 -> COEFF_MEM + 0x40! */
        EP_REG(0u, 0x1Cu, XRING_NPU_VIP_SRC_PPU_ALT,   1u, 0u, 0u);     /* SH src=6 -> PPU + 0x40! */
        EP_REG(0u, 0x20u, XRING_NPU_VIP_SRC_PPU,       0u, 0u, 0u);     /* SH src=7 -> PPU + 0x00! */
#undef EP_REG
        write_le32_u(b + op_off + 0u * 32u, XRING_NPU_VIP_OP_INIT);
        write_le32_u(b + op_off + 1u * 32u, XRING_NPU_VIP_OP_NN);
        write_le32_u(b + op_off + 1u * 32u + 0x0Cu, 0u);
        write_le32_u(b + op_off + 1u * 32u + 0x10u, 0u);
        write_le32_u(b + op_off + 1u * 32u + 0x14u, 5u);
        write_le32_u(b + op_off + 2u * 32u, XRING_NPU_VIP_OP_SH);
        write_le32_u(b + op_off + 2u * 32u + 0x0Cu, 1u);
        write_le32_u(b + op_off + 2u * 32u + 0x10u, 5u);
        write_le32_u(b + op_off + 2u * 32u + 0x14u, 5u);
        write_le32_u(b + op_off + 3u * 32u, XRING_NPU_VIP_OP_END);

        {
            int lrc = xring_npu_vip_link_nbg(b, total, &addrs, &lopts, &res);
            CHECK(lrc == 0);
            if (lrc == 0) {
                const uint8_t *cm = res.bufs[XRING_NPU_VIP_ROLE_CMD_MEM];
                uint32_t sh_st = res.layout.sizes.main_cmd_off + 64u;
                /* NN src=6 -> PPU (0x00970040), NOT COEFF_MEM (0x00830040) */
                CHECK(read_le32_u(cm + 0x1Cu) == 0x00970040u);
                CHECK(read_le32_u(cm + 0x20u) == (0x14000000u | ((0x00970140u >> 6) & 0x03FFFFFFu)));
                CHECK(read_le32_u(cm + 0x24u) == 0x00970000u);
                /* SH src=5 -> COEFF_MEM (0x00830040), NOT COEFF_HDR (0x00820040) */
                CHECK(read_le32_u(cm + sh_st + 0x18u) == 0x00830040u);
                /* SH src=6 & src=7 -> PPU (0x00970040 / 0x00970000) */
                CHECK(read_le32_u(cm + sh_st + 0x1Cu) == 0x00970040u);
                CHECK(read_le32_u(cm + sh_st + 0x20u) == 0x00970000u);
                xring_npu_vip_link_result_free(&res);
            }
        }

        /* OOB PPU source_offset (> 4 KiB page-aligned PPU DMA-BUF) fails closed */
        write_le32_u(b + p_off + 2u * 40u + 0x10u, 0x2000u);
        CHECK(xring_npu_vip_link_nbg(b, total, &addrs, &lopts, &res) == -EBADMSG);
        free(b);
    }

    /* 2. >512 KiB (0x7FED8) command stream multi-chunk FE LINK splitting & 20th-NN-op (fdb & 0x180) flush */
    {
        uint32_t n_nn = 22u;
        uint32_t per_st = 32768u; /* 22 * 32768 = 720896 > 523992 -> 1 split after op 15 */
        uint32_t hdr_sz = 0x178u + 36u * 8u;
        uint32_t io_sz = XRING_NPU_NBG_IO_ENTRY_BYTES;
        uint32_t op_cnt = n_nn + 2u;
        uint32_t op_sz = op_cnt * 32u;
        uint32_t nn_dat_sz = 192u;
        uint32_t st_tbl_sz = 8u;
        uint32_t pa_sz = 2u * 40u;
        uint32_t total = hdr_sz + io_sz * 2u + op_sz + nn_dat_sz + pa_sz + per_st + st_tbl_sz;
        uint8_t *b = (uint8_t *)calloc(1u, total);
        uint32_t off = hdr_sz, op_off, p_off, i;
        struct xring_npu_vip_link_result res;
        CHECK(b != NULL);
        write_le32_u(b + 0x000u, XRING_NPU_NBG_MAGIC_LE);
        write_le32_u(b + 0x004u, XRING_NPU_NBG_VERSION_O1_33);
        write_le32_u(b + 0x008u, XRING_NPU_NBG_HW_TARGET_O1);
        memcpy(b + 0x00Cu, "split_fdb180", 12u);
        write_le32_u(b + 0x050u, op_cnt);
        write_le32_u(b + 0x054u, 1u);
        write_le32_u(b + 0x058u, 1u);
        write_le32_u(b + 0x05Cu, 0x03F930A7u); /* (fdb & 0x180) == 0x80 */
        write_le32_u(b + 0x060u, 1u);
        write_le32_u(b + 0x064u, 0x00080202u); /* 2 cores -> 24B 20th-NN flush */
        write_le32_u(b + 0x160u, 64u);
        write_le32_u(b + 0x174u, 0x14800u);

        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_INPUTS * 8u, off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_INPUTS * 8u + 4u, io_sz);
        write_le32_u(b + off, 2u); write_le32_u(b + off + 4u, 1u); write_le32_u(b + off + 8u, 64u);
        write_le32_u(b + off + 0x1Cu, XRING_NPU_FMT_UINT8);
        memcpy(b + off + 0x34u, "in0", 3u); off += io_sz;

        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_OUTPUTS * 8u, off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_OUTPUTS * 8u + 4u, io_sz);
        write_le32_u(b + off, 2u); write_le32_u(b + off + 4u, 1u); write_le32_u(b + off + 8u, 64u);
        write_le32_u(b + off + 0x1Cu, XRING_NPU_FMT_UINT8);
        memcpy(b + off + 0x34u, "out0", 4u); off += io_sz;

        op_off = off;
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_OPERATIONS * 8u, op_off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_OPERATIONS * 8u + 4u, op_sz); off += op_sz;

        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_NN_OP_DATA * 8u, off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_NN_OP_DATA * 8u + 4u, nn_dat_sz); off += nn_dat_sz;

        p_off = off;
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_PATCH_DATA_TABLE * 8u, p_off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_PATCH_DATA_TABLE * 8u + 4u, pa_sz);
        write_le32_u(b + p_off + 0u, 1u); write_le32_u(b + p_off + 4u, 0x10u);
        write_le32_u(b + p_off + 8u, XRING_NPU_VIP_SRC_INPUT);
        write_le32_u(b + p_off + 40u, 1u); write_le32_u(b + p_off + 44u, 0x14u);
        write_le32_u(b + p_off + 48u, XRING_NPU_VIP_SRC_OUTPUT);
        off += pa_sz;

        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_DYNA_STATES_DATA * 8u, off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_DYNA_STATES_DATA * 8u + 4u, per_st); off += per_st;

        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_STATES_TABLE * 8u, off);
        write_le32_u(b + 0x178u + XRING_NPU_NBG_SEC_STATES_TABLE * 8u + 4u, st_tbl_sz);
        write_le32_u(b + off, 0u); write_le32_u(b + off + 4u, per_st); off += st_tbl_sz;
        CHECK(off == total);

        write_le32_u(b + op_off, XRING_NPU_VIP_OP_INIT);
        for (i = 0u; i < n_nn; i++) {
            uint8_t *op = b + op_off + (i + 1u) * 32u;
            write_le32_u(op + 0x00u, XRING_NPU_VIP_OP_NN);
            write_le32_u(op + 0x04u, 0u);
            write_le32_u(op + 0x0Cu, 0u);
            write_le32_u(op + 0x10u, 0u);
            write_le32_u(op + 0x14u, (i == 0u) ? 2u : 0u);
        }
        write_le32_u(b + op_off + (n_nn + 1u) * 32u, XRING_NPU_VIP_OP_END);

        {
            int lrc = xring_npu_vip_link_nbg(b, total, &addrs, &lopts, &res);
            CHECK(lrc == 0);
            if (lrc == 0) {
                const uint8_t *mc = res.bufs[XRING_NPU_VIP_ROLE_CMD_MEM] + res.layout.sizes.main_cmd_off;
                const uint8_t *pre = res.bufs[XRING_NPU_VIP_ROLE_INIT_STATES];
                uint32_t split_off = 15u * per_st; /* 15*32768 = 491520 <= 523992 < 16*32768 */
                uint32_t chunk1_sz = 7u * per_st + 24u; /* 7 ops + 24B 20th-NN flush */
                uint32_t exp_link_w0 = 0x40000000u | (((chunk1_sz + XRING_NPU_VIP_SPLIT_TAIL_PAD_BYTES + 7u) >> 3));
                uint32_t flush_off = split_off + 8u + 5u * per_st; /* after 20th NN op (index 19 = 15 + 5) */
                CHECK(res.layout.sizes.split_count == 1u);
                CHECK(res.layout.sizes.states_total == n_nn * per_st + 24u + 8u);
                /* Preamble LINK clamps to 0x7FFF8 -> 0x4000FFFF */
                CHECK(read_le32_u(pre + 0x98u) == 0x4000FFFFu);
                /* Inter-chunk LINK at +split_off */
                CHECK(read_le32_u(mc + split_off) == exp_link_w0);
                CHECK(read_le32_u(mc + split_off + 4u) == res.layout.main_cmd_vip_da + split_off + 8u);
                /* 24B multi-core 0x08016995 flush emitted right after 20th NN op */
                CHECK(read_le32_u(mc + flush_off + 0u) == 0x68000001u);
                CHECK(read_le32_u(mc + flush_off + 8u) == 0x08016995u);
                CHECK(read_le32_u(mc + flush_off + 16u) == 0x6800FFFFu);
                /* 24B true epilogue + 16B NOP + 16B zero ext reserve */
                CHECK(read_le32_u(mc + res.layout.sizes.states_total + 0u) == 0x08010E02u);
                CHECK(read_le32_u(mc + res.layout.sizes.states_total + 0x18u) == 0x18000000u);
                CHECK(read_le32_u(mc + res.layout.sizes.states_total + 0x20u) == 0x18000000u);
                CHECK(read_le32_u(mc + res.layout.sizes.states_total + 0x28u) == 0u);
                xring_npu_vip_link_result_free(&res);
            }
        }
        free(b);
    }

    /* 3. XNCB v2 strict structural Fail-Closed checks (with recomputed valid CRC-32!) */
    {
        uint8_t *nbg = NULL, *xncb = NULL;
        size_t nbg_len = 0u, xncb_len = 0u;
        struct xring_npu_vip_link_result r1, r_bad;
        uint8_t *m;
        uint32_t seg0_off, p16_off, iog_off, ioh_off;

        CHECK(make_exec_vpmn_nbg(XRING_NPU_NBG_VERSION_O1_33, 2u, 0x03F93027u, true, 0x1000u,
                                 &nbg, &nbg_len) == 0);
        CHECK(xring_npu_vip_link_nbg(nbg, nbg_len, &addrs, &lopts, &r1) == 0);
        CHECK(xring_npu_vip_export_xncb(&r1, &xncb, &xncb_len) == 0);
        seg0_off = XRING_NPU_XNCB_V2_HDR_BYTES;
        p16_off = seg0_off + read_le32_u(xncb + 0x28u) * XRING_NPU_XNCB_V2_SEG_BYTES;
        iog_off = p16_off + read_le32_u(xncb + 0x2Cu) * XRING_NPU_XNCB_V2_PATCH16_BYTES;
        ioh_off = iog_off + read_le32_u(xncb + 0x30u) * XRING_NPU_XNCB_V2_IOGRP_BYTES;

        m = (uint8_t *)malloc(xncb_len);
        CHECK(m != NULL);

        /* Bad vtd_magic with valid CRC-32 -> -EBADMSG */
        memcpy(m, xncb, xncb_len);
        write_le32_u(m + 0x18u, 0xDEADBEEFu);
        write_le32_u(m + 0x7Cu, test_crc32_xncb_v2(m, xncb_len));
        CHECK(xring_npu_vip_parse_xncb_v2(m, xncb_len, &r_bad) == -EBADMSG);

        /* core_id >= 6 with valid CRC-32 -> -EBADMSG */
        memcpy(m, xncb, xncb_len);
        m[0x70u] = 6u;
        write_le32_u(m + 0x7Cu, test_crc32_xncb_v2(m, xncb_len));
        CHECK(xring_npu_vip_parse_xncb_v2(m, xncb_len, &r_bad) == -EBADMSG);

        /* Non-zero trailing core_id slot with valid CRC-32 -> -EBADMSG */
        memcpy(m, xncb, xncb_len);
        m[0x72u] = 1u;
        write_le32_u(m + 0x7Cu, test_crc32_xncb_v2(m, xncb_len));
        CHECK(xring_npu_vip_parse_xncb_v2(m, xncb_len, &r_bad) == -EBADMSG);

        /* Unaligned segment vip_da with valid CRC-32 -> -EBADMSG */
        memcpy(m, xncb, xncb_len);
        write_le32_u(m + seg0_off + 0x04u, 0x00800020u);
        write_le32_u(m + 0x7Cu, test_crc32_xncb_v2(m, xncb_len));
        CHECK(xring_npu_vip_parse_xncb_v2(m, xncb_len, &r_bad) == -EBADMSG);

        /* Out-of-bounds patch16 mcu_va with valid CRC-32 -> -EBADMSG */
        memcpy(m, xncb, xncb_len);
        write_le32_u(m + p16_off + 0x0Cu, 0x00001000u);
        write_le32_u(m + 0x7Cu, test_crc32_xncb_v2(m, xncb_len));
        CHECK(xring_npu_vip_parse_xncb_v2(m, xncb_len, &r_bad) == -EBADMSG);

        /* io_hit targeting ROLE_MEM_POOL (NULL host buffer) with valid CRC-32 -> -EBADMSG */
        memcpy(m, xncb, xncb_len);
        write_le32_u(m + ioh_off + 0x0Cu, XRING_NPU_VIP_ROLE_MEM_POOL);
        write_le32_u(m + 0x7Cu, test_crc32_xncb_v2(m, xncb_len));
        CHECK(xring_npu_vip_parse_xncb_v2(m, xncb_len, &r_bad) == -EBADMSG);

        /* io_hit mcu_va mismatch with valid CRC-32 -> -EBADMSG */
        memcpy(m, xncb, xncb_len);
        write_le32_u(m + ioh_off + 0x00u, read_le32_u(m + ioh_off + 0x00u) + 4u);
        write_le32_u(m + 0x7Cu, test_crc32_xncb_v2(m, xncb_len));
        CHECK(xring_npu_vip_parse_xncb_v2(m, xncb_len, &r_bad) == -EBADMSG);

        free(m);
        xring_npu_free(xncb);
        xring_npu_vip_link_result_free(&r1);
        free(nbg);
    }

    /* 4. #209 0x19 RELEASE_ALL silicon crash guard + NTD.set_core==0 + page-aligned cmd_para.sizes */
    {
        struct xring_npu_mock_dev mock;
        struct xring_npu_dev_ops mops;
        struct xring_npu_session_cfg scfg;
        struct xring_npu_session *sess = NULL;
        struct xring_npu_rpmsg_release_all_req zero_rel;
        struct xring_npu_rpmsg_rsp_hdr rrsp;
        uint8_t *nbg = NULL;
        size_t nbg_len = 0u;
        uint8_t in0[128], out0[128];
        struct xring_npu_hw_io_slice in_sl = { in0, sizeof(in0) };
        struct xring_npu_hw_out_slice out_sl = { out0, sizeof(out0) };
        struct xring_npu_hw_nbg_exec_req nreq;
        struct xring_npu_hw_exec_result hres;
        int ctrl_fd;

        CHECK(xring_npu_mock_dev_init(&mock) == 0);
        xring_npu_mock_dev_ops(&mock, &mops);
        memset(&g_ntd_spy, 0, sizeof(g_ntd_spy));
        g_ntd_spy.orig_write_fn = mops.write_fn;
        mops.write_fn = spy_mock_write_fn;
        memset(&scfg, 0, sizeof(scfg));
        scfg.ops = &mops;
        CHECK(xring_npu_session_create(&scfg, &sess) == 0);

        /* Safe xring_npu_session_release_all allocates+maps+syncs DMA-BUF and leaves 0 leaked FDs */
        CHECK(xring_npu_session_release_all(sess) == 0);
        CHECK(mock.release_all_count == 1u);
        CHECK(g_ntd_spy.saw_release_all);
        CHECK(g_ntd_spy.observed_rel_da != 0u && g_ntd_spy.observed_rel_len == 8u);

        /* Raw all-zero 0x19 RELEASE_ALL on ctrl_fd MUST be rejected (guards #209 NPU_S_SYSRST) */
        ctrl_fd = mock.ctrl_ep.fd;
        CHECK(ctrl_fd >= 0);
        memset(&zero_rel, 0, sizeof(zero_rel));
        xring_npu_rpmsg_hdr_init(&zero_rel.header, 1u, 1u, XRING_NPU_RPMSG_CMD_RELEASE_ALL, 99u);
        CHECK(g_ntd_spy.orig_write_fn(&mock, ctrl_fd, &zero_rel, sizeof(zero_rel)) == (int64_t)sizeof(zero_rel));
        memset(&rrsp, 0, sizeof(rrsp));
        CHECK(mops.read_fn(&mock, ctrl_fd, &rrsp, sizeof(rrsp)) == (int64_t)sizeof(rrsp));
        CHECK(rrsp.status == -EINVAL);
        /* Unmapped non-zero DMA-BUF address on 0x19 MUST also be rejected */
        zero_rel.payload[0] = 0xDEADBEE0u;
        zero_rel.payload[1] = 8u;
        CHECK(g_ntd_spy.orig_write_fn(&mock, ctrl_fd, &zero_rel, sizeof(zero_rel)) == (int64_t)sizeof(zero_rel));
        memset(&rrsp, 0, sizeof(rrsp));
        CHECK(mops.read_fn(&mock, ctrl_fd, &rrsp, sizeof(rrsp)) == (int64_t)sizeof(rrsp));
        CHECK(rrsp.status == -EINVAL);

        /* Inspect NTD DMA-BUF live during SUBMIT_TASK (0x04): set_core == 0 & cmd_para.sizes[] 4K-aligned */
        CHECK(make_exec_vpmn_nbg(XRING_NPU_NBG_VERSION_O1_33, 6u, 0x03F93027u, true, 0x1000u,
                                 &nbg, &nbg_len) == 0);
        memset(in0, 0x22, sizeof(in0));
        memset(&nreq, 0, sizeof(nreq));
        nreq.nbg_buf = nbg; nreq.nbg_len = nbg_len;
        nreq.perf_level = XRING_NPU_PERF_MAX; nreq.priority = 1u;
        nreq.num_inputs = 1u; nreq.num_outputs = 1u;
        nreq.inputs = &in_sl; nreq.outputs = &out_sl;
        CHECK(xring_npu_session_exec_hw_nbg(sess, &nreq, &hres) == 0);
        CHECK(mock.last_ntd_mcu_va != 0u && mock.last_ntd_len >= sizeof(struct xring_npu_ntd_wire_hdr));
        CHECK(g_ntd_spy.checked_ntd);
        CHECK(g_ntd_spy.observed_set_core == 0u);
        CHECK(g_ntd_spy.observed_cmd_para_num >= 2u);
        CHECK(g_ntd_spy.observed_unaligned_sizes == 0u);
        free(nbg);
        CHECK(xring_npu_session_destroy(sess) == 0);
        CHECK(mock.open_fd_count == 0u && !mock.powered_on);
        xring_npu_mock_dev_destroy(&mock);
    }
}

static void test_vip_linker_fuzz_20000(void)
{
    uint64_t rng = UINT64_C(0x5649503930303046);
    uint8_t *base_nbg = NULL;
    size_t base_nbg_len = 0u;
    uint8_t *base_xncb = NULL;
    size_t base_xncb_len = 0u;
    uint8_t *mut = NULL;
    size_t mut_cap = 0u;
    struct xring_npu_vip_hw_cfg hw;
    struct xring_npu_vip_buf_addrs addrs;
    struct xring_npu_vip_link_opts lopts;
    struct xring_npu_vip_link_result lres;
    uint32_t r;

    xring_npu_vip_hw_cfg_o1_default(&hw);
    memset(&addrs, 0, sizeof(addrs));
    addrs.vip_da[0] = 0x00800000u; addrs.mcu_va[0] = 0xA0000000u;
    addrs.vip_da[1] = 0x00900000u; addrs.mcu_va[1] = 0xA0100000u;
    addrs.vip_da[2] = 0x00A00000u; addrs.mcu_va[2] = 0xA0200000u;
    addrs.vip_da[3] = 0x00B00000u; addrs.mcu_va[3] = 0xA0300000u;
    addrs.vip_da[4] = 0x00C00000u; addrs.mcu_va[4] = 0xA0400000u;
    memset(&lopts, 0, sizeof(lopts));
    lopts.hw_cfg = &hw;

    CHECK(make_exec_vpmn_nbg(XRING_NPU_NBG_VERSION_O1_33, 2u, 0x03F93027u, true, 0x1000u,
                             &base_nbg, &base_nbg_len) == 0);
    CHECK(xring_npu_vip_link_nbg(base_nbg, base_nbg_len, &addrs, &lopts, &lres) == 0);
    CHECK(xring_npu_vip_export_xncb(&lres, &base_xncb, &base_xncb_len) == 0);
    xring_npu_vip_link_result_free(&lres);

    mut_cap = (base_nbg_len > base_xncb_len ? base_nbg_len : base_xncb_len) + 512u;
    mut = (uint8_t *)malloc(mut_cap);
    CHECK(mut != NULL);

    for (r = 0u; r < 20000u; r++) {
        uint64_t x = splitmix64(&rng);
        unsigned int kind = (unsigned int)(r % 3u);

        if (kind == 0u) {
            /* Mutated executable VPMN .nb -> calc_sizes & link_nbg must never crash/leak */
            size_t mlen = base_nbg_len;
            uint32_t flips = (uint32_t)((x & 7u) + 1u);
            uint32_t k;
            struct xring_npu_vip_link_result res;
            memcpy(mut, base_nbg, base_nbg_len);
            if ((x & 0x10u) != 0u) {
                mlen = (size_t)(splitmix64(&rng) % base_nbg_len);
            } else {
                for (k = 0u; k < flips; k++) {
                    size_t pos = (size_t)(splitmix64(&rng) % base_nbg_len);
                    mut[pos] ^= (uint8_t)((splitmix64(&rng) % 255u) + 1u);
                }
            }
            if (xring_npu_vip_link_nbg(mut, mlen, &addrs, &lopts, &res) == 0)
                xring_npu_vip_link_result_free(&res);
        } else if (kind == 1u) {
            /* Mutated XNCB v2 -> MUST always fail CRC/bounds check */
            struct xring_npu_vip_link_result vr;
            size_t mlen = base_xncb_len;
            bool changed = false;
            memcpy(mut, base_xncb, base_xncb_len);
            if ((x & 0x8u) != 0u) {
                mlen = (size_t)(splitmix64(&rng) % base_xncb_len);
                changed = true;
            } else {
                size_t pos = (size_t)(splitmix64(&rng) % base_xncb_len);
                mut[pos] ^= (uint8_t)((splitmix64(&rng) % 255u) + 1u);
                changed = true;
            }
            if (changed) {
                int prc = xring_npu_vip_parse_xncb_v2(mut, mlen, &vr);
                CHECK(prc != 0);
                if (prc == 0)
                    xring_npu_vip_link_result_free(&vr);
            }
        } else {
            /* Pure random blob into calc_sizes / link_nbg / parse_xncb_v2 */
            size_t rlen = (size_t)(splitmix64(&rng) % 1024u);
            struct xring_npu_vip_mem_sizes sz_tmp;
            struct xring_npu_vip_link_result vr_tmp;
            size_t k;
            for (k = 0u; k < rlen; k++)
                mut[k] = (uint8_t)splitmix64(&rng);
            if (rlen >= 4u && (x & 1u) != 0u)
                write_le32_u(mut, XRING_NPU_NBG_MAGIC_LE);
            (void)xring_npu_vip_calc_sizes(mut, rlen, &hw, 0u, NULL, &sz_tmp);
            if (xring_npu_vip_parse_xncb_v2(mut, rlen, &vr_tmp) == 0)
                xring_npu_vip_link_result_free(&vr_tmp);
        }
    }

    free(mut);
    xring_npu_free(base_xncb);
    free(base_nbg);
}

int main(int argc, char **argv)
{
    const char *tmp_dir = (argc >= 2) ? argv[1] : ".";

    (void)mkdir(tmp_dir, 0755);
    test_crypto_and_hex();
    test_formats_and_quotas();
    test_nbg_parse_and_every_byte_tamper();
    test_nbg_v21_forbid_xcrc_and_os4_quant();
    test_runtime_lifecycle_overlap_and_power(tmp_dir);
    test_nnrt_hdi_adapter();
    test_sandbox_and_safe_file_io(tmp_dir);
    test_adversarial_regressions();
    test_rpmsg_protocol_ntd_patchio_and_faults();
    test_tsan_concurrency();
    test_tsan_hw_bundle_concurrency();
    test_vip9000_cleanroom_linker_and_exec();
    test_vip9000_adversarial_linker_and_protocol_regressions();
    test_fuzz_20000();
    test_vip_linker_fuzz_20000();

    if (g_failures != 0u) {
        fprintf(stderr, "NPU_UNIT_SUITE_FAIL checks=%llu failures=%llu\n",
                (unsigned long long)g_checks, (unsigned long long)g_failures);
        return 1;
    }
    printf("NPU_UNIT_SUITE_PASS checks=%llu fuzz_rounds=20000\n",
           (unsigned long long)g_checks);
    return 0;
}
