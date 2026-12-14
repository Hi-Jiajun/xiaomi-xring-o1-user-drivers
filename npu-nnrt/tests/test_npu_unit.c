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
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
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

/* Hidden internal test helpers (not exported from shared libraries). */
typedef void (*xring_npu_nnrt_test_hook_fn)(void *ctx);
extern void xring_npu_nnrt_test_set_prepare_entry_hook(xring_npu_nnrt_test_hook_fn fn, void *ctx);
extern int xring_npu_test_tag_pool_fill_except(uint32_t leave_free);
extern void xring_npu_test_tag_pool_restore(void);

#define CHECK(cond) do {                                                        \
    g_checks++;                                                                 \
    if (!(cond)) {                                                              \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
        g_failures++;                                                           \
    }                                                                           \
} while (0)

static void test_dmabuf_write_sync_pair(struct xring_npu_session *sess, int32_t fd)
{
    CHECK(xring_npu_dmabuf_sync(sess, fd,
                                XRING_NPU_DMA_BUF_SYNC_START | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);
    CHECK(xring_npu_dmabuf_sync(sess, fd,
                                XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);
}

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

static void make_exec_vpmn_nbg_io(uint32_t cores, uint32_t vip_sram,
                                  uint32_t n_in, uint32_t n_out,
                                  enum xring_npu_tensor_format fmt,
                                  uint32_t d0, uint32_t d1,
                                  bool embed_xcrc,
                                  uint8_t **out_buf, size_t *out_len)
{
    uint32_t sec_cnt = 36u;
    uint32_t hdr_sz = 0x178u + sec_cnt * 8u;
    uint32_t io_sz = XRING_NPU_NBG_IO_ENTRY_BYTES;
    uint32_t op_cnt = 4u; /* INIT, NN, SH, END */
    uint32_t op_sz = op_cnt * 32u;
    uint32_t sync_sz = (cores > 1u) ? (16u + (cores - 1u) * 32u) : 0u;
    uint32_t nn_cmd_sz = 64u;
    uint32_t sh_cmd_sz = 128u + sync_sz;
    uint32_t state_tbl_sz = 16u;
    uint32_t state_data_sz = nn_cmd_sz + sh_cmd_sz;
    uint32_t nn_data_sz = 192u;
    uint32_t sh_op_sz = 8u;
    uint32_t sh_tbl_sz = 8u;
    uint32_t sh_code_sz = 64u;
    uint32_t nn_patches = 3u;
    uint32_t sh_patches = 1u + n_in + n_out + ((cores > 1u) ? 2u : 0u);
    uint32_t patch_sz = (nn_patches + sh_patches) * 40u;
    uint32_t total = hdr_sz + (n_in + n_out) * io_sz + op_sz + nn_data_sz +
                     sh_op_sz + patch_sz + sh_code_sz + state_data_sz +
                     sh_tbl_sz + state_tbl_sz;
    uint8_t *buf = (uint8_t *)calloc(1u, total);
    uint32_t off = hdr_sz;
    uint32_t op_off, p_off, s_nn_dat, s_sh_op, s_sh_code, s_st_dat, s_sh_tbl, s_st_tbl;
    uint32_t pi = 0u;
    uint32_t k;

    CHECK(buf != NULL && cores >= 1u && cores <= 6u && n_in >= 1u && n_in <= 8u && n_out >= 1u && n_out <= 8u);
    write_le32_u(buf + 0x000u, XRING_NPU_NBG_MAGIC_LE);
    write_le32_u(buf + 0x004u, XRING_NPU_NBG_VERSION_O1_33);
    write_le32_u(buf + 0x008u, XRING_NPU_NBG_HW_TARGET_O1);
    memcpy(buf + 0x00Cu, "ut_exec_vpmn", 12u);
    write_le32_u(buf + 0x04Cu, 0u);
    write_le32_u(buf + 0x050u, op_cnt);
    write_le32_u(buf + 0x054u, n_in);
    write_le32_u(buf + 0x058u, n_out);
    write_le32_u(buf + 0x05Cu, 0x03F93027u);
    write_le32_u(buf + 0x060u, 1u);
    write_le32_u(buf + 0x064u, 0x00080200u | (cores & 0xFFu));
    write_le32_u(buf + 0x15Cu, 0u);
    write_le32_u(buf + 0x160u, 64u);
    write_le32_u(buf + 0x174u, vip_sram);

    /* sec[0]: INPUTS */
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_INPUTS * 8u, off);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_INPUTS * 8u + 4u, n_in * io_sz);
    for (k = 0u; k < n_in; k++) {
        uint8_t *io = buf + off;
        write_le32_u(io + 0x00u, 2u);
        write_le32_u(io + 0x04u, d0);
        write_le32_u(io + 0x08u, d1);
        write_le32_u(io + 0x1Cu, (uint32_t)fmt);
        snprintf((char *)(io + 0x34u), XRING_NPU_NBG_NAME_LEN, "in_%u", k);
        off += io_sz;
    }

    /* sec[1]: OUTPUTS */
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_OUTPUTS * 8u, off);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_OUTPUTS * 8u + 4u, n_out * io_sz);
    for (k = 0u; k < n_out; k++) {
        uint8_t *io = buf + off;
        write_le32_u(io + 0x00u, 2u);
        write_le32_u(io + 0x04u, d0);
        write_le32_u(io + 0x08u, d1);
        write_le32_u(io + 0x1Cu, (uint32_t)fmt);
        snprintf((char *)(io + 0x34u), XRING_NPU_NBG_NAME_LEN, "out_%u", k);
        off += io_sz;
    }

    op_off = off;
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_OPERATIONS * 8u, op_off);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_OPERATIONS * 8u + 4u, op_sz);
    off += op_sz;

    s_nn_dat = off;
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_NN_OP_DATA * 8u, s_nn_dat);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_NN_OP_DATA * 8u + 4u, nn_data_sz);
    write_le32_u(buf + s_nn_dat + 0x18u, 0x44000000u);
    write_le32_u(buf + s_nn_dat + 0x1Cu, 0x88000000u);
    off += nn_data_sz;

    s_sh_op = off;
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_SH_OP_DATA * 8u, s_sh_op);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_SH_OP_DATA * 8u + 4u, sh_op_sz);
    off += sh_op_sz;

    p_off = off;
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_PATCH_DATA_TABLE * 8u, p_off);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_PATCH_DATA_TABLE * 8u + 4u, patch_sz);
    off += patch_sz;

    s_sh_code = off;
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_SH_INSTR_DATA * 8u, s_sh_code);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_SH_INSTR_DATA * 8u + 4u, sh_code_sz);
    memset(buf + s_sh_code, 0x2Au, sh_code_sz);
    off += sh_code_sz;

    s_st_dat = off;
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_DYNA_STATES_DATA * 8u, s_st_dat);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_DYNA_STATES_DATA * 8u + 4u, state_data_sz);
    write_le32_u(buf + s_st_dat + 0x00u, 0x08010E00u);
    write_le32_u(buf + s_st_dat + 0x0Cu, 0x00000005u);
    write_le32_u(buf + s_st_dat + nn_cmd_sz + 0x00u, 0x08010E04u);
    if (cores > 1u) {
        uint32_t cids[XRING_NPU_VIP_MAX_CORES] = { 0u, 1u, 2u, 3u, 4u, 5u, 0u, 0u };
        uint32_t built_sz = 0u;
        CHECK(xring_npu_vip_build_multivip_sync(cids, cores,
                                                buf + s_st_dat + nn_cmd_sz + 128u,
                                                sync_sz, &built_sz) == 0 && built_sz == sync_sz);
    }
    off += state_data_sz;

    s_sh_tbl = off;
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_SH_INSTR_TABLE * 8u, s_sh_tbl);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_SH_INSTR_TABLE * 8u + 4u, sh_tbl_sz);
    write_le32_u(buf + s_sh_tbl + 0u, 0u);
    write_le32_u(buf + s_sh_tbl + 4u, sh_code_sz);
    off += sh_tbl_sz;

    s_st_tbl = off;
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_STATES_TABLE * 8u, s_st_tbl);
    write_le32_u(buf + 0x178u + XRING_NPU_NBG_SEC_STATES_TABLE * 8u + 4u, state_tbl_sz);
    write_le32_u(buf + s_st_tbl + 0u, 0u);
    write_le32_u(buf + s_st_tbl + 4u, nn_cmd_sz);
    write_le32_u(buf + s_st_tbl + 8u, nn_cmd_sz);
    write_le32_u(buf + s_st_tbl + 12u, sh_cmd_sz);
    off += state_tbl_sz;
    CHECK(off == total);

#define EMIT_UT_PATCH(dt, doff, st, idx, soff, xfm) do { \
    uint8_t *pp = buf + p_off + pi * 40u; \
    write_le32_u(pp + 0x00u, (dt)); \
    write_le32_u(pp + 0x04u, (doff)); \
    write_le32_u(pp + 0x08u, (st)); \
    write_le32_u(pp + 0x0Cu, (idx)); \
    write_le32_u(pp + 0x10u, (soff)); \
    write_le32_u(pp + 0x14u, (xfm)); \
    pi++; \
} while (0)

    EMIT_UT_PATCH(XRING_NPU_VIP_DEST_MAIN_CMD, 0x0Cu, XRING_NPU_VIP_SRC_CMD_OR_SH, 0u, 0u, 1u);
    EMIT_UT_PATCH(XRING_NPU_VIP_DEST_NN_CMD,   0x18u, XRING_NPU_VIP_SRC_INPUT,     0u, 0u, 1u);
    EMIT_UT_PATCH(XRING_NPU_VIP_DEST_NN_CMD,   0x1Cu, XRING_NPU_VIP_SRC_OUTPUT,    0u, 0u, 1u);

    EMIT_UT_PATCH(XRING_NPU_VIP_DEST_MAIN_CMD, 0x10u, XRING_NPU_VIP_SRC_CMD_OR_SH, 0u, 0u, 0u);
    for (k = 0u; k < n_in; k++)
        EMIT_UT_PATCH(XRING_NPU_VIP_DEST_MAIN_CMD, 0x20u + k * 4u, XRING_NPU_VIP_SRC_INPUT, k, 0u, 0u);
    for (k = 0u; k < n_out; k++)
        EMIT_UT_PATCH(XRING_NPU_VIP_DEST_MAIN_CMD, 0x40u + k * 4u, XRING_NPU_VIP_SRC_OUTPUT, k, 0u, 0u);
    if (cores > 1u) {
        EMIT_UT_PATCH(XRING_NPU_VIP_DEST_MAIN_CMD, 0x00u, XRING_NPU_VIP_SRC_CHIP_SELECT, 0u, 0x08010E00u, 0u);
        EMIT_UT_PATCH(XRING_NPU_VIP_DEST_MAIN_CMD, 128u,  XRING_NPU_VIP_SRC_MULTIVIP_SYNC, 0u, sync_sz, 0u);
    }
#undef EMIT_UT_PATCH
    CHECK(pi == nn_patches + sh_patches);

    write_le32_u(buf + op_off + 0u * 32u + 0x00u, XRING_NPU_VIP_OP_INIT);
    write_le32_u(buf + op_off + 1u * 32u + 0x00u, XRING_NPU_VIP_OP_NN);
    write_le32_u(buf + op_off + 1u * 32u + 0x0Cu, 0u);
    write_le32_u(buf + op_off + 1u * 32u + 0x10u, 0u);
    write_le32_u(buf + op_off + 1u * 32u + 0x14u, nn_patches);
    write_le32_u(buf + op_off + 2u * 32u + 0x00u, XRING_NPU_VIP_OP_SH);
    write_le32_u(buf + op_off + 2u * 32u + 0x0Cu, 1u);
    write_le32_u(buf + op_off + 2u * 32u + 0x10u, nn_patches);
    write_le32_u(buf + op_off + 2u * 32u + 0x14u, sh_patches);
    write_le32_u(buf + op_off + 3u * 32u + 0x00u, XRING_NPU_VIP_OP_END);

    if (embed_xcrc) {
        uint32_t c;
        write_le32_u(buf + XRING_NPU_NBG_XCRC_MAGIC_OFF, XRING_NPU_NBG_XCRC_MAGIC_LE);
        write_le32_u(buf + XRING_NPU_NBG_XCRC_VALUE_OFF, 0u);
        c = xring_npu_crc32(buf, (size_t)total);
        write_le32_u(buf + XRING_NPU_NBG_XCRC_VALUE_OFF, c);
    }

    *out_buf = buf;
    *out_len = (size_t)total;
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

    /* Map real DMA-BUF buffers + read-only buffer + duplicate rejection */
    {
        struct xring_npu_dmabuf db0, db1, db2, dbro;
        CHECK(xring_npu_dmabuf_alloc(sess, 8192u, &db0) == 0);
        CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &db1) == 0);
        CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &db2) == 0);
        CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &dbro) == 0);
        memset(db0.cpu_ptr, 0x33, 4096u);
        memset(db1.cpu_ptr, 0x00, 4096u);
        memset(db2.cpu_ptr, 0x00, 4096u);

        CHECK(xring_npu_buf_map_dmabuf(sess, db0.fd, 4096u, XRING_NPU_MAP_FLAG_ALL,
                                       XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, true, &b0) == 0);
        CHECK(xring_npu_buf_map_dmabuf(sess, db0.fd, 4096u, XRING_NPU_MAP_FLAG_ALL,
                                       XRING_NPU_IOMMU_READ, false, &b1) == -EEXIST);
        /* Same fd with different size allowed to test fd-level overlap detection */
        CHECK(xring_npu_buf_map_dmabuf(sess, db0.fd, 8192u, XRING_NPU_MAP_FLAG_ALL,
                                       XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, false, &bdup) == 0);
        CHECK(xring_npu_buf_map_dmabuf(sess, db1.fd, 4096u, XRING_NPU_MAP_FLAG_ALL,
                                       XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, false, &b1) == 0);
        CHECK(xring_npu_buf_map_dmabuf(sess, db2.fd, 4096u, XRING_NPU_MAP_FLAG_NPU,
                                       XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, false, &b2) == 0);
        CHECK(xring_npu_buf_map_dmabuf(sess, dbro.fd, 4096u, XRING_NPU_MAP_FLAG_NPU,
                                       XRING_NPU_IOMMU_READ, false, &bro) == 0);
        test_dmabuf_write_sync_pair(sess, db0.fd);
        test_dmabuf_write_sync_pair(sess, db1.fd);
        test_dmabuf_write_sync_pair(sess, db2.fd);

        /* OCM 252 KiB exact quota after DPU 4 MiB carve-out */
        CHECK(xring_npu_buf_alloc_ocm(sess, 256u * 1024u, XRING_NPU_IOMMU_READ, &bocm) == -ENOMEM);
        CHECK(xring_npu_buf_alloc_ocm(sess, XRING_NPU_OCM_USABLE_PAGE_BYTES,
                                      XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, &bocm) == 0);
        CHECK(xring_npu_buf_alloc_ocm(sess, 4096u, XRING_NPU_IOMMU_READ, &b1) == -ENOMEM);
        CHECK(xring_npu_buf_unmap(sess, bocm.handle) == 0);

        /* Cumulative 10 MiB VIP-SRAM quota enforcement across models */
        make_simple_nbg(2u, 4u * XRING_NPU_MIB, 2u, 2u, XRING_NPU_FMT_UINT8, 8u, 16u, true, &nbg4m, &l4m);
        make_exec_vpmn_nbg_io(1u, 2u * XRING_NPU_MIB, 2u, 2u, XRING_NPU_FMT_UINT8, 8u, 16u, true, &nbg22, &l22);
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
        CHECK(jinfo.stream_id >= 1u && jinfo.task_id >= 1u && jinfo.fw_status == 0);
        CHECK(xring_npu_buf_query(sess, b0.handle, &b0) == 0 && b0.refcount == 0u);

        /* W/W overlapping outputs (1-byte overlap) rejected */
        out_b[1] = (struct xring_npu_tensor_binding){ b1.handle, 127u, 128u };
        CHECK(xring_npu_job_run_sync(sess, &req, &jinfo) == -EADDRINUSE);

        /* R/W overlapping same handle rejected */
        out_b[0] = (struct xring_npu_tensor_binding){ b0.handle, 127u, 128u };
        out_b[1] = (struct xring_npu_tensor_binding){ b1.handle, 0u, 128u };
        CHECK(xring_npu_job_run_sync(sess, &req, &jinfo) == -EADDRINUSE);

        /* R/W overlapping via DIFFERENT handle aliasing SAME dmabuf_fd rejected */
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
        {
            uint64_t ct_before = mock.cancel_task_count;
            CHECK(xring_npu_job_cancel(sess, jid) == 0);
            /* P1-18: unsubmitted QUEUED job cancels purely locally (zero PID-wide CANCEL_PID). */
            CHECK(mock.cancel_msg_count == 0u && mock.cancel_task_count == ct_before);
        }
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
        CHECK(xring_npu_dmabuf_free(sess, &db0) == 0);
        CHECK(xring_npu_dmabuf_free(sess, &db1) == 0);
        CHECK(xring_npu_dmabuf_free(sess, &db2) == 0);
        CHECK(xring_npu_dmabuf_free(sess, &dbro) == 0);
        CHECK(xring_npu_model_unload(sess, m22) == 0);
    }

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

    make_exec_vpmn_nbg_io(1u, 1048576u, 1u, 1u, XRING_NPU_FMT_INT8, 4u, 32u, true, &nbg, &nbg_len);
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

    {
        struct xring_npu_dmabuf dbi, dbo;
        struct xring_npu_session *dsess = xring_npu_nnrt_device_session(dev);
        CHECK(xring_npu_dmabuf_alloc(dsess, 4096u, &dbi) == 0);
        CHECK(xring_npu_dmabuf_alloc(dsess, 4096u, &dbo) == 0);
        memset(dbi.cpu_ptr, 0x42, 128u);
        memset(dbo.cpu_ptr, 0x00, 128u);

        CHECK(xring_npu_buf_map_dmabuf(dsess, dbi.fd, dbi.size,
                                       XRING_NPU_MAP_FLAG_ALL, XRING_NPU_IOMMU_READ, false, &bi) == 0);
        CHECK(xring_npu_buf_map_dmabuf(dsess, dbo.fd, dbo.size,
                                       XRING_NPU_MAP_FLAG_ALL, XRING_NPU_IOMMU_WRITE, false, &bo) == 0);
        test_dmabuf_write_sync_pair(dsess, dbi.fd);

        memset(&tin, 0, sizeof(tin));
        tin.data_type = XRING_NPU_NNRT_DTYPE_INT8;
        tin.layout = XRING_NPU_NNRT_LAYOUT_NHWC;
        tin.dim_count = 2u; tin.dims[0] = 4u; tin.dims[1] = 32u;
        tin.buf_handle = bi.handle; tin.data_length = 128u;

        tout = tin;
        tout.buf_handle = bo.handle;
        CHECK(xring_npu_nnrt_run(pm, &tin, 1u, &tout, 1u, &jinfo) == 0);
        CHECK(jinfo.voted_freq_hz == XRING_NPU_OPP4_HZ);
        CHECK(jinfo.stream_id >= 1u && jinfo.task_id >= 1u && jinfo.fw_status == 0);
        CHECK(mock.last_ntd_mcu_va != 0u &&
              mock.last_ntd_mcu_va != bi.mcu_da &&
              mock.last_ntd_mcu_va != bo.mcu_da);

        /* Mismatched dtype, dim, and length fail closed */
        tin.data_type = XRING_NPU_NNRT_DTYPE_UINT8;
        CHECK(xring_npu_nnrt_run(pm, &tin, 1u, &tout, 1u, &jinfo) == -EINVAL);
        tin.data_type = XRING_NPU_NNRT_DTYPE_INT8;
        tin.dims[1] = 31u;
        CHECK(xring_npu_nnrt_run(pm, &tin, 1u, &tout, 1u, &jinfo) == -EINVAL);
        tin.dims[1] = 32u;
        tin.data_length = 127u;
        CHECK(xring_npu_nnrt_run(pm, &tin, 1u, &tout, 1u, &jinfo) == -EINVAL);

        CHECK(xring_npu_buf_unmap(dsess, bi.handle) == 0);
        CHECK(xring_npu_buf_unmap(dsess, bo.handle) == 0);
        CHECK(xring_npu_dmabuf_free(dsess, &dbi) == 0);
        CHECK(xring_npu_dmabuf_free(dsess, &dbo) == 0);
    }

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
        struct xring_npu_dmabuf dbi, dbo;
        struct xring_npu_buf_info bi, bo;
        struct xring_npu_tensor_binding bind_in, bind_out;
        struct xring_npu_submit_req req;
        struct xring_npu_job_info jinfo;
        struct xring_npu_device_info dinfo;
        uint32_t jid = 0u;
        int rc;

        rc = xring_npu_dmabuf_alloc(a->sess, 4096u, &dbi);
        if (rc != 0) { a->errors++; continue; }
        rc = xring_npu_dmabuf_alloc(a->sess, 4096u, &dbo);
        if (rc != 0) {
            (void)xring_npu_dmabuf_free(a->sess, &dbi);
            a->errors++;
            continue;
        }
        memset(dbi.cpu_ptr, (int)((a->tid * 17u + i) & 0xFFu), 64u);

        rc = xring_npu_buf_map_dmabuf(a->sess, dbi.fd, dbi.size, XRING_NPU_MAP_FLAG_ALL,
                                      XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, false, &bi);
        if (rc != 0) {
            (void)xring_npu_dmabuf_free(a->sess, &dbi);
            (void)xring_npu_dmabuf_free(a->sess, &dbo);
            a->errors++;
            continue;
        }
        rc = xring_npu_buf_map_dmabuf(a->sess, dbo.fd, dbo.size, XRING_NPU_MAP_FLAG_ALL,
                                      XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, false, &bo);
        if (rc != 0) {
            (void)xring_npu_buf_unmap(a->sess, bi.handle);
            (void)xring_npu_dmabuf_free(a->sess, &dbi);
            (void)xring_npu_dmabuf_free(a->sess, &dbo);
            a->errors++;
            continue;
        }
        if (xring_npu_dmabuf_sync(a->sess, dbi.fd,
                                  XRING_NPU_DMA_BUF_SYNC_START | XRING_NPU_DMA_BUF_SYNC_WRITE) != 0 ||
            xring_npu_dmabuf_sync(a->sess, dbi.fd,
                                  XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE) != 0) {
            (void)xring_npu_buf_unmap(a->sess, bi.handle);
            (void)xring_npu_buf_unmap(a->sess, bo.handle);
            (void)xring_npu_dmabuf_free(a->sess, &dbi);
            (void)xring_npu_dmabuf_free(a->sess, &dbo);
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
        if (xring_npu_dmabuf_free(a->sess, &dbi) != 0) a->errors++;
        if (xring_npu_dmabuf_free(a->sess, &dbo) != 0) a->errors++;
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

    make_exec_vpmn_nbg_io(2u, 262144u, 1u, 1u, XRING_NPU_FMT_UINT8, 8u, 8u, true, &nbg, &nbg_len);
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

            /*
             * Codex baseline.2 B2 (parse_cmd_bundle_strict): Legacy XNCB v1 MUST cover
             * EVERY input and output tensor via subtask-referenced io_patches.
             * Reject: (1) io_patch_count == 0, (2) missing input tensor coverage,
             * (3) missing output tensor coverage, (4) unreferenced io_patch in subtask.
             */
            {
                /* (1) Zero io_patches (hdr.io_patch_count = 0, st.io_patch_count = 0) */
                size_t zero_ip_len = sizeof(struct xring_npu_cmd_bundle_hdr) +
                                     sizeof(struct xring_npu_cmd_bundle_seg) +
                                     sizeof(struct xring_npu_cmd_bundle_subtask) +
                                     sizeof(cmd_pay);
                uint8_t *b0 = (uint8_t *)calloc(1u, zero_ip_len);
                struct xring_npu_cmd_bundle_hdr h0;
                struct xring_npu_cmd_bundle_seg s0;
                struct xring_npu_cmd_bundle_subtask st0;
                uint32_t crc;
                CHECK(b0 != NULL);
                memcpy(&h0, bundle, sizeof(h0));
                memcpy(&s0, bundle + sizeof(h0), sizeof(s0));
                memcpy(&st0, bundle + sizeof(h0) + sizeof(s0), sizeof(st0));
                h0.io_patch_count = 0u;
                h0.payload_offset = (uint32_t)(sizeof(h0) + sizeof(s0) + sizeof(st0));
                h0.crc32 = 0u;
                st0.io_patch_start = 0u;
                st0.io_patch_count = 0u;
                memcpy(b0, &h0, sizeof(h0));
                memcpy(b0 + sizeof(h0), &s0, sizeof(s0));
                memcpy(b0 + sizeof(h0) + sizeof(s0), &st0, sizeof(st0));
                memcpy(b0 + h0.payload_offset, cmd_pay, sizeof(cmd_pay));
                crc = xring_npu_crc32(b0, zero_ip_len);
                memcpy(b0 + 0x3Cu, &crc, 4u);
                hreq.cmd_bundle = b0;
                hreq.cmd_bundle_len = zero_ip_len;
                CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EBADMSG);
                CHECK(mock.open_fd_count == fd_base);
                free(b0);

                /* (2) Missing input tensor 1 coverage (duplicate input tensor 0 instead) */
                memcpy(mut_b, bundle, bundle_len);
                {
                    uint32_t dup_idx = 0u, zero_u = 0u;
                    /* ip[1] is at 104 + 20 = 124; tensor_index at +4 */
                    memcpy(mut_b + 104u + sizeof(struct xring_npu_cmd_bundle_iopatch) + 4u, &dup_idx, 4u);
                    memcpy(mut_b + 0x3Cu, &zero_u, 4u);
                    crc = xring_npu_crc32(mut_b, bundle_len);
                    memcpy(mut_b + 0x3Cu, &crc, 4u);
                }
                hreq.cmd_bundle = mut_b;
                hreq.cmd_bundle_len = bundle_len;
                CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EBADMSG);
                CHECK(mock.open_fd_count == fd_base);

                /* (3) Missing output tensor 1 coverage (duplicate output tensor 0 instead) */
                memcpy(mut_b, bundle, bundle_len);
                {
                    uint32_t dup_idx = 0u, zero_u = 0u;
                    /* ip[3] is output[1] at 104 + 3*20; tensor_index at +4 */
                    memcpy(mut_b + 104u + 3u * sizeof(struct xring_npu_cmd_bundle_iopatch) + 4u, &dup_idx, 4u);
                    memcpy(mut_b + 0x3Cu, &zero_u, 4u);
                    crc = xring_npu_crc32(mut_b, bundle_len);
                    memcpy(mut_b + 0x3Cu, &crc, 4u);
                }
                CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EBADMSG);
                CHECK(mock.open_fd_count == fd_base);

                /* (4) Table holds all 4 patches, but subtask only references first 3 (drops output[1]) */
                memcpy(mut_b, bundle, bundle_len);
                {
                    uint32_t partial_cnt = 3u, zero_u = 0u;
                    /* subtask at offset 80; io_patch_count at +20 (0x14) */
                    memcpy(mut_b + 80u + 20u, &partial_cnt, 4u);
                    memcpy(mut_b + 0x3Cu, &zero_u, 4u);
                    crc = xring_npu_crc32(mut_b, bundle_len);
                    memcpy(mut_b + 0x3Cu, &crc, 4u);
                }
                CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EBADMSG);
                CHECK(mock.open_fd_count == fd_base);
            }

            hreq.cmd_bundle = bundle;
            hreq.cmd_bundle_len = bundle_len;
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

static void test_p0_17_nnrt_real_ntd_and_mock_strict(void)
{
    struct xring_npu_mock_dev mock;
    struct xring_npu_dev_ops mops;
    struct xring_npu_session_cfg scfg;
    struct xring_npu_nnrt_device *dev = NULL;
    struct xring_npu_session *sess = NULL;
    struct xring_npu_nnrt_prepared_model *pm_stub = NULL;
    struct xring_npu_nnrt_prepared_model *pm_exec = NULL;
    struct xring_npu_dmabuf dbi, dbo;
    struct xring_npu_buf_info bi, bo, bi_mcu_only, bi_fake_raw, bo_fake_raw, bocm;
    struct xring_npu_nnrt_io_tensor tin, tout;
    struct xring_npu_job_info jinfo;
    struct xring_npu_hw_nbg_exec_req hreq;
    struct xring_npu_hw_exec_result hres;
    struct xring_npu_hw_io_slice hw_in;
    struct xring_npu_hw_out_slice hw_out;
    uint8_t *stub_nbg = NULL, *exec_nbg = NULL;
    size_t stub_len = 0u, exec_len = 0u;
    uint8_t ref_in[128], ref_out[128], nnrt_out_first[128];
    uint32_t k;

    CHECK(xring_npu_mock_dev_init(&mock) == 0);
    xring_npu_mock_dev_ops(&mock, &mops);
    memset(&scfg, 0, sizeof(scfg));
    scfg.ops = &mops;
    CHECK(xring_npu_nnrt_device_open(&scfg, &dev) == 0);
    sess = xring_npu_nnrt_device_session(dev);
    CHECK(sess != NULL);

    for (k = 0u; k < sizeof(ref_in); k++)
        ref_in[k] = (uint8_t)((k * 7u) ^ 0xA5u);

    /* 1. Prepare non-executable metadata NBG and real executable VPMN NBG */
    make_simple_nbg(1u, 131072u, 1u, 1u, XRING_NPU_FMT_UINT8, 4u, 32u, false, &stub_nbg, &stub_len);
    CHECK(make_exec_vpmn_nbg(XRING_NPU_NBG_VERSION_O1_33, 2u, 0x03F93027u, true, 0x1000u,
                             &exec_nbg, &exec_len) == 0);

    CHECK(xring_npu_nnrt_prepare_from_cache(dev, stub_nbg, stub_len, NULL, &pm_stub) == 0);
    CHECK(xring_npu_nnrt_prepare_from_cache(dev, exec_nbg, exec_len, NULL, &pm_exec) == 0);

    CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &dbi) == 0);
    CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &dbo) == 0);
    memcpy(dbi.cpu_ptr, ref_in, sizeof(ref_in));
    memset(dbo.cpu_ptr, 0, sizeof(ref_in));

    CHECK(xring_npu_buf_map_dmabuf(sess, dbi.fd, dbi.size, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, false, &bi) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, dbo.fd, dbo.size, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, false, &bo) == 0);
    test_dmabuf_write_sync_pair(sess, dbi.fd);
    CHECK(xring_npu_buf_map_dmabuf(sess, dbi.fd, 8192u, XRING_NPU_MAP_FLAG_MCU,
                                   XRING_NPU_IOMMU_READ, false, &bi_mcu_only) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, 777, 4096u, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, false, &bi_fake_raw) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, 778, 4096u, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, false, &bo_fake_raw) == 0);
    CHECK(xring_npu_buf_alloc_ocm(sess, 4096u, XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, &bocm) == 0);

    memset(&tin, 0, sizeof(tin));
    tin.data_type = XRING_NPU_NNRT_DTYPE_UINT8;
    tin.layout = XRING_NPU_NNRT_LAYOUT_NHWC;
    tin.dim_count = 2u; tin.dims[0] = 4u; tin.dims[1] = 32u;
    tin.buf_handle = bi.handle; tin.offset = 0u; tin.data_length = 128u;
    tout = tin;
    tout.buf_handle = bo.handle;

    /* 2. Negative: Non-executable metadata NBG MUST Fail-Closed with -ENOTSUP & zero RPMSG */
    CHECK(xring_npu_nnrt_run(pm_stub, &tin, 1u, &tout, 1u, &jinfo) == -ENOTSUP);
    CHECK(jinfo.state == XRING_NPU_JOB_FAILED && jinfo.status_err == -ENOTSUP);
    CHECK(mock.create_stream_count == 0u && mock.submit_task_count == 0u && mock.launch_task_count == 0u);

    /* 3. Negative: Unsupported tensor bindings (MCU-only no vip_da, non-64B offset, OCM) -> -ENOTSUP */
    tin.buf_handle = bi_mcu_only.handle;
    CHECK(xring_npu_nnrt_run(pm_exec, &tin, 1u, &tout, 1u, &jinfo) == -ENOTSUP);
    tin.buf_handle = bi.handle;
    tin.offset = 32u;
    CHECK(xring_npu_nnrt_run(pm_exec, &tin, 1u, &tout, 1u, &jinfo) == -ENOTSUP);
    tin.offset = 0u;
    tout.offset = 32u;
    CHECK(xring_npu_nnrt_run(pm_exec, &tin, 1u, &tout, 1u, &jinfo) == -ENOTSUP);
    tout.offset = 0u;
    tin.buf_handle = bocm.handle;
    CHECK(xring_npu_nnrt_run(pm_exec, &tin, 1u, &tout, 1u, &jinfo) == -ENOTSUP);
    tin.buf_handle = bi.handle;
    CHECK(mock.create_stream_count == 0u && mock.submit_task_count == 0u);

    /* 4. Negative: Synthetic raw fd (no DMA-BUF backing) MUST fail closed (never forge pass) */
    tin.buf_handle = bi_fake_raw.handle;
    tout.buf_handle = bo_fake_raw.handle;
    CHECK(xring_npu_nnrt_run(pm_exec, &tin, 1u, &tout, 1u, &jinfo) < 0);
    CHECK(mock.submit_task_count == 0u && mock.launch_task_count == 0u);
    tin.buf_handle = bi.handle;
    tout.buf_handle = bo.handle;

    /* 5. Positive: Generic xring_npu_nnrt_run() executes real linked NTD/VTD/PatchIO and matches exec_hw_nbg */
    CHECK(xring_npu_nnrt_run(pm_exec, &tin, 1u, &tout, 1u, &jinfo) == 0);
    CHECK(jinfo.state == XRING_NPU_JOB_COMPLETED && jinfo.fw_status == 0 &&
          jinfo.stream_id >= 1u && jinfo.task_id >= 1u && jinfo.hw_time_us > 0u);
    CHECK(mock.create_stream_count == 1u && mock.submit_task_count == 1u &&
          mock.launch_task_count == 1u && mock.cancel_task_count == 1u &&
          mock.exit_stream_count == 1u);
    /* Verify NTD address is NEVER an input/output tensor MCU IOVA or fixed base address */
    CHECK(mock.last_ntd_mcu_va != 0u &&
          mock.last_ntd_mcu_va != bi.mcu_da &&
          mock.last_ntd_mcu_va != bo.mcu_da &&
          mock.last_ntd_mcu_va != XRING_NPU_MCU_IOVA_START &&
          mock.last_ntd_len >= sizeof(struct xring_npu_ntd_wire_hdr));
    memcpy(nnrt_out_first, dbo.cpu_ptr, sizeof(nnrt_out_first));

    /* Byte-exact parity with dedicated xring_npu_session_exec_hw_nbg() path */
    memset(ref_out, 0, sizeof(ref_out));
    hw_in = (struct xring_npu_hw_io_slice){ ref_in, sizeof(ref_in) };
    hw_out = (struct xring_npu_hw_out_slice){ ref_out, sizeof(ref_out) };
    memset(&hreq, 0, sizeof(hreq));
    hreq.nbg_buf = exec_nbg; hreq.nbg_len = exec_len;
    hreq.perf_level = XRING_NPU_PERF_BALANCED; hreq.priority = 1u;
    hreq.num_inputs = 1u; hreq.num_outputs = 1u;
    hreq.inputs = &hw_in; hreq.outputs = &hw_out;
    CHECK(xring_npu_session_exec_hw_nbg(sess, &hreq, &hres) == 0);
    CHECK(memcmp(nnrt_out_first, ref_out, sizeof(ref_out)) == 0);

    /* Mutating 1 input byte deterministically changes xring_npu_nnrt_run() output */
    CHECK(xring_npu_dmabuf_sync(sess, dbi.fd,
                                XRING_NPU_DMA_BUF_SYNC_START | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);
    ((uint8_t *)dbi.cpu_ptr)[0] ^= 0xFFu;
    CHECK(xring_npu_dmabuf_sync(sess, dbi.fd,
                                XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);
    CHECK(xring_npu_nnrt_run(pm_exec, &tin, 1u, &tout, 1u, &jinfo) == 0);
    CHECK(memcmp(dbo.cpu_ptr, nnrt_out_first, sizeof(nnrt_out_first)) != 0);

    /*
     * 5b (Codex baseline.1 Cond 3 & 4-iv): Partial backing shortfall MUST immediately return
     * -EFAULT (NEVER silently truncate output or wrap around input backing!).
     * Counterexample: 4096B actual DMA-BUF backing, 8192B declared mapping, 4032B offset,
     * 128B tensor (only 64B remaining in backing).
     */
    {
        struct xring_npu_dmabuf db_in_4k, db_out_4k, db_8k_backing;
        struct xring_npu_buf_info b_in_8k, b_out_8k, b_4k_window;
        uint8_t out_sentinel[64], full_out_sentinel[128];

        CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &db_in_4k) == 0);
        CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &db_out_4k) == 0);
        CHECK(xring_npu_dmabuf_alloc(sess, 8192u, &db_8k_backing) == 0);
        CHECK(db_in_4k.size == 4096u && db_out_4k.size == 4096u && db_8k_backing.size == 8192u);
        memset(db_in_4k.cpu_ptr, 0x3Cu, db_in_4k.size);
        memset(db_out_4k.cpu_ptr, 0xA5u, db_out_4k.size);
        memset(out_sentinel, 0xA5u, sizeof(out_sentinel));
        memset(full_out_sentinel, 0x5Au, sizeof(full_out_sentinel));

        CHECK(xring_npu_buf_map_dmabuf(sess, db_in_4k.fd, 8192u, XRING_NPU_MAP_FLAG_ALL,
                                       XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, false, &b_in_8k) == 0);
        CHECK(xring_npu_buf_map_dmabuf(sess, db_out_4k.fd, 8192u, XRING_NPU_MAP_FLAG_ALL,
                                       XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, false, &b_out_8k) == 0);
        CHECK(xring_npu_buf_map_dmabuf(sess, db_8k_backing.fd, 4096u, XRING_NPU_MAP_FLAG_ALL,
                                       XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, false, &b_4k_window) == 0);
        test_dmabuf_write_sync_pair(sess, db_in_4k.fd);

        /* (i) Output tensor partial backing shortfall via high-level xring_npu_nnrt_run() */
        tin.buf_handle = bi.handle; tin.offset = 0u; tin.data_length = 128u;
        tout.buf_handle = b_out_8k.handle; tout.offset = 4032u; tout.data_length = 128u;
        CHECK(xring_npu_nnrt_run(pm_exec, &tin, 1u, &tout, 1u, &jinfo) == -EIO);
        CHECK(jinfo.state == XRING_NPU_JOB_FAILED && jinfo.fw_status == -EFAULT);
        /* Verify remaining 64B output backing was NOT partially overwritten / truncated */
        CHECK(memcmp((const uint8_t *)db_out_4k.cpu_ptr + 4032u, out_sentinel, sizeof(out_sentinel)) == 0);

        /* (ii) Input tensor partial backing shortfall via high-level xring_npu_nnrt_run() */
        memset(dbo.cpu_ptr, 0x5Au, 128u);
        tin.buf_handle = b_in_8k.handle; tin.offset = 4032u; tin.data_length = 128u;
        tout.buf_handle = bo.handle; tout.offset = 0u; tout.data_length = 128u;
        CHECK(xring_npu_nnrt_run(pm_exec, &tin, 1u, &tout, 1u, &jinfo) == -EIO);
        CHECK(jinfo.state == XRING_NPU_JOB_FAILED && jinfo.fw_status == -EFAULT);
        /* Verify output was NOT forged via modulo wraparound over 64B input tail */
        CHECK(memcmp(dbo.cpu_ptr, full_out_sentinel, sizeof(full_out_sentinel)) == 0);

        /* (ii-b) Exact boundary fit (4096B backing, 3968B offset + 128B tensor == 4096B) MUST succeed */
        CHECK(xring_npu_dmabuf_sync(sess, db_in_4k.fd,
                                    XRING_NPU_DMA_BUF_SYNC_START | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);
        memcpy((uint8_t *)db_in_4k.cpu_ptr + 3968u, ref_in, 128u);
        CHECK(xring_npu_dmabuf_sync(sess, db_in_4k.fd,
                                    XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);
        memset((uint8_t *)db_out_4k.cpu_ptr + 3968u, 0, 128u);
        tin.buf_handle = b_in_8k.handle; tin.offset = 3968u; tin.data_length = 128u;
        tout.buf_handle = b_out_8k.handle; tout.offset = 3968u; tout.data_length = 128u;
        CHECK(xring_npu_nnrt_run(pm_exec, &tin, 1u, &tout, 1u, &jinfo) == 0);
        CHECK(jinfo.state == XRING_NPU_JOB_COMPLETED && jinfo.fw_status == 0);
        CHECK(memcmp((const uint8_t *)db_out_4k.cpu_ptr + 3968u, ref_out, 128u) == 0);

        /* (iii) Direct RPMSG LAUNCH_TASK verifying exact -EFAULT on both backing & map-window shortfall */
        {
            struct xring_npu_vip_hw_cfg hw_cfg;
            struct xring_npu_vip_mem_sizes sz;
            struct xring_npu_vip_buf_addrs addrs;
            struct xring_npu_vip_link_opts lopts;
            struct xring_npu_vip_link_result lres;
            struct xring_npu_dmabuf rdb[XRING_NPU_VIP_ROLE_COUNT], pio_db, ntd_db;
            struct xring_npu_buf_info rmap[XRING_NPU_VIP_ROLE_COUNT], pio_map, ntd_map;
            uint32_t rreq[XRING_NPU_VIP_ROLE_COUNT];
            uint32_t cp_vas[XRING_NPU_VIP_ROLE_COUNT], cp_szs[XRING_NPU_VIP_ROLE_COUNT];
            int32_t cp_msid[XRING_NPU_VIP_ROLE_COUNT], cp_mssid[XRING_NPU_VIP_ROLE_COUNT];
            int32_t cp_nsid[XRING_NPU_VIP_ROLE_COUNT], cp_nssid[XRING_NPU_VIP_ROLE_COUNT];
            uint32_t cp_num = 0u, r, g;
            struct xring_npu_iopatch_spec ips[4];
            uint32_t ip_offs[4][8], ip_srcs[4][8], ip_xfms[4][8];
            struct xring_npu_subtask_spec st_spec;
            struct xring_npu_ntd_cmd_para_spec cp_spec;
            struct xring_npu_vtd_spec vtd_spec;
            struct xring_npu_ntd_spec ntd_spec;
            uint32_t nraw = 0u, naln = 0u, praw = 0u, paln = 0u;
            struct xring_npu_rpmsg_create_stream_req cs_req;
            struct xring_npu_rpmsg_create_stream_rsp cs_rsp;
            struct xring_npu_rpmsg_submit_task_req st_req;
            struct xring_npu_rpmsg_submit_task_rsp st_rsp;
            struct xring_npu_rpmsg_launch_task_req lt_req;
            struct xring_npu_rpmsg_rsp_hdr lt_rsp;
            struct xring_npu_rpmsg_cancel_task_req ct_req;
            struct xring_npu_rpmsg_rsp_hdr ct_rsp;
            struct xring_npu_rpmsg_exit_stream_req es_req;
            struct xring_npu_rpmsg_rsp_hdr es_rsp;
            int ctrl_fd = mock.ctrl_ep.fd;
            int sfd;

            xring_npu_vip_hw_cfg_o1_default(&hw_cfg);
            memset(&lopts, 0, sizeof(lopts));
            lopts.hw_cfg = &hw_cfg;
            CHECK(xring_npu_vip_calc_sizes(exec_nbg, exec_len, &hw_cfg, 0u, NULL, &sz) == 0);
            rreq[XRING_NPU_VIP_ROLE_CMD_MEM] = sz.cmd_mem_size;
            rreq[XRING_NPU_VIP_ROLE_INIT_STATES] = sz.init_states_size;
            rreq[XRING_NPU_VIP_ROLE_COEFF_HDR] = sz.coeff_hdr_size;
            rreq[XRING_NPU_VIP_ROLE_COEFF_MEM] = sz.coeff_mem_size;
            rreq[XRING_NPU_VIP_ROLE_MEM_POOL] = sz.pool_size;
            rreq[XRING_NPU_VIP_ROLE_PPU] = sz.ppu_size;
            memset(rdb, 0, sizeof(rdb));
            memset(rmap, 0, sizeof(rmap));
            memset(&addrs, 0, sizeof(addrs));
            for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++) {
                rdb[r].fd = -1;
                if (rreq[r] == 0u) continue;
                CHECK(xring_npu_dmabuf_alloc(sess, rreq[r], &rdb[r]) == 0);
                CHECK(xring_npu_buf_map_dmabuf(sess, rdb[r].fd, rdb[r].size, XRING_NPU_MAP_FLAG_ALL,
                                               XRING_NPU_IOMMU_PROT_DEFAULT, true, &rmap[r]) == 0);
                addrs.vip_da[r] = rmap[r].vip_da;
                addrs.mcu_va[r] = rmap[r].mcu_da;
                cp_vas[cp_num] = rmap[r].mcu_da;
                cp_szs[cp_num] = rdb[r].size;
                cp_msid[cp_num] = rmap[r].mcu_sid; cp_mssid[cp_num] = rmap[r].mcu_ssid;
                cp_nsid[cp_num] = rmap[r].vip_sid; cp_nssid[cp_num] = rmap[r].vip_ssid;
                cp_num++;
            }
            CHECK(xring_npu_vip_link_nbg(exec_nbg, exec_len, &addrs, &lopts, &lres) == 0);
            for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++) {
                if (rreq[r] == 0u) continue;
                memset(rdb[r].cpu_ptr, 0, rdb[r].size);
                if (r != XRING_NPU_VIP_ROLE_MEM_POOL)
                    memcpy(rdb[r].cpu_ptr, lres.bufs[r], lres.buf_sizes[r]);
                CHECK(xring_npu_dmabuf_sync(sess, rdb[r].fd,
                                            XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);
            }
            CHECK(lres.io_group_count > 0u && lres.io_group_count <= 4u);
            memset(ips, 0, sizeof(ips));
            for (g = 0u; g < lres.io_group_count; g++) {
                const struct xring_npu_vip_io_group *grp = &lres.io_groups[g];
                uint32_t hi;
                CHECK(grp->hit_count > 0u && grp->hit_count <= 8u);
                for (hi = 0u; hi < grp->hit_count; hi++) {
                    ip_offs[g][hi] = grp->hits[hi].mcu_va;
                    ip_srcs[g][hi] = grp->hits[hi].src_offset;
                    ip_xfms[g][hi] = grp->hits[hi].transformed;
                }
                ips[g].type = grp->type;
                ips[g].index = grp->tensor_index;
                ips[g].size_align64 = grp->size_align64;
                ips[g].count = grp->hit_count;
                ips[g].offsets = ip_offs[g];
                ips[g].src_offsets = ip_srcs[g];
                ips[g].transformed = ip_xfms[g];
            }
            memset(&st_spec, 0, sizeof(st_spec));
            for (g = 0u; g < 3u; g++) {
                st_spec.cmd_desc[g].id_or_addr = lres.subtask.cmd_desc[g].id_or_addr;
                st_spec.cmd_desc[g].physical_vip_da = lres.subtask.cmd_desc[g].physical_vip_da;
                st_spec.cmd_desc[g].size = lres.subtask.cmd_desc[g].size;
                st_spec.cmd_desc[g].patch_cnt = lres.subtask.cmd_desc[g].patch_cnt;
            }
            st_spec.cmd_desc[2].patch_cnt = lres.patch16_count;
            if (lres.patch16_count > 0u) {
                st_spec.cmd_desc[2].patch_bytes = (const uint8_t *)lres.patch16;
                st_spec.cmd_desc[2].patch_bytes_len = lres.patch16_count * 16u;
            }
            st_spec.flags = lres.subtask.flags;
            st_spec.io_patch_count = lres.io_group_count;
            st_spec.io_patches = ips;
            memset(&cp_spec, 0, sizeof(cp_spec));
            cp_spec.num = cp_num; cp_spec.mcu_vas = cp_vas; cp_spec.sizes = cp_szs;
            cp_spec.mcu_sids = cp_msid; cp_spec.mcu_ssids = cp_mssid;
            cp_spec.npu_sids = cp_nsid; cp_spec.npu_ssids = cp_nssid;
            memset(&vtd_spec, 0, sizeof(vtd_spec));
            memcpy(vtd_spec.core_id, lres.vtd.core_id, sizeof(vtd_spec.core_id));
            vtd_spec.core_count = lres.vtd.core_count;
            vtd_spec.vip_sram_size = lres.vtd.vip_sram_size;
            vtd_spec.timeout = lres.vtd.timeout;
            vtd_spec.subtask_count = 1u;
            vtd_spec.subtasks = &st_spec;
            memset(&ntd_spec, 0, sizeof(ntd_spec));
            ntd_spec.network_num = 1u; ntd_spec.cmd_paras = &cp_spec; ntd_spec.vtds = &vtd_spec;
            CHECK(xring_npu_ntd_serialize(&ntd_spec, 0u, NULL, 0u, &nraw, &naln) == 0);
            CHECK(xring_npu_dmabuf_alloc(sess, naln, &ntd_db) == 0);
            CHECK(xring_npu_buf_map_dmabuf(sess, ntd_db.fd, ntd_db.size, XRING_NPU_MAP_FLAG_ALL,
                                           XRING_NPU_IOMMU_PROT_DEFAULT, true, &ntd_map) == 0);
            CHECK(xring_npu_ntd_serialize(&ntd_spec, ntd_map.mcu_da, (uint8_t *)ntd_db.cpu_ptr,
                                          ntd_db.size, &nraw, &naln) == 0);
            CHECK(xring_npu_dmabuf_sync(sess, ntd_db.fd,
                                        XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);
            CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &pio_db) == 0);
            CHECK(xring_npu_buf_map_dmabuf(sess, pio_db.fd, pio_db.size, XRING_NPU_MAP_FLAG_ALL,
                                           XRING_NPU_IOMMU_PROT_DEFAULT, true, &pio_map) == 0);
            CHECK(xring_npu_dmabuf_sync(sess, db_in_4k.fd,
                                        XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);
            CHECK(xring_npu_dmabuf_sync(sess, db_8k_backing.fd,
                                        XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);

            sfd = mops.open_fn(&mock, "/dev/hpc-rpmsg", O_RDWR);
            CHECK(ctrl_fd >= 0 && sfd >= 0);
            memset(&cs_req, 0, sizeof(cs_req));
            xring_npu_rpmsg_hdr_init(&cs_req.header, 1u, 1u, XRING_NPU_RPMSG_CMD_CREATE_STREAM, 2001u);
            CHECK(mops.write_fn(&mock, sfd, &cs_req, sizeof(cs_req)) == (int64_t)sizeof(cs_req));
            CHECK(mops.read_fn(&mock, sfd, &cs_rsp, sizeof(cs_rsp)) == (int64_t)sizeof(cs_rsp));
            CHECK(cs_rsp.rsp.status == 0);

            memset(&st_req, 0, sizeof(st_req));
            xring_npu_rpmsg_hdr_init(&st_req.header, 1u, 1u, XRING_NPU_RPMSG_CMD_SUBMIT_TASK, 2002u);
            st_req.ntd_mcu_va = ntd_map.mcu_da; st_req.ntd_len = naln;
            CHECK(mops.write_fn(&mock, ctrl_fd, &st_req, sizeof(st_req)) == (int64_t)sizeof(st_req));
            CHECK(mops.read_fn(&mock, ctrl_fd, &st_rsp, sizeof(st_rsp)) == (int64_t)sizeof(st_rsp));
            CHECK(st_rsp.rsp.status == 0);

            /* 3 direct RPMSG counterexamples: out backing shortfall, in backing shortfall, map-window shortfall */
            {
                const uint32_t test_in_das[3]  = { bi.vip_da, b_in_8k.vip_da + 4032u, b_4k_window.vip_da + 4032u };
                const uint32_t test_out_das[3] = { b_out_8k.vip_da + 4032u, bo.vip_da, bo.vip_da };
                uint32_t tc;
                for (tc = 0u; tc < 3u; tc++) {
                    struct xring_npu_patchio_net pnet;
                    uint32_t ida = test_in_das[tc], oda = test_out_das[tc];
                    memset(&pnet, 0, sizeof(pnet));
                    pnet.in_cnt = 1u; pnet.in_vip_da = &ida;
                    pnet.out_cnt = 1u; pnet.out_vip_da = &oda;
                    CHECK(xring_npu_patchio_serialize(&pnet, 1u, (uint8_t *)pio_db.cpu_ptr,
                                                      pio_db.size, &praw, &paln) == 0);
                    CHECK(xring_npu_dmabuf_sync(sess, pio_db.fd,
                                                XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);
                    memset(&lt_req, 0, sizeof(lt_req));
                    xring_npu_rpmsg_hdr_init(&lt_req.header, 1u, 1u, XRING_NPU_RPMSG_CMD_LAUNCH_TASK, 2010u + tc);
                    lt_req.stream_id = cs_rsp.stream_id;
                    lt_req.task_id = st_rsp.task_id;
                    lt_req.frame_num = 1u;
                    lt_req.trigger_vtd_num = 1u;
                    lt_req.patch_io_flag = 1u;
                    lt_req.vtd_patchio_va = pio_map.mcu_da;
                    lt_req.vtd_patchio_len = paln;
                    CHECK(mops.write_fn(&mock, sfd, &lt_req, sizeof(lt_req)) == (int64_t)sizeof(lt_req));
                    CHECK(mops.read_fn(&mock, sfd, &lt_rsp, sizeof(lt_rsp)) == (int64_t)sizeof(lt_rsp));
                    CHECK(lt_rsp.status == -EFAULT);
                }
            }

            memset(&ct_req, 0, sizeof(ct_req));
            xring_npu_rpmsg_hdr_init(&ct_req.header, 1u, 1u, XRING_NPU_RPMSG_CMD_CANCEL_TASK, 2020u);
            ct_req.task_id = st_rsp.task_id;
            CHECK(mops.write_fn(&mock, ctrl_fd, &ct_req, sizeof(ct_req)) == (int64_t)sizeof(ct_req));
            CHECK(mops.read_fn(&mock, ctrl_fd, &ct_rsp, sizeof(ct_rsp)) == (int64_t)sizeof(ct_rsp));
            memset(&es_req, 0, sizeof(es_req));
            xring_npu_rpmsg_hdr_init(&es_req.header, 1u, 1u, XRING_NPU_RPMSG_CMD_EXIT_STREAM, 2021u);
            es_req.stream_id = cs_rsp.stream_id;
            CHECK(mops.write_fn(&mock, sfd, &es_req, sizeof(es_req)) == (int64_t)sizeof(es_req));
            CHECK(mops.read_fn(&mock, sfd, &es_rsp, sizeof(es_rsp)) == (int64_t)sizeof(es_rsp));
            CHECK(mops.close_fn(&mock, sfd) == 0);

            CHECK(xring_npu_buf_unmap(sess, pio_map.handle) == 0);
            CHECK(xring_npu_dmabuf_free(sess, &pio_db) == 0);
            CHECK(xring_npu_buf_unmap(sess, ntd_map.handle) == 0);
            CHECK(xring_npu_dmabuf_free(sess, &ntd_db) == 0);
            for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++) {
                if (rmap[r].handle != 0u) CHECK(xring_npu_buf_unmap(sess, rmap[r].handle) == 0);
                if (rdb[r].fd >= 0) CHECK(xring_npu_dmabuf_free(sess, &rdb[r]) == 0);
            }
            xring_npu_vip_link_result_free(&lres);
        }

        /*
         * (iv) Codex baseline.2 B2: Direct Legacy XNCB v1 RPMSG LAUNCH_TASK regression proving
         * missing input tensor length OR missing output tensor length (io_patch_count=0,
         * omitted tensor, or size_align64=0) ALWAYS fails closed with -EBADMSG (NEVER falls
         * back to need=1u or remaining mapping length) with zero output buffer mutation;
         * explicit 128B Legacy XNCB lengths still enforce exact 4032+128 -EFAULT and 3968+128 PASS.
         */
        {
            struct xring_npu_dmabuf cmd_db, pio_db;
            struct xring_npu_buf_info cmd_map, pio_map;
            struct xring_npu_rpmsg_create_stream_req cs_req;
            struct xring_npu_rpmsg_create_stream_rsp cs_rsp;
            struct xring_npu_rpmsg_submit_task_req st_req;
            struct xring_npu_rpmsg_submit_task_rsp st_rsp;
            struct xring_npu_rpmsg_launch_task_req lt_req;
            struct xring_npu_rpmsg_rsp_hdr lt_rsp;
            struct xring_npu_rpmsg_cancel_task_req ct_req;
            struct xring_npu_rpmsg_rsp_hdr ct_rsp;
            struct xring_npu_rpmsg_exit_stream_req es_req;
            struct xring_npu_rpmsg_rsp_hdr es_rsp;
            uint32_t praw = 0u, paln = 0u;
            int ctrl_fd = mock.ctrl_ep.fd;
            int sfd;
            uint32_t mode;

            CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &cmd_db) == 0);
            CHECK(xring_npu_buf_map_dmabuf(sess, cmd_db.fd, cmd_db.size, XRING_NPU_MAP_FLAG_ALL,
                                           XRING_NPU_IOMMU_PROT_DEFAULT, true, &cmd_map) == 0);
            memset(cmd_db.cpu_ptr, 0x7Au, 64u);
            CHECK(xring_npu_dmabuf_sync(sess, cmd_db.fd,
                                        XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);
            CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &pio_db) == 0);
            CHECK(xring_npu_buf_map_dmabuf(sess, pio_db.fd, pio_db.size, XRING_NPU_MAP_FLAG_ALL,
                                           XRING_NPU_IOMMU_PROT_DEFAULT, true, &pio_map) == 0);
            CHECK(xring_npu_dmabuf_sync(sess, db_in_4k.fd,
                                        XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);

            sfd = mops.open_fn(&mock, "/dev/hpc-rpmsg", O_RDWR);
            CHECK(ctrl_fd >= 0 && sfd >= 0);
            memset(&cs_req, 0, sizeof(cs_req));
            xring_npu_rpmsg_hdr_init(&cs_req.header, 1u, 1u, XRING_NPU_RPMSG_CMD_CREATE_STREAM, 3001u);
            CHECK(mops.write_fn(&mock, sfd, &cs_req, sizeof(cs_req)) == (int64_t)sizeof(cs_req));
            CHECK(mops.read_fn(&mock, sfd, &cs_rsp, sizeof(cs_rsp)) == (int64_t)sizeof(cs_rsp));
            CHECK(cs_rsp.rsp.status == 0);

            /*
             * Modes 0..4 MUST fail closed with -EBADMSG and zero output mutation:
             *   0: Legacy XNCB with io_patch_count=0 (both input & output lengths missing)
             *   1: Missing INPUT tensor length (only OUTPUT io_patch provided)
             *   2: INPUT io_patch with size_align64=0 (explicit zero length)
             *   3: Missing OUTPUT tensor length (only INPUT io_patch provided)
             *   4: OUTPUT io_patch with size_align64=0 (explicit zero length)
             * Mode 5: Valid Legacy XNCB with explicit 128B input + 128B output lengths:
             *   - 4032B offset + 128B input/output -> -EFAULT (zero mutation)
             *   - 3968B offset + 128B input/output -> 0 PASS
             */
            for (mode = 0u; mode < 6u; mode++) {
                struct xring_npu_dmabuf ntd_db;
                struct xring_npu_buf_info ntd_map;
                struct xring_npu_ntd_cmd_para_spec cp_spec;
                struct xring_npu_vtd_spec vtd_spec;
                struct xring_npu_subtask_spec st_spec;
                struct xring_npu_iopatch_spec ips[2];
                struct xring_npu_ntd_spec ntd_spec;
                uint32_t cp_va = cmd_map.mcu_da, cp_sz = cmd_db.size;
                int32_t cp_z = 0;
                uint32_t ip_off0 = cmd_map.mcu_da, ip_src0 = 0u, ip_xfm0 = 0u;
                uint32_t ip_off1 = cmd_map.mcu_da + 4u, ip_src1 = 0u, ip_xfm1 = 0u;
                uint32_t nraw = 0u, naln = 0u;
                struct xring_npu_patchio_net pnet;
                uint32_t ida, oda;

                memset(ips, 0, sizeof(ips));
                ips[0].type = XRING_NPU_IOPATCH_TYPE_INPUT;
                ips[0].index = 0u;
                ips[0].size_align64 = 128u;
                ips[0].count = 1u;
                ips[0].offsets = &ip_off0;
                ips[0].src_offsets = &ip_src0;
                ips[0].transformed = &ip_xfm0;

                ips[1].type = XRING_NPU_IOPATCH_TYPE_OUTPUT;
                ips[1].index = 0u;
                ips[1].size_align64 = 128u;
                ips[1].count = 1u;
                ips[1].offsets = &ip_off1;
                ips[1].src_offsets = &ip_src1;
                ips[1].transformed = &ip_xfm1;

                memset(&st_spec, 0, sizeof(st_spec));
                st_spec.cmd_desc[0].id_or_addr = 0u;
                st_spec.cmd_desc[0].physical_vip_da = cmd_map.vip_da;
                st_spec.cmd_desc[0].size = 64u;
                if (mode == 0u) {
                    st_spec.io_patch_count = 0u;
                    st_spec.io_patches = NULL;
                } else if (mode == 1u) {
                    st_spec.io_patch_count = 1u;
                    st_spec.io_patches = &ips[1]; /* output only -> input length missing */
                } else if (mode == 2u) {
                    ips[0].size_align64 = 0u;
                    st_spec.io_patch_count = 2u;
                    st_spec.io_patches = ips;
                } else if (mode == 3u) {
                    st_spec.io_patch_count = 1u;
                    st_spec.io_patches = &ips[0]; /* input only -> output length missing */
                } else if (mode == 4u) {
                    ips[1].size_align64 = 0u;
                    st_spec.io_patch_count = 2u;
                    st_spec.io_patches = ips;
                } else {
                    st_spec.io_patch_count = 2u;
                    st_spec.io_patches = ips;
                }

                memset(&cp_spec, 0, sizeof(cp_spec));
                cp_spec.num = 1u; cp_spec.mcu_vas = &cp_va; cp_spec.sizes = &cp_sz;
                cp_spec.mcu_sids = &cp_z; cp_spec.mcu_ssids = &cp_z;
                cp_spec.npu_sids = &cp_z; cp_spec.npu_ssids = &cp_z;

                memset(&vtd_spec, 0, sizeof(vtd_spec));
                vtd_spec.core_count = 1u;
                vtd_spec.vip_sram_size = 4096u;
                vtd_spec.timeout = 5000u;
                vtd_spec.cmd_desc[0].id_or_addr = 0u;
                vtd_spec.cmd_desc[0].physical_vip_da = cmd_map.vip_da;
                vtd_spec.cmd_desc[0].size = 64u;
                vtd_spec.subtask_count = 1u;
                vtd_spec.subtasks = &st_spec;

                memset(&ntd_spec, 0, sizeof(ntd_spec));
                ntd_spec.network_num = 1u;
                ntd_spec.cmd_paras = &cp_spec;
                ntd_spec.vtds = &vtd_spec;

                CHECK(xring_npu_ntd_serialize(&ntd_spec, 0u, NULL, 0u, &nraw, &naln) == 0);
                CHECK(xring_npu_dmabuf_alloc(sess, naln, &ntd_db) == 0);
                CHECK(xring_npu_buf_map_dmabuf(sess, ntd_db.fd, ntd_db.size, XRING_NPU_MAP_FLAG_ALL,
                                               XRING_NPU_IOMMU_PROT_DEFAULT, true, &ntd_map) == 0);
                CHECK(xring_npu_ntd_serialize(&ntd_spec, ntd_map.mcu_da, (uint8_t *)ntd_db.cpu_ptr,
                                              ntd_db.size, &nraw, &naln) == 0);
                CHECK(xring_npu_dmabuf_sync(sess, ntd_db.fd,
                                            XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);

                memset(&st_req, 0, sizeof(st_req));
                xring_npu_rpmsg_hdr_init(&st_req.header, 1u, 1u, XRING_NPU_RPMSG_CMD_SUBMIT_TASK, 3010u + mode);
                st_req.ntd_mcu_va = ntd_map.mcu_da;
                st_req.ntd_len = naln;
                CHECK(mops.write_fn(&mock, ctrl_fd, &st_req, sizeof(st_req)) == (int64_t)sizeof(st_req));
                CHECK(mops.read_fn(&mock, ctrl_fd, &st_rsp, sizeof(st_rsp)) == (int64_t)sizeof(st_rsp));
                CHECK(st_rsp.rsp.status == 0);

                if (mode < 5u) {
                    /* Even with ample 4096B buffers, missing explicit tensor length MUST return -EBADMSG */
                    memset(dbo.cpu_ptr, 0x5Au, 128u);
                    ida = bi.vip_da;
                    oda = bo.vip_da;
                    memset(&pnet, 0, sizeof(pnet));
                    pnet.in_cnt = 1u; pnet.in_vip_da = &ida;
                    pnet.out_cnt = 1u; pnet.out_vip_da = &oda;
                    CHECK(xring_npu_patchio_serialize(&pnet, 1u, (uint8_t *)pio_db.cpu_ptr,
                                                      pio_db.size, &praw, &paln) == 0);
                    CHECK(xring_npu_dmabuf_sync(sess, pio_db.fd,
                                                XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);
                    memset(&lt_req, 0, sizeof(lt_req));
                    xring_npu_rpmsg_hdr_init(&lt_req.header, 1u, 1u, XRING_NPU_RPMSG_CMD_LAUNCH_TASK, 3020u + mode);
                    lt_req.stream_id = cs_rsp.stream_id;
                    lt_req.task_id = st_rsp.task_id;
                    lt_req.frame_num = 1u;
                    lt_req.trigger_vtd_num = 1u;
                    lt_req.patch_io_flag = 1u;
                    lt_req.vtd_patchio_va = pio_map.mcu_da;
                    lt_req.vtd_patchio_len = paln;
                    CHECK(mops.write_fn(&mock, sfd, &lt_req, sizeof(lt_req)) == (int64_t)sizeof(lt_req));
                    CHECK(mops.read_fn(&mock, sfd, &lt_rsp, sizeof(lt_rsp)) == (int64_t)sizeof(lt_rsp));
                    CHECK(lt_rsp.status == -EBADMSG);
                    CHECK(memcmp(dbo.cpu_ptr, full_out_sentinel, sizeof(full_out_sentinel)) == 0);
                } else {
                    /* Explicit 128B Legacy XNCB: 4032+128 shortfall fails -EFAULT, exact 3968+128 passes */
                    const uint32_t leg_in[3]  = { bi.vip_da, b_in_8k.vip_da + 4032u, b_in_8k.vip_da + 3968u };
                    const uint32_t leg_out[3] = { b_out_8k.vip_da + 4032u, bo.vip_da, b_out_8k.vip_da + 3968u };
                    const int32_t  leg_exp[3] = { -EFAULT, -EFAULT, 0 };
                    uint32_t lc;
                    memset((uint8_t *)db_out_4k.cpu_ptr + 4032u, 0xA5u, 64u);
                    memset(dbo.cpu_ptr, 0x5Au, 128u);
                    for (lc = 0u; lc < 3u; lc++) {
                        ida = leg_in[lc];
                        oda = leg_out[lc];
                        memset(&pnet, 0, sizeof(pnet));
                        pnet.in_cnt = 1u; pnet.in_vip_da = &ida;
                        pnet.out_cnt = 1u; pnet.out_vip_da = &oda;
                        CHECK(xring_npu_patchio_serialize(&pnet, 1u, (uint8_t *)pio_db.cpu_ptr,
                                                          pio_db.size, &praw, &paln) == 0);
                        CHECK(xring_npu_dmabuf_sync(sess, pio_db.fd,
                                                    XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);
                        memset(&lt_req, 0, sizeof(lt_req));
                        xring_npu_rpmsg_hdr_init(&lt_req.header, 1u, 1u, XRING_NPU_RPMSG_CMD_LAUNCH_TASK, 3030u + lc);
                        lt_req.stream_id = cs_rsp.stream_id;
                        lt_req.task_id = st_rsp.task_id;
                        lt_req.frame_num = 1u;
                        lt_req.trigger_vtd_num = 1u;
                        lt_req.patch_io_flag = 1u;
                        lt_req.vtd_patchio_va = pio_map.mcu_da;
                        lt_req.vtd_patchio_len = paln;
                        CHECK(mops.write_fn(&mock, sfd, &lt_req, sizeof(lt_req)) == (int64_t)sizeof(lt_req));
                        CHECK(mops.read_fn(&mock, sfd, &lt_rsp, sizeof(lt_rsp)) == (int64_t)sizeof(lt_rsp));
                        CHECK(lt_rsp.status == leg_exp[lc]);
                    }
                    CHECK(memcmp(dbo.cpu_ptr, full_out_sentinel, sizeof(full_out_sentinel)) == 0);
                }

                memset(&ct_req, 0, sizeof(ct_req));
                xring_npu_rpmsg_hdr_init(&ct_req.header, 1u, 1u, XRING_NPU_RPMSG_CMD_CANCEL_TASK, 3040u + mode);
                ct_req.task_id = st_rsp.task_id;
                CHECK(mops.write_fn(&mock, ctrl_fd, &ct_req, sizeof(ct_req)) == (int64_t)sizeof(ct_req));
                CHECK(mops.read_fn(&mock, ctrl_fd, &ct_rsp, sizeof(ct_rsp)) == (int64_t)sizeof(ct_rsp));
                CHECK(xring_npu_buf_unmap(sess, ntd_map.handle) == 0);
                CHECK(xring_npu_dmabuf_free(sess, &ntd_db) == 0);
            }

            memset(&es_req, 0, sizeof(es_req));
            xring_npu_rpmsg_hdr_init(&es_req.header, 1u, 1u, XRING_NPU_RPMSG_CMD_EXIT_STREAM, 3050u);
            es_req.stream_id = cs_rsp.stream_id;
            CHECK(mops.write_fn(&mock, sfd, &es_req, sizeof(es_req)) == (int64_t)sizeof(es_req));
            CHECK(mops.read_fn(&mock, sfd, &es_rsp, sizeof(es_rsp)) == (int64_t)sizeof(es_rsp));
            CHECK(mops.close_fn(&mock, sfd) == 0);

            CHECK(xring_npu_buf_unmap(sess, pio_map.handle) == 0);
            CHECK(xring_npu_dmabuf_free(sess, &pio_db) == 0);
            CHECK(xring_npu_buf_unmap(sess, cmd_map.handle) == 0);
            CHECK(xring_npu_dmabuf_free(sess, &cmd_db) == 0);
        }

        /* Restore normal bindings and clean up temporary buffers */
        tin.buf_handle = bi.handle; tin.offset = 0u; tin.data_length = 128u;
        tout.buf_handle = bo.handle; tout.offset = 0u; tout.data_length = 128u;
        CHECK(xring_npu_buf_unmap(sess, b_in_8k.handle) == 0);
        CHECK(xring_npu_buf_unmap(sess, b_out_8k.handle) == 0);
        CHECK(xring_npu_buf_unmap(sess, b_4k_window.handle) == 0);
        CHECK(xring_npu_dmabuf_free(sess, &db_in_4k) == 0);
        CHECK(xring_npu_dmabuf_free(sess, &db_out_4k) == 0);
        CHECK(xring_npu_dmabuf_free(sess, &db_8k_backing) == 0);
    }

    /* 6. Direct mock protocol hardening: forged NTD / missing backing / non-NTD tensor MUST fail */
    {
        struct xring_npu_rpmsg_create_stream_req cs_req;
        struct xring_npu_rpmsg_create_stream_rsp cs_rsp;
        struct xring_npu_rpmsg_submit_task_req st_req;
        struct xring_npu_rpmsg_submit_task_rsp st_rsp;
        struct xring_npu_rpmsg_launch_task_req lt_req;
        struct xring_npu_rpmsg_rsp_hdr lt_rsp;
        struct xring_npu_rpmsg_exit_stream_req es_req;
        struct xring_npu_rpmsg_rsp_hdr es_rsp;
        int ctrl_fd = mock.ctrl_ep.fd;
        int sfd = mops.open_fn(&mock, "/dev/hpc-rpmsg", O_RDWR);
        CHECK(ctrl_fd >= 0 && sfd >= 0);

        memset(&cs_req, 0, sizeof(cs_req));
        xring_npu_rpmsg_hdr_init(&cs_req.header, 1u, 1u, XRING_NPU_RPMSG_CMD_CREATE_STREAM, 1001u);
        CHECK(mops.write_fn(&mock, sfd, &cs_req, sizeof(cs_req)) == (int64_t)sizeof(cs_req));
        CHECK(mops.read_fn(&mock, sfd, &cs_rsp, sizeof(cs_rsp)) == (int64_t)sizeof(cs_rsp));
        CHECK(cs_rsp.rsp.status == 0 && cs_rsp.stream_id >= 1u);

        /* (a) Fixed base address with no DMA-BUF backing -> -EFAULT */
        memset(&st_req, 0, sizeof(st_req));
        xring_npu_rpmsg_hdr_init(&st_req.header, 1u, 1u, XRING_NPU_RPMSG_CMD_SUBMIT_TASK, 1002u);
        st_req.ntd_mcu_va = 0xAFFF0000u;
        st_req.ntd_len = 4096u;
        CHECK(mops.write_fn(&mock, ctrl_fd, &st_req, sizeof(st_req)) == (int64_t)sizeof(st_req));
        CHECK(mops.read_fn(&mock, ctrl_fd, &st_rsp, sizeof(st_rsp)) == (int64_t)sizeof(st_rsp));
        CHECK(st_rsp.rsp.status == -EFAULT);

        /* (b) Synthetic raw-fd mapping without DMA-BUF backing -> -EFAULT (was forged 0!) */
        xring_npu_rpmsg_hdr_init(&st_req.header, 1u, 1u, XRING_NPU_RPMSG_CMD_SUBMIT_TASK, 1003u);
        st_req.ntd_mcu_va = bi_fake_raw.mcu_da;
        st_req.ntd_len = 4096u;
        CHECK(mops.write_fn(&mock, ctrl_fd, &st_req, sizeof(st_req)) == (int64_t)sizeof(st_req));
        CHECK(mops.read_fn(&mock, ctrl_fd, &st_rsp, sizeof(st_rsp)) == (int64_t)sizeof(st_rsp));
        CHECK(st_rsp.rsp.status == -EFAULT);

        /* (c) Ordinary input tensor DMA-BUF submitted as NTD -> rejected (-EINVAL/-EBADMSG) */
        xring_npu_rpmsg_hdr_init(&st_req.header, 1u, 1u, XRING_NPU_RPMSG_CMD_SUBMIT_TASK, 1004u);
        st_req.ntd_mcu_va = bi.mcu_da;
        st_req.ntd_len = 4096u;
        CHECK(mops.write_fn(&mock, ctrl_fd, &st_req, sizeof(st_req)) == (int64_t)sizeof(st_req));
        CHECK(mops.read_fn(&mock, ctrl_fd, &st_rsp, sizeof(st_rsp)) == (int64_t)sizeof(st_rsp));
        CHECK(st_rsp.rsp.status == -EINVAL || st_rsp.rsp.status == -EBADMSG);

        /* (d) LAUNCH_TASK with valid active task_id but missing PatchIO DMA-BUF backing -> -EFAULT */
        {
            struct xring_npu_dmabuf db_ntd;
            struct xring_npu_buf_info b_ntd;
            struct xring_npu_ntd_spec nspec;
            struct xring_npu_ntd_cmd_para_spec cps;
            struct xring_npu_vtd_spec vs;
            struct xring_npu_rpmsg_cancel_task_req ct_req;
            struct xring_npu_rpmsg_rsp_hdr ct_rsp;
            uint32_t cp_va = bi.mcu_da, cp_sz = 4096u;
            int32_t cp_z = 0;
            uint32_t nraw = 0u, naln = 0u;

            memset(&cps, 0, sizeof(cps));
            cps.num = 1u; cps.mcu_vas = &cp_va; cps.sizes = &cp_sz;
            cps.mcu_sids = &cp_z; cps.mcu_ssids = &cp_z;
            cps.npu_sids = &cp_z; cps.npu_ssids = &cp_z;
            memset(&vs, 0, sizeof(vs));
            vs.core_count = 1u; vs.vip_sram_size = 4096u; vs.timeout = 5000u;
            memset(&nspec, 0, sizeof(nspec));
            nspec.network_num = 1u; nspec.cmd_paras = &cps; nspec.vtds = &vs;
            CHECK(xring_npu_ntd_serialize(&nspec, 0u, NULL, 0u, &nraw, &naln) == 0);
            CHECK(xring_npu_dmabuf_alloc(sess, naln, &db_ntd) == 0);
            CHECK(xring_npu_buf_map_dmabuf(sess, db_ntd.fd, db_ntd.size, XRING_NPU_MAP_FLAG_ALL,
                                           XRING_NPU_IOMMU_PROT_DEFAULT, true, &b_ntd) == 0);
            CHECK(xring_npu_ntd_serialize(&nspec, b_ntd.mcu_da, (uint8_t *)db_ntd.cpu_ptr,
                                          db_ntd.size, &nraw, &naln) == 0);
            CHECK(xring_npu_dmabuf_sync(sess, db_ntd.fd,
                                        XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);

            xring_npu_rpmsg_hdr_init(&st_req.header, 1u, 1u, XRING_NPU_RPMSG_CMD_SUBMIT_TASK, 1005u);
            st_req.ntd_mcu_va = b_ntd.mcu_da;
            st_req.ntd_len = naln;
            CHECK(mops.write_fn(&mock, ctrl_fd, &st_req, sizeof(st_req)) == (int64_t)sizeof(st_req));
            CHECK(mops.read_fn(&mock, ctrl_fd, &st_rsp, sizeof(st_rsp)) == (int64_t)sizeof(st_rsp));
            CHECK(st_rsp.rsp.status == 0 && st_rsp.task_id >= 1u);

            memset(&lt_req, 0, sizeof(lt_req));
            xring_npu_rpmsg_hdr_init(&lt_req.header, 1u, 1u, XRING_NPU_RPMSG_CMD_LAUNCH_TASK, 1006u);
            lt_req.stream_id = cs_rsp.stream_id;
            lt_req.task_id = st_rsp.task_id;
            lt_req.frame_num = 1u;
            lt_req.trigger_vtd_num = 1u;
            lt_req.patch_io_flag = 1u;
            lt_req.vtd_patchio_va = bi_fake_raw.mcu_da;
            lt_req.vtd_patchio_len = 4096u;
            CHECK(mops.write_fn(&mock, sfd, &lt_req, sizeof(lt_req)) == (int64_t)sizeof(lt_req));
            CHECK(mops.read_fn(&mock, sfd, &lt_rsp, sizeof(lt_rsp)) == (int64_t)sizeof(lt_rsp));
            CHECK(lt_rsp.status == -EFAULT);

            memset(&ct_req, 0, sizeof(ct_req));
            xring_npu_rpmsg_hdr_init(&ct_req.header, 1u, 1u, XRING_NPU_RPMSG_CMD_CANCEL_TASK, 1007u);
            ct_req.task_id = st_rsp.task_id;
            CHECK(mops.write_fn(&mock, ctrl_fd, &ct_req, sizeof(ct_req)) == (int64_t)sizeof(ct_req));
            CHECK(mops.read_fn(&mock, ctrl_fd, &ct_rsp, sizeof(ct_rsp)) == (int64_t)sizeof(ct_rsp));
            CHECK(xring_npu_buf_unmap(sess, b_ntd.handle) == 0);
            CHECK(xring_npu_dmabuf_free(sess, &db_ntd) == 0);
        }

        memset(&es_req, 0, sizeof(es_req));
        xring_npu_rpmsg_hdr_init(&es_req.header, 1u, 1u, XRING_NPU_RPMSG_CMD_EXIT_STREAM, 1008u);
        es_req.stream_id = cs_rsp.stream_id;
        CHECK(mops.write_fn(&mock, sfd, &es_req, sizeof(es_req)) == (int64_t)sizeof(es_req));
        CHECK(mops.read_fn(&mock, sfd, &es_rsp, sizeof(es_rsp)) == (int64_t)sizeof(es_rsp));
        CHECK(mops.close_fn(&mock, sfd) == 0);
    }

    CHECK(xring_npu_buf_unmap(sess, bi.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess, bo.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess, bi_mcu_only.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess, bi_fake_raw.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess, bo_fake_raw.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess, bocm.handle) == 0);
    CHECK(xring_npu_dmabuf_free(sess, &dbi) == 0);
    CHECK(xring_npu_dmabuf_free(sess, &dbo) == 0);
    CHECK(xring_npu_nnrt_prepared_destroy(pm_stub) == 0);
    CHECK(xring_npu_nnrt_prepared_destroy(pm_exec) == 0);
    CHECK(xring_npu_nnrt_device_close(dev) == 0);
    CHECK(mock.open_fd_count == 0u && !mock.powered_on && mock.voted_min_hz == 0u);
    xring_npu_mock_dev_destroy(&mock);
    xring_npu_free(stub_nbg);
    free(exec_nbg);
}

/* ===================== baseline.2 NPU P1-14..23 Regressions ===================== */

struct p1_14_fd_sync_rec {
    int32_t  fd;
    uint32_t w_start_ok;
    uint32_t w_end_ok;
    uint32_t w_end_attempts;
    uint32_t r_start_ok;
    uint32_t r_end_ok;
    uint32_t r_end_attempts;
};

struct p1_14_wrap_ctx {
    struct xring_npu_mock_dev *mock;
    struct xring_npu_dev_ops   base;
    bool                       force_high_mcu_da;
    bool                       force_zero_vip_da;
    bool                       force_zero_mcu_da;
    int32_t                    custom_fail_fd;
    uint32_t                   custom_fail_flags;
    int                        custom_fail_err;
    int32_t                    custom_fail_fd2;
    uint32_t                   custom_fail_flags2;
    int                        custom_fail_err2;
    uint32_t                   fd_cnt;
    struct p1_14_fd_sync_rec   fds[128];
};

static struct p1_14_fd_sync_rec *p1_14_find_or_add_fd(struct p1_14_wrap_ctx *w, int32_t fd)
{
    uint32_t i;
    for (i = 0u; i < w->fd_cnt; i++) {
        if (w->fds[i].fd == fd)
            return &w->fds[i];
    }
    if (w->fd_cnt < 128u) {
        struct p1_14_fd_sync_rec *rec = &w->fds[w->fd_cnt++];
        memset(rec, 0, sizeof(*rec));
        rec->fd = fd;
        return rec;
    }
    return NULL;
}

static void p1_14_reset_stats(struct p1_14_wrap_ctx *w)
{
    w->fd_cnt = 0u;
    memset(w->fds, 0, sizeof(w->fds));
}

static void p1_14_check_all_write_paired(const struct p1_14_wrap_ctx *w, bool require_nonempty)
{
    uint32_t i;
    uint32_t total_ws = 0u;
    for (i = 0u; i < w->fd_cnt; i++) {
        CHECK(w->fds[i].w_start_ok == w->fds[i].w_end_ok);
        CHECK(w->fds[i].w_end_attempts == w->fds[i].w_start_ok);
        total_ws += w->fds[i].w_start_ok;
    }
    if (require_nonempty)
        CHECK(total_ws > 0u);
}

static const struct p1_14_fd_sync_rec *p1_14_get_fd(const struct p1_14_wrap_ctx *w, int32_t fd)
{
    uint32_t i;
    for (i = 0u; i < w->fd_cnt; i++) {
        if (w->fds[i].fd == fd)
            return &w->fds[i];
    }
    return NULL;
}

static int p1_14_open(void *raw, const char *path, int flags)
{
    struct p1_14_wrap_ctx *w = (struct p1_14_wrap_ctx *)raw;
    return w->base.open_fn(w->mock, path, flags);
}

static int p1_14_close(void *raw, int fd)
{
    struct p1_14_wrap_ctx *w = (struct p1_14_wrap_ctx *)raw;
    return w->base.close_fn(w->mock, fd);
}

static int p1_14_ioctl(void *raw, int fd, uint32_t req, void *arg)
{
    struct p1_14_wrap_ctx *w = (struct p1_14_wrap_ctx *)raw;
    int rc;

    if (req == XRING_NPU_IOC_DMA_BUF_SYNC && arg) {
        const struct xring_npu_dma_buf_sync *sy = (const struct xring_npu_dma_buf_sync *)arg;
        uint32_t fl = (uint32_t)sy->flags;
        bool is_end = ((fl & XRING_NPU_DMA_BUF_SYNC_END) != 0u);
        bool is_w = ((fl & XRING_NPU_DMA_BUF_SYNC_WRITE) != 0u);
        bool is_r = ((fl & XRING_NPU_DMA_BUF_SYNC_READ) != 0u);
        struct p1_14_fd_sync_rec *rec = p1_14_find_or_add_fd(w, (int32_t)fd);
        if (rec) {
            if (is_end && is_w) rec->w_end_attempts++;
            if (is_end && is_r) rec->r_end_attempts++;
        }
        if (w->custom_fail_err != 0 &&
            (w->custom_fail_fd <= 0 || w->custom_fail_fd == (int32_t)fd) &&
            fl == w->custom_fail_flags) {
            return w->custom_fail_err;
        }
        if (w->custom_fail_err2 != 0 &&
            (w->custom_fail_fd2 <= 0 || w->custom_fail_fd2 == (int32_t)fd) &&
            fl == w->custom_fail_flags2) {
            return w->custom_fail_err2;
        }
        rc = w->base.ioctl_fn(w->mock, fd, req, arg);
        if (rc == 0 && rec) {
            if (is_w) {
                if (is_end) rec->w_end_ok++;
                else rec->w_start_ok++;
            }
            if (is_r) {
                if (is_end) rec->r_end_ok++;
                else rec->r_start_ok++;
            }
        }
        return rc;
    }

    rc = w->base.ioctl_fn(w->mock, fd, req, arg);
    if (rc == 0 && req == XRING_NPU_IOC_HDEV_DMA_BUFF_MAP && arg) {
        struct xring_npu_hpc_rpmsg_mem_info *mi = (struct xring_npu_hpc_rpmsg_mem_info *)arg;
        if (w->force_high_mcu_da)
            mi->mcu.da = 0xFFFFF000u;
        if (w->force_zero_vip_da)
            mi->vip.da = 0u;
        if (w->force_zero_mcu_da)
            mi->mcu.da = 0u;
    }
    return rc;
}

static int64_t p1_14_read(void *raw, int fd, void *buf, size_t len)
{
    struct p1_14_wrap_ctx *w = (struct p1_14_wrap_ctx *)raw;
    return w->base.read_fn(w->mock, fd, buf, len);
}

static int64_t p1_14_write(void *raw, int fd, const void *buf, size_t len)
{
    struct p1_14_wrap_ctx *w = (struct p1_14_wrap_ctx *)raw;
    return w->base.write_fn(w->mock, fd, buf, len);
}

static uint64_t p1_14_now_ms(void *raw)
{
    struct p1_14_wrap_ctx *w = (struct p1_14_wrap_ctx *)raw;
    return w->base.now_ms_fn(w->mock);
}

static void p1_14_sleep_us(void *raw, uint32_t us)
{
    struct p1_14_wrap_ctx *w = (struct p1_14_wrap_ctx *)raw;
    w->base.sleep_us_fn(w->mock, us);
}

static void *p1_14_mmap(void *raw, int fd, size_t len)
{
    struct p1_14_wrap_ctx *w = (struct p1_14_wrap_ctx *)raw;
    return w->base.mmap_fn(w->mock, fd, len);
}

static int p1_14_munmap(void *raw, void *addr, size_t len)
{
    struct p1_14_wrap_ctx *w = (struct p1_14_wrap_ctx *)raw;
    return w->base.munmap_fn(w->mock, addr, len);
}

static int p1_14_backing_id(void *raw, int fd, uint64_t *out_dev, uint64_t *out_ino)
{
    struct p1_14_wrap_ctx *w = (struct p1_14_wrap_ctx *)raw;
    return w->base.backing_id_fn(w->mock, fd, out_dev, out_ino);
}

static void test_p1_14_dmabuf_write_sync_paired_cleanup(void)
{
    struct xring_npu_mock_dev mock;
    struct p1_14_wrap_ctx w;
    struct xring_npu_dev_ops wops;
    struct xring_npu_session_cfg scfg;
    struct xring_npu_session *sess = NULL;
    struct xring_npu_device_info dinfo;
    struct xring_npu_nbg_info ninfo;
    struct xring_npu_nbg_parse_opts popts;
    uint8_t *simple_nbg = NULL, *bundle = NULL, *exec_nbg = NULL;
    size_t simple_len = 0u, bundle_len = 0u, exec_len = 0u;
    uint8_t cmd_pay[32], in_b[64], out_b[64];
    struct xring_npu_hw_io_slice in_sl = { in_b, sizeof(in_b) };
    struct xring_npu_hw_out_slice out_sl = { out_b, sizeof(out_b) };
    struct xring_npu_hw_exec_req hreq;
    struct xring_npu_hw_nbg_exec_req nreq;
    struct xring_npu_hw_exec_result hres;
    uint32_t mh = 0u;
    struct xring_npu_dmabuf dbi, dbo;
    struct xring_npu_buf_info bi, bo;
    struct xring_npu_tensor_binding tin, tout;
    struct xring_npu_submit_req sreq;
    struct xring_npu_job_info jinfo;
    uint64_t s_before, e_before;

    memset(cmd_pay, 0x5Au, sizeof(cmd_pay));
    memset(in_b, 0x11u, sizeof(in_b));
    memset(out_b, 0x00u, sizeof(out_b));

    CHECK(xring_npu_mock_dev_init(&mock) == 0);
    memset(&w, 0, sizeof(w));
    w.mock = &mock;
    xring_npu_mock_dev_ops(&mock, &w.base);
    wops.user_ctx = &w;
    wops.open_fn = p1_14_open;
    wops.close_fn = p1_14_close;
    wops.ioctl_fn = p1_14_ioctl;
    wops.read_fn = p1_14_read;
    wops.write_fn = p1_14_write;
    wops.now_ms_fn = p1_14_now_ms;
    wops.sleep_us_fn = p1_14_sleep_us;
    wops.mmap_fn = p1_14_mmap;
    wops.munmap_fn = p1_14_munmap;
    wops.backing_id_fn = p1_14_backing_id;

    memset(&scfg, 0, sizeof(scfg));
    scfg.ops = &wops;
    CHECK(xring_npu_session_create(&scfg, &sess) == 0);

    make_simple_nbg(2u, 131072u, 1u, 1u, XRING_NPU_FMT_UINT8, 8u, 8u, false, &simple_nbg, &simple_len);
    memset(&popts, 0, sizeof(popts));
    popts.flags = XRING_NPU_NBG_F_FORBID_XCRC;
    CHECK(xring_npu_nbg_parse(simple_nbg, simple_len, &popts, &ninfo) == 0);
    CHECK(xring_npu_cmd_bundle_synth_simple(&ninfo, cmd_pay, sizeof(cmd_pay), &bundle, &bundle_len) == 0);

    make_exec_vpmn_nbg_io(2u, 262144u, 1u, 1u, XRING_NPU_FMT_UINT8, 8u, 8u, false, &exec_nbg, &exec_len);

    /* (a0) exec_hw_bundle success path: per-fd write_start == write_end and read_start == read_end */
    memset(&hreq, 0, sizeof(hreq));
    hreq.nbg_info = &ninfo;
    hreq.cmd_bundle = bundle;
    hreq.cmd_bundle_len = bundle_len;
    hreq.perf_level = XRING_NPU_PERF_BALANCED;
    hreq.num_inputs = 1u;
    hreq.num_outputs = 1u;
    hreq.inputs = &in_sl;
    hreq.outputs = &out_sl;

    w.force_high_mcu_da = false;
    p1_14_reset_stats(&w);
    CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == 0);
    p1_14_check_all_write_paired(&w, true);
    {
        uint32_t i;
        for (i = 0u; i < w.fd_cnt; i++)
            CHECK(w.fds[i].r_start_ok == w.fds[i].r_end_ok);
    }

    /* (a) exec_hw_bundle fails inside NTD serialize (-EOVERFLOW) AFTER WRITE START -> per-fd paired WRITE END */
    w.force_high_mcu_da = true;
    p1_14_reset_stats(&w);
    s_before = mock.dmabuf_sync_start_count;
    e_before = mock.dmabuf_sync_end_count;
    CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EOVERFLOW);
    CHECK(mock.dmabuf_sync_start_count > s_before);
    CHECK((mock.dmabuf_sync_start_count - s_before) == (mock.dmabuf_sync_end_count - e_before));
    p1_14_check_all_write_paired(&w, true);
    CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0 &&
          dinfo.active_buffers == 0u && dinfo.jobs_completed == 1u);

    /* (b) exec_hw_nbg fails inside NTD serialize (-EOVERFLOW) AFTER WRITE START -> per-fd paired WRITE END */
    memset(&nreq, 0, sizeof(nreq));
    nreq.nbg_buf = exec_nbg;
    nreq.nbg_len = exec_len;
    nreq.perf_level = XRING_NPU_PERF_BALANCED;
    nreq.num_inputs = 1u;
    nreq.num_outputs = 1u;
    nreq.inputs = &in_sl;
    nreq.outputs = &out_sl;

    p1_14_reset_stats(&w);
    s_before = mock.dmabuf_sync_start_count;
    e_before = mock.dmabuf_sync_end_count;
    CHECK(xring_npu_session_exec_hw_nbg(sess, &nreq, &hres) == -EOVERFLOW);
    CHECK(mock.dmabuf_sync_start_count > s_before);
    CHECK((mock.dmabuf_sync_start_count - s_before) == (mock.dmabuf_sync_end_count - e_before));
    p1_14_check_all_write_paired(&w, true);
    CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0 &&
          dinfo.active_buffers == 0u && dinfo.jobs_completed == 1u);

    /*
     * (c) B1 (P1-14): job_run_sync MUST NEVER emit an unpaired WRITE END on caller input fd!
     * Caller owns paired START|WRITE -> write -> END|WRITE on dbi.fd; runtime only pairs
     * internal PatchIO/NTD/role DMA-BUFs. Verify ZERO +1u tolerance on BOTH success & error!
     */
    w.force_high_mcu_da = false;
    CHECK(xring_npu_model_load(sess, exec_nbg, exec_len, NULL, &mh, NULL) == 0);
    CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &dbi) == 0);
    CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &dbo) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, dbi.fd, dbi.size, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ, true, &bi) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, dbo.fd, dbo.size, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_WRITE, true, &bo) == 0);
    /* Caller writes & syncs input buffer cleanly once (1 START, 1 END) */
    p1_14_reset_stats(&w);
    CHECK(xring_npu_dmabuf_sync(sess, dbi.fd,
                                XRING_NPU_DMA_BUF_SYNC_START | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);
    memset(dbi.cpu_ptr, 0x33u, 64u);
    CHECK(xring_npu_dmabuf_sync(sess, dbi.fd,
                                XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0);
    {
        const struct p1_14_fd_sync_rec *in_rec = p1_14_get_fd(&w, dbi.fd);
        CHECK(in_rec != NULL && in_rec->w_start_ok == 1u &&
              in_rec->w_end_ok == 1u && in_rec->w_end_attempts == 1u);
    }

    tin = (struct xring_npu_tensor_binding){ bi.handle, 0u, 64u };
    tout = (struct xring_npu_tensor_binding){ bo.handle, 0u, 64u };
    memset(&sreq, 0, sizeof(sreq));
    sreq.model_handle = mh;
    sreq.perf_level = XRING_NPU_PERF_BALANCED;
    sreq.num_inputs = 1u; sreq.num_outputs = 1u;
    sreq.inputs = &tin; sreq.outputs = &tout;

    /* (c1) job_run_sync success path: dbi.fd write counts stay 1:1, all internal fds exact 1:1, dbo.fd read 1:1 */
    CHECK(xring_npu_job_run_sync(sess, &sreq, &jinfo) == 0);
    CHECK(jinfo.state == XRING_NPU_JOB_COMPLETED);
    p1_14_check_all_write_paired(&w, true);
    {
        const struct p1_14_fd_sync_rec *in_rec = p1_14_get_fd(&w, dbi.fd);
        const struct p1_14_fd_sync_rec *out_rec = p1_14_get_fd(&w, dbo.fd);
        CHECK(in_rec != NULL && in_rec->w_start_ok == 1u &&
              in_rec->w_end_ok == 1u && in_rec->w_end_attempts == 1u);
        CHECK(out_rec != NULL && out_rec->r_start_ok == 1u && out_rec->r_end_ok == 1u);
    }

    /* (c2) job_run_sync NTD serialize -EOVERFLOW failure path: exact per-fd write_start == write_end (ZERO +1u!) */
    p1_14_reset_stats(&w);
    w.force_high_mcu_da = true;
    s_before = mock.dmabuf_sync_start_count;
    e_before = mock.dmabuf_sync_end_count;
    CHECK(xring_npu_job_run_sync(sess, &sreq, &jinfo) == -EOVERFLOW);
    CHECK(jinfo.state == XRING_NPU_JOB_FAILED);
    CHECK(mock.dmabuf_sync_start_count > s_before);
    CHECK((mock.dmabuf_sync_end_count - e_before) == (mock.dmabuf_sync_start_count - s_before));
    CHECK(p1_14_get_fd(&w, dbi.fd) == NULL); /* Runtime emitted ZERO sync ioctls on caller input fd */
    p1_14_check_all_write_paired(&w, true);
    w.force_high_mcu_da = false;

    CHECK(xring_npu_buf_unmap(sess, bi.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess, bo.handle) == 0);
    CHECK(xring_npu_dmabuf_free(sess, &dbi) == 0);
    CHECK(xring_npu_dmabuf_free(sess, &dbo) == 0);
    CHECK(xring_npu_model_unload(sess, mh) == 0);

    /* (d) WRITE START failure itself MUST NOT emit extra WRITE END for unstarted buffer */
    p1_14_reset_stats(&w);
    mock.inject_sync_fail_flags = XRING_NPU_DMA_BUF_SYNC_WRITE;
    mock.inject_sync_fail_fd = 0;
    mock.inject_sync_fail_countdown = 0u;
    s_before = mock.dmabuf_sync_start_count;
    e_before = mock.dmabuf_sync_end_count;
    CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EIO);
    CHECK(mock.dmabuf_sync_start_count == s_before);
    CHECK(mock.dmabuf_sync_end_count == e_before);
    p1_14_check_all_write_paired(&w, false);

    /* (e) 2nd buffer WRITE START fails after 1st buffer completed START+END -> exact per-fd 1:1 and 0:0 */
    p1_14_reset_stats(&w);
    mock.inject_sync_fail_countdown = 2u;
    s_before = mock.dmabuf_sync_start_count;
    e_before = mock.dmabuf_sync_end_count;
    CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EIO);
    CHECK((mock.dmabuf_sync_start_count - s_before) == 1u);
    CHECK((mock.dmabuf_sync_end_count - e_before) == 1u);
    p1_14_check_all_write_paired(&w, true);
    mock.inject_sync_fail_flags = 0u;
    mock.inject_sync_fail_countdown = 0u;

    CHECK(xring_npu_session_destroy(sess) == 0);
    CHECK(mock.open_fd_count == 0u && !mock.powered_on);
    xring_npu_mock_dev_destroy(&mock);
    xring_npu_free(simple_nbg);
    xring_npu_free(bundle);
    xring_npu_free(exec_nbg);
}

static void test_p1_15_output_read_end_strict_error(void)
{
    struct xring_npu_mock_dev mock;
    struct p1_14_wrap_ctx w;
    struct xring_npu_dev_ops wops;
    struct xring_npu_session_cfg scfg;
    struct xring_npu_session *sess = NULL;
    struct xring_npu_device_info dinfo;
    struct xring_npu_nbg_info ninfo;
    struct xring_npu_nbg_parse_opts popts;
    uint8_t *simple_nbg = NULL, *bundle = NULL, *exec_nbg = NULL;
    size_t simple_len = 0u, bundle_len = 0u, exec_len = 0u;
    uint8_t cmd_pay[32], in0[64], out0[64], out1[64];
    struct xring_npu_hw_io_slice in_sl[1];
    struct xring_npu_hw_out_slice out_sl[2];
    struct xring_npu_hw_exec_req hreq;
    struct xring_npu_hw_nbg_exec_req nreq;
    struct xring_npu_hw_exec_result hres;
    uint32_t mh = 0u, jid = 0u;
    struct xring_npu_dmabuf dbi, dbo0, dbo1;
    struct xring_npu_buf_info bi, bo0, bo1;
    struct xring_npu_tensor_binding tin, touts[2];
    struct xring_npu_submit_req sreq;
    struct xring_npu_job_info jinfo, qinfo;

    memset(cmd_pay, 0x33u, sizeof(cmd_pay));
    memset(in0, 0x22u, sizeof(in0));
    memset(out0, 0x00u, sizeof(out0));
    memset(out1, 0x00u, sizeof(out1));

    CHECK(xring_npu_mock_dev_init(&mock) == 0);
    memset(&w, 0, sizeof(w));
    w.mock = &mock;
    xring_npu_mock_dev_ops(&mock, &w.base);
    wops.user_ctx = &w;
    wops.open_fn = p1_14_open;
    wops.close_fn = p1_14_close;
    wops.ioctl_fn = p1_14_ioctl;
    wops.read_fn = p1_14_read;
    wops.write_fn = p1_14_write;
    wops.now_ms_fn = p1_14_now_ms;
    wops.sleep_us_fn = p1_14_sleep_us;
    wops.mmap_fn = p1_14_mmap;
    wops.munmap_fn = p1_14_munmap;
    wops.backing_id_fn = p1_14_backing_id;
    memset(&scfg, 0, sizeof(scfg));
    scfg.ops = &wops;
    CHECK(xring_npu_session_create(&scfg, &sess) == 0);

    make_simple_nbg(2u, 131072u, 1u, 2u, XRING_NPU_FMT_UINT8, 8u, 8u, false, &simple_nbg, &simple_len);
    memset(&popts, 0, sizeof(popts));
    popts.flags = XRING_NPU_NBG_F_FORBID_XCRC;
    CHECK(xring_npu_nbg_parse(simple_nbg, simple_len, &popts, &ninfo) == 0);
    CHECK(xring_npu_cmd_bundle_synth_simple(&ninfo, cmd_pay, sizeof(cmd_pay), &bundle, &bundle_len) == 0);
    make_exec_vpmn_nbg_io(2u, 262144u, 1u, 2u, XRING_NPU_FMT_UINT8, 8u, 8u, false, &exec_nbg, &exec_len);

    in_sl[0] = (struct xring_npu_hw_io_slice){ in0, sizeof(in0) };
    out_sl[0] = (struct xring_npu_hw_out_slice){ out0, sizeof(out0) };
    out_sl[1] = (struct xring_npu_hw_out_slice){ out1, sizeof(out1) };

    memset(&hreq, 0, sizeof(hreq));
    hreq.nbg_info = &ninfo;
    hreq.cmd_bundle = bundle;
    hreq.cmd_bundle_len = bundle_len;
    hreq.perf_level = XRING_NPU_PERF_BALANCED;
    hreq.num_inputs = 1u; hreq.num_outputs = 2u;
    hreq.inputs = in_sl; hreq.outputs = out_sl;

    /* (a) exec_hw_bundle: 1st & 2nd output READ END fail -> -EIO, jobs_completed stays 0 */
    mock.inject_sync_fail_flags = XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_READ;
    mock.inject_sync_fail_fd = 0;
    mock.inject_sync_fail_countdown = 0u;
    CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EIO);
    CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0 &&
          dinfo.jobs_completed == 0u && dinfo.active_buffers == 0u);

    mock.inject_sync_fail_countdown = 1u;
    CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EIO);
    CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0 &&
          dinfo.jobs_completed == 0u && dinfo.active_buffers == 0u);

    /* (b) exec_hw_nbg: 1st & 2nd output READ END fail -> -EIO, jobs_completed stays 0 */
    memset(&nreq, 0, sizeof(nreq));
    nreq.nbg_buf = exec_nbg;
    nreq.nbg_len = exec_len;
    nreq.perf_level = XRING_NPU_PERF_BALANCED;
    nreq.num_inputs = 1u; nreq.num_outputs = 2u;
    nreq.inputs = in_sl; nreq.outputs = out_sl;

    mock.inject_sync_fail_countdown = 0u;
    CHECK(xring_npu_session_exec_hw_nbg(sess, &nreq, &hres) == -EIO);
    CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0 &&
          dinfo.jobs_completed == 0u && dinfo.active_buffers == 0u);

    mock.inject_sync_fail_countdown = 1u;
    CHECK(xring_npu_session_exec_hw_nbg(sess, &nreq, &hres) == -EIO);
    CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0 &&
          dinfo.jobs_completed == 0u && dinfo.active_buffers == 0u);
    mock.inject_sync_fail_flags = 0u;
    mock.inject_sync_fail_countdown = 0u;

    /* Prepare 2-output executable job for B2 sync + queued path regressions */
    CHECK(xring_npu_model_load(sess, exec_nbg, exec_len, NULL, &mh, NULL) == 0);
    CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &dbi) == 0);
    CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &dbo0) == 0);
    CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &dbo1) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, dbi.fd, dbi.size, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ, true, &bi) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, dbo0.fd, dbo0.size, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_WRITE, true, &bo0) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, dbo1.fd, dbo1.size, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_WRITE, true, &bo1) == 0);
    test_dmabuf_write_sync_pair(sess, dbi.fd);
    tin = (struct xring_npu_tensor_binding){ bi.handle, 0u, 64u };
    touts[0] = (struct xring_npu_tensor_binding){ bo0.handle, 0u, 64u };
    touts[1] = (struct xring_npu_tensor_binding){ bo1.handle, 0u, 64u };
    memset(&sreq, 0, sizeof(sreq));
    sreq.model_handle = mh;
    sreq.perf_level = XRING_NPU_PERF_BALANCED;
    sreq.num_inputs = 1u; sreq.num_outputs = 2u;
    sreq.inputs = &tin; sreq.outputs = touts;

    /* (c) Sync path (job_run_sync): 1st output READ END fails (-EIO) & 2nd fails (-ENOMEM):
     * preserve FIRST error (-EIO), finish 2nd READ END attempt, record secondary error,
     * state != COMPLETED, jobs_completed stays 0! */
    p1_14_reset_stats(&w);
    w.custom_fail_fd = dbo0.fd;
    w.custom_fail_flags = XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_READ;
    w.custom_fail_err = -EIO;
    w.custom_fail_fd2 = dbo1.fd;
    w.custom_fail_flags2 = XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_READ;
    w.custom_fail_err2 = -ENOMEM;
    CHECK(xring_npu_job_run_sync(sess, &sreq, &jinfo) == -EIO);
    CHECK(jinfo.state == XRING_NPU_JOB_FAILED && jinfo.status_err == -EIO &&
          jinfo.cleanup_err == -ENOMEM);
    CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0 &&
          dinfo.jobs_completed == 0u && dinfo.sync_rollback_errors == 1u &&
          dinfo.last_sync_rollback_err == -ENOMEM);
    {
        const struct p1_14_fd_sync_rec *r0 = p1_14_get_fd(&w, dbo0.fd);
        const struct p1_14_fd_sync_rec *r1 = p1_14_get_fd(&w, dbo1.fd);
        CHECK(r0 != NULL && r0->r_start_ok == 1u && r0->r_end_attempts == 1u && r0->r_end_ok == 0u);
        CHECK(r1 != NULL && r1->r_start_ok == 1u && r1->r_end_attempts == 1u && r1->r_end_ok == 0u);
    }

    /* (d) Sync path: 2nd output READ START fails (-EIO) AND rollback 1st output READ END fails (-EBUSY):
     * preserve first error (-EIO) AND record rollback READ END error (NO silent (void) discard)! */
    p1_14_reset_stats(&w);
    w.custom_fail_fd = dbo1.fd;
    w.custom_fail_flags = XRING_NPU_DMA_BUF_SYNC_START | XRING_NPU_DMA_BUF_SYNC_READ;
    w.custom_fail_err = -EIO;
    w.custom_fail_fd2 = dbo0.fd;
    w.custom_fail_flags2 = XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_READ;
    w.custom_fail_err2 = -EBUSY;
    CHECK(xring_npu_job_run_sync(sess, &sreq, &jinfo) == -EIO);
    CHECK(jinfo.state == XRING_NPU_JOB_FAILED && jinfo.status_err == -EIO &&
          jinfo.cleanup_err == -EBUSY);
    CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0 &&
          dinfo.jobs_completed == 0u && dinfo.sync_rollback_errors == 2u &&
          dinfo.last_sync_rollback_err == -EBUSY);
    {
        const struct p1_14_fd_sync_rec *r0 = p1_14_get_fd(&w, dbo0.fd);
        const struct p1_14_fd_sync_rec *r1 = p1_14_get_fd(&w, dbo1.fd);
        CHECK(r0 != NULL && r0->r_start_ok == 1u && r0->r_end_attempts == 1u && r0->r_end_ok == 0u);
        CHECK(r1 != NULL && r1->r_start_ok == 0u && r1->r_end_attempts == 0u);
    }

    /* (e) Queued path (job_submit + job_execute_one): 1st output READ END fails -> 2nd output READ END
     * still completes cleanly, state == FAILED (never COMPLETED), jobs_completed stays 0! */
    p1_14_reset_stats(&w);
    w.custom_fail_fd = dbo0.fd;
    w.custom_fail_flags = XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_READ;
    w.custom_fail_err = -EIO;
    w.custom_fail_err2 = 0;
    CHECK(xring_npu_job_submit(sess, &sreq, &jid) == 0);
    CHECK(xring_npu_job_execute_one(sess, jid, &jinfo) == -EIO);
    CHECK(jinfo.state == XRING_NPU_JOB_FAILED && jinfo.status_err == -EIO);
    CHECK(xring_npu_job_query(sess, jid, &qinfo) == 0 && qinfo.state == XRING_NPU_JOB_FAILED);
    CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0 && dinfo.jobs_completed == 0u);
    {
        const struct p1_14_fd_sync_rec *r0 = p1_14_get_fd(&w, dbo0.fd);
        const struct p1_14_fd_sync_rec *r1 = p1_14_get_fd(&w, dbo1.fd);
        CHECK(r0 != NULL && r0->r_start_ok == 1u && r0->r_end_attempts == 1u && r0->r_end_ok == 0u);
        CHECK(r1 != NULL && r1->r_start_ok == 1u && r1->r_end_attempts == 1u && r1->r_end_ok == 1u);
    }
    CHECK(xring_npu_job_reap(sess, jid) == 0);

    /* (f) Queued path: 2nd output READ END fails -> 1st output paired 1:1, state == FAILED, jobs_completed == 0 */
    p1_14_reset_stats(&w);
    w.custom_fail_fd = dbo1.fd;
    w.custom_fail_flags = XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_READ;
    w.custom_fail_err = -EIO;
    CHECK(xring_npu_job_submit(sess, &sreq, &jid) == 0);
    CHECK(xring_npu_job_execute_one(sess, jid, &jinfo) == -EIO);
    CHECK(jinfo.state == XRING_NPU_JOB_FAILED && jinfo.status_err == -EIO);
    CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0 && dinfo.jobs_completed == 0u);
    {
        const struct p1_14_fd_sync_rec *r0 = p1_14_get_fd(&w, dbo0.fd);
        const struct p1_14_fd_sync_rec *r1 = p1_14_get_fd(&w, dbo1.fd);
        CHECK(r0 != NULL && r0->r_start_ok == 1u && r0->r_end_ok == 1u);
        CHECK(r1 != NULL && r1->r_start_ok == 1u && r1->r_end_attempts == 1u && r1->r_end_ok == 0u);
    }
    CHECK(xring_npu_job_reap(sess, jid) == 0);

    /* (g) Queued path clean success: BOTH outputs complete full READ START + READ END -> COMPLETED & count=1 */
    p1_14_reset_stats(&w);
    w.custom_fail_err = 0;
    w.custom_fail_err2 = 0;
    CHECK(xring_npu_job_submit(sess, &sreq, &jid) == 0);
    CHECK(xring_npu_job_execute_one(sess, jid, &jinfo) == 0);
    CHECK(jinfo.state == XRING_NPU_JOB_COMPLETED && jinfo.status_err == 0);
    CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0 && dinfo.jobs_completed == 1u);
    {
        const struct p1_14_fd_sync_rec *r0 = p1_14_get_fd(&w, dbo0.fd);
        const struct p1_14_fd_sync_rec *r1 = p1_14_get_fd(&w, dbo1.fd);
        CHECK(r0 != NULL && r0->r_start_ok == 1u && r0->r_end_ok == 1u);
        CHECK(r1 != NULL && r1->r_start_ok == 1u && r1->r_end_ok == 1u);
    }
    CHECK(xring_npu_job_reap(sess, jid) == 0);

    CHECK(xring_npu_buf_unmap(sess, bi.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess, bo0.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess, bo1.handle) == 0);
    CHECK(xring_npu_dmabuf_free(sess, &dbi) == 0);
    CHECK(xring_npu_dmabuf_free(sess, &dbo0) == 0);
    CHECK(xring_npu_dmabuf_free(sess, &dbo1) == 0);
    CHECK(xring_npu_model_unload(sess, mh) == 0);
    CHECK(xring_npu_session_destroy(sess) == 0);
    CHECK(mock.open_fd_count == 0u && !mock.powered_on);
    xring_npu_mock_dev_destroy(&mock);
    xring_npu_free(simple_nbg);
    xring_npu_free(bundle);
    xring_npu_free(exec_nbg);
}

static void test_p1_16_unmap_failure_quarantine_and_recovery(void)
{
    struct xring_npu_mock_dev mock;
    struct xring_npu_dev_ops mops;
    struct xring_npu_session_cfg scfg;
    struct xring_npu_session *sess = NULL;
    struct xring_npu_dmabuf db, db2;
    struct xring_npu_buf_info bi, bi2, b_ocm;
    struct xring_npu_device_info dinfo;
    bool tainted = false, released = false;
    int32_t taint_err = 0;
    uint32_t quarantined = 0u;

    CHECK(xring_npu_mock_dev_init(&mock) == 0);
    xring_npu_mock_dev_ops(&mock, &mops);
    memset(&scfg, 0, sizeof(scfg));
    scfg.ops = &mops;
    CHECK(xring_npu_session_create(&scfg, &sess) == 0);

    CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &db) == 0);
    CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &db2) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, db.fd, db.size, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_PROT_DEFAULT, true, &bi) == 0);

    /* Duplicate active (fd, size) in mock kernel DMA_BUFF_MAP MUST return -EEXIST */
    CHECK(xring_npu_buf_map_dmabuf(sess, db.fd, db.size, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_PROT_DEFAULT, true, &bi2) == -EEXIST);

    /* Inject hardware UNMAP failure -> slot quarantined, shadow kept, session tainted */
    mock.inject_unmap_fail = true;
    CHECK(xring_npu_buf_unmap(sess, bi.handle) == -EIO);
    CHECK(xring_npu_session_get_taint(sess, &tainted, &taint_err, &quarantined) == 0);
    CHECK(tainted && taint_err == -EIO && quarantined == 1u);
    CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0 &&
          dinfo.kernel_if_memmap_shadow == 1u && dinfo.active_buffers == 1u);

    /* Refuses freeing backing while quarantined and blocks new maps/OCM/release_all/release_idle */
    CHECK(xring_npu_dmabuf_free(sess, &db) == -EIO);
    CHECK(db.fd >= 0 && db.cpu_ptr != NULL);
    CHECK(xring_npu_buf_map_dmabuf(sess, db2.fd, db2.size, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_PROT_DEFAULT, true, &bi2) == -EIO);
    CHECK(xring_npu_buf_alloc_ocm(sess, 4096u, XRING_NPU_IOMMU_PROT_DEFAULT, &b_ocm) == -EIO);
    CHECK(xring_npu_session_release_all(sess) == -EIO);
    CHECK(xring_npu_session_release_idle(sess, true, &released) == -EBUSY && !released);

    /* Clear fault and retry UNMAP -> quarantine clears, taint resets, backing frees cleanly */
    mock.inject_unmap_fail = false;
    CHECK(xring_npu_buf_unmap(sess, bi.handle) == 0);
    CHECK(xring_npu_session_get_taint(sess, &tainted, &taint_err, &quarantined) == 0);
    CHECK(!tainted && taint_err == 0 && quarantined == 0u);
    CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0 &&
          dinfo.kernel_if_memmap_shadow == 0u && dinfo.active_buffers == 0u);
    CHECK(xring_npu_dmabuf_free(sess, &db) == 0);
    CHECK(xring_npu_dmabuf_free(sess, &db2) == 0);

    /* Internal bundle path with persistent UNMAP failure: adopts backings and releases on destroy */
    {
        struct xring_npu_nbg_info ninfo;
        struct xring_npu_nbg_parse_opts popts;
        uint8_t *simple_nbg = NULL, *bundle = NULL;
        size_t simple_len = 0u, bundle_len = 0u;
        uint8_t cmd_pay[32], in0[64], out0[64];
        struct xring_npu_hw_io_slice in_sl = { in0, sizeof(in0) };
        struct xring_npu_hw_out_slice out_sl = { out0, sizeof(out0) };
        struct xring_npu_hw_exec_req hreq;
        struct xring_npu_hw_exec_result hres;

        memset(cmd_pay, 0x44u, sizeof(cmd_pay));
        memset(in0, 0x55u, sizeof(in0));
        memset(out0, 0x00u, sizeof(out0));
        make_simple_nbg(2u, 131072u, 1u, 1u, XRING_NPU_FMT_UINT8, 8u, 8u, false, &simple_nbg, &simple_len);
        memset(&popts, 0, sizeof(popts));
        popts.flags = XRING_NPU_NBG_F_FORBID_XCRC;
        CHECK(xring_npu_nbg_parse(simple_nbg, simple_len, &popts, &ninfo) == 0);
        CHECK(xring_npu_cmd_bundle_synth_simple(&ninfo, cmd_pay, sizeof(cmd_pay), &bundle, &bundle_len) == 0);
        memset(&hreq, 0, sizeof(hreq));
        hreq.nbg_info = &ninfo;
        hreq.cmd_bundle = bundle;
        hreq.cmd_bundle_len = bundle_len;
        hreq.perf_level = XRING_NPU_PERF_BALANCED;
        hreq.num_inputs = 1u; hreq.num_outputs = 1u;
        hreq.inputs = &in_sl; hreq.outputs = &out_sl;

        mock.inject_unmap_fail = true;
        CHECK(xring_npu_session_exec_hw_bundle(sess, &hreq, &hres) == -EIO);
        CHECK(xring_npu_session_get_taint(sess, &tainted, &taint_err, &quarantined) == 0);
        CHECK(tainted && taint_err == -EIO && quarantined >= 1u);
        xring_npu_free(simple_nbg);
        xring_npu_free(bundle);
    }

    /* session_destroy closes rpmsg_fd first and then frees all adopted quarantined backings */
    CHECK(xring_npu_session_destroy(sess) == 0);
    CHECK(mock.open_fd_count == 0u && !mock.powered_on);
    xring_npu_mock_dev_destroy(&mock);

    /*
     * B3 (P1-16): Regular DMA-BUF MAP & OCM MAP with invalid returned device address
     * (vip.da==0 / mcu.da==0) AND rollback UNMAP failure MUST create a real quarantined
     * slot, protect/adopt backing & ocm_fd, recover cleanly on retry UNMAP, and release
     * cleanly with zero leaks on session_destroy!
     */
    {
        struct xring_npu_mock_dev m2;
        struct p1_14_wrap_ctx w2;
        struct xring_npu_dev_ops wops2;
        struct xring_npu_session_cfg cfg2;
        struct xring_npu_session *s2 = NULL;
        struct xring_npu_dmabuf dreg, dadopt;
        struct xring_npu_buf_info breg, badopt, bocm_q, bchk;
        bool q_out = false;
        int pfd[2] = { -1, -1 };
        int32_t dup_fd = -1;

        CHECK(xring_npu_mock_dev_init(&m2) == 0);
        memset(&w2, 0, sizeof(w2));
        w2.mock = &m2;
        xring_npu_mock_dev_ops(&m2, &w2.base);
        wops2.user_ctx = &w2;
        wops2.open_fn = p1_14_open;
        wops2.close_fn = p1_14_close;
        wops2.ioctl_fn = p1_14_ioctl;
        wops2.read_fn = p1_14_read;
        wops2.write_fn = p1_14_write;
        wops2.now_ms_fn = p1_14_now_ms;
        wops2.sleep_us_fn = p1_14_sleep_us;
        wops2.mmap_fn = p1_14_mmap;
        wops2.munmap_fn = p1_14_munmap;
        wops2.backing_id_fn = p1_14_backing_id;
        memset(&cfg2, 0, sizeof(cfg2));
        cfg2.ops = &wops2;
        CHECK(xring_npu_session_create(&cfg2, &s2) == 0);

        /* (1) Regular MAP: vip.da == 0 + rollback UNMAP failure -> quarantined slot + backing protected */
        CHECK(xring_npu_dmabuf_alloc(s2, 4096u, &dreg) == 0);
        w2.force_zero_vip_da = true;
        m2.inject_unmap_fail = true;
        CHECK(xring_npu_buf_map_dmabuf(s2, dreg.fd, dreg.size, XRING_NPU_MAP_FLAG_ALL,
                                       XRING_NPU_IOMMU_PROT_DEFAULT, true, &breg) == -EBADMSG);
        CHECK(breg.handle != 0u && breg.fd == dreg.fd);
        CHECK(xring_npu_session_get_taint(s2, &tainted, &taint_err, &quarantined) == 0 &&
              tainted && taint_err == -EIO && quarantined == 1u);
        CHECK(xring_npu_buf_query(s2, breg.handle, &bchk) == 0 && bchk.fd == dreg.fd);
        /* Backing release MUST be blocked by quarantined slot (no premature close / -EEXIST reuse!) */
        CHECK(xring_npu_dmabuf_free(s2, &dreg) == -EIO && dreg.fd >= 0);
        /* Clear fault -> retry UNMAP succeeds, clears quarantine/taint, allows clean re-map & free */
        w2.force_zero_vip_da = false;
        m2.inject_unmap_fail = false;
        CHECK(xring_npu_buf_unmap(s2, breg.handle) == 0);
        CHECK(xring_npu_session_get_taint(s2, &tainted, &taint_err, &quarantined) == 0 &&
              !tainted && taint_err == 0 && quarantined == 0u);
        CHECK(xring_npu_buf_map_dmabuf(s2, dreg.fd, dreg.size, XRING_NPU_MAP_FLAG_ALL,
                                       XRING_NPU_IOMMU_PROT_DEFAULT, true, &bchk) == 0);
        CHECK(xring_npu_buf_unmap(s2, bchk.handle) == 0);
        CHECK(xring_npu_dmabuf_free(s2, &dreg) == 0);

        /* (2) OCM MAP: vip.da == 0 + rollback UNMAP failure -> quarantined OCM slot, ocm_fd NOT closed! */
        w2.force_zero_vip_da = true;
        m2.inject_unmap_fail = true;
        CHECK(xring_npu_buf_alloc_ocm(s2, 4096u, XRING_NPU_IOMMU_PROT_DEFAULT, &bocm_q) == -EBADMSG);
        CHECK(bocm_q.handle != 0u && bocm_q.buf_type == XRING_NPU_HPC_MEM_BUF_OCM);
        CHECK(m2.ocm_open); /* ocm_fd stayed open while OCM mapping is quarantined */
        CHECK(xring_npu_session_get_taint(s2, &tainted, &taint_err, &quarantined) == 0 &&
              tainted && taint_err == -EIO && quarantined == 1u);
        CHECK(xring_npu_buf_query(s2, bocm_q.handle, &bchk) == 0 && bchk.fd == bocm_q.fd);
        /* Retry UNMAP after fault clears -> cleanly releases OCM slot & permits new OCM alloc */
        w2.force_zero_vip_da = false;
        m2.inject_unmap_fail = false;
        CHECK(xring_npu_buf_unmap(s2, bocm_q.handle) == 0);
        CHECK(xring_npu_session_get_taint(s2, &tainted, &taint_err, &quarantined) == 0 &&
              !tainted && taint_err == 0 && quarantined == 0u);
        CHECK(xring_npu_buf_alloc_ocm(s2, 4096u, XRING_NPU_IOMMU_PROT_DEFAULT, &bchk) == 0);
        CHECK(xring_npu_buf_unmap(s2, bchk.handle) == 0);

        /* (3) Persistent failure with buf_map_dmabuf_or_adopt: adopts backing & dup_fd until destroy */
        CHECK(pipe(pfd) == 0);
        dup_fd = fcntl(pfd[0], F_DUPFD_CLOEXEC, XRING_NPU_OCM_IDR_MAX_EXCL);
        CHECK(dup_fd >= XRING_NPU_OCM_IDR_MAX_EXCL);
        CHECK(xring_npu_dmabuf_alloc(s2, 4096u, &dadopt) == 0);
        w2.force_zero_mcu_da = true;
        m2.inject_unmap_fail = true;
        q_out = false;
        CHECK(xring_npu_buf_map_dmabuf_or_adopt(
                  s2, dadopt.fd, dadopt.size, XRING_NPU_MAP_FLAG_ALL,
                  XRING_NPU_IOMMU_PROT_DEFAULT, true,
                  &dadopt, &dup_fd, &badopt, &q_out) == -EBADMSG);
        CHECK(q_out && badopt.handle != 0u && dadopt.fd == -1 && dup_fd == -1);
        CHECK(xring_npu_session_get_taint(s2, &tainted, &taint_err, &quarantined) == 0 &&
              tainted && quarantined == 1u);
        CHECK(xring_npu_session_destroy(s2) == 0);
        CHECK(close(pfd[0]) == 0 && close(pfd[1]) == 0);
        CHECK(m2.open_fd_count == 0u && !m2.powered_on);
        xring_npu_mock_dev_destroy(&m2);
    }
}

static atomic_int g_p1_17_sigusr1_cnt = 0;

static void p1_17_sigusr1_handler(int sig)
{
    (void)sig;
    atomic_fetch_add_explicit(&g_p1_17_sigusr1_cnt, 1, memory_order_relaxed);
}

struct p1_17_helper_arg {
    pthread_t target_tid;
    int       write_fd;
    uint32_t  sig_delay_ms;
    uint32_t  write_delay_ms;
    bool      send_signal;
    bool      do_write;
};

static uint64_t p1_17_mono_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0u;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void p1_17_sleep_ms(uint32_t ms)
{
    struct timespec req, rem;
    req.tv_sec = (time_t)(ms / 1000u);
    req.tv_nsec = (long)(ms % 1000u) * 1000000L;
    while (nanosleep(&req, &rem) != 0 && errno == EINTR)
        req = rem;
}

static void *p1_17_helper_thread(void *raw)
{
    struct p1_17_helper_arg *a = (struct p1_17_helper_arg *)raw;
    if (a->send_signal) {
        p1_17_sleep_ms(a->sig_delay_ms);
        (void)pthread_kill(a->target_tid, SIGUSR1);
    }
    if (a->do_write) {
        static const char payload[8] = { 'X', 'R', 'I', 'N', 'G', '_', '1', '7' };
        ssize_t nw;
        p1_17_sleep_ms(a->write_delay_ms);
        nw = write(a->write_fd, payload, sizeof(payload));
        (void)nw;
    }
    return NULL;
}

static void test_p1_17_posix_nonblock_read_monotonic_timeout(void)
{
    int pfd[2] = { -1, -1 };
    int fl;
    char rbuf[16];
    uint64_t t0, elapsed;
    int64_t rc;
    struct sigaction sa_new, sa_old;
    pthread_t th;
    struct p1_17_helper_arg arg;
    struct xring_npu_mock_dev mock;
    struct xring_npu_dev_ops mops;
    struct xring_npu_session_cfg scfg;
    struct xring_npu_session *sess = NULL;

    CHECK(pipe(pfd) == 0);
    fl = fcntl(pfd[0], F_GETFL, 0);
    CHECK(fl >= 0 && fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK) == 0);

    /* (a) Invalid arguments & immediate timeout_ms=0 */
    CHECK(xring_npu_posix_read_timeout(-1, rbuf, sizeof(rbuf), 50u) == -EINVAL);
    CHECK(xring_npu_posix_read_timeout(pfd[0], NULL, sizeof(rbuf), 50u) == -EINVAL);
    CHECK(xring_npu_posix_read_timeout(pfd[0], rbuf, 0u, 50u) == -EINVAL);
    CHECK(xring_npu_posix_read_timeout(pfd[0], rbuf, sizeof(rbuf), 0u) == -ETIMEDOUT);

    /* (b) Empty non-blocking pipe waits full monotonic deadline before -ETIMEDOUT */
    t0 = p1_17_mono_ms();
    rc = xring_npu_posix_read_timeout(pfd[0], rbuf, sizeof(rbuf), 60u);
    elapsed = p1_17_mono_ms() - t0;
    CHECK(rc == -ETIMEDOUT);
    CHECK(elapsed >= 45u && elapsed <= 600u);

    /* (c) Delayed write before deadline returns exact bytes (no premature timeout) */
    memset(&arg, 0, sizeof(arg));
    arg.target_tid = pthread_self();
    arg.write_fd = pfd[1];
    arg.write_delay_ms = 30u;
    arg.do_write = true;
    CHECK(pthread_create(&th, NULL, p1_17_helper_thread, &arg) == 0);
    memset(rbuf, 0, sizeof(rbuf));
    rc = xring_npu_posix_read_timeout(pfd[0], rbuf, 8u, 500u);
    CHECK(pthread_join(th, NULL) == 0);
    CHECK(rc == 8 && memcmp(rbuf, "XRING_17", 8u) == 0);

    /* (d) SIGUSR1 (no SA_RESTART) EINTR during poll() recomputes remaining monotonic deadline */
    memset(&sa_new, 0, sizeof(sa_new));
    sa_new.sa_handler = p1_17_sigusr1_handler;
    sigemptyset(&sa_new.sa_mask);
    sa_new.sa_flags = 0;
    CHECK(sigaction(SIGUSR1, &sa_new, &sa_old) == 0);

    /* d1: EINTR at 20 ms during 100 ms timeout -> still waits to ~100 ms and returns -ETIMEDOUT */
    atomic_store_explicit(&g_p1_17_sigusr1_cnt, 0, memory_order_relaxed);
    memset(&arg, 0, sizeof(arg));
    arg.target_tid = pthread_self();
    arg.write_fd = pfd[1];
    arg.sig_delay_ms = 20u;
    arg.send_signal = true;
    CHECK(pthread_create(&th, NULL, p1_17_helper_thread, &arg) == 0);
    t0 = p1_17_mono_ms();
    rc = xring_npu_posix_read_timeout(pfd[0], rbuf, sizeof(rbuf), 100u);
    elapsed = p1_17_mono_ms() - t0;
    CHECK(pthread_join(th, NULL) == 0);
    CHECK(rc == -ETIMEDOUT && elapsed >= 75u && elapsed <= 600u);
    CHECK(atomic_load_explicit(&g_p1_17_sigusr1_cnt, memory_order_relaxed) >= 1);

    /* d2: EINTR at 15 ms followed by data write 25 ms later -> succeeds with exact payload */
    atomic_store_explicit(&g_p1_17_sigusr1_cnt, 0, memory_order_relaxed);
    memset(&arg, 0, sizeof(arg));
    arg.target_tid = pthread_self();
    arg.write_fd = pfd[1];
    arg.sig_delay_ms = 15u;
    arg.write_delay_ms = 25u;
    arg.send_signal = true;
    arg.do_write = true;
    CHECK(pthread_create(&th, NULL, p1_17_helper_thread, &arg) == 0);
    memset(rbuf, 0, sizeof(rbuf));
    rc = xring_npu_posix_read_timeout(pfd[0], rbuf, 8u, 500u);
    CHECK(pthread_join(th, NULL) == 0);
    CHECK(rc == 8 && memcmp(rbuf, "XRING_17", 8u) == 0);
    CHECK(atomic_load_explicit(&g_p1_17_sigusr1_cnt, memory_order_relaxed) >= 1);

    CHECK(sigaction(SIGUSR1, &sa_old, NULL) == 0);
    CHECK(close(pfd[0]) == 0 && close(pfd[1]) == 0);

    /* (e) Session timeout setter rejects 0 / NULL and accepts positive ms */
    CHECK(xring_npu_mock_dev_init(&mock) == 0);
    xring_npu_mock_dev_ops(&mock, &mops);
    memset(&scfg, 0, sizeof(scfg));
    scfg.ops = &mops;
    CHECK(xring_npu_session_create(&scfg, &sess) == 0);
    CHECK(xring_npu_session_set_read_timeout_ms(NULL, 100u) == -EINVAL);
    CHECK(xring_npu_session_set_read_timeout_ms(sess, 0u) == -EINVAL);
    CHECK(xring_npu_session_set_read_timeout_ms(sess, 250u) == 0);
    CHECK(xring_npu_session_destroy(sess) == 0);
    xring_npu_mock_dev_destroy(&mock);
}

struct p1_18_wrap_ctx {
    struct xring_npu_mock_dev *mock;
    struct xring_npu_dev_ops   base;
    pthread_mutex_t            mu;
    pthread_cond_t             cv;
    bool                       arm_launch_pause;
    bool                       entered_launch;
    bool                       release_launch;
    bool                       arm_submit_rsp_pause;
    bool                       in_submit_rsp;
    bool                       release_submit_rsp;
    bool                       last_write_was_submit;
    uint32_t                   cancelled_task_id;
    uint32_t                   cancel_task_write_calls;
};

static int p1_18_open(void *raw, const char *path, int flags)
{
    struct p1_18_wrap_ctx *w = (struct p1_18_wrap_ctx *)raw;
    return w->base.open_fn(w->mock, path, flags);
}

static int p1_18_close(void *raw, int fd)
{
    struct p1_18_wrap_ctx *w = (struct p1_18_wrap_ctx *)raw;
    return w->base.close_fn(w->mock, fd);
}

static int p1_18_ioctl(void *raw, int fd, uint32_t req, void *arg)
{
    struct p1_18_wrap_ctx *w = (struct p1_18_wrap_ctx *)raw;
    return w->base.ioctl_fn(w->mock, fd, req, arg);
}

static int64_t p1_18_read(void *raw, int fd, void *buf, size_t len)
{
    struct p1_18_wrap_ctx *w = (struct p1_18_wrap_ctx *)raw;
    pthread_mutex_lock(&w->mu);
    if (w->arm_submit_rsp_pause && w->last_write_was_submit) {
        struct timespec dl;
        w->last_write_was_submit = false;
        w->in_submit_rsp = true;
        pthread_cond_broadcast(&w->cv);
        clock_gettime(CLOCK_REALTIME, &dl);
        dl.tv_sec += 3;
        while (!w->release_submit_rsp) {
            if (pthread_cond_timedwait(&w->cv, &w->mu, &dl) == ETIMEDOUT)
                break;
        }
    }
    pthread_mutex_unlock(&w->mu);
    return w->base.read_fn(w->mock, fd, buf, len);
}

static int64_t p1_18_write(void *raw, int fd, const void *buf, size_t len)
{
    struct p1_18_wrap_ctx *w = (struct p1_18_wrap_ctx *)raw;
    if (buf && len >= sizeof(struct xring_npu_rpmsg_hdr)) {
        struct xring_npu_rpmsg_hdr h;
        memcpy(&h, buf, sizeof(h));
        if (h.cmd == XRING_NPU_RPMSG_CMD_SUBMIT_TASK) {
            pthread_mutex_lock(&w->mu);
            if (w->arm_submit_rsp_pause)
                w->last_write_was_submit = true;
            pthread_mutex_unlock(&w->mu);
        } else if (h.cmd == XRING_NPU_RPMSG_CMD_LAUNCH_TASK) {
            pthread_mutex_lock(&w->mu);
            if (w->arm_launch_pause) {
                struct timespec dl;
                w->entered_launch = true;
                pthread_cond_broadcast(&w->cv);
                clock_gettime(CLOCK_REALTIME, &dl);
                dl.tv_sec += 3;
                while (!w->release_launch) {
                    if (pthread_cond_timedwait(&w->cv, &w->mu, &dl) == ETIMEDOUT)
                        break;
                }
            }
            pthread_mutex_unlock(&w->mu);
        } else if (h.cmd == XRING_NPU_RPMSG_CMD_CANCEL_TASK &&
                   len >= sizeof(struct xring_npu_rpmsg_cancel_task_req)) {
            struct xring_npu_rpmsg_cancel_task_req cr;
            memcpy(&cr, buf, sizeof(cr));
            pthread_mutex_lock(&w->mu);
            w->cancel_task_write_calls++;
            w->cancelled_task_id = cr.task_id;
            pthread_mutex_unlock(&w->mu);
        }
    }
    return w->base.write_fn(w->mock, fd, buf, len);
}

static uint64_t p1_18_now_ms(void *raw)
{
    struct p1_18_wrap_ctx *w = (struct p1_18_wrap_ctx *)raw;
    return w->base.now_ms_fn(w->mock);
}

static void p1_18_sleep_us(void *raw, uint32_t us)
{
    struct p1_18_wrap_ctx *w = (struct p1_18_wrap_ctx *)raw;
    w->base.sleep_us_fn(w->mock, us);
}

static void *p1_18_mmap(void *raw, int fd, size_t len)
{
    struct p1_18_wrap_ctx *w = (struct p1_18_wrap_ctx *)raw;
    return w->base.mmap_fn(w->mock, fd, len);
}

static int p1_18_munmap(void *raw, void *addr, size_t len)
{
    struct p1_18_wrap_ctx *w = (struct p1_18_wrap_ctx *)raw;
    return w->base.munmap_fn(w->mock, addr, len);
}

static int p1_18_backing_id(void *raw, int fd, uint64_t *out_dev, uint64_t *out_ino)
{
    struct p1_18_wrap_ctx *w = (struct p1_18_wrap_ctx *)raw;
    return w->base.backing_id_fn(w->mock, fd, out_dev, out_ino);
}

struct p1_18_exec_arg {
    struct xring_npu_session *sess;
    uint32_t                  job_id;
    int                       rc;
    struct xring_npu_job_info jinfo;
};

static void *p1_18_exec_thread(void *raw)
{
    struct p1_18_exec_arg *a = (struct p1_18_exec_arg *)raw;
    a->rc = xring_npu_job_execute_one(a->sess, a->job_id, &a->jinfo);
    return NULL;
}

static void test_p1_18_task_cancel_unlocked_and_short_write(void)
{
    struct xring_npu_mock_dev mock;
    struct p1_18_wrap_ctx w;
    struct xring_npu_dev_ops wops;
    struct xring_npu_session_cfg scfg;
    struct xring_npu_session *sess = NULL;
    struct xring_npu_dmabuf dbi, dbo;
    struct xring_npu_buf_info bi, bo;
    struct xring_npu_tensor_binding tin, tout;
    struct xring_npu_submit_req sreq;
    struct xring_npu_job_info jinfo;
    struct xring_npu_device_info dinfo;
    uint8_t *nbg = NULL;
    size_t nbg_len = 0u;
    uint32_t mh = 0u, jid1 = 0u, jid2 = 0u, jid_run = 0u;
    pthread_t th;
    struct p1_18_exec_arg earg;
    struct timespec dl;

    CHECK(xring_npu_mock_dev_init(&mock) == 0);
    memset(&w, 0, sizeof(w));
    w.mock = &mock;
    xring_npu_mock_dev_ops(&mock, &w.base);
    CHECK(pthread_mutex_init(&w.mu, NULL) == 0);
    CHECK(pthread_cond_init(&w.cv, NULL) == 0);

    wops.user_ctx = &w;
    wops.open_fn = p1_18_open;
    wops.close_fn = p1_18_close;
    wops.ioctl_fn = p1_18_ioctl;
    wops.read_fn = p1_18_read;
    wops.write_fn = p1_18_write;
    wops.now_ms_fn = p1_18_now_ms;
    wops.sleep_us_fn = p1_18_sleep_us;
    wops.mmap_fn = p1_18_mmap;
    wops.munmap_fn = p1_18_munmap;
    wops.backing_id_fn = p1_18_backing_id;

    memset(&scfg, 0, sizeof(scfg));
    scfg.ops = &wops;
    CHECK(xring_npu_session_create(&scfg, &sess) == 0);

    make_exec_vpmn_nbg_io(2u, 262144u, 1u, 1u, XRING_NPU_FMT_UINT8, 8u, 8u, false, &nbg, &nbg_len);
    CHECK(xring_npu_model_load(sess, nbg, nbg_len, NULL, &mh, NULL) == 0);
    xring_npu_free(nbg);

    CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &dbi) == 0);
    CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &dbo) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, dbi.fd, dbi.size, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ, true, &bi) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, dbo.fd, dbo.size, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_WRITE, true, &bo) == 0);
    test_dmabuf_write_sync_pair(sess, dbi.fd);

    tin = (struct xring_npu_tensor_binding){ bi.handle, 0u, 64u };
    tout = (struct xring_npu_tensor_binding){ bo.handle, 0u, 64u };
    memset(&sreq, 0, sizeof(sreq));
    sreq.model_handle = mh;
    sreq.perf_level = XRING_NPU_PERF_BALANCED;
    sreq.num_inputs = 1u; sreq.num_outputs = 1u;
    sreq.inputs = &tin; sreq.outputs = &tout;

    /* (a) Queued job cancels purely locally: zero PID-wide cancel, sibling queued job unaffected */
    CHECK(xring_npu_job_submit(sess, &sreq, &jid1) == 0);
    CHECK(xring_npu_job_submit(sess, &sreq, &jid2) == 0);
    CHECK(xring_npu_job_cancel(sess, jid1) == 0);
    CHECK(mock.cancel_msg_count == 0u && mock.cancel_task_count == 0u);
    CHECK(xring_npu_job_query(sess, jid1, &jinfo) == 0 && jinfo.state == XRING_NPU_JOB_CANCELLED);
    CHECK(xring_npu_job_reap(sess, jid1) == 0);
    /* Sibling job jid2 still executes and completes cleanly */
    CHECK(xring_npu_job_execute_one(sess, jid2, &jinfo) == 0 && jinfo.state == XRING_NPU_JOB_COMPLETED);
    CHECK(xring_npu_job_reap(sess, jid2) == 0);

    /* (b) Concurrent cancel while RUNNING in LAUNCH_TASK (unlocked!) + short-write error check */
    CHECK(xring_npu_job_submit(sess, &sreq, &jid_run) == 0);
    pthread_mutex_lock(&w.mu);
    w.arm_launch_pause = true;
    w.entered_launch = false;
    w.release_launch = false;
    w.cancelled_task_id = 0u;
    w.cancel_task_write_calls = 0u;
    pthread_mutex_unlock(&w.mu);

    memset(&earg, 0, sizeof(earg));
    earg.sess = sess;
    earg.job_id = jid_run;
    CHECK(pthread_create(&th, NULL, p1_18_exec_thread, &earg) == 0);

    /* Wait until worker is paused inside LAUNCH_TASK (post-SUBMIT_TASK, sess->lock released) */
    pthread_mutex_lock(&w.mu);
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += 3;
    while (!w.entered_launch) {
        if (pthread_cond_timedwait(&w.cv, &w.mu, &dl) == ETIMEDOUT)
            break;
    }
    CHECK(w.entered_launch);
    pthread_mutex_unlock(&w.mu);

    /* Short-write on CANCEL_TASK MUST return -EIO and allow clean retry */
    pthread_mutex_lock(&mock.lock);
    mock.inject_short_write_cmd = XRING_NPU_RPMSG_CMD_CANCEL_TASK;
    pthread_mutex_unlock(&mock.lock);
    CHECK(xring_npu_job_cancel(sess, jid_run) == -EIO);

    /* Clear short-write fault and retry cancel -> succeeds with exact task_id, zero PID cancel */
    pthread_mutex_lock(&mock.lock);
    mock.inject_short_write_cmd = 0u;
    pthread_mutex_unlock(&mock.lock);
    CHECK(xring_npu_job_cancel(sess, jid_run) == 0);
    /* Redundant cancel returns -EALREADY */
    CHECK(xring_npu_job_cancel(sess, jid_run) == -EALREADY);

    pthread_mutex_lock(&w.mu);
    CHECK(w.cancel_task_write_calls == 2u && w.cancelled_task_id >= 1u);
    w.release_launch = true;
    pthread_cond_broadcast(&w.cv);
    pthread_mutex_unlock(&w.mu);

    CHECK(pthread_join(th, NULL) == 0);
    CHECK(earg.rc < 0 && earg.jinfo.state == XRING_NPU_JOB_CANCELLED);
    CHECK(earg.jinfo.task_id == w.cancelled_task_id);
    CHECK(earg.jinfo.cancel_state == XRING_NPU_CANCEL_CONFIRMED && !earg.jinfo.hw_submitted);
    CHECK(xring_npu_job_reap(sess, jid_run) == 0);

    /*
     * (c) B4 (P1-18): Cancel while awaiting SUBMIT_TASK response + CANCEL_TASK short-write!
     * MUST NOT drop -EIO behind -ECANCELED, MUST NOT falsely clear hw_submitted, and MUST
     * remain CANCEL_FAILED_RETRYABLE until subsequent retry confirms cancel!
     */
    {
        uint32_t jid_sub = 0u;
        struct xring_npu_job_info qinfo;
        CHECK(xring_npu_job_submit(sess, &sreq, &jid_sub) == 0);
        pthread_mutex_lock(&w.mu);
        w.arm_launch_pause = false;
        w.arm_submit_rsp_pause = true;
        w.in_submit_rsp = false;
        w.release_submit_rsp = false;
        w.last_write_was_submit = false;
        w.cancel_task_write_calls = 0u;
        pthread_mutex_unlock(&w.mu);

        memset(&earg, 0, sizeof(earg));
        earg.sess = sess;
        earg.job_id = jid_sub;
        CHECK(pthread_create(&th, NULL, p1_18_exec_thread, &earg) == 0);

        pthread_mutex_lock(&w.mu);
        clock_gettime(CLOCK_REALTIME, &dl);
        dl.tv_sec += 3;
        while (!w.in_submit_rsp) {
            if (pthread_cond_timedwait(&w.cv, &w.mu, &dl) == ETIMEDOUT)
                break;
        }
        CHECK(w.in_submit_rsp);
        pthread_mutex_unlock(&w.mu);

        /* Concurrent cancel during SUBMIT_TASK response window -> registers CANCEL_REQUESTED */
        CHECK(xring_npu_job_cancel(sess, jid_sub) == 0);
        CHECK(xring_npu_job_query(sess, jid_sub, &qinfo) == 0 &&
              qinfo.cancel_state == XRING_NPU_CANCEL_REQUESTED && !qinfo.hw_submitted);

        /* Inject CANCEL_TASK short-write and release SUBMIT_TASK response */
        pthread_mutex_lock(&mock.lock);
        mock.inject_short_write_cmd = XRING_NPU_RPMSG_CMD_CANCEL_TASK;
        pthread_mutex_unlock(&mock.lock);

        pthread_mutex_lock(&w.mu);
        w.release_submit_rsp = true;
        pthread_cond_broadcast(&w.cv);
        pthread_mutex_unlock(&w.mu);

        CHECK(pthread_join(th, NULL) == 0);
        CHECK(earg.rc == -EIO);
        CHECK(earg.jinfo.state == XRING_NPU_JOB_FAILED);
        CHECK(earg.jinfo.status_err == -EIO);
        CHECK(earg.jinfo.cancel_state == XRING_NPU_CANCEL_FAILED_RETRYABLE);
        CHECK(earg.jinfo.cancel_err == -EIO);
        CHECK(earg.jinfo.hw_submitted);
        CHECK(xring_npu_job_query(sess, jid_sub, &qinfo) == 0 &&
              qinfo.cancel_state == XRING_NPU_CANCEL_FAILED_RETRYABLE && qinfo.hw_submitted);

        /* Clear fault and retry cancel -> confirms hardware CANCEL_TASK and clears hw_submitted */
        pthread_mutex_lock(&mock.lock);
        mock.inject_short_write_cmd = 0u;
        pthread_mutex_unlock(&mock.lock);
        CHECK(xring_npu_job_cancel(sess, jid_sub) == 0);
        CHECK(xring_npu_job_query(sess, jid_sub, &qinfo) == 0 &&
              qinfo.cancel_state == XRING_NPU_CANCEL_CONFIRMED &&
              qinfo.cancel_err == 0 && !qinfo.hw_submitted);
        CHECK(xring_npu_job_cancel(sess, jid_sub) == -EALREADY);
        CHECK(xring_npu_job_reap(sess, jid_sub) == 0);
    }

    /*
     * (d) B4 (P1-18): Batch cancel_all first CANCEL_TASK failure -> second cancel_all retries & succeeds!
     */
    {
        uint32_t jid_batch = 0u;
        uint32_t cancelled_cnt = 0u;
        struct xring_npu_job_info qinfo;
        CHECK(xring_npu_job_submit(sess, &sreq, &jid_batch) == 0);
        pthread_mutex_lock(&w.mu);
        w.arm_submit_rsp_pause = false;
        w.arm_launch_pause = true;
        w.entered_launch = false;
        w.release_launch = false;
        w.cancel_task_write_calls = 0u;
        pthread_mutex_unlock(&w.mu);

        memset(&earg, 0, sizeof(earg));
        earg.sess = sess;
        earg.job_id = jid_batch;
        CHECK(pthread_create(&th, NULL, p1_18_exec_thread, &earg) == 0);

        pthread_mutex_lock(&w.mu);
        clock_gettime(CLOCK_REALTIME, &dl);
        dl.tv_sec += 3;
        while (!w.entered_launch) {
            if (pthread_cond_timedwait(&w.cv, &w.mu, &dl) == ETIMEDOUT)
                break;
        }
        CHECK(w.entered_launch);
        pthread_mutex_unlock(&w.mu);

        /* 1st cancel_all fails with CANCEL_TASK short-write -> stays CANCEL_FAILED_RETRYABLE */
        pthread_mutex_lock(&mock.lock);
        mock.inject_short_write_cmd = XRING_NPU_RPMSG_CMD_CANCEL_TASK;
        pthread_mutex_unlock(&mock.lock);
        CHECK(xring_npu_job_cancel_all(sess, &cancelled_cnt) == -EIO && cancelled_cnt == 0u);
        CHECK(xring_npu_job_query(sess, jid_batch, &qinfo) == 0 &&
              qinfo.cancel_state == XRING_NPU_CANCEL_FAILED_RETRYABLE &&
              qinfo.cancel_err == -EIO && qinfo.hw_submitted);

        /* Clear fault -> 2nd cancel_all retries the failed job and succeeds! */
        pthread_mutex_lock(&mock.lock);
        mock.inject_short_write_cmd = 0u;
        pthread_mutex_unlock(&mock.lock);
        CHECK(xring_npu_job_cancel_all(sess, &cancelled_cnt) == 0 && cancelled_cnt == 1u);
        CHECK(xring_npu_job_query(sess, jid_batch, &qinfo) == 0 &&
              qinfo.cancel_state == XRING_NPU_CANCEL_CONFIRMED &&
              qinfo.cancel_err == 0 && !qinfo.hw_submitted);
        /* 3rd cancel_all sees already CONFIRMED -> 0 retries */
        CHECK(xring_npu_job_cancel_all(sess, &cancelled_cnt) == 0 && cancelled_cnt == 0u);

        pthread_mutex_lock(&w.mu);
        CHECK(w.cancel_task_write_calls == 2u);
        w.release_launch = true;
        pthread_cond_broadcast(&w.cv);
        pthread_mutex_unlock(&w.mu);

        CHECK(pthread_join(th, NULL) == 0);
        CHECK(earg.rc < 0 && earg.jinfo.state == XRING_NPU_JOB_CANCELLED);
        CHECK(xring_npu_job_reap(sess, jid_batch) == 0);
    }

    CHECK(mock.cancel_msg_count == 0u);
    CHECK(xring_npu_session_probe_info(sess, &dinfo) == 0 &&
          dinfo.jobs_completed == 1u && dinfo.jobs_cancelled == 3u && dinfo.inflight_jobs == 0u);

    CHECK(xring_npu_buf_unmap(sess, bi.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess, bo.handle) == 0);
    CHECK(xring_npu_dmabuf_free(sess, &dbi) == 0);
    CHECK(xring_npu_dmabuf_free(sess, &dbo) == 0);
    CHECK(xring_npu_model_unload(sess, mh) == 0);
    CHECK(xring_npu_session_destroy(sess) == 0);
    CHECK(mock.open_fd_count == 0u && !mock.powered_on);
    pthread_cond_destroy(&w.cv);
    pthread_mutex_destroy(&w.mu);
    xring_npu_mock_dev_destroy(&mock);
}

struct p1_19_wrap_ctx {
    struct xring_npu_mock_dev *mock;
    struct xring_npu_dev_ops   base;
    pthread_mutex_t            mu;
    pthread_cond_t             cv;
    bool                       arm_boot_pause;
    bool                       in_boot;
    bool                       release_boot;
};

static int p1_19_open(void *raw, const char *path, int flags)
{
    struct p1_19_wrap_ctx *w = (struct p1_19_wrap_ctx *)raw;
    return w->base.open_fn(w->mock, path, flags);
}

static int p1_19_close(void *raw, int fd)
{
    struct p1_19_wrap_ctx *w = (struct p1_19_wrap_ctx *)raw;
    return w->base.close_fn(w->mock, fd);
}

static int p1_19_ioctl(void *raw, int fd, uint32_t req, void *arg)
{
    struct p1_19_wrap_ctx *w = (struct p1_19_wrap_ctx *)raw;
    if (req == XRING_NPU_IOC_HDEV_BOOT) {
        pthread_mutex_lock(&w->mu);
        if (w->arm_boot_pause) {
            struct timespec dl;
            w->in_boot = true;
            pthread_cond_broadcast(&w->cv);
            clock_gettime(CLOCK_REALTIME, &dl);
            dl.tv_sec += 3;
            while (!w->release_boot) {
                if (pthread_cond_timedwait(&w->cv, &w->mu, &dl) == ETIMEDOUT)
                    break;
            }
        }
        pthread_mutex_unlock(&w->mu);
    }
    return w->base.ioctl_fn(w->mock, fd, req, arg);
}

static int64_t p1_19_read(void *raw, int fd, void *buf, size_t len)
{
    struct p1_19_wrap_ctx *w = (struct p1_19_wrap_ctx *)raw;
    return w->base.read_fn(w->mock, fd, buf, len);
}

static int64_t p1_19_write(void *raw, int fd, const void *buf, size_t len)
{
    struct p1_19_wrap_ctx *w = (struct p1_19_wrap_ctx *)raw;
    return w->base.write_fn(w->mock, fd, buf, len);
}

static uint64_t p1_19_now_ms(void *raw)
{
    struct p1_19_wrap_ctx *w = (struct p1_19_wrap_ctx *)raw;
    return w->base.now_ms_fn(w->mock);
}

static void p1_19_sleep_us(void *raw, uint32_t us)
{
    struct p1_19_wrap_ctx *w = (struct p1_19_wrap_ctx *)raw;
    w->base.sleep_us_fn(w->mock, us);
}

static void *p1_19_mmap(void *raw, int fd, size_t len)
{
    struct p1_19_wrap_ctx *w = (struct p1_19_wrap_ctx *)raw;
    return w->base.mmap_fn(w->mock, fd, len);
}

static int p1_19_munmap(void *raw, void *addr, size_t len)
{
    struct p1_19_wrap_ctx *w = (struct p1_19_wrap_ctx *)raw;
    return w->base.munmap_fn(w->mock, addr, len);
}

static int p1_19_backing_id(void *raw, int fd, uint64_t *out_dev, uint64_t *out_ino)
{
    struct p1_19_wrap_ctx *w = (struct p1_19_wrap_ctx *)raw;
    return w->base.backing_id_fn(w->mock, fd, out_dev, out_ino);
}

struct p1_19_entry_sync {
    pthread_barrier_t at_entry;
    pthread_barrier_t after_close;
    atomic_uint       armed_once;
};

static void p1_19_prepare_entry_barrier_hook(void *raw)
{
    struct p1_19_entry_sync *s = (struct p1_19_entry_sync *)raw;
    if (atomic_exchange_explicit(&s->armed_once, 0u, memory_order_acq_rel) == 1u) {
        (void)pthread_barrier_wait(&s->at_entry);
        (void)pthread_barrier_wait(&s->after_close);
    }
}

struct p1_19_prep_arg {
    struct xring_npu_nnrt_device          *dev;
    const uint8_t                         *nbg;
    size_t                                 nbg_len;
    struct xring_npu_nnrt_prepared_model  *pm;
    int                                    rc;
};

struct p1_19_close_arg {
    struct xring_npu_nnrt_device *dev;
    int                           rc;
};

static void *p1_19_prep_thread(void *raw)
{
    struct p1_19_prep_arg *a = (struct p1_19_prep_arg *)raw;
    a->rc = xring_npu_nnrt_prepare_from_cache(a->dev, a->nbg, a->nbg_len, NULL, &a->pm);
    return NULL;
}

static void *p1_19_close_thread(void *raw)
{
    struct p1_19_close_arg *a = (struct p1_19_close_arg *)raw;
    a->rc = xring_npu_nnrt_device_close(a->dev);
    return NULL;
}

static void test_p1_19_nnrt_prepare_close_drain_barrier(void)
{
    uint8_t *nbg = NULL;
    size_t nbg_len = 0u;
    uint32_t round;

    make_exec_vpmn_nbg_io(2u, 262144u, 1u, 1u, XRING_NPU_FMT_UINT8, 8u, 8u, false, &nbg, &nbg_len);

    /*
     * Phase 1 (B5 / P1-19): Deterministic entry-window UAF regression (ZERO fixed sleep,
     * ZERO helper QUERY_TEMP thread)!
     * Thread P passes all parameter checks inside xring_npu_nnrt_prepare_from_cache()
     * and halts on pthread_barrier BEFORE nnrt_dev_enter_op(dev); main thread then runs
     * xring_npu_nnrt_device_close(dev) to FULL completion + free(dev) with active_ops==0;
     * finally Thread P resumes with the freed pointer and MUST fail -ENODEV with 0 UAF / 0 race!
     */
    for (round = 0u; round < 24u; round++) {
        struct xring_npu_mock_dev mock;
        struct xring_npu_dev_ops mops;
        struct xring_npu_session_cfg scfg;
        struct xring_npu_nnrt_device *dev = NULL;
        struct xring_npu_nnrt_caps caps;
        struct p1_19_entry_sync esync;
        struct p1_19_prep_arg parg;
        pthread_t th_p;

        CHECK(xring_npu_mock_dev_init(&mock) == 0);
        xring_npu_mock_dev_ops(&mock, &mops);
        memset(&scfg, 0, sizeof(scfg));
        scfg.ops = &mops;
        CHECK(xring_npu_nnrt_device_open(&scfg, &dev) == 0);

        CHECK(pthread_barrier_init(&esync.at_entry, NULL, 2u) == 0);
        CHECK(pthread_barrier_init(&esync.after_close, NULL, 2u) == 0);
        atomic_init(&esync.armed_once, 1u);
        xring_npu_nnrt_test_set_prepare_entry_hook(p1_19_prepare_entry_barrier_hook, &esync);

        memset(&parg, 0, sizeof(parg));
        parg.dev = dev;
        parg.nbg = nbg;
        parg.nbg_len = nbg_len;
        CHECK(pthread_create(&th_p, NULL, p1_19_prep_thread, &parg) == 0);

        /* Synchronize deterministically: Thread P is past param checks, pre-enter_op */
        (void)pthread_barrier_wait(&esync.at_entry);

        /* Close & free(dev) completely while active_ops == 0 && prepared_count == 0 */
        CHECK(xring_npu_nnrt_device_close(dev) == 0);
        CHECK(mock.open_fd_count == 0u && !mock.powered_on);

        /* Release Thread P onto the freed dev handle -> process-static registry rejects -ENODEV (0 UAF) */
        (void)pthread_barrier_wait(&esync.after_close);
        CHECK(pthread_join(th_p, NULL) == 0);
        CHECK(parg.rc == -ENODEV && parg.pm == NULL);

        /* Stale closed handle on other public entry points also safely fails closed with 0 UAF */
        CHECK(xring_npu_nnrt_device_session(dev) == NULL);
        CHECK(xring_npu_nnrt_device_close(dev) == -ENODEV);
        memset(&caps, 0, sizeof(caps));
        CHECK(xring_npu_nnrt_query_caps(dev, &caps) == 0 &&
              caps.device_status == XRING_NPU_NNRT_STATUS_OFFLINE);

        xring_npu_nnrt_test_set_prepare_entry_hook(NULL, NULL);
        CHECK(pthread_barrier_destroy(&esync.after_close) == 0);
        CHECK(pthread_barrier_destroy(&esync.at_entry) == 0);
        xring_npu_mock_dev_destroy(&mock);
    }

    /*
     * Phase 2 (B5 / P1-19): Deterministic in-flight prepare_from_cache drain barrier
     * (pauses prepare directly inside HDEV_BOOT without any extra QUERY_TEMP thread or sleep).
     */
    for (round = 0u; round < 12u; round++) {
        struct xring_npu_mock_dev mock;
        struct p1_19_wrap_ctx w;
        struct xring_npu_dev_ops wops;
        struct xring_npu_session_cfg scfg;
        struct xring_npu_nnrt_device *dev = NULL;
        struct xring_npu_nnrt_prepared_model *pm_busy = NULL;
        struct xring_npu_nnrt_prepared_model *pm_after = NULL;
        struct xring_npu_nnrt_caps c_caps;
        struct p1_19_prep_arg parg;
        struct p1_19_close_arg carg;
        pthread_t th_p, th_c;
        struct timespec dl;
        uint32_t spins;

        CHECK(xring_npu_mock_dev_init(&mock) == 0);
        memset(&w, 0, sizeof(w));
        w.mock = &mock;
        xring_npu_mock_dev_ops(&mock, &w.base);
        CHECK(pthread_mutex_init(&w.mu, NULL) == 0);
        CHECK(pthread_cond_init(&w.cv, NULL) == 0);

        wops.user_ctx = &w;
        wops.open_fn = p1_19_open;
        wops.close_fn = p1_19_close;
        wops.ioctl_fn = p1_19_ioctl;
        wops.read_fn = p1_19_read;
        wops.write_fn = p1_19_write;
        wops.now_ms_fn = p1_19_now_ms;
        wops.sleep_us_fn = p1_19_sleep_us;
        wops.mmap_fn = p1_19_mmap;
        wops.munmap_fn = p1_19_munmap;
        wops.backing_id_fn = p1_19_backing_id;

        memset(&scfg, 0, sizeof(scfg));
        scfg.ops = &wops;
        CHECK(xring_npu_nnrt_device_open(&scfg, &dev) == 0);

        /* Verify -EBUSY does not flip closing=true when prepared model exists */
        if (round == 0u) {
            bool released = false;
            CHECK(xring_npu_nnrt_prepare_from_cache(dev, nbg, nbg_len, NULL, &pm_busy) == 0);
            CHECK(xring_npu_nnrt_device_close(dev) == -EBUSY);
            CHECK(xring_npu_nnrt_device_session(dev) != NULL);
            CHECK(xring_npu_nnrt_prepared_destroy(pm_busy) == 0);
            CHECK(xring_npu_session_release_idle(xring_npu_nnrt_device_session(dev), true, &released) == 0);
        }

        /* Arm deterministic pause directly inside prepare_from_cache -> model_load -> HDEV_BOOT */
        pthread_mutex_lock(&w.mu);
        w.arm_boot_pause = true;
        w.in_boot = false;
        w.release_boot = false;
        pthread_mutex_unlock(&w.mu);

        memset(&parg, 0, sizeof(parg));
        parg.dev = dev;
        parg.nbg = nbg;
        parg.nbg_len = nbg_len;
        CHECK(pthread_create(&th_p, NULL, p1_19_prep_thread, &parg) == 0);

        pthread_mutex_lock(&w.mu);
        clock_gettime(CLOCK_REALTIME, &dl);
        dl.tv_sec += 3;
        while (!w.in_boot) {
            if (pthread_cond_timedwait(&w.cv, &w.mu, &dl) == ETIMEDOUT)
                break;
        }
        CHECK(w.in_boot);
        pthread_mutex_unlock(&w.mu);

        /* Launch Thread C (device_close): sets closing=true under static lock and drains active_ops */
        memset(&carg, 0, sizeof(carg));
        carg.dev = dev;
        CHECK(pthread_create(&th_c, NULL, p1_19_close_thread, &carg) == 0);

        /* Wait until closing=true is observed while dev is pinned alive by in-flight prepare */
        for (spins = 0u; spins < 500000u; spins++) {
            if (xring_npu_nnrt_device_session(dev) == NULL)
                break;
            sched_yield();
        }
        CHECK(xring_npu_nnrt_device_session(dev) == NULL);

        /* Concurrent prepare/close/query_caps while closing MUST reject atomically */
        CHECK(xring_npu_nnrt_prepare_from_cache(dev, nbg, nbg_len, NULL, &pm_after) == -ENODEV &&
              pm_after == NULL);
        CHECK(xring_npu_nnrt_device_close(dev) == -EALREADY);
        memset(&c_caps, 0, sizeof(c_caps));
        CHECK(xring_npu_nnrt_query_caps(dev, &c_caps) == 0 &&
              c_caps.device_status == XRING_NPU_NNRT_STATUS_OFFLINE);

        /* Release HDEV_BOOT: Thread P rolls back model & returns -ENODEV, Thread C destroys cleanly */
        pthread_mutex_lock(&w.mu);
        w.release_boot = true;
        pthread_cond_broadcast(&w.cv);
        pthread_mutex_unlock(&w.mu);

        CHECK(pthread_join(th_p, NULL) == 0 && parg.rc == -ENODEV && parg.pm == NULL);
        CHECK(pthread_join(th_c, NULL) == 0 && carg.rc == 0);
        CHECK(mock.open_fd_count == 0u && !mock.powered_on);

        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        xring_npu_mock_dev_destroy(&mock);
    }

    xring_npu_free(nbg);
}

static void test_p1_21_cross_session_handle_isolation(void)
{
    struct xring_npu_mock_dev mock_a, mock_b;
    struct xring_npu_dev_ops ops_a, ops_b;
    struct xring_npu_session_cfg cfg_a, cfg_b;
    struct xring_npu_session *sess_a = NULL, *sess_b = NULL;
    struct xring_npu_dmabuf dba_i, dba_o, dbb_i, dbb_o;
    struct xring_npu_buf_info ba_i, ba_o, bb_i, bb_o, qinfo;
    struct xring_npu_nbg_info minfo;
    struct xring_npu_tensor_binding tin, tout;
    struct xring_npu_submit_req sreq;
    struct xring_npu_job_info jinfo;
    uint8_t *nbg = NULL;
    size_t nbg_len = 0u;
    uint32_t mh_a = 0u, mh_b = 0u, jid_a = 0u, jid_b = 0u;

    CHECK(xring_npu_mock_dev_init(&mock_a) == 0);
    CHECK(xring_npu_mock_dev_init(&mock_b) == 0);
    xring_npu_mock_dev_ops(&mock_a, &ops_a);
    xring_npu_mock_dev_ops(&mock_b, &ops_b);
    memset(&cfg_a, 0, sizeof(cfg_a));
    memset(&cfg_b, 0, sizeof(cfg_b));
    cfg_a.ops = &ops_a;
    cfg_b.ops = &ops_b;
    CHECK(xring_npu_session_create(&cfg_a, &sess_a) == 0);
    CHECK(xring_npu_session_create(&cfg_b, &sess_b) == 0);
    CHECK(xring_npu_session_id(sess_a) != 0u && xring_npu_session_id(sess_b) != 0u);
    CHECK(xring_npu_session_id(sess_a) != xring_npu_session_id(sess_b));
    CHECK(xring_npu_session_is_mock(sess_a) && xring_npu_session_is_mock(sess_b));

    make_exec_vpmn_nbg_io(2u, 262144u, 1u, 1u, XRING_NPU_FMT_UINT8, 8u, 8u, false, &nbg, &nbg_len);
    CHECK(xring_npu_model_load(sess_a, nbg, nbg_len, NULL, &mh_a, NULL) == 0);
    CHECK(xring_npu_model_load(sess_b, nbg, nbg_len, NULL, &mh_b, NULL) == 0);
    CHECK(mh_a != mh_b);
    xring_npu_free(nbg);

    CHECK(xring_npu_dmabuf_alloc(sess_a, 4096u, &dba_i) == 0);
    CHECK(xring_npu_dmabuf_alloc(sess_a, 4096u, &dba_o) == 0);
    CHECK(xring_npu_dmabuf_alloc(sess_b, 4096u, &dbb_i) == 0);
    CHECK(xring_npu_dmabuf_alloc(sess_b, 4096u, &dbb_o) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess_a, dba_i.fd, dba_i.size, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ, true, &ba_i) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess_a, dba_o.fd, dba_o.size, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_WRITE, true, &ba_o) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess_b, dbb_i.fd, dbb_i.size, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ, true, &bb_i) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess_b, dbb_o.fd, dbb_o.size, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_WRITE, true, &bb_o) == 0);
    CHECK(ba_i.handle != bb_i.handle && ba_o.handle != bb_o.handle);

    /* Cross-session buffer/model/job handle operations MUST fail -ENOENT */
    CHECK(xring_npu_buf_query(sess_a, bb_i.handle, &qinfo) == -ENOENT);
    CHECK(xring_npu_buf_unmap(sess_a, bb_i.handle) == -ENOENT);
    CHECK(xring_npu_model_query(sess_a, mh_b, &minfo) == -ENOENT);
    CHECK(xring_npu_model_unload(sess_a, mh_b) == -ENOENT);

    tin = (struct xring_npu_tensor_binding){ bb_i.handle, 0u, 64u };
    tout = (struct xring_npu_tensor_binding){ ba_o.handle, 0u, 64u };
    memset(&sreq, 0, sizeof(sreq));
    sreq.model_handle = mh_a;
    sreq.perf_level = XRING_NPU_PERF_BALANCED;
    sreq.num_inputs = 1u; sreq.num_outputs = 1u;
    sreq.inputs = &tin; sreq.outputs = &tout;
    CHECK(xring_npu_job_submit(sess_a, &sreq, &jid_a) == -ENOENT);

    tin.buf_handle = ba_i.handle;
    sreq.model_handle = mh_b;
    CHECK(xring_npu_job_submit(sess_a, &sreq, &jid_a) == -ENOENT);

    sreq.model_handle = mh_b;
    tin.buf_handle = bb_i.handle;
    tout.buf_handle = bb_o.handle;
    CHECK(xring_npu_job_submit(sess_b, &sreq, &jid_b) == 0);
    CHECK(xring_npu_job_query(sess_a, jid_b, &jinfo) == -ENOENT);
    CHECK(xring_npu_job_cancel(sess_a, jid_b) == -ENOENT);
    CHECK(xring_npu_job_execute_one(sess_a, jid_b, &jinfo) == -ENOENT);
    CHECK(xring_npu_job_reap(sess_a, jid_b) == -ENOENT);
    CHECK(xring_npu_job_cancel(sess_b, jid_b) == 0 && xring_npu_job_reap(sess_b, jid_b) == 0);

    CHECK(xring_npu_buf_unmap(sess_a, ba_i.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess_a, ba_o.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess_b, bb_i.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess_b, bb_o.handle) == 0);
    CHECK(xring_npu_dmabuf_free(sess_a, &dba_i) == 0);
    CHECK(xring_npu_dmabuf_free(sess_a, &dba_o) == 0);
    CHECK(xring_npu_dmabuf_free(sess_b, &dbb_i) == 0);
    CHECK(xring_npu_dmabuf_free(sess_b, &dbb_o) == 0);
    CHECK(xring_npu_model_unload(sess_a, mh_a) == 0);
    CHECK(xring_npu_model_unload(sess_b, mh_b) == 0);
    CHECK(xring_npu_session_destroy(sess_a) == 0);
    CHECK(xring_npu_session_destroy(sess_b) == 0);
    CHECK(mock_a.open_fd_count == 0u && mock_b.open_fd_count == 0u);
    xring_npu_mock_dev_destroy(&mock_a);
    xring_npu_mock_dev_destroy(&mock_b);

    /*
     * (b) B6 (P1-21): 16-bit tag wraparound collision immunity (keep Session #1 alive,
     * cycle 65,535 create/destroy operations across wraparound boundary, assert new session
     * skips Session #1's live tag and has ZERO handle collision) + tag pool exhaustion (-ENOSPC).
     */
    {
        struct xring_npu_mock_dev m1, mw;
        struct xring_npu_dev_ops o1, ow;
        struct xring_npu_session_cfg c1, cw;
        struct xring_npu_session *s1 = NULL, *sw = NULL;
        struct xring_npu_dmabuf d1, dw;
        struct xring_npu_buf_info b1, bw, bq;
        uint8_t *nbg_w = NULL;
        size_t nbg_w_len = 0u;
        uint32_t m1_h = 0u, mw_h = 0u;
        uint16_t tag1;
        uint32_t step;

        CHECK(xring_npu_mock_dev_init(&m1) == 0);
        CHECK(xring_npu_mock_dev_init(&mw) == 0);
        xring_npu_mock_dev_ops(&m1, &o1);
        xring_npu_mock_dev_ops(&mw, &ow);
        memset(&c1, 0, sizeof(c1));
        memset(&cw, 0, sizeof(cw));
        c1.ops = &o1;
        cw.ops = &ow;

        CHECK(xring_npu_session_create(&c1, &s1) == 0);
        make_exec_vpmn_nbg_io(2u, 262144u, 1u, 1u, XRING_NPU_FMT_UINT8, 8u, 8u, false, &nbg_w, &nbg_w_len);
        CHECK(xring_npu_model_load(s1, nbg_w, nbg_w_len, NULL, &m1_h, NULL) == 0);
        CHECK(xring_npu_dmabuf_alloc(s1, 4096u, &d1) == 0);
        CHECK(xring_npu_buf_map_dmabuf(s1, d1.fd, d1.size, XRING_NPU_MAP_FLAG_ALL,
                                       XRING_NPU_IOMMU_READ, true, &b1) == 0);
        tag1 = (uint16_t)(b1.handle >> 16);
        CHECK(tag1 != 0u && (uint16_t)(m1_h >> 16) == tag1);

        /* Cycle 65,535 create/destroy calls to cross the 16-bit tag wraparound boundary */
        for (step = 0u; step < 65535u; step++) {
            struct xring_npu_session *tmp = NULL;
            if (xring_npu_session_create(&cw, &tmp) != 0 || tmp == NULL ||
                xring_npu_session_destroy(tmp) != 0) {
                CHECK(false);
                break;
            }
        }

        /* New live session MUST skip live tag1 (zero handle collision across wraparound) */
        CHECK(xring_npu_session_create(&cw, &sw) == 0);
        CHECK(xring_npu_model_load(sw, nbg_w, nbg_w_len, NULL, &mw_h, NULL) == 0);
        CHECK(xring_npu_dmabuf_alloc(sw, 4096u, &dw) == 0);
        CHECK(xring_npu_buf_map_dmabuf(sw, dw.fd, dw.size, XRING_NPU_MAP_FLAG_ALL,
                                       XRING_NPU_IOMMU_READ, true, &bw) == 0);
        CHECK((uint16_t)(bw.handle >> 16) != tag1);
        CHECK(bw.handle != b1.handle && mw_h != m1_h);
        CHECK(xring_npu_buf_query(s1, bw.handle, &bq) == -ENOENT);
        CHECK(xring_npu_buf_query(sw, b1.handle, &bq) == -ENOENT);
        CHECK(xring_npu_model_query(s1, mw_h, &minfo) == -ENOENT);
        CHECK(xring_npu_model_query(sw, m1_h, &minfo) == -ENOENT);

        /* Exhaustion test: reserve all remaining tags except 4, allocate all 4, 5th MUST return -ENOSPC */
        {
            struct xring_npu_session *pool[4] = { NULL, NULL, NULL, NULL };
            struct xring_npu_session *over = (struct xring_npu_session *)(uintptr_t)0x1u;
            struct xring_npu_session *reused = NULL;
            uint32_t k;

            CHECK(xring_npu_test_tag_pool_fill_except(4u) == 4);
            for (k = 0u; k < 4u; k++)
                CHECK(xring_npu_session_create(&cw, &pool[k]) == 0 && pool[k] != NULL);
            CHECK(xring_npu_session_create(&cw, &over) == -ENOSPC && over == NULL);

            /* Destroying 1 session returns its tag to the bitmap -> next create succeeds, then -ENOSPC */
            CHECK(xring_npu_session_destroy(pool[1]) == 0);
            pool[1] = NULL;
            CHECK(xring_npu_session_create(&cw, &reused) == 0 && reused != NULL);
            CHECK(xring_npu_session_create(&cw, &over) == -ENOSPC && over == NULL);

            CHECK(xring_npu_session_destroy(reused) == 0);
            for (k = 0u; k < 4u; k++) {
                if (pool[k])
                    CHECK(xring_npu_session_destroy(pool[k]) == 0);
            }
            xring_npu_test_tag_pool_restore();
        }

        CHECK(xring_npu_buf_unmap(s1, b1.handle) == 0);
        CHECK(xring_npu_buf_unmap(sw, bw.handle) == 0);
        CHECK(xring_npu_dmabuf_free(s1, &d1) == 0);
        CHECK(xring_npu_dmabuf_free(sw, &dw) == 0);
        CHECK(xring_npu_model_unload(s1, m1_h) == 0);
        CHECK(xring_npu_model_unload(sw, mw_h) == 0);
        CHECK(xring_npu_session_destroy(s1) == 0);
        CHECK(xring_npu_session_destroy(sw) == 0);
        xring_npu_free(nbg_w);
        CHECK(m1.open_fd_count == 0u && mw.open_fd_count == 0u);
        xring_npu_mock_dev_destroy(&m1);
        xring_npu_mock_dev_destroy(&mw);
    }
}

static void test_p1_23_cross_fd_dup_backing_alias(void)
{
    struct xring_npu_mock_dev mock;
    struct xring_npu_dev_ops mops;
    struct xring_npu_session_cfg scfg;
    struct xring_npu_session *sess = NULL;
    struct xring_npu_dmabuf db, db_sep;
    int32_t dup_mock_fd = -1;
    struct xring_npu_buf_info b1, b2, b_sep;
    uint64_t dev1 = 0u, ino1 = 0u, dev2 = 0u, ino2 = 0u, dev_s = 0u, ino_s = 0u;
    uint8_t *nbg11 = NULL, *nbg12 = NULL, *nbg21 = NULL;
    size_t len11 = 0u, len12 = 0u, len21 = 0u;
    uint32_t mh11 = 0u, mh12 = 0u, mh21 = 0u, jid = 0u;
    struct xring_npu_tensor_binding ins[2], outs[2];
    struct xring_npu_submit_req sreq;
    struct xring_npu_job_info jinfo;
    int pfd[2] = { -1, -1 };
    int os_dup_fd = -1;

    CHECK(xring_npu_mock_dev_init(&mock) == 0);
    xring_npu_mock_dev_ops(&mock, &mops);
    memset(&scfg, 0, sizeof(scfg));
    scfg.ops = &mops;
    CHECK(xring_npu_session_create(&scfg, &sess) == 0);

    make_exec_vpmn_nbg_io(2u, 262144u, 1u, 1u, XRING_NPU_FMT_UINT8, 8u, 8u, false, &nbg11, &len11);
    make_exec_vpmn_nbg_io(2u, 262144u, 1u, 2u, XRING_NPU_FMT_UINT8, 8u, 8u, false, &nbg12, &len12);
    make_exec_vpmn_nbg_io(2u, 262144u, 2u, 1u, XRING_NPU_FMT_UINT8, 8u, 8u, false, &nbg21, &len21);
    CHECK(xring_npu_model_load(sess, nbg11, len11, NULL, &mh11, NULL) == 0);
    CHECK(xring_npu_model_load(sess, nbg12, len12, NULL, &mh12, NULL) == 0);
    CHECK(xring_npu_model_load(sess, nbg21, len21, NULL, &mh21, NULL) == 0);
    xring_npu_free(nbg11);
    xring_npu_free(nbg12);
    xring_npu_free(nbg21);

    /* (a) Mock DMA-BUF dup() generates distinct fd, handle, VIP-DA, MCU-DA on SAME backing */
    CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &db) == 0);
    CHECK(xring_npu_dmabuf_alloc(sess, 4096u, &db_sep) == 0);
    CHECK(xring_npu_mock_dev_dup_dmabuf(&mock, db.fd, &dup_mock_fd) == 0);
    CHECK(dup_mock_fd >= 0 && dup_mock_fd != db.fd);

    CHECK(xring_npu_buf_map_dmabuf(sess, db.fd, db.size, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, true, &b1) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, dup_mock_fd, db.size, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, true, &b2) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, db_sep.fd, db_sep.size, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, true, &b_sep) == 0);
    test_dmabuf_write_sync_pair(sess, db.fd);
    test_dmabuf_write_sync_pair(sess, dup_mock_fd);
    test_dmabuf_write_sync_pair(sess, db_sep.fd);
    CHECK(b1.handle != b2.handle && b1.fd != b2.fd && b1.vip_da != b2.vip_da && b1.mcu_da != b2.mcu_da);
    CHECK(xring_npu_buf_backing_id(sess, b1.handle, &dev1, &ino1) == 0);
    CHECK(xring_npu_buf_backing_id(sess, b2.handle, &dev2, &ino2) == 0);
    CHECK(xring_npu_buf_backing_id(sess, b_sep.handle, &dev_s, &ino_s) == 0);
    CHECK(dev1 == dev2 && ino1 == ino2 && ino1 != ino_s);

    /* R/W overlapping across dup fds -> -EADDRINUSE */
    ins[0] = (struct xring_npu_tensor_binding){ b1.handle, 0u, 64u };
    outs[0] = (struct xring_npu_tensor_binding){ b2.handle, 0u, 64u };
    memset(&sreq, 0, sizeof(sreq));
    sreq.model_handle = mh11;
    sreq.perf_level = XRING_NPU_PERF_BALANCED;
    sreq.num_inputs = 1u; sreq.num_outputs = 1u;
    sreq.inputs = ins; sreq.outputs = outs;
    CHECK(xring_npu_job_submit(sess, &sreq, &jid) == -EADDRINUSE);

    /* Partial overlap [0, 64) vs [63, 64) across dup fds -> -EADDRINUSE */
    outs[0].offset = 63u;
    CHECK(xring_npu_job_submit(sess, &sreq, &jid) == -EADDRINUSE);

    /* W/W overlapping across dup fds -> -EADDRINUSE */
    ins[0] = (struct xring_npu_tensor_binding){ b_sep.handle, 0u, 64u };
    outs[0] = (struct xring_npu_tensor_binding){ b1.handle, 0u, 64u };
    outs[1] = (struct xring_npu_tensor_binding){ b2.handle, 0u, 64u };
    sreq.model_handle = mh12;
    sreq.num_inputs = 1u; sreq.num_outputs = 2u;
    CHECK(xring_npu_job_submit(sess, &sreq, &jid) == -EADDRINUSE);

    /* Disjoint slices [0, 64) and [64, 64) on dup fds -> ALLOWED and executes */
    ins[0] = (struct xring_npu_tensor_binding){ b1.handle, 0u, 64u };
    outs[0] = (struct xring_npu_tensor_binding){ b2.handle, 64u, 64u };
    sreq.model_handle = mh11;
    sreq.num_inputs = 1u; sreq.num_outputs = 1u;
    CHECK(xring_npu_job_run_sync(sess, &sreq, &jinfo) == 0 && jinfo.state == XRING_NPU_JOB_COMPLETED);

    /* R/R shared inputs across dup fds -> ALLOWED and executes */
    ins[0] = (struct xring_npu_tensor_binding){ b1.handle, 0u, 64u };
    ins[1] = (struct xring_npu_tensor_binding){ b2.handle, 0u, 64u };
    outs[0] = (struct xring_npu_tensor_binding){ b_sep.handle, 0u, 64u };
    sreq.model_handle = mh21;
    sreq.num_inputs = 2u; sreq.num_outputs = 1u;
    CHECK(xring_npu_job_run_sync(sess, &sreq, &jinfo) == 0 && jinfo.state == XRING_NPU_JOB_COMPLETED);

    CHECK(xring_npu_buf_unmap(sess, b1.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess, b2.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess, b_sep.handle) == 0);
    CHECK(mops.close_fn(&mock, dup_mock_fd) == 0);
    CHECK(xring_npu_dmabuf_free(sess, &db) == 0);
    CHECK(xring_npu_dmabuf_free(sess, &db_sep) == 0);

    /* (b) Real OS pipe() + dup() backing identity via fstat(st_dev, st_ino) */
    CHECK(pipe(pfd) == 0);
    os_dup_fd = dup(pfd[0]);
    CHECK(os_dup_fd >= 0 && os_dup_fd != pfd[0]);
    CHECK(xring_npu_buf_map_dmabuf(sess, pfd[0], 4096u, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, true, &b1) == 0);
    CHECK(xring_npu_buf_map_dmabuf(sess, os_dup_fd, 4096u, XRING_NPU_MAP_FLAG_ALL,
                                   XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE, true, &b2) == 0);
    CHECK(xring_npu_buf_backing_id(sess, b1.handle, &dev1, &ino1) == 0);
    CHECK(xring_npu_buf_backing_id(sess, b2.handle, &dev2, &ino2) == 0);
    CHECK(dev1 == dev2 && ino1 == ino2 && ino1 != 0u);

    ins[0] = (struct xring_npu_tensor_binding){ b1.handle, 0u, 64u };
    outs[0] = (struct xring_npu_tensor_binding){ b2.handle, 0u, 64u };
    sreq.model_handle = mh11;
    sreq.num_inputs = 1u; sreq.num_outputs = 1u;
    CHECK(xring_npu_job_submit(sess, &sreq, &jid) == -EADDRINUSE);

    CHECK(xring_npu_buf_unmap(sess, b1.handle) == 0);
    CHECK(xring_npu_buf_unmap(sess, b2.handle) == 0);
    CHECK(close(os_dup_fd) == 0 && close(pfd[0]) == 0 && close(pfd[1]) == 0);

    CHECK(xring_npu_model_unload(sess, mh11) == 0);
    CHECK(xring_npu_model_unload(sess, mh12) == 0);
    CHECK(xring_npu_model_unload(sess, mh21) == 0);
    CHECK(xring_npu_session_destroy(sess) == 0);
    CHECK(mock.open_fd_count == 0u && !mock.powered_on);
    xring_npu_mock_dev_destroy(&mock);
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
    test_p0_17_nnrt_real_ntd_and_mock_strict();
    test_sandbox_and_safe_file_io(tmp_dir);
    test_adversarial_regressions();
    test_rpmsg_protocol_ntd_patchio_and_faults();
    test_tsan_concurrency();
    test_tsan_hw_bundle_concurrency();
    test_vip9000_cleanroom_linker_and_exec();
    test_vip9000_adversarial_linker_and_protocol_regressions();
    test_p1_14_dmabuf_write_sync_paired_cleanup();
    test_p1_15_output_read_end_strict_error();
    test_p1_16_unmap_failure_quarantine_and_recovery();
    test_p1_17_posix_nonblock_read_monotonic_timeout();
    test_p1_18_task_cancel_unlocked_and_short_write();
    test_p1_19_nnrt_prepare_close_drain_barrier();
    test_p1_21_cross_session_handle_isolation();
    test_p1_23_cross_fd_dup_backing_alias();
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
