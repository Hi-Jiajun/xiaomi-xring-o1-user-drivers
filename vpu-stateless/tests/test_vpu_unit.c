/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * test_vpu_unit.c - L1 host 5-mode unit, ABI static-assert, concurrency
 * (TSan), and 20,000-round deterministic fuzz suite for libxring_vpu_vcmd.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_vpu.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* Verify manual LP64 ioctl numbers match host <sys/ioctl.h> macros. */
_Static_assert(XRING_VPU_IOC_GET_CMDBUF_PARAM ==
                   (uint32_t)_IOWR('v', 20, struct xring_vpu_cmdbuf_mem_param *),
               "GET_CMDBUF ioctl must match _IOWR");
_Static_assert(XRING_VPU_IOC_GET_VCMD_PARAM ==
                   (uint32_t)_IOWR('v', 24, struct xring_vpu_vcmd_config_param *),
               "GET_VCMD ioctl must match _IOWR");
_Static_assert(XRING_VPU_IOC_RESERVE_CMDBUF ==
                   (uint32_t)_IOWR('v', 25, struct xring_vpu_vcmd_exchange_param *),
               "RESERVE ioctl must match _IOWR");
_Static_assert(XRING_VPU_IOC_LINK_RUN_CMDBUF ==
                   (uint32_t)_IOWR('v', 26, uint16_t *),
               "LINK_RUN ioctl must match _IOWR");
_Static_assert(XRING_VPU_IOC_WAIT_CMDBUF ==
                   (uint32_t)_IOWR('v', 27, struct xring_vpu_vcmd_wait_cmdbuf),
               "WAIT ioctl must match _IOWR");
_Static_assert(XRING_VPU_IOC_RELEASE_CMDBUF ==
                   (uint32_t)_IOR('v', 28, uint16_t *),
               "RELEASE ioctl must match _IOR");
_Static_assert(XRING_VPU_IOC_RELEASE_OWNERS ==
                   (uint32_t)_IOWR('v', 46, unsigned long),
               "RELEASE_OWNERS ioctl must match _IOWR");
_Static_assert(XRING_VPU_IOC_RELEASE_OWNER ==
                   (uint32_t)_IOWR('v', 47, unsigned long),
               "RELEASE_OWNER ioctl must match _IOWR");
_Static_assert(XRING_VPU_VENC_IOC_WRITE_REGS ==
                   (uint32_t)_IOW('k', 54, struct xring_vpu_venc_core_reg_wr_cfg *),
               "VENC WRITE_REGS ioctl must match _IOW");

static atomic_uint g_checks = 0u;
static atomic_uint g_fails = 0u;

#define CHECK(cond)                                                          \
    do {                                                                     \
        atomic_fetch_add(&g_checks, 1u);                                     \
        if (!(cond)) {                                                       \
            atomic_fetch_add(&g_fails, 1u);                                  \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
        }                                                                    \
    } while (0)

static uint32_t xorshift32(uint32_t *state)
{
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static void test_version_and_errors(void)
{
    CHECK(strcmp(xring_vpu_version_string(), "0.1.0") == 0);
    CHECK(strcmp(xring_vpu_strerror(0), "ok") == 0);
    CHECK(strlen(xring_vpu_strerror(-EINVAL)) > 0u);
    CHECK(strlen(xring_vpu_strerror(-EIO)) > 0u);
    CHECK(strlen(xring_vpu_strerror(-ELOOP)) > 0u);
    CHECK(strlen(xring_vpu_strerror(-EOVERFLOW)) > 0u);
    CHECK(strlen(xring_vpu_strerror(-EBADMSG)) > 0u);
    CHECK(strlen(xring_vpu_strerror(-999)) > 0u);
}

static void test_vcmd_opcodes_and_errors(void)
{
    uint32_t buf[2048];
    uint32_t big_vals[1025];
    struct xring_vpu_vcmd_builder b;
    struct xring_vpu_vcmd_stats st;
    struct xring_vpu_vcmd_insn insn;
    size_t cur = 0u;
    uint32_t i;

    for (i = 0u; i < 1025u; i++)
        big_vals[i] = 0xA5000000u | i;

    /* Builder init guards. */
    CHECK(xring_vpu_vcmd_init(NULL, buf, 16u) == -EINVAL);
    CHECK(xring_vpu_vcmd_init(&b, NULL, 16u) == -EINVAL);
    CHECK(xring_vpu_vcmd_init(&b, buf, 1u) == -EINVAL);
    CHECK(xring_vpu_vcmd_init(&b, buf, 15u) == 0);
    CHECK(b.cap_words == 14u);

    /* WREG word count formula: ((cnt + 2) >> 1) << 1. */
    CHECK(xring_vpu_vcmd_wreg_words(0u) == 0u);
    CHECK(xring_vpu_vcmd_wreg_words(1u) == 2u);
    CHECK(xring_vpu_vcmd_wreg_words(2u) == 4u);
    CHECK(xring_vpu_vcmd_wreg_words(3u) == 4u);
    CHECK(xring_vpu_vcmd_wreg_words(4u) == 6u);
    CHECK(xring_vpu_vcmd_wreg_words(1023u) == 1024u);
    CHECK(xring_vpu_vcmd_wreg_words(1024u) == 1026u);
    CHECK(xring_vpu_vcmd_wreg_words(1025u) == 0u);

    /* Emit every opcode in sequence. */
    CHECK(xring_vpu_vcmd_init(&b, buf, 2048u) == 0);
    CHECK(xring_vpu_vcmd_emit_wreg1(&b, 0x0804u, 0x11223344u) == 0);
    CHECK(xring_vpu_vcmd_emit_wreg(&b, 0x0810u, big_vals, 2u, XRING_VCMD_ADDR_MODE_INC) == 0);
    CHECK(xring_vpu_vcmd_emit_wreg(&b, 0x0820u, big_vals, 3u, XRING_VCMD_ADDR_MODE_FIX) == 0);
    CHECK(xring_vpu_vcmd_emit_wreg(&b, 0x1000u, big_vals, 1024u, XRING_VCMD_ADDR_MODE_INC) == 0);
    CHECK(xring_vpu_vcmd_emit_nop(&b) == 0);
    CHECK(xring_vpu_vcmd_emit_int(&b, 0x0042u) == 0);
    CHECK(xring_vpu_vcmd_emit_stall(&b, 0u, XRING_VCMD_VCD_FRAME_RDY_INT) == 0);
    CHECK(xring_vpu_vcmd_emit_stall(&b, 1u, 0u) == 0);
    CHECK(xring_vpu_vcmd_emit_rreg(&b, 0x0800u, 16u, UINT64_C(0x0000001234567880),
                                   XRING_VCMD_ADDR_MODE_INC) == 0);
    CHECK(xring_vpu_vcmd_emit_rreg(&b, 0x0804u, 1024u, UINT64_C(0x0000002000000000),
                                   XRING_VCMD_ADDR_MODE_FIX) == 0);
    CHECK(xring_vpu_vcmd_emit_clrint(&b, XRING_VCMD_CLRINT_RW1C, 0x0804u, 0x100u) == 0);
    CHECK(xring_vpu_vcmd_emit_clrint(&b, XRING_VCMD_CLRINT_RW0C, 0x0804u, 0xFFu) == 0);
    CHECK(xring_vpu_vcmd_emit_clrint(&b, XRING_VCMD_CLRINT_RC, 0x0808u, 0u) == 0);
    CHECK(xring_vpu_vcmd_emit_end(&b) == 0);
    /* Cannot emit after END. */
    CHECK(xring_vpu_vcmd_emit_nop(&b) == -EPERM);
    CHECK(xring_vpu_vcmd_emit_end(&b) == -EPERM);

    CHECK(xring_vpu_vcmd_validate_stream(
              b.words, b.len_words,
              XRING_VCMD_VAL_REQUIRE_END | XRING_VCMD_VAL_REQUIRE_ZERO_PAD |
                  XRING_VCMD_VAL_STRICT_IOVA,
              &st) == 0);
    CHECK(st.insn_count == 14u);
    CHECK(st.wreg_count == 4u);
    CHECK(st.wreg_total_regs == 1u + 2u + 3u + 1024u);
    CHECK(st.nop_count == 1u);
    CHECK(st.int_count == 1u);
    CHECK(st.stall_count == 2u);
    CHECK(st.rreg_count == 2u);
    CHECK(st.clrint_count == 3u);
    CHECK(st.end_count == 1u);
    CHECK(st.has_terminator);

    /* Verify exact parsed 1024-reg WREG (raw len field == 0). */
    cur = 0u;
    CHECK(xring_vpu_vcmd_parse_next(b.words, b.len_words, &cur,
                                    XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) == 0);
    CHECK(insn.opcode == XRING_VCMD_OPCODE_WREG && insn.reg_count == 1u &&
          insn.wreg_data[0] == 0x11223344u);
    CHECK(xring_vpu_vcmd_parse_next(b.words, b.len_words, &cur,
                                    XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) == 0);
    CHECK(insn.reg_count == 2u && insn.word_count == 4u);
    CHECK(xring_vpu_vcmd_parse_next(b.words, b.len_words, &cur,
                                    XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) == 0);
    CHECK(insn.reg_count == 3u && insn.addr_mode == XRING_VCMD_ADDR_MODE_FIX);
    CHECK(xring_vpu_vcmd_parse_next(b.words, b.len_words, &cur,
                                    XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn) == 0);
    CHECK(insn.reg_count == 1024u && ((insn.raw_header >> 16) & 0x3FFu) == 0u);
    CHECK(insn.wreg_data[1023] == (0xA5000000u | 1023u));

    /* Non-zero pad word detection on even WREG. */
    b.words[5] = 0xDEADBEEFu;
    CHECK(xring_vpu_vcmd_validate_stream(b.words, b.len_words,
                                         XRING_VCMD_VAL_REQUIRE_ZERO_PAD, NULL) == -EBADMSG);
    b.words[5] = 0u;

    /* JMP RDY=1 and RDY=0 variants. */
    xring_vpu_vcmd_reset(&b);
    CHECK(xring_vpu_vcmd_emit_jmp(&b, 1u, 1u, 8u, UINT64_C(0x000000F012345000), 77u) == 0);
    CHECK(xring_vpu_vcmd_validate_stream(
              b.words, b.len_words,
              XRING_VCMD_VAL_REQUIRE_END | XRING_VCMD_VAL_STRICT_IOVA, &st) == 0);
    CHECK(st.jmp_count == 1u && st.has_terminator);
    cur = 0u;
    CHECK(xring_vpu_vcmd_parse_next(b.words, b.len_words, &cur,
                                    XRING_VCMD_VAL_STRICT_IOVA, &insn) == 0);
    CHECK(insn.dma_addr == UINT64_C(0x000000F012345000) && insn.jmp_next_id == 77u &&
          insn.flag_rdy == 1u && insn.flag_ie == 1u);

    /* Negative encoder checks and no-mutation invariant. */
    xring_vpu_vcmd_reset(&b);
    CHECK(xring_vpu_vcmd_emit_wreg(&b, 0x0802u, big_vals, 1u, 0u) == -EINVAL); /* unaligned */
    CHECK(xring_vpu_vcmd_emit_wreg(&b, 0x10000u, big_vals, 1u, 0u) == -EINVAL);
    CHECK(xring_vpu_vcmd_emit_wreg(&b, 0xFFFCu, big_vals, 2u, 0u) == -EINVAL); /* 16-bit wrap */
    CHECK(xring_vpu_vcmd_emit_wreg(&b, 0xFFFCu, big_vals, 2u, 1u) == 0);       /* FIX ok */
    CHECK(b.len_words == 4u);
    CHECK(xring_vpu_vcmd_emit_wreg(&b, 0x0800u, big_vals, 0u, 0u) == -EINVAL);
    CHECK(xring_vpu_vcmd_emit_wreg(&b, 0x0800u, big_vals, 1025u, 0u) == -EINVAL);
    CHECK(xring_vpu_vcmd_emit_wreg(&b, 0x0800u, big_vals, 1u, 2u) == -EINVAL);
    CHECK(xring_vpu_vcmd_emit_rreg(&b, 0x0800u, 4u, 0u, 0u) == -EINVAL);
    CHECK(xring_vpu_vcmd_emit_rreg(&b, 0x0800u, 4u, 0x1002u, 0u) == -EINVAL); /* <4B unaligned */
    CHECK(xring_vpu_vcmd_emit_rreg(&b, 0x0800u, 4u, UINT64_C(0xFFFFFFFFFFFFFFFC), 0u) == -EOVERFLOW);
    CHECK(xring_vpu_vcmd_emit_stall(&b, 0u, 0u) == -EINVAL);
    CHECK(xring_vpu_vcmd_emit_stall(&b, 2u, 1u) == -EINVAL);
    CHECK(xring_vpu_vcmd_emit_clrint(&b, 3u, 0x0804u, 1u) == -EINVAL);
    CHECK(xring_vpu_vcmd_emit_clrint(&b, 0u, 0x0802u, 1u) == -EINVAL);
    CHECK(xring_vpu_vcmd_emit_jmp(&b, 1u, 0u, 0u, 0x1000u, 1u) == -EINVAL);
    CHECK(xring_vpu_vcmd_emit_jmp(&b, 1u, 0u, 4u, 0u, 1u) == -EINVAL);
    CHECK(xring_vpu_vcmd_emit_jmp(&b, 1u, 0u, 4u, 0x1004u, 1u) == -EINVAL);
    CHECK(xring_vpu_vcmd_emit_jmp(&b, 2u, 0u, 4u, 0x1000u, 1u) == -EINVAL);
    CHECK(b.len_words == 4u);

    /* RREG 4-byte aligned destinations (e.g. +0x04, +0x0C, +0x6C) MUST be accepted! */
    CHECK(xring_vpu_vcmd_emit_rreg(&b, XRING_VCMD_REG_OFF_EXE_ID, 1u,
                                   UINT64_C(0x000000018F00006C), XRING_VCMD_ADDR_MODE_INC) == 0);
    CHECK(xring_vpu_vcmd_emit_rreg(&b, 0x0804u, 1u,
                                   UINT64_C(0x000000018F000004), XRING_VCMD_ADDR_MODE_INC) == 0);
    CHECK(xring_vpu_vcmd_emit_end(&b) == 0);
    CHECK(xring_vpu_vcmd_validate_stream(
              b.words, b.len_words,
              XRING_VCMD_VAL_REQUIRE_END | XRING_VCMD_VAL_REQUIRE_ZERO_PAD |
                  XRING_VCMD_VAL_STRICT_IOVA,
              &st) == 0);
    /* Missing v1.5.0 prologue/epilogue framing must fail verify_kernel_v150_framing. */
    CHECK(xring_vpu_vcmd_verify_kernel_v150_framing(b.words, b.len_words, true) == -EBADMSG);

    /* Trailing instruction after END rejected by BOTH validate and dump. */
    buf[0] = XRING_VCMD_OPCODE_END;
    buf[1] = 0u;
    buf[2] = XRING_VCMD_OPCODE_NOP;
    buf[3] = 0u;
    CHECK(xring_vpu_vcmd_validate_stream(buf, 4u, 0u, NULL) == -EBADMSG);
    {
        char tmp_d[256];
        CHECK(xring_vpu_vcmd_dump_stream(buf, 4u, false, tmp_d, sizeof(tmp_d), NULL) == -EBADMSG);
    }
    /* emit_reg_bank must reject terminated builder even with all-zero dirty mask. */
    {
        uint32_t zregs[4] = {0, 0, 0, 0};
        uint8_t zdirty[4] = {0, 0, 0, 0};
        CHECK(xring_vpu_vcmd_init(&b, buf, 16u) == 0);
        CHECK(xring_vpu_vcmd_emit_end(&b) == 0);
        CHECK(xring_vpu_vcmd_emit_reg_bank(&b, 0x0800u, zregs, zdirty, 4u) == -EPERM);
    }
    /* Missing END when required. */
    buf[0] = XRING_VCMD_OPCODE_NOP;
    buf[1] = 0u;
    CHECK(xring_vpu_vcmd_validate_stream(buf, 2u, XRING_VCMD_VAL_REQUIRE_END, NULL) == -EBADMSG);
    /* Odd word count / unknown opcode / truncated WREG. */
    CHECK(xring_vpu_vcmd_validate_stream(buf, 3u, 0u, NULL) == -EBADMSG);
    buf[0] = XRING_VCMD_OPCODE_M2M;
    CHECK(xring_vpu_vcmd_validate_stream(buf, 2u, 0u, NULL) == -EBADMSG);
    buf[0] = XRING_VCMD_OPCODE_WREG | (4u << 16) | 0x0800u;
    CHECK(xring_vpu_vcmd_validate_stream(buf, 4u, 0u, NULL) == -EBADMSG);

    /* Atomic rollback on ENOSPC in axife_emit and emit_reg_bank. */
    CHECK(xring_vpu_vcmd_init(&b, buf, 4u) == 0);
    CHECK(xring_vpu_axife_emit(&b, XRING_VPU_VDEC_AXIFE_OFF, false) == -ENOSPC);
    CHECK(b.len_words == 0u && b.insn_count == 0u);

    /* Dump text and JSON + ENOSPC guard. */
    CHECK(xring_vpu_vcmd_init(&b, buf, 64u) == 0);
    CHECK(xring_vpu_axife_emit(&b, XRING_VPU_VDEC_AXIFE_OFF, false) == 0);
    CHECK(xring_vpu_vcmd_emit_end(&b) == 0);
    {
        char txt[1024];
        size_t tlen = 0u;
        CHECK(xring_vpu_vcmd_dump_stream(b.words, b.len_words, false, txt, sizeof(txt), &tlen) == 0);
        CHECK(strstr(txt, "WREG") != NULL && strstr(txt, "END") != NULL);
        CHECK(xring_vpu_vcmd_dump_stream(b.words, b.len_words, true, txt, sizeof(txt), &tlen) == 0);
        CHECK(strstr(txt, "\"instructions\"") != NULL);
        CHECK(xring_vpu_vcmd_dump_stream(b.words, b.len_words, true, txt, 8u, &tlen) == -ENOSPC);
    }

    /* Opcode name coverage. */
    CHECK(strcmp(xring_vpu_vcmd_opcode_name(XRING_VCMD_OPCODE_WREG), "WREG") == 0);
    CHECK(strcmp(xring_vpu_vcmd_opcode_name(XRING_VCMD_OPCODE_CLRINT), "CLRINT") == 0);
    CHECK(strcmp(xring_vpu_vcmd_opcode_name(0u), "UNKNOWN") == 0);
}

static void test_addr64_and_axife(void)
{
    uint32_t regs[16];
    uint64_t out = 0u;
    uint32_t buf[32];
    struct xring_vpu_vcmd_builder b;

    memset(regs, 0, sizeof(regs));
    /* Full 64-bit addresses above 4 GiB must never truncate MSB! */
    CHECK(xring_vpu_addr64_encode_pair(regs, 16u, 4u, 5u,
                                       UINT64_C(0x0000000100000000), 16u, false) == 0);
    CHECK(regs[4] == 0x00000001u && regs[5] == 0x00000000u);
    CHECK(xring_vpu_addr64_decode_pair(regs, 16u, 4u, 5u, &out) == 0);
    CHECK(out == UINT64_C(0x0000000100000000));

    CHECK(xring_vpu_addr64_encode_pair(regs, 16u, 6u, 7u,
                                       UINT64_C(0xFEDCBA9876543210), 16u, false) == 0);
    CHECK(regs[6] == 0xFEDCBA98u && regs[7] == 0x76543210u);
    CHECK(xring_vpu_addr64_decode_pair(regs, 16u, 6u, 7u, &out) == 0);
    CHECK(out == UINT64_C(0xFEDCBA9876543210));

    /* Inclusive upper-boundary span validation. */
    CHECK(xring_vpu_addr64_validate(UINT64_C(0xFFFFFFFFFFFFF000), 0x1000u, 4096u, false) == 0);
    CHECK(xring_vpu_addr64_validate(UINT64_C(0xFFFFFFFFFFFFF000), 0x1001u, 4096u, false) == -EOVERFLOW);
    CHECK(xring_vpu_addr64_validate(0u, 0u, 16u, false) == -EINVAL);
    CHECK(xring_vpu_addr64_validate(0u, 0u, 16u, true) == 0);
    CHECK(xring_vpu_addr64_validate(0u, 16u, 16u, true) == -EINVAL);
    CHECK(xring_vpu_addr64_validate(0x1008u, 16u, 16u, false) == -EINVAL);
    CHECK(xring_vpu_addr64_validate(0x1000u, 16u, 12u, false) == -EINVAL); /* non-pow2 align */
    CHECK(xring_vpu_addr64_encode_pair(regs, 16u, 4u, 4u, 0x1000u, 16u, false) == -EINVAL);
    CHECK(xring_vpu_addr64_encode_pair(regs, 16u, 16u, 0u, 0x1000u, 16u, false) == -EINVAL);

    /* emit_addr64 over VCMD. */
    CHECK(xring_vpu_vcmd_init(&b, buf, 32u) == 0);
    CHECK(xring_vpu_vcmd_emit_addr64(&b, XRING_VPU_VDEC_MAIN_OFF, 64u,
                                     UINT64_C(0x0000001234567890), 16u) == 0);
    CHECK(b.len_words == 4u);
    CHECK(buf[1] == 0x00000012u && buf[2] == 0x34567890u && buf[3] == 0u);
    CHECK(xring_vpu_vcmd_emit_addr64(&b, XRING_VPU_SUBMOD_NONE, 64u, 0x1000u, 16u) == -EINVAL);

    /* AXIFE normal (4 writes) vs secure (3 writes). */
    xring_vpu_vcmd_reset(&b);
    CHECK(xring_vpu_axife_emit(&b, 0x0400u, false) == 0);
    CHECK(b.insn_count == 4u && b.len_words == 8u);
    CHECK((buf[0] & 0xFFFFu) == 0x0474u && buf[1] == 0u);
    CHECK((buf[2] & 0xFFFFu) == 0x0488u && buf[3] == 0x0Fu);
    CHECK((buf[4] & 0xFFFFu) == 0x042Cu && buf[5] == 0u);
    CHECK((buf[6] & 0xFFFFu) == 0x0428u && buf[7] == 2u);

    xring_vpu_vcmd_reset(&b);
    CHECK(xring_vpu_axife_emit(&b, 0x0400u, true) == 0);
    CHECK(b.insn_count == 3u && b.len_words == 6u);
    CHECK((buf[0] & 0xFFFFu) == 0x0474u && buf[1] == 1u);
    CHECK((buf[2] & 0xFFFFu) == 0x0488u && buf[3] == 0x0Fu);
    CHECK((buf[4] & 0xFFFFu) == 0x0428u && buf[5] == 2u);
    CHECK(xring_vpu_axife_emit(&b, XRING_VPU_SUBMOD_NONE, false) == -EINVAL);
    CHECK(xring_vpu_axife_emit(&b, 0xFFF0u, false) == -EOVERFLOW);
}

static uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void test_pp0_32regs_and_user_cfg(void)
{
    size_t tbl_cnt = 0u;
    const uint16_t *tbl = xring_vpu_pp0_swreg_table(&tbl_cnt);
    struct xring_vpu_pp0_params p;
    struct xring_vpu_pp0_params dec;
    struct xring_vpu_pp0_layout lay;
    struct xring_vpu_pp0_regblk blk;
    struct xring_vpu_ppu0_user_cfg ucfg;
    uint8_t ubytes[XRING_VPU_PPU0_USER_CFG_SIZE];
    uint32_t vbuf[128];
    struct xring_vpu_vcmd_builder b;
    size_t i;

    CHECK(tbl != NULL && tbl_cnt == 32u);
    for (i = 1u; i < tbl_cnt; i++)
        CHECK(tbl[i] > tbl[i - 1u] && tbl[i] >= 354u && tbl[i] <= 417u);

    /* Case 1: R3.7 non-128B 1440x810 NV12 cut_8bits (sb=1536, coded_h=816, size=1880064). */
    memset(&p, 0, sizeof(p));
    p.width = 1440u; p.height = 810u;
    p.format = XRING_VPU_FMT_NV12;
    p.src_bit_depth = 10u;
    p.cut_8bits = true;
    p.y_iova = UINT64_C(0x0000000240000000);
    p.c_iova = UINT64_C(0x0000000240200000);
    CHECK(xring_vpu_pp0_encode_regs(&p, &blk, &lay) == 0);
    CHECK(lay.coded_width == 1440u && lay.coded_height == 816u);
    CHECK(lay.ystride == 1536u && lay.cstride == 1536u && lay.stride_user == 1u);
    CHECK(lay.total_bytes == 1880064u);
    CHECK(xring_vpu_pp0_decode_regs(&blk, &dec) == 0);
    CHECK(dec.width == 1440u && dec.height == 810u && dec.user_ystride == 1536u &&
          dec.cut_8bits && dec.y_iova == p.y_iova && dec.c_iova == p.c_iova);

    /* Verify exact Layer A byte offsets (0x034, 0x038, 0x03c, 0x0f8, 0x114) and zero legacy pollution. */
    CHECK(xring_vpu_ppu0_user_cfg_encode(&p, &ucfg) == 0);
    CHECK(xring_vpu_ppu0_user_cfg_to_bytes(&ucfg, ubytes, sizeof(ubytes)) == 0);
    CHECK(rd_le32(ubytes + 0x034u) == 1536u);
    CHECK(rd_le32(ubytes + 0x038u) == 1536u);
    CHECK(rd_le32(ubytes + 0x03Cu) == 1u);
    CHECK(rd_le32(ubytes + 0x0C8u) == 0u); /* scale_width untouched when unscaled */
    CHECK(rd_le32(ubytes + 0x0CCu) == 0u); /* scale_height untouched */
    CHECK(rd_le32(ubytes + 0x0F8u) == 0u); /* out_p010 == 0 */
    CHECK(rd_le32(ubytes + 0x100u) == 0u); /* out_i010 == 0 */
    CHECK(rd_le32(ubytes + 0x114u) == 1u); /* cut_8bits == 1 */

    /* Case 2: R3.7 portrait 1080x1920 NV12 (coded 1088x1920, sb=1152, size=3317760). */
    memset(&p, 0, sizeof(p));
    p.width = 1080u; p.height = 1920u;
    p.format = XRING_VPU_FMT_NV12;
    p.y_iova = UINT64_C(0x0000000300000000);
    p.c_iova = UINT64_C(0x0000000300400000);
    CHECK(xring_vpu_pp0_encode_regs(&p, &blk, &lay) == 0);
    CHECK(lay.coded_width == 1088u && lay.coded_height == 1920u);
    CHECK(lay.ystride == 1152u && lay.total_bytes == 3317760u && lay.stride_user == 1u);

    /* Case 3: 4K60 P010 (3840x2160, sb=7680, total=24883200). */
    memset(&p, 0, sizeof(p));
    p.width = 3840u; p.height = 2160u;
    p.format = XRING_VPU_FMT_P010;
    p.src_bit_depth = 10u;
    p.y_iova = UINT64_C(0x0000000400000000);
    p.c_iova = UINT64_C(0x0000000402000000);
    CHECK(xring_vpu_pp0_encode_regs(&p, &blk, &lay) == 0);
    CHECK(lay.ystride == 7680u && lay.total_bytes == 24883200u);
    CHECK(xring_vpu_ppu0_user_cfg_encode(&p, &ucfg) == 0);
    CHECK(ucfg.out_p010 == 1u && ucfg.cut_8bits == 0u);

    /* Case 4: 8K30 (7680x4320) & 8192x8192 max silicon boundary. */
    p.width = 7680u; p.height = 4320u;
    p.c_iova = UINT64_C(0x0000000410000000);
    CHECK(xring_vpu_pp0_encode_regs(&p, &blk, &lay) == 0);
    CHECK(lay.ystride == 15360u);
    p.width = 8192u; p.height = 8192u;
    p.c_iova = UINT64_C(0x0000000420000000);
    CHECK(xring_vpu_pp0_encode_regs(&p, &blk, &lay) == 0);
    CHECK(lay.ystride == 16384u);
    CHECK(xring_vpu_pp0_decode_regs(&blk, &dec) == 0);
    CHECK(dec.coded_width == 8192u && dec.coded_height == 8192u &&
          dec.out_width == 8192u && dec.out_height == 8192u);
    /* Non-8192 height rounding to coded_height=8192 (8178 -> coded 8192) also bijective! */
    p.width = 8178u; p.height = 8178u;
    CHECK(xring_vpu_pp0_encode_regs(&p, &blk, &lay) == 0);
    CHECK(lay.coded_width == 8192u && lay.coded_height == 8192u);
    CHECK(xring_vpu_pp0_decode_regs(&blk, &dec) == 0);
    CHECK(dec.coded_height == 8192u && dec.out_height == 8178u);
    /* Tampered Y/C IOVA or auxiliary PP0 registers inside regblk must fail decode_regs. */
    {
        struct xring_vpu_pp0_regblk bad_blk = blk;
        bad_blk.value[8] = 0u; bad_blk.value[9] = 0u; /* zero Y IOVA */
        CHECK(xring_vpu_pp0_decode_regs(&bad_blk, &dec) == -EBADMSG);
        bad_blk = blk; bad_blk.value[14] ^= 1u; /* swreg[391] AFBC_CTRL */
        CHECK(xring_vpu_pp0_decode_regs(&bad_blk, &dec) == -EBADMSG);
        bad_blk = blk; bad_blk.value[17] ^= 1u; /* swreg[394] FMT_ATTR */
        CHECK(xring_vpu_pp0_decode_regs(&bad_blk, &dec) == -EBADMSG);
        bad_blk = blk; bad_blk.value[20] ^= 1u; /* swreg[397] h_ratio */
        CHECK(xring_vpu_pp0_decode_regs(&bad_blk, &dec) == -EBADMSG);
        bad_blk = blk; bad_blk.value[27] ^= 1u; /* swreg[412] TAIL_CTRL */
        CHECK(xring_vpu_pp0_decode_regs(&bad_blk, &dec) == -EBADMSG);
        bad_blk = blk; bad_blk.value[30] ^= 1u; /* swreg[416] BIT_PACK */
        CHECK(xring_vpu_pp0_decode_regs(&bad_blk, &dec) == -EBADMSG);
    }

    /* Case 5: XRING O1 4K-aligned AFBC 16x16 body offset (1440x3200 -> 0x46500 -> 0x47000). */
    memset(&p, 0, sizeof(p));
    p.width = 1440u; p.height = 3200u;
    p.format = XRING_VPU_FMT_NV12;
    p.afbc_16x16 = true;
    p.y_iova = UINT64_C(0x0000000500000000);
    p.c_iova = UINT64_C(0x0000000500047000);
    CHECK(xring_vpu_pp0_encode_regs(&p, &blk, &lay) == 0);
    CHECK(lay.afbc_header_bytes == 0x46500u && lay.afbc_body_offset == 0x47000u);
    CHECK(xring_vpu_pp0_decode_regs(&blk, &dec) == 0 && dec.afbc_16x16);

    /* Emit PP0 32 regs into VCMD and confirm exactly 32 regs written. */
    CHECK(xring_vpu_vcmd_init(&b, vbuf, 128u) == 0);
    CHECK(xring_vpu_pp0_emit_vcmd(&b, XRING_VPU_VDEC_MAIN_OFF, &blk) == 0);
    CHECK(xring_vpu_vcmd_emit_end(&b) == 0);
    {
        struct xring_vpu_vcmd_stats st;
        CHECK(xring_vpu_vcmd_validate_stream(b.words, b.len_words,
                                             XRING_VCMD_VAL_REQUIRE_END |
                                                 XRING_VCMD_VAL_REQUIRE_ZERO_PAD,
                                             &st) == 0);
        CHECK(st.wreg_total_regs == 32u);
    }

    /* Downscale 2x sets scale_width/scale_height at 0x0c8/0x0cc legitimately. */
    memset(&p, 0, sizeof(p));
    p.width = 1920u; p.height = 1080u;
    p.out_width = 960u; p.out_height = 540u;
    p.format = XRING_VPU_FMT_NV12;
    p.y_iova = 0x10000000ULL; p.c_iova = 0x20000000ULL;
    CHECK(xring_vpu_ppu0_user_cfg_encode(&p, &ucfg) == 0);
    CHECK(ucfg.scale_width == 960u && ucfg.scale_height == 540u && ucfg.ystride == 1024u);

    /* Negative bounds, alignments, mutual exclusion, overlap, overflow. */
    p.width = 0u; CHECK(xring_vpu_pp0_calc_layout(&p, &lay) == -EINVAL);
    p.width = 14u; CHECK(xring_vpu_pp0_calc_layout(&p, &lay) == -EINVAL);
    p.width = 1921u; CHECK(xring_vpu_pp0_calc_layout(&p, &lay) == -EINVAL);
    p.width = 8194u; CHECK(xring_vpu_pp0_calc_layout(&p, &lay) == -EINVAL);
    p.width = UINT32_MAX; CHECK(xring_vpu_pp0_calc_layout(&p, &lay) == -EINVAL);
    p.width = 1920u; p.out_width = 2048u; CHECK(xring_vpu_pp0_calc_layout(&p, &lay) == -EINVAL);
    p.out_width = 128u; CHECK(xring_vpu_pp0_calc_layout(&p, &lay) == -EINVAL); /* >8x downscale */
    p.out_width = 0u; p.out_height = 0u;
    p.format = XRING_VPU_FMT_P010; p.cut_8bits = true;
    CHECK(xring_vpu_pp0_calc_layout(&p, &lay) == -EINVAL);
    p.cut_8bits = false; p.src_bit_depth = 8u;
    CHECK(xring_vpu_pp0_calc_layout(&p, &lay) == -EINVAL);
    p.format = XRING_VPU_FMT_NV12; p.user_ystride = 1904u;
    CHECK(xring_vpu_pp0_calc_layout(&p, &lay) == -EINVAL); /* < min_row 1920 */
    p.user_ystride = 1928u;
    CHECK(xring_vpu_pp0_calc_layout(&p, &lay) == -EINVAL); /* not 16B aligned */
    p.user_ystride = 0u;
    p.y_iova = 0x10000000ULL; p.c_iova = 0x10001000ULL; /* overlaps Y plane */
    CHECK(xring_vpu_pp0_encode_regs(&p, &blk, NULL) == -EINVAL);
    p.afbc_16x16 = true; p.y_iova = 0x10000000ULL; p.c_iova = 0x10100100ULL; /* body not 4K aligned */
    CHECK(xring_vpu_pp0_encode_regs(&p, &blk, NULL) == -EINVAL);
    p.afbc_16x16 = false; p.y_iova = UINT64_C(0xFFFFFFFFFFFFF000); p.c_iova = 0x20000000ULL;
    CHECK(xring_vpu_pp0_encode_regs(&p, &blk, NULL) == -EOVERFLOW);

    /* Tampered regblk rejected by decode. */
    blk.swreg[0] = 355u;
    CHECK(xring_vpu_pp0_decode_regs(&blk, &dec) == -EBADMSG);
    ucfg.out_p010 = 1u; ucfg.cut_8bits = 1u;
    CHECK(xring_vpu_ppu0_user_cfg_validate(&ucfg) == -EINVAL);
}

static void test_codecs_and_venc_vui(void)
{
    struct xring_vpu_reg_image img;
    struct xring_vpu_h264_params hp;
    struct xring_vpu_hevc_params ep;
    struct xring_vpu_vp9_params vp;
    struct xring_vpu_av1_params ap;
    struct xring_vpu_vui_params vui;
    uint8_t vui_buf[32];
    size_t vui_len = 0u;
    uint32_t vui_bits = 0u;
    uint8_t pri = 0u, trc = 0u, mat = 0u;
    bool full = false;
    struct xring_vpu_venc_core_reg_wr_cfg wcfg;
    uint32_t sample_regs[4] = {1u, 2u, 3u, 4u};
    uint32_t bad_types[] = {5u, 7u, 8u, 9u, 12u, 99u};
    uint32_t ok_types[] = {0u, 1u, 2u, 3u, 4u, 6u, 10u, 11u};
    size_t i;

    /* H.264 up through swreg[353]. */
    memset(&hp, 0, sizeof(hp));
    hp.base.codec = XRING_VPU_CODEC_H264;
    hp.base.width = 1920u; hp.base.height = 1080u;
    hp.base.bit_depth = 8u; hp.base.chroma_format = 1u;
    hp.base.stream_len = 4096u;
    hp.base.stream_iova = UINT64_C(0x0000000100010000);
    hp.base.recon_y_iova = UINT64_C(0x0000000101000000);
    hp.base.status_iova = UINT64_C(0x0000000102000000);
    hp.base.enable_timeout = true;
    hp.profile_idc = 100u; hp.level_idc = 41u;
    hp.max_num_ref_frames = 2u; hp.log2_max_frame_num = 8u;
    hp.init_qp = 26u; hp.num_slice_groups = 1u;
    hp.entropy_coding_cabac = true;
    hp.dpb_iova[0] = UINT64_C(0x0000000110000000);
    hp.dpb_iova[1] = UINT64_C(0x0000000110400000);
    hp.cabac_table_iova = UINT64_C(0x0000000111000000);
    hp.ext_ctrl_flags = 0xFFFFFFFFu; /* must be masked to [22:19] without clobbering level/qp/refs */
    CHECK(xring_vpu_encode_h264_regs(&hp, &img) == 0);
    CHECK((img.regs[3] >> 27) == XRING_VPU_CODEC_H264);
    CHECK(img.dirty[353] == 1u && img.max_swreg_written == 353u);
    CHECK((img.regs[353] & 0xFFu) == 41u && ((img.regs[353] >> 8) & 0xFFu) == 26u &&
          ((img.regs[353] >> 27) & 0x1Fu) == 2u);
    /* Overlapping main_base_off & axife_base_off must fail job build. */
    {
        uint32_t jbuf[512];
        struct xring_vpu_vcmd_builder jb;
        struct xring_vpu_h264_params hp_ov = hp;
        hp_ov.base.main_base_off = 0x0400u;
        hp_ov.base.axife_base_off = 0x0400u;
        CHECK(xring_vpu_vcmd_init(&jb, jbuf, 512u) == 0);
        CHECK(xring_vpu_build_h264_job(&jb, &hp_ov) == -EINVAL);
    }
    CHECK(img.regs[64] == 1u && img.regs[65] == 0x01000000u);
    CHECK(img.dirty[275] && img.dirty[314] && img.dirty[318] && img.dirty[319]);
    /* Verify exact SetCommonConfigRegs formula (swreg[318/319]=cycles, swreg[275]=max(cycles-64,0)). */
    CHECK(img.regs[318] == (0x80000000u | XRING_VPU_DEFAULT_TIMEOUT_CYCLES));
    CHECK(img.regs[319] == (0x80000000u | XRING_VPU_DEFAULT_TIMEOUT_CYCLES));
    CHECK(img.regs[275] == (0x80000000u | (XRING_VPU_DEFAULT_TIMEOUT_CYCLES - 64u)));
    {
        struct xring_vpu_reg_image timg;
        xring_vpu_reg_image_init(&timg);
        CHECK(xring_vpu_set_common_config_regs(&timg, 32u, true) == 0);
        CHECK(timg.regs[275] == 0x80000000u && timg.regs[318] == 0x80000020u &&
              timg.regs[319] == 0x80000020u);
        CHECK(xring_vpu_set_common_config_regs(&timg, 32u, false) == 0);
        CHECK(timg.regs[275] == 0u && timg.regs[318] == 0u && timg.regs[319] == 0u);
    }
    /* Reject DMA overlap & PP0 dimension/bit-depth mismatch inside encode_dec_common. */
    {
        struct xring_vpu_h264_params hp_bad = hp;
        hp_bad.base.recon_y_iova = hp_bad.base.stream_iova;
        CHECK(xring_vpu_encode_h264_regs(&hp_bad, &img) == -EINVAL);
        hp_bad = hp;
        hp_bad.base.enable_pp0 = true;
        hp_bad.base.pp0.width = 1280u; /* mismatches base.width=1920 */
        hp_bad.base.pp0.height = 1080u;
        hp_bad.base.pp0.format = XRING_VPU_FMT_NV12;
        hp_bad.base.pp0.y_iova = UINT64_C(0x0000000200000000);
        hp_bad.base.pp0.c_iova = UINT64_C(0x0000000201000000);
        CHECK(xring_vpu_encode_h264_regs(&hp_bad, &img) == -EINVAL);
        hp_bad.base.pp0.width = 1920u;
        hp_bad.base.pp0.y_iova = hp_bad.base.recon_y_iova; /* overlaps recon */
        CHECK(xring_vpu_encode_h264_regs(&hp_bad, &img) == -EINVAL);
    }
    hp.cabac_table_iova = 0u;
    CHECK(xring_vpu_encode_h264_regs(&hp, &img) == -EINVAL);
    hp.cabac_table_iova = UINT64_C(0x0000000111000000);
    hp.base.bit_depth = 10u; /* profile 100 forbids 10-bit */
    CHECK(xring_vpu_encode_h264_regs(&hp, &img) == -EINVAL);

    /* HEVC swreg[10] tile cols [23:17] / rows [16:12]. */
    memset(&ep, 0, sizeof(ep));
    ep.base.codec = XRING_VPU_CODEC_HEVC;
    ep.base.width = 3840u; ep.base.height = 2160u;
    ep.base.bit_depth = 10u; ep.base.chroma_format = 1u;
    ep.base.stream_len = 8192u;
    ep.base.stream_iova = UINT64_C(0x0000000200010000);
    ep.base.recon_y_iova = UINT64_C(0x0000000201000000);
    ep.base.status_iova = UINT64_C(0x0000000205000000);
    ep.profile_idc = 2u; ep.level_idc = 153u;
    ep.log2_min_cb_size = 3u; ep.log2_diff_max_min_cb = 3u; ep.log2_min_tb_size = 2u;
    ep.tiles_enabled = true; ep.tile_cols = 8u; ep.tile_rows = 4u;
    ep.max_dec_pic_buffering = 6u;
    ep.tile_edge0_iova = UINT64_C(0x0000000206000000);
    ep.tile_edge1_iova = UINT64_C(0x0000000206100000);
    CHECK(xring_vpu_encode_hevc_regs(&ep, &img) == 0);
    CHECK((img.regs[3] >> 27) == XRING_VPU_CODEC_HEVC);
    CHECK(((img.regs[10] >> 17) & 0x7Fu) == 8u);
    CHECK(((img.regs[10] >> 12) & 0x1Fu) == 4u);
    CHECK(img.dirty[271] && img.dirty[272] && img.dirty[273] && img.dirty[274]);
    ep.tile_edge0_iova = 0u;
    CHECK(xring_vpu_encode_hevc_regs(&ep, &img) == -EINVAL);

    /* VP9 swreg[59] & all_probs >= 0x0EA0 (3,744 B). */
    memset(&vp, 0, sizeof(vp));
    vp.base.codec = XRING_VPU_CODEC_VP9;
    vp.base.width = 1080u; vp.base.height = 1920u;
    vp.base.bit_depth = 8u; vp.base.chroma_format = 1u;
    vp.base.stream_len = 8192u;
    vp.base.stream_iova = UINT64_C(0x0000000300010000);
    vp.base.recon_y_iova = UINT64_C(0x0000000301000000);
    vp.base.status_iova = UINT64_C(0x0000000305000000);
    vp.profile = 0u; vp.keyframe = true;
    vp.loop_filter_delta_enabled = true;
    vp.ref_deltas[0] = 1; vp.ref_deltas[2] = -2; vp.ref_deltas[3] = -64;
    vp.probs_iova = UINT64_C(0x0000000306000000);
    vp.probs_size = XRING_VPU_VP9_ALL_PROBS_BYTES;
    CHECK(xring_vpu_encode_vp9_regs(&vp, &img) == 0);
    CHECK((img.regs[3] >> 27) == XRING_VPU_CODEC_VP9);
    CHECK(((img.regs[59] >> 29) & 1u) == 1u);
    CHECK((img.regs[59] & 0x7Fu) == 0x40u); /* -64 in 7-bit two's complement */
    vp.probs_size = XRING_VPU_VP9_ALL_PROBS_BYTES - 1u;
    CHECK(xring_vpu_encode_vp9_regs(&vp, &img) == -EINVAL);

    /* AV1 cdfs/film_grain/global_model exact table sizes. */
    memset(&ap, 0, sizeof(ap));
    ap.base.codec = XRING_VPU_CODEC_AV1;
    ap.base.width = 1080u; ap.base.height = 1920u;
    ap.base.bit_depth = 10u; ap.base.chroma_format = 1u;
    ap.base.stream_len = 16384u;
    ap.base.stream_iova = UINT64_C(0x0000000400010000);
    ap.base.recon_y_iova = UINT64_C(0x0000000401000000);
    ap.base.status_iova = UINT64_C(0x0000000405000000);
    ap.tile_cols = 2u; ap.tile_rows = 64u;
    ap.cdfs_iova = UINT64_C(0x0000000406000000);
    ap.cdfs_size = XRING_VPU_AV1_CDFS_BYTES;
    ap.film_grain_enabled = true;
    ap.film_grain_iova = UINT64_C(0x0000000406010000);
    ap.film_grain_size = XRING_VPU_AV1_FILM_GRAIN_BYTES;
    ap.global_motion_enabled = true;
    ap.global_model_iova = UINT64_C(0x0000000406020000);
    ap.global_model_size = XRING_VPU_AV1_GLOBAL_MODEL_BYTES;
    CHECK(xring_vpu_encode_av1_regs(&ap, &img) == 0);
    CHECK((img.regs[3] >> 27) == XRING_VPU_CODEC_AV1);
    /* AV1 swreg[10] encodes 7-bit tile_rows (1..64) at [16:10] without clamping to 31. */
    CHECK(((img.regs[10] >> 17) & 0x7Fu) == 2u);
    CHECK(((img.regs[10] >> 10) & 0x7Fu) == 64u);
    ap.cdfs_size = XRING_VPU_AV1_CDFS_BYTES - 1u;
    CHECK(xring_vpu_encode_av1_regs(&ap, &img) == -EINVAL);
    ap.cdfs_size = XRING_VPU_AV1_CDFS_BYTES;
    ap.film_grain_size = XRING_VPU_AV1_FILM_GRAIN_BYTES - 1u;
    CHECK(xring_vpu_encode_av1_regs(&ap, &img) == -EINVAL);
    ap.film_grain_size = XRING_VPU_AV1_FILM_GRAIN_BYTES;
    ap.global_model_size = XRING_VPU_AV1_GLOBAL_MODEL_BYTES - 1u;
    CHECK(xring_vpu_encode_av1_regs(&ap, &img) == -EINVAL);
    ap.global_model_size = XRING_VPU_AV1_GLOBAL_MODEL_BYTES;
    ap.enable_superres = true; ap.superres_denom = 17u;
    CHECK(xring_vpu_encode_av1_regs(&ap, &img) == -EINVAL);

    /* BT.709 & BT.2020 PQ/HLG VUI roundtrips for H.264 & HEVC. */
    memset(&vui, 0, sizeof(vui));
    vui.color_space = XRING_VPU_COLOR_BT709;
    vui.timing_info_present = true;
    vui.num_units_in_tick = 1001u;
    vui.time_scale = 60000u;
    vui.fixed_frame_rate = true;
    CHECK(xring_vpu_vui_encode(&vui, false, vui_buf, sizeof(vui_buf), &vui_len, &vui_bits) == 0);
    CHECK(vui_len > 0u && vui_bits > 32u);
    CHECK(xring_vpu_vui_parse_bt709(vui_buf, vui_len, false, &pri, &trc, &mat, &full) == 0);
    CHECK(pri == 1u && trc == 1u && mat == 1u && !full);

    vui.color_space = XRING_VPU_COLOR_BT2020_PQ;
    vui.video_full_range = true;
    CHECK(xring_vpu_vui_encode(&vui, true, vui_buf, sizeof(vui_buf), &vui_len, &vui_bits) == 0);
    CHECK(xring_vpu_vui_parse_bt709(vui_buf, vui_len, true, &pri, &trc, &mat, &full) == 0);
    CHECK(pri == 9u && trc == 16u && mat == 9u && full);

    vui.color_space = XRING_VPU_COLOR_BT2020_HLG;
    vui.timing_info_present = false;
    CHECK(xring_vpu_vui_encode(&vui, true, vui_buf, sizeof(vui_buf), &vui_len, &vui_bits) == 0);
    CHECK(xring_vpu_vui_parse_bt709(vui_buf, vui_len, true, &pri, &trc, &mat, &full) == 0);
    CHECK(pri == 9u && trc == 18u && mat == 9u);
    /* Reject trailing garbage bytes and non-zero padding bits in VUI parser. */
    vui_buf[vui_len] = 0u;
    CHECK(xring_vpu_vui_parse_bt709(vui_buf, vui_len + 1u, true, &pri, &trc, &mat, &full) == -EBADMSG);
    vui_buf[vui_len - 1u] |= 0x01u;
    CHECK(xring_vpu_vui_parse_bt709(vui_buf, vui_len, true, &pri, &trc, &mat, &full) == -EBADMSG);

    /* Verify all 7 golden streams carry valid VCMD v1.5.0 framing and survive _set_rreg_addr(). */
    {
        int gp;
        for (gp = 0; gp < (int)XRING_VPU_GOLDEN_MAX; gp++) {
            uint32_t gwords[2048];
            struct xring_vpu_vcmd_builder gb;
            struct xring_vpu_vcmd_stats gst;
            uint64_t fake_reg_ba = UINT64_C(0x000000091FC00000);
            uint64_t exe_dst = fake_reg_ba + XRING_VCMD_REGBUF_OFF_EXE_ID;
            CHECK(xring_vpu_vcmd_init(&gb, gwords, 2048u) == 0);
            CHECK(xring_vpu_build_golden_profile((enum xring_vpu_golden_profile)gp,
                                                 gp == XRING_VPU_GOLDEN_AV1_1080X1920,
                                                 false, &gb, NULL, NULL, 0u, NULL) == 0);
            CHECK(xring_vpu_vcmd_verify_kernel_v150_framing(gb.words, gb.len_words, true) == 0);
            /* Simulate exact hantro_vcmd.c::_set_rreg_addr() address patching in-place. */
            gwords[1] = (uint32_t)(exe_dst & 0xFFFFFFFFu);
            gwords[2] = (uint32_t)(exe_dst >> 32);
            gwords[gb.len_words - 5u] = (uint32_t)(fake_reg_ba & 0xFFFFFFFFu);
            gwords[gb.len_words - 4u] = (uint32_t)(fake_reg_ba >> 32);
            CHECK(xring_vpu_vcmd_validate_stream(
                      gb.words, gb.len_words,
                      XRING_VCMD_VAL_REQUIRE_END | XRING_VCMD_VAL_REQUIRE_ZERO_PAD |
                          XRING_VCMD_VAL_STRICT_IOVA,
                      &gst) == 0);
            CHECK(xring_vpu_vcmd_verify_kernel_v150_framing(gb.words, gb.len_words, true) == 0);
        }
    }

    vui.timing_info_present = true; vui.num_units_in_tick = 0u;
    CHECK(xring_vpu_vui_encode(&vui, false, vui_buf, sizeof(vui_buf), &vui_len, NULL) == -EINVAL);

    /* VENC 80-byte ioctl 0x40086b36 core_type bitmask 0x0C5F validation. */
    for (i = 0u; i < sizeof(ok_types) / sizeof(ok_types[0]); i++) {
        CHECK(xring_vpu_venc_reg_wr_cfg_init(&wcfg, 0u, ok_types[i], 4u, sample_regs, 4u, 2048u) == 0);
    }
    for (i = 0u; i < sizeof(bad_types) / sizeof(bad_types[0]); i++) {
        CHECK(xring_vpu_venc_reg_wr_cfg_init(&wcfg, 0u, bad_types[i], 4u, sample_regs, 4u, 2048u) == -EINVAL);
    }
    CHECK(xring_vpu_venc_reg_wr_cfg_init(&wcfg, 4u, 0u, 0u, sample_regs, 1u, 2048u) == -EINVAL);
    CHECK(xring_vpu_venc_reg_wr_cfg_init(&wcfg, 0u, 0u, 0u, sample_regs, 0u, 2048u) == -EINVAL);
    CHECK(xring_vpu_venc_reg_wr_cfg_init(&wcfg, 0u, 0u, 0u, sample_regs, 16u, 2048u) == -EINVAL);
    CHECK(xring_vpu_venc_reg_wr_cfg_init(&wcfg, 0u, 0u, 510u, sample_regs, 4u, 2048u) == -EOVERFLOW);

    /* Byte diff drift detection. */
    {
        uint8_t a[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        uint8_t b[8] = {1, 2, 3, 9, 5, 6, 7, 8};
        size_t off = 99u;
        CHECK(xring_vpu_vcmd_diff_bytes(a, 8u, a, 8u, &off) == 0u && off == 0u);
        CHECK(xring_vpu_vcmd_diff_bytes(a, 8u, b, 8u, &off) == 1u && off == 3u);
        CHECK(xring_vpu_vcmd_diff_bytes(a, 8u, a, 6u, &off) == 2u && off == 6u);
    }
}

/* Thread-safe virtual /dev/vdec backend for lifecycle, poison & TSan tests. */
struct mock_vdec {
    pthread_mutex_t mu;
    uint32_t        regbuf[XRING_VPU_VDEC_REGBUF_POOL_SIZE / 4u];
    uint16_t        main_off;
    uint32_t        reserve_cnt;
    uint32_t        link_run_cnt;
    uint32_t        release_cnt;
    uint32_t        release_owner_cnt;
    uint64_t        last_release_owner_arg;
    uint16_t        last_released_cmdbuf_id;
    uint32_t        close_cnt;
    uint32_t        eintr_left;
    uint32_t        next_exe_status;
    bool            poison_on_buserr;
    bool            fail_write_cmdbuf;
    bool            clobber_venc_wait_id;
    uint16_t        next_id;
};

static int mv_open(void *ctx, const char *path)
{
    (void)ctx;
    return (path && path[0] != '\0') ? 100 : -EINVAL;
}

static int mv_close(void *ctx, int fd)
{
    struct mock_vdec *m = (struct mock_vdec *)ctx;
    pthread_mutex_lock(&m->mu);
    m->close_cnt++;
    pthread_mutex_unlock(&m->mu);
    return (fd == 100) ? 0 : -EBADF;
}

static int mv_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    struct mock_vdec *m = (struct mock_vdec *)ctx;
    int rc = 0;

    if (fd != 100)
        return -EBADF;
    pthread_mutex_lock(&m->mu);
    if (m->eintr_left > 0u) {
        m->eintr_left--;
        pthread_mutex_unlock(&m->mu);
        return -EINTR;
    }
    if (req == XRING_VPU_IOC_GET_CMDBUF_PARAM) {
        struct xring_vpu_cmdbuf_mem_param *mp = (struct xring_vpu_cmdbuf_mem_param *)arg;
        memset(mp, 0, sizeof(*mp));
        mp->cmdbuf_total_size = XRING_VPU_VDEC_CMDBUF_POOL_SIZE;
        mp->cmdbuf_unit_size = XRING_VPU_VDEC_SLOT_BYTES;
        mp->vcmd_regbuf_total_size = XRING_VPU_VDEC_REGBUF_POOL_SIZE;
        mp->vcmd_regbuf_unit_size = 4096u;
    } else if (req == XRING_VPU_VENC_IOC_GET_CMDBUF) {
        struct xring_vpu_venc_cmdbuf_mem_param *vmp =
            (struct xring_vpu_venc_cmdbuf_mem_param *)arg;
        memset(vmp, 0, sizeof(*vmp));
        vmp->cmd_total_size = XRING_VPU_VDEC_CMDBUF_POOL_SIZE;
        vmp->cmd_unit_size = XRING_VPU_VDEC_SLOT_BYTES;
        vmp->reg_total_size = XRING_VPU_VDEC_REGBUF_POOL_SIZE;
        vmp->reg_unit_size = 4096u;
    } else if (req == XRING_VPU_IOC_GET_VCMD_PARAM) {
        struct xring_vpu_vcmd_config_param *cp = (struct xring_vpu_vcmd_config_param *)arg;
        cp->vcmd_core_num = 1u;
        cp->submodule_main_addr = m->main_off;
        cp->submodule_dec400_addr = XRING_VPU_SUBMOD_NONE;
        cp->submodule_mmu_addr = XRING_VPU_SUBMOD_NONE;
        cp->submodule_mmu_write_addr = XRING_VPU_SUBMOD_NONE;
        cp->submodule_axife_addr = XRING_VPU_VDEC_AXIFE_OFF;
        cp->vcmd_hw_version_id = XRING_VPU_VCMD_HW_VER_1_5_0;
    } else if (req == XRING_VPU_VENC_IOC_GET_VCMD) {
        struct xring_vpu_venc_config_param *vcp = (struct xring_vpu_venc_config_param *)arg;
        vcp->vcmd_core_num = 1u;
        vcp->submodule_main_addr = m->main_off;
        vcp->submodule_dec400_addr = XRING_VPU_SUBMOD_NONE;
        vcp->submodule_l2cache_addr = XRING_VPU_SUBMOD_NONE;
        vcp->submodule_mmu_addr[0] = XRING_VPU_SUBMOD_NONE;
        vcp->submodule_mmu_addr[1] = XRING_VPU_SUBMOD_NONE;
        vcp->submodule_axife_addr[0] = XRING_VPU_VENC_AXIFE0_OFF;
        vcp->submodule_axife_addr[1] = XRING_VPU_SUBMOD_NONE;
        vcp->submodule_ufbc_addr = XRING_VPU_VENC_EFBC_OFF;
        vcp->vcmd_hw_version_id = XRING_VPU_VCMD_HW_VER_1_5_0;
    } else if (req == XRING_VPU_IOC_RESERVE_CMDBUF) {
        struct xring_vpu_vcmd_exchange_param *ex = (struct xring_vpu_vcmd_exchange_param *)arg;
        m->reserve_cnt++;
        ex->cmdbuf_id = m->next_id++;
    } else if (req == XRING_VPU_VENC_IOC_RESERVE) {
        struct xring_vpu_venc_exchange_param *vex = (struct xring_vpu_venc_exchange_param *)arg;
        m->reserve_cnt++;
        vex->cmdbuf_id = m->next_id++;
    } else if (req == XRING_VPU_IOC_LINK_RUN_CMDBUF) {
        struct xring_vpu_vcmd_exchange_param *ex = (struct xring_vpu_vcmd_exchange_param *)arg;
        if (ex->cmdbuf_size == 0u) rc = -EINVAL;
        else m->link_run_cnt++;
    } else if (req == XRING_VPU_VENC_IOC_LINK_RUN) {
        struct xring_vpu_venc_exchange_param *vex = (struct xring_vpu_venc_exchange_param *)arg;
        if (vex->cmdbuf_size == 0u) rc = -EINVAL;
        else m->link_run_cnt++;
    } else if (req == XRING_VPU_IOC_WAIT_CMDBUF) {
        struct xring_vpu_vcmd_wait_cmdbuf *wt = (struct xring_vpu_vcmd_wait_cmdbuf *)arg;
        wt->exe_status = m->next_exe_status;
        if (m->next_exe_status == XRING_VCMD_EXE_BUSERR && m->poison_on_buserr) {
            m->regbuf[(m->main_off + XRING_VPU_HW_BUILD_ID_OFF) >> 2] =
                XRING_VPU_HW_BUILD_ID_POISON_7D;
        }
    } else if (req == XRING_VPU_VENC_IOC_WAIT) {
        uint16_t *wid = (uint16_t *)arg;
        if (m->clobber_venc_wait_id && wid)
            *wid = (uint16_t)(*wid + 99u);
    } else if (req == XRING_VPU_IOC_RELEASE_CMDBUF || req == XRING_VPU_VENC_IOC_RELEASE) {
        m->release_cnt++;
        if (arg)
            m->last_released_cmdbuf_id = *(const uint16_t *)arg;
    } else if (req == XRING_VPU_IOC_RELEASE_OWNER) {
        m->release_owner_cnt++;
        m->last_release_owner_arg = (uint64_t)(uintptr_t)arg;
    } else {
        rc = -ENOTTY;
    }
    pthread_mutex_unlock(&m->mu);
    return rc;
}

static int mv_read_reg(void *ctx, int fd, uint32_t off, uint32_t *out)
{
    struct mock_vdec *m = (struct mock_vdec *)ctx;
    if (fd != 100 || (off & 3u) != 0u || off >= XRING_VPU_VDEC_REGBUF_POOL_SIZE)
        return -EINVAL;
    pthread_mutex_lock(&m->mu);
    *out = m->regbuf[off >> 2];
    pthread_mutex_unlock(&m->mu);
    return 0;
}

static int mv_write_cmd(void *ctx, int fd, uint16_t id, const uint32_t *w, size_t n)
{
    struct mock_vdec *m = (struct mock_vdec *)ctx;
    bool fail;
    (void)id;
    if (!m || fd != 100 || !w || n == 0u)
        return -EINVAL;
    pthread_mutex_lock(&m->mu);
    fail = m->fail_write_cmdbuf;
    pthread_mutex_unlock(&m->mu);
    return fail ? -EFAULT : 0;
}

static void init_mock(struct mock_vdec *m, uint32_t vcd_id, uint32_t bid)
{
    memset(m, 0, sizeof(*m));
    pthread_mutex_init(&m->mu, NULL);
    m->main_off = XRING_VPU_VDEC_MAIN_OFF;
    m->regbuf[0] = XRING_VPU_VCMD_HW_VER_1_5_0;
    m->regbuf[m->main_off >> 2] = vcd_id;
    m->regbuf[(m->main_off + XRING_VPU_HW_BUILD_ID_OFF) >> 2] = bid;
}

static void test_device_and_poison_guard(void)
{
    const uint32_t bad_bids[] = {
        0x00000000u, 0xFFFFFFFFu, 0x7D7D7D7Du, 0x4D454144u,
        0x44454144u, 0xDEADBEEFu, 0xBAD00BADu, 0xFFFF2020u, 0x12345678u
    };
    struct mock_vdec m;
    struct xring_vpu_dev_ops ops;
    struct xring_vpu_session s;
    struct xring_vpu_health_report rep;
    uint32_t words[2048];
    struct xring_vpu_vcmd_builder b;
    uint32_t exe = 0u;
    size_t i;

    CHECK(xring_vpu_hw_build_id_is_valid(0x1FDEu, 0x90010000u, true));
    CHECK(xring_vpu_hw_build_id_is_valid(0x00012020u, 0x90010001u, true));
    CHECK(!xring_vpu_hw_build_id_is_valid(0x1FDEu, 0x80000000u, true));

    CHECK(xring_vpu_vcmd_init(&b, words, 2048u) == 0);
    CHECK(xring_vpu_build_golden_profile(XRING_VPU_GOLDEN_H264_1080P, false, false,
                                         &b, NULL, NULL, 0u, NULL) == 0);

    /* Reject every poisoned hw_build_id right at open(). */
    for (i = 0u; i < sizeof(bad_bids) / sizeof(bad_bids[0]); i++) {
        init_mock(&m, 0x90010000u, bad_bids[i]);
        memset(&ops, 0, sizeof(ops));
        ops.open_fn = mv_open; ops.close_fn = mv_close; ops.ioctl_fn = mv_ioctl;
        ops.read_regbuf_fn = mv_read_reg; ops.write_cmdbuf_fn = mv_write_cmd;
        ops.user_ctx = &m;
        CHECK(xring_vpu_session_init(&s, &ops, 0xCAFEULL) == 0);
        CHECK(xring_vpu_session_open(&s, "/dev/xring_vdec", XRING_VCMD_MOD_DECODER, &rep) == -EIO);
        CHECK(!rep.healthy && xring_vpu_session_state(&s) == XRING_VPU_DEV_POISONED);
        CHECK(m.close_cnt == 1u && m.reserve_cnt == 0u && m.link_run_cnt == 0u);
        xring_vpu_session_destroy(&s);
        pthread_mutex_destroy(&m.mu);
    }

    /* Missing read_regbuf_fn must Fail-Closed. */
    init_mock(&m, 0x90010000u, 0x1FDEu);
    memset(&ops, 0, sizeof(ops));
    ops.open_fn = mv_open; ops.close_fn = mv_close; ops.ioctl_fn = mv_ioctl;
    ops.user_ctx = &m;
    CHECK(xring_vpu_session_init(&s, &ops, 0x1u) == 0);
    CHECK(xring_vpu_session_open(&s, "/dev/xring_vdec", XRING_VCMD_MOD_DECODER, &rep) == -EIO);
    xring_vpu_session_destroy(&s);
    pthread_mutex_destroy(&m.mu);

    /* Full healthy flow + EINTR recovery + write_cmdbuf rollback + buserr poison transition. */
    init_mock(&m, 0x90010000u, 0x1FDEu);
    m.eintr_left = 3u;
    ops.read_regbuf_fn = mv_read_reg; ops.write_cmdbuf_fn = mv_write_cmd;
    CHECK(xring_vpu_session_init(&s, &ops, 0xBEEFULL) == 0);
    CHECK(xring_vpu_session_open(&s, "/dev/xring_vdec", XRING_VCMD_MOD_DECODER, &rep) == 0);
    CHECK(rep.healthy && rep.pool_bid_offset == 0x1FCCD4u);
    CHECK(xring_vpu_session_submit_and_wait(&s, b.words, b.len_words, 0u, 0x18e71f40u, &exe) == 0);
    CHECK(exe == XRING_VCMD_EXE_OK && m.reserve_cnt == 1u && m.release_cnt == 1u);

    /* write_cmdbuf failure still calls RELEASE_CMDBUF rollback! */
    m.fail_write_cmdbuf = true;
    CHECK(xring_vpu_session_submit_and_wait(&s, b.words, b.len_words, 0u, 0u, &exe) == -EFAULT);
    CHECK(m.reserve_cnt == 2u && m.link_run_cnt == 1u && m.release_cnt == 2u);
    m.fail_write_cmdbuf = false;

    /* Reject short (<32 B) or unframed VCMD streams before issuing RESERVE/LINK_RUN. */
    {
        uint32_t tiny[2] = { XRING_VCMD_OPCODE_END, 0u };
        uint32_t unframed[10] = {
            XRING_VCMD_OPCODE_NOP, 0u, XRING_VCMD_OPCODE_NOP, 0u,
            XRING_VCMD_OPCODE_NOP, 0u, XRING_VCMD_OPCODE_NOP, 0u,
            XRING_VCMD_OPCODE_END, 0u
        };
        CHECK(xring_vpu_session_submit_and_wait(&s, tiny, 2u, 0u, 0u, &exe) == -EINVAL);
        CHECK(xring_vpu_session_submit_and_wait(&s, unframed, 10u, 0u, 0u, &exe) == -EBADMSG);
        CHECK(m.reserve_cnt == 2u && m.link_run_cnt == 1u);
    }

    /* Silent hw_build_id drift (0x1FDE -> 0x00012020) rejected before DMA. */
    m.regbuf[(m.main_off + XRING_VPU_HW_BUILD_ID_OFF) >> 2] = 0x00012020u;
    CHECK(xring_vpu_session_submit_and_wait(&s, b.words, b.len_words, 0u, 0u, &exe) == -EIO);
    CHECK(m.reserve_cnt == 2u && m.link_run_cnt == 1u &&
          xring_vpu_session_state(&s) == XRING_VPU_DEV_POISONED);
    /* RELEASE_OWNER must pass owner_tag by value (hantro_vcmd.c:5178), not a stack pointer! */
    CHECK(xring_vpu_session_close(&s) == 0 && m.release_owner_cnt == 1u &&
          m.last_release_owner_arg == 0xBEEFULL);
    xring_vpu_session_destroy(&s);
    pthread_mutex_destroy(&m.mu);

    /* Verify default POSIX dev ops wires BOTH mmap tail-page reader and mmap cmdbuf writer. */
    {
        struct xring_vpu_dev_ops pops;
        uint32_t dummy = 0u;
        xring_vpu_posix_dev_ops(&pops);
        CHECK(pops.read_regbuf_fn != NULL);
        CHECK(pops.write_cmdbuf_fn != NULL);
        CHECK(pops.read_regbuf_fn(NULL, -1, 0u, &dummy) == -EINVAL);
        CHECK(pops.write_cmdbuf_fn(NULL, -1, 0u, &dummy, 1u) == -EBADF);
    }

    /* BUSERR poisoning tail page transitions cleanly to POISONED and blocks subsequent job. */
    init_mock(&m, 0x90010000u, 0x1FDEu);
    m.next_exe_status = XRING_VCMD_EXE_BUSERR;
    m.poison_on_buserr = true;
    CHECK(xring_vpu_session_init(&s, &ops, 0x42u) == 0);
    CHECK(xring_vpu_session_open(&s, "/dev/xring_vdec", XRING_VCMD_MOD_DECODER, NULL) == 0);
    CHECK(xring_vpu_session_submit_and_wait(&s, b.words, b.len_words, 1u, 0u, &exe) == -EIO);
    CHECK(exe == XRING_VCMD_EXE_BUSERR && xring_vpu_session_state(&s) == XRING_VPU_DEV_POISONED);
    CHECK(xring_vpu_session_submit_and_wait(&s, b.words, b.len_words, 0u, 0u, &exe) == -EIO);
    CHECK(m.reserve_cnt == 1u && m.link_run_cnt == 1u && m.release_cnt == 1u);
    xring_vpu_session_destroy(&s);
    pthread_mutex_destroy(&m.mu);

    /* VENC session lifecycle verifying 104B/56B/48B UAPI, swreg[287] (0x47C), and WAIT clobber safety. */
    {
        uint32_t ewords[1024];
        struct xring_vpu_vcmd_builder eb;
        init_mock(&m, XRING_VPU_VCE_HW_VER_O1, 0x00001001u);
        m.main_off = XRING_VPU_VENC_MAIN_OFF;
        m.regbuf[m.main_off >> 2] = XRING_VPU_VCE_HW_VER_O1;
        m.regbuf[(m.main_off + XRING_VPU_VENC_HW_BUILD_ID_OFF) >> 2] = 0x00001001u;
        CHECK(xring_vpu_vcmd_init(&eb, ewords, 1024u) == 0);
        CHECK(xring_vpu_build_golden_profile(XRING_VPU_GOLDEN_VENC_H264_BT709, false, false,
                                             &eb, NULL, NULL, 0u, NULL) == 0);
        CHECK(xring_vpu_session_init(&s, &ops, 0xE001u) == 0);
        CHECK(xring_vpu_session_open(&s, "/dev/xring_venc", XRING_VCMD_MOD_ENCODER, &rep) == 0);
        CHECK(rep.healthy && s.cfg_param.submodule_main_addr == XRING_VPU_VENC_MAIN_OFF &&
              rep.regbuf_bid_offset == XRING_VPU_VENC_MAIN_OFF + XRING_VPU_VENC_HW_BUILD_ID_OFF);
        CHECK(xring_vpu_session_submit_and_wait(&s, eb.words, eb.len_words, 0u, 0x23c34600u, &exe) == 0);
        CHECK(exe == XRING_VCMD_EXE_OK && m.reserve_cnt == 1u && m.link_run_cnt == 1u && m.release_cnt == 1u);
        /* VENC WAIT returning mismatched done_id must still release original cmdbuf_id (1). */
        m.clobber_venc_wait_id = true;
        CHECK(xring_vpu_session_submit_and_wait(&s, eb.words, eb.len_words, 0u, 0u, &exe) == -EIO);
        CHECK(m.release_cnt == 2u && m.last_released_cmdbuf_id == 1u &&
              xring_vpu_session_state(&s) == XRING_VPU_DEV_FAULT);
        xring_vpu_session_destroy(&s);
        pthread_mutex_destroy(&m.mu);

        /* VENC must also reject 0xDEADBEEF & 0xBAD00BAD at swreg[287] (0x47C). */
        {
            const uint32_t venc_poisons[3] = {
                XRING_VPU_HW_BUILD_ID_POISON_7D,
                XRING_VPU_HW_BUILD_ID_POISON_DBEEF,
                XRING_VPU_HW_BUILD_ID_POISON_BAD
            };
            size_t pi;
            for (pi = 0u; pi < 3u; pi++) {
                init_mock(&m, XRING_VPU_VCE_HW_VER_O1, 0u);
                m.main_off = XRING_VPU_VENC_MAIN_OFF;
                m.regbuf[m.main_off >> 2] = XRING_VPU_VCE_HW_VER_O1;
                m.regbuf[(m.main_off + XRING_VPU_VENC_HW_BUILD_ID_OFF) >> 2] = venc_poisons[pi];
                CHECK(xring_vpu_session_init(&s, &ops, 0xE002u) == 0);
                CHECK(xring_vpu_session_open(&s, "/dev/xring_venc", XRING_VCMD_MOD_ENCODER, &rep) == -EIO);
                CHECK(!rep.healthy && xring_vpu_session_state(&s) == XRING_VPU_DEV_POISONED);
                xring_vpu_session_destroy(&s);
                pthread_mutex_destroy(&m.mu);
            }
        }
    }

    /* Full 2 MiB pool tail inspection. */
    {
        uint8_t *pool = (uint8_t *)calloc(1u, XRING_VPU_VDEC_POOL_TOTAL_SIZE);
        uint32_t vcmd = XRING_VPU_VCMD_HW_VER_1_5_0;
        uint32_t vcd = 0x90010000u;
        uint32_t bid = 0x00001FDEu;
        uint32_t bad = 0x7D7D7D7Du;
        CHECK(pool != NULL);
        if (pool) {
            memcpy(pool + 0x1FC000u, &vcmd, 4u);
            memcpy(pool + 0x1FC800u, &vcd, 4u);
            memcpy(pool + 0x1FCCD4u, &bid, 4u);
            CHECK(xring_vpu_inspect_pool_tail(pool, XRING_VPU_VDEC_POOL_TOTAL_SIZE,
                                              0x0800u, true, &rep) == 0);
            CHECK(rep.healthy && rep.hw_build_id == 0x1FDEu && rep.pool_bid_offset == 0x1FCCD4u);
            memcpy(pool + 0x1FCCD4u, &bad, 4u);
            CHECK(xring_vpu_inspect_pool_tail(pool, XRING_VPU_VDEC_POOL_TOTAL_SIZE,
                                              0x0800u, true, &rep) == -EIO);
            CHECK(!rep.healthy && rep.bid_status == XRING_VPU_BID_POISON_7D);
            CHECK(xring_vpu_inspect_pool_tail(pool, 4096u, 0x0800u, true, &rep) == -EINVAL);
            CHECK(xring_vpu_inspect_pool_tail(pool + 0x1FC000u, 0x4000u, 0x3FC0u, false, &rep) == -EOVERFLOW);
            free(pool);
        }
    }
}

static void test_safe_file_io(const char *tmp_dir)
{
    char real_dir[448], link_dir[448], f_ok[512], f_dot[512], f_lnk[512], f_fifo[512], f_esc[512], f_esc_rd[512];
    const uint8_t payload[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    uint8_t *rd = NULL;
    size_t rd_len = 0u;

    (void)mkdir(tmp_dir, 0755);
    CHECK(snprintf(real_dir, sizeof(real_dir), "%s/real", tmp_dir) < (int)sizeof(real_dir));
    CHECK(snprintf(link_dir, sizeof(link_dir), "%s/linkdir", tmp_dir) < (int)sizeof(link_dir));
    CHECK(snprintf(f_ok, sizeof(f_ok), "%s/ok.bin", real_dir) < (int)sizeof(f_ok));
    CHECK(snprintf(f_dot, sizeof(f_dot), "%s/.hidden.bin", real_dir) < (int)sizeof(f_dot));
    CHECK(snprintf(f_lnk, sizeof(f_lnk), "%s/sym.bin", real_dir) < (int)sizeof(f_lnk));
    CHECK(snprintf(f_fifo, sizeof(f_fifo), "%s/pipe.bin", real_dir) < (int)sizeof(f_fifo));
    CHECK(snprintf(f_esc, sizeof(f_esc), "%s/escape.bin", link_dir) < (int)sizeof(f_esc));
    CHECK(snprintf(f_esc_rd, sizeof(f_esc_rd), "%s/ok.bin", link_dir) < (int)sizeof(f_esc_rd));

    (void)unlink(f_ok); (void)unlink(f_dot); (void)unlink(f_lnk);
    (void)unlink(f_fifo); (void)unlink(link_dir);
    (void)mkdir(real_dir, 0755);
    CHECK(symlink(real_dir, link_dir) == 0);
    CHECK(mkfifo(f_fifo, 0644) == 0);

    CHECK(xring_vpu_write_file_atomic(f_ok, payload, sizeof(payload)) == 0);
    CHECK(xring_vpu_write_file_atomic(f_dot, payload, sizeof(payload)) == 0);
    CHECK(symlink(f_ok, f_lnk) == 0);

    /* Read normal + hidden files cleanly. */
    CHECK(xring_vpu_read_file_bounded(f_ok, 1024u, &rd, &rd_len) == 0);
    CHECK(rd_len == sizeof(payload) && memcmp(rd, payload, sizeof(payload)) == 0);
    free(rd); rd = NULL;
    CHECK(xring_vpu_read_file_bounded(f_dot, 1024u, &rd, &rd_len) == 0);
    free(rd); rd = NULL;

    /* Reject oversized, symlink read/write, parent symlink write, and FIFO read (no hang!). */
    CHECK(xring_vpu_read_file_bounded(f_ok, 8u, &rd, &rd_len) == -EFBIG);
    CHECK(xring_vpu_read_file_bounded(f_lnk, 1024u, &rd, &rd_len) == -ELOOP);
    CHECK(xring_vpu_read_file_bounded(f_esc_rd, 1024u, &rd, &rd_len) == -ELOOP);
    CHECK(xring_vpu_read_file_bounded(f_fifo, 1024u, &rd, &rd_len) == -EINVAL);
    CHECK(xring_vpu_write_file_atomic(f_lnk, payload, sizeof(payload)) == -ELOOP);
    CHECK(xring_vpu_write_file_atomic(f_esc, payload, sizeof(payload)) == -ELOOP);
    CHECK(xring_vpu_write_file_atomic(f_fifo, payload, sizeof(payload)) == -EINVAL);

    /* Reject sym//file, sym/./file, trailing slash, and chardev parent symlink. */
    {
        char f_dbl[640], f_dot[640], f_trail[640];
        struct xring_vpu_dev_ops pops;
        xring_vpu_posix_dev_ops(&pops);
        CHECK(snprintf(f_dbl, sizeof(f_dbl), "%s//ok.bin", link_dir) < (int)sizeof(f_dbl));
        CHECK(snprintf(f_dot, sizeof(f_dot), "%s/./ok.bin", link_dir) < (int)sizeof(f_dot));
        CHECK(snprintf(f_trail, sizeof(f_trail), "%s/", f_ok) < (int)sizeof(f_trail));
        CHECK(xring_vpu_read_file_bounded(f_dbl, 1024u, &rd, &rd_len) == -ELOOP);
        CHECK(xring_vpu_read_file_bounded(f_dot, 1024u, &rd, &rd_len) == -ELOOP);
        CHECK(xring_vpu_write_file_atomic(f_dbl, payload, sizeof(payload)) == -ELOOP);
        CHECK(xring_vpu_write_file_atomic(f_dot, payload, sizeof(payload)) == -ELOOP);
        CHECK(xring_vpu_read_file_bounded(f_trail, 1024u, &rd, &rd_len) == -EINVAL);
        CHECK(xring_vpu_write_file_atomic(f_trail, payload, sizeof(payload)) == -EINVAL);
        CHECK(pops.open_fn != NULL && pops.open_fn(NULL, f_esc_rd) == -ELOOP);
    }

    /* Execute-only (0111, simulating non-owner 0711/0771) nested ancestor directories
     * MUST succeed via O_PATH while still rejecting symlink escape inside 0111 ancestors. */
    {
        char x_anc[540], x_mid[570], x_sub[600], x_file[640];
        char x_sym_dir[610], x_sym_esc[650], x_sym_leaf[650];
        CHECK(snprintf(x_anc, sizeof(x_anc), "%s/xonly_anc", tmp_dir) < (int)sizeof(x_anc));
        CHECK(snprintf(x_mid, sizeof(x_mid), "%s/mid", x_anc) < (int)sizeof(x_mid));
        CHECK(snprintf(x_sub, sizeof(x_sub), "%s/sub", x_mid) < (int)sizeof(x_sub));
        CHECK(snprintf(x_file, sizeof(x_file), "%s/ok.bin", x_sub) < (int)sizeof(x_file));
        CHECK(snprintf(x_sym_dir, sizeof(x_sym_dir), "%s/sym_sub", x_mid) < (int)sizeof(x_sym_dir));
        CHECK(snprintf(x_sym_esc, sizeof(x_sym_esc), "%s/ok.bin", x_sym_dir) < (int)sizeof(x_sym_esc));
        CHECK(snprintf(x_sym_leaf, sizeof(x_sym_leaf), "%s/sym.bin", x_sub) < (int)sizeof(x_sym_leaf));
        (void)chmod(x_anc, 0755);
        (void)chmod(x_mid, 0755);
        (void)unlink(x_sym_leaf); (void)unlink(x_sym_dir);
        (void)unlink(x_file); (void)rmdir(x_sub); (void)rmdir(x_mid); (void)rmdir(x_anc);
        CHECK(mkdir(x_anc, 0755) == 0);
        CHECK(mkdir(x_mid, 0755) == 0);
        CHECK(mkdir(x_sub, 0755) == 0);
        CHECK(symlink(x_sub, x_sym_dir) == 0);
        CHECK(chmod(x_mid, 0111) == 0);
        CHECK(chmod(x_anc, 0111) == 0);
        CHECK(xring_vpu_write_file_atomic(x_file, payload, sizeof(payload)) == 0);
        CHECK(xring_vpu_read_file_bounded(x_file, 1024u, &rd, &rd_len) == 0);
        CHECK(rd != NULL && rd_len == sizeof(payload) && memcmp(rd, payload, sizeof(payload)) == 0);
        free(rd); rd = NULL;
        /* Create leaf symlink inside writable x_sub under 0111/0111 ancestors and verify O_NOFOLLOW. */
        CHECK(symlink(x_file, x_sym_leaf) == 0);
        CHECK(xring_vpu_read_file_bounded(x_sym_esc, 1024u, &rd, &rd_len) == -ELOOP);
        CHECK(xring_vpu_write_file_atomic(x_sym_esc, payload, sizeof(payload)) == -ELOOP);
        CHECK(xring_vpu_read_file_bounded(x_sym_leaf, 1024u, &rd, &rd_len) == -ELOOP);
        CHECK(xring_vpu_write_file_atomic(x_sym_leaf, payload, sizeof(payload)) == -ELOOP);
        CHECK(chmod(x_anc, 0755) == 0);
        CHECK(chmod(x_mid, 0755) == 0);
        (void)unlink(x_sym_leaf); (void)unlink(x_sym_dir);
        (void)unlink(x_file); (void)rmdir(x_sub); (void)rmdir(x_mid); (void)rmdir(x_anc);
    }

    /* Cleanup inside test tmp dir. */
    (void)unlink(f_ok); (void)unlink(f_dot); (void)unlink(f_lnk);
    (void)unlink(f_fifo); (void)unlink(link_dir); (void)rmdir(real_dir);
    (void)rmdir(tmp_dir);
}

static size_t count_proc_self_maps_lines(void)
{
    FILE *fp = fopen("/proc/self/maps", "r");
    size_t lines = 0u;
    int ch;

    if (!fp)
        return 0u;
    while ((ch = fgetc(fp)) != EOF) {
        if (ch == '\n')
            lines++;
    }
    fclose(fp);
    return lines;
}

static int create_pool_backing_fd(const char *tmp_dir, char *out_path, size_t out_cap)
{
    int fd = -1;

    if (out_path && out_cap > 0u)
        out_path[0] = '\0';
#if defined(__linux__) && defined(MFD_CLOEXEC)
    fd = memfd_create("xring_vpu_ut_pool", MFD_CLOEXEC);
#endif
    if (fd < 0) {
        char path[512];
        int n = snprintf(path, sizeof(path), "%s/vpu_pool_2m.bin", tmp_dir);
        if (n <= 0 || (size_t)n >= sizeof(path))
            return -ENAMETOOLONG;
        (void)unlink(path);
        fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd < 0)
            return -errno;
        if (out_path && (size_t)n < out_cap)
            memcpy(out_path, path, (size_t)n + 1u);
    }
    return fd;
}

static int fill_fd_pattern(int fd, size_t total_size, uint8_t pattern)
{
    uint8_t chunk[4096];
    size_t off = 0u;

    memset(chunk, pattern, sizeof(chunk));
    if (ftruncate(fd, (off_t)total_size) != 0)
        return -errno;
    while (off < total_size) {
        size_t want = total_size - off;
        ssize_t w;
        if (want > sizeof(chunk))
            want = sizeof(chunk);
        w = pwrite(fd, chunk, want, (off_t)off);
        if (w <= 0)
            return (w < 0) ? -errno : -EIO;
        off += (size_t)w;
    }
    return 0;
}

struct hybrid_mmap_ctx {
    int       pool_fd;
    uint16_t  main_off;
    uint16_t  next_id;
    uint32_t  link_run_verified;
    uint32_t  wait_calls;
    uint32_t  release_cnt;
    uint32_t  expected_words[16];
    size_t    expected_nwords;
    int       inject_wait_rc;
    bool      override_vdec_wait_id;
    uint16_t  vdec_wait_ret_id;
    bool      block_wait_on_signal;
    uint64_t  venc_reg_hw_addr;
};

static volatile sig_atomic_t g_ut_alarm_fired = 0;

static void ut_alarm_handler(int sig)
{
    (void)sig;
    g_ut_alarm_fired = 1;
}

static int hm_open(void *ctx, const char *path)
{
    struct hybrid_mmap_ctx *h = (struct hybrid_mmap_ctx *)ctx;
    (void)path;
    return dup(h->pool_fd);
}

static int hm_close(void *ctx, int fd)
{
    (void)ctx;
    return (close(fd) == 0) ? 0 : -errno;
}

static int hm_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    struct hybrid_mmap_ctx *h = (struct hybrid_mmap_ctx *)ctx;
    (void)fd;
    if (req == XRING_VPU_IOC_GET_CMDBUF_PARAM) {
        struct xring_vpu_cmdbuf_mem_param *mp = (struct xring_vpu_cmdbuf_mem_param *)arg;
        memset(mp, 0, sizeof(*mp));
        mp->cmdbuf_total_size = XRING_VPU_VDEC_CMDBUF_POOL_SIZE;
        mp->cmdbuf_unit_size = XRING_VPU_VDEC_SLOT_BYTES;
        mp->status_cmdbuf_total_size = XRING_VPU_VDEC_STATUS_POOL_SIZE;
        mp->status_cmdbuf_unit_size = XRING_VPU_VDEC_SLOT_BYTES;
        mp->vcmd_regbuf_total_size = XRING_VPU_VDEC_REGBUF_POOL_SIZE;
        mp->vcmd_regbuf_unit_size = 4096u;
        mp->phy_vcmd_regbuf_addr = UINT64_C(0x000000081FC00000);
        return 0;
    }
    if (req == XRING_VPU_VENC_IOC_GET_CMDBUF) {
        struct xring_vpu_venc_cmdbuf_mem_param *vmp =
            (struct xring_vpu_venc_cmdbuf_mem_param *)arg;
        memset(vmp, 0, sizeof(*vmp));
        vmp->cmd_total_size = XRING_VPU_VDEC_CMDBUF_POOL_SIZE;
        vmp->cmd_unit_size = XRING_VPU_VDEC_SLOT_BYTES;
        vmp->status_total_size = XRING_VPU_VDEC_STATUS_POOL_SIZE;
        vmp->status_unit_size = XRING_VPU_VDEC_SLOT_BYTES;
        vmp->reg_total_size = XRING_VPU_VDEC_REGBUF_POOL_SIZE;
        vmp->reg_unit_size = 4096u;
        vmp->reg_phy_addr = UINT64_C(0x000000091FC00000);
        vmp->reg_hw_addr = h->venc_reg_hw_addr ? h->venc_reg_hw_addr : vmp->reg_phy_addr;
        return 0;
    }
    if (req == XRING_VPU_IOC_GET_VCMD_PARAM) {
        struct xring_vpu_vcmd_config_param *cp = (struct xring_vpu_vcmd_config_param *)arg;
        cp->vcmd_core_num = 1u;
        cp->submodule_main_addr = h->main_off;
        cp->submodule_dec400_addr = XRING_VPU_SUBMOD_NONE;
        cp->submodule_mmu_addr = XRING_VPU_SUBMOD_NONE;
        cp->submodule_mmu_write_addr = XRING_VPU_SUBMOD_NONE;
        cp->submodule_axife_addr = XRING_VPU_VDEC_AXIFE_OFF;
        cp->vcmd_hw_version_id = XRING_VPU_VCMD_HW_VER_1_5_0;
        return 0;
    }
    if (req == XRING_VPU_VENC_IOC_GET_VCMD) {
        struct xring_vpu_venc_config_param *vcp = (struct xring_vpu_venc_config_param *)arg;
        vcp->vcmd_core_num = 1u;
        vcp->submodule_main_addr = h->main_off;
        vcp->submodule_dec400_addr = XRING_VPU_SUBMOD_NONE;
        vcp->submodule_l2cache_addr = XRING_VPU_SUBMOD_NONE;
        vcp->submodule_mmu_addr[0] = XRING_VPU_SUBMOD_NONE;
        vcp->submodule_mmu_addr[1] = XRING_VPU_SUBMOD_NONE;
        vcp->submodule_axife_addr[0] = XRING_VPU_VENC_AXIFE0_OFF;
        vcp->submodule_axife_addr[1] = XRING_VPU_SUBMOD_NONE;
        vcp->submodule_ufbc_addr = XRING_VPU_VENC_EFBC_OFF;
        vcp->vcmd_hw_version_id = XRING_VPU_VCMD_HW_VER_1_5_0;
        return 0;
    }
    if (req == XRING_VPU_IOC_RESERVE_CMDBUF) {
        struct xring_vpu_vcmd_exchange_param *ex = (struct xring_vpu_vcmd_exchange_param *)arg;
        ex->cmdbuf_id = h->next_id++;
        ex->cmdbuf_size = XRING_VPU_VDEC_SLOT_BYTES;
        return 0;
    }
    if (req == XRING_VPU_VENC_IOC_RESERVE) {
        struct xring_vpu_venc_exchange_param *vex = (struct xring_vpu_venc_exchange_param *)arg;
        vex->cmdbuf_id = h->next_id++;
        vex->cmdbuf_size = XRING_VPU_VDEC_SLOT_BYTES;
        return 0;
    }
    if (req == XRING_VPU_IOC_LINK_RUN_CMDBUF || req == XRING_VPU_VENC_IOC_LINK_RUN) {
        uint16_t cid = (req == XRING_VPU_IOC_LINK_RUN_CMDBUF)
                           ? ((const struct xring_vpu_vcmd_exchange_param *)arg)->cmdbuf_id
                           : ((const struct xring_vpu_venc_exchange_param *)arg)->cmdbuf_id;
        uint16_t csz = (req == XRING_VPU_IOC_LINK_RUN_CMDBUF)
                           ? ((const struct xring_vpu_vcmd_exchange_param *)arg)->cmdbuf_size
                           : ((const struct xring_vpu_venc_exchange_param *)arg)->cmdbuf_size;
        uint32_t slot_copy[XRING_VPU_VDEC_SLOT_BYTES / 4u];
        off_t off = (off_t)((size_t)cid * XRING_VPU_VDEC_SLOT_BYTES);
        ssize_t nr = pread(h->pool_fd, slot_copy, sizeof(slot_copy), off);
        if (nr != (ssize_t)sizeof(slot_copy) || csz != h->expected_nwords * 4u)
            return -EIO;
        if (memcmp(slot_copy, h->expected_words, h->expected_nwords * 4u) != 0)
            return -EIO;
        /* Verify stale slice-mode word 429 & trailing words were zeroed by posix_write_cmdbuf_mmap. */
        if (slot_copy[429] != 0u || slot_copy[140] != 0u || slot_copy[2047] != 0u)
            return -EIO;
        h->link_run_verified++;
        return 0;
    }
    if (req == XRING_VPU_IOC_WAIT_CMDBUF) {
        struct xring_vpu_vcmd_wait_cmdbuf *wt = (struct xring_vpu_vcmd_wait_cmdbuf *)arg;
        h->wait_calls++;
        if (h->block_wait_on_signal) {
            (void)pause();
            return (g_ut_alarm_fired != 0) ? -ETIMEDOUT : -EINTR;
        }
        if (h->inject_wait_rc != 0)
            return h->inject_wait_rc;
        if (h->override_vdec_wait_id)
            wt->id = h->vdec_wait_ret_id;
        wt->exe_status = XRING_VCMD_EXE_OK;
        return 0;
    }
    if (req == XRING_VPU_VENC_IOC_WAIT) {
        h->wait_calls++;
        if (h->block_wait_on_signal) {
            (void)pause();
            return (g_ut_alarm_fired != 0) ? -ETIMEDOUT : -EINTR;
        }
        return h->inject_wait_rc;
    }
    if (req == XRING_VPU_IOC_RELEASE_CMDBUF || req == XRING_VPU_VENC_IOC_RELEASE) {
        h->release_cnt++;
        return 0;
    }
    if (req == XRING_VPU_IOC_RELEASE_OWNER)
        return 0;
    return -ENOTTY;
}

static void test_posix_write_cmdbuf_mmap_and_noop(const char *tmp_dir)
{
    struct xring_vpu_dev_ops pops;
    struct xring_vpu_vcmd_builder b;
    struct xring_vpu_vcmd_stats st;
    uint32_t noop_words[16];
    uint32_t full_slot[XRING_VPU_VDEC_SLOT_BYTES / 4u];
    uint8_t unaligned_buf[20];
    char pool_path[512];
    char ro_path[512];
    char short_path[512];
    int pool_fd;
    int ro_fd;
    int short_fd;
    int pipe_fds[2];
    const uint16_t test_slots[4] = {0u, 1u, 42u, 126u};
    size_t i;

    (void)mkdir(tmp_dir, 0755);
    xring_vpu_posix_dev_ops(&pops);
    CHECK(pops.write_cmdbuf_fn != NULL);
    CHECK(pops.read_regbuf_fn != NULL);

    /* 1. Validate xring_vpu_vcmd_build_noop_v150 positive, framing, kernel patch & negative bounds. */
    CHECK(xring_vpu_vcmd_build_noop_v150(NULL, UINT64_C(0x18F000000)) == -EINVAL);
    CHECK(xring_vpu_vcmd_init(&b, noop_words, 10u) == 0);
    CHECK(xring_vpu_vcmd_build_noop_v150(&b, UINT64_C(0x18F000000)) == -ENOSPC);
    CHECK(b.len_words == 0u && !b.terminated);
    CHECK(xring_vpu_vcmd_init(&b, noop_words, 16u) == 0);
    CHECK(xring_vpu_vcmd_build_noop_v150(&b, 0u) == -EINVAL);
    CHECK(xring_vpu_vcmd_build_noop_v150(&b, 0x1002u) == -EINVAL);
    CHECK(xring_vpu_vcmd_build_noop_v150(&b, UINT64_C(0xFFFFFFFFFFFFFFC0)) == -EOVERFLOW);
    CHECK(b.len_words == 0u && !b.terminated);

    /* Non-empty builder must be rejected (-EINVAL) so prologue RREG stays at word 0. */
    CHECK(xring_vpu_vcmd_init(&b, noop_words, 16u) == 0);
    CHECK(xring_vpu_vcmd_emit_nop(&b) == 0 && b.len_words == 2u);
    CHECK(xring_vpu_vcmd_build_noop_v150(&b, UINT64_C(0x000000018F000000)) == -EINVAL);
    CHECK(b.len_words == 2u && !b.terminated);

    CHECK(xring_vpu_vcmd_init(&b, noop_words, 16u) == 0);
    CHECK(xring_vpu_vcmd_build_noop_v150(&b, UINT64_C(0x000000018F000000)) == 0);
    CHECK(b.len_words == 12u && xring_vpu_vcmd_size_bytes(&b) == 48u && b.terminated);
    /* Second call on already-terminated builder must fail with -EPERM. */
    CHECK(xring_vpu_vcmd_build_noop_v150(&b, UINT64_C(0x000000018F000000)) == -EPERM);
    CHECK(xring_vpu_vcmd_validate_stream(
              b.words, b.len_words,
              XRING_VCMD_VAL_REQUIRE_END | XRING_VCMD_VAL_REQUIRE_ZERO_PAD |
                  XRING_VCMD_VAL_STRICT_IOVA,
              &st) == 0);
    CHECK(st.insn_count == 4u && st.rreg_count == 2u && st.nop_count == 1u && st.end_count == 1u);
    CHECK(xring_vpu_vcmd_verify_kernel_v150_framing(b.words, b.len_words, true) == 0);
    /* Simulate kernel _set_rreg_addr() patching on the 48-byte noop stream. */
    {
        uint32_t patched[12];
        uint64_t fake_reg_ba = UINT64_C(0x000000081FC00000);
        uint64_t exe_dst = fake_reg_ba + XRING_VCMD_REGBUF_OFF_EXE_ID;
        memcpy(patched, b.words, sizeof(patched));
        patched[1] = (uint32_t)(exe_dst & 0xFFFFFFFFu);
        patched[2] = (uint32_t)(exe_dst >> 32);
        patched[7] = (uint32_t)(fake_reg_ba & 0xFFFFFFFFu);
        patched[8] = (uint32_t)(fake_reg_ba >> 32);
        CHECK(patched[4] == XRING_VCMD_OPCODE_NOP && patched[5] == 0u);
        CHECK(patched[10] == XRING_VCMD_OPCODE_END && patched[11] == 0u);
        CHECK(xring_vpu_vcmd_validate_stream(
                  patched, 12u,
                  XRING_VCMD_VAL_REQUIRE_END | XRING_VCMD_VAL_REQUIRE_ZERO_PAD |
                      XRING_VCMD_VAL_STRICT_IOVA,
                  NULL) == 0);
        CHECK(xring_vpu_vcmd_verify_kernel_v150_framing(patched, 12u, true) == 0);
    }

    /* 2. Real 2 MiB memfd/file mmap write verification across slots 0, 1, 42, 126. */
    pool_fd = create_pool_backing_fd(tmp_dir, pool_path, sizeof(pool_path));
    CHECK(pool_fd >= 0);
    if (pool_fd >= 0) {
        CHECK(fill_fd_pattern(pool_fd, XRING_VPU_VDEC_POOL_TOTAL_SIZE, 0xA5u) == 0);

        for (i = 0u; i < sizeof(test_slots) / sizeof(test_slots[0]); i++) {
            uint16_t cid = test_slots[i];
            uint8_t slot_rb[XRING_VPU_VDEC_SLOT_BYTES];
            uint8_t guard_byte = 0u;
            off_t slot_off = (off_t)((size_t)cid * XRING_VPU_VDEC_SLOT_BYTES);
            size_t z;

            CHECK(pops.write_cmdbuf_fn(NULL, pool_fd, cid, b.words, b.len_words) == 0);
            CHECK(pread(pool_fd, slot_rb, sizeof(slot_rb), slot_off) == (ssize_t)sizeof(slot_rb));
            CHECK(memcmp(slot_rb, b.words, b.len_words * 4u) == 0);
            for (z = b.len_words * 4u; z < sizeof(slot_rb); z++) {
                if (slot_rb[z] != 0u) {
                    CHECK(slot_rb[z] == 0u);
                    break;
                }
            }
            /* Check untouched sentinel right after last slot (STATUS_POOL start 0x0FE000). */
            CHECK(pread(pool_fd, &guard_byte, 1u, (off_t)XRING_VPU_VDEC_STATUS_POOL_OFF) == 1);
            CHECK(guard_byte == 0xA5u);
            if (cid > 1u && cid < 126u) {
                CHECK(pread(pool_fd, &guard_byte, 1u, slot_off - 1) == 1 && guard_byte == 0xA5u);
                CHECK(pread(pool_fd, &guard_byte, 1u, slot_off + XRING_VPU_VDEC_SLOT_BYTES) == 1 &&
                      guard_byte == 0xA5u);
            }
        }

        /* Exact 8192-byte full-slot boundary write into final slot 126. */
        for (i = 0u; i < XRING_VPU_VDEC_SLOT_BYTES / 4u; i++)
            full_slot[i] = 0x5A000000u | (uint32_t)i;
        CHECK(pops.write_cmdbuf_fn(NULL, pool_fd, 126u, full_slot,
                                   XRING_VPU_VDEC_SLOT_BYTES / 4u) == 0);
        {
            uint32_t rb_full[XRING_VPU_VDEC_SLOT_BYTES / 4u];
            uint8_t status0 = 0u;
            CHECK(pread(pool_fd, rb_full, sizeof(rb_full),
                        (off_t)(126u * XRING_VPU_VDEC_SLOT_BYTES)) == (ssize_t)sizeof(rb_full));
            CHECK(memcmp(rb_full, full_slot, sizeof(full_slot)) == 0);
            CHECK(pread(pool_fd, &status0, 1u, (off_t)XRING_VPU_VDEC_STATUS_POOL_OFF) == 1 &&
                  status0 == 0xA5u);
        }

        /* 3. Exhaustive Fail-Closed negative checks on posix_write_cmdbuf_mmap & xring_vpu_write_cmdbuf_mmap. */
        memset(unaligned_buf, 0x33, sizeof(unaligned_buf));
        CHECK(pops.write_cmdbuf_fn(NULL, -1, 0u, b.words, b.len_words) == -EBADF);
        CHECK(pops.write_cmdbuf_fn(NULL, pool_fd, 0u, NULL, b.len_words) == -EINVAL);
        CHECK(pops.write_cmdbuf_fn(NULL, pool_fd, 0u, b.words, 0u) == -EINVAL);
        CHECK(pops.write_cmdbuf_fn(NULL, pool_fd, 0u,
                                   (const uint32_t *)(const void *)(unaligned_buf + 1u), 2u) == -EINVAL);
        CHECK(pops.write_cmdbuf_fn(NULL, pool_fd, 0u, b.words, (SIZE_MAX / 4u) + 1u) == -EOVERFLOW);
        CHECK(pops.write_cmdbuf_fn(NULL, pool_fd, 0u, full_slot,
                                   (XRING_VPU_VDEC_SLOT_BYTES / 4u) + 1u) == -EFBIG);
        CHECK(pops.write_cmdbuf_fn(NULL, pool_fd, 127u, b.words, b.len_words) == -EINVAL);
        CHECK(pops.write_cmdbuf_fn(NULL, pool_fd, 65535u, b.words, b.len_words) == -EINVAL);

        CHECK(xring_vpu_write_cmdbuf_mmap(-1, 0u, b.words, 48u, 0u) == -EBADF);
        CHECK(xring_vpu_write_cmdbuf_mmap(pool_fd, 0u, NULL, 48u, 0u) == -EINVAL);
        CHECK(xring_vpu_write_cmdbuf_mmap(pool_fd, 0u, b.words, 0u, 0u) == -EINVAL);
        CHECK(xring_vpu_write_cmdbuf_mmap(pool_fd, 0u, unaligned_buf, 1u, 0u) == -EINVAL);
        CHECK(xring_vpu_write_cmdbuf_mmap(pool_fd, 0u, unaligned_buf, 2u, 0u) == -EINVAL);
        CHECK(xring_vpu_write_cmdbuf_mmap(pool_fd, 0u, unaligned_buf, 3u, 0u) == -EINVAL);
        CHECK(xring_vpu_write_cmdbuf_mmap(pool_fd, 0u, unaligned_buf, 6u, 0u) == -EINVAL);
        CHECK(xring_vpu_write_cmdbuf_mmap(pool_fd, 0u, full_slot,
                                          XRING_VPU_VDEC_SLOT_BYTES + 4u, 0u) == -EFBIG);
        CHECK(xring_vpu_write_cmdbuf_mmap(pool_fd, 0u, b.words, 48u, 16u) == -EINVAL);
        CHECK(xring_vpu_write_cmdbuf_mmap(pool_fd, 0u, b.words, 48u, 34u) == -EINVAL);
        CHECK(xring_vpu_write_cmdbuf_mmap(pool_fd, 0u, b.words, 48u,
                                          XRING_VPU_VDEC_CMDBUF_POOL_SIZE + 4u) == -EINVAL);
        CHECK(xring_vpu_write_cmdbuf_mmap(pool_fd, 20u, b.words, 48u, 65536u) == -EOVERFLOW);

        /* 4. Symmetric munmap zero-VMA-leak check across 256 consecutive writes. */
        {
            size_t maps_before;
            size_t maps_after;
            for (i = 0u; i < 16u; i++)
                CHECK(pops.write_cmdbuf_fn(NULL, pool_fd, (uint16_t)(i % 8u), b.words, b.len_words) == 0);
            maps_before = count_proc_self_maps_lines();
            for (i = 0u; i < 256u; i++)
                CHECK(pops.write_cmdbuf_fn(NULL, pool_fd, (uint16_t)(i % 127u), b.words, b.len_words) == 0);
            maps_after = count_proc_self_maps_lines();
            if (maps_before > 0u)
                CHECK(maps_after <= maps_before + 4u);
        }

        /* 5. Hybrid E2E xring_vpu_session using REAL posix_read_regbuf_mmap + posix_write_cmdbuf_mmap! */
        {
            struct hybrid_mmap_ctx hctx;
            struct xring_vpu_dev_ops hops;
            struct xring_vpu_session hs;
            struct xring_vpu_health_report hrep;
            uint32_t vcmd_ver = XRING_VPU_VCMD_HW_VER_1_5_0;
            uint32_t vcd_id = 0x90010000u;
            uint32_t vdec_bid = XRING_VPU_HW_BUILD_ID_VC9000D;
            uint32_t vce_id = XRING_VPU_VCE_HW_VER_O1;
            uint32_t venc_bid = 0x00001001u;
            uint32_t exe = 99u;

            /* Seed VDEC & VENC tail-page regbuf inside the 2 MiB memfd. */
            CHECK(fill_fd_pattern(pool_fd, XRING_VPU_VDEC_POOL_TOTAL_SIZE, 0xFFu) == 0);
            CHECK(pwrite(pool_fd, &vcmd_ver, 4u, (off_t)XRING_VPU_VDEC_REGBUF_POOL_OFF) == 4);
            CHECK(pwrite(pool_fd, &vcd_id, 4u,
                         (off_t)(XRING_VPU_VDEC_REGBUF_POOL_OFF + XRING_VPU_VDEC_MAIN_OFF)) == 4);
            CHECK(pwrite(pool_fd, &vdec_bid, 4u,
                         (off_t)(XRING_VPU_VDEC_REGBUF_POOL_OFF + XRING_VPU_VDEC_MAIN_OFF +
                                 XRING_VPU_HW_BUILD_ID_OFF)) == 4);
            CHECK(pwrite(pool_fd, &vce_id, 4u,
                         (off_t)(XRING_VPU_VDEC_REGBUF_POOL_OFF + XRING_VPU_VENC_MAIN_OFF)) == 4);
            CHECK(pwrite(pool_fd, &venc_bid, 4u,
                         (off_t)(XRING_VPU_VDEC_REGBUF_POOL_OFF + XRING_VPU_VENC_MAIN_OFF +
                                 XRING_VPU_VENC_HW_BUILD_ID_OFF)) == 4);

            /* VDEC full session via real posix_read_regbuf_mmap + posix_write_cmdbuf_mmap. */
            memset(&hctx, 0, sizeof(hctx));
            hctx.pool_fd = pool_fd;
            hctx.main_off = XRING_VPU_VDEC_MAIN_OFF;
            hctx.next_id = 3u;
            memcpy(hctx.expected_words, b.words, b.len_words * 4u);
            hctx.expected_nwords = b.len_words;
            memset(&hops, 0, sizeof(hops));
            hops.open_fn = hm_open;
            hops.close_fn = hm_close;
            hops.ioctl_fn = hm_ioctl;
            hops.read_regbuf_fn = pops.read_regbuf_fn;
            hops.write_cmdbuf_fn = pops.write_cmdbuf_fn;
            hops.user_ctx = &hctx;

            CHECK(xring_vpu_session_init(&hs, &hops, 0u) == 0);
            CHECK(xring_vpu_session_open(&hs, "/dev/xring_vdec", XRING_VCMD_MOD_DECODER, &hrep) == 0);
            CHECK(hrep.healthy && hrep.hw_build_id == XRING_VPU_HW_BUILD_ID_VC9000D);
            CHECK(xring_vpu_session_submit_and_wait(&hs, b.words, b.len_words, 0u, 0u, &exe) == 0);
            CHECK(exe == XRING_VCMD_EXE_OK && hctx.link_run_verified == 1u && hctx.release_cnt == 1u);
            xring_vpu_session_destroy(&hs);

            /* VENC full session via real posix_read_regbuf_mmap + posix_write_cmdbuf_mmap. */
            hctx.main_off = XRING_VPU_VENC_MAIN_OFF;
            hctx.next_id = 5u;
            hctx.venc_reg_hw_addr = UINT64_C(0x000000001FC00000);
            CHECK(xring_vpu_session_init(&hs, &hops, 0u) == 0);
            CHECK(xring_vpu_session_open(&hs, "/dev/xring_venc", XRING_VCMD_MOD_ENCODER, &hrep) == 0);
            CHECK(hrep.healthy && hrep.hw_build_id == 0x00001001u &&
                  hs.mem_param.mmu_phy_vcmd_regbuf_addr == 0x1FC00000u);
            CHECK(xring_vpu_session_submit_and_wait(&hs, b.words, b.len_words, 0u, 0u, &exe) == 0);
            CHECK(exe == XRING_VCMD_EXE_OK && hctx.link_run_verified == 2u && hctx.release_cnt == 2u);
            xring_vpu_session_destroy(&hs);

            /*
             * 5b. Kernel-safety WAIT failure invariants (no premature RELEASE_CMDBUF on
             * in-flight has_end_cmd=1 jobs; reject VENC +1 incomplete & VDEC wrong wt.id).
             */
            /* VDEC WAIT returning -EPERM (kernel -1 on timeout/signal): 0 premature RELEASE. */
            hctx.main_off = XRING_VPU_VDEC_MAIN_OFF;
            hctx.next_id = 7u;
            hctx.release_cnt = 0u;
            hctx.inject_wait_rc = -EPERM;
            CHECK(xring_vpu_session_init(&hs, &hops, 0u) == 0);
            CHECK(xring_vpu_session_open(&hs, "/dev/xring_vdec", XRING_VCMD_MOD_DECODER, NULL) == 0);
            CHECK(xring_vpu_session_submit_and_wait(&hs, b.words, b.len_words, 0u, 0u, &exe) == -EPERM);
            CHECK(hctx.release_cnt == 0u && xring_vpu_session_state(&hs) == XRING_VPU_DEV_FAULT);
            xring_vpu_session_destroy(&hs);

            /* VDEC WAIT returning rc=0 with wt.id=ANY_CMDBUF_ID (0xFFFF) vs wrong active slot id. */
            hctx.inject_wait_rc = 0;
            hctx.override_vdec_wait_id = true;
            hctx.vdec_wait_ret_id = 0xFFFFu;
            hctx.release_cnt = 0u;
            CHECK(xring_vpu_session_init(&hs, &hops, 0u) == 0);
            CHECK(xring_vpu_session_open(&hs, "/dev/xring_vdec", XRING_VCMD_MOD_DECODER, NULL) == 0);
            CHECK(xring_vpu_session_submit_and_wait(&hs, b.words, b.len_words, 0u, 0u, &exe) == -EIO);
            CHECK(hctx.release_cnt == 1u && xring_vpu_session_state(&hs) == XRING_VPU_DEV_FAULT);
            xring_vpu_session_destroy(&hs);

            hctx.vdec_wait_ret_id = 42u;
            hctx.release_cnt = 0u;
            CHECK(xring_vpu_session_init(&hs, &hops, 0u) == 0);
            CHECK(xring_vpu_session_open(&hs, "/dev/xring_vdec", XRING_VCMD_MOD_DECODER, NULL) == 0);
            CHECK(xring_vpu_session_submit_and_wait(&hs, b.words, b.len_words, 0u, 0u, &exe) == -EIO);
            CHECK(hctx.release_cnt == 0u && xring_vpu_session_state(&hs) == XRING_VPU_DEV_FAULT);
            xring_vpu_session_destroy(&hs);
            hctx.override_vdec_wait_id = false;

            /* VENC WAIT returning +1 (cmdbuf_run_done == 0 in vcx_vcmd_driver.c:3256): Fail-Closed, 0 RELEASE. */
            hctx.main_off = XRING_VPU_VENC_MAIN_OFF;
            hctx.next_id = 9u;
            hctx.release_cnt = 0u;
            hctx.inject_wait_rc = 1;
            CHECK(xring_vpu_session_init(&hs, &hops, 0u) == 0);
            CHECK(xring_vpu_session_open(&hs, "/dev/xring_venc", XRING_VCMD_MOD_ENCODER, NULL) == 0);
            CHECK(xring_vpu_session_submit_and_wait(&hs, b.words, b.len_words, 0u, 0u, &exe) == -EIO);
            CHECK(hctx.release_cnt == 0u && xring_vpu_session_state(&hs) == XRING_VPU_DEV_FAULT);
            xring_vpu_session_destroy(&hs);
            hctx.inject_wait_rc = 0;

            /* Real one-shot SIGALRM interrupting blocking WAIT: 1 call, -ETIMEDOUT, 0 premature RELEASE. */
            {
                struct sigaction sa;
                struct sigaction old_sa;
                struct itimerval itv;
                struct itimerval old_itv;
                struct timespec t0;
                struct timespec t1;
                long elapsed_ms;

                hctx.main_off = XRING_VPU_VDEC_MAIN_OFF;
                hctx.next_id = 11u;
                hctx.wait_calls = 0u;
                hctx.release_cnt = 0u;
                hctx.block_wait_on_signal = true;
                CHECK(xring_vpu_session_init(&hs, &hops, 0u) == 0);
                CHECK(xring_vpu_session_open(&hs, "/dev/xring_vdec", XRING_VCMD_MOD_DECODER, NULL) == 0);
                g_ut_alarm_fired = 0;
                memset(&sa, 0, sizeof(sa));
                sa.sa_handler = ut_alarm_handler;
                sigemptyset(&sa.sa_mask);
                sa.sa_flags = 0;
                CHECK(sigaction(SIGALRM, &sa, &old_sa) == 0);
                memset(&itv, 0, sizeof(itv));
                itv.it_value.tv_usec = 20000;
                CHECK(clock_gettime(CLOCK_MONOTONIC, &t0) == 0);
                CHECK(setitimer(ITIMER_REAL, &itv, &old_itv) == 0);
                CHECK(xring_vpu_session_submit_and_wait(&hs, b.words, b.len_words, 0u, 0u, &exe) == -ETIMEDOUT);
                CHECK(clock_gettime(CLOCK_MONOTONIC, &t1) == 0);
                (void)setitimer(ITIMER_REAL, &old_itv, NULL);
                (void)sigaction(SIGALRM, &old_sa, NULL);
                elapsed_ms = (t1.tv_sec - t0.tv_sec) * 1000L + (t1.tv_nsec - t0.tv_nsec) / 1000000L;
                CHECK(g_ut_alarm_fired == 1 && hctx.wait_calls == 1u && hctx.release_cnt == 0u);
                CHECK(elapsed_ms >= 10L && elapsed_ms < 500L);
                CHECK(xring_vpu_session_state(&hs) == XRING_VPU_DEV_FAULT);
                xring_vpu_session_destroy(&hs);
                hctx.block_wait_on_signal = false;
            }
        }

        close(pool_fd);
        if (pool_path[0] != '\0')
            (void)unlink(pool_path);
    }

    /* 6. MAP_FAILED (O_RDONLY regular file), truncated file (SIGBUS guard), and pipe (-ENODEV). */
    CHECK(snprintf(ro_path, sizeof(ro_path), "%s/ro_pool_2m.bin", tmp_dir) < (int)sizeof(ro_path));
    CHECK(snprintf(short_path, sizeof(short_path), "%s/short_pool.bin", tmp_dir) < (int)sizeof(short_path));
    (void)unlink(ro_path);
    (void)unlink(short_path);
    ro_fd = open(ro_path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    CHECK(ro_fd >= 0);
    if (ro_fd >= 0) {
        CHECK(ftruncate(ro_fd, (off_t)XRING_VPU_VDEC_POOL_TOTAL_SIZE) == 0);
        close(ro_fd);
        ro_fd = open(ro_path, O_RDONLY | O_CLOEXEC);
        CHECK(ro_fd >= 0);
        if (ro_fd >= 0) {
            CHECK(pops.write_cmdbuf_fn(NULL, ro_fd, 0u, b.words, b.len_words) == -EACCES);
            close(ro_fd);
        }
        (void)unlink(ro_path);
    }
    short_fd = open(short_path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    CHECK(short_fd >= 0);
    if (short_fd >= 0) {
        CHECK(ftruncate(short_fd, 4096) == 0);
        CHECK(pops.write_cmdbuf_fn(NULL, short_fd, 0u, b.words, b.len_words) == -EFBIG);
        close(short_fd);
        (void)unlink(short_path);
    }
    if (pipe(pipe_fds) == 0) {
        CHECK(pops.write_cmdbuf_fn(NULL, pipe_fds[1], 0u, b.words, b.len_words) == -ENODEV);
        close(pipe_fds[0]);
        close(pipe_fds[1]);
    }
    (void)rmdir(tmp_dir);
}

/* 8-thread TSan concurrency stress test on shared device session + encoders. */
struct worker_arg {
    struct xring_vpu_session *sess;
    struct mock_vdec         *mock;
    int                       tid;
    atomic_int               *poisoned_flag;
};

static void *tsan_worker(void *arg)
{
    struct worker_arg *wa = (struct worker_arg *)arg;
    uint32_t words[2048];
    struct xring_vpu_vcmd_builder b;
    int iter;

    for (iter = 0; iter < 40; iter++) {
        enum xring_vpu_golden_profile prof =
            (enum xring_vpu_golden_profile)((wa->tid + iter) % 5);
        uint32_t exe = 0u;
        int rc;

        CHECK(xring_vpu_vcmd_init(&b, words, 2048u) == 0);
        CHECK(xring_vpu_build_golden_profile(prof, (iter & 1) != 0, (iter & 2) != 0,
                                             &b, NULL, NULL, 0u, NULL) == 0);
        if (wa->tid == 0 && iter == 20) {
            pthread_mutex_lock(&wa->mock->mu);
            wa->mock->regbuf[(wa->mock->main_off + XRING_VPU_HW_BUILD_ID_OFF) >> 2] =
                XRING_VPU_HW_BUILD_ID_POISON_7D;
            pthread_mutex_unlock(&wa->mock->mu);
            atomic_store(wa->poisoned_flag, 1);
        }
        rc = xring_vpu_session_submit_and_wait(wa->sess, b.words, b.len_words, 0u, 0u, &exe);
        if (rc == 0) {
            CHECK(exe == XRING_VCMD_EXE_OK);
        } else {
            CHECK(rc == -EIO);
        }
    }
    return NULL;
}

struct mmap_tsan_arg {
    int pool_fd;
    uint16_t slot_id;
};

static void *mmap_tsan_worker(void *arg)
{
    struct mmap_tsan_arg *ma = (struct mmap_tsan_arg *)arg;
    uint32_t payload[12];
    uint32_t rb[XRING_VPU_VDEC_SLOT_BYTES / 4u];
    int round;
    size_t k;

    for (round = 0; round < 16; round++) {
        for (k = 0u; k < 12u; k++)
            payload[k] = 0xC0000000u | ((uint32_t)ma->slot_id << 16) |
                         ((uint32_t)round << 8) | (uint32_t)k;
        CHECK(xring_vpu_write_cmdbuf_mmap(ma->pool_fd, ma->slot_id, payload,
                                          sizeof(payload), XRING_VPU_VDEC_SLOT_BYTES) == 0);
        CHECK(pread(ma->pool_fd, rb, sizeof(rb),
                    (off_t)((size_t)ma->slot_id * XRING_VPU_VDEC_SLOT_BYTES)) ==
              (ssize_t)sizeof(rb));
        CHECK(memcmp(rb, payload, sizeof(payload)) == 0);
        CHECK(rb[429] == 0u && rb[2047] == 0u);
    }
    return NULL;
}

static void test_concurrency_tsan(const char *tmp_dir)
{
    struct mock_vdec m;
    struct xring_vpu_dev_ops ops;
    struct xring_vpu_session s;
    pthread_t th[8];
    struct worker_arg wa[8];
    atomic_int poisoned = 0;
    int i;

    init_mock(&m, 0x90010000u, 0x1FDEu);
    memset(&ops, 0, sizeof(ops));
    ops.open_fn = mv_open; ops.close_fn = mv_close; ops.ioctl_fn = mv_ioctl;
    ops.read_regbuf_fn = mv_read_reg; ops.write_cmdbuf_fn = mv_write_cmd;
    ops.user_ctx = &m;
    CHECK(xring_vpu_session_init(&s, &ops, 0x7777ULL) == 0);
    CHECK(xring_vpu_session_open(&s, "/dev/xring_vdec", XRING_VCMD_MOD_DECODER, NULL) == 0);

    for (i = 0; i < 8; i++) {
        wa[i].sess = &s;
        wa[i].mock = &m;
        wa[i].tid = i;
        wa[i].poisoned_flag = &poisoned;
        CHECK(pthread_create(&th[i], NULL, tsan_worker, &wa[i]) == 0);
    }
    for (i = 0; i < 8; i++)
        pthread_join(th[i], NULL);

    CHECK(atomic_load(&poisoned) == 1);
    CHECK(xring_vpu_session_state(&s) == XRING_VPU_DEV_POISONED);
    CHECK(m.reserve_cnt == m.release_cnt);
    xring_vpu_session_destroy(&s);
    pthread_mutex_destroy(&m.mu);

    /* Concurrent 8-thread disjoint-slot POSIX mmap writes into a shared 2 MiB pool. */
    {
        char mpath[512];
        int mfd;
        (void)mkdir(tmp_dir, 0755);
        mfd = create_pool_backing_fd(tmp_dir, mpath, sizeof(mpath));
        CHECK(mfd >= 0);
        if (mfd >= 0) {
            pthread_t mth[8];
            struct mmap_tsan_arg ma[8];
            CHECK(fill_fd_pattern(mfd, XRING_VPU_VDEC_POOL_TOTAL_SIZE, 0xA5u) == 0);
            for (i = 0; i < 8; i++) {
                ma[i].pool_fd = mfd;
                ma[i].slot_id = (uint16_t)(i * 2);
                CHECK(pthread_create(&mth[i], NULL, mmap_tsan_worker, &ma[i]) == 0);
            }
            for (i = 0; i < 8; i++)
                pthread_join(mth[i], NULL);
            close(mfd);
            if (mpath[0] != '\0')
                (void)unlink(mpath);
        }
        (void)rmdir(tmp_dir);
    }
}

static void test_fuzz_20000_rounds(void)
{
    uint32_t seed = 0xC0FFEE17u;
    uint8_t bytes[512];
    uint32_t words[128];
    char dump_buf[2048];
    uint32_t r;
    const uint32_t rounds = 20000u;

    for (r = 0u; r < rounds; r++) {
        size_t len = (size_t)(xorshift32(&seed) % sizeof(bytes));
        size_t nwords = 0u;
        size_t i;
        for (i = 0u; i + 4u <= len; i += 4u) {
            uint32_t v = xorshift32(&seed);
            memcpy(&bytes[i], &v, 4u);
        }
        /* Occasionally synthesize valid-looking opcode headers to exercise deep branches. */
        if ((r & 3u) == 0u && len >= 8u) {
            static const uint32_t ops[8] = {
                XRING_VCMD_OPCODE_WREG, XRING_VCMD_OPCODE_END, XRING_VCMD_OPCODE_NOP,
                XRING_VCMD_OPCODE_STALL, XRING_VCMD_OPCODE_RREG, XRING_VCMD_OPCODE_INT,
                XRING_VCMD_OPCODE_JMP, XRING_VCMD_OPCODE_CLRINT
            };
            uint32_t h = ops[xorshift32(&seed) & 7u] | (xorshift32(&seed) & 0x07FFFFFFu);
            memcpy(bytes, &h, 4u);
        }

        if (xring_vpu_vcmd_from_le_bytes(bytes, len, words, 128u, &nwords) == 0) {
            struct xring_vpu_vcmd_stats st;
            uint32_t flags = (r & 1u)
                                 ? (XRING_VCMD_VAL_REQUIRE_END | XRING_VCMD_VAL_REQUIRE_ZERO_PAD |
                                    XRING_VCMD_VAL_STRICT_IOVA)
                                 : 0u;
            (void)xring_vpu_vcmd_validate_stream(words, nwords, flags, &st);
            (void)xring_vpu_vcmd_dump_stream(words, nwords, (r & 2u) != 0u,
                                             dump_buf, sizeof(dump_buf), NULL);
        }
        if (len >= sizeof(struct xring_vpu_pp0_regblk)) {
            struct xring_vpu_pp0_regblk blk;
            struct xring_vpu_pp0_params out_p;
            memcpy(&blk, bytes, sizeof(blk));
            if ((r & 7u) == 0u) {
                const uint16_t *t = xring_vpu_pp0_swreg_table(NULL);
                memcpy(blk.swreg, t, sizeof(blk.swreg));
            }
            (void)xring_vpu_pp0_decode_regs(&blk, &out_p);
        }
        if (len >= sizeof(struct xring_vpu_ppu0_user_cfg)) {
            struct xring_vpu_ppu0_user_cfg ucfg;
            memcpy(&ucfg, bytes, sizeof(ucfg));
            (void)xring_vpu_ppu0_user_cfg_validate(&ucfg);
        }
        {
            uint8_t a, b, c;
            bool f;
            (void)xring_vpu_vui_parse_bt709(bytes, len, (r & 1u) != 0u, &a, &b, &c, &f);
        }
    }
    CHECK(r == rounds);
}

static void test_rate_control_extension(void)
{
    struct xring_vpu_rc_config cfg;
    struct xring_vpu_rc_ctx ctx;
    struct xring_vpu_rc_frame_in fin;
    struct xring_vpu_rc_decision dec;
    struct xring_vpu_rc_stats st;
    struct xring_vpu_venc_params vp;
    uint32_t words[2048];
    struct xring_vpu_vcmd_builder vb;
    uint8_t vui[32];
    size_t vui_len = 0u;
    uint32_t f;

    /* Invalid config rejections */
    memset(&cfg, 0, sizeof(cfg));
    CHECK(xring_vpu_rc_init(&ctx, &cfg) == -EINVAL);
    cfg.mode = XRING_VPU_RC_CBR;
    cfg.codec = XRING_VPU_ENC_H264;
    cfg.width = 3840u; cfg.height = 2160u;
    cfg.bit_depth = 10u; /* H.264 10-bit disallowed */
    cfg.fps_num = 60000u; cfg.fps_den = 1001u;
    cfg.target_bitrate_bps = 80000000u;
    cfg.gop_size = 60u;
    cfg.qp_min = 8u; cfg.qp_max = 48u;
    cfg.init_qp = XRING_VPU_RC_AUTO_INIT_QP;
    CHECK(xring_vpu_rc_init(&ctx, &cfg) == -EINVAL);

    /* HEVC 10-bit P010 high-bitrate 4K59.94: first-frame QP MUST unlock below OEM QP>=26 floor! */
    cfg.codec = XRING_VPU_ENC_HEVC;
    cfg.i_qp_delta = -2;
    cfg.scene_cut_ratio_pm = 2200u;
    cfg.allow_frame_skip = true;
    CHECK(xring_vpu_rc_init(&ctx, &cfg) == 0);
    memset(&fin, 0, sizeof(fin));
    fin.mad_metric = 100u;
    CHECK(xring_vpu_rc_begin_frame(&ctx, &fin, &dec) == 0);
    CHECK(dec.is_idr && dec.qp_bd_offset == 12u);
    CHECK(dec.qp < XRING_VPU_RC_LEGACY_OEM_QP_FLOOR); /* Bypasses stock VCEncInitRc QP>=26 floor */
    CHECK(xring_vpu_rc_begin_frame(&ctx, &fin, &dec) == -EBUSY);

    /* Apply directly onto xring_vpu_venc_params and emit valid VCMD job */
    memset(&vp, 0, sizeof(vp));
    vp.in_y_iova = UINT64_C(0x0000000720000000);
    vp.in_c_iova = UINT64_C(0x0000000722000000);
    vp.recon_y_iova = UINT64_C(0x0000000724000000);
    vp.out_strm_iova = UINT64_C(0x0000000726000000);
    vp.out_strm_cap = 4u * 1024u * 1024u;
    vp.status_iova = UINT64_C(0x0000000727000000);
    vp.vui.color_space = XRING_VPU_COLOR_BT2020_PQ;
    vp.vui.timing_info_present = true;
    vp.vui.num_units_in_tick = 1001u;
    vp.vui.time_scale = 60000u;
    CHECK(xring_vpu_rc_apply_to_venc_params(&dec, &cfg, &vp) == 0);
    CHECK(vp.qp_init == dec.qp && vp.input_fmt == XRING_VPU_FMT_P010 && vp.idr_frame);
    CHECK(xring_vpu_vcmd_init(&vb, words, 2048u) == 0);
    CHECK(xring_vpu_build_venc_job(&vb, &vp, vui, sizeof(vui), &vui_len) == 0);
    CHECK(xring_vpu_rc_end_frame(&ctx, (uint32_t)(dec.target_bits / 8u), dec.qp, 100u) == 0);
    CHECK(xring_vpu_rc_end_frame(&ctx, 1000u, 20u, 100u) == -EINVAL); /* not in_frame */

    /* Scene-cut detection + CBR feedback loop (overshoot raises QP, undershoot lowers QP) */
    {
        uint8_t qp_before = 0u, qp_after_over = 0u, qp_after_under = 0u;
        bool saw_scenecut = false;
        for (f = 1u; f < 10u; f++) {
            fin.mad_metric = (f == 5u) ? 400u : 100u;
            CHECK(xring_vpu_rc_begin_frame(&ctx, &fin, &dec) == 0);
            if (f == 1u) qp_before = dec.qp;
            if (f == 5u && dec.scene_cut_detected && dec.is_idr) saw_scenecut = true;
            /* Deliberate overshoot to push VBV fullness up */
            CHECK(xring_vpu_rc_end_frame(&ctx, (uint32_t)((ctx.avg_frame_bits * 3u) / 8u), dec.qp, 100u) == 0);
        }
        CHECK(saw_scenecut);
        fin.mad_metric = 100u;
        CHECK(xring_vpu_rc_begin_frame(&ctx, &fin, &dec) == 0);
        qp_after_over = dec.qp;
        CHECK(qp_after_over > qp_before);
        CHECK(xring_vpu_rc_end_frame(&ctx, 1000u, dec.qp, 100u) == 0);

        for (f = 0u; f < 16u; f++) {
            CHECK(xring_vpu_rc_begin_frame(&ctx, &fin, &dec) == 0);
            CHECK(xring_vpu_rc_end_frame(&ctx, 2048u, dec.qp, 100u) == 0);
        }
        CHECK(xring_vpu_rc_begin_frame(&ctx, &fin, &dec) == 0);
        qp_after_under = dec.qp;
        CHECK(qp_after_under < qp_after_over);
        CHECK(xring_vpu_rc_end_frame(&ctx, 0u, dec.qp, 100u) == 0); /* simulated skip */
    }
    CHECK(xring_vpu_rc_get_stats(&ctx, &st) == 0);
    CHECK(st.frames_coded == 27u && st.frames_skipped == 1u && st.scene_cut_idrs == 1u);

    /* Explicit init_qp=10 in CQP & VBR mode validation */
    CHECK(xring_vpu_rc_reset(&ctx) == 0);
    cfg.mode = XRING_VPU_RC_VBR;
    cfg.target_bitrate_bps = 12000000u;
    cfg.max_bitrate_bps = 8000000u; /* invalid: max < target */
    CHECK(xring_vpu_rc_init(&ctx, &cfg) == -EINVAL);
    cfg.max_bitrate_bps = 24000000u;
    cfg.qp_min = 0u; cfg.init_qp = 10u;
    CHECK(xring_vpu_rc_init(&ctx, &cfg) == 0);
    CHECK(xring_vpu_rc_begin_frame(&ctx, NULL, &dec) == 0 && dec.qp == 10u);
    CHECK(xring_vpu_rc_end_frame(&ctx, 0xFFFFFFFFu, 10u, 0u) == 0); /* saturating math, no UB */
    CHECK(xring_vpu_rc_begin_frame(&ctx, NULL, &dec) == 0 && dec.qp <= cfg.qp_max);
    CHECK(xring_vpu_rc_end_frame(&ctx, 100u, dec.qp, 0u) == 0);

    cfg.mode = XRING_VPU_RC_CQP;
    cfg.max_bitrate_bps = 0u;
    cfg.init_qp = 18u; cfg.i_qp_delta = -3;
    CHECK(xring_vpu_rc_init(&ctx, &cfg) == 0);
    CHECK(xring_vpu_rc_begin_frame(&ctx, NULL, &dec) == 0 && dec.is_idr && dec.qp == 15u);
    CHECK(xring_vpu_rc_end_frame(&ctx, 500000u, dec.qp, 0u) == 0);
    CHECK(xring_vpu_rc_begin_frame(&ctx, NULL, &dec) == 0 && !dec.is_idr && dec.qp == 18u);
    CHECK(xring_vpu_rc_end_frame(&ctx, 500000u, dec.qp, 0u) == 0);

    /* Skipped scene-cut frame must NOT inflate scene_cut_idrs past idr_frames */
    {
        struct xring_vpu_rc_config bad_cfg = cfg;
        bad_cfg.width = 0u;
        CHECK(xring_vpu_rc_apply_to_venc_params(&dec, &bad_cfg, &vp) == -EINVAL);

        cfg.mode = XRING_VPU_RC_CBR;
        cfg.fps_num = 2400000000u; cfg.fps_den = 10000000u; /* 240 fps, exercises 128-bit math */
        cfg.target_bitrate_bps = 240000000u;
        cfg.max_bitrate_bps = 240000000u;
        cfg.scene_cut_ratio_pm = 2000u;
        CHECK(xring_vpu_rc_init(&ctx, &cfg) == 0);
        CHECK(ctx.avg_frame_bits == 1000000u);
        fin.force_idr = false; fin.mad_metric = 100u;
        for (f = 0u; f < 3u; f++) {
            CHECK(xring_vpu_rc_begin_frame(&ctx, &fin, &dec) == 0);
            CHECK(xring_vpu_rc_end_frame(&ctx, 125000u, dec.qp, 100u) == 0);
        }
        fin.mad_metric = 500u; /* trigger scene cut */
        CHECK(xring_vpu_rc_begin_frame(&ctx, &fin, &dec) == 0 && dec.scene_cut_detected && dec.is_idr);
        CHECK(xring_vpu_rc_end_frame(&ctx, 0u, dec.qp, 100u) == 0); /* skipped! */
        CHECK(xring_vpu_rc_get_stats(&ctx, &st) == 0);
        CHECK(st.scene_cut_idrs == 0u && st.idr_frames == 1u && st.frames_skipped == 1u);
        CHECK(st.avg_bitrate_bps == 180000000u); /* 3 Mbit over 4/240 s = 180 Mbps */
    }

    /* Frame-0 skip must keep frame 1 as IDR with configured init_qp */
    {
        struct xring_vpu_rc_config fcfg;
        struct xring_vpu_rc_decision d0, d1;
        memset(&fcfg, 0, sizeof(fcfg));
        fcfg.mode = XRING_VPU_RC_CBR;
        fcfg.codec = XRING_VPU_ENC_H264;
        fcfg.width = 1920u; fcfg.height = 1080u; fcfg.bit_depth = 8u;
        fcfg.fps_num = 30u; fcfg.fps_den = 1u;
        fcfg.target_bitrate_bps = 4000000u;
        fcfg.gop_size = 60u; fcfg.qp_min = 10u; fcfg.qp_max = 51u;
        fcfg.init_qp = 19u; fcfg.max_qp_step = 1u;
        CHECK(xring_vpu_rc_init(&ctx, &fcfg) == 0);
        CHECK(xring_vpu_rc_begin_frame(&ctx, NULL, &d0) == 0 && d0.is_idr && d0.qp == 19u);
        CHECK(xring_vpu_rc_end_frame(&ctx, 0u, d0.qp, 0u) == 0);
        CHECK(xring_vpu_rc_begin_frame(&ctx, NULL, &d1) == 0 && d1.is_idr && d1.qp == 19u);
        CHECK(xring_vpu_rc_end_frame(&ctx, 10000u, d1.qp, 100u) == 0);

        /* max_qp_step=1 must remain strictly bounded even after overshoot + EMA */
        CHECK(xring_vpu_rc_begin_frame(&ctx, NULL, &d1) == 0 && !d1.is_idr);
        CHECK(xring_vpu_rc_end_frame(&ctx, 200000u, 15u, 100u) == 0);
        {
            uint8_t prev_p = ctx.last_p_qp;
            int delta;
            CHECK(xring_vpu_rc_begin_frame(&ctx, NULL, &d1) == 0 && !d1.is_idr);
            delta = (int)d1.qp - (int)prev_p;
            CHECK(delta >= -1 && delta <= 1);
            CHECK(xring_vpu_rc_end_frame(&ctx, 10000u, d1.qp, 100u) == 0);
        }

        /* Unvalidated qp_min > qp_max / > 51 in estimate_init_qp must clamp safely */
        fcfg.qp_min = 200u; fcfg.qp_max = 10u;
        CHECK(xring_vpu_rc_estimate_init_qp(&fcfg) <= XRING_VPU_RC_MAX_QP);

        /* Extreme 128-bit avg_bitrate_bps saturation oracle */
        ctx.total_bits = UINT64_MAX;
        ctx.frames_coded = 1u;
        ctx.frames_skipped = 0u;
        CHECK(xring_vpu_rc_get_stats(&ctx, &st) == 0 && st.avg_bitrate_bps == UINT64_MAX);
        ctx.frames_coded = UINT64_MAX;
        ctx.frames_skipped = 10u;
        CHECK(xring_vpu_rc_get_stats(&ctx, &st) == 0);
        {
            unsigned __int128 num = (unsigned __int128)UINT64_MAX * (unsigned __int128)fcfg.fps_num;
            unsigned __int128 den = (unsigned __int128)UINT64_MAX * (unsigned __int128)fcfg.fps_den;
            CHECK(st.avg_bitrate_bps == (uint64_t)(num / den));
        }
    }
}

struct h264_tsan_arg {
    const uint8_t *stream;
    size_t         stream_len;
    uint32_t       tid;
    int            failed;
};

static void *h264_tsan_worker(void *arg)
{
    struct h264_tsan_arg *a = (struct h264_tsan_arg *)arg;
    uint32_t iter;

    for (iter = 0u; iter < 8u; iter++) {
        struct xring_vpu_h264_decode_opts opts;
        struct xring_vpu_h264_decode_result res;
        uint8_t *nv12 = NULL;
        size_t nv12_len = 0u;
        int rc;

        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        opts.pp0_stride_align = (iter & 1u) ? 64u : 16u;
        opts.owner_tag = 0x1000ULL + a->tid;
        rc = xring_vpu_h264_decode_idr_frame(a->stream, a->stream_len, &opts,
                                             &nv12, &nv12_len, &res);
        if (rc != 0 || !nv12 || nv12_len != 6144u || !res.mock_audit_passed || !res.dec_rdy_int) {
            a->failed = 1;
            free(nv12);
            return NULL;
        }
        free(nv12);
    }
    return NULL;
}

struct ut_slot_build_ctx {
    const struct xring_vpu_h264_reg_image *regs;
};

static int ut_slot_build_cb(void *ctx, uint16_t cmdbuf_id, uint64_t status_slot_iova,
                            uint32_t *out_words, size_t max_words, size_t *out_wc)
{
    const struct ut_slot_build_ctx *bc = (const struct ut_slot_build_ctx *)ctx;
    (void)cmdbuf_id;
    return xring_vpu_h264_build_idr_vcmd(bc->regs, XRING_VPU_VDEC_AXIFE_OFF,
                                         XRING_VPU_VDEC_MAIN_OFF, status_slot_iova,
                                         out_words, max_words, out_wc);
}

struct ut_hybrid_slot_ctx {
    int      pool_fd;
    uint16_t next_id;
    uint32_t reserve_cnt;
    uint32_t link_run_cnt;
    uint32_t release_cnt;
    uint32_t status_seed[XRING_VPU_VDEC_STATUS_WORDS];
};

static int uhs_open(void *ctx, const char *path)
{
    struct ut_hybrid_slot_ctx *c = (struct ut_hybrid_slot_ctx *)ctx;
    (void)path;
    return c ? c->pool_fd : -EINVAL;
}

static int uhs_close(void *ctx, int fd)
{
    (void)ctx;
    (void)fd;
    return 0;
}

static int uhs_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    struct ut_hybrid_slot_ctx *c = (struct ut_hybrid_slot_ctx *)ctx;
    if (!c || fd != c->pool_fd)
        return -EBADF;
    if (req == XRING_VPU_IOC_GET_CMDBUF_PARAM) {
        struct xring_vpu_cmdbuf_mem_param *mp = (struct xring_vpu_cmdbuf_mem_param *)arg;
        memset(mp, 0, sizeof(*mp));
        mp->phy_cmdbuf_addr = UINT64_C(0x100000000);
        mp->cmdbuf_total_size = XRING_VPU_VDEC_CMDBUF_POOL_SIZE;
        mp->cmdbuf_unit_size = XRING_VPU_VDEC_SLOT_BYTES;
        mp->phy_status_cmdbuf_addr = UINT64_C(0x1000FE000);
        mp->status_cmdbuf_total_size = XRING_VPU_VDEC_STATUS_POOL_SIZE;
        mp->status_cmdbuf_unit_size = XRING_VPU_VDEC_SLOT_BYTES;
        mp->phy_vcmd_regbuf_addr = UINT64_C(0x1001FC000);
        mp->vcmd_regbuf_total_size = XRING_VPU_VDEC_REGBUF_POOL_SIZE;
        mp->vcmd_regbuf_unit_size = 4096u;
        return 0;
    }
    if (req == XRING_VPU_IOC_GET_VCMD_PARAM) {
        struct xring_vpu_vcmd_config_param *cp = (struct xring_vpu_vcmd_config_param *)arg;
        cp->vcmd_core_num = 1u;
        cp->submodule_main_addr = XRING_VPU_VDEC_MAIN_OFF;
        cp->submodule_dec400_addr = XRING_VPU_SUBMOD_NONE;
        cp->submodule_mmu_addr = XRING_VPU_SUBMOD_NONE;
        cp->submodule_mmu_write_addr = XRING_VPU_SUBMOD_NONE;
        cp->submodule_axife_addr = XRING_VPU_VDEC_AXIFE_OFF;
        cp->vcmd_hw_version_id = XRING_VPU_VCMD_HW_VER_1_5_0;
        return 0;
    }
    if (req == XRING_VPU_IOC_RESERVE_CMDBUF) {
        struct xring_vpu_vcmd_exchange_param *ex = (struct xring_vpu_vcmd_exchange_param *)arg;
        ex->cmdbuf_id = c->next_id++;
        c->reserve_cnt++;
        return 0;
    }
    if (req == XRING_VPU_IOC_LINK_RUN_CMDBUF) {
        struct xring_vpu_vcmd_exchange_param *ex = (struct xring_vpu_vcmd_exchange_param *)arg;
        off_t status_off = (off_t)XRING_VPU_VDEC_STATUS_POOL_OFF +
                           (off_t)ex->cmdbuf_id * (off_t)XRING_VPU_VDEC_SLOT_BYTES +
                           (off_t)(XRING_VPU_VDEC_MAIN_OFF / 2u);
        uint32_t word429 = 0xFFFFFFFFu;
        off_t cmd_off = (off_t)ex->cmdbuf_id * (off_t)XRING_VPU_VDEC_SLOT_BYTES;
        if (pread(c->pool_fd, &word429, 4u, cmd_off + (off_t)(429u * 4u)) != 4 || word429 != 0u)
            return -EBADMSG;
        if (pwrite(c->pool_fd, c->status_seed, sizeof(c->status_seed), status_off) !=
            (ssize_t)sizeof(c->status_seed))
            return -EIO;
        c->link_run_cnt++;
        return 0;
    }
    if (req == XRING_VPU_IOC_WAIT_CMDBUF) {
        struct xring_vpu_vcmd_wait_cmdbuf *wt = (struct xring_vpu_vcmd_wait_cmdbuf *)arg;
        wt->exe_status = XRING_VCMD_EXE_OK;
        return 0;
    }
    if (req == XRING_VPU_IOC_RELEASE_CMDBUF) {
        c->release_cnt++;
        return 0;
    }
    if (req == XRING_VPU_IOC_RELEASE_OWNER)
        return 0;
    return -ENOTTY;
}

static void ut_bw_bits(uint8_t *buf, size_t *bp, uint32_t val, uint32_t n)
{
    uint32_t i;
    for (i = 0u; i < n; i++) {
        size_t idx = *bp >> 3;
        uint32_t sh = 7u - (uint32_t)(*bp & 7u);
        if ((*bp & 7u) == 0u)
            buf[idx] = 0u;
        if ((val >> (n - 1u - i)) & 1u)
            buf[idx] |= (uint8_t)(1u << sh);
        (*bp)++;
    }
}

static void ut_bw_ue(uint8_t *buf, size_t *bp, uint32_t v)
{
    uint32_t code = v + 1u;
    uint32_t bits = 0u;
    uint32_t t = code;
    while (t > 1u) { t >>= 1; bits++; }
    if (bits > 0u)
        ut_bw_bits(buf, bp, 0u, bits);
    ut_bw_bits(buf, bp, code, bits + 1u);
}

static void ut_bw_se(uint8_t *buf, size_t *bp, int32_t v)
{
    uint32_t code = (v <= 0) ? ((uint32_t)(-v) * 2u) : ((uint32_t)v * 2u - 1u);
    ut_bw_ue(buf, bp, code);
}

static void ut_bw_trail(uint8_t *buf, size_t *bp)
{
    ut_bw_bits(buf, bp, 1u, 1u);
    while ((*bp & 7u) != 0u)
        ut_bw_bits(buf, bp, 0u, 1u);
}

/* Build a custom H.264 Annex-B test stream (with optional POC type 0, crop, SEI, CABAC, profile). */
static size_t ut_build_custom_h264(uint8_t *out, uint8_t profile, uint8_t poc_type,
                                   uint32_t mb_w, uint32_t mb_h,
                                   uint32_t crop_bottom, uint8_t cabac,
                                   uint8_t frame_mbs_only, uint8_t nal_type_slice,
                                   uint8_t add_sei_and_trail_zero)
{
    uint8_t rbsp[128];
    size_t bp = 0u;
    size_t pos = 0u;

    if (add_sei_and_trail_zero) {
        /* AUD (type 9) + SEI (type 6) with 3-byte start code. */
        out[pos++] = 0x00u; out[pos++] = 0x00u; out[pos++] = 0x01u;
        out[pos++] = 0x09u; out[pos++] = 0x10u;
        out[pos++] = 0x00u; out[pos++] = 0x00u; out[pos++] = 0x01u;
        out[pos++] = 0x06u; out[pos++] = 0x05u; out[pos++] = 0x01u; out[pos++] = 0x42u;
    }

    /* SPS */
    memset(rbsp, 0, sizeof(rbsp));
    bp = 0u;
    ut_bw_bits(rbsp, &bp, profile, 8u);
    ut_bw_bits(rbsp, &bp, 0xC0u, 8u);
    ut_bw_bits(rbsp, &bp, 40u, 8u);
    ut_bw_ue(rbsp, &bp, 0u); /* sps_id */
    ut_bw_ue(rbsp, &bp, 0u); /* log2_max_frame_num_minus4 */
    ut_bw_ue(rbsp, &bp, poc_type);
    if (poc_type == 0u)
        ut_bw_ue(rbsp, &bp, 2u); /* log2_max_pic_order_cnt_lsb_minus4 -> 6 bits */
    ut_bw_ue(rbsp, &bp, 1u); /* max_num_ref_frames */
    ut_bw_bits(rbsp, &bp, 0u, 1u);
    ut_bw_ue(rbsp, &bp, mb_w - 1u);
    ut_bw_ue(rbsp, &bp, mb_h - 1u);
    ut_bw_bits(rbsp, &bp, frame_mbs_only, 1u);
    if (!frame_mbs_only)
        ut_bw_bits(rbsp, &bp, 0u, 1u);
    ut_bw_bits(rbsp, &bp, 1u, 1u); /* direct_8x8_inference */
    if (crop_bottom > 0u) {
        ut_bw_bits(rbsp, &bp, 1u, 1u);
        ut_bw_ue(rbsp, &bp, 0u);
        ut_bw_ue(rbsp, &bp, 0u);
        ut_bw_ue(rbsp, &bp, 0u);
        ut_bw_ue(rbsp, &bp, crop_bottom);
    } else {
        ut_bw_bits(rbsp, &bp, 0u, 1u);
    }
    ut_bw_bits(rbsp, &bp, 0u, 1u); /* vui */
    ut_bw_trail(rbsp, &bp);
    out[pos++] = 0x00u; out[pos++] = 0x00u; out[pos++] = 0x00u; out[pos++] = 0x01u;
    out[pos++] = 0x67u;
    memcpy(out + pos, rbsp, bp >> 3);
    pos += (bp >> 3);

    /* PPS */
    memset(rbsp, 0, sizeof(rbsp));
    bp = 0u;
    ut_bw_ue(rbsp, &bp, 0u); /* pps_id */
    ut_bw_ue(rbsp, &bp, 0u); /* sps_id */
    ut_bw_bits(rbsp, &bp, cabac, 1u);
    ut_bw_bits(rbsp, &bp, 0u, 1u);
    ut_bw_ue(rbsp, &bp, 0u); /* slice groups */
    ut_bw_ue(rbsp, &bp, 0u); /* ref l0 */
    ut_bw_ue(rbsp, &bp, 0u); /* ref l1 */
    ut_bw_bits(rbsp, &bp, 0u, 1u);
    ut_bw_bits(rbsp, &bp, 0u, 2u);
    ut_bw_se(rbsp, &bp, 0);
    ut_bw_se(rbsp, &bp, 0);
    ut_bw_se(rbsp, &bp, -2); /* chroma_qp_index_offset = -2 */
    ut_bw_bits(rbsp, &bp, 1u, 1u);
    ut_bw_bits(rbsp, &bp, 0u, 1u);
    ut_bw_bits(rbsp, &bp, 0u, 1u);
    ut_bw_trail(rbsp, &bp);
    out[pos++] = 0x00u; out[pos++] = 0x00u; out[pos++] = 0x00u; out[pos++] = 0x01u;
    out[pos++] = 0x68u;
    memcpy(out + pos, rbsp, bp >> 3);
    pos += (bp >> 3);

    /* Slice NAL */
    memset(rbsp, 0, sizeof(rbsp));
    bp = 0u;
    ut_bw_ue(rbsp, &bp, 0u); /* first_mb */
    ut_bw_ue(rbsp, &bp, 7u); /* I slice */
    ut_bw_ue(rbsp, &bp, 0u); /* pps_id */
    ut_bw_bits(rbsp, &bp, 0u, 4u); /* frame_num = 0 */
    if (nal_type_slice == 5u)
        ut_bw_ue(rbsp, &bp, 3u); /* idr_pic_id = 3 */
    if (poc_type == 0u)
        ut_bw_bits(rbsp, &bp, 0u, 6u); /* pic_order_cnt_lsb (6 bits) */
    if (nal_type_slice == 5u) {
        ut_bw_bits(rbsp, &bp, 0u, 1u);
        ut_bw_bits(rbsp, &bp, 0u, 1u);
    }
    ut_bw_se(rbsp, &bp, -2); /* qp delta */
    ut_bw_ue(rbsp, &bp, 0u); /* deblock idc = 0 */
    ut_bw_se(rbsp, &bp, 0);
    ut_bw_se(rbsp, &bp, 0);
    ut_bw_bits(rbsp, &bp, 0xCC33u, 16u);
    ut_bw_trail(rbsp, &bp);
    out[pos++] = 0x00u; out[pos++] = 0x00u; out[pos++] = 0x01u;
    out[pos++] = (uint8_t)(0x60u | (nal_type_slice & 0x1Fu));
    memcpy(out + pos, rbsp, bp >> 3);
    pos += (bp >> 3);

    if (add_sei_and_trail_zero) {
        out[pos++] = 0x00u;
        out[pos++] = 0x00u;
        out[pos++] = 0x00u;
    }
    return pos;
}

struct ut_fail_nth_alloc_ctx {
    struct xring_vpu_dmabuf_ops base;
    uint32_t                    call_idx;
    uint32_t                    fail_on;
    bool                        leak_probe_mapped_only;
    uint32_t                    mapped_only_frees;
    uint64_t                    aux_iova_watch;
    uint32_t                    captured_poc32;
    uint32_t                    captured_poc33;
    bool                        poc_captured;
};

static int ut_fail_nth_alloc(void *user_ctx, void *handle, size_t size,
                             uint32_t memmap_flag, struct xring_vpu_dmabuf *out_buf)
{
    struct ut_fail_nth_alloc_ctx *fc = (struct ut_fail_nth_alloc_ctx *)user_ctx;
    fc->call_idx++;
    if (fc->call_idx == fc->fail_on) {
        if (fc->leak_probe_mapped_only && out_buf) {
            memset(out_buf, 0, sizeof(*out_buf));
            out_buf->dmabuf_fd = -1;
            out_buf->cpu_va = NULL;
            out_buf->iova = UINT64_C(0x199000000);
            out_buf->size = size;
            out_buf->mapped_iova = true;
            return 0;
        }
        return -ENOMEM;
    }
    {
        int rc = fc->base.alloc_and_map_fn(fc->base.user_ctx, handle, size, memmap_flag, out_buf);
        if (rc == 0 && fc->call_idx == 4u && out_buf)
            fc->aux_iova_watch = out_buf->iova;
        return rc;
    }
}

static int ut_fail_nth_open(void *user_ctx, const char *heap_path,
                            const char *memmap_path, void **out_handle)
{
    struct ut_fail_nth_alloc_ctx *fc = (struct ut_fail_nth_alloc_ctx *)user_ctx;
    return fc->base.open_ctx_fn(fc->base.user_ctx, heap_path, memmap_path, out_handle);
}

static void ut_fail_nth_close(void *user_ctx, void *handle)
{
    struct ut_fail_nth_alloc_ctx *fc = (struct ut_fail_nth_alloc_ctx *)user_ctx;
    fc->base.close_ctx_fn(fc->base.user_ctx, handle);
}

static int ut_fail_nth_sync(void *user_ctx, void *handle,
                            struct xring_vpu_dmabuf *buf, uint64_t sync_flags)
{
    struct ut_fail_nth_alloc_ctx *fc = (struct ut_fail_nth_alloc_ctx *)user_ctx;
    if (buf && fc->aux_iova_watch != 0u && buf->iova == fc->aux_iova_watch &&
        buf->cpu_va && buf->size >= XRING_VPU_H264_QTABLE_MIN_BYTES &&
        sync_flags == (XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_WRITE)) {
        const uint8_t *p = (const uint8_t *)buf->cpu_va + XRING_VPU_H264_QTABLE_POC_OFF + (32u * 4u);
        fc->captured_poc32 = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                             ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
        fc->captured_poc33 = (uint32_t)p[4] | ((uint32_t)p[5] << 8) |
                             ((uint32_t)p[6] << 16) | ((uint32_t)p[7] << 24);
        fc->poc_captured = true;
    }
    return fc->base.sync_fn(fc->base.user_ctx, handle, buf, sync_flags);
}

static void ut_fail_nth_free(void *user_ctx, void *handle, struct xring_vpu_dmabuf *buf)
{
    struct ut_fail_nth_alloc_ctx *fc = (struct ut_fail_nth_alloc_ctx *)user_ctx;
    if (fc->leak_probe_mapped_only && buf && buf->cpu_va == NULL &&
        buf->dmabuf_fd < 0 && buf->mapped_iova) {
        buf->mapped_iova = false;
        buf->iova = 0u;
        fc->mapped_only_frees++;
        return;
    }
    fc->base.unmap_and_free_fn(fc->base.user_ctx, handle, buf);
}

static int ut_null_va_alloc(void *user_ctx, void *handle, size_t size,
                            uint32_t memmap_flag, struct xring_vpu_dmabuf *out_buf)
{
    (void)user_ctx;
    (void)handle;
    (void)memmap_flag;
    memset(out_buf, 0, sizeof(*out_buf));
    out_buf->dmabuf_fd = -1;
    out_buf->iova = UINT64_C(0x180000000);
    out_buf->cpu_va = NULL; /* Deliberately corrupt NULL cpu_va */
    out_buf->size = size;
    return 0;
}

static void test_h264_idr_real_frame_decode(const char *tmp_dir)
{
    uint8_t s64[256];
    size_t s64_len = 0u;
    struct xring_vpu_h264_idr_frame frame;
    struct xring_vpu_h264_buf_layout lay;
    struct xring_vpu_h264_hw_bufs hbufs;
    struct xring_vpu_h264_reg_image rimg;
    uint32_t vcmd[XRING_VPU_VDEC_SLOT_BYTES / 4u];
    size_t vcmd_wc = 0u;
    struct xring_vpu_vcmd_stats vstats;
    uint8_t custom[512];
    size_t clen;
    char pool_path[512];
    int pool_fd;

    /* 1. Synthesize 64x64 Baseline IDR + verify parse, layout, 0x1fde regs & 820-word VCMD. */
    CHECK(xring_vpu_h264_synth_test_idr(64u, 64u, s64, sizeof(s64), &s64_len) == 0);
    CHECK(s64_len > 24u && s64_len < sizeof(s64));
    CHECK(xring_vpu_h264_parse_baseline_idr(s64, s64_len, &frame) == 0);
    CHECK(frame.has_sps && frame.has_pps && frame.has_idr);
    CHECK(frame.sps.profile_idc == 66u && frame.sps.coded_width == 64u && frame.sps.coded_height == 64u);
    CHECK(frame.sps.display_width == 64u && frame.sps.display_height == 64u);
    CHECK(frame.slice.refpic_mk_bit_len == 2u && frame.slice.poc_bit_len == 0u);
    CHECK(xring_vpu_h264_calc_buf_layout(&frame, 16u, &lay) == 0);
    CHECK(lay.pp0_ystride == 64u && lay.pp0_cstride == 64u && lay.tight_nv12_bytes == 6144u);
    CHECK(lay.recon_stride_bytes == 256u);
    CHECK(lay.aux_qtable_offset == 0u && lay.aux_poc_offset == XRING_VPU_H264_QTABLE_POC_OFF &&
          lay.aux_total_bytes >= XRING_VPU_H264_QTABLE_MIN_BYTES);
    CHECK(lay.diff_mv_bytes >= 4096u && lay.strm_status_bytes >= 4096u &&
          lay.qp_out_bytes >= 4096u && lay.pp0_lanczos_bytes >= XRING_VPU_H264_PP0_LANCZOS_MIN_BYTES);

    memset(&hbufs, 0, sizeof(hbufs));
    hbufs.stream_iova = UINT64_C(0x180000000);
    hbufs.stream_buf_size = lay.stream_buf_bytes;
    hbufs.stream_len_bytes = (uint32_t)frame.slice.nal_total_len;
    hbufs.recon_y_iova = UINT64_C(0x180010000);
    hbufs.recon_c_iova = hbufs.recon_y_iova + lay.recon_c_offset;
    hbufs.recon_y_bytes = lay.recon_y_bytes;
    hbufs.recon_c_bytes = lay.recon_c_bytes;
    hbufs.dmv_iova = UINT64_C(0x180020000);
    hbufs.dmv_bytes = lay.dmv_bytes;
    hbufs.aux_qtable_iova = UINT64_C(0x180030000);
    hbufs.aux_poc_iova = hbufs.aux_qtable_iova + lay.aux_poc_offset;
    hbufs.aux_bytes = lay.aux_total_bytes;
    hbufs.diff_mv_iova = UINT64_C(0x180050000);
    hbufs.diff_mv_bytes = lay.diff_mv_bytes;
    hbufs.strm_status_iova = UINT64_C(0x180060000);
    hbufs.strm_status_bytes = lay.strm_status_bytes;
    hbufs.qp_out_iova = UINT64_C(0x180070000);
    hbufs.qp_out_bytes = lay.qp_out_bytes;
    hbufs.pp0_y_iova = UINT64_C(0x180040000);
    hbufs.pp0_c_iova = hbufs.pp0_y_iova + lay.pp0_c_offset;
    hbufs.pp0_y_bytes = lay.pp0_y_bytes;
    hbufs.pp0_c_bytes = lay.pp0_c_bytes;
    hbufs.pp0_ystride = lay.pp0_ystride;
    hbufs.pp0_cstride = lay.pp0_cstride;
    hbufs.pp0_lanczos_iova = UINT64_C(0x180080000);
    hbufs.pp0_lanczos_bytes = lay.pp0_lanczos_bytes;

    CHECK(xring_vpu_h264_build_idr_regs(&frame, &hbufs, &rimg) == 0);
    CHECK(rimg.swreg[3] == 0x7808010Cu); /* DEC_MODE=15, topfield, RFC bypass[8], low_latency=0[7], bit[6]=0, clk[3], normal[2] */
    CHECK(rimg.swreg[2] == 0x00003480u && rimg.swreg[49] == 0x007FB050u); /* tab_swap=3, clk_gate=1, tiled_mode_lsb=1 */
    CHECK(rimg.swreg[10] == 0x128398A4u && rimg.swreg[11] == 0x1EE6B16Au && rimg.swreg[47] == 0x06208000u);
    CHECK(rimg.swreg[14] == 0x04208400u && rimg.swreg[15] == 0x0A521063u &&
          rimg.swreg[16] == 0x10839CC6u && rimg.swreg[17] == 0x16B52929u &&
          rimg.swreg[18] == 0x1CE6B58Cu && rimg.swreg[19] == 0x000001EFu);
    CHECK((rimg.swreg[8] & 0xFFFFu) == 0u && (rimg.swreg[12] & 0xFFFFu) == 0x7000u);
    CHECK(rimg.swreg[58] == 0x00006210u && rimg.swreg[297] == 0x00406000u);
    CHECK(rimg.swreg[172] == 1u && rimg.swreg[173] == 0x80050000u);
    CHECK(rimg.swreg[176] == 1u && rimg.swreg[177] == 0x80060000u);
    CHECK(rimg.swreg[189] == 0u && rimg.swreg[190] == 0u && rimg.swreg[223] == 0u && rimg.swreg[224] == 0u);
    CHECK(rimg.swreg[267] == 0u && rimg.swreg[268] == 1u && rimg.swreg[269] == 0x80070000u);
    CHECK(rimg.swreg[314] == ((256u << 16) | 256u)); /* Byte stride (coded_w*4), NOT >> 3 */
    CHECK(rimg.swreg[317] == 0x00001812u && rimg.swreg[353] == ((1u << 27) | 1u));
    CHECK(rimg.swreg[384] == 0x080C0004u && rimg.swreg[391] == ((64u << 16) | 64u));
    CHECK(rimg.swreg[393] == ((32u << 16) | 32u) && rimg.swreg[395] == ((64u << 16) | 64u));
    CHECK(rimg.swreg[401] == 1u && rimg.swreg[402] == 0x80080000u);
    CHECK(rimg.swreg[415] == ((32u << 16) | 32u) && rimg.swreg[394] == 0x00000101u);
    CHECK(rimg.swreg[168] == 1u && rimg.swreg[169] == 0x80000000u);
    CHECK(rimg.swreg[385] == 1u && rimg.swreg[386] == 0x80040000u);
    CHECK(rimg.swreg[389] == rimg.swreg[387] && rimg.swreg[390] == rimg.swreg[388]);
    CHECK(rimg.swreg[66] == rimg.swreg[64] && rimg.swreg[67] == rimg.swreg[65] &&
          rimg.swreg[96] == rimg.swreg[64] && rimg.swreg[97] == rimg.swreg[65] &&
          rimg.swreg[100] == rimg.swreg[98] && rimg.swreg[101] == rimg.swreg[99] &&
          rimg.swreg[134] == rimg.swreg[132] && rimg.swreg[135] == rimg.swreg[133]);

    /* Reject overlapping IOVAs, zero/misaligned IOVAs, undersized aux buffers & bogus aux_poc_iova. */
    {
        struct xring_vpu_h264_hw_bufs bad_b = hbufs;
        bad_b.pp0_c_iova = bad_b.pp0_y_iova;
        CHECK(xring_vpu_h264_build_idr_regs(&frame, &bad_b, &rimg) == -EINVAL);
        bad_b = hbufs;
        bad_b.stream_iova += 4u;
        CHECK(xring_vpu_h264_build_idr_regs(&frame, &bad_b, &rimg) == -EINVAL);
        bad_b = hbufs;
        bad_b.aux_bytes = 2048u;
        CHECK(xring_vpu_h264_build_idr_regs(&frame, &bad_b, &rimg) == -EINVAL);
        bad_b = hbufs;
        bad_b.diff_mv_iova = 0u;
        CHECK(xring_vpu_h264_build_idr_regs(&frame, &bad_b, &rimg) == -EINVAL);
        bad_b = hbufs;
        bad_b.diff_mv_bytes = 64u;
        CHECK(xring_vpu_h264_build_idr_regs(&frame, &bad_b, &rimg) == -EINVAL);
        bad_b = hbufs;
        bad_b.diff_mv_iova = hbufs.dmv_iova;
        CHECK(xring_vpu_h264_build_idr_regs(&frame, &bad_b, &rimg) == -EINVAL);
        bad_b = hbufs;
        bad_b.strm_status_iova = 0u;
        CHECK(xring_vpu_h264_build_idr_regs(&frame, &bad_b, &rimg) == -EINVAL);
        bad_b = hbufs;
        bad_b.strm_status_bytes = 32u;
        CHECK(xring_vpu_h264_build_idr_regs(&frame, &bad_b, &rimg) == -EINVAL);
        bad_b = hbufs;
        bad_b.strm_status_iova = hbufs.diff_mv_iova;
        CHECK(xring_vpu_h264_build_idr_regs(&frame, &bad_b, &rimg) == -EINVAL);
        bad_b = hbufs;
        bad_b.qp_out_iova = 0u;
        CHECK(xring_vpu_h264_build_idr_regs(&frame, &bad_b, &rimg) == -EINVAL);
        bad_b = hbufs;
        bad_b.qp_out_bytes = 64u;
        CHECK(xring_vpu_h264_build_idr_regs(&frame, &bad_b, &rimg) == -EINVAL);
        bad_b = hbufs;
        bad_b.qp_out_iova = hbufs.pp0_y_iova;
        CHECK(xring_vpu_h264_build_idr_regs(&frame, &bad_b, &rimg) == -EINVAL);
        bad_b = hbufs;
        bad_b.pp0_lanczos_iova = 0u;
        CHECK(xring_vpu_h264_build_idr_regs(&frame, &bad_b, &rimg) == -EINVAL);
        bad_b = hbufs;
        bad_b.pp0_lanczos_bytes = 1024u;
        CHECK(xring_vpu_h264_build_idr_regs(&frame, &bad_b, &rimg) == -EINVAL);
        bad_b = hbufs;
        bad_b.pp0_lanczos_iova = hbufs.aux_qtable_iova;
        CHECK(xring_vpu_h264_build_idr_regs(&frame, &bad_b, &rimg) == -EINVAL);
        bad_b = hbufs;
        bad_b.aux_poc_iova = hbufs.aux_qtable_iova + 2048u;
        CHECK(xring_vpu_h264_build_idr_regs(&frame, &bad_b, &rimg) == -EINVAL);
        bad_b = hbufs;
        bad_b.stream_buf_size = (size_t)UINT32_MAX + 1u;
        CHECK(xring_vpu_h264_build_idr_regs(&frame, &bad_b, &rimg) == -EINVAL);
        bad_b = hbufs;
        bad_b.aux_poc_iova = 0u; /* Optional 0u allowed since POC lives inside QTABLE */
        CHECK(xring_vpu_h264_build_idr_regs(&frame, &bad_b, &rimg) == 0);
    }

    /* Regression: odd mb_w recon stride must align to 128 B (DEC_ALIGN_128B), DMV must cover (mbs+32)*80 B. */
    {
        uint8_t s_odd[256];
        size_t s_odd_len = 0u;
        struct xring_vpu_h264_idr_frame fodd;
        struct xring_vpu_h264_buf_layout lodd;
        CHECK(xring_vpu_h264_synth_test_idr(48u, 48u, s_odd, sizeof(s_odd), &s_odd_len) == 0);
        CHECK(xring_vpu_h264_parse_baseline_idr(s_odd, s_odd_len, &fodd) == 0);
        CHECK(xring_vpu_h264_calc_buf_layout(&fodd, 16u, &lodd) == 0);
        CHECK(lodd.recon_stride_bytes == 256u && (lodd.recon_c_offset & 127u) == 0u);
        CHECK(xring_vpu_h264_synth_test_idr(160u, 96u, s_odd, sizeof(s_odd), &s_odd_len) == 0);
        CHECK(xring_vpu_h264_parse_baseline_idr(s_odd, s_odd_len, &fodd) == 0);
        CHECK(xring_vpu_h264_calc_buf_layout(&fodd, 16u, &lodd) == 0);
        CHECK(lodd.dmv_bytes == 8192u && lodd.dmv_bytes >= (60u + 32u) * 80u);
    }

    /* Regression: idr_pic_id >= 16 must NEVER pollute swreg[8][7:4] bit_depth_minus8, preserve swreg[12]=0x7000, and clamp ref_idx=31. */
    {
        struct xring_vpu_h264_idr_frame f2 = frame;
        struct xring_vpu_h264_reg_image r2;
        f2.slice.idr_pic_id = 0x1234u;
        f2.pps.num_ref_idx_l0_default_active_minus1 = 31u;
        f2.pps.num_ref_idx_l1_default_active_minus1 = 31u;
        CHECK(xring_vpu_h264_build_idr_regs(&f2, &hbufs, &r2) == 0);
        CHECK((r2.swreg[8] & 0xFFFFu) == 0u);
        CHECK(r2.swreg[12] == ((0x1234u << 16) | 0x7000u));
        CHECK(((r2.swreg[9] >> 14) & 0x1Fu) == 31u && ((r2.swreg[9] >> 19) & 0x1Fu) == 31u);
    }

    CHECK(xring_vpu_h264_build_idr_vcmd(&rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                        UINT64_C(0x100104000), vcmd,
                                        sizeof(vcmd) / sizeof(vcmd[0]), &vcmd_wc) == 0);
    CHECK(vcmd_wc == XRING_VPU_H264_IDR_VCMD_WORDS);
    CHECK(vcmd[XRING_VPU_VDEC_SLICE_CTRL_WORD] == 0u && vcmd[436] == 0u);
    CHECK(xring_vpu_vcmd_validate_stream(
              vcmd, vcmd_wc,
              XRING_VCMD_VAL_REQUIRE_END | XRING_VCMD_VAL_REQUIRE_ZERO_PAD |
                  XRING_VCMD_VAL_STRICT_IOVA,
              &vstats) == 0);
    CHECK(vstats.rreg_count == 8u && vstats.stall_count == 1u &&
          vstats.clrint_count == 1u && vstats.end_count == 1u);
    CHECK(xring_vpu_vcmd_verify_kernel_v150_framing(vcmd, vcmd_wc, true) == 0);

    /* 2. Custom 1920x1080 (coded 1920x1088, crop_bottom=4, POC type 0, SEI+AUD+trailing 00s). */
    clen = ut_build_custom_h264(custom, 66u, 0u, 120u, 68u, 4u, 0u, 1u, 5u, 1u);
    CHECK(xring_vpu_h264_parse_baseline_idr(custom, clen, &frame) == 0);
    CHECK(frame.sps.coded_width == 1920u && frame.sps.coded_height == 1088u);
    CHECK(frame.sps.display_width == 1920u && frame.sps.display_height == 1080u);
    CHECK(frame.slice.idr_pic_id == 3u && frame.slice.poc_bit_len == 6u &&
          frame.slice.refpic_mk_bit_len == 2u && frame.pps.chroma_qp_index_offset == -2);

    /* 3. Strict negative parser checks (High profile, CABAC, interlaced, non-IDR, corrupt). */
    clen = ut_build_custom_h264(custom, 100u, 2u, 4u, 4u, 0u, 0u, 1u, 5u, 0u);
    CHECK(xring_vpu_h264_parse_baseline_idr(custom, clen, &frame) == -ENOTSUP);
    clen = ut_build_custom_h264(custom, 66u, 2u, 4u, 4u, 0u, 1u, 1u, 5u, 0u);
    CHECK(xring_vpu_h264_parse_baseline_idr(custom, clen, &frame) == -ENOTSUP);
    clen = ut_build_custom_h264(custom, 66u, 2u, 4u, 4u, 0u, 0u, 0u, 5u, 0u);
    CHECK(xring_vpu_h264_parse_baseline_idr(custom, clen, &frame) == -ENOTSUP);
    clen = ut_build_custom_h264(custom, 66u, 2u, 4u, 4u, 0u, 0u, 1u, 1u, 0u);
    CHECK(xring_vpu_h264_parse_baseline_idr(custom, clen, &frame) == -ENOTSUP);
    CHECK(xring_vpu_h264_parse_baseline_idr(NULL, 16u, &frame) == -EINVAL);
    CHECK(xring_vpu_h264_parse_baseline_idr(s64, 4u, &frame) == -EINVAL);

    /* 3b. Adversarial parser regressions: nal_ref_idc==0 IDR, escaped trailing 00 00 03 00, multi-SPS/PPS, full-range se(v). */
    {
        uint8_t mut[512];
        size_t i;

        /* nal_ref_idc == 0 on IDR (header 0x05 instead of 0x65) must be rejected (-EBADMSG). */
        memcpy(mut, s64, s64_len);
        for (i = 4u; i < s64_len; i++) {
            if (mut[i] == 0x65u && mut[i - 1u] == 0x01u && mut[i - 2u] == 0x00u && mut[i - 3u] == 0x00u) {
                mut[i] = 0x05u;
                break;
            }
        }
        CHECK(xring_vpu_h264_parse_baseline_idr(mut, s64_len, &frame) == -EBADMSG);

        /* Escaped trailing 00 00 03 00 inside IDR NAL must NOT be corrupted by trailing zero trimming. */
        memcpy(mut, s64, s64_len);
        mut[s64_len] = 0x00u;
        mut[s64_len + 1u] = 0x00u;
        mut[s64_len + 2u] = 0x03u;
        mut[s64_len + 3u] = 0x00u;
        CHECK(xring_vpu_h264_parse_baseline_idr(mut, s64_len + 4u, &frame) == 0);
        CHECK(frame.slice.nal_total_len == s64_len + 4u - frame.slice.nal_sc_offset);

        /* Multi-SPS/PPS: SPS0(64x64) + SPS1(128x128) + PPS0(->SPS0) + PPS1(->SPS1) + IDR(->PPS0) selects 64x64! */
        {
            uint8_t rb[64];
            size_t bp = 0u;
            size_t mpos = 0u;
            /* Copy SPS0 from s64 up to PPS start code, then inject SPS1 (id=1, 128x128) + PPS0 + PPS1(id=1->sps1) + IDR */
            size_t pps_off = 0u, idr_off = 0u;
            for (i = 0u; i + 5u <= s64_len; i++) {
                if (s64[i] == 0u && s64[i + 1u] == 0u && s64[i + 2u] == 0u && s64[i + 3u] == 1u) {
                    if (s64[i + 4u] == 0x68u) pps_off = i;
                    if (s64[i + 4u] == 0x65u) idr_off = i;
                }
            }
            CHECK(pps_off > 0u && idr_off > pps_off);
            /* SPS0 (64x64) */
            memcpy(mut + mpos, s64, pps_off);
            mpos += pps_off;
            /* SPS1 (sps_id=1, 128x128, pic_order_cnt_type=1 with extreme 32-bit se(v) offsets) */
            memset(rb, 0, sizeof(rb));
            bp = 0u;
            ut_bw_bits(rb, &bp, 66u, 8u);
            ut_bw_bits(rb, &bp, 0xC0u, 8u);
            ut_bw_bits(rb, &bp, 30u, 8u);
            ut_bw_ue(rb, &bp, 1u); /* sps_id = 1 */
            ut_bw_ue(rb, &bp, 0u); /* log2_max_frame_num_minus4 */
            ut_bw_ue(rb, &bp, 1u); /* pic_order_cnt_type = 1 */
            ut_bw_bits(rb, &bp, 1u, 1u); /* delta_pic_order_always_zero */
            ut_bw_se(rb, &bp, 1000000);  /* offset_for_non_ref_pic */
            ut_bw_se(rb, &bp, -1000000); /* offset_for_top_to_bottom_field */
            ut_bw_ue(rb, &bp, 1u);       /* num_ref_frames_in_poc_cycle = 1 */
            ut_bw_se(rb, &bp, 2147483647); /* max +INT32_MAX se(v) */
            ut_bw_ue(rb, &bp, 1u); /* max_num_ref_frames */
            ut_bw_bits(rb, &bp, 0u, 1u);
            ut_bw_ue(rb, &bp, 7u); /* 128 px */
            ut_bw_ue(rb, &bp, 7u); /* 128 px */
            ut_bw_bits(rb, &bp, 1u, 1u);
            ut_bw_bits(rb, &bp, 1u, 1u);
            ut_bw_bits(rb, &bp, 0u, 1u);
            ut_bw_bits(rb, &bp, 0u, 1u);
            ut_bw_trail(rb, &bp);
            mut[mpos++] = 0u; mut[mpos++] = 0u; mut[mpos++] = 0u; mut[mpos++] = 1u;
            mut[mpos++] = 0x67u;
            /* Escape RBSP when copying */
            {
                size_t k, rlen = bp >> 3;
                uint32_t z = 0u;
                for (k = 0u; k < rlen; k++) {
                    if (z == 2u && rb[k] <= 3u) { mut[mpos++] = 3u; z = 0u; }
                    mut[mpos++] = rb[k];
                    z = (rb[k] == 0u) ? (z + 1u) : 0u;
                }
            }
            /* PPS0 (->SPS0) from s64 */
            memcpy(mut + mpos, s64 + pps_off, idr_off - pps_off);
            mpos += (idr_off - pps_off);
            /* PPS1 (pps_id=1 -> sps_id=1) */
            memset(rb, 0, sizeof(rb));
            bp = 0u;
            ut_bw_ue(rb, &bp, 1u); /* pps_id = 1 */
            ut_bw_ue(rb, &bp, 1u); /* sps_id = 1 */
            ut_bw_bits(rb, &bp, 0u, 1u);
            ut_bw_bits(rb, &bp, 0u, 1u);
            ut_bw_ue(rb, &bp, 0u); ut_bw_ue(rb, &bp, 0u); ut_bw_ue(rb, &bp, 0u);
            ut_bw_bits(rb, &bp, 0u, 1u); ut_bw_bits(rb, &bp, 0u, 2u);
            ut_bw_se(rb, &bp, 0); ut_bw_se(rb, &bp, 0); ut_bw_se(rb, &bp, 0);
            ut_bw_bits(rb, &bp, 1u, 1u); ut_bw_bits(rb, &bp, 0u, 1u); ut_bw_bits(rb, &bp, 0u, 1u);
            ut_bw_trail(rb, &bp);
            mut[mpos++] = 0u; mut[mpos++] = 0u; mut[mpos++] = 0u; mut[mpos++] = 1u;
            mut[mpos++] = 0x68u;
            memcpy(mut + mpos, rb, bp >> 3);
            mpos += (bp >> 3);
            /* IDR (->PPS0) from s64 */
            memcpy(mut + mpos, s64 + idr_off, s64_len - idr_off);
            mpos += (s64_len - idr_off);
            CHECK(xring_vpu_h264_parse_baseline_idr(mut, mpos, &frame) == 0);
            CHECK(frame.sps.sps_id == 0u && frame.pps.pps_id == 0u &&
                  frame.sps.coded_width == 64u && frame.sps.coded_height == 64u);
        }
    }

    /* 4. Real 2 MiB backing file test for xring_vpu_read_status_mmap + submit_slot_and_wait. */
    pool_fd = create_pool_backing_fd(tmp_dir, pool_path, sizeof(pool_path));
    CHECK(pool_fd >= 0);
    if (pool_fd >= 0) {
        uint32_t seed[XRING_VPU_VDEC_STATUS_WORDS] = {
            0x90011033u, XRING_VPU_SWREG1_DEC_IRQ | XRING_VPU_SWREG1_DEC_RDY_INT,
            0u, 0u, 1u, 0x80000100u, 0u, 12345u
        };
        uint32_t got[XRING_VPU_VDEC_STATUS_WORDS];
        struct xring_vpu_dev_ops pops;
        struct xring_vpu_dev_ops hops;
        struct ut_hybrid_slot_ctx hctx;
        struct xring_vpu_session hs;
        struct ut_slot_build_ctx sbc;
        uint32_t vcmd_ver = XRING_VPU_VCMD_HW_VER_1_5_0;
        uint32_t vcd_id = 0x90011033u;
        uint32_t vdec_bid = XRING_VPU_HW_BUILD_ID_VC9000D;
        uint16_t out_cid = 0u;
        uint32_t out_wc = 0u;
        uint32_t exe = 99u;
        size_t maps_before;
        size_t maps_after;
        size_t i;

        CHECK(fill_fd_pattern(pool_fd, XRING_VPU_VDEC_POOL_TOTAL_SIZE, 0xCCu) == 0);
        CHECK(pwrite(pool_fd, seed, sizeof(seed),
                     (off_t)XRING_VPU_VDEC_STATUS_POOL_OFF + (off_t)(3u * XRING_VPU_VDEC_SLOT_BYTES) +
                         (off_t)(XRING_VPU_VDEC_MAIN_OFF / 2u)) == (ssize_t)sizeof(seed));
        memset(got, 0, sizeof(got));
        CHECK(xring_vpu_read_status_mmap(pool_fd, 3u, XRING_VPU_VDEC_STATUS_POOL_OFF,
                                         XRING_VPU_VDEC_SLOT_BYTES, XRING_VPU_VDEC_MAIN_OFF / 2u,
                                         got, XRING_VPU_VDEC_STATUS_WORDS) == 0);
        CHECK(memcmp(got, seed, sizeof(seed)) == 0);

        /* Negative checks on xring_vpu_read_status_mmap. */
        CHECK(xring_vpu_read_status_mmap(-1, 0u, 0u, 0u, 0x400u, got, 8u) == -EBADF);
        CHECK(xring_vpu_read_status_mmap(pool_fd, 0u, 0u, 0u, 0x400u, NULL, 8u) == -EINVAL);
        CHECK(xring_vpu_read_status_mmap(pool_fd, 0u, 0u, 0u, 0x400u, got, 0u) == -EINVAL);
        CHECK(xring_vpu_read_status_mmap(pool_fd, 0u, 0u, 0u, 0x401u, got, 8u) == -EINVAL);
        CHECK(xring_vpu_read_status_mmap(pool_fd, 127u, 0u, 0u, 0x400u, got, 8u) == -EINVAL);
        CHECK(xring_vpu_read_status_mmap(pool_fd, 0u, 0u, 0u, 8188u, got, 8u) == -EOVERFLOW);

        /* Zero-VMA-leak check across 128 reads. */
        maps_before = count_proc_self_maps_lines();
        for (i = 0u; i < 128u; i++) {
            CHECK(xring_vpu_read_status_mmap(pool_fd, (uint16_t)(i % 127u), 0u, 0u, 0x400u,
                                             got, 2u) == 0);
        }
        maps_after = count_proc_self_maps_lines();
        if (maps_before > 0u)
            CHECK(maps_after <= maps_before + 4u);

        /* Hybrid E2E submit_slot_and_wait using REAL mmap regbuf + cmdbuf + status pool! */
        CHECK(pwrite(pool_fd, &vcmd_ver, 4u, (off_t)XRING_VPU_VDEC_REGBUF_POOL_OFF) == 4);
        CHECK(pwrite(pool_fd, &vcd_id, 4u,
                     (off_t)(XRING_VPU_VDEC_REGBUF_POOL_OFF + XRING_VPU_VDEC_MAIN_OFF)) == 4);
        CHECK(pwrite(pool_fd, &vdec_bid, 4u,
                     (off_t)(XRING_VPU_VDEC_REGBUF_POOL_OFF + XRING_VPU_VDEC_MAIN_OFF +
                             XRING_VPU_HW_BUILD_ID_OFF)) == 4);
        xring_vpu_posix_dev_ops(&pops);
        memset(&hctx, 0, sizeof(hctx));
        hctx.pool_fd = pool_fd;
        hctx.next_id = 5u;
        memcpy(hctx.status_seed, seed, sizeof(seed));
        memset(&hops, 0, sizeof(hops));
        hops.open_fn = uhs_open;
        hops.close_fn = uhs_close;
        hops.ioctl_fn = uhs_ioctl;
        hops.read_regbuf_fn = pops.read_regbuf_fn;
        hops.write_cmdbuf_fn = pops.write_cmdbuf_fn;
        hops.user_ctx = &hctx;
        sbc.regs = &rimg;

        CHECK(xring_vpu_session_init(&hs, &hops, 0x44454331ULL) == 0);
        CHECK(xring_vpu_session_open(&hs, "/dev/xring_vdec", XRING_VCMD_MOD_DECODER, NULL) == 0);
        memset(got, 0, sizeof(got));
        CHECK(xring_vpu_session_submit_slot_and_wait(
                  &hs, ut_slot_build_cb, &sbc, NULL, NULL,
                  XRING_VPU_VDEC_MAIN_OFF / 2u, got, XRING_VPU_VDEC_STATUS_WORDS,
                  0u, 0u, &out_cid, &out_wc, &exe) == 0);
        CHECK(out_cid == 5u && out_wc == XRING_VPU_H264_IDR_VCMD_WORDS &&
              exe == XRING_VCMD_EXE_OK && hctx.link_run_cnt == 1u && hctx.release_cnt == 1u);
        CHECK(memcmp(got, seed, sizeof(seed)) == 0);
        xring_vpu_session_destroy(&hs);

        close(pool_fd);
        (void)unlink(pool_path);
    }

    /* 5. High-fidelity Mock VDEC E2E + Fault Injection (WAIT fail, BUSERR, IRQ errors, poison). */
    {
        struct xring_vpu_h264_mock_vdec mv;
        struct xring_vpu_dev_ops mdev;
        struct xring_vpu_dmabuf_ops mdma;
        xring_vpu_read_status_fn msfn = NULL;
        void *msctx = NULL;
        struct xring_vpu_h264_decode_opts dopts;
        struct xring_vpu_h264_decode_result dres;
        struct xring_vpu_nv12_diff diff;
        uint8_t *nv12 = NULL;
        size_t nv12_len = 0u;
        uint8_t *nv12_copy = NULL;

        /* 5a. Healthy 64x64 with stride_align=64 (exercises stride unpacking). */
        CHECK(xring_vpu_h264_mock_vdec_init(&mv) == 0);
        xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
        memset(&dopts, 0, sizeof(dopts));
        dopts.mock_mode = true;
        dopts.pp0_stride_align = 64u;
        dopts.dev_ops = &mdev;
        dopts.read_status_fn = msfn;
        dopts.status_ctx = msctx;
        dopts.dmabuf_ops = &mdma;
        CHECK(xring_vpu_h264_decode_idr_frame(s64, s64_len, &dopts, &nv12, &nv12_len, &dres) == 0);
        CHECK(nv12 != NULL && nv12_len == 6144u && mv.audit_passed && mv.verified_regs >= 60u);
        CHECK(dres.dec_rdy_int && dres.out_ystride == 64u && mv.release_count == 1u);
        CHECK(dres.diff_mv_iova != 0u && dres.strm_status_iova != 0u &&
              dres.qp_out_iova != 0u && dres.pp0_lanczos_iova != 0u);
        CHECK(mv.alloc_count == 9u && mv.free_count == 9u && mv.sync_count >= 20u);

        nv12_copy = (uint8_t *)malloc(nv12_len);
        CHECK(nv12_copy != NULL);
        if (nv12_copy) {
            memcpy(nv12_copy, nv12, nv12_len);
            CHECK(xring_vpu_nv12_compare(nv12, nv12_copy, 64u, 64u, &diff) == 0 && diff.exact_match);
            nv12_copy[0] ^= 0x05u;
            nv12_copy[4096] ^= 0x03u;
            CHECK(xring_vpu_nv12_compare(nv12, nv12_copy, 64u, 64u, &diff) == 0);
            CHECK(!diff.exact_match && diff.mismatch_bytes == 2u &&
                  diff.max_abs_diff_y > 0u && diff.max_abs_diff_uv > 0u);
            free(nv12_copy);
        }
        free(nv12);
        nv12 = NULL;
        xring_vpu_h264_mock_vdec_destroy(&mv);

        /* 5b. WAIT returns -EPERM -> ZERO premature RELEASE_CMDBUF + 0 DMA leaks (#193 rule!). */
        CHECK(xring_vpu_h264_mock_vdec_init(&mv) == 0);
        mv.inject_wait_rc = -EPERM;
        xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
        dopts.dev_ops = &mdev; dopts.read_status_fn = msfn; dopts.status_ctx = msctx; dopts.dmabuf_ops = &mdma;
        CHECK(xring_vpu_h264_decode_idr_frame(s64, s64_len, &dopts, &nv12, &nv12_len, &dres) == -EPERM);
        CHECK(nv12 == NULL && mv.wait_count == 1u && mv.release_count == 0u &&
              mv.alloc_count == 9u && mv.free_count == 9u);
        xring_vpu_h264_mock_vdec_destroy(&mv);

        /* 5c. WAIT returns -ETIMEDOUT -> ZERO premature RELEASE_CMDBUF + 0 DMA leaks. */
        CHECK(xring_vpu_h264_mock_vdec_init(&mv) == 0);
        mv.inject_wait_rc = -ETIMEDOUT;
        xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
        dopts.dev_ops = &mdev; dopts.read_status_fn = msfn; dopts.status_ctx = msctx; dopts.dmabuf_ops = &mdma;
        CHECK(xring_vpu_h264_decode_idr_frame(s64, s64_len, &dopts, &nv12, &nv12_len, &dres) == -ETIMEDOUT);
        CHECK(nv12 == NULL && mv.release_count == 0u && mv.alloc_count == 9u && mv.free_count == 9u);
        xring_vpu_h264_mock_vdec_destroy(&mv);

        /* 5d. BUSERR -> -EIO + release + 0 DMA leaks. */
        CHECK(xring_vpu_h264_mock_vdec_init(&mv) == 0);
        mv.inject_exe_status = XRING_VCMD_EXE_BUSERR;
        xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
        dopts.dev_ops = &mdev; dopts.read_status_fn = msfn; dopts.status_ctx = msctx; dopts.dmabuf_ops = &mdma;
        CHECK(xring_vpu_h264_decode_idr_frame(s64, s64_len, &dopts, &nv12, &nv12_len, &dres) == -EIO);
        CHECK(nv12 == NULL && dres.exe_status == XRING_VCMD_EXE_BUSERR &&
              mv.release_count == 1u && mv.alloc_count == 9u && mv.free_count == 9u);
        xring_vpu_h264_mock_vdec_destroy(&mv);

        /* 5e. swreg[1] DEC_ERROR_INT & missing DEC_RDY_INT -> Fail-Closed -EIO. */
        CHECK(xring_vpu_h264_mock_vdec_init(&mv) == 0);
        mv.override_status_swreg1 = true;
        mv.inject_status_swreg1 = XRING_VPU_SWREG1_DEC_IRQ | XRING_VPU_SWREG1_DEC_ERROR_INT;
        xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
        dopts.dev_ops = &mdev; dopts.read_status_fn = msfn; dopts.status_ctx = msctx; dopts.dmabuf_ops = &mdma;
        CHECK(xring_vpu_h264_decode_idr_frame(s64, s64_len, &dopts, &nv12, &nv12_len, &dres) == -EIO);
        CHECK(nv12 == NULL && !dres.dec_rdy_int && mv.alloc_count == 9u && mv.free_count == 9u);
        xring_vpu_h264_mock_vdec_destroy(&mv);

        CHECK(xring_vpu_h264_mock_vdec_init(&mv) == 0);
        mv.override_status_swreg1 = true;
        mv.inject_status_swreg1 = XRING_VPU_SWREG1_DEC_IRQ;
        xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
        dopts.dev_ops = &mdev; dopts.read_status_fn = msfn; dopts.status_ctx = msctx; dopts.dmabuf_ops = &mdma;
        CHECK(xring_vpu_h264_decode_idr_frame(s64, s64_len, &dopts, &nv12, &nv12_len, &dres) == -EIO);
        CHECK(nv12 == NULL && !dres.dec_rdy_int && mv.alloc_count == 9u && mv.free_count == 9u);
        xring_vpu_h264_mock_vdec_destroy(&mv);

        /* 5f. Pre-open & post-job hw_build_id poison rejection. */
        CHECK(xring_vpu_h264_mock_vdec_init(&mv) == 0);
        mv.hw_build_id = XRING_VPU_HW_BUILD_ID_POISON_MEAD;
        xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
        dopts.dev_ops = &mdev; dopts.read_status_fn = msfn; dopts.status_ctx = msctx; dopts.dmabuf_ops = &mdma;
        CHECK(xring_vpu_h264_decode_idr_frame(s64, s64_len, &dopts, &nv12, &nv12_len, &dres) == -EIO);
        CHECK(nv12 == NULL && mv.alloc_count == 0u && mv.reserve_count == 0u);
        xring_vpu_h264_mock_vdec_destroy(&mv);

        CHECK(xring_vpu_h264_mock_vdec_init(&mv) == 0);
        mv.inject_post_poison = true;
        mv.post_job_hw_build_id = XRING_VPU_HW_BUILD_ID_POISON_7D;
        xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
        dopts.dev_ops = &mdev; dopts.read_status_fn = msfn; dopts.status_ctx = msctx; dopts.dmabuf_ops = &mdma;
        CHECK(xring_vpu_h264_decode_idr_frame(s64, s64_len, &dopts, &nv12, &nv12_len, &dres) == -EIO);
        CHECK(nv12 == NULL && mv.alloc_count == 9u && mv.free_count == 9u);
        xring_vpu_h264_mock_vdec_destroy(&mv);

        /* 5g. Partial ops injection & NULL dmabuf callbacks must Fail-Closed (-EINVAL, ZERO SIGSEGV/POSIX fallthrough). */
        CHECK(xring_vpu_h264_mock_vdec_init(&mv) == 0);
        xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
        memset(&dopts, 0, sizeof(dopts));
        dopts.dev_ops = &mdev;
        dopts.dmabuf_ops = NULL;
        CHECK(xring_vpu_h264_decode_idr_frame(s64, s64_len, &dopts, &nv12, &nv12_len, &dres) == -EINVAL);
        memset(&dopts, 0, sizeof(dopts));
        dopts.dev_ops = NULL;
        dopts.dmabuf_ops = &mdma;
        CHECK(xring_vpu_h264_decode_idr_frame(s64, s64_len, &dopts, &nv12, &nv12_len, &dres) == -EINVAL);
        {
            struct xring_vpu_dmabuf_ops bad_dma = mdma;
            bad_dma.sync_fn = NULL;
            dopts.dev_ops = &mdev;
            dopts.dmabuf_ops = &bad_dma;
            CHECK(xring_vpu_h264_decode_idr_frame(s64, s64_len, &dopts, &nv12, &nv12_len, &dres) == -EINVAL);
            bad_dma = mdma;
            bad_dma.alloc_and_map_fn = ut_null_va_alloc;
            dopts.dmabuf_ops = &bad_dma;
            CHECK(xring_vpu_h264_decode_idr_frame(s64, s64_len, &dopts, &nv12, &nv12_len, &dres) == -EIO);
        }
        /* POSIX open_ctx_fn must reject a FIFO immediately (-ENODEV) without blocking! */
        {
            char fifo_path[512];
            struct xring_vpu_dmabuf_ops pdma;
            void *ph = NULL;
            (void)mkdir(tmp_dir, 0755);
            snprintf(fifo_path, sizeof(fifo_path), "%s/ut_dmabuf_fifo", tmp_dir);
            (void)unlink(fifo_path);
            CHECK(mkfifo(fifo_path, 0600) == 0);
            xring_vpu_posix_dmabuf_ops(&pdma);
            CHECK(pdma.open_ctx_fn(NULL, fifo_path, fifo_path, &ph) == -ENODEV);
            CHECK(ph == NULL);
            (void)unlink(fifo_path);
        }
        xring_vpu_h264_mock_vdec_destroy(&mv);

        /* 5h. POC type 0 non-zero POC written at QTABLE + 0xEE0 / + 0xEE4 + all 4 aux IOVAs & byte stride verified. */
        {
            uint8_t p0_buf[256];
            size_t p0_len = ut_build_custom_h264(p0_buf, 66u, 0u, 4u, 4u, 0u, 0u, 1u, 5u, 0u);
            CHECK(xring_vpu_h264_mock_vdec_init(&mv) == 0);
            xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
            memset(&dopts, 0, sizeof(dopts));
            dopts.mock_mode = true;
            dopts.dev_ops = &mdev;
            dopts.read_status_fn = msfn;
            dopts.status_ctx = msctx;
            dopts.dmabuf_ops = &mdma;
            CHECK(xring_vpu_h264_decode_idr_frame(p0_buf, p0_len, &dopts, &nv12, &nv12_len, &dres) == 0);
            CHECK(nv12 != NULL && mv.audit_passed && mv.last_swreg[384] == 0x080C0004u);
            CHECK(mv.last_swreg[2] == 0x00003480u &&
                  mv.last_swreg[3] == 0x7808010Cu && (mv.last_swreg[8] & 0xFFFFu) == 0u &&
                  mv.last_swreg[12] == ((3u << 16) | 0x7000u) && mv.last_swreg[267] == 0u &&
                  mv.last_swreg[314] == ((256u << 16) | 256u));
            CHECK((((uint64_t)mv.last_swreg[174] << 32) | mv.last_swreg[175]) == dres.aux_qtable_iova &&
                  dres.aux_qtable_iova != 0u &&
                  (((uint64_t)mv.last_swreg[172] << 32) | mv.last_swreg[173]) == dres.diff_mv_iova &&
                  (((uint64_t)mv.last_swreg[176] << 32) | mv.last_swreg[177]) == dres.strm_status_iova &&
                  (((uint64_t)mv.last_swreg[268] << 32) | mv.last_swreg[269]) == dres.qp_out_iova &&
                  (((uint64_t)mv.last_swreg[401] << 32) | mv.last_swreg[402]) == dres.pp0_lanczos_iova);
            free(nv12);
            nv12 = NULL;
            xring_vpu_h264_mock_vdec_destroy(&mv);
        }

        /* 5h2. Non-zero progressive POC type 0 & type 1: poc[32]=min_i32(top,bot), poc[33]=0. */
        {
            uint32_t pt_case;
            for (pt_case = 0u; pt_case < 2u; pt_case++) {
                uint8_t bs[256], rb[64];
                size_t bpos = 0u;
                size_t bp = 0u;
                struct ut_fail_nth_alloc_ctx sctx;
                struct xring_vpu_dmabuf_ops sdma;

                /* SPS */
                memset(rb, 0, sizeof(rb));
                ut_bw_bits(rb, &bp, 66u, 8u);
                ut_bw_bits(rb, &bp, 0xC0u, 8u);
                ut_bw_bits(rb, &bp, 30u, 8u);
                ut_bw_ue(rb, &bp, 0u);
                ut_bw_ue(rb, &bp, 0u);
                ut_bw_ue(rb, &bp, pt_case);
                if (pt_case == 0u) {
                    ut_bw_ue(rb, &bp, 2u); /* log2_max_pic_order_cnt_lsb_minus4=2 -> 6 bits */
                } else {
                    ut_bw_bits(rb, &bp, 0u, 1u); /* delta_pic_order_always_zero=0 */
                    ut_bw_se(rb, &bp, 0);        /* offset_for_non_ref_pic */
                    ut_bw_se(rb, &bp, -4);       /* offset_for_top_to_bottom_field = -4 */
                    ut_bw_ue(rb, &bp, 0u);       /* num_ref_frames_in_poc_cycle = 0 */
                }
                ut_bw_ue(rb, &bp, 1u);
                ut_bw_bits(rb, &bp, 0u, 1u);
                ut_bw_ue(rb, &bp, 3u); /* 64 px */
                ut_bw_ue(rb, &bp, 3u); /* 64 px */
                ut_bw_bits(rb, &bp, 1u, 1u); /* frame_mbs_only_flag = 1 */
                ut_bw_bits(rb, &bp, 1u, 1u);
                ut_bw_bits(rb, &bp, 0u, 1u);
                ut_bw_bits(rb, &bp, 0u, 1u);
                ut_bw_trail(rb, &bp);
                bs[bpos++] = 0u; bs[bpos++] = 0u; bs[bpos++] = 0u; bs[bpos++] = 1u; bs[bpos++] = 0x67u;
                memcpy(bs + bpos, rb, bp >> 3); bpos += (bp >> 3);

                /* PPS (bottom_field_pic_order_in_frame_present_flag = 1) */
                memset(rb, 0, sizeof(rb)); bp = 0u;
                ut_bw_ue(rb, &bp, 0u);
                ut_bw_ue(rb, &bp, 0u);
                ut_bw_bits(rb, &bp, 0u, 1u);
                ut_bw_bits(rb, &bp, 1u, 1u); /* bottom_field_pic_order_in_frame_present_flag */
                ut_bw_ue(rb, &bp, 0u);
                ut_bw_ue(rb, &bp, 0u);
                ut_bw_ue(rb, &bp, 0u);
                ut_bw_bits(rb, &bp, 0u, 1u);
                ut_bw_bits(rb, &bp, 0u, 2u);
                ut_bw_se(rb, &bp, 0);
                ut_bw_se(rb, &bp, 0);
                ut_bw_se(rb, &bp, 0);
                ut_bw_bits(rb, &bp, 1u, 1u);
                ut_bw_bits(rb, &bp, 0u, 1u);
                ut_bw_bits(rb, &bp, 0u, 1u);
                ut_bw_trail(rb, &bp);
                bs[bpos++] = 0u; bs[bpos++] = 0u; bs[bpos++] = 0u; bs[bpos++] = 1u; bs[bpos++] = 0x68u;
                memcpy(bs + bpos, rb, bp >> 3); bpos += (bp >> 3);

                /* IDR slice */
                memset(rb, 0, sizeof(rb)); bp = 0u;
                ut_bw_ue(rb, &bp, 0u);
                ut_bw_ue(rb, &bp, 7u);
                ut_bw_ue(rb, &bp, 0u);
                ut_bw_bits(rb, &bp, 0u, 4u);
                ut_bw_ue(rb, &bp, 0u);
                if (pt_case == 0u) {
                    ut_bw_bits(rb, &bp, 12u, 6u); /* top = 12 */
                    ut_bw_se(rb, &bp, -5);        /* bot = 7 -> min = 7 */
                } else {
                    ut_bw_se(rb, &bp, 10);        /* delta[0] = 10 -> top = 10 */
                    ut_bw_se(rb, &bp, -2);        /* delta[1] = -2 -> bot = 10 - 4 - 2 = 4 -> min = 4 */
                }
                ut_bw_bits(rb, &bp, 0u, 1u);
                ut_bw_bits(rb, &bp, 0u, 1u);
                ut_bw_se(rb, &bp, 0);
                ut_bw_ue(rb, &bp, 0u);
                ut_bw_se(rb, &bp, 0);
                ut_bw_se(rb, &bp, 0);
                ut_bw_bits(rb, &bp, 0xCC33u, 16u);
                ut_bw_trail(rb, &bp);
                bs[bpos++] = 0u; bs[bpos++] = 0u; bs[bpos++] = 1u; bs[bpos++] = 0x65u;
                memcpy(bs + bpos, rb, bp >> 3); bpos += (bp >> 3);

                CHECK(xring_vpu_h264_mock_vdec_init(&mv) == 0);
                xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
                memset(&sctx, 0, sizeof(sctx));
                sctx.base = mdma;
                memset(&sdma, 0, sizeof(sdma));
                sdma.open_ctx_fn = ut_fail_nth_open;
                sdma.close_ctx_fn = ut_fail_nth_close;
                sdma.alloc_and_map_fn = ut_fail_nth_alloc;
                sdma.sync_fn = ut_fail_nth_sync;
                sdma.unmap_and_free_fn = ut_fail_nth_free;
                sdma.user_ctx = &sctx;
                memset(&dopts, 0, sizeof(dopts));
                dopts.mock_mode = true;
                dopts.dev_ops = &mdev; dopts.read_status_fn = msfn; dopts.status_ctx = msctx; dopts.dmabuf_ops = &sdma;
                CHECK(xring_vpu_h264_decode_idr_frame(bs, bpos, &dopts, &nv12, &nv12_len, &dres) == 0);
                CHECK(sctx.poc_captured && sctx.captured_poc32 == (pt_case == 0u ? 7u : 4u) &&
                      sctx.captured_poc33 == 0u);
                free(nv12);
                nv12 = NULL;
                xring_vpu_h264_mock_vdec_destroy(&mv);
            }
        }

        /* 5i. Direct Mock VDEC auditor negative tests: MUST reject IOVA=0x0 (-EFAULT) and legacy reg bugs (-EINVAL). */
        {
            struct xring_vpu_h264_idr_frame mf;
            struct xring_vpu_h264_buf_layout ml;
            struct xring_vpu_h264_hw_bufs mb;
            struct xring_vpu_h264_reg_image base_r;
            struct xring_vpu_dmabuf dbufs[9];
            size_t sizes[9];
            void *dh = NULL;
            size_t bi;
            uint32_t m_vcmd[XRING_VPU_VDEC_SLOT_BYTES / 4u];
            size_t m_wc = 0u;
            int fd;

            CHECK(xring_vpu_h264_parse_baseline_idr(s64, s64_len, &mf) == 0);
            CHECK(xring_vpu_h264_calc_buf_layout(&mf, 16u, &ml) == 0);
            CHECK(xring_vpu_h264_mock_vdec_init(&mv) == 0);
            xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
            fd = mdev.open_fn(mdev.user_ctx, "/dev/xring_vdec");
            CHECK(fd >= 0);
            CHECK(mdma.open_ctx_fn(mdma.user_ctx, NULL, NULL, &dh) == 0);

            sizes[0] = ml.stream_buf_bytes;
            sizes[1] = ml.recon_total_bytes;
            sizes[2] = ml.dmv_bytes;
            sizes[3] = ml.aux_total_bytes;
            sizes[4] = ml.diff_mv_bytes;
            sizes[5] = ml.strm_status_bytes;
            sizes[6] = ml.qp_out_bytes;
            sizes[7] = ml.pp0_lanczos_bytes;
            sizes[8] = ml.pp0_total_bytes;
            for (bi = 0u; bi < 9u; bi++) {
                memset(&dbufs[bi], 0, sizeof(dbufs[bi]));
                dbufs[bi].dmabuf_fd = -1;
                CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, sizes[bi],
                                            XRING_VPU_MEMMAP_FLAG_DEC, &dbufs[bi]) == 0);
            }
            memcpy(dbufs[0].cpu_va, s64 + mf.slice.nal_sc_offset, mf.slice.nal_total_len);

            memset(&mb, 0, sizeof(mb));
            mb.stream_iova = dbufs[0].iova;
            mb.stream_buf_size = dbufs[0].size;
            mb.stream_len_bytes = (uint32_t)mf.slice.nal_total_len;
            mb.recon_y_iova = dbufs[1].iova;
            mb.recon_c_iova = dbufs[1].iova + ml.recon_c_offset;
            mb.recon_y_bytes = ml.recon_y_bytes;
            mb.recon_c_bytes = ml.recon_c_bytes;
            mb.dmv_iova = dbufs[2].iova;
            mb.dmv_bytes = dbufs[2].size;
            mb.aux_qtable_iova = dbufs[3].iova;
            mb.aux_poc_iova = dbufs[3].iova + ml.aux_poc_offset;
            mb.aux_bytes = dbufs[3].size;
            mb.diff_mv_iova = dbufs[4].iova;
            mb.diff_mv_bytes = dbufs[4].size;
            mb.strm_status_iova = dbufs[5].iova;
            mb.strm_status_bytes = dbufs[5].size;
            mb.qp_out_iova = dbufs[6].iova;
            mb.qp_out_bytes = dbufs[6].size;
            mb.pp0_lanczos_iova = dbufs[7].iova;
            mb.pp0_lanczos_bytes = dbufs[7].size;
            mb.pp0_y_iova = dbufs[8].iova;
            mb.pp0_c_iova = dbufs[8].iova + ml.pp0_c_offset;
            mb.pp0_y_bytes = ml.pp0_y_bytes;
            mb.pp0_c_bytes = ml.pp0_c_bytes;
            mb.pp0_ystride = ml.pp0_ystride;
            mb.pp0_cstride = ml.pp0_cstride;
            CHECK(xring_vpu_h264_build_idr_regs(&mf, &mb, &base_r) == 0);

            for (bi = 0u; bi < 22u; bi++) {
                struct xring_vpu_h264_reg_image mut_r = base_r;
                struct xring_vpu_vcmd_exchange_param ex;
                uint64_t slot_status_iova;
                uint16_t rel_id;
                int expect_rc = 0;

                if (bi == 1u) { mut_r.swreg[172] = 0u; mut_r.swreg[173] = 0u; expect_rc = -EFAULT; }
                else if (bi == 2u) { mut_r.swreg[176] = 0u; mut_r.swreg[177] = 0u; expect_rc = -EFAULT; }
                else if (bi == 3u) { mut_r.swreg[268] = 0u; mut_r.swreg[269] = 0u; expect_rc = -EFAULT; }
                else if (bi == 4u) { mut_r.swreg[401] = 0u; mut_r.swreg[402] = 0u; expect_rc = -EFAULT; }
                else if (bi == 5u) { mut_r.swreg[174] = 0u; mut_r.swreg[175] = 0u; expect_rc = -EFAULT; }
                else if (bi == 6u) { mut_r.swreg[3] = 0x780811CAu; expect_rc = -EINVAL; }
                else if (bi == 7u) { mut_r.swreg[12] &= 0xFFFF0000u; expect_rc = -EINVAL; }
                else if (bi == 8u) { mut_r.swreg[314] = 0x00200020u; expect_rc = -EINVAL; }
                else if (bi == 9u) { mut_r.swreg[267] = 1u; expect_rc = -EINVAL; }
                else if (bi == 10u) { ((uint8_t *)dbufs[7].cpu_va)[0] = 0xFFu; expect_rc = -EINVAL; }
                else if (bi == 11u) { ((uint8_t *)dbufs[7].cpu_va)[1087] = 0xFFu; expect_rc = -EINVAL; }
                else if (bi == 12u) { mut_r.swreg[66] = 0u; mut_r.swreg[67] = 0u; expect_rc = -EFAULT; }
                else if (bi == 13u) { mut_r.swreg[389] = 0u; mut_r.swreg[390] = 0u; expect_rc = -EFAULT; }
                else if (bi == 14u) { mut_r.swreg[168] = 0u; mut_r.swreg[169] = 0u; expect_rc = -EFAULT; }
                else if (bi == 15u) { mut_r.swreg[2] = 0x00003400u; expect_rc = -EINVAL; }
                else if (bi == 16u) { mut_r.swreg[14] = 0u; expect_rc = -EINVAL; }
                else if (bi == 17u) { mut_r.swreg[5] |= (1u << 25); expect_rc = -EINVAL; }
                else if (bi == 18u) { mut_r.swreg[392] = (2048u << 16); expect_rc = -EINVAL; }
                else if (bi == 19u) { mut_r.swreg[171] = 0x1000u; expect_rc = -EINVAL; }
                else if (bi == 20u) { mut_r.swreg[192] = 0x1000u; expect_rc = -EINVAL; }
                else if (bi == 21u) { mut_r.swreg[314] = (320u << 16) | 320u; expect_rc = -EINVAL; }

                memset(&ex, 0, sizeof(ex));
                CHECK(mdev.ioctl_fn(mdev.user_ctx, fd, XRING_VPU_IOC_RESERVE_CMDBUF, &ex) == 0);
                slot_status_iova = mv.status_pool_base_iova +
                                   (uint64_t)ex.cmdbuf_id * XRING_VPU_VDEC_SLOT_BYTES;
                CHECK(xring_vpu_h264_build_idr_vcmd(&mut_r, XRING_VPU_VDEC_AXIFE_OFF,
                                                    XRING_VPU_VDEC_MAIN_OFF, slot_status_iova,
                                                    m_vcmd, sizeof(m_vcmd) / sizeof(m_vcmd[0]),
                                                    &m_wc) == 0);
                CHECK(mdev.write_cmdbuf_fn(mdev.user_ctx, fd, ex.cmdbuf_id, m_vcmd, m_wc) == 0);
                ex.cmdbuf_size = (uint16_t)(m_wc * 4u);
                ex.has_end_cmd = 1u;
                CHECK(mdev.ioctl_fn(mdev.user_ctx, fd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) == expect_rc);
                if (expect_rc == 0)
                    CHECK(mv.audit_passed && mv.verified_regs == 81u);
                else
                    CHECK(!mv.audit_passed && mv.audit_errno == expect_rc);
                rel_id = ex.cmdbuf_id;
                CHECK(mdev.ioctl_fn(mdev.user_ctx, fd, XRING_VPU_IOC_RELEASE_CMDBUF, &rel_id) == 0);
                if (bi == 10u)
                    ((uint8_t *)dbufs[7].cpu_va)[0] = 0x00u;
                else if (bi == 11u)
                    ((uint8_t *)dbufs[7].cpu_va)[1087] = 0x00u;
            }

            for (bi = 9u; bi > 0u; bi--)
                mdma.unmap_and_free_fn(mdma.user_ctx, dh, &dbufs[bi - 1u]);
            mdma.close_ctx_fn(mdma.user_ctx, dh);
            CHECK(mdev.close_fn(mdev.user_ctx, fd) == 0);
            CHECK(mv.alloc_count == 9u && mv.free_count == 9u);
            xring_vpu_h264_mock_vdec_destroy(&mv);
        }

        /* 5j. Partial DMA-BUF allocation failure rollback across all 9 allocations (ZERO leaks). */
        {
            uint32_t fail_at;
            for (fail_at = 1u; fail_at <= 9u; fail_at++) {
                struct ut_fail_nth_alloc_ctx fctx;
                struct xring_vpu_dmabuf_ops fdma;

                CHECK(xring_vpu_h264_mock_vdec_init(&mv) == 0);
                xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
                memset(&fctx, 0, sizeof(fctx));
                fctx.base = mdma;
                fctx.fail_on = fail_at;
                memset(&fdma, 0, sizeof(fdma));
                fdma.open_ctx_fn = ut_fail_nth_open;
                fdma.close_ctx_fn = ut_fail_nth_close;
                fdma.alloc_and_map_fn = ut_fail_nth_alloc;
                fdma.sync_fn = ut_fail_nth_sync;
                fdma.unmap_and_free_fn = ut_fail_nth_free;
                fdma.user_ctx = &fctx;

                memset(&dopts, 0, sizeof(dopts));
                dopts.mock_mode = true;
                dopts.dev_ops = &mdev;
                dopts.read_status_fn = msfn;
                dopts.status_ctx = msctx;
                dopts.dmabuf_ops = &fdma;
                CHECK(xring_vpu_h264_decode_idr_frame(s64, s64_len, &dopts, &nv12, &nv12_len, &dres) == -ENOMEM);
                CHECK(nv12 == NULL && mv.alloc_count == (fail_at - 1u) &&
                      mv.free_count == mv.alloc_count);
                xring_vpu_h264_mock_vdec_destroy(&mv);
            }

            /* 5k. Cleanup path must still unmap mapped_iova=true entries when cpu_va==NULL && fd==-1. */
            {
                struct ut_fail_nth_alloc_ctx fctx;
                struct xring_vpu_dmabuf_ops fdma;
                CHECK(xring_vpu_h264_mock_vdec_init(&mv) == 0);
                xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
                memset(&fctx, 0, sizeof(fctx));
                fctx.base = mdma;
                fctx.fail_on = 5u;
                fctx.leak_probe_mapped_only = true;
                memset(&fdma, 0, sizeof(fdma));
                fdma.open_ctx_fn = ut_fail_nth_open;
                fdma.close_ctx_fn = ut_fail_nth_close;
                fdma.alloc_and_map_fn = ut_fail_nth_alloc;
                fdma.sync_fn = ut_fail_nth_sync;
                fdma.unmap_and_free_fn = ut_fail_nth_free;
                fdma.user_ctx = &fctx;
                memset(&dopts, 0, sizeof(dopts));
                dopts.mock_mode = true;
                dopts.dev_ops = &mdev; dopts.read_status_fn = msfn; dopts.status_ctx = msctx; dopts.dmabuf_ops = &fdma;
                CHECK(xring_vpu_h264_decode_idr_frame(s64, s64_len, &dopts, &nv12, &nv12_len, &dres) == -EIO);
                CHECK(nv12 == NULL && fctx.mapped_only_frees == 1u &&
                      mv.alloc_count == 8u && mv.free_count == 8u);
                xring_vpu_h264_mock_vdec_destroy(&mv);
            }
        }
    }

    /* 6. 20,000-round malformed H.264 bitstream fuzz (zero crash/UB/OOB/leak). */
    {
        uint32_t seed = 0x26415926u;
        uint32_t r;
        uint8_t fuzz_buf[256];

        for (r = 0u; r < 20000u; r++) {
            size_t flen;
            struct xring_vpu_h264_idr_frame pf;
            int prc;

            if ((r & 3u) == 0u) {
                /* Mutate valid 64x64 stream (bit flips + truncation). */
                memcpy(fuzz_buf, s64, s64_len);
                flen = (size_t)(xorshift32(&seed) % (uint32_t)(s64_len + 1u));
                if (flen > 0u) {
                    uint32_t flips = 1u + (xorshift32(&seed) % 4u);
                    uint32_t k;
                    for (k = 0u; k < flips; k++) {
                        size_t idx = (size_t)(xorshift32(&seed) % (uint32_t)flen);
                        fuzz_buf[idx] ^= (uint8_t)(1u << (xorshift32(&seed) & 7u));
                    }
                }
            } else if ((r & 3u) == 1u) {
                /* Extreme Exp-Golomb zero runs & start code / emulation byte storms. */
                size_t k;
                flen = 8u + (size_t)(xorshift32(&seed) % 96u);
                for (k = 0u; k < flen; k++) {
                    uint32_t p = xorshift32(&seed) % 8u;
                    fuzz_buf[k] = (p < 4u) ? 0x00u : (p == 4u ? 0x01u : (p == 5u ? 0x03u : (uint8_t)xorshift32(&seed)));
                }
            } else {
                /* Pure random bytes. */
                size_t k;
                flen = (size_t)(xorshift32(&seed) % (uint32_t)sizeof(fuzz_buf));
                for (k = 0u; k < flen; k++)
                    fuzz_buf[k] = (uint8_t)(xorshift32(&seed) & 0xFFu);
            }

            prc = xring_vpu_h264_parse_baseline_idr(fuzz_buf, flen, &pf);
            if (prc == 0) {
                struct xring_vpu_h264_buf_layout flay;
                CHECK(pf.has_sps && pf.has_pps && pf.has_idr);
                CHECK(xring_vpu_h264_calc_buf_layout(&pf, 16u, &flay) == 0);
            }
        }
    }

    /* 7. 8-thread TSan concurrency stress on decode-h264-frame mock pipeline. */
    {
        pthread_t th[8];
        struct h264_tsan_arg args[8];
        uint32_t t;

        for (t = 0u; t < 8u; t++) {
            args[t].stream = s64;
            args[t].stream_len = s64_len;
            args[t].tid = t;
            args[t].failed = 0;
            CHECK(pthread_create(&th[t], NULL, h264_tsan_worker, &args[t]) == 0);
        }
        for (t = 0u; t < 8u; t++) {
            CHECK(pthread_join(th[t], NULL) == 0);
            CHECK(args[t].failed == 0);
        }
    }
}

static size_t ut_p2_append_nal(uint8_t *out, size_t pos, size_t cap,
                               uint8_t nal_hdr, const uint8_t *rbsp, size_t rbsp_len)
{
    size_t i;
    uint32_t zeros = 0u;

    if (pos + 5u > cap)
        return pos;
    out[pos++] = 0u;
    out[pos++] = 0u;
    out[pos++] = 0u;
    out[pos++] = 1u;
    out[pos++] = nal_hdr;
    for (i = 0u; i < rbsp_len && pos + 2u <= cap; i++) {
        uint8_t b = rbsp[i];
        if (zeros == 2u && b <= 3u) {
            out[pos++] = 3u;
            zeros = 0u;
        }
        out[pos++] = b;
        zeros = (b == 0u) ? (zeros + 1u) : 0u;
    }
    return pos;
}

struct ut_p2_sps_cfg {
    uint8_t  profile_idc;
    uint8_t  level_idc;
    uint8_t  sps_id;
    uint8_t  chroma_format_idc;
    uint8_t  bit_depth_luma_minus8;
    uint8_t  bit_depth_chroma_minus8;
    uint8_t  qpprime_bypass;
    uint8_t  seq_scaling_present;
    uint8_t  seq_list0_mode; /* 0=absent, 1=default(delta=-8), 2=custom(20,22,22...) */
    uint8_t  log2_max_fnum_minus4;
    uint8_t  poc_type;
    uint8_t  log2_max_poc_lsb_minus4;
    uint8_t  max_num_ref_frames;
    uint8_t  gaps_allowed;
    uint32_t mb_w;
    uint32_t mb_h;
    uint32_t crop_left;
    uint32_t crop_right;
    uint32_t crop_top;
    uint32_t crop_bottom;
};

static size_t ut_p2_emit_sps(uint8_t *out, size_t pos, size_t cap,
                             const struct ut_p2_sps_cfg *c)
{
    uint8_t rbsp[256];
    size_t bp = 0u;

    memset(rbsp, 0, sizeof(rbsp));
    ut_bw_bits(rbsp, &bp, c->profile_idc, 8u);
    ut_bw_bits(rbsp, &bp, (c->profile_idc == 66u) ? 0xC0u : 0x00u, 8u);
    ut_bw_bits(rbsp, &bp, c->level_idc ? c->level_idc : 40u, 8u);
    ut_bw_ue(rbsp, &bp, c->sps_id);
    if (c->profile_idc == 100u || c->profile_idc == 110u ||
        c->profile_idc == 122u || c->profile_idc == 244u) {
        ut_bw_ue(rbsp, &bp, c->chroma_format_idc);
        if (c->chroma_format_idc == 3u)
            ut_bw_bits(rbsp, &bp, 0u, 1u);
        ut_bw_ue(rbsp, &bp, c->bit_depth_luma_minus8);
        ut_bw_ue(rbsp, &bp, c->bit_depth_chroma_minus8);
        ut_bw_bits(rbsp, &bp, c->qpprime_bypass, 1u);
        ut_bw_bits(rbsp, &bp, c->seq_scaling_present, 1u);
        if (c->seq_scaling_present) {
            uint32_t i;
            for (i = 0u; i < 8u; i++) {
                if (i == 0u && c->seq_list0_mode != 0u) {
                    ut_bw_bits(rbsp, &bp, 1u, 1u);
                    if (c->seq_list0_mode == 1u) {
                        ut_bw_se(rbsp, &bp, -8); /* j==0, next_scale==0 -> default */
                    } else {
                        ut_bw_se(rbsp, &bp, 12);  /* 8+12=20 */
                        ut_bw_se(rbsp, &bp, 2);   /* 20+2=22 */
                        ut_bw_se(rbsp, &bp, -22); /* next_scale=0 -> repeat 22 */
                    }
                } else {
                    ut_bw_bits(rbsp, &bp, 0u, 1u);
                }
            }
        }
    }
    ut_bw_ue(rbsp, &bp, c->log2_max_fnum_minus4);
    ut_bw_ue(rbsp, &bp, c->poc_type);
    if (c->poc_type == 0u)
        ut_bw_ue(rbsp, &bp, c->log2_max_poc_lsb_minus4);
    ut_bw_ue(rbsp, &bp, c->max_num_ref_frames);
    ut_bw_bits(rbsp, &bp, c->gaps_allowed, 1u);
    ut_bw_ue(rbsp, &bp, c->mb_w - 1u);
    ut_bw_ue(rbsp, &bp, c->mb_h - 1u);
    ut_bw_bits(rbsp, &bp, 1u, 1u); /* frame_mbs_only_flag */
    ut_bw_bits(rbsp, &bp, 1u, 1u); /* direct_8x8_inference_flag */
    if (c->crop_left || c->crop_right || c->crop_top || c->crop_bottom) {
        ut_bw_bits(rbsp, &bp, 1u, 1u);
        ut_bw_ue(rbsp, &bp, c->crop_left);
        ut_bw_ue(rbsp, &bp, c->crop_right);
        ut_bw_ue(rbsp, &bp, c->crop_top);
        ut_bw_ue(rbsp, &bp, c->crop_bottom);
    } else {
        ut_bw_bits(rbsp, &bp, 0u, 1u);
    }
    ut_bw_bits(rbsp, &bp, 0u, 1u); /* vui_parameters_present_flag */
    ut_bw_trail(rbsp, &bp);
    return ut_p2_append_nal(out, pos, cap, 0x67u, rbsp, bp >> 3);
}

struct ut_p2_pps_cfg {
    uint8_t pps_id;
    uint8_t sps_id;
    uint8_t cabac;
    uint8_t bottom_field_poc_present;
    uint8_t num_ref_l0_minus1;
    uint8_t num_ref_l1_minus1;
    uint8_t weighted_pred;
    uint8_t weighted_bipred_idc;
    int8_t  chroma_qp_off;
    uint8_t dbf_ctrl;
    uint8_t redundant_pic_cnt_present;
    uint8_t emit_high_ext;
    uint8_t trans8x8;
    uint8_t pic_scaling_present;
    uint8_t pic_list0_custom; /* 0=absent, 1=custom(15,17,17...), 2=default */
    uint8_t pic_list6_custom; /* 0=absent, 1=custom(12,14,14...) */
    int8_t  second_chroma_qp_off;
};

static size_t ut_p2_emit_pps(uint8_t *out, size_t pos, size_t cap,
                             const struct ut_p2_pps_cfg *c)
{
    uint8_t rbsp[256];
    size_t bp = 0u;

    memset(rbsp, 0, sizeof(rbsp));
    ut_bw_ue(rbsp, &bp, c->pps_id);
    ut_bw_ue(rbsp, &bp, c->sps_id);
    ut_bw_bits(rbsp, &bp, c->cabac, 1u);
    ut_bw_bits(rbsp, &bp, c->bottom_field_poc_present, 1u);
    ut_bw_ue(rbsp, &bp, 0u); /* num_slice_groups_minus1 */
    ut_bw_ue(rbsp, &bp, c->num_ref_l0_minus1);
    ut_bw_ue(rbsp, &bp, c->num_ref_l1_minus1);
    ut_bw_bits(rbsp, &bp, c->weighted_pred, 1u);
    ut_bw_bits(rbsp, &bp, c->weighted_bipred_idc, 2u);
    ut_bw_se(rbsp, &bp, 0); /* pic_init_qp_minus26 */
    ut_bw_se(rbsp, &bp, 0); /* pic_init_qs_minus26 */
    ut_bw_se(rbsp, &bp, c->chroma_qp_off);
    ut_bw_bits(rbsp, &bp, c->dbf_ctrl, 1u);
    ut_bw_bits(rbsp, &bp, 0u, 1u); /* constrained_intra_pred_flag */
    ut_bw_bits(rbsp, &bp, c->redundant_pic_cnt_present, 1u);
    if (c->emit_high_ext) {
        ut_bw_bits(rbsp, &bp, c->trans8x8, 1u);
        ut_bw_bits(rbsp, &bp, c->pic_scaling_present, 1u);
        if (c->pic_scaling_present) {
            uint32_t i;
            uint32_t nl = 6u + (c->trans8x8 ? 2u : 0u);
            for (i = 0u; i < nl; i++) {
                if (i == 0u && c->pic_list0_custom != 0u) {
                    ut_bw_bits(rbsp, &bp, 1u, 1u);
                    if (c->pic_list0_custom == 2u) {
                        ut_bw_se(rbsp, &bp, -8);
                    } else {
                        ut_bw_se(rbsp, &bp, 7);   /* 8+7=15 */
                        ut_bw_se(rbsp, &bp, 2);   /* 15+2=17 */
                        ut_bw_se(rbsp, &bp, -17); /* repeat 17 */
                    }
                } else if (i == 6u && c->pic_list6_custom != 0u) {
                    ut_bw_bits(rbsp, &bp, 1u, 1u);
                    ut_bw_se(rbsp, &bp, 4);   /* 8+4=12 */
                    ut_bw_se(rbsp, &bp, 2);   /* 12+2=14 */
                    ut_bw_se(rbsp, &bp, -14); /* repeat 14 */
                } else {
                    ut_bw_bits(rbsp, &bp, 0u, 1u);
                }
            }
        }
        ut_bw_se(rbsp, &bp, c->second_chroma_qp_off);
    }
    ut_bw_trail(rbsp, &bp);
    return ut_p2_append_nal(out, pos, cap, 0x68u, rbsp, bp >> 3);
}

struct ut_p2_slice_cfg {
    uint8_t  nal_ref_idc;
    uint8_t  nal_unit_type;
    uint32_t first_mb;
    uint32_t slice_type;
    uint8_t  pps_id;
    uint32_t frame_num;
    uint8_t  fnum_bits;
    uint32_t idr_pic_id;
    uint8_t  poc_type;
    uint32_t poc_lsb;
    uint8_t  poc_lsb_bits;
    uint8_t  redundant_pic_present;
    uint32_t redundant_pic_cnt;
    uint8_t  long_term_idr;
    uint8_t  rplm_l0_swap0;
    uint8_t  weighted_pred;
    uint8_t  num_ref_l0_minus1;
    uint8_t  cabac;
    uint8_t  cabac_init_idc;
    uint8_t  dbf_ctrl;
    uint8_t  adaptive_mmco_op; /* 0=sliding, 5=MMCO5 reset, 6=mark cur LT(0) */
    uint16_t payload_tag;
};

static size_t ut_p2_emit_slice(uint8_t *out, size_t pos, size_t cap,
                               const struct ut_p2_slice_cfg *c)
{
    uint8_t rbsp[256];
    size_t bp = 0u;
    uint32_t st_mod = c->slice_type % 5u;

    memset(rbsp, 0, sizeof(rbsp));
    ut_bw_ue(rbsp, &bp, c->first_mb);
    ut_bw_ue(rbsp, &bp, c->slice_type);
    ut_bw_ue(rbsp, &bp, c->pps_id);
    ut_bw_bits(rbsp, &bp, c->frame_num, c->fnum_bits ? c->fnum_bits : 4u);
    if (c->nal_unit_type == 5u)
        ut_bw_ue(rbsp, &bp, c->idr_pic_id);
    if (c->poc_type == 0u)
        ut_bw_bits(rbsp, &bp, c->poc_lsb, c->poc_lsb_bits ? c->poc_lsb_bits : 4u);
    if (c->redundant_pic_present)
        ut_bw_ue(rbsp, &bp, c->redundant_pic_cnt);
    if (st_mod == 0u) {
        ut_bw_bits(rbsp, &bp, 0u, 1u); /* num_ref_idx_active_override_flag */
        if (c->rplm_l0_swap0) {
            ut_bw_bits(rbsp, &bp, 1u, 1u);
            ut_bw_ue(rbsp, &bp, 0u); /* abs_diff_pic_num_minus1 */
            ut_bw_ue(rbsp, &bp, 0u);
            ut_bw_ue(rbsp, &bp, 3u); /* end */
        } else {
            ut_bw_bits(rbsp, &bp, 0u, 1u);
        }
        if (c->weighted_pred) {
            uint32_t ri;
            ut_bw_ue(rbsp, &bp, 5u); /* luma_log2_weight_denom */
            ut_bw_ue(rbsp, &bp, 5u); /* chroma_log2_weight_denom */
            for (ri = 0u; ri <= c->num_ref_l0_minus1; ri++) {
                ut_bw_bits(rbsp, &bp, 1u, 1u);
                ut_bw_se(rbsp, &bp, 32);
                ut_bw_se(rbsp, &bp, -1);
                ut_bw_bits(rbsp, &bp, 0u, 1u);
            }
        }
    }
    if (c->nal_ref_idc != 0u) {
        if (c->nal_unit_type == 5u) {
            ut_bw_bits(rbsp, &bp, 0u, 1u);
            ut_bw_bits(rbsp, &bp, c->long_term_idr, 1u);
        } else if (c->adaptive_mmco_op != 0u) {
            ut_bw_bits(rbsp, &bp, 1u, 1u);
            ut_bw_ue(rbsp, &bp, c->adaptive_mmco_op);
            if (c->adaptive_mmco_op == 6u)
                ut_bw_ue(rbsp, &bp, 0u);
            ut_bw_ue(rbsp, &bp, 0u);
        } else {
            ut_bw_bits(rbsp, &bp, 0u, 1u);
        }
    }
    if (c->cabac && st_mod != 2u)
        ut_bw_ue(rbsp, &bp, c->cabac_init_idc);
    ut_bw_se(rbsp, &bp, 0); /* slice_qp_delta */
    if (c->dbf_ctrl) {
        ut_bw_ue(rbsp, &bp, 0u);
        ut_bw_se(rbsp, &bp, 0);
        ut_bw_se(rbsp, &bp, 0);
    }
    ut_bw_bits(rbsp, &bp, c->payload_tag ? c->payload_tag : 0xA55Au, 16u);
    ut_bw_trail(rbsp, &bp);
    return ut_p2_append_nal(out, pos, cap,
                            (uint8_t)(((c->nal_ref_idc & 3u) << 5) | (c->nal_unit_type & 0x1Fu)),
                            rbsp, bp >> 3);
}

struct h264_stream_tsan_arg {
    const uint8_t *stream;
    size_t         stream_len;
    uint32_t       expected_frames;
    int            failed;
};

static void *h264_stream_tsan_worker(void *arg)
{
    struct h264_stream_tsan_arg *a = (struct h264_stream_tsan_arg *)arg;
    struct xring_vpu_h264_stream_result *sres =
        (struct xring_vpu_h264_stream_result *)calloc(1u, sizeof(*sres));
    uint32_t it;

    if (!sres) {
        a->failed = 1;
        return NULL;
    }
    for (it = 0u; it < 4u; it++) {
        struct xring_vpu_h264_decode_opts opts;
        uint8_t *nv12 = NULL;
        size_t nv12_len = 0u;
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        if (xring_vpu_h264_decode_stream(a->stream, a->stream_len, &opts,
                                         &nv12, &nv12_len, sres) != 0 ||
            !nv12 || sres->frames_decoded != a->expected_frames ||
            !sres->all_mock_audits_passed || sres->min_mock_verified_regs < 84u) {
            free(nv12);
            a->failed = 1;
            break;
        }
        free(nv12);
    }
    free(sres);
    return NULL;
}

static void test_h264_phase2_multires_cabac_ip(void)
{
    uint8_t s64[256];
    size_t s64_len = 0u;
    uint8_t strm[2048];
    size_t slen;
    struct xring_vpu_h264_idr_frame *fr =
        (struct xring_vpu_h264_idr_frame *)calloc(1u, sizeof(*fr));
    struct xring_vpu_h264_idr_frame *farr =
        (struct xring_vpu_h264_idr_frame *)calloc(8u, sizeof(*farr));
    struct xring_vpu_h264_stream_result *sres =
        (struct xring_vpu_h264_stream_result *)calloc(1u, sizeof(*sres));
    CHECK(fr != NULL && farr != NULL && sres != NULL);
    if (!fr || !farr || !sres) {
        free(fr);
        free(farr);
        free(sres);
        return;
    }

    /* P2-1. Multi-resolution layout & non-16-aligned cropping + overflow guards. */
    {
        static const struct {
            uint32_t mb_w, mb_h, cr, cb, exp_dw, exp_dh, exp_rstride, exp_pstride;
            size_t   exp_dmv, exp_tight;
        } cases[] = {
            {   4u,   4u, 0u, 0u,   64u,   64u,   256u,   64u,    4096u,     6144u },
            {   8u,   8u, 0u, 0u,  128u,  128u,   512u,  128u,    8192u,    24576u },
            {  20u,  15u, 0u, 0u,  320u,  240u,  1280u,  320u,   28672u,   115200u },
            {  54u,  30u, 5u, 0u,  854u,  480u,  3456u,  864u,  135168u,   614880u },
            {  80u,  45u, 0u, 0u, 1280u,  720u,  5120u, 1280u,  290816u,  1382400u },
            { 120u,  68u, 0u, 4u, 1920u, 1080u,  7680u, 1920u,  655360u,  3110400u },
            { 256u, 256u, 0u, 0u, 4096u, 4096u, 16384u, 4096u, 5246976u, 25165824u },
        };
        size_t ci;
        for (ci = 0u; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
            struct ut_p2_sps_cfg sc;
            struct ut_p2_pps_cfg pc;
            struct ut_p2_slice_cfg slc;
            struct xring_vpu_h264_buf_layout lay;

            memset(&sc, 0, sizeof(sc));
            memset(&pc, 0, sizeof(pc));
            memset(&slc, 0, sizeof(slc));
            sc.profile_idc = 100u;
            sc.chroma_format_idc = 1u;
            sc.poc_type = 0u;
            sc.log2_max_poc_lsb_minus4 = 2u;
            sc.max_num_ref_frames = 1u;
            sc.mb_w = cases[ci].mb_w;
            sc.mb_h = cases[ci].mb_h;
            sc.crop_right = cases[ci].cr;
            sc.crop_bottom = cases[ci].cb;
            pc.cabac = 1u;
            pc.dbf_ctrl = 1u;
            pc.emit_high_ext = 1u;
            pc.trans8x8 = 1u;
            slc.nal_ref_idc = 3u;
            slc.nal_unit_type = 5u;
            slc.slice_type = 7u;
            slc.poc_type = 0u;
            slc.poc_lsb_bits = 6u;
            slc.cabac = 1u;
            slc.dbf_ctrl = 1u;

            slen = 0u;
            slen = ut_p2_emit_sps(strm, slen, sizeof(strm), &sc);
            slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
            slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &slc);
            CHECK(xring_vpu_h264_parse_idr_frame(strm, slen, fr) == 0);
            CHECK(fr->sps.display_width == cases[ci].exp_dw &&
                  fr->sps.display_height == cases[ci].exp_dh);
            CHECK(xring_vpu_h264_calc_buf_layout(fr, 16u, &lay) == 0);
            CHECK(lay.recon_stride_bytes == cases[ci].exp_rstride);
            CHECK(lay.pp0_ystride == cases[ci].exp_pstride);
            CHECK(lay.dmv_bytes == cases[ci].exp_dmv);
            CHECK(lay.tight_nv12_bytes == cases[ci].exp_tight);
            CHECK(lay.recon_total_bytes <= (64u * 1024u * 1024u));
            CHECK((lay.recon_c_offset & 4095u) == 0u || (lay.recon_c_offset & 15u) == 0u);
        }

        /* Layout corruption & overflow guards. */
        {
            struct xring_vpu_h264_buf_layout bad_lay;
            struct xring_vpu_h264_idr_frame bad_f = *fr;
            bad_f.sps.coded_width = 16u; /* mismatches pic_width_in_mbs*16 */
            CHECK(xring_vpu_h264_calc_buf_layout(&bad_f, 16u, &bad_lay) == -EINVAL);
            bad_f = *fr;
            bad_f.sps.crop_x = 16u; /* crop_x + display_width > coded_width */
            CHECK(xring_vpu_h264_calc_buf_layout(&bad_f, 16u, &bad_lay) == -EINVAL);
            bad_f = *fr;
            bad_f.sps.display_width = 853u; /* odd width */
            CHECK(xring_vpu_h264_calc_buf_layout(&bad_f, 16u, &bad_lay) == -EINVAL);
            bad_f = *fr;
            bad_f.sps.pic_width_in_mbs = 257u;
            bad_f.sps.coded_width = 257u * 16u;
            bad_f.sps.display_width = 257u * 16u;
            CHECK(xring_vpu_h264_calc_buf_layout(&bad_f, 16u, &bad_lay) == -EINVAL);
            CHECK(xring_vpu_h264_calc_buf_layout(fr, 12u, &bad_lay) == -EINVAL);
            CHECK(xring_vpu_h264_calc_buf_layout(fr, 4096u, &bad_lay) == -EINVAL);
        }
    }

    /* P2-2. Exact 64x64 Baseline IDR zero-regression vs #240 (NULL vs empty-DPB ref_state). */
    {
        struct xring_vpu_h264_idr_frame f_leg;
        struct xring_vpu_h264_buf_layout lay;
        struct xring_vpu_h264_hw_bufs hb;
        struct xring_vpu_h264_reg_image r_null;
        struct xring_vpu_h264_reg_image r_empty;
        struct xring_vpu_h264_dpb dpb;
        struct xring_vpu_h264_ref_state rs;

        CHECK(xring_vpu_h264_synth_test_idr(64u, 64u, s64, sizeof(s64), &s64_len) == 0);
        CHECK(xring_vpu_h264_parse_baseline_idr(s64, s64_len, &f_leg) == 0);
        CHECK(xring_vpu_h264_parse_idr_frame(s64, s64_len, fr) == 0);
        CHECK(memcmp(&f_leg, fr, sizeof(f_leg)) == 0);
        CHECK(!xring_vpu_h264_enable_dmv_and_poc(&fr->sps, &fr->pps));
        CHECK(xring_vpu_h264_calc_buf_layout(fr, 16u, &lay) == 0);
        memset(&hb, 0, sizeof(hb));
        hb.stream_iova = UINT64_C(0x180000000); hb.stream_buf_size = lay.stream_buf_bytes;
        hb.stream_len_bytes = (uint32_t)fr->slice.nal_total_len;
        hb.recon_y_iova = UINT64_C(0x180010000); hb.recon_c_iova = hb.recon_y_iova + lay.recon_c_offset;
        hb.recon_y_bytes = lay.recon_y_bytes; hb.recon_c_bytes = lay.recon_c_bytes;
        hb.dmv_iova = UINT64_C(0x180020000); hb.dmv_bytes = lay.dmv_bytes;
        hb.aux_qtable_iova = UINT64_C(0x180030000);
        hb.aux_poc_iova = hb.aux_qtable_iova + lay.aux_poc_offset;
        hb.aux_bytes = lay.aux_total_bytes;
        hb.diff_mv_iova = UINT64_C(0x180050000); hb.diff_mv_bytes = lay.diff_mv_bytes;
        hb.strm_status_iova = UINT64_C(0x180060000); hb.strm_status_bytes = lay.strm_status_bytes;
        hb.qp_out_iova = UINT64_C(0x180070000); hb.qp_out_bytes = lay.qp_out_bytes;
        hb.pp0_y_iova = UINT64_C(0x180040000); hb.pp0_c_iova = hb.pp0_y_iova + lay.pp0_c_offset;
        hb.pp0_y_bytes = lay.pp0_y_bytes; hb.pp0_c_bytes = lay.pp0_c_bytes;
        hb.pp0_ystride = lay.pp0_ystride; hb.pp0_cstride = lay.pp0_cstride;
        hb.pp0_lanczos_iova = UINT64_C(0x180080000); hb.pp0_lanczos_bytes = lay.pp0_lanczos_bytes;
        CHECK(xring_vpu_h264_dpb_init(&dpb, fr->sps.max_num_ref_frames) == 0);
        CHECK(xring_vpu_h264_dpb_compute_poc(&dpb, &fr->sps, &fr->pps, &fr->slice) == 0);
        CHECK(xring_vpu_h264_dpb_build_ref_state(&dpb, fr, hb.recon_y_iova, hb.recon_c_iova,
                                                hb.dmv_iova, &rs) == 0);
        CHECK(xring_vpu_h264_build_idr_regs(fr, &hb, &r_null) == 0);
        CHECK(xring_vpu_h264_build_frame_regs(fr, &hb, &rs, &r_empty) == 0);
        CHECK(memcmp(&r_null, &r_empty, sizeof(r_null)) == 0);
        CHECK(r_null.swreg[3] == 0x7808010Cu && r_null.swreg[38] == 0u && r_null.swreg[39] == 0u);
    }

    /* P2-3. CABAC init table (3680 B, ITU-T H.264 Tables 9-11..9-23, bswap32) FNV-1a exactness. */
    {
        uint8_t tbl[XRING_VPU_H264_QTABLE_CABAC_BYTES];
        uint64_t fnv = UINT64_C(0xcbf29ce484222325);
        size_t i;
        uint32_t blk;

        CHECK(xring_vpu_h264_fill_cabac_table(NULL, sizeof(tbl)) == -EINVAL);
        CHECK(xring_vpu_h264_fill_cabac_table(tbl, sizeof(tbl) - 1u) == -EINVAL);
        CHECK(xring_vpu_h264_fill_cabac_table(tbl, sizeof(tbl)) == 0);
        for (i = 0u; i < sizeof(tbl); i++) {
            fnv ^= (uint64_t)tbl[i];
            fnv *= UINT64_C(0x100000001b3);
        }
        CHECK(fnv == UINT64_C(0x4a5b636e0f9e9bba));
        /* First word: ctx 0 {20,-15}, ctx 1 {2,54} bswap32 -> [54, 2, 241, 20]. */
        CHECK(tbl[0] == 54u && tbl[1] == 2u && tbl[2] == 241u && tbl[3] == 20u);
        /* ctx 0..9 (20 bytes) identical across all 4 blocks; ctx 276 zero across all 4 blocks. */
        for (blk = 1u; blk < 4u; blk++)
            CHECK(memcmp(tbl, tbl + (size_t)blk * 920u, 20u) == 0);
        for (blk = 0u; blk < 4u; blk++) {
            size_t w276 = (size_t)blk * 920u + 276u * 2u; /* even ctx -> bytes [2],[3] of bswap32 word */
            CHECK(tbl[w276 + 2u] == 0u && tbl[w276 + 3u] == 0u);
        }
        /* I-slice ctx 12..59 (bytes 24..119) all zero. */
        for (i = 24u; i < 120u; i++)
            CHECK(tbl[i] == 0u);
        /* P0/P1/P2 blocks differ on ctx 12..19. */
        CHECK(memcmp(tbl + 920u + 24u, tbl + 1840u + 24u, 16u) != 0);
        CHECK(memcmp(tbl + 1840u + 24u, tbl + 2760u + 24u, 16u) != 0);
    }

    /* P2-4. Main/High CABAC + 8x8 + second_chroma_qp + custom/default scaling lists (Rule A & B). */
    {
        struct ut_p2_sps_cfg sc;
        struct ut_p2_pps_cfg pc;
        struct ut_p2_slice_cfg slc;
        uint8_t sl_out[XRING_VPU_H264_QTABLE_SL_BYTES];
        struct xring_vpu_h264_buf_layout lay;
        struct xring_vpu_h264_hw_bufs hb;
        struct xring_vpu_h264_reg_image rimg;

        /* Case A: seq=0, pic=1 (Rule A), custom list0 [15,17,17...], custom list6 [12,14,14...], distinct chroma QP2. */
        memset(&sc, 0, sizeof(sc));
        memset(&pc, 0, sizeof(pc));
        memset(&slc, 0, sizeof(slc));
        sc.profile_idc = 100u; sc.chroma_format_idc = 1u; sc.max_num_ref_frames = 2u;
        sc.mb_w = 20u; sc.mb_h = 15u; sc.log2_max_poc_lsb_minus4 = 2u;
        pc.cabac = 1u; pc.weighted_pred = 1u; pc.weighted_bipred_idc = 2u;
        pc.chroma_qp_off = -2; pc.dbf_ctrl = 1u;
        pc.emit_high_ext = 1u; pc.trans8x8 = 1u; pc.pic_scaling_present = 1u;
        pc.pic_list0_custom = 1u; pc.pic_list6_custom = 1u; pc.second_chroma_qp_off = 4;
        slc.nal_ref_idc = 3u; slc.nal_unit_type = 5u; slc.slice_type = 7u;
        slc.poc_lsb_bits = 6u;
        slc.cabac = 1u; slc.dbf_ctrl = 1u;
        slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
        slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
        slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &slc);

        CHECK(xring_vpu_h264_parse_baseline_idr(strm, slen, fr) == -ENOTSUP);
        CHECK(xring_vpu_h264_parse_idr_frame(strm, slen, fr) == 0);
        CHECK(xring_vpu_h264_enable_dmv_and_poc(&fr->sps, &fr->pps));
        CHECK(fr->pps.chroma_qp_index_offset == -2 && fr->pps.second_chroma_qp_index_offset == 4);
        CHECK(xring_vpu_h264_fill_scaling_lists(&fr->sps, &fr->pps, sl_out, sizeof(sl_out)) == 0);
        /* list0 raster [0]=15,[1]=17,[2]=17,[3]=17 -> bswap32 [17,17,17,15]; list1 copied from list0. */
        CHECK(sl_out[0] == 17u && sl_out[1] == 17u && sl_out[2] == 17u && sl_out[3] == 15u);
        CHECK(memcmp(sl_out, sl_out + 16u, 16u) == 0 && memcmp(sl_out, sl_out + 32u, 16u) == 0);
        /* list3 fallback Rule A -> default 4x4 inter (raster[0]=10, [1]=14, [2]=20, [3]=24 -> bswap32 [24,20,14,10]). */
        CHECK(sl_out[48] == 24u && sl_out[49] == 20u && sl_out[50] == 14u && sl_out[51] == 10u);
        /* list6 custom 8x8 -> raster[0]=12,[1..3]=14 -> bswap32 [14,14,14,12]. */
        CHECK(sl_out[96] == 14u && sl_out[97] == 14u && sl_out[98] == 14u && sl_out[99] == 12u);

        CHECK(xring_vpu_h264_calc_buf_layout(fr, 16u, &lay) == 0);
        memset(&hb, 0, sizeof(hb));
        hb.stream_iova = UINT64_C(0x180000000); hb.stream_buf_size = lay.stream_buf_bytes;
        hb.stream_len_bytes = (uint32_t)fr->slice.nal_total_len;
        hb.recon_y_iova = UINT64_C(0x180100000); hb.recon_c_iova = hb.recon_y_iova + lay.recon_c_offset;
        hb.recon_y_bytes = lay.recon_y_bytes; hb.recon_c_bytes = lay.recon_c_bytes;
        hb.dmv_iova = UINT64_C(0x180200000); hb.dmv_bytes = lay.dmv_bytes;
        hb.aux_qtable_iova = UINT64_C(0x180300000); hb.aux_bytes = lay.aux_total_bytes;
        hb.diff_mv_iova = UINT64_C(0x180400000); hb.diff_mv_bytes = lay.diff_mv_bytes;
        hb.strm_status_iova = UINT64_C(0x180500000); hb.strm_status_bytes = lay.strm_status_bytes;
        hb.qp_out_iova = UINT64_C(0x180600000); hb.qp_out_bytes = lay.qp_out_bytes;
        hb.pp0_y_iova = UINT64_C(0x180700000); hb.pp0_c_iova = hb.pp0_y_iova + lay.pp0_c_offset;
        hb.pp0_y_bytes = lay.pp0_y_bytes; hb.pp0_c_bytes = lay.pp0_c_bytes;
        hb.pp0_ystride = lay.pp0_ystride; hb.pp0_cstride = lay.pp0_cstride;
        hb.pp0_lanczos_iova = UINT64_C(0x180800000); hb.pp0_lanczos_bytes = lay.pp0_lanczos_bytes;
        CHECK(xring_vpu_h264_build_idr_regs(fr, &hb, &rimg) == 0);
        CHECK(rimg.swreg[3] == 0x7808130Cu);
        CHECK(((rimg.swreg[5] >> 24) & 1u) == 1u);
        CHECK(((rimg.swreg[5] >> 19) & 0x1Fu) == 30u); /* -2 & 0x1F */
        CHECK(((rimg.swreg[5] >> 14) & 0x1Fu) == 4u);  /* +4 & 0x1F */
        CHECK(((rimg.swreg[7] >> 31) & 1u) == 1u);     /* CABAC_E */
        CHECK(((rimg.swreg[7] >> 28) & 1u) == 1u);     /* WEIGHT_PRED */
        CHECK(((rimg.swreg[7] >> 26) & 3u) == 2u);     /* WEIGHT_BIPR */
        CHECK(((rimg.swreg[8] >> 28) & 1u) == 1u);     /* TRANS8X8_MODE_E */

        /* Case B: seq=1 (custom list0 [20,22,22...]), pic=1 (list0 absent -> Rule B inherits SPS list0). */
        sc.seq_scaling_present = 1u; sc.seq_list0_mode = 2u;
        pc.pic_list0_custom = 0u; pc.pic_list6_custom = 0u;
        slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
        slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
        slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &slc);
        CHECK(xring_vpu_h264_parse_idr_frame(strm, slen, fr) == 0);
        CHECK(xring_vpu_h264_fill_scaling_lists(&fr->sps, &fr->pps, sl_out, sizeof(sl_out)) == 0);
        CHECK(sl_out[0] == 22u && sl_out[1] == 22u && sl_out[2] == 22u && sl_out[3] == 20u);

        /* Case C: seq=0, pic=1, trans8x8=0, list0 useDefault (delta=-8) -> 8x8 padded with flat 16. */
        sc.seq_scaling_present = 0u; sc.seq_list0_mode = 0u;
        pc.trans8x8 = 0u; pc.pic_list0_custom = 2u;
        slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
        slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
        slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &slc);
        CHECK(xring_vpu_h264_parse_idr_frame(strm, slen, fr) == 0);
        CHECK(xring_vpu_h264_fill_scaling_lists(&fr->sps, &fr->pps, sl_out, sizeof(sl_out)) == 0);
        CHECK(sl_out[0] == 28u && sl_out[1] == 20u && sl_out[2] == 13u && sl_out[3] == 6u);
        CHECK(sl_out[96] == 16u && sl_out[223] == 16u);
    }

    /* P2-5. Explicit Fail-Closed matrix (-ENOTSUP / -EBADMSG). */
    {
        static const uint8_t bad_profs[] = { 88u, 110u, 122u, 244u };
        size_t pi;
        struct ut_p2_sps_cfg sc;
        struct ut_p2_pps_cfg pc;
        struct ut_p2_slice_cfg slc;
        size_t cnt = 0u;

        for (pi = 0u; pi < sizeof(bad_profs); pi++) {
            memset(&sc, 0, sizeof(sc)); memset(&pc, 0, sizeof(pc)); memset(&slc, 0, sizeof(slc));
            sc.profile_idc = bad_profs[pi]; sc.chroma_format_idc = 1u; sc.mb_w = 4u; sc.mb_h = 4u;
            slc.nal_ref_idc = 3u; slc.nal_unit_type = 5u; slc.slice_type = 7u;
            slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
            slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
            slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &slc);
            CHECK(xring_vpu_h264_parse_idr_frame(strm, slen, fr) == -ENOTSUP);
        }
        /* Non-4:2:0, 10-bit, qpprime_bypass. */
        {
            static const uint8_t bad_cf[] = { 0u, 2u, 3u };
            for (pi = 0u; pi < sizeof(bad_cf); pi++) {
                memset(&sc, 0, sizeof(sc)); memset(&pc, 0, sizeof(pc)); memset(&slc, 0, sizeof(slc));
                sc.profile_idc = 100u; sc.chroma_format_idc = bad_cf[pi]; sc.mb_w = 4u; sc.mb_h = 4u;
                slc.nal_ref_idc = 3u; slc.nal_unit_type = 5u; slc.slice_type = 7u;
                slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
                slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
                slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &slc);
                CHECK(xring_vpu_h264_parse_idr_frame(strm, slen, fr) == -ENOTSUP);
            }
            memset(&sc, 0, sizeof(sc)); sc.profile_idc = 100u; sc.chroma_format_idc = 1u;
            sc.bit_depth_luma_minus8 = 2u; sc.mb_w = 4u; sc.mb_h = 4u;
            slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
            slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
            slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &slc);
            CHECK(xring_vpu_h264_parse_idr_frame(strm, slen, fr) == -ENOTSUP);

            sc.bit_depth_luma_minus8 = 0u; sc.qpprime_bypass = 1u;
            slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
            slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
            slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &slc);
            CHECK(xring_vpu_h264_parse_idr_frame(strm, slen, fr) == -ENOTSUP);
        }
        /* Main (77) + trans8x8=1 -> -ENOTSUP; Baseline (66) + cabac=1 / weightp=1 -> -ENOTSUP. */
        memset(&sc, 0, sizeof(sc)); memset(&pc, 0, sizeof(pc)); memset(&slc, 0, sizeof(slc));
        sc.profile_idc = 77u; sc.mb_w = 4u; sc.mb_h = 4u;
        pc.cabac = 1u; pc.emit_high_ext = 1u; pc.trans8x8 = 1u;
        slc.nal_ref_idc = 3u; slc.nal_unit_type = 5u; slc.slice_type = 7u; slc.cabac = 1u;
        slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
        slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
        slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &slc);
        CHECK(xring_vpu_h264_parse_idr_frame(strm, slen, fr) == -ENOTSUP);

        sc.profile_idc = 66u; pc.emit_high_ext = 0u; pc.trans8x8 = 0u; pc.cabac = 1u;
        slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
        slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
        slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &slc);
        CHECK(xring_vpu_h264_parse_idr_frame(strm, slen, fr) == -ENOTSUP);

        pc.cabac = 0u; pc.weighted_pred = 1u; slc.cabac = 0u;
        slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
        slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
        slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &slc);
        CHECK(xring_vpu_h264_parse_idr_frame(strm, slen, fr) == -ENOTSUP);

        /* B/SP/SI slices, multi-slice, redundant slice, non-IDR start, mid-stream resize, gaps. */
        memset(&sc, 0, sizeof(sc)); memset(&pc, 0, sizeof(pc)); memset(&slc, 0, sizeof(slc));
        sc.profile_idc = 77u; sc.max_num_ref_frames = 2u; sc.mb_w = 4u; sc.mb_h = 4u;
        pc.cabac = 1u;
        slc.nal_ref_idc = 3u; slc.nal_unit_type = 5u; slc.slice_type = 7u; slc.cabac = 1u;
        {
            static const uint32_t bad_st[] = { 1u, 6u, 3u, 4u };
            for (pi = 0u; pi < sizeof(bad_st) / sizeof(bad_st[0]); pi++) {
                struct ut_p2_slice_cfg s2 = slc;
                s2.nal_unit_type = 1u; s2.slice_type = bad_st[pi]; s2.frame_num = 1u; s2.poc_lsb = 2u;
                slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
                slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
                slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &slc);
                slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &s2);
                CHECK(xring_vpu_h264_parse_stream_frames(strm, slen, farr, 8u, &cnt) == -ENOTSUP);
            }
            /* Multi-slice (first_mb=1) */
            {
                struct ut_p2_slice_cfg s2 = slc;
                s2.first_mb = 1u;
                slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
                slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
                slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &slc);
                slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &s2);
                CHECK(xring_vpu_h264_parse_stream_frames(strm, slen, farr, 8u, &cnt) == -ENOTSUP);
            }
            /* Stream starting with non-IDR -> -EBADMSG */
            {
                struct ut_p2_slice_cfg s2 = slc;
                s2.nal_unit_type = 1u; s2.slice_type = 0u; s2.frame_num = 1u;
                slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
                slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
                slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &s2);
                CHECK(xring_vpu_h264_parse_stream_frames(strm, slen, farr, 8u, &cnt) == -EBADMSG);
            }
            /* Redundant slice -> -ENOTSUP */
            {
                struct ut_p2_pps_cfg pcr = pc;
                struct ut_p2_slice_cfg sr = slc;
                pcr.redundant_pic_cnt_present = 1u;
                sr.redundant_pic_present = 1u; sr.redundant_pic_cnt = 1u;
                slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
                slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pcr);
                slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &sr);
                CHECK(xring_vpu_h264_parse_idr_frame(strm, slen, fr) == -ENOTSUP);
            }
            /* Data-partitioned NAL type 2 -> -ENOTSUP */
            {
                uint8_t dummy[2] = { 0x80u, 0x00u };
                slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
                slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
                slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &slc);
                slen = ut_p2_append_nal(strm, slen, sizeof(strm), 0x42u, dummy, 2u);
                CHECK(xring_vpu_h264_parse_stream_frames(strm, slen, farr, 8u, &cnt) == -ENOTSUP);
            }
            /* Mid-stream SPS resolution change -> -ENOTSUP */
            {
                struct ut_p2_sps_cfg sc2 = sc;
                sc2.mb_w = 8u; sc2.mb_h = 8u;
                slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
                slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
                slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &slc);
                slen = ut_p2_emit_sps(strm, slen, sizeof(strm), &sc2);
                slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &slc);
                CHECK(xring_vpu_h264_parse_stream_frames(strm, slen, farr, 8u, &cnt) == -ENOTSUP);
            }
            /* max_num_ref_frames=0 + long_term_reference_flag=1 -> -EBADMSG */
            {
                struct ut_p2_sps_cfg sc0 = sc;
                struct ut_p2_slice_cfg sl0 = slc;
                sc0.max_num_ref_frames = 0u; sl0.long_term_idr = 1u;
                slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc0);
                slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
                slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &sl0);
                CHECK(xring_vpu_h264_parse_idr_frame(strm, slen, fr) == -EBADMSG);
            }
            /* frame_num gap: gaps_allowed=0 -> -EBADMSG, gaps_allowed=1 -> -ENOTSUP */
            {
                struct ut_p2_slice_cfg sg = slc;
                struct xring_vpu_h264_decode_opts dopts;
                uint8_t *nv = NULL; size_t nvl = 0u;
                memset(&dopts, 0, sizeof(dopts)); dopts.mock_mode = true;
                sg.nal_unit_type = 1u; sg.slice_type = 0u; sg.frame_num = 3u; sg.poc_lsb = 6u;
                sc.gaps_allowed = 0u;
                slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
                slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
                slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &slc);
                slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &sg);
                CHECK(xring_vpu_h264_decode_stream(strm, slen, &dopts, &nv, &nvl, sres) == -EBADMSG);
                CHECK(nv == NULL);
                sc.gaps_allowed = 1u;
                slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
                slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
                slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &slc);
                slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &sg);
                CHECK(xring_vpu_h264_decode_stream(strm, slen, &dopts, &nv, &nvl, sres) == -ENOTSUP);
                CHECK(nv == NULL);
            }
        }
    }

    /* P2-6. Multi-frame I+P DPB E2E (High CABAC + 8x8 + WP + RPLM + non-ref P + mid-stream IDR + sliding window). */
    {
        struct ut_p2_sps_cfg sc;
        struct ut_p2_pps_cfg pc;
        struct ut_p2_slice_cfg f0, f1, f2, f3, f4;
        struct xring_vpu_h264_decode_opts dopts;
        uint8_t *nv12 = NULL;
        size_t nv12_len = 0u;
        uint8_t high_3f[1024];
        size_t high_3f_len = 0u;

        memset(&sc, 0, sizeof(sc)); memset(&pc, 0, sizeof(pc));
        memset(&f0, 0, sizeof(f0));
        sc.profile_idc = 100u; sc.chroma_format_idc = 1u; sc.max_num_ref_frames = 2u;
        sc.mb_w = 4u; sc.mb_h = 4u; sc.log2_max_poc_lsb_minus4 = 2u;
        pc.cabac = 1u; pc.num_ref_l0_minus1 = 1u; pc.weighted_pred = 1u;
        pc.dbf_ctrl = 1u; pc.emit_high_ext = 1u; pc.trans8x8 = 1u;
        f0.nal_ref_idc = 3u; f0.nal_unit_type = 5u; f0.slice_type = 7u;
        f0.poc_lsb = 0u; f0.poc_lsb_bits = 6u; f0.cabac = 1u; f0.dbf_ctrl = 1u; f0.payload_tag = 0x1111u;
        f1 = f0; f1.nal_ref_idc = 2u; f1.nal_unit_type = 1u; f1.slice_type = 0u;
        f1.frame_num = 1u; f1.poc_lsb = 2u; f1.weighted_pred = 1u; f1.num_ref_l0_minus1 = 1u;
        f1.cabac_init_idc = 1u; f1.payload_tag = 0x2222u;
        f2 = f1; f2.frame_num = 2u; f2.poc_lsb = 4u; f2.rplm_l0_swap0 = 1u; f2.payload_tag = 0x3333u;
        /* Non-ref P (nal_ref_idc=0 -> swreg[3]=0x7808030C) */
        f3 = f1; f3.nal_ref_idc = 0u; f3.frame_num = 3u; f3.poc_lsb = 6u; f3.payload_tag = 0x4444u;
        /* Sliding-window eviction + next ref P (frame_num=3 since f3 was non-ref!) */
        f4 = f1; f4.nal_ref_idc = 2u; f4.frame_num = 3u; f4.poc_lsb = 8u; f4.payload_tag = 0x5555u;

        slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
        slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
        slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &f0);
        slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &f1);
        slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &f2);
        high_3f_len = slen;
        memcpy(high_3f, strm, high_3f_len);
        slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &f3);
        slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &f4);
        /* Mid-stream IDR flush */
        f0.idr_pic_id = 1u; f0.payload_tag = 0x6666u;
        slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &f0);

        memset(&dopts, 0, sizeof(dopts));
        dopts.mock_mode = true;
        CHECK(xring_vpu_h264_decode_stream(strm, slen, &dopts, &nv12, &nv12_len, sres) == 0);
        CHECK(nv12 != NULL && nv12_len == 6u * 6144u);
        CHECK(sres->frames_decoded == 6u && sres->dpb_pool_slots == 3u && sres->dmabufs_allocated == 13u);
        CHECK(sres->all_mock_audits_passed && sres->min_mock_verified_regs >= 84u);
        CHECK(sres->cabac_enabled && sres->trans8x8_enabled && sres->weighted_pred_enabled && sres->enable_dmv_and_poc);
        CHECK(sres->frames[0].swreg3 == 0x7808130Cu && sres->frames[0].swreg39_valid_mask == 0u);
        CHECK(sres->frames[1].swreg3 == 0x7808130Cu && sres->frames[1].swreg39_valid_mask == 0x80000000u);
        CHECK(sres->frames[2].swreg3 == 0x7808130Cu && sres->frames[2].swreg39_valid_mask == 0xC0000000u);
        CHECK(sres->frames[3].swreg3 == 0x7808030Cu && !sres->frames[3].is_ref && sres->frames[3].valid_ref_count == 2u);
        CHECK(sres->frames[4].swreg3 == 0x7808130Cu && sres->frames[4].valid_ref_count == 2u);
        CHECK(sres->frames[5].is_idr && sres->frames[5].valid_ref_count == 0u && sres->frames[5].swreg39_valid_mask == 0u);
        CHECK(sres->frames[1].recon_y_iova != sres->frames[0].recon_y_iova);
        CHECK(sres->frames[2].recon_y_iova != sres->frames[1].recon_y_iova);
        CHECK(sres->frames[2].recon_y_iova != sres->frames[0].recon_y_iova);
        free(nv12); nv12 = NULL;

        /* max_frames truncation */
        dopts.max_frames = 2u;
        CHECK(xring_vpu_h264_decode_stream(strm, slen, &dopts, &nv12, &nv12_len, sres) == 0);
        CHECK(sres->frames_decoded == 2u && nv12_len == 2u * 6144u);
        free(nv12); nv12 = NULL;

        /* Partial DMA-BUF alloc rollback across all 13 allocations (7 shared + 2*3 DPB). */
        {
            uint32_t fail_at;
            for (fail_at = 1u; fail_at <= 13u; fail_at++) {
                struct xring_vpu_h264_mock_vdec mv;
                struct xring_vpu_dev_ops mdev;
                struct xring_vpu_dmabuf_ops mdma, fdma;
                xring_vpu_read_status_fn msfn = NULL;
                void *msctx = NULL;
                struct ut_fail_nth_alloc_ctx fctx;

                CHECK(xring_vpu_h264_mock_vdec_init(&mv) == 0);
                xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
                memset(&fctx, 0, sizeof(fctx));
                fctx.base = mdma; fctx.fail_on = fail_at;
                memset(&fdma, 0, sizeof(fdma));
                fdma.open_ctx_fn = ut_fail_nth_open;
                fdma.close_ctx_fn = ut_fail_nth_close;
                fdma.alloc_and_map_fn = ut_fail_nth_alloc;
                fdma.sync_fn = ut_fail_nth_sync;
                fdma.unmap_and_free_fn = ut_fail_nth_free;
                fdma.user_ctx = &fctx;
                memset(&dopts, 0, sizeof(dopts));
                dopts.mock_mode = true; dopts.dev_ops = &mdev;
                dopts.read_status_fn = msfn; dopts.status_ctx = msctx; dopts.dmabuf_ops = &fdma;
                CHECK(xring_vpu_h264_decode_stream(high_3f, high_3f_len, &dopts, &nv12, &nv12_len, sres) == -ENOMEM);
                CHECK(nv12 == NULL && mv.alloc_count == (fail_at - 1u) && mv.free_count == mv.alloc_count);
                xring_vpu_h264_mock_vdec_destroy(&mv);
            }
        }

        /* WAIT failure on frame 1 -> zero premature RELEASE_CMDBUF and zero DMA leaks. */
        {
            struct xring_vpu_h264_mock_vdec mv;
            struct xring_vpu_dev_ops mdev;
            struct xring_vpu_dmabuf_ops mdma;
            xring_vpu_read_status_fn msfn = NULL;
            void *msctx = NULL;
            CHECK(xring_vpu_h264_mock_vdec_init(&mv) == 0);
            mv.inject_wait_rc = -EPERM;
            xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
            memset(&dopts, 0, sizeof(dopts));
            dopts.mock_mode = true; dopts.dev_ops = &mdev;
            dopts.read_status_fn = msfn; dopts.status_ctx = msctx; dopts.dmabuf_ops = &mdma;
            CHECK(xring_vpu_h264_decode_stream(high_3f, high_3f_len, &dopts, &nv12, &nv12_len, sres) == -EPERM);
            CHECK(nv12 == NULL && mv.release_count == 0u && mv.alloc_count == 13u && mv.free_count == 13u);
            xring_vpu_h264_mock_vdec_destroy(&mv);
        }

        /* 8-thread TSan concurrency stress on multi-frame High CABAC stream decode. */
        {
            pthread_t th[8];
            struct h264_stream_tsan_arg targs[8];
            uint32_t t;
            for (t = 0u; t < 8u; t++) {
                targs[t].stream = high_3f;
                targs[t].stream_len = high_3f_len;
                targs[t].expected_frames = 3u;
                targs[t].failed = 0;
                CHECK(pthread_create(&th[t], NULL, h264_stream_tsan_worker, &targs[t]) == 0);
            }
            for (t = 0u; t < 8u; t++) {
                CHECK(pthread_join(th[t], NULL) == 0);
                CHECK(targs[t].failed == 0);
            }
        }
    }

    /* P2-7. Direct DPB unit tests: MMCO 1..6, frame_num wrap, POC 0/1/2 + top!=bot bit0 + B-list swap. */
    {
        struct xring_vpu_h264_dpb dpb;
        struct xring_vpu_h264_sps sps;
        struct xring_vpu_h264_pps pps;
        struct xring_vpu_h264_idr_frame tf;
        struct xring_vpu_h264_ref_state rs;
        uint8_t slot = 0u;

        memset(&sps, 0, sizeof(sps)); memset(&pps, 0, sizeof(pps)); memset(&tf, 0, sizeof(tf));
        sps.profile_idc = 100u; sps.chroma_format_idc = 1u; sps.frame_mbs_only_flag = 1u;
        sps.log2_max_frame_num_minus4 = 0u; /* mod 16 */
        sps.pic_order_cnt_type = 0u;
        sps.log2_max_pic_order_cnt_lsb_minus4 = 0u; /* mod 16 */
        sps.max_num_ref_frames = 4u;
        pps.bottom_field_pic_order_in_frame_present_flag = 1u;
        tf.sps = sps; tf.pps = pps; tf.has_sps = true; tf.has_pps = true; tf.has_idr = true;

        CHECK(xring_vpu_h264_dpb_init(&dpb, 4u) == 0);
        /* P slice with empty DPB -> -EBADMSG */
        tf.slice.nal_unit_type = 1u; tf.slice.nal_ref_idc = 2u; tf.slice.is_p_slice = 1u;
        CHECK(xring_vpu_h264_dpb_build_ref_state(&dpb, &tf, UINT64_C(0x180010000),
                                                UINT64_C(0x180014000), UINT64_C(0x180020000), &rs) == -EBADMSG);

        /* IDR fn=0, poc_lsb=0, delta_bot=+2 -> top=0, bot=2 */
        memset(&tf.slice, 0, sizeof(tf.slice));
        tf.slice.nal_unit_type = 5u; tf.slice.nal_ref_idc = 3u; tf.slice.is_idr = 1u;
        tf.slice.delta_pic_order_cnt_bottom = 2;
        CHECK(xring_vpu_h264_dpb_compute_poc(&dpb, &sps, &pps, &tf.slice) == 0);
        CHECK(tf.slice.top_poc == 0 && tf.slice.bot_poc == 2 && tf.slice.pic_poc == 0);
        CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &sps, &tf.slice, 0u,
                                                   UINT64_C(0x180010000), UINT64_C(0x180014000),
                                                   UINT64_C(0x180020000), &slot) == 0 && slot == 0u);

        /* Negative MSB wrap check (H.264 8.2.1.1 Eq 8-3): prev_lsb=0, cur_lsb=12 (> half=8) -> poc=-4. */
        memset(&tf.slice, 0, sizeof(tf.slice));
        tf.slice.nal_unit_type = 1u; tf.slice.nal_ref_idc = 2u; tf.slice.is_p_slice = 1u;
        tf.slice.frame_num = 1u; tf.slice.pic_order_cnt_lsb = 12u;
        CHECK(xring_vpu_h264_dpb_compute_poc(&dpb, &sps, &pps, &tf.slice) == 0);
        CHECK(tf.slice.top_poc == -4);

        /* Ref P fn=1, poc_lsb=6 (no wrap) -> top=6; then step prev_lsb=6 -> cur_lsb=12 (+12) with MMCO 4+3+6. */
        dpb.prev_poc_lsb = 6u;
        tf.slice.pic_order_cnt_lsb = 12u;
        tf.slice.adaptive_ref_pic_marking_mode_flag = 1u;
        tf.slice.mmco_count = 3u;
        tf.slice.mmco[0].opcode = 4u; tf.slice.mmco[0].arg1 = 2u;
        tf.slice.mmco[1].opcode = 3u; tf.slice.mmco[1].arg1 = 0u; tf.slice.mmco[1].arg2 = 0u;
        tf.slice.mmco[2].opcode = 6u; tf.slice.mmco[2].arg1 = 1u;
        CHECK(xring_vpu_h264_dpb_compute_poc(&dpb, &sps, &pps, &tf.slice) == 0);
        CHECK(tf.slice.top_poc == 12);
        CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &sps, &tf.slice, 1u,
                                                   UINT64_C(0x180030000), UINT64_C(0x180034000),
                                                   UINT64_C(0x180040000), &slot) == 0 && slot == 1u);

        /* Next P: poc_lsb=2 wraps MSB (+16 -> poc=18)! Verify LT mask 0xC0000000, B-list swap & top!=bot bit0. */
        memset(&tf.slice, 0, sizeof(tf.slice));
        tf.slice.nal_unit_type = 1u; tf.slice.nal_ref_idc = 2u; tf.slice.is_p_slice = 1u;
        tf.slice.frame_num = 2u; tf.slice.pic_order_cnt_lsb = 2u;
        CHECK(xring_vpu_h264_dpb_compute_poc(&dpb, &sps, &pps, &tf.slice) == 0);
        CHECK(tf.slice.top_poc == 18);
        CHECK(xring_vpu_h264_dpb_build_ref_state(&dpb, &tf, UINT64_C(0x180050000),
                                                UINT64_C(0x180054000), UINT64_C(0x180060000), &rs) == 0);
        CHECK(rs.refer_valid_mask == 0xC0000000u && rs.refer_lterm_mask == 0xC0000000u);
        CHECK(rs.refer_nbr[0] == 0u && rs.refer_nbr[1] == 1u);
        CHECK(rs.p_list0[0] == 0u && rs.p_list0[1] == 1u); /* LT ascending */
        CHECK(rs.b_list0[0] == 0u && rs.b_list0[1] == 1u && rs.b_list1[0] == 1u && rs.b_list1[1] == 0u); /* equal -> swapped */
        /* Slot 0 has top=0, bot=2, cur=18 -> |bot-cur|=16 < |top-cur|=18 -> bit0 == 0.
         * When slot 0 has top=18, bot=20 and cur=18 -> |bot-cur|=2 > |top-cur|=0 -> bit0 == 1. */
        CHECK((rs.ref_y_iova[0] & 1u) == 0u);
        dpb.slots[0].top_poc = 18; dpb.slots[0].bot_poc = 20;
        CHECK(xring_vpu_h264_dpb_build_ref_state(&dpb, &tf, UINT64_C(0x180050000),
                                                UINT64_C(0x180054000), UINT64_C(0x180060000), &rs) == 0);
        CHECK((rs.ref_y_iova[0] & 1u) == 1u && (rs.ref_c_iova[0] & 1u) == 1u);
        dpb.slots[0].top_poc = 0; dpb.slots[0].bot_poc = 2;

        /* MMCO 2 unmarks LT 0, MMCO 1 unmarks ST, MMCO 5 clears all refs & resets POC. */
        tf.slice.top_poc = 18; tf.slice.bot_poc = 18; tf.slice.pic_poc = 18;
        tf.slice.adaptive_ref_pic_marking_mode_flag = 1u;
        tf.slice.mmco_count = 1u; tf.slice.mmco[0].opcode = 2u; tf.slice.mmco[0].arg1 = 0u;
        CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &sps, &tf.slice, 2u,
                                                   UINT64_C(0x180050000), UINT64_C(0x180054000),
                                                   UINT64_C(0x180060000), &slot) == 0);
        CHECK(!dpb.slots[0].is_long_term && dpb.slots[1].is_long_term);

        memset(&tf.slice, 0, sizeof(tf.slice));
        tf.slice.nal_unit_type = 1u; tf.slice.nal_ref_idc = 2u; tf.slice.is_p_slice = 1u;
        tf.slice.frame_num = 3u; tf.slice.pic_order_cnt_lsb = 4u;
        tf.slice.adaptive_ref_pic_marking_mode_flag = 1u;
        tf.slice.mmco_count = 1u; tf.slice.mmco[0].opcode = 1u; tf.slice.mmco[0].arg1 = 0u; /* unmark fn=2 */
        CHECK(xring_vpu_h264_dpb_compute_poc(&dpb, &sps, &pps, &tf.slice) == 0);
        CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &sps, &tf.slice, 3u,
                                                   UINT64_C(0x180070000), UINT64_C(0x180074000),
                                                   UINT64_C(0x180080000), &slot) == 0);
        CHECK(dpb.slots[0].in_use && dpb.slots[0].frame_num == 3u && dpb.slots[1].is_long_term);

        /* MMCO 5 reset */
        memset(&tf.slice, 0, sizeof(tf.slice));
        tf.slice.nal_unit_type = 1u; tf.slice.nal_ref_idc = 2u; tf.slice.is_p_slice = 1u;
        tf.slice.frame_num = 4u; tf.slice.pic_order_cnt_lsb = 6u;
        tf.slice.adaptive_ref_pic_marking_mode_flag = 1u;
        tf.slice.mmco_count = 1u; tf.slice.mmco[0].opcode = 5u;
        CHECK(xring_vpu_h264_dpb_compute_poc(&dpb, &sps, &pps, &tf.slice) == 0);
        CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &sps, &tf.slice, 4u,
                                                   UINT64_C(0x180090000), UINT64_C(0x180094000),
                                                   UINT64_C(0x1800A0000), &slot) == 0);
        CHECK(dpb.prev_ref_had_mmco5 && dpb.prev_ref_frame_num == 0u &&
              dpb.slots[slot].frame_num == 0u && dpb.slots[slot].top_poc == 0);

        /* frame_num wraparound mod 16: fn=15 (in DPB) -> cur fn=0 -> pic_num(15) = -1. */
        CHECK(xring_vpu_h264_dpb_init(&dpb, 2u) == 0);
        dpb.slots[0].in_use = true; dpb.slots[0].frame_num = 14u;
        dpb.slots[0].recon_y_iova = UINT64_C(0x180010000); dpb.slots[0].recon_c_iova = UINT64_C(0x180014000); dpb.slots[0].dmv_iova = UINT64_C(0x180020000);
        dpb.slots[1].in_use = true; dpb.slots[1].frame_num = 15u;
        dpb.slots[1].recon_y_iova = UINT64_C(0x180030000); dpb.slots[1].recon_c_iova = UINT64_C(0x180034000); dpb.slots[1].dmv_iova = UINT64_C(0x180040000);
        memset(&tf.slice, 0, sizeof(tf.slice));
        tf.slice.nal_unit_type = 1u; tf.slice.nal_ref_idc = 2u; tf.slice.is_p_slice = 1u; tf.slice.frame_num = 0u;
        CHECK(xring_vpu_h264_dpb_build_ref_state(&dpb, &tf, UINT64_C(0x180050000),
                                                UINT64_C(0x180054000), UINT64_C(0x180060000), &rs) == 0);
        CHECK(rs.p_list0[0] == 1u && rs.p_list0[1] == 0u && dpb.slots[1].pic_num == -1 && dpb.slots[0].pic_num == -2);

        /* POC type 1 (cycle wrap) & type 2 (ref vs non-ref -1). */
        sps.pic_order_cnt_type = 1u; sps.num_ref_frames_in_poc_cycle = 2u;
        sps.offset_for_ref_frame[0] = 2; sps.offset_for_ref_frame[1] = 4;
        sps.offset_for_non_ref_pic = -2;
        CHECK(xring_vpu_h264_dpb_init(&dpb, 2u) == 0);
        dpb.has_prev_frame = true; dpb.prev_frame_num = 15u; dpb.prev_frame_num_offset = 0u;
        memset(&tf.slice, 0, sizeof(tf.slice));
        tf.slice.nal_unit_type = 1u; tf.slice.nal_ref_idc = 2u; tf.slice.frame_num = 0u;
        CHECK(xring_vpu_h264_dpb_compute_poc(&dpb, &sps, &pps, &tf.slice) == 0);
        CHECK(tf.slice.top_poc == 48); /* 16 / 2 * 6 = 48 */

        sps.pic_order_cnt_type = 2u;
        tf.slice.nal_ref_idc = 0u; tf.slice.frame_num = 0u;
        CHECK(xring_vpu_h264_dpb_compute_poc(&dpb, &sps, &pps, &tf.slice) == 0);
        CHECK(tf.slice.top_poc == 31); /* 2 * 16 - 1 */
        tf.slice.nal_ref_idc = 2u;
        CHECK(xring_vpu_h264_dpb_compute_poc(&dpb, &sps, &pps, &tf.slice) == 0);
        CHECK(tf.slice.top_poc == 32); /* 2 * 16 */
    }

    /* P2-8. Direct Mock VDEC Phase 2 negative mutations (16 adversarial register/table corruptions). */
    {
        struct ut_p2_sps_cfg sc;
        struct ut_p2_pps_cfg pc;
        struct ut_p2_slice_cfg sl0, sl1;
        struct xring_vpu_h264_mock_vdec mv;
        struct xring_vpu_dev_ops mdev;
        struct xring_vpu_dmabuf_ops mdma;
        xring_vpu_read_status_fn msfn = NULL;
        void *msctx = NULL;
        void *dh = NULL;
        int fd;
        struct xring_vpu_dmabuf dbufs[11]; /* 9 base + ref recon + ref dmv */
        struct xring_vpu_h264_buf_layout lay;
        struct xring_vpu_h264_hw_bufs hb;
        struct xring_vpu_h264_dpb dpb;
        struct xring_vpu_h264_ref_state rs;
        struct xring_vpu_h264_reg_image base_r;
        uint32_t m_vcmd[XRING_VPU_VDEC_SLOT_BYTES / 4u];
        size_t m_wc = 0u;
        size_t cnt = 0u;
        uint32_t mi;
        uint8_t slot = 0u;

        memset(&sc, 0, sizeof(sc)); memset(&pc, 0, sizeof(pc));
        memset(&sl0, 0, sizeof(sl0)); memset(dbufs, 0, sizeof(dbufs));
        sc.profile_idc = 100u; sc.chroma_format_idc = 1u; sc.max_num_ref_frames = 2u;
        sc.mb_w = 4u; sc.mb_h = 4u;
        pc.cabac = 1u; pc.emit_high_ext = 1u; pc.trans8x8 = 1u; pc.pic_scaling_present = 1u; pc.pic_list0_custom = 1u;
        sl0.nal_ref_idc = 3u; sl0.nal_unit_type = 5u; sl0.slice_type = 7u; sl0.cabac = 1u;
        sl1 = sl0; sl1.nal_ref_idc = 2u; sl1.nal_unit_type = 1u; sl1.slice_type = 0u; sl1.frame_num = 1u; sl1.poc_lsb = 2u;
        slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
        slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
        slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &sl0);
        slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &sl1);
        CHECK(xring_vpu_h264_parse_stream_frames(strm, slen, farr, 8u, &cnt) == 0 && cnt == 2u);
        if (cnt != 2u) {
            free(sres); free(farr); free(fr);
            return;
        }
        CHECK(xring_vpu_h264_calc_buf_layout(&farr[1], 16u, &lay) == 0);

        CHECK(xring_vpu_h264_mock_vdec_init(&mv) == 0);
        xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
        fd = mdev.open_fn(mdev.user_ctx, "/dev/mock_vdec");
        CHECK(fd >= 0);
        CHECK(mdma.open_ctx_fn(mdma.user_ctx, NULL, NULL, &dh) == 0);
        CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.stream_buf_bytes, 0u, &dbufs[0]) == 0);
        CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.recon_total_bytes, 0u, &dbufs[1]) == 0);
        CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.dmv_bytes, 0u, &dbufs[2]) == 0);
        CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.aux_total_bytes, 0u, &dbufs[3]) == 0);
        CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.diff_mv_bytes, 0u, &dbufs[4]) == 0);
        CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.strm_status_bytes, 0u, &dbufs[5]) == 0);
        CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.qp_out_bytes, 0u, &dbufs[6]) == 0);
        CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.pp0_lanczos_bytes, 0u, &dbufs[7]) == 0);
        CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.pp0_total_bytes, 0u, &dbufs[8]) == 0);
        CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.recon_total_bytes, 0u, &dbufs[9]) == 0);
        CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.dmv_bytes, 0u, &dbufs[10]) == 0);

        memcpy(dbufs[0].cpu_va, strm + farr[1].slice.nal_sc_offset, farr[1].slice.nal_total_len);
        memset(dbufs[3].cpu_va, 0, lay.aux_total_bytes);
        CHECK(xring_vpu_h264_fill_cabac_table((uint8_t *)dbufs[3].cpu_va, XRING_VPU_H264_QTABLE_CABAC_BYTES) == 0);
        CHECK(xring_vpu_h264_fill_scaling_lists(&farr[1].sps, &farr[1].pps,
                                                (uint8_t *)dbufs[3].cpu_va + XRING_VPU_H264_QTABLE_SL_OFF,
                                                XRING_VPU_H264_QTABLE_SL_BYTES) == 0);
        ((uint8_t *)dbufs[3].cpu_va)[XRING_VPU_H264_QTABLE_POC_OFF + 32u * 4u] = 2u;

        CHECK(xring_vpu_h264_dpb_init(&dpb, 2u) == 0);
        CHECK(xring_vpu_h264_dpb_compute_poc(&dpb, &farr[0].sps, &farr[0].pps, &farr[0].slice) == 0);
        CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &farr[0].sps, &farr[0].slice, 0u,
                                                   dbufs[9].iova, dbufs[9].iova + lay.recon_c_offset,
                                                   dbufs[10].iova, &slot) == 0);
        CHECK(xring_vpu_h264_dpb_compute_poc(&dpb, &farr[1].sps, &farr[1].pps, &farr[1].slice) == 0);
        CHECK(xring_vpu_h264_dpb_build_ref_state(&dpb, &farr[1], dbufs[1].iova,
                                                dbufs[1].iova + lay.recon_c_offset,
                                                dbufs[2].iova, &rs) == 0);
        memset(&hb, 0, sizeof(hb));
        hb.stream_iova = dbufs[0].iova; hb.stream_buf_size = lay.stream_buf_bytes;
        hb.stream_len_bytes = (uint32_t)farr[1].slice.nal_total_len;
        hb.recon_y_iova = dbufs[1].iova; hb.recon_c_iova = dbufs[1].iova + lay.recon_c_offset;
        hb.recon_y_bytes = lay.recon_y_bytes; hb.recon_c_bytes = lay.recon_c_bytes;
        hb.dmv_iova = dbufs[2].iova; hb.dmv_bytes = lay.dmv_bytes;
        hb.aux_qtable_iova = dbufs[3].iova; hb.aux_bytes = lay.aux_total_bytes;
        hb.diff_mv_iova = dbufs[4].iova; hb.diff_mv_bytes = lay.diff_mv_bytes;
        hb.strm_status_iova = dbufs[5].iova; hb.strm_status_bytes = lay.strm_status_bytes;
        hb.qp_out_iova = dbufs[6].iova; hb.qp_out_bytes = lay.qp_out_bytes;
        hb.pp0_lanczos_iova = dbufs[7].iova; hb.pp0_lanczos_bytes = lay.pp0_lanczos_bytes;
        hb.pp0_y_iova = dbufs[8].iova; hb.pp0_c_iova = dbufs[8].iova + lay.pp0_c_offset;
        hb.pp0_y_bytes = lay.pp0_y_bytes; hb.pp0_c_bytes = lay.pp0_c_bytes;
        hb.pp0_ystride = lay.pp0_ystride; hb.pp0_cstride = lay.pp0_cstride;
        CHECK(xring_vpu_h264_build_frame_regs(&farr[1], &hb, &rs, &base_r) == 0);

        for (mi = 0u; mi <= 16u; mi++) {
            struct xring_vpu_h264_reg_image mut_r = base_r;
            struct xring_vpu_vcmd_exchange_param ex;
            uint16_t rel_id;
            int expect_rc = 0;
            uint8_t *aux = (uint8_t *)dbufs[3].cpu_va;
            uint8_t saved_b = 0u;

            if (mi == 1u) { saved_b = aux[100]; aux[100] ^= 0x01u; expect_rc = -EINVAL; }
            else if (mi == 2u) { mut_r.swreg[3] = 0x7808010Cu; expect_rc = -EINVAL; }
            else if (mi == 3u) { mut_r.swreg[8] |= (1u << 16); mut_r.swreg[3] = 0x7808030Cu; mut_r.swreg[39] = 0u; expect_rc = -EINVAL; }
            else if (mi == 4u) { saved_b = aux[XRING_VPU_H264_QTABLE_SL_OFF]; aux[XRING_VPU_H264_QTABLE_SL_OFF] = 0u; expect_rc = -EINVAL; }
            else if (mi == 5u) { mut_r.swreg[5] &= ~(1u << 24); expect_rc = -EINVAL; }
            else if (mi == 6u) { aux[XRING_VPU_H264_QTABLE_POC_OFF + 33u * 4u] = 1u; expect_rc = -EINVAL; }
            else if (mi == 7u) { mut_r.swreg[38] = 0x40000000u; expect_rc = -EINVAL; }
            else if (mi == 8u) { mut_r.swreg[66] = mut_r.swreg[64]; mut_r.swreg[67] = mut_r.swreg[65]; expect_rc = -EINVAL; }
            else if (mi == 9u) { mut_r.swreg[47] &= ~(0x1Fu << 15); expect_rc = -EINVAL; } /* dup slot 0 in P-list */
            else if (mi == 10u) { mut_r.swreg[30] |= (7u << 16); expect_rc = -EINVAL; } /* non-zero unused slot 1 NBR */
            else if (mi == 11u) { mut_r.swreg[66] = 0x99u; mut_r.swreg[67] = 0x1000u; expect_rc = -EFAULT; }
            else if (mi == 12u) { mut_r.swreg[14] |= (1u << 30); expect_rc = -EINVAL; } /* reserved bit in B-list */
            else if (mi == 13u) { mut_r.swreg[66] = (uint32_t)(dbufs[8].iova >> 32); mut_r.swreg[67] = (uint32_t)dbufs[8].iova; expect_rc = -EINVAL; } /* ref aliases pp0_y */
            else if (mi == 14u) { aux[XRING_VPU_H264_QTABLE_POC_OFF + 34u * 4u] = 1u; expect_rc = -EINVAL; } /* non-zero QTABLE+0xEE8 gap */
            else if (mi == 15u) { mut_r.swreg[12] |= (1u << 16); expect_rc = -EINVAL; } /* non-IDR non-zero idr_pic_id */
            else if (mi == 16u) { mut_r.swreg[4] = (mut_r.swreg[4] & ~0x1Fu) | 31u; expect_rc = -EINVAL; } /* max_ref > 16 */

            memset(&ex, 0, sizeof(ex));
            CHECK(mdev.ioctl_fn(mdev.user_ctx, fd, XRING_VPU_IOC_RESERVE_CMDBUF, &ex) == 0);
            CHECK(xring_vpu_h264_build_idr_vcmd(&mut_r, XRING_VPU_VDEC_AXIFE_OFF,
                                                XRING_VPU_VDEC_MAIN_OFF,
                                                mv.status_pool_base_iova +
                                                    (uint64_t)ex.cmdbuf_id * XRING_VPU_VDEC_SLOT_BYTES,
                                                m_vcmd, sizeof(m_vcmd) / sizeof(m_vcmd[0]), &m_wc) == 0);
            CHECK(mdev.write_cmdbuf_fn(mdev.user_ctx, fd, ex.cmdbuf_id, m_vcmd, m_wc) == 0);
            ex.cmdbuf_size = (uint16_t)(m_wc * 4u);
            ex.has_end_cmd = 1u;
            CHECK(mdev.ioctl_fn(mdev.user_ctx, fd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) == expect_rc);
            if (expect_rc == 0)
                CHECK(mv.audit_passed && mv.verified_regs >= 90u);
            else
                CHECK(!mv.audit_passed && mv.audit_errno == expect_rc);
            rel_id = ex.cmdbuf_id;
            CHECK(mdev.ioctl_fn(mdev.user_ctx, fd, XRING_VPU_IOC_RELEASE_CMDBUF, &rel_id) == 0);

            if (mi == 1u) aux[100] = saved_b;
            else if (mi == 4u) aux[XRING_VPU_H264_QTABLE_SL_OFF] = saved_b;
            else if (mi == 6u) aux[XRING_VPU_H264_QTABLE_POC_OFF + 33u * 4u] = 0u;
            else if (mi == 14u) aux[XRING_VPU_H264_QTABLE_POC_OFF + 34u * 4u] = 0u;
        }

        for (mi = 11u; mi > 0u; mi--)
            mdma.unmap_and_free_fn(mdma.user_ctx, dh, &dbufs[mi - 1u]);
        mdma.close_ctx_fn(mdma.user_ctx, dh);
        CHECK(mdev.close_fn(mdev.user_ctx, fd) == 0);
        CHECK(mv.alloc_count == 11u && mv.free_count == 11u);
        xring_vpu_h264_mock_vdec_destroy(&mv);
    }

    /* P2-9. 20,000-round Phase 2 High/CABAC/CQM/I+P stream parser fuzz (zero crash/UB/OOB/leak). */
    {
        struct ut_p2_sps_cfg sc;
        struct ut_p2_pps_cfg pc;
        struct ut_p2_slice_cfg sl0, sl1;
        uint8_t seed_strm[512];
        size_t seed_len;
        uint8_t fbuf[512];
        uint32_t seed = 0x90012642u;
        uint32_t r;

        memset(&sc, 0, sizeof(sc)); memset(&pc, 0, sizeof(pc)); memset(&sl0, 0, sizeof(sl0));
        sc.profile_idc = 100u; sc.chroma_format_idc = 1u; sc.seq_scaling_present = 1u;
        sc.seq_list0_mode = 2u; sc.max_num_ref_frames = 2u; sc.mb_w = 4u; sc.mb_h = 4u;
        pc.cabac = 1u; pc.weighted_pred = 1u; pc.dbf_ctrl = 1u; pc.emit_high_ext = 1u;
        pc.trans8x8 = 1u; pc.pic_scaling_present = 1u; pc.pic_list0_custom = 1u;
        sl0.nal_ref_idc = 3u; sl0.nal_unit_type = 5u; sl0.slice_type = 7u; sl0.cabac = 1u; sl0.dbf_ctrl = 1u;
        sl1 = sl0; sl1.nal_ref_idc = 2u; sl1.nal_unit_type = 1u; sl1.slice_type = 0u;
        sl1.frame_num = 1u; sl1.poc_lsb = 2u; sl1.weighted_pred = 1u; sl1.rplm_l0_swap0 = 1u;
        sl1.adaptive_mmco_op = 6u;
        seed_len = ut_p2_emit_sps(seed_strm, 0u, sizeof(seed_strm), &sc);
        seed_len = ut_p2_emit_pps(seed_strm, seed_len, sizeof(seed_strm), &pc);
        seed_len = ut_p2_emit_slice(seed_strm, seed_len, sizeof(seed_strm), &sl0);
        seed_len = ut_p2_emit_slice(seed_strm, seed_len, sizeof(seed_strm), &sl1);
        CHECK(seed_len > 32u && seed_len < sizeof(seed_strm));

        for (r = 0u; r < 20000u; r++) {
            size_t flen;
            size_t out_cnt = 0u;
            if ((r & 3u) == 0u) {
                memcpy(fbuf, seed_strm, seed_len);
                flen = (size_t)(xorshift32(&seed) % (uint32_t)(seed_len + 1u));
                if (flen > 0u) {
                    uint32_t flips = 1u + (xorshift32(&seed) % 5u);
                    uint32_t k;
                    for (k = 0u; k < flips; k++) {
                        size_t idx = (size_t)(xorshift32(&seed) % (uint32_t)flen);
                        fbuf[idx] ^= (uint8_t)(1u << (xorshift32(&seed) & 7u));
                    }
                }
            } else if ((r & 3u) == 1u) {
                size_t k;
                flen = 8u + (size_t)(xorshift32(&seed) % 160u);
                for (k = 0u; k < flen; k++) {
                    uint32_t p = xorshift32(&seed) % 8u;
                    fbuf[k] = (p < 3u) ? 0u : (p == 3u ? 1u : (p == 4u ? 3u : (uint8_t)xorshift32(&seed)));
                }
            } else if ((r & 3u) == 2u) {
                /* Mutate header splice around scaling lists & slice header. */
                memcpy(fbuf, seed_strm, seed_len);
                flen = seed_len;
                {
                    size_t idx = (size_t)(xorshift32(&seed) % (uint32_t)flen);
                    fbuf[idx] = (uint8_t)(xorshift32(&seed) & 0xFFu);
                }
            } else {
                size_t k;
                flen = (size_t)(xorshift32(&seed) % 256u);
                for (k = 0u; k < flen; k++)
                    fbuf[k] = (uint8_t)(xorshift32(&seed) & 0xFFu);
            }

            if ((r & 1u) == 0u) {
                if (xring_vpu_h264_parse_stream_frames(fbuf, flen, farr, 4u, &out_cnt) == 0) {
                    struct xring_vpu_h264_buf_layout flay;
                    CHECK(out_cnt >= 1u && out_cnt <= 4u && farr[0].slice.is_idr);
                    CHECK(xring_vpu_h264_calc_buf_layout(&farr[0], 16u, &flay) == 0);
                }
            } else {
                if (xring_vpu_h264_parse_idr_frame(fbuf, flen, fr) == 0) {
                    uint8_t sl_tmp[XRING_VPU_H264_QTABLE_SL_BYTES];
                    CHECK(fr->has_sps && fr->has_pps && fr->has_idr);
                    CHECK(xring_vpu_h264_fill_scaling_lists(&fr->sps, &fr->pps, sl_tmp, sizeof(sl_tmp)) == 0);
                }
            }
        }
    }

    /* P2-10. Adversarial regression checks: AU multi-slice, EPB boundary/bitlen, MMCO/POC/DPB, bounds, strerror. */
    {
        struct ut_p2_sps_cfg sc;
        struct ut_p2_pps_cfg pc;
        struct ut_p2_slice_cfg sl0, sl1;
        size_t cnt = 0u;
        size_t pos;

        /* 10a. Multi-slice AU rejected even when max_frames == 1 (direct & with interleaved SEI). */
        memset(&sc, 0, sizeof(sc)); memset(&pc, 0, sizeof(pc)); memset(&sl0, 0, sizeof(sl0));
        sc.profile_idc = 100u; sc.chroma_format_idc = 1u; sc.max_num_ref_frames = 2u;
        sc.mb_w = 4u; sc.mb_h = 4u;
        pc.cabac = 1u; pc.emit_high_ext = 1u; pc.trans8x8 = 1u;
        sl0.nal_ref_idc = 3u; sl0.nal_unit_type = 5u; sl0.slice_type = 7u; sl0.cabac = 1u;
        sl1 = sl0; sl1.first_mb = 4u;
        pos = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
        pos = ut_p2_emit_pps(strm, pos, sizeof(strm), &pc);
        pos = ut_p2_emit_slice(strm, pos, sizeof(strm), &sl0);
        pos = ut_p2_emit_slice(strm, pos, sizeof(strm), &sl1);
        CHECK(xring_vpu_h264_parse_stream_frames(strm, pos, farr, 1u, &cnt) == -ENOTSUP);
        {
            uint8_t sei_rbsp[4] = { 5u, 1u, 128u, 128u };
            pos = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
            pos = ut_p2_emit_pps(strm, pos, sizeof(strm), &pc);
            pos = ut_p2_emit_slice(strm, pos, sizeof(strm), &sl0);
            pos = ut_p2_append_nal(strm, pos, sizeof(strm), 6u, sei_rbsp, sizeof(sei_rbsp));
            pos = ut_p2_emit_slice(strm, pos, sizeof(strm), &sl1);
            CHECK(xring_vpu_h264_parse_stream_frames(strm, pos, farr, 1u, &cnt) == -ENOTSUP);
        }

        /* 10b. Escaped trailing 00 00 03 00 followed by 3-byte start code 00 00 01 must preserve 0x00. */
        pos = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
        pos = ut_p2_emit_pps(strm, pos, sizeof(strm), &pc);
        {
            size_t idr_off = pos;
            size_t idr_end;
            pos = ut_p2_emit_slice(strm, pos, sizeof(strm), &sl0);
            strm[pos++] = 0u; strm[pos++] = 0u; strm[pos++] = 3u; strm[pos++] = 0u;
            idr_end = pos;
            strm[pos++] = 0u; strm[pos++] = 0u; strm[pos++] = 1u; strm[pos++] = 10u; /* EOSeq */
            CHECK(xring_vpu_h264_parse_idr_frame(strm, pos, fr) == 0);
            CHECK(fr->slice.nal_sc_offset == idr_off);
            CHECK(fr->slice.nal_total_len == idr_end - idr_off);
            CHECK(xring_vpu_h264_parse_stream_frames(strm, pos, farr, 2u, &cnt) == 0 && cnt == 1u);
            CHECK(farr[0].slice.nal_total_len == idr_end - idr_off);
        }

        /* 10c. EPB (00 00 03) inside POC (poc_type=0) and dec_ref_pic_marking yields exact RBSP bitlen. */
        {
            struct ut_p2_sps_cfg se = sc;
            struct ut_p2_pps_cfg pe = pc;
            uint8_t s_rbsp[64];
            size_t bp = 0u, poc_start, exp_idr_poc, exp_p_poc, mk_start, exp_mk_bits;
            size_t n_start, n_end, ki;
            bool saw_poc_epb = false, saw_mk_epb = false;
            se.log2_max_fnum_minus4 = 12u; /* 16-bit frame_num */
            se.poc_type = 0u;
            se.log2_max_poc_lsb_minus4 = 12u; /* 16-bit poc_lsb */
            pe.cabac = 0u; pe.emit_high_ext = 0u; pe.bottom_field_poc_present = 1u;
            pos = ut_p2_emit_sps(strm, 0u, sizeof(strm), &se);
            pos = ut_p2_emit_pps(strm, pos, sizeof(strm), &pe);

            memset(s_rbsp, 0, sizeof(s_rbsp));
            ut_bw_ue(s_rbsp, &bp, 0u);        /* first_mb_in_slice */
            ut_bw_ue(s_rbsp, &bp, 7u);        /* slice_type = I */
            ut_bw_ue(s_rbsp, &bp, 0u);        /* pps_id */
            ut_bw_bits(s_rbsp, &bp, 0u, 16u); /* frame_num = 0 */
            ut_bw_ue(s_rbsp, &bp, 0u);        /* idr_pic_id = 0 */
            poc_start = bp;
            ut_bw_bits(s_rbsp, &bp, 0u, 16u); /* poc_lsb = 0 */
            ut_bw_se(s_rbsp, &bp, 65537);     /* codeNum+1=0x20002 -> forces 00 00 03 strictly inside POC */
            exp_idr_poc = bp - poc_start;
            ut_bw_bits(s_rbsp, &bp, 0u, 2u);  /* no_output_of_prior_pics + long_term_reference */
            ut_bw_se(s_rbsp, &bp, 0);         /* slice_qp_delta */
            ut_bw_bits(s_rbsp, &bp, 42330u, 16u);
            ut_bw_trail(s_rbsp, &bp);
            n_start = pos;
            pos = ut_p2_append_nal(strm, pos, sizeof(strm), 101u, s_rbsp, bp >> 3);
            n_end = pos;
            for (ki = n_start + 5u + (poc_start >> 3); ki + 3u <= n_end; ki++) {
                if (strm[ki] == 0u && strm[ki + 1u] == 0u && strm[ki + 2u] == 3u)
                    saw_poc_epb = true;
            }
            CHECK(saw_poc_epb);

            memset(s_rbsp, 0, sizeof(s_rbsp));
            bp = 0u;
            ut_bw_ue(s_rbsp, &bp, 0u);        /* first_mb_in_slice (1b -> 1) */
            ut_bw_ue(s_rbsp, &bp, 5u);        /* slice_type = P (5b -> 6) */
            ut_bw_ue(s_rbsp, &bp, 0u);        /* pps_id (1b -> 7) */
            ut_bw_bits(s_rbsp, &bp, 1u, 16u); /* frame_num = 1 (16b -> 23) */
            poc_start = bp;
            ut_bw_bits(s_rbsp, &bp, 0u, 16u); /* poc_lsb = 0 (16b -> 39) */
            ut_bw_se(s_rbsp, &bp, 262144);    /* code+1=0x80000: 19 leading + 1 + 19 trailing zeros (39b -> 78) */
            exp_p_poc = bp - poc_start;
            ut_bw_bits(s_rbsp, &bp, 0u, 1u);  /* num_ref_idx_active_override_flag (bit 78) */
            ut_bw_bits(s_rbsp, &bp, 0u, 1u);  /* ref_pic_list_modification_flag_l0 (bit 79; bytes 8,9 == 0x00) */
            mk_start = bp;                    /* bit 80 (byte 10) */
            ut_bw_bits(s_rbsp, &bp, 0u, 1u);  /* adaptive_ref_pic_marking_mode_flag = 0 (bit 80) */
            exp_mk_bits = bp - mk_start;
            ut_bw_se(s_rbsp, &bp, -16);       /* code+1=33: 5 leading zeros -> byte 10 == 0x02, triggers EPB at mk_start */
            ut_bw_bits(s_rbsp, &bp, 42330u, 16u);
            ut_bw_trail(s_rbsp, &bp);
            n_start = pos;
            pos = ut_p2_append_nal(strm, pos, sizeof(strm), 65u, s_rbsp, bp >> 3);
            n_end = pos;
            for (ki = n_start + 5u + (mk_start >> 3) - 2u; ki + 3u <= n_end; ki++) {
                if (strm[ki] == 0u && strm[ki + 1u] == 0u && strm[ki + 2u] == 3u)
                    saw_mk_epb = true;
            }
            CHECK(saw_mk_epb);
            CHECK(xring_vpu_h264_parse_stream_frames(strm, pos, farr, 4u, &cnt) == 0 && cnt == 2u);
            CHECK(farr[0].slice.poc_bit_len == (uint16_t)exp_idr_poc);
            CHECK(farr[1].slice.poc_bit_len == (uint16_t)exp_p_poc);
            CHECK(farr[1].slice.refpic_mk_bit_len == (uint16_t)exp_mk_bits);

            /* Also verify adaptive MMCO=1 with max legal difference_of_pic_nums_minus1 (65535). */
            memset(s_rbsp, 0, sizeof(s_rbsp));
            bp = 0u;
            ut_bw_ue(s_rbsp, &bp, 0u);
            ut_bw_ue(s_rbsp, &bp, 0u);
            ut_bw_ue(s_rbsp, &bp, 0u);
            ut_bw_bits(s_rbsp, &bp, 2u, 16u);
            ut_bw_bits(s_rbsp, &bp, 0u, 16u);
            ut_bw_se(s_rbsp, &bp, 0);
            ut_bw_bits(s_rbsp, &bp, 0u, 2u);
            mk_start = bp;
            ut_bw_bits(s_rbsp, &bp, 1u, 1u);
            ut_bw_ue(s_rbsp, &bp, 1u);
            ut_bw_ue(s_rbsp, &bp, 65535u);
            ut_bw_ue(s_rbsp, &bp, 0u);
            exp_mk_bits = bp - mk_start;
            ut_bw_se(s_rbsp, &bp, 0);
            ut_bw_bits(s_rbsp, &bp, 42330u, 16u);
            ut_bw_trail(s_rbsp, &bp);
            pos = ut_p2_append_nal(strm, pos, sizeof(strm), 65u, s_rbsp, bp >> 3);
            CHECK(xring_vpu_h264_parse_stream_frames(strm, pos, farr, 4u, &cnt) == 0 && cnt == 3u);
            CHECK(farr[2].slice.refpic_mk_bit_len == (uint16_t)exp_mk_bits);
        }

        /* 10d. DPB mark_after_decode MMCO hardening, atomic rollback, adaptive full, zero IOVA. */
        {
            struct xring_vpu_h264_dpb dpb, snap;
            struct xring_vpu_h264_sps dsps;
            struct xring_vpu_h264_idr_slice dsl;
            uint8_t slot = 0u;

            memset(&dsps, 0, sizeof(dsps));
            dsps.max_num_ref_frames = 2u;
            dsps.log2_max_frame_num_minus4 = 0u; /* max_fn = 16 */

            /* MMCO=4 arg1=0x80000000 (former UBSan signed overflow). */
            CHECK(xring_vpu_h264_dpb_init(&dpb, 2u) == 0);
            memset(&dsl, 0, sizeof(dsl));
            dsl.nal_ref_idc = 3u; dsl.nal_unit_type = 1u; dsl.frame_num = 1u;
            dsl.adaptive_ref_pic_marking_mode_flag = 1u; dsl.mmco_count = 1u;
            dsl.mmco[0].opcode = 4u; dsl.mmco[0].arg1 = 0x80000000u;
            CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &dsps, &dsl, 0u, 0x10000u, 0x12000u, 0x14000u, &slot) == -EBADMSG);

            /* MMCO=6 arg1=0x80000000 while max_lt == -1 (former signed-cast bypass). */
            dsl.mmco[0].opcode = 6u; dsl.mmco[0].arg1 = 0x80000000u;
            CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &dsps, &dsl, 0u, 0x10000u, 0x12000u, 0x14000u, &slot) == -EBADMSG);

            /* MMCO=3 arg2=0x80000000 rejected; missing ST target must preserve existing LT(0). */
            memset(&dsl, 0, sizeof(dsl));
            dsl.nal_ref_idc = 3u; dsl.nal_unit_type = 5u; dsl.is_idr = 1u; dsl.long_term_reference_flag = 1u;
            CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &dsps, &dsl, 0u, 0x10000u, 0x12000u, 0x14000u, &slot) == 0);
            snap = dpb;
            memset(&dsl, 0, sizeof(dsl));
            dsl.nal_ref_idc = 2u; dsl.nal_unit_type = 1u; dsl.frame_num = 1u;
            dsl.adaptive_ref_pic_marking_mode_flag = 1u; dsl.mmco_count = 1u;
            dsl.mmco[0].opcode = 3u; dsl.mmco[0].arg1 = 5u; dsl.mmco[0].arg2 = 0u;
            CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &dsps, &dsl, 1u, 0x20000u, 0x22000u, 0x24000u, &slot) == -EBADMSG);
            CHECK(memcmp(&dpb, &snap, sizeof(dpb)) == 0);
            dsl.mmco[0].arg1 = 0u; dsl.mmco[0].arg2 = 0x80000000u;
            CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &dsps, &dsl, 1u, 0x20000u, 0x22000u, 0x24000u, &slot) == -EBADMSG);

            /* MMCO=6 then MMCO=5 rejected; atomic rollback when MMCO=5 followed by failing MMCO=6. */
            dsl.mmco_count = 2u;
            dsl.mmco[0].opcode = 6u; dsl.mmco[0].arg1 = 0u;
            dsl.mmco[1].opcode = 5u; dsl.mmco[1].arg1 = 0u;
            CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &dsps, &dsl, 1u, 0x20000u, 0x22000u, 0x24000u, &slot) == -EBADMSG);
            CHECK(memcmp(&dpb, &snap, sizeof(dpb)) == 0);
            dsl.mmco[0].opcode = 5u; dsl.mmco[1].opcode = 6u; dsl.mmco[1].arg1 = 0u;
            CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &dsps, &dsl, 1u, 0x20000u, 0x22000u, 0x24000u, &slot) == -EBADMSG);
            CHECK(memcmp(&dpb, &snap, sizeof(dpb)) == 0);

            /* Duplicate MMCO=5, duplicate MMCO=6, MMCO=6(1) then shrinking MMCO=4(1), unknown opcode 99. */
            dsl.mmco[0].opcode = 5u; dsl.mmco[1].opcode = 5u;
            CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &dsps, &dsl, 1u, 0x20000u, 0x22000u, 0x24000u, &slot) == -EBADMSG);
            dsl.mmco[0].opcode = 6u; dsl.mmco[0].arg1 = 0u; dsl.mmco[1].opcode = 6u; dsl.mmco[1].arg1 = 0u;
            CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &dsps, &dsl, 1u, 0x20000u, 0x22000u, 0x24000u, &slot) == -EBADMSG);
            dsl.mmco_count = 3u;
            dsl.mmco[0].opcode = 4u; dsl.mmco[0].arg1 = 2u;
            dsl.mmco[1].opcode = 6u; dsl.mmco[1].arg1 = 1u;
            dsl.mmco[2].opcode = 4u; dsl.mmco[2].arg1 = 1u;
            CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &dsps, &dsl, 1u, 0x20000u, 0x22000u, 0x24000u, &slot) == -EBADMSG);
            CHECK(memcmp(&dpb, &snap, sizeof(dpb)) == 0);
            dsl.mmco_count = 1u; dsl.mmco[0].opcode = 99u;
            CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &dsps, &dsl, 1u, 0x20000u, 0x22000u, 0x24000u, &slot) == -EINVAL);

            /* Adaptive mode on full DPB with no eviction must fail (no silent sliding window). */
            CHECK(xring_vpu_h264_dpb_init(&dpb, 2u) == 0);
            memset(&dsl, 0, sizeof(dsl));
            dsl.nal_ref_idc = 3u; dsl.nal_unit_type = 5u; dsl.is_idr = 1u;
            CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &dsps, &dsl, 0u, 0x10000u, 0x12000u, 0x14000u, &slot) == 0);
            dsl.is_idr = 0u; dsl.nal_unit_type = 1u; dsl.frame_num = 1u;
            CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &dsps, &dsl, 1u, 0x20000u, 0x22000u, 0x24000u, &slot) == 0);
            dsl.frame_num = 2u; dsl.adaptive_ref_pic_marking_mode_flag = 1u; dsl.mmco_count = 1u;
            dsl.mmco[0].opcode = 4u; dsl.mmco[0].arg1 = 1u;
            CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &dsps, &dsl, 2u, 0x30000u, 0x32000u, 0x34000u, &slot) == -EBADMSG);

            /* Zero IOVA rejected when storing a reference frame. */
            CHECK(xring_vpu_h264_dpb_init(&dpb, 2u) == 0);
            memset(&dsl, 0, sizeof(dsl));
            dsl.nal_ref_idc = 3u; dsl.nal_unit_type = 5u; dsl.is_idr = 1u;
            CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &dsps, &dsl, 0u, 0u, 0x12000u, 0x14000u, &slot) == -EINVAL);
            CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &dsps, &dsl, 0u, 0x10000u, 0u, 0x14000u, &slot) == -EINVAL);
            CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &dsps, &dsl, 0u, 0x10000u, 0x12000u, 0u, &slot) == -EINVAL);
        }

        /* 10e. POC type 1/2 wrap after MMCO=5 + intervening non-ref frame, and poc_lsb bounds. */
        {
            struct xring_vpu_h264_dpb dpb;
            struct xring_vpu_h264_sps psps;
            struct xring_vpu_h264_pps ppps;
            struct xring_vpu_h264_idr_slice psl;
            uint8_t slot = 0u;
            uint8_t pt;

            for (pt = 1u; pt <= 2u; pt++) {
                memset(&psps, 0, sizeof(psps)); memset(&ppps, 0, sizeof(ppps));
                psps.pic_order_cnt_type = pt;
                psps.max_num_ref_frames = 2u;
                psps.num_ref_frames_in_poc_cycle = 1u;
                psps.offset_for_ref_frame[0] = 2;
                CHECK(xring_vpu_h264_dpb_init(&dpb, 2u) == 0);
                memset(&psl, 0, sizeof(psl));
                psl.nal_ref_idc = 3u; psl.nal_unit_type = 5u; psl.is_idr = 1u;
                CHECK(xring_vpu_h264_dpb_compute_poc(&dpb, &psps, &ppps, &psl) == 0 && psl.top_poc == 0);
                CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &psps, &psl, 0u, 0x10000u, 0x12000u, 0x14000u, &slot) == 0);
                memset(&psl, 0, sizeof(psl));
                psl.nal_ref_idc = 2u; psl.nal_unit_type = 1u; psl.frame_num = 1u;
                psl.adaptive_ref_pic_marking_mode_flag = 1u; psl.mmco_count = 1u; psl.mmco[0].opcode = 5u;
                CHECK(xring_vpu_h264_dpb_compute_poc(&dpb, &psps, &ppps, &psl) == 0 && psl.top_poc == 2);
                CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &psps, &psl, 1u, 0x20000u, 0x22000u, 0x24000u, &slot) == 0);
                memset(&psl, 0, sizeof(psl));
                psl.nal_ref_idc = 0u; psl.nal_unit_type = 1u; psl.frame_num = 1u;
                CHECK(xring_vpu_h264_dpb_compute_poc(&dpb, &psps, &ppps, &psl) == 0);
                CHECK(xring_vpu_h264_dpb_mark_after_decode(&dpb, &psps, &psl, 0u, 0x30000u, 0x32000u, 0x34000u, &slot) == 0);
                memset(&psl, 0, sizeof(psl));
                psl.nal_ref_idc = 2u; psl.nal_unit_type = 1u; psl.frame_num = 0u;
                CHECK(xring_vpu_h264_dpb_compute_poc(&dpb, &psps, &ppps, &psl) == 0 && psl.top_poc == 32);
            }
            memset(&psps, 0, sizeof(psps)); memset(&ppps, 0, sizeof(ppps)); memset(&psl, 0, sizeof(psl));
            psps.pic_order_cnt_type = 0u; psps.log2_max_pic_order_cnt_lsb_minus4 = 0u; /* max=16 */
            psl.nal_ref_idc = 3u; psl.nal_unit_type = 5u; psl.is_idr = 1u; psl.pic_order_cnt_lsb = 16u;
            CHECK(xring_vpu_h264_dpb_init(&dpb, 2u) == 0);
            CHECK(xring_vpu_h264_dpb_compute_poc(&dpb, &psps, &ppps, &psl) == -EINVAL);
            psl.pic_order_cnt_lsb = 0u; psl.frame_num = 16u;
            CHECK(xring_vpu_h264_dpb_compute_poc(&dpb, &psps, &ppps, &psl) == -EINVAL);
        }

        /* 10f. Non-IDR mid-stream SPS switch rejected; mid-stream IDR allowed; PPS switch aggregates flags. */
        {
            struct ut_p2_sps_cfg s0 = sc, s1 = sc;
            struct ut_p2_pps_cfg p0 = pc, p1 = pc;
            struct ut_p2_slice_cfg f0, f1;
            s0.sps_id = 0u; s0.poc_type = 2u;
            s1.sps_id = 1u; s1.poc_type = 0u;
            p0.pps_id = 0u; p0.sps_id = 0u; p0.cabac = 0u; p0.emit_high_ext = 0u;
            p1.pps_id = 1u; p1.sps_id = 1u; p1.cabac = 1u; p1.emit_high_ext = 1u; p1.trans8x8 = 1u;
            memset(&f0, 0, sizeof(f0));
            f0.nal_ref_idc = 3u; f0.nal_unit_type = 5u; f0.slice_type = 7u; f0.pps_id = 0u; f0.poc_type = 2u;
            f1 = f0; f1.nal_unit_type = 1u; f1.slice_type = 0u; f1.pps_id = 1u; f1.frame_num = 1u;
            f1.poc_type = 0u; f1.poc_lsb = 2u; f1.cabac = 1u;
            pos = ut_p2_emit_sps(strm, 0u, sizeof(strm), &s0);
            pos = ut_p2_emit_sps(strm, pos, sizeof(strm), &s1);
            pos = ut_p2_emit_pps(strm, pos, sizeof(strm), &p0);
            pos = ut_p2_emit_pps(strm, pos, sizeof(strm), &p1);
            pos = ut_p2_emit_slice(strm, pos, sizeof(strm), &f0);
            pos = ut_p2_emit_slice(strm, pos, sizeof(strm), &f1);
            CHECK(xring_vpu_h264_parse_stream_frames(strm, pos, farr, 4u, &cnt) == -ENOTSUP);

            /* Mid-stream IDR with new SPS 1 allowed. */
            f1.nal_unit_type = 5u; f1.slice_type = 7u; f1.frame_num = 0u; f1.poc_lsb = 0u; f1.idr_pic_id = 1u;
            pos = ut_p2_emit_sps(strm, 0u, sizeof(strm), &s0);
            pos = ut_p2_emit_sps(strm, pos, sizeof(strm), &s1);
            pos = ut_p2_emit_pps(strm, pos, sizeof(strm), &p0);
            pos = ut_p2_emit_pps(strm, pos, sizeof(strm), &p1);
            pos = ut_p2_emit_slice(strm, pos, sizeof(strm), &f0);
            pos = ut_p2_emit_slice(strm, pos, sizeof(strm), &f1);
            CHECK(xring_vpu_h264_parse_stream_frames(strm, pos, farr, 4u, &cnt) == 0 && cnt == 2u);

            /* Same SPS 0, frame 0 uses CAVLC PPS 0, frame 1 uses High CABAC+8x8+CQM PPS 1 -> stream flags OR'd. */
            p1.sps_id = 0u; p1.pic_scaling_present = 1u; p1.pic_list0_custom = 1u;
            f1.nal_unit_type = 1u; f1.slice_type = 0u; f1.frame_num = 1u; f1.poc_type = 2u; f1.cabac = 1u;
            pos = ut_p2_emit_sps(strm, 0u, sizeof(strm), &s0);
            pos = ut_p2_emit_pps(strm, pos, sizeof(strm), &p0);
            pos = ut_p2_emit_pps(strm, pos, sizeof(strm), &p1);
            pos = ut_p2_emit_slice(strm, pos, sizeof(strm), &f0);
            pos = ut_p2_emit_slice(strm, pos, sizeof(strm), &f1);
            {
                struct xring_vpu_h264_mock_vdec mv;
                struct xring_vpu_dev_ops mdev;
                struct xring_vpu_dmabuf_ops mdma;
                xring_vpu_read_status_fn msfn = NULL;
                void *msctx = NULL;
                struct xring_vpu_h264_decode_opts sopts;
                uint8_t *nv12_buf = NULL;
                size_t nv12_len = 0u;
                memset(&sopts, 0, sizeof(sopts));
                sopts.pp0_stride_align = 16u;
                sopts.max_frames = 2u;
                sopts.dev_ops = &mdev;
                sopts.read_status_fn = msfn;
                sopts.status_ctx = msctx;
                sopts.dmabuf_ops = &mdma;
                CHECK(xring_vpu_h264_mock_vdec_init(&mv) == 0);
                xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
                sopts.read_status_fn = msfn;
                sopts.status_ctx = msctx;
                CHECK(xring_vpu_h264_decode_stream(strm, pos, &sopts,
                                                   &nv12_buf, &nv12_len, sres) == 0);
                CHECK(nv12_buf != NULL && nv12_len == 6144u * 2u);
                CHECK(sres->frames_decoded == 2u);
                CHECK(sres->cabac_enabled && sres->trans8x8_enabled &&
                      sres->scaling_list_enabled && sres->enable_dmv_and_poc);
                CHECK(mv.alloc_count == mv.free_count);
                free(nv12_buf);
                xring_vpu_h264_mock_vdec_destroy(&mv);
            }
        }

        /* 10g. Progressive P l0_default_active_minus1=31 rejected; Baseline/Main has_high_ext rejected. */
        {
            struct ut_p2_sps_cfg sb = sc;
            struct ut_p2_pps_cfg pb = pc;
            struct ut_p2_slice_cfg f0, f1;
            pb.num_ref_l0_minus1 = 31u; pb.weighted_pred = 0u;
            memset(&f0, 0, sizeof(f0));
            f0.nal_ref_idc = 3u; f0.nal_unit_type = 5u; f0.slice_type = 7u; f0.cabac = 1u;
            f1 = f0; f1.nal_unit_type = 1u; f1.slice_type = 0u; f1.frame_num = 1u; f1.poc_lsb = 2u;
            pos = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sb);
            pos = ut_p2_emit_pps(strm, pos, sizeof(strm), &pb);
            pos = ut_p2_emit_slice(strm, pos, sizeof(strm), &f0);
            pos = ut_p2_emit_slice(strm, pos, sizeof(strm), &f1);
            CHECK(xring_vpu_h264_parse_stream_frames(strm, pos, farr, 4u, &cnt) == -EBADMSG);

            sb.profile_idc = 66u;
            memset(&pb, 0, sizeof(pb));
            pb.emit_high_ext = 1u; pb.second_chroma_qp_off = 7;
            f0.cabac = 0u;
            pos = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sb);
            pos = ut_p2_emit_pps(strm, pos, sizeof(strm), &pb);
            pos = ut_p2_emit_slice(strm, pos, sizeof(strm), &f0);
            CHECK(xring_vpu_h264_parse_idr_frame(strm, pos, fr) == -ENOTSUP);
            sb.profile_idc = 77u;
            pos = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sb);
            pos = ut_p2_emit_pps(strm, pos, sizeof(strm), &pb);
            pos = ut_p2_emit_slice(strm, pos, sizeof(strm), &f0);
            CHECK(xring_vpu_h264_parse_idr_frame(strm, pos, fr) == -ENOTSUP);
        }

        /* 10h. build_frame_regs range guards, slice_type consistency, CAVLC non-zero QTABLE, strerror. */
        {
            struct xring_vpu_h264_buf_layout lay;
            struct xring_vpu_h264_hw_bufs hb;
            struct xring_vpu_h264_reg_image ri;
            struct xring_vpu_h264_idr_frame badf;
            memset(&pc, 0, sizeof(pc));
            sc.profile_idc = 66u; sc.max_num_ref_frames = 1u;
            sl0.cabac = 0u;
            pos = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
            pos = ut_p2_emit_pps(strm, pos, sizeof(strm), &pc);
            pos = ut_p2_emit_slice(strm, pos, sizeof(strm), &sl0);
            CHECK(xring_vpu_h264_parse_idr_frame(strm, pos, fr) == 0);
            CHECK(xring_vpu_h264_calc_buf_layout(fr, 16u, &lay) == 0);
            memset(&hb, 0, sizeof(hb));
            hb.stream_iova = 0x10000u; hb.stream_buf_size = lay.stream_buf_bytes;
            hb.stream_len_bytes = (uint32_t)fr->slice.nal_total_len;
            hb.recon_y_iova = 0x20000u; hb.recon_c_iova = 0x20000u + lay.recon_c_offset;
            hb.recon_y_bytes = lay.recon_y_bytes; hb.recon_c_bytes = lay.recon_c_bytes;
            hb.dmv_iova = 0x30000u; hb.dmv_bytes = lay.dmv_bytes;
            hb.aux_qtable_iova = 0x40000u; hb.aux_bytes = lay.aux_total_bytes;
            hb.diff_mv_iova = 0x50000u; hb.diff_mv_bytes = lay.diff_mv_bytes;
            hb.strm_status_iova = 0x60000u; hb.strm_status_bytes = lay.strm_status_bytes;
            hb.qp_out_iova = 0x70000u; hb.qp_out_bytes = lay.qp_out_bytes;
            hb.pp0_lanczos_iova = 0x80000u; hb.pp0_lanczos_bytes = lay.pp0_lanczos_bytes;
            hb.pp0_y_iova = 0x90000u; hb.pp0_c_iova = 0x90000u + lay.pp0_c_offset;
            hb.pp0_y_bytes = lay.pp0_y_bytes; hb.pp0_c_bytes = lay.pp0_c_bytes;
            hb.pp0_ystride = lay.pp0_ystride; hb.pp0_cstride = lay.pp0_cstride;

            badf = *fr; badf.sps.log2_max_frame_num_minus4 = 13u;
            CHECK(xring_vpu_h264_build_frame_regs(&badf, &hb, NULL, &ri) == -EINVAL);
            badf = *fr; badf.sps.max_num_ref_frames = 17u;
            CHECK(xring_vpu_h264_build_frame_regs(&badf, &hb, NULL, &ri) == -EINVAL);
            badf = *fr; badf.pps.pic_init_qp_minus26 = -27;
            CHECK(xring_vpu_h264_build_frame_regs(&badf, &hb, NULL, &ri) == -EINVAL);
            badf = *fr; badf.slice.nal_unit_type = 1u; badf.slice.is_idr = 0u;
            badf.slice.slice_type = 0u; badf.slice.is_p_slice = 0u;
            CHECK(xring_vpu_h264_build_frame_regs(&badf, &hb, NULL, &ri) == -EINVAL);

            CHECK(strcmp(xring_vpu_strerror(-ENOTSUP), "unknown error") != 0);
            CHECK(strcmp(xring_vpu_strerror(-E2BIG), "unknown error") != 0);
            CHECK(strcmp(xring_vpu_strerror(-EFAULT), "unknown error") != 0);

            /* CAVLC mock audit rejects non-zero byte in QTABLE+0x000..0xE5F. */
            {
                struct xring_vpu_h264_mock_vdec mv;
                struct xring_vpu_dev_ops mdev;
                struct xring_vpu_dmabuf_ops mdma;
                xring_vpu_read_status_fn msfn = NULL;
                void *msctx = NULL;
                void *dh = NULL;
                struct xring_vpu_dmabuf cb[9];
                uint32_t m_vcmd[XRING_VPU_VDEC_SLOT_BYTES / 4u];
                size_t m_wc = 0u;
                struct xring_vpu_vcmd_exchange_param ex;
                uint16_t rel_id;
                int mfd;
                uint32_t bi;
                memset(cb, 0, sizeof(cb));
                CHECK(xring_vpu_h264_mock_vdec_init(&mv) == 0);
                xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
                mfd = mdev.open_fn(mdev.user_ctx, "/dev/mock_vdec");
                CHECK(mfd >= 0 && mdma.open_ctx_fn(mdma.user_ctx, NULL, NULL, &dh) == 0);
                CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.stream_buf_bytes, 0u, &cb[0]) == 0);
                CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.recon_total_bytes, 0u, &cb[1]) == 0);
                CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.dmv_bytes, 0u, &cb[2]) == 0);
                CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.aux_total_bytes, 0u, &cb[3]) == 0);
                CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.diff_mv_bytes, 0u, &cb[4]) == 0);
                CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.strm_status_bytes, 0u, &cb[5]) == 0);
                CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.qp_out_bytes, 0u, &cb[6]) == 0);
                CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.pp0_lanczos_bytes, 0u, &cb[7]) == 0);
                CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, lay.pp0_total_bytes, 0u, &cb[8]) == 0);
                memcpy(cb[0].cpu_va, strm + fr->slice.nal_sc_offset, fr->slice.nal_total_len);
                memset(cb[3].cpu_va, 0, lay.aux_total_bytes);
                ((uint8_t *)cb[3].cpu_va)[0] = 90u;
                hb.stream_iova = cb[0].iova; hb.recon_y_iova = cb[1].iova;
                hb.recon_c_iova = cb[1].iova + lay.recon_c_offset; hb.dmv_iova = cb[2].iova;
                hb.aux_qtable_iova = cb[3].iova; hb.diff_mv_iova = cb[4].iova;
                hb.strm_status_iova = cb[5].iova; hb.qp_out_iova = cb[6].iova;
                hb.pp0_lanczos_iova = cb[7].iova; hb.pp0_y_iova = cb[8].iova;
                hb.pp0_c_iova = cb[8].iova + lay.pp0_c_offset;
                CHECK(xring_vpu_h264_build_idr_regs(fr, &hb, &ri) == 0);
                memset(&ex, 0, sizeof(ex));
                CHECK(mdev.ioctl_fn(mdev.user_ctx, mfd, XRING_VPU_IOC_RESERVE_CMDBUF, &ex) == 0);
                CHECK(xring_vpu_h264_build_idr_vcmd(&ri, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                                    mv.status_pool_base_iova +
                                                        (uint64_t)ex.cmdbuf_id * XRING_VPU_VDEC_SLOT_BYTES,
                                                    m_vcmd, sizeof(m_vcmd) / sizeof(m_vcmd[0]), &m_wc) == 0);
                CHECK(mdev.write_cmdbuf_fn(mdev.user_ctx, mfd, ex.cmdbuf_id, m_vcmd, m_wc) == 0);
                ex.cmdbuf_size = (uint16_t)(m_wc * 4u); ex.has_end_cmd = 1u;
                CHECK(mdev.ioctl_fn(mdev.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) == -EINVAL);
                rel_id = ex.cmdbuf_id;
                CHECK(mdev.ioctl_fn(mdev.user_ctx, mfd, XRING_VPU_IOC_RELEASE_CMDBUF, &rel_id) == 0);
                for (bi = 9u; bi > 0u; bi--)
                    mdma.unmap_and_free_fn(mdma.user_ctx, dh, &cb[bi - 1u]);
                mdma.close_ctx_fn(mdma.user_ctx, dh);
                CHECK(mdev.close_fn(mdev.user_ctx, mfd) == 0);
                CHECK(mv.alloc_count == 9u && mv.free_count == 9u);
                xring_vpu_h264_mock_vdec_destroy(&mv);
            }
        }
    }

    free(sres);
    free(farr);
    free(fr);
}

struct hevc_ut_bw {
    uint8_t *buf;
    size_t   cap;
    size_t   bit_pos;
};

static void hevc_ut_bw_init(struct hevc_ut_bw *bw, uint8_t *buf, size_t cap)
{
    bw->buf = buf;
    bw->cap = cap;
    bw->bit_pos = 0u;
    memset(buf, 0, cap);
}

static void hevc_ut_bw_bits(struct hevc_ut_bw *bw, uint32_t v, uint32_t n)
{
    uint32_t i;
    for (i = 0u; i < n; i++) {
        uint32_t bit = (v >> (n - 1u - i)) & 1u;
        size_t bi = bw->bit_pos >> 3;
        uint32_t bo = (uint32_t)(bw->bit_pos & 7u);
        if (bi < bw->cap && bit)
            bw->buf[bi] |= (uint8_t)(1u << (7u - bo));
        bw->bit_pos++;
    }
}

static void hevc_ut_bw_ue(struct hevc_ut_bw *bw, uint32_t v)
{
    uint64_t code = (uint64_t)v + 1u;
    uint64_t t = code;
    uint32_t len = 0u;
    while (t > 1u) { t >>= 1; len++; }
    if (len > 0u) hevc_ut_bw_bits(bw, 0u, len);
    hevc_ut_bw_bits(bw, (uint32_t)code, len + 1u);
}

static void hevc_ut_bw_se(struct hevc_ut_bw *bw, int32_t v)
{
    uint32_t code = (v <= 0) ? (uint32_t)(-(int64_t)v * 2) : (uint32_t)((int64_t)v * 2 - 1);
    hevc_ut_bw_ue(bw, code);
}

static void hevc_ut_bw_trail(struct hevc_ut_bw *bw)
{
    uint32_t rem;
    hevc_ut_bw_bits(bw, 1u, 1u);
    rem = (uint32_t)((8u - (bw->bit_pos & 7u)) & 7u);
    if (rem > 0u) hevc_ut_bw_bits(bw, 0u, rem);
}

static void hevc_ut_bw_ptl(struct hevc_ut_bw *bw, uint8_t pspace, uint8_t prof,
                           uint8_t prog, uint8_t inter, uint8_t lvl)
{
    hevc_ut_bw_bits(bw, pspace, 2u);
    hevc_ut_bw_bits(bw, 0u, 1u);
    hevc_ut_bw_bits(bw, prof, 5u);
    hevc_ut_bw_bits(bw, 1u << (31u - (prof & 31u)), 32u);
    hevc_ut_bw_bits(bw, prog, 1u);
    hevc_ut_bw_bits(bw, inter, 1u);
    hevc_ut_bw_bits(bw, 0u, 2u);
    hevc_ut_bw_bits(bw, 0u, 24u);
    hevc_ut_bw_bits(bw, 0u, 20u);
    hevc_ut_bw_bits(bw, lvl, 8u);
}

static size_t hevc_ut_append_nal(uint8_t *dst, size_t pos, uint8_t nt, uint8_t layer,
                                 uint8_t tid_p1, const uint8_t *rbsp, size_t rlen, bool escape)
{
    size_t i;
    uint32_t zeros = 0u;
    dst[pos++] = 0u; dst[pos++] = 0u; dst[pos++] = 0u; dst[pos++] = 1u;
    dst[pos++] = (uint8_t)(((nt & 0x3Fu) << 1) | ((layer >> 5) & 1u));
    dst[pos++] = (uint8_t)(((layer & 0x1Fu) << 3) | (tid_p1 & 7u));
    for (i = 0u; i < rlen; i++) {
        uint8_t b = rbsp[i];
        if (escape && zeros == 2u && b <= 3u) {
            dst[pos++] = 3u;
            zeros = 0u;
        }
        dst[pos++] = b;
        zeros = (b == 0u) ? (zeros + 1u) : 0u;
    }
    return pos;
}

struct hevc_ut_custom_cfg {
    uint8_t  vps_prof;
    uint8_t  sps_prof;
    uint8_t  pspace;
    uint8_t  prog;
    uint8_t  inter;
    uint8_t  chroma;
    uint32_t w;
    uint32_t h;
    uint8_t  bd_l_m8;
    uint8_t  bd_c_m8;
    uint8_t  poc_m4;
    uint32_t max_dpb_m1;
    uint32_t max_reord;
    uint8_t  scaling_en;
    uint8_t  pcm_en;
    uint8_t  vui_field_seq;
    uint8_t  out_flag_present;
    int8_t   init_qp_m26;
    int8_t   cb_qp_off;
    int8_t   cr_qp_off;
    uint8_t  tiles_en;
    uint32_t tile_cols_m1;
    uint32_t tile_rows_m1;
    uint8_t  tile_uniform;
    uint32_t tile_cw0_m1;
    uint8_t  deblock_ctrl;
    int8_t   beta_div2;
    int8_t   tc_div2;
    uint8_t  pps_sl_present;
    uint8_t  nal_type;
    uint8_t  tid_p1;
    uint8_t  layer_id;
    uint8_t  first_slice;
    uint8_t  slice_type;
    uint32_t poc_lsb;
    bool     include_vps;
    bool     add_st_rps_sps;
    bool     add_lt_rps_sps;
    uint32_t slice_lt_pics;
    uint32_t slice_lt_msb_cycle;
    bool     empty_payload;
    bool     insert_vps_bad_rsv;
    uint8_t  vps_max_layers_m1;
    uint8_t  vps_sub_layers_m1;
    uint8_t  vps_nesting;
    bool     append_second_p;
    bool     append_third_b;
};

static void hevc_ut_cfg_default(struct hevc_ut_custom_cfg *c)
{
    memset(c, 0, sizeof(*c));
    c->vps_prof = 1u;
    c->sps_prof = 1u;
    c->prog = 1u;
    c->chroma = 1u;
    c->w = 64u;
    c->h = 64u;
    c->poc_m4 = 4u;
    c->max_dpb_m1 = 2u;
    c->tile_uniform = 1u;
    c->nal_type = XRING_VPU_HEVC_NAL_IDR_N_LP;
    c->tid_p1 = 1u;
    c->first_slice = 1u;
    c->slice_type = XRING_VPU_HEVC_SLICE_TYPE_I;
    c->include_vps = true;
    c->vps_nesting = 1u;
}

static size_t hevc_ut_build_custom(const struct hevc_ut_custom_cfg *c, uint8_t *out)
{
    uint8_t r[256];
    struct hevc_ut_bw bw;
    size_t pos = 0u;

    if (c->include_vps) {
        hevc_ut_bw_init(&bw, r, sizeof(r));
        hevc_ut_bw_bits(&bw, 0u, 4u);
        hevc_ut_bw_bits(&bw, 1u, 1u);
        hevc_ut_bw_bits(&bw, 1u, 1u);
        hevc_ut_bw_bits(&bw, c->vps_max_layers_m1, 6u);
        hevc_ut_bw_bits(&bw, c->vps_sub_layers_m1, 3u);
        hevc_ut_bw_bits(&bw, c->vps_nesting, 1u);
        hevc_ut_bw_bits(&bw, c->insert_vps_bad_rsv ? 0xFFFEu : 0xFFFFu, 16u);
        hevc_ut_bw_ptl(&bw, c->pspace, c->vps_prof, c->prog, c->inter, 30u);
        hevc_ut_bw_bits(&bw, 0u, 1u);
        hevc_ut_bw_ue(&bw, c->max_dpb_m1);
        hevc_ut_bw_ue(&bw, c->max_reord);
        hevc_ut_bw_ue(&bw, 0u);
        hevc_ut_bw_bits(&bw, 0u, 6u);
        hevc_ut_bw_ue(&bw, 0u);
        hevc_ut_bw_bits(&bw, 0u, 1u);
        hevc_ut_bw_bits(&bw, 0u, 1u);
        hevc_ut_bw_trail(&bw);
        pos = hevc_ut_append_nal(out, pos, XRING_VPU_HEVC_NAL_VPS, 0u, 1u, r, bw.bit_pos >> 3, true);
    }

    /* SPS */
    hevc_ut_bw_init(&bw, r, sizeof(r));
    hevc_ut_bw_bits(&bw, 0u, 4u);
    hevc_ut_bw_bits(&bw, 0u, 3u);
    hevc_ut_bw_bits(&bw, 1u, 1u);
    hevc_ut_bw_ptl(&bw, c->pspace, c->sps_prof, c->prog, c->inter, 30u);
    hevc_ut_bw_ue(&bw, 0u);
    hevc_ut_bw_ue(&bw, c->chroma);
    if (c->chroma == 3u)
        hevc_ut_bw_bits(&bw, 0u, 1u);
    hevc_ut_bw_ue(&bw, c->w);
    hevc_ut_bw_ue(&bw, c->h);
    hevc_ut_bw_bits(&bw, 0u, 1u); /* no conformance crop */
    hevc_ut_bw_ue(&bw, c->bd_l_m8);
    hevc_ut_bw_ue(&bw, c->bd_c_m8);
    hevc_ut_bw_ue(&bw, c->poc_m4);
    hevc_ut_bw_bits(&bw, 0u, 1u);
    hevc_ut_bw_ue(&bw, c->max_dpb_m1);
    hevc_ut_bw_ue(&bw, c->max_reord);
    hevc_ut_bw_ue(&bw, 0u);
    hevc_ut_bw_ue(&bw, 0u); /* min_cb = 8 */
    hevc_ut_bw_ue(&bw, 3u); /* max_cb = 64 */
    hevc_ut_bw_ue(&bw, 0u); /* min_tb = 4 */
    hevc_ut_bw_ue(&bw, 3u); /* max_tb = 32 */
    hevc_ut_bw_ue(&bw, 0u);
    hevc_ut_bw_ue(&bw, 0u);
    hevc_ut_bw_bits(&bw, c->scaling_en, 1u);
    if (c->scaling_en)
        hevc_ut_bw_bits(&bw, 0u, 1u); /* default scaling list */
    hevc_ut_bw_bits(&bw, 0u, 1u); /* amp */
    hevc_ut_bw_bits(&bw, 1u, 1u); /* sao */
    hevc_ut_bw_bits(&bw, c->pcm_en, 1u);
    if (c->pcm_en) {
        hevc_ut_bw_bits(&bw, 7u, 4u); /* pcm_bd_l = 8 */
        hevc_ut_bw_bits(&bw, 7u, 4u); /* pcm_bd_c = 8 */
        hevc_ut_bw_ue(&bw, 0u);       /* min_pcm = 8 (3) */
        hevc_ut_bw_ue(&bw, 2u);       /* max_pcm = 32 (5) */
        hevc_ut_bw_bits(&bw, 1u, 1u); /* pcm_lf_disabled */
    }
    if (c->add_st_rps_sps) {
        hevc_ut_bw_ue(&bw, 2u); /* 2 ST-RPS sets (2nd uses inter prediction!) */
        /* RPS[0]: 1 neg pic (-1, used=1), 0 pos */
        hevc_ut_bw_ue(&bw, 1u);
        hevc_ut_bw_ue(&bw, 0u);
        hevc_ut_bw_ue(&bw, 0u);
        hevc_ut_bw_bits(&bw, 1u, 1u);
        /* RPS[1]: inter_pred=1, delta_rps=-1, keep prev[0] (-2) + curr (-1) */
        hevc_ut_bw_bits(&bw, 1u, 1u);
        hevc_ut_bw_bits(&bw, 1u, 1u);
        hevc_ut_bw_ue(&bw, 0u);
        hevc_ut_bw_bits(&bw, 1u, 1u); /* j=0 used */
        hevc_ut_bw_bits(&bw, 1u, 1u); /* j=1 (curr) used */
    } else {
        hevc_ut_bw_ue(&bw, 0u);
    }
    hevc_ut_bw_bits(&bw, c->add_lt_rps_sps ? 1u : 0u, 1u);
    if (c->add_lt_rps_sps)
        hevc_ut_bw_ue(&bw, 0u);
    hevc_ut_bw_bits(&bw, 1u, 1u); /* sps_temporal_mvp_enabled = 1 */
    hevc_ut_bw_bits(&bw, 1u, 1u); /* strong_intra_smoothing */
    hevc_ut_bw_bits(&bw, c->vui_field_seq ? 1u : 0u, 1u);
    if (c->vui_field_seq) {
        hevc_ut_bw_bits(&bw, 0u, 1u); /* aspect */
        hevc_ut_bw_bits(&bw, 0u, 1u); /* overscan */
        hevc_ut_bw_bits(&bw, 0u, 1u); /* video_signal */
        hevc_ut_bw_bits(&bw, 0u, 1u); /* chroma_loc */
        hevc_ut_bw_bits(&bw, 0u, 1u); /* neutral */
        hevc_ut_bw_bits(&bw, 1u, 1u); /* field_seq_flag = 1 */
    }
    hevc_ut_bw_bits(&bw, 0u, 1u);
    hevc_ut_bw_trail(&bw);
    pos = hevc_ut_append_nal(out, pos, XRING_VPU_HEVC_NAL_SPS, 0u, 1u, r, bw.bit_pos >> 3, true);

    /* PPS */
    hevc_ut_bw_init(&bw, r, sizeof(r));
    hevc_ut_bw_ue(&bw, 0u);
    hevc_ut_bw_ue(&bw, 0u);
    hevc_ut_bw_bits(&bw, 0u, 1u);
    hevc_ut_bw_bits(&bw, c->out_flag_present, 1u);
    hevc_ut_bw_bits(&bw, 0u, 3u);
    hevc_ut_bw_bits(&bw, 1u, 1u);
    hevc_ut_bw_bits(&bw, 0u, 1u);
    hevc_ut_bw_ue(&bw, 0u);
    hevc_ut_bw_ue(&bw, 0u);
    hevc_ut_bw_se(&bw, c->init_qp_m26);
    hevc_ut_bw_bits(&bw, 0u, 1u);
    hevc_ut_bw_bits(&bw, 0u, 1u);
    hevc_ut_bw_bits(&bw, 0u, 1u);
    hevc_ut_bw_se(&bw, c->cb_qp_off);
    hevc_ut_bw_se(&bw, c->cr_qp_off);
    hevc_ut_bw_bits(&bw, 0u, 1u);
    hevc_ut_bw_bits(&bw, 0u, 1u);
    hevc_ut_bw_bits(&bw, 0u, 1u);
    hevc_ut_bw_bits(&bw, 0u, 1u);
    hevc_ut_bw_bits(&bw, c->tiles_en, 1u);
    hevc_ut_bw_bits(&bw, 0u, 1u);
    if (c->tiles_en) {
        uint32_t ti;
        hevc_ut_bw_ue(&bw, c->tile_cols_m1);
        hevc_ut_bw_ue(&bw, c->tile_rows_m1);
        hevc_ut_bw_bits(&bw, c->tile_uniform, 1u);
        if (!c->tile_uniform) {
            for (ti = 0u; ti < c->tile_cols_m1; ti++)
                hevc_ut_bw_ue(&bw, c->tile_cw0_m1);
            for (ti = 0u; ti < c->tile_rows_m1; ti++)
                hevc_ut_bw_ue(&bw, 0u);
        }
        hevc_ut_bw_bits(&bw, 1u, 1u);
    }
    hevc_ut_bw_bits(&bw, 1u, 1u);
    hevc_ut_bw_bits(&bw, c->deblock_ctrl, 1u);
    if (c->deblock_ctrl) {
        hevc_ut_bw_bits(&bw, 0u, 1u);
        hevc_ut_bw_bits(&bw, 0u, 1u);
        hevc_ut_bw_se(&bw, c->beta_div2);
        hevc_ut_bw_se(&bw, c->tc_div2);
    }
    hevc_ut_bw_bits(&bw, c->pps_sl_present, 1u);
    if (c->pps_sl_present) {
        uint32_t sid, mid;
        for (sid = 0u; sid < 4u; sid++) {
            uint32_t step = (sid == 3u) ? 3u : 1u;
            for (mid = 0u; mid < 6u; mid += step) {
                hevc_ut_bw_bits(&bw, 0u, 1u);
                hevc_ut_bw_ue(&bw, 0u);
            }
        }
    }
    hevc_ut_bw_bits(&bw, 0u, 1u);
    hevc_ut_bw_ue(&bw, 0u);
    hevc_ut_bw_bits(&bw, 0u, 1u);
    hevc_ut_bw_bits(&bw, 0u, 1u);
    hevc_ut_bw_trail(&bw);
    pos = hevc_ut_append_nal(out, pos, XRING_VPU_HEVC_NAL_PPS, 0u, 1u, r, bw.bit_pos >> 3, true);

    /* Primary VCL slice */
    hevc_ut_bw_init(&bw, r, sizeof(r));
    hevc_ut_bw_bits(&bw, c->first_slice, 1u);
    if (c->nal_type >= 16u && c->nal_type <= 23u)
        hevc_ut_bw_bits(&bw, 0u, 1u);
    hevc_ut_bw_ue(&bw, 0u);
    if (!c->first_slice) {
        uint32_t cw = (c->w + 63u) / 64u;
        uint32_t ch = (c->h + 63u) / 64u;
        uint32_t n = cw * ch;
        uint32_t ab = 0u, cur = 1u;
        while (cur < n) { cur <<= 1; ab++; }
        if (ab > 0u) hevc_ut_bw_bits(&bw, 1u, ab);
    }
    hevc_ut_bw_ue(&bw, c->slice_type);
    if (c->out_flag_present)
        hevc_ut_bw_bits(&bw, 1u, 1u);
    if (c->nal_type != XRING_VPU_HEVC_NAL_IDR_W_RADL &&
        c->nal_type != XRING_VPU_HEVC_NAL_IDR_N_LP) {
        hevc_ut_bw_bits(&bw, c->poc_lsb, (uint32_t)c->poc_m4 + 4u);
        if (c->add_st_rps_sps) {
            hevc_ut_bw_bits(&bw, 1u, 1u); /* st_rps_sps_flag = 1 */
            hevc_ut_bw_bits(&bw, 0u, 1u); /* idx = 0 (2 sets -> 1 bit) */
        } else {
            hevc_ut_bw_bits(&bw, 0u, 1u); /* inline empty ST-RPS */
            hevc_ut_bw_ue(&bw, 0u);
            hevc_ut_bw_ue(&bw, 0u);
        }
        if (c->add_lt_rps_sps) {
            uint32_t li;
            hevc_ut_bw_ue(&bw, c->slice_lt_pics);
            for (li = 0u; li < c->slice_lt_pics; li++) {
                hevc_ut_bw_bits(&bw, li, (uint32_t)c->poc_m4 + 4u);
                hevc_ut_bw_bits(&bw, 1u, 1u);
                if (c->slice_lt_msb_cycle != 0u && li == 0u) {
                    hevc_ut_bw_bits(&bw, 1u, 1u);
                    hevc_ut_bw_ue(&bw, c->slice_lt_msb_cycle);
                } else {
                    hevc_ut_bw_bits(&bw, 0u, 1u);
                }
            }
        }
        hevc_ut_bw_bits(&bw, 1u, 1u); /* slice_temporal_mvp_enabled */
    }
    hevc_ut_bw_bits(&bw, 1u, 1u); /* sao luma */
    hevc_ut_bw_bits(&bw, 1u, 1u); /* sao chroma */
    hevc_ut_bw_se(&bw, 0);        /* slice_qp_delta */
    hevc_ut_bw_bits(&bw, 1u, 1u); /* lf_across_slices */
    hevc_ut_bw_trail(&bw);
    if (!c->empty_payload) {
        hevc_ut_bw_bits(&bw, 0x3Au, 8u);
        hevc_ut_bw_bits(&bw, 0x80u, 8u);
    }
    pos = hevc_ut_append_nal(out, pos, c->nal_type, c->layer_id, c->tid_p1,
                             r, bw.bit_pos >> 3, true);

    if (c->append_second_p) {
        hevc_ut_bw_init(&bw, r, sizeof(r));
        hevc_ut_bw_bits(&bw, 1u, 1u); /* first_slice = 1 */
        hevc_ut_bw_ue(&bw, 0u);       /* pps_id = 0 */
        hevc_ut_bw_ue(&bw, XRING_VPU_HEVC_SLICE_TYPE_P);
        hevc_ut_bw_bits(&bw, 2u, (uint32_t)c->poc_m4 + 4u);
        hevc_ut_bw_bits(&bw, 1u, 1u); /* use SPS RPS */
        hevc_ut_bw_bits(&bw, 0u, 1u); /* idx 0 */
        hevc_ut_bw_bits(&bw, 0u, 1u);
        hevc_ut_bw_trail(&bw);
        hevc_ut_bw_bits(&bw, 0x80u, 8u);
        pos = hevc_ut_append_nal(out, pos, XRING_VPU_HEVC_NAL_TRAIL_R, 0u, 1u,
                                 r, bw.bit_pos >> 3, true);
    }
    if (c->append_third_b) {
        hevc_ut_bw_init(&bw, r, sizeof(r));
        hevc_ut_bw_bits(&bw, 1u, 1u);
        hevc_ut_bw_ue(&bw, 0u);
        hevc_ut_bw_ue(&bw, XRING_VPU_HEVC_SLICE_TYPE_B);
        hevc_ut_bw_bits(&bw, 1u, (uint32_t)c->poc_m4 + 4u);
        hevc_ut_bw_bits(&bw, 1u, 1u);
        hevc_ut_bw_bits(&bw, 1u, 1u); /* idx 1 (inter_pred RPS!) */
        hevc_ut_bw_bits(&bw, 0u, 1u);
        hevc_ut_bw_trail(&bw);
        hevc_ut_bw_bits(&bw, 0x80u, 8u);
        pos = hevc_ut_append_nal(out, pos, XRING_VPU_HEVC_NAL_TRAIL_N, 0u, 1u,
                                 r, bw.bit_pos >> 3, true);
    }
    return pos;
}

struct hevc_fail_alloc_ctx {
    struct xring_vpu_dmabuf_ops inner;
    uint32_t                    call_idx;
    uint32_t                    fail_on;
    uint32_t                    sync_call_idx;
    uint32_t                    sync_fail_on;
};

static int hevc_fa_open(void *u, const char *hp, const char *mp, void **oh)
{
    struct hevc_fail_alloc_ctx *c = (struct hevc_fail_alloc_ctx *)u;
    return c->inner.open_ctx_fn(c->inner.user_ctx, hp, mp, oh);
}
static void hevc_fa_close(void *u, void *h)
{
    struct hevc_fail_alloc_ctx *c = (struct hevc_fail_alloc_ctx *)u;
    c->inner.close_ctx_fn(c->inner.user_ctx, h);
}
static int hevc_fa_alloc(void *u, void *h, size_t sz, uint32_t fl, struct xring_vpu_dmabuf *ob)
{
    struct hevc_fail_alloc_ctx *c = (struct hevc_fail_alloc_ctx *)u;
    c->call_idx++;
    if (c->fail_on != 0u && c->call_idx == c->fail_on)
        return -ENOMEM;
    return c->inner.alloc_and_map_fn(c->inner.user_ctx, h, sz, fl, ob);
}
static int hevc_fa_sync(void *u, void *h, struct xring_vpu_dmabuf *b, uint64_t sf)
{
    struct hevc_fail_alloc_ctx *c = (struct hevc_fail_alloc_ctx *)u;
    c->sync_call_idx++;
    if (c->sync_fail_on != 0u && c->sync_call_idx == c->sync_fail_on)
        return -EIO;
    return c->inner.sync_fn(c->inner.user_ctx, h, b, sf);
}
static void hevc_fa_free(void *u, void *h, struct xring_vpu_dmabuf *b)
{
    struct hevc_fail_alloc_ctx *c = (struct hevc_fail_alloc_ctx *)u;
    c->inner.unmap_and_free_fn(c->inner.user_ctx, h, b);
}

static void *hevc_tsan_worker(void *arg)
{
    uint32_t tid = (uint32_t)(uintptr_t)arg;
    uint8_t sbuf[256];
    size_t slen = 0u;
    uint32_t iter;

    for (iter = 0u; iter < 6u; iter++) {
        bool m10 = ((tid + iter) & 1u) != 0u;
        uint32_t w = (iter % 3u == 0u) ? 64u : ((iter % 3u == 1u) ? 128u : 320u);
        uint32_t h = (iter % 3u == 0u) ? 64u : ((iter % 3u == 1u) ? 128u : 240u);
        uint8_t *pix = NULL;
        size_t plen = 0u;
        struct xring_vpu_hevc_decode_opts opts;
        struct xring_vpu_hevc_decode_result res;

        CHECK(xring_vpu_hevc_synth_test_idr(w, h, m10, sbuf, sizeof(sbuf), &slen) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        opts.out_fmt = (m10 && (iter == 5u)) ? XRING_VPU_HEVC_OUT_NV12 : XRING_VPU_HEVC_OUT_AUTO;
        CHECK(xring_vpu_hevc_decode_frame(sbuf, slen, &opts, &pix, &plen, &res) == 0);
        CHECK(pix != NULL && res.mock_audit_passed && res.dec_rdy_int);
        if (res.out_fmt == XRING_VPU_HEVC_OUT_P010)
            CHECK(res.p010_low6_nonzero == 0u && res.swreg384 == XRING_VPU_HEVC_PP0_SWREG384_P010);
        else
            CHECK(res.swreg384 == XRING_VPU_HEVC_PP0_SWREG384_NV12);
        free(pix);
    }
    return NULL;
}

static void test_hevc_8_10bit_decode(void)
{
    uint8_t s8[512];
    uint8_t s10[512];
    size_t s8_len = 0u;
    size_t s10_len = 0u;
    struct xring_vpu_hevc_frame fr;
    struct xring_vpu_hevc_buf_layout lay;
    struct xring_vpu_hevc_hw_bufs hb;
    struct xring_vpu_hevc_reg_image *ri =
        (struct xring_vpu_hevc_reg_image *)calloc(1u, sizeof(*ri));
    uint32_t vcmd[XRING_VPU_HEVC_VCMD_WORDS + 8u];
    size_t wc = 0u;
    CHECK(ri != NULL);
    if (!ri) return;

    /* HEVC-1: 64x64 Main (8-bit NV12) & Main10 (10-bit P010) full golden register checks + 64-bit IOVA */
    CHECK(xring_vpu_hevc_synth_test_idr(64u, 64u, false, s8, sizeof(s8), &s8_len) == 0);
    CHECK(xring_vpu_hevc_synth_test_idr(64u, 64u, true, s10, sizeof(s10), &s10_len) == 0);
    CHECK(xring_vpu_hevc_synth_test_idr(46u, 64u, false, s8, sizeof(s8), &wc) == -EINVAL);
    CHECK(xring_vpu_hevc_synth_test_idr(65u, 64u, false, s8, sizeof(s8), &wc) == -EINVAL);
    CHECK(xring_vpu_hevc_synth_test_idr(64u, 64u, false, s8, 8u, &wc) == -ENOSPC);

    {
        int pass;
        for (pass = 0; pass < 2; pass++) {
            bool m10 = (pass == 1);
            const uint8_t *buf = m10 ? s10 : s8;
            size_t blen = m10 ? s10_len : s8_len;
            uint64_t hi = UINT64_C(0x1234500000000);
            uint32_t i;

            CHECK(xring_vpu_hevc_parse_frame(buf, blen, &fr) == 0);
            CHECK(fr.has_vps && fr.has_sps && fr.has_pps && fr.has_slice);
            CHECK(fr.sps.general_profile_idc == (m10 ? 2u : 1u));
            CHECK(fr.sps.bit_depth_luma_minus8 == (m10 ? 2u : 0u));
            CHECK(fr.sps.sps_temporal_mvp_enabled_flag == 1u);
            CHECK(fr.slice.is_idr && !fr.slice.is_cra && fr.slice.hdr_skip_bits == 0u);

            CHECK(xring_vpu_hevc_calc_buf_layout(&fr, XRING_VPU_HEVC_OUT_AUTO, 16u, &lay) == 0);
            CHECK(lay.pixel_width_bits == (m10 ? 10u : 8u));
            CHECK(lay.recon_stride_bytes == (m10 ? 384u : 256u));
            CHECK(lay.recon_y_bytes == (m10 ? 6144u : 4096u));
            CHECK(lay.recon_c_bytes == (m10 ? 3072u : 2048u));
            CHECK(lay.recon_total_bytes == (m10 ? 12288u : 8192u));
            CHECK(lay.dmv_bytes == 4096u && lay.misc_total_bytes == 8192u);
            CHECK(lay.pp0_ystride == (m10 ? 128u : 64u));
            CHECK(lay.tight_out_bytes == (m10 ? 12288u : 6144u));

            memset(&hb, 0, sizeof(hb));
            hb.stream_iova = hi + 0x00000u; hb.stream_buf_size = lay.stream_buf_bytes;
            hb.stream_len_bytes = (uint32_t)fr.slice.nal_total_len; hb.stream_start_bit = 0u;
            hb.recon_y_iova = hi + 0x10000u; hb.recon_c_iova = hi + 0x10000u + lay.recon_c_offset;
            hb.recon_y_bytes = lay.recon_y_bytes; hb.recon_c_bytes = lay.recon_c_bytes;
            hb.dmv_iova = hi + 0x20000u; hb.dmv_bytes = lay.dmv_bytes;
            hb.misc_sl_iova = hi + 0x30000u; hb.misc_tile_iova = hi + 0x30400u;
            hb.misc_total_bytes = lay.misc_total_bytes;
            hb.strm_status_iova = hi + 0x40000u; hb.strm_status_bytes = lay.strm_status_bytes;
            hb.qp_out_iova = hi + 0x50000u; hb.qp_out_bytes = lay.qp_out_bytes;
            hb.pp0_lanczos_iova = hi + 0x60000u; hb.pp0_lanczos_bytes = lay.pp0_lanczos_bytes;
            hb.pp0_y_iova = hi + 0x70000u; hb.pp0_c_iova = hi + 0x70000u + lay.pp0_c_offset;
            hb.pp0_y_bytes = lay.pp0_y_bytes; hb.pp0_c_bytes = lay.pp0_c_bytes;
            hb.pp0_ystride = lay.pp0_ystride; hb.pp0_cstride = lay.pp0_cstride;
            hb.out_fmt = XRING_VPU_HEVC_OUT_AUTO;

            CHECK(xring_vpu_hevc_build_frame_regs(&fr, &hb, ri) == 0);
            CHECK(ri->swreg[2] == 0x00003400u);
            CHECK(ri->swreg[3] == 0x6000110Cu);
            CHECK(ri->swreg[4] == 0x00400201u);
            CHECK(ri->swreg[5] == 0x00001000u); /* temporal_mvp MUST be 0 on IDR 19/20! */
            CHECK(ri->swreg[6] == (uint32_t)fr.slice.nal_total_len);
            CHECK(ri->swreg[7] == 0x02420000u);
            CHECK(ri->swreg[8] == (m10 ? 0x000100A0u : 0x00010000u));
            CHECK(ri->swreg[9] == 0x00084000u);
            CHECK(ri->swreg[10] == 0x00021000u);
            CHECK(ri->swreg[12] == 0x00007800u);
            CHECK(ri->swreg[13] == 0x9A005402u);
            CHECK(ri->swreg[20] == 0x00100010u);
            CHECK(ri->swreg[55] == 0x00000001u && ri->swreg[58] == 0x00006210u);
            CHECK(ri->swreg[166] == (uint32_t)(hi >> 32) && ri->swreg[167] == 0x00030400u);
            CHECK(ri->swreg[170] == (uint32_t)(hi >> 32) && ri->swreg[171] == 0x00030000u);
            CHECK(ri->swreg[172] == 0u && ri->swreg[173] == 0u);
            CHECK(ri->swreg[174] == 0u && ri->swreg[175] == 0u);
            CHECK(ri->swreg[258] == 4096u && ri->swreg[259] == 0u);
            CHECK(ri->swreg[265] == 0x04010000u && ri->swreg[267] == 0u);
            CHECK(ri->swreg[275] == 0x84FFFFC0u && ri->swreg[297] == 0x00406000u);
            CHECK(ri->swreg[314] == (m10 ? 0x01800180u : 0x01000100u));
            CHECK(ri->swreg[317] == 0x00001812u);
            CHECK(ri->swreg[318] == 0x85000000u && ri->swreg[319] == 0x85000000u);
            CHECK(ri->swreg[353] == 0x08000001u);
            CHECK(ri->swreg[384] == (m10 ? 0x08040004u : 0x080C0004u));
            CHECK(ri->swreg[391] == (m10 ? 0x00800080u : 0x00400040u));
            CHECK(ri->swreg[393] == 0x00200020u && ri->swreg[394] == 0x00000101u);
            CHECK(ri->swreg[395] == 0x00400040u && ri->swreg[415] == 0x00200020u);
            CHECK(ri->swreg[397] == 0x01000000u && ri->swreg[398] == 0x01000000u);
            for (i = 416u; i < 768u; i++)
                CHECK(ri->swreg[i] == 0u);

            CHECK(xring_vpu_hevc_build_vcmd(ri, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                            UINT64_C(0x101000000), vcmd,
                                            sizeof(vcmd) / sizeof(vcmd[0]), &wc) == 0);
            CHECK(wc == XRING_VPU_HEVC_VCMD_WORDS);
            CHECK(vcmd[XRING_VPU_VDEC_SLICE_CTRL_WORD] == 0u);

            /* Non-16B-aligned slice offset via stream_start_bit (trap ). */
            hb.stream_start_bit = 24u;
            CHECK(xring_vpu_hevc_build_frame_regs(&fr, &hb, ri) == 0);
            CHECK(((ri->swreg[5] >> 25) & 0x7Fu) == 24u);
            CHECK(ri->swreg[6] == (uint32_t)fr.slice.nal_total_len + 3u);
            hb.stream_start_bit = 4u;
            CHECK(xring_vpu_hevc_build_frame_regs(&fr, &hb, ri) == -EINVAL);
            hb.stream_start_bit = 128u;
            CHECK(xring_vpu_hevc_build_frame_regs(&fr, &hb, ri) == -EINVAL);
        }
    }

    /* HEVC-2: Multi-resolution, 2px crop, packed 10-bit stride table, out_fmt & overflow bounds */
    {
        static const uint32_t dims[8][4] = {
            { 48u, 48u, 256u, 384u },
            { 64u, 64u, 256u, 384u },
            { 128u, 128u, 512u, 640u },
            { 320u, 240u, 1280u, 1664u },
            { 854u, 480u, 3456u, 4352u },
            { 1280u, 720u, 5120u, 6400u },
            { 1920u, 1080u, 7680u, 9600u },
            { 3840u, 2160u, 15360u, 19200u },
        };
        uint8_t misc_buf[8192];
        size_t di;
        for (di = 0u; di < 8u; di++) {
            uint8_t sb[256];
            size_t sl = 0u;
            uint32_t w = dims[di][0], h = dims[di][1];
            uint32_t cw = (w + 7u) & ~7u;
            uint32_t ch = (h + 7u) & ~7u;
            uint16_t exp_tw, exp_th;
            if (cw < 64u) cw = 64u;
            if (ch < 64u) ch = 64u;
            exp_tw = (uint16_t)((cw + 63u) / 64u);
            exp_th = (uint16_t)((ch + 63u) / 64u);

            CHECK(xring_vpu_hevc_synth_test_idr(w, h, false, sb, sizeof(sb), &sl) == 0);
            CHECK(xring_vpu_hevc_parse_frame(sb, sl, &fr) == 0);
            CHECK(fr.sps.display_width == w && fr.sps.display_height == h);
            CHECK(xring_vpu_hevc_calc_buf_layout(&fr, XRING_VPU_HEVC_OUT_AUTO, 128u, &lay) == 0);
            CHECK(lay.recon_stride_bytes == dims[di][2]);
            CHECK(xring_vpu_hevc_calc_buf_layout(&fr, XRING_VPU_HEVC_OUT_P010, 16u, &lay) == -ENOTSUP);

            CHECK(xring_vpu_hevc_synth_test_idr(w, h, true, sb, sizeof(sb), &sl) == 0);
            CHECK(xring_vpu_hevc_parse_frame(sb, sl, &fr) == 0);
            CHECK(xring_vpu_hevc_calc_buf_layout(&fr, XRING_VPU_HEVC_OUT_AUTO, 16u, &lay) == 0);
            CHECK(lay.recon_stride_bytes == dims[di][3] && !lay.cut_8bits);
            CHECK(xring_vpu_hevc_calc_buf_layout(&fr, XRING_VPU_HEVC_OUT_NV12, 16u, &lay) == 0);
            CHECK(lay.recon_stride_bytes == dims[di][3] && lay.cut_8bits);

            memset(misc_buf, 0xAA, sizeof(misc_buf));
            CHECK(xring_vpu_hevc_fill_misc_linear(&fr.sps, misc_buf, 0x11FFu) == -ENOSPC);
            CHECK(xring_vpu_hevc_fill_misc_linear(&fr.sps, misc_buf, sizeof(misc_buf)) == 0);
            CHECK((uint16_t)(misc_buf[0x400] | (misc_buf[0x401] << 8)) == exp_tw);
            CHECK((uint16_t)(misc_buf[0x402] | (misc_buf[0x403] << 8)) == exp_th);
            CHECK(misc_buf[0] == 0u && misc_buf[0x3FF] == 0u && misc_buf[0x404] == 0u);
        }
        /* Overflow & invalid layout checks + R2 adversarial direct-struct checks */
        CHECK(xring_vpu_hevc_parse_frame(s8, s8_len, &fr) == 0);
        CHECK(xring_vpu_hevc_calc_buf_layout(&fr, (enum xring_vpu_hevc_out_fmt)9, 16u, &lay) == -EINVAL);
        CHECK(xring_vpu_hevc_calc_buf_layout(&fr, XRING_VPU_HEVC_OUT_AUTO, 12u, &lay) == -EINVAL);
        CHECK(xring_vpu_hevc_calc_buf_layout(&fr, XRING_VPU_HEVC_OUT_AUTO, 4096u, &lay) == -EINVAL);
        fr.sps.log2_min_cb_size = 4u;
        fr.sps.pic_width_in_luma_samples = 72u; /* multiple of 8, NOT 16! */
        CHECK(xring_vpu_hevc_calc_buf_layout(&fr, XRING_VPU_HEVC_OUT_AUTO, 16u, &lay) == -EINVAL);
        CHECK(xring_vpu_hevc_parse_frame(s8, s8_len, &fr) == 0);
        fr.slice.nal_total_len = SIZE_MAX;
        CHECK(xring_vpu_hevc_calc_buf_layout(&fr, XRING_VPU_HEVC_OUT_AUTO, 16u, &lay) == -EINVAL);

        /* 4K undersized qp_out_bytes (64B < 32640B) + dirty cu_qp_delta + invalid PCM checks */
        {
            uint8_t s4k[256];
            size_t s4k_len = 0u;
            CHECK(xring_vpu_hevc_synth_test_idr(3840u, 2160u, true, s4k, sizeof(s4k), &s4k_len) == 0);
            CHECK(xring_vpu_hevc_parse_frame(s4k, s4k_len, &fr) == 0);
            CHECK(xring_vpu_hevc_calc_buf_layout(&fr, XRING_VPU_HEVC_OUT_P010, 16u, &lay) == 0);
            CHECK(lay.qp_out_bytes >= 32768u);
            memset(&hb, 0, sizeof(hb));
            hb.stream_iova = UINT64_C(0x200000000); hb.stream_buf_size = lay.stream_buf_bytes;
            hb.stream_len_bytes = (uint32_t)fr.slice.nal_total_len;
            hb.recon_y_iova = UINT64_C(0x210000000); hb.recon_c_iova = UINT64_C(0x210000000) + lay.recon_c_offset;
            hb.recon_y_bytes = lay.recon_y_bytes; hb.recon_c_bytes = lay.recon_c_bytes;
            hb.dmv_iova = UINT64_C(0x220000000); hb.dmv_bytes = lay.dmv_bytes;
            hb.misc_sl_iova = UINT64_C(0x230000000); hb.misc_tile_iova = UINT64_C(0x230000400); hb.misc_total_bytes = lay.misc_total_bytes;
            hb.strm_status_iova = UINT64_C(0x240000000); hb.strm_status_bytes = lay.strm_status_bytes;
            hb.qp_out_iova = UINT64_C(0x250000000); hb.qp_out_bytes = 64u; /* undersized for 4K! */
            hb.pp0_lanczos_iova = UINT64_C(0x260000000); hb.pp0_lanczos_bytes = lay.pp0_lanczos_bytes;
            hb.pp0_y_iova = UINT64_C(0x270000000); hb.pp0_c_iova = UINT64_C(0x270000000) + lay.pp0_c_offset;
            hb.pp0_y_bytes = lay.pp0_y_bytes; hb.pp0_c_bytes = lay.pp0_c_bytes;
            hb.pp0_ystride = lay.pp0_ystride; hb.pp0_cstride = lay.pp0_cstride;
            hb.out_fmt = XRING_VPU_HEVC_OUT_P010;
            CHECK(xring_vpu_hevc_build_frame_regs(&fr, &hb, ri) == -EINVAL);
            hb.qp_out_bytes = lay.qp_out_bytes;
            fr.pps.cu_qp_delta_enabled_flag = 0u;
            fr.pps.diff_cu_qp_delta_depth = 3u; /* dirty field must be masked to 0 */
            CHECK(xring_vpu_hevc_build_frame_regs(&fr, &hb, ri) == 0);
            CHECK(((ri->swreg[5] >> 5) & 0x3Fu) == 0u);
            fr.sps.pcm_enabled_flag = 1u;
            fr.sps.pcm_sample_bit_depth_luma = 12u; /* > 10-bit */
            CHECK(xring_vpu_hevc_build_frame_regs(&fr, &hb, ri) == -EINVAL);
        }
    }

    /* HEVC-3: CRA + EPB hdr_skip_bits + output_flag_present + signed QP/beta/tc + PCM + P/B-skip + Fail-Closed */
    {
        struct hevc_ut_custom_cfg cfg;
        uint8_t cbuf[1024];
        size_t clen;
        struct xring_vpu_hevc_stream_inspect si;

        /* output_flag_present=1 IDR -> hdr_skip_bits == 1 (trap #9) */
        hevc_ut_cfg_default(&cfg);
        cfg.out_flag_present = 1u;
        clen = hevc_ut_build_custom(&cfg, cbuf);
        CHECK(xring_vpu_hevc_parse_frame(cbuf, clen, &fr) == 0);
        CHECK(fr.slice.hdr_skip_bits == 1u);

        /* CRA (nal_type=21) with LT delta_poc_msb_cycle=0x7FFFFF forcing 00 00 03 EPB + tmvp=1 */
        hevc_ut_cfg_default(&cfg);
        cfg.nal_type = XRING_VPU_HEVC_NAL_CRA_NUT;
        cfg.poc_m4 = 4u; /* 8-bit poc_lsb */
        cfg.poc_lsb = 0u;
        cfg.out_flag_present = 1u;
        cfg.add_lt_rps_sps = true;
        cfg.slice_lt_pics = 1u;
        cfg.slice_lt_msb_cycle = 0x7FFFFFu; /* ue(2^23-1): 23 zeros + 1 + 23 zeros = 47 bits -> EPB! */
        clen = hevc_ut_build_custom(&cfg, cbuf);
        CHECK(xring_vpu_hevc_parse_frame(cbuf, clen, &fr) == 0);
        CHECK(fr.slice.is_cra && !fr.slice.is_idr);
        /* 1(out)+8(poc)+1(st=0)+1(neg=0)+1(pos=0)+3(nlt=1)+8(ltpoc)+1(used)+1(msbp)+47(cycle) = 72 */
        CHECK(fr.slice.hdr_skip_bits == 72u);
        CHECK(fr.slice.hdr_emul_bytes == 2u);

        /* Main10 negative init_qp_minus26=-38 (qp=-12), cb=-12, cr=+12, beta=-6, tc=+6, PCM enabled */
        hevc_ut_cfg_default(&cfg);
        cfg.vps_prof = 2u; cfg.sps_prof = 2u; cfg.bd_l_m8 = 2u; cfg.bd_c_m8 = 2u;
        cfg.init_qp_m26 = -38; cfg.cb_qp_off = -12; cfg.cr_qp_off = 12;
        cfg.deblock_ctrl = 1u; cfg.beta_div2 = -6; cfg.tc_div2 = 6;
        cfg.pcm_en = 1u;
        clen = hevc_ut_build_custom(&cfg, cbuf);
        CHECK(xring_vpu_hevc_parse_frame(cbuf, clen, &fr) == 0);
        CHECK(xring_vpu_hevc_calc_buf_layout(&fr, XRING_VPU_HEVC_OUT_P010, 16u, &lay) == 0);
        memset(&hb, 0, sizeof(hb));
        hb.stream_iova = UINT64_C(0x200000000); hb.stream_buf_size = lay.stream_buf_bytes;
        hb.stream_len_bytes = (uint32_t)fr.slice.nal_total_len;
        hb.recon_y_iova = UINT64_C(0x200010000); hb.recon_c_iova = UINT64_C(0x200010000) + lay.recon_c_offset;
        hb.recon_y_bytes = lay.recon_y_bytes; hb.recon_c_bytes = lay.recon_c_bytes;
        hb.dmv_iova = UINT64_C(0x200020000); hb.dmv_bytes = lay.dmv_bytes;
        hb.misc_sl_iova = UINT64_C(0x200030000); hb.misc_tile_iova = UINT64_C(0x200030400); hb.misc_total_bytes = lay.misc_total_bytes;
        hb.strm_status_iova = UINT64_C(0x200040000); hb.strm_status_bytes = lay.strm_status_bytes;
        hb.qp_out_iova = UINT64_C(0x200050000); hb.qp_out_bytes = lay.qp_out_bytes;
        hb.pp0_lanczos_iova = UINT64_C(0x200060000); hb.pp0_lanczos_bytes = lay.pp0_lanczos_bytes;
        hb.pp0_y_iova = UINT64_C(0x200070000); hb.pp0_c_iova = UINT64_C(0x200070000) + lay.pp0_c_offset;
        hb.pp0_y_bytes = lay.pp0_y_bytes; hb.pp0_c_bytes = lay.pp0_c_bytes;
        hb.pp0_ystride = lay.pp0_ystride; hb.pp0_cstride = lay.pp0_cstride;
        hb.out_fmt = XRING_VPU_HEVC_OUT_P010;
        CHECK(xring_vpu_hevc_build_frame_regs(&fr, &hb, ri) == 0);
        CHECK(((ri->swreg[13] >> 24) & 0x7Fu) == ((uint32_t)(-12) & 0x7Fu));
        CHECK(((ri->swreg[5] >> 19) & 0x1Fu) == ((uint32_t)(-12) & 0x1Fu));
        CHECK(((ri->swreg[5] >> 14) & 0x1Fu) == 12u);
        CHECK(((ri->swreg[7] >> 12) & 0x1Fu) == ((uint32_t)(-6) & 0x1Fu));
        CHECK(((ri->swreg[7] >> 7) & 0x1Fu) == 6u);
        CHECK(((ri->swreg[8] >> 8) & 0xFFu) == 0x88u); /* PCM 8-bit luma/chroma */
        CHECK((ri->swreg[12] & 0x3F8u) == ((3u << 7) | (5u << 4) | (1u << 3)));

        /* P/B-skip inspection with inter-predicted ST-RPS + Fail-Closed -ENOTSUP */
        hevc_ut_cfg_default(&cfg);
        cfg.add_st_rps_sps = true;
        cfg.append_second_p = true;
        cfg.append_third_b = true;
        clen = hevc_ut_build_custom(&cfg, cbuf);
        CHECK(xring_vpu_hevc_parse_frame(cbuf, clen, &fr) == -ENOTSUP);
        CHECK(xring_vpu_hevc_inspect_stream(cbuf, clen, &si) == 0);
        CHECK(si.vcl_count == 3u && si.i_slice_count == 1u &&
              si.p_slice_count == 1u && si.b_slice_count == 1u);
        CHECK(si.non_irap_vcl_count == 2u && !si.single_frame_supported &&
              si.reject_errno == -ENOTSUP);
        CHECK(si.vcl[1].is_p_or_b_slice && !si.vcl[1].is_non_ref && si.vcl[1].hdr_skip_bits == 10u);
        CHECK(si.vcl[2].is_p_or_b_slice && si.vcl[2].is_non_ref && si.vcl[2].hdr_skip_bits == 10u);

        /* Negative syntax / Fail-Closed matrix */
        hevc_ut_cfg_default(&cfg); cfg.include_vps = false;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -EBADMSG);
        hevc_ut_cfg_default(&cfg); cfg.insert_vps_bad_rsv = true;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -EBADMSG);
        hevc_ut_cfg_default(&cfg); cfg.vps_max_layers_m1 = 1u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -ENOTSUP);
        hevc_ut_cfg_default(&cfg); cfg.vps_sub_layers_m1 = 7u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -EBADMSG);
        hevc_ut_cfg_default(&cfg); cfg.vps_nesting = 0u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -EBADMSG);
        hevc_ut_cfg_default(&cfg); cfg.vps_prof = 1u; cfg.sps_prof = 2u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -EBADMSG);
        hevc_ut_cfg_default(&cfg); cfg.vps_prof = 4u; cfg.sps_prof = 4u; /* RExt profile_idc=4 */
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -ENOTSUP);
        hevc_ut_cfg_default(&cfg); cfg.vps_prof = 3u; cfg.sps_prof = 3u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -ENOTSUP);
        hevc_ut_cfg_default(&cfg); cfg.pspace = 1u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -ENOTSUP);
        hevc_ut_cfg_default(&cfg); cfg.prog = 0u; cfg.inter = 1u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -ENOTSUP);
        hevc_ut_cfg_default(&cfg); cfg.vui_field_seq = 1u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -ENOTSUP);
        hevc_ut_cfg_default(&cfg); cfg.chroma = 0u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -ENOTSUP);
        hevc_ut_cfg_default(&cfg); cfg.chroma = 2u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -ENOTSUP);
        hevc_ut_cfg_default(&cfg); cfg.chroma = 3u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -ENOTSUP);
        hevc_ut_cfg_default(&cfg); cfg.chroma = 4u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -EBADMSG);
        hevc_ut_cfg_default(&cfg); cfg.vps_prof = 1u; cfg.sps_prof = 1u; cfg.bd_l_m8 = 2u; cfg.bd_c_m8 = 2u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -ENOTSUP);
        hevc_ut_cfg_default(&cfg); cfg.vps_prof = 2u; cfg.sps_prof = 2u; cfg.bd_l_m8 = 2u; cfg.bd_c_m8 = 0u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -ENOTSUP);
        hevc_ut_cfg_default(&cfg); cfg.vps_prof = 2u; cfg.sps_prof = 2u; cfg.bd_l_m8 = 4u; cfg.bd_c_m8 = 4u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -ENOTSUP);
        /* DPB overflow & reorder checks (including inspect_stream with max_dpb_m1=16 + ST-RPS) */
        hevc_ut_cfg_default(&cfg); cfg.max_dpb_m1 = 16u; cfg.add_st_rps_sps = true;
        cfg.nal_type = XRING_VPU_HEVC_NAL_CRA_NUT;
        clen = hevc_ut_build_custom(&cfg, cbuf);
        CHECK(xring_vpu_hevc_parse_frame(cbuf, clen, &fr) == -ENOTSUP);
        CHECK(xring_vpu_hevc_inspect_stream(cbuf, clen, &si) == 0 &&
              !si.single_frame_supported && si.reject_errno == -ENOTSUP);
        hevc_ut_cfg_default(&cfg); cfg.max_dpb_m1 = 1u; cfg.max_reord = 2u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -EBADMSG);
        hevc_ut_cfg_default(&cfg); cfg.nal_type = XRING_VPU_HEVC_NAL_CRA_NUT;
        cfg.add_st_rps_sps = true; cfg.add_lt_rps_sps = true; cfg.max_dpb_m1 = 2u; cfg.slice_lt_pics = 2u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -EBADMSG);
        /* Tile out-of-bounds (-EBADMSG) vs valid multi-tile (-ENOTSUP) */
        hevc_ut_cfg_default(&cfg); cfg.tiles_en = 1u; cfg.tile_cols_m1 = 0u; cfg.tile_rows_m1 = 0u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -EBADMSG);
        hevc_ut_cfg_default(&cfg); cfg.tiles_en = 1u; cfg.tile_cols_m1 = 64u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -EBADMSG);
        hevc_ut_cfg_default(&cfg); cfg.tiles_en = 1u; cfg.tile_rows_m1 = 31u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -EBADMSG);
        hevc_ut_cfg_default(&cfg); cfg.w = 64u; cfg.tiles_en = 1u; cfg.tile_cols_m1 = 1u; /* >= ctb_w(1) */
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -EBADMSG);
        hevc_ut_cfg_default(&cfg); cfg.w = 128u; cfg.tiles_en = 1u; cfg.tile_cols_m1 = 1u;
        cfg.tile_uniform = 0u; cfg.tile_cw0_m1 = 1u; /* sum=2 >= ctb_w(2) */
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -EBADMSG);
        hevc_ut_cfg_default(&cfg); cfg.w = 128u; cfg.tiles_en = 1u; cfg.tile_cols_m1 = 1u; /* valid 2x1 */
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -ENOTSUP);
        /* Scaling list */
        hevc_ut_cfg_default(&cfg); cfg.scaling_en = 1u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -ENOTSUP);
        hevc_ut_cfg_default(&cfg); cfg.scaling_en = 0u; cfg.pps_sl_present = 1u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -EBADMSG);
        /* Slice / NAL header negative checks */
        hevc_ut_cfg_default(&cfg); cfg.w = 128u; cfg.first_slice = 0u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -ENOTSUP);
        hevc_ut_cfg_default(&cfg); cfg.slice_type = XRING_VPU_HEVC_SLICE_TYPE_P;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -EBADMSG);
        hevc_ut_cfg_default(&cfg); cfg.nal_type = XRING_VPU_HEVC_NAL_TRAIL_R; cfg.slice_type = XRING_VPU_HEVC_SLICE_TYPE_P;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -ENOTSUP);
        hevc_ut_cfg_default(&cfg); cfg.tid_p1 = 2u; /* IRAP must have tid_plus1 == 1 */
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -EBADMSG);
        hevc_ut_cfg_default(&cfg); cfg.tid_p1 = 0u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -EBADMSG);
        hevc_ut_cfg_default(&cfg); cfg.layer_id = 1u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -ENOTSUP);
        hevc_ut_cfg_default(&cfg); cfg.empty_payload = true;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -EBADMSG);
        /* Malformed EPB (00 00 03 04, dangling 00 00 03, raw 00 00 02, raw 00 00 00 05) */
        {
            static const uint8_t epb_bad1[] = { 0, 0, 0, 1, 64, 1, 0, 0, 3, 4, 128 };
            static const uint8_t epb_bad2[] = { 0, 0, 0, 1, 64, 1, 0, 0, 3 };
            static const uint8_t epb_bad3[] = { 0, 0, 0, 1, 64, 1, 0, 0, 2, 128 };
            static const uint8_t epb_bad4[] = { 0, 0, 0, 1, 64, 1, 0, 0, 0, 5 };
            static const uint8_t lead_junk[] = { 9, 0, 0, 0, 1, 64, 1, 128 };
            CHECK(xring_vpu_hevc_parse_frame(epb_bad1, sizeof(epb_bad1), &fr) == -EBADMSG);
            CHECK(xring_vpu_hevc_parse_frame(epb_bad2, sizeof(epb_bad2), &fr) == -EBADMSG);
            CHECK(xring_vpu_hevc_parse_frame(epb_bad3, sizeof(epb_bad3), &fr) == -EBADMSG);
            CHECK(xring_vpu_hevc_parse_frame(epb_bad4, sizeof(epb_bad4), &fr) == -EBADMSG);
            CHECK(xring_vpu_hevc_parse_frame(lead_junk, sizeof(lead_junk), &fr) == -EBADMSG);
            CHECK(xring_vpu_hevc_parse_frame(s8, XRING_VPU_HEVC_MAX_STREAM_BYTES + 1u, &fr) == -E2BIG);
        }
        /* Preserved trailing 0x00 after 00 00 03 in slice payload + extra trailing zero pad */
        memcpy(cbuf, s8, s8_len);
        cbuf[s8_len + 0u] = 0u; cbuf[s8_len + 1u] = 0u;
        cbuf[s8_len + 2u] = 3u; cbuf[s8_len + 3u] = 0u;
        cbuf[s8_len + 4u] = 0u;
        CHECK(xring_vpu_hevc_parse_frame(cbuf, s8_len + 5u, &fr) == 0);
        CHECK(fr.slice.nal_total_len == (s8_len - fr.slice.nal_sc_offset) + 4u);

        /* R3 adversarial regression checks: EOS/EOB 2B empty RBSP, >4KB SEI EPB,
         * VPS/SPS extension flags & trailing garbage, scaling_list delta bounds,
         * CTB 32-bit overflow & first_slice=0 addr==0, odd crop & 4:4:4 layout,
         * dirty disabled PCM/deblock fields, cascaded inter-RPS, multi-SPS/PPS switch. */
        {
            static const uint8_t eos_ok[] = { 0u, 0u, 1u, 0x48u, 0x01u };
            static const uint8_t eos_pad[] = { 0u, 0u, 1u, 0x48u, 0x01u, 0x00u, 0x00u };
            static const uint8_t eob_ok[] = { 0u, 0u, 1u, 0x4Au, 0x01u };
            static const uint8_t eos_bad[] = { 0u, 0u, 1u, 0x48u, 0x01u, 0xFFu };
            static const uint8_t bad_sei[] = { 0u, 0u, 0u, 1u, 0x4Eu, 0x01u, 0x00u, 0x00u, 0x02u, 0x80u };
            uint8_t *big_sei = (uint8_t *)malloc(s8_len + 4300u);
            struct xring_vpu_hevc_buf_layout r3_lay;
            struct xring_vpu_hevc_hw_bufs r3_hb;
            struct xring_vpu_hevc_reg_image r3_img;
            uint8_t r3_rb[256];
            uint8_t r3_st[1024];
            struct hevc_ut_bw r3_bw;
            size_t r3_pos;
            size_t pps_off = 0u;
            size_t sps_off = 0u;
            size_t k;

            for (k = 0u; k + 5u < s8_len; k++) {
                if (s8[k] == 0u && s8[k + 1u] == 0u && s8[k + 2u] == 0u && s8[k + 3u] == 1u) {
                    if (s8[k + 4u] == 0x42u && sps_off == 0u) sps_off = k;
                    if (s8[k + 4u] == 0x44u && pps_off == 0u) pps_off = k;
                }
            }
            CHECK(sps_off > 0u && pps_off > sps_off);

            /* 1. Standard 2-byte EOS/EOB accepted; trailing zero pad accepted; non-empty EOS rejected. */
            memcpy(cbuf, s8, s8_len); memcpy(cbuf + s8_len, eos_ok, sizeof(eos_ok));
            CHECK(xring_vpu_hevc_parse_frame(cbuf, s8_len + sizeof(eos_ok), &fr) == 0);
            memcpy(cbuf, s8, s8_len); memcpy(cbuf + s8_len, eos_pad, sizeof(eos_pad));
            CHECK(xring_vpu_hevc_parse_frame(cbuf, s8_len + sizeof(eos_pad), &fr) == 0);
            memcpy(cbuf, s8, s8_len); memcpy(cbuf + s8_len, eob_ok, sizeof(eob_ok));
            CHECK(xring_vpu_hevc_parse_frame(cbuf, s8_len + sizeof(eob_ok), &fr) == 0);
            CHECK(xring_vpu_hevc_inspect_stream(cbuf, s8_len + sizeof(eob_ok), &si) == 0 &&
                  si.single_frame_supported && si.reject_errno == 0);
            memcpy(cbuf, s8, s8_len); memcpy(cbuf + s8_len, eos_bad, sizeof(eos_bad));
            CHECK(xring_vpu_hevc_parse_frame(cbuf, s8_len + sizeof(eos_bad), &fr) == -EBADMSG);
            CHECK(xring_vpu_hevc_inspect_stream(cbuf, s8_len + sizeof(eos_bad), &si) == -EBADMSG);

            /* 2. Large (>4096 B) SEI EPB validation & inspect_stream small SEI consistency. */
            CHECK(big_sei != NULL);
            if (big_sei) {
                size_t bp = 0u;
                big_sei[bp++] = 0u; big_sei[bp++] = 0u; big_sei[bp++] = 0u; big_sei[bp++] = 1u;
                big_sei[bp++] = 0x4Eu; big_sei[bp++] = 0x01u;
                memset(big_sei + bp, 0x55, 4200u);
                big_sei[bp + 4199u] = 0x80u;
                memcpy(big_sei + bp + 4200u, s8, s8_len);
                CHECK(xring_vpu_hevc_parse_frame(big_sei, bp + 4200u + s8_len, &fr) == 0);
                big_sei[bp + 12u] = 0u; big_sei[bp + 13u] = 0u; big_sei[bp + 14u] = 2u;
                CHECK(xring_vpu_hevc_parse_frame(big_sei, bp + 4200u + s8_len, &fr) == -EBADMSG);
                CHECK(xring_vpu_hevc_inspect_stream(big_sei, bp + 4200u + s8_len, &si) == -EBADMSG);
                free(big_sei);
            }
            memcpy(cbuf, bad_sei, sizeof(bad_sei)); memcpy(cbuf + sizeof(bad_sei), s8, s8_len);
            CHECK(xring_vpu_hevc_inspect_stream(cbuf, sizeof(bad_sei) + s8_len, &si) == -EBADMSG);

            /* 3. SPS trailing garbage bytes rejected with -EBADMSG. */
            memcpy(r3_st, s8, pps_off);
            r3_st[pps_off] = 0xDEu; r3_st[pps_off + 1u] = 0xADu;
            memcpy(r3_st + pps_off + 2u, s8 + pps_off, s8_len - pps_off);
            CHECK(xring_vpu_hevc_parse_frame(r3_st, s8_len + 2u, &fr) == -EBADMSG);

            /* 4. VPS vps_extension_flag=1 rejected with -ENOTSUP. */
            r3_pos = 0u;
            hevc_ut_bw_init(&r3_bw, r3_rb, sizeof(r3_rb));
            hevc_ut_bw_bits(&r3_bw, 0u, 4u); hevc_ut_bw_bits(&r3_bw, 1u, 1u);
            hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_bits(&r3_bw, 0u, 6u);
            hevc_ut_bw_bits(&r3_bw, 0u, 3u); hevc_ut_bw_bits(&r3_bw, 1u, 1u);
            hevc_ut_bw_bits(&r3_bw, 0xFFFFu, 16u);
            hevc_ut_bw_ptl(&r3_bw, 0u, 1u, 1u, 0u, 30u);
            hevc_ut_bw_bits(&r3_bw, 0u, 1u); hevc_ut_bw_ue(&r3_bw, 1u);
            hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 0u);
            hevc_ut_bw_bits(&r3_bw, 0u, 6u); hevc_ut_bw_ue(&r3_bw, 0u);
            hevc_ut_bw_bits(&r3_bw, 0u, 1u); /* timing=0 */
            hevc_ut_bw_bits(&r3_bw, 1u, 1u); /* vps_extension_flag=1 */
            hevc_ut_bw_bits(&r3_bw, 0xAAu, 8u);
            hevc_ut_bw_trail(&r3_bw);
            r3_pos = hevc_ut_append_nal(r3_st, r3_pos, XRING_VPU_HEVC_NAL_VPS, 0u, 1u,
                                        r3_rb, r3_bw.bit_pos >> 3, true);
            memcpy(r3_st + r3_pos, s8 + sps_off, s8_len - sps_off);
            CHECK(xring_vpu_hevc_parse_frame(r3_st, r3_pos + (s8_len - sps_off), &fr) == -ENOTSUP);

            /* 5. SPS sps_range_extension_flag=1 (under profile_idc=1) rejected with -ENOTSUP. */
            memcpy(r3_st, s8, sps_off);
            r3_pos = sps_off;
            hevc_ut_bw_init(&r3_bw, r3_rb, sizeof(r3_rb));
            hevc_ut_bw_bits(&r3_bw, 0u, 4u); hevc_ut_bw_bits(&r3_bw, 0u, 3u);
            hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_ptl(&r3_bw, 0u, 1u, 1u, 0u, 30u);
            hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 1u);
            hevc_ut_bw_ue(&r3_bw, 64u); hevc_ut_bw_ue(&r3_bw, 64u);
            hevc_ut_bw_bits(&r3_bw, 0u, 1u); hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 0u);
            hevc_ut_bw_ue(&r3_bw, 4u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
            hevc_ut_bw_ue(&r3_bw, 1u); hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 0u);
            hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 3u);
            hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 3u);
            hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 0u);
            hevc_ut_bw_bits(&r3_bw, 0u, 1u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
            hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
            hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
            hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_bits(&r3_bw, 1u, 1u);
            hevc_ut_bw_bits(&r3_bw, 0u, 1u); /* vui=0 */
            hevc_ut_bw_bits(&r3_bw, 1u, 1u); /* sps_extension_present_flag=1 */
            hevc_ut_bw_bits(&r3_bw, 0x80u, 8u); /* sps_range_extension_flag=1 */
            hevc_ut_bw_bits(&r3_bw, 0xFFu, 8u);
            hevc_ut_bw_trail(&r3_bw);
            r3_pos = hevc_ut_append_nal(r3_st, r3_pos, XRING_VPU_HEVC_NAL_SPS, 0u, 1u,
                                        r3_rb, r3_bw.bit_pos >> 3, true);
            memcpy(r3_st + r3_pos, s8 + pps_off, s8_len - pps_off);
            CHECK(xring_vpu_hevc_parse_frame(r3_st, r3_pos + (s8_len - pps_off), &fr) == -ENOTSUP);

            /* 6. Unused unsupported SPS id=1 (RExt) preceding active valid SPS id=0 passes. */
            memcpy(r3_st, s8, pps_off);
            r3_pos = pps_off;
            hevc_ut_bw_init(&r3_bw, r3_rb, sizeof(r3_rb));
            hevc_ut_bw_bits(&r3_bw, 0u, 4u); hevc_ut_bw_bits(&r3_bw, 0u, 3u);
            hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_ptl(&r3_bw, 0u, 4u, 1u, 0u, 30u);
            hevc_ut_bw_ue(&r3_bw, 1u); /* sps_id = 1 (unused!) */
            hevc_ut_bw_ue(&r3_bw, 1u); hevc_ut_bw_ue(&r3_bw, 64u); hevc_ut_bw_ue(&r3_bw, 64u);
            hevc_ut_bw_bits(&r3_bw, 0u, 1u); hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 0u);
            hevc_ut_bw_ue(&r3_bw, 4u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
            hevc_ut_bw_ue(&r3_bw, 1u); hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 0u);
            hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 3u);
            hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 3u);
            hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 0u);
            hevc_ut_bw_bits(&r3_bw, 0u, 1u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
            hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
            hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
            hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_bits(&r3_bw, 1u, 1u);
            hevc_ut_bw_bits(&r3_bw, 0u, 1u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
            hevc_ut_bw_trail(&r3_bw);
            r3_pos = hevc_ut_append_nal(r3_st, r3_pos, XRING_VPU_HEVC_NAL_SPS, 0u, 1u,
                                        r3_rb, r3_bw.bit_pos >> 3, true);
            memcpy(r3_st + r3_pos, s8 + pps_off, s8_len - pps_off);
            CHECK(xring_vpu_hevc_parse_frame(r3_st, r3_pos + (s8_len - pps_off), &fr) == 0 &&
                  fr.sps.sps_id == 0u && fr.sps.general_profile_idc == 1u);

            /* 7. Illegal scaling_list pred_matrix_id_delta > matrixId returns -EBADMSG. */
            memcpy(r3_st, s8, sps_off);
            r3_pos = sps_off;
            hevc_ut_bw_init(&r3_bw, r3_rb, sizeof(r3_rb));
            hevc_ut_bw_bits(&r3_bw, 0u, 4u); hevc_ut_bw_bits(&r3_bw, 0u, 3u);
            hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_ptl(&r3_bw, 0u, 1u, 1u, 0u, 30u);
            hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 1u);
            hevc_ut_bw_ue(&r3_bw, 64u); hevc_ut_bw_ue(&r3_bw, 64u);
            hevc_ut_bw_bits(&r3_bw, 0u, 1u); hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 0u);
            hevc_ut_bw_ue(&r3_bw, 4u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
            hevc_ut_bw_ue(&r3_bw, 1u); hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 0u);
            hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 3u);
            hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 3u);
            hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 0u);
            hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_bits(&r3_bw, 1u, 1u);
            {
                uint32_t sid, mid;
                for (sid = 0u; sid < 4u; sid++) {
                    uint32_t step = (sid == 3u) ? 3u : 1u;
                    for (mid = 0u; mid < 6u; mid += step) {
                        hevc_ut_bw_bits(&r3_bw, 0u, 1u);
                        hevc_ut_bw_ue(&r3_bw, (sid == 0u && mid == 0u) ? 1u : 0u);
                    }
                }
            }
            hevc_ut_bw_bits(&r3_bw, 0u, 1u); hevc_ut_bw_bits(&r3_bw, 1u, 1u);
            hevc_ut_bw_bits(&r3_bw, 0u, 1u); hevc_ut_bw_ue(&r3_bw, 0u);
            hevc_ut_bw_bits(&r3_bw, 0u, 1u); hevc_ut_bw_bits(&r3_bw, 1u, 1u);
            hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
            hevc_ut_bw_bits(&r3_bw, 0u, 1u);
            hevc_ut_bw_trail(&r3_bw);
            r3_pos = hevc_ut_append_nal(r3_st, r3_pos, XRING_VPU_HEVC_NAL_SPS, 0u, 1u,
                                        r3_rb, r3_bw.bit_pos >> 3, true);
            memcpy(r3_st + r3_pos, s8 + pps_off, s8_len - pps_off);
            CHECK(xring_vpu_hevc_parse_frame(r3_st, r3_pos + (s8_len - pps_off), &fr) == -EBADMSG);

            /* 8. 32-bit pic_w wrap (0xFFFFFFF0) and num_ctbs wrap (65536*65536) rejected. */
            for (k = 0u; k < 2u; k++) {
                uint32_t bad_w = (k == 0u) ? 0xFFFFFFF0u : 0x00100000u;
                uint32_t bad_h = (k == 0u) ? 64u : 0x00100000u;
                uint32_t diff_cb = (k == 0u) ? 3u : 1u;

                memcpy(r3_st, s8, sps_off);
                r3_pos = sps_off;
                hevc_ut_bw_init(&r3_bw, r3_rb, sizeof(r3_rb));
                hevc_ut_bw_bits(&r3_bw, 0u, 4u); hevc_ut_bw_bits(&r3_bw, 0u, 3u);
                hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_ptl(&r3_bw, 0u, 1u, 1u, 0u, 30u);
                hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 1u);
                hevc_ut_bw_ue(&r3_bw, bad_w); hevc_ut_bw_ue(&r3_bw, bad_h);
                hevc_ut_bw_bits(&r3_bw, 0u, 1u); hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 0u);
                hevc_ut_bw_ue(&r3_bw, 4u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
                hevc_ut_bw_ue(&r3_bw, 1u); hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 0u);
                hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, diff_cb);
                hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, diff_cb);
                hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 0u);
                hevc_ut_bw_bits(&r3_bw, 0u, 1u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
                hevc_ut_bw_bits(&r3_bw, 0u, 1u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
                hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
                hevc_ut_bw_bits(&r3_bw, 0u, 1u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
                hevc_ut_bw_bits(&r3_bw, 0u, 1u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
                hevc_ut_bw_trail(&r3_bw);
                r3_pos = hevc_ut_append_nal(r3_st, r3_pos, XRING_VPU_HEVC_NAL_SPS, 0u, 1u,
                                            r3_rb, r3_bw.bit_pos >> 3, true);
                {
                    size_t slc_off = pps_off + 4u;
                    while (slc_off + 3u < s8_len &&
                           !(s8[slc_off] == 0u && s8[slc_off + 1u] == 0u && s8[slc_off + 2u] == 1u))
                        slc_off++;
                    memcpy(r3_st + r3_pos, s8 + pps_off, slc_off - pps_off);
                    r3_pos += slc_off - pps_off;
                }
                hevc_ut_bw_init(&r3_bw, r3_rb, sizeof(r3_rb));
                hevc_ut_bw_bits(&r3_bw, 0u, 1u); /* first=0 */
                hevc_ut_bw_bits(&r3_bw, 0u, 1u); /* no_out_prior=0 */
                hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 2u);
                hevc_ut_bw_trail(&r3_bw);
                r3_pos = hevc_ut_append_nal(r3_st, r3_pos, XRING_VPU_HEVC_NAL_IDR_N_LP, 0u, 1u,
                                            r3_rb, r3_bw.bit_pos >> 3, false);
                CHECK(xring_vpu_hevc_inspect_stream(r3_st, r3_pos, &si) == -EBADMSG);
            }

            /* 9. Cascaded inter_ref_pic_set_prediction_flag=1 with abs_delta_rps_m1=32767 & sign flip. */
            memcpy(r3_st, s8, sps_off);
            r3_pos = sps_off;
            hevc_ut_bw_init(&r3_bw, r3_rb, sizeof(r3_rb));
            hevc_ut_bw_bits(&r3_bw, 0u, 4u); hevc_ut_bw_bits(&r3_bw, 0u, 3u);
            hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_ptl(&r3_bw, 0u, 1u, 1u, 0u, 30u);
            hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 1u);
            hevc_ut_bw_ue(&r3_bw, 64u); hevc_ut_bw_ue(&r3_bw, 64u);
            hevc_ut_bw_bits(&r3_bw, 0u, 1u); hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 0u);
            hevc_ut_bw_ue(&r3_bw, 4u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
            hevc_ut_bw_ue(&r3_bw, 4u); hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 0u);
            hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 3u);
            hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 3u);
            hevc_ut_bw_ue(&r3_bw, 0u); hevc_ut_bw_ue(&r3_bw, 0u);
            hevc_ut_bw_bits(&r3_bw, 0u, 1u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
            hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
            hevc_ut_bw_ue(&r3_bw, 3u); /* 3 ST-RPS sets */
            /* RPS[0]: s0={-32768}, s1={+32768} */
            hevc_ut_bw_ue(&r3_bw, 1u); hevc_ut_bw_ue(&r3_bw, 1u);
            hevc_ut_bw_ue(&r3_bw, 32767u); hevc_ut_bw_bits(&r3_bw, 1u, 1u);
            hevc_ut_bw_ue(&r3_bw, 32767u); hevc_ut_bw_bits(&r3_bw, 1u, 1u);
            /* RPS[1]: inter=1, delta_rps=-32768 -> s1[0]->0(skip), curr->-32768, s0[0]->-65536 */
            hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_bits(&r3_bw, 1u, 1u);
            hevc_ut_bw_ue(&r3_bw, 32767u);
            hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_bits(&r3_bw, 1u, 1u);
            /* RPS[2]: inter=1, delta_rps=+32768 -> s0[0]->0(skip), s0[1]->-32768, curr->+32768 */
            hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
            hevc_ut_bw_ue(&r3_bw, 32767u);
            hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_bits(&r3_bw, 1u, 1u);
            hevc_ut_bw_bits(&r3_bw, 0u, 1u); hevc_ut_bw_bits(&r3_bw, 1u, 1u);
            hevc_ut_bw_bits(&r3_bw, 1u, 1u); hevc_ut_bw_bits(&r3_bw, 0u, 1u);
            hevc_ut_bw_bits(&r3_bw, 0u, 1u);
            hevc_ut_bw_trail(&r3_bw);
            r3_pos = hevc_ut_append_nal(r3_st, r3_pos, XRING_VPU_HEVC_NAL_SPS, 0u, 1u,
                                        r3_rb, r3_bw.bit_pos >> 3, true);
            memcpy(r3_st + r3_pos, s8 + pps_off, s8_len - pps_off);
            CHECK(xring_vpu_hevc_parse_frame(r3_st, r3_pos + (s8_len - pps_off), &fr) == 0 &&
                  fr.sps.num_short_term_ref_pic_sets == 3u);

            /* 10. Direct API guards: odd crop_x/y, non-4:2:0 chroma, dirty PCM/deblock fields. */
            CHECK(xring_vpu_hevc_parse_frame(s8, s8_len, &fr) == 0);
            fr.sps.crop_x = 1u; fr.sps.display_width = 62u;
            CHECK(xring_vpu_hevc_calc_buf_layout(&fr, XRING_VPU_HEVC_OUT_AUTO, 16u, &r3_lay) == -EINVAL);
            fr.sps.crop_x = 0u; fr.sps.crop_y = 1u; fr.sps.display_width = 64u; fr.sps.display_height = 62u;
            CHECK(xring_vpu_hevc_calc_buf_layout(&fr, XRING_VPU_HEVC_OUT_AUTO, 16u, &r3_lay) == -EINVAL);
            CHECK(xring_vpu_hevc_parse_frame(s8, s8_len, &fr) == 0);
            fr.sps.chroma_format_idc = 3u;
            CHECK(xring_vpu_hevc_calc_buf_layout(&fr, XRING_VPU_HEVC_OUT_AUTO, 16u, &r3_lay) == -ENOTSUP);

            CHECK(xring_vpu_hevc_parse_frame(s8, s8_len, &fr) == 0);
            fr.sps.pcm_enabled_flag = 0u;
            fr.sps.pcm_loop_filter_disabled_flag = 1u;
            fr.pps.deblocking_filter_control_present_flag = 0u;
            fr.pps.deblocking_filter_override_enabled_flag = 1u;
            fr.pps.pps_deblocking_filter_disabled_flag = 1u;
            fr.pps.pps_beta_offset_div2 = -4;
            fr.pps.pps_tc_offset_div2 = 5;
            CHECK(xring_vpu_hevc_calc_buf_layout(&fr, XRING_VPU_HEVC_OUT_AUTO, 16u, &r3_lay) == 0);
            memset(&r3_hb, 0, sizeof(r3_hb));
            r3_hb.stream_iova = UINT64_C(0x200000000);
            r3_hb.stream_buf_size = r3_lay.stream_buf_bytes;
            r3_hb.stream_len_bytes = (uint32_t)fr.slice.nal_total_len;
            r3_hb.stream_start_bit = 24u; /* non-zero 8-bit-multiple start_bit check */
            r3_hb.recon_y_iova = UINT64_C(0x200010000); r3_hb.recon_y_bytes = r3_lay.recon_y_bytes;
            r3_hb.recon_c_iova = UINT64_C(0x200010000) + r3_lay.recon_c_offset; r3_hb.recon_c_bytes = r3_lay.recon_c_bytes;
            r3_hb.dmv_iova = UINT64_C(0x200020000); r3_hb.dmv_bytes = r3_lay.dmv_bytes;
            r3_hb.misc_sl_iova = UINT64_C(0x200030000); r3_hb.misc_tile_iova = UINT64_C(0x200030400);
            r3_hb.misc_total_bytes = r3_lay.misc_total_bytes;
            r3_hb.strm_status_iova = UINT64_C(0x200040000); r3_hb.strm_status_bytes = r3_lay.strm_status_bytes;
            r3_hb.qp_out_iova = UINT64_C(0x200050000); r3_hb.qp_out_bytes = r3_lay.qp_out_bytes;
            r3_hb.pp0_lanczos_iova = UINT64_C(0x200060000); r3_hb.pp0_lanczos_bytes = r3_lay.pp0_lanczos_bytes;
            r3_hb.pp0_y_iova = UINT64_C(0x200070000); r3_hb.pp0_y_bytes = r3_lay.pp0_y_bytes;
            r3_hb.pp0_c_iova = UINT64_C(0x200070000) + r3_lay.pp0_c_offset; r3_hb.pp0_c_bytes = r3_lay.pp0_c_bytes;
            r3_hb.pp0_ystride = r3_lay.pp0_ystride; r3_hb.pp0_cstride = r3_lay.pp0_cstride;
            r3_hb.out_fmt = XRING_VPU_HEVC_OUT_AUTO;
            CHECK(xring_vpu_hevc_build_frame_regs(&fr, &r3_hb, &r3_img) == 0);
            CHECK((r3_img.swreg[3] & (1u << 14)) == 0u);
            CHECK((r3_img.swreg[7] & ((1u << 21) | (1u << 18) | (0x1Fu << 12) | (0x1Fu << 7))) == 0u);
            CHECK(((r3_img.swreg[5] >> 25) & 0x7Fu) == 24u);
            CHECK(r3_img.swreg[6] == (uint32_t)fr.slice.nal_total_len + 3u);
            /* Also ensure first_slice=0 with 1-CTB 64x64 picture returns -EBADMSG. */
            hevc_ut_cfg_default(&cfg); cfg.w = 64u; cfg.h = 64u; cfg.first_slice = 0u;
            CHECK(xring_vpu_hevc_parse_frame(cbuf, hevc_ut_build_custom(&cfg, cbuf), &fr) == -EBADMSG);
            /* Mock ioctl NULL arg rejection & swreg[392] reserved bit check. */
            {
                struct xring_vpu_hevc_mock_vdec *nm =
                    (struct xring_vpu_hevc_mock_vdec *)calloc(1u, sizeof(*nm));
                struct xring_vpu_dev_ops ndev;
                CHECK(nm != NULL && xring_vpu_hevc_mock_vdec_init(nm) == 0);
                if (nm) {
                    xring_vpu_hevc_mock_vdec_get_ops(nm, &ndev, NULL, NULL, NULL);
                    CHECK(ndev.ioctl_fn(nm, 101, XRING_VPU_IOC_GET_CMDBUF_PARAM, NULL) == -EINVAL);
                    CHECK(ndev.ioctl_fn(nm, 101, XRING_VPU_IOC_RELEASE_OWNER, NULL) == 0);
                    xring_vpu_hevc_mock_vdec_destroy(nm);
                    free(nm);
                }
            }
        }
    }

    /* HEVC-4: 16 Mock VDEC negative register/buffer mutations + P010 low6 dirty check */
    {
        struct xring_vpu_hevc_mock_vdec *mv =
            (struct xring_vpu_hevc_mock_vdec *)calloc(1u, sizeof(*mv));
        int mut;
        CHECK(mv != NULL);
        if (mv) {
            for (mut = 0; mut < 17; mut++) {
                struct xring_vpu_dev_ops mdev;
                struct xring_vpu_dmabuf_ops mdma;
                xring_vpu_read_status_fn msfn = NULL;
                void *msctx = NULL;
                void *dh = NULL;
                struct xring_vpu_dmabuf b[8];
                struct xring_vpu_vcmd_exchange_param ex;
                uint16_t rel_id;
                int mfd, bi;
                bool use_m10 = (mut == 10 || mut == 15);
                const uint8_t *sb = use_m10 ? s10 : s8;
                size_t sl = use_m10 ? s10_len : s8_len;
                int exp_err = (mut <= 3 || mut == 15) ? -EFAULT : -EINVAL;

                CHECK(xring_vpu_hevc_mock_vdec_init(mv) == 0);
                xring_vpu_hevc_mock_vdec_get_ops(mv, &mdev, &msfn, &msctx, &mdma);
                mfd = mdev.open_fn(mdev.user_ctx, "/dev/xring_vdec");
                CHECK(mdma.open_ctx_fn(mdma.user_ctx, NULL, NULL, &dh) == 0);
                CHECK(xring_vpu_hevc_parse_frame(sb, sl, &fr) == 0);
                CHECK(xring_vpu_hevc_calc_buf_layout(&fr, XRING_VPU_HEVC_OUT_AUTO, 16u, &lay) == 0);
                {
                    size_t szs[8] = {
                        lay.stream_buf_bytes, lay.recon_total_bytes, lay.dmv_bytes,
                        lay.misc_total_bytes, lay.strm_status_bytes, lay.qp_out_bytes,
                        lay.pp0_lanczos_bytes, lay.pp0_total_bytes,
                    };
                    memset(b, 0, sizeof(b));
                    for (bi = 0; bi < 8; bi++) {
                        CHECK(mdma.alloc_and_map_fn(mdma.user_ctx, dh, szs[bi],
                                                    XRING_VPU_MEMMAP_FLAG_DEC, &b[bi]) == 0);
                        if (b[bi].cpu_va)
                            memset(b[bi].cpu_va, 0, b[bi].size);
                    }
                }
                memcpy(b[0].cpu_va, sb + fr.slice.nal_sc_offset, fr.slice.nal_total_len);
                CHECK(xring_vpu_hevc_fill_misc_linear(&fr.sps, (uint8_t *)b[3].cpu_va, b[3].size) == 0);
                memset(&hb, 0, sizeof(hb));
                hb.stream_iova = b[0].iova; hb.stream_buf_size = b[0].size;
                hb.stream_len_bytes = (uint32_t)fr.slice.nal_total_len;
                hb.recon_y_iova = b[1].iova; hb.recon_c_iova = b[1].iova + lay.recon_c_offset;
                hb.recon_y_bytes = lay.recon_y_bytes; hb.recon_c_bytes = lay.recon_c_bytes;
                hb.dmv_iova = b[2].iova; hb.dmv_bytes = b[2].size;
                hb.misc_sl_iova = b[3].iova; hb.misc_tile_iova = b[3].iova + 0x400u; hb.misc_total_bytes = b[3].size;
                hb.strm_status_iova = b[4].iova; hb.strm_status_bytes = b[4].size;
                hb.qp_out_iova = b[5].iova; hb.qp_out_bytes = b[5].size;
                hb.pp0_lanczos_iova = b[6].iova; hb.pp0_lanczos_bytes = b[6].size;
                hb.pp0_y_iova = b[7].iova; hb.pp0_c_iova = b[7].iova + lay.pp0_c_offset;
                hb.pp0_y_bytes = lay.pp0_y_bytes; hb.pp0_c_bytes = lay.pp0_c_bytes;
                hb.pp0_ystride = lay.pp0_ystride; hb.pp0_cstride = lay.pp0_cstride;
                hb.out_fmt = XRING_VPU_HEVC_OUT_AUTO;
                CHECK(xring_vpu_hevc_build_frame_regs(&fr, &hb, ri) == 0);

                if (mut == 0) { ri->swreg[166] = 0u; ri->swreg[167] = 0u; }
                else if (mut == 1) { ri->swreg[170] = 0u; ri->swreg[171] = 0u; }
                else if (mut == 2) { ri->swreg[66] = 0u; ri->swreg[67] = 0u; }
                else if (mut == 3) { ri->swreg[401] = 0u; ri->swreg[402] = 0u; }
                else if (mut == 4) { ri->swreg[174] = 0u; ri->swreg[175] = 0x1000u; }
                else if (mut == 5) { ri->swreg[172] = 0u; ri->swreg[173] = 0x1000u; }
                else if (mut == 6) { ri->swreg[2] = 0x00003480u; }
                else if (mut == 7) { ri->swreg[3] = (ri->swreg[3] & 0x07FFFFFFu) | (15u << 27); }
                else if (mut == 8) { ri->swreg[4] &= ~0x1Fu; }
                else if (mut == 9) { ri->swreg[10] = 0u; }
                else if (mut == 10) { ri->swreg[314] = 0x02000200u; } /* wrong 512B stride */
                else if (mut == 11) { ri->swreg[384] = XRING_VPU_HEVC_PP0_SWREG384_P010; }
                else if (mut == 12) { ri->swreg[416] = 1u; }
                else if (mut == 13) { memset((uint8_t *)b[3].cpu_va + 0x400u, 0, 4u); }
                else if (mut == 14) { ((uint8_t *)b[3].cpu_va)[0] = 1u; }
                else if (mut == 15) { ri->swreg[385] = ri->swreg[64]; ri->swreg[386] = ri->swreg[65]; }
                else if (mut == 16) { ri->swreg[392] |= 0x80002000u; }

                memset(&ex, 0, sizeof(ex));
                CHECK(mdev.ioctl_fn(mdev.user_ctx, mfd, XRING_VPU_IOC_RESERVE_CMDBUF, &ex) == 0);
                CHECK(xring_vpu_hevc_build_vcmd(ri, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                                mv->status_pool_base_iova +
                                                    (uint64_t)ex.cmdbuf_id * XRING_VPU_VDEC_SLOT_BYTES,
                                                vcmd, sizeof(vcmd) / sizeof(vcmd[0]), &wc) == 0);
                CHECK(mdev.write_cmdbuf_fn(mdev.user_ctx, mfd, ex.cmdbuf_id, vcmd, wc) == 0);
                ex.cmdbuf_size = (uint16_t)(wc * 4u); ex.has_end_cmd = 1u;
                CHECK(mdev.ioctl_fn(mdev.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) == exp_err);
                CHECK(!mv->audit_passed);
                rel_id = ex.cmdbuf_id;
                CHECK(mdev.ioctl_fn(mdev.user_ctx, mfd, XRING_VPU_IOC_RELEASE_CMDBUF, &rel_id) == 0);
                for (bi = 7; bi >= 0; bi--)
                    mdma.unmap_and_free_fn(mdma.user_ctx, dh, &b[bi]);
                mdma.close_ctx_fn(mdma.user_ctx, dh);
                CHECK(mdev.close_fn(mdev.user_ctx, mfd) == 0);
                CHECK(mv->alloc_count == 8u && mv->free_count == 8u);
                xring_vpu_hevc_mock_vdec_destroy(mv);
            }

            /* P010 dirty low-6-bit detection + comparator accuracy */
            {
                struct xring_vpu_dev_ops mdev;
                struct xring_vpu_dmabuf_ops mdma;
                xring_vpu_read_status_fn msfn = NULL;
                void *msctx = NULL;
                struct xring_vpu_hevc_decode_opts opts;
                struct xring_vpu_hevc_decode_result rclean, rdirty;
                struct xring_vpu_p010_diff pd;
                uint8_t *pclean = NULL, *pdirty = NULL;
                size_t lclean = 0u, ldirty = 0u;

                CHECK(xring_vpu_hevc_mock_vdec_init(mv) == 0);
                xring_vpu_hevc_mock_vdec_get_ops(mv, &mdev, &msfn, &msctx, &mdma);
                memset(&opts, 0, sizeof(opts));
                opts.mock_mode = true; opts.dev_ops = &mdev; opts.dmabuf_ops = &mdma;
                opts.read_status_fn = msfn; opts.status_ctx = msctx;
                CHECK(xring_vpu_hevc_decode_frame(s10, s10_len, &opts, &pclean, &lclean, &rclean) == 0);
                CHECK(rclean.p010_low6_nonzero == 0u && lclean == 12288u);
                mv->inject_dirty_p010_low6 = true;
                CHECK(xring_vpu_hevc_decode_frame(s10, s10_len, &opts, &pdirty, &ldirty, &rdirty) == 0);
                CHECK(rdirty.p010_low6_nonzero == 1u);
                CHECK(xring_vpu_p010_compare(pdirty, pclean, 64u, 64u, &pd) == 0);
                CHECK(!pd.exact_match && pd.mismatch_bytes == 1u && pd.mismatch_samples == 1u);
                CHECK(pd.got_low6_nonzero == 1u && pd.ref_low6_nonzero == 0u);
                CHECK(pd.max_abs_diff_y10 == 0u && pd.max_abs_diff_uv10 == 0u && pd.max_abs_diff_raw == 0x15u);
                free(pclean);
                free(pdirty);
                xring_vpu_hevc_mock_vdec_destroy(mv);
            }

            /* HEVC-5: 1..8 alloc rollback + sync fail + -EIO recovery + post-poison + WAIT -EPERM */
            {
                uint32_t fi;
                for (fi = 1u; fi <= 8u; fi++) {
                    struct xring_vpu_dev_ops mdev;
                    struct xring_vpu_dmabuf_ops w_dma;
                    struct hevc_fail_alloc_ctx fa;
                    xring_vpu_read_status_fn msfn = NULL;
                    void *msctx = NULL;
                    struct xring_vpu_hevc_decode_opts opts;
                    uint8_t *px = NULL; size_t pl = 0u;
                    memset(&fa, 0, sizeof(fa));
                    fa.fail_on = fi;
                    CHECK(xring_vpu_hevc_mock_vdec_init(mv) == 0);
                    xring_vpu_hevc_mock_vdec_get_ops(mv, &mdev, &msfn, &msctx, &fa.inner);
                    w_dma.open_ctx_fn = hevc_fa_open; w_dma.close_ctx_fn = hevc_fa_close;
                    w_dma.alloc_and_map_fn = hevc_fa_alloc; w_dma.sync_fn = hevc_fa_sync;
                    w_dma.unmap_and_free_fn = hevc_fa_free; w_dma.user_ctx = &fa;
                    memset(&opts, 0, sizeof(opts));
                    opts.mock_mode = true; opts.dev_ops = &mdev; opts.dmabuf_ops = &w_dma;
                    opts.read_status_fn = msfn; opts.status_ctx = msctx;
                    CHECK(xring_vpu_hevc_decode_frame(s10, s10_len, &opts, &px, &pl, NULL) == -ENOMEM);
                    CHECK(px == NULL && mv->alloc_count == fi - 1u && mv->free_count == fi - 1u);
                    xring_vpu_hevc_mock_vdec_destroy(mv);
                }

                /* sync_fn failure injection (stream write, misc_linear write, pp0 read) -> 0 DMA leaks */
                for (fi = 1u; fi <= 17u; fi += 4u) {
                    struct xring_vpu_dev_ops mdev;
                    struct xring_vpu_dmabuf_ops w_dma;
                    struct hevc_fail_alloc_ctx fa;
                    xring_vpu_read_status_fn msfn = NULL;
                    void *msctx = NULL;
                    struct xring_vpu_hevc_decode_opts opts;
                    uint8_t *px = NULL; size_t pl = 0u;
                    memset(&fa, 0, sizeof(fa));
                    fa.sync_fail_on = fi;
                    CHECK(xring_vpu_hevc_mock_vdec_init(mv) == 0);
                    xring_vpu_hevc_mock_vdec_get_ops(mv, &mdev, &msfn, &msctx, &fa.inner);
                    w_dma.open_ctx_fn = hevc_fa_open; w_dma.close_ctx_fn = hevc_fa_close;
                    w_dma.alloc_and_map_fn = hevc_fa_alloc; w_dma.sync_fn = hevc_fa_sync;
                    w_dma.unmap_and_free_fn = hevc_fa_free; w_dma.user_ctx = &fa;
                    memset(&opts, 0, sizeof(opts));
                    opts.mock_mode = true; opts.dev_ops = &mdev; opts.dmabuf_ops = &w_dma;
                    opts.read_status_fn = msfn; opts.status_ctx = msctx;
                    CHECK(xring_vpu_hevc_decode_frame(s10, s10_len, &opts, &px, &pl, NULL) == -EIO);
                    CHECK(px == NULL && mv->alloc_count == 8u && mv->free_count == 8u);
                    xring_vpu_hevc_mock_vdec_destroy(mv);
                }

                /* -EIO from swreg[1] error bit followed by clean recovery on same mock instance */
                {
                    struct xring_vpu_dev_ops mdev;
                    struct xring_vpu_dmabuf_ops mdma;
                    xring_vpu_read_status_fn msfn = NULL;
                    void *msctx = NULL;
                    struct xring_vpu_hevc_decode_opts opts;
                    struct xring_vpu_hevc_decode_result hres;
                    uint8_t *px = NULL; size_t pl = 0u;

                    CHECK(xring_vpu_hevc_mock_vdec_init(mv) == 0);
                    xring_vpu_hevc_mock_vdec_get_ops(mv, &mdev, &msfn, &msctx, &mdma);
                    memset(&opts, 0, sizeof(opts));
                    opts.mock_mode = true; opts.dev_ops = &mdev; opts.dmabuf_ops = &mdma;
                    opts.read_status_fn = msfn; opts.status_ctx = msctx;

                    mv->override_status_swreg1 = true;
                    mv->inject_status_swreg1 = XRING_VPU_SWREG1_ERROR_MASK;
                    CHECK(xring_vpu_hevc_decode_frame(s10, s10_len, &opts, &px, &pl, &hres) == -EIO);
                    CHECK(px == NULL && mv->alloc_count == 8u && mv->free_count == 8u);

                    mv->override_status_swreg1 = false;
                    CHECK(xring_vpu_hevc_decode_frame(s10, s10_len, &opts, &px, &pl, &hres) == 0);
                    CHECK(px != NULL && pl == 12288u && hres.dec_rdy_int &&
                          mv->alloc_count == 16u && mv->free_count == 16u);
                    free(px); px = NULL;

                    /* Post-job poison rejection */
                    mv->inject_post_poison = true;
                    mv->post_job_hw_build_id = 0x7D7D7D7Du;
                    CHECK(xring_vpu_hevc_decode_frame(s8, s8_len, &opts, &px, &pl, &hres) < 0);
                    CHECK(px == NULL && mv->alloc_count == mv->free_count);
                    xring_vpu_hevc_mock_vdec_destroy(mv);
                }
            }
            free(mv);
        }
    }

    /* HEVC-6: 8-thread TSan concurrent decode */
    {
        pthread_t th[8];
        uint32_t ti;
        for (ti = 0u; ti < 8u; ti++)
            CHECK(pthread_create(&th[ti], NULL, hevc_tsan_worker, (void *)(uintptr_t)ti) == 0);
        for (ti = 0u; ti < 8u; ti++)
            CHECK(pthread_join(th[ti], NULL) == 0);
    }

    /* HEVC-7: 20,000-round deterministic grammar-mutated + random HEVC parser fuzz */
    {
        uint64_t seed = UINT64_C(0x484556433236355F);
        uint8_t fbuf[512];
        uint32_t round;
        for (round = 0u; round < 20000u; round++) {
            size_t flen;
            struct xring_vpu_hevc_frame ffr;
            struct xring_vpu_hevc_stream_inspect fsi;
            uint32_t m;
            seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
            if ((round & 3u) != 0u) {
                const uint8_t *base = ((round & 1u) != 0u) ? s10 : s8;
                size_t blen = ((round & 1u) != 0u) ? s10_len : s8_len;
                memcpy(fbuf, base, blen);
                flen = ((round % 7u) == 0u) ? (1u + (size_t)(seed % blen)) : blen;
                for (m = 0u; m < 1u + (uint32_t)(seed % 4u); m++) {
                    seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
                    fbuf[seed % flen] ^= (uint8_t)(1u + ((seed >> 8) & 0xFFu));
                }
            } else {
                flen = 1u + (size_t)(seed % 256u);
                for (m = 0u; m < flen; m++) {
                    seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
                    fbuf[m] = (uint8_t)(seed & 0xFFu);
                }
            }
            (void)xring_vpu_hevc_parse_frame(fbuf, flen, &ffr);
            if ((round & 3u) == 0u)
                (void)xring_vpu_hevc_inspect_stream(fbuf, flen, &fsi);
        }
        CHECK(round == 20000u);
    }

    free(ri);
}

struct venc_tsan_arg {
    uint32_t tid;
    int      rc;
};

static void *venc_tsan_worker(void *p)
{
    struct venc_tsan_arg *a = (struct venc_tsan_arg *)p;
    struct xring_vpu_h264_enc_params ep;
    struct xring_vpu_h264_encode_opts eo;
    struct xring_vpu_h264_encode_result *er =
        (struct xring_vpu_h264_encode_result *)calloc(1u, sizeof(*er));
    uint32_t w = ((a->tid & 1u) == 0u) ? 64u : 128u;
    uint32_t h = ((a->tid & 1u) == 0u) ? 64u : 128u;
    uint32_t qp = (a->tid * 7u) % 52u;
    size_t nsz = (size_t)w * (size_t)h * 3u / 2u;
    uint8_t *nv = (uint8_t *)malloc(nsz);
    size_t nlen = 0u;
    uint8_t *h264 = NULL;
    size_t hlen = 0u;
    uint32_t iter;

    a->rc = 0;
    if (!er || !nv ||
        xring_vpu_h264_enc_synth_nv12_pattern(w, h, a->tid, nv, nsz, &nlen) != 0) {
        free(er);
        free(nv);
        a->rc = -ENOMEM;
        return NULL;
    }

    for (iter = 0u; iter < 4u; iter++) {
        xring_vpu_h264_enc_params_default(&ep, w, h, (qp + iter) % 52u);
        memset(&eo, 0, sizeof(eo));
        eo.mock_mode = true;
        eo.abi_mode = (iter == 0u) ? XRING_VPU_VENC_ABI_LEGACY_48B
                    : (iter == 1u) ? XRING_VPU_VENC_ABI_OS4_64B
                    : (iter == 2u) ? XRING_VPU_VENC_ABI_OS4_64B_JMP
                                   : XRING_VPU_VENC_ABI_AUTO;
        eo.mock_kernel_abi = (iter == 3u) ? XRING_VPU_VENC_MOCK_KERNEL_OS4_64B
                                          : XRING_VPU_VENC_MOCK_KERNEL_DUAL;
        eo.verify_loopback = (iter == 0u);
        if (xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) != 0 ||
            !h264 || hlen < 20u || !er->mock_audit_passed ||
            er->dmabufs_allocated != 10u || er->dmabufs_freed != 10u ||
            (iter == 0u && !er->loopback_passed)) {
            free(h264);
            a->rc = -EIO;
            break;
        }
        free(h264);
        h264 = NULL;
    }

    free(nv);
    free(er);
    return NULL;
}

static int venc_mut_raw_submit(struct xring_vpu_h264_mock_venc *m,
                               const uint32_t *words,
                               size_t word_count,
                               bool has_end_cmd)
{
    struct xring_vpu_dev_ops dops;
    struct xring_vpu_venc_exchange_param ex;
    int fd;
    int rc;

    xring_vpu_h264_mock_venc_get_ops(m, &dops, NULL, NULL, NULL);
    fd = dops.open_fn(dops.user_ctx, "/dev/xring_venc");
    if (fd < 0)
        return fd;
    memset(&ex, 0, sizeof(ex));
    ex.module_type = XRING_VCMD_MOD_ENCODER;
    ex.cmdbuf_size = XRING_VPU_VDEC_SLOT_BYTES;
    ex.core_mask = 1u;
    ex.has_end_cmd = has_end_cmd ? 1u : 0u;
    rc = dops.ioctl_fn(dops.user_ctx, fd, XRING_VPU_VENC_IOC_RESERVE, &ex);
    if (rc != 0) {
        (void)dops.close_fn(dops.user_ctx, fd);
        return rc;
    }
    rc = dops.write_cmdbuf_fn(dops.user_ctx, fd, ex.cmdbuf_id, words, word_count);
    if (rc == 0) {
        ex.cmdbuf_size = (uint16_t)(word_count * sizeof(uint32_t));
        rc = dops.ioctl_fn(dops.user_ctx, fd, XRING_VPU_VENC_IOC_LINK_RUN, &ex);
    }
    (void)dops.close_fn(dops.user_ctx, fd);
    return rc;
}

struct ut_venc_wrap_ctx {
    struct xring_vpu_dev_ops orig;
    uint16_t                 override_main_off;
    uint32_t                 open_calls;
    uint32_t                 fail_open_after;
    int                      fail_open_rc;
    bool                     corrupt_reserve_size;
    uint16_t                 bad_reserve_size;
    int                      fail_reserve_rc;
};

static int ut_venc_wrap_open(void *ctx, const char *path)
{
    struct ut_venc_wrap_ctx *wc = (struct ut_venc_wrap_ctx *)ctx;
    wc->open_calls++;
    if (wc->fail_open_after != 0u && wc->open_calls > wc->fail_open_after)
        return wc->fail_open_rc;
    return wc->orig.open_fn(wc->orig.user_ctx, path);
}

static int ut_venc_wrap_close(void *ctx, int fd)
{
    struct ut_venc_wrap_ctx *wc = (struct ut_venc_wrap_ctx *)ctx;
    return wc->orig.close_fn(wc->orig.user_ctx, fd);
}

static int ut_venc_wrap_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    struct ut_venc_wrap_ctx *wc = (struct ut_venc_wrap_ctx *)ctx;
    int rc;
    if (req == XRING_VPU_VENC_IOC_RESERVE && wc->fail_reserve_rc != 0)
        return wc->fail_reserve_rc;
    rc = wc->orig.ioctl_fn(wc->orig.user_ctx, fd, req, arg);
    if (rc == 0 && arg && req == XRING_VPU_VENC_IOC_GET_VCMD && wc->override_main_off != 0u) {
        struct xring_vpu_venc_config_param *vcp = (struct xring_vpu_venc_config_param *)arg;
        vcp->submodule_main_addr = wc->override_main_off;
    }
    if (rc == 0 && arg && req == XRING_VPU_VENC_IOC_RESERVE && wc->corrupt_reserve_size) {
        uint8_t *raw = (uint8_t *)arg;
        raw[0x0Au] = (uint8_t)(wc->bad_reserve_size & 0xFFu);
        raw[0x0Bu] = (uint8_t)((wc->bad_reserve_size >> 8) & 0xFFu);
    }
    return rc;
}

static int ut_venc_wrap_read_regbuf(void *ctx, int fd, uint32_t off, uint32_t *val)
{
    struct ut_venc_wrap_ctx *wc = (struct ut_venc_wrap_ctx *)ctx;
    return wc->orig.read_regbuf_fn(wc->orig.user_ctx, fd, off, val);
}

static int ut_venc_wrap_write_cmdbuf(void *ctx, int fd, uint16_t slot,
                                     const uint32_t *words, size_t count)
{
    struct ut_venc_wrap_ctx *wc = (struct ut_venc_wrap_ctx *)ctx;
    return wc->orig.write_cmdbuf_fn(wc->orig.user_ctx, fd, slot, words, count);
}

static int ut_venc_dummy_build(void *ctx, uint16_t slot, uint64_t status_iova,
                               uint32_t *out, size_t max_words, size_t *out_wc)
{
    (void)ctx; (void)slot; (void)status_iova; (void)out; (void)max_words; (void)out_wc;
    return -EINVAL;
}

static void test_vc9000e_h264_encode(void)
{
    /* VENC-1: Exact #254 golden 64x64 QP=26 SPS (11B) & PPS (8B), multi-res + QP 0..51. */
    {
        static const uint8_t exp_sps[11] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x67u, 0x42u, 0xC0u, 0x0Au, 0xF4u, 0x21u, 0x32u
        };
        static const uint8_t exp_pps[8] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x68u, 0xCEu, 0x3Cu, 0x80u
        };
        static const uint32_t res_pairs[7][2] = {
            {64u, 64u}, {72u, 72u}, {128u, 128u}, {320u, 240u},
            {1280u, 720u}, {1920u, 1080u}, {4096u, 2160u}
        };
        uint8_t hdr[128];
        size_t hlen = 0u, slen = 0u, plen = 0u;
        uint32_t qp;
        size_t ri;

        CHECK(xring_vpu_h264_enc_emit_sps_pps_annexb(64u, 64u, 26u, hdr, sizeof(hdr),
                                                     &hlen, &slen, &plen) == 0);
        CHECK(slen == 11u && plen == 8u && hlen == 19u);
        CHECK(memcmp(hdr, exp_sps, 11u) == 0);
        CHECK(memcmp(hdr + 11u, exp_pps, 8u) == 0);
        CHECK(xring_vpu_h264_enc_emit_sps_pps_annexb(64u, 64u, 26u, hdr, 10u,
                                                     &hlen, NULL, NULL) == -ENOSPC);
        CHECK(xring_vpu_h264_enc_emit_sps_pps_annexb(64u, 64u, 26u, NULL, 64u,
                                                     &hlen, NULL, NULL) == -EINVAL);

        for (ri = 0u; ri < 7u; ri++) {
            uint32_t w = res_pairs[ri][0];
            uint32_t h = res_pairs[ri][1];
            size_t idr_cap = (size_t)(((w + 15u) / 16u) * ((h + 15u) / 16u)) + 64u;
            uint8_t *idr = (uint8_t *)malloc(idr_cap);
            size_t idr_len = 0u;
            uint8_t *full = NULL;
            size_t full_len = 0u;
            struct xring_vpu_h264_idr_frame parsed;
            CHECK(idr != NULL);
            if (!idr)
                continue;
            CHECK(xring_vpu_h264_enc_emit_sps_pps_annexb(w, h, 26u, hdr, sizeof(hdr),
                                                         &hlen, &slen, &plen) == 0);
            CHECK(xring_vpu_h264_enc_synth_mock_idr_slice(w, h, true, idr, idr_cap, &idr_len) == 0);
            CHECK(xring_vpu_h264_enc_assemble_annexb(hdr, hlen, idr, idr_len,
                                                     idr_cap, &full, &full_len, NULL) == 0);
            CHECK(xring_vpu_h264_parse_baseline_idr(full, full_len, &parsed) == 0);
            CHECK(parsed.sps.display_width == w && parsed.sps.display_height == h);
            CHECK(parsed.sps.coded_width == ((w + 15u) & ~15u) &&
                  parsed.sps.coded_height == ((h + 15u) & ~15u));
            CHECK(parsed.sps.profile_idc == 66u && (parsed.sps.constraint_flags & 0x40u) != 0u);
            CHECK(parsed.pps.entropy_coding_mode_flag == 0u &&
                  parsed.pps.deblocking_filter_control_present_flag == 1u &&
                  parsed.pps.pic_init_qp_minus26 == 0);
            free(full);
            free(idr);
        }

        /* Exhaustive QP 0..51 round-trip via H.264 parser. */
        for (qp = 0u; qp <= 51u; qp++) {
            uint8_t idr[64];
            size_t idr_len = 0u;
            uint8_t *full = NULL;
            size_t full_len = 0u;
            struct xring_vpu_h264_idr_frame parsed;
            CHECK(xring_vpu_h264_enc_emit_sps_pps_annexb(64u, 64u, qp, hdr, sizeof(hdr),
                                                         &hlen, NULL, NULL) == 0);
            CHECK(xring_vpu_h264_enc_synth_mock_idr_slice(64u, 64u, true, idr, sizeof(idr),
                                                          &idr_len) == 0);
            CHECK(xring_vpu_h264_enc_assemble_annexb(hdr, hlen, idr, idr_len,
                                                     sizeof(idr), &full, &full_len, NULL) == 0);
            CHECK(xring_vpu_h264_parse_baseline_idr(full, full_len, &parsed) == 0);
            CHECK(parsed.pps.pic_init_qp_minus26 == (int8_t)((int32_t)qp - 26));
            free(full);
        }
    }

    /* VENC-2: Exact #254 golden 64x64 QP=26 ALL 531 swreg[0..530] audit + multi-res & A/B knobs. */
    {
        struct xring_vpu_h264_enc_params ep;
        struct xring_vpu_h264_enc_buf_layout lay;
        struct xring_vpu_h264_enc_hw_bufs hb;
        struct xring_vpu_h264_enc_reg_image *ri =
            (struct xring_vpu_h264_enc_reg_image *)calloc(1u, sizeof(*ri));
        uint32_t exp[XRING_VPU_H264_ENC_SWREG_COUNT];
        uint32_t k;
        uint32_t diffs = 0u;

        CHECK(ri != NULL);
        xring_vpu_h264_enc_params_default(&ep, 64u, 64u, 26u);
        CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == 0);
        CHECK(lay.out_strm_bytes == 65536u && lay.rec_y_bytes == 4096u &&
              lay.rec_c_bytes == 4096u && lay.rec_4n_bytes == 4096u &&
              lay.size_tbl_bytes == 4096u && lay.colctbs_store_bytes == 4096u &&
              lay.colctbs_load_bytes == 4096u && lay.ref_lu_stride == 256u &&
              lay.ref_ch_stride == 256u && lay.level_idc == 10u);

        memset(&hb, 0, sizeof(hb));
        hb.in_y_iova          = UINT64_C(0x0000000100100000); hb.in_y_bytes          = 4096u;
        hb.in_uv_iova         = UINT64_C(0x0000000100200000); hb.in_uv_bytes         = 4096u;
        hb.in_cr_iova         = UINT64_C(0x0000000100300000); hb.in_cr_bytes         = 4096u;
        hb.out_strm_iova      = UINT64_C(0x0000000200400000); hb.out_strm_bytes      = 65536u;
        hb.out_strm_limit     = 65536u;
        hb.size_tbl_iova      = UINT64_C(0x0000000200500000); hb.size_tbl_bytes      = 4096u;
        hb.rec_y_iova         = UINT64_C(0x0000000300600000); hb.rec_y_bytes         = 4096u;
        hb.rec_c_iova         = UINT64_C(0x0000000300700000); hb.rec_c_bytes         = 4096u;
        hb.rec_4n_iova        = UINT64_C(0x0000000300800000); hb.rec_4n_bytes        = 4096u;
        hb.colctbs_store_iova = UINT64_C(0x0000000400900000); hb.colctbs_store_bytes = 4096u;
        hb.colctbs_load_iova  = UINT64_C(0x0000000400A00000); hb.colctbs_load_bytes  = 4096u;

        CHECK(xring_vpu_h264_enc_build_idr_swregs(&ep, &hb, ri) == 0);
        memset(exp, 0, sizeof(exp));
        exp[1]   = 0x000009FDu;
        exp[2]   = 0x000000F0u;
        exp[3]   = 0x3C110000u;
        exp[4]   = 0x4090000Au;
        exp[5]   = 0x02004102u;
        exp[6]   = 0x00000002u;
        exp[7]   = 0x68001A00u;
        exp[8]   = 0x00400000u; exp[59]  = 0x00000002u;
        exp[9]   = 0x00010000u;
        exp[10]  = 0x00500000u; exp[58]  = 0x00000002u;
        exp[12]  = 0x00100000u; exp[53]  = 0x00000001u;
        exp[13]  = 0x00200000u; exp[54]  = 0x00000001u;
        exp[14]  = 0x00300000u; exp[55]  = 0x00000001u;
        exp[15]  = 0x00600000u; exp[56]  = 0x00000003u;
        exp[16]  = 0x00700000u; exp[57]  = 0x00000003u;
        exp[23]  = 0xFFFFFFFFu; exp[24]  = 0xFFFFFFFFu; exp[25] = 0xFFFFFFFFu;
        exp[26]  = 0x7E9FAB14u; exp[27]  = 0xB1706300u;
        exp[38]  = 0x10001000u;
        exp[72]  = 0x00800000u; exp[73]  = 0x00000003u;
        exp[81]  = 0x10000000u;
        exp[114] = 0x00900000u; exp[115] = 0x00000004u;
        exp[116] = 0x00A00000u; exp[117] = 0x00000004u;
        exp[118] = 0x00000001u;
        exp[170] = 0x00000001u; exp[171] = 0x00000001u;
        exp[172] = 0x00000340u; exp[173] = 0x0000034Au;
        exp[190] = 0x0C000000u; exp[191] = 0x14000000u;
        exp[193] = 0x00100108u; exp[194] = 0x0010011Cu;
        exp[195] = 0x0000FFF0u; exp[196] = 0x00100000u;
        exp[201] = 0x05050505u; exp[203] = 0x05000101u;
        exp[208] = 0x78001FF0u; exp[209] = 0xFFFFFFE0u;
        exp[210] = 0x00040FF8u; exp[211] = 0x00040FF8u;
        exp[212] = 0x00100FF8u; exp[213] = 0x00003FE0u;
        exp[236] = 0x00002000u; exp[237] = 0x00100000u;
        exp[244] = 0x00000004u; exp[246] = 0x00001000u;
        exp[248] = 0x00000001u; exp[249] = 0x00FFF7F8u;
        for (k = 252u; k <= 259u; k++)
            exp[k] = 0xFFFFFFFCu;
        exp[260] = 0x01010101u; exp[261] = 0x00000400u;
        exp[272] = 0xFFFFFFFFu; exp[277] = 0x21000000u;
        exp[281] = 0x00000004u;

        for (k = 0u; k < XRING_VPU_H264_ENC_SWREG_COUNT; k++) {
            if (ri->swreg[k] != exp[k])
                diffs++;
        }
        CHECK(diffs == 0u);
        CHECK(ri->swreg5_trigger == 0x02004103u);

        /* VENC-3: 10-step VCMD builder (END=556w, JMP v1.5.0=562w, JMP v1.5.5=558w). */
        {
            uint32_t vbuf[600];
            size_t vw = 0u;
            uint64_t st_iova = UINT64_C(0x000000050FE02000);
            CHECK(xring_vpu_h264_enc_build_idr_vcmd(ri, XRING_VPU_VENC_MAIN_OFF, st_iova,
                                                    XRING_VPU_VCMD_HW_VER_1_5_0, true,
                                                    vbuf, 600u, &vw) == 0);
            CHECK(vw == 556u && vbuf[0] == 0xB0010068u && vbuf[4] == 0x0A121004u &&
                  vbuf[536] == 0x08011014u && vbuf[537] == 0x02004103u &&
                  vbuf[538] == 0x48000001u && vbuf[540] == 0xB2121000u &&
                  vbuf[541] == 0x0FE02000u && vbuf[542] == 0x00000005u &&
                  vbuf[544] == 0xD0001014u && vbuf[545] == 0xFFFFFFFEu &&
                  vbuf[546] == 0xD0001004u && vbuf[547] == 0xFFFFFFFFu &&
                  vbuf[548] == 0xD00011D8u && vbuf[549] == 0xFFFFFFFFu &&
                  vbuf[550] == 0xB01B0000u && vbuf[554] == 0x10000000u && vbuf[555] == 0u);

            CHECK(xring_vpu_h264_enc_build_idr_vcmd(ri, XRING_VPU_VENC_MAIN_OFF, st_iova,
                                                    XRING_VPU_VCMD_HW_VER_1_5_0, false,
                                                    vbuf, 600u, &vw) == 0);
            CHECK(vw == 562u && vbuf[0] == 0xC8000000u && vbuf[4] == 0xB0010068u &&
                  vbuf[558] == 0xC8000000u);

            CHECK(xring_vpu_h264_enc_build_idr_vcmd(ri, XRING_VPU_VENC_MAIN_OFF, st_iova,
                                                    XRING_VPU_VCMD_HW_VER_1_5_5, false,
                                                    vbuf, 600u, &vw) == 0);
            CHECK(vw == 558u && vbuf[0] == 0xB0010068u && vbuf[554] == 0xC8000000u);

            /* Insufficient buffer & bad main_off & armed enc_e rejected. */
            CHECK(xring_vpu_h264_enc_build_idr_vcmd(ri, XRING_VPU_VENC_MAIN_OFF, st_iova,
                                                    XRING_VPU_VCMD_HW_VER_1_5_0, true,
                                                    vbuf, 555u, &vw) == -ENOSPC);
            CHECK(xring_vpu_h264_enc_build_idr_vcmd(ri, 0xFFFFu, st_iova,
                                                    XRING_VPU_VCMD_HW_VER_1_5_0, true,
                                                    vbuf, 600u, &vw) == -EINVAL);
            /* R2-1: main_off < 0x100 overlaps VCMD controller MMIO (SW_RESET/EXT_INT_GATE). */
            CHECK(xring_vpu_h264_enc_build_idr_vcmd(ri, 0x0000u, st_iova,
                                                    XRING_VPU_VCMD_HW_VER_1_5_0, true,
                                                    vbuf, 600u, &vw) == -EINVAL);
            CHECK(xring_vpu_h264_enc_build_idr_vcmd(ri, 0x00FCu, st_iova,
                                                    XRING_VPU_VCMD_HW_VER_1_5_0, true,
                                                    vbuf, 600u, &vw) == -EINVAL);
            /* R2-3: Invalid vcmd_hw_ver upper 16 bits != 0x4342 rejected. */
            CHECK(xring_vpu_h264_enc_build_idr_vcmd(ri, XRING_VPU_VENC_MAIN_OFF, st_iova,
                                                    0x00001500u, true,
                                                    vbuf, 600u, &vw) == -EINVAL);
            CHECK(xring_vpu_h264_enc_build_idr_vcmd(ri, XRING_VPU_VENC_MAIN_OFF, st_iova,
                                                    0xDEAD1505u, false,
                                                    vbuf, 600u, &vw) == -EINVAL);
            CHECK(xring_vpu_h264_enc_build_idr_vcmd(ri, XRING_VPU_VENC_MAIN_OFF, 0u,
                                                    XRING_VPU_VCMD_HW_VER_1_5_0, true,
                                                    vbuf, 600u, &vw) == -EINVAL);
            ri->swreg[5] |= 1u;
            CHECK(xring_vpu_h264_enc_build_idr_vcmd(ri, XRING_VPU_VENC_MAIN_OFF, st_iova,
                                                    XRING_VPU_VCMD_HW_VER_1_5_0, true,
                                                    vbuf, 600u, &vw) == -EINVAL);
        }

        /* Explicit A/B knobs (swreg[2]=0x0000ff00 legacy swap, swreg[4] max_trb=0/mode=1, swreg[213]=64). */
        ep.strm_swap = 0xFu; ep.pic_swap = 0xFu; ep.roi_swap = 0u; ep.ctb_rc_swap = 0u;
        ep.max_trb_size = 0u; ep.output_strm_mode = 1u; ep.ref_ds_lu_stride = 64u;
        ep.nal_size_write = false;
        CHECK(xring_vpu_h264_enc_build_idr_swregs(&ep, &hb, ri) == 0);
        CHECK(ri->swreg[2] == 0x0000FF00u && ri->swreg[4] == 0x4084000Au &&
              ri->swreg[6] == 0x00000000u && ri->swreg[213] == 0x00103FE0u);

        /* R3-2: swreg[38][19:6] rowlength tracks input_lu_stride, zeroed when >= 16384. */
        {
            struct xring_vpu_h264_enc_hw_bufs hb_st = hb;
            xring_vpu_h264_enc_params_default(&ep, 64u, 64u, 26u);
            ep.input_lu_stride = 128u;
            hb_st.in_y_bytes = 8192u;
            hb_st.in_uv_bytes = 4096u;
            CHECK(xring_vpu_h264_enc_build_idr_swregs(&ep, &hb_st, ri) == 0);
            CHECK(ri->swreg[38] == 0x10002000u && ri->swreg[210] == 0x00080FF8u);
            ep.input_lu_stride = 16384u;
            hb_st.in_y_bytes = 16384u * 64u;
            hb_st.in_uv_bytes = 16384u * 32u;
            hb_st.in_uv_iova = UINT64_C(0x0000000101000000);
            hb_st.in_cr_iova = UINT64_C(0x0000000102000000);
            CHECK(xring_vpu_h264_enc_build_idr_swregs(&ep, &hb_st, ri) == 0);
            CHECK(ri->swreg[38] == 0x10000000u && ri->swreg[210] == ((16384u << 12) | 0xFF8u));
        }

        /* R3-3: H.264 non-16-multiple xfill/yfill in swreg[193][7:4] (and swreg[38][5:1]). */
        {
            struct xring_vpu_h264_enc_buf_layout lf;
            struct xring_vpu_h264_enc_hw_bufs hbf;
            static const struct { uint32_t w; uint32_t h; uint32_t exp193; } fcases[3] = {
                { 1920u, 1080u, 0x00100118u },
                { 72u,   64u,   0x00100148u },
                { 72u,   1080u, 0x00100158u }
            };
            size_t fi;
            for (fi = 0u; fi < 3u; fi++) {
                uint64_t base = UINT64_C(0x0000000100000000);
                xring_vpu_h264_enc_params_default(&ep, fcases[fi].w, fcases[fi].h, 26u);
                CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lf) == 0);
                memset(&hbf, 0, sizeof(hbf));
                hbf.in_y_iova = base; hbf.in_y_bytes = lf.in_y_bytes; base += 0x01000000u;
                hbf.in_uv_iova = base; hbf.in_uv_bytes = lf.in_uv_bytes; base += 0x01000000u;
                hbf.in_cr_iova = base; hbf.in_cr_bytes = lf.in_cr_guard_bytes; base += 0x01000000u;
                hbf.out_strm_iova = base; hbf.out_strm_bytes = lf.out_strm_bytes;
                hbf.out_strm_limit = (uint32_t)lf.out_strm_bytes; base += 0x01000000u;
                hbf.size_tbl_iova = base; hbf.size_tbl_bytes = lf.size_tbl_bytes; base += 0x01000000u;
                hbf.rec_y_iova = base; hbf.rec_y_bytes = lf.rec_y_bytes; base += 0x01000000u;
                hbf.rec_c_iova = base; hbf.rec_c_bytes = lf.rec_c_bytes; base += 0x01000000u;
                hbf.rec_4n_iova = base; hbf.rec_4n_bytes = lf.rec_4n_bytes; base += 0x01000000u;
                hbf.colctbs_store_iova = base; hbf.colctbs_store_bytes = lf.colctbs_store_bytes; base += 0x01000000u;
                hbf.colctbs_load_iova = base; hbf.colctbs_load_bytes = lf.colctbs_load_bytes;
                CHECK(xring_vpu_h264_enc_build_idr_swregs(&ep, &hbf, ri) == 0);
                CHECK(ri->swreg[193] == fcases[fi].exp193);
                CHECK((ri->swreg[38] & 0x3Fu) == 0u);
            }
        }

        /* VENC-4: Explicit full alias in_cr == in_uv allowed; partial overlap rejected! */
        xring_vpu_h264_enc_params_default(&ep, 64u, 64u, 26u);
        hb.in_cr_iova = hb.in_uv_iova;
        hb.in_cr_bytes = hb.in_uv_bytes;
        CHECK(xring_vpu_h264_enc_build_idr_swregs(&ep, &hb, ri) == 0);
        hb.in_cr_iova = hb.in_uv_iova + 64u; /* partial overlap */
        CHECK(xring_vpu_h264_enc_build_idr_swregs(&ep, &hb, ri) == -EINVAL);
        hb.in_cr_iova = UINT64_C(0x0000000100300000);

        /* Zero IOVA, unaligned IOVA, wraparound, and overlap on 4 implicit aux pairs. */
        {
            uint64_t *ptrs[10] = {
                &hb.in_y_iova, &hb.in_uv_iova, &hb.in_cr_iova, &hb.out_strm_iova,
                &hb.size_tbl_iova, &hb.rec_y_iova, &hb.rec_c_iova, &hb.rec_4n_iova,
                &hb.colctbs_store_iova, &hb.colctbs_load_iova
            };
            size_t pi;
            for (pi = 0u; pi < 10u; pi++) {
                uint64_t saved = *ptrs[pi];
                *ptrs[pi] = 0u;
                CHECK(xring_vpu_h264_enc_build_idr_swregs(&ep, &hb, ri) == -EINVAL);
                *ptrs[pi] = saved + 32u; /* misaligned (not 64B) */
                CHECK(xring_vpu_h264_enc_build_idr_swregs(&ep, &hb, ri) == -EINVAL);
                *ptrs[pi] = UINT64_MAX - 63u; /* wraparound */
                CHECK(xring_vpu_h264_enc_build_idr_swregs(&ep, &hb, ri) == -EOVERFLOW);
                *ptrs[pi] = saved;
            }
            /* Pairwise alias between implicit aux buffers rejected. */
            hb.colctbs_load_iova = hb.colctbs_store_iova;
            CHECK(xring_vpu_h264_enc_build_idr_swregs(&ep, &hb, ri) == -EINVAL);
            hb.colctbs_load_iova = UINT64_C(0x0000000400A00000);
            hb.rec_4n_iova = hb.rec_c_iova;
            CHECK(xring_vpu_h264_enc_build_idr_swregs(&ep, &hb, ri) == -EINVAL);
            hb.rec_4n_iova = UINT64_C(0x0000000300800000);
            hb.size_tbl_iova = hb.out_strm_iova + 4096u;
            CHECK(xring_vpu_h264_enc_build_idr_swregs(&ep, &hb, ri) == -EINVAL);
            hb.size_tbl_iova = UINT64_C(0x0000000200500000);
        }

        /* Invalid dims, odd dims, non-multiple-of-8, QP>51, overflow, bad strides. */
        {
            static const uint32_t bad_dims[11][2] = {
                {0u, 64u}, {64u, 0u}, {16u, 16u}, {56u, 64u}, {63u, 64u},
                {64u, 65u}, {66u, 64u}, {68u, 64u}, {100u, 64u},
                {4104u, 64u}, {UINT32_MAX, UINT32_MAX}
            };
            size_t bi;
            for (bi = 0u; bi < 11u; bi++) {
                xring_vpu_h264_enc_params_default(&ep, bad_dims[bi][0], bad_dims[bi][1], 26u);
                CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == -EINVAL);
            }
            xring_vpu_h264_enc_params_default(&ep, 64u, 64u, 52u);
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == -EINVAL);
            xring_vpu_h264_enc_params_default(&ep, 64u, 64u, UINT32_MAX);
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == -EINVAL);
            xring_vpu_h264_enc_params_default(&ep, 64u, 64u, 26u);
            ep.input_lu_stride = 56u;
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == -EINVAL);
            ep.input_lu_stride = 68u;
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == -EINVAL);
            ep.input_lu_stride = 0u; ep.input_ch_stride = 32u;
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == -EINVAL);
            ep.ab_half_ch_stride = true;
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == 0 && lay.input_ch_stride == 32u);
            /* R2-9: For >64x64 ab_half_ch_stride keeps full NV12 UV buffer (no SMMU OOB!). */
            xring_vpu_h264_enc_params_default(&ep, 1280u, 720u, 26u);
            ep.ab_half_ch_stride = true;
            ep.input_ch_stride = 640u;
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == 0 &&
                  lay.input_ch_stride == 640u && lay.in_uv_bytes == 462848u);
            /* R3-6: ab_half_ch_stride strictly requires input_ch_stride == width/2. */
            xring_vpu_h264_enc_params_default(&ep, 128u, 128u, 26u);
            ep.ab_half_ch_stride = true;
            ep.input_ch_stride = 0u;
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == -EINVAL);
            ep.input_ch_stride = 96u;
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == -EINVAL);
            ep.input_lu_stride = 256u;
            ep.input_ch_stride = 128u;
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == -EINVAL);
            /* R3-5: ITU-T H.264 Annex A.3.1 (f)/(g) single-dimension level_idc bounds. */
            xring_vpu_h264_enc_params_default(&ep, 1024u, 64u, 26u);
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == 0 && lay.level_idc == 21u);
            xring_vpu_h264_enc_params_default(&ep, 1280u, 64u, 26u);
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == 0 && lay.level_idc == 30u);
            xring_vpu_h264_enc_params_default(&ep, 4096u, 64u, 26u);
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == 0 && lay.level_idc == 40u);
            xring_vpu_h264_enc_params_default(&ep, 64u, 4096u, 26u);
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == 0 && lay.level_idc == 40u);
            /* R2-2 & R2-10: 4096x4096 uses Level 6.0 (60); >64 MiB stride rejected -EOVERFLOW. */
            xring_vpu_h264_enc_params_default(&ep, 4096u, 4096u, 26u);
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == 0 &&
                  lay.level_idc == 60u && lay.in_y_bytes == (16u * 1024u * 1024u));
            ep.input_lu_stride = 16384u;
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == 0 &&
                  lay.in_y_bytes == (64u * 1024u * 1024u));
            ep.input_lu_stride = 16392u; /* exceeds XRING_VPU_H264_ENC_MAX_STRIDE (16384) */
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == -EINVAL);
            ep.input_lu_stride = 0u;
            ep.ref_ds_lu_stride = 262128u; /* max 16B-aligned ds_stride: 67,104,768 B <= 64 MiB */
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == 0 &&
                  lay.rec_4n_bytes == 67104768u);
            xring_vpu_h264_enc_params_default(&ep, 64u, 64u, 26u);
            /* R2-4: assemble_annexb rejects non-SPS sps_pps; emit zeroes out lengths on fail. */
            {
                static const uint8_t bad_hdr_raw[8] = {0x00u, 0x00u, 0x00u, 0x01u, 0x68u, 0xCEu, 0x3Cu, 0x80u};
                static const uint8_t bad_hdr_nri0[8] = {0x00u, 0x00u, 0x00u, 0x01u, 0x07u, 0x42u, 0xC0u, 0x0Au};
                static const uint8_t bad_hdr_nosc[8] = {0x67u, 0x42u, 0xC0u, 0x0Au, 0xF4u, 0x21u, 0x32u, 0x00u};
                static const uint8_t bad_hdr_sps_only[11] = {
                    0x00u, 0x00u, 0x00u, 0x01u, 0x67u, 0x42u, 0xC0u, 0x0Au, 0xF4u, 0x21u, 0x32u
                };
                static const uint8_t bad_hdr_sps_sei[17] = {
                    0x00u, 0x00u, 0x00u, 0x01u, 0x67u, 0x42u, 0xC0u, 0x0Au, 0xF4u, 0x21u, 0x32u,
                    0x00u, 0x00u, 0x00u, 0x01u, 0x06u, 0x80u
                };
                static const uint8_t bad_hdr_empty_pps[16] = {
                    0x00u, 0x00u, 0x00u, 0x01u, 0x67u, 0x42u, 0xC0u, 0x0Au, 0xF4u, 0x21u, 0x32u,
                    0x00u, 0x00u, 0x00u, 0x01u, 0x68u
                };
                static const uint8_t ok_idr[8] = {0x00u, 0x00u, 0x00u, 0x01u, 0x65u, 0x88u, 0x84u, 0x21u};
                uint8_t *oa = NULL;
                size_t olen = 99u, sl = 99u, pl = 99u;
                uint8_t tiny[4];
                uint8_t half_hdr[14];
                memset(half_hdr, 0xAA, sizeof(half_hdr));
                CHECK(xring_vpu_h264_enc_assemble_annexb(bad_hdr_raw, 8u, ok_idr, 8u, 64u, &oa, &olen, NULL) == -EBADMSG);
                CHECK(xring_vpu_h264_enc_assemble_annexb(bad_hdr_nri0, 8u, ok_idr, 8u, 64u, &oa, &olen, NULL) == -EBADMSG);
                CHECK(xring_vpu_h264_enc_assemble_annexb(bad_hdr_nosc, 8u, ok_idr, 8u, 64u, &oa, &olen, NULL) == -EBADMSG);
                CHECK(xring_vpu_h264_enc_assemble_annexb(bad_hdr_sps_only, sizeof(bad_hdr_sps_only), ok_idr, 8u, 64u, &oa, &olen, NULL) == -EBADMSG);
                CHECK(xring_vpu_h264_enc_assemble_annexb(bad_hdr_sps_sei, sizeof(bad_hdr_sps_sei), ok_idr, 8u, 64u, &oa, &olen, NULL) == -EBADMSG);
                CHECK(xring_vpu_h264_enc_assemble_annexb(bad_hdr_empty_pps, sizeof(bad_hdr_empty_pps), ok_idr, 8u, 64u, &oa, &olen, NULL) == -EBADMSG);
                CHECK(xring_vpu_h264_enc_emit_sps_pps_annexb(64u, 64u, 26u, tiny, sizeof(tiny), &olen, &sl, &pl) == -ENOSPC);
                CHECK(olen == 0u && sl == 0u && pl == 0u);
                /* R3-11: partial SPS wiped when PPS overflows; synth_* zeroes *out_len on fail. */
                CHECK(xring_vpu_h264_enc_emit_sps_pps_annexb(64u, 64u, 26u, half_hdr, sizeof(half_hdr), &olen, &sl, &pl) == -ENOSPC);
                CHECK(olen == 0u && half_hdr[0] == 0u && half_hdr[4] == 0u && half_hdr[10] == 0u);
                olen = 0x1234u;
                CHECK(xring_vpu_h264_enc_synth_mock_idr_slice(63u, 64u, true, half_hdr, sizeof(half_hdr), &olen) == -EINVAL && olen == 0u);
                olen = 0x1234u;
                CHECK(xring_vpu_h264_enc_synth_nv12_pattern(63u, 64u, 0u, half_hdr, sizeof(half_hdr), &olen) == -EINVAL && olen == 0u);
            }
            ep.ab_half_ch_stride = false; ep.input_ch_stride = 0u;
            ep.out_strm_buf_bytes = 4096u;
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == -EINVAL);
            ep.out_strm_buf_bytes = 20000u; /* non-4K aligned */
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == -EINVAL);
            ep.out_strm_buf_bytes = (32u * 1024u * 1024u);
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == -EINVAL);
            ep.out_strm_buf_bytes = 0u; ep.ref_ds_lu_stride = 24u; /* non-16B aligned */
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == -EINVAL);
            ep.ref_ds_lu_stride = 300000u;
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == -EINVAL);
            ep.ref_ds_lu_stride = 0u; ep.strm_swap = 16u;
            CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == -EINVAL);
        }

        /* 1920x1080 layout check (coded_height=1088, crop_bottom=4, level=40, ref_stride=7680). */
        xring_vpu_h264_enc_params_default(&ep, 1920u, 1080u, 26u);
        CHECK(xring_vpu_h264_enc_calc_buf_layout(&ep, &lay) == 0);
        CHECK(lay.coded_width == 1920u && lay.coded_height == 1088u &&
              lay.aligned64_width == 1920u && lay.aligned64_height == 1088u &&
              lay.crop_right == 0u && lay.crop_bottom == 4u && lay.level_idc == 40u &&
              lay.ref_lu_stride == 7680u && lay.ref_ch_stride == 7680u &&
              lay.tight_nv12_bytes == 3110400u && lay.rec_y_bytes == 2088960u &&
              lay.rec_c_bytes == 1044480u && lay.rec_4n_bytes == 131072u &&
              lay.colctbs_store_bytes == 65536u && lay.colctbs_load_bytes == 65536u);
        free(ri);
    }

    /* VENC-5: Dual-ABI 48B / 64B / 64B-JMP / AUTO across all 3 kernel modes + mismatch + ioctl(NULL). */
    {
        struct xring_vpu_h264_enc_params ep;
        struct xring_vpu_h264_encode_opts eo;
        struct xring_vpu_h264_encode_result *er =
            (struct xring_vpu_h264_encode_result *)calloc(1u, sizeof(*er));
        struct xring_vpu_h264_mock_venc *mv =
            (struct xring_vpu_h264_mock_venc *)calloc(1u, sizeof(*mv));
        struct xring_vpu_dev_ops dops;
        struct xring_vpu_dmabuf_ops dma;
        xring_vpu_read_status_fn sfn = NULL;
        void *sctx = NULL;
        uint8_t nv[6144];
        size_t nlen = 0u;
        uint8_t *h264 = NULL;
        size_t hlen = 0u;
        int fd;

        CHECK(er != NULL && mv != NULL);
        CHECK(xring_vpu_h264_enc_synth_nv12_pattern(64u, 64u, 7u, nv, sizeof(nv), &nlen) == 0);
        xring_vpu_h264_enc_params_default(&ep, 64u, 64u, 26u);

        CHECK(xring_vpu_h264_mock_venc_init(mv) == 0);
        xring_vpu_h264_mock_venc_get_ops(mv, &dops, &sfn, &sctx, &dma);

        /* ioctl(arg=NULL) must return -EINVAL without crashing. */
        fd = dops.open_fn(dops.user_ctx, "/dev/xring_venc");
        CHECK(fd >= 0);
        CHECK(dops.ioctl_fn(dops.user_ctx, fd, XRING_VPU_VENC_IOC_GET_CMDBUF, NULL) == -EINVAL);
        CHECK(dops.ioctl_fn(dops.user_ctx, fd, XRING_VPU_VENC_IOC_RESERVE, NULL) == -EINVAL);
        CHECK(dops.ioctl_fn(dops.user_ctx, fd, XRING_VPU_VENC_IOC_WAIT, NULL) == -EINVAL);
        CHECK(mv->null_ioctl_rejected == 3u);
        CHECK(dops.close_fn(dops.user_ctx, fd) == 0);

        /* AUTO on DUAL -> picks 48B; > 4 GiB status_hw_addr preserved intact. */
        memset(&eo, 0, sizeof(eo));
        eo.mock_mode = true; eo.abi_mode = XRING_VPU_VENC_ABI_AUTO;
        eo.dev_ops = &dops; eo.read_status_fn = sfn; eo.status_ctx = sctx; eo.dmabuf_ops = &dma;
        mv->status_pool_base_iova = UINT64_C(0x0000001234000000);
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == 0);
        CHECK(er->abi_used == XRING_VPU_VENC_ABI_LEGACY_48B &&
              (er->status_slot_iova >> 32) == 0x12u &&
              er->dmabufs_allocated == 10u && er->dmabufs_freed == 10u);
        free(h264); h264 = NULL;

        /* AUTO on OS4 64B-only -> selects OS4_64B without slot leak. */
        mv->kernel_abi = XRING_VPU_VENC_MOCK_KERNEL_OS4_64B;
        mv->inject_freezer_retries = 3u;
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == 0);
        CHECK(er->abi_used == XRING_VPU_VENC_ABI_OS4_64B && er->freezer_retries == 3u &&
              !mv->has_reserved);
        free(h264); h264 = NULL;

        /* Explicit 48B against 64B-only kernel -> -EPROTO, zero ASan stack OOB, slot released! */
        eo.abi_mode = XRING_VPU_VENC_ABI_LEGACY_48B;
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -EPROTO);
        CHECK(h264 == NULL && !mv->has_reserved && mv->alloc_count == mv->free_count);

        /* Explicit 64B against 48B-only kernel -> -EPROTO, slot released! */
        mv->kernel_abi = XRING_VPU_VENC_MOCK_KERNEL_LEGACY_48B;
        eo.abi_mode = XRING_VPU_VENC_ABI_OS4_64B;
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -EPROTO);
        CHECK(h264 == NULL && !mv->has_reserved && mv->alloc_count == mv->free_count);

        /* Bounded 0x100 freezer retry exhaustion -> -EAGAIN, ZERO premature RELEASE_CMDBUF! */
        mv->kernel_abi = XRING_VPU_VENC_MOCK_KERNEL_DUAL;
        eo.abi_mode = XRING_VPU_VENC_ABI_OS4_64B;
        mv->inject_freezer_retries = XRING_VPU_H264_ENC_MAX_FREEZER_RETRIES + 5u;
        {
            uint32_t rel_before = mv->release_count;
            CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -EAGAIN);
            CHECK(mv->release_count == rel_before && er->freezer_retries == XRING_VPU_H264_ENC_MAX_FREEZER_RETRIES);
        }
        mv->inject_freezer_retries = 0u;

        /* 64B JMP on v1.5.5 -> 558 words (no leading JMP) + R3-4 interrupt_ctrl=0x80000001. */
        mv->vcmd_hw_ver = XRING_VPU_VCMD_HW_VER_1_5_5;
        eo.abi_mode = XRING_VPU_VENC_ABI_OS4_64B_JMP;
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == 0);
        CHECK(er->vcmd_word_count == XRING_VPU_H264_ENC_VCMD_JMP_155_WORDS && !er->has_end_cmd &&
              mv->last_link_interrupt_ctrl == UINT64_C(0x80000001));
        free(h264); h264 = NULL;

        /* R3-4: 64B END mode keeps interrupt_ctrl == 0. */
        eo.abi_mode = XRING_VPU_VENC_ABI_OS4_64B;
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == 0);
        CHECK(mv->last_link_interrupt_ctrl == 0u);
        free(h264); h264 = NULL;

        /* R3-10: Multi-fd isolation in mock VENC (temp-fd open/close cannot clobber s1 slot/ABI). */
        {
            int fd1 = dops.open_fn(dops.user_ctx, "/dev/xring_venc");
            int fd2 = dops.open_fn(dops.user_ctx, "/dev/xring_venc");
            struct xring_vpu_venc_exchange_param ex48;
            uint16_t rid;
            CHECK(fd1 >= 0 && fd2 >= 0 && fd1 != fd2);
            memset(&ex48, 0, sizeof(ex48));
            ex48.module_type = XRING_VCMD_MOD_ENCODER;
            ex48.cmdbuf_size = XRING_VPU_VDEC_SLOT_BYTES;
            ex48.cmdbuf_id = 0xFFFFu;
            ex48.core_mask = 1u;
            ex48.has_end_cmd = 1u;
            CHECK(dops.ioctl_fn(dops.user_ctx, fd1, XRING_VPU_VENC_IOC_RESERVE, &ex48) == 0);
            rid = ex48.cmdbuf_id;
            /* fd2 cannot steal/release fd1's slot, and closing fd2 must preserve fd1's reservation. */
            CHECK(dops.ioctl_fn(dops.user_ctx, fd2, XRING_VPU_VENC_IOC_RELEASE, &rid) == -EINVAL);
            CHECK(dops.close_fn(dops.user_ctx, fd2) == 0);
            CHECK(mv->has_reserved && mv->reserved_fd == fd1);
            CHECK(dops.ioctl_fn(dops.user_ctx, fd1, XRING_VPU_VENC_IOC_RELEASE, &rid) == 0);
            CHECK(!mv->has_reserved && dops.close_fn(dops.user_ctx, fd1) == 0);
        }

        /* ABI raw48 classifier helper direct checks. */
        {
            uint8_t r48[48];
            memset(r48, 0, sizeof(r48));
            CHECK(xring_vpu_venc_detect_abi_raw48(NULL) == XRING_VPU_VENC_ABI_AUTO);
            CHECK(xring_vpu_venc_detect_abi_raw48(r48) == XRING_VPU_VENC_ABI_LEGACY_48B);
            r48[0x0Cu] = 0x01u;
            CHECK(xring_vpu_venc_detect_abi_raw48(r48) == XRING_VPU_VENC_ABI_LEGACY_48B);
            r48[0x0Cu] = 0xFFu; r48[0x0Du] = 0xFFu;
            CHECK(xring_vpu_venc_detect_abi_raw48(r48) == XRING_VPU_VENC_ABI_OS4_64B);
            r48[0x0Cu] = 0u; r48[0x0Du] = 0u; r48[0x10u] = 1u; r48[0x12u] = 2u;
            CHECK(xring_vpu_venc_detect_abi_raw48(r48) == XRING_VPU_VENC_ABI_OS4_64B);
        }

        xring_vpu_h264_mock_venc_destroy(mv);
        free(mv);
        free(er);
    }

    /* VENC-6: 30 negative Mock VENC audit mutations (every single mutation must be rejected!). */
    {
        struct xring_vpu_h264_mock_venc *mv =
            (struct xring_vpu_h264_mock_venc *)calloc(1u, sizeof(*mv));
        struct xring_vpu_dmabuf_ops dma;
        void *dh = NULL;
        struct xring_vpu_dmabuf db[10];
        struct xring_vpu_h264_enc_params ep;
        struct xring_vpu_h264_enc_hw_bufs hb;
        struct xring_vpu_h264_enc_reg_image *ri =
            (struct xring_vpu_h264_enc_reg_image *)calloc(1u, sizeof(*ri));
        uint32_t base_vcmd[560];
        uint32_t mut_vcmd[560];
        size_t base_wc = 0u;
        size_t szs[10] = {4096u, 4096u, 4096u, 65536u, 4096u, 4096u, 4096u, 4096u, 4096u, 4096u};
        size_t k;
        int m_idx;

        CHECK(mv != NULL && ri != NULL);
        CHECK(xring_vpu_h264_mock_venc_init(mv) == 0);
        xring_vpu_h264_mock_venc_get_ops(mv, NULL, NULL, NULL, &dma);
        CHECK(dma.open_ctx_fn(dma.user_ctx, NULL, NULL, &dh) == 0);
        for (k = 0u; k < 10u; k++) {
            CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, szs[k],
                                       XRING_VPU_MEMMAP_FLAG_ENC, &db[k]) == 0);
            memset(db[k].cpu_va, 0, szs[k]);
        }
        xring_vpu_h264_enc_params_default(&ep, 64u, 64u, 26u);
        memset(&hb, 0, sizeof(hb));
        hb.in_y_iova = db[0].iova;          hb.in_y_bytes = szs[0];
        hb.in_uv_iova = db[1].iova;         hb.in_uv_bytes = szs[1];
        hb.in_cr_iova = db[2].iova;         hb.in_cr_bytes = szs[2];
        hb.out_strm_iova = db[3].iova;      hb.out_strm_bytes = szs[3]; hb.out_strm_limit = 65536u;
        hb.size_tbl_iova = db[4].iova;      hb.size_tbl_bytes = szs[4];
        hb.rec_y_iova = db[5].iova;         hb.rec_y_bytes = szs[5];
        hb.rec_c_iova = db[6].iova;         hb.rec_c_bytes = szs[6];
        hb.rec_4n_iova = db[7].iova;        hb.rec_4n_bytes = szs[7];
        hb.colctbs_store_iova = db[8].iova; hb.colctbs_store_bytes = szs[8];
        hb.colctbs_load_iova = db[9].iova;  hb.colctbs_load_bytes = szs[9];
        CHECK(xring_vpu_h264_enc_build_idr_swregs(&ep, &hb, ri) == 0);

        /* Baseline valid submit must succeed (cmdbuf_id=0). */
        mv->next_cmdbuf_id = 0u;
        CHECK(xring_vpu_h264_enc_build_idr_vcmd(ri, XRING_VPU_VENC_MAIN_OFF,
                                                mv->status_pool_base_iova,
                                                XRING_VPU_VCMD_HW_VER_1_5_0, true,
                                                base_vcmd, 560u, &base_wc) == 0);
        CHECK(venc_mut_raw_submit(mv, base_vcmd, base_wc, true) == 0 && mv->audit_passed);

        /* Note: inside base_vcmd, swreg[N] sits at index 4 + N (since base_vcmd[4] is WREG hdr for swreg[1]). */
        for (m_idx = 0; m_idx < 30; m_idx++) {
            uint32_t saved_flag = mv->bufs[0].memmap_flag;
            memcpy(mut_vcmd, base_vcmd, base_wc * sizeof(uint32_t));
            mv->next_cmdbuf_id = 0u;
            mv->inject_dirty_slot_pad = false;
            switch (m_idx) {
            case 0:  mut_vcmd[4u + 72u] = 0u; mut_vcmd[4u + 73u] = 0u; break;   /* zero rec_4n */
            case 1:  mut_vcmd[4u + 10u] = 0u; mut_vcmd[4u + 58u] = 0u; break;   /* zero size_tbl */
            case 2:  mut_vcmd[4u + 114u] = 0u; mut_vcmd[4u + 115u] = 0u; break; /* zero colctbs_store */
            case 3:  mut_vcmd[4u + 116u] = 0u; mut_vcmd[4u + 117u] = 0u; break; /* zero colctbs_load */
            case 4:  mut_vcmd[4u + 12u] = 0u; mut_vcmd[4u + 53u] = 0u; break;   /* zero in_y */
            case 5:  mut_vcmd[4u + 13u] = 0u; mut_vcmd[4u + 54u] = 0u; break;   /* zero in_uv */
            case 6:  mut_vcmd[4u + 8u]  = 0u; mut_vcmd[4u + 59u] = 0u; break;   /* zero out_strm */
            case 7:  mut_vcmd[4u + 15u] = 0u; mut_vcmd[4u + 56u] = 0u; break;   /* zero rec_y */
            case 8:  mut_vcmd[4u + 16u] = 0u; mut_vcmd[4u + 57u] = 0u; break;   /* zero rec_c */
            case 9:  mut_vcmd[4u + 17u] = 0x30u; break;                         /* RFC compressor enabled */
            case 10: mut_vcmd[4u + 195u] |= 0x2u; break;                        /* ref_ringbuf enabled */
            case 11: mut_vcmd[4u + 5u] |= (1u << 6); break;                     /* CU info enabled */
            case 12: mut_vcmd[4u + 22u] |= 1u; break;                           /* ROI map enabled */
            case 13: mut_vcmd[4u + 225u] |= (1u << 12); break;                  /* CU ctrl enabled */
            case 14: mut_vcmd[4u + 237u] |= 1u; break;                          /* TMVP enabled */
            case 15: mut_vcmd[4u + 118u] |= (1u << 3); break;                   /* sliceinfo poll enabled */
            case 16: mut_vcmd[4u + 341u] |= 1u; break;                          /* overlay enabled */
            case 17: mut_vcmd[4u + 281u] |= (1u << 30); break;                  /* strm_segment enabled */
            case 18: mut_vcmd[4u + 23u] = 0u; break;                            /* 0x3ff disable zeroed */
            case 19: mut_vcmd[4u + 249u] = 0u; break;                           /* MSB2 disable zeroed */
            case 20: mut_vcmd[4u + 252u] = 0u; break;                           /* roi3 disable zeroed */
            case 21: mut_vcmd[4u + 5u] |= 1u; break;                            /* enc_e=1 inside main WREG */
            case 22: mut_vcmd[538u] = 0x48000100u; break;                       /* wrong STALL VDEC mask */
            case 23: mv->inject_dirty_slot_pad = true; break;                   /* dirty trailing slot pad */
            case 24: mv->bufs[0].memmap_flag = XRING_VPU_MEMMAP_FLAG_DEC; break;/* wrong memmap flag */
            case 25: mut_vcmd[4u + 38u] |= 0x00000001u; break;                  /* R2-6: stray swreg[38] low bit */
            case 26: mut_vcmd[4u + 38u] |= 0x00100000u; break;                  /* R2-6: stray swreg[38] rot bit */
            case 27: mut_vcmd[4u + 42u] = 0x00001000u; break;                   /* R2-6: stray opt DMA swreg[42] */
            case 28: mut_vcmd[4u + 299u] = 0x00001000u; break;                  /* R2-6: stray opt DMA swreg[299] */
            case 29: mut_vcmd[4u + 494u] = 0x00001000u; break;                  /* R2-6: stray opt DMA swreg[494] */
            default: break;
            }
            CHECK(venc_mut_raw_submit(mv, mut_vcmd, base_wc, true) < 0 && !mv->audit_passed);
            mv->bufs[0].memmap_flag = saved_flag;
        }
        mv->inject_dirty_slot_pad = false;
        for (k = 10u; k > 0u; k--)
            dma.unmap_and_free_fn(dma.user_ctx, dh, &db[k - 1u]);
        dma.close_ctx_fn(dma.user_ctx, dh);
        CHECK(mv->alloc_count == 10u && mv->free_count == 10u);
        xring_vpu_h264_mock_venc_destroy(mv);
        free(mv);
        free(ri);
    }

    /* VENC-7: Status/IRQ faults, slice size bounds, rollback, WAIT failure, poison, #282 gate. */
    {
        struct xring_vpu_h264_enc_params ep;
        struct xring_vpu_h264_encode_opts eo;
        struct xring_vpu_h264_encode_result *er =
            (struct xring_vpu_h264_encode_result *)calloc(1u, sizeof(*er));
        struct xring_vpu_h264_mock_venc *mv =
            (struct xring_vpu_h264_mock_venc *)calloc(1u, sizeof(*mv));
        struct xring_vpu_dev_ops dops;
        struct xring_vpu_dmabuf_ops dma;
        xring_vpu_read_status_fn sfn = NULL;
        void *sctx = NULL;
        uint8_t nv[6144];
        size_t nlen = 0u;
        uint8_t *h264 = NULL;
        size_t hlen = 0u;
        uint32_t fi;

        CHECK(er != NULL && mv != NULL);
        CHECK(xring_vpu_h264_enc_synth_nv12_pattern(64u, 64u, 3u, nv, sizeof(nv), &nlen) == 0);
        xring_vpu_h264_enc_params_default(&ep, 64u, 64u, 26u);

        /* Wrong NV12 length rejected cleanly. */
        memset(&eo, 0, sizeof(eo)); eo.mock_mode = true;
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen - 1u, &ep, &eo, &h264, &hlen, er) == -EINVAL);
        CHECK(xring_vpu_h264_encode_idr_frame(nv, 0u, &ep, &eo, &h264, &hlen, er) == -EINVAL);

        CHECK(xring_vpu_h264_mock_venc_init(mv) == 0);
        xring_vpu_h264_mock_venc_get_ops(mv, &dops, &sfn, &sctx, &dma);
        eo.dev_ops = &dops; eo.read_status_fn = sfn; eo.status_ctx = sctx; eo.dmabuf_ops = &dma;
        eo.abi_mode = XRING_VPU_VENC_ABI_LEGACY_48B;

        /* Status swreg[1] error bits. */
        mv->override_status_swreg1 = true;
        mv->inject_status_swreg1 = 0x00000001u; /* missing FRAME_RDY */
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -EIO);
        mv->inject_status_swreg1 = XRING_VPU_VENC_SWREG1_IRQ | XRING_VPU_VENC_SWREG1_BUS_ERROR;
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -EIO);
        mv->inject_status_swreg1 = XRING_VPU_VENC_SWREG1_IRQ | XRING_VPU_VENC_SWREG1_BUFF_FULL;
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -ENOSPC);
        mv->inject_status_swreg1 = XRING_VPU_VENC_SWREG1_IRQ | XRING_VPU_VENC_SWREG1_TIMEOUT;
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -ETIMEDOUT);
        mv->inject_status_swreg1 = XRING_VPU_VENC_SWREG1_IRQ | XRING_VPU_VENC_SWREG1_FRAME_RDY |
                                   XRING_VPU_VENC_SWREG1_FUSE_ERROR;
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -EIO);
        mv->inject_status_swreg1 = XRING_VPU_VENC_SWREG1_IRQ | XRING_VPU_VENC_SWREG1_FRAME_RDY |
                                   XRING_VPU_VENC_SWREG1_BURST_UNDERFLOW;
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -EIO);
        mv->override_status_swreg1 = false;

        /* swreg[9] zero & oversize (> out_strm_limit) & size_tbl[0] mismatch. */
        mv->override_status_swreg9 = true;
        mv->inject_status_swreg9 = 0u;
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -EBADMSG);
        mv->inject_status_swreg9 = 65537u;
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -EOVERFLOW);
        mv->override_status_swreg9 = false;
        mv->override_size_tbl0 = true;
        mv->inject_size_tbl0 = 999u;
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -EBADMSG);
        mv->override_size_tbl0 = false;

        /* Raw NAL without start code -> auto-inserts 00 00 00 01. */
        mv->emit_raw_nal_no_sc = true;
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == 0);
        CHECK(er->start_code_inserted && h264 != NULL &&
              h264[19] == 0u && h264[20] == 0u && h264[21] == 0u && h264[22] == 1u &&
              h264[23] == 0x65u);
        free(h264); h264 = NULL;
        mv->emit_raw_nal_no_sc = false;

        /* Corrupt non-IDR NAL (0x61) & forbidden_zero_bit=1 (0xE5) & nri=0 (0x05) rejected. */
        mv->inject_corrupt_nal = true;
        mv->inject_corrupt_nal_byte = 0x61u;
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -EBADMSG);
        mv->inject_corrupt_nal_byte = 0xE5u;
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -EBADMSG);
        mv->inject_corrupt_nal_byte = 0x05u;
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -EBADMSG);
        mv->inject_corrupt_nal = false;

        /* WAIT failure (+1, -EIO, -EPERM, wrong wait_id) -> ZERO premature RELEASE_CMDBUF! */
        {
            const int wrcs[3] = {1, -EIO, -EPERM};
            size_t wi;
            for (wi = 0u; wi < 3u; wi++) {
                uint32_t rb = mv->release_count;
                mv->inject_wait_rc = wrcs[wi];
                CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) < 0);
                CHECK(mv->release_count == rb);
            }
            mv->inject_wait_rc = 0;
            {
                uint32_t rb = mv->release_count;
                mv->override_wait_id = true;
                mv->inject_wait_id = 99u;
                CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -EIO);
                CHECK(mv->release_count == rb);
                mv->override_wait_id = false;
            }
        }

        /* Post-job hw_build_id poison rejected. */
        mv->inject_post_poison = true;
        mv->post_job_hw_build_id = XRING_VPU_HW_BUILD_ID_POISON_7D;
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -EIO);
        /* Subsequent open while poisoned must also fail closed. */
        CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -EIO);
        mv->inject_post_poison = false;
        mv->hw_build_id = XRING_VPU_HW_BUILD_ID_VC9000E;

        /* Allocation failure rollback at every slot 1..10 (zero DMA leaks). */
        for (fi = 1u; fi <= 10u; fi++) {
            uint32_t base_a = mv->alloc_count;
            mv->fail_alloc_at = base_a + fi;
            CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -ENOMEM);
            CHECK(mv->alloc_count == mv->free_count &&
                  er->dmabufs_allocated == fi - 1u && er->dmabufs_freed == fi - 1u);
        }
        mv->fail_alloc_at = 0u;

        /* Sync failure rollback across all sync calls. */
        for (fi = 1u; fi <= 24u; fi++) {
            uint32_t base_s = mv->sync_count;
            mv->fail_sync_at = base_s + fi;
            CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &eo, &h264, &hlen, er) == -EIO);
            CHECK(mv->alloc_count == mv->free_count);
        }
        mv->fail_sync_at = 0u;

        /* #282 probe-venc-gate Fail-Closed on real HW + missing ack + full mock recovery. */
        {
            struct xring_vpu_venc_gate_probe_opts go;
            struct xring_vpu_venc_gate_probe_result gr;
            memset(&go, 0, sizeof(go));
            go.inject_bus_error = true;
            go.i_understand_fault_test = false;
            CHECK(xring_vpu_venc_probe_gate(&go, &gr) == -EINVAL && !gr.fault_test_executed);
            go.i_understand_fault_test = true;
            go.mock_mode = false;
            CHECK(xring_vpu_venc_probe_gate(&go, &gr) == -ENOTSUP &&
                  !gr.bus_error_hw_inject_safe && !gr.fault_test_executed);
            go.mock_mode = true;
            CHECK(xring_vpu_venc_probe_gate(&go, &gr) == 0 &&
                  gr.supports_48b_abi && gr.supports_64b_abi && gr.noop_passed &&
                  !gr.bus_error_hw_inject_safe && gr.fault_test_executed &&
                  gr.fault_test_recovered && gr.fault_wait_rc == -EIO &&
                  gr.fault_irq_delta == 1u && gr.fault_premature_releases == 0u &&
                  gr.gate_before == 0xEFFEFFFFu &&
                  gr.gate_after_fault == 0xEFFFFFFFu &&
                  gr.gate_after_recovery == 0xEFFEFFFFu);
        }

        CHECK(mv->alloc_count == mv->free_count);
        /* R2-1, R2-5, R2-8: session_open rejects main_off<0x100, propagates temp-fd -EMFILE,
         * and submit releases valid cmdbuf_id on bogus cmdbuf_size before returning -EPROTO. */
        {
            struct ut_venc_wrap_ctx wc;
            struct xring_vpu_dev_ops wops;
            struct xring_vpu_venc_session sb;
            uint32_t rel_before;

            memset(&wc, 0, sizeof(wc));
            wc.orig = dops;
            memset(&wops, 0, sizeof(wops));
            wops.user_ctx = &wc;
            wops.open_fn = ut_venc_wrap_open;
            wops.close_fn = ut_venc_wrap_close;
            wops.ioctl_fn = ut_venc_wrap_ioctl;
            wops.read_regbuf_fn = ut_venc_wrap_read_regbuf;
            wops.write_cmdbuf_fn = ut_venc_wrap_write_cmdbuf;

            /* R2-1: main_off = 0x0080 (< 0x100) rejected with -EIO. */
            wc.override_main_off = 0x0080u;
            CHECK(xring_vpu_venc_session_init(&sb, &wops, XRING_VPU_VENC_ABI_LEGACY_48B) == 0);
            CHECK(xring_vpu_venc_session_open(&sb, "/dev/xring_venc", NULL) == -EIO);
            xring_vpu_venc_session_destroy(&sb);
            wc.override_main_off = 0u;

            /* R2-8 & R3-7: AUTO probe propagates -EMFILE (incl. 2nd temp fd) and RESERVE -EBUSY. */
            wc.open_calls = 0u;
            wc.fail_open_after = 1u;
            wc.fail_open_rc = -EMFILE;
            CHECK(xring_vpu_venc_session_init(&sb, &wops, XRING_VPU_VENC_ABI_AUTO) == 0);
            CHECK(xring_vpu_venc_session_open(&sb, "/dev/xring_venc", NULL) == -EMFILE);
            xring_vpu_venc_session_destroy(&sb);
            mv->kernel_abi = XRING_VPU_VENC_MOCK_KERNEL_OS4_64B;
            wc.open_calls = 0u;
            wc.fail_open_after = 2u; /* main fd + 48B temp fd succeed; 64B temp fd fails -EMFILE */
            CHECK(xring_vpu_venc_session_init(&sb, &wops, XRING_VPU_VENC_ABI_AUTO) == 0);
            CHECK(xring_vpu_venc_session_open(&sb, "/dev/xring_venc", NULL) == -EMFILE);
            xring_vpu_venc_session_destroy(&sb);
            wc.fail_open_after = 0u;
            mv->kernel_abi = XRING_VPU_VENC_MOCK_KERNEL_DUAL;
            wc.fail_reserve_rc = -EBUSY;
            CHECK(xring_vpu_venc_session_init(&sb, &wops, XRING_VPU_VENC_ABI_AUTO) == 0);
            CHECK(xring_vpu_venc_session_open(&sb, "/dev/xring_venc", NULL) == -EBUSY);
            xring_vpu_venc_session_destroy(&sb);
            wc.fail_reserve_rc = 0;

            /* R3-8: mock_mode with partial custom ops fails closed (-EINVAL), never hits POSIX. */
            {
                struct xring_vpu_h264_encode_opts peo;
                struct xring_vpu_venc_gate_probe_opts pgo;
                struct xring_vpu_venc_gate_probe_result pgr;
                memset(&peo, 0, sizeof(peo));
                peo.mock_mode = true;
                peo.dev_ops = &dops;
                CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &peo, &h264, &hlen, er) == -EINVAL);
                memset(&peo, 0, sizeof(peo));
                peo.mock_mode = true;
                peo.dmabuf_ops = &dma;
                CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &peo, &h264, &hlen, er) == -EINVAL);
                memset(&peo, 0, sizeof(peo));
                peo.mock_mode = true;
                peo.dev_ops = &dops;
                peo.dmabuf_ops = &dma;
                CHECK(xring_vpu_h264_encode_idr_frame(nv, nlen, &ep, &peo, &h264, &hlen, er) == -EINVAL);
                memset(&pgo, 0, sizeof(pgo));
                pgo.mock_mode = true;
                pgo.dev_ops = &dops;
                pgo.inject_bus_error = true;
                pgo.i_understand_fault_test = true;
                CHECK(xring_vpu_venc_probe_gate(&pgo, &pgr) == -EINVAL);
                memset(&pgo, 0, sizeof(pgo));
                pgo.mock_mode = true;
                pgo.dmabuf_ops = &dma;
                CHECK(xring_vpu_venc_probe_gate(&pgo, &pgr) == -EINVAL);
            }

            /* R2-5: 48B & 64B reserve returning valid cmdbuf_id + corrupt cmdbuf_size releases slot. */
            wc.corrupt_reserve_size = true;
            wc.bad_reserve_size = 16u;
            rel_before = mv->release_count;
            CHECK(xring_vpu_venc_session_init(&sb, &wops, XRING_VPU_VENC_ABI_LEGACY_48B) == 0);
            CHECK(xring_vpu_venc_session_open(&sb, "/dev/xring_venc", NULL) == 0);
            CHECK(xring_vpu_venc_session_submit_slot_and_wait(
                      &sb, ut_venc_dummy_build, NULL, NULL, NULL, 0u, NULL, 0u,
                      0u, 0u, NULL, NULL, NULL, NULL) == -EPROTO);
            CHECK(mv->release_count == rel_before + 1u);
            xring_vpu_venc_session_destroy(&sb);

            rel_before = mv->release_count;
            CHECK(xring_vpu_venc_session_init(&sb, &wops, XRING_VPU_VENC_ABI_OS4_64B) == 0);
            CHECK(xring_vpu_venc_session_open(&sb, "/dev/xring_venc", NULL) == 0);
            CHECK(xring_vpu_venc_session_submit_slot_and_wait(
                      &sb, ut_venc_dummy_build, NULL, NULL, NULL, 0u, NULL, 0u,
                      0u, 0u, NULL, NULL, NULL, NULL) == -EPROTO);
            CHECK(mv->release_count == rel_before + 1u);
            xring_vpu_venc_session_destroy(&sb);
            wc.corrupt_reserve_size = false;
        }
        /* R2-2: mock DMA alloc allows >16 MiB up to 64 MiB (matching posix_dmabuf cap). */
        {
            struct xring_vpu_dmabuf big;
            void *dh2 = NULL;
            CHECK(dma.open_ctx_fn(dma.user_ctx, NULL, NULL, &dh2) == 0 && dh2 != NULL);
            if (dh2) {
                CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh2, 20u * 1024u * 1024u,
                                           XRING_VPU_MEMMAP_FLAG_ENC, &big) == 0);
                dma.unmap_and_free_fn(dma.user_ctx, dh2, &big);
                CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh2, 65u * 1024u * 1024u,
                                           XRING_VPU_MEMMAP_FLAG_ENC, &big) == -EINVAL);
                dma.close_ctx_fn(dma.user_ctx, dh2);
            }
        }
        /* R2-9: E2E ab_half_ch_stride on 128x128 keeps full UV buffer & passes mock audit. */
        {
            size_t sz128 = 128u * 128u * 3u / 2u;
            uint8_t *nv128 = (uint8_t *)malloc(sz128);
            size_t nl128 = 0u;
            struct xring_vpu_h264_enc_params ep128;
            CHECK(nv128 != NULL);
            if (nv128) {
                CHECK(xring_vpu_h264_enc_synth_nv12_pattern(128u, 128u, 7u, nv128, sz128, &nl128) == 0);
                xring_vpu_h264_enc_params_default(&ep128, 128u, 128u, 26u);
                ep128.ab_half_ch_stride = true;
                ep128.input_ch_stride = 64u;
                CHECK(xring_vpu_h264_encode_idr_frame(nv128, nl128, &ep128, &eo,
                                                      &h264, &hlen, er) == 0);
                CHECK(er->layout.in_uv_bytes == 8192u && er->layout.input_ch_stride == 64u &&
                      er->swreg_snapshot[211] == ((64u << 12) | 0xFF8u));
                free(h264); h264 = NULL;
                /* R3-2: E2E padded lu_stride=256 reflects in swreg[38] rowlength & passes mock audit. */
                xring_vpu_h264_enc_params_default(&ep128, 128u, 128u, 26u);
                ep128.input_lu_stride = 256u;
                CHECK(xring_vpu_h264_encode_idr_frame(nv128, nl128, &ep128, &eo,
                                                      &h264, &hlen, er) == 0);
                CHECK(er->swreg_snapshot[38] == (0x10000000u | (256u << 6)));
                free(h264); h264 = NULL;
                free(nv128);
            }
        }
        CHECK(mv->alloc_count == mv->free_count);
        xring_vpu_h264_mock_venc_destroy(mv);
        free(mv);
        free(er);
    }

    /* VENC-8: Multi-res loopback (incl. 1920x1080 edge-row pad), 8-thread TSan, 20k fuzz. */
    {
        size_t sz1080 = 1920u * 1080u * 3u / 2u;
        uint8_t *nv1080 = (uint8_t *)malloc(sz1080);
        size_t nlen = 0u;
        uint8_t *h264 = NULL;
        size_t hlen = 0u;
        struct xring_vpu_h264_enc_params ep;
        struct xring_vpu_h264_encode_opts eo;
        struct xring_vpu_h264_encode_result *er =
            (struct xring_vpu_h264_encode_result *)calloc(1u, sizeof(*er));
        pthread_t th[8];
        struct venc_tsan_arg ta[8];
        uint32_t t;
        uint32_t seed = 0x5EED900Eu;
        uint32_t round;

        CHECK(nv1080 != NULL && er != NULL);
        if (nv1080 && er) {
            CHECK(xring_vpu_h264_enc_synth_nv12_pattern(1920u, 1080u, 9u,
                                                        nv1080, sz1080, &nlen) == 0);
            xring_vpu_h264_enc_params_default(&ep, 1920u, 1080u, 28u);
            /* #400 Fix 4: non-16-aligned height (1080 % 16 != 0) auto-enables height-align16! */
            CHECK(ep.pic_height_coded_align16 == true);
            memset(&eo, 0, sizeof(eo));
            eo.mock_mode = true;
            eo.verify_loopback = true;
            CHECK(xring_vpu_h264_encode_idr_frame(nv1080, nlen, &ep, &eo,
                                                  &h264, &hlen, er) == 0);
            CHECK(h264 != NULL && er->loopback_passed &&
                  er->loopback_out_width == 1920u && er->loopback_out_height == 1080u &&
                  er->loopback_nv12_bytes == sz1080 &&
                  er->swreg_snapshot[2] == 0x000000F0u &&
                  er->swreg_snapshot[5] == 0x3C044102u &&
                  er->swreg_snapshot[193] == 0x00100118u &&
                  er->layout.crop_bottom == 4u && er->layout.level_idc == 40u);
            free(h264);
            h264 = NULL;
            /* Explicit --no-height-align16 opt-out produces h_units=135 (0x3C043902) & passes mock audit. */
            ep.pic_height_coded_align16 = false;
            CHECK(xring_vpu_h264_encode_idr_frame(nv1080, nlen, &ep, &eo,
                                                  &h264, &hlen, er) == 0 &&
                  er->swreg_snapshot[5] == 0x3C043902u &&
                  er->swreg_snapshot[193] == 0x00100118u);
            free(h264);
            /* 16-aligned heights MUST NOT enable pic_height_coded_align16 by default. */
            xring_vpu_h264_enc_params_default(&ep, 1280u, 720u, 28u);
            CHECK(ep.pic_height_coded_align16 == false);
            xring_vpu_h264_enc_params_default(&ep, 320u, 240u, 28u);
            CHECK(ep.pic_height_coded_align16 == false);
            xring_vpu_h264_enc_params_default(&ep, 128u, 128u, 26u);
            CHECK(ep.pic_height_coded_align16 == false);
        }
        free(nv1080);
        free(er);

        for (t = 0u; t < 8u; t++) {
            ta[t].tid = t;
            ta[t].rc = -1;
            CHECK(pthread_create(&th[t], NULL, venc_tsan_worker, &ta[t]) == 0);
        }
        for (t = 0u; t < 8u; t++) {
            CHECK(pthread_join(th[t], NULL) == 0);
            CHECK(ta[t].rc == 0);
        }

        for (round = 0u; round < 20000u; round++) {
            struct xring_vpu_h264_enc_params fp;
            struct xring_vpu_h264_enc_buf_layout fl;
            uint8_t fhdr[128];
            uint8_t fraw[64];
            size_t flen = 0u;
            uint8_t *fa = NULL;
            size_t falen = 0u;
            uint32_t m;

            seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
            memset(&fp, 0, sizeof(fp));
            fp.width = (round & 1u) ? (64u + ((seed & 0x3Fu) * 8u)) : (seed & 0xFFFFu);
            fp.height = (round & 1u) ? (64u + (((seed >> 6) & 0x3Fu) * 8u)) : ((seed >> 16) & 0xFFFFu);
            fp.qp = (seed >> 24) & 0x7Fu;
            fp.strm_swap = (uint8_t)((seed >> 1) & 0x1Fu);
            fp.pic_swap = (uint8_t)((seed >> 5) & 0x1Fu);
            fp.max_trb_size = (uint8_t)((seed >> 10) & 0x7u);
            fp.output_strm_mode = (uint8_t)((seed >> 13) & 0x3u);
            fp.ref_ds_lu_stride = (round % 5u == 0u) ? (seed & 0x7FFFFu) : 0u;
            (void)xring_vpu_h264_enc_calc_buf_layout(&fp, &fl);
            (void)xring_vpu_h264_enc_emit_sps_pps_annexb(fp.width, fp.height, fp.qp,
                                                         fhdr, (seed & 0x7Fu) + 1u,
                                                         &flen, NULL, NULL);
            for (m = 0u; m < sizeof(fraw); m++) {
                seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
                fraw[m] = (uint8_t)(seed & 0xFFu);
            }
            (void)xring_vpu_venc_detect_abi_raw48(fraw);
            if (xring_vpu_h264_enc_assemble_annexb(fraw, 1u + (seed & 0x1Fu),
                                                   fraw, 1u + ((seed >> 8) & 0x3Fu),
                                                   64u, &fa, &falen, NULL) == 0) {
                free(fa);
            }
        }
        CHECK(round == 20000u);
    }
}

/* =========================================================================
 * VP9 Profile 0 (8-bit NV12) + Profile 2 (10-bit P010) VC9000D (0x103) tests
 * ========================================================================= */

static uint32_t vp9_rotr32(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32u - n));
}

static void vp9_sha256_bytes(const uint8_t *msg, size_t len, uint8_t out[32])
{
    static const uint32_t k[64] = {
        1116352408u, 1899447441u, 3049323471u, 3921009573u,  961987163u, 1508970993u, 2453635748u, 2870763221u,
        3624381080u,  310598401u,  607225278u, 1426881987u, 1925078388u, 2162078206u, 2614888103u, 3248222580u,
        3835390401u, 4022224774u,  264347078u,  604807628u,  770255983u, 1249150122u, 1555081692u, 1996064986u,
        2554220882u, 2821834349u, 2952996808u, 3210313671u, 3336571891u, 3584528711u,  113926993u,  338241895u,
         666307205u,  773529912u, 1294757372u, 1396182291u, 1695183700u, 1986661051u, 2177026350u, 2456956037u,
        2730485921u, 2820302411u, 3259730800u, 3345764771u, 3516065817u, 3600352804u, 4094571909u,  275423344u,
         430227734u,  506948616u,  659060556u,  883997877u,  958139571u, 1322822218u, 1537002063u, 1747873779u,
        1955562222u, 2024104815u, 2227730452u, 2361852424u, 2428436474u, 2756734187u, 3204031479u, 3329325298u
    };
    uint32_t h[8] = {
        1779033703u, 3144134277u, 1013904242u, 2773480762u,
        1359893119u, 2600822924u,  528734635u, 1541459225u
    };
    size_t total = ((len + 9u + 63u) / 64u) * 64u;
    uint8_t *buf = (uint8_t *)calloc(1u, total);
    uint64_t bit_len = (uint64_t)len * 8u;
    size_t off;
    uint32_t i;

    if (!buf)
        return;
    if (len > 0u)
        memcpy(buf, msg, len);
    buf[len] = 0x80u;
    for (i = 0u; i < 8u; i++)
        buf[total - 1u - i] = (uint8_t)((bit_len >> (i * 8u)) & 0xFFu);

    for (off = 0u; off < total; off += 64u) {
        uint32_t w[64], a, b, c, d, e, f, g, hh;
        for (i = 0u; i < 16u; i++) {
            w[i] = ((uint32_t)buf[off + i * 4u] << 24) |
                   ((uint32_t)buf[off + i * 4u + 1u] << 16) |
                   ((uint32_t)buf[off + i * 4u + 2u] << 8) |
                   (uint32_t)buf[off + i * 4u + 3u];
        }
        for (i = 16u; i < 64u; i++) {
            uint32_t s0 = vp9_rotr32(w[i - 15u], 7u) ^ vp9_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
            uint32_t s1 = vp9_rotr32(w[i - 2u], 17u) ^ vp9_rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
            w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
        }
        a = h[0]; b = h[1]; c = h[2]; d = h[3];
        e = h[4]; f = h[5]; g = h[6]; hh = h[7];
        for (i = 0u; i < 64u; i++) {
            uint32_t S1 = vp9_rotr32(e, 6u) ^ vp9_rotr32(e, 11u) ^ vp9_rotr32(e, 25u);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + k[i] + w[i];
            uint32_t S0 = vp9_rotr32(a, 2u) ^ vp9_rotr32(a, 13u) ^ vp9_rotr32(a, 22u);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    for (i = 0u; i < 8u; i++) {
        out[i * 4u + 0u] = (uint8_t)(h[i] >> 24);
        out[i * 4u + 1u] = (uint8_t)(h[i] >> 16);
        out[i * 4u + 2u] = (uint8_t)(h[i] >> 8);
        out[i * 4u + 3u] = (uint8_t)h[i];
    }
    free(buf);
}

struct vp9_ut_bw {
    uint8_t *buf;
    size_t   cap;
    size_t   pos;
};

static void vp9_ut_put_bits(struct vp9_ut_bw *bw, uint32_t val, uint32_t n)
{
    uint32_t i;
    for (i = 0u; i < n; i++) {
        uint32_t bit = (val >> (n - 1u - i)) & 1u;
        size_t bi = bw->pos >> 3;
        uint32_t sh = 7u - (uint32_t)(bw->pos & 7u);
        if (bi < bw->cap)
            bw->buf[bi] |= (uint8_t)(bit << sh);
        bw->pos++;
    }
}

static size_t vp9_ut_build_ivf(const uint8_t *const *pkts, const size_t *lens,
                               size_t n, uint16_t w, uint16_t h, uint8_t *out, size_t cap)
{
    size_t off = 32u, i;
    if (cap < 32u)
        return 0u;
    memset(out, 0, 32u);
    out[0] = 'D'; out[1] = 'K'; out[2] = 'I'; out[3] = 'F';
    out[6] = 32u;
    out[8] = 'V'; out[9] = 'P'; out[10] = '9'; out[11] = '0';
    out[12] = (uint8_t)(w & 0xFFu); out[13] = (uint8_t)(w >> 8);
    out[14] = (uint8_t)(h & 0xFFu); out[15] = (uint8_t)(h >> 8);
    out[16] = 25u; out[20] = 1u;
    out[24] = (uint8_t)(n & 0xFFu); out[25] = (uint8_t)((n >> 8) & 0xFFu);
    for (i = 0u; i < n; i++) {
        uint32_t sz = (uint32_t)lens[i];
        if (off + 12u + lens[i] > cap)
            return 0u;
        out[off + 0u] = (uint8_t)(sz & 0xFFu);
        out[off + 1u] = (uint8_t)((sz >> 8) & 0xFFu);
        out[off + 2u] = (uint8_t)((sz >> 16) & 0xFFu);
        out[off + 3u] = (uint8_t)((sz >> 24) & 0xFFu);
        memset(out + off + 4u, 0, 8u);
        out[off + 4u] = (uint8_t)(i & 0xFFu);
        memcpy(out + off + 12u, pkts[i], lens[i]);
        off += 12u + lens[i];
    }
    return off;
}

struct vp9_ut_be {
    uint8_t *buf;
    size_t   cap;
    size_t   len;
    uint32_t low;
    uint32_t range;
    int      count;
};

static void vp9_ut_be_init(struct vp9_ut_be *be, uint8_t *buf, size_t cap)
{
    be->buf = buf;
    be->cap = cap;
    be->len = 0u;
    be->low = 0u;
    be->range = 255u;
    be->count = -24;
}

static void vp9_ut_be_bit(struct vp9_ut_be *be, uint32_t bit, uint32_t prob)
{
    uint32_t split = 1u + (((be->range - 1u) * prob) >> 8);
    uint32_t r = be->range;
    int shift = 0;

    if (bit != 0u) {
        be->low += split;
        r -= split;
    } else {
        r = split;
    }
    while ((r << shift) < 128u)
        shift++;
    r <<= shift;
    be->count += shift;
    if (be->count >= 0) {
        int offset = shift - be->count;
        if (offset > 0 && (((be->low << (offset - 1)) & 0x80000000u) != 0u)) {
            size_t x = be->len;
            while (x > 0u && be->buf[x - 1u] == 255u) {
                be->buf[x - 1u] = 0u;
                x--;
            }
            if (x > 0u)
                be->buf[x - 1u]++;
        }
        if (be->len < be->cap)
            be->buf[be->len++] = (uint8_t)((be->low >> (24 - offset)) & 255u);
        be->low <<= offset;
        shift = be->count;
        be->low &= 0x00FFFFFFu;
        be->count -= 8;
    }
    be->low <<= shift;
    be->range = r;
}

static void vp9_ut_be_lit(struct vp9_ut_be *be, uint32_t val, uint32_t n)
{
    uint32_t i;
    for (i = 0u; i < n; i++)
        vp9_ut_be_bit(be, (val >> (n - 1u - i)) & 1u, 128u);
}

static void vp9_ut_be_flush(struct vp9_ut_be *be)
{
    uint32_t i;
    for (i = 0u; i < 32u; i++)
        vp9_ut_be_bit(be, 0u, 128u);
}

static size_t vp9_ut_build_inter(uint32_t w, uint32_t h, bool show_frame,
                                 uint32_t reset_ctx, uint32_t ctx_idx,
                                 bool refresh_ctx, bool parallel,
                                 uint8_t refresh_flags,
                                 const uint8_t *comp, size_t comp_len,
                                 uint8_t *out, size_t cap)
{
    struct vp9_ut_bw bw;
    size_t hlen;
    uint32_t i;

    memset(out, 0, cap);
    bw.buf = out; bw.cap = cap; bw.pos = 0u;
    vp9_ut_put_bits(&bw, 2u, 2u); /* marker */
    vp9_ut_put_bits(&bw, 0u, 2u); /* profile 0 */
    vp9_ut_put_bits(&bw, 0u, 1u); /* show_existing = 0 */
    vp9_ut_put_bits(&bw, 1u, 1u); /* frame_type = inter */
    vp9_ut_put_bits(&bw, show_frame ? 1u : 0u, 1u);
    vp9_ut_put_bits(&bw, 0u, 1u); /* err_res = 0 */
    if (!show_frame)
        vp9_ut_put_bits(&bw, 0u, 1u); /* intra_only = 0 */
    vp9_ut_put_bits(&bw, reset_ctx & 3u, 2u);
    vp9_ut_put_bits(&bw, refresh_flags, 8u);
    for (i = 0u; i < 3u; i++) {
        vp9_ut_put_bits(&bw, 0u, 3u); /* ref_frame_idx = 0 */
        vp9_ut_put_bits(&bw, 0u, 1u); /* sign_bias = 0 */
    }
    /* frame_size_with_refs: 3 x found_ref=0 -> explicit width/height */
    vp9_ut_put_bits(&bw, 0u, 3u);
    vp9_ut_put_bits(&bw, w - 1u, 16u);
    vp9_ut_put_bits(&bw, h - 1u, 16u);
    vp9_ut_put_bits(&bw, 0u, 1u); /* render_diff */
    vp9_ut_put_bits(&bw, 0u, 1u); /* allow_high_precision_mv */
    vp9_ut_put_bits(&bw, 1u, 1u); /* is_filter_switchable */
    vp9_ut_put_bits(&bw, refresh_ctx ? 1u : 0u, 1u);
    vp9_ut_put_bits(&bw, parallel ? 1u : 0u, 1u);
    vp9_ut_put_bits(&bw, ctx_idx & 3u, 2u);
    vp9_ut_put_bits(&bw, 16u, 6u); vp9_ut_put_bits(&bw, 0u, 3u); /* lf */
    vp9_ut_put_bits(&bw, 0u, 1u); /* lf_delta_en */
    vp9_ut_put_bits(&bw, 100u, 8u); /* base_q_idx */
    vp9_ut_put_bits(&bw, 0u, 3u); /* dq */
    vp9_ut_put_bits(&bw, 0u, 1u); /* seg_en */
    /* tile cols (min_log2=0 for <=256) + tile rows */
    if (w > 256u)
        vp9_ut_put_bits(&bw, 0u, 1u);
    vp9_ut_put_bits(&bw, 0u, 1u); /* log2_tile_rows = 0 */
    vp9_ut_put_bits(&bw, (uint32_t)comp_len, 16u);
    while ((bw.pos & 7u) != 0u)
        vp9_ut_put_bits(&bw, 0u, 1u);
    hlen = bw.pos >> 3;
    if (hlen + comp_len + 4u > cap)
        return 0u;
    if (comp && comp_len > 0u)
        memcpy(out + hlen, comp, comp_len);
    out[hlen + comp_len + 0u] = 1u;
    out[hlen + comp_len + 1u] = 2u;
    out[hlen + comp_len + 2u] = 3u;
    out[hlen + comp_len + 3u] = 4u;
    return hlen + comp_len + 4u;
}

struct vp9_ut_poison_wrap {
    struct xring_vpu_vp9_mock_vdec *m;
    struct xring_vpu_dev_ops        base;
    uint32_t                        submits;
    uint64_t                        sync_iova;
    uint64_t                        seg_iova;
    bool                            expect_seg_zero[4];
    bool                            sync_all_zero[4];
    bool                            seg_all_zero[4];
    bool                            seg_retained_poison[4];
};

static struct xring_vpu_vp9_mock_buf *vp9_ut_find_buf(struct xring_vpu_vp9_mock_vdec *m,
                                                      uint64_t iova)
{
    uint32_t i;
    for (i = 0u; i < XRING_VPU_VP9_MOCK_MAX_BUFS; i++) {
        if (m->bufs[i].in_use && iova >= m->bufs[i].iova &&
            iova < m->bufs[i].iova + m->bufs[i].size)
            return &m->bufs[i];
    }
    return NULL;
}

static int vp9_ut_wrap_open(void *ctx, const char *p)
{
    struct vp9_ut_poison_wrap *w = (struct vp9_ut_poison_wrap *)ctx;
    return w->base.open_fn(w->base.user_ctx, p);
}

static int vp9_ut_wrap_close(void *ctx, int fd)
{
    struct vp9_ut_poison_wrap *w = (struct vp9_ut_poison_wrap *)ctx;
    return w->base.close_fn(w->base.user_ctx, fd);
}

static int vp9_ut_wrap_read_regbuf(void *ctx, int fd, uint32_t off, uint32_t *out)
{
    struct vp9_ut_poison_wrap *w = (struct vp9_ut_poison_wrap *)ctx;
    return w->base.read_regbuf_fn(w->base.user_ctx, fd, off, out);
}

static int vp9_ut_wrap_write(void *ctx, int fd, uint16_t id, const uint32_t *words, size_t n)
{
    struct vp9_ut_poison_wrap *w = (struct vp9_ut_poison_wrap *)ctx;
    return w->base.write_cmdbuf_fn(w->base.user_ctx, fd, id, words, n);
}

static int vp9_ut_wrap_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    struct vp9_ut_poison_wrap *w = (struct vp9_ut_poison_wrap *)ctx;
    int rc;

    if (req == XRING_VPU_IOC_LINK_RUN_CMDBUF && w->submits > 0u && w->submits < 4u) {
        struct xring_vpu_vp9_mock_buf *bsy = vp9_ut_find_buf(w->m, w->sync_iova);
        struct xring_vpu_vp9_mock_buf *bsg = vp9_ut_find_buf(w->m, w->seg_iova);
        if (bsy && bsy->va) {
            size_t k;
            bool z = true;
            for (k = 0u; k < bsy->size; k++) {
                if (bsy->va[k] != 0u) { z = false; break; }
            }
            w->sync_all_zero[w->submits] = z;
        }
        if (bsg && bsg->va) {
            size_t k;
            bool z = true, p = true;
            for (k = 0u; k < bsg->size; k++) {
                if (bsg->va[k] != 0u) z = false;
                if (bsg->va[k] != 165u) p = false;
            }
            w->seg_all_zero[w->submits] = z;
            w->seg_retained_poison[w->submits] = p;
        }
    }
    rc = w->base.ioctl_fn(w->base.user_ctx, fd, req, arg);
    if (req == XRING_VPU_IOC_LINK_RUN_CMDBUF && rc == 0) {
        struct xring_vpu_vp9_mock_buf *bsy;
        struct xring_vpu_vp9_mock_buf *bsg;
        w->sync_iova = ((uint64_t)w->m->last_swreg[174] << 32) | w->m->last_swreg[175];
        w->seg_iova = ((uint64_t)w->m->last_swreg[78] << 32) | w->m->last_swreg[79];
        bsy = vp9_ut_find_buf(w->m, w->sync_iova);
        bsg = vp9_ut_find_buf(w->m, w->seg_iova);
        if (bsy && bsy->va)
            memset(bsy->va, 165, bsy->size);
        if (bsg && bsg->va)
            memset(bsg->va, 165, bsg->size);
        w->submits++;
    }
    return rc;
}

struct vp9_ut_sync_wrap {
    struct xring_vpu_dmabuf_ops base;
    int  fds[64];
    int  start_ok[64];
    int  end_att[64];
    bool used[64];
    bool unpaired_on_free;
};

static int vp9_ut_sync_slot(struct vp9_ut_sync_wrap *sw, int fd, bool create)
{
    int i, free_i = -1;
    for (i = 0; i < 64; i++) {
        if (sw->used[i] && sw->fds[i] == fd)
            return i;
        if (!sw->used[i] && free_i < 0)
            free_i = i;
    }
    if (create && free_i >= 0) {
        sw->used[free_i] = true;
        sw->fds[free_i] = fd;
        sw->start_ok[free_i] = 0;
        sw->end_att[free_i] = 0;
        return free_i;
    }
    return -1;
}

static int vp9_ut_dma_open(void *ctx, const char *hp, const char *dp, void **out)
{
    struct vp9_ut_sync_wrap *sw = (struct vp9_ut_sync_wrap *)ctx;
    return sw->base.open_ctx_fn(sw->base.user_ctx, hp, dp, out);
}

static void vp9_ut_dma_close(void *ctx, void *h)
{
    struct vp9_ut_sync_wrap *sw = (struct vp9_ut_sync_wrap *)ctx;
    sw->base.close_ctx_fn(sw->base.user_ctx, h);
}

static int vp9_ut_dma_alloc(void *ctx, void *h, size_t sz, uint32_t fl, struct xring_vpu_dmabuf *b)
{
    struct vp9_ut_sync_wrap *sw = (struct vp9_ut_sync_wrap *)ctx;
    int rc = sw->base.alloc_and_map_fn(sw->base.user_ctx, h, sz, fl, b);
    if (rc == 0 && b->dmabuf_fd >= 0) {
        int s = vp9_ut_sync_slot(sw, b->dmabuf_fd, true);
        if (s < 0)
            sw->unpaired_on_free = true;
    }
    return rc;
}

static int vp9_ut_dma_sync(void *ctx, void *h, struct xring_vpu_dmabuf *b, uint64_t fl)
{
    struct vp9_ut_sync_wrap *sw = (struct vp9_ut_sync_wrap *)ctx;
    int s = (b && b->dmabuf_fd >= 0) ? vp9_ut_sync_slot(sw, b->dmabuf_fd, false) : -1;
    int rc;
    if (s >= 0 && (fl & XRING_VPU_DMA_BUF_SYNC_END) != 0u)
        sw->end_att[s]++;
    rc = sw->base.sync_fn(sw->base.user_ctx, h, b, fl);
    if (rc == 0 && s >= 0 && (fl & XRING_VPU_DMA_BUF_SYNC_END) == 0u)
        sw->start_ok[s]++;
    return rc;
}

static void vp9_ut_dma_free(void *ctx, void *h, struct xring_vpu_dmabuf *b)
{
    struct vp9_ut_sync_wrap *sw = (struct vp9_ut_sync_wrap *)ctx;
    if (b && b->dmabuf_fd >= 0) {
        int s = vp9_ut_sync_slot(sw, b->dmabuf_fd, false);
        if (s >= 0) {
            if (sw->start_ok[s] != sw->end_att[s])
                sw->unpaired_on_free = true;
            sw->used[s] = false;
        }
    }
    sw->base.unmap_and_free_fn(sw->base.user_ctx, h, b);
}

struct vp9_tsan_arg {
    uint32_t tid;
    int      rc;
};

static void *vp9_tsan_worker(void *p)
{
    struct vp9_tsan_arg *a = (struct vp9_tsan_arg *)p;
    struct xring_vpu_vp9_decode_opts opts;
    struct xring_vpu_vp9_decode_result *res =
        (struct xring_vpu_vp9_decode_result *)calloc(1u, sizeof(*res));
    uint8_t kf[128];
    size_t klen = 0u;
    uint32_t iter;

    if (!res) {
        a->rc = -ENOMEM;
        return NULL;
    }
    a->rc = 0;
    for (iter = 0u; iter < 6u; iter++) {
        bool p2 = (((a->tid + iter) & 1u) != 0u);
        uint32_t w = (iter & 2u) ? 128u : 64u;
        uint32_t h = (iter & 4u) ? 128u : 64u;
        uint8_t *pix = NULL;
        size_t plen = 0u;
        if (xring_vpu_vp9_synth_test_keyframe(w, h, p2, (iter & 1u) != 0u,
                                              kf, sizeof(kf), &klen) != 0) {
            a->rc = -1;
            break;
        }
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        opts.out_fmt = (iter == 5u && p2) ? XRING_VPU_VP9_OUT_NV12 : XRING_VPU_VP9_OUT_AUTO;
        opts.zero_single_tile_aux_regs = ((iter & 1u) != 0u);
        if (xring_vpu_vp9_decode_frame(kf, klen, &opts, &pix, &plen, res) != 0 ||
            !pix || !res->mock_audit_passed ||
            res->dmabufs_allocated != res->dmabufs_freed) {
            free(pix);
            a->rc = -2;
            break;
        }
        free(pix);
    }
    free(res);
    return NULL;
}

static bool vp9_ut_is_whitelist_reg(uint32_t idx, bool is_intra, bool has_aux)
{
    switch (idx) {
    case 2u: case 3u: case 4u: case 5u: case 6u: case 8u:
    case 10u: case 11u: case 12u: case 13u:
    case 14u: case 15u: case 16u: case 17u: case 18u: case 19u:
    case 20u: case 30u: case 31u: case 32u:
    case 55u: case 58u: case 59u:
    case 64u: case 65u: case 78u: case 79u: case 80u: case 81u:
    case 98u: case 99u: case 132u: case 133u:
    case 166u: case 167u: case 168u: case 169u:
    case 170u: case 171u: case 172u: case 173u:
    case 174u: case 175u: case 176u: case 177u:
    case 258u: case 259u: case 265u: case 275u:
    case 297u: case 314u: case 317u: case 318u: case 319u:
    case 353u: case 384u: case 385u: case 386u:
    case 387u: case 388u: case 389u: case 390u:
    case 391u: case 393u: case 394u: case 395u:
    case 397u: case 398u: case 401u: case 402u: case 415u:
        return true;
    case 178u: case 179u: case 182u: case 183u:
    case 271u: case 272u: case 273u: case 274u:
        return has_aux;
    case 33u: case 34u: case 35u:
    case 36u: case 37u: case 38u:
    case 42u: case 43u: case 44u:
    case 66u: case 67u: case 74u: case 75u: case 76u: case 77u:
    case 100u: case 101u: case 108u: case 109u: case 110u: case 111u:
    case 134u: case 135u: case 136u: case 137u:
    case 142u: case 143u: case 144u: case 145u:
        return !is_intra;
    default:
        return false;
    }
}

struct vp9_poison_dma_ctx {
    struct xring_vpu_dmabuf_ops base;
    struct xring_vpu_vp9_mock_vdec *mock;
    uint32_t poison_allocs;
    uint32_t dmv_checks;
    size_t   checked_dmv_bytes;
    bool     saw_nonzero_dmv;
};

static int vp9_poison_open_ctx(void *ctx, const char *heap_path,
                               const char *vdec_path, void **out_handle)
{
    struct vp9_poison_dma_ctx *p = (struct vp9_poison_dma_ctx *)ctx;
    return p->base.open_ctx_fn(p->base.user_ctx, heap_path, vdec_path, out_handle);
}

static void vp9_poison_close_ctx(void *ctx, void *handle)
{
    struct vp9_poison_dma_ctx *p = (struct vp9_poison_dma_ctx *)ctx;
    p->base.close_ctx_fn(p->base.user_ctx, handle);
}

static int vp9_poison_alloc(void *ctx, void *handle, size_t size,
                            uint32_t memmap_flag, struct xring_vpu_dmabuf *out_buf)
{
    struct vp9_poison_dma_ctx *p = (struct vp9_poison_dma_ctx *)ctx;
    int rc = p->base.alloc_and_map_fn(p->base.user_ctx, handle, size, memmap_flag, out_buf);
    if (rc == 0 && out_buf && out_buf->cpu_va && out_buf->size > 0u) {
        memset(out_buf->cpu_va, 0xA5, out_buf->size);
        p->poison_allocs++;
    }
    return rc;
}

static int vp9_poison_sync(void *ctx, void *handle, struct xring_vpu_dmabuf *buf, uint64_t flags)
{
    struct vp9_poison_dma_ctx *p = (struct vp9_poison_dma_ctx *)ctx;
    return p->base.sync_fn(p->base.user_ctx, handle, buf, flags);
}

static void vp9_poison_free(void *ctx, void *handle, struct xring_vpu_dmabuf *buf)
{
    struct vp9_poison_dma_ctx *p = (struct vp9_poison_dma_ctx *)ctx;
    if (buf && buf->cpu_va && buf->size > 0u && p->mock) {
        uint64_t dmv_iova = ((uint64_t)p->mock->last_swreg[132] << 32) |
                            (uint64_t)p->mock->last_swreg[133];
        if (dmv_iova != 0u && buf->iova == dmv_iova) {
            const uint8_t *b = (const uint8_t *)buf->cpu_va;
            size_t k;
            p->dmv_checks++;
            p->checked_dmv_bytes = buf->size;
            for (k = 0u; k < buf->size; k++) {
                if (b[k] != 0u) {
                    p->saw_nonzero_dmv = true;
                    break;
                }
            }
        }
    }
    p->base.unmap_and_free_fn(p->base.user_ctx, handle, buf);
}

static void test_vp9_8_10bit_decode(void)
{
    /* VP9-1: Exact 3,744 B (0x0EA0) zero-swap default prob_tbl SHA-256 verification. */
    {
        uint8_t probs[XRING_VPU_VP9_PROB_TBL_BYTES];
        uint8_t dig[32];
        static const uint8_t exp_sha[32] = {
            0xfe, 0xb6, 0x5a, 0x09, 0xbe, 0x8b, 0xc2, 0xd4,
            0xe0, 0xa9, 0x44, 0xed, 0xf8, 0x9c, 0xe1, 0xe1,
            0xb6, 0x0d, 0x6a, 0xfd, 0x38, 0x4b, 0xfa, 0x01,
            0xbd, 0x02, 0xc9, 0x4e, 0x47, 0x19, 0xd4, 0x19
        };
        CHECK(xring_vpu_vp9_fill_default_probs(NULL, sizeof(probs)) == -EINVAL);
        CHECK(xring_vpu_vp9_fill_default_probs(probs, sizeof(probs) - 1u) == -ENOSPC);
        memset(probs, 0xA5, sizeof(probs));
        CHECK(xring_vpu_vp9_fill_default_probs(probs, sizeof(probs)) == 0);
        vp9_sha256_bytes(probs, sizeof(probs), dig);
        CHECK(memcmp(dig, exp_sha, 32u) == 0);
    }

    /* VP9-2: Legacy xring_vpu_codecs.c prob_tbl swreg[172/173] fix check. */
    {
        struct xring_vpu_vp9_params vp;
        struct xring_vpu_reg_image ri;
        memset(&vp, 0, sizeof(vp));
        vp.base.codec = XRING_VPU_CODEC_VP9;
        vp.base.width = 640u; vp.base.height = 360u;
        vp.base.bit_depth = 8u; vp.base.chroma_format = 1u;
        vp.base.stream_len = 4096u;
        vp.base.stream_iova = UINT64_C(0x0000000300010000);
        vp.base.recon_y_iova = UINT64_C(0x0000000301000000);
        vp.base.status_iova = UINT64_C(0x0000000305000000);
        vp.probs_iova = UINT64_C(0x0000000306000000);
        vp.probs_size = XRING_VPU_VP9_ALL_PROBS_BYTES;
        CHECK(xring_vpu_encode_vp9_regs(&vp, &ri) == 0);
        CHECK(ri.regs[172] == 0x00000003u && ri.regs[173] == 0x06000000u);
        CHECK(ri.regs[178] == 0u && ri.regs[179] == 0u);
    }

    /* VP9-3: P0/P2 keyframe parse, layout (64x64..8192x8192 + non-8 crop 854x480),
     * 0x103 16B tile_info, seg_en=0 fill, seg_en=1 abs/delta clamp & refpic, swreg[46..54]==0. */
    {
        uint8_t kf[128];
        size_t klen = 0u;
        struct xring_vpu_vp9_frame *fr =
            (struct xring_vpu_vp9_frame *)calloc(1u, sizeof(*fr));
        struct xring_vpu_vp9_buf_layout lay;
        struct xring_vpu_vp9_hw_bufs hb;
        struct xring_vpu_vp9_reg_image *rimg =
            (struct xring_vpu_vp9_reg_image *)calloc(1u, sizeof(*rimg));
        uint32_t vcmd[XRING_VPU_VP9_VCMD_WORDS];
        size_t vcnt = 0u;
        uint32_t k;
        CHECK(fr != NULL && rimg != NULL);

        /* 8192x8192 8-bit & 10-bit layout/regs/vcmd (no 80+ MiB alloc needed) */
        CHECK(xring_vpu_vp9_synth_test_keyframe(8192u, 8192u, true, false, kf, sizeof(kf), &klen) == 0);
        CHECK(xring_vpu_vp9_parse_frame(kf, klen, NULL, fr) == 0);
        CHECK(fr->tile_cols == 2u && fr->sb_cols == 128u && fr->sb_rows == 128u);
        CHECK(xring_vpu_vp9_calc_buf_layout(fr, XRING_VPU_VP9_OUT_P010, 16u, &lay) == 0);
        CHECK(lay.recon_stride_bytes == 40960u);
        CHECK(lay.pp0_ystride == 16384u && lay.pp0_y_bytes == 128u * 1024u * 1024u);
        CHECK(lay.tile_filter_bytes == 8192u * 20u);
        /* #400 Fix 3: tile_cols > 1 requires PP multi-tile reorder + scale colbufs. */
        CHECK(lay.pp_tile_reorder_alloc_bytes == (size_t)8192u * 10u * 36u * 2u);
        CHECK(lay.pp0_scale_colbuf_alloc_bytes == (size_t)0x100000u * 2u);
        CHECK(lay.pp0_scale_out_colbuf_alloc_bytes == (size_t)0x60000u * 2u);

        /* Non-8 crop 854x480 P2 10-bit (tile_cols == 1 -> PP multi-tile bufs strictly 0) */
        CHECK(xring_vpu_vp9_synth_test_keyframe(854u, 480u, true, false, kf, sizeof(kf), &klen) == 0);
        CHECK(xring_vpu_vp9_parse_frame(kf, klen, NULL, fr) == 0);
        CHECK(fr->coded_width == 856u && fr->coded_height == 480u && fr->tile_cols == 1u);
        CHECK(xring_vpu_vp9_calc_buf_layout(fr, XRING_VPU_VP9_OUT_P010, 16u, &lay) == 0);
        CHECK(lay.recon_stride_bytes == 4352u);
        CHECK(lay.pp0_ystride == 1712u);
        CHECK(lay.pp_tile_reorder_alloc_bytes == 0u &&
              lay.pp0_scale_colbuf_alloc_bytes == 0u &&
              lay.pp0_scale_out_colbuf_alloc_bytes == 0u);

        /* seg_en=1 delta/abs clamp + refpic=data+1 on inter vs 0 on keyframe */
        CHECK(xring_vpu_vp9_synth_test_keyframe(64u, 64u, false, false, kf, sizeof(kf), &klen) == 0);
        CHECK(xring_vpu_vp9_parse_frame(kf, klen, NULL, fr) == 0);
        fr->seg.enabled = 1u;
        fr->seg.abs_or_delta_update = 0u; /* delta */
        fr->seg.feature_enabled[0] = (1u << 0) | (1u << 1) | (1u << 2) | (1u << 3);
        fr->seg.feature_data[0][0] = 200;   /* 128 + 200 -> 255 */
        fr->seg.feature_data[0][1] = -50;   /* 16 - 50 -> 0 */
        fr->seg.feature_data[0][2] = 2;     /* GOLDEN -> 0 on KF, 3 on inter */
        fr->seg.feature_enabled[7] = (1u << 0) | (1u << 1);
        fr->seg.feature_data[7][0] = -200;  /* 128 - 200 -> 0 */
        fr->seg.feature_data[7][1] = 60;    /* 16 + 60 -> 63 */
        memset(&hb, 0, sizeof(hb));
        hb.out_fmt = XRING_VPU_VP9_OUT_NV12;
        hb.stream_buf_iova = UINT64_C(0x200010000); hb.stream_buf_size = 4096u;
        hb.recon_y_iova = UINT64_C(0x200020000); hb.recon_y_bytes = 4096u;
        hb.recon_c_iova = UINT64_C(0x200030000); hb.recon_c_bytes = 4096u;
        hb.dmv_iova = UINT64_C(0x200040000); hb.dmv_bytes = 4096u;
        hb.misc_prob_iova = UINT64_C(0x200050000);
        hb.misc_tile_iova = UINT64_C(0x200050EA0); hb.misc_total_bytes = 16384u;
        hb.ctx_counter_iova = UINT64_C(0x200060000); hb.ctx_counter_bytes = 16384u;
        hb.seg_map_iova = UINT64_C(0x200070000); hb.seg_map_slot_bytes = 32u; hb.seg_map_total_bytes = 4096u;
        hb.multicore_sync_iova = UINT64_C(0x200080000); hb.multicore_sync_bytes = 8192u;
        hb.zero_single_tile_aux_regs = true;
        hb.pp0_lanczos_iova = UINT64_C(0x200090000); hb.pp0_lanczos_bytes = 4096u;
        hb.pp0_y_iova = UINT64_C(0x2000A0000); hb.pp0_y_bytes = 4096u;
        hb.pp0_c_iova = UINT64_C(0x2000B0000); hb.pp0_c_bytes = 4096u;
        hb.pp0_ystride = 64u; hb.pp0_cstride = 64u;
        CHECK(xring_vpu_vp9_build_frame_regs(fr, &hb, rimg) == 0);
        /* #400 Fix 3: swreg[3][6] SLICE_LEVEL_EC MUST be 0 (0x6800010C), PP multi-tile regs 0 on 1-col. */
        CHECK(rimg->swreg[3] == 0x6800010Cu && (rimg->swreg[3] & (1u << 6)) == 0u);
        CHECK(rimg->swreg[362] == 0u && rimg->swreg[363] == 0u &&
              rimg->swreg[364] == 0u && rimg->swreg[365] == 0u &&
              rimg->swreg[403] == 0u && rimg->swreg[404] == 0u &&
              rimg->swreg[405] == 0u && rimg->swreg[406] == 0u &&
              rimg->swreg[407] == 0u && rimg->swreg[408] == 0u &&
              rimg->swreg[409] == 0u && rimg->swreg[410] == 0u);
        CHECK((rimg->swreg[14] & 0xFFu) == 255u);
        CHECK(((rimg->swreg[14] >> 8) & 0x3Fu) == 0u);
        CHECK(((rimg->swreg[14] >> 14) & 1u) == 1u);
        CHECK(((rimg->swreg[14] >> 15) & 7u) == 0u); /* KF refpic forced 0 */
        CHECK((rimg->swreg[32] & 0xFFu) == 0u);
        CHECK(((rimg->swreg[32] >> 8) & 0x3Fu) == 63u);
        for (k = 46u; k <= 54u; k++)
            CHECK(rimg->swreg[k] == 0u);
        CHECK(xring_vpu_vp9_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                       UINT64_C(0x180000000), vcmd, XRING_VPU_VP9_VCMD_WORDS, &vcnt) == 0);
        CHECK(vcnt == XRING_VPU_VP9_VCMD_WORDS);

        /* Inter-frame refpic=data+1, scaling ratios (128x128 -> 64x64 = 0x8000), ref pairs 66/74/76 & 134..145 */
        fr->is_keyframe = 0u;
        fr->frame_type = 1u;
        fr->ref_frame_sign_bias[0] = 1u;
        fr->ref_frame_sign_bias[1] = 0u;
        fr->ref_frame_sign_bias[2] = 1u;
        for (k = 0u; k < 3u; k++) {
            hb.refs[k].valid = true;
            hb.refs[k].width = 128u; hb.refs[k].height = 128u; hb.refs[k].bit_depth = 8u;
            hb.refs[k].y_stride = 512u; hb.refs[k].c_stride = 512u;
            hb.refs[k].y_iova = UINT64_C(0x200100000) + k * UINT64_C(0x40000);
            hb.refs[k].y_bytes = 16384u;
            hb.refs[k].c_iova = UINT64_C(0x200110000) + k * UINT64_C(0x40000);
            hb.refs[k].c_bytes = 8192u;
            hb.refs[k].dmv_iova = UINT64_C(0x200120000) + k * UINT64_C(0x40000);
            hb.refs[k].dmv_bytes = 8192u;
        }
        hb.prev_dmv_iova = UINT64_C(0x200200000);
        hb.prev_dmv_bytes = 8192u;
        CHECK(xring_vpu_vp9_build_frame_regs(fr, &hb, rimg) == 0);
        CHECK(((rimg->swreg[14] >> 15) & 7u) == 3u); /* 2 + 1 on inter */
        CHECK(rimg->swreg[33] == 0x00800080u && rimg->swreg[36] == 0x80008000u);
        CHECK(rimg->swreg[42] == 0x02000200u);
        CHECK(((rimg->swreg[13] >> 10) & 1u) == 1u);
        CHECK(((rimg->swreg[59] >> 28) & 3u) == 1u); /* aref_sb=1, gref_sb=0 */
        CHECK(rimg->swreg[67] == 0x00100000u && rimg->swreg[75] == 0x00140000u && rimg->swreg[77] == 0x00180000u);
        /* All 5 VP9 DIRMV register pairs MUST use direct +0 IOVA (reverted #447 +128 B regression). */
        CHECK(rimg->swreg[133] == (uint32_t)(hb.dmv_iova & 0xFFFFFFFFu));
        CHECK(rimg->swreg[135] == 0x00200000u && rimg->swreg[137] == 0x00120000u &&
              rimg->swreg[143] == 0x00160000u && rimg->swreg[145] == 0x001A0000u);

        free(fr);
        free(rimg);
    }

    /* VP9-4: Annex B superframe (1..8 frames, 1..4B size len) + show_existing_frame + intra_only reset_ctx_idx. */
    {
        uint8_t kf[128], sf_pkt[256], se_raw[2], ivf[512];
        size_t klen = 0u, scnt = 0u, ivf_len;
        bool was_sf = false;
        struct xring_vpu_vp9_subframe_span spans[8];
        const uint8_t *pkts[2];
        size_t plens[2];
        uint8_t *pix = NULL;
        size_t plen = 0u;
        struct xring_vpu_vp9_decode_opts opts;
        struct xring_vpu_vp9_decode_result *res =
            (struct xring_vpu_vp9_decode_result *)calloc(1u, sizeof(*res));
        CHECK(res != NULL);
        CHECK(xring_vpu_vp9_synth_test_keyframe(64u, 64u, false, false, kf, sizeof(kf), &klen) == 0);
        /* Build valid 2-frame superframe with 2-byte LE sizes (marker 0xC0 | (1<<3) | 1 = 0xC9) */
        se_raw[0] = 0x88u; /* marker=2(10), p0(00), show_existing=1(1), map_idx=0(000) */
        se_raw[1] = 0x00u;
        memcpy(sf_pkt, kf, klen);
        memcpy(sf_pkt + klen, se_raw, 2u);
        sf_pkt[klen + 2u] = 0xC9u;
        sf_pkt[klen + 3u] = (uint8_t)(klen & 0xFFu);
        sf_pkt[klen + 4u] = (uint8_t)(klen >> 8);
        sf_pkt[klen + 5u] = 2u;
        sf_pkt[klen + 6u] = 0u;
        sf_pkt[klen + 7u] = 0xC9u;
        CHECK(xring_vpu_vp9_unpack_superframe(sf_pkt, klen + 8u, spans, 8u, &scnt, &was_sf) == 0);
        CHECK(was_sf && scnt == 2u && spans[0].size == klen && spans[1].size == 2u);

        /* R2 regression: short raw keyframe (<34 B) whose trailing entropy byte is 0xFF
         * (hypothetical superframe idx_sz=34 > klen) MUST unpack as single raw frame! */
        {
            uint8_t kf_ff[128];
            memcpy(kf_ff, kf, klen);
            kf_ff[klen - 1u] = 0xFFu;
            CHECK(klen < 34u);
            CHECK(xring_vpu_vp9_unpack_superframe(kf_ff, klen, spans, 8u, &scnt, &was_sf) == 0);
            CHECK(!was_sf && scnt == 1u && spans[0].size == klen);
        }

        /* R2 regression: coincidental 0xC0..0xC0 inside subframe with non-matching sum passes,
         * while structurally valid nested superframe is rejected with -EBADMSG. */
        {
            uint8_t sub_ok[6] = { 0x82, 0x01, 0x02, 0xC0, 0x7F, 0xC0 }; /* 0x7F != 3 */
            uint8_t wrap_ok[10] = { 0x82, 0x01, 0x02, 0xC0, 0x7F, 0xC0, 0xC0, 6u, 0xC0 };
            uint8_t wrap_nest[9] = { 0x82, 0x01, 0x02, 0xC0, 3u, 0xC0, 0xC0, 6u, 0xC0 };
            (void)sub_ok;
            CHECK(xring_vpu_vp9_unpack_superframe(wrap_ok, 9u, spans, 8u, &scnt, &was_sf) == 0 &&
                  was_sf && scnt == 1u);
            CHECK(xring_vpu_vp9_unpack_superframe(wrap_nest, 9u, spans, 8u, &scnt, &was_sf) == -EBADMSG);
        }

        /* Bad superframe: mismatched size sum rejected */
        sf_pkt[klen + 5u] = 9u;
        CHECK(xring_vpu_vp9_unpack_superframe(sf_pkt, klen + 8u, spans, 8u, &scnt, &was_sf) == -EBADMSG);
        sf_pkt[klen + 5u] = 2u;

        /* decode_stream emits 2 shown frames (1 decoded KF + 1 cached show_existing_frame with identical pixels!) */
        pkts[0] = sf_pkt; plens[0] = klen + 8u;
        ivf_len = vp9_ut_build_ivf(pkts, plens, 1u, 64u, 64u, ivf, sizeof(ivf));
        CHECK(ivf_len > 0u);
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        CHECK(xring_vpu_vp9_decode_stream(ivf, ivf_len, &opts, &pix, &plen, res) == 0);
        CHECK(res->superframes_unpacked == 1u && res->frames_decoded == 1u);
        CHECK(res->show_existing_frames == 1u && res->frames_output == 2u);
        CHECK(plen == 2u * 6144u && memcmp(pix, pix + 6144u, 6144u) == 0);
        CHECK(res->dmabufs_allocated == res->dmabufs_freed);
        free(pix);
        pix = NULL;

        /* single_frame mode rejects superframe */
        CHECK(xring_vpu_vp9_decode_frame(ivf, ivf_len, &opts, &pix, &plen, res) == -ENOTSUP);
        CHECK(pix == NULL && plen == 0u);

        /* intra_only with reset_frame_context==2 & bitstream ctx_idx==2 resets slot 2 and activates slot 0 */
        {
            uint8_t io[64];
            struct vp9_ut_bw bw;
            struct xring_vpu_vp9_parser_state *pst =
                (struct xring_vpu_vp9_parser_state *)calloc(1u, sizeof(*pst));
            struct xring_vpu_vp9_frame *fr =
                (struct xring_vpu_vp9_frame *)calloc(1u, sizeof(*fr));
            size_t hlen;
            CHECK(pst != NULL && fr != NULL);
            xring_vpu_vp9_parser_state_init(pst);
            pst->frame_contexts[0][0] = 77u;
            pst->frame_contexts[2][0] = 99u;
            memset(io, 0, sizeof(io));
            bw.buf = io; bw.cap = sizeof(io); bw.pos = 0u;
            vp9_ut_put_bits(&bw, 2u, 2u);    /* marker */
            vp9_ut_put_bits(&bw, 0u, 2u);    /* profile 0 */
            vp9_ut_put_bits(&bw, 0u, 1u);    /* show_existing = 0 */
            vp9_ut_put_bits(&bw, 1u, 1u);    /* frame_type = non-KF */
            vp9_ut_put_bits(&bw, 0u, 1u);    /* show_frame = 0 */
            vp9_ut_put_bits(&bw, 0u, 1u);    /* err_res = 0 */
            vp9_ut_put_bits(&bw, 1u, 1u);    /* intra_only = 1 */
            vp9_ut_put_bits(&bw, 2u, 2u);    /* reset_frame_context = 2 (reset single) */
            vp9_ut_put_bits(&bw, 0x498342u, 24u);
            vp9_ut_put_bits(&bw, 0x01u, 8u); /* refresh_frame_flags */
            vp9_ut_put_bits(&bw, 63u, 16u); vp9_ut_put_bits(&bw, 63u, 16u);
            vp9_ut_put_bits(&bw, 0u, 1u);    /* render_diff */
            vp9_ut_put_bits(&bw, 1u, 1u);    /* refresh_frame_context = 1 */
            vp9_ut_put_bits(&bw, 1u, 1u);    /* frame_parallel = 1 */
            vp9_ut_put_bits(&bw, 2u, 2u);    /* bitstream ctx_idx = 2 */
            vp9_ut_put_bits(&bw, 16u, 6u); vp9_ut_put_bits(&bw, 0u, 3u);
            vp9_ut_put_bits(&bw, 0u, 1u);    /* lf_delta_en = 0 */
            vp9_ut_put_bits(&bw, 100u, 8u);
            vp9_ut_put_bits(&bw, 0u, 3u);    /* dq */
            vp9_ut_put_bits(&bw, 0u, 1u);    /* seg_en */
            vp9_ut_put_bits(&bw, 0u, 1u);    /* log2_tile_rows = 0 */
            vp9_ut_put_bits(&bw, 2u, 16u);   /* comp_hdr = 2 */
            while ((bw.pos & 7u) != 0u) vp9_ut_put_bits(&bw, 0u, 1u);
            hlen = bw.pos >> 3;
            io[hlen + 2u] = 1u; io[hlen + 3u] = 2u; io[hlen + 4u] = 3u; io[hlen + 5u] = 4u;
            CHECK(xring_vpu_vp9_parse_frame(io, hlen + 6u, pst, fr) == 0);
            CHECK(fr->intra_only == 1u && fr->reset_ctx_idx == 2u && fr->frame_context_idx == 0u);
            CHECK(fr->prob_tbl[XRING_VPU_VP9_ADAPT_PROB_OFF] == 77u);
            CHECK(xring_vpu_vp9_state_commit(pst, fr) == 0);
            CHECK(pst->frame_contexts[0][0] == 77u);
            CHECK(pst->frame_contexts[2][0] != 99u); /* slot 2 reset to default! */
            free(fr);
            free(pst);
        }
        free(res);
    }

        /* VP9-5: Normative skip_probs on KF/intra_only, backward adaptation exact 112 vs 128,
         * pre_fc restoration (Sec 6.1.2 / 8.4), intra_mode_tree (-8, -6, -7), non-intra reset ignored. */
        {
            struct xring_vpu_vp9_parser_state *st1 =
                (struct xring_vpu_vp9_parser_state *)calloc(1u, sizeof(*st1));
            struct xring_vpu_vp9_parser_state *st2 =
                (struct xring_vpu_vp9_parser_state *)calloc(1u, sizeof(*st2));
            struct xring_vpu_vp9_frame *fr =
                (struct xring_vpu_vp9_frame *)calloc(1u, sizeof(*fr));
            uint8_t *cnt = (uint8_t *)calloc(1u, XRING_VPU_VP9_CTX_COUNTER_BYTES);
            uint32_t v;
            CHECK(st1 && st2 && fr && cnt);

            /* 5a: Keyframe & intra_only MUST parse 6.3.8 skip_probs[0..2] (prob_tbl[0x537..0x539]). */
            {
                uint8_t comp[32], raw[128];
                struct vp9_ut_be be;
                struct vp9_ut_bw bw;
                size_t hlen;
                uint32_t k;
                uint8_t def_probs[XRING_VPU_VP9_PROB_TBL_BYTES];
                CHECK(xring_vpu_vp9_fill_default_probs(def_probs, sizeof(def_probs)) == 0);
                memset(comp, 0, sizeof(comp));
                vp9_ut_be_init(&be, comp, sizeof(comp));
                vp9_ut_be_bit(&be, 0u, 128u); /* mandatory VP9 bool decoder marker bit = 0 */
                vp9_ut_be_lit(&be, 0u, 2u); /* tx_mode = ONLY_4X4 (0) */
                vp9_ut_be_lit(&be, 0u, 1u); /* coef_probs tx=4x4 update_flag = 0 */
                /* skip_probs[0]: update=1 (prob 252), subexp delta=1 (0->0) -> shifts default */
                vp9_ut_be_bit(&be, 1u, 252u);
                vp9_ut_be_bit(&be, 0u, 128u); /* decode_term_subexp: b=0 -> v=1 (with k=4: 4 bits) */
                vp9_ut_be_lit(&be, 3u, 4u);   /* small delta index 3 -> nonzero diff */
                /* skip_probs[1]: update=0, skip_probs[2]: update=1 delta=5 */
                vp9_ut_be_bit(&be, 0u, 252u);
                vp9_ut_be_bit(&be, 1u, 252u);
                vp9_ut_be_bit(&be, 0u, 128u);
                vp9_ut_be_lit(&be, 5u, 4u);
                vp9_ut_be_flush(&be);

                /* Build P0 keyframe with this compressed header */
                for (k = 0u; k < 2u; k++) {
                    bool do_io = (k == 1u);
                    memset(raw, 0, sizeof(raw));
                    bw.buf = raw; bw.cap = sizeof(raw); bw.pos = 0u;
                    vp9_ut_put_bits(&bw, 2u, 2u);
                    vp9_ut_put_bits(&bw, 0u, 2u);
                    vp9_ut_put_bits(&bw, 0u, 1u); /* show_existing=0 */
                    vp9_ut_put_bits(&bw, do_io ? 1u : 0u, 1u); /* frame_type */
                    vp9_ut_put_bits(&bw, do_io ? 0u : 1u, 1u); /* show_frame */
                    vp9_ut_put_bits(&bw, 0u, 1u); /* err_res=0 */
                    if (do_io) {
                        vp9_ut_put_bits(&bw, 1u, 1u); /* intra_only=1 */
                        vp9_ut_put_bits(&bw, 3u, 2u); /* reset all */
                    }
                    vp9_ut_put_bits(&bw, 0x498342u, 24u);
                    if (!do_io) {
                        vp9_ut_put_bits(&bw, 0u, 3u); /* color_space=0 */
                        vp9_ut_put_bits(&bw, 0u, 1u); /* color_range=0 */
                    } else {
                        vp9_ut_put_bits(&bw, 0xFFu, 8u); /* refresh_frame_flags */
                    }
                    vp9_ut_put_bits(&bw, 63u, 16u); vp9_ut_put_bits(&bw, 63u, 16u);
                    vp9_ut_put_bits(&bw, 0u, 1u); /* render_diff */
                    vp9_ut_put_bits(&bw, 1u, 1u); /* refresh_frame_context=1 */
                    vp9_ut_put_bits(&bw, 0u, 1u); /* frame_parallel=0 */
                    vp9_ut_put_bits(&bw, 0u, 2u); /* ctx_idx=0 */
                    vp9_ut_put_bits(&bw, 16u, 6u); vp9_ut_put_bits(&bw, 0u, 3u);
                    vp9_ut_put_bits(&bw, 0u, 1u);
                    vp9_ut_put_bits(&bw, 100u, 8u);
                    vp9_ut_put_bits(&bw, 0u, 3u);
                    vp9_ut_put_bits(&bw, 0u, 1u);
                    vp9_ut_put_bits(&bw, 0u, 1u); /* tile_rows=0 */
                    vp9_ut_put_bits(&bw, (uint32_t)be.len, 16u);
                    while ((bw.pos & 7u) != 0u) vp9_ut_put_bits(&bw, 0u, 1u);
                    hlen = bw.pos >> 3;
                    memcpy(raw + hlen, comp, be.len);
                    raw[hlen + be.len] = 1u;
                    CHECK(xring_vpu_vp9_parse_frame(raw, hlen + be.len + 1u, NULL, fr) == 0);
                    CHECK(fr->prob_tbl[0x537u] != def_probs[0x537u]);
                    CHECK(fr->prob_tbl[0x538u] == def_probs[0x538u]);
                    CHECK(fr->prob_tbl[0x539u] != def_probs[0x539u]);
                }
            }

            /* 5b: Exact coef_max_upd (112 -> 138 vs 128 -> 130) + UINT32_MAX saturation.
             * Default coef[0] = 195; c_eob=10, eob_branch=40 -> non_eob=30, prob=64:
             *   factor=112 -> (195*144 + 64*112 + 128) >> 8 = 138
             *   factor=128 -> (195*128 + 64*128 + 128) >> 8 = 130 */
            v = 100u; memcpy(cnt + (436u + 0u) * 4u, &v, 4u);
            v = UINT32_MAX; memcpy(cnt + (436u + 1u) * 4u, &v, 4u);
            v = UINT32_MAX; memcpy(cnt + (436u + 2u) * 4u, &v, 4u);
            v = 10u; memcpy(cnt + (436u + 3u) * 4u, &v, 4u);
            v = 40u; memcpy(cnt + 2740u * 4u, &v, 4u);
            {
                static const struct {
                    uint8_t is_kf;
                    uint8_t is_io;
                    uint8_t has_prev;
                    uint8_t prev_kf;
                    uint8_t exp_p0;
                } cases[6] = {
                    { 1u, 0u, 0u, 0u, 138u }, /* keyframe -> 112 */
                    { 0u, 1u, 1u, 1u, 138u }, /* intra_only -> 112 */
                    { 0u, 0u, 0u, 0u, 130u }, /* inter, no prev -> 128 */
                    { 0u, 0u, 1u, 1u, 130u }, /* inter after keyframe -> 128 */
                    { 0u, 0u, 1u, 0u, 138u }, /* inter after inter -> 112 */
                    { 0u, 0u, 1u, 0u, 138u }  /* inter after intra_only (prev_is_kf=0) -> 112 */
                };
                uint32_t ci;
                for (ci = 0u; ci < 6u; ci++) {
                    xring_vpu_vp9_parser_state_init(st1);
                    memset(fr, 0, sizeof(*fr));
                    st1->has_prev_frame = cases[ci].has_prev;
                    st1->prev_is_keyframe = cases[ci].prev_kf;
                    fr->needs_backward_adapt = 1u;
                    fr->is_keyframe = cases[ci].is_kf;
                    fr->intra_only = cases[ci].is_io;
                    CHECK(xring_vpu_vp9_adapt_probs(st1, fr, cnt, XRING_VPU_VP9_CTX_COUNTER_BYTES) == 0);
                    CHECK(st1->frame_contexts[0][0x1A0u] == cases[ci].exp_p0);
                }
            }
            CHECK(xring_vpu_vp9_adapt_probs(st1, fr, cnt, 100u) == -EINVAL);

            /* 5c: Sec 6.1.2 pre_fc snapshot & restore via state_commit -> adapt_probs. */
            {
                uint8_t *zcnt = (uint8_t *)calloc(1u, XRING_VPU_VP9_CTX_COUNTER_BYTES);
                uint8_t pre_coef, pre_inter;
                CHECK(zcnt != NULL);
                /* Inter frame (frame_parallel=0): zero counts MUST revert forward-updated probs to pre_fc. */
                xring_vpu_vp9_parser_state_init(st1);
                st1->has_prev_frame = 1u;
                st1->prev_is_keyframe = 1u;
                pre_coef = st1->frame_contexts[0][0x1A0u];
                pre_inter = st1->frame_contexts[0][0x000u];
                memset(fr, 0, sizeof(*fr));
                CHECK(xring_vpu_vp9_fill_default_probs(fr->prob_tbl, sizeof(fr->prob_tbl)) == 0);
                fr->prob_tbl[0x400u + 0x1A0u] = 42u; /* forward coef update */
                fr->prob_tbl[0x400u + 0x000u] = 33u; /* forward inter_mode update */
                fr->prob_tbl[0x400u + 0x137u] = 55u; /* forward skip update */
                fr->refresh_frame_context = 1u;
                fr->needs_backward_adapt = 1u;
                fr->display_width = 64u; fr->display_height = 64u; fr->bit_depth = 8u;
                CHECK(xring_vpu_vp9_state_commit(st1, fr) == 0);
                CHECK(st1->has_pre_frame_context == 1u);
                CHECK(st1->frame_contexts[0][0x1A0u] == 42u);
                CHECK(xring_vpu_vp9_adapt_probs(st1, fr, zcnt, XRING_VPU_VP9_CTX_COUNTER_BYTES) == 0);
                CHECK(st1->has_pre_frame_context == 0u);
                CHECK(st1->frame_contexts[0][0x1A0u] == pre_coef);
                CHECK(st1->frame_contexts[0][0x000u] == pre_inter);
                /* Non-zero counts on inter after KF via state_commit uses pre_prev_is_keyframe=1 -> 130! */
                xring_vpu_vp9_parser_state_init(st1);
                st1->has_prev_frame = 1u;
                st1->prev_is_keyframe = 1u;
                CHECK(xring_vpu_vp9_state_commit(st1, fr) == 0);
                CHECK(st1->prev_is_keyframe == 0u); /* already updated to inter */
                CHECK(xring_vpu_vp9_adapt_probs(st1, fr, cnt, XRING_VPU_VP9_CTX_COUNTER_BYTES) == 0);
                CHECK(st1->frame_contexts[0][0x1A0u] == 130u);

                /* Intra frame (keyframe, frame_parallel=0): retains forward tx & skip, merges coef from pre_fc! */
                xring_vpu_vp9_parser_state_init(st2);
                fr->is_keyframe = 1u;
                fr->prob_tbl[0x400u + 0x070u] = 71u; /* tx8[0] */
                fr->prob_tbl[0x400u + 0x07Bu] = 81u; /* tx32[1][2] */
                fr->prob_tbl[0x400u + 0x137u] = 91u; /* skip[0] */
                fr->prob_tbl[0x400u + 0x1A0u] = 42u; /* forward coef (discarded on refresh_probs) */
                CHECK(xring_vpu_vp9_state_commit(st2, fr) == 0);
                CHECK(xring_vpu_vp9_adapt_probs(st2, fr, cnt, XRING_VPU_VP9_CTX_COUNTER_BYTES) == 0);
                CHECK(st2->frame_contexts[0][0x070u] == 71u);
                CHECK(st2->frame_contexts[0][0x07Bu] == 81u);
                CHECK(st2->frame_contexts[0][0x137u] == 91u);
                CHECK(st2->frame_contexts[0][0x1A0u] == 138u); /* pre_fc(195) w/ max_upd=112 */

                /* frame_parallel=1: retains forward updates untouched. */
                xring_vpu_vp9_parser_state_init(st2);
                fr->needs_backward_adapt = 0u;
                fr->frame_parallel_decoding_mode = 1u;
                CHECK(xring_vpu_vp9_state_commit(st2, fr) == 0);
                CHECK(st2->has_pre_frame_context == 0u);
                CHECK(st2->frame_contexts[0][0x1A0u] == 42u);
                free(zcnt);
            }

            /* 5d: intra_mode_tree leaf order (-8, node16(-6, -7)):
             * pre p7=128, p8=128, c[6]=20, c[7]=0, c[8]=0 -> p7=65 (0 vs 20), p8=192 (20 vs 0). */
            {
                uint8_t *mcnt = (uint8_t *)calloc(1u, XRING_VPU_VP9_CTX_COUNTER_BYTES);
                CHECK(mcnt != NULL);
                xring_vpu_vp9_parser_state_init(st1);
                st1->frame_contexts[0][0x080u + 7u] = 128u; /* y_mode[0][7] */
                st1->frame_contexts[0][0x07Cu + 0u] = 128u; /* y_mode_tail[0] = p8 */
                st1->frame_contexts[0][0x020u + 7u] = 128u; /* uv_mode[0][7] */
                st1->frame_contexts[0][0x120u + 0u] = 128u; /* uv_mode_tail[0] = p8 */
                v = 20u;
                memcpy(mcnt + (42u + 6u) * 4u, &v, 4u); /* y_mode[0] sym 6 (D153) */
                memcpy(mcnt + (82u + 6u) * 4u, &v, 4u); /* uv_mode[0] sym 6 (D153) */
                memset(fr, 0, sizeof(*fr));
                fr->needs_backward_adapt = 1u;
                CHECK(xring_vpu_vp9_adapt_probs(st1, fr, mcnt, XRING_VPU_VP9_CTX_COUNTER_BYTES) == 0);
                CHECK(st1->frame_contexts[0][0x080u + 7u] == 65u);
                CHECK(st1->frame_contexts[0][0x07Cu + 0u] == 192u);
                CHECK(st1->frame_contexts[0][0x020u + 7u] == 65u);
                CHECK(st1->frame_contexts[0][0x120u + 0u] == 192u);
                /* Also check comp_mode & comp_ref unconditional adaptation even when SINGLE. */
                v = 20u;
                memset(mcnt, 0, XRING_VPU_VP9_CTX_COUNTER_BYTES);
                st1->frame_contexts[0][0x132u] = 128u; /* comp_mode[0] */
                st1->frame_contexts[0][0x18Au] = 128u; /* comp_ref[0] */
                memcpy(mcnt + 266u * 4u, &v, 4u);      /* comp_mode[0][0]=20 */
                memcpy(mcnt + 296u * 4u, &v, 4u);      /* comp_ref[0][0]=20 */
                fr->comp_pred_mode = XRING_VPU_VP9_REF_MODE_SINGLE;
                CHECK(xring_vpu_vp9_adapt_probs(st1, fr, mcnt, XRING_VPU_VP9_CTX_COUNTER_BYTES) == 0);
                CHECK(st1->frame_contexts[0][0x132u] == 192u);
                CHECK(st1->frame_contexts[0][0x18Au] == 192u);
                free(mcnt);
            }

            /* 5e: Non-intra inter frame with reset_frame_context == 2 or 3 MUST NOT reset contexts. */
            {
                uint8_t pbuf[128];
                uint8_t zc[4] = { 0u, 0u, 0u, 0u };
                uint32_t rc_mode;
                for (rc_mode = 2u; rc_mode <= 3u; rc_mode++) {
                    size_t plen_i = vp9_ut_build_inter(64u, 64u, true, rc_mode, 1u,
                                                       false, true, 0u, zc, 2u, pbuf, sizeof(pbuf));
                    CHECK(plen_i > 0u);
                    xring_vpu_vp9_parser_state_init(st1);
                    st1->ref_valid[0] = 1u;
                    st1->ref_width[0] = 64u; st1->ref_height[0] = 64u;
                    st1->ref_bit_depth[0] = 8u;
                    st1->ref_subsampling_x[0] = 1u; st1->ref_subsampling_y[0] = 1u;
                    st1->frame_contexts[0][0] = 61u;
                    st1->frame_contexts[1][0] = 73u;
                    CHECK(xring_vpu_vp9_parse_frame(pbuf, plen_i, st1, fr) == 0);
                    CHECK(fr->prob_tbl[0x400u] == 73u); /* did NOT reset work_ctx */
                    CHECK(xring_vpu_vp9_state_commit(st1, fr) == 0);
                    CHECK(st1->frame_contexts[0][0] == 61u);
                    CHECK(st1->frame_contexts[1][0] == 73u);
                }
            }

            free(cnt); free(fr); free(st2); free(st1);
        }

    /* VP9-6: Multi-FD isolation (16 FDs, 17th -EMFILE, closed -EBADF, ioctl NULL -EINVAL, cross-FD release),
     * partial-ops mock_mode rejection, legacy 4B tile_info rejection, ALL non-whitelist swreg[1..767] mutations. */
    {
        struct xring_vpu_vp9_mock_vdec *m =
            (struct xring_vpu_vp9_mock_vdec *)calloc(1u, sizeof(*m));
        struct xring_vpu_dev_ops dops;
        struct xring_vpu_dmabuf_ops dma;
        xring_vpu_read_status_fn st_fn = NULL;
        void *st_ctx = NULL;
        int fds[XRING_VPU_VP9_MOCK_MAX_FDS];
        struct xring_vpu_vcmd_exchange_param ex;
        uint32_t i;
        uint16_t rid;
        uint8_t kf[128];
        size_t klen = 0u;
        uint8_t *pix = NULL;
        size_t plen = 0u;
        struct xring_vpu_vp9_decode_opts opts;
        CHECK(m != NULL && xring_vpu_vp9_mock_vdec_init(m) == 0);
        xring_vpu_vp9_mock_vdec_get_ops(m, &dops, &st_fn, &st_ctx, &dma);

        for (i = 0u; i < XRING_VPU_VP9_MOCK_MAX_FDS; i++) {
            fds[i] = dops.open_fn(dops.user_ctx, "/dev/xring_vdec");
            CHECK(fds[i] >= 0);
        }
        CHECK(dops.open_fn(dops.user_ctx, "/dev/xring_vdec") == -EMFILE);
        CHECK(dops.ioctl_fn(dops.user_ctx, fds[0], XRING_VPU_IOC_RESERVE_CMDBUF, NULL) == -EINVAL);
        memset(&ex, 0, sizeof(ex));
        CHECK(dops.ioctl_fn(dops.user_ctx, fds[0], XRING_VPU_IOC_RESERVE_CMDBUF, &ex) == 0);
        rid = ex.cmdbuf_id;
        /* Cross-FD release & read_status MUST fail with -EINVAL; unreserved slot too. */
        {
            uint32_t st_words[4];
            CHECK(st_fn(st_ctx, fds[1], rid, 0u, st_words, 4u) == -EINVAL);
            CHECK(st_fn(st_ctx, fds[0], rid, 0u, st_words, 4u) == 0);
            CHECK(dops.ioctl_fn(dops.user_ctx, fds[1], XRING_VPU_IOC_RELEASE_CMDBUF, &rid) == -EINVAL);
            CHECK(dops.ioctl_fn(dops.user_ctx, fds[0], XRING_VPU_IOC_RELEASE_CMDBUF, &rid) == 0);
            CHECK(st_fn(st_ctx, fds[0], rid, 0u, st_words, 4u) == -EINVAL);
        }
        for (i = 0u; i < XRING_VPU_VP9_MOCK_MAX_FDS; i++)
            CHECK(dops.close_fn(dops.user_ctx, fds[i]) == 0);
        CHECK(dops.ioctl_fn(dops.user_ctx, fds[0], XRING_VPU_IOC_RESERVE_CMDBUF, &ex) == -EBADF);

        /* mock_mode forbids partial custom ops (zero POSIX fallback!) */
        CHECK(xring_vpu_vp9_synth_test_keyframe(64u, 64u, false, true, kf, sizeof(kf), &klen) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        opts.dev_ops = &dops;
        CHECK(xring_vpu_vp9_decode_frame(kf, klen, &opts, &pix, &plen, NULL) == -EINVAL);
        opts.dmabuf_ops = &dma;
        CHECK(xring_vpu_vp9_decode_frame(kf, klen, &opts, &pix, &plen, NULL) == -EINVAL);
        opts.read_status_fn = st_fn;
        opts.status_ctx = st_ctx;
        CHECK(xring_vpu_vp9_decode_frame(kf, klen, &opts, &pix, &plen, NULL) == 0);
        free(pix); pix = NULL;

        /* Test ALL non-whitelist swreg[2..767] single-register mutations directly against Mock VDEC! */
        {
            struct xring_vpu_vp9_frame *fr =
                (struct xring_vpu_vp9_frame *)calloc(1u, sizeof(*fr));
            struct xring_vpu_vp9_reg_image *rimg =
                (struct xring_vpu_vp9_reg_image *)calloc(1u, sizeof(*rimg));
            struct xring_vpu_vp9_hw_bufs hb;
            struct xring_vpu_dmabuf bs, bm, bc, bseg, bsy, blan, bpy, bpc, bry, brc, bdmv;
            void *dh = NULL;
            uint32_t vcmd[XRING_VPU_VP9_VCMD_WORDS];
            size_t vcnt = 0u;
            int mfd = dops.open_fn(dops.user_ctx, "/dev/xring_vdec");
            CHECK(fr && rimg && mfd >= 0);
            CHECK(dma.open_ctx_fn(dma.user_ctx, NULL, NULL, &dh) == 0);
            CHECK(xring_vpu_vp9_synth_test_keyframe(64u, 64u, false, false, kf, sizeof(kf), &klen) == 0);
            CHECK(xring_vpu_vp9_parse_frame(kf, klen, NULL, fr) == 0);
            CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 4096u, 2u, &bs) == 0);
            CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 16384u, 2u, &bm) == 0);
            CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 16384u, 2u, &bc) == 0);
            CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 4096u, 2u, &bseg) == 0);
            CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 8192u, 2u, &bsy) == 0);
            CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 4096u, 2u, &blan) == 0);
            CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 4096u, 2u, &bpy) == 0);
            CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 4096u, 2u, &bpc) == 0);
            CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 4096u, 2u, &bry) == 0);
            CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 4096u, 2u, &brc) == 0);
            CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 4096u, 2u, &bdmv) == 0);
            memcpy(bs.cpu_va, kf, klen);
            CHECK(xring_vpu_vp9_fill_misc_linear(fr, bs.size, (uint8_t *)bm.cpu_va, bm.size) == 0);
            memset(&hb, 0, sizeof(hb));
            hb.out_fmt = XRING_VPU_VP9_OUT_NV12;
            hb.stream_buf_iova = bs.iova; hb.stream_buf_size = bs.size;
            hb.recon_y_iova = bry.iova; hb.recon_y_bytes = bry.size;
            hb.recon_c_iova = brc.iova; hb.recon_c_bytes = brc.size;
            hb.dmv_iova = bdmv.iova; hb.dmv_bytes = bdmv.size;
            hb.misc_prob_iova = bm.iova; hb.misc_tile_iova = bm.iova + 0xEA0u; hb.misc_total_bytes = bm.size;
            hb.ctx_counter_iova = bc.iova; hb.ctx_counter_bytes = bc.size;
            hb.seg_map_iova = bseg.iova; hb.seg_map_slot_bytes = 32u; hb.seg_map_total_bytes = bseg.size;
            hb.multicore_sync_iova = bsy.iova; hb.multicore_sync_bytes = bsy.size;
            hb.zero_single_tile_aux_regs = true;
            hb.pp0_lanczos_iova = blan.iova; hb.pp0_lanczos_bytes = blan.size;
            hb.pp0_y_iova = bpy.iova; hb.pp0_y_bytes = bpy.size;
            hb.pp0_c_iova = bpc.iova; hb.pp0_c_bytes = bpc.size;
            hb.pp0_ystride = 64u; hb.pp0_cstride = 64u;
            CHECK(xring_vpu_vp9_build_frame_regs(fr, &hb, rimg) == 0);

            memset(&ex, 0, sizeof(ex));
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_RESERVE_CMDBUF, &ex) == 0);
            /* Baseline clean submit PASS */
            CHECK(xring_vpu_vp9_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                           UINT64_C(0x180000000), vcmd, XRING_VPU_VP9_VCMD_WORDS, &vcnt) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) == 0);

            /* Legacy 4-byte {u16(1), u16(1)} tile_info MUST be rejected! */
            {
                uint8_t *ti = (uint8_t *)bm.cpu_va + 0xEA0u;
                uint8_t saved[16];
                memcpy(saved, ti, 16u);
                memset(ti, 0, 16u);
                ti[0] = 1u; ti[2] = 1u; /* legacy G2 0x102 format */
                CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
                CHECK(!m->last_audit_passed);
                memcpy(ti, saved, 16u);
            }

            /* Mutate EVERY single non-whitelist swreg[2..767] -> MUST fail audit! */
            for (i = 2u; i < XRING_VPU_VP9_SWREG_COUNT; i++) {
                if (vp9_ut_is_whitelist_reg(i, true, false))
                    continue;
                rimg->swreg[i] = 1u;
                CHECK(xring_vpu_vp9_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                               UINT64_C(0x180000000), vcmd, XRING_VPU_VP9_VCMD_WORDS, &vcnt) == 0);
                CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
                CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
                CHECK(!m->last_audit_passed);
                rimg->swreg[i] = 0u;
            }
            rid = ex.cmdbuf_id;
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_RELEASE_CMDBUF, &rid) == 0);
            CHECK(dops.close_fn(dops.user_ctx, mfd) == 0);
            dma.unmap_and_free_fn(dma.user_ctx, dh, &bdmv);
            dma.unmap_and_free_fn(dma.user_ctx, dh, &brc);
            dma.unmap_and_free_fn(dma.user_ctx, dh, &bry);
            dma.unmap_and_free_fn(dma.user_ctx, dh, &bpc);
            dma.unmap_and_free_fn(dma.user_ctx, dh, &bpy);
            dma.unmap_and_free_fn(dma.user_ctx, dh, &blan);
            dma.unmap_and_free_fn(dma.user_ctx, dh, &bsy);
            dma.unmap_and_free_fn(dma.user_ctx, dh, &bseg);
            dma.unmap_and_free_fn(dma.user_ctx, dh, &bc);
            dma.unmap_and_free_fn(dma.user_ctx, dh, &bm);
            dma.unmap_and_free_fn(dma.user_ctx, dh, &bs);
            dma.close_ctx_fn(dma.user_ctx, dh);
            free(rimg); free(fr);
        }

        /* VP9-6b: Out-param zero-on-fail (unpack_superframe, fill_misc_linear), show_existing
         * profile/bit_depth mismatch, prev_dmv overlap, hidden single-frame pre-open reject,
         * trailing hidden var-res metadata preservation, per-frame b_sync & GOP b_seg zeroing. */
        {
            struct xring_vpu_vp9_subframe_span sp[4];
            size_t scnt = 99u;
            bool wsf = true;
            /* 2-subframe superframe where sub 0 is valid (3 B) and sub 1 overflows (99 B). */
            uint8_t bad_sf[10] = { 130u, 1u, 2u, 130u, 1u, 2u, 193u, 3u, 99u, 193u };
            uint8_t *misc = (uint8_t *)malloc(XRING_VPU_VP9_MISC_LINEAR_BYTES);
            struct xring_vpu_vp9_frame *fr =
                (struct xring_vpu_vp9_frame *)calloc(1u, sizeof(*fr));
            struct xring_vpu_vp9_parser_state *pst =
                (struct xring_vpu_vp9_parser_state *)calloc(1u, sizeof(*pst));
            struct xring_vpu_vp9_reg_image *rimg =
                (struct xring_vpu_vp9_reg_image *)calloc(1u, sizeof(*rimg));
            struct xring_vpu_vp9_stream_inspect *ins =
                (struct xring_vpu_vp9_stream_inspect *)calloc(1u, sizeof(*ins));
            struct xring_vpu_vp9_decode_result *res =
                (struct xring_vpu_vp9_decode_result *)calloc(1u, sizeof(*res));
            CHECK(misc && fr && pst && rimg && ins && res);

            memset(sp, 165, sizeof(sp));
            CHECK(xring_vpu_vp9_unpack_superframe(bad_sf, sizeof(bad_sf), sp, 4u, &scnt, &wsf) == -EBADMSG);
            CHECK(scnt == 0u && !wsf && sp[0].offset == 0u && sp[0].size == 0u && sp[1].size == 0u);

            /* fill_misc_linear failure MUST zero dst. */
            memset(misc, 165, XRING_VPU_VP9_MISC_LINEAR_BYTES);
            fr->tile_cols = 0u; /* invalid -> fill_tile_info fails */
            CHECK(xring_vpu_vp9_fill_misc_linear(fr, 4096u, misc, XRING_VPU_VP9_MISC_LINEAR_BYTES) != 0);
            CHECK(misc[0] == 0u && misc[0xEA0u] == 0u && misc[XRING_VPU_VP9_MISC_LINEAR_BYTES - 1u] == 0u);

            /* show_existing_frame profile vs ref slot bit_depth mismatch -> -ENOTSUP. */
            xring_vpu_vp9_parser_state_init(pst);
            pst->ref_valid[0] = 1u; pst->ref_width[0] = 64u; pst->ref_height[0] = 64u;
            pst->ref_bit_depth[0] = 10u; pst->ref_subsampling_x[0] = 1u; pst->ref_subsampling_y[0] = 1u;
            {
                uint8_t se_p0[2] = { 136u, 0u }; /* marker=2(10), p0(low=0,high=0), show_ex=1, idx=0 */
                uint8_t se_p2[2] = { 152u, 0u }; /* marker=2(10), p2(low=0,high=1), show_ex=1, idx=0 */
                CHECK(xring_vpu_vp9_parse_frame(se_p0, 2u, pst, fr) == -ENOTSUP);
                CHECK(xring_vpu_vp9_parse_frame(se_p2, 2u, pst, fr) == 0);
                pst->ref_bit_depth[0] = 8u;
                CHECK(xring_vpu_vp9_parse_frame(se_p2, 2u, pst, fr) == -ENOTSUP);
                CHECK(xring_vpu_vp9_parse_frame(se_p0, 2u, pst, fr) == 0);
            }

            /* prev_dmv_iova overlap against refs[0].y/c & partial overlap against refs[0].dmv. */
            {
                struct xring_vpu_vp9_hw_bufs hb;
                uint32_t k;
                CHECK(xring_vpu_vp9_synth_test_keyframe(64u, 64u, false, false, kf, sizeof(kf), &klen) == 0);
                CHECK(xring_vpu_vp9_parse_frame(kf, klen, NULL, fr) == 0);
                fr->is_keyframe = 0u; fr->frame_type = 1u;
                memset(&hb, 0, sizeof(hb));
                hb.out_fmt = XRING_VPU_VP9_OUT_NV12;
                hb.stream_buf_iova = UINT64_C(0x200010000); hb.stream_buf_size = 4096u;
                hb.recon_y_iova = UINT64_C(0x200020000); hb.recon_y_bytes = 4096u;
                hb.recon_c_iova = UINT64_C(0x200030000); hb.recon_c_bytes = 4096u;
                hb.dmv_iova = UINT64_C(0x200040000); hb.dmv_bytes = 4096u;
                hb.misc_prob_iova = UINT64_C(0x200050000);
                hb.misc_tile_iova = UINT64_C(0x200050EA0); hb.misc_total_bytes = 16384u;
                hb.ctx_counter_iova = UINT64_C(0x200060000); hb.ctx_counter_bytes = 16384u;
                hb.seg_map_iova = UINT64_C(0x200070000); hb.seg_map_slot_bytes = 32u; hb.seg_map_total_bytes = 4096u;
                hb.multicore_sync_iova = UINT64_C(0x200080000); hb.multicore_sync_bytes = 8192u;
                hb.zero_single_tile_aux_regs = true;
                hb.pp0_lanczos_iova = UINT64_C(0x200090000); hb.pp0_lanczos_bytes = 4096u;
                hb.pp0_y_iova = UINT64_C(0x2000A0000); hb.pp0_y_bytes = 4096u;
                hb.pp0_c_iova = UINT64_C(0x2000B0000); hb.pp0_c_bytes = 4096u;
                hb.pp0_ystride = 64u; hb.pp0_cstride = 64u;
                for (k = 0u; k < 3u; k++) {
                    hb.refs[k].valid = true;
                    hb.refs[k].width = 64u; hb.refs[k].height = 64u; hb.refs[k].bit_depth = 8u;
                    hb.refs[k].y_stride = 256u; hb.refs[k].c_stride = 256u;
                    hb.refs[k].y_iova = UINT64_C(0x200100000) + k * UINT64_C(0x40000);
                    hb.refs[k].y_bytes = 4096u;
                    hb.refs[k].c_iova = UINT64_C(0x200110000) + k * UINT64_C(0x40000);
                    hb.refs[k].c_bytes = 4096u;
                    hb.refs[k].dmv_iova = UINT64_C(0x200120000) + k * UINT64_C(0x40000);
                    hb.refs[k].dmv_bytes = 4096u;
                }
                /* Equal to refs[0].dmv -> ALLOWED */
                hb.prev_dmv_iova = hb.refs[0].dmv_iova; hb.prev_dmv_bytes = 4096u;
                CHECK(xring_vpu_vp9_build_frame_regs(fr, &hb, rimg) == 0);
                /* Partial overlap with refs[0].dmv -> REJECTED */
                hb.prev_dmv_iova = hb.refs[0].dmv_iova + 256u; hb.prev_dmv_bytes = 4096u;
                CHECK(xring_vpu_vp9_build_frame_regs(fr, &hb, rimg) == -EINVAL);
                /* Overlap with refs[0].y -> REJECTED */
                hb.prev_dmv_iova = hb.refs[0].y_iova; hb.prev_dmv_bytes = 4096u;
                CHECK(xring_vpu_vp9_build_frame_regs(fr, &hb, rimg) == -EINVAL);
                /* Overlap with refs[0].c -> REJECTED */
                hb.prev_dmv_iova = hb.refs[0].c_iova; hb.prev_dmv_bytes = 4096u;
                CHECK(xring_vpu_vp9_build_frame_regs(fr, &hb, rimg) == -EINVAL);
            }

            /* Single hidden keyframe: inspect single_frame_supported=false & decode_frame pre-open -ENOTSUP. */
            {
                uint8_t hkf[128];
                uint32_t prev_sub = m->submit_count, prev_al = m->alloc_count;
                CHECK(xring_vpu_vp9_synth_test_keyframe(64u, 64u, false, false, hkf, sizeof(hkf), &klen) == 0);
                hkf[0] &= (uint8_t)~0x02u; /* clear show_frame bit (bit 6 from MSB = 0x02) */
                CHECK(xring_vpu_vp9_inspect_stream(hkf, klen, ins) == 0);
                CHECK(ins->stream_supported && ins->shown_frame_count == 0u && !ins->single_frame_supported);
                CHECK(xring_vpu_vp9_decode_frame(hkf, klen, &opts, &pix, &plen, res) == -ENOTSUP);
                CHECK(pix == NULL && m->submit_count == prev_sub && m->alloc_count == prev_al);
            }

            /* Trailing hidden var-res inter (128x128) after 64x64 shown KF + show_existing(64x64):
             * res->out_width/height/strides/frame_out_bytes MUST stay 64x64! */
            {
                uint8_t kf64[128], p128[128], se0[2], ivf_vr[512];
                uint8_t zc[2] = { 0u, 0u };
                size_t l_kf = 0u, l_p128, l_ivf;
                const uint8_t *pkts[3];
                size_t plens[3];
                CHECK(xring_vpu_vp9_synth_test_keyframe(64u, 64u, false, false, kf64, sizeof(kf64), &l_kf) == 0);
                l_p128 = vp9_ut_build_inter(128u, 128u, false, 0u, 0u, false, true, 0x02u,
                                            zc, 2u, p128, sizeof(p128));
                CHECK(l_p128 > 0u);
                se0[0] = 136u; se0[1] = 0u;
                pkts[0] = kf64; plens[0] = l_kf;
                pkts[1] = p128; plens[1] = l_p128;
                pkts[2] = se0;  plens[2] = 2u;
                l_ivf = vp9_ut_build_ivf(pkts, plens, 3u, 64u, 64u, ivf_vr, sizeof(ivf_vr));
                CHECK(l_ivf > 0u);
                CHECK(xring_vpu_vp9_decode_stream(ivf_vr, l_ivf, &opts, &pix, &plen, res) == 0);
                CHECK(res->frames_output == 2u && res->out_width == 64u && res->out_height == 64u);
                CHECK(res->out_ystride == 64u && res->out_cstride == 64u);
                CHECK(res->frame_out_bytes == 6144u && res->out_bytes == 2u * 6144u && plen == 2u * 6144u);
                free(pix); pix = NULL;
                /* Also test when trailing frame is the hidden 128x128 inter directly */
                l_ivf = vp9_ut_build_ivf(pkts, plens, 2u, 64u, 64u, ivf_vr, sizeof(ivf_vr));
                CHECK(xring_vpu_vp9_decode_stream(ivf_vr, l_ivf, &opts, &pix, &plen, res) == 0);
                CHECK(res->frames_output == 1u && res->out_width == 64u && res->out_height == 64u);
                CHECK(res->out_ystride == 64u && res->out_cstride == 64u);
                CHECK(res->frame_out_bytes == 6144u && res->out_bytes == 6144u && plen == 6144u);
                free(pix); pix = NULL;
            }

            /* Per-frame b_sync zeroing + GOP KF / res-change b_seg zeroing (retained on same-res inter). */
            {
                struct vp9_ut_poison_wrap pw;
                struct xring_vpu_dev_ops wdops;
                struct xring_vpu_vp9_decode_opts wopts;
                uint8_t kf64[128], p64[128], p128[128], ivf4[768];
                uint8_t zc[2] = { 0u, 0u };
                size_t l_kf = 0u, l_p64, l_p128, l_ivf;
                const uint8_t *pkts[4];
                size_t plens[4];
                memset(&pw, 0, sizeof(pw));
                pw.m = m;
                pw.base = dops;
                memset(&wdops, 0, sizeof(wdops));
                wdops.user_ctx = &pw;
                wdops.open_fn = vp9_ut_wrap_open;
                wdops.close_fn = vp9_ut_wrap_close;
                wdops.ioctl_fn = vp9_ut_wrap_ioctl;
                wdops.read_regbuf_fn = vp9_ut_wrap_read_regbuf;
                wdops.write_cmdbuf_fn = vp9_ut_wrap_write;
                wopts = opts;
                wopts.dev_ops = &wdops;
                CHECK(xring_vpu_vp9_synth_test_keyframe(64u, 64u, false, false, kf64, sizeof(kf64), &l_kf) == 0);
                l_p64 = vp9_ut_build_inter(64u, 64u, true, 0u, 0u, false, true, 0x01u,
                                           zc, 2u, p64, sizeof(p64));
                l_p128 = vp9_ut_build_inter(128u, 128u, false, 0u, 0u, false, true, 0x02u,
                                            zc, 2u, p128, sizeof(p128));
                CHECK(l_p64 > 0u && l_p128 > 0u);
                /* f0=KF(64), f1=P(64, seg kept), f2=P(128 hidden, seg zeroed), f3=KF(64, seg zeroed) */
                pkts[0] = kf64; plens[0] = l_kf;
                pkts[1] = p64;  plens[1] = l_p64;
                pkts[2] = p128; plens[2] = l_p128;
                pkts[3] = kf64; plens[3] = l_kf;
                l_ivf = vp9_ut_build_ivf(pkts, plens, 4u, 64u, 64u, ivf4, sizeof(ivf4));
                CHECK(l_ivf > 0u);
                CHECK(xring_vpu_vp9_decode_stream(ivf4, l_ivf, &wopts, &pix, &plen, res) == 0);
                CHECK(pw.submits == 4u);
                CHECK(pw.sync_all_zero[1] && pw.sync_all_zero[2] && pw.sync_all_zero[3]);
                CHECK(pw.seg_retained_poison[1]);
                CHECK(pw.seg_all_zero[2] && pw.seg_all_zero[3]);
                free(pix); pix = NULL;
            }

            /* Restore IVF keyframe buffer kf for VP9-7 */
            CHECK(xring_vpu_vp9_synth_test_keyframe(64u, 64u, false, true, kf, sizeof(kf), &klen) == 0);

            /* VP9-6c (#400 Fix 3): Multi-tile (tile_cols=2) PP reorder/scale colbuf programming +
             * OOM rollback (1..17) + swreg[3][6]=0 + adapt_probs fp=0 non-adapted preservation! */
            {
                uint8_t mtkf[128];
                size_t mtlen = 0u;
                uint32_t step;
                /* 4160x64 forces sb_cols=65 -> min_log2_tile_cols=1 -> tile_cols=2! */
                CHECK(xring_vpu_vp9_synth_test_keyframe(4160u, 64u, false, true,
                                                        mtkf, sizeof(mtkf), &mtlen) == 0);
                CHECK(xring_vpu_vp9_decode_frame(mtkf, mtlen, &opts, &pix, &plen, res) == 0);
                CHECK(m->last_audit_passed && res->last_frame.tile_cols == 2u);
                CHECK((res->last_swreg[3] & (1u << 6)) == 0u);
                CHECK((res->last_swreg[362] != 0u || res->last_swreg[363] != 0u) &&
                      res->last_swreg[362] == res->last_swreg[364] &&
                      res->last_swreg[363] == res->last_swreg[365]);
                CHECK((res->last_swreg[403] != 0u || res->last_swreg[404] != 0u) &&
                      res->last_swreg[403] == res->last_swreg[405] &&
                      res->last_swreg[404] == res->last_swreg[406]);
                CHECK((res->last_swreg[407] != 0u || res->last_swreg[408] != 0u) &&
                      res->last_swreg[407] == res->last_swreg[409] &&
                      res->last_swreg[408] == res->last_swreg[410]);
                CHECK(res->dmabufs_allocated == res->dmabufs_freed);
                free(pix); pix = NULL;

                /* Exhaustive multi-tile OOM rollback covering the 3 extra PP DMA-BUFs (1..17). */
                for (step = 1u; step <= 17u; step++) {
                    uint32_t prev_a = m->alloc_count, prev_f = m->free_count;
                    int mrc;
                    m->inject_alloc_fail_at = prev_a + step;
                    mrc = xring_vpu_vp9_decode_frame(mtkf, mtlen, &opts, &pix, &plen, res);
                    m->inject_alloc_fail_at = 0u;
                    if (step <= 16u) {
                        CHECK(mrc == -ENOMEM && pix == NULL && plen == 0u);
                    } else {
                        CHECK(mrc == 0 && pix != NULL);
                        free(pix); pix = NULL;
                    }
                    CHECK(res->dmabufs_allocated == res->dmabufs_freed);
                    CHECK((m->alloc_count - prev_a) == (m->free_count - prev_f));
                }

                /* adapt_probs fp=0 non-adapted forward-update preservation (matching libvpudec.so):
                 * On an inter frame with tx_mode!=SELECT, interp!=SWITCHABLE, comp_pred_mode==COMPOUND,
                 * allow_high_precision_mv==0, forward diffs in ctx MUST survive adapt_probs! */
                {
                    uint8_t *zcnt = (uint8_t *)calloc(1u, XRING_VPU_VP9_CTX_COUNTER_BYTES);
                    uint8_t *ctx;
                    CHECK(zcnt != NULL);
                    xring_vpu_vp9_parser_state_init(pst);
                    ctx = pst->frame_contexts[0];
                    memcpy(pst->pre_frame_context, ctx, XRING_VPU_VP9_ADAPT_PROB_BYTES);
                    pst->has_pre_frame_context = 1u;
                    pst->pre_frame_context_idx = 0u;
                    pst->pre_has_prev_frame = 1u;
                    pst->pre_prev_is_keyframe = 1u;
                    /* Simulate forward updates written into ctx while pre_frame_context keeps old values. */
                    ctx[0x070u] = 211u; /* tx8[0] (non-adapted when tx_mode!=SELECT) */
                    ctx[0x072u] = 212u; /* tx16[0] */
                    ctx[0x076u] = 213u; /* tx32[0] */
                    ctx[0x12Au] = 214u; /* interp_filter[0] (non-adapted when !=SWITCHABLE) */
                    ctx[0x180u] = 215u; /* single_ref[0] (non-adapted when ==COMPOUND) */
                    ctx[0x13Bu + 13u] = 216u; /* mv_class0_hp[0] (non-adapted when !hp_mv) */
                    ctx[0x13Bu + 15u] = 217u; /* mv_hp[0] */
                    ctx[0x000u] = 218u; /* inter_mode[0] (ADAPTED from pre_frame_context!) */
                    memset(fr, 0, sizeof(*fr));
                    fr->is_keyframe = 0u;
                    fr->intra_only = 0u;
                    fr->show_existing_frame = 0u;
                    fr->needs_backward_adapt = 1u;
                    fr->frame_context_idx = 0u;
                    fr->tx_mode = XRING_VPU_VP9_TX_ALLOW_16X16;
                    fr->interp_filter_raw = 0u; /* EIGHTTAP, not SWITCHABLE */
                    fr->comp_pred_mode = XRING_VPU_VP9_REF_MODE_COMPOUND;
                    fr->allow_high_precision_mv = 0u;
                    CHECK(xring_vpu_vp9_adapt_probs(pst, fr, zcnt, XRING_VPU_VP9_CTX_COUNTER_BYTES) == 0);
                    /* Non-adapted forward-updated probabilities MUST be preserved! */
                    CHECK(ctx[0x070u] == 211u && ctx[0x072u] == 212u && ctx[0x076u] == 213u);
                    CHECK(ctx[0x12Au] == 214u && ctx[0x180u] == 215u);
                    CHECK(ctx[0x13Bu + 13u] == 216u && ctx[0x13Bu + 15u] == 217u);
                    /* Adapted field with zero counts MUST revert to pre_frame_context (not 218)! */
                    CHECK(ctx[0x000u] == pst->pre_frame_context[0x000u] && ctx[0x000u] != 218u);
                    free(zcnt);
                }

                /* VP9-6d: Dirty dma-heap pool poison check - cur_pic->dmv MUST be zeroed for its
                 * full buffer size (not just the first 128 B) before HW submission! */
                {
                    struct vp9_poison_dma_ctx pctx;
                    struct xring_vpu_dmabuf_ops pops;
                    struct xring_vpu_vp9_decode_opts popts = opts;
                    uint8_t kf128[128];
                    size_t klen128 = 0u;
                    memset(&pctx, 0, sizeof(pctx));
                    pctx.base = *opts.dmabuf_ops;
                    pctx.mock = m;
                    memset(&pops, 0, sizeof(pops));
                    pops.open_ctx_fn = vp9_poison_open_ctx;
                    pops.close_ctx_fn = vp9_poison_close_ctx;
                    pops.alloc_and_map_fn = vp9_poison_alloc;
                    pops.sync_fn = vp9_poison_sync;
                    pops.unmap_and_free_fn = vp9_poison_free;
                    pops.user_ctx = &pctx;
                    popts.dmabuf_ops = &pops;
                    CHECK(xring_vpu_vp9_synth_test_keyframe(128u, 128u, false, true,
                                                            kf128, sizeof(kf128), &klen128) == 0);
                    CHECK(xring_vpu_vp9_decode_frame(kf128, klen128, &popts, &pix, &plen, res) == 0);
                    CHECK(pctx.poison_allocs > 0u && pctx.dmv_checks == 1u);
                    CHECK(pctx.checked_dmv_bytes >= 4096u && !pctx.saw_nonzero_dmv);
                    CHECK(res->dmabufs_allocated == res->dmabufs_freed);
                    free(pix); pix = NULL;
                }
            }
            free(res); free(ins); free(rimg); free(pst); free(fr); free(misc);
        }

        /* VP9-7: Exhaustive alloc-fail rollback (steps 1..14) + exhaustive sync-fail pairing + -EIO recovery. */
        {
            uint32_t step;
            struct xring_vpu_vp9_decode_result *res =
                (struct xring_vpu_vp9_decode_result *)calloc(1u, sizeof(*res));
            CHECK(res != NULL);
            for (step = 1u; step <= 14u; step++) {
                uint32_t prev_a = m->alloc_count, prev_f = m->free_count;
                m->inject_alloc_fail_at = prev_a + step;
                m->inject_sync_fail_at = 0u;
                m->inject_wait_errno = 0;
                m->inject_swreg1 = 0u;
                int rc = xring_vpu_vp9_decode_frame(kf, klen, &opts, &pix, &plen, res);
                m->inject_alloc_fail_at = 0u;
                if (step <= 13u) {
                    CHECK(rc == -ENOMEM && pix == NULL && plen == 0u);
                } else {
                    CHECK(rc == 0 && pix != NULL);
                    free(pix); pix = NULL;
                }
                CHECK(res->dmabufs_allocated == res->dmabufs_freed);
                CHECK((m->alloc_count - prev_a) == (m->free_count - prev_f));
            }
            /* Exhaustive sync-fail injection: verify zero leaks AND paired SYNC_START/SYNC_END on all bufs! */
            {
                struct vp9_ut_sync_wrap sw;
                struct xring_vpu_dmabuf_ops wdma;
                struct xring_vpu_vp9_decode_opts sopts;
                bool saw_ok = false;
                memset(&wdma, 0, sizeof(wdma));
                wdma.user_ctx = &sw;
                wdma.open_ctx_fn = vp9_ut_dma_open;
                wdma.close_ctx_fn = vp9_ut_dma_close;
                wdma.alloc_and_map_fn = vp9_ut_dma_alloc;
                wdma.sync_fn = vp9_ut_dma_sync;
                wdma.unmap_and_free_fn = vp9_ut_dma_free;
                sopts = opts;
                sopts.dmabuf_ops = &wdma;
                for (step = 1u; step <= 40u; step++) {
                    uint32_t prev_a = m->alloc_count, prev_f = m->free_count;
                    uint32_t prev_s = m->sync_count;
                    int rc;
                    memset(&sw, 0, sizeof(sw));
                    sw.base = dma;
                    m->inject_sync_fail_at = prev_s + step;
                    rc = xring_vpu_vp9_decode_frame(kf, klen, &sopts, &pix, &plen, res);
                    m->inject_sync_fail_at = 0u;
                    CHECK(!sw.unpaired_on_free);
                    CHECK(res->dmabufs_allocated == res->dmabufs_freed);
                    CHECK((m->alloc_count - prev_a) == (m->free_count - prev_f));
                    if (rc == 0) {
                        CHECK(pix != NULL);
                        free(pix); pix = NULL;
                        saw_ok = true;
                        break;
                    }
                    CHECK(pix == NULL && plen == 0u);
                }
                CHECK(saw_ok && step > 10u);
            }
            /* Wait -EIO + error swreg[1] recovery */
            m->inject_wait_errno = -EIO;
            CHECK(xring_vpu_vp9_decode_frame(kf, klen, &opts, &pix, &plen, res) == -EIO);
            CHECK(pix == NULL && res->dmabufs_allocated == res->dmabufs_freed);
            m->inject_wait_errno = 0;
            m->inject_swreg1 = XRING_VPU_SWREG1_DEC_BUS_INT;
            CHECK(xring_vpu_vp9_decode_frame(kf, klen, &opts, &pix, &plen, res) == -EIO);
            CHECK(res->has_last_swreg && res->dmabufs_allocated == res->dmabufs_freed);
            m->inject_swreg1 = 0u;
            /* Subsequent clean decode succeeds! */
            CHECK(xring_vpu_vp9_decode_frame(kf, klen, &opts, &pix, &plen, res) == 0);
            CHECK(pix != NULL && res->dec_rdy_int);
            free(pix); pix = NULL;
            free(res);
        }
        xring_vpu_vp9_mock_vdec_destroy(m);
        free(m);
    }

    /* VP9-8: 8-thread TSan concurrency stress. */
    {
        pthread_t th[8];
        struct vp9_tsan_arg ta[8];
        uint32_t t;
        for (t = 0u; t < 8u; t++) {
            ta[t].tid = t;
            ta[t].rc = -1;
            CHECK(pthread_create(&th[t], NULL, vp9_tsan_worker, &ta[t]) == 0);
        }
        for (t = 0u; t < 8u; t++) {
            CHECK(pthread_join(th[t], NULL) == 0);
            CHECK(ta[t].rc == 0);
        }
    }

    /* VP9-9: 40,000-round deterministic adversarial Fuzz on IVF/superframe/frame/inspect/layout. */
    {
        uint64_t seed = UINT64_C(0x56503946555A5A37);
        uint32_t round;
        struct xring_vpu_vp9_frame *fr =
            (struct xring_vpu_vp9_frame *)calloc(1u, sizeof(*fr));
        struct xring_vpu_vp9_parser_state *pst =
            (struct xring_vpu_vp9_parser_state *)calloc(1u, sizeof(*pst));
        struct xring_vpu_vp9_stream_inspect *ins =
            (struct xring_vpu_vp9_stream_inspect *)calloc(1u, sizeof(*ins));
        uint8_t base_kf[96];
        size_t base_len = 0u;
        CHECK(fr && pst && ins);
        CHECK(xring_vpu_vp9_synth_test_keyframe(64u, 64u, false, false,
                                              base_kf, sizeof(base_kf), &base_len) == 0);
        for (round = 0u; round < 40000u; round++) {
            uint8_t fbuf[128];
            struct xring_vpu_vp9_subframe_span spans[8];
            struct xring_vpu_vp9_ivf_header ih;
            struct xring_vpu_vp9_buf_layout lay;
            size_t flen, scnt = 0u;
            bool wsf = false;
            uint32_t m;

            seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
            if ((round & 3u) == 0u) {
                /* Mutated near-valid keyframe (hits bool decoder & tile_info deeply) */
                flen = base_len;
                memcpy(fbuf, base_kf, base_len);
                for (m = 0u; m < 1u + (seed & 7u); m++) {
                    seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
                    fbuf[seed % flen] ^= (uint8_t)((seed >> 8) & 0xFFu);
                }
                if ((round & 12u) == 4u && flen > 4u)
                    flen -= (size_t)(1u + (seed % 4u));
            } else {
                flen = (size_t)(seed & 0x7Fu);
                for (m = 0u; m < flen; m++) {
                    seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
                    fbuf[m] = (uint8_t)(seed & 0xFFu);
                }
                if ((round & 7u) == 1u && flen >= 4u) {
                    fbuf[0] = 'D'; fbuf[1] = 'K'; fbuf[2] = 'I'; fbuf[3] = 'F';
                } else if ((round & 7u) == 2u && flen >= 2u) {
                    fbuf[flen - 1u] = (uint8_t)(0xC0u | (seed & 0x3Fu));
                }
            }
            (void)xring_vpu_vp9_parse_ivf_header(fbuf, flen, &ih);
            (void)xring_vpu_vp9_unpack_superframe(fbuf, flen, spans, 8u, &scnt, &wsf);
            if (xring_vpu_vp9_parse_frame(fbuf, flen, (round & 1u) ? pst : NULL, fr) == 0) {
                (void)xring_vpu_vp9_calc_buf_layout(fr, (enum xring_vpu_vp9_out_fmt)(round % 3u),
                                                    16u << (round & 3u), &lay);
                if ((round & 15u) == 0u)
                    xring_vpu_vp9_parser_state_init(pst);
                else
                    (void)xring_vpu_vp9_state_commit(pst, fr);
            }
            if ((round & 7u) == 0u)
                (void)xring_vpu_vp9_inspect_stream(fbuf, flen, ins);
        }
        CHECK(round == 40000u);
        free(ins); free(pst); free(fr);
    }
}

struct hevc_enc_tsan_arg {
    uint32_t tid;
    bool     ok;
};

static void *hevc_enc_tsan_worker(void *arg)
{
    struct hevc_enc_tsan_arg *a = (struct hevc_enc_tsan_arg *)arg;
    uint32_t iter;

    a->ok = true;
    for (iter = 0u; iter < 6u; iter++) {
        bool is10 = (((a->tid + iter) & 1u) != 0u);
        uint32_t w = (iter == 0u) ? 64u : ((iter == 1u) ? 128u : 70u);
        uint32_t h = (iter == 0u) ? 64u : ((iter == 1u) ? 128u : 66u);
        enum xring_vpu_hevc_enc_pix_fmt fmt =
            is10 ? XRING_VPU_HEVC_ENC_FMT_P010 : XRING_VPU_HEVC_ENC_FMT_NV12;
        struct xring_vpu_hevc_enc_params hp;
        struct xring_vpu_hevc_encode_opts hopts;
        struct xring_vpu_hevc_encode_result *hres =
            (struct xring_vpu_hevc_encode_result *)calloc(1u, sizeof(*hres));
        size_t need = (size_t)w * (size_t)h * (is10 ? 3u : 3u) / (is10 ? 1u : 2u);
        uint8_t *in_buf = (uint8_t *)malloc(need);
        size_t in_len = 0u;
        uint8_t *h265 = NULL;
        size_t h265_len = 0u;

        if (!hres || !in_buf) {
            free(hres);
            free(in_buf);
            a->ok = false;
            return NULL;
        }
        xring_vpu_hevc_enc_params_default(&hp, w, h, 26u + (iter & 3u), fmt);
        if (is10)
            hp.hdr_mode = ((iter & 2u) != 0u) ? XRING_VPU_HEVC_HDR_VIVID_HLG : XRING_VPU_HEVC_HDR_VIVID_PQ;
        hp.sao_enable = ((iter & 2u) != 0u);
        memset(&hopts, 0, sizeof(hopts));
        hopts.mock_mode = true;
        hopts.abi_mode = ((iter & 1u) != 0u) ? XRING_VPU_VENC_ABI_OS4_64B_JMP : XRING_VPU_VENC_ABI_LEGACY_48B;
        hopts.verify_loopback = (iter < 2u);

        if (xring_vpu_hevc_enc_synth_input_pattern(w, h, fmt, a->tid * 31u + iter,
                                                   in_buf, need, &in_len) != 0 ||
            xring_vpu_hevc_encode_idr_frame(in_buf, in_len, &hp, &hopts,
                                            &h265, &h265_len, hres) != 0 ||
            !h265 || h265_len < 64u || !hres->mock_audit_passed ||
            hres->dmabufs_allocated != hres->dmabufs_freed ||
            (hopts.verify_loopback && !hres->loopback_passed)) {
            a->ok = false;
            free(h265);
            free(in_buf);
            free(hres);
            return NULL;
        }
        free(h265);
        free(in_buf);
        free(hres);
    }
    return NULL;
}

static bool hevc_ut_has_illegal_startcode(const uint8_t *nal_body, size_t len)
{
    size_t i;

    for (i = 0u; i + 2u < len; i++) {
        if (nal_body[i] == 0x00u && nal_body[i + 1u] == 0x00u && nal_body[i + 2u] <= 0x02u)
            return true;
    }
    return false;
}

static void hevc_ut_fill_dummy_bufs(const struct xring_vpu_hevc_enc_buf_layout *l,
                                    bool ab_tmp_zero,
                                    bool is_p,
                                    struct xring_vpu_hevc_enc_hw_bufs *b)
{
    uint64_t cur = UINT64_C(0x0000000310000000);
    uint64_t step = UINT64_C(0x04000000);

    memset(b, 0, sizeof(*b));
    b->in_y_iova = cur;      b->in_y_bytes = l->in_y_bytes;          cur += step;
    b->in_uv_iova = cur;     b->in_uv_bytes = l->in_uv_bytes;        cur += step;
    b->in_cr_iova = cur;     b->in_cr_bytes = l->in_cr_guard_bytes;  cur += step;
    b->out_strm_iova = cur;  b->out_strm_bytes = l->out_strm_bytes;
    b->out_strm_limit = (uint32_t)l->out_strm_bytes;                 cur += step;
    b->size_tbl_iova = cur;  b->size_tbl_bytes = l->size_tbl_bytes;  cur += step;
    b->rec_y_iova = cur;     b->rec_y_bytes = l->rec_y_bytes;        cur += step;
    b->rec_c_iova = cur;     b->rec_c_bytes = l->rec_c_bytes;        cur += step;
    b->rec_4n_iova = cur;    b->rec_4n_bytes = l->rec_4n_bytes;      cur += step;
    if (!ab_tmp_zero) {
        b->tmp_coeff_iova = cur;
        b->tmp_coeff_bytes = l->tmp_coeff_bytes;
        cur += step;
    }
    if (is_p) {
        b->ref_l0_y_iova = cur; b->ref_l0_y_bytes = l->rec_y_bytes; cur += step;
        b->ref_l0_c_iova = cur; b->ref_l0_c_bytes = l->rec_c_bytes;
    }
}

static void test_vc9000e_hevc_8_10bit_encode(void)
{
    /* HEVC-ENC-1: Exact 8-case #338 Golden swreg[0..530] & layout verification (0 drift). */
    {
        static const struct {
            uint32_t w, h, qp;
            enum xring_vpu_hevc_enc_pix_fmt fmt;
            uint32_t a8_w, a8_h, a64_w, a64_h;
            uint8_t  xfill, yfill, level_idc;
            uint16_t conf_r, conf_b;
            uint32_t in_b, in_reg, ref_lu, ref_ch, ref_ds;
            size_t   rec_y_raw, rec_c_raw, rec_4n_raw, st_raw;
            uint32_t r5, r5_trig, r7, r36, r38, r172, r173, r210, r211, r212, r213, r237;
        } golden[8] = {
            {
                64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_NV12,
                64u, 64u, 64u, 64u, 0u, 0u, 30u, 0u, 0u,
                64u, 64u, 256u, 256u, 64u,
                4096u, 2048u, 256u, 128u,
                0x02004102u, 0x02004103u, 0x68001A00u, 0x00000000u, 0x10001000u,
                0x00000340u, 0x0000034Au, 0x00040FF8u, 0x00040FF8u,
                0x00100FF8u, 0x00003FE0u, 0x00100000u
            },
            {
                64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_P010,
                64u, 64u, 64u, 64u, 0u, 0u, 30u, 0u, 0u,
                128u, 64u, 320u, 320u, 128u,
                5120u, 2560u, 512u, 128u,
                0x02004102u, 0x02004103u, 0x68001A00u, 0x00000002u, 0xA2001000u,
                0x00000340u, 0x0000034Au, 0x00040FF8u, 0x00040FF8u,
                0x00140FF8u, 0x00003FE0u, 0x00140000u
            },
            {
                128u, 128u, 26u, XRING_VPU_HEVC_ENC_FMT_NV12,
                128u, 128u, 128u, 128u, 0u, 0u, 30u, 0u, 0u,
                128u, 128u, 512u, 512u, 128u,
                16384u, 8192u, 1024u, 128u,
                0x04008102u, 0x04008103u, 0x68001A00u, 0x00000000u, 0x10002000u,
                0x00000340u, 0x0000034Au, 0x00080FF8u, 0x00080FF8u,
                0x00200FF8u, 0x00003FE0u, 0x00200000u
            },
            {
                128u, 128u, 26u, XRING_VPU_HEVC_ENC_FMT_P010,
                128u, 128u, 128u, 128u, 0u, 0u, 30u, 0u, 0u,
                256u, 128u, 640u, 640u, 192u,
                20480u, 10240u, 1536u, 128u,
                0x04008102u, 0x04008103u, 0x68001A00u, 0x00000002u, 0xA2002000u,
                0x00000340u, 0x0000034Au, 0x00080FF8u, 0x00080FF8u,
                0x00280FF8u, 0x00003FE0u, 0x00280000u
            },
            {
                1920u, 1080u, 28u, XRING_VPU_HEVC_ENC_FMT_NV12,
                1920u, 1080u, 1920u, 1088u, 0u, 0u, 120u, 0u, 0u,
                1920u, 1920u, 7680u, 7680u, 1920u,
                2088960u, 1044480u, 130560u, 384u,
                0x3C043902u, 0x3C043903u, 0x70001C00u, 0x00000000u, 0x1001E000u,
                0x00000380u, 0x0000038Au, 0x00780FF8u, 0x00780FF8u,
                0x01E00FF8u, 0x00003FE0u, 0x01E00000u
            },
            {
                1920u, 1080u, 28u, XRING_VPU_HEVC_ENC_FMT_P010,
                1920u, 1080u, 1920u, 1088u, 0u, 0u, 120u, 0u, 0u,
                3840u, 1920u, 9600u, 9600u, 2432u,
                2611200u, 1305600u, 165376u, 384u,
                0x3C043902u, 0x3C043903u, 0x70001C00u, 0x00000002u, 0xA201E000u,
                0x00000380u, 0x0000038Au, 0x00780FF8u, 0x00780FF8u,
                0x02580FF8u, 0x00003FE0u, 0x02580000u
            },
            {
                854u, 480u, 28u, XRING_VPU_HEVC_ENC_FMT_NV12,
                856u, 480u, 896u, 512u, 1u, 0u, 90u, 1u, 0u,
                854u, 854u, 3584u, 3584u, 896u,
                458752u, 229376u, 28672u, 192u,
                0x1AC1E102u, 0x1AC1E103u, 0x70001C00u, 0x00000000u, 0x1000D590u,
                0x00000380u, 0x0000038Au, 0x00356FF8u, 0x00356FF8u,
                0x00E00FF8u, 0x00003FE0u, 0x00E00000u
            },
            {
                1920u, 1082u, 28u, XRING_VPU_HEVC_ENC_FMT_P010,
                1920u, 1088u, 1920u, 1088u, 0u, 6u, 120u, 0u, 3u,
                3840u, 1920u, 9600u, 9600u, 2432u,
                2611200u, 1305600u, 165376u, 384u,
                0x3C044102u, 0x3C044103u, 0x70001C00u, 0x00000002u, 0xA201E00Cu,
                0x00000380u, 0x0000038Au, 0x00780FF8u, 0x00780FF8u,
                0x02580FF8u, 0x00003FE0u, 0x02580000u
            }
        };
        size_t gi;

        for (gi = 0u; gi < 8u; gi++) {
            struct xring_vpu_hevc_enc_params p;
            struct xring_vpu_hevc_enc_buf_layout l;
            struct xring_vpu_hevc_enc_hw_bufs b;
            struct xring_vpu_hevc_enc_reg_image *img =
                (struct xring_vpu_hevc_enc_reg_image *)calloc(1u, sizeof(*img));
            uint32_t expected[XRING_VPU_HEVC_ENC_SWREG_COUNT];
            uint32_t k;
            uint32_t diffs = 0u;

            CHECK(img != NULL);
            xring_vpu_hevc_enc_params_default(&p, golden[gi].w, golden[gi].h, golden[gi].qp, golden[gi].fmt);
            CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
            CHECK(l.a8_width == golden[gi].a8_w && l.a8_height == golden[gi].a8_h);
            CHECK(l.a64_width == golden[gi].a64_w && l.a64_height == golden[gi].a64_h);
            CHECK(l.xfill == golden[gi].xfill && l.yfill == golden[gi].yfill);
            CHECK(l.conf_win_right == golden[gi].conf_r && l.conf_win_bottom == golden[gi].conf_b);
            CHECK(l.level_idc == golden[gi].level_idc);
            CHECK(l.in_lu_byte_stride == golden[gi].in_b && l.in_ch_byte_stride == golden[gi].in_b);
            CHECK(l.in_lu_reg_stride == golden[gi].in_reg && l.in_ch_reg_stride == golden[gi].in_reg);
            CHECK(l.ref_lu_stride == golden[gi].ref_lu && l.ref_ch_stride == golden[gi].ref_ch);
            CHECK(l.ref_ds_lu_stride == golden[gi].ref_ds);
            CHECK(l.rec_y_raw_bytes == golden[gi].rec_y_raw);
            CHECK(l.rec_c_raw_bytes == golden[gi].rec_c_raw);
            CHECK(l.rec_4n_raw_bytes == golden[gi].rec_4n_raw);
            CHECK(l.size_tbl_raw_bytes == golden[gi].st_raw);
            CHECK(l.tmp_coeff_bytes == 36864u);

            hevc_ut_fill_dummy_bufs(&l, false, false, &b);
            CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0);
            CHECK(img->swreg5_trigger == golden[gi].r5_trig);

            memset(expected, 0, sizeof(expected));
            expected[1] = 0x000009FDu;
            expected[2] = 0x000000F0u;
            expected[3] = 0x3C110000u;
            expected[4] = 0x21900014u; /* depth_intra=2, depth_inter=4 for 64x64 CTU + 16x16 max TB */
            expected[5] = golden[gi].r5;
            expected[6] = 0x00000002u; /* OS4 VCEncStrmEncodeExt 0x80518 clears [19:18] on IDR */
            expected[7] = golden[gi].r7;
            expected[8] = (uint32_t)(b.out_strm_iova & 0xFFFFFFFFu);
            expected[9] = b.out_strm_limit;
            expected[10] = (uint32_t)(b.size_tbl_iova & 0xFFFFFFFFu);
            expected[12] = (uint32_t)(b.in_y_iova & 0xFFFFFFFFu);
            expected[13] = (uint32_t)(b.in_uv_iova & 0xFFFFFFFFu);
            expected[14] = (uint32_t)(b.in_cr_iova & 0xFFFFFFFFu);
            expected[15] = (uint32_t)(b.rec_y_iova & 0xFFFFFFFFu);
            expected[16] = (uint32_t)(b.rec_c_iova & 0xFFFFFFFFu);
            expected[23] = 0xFFFFFFFFu;
            expected[24] = 0xFFFFFFFFu;
            expected[25] = 0xFFFFFFFFu;
            expected[26] = 0x7E9FAB14u;
            expected[27] = 0xB1712CE0u;
            expected[36] = golden[gi].r36;
            expected[38] = golden[gi].r38;
            expected[46] = (uint32_t)(b.tmp_coeff_iova & 0xFFFFFFFFu);
            expected[47] = (uint32_t)(b.tmp_coeff_iova >> 32);
            expected[53] = (uint32_t)(b.in_y_iova >> 32);
            expected[54] = (uint32_t)(b.in_uv_iova >> 32);
            expected[55] = (uint32_t)(b.in_cr_iova >> 32);
            expected[56] = (uint32_t)(b.rec_y_iova >> 32);
            expected[57] = (uint32_t)(b.rec_c_iova >> 32);
            expected[58] = (uint32_t)(b.size_tbl_iova >> 32);
            expected[59] = (uint32_t)(b.out_strm_iova >> 32);
            expected[72] = (uint32_t)(b.rec_4n_iova & 0xFFFFFFFFu);
            expected[73] = (uint32_t)(b.rec_4n_iova >> 32);
            expected[81] = 0x10000000u;
            expected[118] = 0x00C00007u; /* OS4 EncAsicControllerInit/VCEncSetSliceInfoCfg + 0x2115 bit[2]=1 */
            expected[121] = 0x00004000u; /* OS4 [asic+0x2618]=0x4000 -> swreg[121] */
            expected[134] = (uint32_t)((0x100000u /
                                        (((uint64_t)golden[gi].a64_w * (uint64_t)golden[gi].a64_h) >> 8)) &
                                       0xFFFFu);
            expected[135] = 0x0000000Du;
            expected[170] = 0x00000001u;
            expected[171] = 0x00000001u;
            expected[172] = golden[gi].r172;
            expected[173] = golden[gi].r173;
            expected[191] = 0x4C000000u;
            expected[193] = 0x00100101u; /* R7: OS4 HEVC enableCabac bit[0]=1 */
            expected[194] = 0x00100100u; /* R7: OS4 HEVC bits[4:2]=0 */
            expected[195] = 0x0000FFF0u;
            expected[196] = 0x00100000u;
            expected[201] = 0x05050505u;
            expected[202] = 0x00020002u;
            expected[203] = 0x00020002u;
            expected[204] = 0x00020002u;
            expected[205] = 0x000C0003u;
            expected[206] = 0x0033000Cu;
            expected[207] = 0x00CC0033u;
            expected[208] = 0x79E01FF0u; /* IPCM1_DIS with smart_skip_en bit[13]=0 */
            expected[209] = 0xFFFFFFE0u;
            expected[210] = golden[gi].r210;
            expected[211] = golden[gi].r211;
            expected[212] = golden[gi].r212;
            expected[213] = golden[gi].r213;
            expected[224] = 0x42800000u; /* 0x85 << 23 HEVC mode control (OS4 0x804e4 + 0x40dcc) */
            expected[236] = 0x00002000u;
            expected[237] = golden[gi].r237;
            expected[244] = 0x00000004u;
            expected[246] = 0x00001000u;
            expected[248] = 0x00000001u;
            expected[249] = 0x00FFF7F8u;
            expected[250] = 0x00000004u;
            expected[251] = 0x00000004u;
            for (k = 252u; k <= 258u; k++)
                expected[k] = 0xFFFFFFFCu;
            expected[259] = 0xFFFFFFFEu; /* tu32_disable bit[1]=1 */
            expected[260] = 0x01010101u;
            expected[261] = 0x00000400u; /* R6 H-2: OS4 VCEncInit single-tile zero */
            expected[272] = 0xFFFFFFFFu;
            expected[277] = 0x21000000u;
            expected[281] = 0x00000004u;
            expected[320] = 0x00000000u; /* R6 H-1: OS4 VCEncInit axiAlignment==0 */
            expected[350] = 0x00000000u; /* R6 H-2: paired with swreg[261]=0x00000400 */

            if (golden[gi].w == 64u && golden[gi].h == 64u)
                CHECK(img->swreg[134] == 0x00000000u && img->swreg[261] == 0x00000400u &&
                      img->swreg[320] == 0u && img->swreg[350] == 0u);
            else if (golden[gi].w == 128u && golden[gi].h == 128u)
                CHECK(img->swreg[134] == 0x00004000u && img->swreg[261] == 0x00000400u &&
                      img->swreg[320] == 0u && img->swreg[350] == 0u);
            else if (golden[gi].w == 854u && golden[gi].h == 480u)
                CHECK(img->swreg[134] == 0x00000249u && img->swreg[261] == 0x00000400u &&
                      img->swreg[320] == 0u && img->swreg[350] == 0u);
            else if (golden[gi].w == 1920u)
                CHECK(img->swreg[134] == 0x00000080u && img->swreg[261] == 0x00000400u &&
                      img->swreg[320] == 0u && img->swreg[350] == 0u);

            for (k = 0u; k < XRING_VPU_HEVC_ENC_SWREG_COUNT; k++) {
                if (img->swreg[k] != expected[k])
                    diffs++;
            }
            CHECK(diffs == 0u);
            free(img);
        }
    }

    /* HEVC-ENC-2: All 7 #338 first-silicon A/B switches + swreg[4] matrix + P010 odd-stride rejects. */
    {
        struct xring_vpu_hevc_enc_params p;
        struct xring_vpu_hevc_enc_buf_layout l;
        struct xring_vpu_hevc_enc_hw_bufs b;
        struct xring_vpu_hevc_enc_reg_image *img =
            (struct xring_vpu_hevc_enc_reg_image *)calloc(1u, sizeof(*img));
        static const struct {
            uint8_t  trb;
            bool     sao;
            uint8_t  di;
            uint8_t  dinter;
            uint32_t exp_r4;
            uint32_t exp_r236;
        } r4_mat[7] = {
            { 2u, false, 2u, 4u, 0x21900014u, 0x00002000u },
            { 2u, false, 1u, 2u, 0x2190000Au, 0x00002000u },
            { 2u, true,  1u, 2u, 0x2190004Au, 0x00002003u },
            { 2u, false, 1u, 3u, 0x2190000Bu, 0x00002000u },
            { 2u, true,  1u, 3u, 0x2190004Bu, 0x00002003u },
            { 3u, false, 2u, 4u, 0x21980014u, 0x00002000u },
            { 3u, true,  1u, 3u, 0x2198004Bu, 0x00002003u }
        };
        size_t i;

        CHECK(img != NULL);
        for (i = 0u; i < 7u; i++) {
            xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_P010);
            p.max_trb_size = r4_mat[i].trb;
            p.sao_enable = r4_mat[i].sao;
            p.depth_intra = r4_mat[i].di;
            p.depth_inter = r4_mat[i].dinter;
            CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
            hevc_ut_fill_dummy_bufs(&l, false, false, &b);
            CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0);
            CHECK(img->swreg[4] == r4_mat[i].exp_r4);
            CHECK(img->swreg[236] == r4_mat[i].exp_r236);
            /* Intra frames on 0x2115 (intraTU32Enable=0) always keep tu32_disable=1 */
            CHECK(img->swreg[259] == 0xFFFFFFFEu);
        }
        /* Reject out-of-range depth_intra / depth_inter (> 4) */
        xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_NV12);
        p.depth_intra = 5u;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == -EINVAL);
        p.depth_intra = 2u;
        p.depth_inter = 5u;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == -EINVAL);

        /* A/B #1: P010 byte stride vs pixel stride + reject on 8-bit */
        xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_P010);
        p.ab_p010_byte_stride = true;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
        CHECK(l.in_lu_byte_stride == 128u && l.in_lu_reg_stride == 128u);
        hevc_ut_fill_dummy_bufs(&l, false, false, &b);
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0);
        CHECK(img->swreg[38] == 0xA2002000u && img->swreg[210] == 0x00080FF8u);
        xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_NV12);
        p.ab_p010_byte_stride = true;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == -EINVAL);

        /* A/B #2: r[193] bit 3 toggle (preserves enableCabac bit[0]=1) + R7 r[194] H.264 A/B toggle */
        xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_NV12);
        p.ab_r193_bit3 = true;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
        hevc_ut_fill_dummy_bufs(&l, false, false, &b);
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0);
        CHECK(img->swreg[193] == 0x00100109u && img->swreg[194] == 0x00100100u);
        p.ab_swreg194_h264 = true;
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0);
        CHECK(img->swreg[193] == 0x00100109u && img->swreg[194] == 0x0010011Cu);

        /* A/B #3: TMP_COEFF default 36 KiB bind (OS4 EncAsicMemAlloc_V2) vs opt-in zero + R5 swreg[118/121] A/B */
        xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_P010);
        CHECK(!p.ab_tmp_coeff_zero && !p.ab_swreg118_legacy &&
              p.ab_axi_align_mode == XRING_VPU_HEVC_ENC_AXI_ALIGN_ZERO &&
              !p.ab_swreg261_tilew && !p.ab_swreg224_zero &&
              !p.ab_swreg213_zero && !p.ab_swreg213_auto);
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
        CHECK(l.tmp_coeff_bytes == 36864u);
        hevc_ut_fill_dummy_bufs(&l, false, false, &b);
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0);
        CHECK(img->swreg[46] == (uint32_t)(b.tmp_coeff_iova & 0xFFFFFFFFu) &&
              img->swreg[47] == (uint32_t)(b.tmp_coeff_iova >> 32));
        CHECK(img->swreg[118] == 0x00C00007u && img->swreg[121] == 0x00004000u);
        CHECK(img->swreg[213] == 0x00003FE0u && img->swreg[224] == 0x42800000u &&
              img->swreg[261] == 0x00000400u && img->swreg[320] == 0x00000000u &&
              img->swreg[350] == 0x00000000u);
        p.ab_tmp_coeff_zero = true;
        p.ab_swreg118_legacy = true;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
        CHECK(l.tmp_coeff_bytes == 0u);
        hevc_ut_fill_dummy_bufs(&l, true, false, &b);
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0);
        CHECK(img->swreg[46] == 0u && img->swreg[47] == 0u);
        CHECK(img->swreg[118] == 0x00000001u && img->swreg[121] == 0x00000000u);

        /* R6 H-1/H-2/H-3/H-4 A/B switch matrix + invalid-combination rejections */
        /* H-1 swreg[320] VSIAPIlog2i clamp across 64/128/256/1920 + raw7 + invalid mode 3 */
        xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_NV12);
        p.ab_axi_align_mode = XRING_VPU_HEVC_ENC_AXI_ALIGN_CLAMP;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
        hevc_ut_fill_dummy_bufs(&l, false, false, &b);
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0 && img->swreg[320] == 0x77757777u);
        p.pix_fmt = XRING_VPU_HEVC_ENC_FMT_P010;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
        hevc_ut_fill_dummy_bufs(&l, false, false, &b);
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0 && img->swreg[320] == 0x77757777u);
        p.ab_axi_align_mode = XRING_VPU_HEVC_ENC_AXI_ALIGN_RAW7;
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0 && img->swreg[320] == 0x77777777u);
        p.ab_axi_align_mode = (enum xring_vpu_hevc_enc_axi_align_mode)3;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == -EINVAL);

        xring_vpu_hevc_enc_params_default(&p, 128u, 128u, 26u, XRING_VPU_HEVC_ENC_FMT_NV12);
        p.ab_axi_align_mode = XRING_VPU_HEVC_ENC_AXI_ALIGN_CLAMP;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
        hevc_ut_fill_dummy_bufs(&l, false, false, &b);
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0 && img->swreg[320] == 0x77767777u);

        xring_vpu_hevc_enc_params_default(&p, 256u, 256u, 26u, XRING_VPU_HEVC_ENC_FMT_NV12);
        p.ab_axi_align_mode = XRING_VPU_HEVC_ENC_AXI_ALIGN_CLAMP;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
        hevc_ut_fill_dummy_bufs(&l, false, false, &b);
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0 && img->swreg[320] == 0x77777777u);

        /* H-2 single-tile swreg[261] tileWidth A/B across 64x64, 1920x1080, and 3840x2160;
         * swreg[350][31:27] is 5-bit tileId (OS4 VCEncInit 0x66518..0x66568 + TileInfoConfig 0x8f16c)
         * and stays strictly 0 on single-tile frames at every resolution! */
        xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_NV12);
        p.ab_swreg261_tilew = true;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
        hevc_ut_fill_dummy_bufs(&l, false, false, &b);
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0 &&
              img->swreg[261] == 0x00400400u && img->swreg[350] == 0x00000000u);
        xring_vpu_hevc_enc_params_default(&p, 1920u, 1080u, 28u, XRING_VPU_HEVC_ENC_FMT_NV12);
        p.ab_swreg261_tilew = true;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
        hevc_ut_fill_dummy_bufs(&l, false, false, &b);
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0 &&
              img->swreg[261] == 0x07800400u && img->swreg[350] == 0x00000000u);
        xring_vpu_hevc_enc_params_default(&p, 3840u, 2160u, 28u, XRING_VPU_HEVC_ENC_FMT_NV12);
        p.ab_swreg261_tilew = true;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
        hevc_ut_fill_dummy_bufs(&l, false, false, &b);
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0 &&
              img->swreg[261] == 0x0F000400u && img->swreg[350] == 0x00000000u);

        /* H-3 swreg[224] zero A/B + H-4 swreg[213] zero/auto/override + conflict rejections */
        xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_NV12);
        p.ab_swreg224_zero = true;
        p.ab_swreg213_zero = true;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
        hevc_ut_fill_dummy_bufs(&l, false, false, &b);
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0 &&
              img->swreg[224] == 0x00000000u && img->swreg[213] == 0x00003FE0u);
        p.ab_swreg213_auto = true;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == -EINVAL); /* zero && auto conflict */
        p.ab_swreg213_zero = false;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
        hevc_ut_fill_dummy_bufs(&l, false, false, &b);
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0 && img->swreg[213] == 0x00103FE0u);
        p.pix_fmt = XRING_VPU_HEVC_ENC_FMT_P010;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
        hevc_ut_fill_dummy_bufs(&l, false, false, &b);
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0 && img->swreg[213] == 0x00203FE0u);
        p.ref_ds_lu_stride_override = 256u;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == -EINVAL); /* auto && override conflict */
        p.ab_swreg213_auto = false;
        p.ab_swreg213_zero = true;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == -EINVAL); /* zero && override conflict */
        p.ab_swreg213_zero = false;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
        hevc_ut_fill_dummy_bufs(&l, false, false, &b);
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0 && img->swreg[213] == 0x00403FE0u);

        /* A/B #5: 0x2115 default ab_ds_a16=true uses align16(w)>>2 (128/1088/1728 for P010);
         * ab_ds_a16=false falls back to a64_w>>2 (192/1152/1792). */
        xring_vpu_hevc_enc_params_default(&p, 66u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_P010);
        CHECK(p.ab_ds_a16);
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
        CHECK(l.ref_ds_lu_stride == 128u && l.xfill == 3u && l.conf_win_right == 3u);
        p.ab_ds_a16 = false;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
        CHECK(l.ref_ds_lu_stride == 192u);
        xring_vpu_hevc_enc_params_default(&p, 854u, 480u, 26u, XRING_VPU_HEVC_ENC_FMT_P010);
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0 && l.ref_ds_lu_stride == 1088u);
        p.ab_ds_a16 = false;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0 && l.ref_ds_lu_stride == 1152u);
        xring_vpu_hevc_enc_params_default(&p, 1366u, 768u, 26u, XRING_VPU_HEVC_ENC_FMT_P010);
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0 && l.ref_ds_lu_stride == 1728u);

        /* A/B #7: P-frame TRAIL_R swreg & SPS RPS */
        xring_vpu_hevc_enc_params_default(&p, 128u, 128u, 26u, XRING_VPU_HEVC_ENC_FMT_P010);
        p.frame_is_p = true;
        p.nal_unit_type = XRING_VPU_HEVC_NAL_TRAIL_R;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
        hevc_ut_fill_dummy_bufs(&l, false, true, &b);
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0);
        CHECK(((img->swreg[5] >> 1) & 3u) == 0u && img->swreg[191] == 0x04000000u);
        CHECK(img->swreg[18] == (uint32_t)(b.ref_l0_y_iova & 0xFFFFFFFFu));
        CHECK(img->swreg[60] == (uint32_t)(b.ref_l0_y_iova >> 32));
        CHECK(img->swreg[19] == (uint32_t)(b.ref_l0_c_iova & 0xFFFFFFFFu));
        CHECK(img->swreg[61] == (uint32_t)(b.ref_l0_c_iova >> 32));
        CHECK(img->swreg[259] == 0xFFFFFFFEu); /* P-frame with max_trb=16x16 keeps tu32_disable=1 */
        p.max_trb_size = 3u;
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0);
        CHECK(img->swreg[259] == 0xFFFFFFFCu); /* P-frame with max_trb=32x32 clears tu32_disable */

        /* NV21 & P010_VU chroma swap (r[45][27]=1) */
        xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_P010_VU);
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0 && l.input_uv_swap);
        hevc_ut_fill_dummy_bufs(&l, false, false, &b);
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0 && img->swreg[45] == (1u << 27));

        /* P010 odd byte_stride (129) and odd pixel_stride (130 -> 65 px) strictly rejected */
        xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_P010);
        p.input_lu_byte_stride = 129u;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == -EINVAL);
        p.input_lu_byte_stride = 130u;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == -EINVAL);
        p.input_lu_byte_stride = 128u;
        p.input_ch_byte_stride = 130u;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == -EINVAL);
        p.input_lu_byte_stride = 128u;
        p.input_ch_byte_stride = 256u;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);

        /* Rowlength >= 16384 clears r[38][19:6] to 0 while keeping r[210] intact */
        xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_P010);
        p.input_lu_byte_stride = 32768u; /* pixel stride = 16384 -> clears r[38][19:6] */
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0 && l.in_lu_reg_stride == 16384u);
        hevc_ut_fill_dummy_bufs(&l, false, false, &b);
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == 0);
        CHECK(((img->swreg[38] >> 6) & 0x3FFFu) == 0u);
        CHECK((img->swreg[210] >> 12) == 16384u);

        /* Extreme aspect ratio H.265 Annex A.4.1 single-side level checks */
        xring_vpu_hevc_enc_params_default(&p, 4096u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_NV12);
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0 && l.level_idc == 120u);
        xring_vpu_hevc_enc_params_default(&p, 4096u, 4096u, 26u, XRING_VPU_HEVC_ENC_FMT_P010);
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0 && l.level_idc == 180u);
        CHECK(l.rec_y_raw_bytes == 20971520u && l.rec_c_raw_bytes == 10485760u);

        free(img);
    }

    /* HEVC-ENC-3: VPS/SPS/PPS/VUI/HDR10+HDR Vivid SEI + EPB escaping + VC9000D parser roundtrip. */
    {
        struct xring_vpu_hevc_enc_params p;
        uint8_t hdr[XRING_VPU_HEVC_ENC_MAX_HDR_BYTES];
        uint8_t slice[4096];
        size_t hlen = 0u, vlen = 0u, slen = 0u, plen = 0u, seilen = 0u, idr_len = 0u;
        uint8_t *annexb = NULL;
        size_t annexb_len = 0u;
        bool sc_ins = false;
        struct xring_vpu_hevc_frame fr;

        /* Trigger EPB inside MDCV (min_lum=1 -> 0x00000001) + custom 256B zero CUVA payload! */
        xring_vpu_hevc_enc_params_default(&p, 854u, 480u, 28u, XRING_VPU_HEVC_ENC_FMT_P010);
        p.hdr_mode = XRING_VPU_HEVC_HDR_VIVID_PQ;
        p.hdr10_meta.min_display_mastering_luminance = 1u;
        memset(p.vivid_meta.ext_cuva_payload, 0, sizeof(p.vivid_meta.ext_cuva_payload));
        p.vivid_meta.ext_cuva_len = 256u; /* exercises 0xFF multi-byte payloadSize + heavy EPB! */
        CHECK(xring_vpu_hevc_enc_emit_headers_annexb(&p, hdr, sizeof(hdr), &hlen,
                                                     &vlen, &slen, &plen, &seilen) == 0);
        CHECK(vlen > 10u && slen > 20u && plen > 6u && seilen > 300u);
        CHECK(hlen == vlen + slen + plen + seilen);
        /* Verify zero unescaped 00 00 00/01/02 inside SEI NAL body (after 4B SC + 2B NAL hdr) */
        CHECK(!hevc_ut_has_illegal_startcode(hdr + vlen + slen + plen + 6u, seilen - 6u));
        CHECK(!hevc_ut_has_illegal_startcode(hdr + 6u, vlen - 6u));
        CHECK(!hevc_ut_has_illegal_startcode(hdr + vlen + 6u, slen - 6u));
        CHECK(!hevc_ut_has_illegal_startcode(hdr + vlen + slen + 6u, plen - 6u));

        CHECK(xring_vpu_hevc_enc_synth_mock_idr_slice(&p, false, slice, sizeof(slice), &idr_len) == 0);
        CHECK(!hevc_ut_has_illegal_startcode(slice + 2u, idr_len - 2u));
        CHECK(xring_vpu_hevc_enc_assemble_annexb(hdr, hlen, slice, idr_len, sizeof(slice),
                                                 &annexb, &annexb_len, &sc_ins) == 0);
        CHECK(sc_ins && annexb != NULL && annexb_len == hlen + 4u + idr_len);
        /* Full VC9000D parser roundtrip check */
        CHECK(xring_vpu_hevc_parse_frame(annexb, annexb_len, &fr) == 0);
        CHECK(fr.sps.general_profile_idc == 2u && fr.sps.bit_depth_luma_minus8 == 2u);
        CHECK(fr.sps.pic_width_in_luma_samples == 856u && fr.sps.pic_height_in_luma_samples == 480u);
        CHECK(fr.sps.display_width == 854u && fr.sps.display_height == 480u);
        CHECK(fr.pps.init_qp_minus26 == 2);
        CHECK(fr.slice.nal_unit_type == 19u && fr.slice.slice_type == 2u);
        free(annexb);

        /* Reject bad header assemblies (truncated, missing PPS, bad slice NAL) */
        CHECK(xring_vpu_hevc_enc_assemble_annexb(hdr, vlen + slen, slice, idr_len, sizeof(slice),
                                                 &annexb, &annexb_len, NULL) == -EBADMSG);
        CHECK(annexb == NULL && annexb_len == 0u);
        slice[0] = 0x80u; /* forbidden_zero_bit = 1 */
        CHECK(xring_vpu_hevc_enc_assemble_annexb(hdr, hlen, slice, idr_len, sizeof(slice),
                                                 &annexb, &annexb_len, NULL) == -EBADMSG);
        /* Partial buffer overflow must wipe output buffer */
        memset(hdr, 0xCC, sizeof(hdr));
        CHECK(xring_vpu_hevc_enc_emit_headers_annexb(&p, hdr, vlen + 4u, &hlen,
                                                     NULL, NULL, NULL, NULL) == -ENOSPC);
        CHECK(hlen == 0u && hdr[0] == 0u && hdr[4] == 0u);
    }

    /* HEVC-ENC-4: Full 10-step VCMD (556/562/558w) + ALL non-whitelisted swreg[1..530] mutation audit. */
    {
        struct xring_vpu_hevc_mock_venc *m =
            (struct xring_vpu_hevc_mock_venc *)calloc(1u, sizeof(*m));
        struct xring_vpu_dev_ops dops;
        struct xring_vpu_dmabuf_ops dma_ops;
        xring_vpu_read_status_fn st_fn = NULL;
        void *st_ctx = NULL;
        void *dmah = NULL;
        struct xring_vpu_dmabuf db[XRING_VPU_HEVC_ENC_DMA_BUF_COUNT];
        struct xring_vpu_hevc_enc_params p;
        struct xring_vpu_hevc_enc_buf_layout l;
        struct xring_vpu_hevc_enc_hw_bufs hb;
        struct xring_vpu_hevc_enc_reg_image *base_img =
            (struct xring_vpu_hevc_enc_reg_image *)calloc(1u, sizeof(*base_img));
        struct xring_vpu_hevc_enc_reg_image *mut_img =
            (struct xring_vpu_hevc_enc_reg_image *)calloc(1u, sizeof(*mut_img));
        uint32_t vcmd_buf[XRING_VPU_HEVC_ENC_VCMD_JMP_150_WORDS + 8u];
        size_t wc = 0u;
        uint32_t k;
        uint32_t non_wl_caught = 0u;
        int fd;

        CHECK(m && base_img && mut_img);
        CHECK(xring_vpu_hevc_mock_venc_init(m) == 0);
        xring_vpu_hevc_mock_venc_get_ops(m, &dops, &st_fn, &st_ctx, &dma_ops);

        xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_P010);
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0);
        CHECK(dma_ops.open_ctx_fn(dma_ops.user_ctx, NULL, NULL, &dmah) == 0);
        {
            size_t szs[XRING_VPU_HEVC_ENC_DMA_BUF_COUNT] = {
                l.in_y_bytes, l.in_uv_bytes, l.in_cr_guard_bytes, l.out_strm_bytes,
                l.size_tbl_bytes, l.rec_y_bytes, l.rec_c_bytes, l.rec_4n_bytes, l.tmp_coeff_bytes
            };
            for (k = 0u; k < XRING_VPU_HEVC_ENC_DMA_BUF_COUNT; k++) {
                CHECK(dma_ops.alloc_and_map_fn(dma_ops.user_ctx, dmah, szs[k],
                                               XRING_VPU_MEMMAP_FLAG_ENC, &db[k]) == 0);
            }
            memset(&hb, 0, sizeof(hb));
            hb.in_y_iova = db[0].iova; hb.in_y_bytes = szs[0];
            hb.in_uv_iova = db[1].iova; hb.in_uv_bytes = szs[1];
            hb.in_cr_iova = db[2].iova; hb.in_cr_bytes = szs[2];
            hb.out_strm_iova = db[3].iova; hb.out_strm_bytes = szs[3]; hb.out_strm_limit = (uint32_t)szs[3];
            hb.size_tbl_iova = db[4].iova; hb.size_tbl_bytes = szs[4];
            hb.rec_y_iova = db[5].iova; hb.rec_y_bytes = szs[5];
            hb.rec_c_iova = db[6].iova; hb.rec_c_bytes = szs[6];
            hb.rec_4n_iova = db[7].iova; hb.rec_4n_bytes = szs[7];
            hb.tmp_coeff_iova = db[8].iova; hb.tmp_coeff_bytes = szs[8];
        }
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &hb, base_img) == 0);

        /* Verify END=556w, JMP_150=562w, JMP_155=558w */
        CHECK(xring_vpu_hevc_enc_build_vcmd(base_img, XRING_VPU_VENC_MAIN_OFF,
                                            m->status_pool_base_iova, XRING_VPU_VCMD_HW_VER_1_5_0,
                                            true, vcmd_buf, sizeof(vcmd_buf) / 4u, &wc) == 0 && wc == 556u);
        CHECK(xring_vpu_hevc_enc_build_vcmd(base_img, XRING_VPU_VENC_MAIN_OFF,
                                            m->status_pool_base_iova, XRING_VPU_VCMD_HW_VER_1_5_0,
                                            false, vcmd_buf, sizeof(vcmd_buf) / 4u, &wc) == 0 && wc == 562u);
        CHECK(xring_vpu_hevc_enc_build_vcmd(base_img, XRING_VPU_VENC_MAIN_OFF,
                                            m->status_pool_base_iova, XRING_VPU_VCMD_HW_VER_1_5_5,
                                            false, vcmd_buf, sizeof(vcmd_buf) / 4u, &wc) == 0 && wc == 558u);

        /* Mutate every single zero register in base_img->swreg[1..530] (incl. 114..117 & 190) */
        fd = dops.open_fn(dops.user_ctx, "/dev/xring_venc");
        CHECK(fd >= 0);
        for (k = 1u; k <= XRING_VPU_HEVC_ENC_WREG_COUNT; k++) {
            struct xring_vpu_venc_exchange_param ex;
            uint64_t dst_iova;
            int lrc;

            if (base_img->swreg[k] != 0u || k == 44u || k == 45u)
                continue;
            *mut_img = *base_img;
            mut_img->swreg[k] = 1u;

            memset(&ex, 0, sizeof(ex));
            ex.module_type = XRING_VCMD_MOD_ENCODER;
            ex.cmdbuf_size = XRING_VPU_HEVC_ENC_VCMD_END_WORDS * 4u;
            ex.has_end_cmd = 1u;
            CHECK(dops.ioctl_fn(dops.user_ctx, fd, XRING_VPU_VENC_IOC_RESERVE, &ex) == 0);
            dst_iova = m->status_pool_base_iova +
                       (uint64_t)ex.cmdbuf_id * (uint64_t)XRING_VPU_VDEC_SLOT_BYTES;
            CHECK(xring_vpu_hevc_enc_build_vcmd(mut_img, XRING_VPU_VENC_MAIN_OFF, dst_iova,
                                                XRING_VPU_VCMD_HW_VER_1_5_0, true,
                                                vcmd_buf, sizeof(vcmd_buf) / 4u, &wc) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, fd, ex.cmdbuf_id, vcmd_buf, wc) == 0);
            ex.cmdbuf_size = (uint16_t)(wc * 4u);
            lrc = dops.ioctl_fn(dops.user_ctx, fd, XRING_VPU_VENC_IOC_LINK_RUN, &ex);
            CHECK(lrc == -EINVAL);
            CHECK(dops.ioctl_fn(dops.user_ctx, fd, XRING_VPU_VENC_IOC_RELEASE, &ex.cmdbuf_id) == 0);
            non_wl_caught++;
        }
        CHECK(non_wl_caught == 447u);
        /* Explicit negative mutations locking all R5/R6/R7 HEVC 0x00000841 root-cause fixes:
         * r[6]=0x00040002 (reverted P0-2), r[118]=1/0x00C00003 (missing 0x2115 bit[2] or [23:22]),
         * r[121]=0/0x1000 (missing 0x4000), r[134]!=exp, r[135]=0/0x09 (H.264 codecFormat=1 trap),
         * r[193]=0x00100100/0x00100108 (missing enableCabac bit[0]=1)/0x00100109 (unapproved bit3),
         * r[194]=0x0010011C (H.264 L1_LTIDX7 without opt-in),
         * r[202]=0, r[203]=0x05000101/0, r[207]=0, r[208]=0xFFF03FF0/0x78001FF0,
         * r[213]=0x00103FE0/0x00003FE1 (R6 H-4), r[224]=0x00800000/0 (P0-1/H-3), r[250]=0, r[251]=0,
         * r[259]=0xFFFFFFFC, r[261]=0x00400400/0x00800400 (R6 H-2), r[320]=0x77777777/0x77757777 (R6 H-1),
         * r[350]=0x08000000 (non-zero tileId on single-tile frame) -> ALL reject! */
        {
            static const struct { uint32_t reg; uint32_t bad_val; } hevc_fix_muts[31] = {
                { 6u,   0x00040002u },
                { 6u,   0x000C0002u },
                { 118u, 0x00000001u },
                { 118u, 0x00C00003u },
                { 121u, 0x00000000u },
                { 121u, 0x00001000u },
                { 134u, 0x00000001u },
                { 135u, 0x00000000u },
                { 135u, 0x00000009u },
                { 193u, 0x00100100u },
                { 193u, 0x00100108u },
                { 193u, 0x00100109u },
                { 194u, 0x0010011Cu },
                { 202u, 0x00000000u },
                { 203u, 0x05000101u },
                { 203u, 0x00000000u },
                { 207u, 0x00000000u },
                { 208u, 0xFFF03FF0u },
                { 208u, 0x78001FF0u },
                { 213u, 0x00103FE0u },
                { 213u, 0x00003FE1u },
                { 224u, 0x00800000u },
                { 224u, 0x00000000u },
                { 250u, 0x00000000u },
                { 251u, 0x00000000u },
                { 259u, 0xFFFFFFFCu },
                { 261u, 0x00400400u },
                { 261u, 0x00800400u },
                { 320u, 0x77777777u },
                { 320u, 0x77757777u },
                { 350u, 0x08000000u }
            };
            uint32_t mi;
            for (mi = 0u; mi < 31u; mi++) {
                struct xring_vpu_venc_exchange_param ex;
                uint64_t dst_iova;
                *mut_img = *base_img;
                mut_img->swreg[hevc_fix_muts[mi].reg] = hevc_fix_muts[mi].bad_val;
                memset(&ex, 0, sizeof(ex));
                ex.module_type = XRING_VCMD_MOD_ENCODER;
                ex.cmdbuf_size = XRING_VPU_HEVC_ENC_VCMD_END_WORDS * 4u;
                ex.has_end_cmd = 1u;
                CHECK(dops.ioctl_fn(dops.user_ctx, fd, XRING_VPU_VENC_IOC_RESERVE, &ex) == 0);
                dst_iova = m->status_pool_base_iova +
                           (uint64_t)ex.cmdbuf_id * (uint64_t)XRING_VPU_VDEC_SLOT_BYTES;
                CHECK(xring_vpu_hevc_enc_build_vcmd(mut_img, XRING_VPU_VENC_MAIN_OFF, dst_iova,
                                                    XRING_VPU_VCMD_HW_VER_1_5_0, true,
                                                    vcmd_buf, sizeof(vcmd_buf) / 4u, &wc) == 0);
                CHECK(dops.write_cmdbuf_fn(dops.user_ctx, fd, ex.cmdbuf_id, vcmd_buf, wc) == 0);
                ex.cmdbuf_size = (uint16_t)(wc * 4u);
                CHECK(dops.ioctl_fn(dops.user_ctx, fd, XRING_VPU_VENC_IOC_LINK_RUN, &ex) == -EINVAL);
                CHECK(dops.ioctl_fn(dops.user_ctx, fd, XRING_VPU_VENC_IOC_RELEASE, &ex.cmdbuf_id) == 0);
            }
        }
        CHECK(dops.close_fn(dops.user_ctx, fd) == 0);

        /* 16-slot multi-FD isolation + 17th -EMFILE + closed -EBADF + NULL ioctl rejections */
        {
            int fds[XRING_VPU_HEVC_ENC_MOCK_MAX_FDS];
            for (k = 0u; k < XRING_VPU_HEVC_ENC_MOCK_MAX_FDS; k++) {
                fds[k] = dops.open_fn(dops.user_ctx, "/dev/xring_venc");
                CHECK(fds[k] >= 0);
            }
            CHECK(dops.open_fn(dops.user_ctx, "/dev/xring_venc") == -EMFILE);
            CHECK(dops.ioctl_fn(dops.user_ctx, fds[0], XRING_VPU_VENC_IOC_GET_CMDBUF, NULL) == -EINVAL);
            CHECK(dops.close_fn(dops.user_ctx, fds[0]) == 0);
            CHECK(dops.close_fn(dops.user_ctx, fds[0]) == -EBADF);
            for (k = 1u; k < XRING_VPU_HEVC_ENC_MOCK_MAX_FDS; k++)
                CHECK(dops.close_fn(dops.user_ctx, fds[k]) == 0);
        }

        for (k = XRING_VPU_HEVC_ENC_DMA_BUF_COUNT; k > 0u; k--)
            dma_ops.unmap_and_free_fn(dma_ops.user_ctx, dmah, &db[k - 1u]);
        dma_ops.close_ctx_fn(dma_ops.user_ctx, dmah);
        CHECK(m->alloc_count == m->free_count);
        xring_vpu_hevc_mock_venc_destroy(m);
        free(mut_img);
        free(base_img);
        free(m);
    }

    /* HEVC-ENC-5: Allocation/sync failure rollback + SIM_BUFF_FULL + freezer retry + OS4 clk_format. */
    {
        struct xring_vpu_hevc_mock_venc *m =
            (struct xring_vpu_hevc_mock_venc *)calloc(1u, sizeof(*m));
        struct xring_vpu_dev_ops dops;
        struct xring_vpu_dmabuf_ops dma_ops;
        xring_vpu_read_status_fn st_fn = NULL;
        void *st_ctx = NULL;
        struct xring_vpu_hevc_enc_params p;
        struct xring_vpu_hevc_encode_opts opts;
        struct xring_vpu_hevc_encode_result *res =
            (struct xring_vpu_hevc_encode_result *)calloc(1u, sizeof(*res));
        uint8_t in64[64u * 64u * 3u];
        size_t in_len = 0u;
        uint8_t *h265 = NULL;
        size_t h265_len = 0u;
        uint32_t step;

        CHECK(m && res);
        CHECK(xring_vpu_hevc_enc_synth_input_pattern(64u, 64u, XRING_VPU_HEVC_ENC_FMT_P010,
                                                     7u, in64, sizeof(in64), &in_len) == 0);
        for (step = 1u; step <= XRING_VPU_HEVC_ENC_DMA_BUF_COUNT; step++) {
            CHECK(xring_vpu_hevc_mock_venc_init(m) == 0);
            m->fail_alloc_at = step;
            xring_vpu_hevc_mock_venc_get_ops(m, &dops, &st_fn, &st_ctx, &dma_ops);
            xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_P010);
            memset(&opts, 0, sizeof(opts));
            opts.mock_mode = true;
            opts.dev_ops = &dops;
            opts.read_status_fn = st_fn;
            opts.status_ctx = st_ctx;
            opts.dmabuf_ops = &dma_ops;
            CHECK(xring_vpu_hevc_encode_idr_frame(in64, in_len, &p, &opts,
                                                  &h265, &h265_len, res) == -ENOMEM);
            CHECK(h265 == NULL && h265_len == 0u);
            CHECK(res->dmabufs_allocated == step - 1u && res->dmabufs_freed == step - 1u);
            CHECK(m->open_count == m->close_count);
            xring_vpu_hevc_mock_venc_destroy(m);
        }
        /* Opt-in 8-buffer TMP_COEFF zero path + legacy swreg[118]=1/swreg[121]=0 A/B path. */
        CHECK(xring_vpu_hevc_mock_venc_init(m) == 0);
        m->allow_tmp_coeff_zero = true;
        m->allow_swreg118_legacy = true;
        xring_vpu_hevc_mock_venc_get_ops(m, &dops, &st_fn, &st_ctx, &dma_ops);
        xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_P010);
        p.ab_tmp_coeff_zero = true;
        p.ab_swreg118_legacy = true;
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        opts.dev_ops = &dops;
        opts.read_status_fn = st_fn;
        opts.status_ctx = st_ctx;
        opts.dmabuf_ops = &dma_ops;
        CHECK(xring_vpu_hevc_encode_idr_frame(in64, in_len, &p, &opts,
                                              &h265, &h265_len, res) == 0);
        CHECK(h265 != NULL && h265_len > 0u && res->mock_audit_passed);
        CHECK(res->swreg_snapshot[46] == 0u && res->swreg_snapshot[47] == 0u);
        CHECK(res->swreg_snapshot[118] == 0x00000001u && res->swreg_snapshot[121] == 0x00000000u);
        CHECK(res->dmabufs_allocated == 8u && res->dmabufs_freed == 8u);
        free(h265); h265 = NULL;
        CHECK(m->open_count == m->close_count);
        xring_vpu_hevc_mock_venc_destroy(m);

        /* R6 H-1/H-2/H-3/H-4 full owned-mock A/B verification (clamp + swreg261_tilew + swreg224_zero + swreg213_auto) */
        xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_P010);
        p.ab_axi_align_mode = XRING_VPU_HEVC_ENC_AXI_ALIGN_CLAMP;
        p.ab_swreg261_tilew = true;
        p.ab_swreg224_zero = true;
        p.ab_swreg213_auto = true;
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        CHECK(xring_vpu_hevc_encode_idr_frame(in64, in_len, &p, &opts,
                                              &h265, &h265_len, res) == 0);
        CHECK(h265 != NULL && h265_len > 0u && res->mock_audit_passed);
        CHECK(res->swreg_snapshot[213] == 0x00203FE0u &&
              res->swreg_snapshot[224] == 0x00000000u &&
              res->swreg_snapshot[261] == 0x00400400u &&
              res->swreg_snapshot[320] == 0x77757777u &&
              res->swreg_snapshot[350] == 0x00000000u);
        CHECK(res->dmabufs_allocated == 9u && res->dmabufs_freed == 9u);
        free(h265); h265 = NULL;

        /* OS4_64B_JMP + freezer retries + clk_format=1 + LINK_RUN interrupt_ctrl=0x80000001 */
        CHECK(xring_vpu_hevc_mock_venc_init(m) == 0);
        m->kernel_abi = XRING_VPU_VENC_MOCK_KERNEL_OS4_64B;
        m->inject_freezer_retries = 3u;
        xring_vpu_hevc_mock_venc_get_ops(m, &dops, &st_fn, &st_ctx, &dma_ops);
        xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_P010);
        p.clk_format = XRING_VPU_HEVC_ENC_CLK_FMT_HEVC;
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        opts.abi_mode = XRING_VPU_VENC_ABI_OS4_64B_JMP;
        opts.dev_ops = &dops;
        opts.read_status_fn = st_fn;
        opts.status_ctx = st_ctx;
        opts.dmabuf_ops = &dma_ops;
        opts.verify_loopback = true;
        CHECK(xring_vpu_hevc_encode_idr_frame(in64, in_len, &p, &opts,
                                              &h265, &h265_len, res) == 0);
        CHECK(res->freezer_retries == 3u && res->vcmd_word_count == 562u);
        CHECK(m->last_clk_format == 1u && m->last_link_interrupt_ctrl == UINT64_C(0x80000001));
        CHECK(res->loopback_passed && res->loopback_p010_low6_nonzero == 0u);
        CHECK(m->open_count == m->close_count && m->alloc_count == m->free_count);
        free(h265);
        xring_vpu_hevc_mock_venc_destroy(m);
        free(res);
        free(m);
    }

    /* HEVC-ENC-6: 8-thread TSan concurrency + 20,000-round fuzzing of HEVC enc APIs. */
    {
        pthread_t th[8];
        struct hevc_enc_tsan_arg args[8];
        uint32_t i;
        uint32_t seed = 0x51A7C0DEu;
        uint32_t round;

        for (i = 0u; i < 8u; i++) {
            args[i].tid = i;
            args[i].ok = false;
            CHECK(pthread_create(&th[i], NULL, hevc_enc_tsan_worker, &args[i]) == 0);
        }
        for (i = 0u; i < 8u; i++) {
            CHECK(pthread_join(th[i], NULL) == 0);
            CHECK(args[i].ok);
        }

        for (round = 0u; round < 20000u; round++) {
            uint8_t fhdr[64];
            uint8_t fsl[64];
            uint8_t *out = NULL;
            size_t out_len = 0u;
            size_t hlen, slen, k;

            seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
            hlen = (size_t)(seed & 63u);
            slen = (size_t)((seed >> 8) & 63u);
            for (k = 0u; k < hlen; k++) {
                seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
                fhdr[k] = (uint8_t)(seed & 0xFFu);
            }
            for (k = 0u; k < slen; k++) {
                seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
                fsl[k] = (uint8_t)(seed & 0xFFu);
            }
            if ((round & 7u) == 0u && hlen >= 8u) {
                fhdr[0] = 0u; fhdr[1] = 0u; fhdr[2] = 0u; fhdr[3] = 1u;
                fhdr[4] = 0x40u; fhdr[5] = 0x01u;
            }
            if (xring_vpu_hevc_enc_assemble_annexb(fhdr, hlen, fsl, slen, 64u,
                                                   &out, &out_len, NULL) == 0) {
                CHECK(out != NULL && out_len >= hlen + slen);
                free(out);
            } else {
                CHECK(out == NULL && out_len == 0u);
            }
        }
        CHECK(round == 20000u);
    }

    /* HEVC-ENC-7: R2 adversarial regressions (R2-1..R2-6: CUVA validation, P010 ab_byte_stride,
     * undersized ref_ds_stride reject, EBSP strict audit, zero-on-fail output structs, fd_delta=0). */
    {
        struct xring_vpu_hevc_enc_params p;
        struct xring_vpu_hevc_enc_buf_layout l;
        struct xring_vpu_hevc_enc_hw_bufs b;
        struct xring_vpu_hevc_enc_reg_image *img =
            (struct xring_vpu_hevc_enc_reg_image *)calloc(1u, sizeof(*img));
        uint8_t hdr[XRING_VPU_HEVC_ENC_MAX_HDR_BYTES];
        uint8_t slice[512];
        size_t hlen = 0u, slen = 0u;
        uint8_t *out = NULL;
        size_t out_len = 0u;

        CHECK(img != NULL);

        /* R2-1: Bad CUVA system_start_code or min_maxrgb > max_maxrgb rejected */
        xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_P010);
        p.vivid_meta.system_start_code = 0x00u;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == -EINVAL);
        p.vivid_meta.system_start_code = 0x01u;
        p.vivid_meta.minimum_maxrgb = 2000u;
        p.vivid_meta.maximum_maxrgb = 1000u;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == -EINVAL);
        p.vivid_meta.minimum_maxrgb = 0u;
        p.vivid_meta.maximum_maxrgb = 3072u;
        p.vivid_meta.tone_mapping_mode_flag = 1u;
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == -ENOTSUP);

        /* R2-3: Undersized ref_ds_lu_stride_override rejected (prevent rec_4n SMMU OOB) */
        xring_vpu_hevc_enc_params_default(&p, 1920u, 1080u, 28u, XRING_VPU_HEVC_ENC_FMT_P010);
        p.ref_ds_lu_stride_override = 64u;
        memset(&l, 0xA5, sizeof(l));
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == -EINVAL);
        /* R2-6: Output layout struct wiped to zero on error */
        CHECK(l.width == 0u && l.rec_4n_bytes == 0u);
        p.ref_ds_lu_stride_override = 2560u; /* valid >= 2432, 64B aligned */
        CHECK(xring_vpu_hevc_enc_calc_buf_layout(&p, &l) == 0 && l.ref_ds_lu_stride == 2560u);

        /* R2-6: build_swregs wipes out_regs on error */
        memset(img, 0x5A, sizeof(*img));
        memset(&b, 0, sizeof(b));
        CHECK(xring_vpu_hevc_enc_build_swregs(&p, &b, img) == -EINVAL);
        CHECK(img->swreg5_trigger == 0u && img->swreg[4] == 0u);

        /* R2-5: assemble_annexb rejects unescaped 00 00 02 and bad 00 00 03 04 in slice/headers */
        xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_NV12);
        CHECK(xring_vpu_hevc_enc_emit_headers_annexb(&p, hdr, sizeof(hdr), &hlen,
                                                     NULL, NULL, NULL, NULL) == 0);
        CHECK(xring_vpu_hevc_enc_synth_mock_idr_slice(&p, true, slice, sizeof(slice), &slen) == 0);
        {
            uint8_t bad_sl[16] = { 0, 0, 0, 1, 0x26, 0x01, 0xAA, 0x00, 0x00, 0x02, 0x80 };
            uint8_t bad_epb[16] = { 0, 0, 0, 1, 0x26, 0x01, 0xAA, 0x00, 0x00, 0x03, 0x04, 0x80 };
            uint8_t good_tz[16] = { 0, 0, 0, 1, 0x26, 0x01, 0xAA, 0x00, 0x00, 0x03, 0x01, 0x80, 0x00, 0x00 };
            CHECK(xring_vpu_hevc_enc_assemble_annexb(hdr, hlen, bad_sl, 11u, 64u,
                                                     &out, &out_len, NULL) == -EBADMSG);
            CHECK(xring_vpu_hevc_enc_assemble_annexb(hdr, hlen, bad_epb, 12u, 64u,
                                                     &out, &out_len, NULL) == -EBADMSG);
            CHECK(xring_vpu_hevc_enc_assemble_annexb(hdr, hlen, good_tz, 14u, 64u,
                                                     &out, &out_len, NULL) == 0);
            free(out);
            out = NULL;
        }

        /* R2-2 & R2-4: End-to-end mock with ab_p010_byte_stride=true and valid ref_ds override */
        {
            uint8_t in64[64u * 64u * 3u];
            size_t in_len = 0u;
            struct xring_vpu_hevc_encode_opts eopts;
            struct xring_vpu_hevc_encode_result *eres =
                (struct xring_vpu_hevc_encode_result *)calloc(1u, sizeof(*eres));

            CHECK(eres != NULL);
            CHECK(xring_vpu_hevc_enc_synth_input_pattern(64u, 64u, XRING_VPU_HEVC_ENC_FMT_P010,
                                                         99u, in64, sizeof(in64), &in_len) == 0);
            xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_P010);
            p.ab_p010_byte_stride = true;
            p.ref_ds_lu_stride_override = 256u;
            memset(&eopts, 0, sizeof(eopts));
            eopts.mock_mode = true;
            CHECK(xring_vpu_hevc_encode_idr_frame(in64, in_len, &p, &eopts,
                                                  &out, &out_len, eres) == 0);
            CHECK(eres->mock_audit_passed && eres->layout.in_lu_reg_stride == 128u);
            CHECK(eres->layout.ref_ds_lu_stride == 256u);
            CHECK(eres->swreg_snapshot[213] == ((256u << 14) | 0x3FE0u));
            free(out);
            out = NULL;

            /* R2-7: CRA_NUT (21) + disable_deblock=true + P010_VU HLG Vivid loopback regression */
            xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 30u, XRING_VPU_HEVC_ENC_FMT_P010_VU);
            p.hdr_mode = XRING_VPU_HEVC_HDR_VIVID_HLG;
            p.nal_unit_type = XRING_VPU_HEVC_NAL_CRA_NUT;
            p.disable_deblock = true;
            eopts.verify_loopback = true;
            CHECK(xring_vpu_hevc_encode_idr_frame(in64, in_len, &p, &eopts,
                                                  &out, &out_len, eres) == 0);
            CHECK(eres->mock_audit_passed && eres->loopback_passed);
            CHECK(eres->swreg_snapshot[191] == 0x54000000u);
            CHECK(eres->swreg_snapshot[236] == 0u); /* CRA_NUT clears strps_sps_flag when SPS RPS=0 */
            free(out);
            free(eres);
        }

        free(img);
    }
}

struct r7p1_venc_wrap_ctx {
    struct xring_vpu_hevc_mock_venc *m;
    struct xring_vpu_dev_ops         orig_ops;
    size_t                           patched_calls;
};

static int r7p1_venc_wrap_open(void *u, const char *p)
{
    struct r7p1_venc_wrap_ctx *w = (struct r7p1_venc_wrap_ctx *)u;
    return w->orig_ops.open_fn(w->m, p);
}

static int r7p1_venc_wrap_close(void *u, int fd)
{
    struct r7p1_venc_wrap_ctx *w = (struct r7p1_venc_wrap_ctx *)u;
    return w->orig_ops.close_fn(w->m, fd);
}

static int r7p1_venc_wrap_read_reg(void *u, int fd, uint32_t off, uint32_t *out_w)
{
    struct r7p1_venc_wrap_ctx *w = (struct r7p1_venc_wrap_ctx *)u;
    return w->orig_ops.read_regbuf_fn(w->m, fd, off, out_w);
}

static int r7p1_venc_wrap_write_cmd(void *u, int fd, uint16_t cid,
                                    const uint32_t *words, size_t nwords)
{
    struct r7p1_venc_wrap_ctx *w = (struct r7p1_venc_wrap_ctx *)u;
    return w->orig_ops.write_cmdbuf_fn(w->m, fd, cid, words, nwords);
}

static int r7p1_venc_wrap_ioctl(void *u, int fd, uint32_t req, void *arg)
{
    struct r7p1_venc_wrap_ctx *w = (struct r7p1_venc_wrap_ctx *)u;
    int rc = w->orig_ops.ioctl_fn(w->m, fd, req, arg);

    if (rc == 0 && req == XRING_VPU_VENC_IOC_LINK_RUN) {
        uint64_t out_iova = 0u;
        size_t i;

        if (xring_vpu_addr64_decode_pair(w->m->last_swreg, XRING_VPU_HEVC_ENC_SWREG_COUNT,
                                         59u, 8u, &out_iova) != 0)
            return rc;

        for (i = 0u; i < XRING_VPU_HEVC_ENC_MOCK_MAX_BUFS; i++) {
            const struct xring_vpu_venc_mock_buf_entry *be = &w->m->bufs[i];
            if (be->in_use && be->iova == out_iova && be->host_mem &&
                w->m->status_words[9] >= 8u &&
                be->host_mem[0] == 0x00u && be->host_mem[1] == 0x00u &&
                be->host_mem[2] == 0x00u && be->host_mem[3] == 0x01u &&
                be->host_mem[4] == 0x26u && be->host_mem[5] == 0x01u &&
                be->host_mem[6] == 0xAEu && be->host_mem[7] == 0xC0u) {
                /* Simulate silicon VC9000E swreg[5][9:8]=2'b01 (0xAE 0xF0) output. */
                be->host_mem[6] = 0xAEu;
                be->host_mem[7] = 0xF0u;
                w->patched_calls++;
                break;
            }
        }
    }
    return rc;
}

static size_t r7p1_unescape_rbsp(const uint8_t *ebsp, size_t elen,
                                 uint8_t *rbsp, size_t rcap)
{
    size_t i;
    size_t rp = 0u;
    uint32_t zeros = 0u;

    for (i = 0u; i < elen; i++) {
        uint8_t b = ebsp[i];
        if (zeros == 2u && b == 0x03u) {
            zeros = 0u;
            continue;
        }
        if (rp >= rcap)
            return 0u;
        rbsp[rp++] = b;
        zeros = (b == 0x00u) ? (zeros + 1u) : 0u;
    }
    return rp;
}

static size_t r7p1_build_silicon_like_slice(const struct xring_vpu_hevc_enc_params *p,
                                            bool implicit_override,
                                            bool disable_dbf,
                                            int32_t beta_div2,
                                            int32_t tc_div2,
                                            bool lf_across,
                                            bool truncate_no_cabac,
                                            bool flip_align_zero_bit,
                                            bool clear_stop_bit,
                                            uint8_t *out_nal,
                                            size_t out_cap)
{
    uint8_t *mock_slice = (uint8_t *)calloc(1u, 16384u);
    uint8_t *orig_rbsp = (uint8_t *)calloc(1u, 16384u);
    uint8_t *new_rbsp = (uint8_t *)calloc(1u, 16384u);
    struct xring_vpu_hevc_enc_params mp = *p;
    size_t mock_len = 0u;
    size_t orig_rlen = 0u;
    size_t skip_hdr_bytes;
    size_t cabac_len;
    struct hevc_ut_bw bw;
    size_t new_hdr_bytes;
    size_t pos = 0u;

    if (!mock_slice || !orig_rbsp || !new_rbsp) {
        free(mock_slice);
        free(orig_rbsp);
        free(new_rbsp);
        return 0u;
    }
    mp.qp = 26u;
    if (xring_vpu_hevc_enc_synth_mock_idr_slice(&mp, true, mock_slice, 16384u, &mock_len) != 0 ||
        mock_len < 9u) {
        free(mock_slice);
        free(orig_rbsp);
        free(new_rbsp);
        return 0u;
    }
    orig_rlen = r7p1_unescape_rbsp(mock_slice + 6u, mock_len - 6u, orig_rbsp, 16384u);
    /* Mock synth emits 2-byte aligned header for IDR and 3-byte aligned header for CRA. */
    skip_hdr_bytes = (mp.nal_unit_type == XRING_VPU_HEVC_NAL_IDR_W_RADL ||
                      mp.nal_unit_type == XRING_VPU_HEVC_NAL_IDR_N_LP) ? 2u : 3u;
    if (orig_rlen <= skip_hdr_bytes) {
        free(mock_slice);
        free(orig_rbsp);
        free(new_rbsp);
        return 0u;
    }
    cabac_len = orig_rlen - skip_hdr_bytes;

    hevc_ut_bw_init(&bw, new_rbsp, 16384u);
    hevc_ut_bw_bits(&bw, 1u, 1u); /* first_slice_segment_in_pic_flag */
    hevc_ut_bw_bits(&bw, 0u, 1u); /* no_output_of_prior_pics_flag */
    hevc_ut_bw_ue(&bw, 0u);       /* slice_pic_parameter_set_id */
    hevc_ut_bw_ue(&bw, 2u);       /* slice_type = I */
    if (mp.nal_unit_type != XRING_VPU_HEVC_NAL_IDR_W_RADL &&
        mp.nal_unit_type != XRING_VPU_HEVC_NAL_IDR_N_LP) {
        hevc_ut_bw_bits(&bw, 0u, 4u); /* poc_lsb */
        hevc_ut_bw_bits(&bw, 0u, 1u); /* short_term_ref_pic_set_sps_flag */
        hevc_ut_bw_ue(&bw, 0u);       /* num_negative_pics */
        hevc_ut_bw_ue(&bw, 0u);       /* num_positive_pics */
    }
    if (mp.sao_enable) {
        hevc_ut_bw_bits(&bw, 1u, 1u);
        hevc_ut_bw_bits(&bw, 1u, 1u);
    }
    hevc_ut_bw_se(&bw, 0); /* slice_qp_delta */
    if (!implicit_override)
        hevc_ut_bw_bits(&bw, 1u, 1u); /* explicit deblocking_filter_override_flag=1 */
    hevc_ut_bw_bits(&bw, disable_dbf ? 1u : 0u, 1u);
    if (!disable_dbf) {
        hevc_ut_bw_se(&bw, beta_div2);
        hevc_ut_bw_se(&bw, tc_div2);
    }
    if (mp.sao_enable || !disable_dbf)
        hevc_ut_bw_bits(&bw, lf_across ? 1u : 0u, 1u);
    hevc_ut_bw_trail(&bw);
    new_hdr_bytes = bw.bit_pos >> 3;

    if (clear_stop_bit && new_hdr_bytes >= 2u)
        new_rbsp[new_hdr_bytes - 1u] &= (uint8_t)~0x10u;
    if (flip_align_zero_bit && new_hdr_bytes >= 2u)
        new_rbsp[new_hdr_bytes - 1u] |= 0x01u;

    if (!truncate_no_cabac) {
        memcpy(new_rbsp + new_hdr_bytes, orig_rbsp + skip_hdr_bytes, cabac_len);
        new_hdr_bytes += cabac_len;
    }
    if (out_cap >= 16u + new_hdr_bytes * 2u) {
        pos = hevc_ut_append_nal(out_nal, 0u, mp.nal_unit_type, 0u, 1u,
                                 new_rbsp, new_hdr_bytes, true);
    }

    free(mock_slice);
    free(orig_rbsp);
    free(new_rbsp);
    return pos;
}

static void test_r7p1_vc9000e_hevc_implicit_dbf_loopback(void)
{
    struct {
        uint32_t                        w;
        uint32_t                        h;
        enum xring_vpu_hevc_enc_pix_fmt fmt;
        enum xring_vpu_hevc_enc_hdr_mode hdr;
        uint8_t                         nal_type;
        bool                            sao;
        int32_t                         beta;
        int32_t                         tc;
    } cases[] = {
        { 64u,   64u,   XRING_VPU_HEVC_ENC_FMT_NV12, XRING_VPU_HEVC_HDR_NONE,      XRING_VPU_HEVC_NAL_IDR_W_RADL, false,  0,  0 },
        { 64u,   64u,   XRING_VPU_HEVC_ENC_FMT_P010, XRING_VPU_HEVC_HDR_VIVID_PQ,  XRING_VPU_HEVC_NAL_IDR_W_RADL, false,  0,  0 },
        { 128u,  128u,  XRING_VPU_HEVC_ENC_FMT_P010, XRING_VPU_HEVC_HDR_VIVID_HLG, XRING_VPU_HEVC_NAL_IDR_W_RADL, false,  0,  0 },
        { 854u,  480u,  XRING_VPU_HEVC_ENC_FMT_NV12, XRING_VPU_HEVC_HDR_NONE,      XRING_VPU_HEVC_NAL_IDR_W_RADL, false,  0,  0 },
        { 1920u, 1080u, XRING_VPU_HEVC_ENC_FMT_NV12, XRING_VPU_HEVC_HDR_NONE,      XRING_VPU_HEVC_NAL_IDR_W_RADL, false,  0,  0 },
        { 1920u, 1080u, XRING_VPU_HEVC_ENC_FMT_P010, XRING_VPU_HEVC_HDR_VIVID_PQ,  XRING_VPU_HEVC_NAL_IDR_W_RADL, false,  0,  0 },
        { 1920u, 1082u, XRING_VPU_HEVC_ENC_FMT_P010, XRING_VPU_HEVC_HDR_HDR10_PQ,  XRING_VPU_HEVC_NAL_IDR_W_RADL, false,  0,  0 },
        { 64u,   64u,   XRING_VPU_HEVC_ENC_FMT_NV12, XRING_VPU_HEVC_HDR_NONE,      XRING_VPU_HEVC_NAL_IDR_W_RADL, true,   0,  0 },
        { 64u,   64u,   XRING_VPU_HEVC_ENC_FMT_P010, XRING_VPU_HEVC_HDR_VIVID_PQ,  XRING_VPU_HEVC_NAL_IDR_W_RADL, false, -3,  4 },
        { 128u,  128u,  XRING_VPU_HEVC_ENC_FMT_NV12, XRING_VPU_HEVC_HDR_NONE,      XRING_VPU_HEVC_NAL_CRA_NUT,    false,  0,  0 },
    };
    uint8_t *stream = (uint8_t *)calloc(1u, 32768u);
    uint8_t *slice_nal = (uint8_t *)calloc(1u, 24576u);
    uint8_t hdr[XRING_VPU_HEVC_ENC_MAX_HDR_BYTES];
    size_t idx;

    CHECK(stream != NULL && slice_nal != NULL);
    if (!stream || !slice_nal) {
        free(stream);
        free(slice_nal);
        return;
    }

    /* 1. Positive matrix: self-encoded VPS/SPS/PPS/[SEI 137,144,4] + VC9000E implicit override slice */
    for (idx = 0u; idx < sizeof(cases) / sizeof(cases[0]); idx++) {
        struct xring_vpu_hevc_enc_params p;
        size_t hlen = 0u;
        size_t slen;
        size_t tot;
        struct xring_vpu_hevc_frame fr;
        struct xring_vpu_hevc_stream_inspect si;
        struct xring_vpu_hevc_decode_opts dopts;
        struct xring_vpu_hevc_decode_result dres;
        uint8_t *pix = NULL;
        size_t plen = 0u;

        xring_vpu_hevc_enc_params_default(&p, cases[idx].w, cases[idx].h, 26u, cases[idx].fmt);
        p.hdr_mode = cases[idx].hdr;
        p.nal_unit_type = cases[idx].nal_type;
        p.sao_enable = cases[idx].sao;
        CHECK(xring_vpu_hevc_enc_emit_headers_annexb(&p, hdr, sizeof(hdr), &hlen,
                                                     NULL, NULL, NULL, NULL) == 0);
        slen = r7p1_build_silicon_like_slice(&p, true, false,
                                             cases[idx].beta, cases[idx].tc,
                                             true, false, false, false,
                                             slice_nal, 24576u);
        CHECK(slen > 8u);
        if (cases[idx].nal_type == XRING_VPU_HEVC_NAL_IDR_W_RADL &&
            !cases[idx].sao && cases[idx].beta == 0 && cases[idx].tc == 0) {
            CHECK(slice_nal[4] == 0x26u && slice_nal[5] == 0x01u &&
                  slice_nal[6] == 0xAEu && slice_nal[7] == 0xF0u);
        }
        tot = hlen + slen;
        CHECK(tot <= 32768u);
        memcpy(stream, hdr, hlen);
        memcpy(stream + hlen, slice_nal, slen);

        CHECK(xring_vpu_hevc_parse_frame(stream, tot, &fr) == 0);
        CHECK(fr.sps.display_width == cases[idx].w && fr.sps.display_height == cases[idx].h);
        CHECK(fr.pps.deblocking_filter_override_enabled_flag == 1u);
        CHECK(fr.slice.deblocking_filter_override_flag == 1u);
        CHECK(fr.slice.slice_deblocking_filter_disabled_flag == 0u);
        CHECK(fr.slice.slice_beta_offset_div2 == cases[idx].beta);
        CHECK(fr.slice.slice_tc_offset_div2 == cases[idx].tc);
        CHECK(fr.slice.slice_loop_filter_across_slices_enabled_flag == 1u);

        CHECK(xring_vpu_hevc_inspect_stream(stream, tot, &si) == 0);
        CHECK(si.single_frame_supported && si.reject_errno == 0 && si.vcl_count == 1u);

        memset(&dopts, 0, sizeof(dopts));
        dopts.mock_mode = true;
        dopts.out_fmt = XRING_VPU_HEVC_OUT_AUTO;
        CHECK(xring_vpu_hevc_decode_frame(stream, tot, &dopts, &pix, &plen, &dres) == 0);
        CHECK(pix != NULL && dres.mock_audit_passed && dres.dec_rdy_int);
        CHECK(dres.vcmd_word_count == 820u && dres.status_words[1] == 0x00001100u);
        CHECK(dres.out_width == cases[idx].w && dres.out_height == cases[idx].h);
        if (cases[idx].fmt == XRING_VPU_HEVC_ENC_FMT_P010)
            CHECK(dres.out_fmt == XRING_VPU_HEVC_OUT_P010 && dres.p010_low6_nonzero == 0u);
        else
            CHECK(dres.out_fmt == XRING_VPU_HEVC_OUT_NV12);
        free(pix);
    }

    /* 2. End-to-end encode_idr_frame(--verify-loopback) with injected 0xAE 0xF0 VC9000E slice */
    {
        struct {
            uint32_t w;
            uint32_t h;
            enum xring_vpu_hevc_enc_pix_fmt fmt;
            enum xring_vpu_hevc_enc_hdr_mode hdr;
        } loop_cases[] = {
            { 64u,  64u,  XRING_VPU_HEVC_ENC_FMT_NV12, XRING_VPU_HEVC_HDR_NONE },
            { 64u,  64u,  XRING_VPU_HEVC_ENC_FMT_P010, XRING_VPU_HEVC_HDR_VIVID_PQ },
            { 128u, 128u, XRING_VPU_HEVC_ENC_FMT_P010, XRING_VPU_HEVC_HDR_VIVID_PQ },
        };
        size_t li;

        for (li = 0u; li < sizeof(loop_cases) / sizeof(loop_cases[0]); li++) {
            struct xring_vpu_hevc_mock_venc *mv =
                (struct xring_vpu_hevc_mock_venc *)calloc(1u, sizeof(*mv));
            struct r7p1_venc_wrap_ctx wctx;
            struct xring_vpu_dev_ops wrapped_ops;
            struct xring_vpu_dmabuf_ops dma_ops;
            xring_vpu_read_status_fn st_fn = NULL;
            void *st_ctx = NULL;
            struct xring_vpu_hevc_enc_params p;
            struct xring_vpu_hevc_encode_opts eopts;
            struct xring_vpu_hevc_encode_result *eres =
                (struct xring_vpu_hevc_encode_result *)calloc(1u, sizeof(*eres));
            uint8_t *in_yuv = (uint8_t *)calloc(1u, 128u * 128u * 3u);
            size_t in_len = 0u;
            uint8_t *out_bs = NULL;
            size_t out_len = 0u;

            CHECK(mv != NULL && eres != NULL && in_yuv != NULL);
            if (!mv || !eres || !in_yuv) {
                free(mv); free(eres); free(in_yuv);
                continue;
            }
            CHECK(xring_vpu_hevc_mock_venc_init(mv) == 0);
            memset(&wctx, 0, sizeof(wctx));
            wctx.m = mv;
            xring_vpu_hevc_mock_venc_get_ops(mv, &wctx.orig_ops, &st_fn, &st_ctx, &dma_ops);
            wrapped_ops.open_fn = r7p1_venc_wrap_open;
            wrapped_ops.close_fn = r7p1_venc_wrap_close;
            wrapped_ops.ioctl_fn = r7p1_venc_wrap_ioctl;
            wrapped_ops.read_regbuf_fn = r7p1_venc_wrap_read_reg;
            wrapped_ops.write_cmdbuf_fn = r7p1_venc_wrap_write_cmd;
            wrapped_ops.user_ctx = &wctx;

            CHECK(xring_vpu_hevc_enc_synth_input_pattern(loop_cases[li].w, loop_cases[li].h,
                                                         loop_cases[li].fmt, 17u,
                                                         in_yuv, 128u * 128u * 3u, &in_len) == 0);
            xring_vpu_hevc_enc_params_default(&p, loop_cases[li].w, loop_cases[li].h, 26u,
                                              loop_cases[li].fmt);
            p.hdr_mode = loop_cases[li].hdr;
            memset(&eopts, 0, sizeof(eopts));
            eopts.mock_mode = true;
            eopts.dev_ops = &wrapped_ops;
            eopts.read_status_fn = st_fn;
            eopts.status_ctx = st_ctx;
            eopts.dmabuf_ops = &dma_ops;
            eopts.verify_loopback = true;

            CHECK(xring_vpu_hevc_encode_idr_frame(in_yuv, in_len, &p, &eopts,
                                                  &out_bs, &out_len, eres) == 0);
            CHECK(wctx.patched_calls == 1u);
            CHECK(mv->audit_passed && mv->verified_checks > 0u &&
                  eres->loopback_passed && eres->loopback_rc == 0);
            CHECK(eres->loopback_vdec_swreg1 == 0x00001100u &&
                  eres->loopback_p010_low6_nonzero == 0u);
            CHECK(mv->open_count == mv->close_count && mv->alloc_count == mv->free_count);

            free(out_bs);
            xring_vpu_hevc_mock_venc_destroy(mv);
            free(mv);
            free(eres);
            free(in_yuv);
        }
    }

    /* 3. Negative Fail-Closed matrix: corrupt trailing alignment, missing stop bit,
     *    out-of-range beta/tc, truncated empty CABAC, explicit override_flag=1 pad corruption,
     *    PPS override_enabled=0 pad corruption, and bad SEI EPB all remain -EBADMSG (-74). */
    {
        struct xring_vpu_hevc_enc_params p;
        size_t hlen = 0u;
        size_t slen;
        struct xring_vpu_hevc_frame fr;
        struct xring_vpu_hevc_stream_inspect si;
        struct hevc_ut_custom_cfg cfg;

        xring_vpu_hevc_enc_params_default(&p, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_P010);
        p.hdr_mode = XRING_VPU_HEVC_HDR_VIVID_PQ;
        CHECK(xring_vpu_hevc_enc_emit_headers_annexb(&p, hdr, sizeof(hdr), &hlen,
                                                     NULL, NULL, NULL, NULL) == 0);
        memcpy(stream, hdr, hlen);

        /* 3a) Non-zero trailing alignment bits (0xAE 0xF1 / 0xAE 0xF8) */
        slen = r7p1_build_silicon_like_slice(&p, true, false, 0, 0, true,
                                             false, true, false, slice_nal, 24576u);
        CHECK(slen > 8u && slice_nal[7] == 0xF1u);
        memcpy(stream + hlen, slice_nal, slen);
        CHECK(xring_vpu_hevc_parse_frame(stream, hlen + slen, &fr) == -EBADMSG);
        CHECK(xring_vpu_hevc_inspect_stream(stream, hlen + slen, &si) == 0 &&
              !si.single_frame_supported && si.reject_errno == -EBADMSG);
        stream[hlen + 7u] = 0xF8u;
        CHECK(xring_vpu_hevc_parse_frame(stream, hlen + slen, &fr) == -EBADMSG);

        /* 3b) Missing alignment stop_bit (0xAE 0xE0) */
        slen = r7p1_build_silicon_like_slice(&p, true, false, 0, 0, true,
                                             false, false, true, slice_nal, 24576u);
        CHECK(slen > 8u && slice_nal[7] == 0xE0u);
        memcpy(stream + hlen, slice_nal, slen);
        CHECK(xring_vpu_hevc_parse_frame(stream, hlen + slen, &fr) == -EBADMSG);

        /* 3c) Truncated header with zero CABAC payload bytes */
        slen = r7p1_build_silicon_like_slice(&p, true, false, 0, 0, true,
                                             true, false, false, slice_nal, 24576u);
        CHECK(slen == 8u);
        memcpy(stream + hlen, slice_nal, slen);
        CHECK(xring_vpu_hevc_parse_frame(stream, hlen + slen, &fr) == -EBADMSG);

        /* 3d) Out-of-range slice_beta_offset_div2 / slice_tc_offset_div2 (|v| == 7) */
        slen = r7p1_build_silicon_like_slice(&p, true, false, 7, 0, true,
                                             false, false, false, slice_nal, 24576u);
        memcpy(stream + hlen, slice_nal, slen);
        CHECK(xring_vpu_hevc_parse_frame(stream, hlen + slen, &fr) == -EBADMSG);
        slen = r7p1_build_silicon_like_slice(&p, true, false, 0, -7, true,
                                             false, false, false, slice_nal, 24576u);
        memcpy(stream + hlen, slice_nal, slen);
        CHECK(xring_vpu_hevc_parse_frame(stream, hlen + slen, &fr) == -EBADMSG);

        /* 3e) Explicit deblocking_filter_override_flag=1 with dirty pad bit (must NOT retry) */
        slen = r7p1_build_silicon_like_slice(&p, false, false, 0, 0, true,
                                             false, true, false, slice_nal, 24576u);
        memcpy(stream + hlen, slice_nal, slen);
        CHECK(xring_vpu_hevc_parse_frame(stream, hlen + slen, &fr) == -EBADMSG);

        /* 3f) PPS override_enabled=0 with dirty pad bits (must NOT retry) */
        hevc_ut_cfg_default(&cfg);
        cfg.deblock_ctrl = 1u;
        {
            size_t clen = hevc_ut_build_custom(&cfg, stream);
            CHECK(clen > 20u &&
                  xring_vpu_hevc_parse_frame(stream, clen, &fr) == 0 &&
                  stream[clen - 3u] == 0xE0u);
            /* In hevc_ut_build_custom, PPS override_enabled=0 and slice ends with 2B payload */
            stream[clen - 3u] |= 0x03u;
            CHECK(xring_vpu_hevc_parse_frame(stream, clen, &fr) == -EBADMSG);
        }

        /* 3g) Malformed PREFIX_SEI (NAL 39) EPB must still Fail-Closed */
        {
            static const uint8_t bad_sei_hdr[] = {
                0x00u, 0x00u, 0x00u, 0x01u, 0x4Eu, 0x01u, 0x00u, 0x00u, 0x02u, 0x80u
            };
            slen = r7p1_build_silicon_like_slice(&p, true, false, 0, 0, true,
                                                 false, false, false, slice_nal, 24576u);
            memcpy(stream, hdr, hlen);
            memcpy(stream + hlen, bad_sei_hdr, sizeof(bad_sei_hdr));
            memcpy(stream + hlen + sizeof(bad_sei_hdr), slice_nal, slen);
            CHECK(xring_vpu_hevc_parse_frame(stream, hlen + sizeof(bad_sei_hdr) + slen, &fr) == -EBADMSG);
        }
    }

    free(stream);
    free(slice_nal);
}

struct av1_ut_bw {
    uint8_t *buf;
    size_t   cap;
    size_t   bit_pos;
    bool     overflow;
};

static void av1_ut_bw_init(struct av1_ut_bw *bw, uint8_t *buf, size_t cap)
{
    bw->buf = buf;
    bw->cap = cap;
    bw->bit_pos = 0u;
    bw->overflow = false;
    if (buf && cap > 0u)
        memset(buf, 0, cap);
}

static void av1_ut_put_bits(struct av1_ut_bw *bw, uint32_t val, uint32_t n)
{
    uint32_t i;
    for (i = 0u; i < n; i++) {
        size_t bo = bw->bit_pos >> 3;
        uint32_t sh = 7u - (uint32_t)(bw->bit_pos & 7u);
        if (bo >= bw->cap) {
            bw->overflow = true;
            return;
        }
        if ((val >> (n - 1u - i)) & 1u)
            bw->buf[bo] |= (uint8_t)(1u << sh);
        bw->bit_pos++;
    }
}

static size_t av1_ut_finish_trailing(struct av1_ut_bw *bw)
{
    av1_ut_put_bits(bw, 1u, 1u);
    while ((bw->bit_pos & 7u) != 0u)
        av1_ut_put_bits(bw, 0u, 1u);
    return bw->bit_pos >> 3;
}

static size_t av1_ut_align_byte(struct av1_ut_bw *bw)
{
    while ((bw->bit_pos & 7u) != 0u)
        av1_ut_put_bits(bw, 0u, 1u);
    return bw->bit_pos >> 3;
}

static size_t av1_ut_put_obu(uint8_t *dst, size_t cap, uint8_t obu_type,
                             const uint8_t *pl, size_t pl_len)
{
    size_t pos = 0u;
    uint32_t v = (uint32_t)pl_len;
    if (pos + 2u > cap)
        return 0u;
    dst[pos++] = (uint8_t)((obu_type << 3) | 0x02u);
    do {
        uint8_t b = (uint8_t)(v & 0x7Fu);
        v >>= 7;
        if (v != 0u)
            b |= 0x80u;
        if (pos >= cap)
            return 0u;
        dst[pos++] = b;
    } while (v != 0u);
    if (pos + pl_len > cap)
        return 0u;
    if (pl_len > 0u)
        memcpy(dst + pos, pl, pl_len);
    return pos + pl_len;
}

static size_t av1_ut_build_seq_pl(uint8_t *dst, size_t cap,
                                  uint32_t w, uint32_t h, bool b10,
                                  bool order_hint, bool enable_gm,
                                  bool enable_fgs)
{
    struct av1_ut_bw bw;
    av1_ut_bw_init(&bw, dst, cap);
    av1_ut_put_bits(&bw, 0u, 3u);   /* seq_profile = 0 */
    av1_ut_put_bits(&bw, 0u, 1u);   /* still_picture = 0 */
    av1_ut_put_bits(&bw, 0u, 1u);   /* reduced_still_picture_header = 0 */
    av1_ut_put_bits(&bw, 0u, 1u);   /* timing_info = 0 */
    av1_ut_put_bits(&bw, 0u, 1u);   /* initial_display_delay = 0 */
    av1_ut_put_bits(&bw, 0u, 5u);   /* op_cnt_minus_1 = 0 */
    av1_ut_put_bits(&bw, 0u, 12u);  /* op_idc[0] = 0 */
    av1_ut_put_bits(&bw, 8u, 5u);   /* seq_level_idx[0] = 8 */
    av1_ut_put_bits(&bw, 0u, 1u);   /* seq_tier[0] = 0 */
    av1_ut_put_bits(&bw, 11u, 4u);  /* frame_width_bits_minus_1 = 11 (12 bits) */
    av1_ut_put_bits(&bw, 11u, 4u);  /* frame_height_bits_minus_1 = 11 (12 bits) */
    av1_ut_put_bits(&bw, w - 1u, 12u);
    av1_ut_put_bits(&bw, h - 1u, 12u);
    av1_ut_put_bits(&bw, 0u, 1u);   /* frame_id_numbers_present = 0 */
    av1_ut_put_bits(&bw, 0u, 1u);   /* use_128x128_superblock = 0 */
    av1_ut_put_bits(&bw, 0u, 1u);   /* enable_filter_intra = 0 */
    av1_ut_put_bits(&bw, 0u, 1u);   /* enable_intra_edge_filter = 0 */
    av1_ut_put_bits(&bw, 0u, 1u);   /* enable_interintra = 0 */
    av1_ut_put_bits(&bw, 0u, 1u);   /* enable_masked_compound = 0 */
    av1_ut_put_bits(&bw, enable_gm ? 1u : 0u, 1u); /* enable_warped_motion */
    av1_ut_put_bits(&bw, 0u, 1u);   /* enable_dual_filter = 0 */
    av1_ut_put_bits(&bw, order_hint ? 1u : 0u, 1u); /* enable_order_hint */
    if (order_hint) {
        av1_ut_put_bits(&bw, 0u, 1u); /* enable_jnt_comp = 0 */
        av1_ut_put_bits(&bw, 1u, 1u); /* enable_ref_frame_mvs = 1 */
    }
    av1_ut_put_bits(&bw, 1u, 1u);   /* seq_choose_screen_content_tools = 1 (SELECT) */
    av1_ut_put_bits(&bw, 1u, 1u);   /* seq_choose_integer_mv = 1 (SELECT) */
    if (order_hint)
        av1_ut_put_bits(&bw, 6u, 3u); /* order_hint_bits_minus_1 = 6 (7 bits) */
    av1_ut_put_bits(&bw, 0u, 1u);   /* enable_superres = 0 */
    av1_ut_put_bits(&bw, 0u, 1u);   /* enable_cdef = 0 */
    av1_ut_put_bits(&bw, 0u, 1u);   /* enable_restoration = 0 */
    av1_ut_put_bits(&bw, b10 ? 1u : 0u, 1u); /* high_bitdepth */
    av1_ut_put_bits(&bw, 0u, 1u);   /* mono_chrome = 0 */
    av1_ut_put_bits(&bw, 0u, 1u);   /* color_desc = 0 */
    av1_ut_put_bits(&bw, 0u, 1u);   /* color_range = 0 */
    av1_ut_put_bits(&bw, 0u, 2u);   /* chroma_sample_pos = 0 */
    av1_ut_put_bits(&bw, 0u, 1u);   /* separate_uv_delta_q = 0 */
    av1_ut_put_bits(&bw, enable_fgs ? 1u : 0u, 1u); /* film_grain_params_present */
    return bw.overflow ? 0u : av1_ut_finish_trailing(&bw);
}

/* Build custom AV1 OBU_FRAME payload for 128x128 (2x2 SBs) testing intrabc, 1x1/1x2/2x1/2x2 tiles,
 * lf[0]=32, Film Grain, or Inter + Global Motion + MFMV. */
static size_t av1_ut_build_custom_frame_pl_tiles(uint8_t *dst, size_t cap,
                                                 bool is_inter, bool order_hint,
                                                 uint8_t oh_val, bool intrabc,
                                                 uint8_t tile_cols_log2,
                                                 uint8_t tile_rows_log2,
                                                 uint8_t lf0,
                                                 bool with_gm, bool with_fgs)
{
    struct av1_ut_bw bw;
    size_t fh_len;
    uint32_t tile_bits = (uint32_t)tile_cols_log2 + (uint32_t)tile_rows_log2;
    uint32_t num_tiles = 1u << tile_bits;
    static const uint8_t td_1x1[8] = { 16u, 32u, 48u, 64u, 80u, 96u, 112u, 128u };
    /* 1x2 or 2x1 tiles with tile_size_bytes=1 (sizes 4,4 => 1 prefix byte + 8 payload bytes). */
    static const uint8_t td_2t[9] = { 3u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u };
    /* 2x2 tiles with tile_size_bytes=1 (sizes 4,4,4,4 => 3 prefix bytes + 16 payload bytes). */
    static const uint8_t td_2x2[19] = {
        3u, 1u, 2u, 3u, 4u,
        3u, 5u, 6u, 7u, 8u,
        3u, 9u, 10u, 11u, 12u,
        13u, 14u, 15u, 16u
    };

    av1_ut_bw_init(&bw, dst, cap);
    av1_ut_put_bits(&bw, 0u, 1u);               /* show_existing_frame = 0 */
    av1_ut_put_bits(&bw, is_inter ? 1u : 0u, 2u); /* frame_type */
    av1_ut_put_bits(&bw, 1u, 1u);               /* show_frame = 1 */
    if (is_inter)
        av1_ut_put_bits(&bw, 0u, 1u);           /* error_resilient_mode = 0 */
    av1_ut_put_bits(&bw, 0u, 1u);               /* disable_cdf_update = 0 */
    av1_ut_put_bits(&bw, intrabc ? 1u : 0u, 1u);/* allow_screen_content_tools */
    if (intrabc)
        av1_ut_put_bits(&bw, 1u, 1u);           /* force_integer_mv = 1 */
    av1_ut_put_bits(&bw, 0u, 1u);               /* frame_size_override = 0 */
    if (order_hint)
        av1_ut_put_bits(&bw, oh_val, 7u);       /* order_hint (7 bits) */
    if (is_inter) {
        uint32_t r;
        av1_ut_put_bits(&bw, 0u, 3u);           /* primary_ref_frame = 0 (LAST) */
        av1_ut_put_bits(&bw, 0x02u, 8u);        /* refresh_frame_flags = slot 1 */
        av1_ut_put_bits(&bw, 0u, 1u);           /* frame_refs_short_signaling = 0 */
        for (r = 0u; r < 7u; r++)
            av1_ut_put_bits(&bw, 0u, 3u);       /* ref_frame_idx[0..6] = slot 0 */
        av1_ut_put_bits(&bw, 0u, 1u);           /* render_and_frame_size_diff = 0 */
        av1_ut_put_bits(&bw, 1u, 1u);           /* allow_high_precision_mv = 1 */
        av1_ut_put_bits(&bw, 1u, 1u);           /* is_filter_switchable = 1 */
        av1_ut_put_bits(&bw, 0u, 1u);           /* is_motion_mode_switchable = 0 */
        if (order_hint)
            av1_ut_put_bits(&bw, 1u, 1u);       /* use_ref_frame_mvs = 1 */
    } else {
        av1_ut_put_bits(&bw, 0u, 1u);           /* render_and_frame_size_diff = 0 */
        if (intrabc)
            av1_ut_put_bits(&bw, 1u, 1u);       /* allow_intrabc = 1 */
    }
    av1_ut_put_bits(&bw, 0u, 1u);               /* disable_frame_end_update_cdf = 0 */
    /* tile_info() for 128x128 (2x2 64x64 SBs): max_l2_tc=1, max_l2_tr=1 */
    av1_ut_put_bits(&bw, 1u, 1u);               /* uniform_tile_spacing = 1 */
    av1_ut_put_bits(&bw, tile_cols_log2 ? 1u : 0u, 1u);
    av1_ut_put_bits(&bw, tile_rows_log2 ? 1u : 0u, 1u);
    if (tile_bits > 0u) {
        av1_ut_put_bits(&bw, 1u, tile_bits);    /* context_update_tile_id = 1 */
        av1_ut_put_bits(&bw, 0u, 2u);           /* tile_size_bytes_minus_1 = 0 (1 B) */
    }
    /* quantization_params: base_q_idx=60, no deltas, no qmatrix */
    av1_ut_put_bits(&bw, 60u, 8u);
    av1_ut_put_bits(&bw, 0u, 1u);
    av1_ut_put_bits(&bw, 0u, 1u);
    av1_ut_put_bits(&bw, 0u, 1u);
    av1_ut_put_bits(&bw, 0u, 1u);
    /* segmentation_params: enabled = 0 */
    av1_ut_put_bits(&bw, 0u, 1u);
    /* delta_q_params: present = 0 */
    av1_ut_put_bits(&bw, 0u, 1u);
    /* loop_filter_params */
    if (!intrabc) {
        av1_ut_put_bits(&bw, lf0 & 63u, 6u);
        av1_ut_put_bits(&bw, lf0 & 63u, 6u);
        if (lf0 != 0u) {
            av1_ut_put_bits(&bw, lf0 & 63u, 6u);
            av1_ut_put_bits(&bw, lf0 & 63u, 6u);
        }
        av1_ut_put_bits(&bw, 0u, 3u);           /* sharpness = 0 */
        av1_ut_put_bits(&bw, 0u, 1u);           /* delta_enabled = 0 */
    }
    /* tx_mode: select=1 */
    av1_ut_put_bits(&bw, 1u, 1u);
    if (is_inter) {
        av1_ut_put_bits(&bw, 0u, 1u);           /* reference_select = 0 */
        /* skip_mode_present: disabled because all refs share same slot */
    }
    if (is_inter && with_gm) {
        av1_ut_put_bits(&bw, 0u, 1u);           /* allow_warped_motion = 0 */
    }
    av1_ut_put_bits(&bw, 0u, 1u);               /* reduced_tx_set = 0 */
    if (is_inter) {
        uint32_t r;
        for (r = 0u; r < 7u; r++) {
            if (with_gm && r == 0u) {
                /* Ref LAST: TRANSLATION (is_global=1, is_rot_zoom=0, is_translation=1)
                 * decode_signed_subexp_with_ref(low=-4096, high=4097, r=0):
                 * k=3, mk=0, v=4096 -> subexp_uncentered: 1st bit 0? Let's encode small offset:
                 * simpler: v=0 maps to centered(0)=0 -> 0 -> 1+3 bits = 0000 (0).
                 * Even cleaner: encode 1 for bit0 -> decode_subexp_with_ref for small non-zero!
                 * Actually subexp(n=8193, k=3): if first bit 0, reads 3 bits (0..7).
                 * For recenter_nonneg(r=4096, v=2): v=2 < 2*4096 => even => r + 1 = 4097 -> +1! */
                av1_ut_put_bits(&bw, 1u, 1u);   /* is_global = 1 */
                av1_ut_put_bits(&bw, 0u, 1u);   /* is_rot_zoom = 0 */
                av1_ut_put_bits(&bw, 1u, 1u);   /* is_translation = 1 */
                /* dy: bit=0, val=2 (3 bits) -> +1 << 13 = +8192 */
                av1_ut_put_bits(&bw, 0u, 1u);
                av1_ut_put_bits(&bw, 2u, 3u);
                /* dx: bit=0, val=4 (3 bits) -> +2 << 13 = +16384 */
                av1_ut_put_bits(&bw, 0u, 1u);
                av1_ut_put_bits(&bw, 4u, 3u);
            } else {
                av1_ut_put_bits(&bw, 0u, 1u);   /* is_global = 0 (IDENTITY) */
            }
        }
    }
    if (with_fgs) {
        av1_ut_put_bits(&bw, 1u, 1u);           /* apply_grain = 1 */
        av1_ut_put_bits(&bw, 12345u, 16u);      /* grain_seed */
        if (is_inter)
            av1_ut_put_bits(&bw, 1u, 1u);       /* update_grain = 1 */
        av1_ut_put_bits(&bw, 0u, 4u);           /* num_y_points = 0 */
        av1_ut_put_bits(&bw, 0u, 1u);           /* chroma_scaling_from_luma = 0 */
        av1_ut_put_bits(&bw, 0u, 4u);           /* num_cb_points = 0 */
        av1_ut_put_bits(&bw, 0u, 4u);           /* num_cr_points = 0 */
        av1_ut_put_bits(&bw, 0u, 2u);           /* grain_scaling_minus_8 = 0 */
        av1_ut_put_bits(&bw, 0u, 2u);           /* ar_coeff_lag = 0 */
        av1_ut_put_bits(&bw, 0u, 2u);           /* ar_coeff_shift_minus_6 = 0 */
        av1_ut_put_bits(&bw, 0u, 2u);           /* grain_scale_shift = 0 */
        av1_ut_put_bits(&bw, 0u, 1u);           /* overlap_flag = 0 */
        av1_ut_put_bits(&bw, 0u, 1u);           /* clip_to_restricted_range = 0 */
    }
    if (num_tiles > 1u) {
        /* AV1 Spec 5.11.1 tile_group_obu() inside OBU_FRAME:
         * first byte-align after frame_header, then if NumTiles > 1 read
         * tile_start_and_end_present_flag (1 bit) + byte_alignment()! */
        av1_ut_align_byte(&bw);
        av1_ut_put_bits(&bw, 0u, 1u);           /* tile_start_and_end_present_flag = 0 */
    }
    fh_len = av1_ut_align_byte(&bw);
    if (bw.overflow)
        return 0u;
    if (num_tiles == 4u) {
        if (fh_len + sizeof(td_2x2) > cap)
            return 0u;
        memcpy(dst + fh_len, td_2x2, sizeof(td_2x2));
        return fh_len + sizeof(td_2x2);
    }
    if (num_tiles == 2u) {
        if (fh_len + sizeof(td_2t) > cap)
            return 0u;
        memcpy(dst + fh_len, td_2t, sizeof(td_2t));
        return fh_len + sizeof(td_2t);
    }
    if (fh_len + sizeof(td_1x1) > cap)
        return 0u;
    memcpy(dst + fh_len, td_1x1, sizeof(td_1x1));
    return fh_len + sizeof(td_1x1);
}

static size_t av1_ut_build_custom_frame_pl(uint8_t *dst, size_t cap,
                                           bool is_inter, bool order_hint,
                                           uint8_t oh_val, bool intrabc,
                                           bool tiles_2x2, uint8_t lf0,
                                           bool with_gm, bool with_fgs)
{
    return av1_ut_build_custom_frame_pl_tiles(dst, cap, is_inter, order_hint, oh_val, intrabc,
                                              tiles_2x2 ? 1u : 0u, tiles_2x2 ? 1u : 0u,
                                              lf0, with_gm, with_fgs);
}

static bool av1_ut_is_whitelist_reg(uint32_t idx, bool is_intra, bool intrabc)
{
    switch (idx) {
    case 1u: case 2u: case 3u: case 4u: case 5u: case 6u:
    case 7u: case 8u: case 9u: case 10u: case 11u: case 12u: case 13u:
    case 14u: case 15u: case 16u: case 17u: case 18u: case 19u:
    case 20u: case 21u: case 22u: case 23u: case 24u: case 25u: case 26u: case 27u:
    case 28u: case 29u: case 30u: case 31u: case 32u:
    case 47u: case 48u: case 49u:
    case 51u: case 52u: case 53u: case 55u: case 58u: case 59u:
    case 64u: case 65u:
    case 82u: case 83u:
    case 84u: case 85u: case 88u: case 89u: case 90u: case 91u:
    case 98u: case 99u:
    case 132u: case 133u:
    case 166u: case 167u: case 168u: case 169u:
    case 170u: case 171u: case 172u: case 173u:
    case 174u: case 175u: case 176u: case 177u:
    case 178u: case 179u: case 182u: case 183u:
    case 258u: case 263u: case 264u: case 265u: case 266u:
    case 271u: case 272u:
    case 275u: case 297u: case 298u: case 314u: case 317u: case 318u: case 319u:
    case 353u:
    case 384u: case 385u: case 386u: case 387u: case 388u: case 389u: case 390u:
    case 391u: case 393u: case 394u: case 395u: case 397u: case 398u:
    case 401u: case 402u: case 415u:
        return true;
    case 33u: case 36u:
    case 66u: case 67u: case 100u: case 101u: case 134u: case 135u:
        return (!is_intra || intrabc);
    case 34u: case 35u:
    case 37u: case 38u: case 39u: case 40u: case 41u: case 42u:
    case 43u: case 44u: case 45u: case 46u:
    case 68u: case 69u: case 70u: case 71u: case 72u: case 73u:
    case 74u: case 75u: case 76u: case 77u: case 78u: case 79u:
    case 80u: case 81u:
    case 102u: case 103u: case 104u: case 105u: case 106u: case 107u:
    case 108u: case 109u: case 110u: case 111u: case 112u: case 113u:
    case 136u: case 137u: case 138u: case 139u: case 140u: case 141u:
    case 142u: case 143u: case 144u: case 145u: case 146u: case 147u:
    case 184u: case 185u: case 186u: case 187u: case 188u:
    case 257u: case 262u:
        return !is_intra;
    default:
        return false;
    }
}

struct av1_tsan_arg {
    uint32_t tid;
    bool     ok;
};

static void *av1_tsan_worker(void *arg)
{
    struct av1_tsan_arg *a = (struct av1_tsan_arg *)arg;
    uint8_t kf[256];
    size_t klen = 0u;
    uint32_t iter;
    a->ok = true;
    for (iter = 0u; iter < 6u; iter++) {
        bool b10 = ((a->tid + iter) & 1u) != 0u;
        bool ivf = ((iter & 2u) == 0u);
        uint32_t w = ((iter & 1u) == 0u) ? 64u : 128u;
        uint32_t h = ((iter & 2u) == 0u) ? 64u : 128u;
        struct xring_vpu_av1_decode_opts opts;
        struct xring_vpu_av1_decode_result *res;
        uint8_t *pix = NULL;
        size_t plen = 0u;
        if (xring_vpu_av1_synth_test_keyframe(w, h, b10, ivf, kf, sizeof(kf), &klen) != 0) {
            a->ok = false;
            return NULL;
        }
        res = (struct xring_vpu_av1_decode_result *)calloc(1u, sizeof(*res));
        if (!res) {
            a->ok = false;
            return NULL;
        }
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        if (xring_vpu_av1_decode_frame(kf, klen, &opts, &pix, &plen, res) != 0 ||
            !res->mock_audit_passed ||
            res->dmabufs_allocated != res->dmabufs_freed ||
            res->last_swreg[314] != XRING_VPU_AV1_SWREG314_VAL ||
            res->last_swreg[297] != XRING_VPU_AV1_SWREG297_VAL ||
            (b10 && res->p010_low6_nonzero != 0u)) {
            a->ok = false;
        }
        free(pix);
        free(res);
        if (!a->ok)
            return NULL;
    }
    return NULL;
}

static void test_av1_8_10bit_decode(void)
{
    /* AV1-1: Exact 12,256 B (0x2FE0) IN_PROBTABLE SHA-256 across all 4 q_ctx buckets
     * (0..3), 138 B NDVC SHA-256, and all 4 dummy regions (74 B) strictly zero. */
    {
        uint8_t *prob = (uint8_t *)malloc(XRING_VPU_AV1_PROBTABLE_BYTES);
        uint8_t ndvc[XRING_VPU_AV1_NDVC_BYTES];
        uint8_t dig[32];
        static const uint8_t q_vals[4] = { 0u, 21u, 96u, 170u };
        static const uint8_t exp_q_sha[4][32] = {
            { 0xc9, 0xff, 0xef, 0xdd, 0x56, 0xce, 0x70, 0xe6,
              0x56, 0x6f, 0x14, 0xb9, 0xce, 0xae, 0xdc, 0xdf,
              0xdd, 0x90, 0x69, 0x9b, 0x4a, 0xa4, 0xc0, 0x03,
              0x74, 0xbd, 0xa9, 0x59, 0xf2, 0x1a, 0x87, 0x0b },
            { 0x4e, 0x9c, 0xd1, 0xe3, 0x59, 0xe4, 0x12, 0xf4,
              0x5c, 0x6e, 0x23, 0x93, 0x9a, 0xb2, 0xf0, 0x0f,
              0x26, 0xb9, 0x47, 0xcd, 0x44, 0x49, 0xad, 0x45,
              0xd8, 0x71, 0xf5, 0x37, 0x1b, 0x6a, 0x5c, 0x31 },
            { 0xba, 0xb6, 0x72, 0x61, 0x79, 0xa3, 0xda, 0xc4,
              0x73, 0xfc, 0x7c, 0x13, 0xb3, 0x61, 0x90, 0xb3,
              0x17, 0x95, 0x67, 0x34, 0x48, 0x69, 0xec, 0x7e,
              0x58, 0xaf, 0x11, 0xe0, 0x05, 0x74, 0x01, 0x75 },
            { 0x8e, 0x30, 0x33, 0x78, 0x74, 0x9d, 0x42, 0x9a,
              0xd9, 0x0b, 0x1e, 0x85, 0xc7, 0x47, 0x94, 0xbe,
              0xf7, 0xd0, 0xec, 0x8d, 0xd3, 0x71, 0x54, 0x3f,
              0x82, 0x95, 0x14, 0x3d, 0xf7, 0x0e, 0x1c, 0xfb }
        };
        static const uint8_t exp_ndvc_sha[32] = {
            0x87, 0x93, 0x26, 0x86, 0xf6, 0xbf, 0x43, 0x09,
            0x0a, 0xe6, 0xd9, 0x48, 0x53, 0x93, 0xeb, 0xdf,
            0xf7, 0xac, 0x83, 0x0d, 0x3e, 0x09, 0xb0, 0x5a,
            0x62, 0x4a, 0x7a, 0xd1, 0x42, 0xe4, 0x36, 0x24
        };
        uint32_t q;
        size_t j;
        CHECK(prob != NULL);
        CHECK(xring_vpu_av1_get_q_ctx(0u) == 0u && xring_vpu_av1_get_q_ctx(20u) == 0u);
        CHECK(xring_vpu_av1_get_q_ctx(21u) == 1u && xring_vpu_av1_get_q_ctx(60u) == 1u);
        CHECK(xring_vpu_av1_get_q_ctx(61u) == 2u && xring_vpu_av1_get_q_ctx(120u) == 2u);
        CHECK(xring_vpu_av1_get_q_ctx(121u) == 3u && xring_vpu_av1_get_q_ctx(255u) == 3u);
        CHECK(xring_vpu_av1_fill_default_cdfs(0u, NULL, XRING_VPU_AV1_PROBTABLE_BYTES) == -EINVAL);
        CHECK(xring_vpu_av1_fill_default_cdfs(0u, prob, XRING_VPU_AV1_PROBTABLE_BYTES - 1u) == -ENOSPC);
        CHECK(xring_vpu_av1_fill_default_ndvc(NULL, XRING_VPU_AV1_NDVC_BYTES) == -EINVAL);
        CHECK(xring_vpu_av1_fill_default_ndvc(ndvc, XRING_VPU_AV1_NDVC_BYTES - 1u) == -ENOSPC);
        for (q = 0u; q < 4u; q++) {
            memset(prob, 0xA5, XRING_VPU_AV1_PROBTABLE_BYTES);
            CHECK(xring_vpu_av1_fill_default_cdfs(q_vals[q], prob, XRING_VPU_AV1_PROBTABLE_BYTES) == 0);
            vp9_sha256_bytes(prob, XRING_VPU_AV1_PROBTABLE_BYTES, dig);
            CHECK(memcmp(dig, exp_q_sha[q], 32u) == 0);
            for (j = 0u; j < XRING_VPU_AV1_DUMMY0_BYTES; j++)
                CHECK(prob[XRING_VPU_AV1_DUMMY0_OFF + j] == 0u);
            for (j = 0u; j < XRING_VPU_AV1_DUMMY1_BYTES; j++)
                CHECK(prob[XRING_VPU_AV1_DUMMY1_OFF + j] == 0u);
            for (j = 0u; j < XRING_VPU_AV1_DUMMY2_BYTES; j++)
                CHECK(prob[XRING_VPU_AV1_DUMMY2_OFF + j] == 0u);
            for (j = 0u; j < XRING_VPU_AV1_DUMMY3_BYTES; j++)
                CHECK(prob[XRING_VPU_AV1_DUMMY3_OFF + j] == 0u);
        }
        memset(ndvc, 0x5A, sizeof(ndvc));
        CHECK(xring_vpu_av1_fill_default_ndvc(ndvc, sizeof(ndvc)) == 0);
        vp9_sha256_bytes(ndvc, sizeof(ndvc), dig);
        CHECK(memcmp(dig, exp_ndvc_sha, 32u) == 0);
        /* Verify NDVC equals IN_PROBTABLE + 0x0890..0x091A! */
        CHECK(memcmp(prob + XRING_VPU_AV1_NDVC_OFF, ndvc, XRING_VPU_AV1_NDVC_BYTES) == 0);
        free(prob);
    }

    /* AV1-2: LEB128 boundary checks, IVF header/frame parsing, raw OBU forbidden/TILE_LIST reject. */
    {
        size_t cons = 0u;
        uint32_t val = 0u;
        uint8_t leb_zero[1] = { 0u };
        uint8_t leb_max32[5] = { 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x0Fu };
        uint8_t leb_8b_ok[8] = { 0x81u, 0x80u, 0x80u, 0x80u, 0x80u, 0x80u, 0x80u, 0x00u };
        uint8_t leb_ovf32[5] = { 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x10u };
        uint8_t leb_9b[9] = { 0x80u, 0x80u, 0x80u, 0x80u, 0x80u, 0x80u, 0x80u, 0x80u, 0x00u };
        uint8_t leb_trunc[2] = { 0x80u, 0x81u };
        uint8_t bad_forbid[2] = { 0x8Au, 0x00u };
        uint8_t tile_list[3] = { (uint8_t)((XRING_VPU_AV1_OBU_TILE_LIST << 3) | 2u), 1u, 0u };
        struct xring_vpu_av1_obu_span osp;
        struct xring_vpu_av1_parser_state *pst =
            (struct xring_vpu_av1_parser_state *)calloc(1u, sizeof(*pst));
        struct xring_vpu_av1_frame *fr =
            (struct xring_vpu_av1_frame *)calloc(1u, sizeof(*fr));
        size_t cur = 0u, fc = 0u;
        CHECK(pst && fr);
        CHECK(xring_vpu_av1_read_leb128(leb_zero, sizeof(leb_zero), &cons, &val) == 0 &&
              cons == 1u && val == 0u);
        CHECK(xring_vpu_av1_read_leb128(leb_max32, sizeof(leb_max32), &cons, &val) == 0 &&
              cons == 5u && val == UINT32_MAX);
        CHECK(xring_vpu_av1_read_leb128(leb_8b_ok, sizeof(leb_8b_ok), &cons, &val) == 0 &&
              cons == 8u && val == 1u);
        CHECK(xring_vpu_av1_read_leb128(leb_ovf32, sizeof(leb_ovf32), &cons, &val) == -EBADMSG);
        CHECK(xring_vpu_av1_read_leb128(leb_9b, sizeof(leb_9b), &cons, &val) == -EBADMSG);
        CHECK(xring_vpu_av1_read_leb128(leb_trunc, sizeof(leb_trunc), &cons, &val) == -EBADMSG);
        CHECK(xring_vpu_av1_next_obu(bad_forbid, sizeof(bad_forbid), &cur, &osp) == -EBADMSG);
        xring_vpu_av1_parser_state_init(pst);
        CHECK(xring_vpu_av1_parse_temporal_unit(tile_list, sizeof(tile_list), pst, fr, 1u, &fc) == -ENOTSUP);
        free(fr);
        free(pst);
    }

    /* AV1-3: Full Golden 768-reg & layout verification (8-bit NV12, 10-bit P010, cut_8bits,
     * 8-bit->P010 -ENOTSUP, non-aligned 854x480, 4096x2160, exact #296 scalar constants). */
    {
        uint8_t kf8[256], kf10[256], kf854[256];
        size_t l8 = 0u, l10 = 0u, l854 = 0u;
        struct xring_vpu_av1_decode_opts opts;
        struct xring_vpu_av1_decode_result *res =
            (struct xring_vpu_av1_decode_result *)calloc(1u, sizeof(*res));
        uint8_t *pix = NULL;
        size_t plen = 0u;
        enum xring_vpu_av1_out_fmt rfmt = XRING_VPU_AV1_OUT_AUTO;
        bool cut8 = false;
        CHECK(res != NULL);
        CHECK(xring_vpu_av1_resolve_out_fmt(8u, XRING_VPU_AV1_OUT_P010, &rfmt, &cut8) == -ENOTSUP);
        CHECK(xring_vpu_av1_resolve_out_fmt(10u, XRING_VPU_AV1_OUT_NV12, &rfmt, &cut8) == 0 &&
              rfmt == XRING_VPU_AV1_OUT_NV12 && cut8);
        CHECK(xring_vpu_av1_synth_test_keyframe(64u, 64u, false, true, kf8, sizeof(kf8), &l8) == 0);
        CHECK(xring_vpu_av1_synth_test_keyframe(64u, 64u, true, true, kf10, sizeof(kf10), &l10) == 0);
        CHECK(xring_vpu_av1_synth_test_keyframe(854u, 480u, false, false, kf854, sizeof(kf854), &l854) == 0);

        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        CHECK(xring_vpu_av1_decode_frame(kf8, l8, &opts, &pix, &plen, res) == 0);
        CHECK(res->mock_audit_passed && res->mock_verified_regs == XRING_VPU_AV1_SWREG_COUNT);
        CHECK(res->out_fmt == XRING_VPU_AV1_OUT_NV12 && plen == 6144u);
        CHECK(res->dmabufs_allocated == res->dmabufs_freed);
        CHECK(res->last_swreg[2] == XRING_VPU_AV1_SWREG2_VAL);
        /* R7 AV1 OS4 parity locks: swreg[266]=0x40000000 (OS4 Av1DecSetInfo 0x8b954 -> 0x95f88),
         * swreg[3][6]=1 (OS4 DWLPrepareCmds 0x57ea4) & [3]=1, swreg[10][0]=1 even on 1x1
         * (OS4 Av1DecInit 0x84314 -> 0x00020401), swreg[5][0]=0 and swreg[9][13:5]=0 on regular
         * intra frames (OS4 Av1AsicInit 0x8f3dc memset 0 + Av1AsicInitPicture 0x93768 skip),
         * swreg[5][3]=0 (raw bitstream force_integer_mv), swreg[8][16]=1 (strictly is_intra),
         * swreg[11][29:27]=4, and all 6 filter aux pairs bound unconditionally by default. */
        CHECK(res->last_swreg[3] == 0x8800514Cu);
        CHECK((res->last_swreg[5] & 1u) == 0u);
        CHECK((res->last_swreg[5] & (1u << 3)) == 0u);
        CHECK((res->last_swreg[8] & (1u << 16)) != 0u);
        CHECK((res->last_swreg[9] & XRING_VPU_AV1_SWREG9_MF_NONE_MASK) == 0u);
        /* R7: 1x1 frame defaults tile_transpose=1 (0x00020401, OS4 Av1DecInit 0x84314) */
        CHECK(res->last_swreg[10] == 0x00020401u);
        CHECK(((res->last_swreg[11] >> 30) & 0x3u) == 3u);
        CHECK(((res->last_swreg[11] >> 27) & 0x7u) == XRING_VPU_AV1_HW_TX_SELECT);
        CHECK(XRING_VPU_AV1_HW_TX_LARGEST == 3u && XRING_VPU_AV1_HW_TX_SELECT == 4u);
        CHECK((res->last_swreg[8] & 0xFFu) == 0x00u);
        CHECK(res->last_swreg[19] == XRING_VPU_AV1_SWREG19_LR_DISABLED);
        CHECK(res->last_swreg[31] == XRING_VPU_AV1_SWREG31_SKIP_REF0_MIN);
        CHECK(res->last_swreg[32] == XRING_VPU_AV1_SWREG32_SKIP_REF1_MIN);
        CHECK(res->last_swreg[47] == XRING_VPU_AV1_SWREG47_QM_OFF);
        CHECK(res->last_swreg[48] == XRING_VPU_AV1_SWREG48_QM_OFF);
        CHECK(res->last_swreg[49] == XRING_VPU_AV1_SWREG49_QM_OFF);
        CHECK(res->last_swreg[51] == XRING_VPU_AV1_SWREG51_SR_OFF);
        CHECK(res->last_swreg[55] == XRING_VPU_AV1_SWREG55_VAL);
        CHECK(res->last_swreg[58] == XRING_VPU_AV1_SWREG58_VAL);
        CHECK(res->last_swreg[265] == XRING_VPU_AV1_SWREG265_VAL);
        CHECK(res->last_swreg[266] == 0x40000000u);
        CHECK(res->last_swreg[275] == XRING_VPU_AV1_SWREG275_VAL);
        CHECK(res->last_swreg[297] == XRING_VPU_AV1_SWREG297_VAL);
        CHECK(res->last_swreg[298] == XRING_VPU_AV1_SWREG298_SR_OFF);
        CHECK(res->last_swreg[314] == XRING_VPU_AV1_SWREG314_VAL);
        CHECK(res->last_swreg[317] == XRING_VPU_AV1_SWREG317_NORMAL);
        CHECK(res->last_swreg[353] == XRING_VPU_AV1_SWREG353_PP0_EN);
        CHECK(res->last_swreg[384] == XRING_VPU_AV1_PP0_SWREG384_NV12);
        /* R6 A-2: all 6 filter aux pairs bound unconditionally by default even on 1-col
         * (OS4 Av1AsicInitPicture 0x95b80..0x966ac + passing VP9 SMMU guard); swreg[94/95]=0 on apply_grain=0. */
        CHECK(res->last_swreg[94] == 0u && res->last_swreg[95] == 0u);
        CHECK((res->last_swreg[84] != 0u || res->last_swreg[85] != 0u) &&
              (res->last_swreg[88] != 0u || res->last_swreg[89] != 0u) &&
              (res->last_swreg[90] != 0u || res->last_swreg[91] != 0u) &&
              (res->last_swreg[178] != 0u || res->last_swreg[179] != 0u) &&
              (res->last_swreg[182] != 0u || res->last_swreg[183] != 0u) &&
              (res->last_swreg[271] != 0u || res->last_swreg[272] != 0u));
        free(pix); pix = NULL;

        /* 8-bit -> P010 Fail-Closed */
        opts.out_fmt = XRING_VPU_AV1_OUT_P010;
        CHECK(xring_vpu_av1_decode_frame(kf8, l8, &opts, &pix, &plen, res) == -ENOTSUP);
        CHECK(pix == NULL && res->dmabufs_allocated == res->dmabufs_freed);

        /* 10-bit -> P010LE (low6==0) + cut_8bits NV12 */
        opts.out_fmt = XRING_VPU_AV1_OUT_AUTO;
        CHECK(xring_vpu_av1_decode_frame(kf10, l10, &opts, &pix, &plen, res) == 0);
        CHECK(res->out_fmt == XRING_VPU_AV1_OUT_P010 && !res->cut_8bits && plen == 12288u);
        CHECK(res->p010_low6_nonzero == 0u);
        CHECK((res->last_swreg[8] & 0xFFu) == 0xA0u);
        CHECK(res->last_swreg[384] == XRING_VPU_AV1_PP0_SWREG384_P010);
        free(pix); pix = NULL;

        opts.out_fmt = XRING_VPU_AV1_OUT_NV12;
        CHECK(xring_vpu_av1_decode_frame(kf10, l10, &opts, &pix, &plen, res) == 0);
        CHECK(res->out_fmt == XRING_VPU_AV1_OUT_NV12 && res->cut_8bits && plen == 6144u);
        CHECK(res->last_swreg[384] == XRING_VPU_AV1_PP0_SWREG384_NV12);
        free(pix); pix = NULL;

        /* Non-64/non-8 aligned 854x480 raw OBU */
        opts.out_fmt = XRING_VPU_AV1_OUT_AUTO;
        CHECK(xring_vpu_av1_decode_frame(kf854, l854, &opts, &pix, &plen, res) == 0);
        CHECK(res->container == XRING_VPU_AV1_CONTAINER_RAW);
        CHECK(res->out_width == 854u && res->out_height == 480u);
        CHECK(res->last_frame.coded_width == 856u && res->last_frame.coded_height == 480u);
        CHECK(plen == (size_t)854u * 480u * 3u / 2u);
        free(pix); pix = NULL;
        free(res);
    }

    /* AV1-4: ALL non-whitelist swreg[2..767] single-register mutation rejections + lockstep &
     * buffer-integrity rejections (swreg314=0x40, swreg297=0x406000, dirty dummy, dirty tile_info,
     * OOB tile_info, dirty global_model on intra, dirty DMV head, dirty multicore_sync). */
    {
        struct xring_vpu_av1_mock_vdec *m =
            (struct xring_vpu_av1_mock_vdec *)calloc(1u, sizeof(*m));
        struct xring_vpu_av1_parser_state *pst =
            (struct xring_vpu_av1_parser_state *)calloc(1u, sizeof(*pst));
        struct xring_vpu_av1_frame *fr =
            (struct xring_vpu_av1_frame *)calloc(1u, sizeof(*fr));
        struct xring_vpu_av1_reg_image *rimg =
            (struct xring_vpu_av1_reg_image *)calloc(1u, sizeof(*rimg));
        struct xring_vpu_dev_ops dops;
        struct xring_vpu_dmabuf_ops dma;
        xring_vpu_read_status_fn st_fn = NULL;
        void *st_ctx = NULL;
        void *dh = NULL;
        struct xring_vpu_dmabuf b_st, b_ry, b_rc, b_dmv, b_pin, b_pout, b_ti;
        struct xring_vpu_dmabuf b_gm, b_fg, b_sy, b_fc, b_fp, b_lan, b_py, b_pc;
        struct xring_vpu_av1_hw_bufs hb;
        struct xring_vpu_vcmd_exchange_param ex;
        uint32_t vcmd[XRING_VPU_AV1_VCMD_WORDS];
        uint8_t kf[256];
        size_t klen = 0u, fc = 0u, vcnt = 0u;
        int mfd;
        uint16_t rid;
        uint32_t i;
        CHECK(m && pst && fr && rimg);
        CHECK(xring_vpu_av1_mock_vdec_init(m) == 0);
        xring_vpu_av1_mock_vdec_get_ops(m, &dops, &st_fn, &st_ctx, &dma);
        mfd = dops.open_fn(dops.user_ctx, "/dev/xring_vdec");
        CHECK(mfd >= 0);
        CHECK(dma.open_ctx_fn(dma.user_ctx, NULL, NULL, &dh) == 0);
        CHECK(xring_vpu_av1_synth_test_keyframe(64u, 64u, false, false, kf, sizeof(kf), &klen) == 0);
        xring_vpu_av1_parser_state_init(pst);
        CHECK(xring_vpu_av1_parse_temporal_unit(kf, klen, pst, fr, 1u, &fc) == 0 && fc == 1u);

        CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 4096u, 2u, &b_st) == 0);
        CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 4096u, 2u, &b_ry) == 0);
        CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 4096u, 2u, &b_rc) == 0);
        CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 4096u, 2u, &b_dmv) == 0);
        CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 16384u, 2u, &b_pin) == 0);
        CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 16384u, 2u, &b_pout) == 0);
        CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 4096u, 2u, &b_ti) == 0);
        CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 4096u, 2u, &b_gm) == 0);
        CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 16384u, 2u, &b_fg) == 0);
        CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, XRING_VPU_AV1_MULTICORE_SYNC_BYTES, 2u, &b_sy) == 0);
        CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 4096u, 2u, &b_fc) == 0);
        CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 20480u, 2u, &b_fp) == 0);
        CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 4096u, 2u, &b_lan) == 0);
        CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 4096u, 2u, &b_py) == 0);
        CHECK(dma.alloc_and_map_fn(dma.user_ctx, dh, 4096u, 2u, &b_pc) == 0);

        memcpy(b_st.cpu_va, kf, klen);
        memcpy(b_pin.cpu_va, fr->prob_tbl, XRING_VPU_AV1_PROBTABLE_BYTES);
        CHECK(xring_vpu_av1_fill_tile_info(fr, false, klen - fr->tile_group_base_off,
                                           (uint8_t *)b_ti.cpu_va, b_ti.size) == 0);
        CHECK(xring_vpu_av1_fill_global_model(fr, (uint8_t *)b_gm.cpu_va, b_gm.size) == 0);
        /* Verify OS4 7x identity affine in IN_AV1GLOBAL_MODEL on intra keyframe. */
        for (i = 0u; i < XRING_VPU_AV1_REFS_PER_FRAME; i++) {
            const uint8_t *ge = (const uint8_t *)b_gm.cpu_va + (size_t)i * XRING_VPU_AV1_GLOBAL_MODEL_ENTRY_B;
            CHECK(rd_le32(ge + 0u) == 0u && rd_le32(ge + 4u) == 0u &&
                  rd_le32(ge + 8u) == 0u && rd_le32(ge + 12u) == 0x00010000u &&
                  rd_le32(ge + 16u) == 0u && rd_le32(ge + 20u) == 0x00010000u &&
                  rd_le32(ge + 24u) == 0u && rd_le32(ge + 28u) == 0u);
        }

        memset(&hb, 0, sizeof(hb));
        hb.out_fmt = XRING_VPU_AV1_OUT_NV12;
        hb.stream_buf_iova = b_st.iova; hb.stream_buf_size = b_st.size; hb.stream_data_len = klen;
        hb.recon_y_iova = b_ry.iova; hb.recon_y_bytes = b_ry.size;
        hb.recon_c_iova = b_rc.iova; hb.recon_c_bytes = b_rc.size;
        hb.dmv_base_iova = b_dmv.iova; hb.dmv_bytes = b_dmv.size;
        hb.prob_in_iova = b_pin.iova; hb.prob_in_bytes = b_pin.size;
        hb.prob_out_iova = b_pout.iova; hb.prob_out_bytes = b_pout.size;
        hb.tile_info_iova = b_ti.iova; hb.tile_info_bytes = b_ti.size;
        hb.global_model_iova = b_gm.iova; hb.global_model_bytes = b_gm.size;
        hb.multicore_sync_iova = b_sy.iova; hb.multicore_sync_bytes = b_sy.size;
        hb.pp0_lanczos_iova = b_lan.iova; hb.pp0_lanczos_bytes = b_lan.size;
        hb.pp0_y_iova = b_py.iova; hb.pp0_y_bytes = b_py.size;
        hb.pp0_c_iova = b_pc.iova; hb.pp0_c_bytes = b_pc.size;
        hb.pp0_ystride = 64u; hb.pp0_cstride = 64u;
        /* Non-zero film_grain_iova/bytes on apply_grain=0 MUST reject;
         * R6 A-2 default 1-col REQUIRES filter_ctrl/pool non-zero (matching Av1AsicInitPicture & VP9 guard),
         * while opt-in ab_zero_single_tile_aux requires filter_ctrl/pool 0. */
        hb.film_grain_iova = b_fg.iova; hb.film_grain_bytes = b_fg.size;
        CHECK(xring_vpu_av1_build_frame_regs(fr, &hb, rimg) == -EINVAL);
        hb.film_grain_iova = 0u; hb.film_grain_bytes = b_fg.size;
        CHECK(xring_vpu_av1_build_frame_regs(fr, &hb, rimg) == -EINVAL);
        hb.film_grain_iova = 0u; hb.film_grain_bytes = 0u;
        /* Missing filter_ctrl/pool on default 1-col MUST reject! */
        CHECK(xring_vpu_av1_build_frame_regs(fr, &hb, rimg) == -EINVAL);
        /* Opt-in ab_zero_single_tile_aux rejects non-zero filter_ctrl/pool iova OR bytes, succeeds with 0 */
        hb.ab.ab_zero_single_tile_aux = true;
        hb.filter_ctrl_iova = b_fc.iova; hb.filter_ctrl_bytes = b_fc.size;
        hb.filter_pool_iova = b_fp.iova; hb.filter_pool_bytes = b_fp.size;
        CHECK(xring_vpu_av1_build_frame_regs(fr, &hb, rimg) == -EINVAL);
        hb.filter_ctrl_iova = 0u; hb.filter_pool_iova = 0u;
        CHECK(xring_vpu_av1_build_frame_regs(fr, &hb, rimg) == -EINVAL);
        hb.filter_ctrl_bytes = 0u; hb.filter_pool_bytes = 0u;
        CHECK(xring_vpu_av1_build_frame_regs(fr, &hb, rimg) == 0);
        CHECK(rimg->swreg[84] == 0u && rimg->swreg[85] == 0u &&
              rimg->swreg[88] == 0u && rimg->swreg[89] == 0u &&
              rimg->swreg[90] == 0u && rimg->swreg[91] == 0u &&
              rimg->swreg[178] == 0u && rimg->swreg[179] == 0u &&
              rimg->swreg[182] == 0u && rimg->swreg[183] == 0u &&
              rimg->swreg[271] == 0u && rimg->swreg[272] == 0u);
        /* Restore default R7 1-col 6-pair filter aux binding + swreg[10]=0x00020401 for full Mock audit. */
        hb.ab.ab_zero_single_tile_aux = false;
        hb.filter_ctrl_iova = b_fc.iova; hb.filter_ctrl_bytes = b_fc.size;
        hb.filter_pool_iova = b_fp.iova; hb.filter_pool_bytes = b_fp.size;
        CHECK(xring_vpu_av1_build_frame_regs(fr, &hb, rimg) == 0);
        CHECK(rimg->swreg[10] == 0x00020401u);
        CHECK(rimg->swreg[94] == 0u && rimg->swreg[95] == 0u);
        CHECK((rimg->swreg[84] != 0u || rimg->swreg[85] != 0u) &&
              (rimg->swreg[88] != 0u || rimg->swreg[89] != 0u) &&
              (rimg->swreg[90] != 0u || rimg->swreg[91] != 0u) &&
              (rimg->swreg[178] != 0u || rimg->swreg[179] != 0u) &&
              (rimg->swreg[182] != 0u || rimg->swreg[183] != 0u) &&
              (rimg->swreg[271] != 0u || rimg->swreg[272] != 0u));

        memset(&ex, 0, sizeof(ex));
        CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_RESERVE_CMDBUF, &ex) == 0);
        CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                       UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
        CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
        CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) == 0);
        CHECK(m->last_audit_passed);

        /* Mutate key scalar invariants: swreg314=0x40, swreg297=0x406000, swreg317=0x188 on non-intrabc */
        {
            uint32_t saved = rimg->swreg[314];
            rimg->swreg[314] = 0x40u;
            CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                           UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
            CHECK(!m->last_audit_passed);
            rimg->swreg[314] = saved;

            saved = rimg->swreg[297];
            rimg->swreg[297] = 0x00406000u;
            CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                           UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
            CHECK(!m->last_audit_passed);
            rimg->swreg[297] = saved;

            saved = rimg->swreg[317];
            rimg->swreg[317] = XRING_VPU_AV1_SWREG317_INTRABC;
            CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                           UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
            CHECK(!m->last_audit_passed);
            rimg->swreg[317] = saved;

            /* R7 AV1 OS4 parity negative mutations: regressed swreg[266]=0 / 1,
             * swreg[3][6]=0 without opt-in, swreg[3][3]=0, swreg[5][0]=1 on regular intra,
             * swreg[9][13:5]=0x3FE0 on regular intra, swreg[11] tx_mode=1/2,
             * swreg[12][18:16] or swreg[13][8:3] non-zero on intra -> ALL MUST REJECT! */
            saved = rimg->swreg[266];
            rimg->swreg[266] = 0x00000000u;
            CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                           UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
            CHECK(!m->last_audit_passed);
            rimg->swreg[266] = 1u;
            CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                           UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
            CHECK(!m->last_audit_passed);
            rimg->swreg[266] = saved;

            saved = rimg->swreg[3];
            rimg->swreg[3] = saved & ~(1u << 6);
            CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                           UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
            CHECK(!m->last_audit_passed);
            rimg->swreg[3] = saved & ~XRING_VPU_AV1_SWREG3_BIT3_NO_INTRABC;
            CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                           UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
            CHECK(!m->last_audit_passed);
            rimg->swreg[3] = saved;

            saved = rimg->swreg[5];
            rimg->swreg[5] = saved | 1u;
            CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                           UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
            CHECK(!m->last_audit_passed);
            rimg->swreg[5] = saved;

            saved = rimg->swreg[9];
            rimg->swreg[9] = saved | XRING_VPU_AV1_SWREG9_MF_NONE_MASK;
            CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                           UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
            CHECK(!m->last_audit_passed);
            rimg->swreg[9] = saved;

            saved = rimg->swreg[11];
            rimg->swreg[11] = (saved & ~(0x7u << 27)) | (2u << 27);
            CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                           UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
            CHECK(!m->last_audit_passed);
            rimg->swreg[11] = (saved & ~(0x7u << 27)) | (1u << 27);
            CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                           UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
            CHECK(!m->last_audit_passed);
            rimg->swreg[11] = saved;

            /* R7 negative mutations: 1x1 swreg[10][0]=0 without opt-in,
             * 1x1 swreg[11][31:30]=0 without opt-in, intra swreg[12][18:16]/swreg[13][8:3] non-zero,
             * and zeroed 1x1 filter_ctrl without zero-aux -> ALL REJECT! */
            saved = rimg->swreg[10];
            rimg->swreg[10] = saved & ~1u;
            CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                           UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
            CHECK(!m->last_audit_passed);
            rimg->swreg[10] = saved;

            saved = rimg->swreg[12];
            rimg->swreg[12] = saved | (1u << 16);
            CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                           UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
            CHECK(!m->last_audit_passed);
            rimg->swreg[12] = saved;

            saved = rimg->swreg[13];
            rimg->swreg[13] = saved | (1u << 3);
            CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                           UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
            CHECK(!m->last_audit_passed);
            rimg->swreg[13] = saved;

            saved = rimg->swreg[11];
            rimg->swreg[11] = saved & ~(0x3u << 30);
            CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                           UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
            CHECK(!m->last_audit_passed);
            rimg->swreg[11] = saved;

            {
                uint32_t s182 = rimg->swreg[182], s183 = rimg->swreg[183];
                rimg->swreg[182] = 0u;
                rimg->swreg[183] = 0u;
                CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                               UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
                CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
                CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
                CHECK(!m->last_audit_passed);
                rimg->swreg[182] = s182;
                rimg->swreg[183] = s183;
            }

            /* Explicit Mock VDEC rejection of non-zero swreg[94/95] on apply_grain=0 (OS4 Av1AsicSetFGS). */
            rimg->swreg[94] = (uint32_t)(b_fg.iova >> 32);
            rimg->swreg[95] = (uint32_t)(b_fg.iova & 0xFFFFFFFFu);
            CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                           UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
            CHECK(!m->last_audit_passed);
            rimg->swreg[94] = 0u;
            rimg->swreg[95] = 0u;

            /* Restore clean VCMD before buffer-content negative mutations */
            CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                           UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
        }

        /* Buffer-content mutations: dirty 74 B dummy hole, dirty trailing tile_info, OOB tile_info,
         * non-zero global_model on intra, dirty DMV 64 B head, dirty multicore_sync. */
        ((uint8_t *)b_pin.cpu_va)[XRING_VPU_AV1_DUMMY1_OFF + 3u] = 1u;
        CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0 && !m->last_audit_passed);
        ((uint8_t *)b_pin.cpu_va)[XRING_VPU_AV1_DUMMY1_OFF + 3u] = 0u;

        ((uint8_t *)b_ti.cpu_va)[16u] = 1u; /* trailing slot 1 dirty */
        CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0 && !m->last_audit_passed);
        ((uint8_t *)b_ti.cpu_va)[16u] = 0u;

        /* Old buggy all-zero intra global_model AND corrupted identity entry MUST both reject! */
        memset(b_gm.cpu_va, 0, XRING_VPU_AV1_GLOBAL_MODEL_BYTES);
        CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0 && !m->last_audit_passed);
        CHECK(xring_vpu_av1_fill_global_model(fr, (uint8_t *)b_gm.cpu_va, b_gm.size) == 0);
        ((uint8_t *)b_gm.cpu_va)[0] = 1u; /* intra global_model non-identity word */
        CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0 && !m->last_audit_passed);
        ((uint8_t *)b_gm.cpu_va)[0] = 0u;

        ((uint8_t *)b_dmv.cpu_va)[15u] = 1u; /* DMV 64 B head dirty */
        CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0 && !m->last_audit_passed);
        ((uint8_t *)b_dmv.cpu_va)[15u] = 0u;

        ((uint8_t *)b_sy.cpu_va)[8u] = 1u; /* multicore_sync dirty */
        CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0 && !m->last_audit_passed);
        ((uint8_t *)b_sy.cpu_va)[8u] = 0u;

        /* Mutate EVERY single non-whitelist swreg[2..767] -> MUST be rejected! */
        for (i = 2u; i < XRING_VPU_AV1_SWREG_COUNT; i++) {
            if (av1_ut_is_whitelist_reg(i, true, false))
                continue;
            rimg->swreg[i] = 1u;
            CHECK(xring_vpu_av1_build_vcmd(rimg, XRING_VPU_VDEC_AXIFE_OFF, XRING_VPU_VDEC_MAIN_OFF,
                                           UINT64_C(0x180000000), vcmd, XRING_VPU_AV1_VCMD_WORDS, &vcnt) == 0);
            CHECK(dops.write_cmdbuf_fn(dops.user_ctx, mfd, ex.cmdbuf_id, vcmd, vcnt) == 0);
            CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex) != 0);
            CHECK(!m->last_audit_passed);
            rimg->swreg[i] = 0u;
        }

        rid = ex.cmdbuf_id;
        CHECK(dops.ioctl_fn(dops.user_ctx, mfd, XRING_VPU_IOC_RELEASE_CMDBUF, &rid) == 0);
        CHECK(dops.close_fn(dops.user_ctx, mfd) == 0);
        dma.unmap_and_free_fn(dma.user_ctx, dh, &b_pc);
        dma.unmap_and_free_fn(dma.user_ctx, dh, &b_py);
        dma.unmap_and_free_fn(dma.user_ctx, dh, &b_lan);
        dma.unmap_and_free_fn(dma.user_ctx, dh, &b_fp);
        dma.unmap_and_free_fn(dma.user_ctx, dh, &b_fc);
        dma.unmap_and_free_fn(dma.user_ctx, dh, &b_sy);
        dma.unmap_and_free_fn(dma.user_ctx, dh, &b_fg);
        dma.unmap_and_free_fn(dma.user_ctx, dh, &b_gm);
        dma.unmap_and_free_fn(dma.user_ctx, dh, &b_ti);
        dma.unmap_and_free_fn(dma.user_ctx, dh, &b_pout);
        dma.unmap_and_free_fn(dma.user_ctx, dh, &b_pin);
        dma.unmap_and_free_fn(dma.user_ctx, dh, &b_dmv);
        dma.unmap_and_free_fn(dma.user_ctx, dh, &b_rc);
        dma.unmap_and_free_fn(dma.user_ctx, dh, &b_ry);
        dma.unmap_and_free_fn(dma.user_ctx, dh, &b_st);
        dma.close_ctx_fn(dma.user_ctx, dh);
        xring_vpu_av1_mock_vdec_destroy(m);
        free(rimg); free(fr); free(pst); free(m);
    }

    /* AV1-5 & AV1-6 & AV1-8: allow_intrabc=1, lf[0]=32 (ab_lf_gt32_strict), 2x2 multi-tile
     * transpose + context_update_tile_id + ab_low_latency_tile_order + ab_swreg353_bit0_zero +
     * default OS4 0 vs opt-in ab_bind_single_tile_aux_guards, and Film Grain Fail-Closed vs opt-in passthrough. */
    {
        uint8_t seq_pl[64], frm_pl[128], tu[320];
        size_t slen, flen, tpos;
        struct xring_vpu_av1_decode_opts opts;
        struct xring_vpu_av1_decode_result *res =
            (struct xring_vpu_av1_decode_result *)calloc(1u, sizeof(*res));
        uint8_t *pix = NULL;
        size_t plen = 0u;
        CHECK(res != NULL);

        /* 1) allow_intrabc=1 -> swreg[317]=0x188, swreg[3][3]=0, swreg[3][6]=0,
         * swreg[5][0]=1, swreg[5][3]=1, swreg[8][16]=1, swreg[266]=0, ref0==cur */
        slen = av1_ut_build_seq_pl(seq_pl, sizeof(seq_pl), 128u, 128u, false, false, false, false);
        flen = av1_ut_build_custom_frame_pl(frm_pl, sizeof(frm_pl), false, false, 0u,
                                            true, false, 0u, false, false);
        CHECK(slen > 0u && flen > 0u);
        tpos = 0u;
        tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_TEMPORAL_DELIMITER, NULL, 0u);
        tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_SEQUENCE_HEADER, seq_pl, slen);
        tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_FRAME, frm_pl, flen);
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        opts.ab.ab_swreg353_bit0_zero = true;
        CHECK(xring_vpu_av1_decode_frame(tu, tpos, &opts, &pix, &plen, res) == 0);
        CHECK(res->mock_audit_passed && res->last_frame.allow_intrabc == 1u);
        CHECK(res->last_swreg[317] == XRING_VPU_AV1_SWREG317_INTRABC);
        CHECK((res->last_swreg[3] & XRING_VPU_AV1_SWREG3_BIT3_NO_INTRABC) == 0u);
        CHECK((res->last_swreg[3] & (1u << 6)) == (1u << 6));
        CHECK((res->last_swreg[5] & 1u) == 1u);
        CHECK((res->last_swreg[5] & (1u << 3)) != 0u);
        CHECK((res->last_swreg[8] & (1u << 16)) != 0u);
        CHECK((res->last_swreg[9] & XRING_VPU_AV1_SWREG9_MF_NONE_MASK) == XRING_VPU_AV1_SWREG9_MF_NONE_MASK);
        CHECK(res->last_swreg[266] == 0x40000000u);
        CHECK((res->last_swreg[4] & 0x1Fu) == 1u);
        CHECK(res->last_swreg[66] == res->last_swreg[64] && res->last_swreg[67] == res->last_swreg[65]);
        CHECK(res->last_swreg[353] == XRING_VPU_AV1_SWREG353_PP0_ALT);
        CHECK(res->last_swreg[10] == 0x00020401u);
        CHECK(res->last_swreg[94] == 0u && res->last_swreg[95] == 0u);
        CHECK((res->last_swreg[84] != 0u || res->last_swreg[85] != 0u) &&
              (res->last_swreg[88] != 0u || res->last_swreg[89] != 0u) &&
              (res->last_swreg[90] != 0u || res->last_swreg[91] != 0u) &&
              (res->last_swreg[178] != 0u || res->last_swreg[179] != 0u) &&
              (res->last_swreg[182] != 0u || res->last_swreg[183] != 0u) &&
              (res->last_swreg[271] != 0u || res->last_swreg[272] != 0u));
        free(pix); pix = NULL;
        /* Opt-in --zero-single-tile-aux / --ab-swreg10-bit0-zero / --ab-swreg3-bit6-zero /
         * --ab-swreg266-bit30-zero / --ab-swreg11-tilemag0 A/B probes */
        opts.ab.ab_zero_single_tile_aux = true;
        opts.ab.ab_swreg10_bit0_zero = true;
        opts.ab.ab_swreg3_bit6_zero = true;
        opts.ab.ab_swreg266_bit30_zero = true;
        opts.ab.ab_swreg11_tilemag0 = true;
        CHECK(xring_vpu_av1_decode_frame(tu, tpos, &opts, &pix, &plen, res) == 0);
        CHECK(res->mock_audit_passed);
        CHECK((res->last_swreg[3] & (1u << 6)) == 0u);
        CHECK(res->last_swreg[10] == 0x00020400u);
        CHECK(res->last_swreg[266] == 0x00000000u);
        CHECK(((res->last_swreg[11] >> 30) & 0x3u) == 0u);
        CHECK(res->last_swreg[84] == 0u && res->last_swreg[85] == 0u &&
              res->last_swreg[88] == 0u && res->last_swreg[89] == 0u &&
              res->last_swreg[90] == 0u && res->last_swreg[91] == 0u &&
              res->last_swreg[178] == 0u && res->last_swreg[179] == 0u &&
              res->last_swreg[182] == 0u && res->last_swreg[183] == 0u &&
              res->last_swreg[271] == 0u && res->last_swreg[272] == 0u);
        free(pix); pix = NULL;
        /* Conflicting explicit-default + zero A/B switches MUST reject (-EINVAL) */
        opts.ab.ab_tile_transpose_1x1 = true;
        CHECK(xring_vpu_av1_decode_frame(tu, tpos, &opts, &pix, &plen, res) == -EINVAL);
        CHECK(pix == NULL);
        opts.ab.ab_tile_transpose_1x1 = false;
        opts.ab.ab_swreg3_bit6 = true;
        CHECK(xring_vpu_av1_decode_frame(tu, tpos, &opts, &pix, &plen, res) == -EINVAL);
        opts.ab.ab_swreg3_bit6 = false;
        opts.ab.ab_swreg266_bit30 = true;
        CHECK(xring_vpu_av1_decode_frame(tu, tpos, &opts, &pix, &plen, res) == -EINVAL);

        /* 2) lf[0]=32 + 2x2 multi-tile transpose (ctx_id=1 -> transposed 2 vs row-major 1)
         * + #400 Fix 2/3 PP multi-tile buffers (swreg[362..365, 403..410]) non-zero & WR==RD! */
        flen = av1_ut_build_custom_frame_pl(frm_pl, sizeof(frm_pl), false, false, 0u,
                                            false, true, 32u, false, false);
        CHECK(flen > 0u);
        tpos = 0u;
        tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_TEMPORAL_DELIMITER, NULL, 0u);
        tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_SEQUENCE_HEADER, seq_pl, slen);
        tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_FRAME, frm_pl, flen);
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        CHECK(xring_vpu_av1_decode_frame(tu, tpos, &opts, &pix, &plen, res) == 0);
        CHECK(res->mock_audit_passed && res->last_frame.tile_cols == 2u && res->last_frame.tile_rows == 2u);
        CHECK(((res->last_swreg[5] >> 1) & 1u) == 1u); /* lf[0]=32 > 31 */
        CHECK(((res->last_swreg[9] >> 20) & 0xFFFu) == 2u); /* col=1,row=0 -> 1*2+0 = 2 */
        CHECK((res->last_swreg[10] & 1u) == 1u); /* tile_transpose = 1 */
        CHECK(res->last_swreg[182] != 0u || res->last_swreg[183] != 0u); /* filter_ctrl bound */
        CHECK(res->last_swreg[178] != 0u || res->last_swreg[179] != 0u); /* filter_pool bound */
        CHECK((res->last_swreg[362] != 0u || res->last_swreg[363] != 0u) &&
              res->last_swreg[362] == res->last_swreg[364] &&
              res->last_swreg[363] == res->last_swreg[365]);
        CHECK((res->last_swreg[403] != 0u || res->last_swreg[404] != 0u) &&
              res->last_swreg[403] == res->last_swreg[405] &&
              res->last_swreg[404] == res->last_swreg[406]);
        CHECK((res->last_swreg[407] != 0u || res->last_swreg[408] != 0u) &&
              res->last_swreg[407] == res->last_swreg[409] &&
              res->last_swreg[408] == res->last_swreg[410]);
        CHECK(res->dmabufs_allocated == res->dmabufs_freed);
        free(pix); pix = NULL;

        opts.ab.ab_lf_gt32_strict = true;
        opts.ab.ab_low_latency_tile_order = true;
        CHECK(xring_vpu_av1_decode_frame(tu, tpos, &opts, &pix, &plen, res) == 0);
        CHECK(((res->last_swreg[5] >> 1) & 1u) == 0u); /* strict lf[0]>32 -> 0 */
        CHECK(((res->last_swreg[9] >> 20) & 0xFFFu) == 1u); /* row-major keeps 1 */
        CHECK((res->last_swreg[10] & 1u) == 0u); /* tile_transpose = 0 */
        free(pix); pix = NULL;

        /* 2b) Asymmetric 1x2 (tile_cols=1, tile_rows=2) and 2x1 (tile_cols=2, tile_rows=1) edge matrix:
         * - 1x2: num_tiles=2 (>1) -> tile_transpose=1 (0x00020803) & PP reorder=0, while tile_cols=1 so
         *   6 filter aux pairs are bound by default (14 bufs) and zeroed under ab_zero_single_tile_aux (12 bufs).
         * - 2x1: num_tiles=2 (>1) & tile_cols=2 (>1) -> tile_transpose=1 (0x00040403), 6 filter aux pairs AND
         *   12 PP multi-tile regs stay bound even when ab_zero_single_tile_aux=true! */
        {
            /* 1x2 vertical split (tile_cols=1, tile_rows=2) */
            flen = av1_ut_build_custom_frame_pl_tiles(frm_pl, sizeof(frm_pl), false, false, 0u,
                                                      false, 0u, 1u, 0u, false, false);
            CHECK(flen > 0u);
            tpos = 0u;
            tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_TEMPORAL_DELIMITER, NULL, 0u);
            tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_SEQUENCE_HEADER, seq_pl, slen);
            tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_FRAME, frm_pl, flen);
            memset(&opts, 0, sizeof(opts));
            opts.mock_mode = true;
            CHECK(xring_vpu_av1_decode_frame(tu, tpos, &opts, &pix, &plen, res) == 0);
            CHECK(res->mock_audit_passed && res->last_frame.tile_cols == 1u && res->last_frame.tile_rows == 2u);
            CHECK(res->last_swreg[10] == 0x00020803u); /* cols=1, rows=2, tile_en=1, transpose=1 */
            CHECK((res->last_swreg[182] != 0u || res->last_swreg[183] != 0u) &&
                  (res->last_swreg[178] != 0u || res->last_swreg[179] != 0u) &&
                  (res->last_swreg[271] != 0u || res->last_swreg[272] != 0u));
            CHECK(res->last_swreg[362] == 0u && res->last_swreg[403] == 0u && res->last_swreg[407] == 0u);
            CHECK(res->dmabufs_allocated == 14u && res->dmabufs_freed == 14u);
            free(pix); pix = NULL;

            opts.ab.ab_zero_single_tile_aux = true;
            opts.ab.ab_low_latency_tile_order = true;
            CHECK(xring_vpu_av1_decode_frame(tu, tpos, &opts, &pix, &plen, res) == 0);
            CHECK(res->mock_audit_passed && res->last_swreg[10] == 0x00020802u); /* transpose=0 on multi-tile */
            CHECK(res->last_swreg[182] == 0u && res->last_swreg[183] == 0u &&
                  res->last_swreg[178] == 0u && res->last_swreg[179] == 0u &&
                  res->last_swreg[271] == 0u && res->last_swreg[272] == 0u);
            CHECK(res->dmabufs_allocated == 12u && res->dmabufs_freed == 12u);
            free(pix); pix = NULL;

            /* Negative Mock audit check: multi-tile swreg[10][0]=0 without allow_ab_low_latency_tile_order MUST reject */
            {
                struct xring_vpu_av1_mock_vdec *m2 =
                    (struct xring_vpu_av1_mock_vdec *)calloc(1u, sizeof(*m2));
                struct xring_vpu_dev_ops dops2;
                xring_vpu_read_status_fn st_fn2 = NULL;
                void *st_ctx2 = NULL;
                struct xring_vpu_dmabuf_ops dma2;
                CHECK(m2 != NULL && xring_vpu_av1_mock_vdec_init(m2) == 0);
                m2->allow_ab_low_latency_tile_order = false;
                xring_vpu_av1_mock_vdec_get_ops(m2, &dops2, &st_fn2, &st_ctx2, &dma2);
                memset(&opts, 0, sizeof(opts));
                opts.mock_mode = true;
                opts.dev_ops = &dops2;
                opts.read_status_fn = st_fn2;
                opts.status_ctx = st_ctx2;
                opts.dmabuf_ops = &dma2;
                opts.ab.ab_low_latency_tile_order = true;
                CHECK(xring_vpu_av1_decode_frame(tu, tpos, &opts, &pix, &plen, res) != 0);
                CHECK(!m2->last_audit_passed && pix == NULL && m2->alloc_count == m2->free_count);
                xring_vpu_av1_mock_vdec_destroy(m2);
                free(m2);
            }

            /* 2x1 horizontal split (tile_cols=2, tile_rows=1) */
            flen = av1_ut_build_custom_frame_pl_tiles(frm_pl, sizeof(frm_pl), false, false, 0u,
                                                      false, 1u, 0u, 0u, false, false);
            CHECK(flen > 0u);
            tpos = 0u;
            tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_TEMPORAL_DELIMITER, NULL, 0u);
            tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_SEQUENCE_HEADER, seq_pl, slen);
            tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_FRAME, frm_pl, flen);
            memset(&opts, 0, sizeof(opts));
            opts.mock_mode = true;
            opts.ab.ab_zero_single_tile_aux = true; /* MUST be ignored when tile_cols==2 */
            CHECK(xring_vpu_av1_decode_frame(tu, tpos, &opts, &pix, &plen, res) == 0);
            CHECK(res->mock_audit_passed && res->last_frame.tile_cols == 2u && res->last_frame.tile_rows == 1u);
            CHECK(res->last_swreg[10] == 0x00040403u); /* cols=2, rows=1, tile_en=1, transpose=1 */
            CHECK((res->last_swreg[182] != 0u || res->last_swreg[183] != 0u) &&
                  (res->last_swreg[178] != 0u || res->last_swreg[179] != 0u) &&
                  (res->last_swreg[362] != 0u || res->last_swreg[363] != 0u) &&
                  (res->last_swreg[403] != 0u || res->last_swreg[404] != 0u) &&
                  (res->last_swreg[407] != 0u || res->last_swreg[408] != 0u));
            CHECK(res->dmabufs_allocated == 17u && res->dmabufs_freed == 17u);
            free(pix); pix = NULL;

            opts.ab.ab_low_latency_tile_order = true;
            CHECK(xring_vpu_av1_decode_frame(tu, tpos, &opts, &pix, &plen, res) == 0);
            CHECK(res->mock_audit_passed && res->last_swreg[10] == 0x00040402u);
            free(pix); pix = NULL;
        }

        /* 3) Film Grain Fail-Closed (-ENOTSUP) vs opt-in passthrough */
        slen = av1_ut_build_seq_pl(seq_pl, sizeof(seq_pl), 128u, 128u, false, false, false, true);
        flen = av1_ut_build_custom_frame_pl(frm_pl, sizeof(frm_pl), false, false, 0u,
                                            false, false, 0u, false, true);
        CHECK(slen > 0u && flen > 0u);
        tpos = 0u;
        tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_TEMPORAL_DELIMITER, NULL, 0u);
        tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_SEQUENCE_HEADER, seq_pl, slen);
        tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_FRAME, frm_pl, flen);
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        CHECK(xring_vpu_av1_decode_frame(tu, tpos, &opts, &pix, &plen, res) == -ENOTSUP);
        CHECK(pix == NULL && res->dmabufs_allocated == res->dmabufs_freed);
        opts.ab.ab_allow_film_grain_passthrough = true;
        CHECK(xring_vpu_av1_decode_frame(tu, tpos, &opts, &pix, &plen, res) == 0);
        CHECK(res->mock_audit_passed && res->last_frame.fgs.apply_grain == 1u);
        CHECK(res->last_swreg[94] != 0u || res->last_swreg[95] != 0u);
        free(pix); pix = NULL;

        /* 4) Dynamic stream transition: Frame 0 (tile_cols=2, apply_grain=1) -> Frame 1 (tile_cols=1, apply_grain=0)
         * MUST clear swreg[94/95] and all 12 PP multi-tile regs on Frame 1 while keeping all 6 filter aux pairs
         * bound by default (R6 A-2 SMMU guard) and zeroing all 6 pairs under ab_zero_single_tile_aux=true, with zero leaks! */
        {
            uint8_t tu2[640], f0_pl[128], f1_pl[128];
            size_t f0l, f1l, p2 = 0u;
            f0l = av1_ut_build_custom_frame_pl(f0_pl, sizeof(f0_pl), false, false, 0u,
                                               false, true, 0u, false, true);
            f1l = av1_ut_build_custom_frame_pl(f1_pl, sizeof(f1_pl), false, false, 0u,
                                               false, false, 0u, false, false);
            CHECK(f0l > 0u && f1l > 0u);
            p2 += av1_ut_put_obu(tu2 + p2, sizeof(tu2) - p2, XRING_VPU_AV1_OBU_TEMPORAL_DELIMITER, NULL, 0u);
            p2 += av1_ut_put_obu(tu2 + p2, sizeof(tu2) - p2, XRING_VPU_AV1_OBU_SEQUENCE_HEADER, seq_pl, slen);
            p2 += av1_ut_put_obu(tu2 + p2, sizeof(tu2) - p2, XRING_VPU_AV1_OBU_FRAME, f0_pl, f0l);
            p2 += av1_ut_put_obu(tu2 + p2, sizeof(tu2) - p2, XRING_VPU_AV1_OBU_TEMPORAL_DELIMITER, NULL, 0u);
            p2 += av1_ut_put_obu(tu2 + p2, sizeof(tu2) - p2, XRING_VPU_AV1_OBU_FRAME, f1_pl, f1l);
            memset(&opts, 0, sizeof(opts));
            opts.mock_mode = true;
            opts.ab.ab_allow_film_grain_passthrough = true;
            /* R7 default keeps all 6 filter aux pairs bound on Frame 1 (1x1) and sets swreg[10]=0x00020401,
             * while clearing swreg[94/95] and all 12 PP multi-tile regs. */
            CHECK(xring_vpu_av1_decode_stream(tu2, p2, &opts, &pix, &plen, res) == 0);
            CHECK(res->mock_audit_passed && res->frames_decoded == 2u && res->frames_output == 2u);
            CHECK(res->last_frame.tile_cols == 1u && res->last_frame.fgs.apply_grain == 0u);
            CHECK(res->last_swreg[10] == 0x00020401u);
            CHECK(res->last_swreg[94] == 0u && res->last_swreg[95] == 0u &&
                  (res->last_swreg[84] != 0u || res->last_swreg[85] != 0u) &&
                  (res->last_swreg[88] != 0u || res->last_swreg[89] != 0u) &&
                  (res->last_swreg[90] != 0u || res->last_swreg[91] != 0u) &&
                  (res->last_swreg[178] != 0u || res->last_swreg[179] != 0u) &&
                  (res->last_swreg[182] != 0u || res->last_swreg[183] != 0u) &&
                  (res->last_swreg[271] != 0u || res->last_swreg[272] != 0u));
            CHECK(res->last_swreg[362] == 0u && res->last_swreg[363] == 0u &&
                  res->last_swreg[403] == 0u && res->last_swreg[404] == 0u &&
                  res->last_swreg[407] == 0u && res->last_swreg[408] == 0u);
            CHECK(res->dmabufs_allocated == res->dmabufs_freed);
            free(pix); pix = NULL;

            opts.ab.ab_zero_single_tile_aux = true;
            CHECK(xring_vpu_av1_decode_stream(tu2, p2, &opts, &pix, &plen, res) == 0);
            CHECK(res->mock_audit_passed && res->frames_decoded == 2u && res->frames_output == 2u);
            CHECK(res->last_swreg[84] == 0u && res->last_swreg[85] == 0u &&
                  res->last_swreg[88] == 0u && res->last_swreg[89] == 0u &&
                  res->last_swreg[90] == 0u && res->last_swreg[91] == 0u &&
                  res->last_swreg[94] == 0u && res->last_swreg[95] == 0u &&
                  res->last_swreg[178] == 0u && res->last_swreg[179] == 0u &&
                  res->last_swreg[182] == 0u && res->last_swreg[183] == 0u &&
                  res->last_swreg[271] == 0u && res->last_swreg[272] == 0u);
            CHECK(res->dmabufs_allocated == res->dmabufs_freed);
            free(pix); pix = NULL;
        }
        free(res);
    }

    /* AV1-7: Multi-frame Keyframe + Inter (Global Motion + MFMV + 7-ref + CDF persistence
     * with intra skipping NDVC vs inter absorbing full table) + show_existing_frame! */
    {
        uint8_t seq_pl[64], kf_pl[128], pf_pl[128], se_pl[4], stream[640];
        size_t slen, kfl, pfl, spos = 0u;
        struct xring_vpu_av1_mock_vdec *m =
            (struct xring_vpu_av1_mock_vdec *)calloc(1u, sizeof(*m));
        struct xring_vpu_dev_ops dops;
        struct xring_vpu_dmabuf_ops dma;
        xring_vpu_read_status_fn st_fn = NULL;
        void *st_ctx = NULL;
        struct xring_vpu_av1_decode_opts opts;
        struct xring_vpu_av1_decode_result *res =
            (struct xring_vpu_av1_decode_result *)calloc(1u, sizeof(*res));
        struct xring_vpu_av1_parser_state *pst =
            (struct xring_vpu_av1_parser_state *)calloc(1u, sizeof(*pst));
        struct xring_vpu_av1_frame *fr =
            (struct xring_vpu_av1_frame *)calloc(1u, sizeof(*fr));
        uint8_t *fake_pout = (uint8_t *)malloc(XRING_VPU_AV1_PROBTABLE_BYTES);
        uint8_t gm_buf[XRING_VPU_AV1_GLOBAL_MODEL_BYTES];
        uint8_t *pix = NULL;
        size_t plen = 0u, fc = 0u;
        CHECK(m && res && pst && fr && fake_pout);

        slen = av1_ut_build_seq_pl(seq_pl, sizeof(seq_pl), 128u, 128u, false, true, true, false);
        kfl = av1_ut_build_custom_frame_pl(kf_pl, sizeof(kf_pl), false, true, 0u,
                                           false, false, 16u, false, false);
        pfl = av1_ut_build_custom_frame_pl(pf_pl, sizeof(pf_pl), true, true, 1u,
                                           false, false, 16u, true, false);
        CHECK(slen > 0u && kfl > 0u && pfl > 0u);
        /* show_existing_frame=1, frame_to_show_map_idx=0 (4 bits: 1 000 + trailing 1000 = 0x88) */
        se_pl[0] = 0x88u;

        /* Verify state_commit NDVC boundary directly: intra skips [0x890..0x91A), inter absorbs all */
        xring_vpu_av1_parser_state_init(pst);
        spos = 0u;
        spos += av1_ut_put_obu(stream + spos, sizeof(stream) - spos, XRING_VPU_AV1_OBU_TEMPORAL_DELIMITER, NULL, 0u);
        spos += av1_ut_put_obu(stream + spos, sizeof(stream) - spos, XRING_VPU_AV1_OBU_SEQUENCE_HEADER, seq_pl, slen);
        spos += av1_ut_put_obu(stream + spos, sizeof(stream) - spos, XRING_VPU_AV1_OBU_FRAME, kf_pl, kfl);
        CHECK(xring_vpu_av1_parse_temporal_unit(stream, spos, pst, fr, 1u, &fc) == 0 && fc == 1u);
        memcpy(fake_pout, fr->prob_tbl, XRING_VPU_AV1_PROBTABLE_BYTES);
        fake_pout[0] ^= 0x55u;
        fake_pout[XRING_VPU_AV1_NDVC_OFF] ^= 0xAAu;
        CHECK(xring_vpu_av1_state_commit(pst, fr, fake_pout, XRING_VPU_AV1_PROBTABLE_BYTES) == 0);
        CHECK(pst->slots[0].cdfs[0] == fake_pout[0]);
        CHECK(pst->slots[0].cdfs[XRING_VPU_AV1_NDVC_OFF] != fake_pout[XRING_VPU_AV1_NDVC_OFF]);

        /* Parse Inter TU and verify Global Motion 224 B params[0,1,3,2,4,5] layout + inter full writeback */
        spos = 0u;
        spos += av1_ut_put_obu(stream + spos, sizeof(stream) - spos, XRING_VPU_AV1_OBU_TEMPORAL_DELIMITER, NULL, 0u);
        spos += av1_ut_put_obu(stream + spos, sizeof(stream) - spos, XRING_VPU_AV1_OBU_FRAME, pf_pl, pfl);
        CHECK(xring_vpu_av1_parse_temporal_unit(stream, spos, pst, fr, 1u, &fc) == 0 && fc == 1u);
        CHECK(fr->gm.ref[0].type == XRING_VPU_AV1_GM_TRANSLATION);
        CHECK(fr->gm.ref[0].params[0] == 8192 && fr->gm.ref[0].params[1] == 16384);
        CHECK(xring_vpu_av1_fill_global_model(fr, gm_buf, sizeof(gm_buf)) == 0);
        CHECK(rd_le32(gm_buf + 0u) == 8192u && rd_le32(gm_buf + 4u) == 16384u);
        CHECK(rd_le32(gm_buf + 8u) == 0u && rd_le32(gm_buf + 12u) == 65536u);
        CHECK(rd_le32(gm_buf + 16u) == 0u && rd_le32(gm_buf + 20u) == 65536u);
        memcpy(fake_pout, fr->prob_tbl, XRING_VPU_AV1_PROBTABLE_BYTES);
        fake_pout[XRING_VPU_AV1_NDVC_OFF] ^= 0x33u;
        CHECK(xring_vpu_av1_state_commit(pst, fr, fake_pout, XRING_VPU_AV1_PROBTABLE_BYTES) == 0);
        CHECK(pst->slots[1].cdfs[XRING_VPU_AV1_NDVC_OFF] == fake_pout[XRING_VPU_AV1_NDVC_OFF]);

        /* Full 3-frame raw OBU stream: KF -> Inter(GM+MFMV) -> show_existing_frame(slot 0) */
        spos = 0u;
        spos += av1_ut_put_obu(stream + spos, sizeof(stream) - spos, XRING_VPU_AV1_OBU_TEMPORAL_DELIMITER, NULL, 0u);
        spos += av1_ut_put_obu(stream + spos, sizeof(stream) - spos, XRING_VPU_AV1_OBU_SEQUENCE_HEADER, seq_pl, slen);
        spos += av1_ut_put_obu(stream + spos, sizeof(stream) - spos, XRING_VPU_AV1_OBU_FRAME, kf_pl, kfl);
        spos += av1_ut_put_obu(stream + spos, sizeof(stream) - spos, XRING_VPU_AV1_OBU_TEMPORAL_DELIMITER, NULL, 0u);
        spos += av1_ut_put_obu(stream + spos, sizeof(stream) - spos, XRING_VPU_AV1_OBU_FRAME, pf_pl, pfl);
        spos += av1_ut_put_obu(stream + spos, sizeof(stream) - spos, XRING_VPU_AV1_OBU_TEMPORAL_DELIMITER, NULL, 0u);
        spos += av1_ut_put_obu(stream + spos, sizeof(stream) - spos, XRING_VPU_AV1_OBU_FRAME_HEADER, se_pl, 1u);

        CHECK(xring_vpu_av1_mock_vdec_init(m) == 0);
        m->inject_cdf_writeback_delta = true;
        xring_vpu_av1_mock_vdec_get_ops(m, &dops, &st_fn, &st_ctx, &dma);
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        opts.dev_ops = &dops;
        opts.read_status_fn = st_fn;
        opts.status_ctx = st_ctx;
        opts.dmabuf_ops = &dma;
        CHECK(xring_vpu_av1_decode_stream(stream, spos, &opts, &pix, &plen, res) == 0);
        CHECK(res->mock_audit_passed);
        /* Inter frame checks: swreg[5][0]=1, swreg[3][6]=1/[3]=1, swreg[8][16]=0, swreg[266]=0x40000000,
         * swreg[12][18:16]=0 and swreg[13][8:3]=0 matching OS4 Av1AsicInitPicture 0x95e50..0x95e70 */
        CHECK((res->last_swreg[5] & 1u) == 1u);
        CHECK((res->last_swreg[3] & (1u << 6)) == (1u << 6));
        CHECK((res->last_swreg[3] & XRING_VPU_AV1_SWREG3_BIT3_NO_INTRABC) != 0u);
        CHECK((res->last_swreg[8] & (1u << 16)) == 0u);
        CHECK((res->last_swreg[12] & (0x7u << 16)) == 0u);
        CHECK((res->last_swreg[13] & (0x3Fu << 3)) == 0u);
        CHECK(res->last_swreg[266] == 0x40000000u);
        CHECK(res->keyframes == 1u && res->inter_frames == 1u && res->show_existing_frames == 1u);
        CHECK(res->frames_decoded == 2u && res->frames_output == 3u);
        CHECK(res->cdf_updates_committed == 2u);
        CHECK(res->dmabufs_allocated == res->dmabufs_freed);
        CHECK(plen == 3u * res->frame_out_bytes);
        /* Frame 2 (show_existing slot 0) MUST equal Frame 0 cached pixels byte-for-byte! */
        CHECK(memcmp(pix, pix + 2u * res->frame_out_bytes, res->frame_out_bytes) == 0);
        free(pix); pix = NULL;
        xring_vpu_av1_mock_vdec_destroy(m);
        free(fake_pout); free(fr); free(pst); free(res); free(m);
    }

    /* AV1-9: 20,000-round deterministic adversarial OBU / LEB128 / IVF / Tile / Layout fuzzing. */
    {
        uint64_t seed = UINT64_C(0x41563146555A5A39);
        uint32_t round;
        uint8_t base_kf[256];
        size_t base_len = 0u;
        struct xring_vpu_av1_parser_state *pst =
            (struct xring_vpu_av1_parser_state *)calloc(1u, sizeof(*pst));
        struct xring_vpu_av1_frame *frs =
            (struct xring_vpu_av1_frame *)calloc(2u, sizeof(*frs));
        struct xring_vpu_av1_stream_inspect *ins =
            (struct xring_vpu_av1_stream_inspect *)calloc(1u, sizeof(*ins));
        CHECK(pst && frs && ins);
        CHECK(xring_vpu_av1_synth_test_keyframe(64u, 64u, false, false, base_kf, sizeof(base_kf), &base_len) == 0);
        xring_vpu_av1_parser_state_init(pst);
        for (round = 0u; round < 20000u; round++) {
            uint8_t fbuf[160];
            size_t flen, cons = 0u, cur = 0u, fc = 0u;
            uint32_t lv = 0u, m;
            struct xring_vpu_av1_ivf_header ih;
            struct xring_vpu_av1_obu_span osp;
            struct xring_vpu_av1_buf_layout lay;

            seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
            if ((round & 3u) == 0u && base_len <= sizeof(fbuf)) {
                flen = base_len;
                memcpy(fbuf, base_kf, base_len);
                for (m = 0u; m < 1u + (uint32_t)(seed & 7u); m++) {
                    seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
                    fbuf[seed % flen] ^= (uint8_t)((seed >> 8) & 0xFFu);
                }
                if ((round & 12u) == 4u && flen > 4u)
                    flen -= (size_t)(1u + (seed % 4u));
            } else {
                flen = (size_t)(seed % sizeof(fbuf));
                for (m = 0u; m < flen; m++) {
                    seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
                    fbuf[m] = (uint8_t)(seed & 0xFFu);
                }
                if ((round & 7u) == 1u && flen >= 4u) {
                    fbuf[0] = 'D'; fbuf[1] = 'K'; fbuf[2] = 'I'; fbuf[3] = 'F';
                }
            }
            (void)xring_vpu_av1_read_leb128(fbuf, flen, &cons, &lv);
            (void)xring_vpu_av1_parse_ivf_header(fbuf, flen, &ih);
            (void)xring_vpu_av1_next_obu(fbuf, flen, &cur, &osp);
            if ((round & 15u) == 0u)
                xring_vpu_av1_parser_state_init(pst);
            if (xring_vpu_av1_parse_temporal_unit(fbuf, flen, pst, frs, 2u, &fc) == 0 && fc > 0u) {
                (void)xring_vpu_av1_calc_buf_layout(&frs[0], (enum xring_vpu_av1_out_fmt)(round % 3u),
                                                    16u << (round & 3u), &lay);
                (void)xring_vpu_av1_state_commit(pst, &frs[0], NULL, 0u);
            }
            if ((round & 7u) == 0u)
                (void)xring_vpu_av1_inspect_stream(fbuf, flen, ins);
        }
        CHECK(round == 20000u);
        free(ins); free(frs); free(pst);
    }

    /* AV1-10: Alloc/sync fault rollback (alloc==free), 16-FD isolation, partial custom ops reject,
     * and 8-thread TSan concurrent decode stress. */
    {
        uint8_t kf[256];
        size_t klen = 0u;
        uint32_t fi;
        struct xring_vpu_av1_mock_vdec *m =
            (struct xring_vpu_av1_mock_vdec *)calloc(1u, sizeof(*m));
        struct xring_vpu_av1_decode_result *res =
            (struct xring_vpu_av1_decode_result *)calloc(1u, sizeof(*res));
        struct xring_vpu_dev_ops dops;
        struct xring_vpu_dmabuf_ops dma;
        xring_vpu_read_status_fn st_fn = NULL;
        void *st_ctx = NULL;
        struct xring_vpu_av1_decode_opts opts;
        uint8_t *pix = NULL;
        size_t plen = 0u;
        int fds[XRING_VPU_AV1_MOCK_MAX_FDS];
        struct xring_vpu_vcmd_exchange_param ex;
        uint16_t rid;
        uint32_t st_w[4];
        pthread_t th[8];
        struct av1_tsan_arg targ[8];
        CHECK(m && res);
        CHECK(xring_vpu_av1_synth_test_keyframe(64u, 64u, false, true, kf, sizeof(kf), &klen) == 0);

        /* 1) Alloc failure rollback at steps 1..14 (R6 A-2 default 1-col apply_grain=0 allocates 14 DMA-BUFs
         *    including b_fc & b_fpool; step 15 succeeds, and opt-in ab_zero_single_tile_aux=true allocates 12). */
        for (fi = 1u; fi <= 14u; fi++) {
            CHECK(xring_vpu_av1_mock_vdec_init(m) == 0);
            m->inject_alloc_fail_at = fi;
            xring_vpu_av1_mock_vdec_get_ops(m, &dops, &st_fn, &st_ctx, &dma);
            memset(&opts, 0, sizeof(opts));
            opts.mock_mode = true;
            opts.dev_ops = &dops;
            opts.read_status_fn = st_fn;
            opts.status_ctx = st_ctx;
            opts.dmabuf_ops = &dma;
            CHECK(xring_vpu_av1_decode_frame(kf, klen, &opts, &pix, &plen, res) != 0);
            CHECK(pix == NULL && res->dmabufs_allocated == res->dmabufs_freed);
            CHECK(m->alloc_count == m->free_count);
            xring_vpu_av1_mock_vdec_destroy(m);
        }
        CHECK(xring_vpu_av1_mock_vdec_init(m) == 0);
        m->inject_alloc_fail_at = 15u;
        xring_vpu_av1_mock_vdec_get_ops(m, &dops, &st_fn, &st_ctx, &dma);
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        opts.dev_ops = &dops;
        opts.read_status_fn = st_fn;
        opts.status_ctx = st_ctx;
        opts.dmabuf_ops = &dma;
        CHECK(xring_vpu_av1_decode_frame(kf, klen, &opts, &pix, &plen, res) == 0);
        CHECK(pix != NULL && res->dmabufs_allocated == 14u && res->dmabufs_freed == 14u);
        CHECK(m->alloc_count == m->free_count);
        free(pix); pix = NULL;
        m->inject_alloc_fail_at = 0u;
        m->allow_ab_zero_single_tile_aux = true;
        opts.ab.ab_zero_single_tile_aux = true;
        CHECK(xring_vpu_av1_decode_frame(kf, klen, &opts, &pix, &plen, res) == 0);
        CHECK(pix != NULL && res->dmabufs_allocated == 12u && res->dmabufs_freed == 12u);
        CHECK(m->alloc_count == m->free_count);
        free(pix); pix = NULL;
        xring_vpu_av1_mock_vdec_destroy(m);

        /* 2) Sync failure rollback at steps 1..20 */
        for (fi = 1u; fi <= 20u; fi++) {
            CHECK(xring_vpu_av1_mock_vdec_init(m) == 0);
            m->inject_sync_fail_at = fi;
            xring_vpu_av1_mock_vdec_get_ops(m, &dops, &st_fn, &st_ctx, &dma);
            memset(&opts, 0, sizeof(opts));
            opts.mock_mode = true;
            opts.dev_ops = &dops;
            opts.read_status_fn = st_fn;
            opts.status_ctx = st_ctx;
            opts.dmabuf_ops = &dma;
            CHECK(xring_vpu_av1_decode_frame(kf, klen, &opts, &pix, &plen, res) != 0);
            CHECK(pix == NULL && res->dmabufs_allocated == res->dmabufs_freed);
            CHECK(m->alloc_count == m->free_count);
            xring_vpu_av1_mock_vdec_destroy(m);
        }

        /* 2b) Failed HW submit (DEC_TIMEOUT_INT 0x00040100) MUST still populate res metadata
         * for --dump-regs (out_width/out_height/out_ystride/out_cstride/frame_out_bytes)! */
        CHECK(xring_vpu_av1_mock_vdec_init(m) == 0);
        m->inject_swreg1 = 0x00040100u;
        xring_vpu_av1_mock_vdec_get_ops(m, &dops, &st_fn, &st_ctx, &dma);
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        opts.dev_ops = &dops;
        opts.read_status_fn = st_fn;
        opts.status_ctx = st_ctx;
        opts.dmabuf_ops = &dma;
        CHECK(xring_vpu_av1_decode_frame(kf, klen, &opts, &pix, &plen, res) != 0);
        CHECK(pix == NULL && res->has_last_swreg);
        CHECK(res->out_width == 64u && res->out_height == 64u &&
              res->out_ystride == 64u && res->out_cstride == 64u &&
              res->frame_out_bytes == 6144u);
        CHECK(res->dmabufs_allocated == res->dmabufs_freed && m->alloc_count == m->free_count);
        xring_vpu_av1_mock_vdec_destroy(m);

        /* 3) 16-FD isolation & partial custom ops reject */
        CHECK(xring_vpu_av1_mock_vdec_init(m) == 0);
        xring_vpu_av1_mock_vdec_get_ops(m, &dops, &st_fn, &st_ctx, &dma);
        for (fi = 0u; fi < XRING_VPU_AV1_MOCK_MAX_FDS; fi++) {
            fds[fi] = dops.open_fn(dops.user_ctx, "/dev/xring_vdec");
            CHECK(fds[fi] >= 200);
        }
        CHECK(dops.open_fn(dops.user_ctx, "/dev/xring_vdec") == -EMFILE);
        memset(&ex, 0, sizeof(ex));
        CHECK(dops.ioctl_fn(dops.user_ctx, fds[0], XRING_VPU_IOC_RESERVE_CMDBUF, &ex) == 0);
        rid = ex.cmdbuf_id;
        CHECK(st_fn(st_ctx, fds[1], rid, 0u, st_w, 4u) == -EINVAL);
        CHECK(st_fn(st_ctx, fds[0], rid, 0u, st_w, 4u) == 0);
        CHECK(dops.ioctl_fn(dops.user_ctx, fds[1], XRING_VPU_IOC_RELEASE_CMDBUF, &rid) == -EINVAL);
        CHECK(dops.ioctl_fn(dops.user_ctx, fds[0], XRING_VPU_IOC_RELEASE_CMDBUF, &rid) == 0);
        for (fi = 0u; fi < XRING_VPU_AV1_MOCK_MAX_FDS; fi++)
            CHECK(dops.close_fn(dops.user_ctx, fds[fi]) == 0);
        CHECK(dops.ioctl_fn(dops.user_ctx, fds[0], XRING_VPU_IOC_RESERVE_CMDBUF, &ex) == -EBADF);

        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        opts.dev_ops = &dops;
        CHECK(xring_vpu_av1_decode_frame(kf, klen, &opts, &pix, &plen, NULL) == -EINVAL);
        opts.dmabuf_ops = &dma;
        CHECK(xring_vpu_av1_decode_frame(kf, klen, &opts, &pix, &plen, NULL) == -EINVAL);
        xring_vpu_av1_mock_vdec_destroy(m);
        free(res); free(m);

        /* 4) 8-thread TSan concurrent decode stress */
        for (fi = 0u; fi < 8u; fi++) {
            targ[fi].tid = fi;
            targ[fi].ok = false;
            CHECK(pthread_create(&th[fi], NULL, av1_tsan_worker, &targ[fi]) == 0);
        }
        for (fi = 0u; fi < 8u; fi++) {
            CHECK(pthread_join(th[fi], NULL) == 0);
            CHECK(targ[fi].ok);
        }
    }

    /* AV1-11: Permanent R2 adversarial regression suite (R2-1..R2-6):
     * - R2-1: negative AFFINE GM & Superres denom=16 (fw<uw) zero UBSan signed-shift UB
     * - R2-2: multi-frame TU intra-TU DPB visibility (hidden KF + show_existing in same TU),
     *         atomic parse_temporal_unit rollback on error, split FRAME_HEADER + 2 TILE_GROUPs
     * - R2-3: seq header idLen > 16 reject
     * - R2-4: Film Grain update_grain=0 invalid ref slot & non-increasing LUT points reject
     * - R2-5: mid-stream 8b->10b bit-depth change reject in inspect_stream + decode_stream
     * - R2-6: max_frames > 256 reject + fill_tile_info / fill_global_model zero-on-fail */
    {
        uint8_t kf8[256], kf10[256], mix[512];
        size_t l8 = 0u, l10 = 0u;
        struct xring_vpu_av1_stream_inspect *ins =
            (struct xring_vpu_av1_stream_inspect *)calloc(1u, sizeof(*ins));
        struct xring_vpu_av1_decode_result *res =
            (struct xring_vpu_av1_decode_result *)calloc(1u, sizeof(*res));
        struct xring_vpu_av1_parser_state *pst =
            (struct xring_vpu_av1_parser_state *)calloc(1u, sizeof(*pst));
        struct xring_vpu_av1_frame *frs =
            (struct xring_vpu_av1_frame *)calloc(2u, sizeof(*frs));
        struct xring_vpu_av1_decode_opts opts;
        uint8_t *pix = NULL;
        size_t plen = 0u;
        CHECK(ins && res && pst && frs);

        /* R2-5 & R2-6: mid-stream 8b->10b mix, max_frames>256, zero-on-fail */
        CHECK(xring_vpu_av1_synth_test_keyframe(64u, 64u, false, false, kf8, sizeof(kf8), &l8) == 0);
        CHECK(xring_vpu_av1_synth_test_keyframe(64u, 64u, true, false, kf10, sizeof(kf10), &l10) == 0);
        memcpy(mix, kf8, l8);
        memcpy(mix + l8, kf10, l10);
        CHECK(xring_vpu_av1_inspect_stream(mix, l8 + l10, ins) == 0);
        CHECK(!ins->stream_supported && ins->reject_errno == -ENOTSUP);
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        CHECK(xring_vpu_av1_decode_stream(mix, l8 + l10, &opts, &pix, &plen, res) == -ENOTSUP);
        CHECK(pix == NULL && res->dmabufs_allocated == res->dmabufs_freed);
        opts.max_frames = XRING_VPU_AV1_MAX_STREAM_FRAMES + 1u;
        CHECK(xring_vpu_av1_decode_stream(kf8, l8, &opts, &pix, &plen, res) == -EINVAL);
        {
            uint8_t ti[XRING_VPU_AV1_TILE_INFO_BYTES];
            uint8_t gm[XRING_VPU_AV1_GLOBAL_MODEL_BYTES];
            memset(ti, 0xCC, sizeof(ti));
            memset(gm, 0xCC, sizeof(gm));
            memset(&frs[0], 0, sizeof(frs[0]));
            CHECK(xring_vpu_av1_fill_tile_info(&frs[0], true, 16u, ti, sizeof(ti)) == -EINVAL);
            CHECK(ti[0] == 0u && ti[sizeof(ti) - 1u] == 0u);
            CHECK(xring_vpu_av1_fill_global_model(NULL, gm, sizeof(gm)) == -EINVAL);
            CHECK(gm[0] == 0u && gm[sizeof(gm) - 1u] == 0u);
        }

        /* R2-3: seq header idLen = 19 > 16 -> -EBADMSG */
        {
            struct av1_ut_bw bw;
            uint8_t sq[64];
            size_t sl;
            struct xring_vpu_av1_seq_hdr sh;
            av1_ut_bw_init(&bw, sq, sizeof(sq));
            av1_ut_put_bits(&bw, 0u, 3u);   /* profile=0 */
            av1_ut_put_bits(&bw, 0u, 1u);   /* still */
            av1_ut_put_bits(&bw, 0u, 1u);   /* reduced */
            av1_ut_put_bits(&bw, 0u, 1u);   /* timing */
            av1_ut_put_bits(&bw, 0u, 1u);   /* init_disp */
            av1_ut_put_bits(&bw, 0u, 5u);   /* op_cnt */
            av1_ut_put_bits(&bw, 0u, 12u);  /* op_idc */
            av1_ut_put_bits(&bw, 8u, 5u);   /* level */
            av1_ut_put_bits(&bw, 0u, 1u);   /* tier */
            av1_ut_put_bits(&bw, 11u, 4u);  /* w_bits=12 */
            av1_ut_put_bits(&bw, 11u, 4u);  /* h_bits=12 */
            av1_ut_put_bits(&bw, 127u, 12u);
            av1_ut_put_bits(&bw, 127u, 12u);
            av1_ut_put_bits(&bw, 1u, 1u);   /* frame_id_numbers_present=1 */
            av1_ut_put_bits(&bw, 12u, 4u);  /* delta=14 */
            av1_ut_put_bits(&bw, 4u, 3u);   /* add=5 => idLen=19 > 16 */
            av1_ut_put_bits(&bw, 0u, 18u);
            sl = av1_ut_finish_trailing(&bw);
            CHECK(sl > 0u);
            CHECK(xring_vpu_av1_parse_seq_header(sq, sl, &sh) == -EBADMSG);
        }

        /* R2-1 & R2-2: Multi-frame TU (hidden KF + show_existing in SAME TU),
         * atomic rollback on broken TU, and Superres denom=16 (fw<uw) zero UBSan. */
        {
            struct av1_ut_bw bw;
            uint8_t sq[64], fh[128], se[2], tu[512];
            static const uint8_t td[8] = { 11u, 22u, 33u, 44u, 55u, 66u, 77u, 88u };
            size_t sl, fl, tpos, fc = 0u;

            /* Hidden KF (show_frame=0, refresh=0x01) + show_existing(0) in ONE TU */
            sl = av1_ut_build_seq_pl(sq, sizeof(sq), 128u, 128u, false, true, false, false);
            av1_ut_bw_init(&bw, fh, sizeof(fh));
            av1_ut_put_bits(&bw, 0u, 1u);    /* show_existing=0 */
            av1_ut_put_bits(&bw, 0u, 2u);    /* KEY_FRAME */
            av1_ut_put_bits(&bw, 0u, 1u);    /* show_frame=0 */
            av1_ut_put_bits(&bw, 1u, 1u);    /* showable_frame=1 */
            av1_ut_put_bits(&bw, 0u, 1u);    /* error_resilient=0 */
            av1_ut_put_bits(&bw, 0u, 1u);    /* disable_cdf_update=0 */
            av1_ut_put_bits(&bw, 0u, 1u);    /* allow_sct=0 */
            av1_ut_put_bits(&bw, 0u, 1u);    /* frame_size_override=0 */
            av1_ut_put_bits(&bw, 0u, 7u);    /* order_hint=0 */
            av1_ut_put_bits(&bw, 0x01u, 8u); /* refresh_frame_flags=slot 0 */
            av1_ut_put_bits(&bw, 0u, 1u);    /* render_diff=0 */
            av1_ut_put_bits(&bw, 0u, 1u);    /* disable_frame_end_update_cdf=0 */
            av1_ut_put_bits(&bw, 1u, 1u);    /* uniform_tile_spacing=1 */
            av1_ut_put_bits(&bw, 0u, 1u);    /* cols_log2=0 */
            av1_ut_put_bits(&bw, 0u, 1u);    /* rows_log2=0 */
            av1_ut_put_bits(&bw, 40u, 8u);   /* base_q_idx */
            av1_ut_put_bits(&bw, 0u, 4u);    /* quant deltas + qmatrix */
            av1_ut_put_bits(&bw, 0u, 2u);    /* seg + delta_q */
            av1_ut_put_bits(&bw, 0u, 16u);   /* lf */
            av1_ut_put_bits(&bw, 1u, 1u);    /* tx_mode_select */
            av1_ut_put_bits(&bw, 0u, 1u);    /* reduced_tx_set */
            fl = av1_ut_align_byte(&bw);
            memcpy(fh + fl, td, sizeof(td));
            fl += sizeof(td);
            se[0] = 0x88u; /* show_existing=1, map_idx=0, trailing 1000 */

            tpos = 0u;
            tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_TEMPORAL_DELIMITER, NULL, 0u);
            tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_SEQUENCE_HEADER, sq, sl);
            tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_FRAME, fh, fl);
            tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_FRAME_HEADER, se, 1u);
            memset(&opts, 0, sizeof(opts));
            opts.mock_mode = true;
            CHECK(xring_vpu_av1_decode_stream(tu, tpos, &opts, &pix, &plen, res) == 0);
            CHECK(res->frames_decoded == 1u && res->show_existing_frames == 1u && res->frames_output == 1u);
            CHECK(res->dmabufs_allocated == res->dmabufs_freed);
            free(pix); pix = NULL;

            /* Atomic rollback: valid seq header followed by truncated OBU_FRAME leaves st->seq untouched */
            xring_vpu_av1_parser_state_init(pst);
            tpos = 0u;
            tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_SEQUENCE_HEADER, sq, sl);
            tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_FRAME, se, 1u);
            CHECK(xring_vpu_av1_parse_temporal_unit(tu, tpos, pst, frs, 2u, &fc) == -EBADMSG);
            CHECK(!pst->seq.valid && fc == 0u);

            /* R2-4: Film Grain non-increasing point_y_value -> -EBADMSG */
            sl = av1_ut_build_seq_pl(sq, sizeof(sq), 128u, 128u, false, false, false, true);
            av1_ut_bw_init(&bw, fh, sizeof(fh));
            av1_ut_put_bits(&bw, 0u, 1u);    /* show_existing */
            av1_ut_put_bits(&bw, 0u, 2u);    /* KEY_FRAME */
            av1_ut_put_bits(&bw, 1u, 1u);    /* show_frame=1 */
            av1_ut_put_bits(&bw, 0u, 4u);    /* cdf, sct, fso, render_diff */
            av1_ut_put_bits(&bw, 0u, 1u);    /* disable_frame_end_update_cdf */
            av1_ut_put_bits(&bw, 1u, 1u);    /* uniform_tile */
            av1_ut_put_bits(&bw, 0u, 2u);    /* 1x1 */
            av1_ut_put_bits(&bw, 40u, 8u);   /* q */
            av1_ut_put_bits(&bw, 0u, 4u);    /* q deltas/qm */
            av1_ut_put_bits(&bw, 0u, 2u);    /* seg/dq */
            av1_ut_put_bits(&bw, 0u, 16u);   /* lf */
            av1_ut_put_bits(&bw, 1u, 1u);    /* tx_select */
            av1_ut_put_bits(&bw, 0u, 1u);    /* reduced_tx_set */
            av1_ut_put_bits(&bw, 1u, 1u);    /* apply_grain=1 */
            av1_ut_put_bits(&bw, 42u, 16u);  /* grain_seed */
            av1_ut_put_bits(&bw, 2u, 4u);    /* num_y_points=2 */
            av1_ut_put_bits(&bw, 50u, 8u);   /* pt[0].val = 50 */
            av1_ut_put_bits(&bw, 10u, 8u);   /* pt[0].scale */
            av1_ut_put_bits(&bw, 50u, 8u);   /* pt[1].val = 50 (NOT strictly increasing!) */
            av1_ut_put_bits(&bw, 20u, 8u);   /* pt[1].scale */
            fl = av1_ut_align_byte(&bw);
            memcpy(fh + fl, td, sizeof(td));
            fl += sizeof(td);
            tpos = 0u;
            tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_SEQUENCE_HEADER, sq, sl);
            tpos += av1_ut_put_obu(tu + tpos, sizeof(tu) - tpos, XRING_VPU_AV1_OBU_FRAME, fh, fl);
            xring_vpu_av1_parser_state_init(pst);
            CHECK(xring_vpu_av1_parse_temporal_unit(tu, tpos, pst, frs, 2u, &fc) == -EBADMSG);
        }

        free(frs); free(pst); free(res); free(ins);
    }
}

/* =========================================================================
 * R5 regression suite: default system-uncached heap forwarding, paired
 * DMA_BUF_IOCTL_SYNC across all 6 codecs, AV1 inter force_integer_mv ->
 * swreg[8][16], and H.264 encode zero-regression lock.
 * ========================================================================= */
struct r5_dma_spy {
    struct xring_vpu_dmabuf_ops inner;
    uint32_t open_calls;
    bool     last_heap_was_null;
    char     last_heap[128];
    uint32_t alloc_calls;
    uint32_t free_calls;
    uint32_t sync_start_calls;
    uint32_t sync_end_calls;
    uint32_t sync_read_calls;
    uint32_t sync_write_calls;
    int32_t  sync_balance;
    bool     sync_order_error;
};

static int r5_spy_open(void *uctx, const char *heap_path,
                       const char *memmap_path, void **out_handle)
{
    struct r5_dma_spy *s = (struct r5_dma_spy *)uctx;
    s->open_calls++;
    s->last_heap_was_null = (heap_path == NULL);
    s->last_heap[0] = '\0';
    if (heap_path)
        (void)snprintf(s->last_heap, sizeof(s->last_heap), "%s", heap_path);
    return s->inner.open_ctx_fn(s->inner.user_ctx, heap_path, memmap_path, out_handle);
}

static void r5_spy_close(void *uctx, void *handle)
{
    struct r5_dma_spy *s = (struct r5_dma_spy *)uctx;
    s->inner.close_ctx_fn(s->inner.user_ctx, handle);
}

static int r5_spy_alloc(void *uctx, void *handle, size_t size,
                        uint32_t memmap_flag, struct xring_vpu_dmabuf *out_buf)
{
    struct r5_dma_spy *s = (struct r5_dma_spy *)uctx;
    int rc = s->inner.alloc_and_map_fn(s->inner.user_ctx, handle, size, memmap_flag, out_buf);
    if (rc == 0)
        s->alloc_calls++;
    return rc;
}

static int r5_spy_sync(void *uctx, void *handle,
                       struct xring_vpu_dmabuf *buf, uint64_t sync_flags)
{
    struct r5_dma_spy *s = (struct r5_dma_spy *)uctx;
    if ((sync_flags & XRING_VPU_DMA_BUF_SYNC_END) != 0u) {
        s->sync_end_calls++;
        s->sync_balance--;
        if (s->sync_balance < 0)
            s->sync_order_error = true;
    } else {
        s->sync_start_calls++;
        s->sync_balance++;
    }
    if ((sync_flags & XRING_VPU_DMA_BUF_SYNC_READ) != 0u)
        s->sync_read_calls++;
    if ((sync_flags & XRING_VPU_DMA_BUF_SYNC_WRITE) != 0u)
        s->sync_write_calls++;
    return s->inner.sync_fn(s->inner.user_ctx, handle, buf, sync_flags);
}

static void r5_spy_free(void *uctx, void *handle, struct xring_vpu_dmabuf *buf)
{
    struct r5_dma_spy *s = (struct r5_dma_spy *)uctx;
    s->free_calls++;
    s->inner.unmap_and_free_fn(s->inner.user_ctx, handle, buf);
}

static void r5_spy_init(struct r5_dma_spy *s, const struct xring_vpu_dmabuf_ops *base,
                        struct xring_vpu_dmabuf_ops *out_ops)
{
    memset(s, 0, sizeof(*s));
    s->inner = *base;
    memset(out_ops, 0, sizeof(*out_ops));
    out_ops->open_ctx_fn = r5_spy_open;
    out_ops->close_ctx_fn = r5_spy_close;
    out_ops->alloc_and_map_fn = r5_spy_alloc;
    out_ops->sync_fn = r5_spy_sync;
    out_ops->unmap_and_free_fn = r5_spy_free;
    out_ops->user_ctx = s;
}

static void test_r5_dmabuf_heap_sync_and_regressions(const char *tmp_dir)
{
    static const char k_custom_heap[] = "/dev/dma_heap/custom-r5-test";

    /* 1) Default heap priority constants & POSIX open_ctx fallback guard:
     * system-uncached primary, system fallback ONLY on ENOENT/ENODEV (never on EACCES or explicit --heap). */
    CHECK(strcmp(XRING_VPU_DMA_HEAP_DEFAULT_PRIMARY, "/dev/dma_heap/system-uncached") == 0);
    CHECK(strcmp(XRING_VPU_DMA_HEAP_DEFAULT_FALLBACK, "/dev/dma_heap/system") == 0);
    {
        struct xring_vpu_dmabuf_ops pos_dma;
        void *h = NULL;
        char reg_path[512], miss_path[512];
        int fd;
        xring_vpu_posix_dmabuf_ops(&pos_dma);
        CHECK(pos_dma.open_ctx_fn(pos_dma.user_ctx, NULL, NULL, NULL) == -EINVAL);
        CHECK(snprintf(reg_path, sizeof(reg_path), "%s/r5_not_chardev", tmp_dir) > 0);
        CHECK(snprintf(miss_path, sizeof(miss_path), "%s/r5_missing_heap", tmp_dir) > 0);
        fd = open(reg_path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(fd >= 0);
        close(fd);
        CHECK(pos_dma.open_ctx_fn(pos_dma.user_ctx, reg_path, NULL, &h) == -ENODEV && h == NULL);
        CHECK(pos_dma.open_ctx_fn(pos_dma.user_ctx, miss_path, NULL, &h) == -ENOENT && h == NULL);
        (void)unlink(reg_path);
    }

    /* 2) All 6 codecs: NULL dma_heap_path forwards NULL (never hardcoded /dev/dma_heap/system),
     * explicit dma_heap_path forwards verbatim, sync_fn==NULL fails closed (-EINVAL), and
     * normal runs balance SYNC_START == SYNC_END with both READ and WRITE sync coverage. */

    /* 2a) H.264 decode */
    {
        struct xring_vpu_h264_mock_vdec *m =
            (struct xring_vpu_h264_mock_vdec *)calloc(1u, sizeof(*m));
        struct xring_vpu_dev_ops dops;
        struct xring_vpu_dmabuf_ops dma_base, dma_spy, dma_nosync;
        struct r5_dma_spy spy;
        xring_vpu_read_status_fn st_fn = NULL;
        void *st_ctx = NULL;
        struct xring_vpu_h264_decode_opts opts;
        struct xring_vpu_h264_decode_result *res =
            (struct xring_vpu_h264_decode_result *)calloc(1u, sizeof(*res));
        uint8_t bs[256];
        size_t bs_len = 0u, plen = 0u;
        uint8_t *pix = NULL;

        CHECK(m && res);
        CHECK(xring_vpu_h264_synth_test_idr(64u, 64u, bs, sizeof(bs), &bs_len) == 0);
        CHECK(xring_vpu_h264_mock_vdec_init(m) == 0);
        xring_vpu_h264_mock_vdec_get_ops(m, &dops, &st_fn, &st_ctx, &dma_base);
        r5_spy_init(&spy, &dma_base, &dma_spy);
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        opts.dev_ops = &dops;
        opts.read_status_fn = st_fn;
        opts.status_ctx = st_ctx;
        opts.dmabuf_ops = &dma_spy;
        CHECK(xring_vpu_h264_decode_idr_frame(bs, bs_len, &opts, &pix, &plen, res) == 0);
        CHECK(spy.open_calls == 1u && spy.last_heap_was_null);
        CHECK(spy.alloc_calls == spy.free_calls && spy.alloc_calls > 0u);
        CHECK(!spy.sync_order_error && spy.sync_balance == 0 &&
              spy.sync_start_calls == spy.sync_end_calls &&
              spy.sync_write_calls > 0u && spy.sync_read_calls > 0u);
        free(pix); pix = NULL;
        opts.dma_heap_path = k_custom_heap;
        CHECK(xring_vpu_h264_decode_idr_frame(bs, bs_len, &opts, &pix, &plen, res) == 0);
        CHECK(!spy.last_heap_was_null && strcmp(spy.last_heap, k_custom_heap) == 0);
        free(pix); pix = NULL;
        dma_nosync = dma_base;
        dma_nosync.sync_fn = NULL;
        opts.dmabuf_ops = &dma_nosync;
        CHECK(xring_vpu_h264_decode_idr_frame(bs, bs_len, &opts, &pix, &plen, res) == -EINVAL);
        CHECK(pix == NULL);
        xring_vpu_h264_mock_vdec_destroy(m);
        free(res); free(m);
    }

    /* 2b) HEVC decode */
    {
        struct xring_vpu_hevc_mock_vdec *m =
            (struct xring_vpu_hevc_mock_vdec *)calloc(1u, sizeof(*m));
        struct xring_vpu_dev_ops dops;
        struct xring_vpu_dmabuf_ops dma_base, dma_spy, dma_nosync;
        struct r5_dma_spy spy;
        xring_vpu_read_status_fn st_fn = NULL;
        void *st_ctx = NULL;
        struct xring_vpu_hevc_decode_opts opts;
        struct xring_vpu_hevc_decode_result *res =
            (struct xring_vpu_hevc_decode_result *)calloc(1u, sizeof(*res));
        uint8_t bs[512];
        size_t bs_len = 0u, plen = 0u;
        uint8_t *pix = NULL;

        CHECK(m && res);
        CHECK(xring_vpu_hevc_synth_test_idr(64u, 64u, false, bs, sizeof(bs), &bs_len) == 0);
        CHECK(xring_vpu_hevc_mock_vdec_init(m) == 0);
        xring_vpu_hevc_mock_vdec_get_ops(m, &dops, &st_fn, &st_ctx, &dma_base);
        r5_spy_init(&spy, &dma_base, &dma_spy);
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        opts.dev_ops = &dops;
        opts.read_status_fn = st_fn;
        opts.status_ctx = st_ctx;
        opts.dmabuf_ops = &dma_spy;
        CHECK(xring_vpu_hevc_decode_frame(bs, bs_len, &opts, &pix, &plen, res) == 0);
        CHECK(spy.open_calls == 1u && spy.last_heap_was_null);
        CHECK(spy.alloc_calls == spy.free_calls && spy.alloc_calls > 0u);
        CHECK(!spy.sync_order_error && spy.sync_balance == 0 &&
              spy.sync_start_calls == spy.sync_end_calls &&
              spy.sync_write_calls > 0u && spy.sync_read_calls > 0u);
        free(pix); pix = NULL;
        opts.dma_heap_path = k_custom_heap;
        CHECK(xring_vpu_hevc_decode_frame(bs, bs_len, &opts, &pix, &plen, res) == 0);
        CHECK(!spy.last_heap_was_null && strcmp(spy.last_heap, k_custom_heap) == 0);
        free(pix); pix = NULL;
        dma_nosync = dma_base;
        dma_nosync.sync_fn = NULL;
        opts.dmabuf_ops = &dma_nosync;
        CHECK(xring_vpu_hevc_decode_frame(bs, bs_len, &opts, &pix, &plen, res) == -EINVAL);
        CHECK(pix == NULL);
        xring_vpu_hevc_mock_vdec_destroy(m);
        free(res); free(m);
    }

    /* 2c) VP9 decode */
    {
        struct xring_vpu_vp9_mock_vdec *m =
            (struct xring_vpu_vp9_mock_vdec *)calloc(1u, sizeof(*m));
        struct xring_vpu_dev_ops dops;
        struct xring_vpu_dmabuf_ops dma_base, dma_spy, dma_nosync;
        struct r5_dma_spy spy;
        xring_vpu_read_status_fn st_fn = NULL;
        void *st_ctx = NULL;
        struct xring_vpu_vp9_decode_opts opts;
        struct xring_vpu_vp9_decode_result *res =
            (struct xring_vpu_vp9_decode_result *)calloc(1u, sizeof(*res));
        uint8_t bs[256];
        size_t bs_len = 0u, plen = 0u;
        uint8_t *pix = NULL;

        CHECK(m && res);
        CHECK(xring_vpu_vp9_synth_test_keyframe(64u, 64u, false, true, bs, sizeof(bs), &bs_len) == 0);
        CHECK(xring_vpu_vp9_mock_vdec_init(m) == 0);
        xring_vpu_vp9_mock_vdec_get_ops(m, &dops, &st_fn, &st_ctx, &dma_base);
        r5_spy_init(&spy, &dma_base, &dma_spy);
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        opts.dev_ops = &dops;
        opts.read_status_fn = st_fn;
        opts.status_ctx = st_ctx;
        opts.dmabuf_ops = &dma_spy;
        CHECK(xring_vpu_vp9_decode_frame(bs, bs_len, &opts, &pix, &plen, res) == 0);
        CHECK(spy.open_calls == 1u && spy.last_heap_was_null);
        CHECK(spy.alloc_calls == spy.free_calls && spy.alloc_calls > 0u);
        CHECK(!spy.sync_order_error && spy.sync_balance == 0 &&
              spy.sync_start_calls == spy.sync_end_calls &&
              spy.sync_write_calls > 0u && spy.sync_read_calls > 0u);
        free(pix); pix = NULL;
        opts.dma_heap_path = k_custom_heap;
        CHECK(xring_vpu_vp9_decode_frame(bs, bs_len, &opts, &pix, &plen, res) == 0);
        CHECK(!spy.last_heap_was_null && strcmp(spy.last_heap, k_custom_heap) == 0);
        free(pix); pix = NULL;
        dma_nosync = dma_base;
        dma_nosync.sync_fn = NULL;
        opts.dmabuf_ops = &dma_nosync;
        CHECK(xring_vpu_vp9_decode_frame(bs, bs_len, &opts, &pix, &plen, res) == -EINVAL);
        CHECK(pix == NULL);
        xring_vpu_vp9_mock_vdec_destroy(m);
        free(res); free(m);
    }

    /* 2d) AV1 decode + inter force_integer_mv -> swreg[8][16] check */
    {
        struct xring_vpu_av1_mock_vdec *m =
            (struct xring_vpu_av1_mock_vdec *)calloc(1u, sizeof(*m));
        struct xring_vpu_dev_ops dops;
        struct xring_vpu_dmabuf_ops dma_base, dma_spy, dma_nosync;
        struct r5_dma_spy spy;
        xring_vpu_read_status_fn st_fn = NULL;
        void *st_ctx = NULL;
        struct xring_vpu_av1_decode_opts opts;
        struct xring_vpu_av1_decode_result *res =
            (struct xring_vpu_av1_decode_result *)calloc(1u, sizeof(*res));
        uint8_t bs[256];
        size_t bs_len = 0u, plen = 0u;
        uint8_t *pix = NULL;

        CHECK(m && res);
        CHECK(xring_vpu_av1_synth_test_keyframe(64u, 64u, false, true, bs, sizeof(bs), &bs_len) == 0);
        CHECK(xring_vpu_av1_mock_vdec_init(m) == 0);
        xring_vpu_av1_mock_vdec_get_ops(m, &dops, &st_fn, &st_ctx, &dma_base);
        r5_spy_init(&spy, &dma_base, &dma_spy);
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        opts.dev_ops = &dops;
        opts.read_status_fn = st_fn;
        opts.status_ctx = st_ctx;
        opts.dmabuf_ops = &dma_spy;
        CHECK(xring_vpu_av1_decode_frame(bs, bs_len, &opts, &pix, &plen, res) == 0);
        CHECK(spy.open_calls == 1u && spy.last_heap_was_null);
        CHECK(spy.alloc_calls == spy.free_calls && spy.alloc_calls > 0u);
        CHECK(!spy.sync_order_error && spy.sync_balance == 0 &&
              spy.sync_start_calls == spy.sync_end_calls &&
              spy.sync_write_calls > 0u && spy.sync_read_calls > 0u);
        free(pix); pix = NULL;
        opts.dma_heap_path = k_custom_heap;
        CHECK(xring_vpu_av1_decode_frame(bs, bs_len, &opts, &pix, &plen, res) == 0);
        CHECK(!spy.last_heap_was_null && strcmp(spy.last_heap, k_custom_heap) == 0);
        free(pix); pix = NULL;
        dma_nosync = dma_base;
        dma_nosync.sync_fn = NULL;
        opts.dmabuf_ops = &dma_nosync;
        CHECK(xring_vpu_av1_decode_frame(bs, bs_len, &opts, &pix, &plen, res) == -EINVAL);
        CHECK(pix == NULL);
        xring_vpu_av1_mock_vdec_destroy(m);
        free(res); free(m);
    }

    /* 2e) H.264 encode (zero hardware register regression + heap/SYNC contract) */
    {
        struct xring_vpu_h264_mock_venc *m =
            (struct xring_vpu_h264_mock_venc *)calloc(1u, sizeof(*m));
        struct xring_vpu_dev_ops dops;
        struct xring_vpu_dmabuf_ops dma_base, dma_spy, dma_nosync;
        struct r5_dma_spy spy;
        xring_vpu_read_status_fn st_fn = NULL;
        void *st_ctx = NULL;
        struct xring_vpu_h264_enc_params ep;
        struct xring_vpu_h264_encode_opts opts;
        struct xring_vpu_h264_encode_result *res =
            (struct xring_vpu_h264_encode_result *)calloc(1u, sizeof(*res));
        uint8_t nv12[64u * 64u * 3u / 2u];
        size_t nv_len = 0u, h264_len = 0u;
        uint8_t *h264 = NULL;

        CHECK(m && res);
        CHECK(xring_vpu_h264_enc_synth_nv12_pattern(64u, 64u, 11u, nv12, sizeof(nv12), &nv_len) == 0);
        xring_vpu_h264_enc_params_default(&ep, 64u, 64u, 26u);
        CHECK(xring_vpu_h264_mock_venc_init(m) == 0);
        xring_vpu_h264_mock_venc_get_ops(m, &dops, &st_fn, &st_ctx, &dma_base);
        r5_spy_init(&spy, &dma_base, &dma_spy);
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        opts.dev_ops = &dops;
        opts.read_status_fn = st_fn;
        opts.status_ctx = st_ctx;
        opts.dmabuf_ops = &dma_spy;
        CHECK(xring_vpu_h264_encode_idr_frame(nv12, nv_len, &ep, &opts, &h264, &h264_len, res) == 0);
        CHECK(res->mock_audit_passed);
        /* Lock H.264 encode swreg[2,6,135,224] zero regression */
        CHECK(res->swreg_snapshot[2] == 0x000000F0u &&
              res->swreg_snapshot[6] == 0x00000002u &&
              res->swreg_snapshot[135] == 0x00000000u &&
              res->swreg_snapshot[224] == 0x00000000u);
        CHECK(spy.open_calls == 1u && spy.last_heap_was_null);
        CHECK(spy.alloc_calls == spy.free_calls && spy.alloc_calls == 10u);
        CHECK(!spy.sync_order_error && spy.sync_balance == 0 &&
              spy.sync_start_calls == spy.sync_end_calls &&
              spy.sync_write_calls > 0u && spy.sync_read_calls > 0u);
        free(h264); h264 = NULL;
        opts.dma_heap_path = k_custom_heap;
        CHECK(xring_vpu_h264_encode_idr_frame(nv12, nv_len, &ep, &opts, &h264, &h264_len, res) == 0);
        CHECK(!spy.last_heap_was_null && strcmp(spy.last_heap, k_custom_heap) == 0);
        free(h264); h264 = NULL;
        dma_nosync = dma_base;
        dma_nosync.sync_fn = NULL;
        opts.dmabuf_ops = &dma_nosync;
        CHECK(xring_vpu_h264_encode_idr_frame(nv12, nv_len, &ep, &opts, &h264, &h264_len, res) == -EINVAL);
        CHECK(h264 == NULL);
        xring_vpu_h264_mock_venc_destroy(m);
        free(res); free(m);
    }

    /* 2f) HEVC encode */
    {
        struct xring_vpu_hevc_mock_venc *m =
            (struct xring_vpu_hevc_mock_venc *)calloc(1u, sizeof(*m));
        struct xring_vpu_dev_ops dops;
        struct xring_vpu_dmabuf_ops dma_base, dma_spy, dma_nosync;
        struct r5_dma_spy spy;
        xring_vpu_read_status_fn st_fn = NULL;
        void *st_ctx = NULL;
        struct xring_vpu_hevc_enc_params ep;
        struct xring_vpu_hevc_encode_opts opts;
        struct xring_vpu_hevc_encode_result *res =
            (struct xring_vpu_hevc_encode_result *)calloc(1u, sizeof(*res));
        uint8_t nv12[64u * 64u * 3u / 2u];
        size_t nv_len = 0u, h265_len = 0u;
        uint8_t *h265 = NULL;

        CHECK(m && res);
        CHECK(xring_vpu_hevc_enc_synth_input_pattern(64u, 64u, XRING_VPU_HEVC_ENC_FMT_NV12,
                                                     13u, nv12, sizeof(nv12), &nv_len) == 0);
        xring_vpu_hevc_enc_params_default(&ep, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_NV12);
        CHECK(xring_vpu_hevc_mock_venc_init(m) == 0);
        xring_vpu_hevc_mock_venc_get_ops(m, &dops, &st_fn, &st_ctx, &dma_base);
        r5_spy_init(&spy, &dma_base, &dma_spy);
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        opts.dev_ops = &dops;
        opts.read_status_fn = st_fn;
        opts.status_ctx = st_ctx;
        opts.dmabuf_ops = &dma_spy;
        CHECK(xring_vpu_hevc_encode_idr_frame(nv12, nv_len, &ep, &opts, &h265, &h265_len, res) == 0);
        CHECK(res->mock_audit_passed);
        CHECK(res->swreg_snapshot[6] == 0x00000002u &&
              (res->swreg_snapshot[46] != 0u || res->swreg_snapshot[47] != 0u) &&
              res->swreg_snapshot[118] == 0x00C00007u &&
              res->swreg_snapshot[121] == 0x00004000u &&
              res->swreg_snapshot[213] == 0x00003FE0u &&
              res->swreg_snapshot[224] == 0x42800000u &&
              res->swreg_snapshot[261] == 0x00000400u &&
              res->swreg_snapshot[320] == 0x00000000u &&
              res->swreg_snapshot[350] == 0x00000000u);
        CHECK(spy.open_calls == 1u && spy.last_heap_was_null);
        CHECK(spy.alloc_calls == spy.free_calls && spy.alloc_calls == 9u);
        CHECK(!spy.sync_order_error && spy.sync_balance == 0 &&
              spy.sync_start_calls == spy.sync_end_calls &&
              spy.sync_write_calls > 0u && spy.sync_read_calls > 0u);
        free(h265); h265 = NULL;
        opts.dma_heap_path = k_custom_heap;
        CHECK(xring_vpu_hevc_encode_idr_frame(nv12, nv_len, &ep, &opts, &h265, &h265_len, res) == 0);
        CHECK(!spy.last_heap_was_null && strcmp(spy.last_heap, k_custom_heap) == 0);
        free(h265); h265 = NULL;
        dma_nosync = dma_base;
        dma_nosync.sync_fn = NULL;
        opts.dmabuf_ops = &dma_nosync;
        CHECK(xring_vpu_hevc_encode_idr_frame(nv12, nv_len, &ep, &opts, &h265, &h265_len, res) == -EINVAL);
        CHECK(h265 == NULL);
        xring_vpu_hevc_mock_venc_destroy(m);
        free(res); free(m);
    }

    /* 3) AV1 Inter frame force_integer_mv=0 vs 1 -> swreg[5][3] tracks force_integer_mv while
     * swreg[8][16] stays strictly is_intra (0 on Inter), swreg[5][0]==1 on Inter (OS4 0x93768
     * enters 0x9376c..0x955ec), swreg[9][13:5]==0x3FE0 when mf_count==0, and A/B toggles
     * ab_swreg3_bit6/ab_swreg266_bit30 work. */
    {
        uint8_t seq_pl[64], kf_pl[128], pf_pl[128], stream[512];
        size_t slen, kfl, pfl, spos = 0u, fc = 0u;
        struct xring_vpu_av1_parser_state *pst =
            (struct xring_vpu_av1_parser_state *)calloc(1u, sizeof(*pst));
        struct xring_vpu_av1_frame *fr =
            (struct xring_vpu_av1_frame *)calloc(1u, sizeof(*fr));
        struct xring_vpu_av1_reg_image *rimg =
            (struct xring_vpu_av1_reg_image *)calloc(1u, sizeof(*rimg));
        struct xring_vpu_av1_buf_layout lay;
        struct xring_vpu_av1_hw_bufs hb;
        uint32_t i;
        uint64_t cur = UINT64_C(0x0000000110000000);
        uint64_t step = UINT64_C(0x01000000);

        CHECK(pst && fr && rimg);
        slen = av1_ut_build_seq_pl(seq_pl, sizeof(seq_pl), 128u, 128u, false, true, true, false);
        kfl = av1_ut_build_custom_frame_pl(kf_pl, sizeof(kf_pl), false, true, 0u,
                                           false, false, 16u, false, false);
        pfl = av1_ut_build_custom_frame_pl(pf_pl, sizeof(pf_pl), true, true, 1u,
                                           false, false, 16u, true, false);
        CHECK(slen > 0u && kfl > 0u && pfl > 0u);
        xring_vpu_av1_parser_state_init(pst);
        spos += av1_ut_put_obu(stream + spos, sizeof(stream) - spos, XRING_VPU_AV1_OBU_TEMPORAL_DELIMITER, NULL, 0u);
        spos += av1_ut_put_obu(stream + spos, sizeof(stream) - spos, XRING_VPU_AV1_OBU_SEQUENCE_HEADER, seq_pl, slen);
        spos += av1_ut_put_obu(stream + spos, sizeof(stream) - spos, XRING_VPU_AV1_OBU_FRAME, kf_pl, kfl);
        CHECK(xring_vpu_av1_parse_temporal_unit(stream, spos, pst, fr, 1u, &fc) == 0 && fc == 1u);
        CHECK(xring_vpu_av1_state_commit(pst, fr, fr->prob_tbl, XRING_VPU_AV1_PROBTABLE_BYTES) == 0);

        spos = 0u;
        spos += av1_ut_put_obu(stream + spos, sizeof(stream) - spos, XRING_VPU_AV1_OBU_TEMPORAL_DELIMITER, NULL, 0u);
        spos += av1_ut_put_obu(stream + spos, sizeof(stream) - spos, XRING_VPU_AV1_OBU_FRAME, pf_pl, pfl);
        CHECK(xring_vpu_av1_parse_temporal_unit(stream, spos, pst, fr, 1u, &fc) == 0 && fc == 1u);
        CHECK(xring_vpu_av1_calc_buf_layout(fr, XRING_VPU_AV1_OUT_AUTO, 16u, &lay) == 0);

        memset(&hb, 0, sizeof(hb));
        hb.out_fmt = XRING_VPU_AV1_OUT_NV12;
        hb.stream_buf_iova = cur;    hb.stream_buf_size = 4096u; hb.stream_data_len = spos; cur += step;
        hb.recon_y_iova = cur;       hb.recon_y_bytes = lay.recon_y_alloc_bytes; cur += step;
        hb.recon_c_iova = cur;       hb.recon_c_bytes = lay.recon_c_alloc_bytes; cur += step;
        hb.dmv_base_iova = cur;      hb.dmv_bytes = lay.dmv_alloc_bytes; cur += step;
        hb.prob_in_iova = cur;       hb.prob_in_bytes = lay.prob_in_alloc_bytes; cur += step;
        hb.prob_out_iova = cur;      hb.prob_out_bytes = lay.prob_out_alloc_bytes; cur += step;
        hb.tile_info_iova = cur;     hb.tile_info_bytes = lay.tile_info_alloc_bytes; cur += step;
        hb.global_model_iova = cur;  hb.global_model_bytes = lay.global_model_alloc_bytes; cur += step;
        hb.multicore_sync_iova = cur; hb.multicore_sync_bytes = lay.multicore_sync_bytes; cur += step;
        hb.filter_ctrl_iova = cur;   hb.filter_ctrl_bytes = lay.filter_ctrl_alloc_bytes; cur += step;
        hb.filter_pool_iova = cur;   hb.filter_pool_bytes = lay.filter_pool_alloc_bytes; cur += step;
        hb.pp0_lanczos_iova = cur;   hb.pp0_lanczos_bytes = lay.pp0_lanczos_alloc_bytes; cur += step;
        hb.pp0_y_iova = cur;         hb.pp0_y_bytes = lay.pp0_y_alloc_bytes; cur += step;
        hb.pp0_c_iova = cur;         hb.pp0_c_bytes = lay.pp0_c_alloc_bytes; cur += step;
        hb.pp0_ystride = lay.pp0_ystride;
        hb.pp0_cstride = lay.pp0_cstride;
        for (i = 0u; i < XRING_VPU_AV1_REFS_PER_FRAME; i++) {
            hb.refs[i].valid = true;
            hb.refs[i].width = 128u;
            hb.refs[i].height = 128u;
            hb.refs[i].bit_depth = 8u;
            hb.refs[i].y_iova = cur;        hb.refs[i].y_bytes = lay.recon_y_alloc_bytes;
            hb.refs[i].c_iova = cur + step; hb.refs[i].c_bytes = lay.recon_c_alloc_bytes;
            hb.refs[i].dmv_base_iova = cur + 2u * step; hb.refs[i].dmv_bytes = lay.dmv_alloc_bytes;
        }
        fr->force_integer_mv = 0u;
        CHECK(xring_vpu_av1_build_frame_regs(fr, &hb, rimg) == 0);
        CHECK((rimg->swreg[5] & 1u) == 1u);
        CHECK((rimg->swreg[5] & (1u << 3)) == 0u && (rimg->swreg[8] & (1u << 16)) == 0u);
        CHECK((rimg->swreg[9] & XRING_VPU_AV1_SWREG9_MF_NONE_MASK) == XRING_VPU_AV1_SWREG9_MF_NONE_MASK);
        CHECK((rimg->swreg[3] & XRING_VPU_AV1_SWREG3_BIT6_EC) == XRING_VPU_AV1_SWREG3_BIT6_EC &&
              rimg->swreg[266] == 0x40000000u);
        CHECK(rimg->swreg[10] == 0x00020401u && ((rimg->swreg[11] >> 30) & 3u) == 3u);
        CHECK(((rimg->swreg[12] >> 16) & 7u) == 0u && ((rimg->swreg[13] >> 3) & 0x3Fu) == 0u);

        /* Verify inter comp_fixed_ref (sw[12][18:16]) & comp_var_ref[0..1] (sw[13][8:3]) packing & bounds */
        fr->comp_fixed_ref = 5u;
        fr->comp_var_ref[0] = 3u;
        fr->comp_var_ref[1] = 6u;
        CHECK(xring_vpu_av1_build_frame_regs(fr, &hb, rimg) == 0);
        CHECK(((rimg->swreg[12] >> 16) & 7u) == 5u &&
              ((rimg->swreg[13] >> 3) & 7u) == 3u &&
              ((rimg->swreg[13] >> 6) & 7u) == 6u);
        fr->comp_fixed_ref = 8u;
        CHECK(xring_vpu_av1_build_frame_regs(fr, &hb, rimg) == -EINVAL);
        fr->comp_fixed_ref = 0u; fr->comp_var_ref[0] = 0u; fr->comp_var_ref[1] = 0u;

        fr->force_integer_mv = 1u;
        CHECK(xring_vpu_av1_build_frame_regs(fr, &hb, rimg) == 0);
        CHECK((rimg->swreg[5] & 1u) == 1u);
        CHECK((rimg->swreg[5] & (1u << 3)) != 0u && (rimg->swreg[8] & (1u << 16)) == 0u);
        hb.ab.ab_swreg3_bit6_zero = true;
        hb.ab.ab_swreg266_bit30_zero = true;
        hb.ab.ab_swreg10_bit0_zero = true;
        hb.ab.ab_swreg11_tilemag0 = true;
        CHECK(xring_vpu_av1_build_frame_regs(fr, &hb, rimg) == 0);
        CHECK((rimg->swreg[3] & XRING_VPU_AV1_SWREG3_BIT6_EC) == 0u);
        CHECK(rimg->swreg[266] == XRING_VPU_AV1_SWREG266_ZERO);
        CHECK(rimg->swreg[10] == 0x00020400u && ((rimg->swreg[11] >> 30) & 3u) == 0u);
        hb.ab.ab_tile_transpose_1x1 = true;
        CHECK(xring_vpu_av1_build_frame_regs(fr, &hb, rimg) == -EINVAL);

        free(rimg); free(fr); free(pst);
    }

    /* 4) R7 Probe-AV1-HwState read-only post-STALL capture: PASS, simulated 0x00040100 timeout,
     * and safe degraded fallback (small status slot / missing AXIFE) with zero leaks. */
    {
        uint8_t kf[256];
        size_t klen = 0u;
        struct xring_vpu_av1_mock_vdec *m =
            (struct xring_vpu_av1_mock_vdec *)calloc(1u, sizeof(*m));
        struct xring_vpu_dev_ops dops;
        struct xring_vpu_dmabuf_ops dma;
        xring_vpu_read_status_fn st_fn = NULL;
        void *st_ctx = NULL;
        struct xring_vpu_av1_decode_opts opts;
        struct xring_vpu_av1_decode_result *res =
            (struct xring_vpu_av1_decode_result *)calloc(1u, sizeof(*res));
        uint8_t *pix = NULL;
        size_t plen = 0u;

        CHECK(m && res);
        CHECK(xring_vpu_av1_synth_test_keyframe(128u, 128u, false, true, kf, sizeof(kf), &klen) == 0);
        CHECK(xring_vpu_av1_mock_vdec_init(m) == 0);
        xring_vpu_av1_mock_vdec_get_ops(m, &dops, &st_fn, &st_ctx, &dma);

        /* 4a) Normal PASS with Probe-AV1-HwState enabled */
        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        opts.probe_hwstate = true;
        opts.dev_ops = &dops;
        opts.read_status_fn = st_fn;
        opts.status_ctx = st_ctx;
        opts.dmabuf_ops = &dma;
        CHECK(xring_vpu_av1_decode_frame(kf, klen, &opts, &pix, &plen, res) == 0);
        CHECK(res->vcmd_word_count == XRING_VPU_AV1_VCMD_PROBE_WORDS);
        CHECK(res->hwstate_probe.requested && res->hwstate_probe.valid && !res->hwstate_probe.degraded);
        CHECK(res->hwstate_probe.readable_mask == 0x1Fu);
        CHECK(res->hwstate_probe.swreg_309 == XRING_VPU_HW_BUILD_ID_VC9000D);
        CHECK(res->hwstate_probe.swreg_0_15[0] == XRING_VPU_AV1_HW_ID);
        CHECK(res->hwstate_probe.swreg_0_15[1] == XRING_VPU_SWREG1_DEC_RDY_INT);
        CHECK(res->hwstate_probe.swreg_0_15[3] == res->last_swreg[3]);
        CHECK(res->hwstate_probe.swreg_0_15[10] == 0x00020401u);
        CHECK(res->hwstate_probe.swreg_50_57[0] == 0x05003501u);
        CHECK(res->hwstate_probe.swreg_166_183[0] == res->last_swreg[166]);
        CHECK(res->hwstate_probe.axife[0x28u >> 2] != 0u);
        CHECK(res->dmabufs_allocated == res->dmabufs_freed);
        free(pix); pix = NULL;

        /* 4b) Simulated post-STALL HW timeout (swreg[1]=0x00040100) still captures full probe! */
        m->inject_swreg1 = 0x00040100u;
        CHECK(xring_vpu_av1_decode_frame(kf, klen, &opts, &pix, &plen, res) == -EIO);
        CHECK(pix == NULL && res->dmabufs_allocated == res->dmabufs_freed);
        CHECK(res->hwstate_probe.valid && !res->hwstate_probe.degraded);
        CHECK(res->hwstate_probe.readable_mask == 0x1Fu);
        CHECK(res->hwstate_probe.swreg_0_15[1] == 0x00040100u);
        CHECK(res->hwstate_probe.swreg_309 == XRING_VPU_HW_BUILD_ID_VC9000D);
        CHECK(res->hwstate_probe.swreg_50_57[0] == 0x05003501u);
        m->inject_swreg1 = 0u;

        /* 4c) Safe degradation when status slot is too small or AXIFE is absent */
        m->inject_small_status_slot = true;
        CHECK(xring_vpu_av1_decode_frame(kf, klen, &opts, &pix, &plen, res) == 0);
        CHECK(res->vcmd_word_count == XRING_VPU_AV1_VCMD_WORDS);
        CHECK(res->hwstate_probe.requested && res->hwstate_probe.valid && res->hwstate_probe.degraded);
        CHECK(res->hwstate_probe.readable_mask == XRING_VPU_AV1_PROBE_HAS_SW309);
        CHECK(res->hwstate_probe.swreg_309 == XRING_VPU_HW_BUILD_ID_VC9000D);
        CHECK(res->dmabufs_allocated == res->dmabufs_freed);
        free(pix); pix = NULL;

        m->inject_small_status_slot = false;
        m->axife_off = XRING_VPU_SUBMOD_NONE;
        CHECK(xring_vpu_av1_decode_frame(kf, klen, &opts, &pix, &plen, res) == 0);
        CHECK(res->hwstate_probe.valid && res->hwstate_probe.degraded);
        CHECK((res->hwstate_probe.readable_mask & XRING_VPU_AV1_PROBE_HAS_AXIFE) == 0u);
        CHECK((res->hwstate_probe.readable_mask & XRING_VPU_AV1_PROBE_HAS_SW50_57) != 0u);
        CHECK(res->dmabufs_allocated == res->dmabufs_freed);
        free(pix); pix = NULL;

        /* 4d) Stale unzeroed DMA status_buf under VCMD BUSERR must degrade (zero stale leak) */
        m->axife_off = 0x0400u;
        m->inject_exe_status = XRING_VCMD_EXE_BUSERR;
        CHECK(xring_vpu_av1_decode_frame(kf, klen, &opts, &pix, &plen, res) == -EIO);
        CHECK(pix == NULL && res->dmabufs_allocated == res->dmabufs_freed);
        CHECK(res->exe_status == XRING_VCMD_EXE_BUSERR);
        CHECK(res->hwstate_probe.requested && res->hwstate_probe.valid && res->hwstate_probe.degraded);
        CHECK(res->hwstate_probe.readable_mask == XRING_VPU_AV1_PROBE_HAS_SW309);
        CHECK(res->hwstate_probe.axife[0x28u >> 2] == 0u);
        CHECK(res->hwstate_probe.swreg_50_57[0] == 0u);
        CHECK(res->hwstate_probe.swreg_0_15[1] == 0u);
        CHECK(res->hwstate_probe.swreg_309 == XRING_VPU_HW_BUILD_ID_VC9000D);
        m->inject_exe_status = 0u;

        xring_vpu_av1_mock_vdec_destroy(m);
        free(res); free(m);
    }
}

struct p1_27_sync_fail_ctx {
    struct xring_vpu_dmabuf_ops inner;
    uint32_t read_end_seen;
    uint32_t fail_on_read_end; /* 1-based READ END call to fail */
    int      fail_rc;
};

static int p1_27_open(void *u, const char *h, const char *i, void **o)
{
    struct p1_27_sync_fail_ctx *c = (struct p1_27_sync_fail_ctx *)u;
    return c->inner.open_ctx_fn(c->inner.user_ctx, h, i, o);
}

static void p1_27_close(void *u, void *h)
{
    struct p1_27_sync_fail_ctx *c = (struct p1_27_sync_fail_ctx *)u;
    c->inner.close_ctx_fn(c->inner.user_ctx, h);
}

static int p1_27_alloc(void *u, void *h, size_t sz, uint32_t fl, struct xring_vpu_dmabuf *b)
{
    struct p1_27_sync_fail_ctx *c = (struct p1_27_sync_fail_ctx *)u;
    return c->inner.alloc_and_map_fn(c->inner.user_ctx, h, sz, fl, b);
}

static int p1_27_sync(void *u, void *h, struct xring_vpu_dmabuf *b, uint64_t fl)
{
    struct p1_27_sync_fail_ctx *c = (struct p1_27_sync_fail_ctx *)u;
    if ((fl & (XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_READ)) ==
        (XRING_VPU_DMA_BUF_SYNC_END | XRING_VPU_DMA_BUF_SYNC_READ)) {
        c->read_end_seen++;
        if (c->fail_on_read_end > 0u && c->read_end_seen == c->fail_on_read_end)
            return c->fail_rc;
    }
    return c->inner.sync_fn(c->inner.user_ctx, h, b, fl);
}

static void p1_27_free(void *u, void *h, struct xring_vpu_dmabuf *b)
{
    struct p1_27_sync_fail_ctx *c = (struct p1_27_sync_fail_ctx *)u;
    c->inner.unmap_and_free_fn(c->inner.user_ctx, h, b);
}

struct p1_28_race_arg {
    struct xring_vpu_session *sess;
    struct mock_vdec         *mock;
    atomic_int               *stop;
    uint32_t                  tid;
    int                       bad_rc;
    uint32_t                  non_ready_hits;
};

static int p1_28_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    int rc = mv_ioctl(ctx, fd, req, arg);
    if (rc == 0 && req == XRING_VPU_IOC_GET_CMDBUF_PARAM && arg) {
        struct xring_vpu_cmdbuf_mem_param *mp = (struct xring_vpu_cmdbuf_mem_param *)arg;
        mp->status_cmdbuf_unit_size = XRING_VPU_VDEC_SLOT_BYTES;
        mp->status_cmdbuf_total_size = XRING_VPU_VDEC_CMDBUF_POOL_SIZE;
        mp->mmu_phy_status_cmdbuf_addr = 0x8F000000u;
    } else if (rc == 0 && req == XRING_VPU_IOC_RESERVE_CMDBUF && arg) {
        struct xring_vpu_vcmd_exchange_param *ex = (struct xring_vpu_vcmd_exchange_param *)arg;
        ex->cmdbuf_id &= 3u;
    }
    return rc;
}

static int p1_28_dummy_slot_build(void *ctx, uint16_t cmdbuf_id, uint64_t status_slot_iova,
                                  uint32_t *out_words, size_t max_words, size_t *out_wc)
{
    struct xring_vpu_vcmd_builder vb;
    (void)ctx; (void)cmdbuf_id;
    if (xring_vpu_vcmd_init(&vb, out_words, max_words) != 0)
        return -EINVAL;
    if (xring_vpu_vcmd_build_noop_v150(&vb, status_slot_iova ? status_slot_iova : UINT64_C(0x18F000000)) != 0)
        return -ENOSPC;
    *out_wc = vb.len_words;
    return 0;
}

static void *p1_28_submit_worker(void *arg)
{
    struct p1_28_race_arg *a = (struct p1_28_race_arg *)arg;
    struct xring_vpu_vcmd_builder vb;
    uint32_t words[64];
    size_t wc;
    uint32_t exe = 0u;
    uint32_t iter;

    memset(words, 0, sizeof(words));
    if (xring_vpu_vcmd_init(&vb, words, 64u) != 0 ||
        xring_vpu_vcmd_build_noop_v150(&vb, UINT64_C(0x18F000000)) != 0) {
        a->bad_rc = 1;
        return NULL;
    }
    wc = vb.len_words;

    for (iter = 0u; iter < 600u && !atomic_load(a->stop); iter++) {
        int rc;
        if ((a->tid & 1u) == 0u) {
            rc = xring_vpu_session_submit_and_wait(a->sess, words, wc,
                                                   XRING_VCMD_PRIO_NORMAL, 0u, &exe);
        } else {
            rc = xring_vpu_session_submit_slot_and_wait(a->sess, p1_28_dummy_slot_build, NULL,
                                                        NULL, NULL, 0u, NULL, 0u,
                                                        XRING_VCMD_PRIO_NORMAL, 0u,
                                                        NULL, NULL, &exe);
        }
        if (rc == -EBADF || rc == -EIO) {
            a->non_ready_hits++;
        } else if (rc != 0) {
            a->bad_rc = 1;
            return NULL;
        }
    }
    return NULL;
}

/*
 * baseline P1-27 & P1-28 regressions:
 *   P1-27: H.264 IDR/stream and HEVC DMA-BUF READ END sync failure MUST NOT publish
 *          frames or advance H.264 DPB state and MUST strictly propagate errno.
 *   P1-28: Concurrent session close vs submit_and_wait / submit_slot_and_wait MUST
 *          compute error code under s->lock (zero TSan data race on s->fd).
 */
static void test_wave3b_p1_27_and_p1_28(void)
{
    /* P1-27a: H.264 single-frame IDR READ END failure -> no frame published, errno propagated, 0 leaks */
    {
        uint8_t bs[512];
        size_t bs_len = 0u;
        struct xring_vpu_h264_mock_vdec *mv =
            (struct xring_vpu_h264_mock_vdec *)calloc(1u, sizeof(*mv));
        struct xring_vpu_dev_ops mdev;
        struct xring_vpu_dmabuf_ops wdma;
        struct p1_27_sync_fail_ctx fc;
        xring_vpu_read_status_fn msfn = NULL;
        void *msctx = NULL;
        struct xring_vpu_h264_decode_opts opts;
        struct xring_vpu_h264_decode_result dres;
        uint8_t *nv12 = NULL;
        size_t nv12_len = 0u;

        CHECK(mv != NULL);
        CHECK(xring_vpu_h264_synth_test_idr(64u, 64u, bs, sizeof(bs), &bs_len) == 0);
        CHECK(xring_vpu_h264_mock_vdec_init(mv) == 0);
        memset(&fc, 0, sizeof(fc));
        fc.fail_on_read_end = 1u;
        fc.fail_rc = -EIO;
        xring_vpu_h264_mock_vdec_get_ops(mv, &mdev, &msfn, &msctx, &fc.inner);
        memset(&wdma, 0, sizeof(wdma));
        wdma.open_ctx_fn = p1_27_open; wdma.close_ctx_fn = p1_27_close;
        wdma.alloc_and_map_fn = p1_27_alloc; wdma.sync_fn = p1_27_sync;
        wdma.unmap_and_free_fn = p1_27_free; wdma.user_ctx = &fc;

        memset(&opts, 0, sizeof(opts));
        opts.mock_mode = true;
        opts.dev_ops = &mdev;
        opts.dmabuf_ops = &wdma;
        opts.read_status_fn = msfn;
        opts.status_ctx = msctx;

        CHECK(xring_vpu_h264_decode_idr_frame(bs, bs_len, &opts, &nv12, &nv12_len, &dres) == -EIO);
        CHECK(fc.read_end_seen == 1u);
        CHECK(nv12 == NULL && nv12_len == 0u);
        CHECK(dres.nv12_size == 0u && dres.out_width == 0u);
        CHECK(mv->alloc_count > 0u && mv->alloc_count == mv->free_count);

        /* Positive control: without fault injection, same mock decodes cleanly */
        fc.fail_on_read_end = 0u;
        fc.read_end_seen = 0u;
        CHECK(xring_vpu_h264_decode_idr_frame(bs, bs_len, &opts, &nv12, &nv12_len, &dres) == 0);
        CHECK(nv12 != NULL && nv12_len == 6144u && dres.out_width == 64u);
        free(nv12);
        CHECK(mv->alloc_count == mv->free_count);
        xring_vpu_h264_mock_vdec_destroy(mv);
        free(mv);
    }

    /* P1-27b: H.264 multi-frame I+P stream READ END failure on frame 0 and frame 1 -> no publish, no DPB advance */
    {
        struct ut_p2_sps_cfg sc;
        struct ut_p2_pps_cfg pc;
        struct ut_p2_slice_cfg sl0, sl1;
        uint8_t strm[512];
        size_t slen;
        uint32_t fail_idx;

        memset(&sc, 0, sizeof(sc));
        memset(&pc, 0, sizeof(pc));
        memset(&sl0, 0, sizeof(sl0));
        sc.profile_idc = 77u; sc.chroma_format_idc = 1u; sc.max_num_ref_frames = 2u;
        sc.mb_w = 4u; sc.mb_h = 4u;
        pc.cabac = 1u;
        sl0.nal_ref_idc = 3u; sl0.nal_unit_type = 5u; sl0.slice_type = 7u; sl0.cabac = 1u;
        sl1 = sl0; sl1.nal_ref_idc = 2u; sl1.nal_unit_type = 1u; sl1.slice_type = 0u;
        sl1.frame_num = 1u; sl1.poc_lsb = 2u;
        slen = ut_p2_emit_sps(strm, 0u, sizeof(strm), &sc);
        slen = ut_p2_emit_pps(strm, slen, sizeof(strm), &pc);
        slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &sl0);
        slen = ut_p2_emit_slice(strm, slen, sizeof(strm), &sl1);
        CHECK(slen > 32u);

        for (fail_idx = 1u; fail_idx <= 2u; fail_idx++) {
            struct xring_vpu_h264_mock_vdec *mv =
                (struct xring_vpu_h264_mock_vdec *)calloc(1u, sizeof(*mv));
            struct xring_vpu_h264_stream_result *sres =
                (struct xring_vpu_h264_stream_result *)calloc(1u, sizeof(*sres));
            struct xring_vpu_dev_ops mdev;
            struct xring_vpu_dmabuf_ops wdma;
            struct p1_27_sync_fail_ctx fc;
            xring_vpu_read_status_fn msfn = NULL;
            void *msctx = NULL;
            struct xring_vpu_h264_decode_opts opts;
            uint8_t *nv12 = NULL;
            size_t nv12_len = 0u;

            CHECK(mv != NULL && sres != NULL);
            CHECK(xring_vpu_h264_mock_vdec_init(mv) == 0);
            memset(&fc, 0, sizeof(fc));
            fc.fail_on_read_end = fail_idx;
            fc.fail_rc = (fail_idx == 1u) ? -EIO : -EFAULT;
            xring_vpu_h264_mock_vdec_get_ops(mv, &mdev, &msfn, &msctx, &fc.inner);
            memset(&wdma, 0, sizeof(wdma));
            wdma.open_ctx_fn = p1_27_open; wdma.close_ctx_fn = p1_27_close;
            wdma.alloc_and_map_fn = p1_27_alloc; wdma.sync_fn = p1_27_sync;
            wdma.unmap_and_free_fn = p1_27_free; wdma.user_ctx = &fc;

            memset(&opts, 0, sizeof(opts));
            opts.mock_mode = true;
            opts.dev_ops = &mdev;
            opts.dmabuf_ops = &wdma;
            opts.read_status_fn = msfn;
            opts.status_ctx = msctx;

            CHECK(xring_vpu_h264_decode_stream(strm, slen, &opts, &nv12, &nv12_len, sres) == fc.fail_rc);
            CHECK(nv12 == NULL && nv12_len == 0u);
            CHECK(sres->total_nv12_bytes == 0u);
            /* Failed frame MUST NOT advance DPB or increment frames_decoded / frames_recorded */
            CHECK(sres->frames_decoded == fail_idx - 1u);
            CHECK(sres->frames_recorded == fail_idx - 1u);
            CHECK(fc.read_end_seen == fail_idx);
            CHECK(mv->alloc_count > 0u && mv->alloc_count == mv->free_count);

            xring_vpu_h264_mock_vdec_destroy(mv);
            free(sres);
            free(mv);
        }
    }

    /* P1-27c: HEVC Main & Main10 READ END failure -> no pixels published, errno propagated, 0 leaks */
    {
        int m10;
        for (m10 = 0; m10 <= 1; m10++) {
            uint8_t bs[512];
            size_t bs_len = 0u;
            struct xring_vpu_hevc_mock_vdec *mv =
                (struct xring_vpu_hevc_mock_vdec *)calloc(1u, sizeof(*mv));
            struct xring_vpu_dev_ops mdev;
            struct xring_vpu_dmabuf_ops wdma;
            struct p1_27_sync_fail_ctx fc;
            xring_vpu_read_status_fn msfn = NULL;
            void *msctx = NULL;
            struct xring_vpu_hevc_decode_opts opts;
            struct xring_vpu_hevc_decode_result hres;
            uint8_t *pix = NULL;
            size_t plen = 0u;

            CHECK(mv != NULL);
            CHECK(xring_vpu_hevc_synth_test_idr(64u, 64u, m10 != 0, bs, sizeof(bs), &bs_len) == 0);
            CHECK(xring_vpu_hevc_mock_vdec_init(mv) == 0);
            memset(&fc, 0, sizeof(fc));
            fc.fail_on_read_end = 1u;
            fc.fail_rc = -EIO;
            xring_vpu_hevc_mock_vdec_get_ops(mv, &mdev, &msfn, &msctx, &fc.inner);
            memset(&wdma, 0, sizeof(wdma));
            wdma.open_ctx_fn = p1_27_open; wdma.close_ctx_fn = p1_27_close;
            wdma.alloc_and_map_fn = p1_27_alloc; wdma.sync_fn = p1_27_sync;
            wdma.unmap_and_free_fn = p1_27_free; wdma.user_ctx = &fc;

            memset(&opts, 0, sizeof(opts));
            opts.mock_mode = true;
            opts.out_fmt = XRING_VPU_HEVC_OUT_AUTO;
            opts.dev_ops = &mdev;
            opts.dmabuf_ops = &wdma;
            opts.read_status_fn = msfn;
            opts.status_ctx = msctx;

            CHECK(xring_vpu_hevc_decode_frame(bs, bs_len, &opts, &pix, &plen, &hres) == -EIO);
            CHECK(fc.read_end_seen == 1u);
            CHECK(pix == NULL && plen == 0u && hres.out_bytes == 0u);
            CHECK(mv->alloc_count == 8u && mv->free_count == 8u);

            xring_vpu_hevc_mock_vdec_destroy(mv);
            free(mv);
        }
    }

    /* P1-28: TSan race check between submit[_slot]_and_wait(FAULT) and concurrent session_close() */
    {
        struct mock_vdec m;
        struct xring_vpu_dev_ops ops;
        struct xring_vpu_session s;
        pthread_t th[4];
        struct p1_28_race_arg ra[4];
        atomic_int stop_flag = 0;
        uint32_t round;
        int i;

        init_mock(&m, 0x90010000u, 0x1FDEu);
        memset(&ops, 0, sizeof(ops));
        ops.open_fn = mv_open; ops.close_fn = mv_close; ops.ioctl_fn = p1_28_ioctl;
        ops.read_regbuf_fn = mv_read_reg; ops.write_cmdbuf_fn = mv_write_cmd;
        ops.user_ctx = &m;

        CHECK(xring_vpu_session_init(&s, &ops, 0x8888ULL) == 0);
        CHECK(xring_vpu_session_open(&s, "/dev/xring_vdec", XRING_VCMD_MOD_DECODER, NULL) == 0);
        /* Force FAULT state while fd >= 0 so submit workers take the non-READY early exit path */
        pthread_mutex_lock(&s.lock);
        s.state = XRING_VPU_DEV_FAULT;
        pthread_mutex_unlock(&s.lock);

        for (i = 0; i < 4; i++) {
            ra[i].sess = &s;
            ra[i].mock = &m;
            ra[i].stop = &stop_flag;
            ra[i].tid = (uint32_t)i;
            ra[i].bad_rc = 0;
            ra[i].non_ready_hits = 0u;
            CHECK(pthread_create(&th[i], NULL, p1_28_submit_worker, &ra[i]) == 0);
        }

        for (round = 0u; round < 120u; round++) {
            CHECK(xring_vpu_session_close(&s) == 0);
            if (xring_vpu_session_open(&s, "/dev/xring_vdec", XRING_VCMD_MOD_DECODER, NULL) == 0) {
                pthread_mutex_lock(&s.lock);
                s.state = XRING_VPU_DEV_FAULT;
                pthread_mutex_unlock(&s.lock);
            }
        }
        atomic_store(&stop_flag, 1);
        {
            uint32_t total_non_ready = 0u;
            for (i = 0; i < 4; i++) {
                pthread_join(th[i], NULL);
                CHECK(ra[i].bad_rc == 0);
                total_non_ready += ra[i].non_ready_hits;
            }
            CHECK(total_non_ready > 0u);
        }
        xring_vpu_session_destroy(&s);
        pthread_mutex_destroy(&m.mu);
    }
}

static int ut_count_open_fds(void)
{
    int fd;
    int cnt = 0;

    for (fd = 0; fd < 1024; fd++) {
        if (fcntl(fd, F_GETFD) != -1)
            cnt++;
    }
    return cnt;
}

int main(int argc, char **argv)
{
    const char *tmp_dir = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : ".vpu_ut_tmp";
    int fd_before = ut_count_open_fds();
    int fd_after;
    int fd_delta;

    test_version_and_errors();
    test_vcmd_opcodes_and_errors();
    test_addr64_and_axife();
    test_pp0_32regs_and_user_cfg();
    test_codecs_and_venc_vui();
    test_rate_control_extension();
    test_device_and_poison_guard();
    test_safe_file_io(tmp_dir);
    test_posix_write_cmdbuf_mmap_and_noop(tmp_dir);
    test_h264_idr_real_frame_decode(tmp_dir);
    test_h264_phase2_multires_cabac_ip();
    test_hevc_8_10bit_decode();
    test_vc9000e_h264_encode();
    test_vp9_8_10bit_decode();
    test_vc9000e_hevc_8_10bit_encode();
    test_r7p1_vc9000e_hevc_implicit_dbf_loopback();
    test_av1_8_10bit_decode();
    test_r5_dmabuf_heap_sync_and_regressions(tmp_dir);
    test_wave3b_p1_27_and_p1_28();
    test_concurrency_tsan(tmp_dir);
    test_fuzz_20000_rounds();

    fd_after = ut_count_open_fds();
    fd_delta = fd_after - fd_before;
    CHECK(fd_delta == 0);

    if (atomic_load(&g_fails) != 0u) {
        fprintf(stderr, "VPU_UNIT_SUITE_FAIL checks=%u fails=%u fd_delta=%d\n",
                atomic_load(&g_checks), atomic_load(&g_fails), fd_delta);
        return 1;
    }
    printf("VPU_UNIT_SUITE_PASS checks=%u fuzz_rounds=20000 fd_delta=%d\n",
           atomic_load(&g_checks), fd_delta);
    return 0;
}
