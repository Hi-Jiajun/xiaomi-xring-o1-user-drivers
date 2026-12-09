/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_vcmd.h - VCMD v1.5.0 command buffer builder, strict parser,
 * validator, 64-bit DMA address encoder, and AXIFE 4-register emitter.
 */
#ifndef XRING_VPU_VCMD_H
#define XRING_VPU_VCMD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "xring_vpu_uapi.h"

#ifndef XRING_VPU_API
#if defined(__GNUC__) || defined(__clang__)
#define XRING_VPU_API __attribute__((visibility("default")))
#else
#define XRING_VPU_API
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Caller-owned 64-bit aligned VCMD stream buffer builder (words in LE u32). */
struct xring_vpu_vcmd_builder {
    uint32_t *words;
    size_t    cap_words;   /* must be even (8-byte aligned capacity) */
    size_t    len_words;   /* always even after every completed instruction */
    uint32_t  insn_count;
    bool      terminated;  /* set after OPCODE_END or OPCODE_JMP */
};

/* Decoded single VCMD instruction view. */
struct xring_vpu_vcmd_insn {
    uint32_t        opcode;        /* raw opcode bits [31:27] */
    uint32_t        raw_header;    /* word[0] */
    size_t          word_offset;   /* start index in u32 stream */
    size_t          word_count;    /* even number of u32 words consumed */
    uint16_t        reg_byte_addr; /* WREG / RREG / CLRINT byte offset */
    uint16_t        reg_count;     /* WREG / RREG decoded count (1..1024) */
    uint8_t         addr_mode;     /* 0=INC, 1=FIX */
    uint8_t         flag_im;       /* STALL immediate flag */
    uint8_t         flag_rdy;      /* JMP ready flag */
    uint8_t         flag_ie;       /* JMP interrupt enable flag */
    uint8_t         clrint_optype; /* CLRINT optype 0..2 */
    uint16_t        intr_mask;     /* STALL mask / INT id / JMP next_len */
    uint32_t        clrint_mask;   /* CLRINT word[1] bitmask */
    uint32_t        jmp_next_id;   /* JMP word[3] cmdbuf id */
    uint64_t        dma_addr;      /* RREG / JMP 64-bit IOVA */
    const uint32_t *wreg_data;     /* points into stream for WREG */
};

/* Summary produced by xring_vpu_vcmd_validate_stream(). */
struct xring_vpu_vcmd_stats {
    size_t   total_bytes;
    size_t   total_words;
    uint32_t insn_count;
    uint32_t wreg_count;
    uint32_t wreg_total_regs;
    uint32_t rreg_count;
    uint32_t stall_count;
    uint32_t clrint_count;
    uint32_t jmp_count;
    uint32_t nop_count;
    uint32_t int_count;
    uint32_t end_count;
    bool     has_terminator;
};

/* Validation flags for xring_vpu_vcmd_validate_stream(). */
#define XRING_VCMD_VAL_REQUIRE_END      (1u << 0)
#define XRING_VCMD_VAL_REQUIRE_ZERO_PAD (1u << 1)
#define XRING_VCMD_VAL_STRICT_IOVA      (1u << 2)

/* Initialize builder over caller-provided u32 buffer (cap_words rounded down to even). */
XRING_VPU_API int xring_vpu_vcmd_init(struct xring_vpu_vcmd_builder *b,
                                      uint32_t *buf, size_t cap_words);
XRING_VPU_API void xring_vpu_vcmd_reset(struct xring_vpu_vcmd_builder *b);
XRING_VPU_API size_t xring_vpu_vcmd_size_bytes(const struct xring_vpu_vcmd_builder *b);

/* Compute exact 32-bit word count for a WREG instruction (1..1024 regs). Returns 0 if invalid. */
XRING_VPU_API size_t xring_vpu_vcmd_wreg_words(uint32_t reg_count);

/* Instruction encoders (all fail-closed without mutating b->len_words on error). */
XRING_VPU_API int xring_vpu_vcmd_emit_wreg(struct xring_vpu_vcmd_builder *b,
                                           uint32_t reg_byte_addr,
                                           const uint32_t *vals,
                                           uint32_t count,
                                           uint8_t addr_mode);
XRING_VPU_API int xring_vpu_vcmd_emit_wreg1(struct xring_vpu_vcmd_builder *b,
                                            uint32_t reg_byte_addr,
                                            uint32_t val);
XRING_VPU_API int xring_vpu_vcmd_emit_rreg(struct xring_vpu_vcmd_builder *b,
                                           uint32_t reg_byte_addr,
                                           uint32_t count,
                                           uint64_t dst_iova,
                                           uint8_t addr_mode);
XRING_VPU_API int xring_vpu_vcmd_emit_stall(struct xring_vpu_vcmd_builder *b,
                                            uint8_t immediate,
                                            uint16_t intr_mask);
XRING_VPU_API int xring_vpu_vcmd_emit_clrint(struct xring_vpu_vcmd_builder *b,
                                             uint8_t optype,
                                             uint32_t reg_byte_addr,
                                             uint32_t bitmask);
XRING_VPU_API int xring_vpu_vcmd_emit_jmp(struct xring_vpu_vcmd_builder *b,
                                          uint8_t rdy,
                                          uint8_t ie,
                                          uint16_t next_len_qwords,
                                          uint64_t next_iova,
                                          uint32_t next_id);
XRING_VPU_API int xring_vpu_vcmd_emit_nop(struct xring_vpu_vcmd_builder *b);
XRING_VPU_API int xring_vpu_vcmd_emit_int(struct xring_vpu_vcmd_builder *b,
                                          uint16_t int_id);
XRING_VPU_API int xring_vpu_vcmd_emit_end(struct xring_vpu_vcmd_builder *b);

/*
 * Build a harmless VCMD v1.5.0 kernel-framed no-op probe stream into an empty
 * builder (b->len_words == 0):
 *   RREG(1, 0x0068) + NOP + RREG(27, 0x0000) + END (12 words = 48 bytes).
 * placeholder_iova must be a non-zero 4-byte aligned 64-bit IOVA with at least
 * 128 bytes of non-wrapping headroom; on VCMD > v1.0.C the kernel's
 * _set_rreg_addr() patches both RREG destinations to reg_mem_ba on LINK_RUN.
 */
XRING_VPU_API int xring_vpu_vcmd_build_noop_v150(struct xring_vpu_vcmd_builder *b,
                                                 uint64_t placeholder_iova);

/* Emit sparse non-zero/dirty register bank via coalesced OPCODE_WREG runs. */
XRING_VPU_API int xring_vpu_vcmd_emit_reg_bank(struct xring_vpu_vcmd_builder *b,
                                               uint32_t submod_base_byte_addr,
                                               const uint32_t *regs,
                                               const uint8_t *dirty_mask,
                                               uint32_t reg_count);

/*
 * Full DMA_BIT_MASK(64) address pair encoder/decoder (MSB at reg_msb, LSB at
 * reg_msb + 1, matching VC9000D hardware layout where offset is LSB and
 * offset - 4 is MSB). Rejects zero (unless allow_zero), misaligned IOVA,
 * power-of-two invalid alignment, or address+span 64-bit wraparound.
 */
XRING_VPU_API int xring_vpu_addr64_validate(uint64_t iova, uint64_t span_bytes,
                                            uint64_t align_bytes, bool allow_zero);
XRING_VPU_API int xring_vpu_addr64_encode_pair(uint32_t *regs, uint32_t max_regs,
                                               uint32_t msb_swreg, uint32_t lsb_swreg,
                                               uint64_t iova, uint64_t align_bytes,
                                               bool allow_zero);
XRING_VPU_API int xring_vpu_addr64_decode_pair(const uint32_t *regs, uint32_t max_regs,
                                               uint32_t msb_swreg, uint32_t lsb_swreg,
                                               uint64_t *out_iova);
XRING_VPU_API int xring_vpu_vcmd_emit_addr64(struct xring_vpu_vcmd_builder *b,
                                             uint32_t submod_base_byte_addr,
                                             uint32_t msb_swreg,
                                             uint64_t iova,
                                             uint64_t align_bytes);

/*
 * Emit AXIFE configuration registers matching DWLConfigureCmdBufForAxiFe:
 *   normal mode (secure_mode=false): 4 regs (+0x74=0, +0x88=0xf, +0x2c=0, +0x28=2)
 *   secure mode (secure_mode=true):  3 regs (+0x74=1, +0x88=0xf, +0x28=2)
 */
XRING_VPU_API int xring_vpu_axife_emit(struct xring_vpu_vcmd_builder *b,
                                       uint16_t axife_base_byte_addr,
                                       bool secure_mode);

/* Serialize builder to/from explicit little-endian byte buffer. */
XRING_VPU_API int xring_vpu_vcmd_to_le_bytes(const struct xring_vpu_vcmd_builder *b,
                                             uint8_t *out, size_t out_cap,
                                             size_t *out_len);
XRING_VPU_API int xring_vpu_vcmd_from_le_bytes(const uint8_t *in, size_t in_len,
                                               uint32_t *words_out, size_t cap_words,
                                               size_t *out_words);

/* Stream parser, validator, comparator, and text/JSON dumper. */
XRING_VPU_API const char *xring_vpu_vcmd_opcode_name(uint32_t opcode);
XRING_VPU_API int xring_vpu_vcmd_parse_next(const uint32_t *words, size_t total_words,
                                            size_t *cursor_word, uint32_t val_flags,
                                            struct xring_vpu_vcmd_insn *out);
XRING_VPU_API int xring_vpu_vcmd_validate_stream(const uint32_t *words, size_t total_words,
                                                 uint32_t val_flags,
                                                 struct xring_vpu_vcmd_stats *out_stats);
/*
 * Verify VCMD > v1.0.C (XRING O1 v1.5.0) kernel _set_rreg_addr() framing:
 *   END-terminated: word[0] is RREG(1, 0x0068), penultimate insn is RREG(27, 0x0000),
 *                   last insn is END.
 *   JMP-terminated: word[0] is leading JMP, word[4] is RREG(1, 0x0068),
 *                   penultimate insn is RREG(27, 0x0000), last insn is JMP.
 */
XRING_VPU_API int xring_vpu_vcmd_verify_kernel_v150_framing(const uint32_t *words,
                                                            size_t total_words,
                                                            bool has_end_cmd);
XRING_VPU_API size_t xring_vpu_vcmd_diff_bytes(const uint8_t *a, size_t a_len,
                                               const uint8_t *b, size_t b_len,
                                               size_t *first_diff_off);
XRING_VPU_API int xring_vpu_vcmd_dump_stream(const uint32_t *words, size_t total_words,
                                             bool json, char *out_buf, size_t out_cap,
                                             size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* XRING_VPU_VCMD_H */
