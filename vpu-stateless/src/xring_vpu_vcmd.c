/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_vcmd.c - VCMD v1.5.0 command buffer builder, strict parser,
 * validator, 64-bit DMA address pair encoder, and AXIFE 4-register emitter.
 */
#include "xring_vpu.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static bool is_pow2_u64(uint64_t v)
{
    return v != 0u && (v & (v - 1u)) == 0u;
}

static bool reg_range_valid(uint32_t reg_byte_addr, uint32_t count, uint8_t addr_mode)
{
    uint64_t last_byte;

    if (count == 0u || count > XRING_VCMD_REG_MAX_COUNT)
        return false;
    if (addr_mode != XRING_VCMD_ADDR_MODE_INC && addr_mode != XRING_VCMD_ADDR_MODE_FIX)
        return false;
    if ((reg_byte_addr & 0x3u) != 0u || reg_byte_addr > 0xFFFCu)
        return false;
    if (addr_mode == XRING_VCMD_ADDR_MODE_INC) {
        last_byte = (uint64_t)reg_byte_addr + ((uint64_t)(count - 1u) * 4u);
        if (last_byte > 0xFFFCu)
            return false;
    }
    return true;
}

static int check_builder_ready(const struct xring_vpu_vcmd_builder *b, size_t need_words)
{
    if (!b || !b->words)
        return -EINVAL;
    if ((b->cap_words & 1u) != 0u || (b->len_words & 1u) != 0u)
        return -EINVAL;
    if (b->len_words > b->cap_words)
        return -EINVAL;
    if (b->terminated)
        return -EPERM;
    if (need_words > b->cap_words - b->len_words)
        return -ENOSPC;
    return 0;
}

static uint32_t decode_vcmd_reg_len(uint32_t header)
{
    uint32_t raw = (header >> 16) & 0x3FFu;
    return (((raw - 1u) & 0x3FFu) + 1u);
}

static uint32_t read_le32(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void write_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

XRING_VPU_API const char *xring_vpu_version_string(void)
{
    return XRING_VPU_VERSION_STR;
}

XRING_VPU_API const char *xring_vpu_strerror(int err)
{
    int code = (err < 0) ? -err : err;

    switch (code) {
    case 0:         return "ok";
    case EINVAL:    return "invalid argument";
    case ENOSPC:    return "buffer too small";
    case EOVERFLOW: return "integer or address overflow";
    case EBADMSG:   return "malformed VCMD or protocol payload";
    case EIO:       return "hardware I/O or poisoned hw_build_id error";
    case EPERM:     return "operation not permitted in current state";
    case EBADF:     return "device session not open";
    case ENOMEM:    return "out of memory";
    case ELOOP:     return "symlink rejected";
    case EFBIG:     return "input exceeds maximum allowed size";
    case ENODEV:    return "device unavailable or not a char device";
    case EBUSY:     return "device or slot busy";
    case ETIMEDOUT: return "operation timed out";
    case ENOENT:    return "file or entry not found";
    case EEXIST:    return "file already exists";
    case EACCES:    return "permission denied";
    case ENOTSUP:   return "unsupported codec profile or syntax feature";
    case E2BIG:     return "output exceeds maximum allowed size";
    case EFAULT:    return "unmapped or forbidden zero SMMU IOVA";
    default:        return "unknown error";
    }
}

XRING_VPU_API int xring_vpu_vcmd_init(struct xring_vpu_vcmd_builder *b,
                                      uint32_t *buf, size_t cap_words)
{
    size_t aligned_cap;

    if (!b || !buf || cap_words < 2u)
        return -EINVAL;
    aligned_cap = cap_words & ~(size_t)1u;
    b->words = buf;
    b->cap_words = aligned_cap;
    b->len_words = 0u;
    b->insn_count = 0u;
    b->terminated = false;
    return 0;
}

XRING_VPU_API void xring_vpu_vcmd_reset(struct xring_vpu_vcmd_builder *b)
{
    if (!b)
        return;
    b->len_words = 0u;
    b->insn_count = 0u;
    b->terminated = false;
}

XRING_VPU_API size_t xring_vpu_vcmd_size_bytes(const struct xring_vpu_vcmd_builder *b)
{
    if (!b)
        return 0u;
    return b->len_words * sizeof(uint32_t);
}

XRING_VPU_API size_t xring_vpu_vcmd_wreg_words(uint32_t reg_count)
{
    if (reg_count == 0u || reg_count > XRING_VCMD_REG_MAX_COUNT)
        return 0u;
    return (((size_t)reg_count + 2u) >> 1) << 1;
}

XRING_VPU_API int xring_vpu_addr64_validate(uint64_t iova, uint64_t span_bytes,
                                            uint64_t align_bytes, bool allow_zero)
{
    if (!is_pow2_u64(align_bytes))
        return -EINVAL;
    if (iova == 0u) {
        if (!allow_zero)
            return -EINVAL;
        if (span_bytes > 0u)
            return -EINVAL;
        return 0;
    }
    if ((iova & (align_bytes - 1u)) != 0u)
        return -EINVAL;
    if (span_bytes > 0u && (UINT64_MAX - iova) < (span_bytes - 1u))
        return -EOVERFLOW;
    return 0;
}

XRING_VPU_API int xring_vpu_addr64_encode_pair(uint32_t *regs, uint32_t max_regs,
                                               uint32_t msb_swreg, uint32_t lsb_swreg,
                                               uint64_t iova, uint64_t align_bytes,
                                               bool allow_zero)
{
    int rc;

    if (!regs || msb_swreg >= max_regs || lsb_swreg >= max_regs || msb_swreg == lsb_swreg)
        return -EINVAL;
    rc = xring_vpu_addr64_validate(iova, 0u, align_bytes, allow_zero);
    if (rc != 0)
        return rc;
    regs[msb_swreg] = (uint32_t)((iova >> 32) & 0xFFFFFFFFu);
    regs[lsb_swreg] = (uint32_t)(iova & 0xFFFFFFFFu);
    return 0;
}

XRING_VPU_API int xring_vpu_addr64_decode_pair(const uint32_t *regs, uint32_t max_regs,
                                               uint32_t msb_swreg, uint32_t lsb_swreg,
                                               uint64_t *out_iova)
{
    if (!regs || !out_iova || msb_swreg >= max_regs || lsb_swreg >= max_regs ||
        msb_swreg == lsb_swreg)
        return -EINVAL;
    *out_iova = ((uint64_t)regs[msb_swreg] << 32) | (uint64_t)regs[lsb_swreg];
    return 0;
}

XRING_VPU_API int xring_vpu_vcmd_emit_wreg(struct xring_vpu_vcmd_builder *b,
                                           uint32_t reg_byte_addr,
                                           const uint32_t *vals,
                                           uint32_t count,
                                           uint8_t addr_mode)
{
    size_t need;
    uint32_t len_field;
    uint32_t hdr;
    int rc;

    if (!vals || !reg_range_valid(reg_byte_addr, count, addr_mode))
        return -EINVAL;
    need = xring_vpu_vcmd_wreg_words(count);
    if (need == 0u)
        return -EINVAL;
    rc = check_builder_ready(b, need);
    if (rc != 0)
        return rc;

    len_field = (count == XRING_VCMD_REG_MAX_COUNT) ? 0u : count;
    hdr = XRING_VCMD_OPCODE_WREG |
          (((uint32_t)addr_mode & 0x1u) << 26) |
          ((len_field & 0x3FFu) << 16) |
          (reg_byte_addr & 0xFFFFu);

    b->words[b->len_words] = hdr;
    memcpy(&b->words[b->len_words + 1u], vals, (size_t)count * sizeof(uint32_t));
    if ((count & 1u) == 0u)
        b->words[b->len_words + 1u + count] = 0u;
    b->len_words += need;
    b->insn_count++;
    return 0;
}

XRING_VPU_API int xring_vpu_vcmd_emit_wreg1(struct xring_vpu_vcmd_builder *b,
                                            uint32_t reg_byte_addr,
                                            uint32_t val)
{
    return xring_vpu_vcmd_emit_wreg(b, reg_byte_addr, &val, 1u, XRING_VCMD_ADDR_MODE_INC);
}

XRING_VPU_API int xring_vpu_vcmd_emit_addr64(struct xring_vpu_vcmd_builder *b,
                                             uint32_t submod_base_byte_addr,
                                             uint32_t msb_swreg,
                                             uint64_t iova,
                                             uint64_t align_bytes)
{
    uint32_t pair[2];
    uint64_t reg_off;
    int rc;

    if ((submod_base_byte_addr & 0x3u) != 0u || submod_base_byte_addr == XRING_VPU_SUBMOD_NONE)
        return -EINVAL;
    if (msb_swreg >= XRING_VPU_SWREG_MAX_COUNT - 1u)
        return -EINVAL;
    reg_off = (uint64_t)submod_base_byte_addr + ((uint64_t)msb_swreg * 4u);
    if (reg_off > 0xFFF8u)
        return -EOVERFLOW;

    rc = xring_vpu_addr64_validate(iova, 0u, align_bytes, false);
    if (rc != 0)
        return rc;
    pair[0] = (uint32_t)((iova >> 32) & 0xFFFFFFFFu);
    pair[1] = (uint32_t)(iova & 0xFFFFFFFFu);
    return xring_vpu_vcmd_emit_wreg(b, (uint32_t)reg_off, pair, 2u, XRING_VCMD_ADDR_MODE_INC);
}

XRING_VPU_API int xring_vpu_vcmd_emit_rreg(struct xring_vpu_vcmd_builder *b,
                                           uint32_t reg_byte_addr,
                                           uint32_t count,
                                           uint64_t dst_iova,
                                           uint8_t addr_mode)
{
    uint32_t len_field;
    uint32_t hdr;
    int rc;

    if (!reg_range_valid(reg_byte_addr, count, addr_mode))
        return -EINVAL;
    /* RREG writes 32-bit registers to DMA memory (4-byte aligned, e.g. reg_mem_ba + 0x6C). */
    rc = xring_vpu_addr64_validate(dst_iova, (uint64_t)count * 4u, 4u, false);
    if (rc != 0)
        return rc;
    rc = check_builder_ready(b, 4u);
    if (rc != 0)
        return rc;

    len_field = (count == XRING_VCMD_REG_MAX_COUNT) ? 0u : count;
    hdr = XRING_VCMD_OPCODE_RREG |
          (((uint32_t)addr_mode & 0x1u) << 26) |
          ((len_field & 0x3FFu) << 16) |
          (reg_byte_addr & 0xFFFFu);

    b->words[b->len_words + 0u] = hdr;
    b->words[b->len_words + 1u] = (uint32_t)(dst_iova & 0xFFFFFFFFu);
    b->words[b->len_words + 2u] = (uint32_t)((dst_iova >> 32) & 0xFFFFFFFFu);
    b->words[b->len_words + 3u] = 0u;
    b->len_words += 4u;
    b->insn_count++;
    return 0;
}

XRING_VPU_API int xring_vpu_vcmd_emit_stall(struct xring_vpu_vcmd_builder *b,
                                            uint8_t immediate,
                                            uint16_t intr_mask)
{
    int rc;

    if (immediate > 1u)
        return -EINVAL;
    if (immediate == 0u && intr_mask == 0u)
        return -EINVAL;
    rc = check_builder_ready(b, 2u);
    if (rc != 0)
        return rc;

    b->words[b->len_words + 0u] = XRING_VCMD_OPCODE_STALL |
                                  (((uint32_t)immediate & 0x1u) << 26) |
                                  (uint32_t)intr_mask;
    b->words[b->len_words + 1u] = 0u;
    b->len_words += 2u;
    b->insn_count++;
    return 0;
}

XRING_VPU_API int xring_vpu_vcmd_emit_clrint(struct xring_vpu_vcmd_builder *b,
                                             uint8_t optype,
                                             uint32_t reg_byte_addr,
                                             uint32_t bitmask)
{
    int rc;

    if (optype > XRING_VCMD_CLRINT_MAX_OPTYPE)
        return -EINVAL;
    if ((reg_byte_addr & 0x3u) != 0u || reg_byte_addr > 0xFFFCu)
        return -EINVAL;
    rc = check_builder_ready(b, 2u);
    if (rc != 0)
        return rc;

    b->words[b->len_words + 0u] = XRING_VCMD_OPCODE_CLRINT |
                                  (((uint32_t)optype & 0x3u) << 25) |
                                  (reg_byte_addr & 0xFFFFu);
    b->words[b->len_words + 1u] = bitmask;
    b->len_words += 2u;
    b->insn_count++;
    return 0;
}

XRING_VPU_API int xring_vpu_vcmd_emit_jmp(struct xring_vpu_vcmd_builder *b,
                                          uint8_t rdy,
                                          uint8_t ie,
                                          uint16_t next_len_qwords,
                                          uint64_t next_iova,
                                          uint32_t next_id)
{
    int rc;

    if (rdy > 1u || ie > 1u)
        return -EINVAL;
    if (rdy == 1u) {
        if (next_len_qwords == 0u)
            return -EINVAL;
        rc = xring_vpu_addr64_validate(next_iova, (uint64_t)next_len_qwords * 8u, 8u, false);
        if (rc != 0)
            return rc;
    } else {
        rc = xring_vpu_addr64_validate(next_iova,
                                       (next_iova != 0u) ? ((uint64_t)next_len_qwords * 8u) : 0u,
                                       8u, true);
        if (rc != 0)
            return rc;
    }
    rc = check_builder_ready(b, 4u);
    if (rc != 0)
        return rc;

    b->words[b->len_words + 0u] = XRING_VCMD_OPCODE_JMP |
                                  (((uint32_t)rdy & 0x1u) << 26) |
                                  (((uint32_t)ie & 0x1u) << 25) |
                                  (uint32_t)next_len_qwords;
    b->words[b->len_words + 1u] = (uint32_t)(next_iova & 0xFFFFFFFFu);
    b->words[b->len_words + 2u] = (uint32_t)((next_iova >> 32) & 0xFFFFFFFFu);
    b->words[b->len_words + 3u] = next_id;
    b->len_words += 4u;
    b->insn_count++;
    b->terminated = true;
    return 0;
}

XRING_VPU_API int xring_vpu_vcmd_emit_nop(struct xring_vpu_vcmd_builder *b)
{
    int rc = check_builder_ready(b, 2u);
    if (rc != 0)
        return rc;
    b->words[b->len_words + 0u] = XRING_VCMD_OPCODE_NOP;
    b->words[b->len_words + 1u] = 0u;
    b->len_words += 2u;
    b->insn_count++;
    return 0;
}

XRING_VPU_API int xring_vpu_vcmd_emit_int(struct xring_vpu_vcmd_builder *b,
                                          uint16_t int_id)
{
    int rc = check_builder_ready(b, 2u);
    if (rc != 0)
        return rc;
    b->words[b->len_words + 0u] = XRING_VCMD_OPCODE_INT | (uint32_t)int_id;
    b->words[b->len_words + 1u] = 0u;
    b->len_words += 2u;
    b->insn_count++;
    return 0;
}

XRING_VPU_API int xring_vpu_vcmd_emit_end(struct xring_vpu_vcmd_builder *b)
{
    int rc = check_builder_ready(b, 2u);
    if (rc != 0)
        return rc;
    b->words[b->len_words + 0u] = XRING_VCMD_OPCODE_END;
    b->words[b->len_words + 1u] = 0u;
    b->len_words += 2u;
    b->insn_count++;
    b->terminated = true;
    return 0;
}

XRING_VPU_API int xring_vpu_vcmd_build_noop_v150(struct xring_vpu_vcmd_builder *b,
                                                 uint64_t placeholder_iova)
{
    size_t saved_len;
    uint32_t saved_cnt;
    bool saved_term;
    int rc;

    if (!b)
        return -EINVAL;
    rc = xring_vpu_addr64_validate(placeholder_iova, 128u, 4u, false);
    if (rc != 0)
        return rc;
    rc = check_builder_ready(b, 12u);
    if (rc != 0)
        return rc;
    if (b->len_words != 0u)
        return -EINVAL;

    saved_len = b->len_words;
    saved_cnt = b->insn_count;
    saved_term = b->terminated;

    /*
     * VCMD v1.5.0 kernel-framed harmless probe sequence:
     *   1) Prologue RREG(1, 0x0068)  -> kernel patches dst to reg_mem_ba + 0x6C
     *   2) NOP                       -> pure frontend no-op (zero submodule access)
     *   3) Epilogue RREG(27, 0x0000) -> kernel patches dst to reg_mem_ba
     *   4) END                       -> raises hardware VCMD_IRQ_END completion IRQ
     */
    rc = xring_vpu_vcmd_emit_rreg(b, XRING_VCMD_REG_OFF_EXE_ID, 1u,
                                  placeholder_iova + XRING_VCMD_REGBUF_OFF_EXE_ID,
                                  XRING_VCMD_ADDR_MODE_INC);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_nop(b);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_rreg(b, 0x0000u, XRING_VCMD_REG_NUM_READ,
                                      placeholder_iova, XRING_VCMD_ADDR_MODE_INC);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_end(b);

    if (rc != 0) {
        b->len_words = saved_len;
        b->insn_count = saved_cnt;
        b->terminated = saved_term;
    }
    return rc;
}

XRING_VPU_API int xring_vpu_vcmd_emit_reg_bank(struct xring_vpu_vcmd_builder *b,
                                               uint32_t submod_base_byte_addr,
                                               const uint32_t *regs,
                                               const uint8_t *dirty_mask,
                                               uint32_t reg_count)
{
    size_t saved_len;
    uint32_t saved_cnt;
    bool saved_term;
    uint32_t i = 0u;

    int ready_rc;

    if (!b || !regs || !dirty_mask || reg_count == 0u)
        return -EINVAL;
    ready_rc = check_builder_ready(b, 0u);
    if (ready_rc != 0)
        return ready_rc;
    if ((submod_base_byte_addr & 0x3u) != 0u || submod_base_byte_addr == XRING_VPU_SUBMOD_NONE)
        return -EINVAL;
    if ((uint64_t)submod_base_byte_addr + ((uint64_t)(reg_count - 1u) * 4u) > 0xFFFCu)
        return -EOVERFLOW;

    saved_len = b->len_words;
    saved_cnt = b->insn_count;
    saved_term = b->terminated;

    while (i < reg_count) {
        uint32_t start;
        uint32_t run = 0u;
        int rc;

        if (!dirty_mask[i]) {
            i++;
            continue;
        }
        start = i;
        while (i < reg_count && dirty_mask[i] && run < XRING_VCMD_REG_MAX_COUNT) {
            i++;
            run++;
        }
        rc = xring_vpu_vcmd_emit_wreg(b, submod_base_byte_addr + (start * 4u),
                                      &regs[start], run, XRING_VCMD_ADDR_MODE_INC);
        if (rc != 0) {
            b->len_words = saved_len;
            b->insn_count = saved_cnt;
            b->terminated = saved_term;
            return rc;
        }
    }
    return 0;
}

XRING_VPU_API int xring_vpu_axife_emit(struct xring_vpu_vcmd_builder *b,
                                       uint16_t axife_base_byte_addr,
                                       bool secure_mode)
{
    size_t saved_len;
    uint32_t saved_cnt;
    bool saved_term;
    uint32_t base = (uint32_t)axife_base_byte_addr;
    int rc;

    if (!b)
        return -EINVAL;
    if (axife_base_byte_addr == XRING_VPU_SUBMOD_NONE || (base & 0x3u) != 0u)
        return -EINVAL;
    if (base + XRING_VPU_AXIFE_OFF_CHN_MASK > 0xFFFCu)
        return -EOVERFLOW;

    saved_len = b->len_words;
    saved_cnt = b->insn_count;
    saved_term = b->terminated;

    /* Matches DWLConfigureCmdBufForAxiFe exact register write sequence. */
    rc = xring_vpu_vcmd_emit_wreg1(b, base + XRING_VPU_AXIFE_OFF_MODE_CTRL,
                                   secure_mode ? 1u : 0u);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_wreg1(b, base + XRING_VPU_AXIFE_OFF_CHN_MASK,
                                       XRING_VPU_AXIFE_VAL_CHN_MASK);
    if (rc == 0 && !secure_mode)
        rc = xring_vpu_vcmd_emit_wreg1(b, base + XRING_VPU_AXIFE_OFF_BYPASS_CFG, 0u);
    if (rc == 0)
        rc = xring_vpu_vcmd_emit_wreg1(b, base + XRING_VPU_AXIFE_OFF_ENABLE_CTRL,
                                       XRING_VPU_AXIFE_VAL_ENABLE);

    if (rc != 0) {
        b->len_words = saved_len;
        b->insn_count = saved_cnt;
        b->terminated = saved_term;
    }
    return rc;
}

XRING_VPU_API int xring_vpu_vcmd_to_le_bytes(const struct xring_vpu_vcmd_builder *b,
                                             uint8_t *out, size_t out_cap,
                                             size_t *out_len)
{
    size_t bytes;
    size_t i;

    if (!b || !b->words || !out || !out_len)
        return -EINVAL;
    if (b->len_words > (SIZE_MAX / sizeof(uint32_t)))
        return -EOVERFLOW;
    bytes = b->len_words * sizeof(uint32_t);
    if (bytes > out_cap)
        return -ENOSPC;
    for (i = 0u; i < b->len_words; i++)
        write_le32(&out[i * 4u], b->words[i]);
    *out_len = bytes;
    return 0;
}

XRING_VPU_API int xring_vpu_vcmd_from_le_bytes(const uint8_t *in, size_t in_len,
                                               uint32_t *words_out, size_t cap_words,
                                               size_t *out_words)
{
    size_t nwords;
    size_t i;

    if (!in || !words_out || !out_words)
        return -EINVAL;
    if (in_len == 0u || (in_len & 0x7u) != 0u)
        return -EBADMSG;
    nwords = in_len / sizeof(uint32_t);
    if (nwords > cap_words)
        return -ENOSPC;
    for (i = 0u; i < nwords; i++)
        words_out[i] = read_le32(&in[i * 4u]);
    *out_words = nwords;
    return 0;
}

XRING_VPU_API const char *xring_vpu_vcmd_opcode_name(uint32_t opcode)
{
    switch (opcode & XRING_VCMD_OPCODE_MASK) {
    case XRING_VCMD_OPCODE_WREG:   return "WREG";
    case XRING_VCMD_OPCODE_END:    return "END";
    case XRING_VCMD_OPCODE_NOP:    return "NOP";
    case XRING_VCMD_OPCODE_STALL:  return "STALL";
    case XRING_VCMD_OPCODE_RREG:   return "RREG";
    case XRING_VCMD_OPCODE_INT:    return "INT";
    case XRING_VCMD_OPCODE_JMP:    return "JMP";
    case XRING_VCMD_OPCODE_CLRINT: return "CLRINT";
    case XRING_VCMD_OPCODE_M2M:    return "M2M";
    case XRING_VCMD_OPCODE_MSET:   return "MSET";
    case XRING_VCMD_OPCODE_M2MP:   return "M2MP";
    default:                       return "UNKNOWN";
    }
}

XRING_VPU_API int xring_vpu_vcmd_parse_next(const uint32_t *words, size_t total_words,
                                            size_t *cursor_word, uint32_t val_flags,
                                            struct xring_vpu_vcmd_insn *out)
{
    size_t pos;
    size_t rem;
    uint32_t hdr;
    uint32_t op;
    bool zero_pad;
    bool strict_iova;

    if (!words || !cursor_word || !out)
        return -EINVAL;
    if ((total_words & 1u) != 0u)
        return -EBADMSG;
    pos = *cursor_word;
    if ((pos & 1u) != 0u || pos >= total_words)
        return -EINVAL;

    rem = total_words - pos;
    hdr = words[pos];
    op = hdr & XRING_VCMD_OPCODE_MASK;
    zero_pad = (val_flags & XRING_VCMD_VAL_REQUIRE_ZERO_PAD) != 0u;
    strict_iova = (val_flags & XRING_VCMD_VAL_STRICT_IOVA) != 0u;

    memset(out, 0, sizeof(*out));
    out->opcode = op;
    out->raw_header = hdr;
    out->word_offset = pos;

    switch (op) {
    case XRING_VCMD_OPCODE_WREG: {
        uint8_t mode = (uint8_t)((hdr >> 26) & 0x1u);
        uint32_t cnt = decode_vcmd_reg_len(hdr);
        uint16_t addr = (uint16_t)(hdr & 0xFFFFu);
        size_t need = xring_vpu_vcmd_wreg_words(cnt);

        if (!reg_range_valid(addr, cnt, mode) || need == 0u || need > rem)
            return -EBADMSG;
        if (zero_pad && (cnt & 1u) == 0u && words[pos + 1u + cnt] != 0u)
            return -EBADMSG;
        out->word_count = need;
        out->reg_byte_addr = addr;
        out->reg_count = (uint16_t)cnt;
        out->addr_mode = mode;
        out->wreg_data = &words[pos + 1u];
        *cursor_word = pos + need;
        return 0;
    }
    case XRING_VCMD_OPCODE_RREG: {
        uint8_t mode = (uint8_t)((hdr >> 26) & 0x1u);
        uint32_t cnt = decode_vcmd_reg_len(hdr);
        uint16_t addr = (uint16_t)(hdr & 0xFFFFu);
        uint64_t dma;

        if (rem < 4u || !reg_range_valid(addr, cnt, mode))
            return -EBADMSG;
        if (zero_pad && words[pos + 3u] != 0u)
            return -EBADMSG;
        dma = (uint64_t)words[pos + 1u] | ((uint64_t)words[pos + 2u] << 32);
        if (strict_iova && xring_vpu_addr64_validate(dma, (uint64_t)cnt * 4u, 4u, false) != 0)
            return -EBADMSG;
        out->word_count = 4u;
        out->reg_byte_addr = addr;
        out->reg_count = (uint16_t)cnt;
        out->addr_mode = mode;
        out->dma_addr = dma;
        *cursor_word = pos + 4u;
        return 0;
    }
    case XRING_VCMD_OPCODE_STALL: {
        uint8_t im = (uint8_t)((hdr >> 26) & 0x1u);
        uint16_t mask = (uint16_t)(hdr & 0xFFFFu);

        if (rem < 2u || (hdr & 0x03FF0000u) != 0u)
            return -EBADMSG;
        if (im == 0u && mask == 0u)
            return -EBADMSG;
        if (zero_pad && words[pos + 1u] != 0u)
            return -EBADMSG;
        out->word_count = 2u;
        out->flag_im = im;
        out->intr_mask = mask;
        *cursor_word = pos + 2u;
        return 0;
    }
    case XRING_VCMD_OPCODE_CLRINT: {
        uint8_t optype = (uint8_t)((hdr >> 25) & 0x3u);
        uint16_t addr = (uint16_t)(hdr & 0xFFFFu);

        if (rem < 2u || optype > XRING_VCMD_CLRINT_MAX_OPTYPE)
            return -EBADMSG;
        if ((hdr & 0x01FF0000u) != 0u || (addr & 0x3u) != 0u)
            return -EBADMSG;
        out->word_count = 2u;
        out->clrint_optype = optype;
        out->reg_byte_addr = addr;
        out->clrint_mask = words[pos + 1u];
        *cursor_word = pos + 2u;
        return 0;
    }
    case XRING_VCMD_OPCODE_JMP: {
        uint8_t rdy = (uint8_t)((hdr >> 26) & 0x1u);
        uint8_t ie = (uint8_t)((hdr >> 25) & 0x1u);
        uint16_t next_len = (uint16_t)(hdr & 0xFFFFu);
        uint64_t dma;

        if (rem < 4u || (hdr & 0x01FF0000u) != 0u)
            return -EBADMSG;
        dma = (uint64_t)words[pos + 1u] | ((uint64_t)words[pos + 2u] << 32);
        if (strict_iova) {
            if (rdy == 1u) {
                if (next_len == 0u ||
                    xring_vpu_addr64_validate(dma, (uint64_t)next_len * 8u, 8u, false) != 0)
                    return -EBADMSG;
            } else if (dma != 0u) {
                if (xring_vpu_addr64_validate(dma, (uint64_t)next_len * 8u, 8u, false) != 0)
                    return -EBADMSG;
            }
        }
        out->word_count = 4u;
        out->flag_rdy = rdy;
        out->flag_ie = ie;
        out->intr_mask = next_len;
        out->dma_addr = dma;
        out->jmp_next_id = words[pos + 3u];
        *cursor_word = pos + 4u;
        return 0;
    }
    case XRING_VCMD_OPCODE_NOP:
        if (rem < 2u || (hdr & ~XRING_VCMD_OPCODE_MASK) != 0u)
            return -EBADMSG;
        if (zero_pad && words[pos + 1u] != 0u)
            return -EBADMSG;
        out->word_count = 2u;
        *cursor_word = pos + 2u;
        return 0;
    case XRING_VCMD_OPCODE_INT:
        if (rem < 2u || (hdr & 0x07FF0000u) != 0u)
            return -EBADMSG;
        if (zero_pad && words[pos + 1u] != 0u)
            return -EBADMSG;
        out->word_count = 2u;
        out->intr_mask = (uint16_t)(hdr & 0xFFFFu);
        *cursor_word = pos + 2u;
        return 0;
    case XRING_VCMD_OPCODE_END:
        if (rem < 2u || (hdr & ~XRING_VCMD_OPCODE_MASK) != 0u)
            return -EBADMSG;
        if (zero_pad && words[pos + 1u] != 0u)
            return -EBADMSG;
        out->word_count = 2u;
        *cursor_word = pos + 2u;
        return 0;
    default:
        return -EBADMSG;
    }
}

XRING_VPU_API int xring_vpu_vcmd_validate_stream(const uint32_t *words, size_t total_words,
                                                 uint32_t val_flags,
                                                 struct xring_vpu_vcmd_stats *out_stats)
{
    struct xring_vpu_vcmd_stats st;
    size_t cursor = 0u;

    if (!words || total_words == 0u)
        return -EINVAL;
    if ((total_words & 1u) != 0u)
        return -EBADMSG;

    memset(&st, 0, sizeof(st));
    st.total_words = total_words;
    st.total_bytes = total_words * sizeof(uint32_t);

    while (cursor < total_words) {
        struct xring_vpu_vcmd_insn insn;
        int rc;

        if (st.has_terminator)
            return -EBADMSG; /* Trailing data after END or JMP */

        rc = xring_vpu_vcmd_parse_next(words, total_words, &cursor, val_flags, &insn);
        if (rc != 0)
            return rc;

        st.insn_count++;
        switch (insn.opcode) {
        case XRING_VCMD_OPCODE_WREG:
            st.wreg_count++;
            st.wreg_total_regs += insn.reg_count;
            break;
        case XRING_VCMD_OPCODE_RREG:
            st.rreg_count++;
            break;
        case XRING_VCMD_OPCODE_STALL:
            st.stall_count++;
            break;
        case XRING_VCMD_OPCODE_CLRINT:
            st.clrint_count++;
            break;
        case XRING_VCMD_OPCODE_JMP:
            st.jmp_count++;
            st.has_terminator = true;
            break;
        case XRING_VCMD_OPCODE_NOP:
            st.nop_count++;
            break;
        case XRING_VCMD_OPCODE_INT:
            st.int_count++;
            break;
        case XRING_VCMD_OPCODE_END:
            st.end_count++;
            st.has_terminator = true;
            break;
        default:
            return -EBADMSG;
        }
    }

    if ((val_flags & XRING_VCMD_VAL_REQUIRE_END) != 0u && !st.has_terminator)
        return -EBADMSG;

    if (out_stats)
        *out_stats = st;
    return 0;
}

XRING_VPU_API int xring_vpu_vcmd_verify_kernel_v150_framing(const uint32_t *words,
                                                            size_t total_words,
                                                            bool has_end_cmd)
{
    struct xring_vpu_vcmd_insn insn;
    struct xring_vpu_vcmd_insn prev_insn;
    struct xring_vpu_vcmd_insn last_insn;
    size_t cursor = 0u;
    size_t min_words = has_end_cmd ? 10u : 16u;
    uint32_t flags = XRING_VCMD_VAL_REQUIRE_ZERO_PAD | XRING_VCMD_VAL_STRICT_IOVA;
    uint32_t body_insns = 0u;
    int rc;

    if (!words || total_words == 0u)
        return -EINVAL;
    if ((total_words & 1u) != 0u || total_words < min_words)
        return -EBADMSG;

    memset(&prev_insn, 0, sizeof(prev_insn));
    memset(&last_insn, 0, sizeof(last_insn));

    if (!has_end_cmd) {
        /* JMP-chained v1.5.0 cmdbuf starts with a 4-word leading JMP slot at offset 0. */
        rc = xring_vpu_vcmd_parse_next(words, total_words, &cursor,
                                       XRING_VCMD_VAL_REQUIRE_ZERO_PAD, &insn);
        if (rc != 0 || insn.opcode != XRING_VCMD_OPCODE_JMP)
            return -EBADMSG;
    }

    /* Prologue RREG: read VCMD swreg[26] (0x0068, CMDBUF_EXE_ID) count=1 INC. */
    rc = xring_vpu_vcmd_parse_next(words, total_words, &cursor, flags, &insn);
    if (rc != 0 || insn.opcode != XRING_VCMD_OPCODE_RREG ||
        insn.addr_mode != XRING_VCMD_ADDR_MODE_INC ||
        insn.reg_byte_addr != XRING_VCMD_REG_OFF_EXE_ID ||
        insn.reg_count != 1u)
        return -EBADMSG;

    prev_insn = insn;
    while (cursor < total_words) {
        rc = xring_vpu_vcmd_parse_next(words, total_words, &cursor, flags, &insn);
        if (rc != 0)
            return rc;
        body_insns++;
        if (cursor < total_words &&
            (insn.opcode == XRING_VCMD_OPCODE_END || insn.opcode == XRING_VCMD_OPCODE_JMP))
            return -EBADMSG;
        prev_insn = last_insn;
        last_insn = insn;
    }

    if (body_insns < 2u)
        return -EBADMSG;
    if (has_end_cmd) {
        if (last_insn.opcode != XRING_VCMD_OPCODE_END)
            return -EBADMSG;
    } else {
        if (last_insn.opcode != XRING_VCMD_OPCODE_JMP)
            return -EBADMSG;
    }

    /* Epilogue RREG right before END/JMP: read VCMD swreg[0..26] count=27 INC. */
    if (prev_insn.opcode != XRING_VCMD_OPCODE_RREG ||
        prev_insn.addr_mode != XRING_VCMD_ADDR_MODE_INC ||
        prev_insn.reg_byte_addr != 0x0000u ||
        prev_insn.reg_count != XRING_VCMD_REG_NUM_READ)
        return -EBADMSG;

    return 0;
}

XRING_VPU_API size_t xring_vpu_vcmd_diff_bytes(const uint8_t *a, size_t a_len,
                                               const uint8_t *b, size_t b_len,
                                               size_t *first_diff_off)
{
    size_t min_len = (a_len < b_len) ? a_len : b_len;
    size_t max_len = (a_len > b_len) ? a_len : b_len;
    size_t diffs = 0u;
    size_t first = max_len;
    size_t i;

    if ((!a && a_len > 0u) || (!b && b_len > 0u)) {
        if (first_diff_off)
            *first_diff_off = 0u;
        return max_len;
    }

    for (i = 0u; i < min_len; i++) {
        if (a[i] != b[i]) {
            if (diffs == 0u)
                first = i;
            diffs++;
        }
    }
    if (a_len != b_len) {
        if (diffs == 0u)
            first = min_len;
        diffs += (max_len - min_len);
    }
    if (first_diff_off)
        *first_diff_off = (diffs > 0u) ? first : 0u;
    return diffs;
}

static int buf_appendf(char *buf, size_t cap, size_t *pos, const char *fmt, ...)
{
    va_list ap;
    int n;

    if (*pos >= cap)
        return -ENOSPC;
    va_start(ap, fmt);
    n = vsnprintf(buf + *pos, cap - *pos, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap - *pos)
        return -ENOSPC;
    *pos += (size_t)n;
    return 0;
}

XRING_VPU_API int xring_vpu_vcmd_dump_stream(const uint32_t *words, size_t total_words,
                                             bool json, char *out_buf, size_t out_cap,
                                             size_t *out_len)
{
    size_t cursor = 0u;
    size_t pos = 0u;
    uint32_t idx = 0u;
    uint32_t flags = XRING_VCMD_VAL_REQUIRE_ZERO_PAD;
    bool terminated = false;
    int rc;

    if (!words || total_words == 0u || !out_buf || out_cap == 0u)
        return -EINVAL;
    if ((total_words & 1u) != 0u)
        return -EBADMSG;

    if (json) {
        rc = buf_appendf(out_buf, out_cap, &pos,
                         "{\"total_words\":%zu,\"total_bytes\":%zu,\"instructions\":[",
                         total_words, total_words * sizeof(uint32_t));
        if (rc != 0)
            return rc;
    }

    while (cursor < total_words) {
        struct xring_vpu_vcmd_insn insn;
        const char *name;

        if (terminated)
            return -EBADMSG;
        rc = xring_vpu_vcmd_parse_next(words, total_words, &cursor, flags, &insn);
        if (rc != 0)
            return rc;
        if (insn.opcode == XRING_VCMD_OPCODE_END || insn.opcode == XRING_VCMD_OPCODE_JMP)
            terminated = true;
        name = xring_vpu_vcmd_opcode_name(insn.opcode);

        if (json) {
            if (idx > 0u) {
                rc = buf_appendf(out_buf, out_cap, &pos, ",");
                if (rc != 0)
                    return rc;
            }
            rc = buf_appendf(out_buf, out_cap, &pos,
                             "{\"idx\":%u,\"word_off\":%zu,\"words\":%zu,\"op\":\"%s\","
                             "\"hdr\":\"0x%08x\"",
                             idx, insn.word_offset, insn.word_count, name, insn.raw_header);
            if (rc != 0)
                return rc;
            if (insn.opcode == XRING_VCMD_OPCODE_WREG) {
                rc = buf_appendf(out_buf, out_cap, &pos,
                                 ",\"mode\":\"%s\",\"addr\":\"0x%04x\",\"count\":%u,"
                                 "\"first_val\":\"0x%08x\"",
                                 insn.addr_mode ? "FIX" : "INC",
                                 insn.reg_byte_addr, insn.reg_count, insn.wreg_data[0]);
            } else if (insn.opcode == XRING_VCMD_OPCODE_RREG) {
                rc = buf_appendf(out_buf, out_cap, &pos,
                                 ",\"mode\":\"%s\",\"addr\":\"0x%04x\",\"count\":%u,"
                                 "\"dst_iova\":\"0x%016llx\"",
                                 insn.addr_mode ? "FIX" : "INC",
                                 insn.reg_byte_addr, insn.reg_count,
                                 (unsigned long long)insn.dma_addr);
            } else if (insn.opcode == XRING_VCMD_OPCODE_STALL) {
                rc = buf_appendf(out_buf, out_cap, &pos,
                                 ",\"im\":%u,\"mask\":\"0x%04x\"",
                                 insn.flag_im, insn.intr_mask);
            } else if (insn.opcode == XRING_VCMD_OPCODE_CLRINT) {
                rc = buf_appendf(out_buf, out_cap, &pos,
                                 ",\"optype\":%u,\"addr\":\"0x%04x\",\"mask\":\"0x%08x\"",
                                 insn.clrint_optype, insn.reg_byte_addr, insn.clrint_mask);
            } else if (insn.opcode == XRING_VCMD_OPCODE_JMP) {
                rc = buf_appendf(out_buf, out_cap, &pos,
                                 ",\"rdy\":%u,\"ie\":%u,\"next_len\":%u,"
                                 "\"next_iova\":\"0x%016llx\",\"next_id\":%u",
                                 insn.flag_rdy, insn.flag_ie, insn.intr_mask,
                                 (unsigned long long)insn.dma_addr, insn.jmp_next_id);
            } else if (insn.opcode == XRING_VCMD_OPCODE_INT) {
                rc = buf_appendf(out_buf, out_cap, &pos, ",\"id\":%u", insn.intr_mask);
            }
            if (rc == 0)
                rc = buf_appendf(out_buf, out_cap, &pos, "}");
            if (rc != 0)
                return rc;
        } else {
            if (insn.opcode == XRING_VCMD_OPCODE_WREG) {
                rc = buf_appendf(out_buf, out_cap, &pos,
                                 "[%03u] @w%04zu (%zuw) WREG %s addr=0x%04x cnt=%u val0=0x%08x\n",
                                 idx, insn.word_offset, insn.word_count,
                                 insn.addr_mode ? "FIX" : "INC",
                                 insn.reg_byte_addr, insn.reg_count, insn.wreg_data[0]);
            } else if (insn.opcode == XRING_VCMD_OPCODE_RREG) {
                rc = buf_appendf(out_buf, out_cap, &pos,
                                 "[%03u] @w%04zu (4w) RREG %s addr=0x%04x cnt=%u dst=0x%016llx\n",
                                 idx, insn.word_offset, insn.addr_mode ? "FIX" : "INC",
                                 insn.reg_byte_addr, insn.reg_count,
                                 (unsigned long long)insn.dma_addr);
            } else if (insn.opcode == XRING_VCMD_OPCODE_STALL) {
                rc = buf_appendf(out_buf, out_cap, &pos,
                                 "[%03u] @w%04zu (2w) STALL im=%u mask=0x%04x\n",
                                 idx, insn.word_offset, insn.flag_im, insn.intr_mask);
            } else if (insn.opcode == XRING_VCMD_OPCODE_CLRINT) {
                rc = buf_appendf(out_buf, out_cap, &pos,
                                 "[%03u] @w%04zu (2w) CLRINT optype=%u addr=0x%04x mask=0x%08x\n",
                                 idx, insn.word_offset, insn.clrint_optype,
                                 insn.reg_byte_addr, insn.clrint_mask);
            } else if (insn.opcode == XRING_VCMD_OPCODE_JMP) {
                rc = buf_appendf(out_buf, out_cap, &pos,
                                 "[%03u] @w%04zu (4w) JMP rdy=%u ie=%u len=%u iova=0x%016llx id=%u\n",
                                 idx, insn.word_offset, insn.flag_rdy, insn.flag_ie,
                                 insn.intr_mask, (unsigned long long)insn.dma_addr,
                                 insn.jmp_next_id);
            } else if (insn.opcode == XRING_VCMD_OPCODE_INT) {
                rc = buf_appendf(out_buf, out_cap, &pos,
                                 "[%03u] @w%04zu (2w) INT id=%u\n",
                                 idx, insn.word_offset, insn.intr_mask);
            } else {
                rc = buf_appendf(out_buf, out_cap, &pos,
                                 "[%03u] @w%04zu (2w) %s\n",
                                 idx, insn.word_offset, name);
            }
            if (rc != 0)
                return rc;
        }
        idx++;
    }

    if (json) {
        rc = buf_appendf(out_buf, out_cap, &pos, "]}\n");
        if (rc != 0)
            return rc;
    }

    if (out_len)
        *out_len = pos;
    return 0;
}
