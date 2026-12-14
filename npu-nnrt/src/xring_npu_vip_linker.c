/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_npu_vip_linker.c - Pure C11 independent VPMN-to-VIP9000 command-stream
 * linker for XRING O1 (VIP9000 NanoQI MP6, hw_target 0x1000002B).
 *
 * Implements the 9-stage linking pipeline:
 *  1. XRING O1 52B hw_cfg initialization and validation.
 *  2. VPMN v0x00010020/v0x00010021 executable-section sizing & bounds checks.
 *  3. 64B/256B-aligned buffer partitioning and 32-bit IOVA overflow checks.
 *  4. 160B FE preamble + coeff base register + 8B LINK generation.
 *  5. 32-bit direct / 64B-shifted bfxil>>6 / aligned-mask word patching.
 *  6. SH (op_type=1) and NN/TP (op_type=2,6,7,8) relocation, Coeff_Header LCD
 *     relocation, and multi-core CHIP_SELECT / MULTIVIP_SYNC + patch16 emission.
 *  7. 24B epilogue + 16B NOP tail emission.
 *  8. Grouped 28B io_patch + 128B VTD + 72B Subtask[0] descriptor assembly.
 *  9. Deterministic XNCB v2 container export & Fail-Closed parser.
 */
#include "xring_npu_vip_linker.h"

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* ---------------- Little-endian & overflow-safe arithmetic helpers ---------------- */

static uint32_t rd_le32(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void emit_pair(uint8_t *dst, size_t byte_off, uint32_t w0, uint32_t w1)
{
    wr_le32(dst + byte_off, w0);
    wr_le32(dst + byte_off + 4u, w1);
}

static bool add_u32_checked(uint32_t a, uint32_t b, uint32_t *out)
{
    if (a > UINT32_MAX - b)
        return false;
    *out = a + b;
    return true;
}

static bool align_up_u32(uint32_t v, uint32_t align, uint32_t *out)
{
    uint32_t tmp;
    if (align == 0u || (align & (align - 1u)) != 0u)
        return false;
    if (!add_u32_checked(v, align - 1u, &tmp))
        return false;
    *out = tmp & ~(align - 1u);
    return true;
}

static bool is_nn_tp_op(uint32_t op_type)
{
    return op_type == XRING_NPU_VIP_OP_NN ||
           op_type == XRING_NPU_VIP_OP_TP_6 ||
           op_type == XRING_NPU_VIP_OP_TP_7 ||
           op_type == XRING_NPU_VIP_OP_TP_8;
}

static int read_tbl_entry(const uint8_t *nbg, size_t nbg_len,
                          const struct xring_npu_nbg_section *tbl_sec,
                          uint32_t index, uint32_t *out_off, uint32_t *out_sz)
{
    uint32_t count;
    size_t pos;

    if (!tbl_sec || (tbl_sec->size % XRING_NPU_NBG_TBL_ENTRY_BYTES) != 0u)
        return -EBADMSG;
    count = tbl_sec->size / XRING_NPU_NBG_TBL_ENTRY_BYTES;
    if (index >= count)
        return -EBADMSG;
    pos = (size_t)tbl_sec->offset + (size_t)index * XRING_NPU_NBG_TBL_ENTRY_BYTES;
    if (pos > nbg_len || nbg_len - pos < XRING_NPU_NBG_TBL_ENTRY_BYTES)
        return -EBADMSG;
    *out_off = rd_le32(nbg + pos);
    *out_sz = rd_le32(nbg + pos + 4u);
    return 0;
}

static int read_raw_op(const uint8_t *nbg, size_t nbg_len,
                       const struct xring_npu_nbg_section *op_sec,
                       uint32_t index, struct xring_npu_nbg_raw_op *out)
{
    size_t pos;

    if (!op_sec || index >= (op_sec->size / XRING_NPU_NBG_OP_ENTRY_BYTES))
        return -EBADMSG;
    pos = (size_t)op_sec->offset + (size_t)index * XRING_NPU_NBG_OP_ENTRY_BYTES;
    if (pos > nbg_len || nbg_len - pos < XRING_NPU_NBG_OP_ENTRY_BYTES)
        return -EBADMSG;
    out->type = rd_le32(nbg + pos + 0x00u);
    out->index = rd_le32(nbg + pos + 0x04u);
    out->layer_id = rd_le32(nbg + pos + 0x08u);
    out->state_id = rd_le32(nbg + pos + 0x0Cu);
    out->patch_index = rd_le32(nbg + pos + 0x10u);
    out->patch_count = rd_le32(nbg + pos + 0x14u);
    out->preemp = rd_le32(nbg + pos + 0x18u);
    out->abs_id = rd_le32(nbg + pos + 0x1Cu);
    return 0;
}

static int read_raw_patch(const uint8_t *nbg, size_t nbg_len,
                          const struct xring_npu_nbg_section *pa_sec,
                          uint32_t index, struct xring_npu_nbg_raw_patch *out)
{
    size_t pos;

    if (!pa_sec || (pa_sec->size % XRING_NPU_NBG_PATCH_ENTRY_BYTES) != 0u)
        return -EBADMSG;
    if (index >= (pa_sec->size / XRING_NPU_NBG_PATCH_ENTRY_BYTES))
        return -EBADMSG;
    pos = (size_t)pa_sec->offset + (size_t)index * XRING_NPU_NBG_PATCH_ENTRY_BYTES;
    if (pos > nbg_len || nbg_len - pos < XRING_NPU_NBG_PATCH_ENTRY_BYTES)
        return -EBADMSG;
    out->dest_type = rd_le32(nbg + pos + 0x00u);
    out->dest_offset = rd_le32(nbg + pos + 0x04u);
    out->source_type = rd_le32(nbg + pos + 0x08u);
    out->index = rd_le32(nbg + pos + 0x0Cu);
    out->source_offset = rd_le32(nbg + pos + 0x10u);
    out->transformed = rd_le32(nbg + pos + 0x14u);
    out->name = rd_le32(nbg + pos + 0x18u);
    out->reserved[0] = rd_le32(nbg + pos + 0x1Cu);
    out->reserved[1] = rd_le32(nbg + pos + 0x20u);
    out->reserved[2] = rd_le32(nbg + pos + 0x24u);
    return 0;
}

/* ---------------- Stage 1: XRING O1 52B hw_cfg ---------------- */

XRING_NPU_API const char *xring_npu_vip_role_name(uint32_t role)
{
    static const char *const k_names[XRING_NPU_VIP_ROLE_COUNT] = {
        "cmd_mem",
        "init_states",
        "coeff_hdr",
        "coeff_mem",
        "mem_pool",
        "ppu"
    };
    if (role >= XRING_NPU_VIP_ROLE_COUNT)
        return "unknown";
    return k_names[role];
}

XRING_NPU_API void xring_npu_vip_hw_cfg_o1_default(struct xring_npu_vip_hw_cfg *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    out->vip_sram_base = XRING_NPU_VIP_O1_VIP_SRAM_BASE;
    out->vip_sram_size[0] = XRING_NPU_VIP_SRAM_CORE0_BYTES;
    out->vip_sram_size[1] = XRING_NPU_VIP_SRAM_CORE1_BYTES;
    out->vip_sram_size[2] = XRING_NPU_VIP_SRAM_CORE2_BYTES;
    out->vip_sram_size[3] = XRING_NPU_VIP_SRAM_CORE3_BYTES;
    out->vip_sram_size[4] = XRING_NPU_VIP_SRAM_CORE4_BYTES;
    out->vip_sram_size[5] = XRING_NPU_VIP_SRAM_CORE5_BYTES;
    out->axi_sram_base = XRING_NPU_VIP_O1_AXI_SRAM_BASE;
    out->axi_sram_size = XRING_NPU_VIP_O1_AXI_SRAM_SIZE;
    out->hw_target = XRING_NPU_NBG_HW_TARGET_O1;
    out->core_count = XRING_NPU_VIP_O1_CORES;
}

XRING_NPU_API int xring_npu_vip_hw_cfg_validate(const struct xring_npu_vip_hw_cfg *cfg)
{
    uint32_t end_axi;
    uint32_t i;

    if (!cfg)
        return -EINVAL;
    if (cfg->core_count == 0u || cfg->core_count > XRING_NPU_VIP_MAX_CORES)
        return -EINVAL;
    if (cfg->hw_target == 0u || cfg->hw_target == 0xFFFFFFFFu)
        return -EINVAL;
    if ((cfg->vip_sram_base & 0x3Fu) != 0u)
        return -EINVAL;
    if ((cfg->axi_sram_base & 0x3Fu) != 0u)
        return -EINVAL;
    if (!add_u32_checked(cfg->axi_sram_base, cfg->axi_sram_size, &end_axi))
        return -EOVERFLOW;
    if (cfg->axi_sram_size > 0u && ((cfg->axi_sram_size / cfg->core_count) & 0x3Fu) != 0u)
        return -EINVAL;
    for (i = 0u; i < cfg->core_count; i++) {
        uint32_t end_vip;
        if ((cfg->vip_sram_size[i] & 0x3Fu) != 0u)
            return -EINVAL;
        if (!add_u32_checked(cfg->vip_sram_base, cfg->vip_sram_size[i], &end_vip))
            return -EOVERFLOW;
    }
    return 0;
}

/* ---------------- Stage 2: Size calculation & executable validation ---------------- */

XRING_NPU_API int xring_npu_vip_calc_sizes(const uint8_t *nbg_buf, size_t nbg_len,
                                           const struct xring_npu_vip_hw_cfg *hw_cfg,
                                           uint32_t flags,
                                           struct xring_npu_nbg_info *opt_nbg_info,
                                           struct xring_npu_vip_mem_sizes *out_sizes)
{
    struct xring_npu_vip_hw_cfg default_cfg;
    const struct xring_npu_vip_hw_cfg *cfg = hw_cfg;
    struct xring_npu_nbg_parse_opts popts;
    struct xring_npu_nbg_info info;
    struct xring_npu_vip_mem_sizes sz;
    const struct xring_npu_nbg_section *sec_ops;
    const struct xring_npu_nbg_section *sec_nn;
    const struct xring_npu_nbg_section *sec_sh_ops;
    const struct xring_npu_nbg_section *sec_pa;
    const struct xring_npu_nbg_section *sec_sh_data;
    const struct xring_npu_nbg_section *sec_sh_tbl;
    const struct xring_npu_nbg_section *sec_states_data;
    const struct xring_npu_nbg_section *sec_states_tbl;
    uint32_t nn_stride;
    uint32_t patch_total;
    uint32_t nn_count;
    uint32_t sh_op_total;
    uint32_t i;
    uint32_t tmp = 0u;
    int rc;

    if (out_sizes)
        memset(out_sizes, 0, sizeof(*out_sizes));
    if (!nbg_buf || !out_sizes)
        return -EINVAL;
    if ((flags & ~XRING_NPU_VIP_LINK_F_ALL_MASK) != 0u)
        return -EINVAL;

    if (!cfg) {
        xring_npu_vip_hw_cfg_o1_default(&default_cfg);
        cfg = &default_cfg;
    }
    rc = xring_npu_vip_hw_cfg_validate(cfg);
    if (rc != 0)
        return rc;

    memset(&popts, 0, sizeof(popts));
    if ((flags & XRING_NPU_VIP_LINK_F_ALLOW_ANY_TGT) != 0u)
        popts.flags |= XRING_NPU_NBG_F_ALLOW_ANY_TARGET;
    rc = xring_npu_nbg_parse(nbg_buf, nbg_len, &popts, &info);
    if (rc != 0)
        return rc;

    if ((flags & XRING_NPU_VIP_LINK_F_ALLOW_ANY_TGT) == 0u &&
        info.hw_target != cfg->hw_target)
        return -EBADMSG;

    sec_ops = &info.sections[XRING_NPU_NBG_SEC_OPERATIONS];
    sec_nn = &info.sections[XRING_NPU_NBG_SEC_NN_OP_DATA];
    sec_sh_ops = &info.sections[XRING_NPU_NBG_SEC_SH_OP_DATA];
    sec_pa = &info.sections[XRING_NPU_NBG_SEC_PATCH_DATA_TABLE];
    sec_sh_data = &info.sections[XRING_NPU_NBG_SEC_SH_INSTR_DATA];
    sec_sh_tbl = &info.sections[XRING_NPU_NBG_SEC_SH_INSTR_TABLE];
    sec_states_data = &info.sections[XRING_NPU_NBG_SEC_DYNA_STATES_DATA];
    sec_states_tbl = &info.sections[XRING_NPU_NBG_SEC_STATES_TABLE];

    /* Non-executable metadata/synthetic NBG containers have empty STATES_TABLE -> -ENOTSUP. */
    if (sec_states_tbl->size == 0u || sec_states_data->size == 0u)
        return -ENOTSUP;

    memset(&sz, 0, sizeof(sz));
    sz.core_count = info.nbg_core_count;
    if (sz.core_count == 0u || sz.core_count > cfg->core_count)
        return -ENOTSUP;
    {
        uint64_t cfg_vip_quota = 0u;
        for (i = 0u; i < sz.core_count; i++)
            cfg_vip_quota += (uint64_t)cfg->vip_sram_size[i];
        if ((uint64_t)info.vip_sram_size > cfg_vip_quota)
            return -ENOMEM;
    }

    patch_total = sec_pa->size / XRING_NPU_NBG_PATCH_ENTRY_BYTES;
    if (patch_total > XRING_NPU_VIP_MAX_PATCHES)
        return -ENOMEM;

    nn_stride = ((info.feature_db_flags & 0xCu) == 4u)
                    ? XRING_NPU_NBG_NN_OP_BYTES_192
                    : XRING_NPU_NBG_NN_OP_BYTES_128;
    if ((sec_nn->size % nn_stride) != 0u)
        return -EBADMSG;
    nn_count = sec_nn->size / nn_stride;
    sh_op_total = sec_sh_ops->size / XRING_NPU_NBG_SH_OP_ENTRY_BYTES;

    sz.nn_stride = nn_stride;
    sz.nn_cmd_raw_size = sec_nn->size;
    sz.patch_count = patch_total;
    if (!align_up_u32(sz.nn_cmd_raw_size, 64u, &sz.nn_cmd_size))
        return -EOVERFLOW;

    for (i = 0u; i < info.operation_count; i++) {
        struct xring_npu_nbg_raw_op op;
        uint32_t patch_end = 0u;
        uint32_t st_off = 0u, st_sz = 0u, st_end = 0u;

        rc = read_raw_op(nbg_buf, nbg_len, sec_ops, i, &op);
        if (rc != 0)
            return rc;
        if (!add_u32_checked(op.patch_index, op.patch_count, &patch_end) ||
            patch_end > patch_total)
            return -EBADMSG;

        if (op.type == XRING_NPU_VIP_OP_INIT || op.type == XRING_NPU_VIP_OP_END)
            continue;

        if (op.type == XRING_NPU_VIP_OP_SH) {
            uint32_t sh_instr_idx;
            uint32_t sh_off = 0u, sh_sz = 0u, sh_end = 0u, sh_a256 = 0u;
            size_t sh_op_pos;

            if (op.index >= sh_op_total)
                return -EBADMSG;
            sh_op_pos = (size_t)sec_sh_ops->offset +
                        (size_t)op.index * XRING_NPU_NBG_SH_OP_ENTRY_BYTES;
            if (sh_op_pos > nbg_len || nbg_len - sh_op_pos < XRING_NPU_NBG_SH_OP_ENTRY_BYTES)
                return -EBADMSG;
            sh_instr_idx = rd_le32(nbg_buf + sh_op_pos);
            rc = read_tbl_entry(nbg_buf, nbg_len, sec_sh_tbl, sh_instr_idx, &sh_off, &sh_sz);
            if (rc != 0)
                return rc;
            if (!add_u32_checked(sh_off, sh_sz, &sh_end) || sh_end > sec_sh_data->size)
                return -EBADMSG;
            if (!align_up_u32(sh_sz, 256u, &sh_a256))
                return -EOVERFLOW;
            if (!add_u32_checked(sz.sh_instr_size, sh_a256, &sz.sh_instr_size))
                return -EOVERFLOW;
            sz.sh_op_count++;
        } else if (is_nn_tp_op(op.type)) {
            if (op.index >= nn_count)
                return -EBADMSG;
            sz.nn_op_count++;
        } else {
            return -ENOTSUP;
        }

        rc = read_tbl_entry(nbg_buf, nbg_len, sec_states_tbl, op.state_id, &st_off, &st_sz);
        if (rc != 0)
            return rc;
        if ((st_sz & 3u) != 0u)
            return -EBADMSG;
        if (!add_u32_checked(st_off, st_sz, &st_end) || st_end > sec_states_data->size)
            return -EBADMSG;
        if (!add_u32_checked(sz.states_total, st_sz, &sz.states_total))
            return -EOVERFLOW;
        sz.exec_op_count++;
    }

    if (sz.exec_op_count == 0u || sz.states_total == 0u)
        return -ENOTSUP;

    /*
     * When (feature_db_flags & 0x180) != 0 and >= 20 NN ops are present,
     * VIP9000 inserts a 24B (multi-core) or 8B (single-core) 0x08016995 flush
     * immediately after the 20th NN op.
     */
    if ((info.feature_db_flags & 0x180u) != 0u && sz.nn_op_count >= 20u) {
        uint32_t flush20 = (sz.core_count > 1u) ? 24u : 8u;
        if (!add_u32_checked(sz.states_total, flush20, &sz.states_total))
            return -EOVERFLOW;
    }

    /*
     * VIP9000 FE LINK prefetch count is 16-bit in 8-byte words (max 0x7FFF8 B).
     * When main_cmd state body exceeds 0x7FED8 B (0x7FFF8 - 0x120), split into
     * <= 0x7FED8 B chunks joined by 8-byte inter-chunk FE LINK instructions.
     */
    if (sz.states_total > XRING_NPU_VIP_SPLIT_CMD_THRESHOLD) {
        uint32_t cur_chunk = 0u;
        uint32_t split_cnt = 0u;
        uint32_t nn_seen = 0u;
        uint32_t flush20 = ((info.feature_db_flags & 0x180u) != 0u)
                               ? ((sz.core_count > 1u) ? 24u : 8u)
                               : 0u;

        for (i = 0u; i < info.operation_count; i++) {
            struct xring_npu_nbg_raw_op op;
            uint32_t st_off = 0u, st_sz = 0u;
            uint32_t emit_sz;

            rc = read_raw_op(nbg_buf, nbg_len, sec_ops, i, &op);
            if (rc != 0)
                return rc;
            if (op.type == XRING_NPU_VIP_OP_INIT || op.type == XRING_NPU_VIP_OP_END)
                continue;
            rc = read_tbl_entry(nbg_buf, nbg_len, sec_states_tbl, op.state_id, &st_off, &st_sz);
            if (rc != 0)
                return rc;
            emit_sz = st_sz;
            if (is_nn_tp_op(op.type)) {
                nn_seen++;
                if (flush20 != 0u && nn_seen == 20u) {
                    if (!add_u32_checked(emit_sz, flush20, &emit_sz))
                        return -EOVERFLOW;
                }
            }
            if (emit_sz > XRING_NPU_VIP_SPLIT_CMD_THRESHOLD)
                return -EFBIG;
            if (cur_chunk + emit_sz > XRING_NPU_VIP_SPLIT_CMD_THRESHOLD) {
                uint32_t csz = 0u;
                if (cur_chunk == 0u || !add_u32_checked(cur_chunk, 8u, &csz) ||
                    csz > XRING_NPU_VIP_MAX_LINK_CHUNK_BYTES)
                    return -EFBIG;
                if (split_cnt >= XRING_NPU_VIP_MAX_CMD_SPLITS)
                    return -ENOMEM;
                split_cnt++;
                cur_chunk = emit_sz;
            } else {
                cur_chunk += emit_sz;
            }
        }
        if (split_cnt > 0u) {
            uint32_t link_overhead = split_cnt * 8u;
            if (!add_u32_checked(sz.states_total, link_overhead, &sz.states_total))
                return -EOVERFLOW;
            sz.split_count = split_cnt;
        }
    }

    if (!align_up_u32(sz.sh_instr_size, 256u, &sz.sh_instr_size))
        return -EOVERFLOW;
    sz.sh_instr_off = sz.nn_cmd_size;
    if (!add_u32_checked(sz.sh_instr_off, sz.sh_instr_size, &sz.main_cmd_off))
        return -EOVERFLOW;

    sz.epilogue_size = ((info.feature_db_flags & 0x180u) == 0x80u)
                           ? XRING_NPU_VIP_EPILOGUE_EXT_BYTES
                           : XRING_NPU_VIP_EPILOGUE_BYTES;
    if (!add_u32_checked(sz.states_total, sz.epilogue_size, &tmp))
        return -EOVERFLOW;
    if (!add_u32_checked(tmp, XRING_NPU_VIP_NOP_TAIL_BYTES, &sz.main_cmd_used))
        return -EOVERFLOW;
    if (!add_u32_checked(tmp, XRING_NPU_VIP_TAIL_RESERVE_BYTES, &sz.main_cmd_size))
        return -EOVERFLOW;
    {
        uint32_t main_aligned = 0u;
        if (!align_up_u32(sz.main_cmd_size, 64u, &main_aligned))
            return -EOVERFLOW;
        if (!add_u32_checked(sz.main_cmd_off, main_aligned, &sz.cmd_mem_size))
            return -EOVERFLOW;
    }

    sz.init_states_size = XRING_NPU_VIP_INIT_STATES_ALLOC;
    if (!align_up_u32(info.sections[XRING_NPU_NBG_SEC_COEFF_HEADER_DATA].size,
                      64u, &sz.coeff_hdr_size))
        return -EOVERFLOW;
    if (!align_up_u32(info.sections[XRING_NPU_NBG_SEC_LCD_DATA].size,
                      64u, &sz.coeff_mem_size))
        return -EOVERFLOW;
    if (!align_up_u32(info.pool_size, 64u, &sz.pool_size))
        return -EOVERFLOW;
    sz.ppu_size = info.sections[XRING_NPU_NBG_SEC_PPU_INSTR_DATA].size;

    if (sz.cmd_mem_size > XRING_NPU_VIP_MAX_LINK_BUF_BYTES ||
        sz.coeff_hdr_size > XRING_NPU_VIP_MAX_LINK_BUF_BYTES ||
        sz.coeff_mem_size > XRING_NPU_VIP_MAX_LINK_BUF_BYTES ||
        sz.ppu_size > XRING_NPU_VIP_MAX_LINK_BUF_BYTES)
        return -ENOMEM;

    if (opt_nbg_info)
        *opt_nbg_info = info;
    *out_sizes = sz;
    return 0;
}

/* ---------------- Stage 3: Address validation & Command_Mem partitioning ---------------- */

XRING_NPU_API int xring_npu_vip_partition_cmd_mem(const struct xring_npu_vip_mem_sizes *sizes,
                                                  const struct xring_npu_vip_hw_cfg *hw_cfg,
                                                  const struct xring_npu_vip_buf_addrs *addrs,
                                                  uint32_t core_id_base,
                                                  struct xring_npu_vip_layout *out_layout)
{
    uint32_t req_sizes[XRING_NPU_VIP_ROLE_COUNT];
    uint32_t end_addr = 0u;
    uint32_t r, i;
    int rc;

    if (out_layout)
        memset(out_layout, 0, sizeof(*out_layout));
    if (!sizes || !hw_cfg || !addrs || !out_layout)
        return -EINVAL;
    rc = xring_npu_vip_hw_cfg_validate(hw_cfg);
    if (rc != 0)
        return rc;
    if (sizes->core_count == 0u || sizes->core_count > hw_cfg->core_count)
        return -EINVAL;
    if (core_id_base > hw_cfg->core_count ||
        sizes->core_count > hw_cfg->core_count - core_id_base)
        return -EINVAL;
    if (sizes->cmd_mem_size == 0u || sizes->init_states_size < XRING_NPU_VIP_PREAMBLE_BYTES)
        return -EINVAL;

    req_sizes[XRING_NPU_VIP_ROLE_CMD_MEM] = sizes->cmd_mem_size;
    req_sizes[XRING_NPU_VIP_ROLE_INIT_STATES] = sizes->init_states_size;
    req_sizes[XRING_NPU_VIP_ROLE_COEFF_HDR] = sizes->coeff_hdr_size;
    req_sizes[XRING_NPU_VIP_ROLE_COEFF_MEM] = sizes->coeff_mem_size;
    req_sizes[XRING_NPU_VIP_ROLE_MEM_POOL] = sizes->pool_size;
    req_sizes[XRING_NPU_VIP_ROLE_PPU] = sizes->ppu_size;

    for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++) {
        uint32_t sz = req_sizes[r];
        if (sz == 0u)
            continue;
        if (addrs->vip_da[r] == 0u || (addrs->vip_da[r] & 0x3Fu) != 0u)
            return -EINVAL;
        if (!add_u32_checked(addrs->vip_da[r], sz, &end_addr))
            return -EOVERFLOW;
        if (r == XRING_NPU_VIP_ROLE_CMD_MEM || r == XRING_NPU_VIP_ROLE_INIT_STATES) {
            if (addrs->mcu_va[r] == 0u || (addrs->mcu_va[r] & 0x3u) != 0u)
                return -EINVAL;
            if (!add_u32_checked(addrs->mcu_va[r], sz, &end_addr))
                return -EOVERFLOW;
        }
    }

    out_layout->sizes = *sizes;
    out_layout->addrs = *addrs;
    out_layout->nn_cmd_vip_da = addrs->vip_da[XRING_NPU_VIP_ROLE_CMD_MEM];
    out_layout->nn_cmd_mcu_va = addrs->mcu_va[XRING_NPU_VIP_ROLE_CMD_MEM];

    if (!add_u32_checked(addrs->vip_da[XRING_NPU_VIP_ROLE_CMD_MEM],
                         sizes->sh_instr_off, &out_layout->sh_instr_vip_da) ||
        !add_u32_checked(addrs->mcu_va[XRING_NPU_VIP_ROLE_CMD_MEM],
                         sizes->sh_instr_off, &out_layout->sh_instr_mcu_va) ||
        !add_u32_checked(addrs->vip_da[XRING_NPU_VIP_ROLE_CMD_MEM],
                         sizes->main_cmd_off, &out_layout->main_cmd_vip_da) ||
        !add_u32_checked(addrs->mcu_va[XRING_NPU_VIP_ROLE_CMD_MEM],
                         sizes->main_cmd_off, &out_layout->main_cmd_mcu_va))
        return -EOVERFLOW;

    for (i = 0u; i < sizes->core_count; i++)
        out_layout->core_ids[i] = core_id_base + i;
    return 0;
}

/* ---------------- Stage 4: 160B VIP9000 FE Preamble ---------------- */

XRING_NPU_API int xring_npu_vip_emit_preamble(const struct xring_npu_vip_hw_cfg *hw_cfg,
                                              uint32_t feature_db_flags,
                                              uint32_t coeff_hdr_vip_da,
                                              bool coeff_base_rel,
                                              uint32_t main_cmd_vip_da,
                                              uint32_t main_cmd_size,
                                              uint8_t *out_buf, size_t out_cap)
{
    static const uint32_t k_coeff_base_regs[4] = {
        0x08010E5Fu,
        0x08010E68u,
        0x08010E69u,
        0x08010E6Au
    };
    uint32_t axi_end = 0u;
    uint32_t reg_idx;
    uint32_t coeff_base_val;
    uint32_t link_bytes;
    uint32_t link_w0;
    int rc;

    if (!hw_cfg || !out_buf || out_cap < XRING_NPU_VIP_PREAMBLE_BYTES)
        return -EINVAL;
    if (main_cmd_vip_da == 0u || (main_cmd_vip_da & 0x3Fu) != 0u || main_cmd_size == 0u)
        return -EINVAL;
    rc = xring_npu_vip_hw_cfg_validate(hw_cfg);
    if (rc != 0)
        return rc;
    if (!add_u32_checked(hw_cfg->axi_sram_base, hw_cfg->axi_sram_size, &axi_end))
        return -EOVERFLOW;

    memset(out_buf, 0, out_cap);

    /* Exact 160-byte VIP9000 FE initialization state sequence (+0x00..+0x9F). */
    emit_pair(out_buf, 0x00u, 0x0801028Au, 0x00000011u);
    emit_pair(out_buf, 0x08u, 0x08010E13u, 0x00000002u);
    emit_pair(out_buf, 0x10u, 0x08010E12u, 0x08000000u);
    emit_pair(out_buf, 0x18u, 0x08010E21u, 0x00020000u);
    emit_pair(out_buf, 0x20u, 0x08010E02u, 0x00000701u);
    emit_pair(out_buf, 0x28u, 0x48000000u, 0x00000701u);
    emit_pair(out_buf, 0x30u, 0x0801022Cu, 0x0000001Fu);
    emit_pair(out_buf, 0x38u, 0x08010E4Eu, hw_cfg->vip_sram_base);
    emit_pair(out_buf, 0x40u, 0x08010E4Fu, hw_cfg->axi_sram_base);
    emit_pair(out_buf, 0x48u, 0x08010E50u, axi_end);
    emit_pair(out_buf, 0x50u, 0x08010061u, 0xFFFFFF7Fu);
    emit_pair(out_buf, 0x58u, 0x08010E02u, 0x00000701u);
    emit_pair(out_buf, 0x60u, 0x48000000u, 0x00000701u);
    emit_pair(out_buf, 0x68u, 0x0801022Cu, 0x0000001Fu);
    emit_pair(out_buf, 0x70u, 0x08010E03u, 0x00000C23u);
    emit_pair(out_buf, 0x78u, 0x08010E02u, 0x00000701u);
    emit_pair(out_buf, 0x80u, 0x48000000u, 0x00000701u);
    emit_pair(out_buf, 0x88u, 0x08016988u, 0x00000000u);

    reg_idx = (feature_db_flags >> 12) & 3u;
    coeff_base_val = (coeff_base_rel && coeff_hdr_vip_da != 0u) ? (coeff_hdr_vip_da >> 6) : 0u;
    emit_pair(out_buf, 0x90u, k_coeff_base_regs[reg_idx], coeff_base_val);

    link_bytes = (main_cmd_size > 0x7FFF8u) ? 0x7FFF8u : main_cmd_size;
    link_w0 = 0x40000000u | (((link_bytes + 7u) >> 3) & 0x1FFFFFFFu);
    emit_pair(out_buf, 0x98u, link_w0, main_cmd_vip_da);
    return 0;
}

/* ---------------- Stage 5 & 6 helpers: Patch word & MULTIVIP_SYNC ---------------- */

XRING_NPU_API uint32_t xring_npu_vip_apply_patch_word(uint32_t orig_word,
                                                      uint32_t target_addr,
                                                      uint32_t transformed)
{
    if (transformed == 1u) {
        /* AArch64 bfxil w_dst, w_addr, #6, #26: preserve top 6 bits of orig_word. */
        return (orig_word & 0xFC000000u) | ((target_addr >> 6) & 0x03FFFFFFu);
    }
    return target_addr;
}

XRING_NPU_API int xring_npu_vip_build_multivip_sync(const uint32_t *core_ids,
                                                    uint32_t core_count,
                                                    uint8_t *out_buf, size_t out_cap,
                                                    uint32_t *out_size)
{
    uint32_t needed;
    size_t pos = 0u;
    uint32_t i;

    if (out_size)
        *out_size = 0u;
    if (!core_ids || core_count < 2u || core_count > XRING_NPU_VIP_MAX_CORES)
        return -EINVAL;
    for (i = 0u; i < core_count; i++) {
        if (core_ids[i] >= 16u)
            return -EINVAL;
    }
    needed = 16u + (core_count - 1u) * 32u;
    if (out_size)
        *out_size = needed;
    if (!out_buf)
        return 0;
    if (out_cap < needed)
        return -ENOSPC;

    /* 16-byte global barrier header. */
    emit_pair(out_buf, pos, 0x08010E02u, 0x30000701u);
    pos += 8u;
    emit_pair(out_buf, pos, 0x48000000u, 0x30000701u);
    pos += 8u;

    /* Forward chain: core[0]->core[1], ..., core[N-2]->core[N-1]. */
    for (i = 0u; i < core_count - 1u; i++) {
        uint32_t c0 = core_ids[i] & 0xFu;
        uint32_t c1 = core_ids[i + 1u] & 0xFu;
        uint32_t tok = (c1 << 24) | (c0 << 20) | 0x00000F01u;
        emit_pair(out_buf, pos, 0x08010E02u, tok);
        pos += 8u;
        emit_pair(out_buf, pos, 0x48000000u, tok);
        pos += 8u;
    }

    /* Backward chain: core[N-1]->core[N-2], ..., core[1]->core[0]. */
    for (i = core_count - 1u; i > 0u; i--) {
        uint32_t c0 = core_ids[i] & 0xFu;
        uint32_t c1 = core_ids[i - 1u] & 0xFu;
        uint32_t tok = (c1 << 24) | (c0 << 20) | 0x00000F01u;
        emit_pair(out_buf, pos, 0x08010E02u, tok);
        pos += 8u;
        emit_pair(out_buf, pos, 0x48000000u, tok);
        pos += 8u;
    }
    return 0;
}

/* ---------------- Stage 7: Epilogue (24B) + NOP tail (16B) ---------------- */

XRING_NPU_API int xring_npu_vip_emit_epilogue_and_nop(uint8_t *main_cmd_buf,
                                                      size_t main_cmd_cap,
                                                      uint32_t states_total,
                                                      uint32_t epilogue_size,
                                                      uint32_t *out_used)
{
    uint32_t used = 0u;
    size_t pos;

    if (out_used)
        *out_used = 0u;
    if (!main_cmd_buf)
        return -EINVAL;
    if (epilogue_size != XRING_NPU_VIP_EPILOGUE_BYTES &&
        epilogue_size != XRING_NPU_VIP_EPILOGUE_EXT_BYTES)
        return -EINVAL;
    if (!add_u32_checked(states_total, epilogue_size, &used) ||
        !add_u32_checked(used, XRING_NPU_VIP_NOP_TAIL_BYTES, &used))
        return -EOVERFLOW;
    if ((size_t)used > main_cmd_cap)
        return -ENOSPC;

    pos = (size_t)states_total;
    emit_pair(main_cmd_buf, pos, 0x08010E02u, 0x30000701u);
    pos += 8u;
    emit_pair(main_cmd_buf, pos, 0x48000000u, 0x30000701u);
    pos += 8u;
    emit_pair(main_cmd_buf, pos, 0x08010E03u, 0x00000C23u);
    pos += 8u;
    /* Two 8-byte NOP slots (MCU firmware overwrites with WAIT_EVENT / DMA_MMU_SWITCH). */
    emit_pair(main_cmd_buf, pos, 0x18000000u, 0x00000000u);
    pos += 8u;
    emit_pair(main_cmd_buf, pos, 0x18000000u, 0x00000000u);
    pos += 8u;
    if (epilogue_size == XRING_NPU_VIP_EPILOGUE_EXT_BYTES) {
        /* Extended 16-byte reserve after the 24B epilogue stays zeroed (matches gcvip_generate_command). */
        memset(main_cmd_buf + pos, 0, XRING_NPU_VIP_EPILOGUE_EXT_BYTES - XRING_NPU_VIP_EPILOGUE_BYTES);
    }

    if (out_used)
        *out_used = used;
    return 0;
}

/* ---------------- Stage 8: VTD + Subtask[0] Wire Descriptors ---------------- */

XRING_NPU_API int xring_npu_vip_build_task_desc(const struct xring_npu_nbg_info *nbg_info,
                                                const struct xring_npu_vip_layout *layout,
                                                uint32_t timeout_ms,
                                                uint32_t patch16_count,
                                                uint32_t io_group_count,
                                                struct xring_npu_vtd_wire *out_vtd,
                                                struct xring_npu_subtask_wire *out_subtask)
{
    uint32_t i;

    if (!nbg_info || !layout || !out_vtd || !out_subtask)
        return -EINVAL;
    if (layout->sizes.core_count == 0u || layout->sizes.core_count > XRING_NPU_CORE_COUNT)
        return -EINVAL;

    memset(out_vtd, 0, sizeof(*out_vtd));
    memset(out_subtask, 0, sizeof(*out_subtask));

    out_vtd->version = XRING_NPU_VIP_VTD_HEADER_MAGIC;
    for (i = 0u; i < layout->sizes.core_count; i++)
        out_vtd->core_id[i] = layout->core_ids[i];
    out_vtd->core_count = layout->sizes.core_count;
    out_vtd->vip_sram_size = nbg_info->vip_sram_size;
    out_vtd->priority = 0u;
    out_vtd->timeout = (timeout_ms == 0u) ? XRING_NPU_VIP_DEFAULT_TIMEOUT_MS : timeout_ms;
    out_vtd->task_type = 0u;
    out_vtd->subtask_count = 1u;

    /*
     * Real VIP9000/MCU wire order inside 20B struct xring_npu_cmd_desc_wire:
     *   +0x00 (id_or_addr field)      = 32-bit VIP IOVA (vip_da)
     *   +0x04 (physical_vip_da field) = 32-bit MCU IOVA (mcu_va)
     *   +0x08 (size)                  = command stream byte length
     *   +0x0C (patch_cnt)             = patch16 count
     *   +0x10 (patch16_mcu_va)        = filled during NTD serialization
     */
    out_subtask->cmd_desc[0].id_or_addr = layout->addrs.vip_da[XRING_NPU_VIP_ROLE_INIT_STATES];
    out_subtask->cmd_desc[0].physical_vip_da = layout->addrs.mcu_va[XRING_NPU_VIP_ROLE_INIT_STATES];
    out_subtask->cmd_desc[0].size = XRING_NPU_VIP_PREAMBLE_BYTES;
    out_subtask->cmd_desc[0].patch_cnt = 0u;
    out_subtask->cmd_desc[0].patch16_mcu_va = 0u;

    out_subtask->cmd_desc[2].id_or_addr = layout->main_cmd_vip_da;
    out_subtask->cmd_desc[2].physical_vip_da = layout->main_cmd_mcu_va;
    out_subtask->cmd_desc[2].size = layout->sizes.main_cmd_size;
    out_subtask->cmd_desc[2].patch_cnt = patch16_count;
    out_subtask->cmd_desc[2].patch16_mcu_va = 0u;

    out_subtask->flags = nbg_info->input_count;
    out_subtask->io_patch_count = io_group_count;
    out_subtask->io_patches_mcu_va = 0u;
    return 0;
}

/* ---------------- Internal dynamic vector helpers for patch16 and io_hits ---------------- */

struct patch16_vec {
    struct xring_npu_vip_patch16 *items;
    uint32_t                      count;
    uint32_t                      cap;
};

struct raw_io_hit {
    uint32_t type; /* 3=INPUT, 4=OUTPUT */
    uint32_t tensor_index;
    struct xring_npu_vip_io_hit hit;
};

struct io_hit_vec {
    struct raw_io_hit *items;
    uint32_t           count;
    uint32_t           cap;
};

static int p16_push(struct patch16_vec *v, uint32_t type, uint32_t core_idx,
                    uint32_t size, uint32_t mcu_va)
{
    if (v->count >= XRING_NPU_VIP_MAX_PATCH16)
        return -ENOMEM;
    if (v->count == v->cap) {
        uint32_t ncap = (v->cap == 0u) ? 32u : (v->cap * 2u);
        struct xring_npu_vip_patch16 *nptr;
        if (ncap > XRING_NPU_VIP_MAX_PATCH16)
            ncap = XRING_NPU_VIP_MAX_PATCH16;
        nptr = (struct xring_npu_vip_patch16 *)realloc(
            v->items, (size_t)ncap * sizeof(*nptr));
        if (!nptr)
            return -ENOMEM;
        v->items = nptr;
        v->cap = ncap;
    }
    v->items[v->count].type = type;
    v->items[v->count].core_idx = core_idx;
    v->items[v->count].size = size;
    v->items[v->count].mcu_va = mcu_va;
    v->count++;
    return 0;
}

static int iohit_push(struct io_hit_vec *v, uint32_t type, uint32_t tensor_index,
                      uint32_t mcu_va, uint32_t src_off, uint32_t transformed,
                      uint32_t seg_role, uint32_t seg_byte_off)
{
    if (v->count >= XRING_NPU_VIP_MAX_IO_HITS)
        return -ENOMEM;
    if (v->count == v->cap) {
        uint32_t ncap = (v->cap == 0u) ? 32u : (v->cap * 2u);
        struct raw_io_hit *nptr;
        if (ncap > XRING_NPU_VIP_MAX_IO_HITS)
            ncap = XRING_NPU_VIP_MAX_IO_HITS;
        nptr = (struct raw_io_hit *)realloc(v->items, (size_t)ncap * sizeof(*nptr));
        if (!nptr)
            return -ENOMEM;
        v->items = nptr;
        v->cap = ncap;
    }
    v->items[v->count].type = type;
    v->items[v->count].tensor_index = tensor_index;
    v->items[v->count].hit.mcu_va = mcu_va;
    v->items[v->count].hit.src_offset = src_off;
    v->items[v->count].hit.transformed = transformed;
    v->items[v->count].hit.seg_role = seg_role;
    v->items[v->count].hit.seg_byte_off = seg_byte_off;
    v->count++;
    return 0;
}

static int apply_chip_select_and_record(const struct xring_npu_vip_layout *layout,
                                        uint8_t *state_dst, uint32_t state_sz,
                                        uint32_t state_off,
                                        const struct xring_npu_nbg_raw_patch *pa,
                                        uint32_t *cur_core_id,
                                        struct patch16_vec *p16)
{
    uint32_t cid;
    uint32_t word;
    uint32_t mcu_va = 0u;

    if (layout->sizes.core_count < 2u)
        return -EBADMSG;
    if (pa->index >= layout->sizes.core_count)
        return -EBADMSG;
    if ((pa->dest_offset & 3u) != 0u || pa->dest_offset > state_sz ||
        state_sz - pa->dest_offset < 4u)
        return -EBADMSG;
    cid = layout->core_ids[0] + pa->index;
    if (cid >= 32u)
        return -EBADMSG;
    *cur_core_id = cid;
    word = pa->source_offset | (1u << cid);
    wr_le32(state_dst + pa->dest_offset, word);

    if (!add_u32_checked(layout->main_cmd_mcu_va, state_off, &mcu_va) ||
        !add_u32_checked(mcu_va, pa->dest_offset, &mcu_va))
        return -EOVERFLOW;
    return p16_push(p16, XRING_NPU_VIP_PATCH16_CHIP_SELECT, pa->index, 8u, mcu_va);
}

static int apply_multivip_sync_and_record(const struct xring_npu_vip_layout *layout,
                                          uint8_t *state_dst, uint32_t state_sz,
                                          uint32_t state_off,
                                          const struct xring_npu_nbg_raw_patch *pa,
                                          struct patch16_vec *p16)
{
    uint8_t sync_blk[16u + (XRING_NPU_VIP_MAX_CORES - 1u) * 32u];
    uint32_t sync_sz = 0u;
    uint32_t mcu_va = 0u;
    int rc;

    if (layout->sizes.core_count < 2u)
        return -EBADMSG;
    rc = xring_npu_vip_build_multivip_sync(layout->core_ids, layout->sizes.core_count,
                                           sync_blk, sizeof(sync_blk), &sync_sz);
    if (rc != 0)
        return rc;
    if (pa->source_offset != sync_sz)
        return -EBADMSG;
    if ((pa->dest_offset & 3u) != 0u || pa->dest_offset > state_sz ||
        state_sz - pa->dest_offset < sync_sz)
        return -EBADMSG;

    /* Match libNBGlinker header guard: first 16B template at target must match barrier header. */
    if (memcmp(state_dst + pa->dest_offset, sync_blk, 16u) != 0)
        return -EBADMSG;
    memcpy(state_dst + pa->dest_offset, sync_blk, sync_sz);

    if (!add_u32_checked(layout->main_cmd_mcu_va, state_off, &mcu_va) ||
        !add_u32_checked(mcu_va, pa->dest_offset, &mcu_va))
        return -EOVERFLOW;
    return p16_push(p16, XRING_NPU_VIP_PATCH16_MULTIVIP_SYNC, 0xFFFFFFFFu, sync_sz, mcu_va);
}

static int build_grouped_io_patches(const struct xring_npu_nbg_info *info,
                                    const struct io_hit_vec *raw_hits,
                                    struct xring_npu_vip_io_group **out_groups,
                                    uint32_t *out_group_count)
{
    uint32_t max_groups = info->input_count + info->output_count;
    struct xring_npu_vip_io_group *groups = NULL;
    uint32_t gcnt = 0u;
    uint32_t kind, tidx, k;

    *out_groups = NULL;
    *out_group_count = 0u;
    if (raw_hits->count == 0u)
        return 0;

    groups = (struct xring_npu_vip_io_group *)calloc(max_groups, sizeof(*groups));
    if (!groups)
        return -ENOMEM;

    for (kind = 0u; kind < 2u; kind++) {
        uint32_t wire_type = (kind == 0u) ? XRING_NPU_IOPATCH_TYPE_INPUT
                                          : XRING_NPU_IOPATCH_TYPE_OUTPUT;
        uint32_t tcnt = (kind == 0u) ? info->input_count : info->output_count;
        const struct xring_npu_tensor_info *tarr =
            (kind == 0u) ? info->inputs : info->outputs;

        for (tidx = 0u; tidx < tcnt; tidx++) {
            uint32_t hcnt = 0u;
            uint32_t hpos = 0u;
            uint64_t sz64;
            struct xring_npu_vip_io_hit *hits;

            for (k = 0u; k < raw_hits->count; k++) {
                if (raw_hits->items[k].type == wire_type &&
                    raw_hits->items[k].tensor_index == tidx)
                    hcnt++;
            }
            if (hcnt == 0u)
                continue;
            sz64 = (tarr[tidx].byte_size + 63u) & ~UINT64_C(63);
            if (sz64 > UINT32_MAX) {
                for (k = 0u; k < gcnt; k++)
                    free(groups[k].hits);
                free(groups);
                return -EOVERFLOW;
            }
            hits = (struct xring_npu_vip_io_hit *)calloc(hcnt, sizeof(*hits));
            if (!hits) {
                for (k = 0u; k < gcnt; k++)
                    free(groups[k].hits);
                free(groups);
                return -ENOMEM;
            }
            for (k = 0u; k < raw_hits->count; k++) {
                if (raw_hits->items[k].type == wire_type &&
                    raw_hits->items[k].tensor_index == tidx)
                    hits[hpos++] = raw_hits->items[k].hit;
            }
            groups[gcnt].type = wire_type;
            groups[gcnt].tensor_index = tidx;
            groups[gcnt].size_align64 = (uint32_t)sz64;
            groups[gcnt].hit_count = hcnt;
            groups[gcnt].hits = hits;
            gcnt++;
        }
    }

    *out_groups = groups;
    *out_group_count = gcnt;
    return 0;
}

/* ---------------- Stage 9: Full End-to-End Independent Linker ---------------- */

XRING_NPU_API void xring_npu_vip_link_result_free(struct xring_npu_vip_link_result *res)
{
    uint32_t i;

    if (!res)
        return;
    for (i = 0u; i < XRING_NPU_VIP_ROLE_COUNT; i++) {
        free(res->bufs[i]);
        res->bufs[i] = NULL;
        res->buf_sizes[i] = 0u;
    }
    free(res->patch16);
    res->patch16 = NULL;
    res->patch16_count = 0u;
    if (res->io_groups) {
        for (i = 0u; i < res->io_group_count; i++)
            free(res->io_groups[i].hits);
        free(res->io_groups);
        res->io_groups = NULL;
    }
    res->io_group_count = 0u;
}

XRING_NPU_API int xring_npu_vip_link_nbg(const uint8_t *nbg_buf, size_t nbg_len,
                                         const struct xring_npu_vip_buf_addrs *addrs,
                                         const struct xring_npu_vip_link_opts *opts,
                                         struct xring_npu_vip_link_result *out_res)
{
    struct xring_npu_vip_link_result res;
    struct xring_npu_vip_mem_sizes sizes;
    struct patch16_vec p16 = { NULL, 0u, 0u };
    struct io_hit_vec raw_io = { NULL, 0u, 0u };
    uint32_t flags = opts ? opts->flags : 0u;
    uint32_t timeout_ms = opts ? opts->timeout_ms : 0u;
    uint32_t core_id_base = opts ? opts->core_id_base : 0u;
    bool coeff_base_rel = ((flags & XRING_NPU_VIP_LINK_F_COEFF_BASE_REL) != 0u);
    uint32_t axi_per_core;
    uint32_t cur_core_id;
    uint32_t cur_sh_off;
    uint32_t cur_state_off = 0u;
    uint32_t op_i;
    uint32_t used_main = 0u;
    uint32_t split_ops[XRING_NPU_VIP_MAX_CMD_SPLITS];
    uint32_t split_chunk_sz[XRING_NPU_VIP_MAX_CMD_SPLITS + 1u];
    uint32_t split_link_pos[XRING_NPU_VIP_MAX_CMD_SPLITS];
    uint32_t split_cnt = 0u;
    uint32_t split_idx = 0u;
    uint32_t nn_emitted = 0u;
    uint32_t flush20_sz = 0u;
    int rc;

    if (out_res)
        memset(out_res, 0, sizeof(*out_res));
    if (!nbg_buf || !addrs || !out_res)
        return -EINVAL;
    if ((flags & ~XRING_NPU_VIP_LINK_F_ALL_MASK) != 0u)
        return -EINVAL;

    memset(&res, 0, sizeof(res));
    res.flags = flags;
    if (opts && opts->hw_cfg)
        res.hw_cfg = *opts->hw_cfg;
    else
        xring_npu_vip_hw_cfg_o1_default(&res.hw_cfg);

    rc = xring_npu_vip_calc_sizes(nbg_buf, nbg_len, &res.hw_cfg, flags,
                                  &res.nbg_info, &sizes);
    if (rc != 0)
        return rc;

    rc = xring_npu_vip_partition_cmd_mem(&sizes, &res.hw_cfg, addrs,
                                         core_id_base, &res.layout);
    if (rc != 0)
        return rc;

    /* Allocate output buffers for non-empty roles (pool is device-only, zero-filled). */
    res.buf_sizes[XRING_NPU_VIP_ROLE_CMD_MEM] = sizes.cmd_mem_size;
    res.buf_sizes[XRING_NPU_VIP_ROLE_INIT_STATES] = sizes.init_states_size;
    res.buf_sizes[XRING_NPU_VIP_ROLE_COEFF_HDR] = sizes.coeff_hdr_size;
    res.buf_sizes[XRING_NPU_VIP_ROLE_COEFF_MEM] = sizes.coeff_mem_size;
    res.buf_sizes[XRING_NPU_VIP_ROLE_MEM_POOL] = sizes.pool_size;
    res.buf_sizes[XRING_NPU_VIP_ROLE_PPU] = sizes.ppu_size;

    {
        uint32_t r;
        for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++) {
            /* Do not allocate host RAM for MEM_POOL (scratchpad on device only). */
            if (r == XRING_NPU_VIP_ROLE_MEM_POOL || res.buf_sizes[r] == 0u)
                continue;
            res.bufs[r] = (uint8_t *)calloc(1u, res.buf_sizes[r]);
            if (!res.bufs[r]) {
                rc = -ENOMEM;
                goto fail;
            }
        }
    }

    /* Seed static payloads before patching: NN descriptors, Coeff_Header, LCD, PPU. */
    if (sizes.nn_cmd_raw_size > 0u) {
        const struct xring_npu_nbg_section *s = &res.nbg_info.sections[XRING_NPU_NBG_SEC_NN_OP_DATA];
        memcpy(res.bufs[XRING_NPU_VIP_ROLE_CMD_MEM], nbg_buf + s->offset, s->size);
    }
    if (sizes.coeff_hdr_size > 0u) {
        const struct xring_npu_nbg_section *s = &res.nbg_info.sections[XRING_NPU_NBG_SEC_COEFF_HEADER_DATA];
        memcpy(res.bufs[XRING_NPU_VIP_ROLE_COEFF_HDR], nbg_buf + s->offset, s->size);
    }
    if (sizes.coeff_mem_size > 0u) {
        const struct xring_npu_nbg_section *s = &res.nbg_info.sections[XRING_NPU_NBG_SEC_LCD_DATA];
        memcpy(res.bufs[XRING_NPU_VIP_ROLE_COEFF_MEM], nbg_buf + s->offset, s->size);
    }
    if (sizes.ppu_size > 0u) {
        const struct xring_npu_nbg_section *s = &res.nbg_info.sections[XRING_NPU_NBG_SEC_PPU_INSTR_DATA];
        memcpy(res.bufs[XRING_NPU_VIP_ROLE_PPU], nbg_buf + s->offset, s->size);
    }

    /* Emit 160B FE Preamble + LINK -> main_cmd inside INIT_STATES buffer. */
    rc = xring_npu_vip_emit_preamble(&res.hw_cfg,
                                     res.nbg_info.feature_db_flags,
                                     addrs->vip_da[XRING_NPU_VIP_ROLE_COEFF_HDR],
                                     coeff_base_rel,
                                     res.layout.main_cmd_vip_da,
                                     sizes.main_cmd_size,
                                     res.bufs[XRING_NPU_VIP_ROLE_INIT_STATES],
                                     res.buf_sizes[XRING_NPU_VIP_ROLE_INIT_STATES]);
    if (rc != 0)
        goto fail;

    axi_per_core = res.hw_cfg.axi_sram_size / res.hw_cfg.core_count;
    cur_core_id = res.layout.core_ids[0];
    cur_sh_off = sizes.sh_instr_off;
    if ((res.nbg_info.feature_db_flags & 0x180u) != 0u && sizes.nn_op_count >= 20u)
        flush20_sz = (sizes.core_count > 1u) ? 24u : 8u;

    /* Precompute exact >512 KiB split op indices & chunk sizes when sizes.split_count > 0. */
    if (sizes.split_count > 0u) {
        const struct xring_npu_nbg_section *sec_ops_s = &res.nbg_info.sections[XRING_NPU_NBG_SEC_OPERATIONS];
        const struct xring_npu_nbg_section *sec_st_s = &res.nbg_info.sections[XRING_NPU_NBG_SEC_STATES_TABLE];
        uint32_t cur_chunk = 0u;
        uint32_t prev_exec_op = 0u;
        uint32_t nn_s = 0u;

        for (op_i = 0u; op_i < res.nbg_info.operation_count; op_i++) {
            struct xring_npu_nbg_raw_op op;
            uint32_t st_off = 0u, st_sz = 0u, emit_sz;

            rc = read_raw_op(nbg_buf, nbg_len, sec_ops_s, op_i, &op);
            if (rc != 0)
                goto fail;
            if (op.type == XRING_NPU_VIP_OP_INIT || op.type == XRING_NPU_VIP_OP_END)
                continue;
            rc = read_tbl_entry(nbg_buf, nbg_len, sec_st_s, op.state_id, &st_off, &st_sz);
            if (rc != 0)
                goto fail;
            emit_sz = st_sz;
            if (is_nn_tp_op(op.type)) {
                nn_s++;
                if (flush20_sz != 0u && nn_s == 20u)
                    emit_sz += flush20_sz;
            }
            if (cur_chunk + emit_sz > XRING_NPU_VIP_SPLIT_CMD_THRESHOLD) {
                if (cur_chunk == 0u || split_cnt >= XRING_NPU_VIP_MAX_CMD_SPLITS) {
                    rc = -EFBIG;
                    goto fail;
                }
                split_ops[split_cnt] = prev_exec_op;
                split_chunk_sz[split_cnt] = cur_chunk + 8u;
                split_cnt++;
                cur_chunk = emit_sz;
            } else {
                cur_chunk += emit_sz;
            }
            prev_exec_op = op_i;
        }
        split_chunk_sz[split_cnt] = cur_chunk;
        if (split_cnt != sizes.split_count) {
            rc = -EBADMSG;
            goto fail;
        }
    }

    /* Main relocation loop over all operations in sec[3] OPERATIONS. */
    for (op_i = 0u; op_i < res.nbg_info.operation_count; op_i++) {
        struct xring_npu_nbg_raw_op op;
        const struct xring_npu_nbg_section *sec_ops = &res.nbg_info.sections[XRING_NPU_NBG_SEC_OPERATIONS];
        const struct xring_npu_nbg_section *sec_pa = &res.nbg_info.sections[XRING_NPU_NBG_SEC_PATCH_DATA_TABLE];
        const struct xring_npu_nbg_section *sec_st_tbl = &res.nbg_info.sections[XRING_NPU_NBG_SEC_STATES_TABLE];
        const struct xring_npu_nbg_section *sec_st_data = &res.nbg_info.sections[XRING_NPU_NBG_SEC_DYNA_STATES_DATA];
        const struct xring_npu_nbg_section *sec_cht = &res.nbg_info.sections[XRING_NPU_NBG_SEC_COEFF_HEADER_TABLE];
        const struct xring_npu_nbg_section *sec_chd = &res.nbg_info.sections[XRING_NPU_NBG_SEC_COEFF_HEADER_DATA];
        const struct xring_npu_nbg_section *sec_lcdt = &res.nbg_info.sections[XRING_NPU_NBG_SEC_LCD_TABLE];
        const struct xring_npu_nbg_section *sec_lcdd = &res.nbg_info.sections[XRING_NPU_NBG_SEC_LCD_DATA];
        const struct xring_npu_nbg_section *sec_pput = &res.nbg_info.sections[XRING_NPU_NBG_SEC_PPU_INSTR_TABLE];
        const struct xring_npu_nbg_section *sec_ppud = &res.nbg_info.sections[XRING_NPU_NBG_SEC_PPU_INSTR_DATA];
        uint32_t st_off = 0u, st_sz = 0u;
        uint8_t *main_cmd_base = res.bufs[XRING_NPU_VIP_ROLE_CMD_MEM] + sizes.main_cmd_off;
        uint8_t *state_dst;
        uint32_t p_i;

        rc = read_raw_op(nbg_buf, nbg_len, sec_ops, op_i, &op);
        if (rc != 0)
            goto fail;
        if (op.type == XRING_NPU_VIP_OP_INIT || op.type == XRING_NPU_VIP_OP_END)
            continue;

        rc = read_tbl_entry(nbg_buf, nbg_len, sec_st_tbl, op.state_id, &st_off, &st_sz);
        if (rc != 0)
            goto fail;
        if (cur_state_off > sizes.states_total || sizes.states_total - cur_state_off < st_sz) {
            rc = -EBADMSG;
            goto fail;
        }
        state_dst = main_cmd_base + cur_state_off;
        memcpy(state_dst, nbg_buf + sec_st_data->offset + st_off, st_sz);

        if (op.type == XRING_NPU_VIP_OP_SH) {
            const struct xring_npu_nbg_section *sec_sh_ops = &res.nbg_info.sections[XRING_NPU_NBG_SEC_SH_OP_DATA];
            const struct xring_npu_nbg_section *sec_sh_tbl = &res.nbg_info.sections[XRING_NPU_NBG_SEC_SH_INSTR_TABLE];
            const struct xring_npu_nbg_section *sec_sh_data = &res.nbg_info.sections[XRING_NPU_NBG_SEC_SH_INSTR_DATA];
            uint32_t sh_instr_idx = rd_le32(nbg_buf + sec_sh_ops->offset +
                                            (size_t)op.index * XRING_NPU_NBG_SH_OP_ENTRY_BYTES);
            uint32_t sh_off = 0u, sh_sz = 0u, sh_a256 = 0u;
            uint32_t cur_sh_vip_da = 0u;

            rc = read_tbl_entry(nbg_buf, nbg_len, sec_sh_tbl, sh_instr_idx, &sh_off, &sh_sz);
            if (rc != 0)
                goto fail;
            if (!align_up_u32(sh_sz, 256u, &sh_a256)) {
                rc = -EOVERFLOW;
                goto fail;
            }
            if (cur_sh_off > sizes.main_cmd_off || sizes.main_cmd_off - cur_sh_off < sh_a256) {
                rc = -EBADMSG;
                goto fail;
            }
            if (sh_sz > 0u) {
                memcpy(res.bufs[XRING_NPU_VIP_ROLE_CMD_MEM] + cur_sh_off,
                       nbg_buf + sec_sh_data->offset + sh_off, sh_sz);
            }
            if (!add_u32_checked(addrs->vip_da[XRING_NPU_VIP_ROLE_CMD_MEM],
                                 cur_sh_off, &cur_sh_vip_da)) {
                rc = -EOVERFLOW;
                goto fail;
            }

            for (p_i = 0u; p_i < op.patch_count; p_i++) {
                struct xring_npu_nbg_raw_patch pa;
                uint32_t orig_w, target_addr = 0u, new_w;

                rc = read_raw_patch(nbg_buf, nbg_len, sec_pa, op.patch_index + p_i, &pa);
                if (rc != 0)
                    goto fail;
                if (pa.dest_type != XRING_NPU_VIP_DEST_MAIN_CMD || pa.transformed > 1u) {
                    rc = -EBADMSG;
                    goto fail;
                }
                if (pa.source_type == XRING_NPU_VIP_SRC_CHIP_SELECT) {
                    rc = apply_chip_select_and_record(&res.layout, state_dst, st_sz,
                                                      cur_state_off, &pa, &cur_core_id, &p16);
                    if (rc != 0)
                        goto fail;
                    continue;
                }
                if (pa.source_type == XRING_NPU_VIP_SRC_MULTIVIP_SYNC) {
                    rc = apply_multivip_sync_and_record(&res.layout, state_dst, st_sz,
                                                        cur_state_off, &pa, &p16);
                    if (rc != 0)
                        goto fail;
                    continue;
                }

                if ((pa.dest_offset & 3u) != 0u || pa.dest_offset > st_sz ||
                    st_sz - pa.dest_offset < 4u) {
                    rc = -EBADMSG;
                    goto fail;
                }
                orig_w = rd_le32(state_dst + pa.dest_offset);

                if (pa.source_type == XRING_NPU_VIP_SRC_CMD_OR_SH) {
                    if (pa.source_offset > sh_sz) {
                        rc = -EBADMSG;
                        goto fail;
                    }
                    if (!add_u32_checked(cur_sh_vip_da, pa.source_offset, &target_addr)) {
                        rc = -EOVERFLOW;
                        goto fail;
                    }
                    new_w = xring_npu_vip_apply_patch_word(orig_w, target_addr, pa.transformed);
                    wr_le32(state_dst + pa.dest_offset, new_w);
                } else if (pa.source_type == XRING_NPU_VIP_SRC_INPUT ||
                           pa.source_type == XRING_NPU_VIP_SRC_OUTPUT) {
                    uint32_t wire_t = (pa.source_type == XRING_NPU_VIP_SRC_INPUT)
                                          ? XRING_NPU_IOPATCH_TYPE_INPUT
                                          : XRING_NPU_IOPATCH_TYPE_OUTPUT;
                    uint32_t tlimit = (pa.source_type == XRING_NPU_VIP_SRC_INPUT)
                                          ? res.nbg_info.input_count
                                          : res.nbg_info.output_count;
                    uint32_t hit_mcu = 0u, seg_off = 0u;
                    if (pa.index >= tlimit) {
                        rc = -EBADMSG;
                        goto fail;
                    }
                    new_w = xring_npu_vip_apply_patch_word(orig_w, pa.source_offset, pa.transformed);
                    wr_le32(state_dst + pa.dest_offset, new_w);
                    if (!add_u32_checked(res.layout.main_cmd_mcu_va, cur_state_off, &hit_mcu) ||
                        !add_u32_checked(hit_mcu, pa.dest_offset, &hit_mcu) ||
                        !add_u32_checked(sizes.main_cmd_off, cur_state_off, &seg_off) ||
                        !add_u32_checked(seg_off, pa.dest_offset, &seg_off)) {
                        rc = -EOVERFLOW;
                        goto fail;
                    }
                    rc = iohit_push(&raw_io, wire_t, pa.index, hit_mcu,
                                    pa.source_offset, pa.transformed,
                                    XRING_NPU_VIP_ROLE_CMD_MEM, seg_off);
                    if (rc != 0)
                        goto fail;
                } else if (pa.source_type == XRING_NPU_VIP_SRC_MEM_POOL) {
                    if (sizes.pool_size == 0u || pa.source_offset >= sizes.pool_size) {
                        rc = -EBADMSG;
                        goto fail;
                    }
                    if (!add_u32_checked(addrs->vip_da[XRING_NPU_VIP_ROLE_MEM_POOL],
                                         pa.source_offset, &target_addr)) {
                        rc = -EOVERFLOW;
                        goto fail;
                    }
                    wr_le32(state_dst + pa.dest_offset,
                            xring_npu_vip_apply_patch_word(orig_w, target_addr, pa.transformed));
                } else if (pa.source_type == XRING_NPU_VIP_SRC_AXI_SRAM) {
                    uint32_t core_base = 0u;
                    if (cur_core_id >= res.hw_cfg.core_count ||
                        axi_per_core == 0u || pa.source_offset > axi_per_core ||
                        !add_u32_checked(res.hw_cfg.axi_sram_base,
                                         cur_core_id * axi_per_core, &core_base) ||
                        !add_u32_checked(core_base, pa.source_offset, &target_addr)) {
                        rc = -EBADMSG;
                        goto fail;
                    }
                    wr_le32(state_dst + pa.dest_offset,
                            xring_npu_vip_apply_patch_word(orig_w, target_addr, pa.transformed));
                } else if (pa.source_type == XRING_NPU_VIP_SRC_COEFF_HDR ||
                           pa.source_type == XRING_NPU_VIP_SRC_PPU_ALT ||
                           pa.source_type == XRING_NPU_VIP_SRC_PPU) {
                    /*
                     * Empirically verified against libNBGlinker.so (0xe07c, 0xe0a4, 0xe364):
                     *  - In OP_SH, source_type == 5 relocates against LCD_TABLE (sec[22]) +
                     *    COEFF_MEM (sec[23]), NOT COEFF_HEADER_TABLE (sec[4]).
                     *  - Both source_type == 6 and source_type == 7 relocate against
                     *    PPU_INSTR_TABLE (sec[25]) + PPU_INSTR_DATA (sec[19] / ROLE_PPU).
                     */
                    const struct xring_npu_nbg_section *tsec =
                        (pa.source_type == XRING_NPU_VIP_SRC_COEFF_HDR) ? sec_lcdt : sec_pput;
                    const struct xring_npu_nbg_section *dsec =
                        (pa.source_type == XRING_NPU_VIP_SRC_COEFF_HDR) ? sec_lcdd : sec_ppud;
                    uint32_t role =
                        (pa.source_type == XRING_NPU_VIP_SRC_COEFF_HDR)
                            ? XRING_NPU_VIP_ROLE_COEFF_MEM
                            : XRING_NPU_VIP_ROLE_PPU;
                    uint32_t e_off = 0u, e_sz = 0u, e_end = 0u, mapped_lim = 0u;
                    if (res.buf_sizes[role] == 0u ||
                        !align_up_u32(res.buf_sizes[role], XRING_NPU_PAGE_SIZE, &mapped_lim)) {
                        rc = -EBADMSG;
                        goto fail;
                    }
                    rc = read_tbl_entry(nbg_buf, nbg_len, tsec, pa.index, &e_off, &e_sz);
                    if (rc != 0)
                        goto fail;
                    if (!add_u32_checked(e_off, e_sz, &e_end) || e_end > dsec->size ||
                        e_off > mapped_lim || pa.source_offset > mapped_lim - e_off) {
                        rc = -EBADMSG;
                        goto fail;
                    }
                    if (!add_u32_checked(addrs->vip_da[role], e_off, &target_addr) ||
                        !add_u32_checked(target_addr, pa.source_offset, &target_addr)) {
                        rc = -EOVERFLOW;
                        goto fail;
                    }
                    wr_le32(state_dst + pa.dest_offset,
                            xring_npu_vip_apply_patch_word(orig_w, target_addr, pa.transformed));
                } else if (pa.source_type == XRING_NPU_VIP_SRC_VIP_SRAM) {
                    if (cur_core_id >= res.hw_cfg.core_count ||
                        res.hw_cfg.vip_sram_size[cur_core_id] == 0u ||
                        pa.source_offset > res.hw_cfg.vip_sram_size[cur_core_id]) {
                        rc = -EBADMSG;
                        goto fail;
                    }
                    if (!add_u32_checked(res.hw_cfg.vip_sram_base,
                                         pa.source_offset, &target_addr)) {
                        rc = -EOVERFLOW;
                        goto fail;
                    }
                    wr_le32(state_dst + pa.dest_offset,
                            xring_npu_vip_apply_patch_word(orig_w, target_addr, pa.transformed));
                } else {
                    rc = -EBADMSG;
                    goto fail;
                }
            }
            cur_sh_off += sh_a256;
        } else if (is_nn_tp_op(op.type)) {
            uint32_t nn_off = op.index * sizes.nn_stride;
            uint8_t *nn_dst = res.bufs[XRING_NPU_VIP_ROLE_CMD_MEM] + nn_off;
            uint32_t cur_nn_vip_da = 0u;
            uint32_t cur_nn_mcu_va = 0u;
            bool have_ch_idx = false;
            bool ch_is_ppu = false;
            uint32_t op_ch_idx = 0u;

            if (!add_u32_checked(res.layout.nn_cmd_vip_da, nn_off, &cur_nn_vip_da) ||
                !add_u32_checked(res.layout.nn_cmd_mcu_va, nn_off, &cur_nn_mcu_va)) {
                rc = -EOVERFLOW;
                goto fail;
            }

            for (p_i = 0u; p_i < op.patch_count; p_i++) {
                struct xring_npu_nbg_raw_patch pa;

                rc = read_raw_patch(nbg_buf, nbg_len, sec_pa, op.patch_index + p_i, &pa);
                if (rc != 0)
                    goto fail;
                if (pa.transformed > 1u) {
                    rc = -EBADMSG;
                    goto fail;
                }

                if (pa.dest_type == XRING_NPU_VIP_DEST_MAIN_CMD) {
                    if (pa.source_type == XRING_NPU_VIP_SRC_CHIP_SELECT) {
                        rc = apply_chip_select_and_record(&res.layout, state_dst, st_sz,
                                                          cur_state_off, &pa, &cur_core_id, &p16);
                        if (rc != 0)
                            goto fail;
                    } else if (pa.source_type == XRING_NPU_VIP_SRC_MULTIVIP_SYNC) {
                        rc = apply_multivip_sync_and_record(&res.layout, state_dst, st_sz,
                                                            cur_state_off, &pa, &p16);
                        if (rc != 0)
                            goto fail;
                    } else if (pa.source_type == XRING_NPU_VIP_SRC_CMD_OR_SH) {
                        uint32_t orig_w, target_addr = 0u, new_w;
                        if ((pa.dest_offset & 3u) != 0u || pa.dest_offset > st_sz ||
                            st_sz - pa.dest_offset < 4u || pa.source_offset >= sizes.nn_stride) {
                            rc = -EBADMSG;
                            goto fail;
                        }
                        if (!add_u32_checked(cur_nn_vip_da, pa.source_offset, &target_addr)) {
                            rc = -EOVERFLOW;
                            goto fail;
                        }
                        orig_w = rd_le32(state_dst + pa.dest_offset);
                        /* NN state src=0 xform=1 preserves low 6 flag bits and sets high 26 address bits. */
                        new_w = (pa.transformed == 1u)
                                    ? ((orig_w & 0x3Fu) | (target_addr & ~0x3Fu))
                                    : target_addr;
                        wr_le32(state_dst + pa.dest_offset, new_w);
                    } else {
                        rc = -EBADMSG;
                        goto fail;
                    }
                } else if (pa.dest_type == XRING_NPU_VIP_DEST_NN_CMD) {
                    uint32_t orig_w, target_addr = 0u, new_w;
                    if ((pa.dest_offset & 3u) != 0u || pa.dest_offset > sizes.nn_stride ||
                        sizes.nn_stride - pa.dest_offset < 4u) {
                        rc = -EBADMSG;
                        goto fail;
                    }
                    orig_w = rd_le32(nn_dst + pa.dest_offset);

                    if (pa.source_type == XRING_NPU_VIP_SRC_INPUT ||
                        pa.source_type == XRING_NPU_VIP_SRC_OUTPUT) {
                        uint32_t wire_t = (pa.source_type == XRING_NPU_VIP_SRC_INPUT)
                                              ? XRING_NPU_IOPATCH_TYPE_INPUT
                                              : XRING_NPU_IOPATCH_TYPE_OUTPUT;
                        uint32_t tlimit = (pa.source_type == XRING_NPU_VIP_SRC_INPUT)
                                              ? res.nbg_info.input_count
                                              : res.nbg_info.output_count;
                        uint32_t hit_mcu = 0u, seg_off = 0u;
                        if (pa.index >= tlimit) {
                            rc = -EBADMSG;
                            goto fail;
                        }
                        new_w = xring_npu_vip_apply_patch_word(orig_w, pa.source_offset, pa.transformed);
                        wr_le32(nn_dst + pa.dest_offset, new_w);
                        if (!add_u32_checked(cur_nn_mcu_va, pa.dest_offset, &hit_mcu) ||
                            !add_u32_checked(nn_off, pa.dest_offset, &seg_off)) {
                            rc = -EOVERFLOW;
                            goto fail;
                        }
                        rc = iohit_push(&raw_io, wire_t, pa.index, hit_mcu,
                                        pa.source_offset, pa.transformed,
                                        XRING_NPU_VIP_ROLE_CMD_MEM, seg_off);
                        if (rc != 0)
                            goto fail;
                    } else if (pa.source_type == XRING_NPU_VIP_SRC_MEM_POOL) {
                        if (sizes.pool_size == 0u || pa.source_offset >= sizes.pool_size) {
                            rc = -EBADMSG;
                            goto fail;
                        }
                        if (!add_u32_checked(addrs->vip_da[XRING_NPU_VIP_ROLE_MEM_POOL],
                                             pa.source_offset, &target_addr)) {
                            rc = -EOVERFLOW;
                            goto fail;
                        }
                        wr_le32(nn_dst + pa.dest_offset,
                                xring_npu_vip_apply_patch_word(orig_w, target_addr, pa.transformed));
                    } else if (pa.source_type == XRING_NPU_VIP_SRC_AXI_SRAM) {
                        uint32_t core_base = 0u;
                        if (cur_core_id >= res.hw_cfg.core_count ||
                            axi_per_core == 0u || pa.source_offset > axi_per_core ||
                            !add_u32_checked(res.hw_cfg.axi_sram_base,
                                             cur_core_id * axi_per_core, &core_base) ||
                            !add_u32_checked(core_base, pa.source_offset, &target_addr)) {
                            rc = -EBADMSG;
                            goto fail;
                        }
                        wr_le32(nn_dst + pa.dest_offset,
                                xring_npu_vip_apply_patch_word(orig_w, target_addr, pa.transformed));
                    } else if (pa.source_type == XRING_NPU_VIP_SRC_COEFF_HDR) {
                        uint32_t ch_off = 0u, ch_sz = 0u, ch_end = 0u, mapped_lim = 0u;
                        uint32_t ch_base;
                        if (sizes.coeff_hdr_size == 0u ||
                            !align_up_u32(sizes.coeff_hdr_size, XRING_NPU_PAGE_SIZE, &mapped_lim)) {
                            rc = -EBADMSG;
                            goto fail;
                        }
                        rc = read_tbl_entry(nbg_buf, nbg_len, sec_cht, pa.index, &ch_off, &ch_sz);
                        if (rc != 0)
                            goto fail;
                        if (!add_u32_checked(ch_off, ch_sz, &ch_end) || ch_end > sec_chd->size ||
                            ch_off > mapped_lim || pa.source_offset > mapped_lim - ch_off) {
                            rc = -EBADMSG;
                            goto fail;
                        }
                        have_ch_idx = true;
                        ch_is_ppu = false;
                        op_ch_idx = pa.index;
                        ch_base = coeff_base_rel ? 0u : addrs->vip_da[XRING_NPU_VIP_ROLE_COEFF_HDR];
                        if (!add_u32_checked(ch_base, ch_off, &target_addr) ||
                            !add_u32_checked(target_addr, pa.source_offset, &target_addr)) {
                            rc = -EOVERFLOW;
                            goto fail;
                        }
                        /* NN coeff header pointer always encodes 64B-shifted bfxil >> 6. */
                        wr_le32(nn_dst + pa.dest_offset,
                                xring_npu_vip_apply_patch_word(orig_w, target_addr, 1u));
                    } else if (pa.source_type == XRING_NPU_VIP_SRC_PPU_ALT ||
                               pa.source_type == XRING_NPU_VIP_SRC_PPU) {
                        /* Both source_type == 6 and 7 index sec[25] PPU_INSTR_TABLE + ROLE_PPU. */
                        uint32_t e_off = 0u, e_sz = 0u, e_end = 0u, mapped_lim = 0u;
                        if (res.buf_sizes[XRING_NPU_VIP_ROLE_PPU] == 0u ||
                            !align_up_u32(res.buf_sizes[XRING_NPU_VIP_ROLE_PPU],
                                          XRING_NPU_PAGE_SIZE, &mapped_lim)) {
                            rc = -EBADMSG;
                            goto fail;
                        }
                        rc = read_tbl_entry(nbg_buf, nbg_len, sec_pput, pa.index, &e_off, &e_sz);
                        if (rc != 0)
                            goto fail;
                        if (!add_u32_checked(e_off, e_sz, &e_end) || e_end > sec_ppud->size ||
                            e_off > mapped_lim || pa.source_offset > mapped_lim - e_off) {
                            rc = -EBADMSG;
                            goto fail;
                        }
                        if (!add_u32_checked(addrs->vip_da[XRING_NPU_VIP_ROLE_PPU],
                                             e_off, &target_addr) ||
                            !add_u32_checked(target_addr, pa.source_offset, &target_addr)) {
                            rc = -EOVERFLOW;
                            goto fail;
                        }
                        wr_le32(nn_dst + pa.dest_offset,
                                xring_npu_vip_apply_patch_word(orig_w, target_addr, pa.transformed));
                    } else if (pa.source_type == XRING_NPU_VIP_SRC_VIP_SRAM) {
                        if (cur_core_id >= res.hw_cfg.core_count ||
                            res.hw_cfg.vip_sram_size[cur_core_id] == 0u ||
                            pa.source_offset > res.hw_cfg.vip_sram_size[cur_core_id]) {
                            rc = -EBADMSG;
                            goto fail;
                        }
                        if (!add_u32_checked(res.hw_cfg.vip_sram_base,
                                             pa.source_offset, &target_addr)) {
                            rc = -EOVERFLOW;
                            goto fail;
                        }
                        wr_le32(nn_dst + pa.dest_offset,
                                xring_npu_vip_apply_patch_word(orig_w, target_addr, pa.transformed));
                    } else {
                        rc = -EBADMSG;
                        goto fail;
                    }
                } else if (pa.dest_type == XRING_NPU_VIP_DEST_COEFF_HDR) {
                    uint32_t ch_off = 0u, ch_sz = 0u, ch_end = 0u;
                    uint32_t dst_off = 0u, target_addr = 0u, orig_w;

                    if (pa.source_type != XRING_NPU_VIP_SRC_LCD_DATA ||
                        sizes.coeff_hdr_size == 0u) {
                        rc = -EBADMSG;
                        goto fail;
                    }
                    /* If dest=2 appears before dest=1/src=5 (or src=6,xf=1), scan op patches once. */
                    if (!have_ch_idx) {
                        uint32_t s_i;
                        for (s_i = 0u; s_i < op.patch_count; s_i++) {
                            struct xring_npu_nbg_raw_patch sp;
                            rc = read_raw_patch(nbg_buf, nbg_len, sec_pa, op.patch_index + s_i, &sp);
                            if (rc != 0)
                                goto fail;
                            if (sp.dest_type == XRING_NPU_VIP_DEST_NN_CMD &&
                                sp.source_type == XRING_NPU_VIP_SRC_COEFF_HDR) {
                                op_ch_idx = sp.index;
                                ch_is_ppu = false;
                                have_ch_idx = true;
                                break;
                            }
                            if (sp.dest_type == XRING_NPU_VIP_DEST_NN_CMD &&
                                sp.source_type == XRING_NPU_VIP_SRC_PPU_ALT &&
                                sp.transformed == 1u) {
                                op_ch_idx = sp.index;
                                ch_is_ppu = true;
                                have_ch_idx = true;
                                break;
                            }
                        }
                    }
                    if (!have_ch_idx) {
                        rc = -EBADMSG;
                        goto fail;
                    }
                    rc = read_tbl_entry(nbg_buf, nbg_len, sec_cht, op_ch_idx, &ch_off, &ch_sz);
                    if (rc != 0)
                        goto fail;
                    if (!add_u32_checked(ch_off, ch_sz, &ch_end) || ch_end > sec_chd->size) {
                        rc = -EBADMSG;
                        goto fail;
                    }
                    if ((pa.dest_offset & 3u) != 0u ||
                        !add_u32_checked(ch_off, pa.dest_offset, &dst_off) ||
                        dst_off > sizes.coeff_hdr_size ||
                        sizes.coeff_hdr_size - dst_off < 4u) {
                        rc = -EBADMSG;
                        goto fail;
                    }
                    orig_w = rd_le32(res.bufs[XRING_NPU_VIP_ROLE_COEFF_HDR] + dst_off);
                    if (ch_is_ppu) {
                        uint32_t ppu_off = 0u, ppu_sz = 0u, ppu_end = 0u;
                        if (sizes.ppu_size == 0u) {
                            rc = -EBADMSG;
                            goto fail;
                        }
                        rc = read_tbl_entry(nbg_buf, nbg_len, sec_pput, pa.index, &ppu_off, &ppu_sz);
                        if (rc != 0)
                            goto fail;
                        if (!add_u32_checked(ppu_off, ppu_sz, &ppu_end) || ppu_end > sec_ppud->size ||
                            !add_u32_checked(addrs->vip_da[XRING_NPU_VIP_ROLE_PPU], ppu_off, &target_addr) ||
                            !add_u32_checked(orig_w, target_addr, &target_addr)) {
                            rc = -EBADMSG;
                            goto fail;
                        }
                        wr_le32(res.bufs[XRING_NPU_VIP_ROLE_COEFF_HDR] + dst_off, target_addr);
                    } else {
                        uint32_t lcd_off = 0u, lcd_sz = 0u, lcd_end = 0u;
                        if (sizes.coeff_mem_size == 0u) {
                            rc = -EBADMSG;
                            goto fail;
                        }
                        rc = read_tbl_entry(nbg_buf, nbg_len, sec_lcdt, pa.index, &lcd_off, &lcd_sz);
                        if (rc != 0)
                            goto fail;
                        if (!add_u32_checked(lcd_off, lcd_sz, &lcd_end) || lcd_end > sec_lcdd->size ||
                            lcd_off > sizes.coeff_mem_size ||
                            pa.source_offset > sizes.coeff_mem_size - lcd_off) {
                            rc = -EBADMSG;
                            goto fail;
                        }
                        if (!add_u32_checked(addrs->vip_da[XRING_NPU_VIP_ROLE_COEFF_MEM],
                                             lcd_off, &target_addr) ||
                            !add_u32_checked(target_addr, pa.source_offset, &target_addr)) {
                            rc = -EOVERFLOW;
                            goto fail;
                        }
                        wr_le32(res.bufs[XRING_NPU_VIP_ROLE_COEFF_HDR] + dst_off,
                                xring_npu_vip_apply_patch_word(orig_w, target_addr, pa.transformed));
                    }
                } else {
                    rc = -EBADMSG;
                    goto fail;
                }
            }
        } else {
            rc = -ENOTSUP;
            goto fail;
        }

        cur_state_off += st_sz;

        if (is_nn_tp_op(op.type)) {
            nn_emitted++;
            if (flush20_sz != 0u && nn_emitted == 20u) {
                if (cur_state_off > sizes.states_total ||
                    sizes.states_total - cur_state_off < flush20_sz) {
                    rc = -EBADMSG;
                    goto fail;
                }
                if (sizes.core_count > 1u) {
                    emit_pair(main_cmd_base, cur_state_off + 0u, 0x68000001u, 0x00000000u);
                    emit_pair(main_cmd_base, cur_state_off + 8u, 0x08016995u, 0x00000000u);
                    emit_pair(main_cmd_base, cur_state_off + 16u, 0x6800FFFFu, 0x00000000u);
                } else {
                    emit_pair(main_cmd_base, cur_state_off + 0u, 0x08016995u, 0x00000000u);
                }
                cur_state_off += flush20_sz;
            }
        }

        if (split_idx < split_cnt && op_i == split_ops[split_idx]) {
            if (cur_state_off > sizes.states_total || sizes.states_total - cur_state_off < 8u) {
                rc = -EBADMSG;
                goto fail;
            }
            split_link_pos[split_idx] = cur_state_off;
            cur_state_off += 8u;
            split_idx++;
        }
    }

    if (cur_state_off != sizes.states_total || split_idx != split_cnt) {
        rc = -EBADMSG;
        goto fail;
    }

    /* Patch inter-chunk 8-byte FE LINK instructions for >512 KiB command streams. */
    if (split_cnt > 0u) {
        uint8_t *main_cmd_base = res.bufs[XRING_NPU_VIP_ROLE_CMD_MEM] + sizes.main_cmd_off;
        uint32_t s;
        for (s = 0u; s < split_cnt; s++) {
            uint32_t next_sz = split_chunk_sz[s + 1u];
            uint32_t clamped;
            uint32_t link_w0;
            uint32_t next_vip = 0u;
            if (s == split_cnt - 1u) {
                if (!add_u32_checked(next_sz, XRING_NPU_VIP_SPLIT_TAIL_PAD_BYTES, &next_sz)) {
                    rc = -EOVERFLOW;
                    goto fail;
                }
            }
            clamped = (next_sz > XRING_NPU_VIP_MAX_LINK_CHUNK_BYTES)
                          ? XRING_NPU_VIP_MAX_LINK_CHUNK_BYTES
                          : next_sz;
            link_w0 = 0x40000000u | (((clamped + 7u) >> 3) & 0x1FFFFFFFu);
            if (!add_u32_checked(res.layout.main_cmd_vip_da, split_link_pos[s], &next_vip) ||
                !add_u32_checked(next_vip, 8u, &next_vip)) {
                rc = -EOVERFLOW;
                goto fail;
            }
            emit_pair(main_cmd_base, split_link_pos[s], link_w0, next_vip);
        }
    }

    rc = xring_npu_vip_emit_epilogue_and_nop(
        res.bufs[XRING_NPU_VIP_ROLE_CMD_MEM] + sizes.main_cmd_off,
        res.buf_sizes[XRING_NPU_VIP_ROLE_CMD_MEM] - sizes.main_cmd_off,
        sizes.states_total, sizes.epilogue_size, &used_main);
    if (rc != 0)
        goto fail;

    rc = build_grouped_io_patches(&res.nbg_info, &raw_io,
                                  &res.io_groups, &res.io_group_count);
    if (rc != 0)
        goto fail;

    res.patch16 = p16.items;
    res.patch16_count = p16.count;
    p16.items = NULL;

    rc = xring_npu_vip_build_task_desc(&res.nbg_info, &res.layout, timeout_ms,
                                       res.patch16_count, res.io_group_count,
                                       &res.vtd, &res.subtask);
    if (rc != 0)
        goto fail;

    free(raw_io.items);
    *out_res = res;
    return 0;

fail:
    free(p16.items);
    free(raw_io.items);
    xring_npu_vip_link_result_free(&res);
    return rc;
}

/* ---------------- XNCB v2 Deterministic Container Export & Parser ---------------- */

static uint32_t compute_xncb_v2_crc32(const uint8_t *buf, size_t len)
{
    uint32_t saved_crc;
    uint8_t hdr_copy[XRING_NPU_XNCB_V2_HDR_BYTES];
    uint32_t crc;
    size_t i;

    if (len < XRING_NPU_XNCB_V2_HDR_BYTES)
        return 0u;
    memcpy(hdr_copy, buf, sizeof(hdr_copy));
    saved_crc = rd_le32(hdr_copy + 0x7Cu);
    (void)saved_crc;
    wr_le32(hdr_copy + 0x7Cu, 0u);

    /* Standard incremental IEEE CRC-32 across zeroed-CRC header + remainder. */
    crc = 0xFFFFFFFFu;
    for (i = 0u; i < len; i++) {
        uint8_t b = (i < sizeof(hdr_copy)) ? hdr_copy[i] : buf[i];
        uint32_t bit;
        crc ^= (uint32_t)b;
        for (bit = 0u; bit < 8u; bit++) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

XRING_NPU_API int xring_npu_vip_export_xncb(const struct xring_npu_vip_link_result *res,
                                            uint8_t **out_buf, size_t *out_len)
{
    uint32_t seg_count = 0u;
    uint32_t hit_total = 0u;
    uint64_t payload_bytes = 0u;
    uint64_t meta_bytes;
    uint64_t payload_off;
    uint64_t total;
    uint8_t *buf;
    size_t pos;
    uint32_t r, i, j;
    uint32_t pay_cur = 0u;
    uint32_t hit_cur = 0u;
    uint32_t crc;

    if (!res || !out_buf || !out_len)
        return -EINVAL;
    *out_buf = NULL;
    *out_len = 0u;

    for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++) {
        if (res->buf_sizes[r] > 0u) {
            seg_count++;
            if (r != XRING_NPU_VIP_ROLE_MEM_POOL) {
                if (!res->bufs[r])
                    return -EINVAL;
                payload_bytes += (uint64_t)res->buf_sizes[r];
            }
        }
    }
    if (seg_count < 2u)
        return -EINVAL;

    for (i = 0u; i < res->io_group_count; i++) {
        if (res->io_groups[i].hit_count > XRING_NPU_VIP_MAX_IO_HITS - hit_total)
            return -EOVERFLOW;
        hit_total += res->io_groups[i].hit_count;
    }

    meta_bytes = (uint64_t)XRING_NPU_XNCB_V2_HDR_BYTES +
                 (uint64_t)seg_count * XRING_NPU_XNCB_V2_SEG_BYTES +
                 (uint64_t)res->patch16_count * XRING_NPU_XNCB_V2_PATCH16_BYTES +
                 (uint64_t)res->io_group_count * XRING_NPU_XNCB_V2_IOGRP_BYTES +
                 (uint64_t)hit_total * XRING_NPU_XNCB_V2_IOHIT_BYTES;
    payload_off = (meta_bytes + 63u) & ~UINT64_C(63);
    total = payload_off + payload_bytes;
    if (payload_off > UINT32_MAX || payload_bytes > UINT32_MAX ||
        total > XRING_NPU_VIP_MAX_LINK_BUF_BYTES)
        return -EFBIG;

    buf = (uint8_t *)calloc(1u, (size_t)total);
    if (!buf)
        return -ENOMEM;

    /* 128-byte header. */
    wr_le32(buf + 0x00u, XRING_NPU_CMD_BUNDLE_MAGIC_LE);
    wr_le32(buf + 0x04u, XRING_NPU_CMD_BUNDLE_VERSION_V2);
    wr_le32(buf + 0x08u, res->flags);
    wr_le32(buf + 0x0Cu, res->layout.sizes.core_count);
    wr_le32(buf + 0x10u, res->nbg_info.vip_sram_size);
    wr_le32(buf + 0x14u, res->vtd.timeout);
    wr_le32(buf + 0x18u, res->vtd.version);
    wr_le32(buf + 0x1Cu, res->nbg_info.feature_db_flags);
    wr_le32(buf + 0x20u, res->nbg_info.input_count);
    wr_le32(buf + 0x24u, res->nbg_info.output_count);
    wr_le32(buf + 0x28u, seg_count);
    wr_le32(buf + 0x2Cu, res->patch16_count);
    wr_le32(buf + 0x30u, res->io_group_count);
    wr_le32(buf + 0x34u, hit_total);
    wr_le32(buf + 0x38u, res->layout.sizes.main_cmd_off);
    wr_le32(buf + 0x3Cu, res->layout.sizes.main_cmd_size);
    wr_le32(buf + 0x40u, XRING_NPU_VIP_PREAMBLE_BYTES);
    wr_le32(buf + 0x44u, res->layout.sizes.pool_size);
    wr_le32(buf + 0x48u, (uint32_t)payload_off);
    wr_le32(buf + 0x4Cu, (uint32_t)payload_bytes);
    memcpy(buf + 0x50u, res->nbg_info.file_sha256, 32u);
    for (i = 0u; i < res->layout.sizes.core_count && i < XRING_NPU_VIP_MAX_CORES; i++)
        buf[0x70u + i] = (uint8_t)(res->layout.core_ids[i] & 0xFFu);
    wr_le32(buf + 0x78u, 0u);
    wr_le32(buf + 0x7Cu, 0u);

    pos = XRING_NPU_XNCB_V2_HDR_BYTES;
    /* Segment directory + payload copies. */
    for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++) {
        uint32_t plen;
        if (res->buf_sizes[r] == 0u)
            continue;
        plen = (r == XRING_NPU_VIP_ROLE_MEM_POOL) ? 0u : res->buf_sizes[r];
        wr_le32(buf + pos + 0x00u, r);
        wr_le32(buf + pos + 0x04u, res->layout.addrs.vip_da[r]);
        wr_le32(buf + pos + 0x08u, res->layout.addrs.mcu_va[r]);
        wr_le32(buf + pos + 0x0Cu, res->buf_sizes[r]);
        wr_le32(buf + pos + 0x10u, pay_cur);
        wr_le32(buf + pos + 0x14u, plen);
        wr_le32(buf + pos + 0x18u, 0u);
        pos += XRING_NPU_XNCB_V2_SEG_BYTES;
        if (plen > 0u) {
            memcpy(buf + (size_t)payload_off + pay_cur, res->bufs[r], plen);
            pay_cur += plen;
        }
    }

    /* Patch16 table. */
    for (i = 0u; i < res->patch16_count; i++) {
        wr_le32(buf + pos + 0x00u, res->patch16[i].type);
        wr_le32(buf + pos + 0x04u, res->patch16[i].core_idx);
        wr_le32(buf + pos + 0x08u, res->patch16[i].size);
        wr_le32(buf + pos + 0x0Cu, res->patch16[i].mcu_va);
        pos += XRING_NPU_XNCB_V2_PATCH16_BYTES;
    }

    /* IO groups table. */
    for (i = 0u; i < res->io_group_count; i++) {
        wr_le32(buf + pos + 0x00u, res->io_groups[i].type);
        wr_le32(buf + pos + 0x04u, res->io_groups[i].tensor_index);
        wr_le32(buf + pos + 0x08u, res->io_groups[i].size_align64);
        wr_le32(buf + pos + 0x0Cu, hit_cur);
        wr_le32(buf + pos + 0x10u, res->io_groups[i].hit_count);
        hit_cur += res->io_groups[i].hit_count;
        pos += XRING_NPU_XNCB_V2_IOGRP_BYTES;
    }

    /* IO hits table. */
    for (i = 0u; i < res->io_group_count; i++) {
        for (j = 0u; j < res->io_groups[i].hit_count; j++) {
            const struct xring_npu_vip_io_hit *h = &res->io_groups[i].hits[j];
            wr_le32(buf + pos + 0x00u, h->mcu_va);
            wr_le32(buf + pos + 0x04u, h->src_offset);
            wr_le32(buf + pos + 0x08u, h->transformed);
            wr_le32(buf + pos + 0x0Cu, h->seg_role);
            wr_le32(buf + pos + 0x10u, h->seg_byte_off);
            pos += XRING_NPU_XNCB_V2_IOHIT_BYTES;
        }
    }

    crc = compute_xncb_v2_crc32(buf, (size_t)total);
    wr_le32(buf + 0x7Cu, crc);

    *out_buf = buf;
    *out_len = (size_t)total;
    return 0;
}

XRING_NPU_API int xring_npu_vip_parse_xncb_v2(const uint8_t *buf, size_t len,
                                              struct xring_npu_vip_link_result *out_res)
{
    struct xring_npu_vip_link_result res;
    uint32_t magic, ver, seg_cnt, p16_cnt, iog_cnt, ioh_tot;
    uint32_t pay_off, pay_bytes, stored_crc, calc_crc;
    uint64_t meta_bytes, exp_pay_off, exp_total;
    size_t pos, hit_base;
    uint32_t i, j;
    uint32_t seen_roles = 0u;
    int rc;

    if (out_res)
        memset(out_res, 0, sizeof(*out_res));
    if (!buf || !out_res)
        return -EINVAL;
    if (len < XRING_NPU_XNCB_V2_HDR_BYTES || len > XRING_NPU_VIP_MAX_LINK_BUF_BYTES)
        return -EBADMSG;

    magic = rd_le32(buf + 0x00u);
    ver = rd_le32(buf + 0x04u);
    if (magic != XRING_NPU_CMD_BUNDLE_MAGIC_LE || ver != XRING_NPU_CMD_BUNDLE_VERSION_V2)
        return -EBADMSG;

    stored_crc = rd_le32(buf + 0x7Cu);
    calc_crc = compute_xncb_v2_crc32(buf, len);
    if (stored_crc != calc_crc)
        return -EBADMSG;
    if (rd_le32(buf + 0x78u) != 0u)
        return -EBADMSG;

    memset(&res, 0, sizeof(res));
    xring_npu_vip_hw_cfg_o1_default(&res.hw_cfg);
    res.flags = rd_le32(buf + 0x08u);
    if ((res.flags & ~XRING_NPU_VIP_LINK_F_ALL_MASK) != 0u)
        return -EBADMSG;

    res.layout.sizes.core_count = rd_le32(buf + 0x0Cu);
    res.nbg_info.vip_sram_size = rd_le32(buf + 0x10u);
    res.vtd.timeout = rd_le32(buf + 0x14u);
    res.vtd.version = rd_le32(buf + 0x18u);
    res.nbg_info.feature_db_flags = rd_le32(buf + 0x1Cu);
    res.nbg_info.input_count = rd_le32(buf + 0x20u);
    res.nbg_info.output_count = rd_le32(buf + 0x24u);
    seg_cnt = rd_le32(buf + 0x28u);
    p16_cnt = rd_le32(buf + 0x2Cu);
    iog_cnt = rd_le32(buf + 0x30u);
    ioh_tot = rd_le32(buf + 0x34u);
    res.layout.sizes.main_cmd_off = rd_le32(buf + 0x38u);
    res.layout.sizes.main_cmd_size = rd_le32(buf + 0x3Cu);
    res.layout.sizes.init_states_size = XRING_NPU_VIP_INIT_STATES_ALLOC;
    res.layout.sizes.pool_size = rd_le32(buf + 0x44u);
    pay_off = rd_le32(buf + 0x48u);
    pay_bytes = rd_le32(buf + 0x4Cu);
    memcpy(res.nbg_info.file_sha256, buf + 0x50u, 32u);

    if (res.layout.sizes.core_count == 0u ||
        res.layout.sizes.core_count > XRING_NPU_CORE_COUNT ||
        res.vtd.version != XRING_NPU_VIP_VTD_HEADER_MAGIC ||
        res.nbg_info.vip_sram_size >
            xring_npu_vip_sram_quota_for_cores(res.layout.sizes.core_count) ||
        seg_cnt < 2u || seg_cnt > XRING_NPU_VIP_ROLE_COUNT ||
        p16_cnt > XRING_NPU_VIP_MAX_PATCH16 ||
        iog_cnt > (XRING_NPU_NBG_MAX_TENSORS * 2u) ||
        ioh_tot > XRING_NPU_VIP_MAX_IO_HITS ||
        (iog_cnt == 0u && ioh_tot != 0u) ||
        res.nbg_info.input_count == 0u || res.nbg_info.input_count > XRING_NPU_NBG_MAX_TENSORS ||
        res.nbg_info.output_count == 0u || res.nbg_info.output_count > XRING_NPU_NBG_MAX_TENSORS ||
        rd_le32(buf + 0x40u) != XRING_NPU_VIP_PREAMBLE_BYTES)
        return -EBADMSG;

    for (i = 0u; i < XRING_NPU_VIP_MAX_CORES; i++) {
        uint8_t cid = buf[0x70u + i];
        if (i < res.layout.sizes.core_count) {
            if (cid >= XRING_NPU_CORE_COUNT)
                return -EBADMSG;
            res.layout.core_ids[i] = cid;
        } else if (cid != 0u) {
            return -EBADMSG;
        }
    }

    meta_bytes = (uint64_t)XRING_NPU_XNCB_V2_HDR_BYTES +
                 (uint64_t)seg_cnt * XRING_NPU_XNCB_V2_SEG_BYTES +
                 (uint64_t)p16_cnt * XRING_NPU_XNCB_V2_PATCH16_BYTES +
                 (uint64_t)iog_cnt * XRING_NPU_XNCB_V2_IOGRP_BYTES +
                 (uint64_t)ioh_tot * XRING_NPU_XNCB_V2_IOHIT_BYTES;
    exp_pay_off = (meta_bytes + 63u) & ~UINT64_C(63);
    exp_total = exp_pay_off + (uint64_t)pay_bytes;
    if ((uint64_t)pay_off != exp_pay_off || exp_total != (uint64_t)len)
        return -EBADMSG;

    pos = XRING_NPU_XNCB_V2_HDR_BYTES;
    for (i = 0u; i < seg_cnt; i++) {
        uint32_t role = rd_le32(buf + pos + 0x00u);
        uint32_t vip_da = rd_le32(buf + pos + 0x04u);
        uint32_t mcu_va = rd_le32(buf + pos + 0x08u);
        uint32_t asz = rd_le32(buf + pos + 0x0Cu);
        uint32_t poff = rd_le32(buf + pos + 0x10u);
        uint32_t plen = rd_le32(buf + pos + 0x14u);
        uint32_t sflags = rd_le32(buf + pos + 0x18u);
        uint32_t pend = 0u;
        uint32_t addr_end = 0u;

        pos += XRING_NPU_XNCB_V2_SEG_BYTES;
        if (role >= XRING_NPU_VIP_ROLE_COUNT || (seen_roles & (1u << role)) != 0u ||
            asz == 0u || sflags != 0u ||
            vip_da == 0u || (vip_da & 0x3Fu) != 0u ||
            !add_u32_checked(vip_da, asz, &addr_end)) {
            rc = -EBADMSG;
            goto fail;
        }
        if ((role == XRING_NPU_VIP_ROLE_CMD_MEM || role == XRING_NPU_VIP_ROLE_INIT_STATES) &&
            (mcu_va == 0u || (mcu_va & 0x3u) != 0u || !add_u32_checked(mcu_va, asz, &addr_end))) {
            rc = -EBADMSG;
            goto fail;
        }
        if (role == XRING_NPU_VIP_ROLE_INIT_STATES && asz < XRING_NPU_VIP_PREAMBLE_BYTES) {
            rc = -EBADMSG;
            goto fail;
        }
        if (mcu_va != 0u && ((mcu_va & 0x3u) != 0u || !add_u32_checked(mcu_va, asz, &addr_end))) {
            rc = -EBADMSG;
            goto fail;
        }
        seen_roles |= (1u << role);
        res.layout.addrs.vip_da[role] = vip_da;
        res.layout.addrs.mcu_va[role] = mcu_va;
        res.buf_sizes[role] = asz;

        if (role == XRING_NPU_VIP_ROLE_MEM_POOL) {
            if (plen != 0u) {
                rc = -EBADMSG;
                goto fail;
            }
        } else {
            if (plen != asz || !add_u32_checked(poff, plen, &pend) || pend > pay_bytes) {
                rc = -EBADMSG;
                goto fail;
            }
            res.bufs[role] = (uint8_t *)malloc(plen);
            if (!res.bufs[role]) {
                rc = -ENOMEM;
                goto fail;
            }
            memcpy(res.bufs[role], buf + pay_off + poff, plen);
        }
    }

    if ((seen_roles & (1u << XRING_NPU_VIP_ROLE_CMD_MEM)) == 0u ||
        (seen_roles & (1u << XRING_NPU_VIP_ROLE_INIT_STATES)) == 0u) {
        rc = -EBADMSG;
        goto fail;
    }

    res.layout.sizes.cmd_mem_size = res.buf_sizes[XRING_NPU_VIP_ROLE_CMD_MEM];
    res.layout.sizes.init_states_size = res.buf_sizes[XRING_NPU_VIP_ROLE_INIT_STATES];
    res.layout.sizes.coeff_hdr_size = res.buf_sizes[XRING_NPU_VIP_ROLE_COEFF_HDR];
    res.layout.sizes.coeff_mem_size = res.buf_sizes[XRING_NPU_VIP_ROLE_COEFF_MEM];
    res.layout.sizes.pool_size = res.buf_sizes[XRING_NPU_VIP_ROLE_MEM_POOL];
    res.layout.sizes.ppu_size = res.buf_sizes[XRING_NPU_VIP_ROLE_PPU];
    if (res.layout.sizes.main_cmd_off > res.layout.sizes.cmd_mem_size ||
        res.layout.sizes.cmd_mem_size - res.layout.sizes.main_cmd_off < res.layout.sizes.main_cmd_size) {
        rc = -EBADMSG;
        goto fail;
    }
    if (!add_u32_checked(res.layout.addrs.vip_da[XRING_NPU_VIP_ROLE_CMD_MEM],
                         res.layout.sizes.main_cmd_off, &res.layout.main_cmd_vip_da) ||
        !add_u32_checked(res.layout.addrs.mcu_va[XRING_NPU_VIP_ROLE_CMD_MEM],
                         res.layout.sizes.main_cmd_off, &res.layout.main_cmd_mcu_va)) {
        rc = -EOVERFLOW;
        goto fail;
    }
    res.layout.nn_cmd_vip_da = res.layout.addrs.vip_da[XRING_NPU_VIP_ROLE_CMD_MEM];
    res.layout.nn_cmd_mcu_va = res.layout.addrs.mcu_va[XRING_NPU_VIP_ROLE_CMD_MEM];

    if (p16_cnt > 0u) {
        res.patch16 = (struct xring_npu_vip_patch16 *)calloc(p16_cnt, sizeof(*res.patch16));
        if (!res.patch16) {
            rc = -ENOMEM;
            goto fail;
        }
        res.patch16_count = p16_cnt;
        for (i = 0u; i < p16_cnt; i++) {
            uint32_t pt = rd_le32(buf + pos + 0x00u);
            uint32_t pc = rd_le32(buf + pos + 0x04u);
            uint32_t ps = rd_le32(buf + pos + 0x08u);
            uint32_t pv = rd_le32(buf + pos + 0x0Cu);
            res.patch16[i].type = pt;
            res.patch16[i].core_idx = pc;
            res.patch16[i].size = ps;
            res.patch16[i].mcu_va = pv;
            pos += XRING_NPU_XNCB_V2_PATCH16_BYTES;
            if (pt != XRING_NPU_VIP_PATCH16_CHIP_SELECT &&
                pt != XRING_NPU_VIP_PATCH16_MULTIVIP_SYNC) {
                rc = -EBADMSG;
                goto fail;
            }
            if (ps < 8u || ps > res.layout.sizes.main_cmd_size ||
                (pv & 3u) != 0u || pv < res.layout.main_cmd_mcu_va ||
                (pv - res.layout.main_cmd_mcu_va) > (res.layout.sizes.main_cmd_size - ps)) {
                rc = -EBADMSG;
                goto fail;
            }
            if ((pt == XRING_NPU_VIP_PATCH16_CHIP_SELECT && pc >= res.layout.sizes.core_count) ||
                (pt == XRING_NPU_VIP_PATCH16_MULTIVIP_SYNC && pc != 0xFFFFFFFFu)) {
                rc = -EBADMSG;
                goto fail;
            }
        }
    }

    hit_base = pos + (size_t)iog_cnt * XRING_NPU_XNCB_V2_IOGRP_BYTES;
    if (iog_cnt > 0u) {
        uint32_t running_hits = 0u;
        uint64_t seen_in_mask = 0u;
        uint64_t seen_out_mask = 0u;
        res.io_groups = (struct xring_npu_vip_io_group *)calloc(iog_cnt, sizeof(*res.io_groups));
        if (!res.io_groups) {
            rc = -ENOMEM;
            goto fail;
        }
        res.io_group_count = iog_cnt;
        for (i = 0u; i < iog_cnt; i++) {
            uint32_t gtype = rd_le32(buf + pos + 0x00u);
            uint32_t gtidx = rd_le32(buf + pos + 0x04u);
            uint32_t gsz64 = rd_le32(buf + pos + 0x08u);
            uint32_t hstart = rd_le32(buf + pos + 0x0Cu);
            uint32_t hcnt = rd_le32(buf + pos + 0x10u);
            uint32_t hend = 0u;
            uint32_t tlimit;
            pos += XRING_NPU_XNCB_V2_IOGRP_BYTES;

            if (gtype == XRING_NPU_IOPATCH_TYPE_INPUT)
                tlimit = res.nbg_info.input_count;
            else if (gtype == XRING_NPU_IOPATCH_TYPE_OUTPUT)
                tlimit = res.nbg_info.output_count;
            else {
                rc = -EBADMSG;
                goto fail;
            }
            if (gtidx >= tlimit || (gsz64 & 63u) != 0u ||
                hcnt == 0u || hstart != running_hits ||
                !add_u32_checked(hstart, hcnt, &hend) || hend > ioh_tot) {
                rc = -EBADMSG;
                goto fail;
            }
            if (gtidx < 64u) {
                uint64_t bit = UINT64_C(1) << gtidx;
                uint64_t *mask = (gtype == XRING_NPU_IOPATCH_TYPE_INPUT)
                                     ? &seen_in_mask
                                     : &seen_out_mask;
                if ((*mask & bit) != 0u) {
                    rc = -EBADMSG;
                    goto fail;
                }
                *mask |= bit;
            }
            running_hits = hend;
            res.io_groups[i].type = gtype;
            res.io_groups[i].tensor_index = gtidx;
            res.io_groups[i].size_align64 = gsz64;
            res.io_groups[i].hit_count = hcnt;
            res.io_groups[i].hits = (struct xring_npu_vip_io_hit *)calloc(
                hcnt, sizeof(*res.io_groups[i].hits));
            if (!res.io_groups[i].hits) {
                rc = -ENOMEM;
                goto fail;
            }
            for (j = 0u; j < hcnt; j++) {
                size_t hpos = hit_base + (size_t)(hstart + j) * XRING_NPU_XNCB_V2_IOHIT_BYTES;
                struct xring_npu_vip_io_hit *h = &res.io_groups[i].hits[j];
                uint32_t exp_va = 0u;
                h->mcu_va = rd_le32(buf + hpos + 0x00u);
                h->src_offset = rd_le32(buf + hpos + 0x04u);
                h->transformed = rd_le32(buf + hpos + 0x08u);
                h->seg_role = rd_le32(buf + hpos + 0x0Cu);
                h->seg_byte_off = rd_le32(buf + hpos + 0x10u);
                if (h->transformed > 1u || h->seg_role >= XRING_NPU_VIP_ROLE_COUNT ||
                    h->seg_role == XRING_NPU_VIP_ROLE_MEM_POOL ||
                    (h->seg_byte_off & 3u) != 0u ||
                    res.buf_sizes[h->seg_role] < 4u ||
                    h->seg_byte_off > res.buf_sizes[h->seg_role] - 4u ||
                    res.layout.addrs.mcu_va[h->seg_role] == 0u ||
                    !add_u32_checked(res.layout.addrs.mcu_va[h->seg_role], h->seg_byte_off, &exp_va) ||
                    h->mcu_va != exp_va) {
                    rc = -EBADMSG;
                    goto fail;
                }
            }
        }
        if (running_hits != ioh_tot) {
            rc = -EBADMSG;
            goto fail;
        }
    }

    rc = xring_npu_vip_build_task_desc(&res.nbg_info, &res.layout, res.vtd.timeout,
                                       res.patch16_count, res.io_group_count,
                                       &res.vtd, &res.subtask);
    if (rc != 0)
        goto fail;

    *out_res = res;
    return 0;

fail:
    xring_npu_vip_link_result_free(&res);
    return rc;
}
