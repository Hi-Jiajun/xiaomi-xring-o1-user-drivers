/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_npu_vip_linker.h - Pure C11 independent VPMN-to-VIP9000 command-stream
 * linker for XRING O1 (VIP9000 NanoQI MP6, hw_target 0x1000002B).
 *
 * Replaces the closed user-space NBG linker in pure open-source C11:
 *  1. Validates VPMN v0x00010020 / v0x00010021 executable containers.
 *  2. Computes 64B/256B-aligned hardware buffer requirements (Command_Mem,
 *     Init_States, Coeff_Header, Coeff_Mem, Mem_Pool, PPU).
 *  3. Emits the 160B FE preamble, relocates NN/TP 192B descriptors, SH
 *     instruction blocks, dynamic state streams, Coeff_Header LCD pointers,
 *     multi-core CHIP_SELECT / MULTIVIP_SYNC blocks, 24B epilogue, and 16B NOP.
 *  4. Builds exact 16B patch16 tables, grouped 28B io_patch descriptors,
 *     VTD/Subtask wire descriptors, and deterministic XNCB v2 bundles.
 *
 * Every exported symbol uses the xring_npu_* namespace prefix.
 */
#ifndef XRING_NPU_VIP_LINKER_H
#define XRING_NPU_VIP_LINKER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "xring_npu_nbg.h"
#include "xring_npu_uapi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Independent linker hardware and structural constants (XRING O1 VIP9000 MP6). */
#define XRING_NPU_VIP_MAX_CORES              8u
#define XRING_NPU_VIP_O1_CORES               6u
#define XRING_NPU_VIP_O1_VIP_SRAM_BASE       0x00400000u
#define XRING_NPU_VIP_O1_AXI_SRAM_BASE       0x80A00000u
#define XRING_NPU_VIP_O1_AXI_SRAM_SIZE       0x00480000u
#define XRING_NPU_VIP_PREAMBLE_BYTES         0xA0u  /* 160 bytes valid */
#define XRING_NPU_VIP_INIT_STATES_ALLOC      0xC0u  /* 192 bytes allocated */
#define XRING_NPU_VIP_EPILOGUE_BYTES         24u
#define XRING_NPU_VIP_EPILOGUE_EXT_BYTES     40u
#define XRING_NPU_VIP_TAIL_RESERVE_BYTES     0xA8u  /* 168 bytes MCU tail slot */
#define XRING_NPU_VIP_NOP_TAIL_BYTES         16u    /* 2 x 8B NOP after epilogue */
#define XRING_NPU_VIP_VTD_HEADER_MAGIC       0x00011007u
#define XRING_NPU_VIP_DEFAULT_TIMEOUT_MS     3000u
#define XRING_NPU_VIP_SPLIT_CMD_THRESHOLD    0x0007FED8u /* 523,992 B (0x7FFF8 - 0x120) */
#define XRING_NPU_VIP_MAX_LINK_CHUNK_BYTES   0x0007FFF8u /* 524,280 B (16-bit FE LINK cap) */
#define XRING_NPU_VIP_SPLIT_TAIL_PAD_BYTES   0x00000120u /* 288 B final-chunk LINK pad */
#define XRING_NPU_VIP_MAX_CMD_SPLITS         256u

/* Linker bounding caps (Fail-Closed DoS / OOM protection). */
#define XRING_NPU_VIP_MAX_LINK_BUF_BYTES     (128u * 1024u * 1024u)
#define XRING_NPU_VIP_MAX_PATCHES            262144u
#define XRING_NPU_VIP_MAX_PATCH16            65536u
#define XRING_NPU_VIP_MAX_IO_HITS            16384u

/* VPMN operation type codes in sec[3] OPERATIONS. */
#define XRING_NPU_VIP_OP_SH                  1u
#define XRING_NPU_VIP_OP_NN                  2u
#define XRING_NPU_VIP_OP_TP_6                6u
#define XRING_NPU_VIP_OP_TP_7                7u
#define XRING_NPU_VIP_OP_TP_8                8u
#define XRING_NPU_VIP_OP_END                 0xFFFEu
#define XRING_NPU_VIP_OP_INIT                0xFFFFu

/* VPMN relocation dest_type / source_type codes in sec[9] PATCH_DATA_TABLE. */
#define XRING_NPU_VIP_DEST_MAIN_CMD          0u
#define XRING_NPU_VIP_DEST_NN_CMD            1u
#define XRING_NPU_VIP_DEST_COEFF_HDR         2u

#define XRING_NPU_VIP_SRC_CMD_OR_SH          0u
#define XRING_NPU_VIP_SRC_INPUT              1u
#define XRING_NPU_VIP_SRC_OUTPUT             2u
#define XRING_NPU_VIP_SRC_MEM_POOL           3u
#define XRING_NPU_VIP_SRC_AXI_SRAM           4u
#define XRING_NPU_VIP_SRC_COEFF_HDR          5u /* NN dest=1: sec[4] COEFF_HDR; SH dest=0: sec[22] LCD_TABLE/COEFF_MEM */
#define XRING_NPU_VIP_SRC_PPU_ALT            6u /* sec[25] PPU_INSTR_TABLE + sec[19] PPU_INSTR_DATA (same base as src=7) */
#define XRING_NPU_VIP_SRC_COEFF_MEM          XRING_NPU_VIP_SRC_PPU_ALT /* backward-compatible alias */
#define XRING_NPU_VIP_SRC_PPU                7u /* sec[25] PPU_INSTR_TABLE + sec[19] PPU_INSTR_DATA */
#define XRING_NPU_VIP_SRC_VIP_SRAM           8u
#define XRING_NPU_VIP_SRC_LCD_DATA           9u
#define XRING_NPU_VIP_SRC_CHIP_SELECT        100u
#define XRING_NPU_VIP_SRC_MULTIVIP_SYNC      101u

/* 16B multi-core patch16 entry type codes (MCU firmware contract). */
#define XRING_NPU_VIP_PATCH16_CHIP_SELECT    1u
#define XRING_NPU_VIP_PATCH16_MULTIVIP_SYNC  2u

/* Linker policy flags. */
#define XRING_NPU_VIP_LINK_F_COEFF_BASE_REL  (1u << 0) /* Base-register relative coeff_hdr (0x402 mode) */
#define XRING_NPU_VIP_LINK_F_ALLOW_ANY_TGT   (1u << 1) /* Allow non-O1 hw_target for unit testing */
#define XRING_NPU_VIP_LINK_F_ALL_MASK        0x00000003u

/* Segment role slots (matching the 6 VIP/MCU buffer roles). */
enum xring_npu_vip_buf_role {
    XRING_NPU_VIP_ROLE_CMD_MEM     = 0u,
    XRING_NPU_VIP_ROLE_INIT_STATES = 1u,
    XRING_NPU_VIP_ROLE_COEFF_HDR   = 2u,
    XRING_NPU_VIP_ROLE_COEFF_MEM   = 3u,
    XRING_NPU_VIP_ROLE_MEM_POOL    = 4u,
    XRING_NPU_VIP_ROLE_PPU         = 5u,
    XRING_NPU_VIP_ROLE_COUNT       = 6u
};

/* XNCB v2 container constants (backward-compatible extension over XNCB v1). */
#define XRING_NPU_CMD_BUNDLE_VERSION_V2      2u
#define XRING_NPU_XNCB_V2_HDR_BYTES          128u
#define XRING_NPU_XNCB_V2_SEG_BYTES          28u
#define XRING_NPU_XNCB_V2_PATCH16_BYTES      16u
#define XRING_NPU_XNCB_V2_IOGRP_BYTES        20u
#define XRING_NPU_XNCB_V2_IOHIT_BYTES        20u

/* 52-byte XRING O1 hardware configuration block. */
struct xring_npu_vip_hw_cfg {
    uint32_t vip_sram_base;                           /* +0x00 0x00400000 */
    uint32_t vip_sram_size[XRING_NPU_VIP_MAX_CORES];  /* +0x04..+0x23 {2M,2M,2M,2M,1M,1M,0,0} */
    uint32_t axi_sram_base;                           /* +0x24 0x80A00000 */
    uint32_t axi_sram_size;                           /* +0x28 0x00480000 */
    uint32_t hw_target;                               /* +0x2C 0x1000002B */
    uint32_t core_count;                              /* +0x30 6 */
};

XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_vip_hw_cfg) == 52u,
                        "vip_hw_cfg must be 52 bytes (0x34)");

/* 16-byte multi-core patch16 wire record inside NTD DMA-BUF. */
struct xring_npu_vip_patch16 {
    uint32_t type;     /* +0x00 1=CHIP_SELECT, 2=MULTIVIP_SYNC */
    uint32_t core_idx; /* +0x04 core index (0..N-1) or 0xFFFFFFFF for sync */
    uint32_t size;     /* +0x08 8 for CHIP_SELECT, 16+(N-1)*32 for MULTIVIP_SYNC */
    uint32_t mcu_va;   /* +0x0C target 32-bit MCU IOVA in main_cmd */
};

XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_vip_patch16) == 16u,
                        "vip_patch16 must be 16 bytes");

/* Calculated hardware buffer requirements (stage 2 output). */
struct xring_npu_vip_mem_sizes {
    uint32_t core_count;       /* compiled core count (1..6) */
    uint32_t nn_stride;        /* 192 or 128 bytes */
    uint32_t nn_cmd_raw_size;  /* exact sec[6].size */
    uint32_t nn_cmd_size;      /* 64B-aligned nn_cmd partition */
    uint32_t sh_instr_off;     /* offset of sh_instr inside Command_Mem */
    uint32_t sh_instr_size;    /* 256B-aligned total SH instructions */
    uint32_t main_cmd_off;     /* offset of main_cmd inside Command_Mem */
    uint32_t states_total;     /* sum of executable op state sizes */
    uint32_t epilogue_size;    /* 24 (O1) or 40 */
    uint32_t main_cmd_used;    /* states_total + epilogue_size + 16B NOP */
    uint32_t main_cmd_size;    /* states_total + epilogue_size + 0xA8 */
    uint32_t cmd_mem_size;     /* total Command_Mem (64B aligned) */
    uint32_t init_states_size; /* 0xC0 (192 B, valid preamble 0xA0 = 160 B) */
    uint32_t coeff_hdr_size;   /* 64B-aligned sec[5].size */
    uint32_t coeff_mem_size;   /* 64B-aligned sec[23].size */
    uint32_t pool_size;        /* 64B-aligned NBG pool_size */
    uint32_t ppu_size;         /* sec[19].size */
    uint32_t exec_op_count;    /* count of SH + NN/TP ops */
    uint32_t sh_op_count;      /* count of SH ops */
    uint32_t nn_op_count;      /* count of NN/TP ops */
    uint32_t patch_count;      /* total entries in sec[9] PATCH_DATA_TABLE */
    uint32_t split_count;      /* count of >512 KiB inter-chunk FE LINK splits */
};

/* Caller-supplied DMA-BUF device addresses for each buffer role (stage 3 input). */
struct xring_npu_vip_buf_addrs {
    uint32_t vip_da[XRING_NPU_VIP_ROLE_COUNT];
    uint32_t mcu_va[XRING_NPU_VIP_ROLE_COUNT];
};

/* Resolved partition layout inside Command_Mem and companion buffers. */
struct xring_npu_vip_layout {
    struct xring_npu_vip_mem_sizes sizes;
    struct xring_npu_vip_buf_addrs addrs;
    uint32_t nn_cmd_vip_da;
    uint32_t nn_cmd_mcu_va;
    uint32_t sh_instr_vip_da;
    uint32_t sh_instr_mcu_va;
    uint32_t main_cmd_vip_da;
    uint32_t main_cmd_mcu_va;
    uint32_t core_ids[XRING_NPU_VIP_MAX_CORES];
};

/* Single relocation hit recorded for an input or output tensor. */
struct xring_npu_vip_io_hit {
    uint32_t mcu_va;       /* exact target word MCU IOVA */
    uint32_t src_offset;   /* byte offset inside tensor DMA-BUF */
    uint32_t transformed;  /* 0=direct 32-bit, 1=64B shifted bfxil >> 6 */
    uint32_t seg_role;     /* XRING_NPU_VIP_ROLE_CMD_MEM */
    uint32_t seg_byte_off; /* byte offset inside seg_role buffer */
};

/* Grouped io_patch record (corresponds 1:1 to 28B struct xring_npu_iopatch_wire). */
struct xring_npu_vip_io_group {
    uint32_t                     type;         /* 3=INPUT, 4=OUTPUT */
    uint32_t                     tensor_index; /* 0..input_count-1 or 0..output_count-1 */
    uint32_t                     size_align64; /* (raw_tensor_bytes + 63) & ~63 */
    uint32_t                     hit_count;
    struct xring_npu_vip_io_hit *hits;
};

/* Complete output of the independent VIP9000 linker. */
struct xring_npu_vip_link_result {
    struct xring_npu_nbg_info       nbg_info;
    struct xring_npu_vip_hw_cfg     hw_cfg;
    struct xring_npu_vip_layout     layout;
    uint32_t                        flags;

    /* Owned heap buffers for non-empty roles (NULL if size == 0). */
    uint8_t                        *bufs[XRING_NPU_VIP_ROLE_COUNT];
    uint32_t                        buf_sizes[XRING_NPU_VIP_ROLE_COUNT];

    /* Multi-core patch16 array for Subtask[0].cmd_desc[2]. */
    struct xring_npu_vip_patch16   *patch16;
    uint32_t                        patch16_count;

    /* Grouped io_patch table for Subtask[0]. */
    struct xring_npu_vip_io_group  *io_groups;
    uint32_t                        io_group_count;

    /* Ready-to-serialize VTD and Subtask[0] wire headers (addresses set per layout). */
    struct xring_npu_vtd_wire       vtd;
    struct xring_npu_subtask_wire   subtask;
};

/* Options for xring_npu_vip_link_nbg(). */
struct xring_npu_vip_link_opts {
    uint32_t                       flags;      /* XRING_NPU_VIP_LINK_F_* */
    uint32_t                       timeout_ms; /* 0 -> XRING_NPU_VIP_DEFAULT_TIMEOUT_MS (3000) */
    const struct xring_npu_vip_hw_cfg *hw_cfg; /* NULL -> XRING O1 default */
    uint32_t                       core_id_base; /* default 0 -> core_ids={0..N-1} */
};

/* XNCB v2 on-disk fixed header (128 bytes). */
struct xring_npu_xncb_v2_wire_hdr {
    uint32_t magic;            /* +0x00 "XNCB" */
    uint32_t version;          /* +0x04 2 */
    uint32_t flags;            /* +0x08 XRING_NPU_VIP_LINK_F_* */
    uint32_t core_count;       /* +0x0C 1..6 */
    uint32_t vip_sram_size;    /* +0x10 */
    uint32_t timeout_ms;       /* +0x14 */
    uint32_t vtd_magic;        /* +0x18 0x00011007 */
    uint32_t feature_db_flags; /* +0x1C */
    uint32_t input_count;      /* +0x20 */
    uint32_t output_count;     /* +0x24 */
    uint32_t seg_count;        /* +0x28 1..6 */
    uint32_t patch16_count;    /* +0x2C */
    uint32_t io_group_count;   /* +0x30 */
    uint32_t io_hit_total;     /* +0x34 */
    uint32_t main_cmd_off;     /* +0x38 */
    uint32_t main_cmd_size;    /* +0x3C */
    uint32_t init_valid_size;  /* +0x40 0xA0 */
    uint32_t pool_size;        /* +0x44 */
    uint32_t payload_offset;   /* +0x48 */
    uint32_t payload_bytes;    /* +0x4C */
    uint8_t  nbg_sha256[32];   /* +0x50..+0x6F */
    uint8_t  core_ids[8];      /* +0x70..+0x77 */
    uint32_t reserved;         /* +0x78 */
    uint32_t crc32;            /* +0x7C IEEE CRC-32 with this slot zeroed */
};

struct xring_npu_xncb_v2_seg {
    uint32_t role;        /* +0x00 enum xring_npu_vip_buf_role */
    uint32_t vip_da;      /* +0x04 linked VIP DA */
    uint32_t mcu_va;      /* +0x08 linked MCU VA */
    uint32_t alloc_size;  /* +0x0C total DMA-BUF allocation size */
    uint32_t payload_off; /* +0x10 offset relative to hdr.payload_offset */
    uint32_t payload_len; /* +0x14 stored bytes (0 for pool) */
    uint32_t flags;       /* +0x18 reserved (0) */
};

struct xring_npu_xncb_v2_iogrp {
    uint32_t type;         /* +0x00 3=INPUT, 4=OUTPUT */
    uint32_t tensor_index; /* +0x04 */
    uint32_t size_align64; /* +0x08 */
    uint32_t hit_start;    /* +0x0C start index in hit array */
    uint32_t hit_count;    /* +0x10 */
};

struct xring_npu_xncb_v2_iohit {
    uint32_t mcu_va;       /* +0x00 */
    uint32_t src_offset;   /* +0x04 */
    uint32_t transformed;  /* +0x08 */
    uint32_t seg_role;     /* +0x0C */
    uint32_t seg_byte_off; /* +0x10 */
};

XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_xncb_v2_wire_hdr) == XRING_NPU_XNCB_V2_HDR_BYTES,
                        "xncb_v2_wire_hdr must be 128 bytes");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_xncb_v2_seg) == XRING_NPU_XNCB_V2_SEG_BYTES,
                        "xncb_v2_seg must be 28 bytes");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_xncb_v2_iogrp) == XRING_NPU_XNCB_V2_IOGRP_BYTES,
                        "xncb_v2_iogrp must be 20 bytes");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_xncb_v2_iohit) == XRING_NPU_XNCB_V2_IOHIT_BYTES,
                        "xncb_v2_iohit must be 20 bytes");

/* ---------------- 9-Stage Independent VIP9000 Linker Public API ---------------- */

/* 1. Populate authoritative 52B XRING O1 (VIP9000 NanoQI MP6) hw_cfg. */
XRING_NPU_API void xring_npu_vip_hw_cfg_o1_default(struct xring_npu_vip_hw_cfg *out);

/* Validate a 52B hw_cfg (Fail-Closed). */
XRING_NPU_API int xring_npu_vip_hw_cfg_validate(const struct xring_npu_vip_hw_cfg *cfg);

/* 2. Parse executable VPMN .nb and compute all hardware buffer sizes (Fail-Closed). */
XRING_NPU_API int xring_npu_vip_calc_sizes(const uint8_t *nbg_buf, size_t nbg_len,
                                           const struct xring_npu_vip_hw_cfg *hw_cfg,
                                           uint32_t flags,
                                           struct xring_npu_nbg_info *opt_nbg_info,
                                           struct xring_npu_vip_mem_sizes *out_sizes);

/* 3. Validate caller DMA-BUF addresses and partition Command_Mem sub-regions. */
XRING_NPU_API int xring_npu_vip_partition_cmd_mem(const struct xring_npu_vip_mem_sizes *sizes,
                                                  const struct xring_npu_vip_hw_cfg *hw_cfg,
                                                  const struct xring_npu_vip_buf_addrs *addrs,
                                                  uint32_t core_id_base,
                                                  struct xring_npu_vip_layout *out_layout);

/* 4. Emit the 160B VIP9000 FE preamble + coeff base register + 8B LINK to main_cmd. */
XRING_NPU_API int xring_npu_vip_emit_preamble(const struct xring_npu_vip_hw_cfg *hw_cfg,
                                              uint32_t feature_db_flags,
                                              uint32_t coeff_hdr_vip_da,
                                              bool coeff_base_rel,
                                              uint32_t main_cmd_vip_da,
                                              uint32_t main_cmd_size,
                                              uint8_t *out_buf, size_t out_cap);

/* 5. Apply a single 32-bit VIP relocation word (direct, bfxil>>6, or 64B-aligned mask). */
XRING_NPU_API uint32_t xring_npu_vip_apply_patch_word(uint32_t orig_word,
                                                      uint32_t target_addr,
                                                      uint32_t transformed);

/* 6. Generate MULTIVIP_SYNC command block (16 + (core_count - 1) * 32 bytes). */
XRING_NPU_API int xring_npu_vip_build_multivip_sync(const uint32_t *core_ids,
                                                    uint32_t core_count,
                                                    uint8_t *out_buf, size_t out_cap,
                                                    uint32_t *out_size);

/* 7. Emit 24B VIP9000 epilogue + 16B NOP tail at main_cmd + states_total. */
XRING_NPU_API int xring_npu_vip_emit_epilogue_and_nop(uint8_t *main_cmd_buf,
                                                      size_t main_cmd_cap,
                                                      uint32_t states_total,
                                                      uint32_t epilogue_size,
                                                      uint32_t *out_used);

/* 8. Populate VTD + Subtask[0] wire headers from a linked layout and patch/io counts. */
XRING_NPU_API int xring_npu_vip_build_task_desc(const struct xring_npu_nbg_info *nbg_info,
                                                const struct xring_npu_vip_layout *layout,
                                                uint32_t timeout_ms,
                                                uint32_t patch16_count,
                                                uint32_t io_group_count,
                                                struct xring_npu_vtd_wire *out_vtd,
                                                struct xring_npu_subtask_wire *out_subtask);

/* 9. Full end-to-end independent link pipeline: bare VPMN .nb -> hardware-ready result. */
XRING_NPU_API int xring_npu_vip_link_nbg(const uint8_t *nbg_buf, size_t nbg_len,
                                         const struct xring_npu_vip_buf_addrs *addrs,
                                         const struct xring_npu_vip_link_opts *opts,
                                         struct xring_npu_vip_link_result *out_res);

/* Free all heap allocations owned by struct xring_npu_vip_link_result (idempotent). */
XRING_NPU_API void xring_npu_vip_link_result_free(struct xring_npu_vip_link_result *res);

/* Export a linked result to a deterministic XNCB v2 binary container (free via xring_npu_free). */
XRING_NPU_API int xring_npu_vip_export_xncb(const struct xring_npu_vip_link_result *res,
                                            uint8_t **out_buf, size_t *out_len);

/* Parse and strictly validate an XNCB v2 binary container into a link result (Fail-Closed). */
XRING_NPU_API int xring_npu_vip_parse_xncb_v2(const uint8_t *buf, size_t len,
                                              struct xring_npu_vip_link_result *out_res);

/* Return static role name for enum xring_npu_vip_buf_role. */
XRING_NPU_API const char *xring_npu_vip_role_name(uint32_t role);

#ifdef __cplusplus
}
#endif

#endif /* XRING_NPU_VIP_LINKER_H */
