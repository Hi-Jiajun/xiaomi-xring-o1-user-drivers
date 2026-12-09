/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_npu_nbg.h - Independent Fail-Closed VPMN (Network Binary Graph, NBG
 * v0x00010020) container parser, validator, integrity checker (IEEE CRC-32
 * and FIPS 180-4 SHA-256), and deterministic test-container synthesizer.
 *
 * Compatible with plain OS4.0.5.0 VPMN v0x00010020 headers (hw_target
 * 0x1000002B, 648-byte fixed header + 34-entry section directory + 116-byte
 * tensor descriptors). Zero proprietary headers or closed model blobs.
 */
#ifndef XRING_NPU_NBG_H
#define XRING_NPU_NBG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef XRING_NPU_API
#if defined(__GNUC__) || defined(__clang__)
#define XRING_NPU_API __attribute__((visibility("default")))
#else
#define XRING_NPU_API
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Fixed VPMN v0x00010020/v0x00010021 container layout constants. */
#define XRING_NPU_NBG_MAGIC_LE            0x4E4D5056u /* "VPMN" */
#define XRING_NPU_NBG_VERSION_O1          0x00010020u /* v1.0.32 */
#define XRING_NPU_NBG_VERSION_O1_33       0x00010021u /* v1.0.33 (OS4 libOpenVX.so AOT output) */
#define XRING_NPU_NBG_HW_TARGET_O1        0x1000002Bu /* VIP9000 NanoQI MP6 */

#define XRING_NPU_NBG_NAME_LEN            64u
#define XRING_NPU_NBG_FEATURE_DB_OFF      0x05Cu
#define XRING_NPU_NBG_RSV_START_OFF       0x074u
#define XRING_NPU_NBG_XCRC_MAGIC_OFF      0x148u /* Independent integrity slot inside zero-reserved area */
#define XRING_NPU_NBG_XCRC_VALUE_OFF      0x14Cu
#define XRING_NPU_NBG_XCRC_MAGIC_LE       0x43524358u /* "XCRC" */
#define XRING_NPU_NBG_MEM_POOL_OFF        0x15Cu
#define XRING_NPU_NBG_SEC_TABLE_OFF       0x178u
#define XRING_NPU_NBG_SEC_COUNT           34u
#define XRING_NPU_NBG_SEC_COUNT_V33       36u
#define XRING_NPU_NBG_HEADER_BYTES        0x288u /* 648 bytes (v1.0.32 compact) */
#define XRING_NPU_NBG_HDR_OS4_V32_BYTES   0x398u /* 920 bytes (OS4 v0x00010020 display .nb) */
#define XRING_NPU_NBG_HDR_OS4_V33_BYTES   0x3B8u /* 952 bytes (OS4 v0x00010021 AOT/display .nb) */
#define XRING_NPU_NBG_MAX_HEADER_BYTES    0x800u /* bounded extended header ceiling */

#define XRING_NPU_NBG_IO_ENTRY_BYTES      0x74u  /* 116 bytes */
#define XRING_NPU_NBG_LAYER_ENTRY_BYTES   0x4Cu  /*  76 bytes */
#define XRING_NPU_NBG_OP_ENTRY_BYTES      0x20u  /*  32 bytes */
#define XRING_NPU_NBG_PATCH_ENTRY_BYTES   0x28u  /*  40 bytes */
#define XRING_NPU_NBG_SH_OP_ENTRY_BYTES   0x08u  /*   8 bytes */
#define XRING_NPU_NBG_TBL_ENTRY_BYTES     0x08u  /*   8 bytes */
#define XRING_NPU_NBG_NN_OP_BYTES_128     128u   /* compact NN descriptor */
#define XRING_NPU_NBG_NN_OP_BYTES_192     192u   /* XRING O1 NN descriptor ((fdb & 0xC) == 4) */

#define XRING_NPU_NBG_MAX_DIMS            6u
#define XRING_NPU_NBG_MAX_TENSORS         64u
#define XRING_NPU_NBG_MAX_LAYERS          65536u
#define XRING_NPU_NBG_MAX_OPS             131072u
#define XRING_NPU_NBG_MAX_FILE_BYTES      (128u * 1024u * 1024u)
#define XRING_NPU_NBG_MAX_POOL_BYTES      (1024u * 1024u * 1024u) /* fits in 32-bit VIP IOVA */
#define XRING_NPU_NBG_MAX_TENSOR_BYTES    (256u * 1024u * 1024u)

/*
 * Authoritative 36-entry VPMN v0x00010020/v0x00010021 section directory indices.
 * Verified empirically across all 9 real OS4 / AOT .nb models:
 *  - sec[4]/[5]   = COEFF_HEADER_TABLE / COEFF_HEADER_DATA (8B table + header blob)
 *  - sec[9]       = PATCH_DATA_TABLE (40B relocation records, NOT TP ops)
 *  - sec[22]/[23] = LCD_TABLE / LCD_DATA (8B table + weight/coeff data blob)
 *  - sec[26]      = STATES_TABLE (8B {offset,size} slices into sec[20] DYNA_STATES_DATA)
 */
#define XRING_NPU_NBG_SEC_INPUTS              0u
#define XRING_NPU_NBG_SEC_OUTPUTS             1u
#define XRING_NPU_NBG_SEC_ORIG_LAYERS         2u
#define XRING_NPU_NBG_SEC_OPERATIONS          3u
#define XRING_NPU_NBG_SEC_COEFF_HEADER_TABLE  4u
#define XRING_NPU_NBG_SEC_COEFF_HEADER_DATA   5u
#define XRING_NPU_NBG_SEC_NN_OP_DATA          6u
#define XRING_NPU_NBG_SEC_TP_OP_DATA          7u
#define XRING_NPU_NBG_SEC_SH_OP_DATA          8u
#define XRING_NPU_NBG_SEC_PATCH_DATA_TABLE    9u
#define XRING_NPU_NBG_SEC_LAYER_PARAM         10u
#define XRING_NPU_NBG_SEC_SW_OP_DATA          11u
#define XRING_NPU_NBG_SEC_HW_INIT_OP          12u
#define XRING_NPU_NBG_SEC_ICD_TABLE           13u
#define XRING_NPU_NBG_SEC_ICD_DATA            14u
#define XRING_NPU_NBG_SEC_INPUT_META          15u
#define XRING_NPU_NBG_SEC_OUTPUT_META         16u
#define XRING_NPU_NBG_SEC_EXT_PARAM           17u
#define XRING_NPU_NBG_SEC_SH_INSTR_DATA       18u
#define XRING_NPU_NBG_SEC_PPU_INSTR_DATA      19u
#define XRING_NPU_NBG_SEC_DYNA_STATES_DATA    20u
#define XRING_NPU_NBG_SEC_NPU_PROFILE_DATA    21u
#define XRING_NPU_NBG_SEC_LCD_TABLE           22u
#define XRING_NPU_NBG_SEC_LCD_DATA            23u
#define XRING_NPU_NBG_SEC_SH_INSTR_TABLE      24u
#define XRING_NPU_NBG_SEC_PPU_INSTR_TABLE     25u
#define XRING_NPU_NBG_SEC_STATES_TABLE        26u
#define XRING_NPU_NBG_SEC_PP_OP_DATA          27u
#define XRING_NPU_NBG_SEC_PP_INSTR_TABLE      28u
#define XRING_NPU_NBG_SEC_PP_INSTR_DATA       29u
#define XRING_NPU_NBG_SEC_LOAD_STATES_AUX     30u
#define XRING_NPU_NBG_SEC_RESERVED_31         31u
#define XRING_NPU_NBG_SEC_RESERVED_32         32u
#define XRING_NPU_NBG_SEC_RESERVED_33         33u
#define XRING_NPU_NBG_SEC_V33_EXT_34          34u
#define XRING_NPU_NBG_SEC_V33_EXT_35          35u

/* Legacy source-compatibility aliases (kept for existing callers/tests). */
#define XRING_NPU_NBG_SEC_LCDT                XRING_NPU_NBG_SEC_COEFF_HEADER_TABLE
#define XRING_NPU_NBG_SEC_LCD                 XRING_NPU_NBG_SEC_COEFF_HEADER_DATA
#define XRING_NPU_NBG_SEC_NN_OPS              XRING_NPU_NBG_SEC_NN_OP_DATA
#define XRING_NPU_NBG_SEC_TP_OPS              XRING_NPU_NBG_SEC_PATCH_DATA_TABLE
#define XRING_NPU_NBG_SEC_DYNA_DATA           XRING_NPU_NBG_SEC_DYNA_STATES_DATA
#define XRING_NPU_NBG_SEC_EXT_DATA            XRING_NPU_NBG_SEC_STATES_TABLE

/* Tensor element format codes (aligned with open VeriSilicon buffer formats). */
enum xring_npu_tensor_format {
    XRING_NPU_FMT_FP32   = 0u,
    XRING_NPU_FMT_FP16   = 1u,
    XRING_NPU_FMT_UINT8  = 2u,
    XRING_NPU_FMT_INT8   = 3u,
    XRING_NPU_FMT_UINT16 = 4u,
    XRING_NPU_FMT_INT16  = 5u,
    XRING_NPU_FMT_CHAR   = 6u,
    XRING_NPU_FMT_BF16   = 7u,
    XRING_NPU_FMT_INT32  = 8u,
    XRING_NPU_FMT_UINT32 = 9u,
    XRING_NPU_FMT_INT64  = 10u,
    XRING_NPU_FMT_UINT64 = 11u,
    XRING_NPU_FMT_FP64   = 12u,
    XRING_NPU_FMT_INT4   = 13u,
    XRING_NPU_FMT_UINT4  = 14u,
    XRING_NPU_FMT_BOOL8  = 15u,
    XRING_NPU_FMT_MAX    = 16u
};

/* Quantization schemes encoded in NBG I/O descriptor. */
enum xring_npu_quant_format {
    XRING_NPU_QUANT_NONE             = 0u,
    XRING_NPU_QUANT_DFP              = 1u, /* dynamic fixed-point */
    XRING_NPU_QUANT_AFFINE_ASYM      = 2u, /* scale * (q - zero_point) */
    XRING_NPU_QUANT_AFFINE_SYM_PC    = 3u, /* per-channel symmetric */
    XRING_NPU_QUANT_MAX              = 4u
};

/* On-disk section table entry (8 bytes). */
struct xring_npu_nbg_section {
    uint32_t offset;
    uint32_t size;
};

/* On-disk fixed VPMN v0x00010020 header image (exact 648 bytes = 0x288). */
struct xring_npu_nbg_raw_header {
    uint32_t magic;                                       /* +0x000 "VPMN" */
    uint32_t version;                                     /* +0x004 0x00010020 */
    uint32_t hw_target;                                   /* +0x008 0x1000002B */
    char     network_name[XRING_NPU_NBG_NAME_LEN];        /* +0x00C..+0x04B */
    uint32_t layer_count;                                 /* +0x04C */
    uint32_t operation_count;                             /* +0x050 */
    uint32_t input_count;                                 /* +0x054 */
    uint32_t output_count;                                /* +0x058 */
    uint32_t feature_db_flags;                            /* +0x05C */
    uint32_t core_count;                                  /* +0x060 (1..6) */
    uint32_t nn_version_packed;                           /* +0x064 */
    uint32_t nn_core_count;                               /* +0x068 */
    uint32_t vendor_feature_tag;                          /* +0x06C */
    uint32_t feature_db_aux;                              /* +0x070 */
    uint32_t reserved0[53];                               /* +0x074..+0x147 (must be 0) */
    uint32_t xcrc_magic;                                  /* +0x148 0 or "XCRC" */
    uint32_t xcrc_value;                                  /* +0x14C IEEE CRC-32 (with this slot 0) */
    uint32_t reserved1[3];                                /* +0x150..+0x15B (must be 0) */
    uint32_t pool_size;                                   /* +0x15C */
    uint32_t pool_align;                                  /* +0x160 */
    uint32_t axi_sram_base;                               /* +0x164 */
    uint32_t axi_sram_size;                               /* +0x168 (must be 0 on O1) */
    uint32_t vip_sram_base;                               /* +0x16C */
    uint32_t vip_sram_reserved;                           /* +0x170 */
    uint32_t vip_sram_size;                               /* +0x174 (<= core quota <= 10 MiB) */
    struct xring_npu_nbg_section sections[XRING_NPU_NBG_SEC_COUNT]; /* +0x178..+0x287 */
};

/* On-disk tensor descriptor (116 bytes = 0x74). */
struct xring_npu_nbg_raw_io_entry {
    uint32_t dim_count;                           /* +0x00 (1..6) */
    uint32_t dims[XRING_NPU_NBG_MAX_DIMS];        /* +0x04..+0x1B */
    uint32_t data_format;                         /* +0x1C (enum xring_npu_tensor_format) */
    uint32_t data_type;                           /* +0x20 */
    uint32_t quant_format;                        /* +0x24 (enum xring_npu_quant_format) */
    int32_t  zero_point_or_fl;                    /* +0x28 (dfp fixed_point_pos or legacy/aux hint) */
    uint32_t scale_f32_bits;                      /* +0x2C (IEEE 754 binary32 bits) */
    int32_t  affine_zero_point;                   /* +0x30 (tf_zero_point when quant_format==2; 0 else) */
    char     name[XRING_NPU_NBG_NAME_LEN];        /* +0x34..+0x73 */
};

/* On-disk operation descriptor in sec[3] OPERATIONS (32 bytes = 0x20). */
struct xring_npu_nbg_raw_op {
    uint32_t type;        /* +0x00 1=SH, 2/6/7/8=NN/TP, 0xFFFF=INIT, 0xFFFE=END */
    uint32_t index;       /* +0x04 index into NN_OP_DATA or SH_OP_DATA */
    uint32_t layer_id;    /* +0x08 */
    uint32_t state_id;    /* +0x0C index into sec[26] STATES_TABLE */
    uint32_t patch_index; /* +0x10 start index into sec[9] PATCH_DATA_TABLE */
    uint32_t patch_count; /* +0x14 number of relocation entries for this op */
    uint32_t preemp;      /* +0x18 */
    uint32_t abs_id;      /* +0x1C */
};

/* On-disk relocation record in sec[9] PATCH_DATA_TABLE (40 bytes = 0x28). */
struct xring_npu_nbg_raw_patch {
    uint32_t dest_type;     /* +0x00 0=main_cmd state, 1=NN desc, 2=coeff_hdr */
    uint32_t dest_offset;   /* +0x04 byte offset in target buffer */
    uint32_t source_type;   /* +0x08 0..9, 100=CHIP_SELECT, 101=MULTIVIP_SYNC */
    uint32_t index;         /* +0x0C tensor / table / core index */
    uint32_t source_offset; /* +0x10 byte offset or opcode template / sync size */
    uint32_t transformed;   /* +0x14 0=direct 32-bit, 1=64B shifted bfxil >> 6 */
    uint32_t name;          /* +0x18 */
    uint32_t reserved[3];   /* +0x1C..+0x27 */
};

/* On-disk SH operation descriptor in sec[8] SH_OP_DATA (8 bytes). */
struct xring_npu_nbg_raw_sh_op {
    uint32_t instr_index; /* +0x00 index into sec[24] SH_INSTR_TABLE */
    uint32_t reserved;    /* +0x04 */
};

/* On-disk {offset, size} slice entry in sec[4]/sec[22]/sec[24]/sec[25]/sec[26] (8 bytes). */
struct xring_npu_nbg_raw_tbl_entry {
    uint32_t offset; /* +0x00 */
    uint32_t size;   /* +0x04 */
};

#ifndef XRING_NPU_STATIC_ASSERT
#ifdef __cplusplus
#define XRING_NPU_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define XRING_NPU_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif
#endif

XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_nbg_raw_op) == XRING_NPU_NBG_OP_ENTRY_BYTES,
                        "nbg_raw_op must be 32 bytes (0x20)");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_nbg_raw_patch) == XRING_NPU_NBG_PATCH_ENTRY_BYTES,
                        "nbg_raw_patch must be 40 bytes (0x28)");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_nbg_raw_sh_op) == XRING_NPU_NBG_SH_OP_ENTRY_BYTES,
                        "nbg_raw_sh_op must be 8 bytes");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_nbg_raw_tbl_entry) == XRING_NPU_NBG_TBL_ENTRY_BYTES,
                        "nbg_raw_tbl_entry must be 8 bytes");

XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_nbg_section) == 8u,
                        "nbg_section must be 8 bytes");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_nbg_raw_header) == XRING_NPU_NBG_HEADER_BYTES,
                        "nbg_raw_header must be 648 bytes (0x288)");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_nbg_raw_header, network_name) == 0x00Cu,
                        "nbg network_name offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_nbg_raw_header, layer_count) == 0x04Cu,
                        "nbg layer_count offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_nbg_raw_header, feature_db_flags) == 0x05Cu,
                        "nbg feature_db_flags offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_nbg_raw_header, reserved0) == 0x074u,
                        "nbg reserved0 offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_nbg_raw_header, xcrc_magic) == 0x148u,
                        "nbg xcrc_magic offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_nbg_raw_header, xcrc_value) == 0x14Cu,
                        "nbg xcrc_value offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_nbg_raw_header, pool_size) == 0x15Cu,
                        "nbg pool_size offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_nbg_raw_header, vip_sram_size) == 0x174u,
                        "nbg vip_sram_size offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_nbg_raw_header, sections) == 0x178u,
                        "nbg sections offset mismatch");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_nbg_raw_io_entry) == XRING_NPU_NBG_IO_ENTRY_BYTES,
                        "nbg_raw_io_entry must be 116 bytes (0x74)");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_nbg_raw_io_entry, data_format) == 0x1Cu,
                        "nbg io data_format offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_nbg_raw_io_entry, scale_f32_bits) == 0x2Cu,
                        "nbg io scale_f32_bits offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_nbg_raw_io_entry, name) == 0x34u,
                        "nbg io name offset mismatch");

/* Validation policy flags. */
#define XRING_NPU_NBG_F_REQUIRE_INTEGRITY (1u << 0) /* Require XCRC tag or caller crc32/sha256 */
#define XRING_NPU_NBG_F_ALLOW_ANY_TARGET  (1u << 1) /* Skip hw_target == 0x1000002B check */
#define XRING_NPU_NBG_F_ALLOW_GAPS        (1u << 2) /* Do not require contiguous section coverage */
#define XRING_NPU_NBG_F_CHECK_CRC32       (1u << 3) /* Compare computed file CRC-32 against expected_crc32 */
#define XRING_NPU_NBG_F_CHECK_SHA256      (1u << 4) /* Compare computed file SHA-256 against expected_sha256 */
/* P0-6: forbid in-place "XCRC" at +0x148/+0x14C; prefer external .sha256 sidecar. */
#define XRING_NPU_NBG_F_FORBID_XCRC       (1u << 5)
#define XRING_NPU_NBG_F_ALL_MASK          0x0000003Fu

struct xring_npu_nbg_parse_opts {
    uint32_t flags;
    uint32_t expected_crc32;
    uint8_t  expected_sha256[32];
    uint64_t max_pool_bytes;     /* 0 -> XRING_NPU_NBG_MAX_POOL_BYTES */
    uint32_t max_vip_sram_bytes; /* 0 -> core-count quota (<= 10 MiB) */
};

/* Validated in-memory tensor metadata. */
struct xring_npu_tensor_info {
    uint32_t                     dim_count;
    uint32_t                     dims[XRING_NPU_NBG_MAX_DIMS];
    enum xring_npu_tensor_format format;
    uint32_t                     data_type;
    enum xring_npu_quant_format  quant_format;
    int32_t                      zero_point_or_fl;
    uint32_t                     scale_f32_bits;
    float                        scale_f32;
    int32_t                      affine_zero_point; /* +0x30 tf_zero_point when AFFINE_ASYM, 0 else */
    uint64_t                     element_count;
    uint64_t                     byte_size;
    char                         name[XRING_NPU_NBG_NAME_LEN];
};

/* Validated NBG container summary (heap-free fixed structure). */
struct xring_npu_nbg_info {
    uint32_t version;
    uint32_t hw_target;
    char     network_name[XRING_NPU_NBG_NAME_LEN];
    uint32_t layer_count;
    uint32_t operation_count;
    uint32_t input_count;
    uint32_t output_count;
    uint32_t core_count;
    uint32_t nn_core_count;
    uint32_t feature_db_flags;
    uint32_t nn_version_packed;
    uint32_t vendor_feature_tag;
    uint32_t pool_size;
    uint32_t pool_align;
    uint32_t axi_sram_size;
    uint32_t vip_sram_size;
    uint32_t vip_sram_quota_bytes;
    uint32_t non_empty_sections;
    uint64_t covered_bytes;
    uint64_t file_size;
    bool     has_xcrc;
    uint32_t xcrc_stored;
    uint32_t file_crc32;
    uint8_t  file_sha256[32];
    uint32_t section_count;  /* 34 for v0x00010020, 36 for v0x00010021 */
    uint32_t hdr_bytes;      /* validated fixed+extended header length */
    uint32_t nbg_core_count; /* true compiled core count from (nn_version_packed & 0xFF) */
    struct xring_npu_nbg_section sections[XRING_NPU_NBG_SEC_COUNT_V33];
    struct xring_npu_tensor_info inputs[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_tensor_info outputs[XRING_NPU_NBG_MAX_TENSORS];
};

/* Descriptor for synthesizing a minimal deterministic valid VPMN v0x00010020 container. */
struct xring_npu_nbg_synth_tensor {
    uint32_t                     dim_count;
    uint32_t                     dims[XRING_NPU_NBG_MAX_DIMS];
    enum xring_npu_tensor_format format;
    enum xring_npu_quant_format  quant_format;
    int32_t                      zero_point_or_fl;
    uint32_t                     scale_f32_bits; /* e.g. 0x3F800000 for 1.0f */
    char                         name[XRING_NPU_NBG_NAME_LEN];
};

struct xring_npu_nbg_synth_spec {
    const char                              *network_name; /* NULL -> "xring_synth_net" */
    uint32_t                                 hw_target;    /* 0 -> 0x1000002B */
    uint32_t                                 core_count;   /* 1..6 (0 -> 1) */
    uint32_t                                 vip_sram_size;/* <= core quota */
    uint32_t                                 pool_size;    /* 0 -> 4096 */
    uint32_t                                 pool_align;   /* 0 -> 64 */
    uint32_t                                 layer_count;  /* 0 -> 1 */
    uint32_t                                 op_count;     /* 0 -> 1 */
    uint32_t                                 input_count;  /* 1..64 */
    uint32_t                                 output_count; /* 1..64 */
    const struct xring_npu_nbg_synth_tensor *inputs;
    const struct xring_npu_nbg_synth_tensor *outputs;
    uint32_t                                 cmd_payload_bytes; /* 0 -> 64 */
    bool                                     embed_xcrc;   /* true -> embed "XCRC" + CRC-32 */
};

/* Compute standard IEEE 802.3 CRC-32 (polynomial 0xEDB88320). */
XRING_NPU_API uint32_t xring_npu_crc32(const uint8_t *data, size_t len);

/* Compute standard FIPS 180-4 SHA-256 digest (32 bytes). */
XRING_NPU_API void xring_npu_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

/* Format 32-byte digest as 64 lowercase hex chars + NUL (out_cap >= 65). */
XRING_NPU_API int xring_npu_hex_encode(const uint8_t *src, size_t src_len,
                                       char *out, size_t out_cap);

/* Parse exact-length hex string (case-insensitive) into bytes. */
XRING_NPU_API int xring_npu_hex_decode(const char *hex, uint8_t *out, size_t out_len);

/* Return bit width per element for a tensor format (4, 8, 16, 32, 64; 0 if invalid). */
XRING_NPU_API uint32_t xring_npu_format_bits(enum xring_npu_tensor_format fmt);

/* Static string name for tensor format and quantization format. */
XRING_NPU_API const char *xring_npu_format_name(enum xring_npu_tensor_format fmt);
XRING_NPU_API const char *xring_npu_quant_name(enum xring_npu_quant_format qfmt);
XRING_NPU_API int xring_npu_format_from_name(const char *name,
                                             enum xring_npu_tensor_format *out);
XRING_NPU_API int xring_npu_quant_from_name(const char *name,
                                            enum xring_npu_quant_format *out);

/* Return maximum VIP-SRAM bytes available for `core_count` cores (1..6; 0 if invalid). */
XRING_NPU_API uint32_t xring_npu_vip_sram_quota_for_cores(uint32_t core_count);

/* Overflow-safe tensor element count & byte size calculation (supports INT4/UINT4). */
XRING_NPU_API int xring_npu_calc_tensor_bytes(enum xring_npu_tensor_format fmt,
                                              const uint32_t *dims, uint32_t dim_count,
                                              uint64_t *out_elems, uint64_t *out_bytes);

/* Strictly validate IEEE 754 binary32 quantization scale (finite and > 0). */
XRING_NPU_API bool xring_npu_f32_bits_is_pos_finite(uint32_t bits);

/* Return authoritative section name for VPMN section index 0..35 ("UNKNOWN" if out of range). */
XRING_NPU_API const char *xring_npu_nbg_section_name(uint32_t sec_idx);

/* Parse and strictly validate an in-memory VPMN v0x00010020/v0x00010021 container (Fail-Closed). */
XRING_NPU_API int xring_npu_nbg_parse(const uint8_t *buf, size_t len,
                                      const struct xring_npu_nbg_parse_opts *opts,
                                      struct xring_npu_nbg_info *out_info);

/* Synthesize a minimal deterministic valid VPMN v0x00010020 binary (caller frees via xring_npu_free). */
XRING_NPU_API int xring_npu_nbg_synth(const struct xring_npu_nbg_synth_spec *spec,
                                      uint8_t **out_buf, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* XRING_NPU_NBG_H */
