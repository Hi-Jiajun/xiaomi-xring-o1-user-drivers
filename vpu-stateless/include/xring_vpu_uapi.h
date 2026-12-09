/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_uapi.h - Independent LP64 UAPI structs, ioctl encodings, VCMD
 * v1.5.0 opcodes, DMA pool layout, and XRING O1 hardware identity constants
 * matching open-source xring_vdec / xring_venc kernel driver interfaces.
 */
#ifndef XRING_VPU_UAPI_H
#define XRING_VPU_UAPI_H

#include <stddef.h>
#include <stdint.h>

/* Linux generic ioctl encoding (identical on x86_64 and aarch64 LP64). */
#define XRING_VPU_IOC_NONE   0u
#define XRING_VPU_IOC_WRITE  1u
#define XRING_VPU_IOC_READ   2u
#define XRING_VPU_IOC(dir, type, nr, size)                          \
    ((((uint32_t)(dir) & 0x3u) << 30) |                             \
     (((uint32_t)(size) & 0x3FFFu) << 16) |                         \
     (((uint32_t)(type) & 0xFFu) << 8) |                            \
     ((uint32_t)(nr) & 0xFFu))

#define XRING_VPU_VDEC_IOC_MAGIC  ((uint32_t)'v')
#define XRING_VPU_VENC_IOC_MAGIC  ((uint32_t)'k')

/* Hardware identity & version constants (XRING O1 real silicon). */
#define XRING_VPU_VCMD_HW_ID             0x4342u
#define XRING_VPU_VCMD_HW_VER_1_5_0      0x43421500u
#define XRING_VPU_VCMD_HW_VER_1_5_5      0x43421505u
#define XRING_VPU_VCD_HW_ID              0x9001u
#define XRING_VPU_VCE_HW_ID              0x9000u
#define XRING_VPU_VCE_HW_VER_O1          0x90009100u

#define XRING_VPU_HW_BUILD_ID_SWREG      309u
#define XRING_VPU_HW_BUILD_ID_OFF        0x0004D4u /* 309 * 4 (VDEC VC9000D) */
#define XRING_VPU_VENC_HW_BUILD_ID_SWREG 287u
#define XRING_VPU_VENC_HW_BUILD_ID_OFF   0x00047Cu /* 287 * 4 (VENC VC9000E) */
#define XRING_VPU_HW_BUILD_ID_VC9000D    0x00001FDEu
#define XRING_VPU_HW_BUILD_ID_VC9000E    0x40E28000u
#define XRING_VPU_HW_BUILD_ID_2020_MASK  0x0000FFFFu
#define XRING_VPU_HW_BUILD_ID_2020_VAL   0x00002020u

/* Known poisoned / invalid hw_build_id patterns (Fail-Closed). */
#define XRING_VPU_HW_BUILD_ID_POISON_ZERO   0x00000000u
#define XRING_VPU_HW_BUILD_ID_POISON_ONES   0xFFFFFFFFu
#define XRING_VPU_HW_BUILD_ID_POISON_7D     0x7D7D7D7Du
#define XRING_VPU_HW_BUILD_ID_POISON_MEAD   0x4D454144u
#define XRING_VPU_HW_BUILD_ID_POISON_DEAD   0x44454144u
#define XRING_VPU_HW_BUILD_ID_POISON_DBEEF  0xDEADBEEFu
#define XRING_VPU_HW_BUILD_ID_POISON_BAD    0xBAD00BADu

/* Key VC9000D identity / fuse / common swreg indices. */
#define XRING_VPU_SWREG_MAX_COUNT        512u
#define XRING_VPU_SWREG_HW_ID            0u
#define XRING_VPU_SWREG_IRQ_STAT         1u
#define XRING_VPU_SWREG_DEC_CTRL0        3u
#define XRING_VPU_SWREG_PIC_DIM          4u
#define XRING_VPU_SWREG_TILE_INFO        10u
#define XRING_VPU_SWREG_SYNTH0           50u
#define XRING_VPU_SWREG_SYNTH1           54u
#define XRING_VPU_SWREG_FUSE             56u
#define XRING_VPU_SWREG_VP9_FILTER       59u
#define XRING_VPU_SWREG_OUT_Y_MSB        64u
#define XRING_VPU_SWREG_OUT_Y_LSB        65u
#define XRING_VPU_SWREG_STRM_MSB         168u
#define XRING_VPU_SWREG_STRM_LSB         169u
#define XRING_VPU_SWREG_TILE_EDGE0_MSB   271u
#define XRING_VPU_SWREG_TILE_EDGE0_LSB   272u
#define XRING_VPU_SWREG_TILE_EDGE1_MSB   273u
#define XRING_VPU_SWREG_TILE_EDGE1_LSB   274u
#define XRING_VPU_SWREG_COMMON_CFG0      275u
#define XRING_VPU_SWREG_DEC_STRIDE       314u
#define XRING_VPU_SWREG_COMMON_CFG1      318u
#define XRING_VPU_SWREG_TIMEOUT_CTRL     319u
#define XRING_VPU_SWREG_H264_MAX         353u

/* XRING O1 DeviceTree default submodule byte offsets. */
#define XRING_VPU_VDEC_PHYS_BASE         0xE7400000ULL
#define XRING_VPU_VDEC_VCMD_OFF          0x0000u
#define XRING_VPU_VDEC_AXIFE_OFF         0x0400u
#define XRING_VPU_VDEC_MAIN_OFF          0x0800u
#define XRING_VPU_SUBMOD_NONE            0xFFFFu

#define XRING_VPU_VENC_PHYS_BASE         0xE5300000ULL
#define XRING_VPU_VENC_SLICE_OFF         0x0100u
#define XRING_VPU_VENC_MAIN_OFF          0x1000u
#define XRING_VPU_VENC_EFBC_OFF          0x1C00u
#define XRING_VPU_VENC_AXIFE0_OFF        0x2000u

/* Coherent 2 MiB VDEC VCMD pool layout (K-5 / OS4.0.5.0). */
#define XRING_VPU_VDEC_POOL_TOTAL_SIZE   0x00200000u /* 2 MiB */
#define XRING_VPU_VDEC_CMDBUF_POOL_OFF   0x00000000u
#define XRING_VPU_VDEC_CMDBUF_POOL_SIZE  0x000FE000u /* 1 MiB - 8 KiB */
#define XRING_VPU_VDEC_STATUS_POOL_OFF   0x000FE000u
#define XRING_VPU_VDEC_STATUS_POOL_SIZE  0x000FE000u
#define XRING_VPU_VDEC_REGBUF_POOL_OFF   0x001FC000u /* tail page */
#define XRING_VPU_VDEC_REGBUF_POOL_SIZE  0x00004000u /* 16 KiB */
#define XRING_VPU_VDEC_SLOT_COUNT        127u
#define XRING_VPU_VDEC_SLOT_BYTES        (512u * 4u * 4u) /* 8192 B */
#define XRING_VPU_VDEC_SLOT_MIN_BYTES    32u

/* AXIFE byte offsets relative to submodule_axife_addr (DWLConfigureCmdBufForAxiFe). */
#define XRING_VPU_AXIFE_OFF_MODE_CTRL    0x0074u /* +0x1d * 4 */
#define XRING_VPU_AXIFE_OFF_CHN_MASK     0x0088u /* +0x22 * 4 */
#define XRING_VPU_AXIFE_OFF_BYPASS_CFG   0x002Cu /* +0x0b * 4 */
#define XRING_VPU_AXIFE_OFF_ENABLE_CTRL  0x0028u /* +0x0a * 4 */
#define XRING_VPU_AXIFE_VAL_CHN_MASK     0x0000000Fu
#define XRING_VPU_AXIFE_VAL_ENABLE       0x00000002u

/* VCMD v1.5.0 opcode definitions (bits [31:27]). */
#define XRING_VCMD_OPCODE_MASK           (0x1Fu << 27)
#define XRING_VCMD_OPCODE_WREG           (0x01u << 27)
#define XRING_VCMD_OPCODE_END            (0x02u << 27)
#define XRING_VCMD_OPCODE_NOP            (0x03u << 27)
#define XRING_VCMD_OPCODE_STALL          (0x09u << 27)
#define XRING_VCMD_OPCODE_RREG           (0x16u << 27)
#define XRING_VCMD_OPCODE_INT            (0x18u << 27)
#define XRING_VCMD_OPCODE_JMP            (0x19u << 27)
#define XRING_VCMD_OPCODE_CLRINT         (0x1Au << 27)
#define XRING_VCMD_OPCODE_M2M            (0x1Bu << 27)
#define XRING_VCMD_OPCODE_MSET           (0x1Cu << 27)
#define XRING_VCMD_OPCODE_M2MP           (0x1Du << 27)

/* WREG / RREG addressing modes and max count per command (0 encodes 1024). */
#define XRING_VCMD_ADDR_MODE_INC         0u
#define XRING_VCMD_ADDR_MODE_FIX         1u
#define XRING_VCMD_REG_MAX_COUNT         1024u

/* VCMD v1.5.0 kernel-patched framing RREG offsets (hantro_vcmd.c / vcx_vcmd_driver.c). */
#define XRING_VCMD_HW_VER_1_0_C          0x43421001u
#define XRING_VCMD_REG_ID_INTR_GATE      25u
#define XRING_VCMD_REG_OFF_INTR_GATE     (XRING_VCMD_REG_ID_INTR_GATE * 4u)     /* 0x0064 */
#define XRING_VPU_VDEC_INTR_GATE_VAL     0xFEFFFFFFu
#define XRING_VPU_VENC_INTR_GATE_VAL     0xEFFEFFFFu /* masks all except VCE(16) & UFBC(28) */
#define XRING_VPU_VENC_ABN_IRQ_VCE       (1u << 16)
#define XRING_VPU_VENC_ABN_IRQ_UFBC      (1u << 28)
#define XRING_VCMD_REG_ID_EXE_ID         26u
#define XRING_VCMD_REG_OFF_EXE_ID        (XRING_VCMD_REG_ID_EXE_ID * 4u)        /* 0x0068 */
#define XRING_VCMD_REGBUF_OFF_EXE_ID     ((XRING_VCMD_REG_ID_EXE_ID + 1u) * 4u) /* 0x006C */
#define XRING_VCMD_REG_NUM_READ          27u

/* Kernel slice-mode trigger probe word index & mask in hantro_vcmd.c::link_and_run_cmdbuf. */
#define XRING_VPU_VDEC_SLICE_CTRL_WORD   429u
#define XRING_VPU_VDEC_SLICE_ENABLE_MASK 0x80010000u

/* VC9000D swreg[1] execution / interrupt status bits (hw_build_id=0x1fde). */
#define XRING_VPU_SWREG1_DEC_E           (1u << 0)
#define XRING_VPU_SWREG1_DEC_IRQ         (1u << 8)
#define XRING_VPU_SWREG1_DEC_ABORT_INT   (1u << 11)
#define XRING_VPU_SWREG1_DEC_RDY_INT     (1u << 12)
#define XRING_VPU_SWREG1_DEC_BUS_INT     (1u << 13)
#define XRING_VPU_SWREG1_DEC_BUFFER_INT  (1u << 14)
#define XRING_VPU_SWREG1_DEC_ASO_INT     (1u << 15)
#define XRING_VPU_SWREG1_DEC_ERROR_INT   (1u << 16)
#define XRING_VPU_SWREG1_DEC_SLICE_INT   (1u << 17)
#define XRING_VPU_SWREG1_DEC_TIMEOUT_INT (1u << 18)
#define XRING_VPU_SWREG1_DEC_EXT_TIMEOUT (1u << 21)
#define XRING_VPU_SWREG1_ERROR_MASK      (XRING_VPU_SWREG1_DEC_ABORT_INT |   \
                                          XRING_VPU_SWREG1_DEC_BUS_INT |     \
                                          XRING_VPU_SWREG1_DEC_ERROR_INT |   \
                                          XRING_VPU_SWREG1_DEC_TIMEOUT_INT | \
                                          XRING_VPU_SWREG1_DEC_EXT_TIMEOUT)

/* XRING O1 VC9000D (hw_build_id=0x1fde) H.264 H10P mode and status readback count. */
#define XRING_VPU_DEC_MODE_H264_H10P     15u
#define XRING_VPU_VDEC_STATUS_WORDS      8u

/* XRING O1 VC9000E (hw_id=0x90009100, hw_build_id=0x40e28000) swreg[1] RW1C status bits. */
#define XRING_VPU_VENC_SWREG1_IRQ             (1u << 0)
#define XRING_VPU_VENC_SWREG1_IRQ_DISABLE     (1u << 1)
#define XRING_VPU_VENC_SWREG1_FRAME_RDY       (1u << 2)
#define XRING_VPU_VENC_SWREG1_BUS_ERROR       (1u << 3)
#define XRING_VPU_VENC_SWREG1_SW_RESET        (1u << 4)
#define XRING_VPU_VENC_SWREG1_BUFF_FULL       (1u << 5)
#define XRING_VPU_VENC_SWREG1_TIMEOUT         (1u << 6)
#define XRING_VPU_VENC_SWREG1_LINE_BUF_DONE   (1u << 7)
#define XRING_VPU_VENC_SWREG1_SLICE_RDY       (1u << 8)
#define XRING_VPU_VENC_SWREG1_FUSE_ERROR      (1u << 9)
#define XRING_VPU_VENC_SWREG1_EXTRA_BIT10     (1u << 10)
#define XRING_VPU_VENC_SWREG1_TIMEOUT_INT_EN  (1u << 11)
#define XRING_VPU_VENC_SWREG1_STRM_SEG_RDY    (1u << 12)
#define XRING_VPU_VENC_SWREG1_IRQ_TYPE_MASK   0x01FF0000u
#define XRING_VPU_VENC_SWREG1_IRQ_TYPE_BUSERR (1u << 21)
#define XRING_VPU_VENC_SWREG1_EXT_ERR_BIT25   (1u << 25)
#define XRING_VPU_VENC_SWREG1_BURST_UNDERFLOW (1u << 26)
#define XRING_VPU_VENC_SWREG1_FATAL_MASK      (XRING_VPU_VENC_SWREG1_BUS_ERROR |       \
                                               XRING_VPU_VENC_SWREG1_BUFF_FULL |       \
                                               XRING_VPU_VENC_SWREG1_TIMEOUT |         \
                                               XRING_VPU_VENC_SWREG1_FUSE_ERROR |      \
                                               XRING_VPU_VENC_SWREG1_BURST_UNDERFLOW)
#define XRING_VPU_VENC_SWREG1_ERROR_MASK      (XRING_VPU_VENC_SWREG1_FATAL_MASK |      \
                                               XRING_VPU_VENC_SWREG1_SW_RESET |        \
                                               XRING_VPU_VENC_SWREG1_EXTRA_BIT10 |     \
                                               XRING_VPU_VENC_SWREG1_EXT_ERR_BIT25 |   \
                                               0xF0000000u)
#define XRING_VPU_VENC_SWREG1_PRECLR_INIT     0x000009FDu /* 0x1fd RW1C + timeout_int_en */

/* CLRINT operation types (bits [26:25]) and verified VC9000D RW0C IRQ mask. */
#define XRING_VCMD_CLRINT_RW1C           0u
#define XRING_VCMD_CLRINT_RW0C           1u
#define XRING_VCMD_CLRINT_RC             2u
#define XRING_VCMD_CLRINT_MAX_OPTYPE     2u
#define XRING_VPU_VDEC_CLRINT_MASK       0x03FFFF00u /* VC9000D swreg[1][25:8] RW0C */

/* VCMD interrupt masks for STALL. */
#define XRING_VCMD_VCE_FRAME_RDY_INT     0x0001u
#define XRING_VCMD_VCE_CUTREE_RDY_INT    0x0002u
#define XRING_VCMD_VCE_DEC400_INT        0x0004u
#define XRING_VCMD_VCE_L2CACHE_INT       0x0008u
#define XRING_VCMD_VCE_MMU_INT           0x0010u
#define XRING_VCMD_VCD_FRAME_RDY_INT     0x0100u
#define XRING_VCMD_VCD_DEC400_INT        0x0400u
#define XRING_VCMD_VCD_L2CACHE_INT       0x0800u
#define XRING_VCMD_VCD_MMU_INT           0x1000u

/* VCMD module types and priority levels. */
enum xring_vpu_vcmd_module_type {
    XRING_VCMD_MOD_ENCODER      = 0,
    XRING_VCMD_MOD_CUTREE       = 1,
    XRING_VCMD_MOD_DECODER      = 2,
    XRING_VCMD_MOD_JPEG_ENCODER = 3,
    XRING_VCMD_MOD_JPEG_DECODER = 4,
    XRING_VCMD_MOD_MAX          = 5
};

enum xring_vpu_vcmd_priority {
    XRING_VCMD_PRIO_NORMAL = 0,
    XRING_VCMD_PRIO_HIGH   = 1
};

/* VCMD execution status codes returned in wait_cmdbuf.exe_status. */
enum xring_vpu_vcmd_exe_status {
    XRING_VCMD_EXE_OK            = 0,
    XRING_VCMD_EXE_CMDERR        = 1,
    XRING_VCMD_EXE_BUSERR        = 2,
    XRING_VCMD_EXE_ABORTED       = 3,
    XRING_VCMD_EXE_SLICE_SUSPEND = 4,
    XRING_VCMD_EXE_SLICE_ABORTED = 5
};

/* LP64 wire-compatible UAPI structures for xring_vdec.ko VCMD device. */
struct xring_vpu_cmdbuf_mem_param {
    uint64_t virt_cmdbuf_addr;
    uint64_t phy_cmdbuf_addr;
    uint32_t mmu_phy_cmdbuf_addr;
    uint32_t cmdbuf_total_size;
    uint16_t cmdbuf_unit_size;
    uint16_t pad0[3];
    uint64_t virt_status_cmdbuf_addr;
    uint64_t phy_status_cmdbuf_addr;
    uint32_t mmu_phy_status_cmdbuf_addr;
    uint32_t status_cmdbuf_total_size;
    uint16_t status_cmdbuf_unit_size;
    uint16_t pad1[3];
    uint64_t virt_vcmd_regbuf_addr;
    uint64_t phy_vcmd_regbuf_addr;
    uint32_t mmu_phy_vcmd_regbuf_addr;
    uint32_t vcmd_regbuf_total_size;
    uint32_t vcmd_regbuf_unit_size;
    uint32_t pad2;
    uint64_t base_ddr_addr;
};

struct xring_vpu_vcmd_config_param {
    uint16_t module_type;
    uint16_t vcmd_core_num;
    uint16_t submodule_main_addr;
    uint16_t submodule_dec400_addr;
    uint16_t submodule_mmu_addr;
    uint16_t submodule_mmu_write_addr;
    uint16_t submodule_axife_addr;
    uint16_t pad0;
    uint32_t vcmd_hw_version_id;
};

struct xring_vpu_vcmd_exchange_param {
    uint64_t interrupt_ctrl;
    uint16_t module_type;
    uint16_t cmdbuf_size;
    uint16_t priority;
    uint16_t cmdbuf_id;
    uint16_t core_id;
    uint16_t core_mask;
    uint16_t has_end_cmd;
    uint16_t pad0;
    uint64_t owner;
    uint64_t frequency;
};

struct xring_vpu_vcmd_wait_cmdbuf {
    uint32_t exe_status;
    uint16_t id;
    uint16_t pad0;
};

/* OS4.0.5.0 xring_venc.ko VCMD UAPI structs (distinct LP64 layout from VDEC). */
#define XRING_VPU_VENC_MAX_VCMD_CORES     4u

struct xring_vpu_venc_cmdbuf_mem_param {
    uint64_t cmd_virt_addr;
    uint64_t cmd_phy_addr;
    uint64_t cmd_hw_addr;
    uint32_t cmd_total_size;
    uint16_t cmd_unit_size;
    uint16_t pad0;
    uint64_t status_virt_addr;
    uint64_t status_phy_addr;
    uint64_t status_hw_addr;
    uint32_t status_total_size;
    uint16_t status_unit_size;
    uint16_t pad1;
    uint64_t base_ddr_addr;
    uint64_t reg_virt_addr;
    uint64_t reg_phy_addr;
    uint64_t reg_hw_addr;
    uint32_t reg_total_size;
    uint32_t reg_unit_size;
};

struct xring_vpu_venc_config_param {
    uint16_t module_type;
    uint16_t vcmd_core_num;
    uint16_t submodule_main_addr;
    uint16_t status_main_addr;
    uint16_t submodule_dec400_addr;
    uint16_t status_dec400_addr;
    uint16_t submodule_l2cache_addr;
    uint16_t status_l2cache_addr;
    uint16_t submodule_mmu_addr[2];
    uint16_t status_mmu_addr[2];
    uint16_t submodule_axife_addr[2];
    uint16_t status_axife_addr[2];
    uint16_t submodule_ufbc_addr;
    uint16_t status_ufbc_addr;
    uint32_t vcmd_hw_version_id;
    uint32_t vcmd_priority[XRING_VPU_VENC_MAX_VCMD_CORES];
};

struct xring_vpu_venc_exchange_param {
    uint64_t interrupt_ctrl;
    uint16_t module_type;
    uint16_t cmdbuf_size;
    uint16_t priority;
    uint16_t cmdbuf_id;
    uint16_t core_id;
    uint16_t core_mask;
    uint16_t has_end_cmd;
    uint16_t pad0;
    uint32_t slice_num;
    uint32_t slice_en;
    uint64_t frequency;
    uint64_t timestamp;
};

/* OS4.0.5.0 xring_venc.ko 64-byte dual-ABI exchange payload (matches #217/#282). */
#define XRING_VPU_VENC_OS4_FLAG_PRIORITY      (1u << 0)
#define XRING_VPU_VENC_OS4_FLAG_HAS_END_CMD   (1u << 1)
#define XRING_VPU_VENC_OS4_RESERVE_ID_INIT    0xFFFFu
#define XRING_VPU_VENC_WAIT_FREEZING_RET      0x100
#define XRING_VPU_VENC_PROLOGUE_RREG_OPCODE   0xB0010068u

struct xring_vpu_venc_clk_info {
    uint32_t format;
    uint32_t width;
    uint32_t height;
    uint32_t fps;
    uint8_t  boost;
    uint8_t  boost_pad[3];
};

struct xring_vpu_venc_exchange_param_os4 {
    uint64_t                       interrupt_ctrl;
    uint16_t                       module_type;
    uint16_t                       cmdbuf_size;
    uint16_t                       cmdbuf_id;
    uint16_t                       core_id;
    uint16_t                       core_mask;
    uint16_t                       flags;
    uint32_t                       slice_num;
    uint32_t                       slice_en;
    struct xring_vpu_venc_clk_info clk_info;
    uint64_t                       timestamp;
    uint64_t                       reserved;
};

/* OS4.0.5.0 xring_venc.ko IOCTL 0x40086b36 core register write payload (80 B). */
#define XRING_VPU_VENC_MAX_CORE_ID        4u
#define XRING_VPU_VENC_MAX_CORE_TYPE      12u
#define XRING_VPU_VENC_CORE_TYPE_MASK     0x0C5Fu /* bits 0,1,2,3,4,6,10,11 */
#define XRING_VPU_VENC_MAX_WRITE_REGS     15u     /* kernel checks reg_num < 16 */

struct xring_vpu_venc_core_reg_wr_cfg {
    uint32_t id;
    uint32_t type;
    uint32_t reg_num;
    uint32_t reg_id;
    uint32_t regs[16];
};

/* Exact LP64 VDEC ioctl numbers (pointer-typed macros encode sizeof(void *) == 8). */
#define XRING_VPU_IOC_GET_CMDBUF_PARAM   XRING_VPU_IOC(3u, XRING_VPU_VDEC_IOC_MAGIC, 20u, 8u)
#define XRING_VPU_IOC_GET_POOL_SIZE      XRING_VPU_IOC(3u, XRING_VPU_VDEC_IOC_MAGIC, 21u, 8u)
#define XRING_VPU_IOC_SET_POOL_BASE      XRING_VPU_IOC(3u, XRING_VPU_VDEC_IOC_MAGIC, 22u, 8u)
#define XRING_VPU_IOC_GET_VCMD_PARAM     XRING_VPU_IOC(3u, XRING_VPU_VDEC_IOC_MAGIC, 24u, 8u)
#define XRING_VPU_IOC_RESERVE_CMDBUF     XRING_VPU_IOC(3u, XRING_VPU_VDEC_IOC_MAGIC, 25u, 8u)
#define XRING_VPU_IOC_LINK_RUN_CMDBUF    XRING_VPU_IOC(3u, XRING_VPU_VDEC_IOC_MAGIC, 26u, 8u)
#define XRING_VPU_IOC_WAIT_CMDBUF        XRING_VPU_IOC(3u, XRING_VPU_VDEC_IOC_MAGIC, 27u, 8u)
#define XRING_VPU_IOC_RELEASE_CMDBUF     XRING_VPU_IOC(2u, XRING_VPU_VDEC_IOC_MAGIC, 28u, 8u)
#define XRING_VPU_IOC_POLLING_CMDBUF     XRING_VPU_IOC(2u, XRING_VPU_VDEC_IOC_MAGIC, 40u, 8u)
#define XRING_VPU_IOC_ABORT_CMDBUF       XRING_VPU_IOC(2u, XRING_VPU_VDEC_IOC_MAGIC, 42u, 8u)
#define XRING_VPU_IOC_GET_CMDBUF_STATUS  XRING_VPU_IOC(3u, XRING_VPU_VDEC_IOC_MAGIC, 45u, 8u)
#define XRING_VPU_IOC_RELEASE_OWNERS     XRING_VPU_IOC(3u, XRING_VPU_VDEC_IOC_MAGIC, 46u, 8u)
#define XRING_VPU_IOC_RELEASE_OWNER      XRING_VPU_IOC(3u, XRING_VPU_VDEC_IOC_MAGIC, 47u, 8u)

/* Exact LP64 VENC ioctl numbers. */
#define XRING_VPU_VENC_IOC_GET_CMDBUF    XRING_VPU_IOC(3u, XRING_VPU_VENC_IOC_MAGIC, 25u, 8u)
#define XRING_VPU_VENC_IOC_GET_VCMD      XRING_VPU_IOC(3u, XRING_VPU_VENC_IOC_MAGIC, 28u, 8u)
#define XRING_VPU_VENC_IOC_RESERVE       XRING_VPU_IOC(3u, XRING_VPU_VENC_IOC_MAGIC, 29u, 8u)
#define XRING_VPU_VENC_IOC_LINK_RUN      XRING_VPU_IOC(2u, XRING_VPU_VENC_IOC_MAGIC, 30u, 8u)
#define XRING_VPU_VENC_IOC_WAIT          XRING_VPU_IOC(2u, XRING_VPU_VENC_IOC_MAGIC, 31u, 8u)
#define XRING_VPU_VENC_IOC_RELEASE       XRING_VPU_IOC(2u, XRING_VPU_VENC_IOC_MAGIC, 32u, 8u)
#define XRING_VPU_VENC_IOC_GET_ENABLE    XRING_VPU_IOC(3u, XRING_VPU_VENC_IOC_MAGIC, 50u, 8u)
#define XRING_VPU_VENC_IOC_GET_MMU       XRING_VPU_IOC(3u, XRING_VPU_VENC_IOC_MAGIC, 51u, 8u)
#define XRING_VPU_VENC_IOC_SET_FREQ      XRING_VPU_IOC(3u, XRING_VPU_VENC_IOC_MAGIC, 52u, 4u)
#define XRING_VPU_VENC_IOC_WRITE_REGS    XRING_VPU_IOC(1u, XRING_VPU_VENC_IOC_MAGIC, 54u, 8u)

/* 64-bit DMA mask constant (replaces broken 32-bit DMA_BIT_MASK(32)). */
#define XRING_VPU_DMA_BIT_MASK_64        UINT64_C(0xFFFFFFFFFFFFFFFF)

/* Open-source xring_vpu_memmap.ko (/dev/xring_vpu_memmap) SMMU IOVA UAPI. */
#define XRING_VPU_MEMMAP_IOC_MAGIC       ((uint32_t)'V')
#define XRING_VPU_MEMMAP_FLAG_ENC        (1u << 0)
#define XRING_VPU_MEMMAP_FLAG_DEC        (1u << 1)

struct xring_vpu_memmap_dma_buf {
    int32_t  fd;
    uint32_t pad0;
    uint64_t iova;
    int32_t  flag;
    uint32_t pad1;
};

#define XRING_VPU_IOC_MEMMAP_IOVA        XRING_VPU_IOC(3u, XRING_VPU_MEMMAP_IOC_MAGIC, 1u, 24u)
#define XRING_VPU_IOC_MEMUNMAP_IOVA      XRING_VPU_IOC(3u, XRING_VPU_MEMMAP_IOC_MAGIC, 2u, 24u)
#define XRING_VPU_IOC_MEMMAP_ABNORMAL    XRING_VPU_IOC(0u, XRING_VPU_MEMMAP_IOC_MAGIC, 3u, 0u)

/* Standard Linux dma-heap & dma-buf sync UAPI (self-contained, zero kernel-header dep). */
struct xring_vpu_dma_heap_alloc {
    uint64_t len;
    uint32_t fd;
    uint32_t fd_flags;
    uint64_t heap_flags;
};

struct xring_vpu_dma_buf_sync {
    uint64_t flags;
};

#define XRING_VPU_IOC_DMA_HEAP_ALLOC     XRING_VPU_IOC(3u, (uint32_t)'H', 0u, 24u)
#define XRING_VPU_IOC_DMA_BUF_SYNC       XRING_VPU_IOC(1u, (uint32_t)'b', 0u, 8u)
#define XRING_VPU_DMA_BUF_SYNC_READ      UINT64_C(1)
#define XRING_VPU_DMA_BUF_SYNC_WRITE     UINT64_C(2)
#define XRING_VPU_DMA_BUF_SYNC_RW        (XRING_VPU_DMA_BUF_SYNC_READ | XRING_VPU_DMA_BUF_SYNC_WRITE)
#define XRING_VPU_DMA_BUF_SYNC_START     UINT64_C(0)
#define XRING_VPU_DMA_BUF_SYNC_END       UINT64_C(4)

/* Compile-time ABI layout invariants (LP64 exact match). */
_Static_assert(sizeof(void *) == 8u, "LP64 target required");
_Static_assert(sizeof(struct xring_vpu_cmdbuf_mem_param) == 104u,
               "cmdbuf_mem_param must be 104 bytes");
_Static_assert(offsetof(struct xring_vpu_cmdbuf_mem_param, virt_status_cmdbuf_addr) == 32u,
               "virt_status_cmdbuf_addr offset must be 32");
_Static_assert(offsetof(struct xring_vpu_cmdbuf_mem_param, virt_vcmd_regbuf_addr) == 64u,
               "virt_vcmd_regbuf_addr offset must be 64");
_Static_assert(offsetof(struct xring_vpu_cmdbuf_mem_param, base_ddr_addr) == 96u,
               "base_ddr_addr offset must be 96");
_Static_assert(sizeof(struct xring_vpu_vcmd_config_param) == 20u,
               "vcmd_config_param must be 20 bytes");
_Static_assert(offsetof(struct xring_vpu_vcmd_config_param, submodule_axife_addr) == 12u,
               "submodule_axife_addr offset must be 12");
_Static_assert(offsetof(struct xring_vpu_vcmd_config_param, vcmd_hw_version_id) == 16u,
               "vcmd_hw_version_id offset must be 16");
_Static_assert(sizeof(struct xring_vpu_vcmd_exchange_param) == 40u,
               "vcmd_exchange_param must be 40 bytes");
_Static_assert(offsetof(struct xring_vpu_vcmd_exchange_param, owner) == 24u,
               "exchange_param.owner offset must be 24");
_Static_assert(offsetof(struct xring_vpu_vcmd_exchange_param, frequency) == 32u,
               "exchange_param.frequency offset must be 32");
_Static_assert(sizeof(struct xring_vpu_vcmd_wait_cmdbuf) == 8u,
               "wait_cmdbuf must be 8 bytes");
_Static_assert(sizeof(struct xring_vpu_venc_cmdbuf_mem_param) == 104u,
               "venc_cmdbuf_mem_param must be 104 bytes");
_Static_assert(offsetof(struct xring_vpu_venc_cmdbuf_mem_param, base_ddr_addr) == 64u,
               "venc_cmdbuf_mem_param.base_ddr_addr offset must be 64");
_Static_assert(offsetof(struct xring_vpu_venc_cmdbuf_mem_param, reg_total_size) == 96u,
               "venc_cmdbuf_mem_param.reg_total_size offset must be 96");
_Static_assert(sizeof(struct xring_vpu_venc_config_param) == 56u,
               "venc_config_param must be 56 bytes");
_Static_assert(offsetof(struct xring_vpu_venc_config_param, submodule_ufbc_addr) == 32u,
               "venc_config_param.submodule_ufbc_addr offset must be 32");
_Static_assert(offsetof(struct xring_vpu_venc_config_param, vcmd_hw_version_id) == 36u,
               "venc_config_param.vcmd_hw_version_id offset must be 36");
_Static_assert(sizeof(struct xring_vpu_venc_exchange_param) == 48u,
               "venc_exchange_param must be 48 bytes");
_Static_assert(offsetof(struct xring_vpu_venc_exchange_param, slice_num) == 24u,
               "venc_exchange_param.slice_num offset must be 24");
_Static_assert(offsetof(struct xring_vpu_venc_exchange_param, frequency) == 32u,
               "venc_exchange_param.frequency offset must be 32");
_Static_assert(sizeof(struct xring_vpu_venc_core_reg_wr_cfg) == 80u,
               "venc_core_reg_wr_cfg must be 80 bytes");
_Static_assert(offsetof(struct xring_vpu_venc_core_reg_wr_cfg, regs) == 16u,
               "venc_core_reg_wr_cfg.regs offset must be 16");
_Static_assert(XRING_VPU_HW_BUILD_ID_SWREG * 4u == XRING_VPU_HW_BUILD_ID_OFF,
               "VDEC swreg[309] must equal byte offset 0x4d4");
_Static_assert(XRING_VPU_VENC_HW_BUILD_ID_SWREG * 4u == XRING_VPU_VENC_HW_BUILD_ID_OFF,
               "VENC swreg[287] must equal byte offset 0x47c");
_Static_assert(XRING_VPU_VDEC_CMDBUF_POOL_SIZE + XRING_VPU_VDEC_STATUS_POOL_SIZE ==
                   XRING_VPU_VDEC_REGBUF_POOL_OFF,
               "regbuf pool must start at 0x1fc000");
_Static_assert(XRING_VPU_VDEC_REGBUF_POOL_OFF + XRING_VPU_VDEC_REGBUF_POOL_SIZE ==
                   XRING_VPU_VDEC_POOL_TOTAL_SIZE,
               "vdec DMA pool must equal 2 MiB");
_Static_assert(XRING_VPU_IOC_GET_CMDBUF_PARAM == 0xC0087614u, "GET_CMDBUF ioctl mismatch");
_Static_assert(XRING_VPU_IOC_GET_VCMD_PARAM == 0xC0087618u, "GET_VCMD ioctl mismatch");
_Static_assert(XRING_VPU_IOC_RESERVE_CMDBUF == 0xC0087619u, "RESERVE ioctl mismatch");
_Static_assert(XRING_VPU_IOC_LINK_RUN_CMDBUF == 0xC008761Au, "LINK_RUN ioctl mismatch");
_Static_assert(XRING_VPU_IOC_WAIT_CMDBUF == 0xC008761Bu, "WAIT ioctl mismatch");
_Static_assert(XRING_VPU_IOC_RELEASE_CMDBUF == 0x8008761Cu, "RELEASE ioctl mismatch");
_Static_assert(XRING_VPU_IOC_RELEASE_OWNERS == 0xC008762Eu, "RELEASE_OWNERS ioctl mismatch");
_Static_assert(XRING_VPU_IOC_RELEASE_OWNER == 0xC008762Fu, "RELEASE_OWNER ioctl mismatch");
_Static_assert(XRING_VPU_VENC_IOC_WRITE_REGS == 0x40086B36u, "VENC WRITE_REGS ioctl mismatch");
_Static_assert(XRING_VPU_VENC_IOC_GET_CMDBUF == 0xC0086B19u, "VENC GET_CMDBUF ioctl mismatch");
_Static_assert(XRING_VPU_VENC_IOC_GET_VCMD == 0xC0086B1Cu, "VENC GET_VCMD ioctl mismatch");
_Static_assert(XRING_VPU_VENC_IOC_RESERVE == 0xC0086B1Du, "VENC RESERVE ioctl mismatch");
_Static_assert(XRING_VPU_VENC_IOC_LINK_RUN == 0x80086B1Eu, "VENC LINK_RUN ioctl mismatch");
_Static_assert(XRING_VPU_VENC_IOC_WAIT == 0x80086B1Fu, "VENC WAIT ioctl mismatch");
_Static_assert(XRING_VPU_VENC_IOC_RELEASE == 0x80086B20u, "VENC RELEASE ioctl mismatch");
_Static_assert(XRING_VPU_VENC_IOC_GET_ENABLE == 0xC0086B32u, "VENC GET_ENABLE ioctl mismatch");
_Static_assert(XRING_VPU_VENC_IOC_GET_MMU == 0xC0086B33u, "VENC GET_MMU ioctl mismatch");
_Static_assert(XRING_VPU_VENC_IOC_SET_FREQ == 0xC0046B34u, "VENC SET_FREQ ioctl mismatch");
_Static_assert(sizeof(struct xring_vpu_venc_clk_info) == 20u,
               "venc_clk_info must be 20 bytes");
_Static_assert(offsetof(struct xring_vpu_venc_clk_info, boost) == 0x10u,
               "venc_clk_info.boost offset must be 0x10");
_Static_assert(sizeof(struct xring_vpu_venc_exchange_param_os4) == 64u,
               "venc_exchange_param_os4 must be 64 bytes");
_Static_assert(offsetof(struct xring_vpu_venc_exchange_param_os4, cmdbuf_id) == 0x0Cu,
               "venc_exchange_param_os4.cmdbuf_id offset must be 0x0c");
_Static_assert(offsetof(struct xring_vpu_venc_exchange_param_os4, core_id) == 0x0Eu,
               "venc_exchange_param_os4.core_id offset must be 0x0e");
_Static_assert(offsetof(struct xring_vpu_venc_exchange_param_os4, core_mask) == 0x10u,
               "venc_exchange_param_os4.core_mask offset must be 0x10");
_Static_assert(offsetof(struct xring_vpu_venc_exchange_param_os4, flags) == 0x12u,
               "venc_exchange_param_os4.flags offset must be 0x12");
_Static_assert(offsetof(struct xring_vpu_venc_exchange_param_os4, slice_num) == 0x14u,
               "venc_exchange_param_os4.slice_num offset must be 0x14");
_Static_assert(offsetof(struct xring_vpu_venc_exchange_param_os4, clk_info) == 0x1Cu,
               "venc_exchange_param_os4.clk_info offset must be 0x1c");
_Static_assert(offsetof(struct xring_vpu_venc_exchange_param_os4, timestamp) == 0x30u,
               "venc_exchange_param_os4.timestamp offset must be 0x30");
_Static_assert(offsetof(struct xring_vpu_venc_exchange_param_os4, reserved) == 0x38u,
               "venc_exchange_param_os4.reserved offset must be 0x38");
_Static_assert(sizeof(struct xring_vpu_memmap_dma_buf) == 24u,
               "memmap_dma_buf must be 24 bytes on LP64");
_Static_assert(offsetof(struct xring_vpu_memmap_dma_buf, iova) == 8u,
               "memmap_dma_buf.iova offset must be 8");
_Static_assert(offsetof(struct xring_vpu_memmap_dma_buf, flag) == 16u,
               "memmap_dma_buf.flag offset must be 16");
_Static_assert(XRING_VPU_IOC_MEMMAP_IOVA == 0xC0185601u, "MEMMAP_IOVA ioctl mismatch");
_Static_assert(XRING_VPU_IOC_MEMUNMAP_IOVA == 0xC0185602u, "MEMUNMAP_IOVA ioctl mismatch");
_Static_assert(XRING_VPU_IOC_MEMMAP_ABNORMAL == 0x00005603u, "MEMMAP_ABNORMAL ioctl mismatch");
_Static_assert(sizeof(struct xring_vpu_dma_heap_alloc) == 24u,
               "dma_heap_alloc must be 24 bytes");
_Static_assert(sizeof(struct xring_vpu_dma_buf_sync) == 8u,
               "dma_buf_sync must be 8 bytes");
_Static_assert(XRING_VPU_IOC_DMA_HEAP_ALLOC == 0xC0184800u, "DMA_HEAP_ALLOC ioctl mismatch");
_Static_assert(XRING_VPU_IOC_DMA_BUF_SYNC == 0x40086200u, "DMA_BUF_SYNC ioctl mismatch");

#endif /* XRING_VPU_UAPI_H */
