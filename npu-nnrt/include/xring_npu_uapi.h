/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_npu_uapi.h - Independent LP64 UAPI structs, ioctl encodings, RPMSG
 * frame headers, SMMU heap/OCM/devfreq parameters, and XRING O1 VIP9000
 * NanoQI MP6 hardware identity constants verified directly against open-source
 * XRING kernel drivers (hpc_cdev.c, hpc_rpmsg.c, hpc_mem.c, hpc_aon.c,
 * hpc_mdr.c, xring_ocm.c, npu_freq_qos.c, O1_hpc.dtsi, O1_ocm.dtsi,
 * O1_npu_freq.dtsi) and standard Linux <linux/dma-heap.h>.
 */
#ifndef XRING_NPU_UAPI_H
#define XRING_NPU_UAPI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Linux generic ioctl encoding (identical on aarch64 and x86_64 LP64). */
#define XRING_NPU_IOC_NONE   0u
#define XRING_NPU_IOC_WRITE  1u
#define XRING_NPU_IOC_READ   2u
#define XRING_NPU_IOC(dir, type, nr, size)                          \
    ((((uint32_t)(dir) & 0x3u) << 30) |                             \
     (((uint32_t)(size) & 0x3FFFu) << 16) |                         \
     (((uint32_t)(type) & 0xFFu) << 8) |                            \
     ((uint32_t)(nr) & 0xFFu))

#define XRING_NPU_IO(type, nr)         XRING_NPU_IOC(XRING_NPU_IOC_NONE, (type), (nr), 0u)
#define XRING_NPU_IOR(type, nr, sz)    XRING_NPU_IOC(XRING_NPU_IOC_READ, (type), (nr), (sz))
#define XRING_NPU_IOW(type, nr, sz)    XRING_NPU_IOC(XRING_NPU_IOC_WRITE, (type), (nr), (sz))
#define XRING_NPU_IOWR(type, nr, sz)   XRING_NPU_IOC(XRING_NPU_IOC_READ | XRING_NPU_IOC_WRITE, (type), (nr), (sz))

/* Ioctl type magic bytes matching open-source kernel drivers. */
#define XRING_NPU_HPC_IOC_MAGIC        ((uint32_t)'X')
#define XRING_NPU_MDR_IOC_MAGIC        ((uint32_t)'M')
#define XRING_NPU_OCM_IOC_MAGIC        ((uint32_t)'O')
#define XRING_NPU_DMA_HEAP_IOC_MAGIC   ((uint32_t)'H')
#define XRING_NPU_DMA_BUF_IOC_MAGIC    ((uint32_t)'b')

/* Default kernel miscdevice paths on XRING O1. */
#define XRING_NPU_DEV_HPC_CDEV_PATH       "/dev/hpc-cdev"
#define XRING_NPU_DEV_HPC_RPMSG_PATH      "/dev/hpc-rpmsg"
#define XRING_NPU_DEV_HPC_HEAP_PATH       "/dev/hpc-heap"
#define XRING_NPU_DEV_HPC_AON_PATH        "/dev/hpc-aon"
#define XRING_NPU_DEV_HPC_MDR_PATH        "/dev/hpc-mdr" /* absent in prod OS4.0.5.0 */
#define XRING_NPU_DEV_OCM_BUF_PATH        "/dev/ocm-buf"
#define XRING_NPU_DEV_FREQ_QOS_MIN_PATH   "/dev/npu_freq_qos_min"
#define XRING_NPU_DEV_FREQ_QOS_MAX_PATH   "/dev/npu_freq_qos_max"
#define XRING_NPU_DEV_DMA_HEAP_SYS_PATH   "/dev/dma_heap/system"
#define XRING_NPU_DEV_DMABUF_HELPER_PATH  "/dev/xr_dmabuf_helper"

/* Device availability bitmask (compatible with production OS4 7-node 0xF7 mask). */
#define XRING_NPU_DEVMASK_HPC_CDEV       (1u << 0)
#define XRING_NPU_DEVMASK_HPC_RPMSG      (1u << 1)
#define XRING_NPU_DEVMASK_HPC_HEAP       (1u << 2)
#define XRING_NPU_DEVMASK_HPC_MDR_OPT    (1u << 3) /* optional / debug kernel only */
#define XRING_NPU_DEVMASK_OCM_BUF        (1u << 4)
#define XRING_NPU_DEVMASK_FREQ_QOS_MIN   (1u << 5)
#define XRING_NPU_DEVMASK_DMA_HEAP       (1u << 6)
#define XRING_NPU_DEVMASK_DMABUF_HELPER  (1u << 7)
#define XRING_NPU_DEVMASK_HPC_AON        (1u << 8)
#define XRING_NPU_DEVMASK_FREQ_QOS_MAX   (1u << 9)
#define XRING_NPU_DEVMASK_OS4_REAL       0x000000F7u

/* VIP9000 NanoQI MP6 silicon identity constants (read-only verified on XRING O1). */
#define XRING_NPU_CHIP_ID                0x00009000u
#define XRING_NPU_CHIP_VERSION           0x00009205u
#define XRING_NPU_PRODUCT_ID             0x0509000Bu
#define XRING_NPU_CUSTOMER_ID            0x1000002Bu
#define XRING_NPU_CORE_COUNT             6u
#define XRING_NPU_SHADER_CORES_PER_CORE  2u
#define XRING_NPU_NN_CORES_PER_CORE      16u
#define XRING_NPU_NN_MAD_PER_CORE        64u
#define XRING_NPU_PEAK_TOPS_INT8         44u

/*
 * Dedicated VIP-SRAM geometry: [2, 2, 2, 2, 1, 1] MiB = 10 MiB total.
 * AXI-SRAM is 0 B on XRING O1. Do NOT confuse with 4.25 MiB OCM where
 * xring_ocm.c:592-593 reserves the first 4 MiB for DPU.
 */
#define XRING_NPU_MIB                    (1024u * 1024u)
#define XRING_NPU_VIP_SRAM_CORE0_BYTES   (2u * XRING_NPU_MIB)
#define XRING_NPU_VIP_SRAM_CORE1_BYTES   (2u * XRING_NPU_MIB)
#define XRING_NPU_VIP_SRAM_CORE2_BYTES   (2u * XRING_NPU_MIB)
#define XRING_NPU_VIP_SRAM_CORE3_BYTES   (2u * XRING_NPU_MIB)
#define XRING_NPU_VIP_SRAM_CORE4_BYTES   (1u * XRING_NPU_MIB)
#define XRING_NPU_VIP_SRAM_CORE5_BYTES   (1u * XRING_NPU_MIB)
#define XRING_NPU_VIP_SRAM_TOTAL_BYTES   (10u * XRING_NPU_MIB) /* 0x00A00000 */
#define XRING_NPU_AXI_SRAM_TOTAL_BYTES   0u

/* OCM memory window from O1_ocm.dtsi (reg 0x8_4000_0000, size 0x440000) & xring_ocm.c. */
#define XRING_NPU_OCM_PHYS_BASE          UINT64_C(0x0000000840000000)
#define XRING_NPU_OCM_TOTAL_BYTES        0x00440000u /* 4.25 MiB */
#define XRING_NPU_OCM_DPU_CARVEOUT_BYTES 0x00400000u /* 4.00 MiB reserved for DPU */
#define XRING_NPU_OCM_AVAIL_RAW_BYTES    0x0003FFFFu /* end - start - DPU_USED_SIZE */
#define XRING_NPU_OCM_USABLE_PAGE_BYTES  0x0003F000u /* 63 * 4 KiB = 252 KiB in gen_pool */
#define XRING_NPU_OCM_IDR_MIN            1
#define XRING_NPU_OCM_IDR_MAX_EXCL       16          /* idr_alloc(..., 1, 16) */

/* SMMU dynamic VIP heap window (O1_hpc.dtsi hpc_vip_heap0..6, hpc_mem.c:773). */
#define XRING_NPU_VIP_HEAP_IDR_MIN       1
#define XRING_NPU_VIP_HEAP_IDR_MAX_EXCL  8           /* IDs 1..7 */
#define XRING_NPU_VIP_IOVA_START         0x00800000u
#define XRING_NPU_VIP_IOVA_LEN           0xFF800000u /* 4 GiB - 8 MiB */
#define XRING_NPU_MCU_IOVA_START         0xA0000000u
#define XRING_NPU_MCU_IOVA_LEN           0x40000000u /* 1 GiB (hpc_heap7, static) */
#define XRING_NPU_PAGE_SIZE              4096u

/* Linux standard IOMMU protection flags (<linux/iommu.h>) passed in map_info.prot. */
#define XRING_NPU_IOMMU_READ             (1u << 0)
#define XRING_NPU_IOMMU_WRITE            (1u << 1)
#define XRING_NPU_IOMMU_CACHE            (1u << 2)
#define XRING_NPU_IOMMU_NOEXEC           (1u << 3)
#define XRING_NPU_IOMMU_MMIO             (1u << 4)
#define XRING_NPU_IOMMU_PROT_DEFAULT     (XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE | XRING_NPU_IOMMU_CACHE)
#define XRING_NPU_IOMMU_PROT_VALID_MASK  0x0000001Fu

/* Userspace Memory::Map flag mask verified in OS4 runtime (must include MCU or NPU). */
#define XRING_NPU_MAP_FLAG_CPU           (1u << 0)
#define XRING_NPU_MAP_FLAG_MCU           (1u << 1)
#define XRING_NPU_MAP_FLAG_NPU           (1u << 2)
#define XRING_NPU_MAP_FLAG_ALL           0x00000007u

/* Devfreq OPP table from O1_npu_freq.dtsi (5 levels, Hz). */
#define XRING_NPU_OPP_COUNT              5u
#define XRING_NPU_OPP0_HZ                177000000u
#define XRING_NPU_OPP1_HZ                355000000u
#define XRING_NPU_OPP2_HZ                538000000u
#define XRING_NPU_OPP3_HZ                855000000u
#define XRING_NPU_OPP4_HZ                1200000000u

/* SMC profile / usage constants (npu_freq_drv.c & xring-hpc power sysreg). */
#define XRING_NPU_SMC_PROFILE_INFO_GET   0xC3002501u
#define XRING_NPU_SMC_USAGE_GET          0xC3002502u
#define XRING_NPU_HPC_SYSREG_PWR_ON      0x000C0004u /* bits[19:18] WE + bits[3:2]=1 */
#define XRING_NPU_HPC_SYSREG_PWR_OFF     0x000C0000u /* bits[19:18] WE + bits[3:2]=0 */

/* Default bounded retry & idle grace parameters. */
#define XRING_NPU_RPMSG_WAIT_TIMEOUT_MS  5000u /* hpc_rpmsg.c:98 WAIT_TIMEOUT */
#define XRING_NPU_RPMSG_OPEN_RETRY_MAX   15u
#define XRING_NPU_IDLE_GRACE_DEFAULT_MS  1000u

/* Kernel & firmware RPMSG command opcodes (/dev/hpc-rpmsg). */
#define XRING_NPU_RPMSG_CMD_SUBMIT_TASK    0x04u /* TX 48 B, RX 48 B (ctrl_fd) */
#define XRING_NPU_RPMSG_CMD_LAUNCH_TASK    0x05u /* TX 156 B, RX 44 B (stream_fd) */
#define XRING_NPU_RPMSG_CMD_RELEASE_FREQ   0x10u /* TX 24 B, RX 44 B (ctrl_fd) */
#define XRING_NPU_RPMSG_CMD_CREATE_STREAM  0x12u /* TX 24 B, RX 48 B (stream_fd) */
#define XRING_NPU_RPMSG_CMD_EXIT_STREAM    0x14u /* TX 20 B, RX 44 B (stream_fd) */
#define XRING_NPU_RPMSG_CMD_CANCEL_TASK    0x15u /* TX 20 B, RX 44 B (ctrl_fd) */
#define XRING_NPU_RPMSG_CMD_SET_POWER_MODE 0x18u /* TX 20 B, RX 48 B (ctrl_fd) */
#define XRING_NPU_RPMSG_CMD_RELEASE_ALL    0x19u /* TX 32 B, RX 128 B (ctrl_fd; never send all-zero payload on silicon) */
#define XRING_NPU_RPMSG_CMD_CANCEL_PID     0x64u /* TX 20 B, msg_id=0x1001 (ctrl_fd) */
#define XRING_NPU_RPMSG_LAUNCH_MAX_VTD_IDS 24u
#define XRING_NPU_RPMSG_SILICON_RX_BYTES   128u /* Fixed live NuttX MCU RPMSG RX frame size */
#define XRING_NPU_RPMSG_MAX_FRAME_BYTES    512u /* VirtIO RPMSG slot cap */
#define XRING_NPU_IPC_CMD_CANCEL_PID       XRING_NPU_RPMSG_CMD_CANCEL_PID
#define XRING_NPU_IPC_CMD_CANCEL_MSGID     0x1001u

/* NTD / VTD / IOPatch wire constants (32-bit MCU IOVA serialized layout). */
#define XRING_NPU_NTD_USERCASE_BYTES       3532u
#define XRING_NPU_VTD_WIRE_VERSION         0x00011007u
#define XRING_NPU_IOPATCH_TYPE_INPUT       3u
#define XRING_NPU_IOPATCH_TYPE_OUTPUT      4u
#define XRING_NPU_IOPATCH_TRANSFORM_DIRECT 0u /* 32-bit direct address write */
#define XRING_NPU_IOPATCH_TRANSFORM_SHIFT6 1u /* 64B-aligned low 26-bit bfxil >> 6 */

/* Independent linked VIP command-bundle container ("XNCB" v1). */
#define XRING_NPU_CMD_BUNDLE_MAGIC_LE      0x42434E58u /* "XNCB" */
#define XRING_NPU_CMD_BUNDLE_VERSION_1     1u
#define XRING_NPU_CMD_BUNDLE_F_PATCHIO     (1u << 0)
#define XRING_NPU_CMD_BUNDLE_MAX_BYTES     (64u * 1024u * 1024u)
#define XRING_NPU_CMD_BUNDLE_MAX_SEGS      16u
#define XRING_NPU_CMD_BUNDLE_MAX_SUBTASKS  16u
#define XRING_NPU_CMD_BUNDLE_MAX_PATCHES   64u
#define XRING_NPU_CMD_BUNDLE_SEG_UNUSED    0xFFFFFFFFu

/* ---------------- /dev/hpc-cdev (hpc_cdev.c:28-37) ---------------- */

struct xring_npu_hpc_tsens_info {
    int32_t id;
    int32_t temp;
};

#define XRING_NPU_IOC_HDEV_BOOT \
    XRING_NPU_IO(XRING_NPU_HPC_IOC_MAGIC, 0u)
#define XRING_NPU_IOC_HDEV_QUERY_BOOT_STATUS \
    XRING_NPU_IO(XRING_NPU_HPC_IOC_MAGIC, 1u)
#define XRING_NPU_IOC_HDEV_QUERY_TEMP \
    XRING_NPU_IOWR(XRING_NPU_HPC_IOC_MAGIC, 2u, sizeof(struct xring_npu_hpc_tsens_info))

/* ---------------- /dev/hpc-rpmsg (hpc_rpmsg.c:77-96, hpc_internal.h:290-312) ---------------- */

enum xring_npu_hpc_mem_buf_type {
    XRING_NPU_HPC_MEM_BUF_DMA      = 0,
    XRING_NPU_HPC_MEM_BUF_OCM      = 1,
    XRING_NPU_HPC_MEM_BUF_TYPE_MAX = 2
};

/*
 * Matches kernel `struct hpc_rpmsg_mem_map_info` where `bool flag; bool flag4k;`
 * occupy bytes 0..1 followed by 2 bytes alignment padding before `int prot`.
 * Explicit uint8_t pad[2] prevents leaking uninitialized stack padding bytes.
 */
struct xring_npu_hpc_rpmsg_mem_map_info {
    uint8_t  flag;     /* +0x00 (kernel bool) */
    uint8_t  flag4k;   /* +0x01 (kernel bool: maps extra 4K tail guard page) */
    uint8_t  pad[2];   /* +0x02..+0x03 (must be zero) */
    int32_t  prot;     /* +0x04 (IOMMU_READ | IOMMU_WRITE | ...) */
    int32_t  sid;      /* +0x08 (output: SMMU stream ID) */
    int32_t  ssid;     /* +0x0C (output: SMMU substream ID) */
    uint32_t da;       /* +0x10 (output: 32-bit device IOVA) */
};

struct xring_npu_hpc_rpmsg_mem_info {
    int32_t  heap_status; /* +0x00 (0=ok, 1=heap insufficient) */
    int32_t  fd;          /* +0x04 (DMA-BUF fd or OCM idr fd) */
    uint32_t size;        /* +0x08 (buffer size in bytes) */
    uint32_t type;        /* +0x0C (enum hpc_mem_buf_type_e, 4B on LP64 Linux) */
    int32_t  idr;         /* +0x10 (VIP dynamic heap id 1..7 from /dev/hpc-heap) */
    struct xring_npu_hpc_rpmsg_mem_map_info mcu; /* +0x14 (20 B) */
    struct xring_npu_hpc_rpmsg_mem_map_info vip; /* +0x28 (20 B) */
};

/* 16-byte RPMSG wire frame header (hpc_rpmsg.c:77-82). */
struct xring_npu_rpmsg_hdr {
    uint32_t process_id; /* +0x00 */
    uint32_t thread_id;  /* +0x04 */
    uint32_t cmd;        /* +0x08 */
    uint32_t msg_id;     /* +0x0C */
};

/*
 * 44-byte (0x2C) common RPMSG response header.
 * Timestamps at +0x14/+0x1C/+0x24 are 4-byte aligned on the wire (not 8-byte
 * naturally aligned). On live XRING O1 NuttX MCU firmware each 8-byte slot
 * holds an elapsed duration `struct timespec { uint32_t tv_sec; uint32_t tv_nsec; }`
 * (lo=sec, hi=nsec; verified on live silicon where ts_recv > ts_fw and ts_hw=0
 * on control commands); splitting into lo/hi u32 words guarantees exact 44-byte layout
 * without packed-member UB or unaligned pointer dereferences.
 */
struct xring_npu_rpmsg_rsp_hdr {
    struct xring_npu_rpmsg_hdr header;     /* +0x00..+0x0F (echoed TX header) */
    int32_t                    status;     /* +0x10..+0x13 (0=OK, non-0=FW err) */
    uint32_t                   ts_recv_lo; /* +0x14..+0x17 */
    uint32_t                   ts_recv_hi; /* +0x18..+0x1B */
    uint32_t                   ts_fw_lo;   /* +0x1C..+0x1F */
    uint32_t                   ts_fw_hi;   /* +0x20..+0x23 */
    uint32_t                   ts_hw_lo;   /* +0x24..+0x27 */
    uint32_t                   ts_hw_hi;   /* +0x28..+0x2B */
};

static inline uint64_t xring_npu_rpmsg_rsp_ts_recv(const struct xring_npu_rpmsg_rsp_hdr *r)
{
    return r ? (((uint64_t)r->ts_recv_hi << 32) | (uint64_t)r->ts_recv_lo) : 0u;
}

static inline uint64_t xring_npu_rpmsg_rsp_ts_fw(const struct xring_npu_rpmsg_rsp_hdr *r)
{
    return r ? (((uint64_t)r->ts_fw_hi << 32) | (uint64_t)r->ts_fw_lo) : 0u;
}

static inline uint64_t xring_npu_rpmsg_rsp_ts_hw(const struct xring_npu_rpmsg_rsp_hdr *r)
{
    return r ? (((uint64_t)r->ts_hw_hi << 32) | (uint64_t)r->ts_hw_lo) : 0u;
}

static inline void xring_npu_rpmsg_rsp_set_ts(struct xring_npu_rpmsg_rsp_hdr *r,
                                              uint64_t ts_recv,
                                              uint64_t ts_fw,
                                              uint64_t ts_hw)
{
    if (!r)
        return;
    r->ts_recv_lo = (uint32_t)(ts_recv & 0xFFFFFFFFu);
    r->ts_recv_hi = (uint32_t)(ts_recv >> 32);
    r->ts_fw_lo = (uint32_t)(ts_fw & 0xFFFFFFFFu);
    r->ts_fw_hi = (uint32_t)(ts_fw >> 32);
    r->ts_hw_lo = (uint32_t)(ts_hw & 0xFFFFFFFFu);
    r->ts_hw_hi = (uint32_t)(ts_hw >> 32);
}

/* 0x12 CREATE_STREAM: TX 24 B, RX 48 B (stream_fd). */
struct xring_npu_rpmsg_create_stream_req {
    struct xring_npu_rpmsg_hdr header;      /* +0x00..+0x0F */
    uint32_t                   stream_cfg0; /* +0x10 */
    uint32_t                   rsv0;        /* +0x14 */
};

struct xring_npu_rpmsg_create_stream_rsp {
    struct xring_npu_rpmsg_rsp_hdr rsp;       /* +0x00..+0x2B */
    uint32_t                       stream_id; /* +0x2C */
};

/* 0x04 SUBMIT_TASK: TX 48 B, RX 48 B (ctrl_fd). */
struct xring_npu_rpmsg_submit_task_req {
    struct xring_npu_rpmsg_hdr header;     /* +0x00..+0x0F */
    uint32_t                   ntd_mcu_va; /* +0x10 */
    uint32_t                   ntd_len;    /* +0x14 */
    int32_t                    mcu_sid;    /* +0x18 */
    int32_t                    mcu_ssid;   /* +0x1C */
    int32_t                    npu_sid;    /* +0x20 */
    int32_t                    npu_ssid;   /* +0x24 */
    uint32_t                   ddr_freq;   /* +0x28 (MHz) */
    uint32_t                   npu_freq;   /* +0x2C (MHz) */
};

struct xring_npu_rpmsg_submit_task_rsp {
    struct xring_npu_rpmsg_rsp_hdr rsp;     /* +0x00..+0x2B */
    uint32_t                       task_id; /* +0x2C */
};

/* 0x05 LAUNCH_TASK: TX 156 B (0x9C), RX 44 B (stream_fd). */
struct xring_npu_rpmsg_launch_task_req {
    struct xring_npu_rpmsg_hdr header;                                    /* +0x00..+0x0F */
    uint32_t                   stream_id;                                 /* +0x10 */
    uint32_t                   task_id;                                   /* +0x14 */
    uint32_t                   frame_num;                                 /* +0x18 */
    uint32_t                   trigger_vtd_num;                           /* +0x1C (default 1) */
    uint32_t                   vtd_ids[XRING_NPU_RPMSG_LAUNCH_MAX_VTD_IDS]; /* +0x20..+0x7F */
    uint32_t                   patch_io_flag;                             /* +0x80 */
    uint32_t                   vtd_patchio_va;                            /* +0x84 */
    uint32_t                   vtd_patchio_len;                           /* +0x88 */
    uint32_t                   meta;                                      /* +0x8C */
    uint32_t                   rotation;                                  /* +0x90 */
    uint32_t                   ddr_freq;                                  /* +0x94 (MHz) */
    uint32_t                   npu_freq;                                  /* +0x98 (MHz) */
};

/* 0x15 CANCEL_TASK: TX 20 B, RX 44 B (ctrl_fd). */
struct xring_npu_rpmsg_cancel_task_req {
    struct xring_npu_rpmsg_hdr header;  /* +0x00..+0x0F */
    uint32_t                   task_id; /* +0x10 */
};

/* 0x14 EXIT_STREAM: TX 20 B, RX 44 B (stream_fd). */
struct xring_npu_rpmsg_exit_stream_req {
    struct xring_npu_rpmsg_hdr header;    /* +0x00..+0x0F */
    uint32_t                   stream_id; /* +0x10 */
};

/* 0x18 SET_POWER_MODE: TX 20 B, RX 48 B (ctrl_fd). */
struct xring_npu_rpmsg_set_power_mode_req {
    struct xring_npu_rpmsg_hdr header;     /* +0x00..+0x0F */
    uint32_t                   power_mode; /* +0x10 */
};

struct xring_npu_rpmsg_set_power_mode_rsp {
    struct xring_npu_rpmsg_rsp_hdr rsp;         /* +0x00..+0x2B */
    uint32_t                       power_state; /* +0x2C */
};

/* 0x10 RELEASE_FREQ: TX 24 B, RX 44 B (ctrl_fd). */
struct xring_npu_rpmsg_release_freq_req {
    struct xring_npu_rpmsg_hdr header;   /* +0x00..+0x0F */
    uint32_t                   ddr_freq; /* +0x10 (MHz) */
    uint32_t                   npu_freq; /* +0x14 (MHz) */
};

/*
 * 0x19 RELEASE_ALL: TX 32 B, RX 128 B (ctrl_fd).
 * payload[0..3] = { buf_mcu_da, byte_len (>= 8), mcu_sid, mcu_ssid } pointing to a
 * mapped+synced DMA-BUF containing [u32 task_cnt, u32 task_ids..., u32 stream_cnt,
 * u32 stream_ids...]. Sending all-zero payload triggers Cortex-M85 NPU_S_SYSRST!
 */
struct xring_npu_rpmsg_release_all_req {
    struct xring_npu_rpmsg_hdr header;     /* +0x00..+0x0F */
    uint32_t                   payload[4]; /* +0x10..+0x1F */
};

/* 20-byte stream cancellation RPMSG packet (hpc_rpmsg.c:84-87, cmd=0x64). */
struct xring_npu_cancel_all_stream_msg {
    struct xring_npu_rpmsg_hdr header; /* +0x00..+0x0F */
    uint32_t                   pid;    /* +0x10..+0x13 */
};

/* ---------------- NTD / VTD / Subtask / IOPatch 32-bit mcu_va wire structs ---------------- */

/* 3564 B (0xDEC) Network Task Descriptor header. */
struct xring_npu_ntd_wire_hdr {
    uint32_t work_mode;                                /* +0x00 */
    uint32_t priority;                                 /* +0x04 */
    uint32_t debug;                                    /* +0x08 */
    uint32_t profiling;                                /* +0x0C */
    uint32_t network_num;                              /* +0x10 */
    uint32_t set_core;                                 /* +0x14 */
    uint8_t  usercase_para[XRING_NPU_NTD_USERCASE_BYTES]; /* +0x18..+0xDE3 (zeroed) */
    uint32_t cmd_para_arr_mcu_va;                      /* +0xDE4 */
    uint32_t vtd_ptr_arr_mcu_va;                       /* +0xDE8 */
};

/* 28 B (0x1C) command buffer table descriptor inside NTD. */
struct xring_npu_ntd_cmd_para_wire {
    uint32_t num;          /* +0x00 */
    uint32_t mcu_va_arr;   /* +0x04 */
    uint32_t size_arr;     /* +0x08 */
    uint32_t mcu_sid_arr;  /* +0x0C */
    uint32_t mcu_ssid_arr; /* +0x10 */
    uint32_t npu_sid_arr;  /* +0x14 */
    uint32_t npu_ssid_arr; /* +0x18 */
};

/*
 * 20 B (0x14) command stream descriptor (3 per VTD and 3 per Subtask).
 * Silicon wire order verified from NBG linker + NPU runtime NTD serializer:
 *   +0x00 = 32-bit VIP IOVA (vip_da)  [legacy field name: id_or_addr]
 *   +0x04 = 32-bit MCU IOVA (mcu_va)  [legacy field name: physical_vip_da]
 *   +0x08 = command stream size
 *   +0x0C = patch16 entry count
 *   +0x10 = patch16 array 32-bit MCU IOVA inside NTD DMA-BUF
 */
struct xring_npu_cmd_desc_wire {
    uint32_t id_or_addr;      /* +0x00 silicon wire: vip_da (XNCB v1 legacy: seg_id) */
    uint32_t physical_vip_da; /* +0x04 silicon wire: mcu_va (XNCB v1 legacy: vip_da) */
    uint32_t size;            /* +0x08 */
    uint32_t patch_cnt;       /* +0x0C */
    uint32_t patch16_mcu_va;  /* +0x10 */
};

/* 128 B (0x80) VIP Task Descriptor. */
struct xring_npu_vtd_wire {
    uint32_t                       version;                    /* +0x00 (0x00011007u) */
    uint32_t                       core_id[XRING_NPU_CORE_COUNT]; /* +0x04..+0x1B */
    uint32_t                       core_count;                 /* +0x1C */
    uint32_t                       vip_sram_size;              /* +0x20 */
    uint32_t                       priority;                   /* +0x24 */
    uint32_t                       timeout;                    /* +0x28 */
    uint32_t                       task_type;                  /* +0x2C */
    uint32_t                       cycle;                      /* +0x30 */
    uint32_t                       fps;                        /* +0x34 */
    uint32_t                       bw;                         /* +0x38 */
    struct xring_npu_cmd_desc_wire cmd_desc[3];                /* +0x3C/+0x50/+0x64 */
    uint32_t                       subtask_count;              /* +0x78 */
    uint32_t                       subtasks_mcu_va;            /* +0x7C */
};

/* 72 B (0x48) Subtask wire descriptor. */
struct xring_npu_subtask_wire {
    struct xring_npu_cmd_desc_wire cmd_desc[3];      /* +0x00/+0x14/+0x28 */
    uint32_t                       flags;            /* +0x3C */
    uint32_t                       io_patch_count;   /* +0x40 */
    uint32_t                       io_patches_mcu_va;/* +0x44 */
};

/* 28 B (0x1C) I/O address patch wire descriptor. */
struct xring_npu_iopatch_wire {
    uint32_t type;               /* +0x00 (3=INPUT, 4=OUTPUT) */
    uint32_t index;              /* +0x04 tensor index */
    uint32_t size_align64;       /* +0x08 (tensor_raw_bytes + 63u) & ~63u */
    uint32_t count;              /* +0x0C patch item count K */
    uint32_t offsets_mcu_va;     /* +0x10 -> uint32_t[K] target 32-bit word mcu_va in cmd buf */
    uint32_t src_offsets_mcu_va; /* +0x14 -> uint32_t[K] byte offset src_off in tensor DMA-BUF */
    uint32_t transformed_mcu_va; /* +0x18 -> uint32_t[K] (0=32-bit direct, 1=64B bfxil >> 6) */
};

/* ---------------- Independent linked VIP command-bundle container ("XNCB" v1) ---------------- */

struct xring_npu_cmd_bundle_hdr {
    uint32_t magic;          /* +0x00 "XNCB" */
    uint32_t version;        /* +0x04 1 */
    uint32_t flags;          /* +0x08 XRING_NPU_CMD_BUNDLE_F_* */
    uint32_t core_count;     /* +0x0C 1..6 */
    uint32_t vip_sram_size;  /* +0x10 <= quota(core_count) */
    uint32_t timeout_ms;     /* +0x14 (0 -> default 5000) */
    uint32_t task_type;      /* +0x18 */
    uint32_t work_mode;      /* +0x1C */
    uint32_t cmd_seg_count;  /* +0x20 1..16 */
    uint32_t subtask_count;  /* +0x24 1..16 */
    uint32_t io_patch_count; /* +0x28 1..64 (subtasks must cover all inputs & outputs) */
    uint32_t input_count;    /* +0x2C matches NBG input_count */
    uint32_t output_count;   /* +0x30 matches NBG output_count */
    uint32_t payload_offset; /* +0x34 */
    uint32_t payload_bytes;  /* +0x38 */
    uint32_t crc32;          /* +0x3C IEEE CRC-32 with this slot zeroed */
};

struct xring_npu_cmd_bundle_seg {
    uint32_t seg_id;      /* +0x00 */
    uint32_t map_flags;   /* +0x04 (0 -> XRING_NPU_MAP_FLAG_ALL) */
    uint32_t payload_off; /* +0x08 relative to payload_offset */
    uint32_t payload_len; /* +0x0C */
};

struct xring_npu_cmd_bundle_subtask {
    uint32_t flags;          /* +0x00 */
    uint32_t cmd_seg_idx[3]; /* +0x04..+0x0F (0xFFFFFFFF if unused) */
    uint32_t io_patch_start; /* +0x10 */
    uint32_t io_patch_count; /* +0x14 */
};

struct xring_npu_cmd_bundle_iopatch {
    uint32_t type;            /* +0x00 (0 or 3=input, 1 or 4=output) */
    uint32_t tensor_index;    /* +0x04 */
    uint32_t cmd_seg_idx;     /* +0x08 */
    uint32_t cmd_byte_offset; /* +0x0C byte offset in command segment */
    uint32_t transformed;     /* +0x10 (0=32-bit direct, 1=64B bfxil >> 6) */
};

#define XRING_NPU_IOC_HDEV_DMA_BUFF_MAP \
    XRING_NPU_IOWR(XRING_NPU_HPC_IOC_MAGIC, 0u, sizeof(struct xring_npu_hpc_rpmsg_mem_info))
#define XRING_NPU_IOC_HDEV_DMA_BUFF_UNMAP \
    XRING_NPU_IOWR(XRING_NPU_HPC_IOC_MAGIC, 1u, sizeof(struct xring_npu_hpc_rpmsg_mem_info))
#define XRING_NPU_IOC_HDEV_RPMSG_FD_CLOSE \
    XRING_NPU_IO(XRING_NPU_HPC_IOC_MAGIC, 2u)

/* ---------------- /dev/hpc-heap (hpc_mem.c:28-29) ---------------- */

#define XRING_NPU_IOC_HDEV_MEM_HEAP_ALLOC \
    XRING_NPU_IOR(XRING_NPU_HPC_IOC_MAGIC, 0u, sizeof(int32_t))

/* ---------------- /dev/hpc-aon (hpc_aon.c:29-30) ---------------- */

#define XRING_NPU_IOC_HADEV_BOOT \
    XRING_NPU_IO(XRING_NPU_HPC_IOC_MAGIC, 0u)
#define XRING_NPU_IOC_HADEV_EXIT \
    XRING_NPU_IO(XRING_NPU_HPC_IOC_MAGIC, 1u)

/* ---------------- /dev/hpc-mdr (hpc_mdr.c:24-29, debug kernel only) ---------------- */

struct xring_npu_hpc_ainr_dump_ref_msg {
    uint32_t frame_num; /* +0x00 */
    uint32_t buf_id;    /* +0x04 */
};

struct xring_npu_hpc_log_info {
    uint32_t hmdr_enable; /* +0x00 (enum hpc_hmdr_status_e) */
    uint32_t log_level;   /* +0x04 */
    uint32_t writep;      /* +0x08 */
    uint32_t readp;       /* +0x0C */
    uint32_t wdt_enable;  /* +0x10 (enum hpc_hmdr_status_e) */
    uint32_t log_drop;    /* +0x14 (enum hpc_log_drop_e) */
};

#define XRING_NPU_IOC_MDR_GET_LOG_LEVEL \
    XRING_NPU_IOWR(XRING_NPU_MDR_IOC_MAGIC, 0u, sizeof(uint64_t))
#define XRING_NPU_IOC_MDR_SET_LOG_LEVEL \
    XRING_NPU_IOWR(XRING_NPU_MDR_IOC_MAGIC, 1u, sizeof(uint64_t))
#define XRING_NPU_IOC_MDR_GET_AINR_DUMP_REF \
    XRING_NPU_IOWR(XRING_NPU_MDR_IOC_MAGIC, 2u, sizeof(struct xring_npu_hpc_ainr_dump_ref_msg))
#define XRING_NPU_IOC_MDR_GET_LOG_INFO \
    XRING_NPU_IOWR(XRING_NPU_MDR_IOC_MAGIC, 3u, sizeof(struct xring_npu_hpc_log_info))
#define XRING_NPU_IOC_MDR_SET_LOG_RDP \
    XRING_NPU_IOWR(XRING_NPU_MDR_IOC_MAGIC, 4u, sizeof(uint64_t))
#define XRING_NPU_IOC_MDR_GET_LOG_DROP_PATH \
    XRING_NPU_IOWR(XRING_NPU_MDR_IOC_MAGIC, 5u, sizeof(uint64_t))

/* ---------------- /dev/ocm-buf (xring_ocm.c:34-35, ocm_wrapper.h:6-31) ---------------- */

enum xring_npu_ocm_clk_rate {
    XRING_NPU_OCM_CLK_060V = 0u, /* 334,240,000 Hz */
    XRING_NPU_OCM_CLK_065V = 1u, /* 417,800,000 Hz */
    XRING_NPU_OCM_CLK_070V = 2u, /* 557,056,000 Hz */
    XRING_NPU_OCM_CLK_080V = 3u, /* 557,056,000 Hz */
    XRING_NPU_OCM_CLK_MAX  = 4u
};

struct xring_npu_ocm_buf_info {
    int32_t  fd;   /* +0x00 */
    uint32_t size; /* +0x04 */
};

#define XRING_NPU_IOC_OCM_ALLOC \
    XRING_NPU_IOWR(XRING_NPU_OCM_IOC_MAGIC, 1u, sizeof(struct xring_npu_ocm_buf_info))
#define XRING_NPU_IOC_OCM_FREQ \
    XRING_NPU_IOWR(XRING_NPU_OCM_IOC_MAGIC, 2u, sizeof(uint32_t))

/* ---------------- /dev/dma_heap/system & DMA-BUF sync (<linux/dma-heap.h>, <linux/dma-buf.h>) ---------------- */

struct xring_npu_dma_heap_alloc_data {
    uint64_t len;        /* +0x00 */
    uint32_t fd;         /* +0x08 */
    uint32_t fd_flags;   /* +0x0C */
    uint64_t heap_flags; /* +0x10 */
};

#define XRING_NPU_IOC_DMA_HEAP_ALLOC \
    XRING_NPU_IOWR(XRING_NPU_DMA_HEAP_IOC_MAGIC, 0u, sizeof(struct xring_npu_dma_heap_alloc_data))

#define XRING_NPU_DMA_BUF_SYNC_READ             (1u << 0)
#define XRING_NPU_DMA_BUF_SYNC_WRITE            (1u << 1)
#define XRING_NPU_DMA_BUF_SYNC_RW               (XRING_NPU_DMA_BUF_SYNC_READ | XRING_NPU_DMA_BUF_SYNC_WRITE)
#define XRING_NPU_DMA_BUF_SYNC_START            (0u << 2)
#define XRING_NPU_DMA_BUF_SYNC_END              (1u << 2)
#define XRING_NPU_DMA_BUF_SYNC_VALID_FLAGS_MASK 0x00000007u

struct xring_npu_dma_buf_sync {
    uint64_t flags; /* +0x00 */
};

#define XRING_NPU_IOC_DMA_BUF_SYNC \
    XRING_NPU_IOW(XRING_NPU_DMA_BUF_IOC_MAGIC, 0u, sizeof(struct xring_npu_dma_buf_sync))

/* ---------------- Compile-time LP64 ABI static assertions ---------------- */
#ifndef XRING_NPU_STATIC_ASSERT
#ifdef __cplusplus
#define XRING_NPU_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define XRING_NPU_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif
#endif
#ifndef XRING_NPU_ALIGNOF
#ifdef __cplusplus
#define XRING_NPU_ALIGNOF(type) alignof(type)
#else
#define XRING_NPU_ALIGNOF(type) _Alignof(type)
#endif
#endif

XRING_NPU_STATIC_ASSERT(sizeof(bool) == 1u && XRING_NPU_ALIGNOF(bool) == 1u,
                        "LP64 bool must be 1 byte to match kernel hpc_rpmsg_mem_map_info");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_hpc_tsens_info) == 8u,
                        "hpc_tsens_info must be 8 bytes");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_hpc_tsens_info, id) == 0u,
                        "hpc_tsens_info.id offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_hpc_tsens_info, temp) == 4u,
                        "hpc_tsens_info.temp offset mismatch");

XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_hpc_rpmsg_mem_map_info) == 20u,
                        "hpc_rpmsg_mem_map_info must be 20 bytes (0x14)");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_hpc_rpmsg_mem_map_info, flag) == 0x00u,
                        "mem_map_info.flag offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_hpc_rpmsg_mem_map_info, flag4k) == 0x01u,
                        "mem_map_info.flag4k offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_hpc_rpmsg_mem_map_info, prot) == 0x04u,
                        "mem_map_info.prot offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_hpc_rpmsg_mem_map_info, sid) == 0x08u,
                        "mem_map_info.sid offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_hpc_rpmsg_mem_map_info, ssid) == 0x0Cu,
                        "mem_map_info.ssid offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_hpc_rpmsg_mem_map_info, da) == 0x10u,
                        "mem_map_info.da offset mismatch");

XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_hpc_rpmsg_mem_info) == 60u,
                        "hpc_rpmsg_mem_info must be 60 bytes (0x3c)");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_hpc_rpmsg_mem_info, heap_status) == 0x00u,
                        "mem_info.heap_status offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_hpc_rpmsg_mem_info, fd) == 0x04u,
                        "mem_info.fd offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_hpc_rpmsg_mem_info, size) == 0x08u,
                        "mem_info.size offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_hpc_rpmsg_mem_info, type) == 0x0Cu,
                        "mem_info.type offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_hpc_rpmsg_mem_info, idr) == 0x10u,
                        "mem_info.idr offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_hpc_rpmsg_mem_info, mcu) == 0x14u,
                        "mem_info.mcu offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_hpc_rpmsg_mem_info, vip) == 0x28u,
                        "mem_info.vip offset mismatch");

XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_rpmsg_hdr) == 16u,
                        "npu_msg_header must be 16 bytes");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_hdr, msg_id) == 12u,
                        "npu_msg_header.msg_id offset mismatch");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_rpmsg_rsp_hdr) == 44u,
                        "rpmsg_rsp_hdr must be 44 bytes (0x2C)");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_rsp_hdr, status) == 0x10u,
                        "rpmsg_rsp_hdr.status offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_rsp_hdr, ts_recv_lo) == 0x14u,
                        "rpmsg_rsp_hdr.ts_recv offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_rsp_hdr, ts_fw_lo) == 0x1Cu,
                        "rpmsg_rsp_hdr.ts_fw offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_rsp_hdr, ts_hw_lo) == 0x24u,
                        "rpmsg_rsp_hdr.ts_hw offset mismatch");

XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_rpmsg_create_stream_req) == 24u,
                        "create_stream_req must be 24 bytes");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_create_stream_req, stream_cfg0) == 0x10u,
                        "create_stream_req.stream_cfg0 offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_create_stream_req, rsv0) == 0x14u,
                        "create_stream_req.rsv0 offset mismatch");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_rpmsg_create_stream_rsp) == 48u,
                        "create_stream_rsp must be 48 bytes");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_create_stream_rsp, stream_id) == 0x2Cu,
                        "create_stream_rsp.stream_id offset mismatch");

XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_rpmsg_submit_task_req) == 48u,
                        "submit_task_req must be 48 bytes");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_submit_task_req, ntd_mcu_va) == 0x10u,
                        "submit_task_req.ntd_mcu_va offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_submit_task_req, ntd_len) == 0x14u,
                        "submit_task_req.ntd_len offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_submit_task_req, mcu_sid) == 0x18u,
                        "submit_task_req.mcu_sid offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_submit_task_req, mcu_ssid) == 0x1Cu,
                        "submit_task_req.mcu_ssid offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_submit_task_req, npu_sid) == 0x20u,
                        "submit_task_req.npu_sid offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_submit_task_req, npu_ssid) == 0x24u,
                        "submit_task_req.npu_ssid offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_submit_task_req, ddr_freq) == 0x28u,
                        "submit_task_req.ddr_freq offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_submit_task_req, npu_freq) == 0x2Cu,
                        "submit_task_req.npu_freq offset mismatch");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_rpmsg_submit_task_rsp) == 48u,
                        "submit_task_rsp must be 48 bytes");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_submit_task_rsp, task_id) == 0x2Cu,
                        "submit_task_rsp.task_id offset mismatch");

XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_rpmsg_launch_task_req) == 156u,
                        "launch_task_req must be 156 bytes (0x9C)");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_launch_task_req, stream_id) == 0x10u,
                        "launch_task_req.stream_id offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_launch_task_req, task_id) == 0x14u,
                        "launch_task_req.task_id offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_launch_task_req, frame_num) == 0x18u,
                        "launch_task_req.frame_num offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_launch_task_req, trigger_vtd_num) == 0x1Cu,
                        "launch_task_req.trigger_vtd_num offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_launch_task_req, vtd_ids) == 0x20u,
                        "launch_task_req.vtd_ids offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_launch_task_req, patch_io_flag) == 0x80u,
                        "launch_task_req.patch_io_flag offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_launch_task_req, vtd_patchio_va) == 0x84u,
                        "launch_task_req.vtd_patchio_va offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_launch_task_req, vtd_patchio_len) == 0x88u,
                        "launch_task_req.vtd_patchio_len offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_launch_task_req, meta) == 0x8Cu,
                        "launch_task_req.meta offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_launch_task_req, rotation) == 0x90u,
                        "launch_task_req.rotation offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_launch_task_req, ddr_freq) == 0x94u,
                        "launch_task_req.ddr_freq offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_launch_task_req, npu_freq) == 0x98u,
                        "launch_task_req.npu_freq offset mismatch");

XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_rpmsg_cancel_task_req) == 20u,
                        "cancel_task_req must be 20 bytes");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_cancel_task_req, task_id) == 0x10u,
                        "cancel_task_req.task_id offset mismatch");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_rpmsg_exit_stream_req) == 20u,
                        "exit_stream_req must be 20 bytes");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_exit_stream_req, stream_id) == 0x10u,
                        "exit_stream_req.stream_id offset mismatch");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_rpmsg_set_power_mode_req) == 20u,
                        "set_power_mode_req must be 20 bytes");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_set_power_mode_req, power_mode) == 0x10u,
                        "set_power_mode_req.power_mode offset mismatch");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_rpmsg_set_power_mode_rsp) == 48u,
                        "set_power_mode_rsp must be 48 bytes");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_rpmsg_release_freq_req) == 24u,
                        "release_freq_req must be 24 bytes");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_release_freq_req, ddr_freq) == 0x10u,
                        "release_freq_req.ddr_freq offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_rpmsg_release_freq_req, npu_freq) == 0x14u,
                        "release_freq_req.npu_freq offset mismatch");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_rpmsg_release_all_req) == 32u,
                        "release_all_req must be 32 bytes");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_cancel_all_stream_msg) == 20u,
                        "npu_cancel_all_stream_para must be 20 bytes");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_cancel_all_stream_msg, pid) == 16u,
                        "npu_cancel_all_stream_para.pid offset mismatch");

XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_ntd_wire_hdr) == 3564u,
                        "ntd_wire_hdr must be 3564 bytes (0xDEC)");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_ntd_wire_hdr, usercase_para) == 0x18u,
                        "ntd_wire_hdr.usercase_para offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_ntd_wire_hdr, cmd_para_arr_mcu_va) == 0xDE4u,
                        "ntd_wire_hdr.cmd_para_arr_mcu_va offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_ntd_wire_hdr, vtd_ptr_arr_mcu_va) == 0xDE8u,
                        "ntd_wire_hdr.vtd_ptr_arr_mcu_va offset mismatch");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_ntd_cmd_para_wire) == 28u,
                        "ntd_cmd_para_wire must be 28 bytes (0x1C)");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_cmd_desc_wire) == 20u,
                        "cmd_desc_wire must be 20 bytes (0x14)");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_vtd_wire) == 128u,
                        "vtd_wire must be 128 bytes (0x80)");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_vtd_wire, core_id) == 0x04u,
                        "vtd_wire.core_id offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_vtd_wire, core_count) == 0x1Cu,
                        "vtd_wire.core_count offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_vtd_wire, vip_sram_size) == 0x20u,
                        "vtd_wire.vip_sram_size offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_vtd_wire, cmd_desc) == 0x3Cu,
                        "vtd_wire.cmd_desc offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_vtd_wire, subtask_count) == 0x78u,
                        "vtd_wire.subtask_count offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_vtd_wire, subtasks_mcu_va) == 0x7Cu,
                        "vtd_wire.subtasks_mcu_va offset mismatch");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_subtask_wire) == 72u,
                        "subtask_wire must be 72 bytes (0x48)");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_subtask_wire, flags) == 0x3Cu,
                        "subtask_wire.flags offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_subtask_wire, io_patch_count) == 0x40u,
                        "subtask_wire.io_patch_count offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_subtask_wire, io_patches_mcu_va) == 0x44u,
                        "subtask_wire.io_patches_mcu_va offset mismatch");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_iopatch_wire) == 28u,
                        "iopatch_wire must be 28 bytes (0x1C)");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_iopatch_wire, size_align64) == 0x08u,
                        "iopatch_wire.size_align64 offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_iopatch_wire, count) == 0x0Cu,
                        "iopatch_wire.count offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_iopatch_wire, offsets_mcu_va) == 0x10u,
                        "iopatch_wire.offsets_mcu_va offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_iopatch_wire, src_offsets_mcu_va) == 0x14u,
                        "iopatch_wire.src_offsets_mcu_va offset mismatch");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_iopatch_wire, transformed_mcu_va) == 0x18u,
                        "iopatch_wire.transformed_mcu_va offset mismatch");

XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_cmd_bundle_hdr) == 64u,
                        "cmd_bundle_hdr must be 64 bytes");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_cmd_bundle_seg) == 16u,
                        "cmd_bundle_seg must be 16 bytes");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_cmd_bundle_subtask) == 24u,
                        "cmd_bundle_subtask must be 24 bytes");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_cmd_bundle_iopatch) == 20u,
                        "cmd_bundle_iopatch must be 20 bytes");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_dma_buf_sync) == 8u,
                        "dma_buf_sync must be 8 bytes");

XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_hpc_ainr_dump_ref_msg) == 8u,
                        "hpc_ainr_dump_ref_msg must be 8 bytes");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_hpc_log_info) == 24u,
                        "hpc_log_info must be 24 bytes");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_ocm_buf_info) == 8u,
                        "ocm_buf_info must be 8 bytes");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_dma_heap_alloc_data) == 24u,
                        "dma_heap_allocation_data must be 24 bytes");
XRING_NPU_STATIC_ASSERT(offsetof(struct xring_npu_dma_heap_alloc_data, heap_flags) == 16u,
                        "dma_heap_allocation_data.heap_flags offset mismatch");

/* Verify exact numeric ioctl request codes against Linux generic ABI. */
XRING_NPU_STATIC_ASSERT(XRING_NPU_IOC_HDEV_BOOT == 0x00005800u, "HDEV_BOOT mismatch");
XRING_NPU_STATIC_ASSERT(XRING_NPU_IOC_HDEV_QUERY_BOOT_STATUS == 0x00005801u, "HDEV_QUREY_BOOT_STATUS mismatch");
XRING_NPU_STATIC_ASSERT(XRING_NPU_IOC_HDEV_QUERY_TEMP == 0xC0085802u, "HDEV_QUREY_TEMP mismatch");
XRING_NPU_STATIC_ASSERT(XRING_NPU_IOC_HDEV_DMA_BUFF_MAP == 0xC03C5800u, "HDEV_DMA_BUFF_MAP mismatch");
XRING_NPU_STATIC_ASSERT(XRING_NPU_IOC_HDEV_DMA_BUFF_UNMAP == 0xC03C5801u, "HDEV_DMA_BUFF_UNMAP mismatch");
XRING_NPU_STATIC_ASSERT(XRING_NPU_IOC_HDEV_RPMSG_FD_CLOSE == 0x00005802u, "HDEV_RPMSG_FD_CLOSE mismatch");
XRING_NPU_STATIC_ASSERT(XRING_NPU_IOC_HDEV_MEM_HEAP_ALLOC == 0x80045800u, "HDEV_MEM_HEAP_ALLOC mismatch");
XRING_NPU_STATIC_ASSERT(XRING_NPU_IOC_HADEV_BOOT == 0x00005800u, "HADEV_BOOT mismatch");
XRING_NPU_STATIC_ASSERT(XRING_NPU_IOC_HADEV_EXIT == 0x00005801u, "HADEV_EXIT mismatch");
XRING_NPU_STATIC_ASSERT(XRING_NPU_IOC_MDR_GET_LOG_LEVEL == 0xC0084D00u, "MDR GET_LOG_LEVEL mismatch");
XRING_NPU_STATIC_ASSERT(XRING_NPU_IOC_MDR_SET_LOG_LEVEL == 0xC0084D01u, "MDR SET_LOG_LEVEL mismatch");
XRING_NPU_STATIC_ASSERT(XRING_NPU_IOC_MDR_GET_AINR_DUMP_REF == 0xC0084D02u, "MDR GET_AINR_DUMP_REF mismatch");
XRING_NPU_STATIC_ASSERT(XRING_NPU_IOC_MDR_GET_LOG_INFO == 0xC0184D03u, "MDR GET_LOG_INFO mismatch");
XRING_NPU_STATIC_ASSERT(XRING_NPU_IOC_OCM_ALLOC == 0xC0084F01u, "OCM_ALLOC mismatch");
XRING_NPU_STATIC_ASSERT(XRING_NPU_IOC_OCM_FREQ == 0xC0044F02u, "OCM_FREQ mismatch");
XRING_NPU_STATIC_ASSERT(XRING_NPU_IOC_DMA_HEAP_ALLOC == 0xC0184800u, "DMA_HEAP_IOCTL_ALLOC mismatch");
XRING_NPU_STATIC_ASSERT(XRING_NPU_IOC_DMA_BUF_SYNC == 0x40086200u, "DMA_BUF_IOCTL_SYNC mismatch");
XRING_NPU_STATIC_ASSERT(XRING_NPU_IOMMU_PROT_DEFAULT == 0x7u, "IOMMU default prot must be 0x7");

/* Confirm VIP-SRAM array sum == 10 MiB and VIP IOVA fits inside 4 GiB. */
XRING_NPU_STATIC_ASSERT((XRING_NPU_VIP_SRAM_CORE0_BYTES + XRING_NPU_VIP_SRAM_CORE1_BYTES +
                         XRING_NPU_VIP_SRAM_CORE2_BYTES + XRING_NPU_VIP_SRAM_CORE3_BYTES +
                         XRING_NPU_VIP_SRAM_CORE4_BYTES + XRING_NPU_VIP_SRAM_CORE5_BYTES) ==
                        XRING_NPU_VIP_SRAM_TOTAL_BYTES,
                        "VIP-SRAM core array must sum to 10 MiB");
XRING_NPU_STATIC_ASSERT(((uint64_t)XRING_NPU_VIP_IOVA_START + (uint64_t)XRING_NPU_VIP_IOVA_LEN) ==
                        UINT64_C(0x100000000),
                        "VIP IOVA window must terminate cleanly at 4 GiB");

#endif /* XRING_NPU_UAPI_H */
