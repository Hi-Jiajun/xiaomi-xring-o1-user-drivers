/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xrisp_cdi_uapi.h - Independent Linux/HarmonyOS ABI definitions for the
 * XRING O1 camera device manager ("xrisp-manager" V4L2 video node).
 *
 * Numeric ioctl codes, command enums, event types, topic IDs, and LP64
 * structure sizes/offsets are locked against the public kernel ABI and
 * verified OS4.0.5.0 literal pools via compile-time _Static_assert checks.
 */
#ifndef XRISP_CDI_UAPI_H
#define XRISP_CDI_UAPI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__GNUC__) || defined(__clang__)
#define XRISP_CDI_API __attribute__((visibility("default")))
#else
#define XRISP_CDI_API
#endif

/* Generic Linux asm-generic/ioctl.h encoding (LP64 aarch64 & x86_64). */
#define XRISP_IOC_NRBITS    8u
#define XRISP_IOC_TYPEBITS  8u
#define XRISP_IOC_SIZEBITS  14u
#define XRISP_IOC_NRSHIFT   0u
#define XRISP_IOC_TYPESHIFT (XRISP_IOC_NRSHIFT + XRISP_IOC_NRBITS)
#define XRISP_IOC_SIZESHIFT (XRISP_IOC_TYPESHIFT + XRISP_IOC_TYPEBITS)
#define XRISP_IOC_DIRSHIFT  (XRISP_IOC_SIZESHIFT + XRISP_IOC_SIZEBITS)
#define XRISP_IOC_WRITE     1u
#define XRISP_IOC_READ      2u
#define XRISP_IOWR(type, nr, sz)                                          \
    (((uint32_t)(XRISP_IOC_READ | XRISP_IOC_WRITE) << XRISP_IOC_DIRSHIFT) \
     | ((uint32_t)(type) << XRISP_IOC_TYPESHIFT)                          \
     | ((uint32_t)(nr) << XRISP_IOC_NRSHIFT)                              \
     | ((uint32_t)(sz) << XRISP_IOC_SIZESHIFT))

/* Media entity function type (MEDIA_ENT_F_OLD_BASE = 0x10000). */
#define XRISP_MEDIA_ENT_OLD_BASE   0x00010000u
#define XRISP_DEVICE_TYPE_BASE     (XRISP_MEDIA_ENT_OLD_BASE + 500u)
#define XRISP_VIDEO_DEVICE_TYPE    (XRISP_DEVICE_TYPE_BASE + 1u)
#define XRISP_VDEV_NAME            "xrisp-manager"

/* V4L2 private event types (V4L2_EVENT_PRIVATE_START = 0x08000000). */
#define XRISP_V4L2_EVENT_PRIV_BASE 0x08000000u
#define XRISP_EVT_FENCE_SYNC       (XRISP_V4L2_EVENT_PRIV_BASE + 1u)
#define XRISP_EVT_RING_CAMERA      (XRISP_V4L2_EVENT_PRIV_BASE + 2u)
#define XRISP_EVT_RING_SYSFS       (XRISP_V4L2_EVENT_PRIV_BASE + 3u)
#define XRISP_EVT_RING_CAMERA_RPC  (XRISP_V4L2_EVENT_PRIV_BASE + 4u)

/* V4L2 event IDs. */
#define XRISP_EVT_ID_FENCE_SYNC    0u
#define XRISP_EVT_ID_ISP_MSG       1u
#define XRISP_EVT_ID_ISP_WATCHDOG  2u
#define XRISP_EVT_ID_ISP_SYSFS     3u

/* Top-level ioctl envelope (16 bytes). */
typedef struct xrisp_abi_control_arg {
    uint32_t op_code;
    uint32_t size;
    uint64_t handle;
} xrisp_abi_control_arg_t;

#define XRISP_IOC_MAGIC          ((uint32_t)'X')
#define XRISP_IOC_BASE_NR        0x99u
#define XRISP_IOC_INIT           XRISP_IOWR(XRISP_IOC_MAGIC, XRISP_IOC_BASE_NR + 0u, 16u)
#define XRISP_IOC_FENCE          XRISP_IOWR(XRISP_IOC_MAGIC, XRISP_IOC_BASE_NR + 1u, 16u)
#define XRISP_IOC_CBM_BUF        XRISP_IOWR(XRISP_IOC_MAGIC, XRISP_IOC_BASE_NR + 2u, 16u)
#define XRISP_IOC_CAMERA_CMD     XRISP_IOWR(XRISP_IOC_MAGIC, XRISP_IOC_BASE_NR + 3u, 16u)
#define XRISP_IOC_CAM_TOF        XRISP_IOWR(XRISP_IOC_MAGIC, XRISP_IOC_BASE_NR + 4u, 16u)

/* Kernel IPCM transport bounds and topic identifiers. */
#define XRISP_MSG_BUF_BITMAP_WORDS 4u   /* 256 slot bits on LP64 */
#define XRISP_MSG_BUF_MAX_SLOTS    256u
#define XRISP_MSG_BUF_SLOT_SIZE    512u
#define XRISP_MSG_BUF_OS4_SHM_BYTES (32u + XRISP_MSG_BUF_MAX_SLOTS * XRISP_MSG_BUF_SLOT_SIZE) /* 0x20020 */
#define XRISP_RPMSG_BUF_MAXLEN     488u /* Kernel enforces strict len < 488 (max 487 B) */
#define XRISP_MBOX_BUF_MAXLEN      60u  /* Kernel uses mailbox when len < 60, else rpmsg */
#define XRISP_SENSOR_ID_MAX        5u
#define XRISP_SENSOR_SEQ_TYPE_MAX  15u
#define XRISP_POWER_SET_SIZE_MAX   320u
#define XRISP_POWER_DOMAIN_COUNT   5u

enum xrisp_abi_topic {
    XRISP_TOPIC_LOG            = 0x01u,
    XRISP_TOPIC_PPM            = 0x02u,
    XRISP_TOPIC_ISP_RPC_KERNEL = 0x03u,
    XRISP_TOPIC_ISP_RPC_HAL    = 0x04u,
    XRISP_TOPIC_ISP_RPC        = 0x05u,
    XRISP_TOPIC_MBOX_DEBUG     = 0x10u,
    XRISP_TOPIC_EDR            = 0x64u,
    XRISP_TOPIC_DRV            = 0x65u,
    XRISP_TOPIC_MAX            = 128u
};

/* Camera buffer access and attribute flags. */
#define XRISP_BUF_HW_RO            (1u << 0)
#define XRISP_BUF_HW_WO            (1u << 1)
#define XRISP_BUF_HW_RW            (1u << 2)
#define XRISP_BUF_USER_RO          (1u << 3)
#define XRISP_BUF_USER_WO          (1u << 4)
#define XRISP_BUF_USER_RW          (1u << 5)
#define XRISP_BUF_KERNEL_ACCESS    (1u << 6)
#define XRISP_BUF_HAL_UNCACHED     (1u << 7)
#define XRISP_BUF_SAFE_SHAREUSE    (1u << 8)
#define XRISP_BUF_SEC_PROTECT      (1u << 9)

/* Shared IOVA region geometry. */
#define XRISP_CBM_SHM_IOVA_BASE        0x40000000u
#define XRISP_CBM_SHM_IOVA_SIZE        0x40000000u
#define XRISP_CBM_SHM_REGION_NUM       18u
#define XRISP_CBM_REGION_64MB_SIZE     0x02e00000u
#define XRISP_CBM_REGION_128MB_SIZE    0x05000000u

/* Sub-commands for XRISP_IOC_CBM_BUF. */
enum xrisp_abi_cbm_op {
    XRISP_CBM_OP_ALLOC_MAP         = 0u,
    XRISP_CBM_OP_MAP               = 1u,
    XRISP_CBM_OP_RELEASE           = 2u,
    XRISP_CBM_OP_CPU_ACCESS_BEGIN  = 3u,
    XRISP_CBM_OP_CPU_ACCESS_END    = 4u,
    XRISP_CBM_OP_ALLOC_IOVA_REGION = 5u,
    XRISP_CBM_OP_FREE_IOVA_REGION  = 6u,
    XRISP_CBM_OP_MAX               = 7u
};

enum xrisp_abi_region_type {
    XRISP_REGION_TYPE_64MB  = 0u,
    XRISP_REGION_TYPE_128MB = 1u
};

/* Sub-commands for XRISP_IOC_CAMERA_CMD. */
enum xrisp_abi_cam_cmd {
    XRISP_CAM_CMD_INVALID                = 0u,
    XRISP_CAM_CMD_SENSOR_POWER_UP        = 1u,
    XRISP_CAM_CMD_SENSOR_POWER_DOWN      = 2u,
    XRISP_CAM_CMD_ISP_POWER_UP           = 3u,
    XRISP_CAM_CMD_ISP_POWER_DOWN         = 4u,
    XRISP_CAM_CMD_DVFS                   = 5u,
    XRISP_CAM_CMD_ISP_MSG_SEND           = 6u,
    XRISP_CAM_CMD_MSG_BUFFER_REGISTER    = 7u,
    XRISP_CAM_CMD_MSG_BUFFER_UNREGISTER  = 8u,
    XRISP_CAM_CMD_GET_TIMESTAMP          = 9u,
    XRISP_CAM_CMD_FLASH                  = 10u,
    XRISP_CAM_CMD_GET_OCM_BUF            = 11u,
    XRISP_CAM_CMD_PUT_OCM_BUF            = 12u,
    XRISP_CAM_CMD_OCM_LINK               = 13u,
    XRISP_CAM_CMD_OCM_UNLINK             = 14u,
    XRISP_CAM_CMD_ISP_RPC_SEND           = 15u,
    XRISP_CAM_CMD_MSG_BUFFER_IDX_RELEASE = 16u,
    XRISP_CAM_CMD_MAX                    = 17u
};

/* ISP power domains and boot scenes (XRISP_BOOT_NORMAL loads odm/firmware/isp_firmware). */
enum xrisp_abi_power_domain {
    XRISP_PD_FE_CORE_0 = 0u,
    XRISP_PD_FE_CORE_1 = 1u,
    XRISP_PD_FE_CORE_2 = 2u,
    XRISP_PD_BE        = 3u,
    XRISP_PD_PE        = 4u
};

enum xrisp_abi_boot_scene {
    XRISP_BOOT_NORMAL     = 0u,
    XRISP_BOOT_SAFE_FACE  = 1u,
    XRISP_BOOT_SAFE_AON   = 2u,
    XRISP_BOOT_SHAKE      = 3u,
    XRISP_BOOT_NSAFE_FACE = 4u,
    XRISP_BOOT_SCENE_MAX  = 5u
};

/* Sub-commands for XRISP_IOC_FENCE. */
enum xrisp_abi_fence_op {
    XRISP_FENCE_OP_CREATE     = 1u,
    XRISP_FENCE_OP_DESTROY    = 2u,
    XRISP_FENCE_OP_REGISTER   = 3u,
    XRISP_FENCE_OP_DEREGISTER = 4u,
    XRISP_FENCE_OP_SIGNAL     = 5u
};

/* LP64 ioctl payload structures (verified against kernel ABI and OS4 literal pool). */
typedef struct xrisp_abi_buf_desc {
    uint64_t buf_handle;
    int32_t  fd;
    uint32_t pad0;
    uint64_t hwaddr;
} xrisp_abi_buf_desc_t;

typedef struct xrisp_abi_buf_region {
    uint32_t region_type;
    uint32_t region;
} xrisp_abi_buf_region_t;

typedef struct xrisp_abi_buf_req {
    uint32_t             buf_region;
    uint32_t             size;
    uint32_t             flags;
    uint32_t             pad0;
    xrisp_abi_buf_desc_t desc;
} xrisp_abi_buf_req_t;

typedef struct xrisp_abi_buf_map {
    int32_t              fd;
    uint32_t             buf_region;
    uint32_t             flags;
    uint32_t             pad0;
    xrisp_abi_buf_desc_t desc;
} xrisp_abi_buf_map_t;

typedef struct xrisp_abi_buf_cache {
    uint64_t buf_handle;
    uint32_t is_partial;
    uint32_t offset;
    uint32_t size;
    uint32_t pad0;
} xrisp_abi_buf_cache_t;

typedef struct xrisp_abi_buf_release {
    uint64_t buf_handle;
} xrisp_abi_buf_release_t;

typedef struct xrisp_abi_power_up {
    uint32_t scene;
    uint8_t  domain[XRISP_POWER_DOMAIN_COUNT];
    uint8_t  pad0[3];
} xrisp_abi_power_up_t;

typedef struct xrisp_abi_power_down {
    uint8_t direct_powerdown;
    uint8_t domain[XRISP_POWER_DOMAIN_COUNT];
} xrisp_abi_power_down_t;

typedef struct xrisp_abi_dvfs {
    uint8_t dvfs_set;
} xrisp_abi_dvfs_t;

typedef struct xrisp_abi_msg_buf_reg {
    uint64_t buf_handle;
} xrisp_abi_msg_buf_reg_t;

typedef struct xrisp_abi_buf_idx_release {
    uint32_t idx;
} xrisp_abi_buf_idx_release_t;

typedef struct xrisp_abi_msg_send {
    uint64_t msg_id;
    uint32_t size;
    uint32_t pad0;
    uint64_t buffer_ptr;
} xrisp_abi_msg_send_t;

typedef struct xrisp_abi_timestamp {
    uint64_t time_ns;
} xrisp_abi_timestamp_t;

typedef struct xrisp_abi_ocm_buf_info {
    int32_t  fd;
    uint32_t pad0;
    uint64_t hwaddr;
    uint32_t size;
    uint32_t pad1;
} xrisp_abi_ocm_buf_info_t;

typedef struct xrisp_abi_fence_event_head {
    uint32_t fence_id;
    uint32_t status;
    uint32_t event_cause;
    uint32_t pad0;
    uint64_t payload_data[2];
} xrisp_abi_fence_event_head_t;

enum xrisp_abi_power_seq_type {
    XRISP_SEQ_DVDD         = 0u,
    XRISP_SEQ_AVDD         = 1u,
    XRISP_SEQ_BOB1         = 2u,
    XRISP_SEQ_AF           = 3u,
    XRISP_SEQ_OIS          = 4u,
    XRISP_SEQ_CAMIO        = 5u,
    XRISP_SEQ_BOB2         = 6u,
    XRISP_SEQ_CLK_VDD      = 7u,
    XRISP_SEQ_RESET        = 8u,
    XRISP_SEQ_MCLK         = 9u,
    XRISP_SEQ_STANDBY      = 10u,
    XRISP_SEQ_VAF_PWDM     = 11u,
    XRISP_SEQ_APERT        = 12u,
    XRISP_SEQ_CUSTOM_GPIO1 = 13u,
    XRISP_SEQ_CUSTOM_GPIO2 = 14u,
    XRISP_SEQ_TYPE_MAX     = 15u
};

enum xrisp_abi_cam_power_type {
    XRISP_POWER_TYPE_SENSOR = 0u,
    XRISP_POWER_TYPE_AF     = 1u,
    XRISP_POWER_TYPE_OIS    = 2u,
    XRISP_POWER_TYPE_EEPROM = 3u,
    XRISP_POWER_TYPE_APERT  = 4u,
    XRISP_POWER_TYPE_MAX    = 5u
};

typedef struct xrisp_abi_sensor_power_setting {
    uint8_t  power_seq_type;
    uint8_t  pad0;
    uint16_t delay_ms;
    uint32_t pad1;
    uint64_t power_seq_value;
} xrisp_abi_sensor_power_setting_t;

typedef struct xrisp_abi_sensor_power_ctrl {
    uint8_t  sensor_id;
    uint8_t  count;
    uint8_t  ois_delay;
    uint8_t  need_parklens;
    uint8_t  aon_boot_scene;
    uint8_t  is_probe_event;
    uint16_t pad0;
    uint32_t power_type;
    uint32_t pad1;
} xrisp_abi_sensor_power_ctrl_t;

typedef struct xrisp_abi_msg_bitmap {
    uint64_t bitmap[XRISP_MSG_BUF_BITMAP_WORDS];
} xrisp_abi_msg_bitmap_t;

typedef struct xrisp_abi_msg_slot {
    uint8_t data[XRISP_MSG_BUF_SLOT_SIZE];
} xrisp_abi_msg_slot_t;

/* Kernel /dev/edr_device event & MDR exception ABI (verified against xrisp_common.h / xrisp_mdr.h / OS4 edr_read). */
#define XRISP_EDR_DEV_PATH              "/dev/edr_device"
#define XRISP_EDR_LOGPATH_LEN           24u
#define XRISP_EDR_EVENT_OS2_SIZE        56u /* Legacy OS2 struct edr_event (no list_head) */
#define XRISP_EDR_EVENT_OS4_SIZE        72u /* OS4 & #213 OSS struct edr_event (+16B list_head) */

enum xrisp_abi_edr_type {
    XRISP_EDR_FW_PANIC       = 0u,
    XRISP_EDR_FW_WDT_HANG    = 1u,
    XRISP_EDR_FW_TIMER_HANG  = 2u,
    XRISP_EDR_MIPI           = 3u,
    XRISP_EDR_FE_ROUTER      = 4u,
    XRISP_EDR_FE0            = 5u,
    XRISP_EDR_FE1            = 6u,
    XRISP_EDR_FE2            = 7u,
    XRISP_EDR_BE             = 8u,
    XRISP_EDR_PE             = 9u,
    XRISP_EDR_CVE            = 10u,
    XRISP_EDR_POWER          = 11u,
    XRISP_EDR_MCU            = 12u,
    XRISP_EDR_MAILBOX        = 13u,
    XRISP_EDR_IPC            = 14u,
    XRISP_EDR_MEM            = 15u,
    XRISP_EDR_I2C            = 16u,
    XRISP_EDR_I3C            = 17u,
    XRISP_EDR_OIS            = 18u,
    XRISP_EDR_CIS            = 19u,
    XRISP_EDR_EEPROM         = 20u,
    XRISP_EDR_ACTUATOR          = 21u,
    XRISP_EDR_MAIN_TYPE_MAX     = 32u,
    XRISP_EDR_RAW_FW_WDT_HANG   = 0xf1u, /* xrisp_wdt.c:71 raw type on WDT_STAGE_KICK0 */
    XRISP_EDR_RAW_FW_TIMER_HANG = 0xf2u  /* xrisp_wdt.c raw timer hang type */
};

enum xrisp_abi_edr_subtype {
    XRISP_EDR_SUB_CAM_PROBE_ERROR         = 91u,
    XRISP_EDR_SUB_CAM_INIT_ERROR          = 92u,
    XRISP_EDR_SUB_FW_BOOT_ERROR           = 94u,
    XRISP_EDR_SUB_BUF_ALLOC_MAP_ERROR     = 95u,
    XRISP_EDR_SUB_BUF_MAP_ERROR           = 96u,
    XRISP_EDR_SUB_IOVA_REGION_ALLOC_ERROR = 97u,
    XRISP_EDR_SUB_SENSOR_POWER_UP_ERROR   = 98u,
    XRISP_EDR_SUB_CAM_COMM_ERROR          = 99u
};

#define XRISP_MODID_ISP_FW_PANIC               0x81fffd01u
#define XRISP_MODID_ISP_FW_WDT_HANG            0x81fffd02u
#define XRISP_MODID_ISP_FW_TIMER_HANG          0x81fffd03u
#define XRISP_MODID_ISP_I2C_ERROR              0x81fffd33u
#define XRISP_MODID_ISP_I3C_ERROR              0x81fffd34u
#define XRISP_MODID_ISP_OIS_CAM_PROBE_ERROR    0x81fffd35u
#define XRISP_MODID_ISP_OIS_CAM_INIT_ERROR     0x81fffd36u
#define XRISP_MODID_ISP_CIS_CAM_PROBE_ERROR    0x81fffd37u
#define XRISP_MODID_ISP_EEPROM_CAM_PROBE_ERROR 0x81fffd38u

typedef struct xrisp_abi_edr_event {
    uint16_t type;
    uint16_t sub_type;
    uint32_t log_info;
    uint64_t timestamp;
    uint8_t  reset;
    uint8_t  pad0[7];
    uint64_t frame_id;
    char     logpath[XRISP_EDR_LOGPATH_LEN];
} xrisp_abi_edr_event_t;

/* OS4 & #213 OSS kernel struct edr_event includes a trailing 16B struct list_head. */
typedef struct xrisp_abi_edr_event_os4 {
    xrisp_abi_edr_event_t head;
    uint64_t              list_raw[2];
} xrisp_abi_edr_event_os4_t;

/* Compile-time ABI layout locks (exact LP64 sizes and ioctl numbers). */
#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(sizeof(xrisp_abi_control_arg_t) == 16u, "xrisp_abi_control_arg size");
_Static_assert(offsetof(xrisp_abi_control_arg_t, size) == 4u, "control_arg.size offset");
_Static_assert(offsetof(xrisp_abi_control_arg_t, handle) == 8u, "control_arg.handle offset");
_Static_assert(XRISP_IOC_INIT == 0xc0105899u, "XRING_INIT numeric ABI");
_Static_assert(XRISP_IOC_FENCE == 0xc010589au, "XRING_FENCE numeric ABI");
_Static_assert(XRISP_IOC_CBM_BUF == 0xc010589bu, "XRING_IOC_CBM_BUF numeric ABI");
_Static_assert(XRISP_IOC_CAMERA_CMD == 0xc010589cu, "XRING_IOC_CAMERA_CMD numeric ABI");
_Static_assert(XRISP_IOC_CAM_TOF == 0xc010589du, "XRING_IOCTL_CAM_TOF numeric ABI");
_Static_assert(sizeof(xrisp_abi_buf_desc_t) == 24u, "buf_desc size");
_Static_assert(offsetof(xrisp_abi_buf_desc_t, fd) == 8u, "buf_desc.fd offset");
_Static_assert(offsetof(xrisp_abi_buf_desc_t, hwaddr) == 16u, "buf_desc.hwaddr offset");
_Static_assert(sizeof(xrisp_abi_buf_region_t) == 8u, "buf_region size");
_Static_assert(offsetof(xrisp_abi_buf_region_t, region) == 4u, "buf_region.region offset");
_Static_assert(sizeof(xrisp_abi_buf_req_t) == 40u, "buf_req size");
_Static_assert(offsetof(xrisp_abi_buf_req_t, size) == 4u, "buf_req.size offset");
_Static_assert(offsetof(xrisp_abi_buf_req_t, flags) == 8u, "buf_req.flags offset");
_Static_assert(offsetof(xrisp_abi_buf_req_t, desc) == 16u, "buf_req.desc offset");
_Static_assert(sizeof(xrisp_abi_buf_map_t) == 40u, "buf_map size");
_Static_assert(offsetof(xrisp_abi_buf_map_t, buf_region) == 4u, "buf_map.buf_region offset");
_Static_assert(offsetof(xrisp_abi_buf_map_t, flags) == 8u, "buf_map.flags offset");
_Static_assert(offsetof(xrisp_abi_buf_map_t, desc) == 16u, "buf_map.desc offset");
_Static_assert(sizeof(xrisp_abi_buf_cache_t) == 24u, "buf_cache size");
_Static_assert(offsetof(xrisp_abi_buf_cache_t, is_partial) == 8u, "buf_cache.is_partial offset");
_Static_assert(offsetof(xrisp_abi_buf_cache_t, offset) == 12u, "buf_cache.offset offset");
_Static_assert(offsetof(xrisp_abi_buf_cache_t, size) == 16u, "buf_cache.size offset");
_Static_assert(sizeof(xrisp_abi_buf_release_t) == 8u, "buf_release size");
_Static_assert(sizeof(xrisp_abi_power_up_t) == 12u, "power_up size");
_Static_assert(offsetof(xrisp_abi_power_up_t, domain) == 4u, "power_up.domain offset");
_Static_assert(sizeof(xrisp_abi_power_down_t) == 6u, "power_down size");
_Static_assert(offsetof(xrisp_abi_power_down_t, domain) == 1u, "power_down.domain offset");
_Static_assert(sizeof(xrisp_abi_dvfs_t) == 1u, "dvfs size");
_Static_assert(sizeof(xrisp_abi_msg_buf_reg_t) == 8u, "msg_buf_reg size");
_Static_assert(sizeof(xrisp_abi_buf_idx_release_t) == 4u, "buf_idx_release size");
_Static_assert(sizeof(xrisp_abi_msg_send_t) == 24u, "msg_send size");
_Static_assert(offsetof(xrisp_abi_msg_send_t, size) == 8u, "msg_send.size offset");
_Static_assert(offsetof(xrisp_abi_msg_send_t, buffer_ptr) == 16u, "msg_send.buffer_ptr offset");
_Static_assert(sizeof(xrisp_abi_timestamp_t) == 8u, "timestamp size");
_Static_assert(sizeof(xrisp_abi_ocm_buf_info_t) == 24u, "ocm_buf_info size");
_Static_assert(offsetof(xrisp_abi_ocm_buf_info_t, hwaddr) == 8u, "ocm_buf_info.hwaddr offset");
_Static_assert(offsetof(xrisp_abi_ocm_buf_info_t, size) == 16u, "ocm_buf_info.size offset");
_Static_assert(sizeof(xrisp_abi_fence_event_head_t) == 32u, "fence_event_head size");
_Static_assert(offsetof(xrisp_abi_fence_event_head_t, payload_data) == 16u, "fence_event_head.payload offset");
_Static_assert(sizeof(xrisp_abi_sensor_power_setting_t) == 16u, "sensor_power_setting size");
_Static_assert(offsetof(xrisp_abi_sensor_power_setting_t, power_seq_type) == 0u, "sensor_power_setting.type offset");
_Static_assert(offsetof(xrisp_abi_sensor_power_setting_t, delay_ms) == 2u, "sensor_power_setting.delay_ms offset");
_Static_assert(offsetof(xrisp_abi_sensor_power_setting_t, power_seq_value) == 8u, "sensor_power_setting.value offset");
_Static_assert(sizeof(xrisp_abi_sensor_power_ctrl_t) == 16u, "sensor_power_ctrl size");
_Static_assert(offsetof(xrisp_abi_sensor_power_ctrl_t, sensor_id) == 0u, "sensor_power_ctrl.sensor_id offset");
_Static_assert(offsetof(xrisp_abi_sensor_power_ctrl_t, count) == 1u, "sensor_power_ctrl.count offset");
_Static_assert(offsetof(xrisp_abi_sensor_power_ctrl_t, ois_delay) == 2u, "sensor_power_ctrl.ois_delay offset");
_Static_assert(offsetof(xrisp_abi_sensor_power_ctrl_t, need_parklens) == 3u, "sensor_power_ctrl.need_parklens offset");
_Static_assert(offsetof(xrisp_abi_sensor_power_ctrl_t, aon_boot_scene) == 4u, "sensor_power_ctrl.aon_boot_scene offset");
_Static_assert(offsetof(xrisp_abi_sensor_power_ctrl_t, is_probe_event) == 5u, "sensor_power_ctrl.is_probe_event offset");
_Static_assert(offsetof(xrisp_abi_sensor_power_ctrl_t, power_type) == 8u, "sensor_power_ctrl.power_type offset");
_Static_assert(XRISP_SEQ_TYPE_MAX == XRISP_SENSOR_SEQ_TYPE_MAX, "sensor seq type max");
_Static_assert(sizeof(xrisp_abi_sensor_power_ctrl_t)
                   + (size_t)XRISP_SENSOR_SEQ_TYPE_MAX * sizeof(xrisp_abi_sensor_power_setting_t)
                   <= XRISP_POWER_SET_SIZE_MAX,
               "max sensor power ioctl payload <= POWER_SET_SIZE_MAX (320)");
_Static_assert(sizeof(xrisp_abi_msg_bitmap_t) == 32u, "msg_bitmap size");
_Static_assert(sizeof(xrisp_abi_msg_slot_t) == 512u, "msg_slot size");
_Static_assert(XRISP_MSG_BUF_OS4_SHM_BYTES == 0x20020u, "OS4 RX ring shm size");
_Static_assert(sizeof(xrisp_abi_edr_event_t) == XRISP_EDR_EVENT_OS2_SIZE, "edr_event LP64 OS2 size");
_Static_assert(sizeof(xrisp_abi_edr_event_os4_t) == XRISP_EDR_EVENT_OS4_SIZE, "edr_event LP64 OS4 size");
_Static_assert(offsetof(xrisp_abi_edr_event_t, timestamp) == 8u, "edr_event.timestamp offset");
_Static_assert(offsetof(xrisp_abi_edr_event_t, reset) == 16u, "edr_event.reset offset");
_Static_assert(offsetof(xrisp_abi_edr_event_t, frame_id) == 24u, "edr_event.frame_id offset");
_Static_assert(offsetof(xrisp_abi_edr_event_t, logpath) == 32u, "edr_event.logpath offset");
#endif

#ifdef __cplusplus
}
#endif

#endif /* XRISP_CDI_UAPI_H */
