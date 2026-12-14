/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_npu_runtime.h - Thread-safe XRING O1 VIP9000 NanoQI MP6 userspace
 * session, injectable device/sysfs/clock backend, zero-copy DMA-BUF/OCM
 * slot manager, W/W & R/W overlap hazard detector, execution queue state
 * machine, devfreq QoS voter, and guaranteed idle power/wakelock release.
 */
#ifndef XRING_NPU_RUNTIME_H
#define XRING_NPU_RUNTIME_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "xring_npu_nbg.h"
#include "xring_npu_uapi.h"
#include "xring_npu_vip_linker.h"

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

#define XRING_NPU_MAX_BUF_SLOTS        64u
#define XRING_NPU_MAX_MODELS           16u
#define XRING_NPU_MAX_JOBS             64u
#define XRING_NPU_MAX_BIND_TENSORS     64u
#define XRING_NPU_PATH_MAX             256u

enum xring_npu_perf_level {
    XRING_NPU_PERF_IDLE     = 0u, /* 0 Hz (release vote) */
    XRING_NPU_PERF_LOW      = 1u, /* 177 MHz */
    XRING_NPU_PERF_BALANCED = 2u, /* 538 MHz */
    XRING_NPU_PERF_HIGH     = 3u, /* 855 MHz */
    XRING_NPU_PERF_MAX      = 4u  /* 1200 MHz */
};

enum xring_npu_job_state {
    XRING_NPU_JOB_EMPTY     = 0u,
    XRING_NPU_JOB_QUEUED    = 1u,
    XRING_NPU_JOB_RUNNING   = 2u,
    XRING_NPU_JOB_COMPLETED = 3u,
    XRING_NPU_JOB_CANCELLED = 4u,
    XRING_NPU_JOB_FAILED    = 5u
};

enum xring_npu_cancel_state {
    XRING_NPU_CANCEL_NONE             = 0u,
    XRING_NPU_CANCEL_REQUESTED        = 1u,
    XRING_NPU_CANCEL_SENDING          = 2u,
    XRING_NPU_CANCEL_CONFIRMED        = 3u,
    XRING_NPU_CANCEL_FAILED_RETRYABLE = 4u
};

/* Injectable low-level OS backend (POSIX default or virtual mock backend). */
struct xring_npu_dev_ops {
    void    *user_ctx;
    int      (*open_fn)(void *ctx, const char *path, int flags);
    int      (*close_fn)(void *ctx, int fd);
    int      (*ioctl_fn)(void *ctx, int fd, uint32_t req, void *arg);
    int64_t  (*read_fn)(void *ctx, int fd, void *buf, size_t len);
    int64_t  (*write_fn)(void *ctx, int fd, const void *buf, size_t len);
    uint64_t (*now_ms_fn)(void *ctx);
    void     (*sleep_us_fn)(void *ctx, uint32_t us);
    void    *(*mmap_fn)(void *ctx, int fd, size_t len);
    int      (*munmap_fn)(void *ctx, void *addr, size_t len);
    int      (*backing_id_fn)(void *ctx, int fd, uint64_t *out_dev, uint64_t *out_ino);
};

#define XRING_NPU_MOCK_MAX_RPMSG_STREAMS 16u
#define XRING_NPU_MOCK_MAX_DMABUFS       64u

/* Built-in deterministic virtual /dev/hpc-* backend state for L1/L3 testing. */
struct xring_npu_mock_mapping {
    bool     active;
    int32_t  fd;
    uint32_t size;
    uint32_t type;
    int32_t  idr;
    uint32_t vip_da;
    uint32_t mcu_da;
    bool     flag4k;
};

struct xring_npu_mock_rpmsg_ep {
    bool     active;
    bool     fd_closed_flag;
    bool     has_rx;
    uint8_t  pad0;
    int32_t  fd;
    uint32_t rx_len;
    uint8_t  rx_buf[64];
};

struct xring_npu_mock_dmabuf {
    bool     active;
    int32_t  fd;
    uint32_t size;
    uint32_t sync_start_cnt;
    uint32_t sync_end_cnt;
    uint32_t sync_end_mapped_cnt;
    uint32_t last_sync_flags;
    uint64_t backing_id;
    void    *backing;
};

struct xring_npu_mock_dev {
    pthread_mutex_t                lock;
    bool                           initialized;
    bool                           cdev_open;
    bool                           rpmsg_open;
    bool                           heap_open;
    bool                           ocm_open;
    bool                           qos_min_open;
    bool                           qos_max_open;
    bool                           dma_heap_open;
    bool                           powered_on;
    bool                           rpmsg_fd_closed_flag;
    bool                           inject_boot_fail;
    bool                           inject_map_fail;
    bool                           inject_unmap_fail;
    bool                           inject_rpmsg_io_fail;
    bool                           inject_cancel_on_close;
    bool                           inject_heap_exhaust;
    bool                           inject_stream_open_fail;
    bool                           inject_rx_bad_cmd;
    bool                           inject_rx_bad_msg_id;
    bool                           inject_rx_bad_pid;
    bool                           inject_zero_ids;
    bool                           inject_44b_err_reply;
    bool                           inject_nuttx_timespec;
    uint32_t                       inject_sync_fail_flags;
    int32_t                        inject_sync_fail_fd;
    uint32_t                       inject_sync_fail_countdown;
    uint64_t                       next_dmabuf_backing_id;
    uint32_t                       rpmsg_open_enodev_count;
    int32_t                        inject_fw_status;
    uint32_t                       inject_fw_status_cmd;
    uint32_t                       inject_rx_trunc_len;
    uint32_t                       inject_rx_fault_cmd;
    uint32_t                       inject_rpmsg_fail_cmd;
    uint32_t                       inject_short_write_cmd;
    int32_t                        temp_mc;
    int32_t                        next_idr;
    int32_t                        next_ocm_fd;
    uint32_t                       next_vip_da;
    uint32_t                       next_mcu_da;
    uint32_t                       next_stream_id;
    uint32_t                       next_task_id;
    uint32_t                       active_stream_ids[XRING_NPU_MOCK_MAX_RPMSG_STREAMS];
    uint32_t                       active_task_ids[XRING_NPU_MOCK_MAX_RPMSG_STREAMS];
    uint32_t                       active_task_ntd_va[XRING_NPU_MOCK_MAX_RPMSG_STREAMS];
    uint32_t                       active_task_ntd_len[XRING_NPU_MOCK_MAX_RPMSG_STREAMS];
    bool                           active_stream_used[XRING_NPU_MOCK_MAX_RPMSG_STREAMS];
    bool                           active_task_used[XRING_NPU_MOCK_MAX_RPMSG_STREAMS];
    uint32_t                       voted_min_hz;
    uint32_t                       voted_max_hz;
    uint32_t                       ocm_used_bytes;
    uint32_t                       ocm_clk_rate;
    uint32_t                       ocm_idr_mask;
    uint64_t                       clock_ms;
    uint64_t                       boot_count;
    uint64_t                       shutdown_count;
    uint64_t                       ioctl_count;
    uint64_t                       illegal_ioctl_count;
    uint64_t                       rpmsg_tx_count;
    uint64_t                       rpmsg_rx_count;
    uint64_t                       cancel_msg_count;
    uint64_t                       open_fd_count;
    uint64_t                       create_stream_count;
    uint64_t                       submit_task_count;
    uint64_t                       launch_task_count;
    uint64_t                       cancel_task_count;
    uint64_t                       exit_stream_count;
    uint64_t                       set_power_mode_count;
    uint64_t                       release_freq_count;
    uint64_t                       release_all_count;
    uint64_t                       dmabuf_alloc_count;
    uint64_t                       dmabuf_sync_start_count;
    uint64_t                       dmabuf_sync_end_count;
    uint32_t                       last_rpmsg_cmd;
    uint32_t                       last_rpmsg_msg_id;
    uint32_t                       last_stream_id;
    uint32_t                       last_task_id;
    uint32_t                       last_ntd_mcu_va;
    uint32_t                       last_ntd_len;
    uint32_t                       last_patchio_va;
    uint32_t                       last_patchio_len;
    uint32_t                       last_power_mode;
    uint32_t                       last_rel_ddr_freq;
    uint32_t                       last_rel_npu_freq;
    uint32_t                       last_submit_npu_freq;
    uint32_t                       last_launch_npu_freq;
    struct xring_npu_mock_rpmsg_ep ctrl_ep;
    struct xring_npu_mock_rpmsg_ep stream_eps[XRING_NPU_MOCK_MAX_RPMSG_STREAMS];
    struct xring_npu_mock_mapping  maps[XRING_NPU_MAX_BUF_SLOTS];
    struct xring_npu_mock_dmabuf   dmabufs[XRING_NPU_MOCK_MAX_DMABUFS];
};

XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_dev_ops) <= 256u,
                        "xring_npu_dev_ops must fit ctypes 256 B buffer");
XRING_NPU_STATIC_ASSERT(sizeof(struct xring_npu_mock_dev) <= 8192u,
                        "xring_npu_mock_dev must fit ctypes 8192 B buffer");

/* Session initialization options. */
struct xring_npu_session_cfg {
    const struct xring_npu_dev_ops *ops;               /* NULL -> real POSIX backend */
    const char                     *dev_root;          /* NULL -> "/dev" */
    const char                     *sysfs_devfreq_dir; /* NULL -> optional sysfs query */
    uint32_t                        rpmsg_retry_max;   /* 0 -> XRING_NPU_RPMSG_OPEN_RETRY_MAX */
    uint32_t                        rpmsg_retry_delay_us; /* 0 -> default (0 for mock) */
    uint32_t                        idle_grace_ms;     /* 0 -> XRING_NPU_IDLE_GRACE_DEFAULT_MS */
    uint32_t                        vip_sram_limit_bytes; /* 0 -> 10 MiB */
};

/* Mapped DMA-BUF or OCM slot descriptor returned to callers. */
struct xring_npu_buf_info {
    uint32_t handle;
    int32_t  fd;
    uint32_t size;
    uint32_t buf_type;      /* XRING_NPU_HPC_MEM_BUF_DMA or _OCM */
    uint32_t map_flags;     /* XRING_NPU_MAP_FLAG_* */
    uint32_t iommu_prot;    /* XRING_NPU_IOMMU_* */
    bool     guard_4k;
    int32_t  heap_idr;
    uint32_t vip_da;
    int32_t  vip_sid;
    int32_t  vip_ssid;
    uint32_t mcu_da;
    int32_t  mcu_sid;
    int32_t  mcu_ssid;
    uint32_t refcount;
};

/* Single tensor binding slice inside a mapped buffer slot. */
struct xring_npu_tensor_binding {
    uint32_t buf_handle;
    uint32_t offset;
    uint32_t length;
};

/* Execution submission request. */
struct xring_npu_submit_req {
    uint32_t                               model_handle;
    enum xring_npu_perf_level              perf_level;
    uint32_t                               priority;     /* 0..3 */
    uint32_t                               num_inputs;
    uint32_t                               num_outputs;
    const struct xring_npu_tensor_binding *inputs;
    const struct xring_npu_tensor_binding *outputs;
};

/* Execution result snapshot. */
struct xring_npu_job_info {
    uint32_t                 job_id;
    uint32_t                 model_handle;
    enum xring_npu_job_state state;
    int32_t                  status_err;
    uint32_t                 rpmsg_msg_id;
    uint32_t                 voted_freq_hz;
    uint32_t                 num_inputs;
    uint32_t                 num_outputs;
    uint64_t                 total_in_bytes;
    uint64_t                 total_out_bytes;
    uint64_t                 submit_ms;
    uint64_t                 complete_ms;
    uint32_t                 stream_id;
    uint32_t                 task_id;
    int32_t                  fw_status;
    uint64_t                    ts_recv;
    uint64_t                    ts_fw;
    uint64_t                    ts_hw;
    uint64_t                    hw_time_us;
    enum xring_npu_cancel_state cancel_state;
    int32_t                     cancel_err;
    int32_t                     cleanup_err;
    bool                        hw_submitted;
};

/* Allocated DMA-BUF handle + CPU mmap view (/dev/dma_heap/system). */
struct xring_npu_dmabuf {
    int32_t  fd;
    uint32_t size;    /* page-aligned allocated size in bytes */
    void    *cpu_ptr; /* PROT_READ|PROT_WRITE MAP_SHARED view */
};

/* NTD / PatchIO host-side serialization descriptors. */
#define XRING_NPU_NTD_MAX_NETWORKS     16u
#define XRING_NPU_NTD_MAX_CMD_BUFS     64u
#define XRING_NPU_NTD_MAX_SUBTASKS     64u
#define XRING_NPU_NTD_MAX_IOPATCHES    128u
#define XRING_NPU_NTD_MAX_PATCH_ITEMS  1024u
#define XRING_NPU_NTD_MAX_SERIAL_BYTES (4u * 1024u * 1024u)

struct xring_npu_cmd_desc_spec {
    uint32_t       id_or_addr;
    uint32_t       physical_vip_da;
    uint32_t       size;
    uint32_t       patch_cnt;
    uint32_t       patch16_mcu_va;  /* used directly when patch_bytes == NULL */
    const uint8_t *patch_bytes;     /* optional inline patch bytes relocated to mcu_va */
    uint32_t       patch_bytes_len;
};

struct xring_npu_iopatch_spec {
    uint32_t        type;         /* XRING_NPU_IOPATCH_TYPE_INPUT (3) or _OUTPUT (4) */
    uint32_t        index;        /* tensor index */
    uint32_t        size_align64; /* (tensor_raw_bytes + 63u) & ~63u */
    uint32_t        count;        /* patch item count K */
    const uint32_t *offsets;      /* uint32_t[K]: target 32-bit word mcu_va in cmd buf */
    const uint32_t *src_offsets;  /* uint32_t[K]: byte offset inside tensor DMA-BUF */
    const uint32_t *transformed;  /* uint32_t[K]: 0=32-bit direct, 1=64B bfxil >> 6 */
};

struct xring_npu_subtask_spec {
    struct xring_npu_cmd_desc_spec       cmd_desc[3];
    uint32_t                             flags;
    uint32_t                             io_patch_count;
    const struct xring_npu_iopatch_spec *io_patches;
};

struct xring_npu_ntd_cmd_para_spec {
    uint32_t        num;
    const uint32_t *mcu_vas;
    const uint32_t *sizes;
    const int32_t  *mcu_sids;
    const int32_t  *mcu_ssids;
    const int32_t  *npu_sids;
    const int32_t  *npu_ssids;
};

struct xring_npu_vtd_spec {
    uint32_t                             core_id[XRING_NPU_CORE_COUNT];
    uint32_t                             core_count;
    uint32_t                             vip_sram_size;
    uint32_t                             priority;
    uint32_t                             timeout;
    uint32_t                             task_type;
    uint32_t                             cycle;
    uint32_t                             fps;
    uint32_t                             bw;
    struct xring_npu_cmd_desc_spec       cmd_desc[3];
    uint32_t                             subtask_count;
    const struct xring_npu_subtask_spec *subtasks;
};

struct xring_npu_ntd_spec {
    uint32_t                                  work_mode;
    uint32_t                                  priority;
    uint32_t                                  debug;
    uint32_t                                  profiling;
    uint32_t                                  network_num;
    uint32_t                                  set_core;
    const struct xring_npu_ntd_cmd_para_spec *cmd_paras; /* array[network_num] */
    const struct xring_npu_vtd_spec          *vtds;      /* array[network_num] */
};

struct xring_npu_patchio_net {
    uint32_t        in_cnt;
    const uint32_t *in_vip_da;
    uint32_t        out_cnt;
    const uint32_t *out_vip_da;
};

struct xring_npu_hw_io_slice {
    const uint8_t *in_data;
    size_t         in_len;
};

struct xring_npu_hw_out_slice {
    uint8_t *out_data;
    size_t   out_len;
};

struct xring_npu_hw_exec_req {
    const struct xring_npu_nbg_info     *nbg_info;
    const uint8_t                       *cmd_bundle;
    size_t                               cmd_bundle_len;
    enum xring_npu_perf_level            perf_level;
    uint32_t                             priority;
    uint32_t                             ddr_freq;
    uint32_t                             num_inputs;
    uint32_t                             num_outputs;
    const struct xring_npu_hw_io_slice  *inputs;
    const struct xring_npu_hw_out_slice *outputs;
};

/* Direct bare VPMN .nb hardware execution request (auto-links via independent VIP9000 linker). */
struct xring_npu_hw_nbg_exec_req {
    const uint8_t                        *nbg_buf;
    size_t                                nbg_len;
    const struct xring_npu_vip_link_opts *link_opts; /* NULL -> XRING O1 default */
    enum xring_npu_perf_level             perf_level;
    uint32_t                              priority;
    uint32_t                              ddr_freq;
    uint32_t                              num_inputs;
    uint32_t                              num_outputs;
    const struct xring_npu_hw_io_slice   *inputs;
    const struct xring_npu_hw_out_slice  *outputs;
};

struct xring_npu_hw_exec_result {
    uint32_t stream_id;
    uint32_t task_id;
    int32_t  fw_status;
    uint32_t voted_freq_hz;
    uint32_t ntd_mcu_va;
    uint32_t ntd_len;
    uint32_t patchio_mcu_va;
    uint32_t patchio_len;
    uint64_t ts_recv;
    uint64_t ts_fw;
    uint64_t ts_hw;
    uint64_t hw_time_us;
};

/* Device / runtime telemetry snapshot. */
struct xring_npu_device_info {
    uint32_t chip_id;
    uint32_t chip_version;
    uint32_t product_id;
    uint32_t customer_id;
    uint32_t core_count;
    uint32_t peak_tops_int8;
    uint32_t vip_sram_total_bytes;
    uint32_t vip_sram_used_bytes;
    uint32_t vip_sram_per_core[XRING_NPU_CORE_COUNT];
    uint32_t axi_sram_bytes;
    uint32_t ocm_total_bytes;
    uint32_t ocm_dpu_carveout_bytes;
    uint32_t ocm_usable_bytes;
    uint32_t ocm_used_bytes;
    uint32_t dev_open_mask;
    bool     powered_on;
    bool     wakelock_held;
    int32_t  temp_mc;
    int32_t  heap_idr;
    uint32_t voted_freq_hz;
    uint32_t sysfs_cur_freq_hz;
    uint32_t sysfs_min_freq_hz;
    uint32_t sysfs_max_freq_hz;
    uint32_t active_buffers;
    uint32_t active_models;
    uint32_t inflight_jobs;
    uint32_t rpmsg_retry_count;
    uint32_t kernel_if_memmap_shadow;
    uint64_t idle_since_ms;
    uint64_t jobs_completed;
    uint64_t jobs_cancelled;
    uint64_t jobs_rejected_overlap;
    uint64_t sync_rollback_errors;
    int32_t  last_sync_rollback_err;
};

/* Opaque thread-safe session handle. */
struct xring_npu_session;

/* OPP helper functions. */
XRING_NPU_API uint32_t xring_npu_perf_level_to_hz(enum xring_npu_perf_level lvl);
XRING_NPU_API uint32_t xring_npu_snap_opp_hz(uint32_t hz);
XRING_NPU_API const uint32_t *xring_npu_opp_table_hz(size_t *out_count);

/* RPMSG frame wire helpers (16B header & 20B cancel-all packet). */
XRING_NPU_API void xring_npu_rpmsg_hdr_init(struct xring_npu_rpmsg_hdr *hdr,
                                            uint32_t pid, uint32_t tid,
                                            uint32_t cmd, uint32_t msg_id);
XRING_NPU_API void xring_npu_cancel_msg_init(struct xring_npu_cancel_all_stream_msg *msg,
                                             uint32_t sender_pid, uint32_t sender_tid,
                                             uint32_t target_pid);

/* Virtual /dev/hpc-* mock backend lifecycle. */
XRING_NPU_API int xring_npu_mock_dev_init(struct xring_npu_mock_dev *mock);
XRING_NPU_API void xring_npu_mock_dev_destroy(struct xring_npu_mock_dev *mock);
XRING_NPU_API void xring_npu_mock_dev_ops(struct xring_npu_mock_dev *mock,
                                          struct xring_npu_dev_ops *out_ops);
XRING_NPU_API void xring_npu_mock_dev_advance_ms(struct xring_npu_mock_dev *mock,
                                                 uint64_t delta_ms);
XRING_NPU_API int xring_npu_mock_dev_dup_dmabuf(struct xring_npu_mock_dev *mock,
                                                int32_t src_fd,
                                                int32_t *out_dup_fd);

/* Session lifecycle & power management. */
XRING_NPU_API int xring_npu_session_create(const struct xring_npu_session_cfg *cfg,
                                           struct xring_npu_session **out_sess);
XRING_NPU_API int xring_npu_session_destroy(struct xring_npu_session *sess);
XRING_NPU_API int xring_npu_session_power_up(struct xring_npu_session *sess);
XRING_NPU_API int xring_npu_session_release_idle(struct xring_npu_session *sess,
                                                 bool force_now,
                                                 bool *out_released);
XRING_NPU_API int xring_npu_session_set_freq(struct xring_npu_session *sess,
                                             enum xring_npu_perf_level lvl,
                                             uint32_t explicit_hz,
                                             uint32_t *out_applied_hz);
XRING_NPU_API int xring_npu_session_probe_info(struct xring_npu_session *sess,
                                               struct xring_npu_device_info *out_info);
XRING_NPU_API int xring_npu_session_get_taint(struct xring_npu_session *sess,
                                              bool *out_tainted,
                                              int32_t *out_taint_err,
                                              uint32_t *out_quarantined_buffers);
XRING_NPU_API uint64_t xring_npu_session_id(const struct xring_npu_session *sess);
XRING_NPU_API bool xring_npu_session_is_mock(const struct xring_npu_session *sess);
XRING_NPU_API int xring_npu_session_set_read_timeout_ms(struct xring_npu_session *sess,
                                                        uint32_t timeout_ms);
XRING_NPU_API int64_t xring_npu_posix_read_timeout(int fd, void *buf, size_t len,
                                                   uint32_t timeout_ms);

/* Zero-copy DMA-BUF & OCM buffer slot management. */
XRING_NPU_API int xring_npu_buf_map_dmabuf(struct xring_npu_session *sess,
                                           int32_t dmabuf_fd,
                                           uint32_t size,
                                           uint32_t map_flags,
                                           uint32_t iommu_prot,
                                           bool guard_4k,
                                           struct xring_npu_buf_info *out_info);
XRING_NPU_API int xring_npu_buf_map_dmabuf_or_adopt(
    struct xring_npu_session *sess,
    int32_t dmabuf_fd,
    uint32_t size,
    uint32_t map_flags,
    uint32_t iommu_prot,
    bool guard_4k,
    struct xring_npu_dmabuf *opt_owned_dmabuf,
    int32_t *opt_owned_dup_fd,
    struct xring_npu_buf_info *out_info,
    bool *opt_quarantined);
XRING_NPU_API int xring_npu_buf_alloc_ocm(struct xring_npu_session *sess,
                                          uint32_t size,
                                          uint32_t iommu_prot,
                                          struct xring_npu_buf_info *out_info);
XRING_NPU_API int xring_npu_buf_unmap(struct xring_npu_session *sess,
                                      uint32_t buf_handle);
XRING_NPU_API int xring_npu_buf_unmap_or_quarantine(struct xring_npu_session *sess,
                                                    uint32_t buf_handle,
                                                    struct xring_npu_dmabuf *opt_owned_dmabuf,
                                                    int32_t *opt_owned_dup_fd);
XRING_NPU_API int xring_npu_buf_query(struct xring_npu_session *sess,
                                      uint32_t buf_handle,
                                      struct xring_npu_buf_info *out_info);
XRING_NPU_API int xring_npu_buf_backing_id(struct xring_npu_session *sess,
                                           uint32_t buf_handle,
                                           uint64_t *out_dev,
                                           uint64_t *out_ino);

/* Standalone W/W and R/W overlap validator (fd+slice, VIP IOVA, MCU IOVA). */
XRING_NPU_API bool xring_npu_ranges_overlap_u64(uint64_t a_start, uint64_t a_len,
                                                uint64_t b_start, uint64_t b_len);

/* Validated NBG model lifecycle (enforces VIP-SRAM 10 MiB cumulative quota). */
XRING_NPU_API int xring_npu_model_load(struct xring_npu_session *sess,
                                       const uint8_t *nbg_buf, size_t nbg_len,
                                       const struct xring_npu_nbg_parse_opts *opts,
                                       uint32_t *out_model_handle,
                                       struct xring_npu_nbg_info *opt_info);
XRING_NPU_API int xring_npu_model_unload(struct xring_npu_session *sess,
                                         uint32_t model_handle);
XRING_NPU_API int xring_npu_model_query(struct xring_npu_session *sess,
                                        uint32_t model_handle,
                                        struct xring_npu_nbg_info *out_info);

/* Execution queue state machine (submit, execute/complete, cancel, wait, sync run). */
XRING_NPU_API int xring_npu_job_submit(struct xring_npu_session *sess,
                                       const struct xring_npu_submit_req *req,
                                       uint32_t *out_job_id);
XRING_NPU_API int xring_npu_job_execute_one(struct xring_npu_session *sess,
                                            uint32_t job_id,
                                            struct xring_npu_job_info *opt_info);
XRING_NPU_API int xring_npu_job_cancel(struct xring_npu_session *sess,
                                       uint32_t job_id);
XRING_NPU_API int xring_npu_job_cancel_all(struct xring_npu_session *sess,
                                           uint32_t *out_cancelled);
XRING_NPU_API int xring_npu_job_query(struct xring_npu_session *sess,
                                      uint32_t job_id,
                                      struct xring_npu_job_info *out_info);
XRING_NPU_API int xring_npu_job_reap(struct xring_npu_session *sess,
                                     uint32_t job_id);
XRING_NPU_API int xring_npu_job_run_sync(struct xring_npu_session *sess,
                                         const struct xring_npu_submit_req *req,
                                         struct xring_npu_job_info *out_info);

/* Read optional Linux devfreq sysfs directory (cur_freq / min_freq / max_freq). */
XRING_NPU_API int xring_npu_read_sysfs_devfreq(const char *sysfs_dir,
                                               uint32_t *out_cur_hz,
                                               uint32_t *out_min_hz,
                                               uint32_t *out_max_hz);

/* DMA-BUF heap allocation, CPU mmap, and DMA_BUF_IOCTL_SYNC cache maintenance. */
XRING_NPU_API int xring_npu_dmabuf_alloc(struct xring_npu_session *sess,
                                         uint32_t size,
                                         struct xring_npu_dmabuf *out_buf);
XRING_NPU_API int xring_npu_dmabuf_sync(struct xring_npu_session *sess,
                                        int32_t dmabuf_fd,
                                        uint32_t sync_flags);
XRING_NPU_API int xring_npu_dmabuf_free(struct xring_npu_session *sess,
                                        struct xring_npu_dmabuf *buf);

/* NTD (32-bit mcu_va relocation) and PatchIO serializers (overflow-safe, page-aligned). */
XRING_NPU_API int xring_npu_ntd_serialize(const struct xring_npu_ntd_spec *spec,
                                          uint32_t base_mcu_va,
                                          uint8_t *out_buf, size_t out_cap,
                                          uint32_t *out_raw_len,
                                          uint32_t *out_aligned_len);
XRING_NPU_API int xring_npu_patchio_serialize(const struct xring_npu_patchio_net *nets,
                                              uint32_t network_num,
                                              uint8_t *out_buf, size_t out_cap,
                                              uint32_t *out_raw_len,
                                              uint32_t *out_aligned_len);

/* Additional real RPMSG control commands (0x18 SET_POWER_MODE, 0x10 RELEASE_FREQ, 0x19 RELEASE_ALL). */
XRING_NPU_API int xring_npu_session_set_power_mode(struct xring_npu_session *sess,
                                                   uint32_t power_mode,
                                                   uint32_t *out_power_state);
XRING_NPU_API int xring_npu_session_release_freq(struct xring_npu_session *sess,
                                                 uint32_t ddr_freq,
                                                 uint32_t npu_freq);
XRING_NPU_API int xring_npu_session_release_all(struct xring_npu_session *sess);

/* Independent linked command-bundle helper and 4-phase RPMSG hardware execution entry point. */
XRING_NPU_API int xring_npu_cmd_bundle_synth_simple(
    const struct xring_npu_nbg_info *nbg_info,
    const uint8_t *cmd_payload, uint32_t cmd_payload_len,
    uint8_t **out_buf, size_t *out_len);

XRING_NPU_API int xring_npu_session_exec_hw_bundle(
    struct xring_npu_session *sess,
    const struct xring_npu_hw_exec_req *req,
    struct xring_npu_hw_exec_result *out_res);

/* Independent direct bare .nb -> VIP9000 link -> 4-phase RPMSG hardware execution entry point. */
XRING_NPU_API int xring_npu_session_exec_hw_nbg(
    struct xring_npu_session *sess,
    const struct xring_npu_hw_nbg_exec_req *req,
    struct xring_npu_hw_exec_result *out_res);

#ifdef __cplusplus
}
#endif

#endif /* XRING_NPU_RUNTIME_H */
