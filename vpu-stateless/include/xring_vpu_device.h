/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_device.h - Thread-safe injectable VCMD device session,
 * hw_build_id (0x1fc000 + main_off + 0x4d4) Fail-Closed poison guard, and
 * symlink/FIFO-safe bounded file I/O utilities.
 */
#ifndef XRING_VPU_DEVICE_H
#define XRING_VPU_DEVICE_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "xring_vpu_uapi.h"
#include "xring_vpu_vcmd.h"

#ifdef __cplusplus
extern "C" {
#endif

enum xring_vpu_bid_status {
    XRING_VPU_BID_VALID_VC9000D = 0, /* 0x00001FDE (XRING O1 entry 1) */
    XRING_VPU_BID_VALID_2020    = 1, /* 0x????2020 (entry 0, hi != 0xffff) */
    XRING_VPU_BID_POISON_ZERO   = 2, /* 0x00000000 */
    XRING_VPU_BID_POISON_ONES   = 3, /* 0xFFFFFFFF */
    XRING_VPU_BID_POISON_7D     = 4, /* 0x7D7D7D7D (observed VP9 buserr poison) */
    XRING_VPU_BID_POISON_DEAD   = 5, /* 0x4D454144 / 0x44454144 / 0xDEADBEEF / 0xBAD00BAD */
    XRING_VPU_BID_UNKNOWN       = 6  /* unrecognized ID -> Fail-Closed */
};

enum xring_vpu_dev_state {
    XRING_VPU_DEV_CLOSED   = 0,
    XRING_VPU_DEV_READY    = 1,
    XRING_VPU_DEV_POISONED = 2, /* hw_build_id corrupted; DMA blocked */
    XRING_VPU_DEV_FAULT    = 3  /* fatal bus/ioctl error; DMA blocked */
};

/*
 * Injectable backend ops for deterministic L1/L3 virtual device testing as
 * well as real Linux char-device (/dev/xring_vdec, /dev/vdec) access.
 */
struct xring_vpu_dev_ops {
    int (*open_fn)(void *user_ctx, const char *path);
    int (*close_fn)(void *user_ctx, int fd);
    int (*ioctl_fn)(void *user_ctx, int fd, uint32_t req, void *arg);
    int (*read_regbuf_fn)(void *user_ctx, int fd, uint32_t offset_in_regbuf,
                          uint32_t *out_word);
    int (*write_cmdbuf_fn)(void *user_ctx, int fd, uint16_t cmdbuf_id,
                           const uint32_t *words, size_t word_count);
    void *user_ctx;
};

struct xring_vpu_health_report {
    enum xring_vpu_bid_status bid_status;
    uint32_t                  hw_build_id;
    uint32_t                  vcd_hw_id;
    uint32_t                  vcmd_hw_ver;
    uint32_t                  regbuf_bid_offset;
    uint32_t                  pool_bid_offset;
    bool                      healthy;
};

struct xring_vpu_session {
    pthread_mutex_t                    lock;
    bool                               lock_init;
    struct xring_vpu_dev_ops           ops;
    int                                fd;
    enum xring_vpu_dev_state           state;
    struct xring_vpu_cmdbuf_mem_param  mem_param;
    struct xring_vpu_vcmd_config_param cfg_param;
    uint32_t                           latched_hw_build_id;
    uint32_t                           latched_vcd_hw_id;
    uint32_t                           last_bad_bid;
    uint64_t                           owner_tag;
    uint64_t                           jobs_submitted;
    uint64_t                           jobs_completed;
    uint64_t                           jobs_rejected_poison;
    uint64_t                           bus_errors;
};

/* Classify a raw swreg[309] hw_build_id and compute tail-page offsets. */
XRING_VPU_API enum xring_vpu_bid_status xring_vpu_hw_build_id_classify(uint32_t hw_build_id);
XRING_VPU_API bool xring_vpu_hw_build_id_is_valid(uint32_t hw_build_id, uint32_t vcd_hw_id,
                                                  bool require_vcd_id);
XRING_VPU_API const char *xring_vpu_bid_status_name(enum xring_vpu_bid_status st);
XRING_VPU_API int xring_vpu_inspect_pool_tail(const uint8_t *pool_buf, size_t pool_len,
                                              uint32_t main_off,
                                              bool is_full_2m_pool,
                                              struct xring_vpu_health_report *out);

/* Default POSIX char-device ops (S_ISCHR + O_CLOEXEC + O_NOFOLLOW + O_NONBLOCK + mmap). */
XRING_VPU_API void xring_vpu_posix_dev_ops(struct xring_vpu_dev_ops *out_ops);

/*
 * Write a 4-byte aligned VCMD payload into reserved slot `cmdbuf_id` inside
 * the kernel's coherent 2 MiB VCMD DMA pool via mmap(MAP_SHARED), zero-fill
 * the remainder of the slot, emit a release + AArch64 DMB write barrier, and
 * symmetrically munmap(). Passing cmdbuf_slot_bytes == 0 defaults to
 * XRING_VPU_VDEC_SLOT_BYTES (8192 B).
 */
XRING_VPU_API int xring_vpu_write_cmdbuf_mmap(int fd,
                                              uint16_t cmdbuf_id,
                                              const void *data,
                                              size_t byte_len,
                                              size_t cmdbuf_slot_bytes);

/*
 * Read `word_count` 32-bit status words from reserved status slot `cmdbuf_id`
 * inside the coherent 2 MiB VCMD DMA pool via mmap(MAP_SHARED) with an acquire
 * + AArch64 DMB load barrier before symmetric munmap().
 */
XRING_VPU_API int xring_vpu_read_status_mmap(int fd,
                                             uint16_t cmdbuf_id,
                                             uint32_t status_pool_off,
                                             size_t status_slot_bytes,
                                             uint32_t status_inner_off,
                                             uint32_t *out_words,
                                             size_t word_count);

/* Slot-aware VCMD builder and status readback callbacks for frame decode jobs. */
typedef int (*xring_vpu_build_for_slot_fn)(void *build_ctx,
                                           uint16_t cmdbuf_id,
                                           uint64_t status_slot_iova,
                                           uint32_t *out_words,
                                           size_t max_words,
                                           size_t *out_word_count);

typedef int (*xring_vpu_read_status_fn)(void *status_ctx,
                                        int fd,
                                        uint16_t cmdbuf_id,
                                        uint32_t status_inner_off,
                                        uint32_t *out_words,
                                        size_t word_count);

/* Session lifecycle & Fail-Closed job submission. */
XRING_VPU_API int xring_vpu_session_init(struct xring_vpu_session *s,
                                         const struct xring_vpu_dev_ops *ops,
                                         uint64_t owner_tag);
XRING_VPU_API int xring_vpu_session_open(struct xring_vpu_session *s,
                                         const char *dev_path,
                                         uint16_t module_type,
                                         struct xring_vpu_health_report *opt_health);
XRING_VPU_API int xring_vpu_session_check_health(struct xring_vpu_session *s,
                                                 struct xring_vpu_health_report *out);
XRING_VPU_API int xring_vpu_session_submit_and_wait(struct xring_vpu_session *s,
                                                    const uint32_t *words,
                                                    size_t word_count,
                                                    uint16_t priority,
                                                    uint64_t frequency_hz,
                                                    uint32_t *out_exe_status);
XRING_VPU_API int xring_vpu_session_submit_slot_and_wait(struct xring_vpu_session *s,
                                                         xring_vpu_build_for_slot_fn build_fn,
                                                         void *build_ctx,
                                                         xring_vpu_read_status_fn opt_read_status_fn,
                                                         void *opt_status_ctx,
                                                         uint32_t status_inner_off,
                                                         uint32_t *opt_status_words,
                                                         size_t status_word_count,
                                                         uint16_t priority,
                                                         uint64_t frequency_hz,
                                                         uint16_t *opt_out_cmdbuf_id,
                                                         uint32_t *opt_out_word_count,
                                                         uint32_t *out_exe_status);
XRING_VPU_API enum xring_vpu_dev_state xring_vpu_session_state(struct xring_vpu_session *s);
XRING_VPU_API int xring_vpu_session_close(struct xring_vpu_session *s);
XRING_VPU_API void xring_vpu_session_destroy(struct xring_vpu_session *s);

/* Safe symlink/FIFO-proof file utilities (zero chmod/fchmod calls). */
XRING_VPU_API int xring_vpu_read_file_bounded(const char *path, size_t max_bytes,
                                              uint8_t **out_buf, size_t *out_len);
XRING_VPU_API int xring_vpu_write_file_atomic(const char *path,
                                              const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* XRING_VPU_DEVICE_H */
