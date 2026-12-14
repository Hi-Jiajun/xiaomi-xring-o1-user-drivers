/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_npu_runtime.c - Thread-safe XRING O1 VIP9000 NanoQI MP6 userspace
 * session, virtual /dev/hpc-* mock backend, DMA-BUF/OCM slot mapper, W/W &
 * R/W overlap detector, execution queue, devfreq QoS voting, idle power/fd
 * release, and symlink/FIFO-safe bounded file I/O (zero chmod/fchmod).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_npu.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define MOCK_FD_CDEV              100
#define MOCK_FD_RPMSG             101
#define MOCK_FD_HEAP              102
#define MOCK_FD_OCM               103
#define MOCK_FD_QOS_MIN           104
#define MOCK_FD_QOS_MAX           105
#define MOCK_FD_DMA_HEAP          106
#define MOCK_FD_RPMSG_STREAM_BASE 120
#define MOCK_FD_DMABUF_BASE       200

#define MAX_TMP_ATTEMPTS          16u

#if !defined(O_PATH) && defined(__linux__) && \
    (defined(__aarch64__) || defined(__x86_64__) || defined(__arm__) || \
     defined(__i386__) || defined(__riscv))
#define O_PATH 010000000 /* Linux ABI 0x200000 */
#endif

#ifdef O_PATH
#define NPU_OPEN_DIR_FLAGS (O_PATH | O_DIRECTORY | O_CLOEXEC)
#else
#define NPU_OPEN_DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_CLOEXEC)
#endif

static atomic_uint g_npu_tmp_seq = 0u;
static atomic_uint_fast64_t g_npu_session_seq = 0u;

/* P1-21 (B6): Global 16-bit live session handle_tag bitmap (tags 1..65535; bit 0 unused). */
#define NPU_HANDLE_TAG_MAX    65535u
#define NPU_HANDLE_TAG_WORDS  1024u

static pthread_mutex_t g_npu_tag_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_npu_tag_bitmap[NPU_HANDLE_TAG_WORDS];
static uint64_t g_npu_tag_test_reserved[NPU_HANDLE_TAG_WORDS];
static uint32_t g_npu_tag_cursor = 0u;
static uint32_t g_npu_tag_in_use = 0u;

static int npu_alloc_handle_tag(uint16_t *out_tag)
{
    uint32_t step;

    if (!out_tag)
        return -EINVAL;
    *out_tag = 0u;

    pthread_mutex_lock(&g_npu_tag_lock);
    if (g_npu_tag_in_use >= NPU_HANDLE_TAG_MAX) {
        pthread_mutex_unlock(&g_npu_tag_lock);
        return -ENOSPC;
    }
    for (step = 0u; step < NPU_HANDLE_TAG_MAX; step++) {
        uint32_t cand = (g_npu_tag_cursor % NPU_HANDLE_TAG_MAX) + 1u;
        uint32_t word = cand >> 6;
        uint64_t mask = UINT64_C(1) << (cand & 63u);
        g_npu_tag_cursor = cand;
        if ((g_npu_tag_bitmap[word] & mask) == 0u) {
            g_npu_tag_bitmap[word] |= mask;
            g_npu_tag_in_use++;
            *out_tag = (uint16_t)cand;
            pthread_mutex_unlock(&g_npu_tag_lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&g_npu_tag_lock);
    return -ENOSPC;
}

static void npu_release_handle_tag(uint16_t tag)
{
    uint32_t word;
    uint64_t mask;

    if (tag == 0u)
        return;
    word = (uint32_t)tag >> 6;
    mask = UINT64_C(1) << ((uint32_t)tag & 63u);
    pthread_mutex_lock(&g_npu_tag_lock);
    if ((g_npu_tag_bitmap[word] & mask) != 0u) {
        g_npu_tag_bitmap[word] &= ~mask;
        if (g_npu_tag_in_use > 0u)
            g_npu_tag_in_use--;
    }
    pthread_mutex_unlock(&g_npu_tag_lock);
}

/*
 * Hidden (non-XRING_NPU_API) unit-test helper for P1-21 exhaustion testing:
 * omitted from shared-library .dynsym and stripped by --gc-sections in production builds.
 */
int xring_npu_test_tag_pool_fill_except(uint32_t leave_free);
void xring_npu_test_tag_pool_restore(void);

int xring_npu_test_tag_pool_fill_except(uint32_t leave_free)
{
    uint32_t cand;
    uint32_t kept = 0u;

    pthread_mutex_lock(&g_npu_tag_lock);
    for (cand = 1u; cand <= NPU_HANDLE_TAG_MAX; cand++) {
        uint32_t word = cand >> 6;
        uint64_t mask = UINT64_C(1) << (cand & 63u);
        if ((g_npu_tag_bitmap[word] & mask) != 0u)
            continue;
        if (kept < leave_free) {
            kept++;
            continue;
        }
        g_npu_tag_bitmap[word] |= mask;
        g_npu_tag_test_reserved[word] |= mask;
        g_npu_tag_in_use++;
    }
    pthread_mutex_unlock(&g_npu_tag_lock);
    return (int)kept;
}

void xring_npu_test_tag_pool_restore(void)
{
    uint32_t cand;

    pthread_mutex_lock(&g_npu_tag_lock);
    for (cand = 1u; cand <= NPU_HANDLE_TAG_MAX; cand++) {
        uint32_t word = cand >> 6;
        uint64_t mask = UINT64_C(1) << (cand & 63u);
        if ((g_npu_tag_test_reserved[word] & mask) != 0u) {
            g_npu_tag_test_reserved[word] &= ~mask;
            if ((g_npu_tag_bitmap[word] & mask) != 0u) {
                g_npu_tag_bitmap[word] &= ~mask;
                if (g_npu_tag_in_use > 0u)
                    g_npu_tag_in_use--;
            }
        }
    }
    pthread_mutex_unlock(&g_npu_tag_lock);
}

static const uint32_t kOppTableHz[XRING_NPU_OPP_COUNT] = {
    XRING_NPU_OPP0_HZ,
    XRING_NPU_OPP1_HZ,
    XRING_NPU_OPP2_HZ,
    XRING_NPU_OPP3_HZ,
    XRING_NPU_OPP4_HZ
};

static const uint32_t kVipSramCores[XRING_NPU_CORE_COUNT] = {
    XRING_NPU_VIP_SRAM_CORE0_BYTES,
    XRING_NPU_VIP_SRAM_CORE1_BYTES,
    XRING_NPU_VIP_SRAM_CORE2_BYTES,
    XRING_NPU_VIP_SRAM_CORE3_BYTES,
    XRING_NPU_VIP_SRAM_CORE4_BYTES,
    XRING_NPU_VIP_SRAM_CORE5_BYTES
};

struct npu_buf_slot {
    bool                      active;
    bool                      quarantined;
    int32_t                   unmap_err;
    bool                      has_backing_id;
    uint64_t                  backing_dev;
    uint64_t                  backing_ino;
    bool                      owns_quarantined_db;
    struct xring_npu_dmabuf   quarantined_db;
    int32_t                   quarantined_dup_fd;
    struct xring_npu_buf_info info;
};

struct npu_model_slot {
    bool                      active;
    uint32_t                  handle;
    uint32_t                  inflight_refs;
    uint32_t                  parse_flags;
    uint8_t                  *nbg_copy;
    size_t                    nbg_len;
    struct xring_npu_nbg_info info;
};

struct npu_job_slot {
    bool                            active;
    enum xring_npu_cancel_state     cancel_state;
    int32_t                         cancel_err;
    bool                            hw_submitted;
    bool                            hw_cancel_busy;
    uint32_t                        hw_stream_id;
    uint32_t                        hw_task_id;
    struct xring_npu_job_info       info;
    enum xring_npu_perf_level       perf_level;
    uint32_t                        priority;
    struct xring_npu_tensor_binding inputs[XRING_NPU_MAX_BIND_TENSORS];
    struct xring_npu_tensor_binding outputs[XRING_NPU_MAX_BIND_TENSORS];
};

struct xring_npu_session {
    pthread_mutex_t          lock;
    pthread_mutex_t          ctrl_io_lock;
    pthread_cond_t           hw_drain_cond;
    uint64_t                 session_id;
    uint16_t                 handle_tag;
    bool                     closing;
    uint32_t                 active_hw_ops;
    atomic_uint              rpmsg_read_timeout_ms;
    struct xring_npu_dev_ops ops;
    bool                     is_custom_ops;
    char                     dev_root[XRING_NPU_PATH_MAX];
    char                     sysfs_devfreq_dir[XRING_NPU_PATH_MAX];
    uint32_t                 rpmsg_retry_max;
    uint32_t                 rpmsg_retry_delay_us;
    uint32_t                 idle_grace_ms;
    uint32_t                 vip_sram_limit_bytes;

    int                      cdev_fd;
    int                      rpmsg_fd;
    int                      heap_fd;
    int                      ocm_fd;
    int                      qos_min_fd;
    int32_t                  heap_idr;
    bool                     powered_on;
    bool                     wakelock_held;
    uint32_t                 voted_freq_hz;
    atomic_uint              rpmsg_retry_count;
    uint32_t                 kernel_if_memmap_shadow;
    bool                     tainted;
    int32_t                  taint_err;
    uint32_t                 quarantined_buffers;

    uint32_t                 vip_sram_used_bytes;
    uint32_t                 ocm_used_bytes;
    uint32_t                 ocm_live_count;
    uint32_t                 active_buffers;
    uint32_t                 active_models;
    uint32_t                 inflight_jobs;
    uint32_t                 next_handle;
    atomic_uint              next_msg_id;
    uint64_t                 idle_since_ms;
    uint64_t                 jobs_completed;
    uint64_t                 jobs_cancelled;
    uint64_t                 jobs_rejected_overlap;
    uint64_t                 sync_rollback_errors;
    int32_t                  last_sync_rollback_err;

    struct npu_buf_slot      bufs[XRING_NPU_MAX_BUF_SLOTS];
    struct npu_model_slot    models[XRING_NPU_MAX_MODELS];
    struct npu_job_slot      jobs[XRING_NPU_MAX_JOBS];
};

/* ---------------- Generic helpers ---------------- */

XRING_NPU_API const char *xring_npu_version_string(void)
{
    return XRING_NPU_VERSION_STR;
}

XRING_NPU_API const char *xring_npu_strerror(int err)
{
    int e = (err < 0) ? -err : err;

    switch (e) {
    case 0:            return "ok";
    case EINVAL:       return "invalid argument";
    case ENOMEM:       return "out of memory or SRAM quota exceeded";
    case EBADMSG:      return "malformed or tampered NBG/RPMSG payload";
    case EOVERFLOW:    return "integer overflow";
    case EFBIG:        return "file or buffer exceeds maximum size";
    case ENOENT:       return "entry or device not found";
    case ENODEV:       return "device unavailable or not booted";
    case EBUSY:        return "resource busy or still referenced";
    case EADDRINUSE:   return "overlapping W/W or R/W tensor buffer hazard";
    case EACCES:       return "access denied";
    case EPERM:        return "operation rejected by sandbox or policy";
    case ELOOP:        return "symbolic link rejected";
    case EIO:          return "device I/O failure";
    case EBADF:        return "invalid file descriptor";
    case EEXIST:       return "duplicate entry or file already exists";
    case ENOSPC:       return "output buffer or slot table full";
    case ENAMETOOLONG: return "path exceeds maximum length";
    case EALREADY:     return "job already in terminal state";
    case ECANCELED:    return "operation cancelled";
    case ETIMEDOUT:    return "operation timed out";
    case EFAULT:       return "device powered off or bad address";
    case ENOTSUP:      return "operation not supported";
    default:           return "unknown error";
    }
}

XRING_NPU_API void xring_npu_free(void *ptr)
{
    free(ptr);
}

XRING_NPU_API bool xring_npu_ranges_overlap_u64(uint64_t a_start, uint64_t a_len,
                                                uint64_t b_start, uint64_t b_len)
{
    uint64_t a_last;
    uint64_t b_last;

    if (a_len == 0u || b_len == 0u)
        return false;
    /*
     * Compute inclusive end bytes clamped to UINT64_MAX. For any non-empty
     * intervals starting in [0, UINT64_MAX], overlapping beyond UINT64_MAX
     * implies both cover UINT64_MAX itself, matching exact unbounded half-open
     * interval overlap without losing byte UINT64_MAX.
     */
    a_last = (a_start > UINT64_MAX - (a_len - 1u)) ? UINT64_MAX : (a_start + (a_len - 1u));
    b_last = (b_start > UINT64_MAX - (b_len - 1u)) ? UINT64_MAX : (b_start + (b_len - 1u));
    return (a_start <= b_last) && (b_start <= a_last);
}

static uint32_t next_nonzero_handle(uint32_t *counter)
{
    (*counter)++;
    if (*counter == 0u)
        *counter = 1u;
    return *counter;
}

static uint32_t align_page_u32(uint32_t sz, bool *overflow)
{
    if (sz == 0u)
        return 0u;
    if (sz > UINT32_MAX - (XRING_NPU_PAGE_SIZE - 1u)) {
        *overflow = true;
        return 0u;
    }
    return (sz + (XRING_NPU_PAGE_SIZE - 1u)) & ~(XRING_NPU_PAGE_SIZE - 1u);
}

static void write_le32_rt(uint8_t p[4], uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static uint32_t read_le32_rt(const uint8_t p[4])
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

XRING_NPU_API uint32_t xring_npu_perf_level_to_hz(enum xring_npu_perf_level lvl)
{
    switch (lvl) {
    case XRING_NPU_PERF_LOW:      return XRING_NPU_OPP0_HZ;
    case XRING_NPU_PERF_BALANCED: return XRING_NPU_OPP2_HZ;
    case XRING_NPU_PERF_HIGH:     return XRING_NPU_OPP3_HZ;
    case XRING_NPU_PERF_MAX:      return XRING_NPU_OPP4_HZ;
    case XRING_NPU_PERF_IDLE:
    default:                      return 0u;
    }
}

XRING_NPU_API uint32_t xring_npu_snap_opp_hz(uint32_t hz)
{
    uint32_t i;

    if (hz == 0u)
        return 0u;
    for (i = 0u; i < XRING_NPU_OPP_COUNT; i++) {
        if (hz <= kOppTableHz[i])
            return kOppTableHz[i];
    }
    return kOppTableHz[XRING_NPU_OPP_COUNT - 1u];
}

XRING_NPU_API const uint32_t *xring_npu_opp_table_hz(size_t *out_count)
{
    if (out_count)
        *out_count = XRING_NPU_OPP_COUNT;
    return kOppTableHz;
}

XRING_NPU_API void xring_npu_rpmsg_hdr_init(struct xring_npu_rpmsg_hdr *hdr,
                                            uint32_t pid, uint32_t tid,
                                            uint32_t cmd, uint32_t msg_id)
{
    if (!hdr)
        return;
    memset(hdr, 0, sizeof(*hdr));
    hdr->process_id = pid;
    hdr->thread_id = tid;
    hdr->cmd = cmd;
    hdr->msg_id = msg_id;
}

XRING_NPU_API void xring_npu_cancel_msg_init(struct xring_npu_cancel_all_stream_msg *msg,
                                             uint32_t sender_pid, uint32_t sender_tid,
                                             uint32_t target_pid)
{
    if (!msg)
        return;
    memset(msg, 0, sizeof(*msg));
    xring_npu_rpmsg_hdr_init(&msg->header, sender_pid, sender_tid,
                             XRING_NPU_IPC_CMD_CANCEL_PID,
                             XRING_NPU_IPC_CMD_CANCEL_MSGID);
    msg->pid = target_pid;
}

/* ---------------- Symlink / FIFO safe file I/O (zero chmod/fchmod) ---------------- */

static int open_parent_dir_nofollow(const char *path, int *out_dirfd,
                                    char *out_base, size_t base_cap)
{
    const char *last_slash;
    const char *base_ptr;
    size_t base_len;
    size_t dir_len;
    char dir_buf[1024];
    const char *p;
    int dirfd;

    if (!path || path[0] == '\0' || !out_dirfd || !out_base || base_cap < 2u)
        return -EINVAL;
    if (strnlen(path, sizeof(dir_buf)) >= sizeof(dir_buf))
        return -ENAMETOOLONG;

    last_slash = strrchr(path, '/');
    if (!last_slash) {
        base_ptr = path;
        base_len = strlen(base_ptr);
        if (base_len == 0u || base_len >= base_cap)
            return (base_len == 0u) ? -EINVAL : -ENAMETOOLONG;
        if (strcmp(base_ptr, ".") == 0 || strcmp(base_ptr, "..") == 0)
            return -EINVAL;
        dirfd = open(".", NPU_OPEN_DIR_FLAGS);
        if (dirfd < 0)
            return -errno;
        memcpy(out_base, base_ptr, base_len + 1u);
        *out_dirfd = dirfd;
        return 0;
    }

    base_ptr = last_slash + 1;
    base_len = strlen(base_ptr);
    if (base_len == 0u || base_len >= base_cap)
        return (base_len == 0u) ? -EINVAL : -ENAMETOOLONG;
    if (strcmp(base_ptr, ".") == 0 || strcmp(base_ptr, "..") == 0)
        return -EINVAL;

    if (last_slash == path) {
        dirfd = open("/", NPU_OPEN_DIR_FLAGS);
        if (dirfd < 0)
            return -errno;
        memcpy(out_base, base_ptr, base_len + 1u);
        *out_dirfd = dirfd;
        return 0;
    }

    dir_len = (size_t)(last_slash - path);
    if (dir_len >= sizeof(dir_buf))
        return -ENAMETOOLONG;
    memcpy(dir_buf, path, dir_len);
    dir_buf[dir_len] = '\0';

    if (dir_buf[0] == '/') {
        dirfd = open("/", NPU_OPEN_DIR_FLAGS);
        p = dir_buf + 1;
    } else {
        dirfd = open(".", NPU_OPEN_DIR_FLAGS);
        p = dir_buf;
    }
    if (dirfd < 0)
        return -errno;

    while (*p != '\0') {
        const char *sep = strchr(p, '/');
        size_t clen = sep ? (size_t)(sep - p) : strlen(p);
        char comp[256];
        int next_fd;

        if (clen == 0u) {
            p++;
            continue;
        }
        if (clen >= sizeof(comp)) {
            close(dirfd);
            return -ENAMETOOLONG;
        }
        memcpy(comp, p, clen);
        comp[clen] = '\0';
        if (strcmp(comp, "..") == 0) {
            close(dirfd);
            return -EACCES;
        }
        if (strcmp(comp, ".") == 0) {
            p += clen + (sep ? 1u : 0u);
            continue;
        }

        next_fd = openat(dirfd, comp, NPU_OPEN_DIR_FLAGS | O_NOFOLLOW);
        if (next_fd < 0) {
            int saved_err = errno;
            if (saved_err == ENOTDIR) {
                struct stat cst;
                if (fstatat(dirfd, comp, &cst, AT_SYMLINK_NOFOLLOW) == 0 &&
                    S_ISLNK(cst.st_mode))
                    saved_err = ELOOP;
            }
            close(dirfd);
            return -saved_err;
        }
        close(dirfd);
        dirfd = next_fd;
        p += clen + (sep ? 1u : 0u);
    }

    memcpy(out_base, base_ptr, base_len + 1u);
    *out_dirfd = dirfd;
    return 0;
}

XRING_NPU_API int xring_npu_read_file_bounded(const char *path, size_t max_bytes,
                                              uint8_t **out_buf, size_t *out_len)
{
    char base[256];
    struct stat st;
    uint8_t *buf;
    uint8_t extra = 0u;
    ssize_t extra_n;
    size_t sz;
    size_t off = 0u;
    int dirfd = -1;
    int fd;
    int rc;

    if (!path || path[0] == '\0' || max_bytes == 0u || !out_buf || !out_len)
        return -EINVAL;
    *out_buf = NULL;
    *out_len = 0u;

    rc = open_parent_dir_nofollow(path, &dirfd, base, sizeof(base));
    if (rc != 0)
        return rc;

    fd = openat(dirfd, base, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    rc = (fd < 0) ? -errno : 0;
    close(dirfd);
    if (fd < 0)
        return rc;

    if (fstat(fd, &st) != 0) {
        rc = -errno;
        close(fd);
        return rc;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if (st.st_size <= 0) {
        close(fd);
        return -EBADMSG;
    }
    if ((uint64_t)st.st_size > (uint64_t)max_bytes) {
        close(fd);
        return -EFBIG;
    }

    sz = (size_t)st.st_size;
    buf = (uint8_t *)malloc(sz);
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }

    while (off < sz) {
        ssize_t n = read(fd, buf + off, sz - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            rc = -errno;
            free(buf);
            close(fd);
            return rc;
        }
        if (n == 0) {
            free(buf);
            close(fd);
            return -EIO;
        }
        off += (size_t)n;
    }

    do {
        extra_n = read(fd, &extra, 1u);
    } while (extra_n < 0 && errno == EINTR);
    if (extra_n < 0) {
        rc = -errno;
        free(buf);
        close(fd);
        return rc;
    }
    if (extra_n > 0) {
        free(buf);
        close(fd);
        return -EFBIG;
    }

    close(fd);
    *out_buf = buf;
    *out_len = sz;
    return 0;
}

XRING_NPU_API int xring_npu_write_file_atomic(const char *path,
                                              const uint8_t *data, size_t len)
{
    char base[256];
    char tmp_name[256];
    struct stat dst_st;
    int dirfd = -1;
    int tfd = -1;
    uint32_t attempt;
    size_t off = 0u;
    int rc;

    if (!path || path[0] == '\0' || (!data && len > 0u))
        return -EINVAL;

    rc = open_parent_dir_nofollow(path, &dirfd, base, sizeof(base));
    if (rc != 0)
        return rc;

    if (fstatat(dirfd, base, &dst_st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(dst_st.st_mode)) {
            close(dirfd);
            return -ELOOP;
        }
        if (!S_ISREG(dst_st.st_mode)) {
            close(dirfd);
            return -EINVAL;
        }
    } else if (errno != ENOENT) {
        rc = -errno;
        close(dirfd);
        return rc;
    }

    for (attempt = 0u; attempt < MAX_TMP_ATTEMPTS; attempt++) {
        unsigned int seq = atomic_fetch_add_explicit(&g_npu_tmp_seq, 1u, memory_order_relaxed);
        int n = snprintf(tmp_name, sizeof(tmp_name), ".tmp.xnpu.%ld.%u",
                         (long)getpid(), seq);
        if (n <= 0 || (size_t)n >= sizeof(tmp_name)) {
            close(dirfd);
            return -ENAMETOOLONG;
        }
        tfd = openat(dirfd, tmp_name,
                     O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (tfd >= 0)
            break;
        if (errno != EEXIST) {
            rc = -errno;
            close(dirfd);
            return rc;
        }
    }
    if (tfd < 0) {
        close(dirfd);
        return -EEXIST;
    }

    while (off < len) {
        ssize_t w = write(tfd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            rc = -errno;
            close(tfd);
            (void)unlinkat(dirfd, tmp_name, 0);
            close(dirfd);
            return rc;
        }
        if (w == 0) {
            close(tfd);
            (void)unlinkat(dirfd, tmp_name, 0);
            close(dirfd);
            return -EIO;
        }
        off += (size_t)w;
    }

    if (fsync(tfd) != 0) {
        rc = -errno;
        close(tfd);
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return rc;
    }
    if (close(tfd) != 0) {
        rc = -errno;
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return rc;
    }

    if (renameat(dirfd, tmp_name, dirfd, base) != 0) {
        rc = -errno;
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return rc;
    }
    {
        int sync_fd = openat(dirfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (sync_fd >= 0) {
            (void)fsync(sync_fd);
            close(sync_fd);
        }
    }
    close(dirfd);
    return 0;
}

/*
 * Walk rel_path component-by-component starting from an already-opened directory
 * fd (takes ownership of start_fd and always closes it on error or step).
 */
static int open_dir_nofollow_from(int start_fd, const char *rel_path, int *out_dirfd)
{
    char dir_buf[1024];
    const char *p;
    int dirfd = start_fd;

    if (dirfd < 0 || !rel_path || !out_dirfd) {
        if (dirfd >= 0)
            close(dirfd);
        return -EINVAL;
    }
    if (strnlen(rel_path, sizeof(dir_buf)) >= sizeof(dir_buf)) {
        close(dirfd);
        return -ENAMETOOLONG;
    }

    memcpy(dir_buf, rel_path, strlen(rel_path) + 1u);
    p = dir_buf;

    while (*p != '\0') {
        const char *sep = strchr(p, '/');
        size_t clen = sep ? (size_t)(sep - p) : strlen(p);
        char comp[256];
        int next_fd;

        if (clen == 0u) {
            p++;
            continue;
        }
        if (clen >= sizeof(comp)) {
            close(dirfd);
            return -ENAMETOOLONG;
        }
        memcpy(comp, p, clen);
        comp[clen] = '\0';
        if (strcmp(comp, "..") == 0) {
            close(dirfd);
            return -EACCES;
        }
        if (strcmp(comp, ".") == 0) {
            p += clen + (sep ? 1u : 0u);
            continue;
        }

        next_fd = openat(dirfd, comp, NPU_OPEN_DIR_FLAGS | O_NOFOLLOW);
        if (next_fd < 0) {
            int saved_err = errno;
            if (saved_err == ENOTDIR) {
                struct stat cst;
                if (fstatat(dirfd, comp, &cst, AT_SYMLINK_NOFOLLOW) == 0 &&
                    S_ISLNK(cst.st_mode))
                    saved_err = ELOOP;
            }
            close(dirfd);
            return -saved_err;
        }
        close(dirfd);
        dirfd = next_fd;
        p += clen + (sep ? 1u : 0u);
    }

    *out_dirfd = dirfd;
    return 0;
}

static int open_dir_nofollow(const char *dir_path, int *out_dirfd)
{
    const char *p;
    int dirfd;

    if (!dir_path || dir_path[0] == '\0' || !out_dirfd)
        return -EINVAL;
    if (strnlen(dir_path, 1024u) >= 1024u)
        return -ENAMETOOLONG;

    if (dir_path[0] == '/') {
        dirfd = open("/", NPU_OPEN_DIR_FLAGS);
        p = dir_path + 1;
    } else {
        dirfd = open(".", NPU_OPEN_DIR_FLAGS);
        p = dir_path;
    }
    if (dirfd < 0)
        return -errno;

    return open_dir_nofollow_from(dirfd, p, out_dirfd);
}

/*
 * Linux sysfs exposes devfreq instances at /sys/class/devfreq/<dev> as a
 * symlink into /sys/devices/... (e.g. ../../devices/platform/npu_freq/devfreq/npu_freq).
 * Allow exactly one controlled realpath() on a verified non-symlink
 * [<sysroot>]/sys/class/devfreq/<name> symlink, strictly confined under the
 * sibling pinned non-symlink [<sysroot>]/sys/devices/ dirfd, then walk the
 * relative subpath directly from that pinned dev_fd with O_NOFOLLOW.
 */
static int open_sysfs_devfreq_symlink_confined(const char *sysfs_dir, int *out_dirfd)
{
    static const char kMarker[] = "/sys/class/devfreq/";
    const size_t marker_len = sizeof(kMarker) - 1u;
    char clean[1024];
    char class_dir[1024];
    char devices_dir[1024];
    size_t len;
    const char *scan;
    const char *last_m = NULL;
    const char *leaf;
    size_t pfx_len;
    int class_fd = -1;
    int dev_fd = -1;
    struct stat lst;
    char *resolved = NULL;
    size_t dev_len;
    int rc;

    if (!sysfs_dir || sysfs_dir[0] != '/' || !out_dirfd)
        return -ELOOP;
    len = strnlen(sysfs_dir, sizeof(clean));
    if (len == 0u || len >= sizeof(clean))
        return -ENAMETOOLONG;

    memcpy(clean, sysfs_dir, len + 1u);
    if (len > 1u && clean[len - 1u] == '/')
        clean[--len] = '\0';

    if (strstr(clean, "//") != NULL ||
        strstr(clean, "/./") != NULL ||
        strstr(clean, "/../") != NULL ||
        (len >= 2u && strcmp(clean + len - 2u, "/.") == 0) ||
        (len >= 3u && strcmp(clean + len - 3u, "/..") == 0))
        return -ELOOP;

    scan = clean;
    while ((scan = strstr(scan, kMarker)) != NULL) {
        last_m = scan;
        scan += 1;
    }
    if (!last_m)
        return -ELOOP;

    leaf = last_m + marker_len;
    if (leaf[0] == '\0' || strchr(leaf, '/') != NULL ||
        strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0)
        return -ELOOP;

    pfx_len = (size_t)(last_m - clean);
    if (pfx_len + (marker_len - 1u) >= sizeof(class_dir) ||
        pfx_len + 12u >= sizeof(devices_dir))
        return -ENAMETOOLONG;

    if (pfx_len > 0u) {
        memcpy(class_dir, clean, pfx_len);
        memcpy(devices_dir, clean, pfx_len);
    }
    memcpy(class_dir + pfx_len, "/sys/class/devfreq", 19u);
    memcpy(devices_dir + pfx_len, "/sys/devices", 13u);

    if (open_dir_nofollow(class_dir, &class_fd) != 0)
        return -ELOOP;
    if (open_dir_nofollow(devices_dir, &dev_fd) != 0) {
        close(class_fd);
        return -ELOOP;
    }
    if (fstatat(class_fd, leaf, &lst, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISLNK(lst.st_mode)) {
        close(dev_fd);
        close(class_fd);
        return -ELOOP;
    }
    close(class_fd);

    resolved = realpath(clean, NULL);
    if (!resolved) {
        int saved_err = errno;
        close(dev_fd);
        return (saved_err == ENOMEM) ? -ENOMEM : -ELOOP;
    }

    /*
     * Pin traversal directly to the already-verified dev_fd rather than
     * re-walking devices_dir from '/', eliminating any TOCTOU swap window on
     * devices_dir while still enforcing O_NOFOLLOW on every subpath component.
     */
    dev_len = strlen(devices_dir);
    if (dev_len == 0u ||
        strncmp(resolved, devices_dir, dev_len) != 0 ||
        resolved[dev_len] != '/' ||
        resolved[dev_len + 1u] == '\0') {
        free(resolved);
        close(dev_fd);
        return -ELOOP;
    }

    rc = open_dir_nofollow_from(dev_fd, resolved + dev_len + 1u, out_dirfd);
    free(resolved);
    return rc;
}

static int read_sysfs_u32_at(int dirfd, const char *leaf, uint32_t *out_val)
{
    char tmp[65];
    struct stat st;
    int fd;
    size_t len = 0u;
    char *endp = NULL;
    unsigned long long v;
    int rc;

    if (dirfd < 0 || !leaf || leaf[0] == '\0' || strchr(leaf, '/') != NULL ||
        strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0 || !out_val)
        return -EINVAL;

    /*
     * Linux sysfs/kernfs attributes report st_size == PAGE_SIZE (4096) while
     * read() returns only a few bytes before EOF, so stream up to 64 bytes
     * instead of enforcing exact st_size byte count. Always enforce O_NOFOLLOW
     * on attribute leaf files under the pinned directory fd.
     */
    fd = openat(dirfd, leaf, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -errno;

    if (fstat(fd, &st) != 0) {
        rc = -errno;
        close(fd);
        return rc;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }

    while (len < sizeof(tmp)) {
        ssize_t rn = read(fd, tmp + len, sizeof(tmp) - len);
        if (rn < 0) {
            if (errno == EINTR)
                continue;
            rc = -errno;
            close(fd);
            return rc;
        }
        if (rn == 0)
            break;
        len += (size_t)rn;
    }
    close(fd);

    if (len == 0u)
        return -EBADMSG;
    if (len >= sizeof(tmp))
        return -EFBIG;
    if (memchr(tmp, '\0', len) != NULL)
        return -EBADMSG;
    tmp[len] = '\0';

    while (len > 0u &&
           (tmp[len - 1u] == '\n' || tmp[len - 1u] == '\r' ||
            tmp[len - 1u] == ' ' || tmp[len - 1u] == '\t')) {
        tmp[--len] = '\0';
    }
    if (len == 0u || tmp[0] < '0' || tmp[0] > '9')
        return -EBADMSG;

    errno = 0;
    v = strtoull(tmp, &endp, 10);
    if (errno != 0 || !endp || *endp != '\0' || v > UINT32_MAX)
        return -EBADMSG;
    *out_val = (uint32_t)v;
    return 0;
}

XRING_NPU_API int xring_npu_read_sysfs_devfreq(const char *sysfs_dir,
                                               uint32_t *out_cur_hz,
                                               uint32_t *out_min_hz,
                                               uint32_t *out_max_hz)
{
    uint32_t cur = 0u, mn = 0u, mx = 0u;
    int dirfd = -1;
    int rc;

    if (!sysfs_dir || sysfs_dir[0] == '\0')
        return -EINVAL;

    rc = open_dir_nofollow(sysfs_dir, &dirfd);
    if (rc == -ELOOP)
        rc = open_sysfs_devfreq_symlink_confined(sysfs_dir, &dirfd);
    if (rc != 0)
        return rc;

    rc = read_sysfs_u32_at(dirfd, "cur_freq", &cur);
    if (rc != 0) {
        close(dirfd);
        return rc;
    }
    rc = read_sysfs_u32_at(dirfd, "min_freq", &mn);
    if (rc == -ELOOP || rc == -EINVAL || rc == -EFBIG) {
        close(dirfd);
        return rc;
    }
    if (rc != 0)
        mn = 0u;
    rc = read_sysfs_u32_at(dirfd, "max_freq", &mx);
    if (rc == -ELOOP || rc == -EINVAL || rc == -EFBIG) {
        close(dirfd);
        return rc;
    }
    if (rc != 0)
        mx = 0u;
    close(dirfd);

    if (out_cur_hz) *out_cur_hz = cur;
    if (out_min_hz) *out_min_hz = mn;
    if (out_max_hz) *out_max_hz = mx;
    return 0;
}

/* ---------------- Default POSIX chardev backend ---------------- */

static int posix_open_chr(void *ctx, const char *path, int flags)
{
    char base[256];
    struct stat st;
    int dirfd = -1;
    int fd;
    int rc;

    (void)ctx;
    if (!path || path[0] == '\0')
        return -EINVAL;
    rc = open_parent_dir_nofollow(path, &dirfd, base, sizeof(base));
    if (rc != 0)
        return rc;
    fd = openat(dirfd, base, flags | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    rc = (fd < 0) ? -errno : 0;
    close(dirfd);
    if (fd < 0)
        return rc;
    if (fstat(fd, &st) != 0) {
        rc = -errno;
        close(fd);
        return rc;
    }
    if (!S_ISCHR(st.st_mode)) {
        close(fd);
        return -ENODEV;
    }
    return fd;
}

static int posix_close_chr(void *ctx, int fd)
{
    (void)ctx;
    if (fd < 0)
        return -EBADF;
    return (close(fd) == 0) ? 0 : -errno;
}

static int posix_ioctl_chr(void *ctx, int fd, uint32_t req, void *arg)
{
    int rc;

    (void)ctx;
    if (fd < 0)
        return -EBADF;
#if defined(__OHOS__) || defined(__ANDROID__)
    rc = ioctl(fd, (int)req, arg);
#else
    rc = ioctl(fd, (unsigned long)req, arg);
#endif
    return (rc < 0) ? -errno : rc;
}

static uint64_t monotonic_now_ns(void)
{
    struct timespec ts;

    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0u;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0)
        return 0u;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

XRING_NPU_API int64_t xring_npu_posix_read_timeout(int fd, void *buf, size_t len,
                                                   uint32_t timeout_ms)
{
    uint64_t start_ns;
    uint64_t timeout_ns;
    uint64_t deadline_ns;

    if (fd < 0 || !buf || len == 0u)
        return -EINVAL;

    start_ns = monotonic_now_ns();
    timeout_ns = (uint64_t)timeout_ms * UINT64_C(1000000);
    deadline_ns = (start_ns > UINT64_MAX - timeout_ns)
                      ? UINT64_MAX
                      : (start_ns + timeout_ns);

    for (;;) {
        ssize_t n = read(fd, buf, len);
        if (n >= 0)
            return (int64_t)n;
        if (errno == EINTR) {
            if (timeout_ms > 0u && monotonic_now_ns() >= deadline_ns)
                return -ETIMEDOUT;
            continue;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK)
            return -(int64_t)errno;

        if (timeout_ms == 0u)
            return -ETIMEDOUT;

        for (;;) {
            uint64_t now_ns = monotonic_now_ns();
            uint64_t rem_ns;
            uint64_t ms64;
            int rem_ms;
            struct pollfd pfd;
            int prc;

            if (now_ns >= deadline_ns)
                return -ETIMEDOUT;

            rem_ns = deadline_ns - now_ns;
            /* Round up to >= 1 ms so sub-millisecond remainder never busy-spins. */
            ms64 = (rem_ns + UINT64_C(999999)) / UINT64_C(1000000);
            if (ms64 == 0u)
                ms64 = 1u;
            if (ms64 > (uint64_t)INT_MAX)
                ms64 = (uint64_t)INT_MAX;
            rem_ms = (int)ms64;

            pfd.fd = fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            prc = poll(&pfd, 1, rem_ms);
            if (prc > 0) {
                if ((pfd.revents & POLLNVAL) != 0)
                    return -EBADF;
                /* POLLIN / POLLERR / POLLHUP -> retry read(). */
                break;
            }
            if (prc == 0) {
                if (monotonic_now_ns() >= deadline_ns)
                    return -ETIMEDOUT;
                continue;
            }
            if (errno == EINTR)
                continue; /* Recompute remaining deadline from CLOCK_MONOTONIC. */
            return -(int64_t)errno;
        }
    }
}

static int64_t posix_read_chr(void *ctx, int fd, void *buf, size_t len)
{
    const struct xring_npu_session *s = (const struct xring_npu_session *)ctx;
    uint32_t timeout_ms = XRING_NPU_RPMSG_WAIT_TIMEOUT_MS;

    if (s) {
        uint32_t cfg_ms = (uint32_t)atomic_load(&s->rpmsg_read_timeout_ms);
        if (cfg_ms > 0u)
            timeout_ms = cfg_ms;
    }
    return xring_npu_posix_read_timeout(fd, buf, len, timeout_ms);
}

static int64_t posix_write_chr(void *ctx, int fd, const void *buf, size_t len)
{
    ssize_t n;

    (void)ctx;
    if (fd < 0 || !buf)
        return -EINVAL;
    do {
        n = write(fd, buf, len);
    } while (n < 0 && errno == EINTR);
    return (n < 0) ? -(int64_t)errno : (int64_t)n;
}

static uint64_t posix_now_ms(void *ctx)
{
    struct timespec ts;

    (void)ctx;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0u;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void posix_sleep_us(void *ctx, uint32_t us)
{
    struct timespec ts;

    (void)ctx;
    if (us == 0u)
        return;
    ts.tv_sec = (time_t)(us / 1000000u);
    ts.tv_nsec = (long)((us % 1000000u) * 1000u);
    (void)nanosleep(&ts, NULL);
}

static void *posix_mmap_dmabuf(void *ctx, int fd, size_t len)
{
    void *p;

    (void)ctx;
    if (fd < 0 || len == 0u)
        return NULL;
    p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    return (p == MAP_FAILED) ? NULL : p;
}

static int posix_munmap_dmabuf(void *ctx, void *addr, size_t len)
{
    (void)ctx;
    if (!addr || len == 0u)
        return -EINVAL;
    return (munmap(addr, len) == 0) ? 0 : -errno;
}

static int posix_backing_id(void *ctx, int fd, uint64_t *out_dev, uint64_t *out_ino)
{
    struct stat st;

    (void)ctx;
    if (fd < 0 || !out_dev || !out_ino)
        return -EINVAL;
    if (fstat(fd, &st) != 0)
        return -errno;
    *out_dev = (uint64_t)st.st_dev;
    *out_ino = (uint64_t)st.st_ino;
    return 0;
}

static uint32_t current_tid_u32(void)
{
#if defined(__linux__) && defined(SYS_gettid)
    long t = syscall(SYS_gettid);
    if (t > 0)
        return (uint32_t)t;
#endif
    return (uint32_t)getpid();
}

static uint64_t decode_nuttx_timespec_us(uint64_t raw)
{
    uint32_t sec = (uint32_t)(raw & 0xFFFFFFFFu);
    uint32_t nsec = (uint32_t)(raw >> 32);
    return (uint64_t)sec * UINT64_C(1000000) + (uint64_t)nsec / UINT64_C(1000);
}

static bool nuttx_timespec_gt(uint64_t a, uint64_t b)
{
    uint32_t a_sec = (uint32_t)(a & 0xFFFFFFFFu);
    uint32_t a_nsec = (uint32_t)(a >> 32);
    uint32_t b_sec = (uint32_t)(b & 0xFFFFFFFFu);
    uint32_t b_nsec = (uint32_t)(b >> 32);
    return (a_sec > b_sec) || (a_sec == b_sec && a_nsec > b_nsec);
}

static uint64_t calc_hw_time_us(uint64_t ts_recv, uint64_t ts_fw, uint64_t ts_hw)
{
    uint32_t recv_hi = (uint32_t)(ts_recv >> 32);
    uint32_t fw_hi = (uint32_t)(ts_fw >> 32);
    uint32_t hw_hi = (uint32_t)(ts_hw >> 32);
    bool is_nuttx_timespec =
        (hw_hi != 0u && hw_hi < 1000000000u) ||
        (recv_hi != 0u && recv_hi < 1000000000u) ||
        (fw_hi != 0u && fw_hi < 1000000000u);

    /*
     * Live XRING O1 NuttX MCU firmware packs +0x14/+0x1C/+0x24 as elapsed
     * durations `struct timespec { uint32_t tv_sec; uint32_t tv_nsec; }`
     * (lo=sec, hi=nsec in [0, 999999999]; NOT monotonic wall clocks). Decode
     * ts_hw directly as tv_sec * 1e6 + tv_nsec / 1e3 without subtracting ts_fw,
     * while preserving monotonic 64-bit microsecond counters (all hi == 0) in
     * offline mock tests.
     *
     * Live silicon #231 (relu/maxpool/add_u8) observed encrypted npu.img
     * firmware occasionally placing an unsubtracted wall-clock end time into
     * +0x24 ts_hw (tv_sec matching uptime) while ts_recv and ts_fw stay valid
     * elapsed durations (ts_recv >= ts_fw). When a valid non-zero ts_recv is
     * present and decoded ts_hw exceeds ts_recv (or hw_hi >= 1e9), safely fall
     * back to ts_fw (clamped to ts_recv if ts_fw itself exceeds ts_recv or is
     * malformed). If ts_recv is absent or malformed (recv_hi >= 1e9) while a
     * valid non-zero ts_fw is present, apply the same fallback against ts_fw so
     * wall-clock or malformed ts_hw cannot bypass the guard.
     */
    if (is_nuttx_timespec) {
        bool recv_valid = (ts_recv != 0u && recv_hi < UINT32_C(1000000000));
        bool fw_valid   = (fw_hi < UINT32_C(1000000000));
        bool hw_bad     = (hw_hi >= UINT32_C(1000000000));
        if (recv_valid) {
            if (hw_bad || nuttx_timespec_gt(ts_hw, ts_recv)) {
                if (fw_valid && !nuttx_timespec_gt(ts_fw, ts_recv))
                    return decode_nuttx_timespec_us(ts_fw);
                return decode_nuttx_timespec_us(ts_recv);
            }
        } else if (ts_fw != 0u && fw_valid &&
                   (hw_bad || nuttx_timespec_gt(ts_hw, ts_fw))) {
            return decode_nuttx_timespec_us(ts_fw);
        }
        return decode_nuttx_timespec_us(ts_hw);
    }
    if (ts_fw != 0u && ts_hw >= ts_fw)
        return ts_hw - ts_fw;
    if (ts_recv != 0u && ts_hw >= ts_recv)
        return ts_hw - ts_recv;
    return ts_hw;
}

/* ---------------- Deterministic virtual /dev/hpc-* mock backend ---------------- */

static const char *path_leaf(const char *path)
{
    const char *s = strrchr(path, '/');
    return s ? (s + 1) : path;
}

static struct xring_npu_mock_rpmsg_ep *mock_find_rpmsg_ep(struct xring_npu_mock_dev *m, int fd)
{
    uint32_t i;

    if (fd == MOCK_FD_RPMSG && m->ctrl_ep.active)
        return &m->ctrl_ep;
    for (i = 0u; i < XRING_NPU_MOCK_MAX_RPMSG_STREAMS; i++) {
        if (m->stream_eps[i].active && m->stream_eps[i].fd == fd)
            return &m->stream_eps[i];
    }
    return NULL;
}

static struct xring_npu_mock_dmabuf *mock_find_dmabuf_fd(struct xring_npu_mock_dev *m, int32_t fd)
{
    uint32_t i;

    for (i = 0u; i < XRING_NPU_MOCK_MAX_DMABUFS; i++) {
        if (m->dmabufs[i].active && m->dmabufs[i].fd == fd)
            return &m->dmabufs[i];
    }
    return NULL;
}

static struct xring_npu_mock_dmabuf *mock_find_dmabuf_mcu_range_ex(struct xring_npu_mock_dev *m,
                                                                   uint32_t mcu_va,
                                                                   uint32_t span,
                                                                   uint32_t *out_off,
                                                                   uint32_t *out_eff_len)
{
    uint32_t i;

    if (mcu_va == 0u || span == 0u)
        return NULL;
    for (i = 0u; i < XRING_NPU_MAX_BUF_SLOTS; i++) {
        if (m->maps[i].active && m->maps[i].mcu_da != 0u && mcu_va >= m->maps[i].mcu_da) {
            uint64_t off = (uint64_t)(mcu_va - m->maps[i].mcu_da);
            struct xring_npu_mock_dmabuf *db = mock_find_dmabuf_fd(m, m->maps[i].fd);
            uint64_t eff_len;
            if (!db || !db->backing)
                continue;
            /* Hard-bound accessible range to min(mapping_len, actual backing_len) without overflow */
            eff_len = ((uint64_t)m->maps[i].size < (uint64_t)db->size)
                          ? (uint64_t)m->maps[i].size
                          : (uint64_t)db->size;
            if (off <= eff_len && (uint64_t)span <= eff_len - off) {
                if (out_off)
                    *out_off = (uint32_t)off;
                if (out_eff_len)
                    *out_eff_len = (uint32_t)eff_len;
                return db;
            }
        }
    }
    return NULL;
}

static struct xring_npu_mock_dmabuf *mock_find_dmabuf_mcu_range(struct xring_npu_mock_dev *m,
                                                                uint32_t mcu_va,
                                                                uint32_t span,
                                                                uint32_t *out_off)
{
    return mock_find_dmabuf_mcu_range_ex(m, mcu_va, span, out_off, NULL);
}

static struct xring_npu_mock_dmabuf *mock_find_dmabuf_vip_range_ex(struct xring_npu_mock_dev *m,
                                                                   uint32_t vip_da,
                                                                   uint32_t span,
                                                                   uint32_t *out_off,
                                                                   uint32_t *out_eff_len)
{
    uint32_t i;

    if (vip_da == 0u || span == 0u)
        return NULL;
    for (i = 0u; i < XRING_NPU_MAX_BUF_SLOTS; i++) {
        if (m->maps[i].active && m->maps[i].vip_da != 0u && vip_da >= m->maps[i].vip_da) {
            uint64_t off = (uint64_t)(vip_da - m->maps[i].vip_da);
            struct xring_npu_mock_dmabuf *db = mock_find_dmabuf_fd(m, m->maps[i].fd);
            uint64_t eff_len;
            if (!db || !db->backing)
                continue;
            /* Hard-bound accessible range to min(mapping_len, actual backing_len) without overflow */
            eff_len = ((uint64_t)m->maps[i].size < (uint64_t)db->size)
                          ? (uint64_t)m->maps[i].size
                          : (uint64_t)db->size;
            if (off <= eff_len && (uint64_t)span <= eff_len - off) {
                if (out_off)
                    *out_off = (uint32_t)off;
                if (out_eff_len)
                    *out_eff_len = (uint32_t)eff_len;
                return db;
            }
        }
    }
    return NULL;
}

static struct xring_npu_mock_dmabuf *mock_find_dmabuf_vip_range(struct xring_npu_mock_dev *m,
                                                                uint32_t vip_da,
                                                                uint32_t span,
                                                                uint32_t *out_off)
{
    return mock_find_dmabuf_vip_range_ex(m, vip_da, span, out_off, NULL);
}

static bool mock_dmabuf_is_mapped(const struct xring_npu_mock_dev *m, int32_t fd)
{
    uint32_t i;

    for (i = 0u; i < XRING_NPU_MAX_BUF_SLOTS; i++) {
        if (m->maps[i].active && m->maps[i].fd == fd)
            return true;
    }
    return false;
}

static bool mock_id_table_has(const uint32_t *arr, const bool *used,
                              uint32_t cap, uint32_t id)
{
    uint32_t i;

    for (i = 0u; i < cap; i++) {
        if (used[i] && arr[i] == id)
            return true;
    }
    return false;
}

static bool mock_id_table_del(uint32_t *arr, bool *used,
                              uint32_t cap, uint32_t id)
{
    uint32_t i;

    for (i = 0u; i < cap; i++) {
        if (used[i] && arr[i] == id) {
            used[i] = false;
            arr[i] = 0u;
            return true;
        }
    }
    return false;
}

static int mock_open(void *ctx, const char *path, int flags)
{
    struct xring_npu_mock_dev *m = (struct xring_npu_mock_dev *)ctx;
    const char *leaf;
    int rc = -ENOENT;

    (void)flags;
    if (!m || !path)
        return -EINVAL;
    leaf = path_leaf(path);

    pthread_mutex_lock(&m->lock);
    if (strcmp(leaf, "hpc-cdev") == 0) {
        if (m->cdev_open) {
            rc = -EBUSY;
        } else {
            m->cdev_open = true;
            m->open_fd_count++;
            rc = MOCK_FD_CDEV;
        }
    } else if (strcmp(leaf, "hpc-rpmsg") == 0) {
        if (m->rpmsg_open_enodev_count > 0u) {
            m->rpmsg_open_enodev_count--;
            rc = -ENODEV;
        } else if (!m->powered_on) {
            rc = -ENODEV;
        } else if (!m->ctrl_ep.active) {
            memset(&m->ctrl_ep, 0, sizeof(m->ctrl_ep));
            m->ctrl_ep.active = true;
            m->ctrl_ep.fd = MOCK_FD_RPMSG;
            m->rpmsg_open = true;
            m->rpmsg_fd_closed_flag = false;
            m->open_fd_count++;
            rc = MOCK_FD_RPMSG;
        } else if (m->inject_stream_open_fail) {
            rc = -EIO;
        } else {
            uint32_t i;
            rc = -EMFILE;
            for (i = 0u; i < XRING_NPU_MOCK_MAX_RPMSG_STREAMS; i++) {
                if (!m->stream_eps[i].active) {
                    memset(&m->stream_eps[i], 0, sizeof(m->stream_eps[i]));
                    m->stream_eps[i].active = true;
                    m->stream_eps[i].fd = (int32_t)(MOCK_FD_RPMSG_STREAM_BASE + (int)i);
                    m->open_fd_count++;
                    rc = m->stream_eps[i].fd;
                    break;
                }
            }
        }
    } else if (strcmp(leaf, "hpc-heap") == 0) {
        if (m->heap_open) {
            rc = -EBUSY;
        } else {
            m->heap_open = true;
            m->open_fd_count++;
            rc = MOCK_FD_HEAP;
        }
    } else if (strcmp(leaf, "ocm-buf") == 0) {
        if (m->ocm_open) {
            rc = -EBUSY;
        } else {
            m->ocm_open = true;
            m->open_fd_count++;
            rc = MOCK_FD_OCM;
        }
    } else if (strcmp(leaf, "npu_freq_qos_min") == 0) {
        if (m->qos_min_open) {
            rc = -EBUSY;
        } else {
            m->qos_min_open = true;
            m->open_fd_count++;
            rc = MOCK_FD_QOS_MIN;
        }
    } else if (strcmp(leaf, "npu_freq_qos_max") == 0) {
        if (m->qos_max_open) {
            rc = -EBUSY;
        } else {
            m->qos_max_open = true;
            m->open_fd_count++;
            rc = MOCK_FD_QOS_MAX;
        }
    } else if (strcmp(leaf, "system") == 0 && strstr(path, "dma_heap") != NULL) {
        if (m->dma_heap_open) {
            rc = -EBUSY;
        } else {
            m->dma_heap_open = true;
            m->open_fd_count++;
            rc = MOCK_FD_DMA_HEAP;
        }
    }
    pthread_mutex_unlock(&m->lock);
    return rc;
}

static int mock_close(void *ctx, int fd)
{
    struct xring_npu_mock_dev *m = (struct xring_npu_mock_dev *)ctx;
    int rc = 0;

    if (!m)
        return -EINVAL;

    pthread_mutex_lock(&m->lock);
    switch (fd) {
    case MOCK_FD_CDEV:
        if (!m->cdev_open) { rc = -EBADF; break; }
        m->cdev_open = false;
        if (m->powered_on) {
            m->powered_on = false;
            m->shutdown_count++;
        }
        m->open_fd_count--;
        break;
    case MOCK_FD_RPMSG:
        if (!m->ctrl_ep.active) { rc = -EBADF; break; }
        memset(&m->ctrl_ep, 0, sizeof(m->ctrl_ep));
        memset(m->maps, 0, sizeof(m->maps));
        m->rpmsg_open = false;
        m->open_fd_count--;
        break;
    case MOCK_FD_HEAP:
        if (!m->heap_open) { rc = -EBADF; break; }
        m->heap_open = false;
        m->open_fd_count--;
        break;
    case MOCK_FD_OCM:
        if (!m->ocm_open) { rc = -EBADF; break; }
        m->ocm_open = false;
        /* Virtual/K-6 teardown contract (stock xring_ocm.c:503 ocm_release is a no-op). */
        m->ocm_used_bytes = 0u;
        m->ocm_idr_mask = 0u;
        m->open_fd_count--;
        break;
    case MOCK_FD_QOS_MIN:
        if (!m->qos_min_open) { rc = -EBADF; break; }
        m->qos_min_open = false;
        m->voted_min_hz = 0u;
        m->open_fd_count--;
        break;
    case MOCK_FD_QOS_MAX:
        if (!m->qos_max_open) { rc = -EBADF; break; }
        m->qos_max_open = false;
        m->voted_max_hz = XRING_NPU_OPP4_HZ;
        m->open_fd_count--;
        break;
    case MOCK_FD_DMA_HEAP:
        if (!m->dma_heap_open) { rc = -EBADF; break; }
        m->dma_heap_open = false;
        m->open_fd_count--;
        break;
    default:
        if (fd >= MOCK_FD_RPMSG_STREAM_BASE &&
            fd < MOCK_FD_RPMSG_STREAM_BASE + (int)XRING_NPU_MOCK_MAX_RPMSG_STREAMS) {
            uint32_t idx = (uint32_t)(fd - MOCK_FD_RPMSG_STREAM_BASE);
            if (!m->stream_eps[idx].active) {
                rc = -EBADF;
            } else {
                m->active_stream_used[idx] = false;
                m->active_stream_ids[idx] = 0u;
                memset(&m->stream_eps[idx], 0, sizeof(m->stream_eps[idx]));
                m->open_fd_count--;
            }
        } else if (fd >= MOCK_FD_DMABUF_BASE &&
                   fd < MOCK_FD_DMABUF_BASE + (int)XRING_NPU_MOCK_MAX_DMABUFS) {
            uint32_t idx = (uint32_t)(fd - MOCK_FD_DMABUF_BASE);
            if (!m->dmabufs[idx].active) {
                rc = -EBADF;
            } else {
                void *backing_ptr = m->dmabufs[idx].backing;
                bool shared = false;
                uint32_t j;
                for (j = 0u; j < XRING_NPU_MOCK_MAX_DMABUFS; j++) {
                    if (j != idx && m->dmabufs[j].active &&
                        m->dmabufs[j].backing == backing_ptr && backing_ptr != NULL) {
                        shared = true;
                        break;
                    }
                }
                if (!shared)
                    free(backing_ptr);
                memset(&m->dmabufs[idx], 0, sizeof(m->dmabufs[idx]));
                m->open_fd_count--;
            }
        } else {
            rc = -EBADF;
        }
        break;
    }
    pthread_mutex_unlock(&m->lock);
    return rc;
}

static int mock_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    struct xring_npu_mock_dev *m = (struct xring_npu_mock_dev *)ctx;
    struct xring_npu_mock_rpmsg_ep *ep;
    struct xring_npu_mock_dmabuf *db;
    int rc = -EINVAL;

    if (!m)
        return -EINVAL;

    pthread_mutex_lock(&m->lock);
    m->ioctl_count++;

    ep = mock_find_rpmsg_ep(m, fd);
    db = mock_find_dmabuf_fd(m, (int32_t)fd);

    if (fd == MOCK_FD_CDEV && m->cdev_open) {
        if (req == XRING_NPU_IOC_HDEV_BOOT) {
            if (m->inject_boot_fail) {
                rc = -EIO;
            } else {
                if (!m->powered_on) {
                    m->powered_on = true;
                    m->boot_count++;
                }
                rc = 0;
            }
        } else if (req == XRING_NPU_IOC_HDEV_QUERY_BOOT_STATUS) {
            rc = m->powered_on ? 1 : 0;
        } else if (req == XRING_NPU_IOC_HDEV_QUERY_TEMP) {
            struct xring_npu_hpc_tsens_info *ti = (struct xring_npu_hpc_tsens_info *)arg;
            if (!ti) {
                rc = -EFAULT;
            } else {
                ti->temp = m->temp_mc;
                rc = 0;
            }
        } else {
            m->illegal_ioctl_count++;
            rc = -EINVAL;
        }
    } else if (fd == MOCK_FD_HEAP && m->heap_open) {
        if (req == XRING_NPU_IOC_HDEV_MEM_HEAP_ALLOC) {
            int32_t *out_id = (int32_t *)arg;
            if (!out_id) {
                rc = -EFAULT;
            } else if (m->inject_heap_exhaust) {
                rc = -ENOMEM;
            } else {
                int32_t id = m->next_idr;
                m->next_idr = (id + 1 >= XRING_NPU_VIP_HEAP_IDR_MAX_EXCL)
                              ? XRING_NPU_VIP_HEAP_IDR_MIN : (id + 1);
                *out_id = id;
                rc = 0;
            }
        } else {
            m->illegal_ioctl_count++;
            rc = -EINVAL;
        }
    } else if (ep != NULL) {
        if (req == XRING_NPU_IOC_HDEV_DMA_BUFF_MAP && fd == MOCK_FD_RPMSG) {
            struct xring_npu_hpc_rpmsg_mem_info *mi = (struct xring_npu_hpc_rpmsg_mem_info *)arg;
            uint32_t i;
            bool ov = false;
            uint32_t span;
            if (!mi) {
                rc = -EFAULT;
            } else if (m->inject_map_fail) {
                mi->heap_status = 1;
                rc = -ENOMEM;
            } else if (mi->idr < XRING_NPU_VIP_HEAP_IDR_MIN ||
                       mi->idr >= XRING_NPU_VIP_HEAP_IDR_MAX_EXCL ||
                       mi->size == 0u ||
                       mi->type >= (uint32_t)XRING_NPU_HPC_MEM_BUF_TYPE_MAX ||
                       mi->mcu.pad[0] != 0u || mi->mcu.pad[1] != 0u ||
                       mi->vip.pad[0] != 0u || mi->vip.pad[1] != 0u) {
                rc = -EINVAL;
            } else {
                span = align_page_u32(mi->size, &ov);
                if (ov || span == 0u) {
                    rc = -ENOMEM;
                } else {
                    int free_i = -1;
                    bool dup_active = false;
                    for (i = 0u; i < XRING_NPU_MAX_BUF_SLOTS; i++) {
                        if (m->maps[i].active) {
                            if (m->maps[i].fd == mi->fd && m->maps[i].size == mi->size)
                                dup_active = true;
                        } else if (free_i < 0) {
                            free_i = (int)i;
                        }
                    }
                    if (dup_active) {
                        rc = -EEXIST;
                    } else if (free_i < 0) {
                        mi->heap_status = 1;
                        rc = -ENOMEM;
                    } else {
                        uint32_t vip_span = span + (mi->vip.flag4k ? XRING_NPU_PAGE_SIZE : 0u);
                        uint32_t vda = 0u, mda = 0u;
                        uint32_t next_vda = m->next_vip_da;
                        uint32_t next_mda = m->next_mcu_da;
                        bool ok = true;
                        if (mi->vip.flag4k && vip_span < span)
                            ok = false;
                        if (ok && mi->vip.flag) {
                            if ((uint64_t)next_vda + (uint64_t)vip_span > UINT64_C(0x100000000)) {
                                ok = false;
                            } else {
                                vda = next_vda;
                                next_vda += vip_span;
                            }
                        }
                        if (ok && mi->mcu.flag) {
                            uint64_t mcu_end = (uint64_t)XRING_NPU_MCU_IOVA_START + XRING_NPU_MCU_IOVA_LEN;
                            if ((uint64_t)next_mda + (uint64_t)span > mcu_end) {
                                ok = false;
                            } else {
                                mda = next_mda;
                                next_mda += span;
                            }
                        }
                        if (!ok) {
                            mi->heap_status = 1;
                            rc = -ENOMEM;
                        } else {
                            m->next_vip_da = next_vda;
                            m->next_mcu_da = next_mda;
                            mi->heap_status = 0;
                            mi->vip.sid = 4 + mi->idr;  /* O1_hpc.dtsi: 0x5..0xB */
                            mi->vip.ssid = 10 + mi->idr;/* O1_hpc.dtsi: 0xB..0x11 */
                            mi->vip.da = vda;
                            if (mi->mcu.flag) {
                                mi->mcu.sid = 0xC;
                                mi->mcu.ssid = 0x12;
                                mi->mcu.da = mda;
                            }
                            m->maps[free_i].active = true;
                            m->maps[free_i].fd = mi->fd;
                            m->maps[free_i].size = mi->size;
                            m->maps[free_i].type = mi->type;
                            m->maps[free_i].idr = mi->idr;
                            m->maps[free_i].vip_da = vda;
                            m->maps[free_i].mcu_da = mda;
                            m->maps[free_i].flag4k = (mi->vip.flag4k != 0u);
                            rc = 0;
                        }
                    }
                }
            }
        } else if (req == XRING_NPU_IOC_HDEV_DMA_BUFF_UNMAP && fd == MOCK_FD_RPMSG) {
            struct xring_npu_hpc_rpmsg_mem_info *mi = (struct xring_npu_hpc_rpmsg_mem_info *)arg;
            uint32_t i;
            if (!mi) {
                rc = -EFAULT;
            } else if (m->inject_unmap_fail) {
                rc = -EIO;
            } else {
                rc = 0;
                for (i = 0u; i < XRING_NPU_MAX_BUF_SLOTS; i++) {
                    if (m->maps[i].active &&
                        m->maps[i].fd == mi->fd &&
                        m->maps[i].size == mi->size) {
                        if (m->maps[i].type == (uint32_t)XRING_NPU_HPC_MEM_BUF_OCM) {
                            bool ov = false;
                            uint32_t ps = align_page_u32(m->maps[i].size, &ov);
                            if (!ov && m->ocm_used_bytes >= ps)
                                m->ocm_used_bytes -= ps;
                            if (m->maps[i].fd >= XRING_NPU_OCM_IDR_MIN &&
                                m->maps[i].fd < XRING_NPU_OCM_IDR_MAX_EXCL)
                                m->ocm_idr_mask &= ~(1u << (uint32_t)m->maps[i].fd);
                        }
                        memset(&m->maps[i], 0, sizeof(m->maps[i]));
                        break;
                    }
                }
            }
        } else if (req == XRING_NPU_IOC_HDEV_RPMSG_FD_CLOSE) {
            ep->fd_closed_flag = true;
            if (fd == MOCK_FD_RPMSG)
                m->rpmsg_fd_closed_flag = true;
            rc = 0;
        } else {
            m->illegal_ioctl_count++;
            rc = -EINVAL;
        }
    } else if (fd == MOCK_FD_OCM && m->ocm_open) {
        if (req == XRING_NPU_IOC_OCM_ALLOC) {
            struct xring_npu_ocm_buf_info *oi = (struct xring_npu_ocm_buf_info *)arg;
            bool ov = false;
            uint32_t ps;
            if (!oi) {
                rc = -EFAULT;
            } else if (oi->size == 0u) {
                rc = -EINVAL;
            } else {
                ps = align_page_u32(oi->size, &ov);
                if (ov || ps > XRING_NPU_OCM_USABLE_PAGE_BYTES ||
                    m->ocm_used_bytes > XRING_NPU_OCM_USABLE_PAGE_BYTES - ps) {
                    rc = -ENOMEM;
                } else {
                    int32_t ofd = -1;
                    int32_t span_ids = XRING_NPU_OCM_IDR_MAX_EXCL - XRING_NPU_OCM_IDR_MIN;
                    int32_t k;
                    for (k = 0; k < span_ids; k++) {
                        int32_t cand = XRING_NPU_OCM_IDR_MIN +
                            ((m->next_ocm_fd - XRING_NPU_OCM_IDR_MIN + k) % span_ids);
                        if ((m->ocm_idr_mask & (1u << (uint32_t)cand)) == 0u) {
                            ofd = cand;
                            break;
                        }
                    }
                    if (ofd < 0) {
                        rc = -ENOMEM;
                    } else {
                        m->ocm_idr_mask |= (1u << (uint32_t)ofd);
                        m->next_ocm_fd = XRING_NPU_OCM_IDR_MIN +
                            ((ofd - XRING_NPU_OCM_IDR_MIN + 1) % span_ids);
                        m->ocm_used_bytes += ps;
                        oi->fd = ofd;
                        rc = 0;
                    }
                }
            }
        } else if (req == XRING_NPU_IOC_OCM_FREQ) {
            uint32_t *rate = (uint32_t *)arg;
            if (!rate || *rate >= (uint32_t)XRING_NPU_OCM_CLK_MAX) {
                rc = -EINVAL;
            } else {
                m->ocm_clk_rate = *rate;
                rc = 0;
            }
        } else {
            m->illegal_ioctl_count++;
            rc = -EINVAL;
        }
    } else if (fd == MOCK_FD_DMA_HEAP && m->dma_heap_open) {
        if (req == XRING_NPU_IOC_DMA_HEAP_ALLOC) {
            struct xring_npu_dma_heap_alloc_data *ad = (struct xring_npu_dma_heap_alloc_data *)arg;
            bool ov = false;
            uint32_t ps;
            uint32_t i;
            if (!ad) {
                rc = -EFAULT;
            } else if (ad->len == 0u || ad->len > XRING_NPU_NBG_MAX_TENSOR_BYTES || ad->heap_flags != 0u) {
                rc = -EINVAL;
            } else {
                ps = align_page_u32((uint32_t)ad->len, &ov);
                if (ov || ps == 0u) {
                    rc = -ENOMEM;
                } else {
                    int free_i = -1;
                    for (i = 0u; i < XRING_NPU_MOCK_MAX_DMABUFS; i++) {
                        if (!m->dmabufs[i].active) { free_i = (int)i; break; }
                    }
                    if (free_i < 0) {
                        rc = -ENOMEM;
                    } else {
                        void *mem = calloc(1u, ps);
                        if (!mem) {
                            rc = -ENOMEM;
                        } else {
                            memset(&m->dmabufs[free_i], 0, sizeof(m->dmabufs[free_i]));
                            m->dmabufs[free_i].active = true;
                            m->dmabufs[free_i].fd = (int32_t)(MOCK_FD_DMABUF_BASE + free_i);
                            m->dmabufs[free_i].size = ps;
                            m->next_dmabuf_backing_id++;
                            m->dmabufs[free_i].backing_id = m->next_dmabuf_backing_id;
                            m->dmabufs[free_i].backing = mem;
                            m->open_fd_count++;
                            m->dmabuf_alloc_count++;
                            ad->fd = (uint32_t)m->dmabufs[free_i].fd;
                            rc = 0;
                        }
                    }
                }
            }
        } else {
            m->illegal_ioctl_count++;
            rc = -EINVAL;
        }
    } else if (db != NULL) {
        if (req == XRING_NPU_IOC_DMA_BUF_SYNC) {
            struct xring_npu_dma_buf_sync *sy = (struct xring_npu_dma_buf_sync *)arg;
            if (!sy) {
                rc = -EFAULT;
            } else if (sy->flags == 0u ||
                       (sy->flags & ~(uint64_t)XRING_NPU_DMA_BUF_SYNC_VALID_FLAGS_MASK) != 0u ||
                       (sy->flags & (uint64_t)XRING_NPU_DMA_BUF_SYNC_RW) == 0u) {
                rc = -EINVAL;
            } else if (m->inject_sync_fail_flags != 0u &&
                       (sy->flags & (uint64_t)m->inject_sync_fail_flags) ==
                           (uint64_t)m->inject_sync_fail_flags &&
                       (m->inject_sync_fail_fd <= 0 || db->fd == m->inject_sync_fail_fd)) {
                if (m->inject_sync_fail_countdown > 0u) {
                    m->inject_sync_fail_countdown--;
                    if ((sy->flags & (uint64_t)XRING_NPU_DMA_BUF_SYNC_END) != 0u) {
                        db->sync_end_cnt++;
                        if (mock_dmabuf_is_mapped(m, db->fd))
                            db->sync_end_mapped_cnt++;
                        m->dmabuf_sync_end_count++;
                    } else {
                        db->sync_start_cnt++;
                        m->dmabuf_sync_start_count++;
                    }
                    db->last_sync_flags = (uint32_t)sy->flags;
                    rc = 0;
                } else {
                    rc = -EIO;
                }
            } else {
                if ((sy->flags & (uint64_t)XRING_NPU_DMA_BUF_SYNC_END) != 0u) {
                    db->sync_end_cnt++;
                    if (mock_dmabuf_is_mapped(m, db->fd))
                        db->sync_end_mapped_cnt++;
                    m->dmabuf_sync_end_count++;
                } else {
                    db->sync_start_cnt++;
                    m->dmabuf_sync_start_count++;
                }
                db->last_sync_flags = (uint32_t)sy->flags;
                rc = 0;
            }
        } else {
            m->illegal_ioctl_count++;
            rc = -EINVAL;
        }
    } else {
        m->illegal_ioctl_count++;
        rc = -EBADF;
    }

    pthread_mutex_unlock(&m->lock);
    return rc;
}

static int32_t mock_validate_ntd_dmabuf(struct xring_npu_mock_dev *m,
                                        uint32_t ntd_va, uint32_t ntd_len)
{
    struct xring_npu_mock_dmabuf *db;
    const uint8_t *base;
    struct xring_npu_ntd_wire_hdr hdr;
    uint32_t ntd_off = 0u;
    uint32_t ntd_eff = 0u;
    uint32_t vtd_ptr_off;
    uint32_t vtd0_va;
    uint32_t vtd0_off;
    struct xring_npu_vtd_wire vtd0;

    if (ntd_len < sizeof(hdr))
        return -EINVAL;
    db = mock_find_dmabuf_mcu_range_ex(m, ntd_va, ntd_len, &ntd_off, &ntd_eff);
    if (!db || !db->backing || ntd_off != 0u || ntd_len > db->size || ntd_len > ntd_eff)
        return -EFAULT; /* Reject unmapped/undersized/non-DMA-BUF NTD (never forge pass) */
    if (db->sync_end_mapped_cnt == 0u)
        return -EIO;
    base = (const uint8_t *)db->backing;
    memcpy(&hdr, base, sizeof(hdr));
    if (hdr.network_num == 0u || hdr.network_num > XRING_NPU_NTD_MAX_NETWORKS)
        return -EINVAL;
    if (hdr.vtd_ptr_arr_mcu_va < ntd_va)
        return -EINVAL;
    vtd_ptr_off = hdr.vtd_ptr_arr_mcu_va - ntd_va;
    if ((uint64_t)vtd_ptr_off + 4u > (uint64_t)ntd_len)
        return -EINVAL;
    vtd0_va = read_le32_rt(base + vtd_ptr_off);
    if (vtd0_va < ntd_va)
        return -EINVAL;
    vtd0_off = vtd0_va - ntd_va;
    if ((uint64_t)vtd0_off + sizeof(vtd0) > (uint64_t)ntd_len)
        return -EINVAL;
    memcpy(&vtd0, base + vtd0_off, sizeof(vtd0));
    if (vtd0.version != XRING_NPU_VTD_WIRE_VERSION)
        return -EBADMSG;
    return 0;
}

static int32_t mock_exec_patchio_transform(struct xring_npu_mock_dev *m,
                                           uint32_t ntd_mcu_va,
                                           uint32_t ntd_len,
                                           uint32_t patchio_va,
                                           uint32_t patchio_len)
{
    struct xring_npu_mock_dmabuf *pio_db;
    struct xring_npu_mock_dmabuf *ntd_db;
    struct xring_npu_mock_dmabuf *in_dbs[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_mock_dmabuf *out_dbs[XRING_NPU_NBG_MAX_TENSORS];
    uint32_t in_das[XRING_NPU_NBG_MAX_TENSORS];
    uint32_t out_das[XRING_NPU_NBG_MAX_TENSORS];
    uint32_t in_offs[XRING_NPU_NBG_MAX_TENSORS];
    uint32_t out_offs[XRING_NPU_NBG_MAX_TENSORS];
    uint32_t in_eff_lens[XRING_NPU_NBG_MAX_TENSORS];
    uint32_t out_eff_lens[XRING_NPU_NBG_MAX_TENSORS];
    uint32_t in_req_lens[XRING_NPU_NBG_MAX_TENSORS];
    uint32_t out_req_lens[XRING_NPU_NBG_MAX_TENSORS];
    uint32_t in_lens[XRING_NPU_NBG_MAX_TENSORS];
    uint8_t  in_folds[XRING_NPU_NBG_MAX_TENSORS];
    const uint8_t *p;
    const uint8_t *nb;
    uint32_t pio_off = 0u, pio_eff = 0u;
    uint32_t ntd_off = 0u, ntd_eff = 0u;
    uint32_t off = 0u;
    uint32_t in_cnt, out_cnt, i, o;
    uint8_t cmd_tag = 0x3Cu;
    bool is_linked_ntd = false;
    struct xring_npu_ntd_wire_hdr nh;
    struct xring_npu_vtd_wire vw;
    struct xring_npu_subtask_wire linked_sw;
    uint32_t linked_ip_arr_off = 0u;

    memset(in_dbs, 0, sizeof(in_dbs));
    memset(out_dbs, 0, sizeof(out_dbs));
    memset(in_das, 0, sizeof(in_das));
    memset(out_das, 0, sizeof(out_das));
    memset(in_offs, 0, sizeof(in_offs));
    memset(out_offs, 0, sizeof(out_offs));
    memset(in_eff_lens, 0, sizeof(in_eff_lens));
    memset(out_eff_lens, 0, sizeof(out_eff_lens));
    memset(in_req_lens, 0, sizeof(in_req_lens));
    memset(out_req_lens, 0, sizeof(out_req_lens));
    memset(in_lens, 0, sizeof(in_lens));
    memset(in_folds, 0, sizeof(in_folds));
    memset(&linked_sw, 0, sizeof(linked_sw));

    if (patchio_len < 8u)
        return -EINVAL;
    pio_db = mock_find_dmabuf_mcu_range_ex(m, patchio_va, patchio_len, &pio_off, &pio_eff);
    if (!pio_db || !pio_db->backing || pio_off != 0u ||
        patchio_len > pio_db->size || patchio_len > pio_eff)
        return -EFAULT; /* Reject missing/undersized PatchIO DMA-BUF backing (never forge pass) */
    if (pio_db->sync_end_mapped_cnt == 0u)
        return -EIO;

    p = (const uint8_t *)pio_db->backing;
    in_cnt = read_le32_rt(p + off);
    off += 4u;
    if (in_cnt == 0u || in_cnt > XRING_NPU_NBG_MAX_TENSORS)
        return -EINVAL;
    if ((uint64_t)off + (uint64_t)in_cnt * 4u + 4u > (uint64_t)patchio_len)
        return -EINVAL;
    for (i = 0u; i < in_cnt; i++) {
        in_das[i] = read_le32_rt(p + off);
        off += 4u;
        if (in_das[i] == 0u)
            return -EFAULT;
    }
    out_cnt = read_le32_rt(p + off);
    off += 4u;
    if (out_cnt == 0u || out_cnt > XRING_NPU_NBG_MAX_TENSORS)
        return -EINVAL;
    if ((uint64_t)off + (uint64_t)out_cnt * 4u > (uint64_t)patchio_len)
        return -EINVAL;
    for (o = 0u; o < out_cnt; o++) {
        out_das[o] = read_le32_rt(p + off);
        off += 4u;
        if (out_das[o] == 0u)
            return -EFAULT;
    }

    /*
     * Validate NTD command descriptors and extract exact required tensor byte lengths
     * (io_patch[].size_align64) BEFORE validating/touching any tensor DMA-BUF backing.
     *  - Legacy XNCB v1: VTD.cmd_desc[0].physical_vip_da != 0 (hash first 64B + read subtask io_patches).
     *  - Independent VIP9000 linked NTD: VTD.cmd_desc[0..2] == 0 and Subtask[0] holds
     *    cmd_desc[0]=init_states, cmd_desc[2]=main_cmd (+ patch16[]), and grouped 28B io_patch[].
     */
    if (ntd_mcu_va == 0u ||
        ntd_len < sizeof(struct xring_npu_ntd_wire_hdr))
        return -EFAULT;
    ntd_db = mock_find_dmabuf_mcu_range_ex(m, ntd_mcu_va, ntd_len,
                                           &ntd_off, &ntd_eff);
    if (!ntd_db || !ntd_db->backing || ntd_off != 0u ||
        ntd_len > ntd_db->size || ntd_len > ntd_eff)
        return -EFAULT;

    nb = (const uint8_t *)ntd_db->backing;
    memcpy(&nh, nb, sizeof(nh));
    if (nh.vtd_ptr_arr_mcu_va < ntd_mcu_va)
        return -EBADMSG;
    {
        uint32_t po = nh.vtd_ptr_arr_mcu_va - ntd_mcu_va;
        uint32_t vva, vo;
        if ((uint64_t)po + 4u > (uint64_t)ntd_len)
            return -EBADMSG;
        vva = read_le32_rt(nb + po);
        if (vva < ntd_mcu_va)
            return -EBADMSG;
        vo = vva - ntd_mcu_va;
        if ((uint64_t)vo + sizeof(struct xring_npu_vtd_wire) > (uint64_t)ntd_len)
            return -EBADMSG;
        memcpy(&vw, nb + vo, sizeof(vw));
    }

    if (vw.cmd_desc[0].physical_vip_da != 0u) {
        uint32_t cdb_span = vw.cmd_desc[0].size;
        uint32_t cdb_off = 0u, cdb_eff = 0u;
        struct xring_npu_mock_dmabuf *cdb;
        const uint8_t *cb;
        uint32_t csz, ci;
        uint32_t so, st_i;

        if (cdb_span == 0u)
            return -EBADMSG;
        cdb = mock_find_dmabuf_vip_range_ex(
            m, vw.cmd_desc[0].physical_vip_da, cdb_span, &cdb_off, &cdb_eff);
        if (!cdb || !cdb->backing || cdb_off > cdb_eff || cdb_span > cdb_eff - cdb_off)
            return -EFAULT;
        cb = (const uint8_t *)cdb->backing + cdb_off;
        csz = cdb_span;
        for (ci = 0u; ci < csz && ci < 64u; ci++)
            cmd_tag ^= cb[ci];

        /*
         * Legacy XNCB v1 MUST provide subtask io_patch metadata covering EVERY
         * input and output tensor with an explicit non-zero byte length; never
         * fall back to need=1u or remaining mapping length.
         */
        if (vw.subtask_count == 0u || vw.subtasks_mcu_va < ntd_mcu_va)
            return -EBADMSG;
        so = vw.subtasks_mcu_va - ntd_mcu_va;
        if ((uint64_t)so + (uint64_t)vw.subtask_count * sizeof(struct xring_npu_subtask_wire) >
            (uint64_t)ntd_len)
            return -EBADMSG;
        for (st_i = 0u; st_i < vw.subtask_count; st_i++) {
            struct xring_npu_subtask_wire sw;
            uint32_t ip_arr_off, ip_i;
            memcpy(&sw, nb + so + (size_t)st_i * sizeof(sw), sizeof(sw));
            if (sw.io_patch_count == 0u)
                continue;
            if (sw.io_patches_mcu_va < ntd_mcu_va)
                return -EBADMSG;
            ip_arr_off = sw.io_patches_mcu_va - ntd_mcu_va;
            if ((uint64_t)ip_arr_off +
                (uint64_t)sw.io_patch_count * sizeof(struct xring_npu_iopatch_wire) >
                (uint64_t)ntd_len)
                return -EBADMSG;
            for (ip_i = 0u; ip_i < sw.io_patch_count; ip_i++) {
                struct xring_npu_iopatch_wire ipw;
                uint32_t req_len;
                memcpy(&ipw, nb + ip_arr_off + (size_t)ip_i * sizeof(ipw), sizeof(ipw));
                if (ipw.type == XRING_NPU_IOPATCH_TYPE_INPUT) {
                    if (ipw.index >= in_cnt || ipw.size_align64 == 0u)
                        return -EBADMSG;
                    if (ipw.size_align64 > in_req_lens[ipw.index])
                        in_req_lens[ipw.index] = ipw.size_align64;
                    req_len = in_req_lens[ipw.index];
                } else if (ipw.type == XRING_NPU_IOPATCH_TYPE_OUTPUT) {
                    if (ipw.index >= out_cnt || ipw.size_align64 == 0u)
                        return -EBADMSG;
                    if (ipw.size_align64 > out_req_lens[ipw.index])
                        out_req_lens[ipw.index] = ipw.size_align64;
                    req_len = out_req_lens[ipw.index];
                } else {
                    return -EBADMSG;
                }
                if (ipw.count > 0u) {
                    uint32_t o0, o1, o2, k;
                    if (ipw.offsets_mcu_va < ntd_mcu_va ||
                        ipw.src_offsets_mcu_va < ntd_mcu_va ||
                        ipw.transformed_mcu_va < ntd_mcu_va)
                        return -EBADMSG;
                    o0 = ipw.offsets_mcu_va - ntd_mcu_va;
                    o1 = ipw.src_offsets_mcu_va - ntd_mcu_va;
                    o2 = ipw.transformed_mcu_va - ntd_mcu_va;
                    if ((uint64_t)o0 + (uint64_t)ipw.count * 4u > (uint64_t)ntd_len ||
                        (uint64_t)o1 + (uint64_t)ipw.count * 4u > (uint64_t)ntd_len ||
                        (uint64_t)o2 + (uint64_t)ipw.count * 4u > (uint64_t)ntd_len)
                        return -EBADMSG;
                    for (k = 0u; k < ipw.count; k++) {
                        uint32_t s_off = read_le32_rt(nb + o1 + (size_t)k * 4u);
                        if (s_off >= req_len)
                            return -EFAULT;
                    }
                }
            }
        }
    } else if (vw.subtask_count >= 1u &&
               vw.subtasks_mcu_va >= ntd_mcu_va) {
        uint32_t so = vw.subtasks_mcu_va - ntd_mcu_va;
        struct xring_npu_mock_dmabuf *init_db, *init_mcu_db;
        struct xring_npu_mock_dmabuf *cmd_db, *cmd_mcu_db;
        uint32_t init_off = 0u, init_moff = 0u;
        uint32_t main_off = 0u, main_moff = 0u;
        uint32_t p16_i, ip_i, ci;

        is_linked_ntd = true;
        if ((uint64_t)so + sizeof(linked_sw) > (uint64_t)ntd_len)
            return -EBADMSG;
        memcpy(&linked_sw, nb + so, sizeof(linked_sw));

        /* Verify Subtask[0].cmd_desc[0] (160B FE preamble + LINK). */
        if (linked_sw.cmd_desc[0].size != XRING_NPU_VIP_PREAMBLE_BYTES)
            return -EBADMSG;
        init_db = mock_find_dmabuf_vip_range(
            m, linked_sw.cmd_desc[0].id_or_addr, linked_sw.cmd_desc[0].size, &init_off);
        init_mcu_db = mock_find_dmabuf_mcu_range(
            m, linked_sw.cmd_desc[0].physical_vip_da, linked_sw.cmd_desc[0].size, &init_moff);
        if (!init_db || init_db != init_mcu_db || init_off != init_moff ||
            init_db->sync_end_mapped_cnt == 0u)
            return -EFAULT;
        {
            const uint8_t *ib = (const uint8_t *)init_db->backing + init_off;
            if (read_le32_rt(ib + 0x00u) != 0x0801028Au ||
                (read_le32_rt(ib + 0x98u) & 0xF0000000u) != 0x40000000u ||
                read_le32_rt(ib + 0x9Cu) != linked_sw.cmd_desc[2].id_or_addr)
                return -EBADMSG;
            for (ci = 0u; ci < 64u; ci++)
                cmd_tag ^= ib[ci];
        }

        /* Verify Subtask[0].cmd_desc[2] (main_cmd + patch16[]). */
        if (linked_sw.cmd_desc[2].size == 0u)
            return -EBADMSG;
        cmd_db = mock_find_dmabuf_vip_range(
            m, linked_sw.cmd_desc[2].id_or_addr, linked_sw.cmd_desc[2].size, &main_off);
        cmd_mcu_db = mock_find_dmabuf_mcu_range(
            m, linked_sw.cmd_desc[2].physical_vip_da, linked_sw.cmd_desc[2].size, &main_moff);
        if (!cmd_db || cmd_db != cmd_mcu_db || main_off != main_moff ||
            cmd_db->sync_end_mapped_cnt == 0u)
            return -EFAULT;
        /* Mix address-invariant task fingerprint so output is IOVA-independent. */
        cmd_tag ^= (uint8_t)(linked_sw.cmd_desc[2].size & 0xFFu);
        cmd_tag ^= (uint8_t)((linked_sw.cmd_desc[2].size >> 8) & 0xFFu);
        cmd_tag ^= (uint8_t)(linked_sw.cmd_desc[2].patch_cnt & 0xFFu);
        cmd_tag ^= (uint8_t)(linked_sw.io_patch_count & 0xFFu);
        cmd_tag ^= (uint8_t)(vw.core_count & 0xFFu);

        if (linked_sw.cmd_desc[2].patch_cnt > 0u) {
            uint32_t p16_off;
            if (linked_sw.cmd_desc[2].patch16_mcu_va < ntd_mcu_va)
                return -EBADMSG;
            p16_off = linked_sw.cmd_desc[2].patch16_mcu_va - ntd_mcu_va;
            if ((uint64_t)p16_off + (uint64_t)linked_sw.cmd_desc[2].patch_cnt * 16u >
                (uint64_t)ntd_len)
                return -EBADMSG;
            for (p16_i = 0u; p16_i < linked_sw.cmd_desc[2].patch_cnt; p16_i++) {
                const uint8_t *pe = nb + p16_off + (size_t)p16_i * 16u;
                uint32_t pt = read_le32_rt(pe + 0x00u);
                uint32_t psz = read_le32_rt(pe + 0x08u);
                uint32_t pva = read_le32_rt(pe + 0x0Cu);
                uint32_t dummy_off = 0u;
                if ((pt != XRING_NPU_VIP_PATCH16_CHIP_SELECT &&
                     pt != XRING_NPU_VIP_PATCH16_MULTIVIP_SYNC) ||
                    psz < 8u ||
                    !mock_find_dmabuf_mcu_range(m, pva, psz, &dummy_off))
                    return -EFAULT;
            }
        }

        /* Pass 1 over io_patches: validate wire bounds and collect exact tensor byte requirements. */
        if (linked_sw.io_patch_count == 0u)
            return -EBADMSG;
        {
            if (linked_sw.io_patches_mcu_va < ntd_mcu_va)
                return -EBADMSG;
            linked_ip_arr_off = linked_sw.io_patches_mcu_va - ntd_mcu_va;
            if ((uint64_t)linked_ip_arr_off +
                (uint64_t)linked_sw.io_patch_count * sizeof(struct xring_npu_iopatch_wire) >
                (uint64_t)ntd_len)
                return -EBADMSG;
            for (ip_i = 0u; ip_i < linked_sw.io_patch_count; ip_i++) {
                struct xring_npu_iopatch_wire ipw;
                uint32_t o0, o1, o2, k;
                uint32_t req_len;
                memcpy(&ipw, nb + linked_ip_arr_off + (size_t)ip_i * sizeof(ipw), sizeof(ipw));
                if (ipw.type == XRING_NPU_IOPATCH_TYPE_INPUT) {
                    if (ipw.index >= in_cnt || ipw.size_align64 == 0u)
                        return -EBADMSG;
                    if (ipw.size_align64 > in_req_lens[ipw.index])
                        in_req_lens[ipw.index] = ipw.size_align64;
                    req_len = in_req_lens[ipw.index];
                } else if (ipw.type == XRING_NPU_IOPATCH_TYPE_OUTPUT) {
                    if (ipw.index >= out_cnt || ipw.size_align64 == 0u)
                        return -EBADMSG;
                    if (ipw.size_align64 > out_req_lens[ipw.index])
                        out_req_lens[ipw.index] = ipw.size_align64;
                    req_len = out_req_lens[ipw.index];
                } else {
                    return -EBADMSG;
                }
                if (ipw.count == 0u)
                    continue;
                if (ipw.offsets_mcu_va < ntd_mcu_va ||
                    ipw.src_offsets_mcu_va < ntd_mcu_va ||
                    ipw.transformed_mcu_va < ntd_mcu_va)
                    return -EBADMSG;
                o0 = ipw.offsets_mcu_va - ntd_mcu_va;
                o1 = ipw.src_offsets_mcu_va - ntd_mcu_va;
                o2 = ipw.transformed_mcu_va - ntd_mcu_va;
                if ((uint64_t)o0 + (uint64_t)ipw.count * 4u > (uint64_t)ntd_len ||
                    (uint64_t)o1 + (uint64_t)ipw.count * 4u > (uint64_t)ntd_len ||
                    (uint64_t)o2 + (uint64_t)ipw.count * 4u > (uint64_t)ntd_len)
                    return -EBADMSG;
                for (k = 0u; k < ipw.count; k++) {
                    uint32_t s_off = read_le32_rt(nb + o1 + (size_t)k * 4u);
                    if (s_off >= req_len)
                        return -EFAULT;
                }
            }
        }
    } else {
        return -EBADMSG;
    }

    /*
     * Full overflow-safe backing range validation for EVERY input and output tensor
     * BEFORE mutating Command_Mem or writing any output bytes:
     *   - EVERY input and output tensor MUST carry an explicit non-zero required byte
     *     length from io_patch metadata (both Legacy XNCB v1 and Independent linked NTD);
     *     missing length ALWAYS fails closed with -EBADMSG (never falls back to 1u or
     *     remaining mapping length).
     *   - offset <= backing_len && tensor_bytes <= backing_len - offset
     *   - offset <= eff_map_len && tensor_bytes <= eff_map_len - offset
     * Any shortfall (e.g. 4096B backing, 8192B mapping, 4032B offset, 128B tensor)
     * immediately fails closed with -EFAULT.
     */
    for (i = 0u; i < in_cnt; i++) {
        uint32_t need = in_req_lens[i];
        if (need == 0u)
            return -EBADMSG;
        in_dbs[i] = mock_find_dmabuf_vip_range_ex(m, in_das[i], need,
                                                  &in_offs[i], &in_eff_lens[i]);
        if (!in_dbs[i] || !in_dbs[i]->backing ||
            in_offs[i] > in_dbs[i]->size ||
            need > in_dbs[i]->size - in_offs[i] ||
            in_offs[i] > in_eff_lens[i] ||
            need > in_eff_lens[i] - in_offs[i])
            return -EFAULT;
        if (in_dbs[i]->sync_end_mapped_cnt == 0u)
            return -EIO;
        in_lens[i] = need;
    }
    for (o = 0u; o < out_cnt; o++) {
        uint32_t need = out_req_lens[o];
        if (need == 0u)
            return -EBADMSG;
        out_dbs[o] = mock_find_dmabuf_vip_range_ex(m, out_das[o], need,
                                                   &out_offs[o], &out_eff_lens[o]);
        if (!out_dbs[o] || !out_dbs[o]->backing ||
            out_offs[o] > out_dbs[o]->size ||
            need > out_dbs[o]->size - out_offs[o] ||
            out_offs[o] > out_eff_lens[o] ||
            need > out_eff_lens[o] - out_offs[o])
            return -EFAULT;
    }

    /* Pass 2 over linked NTD io_patches: apply live PatchIO relocations into Command_Mem. */
    if (is_linked_ntd && linked_sw.io_patch_count > 0u) {
        uint32_t ip_i;
        for (ip_i = 0u; ip_i < linked_sw.io_patch_count; ip_i++) {
            struct xring_npu_iopatch_wire ipw;
            uint32_t o0, o1, o2, k;
            uint32_t base_da;
            memcpy(&ipw, nb + linked_ip_arr_off + (size_t)ip_i * sizeof(ipw), sizeof(ipw));
            base_da = (ipw.type == XRING_NPU_IOPATCH_TYPE_INPUT)
                          ? in_das[ipw.index]
                          : out_das[ipw.index];
            if (ipw.count == 0u)
                continue;
            o0 = ipw.offsets_mcu_va - ntd_mcu_va;
            o1 = ipw.src_offsets_mcu_va - ntd_mcu_va;
            o2 = ipw.transformed_mcu_va - ntd_mcu_va;
            for (k = 0u; k < ipw.count; k++) {
                uint32_t t_va = read_le32_rt(nb + o0 + (size_t)k * 4u);
                uint32_t s_off = read_le32_rt(nb + o1 + (size_t)k * 4u);
                uint32_t xform = read_le32_rt(nb + o2 + (size_t)k * 4u);
                uint32_t w_off = 0u;
                struct xring_npu_mock_dmabuf *tdb =
                    mock_find_dmabuf_mcu_range(m, t_va, 4u, &w_off);
                uint8_t *wp;
                uint32_t orig_w, patched_w;
                if (!tdb || xform > 1u ||
                    (uint64_t)base_da + (uint64_t)s_off > UINT32_MAX)
                    return -EFAULT;
                wp = (uint8_t *)tdb->backing + w_off;
                orig_w = read_le32_rt(wp);
                patched_w = xring_npu_vip_apply_patch_word(
                    orig_w, base_da + s_off, xform);
                write_le32_rt(wp, patched_w);
            }
        }
    }

    /* Precompute deterministic per-input tensor fold over validated [0..in_lens[i]-1] only. */
    for (i = 0u; i < in_cnt; i++) {
        const uint8_t *ib = (const uint8_t *)in_dbs[i]->backing + in_offs[i];
        uint8_t fold = 0u;
        uint32_t b;
        for (b = 0u; b < in_lens[i]; b++)
            fold ^= ib[b];
        in_folds[i] = fold;
    }

    /* Write exact validated output tensor span with zero silent truncation and zero input wraparound. */
    for (o = 0u; o < out_cnt; o++) {
        uint8_t *ob = (uint8_t *)out_dbs[o]->backing + out_offs[o];
        uint32_t olen = out_req_lens[o];
        uint32_t b;
        uint8_t out_salt = (uint8_t)((o * 31u + 0x5Au) ^ cmd_tag);
        for (b = 0u; b < olen; b++) {
            uint8_t acc = out_salt;
            for (i = 0u; i < in_cnt; i++) {
                const uint8_t *ib = (const uint8_t *)in_dbs[i]->backing + in_offs[i];
                acc ^= (b < in_lens[i]) ? ib[b] : in_folds[i];
            }
            ob[b] = acc;
        }
    }
    return 0;
}

static int64_t mock_write(void *ctx, int fd, const void *buf, size_t len)
{
    struct xring_npu_mock_dev *m = (struct xring_npu_mock_dev *)ctx;
    struct xring_npu_mock_rpmsg_ep *ep;
    int64_t rc = -EBADF;

    if (!m || !buf)
        return -EINVAL;

    pthread_mutex_lock(&m->lock);
    ep = mock_find_rpmsg_ep(m, fd);
    if (fd == MOCK_FD_QOS_MIN && m->qos_min_open) {
        if (len != 4u) {
            rc = -EINVAL;
        } else {
            m->voted_min_hz = read_le32_rt((const uint8_t *)buf);
            rc = 4;
        }
    } else if (fd == MOCK_FD_QOS_MAX && m->qos_max_open) {
        if (len != 4u) {
            rc = -EINVAL;
        } else {
            m->voted_max_hz = read_le32_rt((const uint8_t *)buf);
            rc = 4;
        }
    } else if (ep != NULL) {
        if (!m->powered_on) {
            rc = -EFAULT; /* Matches hpc_rpmsg.c:872 */
        } else if (m->inject_rpmsg_io_fail) {
            rc = -EIO;
        } else if (len < sizeof(struct xring_npu_rpmsg_hdr)) {
            rc = -EINVAL;
        } else if (len > XRING_NPU_RPMSG_MAX_FRAME_BYTES) {
            rc = -EMSGSIZE;
        } else {
            struct xring_npu_rpmsg_hdr h;
            struct xring_npu_rpmsg_rsp_hdr rsp;
            bool is_ctrl = (fd == MOCK_FD_RPMSG);
            int32_t fw_st = 0;

            memcpy(&h, buf, sizeof(h));
            if (m->inject_rpmsg_fail_cmd != 0u && h.cmd == m->inject_rpmsg_fail_cmd) {
                rc = -EIO;
            } else if (m->inject_short_write_cmd != 0u && h.cmd == m->inject_short_write_cmd) {
                rc = (len > 1u) ? (int64_t)(len / 2u) : 0;
            } else {
                memset(&rsp, 0, sizeof(rsp));
                rsp.header = h;
                if (m->inject_fw_status != 0 &&
                    (m->inject_fw_status_cmd == 0u || m->inject_fw_status_cmd == h.cmd))
                    fw_st = m->inject_fw_status;
                if (m->inject_nuttx_timespec && h.cmd == XRING_NPU_RPMSG_CMD_LAUNCH_TASK) {
                    rsp.ts_recv_lo = 0u; rsp.ts_recv_hi = 0u;
                    rsp.ts_fw_lo = 0u;   rsp.ts_fw_hi = 0u;
                    rsp.ts_hw_lo = 1u;   rsp.ts_hw_hi = 250000000u; /* 1.25 s */
                } else {
                    xring_npu_rpmsg_rsp_set_ts(&rsp, 1000u, 1050u, 1420u);
                }

                if (h.cmd == XRING_NPU_RPMSG_CMD_CREATE_STREAM) {
                    if (is_ctrl || len != sizeof(struct xring_npu_rpmsg_create_stream_req)) {
                        rc = -EINVAL;
                    } else {
                        struct xring_npu_rpmsg_create_stream_rsp srsp;
                        uint32_t sid = 0u;
                        uint32_t ep_idx = (uint32_t)(fd - MOCK_FD_RPMSG_STREAM_BASE);
                        memset(&srsp, 0, sizeof(srsp));
                        if (fw_st == 0) {
                            sid = m->inject_zero_ids ? 0u : next_nonzero_handle(&m->next_stream_id);
                            if (ep_idx >= XRING_NPU_MOCK_MAX_RPMSG_STREAMS ||
                                m->active_stream_used[ep_idx]) {
                                fw_st = -EBUSY;
                            } else {
                                m->active_stream_used[ep_idx] = true;
                                m->active_stream_ids[ep_idx] = sid;
                                m->last_stream_id = sid;
                            }
                        }
                        rsp.status = fw_st;
                        if (fw_st != 0 && m->inject_44b_err_reply) {
                            memcpy(ep->rx_buf, &rsp, sizeof(rsp));
                            ep->rx_len = (uint32_t)sizeof(rsp);
                        } else {
                            srsp.rsp = rsp;
                            srsp.stream_id = (fw_st == 0) ? sid : 0u;
                            memcpy(ep->rx_buf, &srsp, sizeof(srsp));
                            ep->rx_len = (uint32_t)sizeof(srsp);
                        }
                        ep->has_rx = true;
                        m->create_stream_count++;
                        m->rpmsg_tx_count++;
                        m->last_rpmsg_cmd = h.cmd;
                        m->last_rpmsg_msg_id = h.msg_id;
                        rc = (int64_t)len;
                    }
                } else if (h.cmd == XRING_NPU_RPMSG_CMD_SUBMIT_TASK) {
                    if (!is_ctrl || len != sizeof(struct xring_npu_rpmsg_submit_task_req)) {
                        rc = -EINVAL;
                    } else {
                        struct xring_npu_rpmsg_submit_task_req treq;
                        struct xring_npu_rpmsg_submit_task_rsp trsp;
                        uint32_t tid = 0u;
                        memcpy(&treq, buf, sizeof(treq));
                        memset(&trsp, 0, sizeof(trsp));
                        m->last_submit_npu_freq = treq.npu_freq;
                        if (treq.ntd_mcu_va == 0u || treq.ntd_len < sizeof(struct xring_npu_ntd_wire_hdr)) {
                            fw_st = -EINVAL;
                        } else if (fw_st == 0) {
                            fw_st = mock_validate_ntd_dmabuf(m, treq.ntd_mcu_va, treq.ntd_len);
                        }
                        if (fw_st == 0) {
                            int tslot = -1;
                            uint32_t ti;
                            tid = m->inject_zero_ids ? 0u : next_nonzero_handle(&m->next_task_id);
                            for (ti = 0u; ti < XRING_NPU_MOCK_MAX_RPMSG_STREAMS; ti++) {
                                if (!m->active_task_used[ti]) {
                                    tslot = (int)ti;
                                    break;
                                }
                            }
                            if (tslot < 0)
                                fw_st = -ENOSPC;
                            else {
                                m->active_task_used[tslot] = true;
                                m->active_task_ids[tslot] = tid;
                                m->active_task_ntd_va[tslot] = treq.ntd_mcu_va;
                                m->active_task_ntd_len[tslot] = treq.ntd_len;
                                m->last_task_id = tid;
                                m->last_ntd_mcu_va = treq.ntd_mcu_va;
                                m->last_ntd_len = treq.ntd_len;
                            }
                        }
                        rsp.status = fw_st;
                        if (fw_st != 0 && m->inject_44b_err_reply) {
                            memcpy(ep->rx_buf, &rsp, sizeof(rsp));
                            ep->rx_len = (uint32_t)sizeof(rsp);
                        } else {
                            trsp.rsp = rsp;
                            trsp.task_id = (fw_st == 0) ? tid : 0u;
                            memcpy(ep->rx_buf, &trsp, sizeof(trsp));
                            ep->rx_len = (uint32_t)sizeof(trsp);
                        }
                        ep->has_rx = true;
                        m->submit_task_count++;
                        m->rpmsg_tx_count++;
                        m->last_rpmsg_cmd = h.cmd;
                        m->last_rpmsg_msg_id = h.msg_id;
                        rc = (int64_t)len;
                    }
                } else if (h.cmd == XRING_NPU_RPMSG_CMD_LAUNCH_TASK) {
                    if (is_ctrl || len != sizeof(struct xring_npu_rpmsg_launch_task_req)) {
                        rc = -EINVAL;
                    } else {
                        struct xring_npu_rpmsg_launch_task_req lreq;
                        memcpy(&lreq, buf, sizeof(lreq));
                        m->last_launch_npu_freq = lreq.npu_freq;
                        if (!mock_id_table_has(m->active_stream_ids, m->active_stream_used,
                                               XRING_NPU_MOCK_MAX_RPMSG_STREAMS, lreq.stream_id) ||
                            !mock_id_table_has(m->active_task_ids, m->active_task_used,
                                               XRING_NPU_MOCK_MAX_RPMSG_STREAMS, lreq.task_id)) {
                            if (fw_st == 0)
                                fw_st = -ENOENT;
                        } else if (lreq.trigger_vtd_num == 0u ||
                                   lreq.trigger_vtd_num > XRING_NPU_RPMSG_LAUNCH_MAX_VTD_IDS) {
                            if (fw_st == 0)
                                fw_st = -EINVAL;
                        } else if (fw_st == 0 && lreq.patch_io_flag != 0u) {
                            uint32_t task_ntd_va = m->last_ntd_mcu_va;
                            uint32_t task_ntd_len = m->last_ntd_len;
                            uint32_t ti;
                            for (ti = 0u; ti < XRING_NPU_MOCK_MAX_RPMSG_STREAMS; ti++) {
                                if (m->active_task_used[ti] &&
                                    m->active_task_ids[ti] == lreq.task_id) {
                                    task_ntd_va = m->active_task_ntd_va[ti];
                                    task_ntd_len = m->active_task_ntd_len[ti];
                                    break;
                                }
                            }
                            m->last_patchio_va = lreq.vtd_patchio_va;
                            m->last_patchio_len = lreq.vtd_patchio_len;
                            fw_st = mock_exec_patchio_transform(m, task_ntd_va, task_ntd_len,
                                                                lreq.vtd_patchio_va,
                                                                lreq.vtd_patchio_len);
                        }
                        rsp.status = fw_st;
                        memcpy(ep->rx_buf, &rsp, sizeof(rsp));
                        ep->rx_len = (uint32_t)sizeof(rsp);
                        ep->has_rx = true;
                        m->launch_task_count++;
                        m->rpmsg_tx_count++;
                        m->last_rpmsg_cmd = h.cmd;
                        m->last_rpmsg_msg_id = h.msg_id;
                        rc = (int64_t)len;
                    }
                } else if (h.cmd == XRING_NPU_RPMSG_CMD_CANCEL_TASK) {
                    if (!is_ctrl || len != sizeof(struct xring_npu_rpmsg_cancel_task_req)) {
                        rc = -EINVAL;
                    } else {
                        struct xring_npu_rpmsg_cancel_task_req creq;
                        uint32_t ti;
                        memcpy(&creq, buf, sizeof(creq));
                        for (ti = 0u; ti < XRING_NPU_MOCK_MAX_RPMSG_STREAMS; ti++) {
                            if (m->active_task_used[ti] &&
                                m->active_task_ids[ti] == creq.task_id) {
                                m->active_task_used[ti] = false;
                                m->active_task_ids[ti] = 0u;
                                m->active_task_ntd_va[ti] = 0u;
                                m->active_task_ntd_len[ti] = 0u;
                                break;
                            }
                        }
                        rsp.status = fw_st;
                        memcpy(ep->rx_buf, &rsp, sizeof(rsp));
                        ep->rx_len = (uint32_t)sizeof(rsp);
                        ep->has_rx = true;
                        m->cancel_task_count++;
                        m->rpmsg_tx_count++;
                        m->last_rpmsg_cmd = h.cmd;
                        m->last_rpmsg_msg_id = h.msg_id;
                        rc = (int64_t)len;
                    }
                } else if (h.cmd == XRING_NPU_RPMSG_CMD_EXIT_STREAM) {
                    if (is_ctrl || len != sizeof(struct xring_npu_rpmsg_exit_stream_req)) {
                        rc = -EINVAL;
                    } else {
                        struct xring_npu_rpmsg_exit_stream_req ereq;
                        memcpy(&ereq, buf, sizeof(ereq));
                        (void)mock_id_table_del(m->active_stream_ids, m->active_stream_used,
                                                XRING_NPU_MOCK_MAX_RPMSG_STREAMS, ereq.stream_id);
                        rsp.status = fw_st;
                        memcpy(ep->rx_buf, &rsp, sizeof(rsp));
                        ep->rx_len = (uint32_t)sizeof(rsp);
                        ep->has_rx = true;
                        m->exit_stream_count++;
                        m->rpmsg_tx_count++;
                        m->last_rpmsg_cmd = h.cmd;
                        m->last_rpmsg_msg_id = h.msg_id;
                        rc = (int64_t)len;
                    }
                } else if (h.cmd == XRING_NPU_RPMSG_CMD_SET_POWER_MODE) {
                    if (!is_ctrl || len != sizeof(struct xring_npu_rpmsg_set_power_mode_req)) {
                        rc = -EINVAL;
                    } else {
                        struct xring_npu_rpmsg_set_power_mode_req preq;
                        struct xring_npu_rpmsg_set_power_mode_rsp prsp;
                        memcpy(&preq, buf, sizeof(preq));
                        memset(&prsp, 0, sizeof(prsp));
                        rsp.status = fw_st;
                        m->last_power_mode = preq.power_mode;
                        if (fw_st != 0 && m->inject_44b_err_reply) {
                            memcpy(ep->rx_buf, &rsp, sizeof(rsp));
                            ep->rx_len = (uint32_t)sizeof(rsp);
                        } else {
                            prsp.rsp = rsp;
                            prsp.power_state = preq.power_mode;
                            memcpy(ep->rx_buf, &prsp, sizeof(prsp));
                            ep->rx_len = (uint32_t)sizeof(prsp);
                        }
                        ep->has_rx = true;
                        m->set_power_mode_count++;
                        m->rpmsg_tx_count++;
                        m->last_rpmsg_cmd = h.cmd;
                        m->last_rpmsg_msg_id = h.msg_id;
                        rc = (int64_t)len;
                    }
                } else if (h.cmd == XRING_NPU_RPMSG_CMD_RELEASE_FREQ) {
                    if (!is_ctrl || len != sizeof(struct xring_npu_rpmsg_release_freq_req)) {
                        rc = -EINVAL;
                    } else {
                        struct xring_npu_rpmsg_release_freq_req freq;
                        memcpy(&freq, buf, sizeof(freq));
                        m->last_rel_ddr_freq = freq.ddr_freq;
                        m->last_rel_npu_freq = freq.npu_freq;
                        rsp.status = fw_st;
                        memcpy(ep->rx_buf, &rsp, sizeof(rsp));
                        ep->rx_len = (uint32_t)sizeof(rsp);
                        ep->has_rx = true;
                        m->release_freq_count++;
                        m->rpmsg_tx_count++;
                        m->last_rpmsg_cmd = h.cmd;
                        m->last_rpmsg_msg_id = h.msg_id;
                        rc = (int64_t)len;
                    }
                } else if (h.cmd == XRING_NPU_RPMSG_CMD_RELEASE_ALL) {
                    if (!is_ctrl || len != sizeof(struct xring_npu_rpmsg_release_all_req)) {
                        rc = -EINVAL;
                    } else {
                        struct xring_npu_rpmsg_release_all_req rreq;
                        struct xring_npu_mock_dmabuf *rdb;
                        memcpy(&rreq, buf, sizeof(rreq));
                        /*
                         * Silicon #209 guard: never accept all-zero 0x19 payload
                         * (triggers Cortex-M85 NPU_S_SYSRST modid=0xc0000003).
                         * Require a mapped+synced DMA-BUF with >= 8 B [task_cnt, stream_cnt].
                         */
                        if (rreq.payload[0] == 0u || rreq.payload[1] < 8u ||
                            (rreq.payload[1] & 3u) != 0u) {
                            fw_st = -EINVAL;
                        } else if (fw_st == 0) {
                            uint32_t rel_off = 0u, rel_eff = 0u;
                            rdb = mock_find_dmabuf_mcu_range_ex(
                                m, rreq.payload[0], rreq.payload[1], &rel_off, &rel_eff);
                            if (!rdb || !rdb->backing || rel_off != 0u ||
                                rdb->sync_end_mapped_cnt == 0u ||
                                rreq.payload[1] > rdb->size ||
                                rreq.payload[1] > rel_eff)
                                fw_st = -EINVAL;
                        }
                        if (fw_st == 0) {
                            memset(m->active_stream_ids, 0, sizeof(m->active_stream_ids));
                            memset(m->active_task_ids, 0, sizeof(m->active_task_ids));
                            memset(m->active_task_ntd_va, 0, sizeof(m->active_task_ntd_va));
                            memset(m->active_task_ntd_len, 0, sizeof(m->active_task_ntd_len));
                            memset(m->active_stream_used, 0, sizeof(m->active_stream_used));
                            memset(m->active_task_used, 0, sizeof(m->active_task_used));
                        }
                        rsp.status = fw_st;
                        memcpy(ep->rx_buf, &rsp, sizeof(rsp));
                        ep->rx_len = (uint32_t)sizeof(rsp);
                        ep->has_rx = true;
                        m->release_all_count++;
                        m->rpmsg_tx_count++;
                        m->last_rpmsg_cmd = h.cmd;
                        m->last_rpmsg_msg_id = h.msg_id;
                        rc = (int64_t)len;
                    }
                } else if (h.cmd == XRING_NPU_RPMSG_CMD_CANCEL_PID) {
                    if (len != sizeof(struct xring_npu_cancel_all_stream_msg)) {
                        rc = -EINVAL;
                    } else {
                        /*
                         * Matches hpc_rpmsg.c:882-890: CANCEL_PID dispatches via
                         * mailbox without enqueuing an RX frame onto ctrl_ep.
                         */
                        m->cancel_msg_count++;
                        m->rpmsg_tx_count++;
                        m->last_rpmsg_cmd = h.cmd;
                        m->last_rpmsg_msg_id = h.msg_id;
                        rc = (int64_t)len;
                    }
                } else {
                    rc = -EINVAL;
                }
            }
        }
    }
    pthread_mutex_unlock(&m->lock);
    return rc;
}

static int64_t mock_read(void *ctx, int fd, void *buf, size_t len)
{
    struct xring_npu_mock_dev *m = (struct xring_npu_mock_dev *)ctx;
    struct xring_npu_mock_rpmsg_ep *ep;
    int64_t rc = -EBADF;

    if (!m || !buf)
        return -EINVAL;

    pthread_mutex_lock(&m->lock);
    ep = mock_find_rpmsg_ep(m, fd);
    if (ep != NULL) {
        if (m->inject_rpmsg_io_fail) {
            rc = -EIO;
        } else if (!ep->has_rx || ep->rx_len == 0u) {
            rc = -EAGAIN;
        } else {
            uint8_t local[64];
            size_t ret_len = ep->rx_len;
            size_t copy_len;

            memcpy(local, ep->rx_buf, sizeof(local));
            if (ret_len >= sizeof(struct xring_npu_rpmsg_hdr)) {
                struct xring_npu_rpmsg_hdr hdr;
                bool fault_match;
                memcpy(&hdr, local, sizeof(hdr));
                fault_match = (m->inject_rx_fault_cmd == 0u || m->inject_rx_fault_cmd == hdr.cmd);
                if (fault_match) {
                    if (m->inject_rx_bad_cmd)
                        hdr.cmd ^= 0xFFu;
                    if (m->inject_rx_bad_msg_id)
                        hdr.msg_id ^= 0x1u;
                    if (m->inject_rx_bad_pid)
                        hdr.process_id ^= 0x1u;
                    memcpy(local, &hdr, sizeof(hdr));
                    if (m->inject_rx_trunc_len != 0u && m->inject_rx_trunc_len < ret_len)
                        ret_len = m->inject_rx_trunc_len;
                }
            }
            copy_len = (ret_len < len) ? ret_len : len;
            memcpy(buf, local, copy_len);
            ep->has_rx = false;
            m->rpmsg_rx_count++;
            rc = (int64_t)copy_len;
        }
    } else if (fd == MOCK_FD_QOS_MIN && m->qos_min_open && len >= 4u) {
        write_le32_rt((uint8_t *)buf, m->voted_min_hz);
        rc = 4;
    } else if (fd == MOCK_FD_QOS_MAX && m->qos_max_open && len >= 4u) {
        write_le32_rt((uint8_t *)buf, m->voted_max_hz);
        rc = 4;
    }
    pthread_mutex_unlock(&m->lock);
    return rc;
}

static void *mock_mmap(void *ctx, int fd, size_t len)
{
    struct xring_npu_mock_dev *m = (struct xring_npu_mock_dev *)ctx;
    struct xring_npu_mock_dmabuf *db;
    void *ptr = NULL;

    if (!m || len == 0u)
        return NULL;
    pthread_mutex_lock(&m->lock);
    db = mock_find_dmabuf_fd(m, (int32_t)fd);
    if (db && db->backing && len <= db->size)
        ptr = db->backing;
    pthread_mutex_unlock(&m->lock);
    return ptr;
}

static int mock_munmap(void *ctx, void *addr, size_t len)
{
    (void)ctx;
    if (!addr || len == 0u)
        return -EINVAL;
    return 0;
}

static int mock_backing_id(void *ctx, int fd, uint64_t *out_dev, uint64_t *out_ino)
{
    struct xring_npu_mock_dev *m = (struct xring_npu_mock_dev *)ctx;
    struct xring_npu_mock_dmabuf *db;
    struct stat st;

    if (!m || fd < 0 || !out_dev || !out_ino)
        return -EINVAL;
    pthread_mutex_lock(&m->lock);
    db = mock_find_dmabuf_fd(m, (int32_t)fd);
    if (db && db->backing_id != 0u) {
        *out_dev = UINT64_C(0x4D4F434B44424944);
        *out_ino = db->backing_id;
        pthread_mutex_unlock(&m->lock);
        return 0;
    }
    pthread_mutex_unlock(&m->lock);
    if (fstat(fd, &st) == 0) {
        *out_dev = (uint64_t)st.st_dev;
        *out_ino = (uint64_t)st.st_ino;
        return 0;
    }
    return -ENOENT;
}

static uint64_t mock_now_ms(void *ctx)
{
    struct xring_npu_mock_dev *m = (struct xring_npu_mock_dev *)ctx;
    uint64_t v = 0u;

    if (!m)
        return 0u;
    pthread_mutex_lock(&m->lock);
    v = m->clock_ms;
    pthread_mutex_unlock(&m->lock);
    return v;
}

static void mock_sleep_us(void *ctx, uint32_t us)
{
    struct xring_npu_mock_dev *m = (struct xring_npu_mock_dev *)ctx;

    if (!m)
        return;
    pthread_mutex_lock(&m->lock);
    m->clock_ms += (uint64_t)(us / 1000u);
    pthread_mutex_unlock(&m->lock);
}

XRING_NPU_API int xring_npu_mock_dev_init(struct xring_npu_mock_dev *mock)
{
    int rc;

    if (!mock)
        return -EINVAL;
    memset(mock, 0, sizeof(*mock));
    rc = pthread_mutex_init(&mock->lock, NULL);
    if (rc != 0)
        return -rc;
    mock->initialized = true;
    mock->temp_mc = 32500; /* 32.5 C nominal */
    mock->next_idr = XRING_NPU_VIP_HEAP_IDR_MIN;
    mock->next_ocm_fd = XRING_NPU_OCM_IDR_MIN;
    mock->next_vip_da = XRING_NPU_VIP_IOVA_START;
    mock->next_mcu_da = XRING_NPU_MCU_IOVA_START;
    mock->voted_max_hz = XRING_NPU_OPP4_HZ;
    mock->clock_ms = 1000u;
    return 0;
}

XRING_NPU_API void xring_npu_mock_dev_destroy(struct xring_npu_mock_dev *mock)
{
    uint32_t i, j;

    if (!mock || !mock->initialized)
        return;
    pthread_mutex_lock(&mock->lock);
    for (i = 0u; i < XRING_NPU_MOCK_MAX_DMABUFS; i++) {
        void *p = mock->dmabufs[i].backing;
        if (p) {
            for (j = i + 1u; j < XRING_NPU_MOCK_MAX_DMABUFS; j++) {
                if (mock->dmabufs[j].backing == p)
                    mock->dmabufs[j].backing = NULL;
            }
            free(p);
            mock->dmabufs[i].backing = NULL;
        }
    }
    mock->initialized = false;
    pthread_mutex_unlock(&mock->lock);
    pthread_mutex_destroy(&mock->lock);
}

XRING_NPU_API void xring_npu_mock_dev_ops(struct xring_npu_mock_dev *mock,
                                          struct xring_npu_dev_ops *out_ops)
{
    if (!out_ops)
        return;
    memset(out_ops, 0, sizeof(*out_ops));
    out_ops->user_ctx = mock;
    out_ops->open_fn = mock_open;
    out_ops->close_fn = mock_close;
    out_ops->ioctl_fn = mock_ioctl;
    out_ops->read_fn = mock_read;
    out_ops->write_fn = mock_write;
    out_ops->now_ms_fn = mock_now_ms;
    out_ops->sleep_us_fn = mock_sleep_us;
    out_ops->mmap_fn = mock_mmap;
    out_ops->munmap_fn = mock_munmap;
    out_ops->backing_id_fn = mock_backing_id;
}

XRING_NPU_API void xring_npu_mock_dev_advance_ms(struct xring_npu_mock_dev *mock,
                                                 uint64_t delta_ms)
{
    if (!mock || !mock->initialized)
        return;
    pthread_mutex_lock(&mock->lock);
    if (mock->clock_ms > UINT64_MAX - delta_ms)
        mock->clock_ms = UINT64_MAX;
    else
        mock->clock_ms += delta_ms;
    pthread_mutex_unlock(&mock->lock);
}

XRING_NPU_API int xring_npu_mock_dev_dup_dmabuf(struct xring_npu_mock_dev *mock,
                                                int32_t src_fd,
                                                int32_t *out_dup_fd)
{
    struct xring_npu_mock_dmabuf *src;
    int free_i = -1;
    uint32_t i;

    if (!mock || !mock->initialized || !out_dup_fd || src_fd < 0)
        return -EINVAL;
    *out_dup_fd = -1;

    pthread_mutex_lock(&mock->lock);
    src = mock_find_dmabuf_fd(mock, src_fd);
    if (!src) {
        pthread_mutex_unlock(&mock->lock);
        return -EBADF;
    }
    for (i = 0u; i < XRING_NPU_MOCK_MAX_DMABUFS; i++) {
        if (!mock->dmabufs[i].active) {
            free_i = (int)i;
            break;
        }
    }
    if (free_i < 0) {
        pthread_mutex_unlock(&mock->lock);
        return -ENOMEM;
    }
    memset(&mock->dmabufs[free_i], 0, sizeof(mock->dmabufs[free_i]));
    mock->dmabufs[free_i].active = true;
    mock->dmabufs[free_i].fd = (int32_t)(MOCK_FD_DMABUF_BASE + free_i);
    mock->dmabufs[free_i].size = src->size;
    mock->dmabufs[free_i].backing_id = src->backing_id;
    mock->dmabufs[free_i].backing = src->backing;
    mock->open_fd_count++;
    *out_dup_fd = mock->dmabufs[free_i].fd;
    pthread_mutex_unlock(&mock->lock);
    return 0;
}

/* ---------------- Session internals (caller holds sess->lock) ---------------- */

static int fmt_dev_path(const struct xring_npu_session *s, const char *leaf,
                        char *out, size_t cap)
{
    int n = snprintf(out, cap, "%s/%s", s->dev_root, leaf);
    if (n <= 0 || (size_t)n >= cap)
        return -ENAMETOOLONG;
    return 0;
}

static uint64_t sess_now_ms(const struct xring_npu_session *s)
{
    return s->ops.now_ms_fn ? s->ops.now_ms_fn(s->ops.user_ctx) : 0u;
}

static void release_qos_locked(struct xring_npu_session *s)
{
    if (s->qos_min_fd >= 0) {
        uint8_t zero4[4] = { 0u, 0u, 0u, 0u };
        if (s->ops.write_fn)
            (void)s->ops.write_fn(s->ops.user_ctx, s->qos_min_fd, zero4, sizeof(zero4));
        (void)s->ops.close_fn(s->ops.user_ctx, s->qos_min_fd);
        s->qos_min_fd = -1;
    }
    s->voted_freq_hz = 0u;
}

static int apply_freq_locked(struct xring_npu_session *s, uint32_t target_hz)
{
    uint32_t snapped = xring_npu_snap_opp_hz(target_hz);
    uint8_t le4[4];
    int64_t wn;

    if (snapped == 0u) {
        release_qos_locked(s);
        return 0;
    }

    bool opened_here = false;
    if (s->qos_min_fd < 0) {
        char p[XRING_NPU_PATH_MAX + 64u];
        int rc = fmt_dev_path(s, "npu_freq_qos_min", p, sizeof(p));
        if (rc != 0)
            return rc;
        s->qos_min_fd = s->ops.open_fn(s->ops.user_ctx, p, O_RDWR);
        if (s->qos_min_fd < 0) {
            int err = s->qos_min_fd;
            s->qos_min_fd = -1;
            return err;
        }
        opened_here = true;
    }

    write_le32_rt(le4, snapped);
    wn = s->ops.write_fn(s->ops.user_ctx, s->qos_min_fd, le4, sizeof(le4));
    if (wn != 4) {
        if (opened_here) {
            (void)s->ops.close_fn(s->ops.user_ctx, s->qos_min_fd);
            s->qos_min_fd = -1;
        }
        return (wn < 0) ? (int)wn : -EIO;
    }
    s->voted_freq_hz = snapped;
    return 0;
}

static void power_down_hw_locked(struct xring_npu_session *s)
{
    release_qos_locked(s);

    if (s->rpmsg_fd >= 0) {
        /* Avoid 5000ms cancel_all_wait kernel stall on clean close (hpc_rpmsg.c:928). */
        (void)s->ops.ioctl_fn(s->ops.user_ctx, s->rpmsg_fd,
                              XRING_NPU_IOC_HDEV_RPMSG_FD_CLOSE, NULL);
        (void)s->ops.close_fn(s->ops.user_ctx, s->rpmsg_fd);
        s->rpmsg_fd = -1;
        s->kernel_if_memmap_shadow = 0u;
    }
    if (s->heap_fd >= 0) {
        (void)s->ops.close_fn(s->ops.user_ctx, s->heap_fd);
        s->heap_fd = -1;
        s->heap_idr = 0;
    }
    if (s->ocm_fd >= 0) {
        (void)s->ops.close_fn(s->ops.user_ctx, s->ocm_fd);
        s->ocm_fd = -1;
        s->ocm_used_bytes = 0u;
        s->ocm_live_count = 0u;
    }
    if (s->cdev_fd >= 0) {
        (void)s->ops.close_fn(s->ops.user_ctx, s->cdev_fd);
        s->cdev_fd = -1;
    }
    s->powered_on = false;
    s->wakelock_held = false;
}

static int ensure_powered_locked(struct xring_npu_session *s)
{
    char p[XRING_NPU_PATH_MAX + 64u];
    int rc;
    int boot_stat;
    uint32_t attempt;
    int32_t idr = 0;

    if (s->powered_on && s->cdev_fd >= 0 && s->rpmsg_fd >= 0 && s->heap_fd >= 0)
        return 0;

    if (s->cdev_fd < 0) {
        rc = fmt_dev_path(s, "hpc-cdev", p, sizeof(p));
        if (rc != 0)
            return rc;
        s->cdev_fd = s->ops.open_fn(s->ops.user_ctx, p, O_RDWR);
        if (s->cdev_fd < 0) {
            rc = s->cdev_fd;
            s->cdev_fd = -1;
            return rc;
        }
        s->wakelock_held = true;
    }

    boot_stat = s->ops.ioctl_fn(s->ops.user_ctx, s->cdev_fd,
                                XRING_NPU_IOC_HDEV_QUERY_BOOT_STATUS, NULL);
    if (boot_stat < 0) {
        power_down_hw_locked(s);
        return boot_stat;
    }
    if (boot_stat == 0) {
        rc = s->ops.ioctl_fn(s->ops.user_ctx, s->cdev_fd,
                             XRING_NPU_IOC_HDEV_BOOT, NULL);
        if (rc < 0) {
            power_down_hw_locked(s);
            return rc;
        }
    }
    s->powered_on = true;

    if (s->rpmsg_fd < 0) {
        rc = fmt_dev_path(s, "hpc-rpmsg", p, sizeof(p));
        if (rc != 0) {
            power_down_hw_locked(s);
            return rc;
        }
        rc = -ENODEV;
        for (attempt = 0u; attempt <= s->rpmsg_retry_max; attempt++) {
            int fd = s->ops.open_fn(s->ops.user_ctx, p, O_RDWR);
            if (fd >= 0) {
                s->rpmsg_fd = fd;
                rc = 0;
                break;
            }
            rc = fd;
            if (fd != -ENODEV && fd != -EAGAIN)
                break;
            if (attempt < s->rpmsg_retry_max) {
                atomic_fetch_add(&s->rpmsg_retry_count, 1u);
                if (s->ops.sleep_us_fn && s->rpmsg_retry_delay_us > 0u)
                    s->ops.sleep_us_fn(s->ops.user_ctx, s->rpmsg_retry_delay_us);
            }
        }
        if (rc != 0) {
            power_down_hw_locked(s);
            return rc;
        }
    }

    if (s->heap_fd < 0) {
        rc = fmt_dev_path(s, "hpc-heap", p, sizeof(p));
        if (rc != 0) {
            power_down_hw_locked(s);
            return rc;
        }
        s->heap_fd = s->ops.open_fn(s->ops.user_ctx, p, O_RDWR);
        if (s->heap_fd < 0) {
            rc = s->heap_fd;
            s->heap_fd = -1;
            power_down_hw_locked(s);
            return rc;
        }
        rc = s->ops.ioctl_fn(s->ops.user_ctx, s->heap_fd,
                             XRING_NPU_IOC_HDEV_MEM_HEAP_ALLOC, &idr);
        if (rc < 0) {
            power_down_hw_locked(s);
            return rc;
        }
        if (idr < XRING_NPU_VIP_HEAP_IDR_MIN || idr >= XRING_NPU_VIP_HEAP_IDR_MAX_EXCL) {
            power_down_hw_locked(s);
            return -EBADMSG;
        }
        s->heap_idr = idr;
    }

    s->idle_since_ms = sess_now_ms(s);
    return 0;
}

static struct npu_buf_slot *find_buf_locked(struct xring_npu_session *s, uint32_t handle)
{
    uint32_t i;

    if (handle == 0u || (uint16_t)(handle >> 16) != s->handle_tag)
        return NULL;
    for (i = 0u; i < XRING_NPU_MAX_BUF_SLOTS; i++) {
        if (s->bufs[i].active && s->bufs[i].info.handle == handle)
            return &s->bufs[i];
    }
    return NULL;
}

static struct npu_model_slot *find_model_locked(struct xring_npu_session *s, uint32_t handle)
{
    uint32_t i;

    if (handle == 0u || (uint16_t)(handle >> 16) != s->handle_tag)
        return NULL;
    for (i = 0u; i < XRING_NPU_MAX_MODELS; i++) {
        if (s->models[i].active && s->models[i].handle == handle)
            return &s->models[i];
    }
    return NULL;
}

static struct npu_job_slot *find_job_locked(struct xring_npu_session *s, uint32_t job_id)
{
    uint32_t i;

    if (job_id == 0u || (uint16_t)(job_id >> 16) != s->handle_tag)
        return NULL;
    for (i = 0u; i < XRING_NPU_MAX_JOBS; i++) {
        if (s->jobs[i].active && s->jobs[i].info.job_id == job_id)
            return &s->jobs[i];
    }
    return NULL;
}

static bool bindings_overlap(const struct npu_buf_slot *sa,
                             const struct xring_npu_tensor_binding *ba,
                             const struct npu_buf_slot *sb,
                             const struct xring_npu_tensor_binding *bb)
{
    bool same_backing = false;

    if (sa->info.handle == sb->info.handle ||
        (sa->info.buf_type == sb->info.buf_type && sa->info.fd == sb->info.fd)) {
        same_backing = true;
    } else if (sa->info.buf_type == (uint32_t)XRING_NPU_HPC_MEM_BUF_DMA &&
               sb->info.buf_type == (uint32_t)XRING_NPU_HPC_MEM_BUF_DMA &&
               sa->has_backing_id && sb->has_backing_id &&
               sa->backing_dev == sb->backing_dev &&
               sa->backing_ino == sb->backing_ino) {
        same_backing = true;
    }
    if (same_backing) {
        if (xring_npu_ranges_overlap_u64(ba->offset, ba->length, bb->offset, bb->length))
            return true;
    }
    if (sa->info.vip_da != 0u && sb->info.vip_da != 0u) {
        uint64_t a0 = (uint64_t)sa->info.vip_da + (uint64_t)ba->offset;
        uint64_t b0 = (uint64_t)sb->info.vip_da + (uint64_t)bb->offset;
        if (xring_npu_ranges_overlap_u64(a0, ba->length, b0, bb->length))
            return true;
    }
    if (sa->info.mcu_da != 0u && sb->info.mcu_da != 0u) {
        uint64_t a0 = (uint64_t)sa->info.mcu_da + (uint64_t)ba->offset;
        uint64_t b0 = (uint64_t)sb->info.mcu_da + (uint64_t)bb->offset;
        if (xring_npu_ranges_overlap_u64(a0, ba->length, b0, bb->length))
            return true;
    }
    return false;
}

static void release_job_refs_locked(struct xring_npu_session *s, struct npu_job_slot *j)
{
    struct npu_model_slot *m = find_model_locked(s, j->info.model_handle);
    uint32_t i;

    if (m && m->inflight_refs > 0u)
        m->inflight_refs--;
    for (i = 0u; i < j->info.num_inputs; i++) {
        struct npu_buf_slot *b = find_buf_locked(s, j->inputs[i].buf_handle);
        if (b && b->info.refcount > 0u)
            b->info.refcount--;
    }
    for (i = 0u; i < j->info.num_outputs; i++) {
        struct npu_buf_slot *b = find_buf_locked(s, j->outputs[i].buf_handle);
        if (b && b->info.refcount > 0u)
            b->info.refcount--;
    }
    if (s->inflight_jobs > 0u)
        s->inflight_jobs--;
    if (s->inflight_jobs == 0u)
        s->idle_since_ms = sess_now_ms(s);
}

static int dmabuf_free_locked(struct xring_npu_session *sess,
                              struct xring_npu_dmabuf *buf);

static int session_taint_error_locked(const struct xring_npu_session *s)
{
    if (!s || !s->tainted)
        return 0;
    return (s->taint_err < 0) ? s->taint_err : -EIO;
}

static void slot_init_empty(struct npu_buf_slot *slot)
{
    memset(slot, 0, sizeof(*slot));
    slot->quarantined_db.fd = -1;
    slot->quarantined_dup_fd = -1;
}

static int unmap_slot_locked(struct xring_npu_session *s, struct npu_buf_slot *slot)
{
    struct xring_npu_hpc_rpmsg_mem_info mi;
    bool was_quarantined;
    bool had_qdb;
    struct xring_npu_dmabuf qdb;
    int32_t qdup;
    int rc = 0;

    if (slot->info.refcount > 0u)
        return -EBUSY;

    if (s->rpmsg_fd >= 0) {
        memset(&mi, 0, sizeof(mi));
        mi.fd = slot->info.fd;
        mi.size = slot->info.size;
        mi.type = slot->info.buf_type;
        mi.idr = slot->info.heap_idr;
        rc = s->ops.ioctl_fn(s->ops.user_ctx, s->rpmsg_fd,
                             XRING_NPU_IOC_HDEV_DMA_BUFF_UNMAP, &mi);
        if (rc < 0) {
            /*
             * P1-16: NEVER clear the local slot, decrement memmap shadow, or release
             * the backing fd when hardware UNMAP fails; quarantine the slot and taint
             * the session to prevent fd-reuse -EEXIST collisions or double-free.
             */
            if (!slot->quarantined) {
                slot->quarantined = true;
                s->quarantined_buffers++;
            }
            slot->unmap_err = rc;
            if (!s->tainted) {
                s->tainted = true;
                s->taint_err = rc;
            }
            return rc;
        }
        if (s->kernel_if_memmap_shadow > 0u)
            s->kernel_if_memmap_shadow--;
    }

    if (slot->info.buf_type == (uint32_t)XRING_NPU_HPC_MEM_BUF_OCM) {
        bool ov = false;
        uint32_t ps = align_page_u32(slot->info.size, &ov);
        if (!ov && s->ocm_used_bytes >= ps)
            s->ocm_used_bytes -= ps;
        if (s->ocm_live_count > 0u)
            s->ocm_live_count--;
        if (s->ocm_live_count == 0u && s->ocm_used_bytes > 0u && s->ocm_fd >= 0) {
            /* All live OCM maps are gone; close ocm_fd to retire any orphan alloc quota. */
            (void)s->ops.close_fn(s->ops.user_ctx, s->ocm_fd);
            s->ocm_fd = -1;
            s->ocm_used_bytes = 0u;
        }
    }

    was_quarantined = slot->quarantined;
    had_qdb = slot->owns_quarantined_db;
    qdb = slot->quarantined_db;
    qdup = slot->quarantined_dup_fd;

    slot_init_empty(slot);
    if (s->active_buffers > 0u)
        s->active_buffers--;
    if (was_quarantined) {
        if (s->quarantined_buffers > 0u)
            s->quarantined_buffers--;
        if (s->quarantined_buffers == 0u) {
            s->tainted = false;
            s->taint_err = 0;
        }
    }

    /* Slot is unmapped and removed; now safely release any quarantined backing. */
    if (had_qdb && qdb.fd >= 0) {
        uint32_t j;
        bool transferred = false;
        for (j = 0u; j < XRING_NPU_MAX_BUF_SLOTS; j++) {
            if (s->bufs[j].active &&
                s->bufs[j].info.buf_type == (uint32_t)XRING_NPU_HPC_MEM_BUF_DMA &&
                s->bufs[j].info.fd == qdb.fd && !s->bufs[j].owns_quarantined_db) {
                s->bufs[j].owns_quarantined_db = true;
                s->bufs[j].quarantined_db = qdb;
                transferred = true;
                break;
            }
        }
        if (!transferred)
            (void)dmabuf_free_locked(s, &qdb);
    }
    if (qdup >= 0) {
        uint32_t j;
        bool transferred = false;
        for (j = 0u; j < XRING_NPU_MAX_BUF_SLOTS; j++) {
            if (s->bufs[j].active &&
                s->bufs[j].info.buf_type == (uint32_t)XRING_NPU_HPC_MEM_BUF_DMA &&
                s->bufs[j].info.fd == qdup && s->bufs[j].quarantined_dup_fd < 0) {
                s->bufs[j].quarantined_dup_fd = qdup;
                transferred = true;
                break;
            }
        }
        if (!transferred)
            (void)close(qdup);
    }

    if (s->active_buffers == 0u && s->active_models == 0u && s->inflight_jobs == 0u)
        s->idle_since_ms = sess_now_ms(s);
    return 0;
}

static void adopt_quarantined_backing_locked(struct npu_buf_slot *slot,
                                             struct xring_npu_dmabuf *opt_db,
                                             int32_t *opt_dup_fd)
{
    if (!slot || !slot->active || !slot->quarantined)
        return;
    if (opt_db && opt_db->fd >= 0 && !slot->owns_quarantined_db) {
        slot->owns_quarantined_db = true;
        slot->quarantined_db = *opt_db;
        memset(opt_db, 0, sizeof(*opt_db));
        opt_db->fd = -1;
    }
    if (opt_dup_fd && *opt_dup_fd >= 0 && slot->quarantined_dup_fd < 0) {
        slot->quarantined_dup_fd = *opt_dup_fd;
        *opt_dup_fd = -1;
    }
}

static int unmap_and_release_dmabuf_locked(struct xring_npu_session *sess,
                                           uint32_t *map_handle,
                                           struct xring_npu_dmabuf *db)
{
    int rc = 0;

    if (map_handle && *map_handle != 0u) {
        struct npu_buf_slot *sl = find_buf_locked(sess, *map_handle);
        if (sl) {
            rc = unmap_slot_locked(sess, sl);
            if (rc != 0) {
                adopt_quarantined_backing_locked(sl, db, NULL);
                *map_handle = 0u;
                return rc;
            }
        }
        *map_handle = 0u;
    }
    if (db && db->fd >= 0)
        rc = dmabuf_free_locked(sess, db);
    return rc;
}

static bool has_active_fd_size_locked(const struct xring_npu_session *s,
                                      int32_t fd, uint32_t size)
{
    uint32_t i;

    /* Kernel hpc_rpmsg.c:477 matches UNMAP strictly on (fd, size) ignoring buf_type. */
    for (i = 0u; i < XRING_NPU_MAX_BUF_SLOTS; i++) {
        if (s->bufs[i].active &&
            s->bufs[i].info.fd == fd &&
            s->bufs[i].info.size == size)
            return true;
    }
    return false;
}

static bool has_active_ocm_id_locked(const struct xring_npu_session *s, int32_t ocm_id)
{
    uint32_t i;

    for (i = 0u; i < XRING_NPU_MAX_BUF_SLOTS; i++) {
        if (s->bufs[i].active &&
            s->bufs[i].info.buf_type == (uint32_t)XRING_NPU_HPC_MEM_BUF_OCM &&
            s->bufs[i].info.fd == ocm_id)
            return true;
    }
    return false;
}

static uint32_t next_tagged_handle(uint16_t tag, uint32_t *seq)
{
    uint32_t lo = (*seq + 1u) & 0xFFFFu;
    if (lo == 0u)
        lo = 1u;
    *seq = lo;
    return ((uint32_t)tag << 16) | lo;
}

static uint32_t alloc_unique_handle_locked(struct xring_npu_session *s)
{
    uint32_t attempts = XRING_NPU_MAX_BUF_SLOTS + XRING_NPU_MAX_MODELS +
                        XRING_NPU_MAX_JOBS + 2u;
    uint32_t k;

    for (k = 0u; k < attempts; k++) {
        uint32_t h = next_tagged_handle(s->handle_tag, &s->next_handle);
        if (!find_buf_locked(s, h) &&
            !find_model_locked(s, h) &&
            !find_job_locked(s, h))
            return h;
    }
    return next_tagged_handle(s->handle_tag, &s->next_handle);
}

static void pin_buf_handle_locked(struct xring_npu_session *s, uint32_t handle, int delta)
{
    struct npu_buf_slot *sl;

    if (handle == 0u)
        return;
    sl = find_buf_locked(s, handle);
    if (!sl)
        return;
    if (delta > 0)
        sl->info.refcount++;
    else if (delta < 0 && sl->info.refcount > 0u)
        sl->info.refcount--;
}

static void hw_op_release_locked(struct xring_npu_session *s)
{
    if (s->active_hw_ops > 0u)
        s->active_hw_ops--;
    if (s->active_hw_ops == 0u)
        pthread_cond_broadcast(&s->hw_drain_cond);
}

/* ---------------- Public Session / Buffer / Model / Job API ---------------- */

XRING_NPU_API int xring_npu_session_create(const struct xring_npu_session_cfg *cfg,
                                           struct xring_npu_session **out_sess)
{
    struct xring_npu_session *s;
    const char *dev_root = "/dev";
    int rc;

    if (!out_sess)
        return -EINVAL;
    *out_sess = NULL;

    if (cfg && cfg->vip_sram_limit_bytes > XRING_NPU_VIP_SRAM_TOTAL_BYTES)
        return -EINVAL;
    if (cfg && cfg->ops) {
        if (!cfg->ops->open_fn || !cfg->ops->close_fn ||
            !cfg->ops->ioctl_fn || !cfg->ops->read_fn || !cfg->ops->write_fn)
            return -EINVAL;
    }

    s = (struct xring_npu_session *)calloc(1u, sizeof(*s));
    if (!s)
        return -ENOMEM;

    rc = pthread_mutex_init(&s->lock, NULL);
    if (rc != 0) {
        free(s);
        return -rc;
    }
    rc = pthread_mutex_init(&s->ctrl_io_lock, NULL);
    if (rc != 0) {
        pthread_mutex_destroy(&s->lock);
        free(s);
        return -rc;
    }
    rc = pthread_cond_init(&s->hw_drain_cond, NULL);
    if (rc != 0) {
        pthread_mutex_destroy(&s->ctrl_io_lock);
        pthread_mutex_destroy(&s->lock);
        free(s);
        return -rc;
    }

    s->session_id = (uint64_t)atomic_fetch_add(&g_npu_session_seq, 1u) + 1u;
    s->handle_tag = 0u;
    s->cdev_fd = -1;
    s->rpmsg_fd = -1;
    s->heap_fd = -1;
    s->ocm_fd = -1;
    s->qos_min_fd = -1;
    s->next_handle = 0u;
    atomic_init(&s->next_msg_id, 0u);
    atomic_init(&s->rpmsg_retry_count, 0u);
    atomic_init(&s->rpmsg_read_timeout_ms, XRING_NPU_RPMSG_WAIT_TIMEOUT_MS);

    if (cfg && cfg->ops) {
        s->ops = *cfg->ops;
        s->is_custom_ops = true;
    } else {
        s->ops.user_ctx = s;
        s->ops.open_fn = posix_open_chr;
        s->ops.close_fn = posix_close_chr;
        s->ops.ioctl_fn = posix_ioctl_chr;
        s->ops.read_fn = posix_read_chr;
        s->ops.write_fn = posix_write_chr;
        s->ops.now_ms_fn = posix_now_ms;
        s->ops.sleep_us_fn = posix_sleep_us;
        s->ops.mmap_fn = posix_mmap_dmabuf;
        s->ops.munmap_fn = posix_munmap_dmabuf;
        s->ops.backing_id_fn = posix_backing_id;
        s->is_custom_ops = false;
    }

    {
        uint32_t bi;
        for (bi = 0u; bi < XRING_NPU_MAX_BUF_SLOTS; bi++)
            slot_init_empty(&s->bufs[bi]);
    }

    if (cfg && cfg->dev_root && cfg->dev_root[0] != '\0')
        dev_root = cfg->dev_root;
    if (strnlen(dev_root, sizeof(s->dev_root)) >= sizeof(s->dev_root)) {
        pthread_cond_destroy(&s->hw_drain_cond);
        pthread_mutex_destroy(&s->ctrl_io_lock);
        pthread_mutex_destroy(&s->lock);
        free(s);
        return -ENAMETOOLONG;
    }
    (void)snprintf(s->dev_root, sizeof(s->dev_root), "%s", dev_root);

    if (cfg && cfg->sysfs_devfreq_dir && cfg->sysfs_devfreq_dir[0] != '\0') {
        if (strnlen(cfg->sysfs_devfreq_dir, sizeof(s->sysfs_devfreq_dir)) >=
            sizeof(s->sysfs_devfreq_dir)) {
            pthread_cond_destroy(&s->hw_drain_cond);
            pthread_mutex_destroy(&s->ctrl_io_lock);
            pthread_mutex_destroy(&s->lock);
            free(s);
            return -ENAMETOOLONG;
        }
        (void)snprintf(s->sysfs_devfreq_dir, sizeof(s->sysfs_devfreq_dir), "%s",
                       cfg->sysfs_devfreq_dir);
    }

    s->rpmsg_retry_max = (cfg && cfg->rpmsg_retry_max > 0u)
                         ? cfg->rpmsg_retry_max : XRING_NPU_RPMSG_OPEN_RETRY_MAX;
    s->rpmsg_retry_delay_us = (cfg && cfg->rpmsg_retry_delay_us > 0u)
                              ? cfg->rpmsg_retry_delay_us
                              : (s->is_custom_ops ? 0u : 10000u);
    s->idle_grace_ms = (cfg && cfg->idle_grace_ms > 0u)
                       ? cfg->idle_grace_ms : XRING_NPU_IDLE_GRACE_DEFAULT_MS;
    s->vip_sram_limit_bytes = (cfg && cfg->vip_sram_limit_bytes > 0u)
                              ? cfg->vip_sram_limit_bytes : XRING_NPU_VIP_SRAM_TOTAL_BYTES;
    s->idle_since_ms = sess_now_ms(s);

    rc = npu_alloc_handle_tag(&s->handle_tag);
    if (rc != 0) {
        pthread_cond_destroy(&s->hw_drain_cond);
        pthread_mutex_destroy(&s->ctrl_io_lock);
        pthread_mutex_destroy(&s->lock);
        free(s);
        return rc;
    }

    *out_sess = s;
    return 0;
}

XRING_NPU_API int xring_npu_session_destroy(struct xring_npu_session *sess)
{
    uint32_t i;
    uint16_t release_tag = 0u;

    if (!sess)
        return -EINVAL;

    pthread_mutex_lock(&sess->lock);
    release_tag = sess->handle_tag;
    sess->closing = true;
    while (sess->active_hw_ops > 0u)
        pthread_cond_wait(&sess->hw_drain_cond, &sess->lock);

    /*
     * P1-18: cancel any remaining unsubmitted QUEUED jobs purely locally;
     * NEVER broadcast process/PID-wide CANCEL_PID to other tasks in the process.
     */
    for (i = 0u; i < XRING_NPU_MAX_JOBS; i++) {
        if (sess->jobs[i].active && sess->jobs[i].info.state == XRING_NPU_JOB_QUEUED) {
            release_job_refs_locked(sess, &sess->jobs[i]);
            sess->jobs[i].info.state = XRING_NPU_JOB_CANCELLED;
            sess->jobs[i].info.status_err = -ECANCELED;
            sess->jobs_cancelled++;
        }
        memset(&sess->jobs[i], 0, sizeof(sess->jobs[i]));
    }

    /* Unmap all mapped DMA-BUF / OCM slots. */
    for (i = 0u; i < XRING_NPU_MAX_BUF_SLOTS; i++) {
        if (sess->bufs[i].active) {
            sess->bufs[i].info.refcount = 0u;
            (void)unmap_slot_locked(sess, &sess->bufs[i]);
        }
    }

    /* Unload all models and release VIP-SRAM accounting. */
    for (i = 0u; i < XRING_NPU_MAX_MODELS; i++) {
        free(sess->models[i].nbg_copy);
        memset(&sess->models[i], 0, sizeof(sess->models[i]));
    }
    sess->active_models = 0u;
    sess->vip_sram_used_bytes = 0u;

    /* Zero frequency QoS vote, mark rpmsg fd closed, close all device fds. */
    power_down_hw_locked(sess);

    /*
     * P1-16: rpmsg_fd is now closed (kernel hpc_rpmsg release has torn down all
     * remaining mappings on this session). Safely release any quarantined slots
     * and their adopted backings with zero fd/memory leaks.
     */
    for (i = 0u; i < XRING_NPU_MAX_BUF_SLOTS; i++) {
        if (sess->bufs[i].active) {
            sess->bufs[i].info.refcount = 0u;
            (void)unmap_slot_locked(sess, &sess->bufs[i]);
        }
    }

    pthread_mutex_unlock(&sess->lock);
    pthread_cond_destroy(&sess->hw_drain_cond);
    pthread_mutex_destroy(&sess->ctrl_io_lock);
    pthread_mutex_destroy(&sess->lock);
    free(sess);
    npu_release_handle_tag(release_tag);
    return 0;
}

XRING_NPU_API int xring_npu_session_power_up(struct xring_npu_session *sess)
{
    int rc;

    if (!sess)
        return -EINVAL;
    pthread_mutex_lock(&sess->lock);
    rc = ensure_powered_locked(sess);
    pthread_mutex_unlock(&sess->lock);
    return rc;
}

XRING_NPU_API int xring_npu_session_release_idle(struct xring_npu_session *sess,
                                                 bool force_now,
                                                 bool *out_released)
{
    uint64_t now;
    uint64_t elapsed;
    bool released = false;

    if (out_released)
        *out_released = false;
    if (!sess)
        return -EINVAL;

    pthread_mutex_lock(&sess->lock);
    if (sess->inflight_jobs > 0u || sess->active_buffers > 0u ||
        sess->active_models > 0u || sess->active_hw_ops > 0u) {
        pthread_mutex_unlock(&sess->lock);
        return -EBUSY;
    }
    if (!sess->powered_on && sess->cdev_fd < 0 && sess->rpmsg_fd < 0 &&
        sess->heap_fd < 0 && sess->ocm_fd < 0 && sess->qos_min_fd < 0) {
        pthread_mutex_unlock(&sess->lock);
        return 0;
    }

    now = sess_now_ms(sess);
    elapsed = (now >= sess->idle_since_ms) ? (now - sess->idle_since_ms) : 0u;
    if (force_now || elapsed >= (uint64_t)sess->idle_grace_ms) {
        power_down_hw_locked(sess);
        released = true;
    }
    pthread_mutex_unlock(&sess->lock);

    if (out_released)
        *out_released = released;
    return 0;
}

XRING_NPU_API int xring_npu_session_set_freq(struct xring_npu_session *sess,
                                             enum xring_npu_perf_level lvl,
                                             uint32_t explicit_hz,
                                             uint32_t *out_applied_hz)
{
    uint32_t req_hz;
    int rc;

    if (!sess)
        return -EINVAL;
    if (explicit_hz == 0u && (uint32_t)lvl > (uint32_t)XRING_NPU_PERF_MAX)
        return -EINVAL;
    req_hz = (explicit_hz != 0u) ? explicit_hz : xring_npu_perf_level_to_hz(lvl);

    pthread_mutex_lock(&sess->lock);
    rc = apply_freq_locked(sess, req_hz);
    if (rc == 0 && out_applied_hz)
        *out_applied_hz = sess->voted_freq_hz;
    pthread_mutex_unlock(&sess->lock);
    return rc;
}

XRING_NPU_API int xring_npu_session_probe_info(struct xring_npu_session *sess,
                                               struct xring_npu_device_info *out_info)
{
    struct xring_npu_device_info info;
    uint32_t mask = 0u;

    if (!sess || !out_info)
        return -EINVAL;

    memset(&info, 0, sizeof(info));
    info.chip_id = XRING_NPU_CHIP_ID;
    info.chip_version = XRING_NPU_CHIP_VERSION;
    info.product_id = XRING_NPU_PRODUCT_ID;
    info.customer_id = XRING_NPU_CUSTOMER_ID;
    info.core_count = XRING_NPU_CORE_COUNT;
    info.peak_tops_int8 = XRING_NPU_PEAK_TOPS_INT8;
    info.vip_sram_total_bytes = XRING_NPU_VIP_SRAM_TOTAL_BYTES;
    memcpy(info.vip_sram_per_core, kVipSramCores, sizeof(kVipSramCores));
    info.axi_sram_bytes = XRING_NPU_AXI_SRAM_TOTAL_BYTES;
    info.ocm_total_bytes = XRING_NPU_OCM_TOTAL_BYTES;
    info.ocm_dpu_carveout_bytes = XRING_NPU_OCM_DPU_CARVEOUT_BYTES;
    info.ocm_usable_bytes = XRING_NPU_OCM_USABLE_PAGE_BYTES;

    pthread_mutex_lock(&sess->lock);
    if (sess->cdev_fd >= 0) {
        struct xring_npu_hpc_tsens_info ti;
        memset(&ti, 0, sizeof(ti));
        if (sess->ops.ioctl_fn(sess->ops.user_ctx, sess->cdev_fd,
                               XRING_NPU_IOC_HDEV_QUERY_TEMP, &ti) == 0)
            info.temp_mc = ti.temp;
        mask |= XRING_NPU_DEVMASK_HPC_CDEV;
    }
    if (sess->rpmsg_fd >= 0) mask |= XRING_NPU_DEVMASK_HPC_RPMSG;
    if (sess->heap_fd >= 0)  mask |= XRING_NPU_DEVMASK_HPC_HEAP;
    if (sess->ocm_fd >= 0)   mask |= XRING_NPU_DEVMASK_OCM_BUF;
    if (sess->qos_min_fd >= 0) mask |= XRING_NPU_DEVMASK_FREQ_QOS_MIN;

    info.dev_open_mask = mask;
    info.powered_on = sess->powered_on;
    info.wakelock_held = sess->wakelock_held;
    info.heap_idr = sess->heap_idr;
    info.voted_freq_hz = sess->voted_freq_hz;
    info.vip_sram_used_bytes = sess->vip_sram_used_bytes;
    info.ocm_used_bytes = sess->ocm_used_bytes;
    info.active_buffers = sess->active_buffers;
    info.active_models = sess->active_models;
    info.inflight_jobs = sess->inflight_jobs;
    info.rpmsg_retry_count = (uint32_t)atomic_load(&sess->rpmsg_retry_count);
    info.kernel_if_memmap_shadow = sess->kernel_if_memmap_shadow;
    info.idle_since_ms = sess->idle_since_ms;
    info.jobs_completed = sess->jobs_completed;
    info.jobs_cancelled = sess->jobs_cancelled;
    info.jobs_rejected_overlap = sess->jobs_rejected_overlap;
    info.sync_rollback_errors = sess->sync_rollback_errors;
    info.last_sync_rollback_err = sess->last_sync_rollback_err;

    if (sess->sysfs_devfreq_dir[0] != '\0') {
        (void)xring_npu_read_sysfs_devfreq(sess->sysfs_devfreq_dir,
                                           &info.sysfs_cur_freq_hz,
                                           &info.sysfs_min_freq_hz,
                                           &info.sysfs_max_freq_hz);
    }
    pthread_mutex_unlock(&sess->lock);

    *out_info = info;
    return 0;
}

XRING_NPU_API int xring_npu_session_get_taint(struct xring_npu_session *sess,
                                              bool *out_tainted,
                                              int32_t *out_taint_err,
                                              uint32_t *out_quarantined_buffers)
{
    if (!sess)
        return -EINVAL;
    pthread_mutex_lock(&sess->lock);
    if (out_tainted)
        *out_tainted = sess->tainted;
    if (out_taint_err)
        *out_taint_err = sess->taint_err;
    if (out_quarantined_buffers)
        *out_quarantined_buffers = sess->quarantined_buffers;
    pthread_mutex_unlock(&sess->lock);
    return 0;
}

XRING_NPU_API uint64_t xring_npu_session_id(const struct xring_npu_session *sess)
{
    return sess ? sess->session_id : 0u;
}

XRING_NPU_API bool xring_npu_session_is_mock(const struct xring_npu_session *sess)
{
    return sess ? sess->is_custom_ops : false;
}

XRING_NPU_API int xring_npu_session_set_read_timeout_ms(struct xring_npu_session *sess,
                                                        uint32_t timeout_ms)
{
    if (!sess || timeout_ms == 0u)
        return -EINVAL;
    atomic_store(&sess->rpmsg_read_timeout_ms, timeout_ms);
    return 0;
}

static int buf_map_dmabuf_ex_locked(struct xring_npu_session *sess,
                                    int32_t dmabuf_fd,
                                    uint32_t size,
                                    uint32_t map_flags,
                                    uint32_t iommu_prot,
                                    bool guard_4k,
                                    struct xring_npu_dmabuf *opt_owned_dmabuf,
                                    int32_t *opt_owned_dup_fd,
                                    struct xring_npu_buf_info *out_info,
                                    bool *opt_quarantined)
{
    struct xring_npu_hpc_rpmsg_mem_info mi;
    int free_i = -1;
    uint32_t i;
    bool has_bid = false;
    uint64_t bdev = 0u;
    uint64_t bino = 0u;
    int rc;

    if (opt_quarantined)
        *opt_quarantined = false;
    memset(out_info, 0, sizeof(*out_info));

    if (sess->closing)
        return -ENODEV;
    if (sess->tainted)
        return session_taint_error_locked(sess);
    if ((map_flags & (XRING_NPU_MAP_FLAG_MCU | XRING_NPU_MAP_FLAG_NPU)) == 0u)
        return -EINVAL;
    if (has_active_fd_size_locked(sess, dmabuf_fd, size))
        return -EEXIST;
    for (i = 0u; i < XRING_NPU_MAX_BUF_SLOTS; i++) {
        if (!sess->bufs[i].active) {
            free_i = (int)i;
            break;
        }
    }
    if (free_i < 0)
        return -ENOSPC;

    if (sess->ops.backing_id_fn) {
        int brc = sess->ops.backing_id_fn(sess->ops.user_ctx, dmabuf_fd, &bdev, &bino);
        if (brc == 0) {
            has_bid = true;
        } else if (!sess->is_custom_ops) {
            return brc;
        }
    }

    rc = ensure_powered_locked(sess);
    if (rc != 0)
        return rc;

    memset(&mi, 0, sizeof(mi));
    mi.fd = dmabuf_fd;
    mi.size = size;
    mi.type = (uint32_t)XRING_NPU_HPC_MEM_BUF_DMA;
    mi.idr = sess->heap_idr;
    if ((map_flags & XRING_NPU_MAP_FLAG_MCU) != 0u) {
        mi.mcu.flag = 1u;
        mi.mcu.flag4k = 0u;
        mi.mcu.prot = (int32_t)iommu_prot;
    }
    if ((map_flags & XRING_NPU_MAP_FLAG_NPU) != 0u) {
        mi.vip.flag = 1u;
        mi.vip.flag4k = guard_4k ? 1u : 0u;
        mi.vip.prot = (int32_t)iommu_prot;
    }

    rc = sess->ops.ioctl_fn(sess->ops.user_ctx, sess->rpmsg_fd,
                            XRING_NPU_IOC_HDEV_DMA_BUFF_MAP, &mi);
    /* Mirror hpc_rpmsg.c:919 quirk: kernel increments if_memmap even on error. */
    sess->kernel_if_memmap_shadow++;
    if (rc < 0)
        return (mi.heap_status != 0) ? -ENOMEM : rc;

    /*
     * P1-16 (B3): Hardware MAP ioctl succeeded; register the active tracking slot
     * IMMEDIATELY before validating returned device addresses so any rollback UNMAP
     * failure keeps a real quarantined slot and adopts owned backing/dup fd cleanly.
     */
    slot_init_empty(&sess->bufs[free_i]);
    sess->bufs[free_i].active = true;
    sess->bufs[free_i].has_backing_id = has_bid;
    sess->bufs[free_i].backing_dev = bdev;
    sess->bufs[free_i].backing_ino = bino;
    sess->bufs[free_i].info.handle = alloc_unique_handle_locked(sess);
    sess->bufs[free_i].info.fd = dmabuf_fd;
    sess->bufs[free_i].info.size = size;
    sess->bufs[free_i].info.buf_type = (uint32_t)XRING_NPU_HPC_MEM_BUF_DMA;
    sess->bufs[free_i].info.map_flags = map_flags;
    sess->bufs[free_i].info.iommu_prot = iommu_prot;
    sess->bufs[free_i].info.guard_4k = guard_4k;
    sess->bufs[free_i].info.heap_idr = sess->heap_idr;
    sess->bufs[free_i].info.vip_da = mi.vip.da;
    sess->bufs[free_i].info.vip_sid = mi.vip.sid;
    sess->bufs[free_i].info.vip_ssid = mi.vip.ssid;
    sess->bufs[free_i].info.mcu_da = mi.mcu.da;
    sess->bufs[free_i].info.mcu_sid = mi.mcu.sid;
    sess->bufs[free_i].info.mcu_ssid = mi.mcu.ssid;
    sess->bufs[free_i].info.refcount = 0u;
    sess->active_buffers++;

    if (((map_flags & XRING_NPU_MAP_FLAG_NPU) != 0u && mi.vip.da == 0u) ||
        ((map_flags & XRING_NPU_MAP_FLAG_MCU) != 0u && mi.mcu.da == 0u)) {
        int urc = unmap_slot_locked(sess, &sess->bufs[free_i]);
        if (urc != 0 && sess->bufs[free_i].active && sess->bufs[free_i].quarantined) {
            adopt_quarantined_backing_locked(&sess->bufs[free_i],
                                             opt_owned_dmabuf,
                                             opt_owned_dup_fd);
            *out_info = sess->bufs[free_i].info;
            if (opt_quarantined)
                *opt_quarantined = true;
        }
        return -EBADMSG;
    }

    *out_info = sess->bufs[free_i].info;
    return 0;
}

static int buf_map_dmabuf_locked(struct xring_npu_session *sess,
                                 int32_t dmabuf_fd,
                                 uint32_t size,
                                 uint32_t map_flags,
                                 uint32_t iommu_prot,
                                 bool guard_4k,
                                 struct xring_npu_buf_info *out_info)
{
    return buf_map_dmabuf_ex_locked(sess, dmabuf_fd, size, map_flags,
                                    iommu_prot, guard_4k, NULL, NULL,
                                    out_info, NULL);
}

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
    bool *opt_quarantined)
{
    int rc;

    if (opt_quarantined)
        *opt_quarantined = false;
    if (!sess || !out_info || dmabuf_fd < 0 || size == 0u)
        return -EINVAL;
    if (size > XRING_NPU_NBG_MAX_TENSOR_BYTES)
        return -EFBIG;
    if ((map_flags & ~XRING_NPU_MAP_FLAG_ALL) != 0u)
        return -EINVAL;
    /* Must set MCU (0x2) and/or NPU (0x4). */
    if ((map_flags & (XRING_NPU_MAP_FLAG_MCU | XRING_NPU_MAP_FLAG_NPU)) == 0u)
        return -EINVAL;
    if (iommu_prot == 0u || (iommu_prot & ~XRING_NPU_IOMMU_PROT_VALID_MASK) != 0u)
        return -EINVAL;

    pthread_mutex_lock(&sess->lock);
    rc = buf_map_dmabuf_ex_locked(sess, dmabuf_fd, size, map_flags, iommu_prot,
                                  guard_4k, opt_owned_dmabuf, opt_owned_dup_fd,
                                  out_info, opt_quarantined);
    pthread_mutex_unlock(&sess->lock);
    return rc;
}

XRING_NPU_API int xring_npu_buf_map_dmabuf(struct xring_npu_session *sess,
                                           int32_t dmabuf_fd,
                                           uint32_t size,
                                           uint32_t map_flags,
                                           uint32_t iommu_prot,
                                           bool guard_4k,
                                           struct xring_npu_buf_info *out_info)
{
    return xring_npu_buf_map_dmabuf_or_adopt(sess, dmabuf_fd, size, map_flags,
                                             iommu_prot, guard_4k,
                                             NULL, NULL, out_info, NULL);
}

XRING_NPU_API int xring_npu_buf_alloc_ocm(struct xring_npu_session *sess,
                                          uint32_t size,
                                          uint32_t iommu_prot,
                                          struct xring_npu_buf_info *out_info)
{
    struct xring_npu_ocm_buf_info oi;
    struct xring_npu_hpc_rpmsg_mem_info mi;
    bool ov = false;
    uint32_t aligned_sz;
    int free_i = -1;
    uint32_t i;
    int rc;

    if (!sess || !out_info || size == 0u)
        return -EINVAL;
    if (iommu_prot == 0u || (iommu_prot & ~XRING_NPU_IOMMU_PROT_VALID_MASK) != 0u)
        return -EINVAL;
    aligned_sz = align_page_u32(size, &ov);
    if (ov || aligned_sz > XRING_NPU_OCM_USABLE_PAGE_BYTES)
        return -ENOMEM;

    pthread_mutex_lock(&sess->lock);
    if (sess->closing) {
        pthread_mutex_unlock(&sess->lock);
        return -ENODEV;
    }
    if (sess->tainted) {
        rc = session_taint_error_locked(sess);
        pthread_mutex_unlock(&sess->lock);
        return rc;
    }
    if (sess->ocm_used_bytes > XRING_NPU_OCM_USABLE_PAGE_BYTES - aligned_sz) {
        pthread_mutex_unlock(&sess->lock);
        return -ENOMEM;
    }
    for (i = 0u; i < XRING_NPU_MAX_BUF_SLOTS; i++) {
        if (!sess->bufs[i].active) { free_i = (int)i; break; }
    }
    if (free_i < 0) {
        pthread_mutex_unlock(&sess->lock);
        return -ENOSPC;
    }

    rc = ensure_powered_locked(sess);
    if (rc != 0) {
        pthread_mutex_unlock(&sess->lock);
        return rc;
    }

    bool ocm_opened_here = false;
    if (sess->ocm_fd < 0) {
        char p[XRING_NPU_PATH_MAX + 64u];
        rc = fmt_dev_path(sess, "ocm-buf", p, sizeof(p));
        if (rc != 0) {
            pthread_mutex_unlock(&sess->lock);
            return rc;
        }
        sess->ocm_fd = sess->ops.open_fn(sess->ops.user_ctx, p, O_RDWR);
        if (sess->ocm_fd < 0) {
            rc = sess->ocm_fd;
            sess->ocm_fd = -1;
            pthread_mutex_unlock(&sess->lock);
            return rc;
        }
        ocm_opened_here = true;
    }

    memset(&oi, 0, sizeof(oi));
    oi.size = aligned_sz;
    rc = sess->ops.ioctl_fn(sess->ops.user_ctx, sess->ocm_fd,
                            XRING_NPU_IOC_OCM_ALLOC, &oi);
    if (rc < 0) {
        if (ocm_opened_here && sess->ocm_live_count == 0u && sess->ocm_fd >= 0) {
            (void)sess->ops.close_fn(sess->ops.user_ctx, sess->ocm_fd);
            sess->ocm_fd = -1;
            sess->ocm_used_bytes = 0u;
        }
        pthread_mutex_unlock(&sess->lock);
        return rc;
    }
    /* Stock xring_ocm.c:522-525 overwrites alloc err with copy_to_user (0), leaving fd==0. */
    if (oi.fd == 0) {
        if (ocm_opened_here && sess->ocm_live_count == 0u && sess->ocm_fd >= 0) {
            (void)sess->ops.close_fn(sess->ops.user_ctx, sess->ocm_fd);
            sess->ocm_fd = -1;
            sess->ocm_used_bytes = 0u;
        }
        pthread_mutex_unlock(&sess->lock);
        return -ENOMEM;
    }
    if (oi.fd < XRING_NPU_OCM_IDR_MIN || oi.fd >= XRING_NPU_OCM_IDR_MAX_EXCL) {
        if (ocm_opened_here && sess->ocm_live_count == 0u && sess->ocm_fd >= 0) {
            (void)sess->ops.close_fn(sess->ops.user_ctx, sess->ocm_fd);
            sess->ocm_fd = -1;
            sess->ocm_used_bytes = 0u;
        }
        pthread_mutex_unlock(&sess->lock);
        return -EBADMSG;
    }
    if (has_active_ocm_id_locked(sess, oi.fd) ||
        has_active_fd_size_locked(sess, oi.fd, aligned_sz)) {
        /* Guard against hpc_rpmsg.c:477 type-blind (fd, size) unmap collision. */
        if (sess->ocm_live_count == 0u && sess->ocm_fd >= 0) {
            (void)sess->ops.close_fn(sess->ops.user_ctx, sess->ocm_fd);
            sess->ocm_fd = -1;
            sess->ocm_used_bytes = 0u;
        } else {
            sess->ocm_used_bytes += aligned_sz;
        }
        pthread_mutex_unlock(&sess->lock);
        return -EEXIST;
    }

    memset(&mi, 0, sizeof(mi));
    mi.fd = oi.fd;
    mi.size = aligned_sz;
    mi.type = (uint32_t)XRING_NPU_HPC_MEM_BUF_OCM;
    mi.idr = sess->heap_idr;
    mi.vip.flag = 1u;
    mi.vip.prot = (int32_t)iommu_prot;

    rc = sess->ops.ioctl_fn(sess->ops.user_ctx, sess->rpmsg_fd,
                            XRING_NPU_IOC_HDEV_DMA_BUFF_MAP, &mi);
    sess->kernel_if_memmap_shadow++;
    if (rc < 0) {
        /*
         * xring_ocm.c has no OCM_FREE ioctl: if no live OCM maps remain, close
         * ocm_fd (reclaimed on mock/K-6; stock xring_ocm.c:503 is a no-op).
         * Otherwise retain aligned_sz in ocm_used_bytes to stay synchronized.
         */
        if (sess->ocm_live_count == 0u && sess->ocm_fd >= 0) {
            (void)sess->ops.close_fn(sess->ops.user_ctx, sess->ocm_fd);
            sess->ocm_fd = -1;
            sess->ocm_used_bytes = 0u;
        } else {
            sess->ocm_used_bytes += aligned_sz;
        }
        pthread_mutex_unlock(&sess->lock);
        return rc;
    }
    /*
     * P1-16 (B3): Hardware OCM MAP succeeded; register active slot IMMEDIATELY
     * before validating vip_da so rollback UNMAP failure keeps a quarantined slot
     * and never closes ocm_fd prematurely while the mapping remains live in kernel.
     */
    slot_init_empty(&sess->bufs[free_i]);
    sess->bufs[free_i].active = true;
    sess->bufs[free_i].info.handle = alloc_unique_handle_locked(sess);
    sess->bufs[free_i].info.fd = oi.fd;
    sess->bufs[free_i].info.size = aligned_sz;
    sess->bufs[free_i].info.buf_type = (uint32_t)XRING_NPU_HPC_MEM_BUF_OCM;
    sess->bufs[free_i].info.map_flags = XRING_NPU_MAP_FLAG_NPU;
    sess->bufs[free_i].info.iommu_prot = iommu_prot;
    sess->bufs[free_i].info.heap_idr = sess->heap_idr;
    sess->bufs[free_i].info.vip_da = mi.vip.da;
    sess->bufs[free_i].info.vip_sid = mi.vip.sid;
    sess->bufs[free_i].info.vip_ssid = mi.vip.ssid;
    sess->ocm_used_bytes += aligned_sz;
    sess->ocm_live_count++;
    sess->active_buffers++;

    if (mi.vip.da == 0u) {
        int urc = unmap_slot_locked(sess, &sess->bufs[free_i]);
        memset(out_info, 0, sizeof(*out_info));
        if (urc == 0) {
            if (sess->ocm_live_count == 0u && sess->ocm_fd >= 0) {
                (void)sess->ops.close_fn(sess->ops.user_ctx, sess->ocm_fd);
                sess->ocm_fd = -1;
                sess->ocm_used_bytes = 0u;
            }
        } else if (sess->bufs[free_i].active && sess->bufs[free_i].quarantined) {
            *out_info = sess->bufs[free_i].info;
        }
        pthread_mutex_unlock(&sess->lock);
        return -EBADMSG;
    }

    *out_info = sess->bufs[free_i].info;
    pthread_mutex_unlock(&sess->lock);
    return 0;
}

XRING_NPU_API int xring_npu_buf_unmap(struct xring_npu_session *sess,
                                      uint32_t buf_handle)
{
    struct npu_buf_slot *slot;
    int rc;

    if (!sess || buf_handle == 0u)
        return -EINVAL;
    pthread_mutex_lock(&sess->lock);
    slot = find_buf_locked(sess, buf_handle);
    if (!slot) {
        pthread_mutex_unlock(&sess->lock);
        return -ENOENT;
    }
    rc = unmap_slot_locked(sess, slot);
    pthread_mutex_unlock(&sess->lock);
    return rc;
}

XRING_NPU_API int xring_npu_buf_unmap_or_quarantine(struct xring_npu_session *sess,
                                                    uint32_t buf_handle,
                                                    struct xring_npu_dmabuf *opt_owned_dmabuf,
                                                    int32_t *opt_owned_dup_fd)
{
    struct npu_buf_slot *slot;
    int rc = 0;

    if (!sess)
        return -EINVAL;
    pthread_mutex_lock(&sess->lock);
    if (buf_handle != 0u) {
        slot = find_buf_locked(sess, buf_handle);
        if (!slot) {
            rc = -ENOENT;
        } else {
            rc = unmap_slot_locked(sess, slot);
            if (rc != 0) {
                if (slot->quarantined)
                    adopt_quarantined_backing_locked(slot, opt_owned_dmabuf, opt_owned_dup_fd);
                pthread_mutex_unlock(&sess->lock);
                return rc;
            }
        }
    }
    if (opt_owned_dmabuf && opt_owned_dmabuf->fd >= 0) {
        int frc = dmabuf_free_locked(sess, opt_owned_dmabuf);
        if (rc == 0 && frc != 0)
            rc = frc;
    }
    if (opt_owned_dup_fd && *opt_owned_dup_fd >= 0) {
        int crc = (close(*opt_owned_dup_fd) == 0) ? 0 : -errno;
        *opt_owned_dup_fd = -1;
        if (rc == 0 && crc != 0)
            rc = crc;
    }
    pthread_mutex_unlock(&sess->lock);
    return rc;
}

XRING_NPU_API int xring_npu_buf_query(struct xring_npu_session *sess,
                                      uint32_t buf_handle,
                                      struct xring_npu_buf_info *out_info)
{
    struct npu_buf_slot *slot;

    if (!sess || !out_info || buf_handle == 0u)
        return -EINVAL;
    pthread_mutex_lock(&sess->lock);
    slot = find_buf_locked(sess, buf_handle);
    if (!slot) {
        pthread_mutex_unlock(&sess->lock);
        return -ENOENT;
    }
    *out_info = slot->info;
    pthread_mutex_unlock(&sess->lock);
    return 0;
}

XRING_NPU_API int xring_npu_buf_backing_id(struct xring_npu_session *sess,
                                           uint32_t buf_handle,
                                           uint64_t *out_dev,
                                           uint64_t *out_ino)
{
    struct npu_buf_slot *slot;
    int rc = -ENOENT;

    if (out_dev)
        *out_dev = 0u;
    if (out_ino)
        *out_ino = 0u;
    if (!sess || buf_handle == 0u || !out_dev || !out_ino)
        return -EINVAL;
    pthread_mutex_lock(&sess->lock);
    slot = find_buf_locked(sess, buf_handle);
    if (slot && slot->has_backing_id) {
        *out_dev = slot->backing_dev;
        *out_ino = slot->backing_ino;
        rc = 0;
    }
    pthread_mutex_unlock(&sess->lock);
    return rc;
}

XRING_NPU_API int xring_npu_model_load(struct xring_npu_session *sess,
                                       const uint8_t *nbg_buf, size_t nbg_len,
                                       const struct xring_npu_nbg_parse_opts *opts,
                                       uint32_t *out_model_handle,
                                       struct xring_npu_nbg_info *opt_info)
{
    struct xring_npu_nbg_info parsed;
    int free_i = -1;
    uint32_t i;
    int rc;

    if (!sess || !nbg_buf || nbg_len == 0u || !out_model_handle)
        return -EINVAL;
    *out_model_handle = 0u;

    rc = xring_npu_nbg_parse(nbg_buf, nbg_len, opts, &parsed);
    if (rc != 0)
        return rc;

    uint8_t *nbg_copy = (uint8_t *)malloc(nbg_len);
    if (!nbg_copy)
        return -ENOMEM;
    memcpy(nbg_copy, nbg_buf, nbg_len);

    pthread_mutex_lock(&sess->lock);
    if (parsed.vip_sram_size > sess->vip_sram_limit_bytes ||
        sess->vip_sram_used_bytes > sess->vip_sram_limit_bytes - parsed.vip_sram_size) {
        pthread_mutex_unlock(&sess->lock);
        free(nbg_copy);
        return -ENOMEM;
    }
    for (i = 0u; i < XRING_NPU_MAX_MODELS; i++) {
        if (!sess->models[i].active) { free_i = (int)i; break; }
    }
    if (free_i < 0) {
        pthread_mutex_unlock(&sess->lock);
        free(nbg_copy);
        return -ENOSPC;
    }

    rc = ensure_powered_locked(sess);
    if (rc != 0) {
        pthread_mutex_unlock(&sess->lock);
        free(nbg_copy);
        return rc;
    }

    sess->models[free_i].active = true;
    sess->models[free_i].handle = alloc_unique_handle_locked(sess);
    sess->models[free_i].inflight_refs = 0u;
    sess->models[free_i].parse_flags = opts ? opts->flags : 0u;
    sess->models[free_i].nbg_copy = nbg_copy;
    sess->models[free_i].nbg_len = nbg_len;
    sess->models[free_i].info = parsed;
    sess->vip_sram_used_bytes += parsed.vip_sram_size;
    sess->active_models++;

    *out_model_handle = sess->models[free_i].handle;
    if (opt_info)
        *opt_info = parsed;
    pthread_mutex_unlock(&sess->lock);
    return 0;
}

XRING_NPU_API int xring_npu_model_unload(struct xring_npu_session *sess,
                                         uint32_t model_handle)
{
    struct npu_model_slot *m;

    if (!sess || model_handle == 0u)
        return -EINVAL;

    pthread_mutex_lock(&sess->lock);
    m = find_model_locked(sess, model_handle);
    if (!m) {
        pthread_mutex_unlock(&sess->lock);
        return -ENOENT;
    }
    if (m->inflight_refs > 0u) {
        pthread_mutex_unlock(&sess->lock);
        return -EBUSY;
    }
    if (sess->vip_sram_used_bytes >= m->info.vip_sram_size)
        sess->vip_sram_used_bytes -= m->info.vip_sram_size;
    else
        sess->vip_sram_used_bytes = 0u;
    free(m->nbg_copy);
    memset(m, 0, sizeof(*m));
    if (sess->active_models > 0u)
        sess->active_models--;
    if (sess->active_models == 0u && sess->inflight_jobs == 0u)
        sess->idle_since_ms = sess_now_ms(sess);
    pthread_mutex_unlock(&sess->lock);
    return 0;
}

XRING_NPU_API int xring_npu_model_query(struct xring_npu_session *sess,
                                        uint32_t model_handle,
                                        struct xring_npu_nbg_info *out_info)
{
    struct npu_model_slot *m;

    if (!sess || !out_info || model_handle == 0u)
        return -EINVAL;
    pthread_mutex_lock(&sess->lock);
    m = find_model_locked(sess, model_handle);
    if (!m) {
        pthread_mutex_unlock(&sess->lock);
        return -ENOENT;
    }
    *out_info = m->info;
    pthread_mutex_unlock(&sess->lock);
    return 0;
}

static int job_submit_locked(struct xring_npu_session *sess,
                             const struct xring_npu_submit_req *req,
                             uint32_t *out_job_id)
{
    struct npu_model_slot *m;
    struct npu_buf_slot *in_slots[XRING_NPU_MAX_BIND_TENSORS];
    struct npu_buf_slot *out_slots[XRING_NPU_MAX_BIND_TENSORS];
    uint64_t total_in = 0u;
    uint64_t total_out = 0u;
    int free_i = -1;
    uint32_t i, j;
    int rc;

    memset(in_slots, 0, sizeof(in_slots));
    memset(out_slots, 0, sizeof(out_slots));

    if (sess->closing)
        return -ENODEV;
    if (sess->tainted)
        return session_taint_error_locked(sess);

    m = find_model_locked(sess, req->model_handle);
    if (!m)
        return -ENOENT;
    if (req->num_inputs != m->info.input_count || req->num_outputs != m->info.output_count)
        return -EINVAL;

    for (i = 0u; i < req->num_inputs; i++) {
        uint64_t end;
        struct npu_buf_slot *b = find_buf_locked(sess, req->inputs[i].buf_handle);
        if (!b || b->quarantined)
            return b ? ((b->unmap_err < 0) ? b->unmap_err : -EIO) : -ENOENT;
        if ((b->info.iommu_prot & XRING_NPU_IOMMU_READ) == 0u)
            return -EACCES;
        if (req->inputs[i].length == 0u ||
            (uint64_t)req->inputs[i].length < m->info.inputs[i].byte_size)
            return -EINVAL;
        end = (uint64_t)req->inputs[i].offset + (uint64_t)req->inputs[i].length;
        if (end > UINT32_MAX)
            return -EOVERFLOW;
        if (end > (uint64_t)b->info.size)
            return -EINVAL;
        total_in += req->inputs[i].length;
        in_slots[i] = b;
    }

    for (i = 0u; i < req->num_outputs; i++) {
        uint64_t end;
        struct npu_buf_slot *b = find_buf_locked(sess, req->outputs[i].buf_handle);
        if (!b || b->quarantined)
            return b ? ((b->unmap_err < 0) ? b->unmap_err : -EIO) : -ENOENT;
        if ((b->info.iommu_prot & XRING_NPU_IOMMU_WRITE) == 0u)
            return -EACCES;
        if (req->outputs[i].length == 0u ||
            (uint64_t)req->outputs[i].length < m->info.outputs[i].byte_size)
            return -EINVAL;
        end = (uint64_t)req->outputs[i].offset + (uint64_t)req->outputs[i].length;
        if (end > UINT32_MAX)
            return -EOVERFLOW;
        if (end > (uint64_t)b->info.size)
            return -EINVAL;
        total_out += req->outputs[i].length;
        out_slots[i] = b;
    }

    /* Reject same-command W/W overlapping output buffers (R/R input sharing is allowed). */
    for (i = 0u; i < req->num_outputs; i++) {
        for (j = i + 1u; j < req->num_outputs; j++) {
            if (bindings_overlap(out_slots[i], &req->outputs[i],
                                 out_slots[j], &req->outputs[j])) {
                sess->jobs_rejected_overlap++;
                return -EADDRINUSE;
            }
        }
    }

    /* Reject same-command R/W overlapping input/output buffers. */
    for (i = 0u; i < req->num_inputs; i++) {
        for (j = 0u; j < req->num_outputs; j++) {
            if (bindings_overlap(in_slots[i], &req->inputs[i],
                                 out_slots[j], &req->outputs[j])) {
                sess->jobs_rejected_overlap++;
                return -EADDRINUSE;
            }
        }
    }

    for (i = 0u; i < XRING_NPU_MAX_JOBS; i++) {
        if (!sess->jobs[i].active) { free_i = (int)i; break; }
    }
    if (free_i < 0)
        return -ENOSPC;

    rc = ensure_powered_locked(sess);
    if (rc != 0)
        return rc;

    memset(&sess->jobs[free_i], 0, sizeof(sess->jobs[free_i]));
    sess->jobs[free_i].active = true;
    sess->jobs[free_i].info.job_id = alloc_unique_handle_locked(sess);
    sess->jobs[free_i].info.model_handle = req->model_handle;
    sess->jobs[free_i].info.state = XRING_NPU_JOB_QUEUED;
    sess->jobs[free_i].info.num_inputs = req->num_inputs;
    sess->jobs[free_i].info.num_outputs = req->num_outputs;
    sess->jobs[free_i].info.total_in_bytes = total_in;
    sess->jobs[free_i].info.total_out_bytes = total_out;
    sess->jobs[free_i].info.submit_ms = sess_now_ms(sess);
    sess->jobs[free_i].perf_level = req->perf_level;
    sess->jobs[free_i].priority = req->priority;
    memcpy(sess->jobs[free_i].inputs, req->inputs,
           (size_t)req->num_inputs * sizeof(struct xring_npu_tensor_binding));
    memcpy(sess->jobs[free_i].outputs, req->outputs,
           (size_t)req->num_outputs * sizeof(struct xring_npu_tensor_binding));

    m->inflight_refs++;
    for (i = 0u; i < req->num_inputs; i++)
        in_slots[i]->info.refcount++;
    for (i = 0u; i < req->num_outputs; i++)
        out_slots[i]->info.refcount++;
    sess->inflight_jobs++;

    *out_job_id = sess->jobs[free_i].info.job_id;
    return 0;
}

/* ---------------- Real 4-phase RPMSG transaction & state machine (caller holds sess->lock) ---------------- */

struct rpmsg_4phase_params {
    uint32_t ntd_mcu_va;
    uint32_t ntd_len;
    int32_t  mcu_sid;
    int32_t  mcu_ssid;
    int32_t  npu_sid;
    int32_t  npu_ssid;
    uint32_t ddr_freq;
    uint32_t npu_freq;
    uint32_t frame_num;
    uint32_t trigger_vtd_num;
    uint32_t vtd_ids[XRING_NPU_RPMSG_LAUNCH_MAX_VTD_IDS];
    uint32_t patch_io_flag;
    uint32_t vtd_patchio_va;
    uint32_t vtd_patchio_len;
    uint32_t meta;
    uint32_t rotation;
};

struct rpmsg_4phase_out {
    uint32_t stream_id;
    uint32_t task_id;
    uint32_t launch_msg_id;
    int32_t  fw_status;
    int32_t  cancel_err;
    uint64_t ts_recv;
    uint64_t ts_fw;
    uint64_t ts_hw;
    uint64_t hw_time_us;
};

static uint32_t rpmsg_alloc_msg_id(struct xring_npu_session *s)
{
    for (;;) {
        uint32_t mid = (uint32_t)atomic_fetch_add(&s->next_msg_id, 1u) + 1u;
        if (mid != 0u && mid != XRING_NPU_IPC_CMD_CANCEL_MSGID)
            return mid;
    }
}

static int rpmsg_transact_unlocked(struct xring_npu_session *s, int fd,
                                   const void *tx_buf, size_t tx_len,
                                   void *rx_buf, size_t rx_expected_len,
                                   struct xring_npu_rpmsg_rsp_hdr *out_rsp)
{
    struct xring_npu_rpmsg_hdr tx_hdr;
    struct xring_npu_rpmsg_rsp_hdr rsp;
    uint8_t rx_frame[XRING_NPU_RPMSG_MAX_FRAME_BYTES];
    size_t read_cap;
    int64_t wn, rn;

    if (out_rsp)
        memset(out_rsp, 0, sizeof(*out_rsp));
    if (fd < 0 || !tx_buf || !rx_buf ||
        tx_len < sizeof(struct xring_npu_rpmsg_hdr) ||
        rx_expected_len < sizeof(struct xring_npu_rpmsg_rsp_hdr))
        return -EINVAL;
    if (tx_len > XRING_NPU_RPMSG_MAX_FRAME_BYTES ||
        rx_expected_len > sizeof(rx_frame))
        return -EMSGSIZE;

    memcpy(&tx_hdr, tx_buf, sizeof(tx_hdr));
    wn = s->ops.write_fn(s->ops.user_ctx, fd, tx_buf, tx_len);
    if (wn != (int64_t)tx_len)
        return (wn < 0) ? (int)wn : -EIO;

    /* Live NuttX MCU firmware returns fixed 128 B RPMSG frames; read >= 128 B. */
    read_cap = (rx_expected_len > XRING_NPU_RPMSG_SILICON_RX_BYTES)
                   ? rx_expected_len
                   : XRING_NPU_RPMSG_SILICON_RX_BYTES;
    memset(rx_frame, 0, read_cap);
    memset(rx_buf, 0, rx_expected_len);
    rn = s->ops.read_fn(s->ops.user_ctx, fd, rx_frame, read_cap);
    if (rn < 0)
        return (int)rn;
    if ((size_t)rn < sizeof(struct xring_npu_rpmsg_rsp_hdr))
        return -EBADMSG;

    memcpy(&rsp, rx_frame, sizeof(rsp));
    if (rsp.header.process_id != tx_hdr.process_id ||
        rsp.header.thread_id != tx_hdr.thread_id ||
        rsp.header.cmd != tx_hdr.cmd ||
        rsp.header.msg_id != tx_hdr.msg_id)
        return -EBADMSG;

    if (out_rsp)
        *out_rsp = rsp;
    if (rsp.status != 0)
        return -EIO;
    if ((size_t)rn < rx_expected_len)
        return -EBADMSG;
    memcpy(rx_buf, rx_frame, rx_expected_len);
    return 0;
}

static int rpmsg_transact_ctrl_unlocked(struct xring_npu_session *s, int ctrl_fd,
                                        const void *tx_buf, size_t tx_len,
                                        void *rx_buf, size_t rx_expected_len,
                                        struct xring_npu_rpmsg_rsp_hdr *out_rsp)
{
    int rc;

    pthread_mutex_lock(&s->ctrl_io_lock);
    rc = rpmsg_transact_unlocked(s, ctrl_fd, tx_buf, tx_len,
                                 rx_buf, rx_expected_len, out_rsp);
    pthread_mutex_unlock(&s->ctrl_io_lock);
    return rc;
}

static int rpmsg_open_stream_unlocked(struct xring_npu_session *s, int *out_fd)
{
    char p[XRING_NPU_PATH_MAX + 64u];
    uint32_t attempt;
    int rc;

    *out_fd = -1;
    rc = fmt_dev_path(s, "hpc-rpmsg", p, sizeof(p));
    if (rc != 0)
        return rc;

    rc = -ENODEV;
    for (attempt = 0u; attempt <= s->rpmsg_retry_max; attempt++) {
        int fd = s->ops.open_fn(s->ops.user_ctx, p, O_RDWR);
        if (fd >= 0) {
            *out_fd = fd;
            return 0;
        }
        rc = fd;
        if (fd != -ENODEV && fd != -EAGAIN)
            break;
        if (attempt < s->rpmsg_retry_max) {
            atomic_fetch_add(&s->rpmsg_retry_count, 1u);
            if (s->ops.sleep_us_fn && s->rpmsg_retry_delay_us > 0u)
                s->ops.sleep_us_fn(s->ops.user_ctx, s->rpmsg_retry_delay_us);
        }
    }
    return rc;
}

static void rpmsg_close_stream_unlocked(struct xring_npu_session *s, int *stream_fd)
{
    if (!stream_fd || *stream_fd < 0)
        return;
    (void)s->ops.ioctl_fn(s->ops.user_ctx, *stream_fd,
                          XRING_NPU_IOC_HDEV_RPMSG_FD_CLOSE, NULL);
    (void)s->ops.close_fn(s->ops.user_ctx, *stream_fd);
    *stream_fd = -1;
}

static int rpmsg_send_cancel_task_unlocked(struct xring_npu_session *s,
                                           int ctrl_fd,
                                           uint32_t task_id,
                                           int32_t *opt_fw_status)
{
    struct xring_npu_rpmsg_cancel_task_req creq;
    struct xring_npu_rpmsg_rsp_hdr crsp;
    struct xring_npu_rpmsg_rsp_hdr crsp_hdr;
    uint32_t pid = (uint32_t)getpid();
    uint32_t tid = current_tid_u32();
    uint32_t mid = rpmsg_alloc_msg_id(s);
    int rc;

    memset(&creq, 0, sizeof(creq));
    xring_npu_rpmsg_hdr_init(&creq.header, pid, tid,
                             XRING_NPU_RPMSG_CMD_CANCEL_TASK, mid);
    creq.task_id = task_id;
    rc = rpmsg_transact_ctrl_unlocked(s, ctrl_fd, &creq, sizeof(creq),
                                      &crsp, sizeof(crsp), &crsp_hdr);
    if (opt_fw_status && crsp_hdr.status != 0)
        *opt_fw_status = crsp_hdr.status;
    return rc;
}

/*
 * P1-18: Execute full 4-phase RPMSG lifecycle WITHOUT holding sess->lock so
 * concurrent task-level cancellation (xring_npu_job_cancel) never deadlocks
 * against an in-flight blocking LAUNCH_TASK. Caller MUST hold an active_hw_ops
 * pin and MUST NOT hold sess->lock.
 */
static int rpmsg_exec_4phase_unlocked(struct xring_npu_session *s,
                                      int ctrl_fd,
                                      const struct rpmsg_4phase_params *params,
                                      uint32_t opt_job_id,
                                      struct rpmsg_4phase_out *out)
{
    uint32_t pid = (uint32_t)getpid();
    uint32_t tid = current_tid_u32();
    int stream_fd = -1;
    uint32_t stream_id = 0u;
    uint32_t task_id = 0u;
    bool stream_created = false;
    bool task_submitted = false;
    struct xring_npu_rpmsg_rsp_hdr rsp_hdr;
    int rc = 0;

    memset(out, 0, sizeof(*out));
    if (ctrl_fd < 0)
        return -ENODEV;
    if (!params || params->ntd_mcu_va == 0u ||
        params->ntd_len < sizeof(struct xring_npu_ntd_wire_hdr) ||
        (params->ntd_len & (XRING_NPU_PAGE_SIZE - 1u)) != 0u)
        return -EINVAL;
    if (params->patch_io_flag != 0u &&
        (params->vtd_patchio_va == 0u ||
         params->vtd_patchio_len < 8u ||
         (params->vtd_patchio_len & (XRING_NPU_PAGE_SIZE - 1u)) != 0u))
        return -EINVAL;

    if (opt_job_id != 0u) {
        bool cancelled = false;
        pthread_mutex_lock(&s->lock);
        {
            struct npu_job_slot *j = find_job_locked(s, opt_job_id);
            if (j && j->cancel_state != XRING_NPU_CANCEL_NONE)
                cancelled = true;
        }
        pthread_mutex_unlock(&s->lock);
        if (cancelled)
            return -ECANCELED;
    }

    /* Phase 0: open dedicated per-stream /dev/hpc-rpmsg fd. */
    rc = rpmsg_open_stream_unlocked(s, &stream_fd);
    if (rc != 0)
        return rc;

    /* Phase 1: CREATE_STREAM (0x12, TX 24 B -> RX 48 B) on stream_fd. */
    {
        struct xring_npu_rpmsg_create_stream_req req;
        struct xring_npu_rpmsg_create_stream_rsp rsp;
        uint32_t mid = rpmsg_alloc_msg_id(s);

        memset(&req, 0, sizeof(req));
        xring_npu_rpmsg_hdr_init(&req.header, pid, tid,
                                 XRING_NPU_RPMSG_CMD_CREATE_STREAM, mid);
        req.stream_cfg0 = 0u;
        req.rsv0 = 0u;
        rc = rpmsg_transact_unlocked(s, stream_fd, &req, sizeof(req),
                                     &rsp, sizeof(rsp), &rsp_hdr);
        if (rc != 0) {
            out->fw_status = rsp_hdr.status;
            goto cleanup;
        }
        /* stream_id == 0 is a valid firmware pool index; track via stream_created. */
        stream_id = rsp.stream_id;
        stream_created = true;
        out->stream_id = stream_id;
    }

    if (opt_job_id != 0u) {
        bool cancelled = false;
        pthread_mutex_lock(&s->lock);
        {
            struct npu_job_slot *j = find_job_locked(s, opt_job_id);
            if (j && j->cancel_state != XRING_NPU_CANCEL_NONE)
                cancelled = true;
        }
        pthread_mutex_unlock(&s->lock);
        if (cancelled) {
            rc = -ECANCELED;
            goto cleanup;
        }
    }

    /* Phase 2: SUBMIT_TASK (0x04, TX 48 B -> RX 48 B) on control fd. */
    {
        struct xring_npu_rpmsg_submit_task_req req;
        struct xring_npu_rpmsg_submit_task_rsp rsp;
        uint32_t mid = rpmsg_alloc_msg_id(s);

        memset(&req, 0, sizeof(req));
        xring_npu_rpmsg_hdr_init(&req.header, pid, tid,
                                 XRING_NPU_RPMSG_CMD_SUBMIT_TASK, mid);
        req.ntd_mcu_va = params->ntd_mcu_va;
        req.ntd_len = params->ntd_len;
        req.mcu_sid = params->mcu_sid;
        req.mcu_ssid = params->mcu_ssid;
        req.npu_sid = params->npu_sid;
        req.npu_ssid = params->npu_ssid;
        req.ddr_freq = params->ddr_freq;
        req.npu_freq = params->npu_freq;
        rc = rpmsg_transact_ctrl_unlocked(s, ctrl_fd, &req, sizeof(req),
                                          &rsp, sizeof(rsp), &rsp_hdr);
        if (rc != 0) {
            out->fw_status = rsp_hdr.status;
            goto cleanup;
        }
        /* task_id == 0 is a valid firmware pool index; track via task_submitted. */
        task_id = rsp.task_id;
        task_submitted = true;
        out->task_id = task_id;
    }

    if (opt_job_id != 0u) {
        bool cancelled = false;
        pthread_mutex_lock(&s->lock);
        {
            struct npu_job_slot *j = find_job_locked(s, opt_job_id);
            if (j) {
                j->hw_stream_id = stream_id;
                j->hw_task_id = task_id;
                j->hw_submitted = true;
                cancelled = (j->cancel_state != XRING_NPU_CANCEL_NONE);
            }
        }
        pthread_mutex_unlock(&s->lock);
        if (cancelled) {
            rc = -ECANCELED;
            goto cleanup;
        }
    }

    /* Phase 3: LAUNCH_TASK (0x05, TX 156 B -> RX 44 B) on stream_fd (unlocked). */
    {
        struct xring_npu_rpmsg_launch_task_req req;
        struct xring_npu_rpmsg_rsp_hdr rsp;
        uint32_t mid = rpmsg_alloc_msg_id(s);

        memset(&req, 0, sizeof(req));
        xring_npu_rpmsg_hdr_init(&req.header, pid, tid,
                                 XRING_NPU_RPMSG_CMD_LAUNCH_TASK, mid);
        req.stream_id = stream_id;
        req.task_id = task_id;
        req.frame_num = (params->frame_num != 0u) ? params->frame_num : 1u;
        req.trigger_vtd_num = (params->trigger_vtd_num != 0u) ? params->trigger_vtd_num : 1u;
        memcpy(req.vtd_ids, params->vtd_ids, sizeof(req.vtd_ids));
        req.patch_io_flag = params->patch_io_flag;
        req.vtd_patchio_va = params->vtd_patchio_va;
        req.vtd_patchio_len = params->vtd_patchio_len;
        req.meta = params->meta;
        req.rotation = params->rotation;
        req.ddr_freq = params->ddr_freq;
        req.npu_freq = params->npu_freq;
        out->launch_msg_id = mid;

        rc = rpmsg_transact_unlocked(s, stream_fd, &req, sizeof(req),
                                     &rsp, sizeof(rsp), &rsp_hdr);
        out->fw_status = rsp_hdr.status;
        out->ts_recv = xring_npu_rpmsg_rsp_ts_recv(&rsp_hdr);
        out->ts_fw = xring_npu_rpmsg_rsp_ts_fw(&rsp_hdr);
        out->ts_hw = xring_npu_rpmsg_rsp_ts_hw(&rsp_hdr);
        out->hw_time_us = calc_hw_time_us(out->ts_recv, out->ts_fw, out->ts_hw);
    }

    if (opt_job_id != 0u) {
        pthread_mutex_lock(&s->lock);
        {
            struct npu_job_slot *j = find_job_locked(s, opt_job_id);
            if (j && j->cancel_state != XRING_NPU_CANCEL_NONE && rc == 0)
                rc = (j->cancel_state == XRING_NPU_CANCEL_FAILED_RETRYABLE && j->cancel_err != 0)
                         ? j->cancel_err : -ECANCELED;
        }
        pthread_mutex_unlock(&s->lock);
    }

cleanup:
    /*
     * Phase 4a: CANCEL_TASK (0x15, TX 20 B -> RX 44 B) on control fd.
     * P1-18 (B4): explicit cancel state machine; NEVER drop CANCEL_TASK errors
     * behind -ECANCELED and NEVER clear hw_submitted unless CANCEL_TASK succeeded.
     */
    if (task_submitted) {
        bool need_cancel = true;
        bool was_user_cancel = false;
        if (opt_job_id != 0u) {
            pthread_mutex_lock(&s->lock);
            {
                struct npu_job_slot *j = find_job_locked(s, opt_job_id);
                if (j) {
                    was_user_cancel = (j->cancel_state != XRING_NPU_CANCEL_NONE);
                    if (j->cancel_state == XRING_NPU_CANCEL_CONFIRMED ||
                        j->cancel_state == XRING_NPU_CANCEL_SENDING ||
                        j->hw_cancel_busy) {
                        need_cancel = false;
                    } else {
                        j->hw_cancel_busy = true;
                        if (was_user_cancel)
                            j->cancel_state = XRING_NPU_CANCEL_SENDING;
                    }
                }
            }
            pthread_mutex_unlock(&s->lock);
        }
        if (need_cancel) {
            int32_t c_fw = 0;
            int crc = rpmsg_send_cancel_task_unlocked(s, ctrl_fd, task_id, &c_fw);
            if (opt_job_id != 0u) {
                pthread_mutex_lock(&s->lock);
                {
                    struct npu_job_slot *j = find_job_locked(s, opt_job_id);
                    if (j) {
                        j->hw_cancel_busy = false;
                        if (crc == 0) {
                            j->hw_submitted = false;
                            if (was_user_cancel || j->cancel_state == XRING_NPU_CANCEL_SENDING) {
                                j->cancel_state = XRING_NPU_CANCEL_CONFIRMED;
                                j->cancel_err = 0;
                            }
                        } else {
                            /* Retain hw_submitted=true and mark retryable on hardware cancel failure! */
                            j->cancel_state = XRING_NPU_CANCEL_FAILED_RETRYABLE;
                            j->cancel_err = crc;
                        }
                    }
                }
                pthread_mutex_unlock(&s->lock);
            }
            if (crc != 0) {
                out->cancel_err = crc;
                if (rc == 0 || rc == -ECANCELED) {
                    rc = crc;
                    if (c_fw != 0)
                        out->fw_status = c_fw;
                }
            }
        } else if (opt_job_id != 0u) {
            pthread_mutex_lock(&s->lock);
            {
                struct npu_job_slot *j = find_job_locked(s, opt_job_id);
                if (j && j->cancel_state == XRING_NPU_CANCEL_CONFIRMED)
                    j->hw_submitted = false;
            }
            pthread_mutex_unlock(&s->lock);
        }
    }

    /* Phase 4b: EXIT_STREAM (0x14, TX 20 B -> RX 44 B) on stream_fd. */
    if (stream_created) {
        struct xring_npu_rpmsg_exit_stream_req ereq;
        struct xring_npu_rpmsg_rsp_hdr ersp;
        struct xring_npu_rpmsg_rsp_hdr ersp_hdr;
        uint32_t mid = rpmsg_alloc_msg_id(s);
        int erc;

        memset(&ereq, 0, sizeof(ereq));
        xring_npu_rpmsg_hdr_init(&ereq.header, pid, tid,
                                 XRING_NPU_RPMSG_CMD_EXIT_STREAM, mid);
        ereq.stream_id = stream_id;
        erc = rpmsg_transact_unlocked(s, stream_fd, &ereq, sizeof(ereq),
                                      &ersp, sizeof(ersp), &ersp_hdr);
        if (rc == 0 && erc != 0) {
            rc = erc;
            if (ersp_hdr.status != 0)
                out->fw_status = ersp_hdr.status;
        }
    }

    /* Always close per-stream /dev/hpc-rpmsg fd (zero fd leak on error or success). */
    rpmsg_close_stream_unlocked(s, &stream_fd);
    return rc;
}

static int dmabuf_sync_locked(struct xring_npu_session *sess,
                              int32_t dmabuf_fd,
                              uint32_t sync_flags);

static int exec_linked_nbg_mapped_locked(struct xring_npu_session *sess,
                                         const uint8_t *nbg_buf,
                                         size_t nbg_len,
                                         const struct xring_npu_vip_link_opts *link_opts,
                                         uint32_t priority,
                                         uint32_t ddr_freq,
                                         uint32_t num_inputs,
                                         const uint32_t *in_vip_das,
                                         uint32_t num_outputs,
                                         const uint32_t *out_vip_das,
                                         uint32_t opt_job_id,
                                         struct rpmsg_4phase_out *out_r4);

static int job_execute_one_locked(struct xring_npu_session *sess,
                                  uint32_t job_id,
                                  struct xring_npu_job_info *opt_info)
{
    struct npu_job_slot *j;
    struct npu_model_slot *m;
    struct xring_npu_vip_hw_cfg hw_cfg;
    struct xring_npu_vip_mem_sizes sizes;
    struct xring_npu_vip_link_opts lopts;
    struct rpmsg_4phase_out r4;
    uint32_t in_vip_das[XRING_NPU_NBG_MAX_TENSORS];
    uint32_t out_vip_das[XRING_NPU_NBG_MAX_TENSORS];
    int32_t out_fds[XRING_NPU_NBG_MAX_TENSORS];
    uint32_t out_fd_cnt = 0u;
    uint32_t i, k;
    int32_t cleanup_err = 0;
    int rc = 0;

    memset(&r4, 0, sizeof(r4));
    memset(in_vip_das, 0, sizeof(in_vip_das));
    memset(out_vip_das, 0, sizeof(out_vip_das));

    j = find_job_locked(sess, job_id);
    if (!j)
        return -ENOENT;
    if (j->info.state != XRING_NPU_JOB_QUEUED) {
        enum xring_npu_job_state st = j->info.state;
        if (opt_info)
            *opt_info = j->info;
        return (st == XRING_NPU_JOB_RUNNING) ? -EBUSY : -EALREADY;
    }

    if (!sess->powered_on || sess->rpmsg_fd < 0) {
        j->info.state = XRING_NPU_JOB_FAILED;
        j->info.status_err = -ENODEV;
        j->info.complete_ms = sess_now_ms(sess);
        release_job_refs_locked(sess, j);
        if (opt_info)
            *opt_info = j->info;
        return -ENODEV;
    }

    j->info.state = XRING_NPU_JOB_RUNNING;

    /*
     * Real task-descriptor contract (ALL-P0-17):
     * NEVER submit an input/output tensor MCU IOVA or fixed base address as an NTD.
     * Require an executable VPMN .nb capable of independent VIP9000 linking + real
     * NTD/VTD/PatchIO DMA-BUF construction, and Fail-Closed with -ENOTSUP otherwise.
     */
    m = find_model_locked(sess, j->info.model_handle);
    if (!m || !m->nbg_copy || m->nbg_len == 0u) {
        rc = -ENOTSUP;
        goto fail_locked;
    }
    if (j->info.num_inputs > XRING_NPU_NBG_MAX_TENSORS ||
        j->info.num_outputs > XRING_NPU_NBG_MAX_TENSORS) {
        rc = -ENOTSUP;
        goto fail_locked;
    }

    memset(&lopts, 0, sizeof(lopts));
    xring_npu_vip_hw_cfg_o1_default(&hw_cfg);
    lopts.hw_cfg = &hw_cfg;
    if ((m->parse_flags & XRING_NPU_NBG_F_ALLOW_ANY_TARGET) != 0u)
        lopts.flags |= XRING_NPU_VIP_LINK_F_ALLOW_ANY_TGT;

    rc = xring_npu_vip_calc_sizes(m->nbg_copy, m->nbg_len, &hw_cfg, lopts.flags, NULL, &sizes);
    if (rc != 0)
        goto fail_locked;

    for (i = 0u; i < j->info.num_inputs; i++) {
        struct npu_buf_slot *b = find_buf_locked(sess, j->inputs[i].buf_handle);
        uint64_t da64;
        if (!b || b->info.buf_type != XRING_NPU_HPC_MEM_BUF_DMA || b->info.vip_da == 0u) {
            rc = -ENOTSUP;
            goto fail_locked;
        }
        /* Reject synthetic raw fds with no backing identity before submitting RPMSG. */
        if (sess->ops.backing_id_fn != NULL && !b->has_backing_id) {
            rc = -EBADF;
            goto fail_locked;
        }
        da64 = (uint64_t)b->info.vip_da + (uint64_t)j->inputs[i].offset;
        if (da64 > UINT32_MAX) {
            rc = -EOVERFLOW;
            goto fail_locked;
        }
        if ((da64 & 63u) != 0u) {
            rc = -ENOTSUP;
            goto fail_locked;
        }
        in_vip_das[i] = (uint32_t)da64;
    }

    for (i = 0u; i < j->info.num_outputs; i++) {
        struct npu_buf_slot *b = find_buf_locked(sess, j->outputs[i].buf_handle);
        uint64_t da64;
        bool dup = false;
        if (!b || b->info.buf_type != XRING_NPU_HPC_MEM_BUF_DMA || b->info.vip_da == 0u) {
            rc = -ENOTSUP;
            goto fail_locked;
        }
        if (sess->ops.backing_id_fn != NULL && !b->has_backing_id) {
            rc = -EBADF;
            goto fail_locked;
        }
        da64 = (uint64_t)b->info.vip_da + (uint64_t)j->outputs[i].offset;
        if (da64 > UINT32_MAX) {
            rc = -EOVERFLOW;
            goto fail_locked;
        }
        if ((da64 & 63u) != 0u) {
            rc = -ENOTSUP;
            goto fail_locked;
        }
        out_vip_das[i] = (uint32_t)da64;
        for (k = 0u; k < out_fd_cnt; k++) {
            if (out_fds[k] == b->info.fd) { dup = true; break; }
        }
        if (!dup)
            out_fds[out_fd_cnt++] = b->info.fd;
    }

    /*
     * P1-14 (B1): Caller / adapter strictly owns paired DMA_BUF_SYNC_START|WRITE ->
     * CPU write -> DMA_BUF_SYNC_END|WRITE for input tensors. NEVER emit an unpaired
     * WRITE END here on caller input fds; runtime only pairs WRITE START/END on its
     * own internal PatchIO/NTD/role DMA-BUFs.
     */
    if (j->perf_level != XRING_NPU_PERF_IDLE) {
        rc = apply_freq_locked(sess, xring_npu_perf_level_to_hz(j->perf_level));
        if (rc != 0)
            goto fail_locked;
    }
    j->info.voted_freq_hz = sess->voted_freq_hz;

    rc = exec_linked_nbg_mapped_locked(sess, m->nbg_copy, m->nbg_len, &lopts,
                                       j->priority, 0u,
                                       j->info.num_inputs, in_vip_das,
                                       j->info.num_outputs, out_vip_das,
                                       job_id,
                                       &r4);
    j = find_job_locked(sess, job_id);
    if (!j)
        return (rc != 0) ? rc : -ENOENT;
    if (j->cancel_state == XRING_NPU_CANCEL_FAILED_RETRYABLE) {
        if (rc == 0 || rc == -ECANCELED)
            rc = (j->cancel_err != 0) ? j->cancel_err : -EIO;
    } else if (rc == 0 && j->cancel_state != XRING_NPU_CANCEL_NONE) {
        rc = -ECANCELED;
    }
    if (rc == 0) {
        /*
         * P1-15 (B2): Complete the FULL output synchronization cycle (READ START +
         * READ END on EVERY output fd) BEFORE publishing XRING_NPU_JOB_COMPLETED or
         * incrementing jobs_completed. Preserve first error and NEVER discard rollback
         * or secondary READ END errors.
         */
        uint32_t read_started = 0u;
        for (k = 0u; k < out_fd_cnt; k++) {
            int src = dmabuf_sync_locked(sess, out_fds[k],
                                         XRING_NPU_DMA_BUF_SYNC_START | XRING_NPU_DMA_BUF_SYNC_READ);
            if (src != 0) {
                rc = src;
                break;
            }
            read_started++;
        }
        if (rc != 0) {
            for (k = 0u; k < read_started; k++) {
                int rb_rc = dmabuf_sync_locked(sess, out_fds[k],
                                               XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_READ);
                if (rb_rc != 0) {
                    sess->sync_rollback_errors++;
                    sess->last_sync_rollback_err = rb_rc;
                    if (cleanup_err == 0)
                        cleanup_err = rb_rc;
                }
            }
        } else {
            for (k = 0u; k < read_started; k++) {
                int erc = dmabuf_sync_locked(sess, out_fds[k],
                                             XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_READ);
                if (erc != 0) {
                    if (rc == 0) {
                        rc = erc;
                    } else {
                        sess->sync_rollback_errors++;
                        sess->last_sync_rollback_err = erc;
                        if (cleanup_err == 0)
                            cleanup_err = erc;
                    }
                }
            }
        }
    }

fail_locked:
    j->info.rpmsg_msg_id = r4.launch_msg_id;
    j->info.stream_id = r4.stream_id;
    j->info.task_id = r4.task_id;
    j->info.fw_status = r4.fw_status;
    j->info.ts_recv = r4.ts_recv;
    j->info.ts_fw = r4.ts_fw;
    j->info.ts_hw = r4.ts_hw;
    j->info.hw_time_us = r4.hw_time_us;
    j->info.complete_ms = sess_now_ms(sess);
    j->info.status_err = rc;
    j->info.cancel_state = j->cancel_state;
    j->info.cancel_err = j->cancel_err;
    j->info.cleanup_err = cleanup_err;
    j->info.hw_submitted = j->hw_submitted;
    if (rc == 0) {
        j->info.state = XRING_NPU_JOB_COMPLETED;
        sess->jobs_completed++;
    } else if (j->cancel_state == XRING_NPU_CANCEL_FAILED_RETRYABLE) {
        /* Hardware CANCEL_TASK failed: expose FAILED + retryable cancel state, NEVER mask as CANCELLED. */
        j->info.state = XRING_NPU_JOB_FAILED;
    } else if (rc == -ECANCELED || j->cancel_state != XRING_NPU_CANCEL_NONE) {
        j->info.state = XRING_NPU_JOB_CANCELLED;
        if (j->info.status_err == 0)
            j->info.status_err = -ECANCELED;
        sess->jobs_cancelled++;
    } else {
        j->info.state = XRING_NPU_JOB_FAILED;
    }
    release_job_refs_locked(sess, j);

    if (opt_info)
        *opt_info = j->info;
    return rc;
}

static int job_reap_locked(struct xring_npu_session *sess, uint32_t job_id)
{
    struct npu_job_slot *j = find_job_locked(sess, job_id);

    if (!j)
        return -ENOENT;
    if (j->info.state == XRING_NPU_JOB_QUEUED || j->info.state == XRING_NPU_JOB_RUNNING)
        return -EBUSY;
    memset(j, 0, sizeof(*j));
    return 0;
}

XRING_NPU_API int xring_npu_job_submit(struct xring_npu_session *sess,
                                       const struct xring_npu_submit_req *req,
                                       uint32_t *out_job_id)
{
    int rc;

    if (!sess || !req || !out_job_id)
        return -EINVAL;
    *out_job_id = 0u;

    if ((uint32_t)req->perf_level > (uint32_t)XRING_NPU_PERF_MAX || req->priority > 3u)
        return -EINVAL;
    if (req->num_inputs == 0u || req->num_inputs > XRING_NPU_MAX_BIND_TENSORS || !req->inputs)
        return -EINVAL;
    if (req->num_outputs == 0u || req->num_outputs > XRING_NPU_MAX_BIND_TENSORS || !req->outputs)
        return -EINVAL;

    pthread_mutex_lock(&sess->lock);
    rc = job_submit_locked(sess, req, out_job_id);
    pthread_mutex_unlock(&sess->lock);
    return rc;
}

XRING_NPU_API int xring_npu_job_execute_one(struct xring_npu_session *sess,
                                            uint32_t job_id,
                                            struct xring_npu_job_info *opt_info)
{
    int rc;

    if (opt_info)
        memset(opt_info, 0, sizeof(*opt_info));
    if (!sess || job_id == 0u)
        return -EINVAL;

    pthread_mutex_lock(&sess->lock);
    rc = job_execute_one_locked(sess, job_id, opt_info);
    pthread_mutex_unlock(&sess->lock);
    return rc;
}

XRING_NPU_API int xring_npu_job_cancel(struct xring_npu_session *sess,
                                       uint32_t job_id)
{
    struct npu_job_slot *j;
    bool send_hw_cancel = false;
    uint32_t tid_cancel = 0u;
    int ctrl_fd = -1;
    int rc = 0;

    if (!sess || job_id == 0u)
        return -EINVAL;

    pthread_mutex_lock(&sess->lock);
    j = find_job_locked(sess, job_id);
    if (!j) {
        pthread_mutex_unlock(&sess->lock);
        return -ENOENT;
    }
    if (j->info.state == XRING_NPU_JOB_QUEUED) {
        /*
         * P1-18: QUEUED job has NOT been dispatched to hardware yet; cancel
         * purely locally without emitting a PID-wide CANCEL_PID broadcast.
         */
        j->cancel_state = XRING_NPU_CANCEL_CONFIRMED;
        j->cancel_err = 0;
        j->info.cancel_state = j->cancel_state;
        j->info.cancel_err = 0;
        j->info.hw_submitted = false;
        j->info.state = XRING_NPU_JOB_CANCELLED;
        j->info.status_err = -ECANCELED;
        j->info.complete_ms = sess_now_ms(sess);
        sess->jobs_cancelled++;
        release_job_refs_locked(sess, j);
        pthread_mutex_unlock(&sess->lock);
        return 0;
    }
    if (j->info.state == XRING_NPU_JOB_RUNNING ||
        (j->hw_submitted && j->cancel_state == XRING_NPU_CANCEL_FAILED_RETRYABLE)) {
        if (j->cancel_state == XRING_NPU_CANCEL_CONFIRMED ||
            j->cancel_state == XRING_NPU_CANCEL_SENDING ||
            j->hw_cancel_busy) {
            pthread_mutex_unlock(&sess->lock);
            return -EALREADY;
        }
        if (j->cancel_state == XRING_NPU_CANCEL_REQUESTED && !j->hw_submitted) {
            pthread_mutex_unlock(&sess->lock);
            return -EALREADY;
        }
        if (j->hw_submitted && sess->powered_on && sess->rpmsg_fd >= 0 && !sess->closing) {
            j->cancel_state = XRING_NPU_CANCEL_SENDING;
            j->hw_cancel_busy = true;
            j->info.cancel_state = j->cancel_state;
            tid_cancel = j->hw_task_id;
            ctrl_fd = sess->rpmsg_fd;
            sess->active_hw_ops++;
            send_hw_cancel = true;
        } else {
            j->cancel_state = XRING_NPU_CANCEL_REQUESTED;
            j->info.cancel_state = j->cancel_state;
        }
        pthread_mutex_unlock(&sess->lock);
        if (!send_hw_cancel)
            return 0;

        /* Send exact task-level CANCEL_TASK (0x15) unlocked (strictly checks short-write/IO). */
        rc = rpmsg_send_cancel_task_unlocked(sess, ctrl_fd, tid_cancel, NULL);

        pthread_mutex_lock(&sess->lock);
        j = find_job_locked(sess, job_id);
        if (j) {
            j->hw_cancel_busy = false;
            if (rc == 0) {
                j->cancel_state = XRING_NPU_CANCEL_CONFIRMED;
                j->cancel_err = 0;
                j->hw_submitted = false;
            } else {
                j->cancel_state = XRING_NPU_CANCEL_FAILED_RETRYABLE;
                j->cancel_err = rc;
                /* Preserve j->hw_submitted = true so retry remains valid! */
            }
            j->info.cancel_state = j->cancel_state;
            j->info.cancel_err = j->cancel_err;
            j->info.hw_submitted = j->hw_submitted;
        }
        hw_op_release_locked(sess);
        pthread_mutex_unlock(&sess->lock);
        return rc;
    }

    pthread_mutex_unlock(&sess->lock);
    return -EALREADY;
}

XRING_NPU_API int xring_npu_job_cancel_all(struct xring_npu_session *sess,
                                           uint32_t *out_cancelled)
{
    uint32_t cnt = 0u;
    uint32_t hw_cnt = 0u;
    uint32_t cancel_jids[XRING_NPU_MAX_JOBS];
    uint32_t cancel_tids[XRING_NPU_MAX_JOBS];
    int ctrl_fd = -1;
    uint32_t i;
    int first_err = 0;

    if (out_cancelled)
        *out_cancelled = 0u;
    if (!sess)
        return -EINVAL;

    pthread_mutex_lock(&sess->lock);
    for (i = 0u; i < XRING_NPU_MAX_JOBS; i++) {
        struct npu_job_slot *j = &sess->jobs[i];
        if (!j->active)
            continue;
        if (j->info.state == XRING_NPU_JOB_QUEUED) {
            /* Pure local cancel for unsubmitted queued jobs (zero PID-wide CANCEL_PID). */
            j->cancel_state = XRING_NPU_CANCEL_CONFIRMED;
            j->cancel_err = 0;
            j->info.cancel_state = j->cancel_state;
            j->info.cancel_err = 0;
            j->info.hw_submitted = false;
            j->info.state = XRING_NPU_JOB_CANCELLED;
            j->info.status_err = -ECANCELED;
            j->info.complete_ms = sess_now_ms(sess);
            sess->jobs_cancelled++;
            release_job_refs_locked(sess, j);
            cnt++;
        } else if (j->info.state == XRING_NPU_JOB_RUNNING ||
                   (j->hw_submitted && j->cancel_state == XRING_NPU_CANCEL_FAILED_RETRYABLE)) {
            /*
             * P1-18 (B4): Select BOTH never-cancelled jobs (CANCEL_NONE) AND
             * unconfirmed / failed-retryable jobs so a second cancel_all cleanly retries.
             */
            bool eligible = (j->cancel_state == XRING_NPU_CANCEL_NONE ||
                             j->cancel_state == XRING_NPU_CANCEL_FAILED_RETRYABLE ||
                             (j->cancel_state == XRING_NPU_CANCEL_REQUESTED && j->hw_submitted));
            if (!eligible || j->hw_cancel_busy)
                continue;
            if (j->hw_submitted && sess->powered_on && sess->rpmsg_fd >= 0 && !sess->closing) {
                j->cancel_state = XRING_NPU_CANCEL_SENDING;
                j->hw_cancel_busy = true;
                j->info.cancel_state = j->cancel_state;
                cancel_jids[hw_cnt] = j->info.job_id;
                cancel_tids[hw_cnt] = j->hw_task_id;
                hw_cnt++;
            } else if (j->cancel_state == XRING_NPU_CANCEL_NONE) {
                j->cancel_state = XRING_NPU_CANCEL_REQUESTED;
                j->info.cancel_state = j->cancel_state;
                cnt++;
            }
        }
    }
    if (hw_cnt > 0u) {
        ctrl_fd = sess->rpmsg_fd;
        sess->active_hw_ops++;
    }
    pthread_mutex_unlock(&sess->lock);

    if (hw_cnt > 0u) {
        int crcs[XRING_NPU_MAX_JOBS];
        memset(crcs, 0, sizeof(crcs));
        for (i = 0u; i < hw_cnt; i++) {
            int crc = rpmsg_send_cancel_task_unlocked(sess, ctrl_fd, cancel_tids[i], NULL);
            crcs[i] = crc;
            if (crc != 0 && first_err == 0)
                first_err = crc;
        }
        pthread_mutex_lock(&sess->lock);
        for (i = 0u; i < hw_cnt; i++) {
            struct npu_job_slot *j = find_job_locked(sess, cancel_jids[i]);
            if (j) {
                j->hw_cancel_busy = false;
                if (crcs[i] == 0) {
                    j->cancel_state = XRING_NPU_CANCEL_CONFIRMED;
                    j->cancel_err = 0;
                    j->hw_submitted = false;
                    cnt++;
                } else {
                    j->cancel_state = XRING_NPU_CANCEL_FAILED_RETRYABLE;
                    j->cancel_err = crcs[i];
                }
                j->info.cancel_state = j->cancel_state;
                j->info.cancel_err = j->cancel_err;
                j->info.hw_submitted = j->hw_submitted;
            }
        }
        hw_op_release_locked(sess);
        pthread_mutex_unlock(&sess->lock);
    }

    if (out_cancelled)
        *out_cancelled = cnt;
    return first_err;
}

XRING_NPU_API int xring_npu_job_query(struct xring_npu_session *sess,
                                      uint32_t job_id,
                                      struct xring_npu_job_info *out_info)
{
    struct npu_job_slot *j;

    if (!sess || !out_info || job_id == 0u)
        return -EINVAL;
    pthread_mutex_lock(&sess->lock);
    j = find_job_locked(sess, job_id);
    if (!j) {
        pthread_mutex_unlock(&sess->lock);
        return -ENOENT;
    }
    j->info.cancel_state = j->cancel_state;
    j->info.cancel_err = j->cancel_err;
    j->info.hw_submitted = j->hw_submitted;
    *out_info = j->info;
    pthread_mutex_unlock(&sess->lock);
    return 0;
}

XRING_NPU_API int xring_npu_job_reap(struct xring_npu_session *sess,
                                     uint32_t job_id)
{
    int rc;

    if (!sess || job_id == 0u)
        return -EINVAL;
    pthread_mutex_lock(&sess->lock);
    rc = job_reap_locked(sess, job_id);
    pthread_mutex_unlock(&sess->lock);
    return rc;
}

XRING_NPU_API int xring_npu_job_run_sync(struct xring_npu_session *sess,
                                         const struct xring_npu_submit_req *req,
                                         struct xring_npu_job_info *out_info)
{
    uint32_t jid = 0u;
    int rc;

    if (out_info)
        memset(out_info, 0, sizeof(*out_info));
    if (!sess || !req)
        return -EINVAL;
    if ((uint32_t)req->perf_level > (uint32_t)XRING_NPU_PERF_MAX || req->priority > 3u)
        return -EINVAL;
    if (req->num_inputs == 0u || req->num_inputs > XRING_NPU_MAX_BIND_TENSORS || !req->inputs)
        return -EINVAL;
    if (req->num_outputs == 0u || req->num_outputs > XRING_NPU_MAX_BIND_TENSORS || !req->outputs)
        return -EINVAL;

    pthread_mutex_lock(&sess->lock);
    rc = job_submit_locked(sess, req, &jid);
    if (rc == 0) {
        rc = job_execute_one_locked(sess, jid, out_info);
        (void)job_reap_locked(sess, jid);
    }
    pthread_mutex_unlock(&sess->lock);
    return rc;
}

/* ---------------- DMA-BUF heap allocation, mmap, and DMA_BUF_IOCTL_SYNC ---------------- */

static int dmabuf_alloc_locked(struct xring_npu_session *sess,
                               uint32_t size,
                               struct xring_npu_dmabuf *out_buf)
{
    char p[XRING_NPU_PATH_MAX + 64u];
    struct xring_npu_dma_heap_alloc_data alloc;
    bool ov = false;
    uint32_t aligned;
    int heap_fd = -1;
    int dmabuf_fd = -1;
    void *ptr = NULL;
    int rc;

    memset(out_buf, 0, sizeof(*out_buf));
    out_buf->fd = -1;
    if (size == 0u || size > XRING_NPU_NBG_MAX_TENSOR_BYTES)
        return (size == 0u) ? -EINVAL : -EFBIG;
    if (!sess->ops.mmap_fn || !sess->ops.munmap_fn)
        return -ENOTSUP;

    aligned = align_page_u32(size, &ov);
    if (ov || aligned == 0u || aligned > XRING_NPU_NBG_MAX_TENSOR_BYTES)
        return -EFBIG;

    rc = fmt_dev_path(sess, "dma_heap/system", p, sizeof(p));
    if (rc != 0)
        return rc;

    heap_fd = sess->ops.open_fn(sess->ops.user_ctx, p, O_RDWR);
    if (heap_fd < 0)
        return heap_fd;

    memset(&alloc, 0, sizeof(alloc));
    alloc.len = (uint64_t)aligned;
    alloc.fd_flags = (uint32_t)(O_RDWR | O_CLOEXEC);
    alloc.heap_flags = 0u;

    rc = sess->ops.ioctl_fn(sess->ops.user_ctx, heap_fd,
                            XRING_NPU_IOC_DMA_HEAP_ALLOC, &alloc);
    (void)sess->ops.close_fn(sess->ops.user_ctx, heap_fd);
    if (rc < 0)
        return rc;
    if (alloc.fd > (uint32_t)INT32_MAX)
        return -EBADMSG;
    dmabuf_fd = (int)alloc.fd;

    ptr = sess->ops.mmap_fn(sess->ops.user_ctx, dmabuf_fd, (size_t)aligned);
    if (!ptr) {
        (void)sess->ops.close_fn(sess->ops.user_ctx, dmabuf_fd);
        return -ENOMEM;
    }

    out_buf->fd = dmabuf_fd;
    out_buf->size = aligned;
    out_buf->cpu_ptr = ptr;
    return 0;
}

static int dmabuf_sync_locked(struct xring_npu_session *sess,
                              int32_t dmabuf_fd,
                              uint32_t sync_flags)
{
    struct xring_npu_dma_buf_sync sy;

    if (dmabuf_fd < 0 || sync_flags == 0u ||
        (sync_flags & ~XRING_NPU_DMA_BUF_SYNC_VALID_FLAGS_MASK) != 0u ||
        (sync_flags & XRING_NPU_DMA_BUF_SYNC_RW) == 0u)
        return -EINVAL;

    memset(&sy, 0, sizeof(sy));
    sy.flags = (uint64_t)sync_flags;
    return sess->ops.ioctl_fn(sess->ops.user_ctx, dmabuf_fd,
                              XRING_NPU_IOC_DMA_BUF_SYNC, &sy);
}

static int dmabuf_write_sync_begin_locked(struct xring_npu_session *sess,
                                          int32_t dmabuf_fd,
                                          bool *started)
{
    int rc;

    if (!started || dmabuf_fd < 0)
        return -EINVAL;
    rc = dmabuf_sync_locked(sess, dmabuf_fd,
                            XRING_NPU_DMA_BUF_SYNC_START | XRING_NPU_DMA_BUF_SYNC_WRITE);
    if (rc == 0)
        *started = true;
    return rc;
}

static int dmabuf_write_sync_end_locked(struct xring_npu_session *sess,
                                        int32_t dmabuf_fd,
                                        bool *started)
{
    if (!started || !(*started) || dmabuf_fd < 0)
        return 0;
    *started = false;
    return dmabuf_sync_locked(sess, dmabuf_fd,
                              XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE);
}

static int dmabuf_free_locked(struct xring_npu_session *sess,
                              struct xring_npu_dmabuf *buf)
{
    uint32_t i;
    int rc = 0;

    if (!buf)
        return -EINVAL;
    /* P1-16: refuse to free/close a DMA-BUF backing still mapped or quarantined. */
    if (buf->fd >= 0) {
        for (i = 0u; i < XRING_NPU_MAX_BUF_SLOTS; i++) {
            if (sess->bufs[i].active &&
                sess->bufs[i].info.buf_type == (uint32_t)XRING_NPU_HPC_MEM_BUF_DMA &&
                sess->bufs[i].info.fd == buf->fd) {
                if (sess->bufs[i].quarantined && sess->bufs[i].unmap_err < 0)
                    return sess->bufs[i].unmap_err;
                return -EBUSY;
            }
        }
    }
    if (buf->cpu_ptr != NULL && buf->size > 0u && sess->ops.munmap_fn) {
        int urc = sess->ops.munmap_fn(sess->ops.user_ctx, buf->cpu_ptr, (size_t)buf->size);
        if (rc == 0 && urc != 0)
            rc = urc;
    }
    if (buf->fd >= 0) {
        int crc = sess->ops.close_fn(sess->ops.user_ctx, buf->fd);
        if (rc == 0 && crc != 0)
            rc = crc;
    }
    memset(buf, 0, sizeof(*buf));
    buf->fd = -1;
    return rc;
}

XRING_NPU_API int xring_npu_dmabuf_alloc(struct xring_npu_session *sess,
                                         uint32_t size,
                                         struct xring_npu_dmabuf *out_buf)
{
    int rc;

    if (!sess || !out_buf)
        return -EINVAL;
    pthread_mutex_lock(&sess->lock);
    rc = dmabuf_alloc_locked(sess, size, out_buf);
    pthread_mutex_unlock(&sess->lock);
    return rc;
}

XRING_NPU_API int xring_npu_dmabuf_sync(struct xring_npu_session *sess,
                                        int32_t dmabuf_fd,
                                        uint32_t sync_flags)
{
    int rc;

    if (!sess)
        return -EINVAL;
    pthread_mutex_lock(&sess->lock);
    rc = dmabuf_sync_locked(sess, dmabuf_fd, sync_flags);
    pthread_mutex_unlock(&sess->lock);
    return rc;
}

XRING_NPU_API int xring_npu_dmabuf_free(struct xring_npu_session *sess,
                                        struct xring_npu_dmabuf *buf)
{
    int rc;

    if (!sess || !buf)
        return -EINVAL;
    pthread_mutex_lock(&sess->lock);
    rc = dmabuf_free_locked(sess, buf);
    pthread_mutex_unlock(&sess->lock);
    return rc;
}

/* ---------------- Auxiliary RPMSG control commands (0x18 / 0x10 / 0x19) ---------------- */

XRING_NPU_API int xring_npu_session_set_power_mode(struct xring_npu_session *sess,
                                                   uint32_t power_mode,
                                                   uint32_t *out_power_state)
{
    struct xring_npu_rpmsg_set_power_mode_req req;
    struct xring_npu_rpmsg_set_power_mode_rsp rsp;
    struct xring_npu_rpmsg_rsp_hdr rsp_hdr;
    uint32_t pid = (uint32_t)getpid();
    uint32_t tid = current_tid_u32();
    int rc;

    if (out_power_state)
        *out_power_state = 0u;
    if (!sess)
        return -EINVAL;

    pthread_mutex_lock(&sess->lock);
    if (sess->closing) {
        pthread_mutex_unlock(&sess->lock);
        return -ENODEV;
    }
    rc = ensure_powered_locked(sess);
    if (rc == 0) {
        int ctrl_fd = sess->rpmsg_fd;
        sess->active_hw_ops++;
        pthread_mutex_unlock(&sess->lock);

        memset(&req, 0, sizeof(req));
        xring_npu_rpmsg_hdr_init(&req.header, pid, tid,
                                 XRING_NPU_RPMSG_CMD_SET_POWER_MODE,
                                 rpmsg_alloc_msg_id(sess));
        req.power_mode = power_mode;
        rc = rpmsg_transact_ctrl_unlocked(sess, ctrl_fd, &req, sizeof(req),
                                          &rsp, sizeof(rsp), &rsp_hdr);
        if (rc == 0 && out_power_state)
            *out_power_state = rsp.power_state;

        pthread_mutex_lock(&sess->lock);
        hw_op_release_locked(sess);
    }
    pthread_mutex_unlock(&sess->lock);
    return rc;
}

XRING_NPU_API int xring_npu_session_release_freq(struct xring_npu_session *sess,
                                                 uint32_t ddr_freq,
                                                 uint32_t npu_freq)
{
    struct xring_npu_rpmsg_release_freq_req req;
    struct xring_npu_rpmsg_rsp_hdr rsp;
    struct xring_npu_rpmsg_rsp_hdr rsp_hdr;
    uint32_t pid = (uint32_t)getpid();
    uint32_t tid = current_tid_u32();
    int rc;

    if (!sess)
        return -EINVAL;

    pthread_mutex_lock(&sess->lock);
    if (sess->closing) {
        pthread_mutex_unlock(&sess->lock);
        return -ENODEV;
    }
    rc = ensure_powered_locked(sess);
    if (rc == 0) {
        int ctrl_fd = sess->rpmsg_fd;
        sess->active_hw_ops++;
        pthread_mutex_unlock(&sess->lock);

        memset(&req, 0, sizeof(req));
        xring_npu_rpmsg_hdr_init(&req.header, pid, tid,
                                 XRING_NPU_RPMSG_CMD_RELEASE_FREQ,
                                 rpmsg_alloc_msg_id(sess));
        req.ddr_freq = ddr_freq;
        req.npu_freq = npu_freq;
        rc = rpmsg_transact_ctrl_unlocked(sess, ctrl_fd, &req, sizeof(req),
                                          &rsp, sizeof(rsp), &rsp_hdr);

        pthread_mutex_lock(&sess->lock);
        hw_op_release_locked(sess);
    }
    pthread_mutex_unlock(&sess->lock);
    return rc;
}

XRING_NPU_API int xring_npu_session_release_all(struct xring_npu_session *sess)
{
    struct xring_npu_rpmsg_release_all_req req;
    struct xring_npu_rpmsg_rsp_hdr rsp;
    struct xring_npu_rpmsg_rsp_hdr rsp_hdr;
    struct xring_npu_dmabuf db;
    struct xring_npu_buf_info bm;
    uint32_t pid = (uint32_t)getpid();
    uint32_t tid = current_tid_u32();
    bool db_write_started = false;
    int rc;

    if (!sess)
        return -EINVAL;

    memset(&db, 0, sizeof(db));
    db.fd = -1;
    memset(&bm, 0, sizeof(bm));

    pthread_mutex_lock(&sess->lock);
    if (sess->closing) {
        pthread_mutex_unlock(&sess->lock);
        return -ENODEV;
    }
    if (sess->tainted) {
        rc = session_taint_error_locked(sess);
        pthread_mutex_unlock(&sess->lock);
        return rc;
    }
    rc = ensure_powered_locked(sess);
    if (rc == 0) {
        /*
         * Silicon contract (libNPURuntime DeviceImpl::ReleaseAllTaskStream & #209):
         * 0x19 RELEASE_ALL requires payload[0..3] = { mcu_da, byte_len, mcu_sid, mcu_ssid }
         * referencing a mapped+synced DMA-BUF containing [u32 task_cnt, u32 stream_cnt]
         * (min 8 bytes [0, 0]). Never send an all-zero payload (triggers NPU_S_SYSRST).
         */
        rc = dmabuf_alloc_locked(sess, XRING_NPU_PAGE_SIZE, &db);
        if (rc == 0) {
            rc = buf_map_dmabuf_locked(sess, db.fd, db.size,
                                       XRING_NPU_MAP_FLAG_ALL, XRING_NPU_IOMMU_PROT_DEFAULT,
                                       true, &bm);
        }
        if (rc == 0)
            rc = dmabuf_write_sync_begin_locked(sess, db.fd, &db_write_started);
        if (rc == 0) {
            memset(db.cpu_ptr, 0, 8u);
            rc = dmabuf_write_sync_end_locked(sess, db.fd, &db_write_started);
        }
        if (rc == 0) {
            int ctrl_fd = sess->rpmsg_fd;
            pin_buf_handle_locked(sess, bm.handle, +1);
            sess->active_hw_ops++;
            pthread_mutex_unlock(&sess->lock);

            memset(&req, 0, sizeof(req));
            xring_npu_rpmsg_hdr_init(&req.header, pid, tid,
                                     XRING_NPU_RPMSG_CMD_RELEASE_ALL,
                                     rpmsg_alloc_msg_id(sess));
            req.payload[0] = bm.mcu_da;
            req.payload[1] = 8u; /* [task_cnt=0, stream_cnt=0] */
            req.payload[2] = (uint32_t)bm.mcu_sid;
            req.payload[3] = (uint32_t)bm.mcu_ssid;
            rc = rpmsg_transact_ctrl_unlocked(sess, ctrl_fd, &req, sizeof(req),
                                              &rsp, sizeof(rsp), &rsp_hdr);

            pthread_mutex_lock(&sess->lock);
            pin_buf_handle_locked(sess, bm.handle, -1);
            hw_op_release_locked(sess);
        }
        if (db_write_started) {
            int erc = dmabuf_write_sync_end_locked(sess, db.fd, &db_write_started);
            if (rc == 0 && erc != 0)
                rc = erc;
        }
        {
            int urc = unmap_and_release_dmabuf_locked(sess, &bm.handle, &db);
            if (rc == 0 && urc != 0)
                rc = urc;
        }
    }
    pthread_mutex_unlock(&sess->lock);
    return rc;
}

/* ---------------- NTD / PatchIO 32-bit mcu_va serializers ---------------- */

struct ntd_cursor {
    uint8_t *buf;
    size_t   cap;
    uint32_t base_va;
    uint64_t pos;
};

static int ntd_reserve_block(struct ntd_cursor *c, uint64_t bytes,
                             uint32_t *out_off, uint32_t *out_va)
{
    uint64_t aligned;

    if (bytes == 0u) {
        if (out_off) *out_off = 0u;
        if (out_va) *out_va = 0u;
        return 0;
    }
    if (bytes > (uint64_t)XRING_NPU_NTD_MAX_SERIAL_BYTES)
        return -EFBIG;
    aligned = (bytes + 3u) & ~UINT64_C(3);
    if (aligned > (uint64_t)XRING_NPU_NTD_MAX_SERIAL_BYTES ||
        c->pos > (uint64_t)XRING_NPU_NTD_MAX_SERIAL_BYTES - aligned)
        return -EOVERFLOW;
    if (c->base_va != 0u &&
        (uint64_t)c->base_va + c->pos + aligned > (uint64_t)UINT32_MAX)
        return -EOVERFLOW;
    if (c->buf && c->pos + aligned > (uint64_t)c->cap)
        return -ENOSPC;

    if (out_off) *out_off = (uint32_t)c->pos;
    if (out_va) *out_va = (c->base_va != 0u) ? (c->base_va + (uint32_t)c->pos) : 0u;
    c->pos += aligned;
    return 0;
}

static int ntd_emit_cmd_desc(struct ntd_cursor *c,
                             const struct xring_npu_cmd_desc_spec *in,
                             struct xring_npu_cmd_desc_wire *out_w)
{
    uint32_t off = 0u, va = 0u;
    int rc;

    memset(out_w, 0, sizeof(*out_w));
    out_w->id_or_addr = in->id_or_addr;
    out_w->physical_vip_da = in->physical_vip_da;
    out_w->size = in->size;
    out_w->patch_cnt = in->patch_cnt;

    if (in->patch_bytes != NULL && in->patch_bytes_len > 0u) {
        uint64_t expected_len;
        if (in->patch_cnt == 0u)
            return -EINVAL;
        if ((uint64_t)in->patch_cnt > (uint64_t)XRING_NPU_NTD_MAX_SERIAL_BYTES / 16u)
            return -EFBIG;
        expected_len = (uint64_t)in->patch_cnt * 16u;
        if ((uint64_t)in->patch_bytes_len != expected_len)
            return -EINVAL;
        rc = ntd_reserve_block(c, expected_len, &off, &va);
        if (rc != 0)
            return rc;
        if (c->buf)
            memcpy(c->buf + off, in->patch_bytes, (size_t)expected_len);
        out_w->patch16_mcu_va = va;
    } else if (in->patch_bytes_len > 0u) {
        return -EINVAL;
    } else {
        if (in->patch_cnt > 0u && in->patch16_mcu_va == 0u)
            return -EINVAL;
        out_w->patch16_mcu_va = in->patch16_mcu_va;
    }
    return 0;
}

static int ntd_run_pass(const struct xring_npu_ntd_spec *spec, struct ntd_cursor *c)
{
    struct xring_npu_ntd_wire_hdr hdr;
    uint32_t hdr_off = 0u, hdr_va = 0u;
    uint32_t cmd_arr_off = 0u, cmd_arr_va = 0u;
    uint32_t vtd_arr_off = 0u, vtd_arr_va = 0u;
    uint32_t vtd_block_off = 0u, vtd_block_va = 0u;
    uint32_t n;
    int rc;

    if (!spec || spec->network_num == 0u || spec->network_num > XRING_NPU_NTD_MAX_NETWORKS)
        return -EINVAL;
    if (!spec->cmd_paras || !spec->vtds)
        return -EINVAL;

    /*
     * Block order matches empirically verified NTD wire layout:
     * 1. ntd_wire_hdr (0xDEC B)
     * 2. cmd_para[network_num] (28 * N B) + each network's 6 cmd_para u32 arrays
     * 3. vtd_ptr_arr[network_num] (4 * N B)
     * 4. contiguous vtd[network_num] (128 * N B)
     * 5. per-VTD cmd_desc patch16 blobs, subtasks[], and io_patches[] payloads
     */
    rc = ntd_reserve_block(c, sizeof(struct xring_npu_ntd_wire_hdr), &hdr_off, &hdr_va);
    if (rc != 0) return rc;
    rc = ntd_reserve_block(c, (uint64_t)spec->network_num * sizeof(struct xring_npu_ntd_cmd_para_wire),
                           &cmd_arr_off, &cmd_arr_va);
    if (rc != 0) return rc;

    for (n = 0u; n < spec->network_num; n++) {
        const struct xring_npu_ntd_cmd_para_spec *cp = &spec->cmd_paras[n];
        struct xring_npu_ntd_cmd_para_wire cpw;

        if (cp->num > XRING_NPU_NTD_MAX_CMD_BUFS)
            return -EINVAL;
        if (cp->num > 0u && (!cp->mcu_vas || !cp->sizes || !cp->mcu_sids ||
                             !cp->mcu_ssids || !cp->npu_sids || !cp->npu_ssids))
            return -EINVAL;

        memset(&cpw, 0, sizeof(cpw));
        cpw.num = cp->num;
        if (cp->num > 0u) {
            uint64_t ab = (uint64_t)cp->num * 4u;
            uint32_t o0 = 0u, o1 = 0u, o2 = 0u, o3 = 0u, o4 = 0u, o5 = 0u;
            rc = ntd_reserve_block(c, ab, &o0, &cpw.mcu_va_arr); if (rc != 0) return rc;
            rc = ntd_reserve_block(c, ab, &o1, &cpw.size_arr); if (rc != 0) return rc;
            rc = ntd_reserve_block(c, ab, &o2, &cpw.mcu_sid_arr); if (rc != 0) return rc;
            rc = ntd_reserve_block(c, ab, &o3, &cpw.mcu_ssid_arr); if (rc != 0) return rc;
            rc = ntd_reserve_block(c, ab, &o4, &cpw.npu_sid_arr); if (rc != 0) return rc;
            rc = ntd_reserve_block(c, ab, &o5, &cpw.npu_ssid_arr); if (rc != 0) return rc;
            if (c->buf) {
                memcpy(c->buf + o0, cp->mcu_vas, (size_t)ab);
                memcpy(c->buf + o1, cp->sizes, (size_t)ab);
                memcpy(c->buf + o2, cp->mcu_sids, (size_t)ab);
                memcpy(c->buf + o3, cp->mcu_ssids, (size_t)ab);
                memcpy(c->buf + o4, cp->npu_sids, (size_t)ab);
                memcpy(c->buf + o5, cp->npu_ssids, (size_t)ab);
            }
        }
        if (c->buf)
            memcpy(c->buf + cmd_arr_off + n * sizeof(cpw), &cpw, sizeof(cpw));
    }

    rc = ntd_reserve_block(c, (uint64_t)spec->network_num * sizeof(uint32_t),
                           &vtd_arr_off, &vtd_arr_va);
    if (rc != 0) return rc;
    rc = ntd_reserve_block(c, (uint64_t)spec->network_num * sizeof(struct xring_npu_vtd_wire),
                           &vtd_block_off, &vtd_block_va);
    if (rc != 0) return rc;

    memset(&hdr, 0, sizeof(hdr));
    hdr.work_mode = spec->work_mode;
    hdr.priority = spec->priority;
    hdr.debug = spec->debug;
    hdr.profiling = spec->profiling;
    hdr.network_num = spec->network_num;
    hdr.set_core = spec->set_core;
    hdr.cmd_para_arr_mcu_va = cmd_arr_va;
    hdr.vtd_ptr_arr_mcu_va = vtd_arr_va;
    if (c->buf)
        memcpy(c->buf + hdr_off, &hdr, sizeof(hdr));

    for (n = 0u; n < spec->network_num; n++) {
        const struct xring_npu_vtd_spec *vs = &spec->vtds[n];
        struct xring_npu_vtd_wire vw;
        uint32_t vtd_off = vtd_block_off + n * (uint32_t)sizeof(struct xring_npu_vtd_wire);
        uint32_t vtd_va = (c->base_va != 0u)
                          ? (vtd_block_va + n * (uint32_t)sizeof(struct xring_npu_vtd_wire))
                          : 0u;
        uint32_t d, s;

        if (vs->core_count == 0u || vs->core_count > XRING_NPU_CORE_COUNT)
            return -EINVAL;
        if (vs->vip_sram_size > xring_npu_vip_sram_quota_for_cores(vs->core_count))
            return -ENOMEM;
        if (vs->subtask_count > XRING_NPU_NTD_MAX_SUBTASKS)
            return -EINVAL;
        if (vs->subtask_count > 0u && !vs->subtasks)
            return -EINVAL;

        if (c->buf)
            write_le32_rt(c->buf + vtd_arr_off + n * 4u, vtd_va);

        memset(&vw, 0, sizeof(vw));
        vw.version = XRING_NPU_VTD_WIRE_VERSION;
        memcpy(vw.core_id, vs->core_id, sizeof(vw.core_id));
        vw.core_count = vs->core_count;
        vw.vip_sram_size = vs->vip_sram_size;
        vw.priority = vs->priority;
        vw.timeout = (vs->timeout != 0u) ? vs->timeout : XRING_NPU_RPMSG_WAIT_TIMEOUT_MS;
        vw.task_type = vs->task_type;
        vw.cycle = vs->cycle;
        vw.fps = vs->fps;
        vw.bw = vs->bw;
        for (d = 0u; d < 3u; d++) {
            rc = ntd_emit_cmd_desc(c, &vs->cmd_desc[d], &vw.cmd_desc[d]);
            if (rc != 0) return rc;
        }
        vw.subtask_count = vs->subtask_count;
        if (vs->subtask_count > 0u) {
            uint32_t st_arr_off = 0u, st_arr_va = 0u;
            rc = ntd_reserve_block(c, (uint64_t)vs->subtask_count * sizeof(struct xring_npu_subtask_wire),
                                   &st_arr_off, &st_arr_va);
            if (rc != 0) return rc;
            vw.subtasks_mcu_va = st_arr_va;

            for (s = 0u; s < vs->subtask_count; s++) {
                const struct xring_npu_subtask_spec *ss = &vs->subtasks[s];
                struct xring_npu_subtask_wire sw;
                uint32_t p;

                if (ss->io_patch_count > XRING_NPU_NTD_MAX_IOPATCHES)
                    return -EINVAL;
                if (ss->io_patch_count > 0u && !ss->io_patches)
                    return -EINVAL;

                memset(&sw, 0, sizeof(sw));
                for (d = 0u; d < 3u; d++) {
                    rc = ntd_emit_cmd_desc(c, &ss->cmd_desc[d], &sw.cmd_desc[d]);
                    if (rc != 0) return rc;
                }
                sw.flags = ss->flags;
                sw.io_patch_count = ss->io_patch_count;
                if (ss->io_patch_count > 0u) {
                    uint32_t ip_arr_off = 0u, ip_arr_va = 0u;
                    rc = ntd_reserve_block(c, (uint64_t)ss->io_patch_count * sizeof(struct xring_npu_iopatch_wire),
                                           &ip_arr_off, &ip_arr_va);
                    if (rc != 0) return rc;
                    sw.io_patches_mcu_va = ip_arr_va;

                    for (p = 0u; p < ss->io_patch_count; p++) {
                        const struct xring_npu_iopatch_spec *ips = &ss->io_patches[p];
                        struct xring_npu_iopatch_wire ipw;
                        uint32_t k;

                        if (ips->type != XRING_NPU_IOPATCH_TYPE_INPUT &&
                            ips->type != XRING_NPU_IOPATCH_TYPE_OUTPUT)
                            return -EINVAL;
                        if ((ips->size_align64 & 63u) != 0u)
                            return -EINVAL;
                        if (ips->count > XRING_NPU_NTD_MAX_PATCH_ITEMS)
                            return -EINVAL;
                        if (ips->count > 0u && (!ips->offsets || !ips->src_offsets || !ips->transformed))
                            return -EINVAL;
                        for (k = 0u; k < ips->count; k++) {
                            if (ips->offsets[k] == 0u || (ips->offsets[k] & 3u) != 0u)
                                return -EINVAL;
                            if (ips->transformed[k] > XRING_NPU_IOPATCH_TRANSFORM_SHIFT6)
                                return -EINVAL;
                        }
                        memset(&ipw, 0, sizeof(ipw));
                        ipw.type = ips->type;
                        ipw.index = ips->index;
                        ipw.size_align64 = ips->size_align64;
                        ipw.count = ips->count;
                        if (ips->count > 0u) {
                            uint64_t pb = (uint64_t)ips->count * 4u;
                            uint32_t po0 = 0u, po1 = 0u, po2 = 0u;
                            rc = ntd_reserve_block(c, pb, &po0, &ipw.offsets_mcu_va); if (rc != 0) return rc;
                            rc = ntd_reserve_block(c, pb, &po1, &ipw.src_offsets_mcu_va); if (rc != 0) return rc;
                            rc = ntd_reserve_block(c, pb, &po2, &ipw.transformed_mcu_va); if (rc != 0) return rc;
                            if (c->buf) {
                                memcpy(c->buf + po0, ips->offsets, (size_t)pb);
                                memcpy(c->buf + po1, ips->src_offsets, (size_t)pb);
                                memcpy(c->buf + po2, ips->transformed, (size_t)pb);
                            }
                        }
                        if (c->buf)
                            memcpy(c->buf + ip_arr_off + p * sizeof(ipw), &ipw, sizeof(ipw));
                    }
                }
                if (c->buf)
                    memcpy(c->buf + st_arr_off + s * sizeof(sw), &sw, sizeof(sw));
            }
        }
        if (c->buf)
            memcpy(c->buf + vtd_off, &vw, sizeof(vw));
    }
    return 0;
}

XRING_NPU_API int xring_npu_ntd_serialize(const struct xring_npu_ntd_spec *spec,
                                          uint32_t base_mcu_va,
                                          uint8_t *out_buf, size_t out_cap,
                                          uint32_t *out_raw_len,
                                          uint32_t *out_aligned_len)
{
    struct ntd_cursor c;
    bool ov = false;
    uint32_t raw_len, aligned_len;
    int rc;

    if (out_raw_len) *out_raw_len = 0u;
    if (out_aligned_len) *out_aligned_len = 0u;
    if (!spec)
        return -EINVAL;
    if (out_buf != NULL && (base_mcu_va == 0u || (base_mcu_va & 3u) != 0u))
        return -EINVAL;
    if (base_mcu_va != 0u && (base_mcu_va & 3u) != 0u)
        return -EINVAL;

    memset(&c, 0, sizeof(c));
    c.base_va = base_mcu_va;
    rc = ntd_run_pass(spec, &c);
    if (rc != 0)
        return rc;

    raw_len = (uint32_t)c.pos;
    aligned_len = align_page_u32(raw_len, &ov);
    if (ov || aligned_len == 0u || aligned_len > XRING_NPU_NTD_MAX_SERIAL_BYTES)
        return -EOVERFLOW;
    if (base_mcu_va != 0u &&
        (uint64_t)base_mcu_va + (uint64_t)aligned_len > (uint64_t)UINT32_MAX)
        return -EOVERFLOW;

    if (out_buf != NULL) {
        if (out_cap < (size_t)aligned_len)
            return -ENOSPC;
        memset(out_buf, 0, (size_t)aligned_len);
        memset(&c, 0, sizeof(c));
        c.buf = out_buf;
        c.cap = (size_t)aligned_len;
        c.base_va = base_mcu_va;
        rc = ntd_run_pass(spec, &c);
        if (rc != 0)
            return rc;
    }

    if (out_raw_len) *out_raw_len = raw_len;
    if (out_aligned_len) *out_aligned_len = aligned_len;
    return 0;
}

XRING_NPU_API int xring_npu_patchio_serialize(const struct xring_npu_patchio_net *nets,
                                              uint32_t network_num,
                                              uint8_t *out_buf, size_t out_cap,
                                              uint32_t *out_raw_len,
                                              uint32_t *out_aligned_len)
{
    uint64_t raw = 0u;
    uint32_t n, i, off = 0u;
    bool ov = false;
    uint32_t aligned;

    if (out_raw_len) *out_raw_len = 0u;
    if (out_aligned_len) *out_aligned_len = 0u;
    if (!nets || network_num == 0u || network_num > XRING_NPU_NTD_MAX_NETWORKS)
        return -EINVAL;

    for (n = 0u; n < network_num; n++) {
        uint64_t net_bytes;
        if (nets[n].in_cnt > XRING_NPU_NBG_MAX_TENSORS ||
            nets[n].out_cnt > XRING_NPU_NBG_MAX_TENSORS)
            return -EINVAL;
        if (nets[n].in_cnt > 0u && !nets[n].in_vip_da)
            return -EINVAL;
        if (nets[n].out_cnt > 0u && !nets[n].out_vip_da)
            return -EINVAL;
        net_bytes = 8u + ((uint64_t)nets[n].in_cnt + (uint64_t)nets[n].out_cnt) * 4u;
        if (raw > (uint64_t)XRING_NPU_NTD_MAX_SERIAL_BYTES - net_bytes)
            return -EOVERFLOW;
        raw += net_bytes;
    }

    if (raw == 0u || raw > (uint64_t)UINT32_MAX)
        return -EOVERFLOW;
    aligned = align_page_u32((uint32_t)raw, &ov);
    if (ov || aligned == 0u || aligned > XRING_NPU_NTD_MAX_SERIAL_BYTES)
        return -EOVERFLOW;

    if (out_buf != NULL) {
        if (out_cap < (size_t)aligned)
            return -ENOSPC;
        memset(out_buf, 0, (size_t)aligned);
        for (n = 0u; n < network_num; n++) {
            write_le32_rt(out_buf + off, nets[n].in_cnt);
            off += 4u;
            for (i = 0u; i < nets[n].in_cnt; i++) {
                write_le32_rt(out_buf + off, nets[n].in_vip_da[i]);
                off += 4u;
            }
            write_le32_rt(out_buf + off, nets[n].out_cnt);
            off += 4u;
            for (i = 0u; i < nets[n].out_cnt; i++) {
                write_le32_rt(out_buf + off, nets[n].out_vip_da[i]);
                off += 4u;
            }
        }
    }

    if (out_raw_len) *out_raw_len = (uint32_t)raw;
    if (out_aligned_len) *out_aligned_len = aligned;
    return 0;
}

/* ---------------- Independent linked VIP command-bundle ("XNCB" v1) & exec_hw_bundle ---------------- */

static uint32_t rt_crc32_update(uint32_t crc, const uint8_t *data, size_t len)
{
    size_t i;
    unsigned int b;

    for (i = 0u; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (b = 0u; b < 8u; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return crc;
}

static int parse_cmd_bundle_strict(const uint8_t *buf, size_t len,
                                   const struct xring_npu_nbg_info *nbg,
                                   struct xring_npu_cmd_bundle_hdr *out_hdr,
                                   struct xring_npu_cmd_bundle_seg segs[XRING_NPU_CMD_BUNDLE_MAX_SEGS],
                                   struct xring_npu_cmd_bundle_subtask sts[XRING_NPU_CMD_BUNDLE_MAX_SUBTASKS],
                                   struct xring_npu_cmd_bundle_iopatch ips[XRING_NPU_CMD_BUNDLE_MAX_PATCHES])
{
    struct xring_npu_cmd_bundle_hdr hdr;
    uint64_t tables_end;
    uint32_t calc_crc, stored_crc;
    static const uint8_t kZero4[4] = { 0u, 0u, 0u, 0u };
    uint32_t i, d;

    if (!buf || !nbg || len < sizeof(hdr) || len > XRING_NPU_CMD_BUNDLE_MAX_BYTES)
        return -EBADMSG;

    memcpy(&hdr, buf, sizeof(hdr));
    if (hdr.magic != XRING_NPU_CMD_BUNDLE_MAGIC_LE ||
        hdr.version != XRING_NPU_CMD_BUNDLE_VERSION_1)
        return -EBADMSG;
    if ((hdr.flags & ~XRING_NPU_CMD_BUNDLE_F_PATCHIO) != 0u)
        return -EBADMSG;

    /* Zero-allocation incremental IEEE CRC-32 across [0, len) with +0x3C zeroed. */
    stored_crc = hdr.crc32;
    {
        size_t crc_off = offsetof(struct xring_npu_cmd_bundle_hdr, crc32);
        uint32_t st = 0xFFFFFFFFu;
        st = rt_crc32_update(st, buf, crc_off);
        st = rt_crc32_update(st, kZero4, sizeof(kZero4));
        st = rt_crc32_update(st, buf + crc_off + 4u, len - (crc_off + 4u));
        calc_crc = ~st;
    }
    if (calc_crc != stored_crc)
        return -EBADMSG;

    if (hdr.core_count == 0u || hdr.core_count > XRING_NPU_CORE_COUNT)
        return -EBADMSG;
    if (hdr.vip_sram_size > xring_npu_vip_sram_quota_for_cores(hdr.core_count))
        return -ENOMEM;
    if (hdr.cmd_seg_count == 0u || hdr.cmd_seg_count > XRING_NPU_CMD_BUNDLE_MAX_SEGS)
        return -EBADMSG;
    if (hdr.subtask_count == 0u || hdr.subtask_count > XRING_NPU_CMD_BUNDLE_MAX_SUBTASKS)
        return -EBADMSG;
    if (hdr.input_count == 0u || hdr.input_count > XRING_NPU_NBG_MAX_TENSORS ||
        hdr.output_count == 0u || hdr.output_count > XRING_NPU_NBG_MAX_TENSORS)
        return -EBADMSG;
    if (hdr.input_count != nbg->input_count || hdr.output_count != nbg->output_count)
        return -EINVAL;
    if (hdr.io_patch_count == 0u ||
        hdr.io_patch_count > XRING_NPU_CMD_BUNDLE_MAX_PATCHES ||
        (uint64_t)hdr.io_patch_count < (uint64_t)hdr.input_count + (uint64_t)hdr.output_count)
        return -EBADMSG;

    tables_end = (uint64_t)sizeof(hdr) +
                 (uint64_t)hdr.cmd_seg_count * sizeof(struct xring_npu_cmd_bundle_seg) +
                 (uint64_t)hdr.subtask_count * sizeof(struct xring_npu_cmd_bundle_subtask) +
                 (uint64_t)hdr.io_patch_count * sizeof(struct xring_npu_cmd_bundle_iopatch);
    if ((uint64_t)hdr.payload_offset != tables_end ||
        hdr.payload_bytes == 0u ||
        (uint64_t)hdr.payload_offset + (uint64_t)hdr.payload_bytes != (uint64_t)len)
        return -EBADMSG;

    {
        size_t off = sizeof(hdr);
        for (i = 0u; i < hdr.cmd_seg_count; i++) {
            memcpy(&segs[i], buf + off, sizeof(segs[i]));
            off += sizeof(segs[i]);
            if (segs[i].payload_len == 0u ||
                (uint64_t)segs[i].payload_off + (uint64_t)segs[i].payload_len > (uint64_t)hdr.payload_bytes)
                return -EBADMSG;
            if ((segs[i].map_flags & ~XRING_NPU_MAP_FLAG_ALL) != 0u)
                return -EBADMSG;
            if (segs[i].map_flags != 0u &&
                (segs[i].map_flags & XRING_NPU_MAP_FLAG_NPU) == 0u)
                return -EBADMSG;
        }
        for (i = 0u; i < hdr.subtask_count; i++) {
            uint32_t active_slots = 0u;
            memcpy(&sts[i], buf + off, sizeof(sts[i]));
            off += sizeof(sts[i]);
            for (d = 0u; d < 3u; d++) {
                if (sts[i].cmd_seg_idx[d] != XRING_NPU_CMD_BUNDLE_SEG_UNUSED) {
                    if (sts[i].cmd_seg_idx[d] >= hdr.cmd_seg_count)
                        return -EBADMSG;
                    active_slots++;
                }
            }
            if (active_slots == 0u)
                return -EBADMSG;
            if ((uint64_t)sts[i].io_patch_start + (uint64_t)sts[i].io_patch_count >
                (uint64_t)hdr.io_patch_count)
                return -EBADMSG;
        }
        for (i = 0u; i < hdr.io_patch_count; i++) {
            bool is_in;
            memcpy(&ips[i], buf + off, sizeof(ips[i]));
            off += sizeof(ips[i]);
            if (ips[i].type == 0u || ips[i].type == XRING_NPU_IOPATCH_TYPE_INPUT)
                is_in = true;
            else if (ips[i].type == 1u || ips[i].type == XRING_NPU_IOPATCH_TYPE_OUTPUT)
                is_in = false;
            else
                return -EBADMSG;
            if (is_in && ips[i].tensor_index >= hdr.input_count)
                return -EBADMSG;
            if (!is_in && ips[i].tensor_index >= hdr.output_count)
                return -EBADMSG;
            if (ips[i].cmd_seg_idx >= hdr.cmd_seg_count)
                return -EBADMSG;
            if (segs[ips[i].cmd_seg_idx].map_flags != 0u &&
                (segs[ips[i].cmd_seg_idx].map_flags & XRING_NPU_MAP_FLAG_MCU) == 0u)
                return -EBADMSG;
            if ((ips[i].cmd_byte_offset & 3u) != 0u)
                return -EBADMSG;
            if ((uint64_t)ips[i].cmd_byte_offset + 4u > (uint64_t)segs[ips[i].cmd_seg_idx].payload_len)
                return -EBADMSG;
            if (ips[i].transformed > XRING_NPU_IOPATCH_TRANSFORM_SHIFT6)
                return -EBADMSG;
        }

        /* Require subtask-referenced io_patches to cover EVERY input and output tensor. */
        {
            bool in_covered[XRING_NPU_NBG_MAX_TENSORS];
            bool out_covered[XRING_NPU_NBG_MAX_TENSORS];
            uint32_t p;

            memset(in_covered, 0, sizeof(in_covered));
            memset(out_covered, 0, sizeof(out_covered));
            for (i = 0u; i < hdr.subtask_count; i++) {
                for (p = 0u; p < sts[i].io_patch_count; p++) {
                    const struct xring_npu_cmd_bundle_iopatch *ip =
                        &ips[sts[i].io_patch_start + p];
                    bool is_in = (ip->type == 0u || ip->type == XRING_NPU_IOPATCH_TYPE_INPUT);
                    if (is_in)
                        in_covered[ip->tensor_index] = true;
                    else
                        out_covered[ip->tensor_index] = true;
                }
            }
            for (i = 0u; i < hdr.input_count; i++) {
                if (!in_covered[i])
                    return -EBADMSG;
            }
            for (i = 0u; i < hdr.output_count; i++) {
                if (!out_covered[i])
                    return -EBADMSG;
            }
        }
    }

    *out_hdr = hdr;
    return 0;
}

XRING_NPU_API int xring_npu_cmd_bundle_synth_simple(
    const struct xring_npu_nbg_info *nbg_info,
    const uint8_t *cmd_payload, uint32_t cmd_payload_len,
    uint8_t **out_buf, size_t *out_len)
{
    struct xring_npu_cmd_bundle_hdr hdr;
    struct xring_npu_cmd_bundle_seg seg;
    struct xring_npu_cmd_bundle_subtask st;
    struct xring_npu_cmd_bundle_iopatch ips[XRING_NPU_CMD_BUNDLE_MAX_PATCHES];
    uint64_t need_patches;
    uint32_t patch_cnt = 0u;
    uint32_t i;
    size_t total_len;
    size_t off = 0u;
    uint8_t *buf;

    if (!nbg_info || !cmd_payload || cmd_payload_len < 16u || !out_buf || !out_len)
        return -EINVAL;
    *out_buf = NULL;
    *out_len = 0u;

    if (nbg_info->core_count == 0u || nbg_info->core_count > XRING_NPU_CORE_COUNT ||
        nbg_info->input_count == 0u || nbg_info->output_count == 0u)
        return -EINVAL;
    if (nbg_info->vip_sram_size > xring_npu_vip_sram_quota_for_cores(nbg_info->core_count))
        return -ENOMEM;

    need_patches = (uint64_t)nbg_info->input_count + (uint64_t)nbg_info->output_count;
    if (need_patches > (uint64_t)XRING_NPU_CMD_BUNDLE_MAX_PATCHES)
        return -EINVAL;
    if (need_patches * 4u > (uint64_t)cmd_payload_len)
        return -EINVAL;

    memset(ips, 0, sizeof(ips));
    for (i = 0u; i < nbg_info->input_count; i++) {
        ips[patch_cnt].type = XRING_NPU_IOPATCH_TYPE_INPUT;
        ips[patch_cnt].tensor_index = i;
        ips[patch_cnt].cmd_seg_idx = 0u;
        ips[patch_cnt].cmd_byte_offset = patch_cnt * 4u;
        ips[patch_cnt].transformed = XRING_NPU_IOPATCH_TRANSFORM_DIRECT;
        patch_cnt++;
    }
    for (i = 0u; i < nbg_info->output_count; i++) {
        ips[patch_cnt].type = XRING_NPU_IOPATCH_TYPE_OUTPUT;
        ips[patch_cnt].tensor_index = i;
        ips[patch_cnt].cmd_seg_idx = 0u;
        ips[patch_cnt].cmd_byte_offset = patch_cnt * 4u;
        ips[patch_cnt].transformed = XRING_NPU_IOPATCH_TRANSFORM_DIRECT;
        patch_cnt++;
    }

    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = XRING_NPU_CMD_BUNDLE_MAGIC_LE;
    hdr.version = XRING_NPU_CMD_BUNDLE_VERSION_1;
    hdr.flags = XRING_NPU_CMD_BUNDLE_F_PATCHIO;
    hdr.core_count = nbg_info->core_count;
    hdr.vip_sram_size = nbg_info->vip_sram_size;
    hdr.timeout_ms = XRING_NPU_RPMSG_WAIT_TIMEOUT_MS;
    hdr.task_type = 0u;
    hdr.work_mode = 0u;
    hdr.cmd_seg_count = 1u;
    hdr.subtask_count = 1u;
    hdr.io_patch_count = patch_cnt;
    hdr.input_count = nbg_info->input_count;
    hdr.output_count = nbg_info->output_count;
    hdr.payload_offset = (uint32_t)(sizeof(hdr) + sizeof(seg) + sizeof(st) +
                                    (size_t)patch_cnt * sizeof(ips[0]));
    hdr.payload_bytes = cmd_payload_len;

    total_len = (size_t)hdr.payload_offset + (size_t)cmd_payload_len;
    if (total_len > XRING_NPU_CMD_BUNDLE_MAX_BYTES)
        return -EFBIG;

    memset(&seg, 0, sizeof(seg));
    seg.seg_id = 0u;
    seg.map_flags = XRING_NPU_MAP_FLAG_ALL;
    seg.payload_off = 0u;
    seg.payload_len = cmd_payload_len;

    memset(&st, 0, sizeof(st));
    st.flags = 0u;
    st.cmd_seg_idx[0] = 0u;
    st.cmd_seg_idx[1] = XRING_NPU_CMD_BUNDLE_SEG_UNUSED;
    st.cmd_seg_idx[2] = XRING_NPU_CMD_BUNDLE_SEG_UNUSED;
    st.io_patch_start = 0u;
    st.io_patch_count = patch_cnt;

    buf = (uint8_t *)calloc(1u, total_len);
    if (!buf)
        return -ENOMEM;

    memcpy(buf + off, &hdr, sizeof(hdr)); off += sizeof(hdr);
    memcpy(buf + off, &seg, sizeof(seg)); off += sizeof(seg);
    memcpy(buf + off, &st, sizeof(st)); off += sizeof(st);
    if (patch_cnt > 0u) {
        memcpy(buf + off, ips, (size_t)patch_cnt * sizeof(ips[0]));
        off += (size_t)patch_cnt * sizeof(ips[0]);
    }
    memcpy(buf + off, cmd_payload, cmd_payload_len);

    hdr.crc32 = xring_npu_crc32(buf, total_len);
    memcpy(buf, &hdr, sizeof(hdr));

    *out_buf = buf;
    *out_len = total_len;
    return 0;
}

struct hw_bundle_ctx {
    struct xring_npu_cmd_bundle_hdr     bhdr;
    struct xring_npu_cmd_bundle_seg     bsegs[XRING_NPU_CMD_BUNDLE_MAX_SEGS];
    struct xring_npu_cmd_bundle_subtask bsts[XRING_NPU_CMD_BUNDLE_MAX_SUBTASKS];
    struct xring_npu_cmd_bundle_iopatch bips[XRING_NPU_CMD_BUNDLE_MAX_PATCHES];

    struct xring_npu_dmabuf   in_db[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_buf_info in_map[XRING_NPU_NBG_MAX_TENSORS];
    bool                      in_write_started[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_dmabuf   out_db[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_buf_info out_map[XRING_NPU_NBG_MAX_TENSORS];
    bool                      out_write_started[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_dmabuf   seg_db[XRING_NPU_CMD_BUNDLE_MAX_SEGS];
    struct xring_npu_buf_info seg_map[XRING_NPU_CMD_BUNDLE_MAX_SEGS];
    bool                      seg_write_started[XRING_NPU_CMD_BUNDLE_MAX_SEGS];
    struct xring_npu_dmabuf   patchio_db;
    struct xring_npu_buf_info patchio_map;
    bool                      patchio_write_started;
    struct xring_npu_dmabuf   ntd_db;
    struct xring_npu_buf_info ntd_map;
    bool                      ntd_write_started;

    uint32_t in_vip_das[XRING_NPU_NBG_MAX_TENSORS];
    uint32_t out_vip_das[XRING_NPU_NBG_MAX_TENSORS];
    uint32_t seg_mcu_vas[XRING_NPU_CMD_BUNDLE_MAX_SEGS];
    uint32_t seg_sizes[XRING_NPU_CMD_BUNDLE_MAX_SEGS];
    int32_t  seg_mcu_sids[XRING_NPU_CMD_BUNDLE_MAX_SEGS];
    int32_t  seg_mcu_ssids[XRING_NPU_CMD_BUNDLE_MAX_SEGS];
    int32_t  seg_npu_sids[XRING_NPU_CMD_BUNDLE_MAX_SEGS];
    int32_t  seg_npu_ssids[XRING_NPU_CMD_BUNDLE_MAX_SEGS];

    uint32_t ip_off[XRING_NPU_CMD_BUNDLE_MAX_PATCHES];
    uint32_t ip_src_off[XRING_NPU_CMD_BUNDLE_MAX_PATCHES];
    uint32_t ip_xform[XRING_NPU_CMD_BUNDLE_MAX_PATCHES];
    struct xring_npu_iopatch_spec ip_specs[XRING_NPU_CMD_BUNDLE_MAX_PATCHES];
    struct xring_npu_subtask_spec st_specs[XRING_NPU_CMD_BUNDLE_MAX_SUBTASKS];
};

XRING_NPU_API int xring_npu_session_exec_hw_bundle(
    struct xring_npu_session *sess,
    const struct xring_npu_hw_exec_req *req,
    struct xring_npu_hw_exec_result *out_res)
{
    struct hw_bundle_ctx *ctx = NULL;
    struct xring_npu_ntd_cmd_para_spec cp_spec;
    struct xring_npu_vtd_spec vtd_spec;
    struct xring_npu_ntd_spec ntd_spec;
    struct xring_npu_patchio_net pio_net;
    struct rpmsg_4phase_params r4p;
    struct rpmsg_4phase_out r4o;
    uint32_t patchio_raw = 0u, patchio_aligned = 0u;
    uint32_t ntd_raw = 0u, ntd_aligned = 0u;
    bool use_patchio = false;
    uint32_t i, d;
    int rc;

    if (out_res)
        memset(out_res, 0, sizeof(*out_res));
    if (!sess || !req || !req->nbg_info)
        return -EINVAL;
    /* Fail-Closed: raw .nb without linked VIP command stream bundle MUST return -ENOTSUP. */
    if (!req->cmd_bundle || req->cmd_bundle_len == 0u)
        return -ENOTSUP;
    if ((uint32_t)req->perf_level > (uint32_t)XRING_NPU_PERF_MAX || req->priority > 3u)
        return -EINVAL;
    if (req->num_inputs != req->nbg_info->input_count ||
        req->num_outputs != req->nbg_info->output_count ||
        req->num_inputs == 0u || req->num_inputs > XRING_NPU_NBG_MAX_TENSORS ||
        req->num_outputs == 0u || req->num_outputs > XRING_NPU_NBG_MAX_TENSORS ||
        !req->inputs || !req->outputs)
        return -EINVAL;

    for (i = 0u; i < req->num_inputs; i++) {
        if (!req->inputs[i].in_data ||
            (uint64_t)req->inputs[i].in_len != req->nbg_info->inputs[i].byte_size ||
            req->inputs[i].in_len == 0u ||
            req->inputs[i].in_len > XRING_NPU_NBG_MAX_TENSOR_BYTES)
            return -EINVAL;
    }
    for (i = 0u; i < req->num_outputs; i++) {
        if (!req->outputs[i].out_data ||
            (uint64_t)req->outputs[i].out_len != req->nbg_info->outputs[i].byte_size ||
            req->outputs[i].out_len == 0u ||
            req->outputs[i].out_len > XRING_NPU_NBG_MAX_TENSOR_BYTES)
            return -EINVAL;
    }

    ctx = (struct hw_bundle_ctx *)calloc(1u, sizeof(*ctx));
    if (!ctx)
        return -ENOMEM;
    for (i = 0u; i < XRING_NPU_NBG_MAX_TENSORS; i++) {
        ctx->in_db[i].fd = -1;
        ctx->out_db[i].fd = -1;
    }
    for (i = 0u; i < XRING_NPU_CMD_BUNDLE_MAX_SEGS; i++)
        ctx->seg_db[i].fd = -1;
    ctx->patchio_db.fd = -1;
    ctx->ntd_db.fd = -1;

    rc = parse_cmd_bundle_strict(req->cmd_bundle, req->cmd_bundle_len, req->nbg_info,
                                 &ctx->bhdr, ctx->bsegs, ctx->bsts, ctx->bips);
    if (rc != 0) {
        free(ctx);
        return rc;
    }

    pthread_mutex_lock(&sess->lock);

    if (sess->tainted) {
        rc = session_taint_error_locked(sess);
        goto cleanup_locked;
    }

    rc = ensure_powered_locked(sess);
    if (rc != 0)
        goto cleanup_locked;

    if (req->perf_level != XRING_NPU_PERF_IDLE) {
        rc = apply_freq_locked(sess, xring_npu_perf_level_to_hz(req->perf_level));
        if (rc != 0)
            goto cleanup_locked;
    }

    use_patchio = ((ctx->bhdr.flags & XRING_NPU_CMD_BUNDLE_F_PATCHIO) != 0u);
    {
        uint32_t need_slots = req->num_inputs + req->num_outputs +
                              ctx->bhdr.cmd_seg_count + (use_patchio ? 1u : 0u) + 1u;
        if (sess->active_buffers + need_slots > XRING_NPU_MAX_BUF_SLOTS) {
            rc = -ENOSPC;
            goto cleanup_locked;
        }
    }

    /*
     * DMA-BUF cache maintenance MUST follow HDEV_DMA_BUFF_MAP (attach+map) so
     * system_heap.c begin/end_cpu_access iterates active mapped attachments.
     * Sequence per buffer: alloc -> map(0x7) -> SYNC_START|WRITE -> CPU write -> SYNC_END|WRITE.
     */
    /* 1. Allocate, SMMU-map (0x7), populate, and flush input DMA-BUFs. */
    for (i = 0u; i < req->num_inputs; i++) {
        rc = dmabuf_alloc_locked(sess, (uint32_t)req->inputs[i].in_len, &ctx->in_db[i]);
        if (rc != 0)
            goto cleanup_locked;
        rc = buf_map_dmabuf_locked(sess, ctx->in_db[i].fd, ctx->in_db[i].size,
                                   XRING_NPU_MAP_FLAG_ALL, XRING_NPU_IOMMU_PROT_DEFAULT,
                                   true, &ctx->in_map[i]);
        if (rc != 0)
            goto cleanup_locked;
        rc = dmabuf_write_sync_begin_locked(sess, ctx->in_db[i].fd, &ctx->in_write_started[i]);
        if (rc != 0)
            goto cleanup_locked;
        memcpy(ctx->in_db[i].cpu_ptr, req->inputs[i].in_data, req->inputs[i].in_len);
        rc = dmabuf_write_sync_end_locked(sess, ctx->in_db[i].fd, &ctx->in_write_started[i]);
        if (rc != 0)
            goto cleanup_locked;
        ctx->in_vip_das[i] = ctx->in_map[i].vip_da;
    }

    /* 2. Allocate, SMMU-map (0x7), zero, and flush output DMA-BUFs. */
    for (i = 0u; i < req->num_outputs; i++) {
        rc = dmabuf_alloc_locked(sess, (uint32_t)req->outputs[i].out_len, &ctx->out_db[i]);
        if (rc != 0)
            goto cleanup_locked;
        rc = buf_map_dmabuf_locked(sess, ctx->out_db[i].fd, ctx->out_db[i].size,
                                   XRING_NPU_MAP_FLAG_ALL, XRING_NPU_IOMMU_PROT_DEFAULT,
                                   true, &ctx->out_map[i]);
        if (rc != 0)
            goto cleanup_locked;
        rc = dmabuf_write_sync_begin_locked(sess, ctx->out_db[i].fd, &ctx->out_write_started[i]);
        if (rc != 0)
            goto cleanup_locked;
        memset(ctx->out_db[i].cpu_ptr, 0, ctx->out_db[i].size);
        rc = dmabuf_write_sync_end_locked(sess, ctx->out_db[i].fd, &ctx->out_write_started[i]);
        if (rc != 0)
            goto cleanup_locked;
        ctx->out_vip_das[i] = ctx->out_map[i].vip_da;
    }

    /* 3. Allocate, SMMU-map (0x7), populate, and flush command-bundle segments. */
    for (i = 0u; i < ctx->bhdr.cmd_seg_count; i++) {
        uint32_t mflags = (ctx->bsegs[i].map_flags != 0u)
                          ? ctx->bsegs[i].map_flags : XRING_NPU_MAP_FLAG_ALL;
        const uint8_t *seg_src = req->cmd_bundle + ctx->bhdr.payload_offset + ctx->bsegs[i].payload_off;
        rc = dmabuf_alloc_locked(sess, ctx->bsegs[i].payload_len, &ctx->seg_db[i]);
        if (rc != 0)
            goto cleanup_locked;
        rc = buf_map_dmabuf_locked(sess, ctx->seg_db[i].fd, ctx->seg_db[i].size,
                                   mflags, XRING_NPU_IOMMU_PROT_DEFAULT,
                                   true, &ctx->seg_map[i]);
        if (rc != 0)
            goto cleanup_locked;
        rc = dmabuf_write_sync_begin_locked(sess, ctx->seg_db[i].fd, &ctx->seg_write_started[i]);
        if (rc != 0)
            goto cleanup_locked;
        memcpy(ctx->seg_db[i].cpu_ptr, seg_src, ctx->bsegs[i].payload_len);
        rc = dmabuf_write_sync_end_locked(sess, ctx->seg_db[i].fd, &ctx->seg_write_started[i]);
        if (rc != 0)
            goto cleanup_locked;
        ctx->seg_mcu_vas[i] = ctx->seg_map[i].mcu_da;
        ctx->seg_sizes[i] = (uint32_t)ctx->seg_db[i].size;
        ctx->seg_mcu_sids[i] = ctx->seg_map[i].mcu_sid;
        ctx->seg_mcu_ssids[i] = ctx->seg_map[i].mcu_ssid;
        ctx->seg_npu_sids[i] = ctx->seg_map[i].vip_sid;
        ctx->seg_npu_ssids[i] = ctx->seg_map[i].vip_ssid;
    }

    /* 4. Allocate, SMMU-map (0x7), serialize, and flush PatchIO buffer if enabled. */
    if (use_patchio) {
        memset(&pio_net, 0, sizeof(pio_net));
        pio_net.in_cnt = req->num_inputs;
        pio_net.in_vip_da = ctx->in_vip_das;
        pio_net.out_cnt = req->num_outputs;
        pio_net.out_vip_da = ctx->out_vip_das;

        rc = xring_npu_patchio_serialize(&pio_net, 1u, NULL, 0u, &patchio_raw, &patchio_aligned);
        if (rc != 0)
            goto cleanup_locked;
        rc = dmabuf_alloc_locked(sess, patchio_aligned, &ctx->patchio_db);
        if (rc != 0)
            goto cleanup_locked;
        rc = buf_map_dmabuf_locked(sess, ctx->patchio_db.fd, ctx->patchio_db.size,
                                   XRING_NPU_MAP_FLAG_ALL, XRING_NPU_IOMMU_PROT_DEFAULT,
                                   true, &ctx->patchio_map);
        if (rc != 0)
            goto cleanup_locked;
        rc = dmabuf_write_sync_begin_locked(sess, ctx->patchio_db.fd, &ctx->patchio_write_started);
        if (rc != 0)
            goto cleanup_locked;
        rc = xring_npu_patchio_serialize(&pio_net, 1u, (uint8_t *)ctx->patchio_db.cpu_ptr,
                                         ctx->patchio_db.size, &patchio_raw, &patchio_aligned);
        if (rc != 0)
            goto cleanup_locked;
        rc = dmabuf_write_sync_end_locked(sess, ctx->patchio_db.fd, &ctx->patchio_write_started);
        if (rc != 0)
            goto cleanup_locked;
    }

    /* 5. Assemble NTD spec, allocate/map NTD DMA-BUF, relocate 32-bit mcu_va, and sync. */
    for (i = 0u; i < ctx->bhdr.io_patch_count; i++) {
        bool is_in = (ctx->bips[i].type == 0u || ctx->bips[i].type == XRING_NPU_IOPATCH_TYPE_INPUT);
        uint32_t raw_sz = (uint32_t)(is_in ? req->inputs[ctx->bips[i].tensor_index].in_len
                                           : req->outputs[ctx->bips[i].tensor_index].out_len);
        uint32_t sz64;
        uint32_t seg_i = ctx->bips[i].cmd_seg_idx;
        if (raw_sz > UINT32_MAX - 63u) {
            rc = -EOVERFLOW;
            goto cleanup_locked;
        }
        sz64 = (raw_sz + 63u) & ~63u;
        if (ctx->seg_map[seg_i].mcu_da == 0u) {
            rc = -EINVAL;
            goto cleanup_locked;
        }
        if ((uint64_t)ctx->seg_map[seg_i].mcu_da + (uint64_t)ctx->bips[i].cmd_byte_offset >
            (uint64_t)UINT32_MAX) {
            rc = -EOVERFLOW;
            goto cleanup_locked;
        }
        ctx->ip_off[i] = ctx->seg_map[seg_i].mcu_da + ctx->bips[i].cmd_byte_offset;
        ctx->ip_src_off[i] = 0u;
        ctx->ip_xform[i] = ctx->bips[i].transformed;
        ctx->ip_specs[i].type = is_in ? XRING_NPU_IOPATCH_TYPE_INPUT : XRING_NPU_IOPATCH_TYPE_OUTPUT;
        ctx->ip_specs[i].index = ctx->bips[i].tensor_index;
        ctx->ip_specs[i].size_align64 = sz64;
        ctx->ip_specs[i].count = 1u;
        ctx->ip_specs[i].offsets = &ctx->ip_off[i];
        ctx->ip_specs[i].src_offsets = &ctx->ip_src_off[i];
        ctx->ip_specs[i].transformed = &ctx->ip_xform[i];
    }
    for (i = 0u; i < ctx->bhdr.subtask_count; i++) {
        ctx->st_specs[i].flags = ctx->bsts[i].flags;
        ctx->st_specs[i].io_patch_count = ctx->bsts[i].io_patch_count;
        ctx->st_specs[i].io_patches = (ctx->bsts[i].io_patch_count > 0u)
                                      ? &ctx->ip_specs[ctx->bsts[i].io_patch_start] : NULL;
        for (d = 0u; d < 3u; d++) {
            uint32_t sidx = ctx->bsts[i].cmd_seg_idx[d];
            if (sidx != XRING_NPU_CMD_BUNDLE_SEG_UNUSED) {
                ctx->st_specs[i].cmd_desc[d].id_or_addr = ctx->bsegs[sidx].seg_id;
                ctx->st_specs[i].cmd_desc[d].physical_vip_da = ctx->seg_map[sidx].vip_da;
                ctx->st_specs[i].cmd_desc[d].size = ctx->bsegs[sidx].payload_len;
            }
        }
    }

    memset(&cp_spec, 0, sizeof(cp_spec));
    cp_spec.num = ctx->bhdr.cmd_seg_count;
    cp_spec.mcu_vas = ctx->seg_mcu_vas;
    cp_spec.sizes = ctx->seg_sizes;
    cp_spec.mcu_sids = ctx->seg_mcu_sids;
    cp_spec.mcu_ssids = ctx->seg_mcu_ssids;
    cp_spec.npu_sids = ctx->seg_npu_sids;
    cp_spec.npu_ssids = ctx->seg_npu_ssids;

    memset(&vtd_spec, 0, sizeof(vtd_spec));
    vtd_spec.core_count = ctx->bhdr.core_count;
    for (i = 0u; i < ctx->bhdr.core_count; i++)
        vtd_spec.core_id[i] = i;
    vtd_spec.vip_sram_size = ctx->bhdr.vip_sram_size;
    vtd_spec.priority = req->priority;
    vtd_spec.timeout = (ctx->bhdr.timeout_ms != 0u)
                       ? ctx->bhdr.timeout_ms : XRING_NPU_RPMSG_WAIT_TIMEOUT_MS;
    vtd_spec.task_type = ctx->bhdr.task_type;
    vtd_spec.cmd_desc[0].id_or_addr = ctx->bsegs[0].seg_id;
    vtd_spec.cmd_desc[0].physical_vip_da = ctx->seg_map[0].vip_da;
    vtd_spec.cmd_desc[0].size = ctx->bsegs[0].payload_len;
    vtd_spec.subtask_count = ctx->bhdr.subtask_count;
    vtd_spec.subtasks = ctx->st_specs;

    memset(&ntd_spec, 0, sizeof(ntd_spec));
    ntd_spec.work_mode = ctx->bhdr.work_mode;
    ntd_spec.priority = req->priority;
    ntd_spec.network_num = 1u;
    ntd_spec.set_core = 0u; /* boolean core-pinning flag (libNPURuntime TaskImpl::Create), not core_count */
    ntd_spec.cmd_paras = &cp_spec;
    ntd_spec.vtds = &vtd_spec;

    rc = xring_npu_ntd_serialize(&ntd_spec, 0u, NULL, 0u, &ntd_raw, &ntd_aligned);
    if (rc != 0)
        goto cleanup_locked;
    rc = dmabuf_alloc_locked(sess, ntd_aligned, &ctx->ntd_db);
    if (rc != 0)
        goto cleanup_locked;
    rc = buf_map_dmabuf_locked(sess, ctx->ntd_db.fd, ctx->ntd_db.size,
                               XRING_NPU_MAP_FLAG_ALL, XRING_NPU_IOMMU_PROT_DEFAULT,
                               true, &ctx->ntd_map);
    if (rc != 0)
        goto cleanup_locked;
    rc = dmabuf_write_sync_begin_locked(sess, ctx->ntd_db.fd, &ctx->ntd_write_started);
    if (rc != 0)
        goto cleanup_locked;
    rc = xring_npu_ntd_serialize(&ntd_spec, ctx->ntd_map.mcu_da,
                                 (uint8_t *)ctx->ntd_db.cpu_ptr, ctx->ntd_db.size,
                                 &ntd_raw, &ntd_aligned);
    if (rc != 0)
        goto cleanup_locked;
    rc = dmabuf_write_sync_end_locked(sess, ctx->ntd_db.fd, &ctx->ntd_write_started);
    if (rc != 0)
        goto cleanup_locked;

    /* 6. Run full 4-phase RPMSG transaction (CREATE_STREAM -> SUBMIT -> LAUNCH -> CANCEL -> EXIT). */
    memset(&r4p, 0, sizeof(r4p));
    r4p.ntd_mcu_va = ctx->ntd_map.mcu_da;
    r4p.ntd_len = ntd_aligned; /* 4 KiB page-aligned backing length */
    r4p.mcu_sid = ctx->ntd_map.mcu_sid;
    r4p.mcu_ssid = ctx->ntd_map.mcu_ssid;
    r4p.npu_sid = ctx->ntd_map.vip_sid;
    r4p.npu_ssid = ctx->ntd_map.vip_ssid;
    r4p.ddr_freq = req->ddr_freq;
    r4p.npu_freq = sess->voted_freq_hz / 1000000u; /* RPMSG wire unit is MHz */
    r4p.frame_num = 1u;
    r4p.trigger_vtd_num = 1u;
    r4p.vtd_ids[0] = 0u;
    r4p.patch_io_flag = use_patchio ? 1u : 0u;
    r4p.vtd_patchio_va = use_patchio ? ctx->patchio_map.mcu_da : 0u;
    r4p.vtd_patchio_len = use_patchio ? patchio_aligned : 0u;

    {
        int ctrl_fd = sess->rpmsg_fd;
        if (sess->closing || !sess->powered_on || ctrl_fd < 0) {
            rc = -ENODEV;
        } else {
            for (i = 0u; i < XRING_NPU_NBG_MAX_TENSORS; i++) {
                pin_buf_handle_locked(sess, ctx->in_map[i].handle, +1);
                pin_buf_handle_locked(sess, ctx->out_map[i].handle, +1);
            }
            for (i = 0u; i < XRING_NPU_CMD_BUNDLE_MAX_SEGS; i++)
                pin_buf_handle_locked(sess, ctx->seg_map[i].handle, +1);
            pin_buf_handle_locked(sess, ctx->patchio_map.handle, +1);
            pin_buf_handle_locked(sess, ctx->ntd_map.handle, +1);
            sess->active_hw_ops++;
            pthread_mutex_unlock(&sess->lock);

            rc = rpmsg_exec_4phase_unlocked(sess, ctrl_fd, &r4p, 0u, &r4o);

            pthread_mutex_lock(&sess->lock);
            pin_buf_handle_locked(sess, ctx->ntd_map.handle, -1);
            pin_buf_handle_locked(sess, ctx->patchio_map.handle, -1);
            for (i = 0u; i < XRING_NPU_CMD_BUNDLE_MAX_SEGS; i++)
                pin_buf_handle_locked(sess, ctx->seg_map[i].handle, -1);
            for (i = 0u; i < XRING_NPU_NBG_MAX_TENSORS; i++) {
                pin_buf_handle_locked(sess, ctx->out_map[i].handle, -1);
                pin_buf_handle_locked(sess, ctx->in_map[i].handle, -1);
            }
            hw_op_release_locked(sess);
        }
    }
    if (out_res) {
        out_res->stream_id = r4o.stream_id;
        out_res->task_id = r4o.task_id;
        out_res->fw_status = r4o.fw_status;
        out_res->voted_freq_hz = sess->voted_freq_hz;
        out_res->ntd_mcu_va = ctx->ntd_map.mcu_da;
        out_res->ntd_len = ntd_aligned;
        out_res->patchio_mcu_va = use_patchio ? ctx->patchio_map.mcu_da : 0u;
        out_res->patchio_len = use_patchio ? patchio_aligned : 0u;
        out_res->ts_recv = r4o.ts_recv;
        out_res->ts_fw = r4o.ts_fw;
        out_res->ts_hw = r4o.ts_hw;
        out_res->hw_time_us = r4o.hw_time_us;
    }
    if (rc != 0)
        goto cleanup_locked;

    /* 7. Post-inference SYNC_START/END on outputs and strict error propagation (P1-15). */
    {
        int read_rc = 0;
        for (i = 0u; i < req->num_outputs; i++) {
            int src = dmabuf_sync_locked(sess, ctx->out_db[i].fd,
                                         XRING_NPU_DMA_BUF_SYNC_START | XRING_NPU_DMA_BUF_SYNC_READ);
            if (src != 0) {
                if (read_rc == 0)
                    read_rc = src;
                break;
            }
            memcpy(req->outputs[i].out_data, ctx->out_db[i].cpu_ptr, req->outputs[i].out_len);
            {
                int erc = dmabuf_sync_locked(sess, ctx->out_db[i].fd,
                                             XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_READ);
                if (erc != 0) {
                    if (read_rc == 0)
                        read_rc = erc;
                    break;
                }
            }
        }
        if (read_rc != 0) {
            rc = read_rc;
            goto cleanup_locked;
        }
    }

    sess->jobs_completed++;
    sess->idle_since_ms = sess_now_ms(sess);
    rc = 0;

cleanup_locked:
    if (ctx->ntd_write_started) {
        int erc = dmabuf_write_sync_end_locked(sess, ctx->ntd_db.fd, &ctx->ntd_write_started);
        if (rc == 0 && erc != 0) rc = erc;
    }
    {
        int urc = unmap_and_release_dmabuf_locked(sess, &ctx->ntd_map.handle, &ctx->ntd_db);
        if (rc == 0 && urc != 0) rc = urc;
    }

    if (ctx->patchio_write_started) {
        int erc = dmabuf_write_sync_end_locked(sess, ctx->patchio_db.fd, &ctx->patchio_write_started);
        if (rc == 0 && erc != 0) rc = erc;
    }
    {
        int urc = unmap_and_release_dmabuf_locked(sess, &ctx->patchio_map.handle, &ctx->patchio_db);
        if (rc == 0 && urc != 0) rc = urc;
    }

    for (i = 0u; i < XRING_NPU_CMD_BUNDLE_MAX_SEGS; i++) {
        if (ctx->seg_write_started[i]) {
            int erc = dmabuf_write_sync_end_locked(sess, ctx->seg_db[i].fd, &ctx->seg_write_started[i]);
            if (rc == 0 && erc != 0) rc = erc;
        }
        {
            int urc = unmap_and_release_dmabuf_locked(sess, &ctx->seg_map[i].handle, &ctx->seg_db[i]);
            if (rc == 0 && urc != 0) rc = urc;
        }
    }
    for (i = 0u; i < XRING_NPU_NBG_MAX_TENSORS; i++) {
        if (ctx->out_write_started[i]) {
            int erc = dmabuf_write_sync_end_locked(sess, ctx->out_db[i].fd, &ctx->out_write_started[i]);
            if (rc == 0 && erc != 0) rc = erc;
        }
        {
            int urc = unmap_and_release_dmabuf_locked(sess, &ctx->out_map[i].handle, &ctx->out_db[i]);
            if (rc == 0 && urc != 0) rc = urc;
        }
        if (ctx->in_write_started[i]) {
            int erc = dmabuf_write_sync_end_locked(sess, ctx->in_db[i].fd, &ctx->in_write_started[i]);
            if (rc == 0 && erc != 0) rc = erc;
        }
        {
            int urc = unmap_and_release_dmabuf_locked(sess, &ctx->in_map[i].handle, &ctx->in_db[i]);
            if (rc == 0 && urc != 0) rc = urc;
        }
    }

    pthread_mutex_unlock(&sess->lock);
    free(ctx);
    return rc;
}

/* ---------------- Independent Bare .nb Auto-Link -> 4-Phase RPMSG Hardware Execution ---------------- */

struct hw_nbg_ctx {
    struct xring_npu_nbg_info        nbg_info;
    struct xring_npu_vip_hw_cfg      hw_cfg;
    struct xring_npu_vip_mem_sizes   sizes;
    struct xring_npu_vip_link_result link_res;

    struct xring_npu_dmabuf   in_db[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_buf_info in_map[XRING_NPU_NBG_MAX_TENSORS];
    bool                      in_write_started[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_dmabuf   out_db[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_buf_info out_map[XRING_NPU_NBG_MAX_TENSORS];
    bool                      out_write_started[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_dmabuf   role_db[XRING_NPU_VIP_ROLE_COUNT];
    struct xring_npu_buf_info role_map[XRING_NPU_VIP_ROLE_COUNT];
    bool                      role_write_started[XRING_NPU_VIP_ROLE_COUNT];
    struct xring_npu_dmabuf   patchio_db;
    struct xring_npu_buf_info patchio_map;
    bool                      patchio_write_started;
    struct xring_npu_dmabuf   ntd_db;
    struct xring_npu_buf_info ntd_map;
    bool                      ntd_write_started;

    uint32_t in_vip_das[XRING_NPU_NBG_MAX_TENSORS];
    uint32_t out_vip_das[XRING_NPU_NBG_MAX_TENSORS];
    uint32_t cp_mcu_vas[XRING_NPU_VIP_ROLE_COUNT];
    uint32_t cp_sizes[XRING_NPU_VIP_ROLE_COUNT];
    int32_t  cp_mcu_sids[XRING_NPU_VIP_ROLE_COUNT];
    int32_t  cp_mcu_ssids[XRING_NPU_VIP_ROLE_COUNT];
    int32_t  cp_npu_sids[XRING_NPU_VIP_ROLE_COUNT];
    int32_t  cp_npu_ssids[XRING_NPU_VIP_ROLE_COUNT];

    struct xring_npu_iopatch_spec ip_specs[XRING_NPU_NTD_MAX_IOPATCHES];
    uint32_t                     *ip_off_arrs[XRING_NPU_NTD_MAX_IOPATCHES];
    uint32_t                     *ip_src_arrs[XRING_NPU_NTD_MAX_IOPATCHES];
    uint32_t                     *ip_xfm_arrs[XRING_NPU_NTD_MAX_IOPATCHES];
};

static int exec_linked_nbg_mapped_locked(struct xring_npu_session *sess,
                                         const uint8_t *nbg_buf,
                                         size_t nbg_len,
                                         const struct xring_npu_vip_link_opts *link_opts,
                                         uint32_t priority,
                                         uint32_t ddr_freq,
                                         uint32_t num_inputs,
                                         const uint32_t *in_vip_das,
                                         uint32_t num_outputs,
                                         const uint32_t *out_vip_das,
                                         uint32_t opt_job_id,
                                         struct rpmsg_4phase_out *out_r4)
{
    struct hw_nbg_ctx *ctx = NULL;
    struct xring_npu_vip_link_opts lopts;
    struct xring_npu_vip_buf_addrs addrs;
    struct xring_npu_patchio_net pio_net;
    struct xring_npu_ntd_cmd_para_spec cp_spec;
    struct xring_npu_vtd_spec vtd_spec;
    struct xring_npu_subtask_spec st_spec;
    struct xring_npu_ntd_spec ntd_spec;
    struct rpmsg_4phase_params r4p;
    uint32_t role_req_sizes[XRING_NPU_VIP_ROLE_COUNT];
    uint32_t active_roles = 0u;
    uint32_t cp_num = 0u;
    uint32_t patchio_raw = 0u, patchio_aligned = 0u;
    uint32_t ntd_raw = 0u, ntd_aligned = 0u;
    uint32_t i, r, g;
    int rc;

    if (out_r4)
        memset(out_r4, 0, sizeof(*out_r4));
    if (!sess || !nbg_buf || nbg_len == 0u || !in_vip_das || !out_vip_das || !out_r4)
        return -EINVAL;
    if (num_inputs == 0u || num_inputs > XRING_NPU_NBG_MAX_TENSORS ||
        num_outputs == 0u || num_outputs > XRING_NPU_NBG_MAX_TENSORS)
        return -ENOTSUP;

    ctx = (struct hw_nbg_ctx *)calloc(1u, sizeof(*ctx));
    if (!ctx)
        return -ENOMEM;

    for (i = 0u; i < XRING_NPU_NBG_MAX_TENSORS; i++) {
        ctx->in_db[i].fd = -1;
        ctx->out_db[i].fd = -1;
    }
    for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++)
        ctx->role_db[r].fd = -1;
    ctx->patchio_db.fd = -1;
    ctx->ntd_db.fd = -1;

    memset(&lopts, 0, sizeof(lopts));
    if (link_opts)
        lopts = *link_opts;
    if (lopts.hw_cfg)
        ctx->hw_cfg = *lopts.hw_cfg;
    else
        xring_npu_vip_hw_cfg_o1_default(&ctx->hw_cfg);
    lopts.hw_cfg = &ctx->hw_cfg;

    rc = xring_npu_vip_calc_sizes(nbg_buf, nbg_len, &ctx->hw_cfg,
                                  lopts.flags, &ctx->nbg_info, &ctx->sizes);
    if (rc != 0)
        goto cleanup;

    if (num_inputs != ctx->nbg_info.input_count ||
        num_outputs != ctx->nbg_info.output_count) {
        rc = -EINVAL;
        goto cleanup;
    }

    role_req_sizes[XRING_NPU_VIP_ROLE_CMD_MEM] = ctx->sizes.cmd_mem_size;
    role_req_sizes[XRING_NPU_VIP_ROLE_INIT_STATES] = ctx->sizes.init_states_size;
    role_req_sizes[XRING_NPU_VIP_ROLE_COEFF_HDR] = ctx->sizes.coeff_hdr_size;
    role_req_sizes[XRING_NPU_VIP_ROLE_COEFF_MEM] = ctx->sizes.coeff_mem_size;
    role_req_sizes[XRING_NPU_VIP_ROLE_MEM_POOL] = ctx->sizes.pool_size;
    role_req_sizes[XRING_NPU_VIP_ROLE_PPU] = ctx->sizes.ppu_size;
    for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++) {
        if (role_req_sizes[r] > 0u)
            active_roles++;
    }

    if (sess->active_buffers + active_roles + 2u > XRING_NPU_MAX_BUF_SLOTS) {
        rc = -ENOSPC;
        goto cleanup;
    }

    /* 1. Allocate and SMMU-map (0x7) all non-empty VIP linker role buffers. */
    memset(&addrs, 0, sizeof(addrs));
    for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++) {
        if (role_req_sizes[r] == 0u)
            continue;
        rc = dmabuf_alloc_locked(sess, role_req_sizes[r], &ctx->role_db[r]);
        if (rc != 0)
            goto cleanup;
        rc = buf_map_dmabuf_locked(sess, ctx->role_db[r].fd, ctx->role_db[r].size,
                                   XRING_NPU_MAP_FLAG_ALL, XRING_NPU_IOMMU_PROT_DEFAULT,
                                   true, &ctx->role_map[r]);
        if (rc != 0)
            goto cleanup;
        addrs.vip_da[r] = ctx->role_map[r].vip_da;
        addrs.mcu_va[r] = ctx->role_map[r].mcu_da;

        ctx->cp_mcu_vas[cp_num] = ctx->role_map[r].mcu_da;
        ctx->cp_sizes[cp_num] = (uint32_t)ctx->role_db[r].size;
        ctx->cp_mcu_sids[cp_num] = ctx->role_map[r].mcu_sid;
        ctx->cp_mcu_ssids[cp_num] = ctx->role_map[r].mcu_ssid;
        ctx->cp_npu_sids[cp_num] = ctx->role_map[r].vip_sid;
        ctx->cp_npu_ssids[cp_num] = ctx->role_map[r].vip_ssid;
        cp_num++;
    }

    /* 2. Link bare VPMN .nb with real mapped device addresses and flush role DMA-BUFs. */
    rc = xring_npu_vip_link_nbg(nbg_buf, nbg_len, &addrs, &lopts, &ctx->link_res);
    if (rc != 0)
        goto cleanup;

    for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++) {
        if (role_req_sizes[r] == 0u)
            continue;
        rc = dmabuf_write_sync_begin_locked(sess, ctx->role_db[r].fd, &ctx->role_write_started[r]);
        if (rc != 0)
            goto cleanup;
        memset(ctx->role_db[r].cpu_ptr, 0, ctx->role_db[r].size);
        if (r != XRING_NPU_VIP_ROLE_MEM_POOL)
            memcpy(ctx->role_db[r].cpu_ptr, ctx->link_res.bufs[r], ctx->link_res.buf_sizes[r]);
        rc = dmabuf_write_sync_end_locked(sess, ctx->role_db[r].fd, &ctx->role_write_started[r]);
        if (rc != 0)
            goto cleanup;
    }

    /* 3. Serialize and flush PatchIO DMA-BUF referencing caller zero-copy tensor vip_das. */
    memset(&pio_net, 0, sizeof(pio_net));
    pio_net.in_cnt = num_inputs;
    pio_net.in_vip_da = in_vip_das;
    pio_net.out_cnt = num_outputs;
    pio_net.out_vip_da = out_vip_das;

    rc = xring_npu_patchio_serialize(&pio_net, 1u, NULL, 0u, &patchio_raw, &patchio_aligned);
    if (rc != 0)
        goto cleanup;
    rc = dmabuf_alloc_locked(sess, patchio_aligned, &ctx->patchio_db);
    if (rc != 0)
        goto cleanup;
    rc = buf_map_dmabuf_locked(sess, ctx->patchio_db.fd, ctx->patchio_db.size,
                               XRING_NPU_MAP_FLAG_ALL, XRING_NPU_IOMMU_PROT_DEFAULT,
                               true, &ctx->patchio_map);
    if (rc != 0)
        goto cleanup;
    rc = dmabuf_write_sync_begin_locked(sess, ctx->patchio_db.fd, &ctx->patchio_write_started);
    if (rc != 0)
        goto cleanup;
    rc = xring_npu_patchio_serialize(&pio_net, 1u, (uint8_t *)ctx->patchio_db.cpu_ptr,
                                     ctx->patchio_db.size, &patchio_raw, &patchio_aligned);
    if (rc != 0)
        goto cleanup;
    rc = dmabuf_write_sync_end_locked(sess, ctx->patchio_db.fd, &ctx->patchio_write_started);
    if (rc != 0)
        goto cleanup;

    /* 4. Build, serialize, relocate, and flush real NTD/VTD/Subtask/PatchIO descriptor DMA-BUF. */
    if (ctx->link_res.io_group_count > XRING_NPU_NTD_MAX_IOPATCHES) {
        rc = -ENOSPC;
        goto cleanup;
    }
    for (g = 0u; g < ctx->link_res.io_group_count; g++) {
        const struct xring_npu_vip_io_group *grp = &ctx->link_res.io_groups[g];
        uint32_t k;
        if (grp->hit_count == 0u || grp->hit_count > XRING_NPU_NTD_MAX_PATCH_ITEMS) {
            rc = -ENOSPC;
            goto cleanup;
        }
        ctx->ip_off_arrs[g] = (uint32_t *)calloc(grp->hit_count, sizeof(uint32_t));
        ctx->ip_src_arrs[g] = (uint32_t *)calloc(grp->hit_count, sizeof(uint32_t));
        ctx->ip_xfm_arrs[g] = (uint32_t *)calloc(grp->hit_count, sizeof(uint32_t));
        if (!ctx->ip_off_arrs[g] || !ctx->ip_src_arrs[g] || !ctx->ip_xfm_arrs[g]) {
            rc = -ENOMEM;
            goto cleanup;
        }
        for (k = 0u; k < grp->hit_count; k++) {
            ctx->ip_off_arrs[g][k] = grp->hits[k].mcu_va;
            ctx->ip_src_arrs[g][k] = grp->hits[k].src_offset;
            ctx->ip_xfm_arrs[g][k] = grp->hits[k].transformed;
        }
        ctx->ip_specs[g].type = grp->type;
        ctx->ip_specs[g].index = grp->tensor_index;
        ctx->ip_specs[g].size_align64 = grp->size_align64;
        ctx->ip_specs[g].count = grp->hit_count;
        ctx->ip_specs[g].offsets = ctx->ip_off_arrs[g];
        ctx->ip_specs[g].src_offsets = ctx->ip_src_arrs[g];
        ctx->ip_specs[g].transformed = ctx->ip_xfm_arrs[g];
    }

    memset(&st_spec, 0, sizeof(st_spec));
    for (g = 0u; g < 3u; g++) {
        st_spec.cmd_desc[g].id_or_addr = ctx->link_res.subtask.cmd_desc[g].id_or_addr;
        st_spec.cmd_desc[g].physical_vip_da = ctx->link_res.subtask.cmd_desc[g].physical_vip_da;
        st_spec.cmd_desc[g].size = ctx->link_res.subtask.cmd_desc[g].size;
        st_spec.cmd_desc[g].patch_cnt = ctx->link_res.subtask.cmd_desc[g].patch_cnt;
    }
    st_spec.cmd_desc[2].patch_cnt = ctx->link_res.patch16_count;
    if (ctx->link_res.patch16_count > 0u) {
        st_spec.cmd_desc[2].patch_bytes = (const uint8_t *)ctx->link_res.patch16;
        st_spec.cmd_desc[2].patch_bytes_len = ctx->link_res.patch16_count * 16u;
    }
    st_spec.flags = ctx->link_res.subtask.flags;
    st_spec.io_patch_count = ctx->link_res.io_group_count;
    st_spec.io_patches = (ctx->link_res.io_group_count > 0u) ? ctx->ip_specs : NULL;

    memset(&cp_spec, 0, sizeof(cp_spec));
    cp_spec.num = cp_num;
    cp_spec.mcu_vas = ctx->cp_mcu_vas;
    cp_spec.sizes = ctx->cp_sizes;
    cp_spec.mcu_sids = ctx->cp_mcu_sids;
    cp_spec.mcu_ssids = ctx->cp_mcu_ssids;
    cp_spec.npu_sids = ctx->cp_npu_sids;
    cp_spec.npu_ssids = ctx->cp_npu_ssids;

    memset(&vtd_spec, 0, sizeof(vtd_spec));
    memcpy(vtd_spec.core_id, ctx->link_res.vtd.core_id, sizeof(vtd_spec.core_id));
    vtd_spec.core_count = ctx->link_res.vtd.core_count;
    vtd_spec.vip_sram_size = ctx->link_res.vtd.vip_sram_size;
    vtd_spec.priority = priority;
    vtd_spec.timeout = ctx->link_res.vtd.timeout;
    vtd_spec.task_type = ctx->link_res.vtd.task_type;
    vtd_spec.cycle = ctx->link_res.vtd.cycle;
    vtd_spec.fps = ctx->link_res.vtd.fps;
    vtd_spec.bw = ctx->link_res.vtd.bw;
    for (g = 0u; g < 3u; g++) {
        vtd_spec.cmd_desc[g].id_or_addr = ctx->link_res.vtd.cmd_desc[g].id_or_addr;
        vtd_spec.cmd_desc[g].physical_vip_da = ctx->link_res.vtd.cmd_desc[g].physical_vip_da;
        vtd_spec.cmd_desc[g].size = ctx->link_res.vtd.cmd_desc[g].size;
        vtd_spec.cmd_desc[g].patch_cnt = ctx->link_res.vtd.cmd_desc[g].patch_cnt;
    }
    vtd_spec.subtask_count = 1u;
    vtd_spec.subtasks = &st_spec;

    memset(&ntd_spec, 0, sizeof(ntd_spec));
    ntd_spec.work_mode = 0u;
    ntd_spec.priority = priority;
    ntd_spec.network_num = 1u;
    ntd_spec.set_core = 0u;
    ntd_spec.cmd_paras = &cp_spec;
    ntd_spec.vtds = &vtd_spec;

    rc = xring_npu_ntd_serialize(&ntd_spec, 0u, NULL, 0u, &ntd_raw, &ntd_aligned);
    if (rc != 0)
        goto cleanup;
    rc = dmabuf_alloc_locked(sess, ntd_aligned, &ctx->ntd_db);
    if (rc != 0)
        goto cleanup;
    rc = buf_map_dmabuf_locked(sess, ctx->ntd_db.fd, ctx->ntd_db.size,
                               XRING_NPU_MAP_FLAG_ALL, XRING_NPU_IOMMU_PROT_DEFAULT,
                               true, &ctx->ntd_map);
    if (rc != 0)
        goto cleanup;
    rc = dmabuf_write_sync_begin_locked(sess, ctx->ntd_db.fd, &ctx->ntd_write_started);
    if (rc != 0)
        goto cleanup;
    rc = xring_npu_ntd_serialize(&ntd_spec, ctx->ntd_map.mcu_da,
                                 (uint8_t *)ctx->ntd_db.cpu_ptr, ctx->ntd_db.size,
                                 &ntd_raw, &ntd_aligned);
    if (rc != 0)
        goto cleanup;
    rc = dmabuf_write_sync_end_locked(sess, ctx->ntd_db.fd, &ctx->ntd_write_started);
    if (rc != 0)
        goto cleanup;

    /* 5. Submit real relocated NTD + PatchIO via 4-phase RPMSG transaction. */
    memset(&r4p, 0, sizeof(r4p));
    r4p.ntd_mcu_va = ctx->ntd_map.mcu_da;
    r4p.ntd_len = ntd_aligned;
    r4p.mcu_sid = ctx->ntd_map.mcu_sid;
    r4p.mcu_ssid = ctx->ntd_map.mcu_ssid;
    r4p.npu_sid = ctx->ntd_map.vip_sid;
    r4p.npu_ssid = ctx->ntd_map.vip_ssid;
    r4p.ddr_freq = ddr_freq;
    r4p.npu_freq = sess->voted_freq_hz / 1000000u;
    r4p.frame_num = 1u;
    r4p.trigger_vtd_num = 1u;
    r4p.vtd_ids[0] = 0u;
    r4p.patch_io_flag = 1u;
    r4p.vtd_patchio_va = ctx->patchio_map.mcu_da;
    r4p.vtd_patchio_len = patchio_aligned;

    {
        int ctrl_fd = sess->rpmsg_fd;
        if (sess->closing || !sess->powered_on || ctrl_fd < 0) {
            rc = -ENODEV;
        } else {
            for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++)
                pin_buf_handle_locked(sess, ctx->role_map[r].handle, +1);
            pin_buf_handle_locked(sess, ctx->patchio_map.handle, +1);
            pin_buf_handle_locked(sess, ctx->ntd_map.handle, +1);
            sess->active_hw_ops++;
            pthread_mutex_unlock(&sess->lock);

            rc = rpmsg_exec_4phase_unlocked(sess, ctrl_fd, &r4p, opt_job_id, out_r4);

            pthread_mutex_lock(&sess->lock);
            pin_buf_handle_locked(sess, ctx->ntd_map.handle, -1);
            pin_buf_handle_locked(sess, ctx->patchio_map.handle, -1);
            for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++)
                pin_buf_handle_locked(sess, ctx->role_map[r].handle, -1);
            hw_op_release_locked(sess);
        }
    }

cleanup:
    if (ctx->ntd_write_started) {
        int erc = dmabuf_write_sync_end_locked(sess, ctx->ntd_db.fd, &ctx->ntd_write_started);
        if (rc == 0 && erc != 0) rc = erc;
    }
    {
        int urc = unmap_and_release_dmabuf_locked(sess, &ctx->ntd_map.handle, &ctx->ntd_db);
        if (rc == 0 && urc != 0) rc = urc;
    }

    if (ctx->patchio_write_started) {
        int erc = dmabuf_write_sync_end_locked(sess, ctx->patchio_db.fd, &ctx->patchio_write_started);
        if (rc == 0 && erc != 0) rc = erc;
    }
    {
        int urc = unmap_and_release_dmabuf_locked(sess, &ctx->patchio_map.handle, &ctx->patchio_db);
        if (rc == 0 && urc != 0) rc = urc;
    }

    for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++) {
        if (ctx->role_write_started[r]) {
            int erc = dmabuf_write_sync_end_locked(sess, ctx->role_db[r].fd, &ctx->role_write_started[r]);
            if (rc == 0 && erc != 0) rc = erc;
        }
        {
            int urc = unmap_and_release_dmabuf_locked(sess, &ctx->role_map[r].handle, &ctx->role_db[r]);
            if (rc == 0 && urc != 0) rc = urc;
        }
    }
    for (g = 0u; g < XRING_NPU_NTD_MAX_IOPATCHES; g++) {
        free(ctx->ip_off_arrs[g]);
        free(ctx->ip_src_arrs[g]);
        free(ctx->ip_xfm_arrs[g]);
    }
    xring_npu_vip_link_result_free(&ctx->link_res);
    free(ctx);
    return rc;
}

XRING_NPU_API int xring_npu_session_exec_hw_nbg(
    struct xring_npu_session *sess,
    const struct xring_npu_hw_nbg_exec_req *req,
    struct xring_npu_hw_exec_result *out_res)
{
    struct hw_nbg_ctx *ctx = NULL;
    struct xring_npu_vip_link_opts lopts;
    struct xring_npu_vip_buf_addrs addrs;
    struct xring_npu_patchio_net pio_net;
    struct xring_npu_ntd_cmd_para_spec cp_spec;
    struct xring_npu_vtd_spec vtd_spec;
    struct xring_npu_subtask_spec st_spec;
    struct xring_npu_ntd_spec ntd_spec;
    struct rpmsg_4phase_params r4p;
    struct rpmsg_4phase_out r4o;
    uint32_t role_req_sizes[XRING_NPU_VIP_ROLE_COUNT];
    uint32_t active_roles = 0u;
    uint32_t cp_num = 0u;
    uint32_t patchio_raw = 0u, patchio_aligned = 0u;
    uint32_t ntd_raw = 0u, ntd_aligned = 0u;
    uint32_t i, r, g;
    int rc;

    if (out_res)
        memset(out_res, 0, sizeof(*out_res));
    if (!sess || !req || !req->nbg_buf || req->nbg_len == 0u)
        return -EINVAL;
    if ((uint32_t)req->perf_level > (uint32_t)XRING_NPU_PERF_MAX || req->priority > 3u)
        return -EINVAL;
    if (req->num_inputs == 0u || req->num_inputs > XRING_NPU_NBG_MAX_TENSORS || !req->inputs)
        return -EINVAL;
    if (req->num_outputs == 0u || req->num_outputs > XRING_NPU_NBG_MAX_TENSORS || !req->outputs)
        return -EINVAL;

    ctx = (struct hw_nbg_ctx *)calloc(1u, sizeof(*ctx));
    if (!ctx)
        return -ENOMEM;

    for (i = 0u; i < XRING_NPU_NBG_MAX_TENSORS; i++) {
        ctx->in_db[i].fd = -1;
        ctx->out_db[i].fd = -1;
    }
    for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++)
        ctx->role_db[r].fd = -1;
    ctx->patchio_db.fd = -1;
    ctx->ntd_db.fd = -1;

    memset(&lopts, 0, sizeof(lopts));
    if (req->link_opts)
        lopts = *req->link_opts;
    if (lopts.hw_cfg)
        ctx->hw_cfg = *lopts.hw_cfg;
    else
        xring_npu_vip_hw_cfg_o1_default(&ctx->hw_cfg);
    lopts.hw_cfg = &ctx->hw_cfg;

    /* 0. Validate executable VPMN .nb and compute required VIP9000 buffer sizes (Fail-Closed). */
    rc = xring_npu_vip_calc_sizes(req->nbg_buf, req->nbg_len, &ctx->hw_cfg,
                                  lopts.flags, &ctx->nbg_info, &ctx->sizes);
    if (rc != 0) {
        free(ctx);
        return rc;
    }

    if (req->num_inputs != ctx->nbg_info.input_count ||
        req->num_outputs != ctx->nbg_info.output_count) {
        free(ctx);
        return -EINVAL;
    }
    for (i = 0u; i < req->num_inputs; i++) {
        if (!req->inputs[i].in_data ||
            (uint64_t)req->inputs[i].in_len != ctx->nbg_info.inputs[i].byte_size) {
            free(ctx);
            return -EINVAL;
        }
    }
    for (i = 0u; i < req->num_outputs; i++) {
        if (!req->outputs[i].out_data ||
            (uint64_t)req->outputs[i].out_len != ctx->nbg_info.outputs[i].byte_size) {
            free(ctx);
            return -EINVAL;
        }
    }

    role_req_sizes[XRING_NPU_VIP_ROLE_CMD_MEM] = ctx->sizes.cmd_mem_size;
    role_req_sizes[XRING_NPU_VIP_ROLE_INIT_STATES] = ctx->sizes.init_states_size;
    role_req_sizes[XRING_NPU_VIP_ROLE_COEFF_HDR] = ctx->sizes.coeff_hdr_size;
    role_req_sizes[XRING_NPU_VIP_ROLE_COEFF_MEM] = ctx->sizes.coeff_mem_size;
    role_req_sizes[XRING_NPU_VIP_ROLE_MEM_POOL] = ctx->sizes.pool_size;
    role_req_sizes[XRING_NPU_VIP_ROLE_PPU] = ctx->sizes.ppu_size;
    for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++) {
        if (role_req_sizes[r] > 0u)
            active_roles++;
    }

    pthread_mutex_lock(&sess->lock);

    if (sess->tainted) {
        rc = session_taint_error_locked(sess);
        goto cleanup_locked;
    }

    rc = ensure_powered_locked(sess);
    if (rc != 0)
        goto cleanup_locked;

    if (req->perf_level != XRING_NPU_PERF_IDLE) {
        rc = apply_freq_locked(sess, xring_npu_perf_level_to_hz(req->perf_level));
        if (rc != 0)
            goto cleanup_locked;
    }

    {
        uint32_t need_slots = req->num_inputs + req->num_outputs + active_roles + 2u;
        if (sess->active_buffers + need_slots > XRING_NPU_MAX_BUF_SLOTS) {
            rc = -ENOSPC;
            goto cleanup_locked;
        }
    }

    /* 1. Allocate, SMMU-map (0x7), populate, and flush input DMA-BUFs. */
    for (i = 0u; i < req->num_inputs; i++) {
        rc = dmabuf_alloc_locked(sess, (uint32_t)req->inputs[i].in_len, &ctx->in_db[i]);
        if (rc != 0)
            goto cleanup_locked;
        rc = buf_map_dmabuf_locked(sess, ctx->in_db[i].fd, ctx->in_db[i].size,
                                   XRING_NPU_MAP_FLAG_ALL, XRING_NPU_IOMMU_PROT_DEFAULT,
                                   true, &ctx->in_map[i]);
        if (rc != 0)
            goto cleanup_locked;
        rc = dmabuf_write_sync_begin_locked(sess, ctx->in_db[i].fd, &ctx->in_write_started[i]);
        if (rc != 0)
            goto cleanup_locked;
        memcpy(ctx->in_db[i].cpu_ptr, req->inputs[i].in_data, req->inputs[i].in_len);
        rc = dmabuf_write_sync_end_locked(sess, ctx->in_db[i].fd, &ctx->in_write_started[i]);
        if (rc != 0)
            goto cleanup_locked;
        ctx->in_vip_das[i] = ctx->in_map[i].vip_da;
    }

    /* 2. Allocate, SMMU-map (0x7), zero, and flush output DMA-BUFs. */
    for (i = 0u; i < req->num_outputs; i++) {
        rc = dmabuf_alloc_locked(sess, (uint32_t)req->outputs[i].out_len, &ctx->out_db[i]);
        if (rc != 0)
            goto cleanup_locked;
        rc = buf_map_dmabuf_locked(sess, ctx->out_db[i].fd, ctx->out_db[i].size,
                                   XRING_NPU_MAP_FLAG_ALL, XRING_NPU_IOMMU_PROT_DEFAULT,
                                   true, &ctx->out_map[i]);
        if (rc != 0)
            goto cleanup_locked;
        rc = dmabuf_write_sync_begin_locked(sess, ctx->out_db[i].fd, &ctx->out_write_started[i]);
        if (rc != 0)
            goto cleanup_locked;
        memset(ctx->out_db[i].cpu_ptr, 0, ctx->out_db[i].size);
        rc = dmabuf_write_sync_end_locked(sess, ctx->out_db[i].fd, &ctx->out_write_started[i]);
        if (rc != 0)
            goto cleanup_locked;
        ctx->out_vip_das[i] = ctx->out_map[i].vip_da;
    }

    /*
     * 3. Allocate and SMMU-map (0x7) all non-empty VIP linker buffers FIRST so
     * the independent VIP9000 linker receives the exact kernel-assigned (vip_da, mcu_va).
     */
    memset(&addrs, 0, sizeof(addrs));
    for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++) {
        if (role_req_sizes[r] == 0u)
            continue;
        rc = dmabuf_alloc_locked(sess, role_req_sizes[r], &ctx->role_db[r]);
        if (rc != 0)
            goto cleanup_locked;
        rc = buf_map_dmabuf_locked(sess, ctx->role_db[r].fd, ctx->role_db[r].size,
                                   XRING_NPU_MAP_FLAG_ALL, XRING_NPU_IOMMU_PROT_DEFAULT,
                                   true, &ctx->role_map[r]);
        if (rc != 0)
            goto cleanup_locked;
        addrs.vip_da[r] = ctx->role_map[r].vip_da;
        addrs.mcu_va[r] = ctx->role_map[r].mcu_da;

        ctx->cp_mcu_vas[cp_num] = ctx->role_map[r].mcu_da;
        ctx->cp_sizes[cp_num] = (uint32_t)ctx->role_db[r].size;
        ctx->cp_mcu_sids[cp_num] = ctx->role_map[r].mcu_sid;
        ctx->cp_mcu_ssids[cp_num] = ctx->role_map[r].mcu_ssid;
        ctx->cp_npu_sids[cp_num] = ctx->role_map[r].vip_sid;
        ctx->cp_npu_ssids[cp_num] = ctx->role_map[r].vip_ssid;
        cp_num++;
    }

    /* 4. Run pure C11 independent VIP9000 linker using real mapped device addresses. */
    rc = xring_npu_vip_link_nbg(req->nbg_buf, req->nbg_len, &addrs, &lopts, &ctx->link_res);
    if (rc != 0)
        goto cleanup_locked;

    /* Copy linked command/preamble/coeff payloads into mapped DMA-BUFs with strict sync. */
    for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++) {
        if (role_req_sizes[r] == 0u)
            continue;
        rc = dmabuf_write_sync_begin_locked(sess, ctx->role_db[r].fd, &ctx->role_write_started[r]);
        if (rc != 0)
            goto cleanup_locked;
        if (r == XRING_NPU_VIP_ROLE_MEM_POOL) {
            memset(ctx->role_db[r].cpu_ptr, 0, ctx->role_db[r].size);
        } else {
            memset(ctx->role_db[r].cpu_ptr, 0, ctx->role_db[r].size);
            memcpy(ctx->role_db[r].cpu_ptr, ctx->link_res.bufs[r], ctx->link_res.buf_sizes[r]);
        }
        rc = dmabuf_write_sync_end_locked(sess, ctx->role_db[r].fd, &ctx->role_write_started[r]);
        if (rc != 0)
            goto cleanup_locked;
    }

    /* 5. Allocate, SMMU-map (0x7), serialize, and flush PatchIO DMA-BUF. */
    memset(&pio_net, 0, sizeof(pio_net));
    pio_net.in_cnt = req->num_inputs;
    pio_net.in_vip_da = ctx->in_vip_das;
    pio_net.out_cnt = req->num_outputs;
    pio_net.out_vip_da = ctx->out_vip_das;

    rc = xring_npu_patchio_serialize(&pio_net, 1u, NULL, 0u, &patchio_raw, &patchio_aligned);
    if (rc != 0)
        goto cleanup_locked;
    rc = dmabuf_alloc_locked(sess, patchio_aligned, &ctx->patchio_db);
    if (rc != 0)
        goto cleanup_locked;
    rc = buf_map_dmabuf_locked(sess, ctx->patchio_db.fd, ctx->patchio_db.size,
                               XRING_NPU_MAP_FLAG_ALL, XRING_NPU_IOMMU_PROT_DEFAULT,
                               true, &ctx->patchio_map);
    if (rc != 0)
        goto cleanup_locked;
    rc = dmabuf_write_sync_begin_locked(sess, ctx->patchio_db.fd, &ctx->patchio_write_started);
    if (rc != 0)
        goto cleanup_locked;
    rc = xring_npu_patchio_serialize(&pio_net, 1u, (uint8_t *)ctx->patchio_db.cpu_ptr,
                                     ctx->patchio_db.size, &patchio_raw, &patchio_aligned);
    if (rc != 0)
        goto cleanup_locked;
    rc = dmabuf_write_sync_end_locked(sess, ctx->patchio_db.fd, &ctx->patchio_write_started);
    if (rc != 0)
        goto cleanup_locked;

    /* 6. Build NTD spec with multi-segment Subtask.cmd_desc[0..2], patch16[], grouped io_patch[]. */
    if (ctx->link_res.io_group_count > XRING_NPU_NTD_MAX_IOPATCHES) {
        rc = -ENOSPC;
        goto cleanup_locked;
    }
    for (g = 0u; g < ctx->link_res.io_group_count; g++) {
        const struct xring_npu_vip_io_group *grp = &ctx->link_res.io_groups[g];
        uint32_t k;
        if (grp->hit_count == 0u || grp->hit_count > XRING_NPU_NTD_MAX_PATCH_ITEMS) {
            rc = -ENOSPC;
            goto cleanup_locked;
        }
        ctx->ip_off_arrs[g] = (uint32_t *)calloc(grp->hit_count, sizeof(uint32_t));
        ctx->ip_src_arrs[g] = (uint32_t *)calloc(grp->hit_count, sizeof(uint32_t));
        ctx->ip_xfm_arrs[g] = (uint32_t *)calloc(grp->hit_count, sizeof(uint32_t));
        if (!ctx->ip_off_arrs[g] || !ctx->ip_src_arrs[g] || !ctx->ip_xfm_arrs[g]) {
            rc = -ENOMEM;
            goto cleanup_locked;
        }
        for (k = 0u; k < grp->hit_count; k++) {
            ctx->ip_off_arrs[g][k] = grp->hits[k].mcu_va;
            ctx->ip_src_arrs[g][k] = grp->hits[k].src_offset;
            ctx->ip_xfm_arrs[g][k] = grp->hits[k].transformed;
        }
        ctx->ip_specs[g].type = grp->type;
        ctx->ip_specs[g].index = grp->tensor_index;
        ctx->ip_specs[g].size_align64 = grp->size_align64;
        ctx->ip_specs[g].count = grp->hit_count;
        ctx->ip_specs[g].offsets = ctx->ip_off_arrs[g];
        ctx->ip_specs[g].src_offsets = ctx->ip_src_arrs[g];
        ctx->ip_specs[g].transformed = ctx->ip_xfm_arrs[g];
    }

    memset(&st_spec, 0, sizeof(st_spec));
    /* Copy all 3 Subtask[0].cmd_desc[0..2] slots (0=160B FE Preamble, 1=aux, 2=main_cmd+patch16). */
    for (g = 0u; g < 3u; g++) {
        st_spec.cmd_desc[g].id_or_addr = ctx->link_res.subtask.cmd_desc[g].id_or_addr;
        st_spec.cmd_desc[g].physical_vip_da = ctx->link_res.subtask.cmd_desc[g].physical_vip_da;
        st_spec.cmd_desc[g].size = ctx->link_res.subtask.cmd_desc[g].size;
        st_spec.cmd_desc[g].patch_cnt = ctx->link_res.subtask.cmd_desc[g].patch_cnt;
    }
    st_spec.cmd_desc[2].patch_cnt = ctx->link_res.patch16_count;
    if (ctx->link_res.patch16_count > 0u) {
        st_spec.cmd_desc[2].patch_bytes = (const uint8_t *)ctx->link_res.patch16;
        st_spec.cmd_desc[2].patch_bytes_len = ctx->link_res.patch16_count * 16u;
    }
    st_spec.flags = ctx->link_res.subtask.flags;
    st_spec.io_patch_count = ctx->link_res.io_group_count;
    st_spec.io_patches = (ctx->link_res.io_group_count > 0u) ? ctx->ip_specs : NULL;

    memset(&cp_spec, 0, sizeof(cp_spec));
    cp_spec.num = cp_num;
    cp_spec.mcu_vas = ctx->cp_mcu_vas;
    cp_spec.sizes = ctx->cp_sizes;
    cp_spec.mcu_sids = ctx->cp_mcu_sids;
    cp_spec.mcu_ssids = ctx->cp_mcu_ssids;
    cp_spec.npu_sids = ctx->cp_npu_sids;
    cp_spec.npu_ssids = ctx->cp_npu_ssids;

    memset(&vtd_spec, 0, sizeof(vtd_spec));
    memcpy(vtd_spec.core_id, ctx->link_res.vtd.core_id, sizeof(vtd_spec.core_id));
    vtd_spec.core_count = ctx->link_res.vtd.core_count;
    vtd_spec.vip_sram_size = ctx->link_res.vtd.vip_sram_size;
    vtd_spec.priority = req->priority;
    vtd_spec.timeout = ctx->link_res.vtd.timeout;
    vtd_spec.task_type = ctx->link_res.vtd.task_type;
    vtd_spec.cycle = ctx->link_res.vtd.cycle;
    vtd_spec.fps = ctx->link_res.vtd.fps;
    vtd_spec.bw = ctx->link_res.vtd.bw;
    for (g = 0u; g < 3u; g++) {
        vtd_spec.cmd_desc[g].id_or_addr = ctx->link_res.vtd.cmd_desc[g].id_or_addr;
        vtd_spec.cmd_desc[g].physical_vip_da = ctx->link_res.vtd.cmd_desc[g].physical_vip_da;
        vtd_spec.cmd_desc[g].size = ctx->link_res.vtd.cmd_desc[g].size;
        vtd_spec.cmd_desc[g].patch_cnt = ctx->link_res.vtd.cmd_desc[g].patch_cnt;
    }
    vtd_spec.subtask_count = 1u;
    vtd_spec.subtasks = &st_spec;

    memset(&ntd_spec, 0, sizeof(ntd_spec));
    ntd_spec.work_mode = 0u;
    ntd_spec.priority = req->priority;
    ntd_spec.network_num = 1u;
    ntd_spec.set_core = 0u; /* boolean core-pinning flag (libNPURuntime TaskImpl::Create), not core_count */
    ntd_spec.cmd_paras = &cp_spec;
    ntd_spec.vtds = &vtd_spec;

    rc = xring_npu_ntd_serialize(&ntd_spec, 0u, NULL, 0u, &ntd_raw, &ntd_aligned);
    if (rc != 0)
        goto cleanup_locked;
    rc = dmabuf_alloc_locked(sess, ntd_aligned, &ctx->ntd_db);
    if (rc != 0)
        goto cleanup_locked;
    rc = buf_map_dmabuf_locked(sess, ctx->ntd_db.fd, ctx->ntd_db.size,
                               XRING_NPU_MAP_FLAG_ALL, XRING_NPU_IOMMU_PROT_DEFAULT,
                               true, &ctx->ntd_map);
    if (rc != 0)
        goto cleanup_locked;
    rc = dmabuf_write_sync_begin_locked(sess, ctx->ntd_db.fd, &ctx->ntd_write_started);
    if (rc != 0)
        goto cleanup_locked;
    rc = xring_npu_ntd_serialize(&ntd_spec, ctx->ntd_map.mcu_da,
                                 (uint8_t *)ctx->ntd_db.cpu_ptr, ctx->ntd_db.size,
                                 &ntd_raw, &ntd_aligned);
    if (rc != 0)
        goto cleanup_locked;
    rc = dmabuf_write_sync_end_locked(sess, ctx->ntd_db.fd, &ctx->ntd_write_started);
    if (rc != 0)
        goto cleanup_locked;

    /* 7. Run full 4-phase RPMSG transaction (CREATE_STREAM -> SUBMIT -> LAUNCH -> CANCEL -> EXIT). */
    memset(&r4p, 0, sizeof(r4p));
    r4p.ntd_mcu_va = ctx->ntd_map.mcu_da;
    r4p.ntd_len = ntd_aligned;
    r4p.mcu_sid = ctx->ntd_map.mcu_sid;
    r4p.mcu_ssid = ctx->ntd_map.mcu_ssid;
    r4p.npu_sid = ctx->ntd_map.vip_sid;
    r4p.npu_ssid = ctx->ntd_map.vip_ssid;
    r4p.ddr_freq = req->ddr_freq;
    r4p.npu_freq = sess->voted_freq_hz / 1000000u;
    r4p.frame_num = 1u;
    r4p.trigger_vtd_num = 1u;
    r4p.vtd_ids[0] = 0u;
    r4p.patch_io_flag = 1u;
    r4p.vtd_patchio_va = ctx->patchio_map.mcu_da;
    r4p.vtd_patchio_len = patchio_aligned;

    {
        int ctrl_fd = sess->rpmsg_fd;
        if (sess->closing || !sess->powered_on || ctrl_fd < 0) {
            rc = -ENODEV;
        } else {
            for (i = 0u; i < XRING_NPU_NBG_MAX_TENSORS; i++) {
                pin_buf_handle_locked(sess, ctx->in_map[i].handle, +1);
                pin_buf_handle_locked(sess, ctx->out_map[i].handle, +1);
            }
            for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++)
                pin_buf_handle_locked(sess, ctx->role_map[r].handle, +1);
            pin_buf_handle_locked(sess, ctx->patchio_map.handle, +1);
            pin_buf_handle_locked(sess, ctx->ntd_map.handle, +1);
            sess->active_hw_ops++;
            pthread_mutex_unlock(&sess->lock);

            rc = rpmsg_exec_4phase_unlocked(sess, ctrl_fd, &r4p, 0u, &r4o);

            pthread_mutex_lock(&sess->lock);
            pin_buf_handle_locked(sess, ctx->ntd_map.handle, -1);
            pin_buf_handle_locked(sess, ctx->patchio_map.handle, -1);
            for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++)
                pin_buf_handle_locked(sess, ctx->role_map[r].handle, -1);
            for (i = 0u; i < XRING_NPU_NBG_MAX_TENSORS; i++) {
                pin_buf_handle_locked(sess, ctx->out_map[i].handle, -1);
                pin_buf_handle_locked(sess, ctx->in_map[i].handle, -1);
            }
            hw_op_release_locked(sess);
        }
    }
    if (out_res) {
        out_res->stream_id = r4o.stream_id;
        out_res->task_id = r4o.task_id;
        out_res->fw_status = r4o.fw_status;
        out_res->voted_freq_hz = sess->voted_freq_hz;
        out_res->ntd_mcu_va = ctx->ntd_map.mcu_da;
        out_res->ntd_len = ntd_aligned;
        out_res->patchio_mcu_va = ctx->patchio_map.mcu_da;
        out_res->patchio_len = patchio_aligned;
        out_res->ts_recv = r4o.ts_recv;
        out_res->ts_fw = r4o.ts_fw;
        out_res->ts_hw = r4o.ts_hw;
        out_res->hw_time_us = r4o.hw_time_us;
    }
    if (rc != 0)
        goto cleanup_locked;

    /* 8. Post-inference cache invalidate and exact output tensor readback (P1-15). */
    {
        int read_rc = 0;
        for (i = 0u; i < req->num_outputs; i++) {
            int src = dmabuf_sync_locked(sess, ctx->out_db[i].fd,
                                         XRING_NPU_DMA_BUF_SYNC_START | XRING_NPU_DMA_BUF_SYNC_READ);
            if (src != 0) {
                if (read_rc == 0)
                    read_rc = src;
                break;
            }
            memcpy(req->outputs[i].out_data, ctx->out_db[i].cpu_ptr, req->outputs[i].out_len);
            {
                int erc = dmabuf_sync_locked(sess, ctx->out_db[i].fd,
                                             XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_READ);
                if (erc != 0) {
                    if (read_rc == 0)
                        read_rc = erc;
                    break;
                }
            }
        }
        if (read_rc != 0) {
            rc = read_rc;
            goto cleanup_locked;
        }
    }

    sess->jobs_completed++;
    sess->idle_since_ms = sess_now_ms(sess);
    rc = 0;

cleanup_locked:
    if (ctx->ntd_write_started) {
        int erc = dmabuf_write_sync_end_locked(sess, ctx->ntd_db.fd, &ctx->ntd_write_started);
        if (rc == 0 && erc != 0) rc = erc;
    }
    {
        int urc = unmap_and_release_dmabuf_locked(sess, &ctx->ntd_map.handle, &ctx->ntd_db);
        if (rc == 0 && urc != 0) rc = urc;
    }

    if (ctx->patchio_write_started) {
        int erc = dmabuf_write_sync_end_locked(sess, ctx->patchio_db.fd, &ctx->patchio_write_started);
        if (rc == 0 && erc != 0) rc = erc;
    }
    {
        int urc = unmap_and_release_dmabuf_locked(sess, &ctx->patchio_map.handle, &ctx->patchio_db);
        if (rc == 0 && urc != 0) rc = urc;
    }

    for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++) {
        if (ctx->role_write_started[r]) {
            int erc = dmabuf_write_sync_end_locked(sess, ctx->role_db[r].fd, &ctx->role_write_started[r]);
            if (rc == 0 && erc != 0) rc = erc;
        }
        {
            int urc = unmap_and_release_dmabuf_locked(sess, &ctx->role_map[r].handle, &ctx->role_db[r]);
            if (rc == 0 && urc != 0) rc = urc;
        }
    }
    for (i = 0u; i < XRING_NPU_NBG_MAX_TENSORS; i++) {
        if (ctx->out_write_started[i]) {
            int erc = dmabuf_write_sync_end_locked(sess, ctx->out_db[i].fd, &ctx->out_write_started[i]);
            if (rc == 0 && erc != 0) rc = erc;
        }
        {
            int urc = unmap_and_release_dmabuf_locked(sess, &ctx->out_map[i].handle, &ctx->out_db[i]);
            if (rc == 0 && urc != 0) rc = urc;
        }
        if (ctx->in_write_started[i]) {
            int erc = dmabuf_write_sync_end_locked(sess, ctx->in_db[i].fd, &ctx->in_write_started[i]);
            if (rc == 0 && erc != 0) rc = erc;
        }
        {
            int urc = unmap_and_release_dmabuf_locked(sess, &ctx->in_map[i].handle, &ctx->in_db[i]);
            if (rc == 0 && urc != 0) rc = urc;
        }
    }

    pthread_mutex_unlock(&sess->lock);

    for (g = 0u; g < XRING_NPU_NTD_MAX_IOPATCHES; g++) {
        free(ctx->ip_off_arrs[g]);
        free(ctx->ip_src_arrs[g]);
        free(ctx->ip_xfm_arrs[g]);
    }
    xring_npu_vip_link_result_free(&ctx->link_res);
    free(ctx);
    return rc;
}
