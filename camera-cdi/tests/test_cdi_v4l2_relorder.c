/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * test_cdi_v4l2_relorder.c - Exhaustive --wrap V4L2 probe-region release-order
 * and teardown safety unit test suite for camera-cdi.
 *
 * Enforces the #276/#283 hardware invariant across every path:
 *   SENSOR_POWER_DOWN < ISP_POWER_DOWN (direct_powerdown=1)
 *     < CBM_OP_RELEASE (all probe handles)
 *     < FREE_IOVA_REGION (all probe regions)
 *     < rx_ring teardown < close(dev_fd)
 *
 * Also models XRING O1 media2_smmu PTE state and R82 shutdown dirty D-cache
 * writeback (va = sensor_bin_iova + 0x15440), verifying zero SMMU event 0x10
 * faults, zero double-release/double-close/double-powerdown, safe degradation
 * when ISP_POWER_DOWN fails or is interrupted mid-flight, re-entrant atexit
 * safety, multi-probe deferred region queuing, and fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xrisp_cdi_proto.h"
#include "xrisp_cdi_session.h"
#include "xrisp_cdi_uapi.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/videodev2.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* Linker --wrap real declarations. */
extern int   __real_openat(int dirfd, const char *pathname, int flags, ...);
extern int   __real___openat_2(int dirfd, const char *pathname, int flags);
extern int   __real_fstat(int fd, struct stat *st);
extern int   __real_ioctl(int fd, unsigned long req, ...);
extern void *__real_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off);
extern int   __real_munmap(void *addr, size_t len);
extern int   __real_poll(struct pollfd *fds, nfds_t nfds, int timeout);
extern int   __real___poll_chk(struct pollfd *fds, nfds_t nfds, int timeout, size_t fdslen);
extern int   __real_close(int fd);

static atomic_uint g_checks = 0u;
static atomic_uint g_fails = 0u;

#define CHK(cond) do {                                                        \
    atomic_fetch_add(&g_checks, 1u);                                          \
    if (!(cond)) {                                                            \
        atomic_fetch_add(&g_fails, 1u);                                       \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
    }                                                                         \
} while (0)

#define MOCK_DEV_BASE        "mock_xrisp_video0"
#define MOCK_MAX_HANDLES     128u
#define MOCK_MAX_REGIONS     32u
#define MOCK_MAX_EVENTS      1024u
#define MOCK_MAX_MAPS        128u
#define MOCK_DIRTY_SM_OFF    0x15440u

typedef enum mock_ev_kind {
    EV_NONE = 0,
    EV_ISP_POWER_UP,
    EV_ISP_POWER_DOWN_ENTER,
    EV_ISP_POWER_DOWN_DONE,
    EV_SENSOR_POWER_UP,
    EV_SENSOR_POWER_DOWN,
    EV_ALLOC_REGION,
    EV_ALLOC_BUF_SHM,
    EV_ALLOC_BUF_PROBE,
    EV_CPU_ACCESS_END,
    EV_ISP_MSG_SEND,
    EV_UNMAP_PROBE,
    EV_CLOSE_PROBE_FD,
    EV_CBM_RELEASE_PROBE,
    EV_FREE_REGION,
    EV_UNSUB_WDT,
    EV_UNSUB_MSG,
    EV_MSG_BUF_UNREG,
    EV_UNMAP_SHM,
    EV_CLOSE_SHM_FD,
    EV_CBM_RELEASE_SHM,
    EV_CLOSE_DEV_FD
} mock_ev_kind_t;

typedef struct mock_ev {
    uint32_t       seq;
    mock_ev_kind_t kind;
    uint64_t       arg;
} mock_ev_t;

typedef struct mock_handle {
    bool     used;
    bool     is_probe;
    bool     pte_mapped;
    bool     released;
    bool     fd_open;
    bool     mapped_cpu;
    uint64_t handle;
    uint32_t region_id;
    uint32_t size;
    uint64_t iova;
    int      fd;
    void    *cpu_addr;
} mock_handle_t;

typedef struct mock_region {
    bool     used;
    bool     mpu_active;
    bool     freed;
    uint32_t region_id;
    uint64_t next_iova;
} mock_region_t;

typedef enum mock_reenter_point {
    REENTER_NONE = 0,
    REENTER_IN_POLL,
    REENTER_IN_SENSOR_PD,
    REENTER_IN_ISP_PD,
    REENTER_IN_CBM_REL_PROBE_1,
    REENTER_IN_EMERG_SELF,
    REENTER_IN_MMAP_PROBE_1,
    REENTER_IN_GET_TS,
    REENTER_IN_ALLOC_REGION,
    REENTER_IN_CPU_ACCESS_END,
    REENTER_IN_SENSOR_PU,
    REENTER_IN_OPEN_MSG_SEND
} mock_reenter_point_t;

typedef struct mock_state {
    bool            active;
    char            tmp_dir[256];

    int             dev_fd;
    int             closed_dev_fd;
    bool            dev_fd_open;
    bool            isp_powered;
    bool            isp_pd_in_flight;
    bool            isp_pd_failed;
    bool            isp_pd_interrupted;
    bool            sensor_powered;
    bool            has_dirty_r82_line;
    uint64_t        dirty_va;

    uint64_t        next_handle;
    uint32_t        next_region_id;
    uint32_t        probe_alloc_call_idx;
    uint32_t        mmap_probe_call_idx;
    uint32_t        seq;

    uint8_t        *shm_backing;
    size_t          shm_size;
    bool            rsp_pending;
    bool            wdt_pending;
    bool            bad_bitmap_pending;
    uint64_t        last_msg_id;
    uint32_t        last_probe_result_mask;
    uint64_t        last_ee_read_iova;
    uint32_t        last_ee_read_size;
    uint32_t        last_ee_read_alloc_size;
    uint64_t        last_ee_write_iova;
    uint32_t        last_ee_write_size;
    uint32_t        last_ee_write_alloc_size;
    uint64_t        last_ois_fw_iova;
    uint32_t        last_ois_fw_size;
    uint32_t        last_ois_fw_alloc_size;
    bool            poison_probe_bufs;
    bool            last_ee_read_tail_zero;
    bool            last_ee_write_tail_zero;
    bool            last_ois_fw_tail_zero;
    uint32_t        last_ois_fw_init_len_check;
    uint32_t        last_pu_count;
    uint32_t        last_pu_first_type;
    uint32_t        last_pu_first_val;
    uint32_t        last_pu_first_delay;
    uint32_t        last_pd_count;
    uint32_t        last_pd_last_type;
    uint32_t        last_pd_last_val;
    uint32_t        last_pd_last_delay;
    uint64_t        last_sm_iova;
    uint32_t        last_sm_size;

    /* Fault injection knobs. */
    int             fail_msg_reg_errno;
    int             fail_isp_pu_errno;
    int             fail_isp_pd_errno;
    int             isp_pd_eintr_count;
    int             fail_sensor_pu_errno;
    int             sensor_pu_eintr_sig;
    int             fail_sensor_pd_errno;
    int             sensor_pd_eintr_count;
    int             fail_alloc_region_errno;
    uint32_t        force_region_id;
    uint32_t        fail_probe_alloc_at;      /* 1-based probe ALLOC_MAP call index */
    int             fail_probe_alloc_errno;
    uint32_t        malform_probe_alloc_at;   /* 1-based probe ALLOC_MAP call index */
    int             malform_mode;             /* 1: fd=-1; 2: hwaddr=0 with valid fd */
    uint32_t        fail_mmap_probe_at;       /* 1-based probe mmap call index */
    uint32_t        fail_cpu_end_at;          /* 1-based probe CPU_ACCESS_END call index */
    uint32_t        cpu_end_call_idx;
    int             fail_msg_send_errno;
    int             msg_send_eintr_sig;
    uint32_t        reply_probe_mask;
    bool            hang_poll;
    bool            inject_wdt_event;
    bool            inject_bad_bitmap;
    int             poll_eintr_sig;
    uint32_t        set_abort_after_alloc_at; /* Set *abort_target after Nth probe CPU_ACCESS_END */
    int             set_abort_sig;
    int             set_abort_in_get_ts_sig;
    int             get_ts_eintr_sig;
    int             alloc_region_eintr_sig;
    int             set_abort_in_alloc_region_sig;
    uint32_t        alloc_map_eintr_at;
    int             alloc_map_eintr_sig;
    uint32_t        cpu_end_eintr_at;
    int             cpu_end_eintr_sig;
    uint32_t        dup_handle_probe_alloc_at;
    uint64_t        dup_handle_value;
    bool            shm_return_dup_dev_fd;
    bool            shm_return_u64max_handle;
    volatile sig_atomic_t *abort_target;

    /* Exact munmap verification for REENTER_IN_MMAP_PROBE_1. */
    void           *reenter_mmap_addr;
    size_t          reenter_mmap_len;
    uint32_t        reenter_mmap_unmapped_exact;

    /* Re-entrancy / concurrency hooks. */
    mock_reenter_point_t   reenter_at;
    bool                   reenter_fired;
    xrisp_cdi_session_t   *reenter_sess;
    bool                   pause_in_poll;
    atomic_bool            entered_poll;
    atomic_bool            release_poll;

    /* Telemetry & invariant violation counters. */
    uint32_t        isp_pu_calls;
    uint32_t        isp_pd_calls;
    uint8_t         isp_pd_direct_flag;
    uint32_t        isp_pd_enter_seq;
    uint32_t        isp_pd_done_seq;
    uint32_t        sensor_pu_calls;
    uint32_t        sensor_pd_calls;
    uint32_t        sensor_pd_eintr_retries;
    uint32_t        isp_pd_eintr_retries;
    uint32_t        probe_alloc_ok;
    uint32_t        probe_cbm_rel_calls;
    uint32_t        probe_free_reg_calls;
    uint32_t        shm_cbm_rel_calls;
    uint32_t        ee_memset_verified;
    uint32_t        early_release_violations;
    uint32_t        smmu_event_0x10_count;
    uint32_t        double_release_count;
    uint32_t        double_free_region_count;
    uint32_t        double_close_count;
    uint32_t        double_munmap_count;
    uint32_t        double_isp_pd_count;
    uint32_t        double_sensor_pd_count;
    uint32_t        kernel_region_leak_count;
    uint32_t        poll_on_closed_fd_count;
    uint32_t        u64max_release_count;
    uint32_t        eintr_abort_ioctls_seen;
    uint32_t        active_probe_mmaps;
    uint32_t        active_probe_fds;
    uint32_t        active_shm_mmaps;
    uint32_t        active_shm_fds;

    mock_handle_t   handles[MOCK_MAX_HANDLES];
    mock_region_t   regions[MOCK_MAX_REGIONS];
    mock_ev_t       events[MOCK_MAX_EVENTS];
    uint32_t        event_count;
    bool            event_overflow;
} mock_state_t;

static pthread_once_t  g_mock_lock_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t g_mock_lock;
static atomic_bool     g_mock_lock_ready = false;
static mock_state_t    g_mock;

static void mock_lock_init_cb(void)
{
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&g_mock_lock, &attr);
    pthread_mutexattr_destroy(&attr);
    atomic_store_explicit(&g_mock_lock_ready, true, memory_order_release);
}

static void mock_init_lock_once(void)
{
    (void)pthread_once(&g_mock_lock_once, mock_lock_init_cb);
}

static void mock_reset(const char *tmp_dir)
{
    mock_init_lock_once();
    pthread_mutex_lock(&g_mock_lock);
    memset(&g_mock, 0, sizeof(g_mock));
    g_mock.active = true;
    g_mock.dev_fd = -1;
    g_mock.closed_dev_fd = -1;
    g_mock.next_handle = 0x1000u;
    g_mock.next_region_id = 2u;
    atomic_store(&g_mock.entered_poll, false);
    atomic_store(&g_mock.release_poll, false);
    snprintf(g_mock.tmp_dir, sizeof(g_mock.tmp_dir), "%s", tmp_dir);
    for (uint32_t i = 0u; i < MOCK_MAX_HANDLES; ++i)
        g_mock.handles[i].fd = -1;
    pthread_mutex_unlock(&g_mock_lock);
}

static void mock_deactivate(void)
{
    mock_init_lock_once();
    pthread_mutex_lock(&g_mock_lock);
    g_mock.active = false;
    pthread_mutex_unlock(&g_mock_lock);
}

static uint32_t mock_record_ev_locked(mock_ev_kind_t kind, uint64_t arg)
{
    uint32_t s = ++g_mock.seq;
    if (g_mock.event_count < MOCK_MAX_EVENTS) {
        g_mock.events[g_mock.event_count].seq = s;
        g_mock.events[g_mock.event_count].kind = kind;
        g_mock.events[g_mock.event_count].arg = arg;
        g_mock.event_count++;
    } else {
        g_mock.event_overflow = true;
    }
    return s;
}

static int mock_create_backing_fd_locked(size_t size)
{
    char path[320];
    static atomic_uint fseq = 0u;
    unsigned id = atomic_fetch_add(&fseq, 1u) + 1u;
    int fd;

    snprintf(path, sizeof(path), "%s/dmabuf_%u.tmp", g_mock.tmp_dir, id);
    fd = __real_openat(AT_FDCWD, path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    (void)unlink(path);
    if (size > 0u && ftruncate(fd, (off_t)size) != 0) {
        __real_close(fd);
        return -1;
    }
    if (size > 0u && g_mock.poison_probe_bufs) {
        uint8_t page[4096];
        size_t rem = size;
        memset(page, 0xcc, sizeof(page));
        while (rem > 0u) {
            size_t chunk = (rem < sizeof(page)) ? rem : sizeof(page);
            ssize_t w = write(fd, page, chunk);
            if (w <= 0)
                break;
            rem -= (size_t)w;
        }
        (void)lseek(fd, 0, SEEK_SET);
    }
    return fd;
}

static mock_handle_t *find_handle_by_id_locked(uint64_t h)
{
    for (uint32_t i = 0u; i < MOCK_MAX_HANDLES; ++i) {
        if (g_mock.handles[i].used && g_mock.handles[i].handle == h)
            return &g_mock.handles[i];
    }
    return NULL;
}

static mock_handle_t *find_handle_by_fd_locked(int fd)
{
    if (fd < 0)
        return NULL;
    for (uint32_t i = 0u; i < MOCK_MAX_HANDLES; ++i) {
        if (g_mock.handles[i].used && g_mock.handles[i].fd_open && g_mock.handles[i].fd == fd)
            return &g_mock.handles[i];
    }
    return NULL;
}

static mock_handle_t *find_handle_by_addr_locked(void *addr)
{
    if (!addr)
        return NULL;
    for (uint32_t i = 0u; i < MOCK_MAX_HANDLES; ++i) {
        if (g_mock.handles[i].used && g_mock.handles[i].mapped_cpu
            && g_mock.handles[i].cpu_addr == addr)
            return &g_mock.handles[i];
    }
    return NULL;
}

static mock_region_t *find_region_locked(uint32_t rid)
{
    for (uint32_t i = 0u; i < MOCK_MAX_REGIONS; ++i) {
        if (g_mock.regions[i].used && g_mock.regions[i].region_id == rid)
            return &g_mock.regions[i];
    }
    return NULL;
}

/* Simulate R82 dirty D-cache writeback during xrisp_rproc_shutdown(). */
static bool va_is_smmu_mapped_locked(uint64_t va)
{
    for (uint32_t i = 0u; i < MOCK_MAX_HANDLES; ++i) {
        mock_handle_t *mh = &g_mock.handles[i];
        if (!mh->used || !mh->is_probe || !mh->pte_mapped)
            continue;
        if (va >= mh->iova && va < mh->iova + (uint64_t)mh->size) {
            mock_region_t *mr = find_region_locked(mh->region_id);
            if (mr && mr->mpu_active && !mr->freed)
                return true;
        }
    }
    return false;
}

static void write_probe_rsp_slot_locked(uint64_t msg_id, uint32_t probe_result, bool set_bitmap)
{
    xrisp_abi_msg_bitmap_t bm;
    uint8_t rsp_wire[XRISP_PPM_ISP_WIRE_SIZE];
    if (!g_mock.shm_backing || g_mock.shm_size < sizeof(bm) + XRISP_MSG_BUF_SLOT_SIZE)
        return;
    memset(&bm, 0, sizeof(bm));
    if (set_bitmap)
        bm.bitmap[0] = 1ULL; /* slot 0 */
    memset(rsp_wire, 0, sizeof(rsp_wire));
    xrisp_put_le64(rsp_wire + 0u, msg_id);
    xrisp_put_le32(rsp_wire + 8u, XRISP_RSP_PROBE);
    xrisp_put_le32(rsp_wire + 12u, probe_result);
    memcpy(g_mock.shm_backing + sizeof(bm), rsp_wire, sizeof(rsp_wire));
    atomic_thread_fence(memory_order_release);
    memcpy(g_mock.shm_backing, &bm, sizeof(bm));
}

static void write_simple_rsp_slot_locked(uint64_t msg_id, uint32_t rsp_op, uint32_t status)
{
    xrisp_abi_msg_bitmap_t bm;
    uint8_t rsp_wire[XRISP_PPM_ISP_WIRE_SIZE];
    if (!g_mock.shm_backing || g_mock.shm_size < sizeof(bm) + XRISP_MSG_BUF_SLOT_SIZE)
        return;
    memset(&bm, 0, sizeof(bm));
    bm.bitmap[0] = 1ULL;
    memset(rsp_wire, 0, sizeof(rsp_wire));
    xrisp_put_le64(rsp_wire + 0u, msg_id);
    xrisp_put_le32(rsp_wire + 8u, rsp_op);
    xrisp_put_le32(rsp_wire + 12u, status);
    memcpy(g_mock.shm_backing + sizeof(bm), rsp_wire, sizeof(rsp_wire));
    atomic_thread_fence(memory_order_release);
    memcpy(g_mock.shm_backing, &bm, sizeof(bm));
}

/* =========================================================================
 * --wrap syscall interceptors
 * ========================================================================= */

int __wrap_openat(int dirfd, const char *pathname, int flags, ...)
{
    mode_t mode = 0;
    if ((flags & O_CREAT) != 0) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }
    if (atomic_load_explicit(&g_mock_lock_ready, memory_order_acquire) && pathname && strcmp(pathname, MOCK_DEV_BASE) == 0) {
        pthread_mutex_lock(&g_mock_lock);
        if (g_mock.active) {
            int fd = mock_create_backing_fd_locked(0u);
            if (fd < 0) {
                pthread_mutex_unlock(&g_mock_lock);
                errno = ENOMEM;
                return -1;
            }
            g_mock.dev_fd = fd;
            g_mock.dev_fd_open = true;
            pthread_mutex_unlock(&g_mock_lock);
            return fd;
        }
        pthread_mutex_unlock(&g_mock_lock);
    }
    if ((flags & O_CREAT) != 0)
        return __real_openat(dirfd, pathname, flags, mode);
    return __real_openat(dirfd, pathname, flags);
}

int __wrap___openat_2(int dirfd, const char *pathname, int flags)
{
    if (atomic_load_explicit(&g_mock_lock_ready, memory_order_acquire) && pathname && strcmp(pathname, MOCK_DEV_BASE) == 0) {
        pthread_mutex_lock(&g_mock_lock);
        if (g_mock.active) {
            int fd = mock_create_backing_fd_locked(0u);
            if (fd < 0) {
                pthread_mutex_unlock(&g_mock_lock);
                errno = ENOMEM;
                return -1;
            }
            g_mock.dev_fd = fd;
            g_mock.dev_fd_open = true;
            pthread_mutex_unlock(&g_mock_lock);
            return fd;
        }
        pthread_mutex_unlock(&g_mock_lock);
    }
    return __real___openat_2(dirfd, pathname, flags);
}

int __wrap_fstat(int fd, struct stat *st)
{
    int rc = __real_fstat(fd, st);
    if (rc == 0 && st && atomic_load_explicit(&g_mock_lock_ready, memory_order_acquire)) {
        pthread_mutex_lock(&g_mock_lock);
        if (g_mock.active && g_mock.dev_fd_open && fd == g_mock.dev_fd) {
            st->st_mode = (st->st_mode & ~(mode_t)S_IFMT) | S_IFCHR;
        }
        pthread_mutex_unlock(&g_mock_lock);
    }
    return rc;
}

void *__wrap_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)
{
    void *p;
    if (atomic_load_explicit(&g_mock_lock_ready, memory_order_acquire) && fd >= 0) {
        pthread_mutex_lock(&g_mock_lock);
        if (g_mock.active) {
            mock_handle_t *mh = find_handle_by_fd_locked(fd);
            if (mh) {
                if (mh->is_probe) {
                    g_mock.mmap_probe_call_idx++;
                    if (g_mock.fail_mmap_probe_at != 0u
                        && g_mock.mmap_probe_call_idx == g_mock.fail_mmap_probe_at) {
                        pthread_mutex_unlock(&g_mock_lock);
                        errno = ENOMEM;
                        return MAP_FAILED;
                    }
                }
                pthread_mutex_unlock(&g_mock_lock);
                p = __real_mmap(addr, len, prot, flags, fd, off);
                if (p == MAP_FAILED)
                    return MAP_FAILED;
                pthread_mutex_lock(&g_mock_lock);
                if (g_mock.reenter_at == REENTER_IN_MMAP_PROBE_1
                    && g_mock.mmap_probe_call_idx == 1u
                    && !g_mock.reenter_fired && g_mock.reenter_sess != NULL) {
                    xrisp_cdi_session_t *s = g_mock.reenter_sess;
                    g_mock.reenter_fired = true;
                    g_mock.reenter_mmap_addr = p;
                    g_mock.reenter_mmap_len = len;
                    pthread_mutex_unlock(&g_mock_lock);
                    xrisp_cdi_v4l2_emergency_teardown(s);
                    return p;
                }
                mh = find_handle_by_fd_locked(fd);
                if (mh) {
                    mh->mapped_cpu = true;
                    mh->cpu_addr = p;
                    if (mh->is_probe) {
                        g_mock.active_probe_mmaps++;
                    } else {
                        g_mock.active_shm_mmaps++;
                        g_mock.shm_backing = (uint8_t *)__real_mmap(
                            NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
                        g_mock.shm_size = (g_mock.shm_backing != MAP_FAILED) ? len : 0u;
                        if (g_mock.shm_backing == MAP_FAILED)
                            g_mock.shm_backing = NULL;
                    }
                }
                pthread_mutex_unlock(&g_mock_lock);
                return p;
            }
        }
        pthread_mutex_unlock(&g_mock_lock);
    }
    return __real_mmap(addr, len, prot, flags, fd, off);
}

int __wrap_munmap(void *addr, size_t len)
{
    if (atomic_load_explicit(&g_mock_lock_ready, memory_order_acquire) && addr) {
        pthread_mutex_lock(&g_mock_lock);
        if (g_mock.active) {
            if (g_mock.reenter_mmap_addr != NULL && addr == g_mock.reenter_mmap_addr
                && len == g_mock.reenter_mmap_len) {
                g_mock.reenter_mmap_addr = NULL;
                g_mock.reenter_mmap_unmapped_exact++;
            }
            mock_handle_t *mh = find_handle_by_addr_locked(addr);
            if (mh) {
                mh->mapped_cpu = false;
                mh->cpu_addr = NULL;
                if (mh->is_probe) {
                    if (g_mock.active_probe_mmaps > 0u)
                        g_mock.active_probe_mmaps--;
                    else
                        g_mock.double_munmap_count++;
                    mock_record_ev_locked(EV_UNMAP_PROBE, mh->handle);
                } else {
                    if (g_mock.active_shm_mmaps > 0u)
                        g_mock.active_shm_mmaps--;
                    else
                        g_mock.double_munmap_count++;
                    if (g_mock.shm_backing) {
                        void *sb = g_mock.shm_backing;
                        size_t ssz = g_mock.shm_size;
                        g_mock.shm_backing = NULL;
                        g_mock.shm_size = 0u;
                        __real_munmap(sb, ssz);
                    }
                    mock_record_ev_locked(EV_UNMAP_SHM, mh->handle);
                }
            }
        }
        pthread_mutex_unlock(&g_mock_lock);
    }
    return __real_munmap(addr, len);
}

int __wrap_close(int fd)
{
    if (atomic_load_explicit(&g_mock_lock_ready, memory_order_acquire) && fd >= 0) {
        pthread_mutex_lock(&g_mock_lock);
        if (g_mock.active) {
            if (fd == g_mock.dev_fd || (g_mock.closed_dev_fd >= 0 && fd == g_mock.closed_dev_fd)) {
                if (g_mock.dev_fd_open && fd == g_mock.dev_fd) {
                    bool buf_bitmap_nonempty = false;
                    bool has_unfreed_region = false;
                    g_mock.dev_fd_open = false;
                    g_mock.closed_dev_fd = fd;
                    g_mock.dev_fd = -1;
                    /*
                     * Model kernel xrisp_cdm_res_close() (xrisp_cdm.c:76-87) +
                     * xrisp_cbm_buf_need_release() (xrisp_cbm_buf.c:1258-1271),
                     * which ONLY scans g_cam_buf_mgr.bitmap (buffer handles) and
                     * NOT bitmap_region: if all handles were released before
                     * close(dev_fd) while an empty dynamic region remains set,
                     * cbm_buf_release_all() is skipped and the region leaks!
                     */
                    if (g_mock.isp_powered) {
                        g_mock.isp_powered = false;
                        g_mock.has_dirty_r82_line = false;
                    }
                    for (uint32_t i = 0u; i < MOCK_MAX_HANDLES; ++i) {
                        if (g_mock.handles[i].used && !g_mock.handles[i].released) {
                            buf_bitmap_nonempty = true;
                            break;
                        }
                    }
                    for (uint32_t i = 0u; i < MOCK_MAX_REGIONS; ++i) {
                        if (g_mock.regions[i].used && !g_mock.regions[i].freed) {
                            has_unfreed_region = true;
                            break;
                        }
                    }
                    if (has_unfreed_region && !buf_bitmap_nonempty)
                        g_mock.kernel_region_leak_count++;
                    mock_record_ev_locked(EV_CLOSE_DEV_FD, (uint64_t)(unsigned)fd);
                } else {
                    g_mock.double_close_count++;
                }
            } else {
                mock_handle_t *mh = find_handle_by_fd_locked(fd);
                if (mh) {
                    mh->fd_open = false;
                    mh->fd = -1;
                    if (mh->is_probe) {
                        if (g_mock.active_probe_fds > 0u)
                            g_mock.active_probe_fds--;
                        else
                            g_mock.double_close_count++;
                        mock_record_ev_locked(EV_CLOSE_PROBE_FD, mh->handle);
                    } else {
                        if (g_mock.active_shm_fds > 0u)
                            g_mock.active_shm_fds--;
                        else
                            g_mock.double_close_count++;
                        mock_record_ev_locked(EV_CLOSE_SHM_FD, mh->handle);
                    }
                }
            }
        }
        pthread_mutex_unlock(&g_mock_lock);
    }
    return __real_close(fd);
}

int __wrap_poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
    if (atomic_load_explicit(&g_mock_lock_ready, memory_order_acquire) && fds && nfds >= 1u) {
        pthread_mutex_lock(&g_mock_lock);
        if (g_mock.active && !g_mock.dev_fd_open && g_mock.closed_dev_fd >= 0
            && fds[0].fd == g_mock.closed_dev_fd) {
            g_mock.poll_on_closed_fd_count++;
        }
        if (g_mock.active && g_mock.dev_fd_open && fds[0].fd == g_mock.dev_fd) {
            if (g_mock.reenter_at == REENTER_IN_POLL && !g_mock.reenter_fired
                && g_mock.reenter_sess != NULL) {
                xrisp_cdi_session_t *s = g_mock.reenter_sess;
                g_mock.reenter_fired = true;
                pthread_mutex_unlock(&g_mock_lock);
                xrisp_cdi_v4l2_emergency_teardown(s);
                errno = EINTR;
                return -1;
            }
            if (g_mock.pause_in_poll) {
                atomic_store(&g_mock.entered_poll, true);
                pthread_mutex_unlock(&g_mock_lock);
                for (unsigned i = 0u; i < 2000u && !atomic_load(&g_mock.release_poll); ++i)
                    usleep(500);
                pthread_mutex_lock(&g_mock_lock);
            }
            if (g_mock.poll_eintr_sig != 0) {
                int sig = g_mock.poll_eintr_sig;
                g_mock.poll_eintr_sig = 0;
                if (g_mock.abort_target)
                    *g_mock.abort_target = (sig_atomic_t)sig;
                pthread_mutex_unlock(&g_mock_lock);
                errno = EINTR;
                return -1;
            }
            if (g_mock.hang_poll) {
                int sl = (timeout > 0 && timeout < 15) ? timeout : 10;
                pthread_mutex_unlock(&g_mock_lock);
                if (nfds >= 2u)
                    return __real_poll(fds + 1, nfds - 1u, sl);
                usleep((useconds_t)sl * 1000u);
                fds[0].revents = 0;
                return 0;
            }
            if (g_mock.wdt_pending || g_mock.rsp_pending) {
                fds[0].revents = POLLPRI;
                if (nfds >= 2u)
                    fds[1].revents = 0;
                pthread_mutex_unlock(&g_mock_lock);
                return 1;
            }
            pthread_mutex_unlock(&g_mock_lock);
            return 0;
        }
        pthread_mutex_unlock(&g_mock_lock);
    }
    return __real_poll(fds, nfds, timeout);
}

int __wrap___poll_chk(struct pollfd *fds, nfds_t nfds, int timeout, size_t fdslen)
{
    (void)fdslen;
    return __wrap_poll(fds, nfds, timeout);
}

int __wrap_ioctl(int fd, unsigned long req, ...)
{
    void *argp = NULL;
    va_list ap;
    va_start(ap, req);
    argp = va_arg(ap, void *);
    va_end(ap);

    if (!atomic_load_explicit(&g_mock_lock_ready, memory_order_acquire))
        return __real_ioctl(fd, req, argp);

    pthread_mutex_lock(&g_mock_lock);
    if (!g_mock.active || !g_mock.dev_fd_open || fd != g_mock.dev_fd) {
        pthread_mutex_unlock(&g_mock_lock);
        return __real_ioctl(fd, req, argp);
    }

    if (req == (unsigned long)XRISP_IOC_INIT) {
        pthread_mutex_unlock(&g_mock_lock);
        return 0;
    }
    if (req == VIDIOC_SUBSCRIBE_EVENT) {
        pthread_mutex_unlock(&g_mock_lock);
        return 0;
    }
    if (req == VIDIOC_UNSUBSCRIBE_EVENT) {
        const struct v4l2_event_subscription *sub =
            (const struct v4l2_event_subscription *)argp;
        if (sub && sub->id == XRISP_EVT_ID_ISP_WATCHDOG)
            mock_record_ev_locked(EV_UNSUB_WDT, 0u);
        else
            mock_record_ev_locked(EV_UNSUB_MSG, 0u);
        pthread_mutex_unlock(&g_mock_lock);
        return 0;
    }
    if (req == VIDIOC_DQEVENT) {
        struct v4l2_event *ev = (struct v4l2_event *)argp;
        memset(ev, 0, sizeof(*ev));
        if (g_mock.wdt_pending) {
            g_mock.wdt_pending = false;
            ev->type = XRISP_EVT_RING_CAMERA;
            ev->id = XRISP_EVT_ID_ISP_WATCHDOG;
            pthread_mutex_unlock(&g_mock_lock);
            return 0;
        }
        if (g_mock.rsp_pending) {
            g_mock.rsp_pending = false;
            ev->type = XRISP_EVT_RING_CAMERA;
            ev->id = XRISP_EVT_ID_ISP_MSG;
            ev->u.data[0] = 0u;
            pthread_mutex_unlock(&g_mock_lock);
            return 0;
        }
        pthread_mutex_unlock(&g_mock_lock);
        errno = EAGAIN;
        return -1;
    }

    if (req == (unsigned long)XRISP_IOC_CBM_BUF) {
        xrisp_abi_control_arg_t *ctrl = (xrisp_abi_control_arg_t *)argp;
        void *payload = (void *)(uintptr_t)ctrl->handle;
        switch (ctrl->op_code) {
        case XRISP_CBM_OP_ALLOC_IOVA_REGION: {
            xrisp_abi_buf_region_t *r = (xrisp_abi_buf_region_t *)payload;
            uint32_t rid;
            mock_region_t *mr = NULL;
            if (g_mock.alloc_region_eintr_sig != 0) {
                int sig = g_mock.alloc_region_eintr_sig;
                g_mock.eintr_abort_ioctls_seen++;
                if (g_mock.abort_target)
                    *g_mock.abort_target = (sig_atomic_t)sig;
                if (g_mock.eintr_abort_ioctls_seen <= 3u) {
                    pthread_mutex_unlock(&g_mock_lock);
                    errno = EINTR;
                    return -1;
                }
                pthread_mutex_unlock(&g_mock_lock);
                errno = EIO;
                return -1;
            }
            if (g_mock.reenter_at == REENTER_IN_ALLOC_REGION && !g_mock.reenter_fired
                && g_mock.reenter_sess != NULL) {
                xrisp_cdi_session_t *s = g_mock.reenter_sess;
                g_mock.reenter_fired = true;
                pthread_mutex_unlock(&g_mock_lock);
                xrisp_cdi_v4l2_emergency_teardown(s);
                r->region = 2u;
                return 0;
            }
            if (g_mock.fail_alloc_region_errno != 0) {
                int e = g_mock.fail_alloc_region_errno;
                pthread_mutex_unlock(&g_mock_lock);
                errno = e;
                return -1;
            }
            if (g_mock.force_region_id != 0u) {
                rid = g_mock.force_region_id;
                g_mock.force_region_id = 0u;
                r->region = rid;
                mock_record_ev_locked(EV_ALLOC_REGION, rid);
                pthread_mutex_unlock(&g_mock_lock);
                return 0;
            }
            if (g_mock.next_region_id >= XRISP_CBM_SHM_REGION_NUM) {
                pthread_mutex_unlock(&g_mock_lock);
                errno = EBADSLT;
                return -1;
            }
            rid = g_mock.next_region_id++;
            for (uint32_t i = 0u; i < MOCK_MAX_REGIONS; ++i) {
                if (!g_mock.regions[i].used) {
                    mr = &g_mock.regions[i];
                    break;
                }
            }
            if (!mr) {
                pthread_mutex_unlock(&g_mock_lock);
                errno = ENOMEM;
                return -1;
            }
            mr->used = true;
            mr->mpu_active = false;
            mr->freed = false;
            mr->region_id = rid;
            mr->next_iova = (uint64_t)XRISP_CBM_SHM_IOVA_BASE
                          + (uint64_t)(rid - 2u) * (uint64_t)XRISP_CBM_REGION_64MB_SIZE;
            r->region = rid;
            mock_record_ev_locked(EV_ALLOC_REGION, rid);
            if (g_mock.set_abort_in_alloc_region_sig != 0 && g_mock.abort_target != NULL) {
                *g_mock.abort_target = (sig_atomic_t)g_mock.set_abort_in_alloc_region_sig;
                g_mock.set_abort_in_alloc_region_sig = 0;
            }
            pthread_mutex_unlock(&g_mock_lock);
            return 0;
        }
        case XRISP_CBM_OP_ALLOC_MAP: {
            xrisp_abi_buf_req_t *br = (xrisp_abi_buf_req_t *)payload;
            bool is_probe = (br->buf_region >= 2u);
            mock_handle_t *mh = NULL;
            uint64_t h;
            uint64_t iova = 0u;
            int bfd = -1;

            if (!is_probe && g_mock.shm_return_dup_dev_fd) {
                g_mock.shm_return_dup_dev_fd = false;
                h = g_mock.next_handle++;
                mh = &g_mock.handles[0];
                mh->used = true;
                mh->is_probe = false;
                mh->released = false;
                mh->fd_open = false;
                mh->handle = h;
                mh->fd = -1;
                br->desc.buf_handle = h;
                br->desc.fd = g_mock.dev_fd;
                br->desc.hwaddr = 0u;
                pthread_mutex_unlock(&g_mock_lock);
                return 0;
            }
            if (!is_probe && g_mock.shm_return_u64max_handle) {
                g_mock.shm_return_u64max_handle = false;
                bfd = mock_create_backing_fd_locked(br->size);
                br->desc.buf_handle = UINT64_MAX;
                br->desc.fd = bfd;
                br->desc.hwaddr = 0u;
                pthread_mutex_unlock(&g_mock_lock);
                return 0;
            }
            if (is_probe) {
                g_mock.probe_alloc_call_idx++;
                if (g_mock.alloc_map_eintr_at != 0u
                    && g_mock.probe_alloc_call_idx >= g_mock.alloc_map_eintr_at
                    && g_mock.alloc_map_eintr_sig != 0) {
                    int sig = g_mock.alloc_map_eintr_sig;
                    g_mock.eintr_abort_ioctls_seen++;
                    if (g_mock.abort_target)
                        *g_mock.abort_target = (sig_atomic_t)sig;
                    if (g_mock.eintr_abort_ioctls_seen <= 3u) {
                        pthread_mutex_unlock(&g_mock_lock);
                        errno = EINTR;
                        return -1;
                    }
                    pthread_mutex_unlock(&g_mock_lock);
                    errno = EIO;
                    return -1;
                }
                if (g_mock.fail_probe_alloc_at != 0u
                    && g_mock.probe_alloc_call_idx == g_mock.fail_probe_alloc_at) {
                    int e = g_mock.fail_probe_alloc_errno ? g_mock.fail_probe_alloc_errno : ENOMEM;
                    pthread_mutex_unlock(&g_mock_lock);
                    errno = e;
                    return -1;
                }
            }
            for (uint32_t i = 0u; i < MOCK_MAX_HANDLES; ++i) {
                if (!g_mock.handles[i].used) {
                    mh = &g_mock.handles[i];
                    break;
                }
            }
            if (!mh) {
                pthread_mutex_unlock(&g_mock_lock);
                errno = ENOMEM;
                return -1;
            }
            h = g_mock.next_handle++;
            if (is_probe) {
                mock_region_t *mr = find_region_locked(br->buf_region);
                if (!mr || mr->freed) {
                    pthread_mutex_unlock(&g_mock_lock);
                    errno = EINVAL;
                    return -1;
                }
                iova = mr->next_iova;
                mr->next_iova += (uint64_t)br->size;
                /* Kernel xrisp_cbm_iova.c:429 exposes MPU immediately on ALLOC_MAP. */
                mr->mpu_active = true;
                if (g_mock.dup_handle_probe_alloc_at != 0u
                    && g_mock.probe_alloc_call_idx == g_mock.dup_handle_probe_alloc_at) {
                    bfd = mock_create_backing_fd_locked(br->size);
                    br->desc.buf_handle = g_mock.dup_handle_value;
                    br->desc.fd = bfd;
                    br->desc.hwaddr = iova;
                    pthread_mutex_unlock(&g_mock_lock);
                    return 0;
                }
                if (g_mock.malform_probe_alloc_at != 0u
                    && g_mock.probe_alloc_call_idx == g_mock.malform_probe_alloc_at) {
                    mh->used = true;
                    mh->is_probe = true;
                    mh->pte_mapped = true;
                    mh->released = false;
                    mh->handle = h;
                    mh->region_id = br->buf_region;
                    mh->size = br->size;
                    mh->iova = (g_mock.malform_mode == 2) ? 0u : iova;
                    if (g_mock.malform_mode == 2) {
                        bfd = mock_create_backing_fd_locked(br->size);
                        mh->fd = bfd;
                        mh->fd_open = (bfd >= 0);
                        if (bfd >= 0)
                            g_mock.active_probe_fds++;
                    } else {
                        mh->fd = -1;
                        mh->fd_open = false;
                    }
                    br->desc.buf_handle = h;
                    br->desc.fd = mh->fd;
                    br->desc.hwaddr = mh->iova;
                    g_mock.probe_alloc_ok++;
                    mock_record_ev_locked(EV_ALLOC_BUF_PROBE, h);
                    pthread_mutex_unlock(&g_mock_lock);
                    return 0;
                }
            }
            bfd = mock_create_backing_fd_locked(br->size);
            if (bfd < 0) {
                pthread_mutex_unlock(&g_mock_lock);
                errno = ENOMEM;
                return -1;
            }
            mh->used = true;
            mh->is_probe = is_probe;
            mh->pte_mapped = is_probe;
            mh->released = false;
            mh->fd_open = true;
            mh->mapped_cpu = false;
            mh->handle = h;
            mh->region_id = br->buf_region;
            mh->size = br->size;
            mh->iova = iova;
            mh->fd = bfd;
            mh->cpu_addr = NULL;
            if (is_probe) {
                g_mock.active_probe_fds++;
                g_mock.probe_alloc_ok++;
                mock_record_ev_locked(EV_ALLOC_BUF_PROBE, h);
            } else {
                g_mock.active_shm_fds++;
                mock_record_ev_locked(EV_ALLOC_BUF_SHM, h);
            }
            br->desc.buf_handle = h;
            br->desc.fd = bfd;
            br->desc.hwaddr = iova;
            pthread_mutex_unlock(&g_mock_lock);
            return 0;
        }
        case XRISP_CBM_OP_CPU_ACCESS_END: {
            xrisp_abi_buf_cache_t *cc = (xrisp_abi_buf_cache_t *)payload;
            g_mock.cpu_end_call_idx++;
            if (g_mock.cpu_end_eintr_at != 0u
                && g_mock.cpu_end_call_idx >= g_mock.cpu_end_eintr_at
                && g_mock.cpu_end_eintr_sig != 0) {
                int sig = g_mock.cpu_end_eintr_sig;
                g_mock.eintr_abort_ioctls_seen++;
                if (g_mock.abort_target)
                    *g_mock.abort_target = (sig_atomic_t)sig;
                if (g_mock.eintr_abort_ioctls_seen <= 3u) {
                    pthread_mutex_unlock(&g_mock_lock);
                    errno = EINTR;
                    return -1;
                }
                pthread_mutex_unlock(&g_mock_lock);
                errno = EIO;
                return -1;
            }
            mock_record_ev_locked(EV_CPU_ACCESS_END, cc->buf_handle);
            if (g_mock.reenter_at == REENTER_IN_CPU_ACCESS_END && !g_mock.reenter_fired
                && g_mock.reenter_sess != NULL) {
                xrisp_cdi_session_t *s = g_mock.reenter_sess;
                g_mock.reenter_fired = true;
                pthread_mutex_unlock(&g_mock_lock);
                xrisp_cdi_v4l2_emergency_teardown(s);
                return 0;
            }
            if (g_mock.fail_cpu_end_at != 0u
                && g_mock.cpu_end_call_idx == g_mock.fail_cpu_end_at) {
                pthread_mutex_unlock(&g_mock_lock);
                errno = EIO;
                return -1;
            }
            if (g_mock.set_abort_after_alloc_at != 0u
                && g_mock.cpu_end_call_idx == g_mock.set_abort_after_alloc_at
                && g_mock.abort_target != NULL) {
                *g_mock.abort_target = (sig_atomic_t)g_mock.set_abort_sig;
            }
            pthread_mutex_unlock(&g_mock_lock);
            return 0;
        }
        case XRISP_CBM_OP_RELEASE: {
            xrisp_abi_buf_release_t *rel = (xrisp_abi_buf_release_t *)payload;
            mock_handle_t *mh;
            if (rel->buf_handle == UINT64_MAX)
                g_mock.u64max_release_count++;
            mh = find_handle_by_id_locked(rel->buf_handle);
            if (!mh) {
                g_mock.double_release_count++;
                pthread_mutex_unlock(&g_mock_lock);
                errno = EINVAL;
                return -1;
            }
            if (mh->released) {
                g_mock.double_release_count++;
                pthread_mutex_unlock(&g_mock_lock);
                errno = EINVAL;
                return -1;
            }
            if (g_mock.isp_powered || g_mock.isp_pd_in_flight || g_mock.isp_pd_failed)
                g_mock.early_release_violations++;
            mh->released = true;
            if (mh->is_probe) {
                g_mock.probe_cbm_rel_calls++;
                mock_record_ev_locked(EV_CBM_RELEASE_PROBE, mh->handle);
                if (g_mock.reenter_at == REENTER_IN_CBM_REL_PROBE_1
                    && g_mock.probe_cbm_rel_calls == 1u
                    && !g_mock.reenter_fired && g_mock.reenter_sess != NULL) {
                    xrisp_cdi_session_t *s = g_mock.reenter_sess;
                    g_mock.reenter_fired = true;
                    pthread_mutex_unlock(&g_mock_lock);
                    xrisp_cdi_v4l2_emergency_teardown(s);
                    return 0;
                }
            } else {
                g_mock.shm_cbm_rel_calls++;
                mock_record_ev_locked(EV_CBM_RELEASE_SHM, mh->handle);
            }
            pthread_mutex_unlock(&g_mock_lock);
            return 0;
        }
        case XRISP_CBM_OP_FREE_IOVA_REGION: {
            xrisp_abi_buf_region_t *r = (xrisp_abi_buf_region_t *)payload;
            mock_region_t *mr = find_region_locked(r->region);
            if (!mr || mr->freed) {
                g_mock.double_free_region_count++;
                pthread_mutex_unlock(&g_mock_lock);
                errno = EINVAL;
                return -1;
            }
            if (g_mock.isp_powered || g_mock.isp_pd_in_flight || g_mock.isp_pd_failed)
                g_mock.early_release_violations++;
            mr->freed = true;
            mr->mpu_active = false;
            for (uint32_t i = 0u; i < MOCK_MAX_HANDLES; ++i) {
                if (g_mock.handles[i].used && g_mock.handles[i].region_id == r->region)
                    g_mock.handles[i].pte_mapped = false;
            }
            g_mock.probe_free_reg_calls++;
            mock_record_ev_locked(EV_FREE_REGION, r->region);
            pthread_mutex_unlock(&g_mock_lock);
            return 0;
        }
        default:
            pthread_mutex_unlock(&g_mock_lock);
            errno = EINVAL;
            return -1;
        }
    }

    if (req == (unsigned long)XRISP_IOC_CAMERA_CMD) {
        xrisp_abi_control_arg_t *ctrl = (xrisp_abi_control_arg_t *)argp;
        void *payload = (void *)(uintptr_t)ctrl->handle;
        switch (ctrl->op_code) {
        case XRISP_CAM_CMD_MSG_BUFFER_REGISTER:
            if (g_mock.fail_msg_reg_errno != 0) {
                int e = g_mock.fail_msg_reg_errno;
                pthread_mutex_unlock(&g_mock_lock);
                errno = e;
                return -1;
            }
            pthread_mutex_unlock(&g_mock_lock);
            return 0;
        case XRISP_CAM_CMD_MSG_BUFFER_UNREGISTER:
            mock_record_ev_locked(EV_MSG_BUF_UNREG, 0u);
            pthread_mutex_unlock(&g_mock_lock);
            return 0;
        case XRISP_CAM_CMD_MSG_BUFFER_IDX_RELEASE:
            pthread_mutex_unlock(&g_mock_lock);
            return 0;
        case XRISP_CAM_CMD_ISP_POWER_UP:
            g_mock.isp_pu_calls++;
            if (g_mock.fail_isp_pu_errno != 0) {
                int e = g_mock.fail_isp_pu_errno;
                pthread_mutex_unlock(&g_mock_lock);
                errno = e;
                return -1;
            }
            g_mock.isp_powered = true;
            mock_record_ev_locked(EV_ISP_POWER_UP, 0u);
            pthread_mutex_unlock(&g_mock_lock);
            return 0;
        case XRISP_CAM_CMD_ISP_POWER_DOWN: {
            const xrisp_abi_power_down_t *pd = (const xrisp_abi_power_down_t *)payload;
            if (g_mock.isp_pd_eintr_count > 0) {
                g_mock.isp_pd_eintr_count--;
                g_mock.isp_pd_eintr_retries++;
                pthread_mutex_unlock(&g_mock_lock);
                errno = EINTR;
                return -1;
            }
            if (g_mock.isp_pd_calls > 0u)
                g_mock.double_isp_pd_count++;
            g_mock.isp_pd_calls++;
            g_mock.isp_pd_direct_flag = pd ? pd->direct_powerdown : 0u;
            g_mock.isp_pd_in_flight = true;
            g_mock.isp_pd_enter_seq = mock_record_ev_locked(EV_ISP_POWER_DOWN_ENTER,
                                                            g_mock.isp_pd_direct_flag);

            if ((g_mock.reenter_at == REENTER_IN_ISP_PD
                 || g_mock.reenter_at == REENTER_IN_EMERG_SELF)
                && !g_mock.reenter_fired && g_mock.reenter_sess != NULL) {
                xrisp_cdi_session_t *s = g_mock.reenter_sess;
                g_mock.reenter_fired = true;
                g_mock.isp_pd_interrupted = true;
                pthread_mutex_unlock(&g_mock_lock);
                xrisp_cdi_v4l2_emergency_teardown(s);
                pthread_mutex_lock(&g_mock_lock);
                g_mock.isp_pd_in_flight = false;
                g_mock.isp_powered = false;
                g_mock.isp_pd_done_seq = mock_record_ev_locked(EV_ISP_POWER_DOWN_DONE, 0u);
                pthread_mutex_unlock(&g_mock_lock);
                return 0;
            }

            /* Model #276 R82 dirty D-cache flush at shutdown (+0.697 ms). */
            if (g_mock.has_dirty_r82_line && !va_is_smmu_mapped_locked(g_mock.dirty_va))
                g_mock.smmu_event_0x10_count++;

            if (g_mock.fail_isp_pd_errno != 0) {
                int e = g_mock.fail_isp_pd_errno;
                g_mock.isp_pd_in_flight = false;
                g_mock.isp_pd_failed = true;
                /* Keep isp_powered=true for non-EBUSY errors to model live R82. */
                g_mock.isp_pd_done_seq = mock_record_ev_locked(EV_ISP_POWER_DOWN_DONE, (uint64_t)e);
                pthread_mutex_unlock(&g_mock_lock);
                errno = e;
                return -1;
            }

            g_mock.isp_pd_in_flight = false;
            g_mock.isp_powered = false;
            g_mock.has_dirty_r82_line = false;
            g_mock.isp_pd_done_seq = mock_record_ev_locked(EV_ISP_POWER_DOWN_DONE, 0u);
            pthread_mutex_unlock(&g_mock_lock);
            return 0;
        }
        case XRISP_CAM_CMD_GET_TIMESTAMP: {
            xrisp_abi_timestamp_t *ts = (xrisp_abi_timestamp_t *)payload;
            if (g_mock.get_ts_eintr_sig != 0) {
                int sig = g_mock.get_ts_eintr_sig;
                g_mock.eintr_abort_ioctls_seen++;
                if (g_mock.abort_target)
                    *g_mock.abort_target = (sig_atomic_t)sig;
                if (g_mock.eintr_abort_ioctls_seen <= 3u) {
                    pthread_mutex_unlock(&g_mock_lock);
                    errno = EINTR;
                    return -1;
                }
                pthread_mutex_unlock(&g_mock_lock);
                errno = EIO;
                return -1;
            }
            ts->time_ns = 192908576000ULL;
            if (g_mock.reenter_at == REENTER_IN_GET_TS && !g_mock.reenter_fired
                && g_mock.reenter_sess != NULL) {
                xrisp_cdi_session_t *s = g_mock.reenter_sess;
                g_mock.reenter_fired = true;
                pthread_mutex_unlock(&g_mock_lock);
                xrisp_cdi_v4l2_emergency_teardown(s);
                return 0;
            }
            if (g_mock.set_abort_in_get_ts_sig != 0 && g_mock.abort_target != NULL) {
                *g_mock.abort_target = (sig_atomic_t)g_mock.set_abort_in_get_ts_sig;
                g_mock.set_abort_in_get_ts_sig = 0;
            }
            pthread_mutex_unlock(&g_mock_lock);
            return 0;
        }
        case XRISP_CAM_CMD_SENSOR_POWER_UP: {
            if (g_mock.sensor_pu_eintr_sig != 0) {
                int sig = g_mock.sensor_pu_eintr_sig;
                g_mock.sensor_pu_eintr_sig = 0;
                if (g_mock.abort_target)
                    *g_mock.abort_target = (sig_atomic_t)sig;
                pthread_mutex_unlock(&g_mock_lock);
                errno = EINTR;
                return -1;
            }
            g_mock.sensor_pu_calls++;
            if (payload && ctrl->size >= sizeof(xrisp_abi_sensor_power_ctrl_t)) {
                const xrisp_abi_sensor_power_ctrl_t *pc =
                    (const xrisp_abi_sensor_power_ctrl_t *)payload;
                g_mock.last_pu_count = pc->count;
                if (pc->count > 0u
                    && ctrl->size >= sizeof(*pc) + sizeof(xrisp_abi_sensor_power_setting_t)) {
                    const xrisp_abi_sensor_power_setting_t *se =
                        (const xrisp_abi_sensor_power_setting_t *)(pc + 1);
                    g_mock.last_pu_first_type = se[0].power_seq_type;
                    g_mock.last_pu_first_val = (uint32_t)se[0].power_seq_value;
                    g_mock.last_pu_first_delay = se[0].delay_ms;
                }
            }
            mock_record_ev_locked(EV_SENSOR_POWER_UP, ctrl->size);
            if (g_mock.reenter_at == REENTER_IN_SENSOR_PU && !g_mock.reenter_fired
                && g_mock.reenter_sess != NULL) {
                xrisp_cdi_session_t *s = g_mock.reenter_sess;
                g_mock.reenter_fired = true;
                pthread_mutex_unlock(&g_mock_lock);
                xrisp_cdi_v4l2_emergency_teardown(s);
                return 0;
            }
            if (g_mock.fail_sensor_pu_errno != 0) {
                int e = g_mock.fail_sensor_pu_errno;
                pthread_mutex_unlock(&g_mock_lock);
                errno = e;
                return -1;
            }
            g_mock.sensor_powered = true;
            pthread_mutex_unlock(&g_mock_lock);
            return 0;
        }
        case XRISP_CAM_CMD_SENSOR_POWER_DOWN: {
            if (g_mock.sensor_pd_eintr_count > 0) {
                g_mock.sensor_pd_eintr_count--;
                g_mock.sensor_pd_eintr_retries++;
                pthread_mutex_unlock(&g_mock_lock);
                errno = EINTR;
                return -1;
            }
            if (!g_mock.sensor_powered)
                g_mock.double_sensor_pd_count++;
            g_mock.sensor_powered = false;
            g_mock.sensor_pd_calls++;
            if (payload && ctrl->size >= sizeof(xrisp_abi_sensor_power_ctrl_t)) {
                const xrisp_abi_sensor_power_ctrl_t *pc =
                    (const xrisp_abi_sensor_power_ctrl_t *)payload;
                g_mock.last_pd_count = pc->count;
                if (pc->count > 0u
                    && ctrl->size >= sizeof(*pc)
                                     + (size_t)pc->count * sizeof(xrisp_abi_sensor_power_setting_t)) {
                    const xrisp_abi_sensor_power_setting_t *se =
                        (const xrisp_abi_sensor_power_setting_t *)(pc + 1);
                    uint32_t li = pc->count - 1u;
                    g_mock.last_pd_last_type = se[li].power_seq_type;
                    g_mock.last_pd_last_val = (uint32_t)se[li].power_seq_value;
                    g_mock.last_pd_last_delay = se[li].delay_ms;
                }
            }
            mock_record_ev_locked(EV_SENSOR_POWER_DOWN, ctrl->size);
            if (g_mock.reenter_at == REENTER_IN_SENSOR_PD
                && !g_mock.reenter_fired && g_mock.reenter_sess != NULL) {
                xrisp_cdi_session_t *s = g_mock.reenter_sess;
                g_mock.reenter_fired = true;
                pthread_mutex_unlock(&g_mock_lock);
                xrisp_cdi_v4l2_emergency_teardown(s);
                return 0;
            }
            if (g_mock.fail_sensor_pd_errno != 0) {
                int e = g_mock.fail_sensor_pd_errno;
                pthread_mutex_unlock(&g_mock_lock);
                errno = e;
                return -1;
            }
            pthread_mutex_unlock(&g_mock_lock);
            return 0;
        }
        case XRISP_CAM_CMD_ISP_MSG_SEND: {
            const xrisp_abi_msg_send_t *ms = (const xrisp_abi_msg_send_t *)payload;
            const uint8_t *wire = (const uint8_t *)(uintptr_t)ms->buffer_ptr;
            uint32_t opcode = xrisp_get_le32(wire + 8u);
            if (g_mock.msg_send_eintr_sig != 0) {
                int sig = g_mock.msg_send_eintr_sig;
                g_mock.msg_send_eintr_sig = 0;
                if (g_mock.abort_target)
                    *g_mock.abort_target = (sig_atomic_t)sig;
                pthread_mutex_unlock(&g_mock_lock);
                errno = EINTR;
                return -1;
            }
            mock_record_ev_locked(EV_ISP_MSG_SEND, opcode);
            if (g_mock.fail_msg_send_errno != 0) {
                int e = g_mock.fail_msg_send_errno;
                pthread_mutex_unlock(&g_mock_lock);
                errno = e;
                return -1;
            }
            g_mock.last_msg_id = ms->msg_id;
            if (opcode == XRISP_OP_PROBE && ms->size >= 12u + 99u) {
                const uint8_t *p = wire + 12u;
                uint64_t ee_wr_addr = xrisp_get_le64(p + 0x33u);
                uint32_t ee_wr_sz = xrisp_get_le32(p + 0x3bu);
                uint64_t ee_rd_addr = xrisp_get_le64(p + 0x3fu);
                uint32_t ee_rd_sz = xrisp_get_le32(p + 0x47u);
                uint64_t sm_addr = xrisp_get_le64(p + 0x4bu);
                uint32_t sm_sz = xrisp_get_le32(p + 0x53u);
                uint64_t ois_addr = xrisp_get_le64(p + 0x57u);
                uint32_t ois_sz = xrisp_get_le32(p + 0x5fu);
                g_mock.last_ee_read_iova = ee_rd_addr;
                g_mock.last_ee_read_size = ee_rd_sz;
                g_mock.last_ee_read_alloc_size = 0u;
                g_mock.last_ee_write_iova = ee_wr_addr;
                g_mock.last_ee_write_size = ee_wr_sz;
                g_mock.last_ee_write_alloc_size = 0u;
                g_mock.last_ois_fw_iova = ois_addr;
                g_mock.last_ois_fw_size = ois_sz;
                g_mock.last_ois_fw_alloc_size = 0u;
                g_mock.last_ee_read_tail_zero = false;
                g_mock.last_ee_write_tail_zero = false;
                g_mock.last_ois_fw_tail_zero = false;
                g_mock.last_sm_iova = sm_addr;
                g_mock.last_sm_size = sm_sz;
                for (uint32_t hi = 0u; hi < MOCK_MAX_HANDLES; ++hi) {
                    mock_handle_t *mh = &g_mock.handles[hi];
                    if (!mh->used || !mh->is_probe || mh->released)
                        continue;
                    if (ee_rd_addr != 0u && mh->iova == ee_rd_addr) {
                        g_mock.last_ee_read_alloc_size = mh->size;
                        if (mh->mapped_cpu && mh->cpu_addr && mh->size >= ee_rd_sz) {
                            const uint8_t *cp = (const uint8_t *)mh->cpu_addr;
                            bool allz = true;
                            for (uint32_t zi = 0u; zi < mh->size; ++zi) {
                                if (cp[zi] != 0u) { allz = false; break; }
                            }
                            g_mock.last_ee_read_tail_zero = allz;
                        }
                    } else if (ee_wr_addr != 0u && mh->iova == ee_wr_addr) {
                        g_mock.last_ee_write_alloc_size = mh->size;
                        if (mh->mapped_cpu && mh->cpu_addr && mh->size >= ee_wr_sz) {
                            const uint8_t *cp = (const uint8_t *)mh->cpu_addr;
                            bool allz = true;
                            for (uint32_t zi = ee_wr_sz; zi < mh->size; ++zi) {
                                if (cp[zi] != 0u) { allz = false; break; }
                            }
                            g_mock.last_ee_write_tail_zero = allz;
                        }
                    } else if (ois_addr != 0u && mh->iova == ois_addr) {
                        g_mock.last_ois_fw_alloc_size = mh->size;
                        if (mh->mapped_cpu && mh->cpu_addr && mh->size >= ois_sz) {
                            const uint8_t *cp = (const uint8_t *)mh->cpu_addr;
                            uint32_t zstart = g_mock.last_ois_fw_init_len_check;
                            bool allz = (zstart <= mh->size);
                            for (uint32_t zi = zstart; allz && zi < mh->size; ++zi) {
                                if (cp[zi] != 0u) { allz = false; break; }
                            }
                            g_mock.last_ois_fw_tail_zero = allz;
                        }
                    }
                }
                if (sm_addr != 0u && sm_sz > 0u) {
                    uint64_t off = (sm_sz > MOCK_DIRTY_SM_OFF) ? MOCK_DIRTY_SM_OFF : 0x40u;
                    g_mock.has_dirty_r82_line = true;
                    g_mock.dirty_va = sm_addr + off;
                }
                /* Model isp_firmware @ 0x8008122c memset(eeprom_write_addr, 0, 0x1c418). */
                if (ee_wr_addr != 0u) {
                    uint8_t *scratch = (uint8_t *)malloc(ee_wr_sz);
                    if (scratch && ee_wr_sz >= XRISP_EEPROM_WRITE_FW_MIN_BYTES) {
                        memset(scratch, 0, XRISP_EEPROM_WRITE_FW_MIN_BYTES);
                        g_mock.ee_memset_verified++;
                    }
                    free(scratch);
                }
                if (g_mock.inject_wdt_event) {
                    g_mock.wdt_pending = true;
                } else if (!g_mock.hang_poll) {
                    write_probe_rsp_slot_locked(ms->msg_id, g_mock.reply_probe_mask,
                                                !g_mock.inject_bad_bitmap);
                    g_mock.rsp_pending = true;
                }
            } else {
                if (opcode == XRISP_OP_OPEN && g_mock.reenter_at == REENTER_IN_OPEN_MSG_SEND
                    && !g_mock.reenter_fired && g_mock.reenter_sess != NULL) {
                    xrisp_cdi_session_t *s = g_mock.reenter_sess;
                    g_mock.reenter_fired = true;
                    pthread_mutex_unlock(&g_mock_lock);
                    xrisp_cdi_v4l2_emergency_teardown(s);
                    errno = EBADF;
                    return -1;
                }
                uint32_t rsp_op = xrisp_ppm_expected_rsp_opcode(opcode);
                write_simple_rsp_slot_locked(ms->msg_id, rsp_op, 0u);
                g_mock.rsp_pending = true;
            }
            pthread_mutex_unlock(&g_mock_lock);
            return 0;
        }
        default:
            pthread_mutex_unlock(&g_mock_lock);
            errno = EINVAL;
            return -1;
        }
    }

    pthread_mutex_unlock(&g_mock_lock);
    return __real_ioctl(fd, req, argp);
}

/* =========================================================================
 * Helpers: synthetic sensormodule builder, fd counter, hard-order validator
 * ========================================================================= */

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    struct dirent *ent;
    int cnt = 0;
    if (!d)
        return -1;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.')
            continue;
        cnt++;
    }
    closedir(d);
    return cnt - 1; /* exclude dirfd itself */
}

static void write_power_seq(uint8_t *dst, uint32_t count, uint32_t delay_ms)
{
    xrisp_put_le32(dst, count);
    for (uint32_t i = 0u; i < count; ++i) {
        uint8_t *e = dst + 4u + (size_t)i * 12u;
        uint32_t stype = (i == 0u) ? 9u : ((i % 7u) + 1u);
        uint32_t sval = (stype == 9u) ? 24000000u : 1u;
        xrisp_put_le32(e + 0u, stype);
        xrisp_put_le32(e + 4u, sval);
        xrisp_put_le32(e + 8u, delay_ms);
    }
}

static uint8_t *build_synth_sensormodule(uint8_t cam_id, bool with_eeprom,
                                         uint32_t eeprom_raw_bytes,
                                         bool with_ois_fw_req,
                                         size_t total_len)
{
    uint8_t *buf;
    const uint32_t s1_off = 0x0100u;
    const uint32_t s3_off = 0x0500u;
    const uint32_t s5_off = 0x0900u;
    const uint32_t s7_off = 0x1000u;

    if (total_len < 0x2000u)
        total_len = 0x2000u;
    buf = (uint8_t *)calloc(1u, total_len);
    if (!buf)
        return NULL;
    memcpy(buf, "Xring Sensor Module Header", 26u);
    xrisp_put_le32(buf + 0x20u, 1u);
    xrisp_put_le32(buf + 0x2cu, 5u);
    if (with_eeprom) {
        xrisp_put_le32(buf + 0x34u, s1_off);
        xrisp_put_le32(buf + s1_off + 0x1e0u, eeprom_raw_bytes);
    }
    if (with_ois_fw_req) {
        xrisp_put_le32(buf + 0x3cu, s3_off);
        xrisp_put_le32(buf + s3_off + 80u, 0u);  /* R82-managed OIS */
        xrisp_put_le32(buf + s3_off + 572u, 1u); /* requires --ois-fw */
    }
    xrisp_put_le32(buf + 0x44u, s5_off);
    xrisp_put_le32(buf + s5_off + 0x0cu, (uint32_t)cam_id);
    xrisp_put_le32(buf + 0x4cu, s7_off);
    xrisp_put_le32(buf + s7_off + 0x5cu, 0x7au);   /* 7-bit 0x3d */
    xrisp_put_le32(buf + s7_off + 0x68u, 0x0000u); /* chip_id_reg */
    xrisp_put_le32(buf + s7_off + 0x6cu, 0x38e1u); /* s5kjn1 */
    write_power_seq(buf + s7_off + XRISP_SENSORMOD_S7_POWER_UP_OFF, 7u, 2u);
    write_power_seq(buf + s7_off + XRISP_SENSORMOD_S7_POWER_DOWN_OFF, 7u, 1u);
    return buf;
}

static uint32_t first_ev_seq(mock_ev_kind_t k)
{
    for (uint32_t i = 0u; i < g_mock.event_count; ++i) {
        if (g_mock.events[i].kind == k)
            return g_mock.events[i].seq;
    }
    return 0u;
}

static uint32_t last_ev_seq(mock_ev_kind_t k)
{
    uint32_t out = 0u;
    for (uint32_t i = 0u; i < g_mock.event_count; ++i) {
        if (g_mock.events[i].kind == k)
            out = g_mock.events[i].seq;
    }
    return out;
}

static void assert_hard_order_invariants(const char *tag, bool expect_isp_pd,
                                         bool expect_probe_released)
{
    uint32_t s_pd_done = g_mock.isp_pd_done_seq;
    uint32_t s_sensor_pd_last = last_ev_seq(EV_SENSOR_POWER_DOWN);
    uint32_t s_cbm_rel_first = first_ev_seq(EV_CBM_RELEASE_PROBE);
    uint32_t s_cbm_rel_last = last_ev_seq(EV_CBM_RELEASE_PROBE);
    uint32_t s_free_reg_first = first_ev_seq(EV_FREE_REGION);
    uint32_t s_free_reg_last = last_ev_seq(EV_FREE_REGION);
    uint32_t s_unsub_wdt = first_ev_seq(EV_UNSUB_WDT);
    uint32_t s_unsub_msg = first_ev_seq(EV_UNSUB_MSG);
    uint32_t s_msg_unreg = first_ev_seq(EV_MSG_BUF_UNREG);
    uint32_t s_unmap_shm = first_ev_seq(EV_UNMAP_SHM);
    uint32_t s_close_shm = first_ev_seq(EV_CLOSE_SHM_FD);
    uint32_t s_rel_shm = first_ev_seq(EV_CBM_RELEASE_SHM);
    uint32_t s_close_dev = first_ev_seq(EV_CLOSE_DEV_FD);
    uint32_t alloc_regions = 0u;
    uint32_t alloc_probe_handles = 0u;

    (void)tag;
    CHK(!g_mock.event_overflow);
    CHK(g_mock.early_release_violations == 0u);
    CHK(g_mock.smmu_event_0x10_count == 0u);
    CHK(g_mock.double_release_count == 0u);
    CHK(g_mock.double_free_region_count == 0u);
    CHK(g_mock.double_close_count == 0u);
    CHK(g_mock.double_munmap_count == 0u);
    CHK(g_mock.double_isp_pd_count == 0u);
    CHK(g_mock.double_sensor_pd_count == 0u);
    CHK(g_mock.kernel_region_leak_count == 0u);
    CHK(g_mock.poll_on_closed_fd_count == 0u);
    CHK(g_mock.u64max_release_count == 0u);
    CHK(!g_mock.sensor_powered);
    CHK(g_mock.active_probe_mmaps == 0u);
    CHK(g_mock.active_probe_fds == 0u);
    CHK(g_mock.active_shm_mmaps == 0u);
    CHK(g_mock.active_shm_fds == 0u);
    CHK(!g_mock.dev_fd_open);
    CHK(s_close_dev > 0u);

    for (uint32_t i = 0u; i < MOCK_MAX_REGIONS; ++i) {
        if (g_mock.regions[i].used)
            alloc_regions++;
    }
    for (uint32_t i = 0u; i < MOCK_MAX_HANDLES; ++i) {
        if (g_mock.handles[i].used && g_mock.handles[i].is_probe)
            alloc_probe_handles++;
    }

    if (expect_isp_pd) {
        CHK(g_mock.isp_pd_calls == 1u);
        CHK(g_mock.isp_pd_direct_flag == 1u);
        CHK(g_mock.isp_pd_enter_seq > 0u);
        if (s_sensor_pd_last > 0u)
            CHK(s_sensor_pd_last < g_mock.isp_pd_enter_seq);
        if (expect_probe_released) {
            CHK(g_mock.probe_cbm_rel_calls == alloc_probe_handles);
            CHK(g_mock.probe_free_reg_calls == alloc_regions);
            if (alloc_probe_handles > 0u)
                CHK(s_cbm_rel_first > s_pd_done);
            if (alloc_regions > 0u) {
                CHK(s_free_reg_first > s_pd_done);
                if (alloc_probe_handles > 0u)
                    CHK(s_cbm_rel_last < s_free_reg_first);
                if (s_unsub_wdt > 0u)
                    CHK(s_free_reg_last < s_unsub_wdt);
                if (s_unsub_msg > 0u)
                    CHK(s_free_reg_last < s_unsub_msg);
            }
            for (uint32_t i = 0u; i < MOCK_MAX_HANDLES; ++i) {
                if (g_mock.handles[i].used && g_mock.handles[i].is_probe)
                    CHK(g_mock.handles[i].released);
            }
            for (uint32_t i = 0u; i < MOCK_MAX_REGIONS; ++i) {
                if (g_mock.regions[i].used)
                    CHK(g_mock.regions[i].freed);
            }
        } else {
            CHK(g_mock.probe_cbm_rel_calls == 0u);
            CHK(g_mock.probe_free_reg_calls == 0u);
            CHK(g_mock.shm_cbm_rel_calls == 0u);
            CHK(s_msg_unreg == 0u);
        }
        /* rx_ring teardown ordering preserved (#283) on successful ISP_POWER_DOWN. */
        if (expect_probe_released) {
            if (s_unsub_msg > 0u && s_msg_unreg > 0u)
                CHK(s_unsub_msg < s_msg_unreg);
            if (s_msg_unreg > 0u && s_unmap_shm > 0u)
                CHK(s_msg_unreg < s_unmap_shm);
            if (s_unmap_shm > 0u && s_close_shm > 0u)
                CHK(s_unmap_shm < s_close_shm);
            if (s_close_shm > 0u && s_rel_shm > 0u)
                CHK(s_close_shm < s_rel_shm);
            if (s_rel_shm > 0u) {
                CHK(s_rel_shm > s_pd_done);
                CHK(s_rel_shm < s_close_dev);
            }
        }
    } else {
        CHK(g_mock.isp_pd_calls == 0u);
        CHK(g_mock.probe_cbm_rel_calls == 0u);
        CHK(g_mock.probe_free_reg_calls == 0u);
        if (s_rel_shm > 0u)
            CHK(s_rel_shm < s_close_dev);
    }
}

static int open_mock_session(const char *tmp_dir, uint32_t timeout_ms,
                             xrisp_cdi_session_t **out)
{
    char path[320];
    snprintf(path, sizeof(path), "%s/%s", tmp_dir, MOCK_DEV_BASE);
    return xrisp_cdi_open_v4l2(path, XRISP_BOOT_NORMAL, timeout_ms, out);
}

static void assert_no_early_release_while_live(void)
{
    CHK(g_mock.isp_powered);
    CHK(g_mock.isp_pd_calls == 0u);
    CHK(g_mock.probe_cbm_rel_calls == 0u);
    CHK(g_mock.probe_free_reg_calls == 0u);
    CHK(g_mock.active_probe_mmaps == 0u);
    CHK(g_mock.active_probe_fds == 0u);
    CHK(g_mock.early_release_violations == 0u);
}

/* =========================================================================
 * Test cases T01..T14
 * ========================================================================= */

static void test_t01_t04_success_and_cleanroom(const char *tmp_dir)
{
    xrisp_cdi_session_t *s = NULL;
    xrisp_cdi_probe_opts_t opts;
    xrisp_cdi_probe_diag_t diag;

    /* T01: Full s5kjn1 (263,308B, 16,372B EEPROM, 128 KiB eeprom_write) SENSOR_OK (#276 repro). */
    {
        uint8_t *sm = build_synth_sensormodule(1u, true, 16372u, false, 263308u);
        CHK(sm != NULL);
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 263308u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
        CHK(diag.sensor_detected == 1u && diag.probe_result_mask == 0u);
        CHK(diag.eeprom_raw_bytes == 16372u);
        CHK(diag.eeprom_read_wire_bytes == 16384u);
        CHK(diag.eeprom_read_alloc_bytes == 16384u);
        CHK(diag.eeprom_write_wire_bytes == XRISP_EEPROM_WRITE_WIRE_BYTES);
        CHK(diag.eeprom_write_alloc_bytes == 131072u);
        CHK(g_mock.last_ee_read_size == 16384u && g_mock.last_ee_read_alloc_size == 16384u);
        CHK(g_mock.last_ee_write_size == 0x1c440u && g_mock.last_ee_write_alloc_size == 131072u);
        CHK(g_mock.ee_memset_verified == 1u);
        CHK(g_mock.sensor_pu_calls == 1u && g_mock.sensor_pd_calls == 1u);
        CHK(g_mock.dirty_va == 0x40000000ULL + MOCK_DIRTY_SM_OFF);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T01-full-eeprom", true, true);
        CHK(g_mock.probe_cbm_rel_calls == 3u && g_mock.probe_free_reg_calls == 1u);
        free(sm);
    }

    /* T02: --cis-only with PROT_READ input page (1 probe slot, zero mutation). */
    {
        size_t sz = 0x20000u;
        uint8_t *sm = build_synth_sensormodule(1u, true, 16372u, true, sz);
        uint8_t *ro = (uint8_t *)__real_mmap(NULL, sz, PROT_READ | PROT_WRITE,
                                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHK(sm != NULL && ro != MAP_FAILED);
        memcpy(ro, sm, sz);
        CHK(mprotect(ro, sz, PROT_READ) == 0);
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.cis_only = 1u;
        opts.sensormodule_buf = ro;
        opts.sensormodule_len = sz;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
        CHK(memcmp(ro, sm, sz) == 0);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T02-cis-only", true, true);
        CHK(g_mock.probe_cbm_rel_calls == 1u && g_mock.probe_free_reg_calls == 1u);
        __real_munmap(ro, sz);
        free(sm);
    }

    /* T03: 4-slot probe with 49,152 B OIS FW (cam_id=2 sem1217s, start_addr=0xc000). */
    {
        static const char k_ois_name[] = "dijun_semco_imx858_sem1217s_tele_ois";
        uint8_t *sm = build_synth_sensormodule(2u, true, 16372u, true, 0x20000u);
        uint8_t *fw = (uint8_t *)calloc(1u, 49152u);
        CHK(sm != NULL && fw != NULL);
        xrisp_put_le32(sm + 0x0100u + XRISP_SENSORMOD_S1_MEM_MAP_CNT_OFF, 1u);
        xrisp_put_le32(sm + 0x0100u + XRISP_SENSORMOD_S1_START_ADDR_OFF, 0xc000u);
        memcpy(sm + 0x0500u + XRISP_SENSORMOD_S3_NAME_OFF, k_ois_name, sizeof(k_ois_name));
        memset(fw, 0x5a, 49152u);
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 2u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        opts.ois_fw_buf = fw;
        opts.ois_fw_len = 49152u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
        CHK(diag.ois_fw_loaded == 1u && diag.ois_fw_wire_bytes == 49152u
            && diag.ois_fw_alloc_bytes == 49152u);
        CHK(diag.eeprom_read_wire_bytes == 16384u && diag.eeprom_read_alloc_bytes == 16384u);
        CHK(diag.eeprom_start_addr == 0xc000u);
        CHK(g_mock.last_ee_read_size == 16384u && g_mock.last_ois_fw_size == 49152u);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T03-ois-4slot", true, true);
        CHK(g_mock.probe_cbm_rel_calls == 4u && g_mock.probe_free_reg_calls == 1u);
        free(fw);
        free(sm);
    }

    /* T04: Independent no-power probe (allow_cleanroom_cis_fail=1 and =0). */
    for (uint8_t allow = 0u; allow <= 1u; ++allow) {
        mock_reset(tmp_dir);
        g_mock.reply_probe_mask = XRISP_PROBE_FAIL_CIS;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 0u;
        opts.allow_cleanroom_cis_fail = allow;
        int rc = xrisp_cdi_probe_ex(s, &opts, &diag);
        CHK(rc == (allow ? 0 : -EREMOTEIO));
        CHK(g_mock.sensor_pu_calls == 0u && g_mock.sensor_pd_calls == 0u);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T04-cleanroom", true, true);
        CHK(g_mock.probe_cbm_rel_calls == 1u && g_mock.probe_free_reg_calls == 1u);
    }
    printf("[T01-T04-SUCCESS-AND-CLEANROOM] PASS\n");
}

static void test_t05_t06_probe_fail_timeout_edr_wdt(const char *tmp_dir)
{
    static const uint32_t masks[] = {
        XRISP_PROBE_FAIL_CIS,
        XRISP_PROBE_FAIL_OIS,
        XRISP_PROBE_FAIL_EEPROM,
        XRISP_PROBE_FAIL_CIS | XRISP_PROBE_FAIL_OIS | XRISP_PROBE_FAIL_EEPROM
    };
    uint8_t *sm = build_synth_sensormodule(1u, true, 16372u, false, 0x20000u);
    CHK(sm != NULL);

    /* T05: rt_rc == 0 with non-zero probe_result_mask (CIS / OIS / EEPROM / combo). */
    for (size_t i = 0u; i < sizeof(masks) / sizeof(masks[0]); ++i) {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        g_mock.reply_probe_mask = masks[i];
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EREMOTEIO);
        CHK(diag.rsp_received == 1u && diag.probe_result_mask == masks[i]);
        CHK(g_mock.sensor_pu_calls == 1u && g_mock.sensor_pd_calls == 1u);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T05-probe-mask-fail", true, true);
        CHK(g_mock.probe_cbm_rel_calls == 3u && g_mock.probe_free_reg_calls == 1u);
    }

    /* T06a: Timeout (-ETIMEDOUT). */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        g_mock.hang_poll = true;
        CHK(open_mock_session(tmp_dir, 40u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -ETIMEDOUT);
        CHK(g_mock.sensor_pu_calls == 1u && g_mock.sensor_pd_calls == 1u);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T06a-timeout", true, true);
    }

    /* T06b: 72-byte OS4 EDR fatal event during hang. */
    {
        char edr_path[320];
        uint8_t edr72[XRISP_EDR_EVENT_OS4_SIZE];
        int efd;
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        snprintf(edr_path, sizeof(edr_path), "%s/edr72.bin", tmp_dir);
        memset(edr72, 0, sizeof(edr72));
        xrisp_put_le16(edr72 + 0u, XRISP_EDR_FW_TIMER_HANG);
        xrisp_put_le32(edr72 + 4u, 0x11u);
        efd = __real_openat(AT_FDCWD, edr_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHK(efd >= 0);
        if (efd >= 0) {
            CHK(write(efd, edr72, sizeof(edr72)) == (ssize_t)sizeof(edr72));
            __real_close(efd);
        }
        mock_reset(tmp_dir);
        g_mock.hang_poll = true;
        CHK(open_mock_session(tmp_dir, 60u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.enable_edr_diag = 1u;
        opts.edr_dev_path = edr_path;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EIO);
        CHK(diag.edr_captured == 1u && diag.edr_modid == XRISP_MODID_ISP_FW_TIMER_HANG);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T06b-edr72", true, true);
        (void)unlink(edr_path);
    }

    /* T06c: V4L2 watchdog event. */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        g_mock.inject_wdt_event = true;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EIO);
        CHK(diag.wdt_event_received == 1u);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T06c-wdt", true, true);
    }

    /* T06d: ISP_MSG_SEND failure (-EIO) and bad RX bitmap (-EBADMSG). */
    for (int mode = 0; mode < 2; ++mode) {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        if (mode == 0)
            g_mock.fail_msg_send_errno = EIO;
        else
            g_mock.inject_bad_bitmap = true;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == (mode == 0 ? -EIO : -EBADMSG));
        CHK(g_mock.sensor_pu_calls == 1u && g_mock.sensor_pd_calls == 1u);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T06d-send-or-bitmap", true, true);
    }

    free(sm);
    printf("[T05-T06-PROBE-FAIL-TIMEOUT-EDR-WDT] PASS\n");
}

static void test_t07_alloc_mmap_cache_and_malformed_desc(const char *tmp_dir)
{
    uint8_t *sm = build_synth_sensormodule(2u, true, 16372u, true, 0x20000u);
    uint8_t *fw = (uint8_t *)calloc(1u, 4096u);
    CHK(sm != NULL && fw != NULL);

    /* Slots 1..4 ALLOC_MAP failures (sensor_bin, eeprom_read, eeprom_write, ois_fw). */
    for (uint32_t slot = 1u; slot <= 4u; ++slot) {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        g_mock.fail_probe_alloc_at = slot;
        g_mock.fail_probe_alloc_errno = ENOMEM;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 2u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        opts.ois_fw_buf = fw;
        opts.ois_fw_len = 4096u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -ENOMEM);
        CHK(diag.iova_region_id == 0u);
        CHK(diag.sensor_bin_iova == 0u && diag.sensor_bin_size == 0u);
        CHK(diag.eeprom_read_alloc_bytes == 0u && diag.eeprom_write_alloc_bytes == 0u);
        CHK(diag.ois_fw_loaded == 0u);
        CHK(g_mock.sensor_pu_calls == 0u && g_mock.sensor_pd_calls == 0u);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T07-alloc-fail", true, true);
        CHK(g_mock.probe_cbm_rel_calls == slot - 1u);
        CHK(g_mock.probe_free_reg_calls == 1u);
    }

    /* mmap == MAP_FAILED on slot 2 (eeprom_read) and CPU_ACCESS_END failure on slot 3. */
    for (int mode = 0; mode < 2; ++mode) {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        if (mode == 0)
            g_mock.fail_mmap_probe_at = 2u;
        else
            g_mock.fail_cpu_end_at = 3u;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 2u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        opts.ois_fw_buf = fw;
        opts.ois_fw_len = 4096u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == (mode == 0 ? -ENOMEM : -EIO));
        CHK(diag.eeprom_read_alloc_bytes == 0u && diag.eeprom_write_alloc_bytes == 0u);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T07-mmap-or-cache", true, true);
        CHK(g_mock.probe_cbm_rel_calls == (mode == 0 ? 2u : 3u));
        CHK(g_mock.probe_free_reg_calls == 1u);
    }

    /* Malformed ALLOC_MAP descriptor (buf_handle != 0 with fd == -1 or hwaddr == 0). */
    for (int mm = 1; mm <= 2; ++mm) {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        g_mock.malform_probe_alloc_at = 2u;
        g_mock.malform_mode = mm;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 2u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        opts.ois_fw_buf = fw;
        opts.ois_fw_len = 4096u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EIO);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T07-malformed-desc", true, true);
        /* Both slot 1 and malformed slot 2 handles MUST be released after ISP_POWER_DOWN. */
        CHK(g_mock.probe_cbm_rel_calls == 2u);
        CHK(g_mock.probe_free_reg_calls == 1u);
    }

    /* ALLOC_IOVA_REGION failure (-EBADSLT) and illegal region IDs (0, 1, 18). */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        g_mock.fail_alloc_region_errno = EBADSLT;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 2u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        opts.ois_fw_buf = fw;
        opts.ois_fw_len = 4096u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EBADSLT);
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T07-alloc-region-fail", true, true);
    }
    {
        static const uint32_t bad_rids[] = { 1u, XRISP_CBM_SHM_REGION_NUM };
        for (size_t i = 0u; i < 2u; ++i) {
            xrisp_cdi_session_t *s = NULL;
            xrisp_cdi_probe_opts_t opts;
            xrisp_cdi_probe_diag_t diag;
            mock_reset(tmp_dir);
            g_mock.force_region_id = bad_rids[i];
            CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
            memset(&opts, 0, sizeof(opts));
            opts.cam_id = 2u;
            opts.sensormodule_buf = sm;
            opts.sensormodule_len = 0x20000u;
            opts.ois_fw_buf = fw;
            opts.ois_fw_len = 4096u;
            CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EIO);
            xrisp_cdi_destroy(s);
            assert_hard_order_invariants("T07-bad-region-id", true, true);
            CHK(g_mock.probe_free_reg_calls == 0u);
        }
    }

    free(fw);
    free(sm);
    printf("[T07-ALLOC-MMAP-CACHE-AND-MALFORMED-DESC] PASS\n");
}

static void test_t08_t09_signals_and_power_errors(const char *tmp_dir)
{
    uint8_t *sm = build_synth_sensormodule(1u, true, 16372u, false, 0x20000u);
    volatile sig_atomic_t stop_sig;
    CHK(sm != NULL);

    /* T08a: Pre-entry abort_flag set -> zero allocations, zero sensor power. */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        stop_sig = SIGINT;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        opts.abort_flag = &stop_sig;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EINTR);
        CHK(diag.interrupted == 1u && g_mock.probe_alloc_ok == 0u && g_mock.sensor_pu_calls == 0u);
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T08a-entry-sigint", true, true);
    }

    /* T08b: SIGTERM arrives after all 3 probe buffers allocated, before SENSOR_POWER_UP. */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        stop_sig = 0;
        g_mock.abort_target = &stop_sig;
        g_mock.set_abort_after_alloc_at = 3u;
        g_mock.set_abort_sig = SIGTERM;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        opts.abort_flag = &stop_sig;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EINTR);
        CHK(diag.interrupted == 1u && g_mock.sensor_pu_calls == 0u && g_mock.sensor_pd_calls == 0u);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T08b-pre-pu-sigterm", true, true);
        CHK(g_mock.probe_cbm_rel_calls == 3u && g_mock.probe_free_reg_calls == 1u);
    }

    /* T08c: EINTR + SIGINT during SENSOR_POWER_UP (no re-energize, no premature release). */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        stop_sig = 0;
        g_mock.abort_target = &stop_sig;
        g_mock.sensor_pu_eintr_sig = SIGINT;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        opts.abort_flag = &stop_sig;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EINTR);
        CHK(diag.interrupted == 1u && diag.stage == XRISP_PROBE_STAGE_SENSOR_POWER_UP);
        CHK(g_mock.sensor_pu_calls == 0u && g_mock.sensor_pd_calls == 0u);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T08c-pu-eintr", true, true);
        CHK(g_mock.probe_cbm_rel_calls == 3u && g_mock.probe_free_reg_calls == 1u);
    }

    /* T08d: SENSOR_POWER_UP hard error (-EIO) -> no SENSOR_POWER_DOWN, deferred release. */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        g_mock.fail_sensor_pu_errno = EIO;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EIO);
        CHK(g_mock.sensor_pu_calls == 1u && g_mock.sensor_pd_calls == 0u);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T08d-pu-eio", true, true);
        CHK(g_mock.probe_cbm_rel_calls == 3u && g_mock.probe_free_reg_calls == 1u);
    }

    /* T08e: EINTR + SIGTERM during ISP_MSG_SEND and during poll (with 3x EINTR on PD & ISP_PD). */
    for (int sig_idx = 0; sig_idx < 3; ++sig_idx) {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        stop_sig = 0;
        g_mock.abort_target = &stop_sig;
        if (sig_idx == 0) {
            g_mock.msg_send_eintr_sig = SIGTERM;
        } else if (sig_idx == 1) {
            g_mock.poll_eintr_sig = SIGINT;
        } else {
            g_mock.poll_eintr_sig = SIGHUP;
        }
        g_mock.sensor_pd_eintr_count = 3;
        g_mock.isp_pd_eintr_count = 3;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = (sig_idx == 2) ? 0u : 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        opts.abort_flag = &stop_sig;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EINTR);
        CHK(diag.interrupted == 1u);
        if (opts.power_sensor) {
            CHK(g_mock.sensor_pu_calls == 1u && g_mock.sensor_pd_calls == 1u);
            CHK(g_mock.sensor_pd_eintr_retries == 3u);
        } else {
            CHK(g_mock.sensor_pu_calls == 0u && g_mock.sensor_pd_calls == 0u);
        }
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        CHK(g_mock.isp_pd_eintr_retries == 3u);
        assert_hard_order_invariants("T08e-send-poll-eintr", true, true);
        CHK(g_mock.probe_cbm_rel_calls == 3u && g_mock.probe_free_reg_calls == 1u);
    }

    /* T09: rt_rc == 0 but SENSOR_POWER_DOWN fails (-EIO) -> expose error, no dup PD, defer release. */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        g_mock.fail_sensor_pd_errno = EIO;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EIO);
        CHK(diag.rsp_received == 1u && diag.sensor_detected == 1u);
        CHK(diag.stage == XRISP_PROBE_STAGE_SENSOR_POWER_DOWN && diag.power_down_rc == -EIO);
        CHK(g_mock.sensor_pu_calls == 1u && g_mock.sensor_pd_calls == 1u);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        CHK(g_mock.sensor_pd_calls == 1u);
        assert_hard_order_invariants("T09-sensor-pd-fail", true, true);
        CHK(g_mock.probe_cbm_rel_calls == 3u && g_mock.probe_free_reg_calls == 1u);
    }

    free(sm);
    printf("[T08-T09-SIGNALS-AND-POWER-ERRORS] PASS\n");
}

static void test_t10_isp_power_down_failure_degradation(const char *tmp_dir)
{
    static const int errnos[] = { EIO, ETIMEDOUT, EBUSY, ENODEV, EBADF };
    uint8_t *sm = build_synth_sensormodule(1u, true, 16372u, false, 0x20000u);
    CHK(sm != NULL);

    for (size_t i = 0u; i < sizeof(errnos) / sizeof(errnos[0]); ++i) {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        g_mock.fail_isp_pd_errno = errnos[i];
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
        assert_no_early_release_while_live();
        /*
         * When ISP_POWER_DOWN returns an error, userspace MUST NOT unmap probe
         * SMMU/MPU regions from under a potentially live R82; it MUST still
         * unmap/close all CPU mappings, probe fds, shm fd, and dev_fd so
         * kernel xrisp_cdm_res_close() performs forced safe teardown.
         * P1-29: xrisp_cdi_destroy_ex() must surface the power-down errno while
         * keeping identical hardware release ordering.
         */
        {
            int pd_rc = 0;
            int td_rc = xrisp_cdi_destroy_ex(s, &pd_rc);
            CHK(td_rc == -errnos[i] && pd_rc == -errnos[i]);
        }
        assert_hard_order_invariants("T10-isp-pd-fail", true, false);
        CHK(g_mock.probe_cbm_rel_calls == 0u);
        CHK(g_mock.probe_free_reg_calls == 0u);
    }

    /* P1-29: clean teardown returns 0 / pd_rc == 0, and failed sensor power-down during teardown returns -EIO. */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        int pd_rc = -1;
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
        CHK(xrisp_cdi_destroy_ex(s, &pd_rc) == 0 && pd_rc == 0);
        assert_hard_order_invariants("T10-clean-destroy-ex", true, true);
    }
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        int pd_rc = 0;
        mock_reset(tmp_dir);
        g_mock.fail_sensor_pd_errno = EIO;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        g_mock.reenter_at = REENTER_IN_POLL;
        g_mock.reenter_sess = s;
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EBADF);
        CHK(g_mock.reenter_fired && g_mock.sensor_pd_calls == 1u);
        CHK(xrisp_cdi_destroy_ex(s, &pd_rc) == -EIO && pd_rc == -EIO);
        assert_hard_order_invariants("T10-sensor-pd-destroy-ex", true, true);
    }

    free(sm);
    printf("[T10-ISP-POWER-DOWN-FAIL-DEGRADATION] PASS\n");
}

static void test_t11_idempotent_and_reentrant_teardown(const char *tmp_dir)
{
    uint8_t *sm = build_synth_sensormodule(1u, true, 16372u, false, 0x20000u);
    CHK(sm != NULL);

    xrisp_cdi_v4l2_emergency_teardown(NULL);
    xrisp_cdi_destroy(NULL);

    /* T11a: Re-entrant emergency_teardown during poll(), then repeated + destroy(). */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        g_mock.reenter_at = REENTER_IN_POLL;
        g_mock.reenter_sess = s;
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EBADF);
        CHK(g_mock.reenter_fired);
        CHK(g_mock.poll_on_closed_fd_count == 0u);
        /* Subsequent probe_ex after emergency teardown returns -EBADF cleanly. */
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EBADF);
        /* Repeated teardown via destroy() is 100% idempotent (zero extra ioctls). */
        uint32_t ev_before = g_mock.event_count;
        xrisp_cdi_destroy(s);
        CHK(g_mock.event_count == ev_before);
        assert_hard_order_invariants("T11a-reenter-poll", true, true);
        CHK(g_mock.probe_cbm_rel_calls == 3u && g_mock.probe_free_reg_calls == 1u);
    }

    /* T11b: Re-entrant emergency_teardown inside SENSOR_POWER_DOWN -> no dup sensor PD. */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        g_mock.reenter_at = REENTER_IN_SENSOR_PD;
        g_mock.reenter_sess = s;
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
        CHK(g_mock.reenter_fired && g_mock.sensor_pd_calls == 1u);
        uint32_t ev_before = g_mock.event_count;
        xrisp_cdi_destroy(s);
        CHK(g_mock.event_count == ev_before);
        assert_hard_order_invariants("T11b-reenter-sensor-pd", true, true);
        CHK(g_mock.probe_cbm_rel_calls == 3u && g_mock.probe_free_reg_calls == 1u);
    }

    /* T11c: Re-entrant emergency_teardown while ISP_POWER_DOWN is IN FLIGHT inside destroy(). */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
        g_mock.reenter_at = REENTER_IN_ISP_PD;
        g_mock.reenter_sess = s;
        /*
         * Must NOT double-issue ISP_POWER_DOWN, must NOT release probe region
         * while ISP_POWER_DOWN is still in flight, and must NOT UAF/double-free
         * sess or destroy a held mutex!
         */
        xrisp_cdi_destroy(s);
        CHK(g_mock.reenter_fired);
        assert_hard_order_invariants("T11c-reenter-isp-pd-inflight", true, false);
    }

    /* T11d: Re-entrant emergency_teardown during 1st probe CBM_OP_RELEASE inside destroy(). */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
        g_mock.reenter_at = REENTER_IN_CBM_REL_PROBE_1;
        g_mock.reenter_sess = s;
        xrisp_cdi_destroy(s);
        CHK(g_mock.reenter_fired);
        assert_hard_order_invariants("T11d-reenter-cbm-rel", true, true);
        CHK(g_mock.probe_cbm_rel_calls == 3u && g_mock.probe_free_reg_calls == 1u);
    }

    /* T11e: Top-level (non-nested) emergency_teardown re-entering itself mid-ISP_POWER_DOWN. */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
        g_mock.reenter_at = REENTER_IN_EMERG_SELF;
        g_mock.reenter_sess = s;
        xrisp_cdi_v4l2_emergency_teardown(s);
        CHK(g_mock.reenter_fired);
        assert_hard_order_invariants("T11e-emerg-self-reenter", true, false);
    }

    free(sm);
    printf("[T11-IDEMPOTENT-AND-REENTRANT-TEARDOWN] PASS\n");
}

static void test_t12_multi_probe_deferred_regions(const char *tmp_dir)
{
    uint8_t *sm = build_synth_sensormodule(1u, true, 16372u, false, 0x20000u);
    CHK(sm != NULL);

    /* T12a: 4 consecutive probes on one live V4L2 session (OK, EEPROM_FAIL, alloc3 fail, OK). */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;

        /* 1: OK (region 2, 3 bufs) */
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
        CHK(diag.iova_region_id == 2u);
        assert_no_early_release_while_live();

        /* 2: EEPROM_FAIL (region 3, 3 bufs) */
        g_mock.reply_probe_mask = XRISP_PROBE_FAIL_EEPROM;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EREMOTEIO);
        CHK(diag.iova_region_id == 3u);
        assert_no_early_release_while_live();

        /* 3: 3rd slot (eeprom_write) ALLOC_MAP fails (region 4, 2 bufs allocated) */
        g_mock.reply_probe_mask = 0u;
        g_mock.fail_probe_alloc_at = g_mock.probe_alloc_call_idx + 3u;
        g_mock.fail_probe_alloc_errno = ENOMEM;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -ENOMEM);
        assert_no_early_release_while_live();

        /* 4: OK (region 5, 3 bufs) */
        g_mock.fail_probe_alloc_at = 0u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
        CHK(diag.iova_region_id == 5u);
        assert_no_early_release_while_live();

        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T12a-4x-multiprobe", true, true);
        CHK(g_mock.probe_cbm_rel_calls == 11u); /* 3 + 3 + 2 + 3 */
        CHK(g_mock.probe_free_reg_calls == 4u); /* regions 2, 3, 4, 5 */
    }

    /* T12b: Duplicate region_id returned by buggy kernel -> -EIO, no overwrite/double-free. */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
        CHK(diag.iova_region_id == 2u);
        g_mock.force_region_id = 2u; /* collides with deferred region 2 */
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EIO);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T12b-dup-region-id", true, true);
        CHK(g_mock.probe_cbm_rel_calls == 3u && g_mock.probe_free_reg_calls == 1u);
    }

    /* T12c: Exhaust all 16 dynamic regions (2..17); 17th fails with -EBADSLT cleanly, no leaks. */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.cis_only = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        for (uint32_t k = 0u; k < (XRISP_CBM_SHM_REGION_NUM - 2u); ++k) {
            CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
            CHK(diag.iova_region_id == 2u + k);
        }
        /* Next call defers the 16th region into slot 15, then ALLOC_IOVA_REGION returns -EBADSLT. */
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EBADSLT);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T12c-16-regions-full", true, true);
        CHK(g_mock.probe_cbm_rel_calls == 16u && g_mock.probe_free_reg_calls == 16u);
    }

    free(sm);
    printf("[T12-MULTI-PROBE-DEFERRED-REGIONS] PASS\n");
}

static void test_t13_open_rollback_and_simple_probe(const char *tmp_dir)
{
    xrisp_cdi_session_t *s = NULL;

    /* T13a: open_v4l2 fails before ISP_POWER_UP (MSG_BUFFER_REGISTER -> -EIO). */
    mock_reset(tmp_dir);
    g_mock.fail_msg_reg_errno = EIO;
    CHK(open_mock_session(tmp_dir, 3000u, &s) == -EIO);
    assert_hard_order_invariants("T13a-open-msg-reg-fail", false, false);
    CHK(g_mock.shm_cbm_rel_calls == 1u);

    /* T13b: open_v4l2 fails at ISP_POWER_UP (-EIO). */
    mock_reset(tmp_dir);
    g_mock.fail_isp_pu_errno = EIO;
    CHK(open_mock_session(tmp_dir, 3000u, &s) == -EIO);
    assert_hard_order_invariants("T13b-open-isp-pu-fail", false, false);
    CHK(g_mock.shm_cbm_rel_calls == 1u);

    /* T13c: Simplified xrisp_cdi_probe() -> open -> init -> close -> destroy. */
    mock_reset(tmp_dir);
    CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
    CHK(xrisp_cdi_probe(s, 0u) == 0);
    assert_no_early_release_while_live();
    CHK(xrisp_cdi_open(s, 0u) == 0);
    CHK(xrisp_cdi_init(s, 0u) == 0);
    CHK(xrisp_cdi_close(s) == 0);
    /* Still live until destroy() powers down ISP! */
    assert_no_early_release_while_live();
    xrisp_cdi_destroy(s);
    assert_hard_order_invariants("T13c-simple-probe-lifecycle", true, true);
    CHK(g_mock.probe_cbm_rel_calls == 1u && g_mock.probe_free_reg_calls == 1u);

    printf("[T13-OPEN-ROLLBACK-AND-SIMPLE-PROBE] PASS\n");
}

typedef struct tsan_probe_arg {
    xrisp_cdi_session_t *sess;
    const uint8_t       *sm;
    size_t               sm_len;
    int                  rc;
} tsan_probe_arg_t;

static void *tsan_probe_thread(void *arg)
{
    tsan_probe_arg_t *pa = (tsan_probe_arg_t *)arg;
    xrisp_cdi_probe_opts_t opts;
    xrisp_cdi_probe_diag_t diag;
    memset(&opts, 0, sizeof(opts));
    opts.cam_id = 1u;
    opts.power_sensor = 1u;
    opts.sensormodule_buf = pa->sm;
    opts.sensormodule_len = pa->sm_len;
    pa->rc = xrisp_cdi_probe_ex(pa->sess, &opts, &diag);
    return NULL;
}

static void test_t14_cross_thread_emergency_teardown_ebusy(const char *tmp_dir)
{
    uint8_t *sm = build_synth_sensormodule(1u, true, 16372u, false, 0x20000u);
    xrisp_cdi_session_t *s = NULL;
    tsan_probe_arg_t pa;
    pthread_t th;

    CHK(sm != NULL);
    mock_reset(tmp_dir);
    g_mock.pause_in_poll = true;
    CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
    pa.sess = s;
    pa.sm = sm;
    pa.sm_len = 0x20000u;
    pa.rc = -1;
    CHK(pthread_create(&th, NULL, tsan_probe_thread, &pa) == 0);
    for (unsigned i = 0u; i < 2000u && !atomic_load(&g_mock.entered_poll); ++i)
        usleep(500);
    {
        bool entered = atomic_load(&g_mock.entered_poll);
        CHK(entered);
        if (entered) {
            uint32_t pd_seen;
            uint32_t rel_seen;
            /* Another thread holds sess->lock: emergency_teardown MUST return immediately via trylock. */
            xrisp_cdi_v4l2_emergency_teardown(s);
            pthread_mutex_lock(&g_mock_lock);
            pd_seen = g_mock.isp_pd_calls;
            rel_seen = g_mock.probe_cbm_rel_calls;
            pthread_mutex_unlock(&g_mock_lock);
            CHK(pd_seen == 0u);
            CHK(rel_seen == 0u);
        }
    }

    atomic_store(&g_mock.release_poll, true);
    CHK(pthread_join(th, NULL) == 0);
    CHK(pa.rc == 0);
    assert_no_early_release_while_live();
    xrisp_cdi_destroy(s);
    assert_hard_order_invariants("T14-cross-thread-ebusy", true, true);
    CHK(g_mock.probe_cbm_rel_calls == 3u && g_mock.probe_free_reg_calls == 1u);

    free(sm);
    printf("[T14-CROSS-THREAD-EMERGENCY-EBUSY] PASS\n");
}

static void test_t15_r2_adversarial_edges(const char *tmp_dir)
{
    uint8_t *sm = build_synth_sensormodule(1u, true, 16372u, false, 0x20000u);
    CHK(sm != NULL);

    /* T15a: Duplicate buf_handle (collides with shm_handle or slot 1 or deferred handle). */
    for (int mode = 0; mode < 3; ++mode) {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        if (mode == 0) {
            /* Collide with shm_handle (0x1000). */
            g_mock.dup_handle_probe_alloc_at = 1u;
            g_mock.dup_handle_value = 0x1000u;
            CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EIO);
        } else if (mode == 1) {
            /* Collide with active slot 1 (0x1001). */
            g_mock.dup_handle_probe_alloc_at = 2u;
            g_mock.dup_handle_value = 0x1001u;
            CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EIO);
        } else {
            /* Probe 1 succeeds (0x1001..0x1003 deferred); probe 2 slot 1 collides with 0x1001. */
            CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
            g_mock.dup_handle_probe_alloc_at = 4u;
            g_mock.dup_handle_value = 0x1001u;
            CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EIO);
        }
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T15a-dup-handle", true, true);
    }

    /* T15b: Signal arriving during GET_TIMESTAMP skips ALLOC_IOVA_REGION entirely. */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        volatile sig_atomic_t stop_sig = 0;
        mock_reset(tmp_dir);
        g_mock.abort_target = &stop_sig;
        g_mock.set_abort_in_get_ts_sig = SIGINT;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        opts.abort_flag = &stop_sig;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EINTR);
        CHK(diag.interrupted == 1u && g_mock.probe_alloc_ok == 0u);
        CHK(first_ev_seq(EV_ALLOC_REGION) == 0u);
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T15b-sig-in-get-ts", true, true);
    }

    /* T15c: Re-entrant emergency_teardown during mmap() must unmap with alloc_sz (no leak). */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        g_mock.reenter_at = REENTER_IN_MMAP_PROBE_1;
        g_mock.reenter_sess = s;
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EBADF);
        CHK(g_mock.reenter_fired);
        CHK(g_mock.reenter_mmap_unmapped_exact == 1u);
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T15c-reenter-in-mmap", true, true);
        CHK(g_mock.probe_cbm_rel_calls == 1u && g_mock.probe_free_reg_calls == 1u);
    }

    /* T15d: Region ID 0 returned by ALLOC_IOVA_REGION rejected with -EIO. */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        g_mock.next_region_id = 0u; /* yields region=0 */
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EIO);
        xrisp_cdi_destroy(s);
        CHK(g_mock.probe_free_reg_calls == 0u);
        CHK(g_mock.early_release_violations == 0u);
    }

    free(sm);
    printf("[T15-R2-ADVERSARIAL-EDGES] PASS\n");
}

static void test_t16_r3_deep_review_regressions(const char *tmp_dir)
{
    uint8_t *sm = build_synth_sensormodule(1u, true, 16372u, false, 0x20000u);
    CHK(sm != NULL);

    /*
     * T16a: Empty probe IOVA region (slot 1 ALLOC_MAP -ENOMEM) + ISP_POWER_DOWN
     * failure must keep shm_handle in kernel g_cam_buf_mgr.bitmap so close(dev_fd)
     * -> xrisp_cbm_buf_need_release() returns true and reclaims region 2.
     */
    {
        static const int errnos[] = { EIO, ETIMEDOUT, EBUSY };
        for (size_t i = 0u; i < sizeof(errnos) / sizeof(errnos[0]); ++i) {
            xrisp_cdi_session_t *s = NULL;
            xrisp_cdi_probe_opts_t opts;
            xrisp_cdi_probe_diag_t diag;
            mock_reset(tmp_dir);
            g_mock.fail_probe_alloc_at = 1u;
            g_mock.fail_probe_alloc_errno = ENOMEM;
            g_mock.fail_isp_pd_errno = errnos[i];
            CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
            memset(&opts, 0, sizeof(opts));
            opts.cam_id = 1u;
            opts.sensormodule_buf = sm;
            opts.sensormodule_len = 0x20000u;
            CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -ENOMEM);
            xrisp_cdi_destroy(s);
            assert_hard_order_invariants("T16a-empty-region-isp-pd-fail", true, false);
            CHK(g_mock.shm_cbm_rel_calls == 0u);
            CHK(g_mock.kernel_region_leak_count == 0u);
        }
    }

    /*
     * T16b: Re-entrant emergency_teardown inside locked public APIs
     * xrisp_cdi_v4l2_get_timestamp() and xrisp_cdi_open() must treat the call as
     * nested (no free(sess), no destroying locked mutex, no UAF).
     */
    {
        xrisp_cdi_session_t *s = NULL;
        uint64_t ts = 0u;
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        g_mock.reenter_at = REENTER_IN_GET_TS;
        g_mock.reenter_sess = s;
        CHK(xrisp_cdi_v4l2_get_timestamp(s, &ts) == -EBADF);
        CHK(g_mock.reenter_fired);
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T16b-reenter-get-ts", true, true);
    }
    {
        xrisp_cdi_session_t *s = NULL;
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        CHK(xrisp_cdi_probe(s, 0u) == 0);
        g_mock.reenter_at = REENTER_IN_OPEN_MSG_SEND;
        g_mock.reenter_sess = s;
        CHK(xrisp_cdi_open(s, 0u) == -EBADF);
        CHK(g_mock.reenter_fired);
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T16b-reenter-cdi-open", true, true);
    }

    /*
     * T16c: Re-entrant emergency_teardown returning 0 inside ALLOC_IOVA_REGION,
     * CPU_ACCESS_END, and SENSOR_POWER_UP must immediately abort with -EBADF at
     * the exact stage without mutating torn-down state.
     */
    {
        static const struct {
            mock_reenter_point_t pt;
            xrisp_probe_stage_t  stage;
            uint32_t             exp_rel;
            uint32_t             exp_free_reg;
        } cases[] = {
            { REENTER_IN_GET_TS,         XRISP_PROBE_STAGE_TIMESTAMP,       0u, 0u },
            { REENTER_IN_ALLOC_REGION,   XRISP_PROBE_STAGE_ALLOC_REGION,    0u, 0u },
            { REENTER_IN_CPU_ACCESS_END, XRISP_PROBE_STAGE_ALLOC_SENSORMOD, 1u, 1u },
            { REENTER_IN_SENSOR_PU,      XRISP_PROBE_STAGE_SENSOR_POWER_UP, 3u, 1u },
        };
        for (size_t i = 0u; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            xrisp_cdi_session_t *s = NULL;
            xrisp_cdi_probe_opts_t opts;
            xrisp_cdi_probe_diag_t diag;
            mock_reset(tmp_dir);
            CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
            g_mock.reenter_at = cases[i].pt;
            g_mock.reenter_sess = s;
            memset(&opts, 0, sizeof(opts));
            opts.cam_id = 1u;
            opts.power_sensor = 1u;
            opts.sensormodule_buf = sm;
            opts.sensormodule_len = 0x20000u;
            CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EBADF);
            CHK(diag.stage == cases[i].stage);
            CHK(g_mock.reenter_fired);
            xrisp_cdi_destroy(s);
            assert_hard_order_invariants("T16c-reenter-probe-stages", true, true);
            CHK(g_mock.probe_cbm_rel_calls == cases[i].exp_rel);
            CHK(g_mock.probe_free_reg_calls == cases[i].exp_free_reg);
        }
    }

    /*
     * T16d: SIGINT/SIGTERM EINTR during GET_TIMESTAMP, ALLOC_IOVA_REGION,
     * ALLOC_MAP, and CPU_ACCESS_END aborts on the 1st EINTR without retrying,
     * and signal set right after slot 1 skips slots 2 & 3.
     */
    for (int mode = 0; mode < 5; ++mode) {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        volatile sig_atomic_t stop_sig = 0;
        mock_reset(tmp_dir);
        g_mock.abort_target = &stop_sig;
        if (mode == 0) {
            g_mock.get_ts_eintr_sig = SIGINT;
        } else if (mode == 1) {
            g_mock.alloc_region_eintr_sig = SIGTERM;
        } else if (mode == 2) {
            g_mock.alloc_map_eintr_at = 2u;
            g_mock.alloc_map_eintr_sig = SIGINT;
        } else if (mode == 3) {
            g_mock.cpu_end_eintr_at = 2u;
            g_mock.cpu_end_eintr_sig = SIGTERM;
        } else {
            g_mock.set_abort_after_alloc_at = 1u;
            g_mock.set_abort_sig = SIGINT;
        }
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        opts.abort_flag = &stop_sig;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EINTR);
        CHK(diag.interrupted == 1u);
        CHK(g_mock.sensor_pu_calls == 0u);
        if (mode < 4)
            CHK(g_mock.eintr_abort_ioctls_seen == 1u);
        else
            CHK(g_mock.probe_alloc_ok == 1u);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T16d-eintr-pre-probe-abort", true, true);
        if (mode == 0 || mode == 1) {
            CHK(g_mock.probe_cbm_rel_calls == 0u && g_mock.probe_free_reg_calls == 0u);
        } else if (mode == 2 || mode == 4) {
            CHK(g_mock.probe_cbm_rel_calls == 1u && g_mock.probe_free_reg_calls == 1u);
        } else {
            CHK(g_mock.probe_cbm_rel_calls == 2u && g_mock.probe_free_reg_calls == 1u);
        }
    }

    /* T16e: Kernel cbm_buf_get() error sentinel UINT64_MAX must never be released. */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        g_mock.dup_handle_probe_alloc_at = 2u;
        g_mock.dup_handle_value = UINT64_MAX;
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EIO);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T16e-probe-u64max", true, true);
        CHK(g_mock.probe_cbm_rel_calls == 1u && g_mock.u64max_release_count == 0u);
    }
    {
        xrisp_cdi_session_t *s = NULL;
        mock_reset(tmp_dir);
        g_mock.shm_return_u64max_handle = true;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == -EIO);
        CHK(s == NULL);
        assert_hard_order_invariants("T16e-shm-u64max", false, false);
        CHK(g_mock.shm_cbm_rel_calls == 0u && g_mock.u64max_release_count == 0u);
    }

    /* T16f: open_v4l2 ALLOC_MAP returning fd == dev_fd must fail -EIO and single-close dev_fd. */
    {
        xrisp_cdi_session_t *s = NULL;
        mock_reset(tmp_dir);
        g_mock.shm_return_dup_dev_fd = true;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == -EIO);
        CHK(s == NULL);
        assert_hard_order_invariants("T16f-shm-dup-dev-fd", false, false);
        CHK(g_mock.shm_cbm_rel_calls == 1u && g_mock.double_close_count == 0u);
    }

    /* T16g: Signal set during successful ALLOC_IOVA_REGION must still track & free the region. */
    {
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        volatile sig_atomic_t stop_sig = 0;
        mock_reset(tmp_dir);
        g_mock.abort_target = &stop_sig;
        g_mock.set_abort_in_alloc_region_sig = SIGINT;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 1u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        opts.abort_flag = &stop_sig;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EINTR);
        CHK(diag.interrupted == 1u && diag.iova_region_id == 2u && g_mock.probe_alloc_ok == 0u);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T16g-sig-after-alloc-region", true, true);
        CHK(g_mock.probe_cbm_rel_calls == 0u && g_mock.probe_free_reg_calls == 1u);
    }

    free(sm);
    printf("[T16-R3-DEEP-REVIEW-REGRESSIONS] PASS\n");
}

static void test_t17_eeprom_align64_i3c_bob2_ois(const char *tmp_dir)
{
    /* T17a: cam 3 (sunny_ov32b, I3C, raw=8108 -> wire=8128, alloc=8192) poisoned-tail zeroing. */
    {
        uint8_t *sm = build_synth_sensormodule(3u, true, 8108u, false, 0x20000u);
        uint8_t *s1 = sm + 0x0100u;
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        CHK(sm != NULL);
        xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_FREQ_MODE_OFF, 3u);
        xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_BUS_TYPE_OFF, XRISP_BUS_TYPE_I3C);
        xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_BUS_ID_OFF, 3u);
        xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_MEM_MAP_CNT_OFF, 1u);
        /* 6-step cam 3 PU/PD without BOB2. */
        write_power_seq(sm + 0x1000u + XRISP_SENSORMOD_S7_POWER_UP_OFF, 6u, 2u);
        write_power_seq(sm + 0x1000u + XRISP_SENSORMOD_S7_POWER_DOWN_OFF, 6u, 1u);
        /* Replace any accidental type==6 in helper output with CAMIO(5). */
        for (uint32_t k = 0u; k < 6u; ++k) {
            uint8_t *eu = sm + 0x1000u + XRISP_SENSORMOD_S7_POWER_UP_OFF + 4u + k * 12u;
            uint8_t *ed = sm + 0x1000u + XRISP_SENSORMOD_S7_POWER_DOWN_OFF + 4u + k * 12u;
            if (xrisp_get_le32(eu) == XRISP_SEQ_BOB2) xrisp_put_le32(eu, XRISP_SEQ_CAMIO);
            if (xrisp_get_le32(ed) == XRISP_SEQ_BOB2) xrisp_put_le32(ed, XRISP_SEQ_CAMIO);
        }
        /* Verified sunny_ov32b s1_PU / s1_PD containing BOB2=1(5ms) / BOB2=0(1ms). */
        xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_UP_OFF, 2u);
        xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_UP_OFF + 4u, XRISP_SEQ_CAMIO);
        xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_UP_OFF + 8u, 1u);
        xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_UP_OFF + 12u, 5u);
        xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_UP_OFF + 16u, XRISP_SEQ_BOB2);
        xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_UP_OFF + 20u, 1u);
        xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_UP_OFF + 24u, 5u);
        xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_DOWN_OFF, 2u);
        xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_DOWN_OFF + 4u, XRISP_SEQ_BOB2);
        xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_DOWN_OFF + 8u, 0u);
        xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_DOWN_OFF + 12u, 1u);
        xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_DOWN_OFF + 16u, XRISP_SEQ_CAMIO);
        xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_DOWN_OFF + 20u, 0u);
        xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_DOWN_OFF + 24u, 1u);

        mock_reset(tmp_dir);
        g_mock.poison_probe_bufs = true;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 3u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
        CHK(diag.cam3_bob2_applied == 0u && diag.power_up_steps == 6u && diag.power_down_steps == 6u);
        CHK(diag.eeprom_raw_bytes == 8108u && diag.eeprom_read_wire_bytes == 8128u
            && diag.eeprom_read_alloc_bytes == 8192u && diag.eeprom_bus_type == XRISP_BUS_TYPE_I3C);
        CHK(diag.eeprom_write_wire_bytes == 115776u && diag.eeprom_write_alloc_bytes == 131072u);
        CHK(g_mock.last_ee_read_size == 8128u && g_mock.last_ee_read_alloc_size == 8192u);
        CHK(g_mock.last_ee_write_size == 115776u && g_mock.last_ee_write_alloc_size == 131072u);
        CHK(g_mock.last_ee_read_tail_zero && g_mock.last_ee_write_tail_zero);
        CHK(g_mock.last_pu_count == 6u && g_mock.last_pd_count == 6u);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T17a-cam3-align64-tail0", true, true);

        /* T17b: Opt-in cam3_bob2_mldo6=1 sends symmetric BOB2=1(5ms) PU[0] & BOB2=0(1ms) PD[6] even on EEPROM_FAIL. */
        mock_reset(tmp_dir);
        g_mock.reply_probe_mask = XRISP_PROBE_FAIL_EEPROM;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        opts.cam3_bob2_mldo6 = 1u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EREMOTEIO);
        CHK(diag.cam3_bob2_applied == 1u && diag.power_up_steps == 7u && diag.power_down_steps == 7u);
        CHK(diag.power_up_ioctl_bytes == 128u && diag.power_down_ioctl_bytes == 128u);
        CHK(g_mock.last_pu_count == 7u && g_mock.last_pu_first_type == XRISP_SEQ_BOB2
            && g_mock.last_pu_first_val == 1u && g_mock.last_pu_first_delay == 5u);
        CHK(g_mock.last_pd_count == 7u && g_mock.last_pd_last_type == XRISP_SEQ_BOB2
            && g_mock.last_pd_last_val == 0u && g_mock.last_pd_last_delay == 1u);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T17b-cam3-bob2-errpath", true, true);

        /* T17c: DW I3C raw=65536 rejected pre-ioctl with -EOVERFLOW (zero power/alloc). */
        xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_EEPROM_SIZE_OFF, 65536u);
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        opts.cam3_bob2_mldo6 = 0u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EOVERFLOW);
        CHK(g_mock.probe_alloc_ok == 0u && g_mock.sensor_pu_calls == 0u);
        xrisp_cdi_destroy(s);
        free(sm);
    }

    /* T17d: cam 0 (ovx9100_wide_ii, I3C, raw=16372 -> 16384/16384) + cam3_bob2_mldo6 rejection. */
    {
        uint8_t *sm0 = build_synth_sensormodule(0u, true, 16372u, false, 0x20000u);
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        CHK(sm0 != NULL);
        xrisp_put_le32(sm0 + 0x0100u + XRISP_SENSORMOD_S1_BUS_TYPE_OFF, XRISP_BUS_TYPE_I3C);
        xrisp_put_le32(sm0 + 0x0100u + XRISP_SENSORMOD_S1_BUS_ID_OFF, 1u);
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 0u;
        opts.power_sensor = 1u;
        opts.cam3_bob2_mldo6 = 1u;
        opts.sensormodule_buf = sm0;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EINVAL);
        CHK(g_mock.probe_alloc_ok == 0u && g_mock.sensor_pu_calls == 0u);
        opts.cam3_bob2_mldo6 = 0u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
        CHK(g_mock.last_ee_read_size == 16384u && g_mock.last_ee_read_alloc_size == 16384u);
        CHK(g_mock.last_ee_write_size == 115776u && g_mock.last_ee_write_alloc_size == 131072u);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T17d-cam0-i3c-16k", true, true);
        free(sm0);
    }

    /* T17e: cam 2 sem1217s wrong OIS FW size rejected (-EBADMSG) & non-aligned OIS tail zeroed. */
    {
        static const char k_sem[] = "dijun_semco_imx858_sem1217s_tele_ois";
        uint8_t *sm2 = build_synth_sensormodule(2u, true, 16372u, true, 0x20000u);
        uint8_t fw_short[1708];
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        CHK(sm2 != NULL);
        memset(fw_short, 0x3c, sizeof(fw_short));
        memcpy(sm2 + 0x0500u + XRISP_SENSORMOD_S3_NAME_OFF, k_sem, sizeof(k_sem));
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 2u;
        opts.power_sensor = 1u;
        opts.sensormodule_buf = sm2;
        opts.sensormodule_len = 0x20000u;
        opts.ois_fw_buf = fw_short;
        opts.ois_fw_len = sizeof(fw_short);
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EBADMSG);
        CHK(g_mock.probe_alloc_ok == 0u && g_mock.sensor_pu_calls == 0u);
        /* Rename to non-sem1217s R82 OIS (bu24619): 1708 B -> wire 1728, alloc 4096, tail zeroed. */
        memset(sm2 + 0x0500u + XRISP_SENSORMOD_S3_NAME_OFF, 0, XRISP_SENSORMOD_S3_NAME_LEN);
        memcpy(sm2 + 0x0500u + XRISP_SENSORMOD_S3_NAME_OFF, "bu24619_ois", 12u);
        g_mock.poison_probe_bufs = true;
        g_mock.last_ois_fw_init_len_check = (uint32_t)sizeof(fw_short);
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
        CHK(diag.ois_fw_size == 1708u && diag.ois_fw_wire_bytes == 1728u
            && diag.ois_fw_alloc_bytes == 4096u);
        CHK(g_mock.last_ois_fw_size == 1728u && g_mock.last_ois_fw_alloc_size == 4096u);
        CHK(g_mock.last_ois_fw_tail_zero);
        assert_no_early_release_while_live();
        xrisp_cdi_destroy(s);
        assert_hard_order_invariants("T17e-ois-align64-tail0", true, true);
        /* R3-02: ofilm bu24619 (has_ois=1, mode=0, fw_flag=0) rejects --ois-fw pre-ioctl (-EINVAL). */
        xrisp_put_le32(sm2 + 0x0500u + XRISP_SENSORMOD_S3_OIS_FW_FLAG_OFF, 0u);
        mock_reset(tmp_dir);
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EINVAL);
        CHK(g_mock.probe_alloc_ok == 0u && g_mock.sensor_pu_calls == 0u);
        xrisp_cdi_destroy(s);
        free(sm2);
    }
    /* T17f (R3-06): V4L2 ee_write alloc failure clears eeprom_bus_type & eeprom_start_addr too. */
    {
        uint8_t *sm2 = build_synth_sensormodule(2u, true, 16372u, false, 0x20000u);
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        CHK(sm2 != NULL);
        xrisp_put_le32(sm2 + 0x0100u + XRISP_SENSORMOD_S1_BUS_TYPE_OFF, XRISP_BUS_TYPE_I3C);
        xrisp_put_le32(sm2 + 0x0100u + XRISP_SENSORMOD_S1_MEM_MAP_CNT_OFF, 1u);
        xrisp_put_le32(sm2 + 0x0100u + XRISP_SENSORMOD_S1_START_ADDR_OFF, 0xc000u);
        mock_reset(tmp_dir);
        g_mock.fail_probe_alloc_at = 3u; /* fail 3rd probe alloc (eeprom_write) after sm + ee_read */
        g_mock.fail_probe_alloc_errno = ENOMEM;
        CHK(open_mock_session(tmp_dir, 3000u, &s) == 0);
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = 2u;
        opts.sensormodule_buf = sm2;
        opts.sensormodule_len = 0x20000u;
        CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -ENOMEM);
        CHK(g_mock.probe_alloc_ok == 2u);
        CHK(diag.eeprom_raw_bytes == 0u && diag.eeprom_read_wire_bytes == 0u
            && diag.eeprom_read_alloc_bytes == 0u && diag.eeprom_bus_type == 0u
            && diag.eeprom_start_addr == 0u);
        xrisp_cdi_destroy(s);
        free(sm2);
    }
    printf("[T17-EEPROM-ALIGN64-I3C-BOB2-OIS] PASS\n");
}

int main(int argc, char **argv)
{
    const char *tmp_dir = (argc >= 2) ? argv[1] : ".";
    int fd_before;
    int fd_after;
    int fd_delta;
    unsigned checks;
    unsigned fails;

    (void)mkdir(tmp_dir, 0700);
    fd_before = count_open_fds();

    test_t01_t04_success_and_cleanroom(tmp_dir);
    test_t05_t06_probe_fail_timeout_edr_wdt(tmp_dir);
    test_t07_alloc_mmap_cache_and_malformed_desc(tmp_dir);
    test_t08_t09_signals_and_power_errors(tmp_dir);
    test_t10_isp_power_down_failure_degradation(tmp_dir);
    test_t11_idempotent_and_reentrant_teardown(tmp_dir);
    test_t12_multi_probe_deferred_regions(tmp_dir);
    test_t13_open_rollback_and_simple_probe(tmp_dir);
    test_t14_cross_thread_emergency_teardown_ebusy(tmp_dir);
    test_t15_r2_adversarial_edges(tmp_dir);
    test_t16_r3_deep_review_regressions(tmp_dir);
    test_t17_eeprom_align64_i3c_bob2_ois(tmp_dir);

    mock_deactivate();
    fd_after = count_open_fds();
    fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -1;
    CHK(fd_before >= 0 && fd_delta == 0);

    checks = atomic_load(&g_checks);
    fails = atomic_load(&g_fails);
    if (fails != 0u) {
        fprintf(stderr, "CDI_V4L2_RELORDER_FAIL checks=%u fails=%u fd_delta=%d\n",
                checks, fails, fd_delta);
        return 1;
    }
    printf("CDI_V4L2_RELORDER_PASS checks=%u fd_delta=%d\n", checks, fd_delta);
    return 0;
}
