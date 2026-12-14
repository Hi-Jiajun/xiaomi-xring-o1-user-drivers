/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_device.c - Thread-safe injectable VCMD device session,
 * hw_build_id (0x1fc000 + main_off + 0x4d4) Fail-Closed poison guard, and
 * symlink/FIFO-safe bounded file I/O helpers (zero chmod/fchmod calls).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_vpu_device.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_EINTR_RETRIES 8u
#define MAX_TMP_ATTEMPTS  16u

static atomic_uint g_tmp_seq = 0u;

static uint32_t read_le32_dev(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

#if !defined(O_PATH) && defined(__linux__) && \
    (defined(__aarch64__) || defined(__x86_64__) || defined(__arm__) || \
     defined(__i386__) || defined(__riscv))
#define O_PATH 010000000 /* Linux ABI 0x200000 */
#endif

#ifdef O_PATH
#define VPU_OPEN_DIR_FLAGS (O_PATH | O_DIRECTORY | O_CLOEXEC)
#else
#define VPU_OPEN_DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_CLOEXEC)
#endif

static int open_parent_dir_nofollow(const char *path, int *out_dirfd,
                                    char *out_base, size_t base_cap);

static int posix_open_chardev(void *user_ctx, const char *path)
{
    char base[256];
    struct stat st;
    int dirfd = -1;
    int fd;
    int rc;

    (void)user_ctx;
    if (!path || path[0] == '\0')
        return -EINVAL;

    rc = open_parent_dir_nofollow(path, &dirfd, base, sizeof(base));
    if (rc != 0)
        return rc;
    fd = openat(dirfd, base, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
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

static int posix_close_fd(void *user_ctx, int fd)
{
    (void)user_ctx;
    if (fd < 0)
        return -EBADF;
    if (close(fd) != 0)
        return -errno;
    return 0;
}

static int posix_ioctl_fd(void *user_ctx, int fd, uint32_t req, void *arg)
{
    int rc;

    (void)user_ctx;
    if (fd < 0)
        return -EBADF;
#if defined(__OHOS__) || defined(__ANDROID__)
    rc = ioctl(fd, (int)req, arg);
#else
    rc = ioctl(fd, (unsigned long)req, arg);
#endif
    if (rc < 0)
        return -errno;
    return rc;
}

static inline void vpu_dma_write_barrier(void)
{
    atomic_thread_fence(memory_order_release);
#if defined(__aarch64__)
    __asm__ __volatile__("dmb oshst" ::: "memory");
#endif
}

static inline void vpu_dma_read_barrier(void)
{
#if defined(__aarch64__)
    __asm__ __volatile__("dmb oshld" ::: "memory");
#endif
    atomic_thread_fence(memory_order_acquire);
}

static int posix_read_regbuf_mmap(void *user_ctx, int fd,
                                  uint32_t offset_in_regbuf,
                                  uint32_t *out_word)
{
    void *map;
    uint32_t val = 0u;

    (void)user_ctx;
    if (fd < 0 || !out_word)
        return -EINVAL;
    if ((offset_in_regbuf & 0x3u) != 0u ||
        (uint64_t)offset_in_regbuf + sizeof(uint32_t) > XRING_VPU_VDEC_REGBUF_POOL_SIZE)
        return -EINVAL;

    map = mmap(NULL, XRING_VPU_VDEC_REGBUF_POOL_SIZE, PROT_READ, MAP_SHARED,
               fd, (off_t)XRING_VPU_VDEC_REGBUF_POOL_OFF);
    if (map == MAP_FAILED)
        return -EIO;
    memcpy(&val, (const uint8_t *)map + offset_in_regbuf, sizeof(val));
    (void)munmap(map, XRING_VPU_VDEC_REGBUF_POOL_SIZE);
    *out_word = val;
    return 0;
}

XRING_VPU_API int xring_vpu_write_cmdbuf_mmap(int fd,
                                              uint16_t cmdbuf_id,
                                              const void *data,
                                              size_t byte_len,
                                              size_t cmdbuf_slot_bytes)
{
    struct stat st;
    size_t slot_bytes;
    uint64_t slot_off;
    uint64_t page_sz;
    uint64_t map_off;
    uint64_t delta;
    uint64_t need;
    uint64_t map_len;
    long ps;
    void *map;

    if (fd < 0)
        return -EBADF;
    if (!data || byte_len == 0u || (byte_len & 0x3u) != 0u)
        return -EINVAL;

    slot_bytes = (cmdbuf_slot_bytes == 0u)
                     ? (size_t)XRING_VPU_VDEC_SLOT_BYTES
                     : cmdbuf_slot_bytes;
    if (slot_bytes < XRING_VPU_VDEC_SLOT_MIN_BYTES ||
        (slot_bytes & 0x3u) != 0u ||
        slot_bytes > XRING_VPU_VDEC_CMDBUF_POOL_SIZE)
        return -EINVAL;
    if (byte_len > slot_bytes)
        return -EFBIG;
    if (cmdbuf_id >= XRING_VPU_VDEC_SLOT_COUNT)
        return -EINVAL;

    /*
     * Both xring_vdec (hantro_dec.c::hantrodec_mmap) and xring_venc
     * (vcx_vcmd_driver.c::hantrovcmd_mmap) map the coherent 2 MiB VCMD pool
     * starting at mem_vcmd.mmap_pa with CMDBUF slot `id` at byte offset
     * CMDBUF_OFF(id) = id * SLOT_SIZE_CMDBUF inside [0x000000, 0x0FE000).
     */
    slot_off = (uint64_t)cmdbuf_id * (uint64_t)slot_bytes;
    if (slot_off > (uint64_t)XRING_VPU_VDEC_CMDBUF_POOL_SIZE ||
        (uint64_t)slot_bytes > (uint64_t)XRING_VPU_VDEC_CMDBUF_POOL_SIZE - slot_off)
        return -EOVERFLOW;

    ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0 || ((uint64_t)ps & ((uint64_t)ps - 1u)) != 0u)
        return -EIO;
    page_sz = (uint64_t)ps;
    if (page_sz < 4096u || page_sz > (uint64_t)XRING_VPU_VDEC_POOL_TOTAL_SIZE)
        return -EIO;

    map_off = slot_off & ~(page_sz - 1u);
    delta = slot_off - map_off;
    need = delta + (uint64_t)slot_bytes;
    if (need > UINT64_MAX - (page_sz - 1u))
        return -EOVERFLOW;
    map_len = (need + (page_sz - 1u)) & ~(page_sz - 1u);
    if (map_off > (uint64_t)XRING_VPU_VDEC_POOL_TOTAL_SIZE ||
        map_len > (uint64_t)XRING_VPU_VDEC_POOL_TOTAL_SIZE - map_off)
        return -EOVERFLOW;
    if (map_off > (uint64_t)INT64_MAX || map_len > (uint64_t)SIZE_MAX)
        return -EOVERFLOW;

    errno = 0;
    if (fstat(fd, &st) != 0)
        return (errno > 0) ? -errno : -EIO;
    if (S_ISREG(st.st_mode)) {
        /* Guard memfd / regular-file test fixtures against SIGBUS past EOF. */
        if (st.st_size < 0 || (uint64_t)st.st_size < map_off + map_len)
            return -EFBIG;
    } else if (!S_ISCHR(st.st_mode)) {
        return -ENODEV;
    }

    errno = 0;
    map = mmap(NULL, (size_t)map_len, PROT_READ | PROT_WRITE, MAP_SHARED,
               fd, (off_t)map_off);
    if (map == MAP_FAILED)
        return (errno > 0) ? -errno : -EIO;

    {
        const uint8_t *src = (const uint8_t *)data;
        volatile uint32_t *dst = (volatile uint32_t *)((uint8_t *)map + (size_t)delta);
        size_t nwords = byte_len / sizeof(uint32_t);
        size_t slot_words = slot_bytes / sizeof(uint32_t);
        size_t i;

        /*
         * Emit strictly 32-bit aligned stores into write-combine DMA memory
         * and zero-fill the remainder of the reserved slot so stale words
         * (e.g. VDEC word 429 VCMD_SLICE_LINE_CNT_CTRL) cannot falsely trigger
         * slice mode in link_and_run_cmdbuf().
         */
        for (i = 0u; i < nwords; i++) {
            uint32_t w = 0u;
            memcpy(&w, src + (i * sizeof(uint32_t)), sizeof(w));
            dst[i] = w;
        }
        for (; i < slot_words; i++)
            dst[i] = 0u;
    }

    vpu_dma_write_barrier();
    errno = 0;
    if (munmap(map, (size_t)map_len) != 0)
        return (errno > 0) ? -errno : -EIO;
    return 0;
}

XRING_VPU_API int xring_vpu_read_status_mmap(int fd,
                                             uint16_t cmdbuf_id,
                                             uint32_t status_pool_off,
                                             size_t status_slot_bytes,
                                             uint32_t status_inner_off,
                                             uint32_t *out_words,
                                             size_t word_count)
{
    struct stat st;
    size_t slot_bytes;
    uint64_t pool_off;
    uint64_t slot_off;
    uint64_t read_bytes;
    uint64_t page_sz;
    uint64_t map_off;
    uint64_t delta;
    uint64_t need;
    uint64_t map_len;
    long ps;
    void *map;

    if (fd < 0)
        return -EBADF;
    if (!out_words || word_count == 0u || (status_inner_off & 0x3u) != 0u)
        return -EINVAL;
    if (word_count > (size_t)(XRING_VPU_VDEC_SLOT_BYTES / sizeof(uint32_t)))
        return -EINVAL;

    slot_bytes = (status_slot_bytes == 0u)
                     ? (size_t)XRING_VPU_VDEC_SLOT_BYTES
                     : status_slot_bytes;
    if (slot_bytes < XRING_VPU_VDEC_SLOT_MIN_BYTES ||
        (slot_bytes & 0x3u) != 0u ||
        slot_bytes > XRING_VPU_VDEC_STATUS_POOL_SIZE)
        return -EINVAL;
    if (cmdbuf_id >= XRING_VPU_VDEC_SLOT_COUNT)
        return -EINVAL;

    read_bytes = (uint64_t)word_count * sizeof(uint32_t);
    if ((uint64_t)status_inner_off > (uint64_t)slot_bytes ||
        read_bytes > (uint64_t)slot_bytes - (uint64_t)status_inner_off)
        return -EOVERFLOW;

    pool_off = (status_pool_off == 0u)
                   ? (uint64_t)XRING_VPU_VDEC_STATUS_POOL_OFF
                   : (uint64_t)status_pool_off;
    if (pool_off > (uint64_t)XRING_VPU_VDEC_POOL_TOTAL_SIZE)
        return -EOVERFLOW;
    if ((uint64_t)cmdbuf_id * (uint64_t)slot_bytes >
        (uint64_t)XRING_VPU_VDEC_POOL_TOTAL_SIZE - pool_off)
        return -EOVERFLOW;
    slot_off = pool_off + (uint64_t)cmdbuf_id * (uint64_t)slot_bytes;
    if ((uint64_t)slot_bytes > (uint64_t)XRING_VPU_VDEC_POOL_TOTAL_SIZE - slot_off)
        return -EOVERFLOW;

    ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0 || ((uint64_t)ps & ((uint64_t)ps - 1u)) != 0u)
        return -EIO;
    page_sz = (uint64_t)ps;
    if (page_sz < 4096u || page_sz > (uint64_t)XRING_VPU_VDEC_POOL_TOTAL_SIZE)
        return -EIO;

    map_off = slot_off & ~(page_sz - 1u);
    delta = slot_off - map_off;
    need = delta + (uint64_t)slot_bytes;
    if (need > UINT64_MAX - (page_sz - 1u))
        return -EOVERFLOW;
    map_len = (need + (page_sz - 1u)) & ~(page_sz - 1u);
    if (map_off > (uint64_t)XRING_VPU_VDEC_POOL_TOTAL_SIZE ||
        map_len > (uint64_t)XRING_VPU_VDEC_POOL_TOTAL_SIZE - map_off)
        return -EOVERFLOW;
    if (map_off > (uint64_t)INT64_MAX || map_len > (uint64_t)SIZE_MAX)
        return -EOVERFLOW;

    errno = 0;
    if (fstat(fd, &st) != 0)
        return (errno > 0) ? -errno : -EIO;
    if (S_ISREG(st.st_mode)) {
        if (st.st_size < 0 || (uint64_t)st.st_size < map_off + map_len)
            return -EFBIG;
    } else if (!S_ISCHR(st.st_mode)) {
        return -ENODEV;
    }

    errno = 0;
    map = mmap(NULL, (size_t)map_len, PROT_READ, MAP_SHARED, fd, (off_t)map_off);
    if (map == MAP_FAILED)
        return (errno > 0) ? -errno : -EIO;

    vpu_dma_read_barrier();
    {
        const volatile uint32_t *src =
            (const volatile uint32_t *)((const uint8_t *)map + (size_t)delta + status_inner_off);
        size_t i;

        for (i = 0u; i < word_count; i++)
            out_words[i] = src[i];
    }

    errno = 0;
    if (munmap(map, (size_t)map_len) != 0)
        return (errno > 0) ? -errno : -EIO;
    return 0;
}

static int posix_write_cmdbuf_mmap(void *user_ctx, int fd,
                                   uint16_t cmdbuf_id,
                                   const uint32_t *words,
                                   size_t word_count)
{
    (void)user_ctx;
    if (fd < 0)
        return -EBADF;
    if (!words || word_count == 0u)
        return -EINVAL;
    if (((uintptr_t)words & (sizeof(uint32_t) - 1u)) != 0u)
        return -EINVAL;
    if (word_count > (SIZE_MAX / sizeof(uint32_t)))
        return -EOVERFLOW;
    return xring_vpu_write_cmdbuf_mmap(fd, cmdbuf_id, words,
                                       word_count * sizeof(uint32_t),
                                       XRING_VPU_VDEC_SLOT_BYTES);
}

static int call_ioctl_retry(const struct xring_vpu_dev_ops *ops, int fd,
                            uint32_t req, void *arg)
{
    uint32_t tries;

    for (tries = 0u; tries < MAX_EINTR_RETRIES; tries++) {
        int rc = ops->ioctl_fn(ops->user_ctx, fd, req, arg);
        if (rc != -EINTR)
            return rc;
    }
    return -EINTR;
}

XRING_VPU_API enum xring_vpu_bid_status xring_vpu_hw_build_id_classify(uint32_t hw_build_id)
{
    if (hw_build_id == XRING_VPU_HW_BUILD_ID_VC9000D)
        return XRING_VPU_BID_VALID_VC9000D;
    if ((hw_build_id & XRING_VPU_HW_BUILD_ID_2020_MASK) == XRING_VPU_HW_BUILD_ID_2020_VAL &&
        (hw_build_id >> 16) != 0xFFFFu)
        return XRING_VPU_BID_VALID_2020;
    if (hw_build_id == XRING_VPU_HW_BUILD_ID_POISON_ZERO)
        return XRING_VPU_BID_POISON_ZERO;
    if (hw_build_id == XRING_VPU_HW_BUILD_ID_POISON_ONES)
        return XRING_VPU_BID_POISON_ONES;
    if (hw_build_id == XRING_VPU_HW_BUILD_ID_POISON_7D)
        return XRING_VPU_BID_POISON_7D;
    if (hw_build_id == XRING_VPU_HW_BUILD_ID_POISON_MEAD ||
        hw_build_id == XRING_VPU_HW_BUILD_ID_POISON_DEAD ||
        hw_build_id == XRING_VPU_HW_BUILD_ID_POISON_DBEEF ||
        hw_build_id == XRING_VPU_HW_BUILD_ID_POISON_BAD)
        return XRING_VPU_BID_POISON_DEAD;
    return XRING_VPU_BID_UNKNOWN;
}

XRING_VPU_API bool xring_vpu_hw_build_id_is_valid(uint32_t hw_build_id, uint32_t vcd_hw_id,
                                                  bool require_vcd_id)
{
    enum xring_vpu_bid_status st = xring_vpu_hw_build_id_classify(hw_build_id);

    if (st != XRING_VPU_BID_VALID_VC9000D && st != XRING_VPU_BID_VALID_2020)
        return false;
    if (require_vcd_id && ((vcd_hw_id >> 16) != XRING_VPU_VCD_HW_ID))
        return false;
    return true;
}

XRING_VPU_API const char *xring_vpu_bid_status_name(enum xring_vpu_bid_status st)
{
    switch (st) {
    case XRING_VPU_BID_VALID_VC9000D: return "valid_vc9000d_0x1fde";
    case XRING_VPU_BID_VALID_2020:    return "valid_v2020";
    case XRING_VPU_BID_POISON_ZERO:   return "poison_zero";
    case XRING_VPU_BID_POISON_ONES:   return "poison_all_ones";
    case XRING_VPU_BID_POISON_7D:     return "poison_0x7d7d7d7d";
    case XRING_VPU_BID_POISON_DEAD:   return "poison_dead_sentinel";
    case XRING_VPU_BID_UNKNOWN:       return "unknown_untrusted";
    default:                          return "invalid";
    }
}

XRING_VPU_API int xring_vpu_inspect_pool_tail(const uint8_t *pool_buf, size_t pool_len,
                                              uint32_t main_off,
                                              bool is_full_2m_pool,
                                              struct xring_vpu_health_report *out)
{
    uint64_t regbuf_base;
    uint64_t main_abs;
    uint64_t bid_rel;
    uint64_t bid_abs;
    uint32_t vcmd_ver;
    uint32_t vcd_id;
    uint32_t bid;
    enum xring_vpu_bid_status st;

    if (!pool_buf || !out)
        return -EINVAL;
    if ((main_off & 0x3u) != 0u || main_off == XRING_VPU_SUBMOD_NONE)
        return -EINVAL;

    regbuf_base = is_full_2m_pool ? (uint64_t)XRING_VPU_VDEC_REGBUF_POOL_OFF : 0u;
    bid_rel = (uint64_t)main_off + (uint64_t)XRING_VPU_HW_BUILD_ID_OFF;
    main_abs = regbuf_base + (uint64_t)main_off;
    bid_abs = regbuf_base + bid_rel;

    if (bid_rel + 4u > (uint64_t)XRING_VPU_VDEC_REGBUF_POOL_SIZE)
        return -EOVERFLOW;
    if (bid_abs + 4u > (uint64_t)pool_len || main_abs + 4u > (uint64_t)pool_len)
        return -EINVAL;

    vcmd_ver = read_le32_dev(&pool_buf[regbuf_base]);
    vcd_id = read_le32_dev(&pool_buf[main_abs]);
    bid = read_le32_dev(&pool_buf[bid_abs]);
    st = xring_vpu_hw_build_id_classify(bid);

    memset(out, 0, sizeof(*out));
    out->bid_status = st;
    out->hw_build_id = bid;
    out->vcd_hw_id = vcd_id;
    out->vcmd_hw_ver = vcmd_ver;
    out->regbuf_bid_offset = (uint32_t)bid_rel;
    out->pool_bid_offset = XRING_VPU_VDEC_REGBUF_POOL_OFF + (uint32_t)bid_rel;
    out->healthy = xring_vpu_hw_build_id_is_valid(bid, vcd_id, true);
    return out->healthy ? 0 : -EIO;
}

XRING_VPU_API void xring_vpu_posix_dev_ops(struct xring_vpu_dev_ops *out_ops)
{
    if (!out_ops)
        return;
    memset(out_ops, 0, sizeof(*out_ops));
    out_ops->open_fn = posix_open_chardev;
    out_ops->close_fn = posix_close_fd;
    out_ops->ioctl_fn = posix_ioctl_fd;
    out_ops->read_regbuf_fn = posix_read_regbuf_mmap;
    out_ops->write_cmdbuf_fn = posix_write_cmdbuf_mmap;
}

XRING_VPU_API int xring_vpu_session_init(struct xring_vpu_session *s,
                                         const struct xring_vpu_dev_ops *ops,
                                         uint64_t owner_tag)
{
    if (!s)
        return -EINVAL;
    memset(s, 0, sizeof(*s));
    s->fd = -1;
    s->state = XRING_VPU_DEV_CLOSED;
    s->owner_tag = owner_tag;

    if (ops) {
        if (!ops->open_fn || !ops->close_fn || !ops->ioctl_fn)
            return -EINVAL;
        s->ops = *ops;
    } else {
        xring_vpu_posix_dev_ops(&s->ops);
    }

    if (pthread_mutex_init(&s->lock, NULL) != 0)
        return -ENOMEM;
    s->lock_init = true;
    return 0;
}

static int check_health_locked(struct xring_vpu_session *s, bool initial_latch,
                               struct xring_vpu_health_report *out)
{
    struct xring_vpu_health_report rep;
    bool is_enc = (s->cfg_param.module_type == XRING_VCMD_MOD_ENCODER);
    uint32_t bid_off = is_enc ? XRING_VPU_VENC_HW_BUILD_ID_OFF : XRING_VPU_HW_BUILD_ID_OFF;
    uint32_t main_off = s->cfg_param.submodule_main_addr;
    uint32_t vcd_id = 0u;
    uint32_t bid = 0u;
    int rc;

    memset(&rep, 0, sizeof(rep));
    rep.vcmd_hw_ver = s->cfg_param.vcmd_hw_version_id;
    rep.regbuf_bid_offset = main_off + bid_off;
    rep.pool_bid_offset = XRING_VPU_VDEC_REGBUF_POOL_OFF + rep.regbuf_bid_offset;

    if ((main_off & 0x3u) != 0u || main_off == XRING_VPU_SUBMOD_NONE ||
        (uint64_t)rep.regbuf_bid_offset + 4u > (uint64_t)s->mem_param.vcmd_regbuf_total_size) {
        s->state = XRING_VPU_DEV_FAULT;
        if (out)
            *out = rep;
        return -EIO;
    }

    if (!s->ops.read_regbuf_fn) {
        /* Fail-Closed: without tail-page read capability, never trust unverified hw_build_id. */
        s->state = XRING_VPU_DEV_FAULT;
        rep.bid_status = XRING_VPU_BID_UNKNOWN;
        if (out)
            *out = rep;
        return -EIO;
    }

    rc = s->ops.read_regbuf_fn(s->ops.user_ctx, s->fd, main_off, &vcd_id);
    if (rc != 0) {
        s->state = XRING_VPU_DEV_FAULT;
        if (out)
            *out = rep;
        return -EIO;
    }
    rc = s->ops.read_regbuf_fn(s->ops.user_ctx, s->fd, rep.regbuf_bid_offset, &bid);
    if (rc != 0) {
        s->state = XRING_VPU_DEV_FAULT;
        if (out)
            *out = rep;
        return -EIO;
    }

    rep.vcd_hw_id = vcd_id;
    rep.hw_build_id = bid;
    rep.bid_status = xring_vpu_hw_build_id_classify(bid);

    if (is_enc) {
        bool poisoned = (rep.bid_status == XRING_VPU_BID_POISON_ZERO ||
                         rep.bid_status == XRING_VPU_BID_POISON_ONES ||
                         rep.bid_status == XRING_VPU_BID_POISON_7D ||
                         rep.bid_status == XRING_VPU_BID_POISON_DEAD);
        rep.healthy = ((vcd_id >> 16) == XRING_VPU_VCE_HW_ID) && !poisoned;
    } else {
        rep.healthy = xring_vpu_hw_build_id_is_valid(bid, vcd_id, true);
    }

    if (rep.healthy && !initial_latch) {
        if (bid != s->latched_hw_build_id || vcd_id != s->latched_vcd_hw_id)
            rep.healthy = false;
    }

    if (!rep.healthy) {
        s->last_bad_bid = bid;
        s->state = XRING_VPU_DEV_POISONED;
        if (out)
            *out = rep;
        return -EIO;
    }

    if (initial_latch) {
        s->latched_hw_build_id = bid;
        s->latched_vcd_hw_id = vcd_id;
    }
    if (out)
        *out = rep;
    return 0;
}

XRING_VPU_API int xring_vpu_session_open(struct xring_vpu_session *s,
                                         const char *dev_path,
                                         uint16_t module_type,
                                         struct xring_vpu_health_report *opt_health)
{
    struct xring_vpu_cmdbuf_mem_param mp;
    struct xring_vpu_vcmd_config_param cp;
    bool is_enc = (module_type == XRING_VCMD_MOD_ENCODER);
    int fd;
    int rc;

    if (!s || !s->lock_init || !dev_path || dev_path[0] == '\0')
        return -EINVAL;
    if (module_type >= XRING_VCMD_MOD_MAX)
        return -EINVAL;

    pthread_mutex_lock(&s->lock);
    if (s->fd >= 0) {
        pthread_mutex_unlock(&s->lock);
        return -EBUSY;
    }

    fd = s->ops.open_fn(s->ops.user_ctx, dev_path);
    if (fd < 0) {
        pthread_mutex_unlock(&s->lock);
        return fd;
    }

    memset(&mp, 0, sizeof(mp));
    memset(&cp, 0, sizeof(cp));
    cp.module_type = module_type;

    if (is_enc) {
        struct xring_vpu_venc_cmdbuf_mem_param vmp;
        struct xring_vpu_venc_config_param vcp;
        memset(&vmp, 0, sizeof(vmp));
        memset(&vcp, 0, sizeof(vcp));
        vcp.module_type = module_type;
        rc = call_ioctl_retry(&s->ops, fd, XRING_VPU_VENC_IOC_GET_CMDBUF, &vmp);
        if (rc < 0)
            goto fail_close;
        rc = call_ioctl_retry(&s->ops, fd, XRING_VPU_VENC_IOC_GET_VCMD, &vcp);
        if (rc < 0)
            goto fail_close;
        mp.virt_cmdbuf_addr = vmp.cmd_virt_addr;
        mp.phy_cmdbuf_addr = vmp.cmd_phy_addr;
        mp.cmdbuf_total_size = vmp.cmd_total_size;
        mp.cmdbuf_unit_size = vmp.cmd_unit_size;
        mp.virt_status_cmdbuf_addr = vmp.status_virt_addr;
        mp.phy_status_cmdbuf_addr = vmp.status_phy_addr;
        mp.status_cmdbuf_total_size = vmp.status_total_size;
        mp.status_cmdbuf_unit_size = vmp.status_unit_size;
        mp.virt_vcmd_regbuf_addr = vmp.reg_virt_addr;
        mp.phy_vcmd_regbuf_addr = vmp.reg_phy_addr;
        if (vmp.reg_hw_addr != 0u && vmp.reg_hw_addr <= UINT32_MAX &&
            (vmp.reg_phy_addr < vmp.base_ddr_addr ||
             vmp.reg_hw_addr != (vmp.reg_phy_addr - vmp.base_ddr_addr))) {
            /* Preserve VENC internal MMU bus address when distinct from linear PA-offset. */
            mp.mmu_phy_vcmd_regbuf_addr = (uint32_t)vmp.reg_hw_addr;
        }
        mp.vcmd_regbuf_total_size = vmp.reg_total_size;
        mp.vcmd_regbuf_unit_size = vmp.reg_unit_size;
        mp.base_ddr_addr = vmp.base_ddr_addr;
        cp.module_type = vcp.module_type;
        cp.vcmd_core_num = vcp.vcmd_core_num;
        cp.submodule_main_addr = vcp.submodule_main_addr;
        cp.submodule_dec400_addr = vcp.submodule_dec400_addr;
        cp.submodule_mmu_addr = vcp.submodule_mmu_addr[0];
        cp.submodule_mmu_write_addr = vcp.submodule_mmu_addr[1];
        cp.submodule_axife_addr = vcp.submodule_axife_addr[0];
        cp.vcmd_hw_version_id = vcp.vcmd_hw_version_id;
    } else {
        rc = call_ioctl_retry(&s->ops, fd, XRING_VPU_IOC_GET_CMDBUF_PARAM, &mp);
        if (rc < 0)
            goto fail_close;
        rc = call_ioctl_retry(&s->ops, fd, XRING_VPU_IOC_GET_VCMD_PARAM, &cp);
        if (rc < 0)
            goto fail_close;
    }

    {
        uint32_t bid_off = is_enc ? XRING_VPU_VENC_HW_BUILD_ID_OFF : XRING_VPU_HW_BUILD_ID_OFF;
        if ((cp.vcmd_hw_version_id >> 16) != XRING_VPU_VCMD_HW_ID || cp.vcmd_core_num == 0u ||
            cp.submodule_main_addr == XRING_VPU_SUBMOD_NONE || (cp.submodule_main_addr & 0x3u) != 0u ||
            mp.cmdbuf_unit_size < XRING_VPU_VDEC_SLOT_MIN_BYTES ||
            mp.vcmd_regbuf_total_size < (uint32_t)cp.submodule_main_addr + bid_off + 4u) {
            rc = -EIO;
            s->state = XRING_VPU_DEV_FAULT;
            goto fail_close;
        }
        if (s->ops.write_cmdbuf_fn == posix_write_cmdbuf_mmap &&
            (mp.cmdbuf_unit_size != XRING_VPU_VDEC_SLOT_BYTES ||
             mp.cmdbuf_total_size < XRING_VPU_VDEC_SLOT_BYTES ||
             mp.cmdbuf_total_size > XRING_VPU_VDEC_CMDBUF_POOL_SIZE)) {
            rc = -EIO;
            s->state = XRING_VPU_DEV_FAULT;
            goto fail_close;
        }
    }

    s->fd = fd;
    s->mem_param = mp;
    s->cfg_param = cp;

    rc = check_health_locked(s, true, opt_health);
    if (rc != 0) {
        /* Fail-Closed: keep POISONED/FAULT state observable while closing fd cleanly. */
        (void)s->ops.close_fn(s->ops.user_ctx, s->fd);
        s->fd = -1;
        pthread_mutex_unlock(&s->lock);
        return rc;
    }

    s->state = XRING_VPU_DEV_READY;
    pthread_mutex_unlock(&s->lock);
    return 0;

fail_close:
    (void)s->ops.close_fn(s->ops.user_ctx, fd);
    pthread_mutex_unlock(&s->lock);
    return rc;
}

XRING_VPU_API int xring_vpu_session_check_health(struct xring_vpu_session *s,
                                                 struct xring_vpu_health_report *out)
{
    int rc;

    if (!s || !s->lock_init || !out)
        return -EINVAL;
    pthread_mutex_lock(&s->lock);
    if (s->fd < 0) {
        memset(out, 0, sizeof(*out));
        out->hw_build_id = s->last_bad_bid;
        out->bid_status = xring_vpu_hw_build_id_classify(s->last_bad_bid);
        rc = (s->state == XRING_VPU_DEV_POISONED) ? -EIO : -EBADF;
        pthread_mutex_unlock(&s->lock);
        return rc;
    }
    rc = check_health_locked(s, false, out);
    pthread_mutex_unlock(&s->lock);
    return rc;
}

XRING_VPU_API int xring_vpu_session_submit_and_wait(struct xring_vpu_session *s,
                                                    const uint32_t *words,
                                                    size_t word_count,
                                                    uint16_t priority,
                                                    uint64_t frequency_hz,
                                                    uint32_t *out_exe_status)
{
    struct xring_vpu_vcmd_stats stats;
    struct xring_vpu_vcmd_exchange_param ex;
    struct xring_vpu_vcmd_wait_cmdbuf wt;
    struct xring_vpu_health_report hrep;
    size_t byte_len;
    uint16_t cmdbuf_id = 0u;
    bool reserved = false;
    bool is_enc;
    int rc;

    if (out_exe_status)
        *out_exe_status = XRING_VCMD_EXE_ABORTED;
    if (!s || !s->lock_init || !words || word_count == 0u)
        return -EINVAL;
    if (priority > XRING_VCMD_PRIO_HIGH)
        return -EINVAL;

    /* Validate command stream strictly before taking lock or issuing any ioctl. */
    rc = xring_vpu_vcmd_validate_stream(
        words, word_count,
        XRING_VCMD_VAL_REQUIRE_END | XRING_VCMD_VAL_REQUIRE_ZERO_PAD | XRING_VCMD_VAL_STRICT_IOVA,
        &stats);
    if (rc != 0)
        return rc;
    byte_len = stats.total_bytes;
    if (byte_len < XRING_VPU_VDEC_SLOT_MIN_BYTES)
        return -EINVAL;
    if (byte_len > UINT16_MAX)
        return -EFBIG;

    pthread_mutex_lock(&s->lock);
    if (s->state == XRING_VPU_DEV_POISONED) {
        s->jobs_rejected_poison++;
        pthread_mutex_unlock(&s->lock);
        return -EIO;
    }
    if (s->state != XRING_VPU_DEV_READY || s->fd < 0) {
        int err = (s->fd < 0) ? -EBADF : -EIO;
        pthread_mutex_unlock(&s->lock);
        return err;
    }
    if (byte_len > s->mem_param.cmdbuf_unit_size) {
        pthread_mutex_unlock(&s->lock);
        return -EFBIG;
    }
    /* VCMD > v1.0.C kernel _set_rreg_addr() patches prologue/epilogue RREG slots. */
    if (s->cfg_param.vcmd_hw_version_id > XRING_VCMD_HW_VER_1_0_C) {
        rc = xring_vpu_vcmd_verify_kernel_v150_framing(words, word_count, stats.end_count > 0u);
        if (rc != 0) {
            pthread_mutex_unlock(&s->lock);
            return rc;
        }
    }
    if (!s->ops.write_cmdbuf_fn) {
        pthread_mutex_unlock(&s->lock);
        return -EPERM;
    }

    /* Pre-DMA hw_build_id poison gate: ZERO RESERVE/LINK_RUN on corruption! */
    rc = check_health_locked(s, false, &hrep);
    if (rc != 0) {
        s->jobs_rejected_poison++;
        pthread_mutex_unlock(&s->lock);
        return -EIO;
    }

    is_enc = (s->cfg_param.module_type == XRING_VCMD_MOD_ENCODER);
    if (is_enc) {
        struct xring_vpu_venc_exchange_param vex;
        memset(&vex, 0, sizeof(vex));
        vex.module_type = s->cfg_param.module_type;
        vex.cmdbuf_size = (uint16_t)byte_len;
        vex.priority = priority;
        vex.core_mask = 0x0001u;
        vex.has_end_cmd = (stats.end_count > 0u) ? 1u : 0u;
        vex.frequency = frequency_hz;

        rc = call_ioctl_retry(&s->ops, s->fd, XRING_VPU_VENC_IOC_RESERVE, &vex);
        if (rc < 0)
            goto out_unlock;
        cmdbuf_id = vex.cmdbuf_id;
        reserved = true;

        if (s->ops.write_cmdbuf_fn == posix_write_cmdbuf_mmap &&
            ((uint64_t)cmdbuf_id + 1u) * (uint64_t)s->mem_param.cmdbuf_unit_size >
                (uint64_t)s->mem_param.cmdbuf_total_size) {
            rc = -EOVERFLOW;
            goto out_release;
        }
        rc = s->ops.write_cmdbuf_fn(s->ops.user_ctx, s->fd, cmdbuf_id, words, word_count);
        if (rc != 0)
            goto out_release;

        vex.cmdbuf_size = (uint16_t)byte_len;
        /* vcx_vcmd_driver.c copy_from_user() expects 48-byte exchange_parameter! */
        rc = call_ioctl_retry(&s->ops, s->fd, XRING_VPU_VENC_IOC_LINK_RUN, &vex);
        if (rc < 0)
            goto out_release;
        s->jobs_submitted++;

        {
            uint16_t wait_id = cmdbuf_id;
            memset(&wt, 0, sizeof(wt));
            wt.id = cmdbuf_id;
            /* Use separate wait_id so kernel __put_user(done_id) cannot clobber cmdbuf_id. */
            rc = call_ioctl_retry(&s->ops, s->fd, XRING_VPU_VENC_IOC_WAIT, &wait_id);
            if (rc != 0) {
                /*
                 * vcx_vcmd_driver.c returns < 0 on timeout/interruption and +1 when
                 * cmdbuf_run_done == 0 (still in-flight). Do NOT call RELEASE_CMDBUF
                 * on an active has_end_cmd=1 job: dev_delink_job() would remove it
                 * from work_list while dev->state == VCMD_STATE_WORKING, wedging VCMD.
                 * Leave ownership attached so session close triggers kernel vcmd_abort().
                 */
                s->state = XRING_VPU_DEV_FAULT;
                reserved = false;
                rc = (rc < 0) ? rc : -EIO;
                goto out_release;
            }
            if (wait_id != cmdbuf_id) {
                s->state = XRING_VPU_DEV_FAULT;
                rc = -EIO;
                goto out_release;
            }
            wt.exe_status = XRING_VCMD_EXE_OK;
        }
    } else {
        memset(&ex, 0, sizeof(ex));
        ex.module_type = s->cfg_param.module_type;
        ex.cmdbuf_size = (uint16_t)byte_len;
        ex.priority = priority;
        ex.core_mask = 0x0001u;
        ex.has_end_cmd = (stats.end_count > 0u) ? 1u : 0u;
        ex.owner = s->owner_tag;
        ex.frequency = frequency_hz;

        rc = call_ioctl_retry(&s->ops, s->fd, XRING_VPU_IOC_RESERVE_CMDBUF, &ex);
        if (rc < 0)
            goto out_unlock;
        cmdbuf_id = ex.cmdbuf_id;
        reserved = true;

        if (s->ops.write_cmdbuf_fn == posix_write_cmdbuf_mmap &&
            ((uint64_t)cmdbuf_id + 1u) * (uint64_t)s->mem_param.cmdbuf_unit_size >
                (uint64_t)s->mem_param.cmdbuf_total_size) {
            rc = -EOVERFLOW;
            goto out_release;
        }
        rc = s->ops.write_cmdbuf_fn(s->ops.user_ctx, s->fd, cmdbuf_id, words, word_count);
        if (rc != 0)
            goto out_release;

        ex.cmdbuf_size = (uint16_t)byte_len;
        rc = call_ioctl_retry(&s->ops, s->fd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex);
        if (rc < 0)
            goto out_release;
        s->jobs_submitted++;

        memset(&wt, 0, sizeof(wt));
        wt.id = cmdbuf_id;
        rc = call_ioctl_retry(&s->ops, s->fd, XRING_VPU_IOC_WAIT_CMDBUF, &wt);
        if (rc != 0) {
            /*
             * hantro_vcmd.c returns -1 (-EPERM) on wait timeout or signal interrupt
             * while hardware may still be executing this has_end_cmd=1 job. Skip
             * premature RELEASE_CMDBUF so session close invokes drop_release_cmdbufs()
             * -> vcmd_abort() and restores VCMD_STATE_IDLE + PM runtime cleanly.
             */
            s->state = XRING_VPU_DEV_FAULT;
            reserved = false;
            rc = (rc < 0) ? rc : -EIO;
            goto out_release;
        }
        if (wt.id != cmdbuf_id) {
            s->state = XRING_VPU_DEV_FAULT;
            if (wt.id != 0xFFFFu)
                reserved = false;
            rc = -EIO;
            goto out_release;
        }
    }

    if (out_exe_status)
        *out_exe_status = wt.exe_status;

    if (wt.exe_status == XRING_VCMD_EXE_BUSERR) {
        s->bus_errors++;
        if (check_health_locked(s, false, &hrep) == 0)
            s->state = XRING_VPU_DEV_FAULT;
        rc = -EIO;
        goto out_release;
    }
    if (wt.exe_status != XRING_VCMD_EXE_OK) {
        if (wt.exe_status == XRING_VCMD_EXE_CMDERR)
            s->state = XRING_VPU_DEV_FAULT;
        rc = -EIO;
        goto out_release;
    }

    /* Post-job tail-page verification to catch silent corruption immediately. */
    if (check_health_locked(s, false, &hrep) != 0) {
        rc = -EIO;
        goto out_release;
    }
    s->jobs_completed++;
    rc = 0;

out_release:
    if (reserved) {
        (void)call_ioctl_retry(&s->ops, s->fd,
                               is_enc ? XRING_VPU_VENC_IOC_RELEASE : XRING_VPU_IOC_RELEASE_CMDBUF,
                               &cmdbuf_id);
    }
out_unlock:
    pthread_mutex_unlock(&s->lock);
    return rc;
}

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
                                                         uint32_t *out_exe_status)
{
    struct xring_vpu_vcmd_stats stats;
    struct xring_vpu_vcmd_exchange_param ex;
    struct xring_vpu_vcmd_wait_cmdbuf wt;
    struct xring_vpu_health_report hrep;
    uint32_t words[XRING_VPU_VDEC_SLOT_BYTES / sizeof(uint32_t)];
    size_t word_count = 0u;
    size_t max_words;
    size_t byte_len = 0u;
    uint64_t status_base_iova;
    uint64_t status_slot_iova;
    uint16_t cmdbuf_id = 0u;
    bool reserved = false;
    int rc;

    if (out_exe_status)
        *out_exe_status = XRING_VCMD_EXE_ABORTED;
    if (opt_out_cmdbuf_id)
        *opt_out_cmdbuf_id = 0u;
    if (opt_out_word_count)
        *opt_out_word_count = 0u;
    if (!s || !s->lock_init || !build_fn)
        return -EINVAL;
    if (priority > XRING_VCMD_PRIO_HIGH)
        return -EINVAL;
    if (status_word_count > 0u && !opt_status_words)
        return -EINVAL;
    if (status_word_count > 0u)
        memset(opt_status_words, 0, status_word_count * sizeof(uint32_t));

    pthread_mutex_lock(&s->lock);
    if (s->state == XRING_VPU_DEV_POISONED) {
        s->jobs_rejected_poison++;
        pthread_mutex_unlock(&s->lock);
        return -EIO;
    }
    if (s->state != XRING_VPU_DEV_READY || s->fd < 0) {
        int err = (s->fd < 0) ? -EBADF : -EIO;
        pthread_mutex_unlock(&s->lock);
        return err;
    }
    if (s->cfg_param.module_type == XRING_VCMD_MOD_ENCODER) {
        pthread_mutex_unlock(&s->lock);
        return -ENOTSUP;
    }
    if (!s->ops.write_cmdbuf_fn) {
        pthread_mutex_unlock(&s->lock);
        return -EPERM;
    }
    if (s->mem_param.cmdbuf_unit_size < XRING_VPU_VDEC_SLOT_MIN_BYTES ||
        s->mem_param.cmdbuf_unit_size > XRING_VPU_VDEC_SLOT_BYTES ||
        s->mem_param.status_cmdbuf_unit_size < XRING_VPU_VDEC_SLOT_MIN_BYTES ||
        (s->mem_param.mmu_phy_status_cmdbuf_addr == 0u &&
         s->mem_param.phy_status_cmdbuf_addr < s->mem_param.base_ddr_addr)) {
        pthread_mutex_unlock(&s->lock);
        return -EINVAL;
    }

    /* Pre-DMA hw_build_id poison gate: ZERO RESERVE/LINK_RUN on corruption! */
    rc = check_health_locked(s, false, &hrep);
    if (rc != 0) {
        s->jobs_rejected_poison++;
        pthread_mutex_unlock(&s->lock);
        return -EIO;
    }

    memset(&ex, 0, sizeof(ex));
    ex.module_type = s->cfg_param.module_type;
    ex.cmdbuf_size = s->mem_param.cmdbuf_unit_size;
    ex.priority = priority;
    ex.core_mask = 0x0001u;
    ex.has_end_cmd = 1u;
    ex.owner = s->owner_tag;
    ex.frequency = frequency_hz;

    rc = call_ioctl_retry(&s->ops, s->fd, XRING_VPU_IOC_RESERVE_CMDBUF, &ex);
    if (rc < 0)
        goto out_unlock;
    cmdbuf_id = ex.cmdbuf_id;
    reserved = true;
    if (opt_out_cmdbuf_id)
        *opt_out_cmdbuf_id = cmdbuf_id;

    if ((s->mem_param.cmdbuf_total_size > 0u &&
         ((uint64_t)cmdbuf_id + 1u) * (uint64_t)s->mem_param.cmdbuf_unit_size >
             (uint64_t)s->mem_param.cmdbuf_total_size) ||
        (s->mem_param.status_cmdbuf_total_size > 0u &&
         ((uint64_t)cmdbuf_id + 1u) * (uint64_t)s->mem_param.status_cmdbuf_unit_size >
             (uint64_t)s->mem_param.status_cmdbuf_total_size)) {
        rc = -EOVERFLOW;
        goto out_release;
    }

    status_base_iova = (s->mem_param.mmu_phy_status_cmdbuf_addr != 0u)
                           ? (uint64_t)s->mem_param.mmu_phy_status_cmdbuf_addr
                           : (s->mem_param.phy_status_cmdbuf_addr - s->mem_param.base_ddr_addr);
    if ((uint64_t)cmdbuf_id * (uint64_t)s->mem_param.status_cmdbuf_unit_size >
        UINT64_MAX - status_base_iova) {
        rc = -EOVERFLOW;
        goto out_release;
    }
    status_slot_iova = status_base_iova +
                       (uint64_t)cmdbuf_id * (uint64_t)s->mem_param.status_cmdbuf_unit_size;
    if (status_slot_iova == 0u) {
        rc = -EFAULT;
        goto out_release;
    }

    max_words = (size_t)s->mem_param.cmdbuf_unit_size / sizeof(uint32_t);
    if (max_words > sizeof(words) / sizeof(words[0]))
        max_words = sizeof(words) / sizeof(words[0]);
    memset(words, 0, sizeof(words));

    rc = build_fn(build_ctx, cmdbuf_id, status_slot_iova, words, max_words, &word_count);
    if (rc != 0)
        goto out_release;
    if (word_count == 0u || word_count > max_words) {
        rc = -EINVAL;
        goto out_release;
    }

    rc = xring_vpu_vcmd_validate_stream(
        words, word_count,
        XRING_VCMD_VAL_REQUIRE_END | XRING_VCMD_VAL_REQUIRE_ZERO_PAD | XRING_VCMD_VAL_STRICT_IOVA,
        &stats);
    if (rc != 0)
        goto out_release;
    byte_len = stats.total_bytes;
    if (byte_len < XRING_VPU_VDEC_SLOT_MIN_BYTES || byte_len > s->mem_param.cmdbuf_unit_size) {
        rc = -EFBIG;
        goto out_release;
    }
    if (s->cfg_param.vcmd_hw_version_id > XRING_VCMD_HW_VER_1_0_C) {
        rc = xring_vpu_vcmd_verify_kernel_v150_framing(words, word_count, stats.end_count > 0u);
        if (rc != 0)
            goto out_release;
    }
    if (opt_out_word_count)
        *opt_out_word_count = (uint32_t)word_count;

    rc = s->ops.write_cmdbuf_fn(s->ops.user_ctx, s->fd, cmdbuf_id, words, word_count);
    if (rc != 0)
        goto out_release;

    ex.cmdbuf_size = (uint16_t)byte_len;
    ex.has_end_cmd = (stats.end_count > 0u) ? 1u : 0u;
    rc = call_ioctl_retry(&s->ops, s->fd, XRING_VPU_IOC_LINK_RUN_CMDBUF, &ex);
    if (rc < 0)
        goto out_release;
    s->jobs_submitted++;

    memset(&wt, 0, sizeof(wt));
    wt.id = cmdbuf_id;
    rc = call_ioctl_retry(&s->ops, s->fd, XRING_VPU_IOC_WAIT_CMDBUF, &wt);
    if (rc != 0) {
        /*
         * Strict #193 rule: do NOT call RELEASE_CMDBUF on WAIT failure while
         * hardware may still be executing this has_end_cmd=1 job; closing the
         * session lets hantro_vcmd drop_release_cmdbufs() invoke vcmd_abort().
         */
        s->state = XRING_VPU_DEV_FAULT;
        reserved = false;
        rc = (rc < 0) ? rc : -EIO;
        goto out_release;
    }
    if (wt.id != cmdbuf_id) {
        s->state = XRING_VPU_DEV_FAULT;
        if (wt.id != 0xFFFFu)
            reserved = false;
        rc = -EIO;
        goto out_release;
    }

    if (out_exe_status)
        *out_exe_status = wt.exe_status;

    /* Read status slot BEFORE RELEASE_CMDBUF so another job cannot reuse it. */
    if (status_word_count > 0u) {
        int srd_rc;
        if (opt_read_status_fn) {
            srd_rc = opt_read_status_fn(opt_status_ctx, s->fd, cmdbuf_id, status_inner_off,
                                        opt_status_words, status_word_count);
        } else {
            srd_rc = xring_vpu_read_status_mmap(s->fd, cmdbuf_id,
                                                s->mem_param.cmdbuf_total_size,
                                                s->mem_param.status_cmdbuf_unit_size,
                                                status_inner_off,
                                                opt_status_words, status_word_count);
        }
        if (srd_rc != 0 && wt.exe_status == XRING_VCMD_EXE_OK) {
            rc = srd_rc;
            goto out_release;
        }
    }

    if (wt.exe_status == XRING_VCMD_EXE_BUSERR) {
        s->bus_errors++;
        if (check_health_locked(s, false, &hrep) == 0)
            s->state = XRING_VPU_DEV_FAULT;
        rc = -EIO;
        goto out_release;
    }
    if (wt.exe_status != XRING_VCMD_EXE_OK) {
        if (wt.exe_status == XRING_VCMD_EXE_CMDERR)
            s->state = XRING_VPU_DEV_FAULT;
        rc = -EIO;
        goto out_release;
    }

    if (check_health_locked(s, false, &hrep) != 0) {
        rc = -EIO;
        goto out_release;
    }
    s->jobs_completed++;
    rc = 0;

out_release:
    if (reserved) {
        (void)call_ioctl_retry(&s->ops, s->fd, XRING_VPU_IOC_RELEASE_CMDBUF, &cmdbuf_id);
    }
out_unlock:
    pthread_mutex_unlock(&s->lock);
    return rc;
}

XRING_VPU_API enum xring_vpu_dev_state xring_vpu_session_state(struct xring_vpu_session *s)
{
    enum xring_vpu_dev_state st;

    if (!s || !s->lock_init)
        return XRING_VPU_DEV_CLOSED;
    pthread_mutex_lock(&s->lock);
    st = s->state;
    pthread_mutex_unlock(&s->lock);
    return st;
}

XRING_VPU_API int xring_vpu_session_close(struct xring_vpu_session *s)
{
    int rc = 0;

    if (!s || !s->lock_init)
        return -EINVAL;
    pthread_mutex_lock(&s->lock);
    if (s->fd >= 0) {
        if (s->cfg_param.module_type != XRING_VCMD_MOD_ENCODER && s->owner_tag != 0u) {
            /* hantro_vcmd.c:5178 passes ioctl arg by value to xring_vdec_clk_mgr_remove_owner. */
            (void)call_ioctl_retry(&s->ops, s->fd, XRING_VPU_IOC_RELEASE_OWNER,
                                   (void *)(uintptr_t)s->owner_tag);
        }
        rc = s->ops.close_fn(s->ops.user_ctx, s->fd);
        s->fd = -1;
    }
    s->state = XRING_VPU_DEV_CLOSED;
    pthread_mutex_unlock(&s->lock);
    return rc;
}

XRING_VPU_API void xring_vpu_session_destroy(struct xring_vpu_session *s)
{
    if (!s || !s->lock_init)
        return;
    (void)xring_vpu_session_close(s);
    pthread_mutex_destroy(&s->lock);
    s->lock_init = false;
}

static int open_parent_dir_nofollow(const char *path, int *out_dirfd,
                                    char *out_base, size_t base_cap)
{
    size_t len;
    const char *p;
    const char *last_slash;
    int dirfd;

    if (!path || path[0] == '\0' || !out_dirfd || !out_base || base_cap < 4u)
        return -EINVAL;
    len = strlen(path);
    if (path[len - 1u] == '/')
        return -EINVAL;

    last_slash = strrchr(path, '/');
    if (!last_slash) {
        if (len >= base_cap || strcmp(path, ".") == 0 || strcmp(path, "..") == 0)
            return -EINVAL;
        dirfd = open(".", VPU_OPEN_DIR_FLAGS);
        if (dirfd < 0)
            return -errno;
        memcpy(out_base, path, len + 1u);
        *out_dirfd = dirfd;
        return 0;
    }

    {
        const char *base = last_slash + 1;
        size_t blen = strlen(base);
        if (blen == 0u || blen >= base_cap || strcmp(base, ".") == 0 || strcmp(base, "..") == 0)
            return -EINVAL;
        memcpy(out_base, base, blen + 1u);
    }

    if (path[0] == '/') {
        dirfd = open("/", VPU_OPEN_DIR_FLAGS);
        p = path + 1;
    } else {
        dirfd = open(".", VPU_OPEN_DIR_FLAGS);
        p = path;
    }
    if (dirfd < 0)
        return -errno;

    while (p < last_slash) {
        const char *sep;
        size_t clen;
        char comp[256];
        int next_fd;

        while (p < last_slash && *p == '/')
            p++;
        if (p >= last_slash)
            break;
        sep = memchr(p, '/', (size_t)(last_slash - p));
        clen = sep ? (size_t)(sep - p) : (size_t)(last_slash - p);
        if (clen == 0u || clen >= sizeof(comp)) {
            close(dirfd);
            return -ENAMETOOLONG;
        }
        memcpy(comp, p, clen);
        comp[clen] = '\0';
        next_fd = openat(dirfd, comp, VPU_OPEN_DIR_FLAGS | O_NOFOLLOW);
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

XRING_VPU_API int xring_vpu_read_file_bounded(const char *path, size_t max_bytes,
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

    rc = open_parent_dir_nofollow(path, &dirfd, base, sizeof(base));
    if (rc != 0)
        return rc;

    /* O_NOFOLLOW blocks symlinks (-ELOOP); O_NONBLOCK avoids blocking on FIFOs. */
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

    /* Detect concurrent append beyond stat size. */
    do {
        extra_n = read(fd, &extra, 1u);
    } while (extra_n < 0 && errno == EINTR);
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

XRING_VPU_API int xring_vpu_write_file_atomic(const char *path,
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

    if (!path || (!data && len > 0u))
        return -EINVAL;

    rc = open_parent_dir_nofollow(path, &dirfd, base, sizeof(base));
    if (rc != 0)
        return rc;

    /* Reject replacing an existing symlink, directory, or FIFO/device node. */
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
        unsigned int seq = atomic_fetch_add_explicit(&g_tmp_seq, 1u, memory_order_relaxed);
        int n = snprintf(tmp_name, sizeof(tmp_name), ".tmp.xvpu.%ld.%u",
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
