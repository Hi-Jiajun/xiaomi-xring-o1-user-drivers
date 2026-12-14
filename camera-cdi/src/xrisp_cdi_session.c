/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xrisp_cdi_session.c - Thread-safe XRING ISP CDI session state machine,
 * Linux/OHOS V4L2 xrisp-manager transport, virtual socket/fd transport,
 * and strict numeric CLI parsers.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xrisp_cdi_session.h"
#include "xrisp_cdi_raw.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/videodev2.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#if !defined(O_PATH) && defined(__linux__) && \
    (defined(__aarch64__) || defined(__x86_64__) || defined(__arm__) || \
     defined(__i386__) || defined(__riscv))
#define O_PATH 010000000 /* Linux ABI 0x200000 */
#endif

#ifdef O_PATH
#define XRISP_SESS_OPEN_DIR_FLAGS (O_PATH | O_DIRECTORY | O_CLOEXEC)
#else
#define XRISP_SESS_OPEN_DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_CLOEXEC)
#endif

static int open_parent_dir_nofollow_v4l2(const char *path, int *out_dirfd,
                                         char *out_base, size_t base_cap)
{
    const char *slash;
    const char *p;
    char dir_buf[PATH_MAX];
    size_t base_len;
    int cur;

    if (!path || path[0] == '\0' || !out_dirfd || !out_base || base_cap < 2u)
        return -EINVAL;
    *out_dirfd = -1;
    out_base[0] = '\0';

    slash = strrchr(path, '/');
    if (!slash) {
        base_len = strlen(path);
        if (base_len == 0u || base_len >= base_cap || base_len > (size_t)NAME_MAX)
            return -ENAMETOOLONG;
        if (strcmp(path, ".") == 0 || strcmp(path, "..") == 0)
            return -EINVAL;
        cur = open(".", XRISP_SESS_OPEN_DIR_FLAGS);
        if (cur < 0)
            return -errno;
        memcpy(out_base, path, base_len + 1u);
        *out_dirfd = cur;
        return 0;
    }
    base_len = strlen(slash + 1);
    if (base_len == 0u)
        return -EISDIR;
    if (base_len >= base_cap || base_len > (size_t)NAME_MAX)
        return -ENAMETOOLONG;
    if (strcmp(slash + 1, ".") == 0 || strcmp(slash + 1, "..") == 0)
        return -EINVAL;
    if (slash == path) {
        cur = open("/", XRISP_SESS_OPEN_DIR_FLAGS);
        if (cur < 0)
            return -errno;
        memcpy(out_base, slash + 1, base_len + 1u);
        *out_dirfd = cur;
        return 0;
    }
    {
        size_t dlen = (size_t)(slash - path);
        if (dlen >= sizeof(dir_buf))
            return -ENAMETOOLONG;
        memcpy(dir_buf, path, dlen);
        dir_buf[dlen] = '\0';
    }
    p = dir_buf;
    if (p[0] == '/') {
        cur = open("/", XRISP_SESS_OPEN_DIR_FLAGS);
        while (*p == '/')
            ++p;
    } else {
        cur = open(".", XRISP_SESS_OPEN_DIR_FLAGS);
    }
    if (cur < 0)
        return -errno;
    while (*p != '\0') {
        const char *seg = p;
        char name[NAME_MAX + 1];
        size_t slen;
        int next;

        while (*p != '\0' && *p != '/')
            ++p;
        slen = (size_t)(p - seg);
        while (*p == '/')
            ++p;
        if (slen == 0u || (slen == 1u && seg[0] == '.'))
            continue;
        if (slen >= sizeof(name)) {
            close(cur);
            return -ENAMETOOLONG;
        }
        memcpy(name, seg, slen);
        name[slen] = '\0';
        next = openat(cur, name, XRISP_SESS_OPEN_DIR_FLAGS | O_NOFOLLOW);
        if (next < 0) {
            int err = errno;
            if (err == ENOTDIR) {
                struct stat lst;
                if (fstatat(cur, name, &lst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(lst.st_mode))
                    err = ELOOP;
            }
            close(cur);
            return -err;
        }
        close(cur);
        cur = next;
    }
    memcpy(out_base, slash + 1, base_len + 1u);
    *out_dirfd = cur;
    return 0;
}

#define XRISP_DEFAULT_TIMEOUT_MS         3000u
#define XRISP_MAX_INTERLEAVED_NTF        64u
#define XRISP_MAX_REQUEST_EVENTS         128u
#define XRISP_MAX_UNRELATED_V4L2_EVENTS  256u
/*
 * Page-aligned 131,072 B (0x20000) => 32B bitmap + 255 slots of 512B.
 * Strictly <= 256 slots even under PAGE_ALIGN(), preventing any overflow of
 * the kernel's uncapped bitmap_zero() in xrisp_cam_ctrl.c:84-94.
 */
#define XRISP_V4L2_MSG_SHM_PAGES         32u
#define XRISP_V4L2_MSG_SHM_BYTES         (XRISP_V4L2_MSG_SHM_PAGES * 4096u)

struct xrisp_cdi_session {
    pthread_mutex_t           lock;
    xrisp_cdi_transport_ops_t ops;
    void                     *tx_ctx;
    uint32_t                  timeout_ms;
    xrisp_ppm_wire_mode_t     wire_mode;
    bool                      is_v4l2;
    bool                      in_locked_op;
    int                       last_v4l2_powerdown_rc;
    int                       last_v4l2_sensor_powerdown_rc;
    int                       last_v4l2_isp_powerdown_rc;

    xrisp_cdi_state_t         state;
    uint8_t                   cam_id;
    uint8_t                   pipe_id;
    uint8_t                   has_pipe_cfg;
    uint8_t                   reserved;
    xrisp_bypass_cfg_t        bypass_cfg;
    uint64_t                  meta_iova;
    uint32_t                  stride_bytes;
    uint32_t                  raw_frame_bytes;

    uint64_t                  next_msg_id;
    uint64_t                  next_frame_id;
    xrisp_cdi_stats_t         stats;
};

static inline bool sess_lock_op(xrisp_cdi_session_t *s)
{
    bool prev;
    pthread_mutex_lock(&s->lock);
    prev = s->in_locked_op;
    s->in_locked_op = true;
    return prev;
}

static inline void sess_unlock_op(xrisp_cdi_session_t *s, bool prev)
{
    s->in_locked_op = prev;
    pthread_mutex_unlock(&s->lock);
}

static uint64_t mono_now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0u;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint64_t compute_deadline_ms(uint32_t timeout_ms)
{
    uint64_t now = mono_now_ms();
    if (timeout_ms == 0u)
        timeout_ms = XRISP_DEFAULT_TIMEOUT_MS;
    if (now > UINT64_MAX - (uint64_t)timeout_ms)
        return UINT64_MAX;
    return now + (uint64_t)timeout_ms;
}

static int remaining_poll_ms(uint64_t deadline_ms)
{
    uint64_t now = mono_now_ms();
    uint64_t rem;
    if (now >= deadline_ms)
        return 0;
    rem = deadline_ms - now;
    if (rem > (uint64_t)INT_MAX)
        return INT_MAX;
    return (int)rem;
}

static uint32_t remaining_u32_ms(uint64_t deadline_ms)
{
    uint64_t now = mono_now_ms();
    uint64_t rem;
    if (now >= deadline_ms)
        return 0u;
    rem = deadline_ms - now;
    if (rem > (uint64_t)UINT32_MAX)
        return UINT32_MAX;
    return (uint32_t)rem;
}

static uint64_t alloc_msg_id_locked(xrisp_cdi_session_t *sess)
{
    uint64_t id = sess->next_msg_id;
    if (id == 0u || id > XRISP_PPM_SYNC_MSG_ID_MAX)
        id = 1u;
    sess->next_msg_id = (id == XRISP_PPM_SYNC_MSG_ID_MAX) ? 1u : (id + 1u);
    return id;
}

/* =========================================================================
 * Virtual device / socketpair / AF_UNIX framed transport (XCDI v1)
 * ========================================================================= */

typedef struct vdev_ctx {
    int      fd;
    bool     own_fd;
    bool     is_socket;
    bool     is_seqpacket;
    bool     desynced;
    uint32_t tx_seq;
} vdev_ctx_t;

static int poll_fd_deadline(int fd, short events, uint64_t deadline_ms, short *out_revents)
{
    for (;;) {
        struct pollfd pfd;
        int rem = remaining_poll_ms(deadline_ms);
        int prc;

        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        prc = poll(&pfd, 1u, rem);
        if (prc < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (prc == 0)
            return -ETIMEDOUT;
        if (out_revents)
            *out_revents = pfd.revents;
        return 0;
    }
}

static int stream_write_all(vdev_ctx_t *v, const uint8_t *buf, size_t len, uint64_t deadline_ms)
{
    size_t off = 0u;
    while (off < len) {
        short rev = 0;
        ssize_t n;
        int rc = poll_fd_deadline(v->fd, POLLOUT, deadline_ms, &rev);
        if (rc != 0)
            return rc;
        if ((rev & POLLNVAL) != 0)
            return -EBADF;
        if ((rev & (POLLERR | POLLHUP)) != 0 && (rev & POLLOUT) == 0)
            return -EPIPE;

        if (v->is_socket)
            n = send(v->fd, buf + off, len - off, MSG_NOSIGNAL);
        else
            n = write(v->fd, buf + off, len - off);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (remaining_poll_ms(deadline_ms) == 0)
                    return -ETIMEDOUT;
                continue;
            }
            return -errno;
        }
        if (n == 0)
            return -EPIPE;
        off += (size_t)n;
    }
    return 0;
}

static int stream_read_exact(vdev_ctx_t *v, uint8_t *buf, size_t len, uint64_t deadline_ms)
{
    size_t off = 0u;
    while (off < len) {
        short rev = 0;
        ssize_t n;
        int rc = poll_fd_deadline(v->fd, POLLIN, deadline_ms, &rev);
        if (rc != 0)
            return rc;
        if ((rev & POLLNVAL) != 0)
            return -EBADF;
        if ((rev & POLLERR) != 0 && (rev & POLLIN) == 0)
            return -EIO;

        if (v->is_socket)
            n = recv(v->fd, buf + off, len - off, 0);
        else
            n = read(v->fd, buf + off, len - off);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if ((rev & POLLHUP) != 0)
                    return -ECONNRESET;
                if (remaining_poll_ms(deadline_ms) == 0)
                    return -ETIMEDOUT;
                continue;
            }
            return -errno;
        }
        if (n == 0)
            return -ECONNRESET;
        off += (size_t)n;
    }
    return 0;
}

static int vdev_send_packet_deadline(vdev_ctx_t *v, uint16_t kind,
                                     const uint8_t *payload, size_t payload_len,
                                     uint64_t deadline)
{
    uint8_t hdr[XRISP_VDEV_HDR_SIZE];
    uint32_t next_seq;
    int rc;

    if (!v || v->fd < 0)
        return -EBADF;
    if (v->desynced)
        return -EPIPE;
    if (payload_len > XRISP_VDEV_MAX_PAYLOAD)
        return -EMSGSIZE;

    next_seq = v->tx_seq + 1u;
    rc = xrisp_vdev_encode_hdr(kind, next_seq, payload, (uint32_t)payload_len, hdr);
    if (rc != 0)
        return rc;
    v->tx_seq = next_seq;
    if (v->is_seqpacket) {
        struct iovec iov[2];
        struct msghdr mh;
        size_t iovcnt = 1u;

        iov[0].iov_base = hdr;
        iov[0].iov_len = sizeof(hdr);
        if (payload_len > 0u) {
            /* sendmsg takes non-const iov_base in POSIX; kernel never writes to it. */
            memcpy(&iov[1].iov_base, &payload, sizeof(payload));
            iov[1].iov_len = payload_len;
            iovcnt = 2u;
        }
        memset(&mh, 0, sizeof(mh));
        mh.msg_iov = iov;
        mh.msg_iovlen = iovcnt;

        for (;;) {
            short rev = 0;
            ssize_t n;
            rc = poll_fd_deadline(v->fd, POLLOUT, deadline, &rev);
            if (rc != 0)
                return rc;
            if ((rev & (POLLERR | POLLHUP | POLLNVAL)) != 0 && (rev & POLLOUT) == 0)
                return -EPIPE;
            n = sendmsg(v->fd, &mh, MSG_NOSIGNAL);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (remaining_poll_ms(deadline) == 0)
                        return -ETIMEDOUT;
                    continue;
                }
                return -errno;
            }
            if ((size_t)n != sizeof(hdr) + payload_len)
                return -EMSGSIZE;
            return 0;
        }
    }

    rc = stream_write_all(v, hdr, sizeof(hdr), deadline);
    if (rc != 0) {
        v->desynced = true;
        return rc;
    }
    if (payload_len > 0u) {
        rc = stream_write_all(v, payload, payload_len, deadline);
        if (rc != 0) {
            v->desynced = true;
            return rc;
        }
    }
    return 0;
}

static int vdev_recv_packet_deadline(vdev_ctx_t *v, xrisp_vdev_hdr_t *out_hdr,
                                     uint8_t *payload_buf, size_t payload_cap,
                                     uint64_t deadline)
{
    uint8_t hdr_raw[XRISP_VDEV_HDR_SIZE];
    xrisp_vdev_hdr_t h;
    int rc;

    if (!v || v->fd < 0 || !out_hdr)
        return -EBADF;
    if (v->desynced)
        return -EPIPE;

    if (v->is_seqpacket) {
        struct iovec iov[2];
        struct msghdr mh;
        size_t iovcnt = 1u;

        iov[0].iov_base = hdr_raw;
        iov[0].iov_len = sizeof(hdr_raw);
        if (payload_buf && payload_cap > 0u) {
            iov[1].iov_base = payload_buf;
            iov[1].iov_len = payload_cap;
            iovcnt = 2u;
        }
        for (;;) {
            short rev = 0;
            ssize_t n;
            rc = poll_fd_deadline(v->fd, POLLIN, deadline, &rev);
            if (rc != 0)
                return rc;
            if ((rev & POLLNVAL) != 0)
                return -EBADF;
            if ((rev & POLLERR) != 0 && (rev & POLLIN) == 0)
                return -EIO;
            memset(&mh, 0, sizeof(mh));
            mh.msg_iov = iov;
            mh.msg_iovlen = iovcnt;
            n = recvmsg(v->fd, &mh, MSG_TRUNC);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if ((rev & POLLHUP) != 0)
                        return -ECONNRESET;
                    if (remaining_poll_ms(deadline) == 0)
                        return -ETIMEDOUT;
                    continue;
                }
                return -errno;
            }
            if (n == 0)
                return -ECONNRESET;
            if ((mh.msg_flags & MSG_TRUNC) != 0)
                return -EMSGSIZE;
            if ((size_t)n < sizeof(hdr_raw))
                return -EBADMSG;
            rc = xrisp_vdev_decode_hdr(hdr_raw, &h);
            if (rc != 0)
                return rc;
            if ((size_t)n - sizeof(hdr_raw) != (size_t)h.payload_len)
                return -EBADMSG;
            rc = xrisp_vdev_verify_payload(&h, payload_buf, h.payload_len);
            if (rc != 0)
                return rc;
            *out_hdr = h;
            return 0;
        }
    }

    rc = stream_read_exact(v, hdr_raw, sizeof(hdr_raw), deadline);
    if (rc != 0) {
        v->desynced = true;
        return rc;
    }
    rc = xrisp_vdev_decode_hdr(hdr_raw, &h);
    if (rc != 0) {
        v->desynced = true;
        return rc;
    }
    if ((size_t)h.payload_len > payload_cap || (h.payload_len > 0u && !payload_buf)) {
        v->desynced = true;
        return -EMSGSIZE;
    }
    if (h.payload_len > 0u) {
        rc = stream_read_exact(v, payload_buf, h.payload_len, deadline);
        if (rc != 0) {
            v->desynced = true;
            return rc;
        }
    }
    rc = xrisp_vdev_verify_payload(&h, payload_buf, h.payload_len);
    if (rc != 0) {
        v->desynced = true;
        return rc;
    }
    *out_hdr = h;
    return 0;
}

static int vdev_err_from_payload(const uint8_t *buf, uint32_t len)
{
    if (len >= 4u) {
        uint32_t code = xrisp_get_le32(buf);
        if (code >= 1u && code <= 255u)
            return -(int)code;
    }
    return -EIO;
}

static int vdev_op_send_ppm(void *ctx, const uint8_t *wire, size_t len, uint32_t timeout_ms)
{
    return vdev_send_packet_deadline((vdev_ctx_t *)ctx, XRISP_VDEV_KIND_PPM_AP_TO_ISP,
                                     wire, len, compute_deadline_ms(timeout_ms));
}

static int vdev_op_recv_ppm(void *ctx, uint8_t *wire_buf, size_t cap,
                            size_t *out_len, uint32_t timeout_ms)
{
    xrisp_vdev_hdr_t h;
    int rc = vdev_recv_packet_deadline((vdev_ctx_t *)ctx, &h, wire_buf, cap,
                                       compute_deadline_ms(timeout_ms));
    if (rc != 0)
        return rc;
    if (h.kind == XRISP_VDEV_KIND_ERROR)
        return vdev_err_from_payload(wire_buf, h.payload_len);
    if (h.kind != XRISP_VDEV_KIND_PPM_ISP_TO_AP)
        return -EPROTO;
    *out_len = h.payload_len;
    return 0;
}

static int vdev_op_upload_bypass(void *ctx, uint64_t iova, const uint8_t *slab,
                                 size_t len, uint32_t timeout_ms)
{
    uint8_t tx[8u + XRISP_BYPASS_SLAB_SIZE];
    uint8_t ack[16];
    xrisp_vdev_hdr_t h;
    uint64_t deadline;
    int rc;

    if (len != XRISP_BYPASS_SLAB_SIZE || !slab)
        return -EINVAL;
    xrisp_put_le64(tx, iova);
    memcpy(tx + 8u, slab, len);

    deadline = compute_deadline_ms(timeout_ms);
    rc = vdev_send_packet_deadline((vdev_ctx_t *)ctx, XRISP_VDEV_KIND_BYPASS_SLAB,
                                   tx, sizeof(tx), deadline);
    if (rc != 0)
        return rc;
    rc = vdev_recv_packet_deadline((vdev_ctx_t *)ctx, &h, ack, sizeof(ack), deadline);
    if (rc != 0)
        return rc;
    if (h.kind == XRISP_VDEV_KIND_ERROR)
        return vdev_err_from_payload(ack, h.payload_len);
    if (h.kind != XRISP_VDEV_KIND_BYPASS_ACK || h.payload_len < 4u)
        return -EPROTO;
    if (xrisp_get_le32(ack) != 0u)
        return -EREMOTEIO;
    return 0;
}

static int vdev_op_fetch_raw(void *ctx, uint64_t frame_id, uint64_t iova,
                             uint8_t *out_buf, size_t cap, size_t *out_len,
                             uint32_t timeout_ms)
{
    uint8_t req[20];
    xrisp_vdev_hdr_t h;
    uint64_t deadline;
    int rc;

    if (!out_buf || !out_len || cap == 0u || cap > XRISP_VDEV_MAX_PAYLOAD)
        return -EINVAL;
    xrisp_put_le64(req + 0u, frame_id);
    xrisp_put_le64(req + 8u, iova);
    xrisp_put_le32(req + 16u, (uint32_t)cap);

    deadline = compute_deadline_ms(timeout_ms);
    rc = vdev_send_packet_deadline((vdev_ctx_t *)ctx, XRISP_VDEV_KIND_RAW_FETCH_REQ,
                                   req, sizeof(req), deadline);
    if (rc != 0)
        return rc;
    rc = vdev_recv_packet_deadline((vdev_ctx_t *)ctx, &h, out_buf, cap, deadline);
    if (rc != 0)
        return rc;
    if (h.kind == XRISP_VDEV_KIND_ERROR)
        return vdev_err_from_payload(out_buf, h.payload_len);
    if (h.kind != XRISP_VDEV_KIND_RAW_FETCH_DATA)
        return -EPROTO;
    *out_len = h.payload_len;
    return 0;
}

static void vdev_op_close(void *ctx)
{
    vdev_ctx_t *v = (vdev_ctx_t *)ctx;
    if (!v)
        return;
    if (v->own_fd && v->fd >= 0)
        close(v->fd);
    v->fd = -1;
    free(v);
}

static const xrisp_cdi_transport_ops_t g_vdev_ops = {
    .send_ppm      = vdev_op_send_ppm,
    .recv_ppm      = vdev_op_recv_ppm,
    .upload_bypass = vdev_op_upload_bypass,
    .fetch_raw     = vdev_op_fetch_raw,
    .close_fn      = vdev_op_close
};

/* =========================================================================
 * Linux/OHOS V4L2 xrisp-manager transport (for L4 real-device deployment)
 * ========================================================================= */

#define XRISP_V4L2_PROBE_BUF_SLOTS        4u /* sensor_bin, eeprom_read, eeprom_write, ois_fw */
#define XRISP_V4L2_EEPROM_WRITE_SCRATCH   XRISP_EEPROM_WRITE_ALLOC_BYTES /* 0x20000 = 128 KiB >= 0x1c418 */

typedef struct xrisp_abi_sensor_power_pkt {
    xrisp_abi_sensor_power_ctrl_t    hdr;
    xrisp_abi_sensor_power_setting_t settings[XRISP_SENSOR_POWER_MAX_STEPS];
} xrisp_abi_sensor_power_pkt_t;

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(sizeof(xrisp_abi_sensor_power_ctrl_t) == 16u, "sensor power ctrl hdr 16B");
_Static_assert(sizeof(xrisp_abi_sensor_power_setting_t) == 16u, "sensor power setting entry 16B");
_Static_assert(offsetof(xrisp_abi_sensor_power_pkt_t, settings) == 16u, "sensor power settings offset 16B");
_Static_assert(sizeof(xrisp_abi_sensor_power_pkt_t) == 16u + XRISP_SENSOR_POWER_MAX_STEPS * 16u,
               "sensor power pkt exact size");
_Static_assert(sizeof(xrisp_abi_sensor_power_pkt_t) <= XRISP_POWER_SET_SIZE_MAX,
               "sensor power pkt <= 320B kernel cap");
_Static_assert(XRISP_V4L2_EEPROM_WRITE_SCRATCH >= XRISP_EEPROM_WRITE_FW_MIN_BYTES,
               "eeprom_write scratch must cover FW 0x1c418 memset");
#endif

typedef struct v4l2_probe_region {
    uint32_t region_id;
    uint32_t buf_count;
    uint64_t handles[XRISP_V4L2_PROBE_BUF_SLOTS];
} v4l2_probe_region_t;

/* Dynamic CBM IOVA region IDs span [2, XRISP_CBM_SHM_REGION_NUM - 1]. */
#define XRISP_V4L2_MAX_DEFERRED_REGIONS (XRISP_CBM_SHM_REGION_NUM - 2u)
/* Step 9 auxiliary CBM buffer slots (control/meta/tuning/inter/resv in region>=2 + RAW/inter-DMA in region=0). */
#define XRISP_V4L2_AUX_BUF_MAX          96u

typedef struct v4l2_aux_buf {
    uint64_t handle;
    uint64_t iova;
    int      fd;
    uint32_t region_id;
    uint8_t *map;
    size_t   size;
} v4l2_aux_buf_t;

typedef struct v4l2_ctx {
    int                   dev_fd;
    int                   shm_fd;
    uint64_t              shm_handle;
    uint8_t              *shm_map;
    size_t                shm_size;
    uint32_t              slot_count;
    bool                  shm_registered;
    bool                  evt_subscribed;
    bool                  wdt_evt_subscribed;
    bool                  wdt_evt_seen;
    bool                  isp_powered;
    bool                  isp_power_down_in_flight;
    bool                  isp_power_down_failed;
    int                   last_powerdown_rc;
    int                   last_sensor_powerdown_rc;
    int                   last_isp_powerdown_rc;
    bool                  sensor_powered;
    bool                  has_powered_down_seq;
    uint8_t               powered_cam_id;
    xrisp_power_seq_t     powered_down_seq;
    const volatile sig_atomic_t *active_abort_flag;
    uint32_t              probe_region_id;
    uint32_t              tuning_region_id; /* Optional dedicated 128MB region for large sensor.bin */
    uint32_t              probe_buf_count;
    uint64_t              probe_handles[XRISP_V4L2_PROBE_BUF_SLOTS];
    int                   probe_fds[XRISP_V4L2_PROBE_BUF_SLOTS];
    uint8_t              *probe_maps[XRISP_V4L2_PROBE_BUF_SLOTS];
    size_t                probe_sizes[XRISP_V4L2_PROBE_BUF_SLOTS];
    uint64_t              probe_iovas[XRISP_V4L2_PROBE_BUF_SLOTS];
    uint32_t              aux_buf_count;
    v4l2_aux_buf_t        aux_bufs[XRISP_V4L2_AUX_BUF_MAX];
    uint32_t              deferred_region_count;
    v4l2_probe_region_t   deferred_regions[XRISP_V4L2_MAX_DEFERRED_REGIONS];
    int                   edr_fd;
    bool                  edr_pollable;
    bool                  edr_eof;
    bool                  edr_seen;
    xrisp_abi_edr_event_t last_edr;
} v4l2_ctx_t;

static int open_edr_node_ro(const char *path)
{
    char base[NAME_MAX + 1];
    int dirfd = -1;
    int fd;
    struct stat st;
    int rc;

    if (!path || path[0] == '\0')
        return -EINVAL;
    rc = open_parent_dir_nofollow_v4l2(path, &dirfd, base, sizeof(base));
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
    if (S_ISDIR(st.st_mode)) {
        close(fd);
        return -EISDIR;
    }
    if (!S_ISCHR(st.st_mode) && !S_ISREG(st.st_mode) && !S_ISFIFO(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    return fd;
}

static int read_edr_from_fd(int fd, xrisp_abi_edr_event_t *out_ev)
{
    uint8_t raw[XRISP_EDR_EVENT_OS4_SIZE];
    xrisp_abi_edr_event_t ev;
    ssize_t n;

    if (fd < 0 || !out_ev)
        return -EINVAL;
    memset(raw, 0, sizeof(raw));
    for (;;) {
        /*
         * Always pass 72B (XRISP_EDR_EVENT_OS4_SIZE):
         *  - #213 OSS xr_isp.ko edr_read() rejects count < 72 with -EINVAL
         *  - Stock OS4 xr_isp.ko edr_read @ 0x32ef0 unconditionally copies 72B
         *  - Legacy OS2 / 56B fixtures return 56B cleanly
         */
        n = read(fd, raw, sizeof(raw));
        if (n < 0 && errno == EINTR)
            continue;
        break;
    }
    if (n < 0)
        return -errno;
    if (n == 0)
        return -EAGAIN;
    if ((size_t)n != XRISP_EDR_EVENT_OS2_SIZE && (size_t)n != XRISP_EDR_EVENT_OS4_SIZE)
        return -EBADMSG;
    memcpy(&ev, raw, sizeof(ev));
    ev.logpath[XRISP_EDR_LOGPATH_LEN - 1u] = '\0';
    *out_ev = ev;
    return 0;
}

static bool is_fatal_edr_type(uint16_t type)
{
    return type == XRISP_EDR_FW_PANIC
        || type == XRISP_EDR_FW_WDT_HANG
        || type == XRISP_EDR_FW_TIMER_HANG
        || type == XRISP_EDR_RAW_FW_WDT_HANG
        || type == XRISP_EDR_RAW_FW_TIMER_HANG;
}

static int v4l2_ctrl_ioctl_abortable(int fd, uint32_t ioc_nr, uint32_t op_code,
                                     void *arg, uint32_t size,
                                     const volatile sig_atomic_t *abort_flag)
{
    xrisp_abi_control_arg_t ctrl;
    ctrl.op_code = op_code;
    ctrl.size = size;
    ctrl.handle = (uint64_t)(uintptr_t)arg;
    for (;;) {
        if (ioctl(fd, (unsigned long)ioc_nr, &ctrl) == 0)
            return 0;
        if (errno == EINTR) {
            if (abort_flag && *abort_flag != 0)
                return -EINTR;
            continue;
        }
        return -errno;
    }
}

static int v4l2_ctrl_ioctl(int fd, uint32_t ioc_nr, uint32_t op_code, void *arg, uint32_t size)
{
    return v4l2_ctrl_ioctl_abortable(fd, ioc_nr, op_code, arg, size, NULL);
}

static void v4l2_close_edr_fd(v4l2_ctx_t *vc)
{
    if (!vc)
        return;
    if (vc->edr_fd >= 0) {
        int efd = vc->edr_fd;
        vc->edr_fd = -1;
        close(efd);
    }
    vc->edr_pollable = false;
    vc->edr_eof = false;
}

static void v4l2_unmap_probe_bufs(v4l2_ctx_t *vc)
{
    uint32_t i;
    if (!vc)
        return;
    for (i = 0u; i < XRISP_V4L2_PROBE_BUF_SLOTS; ++i) {
        uint8_t *map = vc->probe_maps[i];
        size_t sz = vc->probe_sizes[i];
        int pfd = vc->probe_fds[i];
        /* Clear before syscalls so re-entrant emergency teardown never double-closes. */
        vc->probe_maps[i] = NULL;
        vc->probe_sizes[i] = 0u;
        vc->probe_fds[i] = -1;
        if (map && map != MAP_FAILED)
            (void)munmap(map, sz);
        if (pfd >= 0)
            close(pfd);
    }
}

static void v4l2_unmap_aux_bufs(v4l2_ctx_t *vc)
{
    uint32_t i;
    if (!vc)
        return;
    for (i = 0u; i < XRISP_V4L2_AUX_BUF_MAX; ++i) {
        uint8_t *map = vc->aux_bufs[i].map;
        size_t sz = vc->aux_bufs[i].size;
        int afd = vc->aux_bufs[i].fd;
        vc->aux_bufs[i].map = NULL;
        vc->aux_bufs[i].size = 0u;
        vc->aux_bufs[i].fd = -1;
        if (map && map != MAP_FAILED)
            (void)munmap(map, sz);
        if (afd >= 0)
            close(afd);
    }
}

static bool v4l2_has_active_probe_state(const v4l2_ctx_t *vc)
{
    uint32_t i;
    if (!vc)
        return false;
    if (vc->probe_region_id != 0u || vc->tuning_region_id != 0u || vc->probe_buf_count != 0u)
        return true;
    for (i = 0u; i < XRISP_V4L2_PROBE_BUF_SLOTS; ++i) {
        if (vc->probe_handles[i] != 0u)
            return true;
    }
    return false;
}

static bool v4l2_probe_region_is_tracked(const v4l2_ctx_t *vc, uint32_t region_id)
{
    uint32_t d;
    uint32_t def_cnt;
    if (!vc || region_id == 0u)
        return false;
    if (vc->probe_region_id == region_id || vc->tuning_region_id == region_id)
        return true;
    def_cnt = vc->deferred_region_count;
    if (def_cnt > XRISP_V4L2_MAX_DEFERRED_REGIONS)
        def_cnt = XRISP_V4L2_MAX_DEFERRED_REGIONS;
    for (d = 0u; d < def_cnt; ++d) {
        if (vc->deferred_regions[d].region_id == region_id)
            return true;
    }
    return false;
}

static bool v4l2_handle_is_tracked(const v4l2_ctx_t *vc, uint64_t handle)
{
    uint32_t i;
    uint32_t d;
    uint32_t def_cnt;
    if (!vc || handle == 0u)
        return false;
    if (vc->shm_handle == handle)
        return true;
    for (i = 0u; i < XRISP_V4L2_PROBE_BUF_SLOTS; ++i) {
        if (vc->probe_handles[i] == handle)
            return true;
    }
    for (i = 0u; i < XRISP_V4L2_AUX_BUF_MAX; ++i) {
        if (vc->aux_bufs[i].handle == handle)
            return true;
    }
    def_cnt = vc->deferred_region_count;
    if (def_cnt > XRISP_V4L2_MAX_DEFERRED_REGIONS)
        def_cnt = XRISP_V4L2_MAX_DEFERRED_REGIONS;
    for (d = 0u; d < def_cnt; ++d) {
        for (i = 0u; i < XRISP_V4L2_PROBE_BUF_SLOTS; ++i) {
            if (vc->deferred_regions[d].handles[i] == handle)
                return true;
        }
    }
    return false;
}

static bool v4l2_fd_is_tracked(const v4l2_ctx_t *vc, int fd)
{
    uint32_t i;
    if (!vc || fd < 0)
        return false;
    if (fd == vc->dev_fd || fd == vc->shm_fd || fd == vc->edr_fd)
        return true;
    for (i = 0u; i < XRISP_V4L2_PROBE_BUF_SLOTS; ++i) {
        if (vc->probe_fds[i] == fd)
            return true;
    }
    for (i = 0u; i < XRISP_V4L2_AUX_BUF_MAX; ++i) {
        if (vc->aux_bufs[i].fd == fd)
            return true;
    }
    return false;
}

static void v4l2_clear_probe_region_tracking(v4l2_ctx_t *vc)
{
    uint32_t i;
    if (!vc)
        return;
    for (i = 0u; i < XRISP_V4L2_PROBE_BUF_SLOTS; ++i) {
        vc->probe_handles[i] = 0u;
        vc->probe_iovas[i] = 0u;
    }
    vc->probe_buf_count = 0u;
    for (i = 0u; i < XRISP_V4L2_AUX_BUF_MAX; ++i) {
        vc->aux_bufs[i].handle = 0u;
        vc->aux_bufs[i].iova = 0u;
        vc->aux_bufs[i].region_id = 0u;
    }
    vc->aux_buf_count = 0u;
    vc->probe_region_id = 0u;
    vc->tuning_region_id = 0u;
    memset(vc->deferred_regions, 0, sizeof(vc->deferred_regions));
    vc->deferred_region_count = 0u;
}

/*
 * Move active probe/tuning MPU regions and probe CBM handles into the deferred list
 * so repeated calls on a live ISP session never unmap an R82 MPU region before
 * ISP_POWER_DOWN completes.
 */
static int v4l2_defer_active_probe_region(v4l2_ctx_t *vc)
{
    bool has_primary = false;
    bool has_tuning = false;
    uint32_t need_slots = 0u;
    uint32_t i;

    if (!vc)
        return -EINVAL;
    v4l2_unmap_probe_bufs(vc);
    v4l2_unmap_aux_bufs(vc);
    if (!v4l2_has_active_probe_state(vc))
        return 0;

    if (vc->probe_region_id != 0u || vc->probe_buf_count != 0u) {
        has_primary = true;
    } else {
        for (i = 0u; i < XRISP_V4L2_PROBE_BUF_SLOTS; ++i) {
            if (vc->probe_handles[i] != 0u) {
                has_primary = true;
                break;
            }
        }
    }
    has_tuning = (vc->tuning_region_id != 0u);
    need_slots = (has_primary ? 1u : 0u) + (has_tuning ? 1u : 0u);
    if (vc->deferred_region_count > XRISP_V4L2_MAX_DEFERRED_REGIONS
        || need_slots > (XRISP_V4L2_MAX_DEFERRED_REGIONS - vc->deferred_region_count))
        return -EBUSY;

    if (has_primary) {
        v4l2_probe_region_t *dst = &vc->deferred_regions[vc->deferred_region_count];
        memset(dst, 0, sizeof(*dst));
        dst->region_id = vc->probe_region_id;
        dst->buf_count = vc->probe_buf_count;
        for (i = 0u; i < XRISP_V4L2_PROBE_BUF_SLOTS; ++i) {
            dst->handles[i] = vc->probe_handles[i];
            vc->probe_handles[i] = 0u;
            vc->probe_iovas[i] = 0u;
        }
        vc->probe_region_id = 0u;
        vc->probe_buf_count = 0u;
        vc->deferred_region_count++;
    }
    if (has_tuning) {
        v4l2_probe_region_t *dst = &vc->deferred_regions[vc->deferred_region_count];
        memset(dst, 0, sizeof(*dst));
        dst->region_id = vc->tuning_region_id;
        vc->tuning_region_id = 0u;
        vc->deferred_region_count++;
    }
    return 0;
}

/*
 * Release all active and deferred probe CBM buffers and IOVA regions.
 *
 * Hard invariant: called ONLY from v4l2_teardown() strictly after synchronous
 * ISP_POWER_DOWN succeeds (ISP_POWER_DOWN < CBM_RELEASE < FREE_IOVA_REGION).
 * Releasing probe MPU regions while Cortex-R82 is still powered causes
 * media2_smmu event 0x10 (F_TRANSLATION write fault) when R82 flushes dirty
 * D-cache lines during xrisp_rproc_shutdown(). If ISP_POWER_DOWN failed or is
 * still in flight during a re-entrant teardown, skip userspace CBM/IOVA unmap
 * and clear local tracking so close(dev_fd) delegates final cleanup to kernel
 * xrisp_cdm_res_close() (xrisp_rproc_shutdown() -> cbm_buf_release_all()).
 */
static void v4l2_release_probe_region(v4l2_ctx_t *vc)
{
    uint32_t i;
    uint32_t d;
    uint32_t def_cnt;

    if (!vc)
        return;
    v4l2_unmap_probe_bufs(vc);
    v4l2_unmap_aux_bufs(vc);
    if (vc->isp_powered || vc->isp_power_down_in_flight || vc->isp_power_down_failed
        || vc->dev_fd < 0) {
        v4l2_clear_probe_region_tracking(vc);
        return;
    }

    def_cnt = vc->deferred_region_count;
    if (def_cnt > XRISP_V4L2_MAX_DEFERRED_REGIONS)
        def_cnt = XRISP_V4L2_MAX_DEFERRED_REGIONS;

    /* Phase 1: release all aux (RAW/tuning/meta/ctrl/resv) and probe CBM handles. */
    {
        uint32_t acnt = vc->aux_buf_count;
        if (acnt > XRISP_V4L2_AUX_BUF_MAX)
            acnt = XRISP_V4L2_AUX_BUF_MAX;
        for (i = acnt; i > 0u; --i) {
            v4l2_aux_buf_t *ab = &vc->aux_bufs[i - 1u];
            uint64_t h = ab->handle;
            ab->iova = 0u;
            ab->region_id = 0u;
            if (h != 0u) {
                xrisp_abi_buf_release_t rel;
                ab->handle = 0u;
                if (vc->dev_fd >= 0) {
                    rel.buf_handle = h;
                    (void)v4l2_ctrl_ioctl(vc->dev_fd, XRISP_IOC_CBM_BUF,
                                          XRISP_CBM_OP_RELEASE, &rel, sizeof(rel));
                }
            }
        }
        vc->aux_buf_count = 0u;
    }

    for (i = 0u; i < XRISP_V4L2_PROBE_BUF_SLOTS; ++i) {
        uint64_t h = vc->probe_handles[i];
        vc->probe_iovas[i] = 0u;
        if (h != 0u) {
            xrisp_abi_buf_release_t rel;
            vc->probe_handles[i] = 0u;
            if (vc->dev_fd >= 0) {
                rel.buf_handle = h;
                (void)v4l2_ctrl_ioctl(vc->dev_fd, XRISP_IOC_CBM_BUF,
                                      XRISP_CBM_OP_RELEASE, &rel, sizeof(rel));
            }
        }
    }
    vc->probe_buf_count = 0u;

    for (d = def_cnt; d > 0u; --d) {
        v4l2_probe_region_t *pr = &vc->deferred_regions[d - 1u];
        for (i = 0u; i < XRISP_V4L2_PROBE_BUF_SLOTS; ++i) {
            uint64_t h = pr->handles[i];
            if (h != 0u) {
                xrisp_abi_buf_release_t rel;
                pr->handles[i] = 0u;
                if (vc->dev_fd >= 0) {
                    rel.buf_handle = h;
                    (void)v4l2_ctrl_ioctl(vc->dev_fd, XRISP_IOC_CBM_BUF,
                                          XRISP_CBM_OP_RELEASE, &rel, sizeof(rel));
                }
            }
        }
        pr->buf_count = 0u;
    }

    /* Phase 2: free all probe/tuning IOVA regions strictly after all CBM_RELEASE calls. */
    if (vc->tuning_region_id != 0u) {
        xrisp_abi_buf_region_t reg;
        uint32_t rid = vc->tuning_region_id;
        vc->tuning_region_id = 0u;
        if (vc->dev_fd >= 0) {
            memset(&reg, 0, sizeof(reg));
            reg.region = rid;
            (void)v4l2_ctrl_ioctl(vc->dev_fd, XRISP_IOC_CBM_BUF,
                                  XRISP_CBM_OP_FREE_IOVA_REGION, &reg, sizeof(reg));
        }
    }

    if (vc->probe_region_id != 0u) {
        xrisp_abi_buf_region_t reg;
        uint32_t rid = vc->probe_region_id;
        vc->probe_region_id = 0u;
        if (vc->dev_fd >= 0) {
            memset(&reg, 0, sizeof(reg));
            reg.region = rid;
            (void)v4l2_ctrl_ioctl(vc->dev_fd, XRISP_IOC_CBM_BUF,
                                  XRISP_CBM_OP_FREE_IOVA_REGION, &reg, sizeof(reg));
        }
    }

    for (d = def_cnt; d > 0u; --d) {
        v4l2_probe_region_t *pr = &vc->deferred_regions[d - 1u];
        uint32_t rid = pr->region_id;
        if (rid != 0u) {
            xrisp_abi_buf_region_t reg;
            pr->region_id = 0u;
            if (vc->dev_fd >= 0) {
                memset(&reg, 0, sizeof(reg));
                reg.region = rid;
                (void)v4l2_ctrl_ioctl(vc->dev_fd, XRISP_IOC_CBM_BUF,
                                      XRISP_CBM_OP_FREE_IOVA_REGION, &reg, sizeof(reg));
            }
        }
    }
    vc->deferred_region_count = 0u;
}

static int v4l2_alloc_probe_region_buf(v4l2_ctx_t *vc, size_t size,
                                       const uint8_t *init_data, size_t init_len,
                                       const volatile sig_atomic_t *abort_flag,
                                       uint64_t *out_iova)
{
    xrisp_abi_buf_req_t req;
    xrisp_abi_buf_cache_t cache;
    size_t alloc_sz;
    uint32_t slot;
    uint8_t *map;
    int rc;

    if (!vc || !out_iova)
        return -EINVAL;
    if (vc->dev_fd < 0 || !vc->isp_powered)
        return -EBADF;
    if (vc->probe_region_id == 0u)
        return -EINVAL;
    if (size == 0u || init_len > size || (init_len > 0u && !init_data))
        return -EINVAL;
    if (vc->probe_buf_count >= XRISP_V4L2_PROBE_BUF_SLOTS)
        return -ENOSPC;
    if (size > (size_t)XRISP_CBM_REGION_64MB_SIZE - 4096u)
        return -EFBIG;

    alloc_sz = (size + 4095u) & ~(size_t)4095u;
    memset(&req, 0, sizeof(req));
    req.desc.fd = -1;
    req.buf_region = vc->probe_region_id;
    req.size = (uint32_t)alloc_sz;
    /* Verified OS4 FwBufMgr::GetFwBuffer @ 0x16c58: HW_RW | USER_RW = 0x24. */
    req.flags = XRISP_BUF_HW_RW | XRISP_BUF_USER_RW;
    rc = v4l2_ctrl_ioctl_abortable(vc->dev_fd, XRISP_IOC_CBM_BUF,
                                   XRISP_CBM_OP_ALLOC_MAP, &req, sizeof(req),
                                   abort_flag);
    if (rc != 0)
        return rc;
    if (vc->dev_fd < 0 || !vc->isp_powered) {
        if (req.desc.fd >= 0 && !v4l2_fd_is_tracked(vc, req.desc.fd))
            close(req.desc.fd);
        return -EBADF;
    }
    if (req.desc.buf_handle == 0u || req.desc.buf_handle == UINT64_MAX
        || req.desc.fd < 0 || req.desc.hwaddr == 0u
        || (req.desc.hwaddr & (uint64_t)(XRISP_FW_BUF_WIRE_ALIGN_BYTES - 1u)) != 0u
        || req.desc.hwaddr > UINT64_MAX - (uint64_t)alloc_sz
        || v4l2_handle_is_tracked(vc, req.desc.buf_handle)
        || v4l2_fd_is_tracked(vc, req.desc.fd)) {
        if (req.desc.fd >= 0 && !v4l2_fd_is_tracked(vc, req.desc.fd))
            close(req.desc.fd);
        if (req.desc.buf_handle != 0u && req.desc.buf_handle != UINT64_MAX
            && !v4l2_handle_is_tracked(vc, req.desc.buf_handle)
            && vc->probe_buf_count < XRISP_V4L2_PROBE_BUF_SLOTS) {
            /*
             * Retain malformed-descriptor handle until v4l2_teardown() frees it
             * after ISP_POWER_DOWN (never issue CBM_OP_RELEASE while R82 is live).
             */
            slot = vc->probe_buf_count;
            vc->probe_handles[slot] = req.desc.buf_handle;
            vc->probe_fds[slot] = -1;
            vc->probe_maps[slot] = NULL;
            vc->probe_sizes[slot] = 0u;
            vc->probe_iovas[slot] = req.desc.hwaddr;
            vc->probe_buf_count++;
        }
        return -EIO;
    }
    (void)fcntl(req.desc.fd, F_SETFD, FD_CLOEXEC);

    slot = vc->probe_buf_count;
    vc->probe_handles[slot] = req.desc.buf_handle;
    vc->probe_fds[slot] = req.desc.fd;
    vc->probe_sizes[slot] = alloc_sz;
    vc->probe_iovas[slot] = req.desc.hwaddr;
    vc->probe_buf_count++;

    map = (uint8_t *)mmap(NULL, alloc_sz, PROT_READ | PROT_WRITE, MAP_SHARED, req.desc.fd, 0);
    if (map == MAP_FAILED)
        return -errno;
    if (vc->dev_fd < 0 || vc->probe_fds[slot] < 0) {
        (void)munmap(map, alloc_sz);
        return -EBADF;
    }
    vc->probe_maps[slot] = map;

    memset(map, 0, alloc_sz);
    if (init_len > 0u)
        memcpy(map, init_data, init_len);
    atomic_thread_fence(memory_order_release);

    memset(&cache, 0, sizeof(cache));
    cache.buf_handle = req.desc.buf_handle;
    cache.is_partial = 0u;
    rc = v4l2_ctrl_ioctl_abortable(vc->dev_fd, XRISP_IOC_CBM_BUF,
                                   XRISP_CBM_OP_CPU_ACCESS_END, &cache, sizeof(cache),
                                   abort_flag);
    if (rc != 0)
        return rc;
    if (vc->dev_fd < 0 || !vc->isp_powered)
        return -EBADF;

    *out_iova = req.desc.hwaddr;
    return 0;
}

static int v4l2_sensor_power_ioctl(v4l2_ctx_t *vc, uint8_t cam_id, bool is_up,
                                   const xrisp_power_seq_t *seq,
                                   const volatile sig_atomic_t *abort_flag)
{
    xrisp_abi_sensor_power_pkt_t pkt;
    uint32_t exact_sz;
    uint32_t i;
    int rc;

    if (!vc || vc->dev_fd < 0 || !seq)
        return -EINVAL;
    if (cam_id >= XRISP_ISP_CAMERA_NUM)
        return -ERANGE;
    rc = xrisp_power_seq_validate(seq);
    if (rc != 0)
        return rc;

    /*
     * Pass exact cmd.size = 16 + count * 16 (<= 320) to stay safely bounded
     * because kernel xrisp_cam_ctrl.c:245 only checks cmd->size <= 320.
     */
    exact_sz = (uint32_t)(sizeof(pkt.hdr)
                          + (size_t)seq->count * sizeof(pkt.settings[0]));
    if (exact_sz < 32u || exact_sz > XRISP_POWER_SET_SIZE_MAX
        || exact_sz != 16u + seq->count * 16u)
        return -EINVAL;

    memset(&pkt, 0, sizeof(pkt));
    pkt.hdr.sensor_id      = cam_id;
    pkt.hdr.count          = (uint8_t)seq->count;
    pkt.hdr.ois_delay      = 0u;
    pkt.hdr.need_parklens  = 0u;
    pkt.hdr.aon_boot_scene = 0u;
    pkt.hdr.is_probe_event = 1u;
    pkt.hdr.power_type     = XRISP_POWER_TYPE_SENSOR;

    for (i = 0u; i < seq->count; ++i) {
        pkt.settings[i].power_seq_type  = (uint8_t)seq->entries[i].seq_type;
        pkt.settings[i].delay_ms        = (uint16_t)seq->entries[i].delay_ms;
        pkt.settings[i].power_seq_value = (uint64_t)seq->entries[i].seq_value;
    }

    /* Power-down NEVER aborts on EINTR; power-up aborts if stop signal arrived. */
    return v4l2_ctrl_ioctl_abortable(vc->dev_fd, XRISP_IOC_CAMERA_CMD,
                                     is_up ? XRISP_CAM_CMD_SENSOR_POWER_UP
                                           : XRISP_CAM_CMD_SENSOR_POWER_DOWN,
                                     &pkt, exact_sz,
                                     is_up ? abort_flag : NULL);
}

static int v4l2_sensor_power_down_if_needed(v4l2_ctx_t *vc, int *out_rc)
{
    int pd_rc = 0;
    bool have_pd;
    uint8_t cam_id;
    xrisp_power_seq_t pd_seq;

    if (out_rc)
        *out_rc = 0;
    if (!vc || !vc->sensor_powered)
        return 0;

    /* Clear BEFORE ioctl so re-entrant exit()/atexit never double-powers down. */
    have_pd = vc->has_powered_down_seq;
    cam_id = vc->powered_cam_id;
    pd_seq = vc->powered_down_seq;
    vc->sensor_powered = false;
    vc->has_powered_down_seq = false;

    if (vc->dev_fd >= 0 && have_pd) {
        pd_rc = v4l2_sensor_power_ioctl(vc, cam_id, false, &pd_seq, NULL);
    } else {
        pd_rc = -EBADF;
    }
    if (pd_rc != 0) {
        if (vc->last_sensor_powerdown_rc == 0)
            vc->last_sensor_powerdown_rc = pd_rc;
        if (vc->last_powerdown_rc == 0)
            vc->last_powerdown_rc = pd_rc;
    }
    if (out_rc)
        *out_rc = pd_rc;
    return pd_rc;
}

static int v4l2_teardown(v4l2_ctx_t *vc)
{
    int first_pd_rc;

    if (!vc)
        return 0;
    first_pd_rc = vc->last_powerdown_rc;
    /*
     * Guard 2: strict hardware teardown ordering:
     *   SENSOR_POWER_DOWN (if still armed) -> munmap -> ISP_POWER_DOWN ->
     *   CBM_RELEASE -> FREE_IOVA_REGION -> close(fd).
     * Guard 4 (kernel fallback on SIGKILL): xrisp_cdm_res_close() force-clears power.
     */
    if (vc->sensor_powered) {
        if (vc->has_powered_down_seq && vc->dev_fd >= 0) {
            int pd_rc = 0;
            int sprc = v4l2_sensor_power_down_if_needed(vc, &pd_rc);
            int eff_rc = (pd_rc != 0) ? pd_rc : sprc;
            if (eff_rc != 0) {
                if (vc->last_sensor_powerdown_rc == 0)
                    vc->last_sensor_powerdown_rc = eff_rc;
                if (first_pd_rc == 0)
                    first_pd_rc = eff_rc;
            }
        } else {
            vc->sensor_powered = false;
            vc->has_powered_down_seq = false;
            if (vc->last_sensor_powerdown_rc == 0)
                vc->last_sensor_powerdown_rc = -EBADF;
            if (first_pd_rc == 0)
                first_pd_rc = -EBADF;
        }
    }
    v4l2_close_edr_fd(vc);
    vc->active_abort_flag = NULL;
    v4l2_unmap_probe_bufs(vc);
    v4l2_unmap_aux_bufs(vc);
    /*
     * Synchronously power down ISP (direct_powerdown=1) BEFORE releasing probe
     * CBM handles and freeing probe IOVA regions so R82 halts completely before
     * any SMMU PTE teardown (preventing media2_smmu event 0x10 and kernel async
     * shutdown kthread races when parklens_wait_cnt is non-zero).
     */
    if (vc->isp_powered && vc->dev_fd >= 0) {
        xrisp_abi_power_down_t pd;
        int isp_pd_rc;
        vc->isp_powered = false;
        vc->isp_power_down_in_flight = true;
        memset(&pd, 0, sizeof(pd));
        pd.direct_powerdown = 1u;
        isp_pd_rc = v4l2_ctrl_ioctl(vc->dev_fd, XRISP_IOC_CAMERA_CMD,
                                    XRISP_CAM_CMD_ISP_POWER_DOWN, &pd, sizeof(pd));
        vc->isp_power_down_in_flight = false;
        if (isp_pd_rc != 0) {
            vc->isp_power_down_failed = true;
            if (vc->last_isp_powerdown_rc == 0)
                vc->last_isp_powerdown_rc = isp_pd_rc;
            if (first_pd_rc == 0)
                first_pd_rc = isp_pd_rc;
        }
    }
    if (first_pd_rc != 0 && vc->last_powerdown_rc == 0)
        vc->last_powerdown_rc = first_pd_rc;
    v4l2_release_probe_region(vc);
    if (vc->wdt_evt_subscribed && vc->dev_fd >= 0) {
        struct v4l2_event_subscription sub;
        vc->wdt_evt_subscribed = false;
        memset(&sub, 0, sizeof(sub));
        sub.type = XRISP_EVT_RING_CAMERA;
        sub.id = XRISP_EVT_ID_ISP_WATCHDOG;
        (void)ioctl(vc->dev_fd, VIDIOC_UNSUBSCRIBE_EVENT, &sub);
    }
    if (vc->evt_subscribed && vc->dev_fd >= 0) {
        struct v4l2_event_subscription sub;
        vc->evt_subscribed = false;
        memset(&sub, 0, sizeof(sub));
        sub.type = XRISP_EVT_RING_CAMERA;
        sub.id = XRISP_EVT_ID_ISP_MSG;
        (void)ioctl(vc->dev_fd, VIDIOC_UNSUBSCRIBE_EVENT, &sub);
    }
    if (vc->shm_registered && vc->dev_fd >= 0) {
        bool isp_down_unsafe = vc->isp_powered || vc->isp_power_down_in_flight
                            || vc->isp_power_down_failed;
        vc->shm_registered = false;
        if (!isp_down_unsafe) {
            xrisp_abi_msg_buf_reg_t reg;
            reg.buf_handle = vc->shm_handle;
            (void)v4l2_ctrl_ioctl(vc->dev_fd, XRISP_IOC_CAMERA_CMD,
                                  XRISP_CAM_CMD_MSG_BUFFER_UNREGISTER, &reg, sizeof(reg));
        }
    }
    if (vc->shm_map && vc->shm_map != MAP_FAILED) {
        uint8_t *smap = vc->shm_map;
        size_t ssz = vc->shm_size;
        vc->shm_map = NULL;
        vc->shm_size = 0u;
        (void)munmap(smap, ssz);
    }
    if (vc->shm_fd >= 0) {
        int sfd = vc->shm_fd;
        vc->shm_fd = -1;
        close(sfd);
    }
    if (vc->shm_handle != 0u) {
        bool isp_down_unsafe = vc->isp_powered || vc->isp_power_down_in_flight
                            || vc->isp_power_down_failed;
        uint64_t sh = vc->shm_handle;
        vc->shm_handle = 0u;
        /*
         * When ISP_POWER_DOWN failed or is still in flight, skip userspace
         * CBM_OP_RELEASE(shm_handle) too:
         *  1. Zero CBM_OP_RELEASE ioctls ever run before completed ISP_POWER_DOWN.
         *  2. Keeping shm_handle in kernel g_cam_buf_mgr.bitmap ensures
         *     xrisp_cbm_buf_need_release() (xrisp_cbm_buf.c:1258-1271, which
         *     scans only buffer bitmap and not bitmap_region) returns true on
         *     close(dev_fd), so xrisp_cdm_res_close() -> cbm_buf_release_all()
         *     also reclaims any empty dynamic IOVA region (2..17).
         */
        if (!isp_down_unsafe && vc->dev_fd >= 0) {
            xrisp_abi_buf_release_t rel;
            rel.buf_handle = sh;
            (void)v4l2_ctrl_ioctl(vc->dev_fd, XRISP_IOC_CBM_BUF,
                                  XRISP_CBM_OP_RELEASE, &rel, sizeof(rel));
        }
    }
    if (vc->dev_fd >= 0) {
        int dfd = vc->dev_fd;
        vc->dev_fd = -1;
        close(dfd);
    }
    return first_pd_rc;
}

static int v4l2_op_send_ppm(void *ctx, const uint8_t *wire, size_t len, uint32_t timeout_ms)
{
    v4l2_ctx_t *vc = (v4l2_ctx_t *)ctx;
    xrisp_abi_msg_send_t msg;

    (void)timeout_ms;
    if (!vc || vc->dev_fd < 0 || !wire)
        return -EINVAL;
    if (len < XRISP_PPM_HDR_SIZE || len >= XRISP_RPMSG_BUF_MAXLEN)
        return -EMSGSIZE;

    memset(&msg, 0, sizeof(msg));
    msg.msg_id = xrisp_get_le64(wire);
    msg.size = (uint32_t)len;
    msg.buffer_ptr = (uint64_t)(uintptr_t)wire;
    return v4l2_ctrl_ioctl_abortable(vc->dev_fd, XRISP_IOC_CAMERA_CMD,
                                     XRISP_CAM_CMD_ISP_MSG_SEND, &msg, sizeof(msg),
                                     vc->active_abort_flag);
}

static int v4l2_op_recv_ppm(void *ctx, uint8_t *wire_buf, size_t cap,
                            size_t *out_len, uint32_t timeout_ms)
{
    v4l2_ctx_t *vc = (v4l2_ctx_t *)ctx;
    uint64_t deadline;

    if (!vc || vc->dev_fd < 0 || !vc->shm_map || !wire_buf || !out_len)
        return -EINVAL;
    if (cap < XRISP_PPM_ISP_WIRE_SIZE)
        return -ENOSPC;

    deadline = compute_deadline_ms(timeout_ms);
    for (uint32_t skips = 0u; skips < XRISP_MAX_UNRELATED_V4L2_EVENTS; ) {
        struct pollfd pfds[2];
        nfds_t nfds = 1u;
        struct v4l2_event ev;
        uint32_t idx;
        xrisp_abi_buf_idx_release_t rel;
        xrisp_abi_msg_bitmap_t bm_snap;
        const uint8_t *slot;
        int prc;
        int rc;

        pfds[0].fd = vc->dev_fd;
        pfds[0].events = POLLPRI;
        pfds[0].revents = 0;
        if (vc->edr_fd >= 0 && vc->edr_pollable) {
            pfds[1].fd = vc->edr_fd;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            nfds = 2u;
        }
        for (;;) {
            int rem = remaining_poll_ms(deadline);
            int wait_ms = (vc->edr_fd >= 0 && !vc->edr_eof && rem > 250) ? 250 : rem;
            if (vc->active_abort_flag && *vc->active_abort_flag != 0)
                return -EINTR;
            if (vc->active_abort_flag && wait_ms > 50)
                wait_ms = 50;
            prc = poll(pfds, nfds, wait_ms);
            if (vc->dev_fd < 0)
                return -EBADF;
            if (prc < 0 && errno == EINTR) {
                if (vc->active_abort_flag && *vc->active_abort_flag != 0)
                    return -EINTR;
                continue;
            }
            if (prc == 0 && vc->active_abort_flag && *vc->active_abort_flag != 0)
                return -EINTR;
            if (prc == 0 && vc->edr_fd >= 0 && !vc->edr_eof && remaining_poll_ms(deadline) > 0) {
                xrisp_abi_edr_event_t eev;
                int erc = read_edr_from_fd(vc->edr_fd, &eev);
                if (vc->dev_fd < 0)
                    return -EBADF;
                if (erc == 0) {
                    vc->last_edr = eev;
                    vc->edr_seen = true;
                    if (is_fatal_edr_type(eev.type))
                        return -EIO;
                } else if (erc != -EAGAIN || !vc->edr_pollable) {
                    vc->edr_pollable = false;
                    vc->edr_eof = true;
                }
                continue;
            }
            if (prc == 0 && vc->active_abort_flag && remaining_poll_ms(deadline) > 0)
                continue;
            break;
        }
        if (prc < 0)
            return -errno;
        if (prc == 0) {
            /* Capture any pending edr_data->head populated without waking wq. */
            if (vc->edr_fd >= 0 && !vc->edr_eof) {
                xrisp_abi_edr_event_t eev;
                if (read_edr_from_fd(vc->edr_fd, &eev) == 0) {
                    vc->last_edr = eev;
                    vc->edr_seen = true;
                    if (is_fatal_edr_type(eev.type))
                        return -EIO;
                }
            }
            return -ETIMEDOUT;
        }
        if (nfds == 2u && (pfds[1].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0) {
            if ((pfds[1].revents & POLLIN) != 0) {
                xrisp_abi_edr_event_t eev;
                int erc = read_edr_from_fd(vc->edr_fd, &eev);
                if (erc == 0) {
                    vc->last_edr = eev;
                    vc->edr_seen = true;
                    if (is_fatal_edr_type(eev.type))
                        return -EIO;
                } else if (erc != -EAGAIN || (pfds[1].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                    /* Stop polling permanently errored/closed EDR fd to avoid -ELOOP spin. */
                    vc->edr_pollable = false;
                    vc->edr_eof = true;
                }
            } else {
                vc->edr_pollable = false;
                vc->edr_eof = true;
            }
            if ((pfds[0].revents & (POLLPRI | POLLERR | POLLNVAL)) == 0) {
                if (remaining_poll_ms(deadline) == 0)
                    return -ETIMEDOUT;
                skips++;
                continue;
            }
        }
        if ((pfds[0].revents & (POLLERR | POLLNVAL)) != 0 && (pfds[0].revents & POLLPRI) == 0)
            return -EIO;

        memset(&ev, 0, sizeof(ev));
        if (ioctl(vc->dev_fd, VIDIOC_DQEVENT, &ev) != 0) {
            if (vc->dev_fd < 0)
                return -EBADF;
            if (errno == EINTR) {
                if (vc->active_abort_flag && *vc->active_abort_flag != 0)
                    return -EINTR;
                continue;
            }
            if (errno == EAGAIN) {
                if (remaining_poll_ms(deadline) == 0)
                    return -ETIMEDOUT;
                skips++;
                continue;
            }
            return -errno;
        }
        if (vc->dev_fd < 0)
            return -EBADF;
        if (ev.type == XRISP_EVT_RING_CAMERA && ev.id == XRISP_EVT_ID_ISP_WATCHDOG) {
            vc->wdt_evt_seen = true;
            if (vc->edr_fd >= 0) {
                xrisp_abi_edr_event_t eev;
                if (read_edr_from_fd(vc->edr_fd, &eev) == 0) {
                    vc->last_edr = eev;
                    vc->edr_seen = true;
                }
            }
            return -EIO;
        }
        if (ev.type != XRISP_EVT_RING_CAMERA || ev.id != XRISP_EVT_ID_ISP_MSG) {
            if (remaining_poll_ms(deadline) == 0)
                return -ETIMEDOUT;
            skips++;
            continue;
        }

        idx = (uint32_t)ev.u.data[0];
        if (idx >= vc->slot_count)
            return -ERANGE;

        if (!vc->shm_map)
            return -EBADF;
        atomic_thread_fence(memory_order_acquire);
        memcpy(&bm_snap, vc->shm_map, sizeof(bm_snap));
        if (!xrisp_msgbuf_slot_is_set(&bm_snap, idx))
            return -EBADMSG;

        slot = vc->shm_map + sizeof(xrisp_abi_msg_bitmap_t)
             + (size_t)idx * XRISP_MSG_BUF_SLOT_SIZE;
        memcpy(wire_buf, slot, XRISP_PPM_ISP_WIRE_SIZE);

        rel.idx = idx;
        rc = v4l2_ctrl_ioctl(vc->dev_fd, XRISP_IOC_CAMERA_CMD,
                             XRISP_CAM_CMD_MSG_BUFFER_IDX_RELEASE, &rel, sizeof(rel));
        if (rc != 0)
            return rc;
        if (vc->dev_fd < 0)
            return -EBADF;

        *out_len = XRISP_PPM_ISP_WIRE_SIZE;
        return 0;
    }
    return -ELOOP;
}

static void v4l2_op_close(void *ctx)
{
    v4l2_ctx_t *vc = (v4l2_ctx_t *)ctx;
    v4l2_teardown(vc);
    free(vc);
}

static const xrisp_cdi_transport_ops_t g_v4l2_ops = {
    .send_ppm      = v4l2_op_send_ppm,
    .recv_ppm      = v4l2_op_recv_ppm,
    .upload_bypass = NULL,
    .fetch_raw     = NULL,
    .close_fn      = v4l2_op_close
};

/* =========================================================================
 * Session helpers & constructors
 * ========================================================================= */

int xrisp_cdi_open_custom(const xrisp_cdi_transport_ops_t *ops,
                          void *user_ctx,
                          uint32_t default_timeout_ms,
                          xrisp_ppm_wire_mode_t wire_mode,
                          xrisp_cdi_session_t **out_sess)
{
    xrisp_cdi_session_t *s;

    if (!ops || !ops->send_ppm || !ops->recv_ppm || !out_sess)
        return -EINVAL;
    if (wire_mode != XRISP_PPM_WIRE_COMPACT && wire_mode != XRISP_PPM_WIRE_FIXED)
        return -EINVAL;

    s = (xrisp_cdi_session_t *)calloc(1u, sizeof(*s));
    if (!s)
        return -ENOMEM;

    {
        pthread_mutexattr_t mattr;
        if (pthread_mutexattr_init(&mattr) != 0) {
            free(s);
            return -ENOMEM;
        }
        if (pthread_mutexattr_settype(&mattr, PTHREAD_MUTEX_RECURSIVE) != 0
            || pthread_mutex_init(&s->lock, &mattr) != 0) {
            (void)pthread_mutexattr_destroy(&mattr);
            free(s);
            return -ENOMEM;
        }
        (void)pthread_mutexattr_destroy(&mattr);
    }

    s->ops = *ops;
    s->tx_ctx = user_ctx;
    s->timeout_ms = (default_timeout_ms != 0u) ? default_timeout_ms : XRISP_DEFAULT_TIMEOUT_MS;
    s->wire_mode = wire_mode;
    s->state = XRISP_STATE_CLOSED;
    s->next_msg_id = 1u;
    s->next_frame_id = 0u;

    *out_sess = s;
    return 0;
}

int xrisp_cdi_open_vdev_fd(int fd, bool take_ownership,
                           uint32_t default_timeout_ms,
                           xrisp_cdi_session_t **out_sess)
{
    vdev_ctx_t *v;
    struct stat st;
    int stype = 0;
    socklen_t slen = (socklen_t)sizeof(stype);
    int rc;

    if (fd < 0 || !out_sess)
        return -EINVAL;
    if (fcntl(fd, F_GETFD) < 0)
        return -EBADF;
    if (fstat(fd, &st) != 0)
        return -errno;
    if (S_ISDIR(st.st_mode))
        return -EISDIR;

    v = (vdev_ctx_t *)calloc(1u, sizeof(*v));
    if (!v)
        return -ENOMEM;

    v->fd = fd;
    v->own_fd = take_ownership;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &slen) == 0) {
        if (stype != SOCK_SEQPACKET && stype != SOCK_STREAM) {
            free(v);
            return -EPROTOTYPE;
        }
        v->is_socket = true;
        v->is_seqpacket = (stype == SOCK_SEQPACKET);
    }

    rc = xrisp_cdi_open_custom(&g_vdev_ops, v, default_timeout_ms,
                               XRISP_PPM_WIRE_FIXED, out_sess);
    if (rc != 0) {
        /* On constructor failure do not close caller fd unless caller failed post-handover. */
        free(v);
        return rc;
    }
    return 0;
}

static int connect_unix_typed(const char *sock_path, int sock_type, uint32_t timeout_ms, int *out_fd)
{
    struct sockaddr_un addr;
    size_t plen = strlen(sock_path);
    int fd;
    int rc;

    if (plen == 0u || plen >= sizeof(addr.sun_path))
        return -ENAMETOOLONG;

    fd = socket(AF_UNIX, sock_type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -errno;

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, plen + 1u);

    for (;;) {
        if (connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) == 0) {
            *out_fd = fd;
            return 0;
        }
        if (errno == EINTR)
            continue;
        break;
    }
    if (errno == EINPROGRESS || errno == EAGAIN) {
        uint64_t deadline = compute_deadline_ms(timeout_ms);
        short rev = 0;
        int so_err = 0;
        socklen_t slen = (socklen_t)sizeof(so_err);
        rc = poll_fd_deadline(fd, POLLOUT, deadline, &rev);
        if (rc != 0) {
            close(fd);
            return rc;
        }
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0) {
            rc = -errno;
            close(fd);
            return rc;
        }
        if (so_err != 0) {
            close(fd);
            return -so_err;
        }
        *out_fd = fd;
        return 0;
    }
    rc = -errno;
    close(fd);
    return rc;
}

int xrisp_cdi_open_unix_socket(const char *sock_path,
                               uint32_t default_timeout_ms,
                               xrisp_cdi_session_t **out_sess)
{
    int fd = -1;
    int rc;

    if (!sock_path || sock_path[0] == '\0' || !out_sess)
        return -EINVAL;

    rc = connect_unix_typed(sock_path, SOCK_SEQPACKET, default_timeout_ms, &fd);
    if (rc == -EPROTOTYPE || rc == -ESOCKTNOSUPPORT)
        rc = connect_unix_typed(sock_path, SOCK_STREAM, default_timeout_ms, &fd);
    if (rc != 0)
        return rc;

    rc = xrisp_cdi_open_vdev_fd(fd, true, default_timeout_ms, out_sess);
    if (rc != 0) {
        close(fd);
        return rc;
    }
    return 0;
}

int xrisp_cdi_open_v4l2(const char *dev_path,
                        uint32_t boot_scene,
                        uint32_t default_timeout_ms,
                        xrisp_cdi_session_t **out_sess)
{
    v4l2_ctx_t *vc;
    xrisp_abi_buf_req_t req;
    xrisp_abi_msg_buf_reg_t reg;
    struct v4l2_event_subscription sub;
    xrisp_abi_power_up_t pu;
    int rc;

    if (!dev_path || dev_path[0] == '\0' || !out_sess)
        return -EINVAL;
    if (boot_scene >= XRISP_BOOT_SCENE_MAX)
        return -EINVAL;

    vc = (v4l2_ctx_t *)calloc(1u, sizeof(*vc));
    if (!vc)
        return -ENOMEM;
    vc->dev_fd = -1;
    vc->shm_fd = -1;
    vc->edr_fd = -1;
    {
        uint32_t i;
        for (i = 0u; i < XRISP_V4L2_PROBE_BUF_SLOTS; ++i)
            vc->probe_fds[i] = -1;
        for (i = 0u; i < XRISP_V4L2_AUX_BUF_MAX; ++i)
            vc->aux_bufs[i].fd = -1;
    }

    struct stat st;
    char dev_base[NAME_MAX + 1];
    int dev_dirfd = -1;

    rc = open_parent_dir_nofollow_v4l2(dev_path, &dev_dirfd, dev_base, sizeof(dev_base));
    if (rc != 0)
        goto fail;
    vc->dev_fd = openat(dev_dirfd, dev_base, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    rc = (vc->dev_fd < 0) ? -errno : 0;
    close(dev_dirfd);
    if (vc->dev_fd < 0)
        goto fail;
    if (fstat(vc->dev_fd, &st) != 0) {
        rc = -errno;
        goto fail;
    }
    if (!S_ISCHR(st.st_mode)) {
        rc = -ENOTTY;
        goto fail;
    }

    rc = v4l2_ctrl_ioctl(vc->dev_fd, XRISP_IOC_INIT, 0u, NULL, 0u);
    if (rc != 0)
        goto fail;

    /*
     * Verified against OS4 librcam_cdi.so RCamPollMsgWorker::Init @ 0x1dd40..0x1dd5c
     * and AllocBuf @ 0x12338..0x12368: buf_region = 0 (never region 1, which defers
     * release in kernel cbm_buf_put), flags = 0x60 (USER_RW | KERNEL_ACCESS).
     */
    memset(&req, 0, sizeof(req));
    req.buf_region = 0u;
    req.size = XRISP_V4L2_MSG_SHM_BYTES;
    req.flags = XRISP_BUF_USER_RW | XRISP_BUF_KERNEL_ACCESS;
    rc = v4l2_ctrl_ioctl(vc->dev_fd, XRISP_IOC_CBM_BUF,
                         XRISP_CBM_OP_ALLOC_MAP, &req, sizeof(req));
    if (rc != 0)
        goto fail;
    if (req.desc.buf_handle != 0u && req.desc.buf_handle != UINT64_MAX)
        vc->shm_handle = req.desc.buf_handle;
    if (req.desc.fd >= 0 && req.desc.fd != vc->dev_fd)
        vc->shm_fd = req.desc.fd;
    vc->shm_size = XRISP_V4L2_MSG_SHM_BYTES;
    if (vc->shm_handle == 0u || vc->shm_fd < 0) {
        rc = -EIO;
        goto fail;
    }
    (void)fcntl(vc->shm_fd, F_SETFD, FD_CLOEXEC);

    rc = xrisp_msgbuf_slot_count(vc->shm_size, &vc->slot_count);
    if (rc != 0)
        goto fail;

    vc->shm_map = (uint8_t *)mmap(NULL, vc->shm_size, PROT_READ, MAP_SHARED, vc->shm_fd, 0);
    if (vc->shm_map == MAP_FAILED) {
        vc->shm_map = NULL;
        rc = -errno;
        goto fail;
    }

    reg.buf_handle = vc->shm_handle;
    rc = v4l2_ctrl_ioctl(vc->dev_fd, XRISP_IOC_CAMERA_CMD,
                         XRISP_CAM_CMD_MSG_BUFFER_REGISTER, &reg, sizeof(reg));
    if (rc != 0)
        goto fail;
    vc->shm_registered = true;

    memset(&sub, 0, sizeof(sub));
    sub.type = XRISP_EVT_RING_CAMERA;
    sub.id = XRISP_EVT_ID_ISP_MSG;
    if (ioctl(vc->dev_fd, VIDIOC_SUBSCRIBE_EVENT, &sub) != 0) {
        rc = -errno;
        goto fail;
    }
    vc->evt_subscribed = true;

    /* Best-effort subscription for watchdog event diagnostics (optional). */
    memset(&sub, 0, sizeof(sub));
    sub.type = XRISP_EVT_RING_CAMERA;
    sub.id = XRISP_EVT_ID_ISP_WATCHDOG;
    if (ioctl(vc->dev_fd, VIDIOC_SUBSCRIBE_EVENT, &sub) == 0)
        vc->wdt_evt_subscribed = true;

    memset(&pu, 0, sizeof(pu));
    pu.scene = boot_scene;
    memset(pu.domain, 1, sizeof(pu.domain));
    rc = v4l2_ctrl_ioctl(vc->dev_fd, XRISP_IOC_CAMERA_CMD,
                         XRISP_CAM_CMD_ISP_POWER_UP, &pu, sizeof(pu));
    if (rc != 0)
        goto fail;
    vc->isp_powered = true;

    rc = xrisp_cdi_open_custom(&g_v4l2_ops, vc, default_timeout_ms,
                               XRISP_PPM_WIRE_FIXED, out_sess);
    if (rc != 0)
        goto fail;
    (*out_sess)->is_v4l2 = true;
    return 0;

fail:
    v4l2_teardown(vc);
    free(vc);
    return rc;
}

/* =========================================================================
 * Internal locked send / wait helpers
 * ========================================================================= */

static bool is_fatal_transport_err(int rc)
{
    return rc == -EPIPE || rc == -ECONNRESET || rc == -EBADF;
}

static int send_ap_msg_locked(xrisp_cdi_session_t *s, const xrisp_ppm_ap_msg_t *msg,
                              uint32_t timeout_ms)
{
    uint8_t wire[XRISP_PPM_AP_WIRE_SIZE];
    size_t wlen = 0u;
    int rc = xrisp_ppm_encode_ap(msg, s->wire_mode, wire, sizeof(wire), &wlen);
    if (rc != 0)
        return rc;
    rc = s->ops.send_ppm(s->tx_ctx, wire, wlen, timeout_ms);
    if (rc == 0)
        s->stats.tx_msgs++;
    return rc;
}

static void record_notify_locked(xrisp_cdi_session_t *s, const xrisp_ppm_isp_msg_t *msg)
{
    xrisp_ppm_shutter_notify_t ntf;
    s->stats.rx_notifies++;
    if (xrisp_ppm_parse_shutter_notify(msg, &ntf) == 0) {
        s->stats.last_shutter_frame_id = ntf.frame_id;
        s->stats.last_shutter_ts_ns = ntf.timestamp_ns;
    }
}

static int recv_isp_msg_locked(xrisp_cdi_session_t *s, xrisp_ppm_isp_msg_t *out_msg,
                               uint32_t timeout_ms)
{
    uint8_t wire[XRISP_PPM_ISP_WIRE_SIZE];
    size_t wlen = 0u;
    int rc = s->ops.recv_ppm(s->tx_ctx, wire, sizeof(wire), &wlen, timeout_ms);
    if (rc != 0) {
        if (rc == -EBADMSG || rc == -EPROTO || rc == -EMSGSIZE)
            s->stats.rx_bad_frames++;
        return rc;
    }
    rc = xrisp_ppm_decode_isp(wire, wlen, out_msg);
    if (rc != 0) {
        s->stats.rx_bad_frames++;
        return rc;
    }
    s->stats.rx_msgs++;
    return 0;
}

static int roundtrip_sync_timeout_locked(xrisp_cdi_session_t *s, const xrisp_ppm_ap_msg_t *req,
                                         uint32_t expected_rsp_op, uint32_t timeout_ms,
                                         xrisp_ppm_isp_msg_t *out_rsp, uint32_t *out_status)
{
    uint32_t eff_ms = (timeout_ms == 0u) ? 1u : timeout_ms;
    uint64_t deadline = compute_deadline_ms(eff_ms);
    uint32_t iter;
    int rc;

    rc = send_ap_msg_locked(s, req, eff_ms);
    if (rc != 0)
        return rc;

    for (iter = 0u; iter < XRISP_MAX_INTERLEAVED_NTF; ++iter) {
        xrisp_ppm_isp_msg_t rsp;
        uint32_t status = 0u;
        uint32_t rem = remaining_u32_ms(deadline);
        if (rem == 0u && iter > 0u)
            return -ETIMEDOUT;

        rc = recv_isp_msg_locked(s, &rsp, (rem == 0u) ? 1u : rem);
        if (rc != 0)
            return rc;

        if (rsp.opcode == XRISP_NTF_FAST_MESSAGE) {
            record_notify_locked(s, &rsp);
            continue;
        }
        if (rsp.msg_id != req->msg_id || rsp.opcode != expected_rsp_op) {
            s->stats.rx_bad_frames++;
            return -EPROTO;
        }
        rc = xrisp_ppm_isp_get_status(&rsp, &status);
        if (rc != 0) {
            s->stats.rx_bad_frames++;
            return rc;
        }
        s->stats.last_isp_status = status;
        if (out_rsp)
            *out_rsp = rsp;
        if (out_status)
            *out_status = status;
        return 0;
    }
    return -ELOOP;
}

static int roundtrip_sync_raw_locked(xrisp_cdi_session_t *s, const xrisp_ppm_ap_msg_t *req,
                                     uint32_t expected_rsp_op, xrisp_ppm_isp_msg_t *out_rsp,
                                     uint32_t *out_status)
{
    return roundtrip_sync_timeout_locked(s, req, expected_rsp_op, s->timeout_ms,
                                         out_rsp, out_status);
}

static int roundtrip_sync_locked(xrisp_cdi_session_t *s, const xrisp_ppm_ap_msg_t *req,
                                 uint32_t expected_rsp_op, xrisp_ppm_isp_msg_t *out_rsp)
{
    uint32_t status = 0u;
    int rc = roundtrip_sync_raw_locked(s, req, expected_rsp_op, out_rsp, &status);
    if (rc != 0)
        return rc;
    if (status != 0u)
        return -EREMOTEIO;
    return 0;
}

static int simple_pipe_cmd_locked(xrisp_cdi_session_t *s, uint32_t ap_op, uint8_t id)
{
    xrisp_ppm_ap_msg_t req;
    uint64_t mid = alloc_msg_id_locked(s);
    int rc = xrisp_ppm_build_pipe_op(mid, ap_op, id, NULL, 0u, &req);
    if (rc != 0)
        return rc;
    return roundtrip_sync_locked(s, &req, xrisp_ppm_expected_rsp_opcode(ap_op), NULL);
}

/* =========================================================================
 * Public lifecycle API
 * ========================================================================= */

xrisp_cdi_state_t xrisp_cdi_get_state(xrisp_cdi_session_t *sess)
{
    xrisp_cdi_state_t st;
    if (!sess)
        return XRISP_STATE_CLOSED;
    pthread_mutex_lock(&sess->lock);
    st = sess->state;
    pthread_mutex_unlock(&sess->lock);
    return st;
}

const char *xrisp_cdi_state_name(xrisp_cdi_state_t state)
{
    switch (state) {
    case XRISP_STATE_CLOSED:       return "CLOSED";
    case XRISP_STATE_PROBED:       return "PROBED";
    case XRISP_STATE_OPENED:       return "OPENED";
    case XRISP_STATE_INITIALIZED:  return "INITIALIZED";
    case XRISP_STATE_PIPE_CREATED: return "PIPE_CREATED";
    case XRISP_STATE_STREAMING:    return "STREAMING";
    case XRISP_STATE_FAULT:        return "FAULT";
    default:                       return "UNKNOWN";
    }
}

int xrisp_cdi_get_stats(xrisp_cdi_session_t *sess, xrisp_cdi_stats_t *out_stats)
{
    if (!sess || !out_stats)
        return -EINVAL;
    pthread_mutex_lock(&sess->lock);
    *out_stats = sess->stats;
    pthread_mutex_unlock(&sess->lock);
    return 0;
}

const char *xrisp_probe_stage_name(xrisp_probe_stage_t stage)
{
    switch (stage) {
    case XRISP_PROBE_STAGE_NONE:              return "NONE";
    case XRISP_PROBE_STAGE_VALIDATE:          return "VALIDATE";
    case XRISP_PROBE_STAGE_TIMESTAMP:         return "GET_TIMESTAMP";
    case XRISP_PROBE_STAGE_ALLOC_REGION:      return "ALLOC_IOVA_REGION";
    case XRISP_PROBE_STAGE_ALLOC_SENSORMOD:   return "ALLOC_SENSORMODULE";
    case XRISP_PROBE_STAGE_SEND_PROBE:        return "SEND_ISP_PROBE";
    case XRISP_PROBE_STAGE_WAIT_RSP:          return "WAIT_ISP_RESPONSE_PROBE";
    case XRISP_PROBE_STAGE_DONE:              return "DONE";
    case XRISP_PROBE_STAGE_SENSOR_POWER_UP:   return "SENSOR_POWER_UP";
    case XRISP_PROBE_STAGE_SENSOR_POWER_DOWN: return "SENSOR_POWER_DOWN";
    case XRISP_PROBE_STAGE_ALLOC_OIS_FW:      return "ALLOC_OIS_FW";
    default:                                  return "UNKNOWN";
    }
}

int xrisp_cdi_v4l2_sensor_power(xrisp_cdi_session_t *sess,
                                uint8_t cam_id,
                                bool is_up,
                                const xrisp_power_seq_t *seq)
{
    v4l2_ctx_t *vc;
    int rc;

    if (!sess || !seq)
        return -EINVAL;
    if (cam_id >= XRISP_ISP_CAMERA_NUM)
        return -ERANGE;
    rc = xrisp_power_seq_validate(seq);
    if (rc != 0)
        return rc;

    bool prev_in_op;
    pthread_mutex_lock(&sess->lock);
    prev_in_op = sess->in_locked_op;
    sess->in_locked_op = true;
    if (!sess->is_v4l2 || !sess->tx_ctx) {
        sess->in_locked_op = prev_in_op;
        pthread_mutex_unlock(&sess->lock);
        return -ENOTSUP;
    }
    vc = (v4l2_ctx_t *)sess->tx_ctx;
    if (vc->dev_fd < 0) {
        sess->in_locked_op = prev_in_op;
        pthread_mutex_unlock(&sess->lock);
        return -EBADF;
    }
    if (is_up) {
        if (vc->sensor_powered) {
            sess->in_locked_op = prev_in_op;
            pthread_mutex_unlock(&sess->lock);
            return -EBUSY;
        }
        rc = v4l2_sensor_power_ioctl(vc, cam_id, true, seq, NULL);
        if (rc == 0 && vc->dev_fd < 0) {
            rc = -EBADF;
        } else if (rc == 0) {
            vc->sensor_powered = true;
            vc->powered_cam_id = cam_id;
            vc->has_powered_down_seq = false;
        }
    } else {
        if (!vc->sensor_powered) {
            sess->in_locked_op = prev_in_op;
            pthread_mutex_unlock(&sess->lock);
            return -EALREADY;
        }
        if (vc->powered_cam_id != cam_id) {
            sess->in_locked_op = prev_in_op;
            pthread_mutex_unlock(&sess->lock);
            return -EINVAL;
        }
        vc->sensor_powered = false;
        vc->has_powered_down_seq = false;
        rc = v4l2_sensor_power_ioctl(vc, cam_id, false, seq, NULL);
        if (rc != 0) {
            if (vc->last_sensor_powerdown_rc == 0)
                vc->last_sensor_powerdown_rc = rc;
            if (vc->last_powerdown_rc == 0)
                vc->last_powerdown_rc = rc;
            if (sess->last_v4l2_sensor_powerdown_rc == 0)
                sess->last_v4l2_sensor_powerdown_rc = rc;
            if (sess->last_v4l2_powerdown_rc == 0)
                sess->last_v4l2_powerdown_rc = rc;
        }
    }
    sess->in_locked_op = prev_in_op;
    pthread_mutex_unlock(&sess->lock);
    return rc;
}

void xrisp_cdi_v4l2_emergency_teardown(xrisp_cdi_session_t *sess)
{
    bool nested;

    if (!sess)
        return;
    /*
     * Recursive mutex + trylock succeeds on the owning thread even when exit()
     * fires inside a locked call while sess->lock is held (preventing
     * self-deadlock), and returns EBUSY if another thread owns sess->lock.
     */
    if (pthread_mutex_trylock(&sess->lock) != 0)
        return;
    nested = sess->in_locked_op;
    sess->in_locked_op = true;
    if (sess->is_v4l2 && sess->tx_ctx) {
        v4l2_ctx_t *vc = (v4l2_ctx_t *)sess->tx_ctx;
        int td_rc = v4l2_teardown(vc);
        if (vc->last_sensor_powerdown_rc != 0 && sess->last_v4l2_sensor_powerdown_rc == 0)
            sess->last_v4l2_sensor_powerdown_rc = vc->last_sensor_powerdown_rc;
        if (vc->last_isp_powerdown_rc != 0 && sess->last_v4l2_isp_powerdown_rc == 0)
            sess->last_v4l2_isp_powerdown_rc = vc->last_isp_powerdown_rc;
        if (td_rc != 0 && sess->last_v4l2_powerdown_rc == 0)
            sess->last_v4l2_powerdown_rc = td_rc;
    }
    if (!nested) {
        if (sess->is_v4l2 && sess->tx_ctx) {
            v4l2_ctx_t *vc = (v4l2_ctx_t *)sess->tx_ctx;
            sess->tx_ctx = NULL;
            sess->ops.close_fn = NULL;
            free(vc);
        } else if (sess->ops.close_fn) {
            void (*cfn)(void *) = sess->ops.close_fn;
            void *ctx = sess->tx_ctx;
            sess->tx_ctx = NULL;
            sess->ops.close_fn = NULL;
            cfn(ctx);
        }
        sess->in_locked_op = false;
        pthread_mutex_unlock(&sess->lock);
        (void)pthread_mutex_destroy(&sess->lock);
        free(sess);
        return;
    }
    sess->in_locked_op = nested;
    pthread_mutex_unlock(&sess->lock);
}

int xrisp_cdi_v4l2_get_timestamp(xrisp_cdi_session_t *sess, uint64_t *out_time_ns)
{
    v4l2_ctx_t *vc;
    xrisp_abi_timestamp_t ts;
    bool prev_in_op;
    int rc;

    if (!sess || !out_time_ns)
        return -EINVAL;
    prev_in_op = sess_lock_op(sess);
    if (!sess->is_v4l2 || !sess->tx_ctx) {
        sess_unlock_op(sess, prev_in_op);
        return -ENOTSUP;
    }
    vc = (v4l2_ctx_t *)sess->tx_ctx;
    if (vc->dev_fd < 0) {
        sess_unlock_op(sess, prev_in_op);
        return -EBADF;
    }
    memset(&ts, 0, sizeof(ts));
    rc = v4l2_ctrl_ioctl(vc->dev_fd, XRISP_IOC_CAMERA_CMD,
                         XRISP_CAM_CMD_GET_TIMESTAMP, &ts, sizeof(ts));
    if (rc == 0 && vc->dev_fd < 0)
        rc = -EBADF;
    sess_unlock_op(sess, prev_in_op);
    if (rc != 0)
        return rc;
    *out_time_ns = ts.time_ns;
    return 0;
}

int xrisp_cdi_read_edr_event(const char *edr_dev_path, xrisp_abi_edr_event_t *out_ev)
{
    int fd;
    int rc;

    if (!edr_dev_path || edr_dev_path[0] == '\0' || !out_ev)
        return -EINVAL;
    fd = open_edr_node_ro(edr_dev_path);
    if (fd < 0)
        return fd;
    rc = read_edr_from_fd(fd, out_ev);
    close(fd);
    return rc;
}

static int fill_fuse_id_opt(const char *src, char dst[XRISP_PPM_PROBE_FUSE_ID_LEN])
{
    size_t len;
    size_t i;

    memset(dst, 0, XRISP_PPM_PROBE_FUSE_ID_LEN);
    if (!src || src[0] == '\0') {
        memcpy(dst, XRISP_PPM_PROBE_DEFAULT_FUSE_ID,
               sizeof(XRISP_PPM_PROBE_DEFAULT_FUSE_ID));
        return 0;
    }
    len = strlen(src);
    if (len >= XRISP_PPM_PROBE_FUSE_ID_LEN)
        return -EINVAL;
    for (i = 0u; i < len; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c < 0x20u || c > 0x7eu)
            return -EINVAL;
    }
    memcpy(dst, src, len);
    return 0;
}

static uint8_t probe_raw_ois_fw_required(const uint8_t *buf, size_t len)
{
    xrisp_sensormodule_hdr_t hdr;
    size_t s3_off;
    uint32_t mode;

    if (!buf || xrisp_sensormodule_parse_hdr(buf, len, &hdr) != 0)
        return 0u;
    s3_off = (size_t)hdr.slot_offsets[XRISP_SMSLOT_OIS];
    if (s3_off == 0u || s3_off > len
        || len - s3_off < (size_t)XRISP_SENSORMOD_S3_OIS_FW_FLAG_OFF + 4u)
        return 0u;
    mode = xrisp_get_le32(buf + s3_off + XRISP_SENSORMOD_S3_OIS_MODE_OFF);
    if (mode == 1u)
        return 0u;
    return (xrisp_get_le32(buf + s3_off + XRISP_SENSORMOD_S3_OIS_FW_FLAG_OFF) != 0u) ? 1u : 0u;
}

static void clear_v4l2_probe_buf_diag(xrisp_cdi_probe_diag_t *d, bool clear_region_id)
{
    if (clear_region_id)
        d->iova_region_id = 0u;
    d->sensor_bin_iova = 0u;
    d->sensor_bin_size = 0u;
    d->eeprom_raw_bytes = 0u;
    d->eeprom_read_wire_bytes = 0u;
    d->eeprom_read_alloc_bytes = 0u;
    d->eeprom_write_wire_bytes = 0u;
    d->eeprom_write_alloc_bytes = 0u;
    d->eeprom_bus_type = 0u;
    d->eeprom_start_addr = 0u;
    d->ois_fw_loaded = 0u;
    d->ois_fw_iova = 0u;
    d->ois_fw_size = 0u;
    d->ois_fw_wire_bytes = 0u;
    d->ois_fw_alloc_bytes = 0u;
}

int xrisp_cdi_probe_ex(xrisp_cdi_session_t *sess,
                       const xrisp_cdi_probe_opts_t *opts,
                       xrisp_cdi_probe_diag_t *out_diag)
{
    xrisp_cdi_probe_diag_t diag;
    xrisp_ppm_probe_cfg_t pcfg;
    xrisp_ppm_ap_msg_t req;
    xrisp_ppm_isp_msg_t rsp;
    xrisp_sensormodule_meta_t sm_meta;
    xrisp_power_seq_t pu_seq;
    xrisp_power_seq_t pd_seq;
    uint8_t *clean_buf = NULL;
    uint8_t *sm_copy = NULL;
    const uint8_t *active_sm = NULL;
    size_t active_sm_len = 0u;
    size_t clean_len = 0u;
    uint32_t ois_wire_sz = 0u;
    uint32_t ois_alloc_sz = 0u;
    bool have_sm_meta = false;
    bool prev_in_op = false;
    uint64_t t_start = mono_now_ms();
    uint32_t probe_status = 0u;
    int rc = 0;

    memset(&diag, 0, sizeof(diag));
    memset(&sm_meta, 0, sizeof(sm_meta));
    memset(&pu_seq, 0, sizeof(pu_seq));
    memset(&pd_seq, 0, sizeof(pd_seq));
    diag.stage = XRISP_PROBE_STAGE_VALIDATE;

    if (!sess || !opts) {
        rc = -EINVAL;
        goto out_unlocked;
    }
    diag.cam_id = opts->cam_id;
    diag.cis_only = opts->cis_only ? 1u : 0u;
    if (opts->cam_id >= XRISP_ISP_CAMERA_NUM) {
        rc = -ERANGE;
        goto out_unlocked;
    }
    if ((opts->sensormodule_buf != NULL) != (opts->sensormodule_len > 0u)) {
        rc = -EINVAL;
        goto out_unlocked;
    }
    if ((opts->ois_fw_buf != NULL) != (opts->ois_fw_len > 0u)) {
        rc = -EINVAL;
        goto out_unlocked;
    }
    if (opts->ois_fw_len > XRISP_OIS_FW_MAX_BYTES) {
        rc = -EFBIG;
        goto out_unlocked;
    }
    if (opts->ois_fw_buf != NULL && opts->sensormodule_buf == NULL) {
        rc = -EINVAL;
        goto out_unlocked;
    }
    if (opts->cis_only != 0u && opts->sensormodule_buf == NULL) {
        rc = -EINVAL;
        goto out_unlocked;
    }
    if (opts->cis_only != 0u && opts->ois_fw_buf != NULL) {
        rc = -EINVAL;
        goto out_unlocked;
    }
    if (opts->power_sensor != 0u && opts->sensormodule_buf == NULL) {
        rc = -EINVAL;
        goto out_unlocked;
    }
    if (opts->cam3_bob2_mldo6 != 0u) {
        if (opts->power_sensor == 0u || opts->sensormodule_buf == NULL || opts->cam_id != 3u) {
            rc = -EINVAL;
            goto out_unlocked;
        }
    }
    if (opts->sensormodule_buf != NULL) {
        if (opts->sensormodule_len > (size_t)XRISP_CBM_REGION_64MB_SIZE - 4096u) {
            rc = -EFBIG;
            goto out_unlocked;
        }
        if (opts->cis_only != 0u) {
            diag.raw_ois_fw_required =
                probe_raw_ois_fw_required(opts->sensormodule_buf, opts->sensormodule_len);
            /* Mutate a private RAM copy only; never modify caller's input buffer or disk file. */
            sm_copy = (uint8_t *)malloc(opts->sensormodule_len);
            if (!sm_copy) {
                rc = -ENOMEM;
                goto out_unlocked;
            }
            memcpy(sm_copy, opts->sensormodule_buf, opts->sensormodule_len);
            rc = xrisp_sensormodule_apply_cis_only(sm_copy, opts->sensormodule_len);
            if (rc != 0)
                goto out_unlocked;
            active_sm = sm_copy;
            active_sm_len = opts->sensormodule_len;
        } else {
            active_sm = opts->sensormodule_buf;
            active_sm_len = opts->sensormodule_len;
        }

        rc = xrisp_sensormodule_validate_probe_buf(active_sm, active_sm_len);
        if (rc != 0)
            goto out_unlocked;

        rc = xrisp_sensormodule_parse_meta(active_sm, active_sm_len, &sm_meta);
        if (rc != 0)
            goto out_unlocked;
        have_sm_meta = true;
        diag.expected_chip_id = sm_meta.expected_chip_id;
        diag.chip_id_reg = sm_meta.chip_id_reg;
        diag.i2c_addr_7bit = sm_meta.i2c_addr_7bit;
        diag.ois_fw_required = sm_meta.ois_fw_required;
        if (opts->cis_only == 0u)
            diag.raw_ois_fw_required = sm_meta.ois_fw_required;

        /* Guard against powering or probing the wrong camera module (slot[5] + 0x0c). */
        if (sm_meta.cam_id != (uint32_t)opts->cam_id) {
            rc = -EINVAL;
            goto out_unlocked;
        }

        if (opts->power_sensor != 0u) {
            rc = xrisp_sensormodule_parse_power_seqs(active_sm, active_sm_len, opts->cam_id,
                                                     &pu_seq, &pd_seq);
            if (rc != 0)
                goto out_unlocked;
            if (opts->cam3_bob2_mldo6 != 0u) {
                rc = xrisp_power_seq_apply_cam3_bob2(opts->cam_id,
                                                     opts->sensormodule_buf,
                                                     opts->sensormodule_len,
                                                     &pu_seq, &pd_seq);
                if (rc != 0)
                    goto out_unlocked;
                diag.cam3_bob2_applied = 1u;
            }
            diag.power_up_steps = pu_seq.count;
            diag.power_down_steps = pd_seq.count;
            diag.power_up_total_delay_ms = pu_seq.total_delay_ms;
            diag.power_down_total_delay_ms = pd_seq.total_delay_ms;
            diag.power_up_ioctl_bytes = pu_seq.ioctl_bytes;
            diag.power_down_ioctl_bytes = pd_seq.ioctl_bytes;
        }

        /* Fail-Closed sem1217s OIS FW gate when not in --cis-only mode. */
        if (opts->cis_only == 0u && sm_meta.ois_fw_required != 0u && opts->ois_fw_buf == NULL) {
            rc = -ENOENT;
            goto out_unlocked;
        }
        if (opts->ois_fw_buf != NULL && opts->ois_fw_len > 0u) {
            rc = xrisp_ois_fw_calc_sizes(opts->ois_fw_len, &sm_meta, &ois_wire_sz, &ois_alloc_sz);
            if (rc != 0)
                goto out_unlocked;
        }

        /* Ensure combined page-aligned buffers fit inside the 46 MiB dynamic MPU region. */
        rc = xrisp_sensormodule_probe_region_bytes(active_sm_len, &sm_meta, opts->ois_fw_len, NULL);
        if (rc != 0)
            goto out_unlocked;
    }
    memset(&pcfg, 0, sizeof(pcfg));
    pcfg.cam_id = opts->cam_id;
    rc = fill_fuse_id_opt(opts->fuse_id, pcfg.fuse_id);
    if (rc != 0)
        goto out_unlocked;

    pthread_mutex_lock(&sess->lock);
    prev_in_op = sess->in_locked_op;
    sess->in_locked_op = true;
    if (sess->state != XRISP_STATE_CLOSED && sess->state != XRISP_STATE_PROBED) {
        rc = -EBUSY;
        goto out_locked;
    }
    if (opts->power_sensor != 0u) {
        if (!sess->is_v4l2) {
            rc = -ENOTSUP;
            goto out_locked;
        }
        /* Hard timeout cap <= 5000 ms to protect VCM/OIS voice coils from thermal load. */
        if (sess->timeout_ms == 0u || sess->timeout_ms > XRISP_SENSOR_POWER_MAX_TIMEOUT_MS) {
            rc = -EINVAL;
            goto out_locked;
        }
    }

    if (sess->is_v4l2) {
        v4l2_ctx_t *vc = (v4l2_ctx_t *)sess->tx_ctx;
        xrisp_abi_timestamp_t ts;
        xrisp_abi_buf_region_t reg;
        const uint8_t *sm_data;
        size_t sm_size;
        int rt_rc = 0;
        int pd_fail_rc = 0;

        if (!vc || vc->dev_fd < 0 || !vc->isp_powered) {
            rc = -EBADF;
            goto out_locked;
        }
        if (opts->power_sensor != 0u && vc->sensor_powered) {
            rc = -EBUSY;
            goto out_locked;
        }
        if (opts->abort_flag && *opts->abort_flag != 0) {
            diag.interrupted = 1u;
            rc = -EINTR;
            goto out_locked;
        }

        /* Step 6->7 clock/time-sync sanity check (non-zero monotonic kernel ts). */
        diag.stage = XRISP_PROBE_STAGE_TIMESTAMP;
        memset(&ts, 0, sizeof(ts));
        rc = v4l2_ctrl_ioctl_abortable(vc->dev_fd, XRISP_IOC_CAMERA_CMD,
                                       XRISP_CAM_CMD_GET_TIMESTAMP, &ts, sizeof(ts),
                                       opts->abort_flag);
        if (rc != 0) {
            if (rc == -EINTR)
                diag.interrupted = 1u;
            goto out_locked;
        }
        if (vc->dev_fd < 0 || !vc->isp_powered) {
            rc = -EBADF;
            goto out_locked;
        }
        diag.isp_ts_ns = ts.time_ns;
        if (opts->abort_flag && *opts->abort_flag != 0) {
            diag.interrupted = 1u;
            rc = -EINTR;
            goto out_locked;
        }

        /*
         * Defer any previous probe MPU region until v4l2_teardown() completes
         * ISP_POWER_DOWN (never free a region while R82 is powered).
         */
        diag.stage = XRISP_PROBE_STAGE_ALLOC_REGION;
        if (v4l2_has_active_probe_state(vc)) {
            rc = v4l2_defer_active_probe_region(vc);
            if (rc != 0)
                goto out_locked;
        }

        memset(&reg, 0, sizeof(reg));
        reg.region_type = XRISP_REGION_TYPE_64MB;
        rc = v4l2_ctrl_ioctl_abortable(vc->dev_fd, XRISP_IOC_CBM_BUF,
                                       XRISP_CBM_OP_ALLOC_IOVA_REGION, &reg, sizeof(reg),
                                       opts->abort_flag);
        if (rc != 0) {
            if (rc == -EINTR)
                diag.interrupted = 1u;
            goto out_locked;
        }
        if (vc->dev_fd < 0 || !vc->isp_powered) {
            rc = -EBADF;
            goto out_locked;
        }
        /* Region 0 is unregioned; region 1 is kernel-reserved static SMMU region. */
        if (reg.region < 2u || reg.region >= XRISP_CBM_SHM_REGION_NUM
            || v4l2_probe_region_is_tracked(vc, reg.region)) {
            rc = -EIO;
            goto out_locked;
        }
        vc->probe_region_id = reg.region;
        diag.iova_region_id = reg.region;
        if (opts->abort_flag && *opts->abort_flag != 0) {
            diag.interrupted = 1u;
            rc = -EINTR;
            goto out_locked;
        }

        diag.stage = XRISP_PROBE_STAGE_ALLOC_SENSORMOD;
        if (active_sm != NULL) {
            sm_data = active_sm;
            sm_size = active_sm_len;
            diag.used_cleanroom_sensormodule = 0u;
        } else {
            clean_buf = (uint8_t *)malloc(XRISP_SENSORMOD_CLEANROOM_SIZE);
            if (!clean_buf) {
                rc = -ENOMEM;
                v4l2_unmap_probe_bufs(vc);
                diag.iova_region_id = 0u;
                goto out_locked;
            }
            rc = xrisp_sensormodule_build_cleanroom_probe(opts->cam_id, clean_buf,
                                                          XRISP_SENSORMOD_CLEANROOM_SIZE,
                                                          &clean_len);
            if (rc != 0) {
                v4l2_unmap_probe_bufs(vc);
                diag.iova_region_id = 0u;
                goto out_locked;
            }
            if (xrisp_sensormodule_parse_meta(clean_buf, clean_len, &sm_meta) == 0) {
                have_sm_meta = true;
                diag.expected_chip_id = sm_meta.expected_chip_id;
                diag.chip_id_reg = sm_meta.chip_id_reg;
                diag.i2c_addr_7bit = sm_meta.i2c_addr_7bit;
            }
            sm_data = clean_buf;
            sm_size = clean_len;
            diag.used_cleanroom_sensormodule = 1u;
        }

        rc = v4l2_alloc_probe_region_buf(vc, sm_size, sm_data, sm_size,
                                         opts->abort_flag, &pcfg.sensor_bin_addr);
        if (rc != 0) {
            if (rc == -EINTR)
                diag.interrupted = 1u;
            v4l2_unmap_probe_bufs(vc);
            diag.iova_region_id = 0u;
            goto out_locked;
        }
        pcfg.sensor_bin_size = (uint32_t)sm_size;
        diag.sensor_bin_iova = pcfg.sensor_bin_addr;
        diag.sensor_bin_size = pcfg.sensor_bin_size;
        if (opts->abort_flag && *opts->abort_flag != 0) {
            diag.interrupted = 1u;
            v4l2_unmap_probe_bufs(vc);
            rc = -EINTR;
            goto out_locked;
        }

        /*
         * If EEPROM (slot[1]) is enabled in the active sensormodule (cleared under
         * --cis-only), separate OS4 GetFwBuffer 64B-aligned wire sizes (+0x47 / +0x3b)
         * from 4096B page-aligned zero-padded CBM DMA/SMMU backing allocations:
         *   - wire read:  align64(s1+0x1e0) (< 0x10000 on DW I3C; start+wire <= 0x10000)
         *   - alloc read: align4096(wire_read) (16384 for cam 0/1/2, 8192 for cam 3)
         *   - wire write: 0x1c440 (115,776 B = align64(0x1c418))
         *   - alloc write: 0x20000 (131,072 B, covers isp_firmware @ 0x8008122c memset)
         * All probe handles are strictly released only after ISP_POWER_DOWN.
         */
        if (have_sm_meta && sm_meta.has_eeprom != 0u) {
            uint32_t ee_read_wire = sm_meta.eeprom_read_wire_bytes;
            uint32_t ee_read_alloc = sm_meta.eeprom_read_alloc_bytes;
            uint32_t ee_write_wire = sm_meta.eeprom_write_wire_bytes;
            uint32_t ee_write_alloc = XRISP_V4L2_EEPROM_WRITE_SCRATCH;
            rc = xrisp_eeprom_validate_read_wire(ee_read_wire, ee_read_alloc,
                                                 sm_meta.eeprom_bus_type,
                                                 sm_meta.eeprom_start_addr, 0u);
            if (rc != 0 || ee_write_wire < XRISP_EEPROM_WRITE_WIRE_BYTES
                || (ee_write_wire & (XRISP_FW_BUF_WIRE_ALIGN_BYTES - 1u)) != 0u
                || ee_write_alloc < ee_write_wire) {
                v4l2_unmap_probe_bufs(vc);
                diag.iova_region_id = 0u;
                diag.sensor_bin_iova = 0u;
                diag.sensor_bin_size = 0u;
                rc = (rc != 0) ? rc : -EINVAL;
                goto out_locked;
            }
            rc = v4l2_alloc_probe_region_buf(vc, ee_read_alloc, NULL, 0u,
                                             opts->abort_flag, &pcfg.eeprom_read_addr);
            if (rc != 0) {
                if (rc == -EINTR)
                    diag.interrupted = 1u;
                v4l2_unmap_probe_bufs(vc);
                diag.iova_region_id = 0u;
                diag.sensor_bin_iova = 0u;
                diag.sensor_bin_size = 0u;
                goto out_locked;
            }
            pcfg.eeprom_read_size = ee_read_wire;
            diag.eeprom_raw_bytes = sm_meta.eeprom_raw_bytes;
            diag.eeprom_read_wire_bytes = ee_read_wire;
            diag.eeprom_read_alloc_bytes = ee_read_alloc;
            diag.eeprom_bus_type = sm_meta.eeprom_bus_type;
            diag.eeprom_start_addr = sm_meta.eeprom_start_addr;
            if (opts->abort_flag && *opts->abort_flag != 0) {
                diag.interrupted = 1u;
                v4l2_unmap_probe_bufs(vc);
                clear_v4l2_probe_buf_diag(&diag, false);
                rc = -EINTR;
                goto out_locked;
            }

            rc = v4l2_alloc_probe_region_buf(vc, ee_write_alloc, NULL, 0u,
                                             opts->abort_flag, &pcfg.eeprom_write_addr);
            if (rc != 0) {
                if (rc == -EINTR)
                    diag.interrupted = 1u;
                v4l2_unmap_probe_bufs(vc);
                clear_v4l2_probe_buf_diag(&diag, true);
                goto out_locked;
            }
            pcfg.eeprom_write_size = ee_write_wire;
            diag.eeprom_write_wire_bytes = ee_write_wire;
            diag.eeprom_write_alloc_bytes = ee_write_alloc;
            if (opts->abort_flag && *opts->abort_flag != 0) {
                diag.interrupted = 1u;
                v4l2_unmap_probe_bufs(vc);
                clear_v4l2_probe_buf_diag(&diag, false);
                rc = -EINTR;
                goto out_locked;
            }
        }

        /* Map optional OIS firmware into the same dynamic MPU region (4K zero-padded). */
        if (opts->ois_fw_buf != NULL && opts->ois_fw_len > 0u) {
            diag.stage = XRISP_PROBE_STAGE_ALLOC_OIS_FW;
            rc = v4l2_alloc_probe_region_buf(vc, ois_alloc_sz,
                                             opts->ois_fw_buf, opts->ois_fw_len,
                                             opts->abort_flag, &pcfg.ois_fw_addr);
            if (rc != 0) {
                if (rc == -EINTR)
                    diag.interrupted = 1u;
                v4l2_unmap_probe_bufs(vc);
                clear_v4l2_probe_buf_diag(&diag, true);
                goto out_locked;
            }
            pcfg.ois_fw_size = ois_wire_sz;
            diag.ois_fw_loaded = 1u;
            diag.ois_fw_iova = pcfg.ois_fw_addr;
            diag.ois_fw_size = (uint32_t)opts->ois_fw_len;
            diag.ois_fw_wire_bytes = ois_wire_sz;
            diag.ois_fw_alloc_bytes = ois_alloc_sz;
            if (opts->abort_flag && *opts->abort_flag != 0) {
                diag.interrupted = 1u;
                v4l2_unmap_probe_bufs(vc);
                clear_v4l2_probe_buf_diag(&diag, false);
                rc = -EINTR;
                goto out_locked;
            }
        }

        vc->edr_seen = false;
        vc->wdt_evt_seen = false;
        memset(&vc->last_edr, 0, sizeof(vc->last_edr));
        v4l2_close_edr_fd(vc);
        if (opts->enable_edr_diag != 0u) {
            const char *epath = (opts->edr_dev_path && opts->edr_dev_path[0] != '\0')
                                    ? opts->edr_dev_path
                                    : XRISP_EDR_DEV_PATH;
            int efd = open_edr_node_ro(epath);
            if (vc->dev_fd < 0 || !vc->isp_powered) {
                if (efd >= 0)
                    close(efd);
                v4l2_unmap_probe_bufs(vc);
                rc = -EBADF;
                goto out_locked;
            }
            if (efd >= 0) {
                struct stat est;
                if (fstat(efd, &est) == 0) {
                    if (S_ISCHR(est.st_mode)) {
                        /* Drain any stale pre-probe event on /dev/edr_device (bounded). */
                        xrisp_abi_edr_event_t stale;
                        unsigned drain;
                        for (drain = 0u; drain < 16u; ++drain) {
                            if (read_edr_from_fd(efd, &stale) != 0)
                                break;
                        }
                        vc->edr_pollable = true;
                    } else if (S_ISFIFO(est.st_mode)) {
                        vc->edr_pollable = true;
                    } else {
                        /* Regular files are always POLLIN-ready; never add to poll(). */
                        vc->edr_pollable = false;
                    }
                }
                if (vc->dev_fd < 0 || !vc->isp_powered) {
                    close(efd);
                    v4l2_unmap_probe_bufs(vc);
                    rc = -EBADF;
                    goto out_locked;
                }
                vc->edr_fd = efd;
            }
        }

        diag.stage = XRISP_PROBE_STAGE_SEND_PROBE;
        if (have_sm_meta && sm_meta.has_eeprom != 0u) {
            rc = xrisp_ppm_build_probe_ex(alloc_msg_id_locked(sess), &pcfg,
                                          sm_meta.eeprom_bus_type,
                                          sm_meta.eeprom_start_addr, &req);
        } else {
            rc = xrisp_ppm_build_probe(alloc_msg_id_locked(sess), &pcfg, &req);
        }
        diag.used_99b_os4_payload = 1u;
        if (rc != 0) {
            v4l2_close_edr_fd(vc);
            v4l2_unmap_probe_bufs(vc);
            clear_v4l2_probe_buf_diag(&diag, false);
            goto out_locked;
        }

        /* Abort before energizing hardware rails if a stop signal already arrived. */
        if (opts->abort_flag && *opts->abort_flag != 0) {
            diag.interrupted = 1u;
            v4l2_close_edr_fd(vc);
            v4l2_unmap_probe_bufs(vc);
            rc = -EINTR;
            goto out_locked;
        }

        /* Minimize live power window: power sensor UP only after all buffers are mapped. */
        if (opts->power_sensor != 0u) {
            int pu_rc;
            diag.stage = XRISP_PROBE_STAGE_SENSOR_POWER_UP;
            pu_rc = v4l2_sensor_power_ioctl(vc, opts->cam_id, true, &pu_seq, opts->abort_flag);
            diag.power_up_rc = pu_rc;
            if (pu_rc != 0) {
                if (pu_rc == -EINTR)
                    diag.interrupted = 1u;
                v4l2_close_edr_fd(vc);
                v4l2_unmap_probe_bufs(vc);
                rc = pu_rc;
                goto out_locked;
            }
            if (vc->dev_fd < 0 || !vc->isp_powered) {
                v4l2_close_edr_fd(vc);
                v4l2_unmap_probe_bufs(vc);
                rc = -EBADF;
                goto out_locked;
            }
            vc->sensor_powered = true;
            vc->powered_cam_id = opts->cam_id;
            vc->powered_down_seq = pd_seq;
            vc->has_powered_down_seq = true;
            diag.sensor_powered = 1u;
        }

        diag.stage = XRISP_PROBE_STAGE_WAIT_RSP;
        memset(&rsp, 0, sizeof(rsp));
        if (opts->abort_flag && *opts->abort_flag != 0) {
            rt_rc = -EINTR;
            diag.interrupted = 1u;
        } else {
            vc->active_abort_flag = opts->abort_flag;
            rt_rc = roundtrip_sync_raw_locked(sess, &req, XRISP_RSP_PROBE, &rsp, &probe_status);
            vc->active_abort_flag = NULL;
            if (rt_rc == -EINTR)
                diag.interrupted = 1u;
        }

        /*
         * Guard 1 (finally path): ALWAYS power sensor DOWN immediately after
         * ISP_PROBE finishes regardless of success, failure, timeout, or signal.
         */
        if (opts->power_sensor != 0u && vc->sensor_powered) {
            int pd_rc = 0;
            (void)v4l2_sensor_power_down_if_needed(vc, &pd_rc);
            diag.sensor_power_down_sent = 1u;
            diag.power_down_rc = pd_rc;
            if (rt_rc == 0 && pd_rc != 0)
                pd_fail_rc = pd_rc;
        }

        if (vc->edr_seen) {
            diag.edr_captured = 1u;
            diag.edr_event = vc->last_edr;
            diag.edr_modid = xrisp_edr_type_to_modid(vc->last_edr.type, vc->last_edr.sub_type);
        }
        diag.wdt_event_received = vc->wdt_evt_seen ? 1u : 0u;
        v4l2_close_edr_fd(vc);

        /*
         * Always unmap CPU-side mappings and close dma-buf fds immediately
         * (kernel cbm_buf retains its own dma_buf reference and SMMU PTEs),
         * and defer CBM_OP_RELEASE + FREE_IOVA_REGION to v4l2_teardown() after
         * synchronous ISP_POWER_DOWN so dirty R82 D-cache lines never fault.
         */
        v4l2_unmap_probe_bufs(vc);
        if (rt_rc == 0) {
            if (pd_fail_rc != 0) {
                diag.rsp_received = 1u;
                diag.rsp_opcode = rsp.opcode;
                diag.probe_result_mask = probe_status;
                diag.sensor_detected = (probe_status == XRISP_PROBE_RES_OK) ? 1u : 0u;
                diag.stage = XRISP_PROBE_STAGE_SENSOR_POWER_DOWN;
                rc = pd_fail_rc;
                goto out_locked;
            }
            rc = 0;
        } else {
            rc = rt_rc;
            goto out_locked;
        }
    } else {
        /* Non-V4L2 transport (virtual device / custom mock): 99B OS4 mode if IOVA, SM, or fuse_id supplied. */
        if (opts->explicit_sensor_bin_iova != 0u || active_sm != NULL
            || (opts->fuse_id != NULL && opts->fuse_id[0] != '\0')) {
            pcfg.sensor_bin_addr = (opts->explicit_sensor_bin_iova != 0u)
                                       ? opts->explicit_sensor_bin_iova
                                       : (uint64_t)XRISP_CBM_SHM_IOVA_BASE;
            if (active_sm != NULL) {
                uint64_t aligned_sm = ((uint64_t)active_sm_len + 4095ULL) & ~4095ULL;
                uint64_t next_iova = 0u;
                pcfg.sensor_bin_size = (uint32_t)active_sm_len;
                diag.used_cleanroom_sensormodule = 0u;
                if ((have_sm_meta && sm_meta.has_eeprom != 0u)
                    || (opts->ois_fw_buf != NULL && opts->ois_fw_len > 0u)) {
                    if (pcfg.sensor_bin_addr > UINT64_MAX - aligned_sm) {
                        rc = -EINVAL;
                        goto out_locked;
                    }
                    next_iova = pcfg.sensor_bin_addr + aligned_sm;
                }
                if (have_sm_meta && sm_meta.has_eeprom != 0u) {
                    uint32_t ee_rd_wire = sm_meta.eeprom_read_wire_bytes;
                    uint32_t ee_rd_alloc = sm_meta.eeprom_read_alloc_bytes;
                    uint32_t ee_wr_wire = sm_meta.eeprom_write_wire_bytes;
                    uint32_t ee_wr_alloc = sm_meta.eeprom_write_alloc_bytes;
                    rc = xrisp_eeprom_validate_read_wire(ee_rd_wire, ee_rd_alloc,
                                                         sm_meta.eeprom_bus_type,
                                                         sm_meta.eeprom_start_addr, 0u);
                    if (rc != 0)
                        goto out_locked;
                    if (next_iova > UINT64_MAX - (uint64_t)ee_rd_alloc) {
                        rc = -EINVAL;
                        goto out_locked;
                    }
                    pcfg.eeprom_read_addr = next_iova;
                    pcfg.eeprom_read_size = ee_rd_wire;
                    next_iova += (uint64_t)ee_rd_alloc;
                    if (next_iova > UINT64_MAX - (uint64_t)ee_wr_alloc) {
                        rc = -EINVAL;
                        goto out_locked;
                    }
                    pcfg.eeprom_write_addr = next_iova;
                    pcfg.eeprom_write_size = ee_wr_wire;
                    next_iova += (uint64_t)ee_wr_alloc;
                }
                if (opts->ois_fw_buf != NULL && opts->ois_fw_len > 0u) {
                    if (next_iova > UINT64_MAX - (uint64_t)ois_alloc_sz) {
                        rc = -EINVAL;
                        goto out_locked;
                    }
                    pcfg.ois_fw_addr = next_iova;
                    pcfg.ois_fw_size = ois_wire_sz;
                }
            } else {
                pcfg.sensor_bin_size = (opts->explicit_sensor_bin_size >= XRISP_SENSORMOD_HDR_SIZE)
                                           ? opts->explicit_sensor_bin_size
                                           : XRISP_SENSORMOD_CLEANROOM_SIZE;
                diag.used_cleanroom_sensormodule = 1u;
            }
            diag.stage = XRISP_PROBE_STAGE_SEND_PROBE;
            if (have_sm_meta && sm_meta.has_eeprom != 0u) {
                rc = xrisp_ppm_build_probe_ex(alloc_msg_id_locked(sess), &pcfg,
                                              sm_meta.eeprom_bus_type,
                                              sm_meta.eeprom_start_addr, &req);
            } else {
                rc = xrisp_ppm_build_probe(alloc_msg_id_locked(sess), &pcfg, &req);
            }
            diag.used_99b_os4_payload = 1u;
            if (rc == 0) {
                diag.sensor_bin_iova = pcfg.sensor_bin_addr;
                diag.sensor_bin_size = pcfg.sensor_bin_size;
                if (active_sm != NULL && have_sm_meta && sm_meta.has_eeprom != 0u) {
                    diag.eeprom_raw_bytes = sm_meta.eeprom_raw_bytes;
                    diag.eeprom_read_wire_bytes = sm_meta.eeprom_read_wire_bytes;
                    diag.eeprom_read_alloc_bytes = sm_meta.eeprom_read_alloc_bytes;
                    diag.eeprom_write_wire_bytes = sm_meta.eeprom_write_wire_bytes;
                    diag.eeprom_write_alloc_bytes = sm_meta.eeprom_write_alloc_bytes;
                    diag.eeprom_bus_type = sm_meta.eeprom_bus_type;
                    diag.eeprom_start_addr = sm_meta.eeprom_start_addr;
                }
                if (active_sm != NULL && opts->ois_fw_buf != NULL && opts->ois_fw_len > 0u) {
                    diag.ois_fw_loaded = 1u;
                    diag.ois_fw_iova = pcfg.ois_fw_addr;
                    diag.ois_fw_size = (uint32_t)opts->ois_fw_len;
                    diag.ois_fw_wire_bytes = ois_wire_sz;
                    diag.ois_fw_alloc_bytes = ois_alloc_sz;
                }
            }
        } else {
            diag.stage = XRISP_PROBE_STAGE_SEND_PROBE;
            rc = xrisp_ppm_build_pipe_op(alloc_msg_id_locked(sess), XRISP_OP_PROBE,
                                         opts->cam_id, NULL, 0u, &req);
            diag.used_99b_os4_payload = 0u;
        }
        if (rc != 0)
            goto out_locked;

        diag.stage = XRISP_PROBE_STAGE_WAIT_RSP;
        memset(&rsp, 0, sizeof(rsp));
        rc = roundtrip_sync_raw_locked(sess, &req, XRISP_RSP_PROBE, &rsp, &probe_status);
        if (rc != 0) {
            if (opts->enable_edr_diag != 0u && opts->edr_dev_path && opts->edr_dev_path[0] != '\0') {
                xrisp_abi_edr_event_t eev;
                if (xrisp_cdi_read_edr_event(opts->edr_dev_path, &eev) == 0) {
                    diag.edr_captured = 1u;
                    diag.edr_event = eev;
                    diag.edr_modid = xrisp_edr_type_to_modid(eev.type, eev.sub_type);
                }
            }
            goto out_locked;
        }
    }

    diag.rsp_received = 1u;
    diag.rsp_opcode = rsp.opcode;
    diag.probe_result_mask = probe_status;
    if (probe_status == XRISP_PROBE_RES_OK) {
        diag.sensor_detected = 1u;
        diag.stage = XRISP_PROBE_STAGE_DONE;
        sess->cam_id = opts->cam_id;
        sess->state = XRISP_STATE_PROBED;
        rc = 0;
    } else if (opts->allow_cleanroom_cis_fail != 0u
               && diag.used_cleanroom_sensormodule != 0u
               && probe_status == XRISP_PROBE_FAIL_CIS) {
        diag.sensor_detected = 0u;
        diag.stage = XRISP_PROBE_STAGE_DONE;
        sess->cam_id = opts->cam_id;
        sess->state = XRISP_STATE_PROBED;
        rc = 0;
    } else {
        diag.sensor_detected = 0u;
        rc = -EREMOTEIO;
    }

out_locked:
    sess->in_locked_op = prev_in_op;
    pthread_mutex_unlock(&sess->lock);
out_unlocked:
    free(sm_copy);
    free(clean_buf);
    diag.err_code = rc;
    diag.elapsed_ms = mono_now_ms() - t_start;
    if (out_diag)
        *out_diag = diag;
    return rc;
}

int xrisp_cdi_probe(xrisp_cdi_session_t *sess, uint8_t cam_id)
{
    int rc;
    if (!sess)
        return -EINVAL;
    if (sess->is_v4l2) {
        xrisp_cdi_probe_opts_t opts;
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = cam_id;
        opts.enable_edr_diag = 1u;
        return xrisp_cdi_probe_ex(sess, &opts, NULL);
    }
    if (cam_id > XRISP_SENSOR_ID_MAX)
        return -EINVAL;

    {
        bool prev_in_op = sess_lock_op(sess);
        if (sess->state != XRISP_STATE_CLOSED && sess->state != XRISP_STATE_PROBED) {
            sess_unlock_op(sess, prev_in_op);
            return -EBUSY;
        }
        rc = simple_pipe_cmd_locked(sess, XRISP_OP_PROBE, cam_id);
        if (rc == 0) {
            sess->cam_id = cam_id;
            sess->state = XRISP_STATE_PROBED;
        }
        sess_unlock_op(sess, prev_in_op);
    }
    return rc;
}

int xrisp_cdi_open(xrisp_cdi_session_t *sess, uint8_t cam_id)
{
    bool prev_in_op;
    int rc;
    if (!sess || cam_id > XRISP_SENSOR_ID_MAX)
        return -EINVAL;

    prev_in_op = sess_lock_op(sess);
    if (sess->state != XRISP_STATE_CLOSED && sess->state != XRISP_STATE_PROBED) {
        sess_unlock_op(sess, prev_in_op);
        return -EBUSY;
    }
    rc = simple_pipe_cmd_locked(sess, XRISP_OP_OPEN, cam_id);
    if (rc == 0) {
        sess->cam_id = cam_id;
        sess->state = XRISP_STATE_OPENED;
    }
    sess_unlock_op(sess, prev_in_op);
    return rc;
}

int xrisp_cdi_init(xrisp_cdi_session_t *sess, uint8_t cam_id)
{
    bool prev_in_op;
    int rc;
    if (!sess || cam_id > XRISP_SENSOR_ID_MAX)
        return -EINVAL;

    prev_in_op = sess_lock_op(sess);
    if (sess->state != XRISP_STATE_OPENED) {
        sess_unlock_op(sess, prev_in_op);
        return -EINVAL;
    }
    if (cam_id != sess->cam_id) {
        sess_unlock_op(sess, prev_in_op);
        return -EINVAL;
    }
    rc = simple_pipe_cmd_locked(sess, XRISP_OP_INIT, cam_id);
    if (rc == 0)
        sess->state = XRISP_STATE_INITIALIZED;
    sess_unlock_op(sess, prev_in_op);
    return rc;
}

int xrisp_cdi_create_pipe(xrisp_cdi_session_t *sess,
                          const xrisp_bypass_cfg_t *bypass_cfg,
                          uint64_t meta_iova,
                          uint32_t stride_bytes)
{
    uint8_t slab[XRISP_BYPASS_SLAB_SIZE];
    size_t slab_len = 0u;
    size_t min_stride = 0u;
    size_t use_stride;
    size_t total_raw;
    xrisp_ppm_create_pipe_cfg_t pcfg;
    xrisp_ppm_ap_msg_t req;
    int rc;

    if (!sess || !bypass_cfg)
        return -EINVAL;

    if (bypass_cfg->raw_bits == 14u)
        rc = xrisp_raw14_min_stride(bypass_cfg->width, &min_stride);
    else if (bypass_cfg->raw_bits == 10u)
        rc = xrisp_raw10_min_stride(bypass_cfg->width, &min_stride);
    else
        return -EINVAL;
    if (rc != 0)
        return rc;

    use_stride = (stride_bytes == 0u) ? min_stride : (size_t)stride_bytes;
    if (use_stride < min_stride || use_stride > (size_t)UINT32_MAX)
        return -EINVAL;
    if (bypass_cfg->height == 0u || use_stride > (size_t)XRISP_VDEV_MAX_PAYLOAD / bypass_cfg->height)
        return -EOVERFLOW;
    total_raw = use_stride * (size_t)bypass_cfg->height;

    rc = xrisp_bypass_build_slab(meta_iova, bypass_cfg, slab, sizeof(slab), &slab_len);
    if (rc != 0)
        return rc;

    bool prev_in_op = sess_lock_op(sess);
    if (sess->state != XRISP_STATE_INITIALIZED) {
        sess_unlock_op(sess, prev_in_op);
        return -EINVAL;
    }
    if (bypass_cfg->cam_id != sess->cam_id) {
        sess_unlock_op(sess, prev_in_op);
        return -EINVAL;
    }

    if (sess->ops.upload_bypass) {
        rc = sess->ops.upload_bypass(sess->tx_ctx, meta_iova, slab, slab_len, sess->timeout_ms);
        if (rc != 0) {
            sess_unlock_op(sess, prev_in_op);
            return rc;
        }
    }

    memset(&pcfg, 0, sizeof(pcfg));
    pcfg.pipe_id = bypass_cfg->pipe_id;
    pcfg.cam_id = bypass_cfg->cam_id;
    pcfg.raw_bits = bypass_cfg->raw_bits;
    pcfg.bayer_order = bypass_cfg->bayer_order;
    pcfg.width = bypass_cfg->width;
    pcfg.height = bypass_cfg->height;
    pcfg.stride_bytes = (uint32_t)use_stride;
    pcfg.bypass_mask = bypass_cfg->bypass_mask;
    pcfg.meta_iova = meta_iova;
    pcfg.meta_size = (uint32_t)slab_len;

    rc = xrisp_ppm_build_create_pipe(alloc_msg_id_locked(sess), &pcfg, &req);
    if (rc == 0)
        rc = roundtrip_sync_locked(sess, &req, XRISP_RSP_CREATE_PIPE, NULL);
    if (rc == 0) {
        sess->pipe_id = bypass_cfg->pipe_id;
        sess->bypass_cfg = *bypass_cfg;
        sess->meta_iova = meta_iova;
        sess->stride_bytes = (uint32_t)use_stride;
        sess->raw_frame_bytes = (uint32_t)total_raw;
        sess->has_pipe_cfg = 1u;
        sess->state = XRISP_STATE_PIPE_CREATED;
    }
    sess_unlock_op(sess, prev_in_op);
    return rc;
}

int xrisp_cdi_stream_on(xrisp_cdi_session_t *sess)
{
    bool prev_in_op;
    int rc;
    if (!sess)
        return -EINVAL;
    prev_in_op = sess_lock_op(sess);
    if (sess->state != XRISP_STATE_PIPE_CREATED) {
        sess_unlock_op(sess, prev_in_op);
        return -EINVAL;
    }
    rc = simple_pipe_cmd_locked(sess, XRISP_OP_STREAM_ON, sess->pipe_id);
    if (rc == 0)
        sess->state = XRISP_STATE_STREAMING;
    sess_unlock_op(sess, prev_in_op);
    return rc;
}

int xrisp_cdi_capture_frame(xrisp_cdi_session_t *sess,
                            uint64_t raw_buf_iova,
                            uint8_t *raw_out, size_t raw_cap,
                            xrisp_cdi_capture_result_t *out_res)
{
    xrisp_cdi_capture_result_t res;
    xrisp_ppm_request_cfg_t rcfg;
    xrisp_ppm_ap_msg_t req;
    xrisp_bypass_cfg_t fcfg;
    uint8_t slab[XRISP_BYPASS_SLAB_SIZE];
    size_t slab_len = 0u;
    uint64_t deadline;
    uint64_t fid;
    uint32_t iter;
    uint32_t first_err_status = 0u;
    uint32_t rem;
    int rc;

    if (!sess || raw_buf_iova == 0u || !out_res)
        return -EINVAL;

    bool prev_in_op = sess_lock_op(sess);
    if (sess->state != XRISP_STATE_STREAMING || !sess->has_pipe_cfg) {
        sess_unlock_op(sess, prev_in_op);
        return -EINVAL;
    }
    if (sess->ops.fetch_raw && (!raw_out || raw_cap < (size_t)sess->raw_frame_bytes)) {
        sess_unlock_op(sess, prev_in_op);
        return -ENOSPC;
    }

    deadline = compute_deadline_ms(sess->timeout_ms);
    fid = (sess->next_frame_id == UINT64_MAX) ? 1u : (sess->next_frame_id + 1u);
    fcfg = sess->bypass_cfg;
    fcfg.req_id = fid;

    if (sess->ops.upload_bypass) {
        rc = xrisp_bypass_build_slab(sess->meta_iova, &fcfg, slab, sizeof(slab), &slab_len);
        if (rc != 0) {
            sess_unlock_op(sess, prev_in_op);
            return rc;
        }
        rem = remaining_u32_ms(deadline);
        rc = sess->ops.upload_bypass(sess->tx_ctx, sess->meta_iova, slab, slab_len,
                                     (rem == 0u) ? 1u : rem);
        if (rc != 0) {
            if (is_fatal_transport_err(rc))
                sess->state = XRISP_STATE_FAULT;
            sess_unlock_op(sess, prev_in_op);
            return rc;
        }
    }

    memset(&rcfg, 0, sizeof(rcfg));
    rcfg.pipe_id = sess->pipe_id;
    rcfg.cam_id = sess->cam_id;
    rcfg.flags = 0u;
    rcfg.frame_id = fid;
    rcfg.raw_buf_iova = raw_buf_iova;
    rcfg.raw_buf_size = sess->raw_frame_bytes;
    rcfg.meta_iova = sess->meta_iova;
    rcfg.meta_size = XRISP_BYPASS_SLAB_SIZE;
    rcfg.exposure_ns = fcfg.exposure_ns;
    rcfg.iso = fcfg.iso;

    rc = xrisp_ppm_build_request(alloc_msg_id_locked(sess), &rcfg, &req);
    if (rc != 0) {
        sess_unlock_op(sess, prev_in_op);
        return rc;
    }

    rem = remaining_u32_ms(deadline);
    if (rem == 0u && sess->ops.upload_bypass != NULL) {
        sess_unlock_op(sess, prev_in_op);
        return -ETIMEDOUT;
    }
    rc = send_ap_msg_locked(sess, &req, (rem == 0u) ? 1u : rem);
    if (rc != 0) {
        if (is_fatal_transport_err(rc))
            sess->state = XRISP_STATE_FAULT;
        sess_unlock_op(sess, prev_in_op);
        return rc;
    }
    /* Advance frame_id immediately once transmitted so late shutter notifies cannot alias. */
    sess->next_frame_id = fid;
    sess->bypass_cfg.req_id = fid;

    memset(&res, 0, sizeof(res));
    res.frame_id = fid;
    res.width = fcfg.width;
    res.height = fcfg.height;
    res.stride_bytes = sess->stride_bytes;
    res.raw_bits = fcfg.raw_bits;
    res.bayer_order = fcfg.bayer_order;

    for (iter = 0u; iter < XRISP_MAX_REQUEST_EVENTS; ++iter) {
        xrisp_ppm_isp_msg_t rsp;
        uint32_t status = 0u;
        rem = remaining_u32_ms(deadline);
        if (rem == 0u && iter > 0u) {
            sess_unlock_op(sess, prev_in_op);
            return (first_err_status != 0u) ? -EREMOTEIO : -ETIMEDOUT;
        }

        rc = recv_isp_msg_locked(sess, &rsp, (rem == 0u) ? 1u : rem);
        if (rc != 0) {
            if (is_fatal_transport_err(rc))
                sess->state = XRISP_STATE_FAULT;
            sess_unlock_op(sess, prev_in_op);
            if (rc == -ETIMEDOUT && first_err_status != 0u)
                return -EREMOTEIO;
            return rc;
        }

        if (rsp.opcode == XRISP_NTF_FAST_MESSAGE) {
            xrisp_ppm_shutter_notify_t ntf;
            record_notify_locked(sess, &rsp);
            if (xrisp_ppm_parse_shutter_notify(&rsp, &ntf) == 0
                && ntf.cam_id == sess->cam_id
                && ntf.frame_id == fid)
                res.shutter_ts_ns = ntf.timestamp_ns;
            continue;
        }

        if (rsp.msg_id != req.msg_id) {
            sess->stats.rx_bad_frames++;
            sess_unlock_op(sess, prev_in_op);
            return -EPROTO;
        }

        /* Validate request-response opcode BEFORE inspecting status. */
        switch (rsp.opcode) {
        case XRISP_RSP_REQUEST_BUFF_DONE:
            res.got_buff_done = 1u;
            break;
        case XRISP_RSP_REQUEST_META_DONE:
            res.got_meta_done = 1u;
            break;
        case XRISP_RSP_REQUEST_PARTIAL_META_DONE:
            res.got_partial_meta_done = 1u;
            break;
        case XRISP_RSP_REQUEST_DONE:
            res.got_request_done = 1u;
            break;
        default:
            sess->stats.rx_bad_frames++;
            sess_unlock_op(sess, prev_in_op);
            return -EPROTO;
        }

        rc = xrisp_ppm_isp_get_status(&rsp, &status);
        if (rc != 0) {
            sess->stats.rx_bad_frames++;
            sess_unlock_op(sess, prev_in_op);
            return rc;
        }
        if (status != 0u) {
            sess->stats.last_isp_status = status;
            if (first_err_status == 0u)
                first_err_status = status;
        } else if (first_err_status == 0u) {
            sess->stats.last_isp_status = 0u;
        }

        /* Drain intermediate DONE packets until terminal REQUEST_DONE to keep queue aligned. */
        if (res.got_request_done)
            break;
    }

    if (first_err_status != 0u) {
        sess_unlock_op(sess, prev_in_op);
        return -EREMOTEIO;
    }
    if (!res.got_request_done) {
        sess_unlock_op(sess, prev_in_op);
        return -ELOOP;
    }

    if (sess->ops.fetch_raw) {
        size_t got = 0u;
        rem = remaining_u32_ms(deadline);
        if (rem == 0u) {
            sess_unlock_op(sess, prev_in_op);
            return -ETIMEDOUT;
        }
        rc = sess->ops.fetch_raw(sess->tx_ctx, fid, raw_buf_iova,
                                 raw_out, raw_cap, &got, rem);
        if (rc != 0) {
            if (is_fatal_transport_err(rc))
                sess->state = XRISP_STATE_FAULT;
            sess_unlock_op(sess, prev_in_op);
            return rc;
        }
        if (got < (size_t)sess->raw_frame_bytes || got > raw_cap) {
            sess->stats.rx_bad_frames++;
            sess_unlock_op(sess, prev_in_op);
            return -EBADMSG;
        }
        res.raw_bytes = got;
    }

    sess->stats.frames_captured++;
    *out_res = res;
    sess_unlock_op(sess, prev_in_op);
    return 0;
}

int xrisp_cdi_send_fast_msg(xrisp_cdi_session_t *sess,
                            uint32_t fast_type,
                            const uint8_t *body, size_t body_len)
{
    xrisp_ppm_ap_msg_t req;
    bool prev_in_op;
    int rc;

    if (!sess)
        return -EINVAL;
    prev_in_op = sess_lock_op(sess);
    if (sess->state == XRISP_STATE_CLOSED || sess->state == XRISP_STATE_FAULT) {
        sess_unlock_op(sess, prev_in_op);
        return -EINVAL;
    }
    rc = xrisp_ppm_build_fast_msg(alloc_msg_id_locked(sess), fast_type, body, body_len, &req);
    if (rc == 0)
        rc = roundtrip_sync_locked(sess, &req, XRISP_RSP_FAST_MESSAGE, NULL);
    sess_unlock_op(sess, prev_in_op);
    return rc;
}

int xrisp_cdi_flush(xrisp_cdi_session_t *sess)
{
    bool prev_in_op;
    int rc;
    if (!sess)
        return -EINVAL;
    prev_in_op = sess_lock_op(sess);
    if (sess->state != XRISP_STATE_STREAMING && sess->state != XRISP_STATE_PIPE_CREATED) {
        sess_unlock_op(sess, prev_in_op);
        return -EINVAL;
    }
    rc = simple_pipe_cmd_locked(sess, XRISP_OP_FLUSH, sess->pipe_id);
    sess_unlock_op(sess, prev_in_op);
    return rc;
}

int xrisp_cdi_stream_off(xrisp_cdi_session_t *sess)
{
    bool prev_in_op;
    int rc;
    if (!sess)
        return -EINVAL;
    prev_in_op = sess_lock_op(sess);
    if (sess->state != XRISP_STATE_STREAMING) {
        sess_unlock_op(sess, prev_in_op);
        return -EINVAL;
    }
    rc = simple_pipe_cmd_locked(sess, XRISP_OP_STREAM_OFF, sess->pipe_id);
    if (rc == 0)
        sess->state = XRISP_STATE_PIPE_CREATED;
    else if (is_fatal_transport_err(rc))
        sess->state = XRISP_STATE_FAULT;
    sess_unlock_op(sess, prev_in_op);
    return rc;
}

int xrisp_cdi_destroy_pipe(xrisp_cdi_session_t *sess)
{
    bool prev_in_op;
    int rc;
    if (!sess)
        return -EINVAL;
    prev_in_op = sess_lock_op(sess);
    if (sess->state != XRISP_STATE_PIPE_CREATED) {
        sess_unlock_op(sess, prev_in_op);
        return -EINVAL;
    }
    rc = simple_pipe_cmd_locked(sess, XRISP_OP_DESTROY_PIPE, sess->pipe_id);
    if (rc == 0) {
        sess->has_pipe_cfg = 0u;
        sess->state = XRISP_STATE_INITIALIZED;
    } else if (is_fatal_transport_err(rc)) {
        sess->state = XRISP_STATE_FAULT;
    }
    sess_unlock_op(sess, prev_in_op);
    return rc;
}

int xrisp_cdi_close(xrisp_cdi_session_t *sess)
{
    int first_err = 0;
    bool dead = false;
    bool prev_in_op;

    if (!sess)
        return -EINVAL;

    pthread_mutex_lock(&sess->lock);
    prev_in_op = sess->in_locked_op;
    sess->in_locked_op = true;
    if (sess->state == XRISP_STATE_CLOSED || sess->state == XRISP_STATE_PROBED
        || sess->state == XRISP_STATE_FAULT) {
        sess->has_pipe_cfg = 0u;
        sess->state = XRISP_STATE_CLOSED;
        sess->in_locked_op = prev_in_op;
        pthread_mutex_unlock(&sess->lock);
        return 0;
    }
    if (sess->state == XRISP_STATE_STREAMING) {
        int rc = simple_pipe_cmd_locked(sess, XRISP_OP_STREAM_OFF, sess->pipe_id);
        if (rc != 0) {
            if (first_err == 0)
                first_err = rc;
            if (is_fatal_transport_err(rc) || rc == -ETIMEDOUT)
                dead = true;
        }
        sess->state = XRISP_STATE_PIPE_CREATED;
    }
    if (!dead && sess->state == XRISP_STATE_PIPE_CREATED) {
        int rc = simple_pipe_cmd_locked(sess, XRISP_OP_DESTROY_PIPE, sess->pipe_id);
        if (rc != 0) {
            if (first_err == 0)
                first_err = rc;
            if (is_fatal_transport_err(rc) || rc == -ETIMEDOUT)
                dead = true;
        }
        sess->has_pipe_cfg = 0u;
        sess->state = XRISP_STATE_INITIALIZED;
    }
    if (!dead && (sess->state == XRISP_STATE_INITIALIZED || sess->state == XRISP_STATE_OPENED)) {
        int rc = simple_pipe_cmd_locked(sess, XRISP_OP_CLOSE, sess->cam_id);
        if (rc != 0 && first_err == 0)
            first_err = rc;
    }
    sess->has_pipe_cfg = 0u;
    sess->state = XRISP_STATE_CLOSED;
    sess->in_locked_op = prev_in_op;
    pthread_mutex_unlock(&sess->lock);
    return first_err;
}

int xrisp_cdi_destroy_detail(xrisp_cdi_session_t *sess,
                             int *out_sensor_powerdown_rc,
                             int *out_isp_powerdown_rc)
{
    int close_rc;
    int pd_rc;
    int sns_pd_rc;
    int isp_pd_rc;

    if (out_sensor_powerdown_rc)
        *out_sensor_powerdown_rc = 0;
    if (out_isp_powerdown_rc)
        *out_isp_powerdown_rc = 0;
    if (!sess)
        return 0;
    pthread_mutex_lock(&sess->lock);
    sess->in_locked_op = true;
    close_rc = xrisp_cdi_close(sess);
    pd_rc = sess->last_v4l2_powerdown_rc;
    sns_pd_rc = sess->last_v4l2_sensor_powerdown_rc;
    isp_pd_rc = sess->last_v4l2_isp_powerdown_rc;
    if (sess->is_v4l2 && sess->tx_ctx) {
        v4l2_ctx_t *vc = (v4l2_ctx_t *)sess->tx_ctx;
        int td_rc = v4l2_teardown(vc);
        if (vc->last_sensor_powerdown_rc != 0 && sns_pd_rc == 0)
            sns_pd_rc = vc->last_sensor_powerdown_rc;
        if (vc->last_isp_powerdown_rc != 0 && isp_pd_rc == 0)
            isp_pd_rc = vc->last_isp_powerdown_rc;
        if (td_rc != 0 && pd_rc == 0)
            pd_rc = td_rc;
        sess->tx_ctx = NULL;
        sess->ops.close_fn = NULL;
        free(vc);
    } else if (sess->ops.close_fn) {
        void (*cfn)(void *) = sess->ops.close_fn;
        void *ctx = sess->tx_ctx;
        sess->tx_ctx = NULL;
        sess->ops.close_fn = NULL;
        cfn(ctx);
    }
    if (pd_rc == 0)
        pd_rc = (sns_pd_rc != 0) ? sns_pd_rc : isp_pd_rc;
    sess->in_locked_op = false;
    pthread_mutex_unlock(&sess->lock);
    (void)pthread_mutex_destroy(&sess->lock);
    free(sess);
    if (out_sensor_powerdown_rc)
        *out_sensor_powerdown_rc = sns_pd_rc;
    if (out_isp_powerdown_rc)
        *out_isp_powerdown_rc = isp_pd_rc;
    return (pd_rc != 0) ? pd_rc : close_rc;
}

int xrisp_cdi_destroy_ex(xrisp_cdi_session_t *sess, int *out_powerdown_rc)
{
    int sns_pd_rc = 0;
    int isp_pd_rc = 0;
    int rc = xrisp_cdi_destroy_detail(sess, &sns_pd_rc, &isp_pd_rc);
    int pd_rc = (sns_pd_rc != 0) ? sns_pd_rc : isp_pd_rc;
    if (out_powerdown_rc)
        *out_powerdown_rc = pd_rc;
    return rc;
}

void xrisp_cdi_destroy(xrisp_cdi_session_t *sess)
{
    (void)xrisp_cdi_destroy_ex(sess, NULL);
}

/* =========================================================================
 * Shared-memory RX bitmap helpers & strict numeric parsers
 * ========================================================================= */

int xrisp_msgbuf_slot_count(size_t shm_bytes, uint32_t *out_slots)
{
    size_t avail;
    size_t slots;

    if (!out_slots)
        return -EINVAL;
    if (shm_bytes <= sizeof(xrisp_abi_msg_bitmap_t))
        return -EINVAL;
    avail = shm_bytes - sizeof(xrisp_abi_msg_bitmap_t);
    slots = avail / XRISP_MSG_BUF_SLOT_SIZE;
    if (slots == 0u)
        return -EINVAL;
    if (slots > XRISP_MSG_BUF_MAX_SLOTS)
        slots = XRISP_MSG_BUF_MAX_SLOTS;
    *out_slots = (uint32_t)slots;
    return 0;
}

bool xrisp_msgbuf_slot_is_set(const xrisp_abi_msg_bitmap_t *bm, uint32_t idx)
{
    if (!bm || idx >= XRISP_MSG_BUF_MAX_SLOTS)
        return false;
    return ((bm->bitmap[idx / 64u] >> (idx % 64u)) & 1ULL) != 0ULL;
}

int xrisp_parse_u64_strict(const char *s, uint64_t min_v, uint64_t max_v,
                           bool allow_hex, uint64_t *out)
{
    uint64_t val = 0u;
    unsigned base = 10u;
    size_t i = 0u;

    if (!s || !out || min_v > max_v || s[0] == '\0')
        return -EINVAL;

    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        if (!allow_hex || s[2] == '\0')
            return -EINVAL;
        base = 16u;
        i = 2u;
    }

    for (; s[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)s[i];
        unsigned d;
        if (c >= '0' && c <= '9') {
            d = (unsigned)(c - '0');
        } else if (base == 16u && c >= 'a' && c <= 'f') {
            d = 10u + (unsigned)(c - 'a');
        } else if (base == 16u && c >= 'A' && c <= 'F') {
            d = 10u + (unsigned)(c - 'A');
        } else {
            return -EINVAL;
        }
        if (val > (UINT64_MAX - (uint64_t)d) / (uint64_t)base)
            return -ERANGE;
        val = val * (uint64_t)base + (uint64_t)d;
    }

    if (val < min_v || val > max_v)
        return -ERANGE;
    *out = val;
    return 0;
}

int xrisp_parse_u32_strict(const char *s, uint32_t min_v, uint32_t max_v,
                           bool allow_hex, uint32_t *out)
{
    uint64_t v = 0u;
    int rc;
    if (!out || min_v > max_v)
        return -EINVAL;
    rc = xrisp_parse_u64_strict(s, min_v, max_v, allow_hex, &v);
    if (rc != 0)
        return rc;
    *out = (uint32_t)v;
    return 0;
}

/* =========================================================================
 * Step 9 OS4 CSI-2 RAW10 single-frame capture engine (15-step strict order)
 * ========================================================================= */

void xrisp_cdi_raw10_opts_init_default(xrisp_cdi_raw10_opts_t *opts)
{
    if (!opts)
        return;
    memset(opts, 0, sizeof(*opts));
    opts->cam_id = XRISP_STEP9_DEFAULT_CAM_ID;
    opts->bayer_order = XRISP_STEP9_DEFAULT_BAYER;
    opts->capture_intent = XRISP_CAPTURE_INTENT_PREVIEW;
    opts->with_ae_link = 1u; /* Required on OS4 silicon so fe_algo/AE pipeline completes */
    opts->power_sensor = 0u;
    opts->enable_edr_diag = 1u;
    opts->hal_node_id = XRISP_HAL_NODE_FE;
    opts->hal_port_id = XRISP_HAL_PORT_FE_SDI_IMGRAW0;
    opts->sensor_mode = XRISP_STEP9_DEFAULT_SENSOR_MODE;
    opts->width = XRISP_STEP9_DEFAULT_WIDTH;
    opts->height = XRISP_STEP9_DEFAULT_HEIGHT;
    opts->stride_bytes = 0u; /* Auto from hal_fmt & width (3200 packed / 5120 unpacked) */
    opts->hal_fmt = XRISP_HAL_FMT_RAW10_PACKED;
    opts->req_id = 1ULL;
}

int xrisp_cdi_raw10_opts_init_for_cam(xrisp_cdi_raw10_opts_t *opts, uint8_t cam_id)
{
    const xrisp_camera_raw10_profile_t *prof;

    if (!opts)
        return -EINVAL;
    prof = xrisp_camera_get_raw10_profile(cam_id);
    if (!prof)
        return -ERANGE;
    xrisp_cdi_raw10_opts_init_default(opts);
    opts->cam_id = prof->cam_id;
    opts->bayer_order = prof->default_bayer_order;
    opts->sensor_mode = prof->default_sensor_mode;
    opts->width = prof->default_width;
    opts->height = prof->default_height;
    return 0;
}

const char *xrisp_raw10_stage_name(xrisp_raw10_stage_t stage)
{
    switch (stage) {
    case XRISP_RAW10_STAGE_NONE:              return "NONE";
    case XRISP_RAW10_STAGE_VALIDATE:          return "VALIDATE";
    case XRISP_RAW10_STAGE_OPEN_TRANSPORT:    return "OPEN_TRANSPORT";
    case XRISP_RAW10_STAGE_TIMESTAMP:         return "TIMESTAMP";
    case XRISP_RAW10_STAGE_ALLOC_REGION:      return "ALLOC_REGION";
    case XRISP_RAW10_STAGE_ALLOC_CTRL_BUFS:   return "ALLOC_CTRL_BUFS";
    case XRISP_RAW10_STAGE_ALLOC_RAW_BUF:     return "ALLOC_RAW_BUF";
    case XRISP_RAW10_STAGE_SENSOR_POWER_UP:   return "SENSOR_POWER_UP";
    case XRISP_RAW10_STAGE_PROBE:             return "ISP_PROBE";
    case XRISP_RAW10_STAGE_OPEN:              return "ISP_OPEN";
    case XRISP_RAW10_STAGE_INIT:              return "ISP_INIT";
    case XRISP_RAW10_STAGE_CREATE_PIPE:       return "ISP_CREATE_PIPE";
    case XRISP_RAW10_STAGE_ALLOC_INTER_BUFS:  return "ALLOC_INTER_BUFS";
    case XRISP_RAW10_STAGE_ALLOC_RESV_BUF:    return "ALLOC_RESV_BUF";
    case XRISP_RAW10_STAGE_STREAM_ON:         return "ISP_STREAM_ON";
    case XRISP_RAW10_STAGE_REQUEST:           return "ISP_REQUEST";
    case XRISP_RAW10_STAGE_READBACK:          return "RAW_READBACK";
    case XRISP_RAW10_STAGE_TEARDOWN_IPC:      return "TEARDOWN_IPC";
    case XRISP_RAW10_STAGE_SENSOR_POWER_DOWN: return "SENSOR_POWER_DOWN";
    case XRISP_RAW10_STAGE_DONE:              return "DONE";
    default:                                  return "UNKNOWN";
    }
}

typedef struct step9_norm_plan {
    uint8_t                        cam_id;
    uint8_t                        bayer_order;
    uint8_t                        capture_intent;
    uint8_t                        with_ae_link;
    uint8_t                        with_eeprom;
    uint8_t                        cam3_bob2_mldo6;
    uint8_t                        has_ois_fw;
    uint8_t                        has_mode_info;
    uint8_t                        hal_node_id;
    uint8_t                        plain16_align;
    uint8_t                        link_count;
    uint16_t                       hal_port_id;
    int32_t                        sensor_mode;
    int32_t                        fps_min;
    int32_t                        fps_max;
    uint32_t                       width;
    uint32_t                       height;
    uint32_t                       pixel_stride;
    uint32_t                       stride_bytes;
    uint32_t                       frame_bytes;
    uint32_t                       hal_fmt;
    uint32_t                       ee_read_wire_bytes;
    uint32_t                       ee_read_alloc_bytes;
    uint32_t                       ois_wire_bytes;
    uint32_t                       ois_alloc_bytes;
    uint64_t                       req_id;
    uint64_t                       mpu_total_bytes;
    xrisp_step9_mpu_plan_t         mpu_plan;
    xrisp_sensormodule_mode_info_t mode_info;
    size_t                         link_bytes_len;
    uint8_t                        link_bytes[2u * XRISP_OS4_LINK_DESC_SIZE];
    char                           fuse_id[XRISP_PPM_PROBE_FUSE_ID_LEN];
    xrisp_sensormodule_meta_t      sm_meta;
    xrisp_power_seq_t              pu_seq;
    xrisp_power_seq_t              pd_seq;
    xrisp_tuning_info_t            def_info;
    xrisp_tuning_info_t            sns_info;
    uint8_t                       *sm_isolated;
    size_t                         sm_len;
} step9_norm_plan_t;

static void step9_snapshot_eeprom_err_diag(const uint8_t *buf, size_t len,
                                           xrisp_cdi_raw10_diag_t *diag)
{
    xrisp_sensormodule_hdr_t hdr;
    size_t s1_off;
    size_t s7_off;

    if (!buf || !diag || xrisp_sensormodule_parse_hdr(buf, len, &hdr) != 0)
        return;
    s7_off = (size_t)hdr.slot_offsets[XRISP_SMSLOT_SENSOR_I2C];
    if (s7_off != 0u && s7_off < len
        && len - s7_off >= (size_t)XRISP_SENSORMOD_S7_BUS_ID_OFF + 4u) {
        const uint8_t *s7 = buf + s7_off;
        diag->i2c_addr_7bit = xrisp_get_le32(s7 + XRISP_SENSORMOD_S7_SLAVE_ADDR_OFF) >> 1u;
        diag->expected_chip_id = xrisp_get_le32(s7 + XRISP_SENSORMOD_S7_CHIP_ID_OFF);
    }
    s1_off = (size_t)hdr.slot_offsets[XRISP_SMSLOT_EEPROM];
    if (s1_off != 0u && s1_off < len
        && len - s1_off >= (size_t)XRISP_SENSORMOD_S1_EEPROM_SIZE_OFF + 4u) {
        const uint8_t *s1 = buf + s1_off;
        uint32_t mm_cnt = xrisp_get_le32(s1 + XRISP_SENSORMOD_S1_MEM_MAP_CNT_OFF);
        diag->eeprom_raw_bytes = xrisp_get_le32(s1 + XRISP_SENSORMOD_S1_EEPROM_SIZE_OFF);
        diag->eeprom_bus_type = xrisp_get_le32(s1 + XRISP_SENSORMOD_S1_BUS_TYPE_OFF);
        diag->eeprom_start_addr =
            (mm_cnt != 0u && len - s1_off >= (size_t)XRISP_SENSORMOD_S1_MEM_MAP0_END_OFF)
                ? xrisp_get_le32(s1 + XRISP_SENSORMOD_S1_START_ADDR_OFF)
                : 0u;
    }
}

static int step9_validate_and_normalize(const xrisp_cdi_raw10_opts_t *opts,
                                        step9_norm_plan_t *plan,
                                        xrisp_cdi_raw10_diag_t *diag)
{
    size_t axi_min = 0u;
    size_t use_stride = 0u;
    uint64_t fbytes;
    uint64_t pix_cnt;
    uint32_t cfa = 0u;
    xrisp_sensormodule_hdr_t raw_hdr;
    uint8_t i;
    int rc;

    memset(plan, 0, sizeof(*plan));
    diag->stage = XRISP_RAW10_STAGE_VALIDATE;
    if (!opts)
        return -EINVAL;

    plan->cam_id = opts->cam_id;
    plan->bayer_order = opts->bayer_order;
    plan->capture_intent = opts->capture_intent;
    plan->with_ae_link = opts->with_ae_link ? 1u : 0u;
    plan->with_eeprom = opts->with_eeprom ? 1u : 0u;
    plan->cam3_bob2_mldo6 = opts->cam3_bob2_mldo6 ? 1u : 0u;
    plan->has_ois_fw = (opts->ois_fw_buf != NULL && opts->ois_fw_len > 0u) ? 1u : 0u;
    plan->hal_node_id = (opts->hal_node_id == 0u) ? XRISP_HAL_NODE_FE : opts->hal_node_id;
    plan->plain16_align = opts->plain16_align;
    plan->hal_port_id = (opts->hal_port_id == 0u) ? XRISP_HAL_PORT_FE_SDI_IMGRAW0 : opts->hal_port_id;
    plan->sensor_mode = opts->sensor_mode;
    plan->fps_min = XRISP_STEP9_DEFAULT_FPS_MIN;
    plan->fps_max = XRISP_STEP9_DEFAULT_FPS_MAX;
    plan->width = opts->width;
    plan->height = opts->height;
    plan->hal_fmt = (opts->hal_fmt == 0u) ? XRISP_HAL_FMT_RAW10_PACKED : opts->hal_fmt;
    plan->req_id = (opts->req_id == 0u) ? 1ULL : opts->req_id;

    diag->cam_id = plan->cam_id;
    diag->bayer_order = plan->bayer_order;
    diag->capture_intent = plan->capture_intent;
    diag->with_ae_link = plan->with_ae_link;
    diag->with_eeprom = plan->with_eeprom;
    diag->hal_node_id = plan->hal_node_id;
    diag->hal_port_id = plan->hal_port_id;
    diag->sensor_mode = plan->sensor_mode;
    diag->width = plan->width;
    diag->height = plan->height;
    diag->hal_fmt = plan->hal_fmt;
    diag->req_id = plan->req_id;

    if (plan->bayer_order > XRISP_BAYER_BGGR)
        return -EINVAL;
    if (plan->plain16_align > XRISP_PLAIN16_ALIGN_RAW16)
        return -EINVAL;
    if (plan->capture_intent > XRISP_CAPTURE_INTENT_STILL)
        return -EINVAL;
    if (plan->hal_fmt != XRISP_HAL_FMT_RAW10_PACKED
        && plan->hal_fmt != XRISP_HAL_FMT_RAW10_UNPACKED)
        return -ENOTSUP;
    if ((opts->ois_fw_buf != NULL) != (opts->ois_fw_len > 0u))
        return -EINVAL;
    if (opts->ois_fw_len > (size_t)XRISP_OIS_FW_MAX_BYTES)
        return -EFBIG;
    if (plan->cam3_bob2_mldo6 != 0u
        && (opts->power_sensor == 0u || plan->cam_id != 3u))
        return -EINVAL;

    rc = xrisp_step9_validate_mode_and_port(plan->cam_id, plan->sensor_mode,
                                            plan->hal_fmt, plan->hal_node_id, plan->hal_port_id);
    if (rc != 0)
        return rc;

    if (plan->width == 0u || plan->height == 0u
        || plan->width > XRISP_RAW_MAX_WIDTH || plan->height > XRISP_RAW_MAX_HEIGHT
        || (plan->width % 4u) != 0u || (plan->height % 2u) != 0u)
        return -EINVAL;
    pix_cnt = (uint64_t)plan->width * (uint64_t)plan->height;
    if (pix_cnt > (uint64_t)XRISP_RAW_MAX_PIXELS) {
        diag->validate_err_kind = XRISP_RAW10_VERR_FRAME_OVERFLOW;
        return -EOVERFLOW;
    }

    rc = xrisp_os4_raw_pixels_to_byte_stride(plan->hal_fmt, plan->width, &axi_min);
    if (rc != 0)
        return rc;
    if (opts->stride_bytes == 0u) {
        plan->pixel_stride = plan->width;
        use_stride = axi_min;
    } else {
        if ((size_t)opts->stride_bytes < axi_min
            || (opts->stride_bytes % XRISP_STEP9_AXI_BEAT_BYTES) != 0u)
            return -EINVAL;
        rc = xrisp_os4_raw_byte_stride_to_pixels(plan->hal_fmt, plan->width,
                                                 opts->stride_bytes, &plan->pixel_stride);
        if (rc != 0)
            return rc;
        rc = xrisp_os4_raw_pixels_to_byte_stride(plan->hal_fmt, plan->pixel_stride, &use_stride);
        if (rc != 0 || use_stride != (size_t)opts->stride_bytes)
            return -EINVAL;
    }
    if (use_stride > (size_t)UINT32_MAX) {
        diag->validate_err_kind = XRISP_RAW10_VERR_FRAME_OVERFLOW;
        return -EOVERFLOW;
    }
    fbytes = (uint64_t)use_stride * (uint64_t)plan->height;
    if (fbytes == 0u || fbytes > (uint64_t)XRISP_VDEV_MAX_PAYLOAD) {
        diag->validate_err_kind = XRISP_RAW10_VERR_FRAME_OVERFLOW;
        return -EOVERFLOW;
    }
    plan->stride_bytes = (uint32_t)use_stride;
    plan->frame_bytes = (uint32_t)fbytes;
    diag->pixel_stride = plan->pixel_stride;
    diag->stride_bytes = plan->stride_bytes;
    diag->frame_bytes = plan->frame_bytes;
    diag->mss_buf_size = XRISP_OS4_MSS_BUF_ALLOC_BYTES;
    diag->mss_cbp_count = XRISP_OS4_MSS_CBP_COUNT;

    rc = fill_fuse_id_opt(opts->fuse_id, plan->fuse_id);
    if (rc != 0)
        return rc;

    if (!opts->sensormodule_buf || opts->sensormodule_len == 0u)
        return -EINVAL;
    if (opts->sensormodule_len > (size_t)XRISP_CBM_REGION_64MB_SIZE - 4096u)
        return -EFBIG;
    if (!opts->default_tuning_buf || opts->default_tuning_len == 0u)
        return -EINVAL;
    if ((opts->sensor_tuning_buf != NULL) != (opts->sensor_tuning_len > 0u))
        return -EINVAL;

    /* Validate global default.bin (+87/+95) & catch swapped sensor.bin immediately. */
    rc = xrisp_tuning_validate_default_bin(opts->default_tuning_buf,
                                           opts->default_tuning_len, &plan->def_info);
    if (rc != 0) {
        if (xrisp_tuning_validate_sensor_bin(opts->default_tuning_buf,
                                             opts->default_tuning_len, NULL) == 0) {
            diag->tuning_swapped = 1u;
            return -EBADMSG;
        }
        return rc;
    }
    diag->default_tuning_entries = plan->def_info.entry_count;
    diag->default_tuning_bytes = plan->def_info.file_size;
    {
        xrisp_tuning_reloc_stats_t drel;
        rc = xrisp_tuning_verify_fw_triggers_ro(opts->default_tuning_buf,
                                                opts->default_tuning_len,
                                                (uint64_t)XRISP_CBM_SHM_IOVA_BASE,
                                                XRISP_TUNING_KIND_DEFAULT, &drel);
        if (rc != 0)
            return rc;
        diag->default_tuning_reloc_modules = drel.modules_matched;
        diag->default_tuning_reloc_entries = drel.entries_relocated;
        diag->default_tuning_reloc_dedup = drel.entries_dedup_skipped;
        diag->default_tuning_reloc_ptrs = drel.ptrs_relocated;
    }

    /* Validate optional per-camera sensor.bin (+99/+107) & catch swapped default.bin. */
    if (opts->sensor_tuning_buf != NULL) {
        xrisp_tuning_reloc_stats_t srel;
        rc = xrisp_tuning_validate_sensor_bin(opts->sensor_tuning_buf,
                                              opts->sensor_tuning_len, &plan->sns_info);
        if (rc != 0) {
            if (xrisp_tuning_validate_default_bin(opts->sensor_tuning_buf,
                                                  opts->sensor_tuning_len, NULL) == 0) {
                diag->tuning_swapped = 1u;
                return -EBADMSG;
            }
            return rc;
        }
        diag->has_sensor_tuning = 1u;
        diag->sensor_tuning_entries = plan->sns_info.entry_count;
        diag->sensor_tuning_bytes = plan->sns_info.file_size;
        rc = xrisp_tuning_verify_fw_triggers_ro(opts->sensor_tuning_buf,
                                                opts->sensor_tuning_len,
                                                (uint64_t)XRISP_CBM_SHM_IOVA_BASE,
                                                XRISP_TUNING_KIND_SENSOR, &srel);
        if (rc != 0)
            return rc;
        diag->sensor_tuning_reloc_modules = srel.modules_matched;
        diag->sensor_tuning_reloc_entries = srel.entries_relocated;
        diag->sensor_tuning_reloc_dedup = srel.entries_dedup_skipped;
        diag->sensor_tuning_reloc_ptrs = srel.ptrs_relocated;
    }

    /* Build and validate link_desc[] (strictly forbids CAM_MODULE 255 -> FE 1). */
    rc = xrisp_os4_build_raw_links(plan->with_ae_link != 0u,
                                   plan->link_bytes, sizeof(plan->link_bytes),
                                   &plan->link_count, &plan->link_bytes_len);
    if (rc != 0)
        return rc;
    for (i = 0u; i < plan->link_count; ++i) {
        xrisp_os4_link_desc_t ld;
        memcpy(&ld, plan->link_bytes + (size_t)i * XRISP_OS4_LINK_DESC_SIZE, sizeof(ld));
        rc = xrisp_os4_validate_link_desc(&ld, plan->hal_fmt);
        if (rc != 0)
            return rc;
    }
    diag->link_count = plan->link_count;
    memcpy(diag->link_bytes, plan->link_bytes, plan->link_bytes_len);

    /* Snapshot raw pre-isolation EEPROM/OIS presence before mutating private RAM copy. */
    if (xrisp_sensormodule_parse_hdr(opts->sensormodule_buf, opts->sensormodule_len, &raw_hdr) == 0) {
        diag->raw_eeprom_present = (raw_hdr.slot_offsets[XRISP_SMSLOT_EEPROM] != 0u) ? 1u : 0u;
    }
    diag->ois_fw_required = probe_raw_ois_fw_required(opts->sensormodule_buf, opts->sensormodule_len);

    /* Private RAM copy: isolate slot[0,2,6], plus slot[1] unless with_eeprom, slot[3] unless ois_fw. */
    plan->sm_isolated = (uint8_t *)malloc(opts->sensormodule_len);
    if (!plan->sm_isolated)
        return -ENOMEM;
    plan->sm_len = opts->sensormodule_len;
    memcpy(plan->sm_isolated, opts->sensormodule_buf, opts->sensormodule_len);
    rc = xrisp_sensormodule_apply_raw_isolated_ex(plan->sm_isolated, plan->sm_len,
                                                  plan->with_eeprom != 0u,
                                                  plan->has_ois_fw != 0u);
    if (rc != 0)
        return rc;
    rc = xrisp_sensormodule_validate_probe_buf(plan->sm_isolated, plan->sm_len);
    if (rc != 0)
        return rc;
    rc = xrisp_sensormodule_parse_meta(plan->sm_isolated, plan->sm_len, &plan->sm_meta);
    if (rc != 0) {
        if (plan->with_eeprom != 0u && rc == -EOVERFLOW) {
            step9_snapshot_eeprom_err_diag(plan->sm_isolated, plan->sm_len, diag);
            diag->validate_err_kind = XRISP_RAW10_VERR_EEPROM_OVERFLOW;
        }
        return rc;
    }
    if (plan->sm_meta.cam_id != (uint32_t)plan->cam_id)
        return -EINVAL;
    diag->expected_chip_id = plan->sm_meta.expected_chip_id;
    diag->i2c_addr_7bit = plan->sm_meta.i2c_addr_7bit;

    if (plan->with_eeprom != 0u) {
        if (plan->sm_meta.has_eeprom == 0u) {
            diag->validate_err_kind = XRISP_RAW10_VERR_EEPROM_MISSING;
            return -ENOENT;
        }
        diag->eeprom_raw_bytes = plan->sm_meta.eeprom_raw_bytes;
        diag->eeprom_bus_type = plan->sm_meta.eeprom_bus_type;
        diag->eeprom_start_addr = plan->sm_meta.eeprom_start_addr;
        rc = xrisp_eeprom_validate_read_wire(plan->sm_meta.eeprom_read_wire_bytes,
                                             plan->sm_meta.eeprom_read_alloc_bytes,
                                             plan->sm_meta.eeprom_bus_type,
                                             plan->sm_meta.eeprom_start_addr, 0u);
        if (rc != 0) {
            if (rc == -EOVERFLOW)
                diag->validate_err_kind = XRISP_RAW10_VERR_EEPROM_OVERFLOW;
            return rc;
        }
        plan->ee_read_wire_bytes = plan->sm_meta.eeprom_read_wire_bytes;
        plan->ee_read_alloc_bytes = plan->sm_meta.eeprom_read_alloc_bytes;
    } else {
        plan->ee_read_wire_bytes = XRISP_STEP9_EEPROM_READ_SCRATCH_WIRE;
        plan->ee_read_alloc_bytes = XRISP_STEP9_EEPROM_READ_SCRATCH_ALLOC;
    }
    diag->eeprom_read_wire_bytes = plan->ee_read_wire_bytes;
    diag->eeprom_read_alloc_bytes = plan->ee_read_alloc_bytes;
    diag->eeprom_write_wire_bytes = XRISP_EEPROM_WRITE_WIRE_BYTES;
    diag->eeprom_write_alloc_bytes = XRISP_EEPROM_WRITE_ALLOC_BYTES;

    if (plan->has_ois_fw != 0u) {
        rc = xrisp_ois_fw_calc_sizes(opts->ois_fw_len, &plan->sm_meta,
                                     &plan->ois_wire_bytes, &plan->ois_alloc_bytes);
        if (rc != 0) {
            if (rc == -EBADMSG)
                diag->validate_err_kind = XRISP_RAW10_VERR_OIS_SIZE_MISMATCH;
            else if (rc == -EINVAL)
                diag->validate_err_kind = XRISP_RAW10_VERR_OIS_NOT_APPLICABLE;
            return rc;
        }
        diag->ois_fw_wire_bytes = plan->ois_wire_bytes;
        diag->ois_fw_alloc_bytes = plan->ois_alloc_bytes;
    }

    /* Plan primary (46 MiB) + optional dedicated 128MB (80 MiB) tuning MPU region. */
    rc = xrisp_step9_plan_mpu_regions(plan->sm_len, plan->ee_read_alloc_bytes,
                                      plan->ois_alloc_bytes,
                                      opts->default_tuning_len, opts->sensor_tuning_len,
                                      &plan->mpu_plan);
    if (rc != 0)
        return rc;
    plan->mpu_total_bytes = plan->mpu_plan.total_mpu_bytes;
    diag->primary_mpu_bytes = plan->mpu_plan.primary_region_bytes;
    diag->tuning_mpu_bytes = plan->mpu_plan.tuning_region_bytes;
    diag->mpu_total_bytes = plan->mpu_plan.total_mpu_bytes;
    diag->split_sensor_tuning_region = plan->mpu_plan.split_sensor_tuning;

    /* Dynamic slot[7] mode table check (falls back cleanly on minimal synthetic fixtures). */
    rc = xrisp_sensormodule_parse_mode(plan->sm_isolated, plan->sm_len,
                                       (uint32_t)plan->sensor_mode, &plan->mode_info);
    if (rc == 0) {
        int32_t mfps;
        plan->has_mode_info = 1u;
        diag->has_sensormod_mode_info = 1u;
        diag->has_sensormod_mode_cfa = 1u;
        diag->sensormod_mode_cfa = plan->mode_info.cfa_order;
        diag->sensormod_mode_width = plan->mode_info.width;
        diag->sensormod_mode_height = plan->mode_info.height;
        diag->sensormod_mode_bit_depth = plan->mode_info.bit_depth;
        diag->sensormod_mode_mipi_dt = plan->mode_info.mipi_dt;
        diag->sensormod_mode_vc_count = plan->mode_info.vc_count;
        diag->sensormod_mode_fps_milli = plan->mode_info.fps_milli;
        if (plan->mode_info.bit_depth != 10u
            || plan->mode_info.mipi_dt != XRISP_MIPI_DT_RAW10)
            return -ENOTSUP;
        if (plan->width > plan->mode_info.width || plan->height > plan->mode_info.height)
            return -EINVAL;
        if (plan->mode_info.fps_milli > 0u) {
            mfps = (int32_t)((plan->mode_info.fps_milli + 500u) / 1000u);
            if (mfps < 1)
                mfps = 1;
            if (mfps > 1000)
                mfps = 1000;
            if (mfps > plan->fps_max)
                plan->fps_max = mfps;
            if (mfps < plan->fps_min)
                plan->fps_min = mfps;
        }
    } else if (rc == -ENOENT) {
        if (plan->cam_id == XRISP_STEP9_DEFAULT_CAM_ID
            && plan->sensor_mode == XRISP_STEP9_DEFAULT_SENSOR_MODE
            && xrisp_sensormodule_read_s5kjn1_mode7_cfa(plan->sm_isolated, plan->sm_len, &cfa) == 0) {
            diag->has_sensormod_mode_cfa = 1u;
            diag->sensormod_mode_cfa = cfa;
        }
    } else {
        return rc;
    }

    if (opts->power_sensor != 0u) {
        rc = xrisp_sensormodule_parse_power_seqs(plan->sm_isolated, plan->sm_len,
                                                 plan->cam_id, &plan->pu_seq, &plan->pd_seq);
        if (rc != 0)
            return rc;
        if (plan->cam3_bob2_mldo6 != 0u) {
            rc = xrisp_power_seq_apply_cam3_bob2(plan->cam_id,
                                                 opts->sensormodule_buf, opts->sensormodule_len,
                                                 &plan->pu_seq, &plan->pd_seq);
            if (rc != 0)
                return rc;
            diag->cam3_bob2_applied = 1u;
        }
        diag->power_up_steps = plan->pu_seq.count;
        diag->power_down_steps = plan->pd_seq.count;
        diag->power_up_total_delay_ms = plan->pu_seq.total_delay_ms;
        diag->power_down_total_delay_ms = plan->pd_seq.total_delay_ms;
    }
    return 0;
}

static int step9_compute_stats_from_raw(const uint8_t *raw, size_t raw_len,
                                        uint32_t hal_fmt, uint8_t plain16_align,
                                        uint32_t width, uint32_t height,
                                        uint32_t stride_bytes, uint8_t sentinel_byte,
                                        xrisp_raw10_stats_t *out_stats)
{
    size_t pix_cnt = (size_t)width * (size_t)height;
    size_t active_row_bytes = 0u;
    uint16_t *pix;
    uint8_t sample_bits = 10u;
    uint8_t msb_shift = 0u;
    uint8_t align_ambig = 0u;
    int rc;

    if (!raw || !out_stats)
        return -EINVAL;
    rc = xrisp_os4_raw_pixels_to_byte_stride(hal_fmt, width, &active_row_bytes);
    if (rc != 0)
        return rc;
    pix = (uint16_t *)malloc(pix_cnt * sizeof(uint16_t));
    if (!pix)
        return -ENOMEM;

    rc = xrisp_raw10_unpack_by_hal_fmt_ex(raw, raw_len, hal_fmt, plain16_align,
                                          width, height, stride_bytes,
                                          pix, pix_cnt,
                                          &sample_bits, &msb_shift, &align_ambig);
    if (rc == 0) {
        rc = xrisp_raw_compute_stats_strided(pix, width, height, sample_bits, msb_shift,
                                             raw, raw_len, (size_t)stride_bytes,
                                             active_row_bytes, sentinel_byte, out_stats);
        if (rc == 0)
            out_stats->plain16_align_ambiguous = align_ambig;
    }
    free(pix);
    return rc;
}

static int v4l2_flush_aux_buf(v4l2_ctx_t *vc, uint32_t slot,
                              const volatile sig_atomic_t *abort_flag)
{
    xrisp_abi_buf_cache_t cache;
    int rc;

    if (!vc || slot >= XRISP_V4L2_AUX_BUF_MAX || vc->aux_bufs[slot].handle == 0u)
        return -EINVAL;
    if (vc->dev_fd < 0 || !vc->isp_powered)
        return -EBADF;

    atomic_thread_fence(memory_order_release);
    memset(&cache, 0, sizeof(cache));
    cache.buf_handle = vc->aux_bufs[slot].handle;
    cache.is_partial = 0u;
    rc = v4l2_ctrl_ioctl_abortable(vc->dev_fd, XRISP_IOC_CBM_BUF,
                                   XRISP_CBM_OP_CPU_ACCESS_END, &cache, sizeof(cache),
                                   abort_flag);
    if (rc != 0)
        return rc;
    if (vc->dev_fd < 0 || !vc->isp_powered)
        return -EBADF;
    return 0;
}

static int v4l2_begin_cpu_access_aux_buf(v4l2_ctx_t *vc, uint32_t slot,
                                         const volatile sig_atomic_t *abort_flag)
{
    xrisp_abi_buf_cache_t cache;
    int rc;

    if (!vc || slot >= XRISP_V4L2_AUX_BUF_MAX || vc->aux_bufs[slot].handle == 0u
        || !vc->aux_bufs[slot].map)
        return -EINVAL;
    if (vc->dev_fd < 0 || !vc->isp_powered)
        return -EBADF;

    memset(&cache, 0, sizeof(cache));
    cache.buf_handle = vc->aux_bufs[slot].handle;
    cache.is_partial = 0u;
    rc = v4l2_ctrl_ioctl_abortable(vc->dev_fd, XRISP_IOC_CBM_BUF,
                                   XRISP_CBM_OP_CPU_ACCESS_BEGIN, &cache, sizeof(cache),
                                   abort_flag);
    if (rc != 0)
        return rc;
    if (vc->dev_fd < 0 || !vc->isp_powered || !vc->aux_bufs[slot].map)
        return -EBADF;
    atomic_thread_fence(memory_order_acquire);
    return 0;
}

static void step9_format_pipe_name(uint8_t cam_id, char out_name[XRISP_OS4_PIPE_NAME_MAX])
{
    static const char prefix[] = "xrisp_raw10_cam_";
    const size_t plen = sizeof(prefix) - 1u;

    memset(out_name, 0, XRISP_OS4_PIPE_NAME_MAX);
    memcpy(out_name, prefix, plen);
    out_name[plen] = (char)('0' + (cam_id % 10u));
    out_name[plen + 1u] = '\0';
}

static int v4l2_alloc_aux_buf(v4l2_ctx_t *vc, uint32_t region_id, size_t size,
                              uint8_t fill_byte, const uint8_t *init_data, size_t init_len,
                              bool defer_cache_end,
                              const volatile sig_atomic_t *abort_flag,
                              uint32_t *out_slot)
{
    xrisp_abi_buf_req_t req;
    size_t alloc_sz;
    size_t max_sz;
    uint32_t slot;
    uint8_t *map;
    int rc;

    if (!vc || !out_slot)
        return -EINVAL;
    if (vc->dev_fd < 0 || !vc->isp_powered)
        return -EBADF;
    /* Region 1 is kernel-reserved static SMMU (cbm_buf_put defers release): strictly forbid. */
    if (region_id == 1u || region_id >= XRISP_CBM_SHM_REGION_NUM)
        return -EINVAL;
    if (region_id >= 2u && region_id != vc->probe_region_id
        && (vc->tuning_region_id == 0u || region_id != vc->tuning_region_id))
        return -EINVAL;
    if (size == 0u || init_len > size || (init_len > 0u && !init_data))
        return -EINVAL;
    if (vc->aux_buf_count >= XRISP_V4L2_AUX_BUF_MAX)
        return -ENOSPC;

    if (region_id == 0u) {
        max_sz = (size_t)XRISP_VDEV_MAX_PAYLOAD;
    } else if (vc->tuning_region_id != 0u && region_id == vc->tuning_region_id) {
        max_sz = (size_t)XRISP_CBM_REGION_128MB_SIZE;
    } else {
        max_sz = (size_t)XRISP_CBM_REGION_64MB_SIZE - 4096u;
    }
    if (size > max_sz)
        return -EFBIG;
    alloc_sz = (size + 4095u) & ~(size_t)4095u;

    memset(&req, 0, sizeof(req));
    req.desc.fd = -1;
    req.buf_region = region_id;
    req.size = (uint32_t)alloc_sz;
    /* Verified OS4 HW_RW | USER_RW = 0x24 for both MPU region>=2 and HW DMA region=0. */
    req.flags = XRISP_BUF_HW_RW | XRISP_BUF_USER_RW;
    rc = v4l2_ctrl_ioctl_abortable(vc->dev_fd, XRISP_IOC_CBM_BUF,
                                   XRISP_CBM_OP_ALLOC_MAP, &req, sizeof(req),
                                   abort_flag);
    if (rc != 0)
        return rc;
    if (vc->dev_fd < 0 || !vc->isp_powered) {
        if (req.desc.fd >= 0 && !v4l2_fd_is_tracked(vc, req.desc.fd))
            close(req.desc.fd);
        return -EBADF;
    }
    if (req.desc.buf_handle == 0u || req.desc.buf_handle == UINT64_MAX
        || req.desc.fd < 0 || req.desc.hwaddr == 0u || (req.desc.hwaddr & 15ULL) != 0u
        || req.desc.hwaddr > UINT64_MAX - (uint64_t)alloc_sz
        || v4l2_handle_is_tracked(vc, req.desc.buf_handle)
        || v4l2_fd_is_tracked(vc, req.desc.fd)) {
        if (req.desc.fd >= 0 && !v4l2_fd_is_tracked(vc, req.desc.fd))
            close(req.desc.fd);
        if (req.desc.buf_handle != 0u && req.desc.buf_handle != UINT64_MAX
            && !v4l2_handle_is_tracked(vc, req.desc.buf_handle)
            && vc->aux_buf_count < XRISP_V4L2_AUX_BUF_MAX) {
            /* Retain valid handle until v4l2_teardown() frees it AFTER ISP_POWER_DOWN. */
            slot = vc->aux_buf_count;
            vc->aux_bufs[slot].handle = req.desc.buf_handle;
            vc->aux_bufs[slot].iova = req.desc.hwaddr;
            vc->aux_bufs[slot].region_id = region_id;
            vc->aux_bufs[slot].fd = -1;
            vc->aux_bufs[slot].map = NULL;
            vc->aux_bufs[slot].size = 0u;
            vc->aux_buf_count++;
        }
        return -EIO;
    }
    (void)fcntl(req.desc.fd, F_SETFD, FD_CLOEXEC);

    slot = vc->aux_buf_count;
    vc->aux_bufs[slot].handle = req.desc.buf_handle;
    vc->aux_bufs[slot].iova = req.desc.hwaddr;
    vc->aux_bufs[slot].region_id = region_id;
    vc->aux_bufs[slot].fd = req.desc.fd;
    vc->aux_bufs[slot].size = alloc_sz;
    vc->aux_bufs[slot].map = NULL;
    vc->aux_buf_count++;

    map = (uint8_t *)mmap(NULL, alloc_sz, PROT_READ | PROT_WRITE, MAP_SHARED, req.desc.fd, 0);
    if (map == MAP_FAILED)
        return -errno;
    if (vc->dev_fd < 0 || vc->aux_bufs[slot].fd < 0) {
        (void)munmap(map, alloc_sz);
        return -EBADF;
    }
    vc->aux_bufs[slot].map = map;

    memset(map, (int)fill_byte, alloc_sz);
    if (init_len > 0u)
        memcpy(map, init_data, init_len);

    if (!defer_cache_end) {
        rc = v4l2_flush_aux_buf(vc, slot, abort_flag);
        if (rc != 0)
            return rc;
    }
    *out_slot = slot;
    return 0;
}

static uint64_t step9_bump_iova(uint64_t *cursor, size_t bytes)
{
    uint64_t aligned = ((uint64_t)bytes + 4095ULL) & ~4095ULL;
    uint64_t base = *cursor;
    *cursor = base + aligned;
    return base;
}

int xrisp_cdi_step9_prepare_dry_run(const xrisp_cdi_raw10_opts_t *opts,
                                    xrisp_cdi_raw10_diag_t *out_diag)
{
    step9_norm_plan_t plan;
    xrisp_cdi_raw10_diag_t diag;
    uint8_t *hal_meta = NULL;
    uint8_t *fw_meta = NULL;
    uint8_t *pipe_set = NULL;
    uint8_t *mss_buf = NULL;
    uint8_t port_buf[XRISP_OS4_PORT_DESC_SIZE];
    uint8_t cam_buf[XRISP_OS4_CAM_BUFFER_SIZE];
    uint64_t cursor = (uint64_t)XRISP_CBM_SHM_IOVA_BASE;
    uint64_t probe_sm_iova, init_sm_iova, ee_r_iova, ee_w_iova, ois_iova = 0u;
    uint64_t def_iova, sns_iova = 0u;
    uint64_t mss_iova, link_iova, port_b_iova, port_iova, cmd_dma_iova, ps_iova, son_iova, ext_iova;
    uint64_t hal_iova, fw_iova;
    uint64_t raw_iova = 0x10000000ULL;
    size_t hal_len = 0u, fw_len = 0u, ps_len = 0u;
    xrisp_ppm_probe_cfg_t pcfg;
    xrisp_os4_open_param_t ocfg;
    xrisp_os4_init_slot_t icfg;
    xrisp_os4_create_pipe_param_t cpcfg;
    xrisp_os4_stream_on_param_t soncfg;
    xrisp_os4_request_param_t rcfg;
    xrisp_ppm_ap_msg_t msg;
    uint8_t cp_payload_snap[XRISP_OS4_CREATE_PIPE_PARAM_SIZE];
    uint8_t wire[XRISP_PPM_AP_WIRE_SIZE];
    size_t wlen = 0u;
    int rc;

    memset(&diag, 0, sizeof(diag));
    memset(&plan, 0, sizeof(plan));
    memset(cp_payload_snap, 0, sizeof(cp_payload_snap));

    rc = step9_validate_and_normalize(opts, &plan, &diag);
    if (rc != 0)
        goto out;

    probe_sm_iova = step9_bump_iova(&cursor, plan.sm_len);
    init_sm_iova  = step9_bump_iova(&cursor, plan.sm_len);
    ee_r_iova     = step9_bump_iova(&cursor, plan.ee_read_alloc_bytes);
    ee_w_iova     = step9_bump_iova(&cursor, XRISP_EEPROM_WRITE_ALLOC_BYTES);
    if (plan.has_ois_fw != 0u)
        ois_iova  = step9_bump_iova(&cursor, plan.ois_alloc_bytes);
    def_iova      = step9_bump_iova(&cursor, opts->default_tuning_len);
    if (opts->sensor_tuning_len > 0u) {
        if (plan.mpu_plan.split_sensor_tuning != 0u) {
            /* Mirrors kernel cbm_dynamic_region_base(16) for XRISP_REGION_TYPE_128MB. */
            sns_iova = (uint64_t)XRISP_CBM_SHM_IOVA_BASE
                       + 14ULL * (uint64_t)XRISP_CBM_REGION_64MB_SIZE;
        } else {
            sns_iova = step9_bump_iova(&cursor, opts->sensor_tuning_len);
        }
    }
    mss_iova      = step9_bump_iova(&cursor, XRISP_OS4_MSS_BUF_ALLOC_BYTES);
    link_iova     = step9_bump_iova(&cursor, 4096u);
    port_b_iova   = step9_bump_iova(&cursor, XRISP_OS4_PORT_B_ALLOC_BYTES);
    port_iova     = step9_bump_iova(&cursor, 4096u);
    cmd_dma_iova  = step9_bump_iova(&cursor, XRISP_OS4_CMD_DMA_ALLOC_BYTES);
    ps_iova       = step9_bump_iova(&cursor, XRISP_OS4_PIPE_SETTING_ALLOC_BYTES);
    son_iova      = step9_bump_iova(&cursor, XRISP_OS4_STREAM_ON_SETTINGS_ALLOC);
    ext_iova      = step9_bump_iova(&cursor, 4096u);
    hal_iova      = step9_bump_iova(&cursor, XRISP_OS4_META_SLAB_ALLOC_BYTES);
    fw_iova       = step9_bump_iova(&cursor, XRISP_OS4_META_SLAB_ALLOC_BYTES);

    hal_meta = (uint8_t *)malloc(XRISP_OS4_META_SLAB_ALLOC_BYTES);
    fw_meta  = (uint8_t *)malloc(XRISP_OS4_META_SLAB_ALLOC_BYTES);
    pipe_set = (uint8_t *)malloc(XRISP_OS4_PIPE_SETTING_SIZE);
    mss_buf  = (uint8_t *)malloc(XRISP_OS4_MSS_BUF_ALLOC_BYTES);
    if (!hal_meta || !fw_meta || !pipe_set || !mss_buf) {
        rc = -ENOMEM;
        goto out;
    }

    rc = xrisp_os4_build_mss_buf_for_cam(mss_iova, plan.cam_id, mss_buf,
                                         XRISP_OS4_MSS_BUF_ALLOC_BYTES);
    if (rc == 0)
        rc = xrisp_os4_build_port_desc(plan.hal_fmt, plan.width, plan.height,
                                       plan.pixel_stride, plan.height,
                                       plan.hal_node_id, plan.hal_port_id,
                                       port_buf, sizeof(port_buf));
    if (rc == 0)
        rc = xrisp_os4_build_cam_buffer(raw_iova, plan.hal_fmt, plan.width, plan.height,
                                        plan.pixel_stride, plan.height,
                                        plan.hal_node_id, plan.hal_port_id,
                                        cam_buf, sizeof(cam_buf));
    if (rc == 0)
        rc = xrisp_os4_build_pipe_setting_ex(0u, 0u, plan.sensor_mode, 1u, 0u,
                                             pipe_set, XRISP_OS4_PIPE_SETTING_SIZE, &ps_len);
    if (rc == 0)
        rc = xrisp_os4_build_meta_slab_ex(hal_iova, true, plan.req_id,
                                          (int32_t)plan.cam_id, plan.sensor_mode,
                                          plan.capture_intent, plan.width, plan.height,
                                          plan.fps_min, plan.fps_max,
                                          hal_meta, XRISP_OS4_META_SLAB_ALLOC_BYTES, &hal_len);
    if (rc == 0)
        rc = xrisp_os4_build_meta_slab(fw_iova, false, 0, 0, 0u,
                                       fw_meta, XRISP_OS4_META_SLAB_ALLOC_BYTES, &fw_len);
    if (rc != 0)
        goto out;

    /* Validate encoding of every single OS4 TOPIC_PPM command in fixed 457B wire framing. */
    memset(&pcfg, 0, sizeof(pcfg));
    pcfg.cam_id = plan.cam_id;
    memcpy(pcfg.fuse_id, plan.fuse_id, sizeof(pcfg.fuse_id));
    pcfg.eeprom_read_addr = ee_r_iova;
    pcfg.eeprom_read_size = plan.ee_read_wire_bytes;
    pcfg.eeprom_write_addr = ee_w_iova;
    pcfg.eeprom_write_size = XRISP_EEPROM_WRITE_WIRE_BYTES;
    pcfg.sensor_bin_addr = probe_sm_iova;
    pcfg.sensor_bin_size = (uint32_t)plan.sm_len;
    pcfg.ois_fw_addr = ois_iova;
    pcfg.ois_fw_size = plan.ois_wire_bytes;
    if (plan.with_eeprom != 0u) {
        rc = xrisp_ppm_build_probe_ex(1ULL, &pcfg,
                                      plan.sm_meta.eeprom_bus_type,
                                      plan.sm_meta.eeprom_start_addr, &msg);
    } else {
        rc = xrisp_ppm_build_probe(1ULL, &pcfg, &msg);
    }
    if (rc == 0) rc = xrisp_ppm_encode_ap(&msg, XRISP_PPM_WIRE_FIXED, wire, sizeof(wire), &wlen);
    if (rc != 0) goto out;

    memset(&ocfg, 0, sizeof(ocfg));
    ocfg.mode = XRISP_OS4_OPEN_MODE_NORMAL;
    ocfg.scene = XRISP_OS4_OPEN_SCENE_NORMAL;
    ocfg.mss_buf_iova = mss_iova;
    ocfg.mss_buf_size = XRISP_OS4_MSS_BUF_ALLOC_BYTES;
    rc = xrisp_ppm_build_open_os4(2ULL, &ocfg, &msg);
    if (rc == 0) rc = xrisp_ppm_encode_ap(&msg, XRISP_PPM_WIRE_FIXED, wire, sizeof(wire), &wlen);
    if (rc != 0) goto out;

    memset(&icfg, 0, sizeof(icfg));
    icfg.cam_id = plan.cam_id;
    icfg.cam_module_en = 1u;
    icfg.iqm_en = 1u;
    icfg.eeprom_write_iova = ee_w_iova;
    icfg.eeprom_write_size = XRISP_EEPROM_WRITE_WIRE_BYTES;
    icfg.eeprom_read_iova = ee_r_iova;
    icfg.eeprom_read_size = plan.ee_read_wire_bytes;
    icfg.sensor_bin_iova = init_sm_iova;
    icfg.sensor_bin_size = (uint32_t)plan.sm_len;
    icfg.ois_fw_iova = ois_iova;
    icfg.ois_fw_size = plan.ois_wire_bytes;
    icfg.default_tuning_iova = def_iova;
    icfg.default_tuning_size = (uint32_t)opts->default_tuning_len;
    icfg.sensor_tuning_iova = sns_iova;
    icfg.sensor_tuning_size = (uint32_t)opts->sensor_tuning_len;
    if (plan.with_eeprom != 0u) {
        rc = xrisp_ppm_build_init_os4_ex(3ULL, &icfg,
                                         plan.sm_meta.eeprom_bus_type,
                                         plan.sm_meta.eeprom_start_addr, &msg);
    } else {
        rc = xrisp_ppm_build_init_os4(3ULL, &icfg, &msg);
    }
    if (rc == 0) rc = xrisp_ppm_encode_ap(&msg, XRISP_PPM_WIRE_FIXED, wire, sizeof(wire), &wlen);
    if (rc != 0) goto out;

    memset(&cpcfg, 0, sizeof(cpcfg));
    cpcfg.cam_id = plan.cam_id;
    step9_format_pipe_name(plan.cam_id, cpcfg.pipe_name);
    cpcfg.link_cnt = plan.link_count;
    cpcfg.link_iova = link_iova;
    cpcfg.port_b_cnt = XRISP_OS4_PORT_B_DESC_CNT;
    cpcfg.port_b_iova = port_b_iova;
    cpcfg.ext_port_cnt = 1u;
    cpcfg.ext_port_iova = port_iova;
    cpcfg.cmd_dma_cnt = XRISP_OS4_CMD_DMA_CNT;
    cpcfg.cmd_dma_iova = cmd_dma_iova;
    cpcfg.pipe_setting_iova = ps_iova;
    xrisp_os4_fill_default_fw_meta_section_index(cpcfg.fw_meta_section_index);
    rc = xrisp_ppm_build_create_pipe_os4(4ULL, &cpcfg, &msg);
    if (rc == 0) {
        memcpy(cp_payload_snap, msg.payload, sizeof(cp_payload_snap));
        rc = xrisp_ppm_encode_ap(&msg, XRISP_PPM_WIRE_FIXED, wire, sizeof(wire), &wlen);
    }
    if (rc != 0) goto out;

    memset(&soncfg, 0, sizeof(soncfg));
    soncfg.pipe_id = 0u;
    soncfg.settings_iova = son_iova;
    rc = xrisp_ppm_build_stream_on_os4(5ULL, &soncfg, &msg);
    if (rc == 0) rc = xrisp_ppm_encode_ap(&msg, XRISP_PPM_WIRE_FIXED, wire, sizeof(wire), &wlen);
    if (rc != 0) goto out;

    memset(&rcfg, 0, sizeof(rcfg));
    rcfg.pipe_id = 0u;
    rcfg.req_id = plan.req_id;
    rcfg.cur_sensor_mode = plan.sensor_mode;
    rcfg.hal_meta_iova = hal_iova;
    rcfg.fw_meta_iova = fw_iova;
    rcfg.ext_buf_cnt = 1u;
    rcfg.ext_buf_array_iova = ext_iova;
    rc = xrisp_ppm_build_request_os4(6ULL, &rcfg, &msg);
    if (rc == 0) rc = xrisp_os4_verify_mode_consistency(&msg, hal_meta, hal_len, hal_iova);
    if (rc == 0) rc = xrisp_ppm_encode_ap(&msg, XRISP_PPM_WIRE_FIXED, wire, sizeof(wire), &wlen);
    if (rc != 0) goto out;

    rc = xrisp_ppm_build_flush_os4(7ULL, 0u, &msg);
    if (rc == 0) rc = xrisp_ppm_build_stream_off_os4(8ULL, 0u, 0u, &msg);
    if (rc == 0) rc = xrisp_ppm_build_destroy_pipe_os4(9ULL, 0u, 0u, &msg);
    if (rc == 0) rc = xrisp_ppm_build_close_os4(10ULL, &msg);
    if (rc == 0) {
        diag.raw_buf_iova = raw_iova;
        diag.default_tuning_iova = def_iova;
        diag.sensor_tuning_iova = sns_iova;
        if (plan.has_ois_fw != 0u) {
            diag.ois_fw_loaded = 1u;
            diag.ois_fw_iova = ois_iova;
        }
        diag.hal_meta_iova = hal_iova;
        diag.fw_meta_iova = fw_iova;
        diag.pipe_setting_iova = ps_iova;
        diag.mss_buf_iova = mss_iova;
        diag.link_iova = link_iova;
        diag.port_b_cnt = XRISP_OS4_PORT_B_DESC_CNT;
        diag.port_b_iova = port_b_iova;
        diag.ext_port_iova = port_iova;
        diag.cmd_dma_cnt = XRISP_OS4_CMD_DMA_CNT;
        diag.cmd_dma_iova = cmd_dma_iova;
        diag.pipe_setting_sensor_mode = plan.sensor_mode;
        memcpy(diag.pipe_name, cpcfg.pipe_name, sizeof(diag.pipe_name));
        memcpy(diag.fw_meta_section_index, cpcfg.fw_meta_section_index,
               sizeof(diag.fw_meta_section_index));
        memcpy(diag.create_pipe_payload, cp_payload_snap, sizeof(diag.create_pipe_payload));
        diag.has_create_pipe_payload = 1u;
        diag.stage = XRISP_RAW10_STAGE_DONE;
    }

out:
    free(mss_buf);
    free(pipe_set);
    free(fw_meta);
    free(hal_meta);
    free(plan.sm_isolated);
    diag.err_code = rc;
    if (out_diag)
        *out_diag = diag;
    return rc;
}

static bool step9_check_aborted(const volatile sig_atomic_t *abort_flag,
                                xrisp_cdi_raw10_diag_t *diag)
{
    if (abort_flag && *abort_flag != 0) {
        diag->interrupted = 1u;
        return true;
    }
    return false;
}

/*
 * OS4.0.5.0 isp_firmware emits TWO 0x101 (ISP_RESPONSE_OPEN) frames with the
 * identical msg_id for every ISP_OPEN (0x02):
 *   1. IPC RX task @ 0x800a35e8 calls 0x800a3274(msg_id, 0x101, 0) right after
 *      mss_init and posting ISP_OPEN to the PPM queue.
 *   2. PPM worker @ 0x8004a518 -> 0x8004a674 sends a second 0x101(msg_id, status).
 * Consume at most ONE duplicate 0x101 matching open_msg_id (*open_rsp_count: 1 -> 2).
 * Any non-zero status on the duplicate is surfaced as -EREMOTEIO (never swallowed).
 */
static int step9_handle_dup_open_rsp(xrisp_cdi_session_t *s,
                                     const xrisp_ppm_isp_msg_t *rsp,
                                     uint64_t open_msg_id,
                                     uint32_t *open_rsp_count,
                                     bool *out_consumed,
                                     bool *out_dup_open_err)
{
    uint32_t dup_status = 0u;
    int rc;

    *out_consumed = false;
    if (out_dup_open_err)
        *out_dup_open_err = false;
    if (open_msg_id == 0u || !open_rsp_count || *open_rsp_count >= 2u)
        return 0;
    if (rsp->opcode != XRISP_RSP_OPEN || rsp->msg_id != open_msg_id)
        return 0;

    (*open_rsp_count)++;
    *out_consumed = true;
    rc = xrisp_ppm_isp_get_status(rsp, &dup_status);
    if (rc != 0) {
        s->stats.rx_bad_frames++;
        return rc;
    }
    if (dup_status != 0u) {
        s->stats.last_isp_status = dup_status;
        if (out_dup_open_err)
            *out_dup_open_err = true;
        return -EREMOTEIO;
    }
    return 0;
}

static int step9_roundtrip_locked(xrisp_cdi_session_t *s,
                                  const xrisp_ppm_ap_msg_t *req,
                                  uint32_t expected_rsp_op,
                                  uint64_t open_msg_id,
                                  uint32_t *open_rsp_count,
                                  uint64_t inflight_req_msg_id,
                                  uint32_t timeout_ms,
                                  xrisp_ppm_isp_msg_t *out_rsp,
                                  uint32_t *out_status,
                                  bool *out_dup_open_err)
{
    uint32_t eff_ms = (timeout_ms == 0u) ? 1u : timeout_ms;
    uint64_t deadline = compute_deadline_ms(eff_ms);
    uint32_t max_iters = (inflight_req_msg_id != 0u)
                             ? XRISP_MAX_REQUEST_EVENTS
                             : XRISP_MAX_INTERLEAVED_NTF;
    uint32_t iter;
    int rc;

    if (out_dup_open_err)
        *out_dup_open_err = false;

    rc = send_ap_msg_locked(s, req, eff_ms);
    if (rc != 0)
        return rc;

    for (iter = 0u; iter < max_iters; ++iter) {
        xrisp_ppm_isp_msg_t rsp;
        uint32_t status = 0u;
        bool consumed = false;
        uint32_t rem = remaining_u32_ms(deadline);
        if (rem == 0u && iter > 0u)
            return -ETIMEDOUT;

        rc = recv_isp_msg_locked(s, &rsp, (rem == 0u) ? 1u : rem);
        if (rc != 0)
            return rc;

        if (rsp.opcode == XRISP_NTF_FAST_MESSAGE) {
            record_notify_locked(s, &rsp);
            continue;
        }
        rc = step9_handle_dup_open_rsp(s, &rsp, open_msg_id, open_rsp_count,
                                       &consumed, out_dup_open_err);
        if (consumed) {
            if (rc != 0)
                return rc;
            continue;
        }
        /*
         * When flushing after an aborted/incomplete ISP_REQUEST, firmware (0x8004e504)
         * may emit flushed 0x03 REQUEST_DONE or late 0x04 PARTIAL_META_DONE for the
         * in-flight request msg_id before returning 0x105 ISP_RESPONSE_FLUSH.
         */
        if (inflight_req_msg_id != 0u && rsp.msg_id == inflight_req_msg_id
            && (rsp.opcode == XRISP_RSP_REQUEST_DONE
                || rsp.opcode == XRISP_RSP_REQUEST_PARTIAL_META_DONE)) {
            continue;
        }
        if (rsp.msg_id != req->msg_id || rsp.opcode != expected_rsp_op) {
            s->stats.rx_bad_frames++;
            return -EPROTO;
        }
        rc = xrisp_ppm_isp_get_status(&rsp, &status);
        if (rc != 0) {
            s->stats.rx_bad_frames++;
            return rc;
        }
        s->stats.last_isp_status = status;
        if (out_rsp)
            *out_rsp = rsp;
        if (out_status)
            *out_status = status;
        return 0;
    }
    return -ELOOP;
}

int xrisp_cdi_capture_raw10_ex(xrisp_cdi_session_t *sess,
                               const xrisp_cdi_raw10_opts_t *opts,
                               uint8_t *raw_out, size_t raw_cap,
                               xrisp_cdi_raw10_diag_t *out_diag,
                               xrisp_raw10_stats_t *out_stats)
{
    step9_norm_plan_t plan;
    xrisp_cdi_raw10_diag_t diag;
    uint64_t t_start = mono_now_ms();
    bool prev_in_op = false;
    bool isp_opened = false;
    bool pipe_created = false;
    bool stream_on_done = false;
    bool ipc_dead = false;
    uint64_t open_msg_id = 0u;
    uint32_t open_rsp_count = 0u;
    uint64_t inflight_req_msg_id = 0u;
    uint32_t pipe_id = 0u;
    uint64_t probe_sm_iova = 0u, init_sm_iova = 0u, ee_r_iova = 0u, ee_w_iova = 0u, ois_iova = 0u;
    uint64_t def_iova = 0u, sns_iova = 0u;
    uint64_t mss_iova = 0u, link_iova = 0u, port_b_iova = 0u, port_iova = 0u, cmd_dma_iova = 0u, ps_iova = 0u;
    uint64_t son_iova = 0u, ext_iova = 0u, hal_iova = 0u, fw_iova = 0u;
    uint64_t raw_iova = 0u, resv_iova = 0u, inter_arr_iova = 0u, mock_mpu_cursor = 0u;
    uint32_t resv_aligned = 0u;
    uint8_t  son_inter_cnt = 0u;
    uint32_t port_b_slot = XRISP_V4L2_AUX_BUF_MAX;
    uint32_t raw_slot = XRISP_V4L2_AUX_BUF_MAX;
    uint32_t hal_slot = XRISP_V4L2_AUX_BUF_MAX;
    uint8_t *mock_hal_meta = NULL;
    size_t mock_hal_len = 0u;
    xrisp_ppm_ap_msg_t req;
    xrisp_ppm_isp_msg_t rsp;
    uint32_t rsp_status = 0u;
    int rc = 0;

    memset(&diag, 0, sizeof(diag));
    memset(&plan, 0, sizeof(plan));
    if (out_stats)
        memset(out_stats, 0, sizeof(*out_stats));
    diag.stage = XRISP_RAW10_STAGE_VALIDATE;

    if (!sess || !opts) {
        rc = -EINVAL;
        goto out_unlocked;
    }
    if (!raw_out && raw_cap > 0u) {
        rc = -EINVAL;
        goto out_unlocked;
    }
    rc = step9_validate_and_normalize(opts, &plan, &diag);
    if (rc != 0)
        goto out_unlocked;
    if (raw_out && raw_cap < (size_t)plan.frame_bytes) {
        rc = -ENOSPC;
        goto out_unlocked;
    }

    prev_in_op = sess_lock_op(sess);
    if (sess->state != XRISP_STATE_CLOSED && sess->state != XRISP_STATE_PROBED) {
        rc = -EBUSY;
        goto out_locked;
    }
    if (opts->power_sensor != 0u && !sess->is_v4l2) {
        rc = -ENOTSUP;
        goto out_locked;
    }
    if ((opts->power_sensor != 0u || sess->is_v4l2)
        && (sess->timeout_ms == 0u || sess->timeout_ms > XRISP_STEP9_MAX_TIMEOUT_MS)) {
        rc = -EINVAL;
        goto out_locked;
    }

    if (step9_check_aborted(opts->abort_flag, &diag)) {
        rc = -EINTR;
        goto out_locked;
    }

    if (sess->is_v4l2) {
        v4l2_ctx_t *vc = (v4l2_ctx_t *)sess->tx_ctx;
        xrisp_abi_timestamp_t ts;
        xrisp_abi_buf_region_t reg;
        uint32_t slot = 0u;
        size_t tmp_len = 0u;
        uint8_t port_buf[XRISP_OS4_PORT_DESC_SIZE];
        uint8_t cam_buf[XRISP_OS4_CAM_BUFFER_SIZE];

        if (!vc || vc->dev_fd < 0 || !vc->isp_powered) {
            rc = -EBADF;
            goto out_locked;
        }
        if (opts->power_sensor != 0u && vc->sensor_powered) {
            rc = -EBUSY;
            goto out_locked;
        }

        /* Step 3b: kernel monotonic timestamp sanity check. */
        diag.stage = XRISP_RAW10_STAGE_TIMESTAMP;
        memset(&ts, 0, sizeof(ts));
        rc = v4l2_ctrl_ioctl_abortable(vc->dev_fd, XRISP_IOC_CAMERA_CMD,
                                       XRISP_CAM_CMD_GET_TIMESTAMP, &ts, sizeof(ts),
                                       opts->abort_flag);
        if (rc != 0) {
            if (rc == -EINTR) diag.interrupted = 1u;
            goto out_locked;
        }
        if (vc->dev_fd < 0 || !vc->isp_powered) {
            rc = -EBADF;
            goto out_locked;
        }
        diag.isp_ts_ns = ts.time_ns;
        if (step9_check_aborted(opts->abort_flag, &diag)) {
            rc = -EINTR;
            goto out_locked;
        }

        /* Step 4: allocate dynamic R82 MPU IOVA region(s) (>= 2, never region 1). */
        diag.stage = XRISP_RAW10_STAGE_ALLOC_REGION;
        {
            /* 16 mandatory buffers + 1 optional _Reserved + 1 optional sensor.bin + 1 optional ois_fw. */
            uint32_t need_aux = 17u
                                + ((opts->sensor_tuning_buf != NULL
                                    && opts->sensor_tuning_len > 0u) ? 1u : 0u)
                                + ((plan.has_ois_fw != 0u) ? 1u : 0u);
            if (vc->aux_buf_count > XRISP_V4L2_AUX_BUF_MAX
                || need_aux > (XRISP_V4L2_AUX_BUF_MAX - vc->aux_buf_count)) {
                rc = -ENOSPC;
                goto out_locked;
            }
        }
        if (v4l2_has_active_probe_state(vc)) {
            rc = v4l2_defer_active_probe_region(vc);
            if (rc != 0)
                goto out_locked;
        }
        memset(&reg, 0, sizeof(reg));
        reg.region_type = XRISP_REGION_TYPE_64MB;
        rc = v4l2_ctrl_ioctl_abortable(vc->dev_fd, XRISP_IOC_CBM_BUF,
                                       XRISP_CBM_OP_ALLOC_IOVA_REGION, &reg, sizeof(reg),
                                       opts->abort_flag);
        if (rc != 0) {
            if (rc == -EINTR) diag.interrupted = 1u;
            goto out_locked;
        }
        if (vc->dev_fd < 0 || !vc->isp_powered) {
            rc = -EBADF;
            goto out_locked;
        }
        if (reg.region < 2u || reg.region >= XRISP_CBM_SHM_REGION_NUM
            || v4l2_probe_region_is_tracked(vc, reg.region)) {
            rc = -EIO;
            goto out_locked;
        }
        /* Record region_id immediately so teardown always tracks even an empty region. */
        vc->probe_region_id = reg.region;
        diag.iova_region_id = reg.region;
        if (step9_check_aborted(opts->abort_flag, &diag)) {
            rc = -EINTR;
            goto v4l2_cleanup;
        }

        if (plan.mpu_plan.split_sensor_tuning != 0u) {
            xrisp_abi_buf_region_t reg128;
            memset(&reg128, 0, sizeof(reg128));
            reg128.region_type = XRISP_REGION_TYPE_128MB;
            rc = v4l2_ctrl_ioctl_abortable(vc->dev_fd, XRISP_IOC_CBM_BUF,
                                           XRISP_CBM_OP_ALLOC_IOVA_REGION, &reg128, sizeof(reg128),
                                           opts->abort_flag);
            if (rc != 0) {
                if (rc == -EINTR) diag.interrupted = 1u;
                goto v4l2_cleanup;
            }
            if (vc->dev_fd < 0 || !vc->isp_powered) {
                rc = -EBADF;
                goto v4l2_cleanup;
            }
            if (reg128.region < 2u || reg128.region >= XRISP_CBM_SHM_REGION_NUM
                || v4l2_probe_region_is_tracked(vc, reg128.region)) {
                rc = -EIO;
                goto v4l2_cleanup;
            }
            vc->tuning_region_id = reg128.region;
            diag.tuning_iova_region_id = reg128.region;
            if (step9_check_aborted(opts->abort_flag, &diag)) {
                rc = -EINTR;
                goto v4l2_cleanup;
            }
        }

        /* Step 5: allocate all R82 CPU-accessible control/meta/tuning buffers in region >= 2. */
        diag.stage = XRISP_RAW10_STAGE_ALLOC_CTRL_BUFS;

        rc = v4l2_alloc_aux_buf(vc, vc->probe_region_id, plan.sm_len, 0u,
                                plan.sm_isolated, plan.sm_len, false, opts->abort_flag, &slot);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        probe_sm_iova = vc->aux_bufs[slot].iova;

        if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; goto v4l2_cleanup; }
        /* Separate fresh RAM copy for ISP_INIT so in-place R82 probe writes do not leak. */
        rc = v4l2_alloc_aux_buf(vc, vc->probe_region_id, plan.sm_len, 0u,
                                plan.sm_isolated, plan.sm_len, false, opts->abort_flag, &slot);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        init_sm_iova = vc->aux_bufs[slot].iova;

        if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; goto v4l2_cleanup; }
        rc = v4l2_alloc_aux_buf(vc, vc->probe_region_id, plan.ee_read_alloc_bytes, 0u,
                                NULL, 0u, false, opts->abort_flag, &slot);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        ee_r_iova = vc->aux_bufs[slot].iova;

        if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; goto v4l2_cleanup; }
        rc = v4l2_alloc_aux_buf(vc, vc->probe_region_id, XRISP_EEPROM_WRITE_ALLOC_BYTES, 0u,
                                NULL, 0u, false, opts->abort_flag, &slot);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        ee_w_iova = vc->aux_bufs[slot].iova;

        if (plan.has_ois_fw != 0u) {
            if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; goto v4l2_cleanup; }
            rc = v4l2_alloc_aux_buf(vc, vc->probe_region_id, plan.ois_alloc_bytes, 0u,
                                    opts->ois_fw_buf, opts->ois_fw_len,
                                    false, opts->abort_flag, &slot);
            if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
            ois_iova = vc->aux_bufs[slot].iova;
            diag.ois_fw_loaded = 1u;
            diag.ois_fw_iova = ois_iova;
        }

        if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; goto v4l2_cleanup; }
        /*
         * Global default.bin -> ISP_INIT slot +87/+95 (mandatory).
         * Relocate all 21 FW trigger-tree modules in-place inside the DMA-mapped MPU copy
         * (never mutating caller's opts->default_tuning_buf), then flush CPU_ACCESS_END.
         */
        rc = v4l2_alloc_aux_buf(vc, vc->probe_region_id, opts->default_tuning_len, 0u,
                                opts->default_tuning_buf, opts->default_tuning_len,
                                true, opts->abort_flag, &slot);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        def_iova = vc->aux_bufs[slot].iova;
        {
            xrisp_tuning_reloc_stats_t drel;
            rc = xrisp_tuning_relocate_fw_triggers(vc->aux_bufs[slot].map,
                                                   opts->default_tuning_len,
                                                   def_iova, XRISP_TUNING_KIND_DEFAULT, &drel);
            if (rc == 0)
                rc = v4l2_flush_aux_buf(vc, slot, opts->abort_flag);
            if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
            diag.default_tuning_reloc_modules = drel.modules_matched;
            diag.default_tuning_reloc_entries = drel.entries_relocated;
            diag.default_tuning_reloc_dedup = drel.entries_dedup_skipped;
            diag.default_tuning_reloc_ptrs = drel.ptrs_relocated;
        }
        diag.default_tuning_iova = def_iova;

        if (opts->sensor_tuning_buf != NULL && opts->sensor_tuning_len > 0u) {
            xrisp_tuning_reloc_stats_t srel;
            uint32_t sns_region = (plan.mpu_plan.split_sensor_tuning != 0u)
                                      ? vc->tuning_region_id
                                      : vc->probe_region_id;
            if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; goto v4l2_cleanup; }
            /* Optional per-camera sensor.bin -> ISP_INIT slot +99/+107 (relocated in MPU copy). */
            rc = v4l2_alloc_aux_buf(vc, sns_region, opts->sensor_tuning_len, 0u,
                                    opts->sensor_tuning_buf, opts->sensor_tuning_len,
                                    true, opts->abort_flag, &slot);
            if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
            sns_iova = vc->aux_bufs[slot].iova;
            rc = xrisp_tuning_relocate_fw_triggers(vc->aux_bufs[slot].map,
                                                   opts->sensor_tuning_len,
                                                   sns_iova, XRISP_TUNING_KIND_SENSOR, &srel);
            if (rc == 0)
                rc = v4l2_flush_aux_buf(vc, slot, opts->abort_flag);
            if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
            diag.sensor_tuning_reloc_modules = srel.modules_matched;
            diag.sensor_tuning_reloc_entries = srel.entries_relocated;
            diag.sensor_tuning_reloc_dedup = srel.entries_dedup_skipped;
            diag.sensor_tuning_reloc_ptrs = srel.ptrs_relocated;
            diag.sensor_tuning_iova = sns_iova;
        }

        if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; goto v4l2_cleanup; }
        /* mss_buf (8 KiB): root hdr + 4 R82-local CBPs (SensorTemp/AfDac/IntOis) + 64B-aligned rings. */
        rc = v4l2_alloc_aux_buf(vc, vc->probe_region_id, XRISP_OS4_MSS_BUF_ALLOC_BYTES, 0u,
                                NULL, 0u, true, opts->abort_flag, &slot);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        mss_iova = vc->aux_bufs[slot].iova;
        rc = xrisp_os4_build_mss_buf_for_cam(mss_iova, plan.cam_id, vc->aux_bufs[slot].map,
                                             vc->aux_bufs[slot].size);
        if (rc == 0) rc = v4l2_flush_aux_buf(vc, slot, opts->abort_flag);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        diag.mss_buf_iova = mss_iova;

        if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; goto v4l2_cleanup; }
        /* link_desc[1..2] */
        rc = v4l2_alloc_aux_buf(vc, vc->probe_region_id, 4096u, 0u,
                                plan.link_bytes, plan.link_bytes_len,
                                false, opts->abort_flag, &slot);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        link_iova = vc->aux_bufs[slot].iova;
        diag.link_iova = link_iova;

        if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; goto v4l2_cleanup; }
        /* port_b (4 KiB MPU buffer for up to 32 x 92 B FW-returned internal port_desc entries). */
        rc = v4l2_alloc_aux_buf(vc, vc->probe_region_id, XRISP_OS4_PORT_B_ALLOC_BYTES, 0u,
                                NULL, 0u, false, opts->abort_flag, &port_b_slot);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        port_b_iova = vc->aux_bufs[port_b_slot].iova;
        diag.port_b_iova = port_b_iova;

        if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; goto v4l2_cleanup; }
        /* ext_port_desc (92 B; +0x0c plane_stride in pixels, +0x54 size in bytes). */
        rc = xrisp_os4_build_port_desc(plan.hal_fmt, plan.width, plan.height,
                                       plan.pixel_stride, plan.height,
                                       plan.hal_node_id, plan.hal_port_id,
                                       port_buf, sizeof(port_buf));
        if (rc != 0) goto v4l2_cleanup;
        rc = v4l2_alloc_aux_buf(vc, vc->probe_region_id, 4096u, 0u,
                                port_buf, sizeof(port_buf), false, opts->abort_flag, &slot);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        port_iova = vc->aux_bufs[slot].iova;
        diag.ext_port_iova = port_iova;

        if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; goto v4l2_cleanup; }
        /* cmd_dma (4 KiB MPU buffer, stock PackCmdDmaBuffer: cnt=64, iova!=0). */
        rc = v4l2_alloc_aux_buf(vc, vc->probe_region_id, XRISP_OS4_CMD_DMA_ALLOC_BYTES, 0u,
                                NULL, 0u, false, opts->abort_flag, &slot);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        cmd_dma_iova = vc->aux_bufs[slot].iova;
        diag.cmd_dma_iova = cmd_dma_iova;

        if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; goto v4l2_cleanup; }
        /* pipe_setting (44 KiB = 0xb000 >= 41,459 B = 0xa1f3, +0x0c = plan.sensor_mode). */
        rc = v4l2_alloc_aux_buf(vc, vc->probe_region_id, XRISP_OS4_PIPE_SETTING_ALLOC_BYTES, 0u,
                                NULL, 0u, true, opts->abort_flag, &slot);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        rc = xrisp_os4_build_pipe_setting_ex(0u, 0u, plan.sensor_mode, 1u, 0u,
                                             vc->aux_bufs[slot].map, vc->aux_bufs[slot].size, &tmp_len);
        if (rc == 0) rc = v4l2_flush_aux_buf(vc, slot, opts->abort_flag);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        ps_iova = vc->aux_bufs[slot].iova;
        diag.pipe_setting_iova = ps_iova;
        diag.pipe_setting_sensor_mode = plan.sensor_mode;

        if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; goto v4l2_cleanup; }
        /* stream_on settings (4 KiB, non-zero IOVA; firmware copies 1B) */
        rc = v4l2_alloc_aux_buf(vc, vc->probe_region_id, XRISP_OS4_STREAM_ON_SETTINGS_ALLOC, 0u,
                                NULL, 0u, false, opts->abort_flag, &slot);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        son_iova = vc->aux_bufs[slot].iova;

        if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; goto v4l2_cleanup; }
        /* hal_meta (128 KiB, 832B root + 8 64B-aligned slots, tag 0x20/0x33/0x36/0x38/0x40) */
        rc = v4l2_alloc_aux_buf(vc, vc->probe_region_id, XRISP_OS4_META_SLAB_ALLOC_BYTES, 0u,
                                NULL, 0u, true, opts->abort_flag, &hal_slot);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        hal_iova = vc->aux_bufs[hal_slot].iova;
        rc = xrisp_os4_build_meta_slab_ex(hal_iova, true, plan.req_id,
                                          (int32_t)plan.cam_id, plan.sensor_mode,
                                          plan.capture_intent, plan.width, plan.height,
                                          plan.fps_min, plan.fps_max,
                                          vc->aux_bufs[hal_slot].map, vc->aux_bufs[hal_slot].size,
                                          &tmp_len);
        if (rc == 0) rc = v4l2_flush_aux_buf(vc, hal_slot, opts->abort_flag);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        diag.hal_meta_iova = hal_iova;

        if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; goto v4l2_cleanup; }
        /* fw_meta (128 KiB, 832B root + 8 zeroed slots) */
        rc = v4l2_alloc_aux_buf(vc, vc->probe_region_id, XRISP_OS4_META_SLAB_ALLOC_BYTES, 0u,
                                NULL, 0u, true, opts->abort_flag, &slot);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        fw_iova = vc->aux_bufs[slot].iova;
        rc = xrisp_os4_build_meta_slab(fw_iova, false, 0, 0, 0u,
                                       vc->aux_bufs[slot].map, vc->aux_bufs[slot].size, &tmp_len);
        if (rc == 0) rc = v4l2_flush_aux_buf(vc, slot, opts->abort_flag);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        diag.fw_meta_iova = fw_iova;

        /* Step 6: RAW10 output buffer in buf_region = 0 (HW DMA SMMU!), sentinel 0x5a. */
        if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; goto v4l2_cleanup; }
        diag.stage = XRISP_RAW10_STAGE_ALLOC_RAW_BUF;
        rc = v4l2_alloc_aux_buf(vc, 0u, plan.frame_bytes, XRISP_STEP9_RAW_SENTINEL_BYTE,
                                NULL, 0u, false, opts->abort_flag, &raw_slot);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        raw_iova = vc->aux_bufs[raw_slot].iova;
        diag.raw_buf_iova = raw_iova;

        if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; goto v4l2_cleanup; }
        /* ext_buf_array (1 x 128B cam_buffer in region >= 2 pointing to raw_iova in region 0). */
        rc = xrisp_os4_build_cam_buffer(raw_iova, plan.hal_fmt, plan.width, plan.height,
                                        plan.pixel_stride, plan.height,
                                        plan.hal_node_id, plan.hal_port_id,
                                        cam_buf, sizeof(cam_buf));
        if (rc != 0) goto v4l2_cleanup;
        rc = v4l2_alloc_aux_buf(vc, vc->probe_region_id, 4096u, 0u,
                                cam_buf, sizeof(cam_buf), false, opts->abort_flag, &slot);
        if (rc != 0) { if (rc == -EINTR) diag.interrupted = 1u; goto v4l2_cleanup; }
        ext_iova = vc->aux_bufs[slot].iova;

        /* Open optional read-only /dev/edr_device watcher. */
        vc->edr_seen = false;
        vc->wdt_evt_seen = false;
        memset(&vc->last_edr, 0, sizeof(vc->last_edr));
        v4l2_close_edr_fd(vc);
        if (opts->enable_edr_diag != 0u) {
            const char *epath = (opts->edr_dev_path && opts->edr_dev_path[0] != '\0')
                                    ? opts->edr_dev_path
                                    : XRISP_EDR_DEV_PATH;
            int efd = open_edr_node_ro(epath);
            if (vc->dev_fd < 0 || !vc->isp_powered) {
                if (efd >= 0) close(efd);
                rc = -EBADF;
                goto v4l2_cleanup;
            }
            if (efd >= 0) {
                struct stat est;
                if (fstat(efd, &est) == 0) {
                    if (S_ISCHR(est.st_mode)) {
                        xrisp_abi_edr_event_t stale;
                        unsigned drain;
                        for (drain = 0u; drain < 16u; ++drain) {
                            if (read_edr_from_fd(efd, &stale) != 0)
                                break;
                        }
                        vc->edr_pollable = true;
                    } else if (S_ISFIFO(est.st_mode)) {
                        vc->edr_pollable = true;
                    } else {
                        vc->edr_pollable = false;
                    }
                }
                if (vc->dev_fd < 0 || !vc->isp_powered) {
                    close(efd);
                    rc = -EBADF;
                    goto v4l2_cleanup;
                }
                vc->edr_fd = efd;
            }
        }

        if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; goto v4l2_cleanup; }

        /* Step 7: SENSOR_POWER_UP only after all CBM buffers are mapped & flushed. */
        if (opts->power_sensor != 0u) {
            int pu_rc;
            diag.stage = XRISP_RAW10_STAGE_SENSOR_POWER_UP;
            pu_rc = v4l2_sensor_power_ioctl(vc, plan.cam_id, true, &plan.pu_seq, opts->abort_flag);
            diag.power_up_rc = pu_rc;
            if (pu_rc != 0) {
                if (pu_rc == -EINTR) diag.interrupted = 1u;
                rc = pu_rc;
                goto v4l2_cleanup;
            }
            if (vc->dev_fd < 0 || !vc->isp_powered) {
                rc = -EBADF;
                goto v4l2_cleanup;
            }
            vc->sensor_powered = true;
            vc->powered_cam_id = plan.cam_id;
            vc->powered_down_seq = plan.pd_seq;
            vc->has_powered_down_seq = true;
            diag.sensor_powered = 1u;
        }
        vc->active_abort_flag = opts->abort_flag;
    } else {
        /* Custom/mock transport: deterministic synthetic MPU (>=0x40000000) & HW DMA IOVAs. */
        uint64_t cursor = (uint64_t)XRISP_CBM_SHM_IOVA_BASE;
        probe_sm_iova = step9_bump_iova(&cursor, plan.sm_len);
        init_sm_iova  = step9_bump_iova(&cursor, plan.sm_len);
        ee_r_iova     = step9_bump_iova(&cursor, plan.ee_read_alloc_bytes);
        ee_w_iova     = step9_bump_iova(&cursor, XRISP_EEPROM_WRITE_ALLOC_BYTES);
        if (plan.has_ois_fw != 0u) {
            ois_iova = step9_bump_iova(&cursor, plan.ois_alloc_bytes);
            diag.ois_fw_loaded = 1u;
            diag.ois_fw_iova = ois_iova;
        }
        def_iova      = step9_bump_iova(&cursor, opts->default_tuning_len);
        if (opts->sensor_tuning_len > 0u) {
            if (plan.mpu_plan.split_sensor_tuning != 0u) {
                sns_iova = (uint64_t)XRISP_CBM_SHM_IOVA_BASE
                           + 14ULL * (uint64_t)XRISP_CBM_REGION_64MB_SIZE;
                diag.tuning_iova_region_id = 16u;
            } else {
                sns_iova = step9_bump_iova(&cursor, opts->sensor_tuning_len);
            }
        }
        mss_iova      = step9_bump_iova(&cursor, XRISP_OS4_MSS_BUF_ALLOC_BYTES);
        link_iova     = step9_bump_iova(&cursor, 4096u);
        port_b_iova   = step9_bump_iova(&cursor, XRISP_OS4_PORT_B_ALLOC_BYTES);
        port_iova     = step9_bump_iova(&cursor, 4096u);
        cmd_dma_iova  = step9_bump_iova(&cursor, XRISP_OS4_CMD_DMA_ALLOC_BYTES);
        ps_iova       = step9_bump_iova(&cursor, XRISP_OS4_PIPE_SETTING_ALLOC_BYTES);
        son_iova      = step9_bump_iova(&cursor, XRISP_OS4_STREAM_ON_SETTINGS_ALLOC);
        ext_iova      = step9_bump_iova(&cursor, 4096u);
        hal_iova      = step9_bump_iova(&cursor, XRISP_OS4_META_SLAB_ALLOC_BYTES);
        fw_iova       = step9_bump_iova(&cursor, XRISP_OS4_META_SLAB_ALLOC_BYTES);
        mock_mpu_cursor = cursor;
        raw_iova      = 0x10000000ULL;

        mock_hal_meta = (uint8_t *)malloc(XRISP_OS4_META_SLAB_ALLOC_BYTES);
        if (!mock_hal_meta) {
            rc = -ENOMEM;
            goto out_locked;
        }
        rc = xrisp_os4_build_meta_slab_ex(hal_iova, true, plan.req_id,
                                          (int32_t)plan.cam_id, plan.sensor_mode,
                                          plan.capture_intent, plan.width, plan.height,
                                          plan.fps_min, plan.fps_max,
                                          mock_hal_meta, XRISP_OS4_META_SLAB_ALLOC_BYTES,
                                          &mock_hal_len);
        if (rc != 0)
            goto out_locked;

        diag.raw_buf_iova = raw_iova;
        diag.default_tuning_iova = def_iova;
        diag.sensor_tuning_iova = sns_iova;
        diag.hal_meta_iova = hal_iova;
        diag.fw_meta_iova = fw_iova;
        diag.pipe_setting_iova = ps_iova;
        diag.pipe_setting_sensor_mode = plan.sensor_mode;
        diag.mss_buf_iova = mss_iova;
        diag.link_iova = link_iova;
        diag.port_b_iova = port_b_iova;
        diag.ext_port_iova = port_iova;
        diag.cmd_dma_iova = cmd_dma_iova;
    }

    /* Step 8: ISP_PROBE (0x01, 99 B) -> 0x100 probe_result == 0 (required before ISP_INIT). */
    if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; ipc_dead = true; goto step15_teardown; }
    {
        xrisp_ppm_probe_cfg_t pcfg;
        diag.stage = XRISP_RAW10_STAGE_PROBE;
        memset(&pcfg, 0, sizeof(pcfg));
        pcfg.cam_id = plan.cam_id;
        memcpy(pcfg.fuse_id, plan.fuse_id, sizeof(pcfg.fuse_id));
        pcfg.eeprom_read_addr = ee_r_iova;
        pcfg.eeprom_read_size = plan.ee_read_wire_bytes;
        pcfg.eeprom_write_addr = ee_w_iova;
        pcfg.eeprom_write_size = XRISP_EEPROM_WRITE_WIRE_BYTES;
        pcfg.sensor_bin_addr = probe_sm_iova;
        pcfg.sensor_bin_size = (uint32_t)plan.sm_len;
        pcfg.ois_fw_addr = ois_iova;
        pcfg.ois_fw_size = plan.ois_wire_bytes;
        if (plan.with_eeprom != 0u) {
            rc = xrisp_ppm_build_probe_ex(alloc_msg_id_locked(sess), &pcfg,
                                          plan.sm_meta.eeprom_bus_type,
                                          plan.sm_meta.eeprom_start_addr, &req);
        } else {
            rc = xrisp_ppm_build_probe(alloc_msg_id_locked(sess), &pcfg, &req);
        }
        if (rc == 0)
            rc = roundtrip_sync_raw_locked(sess, &req, XRISP_RSP_PROBE, &rsp, &rsp_status);
        if (rc != 0) {
            if (rc == -EINTR) diag.interrupted = 1u;
            ipc_dead = true;
            goto step15_teardown;
        }
        diag.probe_result_mask = rsp_status;
        if (rsp_status != XRISP_PROBE_RES_OK) {
            rc = -EREMOTEIO;
            goto step15_teardown;
        }
        sess->cam_id = plan.cam_id;
        sess->state = XRISP_STATE_PROBED;
    }

    /* Step 9: ISP_OPEN (0x02, 33 B) -> 0x101 status == 0. */
    if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; ipc_dead = true; goto step15_teardown; }
    {
        xrisp_os4_open_param_t ocfg;
        diag.stage = XRISP_RAW10_STAGE_OPEN;
        memset(&ocfg, 0, sizeof(ocfg));
        ocfg.mode = XRISP_OS4_OPEN_MODE_NORMAL;
        ocfg.scene = XRISP_OS4_OPEN_SCENE_NORMAL;
        ocfg.mss_buf_iova = mss_iova;
        ocfg.mss_buf_size = XRISP_OS4_MSS_BUF_ALLOC_BYTES;
        rc = xrisp_ppm_build_open_os4(alloc_msg_id_locked(sess), &ocfg, &req);
        if (rc == 0)
            rc = roundtrip_sync_locked(sess, &req, XRISP_RSP_OPEN, NULL);
        if (rc != 0) {
            if (rc == -EINTR) diag.interrupted = 1u;
            if (is_fatal_transport_err(rc) || rc == -ETIMEDOUT || rc == -EINTR || rc == -EIO)
                ipc_dead = true;
            goto step15_teardown;
        }
        isp_opened = true;
        open_msg_id = req.msg_id;
        open_rsp_count = 1u;
        sess->state = XRISP_STATE_OPENED;
    }

    /* Step 10: ISP_INIT (0x03, 445 B, +87/+95=default.bin, +99/+107=optional sensor.bin). */
    if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; ipc_dead = true; goto step15_teardown; }
    {
        xrisp_os4_init_slot_t icfg;
        bool dup_open_err = false;
        diag.stage = XRISP_RAW10_STAGE_INIT;
        memset(&icfg, 0, sizeof(icfg));
        icfg.cam_id = plan.cam_id;
        icfg.cam_module_en = 1u;
        icfg.iqm_en = 1u;
        icfg.eeprom_write_iova = ee_w_iova;
        icfg.eeprom_write_size = XRISP_EEPROM_WRITE_WIRE_BYTES;
        icfg.eeprom_read_iova = ee_r_iova;
        icfg.eeprom_read_size = plan.ee_read_wire_bytes;
        icfg.sensor_bin_iova = init_sm_iova;
        icfg.sensor_bin_size = (uint32_t)plan.sm_len;
        icfg.ois_fw_iova = ois_iova;
        icfg.ois_fw_size = plan.ois_wire_bytes;
        icfg.default_tuning_iova = def_iova;
        icfg.default_tuning_size = (uint32_t)opts->default_tuning_len;
        icfg.sensor_tuning_iova = sns_iova;
        icfg.sensor_tuning_size = (uint32_t)opts->sensor_tuning_len;
        if (plan.with_eeprom != 0u) {
            rc = xrisp_ppm_build_init_os4_ex(alloc_msg_id_locked(sess), &icfg,
                                             plan.sm_meta.eeprom_bus_type,
                                             plan.sm_meta.eeprom_start_addr, &req);
        } else {
            rc = xrisp_ppm_build_init_os4(alloc_msg_id_locked(sess), &icfg, &req);
        }
        if (rc == 0) {
            rsp_status = 0u;
            rc = step9_roundtrip_locked(sess, &req, XRISP_RSP_INIT,
                                        open_msg_id, &open_rsp_count, 0u,
                                        sess->timeout_ms, NULL, &rsp_status, &dup_open_err);
            if (rc == 0 && rsp_status != 0u)
                rc = -EREMOTEIO;
        }
        if (rc != 0) {
            if (rc == -EINTR) diag.interrupted = 1u;
            if (dup_open_err || is_fatal_transport_err(rc) || rc == -ETIMEDOUT
                || rc == -EINTR || rc == -EIO)
                ipc_dead = true;
            goto step15_teardown;
        }
        sess->state = XRISP_STATE_INITIALIZED;
    }

    /* Step 11: ISP_CREATE_PIPE (0x04, 127 B) -> parse 0x103 (21 B) + dynamic inter_bufs + _Reserved buf. */
    if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; ipc_dead = true; goto step15_teardown; }
    {
        xrisp_os4_create_pipe_param_t cpcfg;
        xrisp_os4_rsp_create_pipe_t cprsp;
        bool dup_open_err = false;
        diag.stage = XRISP_RAW10_STAGE_CREATE_PIPE;
        memset(&cpcfg, 0, sizeof(cpcfg));
        cpcfg.cam_id = plan.cam_id;
        step9_format_pipe_name(plan.cam_id, cpcfg.pipe_name);
        cpcfg.link_cnt = plan.link_count;
        cpcfg.link_iova = link_iova;
        cpcfg.port_b_cnt = XRISP_OS4_PORT_B_DESC_CNT;
        cpcfg.port_b_iova = port_b_iova;
        cpcfg.ext_port_cnt = 1u;
        cpcfg.ext_port_iova = port_iova;
        cpcfg.cmd_dma_cnt = XRISP_OS4_CMD_DMA_CNT;
        cpcfg.cmd_dma_iova = cmd_dma_iova;
        cpcfg.pipe_setting_iova = ps_iova;
        /* tuning_mode_key[7] stays 0 (never 0xff); fw_meta_section_index[8] = {0..0} -> entry[0]. */
        xrisp_os4_fill_default_fw_meta_section_index(cpcfg.fw_meta_section_index);
        rc = xrisp_ppm_build_create_pipe_os4(alloc_msg_id_locked(sess), &cpcfg, &req);
        if (rc == 0) {
            /* Snapshot exact 127 B wire sub-payload before send so EDR forensics always has it. */
            memcpy(diag.pipe_name, cpcfg.pipe_name, sizeof(diag.pipe_name));
            diag.pipe_setting_sensor_mode = plan.sensor_mode;
            diag.port_b_cnt = cpcfg.port_b_cnt;
            diag.cmd_dma_cnt = cpcfg.cmd_dma_cnt;
            memcpy(diag.fw_meta_section_index, cpcfg.fw_meta_section_index,
                   sizeof(diag.fw_meta_section_index));
            memcpy(diag.create_pipe_payload, req.payload, sizeof(diag.create_pipe_payload));
            diag.has_create_pipe_payload = 1u;
            rc = step9_roundtrip_locked(sess, &req, XRISP_RSP_CREATE_PIPE,
                                        open_msg_id, &open_rsp_count, 0u,
                                        sess->timeout_ms, &rsp, &rsp_status, &dup_open_err);
        }
        if (rc != 0) {
            if (rc == -EINTR) diag.interrupted = 1u;
            if (dup_open_err || is_fatal_transport_err(rc) || rc == -ETIMEDOUT
                || rc == -EINTR || rc == -EIO)
                ipc_dead = true;
            goto step15_teardown;
        }
        rc = xrisp_ppm_parse_rsp_create_pipe_os4(&rsp, &cprsp);
        if (rc != 0) {
            sess->stats.rx_bad_frames++;
            goto step15_teardown;
        }
        if (cprsp.status != 0) {
            sess->stats.last_isp_status = (uint32_t)cprsp.status;
            rc = -EREMOTEIO;
            goto step15_teardown;
        }
        pipe_id = cprsp.pipe_id;
        pipe_created = true;
        sess->pipe_id = (uint8_t)pipe_id;
        sess->state = XRISP_STATE_PIPE_CREATED;
        diag.pipe_id = pipe_id;
        diag.inter_buf_cnt = cprsp.inter_buf_cnt;
        diag.inter_buf_desc_iova = cprsp.inter_buf_desc_iova;
        diag.reserved_buf_size_fw = cprsp.reserved_buf_size;

        if (cprsp.inter_buf_cnt != 0u) {
            /*
             * Stock librcam.node.cfe.so AllocStreamOnFwBuffer (@ 0x82cbc) / PackInternalBuffer
             * (@ 0x83e00) + isp_firmware ppl_streamon (@ 0x8005d550..0x8005d79c):
             *   - inter_buf_array (inter_buf_cnt x 128 B cam_buffer): 4 KiB MPU (region >= 2).
             *   - FE:65/66 (out_fe_ae_stat0/1): MPU (region >= 2, cache-invalidated by R82).
             *   - All other internal ports: HW DMA (region = 0).
             */
            diag.stage = XRISP_RAW10_STAGE_ALLOC_INTER_BUFS;
            if (cprsp.inter_buf_cnt > XRISP_OS4_INTER_BUF_MAX) {
                rc = -ERANGE;
                goto step15_teardown;
            }
            if (cprsp.inter_buf_desc_iova != port_b_iova) {
                sess->stats.rx_bad_frames++;
                rc = -EPROTO;
                goto step15_teardown;
            }
            if (sess->is_v4l2) {
                v4l2_ctx_t *vc = (v4l2_ctx_t *)sess->tx_ctx;
                uint8_t raw_descs[XRISP_OS4_INTER_BUF_MAX * XRISP_OS4_PORT_DESC_SIZE];
                xrisp_os4_port_desc_t pdescs[XRISP_OS4_INTER_BUF_MAX];
                uint32_t al_sizes[XRISP_OS4_INTER_BUF_MAX];
                bool need_mpus[XRISP_OS4_INTER_BUF_MAX];
                uint64_t next_mpu;
                uint64_t mpu_bytes = 0u;
                uint64_t dma_bytes = 0u;
                uint32_t mpu_cnt = 0u;
                uint32_t dma_cnt = 0u;
                uint32_t dyn_need;
                uint32_t arr_slot = XRISP_V4L2_AUX_BUF_MAX;
                size_t desc_bytes = (size_t)cprsp.inter_buf_cnt * XRISP_OS4_PORT_DESC_SIZE;
                uint8_t idx;

                if (!vc || vc->dev_fd < 0 || !vc->isp_powered
                    || port_b_slot >= XRISP_V4L2_AUX_BUF_MAX
                    || !vc->aux_bufs[port_b_slot].map
                    || vc->aux_bufs[port_b_slot].size < desc_bytes) {
                    rc = -EBADF;
                    ipc_dead = true;
                    goto step15_teardown;
                }
                dyn_need = (uint32_t)cprsp.inter_buf_cnt + 1u
                           + ((cprsp.reserved_buf_size > 0u) ? 1u : 0u);
                if (vc->aux_buf_count > XRISP_V4L2_AUX_BUF_MAX
                    || dyn_need > (XRISP_V4L2_AUX_BUF_MAX - vc->aux_buf_count)) {
                    rc = -ENOSPC;
                    goto step15_teardown;
                }
                rc = v4l2_begin_cpu_access_aux_buf(vc, port_b_slot, opts->abort_flag);
                if (rc != 0) {
                    if (rc == -EINTR) { diag.interrupted = 1u; ipc_dead = true; }
                    if (rc == -EBADF) ipc_dead = true;
                    goto step15_teardown;
                }
                memcpy(raw_descs, vc->aux_bufs[port_b_slot].map, desc_bytes);

                /* Pre-parse all descriptors and verify primary 46 MiB MPU budget before allocating. */
                next_mpu = diag.primary_mpu_bytes;
                if (next_mpu > (uint64_t)XRISP_CBM_REGION_64MB_SIZE - XRISP_OS4_INTER_BUF_ARRAY_ALLOC_BYTES) {
                    rc = -EFBIG;
                    goto step15_teardown;
                }
                next_mpu += (uint64_t)XRISP_OS4_INTER_BUF_ARRAY_ALLOC_BYTES;

                for (idx = 0u; idx < cprsp.inter_buf_cnt; ++idx) {
                    const uint8_t *rp = raw_descs + (size_t)idx * XRISP_OS4_PORT_DESC_SIZE;
                    uint64_t al_sz;
                    uint64_t pg_sz;

                    rc = xrisp_os4_parse_port_desc(rp, XRISP_OS4_PORT_DESC_SIZE, &pdescs[idx]);
                    if (rc != 0)
                        goto step15_teardown;
                    al_sz = ((uint64_t)pdescs[idx].size + (XRISP_OS4_INTER_BUF_ALIGN_BYTES - 1u))
                            & ~(uint64_t)(XRISP_OS4_INTER_BUF_ALIGN_BYTES - 1u);
                    pg_sz = (al_sz + 4095ULL) & ~4095ULL;
                    if (al_sz == 0u || pg_sz > (uint64_t)XRISP_VDEV_MAX_PAYLOAD) {
                        rc = -EFBIG;
                        goto step15_teardown;
                    }
                    al_sizes[idx] = (uint32_t)al_sz;
                    need_mpus[idx] = xrisp_os4_inter_buf_needs_mpu(&pdescs[idx]);
                    if (need_mpus[idx]) {
                        if (pg_sz > (uint64_t)XRISP_CBM_REGION_64MB_SIZE - next_mpu) {
                            rc = -EFBIG;
                            goto step15_teardown;
                        }
                        next_mpu += pg_sz;
                    }
                }

                if (step9_check_aborted(opts->abort_flag, &diag)) {
                    rc = -EINTR;
                    ipc_dead = true;
                    goto step15_teardown;
                }
                rc = v4l2_alloc_aux_buf(vc, vc->probe_region_id,
                                        XRISP_OS4_INTER_BUF_ARRAY_ALLOC_BYTES, 0u,
                                        NULL, 0u, true, opts->abort_flag, &arr_slot);
                if (rc != 0) {
                    if (rc == -EINTR) { diag.interrupted = 1u; ipc_dead = true; }
                    if (rc == -EBADF) ipc_dead = true;
                    goto step15_teardown;
                }

                for (idx = 0u; idx < cprsp.inter_buf_cnt; ++idx) {
                    const uint8_t *rp = raw_descs + (size_t)idx * XRISP_OS4_PORT_DESC_SIZE;
                    uint32_t ib_region = need_mpus[idx] ? vc->probe_region_id : 0u;
                    uint32_t ib_slot = 0u;

                    if (step9_check_aborted(opts->abort_flag, &diag)) {
                        rc = -EINTR;
                        ipc_dead = true;
                        goto step15_teardown;
                    }
                    rc = v4l2_alloc_aux_buf(vc, ib_region, al_sizes[idx], 0u,
                                            NULL, 0u, false, opts->abort_flag, &ib_slot);
                    if (rc != 0) {
                        if (rc == -EINTR) { diag.interrupted = 1u; ipc_dead = true; }
                        if (rc == -EBADF) ipc_dead = true;
                        goto step15_teardown;
                    }
                    if (vc->dev_fd < 0 || !vc->isp_powered || !vc->aux_bufs[arr_slot].map) {
                        rc = -EBADF;
                        ipc_dead = true;
                        goto step15_teardown;
                    }
                    rc = xrisp_os4_pack_inter_cam_buffer(
                        vc->aux_bufs[ib_slot].iova,
                        (uint32_t)vc->aux_bufs[ib_slot].size,
                        rp,
                        vc->aux_bufs[arr_slot].map + (size_t)idx * XRISP_OS4_CAM_BUFFER_SIZE,
                        XRISP_OS4_CAM_BUFFER_SIZE);
                    if (rc != 0)
                        goto step15_teardown;
                    if (need_mpus[idx]) {
                        mpu_cnt++;
                        mpu_bytes += (uint64_t)vc->aux_bufs[ib_slot].size;
                    } else {
                        dma_cnt++;
                        dma_bytes += (uint64_t)vc->aux_bufs[ib_slot].size;
                    }
                }

                rc = v4l2_flush_aux_buf(vc, arr_slot, opts->abort_flag);
                if (rc != 0) {
                    if (rc == -EINTR) { diag.interrupted = 1u; ipc_dead = true; }
                    if (rc == -EBADF) ipc_dead = true;
                    goto step15_teardown;
                }
                inter_arr_iova = vc->aux_bufs[arr_slot].iova;
                son_inter_cnt = cprsp.inter_buf_cnt;
                diag.inter_buf_array_iova = inter_arr_iova;
                diag.inter_buf_mpu_count = mpu_cnt;
                diag.inter_buf_mpu_bytes = mpu_bytes;
                diag.inter_buf_dma_count = dma_cnt;
                diag.inter_buf_dma_bytes = dma_bytes;
                diag.primary_mpu_bytes = next_mpu;
                diag.mpu_total_bytes = next_mpu + diag.tuning_mpu_bytes;
            } else {
                /* Custom/mock transport: mirror stock OS4 FE:65 (0xd01b0 -> 0xd1000 pg) MPU budget. */
                const uint64_t mock_fe65_pg = 0xd1000ULL;
                uint64_t next_mpu = diag.primary_mpu_bytes;
                uint64_t need_data = (uint64_t)cprsp.inter_buf_cnt * mock_fe65_pg;
                uint8_t idx;

                if (next_mpu > (uint64_t)XRISP_CBM_REGION_64MB_SIZE - XRISP_OS4_INTER_BUF_ARRAY_ALLOC_BYTES) {
                    rc = -EFBIG;
                    goto step15_teardown;
                }
                next_mpu += (uint64_t)XRISP_OS4_INTER_BUF_ARRAY_ALLOC_BYTES;
                if (need_data > (uint64_t)XRISP_CBM_REGION_64MB_SIZE - next_mpu) {
                    rc = -EFBIG;
                    goto step15_teardown;
                }
                next_mpu += need_data;
                inter_arr_iova = step9_bump_iova(&mock_mpu_cursor,
                                                 XRISP_OS4_INTER_BUF_ARRAY_ALLOC_BYTES);
                for (idx = 0u; idx < cprsp.inter_buf_cnt; ++idx)
                    (void)step9_bump_iova(&mock_mpu_cursor, (size_t)mock_fe65_pg);
                son_inter_cnt = cprsp.inter_buf_cnt;
                diag.inter_buf_array_iova = inter_arr_iova;
                diag.inter_buf_mpu_count = (uint32_t)cprsp.inter_buf_cnt;
                diag.inter_buf_mpu_bytes = need_data;
                diag.inter_buf_dma_count = 0u;
                diag.inter_buf_dma_bytes = 0u;
                diag.primary_mpu_bytes = next_mpu;
                diag.mpu_total_bytes = next_mpu + diag.tuning_mpu_bytes;
            }
        }
        if (cprsp.reserved_buf_size > 0u) {
            uint64_t r_al;
            /*
             * Per stock librcam.node.cfe.so @ 0x832d8 -> librcam_buf_firmware.so @ 0x1a170
             * (FwBufMgr::RpcAllocBuf: flags=0x24, region=0) and isp_firmware @ 0x8005d7a4
             * (no R82 cache invalidate), _Reserved is HW DMA scratch in buf_region = 0,
             * NOT inside the 46 MiB R82 MPU dynamic region.
             */
            diag.stage = XRISP_RAW10_STAGE_ALLOC_RESV_BUF;
            r_al = ((uint64_t)cprsp.reserved_buf_size + (XRISP_STEP9_RESV_ALIGN_BYTES - 1u))
                   & ~(uint64_t)(XRISP_STEP9_RESV_ALIGN_BYTES - 1u);
            if (r_al == 0u || r_al > (uint64_t)XRISP_VDEV_MAX_PAYLOAD) {
                rc = -EFBIG;
                goto step15_teardown;
            }
            resv_aligned = (uint32_t)r_al;
            if (sess->is_v4l2) {
                v4l2_ctx_t *vc = (v4l2_ctx_t *)sess->tx_ctx;
                uint32_t rslot = 0u;
                rc = v4l2_alloc_aux_buf(vc, 0u, resv_aligned, 0u,
                                        NULL, 0u, false, opts->abort_flag, &rslot);
                if (rc != 0) {
                    if (rc == -EINTR) { diag.interrupted = 1u; ipc_dead = true; }
                    if (rc == -EBADF) ipc_dead = true;
                    goto step15_teardown;
                }
                resv_iova = vc->aux_bufs[rslot].iova;
            } else {
                resv_iova = raw_iova + (((uint64_t)plan.frame_bytes + 4095ULL) & ~4095ULL);
            }
            diag.reserved_buf_alloc_bytes = resv_aligned;
            diag.resv_buf_iova = resv_iova;
        }
    }

    /* Step 12: ISP_STREAM_ON (0x05, 33 B) -> 0x104 status == 0. */
    if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; ipc_dead = true; goto step15_teardown; }
    {
        xrisp_os4_stream_on_param_t soncfg;
        bool dup_open_err = false;
        diag.stage = XRISP_RAW10_STAGE_STREAM_ON;
        memset(&soncfg, 0, sizeof(soncfg));
        soncfg.pipe_id = pipe_id;
        soncfg.inter_buf_cnt = son_inter_cnt;
        soncfg.inter_buf_iova = inter_arr_iova;
        soncfg.resv_buf_iova = resv_iova;
        soncfg.resv_buf_size = resv_aligned;
        soncfg.settings_iova = son_iova;
        rc = xrisp_ppm_build_stream_on_os4(alloc_msg_id_locked(sess), &soncfg, &req);
        if (rc == 0) {
            rsp_status = 0u;
            rc = step9_roundtrip_locked(sess, &req, XRISP_RSP_STREAM_ON,
                                        open_msg_id, &open_rsp_count, 0u,
                                        sess->timeout_ms, NULL, &rsp_status, &dup_open_err);
            if (rc == 0 && rsp_status != 0u)
                rc = -EREMOTEIO;
        }
        if (rc != 0) {
            if (rc == -EINTR) diag.interrupted = 1u;
            if (dup_open_err || is_fatal_transport_err(rc) || rc == -ETIMEDOUT
                || rc == -EINTR || rc == -EIO)
                ipc_dead = true;
            goto step15_teardown;
        }
        stream_on_done = true;
        sess->state = XRISP_STATE_STREAMING;
    }

    /* Step 13: ISP_REQUEST (0x06, 50 B) -> wait 0x03 (63 B), tolerate 0x04 (28 B) & 0x10000. */
    if (step9_check_aborted(opts->abort_flag, &diag)) { rc = -EINTR; ipc_dead = true; goto step15_teardown; }
    {
        xrisp_os4_request_param_t rcfg;
        const uint8_t *hm_ptr;
        size_t hm_len;
        uint64_t deadline = compute_deadline_ms(sess->timeout_ms);
        uint32_t iter;

        diag.stage = XRISP_RAW10_STAGE_REQUEST;
        memset(&rcfg, 0, sizeof(rcfg));
        rcfg.pipe_id = pipe_id;
        rcfg.req_id = plan.req_id;
        rcfg.cur_sensor_mode = plan.sensor_mode;
        rcfg.hal_meta_iova = hal_iova;
        rcfg.fw_meta_iova = fw_iova;
        rcfg.ext_buf_cnt = 1u;
        rcfg.ext_buf_array_iova = ext_iova;
        rc = xrisp_ppm_build_request_os4(alloc_msg_id_locked(sess), &rcfg, &req);
        if (rc != 0)
            goto step15_teardown;

        if (sess->is_v4l2) {
            v4l2_ctx_t *vc = (v4l2_ctx_t *)sess->tx_ctx;
            if (!vc || hal_slot >= XRISP_V4L2_AUX_BUF_MAX || !vc->aux_bufs[hal_slot].map) {
                rc = -EBADF;
                ipc_dead = true;
                goto step15_teardown;
            }
            hm_ptr = vc->aux_bufs[hal_slot].map;
            hm_len = vc->aux_bufs[hal_slot].size;
        } else {
            hm_ptr = mock_hal_meta;
            hm_len = mock_hal_len;
        }
        rc = xrisp_os4_verify_mode_consistency(&req, hm_ptr, hm_len, hal_iova);
        if (rc != 0)
            goto step15_teardown;

        rc = send_ap_msg_locked(sess, &req, sess->timeout_ms);
        if (rc != 0) {
            if (rc == -EINTR) diag.interrupted = 1u;
            ipc_dead = true;
            goto step15_teardown;
        }
        inflight_req_msg_id = req.msg_id;
        sess->next_frame_id = plan.req_id;

        for (iter = 0u; iter < XRISP_MAX_REQUEST_EVENTS; ++iter) {
            uint32_t rem = remaining_u32_ms(deadline);
            if (rem == 0u && iter > 0u) {
                rc = -ETIMEDOUT;
                ipc_dead = true;
                goto step15_teardown;
            }
            rc = recv_isp_msg_locked(sess, &rsp, (rem == 0u) ? 1u : rem);
            if (rc != 0) {
                if (rc == -EINTR) diag.interrupted = 1u;
                if (is_fatal_transport_err(rc) || rc == -ETIMEDOUT || rc == -EINTR || rc == -EIO)
                    ipc_dead = true;
                goto step15_teardown;
            }
            if (rsp.opcode == XRISP_NTF_FAST_MESSAGE) {
                xrisp_ppm_shutter_notify_t ntf;
                record_notify_locked(sess, &rsp);
                if (xrisp_ppm_parse_shutter_notify(&rsp, &ntf) == 0
                    && ntf.cam_id == plan.cam_id && ntf.frame_id == plan.req_id)
                    diag.shutter_ts_ns = ntf.timestamp_ns;
                continue;
            }
            {
                bool consumed = false;
                bool dup_open_err = false;
                rc = step9_handle_dup_open_rsp(sess, &rsp, open_msg_id, &open_rsp_count,
                                               &consumed, &dup_open_err);
                if (consumed) {
                    if (rc != 0) {
                        if (dup_open_err)
                            ipc_dead = true;
                        goto step15_teardown;
                    }
                    continue;
                }
            }
            if (rsp.msg_id != req.msg_id) {
                sess->stats.rx_bad_frames++;
                rc = -EPROTO;
                goto step15_teardown;
            }
            if (rsp.opcode == XRISP_RSP_REQUEST_PARTIAL_META_DONE) {
                xrisp_os4_rsp_partial_meta_done_t pm;
                rc = xrisp_ppm_parse_rsp_partial_meta_done_os4(&rsp, &pm);
                if (rc != 0 || pm.req_id != plan.req_id) {
                    sess->stats.rx_bad_frames++;
                    rc = -EPROTO;
                    goto step15_teardown;
                }
                diag.partial_meta_done_count++;
                continue;
            }
            if (rsp.opcode == XRISP_RSP_REQUEST_DONE) {
                xrisp_os4_rsp_request_done_t rd;
                bool meta_id_ok;
                rc = xrisp_ppm_parse_rsp_request_done_os4(&rsp, &rd);
                meta_id_ok = (rc == 0)
                             && (rd.meta_req_id == plan.req_id
                                 || (rd.status != 0u && rd.meta_req_id == 0u));
                if (rc != 0 || rd.req_id != plan.req_id || !meta_id_ok
                    || rd.pipe_id != pipe_id
                    || (rd.status == 0u && rd.buf_cnt == 0u)) {
                    sess->stats.rx_bad_frames++;
                    rc = -EPROTO;
                    goto step15_teardown;
                }
                diag.got_request_done = 1u;
                inflight_req_msg_id = 0u;
                diag.request_done_buf_cnt = rd.buf_cnt;
                diag.request_done_status = rd.status;
                diag.request_done_pipe_id = rd.pipe_id;
                sess->stats.last_isp_status = rd.status;
                break;
            }
            /* Unexpected opcode (0x01/0x02 are merged into 0x03 on OS4 firmware). */
            sess->stats.rx_bad_frames++;
            rc = -EPROTO;
            goto step15_teardown;
        }
        if (!diag.got_request_done) {
            rc = -ELOOP;
            ipc_dead = true;
            goto step15_teardown;
        }
        if (diag.request_done_status != 0u) {
            rc = -EREMOTEIO;
            goto step15_teardown;
        }
    }

    /* Step 14: invalidate AP cache (CPU_ACCESS_BEGIN) and read back RAW10 output buffer. */
    diag.stage = XRISP_RAW10_STAGE_READBACK;
    if (sess->is_v4l2) {
        v4l2_ctx_t *vc = (v4l2_ctx_t *)sess->tx_ctx;
        xrisp_abi_buf_cache_t cache;
        if (!vc || vc->dev_fd < 0 || raw_slot >= XRISP_V4L2_AUX_BUF_MAX
            || vc->aux_bufs[raw_slot].handle == 0u || !vc->aux_bufs[raw_slot].map
            || vc->aux_bufs[raw_slot].size < (size_t)plan.frame_bytes) {
            rc = -EBADF;
            ipc_dead = true;
            goto step15_teardown;
        }
        memset(&cache, 0, sizeof(cache));
        cache.buf_handle = vc->aux_bufs[raw_slot].handle;
        cache.is_partial = 0u;
        rc = v4l2_ctrl_ioctl_abortable(vc->dev_fd, XRISP_IOC_CBM_BUF,
                                       XRISP_CBM_OP_CPU_ACCESS_BEGIN, &cache, sizeof(cache),
                                       opts->abort_flag);
        if (rc != 0) {
            if (rc == -EINTR) { diag.interrupted = 1u; ipc_dead = true; }
            goto step15_teardown;
        }
        if (vc->dev_fd < 0 || !vc->aux_bufs[raw_slot].map) {
            rc = -EBADF;
            ipc_dead = true;
            goto step15_teardown;
        }
        atomic_thread_fence(memory_order_acquire);
        if (raw_out)
            memcpy(raw_out, vc->aux_bufs[raw_slot].map, plan.frame_bytes);
        diag.raw_bytes_read = plan.frame_bytes;
        if (out_stats) {
            rc = step9_compute_stats_from_raw(vc->aux_bufs[raw_slot].map, plan.frame_bytes,
                                              plan.hal_fmt, plan.plain16_align,
                                              plan.width, plan.height,
                                              plan.stride_bytes, XRISP_STEP9_RAW_SENTINEL_BYTE,
                                              out_stats);
            if (rc != 0)
                goto step15_teardown;
        }
    } else if (sess->ops.fetch_raw) {
        uint8_t *tmp_raw = NULL;
        uint8_t *dst_raw = raw_out;
        size_t got = 0u;
        if (!dst_raw) {
            tmp_raw = (uint8_t *)malloc(plan.frame_bytes);
            if (!tmp_raw) {
                rc = -ENOMEM;
                goto step15_teardown;
            }
            dst_raw = tmp_raw;
        }
        rc = sess->ops.fetch_raw(sess->tx_ctx, plan.req_id, raw_iova,
                                 dst_raw, plan.frame_bytes, &got, sess->timeout_ms);
        if (rc == 0 && got != (size_t)plan.frame_bytes)
            rc = -EBADMSG;
        if (rc == 0) {
            diag.raw_bytes_read = got;
            if (out_stats) {
                rc = step9_compute_stats_from_raw(dst_raw, got, plan.hal_fmt, plan.plain16_align,
                                                  plan.width, plan.height, plan.stride_bytes,
                                                  XRISP_STEP9_RAW_SENTINEL_BYTE, out_stats);
            }
        }
        free(tmp_raw);
        if (rc != 0)
            goto step15_teardown;
    }

    sess->stats.frames_captured++;

step15_teardown:
    /*
     * Step 15 strict reverse teardown:
     *   FLUSH (0x07) -> STREAM_OFF (0x08) -> DESTROY_PIPE (0x09) -> CLOSE (0x0a, deinit)
     *   -> SENSOR_POWER_DOWN -> CPU munmap/close(dma_buf_fd).
     * CBM_OP_RELEASE and FREE_IOVA_REGION are NEVER issued here; they stay strictly
     * deferred to v4l2_teardown() after synchronous ISP_POWER_DOWN (direct_powerdown=1).
     */
    if (sess->is_v4l2) {
        v4l2_ctx_t *vc = (v4l2_ctx_t *)sess->tx_ctx;
        if (!vc || vc->dev_fd < 0 || !vc->isp_powered || vc->wdt_evt_seen
            || (vc->edr_seen && is_fatal_edr_type(vc->last_edr.type)))
            ipc_dead = true;
    }
    if (opts->abort_flag && *opts->abort_flag != 0) {
        diag.interrupted = 1u;
        ipc_dead = true;
    }

    if (stream_on_done || pipe_created || isp_opened) {
        if (ipc_dead) {
            diag.ipc_teardown_skipped = 1u;
        } else {
            uint32_t td_ms = (sess->timeout_ms < XRISP_STEP9_TEARDOWN_IPC_TIMEOUT_MS)
                                 ? sess->timeout_ms
                                 : XRISP_STEP9_TEARDOWN_IPC_TIMEOUT_MS;
            if (stream_on_done) {
                bool dup_open_err = false;
                int trc = xrisp_ppm_build_flush_os4(alloc_msg_id_locked(sess), pipe_id, &req);
                if (trc == 0) {
                    diag.flush_sent = 1u;
                    rsp_status = 0u;
                    trc = step9_roundtrip_locked(sess, &req, XRISP_RSP_FLUSH,
                                                 open_msg_id, &open_rsp_count,
                                                 inflight_req_msg_id, td_ms,
                                                 NULL, &rsp_status, &dup_open_err);
                    if (trc == 0 && rsp_status != 0u)
                        trc = -EREMOTEIO;
                }
                if (trc != 0) {
                    if (trc == -EINTR) diag.interrupted = 1u;
                    if (diag.teardown_ipc_first_err == 0) diag.teardown_ipc_first_err = trc;
                    if (dup_open_err || is_fatal_transport_err(trc) || trc == -ETIMEDOUT
                        || trc == -EINTR || trc == -EIO)
                        ipc_dead = true;
                }
                if (!ipc_dead) {
                    dup_open_err = false;
                    trc = xrisp_ppm_build_stream_off_os4(alloc_msg_id_locked(sess), pipe_id, 0u, &req);
                    if (trc == 0) {
                        diag.stream_off_sent = 1u;
                        rsp_status = 0u;
                        trc = step9_roundtrip_locked(sess, &req, XRISP_RSP_STREAM_OFF,
                                                     open_msg_id, &open_rsp_count, 0u,
                                                     td_ms, NULL, &rsp_status, &dup_open_err);
                        if (trc == 0 && rsp_status != 0u)
                            trc = -EREMOTEIO;
                    }
                    if (trc != 0) {
                        if (trc == -EINTR) diag.interrupted = 1u;
                        if (diag.teardown_ipc_first_err == 0) diag.teardown_ipc_first_err = trc;
                        if (dup_open_err || is_fatal_transport_err(trc) || trc == -ETIMEDOUT
                            || trc == -EINTR || trc == -EIO)
                            ipc_dead = true;
                    }
                } else {
                    diag.ipc_teardown_skipped = 1u;
                }
            }
            if (pipe_created) {
                if (!ipc_dead) {
                    bool dup_open_err = false;
                    int trc = xrisp_ppm_build_destroy_pipe_os4(alloc_msg_id_locked(sess), pipe_id, 0u, &req);
                    if (trc == 0) {
                        diag.destroy_pipe_sent = 1u;
                        rsp_status = 0u;
                        trc = step9_roundtrip_locked(sess, &req, XRISP_RSP_DESTROY_PIPE,
                                                     open_msg_id, &open_rsp_count, 0u,
                                                     td_ms, NULL, &rsp_status, &dup_open_err);
                        if (trc == 0 && rsp_status != 0u)
                            trc = -EREMOTEIO;
                    }
                    if (trc != 0) {
                        if (trc == -EINTR) diag.interrupted = 1u;
                        if (diag.teardown_ipc_first_err == 0) diag.teardown_ipc_first_err = trc;
                        if (dup_open_err || is_fatal_transport_err(trc) || trc == -ETIMEDOUT
                            || trc == -EINTR || trc == -EIO)
                            ipc_dead = true;
                    }
                } else {
                    diag.ipc_teardown_skipped = 1u;
                }
            }
            if (isp_opened) {
                if (!ipc_dead) {
                    bool dup_open_err = false;
                    int trc = xrisp_ppm_build_close_os4(alloc_msg_id_locked(sess), &req);
                    if (trc == 0) {
                        diag.close_sent = 1u;
                        rsp_status = 0u;
                        trc = step9_roundtrip_locked(sess, &req, XRISP_RSP_CLOSE,
                                                     open_msg_id, &open_rsp_count, 0u,
                                                     td_ms, NULL, &rsp_status, &dup_open_err);
                        if (trc == 0 && rsp_status != 0u)
                            trc = -EREMOTEIO;
                    }
                    if (trc != 0) {
                        if (trc == -EINTR) diag.interrupted = 1u;
                        if (diag.teardown_ipc_first_err == 0) diag.teardown_ipc_first_err = trc;
                        if (dup_open_err || is_fatal_transport_err(trc) || trc == -ETIMEDOUT
                            || trc == -EINTR || trc == -EIO)
                            ipc_dead = true;
                    }
                } else {
                    diag.ipc_teardown_skipped = 1u;
                }
            }
            if (rc == 0 && diag.teardown_ipc_first_err != 0) {
                diag.stage = XRISP_RAW10_STAGE_TEARDOWN_IPC;
                rc = diag.teardown_ipc_first_err;
            }
        }
    }

    sess->has_pipe_cfg = 0u;
    sess->state = ipc_dead ? XRISP_STATE_FAULT : XRISP_STATE_CLOSED;

v4l2_cleanup:
    if (sess->is_v4l2) {
        v4l2_ctx_t *vc = (v4l2_ctx_t *)sess->tx_ctx;
        if (vc) {
            vc->active_abort_flag = NULL;
            if (opts->power_sensor != 0u && vc->sensor_powered) {
                int pd_rc = 0;
                (void)v4l2_sensor_power_down_if_needed(vc, &pd_rc);
                diag.sensor_power_down_sent = 1u;
                diag.power_down_rc = pd_rc;
                /*
                 * B5 (P1-29): NEVER fold sensor power-down failure into capture_rc!
                 * Record it into session power-down teardown state so destroy_ex() /
                 * destroy_detail() surfaces hw_powerdown_ok=false independently.
                 */
                if (pd_rc != 0) {
                    if (sess->last_v4l2_sensor_powerdown_rc == 0)
                        sess->last_v4l2_sensor_powerdown_rc = pd_rc;
                    if (sess->last_v4l2_powerdown_rc == 0)
                        sess->last_v4l2_powerdown_rc = pd_rc;
                }
            }
            if (vc->edr_seen) {
                diag.edr_captured = 1u;
                diag.edr_event = vc->last_edr;
                diag.edr_modid = xrisp_edr_type_to_modid(vc->last_edr.type, vc->last_edr.sub_type);
            }
            diag.wdt_event_received = vc->wdt_evt_seen ? 1u : 0u;
            v4l2_close_edr_fd(vc);
            /* CPU-side unmap/close only; keep CBM handles until ISP_POWER_DOWN succeeds. */
            v4l2_unmap_probe_bufs(vc);
            v4l2_unmap_aux_bufs(vc);
        }
    }

    if (rc == 0)
        diag.stage = XRISP_RAW10_STAGE_DONE;

out_locked:
    sess_unlock_op(sess, prev_in_op);
out_unlocked:
    free(mock_hal_meta);
    free(plan.sm_isolated);
    diag.err_code = rc;
    diag.elapsed_ms = mono_now_ms() - t_start;
    if (out_diag)
        *out_diag = diag;
    return rc;
}
