/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * modem_common.c - Shared hardened I/O, signal self-pipe, lockfile, endpoint
 * transport, and AF_UNIX SOCK_SEQPACKET IPC utilities.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "modem_common.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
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
#define MODEM_OPEN_DIR_FLAGS (O_PATH | O_DIRECTORY | O_CLOEXEC)
#else
#define MODEM_OPEN_DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_CLOEXEC)
#endif

static volatile sig_atomic_t g_modem_sig_wr_fd = -1;
static atomic_uint g_modem_tmp_seq = 0u;
static pthread_mutex_t g_modem_umask_lock = PTHREAD_MUTEX_INITIALIZER;

static void modem_sig_handler(int signo)
{
    int saved_errno = errno;
    int fd = (int)g_modem_sig_wr_fd;
    if (fd >= 0) {
        uint8_t code = (signo == SIGUSR1) ? (uint8_t)MODEM_SIG_USR1 : (uint8_t)MODEM_SIG_STOP;
        ssize_t r = write(fd, &code, 1u);
        (void)r;
    }
    errno = saved_errno;
}

void modem_secure_zero(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    if (!p) {
        return;
    }
    while (len > 0u) {
        *p++ = 0u;
        len--;
    }
}

int modem_copy_str(char *dst, size_t dst_cap, const char *src)
{
    size_t n;
    if (!dst || dst_cap == 0u || !src) {
        return -EINVAL;
    }
    n = strnlen(src, dst_cap);
    if (n >= dst_cap) {
        dst[0] = '\0';
        return -ENAMETOOLONG;
    }
    memcpy(dst, src, n + 1u);
    return 0;
}

uint64_t modem_now_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}

int modem_parse_i64_range(const char *s, int64_t min_val, int64_t max_val, int64_t *out)
{
    char *endp = NULL;
    long long v;

    if (!s || !out || s[0] == '\0') {
        return -EINVAL;
    }
    if (!((s[0] >= '0' && s[0] <= '9') || (s[0] == '-' && s[1] >= '0' && s[1] <= '9'))) {
        return -EINVAL;
    }
    errno = 0;
    v = strtoll(s, &endp, 10);
    if (errno == ERANGE || !endp || *endp != '\0') {
        return -EINVAL;
    }
    if ((int64_t)v < min_val || (int64_t)v > max_val) {
        return -ERANGE;
    }
    *out = (int64_t)v;
    return 0;
}

int modem_parse_u64_range(const char *s, uint64_t min_val, uint64_t max_val, uint64_t *out)
{
    char *endp = NULL;
    unsigned long long v;

    if (!s || !out || s[0] < '0' || s[0] > '9') {
        return -EINVAL;
    }
    errno = 0;
    v = strtoull(s, &endp, 10);
    if (errno == ERANGE || !endp || *endp != '\0') {
        return -EINVAL;
    }
    if ((uint64_t)v < min_val || (uint64_t)v > max_val) {
        return -ERANGE;
    }
    *out = (uint64_t)v;
    return 0;
}

static int set_fd_nonblock_cloexec(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -errno;
    }
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return -errno;
    }
    int fdflags = fcntl(fd, F_GETFD, 0);
    if (fdflags >= 0) {
        (void)fcntl(fd, F_SETFD, fdflags | FD_CLOEXEC);
    }
    return 0;
}

int modem_signal_pipe_init(int pipe_fds[2])
{
    struct sigaction sa;
    struct sigaction sa_ign;

    if (!pipe_fds) {
        return -EINVAL;
    }
    pipe_fds[0] = -1;
    pipe_fds[1] = -1;

    if (pipe(pipe_fds) != 0) {
        return -errno;
    }
    if (set_fd_nonblock_cloexec(pipe_fds[0]) != 0 ||
        set_fd_nonblock_cloexec(pipe_fds[1]) != 0) {
        int err = -errno;
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        pipe_fds[0] = -1;
        pipe_fds[1] = -1;
        return err < 0 ? err : -EIO;
    }

    g_modem_sig_wr_fd = (sig_atomic_t)pipe_fds[1];

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = modem_sig_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;

    if (sigaction(SIGTERM, &sa, NULL) != 0 ||
        sigaction(SIGINT, &sa, NULL) != 0 ||
        sigaction(SIGUSR1, &sa, NULL) != 0) {
        int err = -errno;
        modem_signal_pipe_close(pipe_fds);
        return err;
    }

    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    sigemptyset(&sa_ign.sa_mask);
    (void)sigaction(SIGPIPE, &sa_ign, NULL);
    return 0;
}

void modem_signal_pipe_close(int pipe_fds[2])
{
    struct sigaction sa_dfl;
    g_modem_sig_wr_fd = -1;
    memset(&sa_dfl, 0, sizeof(sa_dfl));
    sa_dfl.sa_handler = SIG_DFL;
    sigemptyset(&sa_dfl.sa_mask);
    (void)sigaction(SIGTERM, &sa_dfl, NULL);
    (void)sigaction(SIGINT, &sa_dfl, NULL);
    (void)sigaction(SIGUSR1, &sa_dfl, NULL);
    if (!pipe_fds) {
        return;
    }
    if (pipe_fds[0] >= 0) {
        close(pipe_fds[0]);
        pipe_fds[0] = -1;
    }
    if (pipe_fds[1] >= 0) {
        close(pipe_fds[1]);
        pipe_fds[1] = -1;
    }
}

int modem_open_parent_dir_nofollow(const char *path, int *out_dirfd,
                                   char *out_base, size_t base_cap)
{
    const char *last_slash;
    const char *base_ptr;
    size_t base_len;
    char dir_buf[PATH_MAX];
    const char *p;
    int dirfd;

    if (!path || path[0] == '\0' || !out_dirfd || !out_base || base_cap < 2u) {
        return -EINVAL;
    }
    *out_dirfd = -1;
    out_base[0] = '\0';

    last_slash = strrchr(path, '/');
    if (!last_slash) {
        base_ptr = path;
        base_len = strlen(base_ptr);
        if (base_len == 0u || base_len >= base_cap || base_len > 255u) {
            return (base_len == 0u) ? -EINVAL : -ENAMETOOLONG;
        }
        if (strcmp(base_ptr, ".") == 0 || strcmp(base_ptr, "..") == 0) {
            return -EACCES;
        }
        dirfd = open(".", MODEM_OPEN_DIR_FLAGS);
        if (dirfd < 0) {
            return -errno;
        }
        memcpy(out_base, base_ptr, base_len + 1u);
        *out_dirfd = dirfd;
        return 0;
    }

    base_ptr = last_slash + 1;
    base_len = strlen(base_ptr);
    if (base_len == 0u) {
        return -EISDIR;
    }
    if (base_len >= base_cap || base_len > 255u) {
        return -ENAMETOOLONG;
    }
    if (strcmp(base_ptr, ".") == 0 || strcmp(base_ptr, "..") == 0) {
        return -EACCES;
    }

    if (last_slash == path) {
        dirfd = open("/", MODEM_OPEN_DIR_FLAGS);
        if (dirfd < 0) {
            return -errno;
        }
        memcpy(out_base, base_ptr, base_len + 1u);
        *out_dirfd = dirfd;
        return 0;
    }

    {
        size_t dir_len = (size_t)(last_slash - path);
        if (dir_len >= sizeof(dir_buf)) {
            return -ENAMETOOLONG;
        }
        memcpy(dir_buf, path, dir_len);
        dir_buf[dir_len] = '\0';
    }

    if (dir_buf[0] == '/') {
        dirfd = open("/", MODEM_OPEN_DIR_FLAGS);
        p = dir_buf + 1;
    } else {
        dirfd = open(".", MODEM_OPEN_DIR_FLAGS);
        p = dir_buf;
    }
    if (dirfd < 0) {
        return -errno;
    }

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

        next_fd = openat(dirfd, comp, MODEM_OPEN_DIR_FLAGS | O_NOFOLLOW);
        if (next_fd < 0) {
            int saved = errno;
            if (saved == ENOTDIR) {
                struct stat cst;
                if (fstatat(dirfd, comp, &cst, AT_SYMLINK_NOFOLLOW) == 0 &&
                    S_ISLNK(cst.st_mode)) {
                    saved = ELOOP;
                }
            }
            close(dirfd);
            return -saved;
        }
        close(dirfd);
        dirfd = next_fd;
        p += clen + (sep ? 1u : 0u);
    }

    memcpy(out_base, base_ptr, base_len + 1u);
    *out_dirfd = dirfd;
    return 0;
}

static int check_dst_reg_or_absent(int dirfd, const char *base)
{
    struct stat st;
    if (fstatat(dirfd, base, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(st.st_mode)) {
            return -ELOOP;
        }
        if (S_ISDIR(st.st_mode)) {
            return -EISDIR;
        }
        if (!S_ISREG(st.st_mode)) {
            return -EINVAL;
        }
    } else if (errno != ENOENT) {
        return -errno;
    }
    return 0;
}

int modem_acquire_lockfile(const char *path)
{
    char pid_buf[32];
    char base[256];
    struct stat st;
    int dirfd = -1;
    int fd;
    int rc;
    int len;

    if (!path || path[0] == '\0') {
        return -1;
    }
    rc = modem_open_parent_dir_nofollow(path, &dirfd, base, sizeof(base));
    if (rc != 0) {
        return rc;
    }
    fd = openat(dirfd, base, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    rc = (fd < 0) ? -errno : 0;
    close(dirfd);
    if (fd < 0) {
        return rc;
    }
    if (fstat(fd, &st) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    if (S_ISDIR(st.st_mode)) {
        close(fd);
        return -EISDIR;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    if (ftruncate(fd, 0) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    len = snprintf(pid_buf, sizeof(pid_buf), "%ld\n", (long)getpid());
    if (len > 0 && (size_t)len < sizeof(pid_buf)) {
        (void)modem_write_all(fd, (const uint8_t *)pid_buf, (size_t)len);
    }
    return fd;
}

void modem_release_lockfile(int fd, const char *path)
{
    if (fd < 0) {
        return;
    }
    /* Unlink while still holding LOCK_EX and only if inode still matches */
    if (path && path[0] != '\0') {
        char base[256];
        int dirfd = -1;
        if (modem_open_parent_dir_nofollow(path, &dirfd, base, sizeof(base)) == 0) {
            struct stat fst, pst;
            if (fstat(fd, &fst) == 0 &&
                fstatat(dirfd, base, &pst, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISREG(pst.st_mode) &&
                fst.st_dev == pst.st_dev && fst.st_ino == pst.st_ino) {
                (void)unlinkat(dirfd, base, 0);
            }
            close(dirfd);
        }
    }
    (void)flock(fd, LOCK_UN);
    close(fd);
}

int modem_write_file_atomic(const char *path, const char *data, size_t len)
{
    char base[256];
    char tmp_name[64];
    int dirfd = -1;
    int fd = -1;
    int rc;
    ssize_t wr;

    if (!path || path[0] == '\0' || (!data && len > 0u)) {
        return -EINVAL;
    }
    rc = modem_open_parent_dir_nofollow(path, &dirfd, base, sizeof(base));
    if (rc != 0) {
        return rc;
    }
    rc = check_dst_reg_or_absent(dirfd, base);
    if (rc != 0) {
        close(dirfd);
        return rc;
    }
    for (unsigned int attempt = 0u; attempt < 64u; attempt++) {
        unsigned int seq = atomic_fetch_add_explicit(&g_modem_tmp_seq, 1u, memory_order_relaxed);
        int n = snprintf(tmp_name, sizeof(tmp_name), ".mdm.%ld.%u.tmp",
                         (long)getpid(), seq);
        if (n <= 0 || (size_t)n >= sizeof(tmp_name)) {
            close(dirfd);
            return -ENAMETOOLONG;
        }
        fd = openat(dirfd, tmp_name,
                    O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0644);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            rc = -errno;
            close(dirfd);
            return rc;
        }
    }
    if (fd < 0) {
        close(dirfd);
        return -EEXIST;
    }
    wr = (len > 0u) ? modem_write_all(fd, (const uint8_t *)data, len) : 0;
    if (wr < 0 || (size_t)wr != len) {
        int err = (wr < 0) ? (int)wr : -EIO;
        close(fd);
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return err;
    }
    if (close(fd) != 0) {
        int err = -errno;
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return err;
    }
    rc = check_dst_reg_or_absent(dirfd, base);
    if (rc != 0) {
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return rc;
    }
    if (renameat(dirfd, tmp_name, dirfd, base) != 0) {
        int err = -errno;
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return err;
    }
    close(dirfd);
    return 0;
}

static ssize_t read_exact_impl(int fd, uint8_t *buf, size_t len, bool wait_first)
{
    size_t got = 0u;
    uint64_t deadline = 0u;
    while (got < len) {
        ssize_t r = read(fd, buf + got, len - got);
        if (r > 0) {
            got += (size_t)r;
            continue;
        }
        if (r == 0) {
            return (got == 0u && !wait_first) ? 0 : -EPROTO;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (got == 0u && !wait_first) {
                return -EAGAIN;
            }
            uint64_t now = modem_now_monotonic_ms();
            if (deadline == 0u) {
                deadline = now + 250u;
            }
            if (now >= deadline) {
                return -ETIMEDOUT;
            }
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            int pr = poll(&pfd, 1u, (int)(deadline - now));
            if (pr < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return -errno;
            }
            if (pr == 0) {
                return -ETIMEDOUT;
            }
            continue;
        }
        return -errno;
    }
    return (ssize_t)got;
}

ssize_t modem_read_exact(int fd, uint8_t *buf, size_t len)
{
    return read_exact_impl(fd, buf, len, false);
}

ssize_t modem_write_all(int fd, const uint8_t *buf, size_t len)
{
    size_t sent = 0u;
    uint64_t deadline = 0u;
    while (sent < len) {
        ssize_t w = write(fd, buf + sent, len - sent);
        if (w > 0) {
            sent += (size_t)w;
            continue;
        }
        if (w == 0) {
            return -EIO;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            uint64_t now = modem_now_monotonic_ms();
            if (deadline == 0u) {
                deadline = now + 250u;
            }
            if (now >= deadline) {
                return -EAGAIN;
            }
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            int pr = poll(&pfd, 1u, (int)(deadline - now));
            if (pr < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return -errno;
            }
            if (pr == 0) {
                return -EAGAIN;
            }
            continue;
        }
        return -errno;
    }
    return (ssize_t)sent;
}

void modem_ep_init(modem_endpoint_t *ep)
{
    if (!ep) {
        return;
    }
    memset(ep, 0, sizeof(*ep));
    ep->kind = MODEM_EP_NONE;
    ep->rx_fd = -1;
    ep->tx_fd = -1;
}

void modem_ep_close(modem_endpoint_t *ep)
{
    if (!ep) {
        return;
    }
    if (ep->owns_fds) {
        if (ep->rx_fd >= 0) {
            close(ep->rx_fd);
        }
        if (ep->tx_fd >= 0 && ep->tx_fd != ep->rx_fd) {
            close(ep->tx_fd);
        }
    }
    ep->rx_fd = -1;
    ep->tx_fd = -1;
    ep->owns_fds = false;
}

bool modem_ep_is_open(const modem_endpoint_t *ep)
{
    return ep && ep->rx_fd >= 0 && ep->tx_fd >= 0;
}

int modem_ep_open(modem_endpoint_t *ep, const char *spec)
{
    if (!ep || !spec || spec[0] == '\0') {
        return -EINVAL;
    }
    modem_ep_close(ep);
    if (modem_copy_str(ep->spec, sizeof(ep->spec), spec) != 0) {
        return -ENAMETOOLONG;
    }

    if (strncmp(spec, "unix:", 5u) == 0) {
        const char *spath = spec + 5u;
        struct sockaddr_un addr;
        struct stat ust;
        char ubase[256];
        int udir = -1;
        int urc;
        int fd;

        if (spath[0] == '\0' || strlen(spath) >= sizeof(addr.sun_path)) {
            return -EINVAL;
        }
        urc = modem_open_parent_dir_nofollow(spath, &udir, ubase, sizeof(ubase));
        if (urc != 0) {
            return urc;
        }
        if (fstatat(udir, ubase, &ust, AT_SYMLINK_NOFOLLOW) != 0) {
            int err = -errno;
            close(udir);
            return err;
        }
        close(udir);
        if (S_ISLNK(ust.st_mode)) {
            return -ELOOP;
        }
        if (!S_ISSOCK(ust.st_mode)) {
            return S_ISDIR(ust.st_mode) ? -EISDIR : -ENOTSOCK;
        }
        fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd < 0) {
            return -errno;
        }
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        memcpy(addr.sun_path, spath, strlen(spath) + 1u);
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            int err = -errno;
            close(fd);
            return err;
        }
        ep->kind = MODEM_EP_UNIX_SEQPACKET;
        ep->rx_fd = fd;
        ep->tx_fd = fd;
        ep->owns_fds = true;
        return 0;
    }

    if (strncmp(spec, "fd:", 3u) == 0) {
        const char *num = spec + 3u;
        char *endp = NULL;
        long val;
        if (num[0] < '0' || num[0] > '9') {
            return -EINVAL;
        }
        errno = 0;
        val = strtol(num, &endp, 10);
        if (errno != 0 || !endp || endp == num || *endp != '\0' || val < 0 || val > INT_MAX) {
            return -EINVAL;
        }
        int rc = set_fd_nonblock_cloexec((int)val);
        if (rc != 0) {
            return rc;
        }
        ep->kind = MODEM_EP_INHERITED_FD;
        ep->rx_fd = (int)val;
        ep->tx_fd = (int)val;
        ep->owns_fds = true;
        return 0;
    }

    if (strncmp(spec, "fifo:", 5u) == 0) {
        const char *comma = strchr(spec + 5u, ',');
        char rx_path[MODEM_MAX_PATH_LEN];
        char tx_path[MODEM_MAX_PATH_LEN];
        char rbase[256];
        char tbase[256];
        struct stat rst;
        struct stat tst;
        size_t rx_len;
        int rdir = -1;
        int tdir = -1;
        int rrc;
        int trc;
        int rfd;
        int tfd;

        if (!comma || comma == spec + 5u || comma[1] == '\0') {
            return -EINVAL;
        }
        rx_len = (size_t)(comma - (spec + 5u));
        if (rx_len >= sizeof(rx_path)) {
            return -ENAMETOOLONG;
        }
        memcpy(rx_path, spec + 5u, rx_len);
        rx_path[rx_len] = '\0';
        if (modem_copy_str(tx_path, sizeof(tx_path), comma + 1) != 0) {
            return -ENAMETOOLONG;
        }
        rrc = modem_open_parent_dir_nofollow(rx_path, &rdir, rbase, sizeof(rbase));
        if (rrc != 0) {
            return rrc;
        }
        rfd = openat(rdir, rbase, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
        rrc = (rfd < 0) ? -errno : 0;
        close(rdir);
        if (rfd < 0) {
            return rrc;
        }
        if (fstat(rfd, &rst) != 0) {
            int err = -errno;
            close(rfd);
            return err;
        }
        if (!S_ISFIFO(rst.st_mode)) {
            close(rfd);
            return S_ISDIR(rst.st_mode) ? -EISDIR : -EINVAL;
        }
        trc = modem_open_parent_dir_nofollow(tx_path, &tdir, tbase, sizeof(tbase));
        if (trc != 0) {
            close(rfd);
            return trc;
        }
        tfd = openat(tdir, tbase, O_WRONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
        trc = (tfd < 0) ? -errno : 0;
        close(tdir);
        if (tfd < 0) {
            close(rfd);
            return trc;
        }
        if (fstat(tfd, &tst) != 0) {
            int err = -errno;
            close(tfd);
            close(rfd);
            return err;
        }
        if (!S_ISFIFO(tst.st_mode)) {
            close(tfd);
            close(rfd);
            return S_ISDIR(tst.st_mode) ? -EISDIR : -EINVAL;
        }
        ep->kind = MODEM_EP_FIFO_PAIR;
        ep->rx_fd = rfd;
        ep->tx_fd = tfd;
        ep->owns_fds = true;
        return 0;
    }

    /* Real Linux char device (/dev/wwanD0*; allow udev symlinks, enforce S_ISCHR) */
    {
        size_t slen = strlen(spec);
        struct stat cst;
        int fd;
        if (slen == 0u || spec[slen - 1u] == '/') {
            return -EISDIR;
        }
        fd = open(spec, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            return -errno;
        }
        if (fstat(fd, &cst) != 0) {
            int err = -errno;
            close(fd);
            return err;
        }
        if (!S_ISCHR(cst.st_mode)) {
            close(fd);
            return S_ISDIR(cst.st_mode) ? -EISDIR : -ENODEV;
        }
        ep->kind = MODEM_EP_CHARDEV;
        ep->rx_fd = fd;
        ep->tx_fd = fd;
        ep->owns_fds = true;
        return 0;
    }
}

ssize_t modem_ep_recv_msg(modem_endpoint_t *ep, uint8_t *buf, size_t cap)
{
    if (!modem_ep_is_open(ep) || !buf || cap == 0u) {
        return -EINVAL;
    }

    if (ep->kind == MODEM_EP_FIFO_PAIR) {
        uint8_t lbuf[4];
        ssize_t r = read_exact_impl(ep->rx_fd, lbuf, 4u, false);
        if (r <= 0) {
            return r;
        }
        uint32_t flen = modem_get_le32(lbuf);
        if (flen == 0u || flen > cap) {
            return -EMSGSIZE;
        }
        /* Header already consumed: wait for body bytes instead of returning -EAGAIN */
        return read_exact_impl(ep->rx_fd, buf, (size_t)flen, true);
    }

    if (ep->kind == MODEM_EP_UNIX_SEQPACKET || ep->kind == MODEM_EP_INHERITED_FD) {
        for (;;) {
            struct iovec iov;
            struct msghdr mh;
            memset(&mh, 0, sizeof(mh));
            iov.iov_base = buf;
            iov.iov_len = cap;
            mh.msg_iov = &iov;
            mh.msg_iovlen = 1u;
            ssize_t r = recvmsg(ep->rx_fd, &mh, MSG_DONTWAIT);
            if (r < 0) {
                if (errno == EINTR) {
                    continue;
                }
                if (errno == ENOTSOCK) {
                    /* Inherited fd is a pipe/chardev, fall through to read() */
                    break;
                }
                return (errno == EWOULDBLOCK) ? -EAGAIN : -errno;
            }
            if ((mh.msg_flags & MSG_TRUNC) != 0) {
                return -EMSGSIZE;
            }
            return r;
        }
    }

    for (;;) {
        ssize_t r = read(ep->rx_fd, buf, cap);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return (errno == EWOULDBLOCK) ? -EAGAIN : -errno;
        }
        return r;
    }
}

ssize_t modem_ep_send_msg(modem_endpoint_t *ep, const uint8_t *buf, size_t len)
{
    if (!modem_ep_is_open(ep) || (!buf && len > 0u) || len > MODEM_IPC_MAX_PAYLOAD) {
        return -EINVAL;
    }

    if (ep->kind == MODEM_EP_FIFO_PAIR) {
        uint8_t lbuf[4];
        modem_put_le32(lbuf, (uint32_t)len);
        ssize_t w1 = modem_write_all(ep->tx_fd, lbuf, 4u);
        if (w1 < 0) {
            return w1;
        }
        if (len == 0u) {
            return 0;
        }
        return modem_write_all(ep->tx_fd, buf, len);
    }

    if (ep->kind == MODEM_EP_UNIX_SEQPACKET || ep->kind == MODEM_EP_INHERITED_FD) {
        for (;;) {
            ssize_t w = send(ep->tx_fd, buf, len, MSG_NOSIGNAL);
            if (w < 0) {
                if (errno == EINTR) {
                    continue;
                }
                if (errno == ENOTSOCK) {
                    break;
                }
                return (errno == EWOULDBLOCK) ? -EAGAIN : -errno;
            }
            if ((size_t)w != len) {
                return -EIO;
            }
            return w;
        }
    }

    return modem_write_all(ep->tx_fd, buf, len);
}

void modem_ipc_unlink_sock(const char *sock_path)
{
    char base[256];
    int dirfd = -1;
    struct stat st;

    if (!sock_path || sock_path[0] == '\0') {
        return;
    }
    if (modem_open_parent_dir_nofollow(sock_path, &dirfd, base, sizeof(base)) != 0) {
        return;
    }
    if (fstatat(dirfd, base, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISSOCK(st.st_mode)) {
        (void)unlinkat(dirfd, base, 0);
    }
    close(dirfd);
}

int modem_ipc_listen(const char *sock_path, int backlog)
{
    struct sockaddr_un addr;
    struct stat st;
    char base[256];
    int dirfd = -1;
    mode_t old_mask;
    int fd;
    int rc;

    if (!sock_path || sock_path[0] == '\0') {
        return -EINVAL;
    }
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        return -ENAMETOOLONG;
    }
    rc = modem_open_parent_dir_nofollow(sock_path, &dirfd, base, sizeof(base));
    if (rc != 0) {
        return rc;
    }
    if (fstatat(dirfd, base, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISSOCK(st.st_mode)) {
            close(dirfd);
            return -EEXIST;
        }
        if (unlinkat(dirfd, base, 0) != 0 && errno != ENOENT) {
            int err = -errno;
            close(dirfd);
            return err;
        }
    } else if (errno != ENOENT) {
        int err = -errno;
        close(dirfd);
        return err;
    }
    close(dirfd);

    fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return -errno;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1u);

    /* Control socket mode via mutex-serialized umask(0007) -> 0770 with zero chmod/fchmod */
    pthread_mutex_lock(&g_modem_umask_lock);
    old_mask = umask(0007);
    int brc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    int berr = errno;
    (void)umask(old_mask);
    pthread_mutex_unlock(&g_modem_umask_lock);
    if (brc != 0) {
        close(fd);
        return -berr;
    }
    if (listen(fd, backlog > 0 ? backlog : 8) != 0) {
        int err = -errno;
        close(fd);
        modem_ipc_unlink_sock(sock_path);
        return err;
    }
    return fd;
}

int modem_ipc_accept_checked(int srv_fd, int64_t allow_uid, uid_t *out_uid, pid_t *out_pid)
{
    struct ucred cred;
    socklen_t clen = (socklen_t)sizeof(cred);
    int cfd;

    for (;;) {
        cfd = accept(srv_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            return (errno == EWOULDBLOCK) ? -EAGAIN : -errno;
        }
        break;
    }
    if (set_fd_nonblock_cloexec(cfd) != 0) {
        close(cfd);
        return -EIO;
    }
    memset(&cred, 0, sizeof(cred));
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
        clen != (socklen_t)sizeof(cred)) {
        close(cfd);
        return -EACCES;
    }
    {
        if (allow_uid > (int64_t)UINT32_MAX) {
            close(cfd);
            return -EINVAL;
        }
        uid_t expected = (allow_uid >= 0) ? (uid_t)allow_uid : geteuid();
        if (cred.uid != expected && cred.uid != 0u) {
            close(cfd);
            return -EACCES;
        }
    }
    if (out_uid) {
        *out_uid = cred.uid;
    }
    if (out_pid) {
        *out_pid = cred.pid;
    }
    return cfd;
}

int modem_ipc_send_frame(int fd, uint32_t magic, uint16_t opcode, uint16_t flags,
                         uint32_t seq, const uint8_t *payload, uint32_t payload_len)
{
    uint8_t hbuf[MODEM_IPC_HDR_SIZE];
    struct iovec iov[2];
    struct msghdr mh;

    if (fd < 0 || payload_len > MODEM_IPC_MAX_PAYLOAD || (payload_len > 0u && !payload)) {
        return -EINVAL;
    }
    modem_put_le32(hbuf + 0u, magic);
    modem_put_le16(hbuf + 4u, opcode);
    modem_put_le16(hbuf + 6u, flags);
    modem_put_le32(hbuf + 8u, seq);
    modem_put_le32(hbuf + 12u, payload_len);

    iov[0].iov_base = hbuf;
    iov[0].iov_len = sizeof(hbuf);
    iov[1].iov_base = (void *)(uintptr_t)payload;
    iov[1].iov_len = (size_t)payload_len;

    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = iov;
    mh.msg_iovlen = (payload_len > 0u) ? 2u : 1u;

    for (;;) {
        ssize_t w = sendmsg(fd, &mh, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return (errno == EWOULDBLOCK) ? -EAGAIN : -errno;
        }
        if ((size_t)w != sizeof(hbuf) + (size_t)payload_len) {
            return -EIO;
        }
        return 0;
    }
}

ssize_t modem_ipc_recv_frame(int fd, uint32_t expected_magic, modem_ipc_hdr_t *out_hdr,
                             uint8_t *payload_buf, size_t payload_cap)
{
    uint8_t hbuf[MODEM_IPC_HDR_SIZE];
    struct iovec iov[2];
    struct msghdr mh;
    ssize_t r;

    if (fd < 0 || !out_hdr || (payload_cap > 0u && !payload_buf)) {
        return -EINVAL;
    }
    iov[0].iov_base = hbuf;
    iov[0].iov_len = sizeof(hbuf);
    iov[1].iov_base = payload_buf;
    iov[1].iov_len = payload_cap;

    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = iov;
    mh.msg_iovlen = (payload_cap > 0u) ? 2u : 1u;

    for (;;) {
        r = recvmsg(fd, &mh, MSG_DONTWAIT);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return (errno == EWOULDBLOCK) ? -EAGAIN : -errno;
        }
        break;
    }
    if (r == 0) {
        return 0;
    }
    if ((mh.msg_flags & MSG_TRUNC) != 0) {
        return -EMSGSIZE;
    }
    if ((size_t)r < MODEM_IPC_HDR_SIZE) {
        return -EBADMSG;
    }

    out_hdr->magic = modem_get_le32(hbuf + 0u);
    out_hdr->opcode = modem_get_le16(hbuf + 4u);
    out_hdr->flags = modem_get_le16(hbuf + 6u);
    out_hdr->seq = modem_get_le32(hbuf + 8u);
    out_hdr->payload_len = modem_get_le32(hbuf + 12u);

    if (out_hdr->magic != expected_magic) {
        return -EBADMSG;
    }
    if (out_hdr->payload_len > payload_cap ||
        (size_t)r != MODEM_IPC_HDR_SIZE + (size_t)out_hdr->payload_len) {
        return -EBADMSG;
    }
    return r;
}
