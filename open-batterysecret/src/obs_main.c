/* SPDX-License-Identifier: Apache-2.0 */
/*
 * obs_main.c - Event-driven open-batterysecret daemon for XRING O1.
 *
 * Guarantees:
 *   - umask(0022) at startup; zero fchmod/fchmodat/chmod calls;
 *   - Pure event-driven NETLINK_KOBJECT_UEVENT (or AF_UNIX test socket) + poll(-1);
 *   - Zero periodic timers, zero idle sysfs polling, zero deep sleep wakeups;
 *   - Async-signal-safe SIGINT/SIGTERM/SIGUSR1 self-pipe handling;
 *   - Secure zeroization of any optional external key material on exit.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "obs_crypto.h"
#include "obs_engine.h"
#include "obs_sysfs.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#if defined(__OHOS__)
/*
 * OpenHarmony native sysroot's <linux/socket.h> unconditionally redefines
 * struct sockaddr_storage from musl <sys/socket.h>. Lock the frozen 12-byte
 * Linux UAPI sockaddr_nl layout directly with compile-time assertions.
 */
#ifndef NETLINK_KOBJECT_UEVENT
#define NETLINK_KOBJECT_UEVENT 15
#endif
typedef struct {
    sa_family_t nl_family;
    uint16_t    nl_pad;
    uint32_t    nl_pid;
    uint32_t    nl_groups;
} obs_sockaddr_nl_t;
#else
#include <linux/netlink.h>
typedef struct sockaddr_nl obs_sockaddr_nl_t;
#endif

_Static_assert(sizeof(obs_sockaddr_nl_t) == 12u, "Linux sockaddr_nl UAPI must be 12 bytes");
_Static_assert(NETLINK_KOBJECT_UEVENT == 15, "Linux NETLINK_KOBJECT_UEVENT must be 15");

#define OBS_UEVENT_BUF_SIZE 8192u

static volatile sig_atomic_t g_sig_wr_fd = -1;
static volatile sig_atomic_t g_stop_requested = 0;
static volatile sig_atomic_t g_stats_requested = 0;

static void obs_signal_handler(int signo)
{
    int saved_errno = errno;
    uint8_t code = 1u;
    if (signo == SIGUSR1) {
        g_stats_requested = 1;
        code = 2u;
    } else {
        g_stop_requested = 1;
        code = 1u;
    }
    int fd = (int)g_sig_wr_fd;
    if (fd >= 0) {
        ssize_t ignored = write(fd, &code, 1u);
        (void)ignored;
    }
    errno = saved_errno;
}

static bool obs_main_should_stop(void *user)
{
    (void)user;
    return g_stop_requested != 0;
}

static uint64_t now_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}

static int open_netlink_uevent_sock(void)
{
    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_KOBJECT_UEVENT);
    if (fd < 0) {
        return -errno;
    }
    int rcvbuf = 256 * 1024;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    obs_sockaddr_nl_t addr;
    memset(&addr, 0, sizeof(addr));
    addr.nl_family = AF_NETLINK;
    addr.nl_pid = 0u;
    addr.nl_groups = 1u;

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    return fd;
}

#if !defined(O_PATH) && defined(__linux__) && \
    (defined(__aarch64__) || defined(__x86_64__) || defined(__arm__) || \
     defined(__i386__) || defined(__riscv))
#define O_PATH 010000000 /* Linux ABI 0x200000 */
#endif

#ifdef O_PATH
#define OBS_MAIN_OPEN_DIR_FLAGS (O_PATH | O_DIRECTORY | O_CLOEXEC)
#else
#define OBS_MAIN_OPEN_DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_CLOEXEC)
#endif

static atomic_uint g_obs_tmp_seq = 0u;

static int obs_main_open_parent_dir_nofollow(const char *path, int *out_dirfd,
                                             char *out_base, size_t base_cap)
{
    const char *slash;
    const char *p;
    char dir_buf[PATH_MAX];
    size_t base_len;
    int cur;

    if (!path || path[0] == '\0' || !out_dirfd || !out_base || base_cap < 2u) {
        return -EINVAL;
    }
    *out_dirfd = -1;
    out_base[0] = '\0';

    slash = strrchr(path, '/');
    if (!slash) {
        base_len = strlen(path);
        if (base_len == 0u || base_len >= base_cap || base_len > 255u) {
            return -ENAMETOOLONG;
        }
        if (strcmp(path, ".") == 0 || strcmp(path, "..") == 0) {
            return -EINVAL;
        }
        cur = open(".", OBS_MAIN_OPEN_DIR_FLAGS);
        if (cur < 0) {
            return -errno;
        }
        memcpy(out_base, path, base_len + 1u);
        *out_dirfd = cur;
        return 0;
    }
    base_len = strlen(slash + 1);
    if (base_len == 0u) {
        return -EISDIR;
    }
    if (base_len >= base_cap || base_len > 255u) {
        return -ENAMETOOLONG;
    }
    if (strcmp(slash + 1, ".") == 0 || strcmp(slash + 1, "..") == 0) {
        return -EINVAL;
    }
    if (slash == path) {
        cur = open("/", OBS_MAIN_OPEN_DIR_FLAGS);
        if (cur < 0) {
            return -errno;
        }
        memcpy(out_base, slash + 1, base_len + 1u);
        *out_dirfd = cur;
        return 0;
    }
    {
        size_t dlen = (size_t)(slash - path);
        if (dlen >= sizeof(dir_buf)) {
            return -ENAMETOOLONG;
        }
        memcpy(dir_buf, path, dlen);
        dir_buf[dlen] = '\0';
    }
    p = dir_buf;
    if (p[0] == '/') {
        cur = open("/", OBS_MAIN_OPEN_DIR_FLAGS);
        while (*p == '/') {
            p++;
        }
    } else {
        cur = open(".", OBS_MAIN_OPEN_DIR_FLAGS);
    }
    if (cur < 0) {
        return -errno;
    }
    while (*p != '\0') {
        const char *seg = p;
        char name[256];
        size_t slen;
        int next;

        while (*p != '\0' && *p != '/') {
            p++;
        }
        slen = (size_t)(p - seg);
        while (*p == '/') {
            p++;
        }
        if (slen == 0u || (slen == 1u && seg[0] == '.')) {
            continue;
        }
        if (slen == 2u && seg[0] == '.' && seg[1] == '.') {
            close(cur);
            return -EACCES;
        }
        if (slen >= sizeof(name)) {
            close(cur);
            return -ENAMETOOLONG;
        }
        memcpy(name, seg, slen);
        name[slen] = '\0';
        next = openat(cur, name, OBS_MAIN_OPEN_DIR_FLAGS | O_NOFOLLOW);
        if (next < 0) {
            int err = errno;
            if (err == ENOTDIR) {
                struct stat lst;
                if (fstatat(cur, name, &lst, AT_SYMLINK_NOFOLLOW) == 0 &&
                    S_ISLNK(lst.st_mode)) {
                    err = ELOOP;
                }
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

static int obs_main_check_dst_reg_or_absent(int dirfd, const char *base)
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

static void obs_unlink_unix_sock_checked(const char *sock_path)
{
    char base[256];
    int dirfd = -1;
    struct stat st;
    if (!sock_path || sock_path[0] == '\0') {
        return;
    }
    if (obs_main_open_parent_dir_nofollow(sock_path, &dirfd, base, sizeof(base)) != 0) {
        return;
    }
    if (fstatat(dirfd, base, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISSOCK(st.st_mode)) {
        (void)unlinkat(dirfd, base, 0);
    }
    close(dirfd);
}

static int open_unix_test_uevent_sock(const char *sock_path)
{
    if (!sock_path || sock_path[0] == '\0') {
        return -EINVAL;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        return -ENAMETOOLONG;
    }

    char base[256];
    int dirfd = -1;
    int prc = obs_main_open_parent_dir_nofollow(sock_path, &dirfd, base, sizeof(base));
    if (prc != 0) {
        return prc;
    }
    struct stat st;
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

    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return -errno;
    }
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1u);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    return fd;
}

typedef struct {
    uint64_t poll_wakeups;
    uint64_t uevent_rx_total;
    uint64_t uevent_rx_relevant;
    uint64_t debounce_flushes;
    uint64_t event_errors;
    uint64_t retry_runs;
    int      last_error;
} obs_loop_stats_t;

static void write_stats_snapshot(const char *stats_path,
                                 const obs_engine_t *eng,
                                 const obs_loop_stats_t *ls)
{
    if (!stats_path || stats_path[0] == '\0') {
        return;
    }
    char base[256];
    char tmp_name[64];
    int dirfd = -1;
    if (obs_main_open_parent_dir_nofollow(stats_path, &dirfd, base, sizeof(base)) != 0) {
        return;
    }
    if (obs_main_check_dst_reg_or_absent(dirfd, base) != 0) {
        close(dirfd);
        return;
    }

    char out[2048];
    int n = snprintf(
        out, sizeof(out),
        "last_action=%s\n"
        "fg_auth_done=%d\n"
        "session_handled=%d\n"
        "ocp_guard_active=%d\n"
        "ocp_guard_applied_ua=%lld\n"
        "last_svid=0x%04x\n"
        "last_adapter_id=0x%08x\n"
        "fg_auth_soft=%llu\n"
        "fg_auth_hmac=%llu\n"
        "fg_auth_fail=%llu\n"
        "mi_vdm_keyed_ok=%llu\n"
        "mi_vdm_probe_ok=%llu\n"
        "mi_vdm_fail=%llu\n"
        "mi_cmd4_nak=%llu\n"
        "mi_cmd8_skipped=%llu\n"
        "pps_div4_full=%llu\n"
        "pps_div4_ocp_guarded=%llu\n"
        "pps_div2_unblocked=%llu\n"
        "ocp_stricter_kept=%llu\n"
        "disconnect_count=%llu\n"
        "sysfs_reads=%llu\n"
        "sysfs_writes=%llu\n"
        "poll_wakeups=%llu\n"
        "uevent_rx_total=%llu\n"
        "uevent_rx_relevant=%llu\n"
        "debounce_flushes=%llu\n"
        "usb_type=%s\n"
        "usb_type_src=%u\n"
        "soc_guard_blocked=%llu\n"
        "retry_needed=%d\n"
        "ocp_guard_held_on_err=%llu\n"
        "ocp_release_fail=%llu\n"
        "ocp_post_commit_verify=%llu\n"
        "shutdown_handoff=%llu\n"
        "shutdown_guard_retained=%llu\n"
        "shutdown_reason=%s\n"
        "shutdown_demote_confirmed=%d\n"
        "event_errors=%llu\n"
        "retry_runs=%llu\n"
        "last_error=%d\n",
        obs_action_name(eng->st.last_action),
        eng->st.fg_auth_done ? 1 : 0,
        eng->st.session_handled ? 1 : 0,
        eng->st.ocp_guard_active ? 1 : 0,
        (long long)eng->st.ocp_guard_applied_ua,
        eng->st.last_svid,
        eng->st.last_adapter_id,
        (unsigned long long)eng->st.fg_auth_soft_count,
        (unsigned long long)eng->st.fg_auth_hmac_count,
        (unsigned long long)eng->st.fg_auth_fail_count,
        (unsigned long long)eng->st.mi_vdm_keyed_ok_count,
        (unsigned long long)eng->st.mi_vdm_probe_ok_count,
        (unsigned long long)eng->st.mi_vdm_fail_count,
        (unsigned long long)eng->st.mi_cmd4_nak_count,
        (unsigned long long)eng->st.mi_cmd8_skipped_count,
        (unsigned long long)eng->st.pps_div4_full_count,
        (unsigned long long)eng->st.pps_div4_ocp_guarded_count,
        (unsigned long long)eng->st.pps_div2_unblocked_count,
        (unsigned long long)eng->st.ocp_stricter_kept_count,
        (unsigned long long)eng->st.disconnect_count,
        (unsigned long long)eng->io.read_ops,
        (unsigned long long)eng->io.write_ops,
        (unsigned long long)ls->poll_wakeups,
        (unsigned long long)ls->uevent_rx_total,
        (unsigned long long)ls->uevent_rx_relevant,
        (unsigned long long)ls->debounce_flushes,
        obs_usb_type_name(eng->st.last_usb_type),
        (unsigned int)eng->st.last_usb_type_src,
        (unsigned long long)eng->st.soc_guard_blocked_count,
        eng->st.retry_needed ? 1 : 0,
        (unsigned long long)eng->st.ocp_guard_held_on_err_count,
        (unsigned long long)eng->st.ocp_release_fail_count,
        (unsigned long long)eng->st.ocp_post_commit_verify_count,
        (unsigned long long)eng->st.shutdown_handoff_count,
        (unsigned long long)eng->st.shutdown_guard_retained_count,
        obs_shutdown_reason_name(eng->st.last_shutdown_reason),
        eng->st.last_shutdown_demote_confirmed ? 1 : 0,
        (unsigned long long)ls->event_errors,
        (unsigned long long)ls->retry_runs,
        ls->last_error);
    if (n <= 0 || (size_t)n >= sizeof(out)) {
        close(dirfd);
        return;
    }

    /* umask(0022) guarantees 0644 natively without calling fchmod/chmod */
    int fd = -1;
    for (unsigned int attempt = 0u; attempt < 64u; ++attempt) {
        unsigned int seq = atomic_fetch_add_explicit(&g_obs_tmp_seq, 1u, memory_order_relaxed);
        int tn = snprintf(tmp_name, sizeof(tmp_name), ".obs.%ld.%u.tmp", (long)getpid(), seq);
        if (tn <= 0 || (size_t)tn >= sizeof(tmp_name)) {
            close(dirfd);
            return;
        }
        fd = openat(dirfd, tmp_name,
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            close(dirfd);
            return;
        }
    }
    if (fd < 0) {
        close(dirfd);
        return;
    }
    size_t off = 0u;
    size_t total = (size_t)n;
    while (off < total) {
        ssize_t w = write(fd, out + off, total - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) {
                continue;
            }
            close(fd);
            (void)unlinkat(dirfd, tmp_name, 0);
            close(dirfd);
            return;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0 || obs_main_check_dst_reg_or_absent(dirfd, base) != 0 ||
        renameat(dirfd, tmp_name, dirfd, base) != 0) {
        (void)unlinkat(dirfd, tmp_name, 0);
    }
    close(dirfd);
}

static void drain_sig_pipe(int fd, bool *stop_req, bool *stats_req)
{
    uint8_t sig_codes[32];
    for (;;) {
        ssize_t sr = read(fd, sig_codes, sizeof(sig_codes));
        if (sr <= 0) {
            break;
        }
        for (ssize_t k = 0; k < sr; ++k) {
            if (sig_codes[k] == 1u) {
                *stop_req = true;
            } else if (sig_codes[k] == 2u) {
                *stats_req = true;
            }
        }
    }
}

static void obs_record_event_result(const obs_engine_t *eng,
                                    obs_loop_stats_t *ls,
                                    const char *phase,
                                    int rc,
                                    unsigned int retry_attempts,
                                    unsigned int max_retry_attempts,
                                    uint64_t retry_interval_ms,
                                    bool *retry_armed,
                                    uint64_t *retry_deadline_ms)
{
    if (rc != 0) {
        ls->event_errors++;
        ls->last_error = rc;
        fprintf(stderr,
                "open-batterysecret: %s failed (rc=%d: %s, action=%s, retry_needed=%d)\n",
                phase ? phase : "event",
                rc,
                strerror((rc < 0) ? -rc : rc),
                obs_action_name(eng->st.last_action),
                eng->st.retry_needed ? 1 : 0);
    } else {
        ls->last_error = 0;
    }

    bool should_retry = !g_stop_requested &&
                        (eng->st.retry_needed ||
                         (rc != 0 && !eng->st.session_handled &&
                          rc != -EINVAL && rc != -EINTR));
    if (should_retry && retry_attempts < max_retry_attempts) {
        *retry_armed = true;
        *retry_deadline_ms = now_monotonic_ms() + retry_interval_ms;
    } else {
        *retry_armed = false;
    }
}

static bool parse_u32_arg(const char *s, uint32_t *out)
{
    if (!s || s[0] < '0' || s[0] > '9') {
        return false;
    }
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v > UINT32_MAX) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

static void print_usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [options]\n"
            "  --sysroot DIR           Sysfs root prefix (default: /)\n"
            "  --key-file PATH         Optional local user-extracted keyfile\n"
            "  --fg-mode MODE          auto|soft|strict (default: auto)\n"
            "  --probe-zero-key        Enable zero-key one-way 0x2717 probe (default)\n"
            "  --strict-mi-key         Require external pd_slot key for 0x2717\n"
            "  --reverse-auth          Enable cmd=8 reverse auth (default: off for dijun)\n"
            "  --no-remove-comp        Skip cmd=7 REMOVE_COMPENSATION\n"
            "  --no-dr-swap            Do not request host data_role on 0x2717\n"
            "  --no-generic-pps        Disable 3rd-party PPS unlock/guardrail\n"
            "  --ocp-deduct-ma N       FCC deduction for 3000-4199mA 20V PPS (min: %u, max: %u, default: %u)\n"
            "  --max-soc N             Optional Fail-Closed high-SOC ceiling 1..100 (0=off, default: 0)\n"
            "  --debounce-ms N         Uevent edge debounce window ms (0..%u, default: 80)\n"
            "  --fg-wait-ms N          Fuelgauge verify_digest wait ms (0..%u, default: 450)\n"
            "  --vdm-poll-ms N         Active UVDM reply poll interval ms (1..%u, default: 10)\n"
            "  --dr-swap-poll-ms N     DR_Swap reply poll interval ms (1..%u, default: 100)\n"
            "  --pd-slot N             Force PD key slot 0..9 (default: random)\n"
            "  --uevent-sock PATH      Use AF_UNIX SOCK_DGRAM test uevent feed\n"
            "  --stats-file PATH       Write status/counters snapshot on events & SIGUSR1\n"
            "  --lock-file PATH        Optional flock singleton lockfile\n"
            "  --once                  Run startup pass once and exit\n"
            "  --verbose               Enable stderr event logs\n"
            "  --help                  Show this message\n",
            prog ? prog : "open-batterysecret",
            OBS_PLATFORM_DIV4_MIN_OCP_DEDUCT_MA,
            OBS_PLATFORM_DIV4_MAX_FCC_MA,
            OBS_PLATFORM_DIV4_MIN_OCP_DEDUCT_MA,
            OBS_MAX_DEBOUNCE_MS,
            OBS_MAX_FG_DIGEST_WAIT_MS,
            OBS_MAX_VDM_POLL_MS,
            OBS_MAX_DR_SWAP_POLL_MS);
}

int main(int argc, char **argv)
{
    /* Ensure native 0644 permissions on any created lock/stats file with zero fchmod/chmod */
    umask(0022);
    g_sig_wr_fd = -1;
    g_stop_requested = 0;
    g_stats_requested = 0;

    obs_config_t cfg;
    obs_config_init_defaults(&cfg);
    cfg.should_stop_fn = obs_main_should_stop;
    cfg.should_stop_user = NULL;

    const char *key_file = NULL;
    const char *uevent_sock_path = NULL;
    const char *stats_file = NULL;
    const char *lock_file = NULL;
    bool run_once = false;

    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(arg, "--sysroot") == 0 && i + 1 < argc) {
            cfg.sysroot = argv[++i];
        } else if (strcmp(arg, "--key-file") == 0 && i + 1 < argc) {
            key_file = argv[++i];
        } else if (strcmp(arg, "--fg-mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "auto") == 0) {
                cfg.fg_mode = OBS_FG_MODE_AUTO;
            } else if (strcmp(m, "soft") == 0) {
                cfg.fg_mode = OBS_FG_MODE_SOFT_BYPASS;
            } else if (strcmp(m, "strict") == 0) {
                cfg.fg_mode = OBS_FG_MODE_STRICT_HMAC;
            } else {
                fprintf(stderr, "open-batterysecret: invalid --fg-mode '%s'\n", m);
                return 2;
            }
        } else if (strcmp(arg, "--probe-zero-key") == 0) {
            cfg.mi_probe_zero_key = true;
        } else if (strcmp(arg, "--strict-mi-key") == 0) {
            cfg.mi_probe_zero_key = false;
        } else if (strcmp(arg, "--reverse-auth") == 0) {
            cfg.reverse_authentication = true;
        } else if (strcmp(arg, "--no-remove-comp") == 0) {
            cfg.remove_current_compensation = false;
        } else if (strcmp(arg, "--no-dr-swap") == 0) {
            cfg.enable_mi_dr_swap = false;
        } else if (strcmp(arg, "--no-generic-pps") == 0) {
            cfg.enable_generic_pps = false;
        } else if (strcmp(arg, "--ocp-deduct-ma") == 0 && i + 1 < argc) {
            if (!parse_u32_arg(argv[++i], &cfg.div4_ocp_fcc_deduct_ma) ||
                cfg.div4_ocp_fcc_deduct_ma < OBS_PLATFORM_DIV4_MIN_OCP_DEDUCT_MA ||
                cfg.div4_ocp_fcc_deduct_ma > OBS_PLATFORM_DIV4_MAX_FCC_MA) {
                fprintf(stderr,
                        "open-batterysecret: --ocp-deduct-ma must be in [%u..%u] mA\n",
                        OBS_PLATFORM_DIV4_MIN_OCP_DEDUCT_MA,
                        OBS_PLATFORM_DIV4_MAX_FCC_MA);
                return 2;
            }
        } else if (strcmp(arg, "--max-soc") == 0 && i + 1 < argc) {
            if (!parse_u32_arg(argv[++i], &cfg.max_unlock_soc_pct) ||
                cfg.max_unlock_soc_pct > 100u) {
                return 2;
            }
        } else if (strcmp(arg, "--debounce-ms") == 0 && i + 1 < argc) {
            if (!parse_u32_arg(argv[++i], &cfg.debounce_ms) ||
                cfg.debounce_ms > OBS_MAX_DEBOUNCE_MS) {
                fprintf(stderr, "open-batterysecret: --debounce-ms must be in [0..%u] ms\n",
                        OBS_MAX_DEBOUNCE_MS);
                return 2;
            }
        } else if (strcmp(arg, "--fg-wait-ms") == 0 && i + 1 < argc) {
            if (!parse_u32_arg(argv[++i], &cfg.fg_digest_wait_ms) ||
                cfg.fg_digest_wait_ms > OBS_MAX_FG_DIGEST_WAIT_MS) {
                fprintf(stderr, "open-batterysecret: --fg-wait-ms must be in [0..%u] ms\n",
                        OBS_MAX_FG_DIGEST_WAIT_MS);
                return 2;
            }
        } else if (strcmp(arg, "--vdm-poll-ms") == 0 && i + 1 < argc) {
            if (!parse_u32_arg(argv[++i], &cfg.vdm_poll_interval_ms) ||
                cfg.vdm_poll_interval_ms == 0u ||
                cfg.vdm_poll_interval_ms > OBS_MAX_VDM_POLL_MS) {
                fprintf(stderr, "open-batterysecret: --vdm-poll-ms must be in [1..%u] ms\n",
                        OBS_MAX_VDM_POLL_MS);
                return 2;
            }
        } else if (strcmp(arg, "--dr-swap-poll-ms") == 0 && i + 1 < argc) {
            if (!parse_u32_arg(argv[++i], &cfg.dr_swap_poll_interval_ms) ||
                cfg.dr_swap_poll_interval_ms == 0u ||
                cfg.dr_swap_poll_interval_ms > OBS_MAX_DR_SWAP_POLL_MS) {
                fprintf(stderr, "open-batterysecret: --dr-swap-poll-ms must be in [1..%u] ms\n",
                        OBS_MAX_DR_SWAP_POLL_MS);
                return 2;
            }
        } else if (strcmp(arg, "--pd-slot") == 0 && i + 1 < argc) {
            uint32_t s = 0u;
            if (!parse_u32_arg(argv[++i], &s) || s >= OBS_MAX_PD_SLOTS) {
                return 2;
            }
            cfg.forced_pd_slot = (int)s;
        } else if (strcmp(arg, "--uevent-sock") == 0 && i + 1 < argc) {
            uevent_sock_path = argv[++i];
        } else if (strcmp(arg, "--stats-file") == 0 && i + 1 < argc) {
            stats_file = argv[++i];
        } else if (strcmp(arg, "--lock-file") == 0 && i + 1 < argc) {
            lock_file = argv[++i];
        } else if (strcmp(arg, "--once") == 0) {
            run_once = true;
        } else if (strcmp(arg, "--verbose") == 0) {
            cfg.verbose = true;
        } else {
            fprintf(stderr, "open-batterysecret: unknown option '%s'\n", arg);
            print_usage(argv[0]);
            return 2;
        }
    }

    if (obs_config_validate(&cfg) != 0) {
        fprintf(stderr, "open-batterysecret: invalid safety configuration invariants\n");
        return 2;
    }

    int lock_fd = -1;
    if (lock_file && lock_file[0] != '\0') {
        char lbase[256];
        int ldir = -1;
        int lrc = obs_main_open_parent_dir_nofollow(lock_file, &ldir, lbase, sizeof(lbase));
        if (lrc != 0) {
            fprintf(stderr, "open-batterysecret: cannot open lockfile '%s': %s\n",
                    lock_file, strerror(-lrc));
            return 1;
        }
        lock_fd = openat(ldir, lbase, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0644);
        int lerr = errno;
        close(ldir);
        if (lock_fd < 0) {
            fprintf(stderr, "open-batterysecret: cannot open lockfile '%s': %s\n",
                    lock_file, strerror(lerr));
            return 1;
        }
        struct stat lst;
        int fs_rc = fstat(lock_fd, &lst);
        if (fs_rc != 0 || !S_ISREG(lst.st_mode)) {
            int serr = (fs_rc != 0) ? errno : (S_ISDIR(lst.st_mode) ? EISDIR : EINVAL);
            close(lock_fd);
            fprintf(stderr, "open-batterysecret: invalid lockfile '%s': %s\n",
                    lock_file, strerror(serr));
            return 1;
        }
        if (flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
            close(lock_fd);
            return 0;
        }
        if (ftruncate(lock_fd, 0) == 0 && lseek(lock_fd, 0, SEEK_SET) == 0) {
            char pid_buf[32];
            int pn = snprintf(pid_buf, sizeof(pid_buf), "%ld\n", (long)getpid());
            if (pn > 0 && (size_t)pn < sizeof(pid_buf)) {
                ssize_t ignored = write(lock_fd, pid_buf, (size_t)pn);
                (void)ignored;
            }
        }
    }

    obs_keyset_t keys;
    obs_keyset_zero(&keys);
    if (key_file && key_file[0] != '\0') {
        int krc = obs_keyset_load_file(key_file, &keys);
        if (krc != 0) {
            fprintf(stderr, "open-batterysecret: failed loading keyfile '%s' (rc=%d)\n",
                    key_file, krc);
            if (lock_fd >= 0) {
                close(lock_fd);
            }
            return 1;
        }
    }

    obs_engine_t eng;
    int init_rc = obs_engine_init(&eng, &cfg, &keys);
    obs_keyset_zero(&keys);
    if (init_rc != 0) {
        fprintf(stderr, "open-batterysecret: engine init rejected invalid config (rc=%d)\n",
                init_rc);
        if (lock_fd >= 0) {
            close(lock_fd);
        }
        return 2;
    }

    obs_loop_stats_t lstats;
    memset(&lstats, 0, sizeof(lstats));

    int exit_rc = 0;
    int sig_pipe[2] = { -1, -1 };
    int uev_fd = -1;
    bool uev_sock_bound = false;

    if (run_once) {
        struct sigaction once_sa;
        memset(&once_sa, 0, sizeof(once_sa));
        once_sa.sa_handler = obs_signal_handler;
        sigemptyset(&once_sa.sa_mask);
        once_sa.sa_flags = 0;
        if (sigaction(SIGINT, &once_sa, NULL) != 0 ||
            sigaction(SIGTERM, &once_sa, NULL) != 0) {
            fprintf(stderr, "open-batterysecret: sigaction failed: %s\n", strerror(errno));
            exit_rc = 1;
            goto cleanup;
        }
        int start_rc = obs_engine_startup(&eng);
        if (start_rc != 0) {
            lstats.event_errors++;
            lstats.last_error = start_rc;
            fprintf(stderr, "open-batterysecret: --once startup failed (rc=%d: %s, action=%s)\n",
                    start_rc, strerror((start_rc < 0) ? -start_rc : start_rc),
                    obs_action_name(eng.st.last_action));
            exit_rc = 1;
        }
        write_stats_snapshot(stats_file, &eng, &lstats);
        goto cleanup;
    }

    if (pipe(sig_pipe) != 0) {
        fprintf(stderr, "open-batterysecret: pipe failed: %s\n", strerror(errno));
        exit_rc = 1;
        goto cleanup;
    }
    for (int i = 0; i < 2; ++i) {
        int fl = fcntl(sig_pipe[i], F_GETFL, 0);
        if (fl < 0 || fcntl(sig_pipe[i], F_SETFL, fl | O_NONBLOCK) != 0) {
            fprintf(stderr, "open-batterysecret: fcntl O_NONBLOCK failed: %s\n", strerror(errno));
            exit_rc = 1;
            goto cleanup;
        }
        int fdfl = fcntl(sig_pipe[i], F_GETFD, 0);
        if (fdfl < 0 || fcntl(sig_pipe[i], F_SETFD, fdfl | FD_CLOEXEC) != 0) {
            fprintf(stderr, "open-batterysecret: fcntl FD_CLOEXEC failed: %s\n", strerror(errno));
            exit_rc = 1;
            goto cleanup;
        }
    }
    g_sig_wr_fd = sig_pipe[1];

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = obs_signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    if (sigaction(SIGINT, &sa, NULL) != 0 ||
        sigaction(SIGTERM, &sa, NULL) != 0 ||
        sigaction(SIGUSR1, &sa, NULL) != 0) {
        fprintf(stderr, "open-batterysecret: sigaction failed: %s\n", strerror(errno));
        exit_rc = 1;
        goto cleanup;
    }

    if (uevent_sock_path) {
        uev_fd = open_unix_test_uevent_sock(uevent_sock_path);
        if (uev_fd >= 0) {
            uev_sock_bound = true;
        }
    } else {
        uev_fd = open_netlink_uevent_sock();
    }
    if (uev_fd < 0) {
        fprintf(stderr, "open-batterysecret: failed opening uevent socket (rc=%d)\n", uev_fd);
        exit_rc = 1;
        goto cleanup;
    }

    char uev_buf[OBS_UEVENT_BUF_SIZE];
    bool stop_requested = false;
    bool debounce_armed = false;
    uint64_t debounce_first_ms = 0u;
    uint64_t debounce_deadline_ms = 0u;
    uint64_t debounce_span_ms = (uint64_t)cfg.debounce_ms * 4ULL;
    uint64_t debounce_max_span_ms = (debounce_span_ms > 500ULL) ? debounce_span_ms : 500ULL;
    unsigned int retry_attempts = 0u;
    const unsigned int max_retry_attempts = 5u;
    uint64_t retry_interval_ms = (cfg.debounce_ms > 100u) ? (uint64_t)cfg.debounce_ms : 100ULL;
    bool retry_armed = false;
    uint64_t retry_deadline_ms = 0u;

    /* Run initial startup pass once BEFORE entering pure poll(-1) idle wait */
    {
        int start_rc = obs_engine_startup(&eng);
        obs_record_event_result(&eng, &lstats, "startup", start_rc,
                                retry_attempts, max_retry_attempts, retry_interval_ms,
                                &retry_armed, &retry_deadline_ms);
    }
    write_stats_snapshot(stats_file, &eng, &lstats);

    if (cfg.verbose) {
        fprintf(stderr, "open-batterysecret: ready (fg_auth=%d action=%s fg_keys=%u pd_slots=%u)\n",
                eng.st.fg_auth_done ? 1 : 0, obs_action_name(eng.st.last_action),
                eng.keys.fg_key_count, eng.keys.pd_valid_slot_count);
    }

    while (!stop_requested && !g_stop_requested) {
        if (g_stats_requested) {
            g_stats_requested = 0;
            write_stats_snapshot(stats_file, &eng, &lstats);
        }
        int timeout_ms = -1;
        uint64_t next_dl_ms = 0u;
        bool has_dl = false;
        if (debounce_armed) {
            next_dl_ms = debounce_deadline_ms;
            has_dl = true;
        }
        if (retry_armed && (!has_dl || retry_deadline_ms < next_dl_ms)) {
            next_dl_ms = retry_deadline_ms;
            has_dl = true;
        }
        if (has_dl) {
            uint64_t now = now_monotonic_ms();
            if (next_dl_ms > now) {
                uint64_t rem = next_dl_ms - now;
                timeout_ms = (rem > 60000u) ? 60000 : (int)rem;
            } else {
                timeout_ms = 0;
            }
        }

        struct pollfd pfds[2];
        pfds[0].fd = sig_pipe[0];
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = uev_fd;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;

        int prc = poll(pfds, 2, timeout_ms);
        if (prc < 0) {
            if (errno == EINTR) {
                bool sig_stats = false;
                drain_sig_pipe(sig_pipe[0], &stop_requested, &sig_stats);
                if (stop_requested || g_stop_requested) {
                    stop_requested = true;
                    break;
                }
                if (sig_stats || g_stats_requested) {
                    g_stats_requested = 0;
                    lstats.poll_wakeups++;
                    write_stats_snapshot(stats_file, &eng, &lstats);
                }
                continue;
            }
            exit_rc = 1;
            break;
        }

        if (prc > 0) {
            lstats.poll_wakeups++;
        }

        if (prc > 0 && (pfds[0].revents & POLLIN)) {
            bool sig_stats = false;
            drain_sig_pipe(sig_pipe[0], &stop_requested, &sig_stats);
            if (sig_stats || g_stats_requested) {
                /* SIGUSR1 snapshot: write counters without touching sysfs */
                g_stats_requested = 0;
                write_stats_snapshot(stats_file, &eng, &lstats);
            }
        }
        if (stop_requested || g_stop_requested) {
            stop_requested = true;
            break;
        }
        if (g_stats_requested) {
            g_stats_requested = 0;
            write_stats_snapshot(stats_file, &eng, &lstats);
        }

        if (prc > 0 && (pfds[1].revents & (POLLHUP | POLLNVAL))) {
            exit_rc = 1;
            break;
        }

        if (prc > 0 && (pfds[1].revents & (POLLIN | POLLERR))) {
            bool saw_relevant = false;
            if (pfds[1].revents & POLLERR) {
                int so_err = 0;
                socklen_t so_len = (socklen_t)sizeof(so_err);
                (void)getsockopt(uev_fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len);
                /* Netlink ENOBUFS overflow: schedule one resync pass and avoid spin */
                saw_relevant = true;
            }
            /* Cap per-poll drain to 256 messages so bursts/ENOBUFS cannot starve SIGTERM or debounce */
            for (unsigned int drained = 0u; drained < 256u; ++drained) {
                ssize_t nr = recv(uev_fd, uev_buf, sizeof(uev_buf) - 1u, MSG_DONTWAIT);
                if (nr < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    }
                    if (errno == EINTR) {
                        if (g_stop_requested) {
                            break;
                        }
                        continue;
                    }
                    if (errno == ENOBUFS) {
                        saw_relevant = true;
                        continue;
                    }
                    break;
                }
                if (nr == 0) {
                    break;
                }
                uev_buf[nr] = '\0';
                lstats.uevent_rx_total++;
                if (obs_uevent_is_relevant(uev_buf, (size_t)nr)) {
                    lstats.uevent_rx_relevant++;
                    saw_relevant = true;
                }
            }

            if (g_stop_requested) {
                stop_requested = true;
                break;
            }

            if (saw_relevant) {
                retry_attempts = 0u;
                if (cfg.debounce_ms == 0u) {
                    int ev_rc = obs_engine_on_event(&eng);
                    lstats.debounce_flushes++;
                    obs_record_event_result(&eng, &lstats, "event", ev_rc,
                                            retry_attempts, max_retry_attempts,
                                            retry_interval_ms, &retry_armed,
                                            &retry_deadline_ms);
                    write_stats_snapshot(stats_file, &eng, &lstats);
                } else {
                    uint64_t now = now_monotonic_ms();
                    if (!debounce_armed) {
                        debounce_armed = true;
                        debounce_first_ms = now;
                    }
                    uint64_t next_dl = now + cfg.debounce_ms;
                    uint64_t max_dl = debounce_first_ms + debounce_max_span_ms;
                    debounce_deadline_ms = (next_dl < max_dl) ? next_dl : max_dl;
                }
            }
        }

        if (g_stop_requested) {
            stop_requested = true;
            break;
        }

        if (debounce_armed && now_monotonic_ms() >= debounce_deadline_ms) {
            debounce_armed = false;
            debounce_first_ms = 0u;
            int ev_rc = obs_engine_on_event(&eng);
            lstats.debounce_flushes++;
            obs_record_event_result(&eng, &lstats, "debounce", ev_rc,
                                    retry_attempts, max_retry_attempts,
                                    retry_interval_ms, &retry_armed,
                                    &retry_deadline_ms);
            write_stats_snapshot(stats_file, &eng, &lstats);
            if (cfg.verbose) {
                fprintf(stderr, "open-batterysecret: event action=%s reads=%llu writes=%llu\n",
                        obs_action_name(eng.st.last_action),
                        (unsigned long long)eng.io.read_ops,
                        (unsigned long long)eng.io.write_ops);
            }
        } else if (retry_armed && !debounce_armed && now_monotonic_ms() >= retry_deadline_ms) {
            retry_armed = false;
            retry_attempts++;
            lstats.retry_runs++;
            int ev_rc = obs_engine_on_event(&eng);
            lstats.debounce_flushes++;
            obs_record_event_result(&eng, &lstats, "retry", ev_rc,
                                    retry_attempts, max_retry_attempts,
                                    retry_interval_ms, &retry_armed,
                                    &retry_deadline_ms);
            write_stats_snapshot(stats_file, &eng, &lstats);
        }
    }

cleanup:
    g_sig_wr_fd = -1;
    if (uev_fd >= 0) {
        close(uev_fd);
    }
    if (uev_sock_bound && uevent_sock_path) {
        obs_unlink_unix_sock_checked(uevent_sock_path);
    }
    if (sig_pipe[0] >= 0) {
        close(sig_pipe[0]);
    }
    if (sig_pipe[1] >= 0) {
        close(sig_pipe[1]);
    }
    /*
     * Explicit shutdown handoff BEFORE releasing singleton lock and destroying keys (P1-04):
     * Confirms safe release only on verified physical unplug or confirmed complete non-DIV_4
     * state with no pending retry/vp clear; under load, missing caps, or unknown online state
     * maintains conservative OCP thermal limit protection without zeroing wired_chg_curr.
     */
    if (eng.st.config_valid) {
        int ho_rc = obs_engine_shutdown_handoff(&eng);
        if (ho_rc != 0) {
            lstats.event_errors++;
            lstats.last_error = ho_rc;
            fprintf(stderr,
                    "open-batterysecret: shutdown handoff failed (rc=%d: %s, reason=%s, demote_confirmed=%d, guard_active=%d, applied_ua=%lld)\n",
                    ho_rc, strerror((ho_rc < 0) ? -ho_rc : ho_rc),
                    obs_shutdown_reason_name(eng.st.last_shutdown_reason),
                    eng.st.last_shutdown_demote_confirmed ? 1 : 0,
                    eng.st.ocp_guard_active ? 1 : 0,
                    (long long)eng.st.ocp_guard_applied_ua);
            if (exit_rc == 0) {
                exit_rc = 1;
            }
        } else if (eng.st.ocp_guard_active || cfg.verbose) {
            fprintf(stderr,
                    "open-batterysecret: shutdown handoff complete (reason=%s, demote_confirmed=%d, guard_active=%d, applied_ua=%lld)\n",
                    obs_shutdown_reason_name(eng.st.last_shutdown_reason),
                    eng.st.last_shutdown_demote_confirmed ? 1 : 0,
                    eng.st.ocp_guard_active ? 1 : 0,
                    (long long)eng.st.ocp_guard_applied_ua);
        }
        write_stats_snapshot(stats_file, &eng, &lstats);
    }
    if (lock_fd >= 0) {
        close(lock_fd);
    }
    obs_engine_destroy(&eng);
    return exit_rc;
}
