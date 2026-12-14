/* SPDX-License-Identifier: Apache-2.0 */
/*
 * obs_sysfs.c - Bounded sysroot-prefixed sysfs I/O, TCPC caps_info parser,
 * external local keyfile loader, and kernel uevent filter.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "obs_sysfs.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if !defined(O_PATH) && defined(__linux__) && \
    (defined(__aarch64__) || defined(__x86_64__) || defined(__arm__) || \
     defined(__i386__) || defined(__riscv))
#define O_PATH 010000000 /* Linux ABI 0x200000 */
#endif

#ifdef O_PATH
#define OBS_OPEN_DIR_FLAGS (O_PATH | O_DIRECTORY | O_CLOEXEC)
#else
#define OBS_OPEN_DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_CLOEXEC)
#endif

#define OBS_KEYFILE_MAX_BYTES 32768u

static int obs_open_parent_dir_nofollow(const char *path, int *out_dirfd,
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
        cur = open(".", OBS_OPEN_DIR_FLAGS);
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
        cur = open("/", OBS_OPEN_DIR_FLAGS);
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
        cur = open("/", OBS_OPEN_DIR_FLAGS);
        while (*p == '/') {
            p++;
        }
    } else {
        cur = open(".", OBS_OPEN_DIR_FLAGS);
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
        next = openat(cur, name, OBS_OPEN_DIR_FLAGS | O_NOFOLLOW);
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

static bool is_safe_rel_path(const char *rel)
{
    if (!rel || rel[0] != '/') {
        return false;
    }
    const char *p = rel;
    while (*p != '\0') {
        if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || p[2] == '\0')) {
            return false;
        }
        const char *slash = strchr(p, '/');
        if (!slash) {
            break;
        }
        p = slash + 1;
    }
    return true;
}

int obs_join_sysroot(char *out, size_t out_cap, const char *sysroot, const char *rel)
{
    if (!out || out_cap < 2u || !is_safe_rel_path(rel)) {
        return -EINVAL;
    }

    if (!sysroot || sysroot[0] == '\0' || strcmp(sysroot, "/") == 0) {
        int n = snprintf(out, out_cap, "%s", rel);
        if (n < 0 || (size_t)n >= out_cap) {
            return -ENAMETOOLONG;
        }
        return 0;
    }

    size_t slen = strlen(sysroot);
    while (slen > 1u && sysroot[slen - 1u] == '/') {
        slen--;
    }
    if (slen >= out_cap || slen > (size_t)INT_MAX) {
        return -ENAMETOOLONG;
    }

    int n = snprintf(out, out_cap, "%.*s%s", (int)slen, sysroot, rel);
    if (n < 0 || (size_t)n >= out_cap) {
        return -ENAMETOOLONG;
    }
    return 0;
}

int obs_sysfs_probe_exists(const char *sysroot, const char *rel, bool *out_exists)
{
    if (!out_exists) {
        return -EINVAL;
    }
    *out_exists = false;

    char path[OBS_PATH_MAX];
    int rc = obs_join_sysroot(path, sizeof(path), sysroot, rel);
    if (rc != 0) {
        return rc;
    }

    struct stat st;
    if (fstatat(AT_FDCWD, path, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        *out_exists = true;
        return 0;
    }
    int err = errno;
    if (err == ENOENT || err == ENOTDIR) {
        *out_exists = false;
        return 0;
    }
    /* Non-ENOENT errors (e.g. EACCES) indicate the path is not statically absent */
    *out_exists = true;
    return -err;
}

int obs_sysfs_read_raw(const char *sysroot, const char *rel,
                       char *buf, size_t cap, size_t *out_len, obs_io_stats_t *stats)
{
    if (!buf || cap < 2u) {
        return -EINVAL;
    }
    buf[0] = '\0';
    if (out_len) {
        *out_len = 0u;
    }

    char path[OBS_PATH_MAX];
    int rc = obs_join_sysroot(path, sizeof(path), sysroot, rel);
    if (rc != 0) {
        if (stats) {
            stats->read_errors++;
        }
        return rc;
    }

    if (stats) {
        stats->read_ops++;
    }

    /* Allow symlinked parent dirs (/sys/class/...), block leaf symlinks & FIFO hang */
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        int err = -errno;
        if (stats) {
            stats->read_errors++;
        }
        return err;
    }
    {
        struct stat st;
        if (fstat(fd, &st) != 0) {
            int err = -errno;
            close(fd);
            if (stats) {
                stats->read_errors++;
            }
            return err;
        }
        if (!S_ISREG(st.st_mode)) {
            int err = S_ISDIR(st.st_mode) ? -EISDIR : -EINVAL;
            close(fd);
            if (stats) {
                stats->read_errors++;
            }
            return err;
        }
    }

    size_t total = 0u;
    while (total + 1u < cap) {
        ssize_t r = read(fd, buf + total, (cap - 1u) - total);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = -errno;
            close(fd);
            buf[0] = '\0';
            if (stats) {
                stats->read_errors++;
            }
            return err;
        }
        if (r == 0) {
            break;
        }
        total += (size_t)r;
    }

    close(fd);
    buf[total] = '\0';
    if (out_len) {
        *out_len = total;
    }
    return 0;
}

int obs_sysfs_read_str(const char *sysroot, const char *rel,
                       char *buf, size_t cap, obs_io_stats_t *stats)
{
    size_t len = 0u;
    int rc = obs_sysfs_read_raw(sysroot, rel, buf, cap, &len, stats);
    if (rc != 0) {
        return rc;
    }

    /* Truncate at any embedded NUL to keep C-string handling well-defined */
    len = strnlen(buf, len);
    while (len > 0u && (buf[len - 1u] == '\n' || buf[len - 1u] == '\r' ||
                        buf[len - 1u] == ' '  || buf[len - 1u] == '\t')) {
        buf[--len] = '\0';
    }
    size_t start = 0u;
    while (start < len && (buf[start] == ' ' || buf[start] == '\t')) {
        start++;
    }
    if (start > 0u) {
        memmove(buf, buf + start, (len - start) + 1u);
        len -= start;
    }
    if (len == 0u) {
        return -ENODATA;
    }
    return 0;
}

int obs_sysfs_write_str(const char *sysroot, const char *rel,
                        const char *val, obs_io_stats_t *stats)
{
    if (!val) {
        return -EINVAL;
    }
    size_t len = strlen(val);
    if (len == 0u) {
        return -EINVAL;
    }

    char path[OBS_PATH_MAX];
    int rc = obs_join_sysroot(path, sizeof(path), sysroot, rel);
    if (rc != 0) {
        if (stats) {
            stats->write_errors++;
        }
        return rc;
    }

    if (stats) {
        stats->write_ops++;
    }

    /* Block leaf symlinks & FIFO hang; defer truncate until S_ISREG verified */
    int fd = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        int err = -errno;
        if (stats) {
            stats->write_errors++;
        }
        return err;
    }
    {
        struct stat st;
        if (fstat(fd, &st) != 0) {
            int err = -errno;
            close(fd);
            if (stats) {
                stats->write_errors++;
            }
            return err;
        }
        if (!S_ISREG(st.st_mode)) {
            int err = S_ISDIR(st.st_mode) ? -EISDIR : -EINVAL;
            close(fd);
            if (stats) {
                stats->write_errors++;
            }
            return err;
        }
        /* Truncate regular virtual-sysfs files; real kernfs ignores/returns EINVAL */
        if (ftruncate(fd, 0) != 0) {
            /* Best-effort truncate: kernfs attributes do not support ftruncate */
        }
    }

    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, val + off, len - off);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = -errno;
            close(fd);
            if (stats) {
                stats->write_errors++;
            }
            return err;
        }
        if (w == 0) {
            close(fd);
            if (stats) {
                stats->write_errors++;
            }
            return -EIO;
        }
        off += (size_t)w;
    }

    if (close(fd) != 0) {
        int err = -errno;
        if (stats) {
            stats->write_errors++;
        }
        return err;
    }
    return 0;
}

int obs_sysfs_read_i64(const char *sysroot, const char *rel,
                       int64_t *out, obs_io_stats_t *stats)
{
    if (!out) {
        return -EINVAL;
    }
    char buf[64];
    int rc = obs_sysfs_read_str(sysroot, rel, buf, sizeof(buf), stats);
    if (rc != 0) {
        return rc;
    }
    char *end = NULL;
    errno = 0;
    long long v = strtoll(buf, &end, 10);
    if (errno != 0 || end == buf || *end != '\0') {
        return -EINVAL;
    }
    *out = (int64_t)v;
    return 0;
}

int obs_sysfs_write_i64(const char *sysroot, const char *rel,
                        int64_t val, obs_io_stats_t *stats)
{
    char buf[40];
    int n = snprintf(buf, sizeof(buf), "%lld\n", (long long)val);
    if (n <= 0 || (size_t)n >= sizeof(buf)) {
        return -EINVAL;
    }
    return obs_sysfs_write_str(sysroot, rel, buf, stats);
}

int obs_sysfs_read_hex_u32(const char *sysroot, const char *rel,
                           uint32_t *out, obs_io_stats_t *stats)
{
    if (!out) {
        return -EINVAL;
    }
    char buf[64];
    int rc = obs_sysfs_read_str(sysroot, rel, buf, sizeof(buf), stats);
    if (rc != 0) {
        return rc;
    }
    return obs_parse_hex_u32(buf, out);
}

static bool parse_u32_token(const char **cursor, uint32_t *out)
{
    const char *p = *cursor;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (!isdigit((unsigned char)*p)) {
        return false;
    }
    uint64_t acc = 0u;
    while (isdigit((unsigned char)*p)) {
        acc = (acc * 10u) + (uint64_t)(*p - '0');
        if (acc > UINT32_MAX) {
            return false;
        }
        p++;
    }
    if (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        return false;
    }
    *cursor = p;
    *out = (uint32_t)acc;
    return true;
}

int obs_parse_tcpc_caps_info(const char *text, obs_pps_caps_t *out)
{
    if (!text || !out) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));

    bool saw_remote_src_hdr = false;
    bool in_remote_src = false;
    bool malformed_entry = false;
    uint32_t valid_cap_entries = 0u;
    const char *p = text;

    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t raw_line_len = eol ? (size_t)(eol - p) : strlen(p);

        if (in_remote_src && raw_line_len >= 160u) {
            malformed_entry = true;
            break;
        }

        char line[160];
        size_t line_len = (raw_line_len >= sizeof(line)) ? (sizeof(line) - 1u) : raw_line_len;
        memcpy(line, p, line_len);
        line[line_len] = '\0';
        while (line_len > 0u && (line[line_len - 1u] == '\r' || line[line_len - 1u] == ' ' ||
                                 line[line_len - 1u] == '\t')) {
            line[--line_len] = '\0';
        }

        if (strncmp(line, "remote_src_cap", 14u) == 0) {
            saw_remote_src_hdr = true;
            in_remote_src = true;
        } else if (in_remote_src) {
            const char *trimmed = line;
            while (*trimmed == ' ' || *trimmed == '\t') {
                trimmed++;
            }
            if (*trimmed == '\0') {
                /* Skip blank lines within section */
            } else if (!isdigit((unsigned char)*trimmed)) {
                /* Reached next section such as remote_snk_cap */
                in_remote_src = false;
            } else {
                const char *cur = trimmed;
                uint32_t ptype = 0u, min_mv = 0u, max_mv = 0u, max_ma = 0u;
                bool tokens_ok = parse_u32_token(&cur, &ptype) &&
                                 parse_u32_token(&cur, &min_mv) &&
                                 parse_u32_token(&cur, &max_mv) &&
                                 parse_u32_token(&cur, &max_ma);
                while (tokens_ok && (*cur == ' ' || *cur == '\t')) {
                    cur++;
                }
                if (!tokens_ok || *cur != '\0') {
                    /* Truncated or corrupted numeric capability row: fail closed */
                    malformed_entry = true;
                    break;
                }
                bool entry_valid = false;
                if (ptype == 3u) {
                    /* TCPM_POWER_CAP_VAL_TYPE_AUGMENT == 3 (USB-PD 3.0 PPS APDO) */
                    entry_valid = (min_mv > 0u && max_mv > min_mv &&
                                   max_mv <= 48000u && max_ma > 0u && max_ma <= 20000u);
                } else if (ptype == 0u || ptype == 2u) {
                    /* Fixed or Variable PDO */
                    entry_valid = (min_mv > 0u && max_mv >= min_mv &&
                                   max_mv <= 48000u && max_ma > 0u && max_ma <= 20000u);
                } else if (ptype == 1u) {
                    /* Battery PDO (ioper field carries power in mW) */
                    entry_valid = (min_mv > 0u && max_mv >= min_mv &&
                                   max_mv <= 48000u && max_ma > 0u);
                }
                if (!entry_valid) {
                    malformed_entry = true;
                    break;
                }
                valid_cap_entries++;
                if (ptype == 3u) {
                    uint32_t power_w = (uint32_t)(((uint64_t)max_mv * (uint64_t)max_ma) / 1000000ULL);
                    out->apdo_count++;

                    /*
                     * Match kernel mca_quick_charger.h thresholds independently:
                     *   DIV_4: max_mv >= 18000 && min_mv <= 12000
                     *   DIV_2: max_mv >= 9000  && min_mv <= 6000
                     */
                    if (max_mv >= 18000u && min_mv <= 12000u) {
                        if (!out->has_div4_apdo ||
                            max_ma > out->div4_max_ma ||
                            (max_ma == out->div4_max_ma && power_w > out->div4_max_w)) {
                            out->has_div4_apdo = true;
                            out->div4_min_mv = min_mv;
                            out->div4_max_mv = max_mv;
                            out->div4_max_ma = max_ma;
                            out->div4_max_w = power_w;
                        }
                    }
                    if (max_mv >= 9000u && min_mv <= 6000u) {
                        uint32_t div2_eff_mv = (max_mv > 11000u) ? 11000u : max_mv;
                        uint32_t div2_w = (uint32_t)(((uint64_t)div2_eff_mv * (uint64_t)max_ma) / 1000000ULL);
                        if (!out->has_div2_apdo ||
                            div2_w > out->div2_max_w ||
                            (div2_w == out->div2_max_w && max_ma > out->div2_max_ma)) {
                            out->has_div2_apdo = true;
                            out->div2_min_mv = min_mv;
                            out->div2_max_mv = max_mv;
                            out->div2_max_ma = max_ma;
                            out->div2_max_w = div2_w;
                        }
                    }
                }
            }
        }

        if (!eol) {
            break;
        }
        p = eol + 1;
    }

    if (malformed_entry) {
        memset(out, 0, sizeof(*out));
        return -EBADMSG;
    }
    if (!saw_remote_src_hdr || valid_cap_entries == 0u) {
        memset(out, 0, sizeof(*out));
        return -ENODATA;
    }
    out->has_caps_info = true;
    return 0;
}

void obs_keyset_zero(obs_keyset_t *ks)
{
    if (!ks) {
        return;
    }
    obs_secure_zero(ks, sizeof(*ks));
}

static char *trim_inplace(char *s)
{
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') {
        s++;
    }
    size_t n = strlen(s);
    while (n > 0u && (s[n - 1u] == ' ' || s[n - 1u] == '\t' ||
                      s[n - 1u] == '\r' || s[n - 1u] == '\n')) {
        s[--n] = '\0';
    }
    return s;
}

int obs_keyset_load_file(const char *path, obs_keyset_t *ks)
{
    if (!path || path[0] == '\0' || !ks) {
        return -EINVAL;
    }

    obs_keyset_zero(ks);

    char base[256];
    int dirfd = -1;
    int prc = obs_open_parent_dir_nofollow(path, &dirfd, base, sizeof(base));
    if (prc != 0) {
        return prc;
    }
    int fd = openat(dirfd, base, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    int oerr = (fd < 0) ? -errno : 0;
    close(dirfd);
    if (fd < 0) {
        return oerr;
    }
    {
        struct stat st;
        if (fstat(fd, &st) != 0) {
            int err = -errno;
            close(fd);
            return err;
        }
        if (!S_ISREG(st.st_mode)) {
            close(fd);
            return S_ISDIR(st.st_mode) ? -EISDIR : -EINVAL;
        }
    }

    char *buf = (char *)calloc(1u, OBS_KEYFILE_MAX_BYTES + 1u);
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }

    size_t total = 0u;
    while (total < OBS_KEYFILE_MAX_BYTES) {
        ssize_t r = read(fd, buf + total, OBS_KEYFILE_MAX_BYTES - total);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = -errno;
            close(fd);
            obs_secure_zero(buf, OBS_KEYFILE_MAX_BYTES);
            free(buf);
            return err;
        }
        if (r == 0) {
            break;
        }
        total += (size_t)r;
    }

    /* Reject unexpectedly huge files or trailing read errors */
    char probe = 0;
    ssize_t extra;
    do {
        extra = read(fd, &probe, 1u);
    } while (extra < 0 && errno == EINTR);
    int probe_err = (extra < 0) ? -errno : 0;
    obs_secure_zero(&probe, sizeof(probe));
    close(fd);
    if (extra < 0) {
        obs_secure_zero(buf, OBS_KEYFILE_MAX_BYTES);
        free(buf);
        return probe_err;
    }
    if (extra > 0) {
        obs_secure_zero(buf, OBS_KEYFILE_MAX_BYTES);
        free(buf);
        return -EFBIG;
    }
    if (total > 0u && memchr(buf, '\0', total) != NULL) {
        obs_secure_zero(buf, OBS_KEYFILE_MAX_BYTES);
        free(buf);
        return -EINVAL;
    }
    buf[total] = '\0';

    int rc = 0;
    char *cursor = buf;
    while (*cursor != '\0') {
        char *eol = strchr(cursor, '\n');
        if (eol) {
            *eol = '\0';
        }
        char *line = trim_inplace(cursor);
        if (line[0] != '\0' && line[0] != '#') {
            char *eq = strchr(line, '=');
            if (!eq) {
                rc = -EINVAL;
                break;
            }
            *eq = '\0';
            char *k = trim_inplace(line);
            char *v = trim_inplace(eq + 1);

            if (strcmp(k, "fg_key") == 0 || strcmp(k, "fg_key.0") == 0) {
                if (obs_hex_decode(v, ks->fg_keys[0], OBS_SHA256_DIGEST_SIZE) != 0) {
                    rc = -EINVAL;
                    break;
                }
                ks->fg_key_valid[0] = true;
            } else if (strcmp(k, "fg_key.1") == 0) {
                if (obs_hex_decode(v, ks->fg_keys[1], OBS_SHA256_DIGEST_SIZE) != 0) {
                    rc = -EINVAL;
                    break;
                }
                ks->fg_key_valid[1] = true;
            } else if (strcmp(k, "fg_key.2") == 0) {
                if (obs_hex_decode(v, ks->fg_keys[2], OBS_SHA256_DIGEST_SIZE) != 0) {
                    rc = -EINVAL;
                    break;
                }
                ks->fg_key_valid[2] = true;
            } else if (strncmp(k, "pd_slot.", 8u) == 0 && isdigit((unsigned char)k[8]) && k[9] == '.') {
                uint32_t idx = (uint32_t)(k[8] - '0');
                const char *field = k + 10;
                if (idx >= OBS_MAX_PD_SLOTS) {
                    rc = -EINVAL;
                    break;
                }
                if (strcmp(field, "seed") == 0) {
                    if (obs_hex_decode(v, ks->pd_slots[idx].seed, OBS_PD_SEED_SIZE) != 0) {
                        rc = -EINVAL;
                        break;
                    }
                    ks->pd_slots[idx].has_seed = true;
                } else if (strcmp(field, "key") == 0) {
                    if (obs_hex_decode(v, ks->pd_slots[idx].key, OBS_SHA256_DIGEST_SIZE) != 0) {
                        rc = -EINVAL;
                        break;
                    }
                    ks->pd_slots[idx].has_key = true;
                } else {
                    rc = -EINVAL;
                    break;
                }
            } else {
                rc = -EINVAL;
                break;
            }
        }

        if (!eol) {
            break;
        }
        cursor = eol + 1;
    }

    obs_secure_zero(buf, OBS_KEYFILE_MAX_BYTES);
    free(buf);

    if (rc != 0) {
        obs_keyset_zero(ks);
        return rc;
    }

    for (uint32_t i = 0u; i < OBS_MAX_FG_KEYS; ++i) {
        if (ks->fg_key_valid[i]) {
            ks->fg_key_count++;
        }
    }
    for (uint32_t i = 0u; i < OBS_MAX_PD_SLOTS; ++i) {
        if (ks->pd_slots[i].has_seed && ks->pd_slots[i].has_key) {
            ks->pd_valid_slot_count++;
        }
    }
    return 0;
}

bool obs_uevent_is_relevant(const char *buf, size_t len)
{
    if (!buf || len == 0u) {
        return false;
    }

    bool is_add_or_bind = false;
    bool has_subsys_ps = false;
    bool has_ps_name = false;
    bool is_ps_battery = false;
    bool matched_relevant = false;

    size_t pos = 0u;
    while (pos < len) {
        size_t slen = strnlen(buf + pos, len - pos);
        if (slen == 0u) {
            pos++;
            continue;
        }
        const char *entry = buf + pos;

        if ((slen == 10u && memcmp(entry, "ACTION=add", 10u) == 0) ||
            (slen == 11u && memcmp(entry, "ACTION=bind", 11u) == 0)) {
            is_add_or_bind = true;
        } else if ((slen == 21u && memcmp(entry, "POWER_SUPPLY_NAME=usb", 21u) == 0) ||
                   (slen == 26u && memcmp(entry, "POWER_SUPPLY_NAME=wireless", 26u) == 0) ||
                   (slen == 20u && memcmp(entry, "POWER_SUPPLY_NAME=ac", 20u) == 0) ||
                   (slen == 20u && memcmp(entry, "POWER_SUPPLY_NAME=pd", 20u) == 0) ||
                   (slen == 33u && memcmp(entry, "POWER_SUPPLY_NAME=subpmic-battery", 33u) == 0) ||
                   (slen == 15u && memcmp(entry, "SUBSYSTEM=typec", 15u) == 0) ||
                   (slen == 14u && memcmp(entry, "SUBSYSTEM=tcpc", 14u) == 0) ||
                   (slen == 18u && memcmp(entry, "SUBSYSTEM=xm_power", 18u) == 0) ||
                   (slen == 13u && memcmp(entry, "DATA_ROLE=ufp", 13u) == 0) ||
                   (slen == 13u && memcmp(entry, "DATA_ROLE=dfp", 13u) == 0)) {
            matched_relevant = true;
        } else if (slen == 25u && memcmp(entry, "POWER_SUPPLY_NAME=battery", 25u) == 0) {
            has_ps_name = true;
            is_ps_battery = true;
        } else if (slen >= 18u && memcmp(entry, "POWER_SUPPLY_NAME=", 18u) == 0) {
            has_ps_name = true;
        } else if (slen == 22u && memcmp(entry, "SUBSYSTEM=power_supply", 22u) == 0) {
            has_subsys_ps = true;
        } else if (slen >= 8u && memcmp(entry, "DEVPATH=", 8u) == 0) {
            char tmp[256];
            size_t copy_len = (slen < sizeof(tmp) - 1u) ? slen : (sizeof(tmp) - 1u);
            memcpy(tmp, entry, copy_len);
            tmp[copy_len] = '\0';
            if (strstr(tmp, "power_supply/usb") != NULL ||
                strstr(tmp, "power_supply/wireless") != NULL ||
                strstr(tmp, "xm_power") != NULL ||
                strstr(tmp, "typec") != NULL ||
                strstr(tmp, "tcpc") != NULL ||
                strstr(tmp, "mca_") != NULL ||
                strstr(tmp, "subpmic") != NULL) {
                matched_relevant = true;
            }
        }

        pos += slen + 1u;
    }

    /*
     * Always filter routine battery SOC/temperature change ticks FIRST, even when
     * DEVPATH contains mca_business_battery or subpmic on XRING O1 hardware.
     */
    if (is_ps_battery) {
        return is_add_or_bind;
    }
    if (matched_relevant) {
        return true;
    }
    if (has_subsys_ps && !has_ps_name) {
        return true;
    }
    return false;
}

static bool is_valid_usb_type_char(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') ||
           c == '_' || c == '-' || c == '.';
}

static int read_bounded_usb_type_token(const char *sysroot, const char *rel,
                                       char *out_buf, size_t out_cap,
                                       obs_io_stats_t *stats)
{
    if (!out_buf || out_cap < (OBS_USB_TYPE_RAW_MAX + 1u)) {
        return -EINVAL;
    }
    out_buf[0] = '\0';

    /* Read up to OBS_USB_TYPE_RAW_MAX + 1 bytes so oversize strings are caught instead of truncated */
    char raw[OBS_USB_TYPE_RAW_MAX + 2u];
    size_t raw_len = 0u;
    int rc = obs_sysfs_read_raw(sysroot, rel, raw, sizeof(raw), &raw_len, stats);
    if (rc != 0) {
        return rc;
    }
    if (raw_len > OBS_USB_TYPE_RAW_MAX) {
        return -E2BIG;
    }
    for (size_t i = 0u; i < raw_len; ++i) {
        if (raw[i] == '\0') {
            return -EINVAL;
        }
    }

    size_t start = 0u;
    size_t end = raw_len;
    while (end > start && (raw[end - 1u] == '\n' || raw[end - 1u] == '\r' ||
                           raw[end - 1u] == ' '  || raw[end - 1u] == '\t')) {
        end--;
    }
    while (start < end && (raw[start] == ' ' || raw[start] == '\t')) {
        start++;
    }
    size_t clean_len = end - start;
    if (clean_len == 0u) {
        return -ENODATA;
    }
    for (size_t i = start; i < end; ++i) {
        if (!is_valid_usb_type_char((unsigned char)raw[i])) {
            return -EINVAL;
        }
    }
    memcpy(out_buf, raw + start, clean_len);
    out_buf[clean_len] = '\0';
    return 0;
}

obs_usb_type_t obs_parse_usb_type(const char *raw)
{
    if (!raw || raw[0] == '\0') {
        return OBS_USB_TYPE_UNKNOWN;
    }
    if (strcmp(raw, "PD_PPS") == 0 || strcmp(raw, "USB_PD_PPS") == 0) {
        return OBS_USB_TYPE_USB_PD_PPS;
    }
    if (strcmp(raw, "USB_PD") == 0 || strcmp(raw, "PD") == 0) {
        return OBS_USB_TYPE_USB_PD;
    }
    if (strcmp(raw, "USB_HVDCP") == 0 || strcmp(raw, "USB_HVDCP_3") == 0 ||
        strcmp(raw, "USB_HVDCP_3P5") == 0 || strcmp(raw, "HVDCP") == 0) {
        return OBS_USB_TYPE_USB_HVDCP;
    }
    if (strcmp(raw, "USB_DCP") == 0 || strcmp(raw, "DCP") == 0) {
        return OBS_USB_TYPE_USB_DCP;
    }
    if (strcmp(raw, "USB_CDP") == 0 || strcmp(raw, "CDP") == 0) {
        return OBS_USB_TYPE_USB_CDP;
    }
    if (strcmp(raw, "USB") == 0 || strcmp(raw, "USB_SDP") == 0 || strcmp(raw, "SDP") == 0) {
        return OBS_USB_TYPE_USB;
    }
    return OBS_USB_TYPE_UNKNOWN;
}

const char *obs_usb_type_name(obs_usb_type_t type)
{
    switch (type) {
    case OBS_USB_TYPE_USB:        return "USB";
    case OBS_USB_TYPE_USB_DCP:    return "USB_DCP";
    case OBS_USB_TYPE_USB_CDP:    return "USB_CDP";
    case OBS_USB_TYPE_USB_HVDCP:  return "USB_HVDCP";
    case OBS_USB_TYPE_USB_PD:     return "USB_PD";
    case OBS_USB_TYPE_USB_PD_PPS: return "USB_PD_PPS";
    case OBS_USB_TYPE_UNKNOWN:
    default:                      return "Unknown";
    }
}

int obs_sysfs_read_usb_type(const char *sysroot,
                            obs_usb_type_t *out_type,
                            obs_usb_type_src_t *out_src,
                            obs_io_stats_t *stats)
{
    if (!out_type) {
        return -EINVAL;
    }
    *out_type = OBS_USB_TYPE_UNKNOWN;
    if (out_src) {
        *out_src = OBS_USB_TYPE_SRC_NONE;
    }

    char tok[OBS_USB_TYPE_RAW_MAX + 1u];

    /*
     * Priority 1: /sys/class/power_supply/usb/real_type (kernels/firmware exposing real_type).
     * Strictly fall back ONLY on -ENOENT; any permission/symlink/oversize error fails closed.
     */
    int rc = read_bounded_usb_type_token(sysroot, OBS_PATH_USB_REAL_TYPE, tok, sizeof(tok), stats);
    if (rc == 0) {
        *out_type = obs_parse_usb_type(tok);
        if (out_src) {
            *out_src = OBS_USB_TYPE_SRC_USB_REAL_TYPE;
        }
        return 0;
    }
    if (rc != -ENOENT) {
        return rc;
    }

    /*
     * Priority 2: /sys/class/subpmic-battery/real_type (OS4 sub-PMIC fine-grained type).
     * Strictly fall back ONLY on -ENOENT; any readable token (including Unknown/NONSTD)
     * is returned directly from this node, and any non-ENOENT error fails closed.
     */
    rc = read_bounded_usb_type_token(sysroot, OBS_PATH_SUBPMIC_REAL_TYPE, tok, sizeof(tok), stats);
    if (rc == 0) {
        *out_type = obs_parse_usb_type(tok);
        if (out_src) {
            *out_src = OBS_USB_TYPE_SRC_SUBPMIC_REAL_TYPE;
        }
        return 0;
    }
    if (rc != -ENOENT) {
        return rc;
    }

    /*
     * Priority 3: /sys/class/power_supply/usb/type (verified present on XRING O1 6.18.32 silicon
     * where usb/real_type is absent, reporting USB_PD / USB_DCP / USB / etc.).
     */
    rc = read_bounded_usb_type_token(sysroot, OBS_PATH_USB_TYPE, tok, sizeof(tok), stats);
    if (rc == 0) {
        *out_type = obs_parse_usb_type(tok);
        if (out_src) {
            *out_src = OBS_USB_TYPE_SRC_USB_TYPE;
        }
        return 0;
    }
    return rc;
}
