/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * xring_wfc_xcap_ctl_main.c - Standalone GPL-2.0-only PIE CLI for MTK T800
 * XCAP (RFC 4825 / 3GPP TS 24.623) and VoWiFi (WFC_* + RFC 7296 IKEv2) control.
 *
 * Strictly isolated mere-aggregation executable inside modem-gpl2/:
 *   - Communicates with openmipcd strictly over AF_UNIX SOCK_SEQPACKET IPC
 *   - Zero .so/.a linkage into Apache-2.0/MIT components
 *   - Hardened file I/O: parent-dir O_NOFOLLOW walk, leaf O_NOFOLLOW|O_NONBLOCK,
 *     FIFO/dir/symlink rejection, kernfs-compatible bounded streaming read
 *   - Zero chmod/fchmod/fchmodat/abort/assert/TLS
 *
 * Exit codes: 0 = pass, 1 = runtime/protocol failure, 2 = CLI usage error.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "mipc_proto.h"
#include "modem_common.h"
#include "vowifi_proto.h"
#include "xcap_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#if !defined(O_PATH) && defined(__linux__) && \
    (defined(__aarch64__) || defined(__x86_64__) || defined(__arm__) || \
     defined(__i386__) || defined(__riscv))
#define O_PATH 010000000 /* Linux ABI 0x200000 */
#endif

#define XRING_WFC_CTL_VERSION "1.0.0-u4c"
#define MAX_SECRET_FILE_BYTES 1024u
#define READ_CHUNK_BYTES      4096u

/* =========================================================================
 * JSON & Hex formatting helpers
 * ========================================================================= */

static void print_json_str(const char *s)
{
    const unsigned char *p = (const unsigned char *)(s ? s : "");
    putchar('"');
    for (; *p != '\0'; p++) {
        switch (*p) {
        case '"':  fputs("\\\"", stdout); break;
        case '\\': fputs("\\\\", stdout); break;
        case '\b': fputs("\\b", stdout);  break;
        case '\f': fputs("\\f", stdout);  break;
        case '\n': fputs("\\n", stdout);  break;
        case '\r': fputs("\\r", stdout);  break;
        case '\t': fputs("\\t", stdout);  break;
        default:
            if (*p < 0x20u || *p == 0x7Fu) {
                printf("\\u%04x", (unsigned int)*p);
            } else {
                putchar((int)*p);
            }
            break;
        }
    }
    putchar('"');
}

static void print_err_json(const char *cmd, int rc, const char *detail)
{
    fputs("{\"command\":", stdout);
    print_json_str(cmd);
    printf(",\"ok\":false,\"error\":%d,\"detail\":", rc);
    print_json_str(detail ? detail : strerror(rc < 0 ? -rc : rc));
    puts("}");
}

static int hex_nibble(unsigned char c)
{
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

static int decode_hex_alloc(const char *hex, size_t max_bytes, uint8_t **out_buf, size_t *out_len)
{
    size_t hlen;
    if (!hex || hex[0] == '\0' || !out_buf || !out_len) {
        return -EINVAL;
    }
    hlen = strlen(hex);
    if ((hlen & 1u) != 0u || hlen / 2u > max_bytes) {
        return -EINVAL;
    }
    size_t blen = hlen / 2u;
    uint8_t *buf = (uint8_t *)malloc(blen);
    if (!buf) {
        return -ENOMEM;
    }
    for (size_t i = 0u; i < blen; i++) {
        int hi = hex_nibble((unsigned char)hex[i * 2u]);
        int lo = hex_nibble((unsigned char)hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            free(buf);
            return -EINVAL;
        }
        buf[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_buf = buf;
    *out_len = blen;
    return 0;
}

/* =========================================================================
 * Strict safe file I/O (reject symlink parents, leaf symlinks, FIFO, '..';
 * streaming read compatible with Linux kernfs/sysfs short-EOF regular files)
 * ========================================================================= */

static int open_parent_dir_nofollow(const char *path, int *out_dirfd,
                                    char *out_base, size_t base_cap)
{
    char dir_buf[PATH_MAX];
    const char *last_slash;
    const char *base_ptr;
    const char *p;
    size_t base_len;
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
        if (base_len == 0u || base_len >= base_cap) {
            return (base_len == 0u) ? -EINVAL : -ENAMETOOLONG;
        }
        if (strcmp(base_ptr, ".") == 0 || strcmp(base_ptr, "..") == 0) {
            return -EACCES;
        }
        dirfd = open(".",
#ifdef O_PATH
                     O_PATH | O_DIRECTORY | O_CLOEXEC
#else
                     O_RDONLY | O_DIRECTORY | O_CLOEXEC
#endif
        );
        if (dirfd < 0) {
            return -errno;
        }
        memcpy(out_base, base_ptr, base_len + 1u);
        *out_dirfd = dirfd;
        return 0;
    }

    base_ptr = last_slash + 1;
    base_len = strlen(base_ptr);
    if (base_len == 0u || base_len >= base_cap) {
        return (base_len == 0u) ? -EINVAL : -ENAMETOOLONG;
    }
    if (strcmp(base_ptr, ".") == 0 || strcmp(base_ptr, "..") == 0) {
        return -EACCES;
    }

    if (last_slash == path) {
        dirfd = open("/",
#ifdef O_PATH
                     O_PATH | O_DIRECTORY | O_CLOEXEC
#else
                     O_RDONLY | O_DIRECTORY | O_CLOEXEC
#endif
        );
        if (dirfd < 0) {
            return -errno;
        }
        memcpy(out_base, base_ptr, base_len + 1u);
        *out_dirfd = dirfd;
        return 0;
    }

    size_t dir_len = (size_t)(last_slash - path);
    if (dir_len >= sizeof(dir_buf)) {
        return -ENAMETOOLONG;
    }
    memcpy(dir_buf, path, dir_len);
    dir_buf[dir_len] = '\0';

    if (dir_buf[0] == '/') {
        dirfd = open("/",
#ifdef O_PATH
                     O_PATH | O_DIRECTORY | O_CLOEXEC
#else
                     O_RDONLY | O_DIRECTORY | O_CLOEXEC
#endif
        );
        p = dir_buf + 1;
    } else {
        dirfd = open(".",
#ifdef O_PATH
                     O_PATH | O_DIRECTORY | O_CLOEXEC
#else
                     O_RDONLY | O_DIRECTORY | O_CLOEXEC
#endif
        );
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

        next_fd = openat(dirfd, comp,
#ifdef O_PATH
                         O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
#else
                         O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
#endif
        );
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

static int read_file_stream_safe(const char *path, size_t max_bytes, bool allow_empty,
                                 uint8_t **out_buf, size_t *out_len)
{
    char base[256];
    struct stat st;
    int dirfd = -1;
    int fd;
    int rc;

    if (!path || path[0] == '\0' || max_bytes == 0u || max_bytes > (1u << 24) ||
        !out_buf || !out_len) {
        return -EINVAL;
    }
    *out_buf = NULL;
    *out_len = 0u;

    rc = open_parent_dir_nofollow(path, &dirfd, base, sizeof(base));
    if (rc != 0) {
        return rc;
    }

    /* O_NONBLOCK prevents hanging on FIFOs before fstat() checks S_ISREG */
    fd = openat(dirfd, base, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    rc = (fd < 0) ? -errno : 0;
    close(dirfd);
    if (fd < 0) {
        return rc;
    }

    if (fstat(fd, &st) != 0) {
        rc = -errno;
        close(fd);
        return rc;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    /* Note: stream unconditionally so Linux kernfs (4K/16K/64K PAGE_SIZE st_size) works */

    size_t cap = (st.st_size > 0 && (uint64_t)st.st_size <= (uint64_t)max_bytes)
        ? (size_t)st.st_size : READ_CHUNK_BYTES;
    if (cap > max_bytes) {
        cap = max_bytes;
    }
    if (cap < 64u) {
        cap = 64u;
    }
    uint8_t *buf = (uint8_t *)malloc(cap + 1u);
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }

    size_t len = 0u;
    for (;;) {
        uint8_t chunk[READ_CHUNK_BYTES];
        size_t want = sizeof(chunk);
        ssize_t n = read(fd, chunk, want);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            rc = -errno;
            modem_secure_zero(chunk, sizeof(chunk));
            modem_secure_zero(buf, cap);
            free(buf);
            close(fd);
            return rc;
        }
        if (n == 0) {
            break;
        }
        if ((size_t)n > max_bytes - len) {
            modem_secure_zero(chunk, sizeof(chunk));
            modem_secure_zero(buf, cap);
            free(buf);
            close(fd);
            return -EFBIG;
        }
        if (len + (size_t)n > cap) {
            size_t new_cap = cap * 2u;
            if (new_cap < len + (size_t)n) {
                new_cap = len + (size_t)n;
            }
            if (new_cap > max_bytes) {
                new_cap = max_bytes;
            }
            uint8_t *nb = (uint8_t *)malloc(new_cap + 1u);
            if (!nb) {
                modem_secure_zero(chunk, sizeof(chunk));
                modem_secure_zero(buf, cap);
                free(buf);
                close(fd);
                return -ENOMEM;
            }
            if (len > 0u) {
                memcpy(nb, buf, len);
            }
            modem_secure_zero(buf, cap);
            free(buf);
            buf = nb;
            cap = new_cap;
        }
        memcpy(buf + len, chunk, (size_t)n);
        modem_secure_zero(chunk, sizeof(chunk));
        len += (size_t)n;
    }
    close(fd);

    if (len == 0u && !allow_empty) {
        free(buf);
        return -EBADMSG;
    }
    buf[len] = 0u;
    *out_buf = buf;
    *out_len = len;
    return 0;
}

static int write_file_atomic_safe(const char *path, const void *data, size_t len)
{
    char base[256];
    char tmp_name[288];
    struct stat dst_st;
    int dirfd = -1;
    int fd = -1;
    int rc;

    if (!path || path[0] == '\0' || (len > 0u && !data)) {
        return -EINVAL;
    }
    rc = open_parent_dir_nofollow(path, &dirfd, base, sizeof(base));
    if (rc != 0) {
        return rc;
    }

    if (fstatat(dirfd, base, &dst_st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(dst_st.st_mode)) {
            close(dirfd);
            return -ELOOP;
        }
        if (S_ISDIR(dst_st.st_mode)) {
            close(dirfd);
            return -EISDIR;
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

    for (unsigned int attempt = 0u; attempt < 32u; attempt++) {
        int tn = snprintf(tmp_name, sizeof(tmp_name), ".tmp.%ld.%u.%s",
                          (long)getpid(), attempt, base);
        if (tn <= 0 || (size_t)tn > 255u || (size_t)tn >= sizeof(tmp_name)) {
            tn = snprintf(tmp_name, sizeof(tmp_name), ".wfc.tmp.%ld.%u",
                          (long)getpid(), attempt);
        }
        if (tn <= 0 || (size_t)tn > 255u || (size_t)tn >= sizeof(tmp_name)) {
            close(dirfd);
            return -ENAMETOOLONG;
        }
        fd = openat(dirfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0644);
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

    ssize_t wr = (len > 0u) ? modem_write_all(fd, (const uint8_t *)data, len) : 0;
    if (wr < 0 || (size_t)wr != len) {
        rc = (wr < 0) ? (int)wr : -EIO;
        close(fd);
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return rc;
    }
    if (close(fd) != 0) {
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
    close(dirfd);
    return 0;
}

/* =========================================================================
 * Strict CLI flag parsing helpers
 * ========================================================================= */

static int parse_on_off(const char *s, bool *out)
{
    if (!s || !out) return -EINVAL;
    if (strcmp(s, "on") == 0 || strcmp(s, "true") == 0)  { *out = true; return 0; }
    if (strcmp(s, "off") == 0 || strcmp(s, "false") == 0) { *out = false; return 0; }
    return -EINVAL;
}

static int parse_behaviour(const char *s, xcap_default_behaviour_t *out)
{
    if (!s || !out) return -EINVAL;
    if (strcmp(s, "restricted") == 0 || strcmp(s, "presentation-restricted") == 0) {
        *out = XCAP_BEHAVIOUR_RESTRICTED;
        return 0;
    }
    if (strcmp(s, "not-restricted") == 0 || strcmp(s, "presentation-not-restricted") == 0) {
        *out = XCAP_BEHAVIOUR_NOT_RESTRICTED;
        return 0;
    }
    return -EINVAL;
}

static int parse_media_arg(const char *s, xcap_media_t *out)
{
    if (!s || !out) return -EINVAL;
    if (strcmp(s, "all") == 0)   { *out = XCAP_MEDIA_ALL; return 0; }
    if (strcmp(s, "audio") == 0) { *out = XCAP_MEDIA_AUDIO; return 0; }
    if (strcmp(s, "video") == 0) { *out = XCAP_MEDIA_VIDEO; return 0; }
    return -EINVAL;
}

static int parse_wfc_mode(const char *s, wfc_mode_t *out)
{
    if (!s || !out) return -EINVAL;
    if (strcmp(s, "wifi-pref") == 0 || strcmp(s, "wifi-preferred") == 0) {
        *out = WFC_MODE_WIFI_PREFERRED; return 0;
    }
    if (strcmp(s, "cell-pref") == 0 || strcmp(s, "cellular-preferred") == 0) {
        *out = WFC_MODE_CELLULAR_PREFERRED; return 0;
    }
    if (strcmp(s, "wifi-only") == 0) {
        *out = WFC_MODE_WIFI_ONLY; return 0;
    }
    return -EINVAL;
}

static void print_usage(void)
{
    fputs(
        "Usage: xring-wfc-xcap-ctl <command> [options]\n"
        "Commands (GPL-2.0-only standalone IPC executable):\n"
        "  xcap-parse <file> [--json]\n"
        "  xcap-build [--out <file>] [--cdiv <on|off>] [--cfu <uri>] [--cfb <uri>]\n"
        "             [--cfnry <uri>] [--cfnrc <uri>] [--no-reply-timer <5..180>]\n"
        "             [--media <all|audio|video>] [--cw <on|off>] [--oip <on|off>]\n"
        "             [--oir <on|off>] [--oir-behaviour <restricted|not-restricted>]\n"
        "             [--tip <on|off>] [--tir <on|off>]\n"
        "             [--tir-behaviour <restricted|not-restricted>]\n"
        "             [--icb <on|off>] [--icb-anon] [--icb-roaming]\n"
        "             [--ocb <on|off>] [--ocb-intl] [--ocb-intl-exhc] [--ocb-roaming]\n"
        "             [--json]\n"
        "  xcap-uri --parse <uri> [--json]\n"
        "  xcap-uri [--scheme <http|https>] --host <host> [--port <1..65535>]\n"
        "           [--root <prefix>] --auid <auid> (--xui <xui> | --global)\n"
        "           --doc <doc> [--node <selector>] [--ns <bindings>] [--json]\n"
        "  xcap-auth --challenge <hdr> --method <GET|PUT|DELETE> --uri <target>\n"
        "            --user <user|btid> --secret-file <path> [--cnonce <str>]\n"
        "            [--gba-u] [--host <host>] [--etag <etag> | --if-none-match <etag>]\n"
        "            [--auth-info <hdr>] [--json]\n"
        "  ike-inspect (<file> | --hex <hexstr>) [--natt] [--json]\n"
        "  mipc-inspect <file> [--json]\n"
        "  wfc-sim [--scenario <full|hysteresis|airplane|emergency|dpd|dpd-fail|cell-pref>]\n"
        "          [--mode <wifi-pref|cell-pref|wifi-only>]\n"
        "          [--enter-dbm <-120..-20>] [--exit-dbm <-120..-20>]\n"
        "          [--dwell-ms <0..300000>] [--mcc <3digits>] [--mnc <2..3digits>]\n"
        "          [--ipc-sock <openmipcd.sock>] [--emit-mipc-reg <file>]\n"
        "          [--emit-mipc-ho <file>] [--emit-ike <file>] [--json]\n"
        "  selftest [--json]  (alias: --self-test)\n"
        "  --version | -V\n"
        "  --help | -h\n",
        stderr);
}

/* =========================================================================
 * Subcommand: xcap-parse
 * ========================================================================= */

static void print_barring_json(const xcap_barring_t *b)
{
    printf("{\"present\":%s,\"active\":%s,\"rules\":[",
           b->present ? "true" : "false", b->active ? "true" : "false");
    for (size_t i = 0u; i < b->rule_count; i++) {
        const xcap_barring_rule_t *r = &b->rules[i];
        if (i > 0u) putchar(',');
        fputs("{\"id\":", stdout);
        print_json_str(r->id);
        printf(",\"active\":%s,\"allow\":%s,\"anonymous\":%s,\"roaming\":%s,"
               "\"international\":%s,\"international_ex_hc\":%s,\"media\":\"%s\"",
               r->active ? "true" : "false", r->allow ? "true" : "false",
               r->cond_anonymous ? "true" : "false", r->cond_roaming ? "true" : "false",
               r->cond_international ? "true" : "false",
               r->cond_international_ex_hc ? "true" : "false",
               xcap_media_name(r->media));
        if (r->has_identity) {
            fputs(",\"identity\":", stdout);
            print_json_str(r->identity);
        }
        putchar('}');
    }
    fputs("]}", stdout);
}

static int cmd_xcap_parse(int argc, char **argv)
{
    const char *path = NULL;
    bool json = false;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            json = true;
        } else if (argv[i][0] == '-') {
            return 2;
        } else if (!path) {
            path = argv[i];
        } else {
            return 2;
        }
    }
    if (!path || path[0] == '\0') {
        return 2;
    }

    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    int rc = read_file_stream_safe(path, XCAP_MAX_XML_BYTES, false, &raw, &raw_len);
    if (rc != 0) {
        if (json) print_err_json("xcap-parse", rc, NULL);
        else fprintf(stderr, "xcap-parse: read failed (%d): %s\n", rc, path);
        return 1;
    }

    xcap_simservs_t *doc = (xcap_simservs_t *)calloc(1u, sizeof(*doc));
    if (!doc) {
        free(raw);
        return 1;
    }
    rc = xcap_simservs_parse((const char *)raw, raw_len, doc);
    free(raw);
    if (rc != 0) {
        free(doc);
        if (json) print_err_json("xcap-parse", rc, "invalid or rejected simservs XML");
        else fprintf(stderr, "xcap-parse: XML rejected (%d)\n", rc);
        return 1;
    }

    if (json) {
        printf("{\"command\":\"xcap-parse\",\"ok\":true,\"nodes\":%u,\"max_depth\":%u,"
               "\"cdiv\":{\"present\":%s,\"active\":%s,\"no_reply_timer\":%u,\"rules\":{",
               doc->parsed_node_count, doc->max_depth_seen,
               doc->cdiv.present ? "true" : "false",
               doc->cdiv.active ? "true" : "false",
               doc->cdiv.has_no_reply_timer ? doc->cdiv.no_reply_timer_sec : 0u);
        bool first = true;
        for (int k = 0; k < XCAP_CDIV_COUNT; k++) {
            const xcap_cdiv_rule_t *r = &doc->cdiv.rules[k];
            if (!r->present) continue;
            if (!first) putchar(',');
            first = false;
            printf("\"%s\":{\"id\":", xcap_cdiv_kind_name((xcap_cdiv_kind_t)k));
            print_json_str(r->id);
            printf(",\"active\":%s,\"media\":\"%s\",\"target\":",
                   r->active ? "true" : "false", xcap_media_name(r->media));
            print_json_str(r->target);
            putchar('}');
        }
        printf("}},\"cw\":{\"present\":%s,\"active\":%s},"
               "\"oip\":{\"present\":%s,\"active\":%s},"
               "\"oir\":{\"present\":%s,\"active\":%s,\"default_behaviour\":\"%s\"},"
               "\"tip\":{\"present\":%s,\"active\":%s},"
               "\"tir\":{\"present\":%s,\"active\":%s,\"default_behaviour\":\"%s\"},\"icb\":",
               doc->cw.present ? "true" : "false", doc->cw.active ? "true" : "false",
               doc->oip.present ? "true" : "false", doc->oip.active ? "true" : "false",
               doc->oir.present ? "true" : "false", doc->oir.active ? "true" : "false",
               xcap_behaviour_name(doc->oir.default_behaviour),
               doc->tip.present ? "true" : "false", doc->tip.active ? "true" : "false",
               doc->tir.present ? "true" : "false", doc->tir.active ? "true" : "false",
               xcap_behaviour_name(doc->tir.default_behaviour));
        print_barring_json(&doc->icb);
        fputs(",\"ocb\":", stdout);
        print_barring_json(&doc->ocb);
        puts("}");
    } else {
        printf("xcap-parse ok nodes=%u depth=%u cdiv=%d cw=%d oip=%d oir=%d tip=%d tir=%d "
               "icb_rules=%zu ocb_rules=%zu\n",
               doc->parsed_node_count, doc->max_depth_seen,
               doc->cdiv.present && doc->cdiv.active ? 1 : 0,
               doc->cw.present && doc->cw.active ? 1 : 0,
               doc->oip.present && doc->oip.active ? 1 : 0,
               doc->oir.present && doc->oir.active ? 1 : 0,
               doc->tip.present && doc->tip.active ? 1 : 0,
               doc->tir.present && doc->tir.active ? 1 : 0,
               doc->icb.rule_count, doc->ocb.rule_count);
    }
    free(doc);
    return 0;
}

/* =========================================================================
 * Subcommand: xcap-build
 * ========================================================================= */

static int set_cdiv_rule(xcap_simservs_t *doc, xcap_cdiv_kind_t k, const char *id,
                         const char *target, xcap_media_t media)
{
    if (!xcap_validate_target_uri(target)) {
        return -EINVAL;
    }
    doc->cdiv.present = true;
    xcap_cdiv_rule_t *r = &doc->cdiv.rules[k];
    r->present = true;
    r->active = true;
    r->media = media;
    (void)modem_copy_str(r->id, sizeof(r->id), id);
    return modem_copy_str(r->target, sizeof(r->target), target);
}

static int cmd_xcap_build(int argc, char **argv)
{
    xcap_simservs_t *doc = (xcap_simservs_t *)calloc(1u, sizeof(*doc));
    const char *out_path = NULL;
    const char *cfu = NULL, *cfb = NULL, *cfnry = NULL, *cfnrc = NULL;
    xcap_media_t media = XCAP_MEDIA_ALL;
    bool cdiv_explicit = false, has_media = false;
    bool oir_explicit = false, tir_explicit = false;
    bool icb_anon = false, icb_roam = false;
    bool ocb_intl = false, ocb_exhc = false, ocb_roam = false;
    bool json = false;

    if (!doc) {
        return 1;
    }
    xcap_simservs_init(doc);
    doc->cdiv.active = true;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            json = true;
        } else if (strcmp(argv[i], "--out") == 0) {
            if (i + 1 >= argc || out_path || argv[i + 1][0] == '\0') { free(doc); return 2; }
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--cdiv") == 0) {
            if (i + 1 >= argc || cdiv_explicit || parse_on_off(argv[++i], &doc->cdiv.active) != 0) {
                free(doc); return 2;
            }
            doc->cdiv.present = true;
            cdiv_explicit = true;
        } else if (strcmp(argv[i], "--cfu") == 0) {
            if (i + 1 >= argc || cfu) { free(doc); return 2; }
            cfu = argv[++i];
        } else if (strcmp(argv[i], "--cfb") == 0) {
            if (i + 1 >= argc || cfb) { free(doc); return 2; }
            cfb = argv[++i];
        } else if (strcmp(argv[i], "--cfnry") == 0) {
            if (i + 1 >= argc || cfnry) { free(doc); return 2; }
            cfnry = argv[++i];
        } else if (strcmp(argv[i], "--cfnrc") == 0) {
            if (i + 1 >= argc || cfnrc) { free(doc); return 2; }
            cfnrc = argv[++i];
        } else if (strcmp(argv[i], "--no-reply-timer") == 0) {
            uint64_t tv = 0u;
            if (i + 1 >= argc || doc->cdiv.has_no_reply_timer ||
                modem_parse_u64_range(argv[++i], XCAP_NO_REPLY_TIMER_MIN,
                                      XCAP_NO_REPLY_TIMER_MAX, &tv) != 0) {
                free(doc); return 2;
            }
            doc->cdiv.present = true;
            doc->cdiv.has_no_reply_timer = true;
            doc->cdiv.no_reply_timer_sec = (uint16_t)tv;
        } else if (strcmp(argv[i], "--media") == 0) {
            if (i + 1 >= argc || has_media || parse_media_arg(argv[++i], &media) != 0) {
                free(doc); return 2;
            }
            has_media = true;
        } else if (strcmp(argv[i], "--cw") == 0) {
            if (i + 1 >= argc || doc->cw.present || parse_on_off(argv[++i], &doc->cw.active) != 0) {
                free(doc); return 2;
            }
            doc->cw.present = true;
        } else if (strcmp(argv[i], "--oip") == 0) {
            if (i + 1 >= argc || doc->oip.present || parse_on_off(argv[++i], &doc->oip.active) != 0) {
                free(doc); return 2;
            }
            doc->oip.present = true;
        } else if (strcmp(argv[i], "--oir") == 0) {
            if (i + 1 >= argc || oir_explicit || parse_on_off(argv[++i], &doc->oir.active) != 0) {
                free(doc); return 2;
            }
            doc->oir.present = true;
            oir_explicit = true;
        } else if (strcmp(argv[i], "--oir-behaviour") == 0) {
            if (i + 1 >= argc || doc->oir.default_behaviour != XCAP_BEHAVIOUR_UNSPECIFIED ||
                parse_behaviour(argv[++i], &doc->oir.default_behaviour) != 0) {
                free(doc); return 2;
            }
            if (!doc->oir.present) { doc->oir.present = true; doc->oir.active = true; }
        } else if (strcmp(argv[i], "--tip") == 0) {
            if (i + 1 >= argc || doc->tip.present || parse_on_off(argv[++i], &doc->tip.active) != 0) {
                free(doc); return 2;
            }
            doc->tip.present = true;
        } else if (strcmp(argv[i], "--tir") == 0) {
            if (i + 1 >= argc || tir_explicit || parse_on_off(argv[++i], &doc->tir.active) != 0) {
                free(doc); return 2;
            }
            doc->tir.present = true;
            tir_explicit = true;
        } else if (strcmp(argv[i], "--tir-behaviour") == 0) {
            if (i + 1 >= argc || doc->tir.default_behaviour != XCAP_BEHAVIOUR_UNSPECIFIED ||
                parse_behaviour(argv[++i], &doc->tir.default_behaviour) != 0) {
                free(doc); return 2;
            }
            if (!doc->tir.present) { doc->tir.present = true; doc->tir.active = true; }
        } else if (strcmp(argv[i], "--icb") == 0) {
            if (i + 1 >= argc || doc->icb.present || parse_on_off(argv[++i], &doc->icb.active) != 0) {
                free(doc); return 2;
            }
            doc->icb.present = true;
        } else if (strcmp(argv[i], "--icb-anon") == 0) {
            icb_anon = true;
        } else if (strcmp(argv[i], "--icb-roaming") == 0) {
            icb_roam = true;
        } else if (strcmp(argv[i], "--ocb") == 0) {
            if (i + 1 >= argc || doc->ocb.present || parse_on_off(argv[++i], &doc->ocb.active) != 0) {
                free(doc); return 2;
            }
            doc->ocb.present = true;
        } else if (strcmp(argv[i], "--ocb-intl") == 0) {
            ocb_intl = true;
        } else if (strcmp(argv[i], "--ocb-intl-exhc") == 0) {
            ocb_exhc = true;
        } else if (strcmp(argv[i], "--ocb-roaming") == 0) {
            ocb_roam = true;
        } else {
            free(doc);
            return 2;
        }
    }

    if ((cfu && set_cdiv_rule(doc, XCAP_CDIV_CFU, "cfu", cfu, media) != 0) ||
        (cfb && set_cdiv_rule(doc, XCAP_CDIV_CFB, "cfb", cfb, media) != 0) ||
        (cfnry && set_cdiv_rule(doc, XCAP_CDIV_CFNRY, "cfnry", cfnry, media) != 0) ||
        (cfnrc && set_cdiv_rule(doc, XCAP_CDIV_CFNRC, "cfnrc", cfnrc, media) != 0)) {
        free(doc);
        fprintf(stderr, "xcap-build: invalid forwarding target URI (require sip:/sips:/tel:)\n");
        return 2;
    }
    if (!cdiv_explicit && !doc->cdiv.present) {
        doc->cdiv.active = false;
    }
    if (icb_anon || icb_roam) {
        if (!doc->icb.present) { doc->icb.present = true; doc->icb.active = true; }
        xcap_barring_rule_t *r = &doc->icb.rules[doc->icb.rule_count++];
        (void)modem_copy_str(r->id, sizeof(r->id), "icb-1");
        r->active = true; r->allow = false;
        r->cond_anonymous = icb_anon; r->cond_roaming = icb_roam; r->media = media;
    }
    if (ocb_intl || ocb_exhc || ocb_roam) {
        if (!doc->ocb.present) { doc->ocb.present = true; doc->ocb.active = true; }
        xcap_barring_rule_t *r = &doc->ocb.rules[doc->ocb.rule_count++];
        (void)modem_copy_str(r->id, sizeof(r->id), "ocb-1");
        r->active = true; r->allow = false;
        r->cond_international = ocb_intl; r->cond_international_ex_hc = ocb_exhc;
        r->cond_roaming = ocb_roam; r->media = media;
    }

    char *xml = (char *)malloc(XCAP_MAX_XML_BYTES + 1u);
    if (!xml) {
        free(doc);
        return 1;
    }
    size_t xml_len = 0u;
    int rc = xcap_simservs_build(doc, xml, XCAP_MAX_XML_BYTES + 1u, &xml_len);
    free(doc);
    if (rc != 0) {
        free(xml);
        if (json) print_err_json("xcap-build", rc, "build failed");
        else fprintf(stderr, "xcap-build: failed (%d)\n", rc);
        return 1;
    }

    if (out_path) {
        rc = write_file_atomic_safe(out_path, xml, xml_len);
        if (rc != 0) {
            free(xml);
            if (json) print_err_json("xcap-build", rc, "atomic write rejected");
            else fprintf(stderr, "xcap-build: write failed (%d): %s\n", rc, out_path);
            return 1;
        }
    }

    if (json) {
        printf("{\"command\":\"xcap-build\",\"ok\":true,\"bytes\":%zu", xml_len);
        if (out_path) {
            fputs(",\"out\":", stdout);
            print_json_str(out_path);
        } else {
            fputs(",\"xml\":", stdout);
            print_json_str(xml);
        }
        puts("}");
    } else if (!out_path) {
        fwrite(xml, 1u, xml_len, stdout);
    } else {
        printf("xcap-build ok bytes=%zu out=%s\n", xml_len, out_path);
    }
    free(xml);
    return 0;
}

/* =========================================================================
 * Subcommand: xcap-uri
 * ========================================================================= */

static int cmd_xcap_uri(int argc, char **argv)
{
    const char *parse_str = NULL;
    const char *scheme_s = NULL, *host = NULL, *root = NULL;
    const char *auid = NULL, *xui = NULL, *doc = NULL, *node = NULL, *ns = NULL;
    uint16_t port = 0u;
    bool has_port = false, is_global = false, json = false;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            json = true;
        } else if (strcmp(argv[i], "--parse") == 0) {
            if (i + 1 >= argc || parse_str) return 2;
            parse_str = argv[++i];
        } else if (strcmp(argv[i], "--scheme") == 0) {
            if (i + 1 >= argc || scheme_s) return 2;
            scheme_s = argv[++i];
        } else if (strcmp(argv[i], "--host") == 0) {
            if (i + 1 >= argc || host) return 2;
            host = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0) {
            uint64_t pv = 0u;
            if (i + 1 >= argc || has_port ||
                modem_parse_u64_range(argv[++i], 1u, 65535u, &pv) != 0) return 2;
            port = (uint16_t)pv;
            has_port = true;
        } else if (strcmp(argv[i], "--root") == 0) {
            if (i + 1 >= argc || root) return 2;
            root = argv[++i];
        } else if (strcmp(argv[i], "--auid") == 0) {
            if (i + 1 >= argc || auid) return 2;
            auid = argv[++i];
        } else if (strcmp(argv[i], "--xui") == 0) {
            if (i + 1 >= argc || xui) return 2;
            xui = argv[++i];
        } else if (strcmp(argv[i], "--global") == 0) {
            if (is_global) return 2;
            is_global = true;
        } else if (strcmp(argv[i], "--doc") == 0) {
            if (i + 1 >= argc || doc) return 2;
            doc = argv[++i];
        } else if (strcmp(argv[i], "--node") == 0) {
            if (i + 1 >= argc || node) return 2;
            node = argv[++i];
        } else if (strcmp(argv[i], "--ns") == 0) {
            if (i + 1 >= argc || ns) return 2;
            ns = argv[++i];
        } else {
            return 2;
        }
    }

    xcap_uri_t u;
    memset(&u, 0, sizeof(u));
    char built[XCAP_MAX_URI_LEN];
    char target[XCAP_MAX_URI_LEN];

    if (parse_str) {
        if (scheme_s || host || has_port || root || auid || xui || is_global || doc || node || ns) {
            return 2;
        }
        int rc = xcap_uri_parse(parse_str, strlen(parse_str), &u);
        if (rc != 0) {
            if (json) print_err_json("xcap-uri", rc, "invalid or unsafe XCAP URI");
            else fprintf(stderr, "xcap-uri: parse failed (%d)\n", rc);
            return 1;
        }
    } else {
        if (!host || !auid || !doc || (xui && is_global) || (!xui && !is_global)) {
            return 2;
        }
        if (!scheme_s || strcmp(scheme_s, "https") == 0) {
            u.scheme = XCAP_SCHEME_HTTPS;
        } else if (strcmp(scheme_s, "http") == 0) {
            u.scheme = XCAP_SCHEME_HTTP;
        } else {
            return 2;
        }
        u.port = port;
        u.is_global = is_global;
        if (modem_copy_str(u.host, sizeof(u.host), host) != 0 ||
            modem_copy_str(u.auid, sizeof(u.auid), auid) != 0 ||
            modem_copy_str(u.document, sizeof(u.document), doc) != 0 ||
            (root && modem_copy_str(u.root_prefix, sizeof(u.root_prefix), root) != 0) ||
            (xui && modem_copy_str(u.xui, sizeof(u.xui), xui) != 0) ||
            (node && modem_copy_str(u.node_selector, sizeof(u.node_selector), node) != 0) ||
            (ns && modem_copy_str(u.ns_bindings, sizeof(u.ns_bindings), ns) != 0)) {
            if (json) print_err_json("xcap-uri", -ENAMETOOLONG, "URI component too long");
            return 1;
        }
    }

    int rc1 = xcap_uri_build(&u, built, sizeof(built), NULL);
    int rc2 = xcap_uri_build_request_target(&u, target, sizeof(target), NULL);
    if (rc1 != 0 || rc2 != 0) {
        int rc = (rc1 != 0) ? rc1 : rc2;
        if (json) print_err_json("xcap-uri", rc, "URI validation failed");
        else fprintf(stderr, "xcap-uri: build failed (%d)\n", rc);
        return 1;
    }

    if (json) {
        fputs("{\"command\":\"xcap-uri\",\"ok\":true,\"mode\":", stdout);
        print_json_str(parse_str ? "parse" : "build");
        printf(",\"scheme\":\"%s\",\"host\":", u.scheme == XCAP_SCHEME_HTTPS ? "https" : "http");
        print_json_str(u.host);
        printf(",\"port\":%u,\"root_prefix\":", u.port);
        print_json_str(u.root_prefix);
        fputs(",\"auid\":", stdout);
        print_json_str(u.auid);
        printf(",\"is_global\":%s,\"xui\":", u.is_global ? "true" : "false");
        print_json_str(u.xui);
        fputs(",\"document\":", stdout);
        print_json_str(u.document);
        fputs(",\"node_selector\":", stdout);
        print_json_str(u.node_selector);
        fputs(",\"ns_bindings\":", stdout);
        print_json_str(u.ns_bindings);
        fputs(",\"uri\":", stdout);
        print_json_str(built);
        fputs(",\"request_target\":", stdout);
        print_json_str(target);
        puts("}");
    } else {
        puts(built);
    }
    return 0;
}

/* =========================================================================
 * Subcommand: xcap-auth (HTTP Digest / GBA-U + ETag + HTTP/1.1 framing)
 * ========================================================================= */

static int cmd_xcap_auth(int argc, char **argv)
{
    const char *challenge = NULL, *method = NULL, *req_uri = NULL;
    const char *user = NULL, *secret_file = NULL, *cnonce = NULL;
    const char *host = NULL, *if_match = NULL, *if_none = NULL, *auth_info = NULL;
    bool gba_u = false, json = false;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            json = true;
        } else if (strcmp(argv[i], "--gba-u") == 0) {
            gba_u = true;
        } else if (strcmp(argv[i], "--challenge") == 0) {
            if (i + 1 >= argc || challenge) return 2;
            challenge = argv[++i];
        } else if (strcmp(argv[i], "--method") == 0) {
            if (i + 1 >= argc || method) return 2;
            method = argv[++i];
        } else if (strcmp(argv[i], "--uri") == 0) {
            if (i + 1 >= argc || req_uri) return 2;
            req_uri = argv[++i];
        } else if (strcmp(argv[i], "--user") == 0) {
            if (i + 1 >= argc || user) return 2;
            user = argv[++i];
        } else if (strcmp(argv[i], "--secret-file") == 0) {
            if (i + 1 >= argc || secret_file) return 2;
            secret_file = argv[++i];
        } else if (strcmp(argv[i], "--cnonce") == 0) {
            if (i + 1 >= argc || cnonce) return 2;
            cnonce = argv[++i];
        } else if (strcmp(argv[i], "--host") == 0) {
            if (i + 1 >= argc || host) return 2;
            host = argv[++i];
        } else if (strcmp(argv[i], "--etag") == 0) {
            if (i + 1 >= argc || if_match) return 2;
            if_match = argv[++i];
        } else if (strcmp(argv[i], "--if-none-match") == 0) {
            if (i + 1 >= argc || if_none) return 2;
            if_none = argv[++i];
        } else if (strcmp(argv[i], "--auth-info") == 0) {
            if (i + 1 >= argc || auth_info) return 2;
            auth_info = argv[++i];
        } else {
            return 2;
        }
    }
    if (!challenge || !method || !req_uri || !user || !secret_file ||
        secret_file[0] == '\0' || (if_match && if_none) ||
        ((if_match || if_none) && !host)) {
        return 2;
    }
    xcap_http_method_t hm;
    if (strcmp(method, "GET") == 0) hm = XCAP_HTTP_GET;
    else if (strcmp(method, "PUT") == 0) hm = XCAP_HTTP_PUT;
    else if (strcmp(method, "DELETE") == 0) hm = XCAP_HTTP_DELETE;
    else return 2;

    uint8_t *sec = NULL;
    size_t sec_len = 0u;
    int rc = read_file_stream_safe(secret_file, MAX_SECRET_FILE_BYTES, false, &sec, &sec_len);
    if (rc != 0) {
        if (json) print_err_json("xcap-auth", rc, "secret-file read failed");
        else fprintf(stderr, "xcap-auth: secret-file read failed (%d)\n", rc);
        return 1;
    }
    size_t orig_sec_len = sec_len;
    if (sec_len > 0u && sec[sec_len - 1u] == '\n') {
        sec_len--;
        if (sec_len > 0u && sec[sec_len - 1u] == '\r') {
            sec_len--;
        }
    }
    if (sec_len == 0u) {
        modem_secure_zero(sec, orig_sec_len);
        free(sec);
        if (json) print_err_json("xcap-auth", -EBADMSG, "empty secret after newline strip");
        else fprintf(stderr, "xcap-auth: secret-file is empty\n");
        return 1;
    }

    xcap_auth_ctx_t ctx;
    xcap_auth_init(&ctx, gba_u ? XCAP_AUTH_MODE_GBA_U : XCAP_AUTH_MODE_DIGEST);
    rc = xcap_auth_on_challenge(&ctx, challenge);
    if (rc != 0) {
        modem_secure_zero(sec, orig_sec_len);
        free(sec);
        xcap_auth_clear(&ctx);
        if (json) print_err_json("xcap-auth", rc, "invalid WWW-Authenticate challenge");
        else fprintf(stderr, "xcap-auth: bad challenge (%d)\n", rc);
        return 1;
    }

    char auth_hdr[2048];
    rc = xcap_auth_build_authorization(&ctx, method, req_uri, user, sec, sec_len,
                                       cnonce, auth_hdr, sizeof(auth_hdr), NULL);
    modem_secure_zero(sec, orig_sec_len);
    free(sec);
    if (rc != 0) {
        modem_secure_zero(auth_hdr, sizeof(auth_hdr));
        xcap_auth_clear(&ctx);
        if (json) print_err_json("xcap-auth", rc, "authorization build failed");
        else fprintf(stderr, "xcap-auth: build failed (%d)\n", rc);
        return 1;
    }

    bool rspauth_ok = false;
    if (auth_info) {
        rc = xcap_auth_on_response(&ctx, 200u, NULL, auth_info);
        if (rc != 0) {
            modem_secure_zero(auth_hdr, sizeof(auth_hdr));
            xcap_auth_clear(&ctx);
            if (json) print_err_json("xcap-auth", rc, "Authentication-Info verification failed");
            else fprintf(stderr, "xcap-auth: Authentication-Info failed (%d)\n", rc);
            return 1;
        }
        rspauth_ok = true;
    }

    char http_req[XCAP_MAX_HTTP_HDR_BYTES];
    bool has_http = false;
    if (host) {
        if (req_uri[0] != '/') {
            modem_secure_zero(auth_hdr, sizeof(auth_hdr));
            xcap_auth_clear(&ctx);
            if (json) print_err_json("xcap-auth", -EINVAL, "request URI must start with '/' when --host is set");
            else fprintf(stderr, "xcap-auth: --uri must start with '/' when --host is set\n");
            return 1;
        }
        xcap_uri_t u;
        char full_u[XCAP_MAX_URI_LEN];
        int fn = snprintf(full_u, sizeof(full_u), "https://%s%s", host, req_uri);
        if (fn <= 0 || (size_t)fn >= sizeof(full_u) ||
            xcap_uri_parse(full_u, (size_t)fn, &u) != 0) {
            modem_secure_zero(auth_hdr, sizeof(auth_hdr));
            xcap_auth_clear(&ctx);
            if (json) print_err_json("xcap-auth", -EINVAL, "invalid host/uri for HTTP request");
            else fprintf(stderr, "xcap-auth: invalid host/uri for HTTP request\n");
            return 1;
        }
        xcap_http_req_t hr;
        memset(&hr, 0, sizeof(hr));
        hr.method = hm;
        hr.uri = &u;
        hr.authorization_hdr = auth_hdr;
        hr.gba_u_token = gba_u;
        if (if_match) {
            hr.etag_cond = XCAP_COND_IF_MATCH;
            hr.etag_value = if_match;
        } else if (if_none) {
            hr.etag_cond = XCAP_COND_IF_NONE_MATCH;
            hr.etag_value = if_none;
        }
        rc = xcap_http_build_request(&hr, http_req, sizeof(http_req), NULL);
        if (rc != 0) {
            modem_secure_zero(http_req, sizeof(http_req));
            modem_secure_zero(auth_hdr, sizeof(auth_hdr));
            xcap_auth_clear(&ctx);
            if (json) print_err_json("xcap-auth", rc, "HTTP request build rejected");
            else fprintf(stderr, "xcap-auth: HTTP request build rejected (%d)\n", rc);
            return 1;
        }
        has_http = true;
    }

    if (json) {
        printf("{\"command\":\"xcap-auth\",\"ok\":true,\"algorithm\":\"%s\",\"state\":\"%s\","
               "\"gba_u\":%s,\"nc\":%u,\"rspauth_verified\":%s,\"authorization\":",
               xcap_auth_alg_name(ctx.challenge.algorithm),
               xcap_auth_state_name(ctx.state),
               gba_u ? "true" : "false",
               ctx.last_nc,
               rspauth_ok ? "true" : "false");
        print_json_str(auth_hdr);
        if (has_http) {
            fputs(",\"http_request\":", stdout);
            print_json_str(http_req);
        }
        puts("}");
    } else {
        printf("Authorization: %s\n", auth_hdr);
    }
    if (has_http) {
        modem_secure_zero(http_req, sizeof(http_req));
    }
    modem_secure_zero(auth_hdr, sizeof(auth_hdr));
    xcap_auth_clear(&ctx);
    return 0;
}

/* =========================================================================
 * Subcommand: ike-inspect & mipc-inspect
 * ========================================================================= */

static int cmd_ike_inspect(int argc, char **argv)
{
    const char *path = NULL;
    const char *hex = NULL;
    bool natt = false, json = false;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            json = true;
        } else if (strcmp(argv[i], "--natt") == 0) {
            natt = true;
        } else if (strcmp(argv[i], "--hex") == 0) {
            if (i + 1 >= argc || hex) return 2;
            hex = argv[++i];
        } else if (argv[i][0] == '-') {
            return 2;
        } else if (!path) {
            path = argv[i];
        } else {
            return 2;
        }
    }
    if ((path && hex) || (!path && !hex) || (path && path[0] == '\0')) {
        return 2;
    }

    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    int rc;
    if (hex) {
        rc = decode_hex_alloc(hex, IKEV2_MAX_MSG_LEN + IKEV2_NATT_MARKER_SIZE, &raw, &raw_len);
        if (rc != 0) {
            return 2;
        }
    } else {
        rc = read_file_stream_safe(path, IKEV2_MAX_MSG_LEN + IKEV2_NATT_MARKER_SIZE, false,
                                   &raw, &raw_len);
        if (rc != 0) {
            if (json) print_err_json("ike-inspect", rc, NULL);
            else fprintf(stderr, "ike-inspect: read failed (%d)\n", rc);
            return 1;
        }
    }

    const uint8_t *ike_ptr = raw;
    size_t ike_len = raw_len;
    if (natt) {
        rc = ikev2_natt_unwrap(raw, raw_len, &ike_ptr, &ike_len);
        if (rc != 0) {
            free(raw);
            if (json) print_err_json("ike-inspect", rc, "invalid NAT-T Non-ESP marker");
            else fprintf(stderr, "ike-inspect: bad NAT-T marker (%d)\n", rc);
            return 1;
        }
    }

    ikev2_decoded_pkt_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    rc = ikev2_decode_packet(ike_ptr, ike_len, &pkt);
    if (rc != 0) {
        if (json) {
            printf("{\"command\":\"ike-inspect\",\"ok\":false,\"error\":%d,"
                   "\"unsupported_critical_type\":%u}\n",
                   rc, (unsigned int)pkt.unsupported_critical_type);
        } else {
            fprintf(stderr, "ike-inspect: invalid IKEv2 packet (%d, crit=%u)\n",
                    rc, (unsigned int)pkt.unsupported_critical_type);
        }
        free(raw);
        return 1;
    }

    if (json) {
        printf("{\"command\":\"ike-inspect\",\"ok\":true,\"natt\":%s,"
               "\"init_spi\":\"0x%016llx\",\"resp_spi\":\"0x%016llx\","
               "\"version\":\"%u.%u\",\"exchange_type\":%u,\"exchange\":\"%s\","
               "\"flags\":\"0x%02x\",\"msg_id\":%u,\"length\":%u,"
               "\"has_encrypted_sk\":%s,\"sk_inner_next\":%u,"
               "\"skipped_unknown\":%u,\"payloads\":[",
               natt ? "true" : "false",
               (unsigned long long)pkt.hdr.init_spi,
               (unsigned long long)pkt.hdr.resp_spi,
               (unsigned int)(pkt.hdr.version >> 4),
               (unsigned int)(pkt.hdr.version & 0x0Fu),
               (unsigned int)pkt.hdr.exchange_type,
               ikev2_exchange_name(pkt.hdr.exchange_type),
               (unsigned int)pkt.hdr.flags,
               pkt.hdr.msg_id, pkt.hdr.length,
               pkt.has_encrypted_sk ? "true" : "false",
               (unsigned int)pkt.sk_inner_next_payload,
               pkt.skipped_unknown_count);
        for (size_t i = 0u; i < pkt.payload_count; i++) {
            const ikev2_payload_view_t *pv = &pkt.payloads[i];
            if (i > 0u) putchar(',');
            printf("{\"type\":%u,\"name\":\"%s\",\"critical\":%s,\"known\":%s,"
                   "\"wire_len\":%u,\"body_len\":%u",
                   (unsigned int)pv->type, ikev2_payload_name(pv->type),
                   pv->critical ? "true" : "false", pv->known ? "true" : "false",
                   (unsigned int)pv->wire_len, (unsigned int)pv->body_len);
            if (pv->is_notify) {
                printf(",\"notify_type\":%u,\"proto_id\":%u,\"spi_size\":%u",
                       (unsigned int)pv->notify_type, (unsigned int)pv->notify_proto_id,
                       (unsigned int)pv->notify_spi_size);
            } else if (pv->is_delete) {
                printf(",\"delete_proto_id\":%u,\"spi_size\":%u,\"num_spis\":%u",
                       (unsigned int)pv->delete_proto_id, (unsigned int)pv->delete_spi_size,
                       (unsigned int)pv->delete_num_spis);
            }
            putchar('}');
        }
        puts("]}");
    } else {
        printf("ike-inspect ok exch=%s(%u) len=%u msg_id=%u init_spi=0x%016llx "
               "resp_spi=0x%016llx payloads=%zu sk=%d\n",
               ikev2_exchange_name(pkt.hdr.exchange_type),
               (unsigned int)pkt.hdr.exchange_type,
               pkt.hdr.length, pkt.hdr.msg_id,
               (unsigned long long)pkt.hdr.init_spi,
               (unsigned long long)pkt.hdr.resp_spi,
               pkt.payload_count, pkt.has_encrypted_sk ? 1 : 0);
    }
    free(raw);
    return 0;
}

static int cmd_mipc_inspect(int argc, char **argv)
{
    const char *path = NULL;
    bool json = false;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) json = true;
        else if (argv[i][0] == '-') return 2;
        else if (!path) path = argv[i];
        else return 2;
    }
    if (!path || path[0] == '\0') return 2;

    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    int rc = read_file_stream_safe(path, MIPC_MAX_FRAME_LEN, false, &raw, &raw_len);
    if (rc != 0) {
        if (json) print_err_json("mipc-inspect", rc, NULL);
        return 1;
    }
    mipc_decoded_msg_t *dm = (mipc_decoded_msg_t *)calloc(1u, sizeof(*dm));
    if (!dm) {
        free(raw);
        return 1;
    }
    rc = mipc_decode_frame(raw, raw_len, dm);
    if (rc != 0) {
        free(dm);
        free(raw);
        if (json) print_err_json("mipc-inspect", rc, "invalid MIPC frame");
        return 1;
    }
    if (json) {
        printf("{\"command\":\"mipc-inspect\",\"ok\":true,\"magic\":\"0x%08x\","
               "\"sim_ps_id\":%u,\"msg_id\":\"0x%04x\",\"msg_name\":\"%s\","
               "\"txid\":%u,\"payload_len\":%u,\"tlv_count\":%zu}\n",
               dm->hdr.magic, (unsigned int)dm->hdr.sim_ps_id,
               (unsigned int)dm->hdr.msg_id, wfc_mipc_msg_id_name(dm->hdr.msg_id),
               (unsigned int)dm->hdr.txid, (unsigned int)dm->hdr.payload_len,
               dm->tlv_count);
    } else {
        printf("mipc-inspect ok msg=%s(0x%04x) sim=%u txid=%u payload=%u tlvs=%zu\n",
               wfc_mipc_msg_id_name(dm->hdr.msg_id), (unsigned int)dm->hdr.msg_id,
               (unsigned int)dm->hdr.sim_ps_id, (unsigned int)dm->hdr.txid,
               (unsigned int)dm->hdr.payload_len, dm->tlv_count);
    }
    free(dm);
    free(raw);
    return 0;
}

/* =========================================================================
 * Subcommand: wfc-sim (deterministic 10-state simulation + optional IPC)
 * ========================================================================= */

static int send_mipc_via_openmipcd(const char *sock_path, const uint8_t *frame, size_t len,
                                   uint32_t seq)
{
    struct sockaddr_un addr;
    if (!sock_path || strlen(sock_path) >= sizeof(addr.sun_path)) {
        return -EINVAL;
    }
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1u);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    int rc = modem_ipc_send_frame(fd, OPENMIPC_IPC_MAGIC, OPENMIPC_IPC_RAW_TX, 0u,
                                  seq, frame, (uint32_t)len);
    if (rc == 0) {
        uint64_t deadline = modem_now_monotonic_ms() + 1500u;
        int pr = 0;
        for (;;) {
            uint64_t now = modem_now_monotonic_ms();
            int rem_ms = (now >= deadline) ? 0 : (int)(deadline - now);
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            pr = poll(&pfd, 1u, rem_ms);
            if (pr < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
        if (pr <= 0) {
            rc = (pr == 0) ? -ETIMEDOUT : -errno;
        } else {
            modem_ipc_hdr_t rh;
            uint8_t rbuf[512];
            ssize_t rr = modem_ipc_recv_frame(fd, OPENMIPC_IPC_MAGIC, &rh, rbuf, sizeof(rbuf));
            if (rr < 0 || (rh.flags & MODEM_IPC_FLAG_ERROR) != 0u) {
                rc = (rr < 0) ? (int)rr : -EIO;
            } else if ((rh.flags & MODEM_IPC_FLAG_RESP) == 0u ||
                       rh.opcode != OPENMIPC_IPC_RAW_TX || rh.seq != seq) {
                rc = -EPROTO;
            }
        }
    }
    close(fd);
    return rc;
}

static void make_sample_sa(wfc_xfrm_sa_desc_t *sa, bool natt)
{
    memset(sa, 0, sizeof(*sa));
    sa->outer_family = WFC_AF_IPV4;
    sa->inner_family = WFC_AF_IPV6;
    /* RFC 5737 TEST-NET-1 / TEST-NET-2 & RFC 3849 documentation IPv6 */
    sa->local_outer_ip[0] = 192u; sa->local_outer_ip[1] = 0u;
    sa->local_outer_ip[2] = 2u;   sa->local_outer_ip[3] = 10u;
    sa->remote_outer_ip[0] = 198u; sa->remote_outer_ip[1] = 51u;
    sa->remote_outer_ip[2] = 100u; sa->remote_outer_ip[3] = 1u;
    sa->inner_ue_ip[0] = 0x20u; sa->inner_ue_ip[1] = 0x01u;
    sa->inner_ue_ip[2] = 0x0Du; sa->inner_ue_ip[3] = 0xB8u;
    sa->inner_ue_ip[15] = 0x01u;
    sa->inner_prefix_len = 64u;
    sa->spi_in = 0x10203040u;
    sa->spi_out = 0x50607080u;
    sa->reqid = 1u;
    sa->enc_alg = WFC_ENC_AES_GCM_16;
    sa->integ_alg = WFC_INTEG_NONE_AEAD;
    sa->dh_group = WFC_DH_ECP256;
    sa->enc_key_bits = 256u;
    sa->natt_enabled = natt;
    sa->natt_sport = natt ? 4500u : 0u;
    sa->natt_dport = natt ? 4500u : 0u;
    sa->soft_lifetime_sec = 28800u;
    sa->hard_lifetime_sec = 36000u;
    sa->mtu = 1380u;
    (void)modem_copy_str(sa->iface_name, sizeof(sa->iface_name), "epdg0");
}

static int cmd_wfc_sim(int argc, char **argv)
{
    wfc_config_t cfg;
    wfc_config_default(&cfg);
    const char *scenario = "full";
    const char *ipc_sock = NULL;
    const char *emit_reg = NULL, *emit_ho = NULL, *emit_ike = NULL;
    bool has_scen = false, has_mode = false, has_enter = false, has_exit = false;
    bool has_dwell = false, has_mcc = false, has_mnc = false;
    bool json = false;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            json = true;
        } else if (strcmp(argv[i], "--scenario") == 0) {
            if (i + 1 >= argc || has_scen) return 2;
            scenario = argv[++i];
            has_scen = true;
        } else if (strcmp(argv[i], "--mode") == 0) {
            if (i + 1 >= argc || has_mode || parse_wfc_mode(argv[++i], &cfg.mode) != 0) return 2;
            has_mode = true;
        } else if (strcmp(argv[i], "--enter-dbm") == 0) {
            int64_t v = 0;
            if (i + 1 >= argc || has_enter ||
                modem_parse_i64_range(argv[++i], WFC_RSSI_MIN_DBM, WFC_RSSI_MAX_DBM, &v) != 0)
                return 2;
            cfg.wifi_rssi_enter_dbm = (int16_t)v;
            has_enter = true;
        } else if (strcmp(argv[i], "--exit-dbm") == 0) {
            int64_t v = 0;
            if (i + 1 >= argc || has_exit ||
                modem_parse_i64_range(argv[++i], WFC_RSSI_MIN_DBM, WFC_RSSI_MAX_DBM, &v) != 0)
                return 2;
            cfg.wifi_rssi_exit_dbm = (int16_t)v;
            has_exit = true;
        } else if (strcmp(argv[i], "--dwell-ms") == 0) {
            uint64_t v = 0u;
            if (i + 1 >= argc || has_dwell ||
                modem_parse_u64_range(argv[++i], 0u, 300000u, &v) != 0) return 2;
            cfg.ho_dwell_ms = (uint32_t)v;
            has_dwell = true;
        } else if (strcmp(argv[i], "--mcc") == 0) {
            if (i + 1 >= argc || has_mcc ||
                modem_copy_str(cfg.mcc, sizeof(cfg.mcc), argv[++i]) != 0) return 2;
            has_mcc = true;
        } else if (strcmp(argv[i], "--mnc") == 0) {
            if (i + 1 >= argc || has_mnc ||
                modem_copy_str(cfg.mnc, sizeof(cfg.mnc), argv[++i]) != 0) return 2;
            has_mnc = true;
        } else if (strcmp(argv[i], "--ipc-sock") == 0) {
            if (i + 1 >= argc || ipc_sock || argv[i + 1][0] == '\0') return 2;
            ipc_sock = argv[++i];
        } else if (strcmp(argv[i], "--emit-mipc-reg") == 0) {
            if (i + 1 >= argc || emit_reg || argv[i + 1][0] == '\0') return 2;
            emit_reg = argv[++i];
        } else if (strcmp(argv[i], "--emit-mipc-ho") == 0) {
            if (i + 1 >= argc || emit_ho || argv[i + 1][0] == '\0') return 2;
            emit_ho = argv[++i];
        } else if (strcmp(argv[i], "--emit-ike") == 0) {
            if (i + 1 >= argc || emit_ike || argv[i + 1][0] == '\0') return 2;
            emit_ike = argv[++i];
        } else {
            return 2;
        }
    }

    if (strcmp(scenario, "full") != 0 && strcmp(scenario, "hysteresis") != 0 &&
        strcmp(scenario, "airplane") != 0 && strcmp(scenario, "emergency") != 0 &&
        strcmp(scenario, "dpd") != 0 && strcmp(scenario, "dpd-fail") != 0 &&
        strcmp(scenario, "cell-pref") != 0) {
        return 2;
    }
    if (wfc_config_validate(&cfg) != 0) {
        fprintf(stderr, "wfc-sim: invalid config (check enter/exit hysteresis >= 3 dB, mcc/mnc)\n");
        return 2;
    }
    if (strcmp(scenario, "cell-pref") == 0) {
        if (has_mode && cfg.mode != WFC_MODE_CELLULAR_PREFERRED) {
            return 2;
        }
        cfg.mode = WFC_MODE_CELLULAR_PREFERRED;
    }
    if (strcmp(scenario, "emergency") == 0) {
        cfg.wfc_enabled = false;
    }

    wfc_fsm_t fsm;
    if (wfc_fsm_init(&fsm, &cfg, 1000u) != 0) {
        return 1;
    }
    wfc_xfrm_sa_desc_t sa;
    make_sample_sa(&sa, true);

    wfc_state_t trace[32];
    size_t trace_len = 0u;
    trace[trace_len++] = WFC_STATE_IDLE;
    uint32_t actions_seen = 0u;
    uint32_t ipc_sent = 0u;
    char observed_fqdn[WFC_MAX_FQDN_LEN];
    observed_fqdn[0] = '\0';

#define STEP_EV(EV_INIT) do { \
    wfc_event_t _e; \
    wfc_step_result_t _r; \
    memset(&_e, 0, sizeof(_e)); \
    EV_INIT; \
    int _rc = wfc_fsm_step(&fsm, &_e, &_r); \
    if (_rc != 0) { \
        wfc_fsm_destroy(&fsm); \
        if (json) print_err_json("wfc-sim", _rc, "fsm step failed"); \
        return 1; \
    } \
    actions_seen |= _r.actions; \
    if (_r.epdg_fqdn[0] != '\0') { \
        (void)modem_copy_str(observed_fqdn, sizeof(observed_fqdn), _r.epdg_fqdn); \
    } \
    if (trace_len < 32u && trace[trace_len - 1u] != _r.new_state) { \
        trace[trace_len++] = _r.new_state; \
    } \
} while (0)

    if (strcmp(scenario, "full") == 0) {
        /* 1. Start on LTE IMS, strong Wi-Fi triggers L2W handover */
        STEP_EV(_e.type = WFC_EV_CELL_UPDATE; _e.now_ms = 1100u; _e.flag = true;
                _e.signal_dbm = -95; _e.ims_on_cell = true; _e.cell_rat = WFC_RAT_LTE);
        STEP_EV(_e.type = WFC_EV_WIFI_UPDATE; _e.now_ms = 1200u; _e.flag = true; _e.signal_dbm = -58);
        STEP_EV(_e.type = WFC_EV_DNS_OK; _e.now_ms = 1300u);
        STEP_EV(_e.type = WFC_EV_IKE_INIT_OK; _e.now_ms = 1400u; _e.flag = true;
                _e.init_spi = 0x1122334455667788ULL; _e.resp_spi = 0x8877665544332211ULL);
        STEP_EV(_e.type = WFC_EV_IKE_AUTH_OK; _e.now_ms = 1500u; _e.xfrm_sa = &sa);
        STEP_EV(_e.type = WFC_EV_HO_COMPLETE; _e.now_ms = 1600u; _e.pdn_id = 3u);
        /* 2. NAT-T keepalive tick at +20s, then DPD trigger & recovery */
        STEP_EV(_e.type = WFC_EV_TICK; _e.now_ms = 21600u);
        STEP_EV(_e.type = WFC_EV_TICK; _e.now_ms = 31600u);
        STEP_EV(_e.type = WFC_EV_DPD_RSP; _e.now_ms = 32000u);
        /* 3. RSSI drop into deadband (-70) suppressed by hysteresis */
        STEP_EV(_e.type = WFC_EV_WIFI_UPDATE; _e.now_ms = 40000u; _e.flag = true; _e.signal_dbm = -70);
        /* 4. RSSI drop to -82 triggers W2L handover -> TEARDOWN -> IDLE */
        STEP_EV(_e.type = WFC_EV_WIFI_UPDATE; _e.now_ms = 41000u; _e.flag = true; _e.signal_dbm = -82);
        STEP_EV(_e.type = WFC_EV_HO_COMPLETE; _e.now_ms = 41200u);
        STEP_EV(_e.type = WFC_EV_TEARDOWN_DONE; _e.now_ms = 41400u);
    } else if (strcmp(scenario, "hysteresis") == 0) {
        STEP_EV(_e.type = WFC_EV_CELL_UPDATE; _e.now_ms = 1100u; _e.flag = true;
                _e.signal_dbm = -92; _e.ims_on_cell = false; _e.cell_rat = WFC_RAT_NR);
        /* Deadband (-70) while IDLE must NOT attach */
        STEP_EV(_e.type = WFC_EV_WIFI_UPDATE; _e.now_ms = 1200u; _e.flag = true; _e.signal_dbm = -70);
        STEP_EV(_e.type = WFC_EV_WIFI_UPDATE; _e.now_ms = 1300u; _e.flag = true; _e.signal_dbm = -66);
        /* Above enter (-64) attaches */
        STEP_EV(_e.type = WFC_EV_WIFI_UPDATE; _e.now_ms = 1400u; _e.flag = true; _e.signal_dbm = -64);
        STEP_EV(_e.type = WFC_EV_DNS_OK; _e.now_ms = 1500u);
        STEP_EV(_e.type = WFC_EV_IKE_INIT_OK; _e.now_ms = 1600u; _e.flag = false;
                _e.init_spi = 0x1010101020202020ULL; _e.resp_spi = 0x3030303040404040ULL);
        STEP_EV(_e.type = WFC_EV_IKE_AUTH_OK; _e.now_ms = 1700u);
        STEP_EV(_e.type = WFC_EV_WIFI_ATTACH_OK; _e.now_ms = 1800u; _e.pdn_id = 1u);
        /* Oscillate in deadband (-68, -74, -67) while REGISTERED: stay REGISTERED */
        STEP_EV(_e.type = WFC_EV_WIFI_UPDATE; _e.now_ms = 2000u; _e.flag = true; _e.signal_dbm = -68);
        STEP_EV(_e.type = WFC_EV_WIFI_UPDATE; _e.now_ms = 3000u; _e.flag = true; _e.signal_dbm = -74);
        STEP_EV(_e.type = WFC_EV_WIFI_UPDATE; _e.now_ms = 4000u; _e.flag = true; _e.signal_dbm = -67);
    } else if (strcmp(scenario, "airplane") == 0) {
        STEP_EV(_e.type = WFC_EV_AIRPLANE_MODE; _e.now_ms = 1100u; _e.flag = true);
        STEP_EV(_e.type = WFC_EV_WIFI_UPDATE; _e.now_ms = 1200u; _e.flag = true; _e.signal_dbm = -55);
        STEP_EV(_e.type = WFC_EV_DNS_OK; _e.now_ms = 1300u);
        STEP_EV(_e.type = WFC_EV_IKE_INIT_OK; _e.now_ms = 1400u; _e.flag = true;
                _e.init_spi = 0x0102030405060708ULL; _e.resp_spi = 0x0807060504030201ULL);
        STEP_EV(_e.type = WFC_EV_IKE_AUTH_OK; _e.now_ms = 1500u; _e.xfrm_sa = &sa);
        STEP_EV(_e.type = WFC_EV_WIFI_ATTACH_OK; _e.now_ms = 1600u; _e.pdn_id = 2u);
    } else if (strcmp(scenario, "emergency") == 0) {
        /* WFC disabled + no cell + Wi-Fi -70 => SOS ePDG fallback */
        STEP_EV(_e.type = WFC_EV_WIFI_UPDATE; _e.now_ms = 1100u; _e.flag = true; _e.signal_dbm = -70);
        STEP_EV(_e.type = WFC_EV_EMERGENCY_START; _e.now_ms = 1200u);
        STEP_EV(_e.type = WFC_EV_DNS_OK; _e.now_ms = 1300u);
        STEP_EV(_e.type = WFC_EV_IKE_INIT_OK; _e.now_ms = 1400u; _e.flag = true;
                _e.init_spi = 0xCAFEBABE00000001ULL; _e.resp_spi = 0xCAFEBABE00000002ULL);
        STEP_EV(_e.type = WFC_EV_IKE_AUTH_OK; _e.now_ms = 1500u; _e.xfrm_sa = &sa);
        STEP_EV(_e.type = WFC_EV_WIFI_ATTACH_OK; _e.now_ms = 1600u; _e.pdn_id = 9u);
    } else if (strcmp(scenario, "dpd") == 0) {
        STEP_EV(_e.type = WFC_EV_WIFI_UPDATE; _e.now_ms = 1100u; _e.flag = true; _e.signal_dbm = -60);
        STEP_EV(_e.type = WFC_EV_DNS_OK; _e.now_ms = 1200u);
        STEP_EV(_e.type = WFC_EV_IKE_INIT_OK; _e.now_ms = 1300u; _e.flag = true;
                _e.init_spi = 0x0A0B0C0D0E0F0001ULL; _e.resp_spi = 0x0A0B0C0D0E0F0002ULL);
        STEP_EV(_e.type = WFC_EV_IKE_AUTH_OK; _e.now_ms = 1400u; _e.xfrm_sa = &sa);
        STEP_EV(_e.type = WFC_EV_WIFI_ATTACH_OK; _e.now_ms = 1500u; _e.pdn_id = 4u);
        STEP_EV(_e.type = WFC_EV_DPD_TRIGGER; _e.now_ms = 10000u); /* retry 1, backoff 2000 */
        STEP_EV(_e.type = WFC_EV_TICK; _e.now_ms = 12000u);        /* retry 2, backoff 4000 */
        STEP_EV(_e.type = WFC_EV_DPD_RSP; _e.now_ms = 13000u);     /* recover to REGISTERED */
    } else if (strcmp(scenario, "dpd-fail") == 0) {
        STEP_EV(_e.type = WFC_EV_WIFI_UPDATE; _e.now_ms = 1100u; _e.flag = true; _e.signal_dbm = -60);
        STEP_EV(_e.type = WFC_EV_DNS_OK; _e.now_ms = 1200u);
        STEP_EV(_e.type = WFC_EV_IKE_INIT_OK; _e.now_ms = 1300u; _e.flag = false;
                _e.init_spi = 0x0A0B0C0D0E0F0011ULL; _e.resp_spi = 0x0A0B0C0D0E0F0012ULL);
        STEP_EV(_e.type = WFC_EV_IKE_AUTH_OK; _e.now_ms = 1400u);
        STEP_EV(_e.type = WFC_EV_WIFI_ATTACH_OK; _e.now_ms = 1500u; _e.pdn_id = 5u);
        STEP_EV(_e.type = WFC_EV_DPD_TRIGGER; _e.now_ms = 10000u); /* 1: +2000 = 12000 */
        STEP_EV(_e.type = WFC_EV_TICK; _e.now_ms = 12000u);        /* 2: +4000 = 16000 */
        STEP_EV(_e.type = WFC_EV_TICK; _e.now_ms = 16000u);        /* 3: +8000 = 24000 */
        STEP_EV(_e.type = WFC_EV_TICK; _e.now_ms = 24000u);        /* 4: +16000 = 40000 */
        STEP_EV(_e.type = WFC_EV_TICK; _e.now_ms = 40000u);        /* exhausted -> TEARDOWN */
        STEP_EV(_e.type = WFC_EV_TEARDOWN_DONE; _e.now_ms = 40100u);
    } else { /* cell-pref */
        STEP_EV(_e.type = WFC_EV_CELL_UPDATE; _e.now_ms = 1100u; _e.flag = true;
                _e.signal_dbm = -85; _e.ims_on_cell = true; _e.cell_rat = WFC_RAT_LTE);
        STEP_EV(_e.type = WFC_EV_WIFI_UPDATE; _e.now_ms = 1200u; _e.flag = true; _e.signal_dbm = -55);
        /* Cell still good (-85) -> stay IDLE; drop cell to -115 -> enter DNS_EPDG */
        STEP_EV(_e.type = WFC_EV_CELL_UPDATE; _e.now_ms = 1300u; _e.flag = true;
                _e.signal_dbm = -115; _e.ims_on_cell = true; _e.cell_rat = WFC_RAT_LTE);
        STEP_EV(_e.type = WFC_EV_DNS_OK; _e.now_ms = 1400u);
        STEP_EV(_e.type = WFC_EV_IKE_INIT_OK; _e.now_ms = 1500u; _e.flag = true;
                _e.init_spi = 0x1111222233334444ULL; _e.resp_spi = 0x5555666677778888ULL);
        STEP_EV(_e.type = WFC_EV_IKE_AUTH_OK; _e.now_ms = 1600u; _e.xfrm_sa = &sa);
        STEP_EV(_e.type = WFC_EV_HO_COMPLETE; _e.now_ms = 1700u; _e.pdn_id = 6u);
    }
#undef STEP_EV

    wfc_snapshot_t snap;
    (void)wfc_fsm_snapshot(&fsm, &snap);

    /* Optional deterministic golden wire emission & live openmipcd IPC dispatch */
    uint8_t mipc_reg[256];
    size_t mipc_reg_len = 0u;
    wfc_mipc_reg_msg_t rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    rmsg.state = WFC_STATE_REGISTERED;
    rmsg.registered = true;
    rmsg.rat = WFC_RAT_IWLAN;
    rmsg.natt_enabled = true;
    rmsg.init_spi = (snap.init_spi != 0u) ? snap.init_spi : 0x1122334455667788ULL;
    rmsg.resp_spi = (snap.resp_spi != 0u) ? snap.resp_spi : 0x8877665544332211ULL;
    (void)wfc_build_epdg_fqdn(cfg.mcc, cfg.mnc, snap.emergency_epdg,
                              rmsg.epdg_fqdn, sizeof(rmsg.epdg_fqdn));
    if (wfc_mipc_encode_reg_notify(cfg.sim_ps_id, 1u, false, &rmsg,
                                   mipc_reg, sizeof(mipc_reg), &mipc_reg_len) != 0) {
        wfc_fsm_destroy(&fsm);
        return 1;
    }

    uint8_t mipc_ho[128];
    size_t mipc_ho_len = 0u;
    wfc_mipc_ho_msg_t hmsg;
    hmsg.direction = WFC_HO_DIR_LTE_TO_WIFI;
    hmsg.pdn_id = 3u;
    hmsg.cause = 0u;
    hmsg.rssi_dbm = -58;
    hmsg.rsrp_dbm = -95;
    if (wfc_mipc_encode_handover(cfg.sim_ps_id, 2u, false, &hmsg,
                                 mipc_ho, sizeof(mipc_ho), &mipc_ho_len) != 0) {
        wfc_fsm_destroy(&fsm);
        return 1;
    }

    if (emit_reg && write_file_atomic_safe(emit_reg, mipc_reg, mipc_reg_len) != 0) {
        wfc_fsm_destroy(&fsm);
        if (json) print_err_json("wfc-sim", -EIO, "emit-mipc-reg failed");
        return 1;
    }
    if (emit_ho && write_file_atomic_safe(emit_ho, mipc_ho, mipc_ho_len) != 0) {
        wfc_fsm_destroy(&fsm);
        if (json) print_err_json("wfc-sim", -EIO, "emit-mipc-ho failed");
        return 1;
    }
    if (emit_ike) {
        uint8_t ike_buf[256];
        size_t ike_len = 0u;
        ikev2_builder_t ib;
        const uint8_t sa_stub[8] = {0, 0, 0, 8, 1, 1, 0, 0};
        const uint8_t nonce_stub[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        if (ikev2_builder_init(&ib, ike_buf, sizeof(ike_buf),
                               0x1122334455667788ULL, 0u,
                               IKEV2_EXCH_SA_INIT, IKEV2_FLAG_INITIATOR, 0u) != 0 ||
            ikev2_builder_add_payload(&ib, IKEV2_PL_SA, false, sa_stub, sizeof(sa_stub)) != 0 ||
            ikev2_builder_add_payload(&ib, IKEV2_PL_NONCE, false, nonce_stub, sizeof(nonce_stub)) != 0 ||
            ikev2_builder_add_notify(&ib, false, 0u, NULL, 0u,
                                     IKEV2_N_MOBIKE_SUPPORTED, NULL, 0u) != 0 ||
            ikev2_builder_finish(&ib, &ike_len) != 0 ||
            write_file_atomic_safe(emit_ike, ike_buf, ike_len) != 0) {
            wfc_fsm_destroy(&fsm);
            if (json) print_err_json("wfc-sim", -EIO, "emit-ike failed");
            return 1;
        }
    }
    if (ipc_sock) {
        int irc1 = send_mipc_via_openmipcd(ipc_sock, mipc_reg, mipc_reg_len, 1u);
        int irc2 = (irc1 == 0) ? send_mipc_via_openmipcd(ipc_sock, mipc_ho, mipc_ho_len, 2u) : irc1;
        if (irc2 != 0) {
            wfc_fsm_destroy(&fsm);
            if (json) print_err_json("wfc-sim", irc2, "openmipcd IPC send failed");
            else fprintf(stderr, "wfc-sim: IPC send failed (%d)\n", irc2);
            return 1;
        }
        ipc_sent = 2u;
    }

    if (json) {
        fputs("{\"command\":\"wfc-sim\",\"ok\":true,\"scenario\":", stdout);
        print_json_str(scenario);
        printf(",\"final_state\":\"%s\",\"transitions\":%llu,"
               "\"ho_l2w\":%llu,\"ho_w2l\":%llu,"
               "\"suppressed_hysteresis\":%llu,\"suppressed_dwell\":%llu,"
               "\"dpd_sent\":%llu,\"dpd_recovered\":%llu,\"dpd_failed\":%llu,"
               "\"natt_keepalives\":%llu,\"emergency_fallbacks\":%llu,"
               "\"emergency_epdg\":%s,\"actions_mask\":\"0x%04x\",\"ipc_sent\":%u,"
               "\"epdg_fqdn\":",
               wfc_state_name(snap.state),
               (unsigned long long)snap.transitions,
               (unsigned long long)snap.ho_l2w_count,
               (unsigned long long)snap.ho_w2l_count,
               (unsigned long long)snap.ho_suppressed_hysteresis,
               (unsigned long long)snap.ho_suppressed_dwell,
               (unsigned long long)snap.dpd_sent,
               (unsigned long long)snap.dpd_recovered,
               (unsigned long long)snap.dpd_failed,
               (unsigned long long)snap.natt_keepalives_sent,
               (unsigned long long)snap.emergency_fallbacks,
               snap.emergency_epdg ? "true" : "false",
               actions_seen, ipc_sent);
        print_json_str(observed_fqdn);
        fputs(",\"trace\":[", stdout);
        for (size_t i = 0u; i < trace_len; i++) {
            if (i > 0u) putchar(',');
            print_json_str(wfc_state_name(trace[i]));
        }
        puts("]}");
    } else {
        printf("wfc-sim scenario=%s final=%s transitions=%llu l2w=%llu w2l=%llu "
               "hyst_sup=%llu dpd=%llu/%llu/%llu ka=%llu ipc=%u fqdn=%s\n",
               scenario, wfc_state_name(snap.state),
               (unsigned long long)snap.transitions,
               (unsigned long long)snap.ho_l2w_count,
               (unsigned long long)snap.ho_w2l_count,
               (unsigned long long)snap.ho_suppressed_hysteresis,
               (unsigned long long)snap.dpd_sent,
               (unsigned long long)snap.dpd_recovered,
               (unsigned long long)snap.dpd_failed,
               (unsigned long long)snap.natt_keepalives_sent,
               ipc_sent, observed_fqdn);
    }

    wfc_fsm_destroy(&fsm);
    return 0;
}

/* =========================================================================
 * Subcommand: selftest (--self-test)
 * ========================================================================= */

static int cmd_selftest(int argc, char **argv)
{
    bool json = false;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) json = true;
        else return 2;
    }

    int checks = 0;
    /* 1. XCAP simservs round-trip + XXE guard */
    xcap_simservs_t *d1 = (xcap_simservs_t *)calloc(1u, sizeof(*d1));
    xcap_simservs_t *d2 = (xcap_simservs_t *)calloc(1u, sizeof(*d2));
    char *xbuf = (char *)malloc(8192u);
    if (!d1 || !d2 || !xbuf) {
        free(d1); free(d2); free(xbuf);
        return 1;
    }
    d1->cdiv.present = true; d1->cdiv.active = true;
    d1->cdiv.has_no_reply_timer = true; d1->cdiv.no_reply_timer_sec = 25u;
    (void)set_cdiv_rule(d1, XCAP_CDIV_CFU, "r-cfu", "tel:+15550101", XCAP_MEDIA_AUDIO);
    (void)set_cdiv_rule(d1, XCAP_CDIV_CFNRY, "r-nry", "sip:vm@ims.example.invalid", XCAP_MEDIA_ALL);
    d1->cw.present = true; d1->cw.active = true;
    d1->oir.present = true; d1->oir.active = true;
    d1->oir.default_behaviour = XCAP_BEHAVIOUR_RESTRICTED;
    size_t xlen = 0u;
    if (xcap_simservs_build(d1, xbuf, 8192u, &xlen) != 0 ||
        xcap_simservs_parse(xbuf, xlen, d2) != 0 ||
        !xcap_simservs_equal(d1, d2)) {
        free(d1); free(d2); free(xbuf);
        return 1;
    }
    checks++;
    const char *xxe = "<!DOCTYPE simservs [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><simservs>&x;</simservs>";
    if (xcap_simservs_parse(xxe, strlen(xxe), d2) != -EPERM) {
        free(d1); free(d2); free(xbuf);
        return 1;
    }
    checks++;
    free(d1); free(d2); free(xbuf);

    /* 2. XCAP URI round-trip & traversal guard */
    xcap_uri_t u1, u2;
    memset(&u1, 0, sizeof(u1));
    u1.scheme = XCAP_SCHEME_HTTPS;
    (void)modem_copy_str(u1.host, sizeof(u1.host), "xcap.ims.example.invalid");
    (void)modem_copy_str(u1.auid, sizeof(u1.auid), XCAP_AUID_SIMSERVS);
    (void)modem_copy_str(u1.xui, sizeof(u1.xui), "sip:alice@ims.example.invalid");
    (void)modem_copy_str(u1.document, sizeof(u1.document), "index");
    char ustr[512];
    size_t ulen = 0u;
    if (xcap_uri_build(&u1, ustr, sizeof(ustr), &ulen) != 0 ||
        xcap_uri_parse(ustr, ulen, &u2) != 0 ||
        strcmp(u1.xui, u2.xui) != 0) {
        return 1;
    }
    const char *bad_uri = "https://xcap.ims.example.invalid/simservs.ngn.etsi.org/users/%2e%2e/index";
    if (xcap_uri_parse(bad_uri, strlen(bad_uri), &u2) == 0) {
        return 1;
    }
    checks++;

    /* 3. HTTP Digest SHA-256 + CRLF guard + ETag 412 conflict */
    xcap_auth_ctx_t actx;
    xcap_auth_init(&actx, XCAP_AUTH_MODE_GBA_U);
    const char *ch = "Digest realm=\"ims.example.invalid\", nonce=\"n123\", qop=\"auth\", algorithm=SHA-256";
    const uint8_t ephem_tok[4] = {'t', 'e', 's', 't'};
    char ahdr[1024];
    if (xcap_auth_on_challenge(&actx, ch) != 0 ||
        xcap_auth_build_authorization(&actx, "GET", "/simservs.ngn.etsi.org/users/u/index",
                                      "btid@bsf.example.invalid", ephem_tok, sizeof(ephem_tok),
                                      "cn1", ahdr, sizeof(ahdr), NULL) != 0 ||
        strstr(ahdr, "algorithm=SHA-256") == NULL ||
        xcap_auth_on_challenge(&actx, "Digest realm=\"a\r\nX: y\", nonce=\"b\"") != -EPERM) {
        xcap_auth_clear(&actx);
        return 1;
    }
    xcap_auth_clear(&actx);
    xcap_etag_state_t est;
    xcap_etag_init(&est);
    if (xcap_etag_on_response(&est, 200u, "\"v1\"") != 0 ||
        xcap_etag_on_response(&est, 412u, NULL) != -EAGAIN || !est.conflict) {
        return 1;
    }
    checks++;

    /* 4. IKEv2 28B round-trip + Critical-bit -ENOTSUP + NAT-T */
    uint8_t ike[128], natt_buf[132];
    size_t ike_len = 0u, natt_len = 0u;
    ikev2_builder_t ib;
    ikev2_decoded_pkt_t ipkt;
    const uint8_t pl[4] = {1, 2, 3, 4};
    if (ikev2_builder_init(&ib, ike, sizeof(ike), 0x0102030405060708ULL, 0u,
                           IKEV2_EXCH_SA_INIT, IKEV2_FLAG_INITIATOR, 0u) != 0 ||
        ikev2_builder_add_payload(&ib, IKEV2_PL_NONCE, false, pl, sizeof(pl)) != 0 ||
        ikev2_builder_finish(&ib, &ike_len) != 0 ||
        ikev2_natt_wrap(ike, ike_len, natt_buf, sizeof(natt_buf), &natt_len) != 0) {
        return 1;
    }
    const uint8_t *unw = NULL;
    size_t unw_len = 0u;
    if (ikev2_natt_unwrap(natt_buf, natt_len, &unw, &unw_len) != 0 ||
        ikev2_decode_packet(unw, unw_len, &ipkt) != 0 || ipkt.payload_count != 1u) {
        return 1;
    }
    /* Flip to unknown type 99 + Critical bit -> must reject with -ENOTSUP */
    ike[0x10u] = 99u;
    ike[IKEV2_HDR_SIZE + 1u] = IKEV2_PAYLOAD_FLAG_CRITICAL;
    if (ikev2_decode_packet(ike, ike_len, &ipkt) != -ENOTSUP ||
        ipkt.unsupported_critical_type != 99u) {
        return 1;
    }
    checks++;

    /* 5. MIPC WFC_* 16B+8B TLV round-trip */
    wfc_mipc_reg_msg_t rm_in, rm_out;
    memset(&rm_in, 0, sizeof(rm_in));
    rm_in.state = WFC_STATE_REGISTERED; rm_in.registered = true; rm_in.rat = WFC_RAT_IWLAN;
    rm_in.init_spi = 0x1111ULL; rm_in.resp_spi = 0x2222ULL;
    (void)wfc_build_epdg_fqdn("001", "01", false, rm_in.epdg_fqdn, sizeof(rm_in.epdg_fqdn));
    uint8_t mf[256];
    size_t mlen = 0u;
    mipc_wire_hdr_t mh;
    if (wfc_mipc_encode_reg_notify(0u, 7u, true, &rm_in, mf, sizeof(mf), &mlen) != 0 ||
        wfc_mipc_decode_reg_notify(mf, mlen, &rm_out, &mh) != 0 ||
        mh.txid != MIPC_TXID_UNSOL || strcmp(rm_in.epdg_fqdn, rm_out.epdg_fqdn) != 0) {
        return 1;
    }
    checks++;

    if (json) {
        printf("{\"command\":\"selftest\",\"ok\":true,\"passed\":true,\"checks\":%d,"
               "\"version\":\"%s\"}\n", checks, XRING_WFC_CTL_VERSION);
    } else {
        printf("SELFTEST_PASS checks=%d version=%s\n", checks, XRING_WFC_CTL_VERSION);
    }
    return 0;
}

int main(int argc, char **argv)
{
    (void)umask(0022);
    if (argc < 2) {
        print_usage();
        return 2;
    }
    const char *cmd = argv[1];
    if (strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0) {
        if (argc != 2) { print_usage(); return 2; }
        print_usage();
        return 0;
    }
    if (strcmp(cmd, "--version") == 0 || strcmp(cmd, "-V") == 0) {
        if (argc != 2) { print_usage(); return 2; }
        printf("xring-wfc-xcap-ctl %s (GPL-2.0-only)\n", XRING_WFC_CTL_VERSION);
        return 0;
    }
    if (strcmp(cmd, "xcap-parse") == 0)   return cmd_xcap_parse(argc - 2, argv + 2);
    if (strcmp(cmd, "xcap-build") == 0)   return cmd_xcap_build(argc - 2, argv + 2);
    if (strcmp(cmd, "xcap-uri") == 0)     return cmd_xcap_uri(argc - 2, argv + 2);
    if (strcmp(cmd, "xcap-auth") == 0)    return cmd_xcap_auth(argc - 2, argv + 2);
    if (strcmp(cmd, "ike-inspect") == 0)  return cmd_ike_inspect(argc - 2, argv + 2);
    if (strcmp(cmd, "mipc-inspect") == 0) return cmd_mipc_inspect(argc - 2, argv + 2);
    if (strcmp(cmd, "wfc-sim") == 0)      return cmd_wfc_sim(argc - 2, argv + 2);
    if (strcmp(cmd, "selftest") == 0 || strcmp(cmd, "--self-test") == 0) {
        return cmd_selftest(argc - 2, argv + 2);
    }
    print_usage();
    return 2;
}
