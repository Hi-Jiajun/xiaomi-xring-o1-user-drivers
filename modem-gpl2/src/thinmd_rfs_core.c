/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * thinmd_rfs_core.c - Independent MTK T800 ThinMD firmware manifest/download codec
 * and hardened Remote FS (md_rfs + mtk_remotefsd) wire engine with strict path jail.
 *
 * Security invariants:
 *   - FD-anchored openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) step-by-step walk
 *     eliminating intermediate-directory symlink TOCTOU (CWE-367)
 *   - Strict rejection of ".", "..", embedded NUL, control bytes, and prefix escapes
 *   - Strict MD_RFS vs SAP_RFS handle domain isolation (prevents cross-jail hijack)
 *   - 15-bit CCCI fragment sequence continuity validation & link-down reassembly reset
 *   - Zero chmod/fchmod/fchmodat syscalls (OP_CHMOD returns -EPERM)
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "modem_common.h"
#include "thinmd_rfs_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#if !defined(O_PATH) && defined(__linux__) && \
    (defined(__aarch64__) || defined(__x86_64__) || defined(__arm__) || \
     defined(__i386__) || defined(__riscv))
#define O_PATH 010000000 /* Linux ABI 0x200000 */
#endif

#ifdef O_PATH
#define RFS_OPEN_DIR_FLAGS (O_PATH | O_DIRECTORY | O_CLOEXEC)
#else
#define RFS_OPEN_DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_CLOEXEC)
#endif

uint32_t rfs_compute_preload_checksum(const uint8_t *payload, size_t len)
{
    uint32_t acc = 0x5A5A3C3Cu;
    if (!payload) {
        return acc;
    }
    for (size_t i = 0u; i < len; i++) {
        acc = (acc * 33u) ^ (uint32_t)payload[i];
    }
    return acc;
}

int rfs_validate_nv_preload(const uint8_t *buf, size_t len, rfs_nv_preload_hdr_t *out_hdr)
{
    rfs_nv_preload_hdr_t h;
    if (!buf || len < RFS_NV_PRELOAD_HDR_SIZE) {
        return -EBADMSG;
    }
    h.magic = modem_get_le32(buf + 0x00u);
    h.file_count = modem_get_le32(buf + 0x04u);
    h.total_bytes = modem_get_le32(buf + 0x08u);
    h.checksum = modem_get_le32(buf + 0x0Cu);

    if (h.magic != RFS_NV_PRELOAD_MAGIC) {
        return -EBADMSG;
    }
    if ((size_t)h.total_bytes != len || h.total_bytes < RFS_NV_PRELOAD_HDR_SIZE) {
        return -EBADMSG;
    }
    uint32_t calc = rfs_compute_preload_checksum(buf + RFS_NV_PRELOAD_HDR_SIZE,
                                                 len - RFS_NV_PRELOAD_HDR_SIZE);
    if (calc != h.checksum) {
        return -EBADMSG;
    }
    if (out_hdr) {
        *out_hdr = h;
    }
    return 0;
}

uint32_t rfs_md_pack_channel_seq(uint16_t channel_id, uint16_t seq15)
{
    return CCCI_HDR_ASSERT_BIT
         | (((uint32_t)(seq15 & 0x7FFFu)) << 16)
         | (uint32_t)channel_id;
}

uint16_t rfs_md_unpack_channel(uint32_t channel_seq)
{
    return (uint16_t)(channel_seq & 0xFFFFu);
}

uint16_t rfs_md_unpack_seq(uint32_t channel_seq)
{
    return (uint16_t)((channel_seq >> 16) & 0x7FFFu);
}

uint16_t rfs_md_next_seq(uint16_t cur_seq)
{
    /* Matches md_rfs @ 0x11c94..0x11ca8: wrap 0x7FFF -> 0 */
    uint32_t nxt = ((uint32_t)cur_seq + 1u) & 0xFFFFu;
    return (nxt >= CCCI_SEQ_MODULO) ? 0u : (uint16_t)nxt;
}

void rfs_md_encode_hdr(uint8_t out[RFS_MD_HDR_SIZE], const rfs_md_hdr_t *h)
{
    modem_put_le32(out + 0x00u, h->data0);
    modem_put_le32(out + 0x04u, h->packet_len);
    modem_put_le32(out + 0x08u, h->channel_seq);
    modem_put_le32(out + 0x0Cu, h->reserved);
    modem_put_le32(out + 0x10u, h->op_id);
}

int rfs_md_decode_hdr(const uint8_t *buf, size_t len, rfs_md_hdr_t *out_h)
{
    if (!buf || !out_h || len < RFS_MD_HDR_SIZE) {
        return -EBADMSG;
    }
    out_h->data0 = modem_get_le32(buf + 0x00u);
    out_h->packet_len = modem_get_le32(buf + 0x04u);
    out_h->channel_seq = modem_get_le32(buf + 0x08u);
    out_h->reserved = modem_get_le32(buf + 0x0Cu);
    out_h->op_id = modem_get_le32(buf + 0x10u);

    if (out_h->packet_len < RFS_MD_HDR_SIZE || (size_t)out_h->packet_len != len) {
        return -EBADMSG;
    }
    if ((out_h->packet_len - RFS_MD_HDR_SIZE) > RFS_MD_CHUNK_MTU) {
        return -EMSGSIZE;
    }
    return 0;
}

int rfs_sap_builder_init(rfs_sap_builder_t *b, uint8_t *buf, size_t cap, uint32_t opcode)
{
    if (!b || !buf || cap < RFS_SAP_HDR_SIZE) {
        return -EINVAL;
    }
    modem_put_le32(buf + 0x00u, RFS_SAP_MAGIC);
    modem_put_le32(buf + 0x04u, 0u);
    modem_put_le32(buf + 0x08u, opcode);
    b->buf = buf;
    b->cap = cap;
    b->pos = RFS_SAP_HDR_SIZE;
    b->count = 0u;
    return 0;
}

int rfs_sap_builder_add(rfs_sap_builder_t *b, uint16_t id, uint16_t type,
                        const void *val, uint32_t len)
{
    if (!b || !b->buf || b->pos < RFS_SAP_HDR_SIZE || (len > 0u && !val)) {
        return -EINVAL;
    }
    if (b->count >= RFS_SAP_MAX_ITEMS) {
        return -E2BIG;
    }
    if (b->cap - b->pos < RFS_SAP_TLV_HDR_SIZE) {
        return -ENOSPC;
    }
    if ((size_t)len > (b->cap - b->pos - RFS_SAP_TLV_HDR_SIZE)) {
        return -ENOSPC;
    }
    uint8_t *dst = b->buf + b->pos;
    modem_put_le16(dst + 0x00u, id);
    modem_put_le16(dst + 0x02u, type);
    modem_put_le32(dst + 0x04u, len);
    if (len > 0u) {
        memcpy(dst + RFS_SAP_TLV_HDR_SIZE, val, (size_t)len);
    }
    b->pos += RFS_SAP_TLV_HDR_SIZE + (size_t)len;
    b->count++;
    return 0;
}

int rfs_sap_builder_add_i32(rfs_sap_builder_t *b, uint16_t id, int32_t v)
{
    uint8_t tmp[4];
    modem_put_le32(tmp, (uint32_t)v);
    return rfs_sap_builder_add(b, id, RFS_SAP_TYPE_I32, tmp, 4u);
}

int rfs_sap_builder_add_u32(rfs_sap_builder_t *b, uint16_t id, uint32_t v)
{
    uint8_t tmp[4];
    modem_put_le32(tmp, v);
    return rfs_sap_builder_add(b, id, RFS_SAP_TYPE_U32, tmp, 4u);
}

int rfs_sap_builder_finish(rfs_sap_builder_t *b, size_t *out_len)
{
    if (!b || !b->buf || b->pos < RFS_SAP_HDR_SIZE || b->pos > b->cap) {
        return -EINVAL;
    }
    modem_put_le32(b->buf + 0x04u, b->count);
    if (out_len) {
        *out_len = b->pos;
    }
    return 0;
}

int rfs_sap_decode(const uint8_t *buf, size_t len, rfs_sap_decoded_t *out, unsigned depth)
{
    size_t off;
    if (!buf || !out) {
        return -EINVAL;
    }
    if (depth > RFS_SAP_MAX_DEPTH) {
        return -ELOOP;
    }
    memset(out, 0, sizeof(*out));
    if (len < RFS_SAP_HDR_SIZE) {
        return -EBADMSG;
    }
    out->hdr.magic = modem_get_le32(buf + 0x00u);
    out->hdr.item_count = modem_get_le32(buf + 0x04u);
    out->hdr.opcode = modem_get_le32(buf + 0x08u);

    if (out->hdr.magic != RFS_SAP_MAGIC) {
        return -EBADMSG;
    }
    if (out->hdr.item_count > RFS_SAP_MAX_ITEMS) {
        return -E2BIG;
    }

    off = RFS_SAP_HDR_SIZE;
    for (uint32_t i = 0u; i < out->hdr.item_count; i++) {
        size_t rem = len - off;
        if (rem < RFS_SAP_TLV_HDR_SIZE) {
            return -EBADMSG;
        }
        uint16_t id = modem_get_le16(buf + off + 0x00u);
        uint16_t type = modem_get_le16(buf + off + 0x02u);
        uint32_t vlen = modem_get_le32(buf + off + 0x04u);
        if ((size_t)vlen > rem - RFS_SAP_TLV_HDR_SIZE) {
            return -EBADMSG;
        }
        const uint8_t *vptr = buf + off + RFS_SAP_TLV_HDR_SIZE;
        if (type == RFS_SAP_TYPE_NESTED) {
            rfs_sap_decoded_t *sub = (rfs_sap_decoded_t *)malloc(sizeof(*sub));
            if (!sub) {
                return -ENOMEM;
            }
            int sret = rfs_sap_decode(vptr, (size_t)vlen, sub, depth + 1u);
            free(sub);
            if (sret != 0) {
                return sret;
            }
        }
        rfs_sap_tlv_view_t *tv = &out->items[out->count++];
        tv->id = id;
        tv->type = type;
        tv->len = vlen;
        tv->val = vptr;
        off += RFS_SAP_TLV_HDR_SIZE + (size_t)vlen;
    }
    if (off != len) {
        return -EBADMSG;
    }
    return 0;
}

const rfs_sap_tlv_view_t *rfs_sap_find(const rfs_sap_decoded_t *msg, uint16_t id)
{
    if (!msg) {
        return NULL;
    }
    for (size_t i = 0u; i < msg->count; i++) {
        if (msg->items[i].id == id) {
            return &msg->items[i];
        }
    }
    return NULL;
}

static bool has_bad_path_chars(const char *s, size_t len)
{
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c == 0x7Fu || c == '\\') {
            return true;
        }
    }
    return false;
}

int rfs_resolve_safe_path(const char *host_root, const char *rel_path,
                          bool allow_missing_leaf, char *out_path, size_t out_cap)
{
    char canon_root[PATH_MAX];
    char cur[PATH_MAX];
    size_t root_len;
    size_t cur_len;
    const char *p;

    if (!host_root || host_root[0] == '\0' || !rel_path || !out_path || out_cap == 0u) {
        return -EINVAL;
    }
    out_path[0] = '\0';

    if (!realpath(host_root, canon_root)) {
        return -errno;
    }
    root_len = strlen(canon_root);
    if (root_len == 0u || root_len >= sizeof(cur)) {
        return -ENAMETOOLONG;
    }
    /* Strip trailing slash unless root is "/" (never expected in sandbox) */
    while (root_len > 1u && canon_root[root_len - 1u] == '/') {
        canon_root[--root_len] = '\0';
    }
    memcpy(cur, canon_root, root_len + 1u);
    cur_len = root_len;

    size_t rel_len = strnlen(rel_path, MODEM_MAX_PATH_LEN);
    if (rel_len >= MODEM_MAX_PATH_LEN || has_bad_path_chars(rel_path, rel_len)) {
        return -EACCES;
    }

    p = rel_path;
    while (*p == '/') {
        p++;
    }
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        size_t clen = slash ? (size_t)(slash - p) : strlen(p);
        const char *next_p = slash ? (slash + 1) : (p + clen);
        while (*next_p == '/') {
            next_p++;
        }
        bool is_leaf = (*next_p == '\0');

        if (clen == 0u) {
            p = next_p;
            continue;
        }
        if ((clen == 1u && p[0] == '.') || (clen == 2u && p[0] == '.' && p[1] == '.')) {
            return -EACCES;
        }
        if (clen > 255u) {
            return -ENAMETOOLONG;
        }
        if (cur_len + 1u + clen >= sizeof(cur)) {
            return -ENAMETOOLONG;
        }
        if (cur_len > 1u) {
            cur[cur_len++] = '/';
        }
        memcpy(cur + cur_len, p, clen);
        cur_len += clen;
        cur[cur_len] = '\0';

        struct stat st;
        if (lstat(cur, &st) == 0) {
            if (S_ISLNK(st.st_mode)) {
                /* Never traverse or open symlinks inside RFS jail */
                return -EACCES;
            }
            if (!is_leaf && !S_ISDIR(st.st_mode)) {
                return -ENOTDIR;
            }
        } else {
            if (errno == ENOENT && is_leaf && allow_missing_leaf) {
                /* Safe: verified parent directory exists without symlinks */
                break;
            }
            return -errno;
        }
        p = next_p;
    }

    /* Final belt-and-suspenders prefix boundary check */
    if (root_len > 1u) {
        if (strncmp(cur, canon_root, root_len) != 0 ||
            (cur[root_len] != '\0' && cur[root_len] != '/')) {
            return -EACCES;
        }
    }
    if (cur_len + 1u > out_cap) {
        return -ENAMETOOLONG;
    }
    memcpy(out_path, cur, cur_len + 1u);
    return 0;
}

static int parse_md_mount_and_rel(const rfs_context_t *ctx, const char *raw_path, size_t raw_len,
                                  const rfs_mount_entry_t **out_ent, char *out_rel, size_t rel_cap)
{
    if (!ctx || !raw_path || !out_ent || !out_rel || raw_len < 3u || raw_len >= rel_cap) {
        return -EACCES;
    }
    /* Reject embedded NUL bytes (except single optional trailing NUL) */
    if (raw_path[raw_len - 1u] == '\0') {
        raw_len--;
    }
    if (raw_len < 3u || memchr(raw_path, '\0', raw_len) != NULL) {
        return -EACCES;
    }
    /* Must start with "<DRIVE>:\" or "<DRIVE>:/" */
    if (raw_path[1] != ':' || (raw_path[2] != '\\' && raw_path[2] != '/')) {
        return -EACCES;
    }
    char drv[3];
    drv[0] = (raw_path[0] >= 'a' && raw_path[0] <= 'z')
           ? (char)(raw_path[0] - ('a' - 'A')) : raw_path[0];
    drv[1] = ':';
    drv[2] = '\0';

    const rfs_mount_entry_t *ent = NULL;
    for (size_t i = 0u; i < ctx->md_drive_count; i++) {
        if (strcmp(ctx->md_drives[i].prefix, drv) == 0) {
            ent = &ctx->md_drives[i];
            break;
        }
    }
    if (!ent) {
        return -EACCES;
    }
    size_t rlen = raw_len - 3u;
    for (size_t i = 0u; i < rlen; i++) {
        char c = raw_path[3u + i];
        out_rel[i] = (c == '\\') ? '/' : c;
    }
    out_rel[rlen] = '\0';
    *out_ent = ent;
    return 0;
}

static int parse_sap_mount_and_rel(const rfs_context_t *ctx, const char *raw_path, size_t raw_len,
                                   const rfs_mount_entry_t **out_ent, char *out_rel, size_t rel_cap)
{
    char norm[MODEM_MAX_PATH_LEN];
    if (!ctx || !raw_path || !out_ent || !out_rel || raw_len < 2u || raw_len >= sizeof(norm)) {
        return -EACCES;
    }
    if (raw_path[raw_len - 1u] == '\0') {
        raw_len--;
    }
    if (raw_len < 2u || raw_path[0] != '/' || memchr(raw_path, '\0', raw_len) != NULL) {
        return -EACCES;
    }
    memcpy(norm, raw_path, raw_len);
    norm[raw_len] = '\0';

    /* Longest-prefix match with strict '/' or NUL boundary check */
    const rfs_mount_entry_t *best = NULL;
    size_t best_len = 0u;
    for (size_t i = 0u; i < ctx->sap_mount_count; i++) {
        size_t plen = strlen(ctx->sap_mounts[i].prefix);
        if (plen > best_len && raw_len >= plen &&
            strncmp(norm, ctx->sap_mounts[i].prefix, plen) == 0 &&
            (norm[plen] == '\0' || norm[plen] == '/')) {
            best = &ctx->sap_mounts[i];
            best_len = plen;
        }
    }
    if (!best) {
        return -EACCES;
    }
    const char *rel = norm + best_len;
    if (*rel == '/') {
        rel++;
    }
    if (modem_copy_str(out_rel, rel_cap, rel) != 0) {
        return -ENAMETOOLONG;
    }
    *out_ent = best;
    return 0;
}

/*
 * TOCTOU-free fd-anchored walk: opens host_root with O_DIRECTORY, traverses every
 * intermediate component with openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC), and
 * outputs the pinned parent dirfd plus the single validated leaf component name.
 * If rel_path addresses the mount root itself, *out_is_root = true and out_leaf = "".
 */
static int rfs_open_jailed_parent(const char *host_root, const char *rel_path,
                                  int *out_dirfd, char out_leaf[256],
                                  bool *out_is_root, bool *out_trailing_slash)
{
    char canon_root[PATH_MAX];
    const char *p;
    int dirfd;

    if (!host_root || host_root[0] == '\0' || !rel_path || !out_dirfd || !out_leaf || !out_is_root) {
        return -EINVAL;
    }
    *out_dirfd = -1;
    out_leaf[0] = '\0';
    *out_is_root = false;
    if (out_trailing_slash) {
        *out_trailing_slash = false;
    }

    size_t rel_len = strnlen(rel_path, MODEM_MAX_PATH_LEN);
    if (rel_len >= MODEM_MAX_PATH_LEN || has_bad_path_chars(rel_path, rel_len)) {
        return -EACCES;
    }
    if (!realpath(host_root, canon_root)) {
        return -errno;
    }
    dirfd = open(canon_root, RFS_OPEN_DIR_FLAGS);
    if (dirfd < 0) {
        return -errno;
    }

    p = rel_path;
    while (*p == '/') {
        p++;
    }
    if (*p == '\0') {
        *out_dirfd = dirfd;
        *out_is_root = true;
        return 0;
    }

    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        size_t clen = slash ? (size_t)(slash - p) : strlen(p);
        const char *next_p = slash ? (slash + 1) : (p + clen);
        while (*next_p == '/') {
            next_p++;
        }
        bool is_leaf = (*next_p == '\0');

        if ((clen == 1u && p[0] == '.') || (clen == 2u && p[0] == '.' && p[1] == '.')) {
            close(dirfd);
            return -EACCES;
        }
        if (clen > 255u) {
            close(dirfd);
            return -ENAMETOOLONG;
        }
        char comp[256];
        memcpy(comp, p, clen);
        comp[clen] = '\0';

        if (is_leaf) {
            memcpy(out_leaf, comp, clen + 1u);
            *out_dirfd = dirfd;
            if (out_trailing_slash) {
                *out_trailing_slash = (slash != NULL);
            }
            return 0;
        }

        int next_fd = openat(dirfd, comp, RFS_OPEN_DIR_FLAGS | O_NOFOLLOW);
        if (next_fd < 0) {
            int err = errno;
            if (err == ELOOP) {
                close(dirfd);
                return -EACCES;
            }
            if (err == ENOTDIR) {
                struct stat cst;
                if (fstatat(dirfd, comp, &cst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(cst.st_mode)) {
                    close(dirfd);
                    return -EACCES;
                }
            }
            close(dirfd);
            return -err;
        }
        close(dirfd);
        dirfd = next_fd;
        p = next_p;
    }

    close(dirfd);
    return -EACCES;
}

int rfs_resolve_md_path(const rfs_context_t *ctx, const char *raw_path, size_t raw_len,
                        bool allow_missing_leaf, char *out_path, size_t out_cap,
                        bool *out_read_only)
{
    const rfs_mount_entry_t *ent = NULL;
    char norm[MODEM_MAX_PATH_LEN];
    int rc = parse_md_mount_and_rel(ctx, raw_path, raw_len, &ent, norm, sizeof(norm));
    if (rc != 0) {
        return rc;
    }
    if (out_read_only) {
        *out_read_only = ent->read_only;
    }
    return rfs_resolve_safe_path(ent->host_root, norm, allow_missing_leaf, out_path, out_cap);
}

int rfs_resolve_sap_path(const rfs_context_t *ctx, const char *raw_path, size_t raw_len,
                         bool allow_missing_leaf, char *out_path, size_t out_cap,
                         bool *out_read_only)
{
    const rfs_mount_entry_t *best = NULL;
    char rel[MODEM_MAX_PATH_LEN];
    int rc = parse_sap_mount_and_rel(ctx, raw_path, raw_len, &best, rel, sizeof(rel));
    if (rc != 0) {
        return rc;
    }
    if (out_read_only) {
        *out_read_only = best->read_only;
    }
    return rfs_resolve_safe_path(best->host_root, rel, allow_missing_leaf, out_path, out_cap);
}

static int set_mount(rfs_mount_entry_t *e, const char *prefix,
                     const char *sandbox_base, const char *sub_or_prod,
                     const char *sandbox_sub, bool ro)
{
    memset(e, 0, sizeof(*e));
    if (modem_copy_str(e->prefix, sizeof(e->prefix), prefix) != 0) {
        return -ENAMETOOLONG;
    }
    if (sandbox_base && sandbox_base[0] != '\0') {
        int n = snprintf(e->host_root, sizeof(e->host_root), "%s/%s", sandbox_base, sandbox_sub);
        if (n <= 0 || (size_t)n >= sizeof(e->host_root)) {
            e->host_root[0] = '\0';
            return -ENAMETOOLONG;
        }
    } else {
        if (modem_copy_str(e->host_root, sizeof(e->host_root), sub_or_prod) != 0) {
            return -ENAMETOOLONG;
        }
    }
    e->read_only = ro;
    return 0;
}

int rfs_ctx_init(rfs_context_t *ctx, const char *sandbox_base)
{
    int rc = 0;
    if (!ctx) {
        return -EINVAL;
    }
    memset(ctx, 0, sizeof(*ctx));
    if (pthread_mutex_init(&ctx->lock, NULL) != 0) {
        return -ENOMEM;
    }
    ctx->initialized = true;
    ctx->next_handle_id = 1u;

    /* 10 OS4.0.5.0 md_rfs drive table roots (verified at md_rfs 0x20018 & 0xc2e8..0xc3c4) */
    rc |= set_mount(&ctx->md_drives[0], "Z:", sandbox_base, "/mnt/vendor/nvdata/md", "nvdata_md", false);
    rc |= set_mount(&ctx->md_drives[1], "X:", sandbox_base, "/mnt/vendor/protect_f/md", "protect_f_md", false);
    rc |= set_mount(&ctx->md_drives[2], "Y:", sandbox_base, "/mnt/vendor/protect_s/md", "protect_s_md", false);
    rc |= set_mount(&ctx->md_drives[3], "W:", sandbox_base, "/vendor/firmware", "vendor_firmware", true);
    rc |= set_mount(&ctx->md_drives[4], "V:", sandbox_base, "/mnt/vendor/nvdata/md_cmn", "nvdata_md_cmn", false);
    rc |= set_mount(&ctx->md_drives[5], "U:", sandbox_base, "/data/vendor/mdlpm", "mdlpm", false);
    rc |= set_mount(&ctx->md_drives[6], "T:", sandbox_base, "/vendor/etc/mdota", "mdota", true);
    rc |= set_mount(&ctx->md_drives[7], "S:", sandbox_base, "/mnt/vendor/nvcfg", "nvcfg", false);
    rc |= set_mount(&ctx->md_drives[8], "R:", sandbox_base, "/vendor/etc/md", "vendor_etc_md", true);
    rc |= set_mount(&ctx->md_drives[9], "Q:", sandbox_base, "/data/vendor/etc/md", "data_etc_md", false);
    ctx->md_drive_count = RFS_MD_DRIVE_COUNT;

    /* 7 OS4.0.5.0 mtk_remotefsd virtual mounts (verified in mtk_remotefsd rodata) */
    rc |= set_mount(&ctx->sap_mounts[0], "/aee", sandbox_base, "/data/vendor/thinmd/aee_exp", "sap_aee", false);
    rc |= set_mount(&ctx->sap_mounts[1], "/netlog", sandbox_base, "/data/vendor/netlog", "sap_netlog", false);
    rc |= set_mount(&ctx->sap_mounts[2], "/gnss", sandbox_base, "/data/vendor/gnss", "sap_gnss", false);
    rc |= set_mount(&ctx->sap_mounts[3], "/gnss_log", sandbox_base, "/data/vendor/connsyslog/gps", "sap_gnss_log", false);
    rc |= set_mount(&ctx->sap_mounts[4], "/lbs", sandbox_base, "/data/vendor/agps_supl", "sap_lbs", false);
    rc |= set_mount(&ctx->sap_mounts[5], "/sap_config", sandbox_base, "/data/vendor/sap_config", "sap_config", false);
    rc |= set_mount(&ctx->sap_mounts[6], "/connsyslog_fw", sandbox_base, "/data/vendor/connsyslog/fw", "sap_fwlog", false);
    ctx->sap_mount_count = RFS_SAP_MOUNT_COUNT;

    for (size_t i = 0u; i < RFS_MAX_OPEN_HANDLES; i++) {
        ctx->handles[i].fd = -1;
    }
    if (rc != 0) {
        rfs_ctx_destroy(ctx);
        return -ENAMETOOLONG;
    }
    return 0;
}

static void close_domain_handles_locked(rfs_context_t *ctx, rfs_domain_t domain)
{
    for (size_t i = 0u; i < RFS_MAX_OPEN_HANDLES; i++) {
        if (ctx->handles[i].in_use && ctx->handles[i].domain == (uint8_t)domain) {
            if (ctx->handles[i].fd >= 0) {
                close(ctx->handles[i].fd);
            }
            ctx->handles[i].fd = -1;
            ctx->handles[i].in_use = false;
            ctx->handles[i].domain = (uint8_t)RFS_DOMAIN_NONE;
            ctx->handles[i].handle_id = 0u;
        }
    }
}

void rfs_md_on_link_down(rfs_context_t *ctx)
{
    if (!ctx || !ctx->initialized) {
        return;
    }
    pthread_mutex_lock(&ctx->lock);
    ctx->rx_accum_len = 0u;
    ctx->rx_accum_op = 0u;
    ctx->rx_expected_seq = 0u;
    ctx->rx_in_progress = false;
    close_domain_handles_locked(ctx, RFS_DOMAIN_MD);
    pthread_mutex_unlock(&ctx->lock);
}

void rfs_sap_on_link_down(rfs_context_t *ctx)
{
    if (!ctx || !ctx->initialized) {
        return;
    }
    pthread_mutex_lock(&ctx->lock);
    close_domain_handles_locked(ctx, RFS_DOMAIN_SAP);
    pthread_mutex_unlock(&ctx->lock);
}

void rfs_ctx_destroy(rfs_context_t *ctx)
{
    if (!ctx || !ctx->initialized) {
        return;
    }
    for (size_t i = 0u; i < RFS_MAX_OPEN_HANDLES; i++) {
        if (ctx->handles[i].in_use && ctx->handles[i].fd >= 0) {
            close(ctx->handles[i].fd);
            ctx->handles[i].fd = -1;
            ctx->handles[i].in_use = false;
        }
    }
    (void)pthread_mutex_destroy(&ctx->lock);
    modem_secure_zero(ctx, sizeof(*ctx));
}

static int alloc_handle_locked(rfs_context_t *ctx, int fd, bool ro, rfs_domain_t domain,
                               uint32_t *out_id)
{
    for (size_t i = 0u; i < RFS_MAX_OPEN_HANDLES; i++) {
        if (!ctx->handles[i].in_use) {
            uint32_t hid = ctx->next_handle_id++;
            if (hid == 0u) {
                hid = ctx->next_handle_id++;
            }
            ctx->handles[i].in_use = true;
            ctx->handles[i].fd = fd;
            ctx->handles[i].read_only = ro;
            ctx->handles[i].domain = (uint8_t)domain;
            ctx->handles[i].handle_id = hid;
            *out_id = hid;
            return 0;
        }
    }
    return -EMFILE;
}

static void release_handle_locked(rfs_context_t *ctx, uint32_t hid, rfs_domain_t domain)
{
    for (size_t i = 0u; i < RFS_MAX_OPEN_HANDLES; i++) {
        if (ctx->handles[i].in_use && ctx->handles[i].handle_id == hid &&
            ctx->handles[i].domain == (uint8_t)domain) {
            if (ctx->handles[i].fd >= 0) {
                close(ctx->handles[i].fd);
            }
            ctx->handles[i].fd = -1;
            ctx->handles[i].in_use = false;
            ctx->handles[i].domain = (uint8_t)RFS_DOMAIN_NONE;
            ctx->handles[i].handle_id = 0u;
            return;
        }
    }
}

static rfs_handle_slot_t *find_handle_locked(rfs_context_t *ctx, uint32_t hid, rfs_domain_t domain)
{
    for (size_t i = 0u; i < RFS_MAX_OPEN_HANDLES; i++) {
        if (ctx->handles[i].in_use &&
            ctx->handles[i].handle_id == hid &&
            ctx->handles[i].domain == (uint8_t)domain) {
            return &ctx->handles[i];
        }
    }
    return NULL;
}

static int sanitize_open_flags(uint32_t wire_flags, bool ro_mount, bool *out_want_trunc)
{
    /* Wire flags: bit0=write, bit1=creat, bit2=trunc, bit3=append */
    if ((wire_flags & ~0x0Fu) != 0u) {
        return -EINVAL;
    }
    bool write_bit = (wire_flags & 0x01u) != 0u;
    bool mut_bits = (wire_flags & 0x0Eu) != 0u;
    if (ro_mount && (write_bit || mut_bits)) {
        return -EROFS;
    }
    /* Reject O_CREAT/O_TRUNC/O_APPEND without write permission (prevents O_RDONLY|O_TRUNC) */
    if (mut_bits && !write_bit) {
        return -EINVAL;
    }
    int f = O_CLOEXEC | O_NOFOLLOW | (write_bit ? O_RDWR : O_RDONLY);
    if ((wire_flags & 0x02u) != 0u) {
        f |= O_CREAT;
    }
    if ((wire_flags & 0x08u) != 0u) {
        f |= O_APPEND;
    }
    if (out_want_trunc) {
        *out_want_trunc = (wire_flags & 0x04u) != 0u;
    }
    return f;
}

static int openat_regular_jailed(int dirfd, const char *leaf, int oflags, bool want_trunc)
{
    /* O_NONBLOCK prevents blocking on FIFOs; O_TRUNC deferred until S_ISREG verified */
    int fd = openat(dirfd, leaf, (oflags & ~O_TRUNC) | O_NONBLOCK, 0640);
    if (fd < 0) {
        int err = errno;
        if (err == ELOOP) {
            return -EACCES;
        }
        return -err;
    }
    struct stat fst;
    if (fstat(fd, &fst) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    if (S_ISDIR(fst.st_mode)) {
        close(fd);
        return -EISDIR;
    }
    if (!S_ISREG(fst.st_mode)) {
        close(fd);
        return -EACCES;
    }
    if (want_trunc && ftruncate(fd, 0) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    return fd;
}

static ssize_t pread_retry(int fd, void *buf, size_t count, off_t off)
{
    for (;;) {
        ssize_t n = pread(fd, buf, count, off);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return n;
    }
}

static ssize_t pwrite_retry(int fd, const void *buf, size_t count, off_t off)
{
    for (;;) {
        ssize_t n = pwrite(fd, buf, count, off);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return n;
    }
}

int rfs_md_feed_chunk(rfs_context_t *ctx, const uint8_t *pkt, size_t pkt_len,
                      uint32_t *out_op, uint8_t *out_payload, size_t out_cap,
                      size_t *out_payload_len)
{
    rfs_md_hdr_t h;
    int rc;

    if (!ctx || !ctx->initialized || !pkt || !out_op || !out_payload || !out_payload_len) {
        return -EINVAL;
    }
    rc = rfs_md_decode_hdr(pkt, pkt_len, &h);
    if (rc != 0) {
        return rc;
    }
    if (rfs_md_unpack_channel(h.channel_seq) != CCCI_MD_RFS_RX) {
        return -EBADMSG;
    }

    size_t chunk_len = (size_t)h.packet_len - RFS_MD_HDR_SIZE;
    bool cont = (h.data0 & RFS_MD_CONT_FLAG) != 0u;
    uint16_t seq = rfs_md_unpack_seq(h.channel_seq);

    pthread_mutex_lock(&ctx->lock);
    if (!ctx->rx_in_progress) {
        ctx->rx_accum_len = 0u;
        ctx->rx_accum_op = h.op_id;
        ctx->rx_expected_seq = rfs_md_next_seq(seq);
        ctx->rx_in_progress = true;
    } else if (ctx->rx_accum_op != h.op_id || seq != ctx->rx_expected_seq) {
        ctx->rx_accum_len = 0u;
        ctx->rx_in_progress = false;
        pthread_mutex_unlock(&ctx->lock);
        return -EPROTO;
    } else {
        ctx->rx_expected_seq = rfs_md_next_seq(seq);
    }

    if (chunk_len > sizeof(ctx->rx_accum) - ctx->rx_accum_len) {
        ctx->rx_accum_len = 0u;
        ctx->rx_in_progress = false;
        pthread_mutex_unlock(&ctx->lock);
        return -EMSGSIZE;
    }
    if (chunk_len > 0u) {
        memcpy(ctx->rx_accum + ctx->rx_accum_len, pkt + RFS_MD_HDR_SIZE, chunk_len);
        ctx->rx_accum_len += chunk_len;
    }
    if (cont) {
        pthread_mutex_unlock(&ctx->lock);
        return 1; /* wait for remaining chunks */
    }

    size_t total = ctx->rx_accum_len;
    uint32_t op = ctx->rx_accum_op;
    ctx->rx_accum_len = 0u;
    ctx->rx_in_progress = false;
    if (total > out_cap) {
        pthread_mutex_unlock(&ctx->lock);
        return -ENOSPC;
    }
    if (total > 0u) {
        memcpy(out_payload, ctx->rx_accum, total);
    }
    *out_op = op;
    *out_payload_len = total;
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int rfs_md_handle_request(rfs_context_t *ctx, uint32_t op_id,
                          const uint8_t *req_body, size_t req_len,
                          uint8_t *rsp_body, size_t rsp_cap, size_t *out_rsp_len)
{
    int32_t status = 0;
    size_t rlen = 4u;

    if (!ctx || !ctx->initialized || !rsp_body || rsp_cap < 16u || !out_rsp_len) {
        return -EINVAL;
    }
    if (req_len > 0u && !req_body) {
        return -EINVAL;
    }

    pthread_mutex_lock(&ctx->lock);
    switch (op_id) {
    case RFS_MD_OP_OPEN: {
        if (req_len < 6u) {
            status = -EBADMSG;
            break;
        }
        uint32_t wflags = modem_get_le32(req_body + 0u);
        uint16_t plen = modem_get_le16(req_body + 4u);
        if ((size_t)plen != req_len - 6u) {
            status = -EBADMSG;
            break;
        }
        const rfs_mount_entry_t *ent = NULL;
        char rel[MODEM_MAX_PATH_LEN];
        int prc = parse_md_mount_and_rel(ctx, (const char *)(req_body + 6u), (size_t)plen,
                                         &ent, rel, sizeof(rel));
        if (prc != 0) {
            if (prc == -EACCES) {
                ctx->traversal_blocked++;
            }
            status = prc;
            break;
        }
        bool want_trunc = false;
        int oflags = sanitize_open_flags(wflags, ent->read_only, &want_trunc);
        if (oflags < 0) {
            status = oflags;
            break;
        }
        int dirfd = -1;
        char leaf[256];
        bool is_root = false;
        bool trailing_slash = false;
        prc = rfs_open_jailed_parent(ent->host_root, rel, &dirfd, leaf, &is_root, &trailing_slash);
        if (prc != 0) {
            if (prc == -EACCES) {
                ctx->traversal_blocked++;
            }
            status = prc;
            break;
        }
        if (is_root || trailing_slash) {
            close(dirfd);
            status = -EISDIR;
            break;
        }
        int fd = openat_regular_jailed(dirfd, leaf, oflags, want_trunc);
        close(dirfd);
        if (fd < 0) {
            if (fd == -EACCES) {
                ctx->traversal_blocked++;
            }
            status = fd;
            break;
        }
        uint32_t hid = 0u;
        int hrc = alloc_handle_locked(ctx, fd, ent->read_only || ((wflags & 0x01u) == 0u),
                                      RFS_DOMAIN_MD, &hid);
        if (hrc != 0) {
            close(fd);
            status = hrc;
            break;
        }
        modem_put_le32(rsp_body + 4u, hid);
        rlen = 8u;
        break;
    }
    case RFS_MD_OP_CLOSE: {
        if (req_len != 4u) {
            status = -EBADMSG;
            break;
        }
        uint32_t hid = modem_get_le32(req_body);
        rfs_handle_slot_t *sl = find_handle_locked(ctx, hid, RFS_DOMAIN_MD);
        if (!sl) {
            status = -EBADF;
            break;
        }
        release_handle_locked(ctx, hid, RFS_DOMAIN_MD);
        break;
    }
    case RFS_MD_OP_READ: {
        if (req_len != 12u) {
            status = -EBADMSG;
            break;
        }
        uint32_t hid = modem_get_le32(req_body + 0u);
        uint32_t off = modem_get_le32(req_body + 4u);
        uint32_t want = modem_get_le32(req_body + 8u);
        rfs_handle_slot_t *sl = find_handle_locked(ctx, hid, RFS_DOMAIN_MD);
        if (!sl) {
            status = -EBADF;
            break;
        }
        if ((size_t)want > rsp_cap - 8u) {
            want = (uint32_t)(rsp_cap - 8u);
        }
        ssize_t n = pread_retry(sl->fd, rsp_body + 8u, (size_t)want, (off_t)off);
        if (n < 0) {
            status = -errno;
            break;
        }
        modem_put_le32(rsp_body + 4u, (uint32_t)n);
        rlen = 8u + (size_t)n;
        break;
    }
    case RFS_MD_OP_WRITE: {
        if (req_len < 12u) {
            status = -EBADMSG;
            break;
        }
        uint32_t hid = modem_get_le32(req_body + 0u);
        uint32_t off = modem_get_le32(req_body + 4u);
        uint32_t wlen = modem_get_le32(req_body + 8u);
        if ((size_t)wlen != req_len - 12u) {
            status = -EBADMSG;
            break;
        }
        rfs_handle_slot_t *sl = find_handle_locked(ctx, hid, RFS_DOMAIN_MD);
        if (!sl) {
            status = -EBADF;
            break;
        }
        if (sl->read_only) {
            status = -EROFS;
            break;
        }
        ssize_t n = pwrite_retry(sl->fd, req_body + 12u, (size_t)wlen, (off_t)off);
        if (n < 0) {
            status = -errno;
            break;
        }
        modem_put_le32(rsp_body + 4u, (uint32_t)n);
        rlen = 8u;
        break;
    }
    case RFS_MD_OP_SEEK: {
        if (req_len != 12u) {
            status = -EBADMSG;
            break;
        }
        uint32_t hid = modem_get_le32(req_body + 0u);
        int32_t off = (int32_t)modem_get_le32(req_body + 4u);
        uint32_t w = modem_get_le32(req_body + 8u);
        int whence;
        if (w == 0u) {
            whence = SEEK_SET;
        } else if (w == 1u) {
            whence = SEEK_CUR;
        } else if (w == 2u) {
            whence = SEEK_END;
        } else {
            status = -EINVAL;
            break;
        }
        rfs_handle_slot_t *sl = find_handle_locked(ctx, hid, RFS_DOMAIN_MD);
        if (!sl) {
            status = -EBADF;
            break;
        }
        off_t pos = lseek(sl->fd, (off_t)off, whence);
        if (pos < 0) {
            status = -errno;
            break;
        }
        if ((uint64_t)pos > UINT32_MAX) {
            status = -EOVERFLOW;
            break;
        }
        modem_put_le32(rsp_body + 4u, (uint32_t)pos);
        rlen = 8u;
        break;
    }
    case RFS_MD_OP_STAT:
    case RFS_MD_OP_GET_SIZE: {
        if (req_len < 2u) {
            status = -EBADMSG;
            break;
        }
        uint16_t plen = modem_get_le16(req_body);
        if ((size_t)plen != req_len - 2u) {
            status = -EBADMSG;
            break;
        }
        const rfs_mount_entry_t *ent = NULL;
        char rel[MODEM_MAX_PATH_LEN];
        int prc = parse_md_mount_and_rel(ctx, (const char *)(req_body + 2u), (size_t)plen,
                                         &ent, rel, sizeof(rel));
        if (prc == 0) {
            int dirfd = -1;
            char leaf[256];
            bool is_root = false;
            bool trailing_slash = false;
            prc = rfs_open_jailed_parent(ent->host_root, rel, &dirfd, leaf, &is_root, &trailing_slash);
            if (prc == 0) {
                struct stat st;
                int sret = is_root ? fstat(dirfd, &st)
                                   : fstatat(dirfd, leaf, &st, AT_SYMLINK_NOFOLLOW);
                int serr = errno;
                close(dirfd);
                if (sret != 0) {
                    status = -serr;
                    break;
                }
                if (S_ISLNK(st.st_mode)) {
                    ctx->traversal_blocked++;
                    status = -EACCES;
                    break;
                }
                if (!is_root && trailing_slash && !S_ISDIR(st.st_mode)) {
                    status = -ENOTDIR;
                    break;
                }
                uint32_t fsz = (st.st_size < 0 || (uint64_t)st.st_size > UINT32_MAX)
                             ? UINT32_MAX : (uint32_t)st.st_size;
                modem_put_le32(rsp_body + 4u, fsz);
                modem_put_le32(rsp_body + 8u, (uint32_t)st.st_mode);
                rlen = 12u;
                break;
            }
        }
        if (prc == -EACCES) {
            ctx->traversal_blocked++;
        }
        status = prc;
        break;
    }
    case RFS_MD_OP_MKDIR:
    case RFS_MD_OP_UNLINK: {
        if (req_len < 2u) {
            status = -EBADMSG;
            break;
        }
        uint16_t plen = modem_get_le16(req_body);
        if ((size_t)plen != req_len - 2u) {
            status = -EBADMSG;
            break;
        }
        const rfs_mount_entry_t *ent = NULL;
        char rel[MODEM_MAX_PATH_LEN];
        int prc = parse_md_mount_and_rel(ctx, (const char *)(req_body + 2u), (size_t)plen,
                                         &ent, rel, sizeof(rel));
        if (prc != 0) {
            if (prc == -EACCES) {
                ctx->traversal_blocked++;
            }
            status = prc;
            break;
        }
        if (ent->read_only) {
            status = -EROFS;
            break;
        }
        int dirfd = -1;
        char leaf[256];
        bool is_root = false;
        bool trailing_slash = false;
        prc = rfs_open_jailed_parent(ent->host_root, rel, &dirfd, leaf, &is_root, &trailing_slash);
        if (prc != 0) {
            if (prc == -EACCES) {
                ctx->traversal_blocked++;
            }
            status = prc;
            break;
        }
        if (is_root) {
            close(dirfd);
            ctx->traversal_blocked++;
            status = -EACCES;
            break;
        }
        if (op_id == RFS_MD_OP_MKDIR) {
            if (mkdirat(dirfd, leaf, 0750) != 0) {
                status = -errno;
            }
        } else if (trailing_slash) {
            status = -ENOTDIR;
        } else {
            struct stat st;
            if (fstatat(dirfd, leaf, &st, AT_SYMLINK_NOFOLLOW) != 0) {
                status = -errno;
            } else if (S_ISLNK(st.st_mode)) {
                ctx->traversal_blocked++;
                status = -EACCES;
            } else if (unlinkat(dirfd, leaf, 0) != 0) {
                status = -errno;
            }
        }
        close(dirfd);
        break;
    }
    case RFS_MD_OP_CHMOD:
        /* Strict zero-chmod security policy */
        ctx->chmod_blocked++;
        status = -EPERM;
        break;
    default:
        status = -ENOSYS;
        break;
    }

    if (status == 0) {
        ctx->ops_ok++;
    } else {
        ctx->ops_err++;
    }
    pthread_mutex_unlock(&ctx->lock);

    modem_put_le32(rsp_body + 0u, (uint32_t)status);
    *out_rsp_len = rlen;
    return 0;
}

int rfs_sap_handle_frame(rfs_context_t *ctx, const uint8_t *req, size_t req_len,
                         uint8_t *rsp, size_t rsp_cap, size_t *out_rsp_len)
{
    rfs_sap_decoded_t dec;
    rfs_sap_builder_t b;
    int rc;
    int32_t status = 0;

    if (!ctx || !ctx->initialized || !req || !rsp || !out_rsp_len) {
        return -EINVAL;
    }
    /* Minimum response capacity: 12B SAP header + 12B STATUS TLV */
    if (rsp_cap < RFS_SAP_HDR_SIZE + RFS_SAP_TLV_HDR_SIZE + 4u) {
        return -ENOSPC;
    }
    rc = rfs_sap_decode(req, req_len, &dec, 0u);
    if (rc != 0) {
        return rc;
    }
    rc = rfs_sap_builder_init(&b, rsp, rsp_cap, dec.hdr.opcode);
    if (rc != 0) {
        return rc;
    }

    pthread_mutex_lock(&ctx->lock);
    switch (dec.hdr.opcode) {
    case RFS_SAP_OP_GETATTR: {
        const rfs_sap_tlv_view_t *tp = rfs_sap_find(&dec, RFS_SAP_ID_PATH);
        if (!tp) {
            status = -EINVAL;
            break;
        }
        const rfs_mount_entry_t *ent = NULL;
        char rel[MODEM_MAX_PATH_LEN];
        int prc = parse_sap_mount_and_rel(ctx, (const char *)tp->val, (size_t)tp->len,
                                          &ent, rel, sizeof(rel));
        if (prc != 0) {
            if (prc == -EACCES) {
                ctx->traversal_blocked++;
            }
            status = prc;
            break;
        }
        int dirfd = -1;
        char leaf[256];
        bool is_root = false;
        bool trailing_slash = false;
        prc = rfs_open_jailed_parent(ent->host_root, rel, &dirfd, leaf, &is_root, &trailing_slash);
        if (prc != 0) {
            if (prc == -EACCES) {
                ctx->traversal_blocked++;
            }
            status = prc;
            break;
        }
        struct stat st;
        int sret = is_root ? fstat(dirfd, &st)
                           : fstatat(dirfd, leaf, &st, AT_SYMLINK_NOFOLLOW);
        int serr = errno;
        close(dirfd);
        if (sret != 0) {
            status = -serr;
            break;
        }
        if (S_ISLNK(st.st_mode)) {
            ctx->traversal_blocked++;
            status = -EACCES;
            break;
        }
        if (!is_root && trailing_slash && !S_ISDIR(st.st_mode)) {
            status = -ENOTDIR;
            break;
        }
        uint32_t fsz = (st.st_size < 0 || (uint64_t)st.st_size > UINT32_MAX)
                     ? UINT32_MAX : (uint32_t)st.st_size;
        rc = rfs_sap_builder_add_i32(&b, RFS_SAP_ID_STATUS, 0);
        if (rc == 0) {
            rc = rfs_sap_builder_add_u32(&b, RFS_SAP_ID_SIZE, fsz);
        }
        if (rc != 0) {
            ctx->ops_err++;
            pthread_mutex_unlock(&ctx->lock);
            return rc;
        }
        ctx->ops_ok++;
        pthread_mutex_unlock(&ctx->lock);
        return rfs_sap_builder_finish(&b, out_rsp_len);
    }
    case RFS_SAP_OP_OPEN:
    case RFS_SAP_OP_CREATE: {
        const rfs_sap_tlv_view_t *tp = rfs_sap_find(&dec, RFS_SAP_ID_PATH);
        const rfs_sap_tlv_view_t *tf = rfs_sap_find(&dec, RFS_SAP_ID_FLAGS);
        if (!tp) {
            status = -EINVAL;
            break;
        }
        /* Require room for STATUS (12B) + FD (12B) before opening/creating file */
        if (rsp_cap < RFS_SAP_HDR_SIZE + 2u * (RFS_SAP_TLV_HDR_SIZE + 4u)) {
            ctx->ops_err++;
            pthread_mutex_unlock(&ctx->lock);
            return -ENOSPC;
        }
        uint32_t wf = (tf && tf->len == 4u) ? modem_get_le32(tf->val) : 0u;
        if (dec.hdr.opcode == RFS_SAP_OP_CREATE) {
            wf |= 0x03u; /* write + creat */
        }
        const rfs_mount_entry_t *ent = NULL;
        char rel[MODEM_MAX_PATH_LEN];
        int prc = parse_sap_mount_and_rel(ctx, (const char *)tp->val, (size_t)tp->len,
                                          &ent, rel, sizeof(rel));
        if (prc != 0) {
            if (prc == -EACCES) {
                ctx->traversal_blocked++;
            }
            status = prc;
            break;
        }
        bool want_trunc = false;
        int oflags = sanitize_open_flags(wf, ent->read_only, &want_trunc);
        if (oflags < 0) {
            status = oflags;
            break;
        }
        int dirfd = -1;
        char leaf[256];
        bool is_root = false;
        bool trailing_slash = false;
        prc = rfs_open_jailed_parent(ent->host_root, rel, &dirfd, leaf, &is_root, &trailing_slash);
        if (prc != 0) {
            if (prc == -EACCES) {
                ctx->traversal_blocked++;
            }
            status = prc;
            break;
        }
        if (is_root || trailing_slash) {
            close(dirfd);
            status = -EISDIR;
            break;
        }
        int fd = openat_regular_jailed(dirfd, leaf, oflags, want_trunc);
        close(dirfd);
        if (fd < 0) {
            if (fd == -EACCES) {
                ctx->traversal_blocked++;
            }
            status = fd;
            break;
        }
        uint32_t hid = 0u;
        int hrc = alloc_handle_locked(ctx, fd, ent->read_only || ((wf & 0x01u) == 0u),
                                      RFS_DOMAIN_SAP, &hid);
        if (hrc != 0) {
            close(fd);
            status = hrc;
            break;
        }
        rc = rfs_sap_builder_add_i32(&b, RFS_SAP_ID_STATUS, 0);
        if (rc == 0) {
            rc = rfs_sap_builder_add_u32(&b, RFS_SAP_ID_FD, hid);
        }
        if (rc != 0) {
            release_handle_locked(ctx, hid, RFS_DOMAIN_SAP);
            ctx->ops_err++;
            pthread_mutex_unlock(&ctx->lock);
            return rc;
        }
        ctx->ops_ok++;
        pthread_mutex_unlock(&ctx->lock);
        return rfs_sap_builder_finish(&b, out_rsp_len);
    }
    case RFS_SAP_OP_READ: {
        const rfs_sap_tlv_view_t *tfd = rfs_sap_find(&dec, RFS_SAP_ID_FD);
        const rfs_sap_tlv_view_t *toff = rfs_sap_find(&dec, RFS_SAP_ID_OFFSET);
        const rfs_sap_tlv_view_t *tsz = rfs_sap_find(&dec, RFS_SAP_ID_SIZE);
        if (!tfd || tfd->len != 4u || !tsz || tsz->len != 4u) {
            status = -EINVAL;
            break;
        }
        size_t hdr_overhead = RFS_SAP_HDR_SIZE + (RFS_SAP_TLV_HDR_SIZE + 4u) + RFS_SAP_TLV_HDR_SIZE;
        if (rsp_cap < hdr_overhead) {
            ctx->ops_err++;
            pthread_mutex_unlock(&ctx->lock);
            return -ENOSPC;
        }
        uint32_t hid = modem_get_le32(tfd->val);
        uint32_t off = (toff && toff->len == 4u) ? modem_get_le32(toff->val) : 0u;
        uint32_t sz = modem_get_le32(tsz->val);
        size_t max_data = rsp_cap - hdr_overhead;
        if (max_data > 8192u) {
            max_data = 8192u;
        }
        if ((size_t)sz > max_data) {
            sz = (uint32_t)max_data;
        }
        rfs_handle_slot_t *sl = find_handle_locked(ctx, hid, RFS_DOMAIN_SAP);
        if (!sl) {
            status = -EBADF;
            break;
        }
        uint8_t *tmp = (uint8_t *)malloc(sz > 0u ? (size_t)sz : 1u);
        if (!tmp) {
            status = -ENOMEM;
            break;
        }
        ssize_t n = pread_retry(sl->fd, tmp, (size_t)sz, (off_t)off);
        if (n < 0) {
            status = -errno;
            free(tmp);
            break;
        }
        rc = rfs_sap_builder_add_i32(&b, RFS_SAP_ID_STATUS, 0);
        if (rc == 0) {
            rc = rfs_sap_builder_add(&b, RFS_SAP_ID_DATA, RFS_SAP_TYPE_BYTES, tmp, (uint32_t)n);
        }
        free(tmp);
        if (rc != 0) {
            ctx->ops_err++;
            pthread_mutex_unlock(&ctx->lock);
            return rc;
        }
        ctx->ops_ok++;
        pthread_mutex_unlock(&ctx->lock);
        return rfs_sap_builder_finish(&b, out_rsp_len);
    }
    case RFS_SAP_OP_WRITE: {
        const rfs_sap_tlv_view_t *tfd = rfs_sap_find(&dec, RFS_SAP_ID_FD);
        const rfs_sap_tlv_view_t *toff = rfs_sap_find(&dec, RFS_SAP_ID_OFFSET);
        const rfs_sap_tlv_view_t *td = rfs_sap_find(&dec, RFS_SAP_ID_DATA);
        if (!tfd || tfd->len != 4u || !td) {
            status = -EINVAL;
            break;
        }
        if (rsp_cap < RFS_SAP_HDR_SIZE + 2u * (RFS_SAP_TLV_HDR_SIZE + 4u)) {
            ctx->ops_err++;
            pthread_mutex_unlock(&ctx->lock);
            return -ENOSPC;
        }
        uint32_t hid = modem_get_le32(tfd->val);
        uint32_t off = (toff && toff->len == 4u) ? modem_get_le32(toff->val) : 0u;
        rfs_handle_slot_t *sl = find_handle_locked(ctx, hid, RFS_DOMAIN_SAP);
        if (!sl) {
            status = -EBADF;
            break;
        }
        if (sl->read_only) {
            status = -EROFS;
            break;
        }
        ssize_t n = pwrite_retry(sl->fd, td->val, (size_t)td->len, (off_t)off);
        if (n < 0) {
            status = -errno;
            break;
        }
        rc = rfs_sap_builder_add_i32(&b, RFS_SAP_ID_STATUS, 0);
        if (rc == 0) {
            rc = rfs_sap_builder_add_u32(&b, RFS_SAP_ID_SIZE, (uint32_t)n);
        }
        if (rc != 0) {
            ctx->ops_err++;
            pthread_mutex_unlock(&ctx->lock);
            return rc;
        }
        ctx->ops_ok++;
        pthread_mutex_unlock(&ctx->lock);
        return rfs_sap_builder_finish(&b, out_rsp_len);
    }
    case RFS_SAP_OP_RELEASE: {
        const rfs_sap_tlv_view_t *tfd = rfs_sap_find(&dec, RFS_SAP_ID_FD);
        if (!tfd || tfd->len != 4u) {
            status = -EINVAL;
            break;
        }
        uint32_t hid = modem_get_le32(tfd->val);
        if (!find_handle_locked(ctx, hid, RFS_DOMAIN_SAP)) {
            status = -EBADF;
            break;
        }
        release_handle_locked(ctx, hid, RFS_DOMAIN_SAP);
        break;
    }
    case RFS_SAP_OP_FSYNC: {
        const rfs_sap_tlv_view_t *tfd = rfs_sap_find(&dec, RFS_SAP_ID_FD);
        if (!tfd || tfd->len != 4u) {
            status = -EINVAL;
            break;
        }
        rfs_handle_slot_t *sl = find_handle_locked(ctx, modem_get_le32(tfd->val), RFS_DOMAIN_SAP);
        if (!sl) {
            status = -EBADF;
            break;
        }
        if (fsync(sl->fd) != 0) {
            status = -errno;
        }
        break;
    }
    case RFS_SAP_OP_MKDIR:
    case RFS_SAP_OP_UNLINK: {
        const rfs_sap_tlv_view_t *tp = rfs_sap_find(&dec, RFS_SAP_ID_PATH);
        if (!tp) {
            status = -EINVAL;
            break;
        }
        bool is_mk = (dec.hdr.opcode == RFS_SAP_OP_MKDIR);
        const rfs_mount_entry_t *ent = NULL;
        char rel[MODEM_MAX_PATH_LEN];
        int prc = parse_sap_mount_and_rel(ctx, (const char *)tp->val, (size_t)tp->len,
                                          &ent, rel, sizeof(rel));
        if (prc != 0) {
            if (prc == -EACCES) {
                ctx->traversal_blocked++;
            }
            status = prc;
            break;
        }
        if (ent->read_only) {
            status = -EROFS;
            break;
        }
        int dirfd = -1;
        char leaf[256];
        bool is_root = false;
        bool trailing_slash = false;
        prc = rfs_open_jailed_parent(ent->host_root, rel, &dirfd, leaf, &is_root, &trailing_slash);
        if (prc != 0) {
            if (prc == -EACCES) {
                ctx->traversal_blocked++;
            }
            status = prc;
            break;
        }
        if (is_root) {
            close(dirfd);
            ctx->traversal_blocked++;
            status = -EACCES;
            break;
        }
        if (is_mk) {
            if (mkdirat(dirfd, leaf, 0750) != 0) {
                status = -errno;
            }
        } else if (trailing_slash) {
            status = -ENOTDIR;
        } else {
            struct stat st;
            if (fstatat(dirfd, leaf, &st, AT_SYMLINK_NOFOLLOW) != 0) {
                status = -errno;
            } else if (S_ISLNK(st.st_mode)) {
                ctx->traversal_blocked++;
                status = -EACCES;
            } else if (unlinkat(dirfd, leaf, 0) != 0) {
                status = -errno;
            }
        }
        close(dirfd);
        break;
    }
    case RFS_SAP_OP_CHMOD:
        ctx->chmod_blocked++;
        status = -EPERM;
        break;
    default:
        status = -ENOSYS;
        break;
    }

    if (status == 0) {
        ctx->ops_ok++;
    } else {
        ctx->ops_err++;
    }
    pthread_mutex_unlock(&ctx->lock);

    rc = rfs_sap_builder_add_i32(&b, RFS_SAP_ID_STATUS, status);
    if (rc != 0) {
        return rc;
    }
    return rfs_sap_builder_finish(&b, out_rsp_len);
}

void thinmd_fill_default_manifest(thinmd_fw_item_t items[THINMD_FW_STAGE_COUNT],
                                  const char *fw_root, const char *preload_path)
{
    const char *root = (fw_root && fw_root[0] != '\0') ? fw_root : "/mnt/vendor/firmware";
    const char *pl = (preload_path && preload_path[0] != '\0')
                   ? preload_path : "/data/vendor/md_rfs/nv_preload.fw";

    memset(items, 0, sizeof(thinmd_fw_item_t) * THINMD_FW_STAGE_COUNT);

    items[0].stage_id = 0u;
    items[0].is_brom = true;
    items[0].optional = false;
    items[0].name = "preloader.bin";
    (void)snprintf(items[0].path, sizeof(items[0].path), "%s/sap/preloader.bin", root);

    items[1].stage_id = 1u;
    items[1].is_brom = false;
    items[1].optional = true;
    items[1].name = "efuse.img";
    (void)snprintf(items[1].path, sizeof(items[1].path), "%s/sap/efuse.img", root);

    items[2].stage_id = 2u;
    items[2].is_brom = false;
    items[2].optional = false;
    items[2].name = "boot-bundle.img";
    (void)snprintf(items[2].path, sizeof(items[2].path), "%s/sap/boot-bundle.img", root);

    items[3].stage_id = 3u;
    items[3].is_brom = false;
    items[3].optional = false;
    items[3].name = "sys-bundle.img";
    (void)snprintf(items[3].path, sizeof(items[3].path), "%s/sap/sys-bundle.img", root);

    items[4].stage_id = 4u;
    items[4].is_brom = false;
    items[4].optional = false;
    items[4].name = "modem-bundle.img";
    (void)snprintf(items[4].path, sizeof(items[4].path), "%s/md/modem-bundle.img", root);

    items[5].stage_id = 5u;
    items[5].is_brom = false;
    items[5].optional = true;
    items[5].name = "nv_preload.fw";
    (void)modem_copy_str(items[5].path, sizeof(items[5].path), pl);
}

void thinmd_encode_dl_hdr(uint8_t out[16], const thinmd_dl_hdr_t *h)
{
    modem_put_le32(out + 0x00u, h->magic);
    modem_put_le16(out + 0x04u, h->cmd);
    modem_put_le16(out + 0x06u, h->stage_id);
    modem_put_le32(out + 0x08u, h->total_size);
    modem_put_le32(out + 0x0Cu, h->chunk_len);
}

int thinmd_decode_dl_hdr(const uint8_t *buf, size_t len, thinmd_dl_hdr_t *out_h)
{
    if (!buf || !out_h || len < 16u) {
        return -EBADMSG;
    }
    out_h->magic = modem_get_le32(buf + 0x00u);
    out_h->cmd = modem_get_le16(buf + 0x04u);
    out_h->stage_id = modem_get_le16(buf + 0x06u);
    out_h->total_size = modem_get_le32(buf + 0x08u);
    out_h->chunk_len = modem_get_le32(buf + 0x0Cu);
    if (out_h->magic != THINMD_BROM_MAGIC && out_h->magic != THINMD_FWDL_MAGIC) {
        return -EBADMSG;
    }
    if ((size_t)out_h->chunk_len != len - 16u) {
        return -EBADMSG;
    }
    return 0;
}

int thinmd_decode_dl_ack(const uint8_t *buf, size_t len, thinmd_dl_ack_t *out_ack)
{
    if (!buf || !out_ack || len != 8u) {
        return -EBADMSG;
    }
    out_ack->status = modem_get_le16(buf + 0x00u);
    out_ack->cmd_echo = modem_get_le16(buf + 0x02u);
    out_ack->rx_bytes = modem_get_le32(buf + 0x04u);
    return 0;
}
