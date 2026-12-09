/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * openthinmdd_main.c - Standalone GPL-2.0-only MTK T800 OpenThinMD + OpenRFS
 * daemon managing BROM/FWDownload firmware loading plus /dev/wwanD0MDRFS and
 * /dev/wwanD0SAPRFS sandboxed Remote FS servers.
 *
 * Steady state blocks in poll(-1) with zero periodic polling wakeups.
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
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_IPC_CLIENTS 8u

typedef struct {
    enum thinmd_boot_state boot_state;
    uint32_t stages_loaded;
    uint64_t fw_bytes_sent;
    uint64_t poll_wakeups;
    uint64_t mdrfs_rx_pkts;
    uint64_t mdrfs_tx_pkts;
    uint64_t saprfs_rx_pkts;
    uint64_t saprfs_tx_pkts;
    uint64_t bad_pkts;
    uint64_t pwr_resets;
} thinmd_stats_t;

static int wait_dl_ack(modem_endpoint_t *ep, uint16_t expected_cmd,
                       uint32_t expected_rx_bytes, int timeout_ms)
{
    uint8_t abuf[32];
    uint64_t deadline = modem_now_monotonic_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 1);

    for (;;) {
        uint64_t now = modem_now_monotonic_ms();
        if (now >= deadline) {
            return -ETIMEDOUT;
        }
        uint64_t rem = deadline - now;
        struct pollfd pfd;
        pfd.fd = ep->rx_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int pr = poll(&pfd, 1u, (rem > (uint64_t)INT32_MAX) ? INT32_MAX : (int)rem);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (pr == 0) {
            return -ETIMEDOUT;
        }
        ssize_t r = modem_ep_recv_msg(ep, abuf, sizeof(abuf));
        if (r == -EAGAIN) {
            if ((pfd.revents & (POLLHUP | POLLERR)) != 0) {
                return -ECONNRESET;
            }
            continue;
        }
        if (r <= 0) {
            return (r == 0) ? -ECONNRESET : (int)r;
        }
        thinmd_dl_ack_t ack;
        if (thinmd_decode_dl_ack(abuf, (size_t)r, &ack) != 0) {
            return -EBADMSG;
        }
        if (ack.cmd_echo != expected_cmd || ack.status != THINMD_BROM_STATUS_OK ||
            ack.rx_bytes != expected_rx_bytes) {
            return -EIO;
        }
        return 0;
    }
}

static int stream_one_firmware(modem_endpoint_t *ep, const thinmd_fw_item_t *item,
                               uint8_t *pkt_buf, uint64_t *bytes_acc)
{
    struct stat st;
    int fd;
    uint32_t magic = item->is_brom ? THINMD_BROM_MAGIC : THINMD_FWDL_MAGIC;

    /* Segmented O_PATH parent walk + O_NOFOLLOW|O_NONBLOCK + fstat(S_ISREG) */
    {
        char base[256];
        int dirfd = -1;
        int prc = modem_open_parent_dir_nofollow(item->path, &dirfd, base, sizeof(base));
        if (prc != 0) {
            if (prc == -ENOENT && item->optional) {
                return 1;
            }
            return (prc == -ELOOP) ? -EACCES : prc;
        }
        fd = openat(dirfd, base, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        int oerr = errno;
        close(dirfd);
        if (fd < 0) {
            if (oerr == ENOENT && item->optional) {
                return 1;
            }
            if (oerr == ELOOP) {
                return -EACCES;
            }
            return -oerr;
        }
    }
    if (fstat(fd, &st) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EACCES;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > UINT32_MAX) {
        close(fd);
        return -EFBIG;
    }
    uint32_t total_sz = (uint32_t)st.st_size;

    /* Validate nv_preload.fw header & checksum before sending (reject 0-byte file too) */
    if (item->stage_id == 5u) {
        if (total_sz < RFS_NV_PRELOAD_HDR_SIZE) {
            close(fd);
            return -EBADMSG;
        }
        if (total_sz > 16u * 1024u * 1024u) {
            close(fd);
            return -EFBIG;
        }
        uint8_t *pl_buf = (uint8_t *)malloc((size_t)total_sz);
        if (!pl_buf) {
            close(fd);
            return -ENOMEM;
        }
        ssize_t rr = modem_read_exact(fd, pl_buf, (size_t)total_sz);
        int vrc = (rr == (ssize_t)total_sz)
                ? rfs_validate_nv_preload(pl_buf, (size_t)total_sz, NULL)
                : -EIO;
        free(pl_buf);
        if (vrc != 0) {
            close(fd);
            return vrc;
        }
        if (lseek(fd, 0, SEEK_SET) != 0) {
            int err = -errno;
            close(fd);
            return err;
        }
    }

    thinmd_dl_hdr_t h;
    h.magic = magic;
    h.cmd = THINMD_DL_CMD_START;
    h.stage_id = item->stage_id;
    h.total_size = total_sz;
    h.chunk_len = 0u;
    thinmd_encode_dl_hdr(pkt_buf, &h);
    if (modem_ep_send_msg(ep, pkt_buf, 16u) < 0 ||
        wait_dl_ack(ep, THINMD_DL_CMD_START, 0u, 3000) != 0) {
        close(fd);
        return -EIO;
    }

    uint32_t sent = 0u;
    while (sent < total_sz) {
        uint32_t want = total_sz - sent;
        if (want > THINMD_DL_CHUNK_SIZE) {
            want = THINMD_DL_CHUNK_SIZE;
        }
        ssize_t rr = read(fd, pkt_buf + 16u, (size_t)want);
        if (rr < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = -errno;
            close(fd);
            return err;
        }
        if (rr == 0) {
            close(fd);
            return -EIO;
        }
        h.cmd = THINMD_DL_CMD_DATA;
        h.chunk_len = (uint32_t)rr;
        thinmd_encode_dl_hdr(pkt_buf, &h);
        if (modem_ep_send_msg(ep, pkt_buf, 16u + (size_t)rr) < 0 ||
            wait_dl_ack(ep, THINMD_DL_CMD_DATA, (uint32_t)rr, 3000) != 0) {
            close(fd);
            return -EIO;
        }
        sent += (uint32_t)rr;
        *bytes_acc += (uint64_t)rr;
    }
    close(fd);

    h.cmd = THINMD_DL_CMD_END;
    h.chunk_len = 0u;
    thinmd_encode_dl_hdr(pkt_buf, &h);
    if (modem_ep_send_msg(ep, pkt_buf, 16u) < 0 ||
        wait_dl_ack(ep, THINMD_DL_CMD_END, 0u, 3000) != 0) {
        return -EIO;
    }
    return 0;
}

static int run_boot_sequence(const char *brom_spec, const char *fw_spec,
                             const char *fw_root, const char *preload_path,
                             thinmd_stats_t *st)
{
    thinmd_fw_item_t manifest[THINMD_FW_STAGE_COUNT];
    uint8_t *pkt_buf = (uint8_t *)malloc(16u + THINMD_DL_CHUNK_SIZE);
    if (!pkt_buf) {
        return -ENOMEM;
    }
    thinmd_fill_default_manifest(manifest, fw_root, preload_path);
    st->stages_loaded = 0u;

    /* Stage 1: BROM preloader download */
    if (brom_spec && brom_spec[0] != '\0') {
        modem_endpoint_t bep;
        modem_ep_init(&bep);
        st->boot_state = THINMD_STATE_BROM_WAIT;
        int orc = modem_ep_open(&bep, brom_spec);
        if (orc != 0) {
            free(pkt_buf);
            st->boot_state = THINMD_STATE_EXCEPTION;
            return orc;
        }
        st->boot_state = THINMD_STATE_BROM_LOADING;
        int src = stream_one_firmware(&bep, &manifest[0], pkt_buf, &st->fw_bytes_sent);
        if (src == 0) {
            thinmd_dl_hdr_t jh = { THINMD_BROM_MAGIC, THINMD_DL_CMD_JUMP, 0u, 0u, 0u };
            thinmd_encode_dl_hdr(pkt_buf, &jh);
            if (modem_ep_send_msg(&bep, pkt_buf, 16u) < 0 ||
                wait_dl_ack(&bep, THINMD_DL_CMD_JUMP, 0u, 3000) != 0) {
                src = -EIO;
            } else {
                st->stages_loaded++;
            }
        }
        modem_ep_close(&bep);
        if (src < 0) {
            free(pkt_buf);
            st->boot_state = THINMD_STATE_EXCEPTION;
            return src;
        }
    }

    /* Stage 2: FWDownload (sAP 3-piece + modem-bundle + nv_preload.fw) */
    if (fw_spec && fw_spec[0] != '\0') {
        modem_endpoint_t fep;
        modem_ep_init(&fep);
        int orc = modem_ep_open(&fep, fw_spec);
        if (orc != 0) {
            free(pkt_buf);
            st->boot_state = THINMD_STATE_EXCEPTION;
            return orc;
        }
        st->boot_state = THINMD_STATE_FW_LOADING;
        for (size_t i = 1u; i < THINMD_FW_STAGE_COUNT; i++) {
            int src = stream_one_firmware(&fep, &manifest[i], pkt_buf, &st->fw_bytes_sent);
            if (src < 0) {
                modem_ep_close(&fep);
                free(pkt_buf);
                st->boot_state = THINMD_STATE_EXCEPTION;
                return src;
            }
            if (src == 0) {
                st->stages_loaded++;
            }
        }
        thinmd_dl_hdr_t jh = { THINMD_FWDL_MAGIC, THINMD_DL_CMD_JUMP, 0u, 0u, 0u };
        thinmd_encode_dl_hdr(pkt_buf, &jh);
        int jrc = (modem_ep_send_msg(&fep, pkt_buf, 16u) >= 0 &&
                   wait_dl_ack(&fep, THINMD_DL_CMD_JUMP, 0u, 3000) == 0) ? 0 : -EIO;
        modem_ep_close(&fep);
        if (jrc != 0) {
            free(pkt_buf);
            st->boot_state = THINMD_STATE_EXCEPTION;
            return jrc;
        }
    }

    free(pkt_buf);
    st->boot_state = THINMD_STATE_READY;
    return 0;
}

static int send_md_rfs_chunked(modem_endpoint_t *ep, rfs_context_t *ctx,
                               uint32_t op_id, const uint8_t *body, size_t body_len,
                               uint8_t *chunk_buf, thinmd_stats_t *st)
{
    size_t off = 0u;
    do {
        size_t rem = body_len - off;
        size_t clen = (rem > RFS_MD_CHUNK_MTU) ? RFS_MD_CHUNK_MTU : rem;
        bool more = (rem > clen);
        uint16_t seq;

        pthread_mutex_lock(&ctx->lock);
        seq = ctx->md_tx_seq;
        ctx->md_tx_seq = rfs_md_next_seq(seq);
        pthread_mutex_unlock(&ctx->lock);

        rfs_md_hdr_t h;
        h.data0 = more ? RFS_MD_CONT_FLAG : 0u;
        h.packet_len = (uint32_t)(RFS_MD_HDR_SIZE + clen);
        h.channel_seq = rfs_md_pack_channel_seq(CCCI_MD_RFS_TX, seq);
        h.reserved = 0u;
        h.op_id = op_id | RFS_MD_OP_ACK_BIT;

        rfs_md_encode_hdr(chunk_buf, &h);
        if (clen > 0u) {
            memcpy(chunk_buf + RFS_MD_HDR_SIZE, body + off, clen);
        }
        ssize_t w = modem_ep_send_msg(ep, chunk_buf, RFS_MD_HDR_SIZE + clen);
        if (w < 0) {
            return (int)w;
        }
        st->mdrfs_tx_pkts++;
        off += clen;
    } while (off < body_len);
    return 0;
}

static void write_status_file(const char *path, const thinmd_stats_t *st,
                              rfs_context_t *rfs, const modem_endpoint_t *mdep,
                              const modem_endpoint_t *sapep)
{
    char buf[1024];
    uint64_t trav = 0u, chmb = 0u, ok = 0u, err = 0u;
    if (!path || path[0] == '\0') {
        return;
    }
    pthread_mutex_lock(&rfs->lock);
    trav = rfs->traversal_blocked;
    chmb = rfs->chmod_blocked;
    ok = rfs->ops_ok;
    err = rfs->ops_err;
    pthread_mutex_unlock(&rfs->lock);

    int n = snprintf(
        buf, sizeof(buf),
        "daemon=openthinmdd\n"
        "boot_state=%d\n"
        "stages_loaded=%u\n"
        "fw_bytes_sent=%llu\n"
        "mdrfs_up=%d\n"
        "saprfs_up=%d\n"
        "poll_wakeups=%llu\n"
        "mdrfs_rx_pkts=%llu\n"
        "mdrfs_tx_pkts=%llu\n"
        "saprfs_rx_pkts=%llu\n"
        "saprfs_tx_pkts=%llu\n"
        "rfs_ops_ok=%llu\n"
        "rfs_ops_err=%llu\n"
        "traversal_blocked=%llu\n"
        "chmod_blocked=%llu\n"
        "bad_pkts=%llu\n",
        (int)st->boot_state,
        st->stages_loaded,
        (unsigned long long)st->fw_bytes_sent,
        modem_ep_is_open(mdep) ? 1 : 0,
        modem_ep_is_open(sapep) ? 1 : 0,
        (unsigned long long)st->poll_wakeups,
        (unsigned long long)st->mdrfs_rx_pkts,
        (unsigned long long)st->mdrfs_tx_pkts,
        (unsigned long long)st->saprfs_rx_pkts,
        (unsigned long long)st->saprfs_tx_pkts,
        (unsigned long long)ok,
        (unsigned long long)err,
        (unsigned long long)trav,
        (unsigned long long)chmb,
        (unsigned long long)st->bad_pkts);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        (void)modem_write_file_atomic(path, buf, (size_t)n);
    }
}

static int trigger_pwrctl_ioctl(const char *pwrctl_dev, unsigned long cmd)
{
    char base[256];
    struct stat st;
    int dirfd = -1;
    int fd;
    int prc;
    int rc;

    if (!pwrctl_dev || pwrctl_dev[0] == '\0') {
        return -ENODEV;
    }
    prc = modem_open_parent_dir_nofollow(pwrctl_dev, &dirfd, base, sizeof(base));
    if (prc != 0) {
        return prc;
    }
    fd = openat(dirfd, base, O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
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
    if (!S_ISCHR(st.st_mode)) {
        close(fd);
        return -ENODEV;
    }
#if defined(__OHOS__) || defined(__ANDROID__)
    rc = (ioctl(fd, (int)(uint32_t)cmd, 0UL) == 0) ? 0 : -errno;
#else
    rc = (ioctl(fd, cmd, 0UL) == 0) ? 0 : -errno;
#endif
    close(fd);
    return rc;
}

static void print_usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [--brom-dev SPEC] [--fw-dev SPEC] [--mdrfs-dev SPEC]\n"
            "          [--saprfs-dev SPEC] [--pwrctl-dev PATH] [--fw-root DIR]\n"
            "          [--preload-path FILE] [--rfs-root DIR] [--ipc-sock PATH]\n"
            "          [--lock-file PATH] [--stats-file PATH] [--allow-uid UID]\n"
            "          [--auto-boot] [--reconnect-ms MS]\n",
            prog);
}

int main(int argc, char **argv)
{
    const char *brom_spec = NULL;
    const char *fw_spec = NULL;
    const char *mdrfs_spec = THINMD_DEFAULT_MDRFS_DEV;
    const char *saprfs_spec = THINMD_DEFAULT_SAPRFS_DEV;
    const char *pwrctl_dev = THINMD_DEFAULT_PWRCTL_DEV;
    const char *fw_root = "/mnt/vendor/firmware";
    const char *preload_path = "/data/vendor/md_rfs/nv_preload.fw";
    const char *rfs_sandbox = NULL;
    const char *ipc_sock = THINMD_DEFAULT_IPC_SOCK;
    const char *lock_file = NULL;
    const char *stats_file = NULL;
    int64_t allow_uid = -1;
    int reconnect_ms = 0;
    bool auto_boot = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--brom-dev") == 0 && i + 1 < argc) {
            brom_spec = argv[++i];
        } else if (strcmp(argv[i], "--fw-dev") == 0 && i + 1 < argc) {
            fw_spec = argv[++i];
        } else if (strcmp(argv[i], "--mdrfs-dev") == 0 && i + 1 < argc) {
            mdrfs_spec = argv[++i];
        } else if (strcmp(argv[i], "--saprfs-dev") == 0 && i + 1 < argc) {
            saprfs_spec = argv[++i];
        } else if (strcmp(argv[i], "--pwrctl-dev") == 0 && i + 1 < argc) {
            pwrctl_dev = argv[++i];
        } else if (strcmp(argv[i], "--fw-root") == 0 && i + 1 < argc) {
            fw_root = argv[++i];
        } else if (strcmp(argv[i], "--preload-path") == 0 && i + 1 < argc) {
            preload_path = argv[++i];
        } else if (strcmp(argv[i], "--rfs-root") == 0 && i + 1 < argc) {
            rfs_sandbox = argv[++i];
        } else if (strcmp(argv[i], "--ipc-sock") == 0 && i + 1 < argc) {
            ipc_sock = argv[++i];
        } else if (strcmp(argv[i], "--lock-file") == 0 && i + 1 < argc) {
            lock_file = argv[++i];
        } else if (strcmp(argv[i], "--stats-file") == 0 && i + 1 < argc) {
            stats_file = argv[++i];
        } else if (strcmp(argv[i], "--allow-uid") == 0 && i + 1 < argc) {
            if (modem_parse_i64_range(argv[++i], 0, (int64_t)UINT32_MAX, &allow_uid) != 0) {
                fprintf(stderr, "openthinmdd: invalid --allow-uid\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--reconnect-ms") == 0 && i + 1 < argc) {
            int64_t rv = 0;
            if (modem_parse_i64_range(argv[++i], 0, 60000, &rv) != 0) {
                fprintf(stderr, "openthinmdd: invalid --reconnect-ms\n");
                return 2;
            }
            reconnect_ms = (int)rv;
        } else if (strcmp(argv[i], "--auto-boot") == 0) {
            auto_boot = true;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            print_usage(argv[0]);
            return 2;
        }
    }

    (void)umask(0022);

    int lock_fd = -1;
    if (lock_file) {
        lock_fd = modem_acquire_lockfile(lock_file);
        if (lock_fd < 0) {
            return 1;
        }
    }
    int sig_pipe[2] = {-1, -1};
    if (modem_signal_pipe_init(sig_pipe) != 0) {
        modem_release_lockfile(lock_fd, lock_file);
        return 1;
    }
    int srv_fd = modem_ipc_listen(ipc_sock, 8);
    if (srv_fd < 0) {
        modem_signal_pipe_close(sig_pipe);
        modem_release_lockfile(lock_fd, lock_file);
        return 1;
    }

    rfs_context_t *rfs = (rfs_context_t *)calloc(1u, sizeof(*rfs));
    uint8_t *pkt_buf = (uint8_t *)malloc(16384u);
    uint8_t *req_buf = (uint8_t *)malloc(RFS_MD_MAX_MSG_BYTES);
    uint8_t *rsp_buf = (uint8_t *)malloc(RFS_MD_MAX_MSG_BYTES);
    if (!rfs || !pkt_buf || !req_buf || !rsp_buf || rfs_ctx_init(rfs, rfs_sandbox) != 0) {
        free(pkt_buf);
        free(req_buf);
        free(rsp_buf);
        free(rfs);
        close(srv_fd);
        modem_ipc_unlink_sock(ipc_sock);
        modem_signal_pipe_close(sig_pipe);
        modem_release_lockfile(lock_fd, lock_file);
        return 1;
    }

    thinmd_stats_t st;
    memset(&st, 0, sizeof(st));

    if (auto_boot && (brom_spec || fw_spec)) {
        (void)run_boot_sequence(brom_spec, fw_spec, fw_root, preload_path, &st);
    }

    modem_endpoint_t mdep, sapep;
    modem_ep_init(&mdep);
    modem_ep_init(&sapep);
    bool want_md = (mdrfs_spec && mdrfs_spec[0] != '\0' && strcmp(mdrfs_spec, "none") != 0);
    bool want_sap = (saprfs_spec && saprfs_spec[0] != '\0' && strcmp(saprfs_spec, "none") != 0);
    if (want_md) {
        (void)modem_ep_open(&mdep, mdrfs_spec);
    }
    if (want_sap) {
        (void)modem_ep_open(&sapep, saprfs_spec);
    }
    uint64_t next_reconn_ms = (reconnect_ms > 0)
                            ? (modem_now_monotonic_ms() + (uint64_t)reconnect_ms) : 0u;

    int clients[MAX_IPC_CLIENTS];
    for (size_t i = 0u; i < MAX_IPC_CLIENTS; i++) {
        clients[i] = -1;
    }

    write_status_file(stats_file, &st, rfs, &mdep, &sapep);

    bool running = true;
    while (running) {
        struct pollfd pfds[2u + 2u + MAX_IPC_CLIENTS];
        int cmap[MAX_IPC_CLIENTS];
        nfds_t nfds = 0u;
        int md_idx = -1, sap_idx = -1;
        size_t ncli = 0u;

        pfds[nfds].fd = sig_pipe[0];
        pfds[nfds].events = POLLIN;
        pfds[nfds++].revents = 0;

        pfds[nfds].fd = srv_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds++].revents = 0;

        if (modem_ep_is_open(&mdep)) {
            md_idx = (int)nfds;
            pfds[nfds].fd = mdep.rx_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds++].revents = 0;
        }
        if (modem_ep_is_open(&sapep)) {
            sap_idx = (int)nfds;
            pfds[nfds].fd = sapep.rx_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds++].revents = 0;
        }

        nfds_t cbase = nfds;
        for (size_t i = 0u; i < MAX_IPC_CLIENTS; i++) {
            if (clients[i] >= 0) {
                cmap[ncli++] = (int)i;
                pfds[nfds].fd = clients[i];
                pfds[nfds].events = POLLIN;
                pfds[nfds++].revents = 0;
            }
        }

        bool need_reconn = (reconnect_ms > 0) &&
            ((want_md && !modem_ep_is_open(&mdep) && strncmp(mdrfs_spec, "fd:", 3u) != 0) ||
             (want_sap && !modem_ep_is_open(&sapep) && strncmp(saprfs_spec, "fd:", 3u) != 0));
        int timeout = -1;
        if (need_reconn) {
            uint64_t now = modem_now_monotonic_ms();
            if (now >= next_reconn_ms) {
                timeout = 1;
            } else {
                uint64_t rem = next_reconn_ms - now;
                timeout = (rem > (uint64_t)INT32_MAX) ? INT32_MAX : (int)rem;
            }
        }

        int pr = poll(pfds, nfds, timeout);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        st.poll_wakeups++;

        if ((pfds[0].revents & POLLIN) != 0) {
            uint8_t sbuf[32];
            ssize_t sr = read(sig_pipe[0], sbuf, sizeof(sbuf));
            for (ssize_t k = 0; k < sr; k++) {
                if (sbuf[k] == MODEM_SIG_STOP) {
                    running = false;
                } else if (sbuf[k] == MODEM_SIG_USR1) {
                    write_status_file(stats_file, &st, rfs, &mdep, &sapep);
                }
            }
            if (!running) {
                break;
            }
        }

        if (need_reconn) {
            uint64_t now = modem_now_monotonic_ms();
            if (now >= next_reconn_ms) {
                if (want_md && !modem_ep_is_open(&mdep) && strncmp(mdrfs_spec, "fd:", 3u) != 0) {
                    (void)modem_ep_open(&mdep, mdrfs_spec);
                }
                if (want_sap && !modem_ep_is_open(&sapep) && strncmp(saprfs_spec, "fd:", 3u) != 0) {
                    (void)modem_ep_open(&sapep, saprfs_spec);
                }
                next_reconn_ms = now + (uint64_t)reconnect_ms;
            }
        }

        if ((pfds[1].revents & POLLIN) != 0) {
            int cfd = modem_ipc_accept_checked(srv_fd, allow_uid, NULL, NULL);
            if (cfd >= 0) {
                bool placed = false;
                for (size_t i = 0u; i < MAX_IPC_CLIENTS; i++) {
                    if (clients[i] < 0) {
                        clients[i] = cfd;
                        placed = true;
                        break;
                    }
                }
                if (!placed) {
                    close(cfd);
                }
            }
        }

        if (md_idx >= 0 && (pfds[md_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            for (int budget = 0; budget < 64; budget++) {
                ssize_t r = modem_ep_recv_msg(&mdep, pkt_buf, RFS_MD_HDR_SIZE + RFS_MD_CHUNK_MTU);
                if (r == -EAGAIN) {
                    if ((pfds[md_idx].revents & (POLLHUP | POLLERR)) != 0) {
                        modem_ep_close(&mdep);
                        rfs_md_on_link_down(rfs);
                        if (reconnect_ms > 0) {
                            next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
                        }
                    }
                    break;
                }
                if (r == -EMSGSIZE && mdep.kind != MODEM_EP_FIFO_PAIR) {
                    st.bad_pkts++;
                    continue;
                }
                if (r <= 0) {
                    modem_ep_close(&mdep);
                    rfs_md_on_link_down(rfs);
                    if (reconnect_ms > 0) {
                        next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
                    }
                    break;
                }
                st.mdrfs_rx_pkts++;
                uint32_t op = 0u;
                size_t req_len = 0u;
                int frc = rfs_md_feed_chunk(rfs, pkt_buf, (size_t)r,
                                            &op, req_buf, RFS_MD_MAX_MSG_BYTES, &req_len);
                if (frc == 1) {
                    continue;
                }
                if (frc != 0) {
                    st.bad_pkts++;
                    continue;
                }
                size_t rsp_len = 0u;
                if (rfs_md_handle_request(rfs, op, req_buf, req_len,
                                          rsp_buf, RFS_MD_MAX_MSG_BYTES, &rsp_len) == 0) {
                    if (send_md_rfs_chunked(&mdep, rfs, op, rsp_buf, rsp_len, pkt_buf, &st) < 0) {
                        modem_ep_close(&mdep);
                        rfs_md_on_link_down(rfs);
                        if (reconnect_ms > 0) {
                            next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
                        }
                        break;
                    }
                }
            }
        }

        if (sap_idx >= 0 && (pfds[sap_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            for (int budget = 0; budget < 64; budget++) {
                ssize_t r = modem_ep_recv_msg(&sapep, pkt_buf, 16384u);
                if (r == -EAGAIN) {
                    if ((pfds[sap_idx].revents & (POLLHUP | POLLERR)) != 0) {
                        modem_ep_close(&sapep);
                        rfs_sap_on_link_down(rfs);
                        if (reconnect_ms > 0) {
                            next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
                        }
                    }
                    break;
                }
                if (r == -EMSGSIZE && sapep.kind != MODEM_EP_FIFO_PAIR) {
                    st.bad_pkts++;
                    continue;
                }
                if (r <= 0) {
                    modem_ep_close(&sapep);
                    rfs_sap_on_link_down(rfs);
                    if (reconnect_ms > 0) {
                        next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
                    }
                    break;
                }
                st.saprfs_rx_pkts++;
                size_t rsp_len = 0u;
                if (rfs_sap_handle_frame(rfs, pkt_buf, (size_t)r,
                                         rsp_buf, 16384u, &rsp_len) == 0) {
                    if (modem_ep_send_msg(&sapep, rsp_buf, rsp_len) < 0) {
                        modem_ep_close(&sapep);
                        rfs_sap_on_link_down(rfs);
                        if (reconnect_ms > 0) {
                            next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
                        }
                        break;
                    }
                    st.saprfs_tx_pkts++;
                } else {
                    st.bad_pkts++;
                }
            }
        }

        for (size_t c = 0u; c < ncli; c++) {
            short rev = pfds[cbase + c].revents;
            int si = cmap[c];
            int cfd = clients[si];
            if (cfd < 0 || (rev & (POLLIN | POLLHUP | POLLERR)) == 0) {
                continue;
            }
            modem_ipc_hdr_t ih;
            ssize_t r = modem_ipc_recv_frame(cfd, OPENTHINMD_IPC_MAGIC, &ih, pkt_buf, 1024u);
            if (r == 0 || (r < 0 && r != -EAGAIN && r != -EBADMSG && r != -EMSGSIZE)) {
                close(cfd);
                clients[si] = -1;
                continue;
            }
            if (r == -EAGAIN) {
                if ((rev & (POLLHUP | POLLERR)) != 0) {
                    close(cfd);
                    clients[si] = -1;
                }
                continue;
            }
            if (r < 0) {
                uint8_t rb[4];
                st.bad_pkts++;
                modem_put_le32(rb, (uint32_t)(int32_t)r);
                (void)modem_ipc_send_frame(cfd, OPENTHINMD_IPC_MAGIC, 0u,
                                           (uint16_t)(MODEM_IPC_FLAG_RESP | MODEM_IPC_FLAG_ERROR),
                                           0u, rb, 4u);
                continue;
            }
            if (ih.opcode == OPENTHINMD_IPC_PING) {
                uint8_t ok = 1u;
                (void)modem_ipc_send_frame(cfd, OPENTHINMD_IPC_MAGIC, OPENTHINMD_IPC_PING,
                                           MODEM_IPC_FLAG_RESP, ih.seq, &ok, 1u);
            } else if (ih.opcode == OPENTHINMD_IPC_GET_STATUS) {
                char sbuf[512];
                pthread_mutex_lock(&rfs->lock);
                uint64_t trav = rfs->traversal_blocked;
                uint64_t chmb = rfs->chmod_blocked;
                uint64_t ok = rfs->ops_ok;
                pthread_mutex_unlock(&rfs->lock);
                int sn = snprintf(sbuf, sizeof(sbuf),
                                  "state=%d stages=%u fw_bytes=%llu md_up=%d sap_up=%d ok=%llu trav_blk=%llu chmod_blk=%llu",
                                  (int)st.boot_state, st.stages_loaded,
                                  (unsigned long long)st.fw_bytes_sent,
                                  modem_ep_is_open(&mdep) ? 1 : 0,
                                  modem_ep_is_open(&sapep) ? 1 : 0,
                                  (unsigned long long)ok,
                                  (unsigned long long)trav,
                                  (unsigned long long)chmb);
                if (sn > 0 && (size_t)sn < sizeof(sbuf)) {
                    (void)modem_ipc_send_frame(cfd, OPENTHINMD_IPC_MAGIC,
                                               OPENTHINMD_IPC_GET_STATUS, MODEM_IPC_FLAG_RESP,
                                               ih.seq, (const uint8_t *)sbuf, (uint32_t)sn);
                }
            } else if (ih.opcode == OPENTHINMD_IPC_RUN_BOOT) {
                int brc = run_boot_sequence(brom_spec, fw_spec, fw_root, preload_path, &st);
                uint8_t rb[4];
                modem_put_le32(rb, (uint32_t)(int32_t)brc);
                uint16_t fl = (brc == 0) ? MODEM_IPC_FLAG_RESP
                                         : (uint16_t)(MODEM_IPC_FLAG_RESP | MODEM_IPC_FLAG_ERROR);
                (void)modem_ipc_send_frame(cfd, OPENTHINMD_IPC_MAGIC,
                                           OPENTHINMD_IPC_RUN_BOOT, fl, ih.seq, rb, 4u);
                write_status_file(stats_file, &st, rfs, &mdep, &sapep);
            } else if (ih.opcode == OPENTHINMD_IPC_POWER_RESET) {
                uint32_t mode = (ih.payload_len == 4u) ? modem_get_le32(pkt_buf) : 0u;
                unsigned long cmd = (mode == 1u) ? WWAN_PWRCTL_CMD_COLD_RESET
                                                 : WWAN_PWRCTL_CMD_WARM_RESET;
                int prc = trigger_pwrctl_ioctl(pwrctl_dev, cmd);
                if (prc == 0) {
                    st.pwr_resets++;
                }
                uint8_t rb[4];
                modem_put_le32(rb, (uint32_t)(int32_t)prc);
                uint16_t fl = (prc == 0) ? MODEM_IPC_FLAG_RESP
                                         : (uint16_t)(MODEM_IPC_FLAG_RESP | MODEM_IPC_FLAG_ERROR);
                (void)modem_ipc_send_frame(cfd, OPENTHINMD_IPC_MAGIC,
                                           OPENTHINMD_IPC_POWER_RESET, fl, ih.seq, rb, 4u);
            } else {
                uint8_t rb[4];
                modem_put_le32(rb, (uint32_t)(int32_t)(-ENOSYS));
                (void)modem_ipc_send_frame(cfd, OPENTHINMD_IPC_MAGIC, ih.opcode,
                                           (uint16_t)(MODEM_IPC_FLAG_RESP | MODEM_IPC_FLAG_ERROR),
                                           ih.seq, rb, 4u);
            }
        }
    }

    write_status_file(stats_file, &st, rfs, &mdep, &sapep);
    for (size_t i = 0u; i < MAX_IPC_CLIENTS; i++) {
        if (clients[i] >= 0) {
            close(clients[i]);
        }
    }
    modem_ep_close(&mdep);
    modem_ep_close(&sapep);
    rfs_ctx_destroy(rfs);
    free(rfs);
    free(pkt_buf);
    free(req_buf);
    free(rsp_buf);
    close(srv_fd);
    modem_ipc_unlink_sock(ipc_sock);
    modem_signal_pipe_close(sig_pipe);
    modem_release_lockfile(lock_fd, lock_file);
    return 0;
}
