/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * openmipcd_main.c - Standalone GPL-2.0-only MTK T800 OpenMIPC daemon.
 *
 * Strictly isolated mere-aggregation executable communicating with Apache-2.0
 * telephony stacks exclusively via AF_UNIX SOCK_SEQPACKET IPC.
 * Steady state blocks in poll(-1) with zero periodic polling wakeups.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "mipc_proto.h"
#include "modem_common.h"

#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_IPC_CLIENTS 16u

typedef struct {
    int  fd;
    bool subscribed;
    uid_t uid;
    pid_t pid;
} mipc_client_t;

typedef struct {
    uint64_t poll_wakeups;
    uint64_t tx_frames;
    uint64_t rx_frames;
    uint64_t rx_ind_frames;
    uint64_t rx_bad_frames;
    uint64_t tx_timeouts;
    uint64_t reconnects;
    uint64_t link_drops;
    uint64_t ipc_requests;
    uint64_t ipc_rejected;
} mipc_stats_t;

static void write_status_file(const char *path, const modem_endpoint_t *ep,
                              mipc_session_table_t *sessions, const mipc_stats_t *st,
                              size_t client_cnt)
{
    char buf[1024];
    int n;
    if (!path || path[0] == '\0') {
        return;
    }
    n = snprintf(
        buf, sizeof(buf),
        "daemon=openmipcd\n"
        "link_up=%d\n"
        "clients=%zu\n"
        "pending_tx=%zu\n"
        "poll_wakeups=%llu\n"
        "tx_frames=%llu\n"
        "rx_frames=%llu\n"
        "rx_ind_frames=%llu\n"
        "rx_bad_frames=%llu\n"
        "tx_timeouts=%llu\n"
        "reconnects=%llu\n"
        "link_drops=%llu\n"
        "ipc_requests=%llu\n"
        "ipc_rejected=%llu\n",
        modem_ep_is_open(ep) ? 1 : 0,
        client_cnt,
        mipc_session_active_count(sessions),
        (unsigned long long)st->poll_wakeups,
        (unsigned long long)st->tx_frames,
        (unsigned long long)st->rx_frames,
        (unsigned long long)st->rx_ind_frames,
        (unsigned long long)st->rx_bad_frames,
        (unsigned long long)st->tx_timeouts,
        (unsigned long long)st->reconnects,
        (unsigned long long)st->link_drops,
        (unsigned long long)st->ipc_requests,
        (unsigned long long)st->ipc_rejected);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        (void)modem_write_file_atomic(path, buf, (size_t)n);
    }
}

static void send_err_reply(int fd, uint16_t opcode, uint32_t seq, int32_t neg_errno)
{
    uint8_t eb[4];
    modem_put_le32(eb, (uint32_t)neg_errno);
    (void)modem_ipc_send_frame(fd, OPENMIPC_IPC_MAGIC, opcode,
                               (uint16_t)(MODEM_IPC_FLAG_RESP | MODEM_IPC_FLAG_ERROR),
                               seq, eb, 4u);
}

static void broadcast_link_event(mipc_client_t clients[MAX_IPC_CLIENTS], uint8_t up)
{
    for (size_t i = 0u; i < MAX_IPC_CLIENTS; i++) {
        if (clients[i].fd >= 0 && clients[i].subscribed) {
            (void)modem_ipc_send_frame(clients[i].fd, OPENMIPC_IPC_MAGIC,
                                       OPENMIPC_IPC_LINK_EVENT, MODEM_IPC_FLAG_EVENT,
                                       0u, &up, 1u);
        }
    }
}

static bool client_fd_alive(const mipc_client_t clients[MAX_IPC_CLIENTS], int fd)
{
    for (size_t i = 0u; i < MAX_IPC_CLIENTS; i++) {
        if (clients[i].fd == fd) {
            return true;
        }
    }
    return false;
}

static void handle_link_drop(modem_endpoint_t *ep, mipc_session_table_t *sessions,
                             mipc_client_t clients[MAX_IPC_CLIENTS], mipc_stats_t *st,
                             const char *stats_file, size_t active_clients,
                             uint64_t *next_reconn_ms, int reconnect_ms)
{
    mipc_pending_tx_t aborted[MIPC_SESSION_MAX_SLOTS];
    modem_ep_close(ep);
    st->link_drops++;
    if (next_reconn_ms && reconnect_ms > 0) {
        *next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
    }
    size_t n = mipc_session_abort_all(sessions, aborted, MIPC_SESSION_MAX_SLOTS);
    for (size_t i = 0u; i < n && i < MIPC_SESSION_MAX_SLOTS; i++) {
        if (client_fd_alive(clients, aborted[i].client_fd)) {
            send_err_reply(aborted[i].client_fd, OPENMIPC_IPC_RAW_TX,
                           aborted[i].client_seq, -ECONNRESET);
        }
    }
    broadcast_link_event(clients, 0u);
    write_status_file(stats_file, ep, sessions, st, active_clients);
}

static void print_usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [--dev SPEC] [--ipc-sock PATH] [--lock-file PATH]\n"
            "          [--stats-file PATH] [--allow-uid UID] [--reconnect-ms MS]\n"
            "          [--tx-timeout-ms MS] [--verbose]\n",
            prog);
}

int main(int argc, char **argv)
{
    const char *dev_spec = MIPC_DEFAULT_DEV_PRIMARY;
    const char *ipc_sock = MIPC_DEFAULT_IPC_SOCK;
    const char *lock_file = NULL;
    const char *stats_file = NULL;
    int64_t allow_uid = -1;
    int reconnect_ms = 100;
    uint64_t tx_timeout_ms = 5000u;
    bool verbose = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc) {
            dev_spec = argv[++i];
        } else if (strcmp(argv[i], "--ipc-sock") == 0 && i + 1 < argc) {
            ipc_sock = argv[++i];
        } else if (strcmp(argv[i], "--lock-file") == 0 && i + 1 < argc) {
            lock_file = argv[++i];
        } else if (strcmp(argv[i], "--stats-file") == 0 && i + 1 < argc) {
            stats_file = argv[++i];
        } else if (strcmp(argv[i], "--allow-uid") == 0 && i + 1 < argc) {
            if (modem_parse_i64_range(argv[++i], 0, (int64_t)UINT32_MAX, &allow_uid) != 0) {
                fprintf(stderr, "openmipcd: invalid --allow-uid\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--reconnect-ms") == 0 && i + 1 < argc) {
            int64_t rv = 0;
            if (modem_parse_i64_range(argv[++i], 0, 60000, &rv) != 0) {
                fprintf(stderr, "openmipcd: invalid --reconnect-ms\n");
                return 2;
            }
            reconnect_ms = (int)rv;
        } else if (strcmp(argv[i], "--tx-timeout-ms") == 0 && i + 1 < argc) {
            if (modem_parse_u64_range(argv[++i], 1u, 300000u, &tx_timeout_ms) != 0) {
                fprintf(stderr, "openmipcd: invalid --tx-timeout-ms\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--verbose") == 0) {
            verbose = true;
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
            fprintf(stderr, "openmipcd: lockfile failed (%d)\n", lock_fd);
            return 1;
        }
    }

    int sig_pipe[2] = {-1, -1};
    if (modem_signal_pipe_init(sig_pipe) != 0) {
        modem_release_lockfile(lock_fd, lock_file);
        return 1;
    }

    int srv_fd = modem_ipc_listen(ipc_sock, 16);
    if (srv_fd < 0) {
        fprintf(stderr, "openmipcd: ipc listen failed (%d)\n", srv_fd);
        modem_signal_pipe_close(sig_pipe);
        modem_release_lockfile(lock_fd, lock_file);
        return 1;
    }

    mipc_session_table_t sessions;
    if (mipc_session_init(&sessions) != 0) {
        close(srv_fd);
        modem_ipc_unlink_sock(ipc_sock);
        modem_signal_pipe_close(sig_pipe);
        modem_release_lockfile(lock_fd, lock_file);
        return 1;
    }

    uint8_t *io_buf = (uint8_t *)calloc(1u, MODEM_IPC_MAX_PAYLOAD);
    mipc_decoded_msg_t *decoded = (mipc_decoded_msg_t *)calloc(1u, sizeof(*decoded));
    if (!io_buf || !decoded) {
        free(io_buf);
        free(decoded);
        mipc_session_destroy(&sessions);
        close(srv_fd);
        modem_ipc_unlink_sock(ipc_sock);
        modem_signal_pipe_close(sig_pipe);
        modem_release_lockfile(lock_fd, lock_file);
        return 1;
    }

    mipc_client_t clients[MAX_IPC_CLIENTS];
    for (size_t i = 0u; i < MAX_IPC_CLIENTS; i++) {
        clients[i].fd = -1;
        clients[i].subscribed = false;
        clients[i].uid = 0u;
        clients[i].pid = 0;
    }

    modem_endpoint_t ep;
    modem_ep_init(&ep);
    bool can_reconnect = (strncmp(dev_spec, "fd:", 3u) != 0) && (reconnect_ms > 0);
    bool ever_connected = false;
    uint64_t next_reconn_ms = 0u;
    mipc_stats_t st;
    memset(&st, 0, sizeof(st));

    if (modem_ep_open(&ep, dev_spec) == 0) {
        ever_connected = true;
        if (verbose) {
            fprintf(stderr, "openmipcd: connected endpoint %s\n", dev_spec);
        }
    } else if (can_reconnect) {
        next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
    }

    write_status_file(stats_file, &ep, &sessions, &st, 0u);

    bool running = true;
    while (running) {
        struct pollfd pfds[2u + 1u + MAX_IPC_CLIENTS];
        int client_map[MAX_IPC_CLIENTS];
        nfds_t nfds = 0u;
        size_t active_clients = 0u;
        int ep_idx = -1;

        pfds[nfds].fd = sig_pipe[0];
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        pfds[nfds].fd = srv_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        if (modem_ep_is_open(&ep)) {
            ep_idx = (int)nfds;
            pfds[nfds].fd = ep.rx_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }

        nfds_t cli_base = nfds;
        for (size_t i = 0u; i < MAX_IPC_CLIENTS; i++) {
            if (clients[i].fd >= 0) {
                client_map[active_clients] = (int)i;
                pfds[nfds].fd = clients[i].fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
                active_clients++;
            }
        }

        /* Steady state: poll(-1) with zero periodic wakeups when connected & idle */
        int timeout = -1;
        if (!modem_ep_is_open(&ep) && can_reconnect) {
            uint64_t now = modem_now_monotonic_ms();
            if (now >= next_reconn_ms) {
                timeout = 1;
            } else {
                uint64_t rem = next_reconn_ms - now;
                timeout = (rem > (uint64_t)INT32_MAX) ? INT32_MAX : (int)rem;
            }
        } else {
            uint64_t earliest = 0u;
            if (mipc_session_next_deadline_ms(&sessions, &earliest)) {
                uint64_t now = modem_now_monotonic_ms();
                if (now >= earliest) {
                    timeout = 0;
                } else {
                    uint64_t rem = earliest - now;
                    timeout = (rem > (uint64_t)INT32_MAX) ? INT32_MAX : (int)rem;
                }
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

        /* 1. Self-pipe signal events */
        if ((pfds[0].revents & POLLIN) != 0) {
            uint8_t sbuf[32];
            ssize_t sr = read(sig_pipe[0], sbuf, sizeof(sbuf));
            for (ssize_t k = 0; k < sr; k++) {
                if (sbuf[k] == MODEM_SIG_STOP) {
                    running = false;
                } else if (sbuf[k] == MODEM_SIG_USR1) {
                    write_status_file(stats_file, &ep, &sessions, &st, active_clients);
                }
            }
            if (!running) {
                break;
            }
        }

        /* 2. Throttled reconnect if link is down */
        if (!modem_ep_is_open(&ep) && can_reconnect) {
            uint64_t now = modem_now_monotonic_ms();
            if (now >= next_reconn_ms) {
                if (modem_ep_open(&ep, dev_spec) == 0) {
                    if (ever_connected) {
                        st.reconnects++;
                    }
                    ever_connected = true;
                    broadcast_link_event(clients, 1u);
                    write_status_file(stats_file, &ep, &sessions, &st, active_clients);
                } else {
                    next_reconn_ms = now + (uint64_t)reconnect_ms;
                }
            }
        }

        /* 3. Accept new IPC clients */
        if ((pfds[1].revents & POLLIN) != 0) {
            uid_t cuid = 0u;
            pid_t cpid = 0;
            int cfd = modem_ipc_accept_checked(srv_fd, allow_uid, &cuid, &cpid);
            if (cfd >= 0) {
                bool placed = false;
                for (size_t i = 0u; i < MAX_IPC_CLIENTS; i++) {
                    if (clients[i].fd < 0) {
                        clients[i].fd = cfd;
                        clients[i].subscribed = false;
                        clients[i].uid = cuid;
                        clients[i].pid = cpid;
                        placed = true;
                        break;
                    }
                }
                if (!placed) {
                    close(cfd);
                    st.ipc_rejected++;
                }
            } else if (cfd != -EAGAIN) {
                st.ipc_rejected++;
            }
        }

        /* 4. Incoming MIPC frames from modem endpoint (bounded drain avoids starvation) */
        if (ep_idx >= 0 && (pfds[ep_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            for (int budget = 0; budget < 64; budget++) {
                ssize_t r = modem_ep_recv_msg(&ep, io_buf, MIPC_MAX_FRAME_LEN);
                if (r == -EAGAIN) {
                    if ((pfds[ep_idx].revents & (POLLHUP | POLLERR)) != 0) {
                        handle_link_drop(&ep, &sessions, clients, &st, stats_file,
                                         active_clients, &next_reconn_ms, reconnect_ms);
                    }
                    break;
                }
                if (r == -EMSGSIZE && ep.kind != MODEM_EP_FIFO_PAIR) {
                    st.rx_bad_frames++;
                    continue;
                }
                if (r <= 0) {
                    handle_link_drop(&ep, &sessions, clients, &st, stats_file,
                                     active_clients, &next_reconn_ms, reconnect_ms);
                    break;
                }
                st.rx_frames++;
                if (mipc_decode_frame(io_buf, (size_t)r, decoded) != 0) {
                    st.rx_bad_frames++;
                    continue;
                }
                if (mipc_msg_is_unsolicited(decoded->hdr.msg_id)) {
                    st.rx_ind_frames++;
                    for (size_t i = 0u; i < MAX_IPC_CLIENTS; i++) {
                        if (clients[i].fd >= 0 && clients[i].subscribed) {
                            (void)modem_ipc_send_frame(clients[i].fd, OPENMIPC_IPC_MAGIC,
                                                       OPENMIPC_IPC_IND_EVENT,
                                                       MODEM_IPC_FLAG_EVENT,
                                                       0u, io_buf, (uint32_t)r);
                        }
                    }
                } else if (decoded->hdr.txid == 0u || decoded->hdr.txid == MIPC_TXID_UNSOL ||
                           decoded->hdr.hdr_flags != 0u || decoded->hdr.reserved0 != 0u) {
                    /* Abnormal response header must never consume a pending transaction */
                    st.rx_bad_frames++;
                } else {
                    uint32_t res_code = 0u;
                    int rchk = mipc_msg_result_ok(decoded, &res_code);
                    if (rchk != 0) {
                        /*
                         * B6 (P1-30): Every solicited response MUST carry an
                         * explicit, well-formed, successful MIPC_T_RESULT
                         * (0x0001) TLV (numeric u32==0 or canonical AT "OK").
                         * Never forward missing/malformed/error responses as a
                         * successful MODEM_IPC_FLAG_RESP. On exact (txid,
                         * msg_id, sim_ps_id) match, immediately reject with
                         * MODEM_IPC_FLAG_ERROR; mismatched frames leave any
                         * pending transaction intact.
                         */
                        mipc_pending_tx_t ptx;
                        int mrc = mipc_session_complete_match(&sessions,
                                                              decoded->hdr.txid,
                                                              decoded->hdr.msg_id,
                                                              decoded->hdr.sim_ps_id,
                                                              &ptx);
                        st.rx_bad_frames++;
                        if (mrc == 0 && client_fd_alive(clients, ptx.client_fd)) {
                            int32_t err = (rchk == -EIO) ? -EIO : -EBADMSG;
                            send_err_reply(ptx.client_fd, OPENMIPC_IPC_RAW_TX,
                                           ptx.client_seq, err);
                        }
                        continue;
                    }
                    mipc_pending_tx_t ptx;
                    int mrc = mipc_session_complete_match(&sessions,
                                                          decoded->hdr.txid,
                                                          decoded->hdr.msg_id,
                                                          decoded->hdr.sim_ps_id,
                                                          &ptx);
                    if (mrc == 0) {
                        if (client_fd_alive(clients, ptx.client_fd)) {
                            (void)modem_ipc_send_frame(ptx.client_fd, OPENMIPC_IPC_MAGIC,
                                                       OPENMIPC_IPC_RAW_TX,
                                                       MODEM_IPC_FLAG_RESP,
                                                       ptx.client_seq, io_buf, (uint32_t)r);
                        }
                    } else {
                        st.rx_bad_frames++;
                    }
                }
            }
        }

        /* 5. Incoming IPC requests from Apache-2.0 client processes */
        for (size_t c = 0u; c < active_clients; c++) {
            short rev = pfds[cli_base + c].revents;
            int slot_i = client_map[c];
            int cfd = clients[slot_i].fd;
            if (cfd < 0 || (rev & (POLLIN | POLLHUP | POLLERR)) == 0) {
                continue;
            }
            modem_ipc_hdr_t ih;
            ssize_t r = modem_ipc_recv_frame(cfd, OPENMIPC_IPC_MAGIC, &ih,
                                             io_buf, MIPC_MAX_FRAME_LEN);
            if (r == 0 || (r < 0 && r != -EAGAIN && r != -EBADMSG && r != -EMSGSIZE)) {
                (void)mipc_session_abort_client(&sessions, cfd);
                close(cfd);
                clients[slot_i].fd = -1;
                clients[slot_i].subscribed = false;
                continue;
            }
            if (r == -EAGAIN) {
                if ((rev & (POLLHUP | POLLERR)) != 0) {
                    (void)mipc_session_abort_client(&sessions, cfd);
                    close(cfd);
                    clients[slot_i].fd = -1;
                    clients[slot_i].subscribed = false;
                }
                continue;
            }
            if (r < 0) {
                st.ipc_rejected++;
                send_err_reply(cfd, 0u, 0u, (int32_t)r);
                continue;
            }
            st.ipc_requests++;

            switch (ih.opcode) {
            case OPENMIPC_IPC_PING: {
                uint8_t ok = 1u;
                (void)modem_ipc_send_frame(cfd, OPENMIPC_IPC_MAGIC, OPENMIPC_IPC_PING,
                                           MODEM_IPC_FLAG_RESP, ih.seq, &ok, 1u);
                break;
            }
            case OPENMIPC_IPC_GET_STATUS: {
                char sbuf[512];
                int sn = snprintf(sbuf, sizeof(sbuf),
                                  "link_up=%d tx=%llu rx=%llu ind=%llu bad=%llu reconn=%llu wake=%llu",
                                  modem_ep_is_open(&ep) ? 1 : 0,
                                  (unsigned long long)st.tx_frames,
                                  (unsigned long long)st.rx_frames,
                                  (unsigned long long)st.rx_ind_frames,
                                  (unsigned long long)st.rx_bad_frames,
                                  (unsigned long long)st.reconnects,
                                  (unsigned long long)st.poll_wakeups);
                if (sn > 0 && (size_t)sn < sizeof(sbuf)) {
                    (void)modem_ipc_send_frame(cfd, OPENMIPC_IPC_MAGIC,
                                               OPENMIPC_IPC_GET_STATUS, MODEM_IPC_FLAG_RESP,
                                               ih.seq, (const uint8_t *)sbuf, (uint32_t)sn);
                }
                break;
            }
            case OPENMIPC_IPC_SUBSCRIBE_IND: {
                uint8_t sub = (ih.payload_len >= 1u) ? (io_buf[0] != 0u ? 1u : 0u) : 1u;
                clients[slot_i].subscribed = (sub != 0u);
                (void)modem_ipc_send_frame(cfd, OPENMIPC_IPC_MAGIC,
                                           OPENMIPC_IPC_SUBSCRIBE_IND, MODEM_IPC_FLAG_RESP,
                                           ih.seq, &sub, 1u);
                break;
            }
            case OPENMIPC_IPC_RAW_TX: {
                int drc = mipc_decode_frame(io_buf, (size_t)ih.payload_len, decoded);
                if (drc != 0) {
                    st.ipc_rejected++;
                    send_err_reply(cfd, OPENMIPC_IPC_RAW_TX, ih.seq, drc);
                    break;
                }
                if (!modem_ep_is_open(&ep)) {
                    send_err_reply(cfd, OPENMIPC_IPC_RAW_TX, ih.seq, -ENOTCONN);
                    break;
                }
                uint16_t txid = MIPC_TXID_UNSOL;
                bool unsol = mipc_msg_is_unsolicited(decoded->hdr.msg_id);
                if (!unsol) {
                    int brc = mipc_session_begin(&sessions, decoded->hdr.sim_ps_id,
                                                 decoded->hdr.msg_id, cfd, ih.seq,
                                                 modem_now_monotonic_ms(), tx_timeout_ms, &txid);
                    if (brc != 0) {
                        send_err_reply(cfd, OPENMIPC_IPC_RAW_TX, ih.seq, brc);
                        break;
                    }
                }
                modem_put_le16(io_buf + 0x0Cu, txid);
                ssize_t w = modem_ep_send_msg(&ep, io_buf, (size_t)ih.payload_len);
                if (w < 0) {
                    if (!unsol) {
                        (void)mipc_session_complete_match(&sessions, txid,
                                                          decoded->hdr.msg_id,
                                                          decoded->hdr.sim_ps_id, NULL);
                    }
                    send_err_reply(cfd, OPENMIPC_IPC_RAW_TX, ih.seq, (int32_t)w);
                    if (w == -EPIPE || w == -ECONNRESET || w == -ENODEV) {
                        handle_link_drop(&ep, &sessions, clients, &st, stats_file,
                                         active_clients, &next_reconn_ms, reconnect_ms);
                    }
                    break;
                }
                st.tx_frames++;
                if (unsol) {
                    uint8_t ack = 1u;
                    (void)modem_ipc_send_frame(cfd, OPENMIPC_IPC_MAGIC, OPENMIPC_IPC_RAW_TX,
                                               MODEM_IPC_FLAG_RESP, ih.seq, &ack, 1u);
                }
                break;
            }
            default:
                st.ipc_rejected++;
                send_err_reply(cfd, ih.opcode, ih.seq, -ENOSYS);
                break;
            }
        }

        /* 6. Expire timed-out pending MIPC transactions */
        if (mipc_session_active_count(&sessions) > 0u) {
            mipc_pending_tx_t expired[MIPC_SESSION_MAX_SLOTS];
            size_t en = mipc_session_expire(&sessions, modem_now_monotonic_ms(),
                                            expired, MIPC_SESSION_MAX_SLOTS);
            for (size_t i = 0u; i < en && i < MIPC_SESSION_MAX_SLOTS; i++) {
                st.tx_timeouts++;
                if (client_fd_alive(clients, expired[i].client_fd)) {
                    send_err_reply(expired[i].client_fd, OPENMIPC_IPC_RAW_TX,
                                   expired[i].client_seq, -ETIMEDOUT);
                }
            }
        }
    }

    write_status_file(stats_file, &ep, &sessions, &st, 0u);
    for (size_t i = 0u; i < MAX_IPC_CLIENTS; i++) {
        if (clients[i].fd >= 0) {
            close(clients[i].fd);
        }
    }
    modem_ep_close(&ep);
    free(decoded);
    modem_secure_zero(io_buf, MODEM_IPC_MAX_PAYLOAD);
    free(io_buf);
    mipc_session_destroy(&sessions);
    close(srv_fd);
    modem_ipc_unlink_sock(ipc_sock);
    modem_signal_pipe_close(sig_pipe);
    modem_release_lockfile(lock_fd, lock_file);
    return 0;
}
