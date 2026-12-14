/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * openspeechcccid_main.c - Standalone GPL-2.0-only MTK T800 OpenSpeechCCCI
 * daemon coordinating /dev/wwanD0AUD, /dev/wwanD0Speech, and /dev/wwanD0MIPC6
 * to link bidirectional voice PCM paths to XRING ADSP fk-incall and prevent
 * silent VoNR/VoLTE calls.
 *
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
#include "speech_ccci_proto.h"

#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_IPC_CLIENTS 8u

typedef struct {
    int  fd;
    bool subscribed;
} sph_client_t;

typedef struct {
    uint64_t poll_wakeups;
    uint64_t aud_rx_frames;
    uint64_t aud_tx_frames;
    uint64_t sap_rx_frames;
    uint64_t sap_tx_frames;
    uint64_t mipc6_tx_frames;
    uint64_t mipc6_rx_frames;
    uint64_t bad_frames;
    uint64_t reconnects;
} sph_daemon_stats_t;

static void broadcast_state(sph_client_t clients[MAX_IPC_CLIENTS], sph_session_t *sess)
{
    uint8_t st_b[4];
    pthread_mutex_lock(&sess->lock);
    st_b[0] = (uint8_t)sess->call_state;
    st_b[1] = sess->ul_muted ? 1u : 0u;
    st_b[2] = sess->dl_muted ? 1u : 0u;
    st_b[3] = sess->fk_incall_active ? 1u : 0u;
    pthread_mutex_unlock(&sess->lock);

    for (size_t i = 0u; i < MAX_IPC_CLIENTS; i++) {
        if (clients[i].fd >= 0 && clients[i].subscribed) {
            (void)modem_ipc_send_frame(clients[i].fd, OPENSPEECH_IPC_MAGIC,
                                       OPENSPEECH_IPC_EVT_STATE, MODEM_IPC_FLAG_EVENT,
                                       0u, st_b, 4u);
        }
    }
}

static void broadcast_codec(sph_client_t clients[MAX_IPC_CLIENTS], sph_session_t *sess)
{
    uint8_t cb[16];
    sph_codec_info_t ci;
    pthread_mutex_lock(&sess->lock);
    ci = sess->codec;
    pthread_mutex_unlock(&sess->lock);

    modem_put_le32(cb + 0u, (uint32_t)ci.raw_param16);
    modem_put_le32(cb + 4u, ci.band_info);
    modem_put_le32(cb + 8u, ci.codec_type);
    modem_put_le32(cb + 12u, ci.sample_rate);
    for (size_t i = 0u; i < MAX_IPC_CLIENTS; i++) {
        if (clients[i].fd >= 0 && clients[i].subscribed) {
            (void)modem_ipc_send_frame(clients[i].fd, OPENSPEECH_IPC_MAGIC,
                                       OPENSPEECH_IPC_EVT_CODEC, MODEM_IPC_FLAG_EVENT,
                                       0u, cb, 16u);
        }
    }
}

static void broadcast_dl_frame(sph_client_t clients[MAX_IPC_CLIENTS],
                               const uint8_t *payload, uint16_t len)
{
    for (size_t i = 0u; i < MAX_IPC_CLIENTS; i++) {
        if (clients[i].fd >= 0 && clients[i].subscribed) {
            (void)modem_ipc_send_frame(clients[i].fd, OPENSPEECH_IPC_MAGIC,
                                       OPENSPEECH_IPC_EVT_DL_FRAME, MODEM_IPC_FLAG_EVENT,
                                       0u, payload, (uint32_t)len);
        }
    }
}

typedef struct {
    bool     pending;
    uint16_t txid;
    uint16_t msg_id;
    uint8_t  sim_ps_id;
    bool     target_synced;
} m6_sync_tx_t;

static void send_mipc6_at_sync(modem_endpoint_t *m6, uint16_t *txid_seq,
                               const char *at_cmd, bool target_synced,
                               m6_sync_tx_t *pending_tx, sph_daemon_stats_t *st)
{
    uint8_t buf[128];
    mipc_builder_t b;
    size_t tlen = 0u;
    if (!modem_ep_is_open(m6) || !at_cmd) {
        return;
    }
    uint16_t tid = (*txid_seq)++;
    if (tid == 0u || tid == MIPC_TXID_UNSOL) {
        tid = 1u;
        *txid_seq = 2u;
    }
    if (mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_SYS_AT_REQ, tid) == 0 &&
        mipc_builder_add_cstr(&b, MIPC_T_AT_STR, at_cmd) == 0 &&
        mipc_builder_finish(&b, &tlen) == 0) {
        if (modem_ep_send_msg(m6, buf, tlen) >= 0) {
            st->mipc6_tx_frames++;
            if (pending_tx) {
                pending_tx->pending = true;
                pending_tx->txid = tid;
                pending_tx->msg_id = MIPC_SYS_AT_REQ;
                pending_tx->sim_ps_id = 0u;
                pending_tx->target_synced = target_synced;
            }
        }
    }
}

static void write_status_file(const char *path, sph_session_t *sess,
                              const sph_daemon_stats_t *st,
                              const modem_endpoint_t *aud,
                              const modem_endpoint_t *sap,
                              const modem_endpoint_t *m6)
{
    char buf[1024];
    if (!path || path[0] == '\0') {
        return;
    }
    pthread_mutex_lock(&sess->lock);
    int n = snprintf(
        buf, sizeof(buf),
        "daemon=openspeechcccid\n"
        "aud_up=%d\n"
        "speech_sap_up=%d\n"
        "mipc6_up=%d\n"
        "md_alive=%d\n"
        "sap_alive=%d\n"
        "mipc6_synced=%d\n"
        "call_state=%d\n"
        "ul_muted=%d\n"
        "dl_muted=%d\n"
        "fk_incall=%d\n"
        "sample_rate=%u\n"
        "ul_frames_tx=%llu\n"
        "dl_frames_rx=%llu\n"
        "ul_bytes_tx=%llu\n"
        "dl_bytes_rx=%llu\n"
        "md_resets=%llu\n"
        "silent_guard_trips=%llu\n"
        "poll_wakeups=%llu\n"
        "reconnects=%llu\n"
        "bad_frames=%llu\n",
        modem_ep_is_open(aud) ? 1 : 0,
        modem_ep_is_open(sap) ? 1 : 0,
        modem_ep_is_open(m6) ? 1 : 0,
        sess->md_alive ? 1 : 0,
        sess->sap_alive ? 1 : 0,
        sess->mipc6_synced ? 1 : 0,
        (int)sess->call_state,
        sess->ul_muted ? 1 : 0,
        sess->dl_muted ? 1 : 0,
        sess->fk_incall_active ? 1 : 0,
        sess->codec.sample_rate,
        (unsigned long long)sess->ul_frames_tx,
        (unsigned long long)sess->dl_frames_rx,
        (unsigned long long)sess->ul_bytes_tx,
        (unsigned long long)sess->dl_bytes_rx,
        (unsigned long long)sess->md_reset_cnt,
        (unsigned long long)sess->silent_guard_trips,
        (unsigned long long)st->poll_wakeups,
        (unsigned long long)st->reconnects,
        (unsigned long long)st->bad_frames);
    pthread_mutex_unlock(&sess->lock);

    if (n > 0 && (size_t)n < sizeof(buf)) {
        (void)modem_write_file_atomic(path, buf, (size_t)n);
    }
}

static void send_err_reply(int fd, uint16_t op, uint32_t seq, int32_t err)
{
    uint8_t eb[4];
    modem_put_le32(eb, (uint32_t)err);
    (void)modem_ipc_send_frame(fd, OPENSPEECH_IPC_MAGIC, op,
                               (uint16_t)(MODEM_IPC_FLAG_RESP | MODEM_IPC_FLAG_ERROR),
                               seq, eb, 4u);
}

static void print_usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [--aud-dev SPEC] [--speech-dev SPEC] [--mipc6-dev SPEC]\n"
            "          [--ipc-sock PATH] [--lock-file PATH] [--stats-file PATH]\n"
            "          [--allow-uid UID] [--reconnect-ms MS]\n",
            prog);
}

int main(int argc, char **argv)
{
    const char *aud_spec = SPH_DEFAULT_AUD_DEV;
    const char *sap_spec = SPH_DEFAULT_SPEECH_DEV;
    const char *m6_spec = SPH_DEFAULT_MIPC6_DEV;
    const char *ipc_sock = SPH_DEFAULT_IPC_SOCK;
    const char *lock_file = NULL;
    const char *stats_file = NULL;
    int64_t allow_uid = -1;
    int reconnect_ms = 100;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--aud-dev") == 0 && i + 1 < argc) {
            aud_spec = argv[++i];
        } else if (strcmp(argv[i], "--speech-dev") == 0 && i + 1 < argc) {
            sap_spec = argv[++i];
        } else if (strcmp(argv[i], "--mipc6-dev") == 0 && i + 1 < argc) {
            m6_spec = argv[++i];
        } else if (strcmp(argv[i], "--ipc-sock") == 0 && i + 1 < argc) {
            ipc_sock = argv[++i];
        } else if (strcmp(argv[i], "--lock-file") == 0 && i + 1 < argc) {
            lock_file = argv[++i];
        } else if (strcmp(argv[i], "--stats-file") == 0 && i + 1 < argc) {
            stats_file = argv[++i];
        } else if (strcmp(argv[i], "--allow-uid") == 0 && i + 1 < argc) {
            if (modem_parse_i64_range(argv[++i], 0, (int64_t)UINT32_MAX, &allow_uid) != 0) {
                fprintf(stderr, "openspeechcccid: invalid --allow-uid\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--reconnect-ms") == 0 && i + 1 < argc) {
            int64_t rv = 0;
            if (modem_parse_i64_range(argv[++i], 0, 60000, &rv) != 0) {
                fprintf(stderr, "openspeechcccid: invalid --reconnect-ms\n");
                return 2;
            }
            reconnect_ms = (int)rv;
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

    sph_session_t sess;
    if (sph_session_init(&sess) != 0) {
        close(srv_fd);
        modem_ipc_unlink_sock(ipc_sock);
        modem_signal_pipe_close(sig_pipe);
        modem_release_lockfile(lock_fd, lock_file);
        return 1;
    }

    sph_ccci_buf_t *rx_buf = (sph_ccci_buf_t *)calloc(1u, sizeof(*rx_buf));
    sph_ccci_buf_t *tx_buf = (sph_ccci_buf_t *)calloc(1u, sizeof(*tx_buf));
    sph_ccci_buf_t *tx_buf2 = (sph_ccci_buf_t *)calloc(1u, sizeof(*tx_buf2));
    uint8_t *m6_buf = (uint8_t *)malloc(4096u);
    mipc_decoded_msg_t *m6_dec = (mipc_decoded_msg_t *)calloc(1u, sizeof(*m6_dec));
    if (!rx_buf || !tx_buf || !tx_buf2 || !m6_buf || !m6_dec) {
        free(rx_buf);
        free(tx_buf);
        free(tx_buf2);
        free(m6_buf);
        free(m6_dec);
        sph_session_destroy(&sess);
        close(srv_fd);
        modem_ipc_unlink_sock(ipc_sock);
        modem_signal_pipe_close(sig_pipe);
        modem_release_lockfile(lock_fd, lock_file);
        return 1;
    }

    modem_endpoint_t aud_ep, sap_ep, m6_ep;
    modem_ep_init(&aud_ep);
    modem_ep_init(&sap_ep);
    modem_ep_init(&m6_ep);

    bool want_aud = (aud_spec && aud_spec[0] != '\0' && strcmp(aud_spec, "none") != 0);
    bool want_sap = (sap_spec && sap_spec[0] != '\0' && strcmp(sap_spec, "none") != 0);
    bool want_m6 = (m6_spec && m6_spec[0] != '\0' && strcmp(m6_spec, "none") != 0);
    bool ever_aud = false;

    if (want_aud && modem_ep_open(&aud_ep, aud_spec) == 0) {
        ever_aud = true;
    }
    if (want_sap) {
        (void)modem_ep_open(&sap_ep, sap_spec);
    }
    if (want_m6) {
        (void)modem_ep_open(&m6_ep, m6_spec);
    }
    uint64_t next_reconn_ms = (reconnect_ms > 0)
                            ? (modem_now_monotonic_ms() + (uint64_t)reconnect_ms) : 0u;

    sph_client_t clients[MAX_IPC_CLIENTS];
    for (size_t i = 0u; i < MAX_IPC_CLIENTS; i++) {
        clients[i].fd = -1;
        clients[i].subscribed = false;
    }

    sph_daemon_stats_t st;
    memset(&st, 0, sizeof(st));
    uint16_t m6_txid = 1u;
    m6_sync_tx_t m6_pending;
    memset(&m6_pending, 0, sizeof(m6_pending));

    write_status_file(stats_file, &sess, &st, &aud_ep, &sap_ep, &m6_ep);

    bool running = true;
    while (running) {
        struct pollfd pfds[2u + 3u + MAX_IPC_CLIENTS];
        int cmap[MAX_IPC_CLIENTS];
        nfds_t nfds = 0u;
        int aud_idx = -1, sap_idx = -1, m6_idx = -1;
        size_t ncli = 0u;

        pfds[nfds].fd = sig_pipe[0];
        pfds[nfds].events = POLLIN;
        pfds[nfds++].revents = 0;

        pfds[nfds].fd = srv_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds++].revents = 0;

        if (modem_ep_is_open(&aud_ep)) {
            aud_idx = (int)nfds;
            pfds[nfds].fd = aud_ep.rx_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds++].revents = 0;
        }
        if (modem_ep_is_open(&sap_ep)) {
            sap_idx = (int)nfds;
            pfds[nfds].fd = sap_ep.rx_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds++].revents = 0;
        }
        if (modem_ep_is_open(&m6_ep)) {
            m6_idx = (int)nfds;
            pfds[nfds].fd = m6_ep.rx_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds++].revents = 0;
        }

        nfds_t cbase = nfds;
        for (size_t i = 0u; i < MAX_IPC_CLIENTS; i++) {
            if (clients[i].fd >= 0) {
                cmap[ncli++] = (int)i;
                pfds[nfds].fd = clients[i].fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds++].revents = 0;
            }
        }

        bool need_reconn = (reconnect_ms > 0) &&
            ((want_aud && !modem_ep_is_open(&aud_ep) && strncmp(aud_spec, "fd:", 3u) != 0) ||
             (want_sap && !modem_ep_is_open(&sap_ep) && strncmp(sap_spec, "fd:", 3u) != 0) ||
             (want_m6 && !modem_ep_is_open(&m6_ep) && strncmp(m6_spec, "fd:", 3u) != 0));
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
                    write_status_file(stats_file, &sess, &st, &aud_ep, &sap_ep, &m6_ep);
                }
            }
            if (!running) {
                break;
            }
        }

        if (need_reconn) {
            uint64_t now = modem_now_monotonic_ms();
            if (now >= next_reconn_ms) {
                if (want_aud && !modem_ep_is_open(&aud_ep) && strncmp(aud_spec, "fd:", 3u) != 0) {
                    if (modem_ep_open(&aud_ep, aud_spec) == 0) {
                        if (ever_aud) {
                            st.reconnects++;
                        }
                        ever_aud = true;
                    }
                }
                if (want_sap && !modem_ep_is_open(&sap_ep) && strncmp(sap_spec, "fd:", 3u) != 0) {
                    (void)modem_ep_open(&sap_ep, sap_spec);
                }
                if (want_m6 && !modem_ep_is_open(&m6_ep) && strncmp(m6_spec, "fd:", 3u) != 0) {
                    (void)modem_ep_open(&m6_ep, m6_spec);
                }
                next_reconn_ms = now + (uint64_t)reconnect_ms;
            }
        }

        if ((pfds[1].revents & POLLIN) != 0) {
            int cfd = modem_ipc_accept_checked(srv_fd, allow_uid, NULL, NULL);
            if (cfd >= 0) {
                bool placed = false;
                for (size_t i = 0u; i < MAX_IPC_CLIENTS; i++) {
                    if (clients[i].fd < 0) {
                        clients[i].fd = cfd;
                        clients[i].subscribed = false;
                        placed = true;
                        break;
                    }
                }
                if (!placed) {
                    close(cfd);
                }
            }
        }

        /* /dev/wwanD0AUD (MD CCCI speech channel) */
        if (aud_idx >= 0 && (pfds[aud_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            for (int budget = 0; budget < 64; budget++) {
                ssize_t r = modem_ep_recv_msg(&aud_ep, rx_buf->raw, SPH_CCCI_MAX_WIRE_LEN);
                if (r == -EAGAIN) {
                    if ((pfds[aud_idx].revents & (POLLHUP | POLLERR)) != 0) {
                        modem_ep_close(&aud_ep);
                        sph_session_on_link_down(&sess);
                        broadcast_state(clients, &sess);
                        if (reconnect_ms > 0) {
                            next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
                        }
                    }
                    break;
                }
                if (r == -EMSGSIZE && aud_ep.kind != MODEM_EP_FIFO_PAIR) {
                    st.bad_frames++;
                    continue;
                }
                if (r <= 0) {
                    modem_ep_close(&aud_ep);
                    sph_session_on_link_down(&sess);
                    broadcast_state(clients, &sess);
                    if (reconnect_ms > 0) {
                        next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
                    }
                    break;
                }
                st.aud_rx_frames++;
                sph_msg_t msg;
                if (sph_ccci_classify_and_decode(rx_buf->raw, (size_t)r, rx_buf, &msg) != 0) {
                    st.bad_frames++;
                    continue;
                }
                bool has_rep = false, codec_upd = false, rst = false;
                sph_call_state_t prev_st = sph_session_get_state(&sess);
                int hrc = sph_session_on_rx_msg(&sess, &msg, false, tx_buf,
                                                &has_rep, &codec_upd, &rst);
                if (hrc != 0) {
                    st.bad_frames++;
                    continue;
                }
                if (has_rep && tx_buf->wire_len > 0u) {
                    ssize_t wr = modem_ep_send_msg(&aud_ep, tx_buf->raw, tx_buf->wire_len);
                    if (wr >= 0) {
                        st.aud_tx_frames++;
                    } else {
                        /* Never leave state machine deadlocked waiting for ACK of unsent frame */
                        modem_ep_close(&aud_ep);
                        sph_session_on_link_down(&sess);
                        broadcast_state(clients, &sess);
                        if (reconnect_ms > 0) {
                            next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
                        }
                        break;
                    }
                }
                if (codec_upd) {
                    broadcast_codec(clients, &sess);
                }
                if (msg.buffer_type == (uint8_t)SPH_BUF_PAYLOAD &&
                    msg.msg_id == MSG_M2A_SPH_DL_FRAME &&
                    msg.payload_addr && msg.payload_data_size > 0u &&
                    sph_session_is_dl_unmuted(&sess)) {
                    broadcast_dl_frame(clients, msg.payload_addr, msg.payload_data_size);
                }
                if (rst || sph_session_get_state(&sess) != prev_st) {
                    broadcast_state(clients, &sess);
                }
            }
        }

        /* /dev/wwanD0Speech (sAP speech channel + 0xBABA sync frames) */
        if (sap_idx >= 0 && (pfds[sap_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            for (int budget = 0; budget < 64; budget++) {
                ssize_t r = modem_ep_recv_msg(&sap_ep, rx_buf->raw, SPH_CCCI_MAX_WIRE_LEN);
                if (r == -EAGAIN) {
                    if ((pfds[sap_idx].revents & (POLLHUP | POLLERR)) != 0) {
                        modem_ep_close(&sap_ep);
                        sph_session_on_sap_down(&sess);
                        if (reconnect_ms > 0) {
                            next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
                        }
                    }
                    break;
                }
                if (r == -EMSGSIZE && sap_ep.kind != MODEM_EP_FIFO_PAIR) {
                    st.bad_frames++;
                    continue;
                }
                if (r <= 0) {
                    modem_ep_close(&sap_ep);
                    sph_session_on_sap_down(&sess);
                    if (reconnect_ms > 0) {
                        next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
                    }
                    break;
                }
                st.sap_rx_frames++;
                sph_msg_t msg;
                if (sph_ccci_classify_and_decode(rx_buf->raw, (size_t)r, rx_buf, &msg) != 0) {
                    st.bad_frames++;
                    continue;
                }
                bool has_rep = false, codec_upd = false, rst = false;
                sph_call_state_t prev_st = sph_session_get_state(&sess);
                if (sph_session_on_rx_msg(&sess, &msg, true, tx_buf,
                                          &has_rep, &codec_upd, &rst) == 0) {
                    if (has_rep && tx_buf->wire_len > 0u) {
                        if (modem_ep_send_msg(&sap_ep, tx_buf->raw, tx_buf->wire_len) >= 0) {
                            st.sap_tx_frames++;
                        } else {
                            modem_ep_close(&sap_ep);
                            sph_session_on_sap_down(&sess);
                            if (rst || sph_session_get_state(&sess) != prev_st) {
                                broadcast_state(clients, &sess);
                            }
                            break;
                        }
                    }
                    if (codec_upd) {
                        broadcast_codec(clients, &sess);
                    }
                    if (msg.buffer_type == (uint8_t)SPH_BUF_PAYLOAD &&
                        msg.msg_id == MSG_M2A_SPH_DL_FRAME &&
                        msg.payload_addr && msg.payload_data_size > 0u &&
                        sph_session_is_dl_unmuted(&sess)) {
                        broadcast_dl_frame(clients, msg.payload_addr, msg.payload_data_size);
                    }
                    if (rst || sph_session_get_state(&sess) != prev_st) {
                        broadcast_state(clients, &sess);
                    }
                } else {
                    st.bad_frames++;
                }
            }
        }

        /* /dev/wwanD0MIPC6 (dedicated audio sideband MIPC) */
        if (m6_idx >= 0 && (pfds[m6_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            for (int budget = 0; budget < 64; budget++) {
                ssize_t r = modem_ep_recv_msg(&m6_ep, m6_buf, 4096u);
                if (r == -EAGAIN) {
                    if ((pfds[m6_idx].revents & (POLLHUP | POLLERR)) != 0) {
                        modem_ep_close(&m6_ep);
                        m6_pending.pending = false;
                        sph_session_on_mipc6_down(&sess);
                        if (reconnect_ms > 0) {
                            next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
                        }
                    }
                    break;
                }
                if (r == -EMSGSIZE && m6_ep.kind != MODEM_EP_FIFO_PAIR) {
                    st.bad_frames++;
                    continue;
                }
                if (r <= 0) {
                    modem_ep_close(&m6_ep);
                    m6_pending.pending = false;
                    sph_session_on_mipc6_down(&sess);
                    if (reconnect_ms > 0) {
                        next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
                    }
                    break;
                }
                st.mipc6_rx_frames++;
                if (mipc_decode_frame(m6_buf, (size_t)r, m6_dec) == 0) {
                    uint32_t rcode = 0u;
                    const mipc_tlv_view_t *at_tv = mipc_find_tlv(m6_dec, MIPC_T_AT_STR);
                    bool at_ok = (at_tv != NULL &&
                                  !at_tv->is_array &&
                                  at_tv->wire_len > 0u &&
                                  at_tv->body_len >= 2u &&
                                  at_tv->val[at_tv->body_len - 1u] == 0u &&
                                  mipc_at_response_is_ok((const char *)at_tv->val,
                                                         (size_t)at_tv->body_len - 1u));
                    if (m6_pending.pending &&
                        mipc_validate_response(m6_dec, m6_pending.txid, m6_pending.msg_id,
                                               m6_pending.sim_ps_id, true, &rcode) == 0 &&
                        at_ok) {
                        bool next_sync = m6_pending.target_synced;
                        m6_pending.pending = false;
                        pthread_mutex_lock(&sess.lock);
                        sess.mipc6_synced = next_sync;
                        pthread_mutex_unlock(&sess.lock);
                    } else if (m6_pending.pending &&
                               mipc_validate_response(m6_dec, m6_pending.txid, m6_pending.msg_id,
                                                      m6_pending.sim_ps_id, false, NULL) == 0) {
                        /* Matching response failed strict result or canonical AT OK check */
                        m6_pending.pending = false;
                        st.bad_frames++;
                        pthread_mutex_lock(&sess.lock);
                        sess.mipc6_synced = false;
                        pthread_mutex_unlock(&sess.lock);
                    } else if (!mipc_msg_is_unsolicited(m6_dec->hdr.msg_id)) {
                        st.bad_frames++;
                    }
                } else {
                    st.bad_frames++;
                }
            }
        }

        /* IPC commands from Apache-2.0 audio HAL / RIL coordinator */
        for (size_t c = 0u; c < ncli; c++) {
            short rev = pfds[cbase + c].revents;
            int si = cmap[c];
            int cfd = clients[si].fd;
            if (cfd < 0 || (rev & (POLLIN | POLLHUP | POLLERR)) == 0) {
                continue;
            }
            modem_ipc_hdr_t ih;
            ssize_t r = modem_ipc_recv_frame(cfd, OPENSPEECH_IPC_MAGIC, &ih,
                                             m6_buf, 4096u);
            if (r == 0 || (r < 0 && r != -EAGAIN && r != -EBADMSG && r != -EMSGSIZE)) {
                close(cfd);
                clients[si].fd = -1;
                clients[si].subscribed = false;
                continue;
            }
            if (r == -EAGAIN) {
                if ((rev & (POLLHUP | POLLERR)) != 0) {
                    close(cfd);
                    clients[si].fd = -1;
                    clients[si].subscribed = false;
                }
                continue;
            }
            if (r < 0) {
                send_err_reply(cfd, 0u, 0u, (int32_t)r);
                continue;
            }

            switch (ih.opcode) {
            case OPENSPEECH_IPC_PING: {
                uint8_t ok = 1u;
                (void)modem_ipc_send_frame(cfd, OPENSPEECH_IPC_MAGIC, OPENSPEECH_IPC_PING,
                                           MODEM_IPC_FLAG_RESP, ih.seq, &ok, 1u);
                break;
            }
            case OPENSPEECH_IPC_SUBSCRIBE: {
                uint8_t sub = (ih.payload_len >= 1u) ? (m6_buf[0] != 0u ? 1u : 0u) : 1u;
                clients[si].subscribed = (sub != 0u);
                (void)modem_ipc_send_frame(cfd, OPENSPEECH_IPC_MAGIC,
                                           OPENSPEECH_IPC_SUBSCRIBE, MODEM_IPC_FLAG_RESP,
                                           ih.seq, &sub, 1u);
                break;
            }
            case OPENSPEECH_IPC_GET_STATUS: {
                char sbuf[512];
                pthread_mutex_lock(&sess.lock);
                int sn = snprintf(sbuf, sizeof(sbuf),
                                  "state=%d ul_m=%d dl_m=%d fk=%d sr=%u ul=%llu dl=%llu alive=%d sap=%d m6=%d reconn=%llu",
                                  (int)sess.call_state, sess.ul_muted ? 1 : 0,
                                  sess.dl_muted ? 1 : 0, sess.fk_incall_active ? 1 : 0,
                                  sess.codec.sample_rate,
                                  (unsigned long long)sess.ul_frames_tx,
                                  (unsigned long long)sess.dl_frames_rx,
                                  sess.md_alive ? 1 : 0, sess.sap_alive ? 1 : 0,
                                  sess.mipc6_synced ? 1 : 0,
                                  (unsigned long long)st.reconnects);
                pthread_mutex_unlock(&sess.lock);
                if (sn > 0 && (size_t)sn < sizeof(sbuf)) {
                    (void)modem_ipc_send_frame(cfd, OPENSPEECH_IPC_MAGIC,
                                               OPENSPEECH_IPC_GET_STATUS, MODEM_IPC_FLAG_RESP,
                                               ih.seq, (const uint8_t *)sbuf, (uint32_t)sn);
                }
                break;
            }
            case OPENSPEECH_IPC_CALL_OPEN: {
                if (!modem_ep_is_open(&aud_ep)) {
                    send_err_reply(cfd, ih.opcode, ih.seq, -ENOTCONN);
                    break;
                }
                uint16_t mode = (ih.payload_len >= 2u) ? modem_get_le16(m6_buf) : 0u;
                int orc = sph_session_request_on(&sess, mode, tx_buf);
                if (orc != 0) {
                    send_err_reply(cfd, ih.opcode, ih.seq, orc);
                    break;
                }
                ssize_t w = modem_ep_send_msg(&aud_ep, tx_buf->raw, tx_buf->wire_len);
                if (w < 0) {
                    if (w == -EPIPE || w == -ECONNRESET || w == -ENODEV) {
                        modem_ep_close(&aud_ep);
                        sph_session_on_link_down(&sess);
                        broadcast_state(clients, &sess);
                        if (reconnect_ms > 0) {
                            next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
                        }
                    } else {
                        sph_session_cancel_pending_on(&sess);
                    }
                    send_err_reply(cfd, ih.opcode, ih.seq, (int32_t)w);
                    break;
                }
                st.aud_tx_frames++;
                send_mipc6_at_sync(&m6_ep, &m6_txid, "AT+ESPEECH=1", true, &m6_pending, &st);
                uint8_t ok = 1u;
                (void)modem_ipc_send_frame(cfd, OPENSPEECH_IPC_MAGIC, ih.opcode,
                                           MODEM_IPC_FLAG_RESP, ih.seq, &ok, 1u);
                break;
            }
            case OPENSPEECH_IPC_CALL_CLOSE: {
                if (!modem_ep_is_open(&aud_ep)) {
                    sph_session_on_link_down(&sess);
                    send_err_reply(cfd, ih.opcode, ih.seq, -ENOTCONN);
                    break;
                }
                int crc = sph_session_request_off(&sess, tx_buf);
                if (crc != 0) {
                    send_err_reply(cfd, ih.opcode, ih.seq, crc);
                    break;
                }
                ssize_t w = modem_ep_send_msg(&aud_ep, tx_buf->raw, tx_buf->wire_len);
                if (w < 0) {
                    if (w == -EPIPE || w == -ECONNRESET || w == -ENODEV) {
                        modem_ep_close(&aud_ep);
                        if (reconnect_ms > 0) {
                            next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
                        }
                    }
                    sph_session_on_link_down(&sess);
                    broadcast_state(clients, &sess);
                    send_err_reply(cfd, ih.opcode, ih.seq, (int32_t)w);
                    break;
                }
                st.aud_tx_frames++;
                send_mipc6_at_sync(&m6_ep, &m6_txid, "AT+ESPEECH=0", false, &m6_pending, &st);
                uint8_t ok = 1u;
                (void)modem_ipc_send_frame(cfd, OPENSPEECH_IPC_MAGIC, ih.opcode,
                                           MODEM_IPC_FLAG_RESP, ih.seq, &ok, 1u);
                broadcast_state(clients, &sess);
                break;
            }
            case OPENSPEECH_IPC_SET_MUTE: {
                if (ih.payload_len != 2u || !modem_ep_is_open(&aud_ep)) {
                    send_err_reply(cfd, ih.opcode, ih.seq,
                                   !modem_ep_is_open(&aud_ep) ? -ENOTCONN : -EINVAL);
                    break;
                }
                pthread_mutex_lock(&sess.lock);
                bool prev_ul = sess.ul_muted;
                bool prev_dl = sess.dl_muted;
                sph_call_state_t prev_st = sess.call_state;
                pthread_mutex_unlock(&sess.lock);
                int mrc = sph_session_request_mute(&sess, m6_buf[0] != 0u, m6_buf[1] != 0u,
                                                   tx_buf, tx_buf2);
                if (mrc != 0) {
                    send_err_reply(cfd, ih.opcode, ih.seq, mrc);
                    break;
                }
                ssize_t w1 = modem_ep_send_msg(&aud_ep, tx_buf->raw, tx_buf->wire_len);
                ssize_t w2 = (w1 >= 0) ? modem_ep_send_msg(&aud_ep, tx_buf2->raw, tx_buf2->wire_len) : w1;
                if (w1 >= 0) {
                    st.aud_tx_frames++;
                }
                if (w2 >= 0) {
                    st.aud_tx_frames++;
                } else {
                    if (w2 == -EPIPE || w2 == -ECONNRESET || w2 == -ENODEV) {
                        modem_ep_close(&aud_ep);
                        sph_session_on_link_down(&sess);
                        broadcast_state(clients, &sess);
                        if (reconnect_ms > 0) {
                            next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
                        }
                    } else if (w1 < 0) {
                        sph_session_restore_mute(&sess, prev_ul, prev_dl, prev_st);
                    } else {
                        /* UL cmd succeeded, DL cmd failed with transient error */
                        sph_call_state_t partial_st = ((m6_buf[0] != 0u) || prev_dl)
                                                    ? SPH_CALL_ACTIVE_MUTED : SPH_CALL_ACTIVE_UNMUTED;
                        sph_session_restore_mute(&sess, m6_buf[0] != 0u, prev_dl, partial_st);
                        broadcast_state(clients, &sess);
                    }
                    send_err_reply(cfd, ih.opcode, ih.seq, (int32_t)w2);
                    break;
                }
                uint8_t ok = 1u;
                (void)modem_ipc_send_frame(cfd, OPENSPEECH_IPC_MAGIC, ih.opcode,
                                           MODEM_IPC_FLAG_RESP, ih.seq, &ok, 1u);
                broadcast_state(clients, &sess);
                break;
            }
            case OPENSPEECH_IPC_SEND_UL: {
                if (!modem_ep_is_open(&aud_ep)) {
                    send_err_reply(cfd, ih.opcode, ih.seq, -ENOTCONN);
                    break;
                }
                if (ih.payload_len == 0u || ih.payload_len > SPH_CCCI_MAX_PAYLOAD_TX) {
                    send_err_reply(cfd, ih.opcode, ih.seq, -EMSGSIZE);
                    break;
                }
                int prc = sph_session_prepare_ul_frame(&sess, m6_buf, (uint16_t)ih.payload_len,
                                                       1u, tx_buf);
                if (prc != 0) {
                    send_err_reply(cfd, ih.opcode, ih.seq, prc);
                    break;
                }
                ssize_t w = modem_ep_send_msg(&aud_ep, tx_buf->raw, tx_buf->wire_len);
                if (w < 0) {
                    sph_session_uncount_ul_frame(&sess, (uint16_t)ih.payload_len);
                    if (w == -EPIPE || w == -ECONNRESET || w == -ENODEV) {
                        modem_ep_close(&aud_ep);
                        sph_session_on_link_down(&sess);
                        broadcast_state(clients, &sess);
                        if (reconnect_ms > 0) {
                            next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
                        }
                    }
                    send_err_reply(cfd, ih.opcode, ih.seq, (int32_t)w);
                    break;
                }
                st.aud_tx_frames++;
                uint8_t ok = 1u;
                (void)modem_ipc_send_frame(cfd, OPENSPEECH_IPC_MAGIC, ih.opcode,
                                           MODEM_IPC_FLAG_RESP, ih.seq, &ok, 1u);
                break;
            }
            default:
                send_err_reply(cfd, ih.opcode, ih.seq, -ENOSYS);
                break;
            }
        }
    }

    write_status_file(stats_file, &sess, &st, &aud_ep, &sap_ep, &m6_ep);
    for (size_t i = 0u; i < MAX_IPC_CLIENTS; i++) {
        if (clients[i].fd >= 0) {
            close(clients[i].fd);
        }
    }
    modem_ep_close(&aud_ep);
    modem_ep_close(&sap_ep);
    modem_ep_close(&m6_ep);
    free(rx_buf);
    free(tx_buf);
    free(tx_buf2);
    free(m6_buf);
    free(m6_dec);
    sph_session_destroy(&sess);
    close(srv_fd);
    modem_ipc_unlink_sock(ipc_sock);
    modem_signal_pipe_close(sig_pipe);
    modem_release_lockfile(lock_fd, lock_file);
    return 0;
}
