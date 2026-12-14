/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * openmipc_hril_adapter.c - Independent HarmonyOS HRil <-> OpenMIPC (MTK T800)
 * protocol adapter, ABI projection helpers, and thread-safe state machine.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "openmipc_hril_adapter.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

#define HRIL_MAX_QUEUED_IND 32u

/* =========================================================================
 * Internal validation & TLV helpers
 * ========================================================================= */

static bool valid_slot(uint8_t slot_id)
{
    return slot_id < OPENMIPC_HRIL_MAX_SLOTS;
}

static bool valid_sim_state(int32_t st)
{
    return st == OPENMIPC_HRIL_SIM_UNKNOWN ||
           st == OPENMIPC_HRIL_SIM_NOT_INSERTED ||
           st == OPENMIPC_HRIL_SIM_READY ||
           st == OPENMIPC_HRIL_SIM_PIN ||
           st == OPENMIPC_HRIL_SIM_PUK ||
           st == OPENMIPC_HRIL_SIM_NETWORK_LOCK;
}

static bool valid_reg_status(int32_t st)
{
    return st >= OPENMIPC_HRIL_REG_NO_REG && st <= OPENMIPC_HRIL_REG_ROAMING;
}

static bool valid_radio_tech(int32_t tech)
{
    return tech >= OPENMIPC_HRIL_TECH_UNKNOWN && tech <= OPENMIPC_HRIL_TECH_NR;
}

static bool valid_call_state(int32_t st)
{
    return st >= OPENMIPC_HRIL_CALL_ACTIVE && st <= OPENMIPC_HRIL_CALL_DISCONNECTED;
}

static bool valid_rsrp(int32_t v)
{
    return v == OPENMIPC_HRIL_SIG_INVALID || (v >= -156 && v <= -20);
}

static bool valid_rsrq(int32_t v)
{
    return v == OPENMIPC_HRIL_SIG_INVALID || (v >= -45 && v <= 20);
}

static bool valid_lte_snr(int32_t v)
{
    /* 3GPP / HarmonyOS LTE RSSNR in 0.1 dB units: [-20.0 dB, +30.0 dB] */
    return v == OPENMIPC_HRIL_SIG_INVALID || (v >= -200 && v <= 300);
}

static bool valid_nr_sinr(int32_t v)
{
    /* 3GPP TS 38.133 NR SS-SINR (dB or 0.1 dB scaled) */
    return v == OPENMIPC_HRIL_SIG_INVALID || (v >= -230 && v <= 500);
}

static bool valid_rxlev(int32_t v)
{
    return v == OPENMIPC_HRIL_SIG_INVALID || (v >= 0 && v <= 99);
}

static bool is_hex_str_even(const char *s, size_t min_len, size_t max_len)
{
    size_t n;
    if (!s) {
        return false;
    }
    n = strnlen(s, max_len + 1u);
    if (n < min_len || n > max_len || (n & 1u) != 0u) {
        return false;
    }
    for (size_t i = 0u; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

static bool valid_apn_str(const char *s)
{
    size_t n;
    if (!s || s[0] == '\0') {
        return false;
    }
    n = strnlen(s, OPENMIPC_HRIL_MAX_APN_LEN + 1u);
    if (n == 0u || n > OPENMIPC_HRIL_MAX_APN_LEN) {
        return false;
    }
    for (size_t i = 0u; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) {
            return false;
        }
    }
    return true;
}

static bool valid_pdp_proto(const char *s)
{
    if (!s) {
        return false;
    }
    return strcmp(s, "IP") == 0 || strcmp(s, "IPV6") == 0 || strcmp(s, "IPV4V6") == 0;
}

static bool valid_dial_number(const char *s)
{
    size_t n;
    if (!s || s[0] == '\0') {
        return false;
    }
    n = strnlen(s, OPENMIPC_HRIL_MAX_NUM_LEN + 1u);
    if (n == 0u || n > OPENMIPC_HRIL_MAX_NUM_LEN) {
        return false;
    }
    for (size_t i = 0u; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= '0' && c <= '9') || c == '+' || c == '*' || c == '#' ||
              c == ',' || c == ';' || (c >= 'A' && c <= 'D') || (c >= 'a' && c <= 'd'))) {
            return false;
        }
    }
    return true;
}

static int tlv_view_get_u8(const mipc_tlv_view_t *tv, uint8_t *out)
{
    if (!tv || tv->body_len < 1u) {
        return -ENOENT;
    }
    *out = tv->val[0];
    return 0;
}

static int tlv_view_get_u16(const mipc_tlv_view_t *tv, uint16_t *out)
{
    if (!tv || tv->body_len < 2u) {
        return -ENOENT;
    }
    *out = modem_get_le16(tv->val);
    return 0;
}

static int tlv_view_get_u32(const mipc_tlv_view_t *tv, uint32_t *out)
{
    if (!tv || tv->body_len < 4u) {
        return -ENOENT;
    }
    *out = modem_get_le32(tv->val);
    return 0;
}

static int tlv_view_get_safe_str(const mipc_tlv_view_t *tv, char *dst, size_t cap)
{
    size_t len;
    if (!dst || cap == 0u) {
        return -EINVAL;
    }
    dst[0] = '\0';
    if (!tv || tv->body_len == 0u) {
        return -ENOENT;
    }
    const void *nul = memchr(tv->val, '\0', tv->body_len);
    len = nul ? (size_t)((const uint8_t *)nul - tv->val) : (size_t)tv->body_len;
    if (len >= cap) {
        return -ENAMETOOLONG;
    }
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = tv->val[i];
        if (c < 0x20u || c == 0x7Fu) {
            return -EBADMSG;
        }
    }
    if (len > 0u) {
        memcpy(dst, tv->val, len);
    }
    dst[len] = '\0';
    return 0;
}

static int tlv_get_u8(const mipc_decoded_msg_t *msg, uint16_t key, uint8_t *out)
{
    return tlv_view_get_u8(mipc_find_tlv(msg, key), out);
}

static int tlv_get_u32(const mipc_decoded_msg_t *msg, uint16_t key, uint32_t *out)
{
    return tlv_view_get_u32(mipc_find_tlv(msg, key), out);
}

static int tlv_get_i32(const mipc_decoded_msg_t *msg, uint16_t key, int32_t *out)
{
    uint32_t u = 0u;
    int rc = tlv_get_u32(msg, key, &u);
    if (rc != 0) {
        return rc;
    }
    *out = (int32_t)u;
    return 0;
}

static int tlv_get_u64(const mipc_decoded_msg_t *msg, uint16_t key, uint64_t *out)
{
    const mipc_tlv_view_t *tv = mipc_find_tlv(msg, key);
    if (!tv || tv->body_len < 8u) {
        return -ENOENT;
    }
    uint64_t lo = (uint64_t)modem_get_le32(tv->val);
    uint64_t hi = (uint64_t)modem_get_le32(tv->val + 4u);
    *out = lo | (hi << 32);
    return 0;
}

static int tlv_get_safe_str(const mipc_decoded_msg_t *msg, uint16_t key,
                            char *dst, size_t cap)
{
    return tlv_view_get_safe_str(mipc_find_tlv(msg, key), dst, cap);
}

static int err_to_hril_code(int rc)
{
    if (rc == 0) {
        return OPENMIPC_HRIL_ERR_SUCCESS;
    }
    switch (-rc) {
    case EINVAL:
    case ERANGE:
    case ENAMETOOLONG:
        return OPENMIPC_HRIL_ERR_INVALID_PARAMETER;
    case ENOMEM:
    case ENOSPC:
        return OPENMIPC_HRIL_ERR_MEMORY_FULL;
    case EBADMSG:
    case EPROTO:
        return OPENMIPC_HRIL_ERR_INVALID_RESPONSE;
    case ENOTCONN:
    case ECONNRESET:
    case ECONNREFUSED:
    case EPIPE:
    case EPERM:
    case EACCES:
    case ENOENT:
        return OPENMIPC_HRIL_ERR_RADIO_NOT_AVAILABLE;
    case ETIMEDOUT:
    case EIO:
        return OPENMIPC_HRIL_ERR_CMD_SEND_FAILURE;
    default:
        return OPENMIPC_HRIL_ERR_GENERIC_FAILURE;
    }
}

static void init_slot_defaults(openmipc_hril_slot_state_t *st)
{
    memset(st, 0, sizeof(*st));
    st->radio_state = OPENMIPC_HRIL_RADIO_UNAVAILABLE;
    st->sim.sim_state = OPENMIPC_HRIL_SIM_UNKNOWN;
    st->sim.sim_type = OPENMIPC_HRIL_SIM_TYPE_UNKNOWN;
    (void)modem_copy_str(st->sim.iccid_redacted, sizeof(st->sim.iccid_redacted), "[UNSET]");
    (void)modem_copy_str(st->sim.imsi_redacted, sizeof(st->sim.imsi_redacted), "[UNSET]");

    st->signal.gw_rxlev = OPENMIPC_HRIL_SIG_INVALID;
    st->signal.gw_ber = OPENMIPC_HRIL_SIG_INVALID;
    st->signal.cdma_rssi = OPENMIPC_HRIL_SIG_INVALID;
    st->signal.cdma_ecno = OPENMIPC_HRIL_SIG_INVALID;
    st->signal.wcdma_rxlev = OPENMIPC_HRIL_SIG_INVALID;
    st->signal.wcdma_ecio = OPENMIPC_HRIL_SIG_INVALID;
    st->signal.wcdma_rscp = OPENMIPC_HRIL_SIG_INVALID;
    st->signal.wcdma_ber = OPENMIPC_HRIL_SIG_INVALID;
    st->signal.lte_rxlev = OPENMIPC_HRIL_SIG_INVALID;
    st->signal.lte_rsrp = OPENMIPC_HRIL_SIG_INVALID;
    st->signal.lte_rsrq = OPENMIPC_HRIL_SIG_INVALID;
    st->signal.lte_snr = OPENMIPC_HRIL_SIG_INVALID;
    st->signal.tdscdma_rscp = OPENMIPC_HRIL_SIG_INVALID;
    st->signal.nr_rsrp = OPENMIPC_HRIL_SIG_INVALID;
    st->signal.nr_rsrq = OPENMIPC_HRIL_SIG_INVALID;
    st->signal.nr_sinr = OPENMIPC_HRIL_SIG_INVALID;

    st->reg.cs_reg_status = OPENMIPC_HRIL_REG_NO_REG;
    st->reg.cs_radio_tech = OPENMIPC_HRIL_TECH_UNKNOWN;
    st->reg.ps_reg_status = OPENMIPC_HRIL_REG_NO_REG;
    st->reg.ps_radio_tech = OPENMIPC_HRIL_TECH_UNKNOWN;
    st->last_cell_ps_tech = OPENMIPC_HRIL_TECH_UNKNOWN;
    st->xcap_wfc.wfc_state = WFC_STATE_IDLE;
    st->xcap_wfc.wfc_rat = WFC_RAT_NONE;
}

/* =========================================================================
 * Public Configuration, Lifecycle, Isolation Gate & Redaction
 * ========================================================================= */

void openmipc_hril_config_default(openmipc_hril_config_t *cfg)
{
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    (void)modem_copy_str(cfg->mipc_sock_path, sizeof(cfg->mipc_sock_path), MIPC_DEFAULT_IPC_SOCK);
    (void)modem_copy_str(cfg->enable_flag_path, sizeof(cfg->enable_flag_path),
                         OPENMIPC_HRIL_DEFAULT_FLAG_PATH);
    cfg->force_enable = false;
    cfg->rpc_timeout_ms = 3000u;
    cfg->expected_peer_uid = -1;
}

int openmipc_hril_ctx_init(openmipc_hril_ctx_t *ctx, const openmipc_hril_config_t *cfg)
{
    if (!ctx) {
        return -EINVAL;
    }
    memset(ctx, 0, sizeof(*ctx));
    if (cfg) {
        ctx->cfg = *cfg;
    } else {
        openmipc_hril_config_default(&ctx->cfg);
    }
    if (ctx->cfg.mipc_sock_path[0] == '\0') {
        (void)modem_copy_str(ctx->cfg.mipc_sock_path, sizeof(ctx->cfg.mipc_sock_path),
                             MIPC_DEFAULT_IPC_SOCK);
    }
    if (ctx->cfg.rpc_timeout_ms == 0u || ctx->cfg.rpc_timeout_ms > 120000u) {
        ctx->cfg.rpc_timeout_ms = 3000u;
    }
    if (pthread_mutex_init(&ctx->lock, NULL) != 0) {
        return -ENOMEM;
    }
    ctx->mipc_fd = -1;
    ctx->next_seq = 1u;
    for (size_t s = 0u; s < OPENMIPC_HRIL_MAX_SLOTS; s++) {
        init_slot_defaults(&ctx->slots[s]);
    }
    ctx->initialized = true;
    return 0;
}

void openmipc_hril_ctx_destroy(openmipc_hril_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized) {
        return;
    }
    pthread_mutex_lock(&ctx->lock);
    if (ctx->mipc_fd >= 0) {
        close(ctx->mipc_fd);
        ctx->mipc_fd = -1;
    }
    ctx->connected = false;
    ctx->subscribed = false;
    ctx->modem_link_up = false;
    ctx->evt_cb = NULL;
    ctx->evt_user = NULL;
    for (size_t s = 0u; s < OPENMIPC_HRIL_MAX_SLOTS; s++) {
        modem_secure_zero(&ctx->slots[s], sizeof(ctx->slots[s]));
    }
    pthread_mutex_unlock(&ctx->lock);
    (void)pthread_mutex_destroy(&ctx->lock);
    modem_secure_zero(ctx, sizeof(*ctx));
}

void openmipc_hril_set_evt_callback(openmipc_hril_ctx_t *ctx,
                                    openmipc_hril_evt_cb_t cb, void *user_ctx)
{
    if (!ctx || !ctx->initialized) {
        return;
    }
    pthread_mutex_lock(&ctx->lock);
    ctx->evt_cb = cb;
    ctx->evt_user = user_ctx;
    pthread_mutex_unlock(&ctx->lock);
}

bool openmipc_hril_flag_enabled(const char *flag_path)
{
    int dirfd = -1;
    char base[256];
    int fd;
    struct stat st;
    char buf[18];
    size_t total = 0u;

    if (!flag_path || flag_path[0] == '\0') {
        return false;
    }
    if (modem_open_parent_dir_nofollow(flag_path, &dirfd, base, sizeof(base)) != 0) {
        return false;
    }
    fd = openat(dirfd, base, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    close(dirfd);
    if (fd < 0) {
        return false;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 16) {
        close(fd);
        return false;
    }
    memset(buf, 0, sizeof(buf));
    while (total < 17u) {
        ssize_t n = read(fd, buf + total, 17u - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return false;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);
    if (total == 0u || total > 16u || memchr(buf, '\0', total) != NULL) {
        return false;
    }
    while (total > 0u && (buf[total - 1u] == '\n' || buf[total - 1u] == '\r')) {
        total--;
    }
    return (total == 1u && buf[0] == '1');
}

bool openmipc_hril_is_runtime_enabled(const openmipc_hril_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized) {
        return false;
    }
    if (ctx->cfg.force_enable) {
        return true;
    }
    return openmipc_hril_flag_enabled(ctx->cfg.enable_flag_path);
}

int openmipc_hril_redact_id(const char *raw, char *out, size_t cap)
{
    size_t n;
    if (!out || cap < 12u) {
        return -EINVAL;
    }
    if (!raw || raw[0] == '\0') {
        return modem_copy_str(out, cap, "[REDACTED]");
    }
    n = strnlen(raw, 64u);
    if (n < 7u) {
        return modem_copy_str(out, cap, "[REDACTED]");
    }
    int w = snprintf(out, cap, "%.4s****%.2s", raw, raw + (n - 2u));
    if (w <= 0 || (size_t)w >= cap) {
        out[0] = '\0';
        return -ENOSPC;
    }
    return 0;
}

/* =========================================================================
 * Northbound 24B DJSC Wire Header Codec
 * ========================================================================= */

int openmipc_hril_encode_sc_hdr24(uint8_t out[OPENMIPC_HRIL_SC_HDR24_SIZE],
                                  const openmipc_hril_sc_hdr24_t *h)
{
    if (!out || !h || h->payload_len > OPENMIPC_HRIL_SC_MAX_INLINE) {
        return -EINVAL;
    }
    modem_put_le32(out + 0x00u, h->magic);
    modem_put_le16(out + 0x04u, h->version);
    out[0x06u] = h->subsys;
    out[0x07u] = h->fd_count;
    modem_put_le16(out + 0x08u, h->opcode);
    modem_put_le16(out + 0x0Au, h->flags);
    modem_put_le32(out + 0x0Cu, h->seq_id);
    modem_put_le32(out + 0x10u, (uint32_t)h->status);
    modem_put_le32(out + 0x14u, h->payload_len);
    return 0;
}

int openmipc_hril_decode_sc_hdr24(const uint8_t *in, size_t len,
                                  openmipc_hril_sc_hdr24_t *out)
{
    if (!in || !out || len < OPENMIPC_HRIL_SC_HDR24_SIZE) {
        return -EBADMSG;
    }
    out->magic = modem_get_le32(in + 0x00u);
    out->version = modem_get_le16(in + 0x04u);
    out->subsys = in[0x06u];
    out->fd_count = in[0x07u];
    out->opcode = modem_get_le16(in + 0x08u);
    out->flags = modem_get_le16(in + 0x0Au);
    out->seq_id = modem_get_le32(in + 0x0Cu);
    out->status = (int32_t)modem_get_le32(in + 0x10u);
    out->payload_len = modem_get_le32(in + 0x14u);

    if (out->magic != OPENMIPC_HRIL_SC_MAGIC ||
        out->version != OPENMIPC_HRIL_SC_VERSION ||
        out->subsys != OPENMIPC_HRIL_SC_SUBSYS_RIL ||
        out->fd_count != 0u ||
        out->payload_len > OPENMIPC_HRIL_SC_MAX_INLINE) {
        return -EBADMSG;
    }
    return 0;
}

int openmipc_hril_send_sc_frame(int fd, const openmipc_hril_sc_hdr24_t *h,
                                const void *payload)
{
    uint8_t hbuf[OPENMIPC_HRIL_SC_HDR24_SIZE];
    struct iovec iov[2];
    struct msghdr mh;
    if (fd < 0 || !h || (h->payload_len > 0u && !payload)) {
        return -EINVAL;
    }
    if (openmipc_hril_encode_sc_hdr24(hbuf, h) != 0) {
        return -EINVAL;
    }
    iov[0].iov_base = hbuf;
    iov[0].iov_len = sizeof(hbuf);
    iov[1].iov_base = (void *)(uintptr_t)payload;
    iov[1].iov_len = h->payload_len;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = iov;
    mh.msg_iovlen = (h->payload_len > 0u) ? 2u : 1u;

    for (;;) {
        ssize_t w = sendmsg(fd, &mh, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return (errno == EWOULDBLOCK) ? -EAGAIN : -errno;
        }
        if ((size_t)w != sizeof(hbuf) + (size_t)h->payload_len) {
            return -EIO;
        }
        return 0;
    }
}

ssize_t openmipc_hril_recv_sc_frame(int fd, openmipc_hril_sc_hdr24_t *out_hdr,
                                    uint8_t *payload_buf, size_t payload_cap)
{
    uint8_t hbuf[OPENMIPC_HRIL_SC_HDR24_SIZE];
    struct iovec iov[2];
    union {
        struct cmsghdr align;
        uint8_t buf[CMSG_SPACE(sizeof(int) * 8u)];
    } cmsg_u;
    struct msghdr mh;
    int rx_flags = MSG_DONTWAIT;
    bool has_cmsg_fd = false;
    ssize_t r;

#ifdef MSG_CMSG_CLOEXEC
    rx_flags |= MSG_CMSG_CLOEXEC;
#endif
    if (fd < 0 || !out_hdr || (payload_cap > 0u && !payload_buf)) {
        return -EINVAL;
    }
    iov[0].iov_base = hbuf;
    iov[0].iov_len = sizeof(hbuf);
    iov[1].iov_base = payload_buf;
    iov[1].iov_len = payload_cap;
    memset(&cmsg_u, 0, sizeof(cmsg_u));
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = iov;
    mh.msg_iovlen = (payload_cap > 0u) ? 2u : 1u;
    mh.msg_control = cmsg_u.buf;
    mh.msg_controllen = sizeof(cmsg_u.buf);

    for (;;) {
        r = recvmsg(fd, &mh, rx_flags);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return (errno == EWOULDBLOCK) ? -EAGAIN : -errno;
        }
        break;
    }

    /* Fail-closed: close any unexpected SCM_RIGHTS fds so zero fds ever leak */
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsign-compare"
#endif
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm != NULL; cm = CMSG_NXTHDR(&mh, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
            (size_t)cm->cmsg_len >= (size_t)CMSG_LEN(0u)) {
            size_t fbytes = (size_t)cm->cmsg_len - (size_t)CMSG_LEN(0u);
            size_t nfd = fbytes / sizeof(int);
            const uint8_t *fp = (const uint8_t *)CMSG_DATA(cm);
            for (size_t k = 0u; k < nfd; k++) {
                int ufd = -1;
                memcpy(&ufd, fp + k * sizeof(int), sizeof(int));
                if (ufd >= 0) {
                    close(ufd);
                }
                has_cmsg_fd = true;
            }
        }
    }
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

    if (r == 0) {
        return 0;
    }
    if (has_cmsg_fd || (mh.msg_flags & MSG_CTRUNC) != 0) {
        return -EBADMSG;
    }
    if ((mh.msg_flags & MSG_TRUNC) != 0) {
        return -EMSGSIZE;
    }
    if ((size_t)r < OPENMIPC_HRIL_SC_HDR24_SIZE) {
        return -EBADMSG;
    }
    if (openmipc_hril_decode_sc_hdr24(hbuf, sizeof(hbuf), out_hdr) != 0) {
        return -EBADMSG;
    }
    if (out_hdr->payload_len > payload_cap ||
        (size_t)r != OPENMIPC_HRIL_SC_HDR24_SIZE + (size_t)out_hdr->payload_len) {
        return -EBADMSG;
    }
    return r;
}

/* =========================================================================
 * Pure Offline MIPC Business Codec Helpers
 * ========================================================================= */

int openmipc_hril_encode_radio_power_req(uint8_t slot_id, uint16_t txid, bool power_on,
                                         uint8_t *buf, size_t cap, size_t *out_len)
{
    mipc_builder_t b;
    int rc;
    if (!valid_slot(slot_id) || !buf || !out_len) {
        return -EINVAL;
    }
    rc = mipc_builder_init(&b, buf, cap, slot_id, MIPC_SYS_SET_RADIO_POWER_REQ, txid);
    if (rc != 0) {
        return rc;
    }
    rc = mipc_builder_add_u8(&b, HRIL_MIPC_T_RADIO_POWER, power_on ? 1u : 0u);
    if (rc != 0) {
        return rc;
    }
    return mipc_builder_finish(&b, out_len);
}

int openmipc_hril_decode_radio_power_rsp(const uint8_t *buf, size_t len,
                                         int32_t *out_radio_state, int32_t *out_err)
{
    mipc_decoded_msg_t msg;
    uint32_t res = 0u;
    uint8_t rstate = 0u;
    int rc;

    if (!buf || !out_radio_state) {
        return -EINVAL;
    }
    rc = mipc_decode_frame(buf, len, &msg);
    if (rc != 0) {
        return rc;
    }
    if (msg.hdr.msg_id != MIPC_SYS_SET_RADIO_POWER_REQ &&
        msg.hdr.msg_id != MIPC_SYS_GET_RADIO_POWER_REQ &&
        msg.hdr.msg_id != MIPC_SYS_RADIO_STATE_IND) {
        return -EBADMSG;
    }
    if (tlv_get_u32(&msg, HRIL_MIPC_T_RESULT, &res) == 0 && res != 0u) {
        if (out_err) {
            *out_err = (int32_t)res;
        }
        *out_radio_state = OPENMIPC_HRIL_RADIO_UNAVAILABLE;
        return -EIO;
    }
    if (tlv_get_u8(&msg, HRIL_MIPC_T_RADIO_STATE, &rstate) != 0) {
        if (tlv_get_u8(&msg, HRIL_MIPC_T_RADIO_POWER, &rstate) != 0) {
            return -EBADMSG;
        }
    }
    if (rstate > (uint8_t)OPENMIPC_HRIL_RADIO_UNAVAILABLE) {
        return -EBADMSG;
    }
    if (out_err) {
        *out_err = 0;
    }
    *out_radio_state = (int32_t)rstate;
    return 0;
}

int openmipc_hril_encode_sim_req(uint8_t slot_id, uint16_t msg_id, uint16_t txid,
                                 uint8_t *buf, size_t cap, size_t *out_len)
{
    mipc_builder_t b;
    int rc;
    if (!valid_slot(slot_id) || !buf || !out_len) {
        return -EINVAL;
    }
    if (msg_id != MIPC_SIM_GET_STATUS_REQ &&
        msg_id != MIPC_SIM_GET_IMSI_REQ &&
        msg_id != MIPC_SIM_GET_ICCID_REQ) {
        return -EINVAL;
    }
    rc = mipc_builder_init(&b, buf, cap, slot_id, msg_id, txid);
    if (rc != 0) {
        return rc;
    }
    return mipc_builder_finish(&b, out_len);
}

int openmipc_hril_decode_sim_rsp(const uint8_t *buf, size_t len,
                                 openmipc_hril_sim_info_t *out_sim, int32_t *out_err)
{
    mipc_decoded_msg_t msg;
    openmipc_hril_sim_info_t tmp_sim;
    uint32_t res = 0u;
    int32_t sim_st = OPENMIPC_HRIL_SIM_UNKNOWN;
    uint8_t sim_tp = 0u;
    int rc;
    bool has_any = false;
    bool has_iccid = false;
    bool has_imsi = false;

    if (!buf || !out_sim) {
        return -EINVAL;
    }
    rc = mipc_decode_frame(buf, len, &msg);
    if (rc != 0) {
        return rc;
    }
    if (msg.hdr.msg_id != MIPC_SIM_GET_STATUS_REQ &&
        msg.hdr.msg_id != MIPC_SIM_GET_IMSI_REQ &&
        msg.hdr.msg_id != MIPC_SIM_GET_ICCID_REQ &&
        msg.hdr.msg_id != MIPC_SIM_STATUS_IND) {
        return -EBADMSG;
    }
    if (tlv_get_u32(&msg, HRIL_MIPC_T_RESULT, &res) == 0 && res != 0u) {
        if (out_err) {
            *out_err = (int32_t)res;
        }
        return -EIO;
    }

    /* Transactional copy: never mutate out_sim on malformed frame */
    tmp_sim = *out_sim;

    if (tlv_get_i32(&msg, HRIL_MIPC_T_SIM_STATE, &sim_st) == 0) {
        if (!valid_sim_state(sim_st)) {
            modem_secure_zero(&tmp_sim, sizeof(tmp_sim));
            return -EBADMSG;
        }
        tmp_sim.sim_state = sim_st;
        has_any = true;
    }
    if (tlv_get_u8(&msg, HRIL_MIPC_T_SIM_TYPE, &sim_tp) == 0) {
        if (sim_tp > (uint8_t)OPENMIPC_HRIL_SIM_TYPE_USIM) {
            modem_secure_zero(&tmp_sim, sizeof(tmp_sim));
            return -EBADMSG;
        }
        tmp_sim.sim_type = (int32_t)sim_tp;
        has_any = true;
    }
    {
        char tmp[32];
        int trc = tlv_get_safe_str(&msg, HRIL_MIPC_T_SIM_ICCID, tmp, sizeof(tmp));
        if (trc == 0) {
            (void)modem_copy_str(tmp_sim.iccid, sizeof(tmp_sim.iccid), tmp);
            (void)openmipc_hril_redact_id(tmp, tmp_sim.iccid_redacted,
                                          sizeof(tmp_sim.iccid_redacted));
            modem_secure_zero(tmp, sizeof(tmp));
            has_any = true;
            has_iccid = true;
        } else if (trc != -ENOENT) {
            modem_secure_zero(tmp, sizeof(tmp));
            modem_secure_zero(&tmp_sim, sizeof(tmp_sim));
            return trc;
        }
        trc = tlv_get_safe_str(&msg, HRIL_MIPC_T_SIM_IMSI, tmp, sizeof(tmp));
        if (trc == 0) {
            (void)modem_copy_str(tmp_sim.imsi, sizeof(tmp_sim.imsi), tmp);
            (void)openmipc_hril_redact_id(tmp, tmp_sim.imsi_redacted,
                                          sizeof(tmp_sim.imsi_redacted));
            modem_secure_zero(tmp, sizeof(tmp));
            has_any = true;
            has_imsi = true;
        } else if (trc != -ENOENT) {
            modem_secure_zero(tmp, sizeof(tmp));
            modem_secure_zero(&tmp_sim, sizeof(tmp_sim));
            return trc;
        }
    }
    if (!has_any) {
        modem_secure_zero(&tmp_sim, sizeof(tmp_sim));
        return -EBADMSG;
    }
    /* Wipe stale subscriber PII when card transitions to NOT_INSERTED */
    if (tmp_sim.sim_state == OPENMIPC_HRIL_SIM_NOT_INSERTED) {
        tmp_sim.sim_type = OPENMIPC_HRIL_SIM_TYPE_UNKNOWN;
        if (!has_iccid) {
            modem_secure_zero(tmp_sim.iccid, sizeof(tmp_sim.iccid));
            (void)modem_copy_str(tmp_sim.iccid_redacted, sizeof(tmp_sim.iccid_redacted), "[UNSET]");
        }
        if (!has_imsi) {
            modem_secure_zero(tmp_sim.imsi, sizeof(tmp_sim.imsi));
            (void)modem_copy_str(tmp_sim.imsi_redacted, sizeof(tmp_sim.imsi_redacted), "[UNSET]");
        }
    }
    *out_sim = tmp_sim;
    modem_secure_zero(&tmp_sim, sizeof(tmp_sim));
    if (out_err) {
        *out_err = 0;
    }
    return 0;
}

int openmipc_hril_encode_signal_req(uint8_t slot_id, uint16_t txid,
                                    uint8_t *buf, size_t cap, size_t *out_len)
{
    mipc_builder_t b;
    int rc;
    if (!valid_slot(slot_id) || !buf || !out_len) {
        return -EINVAL;
    }
    rc = mipc_builder_init(&b, buf, cap, slot_id, MIPC_NW_GET_SIGNAL_REQ, txid);
    if (rc != 0) {
        return rc;
    }
    return mipc_builder_finish(&b, out_len);
}

int openmipc_hril_decode_signal_rsp(const uint8_t *buf, size_t len,
                                    openmipc_hril_signal_t *out_sig, int32_t *out_err)
{
    mipc_decoded_msg_t msg;
    uint32_t res = 0u;
    openmipc_hril_signal_t tmp;
    int rc;
    bool has_any = false;

    if (!buf || !out_sig) {
        return -EINVAL;
    }
    rc = mipc_decode_frame(buf, len, &msg);
    if (rc != 0) {
        return rc;
    }
    if (msg.hdr.msg_id != MIPC_NW_GET_SIGNAL_REQ &&
        msg.hdr.msg_id != MIPC_NW_SIGNAL_IND) {
        return -EBADMSG;
    }
    if (tlv_get_u32(&msg, HRIL_MIPC_T_RESULT, &res) == 0 && res != 0u) {
        if (out_err) {
            *out_err = (int32_t)res;
        }
        return -EIO;
    }

    tmp.gw_rxlev = OPENMIPC_HRIL_SIG_INVALID;
    tmp.gw_ber = OPENMIPC_HRIL_SIG_INVALID;
    tmp.cdma_rssi = OPENMIPC_HRIL_SIG_INVALID;
    tmp.cdma_ecno = OPENMIPC_HRIL_SIG_INVALID;
    tmp.wcdma_rxlev = OPENMIPC_HRIL_SIG_INVALID;
    tmp.wcdma_ecio = OPENMIPC_HRIL_SIG_INVALID;
    tmp.wcdma_rscp = OPENMIPC_HRIL_SIG_INVALID;
    tmp.wcdma_ber = OPENMIPC_HRIL_SIG_INVALID;
    tmp.lte_rxlev = OPENMIPC_HRIL_SIG_INVALID;
    tmp.lte_rsrp = OPENMIPC_HRIL_SIG_INVALID;
    tmp.lte_rsrq = OPENMIPC_HRIL_SIG_INVALID;
    tmp.lte_snr = OPENMIPC_HRIL_SIG_INVALID;
    tmp.tdscdma_rscp = OPENMIPC_HRIL_SIG_INVALID;
    tmp.nr_rsrp = OPENMIPC_HRIL_SIG_INVALID;
    tmp.nr_rsrq = OPENMIPC_HRIL_SIG_INVALID;
    tmp.nr_sinr = OPENMIPC_HRIL_SIG_INVALID;

    if (tlv_get_i32(&msg, HRIL_MIPC_T_SIG_GW_RXLEV, &tmp.gw_rxlev) == 0) {
        if (!valid_rxlev(tmp.gw_rxlev)) return -EBADMSG;
        has_any = true;
    }
    if (tlv_get_i32(&msg, HRIL_MIPC_T_SIG_LTE_RXLEV, &tmp.lte_rxlev) == 0) {
        if (!valid_rxlev(tmp.lte_rxlev)) return -EBADMSG;
        has_any = true;
    }
    if (tlv_get_i32(&msg, HRIL_MIPC_T_SIG_LTE_RSRP, &tmp.lte_rsrp) == 0) {
        if (!valid_rsrp(tmp.lte_rsrp)) return -EBADMSG;
        has_any = true;
    }
    if (tlv_get_i32(&msg, HRIL_MIPC_T_SIG_LTE_RSRQ, &tmp.lte_rsrq) == 0) {
        if (!valid_rsrq(tmp.lte_rsrq)) return -EBADMSG;
        has_any = true;
    }
    if (tlv_get_i32(&msg, HRIL_MIPC_T_SIG_LTE_SNR, &tmp.lte_snr) == 0) {
        if (!valid_lte_snr(tmp.lte_snr)) return -EBADMSG;
        has_any = true;
    }
    if (tlv_get_i32(&msg, HRIL_MIPC_T_SIG_NR_RSRP, &tmp.nr_rsrp) == 0) {
        if (!valid_rsrp(tmp.nr_rsrp)) return -EBADMSG;
        has_any = true;
    }
    if (tlv_get_i32(&msg, HRIL_MIPC_T_SIG_NR_RSRQ, &tmp.nr_rsrq) == 0) {
        if (!valid_rsrq(tmp.nr_rsrq)) return -EBADMSG;
        has_any = true;
    }
    if (tlv_get_i32(&msg, HRIL_MIPC_T_SIG_NR_SINR, &tmp.nr_sinr) == 0) {
        if (!valid_nr_sinr(tmp.nr_sinr)) return -EBADMSG;
        has_any = true;
    }
    if (!has_any) {
        return -EBADMSG;
    }
    *out_sig = tmp;
    if (out_err) {
        *out_err = 0;
    }
    return 0;
}

int openmipc_hril_encode_reg_req(uint8_t slot_id, uint16_t msg_id, uint16_t txid,
                                 uint8_t domain, uint8_t *buf, size_t cap, size_t *out_len)
{
    mipc_builder_t b;
    int rc;
    if (!valid_slot(slot_id) || !buf || !out_len) {
        return -EINVAL;
    }
    if (msg_id != MIPC_NW_GET_REGISTER_STATE_REQ &&
        msg_id != MIPC_NW_GET_NR_STATE_REQ &&
        msg_id != MIPC_NW_GET_OPERATOR_REQ) {
        return -EINVAL;
    }
    rc = mipc_builder_init(&b, buf, cap, slot_id, msg_id, txid);
    if (rc != 0) {
        return rc;
    }
    if (msg_id == MIPC_NW_GET_REGISTER_STATE_REQ) {
        if (domain < 1u || domain > 3u) {
            return -EINVAL;
        }
        rc = mipc_builder_add_u8(&b, HRIL_MIPC_T_REG_DOMAIN, domain);
        if (rc != 0) {
            return rc;
        }
    }
    return mipc_builder_finish(&b, out_len);
}

int openmipc_hril_decode_reg_rsp(const uint8_t *buf, size_t len,
                                 openmipc_hril_reg_state_t *inout_reg, int32_t *out_err)
{
    mipc_decoded_msg_t msg;
    openmipc_hril_reg_state_t tmp_reg;
    uint32_t res = 0u;
    uint8_t u8v = 0u;
    uint32_t u32v = 0u;
    uint64_t u64v = 0u;
    int rc;
    bool has_any = false;

    if (!buf || !inout_reg) {
        return -EINVAL;
    }
    rc = mipc_decode_frame(buf, len, &msg);
    if (rc != 0) {
        return rc;
    }
    if (msg.hdr.msg_id != MIPC_NW_GET_REGISTER_STATE_REQ &&
        msg.hdr.msg_id != MIPC_NW_GET_NR_STATE_REQ &&
        msg.hdr.msg_id != MIPC_NW_GET_OPERATOR_REQ &&
        msg.hdr.msg_id != MIPC_NW_REG_STATE_IND) {
        return -EBADMSG;
    }
    if (tlv_get_u32(&msg, HRIL_MIPC_T_RESULT, &res) == 0 && res != 0u) {
        if (out_err) {
            *out_err = (int32_t)res;
        }
        return -EIO;
    }

    /* Transactional copy: never partially mutate inout_reg on malformed TLV */
    tmp_reg = *inout_reg;

    if (tlv_get_u8(&msg, HRIL_MIPC_T_REG_CS_STATE, &u8v) == 0) {
        if (!valid_reg_status((int32_t)u8v)) return -EBADMSG;
        tmp_reg.cs_reg_status = (int32_t)u8v;
        has_any = true;
    }
    if (tlv_get_u8(&msg, HRIL_MIPC_T_REG_CS_RAT, &u8v) == 0) {
        if (!valid_radio_tech((int32_t)u8v)) return -EBADMSG;
        tmp_reg.cs_radio_tech = (int32_t)u8v;
        has_any = true;
    }
    if (tlv_get_u8(&msg, HRIL_MIPC_T_REG_PS_STATE, &u8v) == 0) {
        if (!valid_reg_status((int32_t)u8v)) return -EBADMSG;
        tmp_reg.ps_reg_status = (int32_t)u8v;
        has_any = true;
    }
    if (tlv_get_u8(&msg, HRIL_MIPC_T_REG_PS_RAT, &u8v) == 0) {
        if (!valid_radio_tech((int32_t)u8v)) return -EBADMSG;
        tmp_reg.ps_radio_tech = (int32_t)u8v;
        has_any = true;
    }
    if (tlv_get_u32(&msg, HRIL_MIPC_T_REG_LAC, &u32v) == 0) {
        tmp_reg.lac_tac = u32v;
        has_any = true;
    }
    if (tlv_get_u64(&msg, HRIL_MIPC_T_REG_CELL_ID, &u64v) == 0) {
        tmp_reg.cell_id = u64v;
        has_any = true;
    }
    if (tlv_get_u32(&msg, HRIL_MIPC_T_REG_NR_FLAGS, &u32v) == 0) {
        tmp_reg.is_dc_nr_restricted = (u32v & HRIL_MIPC_NR_FLAG_DC_RESTRICTED) ? 1 : 0;
        tmp_reg.is_nr_available = (u32v & HRIL_MIPC_NR_FLAG_NR_AVAILABLE) ? 1 : 0;
        tmp_reg.is_endc_available = (u32v & HRIL_MIPC_NR_FLAG_ENDC_AVAIL) ? 1 : 0;
        has_any = true;
    }
    {
        int sr;
        sr = tlv_get_safe_str(&msg, HRIL_MIPC_T_OPER_LONG,
                              tmp_reg.oper_long, sizeof(tmp_reg.oper_long));
        if (sr == 0) has_any = true;
        else if (sr != -ENOENT) return sr;

        sr = tlv_get_safe_str(&msg, HRIL_MIPC_T_OPER_SHORT,
                              tmp_reg.oper_short, sizeof(tmp_reg.oper_short));
        if (sr == 0) has_any = true;
        else if (sr != -ENOENT) return sr;

        sr = tlv_get_safe_str(&msg, HRIL_MIPC_T_OPER_NUMERIC,
                              tmp_reg.oper_numeric, sizeof(tmp_reg.oper_numeric));
        if (sr == 0) has_any = true;
        else if (sr != -ENOENT) return sr;
    }
    if (!has_any) {
        return -EBADMSG;
    }
    *inout_reg = tmp_reg;
    if (out_err) {
        *out_err = 0;
    }
    return 0;
}

int openmipc_hril_encode_pdp_setup_req(uint8_t slot_id, uint16_t txid,
                                       const openmipc_hril_pdp_req_t *req,
                                       uint8_t *buf, size_t cap, size_t *out_len)
{
    mipc_builder_t b;
    int rc;
    if (!valid_slot(slot_id) || !req || !buf || !out_len) {
        return -EINVAL;
    }
    if (req->cid < 1 || req->cid > 16 ||
        !valid_apn_str(req->apn) || !valid_pdp_proto(req->protocol)) {
        return -EINVAL;
    }
    rc = mipc_builder_init(&b, buf, cap, slot_id, MIPC_DATA_ACT_CALL_REQ, txid);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u32(&b, HRIL_MIPC_T_PDP_CID, (uint32_t)req->cid);
    if (rc != 0) return rc;
    rc = mipc_builder_add_cstr(&b, HRIL_MIPC_T_PDP_APN, req->apn);
    if (rc != 0) return rc;
    rc = mipc_builder_add_cstr(&b, HRIL_MIPC_T_PDP_PROTO, req->protocol);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u8(&b, HRIL_MIPC_T_PDP_AUTH_TYPE,
                             (uint8_t)(req->auth_type & 0xFF));
    if (rc != 0) return rc;
    rc = mipc_builder_add_u8(&b, HRIL_MIPC_T_PDP_ROAM, req->roaming_enable ? 1u : 0u);
    if (rc != 0) return rc;
    return mipc_builder_finish(&b, out_len);
}

int openmipc_hril_encode_pdp_deact_req(uint8_t slot_id, uint16_t txid, int32_t cid,
                                       uint8_t *buf, size_t cap, size_t *out_len)
{
    mipc_builder_t b;
    int rc;
    if (!valid_slot(slot_id) || cid < 1 || cid > 16 || !buf || !out_len) {
        return -EINVAL;
    }
    rc = mipc_builder_init(&b, buf, cap, slot_id, MIPC_DATA_DEACT_CALL_REQ, txid);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u32(&b, HRIL_MIPC_T_PDP_CID, (uint32_t)cid);
    if (rc != 0) return rc;
    return mipc_builder_finish(&b, out_len);
}

static int finalize_pdp_item(openmipc_hril_pdp_item_t *item, bool has_mtu, bool has_proto)
{
    if (!item || item->cid < 1 || item->cid > 16) {
        return -EBADMSG;
    }
    if (!has_mtu && item->active == 2) {
        item->mtu = 1500;
    }
    if (!has_proto && item->active == 2) {
        (void)modem_copy_str(item->type, sizeof(item->type), "IPV4V6");
    }
    if (item->active == 2 && item->address[0] == '\0') {
        return -EBADMSG;
    }
    return 0;
}

int openmipc_hril_decode_pdp_list_rsp(const uint8_t *buf, size_t len,
                                      openmipc_hril_pdp_item_t *out_items, size_t max_items,
                                      size_t *out_count, int32_t *out_err)
{
    mipc_decoded_msg_t msg;
    openmipc_hril_pdp_item_t parsed[OPENMIPC_HRIL_MAX_PDP_ITEMS];
    openmipc_hril_pdp_item_t cur;
    size_t parsed_cnt = 0u;
    bool in_item = false;
    bool has_mtu = false;
    bool has_proto = false;
    bool has_result = false;
    int rc;

    if (!buf || !out_count || (max_items > 0u && !out_items)) {
        return -EINVAL;
    }
    rc = mipc_decode_frame(buf, len, &msg);
    if (rc != 0) {
        return rc;
    }
    if (msg.hdr.msg_id != MIPC_DATA_ACT_CALL_REQ &&
        msg.hdr.msg_id != MIPC_DATA_DEACT_CALL_REQ &&
        msg.hdr.msg_id != MIPC_DATA_GET_CALL_LIST_REQ &&
        msg.hdr.msg_id != MIPC_DATA_CALL_LIST_IND) {
        return -EBADMSG;
    }

    memset(&cur, 0, sizeof(cur));
    for (size_t i = 0u; i < msg.tlv_count; i++) {
        const mipc_tlv_view_t *tv = &msg.tlvs[i];
        uint32_t u32v = 0u;
        uint8_t u8v = 0u;
        int sr;

        /* Skip zero-length MIPC array descriptors cleanly */
        if (tv->wire_len == 0u) {
            continue;
        }
        if (tv->key == HRIL_MIPC_T_RESULT) {
            if (tlv_view_get_u32(tv, &u32v) != 0) {
                return -EBADMSG;
            }
            has_result = true;
            if (u32v != 0u) {
                if (out_err) {
                    *out_err = (int32_t)u32v;
                }
                return -EIO;
            }
            continue;
        }
        if (tv->key == HRIL_MIPC_T_PDP_CID) {
            if (in_item) {
                rc = finalize_pdp_item(&cur, has_mtu, has_proto);
                if (rc != 0) {
                    return rc;
                }
                if (parsed_cnt < OPENMIPC_HRIL_MAX_PDP_ITEMS) {
                    parsed[parsed_cnt++] = cur;
                }
            }
            if (tlv_view_get_u32(tv, &u32v) != 0 || u32v < 1u || u32v > 16u) {
                return -EBADMSG;
            }
            memset(&cur, 0, sizeof(cur));
            cur.retry_time = -1;
            cur.cid = (int32_t)u32v;
            in_item = true;
            has_mtu = false;
            has_proto = false;
            continue;
        }
        if (!in_item) {
            if (tv->key >= HRIL_MIPC_T_PDP_CID && tv->key <= HRIL_MIPC_T_PDP_ROAM) {
                return -EBADMSG;
            }
            continue;
        }
        switch (tv->key) {
        case HRIL_MIPC_T_PDP_ACTIVE:
            if (tlv_view_get_u8(tv, &u8v) != 0 || u8v > 2u) {
                return -EBADMSG;
            }
            cur.active = (int32_t)u8v;
            break;
        case HRIL_MIPC_T_PDP_MTU:
            if (tlv_view_get_u32(tv, &u32v) != 0 ||
                (u32v != 0u && (u32v < 1280u || u32v > 9000u))) {
                return -EBADMSG;
            }
            cur.mtu = (int32_t)u32v;
            has_mtu = true;
            break;
        case HRIL_MIPC_T_PDP_SESSION_ID:
            if (tlv_view_get_u32(tv, &u32v) != 0) {
                return -EBADMSG;
            }
            cur.pdu_session_id = (int32_t)u32v;
            break;
        case HRIL_MIPC_T_PDP_PROTO:
            sr = tlv_view_get_safe_str(tv, cur.type, sizeof(cur.type));
            if (sr != 0 || !valid_pdp_proto(cur.type)) {
                return (sr != 0) ? sr : -EBADMSG;
            }
            has_proto = true;
            break;
        case HRIL_MIPC_T_PDP_IFNAME:
            sr = tlv_view_get_safe_str(tv, cur.net_port_name, sizeof(cur.net_port_name));
            if (sr != 0) return sr;
            break;
        case HRIL_MIPC_T_PDP_ADDR:
            sr = tlv_view_get_safe_str(tv, cur.address, sizeof(cur.address));
            if (sr != 0) return sr;
            break;
        case HRIL_MIPC_T_PDP_DNS1:
            sr = tlv_view_get_safe_str(tv, cur.dns, sizeof(cur.dns));
            if (sr != 0) return sr;
            break;
        case HRIL_MIPC_T_PDP_DNS2:
            sr = tlv_view_get_safe_str(tv, cur.dns_sec, sizeof(cur.dns_sec));
            if (sr != 0) return sr;
            break;
        case HRIL_MIPC_T_PDP_GW:
            sr = tlv_view_get_safe_str(tv, cur.gateway, sizeof(cur.gateway));
            if (sr != 0) return sr;
            break;
        case HRIL_MIPC_T_PDP_PCSCF1:
            sr = tlv_view_get_safe_str(tv, cur.pcscf_prim, sizeof(cur.pcscf_prim));
            if (sr != 0) return sr;
            break;
        case HRIL_MIPC_T_PDP_PCSCF2:
            sr = tlv_view_get_safe_str(tv, cur.pcscf_sec, sizeof(cur.pcscf_sec));
            if (sr != 0) return sr;
            break;
        default:
            break;
        }
    }

    if (in_item) {
        rc = finalize_pdp_item(&cur, has_mtu, has_proto);
        if (rc != 0) {
            return rc;
        }
        if (parsed_cnt < OPENMIPC_HRIL_MAX_PDP_ITEMS) {
            parsed[parsed_cnt++] = cur;
        }
    } else if (!has_result ||
               (msg.hdr.msg_id != MIPC_DATA_GET_CALL_LIST_REQ &&
                msg.hdr.msg_id != MIPC_DATA_CALL_LIST_IND)) {
        return -EBADMSG;
    }

    size_t copy_n = (parsed_cnt < max_items) ? parsed_cnt : max_items;
    for (size_t i = 0u; i < copy_n; i++) {
        out_items[i] = parsed[i];
    }
    *out_count = copy_n;
    if (out_err) {
        *out_err = 0;
    }
    return 0;
}

int openmipc_hril_decode_pdp_rsp(const uint8_t *buf, size_t len,
                                 openmipc_hril_pdp_item_t *out_item, int32_t *out_err)
{
    openmipc_hril_pdp_item_t item;
    size_t cnt = 0u;
    int rc;
    if (!buf || !out_item) {
        return -EINVAL;
    }
    rc = openmipc_hril_decode_pdp_list_rsp(buf, len, &item, 1u, &cnt, out_err);
    if (rc != 0) {
        return rc;
    }
    if (cnt == 0u) {
        return -EBADMSG;
    }
    *out_item = item;
    return 0;
}

int openmipc_hril_encode_sms_send_req(uint8_t slot_id, uint16_t txid,
                                      const openmipc_hril_sms_req_t *req,
                                      uint8_t *buf, size_t cap, size_t *out_len)
{
    mipc_builder_t b;
    int rc;
    if (!valid_slot(slot_id) || !req || !buf || !out_len) {
        return -EINVAL;
    }
    if (!is_hex_str_even(req->pdu, 2u, OPENMIPC_HRIL_MAX_SMS_PDU_HEX)) {
        return -EINVAL;
    }
    if (req->smsc_pdu[0] != '\0' && !is_hex_str_even(req->smsc_pdu, 2u, 62u)) {
        return -EINVAL;
    }
    if (req->tech < 0 || req->tech > 2) {
        return -EINVAL;
    }
    rc = mipc_builder_init(&b, buf, cap, slot_id, MIPC_SMS_SEND_REQ, txid);
    if (rc != 0) return rc;
    rc = mipc_builder_add_cstr(&b, HRIL_MIPC_T_SMS_PDU, req->pdu);
    if (rc != 0) return rc;
    if (req->smsc_pdu[0] != '\0') {
        rc = mipc_builder_add_cstr(&b, HRIL_MIPC_T_SMS_SMSC, req->smsc_pdu);
        if (rc != 0) return rc;
    }
    rc = mipc_builder_add_u8(&b, HRIL_MIPC_T_SMS_TECH, (uint8_t)req->tech);
    if (rc != 0) return rc;
    return mipc_builder_finish(&b, out_len);
}

int openmipc_hril_decode_sms_send_rsp(const uint8_t *buf, size_t len,
                                      openmipc_hril_sms_resp_t *out_rsp, int32_t *out_err)
{
    mipc_decoded_msg_t msg;
    uint32_t res = 0u;
    int32_t mref = 0;
    int32_t ecode = 0;
    int rc;

    if (!buf || !out_rsp) {
        return -EINVAL;
    }
    rc = mipc_decode_frame(buf, len, &msg);
    if (rc != 0) {
        return rc;
    }
    if (msg.hdr.msg_id != MIPC_SMS_SEND_REQ) {
        return -EBADMSG;
    }
    memset(out_rsp, 0, sizeof(*out_rsp));
    if (tlv_get_u32(&msg, HRIL_MIPC_T_RESULT, &res) == 0 && res != 0u) {
        if (out_err) {
            *out_err = (int32_t)res;
        }
        (void)tlv_get_i32(&msg, HRIL_MIPC_T_SMS_ERR_CODE, &ecode);
        out_rsp->err_code = (ecode != 0) ? ecode : (int32_t)res;
        return -EIO;
    }
    if (tlv_get_i32(&msg, HRIL_MIPC_T_SMS_MSG_REF, &mref) != 0 || mref < 0) {
        return -EBADMSG;
    }
    out_rsp->msg_ref = mref;
    if (tlv_get_i32(&msg, HRIL_MIPC_T_SMS_ERR_CODE, &ecode) == 0) {
        out_rsp->err_code = ecode;
    }
    {
        int sr = tlv_get_safe_str(&msg, HRIL_MIPC_T_SMS_PDU, out_rsp->pdu, sizeof(out_rsp->pdu));
        if (sr != 0 && sr != -ENOENT) {
            return sr;
        }
    }
    if (out_err) {
        *out_err = 0;
    }
    return 0;
}

int openmipc_hril_encode_sms_ack_req(uint8_t slot_id, uint16_t txid,
                                     bool ok, int32_t cause,
                                     uint8_t *buf, size_t cap, size_t *out_len)
{
    mipc_builder_t b;
    int rc;
    if (!valid_slot(slot_id) || !buf || !out_len) {
        return -EINVAL;
    }
    rc = mipc_builder_init(&b, buf, cap, slot_id, MIPC_SMS_ACK_REQ, txid);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u8(&b, HRIL_MIPC_T_SMS_ACK_OK, ok ? 1u : 0u);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u32(&b, HRIL_MIPC_T_SMS_ACK_CAUSE, (uint32_t)cause);
    if (rc != 0) return rc;
    return mipc_builder_finish(&b, out_len);
}

int openmipc_hril_encode_call_dial_req(uint8_t slot_id, uint16_t txid,
                                       const char *number, int32_t clir,
                                       bool is_ims, int32_t call_type,
                                       uint8_t *buf, size_t cap, size_t *out_len)
{
    mipc_builder_t b;
    int rc;
    if (!valid_slot(slot_id) || !valid_dial_number(number) || !buf || !out_len) {
        return -EINVAL;
    }
    if (call_type < 0 || call_type > 3) {
        return -EINVAL;
    }
    rc = mipc_builder_init(&b, buf, cap, slot_id, MIPC_CALL_DIAL_REQ, txid);
    if (rc != 0) return rc;
    rc = mipc_builder_add_cstr(&b, HRIL_MIPC_T_CALL_NUMBER, number);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u32(&b, HRIL_MIPC_T_CALL_CLIR, (uint32_t)clir);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u8(&b, HRIL_MIPC_T_CALL_DOMAIN, is_ims ? 1u : 0u);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u8(&b, HRIL_MIPC_T_CALL_TYPE, (uint8_t)call_type);
    if (rc != 0) return rc;
    return mipc_builder_finish(&b, out_len);
}

int openmipc_hril_encode_call_ctrl_req(uint8_t slot_id, uint16_t msg_id, uint16_t txid,
                                       int32_t call_index, int32_t cause,
                                       uint8_t *buf, size_t cap, size_t *out_len)
{
    mipc_builder_t b;
    int rc;
    if (!valid_slot(slot_id) || !buf || !out_len) {
        return -EINVAL;
    }
    if (msg_id != MIPC_CALL_ANSWER_REQ &&
        msg_id != MIPC_CALL_HANGUP_REQ &&
        msg_id != MIPC_CALL_GET_LIST_REQ) {
        return -EINVAL;
    }
    if (msg_id != MIPC_CALL_GET_LIST_REQ &&
        (call_index < 1 || call_index > (int32_t)OPENMIPC_HRIL_MAX_CALL_ITEMS)) {
        return -EINVAL;
    }
    rc = mipc_builder_init(&b, buf, cap, slot_id, msg_id, txid);
    if (rc != 0) return rc;
    if (msg_id != MIPC_CALL_GET_LIST_REQ) {
        rc = mipc_builder_add_u32(&b, HRIL_MIPC_T_CALL_INDEX, (uint32_t)call_index);
        if (rc != 0) return rc;
    }
    if (msg_id == MIPC_CALL_HANGUP_REQ && cause != 0) {
        rc = mipc_builder_add_u32(&b, HRIL_MIPC_T_CALL_FAIL_CAUSE, (uint32_t)cause);
        if (rc != 0) return rc;
    }
    return mipc_builder_finish(&b, out_len);
}

static int finalize_call_item(openmipc_hril_call_item_t *call, bool has_state)
{
    if (!call || call->index < 1 || call->index > (int32_t)OPENMIPC_HRIL_MAX_CALL_ITEMS ||
        !has_state || !valid_call_state(call->state)) {
        return -EBADMSG;
    }
    if (call->toa_type == 0) {
        call->toa_type = (call->number[0] == '+') ? 145 : 129;
    }
    return 0;
}

int openmipc_hril_decode_call_list_rsp(const uint8_t *buf, size_t len,
                                       openmipc_hril_call_item_t *out_items, size_t max_items,
                                       size_t *out_count, int32_t *out_err)
{
    mipc_decoded_msg_t msg;
    openmipc_hril_call_item_t parsed[OPENMIPC_HRIL_MAX_CALL_ITEMS];
    openmipc_hril_call_item_t cur;
    size_t parsed_cnt = 0u;
    bool in_item = false;
    bool has_state = false;
    bool has_result = false;
    int rc;

    if (!buf || !out_count || (max_items > 0u && !out_items)) {
        return -EINVAL;
    }
    rc = mipc_decode_frame(buf, len, &msg);
    if (rc != 0) {
        return rc;
    }
    if (msg.hdr.msg_id != MIPC_CALL_DIAL_REQ &&
        msg.hdr.msg_id != MIPC_CALL_ANSWER_REQ &&
        msg.hdr.msg_id != MIPC_CALL_HANGUP_REQ &&
        msg.hdr.msg_id != MIPC_CALL_GET_LIST_REQ &&
        msg.hdr.msg_id != MIPC_CALL_STATUS_IND) {
        return -EBADMSG;
    }

    memset(&cur, 0, sizeof(cur));
    for (size_t i = 0u; i < msg.tlv_count; i++) {
        const mipc_tlv_view_t *tv = &msg.tlvs[i];
        uint32_t u32v = 0u;
        uint16_t u16v = 0u;
        uint8_t u8v = 0u;
        int sr;

        if (tv->wire_len == 0u) {
            continue;
        }
        if (tv->key == HRIL_MIPC_T_RESULT) {
            if (tlv_view_get_u32(tv, &u32v) != 0) {
                return -EBADMSG;
            }
            has_result = true;
            if (u32v != 0u) {
                if (out_err) {
                    *out_err = (int32_t)u32v;
                }
                return -EIO;
            }
            continue;
        }
        if (tv->key == HRIL_MIPC_T_CALL_INDEX) {
            if (in_item) {
                rc = finalize_call_item(&cur, has_state);
                if (rc != 0) {
                    return rc;
                }
                if (parsed_cnt < OPENMIPC_HRIL_MAX_CALL_ITEMS) {
                    parsed[parsed_cnt++] = cur;
                }
            }
            if (tlv_view_get_u32(tv, &u32v) != 0 ||
                u32v < 1u || u32v > OPENMIPC_HRIL_MAX_CALL_ITEMS) {
                return -EBADMSG;
            }
            memset(&cur, 0, sizeof(cur));
            cur.index = (int32_t)u32v;
            in_item = true;
            has_state = false;
            continue;
        }
        if (!in_item) {
            if (tv->key >= HRIL_MIPC_T_CALL_INDEX && tv->key <= HRIL_MIPC_T_CALL_FAIL_CAUSE) {
                return -EBADMSG;
            }
            continue;
        }
        switch (tv->key) {
        case HRIL_MIPC_T_CALL_STATE:
            if (tlv_view_get_u8(tv, &u8v) != 0 || !valid_call_state((int32_t)u8v)) {
                return -EBADMSG;
            }
            cur.state = (int32_t)u8v;
            has_state = true;
            break;
        case HRIL_MIPC_T_CALL_DIR:
            if (tlv_view_get_u8(tv, &u8v) != 0) return -EBADMSG;
            cur.dir = (u8v != 0u) ? 1 : 0;
            break;
        case HRIL_MIPC_T_CALL_MODE:
            if (tlv_view_get_u8(tv, &u8v) != 0) return -EBADMSG;
            cur.mode = (u8v != 0u) ? 1 : 0;
            break;
        case HRIL_MIPC_T_CALL_MPTY:
            if (tlv_view_get_u8(tv, &u8v) != 0) return -EBADMSG;
            cur.mpty = (u8v != 0u) ? 1 : 0;
            break;
        case HRIL_MIPC_T_CALL_DOMAIN:
            if (tlv_view_get_u8(tv, &u8v) != 0) return -EBADMSG;
            cur.voice_domain = (u8v != 0u) ? 1 : 0;
            break;
        case HRIL_MIPC_T_CALL_TYPE:
            if (tlv_view_get_u8(tv, &u8v) != 0 || u8v > 3u) return -EBADMSG;
            cur.call_type = (int32_t)u8v;
            break;
        case HRIL_MIPC_T_CALL_TOA:
            if (tlv_view_get_u16(tv, &u16v) != 0) return -EBADMSG;
            cur.toa_type = (int32_t)u16v;
            break;
        case HRIL_MIPC_T_CALL_NUMBER:
            sr = tlv_view_get_safe_str(tv, cur.number, sizeof(cur.number));
            if (sr != 0) return sr;
            break;
        case HRIL_MIPC_T_CALL_ALPHA:
            sr = tlv_view_get_safe_str(tv, cur.alpha, sizeof(cur.alpha));
            if (sr != 0) return sr;
            break;
        default:
            break;
        }
    }

    if (in_item) {
        rc = finalize_call_item(&cur, has_state);
        if (rc != 0) {
            return rc;
        }
        if (parsed_cnt < OPENMIPC_HRIL_MAX_CALL_ITEMS) {
            parsed[parsed_cnt++] = cur;
        }
    } else if (!has_result ||
               (msg.hdr.msg_id != MIPC_CALL_GET_LIST_REQ &&
                msg.hdr.msg_id != MIPC_CALL_STATUS_IND)) {
        return -EBADMSG;
    }

    size_t copy_n = (parsed_cnt < max_items) ? parsed_cnt : max_items;
    for (size_t i = 0u; i < copy_n; i++) {
        out_items[i] = parsed[i];
    }
    *out_count = copy_n;
    if (out_err) {
        *out_err = 0;
    }
    return 0;
}

int openmipc_hril_decode_call_rsp(const uint8_t *buf, size_t len,
                                  openmipc_hril_call_item_t *out_call, int32_t *out_err)
{
    openmipc_hril_call_item_t call;
    size_t cnt = 0u;
    int rc;
    if (!buf || !out_call) {
        return -EINVAL;
    }
    rc = openmipc_hril_decode_call_list_rsp(buf, len, &call, 1u, &cnt, out_err);
    if (rc != 0) {
        return rc;
    }
    if (cnt == 0u) {
        return -EBADMSG;
    }
    *out_call = call;
    return 0;
}

/* =========================================================================
 * Exact HarmonyOS Binary ABI Projection Helpers
 * ========================================================================= */

int openmipc_hril_fill_abi_card_state(int32_t slot_id, const openmipc_hril_sim_info_t *sim,
                                      bool redacted_iccid, char *iccid_buf, size_t iccid_cap,
                                      openmipc_hril_abi_card_state_t *out)
{
    const char *src;
    if (!sim || !iccid_buf || iccid_cap < 12u || !out) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    src = redacted_iccid ? sim->iccid_redacted : sim->iccid;
    if (modem_copy_str(iccid_buf, iccid_cap, src ? src : "") != 0) {
        return -ENOSPC;
    }
    out->index = slot_id;
    out->simType = sim->sim_type;
    out->simState = valid_sim_state(sim->sim_state) ? sim->sim_state : OPENMIPC_HRIL_SIM_UNKNOWN;
    out->iccid = iccid_buf;
    return 0;
}

void openmipc_hril_fill_abi_rssi(const openmipc_hril_signal_t *sig,
                                 openmipc_hril_abi_rssi_t *out)
{
    if (!sig || !out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->gw.rxlev = sig->gw_rxlev;
    out->gw.ber = sig->gw_ber;
    out->cdma.absoluteRssi = sig->cdma_rssi;
    out->cdma.ecno = sig->cdma_ecno;
    out->wcdma.rxlev = sig->wcdma_rxlev;
    out->wcdma.ecio = sig->wcdma_ecio;
    out->wcdma.rscp = sig->wcdma_rscp;
    out->wcdma.ber = sig->wcdma_ber;
    /* Exact HarmonyOS LTE field order: rxlev(+0x20), rsrq(+0x24), rsrp(+0x28), snr(+0x2c) */
    out->lte.rxlev = sig->lte_rxlev;
    out->lte.rsrq = sig->lte_rsrq;
    out->lte.rsrp = sig->lte_rsrp;
    out->lte.snr = sig->lte_snr;
    out->tdScdma.rscp = sig->tdscdma_rscp;
    out->nr.rsrp = sig->nr_rsrp;
    out->nr.rsrq = sig->nr_rsrq;
    out->nr.sinr = sig->nr_sinr;
}

void openmipc_hril_fill_abi_reg_status(int32_t reg_type, const openmipc_hril_reg_state_t *reg,
                                       openmipc_hril_abi_reg_status_t *out)
{
    if (!reg || !out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->regType = (reg_type == OPENMIPC_HRIL_REG_TYPE_CS) ?
                   OPENMIPC_HRIL_REG_TYPE_CS : OPENMIPC_HRIL_REG_TYPE_PS;
    out->flag = 0;
    out->notifyType = 2; /* REG_NOTIFY_STAT_LAC_CELLID */
    if (out->regType == OPENMIPC_HRIL_REG_TYPE_CS) {
        out->regStatus = reg->cs_reg_status;
        out->radioTechnology = reg->cs_radio_tech;
    } else {
        out->regStatus = reg->ps_reg_status;
        out->radioTechnology = reg->ps_radio_tech;
    }
    out->lacCode = reg->lac_tac;
    out->cellId = (uint32_t)(reg->cell_id & 0xFFFFFFFFu);
    out->isDcNrRestricted = reg->is_dc_nr_restricted ? 1 : 0;
    out->isNrAvailable = reg->is_nr_available ? 1 : 0;
    out->isEnDcAvailable = reg->is_endc_available ? 1 : 0;
}

void openmipc_hril_fill_abi_data_call(openmipc_hril_pdp_item_t *pdp,
                                      openmipc_hril_abi_data_call_t *out)
{
    if (!pdp || !out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->reason = pdp->reason;
    out->retryTime = pdp->retry_time;
    out->cid = pdp->cid;
    out->active = pdp->active;
    out->type = pdp->type;
    out->netPortName = pdp->net_port_name;
    out->address = pdp->address;
    out->dns = pdp->dns;
    out->dnsSec = pdp->dns_sec;
    out->gateway = pdp->gateway;
    out->maxTransferUnit = pdp->mtu;
    out->pCscfPrimAddr = pdp->pcscf_prim;
    out->pCscfSecAddr = pdp->pcscf_sec;
    out->pduSessionId = pdp->pdu_session_id;
}

void openmipc_hril_fill_abi_sms_resp(openmipc_hril_sms_resp_t *sms,
                                     openmipc_hril_abi_sms_resp_t *out)
{
    if (!sms || !out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->msgRef = sms->msg_ref;
    out->pdu = sms->pdu;
    out->errCode = sms->err_code;
}

void openmipc_hril_fill_abi_call_info(openmipc_hril_call_item_t *call,
                                      openmipc_hril_abi_call_info_t *out)
{
    if (!call || !out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->index = call->index;
    out->dir = call->dir;
    out->state = call->state;
    out->mode = call->mode;
    out->mpty = call->mpty;
    out->voiceDomain = call->voice_domain;
    out->callType = call->call_type;
    out->number = call->number;
    out->type = call->toa_type ? call->toa_type : ((call->number[0] == '+') ? 145 : 129);
    out->alpha = call->alpha;
    out->achievability = "";
    out->crsType = 0;
    out->imsCallMode = call->call_type;
}

int openmipc_hril_fill_abi_ims_call_info(const openmipc_hril_call_item_t *call,
                                         char num_buf[64], char name_buf[64],
                                         char extras_buf[64],
                                         openmipc_hril_abi_ims_call_info_t *out)
{
    int32_t num_pres = 0;
    if (!call || !num_buf || !name_buf || !extras_buf || !out) {
        return -EINVAL;
    }
    if (!valid_call_state(call->state) || call->index < 1) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    num_buf[0] = '\0';
    name_buf[0] = '\0';
    extras_buf[0] = '\0';

    if (call->number[0] != '\0') {
        (void)modem_copy_str(num_buf, 64u, call->number);
        num_pres = 0;
    } else {
        /* HarmonyOS cellular_call drops IMS call items if number is empty */
        (void)modem_copy_str(num_buf, 64u, "unknown");
        num_pres = 1;
    }
    (void)modem_copy_str(name_buf, 64u, call->alpha);
    (void)modem_copy_str(extras_buf, 64u,
                         (call->voice_domain != 0) ? "domain=ims" : "domain=cs");

    out->state = call->state;
    out->index = call->index;
    out->toa = call->toa_type ? call->toa_type : ((num_buf[0] == '+') ? 145 : 129);
    out->isMpty = call->mpty ? 1u : 0u;
    out->isMT = call->dir ? 1u : 0u;
    out->als = 0u;
    out->isVoice = (call->mode == 0) ? 1u : 0u;
    out->isVoicePrivacy = 0u;
    out->number = num_buf;
    out->numberPresentation = num_pres;
    out->name = name_buf;
    out->namePresentation = 0;
    out->callType = call->call_type;
    /* Mandatory HarmonyOS IMS contract: PS domain (2) + VoLTE/VoNR domain (1) */
    out->callDomain = OPENMIPC_HRIL_IMS_CALL_DOMAIN_PS;
    out->isEConf = 0;
    out->srvType = 0;
    out->imsDomain = OPENMIPC_HRIL_IMS_DOMAIN_VOLTE;
    out->rttState = 0;
    out->rttChannelId = 0;
    out->rttMode = 0;
    out->extras = extras_buf;
    out->localCapsCount = 0;
    out->peerCapsCount = 0;
    out->failCause = 0;
    out->crsType = 0;
    out->originalCallType = call->call_type;
    return 0;
}

void openmipc_hril_fill_abi_ims_srv_list(const openmipc_hril_xcap_wfc_t *xw,
                                         openmipc_hril_abi_ims_srv_list_t *out)
{
    static const int32_t kTypes[4] = {
        OPENMIPC_HRIL_IMS_CALL_TYPE_VOICE,
        OPENMIPC_HRIL_IMS_CALL_TYPE_VT_TX,
        OPENMIPC_HRIL_IMS_CALL_TYPE_SMS,
        OPENMIPC_HRIL_IMS_CALL_TYPE_UT
    };
    static const uint32_t kFlags[4] = {
        OPENMIPC_HRIL_IMS_FLAG_VOICE,
        OPENMIPC_HRIL_IMS_FLAG_VIDEO,
        OPENMIPC_HRIL_IMS_FLAG_SMS,
        OPENMIPC_HRIL_IMS_FLAG_UT
    };
    int32_t net_mode = 14; /* LTE */
    if (!xw || !out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (xw->ims_reg_tech == OPENMIPC_HRIL_IMS_TECH_NR) {
        net_mode = 20;
    } else if (xw->ims_reg_tech == OPENMIPC_HRIL_IMS_TECH_IWLAN ||
               xw->wfc_state == WFC_STATE_REGISTERED) {
        net_mode = 18;
    }
    out->validServiceNum = 4;
    for (size_t i = 0u; i < 4u; i++) {
        bool en = (xw->ims_registered != 0) &&
                  (((uint32_t)xw->ims_service_flags & kFlags[i]) != 0u);
        int32_t st = en ? OPENMIPC_HRIL_IMS_SRV_FULL : OPENMIPC_HRIL_IMS_SRV_INACTIVE;
        out->items[i].currSrvStatus = st;
        out->items[i].callType = kTypes[i];
        out->items[i].network = net_mode;
        out->items[i].userdata = "";
        out->items[i].accTechNum = 1;
        out->items[i].acc[0].networkMode = net_mode;
        out->items[i].acc[0].status = st;
        out->items[i].acc[0].regState = en ? 1 : 0;
    }
}

/* =========================================================================
 * Internal Slot State Upsert & Unsolicited MIPC IND Processing
 * ========================================================================= */

static void upsert_pdp_locked(openmipc_hril_slot_state_t *st, const openmipc_hril_pdp_item_t *item)
{
    for (uint32_t i = 0u; i < st->pdp_count && i < OPENMIPC_HRIL_MAX_PDP_ITEMS; i++) {
        if (st->pdps[i].cid == item->cid) {
            if (item->active == 0) {
                for (uint32_t j = i; j + 1u < st->pdp_count; j++) {
                    st->pdps[j] = st->pdps[j + 1u];
                }
                st->pdp_count--;
                memset(&st->pdps[st->pdp_count], 0, sizeof(st->pdps[0]));
            } else {
                st->pdps[i] = *item;
            }
            return;
        }
    }
    if (item->active != 0 && st->pdp_count < OPENMIPC_HRIL_MAX_PDP_ITEMS) {
        st->pdps[st->pdp_count++] = *item;
    }
}

static void upsert_call_locked(openmipc_hril_slot_state_t *st, const openmipc_hril_call_item_t *call)
{
    for (uint32_t i = 0u; i < st->call_count && i < OPENMIPC_HRIL_MAX_CALL_ITEMS; i++) {
        if (st->calls[i].index == call->index) {
            if (call->state == OPENMIPC_HRIL_CALL_DISCONNECTED) {
                for (uint32_t j = i; j + 1u < st->call_count; j++) {
                    st->calls[j] = st->calls[j + 1u];
                }
                st->call_count--;
                memset(&st->calls[st->call_count], 0, sizeof(st->calls[0]));
            } else {
                st->calls[i] = *call;
            }
            return;
        }
    }
    if (call->state != OPENMIPC_HRIL_CALL_DISCONNECTED &&
        st->call_count < OPENMIPC_HRIL_MAX_CALL_ITEMS) {
        st->calls[st->call_count++] = *call;
    }
}

static int32_t wfc_rat_to_hril_tech(wfc_rat_t rat, int32_t fallback_tech)
{
    switch (rat) {
    case WFC_RAT_NR:
        return OPENMIPC_HRIL_TECH_NR;
    case WFC_RAT_LTE:
        return OPENMIPC_HRIL_TECH_LTE;
    case WFC_RAT_IWLAN:
        return OPENMIPC_HRIL_TECH_IWLAN;
    default:
        return (fallback_tech != OPENMIPC_HRIL_TECH_IWLAN) ?
               fallback_tech : OPENMIPC_HRIL_TECH_UNKNOWN;
    }
}

static void apply_wfc_transition_locked(openmipc_hril_slot_state_t *st,
                                        wfc_state_t new_state, bool registered,
                                        wfc_rat_t cell_rat)
{
    openmipc_hril_xcap_wfc_t *xw = &st->xcap_wfc;
    if (registered && new_state == WFC_STATE_REGISTERED) {
        if (st->reg.ps_radio_tech != OPENMIPC_HRIL_TECH_IWLAN &&
            st->reg.ps_radio_tech != OPENMIPC_HRIL_TECH_UNKNOWN) {
            st->last_cell_ps_tech = st->reg.ps_radio_tech;
        }
        xw->ims_registered = 1;
        xw->ims_reg_tech = OPENMIPC_HRIL_IMS_TECH_IWLAN;
        xw->ims_service_flags |= (int32_t)(OPENMIPC_HRIL_IMS_FLAG_VOICE |
                                           OPENMIPC_HRIL_IMS_FLAG_SMS |
                                           OPENMIPC_HRIL_IMS_FLAG_UT);
        st->reg.ps_radio_tech = OPENMIPC_HRIL_TECH_IWLAN;
    } else {
        if (xw->ims_reg_tech == OPENMIPC_HRIL_IMS_TECH_IWLAN) {
            xw->ims_registered = 0;
            xw->ims_reg_tech = OPENMIPC_HRIL_IMS_TECH_NONE;
            xw->ims_service_flags = 0;
        }
        if (st->reg.ps_radio_tech == OPENMIPC_HRIL_TECH_IWLAN) {
            st->reg.ps_radio_tech = wfc_rat_to_hril_tech(cell_rat, st->last_cell_ps_tech);
        }
    }
}

static openmipc_hril_unsol_evt_t *alloc_evt_slot(openmipc_hril_unsol_evt_t **evts_ptr,
                                                 size_t *evts_cnt, size_t max_evts)
{
    if (!evts_ptr || !evts_cnt || *evts_cnt >= max_evts) {
        return NULL;
    }
    if (!*evts_ptr) {
        *evts_ptr = (openmipc_hril_unsol_evt_t *)calloc(max_evts, sizeof(openmipc_hril_unsol_evt_t));
        if (!*evts_ptr) {
            return NULL;
        }
    }
    openmipc_hril_unsol_evt_t *slot = &(*evts_ptr)[*evts_cnt];
    memset(slot, 0, sizeof(*slot));
    (*evts_cnt)++;
    return slot;
}

static void fill_pdp_list_evt(uint8_t s, const openmipc_hril_slot_state_t *st,
                              openmipc_hril_unsol_evt_t *dst)
{
    openmipc_hril_wrsp_pdp_list_t *ev;
    if (!dst) {
        return;
    }
    dst->slot_id = s;
    dst->evt_opcode = OPENMIPC_HRIL_EVT_DATA_CALL;
    dst->payload_len = (uint32_t)sizeof(openmipc_hril_wrsp_pdp_list_t);
    ev = (openmipc_hril_wrsp_pdp_list_t *)dst->payload;
    memset(ev, 0, sizeof(*ev));
    ev->base.slot_id = (int32_t)s;
    uint32_t cnt = (st->pdp_count <= OPENMIPC_HRIL_MAX_PDP_ITEMS) ?
                   st->pdp_count : OPENMIPC_HRIL_MAX_PDP_ITEMS;
    ev->count = cnt;
    for (uint32_t i = 0u; i < cnt; i++) {
        ev->items[i] = st->pdps[i];
    }
}

static void fill_ims_call_list_evt(uint8_t s, const openmipc_hril_slot_state_t *st,
                                   openmipc_hril_unsol_evt_t *dst)
{
    openmipc_hril_wrsp_call_list_t *ev;
    if (!dst) {
        return;
    }
    dst->slot_id = s;
    dst->evt_opcode = OPENMIPC_HRIL_EVT_IMS_CALL_STATE;
    dst->payload_len = (uint32_t)sizeof(openmipc_hril_wrsp_call_list_t);
    ev = (openmipc_hril_wrsp_call_list_t *)dst->payload;
    memset(ev, 0, sizeof(*ev));
    ev->base.slot_id = (int32_t)s;
    uint32_t cnt = 0u;
    for (uint32_t i = 0u; i < st->call_count && i < OPENMIPC_HRIL_MAX_CALL_ITEMS; i++) {
        if (st->calls[i].voice_domain != 0) {
            ev->items[cnt++] = st->calls[i];
        }
    }
    ev->count = cnt;
}

static void compute_slot_in_call(const openmipc_hril_slot_state_t *st,
                                 int32_t *out_in_call, int32_t *out_domain)
{
    int32_t in_call = 0;
    int32_t domain = 0;
    for (uint32_t i = 0u; i < st->call_count && i < OPENMIPC_HRIL_MAX_CALL_ITEMS; i++) {
        int32_t cst = st->calls[i].state;
        if (cst == OPENMIPC_HRIL_CALL_ACTIVE ||
            cst == OPENMIPC_HRIL_CALL_HOLDING ||
            cst == OPENMIPC_HRIL_CALL_DIALING ||
            cst == OPENMIPC_HRIL_CALL_ALERTING) {
            in_call = 1;
            domain = st->calls[i].voice_domain ? 1 : 0;
            break;
        }
    }
    *out_in_call = in_call;
    *out_domain = domain;
}

static int process_mipc_ind_locked(openmipc_hril_ctx_t *ctx, const uint8_t *frame, size_t len,
                                   openmipc_hril_unsol_evt_t **evts_ptr, size_t *evts_cnt,
                                   size_t max_evts)
{
    mipc_decoded_msg_t msg;
    int rc = mipc_decode_frame(frame, len, &msg);
    if (rc != 0) {
        ctx->stats.mipc_bad_frames++;
        return rc;
    }
    if (!valid_slot(msg.hdr.sim_ps_id)) {
        ctx->stats.mipc_bad_frames++;
        return -EINVAL;
    }
    uint8_t s = msg.hdr.sim_ps_id;
    openmipc_hril_slot_state_t *st = &ctx->slots[s];
    ctx->stats.mipc_ind++;

    switch (msg.hdr.msg_id) {
    case MIPC_SYS_RADIO_STATE_IND: {
        int32_t rstate = OPENMIPC_HRIL_RADIO_UNAVAILABLE;
        rc = openmipc_hril_decode_radio_power_rsp(frame, len, &rstate, NULL);
        if (rc != 0) {
            ctx->stats.mipc_bad_frames++;
            return rc;
        }
        st->radio_state = rstate;
        openmipc_hril_unsol_evt_t *dst = alloc_evt_slot(evts_ptr, evts_cnt, max_evts);
        if (dst) {
            openmipc_hril_wrsp_scalar_t ev;
            memset(&ev, 0, sizeof(ev));
            ev.base.slot_id = (int32_t)s;
            ev.value0 = rstate;
            dst->slot_id = s;
            dst->evt_opcode = OPENMIPC_HRIL_EVT_RADIO_STATE;
            dst->payload_len = (uint32_t)sizeof(ev);
            memcpy(dst->payload, &ev, sizeof(ev));
        }
        return 0;
    }
    case MIPC_SIM_STATUS_IND: {
        rc = openmipc_hril_decode_sim_rsp(frame, len, &st->sim, NULL);
        if (rc != 0) {
            ctx->stats.mipc_bad_frames++;
            return rc;
        }
        openmipc_hril_unsol_evt_t *dst = alloc_evt_slot(evts_ptr, evts_cnt, max_evts);
        if (dst) {
            openmipc_hril_wrsp_sim_status_t ev;
            memset(&ev, 0, sizeof(ev));
            ev.base.slot_id = (int32_t)s;
            ev.index = (int32_t)s;
            ev.sim_type = st->sim.sim_type;
            ev.sim_state = st->sim.sim_state;
            if (st->sim.iccid[0] != '\0') {
                (void)modem_copy_str(ev.iccid, sizeof(ev.iccid), st->sim.iccid_redacted);
            }
            dst->slot_id = s;
            dst->evt_opcode = OPENMIPC_HRIL_EVT_SIM_STATUS;
            dst->payload_len = (uint32_t)sizeof(ev);
            memcpy(dst->payload, &ev, sizeof(ev));
        }
        return 0;
    }
    case MIPC_NW_REG_STATE_IND: {
        bool has_cs = (mipc_find_tlv(&msg, HRIL_MIPC_T_REG_CS_STATE) != NULL) ||
                      (mipc_find_tlv(&msg, HRIL_MIPC_T_REG_CS_RAT) != NULL);
        bool has_ps = (mipc_find_tlv(&msg, HRIL_MIPC_T_REG_PS_STATE) != NULL) ||
                      (mipc_find_tlv(&msg, HRIL_MIPC_T_REG_PS_RAT) != NULL) ||
                      (mipc_find_tlv(&msg, HRIL_MIPC_T_REG_NR_FLAGS) != NULL);
        rc = openmipc_hril_decode_reg_rsp(frame, len, &st->reg, NULL);
        if (rc != 0) {
            ctx->stats.mipc_bad_frames++;
            return rc;
        }
        if (st->reg.ps_radio_tech != OPENMIPC_HRIL_TECH_IWLAN &&
            st->reg.ps_radio_tech != OPENMIPC_HRIL_TECH_UNKNOWN) {
            st->last_cell_ps_tech = st->reg.ps_radio_tech;
        }
        if (st->xcap_wfc.wfc_state == WFC_STATE_REGISTERED) {
            st->reg.ps_radio_tech = OPENMIPC_HRIL_TECH_IWLAN;
        }
        if (has_cs) {
            openmipc_hril_unsol_evt_t *dst = alloc_evt_slot(evts_ptr, evts_cnt, max_evts);
            if (dst) {
                openmipc_hril_wrsp_reg_status_t ev;
                memset(&ev, 0, sizeof(ev));
                ev.base.slot_id = (int32_t)s;
                ev.base.ril_request = OPENMIPC_HRIL_REG_TYPE_CS;
                ev.notify_mode = 2;
                ev.reg_status = st->reg.cs_reg_status;
                ev.lac_code = (int32_t)st->reg.lac_tac;
                ev.radio_technology = st->reg.cs_radio_tech;
                ev.cell_id = (int64_t)st->reg.cell_id;
                ev.is_dc_nr_restricted = st->reg.is_dc_nr_restricted;
                ev.is_endc_available = st->reg.is_endc_available;
                ev.is_nr_available = st->reg.is_nr_available;
                dst->slot_id = s;
                dst->evt_opcode = OPENMIPC_HRIL_EVT_NET_REG;
                dst->payload_len = (uint32_t)sizeof(ev);
                memcpy(dst->payload, &ev, sizeof(ev));
            }
        }
        if (has_ps || !has_cs) {
            openmipc_hril_unsol_evt_t *dst = alloc_evt_slot(evts_ptr, evts_cnt, max_evts);
            if (dst) {
                openmipc_hril_wrsp_reg_status_t ev;
                memset(&ev, 0, sizeof(ev));
                ev.base.slot_id = (int32_t)s;
                ev.base.ril_request = OPENMIPC_HRIL_REG_TYPE_PS;
                ev.notify_mode = 2;
                ev.reg_status = st->reg.ps_reg_status;
                ev.lac_code = (int32_t)st->reg.lac_tac;
                ev.radio_technology = st->reg.ps_radio_tech;
                ev.cell_id = (int64_t)st->reg.cell_id;
                ev.is_dc_nr_restricted = st->reg.is_dc_nr_restricted;
                ev.is_endc_available = st->reg.is_endc_available;
                ev.is_nr_available = st->reg.is_nr_available;
                dst->slot_id = s;
                dst->evt_opcode = OPENMIPC_HRIL_EVT_NET_REG;
                dst->payload_len = (uint32_t)sizeof(ev);
                memcpy(dst->payload, &ev, sizeof(ev));
            }
        }
        return 0;
    }
    case MIPC_NW_SIGNAL_IND: {
        rc = openmipc_hril_decode_signal_rsp(frame, len, &st->signal, NULL);
        if (rc != 0) {
            ctx->stats.mipc_bad_frames++;
            return rc;
        }
        openmipc_hril_unsol_evt_t *dst = alloc_evt_slot(evts_ptr, evts_cnt, max_evts);
        if (dst) {
            openmipc_hril_wrsp_signal_t ev;
            memset(&ev, 0, sizeof(ev));
            ev.base.slot_id = (int32_t)s;
            ev.gw_rxlev = st->signal.gw_rxlev;
            ev.gw_ber = st->signal.gw_ber;
            ev.cdma_rssi = st->signal.cdma_rssi;
            ev.cdma_ecno = st->signal.cdma_ecno;
            ev.wcdma_rxlev = st->signal.wcdma_rxlev;
            ev.wcdma_ecio = st->signal.wcdma_ecio;
            ev.wcdma_rscp = st->signal.wcdma_rscp;
            ev.wcdma_ber = st->signal.wcdma_ber;
            ev.lte_rxlev = st->signal.lte_rxlev;
            ev.lte_rsrp = st->signal.lte_rsrp;
            ev.lte_rsrq = st->signal.lte_rsrq;
            ev.lte_snr = st->signal.lte_snr;
            ev.tdscdma_rscp = st->signal.tdscdma_rscp;
            ev.nr_rsrp = st->signal.nr_rsrp;
            ev.nr_rsrq = st->signal.nr_rsrq;
            ev.nr_sinr = st->signal.nr_sinr;
            dst->slot_id = s;
            dst->evt_opcode = OPENMIPC_HRIL_EVT_SIGNAL;
            dst->payload_len = (uint32_t)sizeof(ev);
            memcpy(dst->payload, &ev, sizeof(ev));
        }
        return 0;
    }
    case MIPC_DATA_CALL_LIST_IND: {
        openmipc_hril_pdp_item_t pdps[OPENMIPC_HRIL_MAX_PDP_ITEMS];
        size_t cnt = 0u;
        rc = openmipc_hril_decode_pdp_list_rsp(frame, len, pdps, OPENMIPC_HRIL_MAX_PDP_ITEMS,
                                               &cnt, NULL);
        if (rc != 0) {
            ctx->stats.mipc_bad_frames++;
            return rc;
        }
        if (cnt == 0u) {
            st->pdp_count = 0u;
            memset(st->pdps, 0, sizeof(st->pdps));
        } else if (cnt == 1u) {
            upsert_pdp_locked(st, &pdps[0]);
        } else {
            st->pdp_count = 0u;
            memset(st->pdps, 0, sizeof(st->pdps));
            for (size_t i = 0u; i < cnt; i++) {
                upsert_pdp_locked(st, &pdps[i]);
            }
        }
        fill_pdp_list_evt(s, st, alloc_evt_slot(evts_ptr, evts_cnt, max_evts));
        return 0;
    }
    case MIPC_SMS_NEW_IND: {
        char pdu[560];
        uint8_t tech = 0u;
        rc = tlv_get_safe_str(&msg, HRIL_MIPC_T_SMS_PDU, pdu, sizeof(pdu));
        if (rc != 0 || !is_hex_str_even(pdu, 2u, OPENMIPC_HRIL_MAX_SMS_PDU_HEX)) {
            ctx->stats.mipc_bad_frames++;
            return -EBADMSG;
        }
        (void)tlv_get_u8(&msg, HRIL_MIPC_T_SMS_TECH, &tech);
        openmipc_hril_unsol_evt_t *dst = alloc_evt_slot(evts_ptr, evts_cnt, max_evts);
        if (dst) {
            openmipc_hril_wevt_sms_t ev;
            memset(&ev, 0, sizeof(ev));
            ev.base.slot_id = (int32_t)s;
            ev.sms_type = (tech == 2u) ? 1 : 0;
            ev.sim_index = -1;
            (void)modem_copy_str(ev.text, sizeof(ev.text), pdu);
            dst->slot_id = s;
            dst->evt_opcode = OPENMIPC_HRIL_EVT_NEW_SMS;
            dst->payload_len = (uint32_t)sizeof(ev);
            memcpy(dst->payload, &ev, sizeof(ev));
        }
        modem_secure_zero(pdu, sizeof(pdu));
        return 0;
    }
    case MIPC_CALL_STATUS_IND: {
        openmipc_hril_call_item_t calls[OPENMIPC_HRIL_MAX_CALL_ITEMS];
        size_t cnt = 0u;
        bool has_ims = false;
        bool has_cs = false;
        rc = openmipc_hril_decode_call_list_rsp(frame, len, calls, OPENMIPC_HRIL_MAX_CALL_ITEMS,
                                                &cnt, NULL);
        if (rc != 0) {
            ctx->stats.mipc_bad_frames++;
            return rc;
        }
        if (cnt == 0u) {
            for (uint32_t i = 0u; i < st->call_count && i < OPENMIPC_HRIL_MAX_CALL_ITEMS; i++) {
                if (st->calls[i].voice_domain != 0) has_ims = true;
                else has_cs = true;
            }
            if (!has_ims && !has_cs) {
                has_cs = true;
            }
            st->call_count = 0u;
            memset(st->calls, 0, sizeof(st->calls));
        } else if (cnt == 1u) {
            if (calls[0].voice_domain != 0) has_ims = true;
            else has_cs = true;
            upsert_call_locked(st, &calls[0]);
        } else {
            st->call_count = 0u;
            memset(st->calls, 0, sizeof(st->calls));
            for (size_t i = 0u; i < cnt; i++) {
                if (calls[i].voice_domain != 0) has_ims = true;
                else has_cs = true;
                upsert_call_locked(st, &calls[i]);
            }
        }
        if (has_ims) {
            fill_ims_call_list_evt(s, st, alloc_evt_slot(evts_ptr, evts_cnt, max_evts));
        }
        if (has_cs) {
            openmipc_hril_unsol_evt_t *dst = alloc_evt_slot(evts_ptr, evts_cnt, max_evts);
            if (dst) {
                openmipc_hril_wrsp_scalar_t ev;
                int32_t in_call = 0, dom = 0;
                compute_slot_in_call(st, &in_call, &dom);
                memset(&ev, 0, sizeof(ev));
                ev.base.slot_id = (int32_t)s;
                ev.value0 = in_call;
                ev.value1 = dom;
                dst->slot_id = s;
                dst->evt_opcode = OPENMIPC_HRIL_EVT_CALL_STATE;
                dst->payload_len = (uint32_t)sizeof(ev);
                memcpy(dst->payload, &ev, sizeof(ev));
            }
        }
        return 0;
    }
    case MIPC_IMS_REG_STATE_IND: {
        uint8_t reg_st = 0u;
        uint8_t reg_tech = 0u;
        uint32_t srv_flags = 0u;
        if (tlv_get_u8(&msg, HRIL_MIPC_T_IMS_REG_STATE, &reg_st) != 0) {
            /* Fallback to legacy MIPC_T_IMS_REG = 0x0001 */
            if (tlv_get_u8(&msg, MIPC_T_IMS_REG, &reg_st) != 0) {
                ctx->stats.mipc_bad_frames++;
                return -EBADMSG;
            }
        }
        (void)tlv_get_u8(&msg, HRIL_MIPC_T_IMS_REG_TECH, &reg_tech);
        (void)tlv_get_u32(&msg, HRIL_MIPC_T_IMS_SRV_FLAGS, &srv_flags);
        if (reg_tech > (uint8_t)OPENMIPC_HRIL_IMS_TECH_NR) {
            ctx->stats.mipc_bad_frames++;
            return -EBADMSG;
        }
        st->xcap_wfc.ims_registered = (reg_st != 0u) ? 1 : 0;
        st->xcap_wfc.ims_reg_tech = (int32_t)reg_tech;
        st->xcap_wfc.ims_service_flags = (int32_t)(srv_flags & 0x0Fu);
        openmipc_hril_unsol_evt_t *dst = alloc_evt_slot(evts_ptr, evts_cnt, max_evts);
        if (dst) {
            openmipc_hril_wrsp_ims_reg_t ev;
            memset(&ev, 0, sizeof(ev));
            ev.base.slot_id = (int32_t)s;
            ev.is_registered = st->xcap_wfc.ims_registered;
            ev.reg_tech = st->xcap_wfc.ims_reg_tech;
            ev.service_flags = st->xcap_wfc.ims_service_flags;
            dst->slot_id = s;
            dst->evt_opcode = OPENMIPC_HRIL_EVT_IMS_REG;
            dst->payload_len = (uint32_t)sizeof(ev);
            memcpy(dst->payload, &ev, sizeof(ev));
        }
        return 0;
    }
    case MIPC_WFC_REG_STATE_IND: {
        wfc_mipc_reg_msg_t wmsg;
        rc = wfc_mipc_decode_reg_notify(frame, len, &wmsg, NULL);
        if (rc != 0) {
            ctx->stats.mipc_bad_frames++;
            return rc;
        }
        st->xcap_wfc.wfc_state = wmsg.state;
        st->xcap_wfc.wfc_rat = wmsg.rat;
        st->xcap_wfc.wfc_natt_enabled = wmsg.natt_enabled;
        (void)modem_copy_str(st->xcap_wfc.epdg_fqdn, sizeof(st->xcap_wfc.epdg_fqdn),
                             wmsg.epdg_fqdn);
        apply_wfc_transition_locked(st, wmsg.state, wmsg.registered, wmsg.rat);
        openmipc_hril_unsol_evt_t *dst = alloc_evt_slot(evts_ptr, evts_cnt, max_evts);
        if (dst) {
            openmipc_hril_wrsp_ims_reg_t ev;
            memset(&ev, 0, sizeof(ev));
            ev.base.slot_id = (int32_t)s;
            ev.is_registered = st->xcap_wfc.ims_registered;
            ev.reg_tech = st->xcap_wfc.ims_reg_tech;
            ev.service_flags = st->xcap_wfc.ims_service_flags;
            dst->slot_id = s;
            dst->evt_opcode = OPENMIPC_HRIL_EVT_IMS_REG;
            dst->payload_len = (uint32_t)sizeof(ev);
            memcpy(dst->payload, &ev, sizeof(ev));
        }
        return 0;
    }
    default:
        return 0;
    }
}

int openmipc_hril_process_mipc_ind(openmipc_hril_ctx_t *ctx, const uint8_t *mipc_frame,
                                   size_t frame_len, openmipc_hril_unsol_evt_t *out_evt)
{
    openmipc_hril_unsol_evt_t *evts = NULL;
    size_t evts_cnt = 0u;
    openmipc_hril_evt_cb_t cb = NULL;
    void *cb_user = NULL;
    int rc;

    if (!ctx || !ctx->initialized || !mipc_frame) {
        return -EINVAL;
    }
    if (out_evt) {
        memset(out_evt, 0, sizeof(*out_evt));
    }
    pthread_mutex_lock(&ctx->lock);
    rc = process_mipc_ind_locked(ctx, mipc_frame, frame_len, &evts, &evts_cnt, 2u);
    if (rc == 0 && evts_cnt > 0u) {
        cb = ctx->evt_cb;
        cb_user = ctx->evt_user;
    }
    pthread_mutex_unlock(&ctx->lock);

    if (out_evt && rc == 0 && evts && evts_cnt > 0u) {
        /* If both CS and PS events were produced, expose the last (PS) in out_evt */
        *out_evt = evts[evts_cnt - 1u];
    }
    if (cb && evts) {
        for (size_t i = 0u; i < evts_cnt; i++) {
            if (evts[i].evt_opcode != 0u) {
                cb(&evts[i], cb_user);
            }
        }
    }
    if (evts) {
        modem_secure_zero(evts, 2u * sizeof(*evts));
        free(evts);
    }
    return rc;
}

/* =========================================================================
 * Southbound openmipcd Connection & Transaction Engine
 * ========================================================================= */

static uint32_t alloc_next_seq_locked(openmipc_hril_ctx_t *ctx)
{
    uint32_t seq = ctx->next_seq++;
    if (ctx->next_seq == 0u) {
        ctx->next_seq = 1u;
    }
    if (seq == 0u) {
        seq = 1u;
        ctx->next_seq = 2u;
    }
    return seq;
}

static void queue_radio_unavail_evts_locked(openmipc_hril_ctx_t *ctx,
                                            openmipc_hril_unsol_evt_t **evts_ptr,
                                            size_t *evts_cnt, size_t max_evts)
{
    for (size_t s = 0u; s < OPENMIPC_HRIL_MAX_SLOTS; s++) {
        ctx->slots[s].radio_state = OPENMIPC_HRIL_RADIO_UNAVAILABLE;
        openmipc_hril_unsol_evt_t *dst = alloc_evt_slot(evts_ptr, evts_cnt, max_evts);
        if (dst) {
            openmipc_hril_wrsp_scalar_t ev;
            memset(&ev, 0, sizeof(ev));
            ev.base.slot_id = (int32_t)s;
            ev.value0 = OPENMIPC_HRIL_RADIO_UNAVAILABLE;
            dst->slot_id = (uint8_t)s;
            dst->evt_opcode = OPENMIPC_HRIL_EVT_RADIO_STATE;
            dst->payload_len = (uint32_t)sizeof(ev);
            memcpy(dst->payload, &ev, sizeof(ev));
        }
    }
}

static void drop_link_locked(openmipc_hril_ctx_t *ctx)
{
    if (ctx->mipc_fd >= 0) {
        close(ctx->mipc_fd);
        ctx->mipc_fd = -1;
    }
    if (ctx->connected && ctx->subscribed) {
        ctx->stats.link_drops++;
    }
    ctx->connected = false;
    ctx->subscribed = false;
    ctx->modem_link_up = false;
    for (size_t s = 0u; s < OPENMIPC_HRIL_MAX_SLOTS; s++) {
        ctx->slots[s].radio_state = OPENMIPC_HRIL_RADIO_UNAVAILABLE;
    }
}

static int wait_ipc_reply_locked(openmipc_hril_ctx_t *ctx, uint16_t expect_op, uint32_t expect_seq,
                                 uint8_t *out_buf, size_t out_cap, size_t *out_len,
                                 openmipc_hril_unsol_evt_t **queued_ptr, size_t *queued_cnt)
{
    uint64_t deadline = modem_now_monotonic_ms() + (uint64_t)ctx->cfg.rpc_timeout_ms;
    uint8_t *rx_buf = (uint8_t *)malloc(MIPC_MAX_FRAME_LEN);
    if (!rx_buf) {
        return -ENOMEM;
    }

    int rc = -ETIMEDOUT;
    for (;;) {
        uint64_t now = modem_now_monotonic_ms();
        int rem_ms = (now >= deadline) ? 0 : (int)(deadline - now);
        struct pollfd pfd;
        pfd.fd = ctx->mipc_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int pr = poll(&pfd, 1u, rem_ms);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            rc = -errno;
            break;
        }
        if (pr == 0) {
            rc = -ETIMEDOUT;
            break;
        }

        modem_ipc_hdr_t rh;
        ssize_t rr = modem_ipc_recv_frame(ctx->mipc_fd, OPENMIPC_IPC_MAGIC, &rh,
                                          rx_buf, MIPC_MAX_FRAME_LEN);
        if (rr == -EAGAIN) {
            if ((pfd.revents & (POLLHUP | POLLERR)) != 0) {
                drop_link_locked(ctx);
                rc = -ECONNRESET;
                break;
            }
            continue;
        }
        if (rr <= 0) {
            drop_link_locked(ctx);
            rc = (rr == 0) ? -ECONNRESET : (int)rr;
            break;
        }

        if ((rh.flags & MODEM_IPC_FLAG_EVENT) != 0u) {
            if (rh.opcode == OPENMIPC_IPC_LINK_EVENT && rh.payload_len >= 1u) {
                ctx->modem_link_up = (rx_buf[0] != 0u);
                if (!ctx->modem_link_up) {
                    ctx->stats.link_drops++;
                    queue_radio_unavail_evts_locked(ctx, queued_ptr, queued_cnt,
                                                    HRIL_MAX_QUEUED_IND);
                }
            } else if (rh.opcode == OPENMIPC_IPC_IND_EVENT && rh.payload_len > 0u) {
                (void)process_mipc_ind_locked(ctx, rx_buf, rh.payload_len,
                                              queued_ptr, queued_cnt, HRIL_MAX_QUEUED_IND);
            }
            continue;
        }

        /* Wraparound-safe stale reply discard for any earlier timed-out RPC */
        if ((rh.flags & MODEM_IPC_FLAG_RESP) != 0u &&
            (int32_t)(rh.seq - expect_seq) < 0) {
            continue;
        }
        if (rh.opcode != expect_op || rh.seq != expect_seq ||
            (rh.flags & MODEM_IPC_FLAG_RESP) == 0u) {
            ctx->stats.mipc_bad_frames++;
            rc = -EPROTO;
            break;
        }
        if ((rh.flags & MODEM_IPC_FLAG_ERROR) != 0u) {
            int32_t neg_err = -EIO;
            if (rh.payload_len >= 4u) {
                neg_err = (int32_t)modem_get_le32(rx_buf);
            }
            if (neg_err == -ENOTCONN || neg_err == -ECONNRESET) {
                ctx->modem_link_up = false;
            }
            rc = (neg_err < 0) ? neg_err : -EIO;
            break;
        }
        if (rh.payload_len > out_cap) {
            rc = -ENOSPC;
            break;
        }
        if (rh.payload_len > 0u && out_buf) {
            memcpy(out_buf, rx_buf, rh.payload_len);
        }
        if (out_len) {
            *out_len = rh.payload_len;
        }
        rc = 0;
        break;
    }

    modem_secure_zero(rx_buf, MIPC_MAX_FRAME_LEN);
    free(rx_buf);
    return rc;
}

static void dispatch_queued_evts(openmipc_hril_evt_cb_t cb, void *user,
                                 const openmipc_hril_unsol_evt_t *evts, size_t cnt)
{
    if (!cb || !evts) {
        return;
    }
    for (size_t i = 0u; i < cnt; i++) {
        if (evts[i].evt_opcode != 0u) {
            cb(&evts[i], user);
        }
    }
}

int openmipc_hril_connect(openmipc_hril_ctx_t *ctx)
{
    struct sockaddr_un addr;
    struct ucred cred;
    socklen_t clen = (socklen_t)sizeof(cred);
    int fd;
    int rc;

    if (!ctx || !ctx->initialized) {
        return -EINVAL;
    }
    if (!openmipc_hril_is_runtime_enabled(ctx)) {
        pthread_mutex_lock(&ctx->lock);
        ctx->stats.gate_rejects++;
        pthread_mutex_unlock(&ctx->lock);
        return -EPERM;
    }

    pthread_mutex_lock(&ctx->lock);
    if (ctx->connected && ctx->mipc_fd >= 0) {
        pthread_mutex_unlock(&ctx->lock);
        return 0;
    }
    if (strlen(ctx->cfg.mipc_sock_path) >= sizeof(addr.sun_path)) {
        pthread_mutex_unlock(&ctx->lock);
        return -ENAMETOOLONG;
    }

    fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        int err = -errno;
        pthread_mutex_unlock(&ctx->lock);
        return err;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, ctx->cfg.mipc_sock_path, strlen(ctx->cfg.mipc_sock_path) + 1u);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int err = -errno;
        close(fd);
        pthread_mutex_unlock(&ctx->lock);
        return err;
    }

    memset(&cred, 0, sizeof(cred));
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
        clen != (socklen_t)sizeof(cred)) {
        close(fd);
        pthread_mutex_unlock(&ctx->lock);
        return -EACCES;
    }
    {
        uid_t expected = (ctx->cfg.expected_peer_uid >= 0) ?
                         (uid_t)ctx->cfg.expected_peer_uid : geteuid();
        if (cred.uid != expected && cred.uid != 0u) {
            close(fd);
            pthread_mutex_unlock(&ctx->lock);
            return -EACCES;
        }
    }

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) {
        (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }

    ctx->mipc_fd = fd;
    ctx->connected = true;

    /* Handshake: PING + SUBSCRIBE_IND */
    uint8_t ack[64];
    size_t ack_len = 0u;
    uint32_t seq1 = alloc_next_seq_locked(ctx);
    rc = modem_ipc_send_frame(ctx->mipc_fd, OPENMIPC_IPC_MAGIC, OPENMIPC_IPC_PING,
                              0u, seq1, NULL, 0u);
    if (rc == 0) {
        rc = wait_ipc_reply_locked(ctx, OPENMIPC_IPC_PING, seq1, ack, sizeof(ack),
                                   &ack_len, NULL, NULL);
    }
    if (rc == 0) {
        uint8_t sub = 1u;
        uint32_t seq2 = alloc_next_seq_locked(ctx);
        rc = modem_ipc_send_frame(ctx->mipc_fd, OPENMIPC_IPC_MAGIC, OPENMIPC_IPC_SUBSCRIBE_IND,
                                  0u, seq2, &sub, 1u);
        if (rc == 0) {
            rc = wait_ipc_reply_locked(ctx, OPENMIPC_IPC_SUBSCRIBE_IND, seq2,
                                       ack, sizeof(ack), &ack_len, NULL, NULL);
        }
    }
    if (rc != 0) {
        drop_link_locked(ctx);
        pthread_mutex_unlock(&ctx->lock);
        return rc;
    }
    ctx->subscribed = true;
    ctx->modem_link_up = true;
    if (ctx->ever_connected) {
        ctx->stats.reconnects++;
    }
    ctx->ever_connected = true;
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

void openmipc_hril_disconnect(openmipc_hril_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized) {
        return;
    }
    pthread_mutex_lock(&ctx->lock);
    if (ctx->mipc_fd >= 0) {
        close(ctx->mipc_fd);
        ctx->mipc_fd = -1;
    }
    ctx->connected = false;
    ctx->subscribed = false;
    ctx->modem_link_up = false;
    pthread_mutex_unlock(&ctx->lock);
}

bool openmipc_hril_is_connected(openmipc_hril_ctx_t *ctx)
{
    bool res = false;
    if (!ctx || !ctx->initialized) {
        return false;
    }
    pthread_mutex_lock(&ctx->lock);
    res = ctx->connected && ctx->mipc_fd >= 0;
    pthread_mutex_unlock(&ctx->lock);
    return res;
}

int openmipc_hril_get_mipc_fd(openmipc_hril_ctx_t *ctx)
{
    int fd = -1;
    if (!ctx || !ctx->initialized) {
        return -1;
    }
    pthread_mutex_lock(&ctx->lock);
    fd = ctx->connected ? ctx->mipc_fd : -1;
    pthread_mutex_unlock(&ctx->lock);
    return fd;
}

void openmipc_hril_get_stats(openmipc_hril_ctx_t *ctx, openmipc_hril_stats_t *out)
{
    if (!ctx || !ctx->initialized || !out) {
        return;
    }
    pthread_mutex_lock(&ctx->lock);
    *out = ctx->stats;
    pthread_mutex_unlock(&ctx->lock);
}

static int mipc_raw_rpc(openmipc_hril_ctx_t *ctx, const uint8_t *tx_frame, size_t tx_len,
                        uint8_t *rx_frame, size_t rx_cap, size_t *out_rx_len)
{
    openmipc_hril_unsol_evt_t *queued = NULL;
    size_t qcnt = 0u;
    openmipc_hril_evt_cb_t cb = NULL;
    void *cb_user = NULL;
    int rc;

    if (!ctx || !ctx->initialized || !tx_frame || tx_len < MIPC_HDR_SIZE || !rx_frame || !out_rx_len) {
        return -EINVAL;
    }
    if (!openmipc_hril_is_runtime_enabled(ctx)) {
        pthread_mutex_lock(&ctx->lock);
        if (ctx->connected) {
            if (ctx->mipc_fd >= 0) {
                close(ctx->mipc_fd);
                ctx->mipc_fd = -1;
            }
            ctx->connected = false;
            ctx->subscribed = false;
            ctx->modem_link_up = false;
        }
        ctx->stats.gate_rejects++;
        ctx->stats.rpc_errors++;
        pthread_mutex_unlock(&ctx->lock);
        return -EPERM;
    }

    mipc_wire_hdr_t tx_hdr;
    if (mipc_decode_header(tx_frame, tx_len, &tx_hdr) != 0) {
        return -EINVAL;
    }

    pthread_mutex_lock(&ctx->lock);
    ctx->stats.rpc_total++;
    if (!ctx->connected || ctx->mipc_fd < 0) {
        ctx->stats.rpc_errors++;
        pthread_mutex_unlock(&ctx->lock);
        return -ENOTCONN;
    }
    uint32_t seq = alloc_next_seq_locked(ctx);
    rc = modem_ipc_send_frame(ctx->mipc_fd, OPENMIPC_IPC_MAGIC, OPENMIPC_IPC_RAW_TX,
                              0u, seq, tx_frame, (uint32_t)tx_len);
    if (rc != 0) {
        if (rc == -EPIPE || rc == -ECONNRESET) {
            drop_link_locked(ctx);
        }
        ctx->stats.rpc_errors++;
        pthread_mutex_unlock(&ctx->lock);
        return rc;
    }
    ctx->stats.mipc_tx++;

    rc = wait_ipc_reply_locked(ctx, OPENMIPC_IPC_RAW_TX, seq, rx_frame, rx_cap, out_rx_len,
                               &queued, &qcnt);
    if (rc == 0) {
        mipc_wire_hdr_t rx_hdr;
        if (mipc_decode_header(rx_frame, *out_rx_len, &rx_hdr) != 0 ||
            rx_hdr.reserved0 != 0u || rx_hdr.hdr_flags != 0u ||
            mipc_msg_is_unsolicited(rx_hdr.msg_id) ||
            rx_hdr.msg_id != tx_hdr.msg_id ||
            rx_hdr.sim_ps_id != tx_hdr.sim_ps_id) {
            rc = -EBADMSG;
            ctx->stats.rpc_errors++;
        } else {
            ctx->stats.mipc_rx++;
        }
    } else {
        ctx->stats.rpc_errors++;
    }
    cb = ctx->evt_cb;
    cb_user = ctx->evt_user;
    pthread_mutex_unlock(&ctx->lock);

    dispatch_queued_evts(cb, cb_user, queued, qcnt);
    if (queued) {
        modem_secure_zero(queued, HRIL_MAX_QUEUED_IND * sizeof(*queued));
        free(queued);
    }
    return rc;
}

int openmipc_hril_drain_mipc_events(openmipc_hril_ctx_t *ctx)
{
    openmipc_hril_unsol_evt_t *queued = NULL;
    size_t qcnt = 0u;
    openmipc_hril_evt_cb_t cb = NULL;
    void *cb_user = NULL;
    uint8_t *rx_buf;
    int rc = 0;

    if (!ctx || !ctx->initialized) {
        return -EINVAL;
    }
    /* Fail-closed hot-disable: immediately drop link & suppress events if flag turned OFF */
    if (!openmipc_hril_is_runtime_enabled(ctx)) {
        pthread_mutex_lock(&ctx->lock);
        if (ctx->mipc_fd >= 0) {
            close(ctx->mipc_fd);
            ctx->mipc_fd = -1;
        }
        ctx->connected = false;
        ctx->subscribed = false;
        ctx->modem_link_up = false;
        ctx->stats.gate_rejects++;
        pthread_mutex_unlock(&ctx->lock);
        return -EPERM;
    }
    rx_buf = (uint8_t *)malloc(MIPC_MAX_FRAME_LEN);
    if (!rx_buf) {
        return -ENOMEM;
    }

    pthread_mutex_lock(&ctx->lock);
    if (!ctx->connected || ctx->mipc_fd < 0) {
        pthread_mutex_unlock(&ctx->lock);
        free(rx_buf);
        return -ENOTCONN;
    }
    for (int budget = 0; budget < 32 && qcnt < HRIL_MAX_QUEUED_IND; budget++) {
        modem_ipc_hdr_t rh;
        ssize_t rr = modem_ipc_recv_frame(ctx->mipc_fd, OPENMIPC_IPC_MAGIC, &rh,
                                          rx_buf, MIPC_MAX_FRAME_LEN);
        if (rr == -EAGAIN) {
            break;
        }
        if (rr <= 0) {
            drop_link_locked(ctx);
            rc = (rr == 0) ? -ECONNRESET : (int)rr;
            break;
        }
        if ((rh.flags & MODEM_IPC_FLAG_EVENT) != 0u) {
            if (rh.opcode == OPENMIPC_IPC_LINK_EVENT && rh.payload_len >= 1u) {
                ctx->modem_link_up = (rx_buf[0] != 0u);
                if (!ctx->modem_link_up) {
                    ctx->stats.link_drops++;
                    queue_radio_unavail_evts_locked(ctx, &queued, &qcnt, HRIL_MAX_QUEUED_IND);
                }
            } else if (rh.opcode == OPENMIPC_IPC_IND_EVENT && rh.payload_len > 0u) {
                (void)process_mipc_ind_locked(ctx, rx_buf, rh.payload_len,
                                              &queued, &qcnt, HRIL_MAX_QUEUED_IND);
            }
        }
    }
    cb = ctx->evt_cb;
    cb_user = ctx->evt_user;
    pthread_mutex_unlock(&ctx->lock);

    modem_secure_zero(rx_buf, MIPC_MAX_FRAME_LEN);
    free(rx_buf);
    dispatch_queued_evts(cb, cb_user, queued, qcnt);
    if (queued) {
        modem_secure_zero(queued, HRIL_MAX_QUEUED_IND * sizeof(*queued));
        free(queued);
    }
    return rc;
}

/* =========================================================================
 * High-Level Synchronous Business RPCs (HRil <-> openmipcd)
 * ========================================================================= */

int openmipc_hril_set_radio_power(openmipc_hril_ctx_t *ctx, uint8_t slot_id, bool power_on,
                                  int32_t *out_radio_state)
{
    uint8_t tx[128], rx[256];
    size_t tx_len = 0u, rx_len = 0u;
    int32_t rstate = OPENMIPC_HRIL_RADIO_UNAVAILABLE;
    int rc;

    if (!valid_slot(slot_id)) return -EINVAL;
    rc = openmipc_hril_encode_radio_power_req(slot_id, 1u, power_on, tx, sizeof(tx), &tx_len);
    if (rc != 0) return rc;
    rc = mipc_raw_rpc(ctx, tx, tx_len, rx, sizeof(rx), &rx_len);
    if (rc != 0) return rc;
    rc = openmipc_hril_decode_radio_power_rsp(rx, rx_len, &rstate, NULL);
    if (rc != 0) return rc;

    pthread_mutex_lock(&ctx->lock);
    ctx->slots[slot_id].radio_state = rstate;
    pthread_mutex_unlock(&ctx->lock);
    if (out_radio_state) *out_radio_state = rstate;
    return 0;
}

int openmipc_hril_get_radio_power(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                  int32_t *out_radio_state)
{
    mipc_builder_t b;
    uint8_t tx[64], rx[256];
    size_t tx_len = 0u, rx_len = 0u;
    int32_t rstate = OPENMIPC_HRIL_RADIO_UNAVAILABLE;
    int rc;

    if (!valid_slot(slot_id) || !out_radio_state) return -EINVAL;
    rc = mipc_builder_init(&b, tx, sizeof(tx), slot_id, MIPC_SYS_GET_RADIO_POWER_REQ, 1u);
    if (rc != 0) return rc;
    rc = mipc_builder_finish(&b, &tx_len);
    if (rc != 0) return rc;
    rc = mipc_raw_rpc(ctx, tx, tx_len, rx, sizeof(rx), &rx_len);
    if (rc != 0) return rc;
    rc = openmipc_hril_decode_radio_power_rsp(rx, rx_len, &rstate, NULL);
    if (rc != 0) return rc;

    pthread_mutex_lock(&ctx->lock);
    ctx->slots[slot_id].radio_state = rstate;
    pthread_mutex_unlock(&ctx->lock);
    *out_radio_state = rstate;
    return 0;
}

int openmipc_hril_get_sim_status(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                 openmipc_hril_sim_info_t *out_sim)
{
    uint8_t tx[64], rx[512];
    size_t tx_len = 0u, rx_len = 0u;
    openmipc_hril_sim_info_t sim;
    int rc;

    if (!valid_slot(slot_id) || !out_sim) return -EINVAL;
    memset(&sim, 0, sizeof(sim));
    sim.sim_state = OPENMIPC_HRIL_SIM_UNKNOWN;
    (void)modem_copy_str(sim.iccid_redacted, sizeof(sim.iccid_redacted), "[UNSET]");
    (void)modem_copy_str(sim.imsi_redacted, sizeof(sim.imsi_redacted), "[UNSET]");

    rc = openmipc_hril_encode_sim_req(slot_id, MIPC_SIM_GET_STATUS_REQ, 1u, tx, sizeof(tx), &tx_len);
    if (rc != 0) return rc;
    rc = mipc_raw_rpc(ctx, tx, tx_len, rx, sizeof(rx), &rx_len);
    if (rc != 0) return rc;
    rc = openmipc_hril_decode_sim_rsp(rx, rx_len, &sim, NULL);
    modem_secure_zero(rx, sizeof(rx));
    if (rc != 0) {
        modem_secure_zero(&sim, sizeof(sim));
        return rc;
    }

    pthread_mutex_lock(&ctx->lock);
    ctx->slots[slot_id].sim = sim;
    pthread_mutex_unlock(&ctx->lock);
    *out_sim = sim;
    modem_secure_zero(&sim, sizeof(sim));
    return 0;
}

static int fetch_sim_id_helper(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                               uint16_t fallback_msg_id, bool is_imsi,
                               bool redacted, char *out, size_t cap)
{
    openmipc_hril_sim_info_t sim;
    int rc;

    if (!valid_slot(slot_id) || !out || cap == 0u) {
        return -EINVAL;
    }
    out[0] = '\0';
    rc = openmipc_hril_get_sim_status(ctx, slot_id, &sim);
    if (rc != 0) {
        return rc;
    }
    const char *raw_ptr = is_imsi ? sim.imsi : sim.iccid;
    if (raw_ptr[0] == '\0' && sim.sim_state == OPENMIPC_HRIL_SIM_READY) {
        uint8_t tx[64], rx[512];
        size_t tx_len = 0u, rx_len = 0u;
        int frc = openmipc_hril_encode_sim_req(slot_id, fallback_msg_id, 1u,
                                               tx, sizeof(tx), &tx_len);
        if (frc == 0) {
            frc = mipc_raw_rpc(ctx, tx, tx_len, rx, sizeof(rx), &rx_len);
        }
        if (frc == 0) {
            frc = openmipc_hril_decode_sim_rsp(rx, rx_len, &sim, NULL);
        }
        modem_secure_zero(rx, sizeof(rx));
        if (frc == 0) {
            pthread_mutex_lock(&ctx->lock);
            ctx->slots[slot_id].sim = sim;
            pthread_mutex_unlock(&ctx->lock);
        }
    }
    raw_ptr = is_imsi ? sim.imsi : sim.iccid;
    if (raw_ptr[0] == '\0') {
        modem_secure_zero(&sim, sizeof(sim));
        return -ENOENT;
    }
    const char *val = is_imsi ? (redacted ? sim.imsi_redacted : sim.imsi)
                              : (redacted ? sim.iccid_redacted : sim.iccid);
    rc = modem_copy_str(out, cap, val);
    modem_secure_zero(&sim, sizeof(sim));
    return rc;
}

int openmipc_hril_get_sim_imsi(openmipc_hril_ctx_t *ctx, uint8_t slot_id, bool redacted,
                               char *out, size_t cap)
{
    return fetch_sim_id_helper(ctx, slot_id, MIPC_SIM_GET_IMSI_REQ, true, redacted, out, cap);
}

int openmipc_hril_get_sim_iccid(openmipc_hril_ctx_t *ctx, uint8_t slot_id, bool redacted,
                                char *out, size_t cap)
{
    return fetch_sim_id_helper(ctx, slot_id, MIPC_SIM_GET_ICCID_REQ, false, redacted, out, cap);
}

int openmipc_hril_get_signal_strength(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                      openmipc_hril_signal_t *out_sig)
{
    uint8_t tx[64], rx[512];
    size_t tx_len = 0u, rx_len = 0u;
    openmipc_hril_signal_t sig;
    int rc;

    if (!valid_slot(slot_id) || !out_sig) return -EINVAL;
    rc = openmipc_hril_encode_signal_req(slot_id, 1u, tx, sizeof(tx), &tx_len);
    if (rc != 0) return rc;
    rc = mipc_raw_rpc(ctx, tx, tx_len, rx, sizeof(rx), &rx_len);
    if (rc != 0) return rc;
    rc = openmipc_hril_decode_signal_rsp(rx, rx_len, &sig, NULL);
    if (rc != 0) return rc;

    pthread_mutex_lock(&ctx->lock);
    ctx->slots[slot_id].signal = sig;
    pthread_mutex_unlock(&ctx->lock);
    *out_sig = sig;
    return 0;
}

int openmipc_hril_get_reg_state(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                openmipc_hril_reg_state_t *out_reg)
{
    uint8_t tx[64], rx[512];
    size_t tx_len = 0u, rx_len = 0u;
    openmipc_hril_reg_state_t reg;
    int rc;

    if (!valid_slot(slot_id) || !out_reg) return -EINVAL;
    pthread_mutex_lock(&ctx->lock);
    reg = ctx->slots[slot_id].reg;
    pthread_mutex_unlock(&ctx->lock);

    rc = openmipc_hril_encode_reg_req(slot_id, MIPC_NW_GET_REGISTER_STATE_REQ, 1u, 3u,
                                      tx, sizeof(tx), &tx_len);
    if (rc != 0) return rc;
    rc = mipc_raw_rpc(ctx, tx, tx_len, rx, sizeof(rx), &rx_len);
    if (rc != 0) return rc;
    rc = openmipc_hril_decode_reg_rsp(rx, rx_len, &reg, NULL);
    if (rc != 0) return rc;

    /* Optional operator query if not already populated in register response */
    if (reg.oper_numeric[0] == '\0') {
        size_t otx_len = 0u, orx_len = 0u;
        if (openmipc_hril_encode_reg_req(slot_id, MIPC_NW_GET_OPERATOR_REQ, 1u, 3u,
                                         tx, sizeof(tx), &otx_len) == 0 &&
            mipc_raw_rpc(ctx, tx, otx_len, rx, sizeof(rx), &orx_len) == 0) {
            (void)openmipc_hril_decode_reg_rsp(rx, orx_len, &reg, NULL);
        }
    }

    pthread_mutex_lock(&ctx->lock);
    if (reg.ps_radio_tech != OPENMIPC_HRIL_TECH_IWLAN &&
        reg.ps_radio_tech != OPENMIPC_HRIL_TECH_UNKNOWN) {
        ctx->slots[slot_id].last_cell_ps_tech = reg.ps_radio_tech;
    }
    if (ctx->slots[slot_id].xcap_wfc.wfc_state == WFC_STATE_REGISTERED) {
        reg.ps_radio_tech = OPENMIPC_HRIL_TECH_IWLAN;
    }
    ctx->slots[slot_id].reg = reg;
    pthread_mutex_unlock(&ctx->lock);
    *out_reg = reg;
    return 0;
}

int openmipc_hril_setup_data_call(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                  const openmipc_hril_pdp_req_t *req,
                                  openmipc_hril_pdp_item_t *out_pdp)
{
    uint8_t tx[512], rx[1024];
    size_t tx_len = 0u, rx_len = 0u;
    openmipc_hril_pdp_item_t pdp;
    int rc;

    if (!valid_slot(slot_id) || !req || !out_pdp) return -EINVAL;
    rc = openmipc_hril_encode_pdp_setup_req(slot_id, 1u, req, tx, sizeof(tx), &tx_len);
    if (rc != 0) return rc;
    rc = mipc_raw_rpc(ctx, tx, tx_len, rx, sizeof(rx), &rx_len);
    if (rc != 0) return rc;
    rc = openmipc_hril_decode_pdp_rsp(rx, rx_len, &pdp, NULL);
    if (rc != 0) return rc;

    pthread_mutex_lock(&ctx->lock);
    upsert_pdp_locked(&ctx->slots[slot_id], &pdp);
    pthread_mutex_unlock(&ctx->lock);
    *out_pdp = pdp;
    return 0;
}

int openmipc_hril_deactivate_data_call(openmipc_hril_ctx_t *ctx, uint8_t slot_id, int32_t cid)
{
    uint8_t tx[128], rx[512];
    size_t tx_len = 0u, rx_len = 0u;
    mipc_decoded_msg_t dm;
    uint32_t res = 0u;
    openmipc_hril_pdp_item_t pdp;
    int rc;

    if (!valid_slot(slot_id) || cid < 1 || cid > 16) return -EINVAL;
    rc = openmipc_hril_encode_pdp_deact_req(slot_id, 1u, cid, tx, sizeof(tx), &tx_len);
    if (rc != 0) return rc;
    rc = mipc_raw_rpc(ctx, tx, tx_len, rx, sizeof(rx), &rx_len);
    if (rc != 0) return rc;

    rc = mipc_decode_frame(rx, rx_len, &dm);
    if (rc != 0 || dm.hdr.msg_id != MIPC_DATA_DEACT_CALL_REQ) {
        return -EBADMSG;
    }
    int rchk = mipc_msg_result_ok(&dm, &res);
    if (rchk != 0) {
        return (rchk == -ENOENT) ? -EBADMSG : rchk;
    }
    memset(&pdp, 0, sizeof(pdp));
    if (mipc_find_tlv(&dm, HRIL_MIPC_T_PDP_CID) != NULL) {
        rc = openmipc_hril_decode_pdp_rsp(rx, rx_len, &pdp, NULL);
        if (rc != 0 || pdp.cid != cid) {
            return (rc != 0) ? rc : -EBADMSG;
        }
    } else {
        pdp.cid = cid;
    }
    pdp.active = 0;

    pthread_mutex_lock(&ctx->lock);
    upsert_pdp_locked(&ctx->slots[slot_id], &pdp);
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int openmipc_hril_get_data_call_list(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                     openmipc_hril_pdp_item_t *out_items, size_t max_items,
                                     size_t *out_count)
{
    mipc_builder_t b;
    uint8_t tx[64];
    uint8_t *rx;
    size_t tx_len = 0u, rx_len = 0u;
    openmipc_hril_pdp_item_t decoded[OPENMIPC_HRIL_MAX_PDP_ITEMS];
    size_t dcnt = 0u;
    int rc;

    if (!valid_slot(slot_id) || !out_items || !out_count) return -EINVAL;
    rc = mipc_builder_init(&b, tx, sizeof(tx), slot_id, MIPC_DATA_GET_CALL_LIST_REQ, 1u);
    if (rc != 0) return rc;
    rc = mipc_builder_finish(&b, &tx_len);
    if (rc != 0) return rc;

    rx = (uint8_t *)malloc(MIPC_MAX_FRAME_LEN);
    if (!rx) return -ENOMEM;
    rc = mipc_raw_rpc(ctx, tx, tx_len, rx, MIPC_MAX_FRAME_LEN, &rx_len);
    if (rc == 0) {
        mipc_decoded_msg_t dm;
        if (mipc_decode_frame(rx, rx_len, &dm) != 0 ||
            dm.hdr.msg_id != MIPC_DATA_GET_CALL_LIST_REQ) {
            rc = -EBADMSG;
        } else {
            rc = openmipc_hril_decode_pdp_list_rsp(rx, rx_len, decoded,
                                                   OPENMIPC_HRIL_MAX_PDP_ITEMS, &dcnt, NULL);
        }
    }
    modem_secure_zero(rx, MIPC_MAX_FRAME_LEN);
    free(rx);
    if (rc != 0) return rc;

    /* Authoritatively sync slot PDP table (clears stale ghosts & records all N active PDPs) */
    pthread_mutex_lock(&ctx->lock);
    ctx->slots[slot_id].pdp_count = 0u;
    memset(ctx->slots[slot_id].pdps, 0, sizeof(ctx->slots[slot_id].pdps));
    for (size_t i = 0u; i < dcnt; i++) {
        upsert_pdp_locked(&ctx->slots[slot_id], &decoded[i]);
    }
    size_t cnt = ctx->slots[slot_id].pdp_count;
    if (cnt > max_items) cnt = max_items;
    for (size_t i = 0u; i < cnt; i++) {
        out_items[i] = ctx->slots[slot_id].pdps[i];
    }
    pthread_mutex_unlock(&ctx->lock);
    *out_count = cnt;
    return 0;
}

int openmipc_hril_send_sms(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                           const openmipc_hril_sms_req_t *req,
                           openmipc_hril_sms_resp_t *out_rsp)
{
    uint8_t tx[1024], rx[1024];
    size_t tx_len = 0u, rx_len = 0u;
    int rc;

    if (!valid_slot(slot_id) || !req || !out_rsp) return -EINVAL;
    rc = openmipc_hril_encode_sms_send_req(slot_id, 1u, req, tx, sizeof(tx), &tx_len);
    if (rc != 0) return rc;
    rc = mipc_raw_rpc(ctx, tx, tx_len, rx, sizeof(rx), &rx_len);
    if (rc != 0) return rc;
    return openmipc_hril_decode_sms_send_rsp(rx, rx_len, out_rsp, NULL);
}

int openmipc_hril_send_sms_ack(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                               bool ok, int32_t cause)
{
    uint8_t tx[128], rx[256];
    size_t tx_len = 0u, rx_len = 0u;
    mipc_decoded_msg_t msg;
    uint32_t res = 0u;
    int rc;

    if (!valid_slot(slot_id)) return -EINVAL;
    rc = openmipc_hril_encode_sms_ack_req(slot_id, 1u, ok, cause, tx, sizeof(tx), &tx_len);
    if (rc != 0) return rc;
    rc = mipc_raw_rpc(ctx, tx, tx_len, rx, sizeof(rx), &rx_len);
    if (rc != 0) return rc;
    rc = mipc_decode_frame(rx, rx_len, &msg);
    if (rc != 0 || msg.hdr.msg_id != MIPC_SMS_ACK_REQ) return -EBADMSG;
    {
        int rchk = mipc_msg_result_ok(&msg, &res);
        if (rchk != 0) return (rchk == -ENOENT) ? -EBADMSG : rchk;
    }
    return 0;
}

int openmipc_hril_dial_call(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                            const char *number, int32_t clir, bool is_ims,
                            int32_t call_type, openmipc_hril_call_item_t *out_call)
{
    uint8_t tx[256], rx[512];
    size_t tx_len = 0u, rx_len = 0u;
    openmipc_hril_call_item_t call;
    int rc;

    if (!valid_slot(slot_id) || !number) return -EINVAL;
    rc = openmipc_hril_encode_call_dial_req(slot_id, 1u, number, clir, is_ims, call_type,
                                            tx, sizeof(tx), &tx_len);
    if (rc != 0) return rc;
    rc = mipc_raw_rpc(ctx, tx, tx_len, rx, sizeof(rx), &rx_len);
    if (rc != 0) return rc;
    rc = openmipc_hril_decode_call_rsp(rx, rx_len, &call, NULL);
    if (rc != 0) return rc;
    if (call.number[0] == '\0') {
        (void)modem_copy_str(call.number, sizeof(call.number), number);
    }
    if (is_ims) {
        call.voice_domain = 1;
    }

    pthread_mutex_lock(&ctx->lock);
    upsert_call_locked(&ctx->slots[slot_id], &call);
    pthread_mutex_unlock(&ctx->lock);
    if (out_call) *out_call = call;
    return 0;
}

int openmipc_hril_answer_call(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                              int32_t call_index, bool is_ims)
{
    uint8_t tx[128], rx[512];
    size_t tx_len = 0u, rx_len = 0u;
    openmipc_hril_call_item_t call;
    int rc;

    if (!valid_slot(slot_id)) return -EINVAL;
    rc = openmipc_hril_encode_call_ctrl_req(slot_id, MIPC_CALL_ANSWER_REQ, 1u,
                                            call_index, 0, tx, sizeof(tx), &tx_len);
    if (rc != 0) return rc;
    rc = mipc_raw_rpc(ctx, tx, tx_len, rx, sizeof(rx), &rx_len);
    if (rc != 0) return rc;
    rc = openmipc_hril_decode_call_rsp(rx, rx_len, &call, NULL);
    if (rc != 0) return rc;
    if (is_ims) call.voice_domain = 1;

    pthread_mutex_lock(&ctx->lock);
    upsert_call_locked(&ctx->slots[slot_id], &call);
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int openmipc_hril_hangup_call(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                              int32_t call_index, int32_t cause, bool is_ims)
{
    uint8_t tx[128], rx[512];
    size_t tx_len = 0u, rx_len = 0u;
    mipc_decoded_msg_t dm;
    uint32_t res = 0u;
    openmipc_hril_call_item_t call;
    int rc;

    (void)is_ims;
    if (!valid_slot(slot_id)) return -EINVAL;
    rc = openmipc_hril_encode_call_ctrl_req(slot_id, MIPC_CALL_HANGUP_REQ, 1u,
                                            call_index, cause, tx, sizeof(tx), &tx_len);
    if (rc != 0) return rc;
    rc = mipc_raw_rpc(ctx, tx, tx_len, rx, sizeof(rx), &rx_len);
    if (rc != 0) return rc;

    rc = mipc_decode_frame(rx, rx_len, &dm);
    if (rc != 0 || dm.hdr.msg_id != MIPC_CALL_HANGUP_REQ) {
        return -EBADMSG;
    }
    int rchk = mipc_msg_result_ok(&dm, &res);
    if (rchk != 0) {
        return (rchk == -ENOENT) ? -EBADMSG : rchk;
    }
    memset(&call, 0, sizeof(call));
    if (mipc_find_tlv(&dm, HRIL_MIPC_T_CALL_INDEX) != NULL) {
        rc = openmipc_hril_decode_call_rsp(rx, rx_len, &call, NULL);
        if (rc != 0 || call.index != call_index) {
            return (rc != 0) ? rc : -EBADMSG;
        }
    } else {
        call.index = call_index;
    }
    call.state = OPENMIPC_HRIL_CALL_DISCONNECTED;

    pthread_mutex_lock(&ctx->lock);
    upsert_call_locked(&ctx->slots[slot_id], &call);
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int openmipc_hril_get_call_list(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                bool ims_only, openmipc_hril_call_item_t *out_items,
                                size_t max_items, size_t *out_count)
{
    uint8_t tx[64];
    uint8_t *rx;
    size_t tx_len = 0u, rx_len = 0u;
    openmipc_hril_call_item_t decoded[OPENMIPC_HRIL_MAX_CALL_ITEMS];
    size_t dcnt = 0u;
    int rc;

    if (!valid_slot(slot_id) || !out_items || !out_count) return -EINVAL;
    rc = openmipc_hril_encode_call_ctrl_req(slot_id, MIPC_CALL_GET_LIST_REQ, 1u,
                                            0, 0, tx, sizeof(tx), &tx_len);
    if (rc != 0) return rc;

    rx = (uint8_t *)malloc(MIPC_MAX_FRAME_LEN);
    if (!rx) return -ENOMEM;
    rc = mipc_raw_rpc(ctx, tx, tx_len, rx, MIPC_MAX_FRAME_LEN, &rx_len);
    if (rc == 0) {
        mipc_decoded_msg_t dm;
        if (mipc_decode_frame(rx, rx_len, &dm) != 0 ||
            dm.hdr.msg_id != MIPC_CALL_GET_LIST_REQ) {
            rc = -EBADMSG;
        } else {
            rc = openmipc_hril_decode_call_list_rsp(rx, rx_len, decoded,
                                                    OPENMIPC_HRIL_MAX_CALL_ITEMS, &dcnt, NULL);
        }
    }
    modem_secure_zero(rx, MIPC_MAX_FRAME_LEN);
    free(rx);
    if (rc != 0) return rc;

    /* Authoritatively sync slot call table (clears stale ghosts & records all N active calls) */
    pthread_mutex_lock(&ctx->lock);
    ctx->slots[slot_id].call_count = 0u;
    memset(ctx->slots[slot_id].calls, 0, sizeof(ctx->slots[slot_id].calls));
    for (size_t i = 0u; i < dcnt; i++) {
        upsert_call_locked(&ctx->slots[slot_id], &decoded[i]);
    }
    size_t n = 0u;
    for (uint32_t i = 0u; i < ctx->slots[slot_id].call_count && n < max_items; i++) {
        const openmipc_hril_call_item_t *c = &ctx->slots[slot_id].calls[i];
        if (ims_only && c->voice_domain == 0) {
            continue;
        }
        out_items[n++] = *c;
    }
    pthread_mutex_unlock(&ctx->lock);
    *out_count = n;
    return 0;
}

/* =========================================================================
 * XCAP & VoWiFi State Integration
 * ========================================================================= */

int openmipc_hril_apply_xcap_xml(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                 const char *xml, size_t xml_len)
{
    xcap_simservs_t *doc;
    uint32_t flags = 0u;
    int rc;

    if (!ctx || !ctx->initialized || !valid_slot(slot_id) || !xml || xml_len == 0u) {
        return -EINVAL;
    }
    doc = (xcap_simservs_t *)calloc(1u, sizeof(*doc));
    if (!doc) {
        return -ENOMEM;
    }
    rc = xcap_simservs_parse(xml, xml_len, doc);
    if (rc != 0) {
        free(doc);
        return rc;
    }
    uint32_t cdiv_rules = 0u;
    if (doc->cdiv.present && doc->cdiv.active) {
        flags |= OPENMIPC_HRIL_XCAP_FLAG_CDIV;
        for (size_t i = 0u; i < (size_t)XCAP_CDIV_COUNT; i++) {
            if (doc->cdiv.rules[i].present) {
                cdiv_rules++;
            }
        }
    }
    if (doc->cw.present && doc->cw.active) flags |= OPENMIPC_HRIL_XCAP_FLAG_CW;
    if (doc->oip.present && doc->oip.active) flags |= OPENMIPC_HRIL_XCAP_FLAG_OIP;
    if (doc->oir.present && doc->oir.active &&
        doc->oir.default_behaviour == XCAP_BEHAVIOUR_RESTRICTED) {
        flags |= OPENMIPC_HRIL_XCAP_FLAG_OIR_RSTR;
    }
    if (doc->icb.present && doc->icb.active) flags |= OPENMIPC_HRIL_XCAP_FLAG_ICB;
    if (doc->ocb.present && doc->ocb.active) flags |= OPENMIPC_HRIL_XCAP_FLAG_OCB;

    pthread_mutex_lock(&ctx->lock);
    ctx->slots[slot_id].xcap_wfc.xcap_loaded = true;
    ctx->slots[slot_id].xcap_wfc.xcap_flags = flags;
    ctx->slots[slot_id].xcap_wfc.xcap_cdiv_rules = cdiv_rules;
    pthread_mutex_unlock(&ctx->lock);
    free(doc);
    return 0;
}

int openmipc_hril_update_wfc_snapshot(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                      const wfc_snapshot_t *snap)
{
    if (!ctx || !ctx->initialized || !valid_slot(slot_id) || !snap) {
        return -EINVAL;
    }
    pthread_mutex_lock(&ctx->lock);
    openmipc_hril_slot_state_t *st = &ctx->slots[slot_id];
    openmipc_hril_xcap_wfc_t *xw = &st->xcap_wfc;
    bool wfc_reg = (snap->state == WFC_STATE_REGISTERED);
    xw->wfc_state = snap->state;
    xw->wfc_rat = wfc_reg ? WFC_RAT_IWLAN : snap->cell_rat;
    xw->wfc_natt_enabled = snap->natt_detected;
    (void)modem_copy_str(xw->epdg_fqdn, sizeof(xw->epdg_fqdn), snap->epdg_fqdn);
    apply_wfc_transition_locked(st, snap->state, wfc_reg, snap->cell_rat);
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int openmipc_hril_query_xcap_wfc_status(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                        bool query_modem,
                                        openmipc_hril_xcap_wfc_t *out_status)
{
    if (!ctx || !ctx->initialized || !valid_slot(slot_id) || !out_status) {
        return -EINVAL;
    }
    if (query_modem) {
        mipc_builder_t b;
        uint8_t tx[64], rx[512];
        size_t tx_len = 0u, rx_len = 0u;
        int rc = mipc_builder_init(&b, tx, sizeof(tx), slot_id, MIPC_IMS_GET_REG_STATE_REQ, 1u);
        if (rc != 0) return rc;
        rc = mipc_builder_finish(&b, &tx_len);
        if (rc != 0) return rc;
        rc = mipc_raw_rpc(ctx, tx, tx_len, rx, sizeof(rx), &rx_len);
        if (rc != 0) return rc;

        mipc_decoded_msg_t msg;
        if (mipc_decode_frame(rx, rx_len, &msg) != 0 ||
            msg.hdr.msg_id != MIPC_IMS_GET_REG_STATE_REQ) {
            return -EBADMSG;
        }
        uint32_t res = 0u;
        {
            int rchk = mipc_msg_result_ok(&msg, &res);
            if (rchk != 0) {
                return (rchk == -ENOENT) ? -EBADMSG : rchk;
            }
        }
        uint8_t reg_st = 0u, reg_tech = 0u;
        uint32_t srv_flags = 0u;
        if (tlv_get_u8(&msg, HRIL_MIPC_T_IMS_REG_STATE, &reg_st) == 0) {
            (void)tlv_get_u8(&msg, HRIL_MIPC_T_IMS_REG_TECH, &reg_tech);
            (void)tlv_get_u32(&msg, HRIL_MIPC_T_IMS_SRV_FLAGS, &srv_flags);
            if (reg_tech > (uint8_t)OPENMIPC_HRIL_IMS_TECH_NR) {
                return -EBADMSG;
            }
            pthread_mutex_lock(&ctx->lock);
            ctx->slots[slot_id].xcap_wfc.ims_registered = (reg_st != 0u) ? 1 : 0;
            if (ctx->slots[slot_id].xcap_wfc.wfc_state == WFC_STATE_REGISTERED) {
                ctx->slots[slot_id].xcap_wfc.ims_reg_tech = OPENMIPC_HRIL_IMS_TECH_IWLAN;
            } else {
                ctx->slots[slot_id].xcap_wfc.ims_reg_tech = (int32_t)reg_tech;
            }
            ctx->slots[slot_id].xcap_wfc.ims_service_flags = (int32_t)(srv_flags & 0x0Fu);
            pthread_mutex_unlock(&ctx->lock);
        }
    }

    pthread_mutex_lock(&ctx->lock);
    *out_status = ctx->slots[slot_id].xcap_wfc;
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

/* =========================================================================
 * Northbound 24B DJSC Frame Router (HarmonyOS ril.v1 -> openmipcd)
 * ========================================================================= */

static int32_t resolve_call_index_locked(const openmipc_hril_slot_state_t *st,
                                         int32_t hint_idx, bool prefer_incoming,
                                         bool is_ims, bool hint_may_be_calltype)
{
    if (hint_idx < 0 || hint_idx > (int32_t)OPENMIPC_HRIL_MAX_CALL_ITEMS) {
        return -EINVAL;
    }
    if (!hint_may_be_calltype && hint_idx >= 1) {
        return hint_idx;
    }
    if (hint_may_be_calltype && hint_idx >= 1) {
        /* If caller passed an explicit call index matching an incoming/waiting call, honor it */
        for (uint32_t i = 0u; i < st->call_count && i < OPENMIPC_HRIL_MAX_CALL_ITEMS; i++) {
            const openmipc_hril_call_item_t *c = &st->calls[i];
            if (c->index == hint_idx &&
                (c->state == OPENMIPC_HRIL_CALL_INCOMING ||
                 c->state == OPENMIPC_HRIL_CALL_WAITING)) {
                return hint_idx;
            }
        }
    }
    if (prefer_incoming) {
        for (uint32_t i = 0u; i < st->call_count && i < OPENMIPC_HRIL_MAX_CALL_ITEMS; i++) {
            const openmipc_hril_call_item_t *c = &st->calls[i];
            if ((c->state == OPENMIPC_HRIL_CALL_INCOMING ||
                 c->state == OPENMIPC_HRIL_CALL_WAITING) &&
                (!is_ims || c->voice_domain != 0)) {
                return c->index;
            }
        }
        for (uint32_t i = 0u; i < st->call_count && i < OPENMIPC_HRIL_MAX_CALL_ITEMS; i++) {
            const openmipc_hril_call_item_t *c = &st->calls[i];
            if (c->state == OPENMIPC_HRIL_CALL_INCOMING ||
                c->state == OPENMIPC_HRIL_CALL_WAITING) {
                return c->index;
            }
        }
    }
    for (uint32_t i = 0u; i < st->call_count && i < OPENMIPC_HRIL_MAX_CALL_ITEMS; i++) {
        const openmipc_hril_call_item_t *c = &st->calls[i];
        if (c->state != OPENMIPC_HRIL_CALL_DISCONNECTED &&
            (!is_ims || c->voice_domain != 0)) {
            return c->index;
        }
    }
    for (uint32_t i = 0u; i < st->call_count && i < OPENMIPC_HRIL_MAX_CALL_ITEMS; i++) {
        if (st->calls[i].state != OPENMIPC_HRIL_CALL_DISCONNECTED) {
            return st->calls[i].index;
        }
    }
    return (hint_idx >= 1) ? hint_idx : 1;
}

static void init_rsp_hdr(openmipc_hril_sc_hdr24_t *rsp, const openmipc_hril_sc_hdr24_t *req,
                         int32_t status, uint32_t payload_len)
{
    memset(rsp, 0, sizeof(*rsp));
    rsp->magic = OPENMIPC_HRIL_SC_MAGIC;
    rsp->version = OPENMIPC_HRIL_SC_VERSION;
    rsp->subsys = OPENMIPC_HRIL_SC_SUBSYS_RIL;
    rsp->fd_count = 0u;
    rsp->opcode = req->opcode;
    rsp->flags = OPENMIPC_HRIL_SC_FLAG_RESP;
    rsp->seq_id = req->seq_id;
    rsp->status = status;
    rsp->payload_len = payload_len;
}

int openmipc_hril_dispatch_sc_frame(openmipc_hril_ctx_t *ctx,
                                    const openmipc_hril_sc_hdr24_t *req_hdr,
                                    const uint8_t *req_payload,
                                    openmipc_hril_sc_hdr24_t *rsp_hdr,
                                    uint8_t *rsp_payload, size_t rsp_cap)
{
    openmipc_hril_req_base_t base;

    if (!ctx || !ctx->initialized || !req_hdr || !rsp_hdr || !rsp_payload || rsp_cap < 32u) {
        return -EINVAL;
    }
    if (req_hdr->magic != OPENMIPC_HRIL_SC_MAGIC ||
        req_hdr->version != OPENMIPC_HRIL_SC_VERSION ||
        req_hdr->subsys != OPENMIPC_HRIL_SC_SUBSYS_RIL) {
        init_rsp_hdr(rsp_hdr, req_hdr, -EBADMSG, 0u);
        return -EBADMSG;
    }

    if (req_hdr->opcode == OPENMIPC_HRIL_OP_HELLO) {
        openmipc_hril_wrsp_scalar_t out;
        bool rt_en = openmipc_hril_is_runtime_enabled(ctx);
        if (!rt_en && openmipc_hril_is_connected(ctx)) {
            openmipc_hril_disconnect(ctx);
        }
        memset(&out, 0, sizeof(out));
        out.value0 = rt_en ? 1 : 0;
        out.value1 = openmipc_hril_is_connected(ctx) ? 1 : 0;
        if (sizeof(out) > rsp_cap) {
            init_rsp_hdr(rsp_hdr, req_hdr, -ENOSPC, 0u);
            return -ENOSPC;
        }
        memcpy(rsp_payload, &out, sizeof(out));
        init_rsp_hdr(rsp_hdr, req_hdr, 0, (uint32_t)sizeof(out));
        return 0;
    }

    if (!req_payload || req_hdr->payload_len < sizeof(base)) {
        init_rsp_hdr(rsp_hdr, req_hdr, -EBADMSG, 0u);
        return -EBADMSG;
    }
    memcpy(&base, req_payload, sizeof(base));
    if (base.slot_id < 0 || base.slot_id >= (int32_t)OPENMIPC_HRIL_MAX_SLOTS) {
        openmipc_hril_wrsp_scalar_t out;
        memset(&out, 0, sizeof(out));
        out.base.slot_id = base.slot_id;
        out.base.ril_serial = base.ril_serial;
        out.base.ril_request = base.ril_request;
        out.base.hril_error = OPENMIPC_HRIL_ERR_INVALID_PARAMETER;
        memcpy(rsp_payload, &out, sizeof(out));
        init_rsp_hdr(rsp_hdr, req_hdr, -EINVAL, (uint32_t)sizeof(out));
        return -EINVAL;
    }

    uint8_t slot_id = (uint8_t)base.slot_id;
    if (!openmipc_hril_is_runtime_enabled(ctx)) {
        openmipc_hril_wrsp_scalar_t out;
        if (openmipc_hril_is_connected(ctx)) {
            openmipc_hril_disconnect(ctx);
        }
        memset(&out, 0, sizeof(out));
        out.base.slot_id = base.slot_id;
        out.base.ril_serial = base.ril_serial;
        out.base.ril_request = base.ril_request;
        out.base.hril_error = OPENMIPC_HRIL_ERR_RADIO_NOT_AVAILABLE;
        pthread_mutex_lock(&ctx->lock);
        ctx->stats.gate_rejects++;
        pthread_mutex_unlock(&ctx->lock);
        memcpy(rsp_payload, &out, sizeof(out));
        init_rsp_hdr(rsp_hdr, req_hdr, -EPERM, (uint32_t)sizeof(out));
        return -EPERM;
    }

    switch (req_hdr->opcode) {
    case OPENMIPC_HRIL_OP_SET_RADIO_STATE:
    case OPENMIPC_HRIL_OP_SHUTDOWN: {
        bool pwr_on = false;
        if (req_hdr->opcode == OPENMIPC_HRIL_OP_SET_RADIO_STATE) {
            if (req_hdr->payload_len < sizeof(openmipc_hril_wreq_set_radio_t)) {
                init_rsp_hdr(rsp_hdr, req_hdr, -EBADMSG, 0u);
                return -EBADMSG;
            }
            openmipc_hril_wreq_set_radio_t wreq;
            memcpy(&wreq, req_payload, sizeof(wreq));
            pwr_on = (wreq.fun != 0);
        }
        int32_t rstate = OPENMIPC_HRIL_RADIO_UNAVAILABLE;
        int rc = openmipc_hril_set_radio_power(ctx, slot_id, pwr_on, &rstate);
        openmipc_hril_wrsp_scalar_t out;
        memset(&out, 0, sizeof(out));
        out.base.slot_id = base.slot_id;
        out.base.ril_serial = base.ril_serial;
        out.base.ril_request = base.ril_request;
        out.base.hril_error = err_to_hril_code(rc);
        out.value0 = rstate;
        memcpy(rsp_payload, &out, sizeof(out));
        init_rsp_hdr(rsp_hdr, req_hdr, rc, (uint32_t)sizeof(out));
        return rc;
    }
    case OPENMIPC_HRIL_OP_GET_RADIO_STATE: {
        int32_t rstate = OPENMIPC_HRIL_RADIO_UNAVAILABLE;
        int rc = openmipc_hril_get_radio_power(ctx, slot_id, &rstate);
        openmipc_hril_wrsp_scalar_t out;
        memset(&out, 0, sizeof(out));
        out.base.slot_id = base.slot_id;
        out.base.ril_serial = base.ril_serial;
        out.base.ril_request = base.ril_request;
        out.base.hril_error = err_to_hril_code(rc);
        out.value0 = rstate;
        memcpy(rsp_payload, &out, sizeof(out));
        init_rsp_hdr(rsp_hdr, req_hdr, rc, (uint32_t)sizeof(out));
        return rc;
    }
    case OPENMIPC_HRIL_OP_GET_BASEBAND: {
        mipc_builder_t b;
        uint8_t tx[128], rx[512];
        size_t tx_len = 0u, rx_len = 0u;
        openmipc_hril_wrsp_string_t out;
        if (sizeof(out) > rsp_cap) {
            init_rsp_hdr(rsp_hdr, req_hdr, -ENOSPC, 0u);
            return -ENOSPC;
        }
        memset(&out, 0, sizeof(out));
        out.base.slot_id = base.slot_id;
        out.base.ril_serial = base.ril_serial;
        out.base.ril_request = base.ril_request;
        int rc = mipc_builder_init(&b, tx, sizeof(tx), slot_id, MIPC_SYS_AT_REQ, 1u);
        if (rc == 0) rc = mipc_builder_add_cstr(&b, MIPC_T_AT_STR, "AT+CGMR");
        if (rc == 0) rc = mipc_builder_finish(&b, &tx_len);
        if (rc == 0) rc = mipc_raw_rpc(ctx, tx, tx_len, rx, sizeof(rx), &rx_len);
        if (rc == 0) {
            mipc_decoded_msg_t dm;
            uint32_t mres = 0u;
            rc = mipc_decode_frame(rx, rx_len, &dm);
            if (rc == 0 &&
                (dm.hdr.reserved0 != 0u || dm.hdr.hdr_flags != 0u ||
                 mipc_msg_is_unsolicited(dm.hdr.msg_id) ||
                 dm.hdr.msg_id != MIPC_SYS_AT_REQ ||
                 dm.hdr.sim_ps_id != slot_id)) {
                rc = -EBADMSG;
            }
            if (rc == 0) {
                /*
                 * B6 (P1-30): Require an explicit, valid, successful result TLV
                 * (u32==0 or strict canonical AT "OK" terminator). Reject
                 * missing result TLV (-ENOENT -> -EBADMSG), malformed result
                 * TLV (-EBADMSG), or error/non-OK result (-EIO) immediately
                 * before reading any baseband string.
                 */
                int rchk = mipc_msg_result_ok(&dm, &mres);
                if (rchk == -ENOENT) {
                    rc = -EBADMSG;
                } else if (rchk != 0) {
                    rc = rchk;
                }
            }
            if (rc == 0) {
                int sr = tlv_get_safe_str(&dm, HRIL_MIPC_T_BASEBAND, out.text, sizeof(out.text));
                if (sr != 0) {
                    const mipc_tlv_view_t *atv = mipc_find_tlv(&dm, MIPC_T_AT_STR);
                    if (atv != NULL && !atv->is_array && atv->wire_len > 0u &&
                        atv->body_len >= 2u && atv->val[atv->body_len - 1u] == 0u &&
                        mipc_at_response_is_ok((const char *)atv->val,
                                               (size_t)atv->body_len - 1u)) {
                        const char *s = (const char *)atv->val;
                        size_t slen = (size_t)atv->body_len - 1u;
                        size_t pos = 0u;
                        const char *pick = NULL;
                        size_t pick_len = 0u;
                        while (pos < slen) {
                            while (pos < slen && (s[pos] == '\r' || s[pos] == '\n')) {
                                pos++;
                            }
                            if (pos >= slen) {
                                break;
                            }
                            size_t lstart = pos;
                            while (pos < slen && s[pos] != '\r' && s[pos] != '\n') {
                                pos++;
                            }
                            size_t llen = pos - lstart;
                            if (pick == NULL || (pick_len == 2u && memcmp(pick, "OK", 2u) == 0)) {
                                if (!(llen == 2u && memcmp(s + lstart, "OK", 2u) == 0) ||
                                    pick == NULL) {
                                    pick = s + lstart;
                                    pick_len = llen;
                                }
                            }
                        }
                        if (pick != NULL && pick_len > 0u && pick_len < sizeof(out.text)) {
                            bool ok_chars = true;
                            for (size_t ci = 0u; ci < pick_len; ci++) {
                                unsigned char ch = (unsigned char)pick[ci];
                                if (ch < 0x20u || ch == 0x7Fu) {
                                    ok_chars = false;
                                    break;
                                }
                            }
                            if (ok_chars) {
                                memcpy(out.text, pick, pick_len);
                                out.text[pick_len] = '\0';
                                sr = 0;
                            }
                        }
                    }
                }
                if (sr != 0) {
                    rc = -EBADMSG;
                }
            }
        }
        out.base.hril_error = err_to_hril_code(rc);
        memcpy(rsp_payload, &out, sizeof(out));
        init_rsp_hdr(rsp_hdr, req_hdr, rc, (uint32_t)sizeof(out));
        return rc;
    }
    case OPENMIPC_HRIL_OP_GET_SIM_STATUS: {
        openmipc_hril_sim_info_t sim;
        int rc = openmipc_hril_get_sim_status(ctx, slot_id, &sim);
        openmipc_hril_wrsp_sim_status_t out;
        if (sizeof(out) > rsp_cap) {
            modem_secure_zero(&sim, sizeof(sim));
            init_rsp_hdr(rsp_hdr, req_hdr, -ENOSPC, 0u);
            return -ENOSPC;
        }
        memset(&out, 0, sizeof(out));
        out.base.slot_id = base.slot_id;
        out.base.ril_serial = base.ril_serial;
        out.base.ril_request = base.ril_request;
        out.base.hril_error = err_to_hril_code(rc);
        out.index = base.slot_id;
        if (rc == 0) {
            out.sim_type = sim.sim_type;
            out.sim_state = sim.sim_state;
            if (sim.iccid[0] != '\0') {
                (void)modem_copy_str(out.iccid, sizeof(out.iccid), sim.iccid_redacted);
            }
        } else {
            out.sim_state = OPENMIPC_HRIL_SIM_UNKNOWN;
        }
        modem_secure_zero(&sim, sizeof(sim));
        memcpy(rsp_payload, &out, sizeof(out));
        init_rsp_hdr(rsp_hdr, req_hdr, rc, (uint32_t)sizeof(out));
        return rc;
    }
    case OPENMIPC_HRIL_OP_GET_IMSI:
    case OPENMIPC_HRIL_OP_GET_ICCID: {
        openmipc_hril_wrsp_string_t out;
        if (sizeof(out) > rsp_cap) {
            init_rsp_hdr(rsp_hdr, req_hdr, -ENOSPC, 0u);
            return -ENOSPC;
        }
        memset(&out, 0, sizeof(out));
        out.base.slot_id = base.slot_id;
        out.base.ril_serial = base.ril_serial;
        out.base.ril_request = base.ril_request;
        /* Redacted view when arg0 != 0; raw for protocol consumer when arg0 == 0 */
        bool redact = (base.arg0 != 0);
        int rc = (req_hdr->opcode == OPENMIPC_HRIL_OP_GET_IMSI) ?
                 openmipc_hril_get_sim_imsi(ctx, slot_id, redact, out.text, sizeof(out.text)) :
                 openmipc_hril_get_sim_iccid(ctx, slot_id, redact, out.text, sizeof(out.text));
        out.base.hril_error = err_to_hril_code(rc);
        memcpy(rsp_payload, &out, sizeof(out));
        modem_secure_zero(&out, sizeof(out));
        init_rsp_hdr(rsp_hdr, req_hdr, rc, (uint32_t)sizeof(openmipc_hril_wrsp_string_t));
        return rc;
    }
    case OPENMIPC_HRIL_OP_GET_SIGNAL_STRENGTH: {
        openmipc_hril_signal_t sig;
        int rc = openmipc_hril_get_signal_strength(ctx, slot_id, &sig);
        openmipc_hril_wrsp_signal_t out;
        if (sizeof(out) > rsp_cap) {
            init_rsp_hdr(rsp_hdr, req_hdr, -ENOSPC, 0u);
            return -ENOSPC;
        }
        memset(&out, 0, sizeof(out));
        out.base.slot_id = base.slot_id;
        out.base.ril_serial = base.ril_serial;
        out.base.ril_request = base.ril_request;
        out.base.hril_error = err_to_hril_code(rc);
        if (rc == 0) {
            out.gw_rxlev = sig.gw_rxlev;
            out.gw_ber = sig.gw_ber;
            out.cdma_rssi = sig.cdma_rssi;
            out.cdma_ecno = sig.cdma_ecno;
            out.wcdma_rxlev = sig.wcdma_rxlev;
            out.wcdma_ecio = sig.wcdma_ecio;
            out.wcdma_rscp = sig.wcdma_rscp;
            out.wcdma_ber = sig.wcdma_ber;
            out.lte_rxlev = sig.lte_rxlev;
            out.lte_rsrp = sig.lte_rsrp;
            out.lte_rsrq = sig.lte_rsrq;
            out.lte_snr = sig.lte_snr;
            out.tdscdma_rscp = sig.tdscdma_rscp;
            out.nr_rsrp = sig.nr_rsrp;
            out.nr_rsrq = sig.nr_rsrq;
            out.nr_sinr = sig.nr_sinr;
        }
        memcpy(rsp_payload, &out, sizeof(out));
        init_rsp_hdr(rsp_hdr, req_hdr, rc, (uint32_t)sizeof(out));
        return rc;
    }
    case OPENMIPC_HRIL_OP_GET_CS_REG_STATUS:
    case OPENMIPC_HRIL_OP_GET_PS_REG_STATUS: {
        openmipc_hril_reg_state_t reg;
        int rc = openmipc_hril_get_reg_state(ctx, slot_id, &reg);
        openmipc_hril_wrsp_reg_status_t out;
        if (sizeof(out) > rsp_cap) {
            init_rsp_hdr(rsp_hdr, req_hdr, -ENOSPC, 0u);
            return -ENOSPC;
        }
        memset(&out, 0, sizeof(out));
        out.base.slot_id = base.slot_id;
        out.base.ril_serial = base.ril_serial;
        out.base.ril_request = base.ril_request;
        out.base.hril_error = err_to_hril_code(rc);
        if (rc == 0) {
            bool is_cs = (req_hdr->opcode == OPENMIPC_HRIL_OP_GET_CS_REG_STATUS);
            out.notify_mode = 2;
            out.reg_status = is_cs ? reg.cs_reg_status : reg.ps_reg_status;
            out.radio_technology = is_cs ? reg.cs_radio_tech : reg.ps_radio_tech;
            out.lac_code = (int32_t)reg.lac_tac;
            out.cell_id = (int64_t)reg.cell_id;
            out.is_dc_nr_restricted = reg.is_dc_nr_restricted;
            out.is_endc_available = reg.is_endc_available;
            out.is_nr_available = reg.is_nr_available;
        }
        memcpy(rsp_payload, &out, sizeof(out));
        init_rsp_hdr(rsp_hdr, req_hdr, rc, (uint32_t)sizeof(out));
        return rc;
    }
    case OPENMIPC_HRIL_OP_GET_OPERATOR_INFO: {
        openmipc_hril_reg_state_t reg;
        int rc = openmipc_hril_get_reg_state(ctx, slot_id, &reg);
        openmipc_hril_wrsp_operator_t out;
        if (sizeof(out) > rsp_cap) {
            init_rsp_hdr(rsp_hdr, req_hdr, -ENOSPC, 0u);
            return -ENOSPC;
        }
        memset(&out, 0, sizeof(out));
        out.base.slot_id = base.slot_id;
        out.base.ril_serial = base.ril_serial;
        out.base.ril_request = base.ril_request;
        out.base.hril_error = err_to_hril_code(rc);
        if (rc == 0) {
            (void)modem_copy_str(out.long_name, sizeof(out.long_name), reg.oper_long);
            (void)modem_copy_str(out.short_name, sizeof(out.short_name), reg.oper_short);
            (void)modem_copy_str(out.numeric, sizeof(out.numeric), reg.oper_numeric);
        }
        memcpy(rsp_payload, &out, sizeof(out));
        init_rsp_hdr(rsp_hdr, req_hdr, rc, (uint32_t)sizeof(out));
        return rc;
    }
    case OPENMIPC_HRIL_OP_ACTIVATE_PDP: {
        if (req_hdr->payload_len < sizeof(openmipc_hril_wreq_activate_pdp_t)) {
            init_rsp_hdr(rsp_hdr, req_hdr, -EBADMSG, 0u);
            return -EBADMSG;
        }
        openmipc_hril_wreq_activate_pdp_t wreq;
        memcpy(&wreq, req_payload, sizeof(wreq));
        wreq.apn[sizeof(wreq.apn) - 1u] = '\0';
        wreq.protocol[sizeof(wreq.protocol) - 1u] = '\0';

        openmipc_hril_pdp_req_t preq;
        memset(&preq, 0, sizeof(preq));
        preq.cid = wreq.cid;
        preq.rat = wreq.rat;
        preq.auth_type = wreq.auth_type;
        preq.roaming_enable = wreq.roaming_enable;
        (void)modem_copy_str(preq.apn, sizeof(preq.apn), wreq.apn);
        (void)modem_copy_str(preq.protocol, sizeof(preq.protocol), wreq.protocol);
        modem_secure_zero(&wreq, sizeof(wreq));

        openmipc_hril_pdp_item_t item;
        int rc = openmipc_hril_setup_data_call(ctx, slot_id, &preq, &item);
        if (sizeof(openmipc_hril_wrsp_pdp_list_t) > rsp_cap) {
            init_rsp_hdr(rsp_hdr, req_hdr, -ENOSPC, 0u);
            return -ENOSPC;
        }
        openmipc_hril_wrsp_pdp_list_t *out =
            (openmipc_hril_wrsp_pdp_list_t *)calloc(1u, sizeof(*out));
        if (!out) {
            init_rsp_hdr(rsp_hdr, req_hdr, -ENOMEM, 0u);
            return -ENOMEM;
        }
        out->base.slot_id = base.slot_id;
        out->base.ril_serial = base.ril_serial;
        out->base.ril_request = base.ril_request;
        out->base.hril_error = err_to_hril_code(rc);
        if (rc == 0) {
            out->count = 1u;
            out->items[0] = item;
        }
        memcpy(rsp_payload, out, sizeof(*out));
        free(out);
        init_rsp_hdr(rsp_hdr, req_hdr, rc, (uint32_t)sizeof(openmipc_hril_wrsp_pdp_list_t));
        return rc;
    }
    case OPENMIPC_HRIL_OP_DEACTIVATE_PDP: {
        int rc = openmipc_hril_deactivate_data_call(ctx, slot_id, base.arg0);
        openmipc_hril_wrsp_scalar_t out;
        memset(&out, 0, sizeof(out));
        out.base.slot_id = base.slot_id;
        out.base.ril_serial = base.ril_serial;
        out.base.ril_request = base.ril_request;
        out.base.hril_error = err_to_hril_code(rc);
        out.value0 = base.arg0;
        memcpy(rsp_payload, &out, sizeof(out));
        init_rsp_hdr(rsp_hdr, req_hdr, rc, (uint32_t)sizeof(out));
        return rc;
    }
    case OPENMIPC_HRIL_OP_GET_PDP_LIST: {
        if (sizeof(openmipc_hril_wrsp_pdp_list_t) > rsp_cap) {
            init_rsp_hdr(rsp_hdr, req_hdr, -ENOSPC, 0u);
            return -ENOSPC;
        }
        openmipc_hril_wrsp_pdp_list_t *out =
            (openmipc_hril_wrsp_pdp_list_t *)calloc(1u, sizeof(*out));
        if (!out) {
            init_rsp_hdr(rsp_hdr, req_hdr, -ENOMEM, 0u);
            return -ENOMEM;
        }
        size_t cnt = 0u;
        int rc = openmipc_hril_get_data_call_list(ctx, slot_id, out->items,
                                                  OPENMIPC_HRIL_MAX_PDP_ITEMS, &cnt);
        out->base.slot_id = base.slot_id;
        out->base.ril_serial = base.ril_serial;
        out->base.ril_request = base.ril_request;
        out->base.hril_error = err_to_hril_code(rc);
        out->count = (rc == 0) ? (uint32_t)cnt : 0u;
        memcpy(rsp_payload, out, sizeof(*out));
        modem_secure_zero(out, sizeof(*out));
        free(out);
        init_rsp_hdr(rsp_hdr, req_hdr, rc, (uint32_t)sizeof(openmipc_hril_wrsp_pdp_list_t));
        return rc;
    }
    case OPENMIPC_HRIL_OP_SEND_GSM_SMS:
    case OPENMIPC_HRIL_OP_SEND_IMS_SMS: {
        if (req_hdr->payload_len < sizeof(openmipc_hril_wreq_sms_t) ||
            sizeof(openmipc_hril_wrsp_sms_t) > rsp_cap) {
            init_rsp_hdr(rsp_hdr, req_hdr, -EBADMSG, 0u);
            return -EBADMSG;
        }
        openmipc_hril_wreq_sms_t *wreq = (openmipc_hril_wreq_sms_t *)calloc(1u, sizeof(*wreq));
        openmipc_hril_sms_req_t *sreq = (openmipc_hril_sms_req_t *)calloc(1u, sizeof(*sreq));
        openmipc_hril_sms_resp_t *srsp = (openmipc_hril_sms_resp_t *)calloc(1u, sizeof(*srsp));
        openmipc_hril_wrsp_sms_t *out = (openmipc_hril_wrsp_sms_t *)calloc(1u, sizeof(*out));
        if (!wreq || !sreq || !srsp || !out) {
            free(wreq); free(sreq); free(srsp); free(out);
            init_rsp_hdr(rsp_hdr, req_hdr, -ENOMEM, 0u);
            return -ENOMEM;
        }
        memcpy(wreq, req_payload, sizeof(*wreq));
        wreq->smsc_pdu[sizeof(wreq->smsc_pdu) - 1u] = '\0';
        wreq->pdu[sizeof(wreq->pdu) - 1u] = '\0';
        (void)modem_copy_str(sreq->smsc_pdu, sizeof(sreq->smsc_pdu), wreq->smsc_pdu);
        (void)modem_copy_str(sreq->pdu, sizeof(sreq->pdu), wreq->pdu);
        sreq->tech = (req_hdr->opcode == OPENMIPC_HRIL_OP_SEND_IMS_SMS) ? 1 : wreq->tech;
        sreq->msg_ref = wreq->msg_ref;
        sreq->retry = (wreq->retry != 0);

        int rc = openmipc_hril_send_sms(ctx, slot_id, sreq, srsp);
        out->base.slot_id = base.slot_id;
        out->base.ril_serial = base.ril_serial;
        out->base.ril_request = base.ril_request;
        out->base.hril_error = err_to_hril_code(rc);
        if (rc == 0) {
            out->msg_ref = srsp->msg_ref;
            out->err_code = srsp->err_code;
            (void)modem_copy_str(out->pdu, sizeof(out->pdu), srsp->pdu);
        } else {
            out->err_code = srsp->err_code ? srsp->err_code : -rc;
        }
        memcpy(rsp_payload, out, sizeof(*out));
        modem_secure_zero(wreq, sizeof(*wreq));
        modem_secure_zero(sreq, sizeof(*sreq));
        modem_secure_zero(srsp, sizeof(*srsp));
        modem_secure_zero(out, sizeof(*out));
        free(wreq); free(sreq); free(srsp); free(out);
        init_rsp_hdr(rsp_hdr, req_hdr, rc, (uint32_t)sizeof(openmipc_hril_wrsp_sms_t));
        return rc;
    }
    case OPENMIPC_HRIL_OP_SEND_SMS_ACK: {
        if (req_hdr->payload_len < sizeof(openmipc_hril_wreq_sms_ack_t)) {
            init_rsp_hdr(rsp_hdr, req_hdr, -EBADMSG, 0u);
            return -EBADMSG;
        }
        openmipc_hril_wreq_sms_ack_t wreq;
        memcpy(&wreq, req_payload, sizeof(wreq));
        int rc = openmipc_hril_send_sms_ack(ctx, slot_id, wreq.success != 0, wreq.cause);
        openmipc_hril_wrsp_scalar_t out;
        memset(&out, 0, sizeof(out));
        out.base.slot_id = base.slot_id;
        out.base.ril_serial = base.ril_serial;
        out.base.ril_request = base.ril_request;
        out.base.hril_error = err_to_hril_code(rc);
        out.value0 = wreq.success;
        memcpy(rsp_payload, &out, sizeof(out));
        init_rsp_hdr(rsp_hdr, req_hdr, rc, (uint32_t)sizeof(out));
        return rc;
    }
    case OPENMIPC_HRIL_OP_DIAL:
    case OPENMIPC_HRIL_OP_IMS_DIAL: {
        bool is_ims = (req_hdr->opcode == OPENMIPC_HRIL_OP_IMS_DIAL);
        int32_t clir = 0, call_type = 0;
        char addr[64];
        memset(addr, 0, sizeof(addr));
        if (is_ims) {
            if (req_hdr->payload_len < sizeof(openmipc_hril_wreq_ims_dial_t)) {
                init_rsp_hdr(rsp_hdr, req_hdr, -EBADMSG, 0u);
                return -EBADMSG;
            }
            openmipc_hril_wreq_ims_dial_t wreq;
            memcpy(&wreq, req_payload, sizeof(wreq));
            wreq.address[sizeof(wreq.address) - 1u] = '\0';
            clir = wreq.clir;
            call_type = wreq.call_type;
            (void)modem_copy_str(addr, sizeof(addr), wreq.address);
            modem_secure_zero(&wreq, sizeof(wreq));
        } else {
            if (req_hdr->payload_len < sizeof(openmipc_hril_wreq_dial_t)) {
                init_rsp_hdr(rsp_hdr, req_hdr, -EBADMSG, 0u);
                return -EBADMSG;
            }
            openmipc_hril_wreq_dial_t wreq;
            memcpy(&wreq, req_payload, sizeof(wreq));
            wreq.address[sizeof(wreq.address) - 1u] = '\0';
            clir = wreq.clir;
            (void)modem_copy_str(addr, sizeof(addr), wreq.address);
            modem_secure_zero(&wreq, sizeof(wreq));
        }
        openmipc_hril_call_item_t call;
        int rc = openmipc_hril_dial_call(ctx, slot_id, addr, clir, is_ims, call_type, &call);
        modem_secure_zero(addr, sizeof(addr));
        openmipc_hril_wrsp_scalar_t out;
        memset(&out, 0, sizeof(out));
        out.base.slot_id = base.slot_id;
        out.base.ril_serial = base.ril_serial;
        out.base.ril_request = base.ril_request;
        out.base.hril_error = err_to_hril_code(rc);
        out.value0 = (rc == 0) ? call.index : 0;
        out.value1 = (rc == 0) ? call.state : 0;
        modem_secure_zero(&call, sizeof(call));
        memcpy(rsp_payload, &out, sizeof(out));
        init_rsp_hdr(rsp_hdr, req_hdr, rc, (uint32_t)sizeof(out));
        return rc;
    }
    case OPENMIPC_HRIL_OP_ANSWER:
    case OPENMIPC_HRIL_OP_IMS_ANSWER: {
        bool is_ims = (req_hdr->opcode == OPENMIPC_HRIL_OP_IMS_ANSWER);
        int32_t cidx;
        pthread_mutex_lock(&ctx->lock);
        cidx = resolve_call_index_locked(&ctx->slots[slot_id], base.arg0, true, is_ims, is_ims);
        pthread_mutex_unlock(&ctx->lock);
        int rc = (cidx < 0) ? cidx : openmipc_hril_answer_call(ctx, slot_id, cidx, is_ims);
        openmipc_hril_wrsp_scalar_t out;
        memset(&out, 0, sizeof(out));
        out.base.slot_id = base.slot_id;
        out.base.ril_serial = base.ril_serial;
        out.base.ril_request = base.ril_request;
        out.base.hril_error = err_to_hril_code(rc);
        out.value0 = (cidx > 0) ? cidx : 0;
        memcpy(rsp_payload, &out, sizeof(out));
        init_rsp_hdr(rsp_hdr, req_hdr, rc, (uint32_t)sizeof(out));
        return rc;
    }
    case OPENMIPC_HRIL_OP_HANGUP:
    case OPENMIPC_HRIL_OP_REJECT:
    case OPENMIPC_HRIL_OP_IMS_HANGUP:
    case OPENMIPC_HRIL_OP_IMS_REJECT: {
        bool is_ims = (req_hdr->opcode == OPENMIPC_HRIL_OP_IMS_HANGUP ||
                       req_hdr->opcode == OPENMIPC_HRIL_OP_IMS_REJECT);
        bool is_reject = (req_hdr->opcode == OPENMIPC_HRIL_OP_REJECT ||
                          req_hdr->opcode == OPENMIPC_HRIL_OP_IMS_REJECT);
        int32_t raw_idx = base.arg0;
        int32_t cause = is_reject ? 21 : 16; /* 21=call rejected, 16=normal clearing */
        if (req_hdr->opcode == OPENMIPC_HRIL_OP_IMS_REJECT &&
            req_hdr->payload_len >= sizeof(openmipc_hril_wreq_ims_reject_t)) {
            openmipc_hril_wreq_ims_reject_t wreq;
            memcpy(&wreq, req_payload, sizeof(wreq));
            raw_idx = wreq.call_index;
            if (wreq.reason != 0) {
                cause = wreq.reason;
            }
        }
        int32_t cidx;
        pthread_mutex_lock(&ctx->lock);
        cidx = resolve_call_index_locked(&ctx->slots[slot_id], raw_idx, is_reject, is_ims, false);
        pthread_mutex_unlock(&ctx->lock);
        int rc = (cidx < 0) ? cidx : openmipc_hril_hangup_call(ctx, slot_id, cidx, cause, is_ims);
        openmipc_hril_wrsp_scalar_t out;
        memset(&out, 0, sizeof(out));
        out.base.slot_id = base.slot_id;
        out.base.ril_serial = base.ril_serial;
        out.base.ril_request = base.ril_request;
        out.base.hril_error = err_to_hril_code(rc);
        out.value0 = (cidx > 0) ? cidx : 0;
        memcpy(rsp_payload, &out, sizeof(out));
        init_rsp_hdr(rsp_hdr, req_hdr, rc, (uint32_t)sizeof(out));
        return rc;
    }
    case OPENMIPC_HRIL_OP_GET_CALL_LIST:
    case OPENMIPC_HRIL_OP_IMS_GET_CALL_LIST: {
        if (sizeof(openmipc_hril_wrsp_call_list_t) > rsp_cap) {
            init_rsp_hdr(rsp_hdr, req_hdr, -ENOSPC, 0u);
            return -ENOSPC;
        }
        openmipc_hril_wrsp_call_list_t *out =
            (openmipc_hril_wrsp_call_list_t *)calloc(1u, sizeof(*out));
        if (!out) {
            init_rsp_hdr(rsp_hdr, req_hdr, -ENOMEM, 0u);
            return -ENOMEM;
        }
        bool ims_only = (req_hdr->opcode == OPENMIPC_HRIL_OP_IMS_GET_CALL_LIST);
        size_t cnt = 0u;
        int rc = openmipc_hril_get_call_list(ctx, slot_id, ims_only, out->items,
                                             OPENMIPC_HRIL_MAX_CALL_ITEMS, &cnt);
        out->base.slot_id = base.slot_id;
        out->base.ril_serial = base.ril_serial;
        out->base.ril_request = base.ril_request;
        out->base.hril_error = err_to_hril_code(rc);
        out->count = (rc == 0) ? (uint32_t)cnt : 0u;
        memcpy(rsp_payload, out, sizeof(*out));
        modem_secure_zero(out, sizeof(*out));
        free(out);
        init_rsp_hdr(rsp_hdr, req_hdr, rc, (uint32_t)sizeof(openmipc_hril_wrsp_call_list_t));
        return rc;
    }
    case OPENMIPC_HRIL_OP_IMS_GET_REG_STATUS:
    case OPENMIPC_HRIL_OP_IMS_GET_CAPS: {
        openmipc_hril_xcap_wfc_t xw;
        int rc = openmipc_hril_query_xcap_wfc_status(ctx, slot_id, true, &xw);
        openmipc_hril_wrsp_ims_reg_t out;
        if (sizeof(out) > rsp_cap) {
            init_rsp_hdr(rsp_hdr, req_hdr, -ENOSPC, 0u);
            return -ENOSPC;
        }
        memset(&out, 0, sizeof(out));
        out.base.slot_id = base.slot_id;
        out.base.ril_serial = base.ril_serial;
        out.base.ril_request = base.ril_request;
        out.base.hril_error = err_to_hril_code(rc);
        if (rc == 0) {
            out.is_registered = xw.ims_registered;
            out.reg_tech = xw.ims_reg_tech;
            out.service_flags = xw.ims_service_flags;
        }
        memcpy(rsp_payload, &out, sizeof(out));
        init_rsp_hdr(rsp_hdr, req_hdr, rc, (uint32_t)sizeof(out));
        return rc;
    }
    case OPENMIPC_HRIL_OP_GET_XCAP_WFC_STATUS: {
        openmipc_hril_xcap_wfc_t xw;
        int rc = openmipc_hril_query_xcap_wfc_status(ctx, slot_id, base.arg0 != 0, &xw);
        openmipc_hril_wrsp_xcap_wfc_t out;
        if (sizeof(out) > rsp_cap) {
            init_rsp_hdr(rsp_hdr, req_hdr, -ENOSPC, 0u);
            return -ENOSPC;
        }
        memset(&out, 0, sizeof(out));
        out.base.slot_id = base.slot_id;
        out.base.ril_serial = base.ril_serial;
        out.base.ril_request = base.ril_request;
        out.base.hril_error = err_to_hril_code(rc);
        if (rc == 0) {
            out.ims_registered = xw.ims_registered;
            out.ims_reg_tech = xw.ims_reg_tech;
            out.ims_service_flags = xw.ims_service_flags;
            out.wfc_state = (int32_t)xw.wfc_state;
            out.wfc_rat = (int32_t)xw.wfc_rat;
            out.wfc_natt_enabled = xw.wfc_natt_enabled ? 1 : 0;
            out.xcap_loaded = xw.xcap_loaded ? 1 : 0;
            out.xcap_flags = xw.xcap_flags;
            out.xcap_cdiv_rules = xw.xcap_cdiv_rules;
            (void)modem_copy_str(out.epdg_fqdn, sizeof(out.epdg_fqdn), xw.epdg_fqdn);
        }
        memcpy(rsp_payload, &out, sizeof(out));
        init_rsp_hdr(rsp_hdr, req_hdr, rc, (uint32_t)sizeof(out));
        return rc;
    }
    default: {
        openmipc_hril_wrsp_scalar_t out;
        memset(&out, 0, sizeof(out));
        out.base.slot_id = base.slot_id;
        out.base.ril_serial = base.ril_serial;
        out.base.ril_request = base.ril_request;
        out.base.hril_error = OPENMIPC_HRIL_ERR_INVALID_PARAMETER;
        memcpy(rsp_payload, &out, sizeof(out));
        init_rsp_hdr(rsp_hdr, req_hdr, -ENOSYS, (uint32_t)sizeof(out));
        return -ENOSYS;
    }
    }
}

/* =========================================================================
 * Human-Readable Enum Names
 * ========================================================================= */

const char *openmipc_hril_radio_tech_name(int32_t tech)
{
    switch (tech) {
    case OPENMIPC_HRIL_TECH_UNKNOWN: return "UNKNOWN";
    case OPENMIPC_HRIL_TECH_GSM:     return "GSM";
    case OPENMIPC_HRIL_TECH_1XRTT:   return "1XRTT";
    case OPENMIPC_HRIL_TECH_WCDMA:   return "WCDMA";
    case OPENMIPC_HRIL_TECH_HSPA:    return "HSPA";
    case OPENMIPC_HRIL_TECH_HSPAP:   return "HSPAP";
    case OPENMIPC_HRIL_TECH_TDSCDMA: return "TDSCDMA";
    case OPENMIPC_HRIL_TECH_EVDO:    return "EVDO";
    case OPENMIPC_HRIL_TECH_EHRPD:   return "EHRPD";
    case OPENMIPC_HRIL_TECH_LTE:     return "LTE";
    case OPENMIPC_HRIL_TECH_LTE_CA:  return "LTE_CA";
    case OPENMIPC_HRIL_TECH_IWLAN:   return "IWLAN";
    case OPENMIPC_HRIL_TECH_NR:      return "NR";
    default:                         return "INVALID";
    }
}

const char *openmipc_hril_sim_state_name(int32_t state)
{
    switch (state) {
    case OPENMIPC_HRIL_SIM_UNKNOWN:      return "UNKNOWN";
    case OPENMIPC_HRIL_SIM_NOT_INSERTED: return "NOT_INSERTED";
    case OPENMIPC_HRIL_SIM_READY:        return "READY";
    case OPENMIPC_HRIL_SIM_PIN:          return "PIN";
    case OPENMIPC_HRIL_SIM_PUK:          return "PUK";
    case OPENMIPC_HRIL_SIM_NETWORK_LOCK: return "NETWORK_LOCK";
    default:                             return "INVALID";
    }
}

const char *openmipc_hril_call_state_name(int32_t state)
{
    switch (state) {
    case OPENMIPC_HRIL_CALL_ACTIVE:       return "ACTIVE";
    case OPENMIPC_HRIL_CALL_HOLDING:      return "HOLDING";
    case OPENMIPC_HRIL_CALL_DIALING:      return "DIALING";
    case OPENMIPC_HRIL_CALL_ALERTING:     return "ALERTING";
    case OPENMIPC_HRIL_CALL_INCOMING:     return "INCOMING";
    case OPENMIPC_HRIL_CALL_WAITING:      return "WAITING";
    case OPENMIPC_HRIL_CALL_DISCONNECTED: return "DISCONNECTED";
    default:                              return "INVALID";
    }
}

const char *openmipc_hril_sc_opcode_name(uint16_t opcode)
{
    switch (opcode) {
    case OPENMIPC_HRIL_OP_HELLO:               return "HELLO";
    case OPENMIPC_HRIL_OP_SET_RADIO_STATE:     return "SET_RADIO_STATE";
    case OPENMIPC_HRIL_OP_GET_RADIO_STATE:     return "GET_RADIO_STATE";
    case OPENMIPC_HRIL_OP_GET_BASEBAND:        return "GET_BASEBAND";
    case OPENMIPC_HRIL_OP_SHUTDOWN:            return "SHUTDOWN";
    case OPENMIPC_HRIL_OP_GET_SIM_STATUS:      return "GET_SIM_STATUS";
    case OPENMIPC_HRIL_OP_GET_IMSI:            return "GET_IMSI";
    case OPENMIPC_HRIL_OP_GET_ICCID:           return "GET_ICCID";
    case OPENMIPC_HRIL_OP_GET_SIGNAL_STRENGTH: return "GET_SIGNAL_STRENGTH";
    case OPENMIPC_HRIL_OP_GET_CS_REG_STATUS:   return "GET_CS_REG_STATUS";
    case OPENMIPC_HRIL_OP_GET_PS_REG_STATUS:   return "GET_PS_REG_STATUS";
    case OPENMIPC_HRIL_OP_GET_OPERATOR_INFO:   return "GET_OPERATOR_INFO";
    case OPENMIPC_HRIL_OP_ACTIVATE_PDP:        return "ACTIVATE_PDP";
    case OPENMIPC_HRIL_OP_DEACTIVATE_PDP:      return "DEACTIVATE_PDP";
    case OPENMIPC_HRIL_OP_GET_PDP_LIST:        return "GET_PDP_LIST";
    case OPENMIPC_HRIL_OP_GET_CALL_LIST:       return "GET_CALL_LIST";
    case OPENMIPC_HRIL_OP_DIAL:                return "DIAL";
    case OPENMIPC_HRIL_OP_HANGUP:              return "HANGUP";
    case OPENMIPC_HRIL_OP_REJECT:              return "REJECT";
    case OPENMIPC_HRIL_OP_ANSWER:              return "ANSWER";
    case OPENMIPC_HRIL_OP_IMS_GET_REG_STATUS:  return "IMS_GET_REG_STATUS";
    case OPENMIPC_HRIL_OP_IMS_GET_CAPS:        return "IMS_GET_CAPS";
    case OPENMIPC_HRIL_OP_IMS_DIAL:            return "IMS_DIAL";
    case OPENMIPC_HRIL_OP_IMS_GET_CALL_LIST:   return "IMS_GET_CALL_LIST";
    case OPENMIPC_HRIL_OP_IMS_ANSWER:          return "IMS_ANSWER";
    case OPENMIPC_HRIL_OP_IMS_REJECT:          return "IMS_REJECT";
    case OPENMIPC_HRIL_OP_IMS_HANGUP:          return "IMS_HANGUP";
    case OPENMIPC_HRIL_OP_GET_XCAP_WFC_STATUS: return "GET_XCAP_WFC_STATUS";
    case OPENMIPC_HRIL_OP_SEND_GSM_SMS:        return "SEND_GSM_SMS";
    case OPENMIPC_HRIL_OP_SEND_SMS_ACK:        return "SEND_SMS_ACK";
    case OPENMIPC_HRIL_OP_SEND_IMS_SMS:        return "SEND_IMS_SMS";
    default:                                   return "UNKNOWN";
    }
}
