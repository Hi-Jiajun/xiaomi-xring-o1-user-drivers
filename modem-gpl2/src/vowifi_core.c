/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * vowifi_core.c - Independent RFC 7296 IKEv2 wire codec, XFRM control-plane
 * descriptor validator, 10-state thread-safe VoWiFi (WFC_*) FSM, and
 * MTK T800 MIPC 16B+8B-aligned TLV bridge.
 *
 * Security invariants:
 *   - Strict unaligned-safe big-endian / little-endian wire accessors
 *   - Strict RFC 7296 SPI=0, length, version, reserved flag, SK-last, and
 *     Critical-bit (-ENOTSUP) enforcement
 *   - Closed-interval buffer-overlap rejection across all wrap/encode/decode APIs
 *   - Saturating uint64_t monotonic timestamps & overflow-safe DPD backoff
 *   - Zero hardcoded cryptographic keys; modem_secure_zero() on FSM destroy
 *   - Zero chmod/fchmod/abort/assert/TLS
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "vowifi_proto.h"
#include "modem_common.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

/* =========================================================================
 * Unaligned-safe endianness, overlap, and saturating arithmetic helpers
 * ========================================================================= */

static inline bool bufs_overlap(const void *a, size_t alen, const void *b, size_t blen)
{
    if (!a || !b || alen == 0u || blen == 0u) {
        return false;
    }
    uintptr_t a0 = (uintptr_t)a;
    uintptr_t b0 = (uintptr_t)b;
    uintptr_t a1 = (alen - 1u > UINTPTR_MAX - a0) ? UINTPTR_MAX : (a0 + (alen - 1u));
    uintptr_t b1 = (blen - 1u > UINTPTR_MAX - b0) ? UINTPTR_MAX : (b0 + (blen - 1u));
    return (a0 <= b1) && (b0 <= a1);
}

static inline uint16_t get_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t get_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24)
         | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8)
         | (uint32_t)p[3];
}

static inline uint64_t get_be64(const uint8_t *p)
{
    return ((uint64_t)get_be32(p) << 32) | (uint64_t)get_be32(p + 4u);
}

static inline void put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static inline void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static inline void put_be64(uint8_t *p, uint64_t v)
{
    put_be32(p, (uint32_t)(v >> 32));
    put_be32(p + 4u, (uint32_t)(v & 0xFFFFFFFFu));
}

static inline uint64_t get_le64(const uint8_t *p)
{
    return (uint64_t)modem_get_le32(p) | ((uint64_t)modem_get_le32(p + 4u) << 32);
}

static inline void put_le64(uint8_t *p, uint64_t v)
{
    modem_put_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
    modem_put_le32(p + 4u, (uint32_t)(v >> 32));
}

static inline uint64_t add_ms_sat(uint64_t base, uint64_t delta)
{
    return (delta > UINT64_MAX - base) ? UINT64_MAX : (base + delta);
}

static inline bool is_ascii_digit(unsigned char c)
{
    return c >= '0' && c <= '9';
}

static inline bool is_ascii_alnum(unsigned char c)
{
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static bool bytes_all_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0u;
    for (size_t i = 0u; i < n; i++) {
        acc |= p[i];
    }
    return acc == 0u;
}

static bool exchange_type_valid(uint8_t exch)
{
    return exch >= IKEV2_EXCH_SA_INIT && exch <= IKEV2_EXCH_INFORMATIONAL;
}

/* =========================================================================
 * RFC 7296 IKEv2 28-byte Header & Generic Payload Header Codec
 * ========================================================================= */

bool ikev2_payload_type_known(uint8_t ptype)
{
    switch (ptype) {
    case IKEV2_PL_NONE:
    case IKEV2_PL_SA:
    case IKEV2_PL_KE:
    case IKEV2_PL_IDI:
    case IKEV2_PL_IDR:
    case IKEV2_PL_CERT:
    case IKEV2_PL_CERTREQ:
    case IKEV2_PL_AUTH:
    case IKEV2_PL_NONCE:
    case IKEV2_PL_NOTIFY:
    case IKEV2_PL_DELETE:
    case IKEV2_PL_VENDOR:
    case IKEV2_PL_TSI:
    case IKEV2_PL_TSR:
    case IKEV2_PL_SK:
    case IKEV2_PL_CP:
    case IKEV2_PL_EAP:
    case IKEV2_PL_SKF:
        return true;
    default:
        return false;
    }
}

static bool ikev2_notify_params_valid(uint8_t proto_id, uint8_t spi_size)
{
    if (proto_id > 3u) {
        return false;
    }
    if (proto_id == 0u) {
        return spi_size == 0u;
    }
    if (proto_id == 1u) {
        return spi_size == 0u || spi_size == 8u;
    }
    return spi_size == 0u || spi_size == 4u;
}

static bool ikev2_delete_params_valid(uint8_t proto_id, uint8_t spi_size, uint16_t num_spis)
{
    if (proto_id == 0u || proto_id > 3u) {
        return false;
    }
    if (proto_id == 1u) {
        return spi_size == 0u && num_spis == 0u;
    }
    return spi_size == 4u;
}

int ikev2_decode_header(const uint8_t *buf, size_t len, ikev2_hdr_t *out_hdr)
{
    if (!buf || !out_hdr) {
        return -EINVAL;
    }
    if (bufs_overlap(buf, len, out_hdr, sizeof(*out_hdr))) {
        return -EINVAL;
    }
    if (len < IKEV2_HDR_SIZE) {
        return -EBADMSG;
    }
    if (len > IKEV2_MAX_MSG_LEN) {
        return -E2BIG;
    }

    ikev2_hdr_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.init_spi      = get_be64(buf + 0x00u);
    tmp.resp_spi      = get_be64(buf + 0x08u);
    tmp.next_payload  = buf[0x10u];
    tmp.version       = buf[0x11u];
    tmp.exchange_type = buf[0x12u];
    tmp.flags         = buf[0x13u];
    tmp.msg_id        = get_be32(buf + 0x14u);
    tmp.length        = get_be32(buf + 0x18u);

    uint8_t major = (uint8_t)(tmp.version >> 4);
    if (major > IKEV2_MAJOR_VERSION) {
        memset(out_hdr, 0, sizeof(*out_hdr));
        return -EPROTONOSUPPORT; /* RFC 7296 Sec. 2.5 INVALID_MAJOR_VERSION */
    }
    if (major < IKEV2_MAJOR_VERSION ||
        !exchange_type_valid(tmp.exchange_type) ||
        (tmp.flags & ~IKEV2_FLAG_VALID_MASK) != 0u ||
        tmp.init_spi == 0u ||
        tmp.length < IKEV2_HDR_SIZE || tmp.length > IKEV2_MAX_MSG_LEN ||
        (size_t)tmp.length != len) {
        memset(out_hdr, 0, sizeof(*out_hdr));
        return -EBADMSG;
    }

    bool is_resp = (tmp.flags & IKEV2_FLAG_RESPONSE) != 0u;
    if (tmp.exchange_type == IKEV2_EXCH_SA_INIT) {
        if (tmp.msg_id != 0u || (!is_resp && tmp.resp_spi != 0u)) {
            memset(out_hdr, 0, sizeof(*out_hdr));
            return -EBADMSG;
        }
        /* For IKE_SA_INIT response, resp_spi == 0 is allowed ONLY for error Notify (checked in decode_packet) */
    } else if (tmp.resp_spi == 0u) {
        memset(out_hdr, 0, sizeof(*out_hdr));
        return -EBADMSG; /* post-INIT exchanges require non-zero responder SPI */
    }
    *out_hdr = tmp;
    return 0;
}

int ikev2_decode_packet(const uint8_t *buf, size_t len, ikev2_decoded_pkt_t *out_pkt)
{
    int rc;
    size_t off;
    uint8_t cur_type;

    if (!buf || !out_pkt) {
        return -EINVAL;
    }
    if (bufs_overlap(buf, len, out_pkt, sizeof(*out_pkt))) {
        return -EINVAL;
    }
    memset(out_pkt, 0, sizeof(*out_pkt));

    rc = ikev2_decode_header(buf, len, &out_pkt->hdr);
    if (rc != 0) {
        memset(out_pkt, 0, sizeof(*out_pkt));
        return rc;
    }

    off = IKEV2_HDR_SIZE;
    cur_type = out_pkt->hdr.next_payload;

    while (cur_type != IKEV2_PL_NONE) {
        size_t rem = len - off;
        if (rem < IKEV2_PAYLOAD_HDR_SIZE) {
            memset(out_pkt, 0, sizeof(*out_pkt));
            return -EBADMSG; /* truncated payload header */
        }
        if (out_pkt->payload_count >= IKEV2_MAX_PAYLOADS) {
            memset(out_pkt, 0, sizeof(*out_pkt));
            return -E2BIG;
        }

        uint8_t next_pl = buf[off + 0x00u];
        uint8_t pflags  = buf[off + 0x01u];
        uint16_t plen   = get_be16(buf + off + 0x02u);
        bool critical   = (pflags & IKEV2_PAYLOAD_FLAG_CRITICAL) != 0u;
        bool known      = ikev2_payload_type_known(cur_type);

        if ((pflags & (uint8_t)~IKEV2_PAYLOAD_FLAG_CRITICAL) != 0u) {
            memset(out_pkt, 0, sizeof(*out_pkt));
            return -EBADMSG; /* reserved payload flag bits must be zero */
        }
        if (plen < IKEV2_PAYLOAD_HDR_SIZE || (size_t)plen > rem) {
            memset(out_pkt, 0, sizeof(*out_pkt));
            return -EBADMSG; /* length < 4 underflow or extends past message */
        }

        /* RFC 7296 Sec. 2.5: unknown payload with Critical bit MUST be rejected */
        if (!known && critical) {
            out_pkt->unsupported_critical_type = cur_type;
            return -ENOTSUP;
        }
        if (!known) {
            out_pkt->skipped_unknown_count++;
        }

        uint16_t body_len = (uint16_t)(plen - IKEV2_PAYLOAD_HDR_SIZE);
        const uint8_t *body = (body_len > 0u) ? (buf + off + IKEV2_PAYLOAD_HDR_SIZE) : NULL;

        ikev2_payload_view_t *pv = &out_pkt->payloads[out_pkt->payload_count++];
        memset(pv, 0, sizeof(*pv));
        pv->type         = cur_type;
        pv->next_payload = next_pl;
        pv->flags        = pflags;
        pv->critical     = critical;
        pv->known        = known;
        pv->wire_len     = plen;
        pv->body_len     = body_len;
        pv->offset       = off;
        pv->body         = body;

        if (cur_type == IKEV2_PL_NOTIFY) {
            if (body_len < 4u) {
                memset(out_pkt, 0, sizeof(*out_pkt));
                return -EBADMSG;
            }
            uint8_t proto_id  = body[0];
            uint8_t spi_size  = body[1];
            uint16_t ntype    = get_be16(body + 2u);
            if (!ikev2_notify_params_valid(proto_id, spi_size)) {
                memset(out_pkt, 0, sizeof(*out_pkt));
                return -EBADMSG;
            }
            if ((uint32_t)4u + (uint32_t)spi_size > (uint32_t)body_len) {
                memset(out_pkt, 0, sizeof(*out_pkt));
                return -EBADMSG;
            }
            pv->is_notify       = true;
            pv->notify_proto_id = proto_id;
            pv->notify_spi_size = spi_size;
            pv->notify_type     = ntype;
        } else if (cur_type == IKEV2_PL_DELETE) {
            if (body_len < 4u) {
                memset(out_pkt, 0, sizeof(*out_pkt));
                return -EBADMSG;
            }
            uint8_t proto_id  = body[0];
            uint8_t spi_size  = body[1];
            uint16_t num_spis = get_be16(body + 2u);
            if (!ikev2_delete_params_valid(proto_id, spi_size, num_spis)) {
                memset(out_pkt, 0, sizeof(*out_pkt));
                return -EBADMSG;
            }
            uint64_t expected = 4u + (uint64_t)spi_size * (uint64_t)num_spis;
            if (expected != (uint64_t)body_len) {
                memset(out_pkt, 0, sizeof(*out_pkt));
                return -EBADMSG;
            }
            pv->is_delete       = true;
            pv->delete_proto_id = proto_id;
            pv->delete_spi_size = spi_size;
            pv->delete_num_spis = num_spis;
        } else if (cur_type == IKEV2_PL_SK || cur_type == IKEV2_PL_SKF) {
            /* RFC 7296 Sec. 1.2 & 3.14: SK forbidden in cleartext IKE_SA_INIT and must be last */
            if (out_pkt->hdr.exchange_type == IKEV2_EXCH_SA_INIT ||
                off + (size_t)plen != len) {
                memset(out_pkt, 0, sizeof(*out_pkt));
                return -EBADMSG;
            }
            if (cur_type == IKEV2_PL_SKF) {
                if (body_len < 4u) {
                    memset(out_pkt, 0, sizeof(*out_pkt));
                    return -EBADMSG; /* RFC 7383 SKF needs frag_num + total_frags */
                }
                uint16_t frag_num = get_be16(body);
                uint16_t total_frags = get_be16(body + 2u);
                if (frag_num == 0u || total_frags == 0u || frag_num > total_frags ||
                    (frag_num > 1u && next_pl != IKEV2_PL_NONE)) {
                    memset(out_pkt, 0, sizeof(*out_pkt));
                    return -EBADMSG; /* RFC 7383 Sec. 2.5 invalid fragment header */
                }
            }
            out_pkt->has_encrypted_sk = true;
            out_pkt->sk_inner_next_payload = next_pl;
            off += (size_t)plen;
            break;
        }

        off += (size_t)plen;
        cur_type = next_pl;
    }

    if (off != len) {
        memset(out_pkt, 0, sizeof(*out_pkt));
        return -EBADMSG; /* trailing bytes after NONE terminator */
    }

    /* RFC 7296 Sec. 2.6: IKE_SA_INIT response with resp_spi == 0 allowed ONLY for Notify-only error */
    if (out_pkt->hdr.exchange_type == IKEV2_EXCH_SA_INIT &&
        (out_pkt->hdr.flags & IKEV2_FLAG_RESPONSE) != 0u &&
        out_pkt->hdr.resp_spi == 0u) {
        if (out_pkt->payload_count != 1u || !out_pkt->payloads[0].is_notify) {
            memset(out_pkt, 0, sizeof(*out_pkt));
            return -EBADMSG;
        }
    }
    return 0;
}

int ikev2_builder_init(ikev2_builder_t *b, uint8_t *buf, size_t cap,
                       uint64_t init_spi, uint64_t resp_spi,
                       uint8_t exchange_type, uint8_t flags, uint32_t msg_id)
{
    if (!b || !buf || cap < IKEV2_HDR_SIZE) {
        return -EINVAL;
    }
    if (bufs_overlap(b, sizeof(*b), buf, cap)) {
        return -EINVAL;
    }
    if (init_spi == 0u || !exchange_type_valid(exchange_type) ||
        (flags & ~IKEV2_FLAG_VALID_MASK) != 0u) {
        return -EINVAL;
    }
    bool is_resp = (flags & IKEV2_FLAG_RESPONSE) != 0u;
    if (exchange_type == IKEV2_EXCH_SA_INIT) {
        if (msg_id != 0u || (!is_resp && resp_spi != 0u)) {
            return -EINVAL;
        }
    } else if (resp_spi == 0u) {
        return -EINVAL;
    }

    memset(buf, 0, IKEV2_HDR_SIZE);
    put_be64(buf + 0x00u, init_spi);
    put_be64(buf + 0x08u, resp_spi);
    buf[0x10u] = IKEV2_PL_NONE;
    buf[0x11u] = IKEV2_VERSION_2_0;
    buf[0x12u] = exchange_type;
    buf[0x13u] = flags;
    put_be32(buf + 0x14u, msg_id);
    put_be32(buf + 0x18u, IKEV2_HDR_SIZE);

    b->buf = buf;
    b->cap = cap;
    b->pos = IKEV2_HDR_SIZE;
    b->prev_next_off = 0x10u;
    b->payload_count = 0u;
    b->has_sk = false;
    b->finalized = false;
    return 0;
}

int ikev2_builder_add_payload(ikev2_builder_t *b, uint8_t payload_type,
                              bool critical, const uint8_t *body, uint16_t body_len)
{
    if (!b || !b->buf || b->finalized || b->has_sk || payload_type == IKEV2_PL_NONE) {
        return -EINVAL;
    }
    if (payload_type == IKEV2_PL_SK || payload_type == IKEV2_PL_SKF) {
        return -EINVAL; /* use ikev2_builder_add_sk() for encrypted payloads */
    }
    if (body_len > 0u && !body) {
        return -EINVAL;
    }
    if (body_len > (uint16_t)(UINT16_MAX - IKEV2_PAYLOAD_HDR_SIZE)) {
        return -EOVERFLOW;
    }
    if (b->payload_count >= IKEV2_MAX_PAYLOADS) {
        return -E2BIG;
    }
    size_t wire_len = (size_t)IKEV2_PAYLOAD_HDR_SIZE + (size_t)body_len;
    if (wire_len > b->cap - b->pos) {
        return -ENOSPC;
    }
    if (b->pos > (size_t)IKEV2_MAX_MSG_LEN - wire_len) {
        return -E2BIG;
    }
    if (body_len > 0u && bufs_overlap(body, body_len, b->buf, b->cap)) {
        return -EINVAL;
    }

    b->buf[b->prev_next_off] = payload_type;
    uint8_t *dst = b->buf + b->pos;
    dst[0x00u] = IKEV2_PL_NONE;
    dst[0x01u] = critical ? (uint8_t)IKEV2_PAYLOAD_FLAG_CRITICAL : 0u;
    put_be16(dst + 0x02u, (uint16_t)wire_len);
    if (body_len > 0u) {
        memcpy(dst + IKEV2_PAYLOAD_HDR_SIZE, body, body_len);
    }

    b->prev_next_off = b->pos;
    b->pos += wire_len;
    b->payload_count++;
    return 0;
}

int ikev2_builder_add_notify(ikev2_builder_t *b, bool critical,
                             uint8_t proto_id, const uint8_t *spi, uint8_t spi_size,
                             uint16_t notify_type, const uint8_t *data, uint16_t data_len)
{
    if (!b || !b->buf || b->finalized || b->has_sk) {
        return -EINVAL;
    }
    if ((spi_size > 0u && !spi) || (data_len > 0u && !data) ||
        !ikev2_notify_params_valid(proto_id, spi_size)) {
        return -EINVAL;
    }
    uint32_t body_len = 4u + (uint32_t)spi_size + (uint32_t)data_len;
    if (body_len > (uint32_t)(UINT16_MAX - IKEV2_PAYLOAD_HDR_SIZE)) {
        return -EOVERFLOW;
    }
    if (b->payload_count >= IKEV2_MAX_PAYLOADS) {
        return -E2BIG;
    }
    size_t wire_len = (size_t)IKEV2_PAYLOAD_HDR_SIZE + (size_t)body_len;
    if (wire_len > b->cap - b->pos) {
        return -ENOSPC;
    }
    if (b->pos > (size_t)IKEV2_MAX_MSG_LEN - wire_len) {
        return -E2BIG;
    }
    if ((spi_size > 0u && bufs_overlap(spi, spi_size, b->buf, b->cap)) ||
        (data_len > 0u && bufs_overlap(data, data_len, b->buf, b->cap))) {
        return -EINVAL;
    }

    b->buf[b->prev_next_off] = IKEV2_PL_NOTIFY;
    uint8_t *dst = b->buf + b->pos;
    dst[0x00u] = IKEV2_PL_NONE;
    dst[0x01u] = critical ? (uint8_t)IKEV2_PAYLOAD_FLAG_CRITICAL : 0u;
    put_be16(dst + 0x02u, (uint16_t)wire_len);
    dst[0x04u] = proto_id;
    dst[0x05u] = spi_size;
    put_be16(dst + 0x06u, notify_type);
    if (spi_size > 0u) {
        memcpy(dst + 0x08u, spi, spi_size);
    }
    if (data_len > 0u) {
        memcpy(dst + 0x08u + spi_size, data, data_len);
    }

    b->prev_next_off = b->pos;
    b->pos += wire_len;
    b->payload_count++;
    return 0;
}

int ikev2_builder_add_delete(ikev2_builder_t *b, bool critical,
                             uint8_t proto_id, uint8_t spi_size,
                             uint16_t num_spis, const uint8_t *spis_bytes)
{
    if (!b || !b->buf || b->finalized || b->has_sk) {
        return -EINVAL;
    }
    if (!ikev2_delete_params_valid(proto_id, spi_size, num_spis)) {
        return -EINVAL;
    }
    uint64_t spis_len = (uint64_t)spi_size * (uint64_t)num_spis;
    if (spis_len > 0u && !spis_bytes) {
        return -EINVAL;
    }
    if (spis_len > (uint64_t)(UINT16_MAX - IKEV2_PAYLOAD_HDR_SIZE - 4u)) {
        return -EOVERFLOW;
    }
    if (b->payload_count >= IKEV2_MAX_PAYLOADS) {
        return -E2BIG;
    }
    size_t wire_len = (size_t)IKEV2_PAYLOAD_HDR_SIZE + 4u + (size_t)spis_len;
    if (wire_len > b->cap - b->pos) {
        return -ENOSPC;
    }
    if (b->pos > (size_t)IKEV2_MAX_MSG_LEN - wire_len) {
        return -E2BIG;
    }
    if (spis_len > 0u && bufs_overlap(spis_bytes, (size_t)spis_len, b->buf, b->cap)) {
        return -EINVAL;
    }

    b->buf[b->prev_next_off] = IKEV2_PL_DELETE;
    uint8_t *dst = b->buf + b->pos;
    dst[0x00u] = IKEV2_PL_NONE;
    dst[0x01u] = critical ? (uint8_t)IKEV2_PAYLOAD_FLAG_CRITICAL : 0u;
    put_be16(dst + 0x02u, (uint16_t)wire_len);
    dst[0x04u] = proto_id;
    dst[0x05u] = spi_size;
    put_be16(dst + 0x06u, num_spis);
    if (spis_len > 0u) {
        memcpy(dst + 0x08u, spis_bytes, (size_t)spis_len);
    }

    b->prev_next_off = b->pos;
    b->pos += wire_len;
    b->payload_count++;
    return 0;
}

int ikev2_builder_add_sk(ikev2_builder_t *b, uint8_t inner_next_payload,
                         const uint8_t *enc_body, uint16_t enc_len)
{
    if (!b || !b->buf || b->finalized || b->has_sk ||
        b->buf[0x12u] == IKEV2_EXCH_SA_INIT) {
        return -EINVAL;
    }
    if (enc_len > 0u && !enc_body) {
        return -EINVAL;
    }
    if (enc_len > (uint16_t)(UINT16_MAX - IKEV2_PAYLOAD_HDR_SIZE)) {
        return -EOVERFLOW;
    }
    if (b->payload_count >= IKEV2_MAX_PAYLOADS) {
        return -E2BIG;
    }
    size_t wire_len = (size_t)IKEV2_PAYLOAD_HDR_SIZE + (size_t)enc_len;
    if (wire_len > b->cap - b->pos) {
        return -ENOSPC;
    }
    if (b->pos > (size_t)IKEV2_MAX_MSG_LEN - wire_len) {
        return -E2BIG;
    }
    if (enc_len > 0u && bufs_overlap(enc_body, enc_len, b->buf, b->cap)) {
        return -EINVAL;
    }

    b->buf[b->prev_next_off] = IKEV2_PL_SK;
    uint8_t *dst = b->buf + b->pos;
    dst[0x00u] = inner_next_payload;
    dst[0x01u] = 0u;
    put_be16(dst + 0x02u, (uint16_t)wire_len);
    if (enc_len > 0u) {
        memcpy(dst + IKEV2_PAYLOAD_HDR_SIZE, enc_body, enc_len);
    }

    b->prev_next_off = b->pos;
    b->pos += wire_len;
    b->payload_count++;
    b->has_sk = true;
    return 0;
}

int ikev2_builder_finish(ikev2_builder_t *b, size_t *out_total_len)
{
    if (!b || !b->buf || b->pos < IKEV2_HDR_SIZE || b->pos > b->cap ||
        b->pos > IKEV2_MAX_MSG_LEN) {
        return -EINVAL;
    }
    /* Reject IKE_SA_INIT response with resp_spi == 0 unless single Notify payload */
    uint8_t exch = b->buf[0x12u];
    uint8_t flags = b->buf[0x13u];
    uint64_t rspi = get_be64(b->buf + 0x08u);
    if (exch == IKEV2_EXCH_SA_INIT && (flags & IKEV2_FLAG_RESPONSE) != 0u && rspi == 0u) {
        if (b->payload_count != 1u || b->buf[0x10u] != IKEV2_PL_NOTIFY) {
            return -EINVAL;
        }
    }
    put_be32(b->buf + 0x18u, (uint32_t)b->pos);
    b->finalized = true;
    if (out_total_len) {
        *out_total_len = b->pos;
    }
    return 0;
}

int ikev2_natt_wrap(const uint8_t *ike_pkt, size_t ike_len,
                    uint8_t *out_buf, size_t out_cap, size_t *out_len)
{
    if (!ike_pkt || !out_buf || ike_len < IKEV2_HDR_SIZE || ike_len > IKEV2_MAX_MSG_LEN) {
        return -EINVAL;
    }
    if (out_cap < IKEV2_NATT_MARKER_SIZE || ike_len > out_cap - IKEV2_NATT_MARKER_SIZE) {
        return -ENOSPC;
    }
    if (bufs_overlap(ike_pkt, ike_len, out_buf, IKEV2_NATT_MARKER_SIZE + ike_len)) {
        return -EINVAL;
    }
    memset(out_buf, 0, IKEV2_NATT_MARKER_SIZE);
    memcpy(out_buf + IKEV2_NATT_MARKER_SIZE, ike_pkt, ike_len);
    if (out_len) {
        *out_len = IKEV2_NATT_MARKER_SIZE + ike_len;
    }
    return 0;
}

int ikev2_natt_unwrap(const uint8_t *udp_payload, size_t udp_len,
                      const uint8_t **out_ike_ptr, size_t *out_ike_len)
{
    if (!udp_payload || !out_ike_ptr || !out_ike_len) {
        return -EINVAL;
    }
    if (udp_len < IKEV2_NATT_MARKER_SIZE + IKEV2_HDR_SIZE) {
        return -EBADMSG;
    }
    if (udp_len > IKEV2_NATT_MARKER_SIZE + IKEV2_MAX_MSG_LEN) {
        return -E2BIG;
    }
    if (get_be32(udp_payload) != 0u) {
        return -EBADMSG; /* non-zero prefix is ESP SPI, not IKEv2 Non-ESP Marker */
    }
    *out_ike_ptr = udp_payload + IKEV2_NATT_MARKER_SIZE;
    *out_ike_len = udp_len - IKEV2_NATT_MARKER_SIZE;
    return 0;
}

/* =========================================================================
 * XFRM SA Control-Plane Validator & 3GPP ePDG FQDN Builder
 * ========================================================================= */

int wfc_xfrm_sa_validate(const wfc_xfrm_sa_desc_t *sa)
{
    if (!sa) {
        return -EINVAL;
    }
    size_t outer_sz = (sa->outer_family == WFC_AF_IPV4) ? 4u :
                      (sa->outer_family == WFC_AF_IPV6) ? 16u : 0u;
    size_t inner_sz = (sa->inner_family == WFC_AF_IPV4) ? 4u :
                      (sa->inner_family == WFC_AF_IPV6) ? 16u : 0u;
    if (outer_sz == 0u || inner_sz == 0u) {
        return -EINVAL;
    }
    if (bytes_all_zero(sa->local_outer_ip, outer_sz) ||
        bytes_all_zero(sa->remote_outer_ip, outer_sz) ||
        bytes_all_zero(sa->inner_ue_ip, inner_sz)) {
        return -EINVAL;
    }
    if ((outer_sz == 4u && (!bytes_all_zero(sa->local_outer_ip + 4u, 12u) ||
                            !bytes_all_zero(sa->remote_outer_ip + 4u, 12u))) ||
        (inner_sz == 4u && !bytes_all_zero(sa->inner_ue_ip + 4u, 12u))) {
        return -EINVAL; /* reject non-zero trailing garbage past IPv4 address */
    }
    if (memcmp(sa->local_outer_ip, sa->remote_outer_ip, outer_sz) == 0) {
        return -EINVAL; /* reject loopback identical outer tunnel endpoints */
    }
    uint8_t max_pfx = (sa->inner_family == WFC_AF_IPV4) ? 32u : 128u;
    if (sa->inner_prefix_len == 0u || sa->inner_prefix_len > max_pfx) {
        return -EINVAL;
    }
    if (sa->spi_in == 0u || sa->spi_out == 0u || sa->reqid == 0u) {
        return -EINVAL;
    }
    if (sa->enc_alg == WFC_ENC_AES_GCM_16 || sa->enc_alg == WFC_ENC_CHACHA20_POLY1305) {
        if (sa->integ_alg != WFC_INTEG_NONE_AEAD) {
            return -EINVAL; /* AEAD cipher must pair with NONE integrity */
        }
        if (sa->enc_alg == WFC_ENC_CHACHA20_POLY1305 && sa->enc_key_bits != 256u) {
            return -EINVAL;
        }
        if (sa->enc_alg == WFC_ENC_AES_GCM_16 &&
            sa->enc_key_bits != 128u && sa->enc_key_bits != 256u) {
            return -EINVAL;
        }
    } else if (sa->enc_alg == WFC_ENC_AES_CBC) {
        if (sa->integ_alg != WFC_INTEG_HMAC_SHA1_96 &&
            sa->integ_alg != WFC_INTEG_HMAC_SHA256_128) {
            return -EINVAL; /* CBC requires explicit integrity protection */
        }
        if (sa->enc_key_bits != 128u && sa->enc_key_bits != 256u) {
            return -EINVAL;
        }
    } else {
        return -EINVAL;
    }
    if (sa->dh_group != WFC_DH_MODP2048 && sa->dh_group != WFC_DH_ECP256 &&
        sa->dh_group != WFC_DH_ECP384) {
        return -EINVAL;
    }
    if (sa->natt_enabled && (sa->natt_sport == 0u || sa->natt_dport == 0u)) {
        return -EINVAL;
    }
    if (sa->soft_lifetime_sec == 0u || sa->hard_lifetime_sec == 0u ||
        sa->soft_lifetime_sec >= sa->hard_lifetime_sec) {
        return -EINVAL;
    }
    if (sa->mtu < WFC_MTU_MIN || sa->mtu > WFC_MTU_MAX) {
        return -EINVAL;
    }
    size_t ilen = strnlen(sa->iface_name, WFC_MAX_IFACE_LEN);
    if (ilen == 0u || ilen >= WFC_MAX_IFACE_LEN) {
        return -EINVAL;
    }
    for (size_t i = 0u; i < ilen; i++) {
        unsigned char c = (unsigned char)sa->iface_name[i];
        if (!is_ascii_alnum(c) && c != '_' && c != '-') {
            return -EINVAL;
        }
    }
    return 0;
}

static bool validate_plmn_digits(const char *s, size_t min_len, size_t max_len, size_t *out_len)
{
    if (!s) {
        return false;
    }
    size_t len = strnlen(s, max_len + 1u);
    if (len < min_len || len > max_len) {
        return false;
    }
    for (size_t i = 0u; i < len; i++) {
        if (!is_ascii_digit((unsigned char)s[i])) {
            return false;
        }
    }
    if (out_len) {
        *out_len = len;
    }
    return true;
}

int wfc_build_epdg_fqdn(const char *mcc, const char *mnc, bool emergency,
                        char *out_buf, size_t out_cap)
{
    size_t mcc_len = 0u, mnc_len = 0u;
    char mnc3[4];
    int n;

    if (!out_buf || out_cap == 0u) {
        return -EINVAL;
    }
    if (!validate_plmn_digits(mcc, 3u, 3u, &mcc_len) ||
        !validate_plmn_digits(mnc, 2u, 3u, &mnc_len)) {
        return -EINVAL;
    }
    if (bufs_overlap(mcc, mcc_len + 1u, out_buf, out_cap) ||
        bufs_overlap(mnc, mnc_len + 1u, out_buf, out_cap)) {
        return -EINVAL;
    }
    if (mnc_len == 2u) {
        mnc3[0] = '0'; mnc3[1] = mnc[0]; mnc3[2] = mnc[1]; mnc3[3] = '\0';
    } else {
        mnc3[0] = mnc[0]; mnc3[1] = mnc[1]; mnc3[2] = mnc[2]; mnc3[3] = '\0';
    }
    n = snprintf(out_buf, out_cap, "%sepdg.epc.mnc%s.mcc%s.pub.3gppnetwork.org",
                 emergency ? "sos." : "", mnc3, mcc);
    if (n <= 0 || (size_t)n >= out_cap) {
        out_buf[0] = '\0';
        return -ENOSPC;
    }
    return 0;
}

/* =========================================================================
 * VoWiFi 10-State Thread-Safe Control-Plane FSM
 * ========================================================================= */

uint32_t wfc_calc_dpd_backoff_ms(uint32_t base_ms, uint32_t max_ms, uint8_t retry_idx)
{
    if (base_ms == 0u || max_ms == 0u) {
        return 0u;
    }
    if (base_ms >= max_ms) {
        return max_ms;
    }
    uint64_t val = base_ms;
    uint8_t shifts = (retry_idx > 30u) ? 30u : retry_idx;
    for (uint8_t i = 0u; i < shifts; i++) {
        if (val >= (uint64_t)max_ms) {
            return max_ms;
        }
        val <<= 1;
    }
    return (val > (uint64_t)max_ms) ? max_ms : (uint32_t)val;
}

void wfc_config_default(wfc_config_t *cfg)
{
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->wfc_enabled              = true;
    cfg->mode                     = WFC_MODE_WIFI_PREFERRED;
    cfg->sim_ps_id                = 0u;
    cfg->wifi_rssi_enter_dbm      = -65;
    cfg->wifi_rssi_exit_dbm       = -75;
    cfg->cell_rsrp_poor_dbm       = -110;
    cfg->cell_rsrp_good_dbm       = -100;
    cfg->ho_dwell_ms              = 5000u;
    cfg->natt_keepalive_ms        = 20000u;
    cfg->dpd_interval_ms          = 30000u;
    cfg->dpd_base_backoff_ms      = 2000u;
    cfg->dpd_max_backoff_ms       = 60000u;
    cfg->dpd_max_retries          = 4u;
    cfg->step_timeout_ms          = 10000u;
    cfg->airplane_mode_allow_wfc  = true;
    cfg->emergency_allow_fallback = true;
    memcpy(cfg->mcc, "001", 4u); /* 3GPP test PLMN */
    memcpy(cfg->mnc, "001", 4u);
}

int wfc_config_validate(const wfc_config_t *cfg)
{
    if (!cfg) {
        return -EINVAL;
    }
    if (cfg->mode != WFC_MODE_WIFI_PREFERRED &&
        cfg->mode != WFC_MODE_CELLULAR_PREFERRED &&
        cfg->mode != WFC_MODE_WIFI_ONLY) {
        return -EINVAL;
    }
    if (cfg->sim_ps_id >= MIPC_MAX_SIM_SLOTS) {
        return -EINVAL;
    }
    if (cfg->wifi_rssi_enter_dbm < WFC_RSSI_MIN_DBM ||
        cfg->wifi_rssi_enter_dbm > WFC_RSSI_MAX_DBM ||
        cfg->wifi_rssi_exit_dbm < WFC_RSSI_MIN_DBM ||
        cfg->wifi_rssi_exit_dbm > WFC_RSSI_MAX_DBM) {
        return -ERANGE;
    }
    if ((int)cfg->wifi_rssi_enter_dbm - (int)cfg->wifi_rssi_exit_dbm < WFC_RSSI_MIN_HYST_DB) {
        return -EINVAL; /* require strict hysteresis gap to prevent ping-pong */
    }
    if (cfg->cell_rsrp_poor_dbm < WFC_RSRP_MIN_DBM ||
        cfg->cell_rsrp_poor_dbm > WFC_RSRP_MAX_DBM ||
        cfg->cell_rsrp_good_dbm < WFC_RSRP_MIN_DBM ||
        cfg->cell_rsrp_good_dbm > WFC_RSRP_MAX_DBM ||
        cfg->cell_rsrp_good_dbm <= cfg->cell_rsrp_poor_dbm) {
        return -EINVAL;
    }
    if (cfg->ho_dwell_ms > 300000u) {
        return -ERANGE;
    }
    if (cfg->natt_keepalive_ms < 1000u || cfg->natt_keepalive_ms > 300000u) {
        return -ERANGE;
    }
    if (cfg->dpd_interval_ms < 1000u || cfg->dpd_interval_ms > 600000u) {
        return -ERANGE;
    }
    if (cfg->dpd_base_backoff_ms < 100u || cfg->dpd_max_backoff_ms < cfg->dpd_base_backoff_ms ||
        cfg->dpd_max_backoff_ms > 600000u) {
        return -ERANGE;
    }
    if (cfg->dpd_max_retries < 1u || cfg->dpd_max_retries > 10u) {
        return -ERANGE;
    }
    if (cfg->step_timeout_ms < 500u || cfg->step_timeout_ms > 120000u) {
        return -ERANGE;
    }
    if (!validate_plmn_digits(cfg->mcc, 3u, 3u, NULL) ||
        !validate_plmn_digits(cfg->mnc, 2u, 3u, NULL)) {
        return -EINVAL;
    }
    return 0;
}

int wfc_fsm_init(wfc_fsm_t *fsm, const wfc_config_t *cfg, uint64_t now_ms)
{
    if (!fsm || !cfg || bufs_overlap(fsm, sizeof(*fsm), cfg, sizeof(*cfg))) {
        return -EINVAL;
    }
    int rc = wfc_config_validate(cfg);
    if (rc != 0) {
        return rc;
    }
    memset(fsm, 0, sizeof(*fsm));
    if (pthread_mutex_init(&fsm->lock, NULL) != 0) {
        return -ENOMEM;
    }
    fsm->cfg = *cfg;
    fsm->st.state = WFC_STATE_IDLE;
    fsm->st.wifi_rssi_dbm = WFC_RSSI_MIN_DBM;
    fsm->st.cell_rsrp_dbm = WFC_RSRP_MIN_DBM;
    fsm->st.last_now_ms = now_ms;
    fsm->st.state_enter_ms = now_ms;
    fsm->initialized = true;
    return 0;
}

void wfc_fsm_destroy(wfc_fsm_t *fsm)
{
    if (!fsm || !fsm->initialized) {
        return;
    }
    (void)pthread_mutex_destroy(&fsm->lock);
    modem_secure_zero(fsm, sizeof(*fsm));
}

static void fsm_set_state(wfc_fsm_t *fsm, wfc_state_t ns, uint64_t now_ms)
{
    if (fsm->st.state != ns) {
        fsm->st.state = ns;
        fsm->st.state_enter_ms = now_ms;
        fsm->st.transitions++;
    }
}

static void fsm_clear_session(wfc_fsm_t *fsm)
{
    fsm->st.init_spi = 0u;
    fsm->st.resp_spi = 0u;
    fsm->st.natt_detected = false;
    fsm->st.xfrm_installed = false;
    fsm->st.pdn_id = 0u;
    fsm->st.dpd_retry_count = 0u;
    fsm->st.ike_msg_id = 0u;
    fsm->st.step_deadline_ms = 0u;
    fsm->st.next_keepalive_ms = 0u;
    fsm->st.next_dpd_ms = 0u;
    fsm->st.emergency_epdg = false;
    fsm->st.epdg_fqdn[0] = '\0';
    fsm->pending_l2w = false;
    fsm->teardown_to_cell_fallback = false;
    modem_secure_zero(&fsm->active_sa, sizeof(fsm->active_sa));
}

static bool cell_usable(const wfc_fsm_t *fsm)
{
    return fsm->st.cell_available && !fsm->st.airplane_mode;
}

static bool dwell_satisfied(const wfc_fsm_t *fsm, uint64_t now_ms)
{
    if (!fsm->has_ho_history || fsm->cfg.ho_dwell_ms == 0u) {
        return true;
    }
    if (now_ms < fsm->st.last_ho_ms) {
        return false;
    }
    return (now_ms - fsm->st.last_ho_ms) >= (uint64_t)fsm->cfg.ho_dwell_ms;
}

static bool should_enter_wifi_locked(wfc_fsm_t *fsm, bool *out_emergency_epdg)
{
    *out_emergency_epdg = false;
    if (!fsm->st.wifi_connected) {
        return false;
    }
    /* Emergency ePDG fallback when cellular is absent (strict '>' prevents -exit ping-pong) */
    if (fsm->st.emergency_active && fsm->cfg.emergency_allow_fallback && !cell_usable(fsm)) {
        if (fsm->st.wifi_rssi_dbm > fsm->cfg.wifi_rssi_exit_dbm) {
            *out_emergency_epdg = true;
            return true;
        }
        return false;
    }
    if (!fsm->cfg.wfc_enabled) {
        return false;
    }
    if (fsm->st.airplane_mode && !fsm->cfg.airplane_mode_allow_wfc) {
        return false;
    }
    /* RSSI hysteresis enter gate */
    if (fsm->st.wifi_rssi_dbm < fsm->cfg.wifi_rssi_enter_dbm) {
        if (fsm->st.wifi_rssi_dbm > fsm->cfg.wifi_rssi_exit_dbm) {
            fsm->st.ho_suppressed_hysteresis++;
        }
        return false;
    }
    if (fsm->cfg.mode == WFC_MODE_WIFI_ONLY || fsm->st.airplane_mode) {
        return true;
    }
    if (fsm->cfg.mode == WFC_MODE_WIFI_PREFERRED) {
        return true;
    }
    /* CELLULAR_PREFERRED: enter Wi-Fi only if cell is absent or poor */
    if (!cell_usable(fsm) || fsm->st.cell_rsrp_dbm <= fsm->cfg.cell_rsrp_poor_dbm) {
        return true;
    }
    return false;
}

static bool should_leave_wifi_for_cell_locked(wfc_fsm_t *fsm)
{
    if (!cell_usable(fsm) || fsm->cfg.mode == WFC_MODE_WIFI_ONLY) {
        return false;
    }
    if (!fsm->st.wifi_connected) {
        return true;
    }
    if (fsm->st.wifi_rssi_dbm <= fsm->cfg.wifi_rssi_exit_dbm) {
        return true;
    }
    if (fsm->cfg.mode == WFC_MODE_CELLULAR_PREFERRED &&
        !fsm->st.emergency_epdg &&
        fsm->st.cell_rsrp_dbm >= fsm->cfg.cell_rsrp_good_dbm) {
        return true;
    }
    if (fsm->st.wifi_rssi_dbm < fsm->cfg.wifi_rssi_enter_dbm) {
        /* Inside hysteresis deadband: suppress ping-pong exit */
        fsm->st.ho_suppressed_hysteresis++;
        return false;
    }
    return false;
}

static void start_dns_locked(wfc_fsm_t *fsm, uint64_t now_ms, bool emergency_epdg,
                             wfc_step_result_t *res)
{
    fsm->st.emergency_epdg = emergency_epdg;
    fsm->pending_l2w = (!emergency_epdg && fsm->st.ims_on_cell && cell_usable(fsm));
    (void)wfc_build_epdg_fqdn(fsm->cfg.mcc, fsm->cfg.mnc, emergency_epdg,
                              fsm->st.epdg_fqdn, sizeof(fsm->st.epdg_fqdn));
    fsm_set_state(fsm, WFC_STATE_DNS_EPDG, now_ms);
    fsm->st.step_deadline_ms = add_ms_sat(now_ms, fsm->cfg.step_timeout_ms);
    res->actions |= WFC_ACT_START_DNS;
    if (emergency_epdg) {
        fsm->st.emergency_fallbacks++;
    }
}

static void start_teardown_locked(wfc_fsm_t *fsm, uint64_t now_ms, uint16_t cause,
                                  bool cell_emg_fb, wfc_step_result_t *res)
{
    if (fsm->st.state == WFC_STATE_IDLE) {
        return;
    }
    if (fsm->st.state == WFC_STATE_TEARDOWN) {
        /* Idempotent: avoid duplicate IKE_DELETE and teardown deadline starvation */
        if (cell_emg_fb && !fsm->teardown_to_cell_fallback) {
            fsm->teardown_to_cell_fallback = true;
            res->actions |= WFC_ACT_EMERGENCY_CELL_FALLBACK;
            fsm->st.emergency_fallbacks++;
        }
        return;
    }
    if (fsm->st.xfrm_installed) {
        res->actions |= WFC_ACT_REMOVE_XFRM;
        fsm->st.xfrm_installed = false;
    }
    if (fsm->st.init_spi != 0u && fsm->st.resp_spi != 0u) {
        res->actions |= WFC_ACT_SEND_IKE_DELETE;
    }
    if (cell_emg_fb) {
        fsm->teardown_to_cell_fallback = true;
        res->actions |= WFC_ACT_EMERGENCY_CELL_FALLBACK;
        fsm->st.emergency_fallbacks++;
    }
    fsm_set_state(fsm, WFC_STATE_TEARDOWN, now_ms);
    fsm->st.step_deadline_ms = add_ms_sat(now_ms, fsm->cfg.step_timeout_ms);
    fsm->st.next_keepalive_ms = 0u;
    fsm->st.next_dpd_ms = 0u;
    res->last_cause = cause;
}

static void arm_registered_timers(wfc_fsm_t *fsm, uint64_t now_ms)
{
    fsm->st.step_deadline_ms = 0u;
    fsm->st.dpd_retry_count = 0u;
    fsm->st.next_keepalive_ms = fsm->st.natt_detected
        ? add_ms_sat(now_ms, fsm->cfg.natt_keepalive_ms) : 0u;
    fsm->st.next_dpd_ms = add_ms_sat(now_ms, fsm->cfg.dpd_interval_ms);
}

static void start_dpd_locked(wfc_fsm_t *fsm, uint64_t now_ms, wfc_step_result_t *res)
{
    /* RFC 7296 Sec. 2.2: forbid IKEv2 Message ID 32-bit wraparound; force HO/teardown */
    if (fsm->st.ike_msg_id == UINT32_MAX) {
        fsm->st.dpd_failed++;
        bool emg_fb = fsm->st.emergency_active && cell_usable(fsm);
        if (cell_usable(fsm) && fsm->cfg.mode != WFC_MODE_WIFI_ONLY) {
            fsm_set_state(fsm, WFC_STATE_HO_WIFI_TO_LTE, now_ms);
            fsm->st.step_deadline_ms = add_ms_sat(now_ms, fsm->cfg.step_timeout_ms);
            fsm->st.next_keepalive_ms = 0u;
            fsm->st.next_dpd_ms = 0u;
            res->actions |= WFC_ACT_SEND_MIPC_HO_W2L;
            if (emg_fb) {
                res->actions |= WFC_ACT_EMERGENCY_CELL_FALLBACK;
                fsm->st.emergency_fallbacks++;
            }
        } else {
            start_teardown_locked(fsm, now_ms, 12u, emg_fb, res);
        }
        return;
    }
    uint32_t backoff = wfc_calc_dpd_backoff_ms(fsm->cfg.dpd_base_backoff_ms,
                                               fsm->cfg.dpd_max_backoff_ms,
                                               fsm->st.dpd_retry_count);
    fsm_set_state(fsm, WFC_STATE_DPD_RECOVERY, now_ms);
    fsm->st.dpd_retry_count++;
    fsm->st.dpd_sent++;
    fsm->st.ike_msg_id++;
    fsm->st.step_deadline_ms = add_ms_sat(now_ms, backoff);
    fsm->st.next_keepalive_ms = 0u;
    fsm->st.next_dpd_ms = 0u;
    res->actions |= WFC_ACT_SEND_DPD_REQ;
    res->next_backoff_ms = backoff;
}

static void evaluate_policy_locked(wfc_fsm_t *fsm, uint64_t now_ms, wfc_step_result_t *res)
{
    if (fsm->st.state == WFC_STATE_IDLE) {
        bool emg_epdg = false;
        if (should_enter_wifi_locked(fsm, &emg_epdg)) {
            if (!emg_epdg && !dwell_satisfied(fsm, now_ms)) {
                fsm->st.ho_suppressed_dwell++;
                return;
            }
            start_dns_locked(fsm, now_ms, emg_epdg, res);
        }
        return;
    }

    if (fsm->st.state == WFC_STATE_REGISTERED) {
        if (!fsm->cfg.wfc_enabled && !fsm->st.emergency_epdg) {
            if (cell_usable(fsm) && fsm->cfg.mode != WFC_MODE_WIFI_ONLY) {
                fsm_set_state(fsm, WFC_STATE_HO_WIFI_TO_LTE, now_ms);
                fsm->st.step_deadline_ms = add_ms_sat(now_ms, fsm->cfg.step_timeout_ms);
                fsm->st.next_keepalive_ms = 0u;
                fsm->st.next_dpd_ms = 0u;
                res->actions |= WFC_ACT_SEND_MIPC_HO_W2L;
            } else {
                start_teardown_locked(fsm, now_ms, 1u, false, res);
            }
            return;
        }
        if (fsm->st.airplane_mode && !fsm->cfg.airplane_mode_allow_wfc &&
            !fsm->st.emergency_epdg) {
            start_teardown_locked(fsm, now_ms, 2u, false, res);
            return;
        }
        if (!fsm->st.wifi_connected) {
            bool emg_fb = fsm->st.emergency_active && cell_usable(fsm);
            if (cell_usable(fsm) && fsm->cfg.mode != WFC_MODE_WIFI_ONLY) {
                fsm_set_state(fsm, WFC_STATE_HO_WIFI_TO_LTE, now_ms);
                fsm->st.step_deadline_ms = add_ms_sat(now_ms, fsm->cfg.step_timeout_ms);
                fsm->st.next_keepalive_ms = 0u;
                fsm->st.next_dpd_ms = 0u;
                res->actions |= WFC_ACT_SEND_MIPC_HO_W2L;
                if (emg_fb) {
                    res->actions |= WFC_ACT_EMERGENCY_CELL_FALLBACK;
                    fsm->st.emergency_fallbacks++;
                }
            } else {
                start_teardown_locked(fsm, now_ms, 3u, emg_fb, res);
            }
            return;
        }
        if (should_leave_wifi_for_cell_locked(fsm)) {
            if (!dwell_satisfied(fsm, now_ms)) {
                fsm->st.ho_suppressed_dwell++;
                return;
            }
            fsm_set_state(fsm, WFC_STATE_HO_WIFI_TO_LTE, now_ms);
            fsm->st.step_deadline_ms = add_ms_sat(now_ms, fsm->cfg.step_timeout_ms);
            fsm->st.next_keepalive_ms = 0u;
            fsm->st.next_dpd_ms = 0u;
            res->actions |= WFC_ACT_SEND_MIPC_HO_W2L;
            return;
        }
        /* Wi-Fi only / airplane mode: tear down if RSSI drops below exit threshold */
        if (fsm->st.wifi_rssi_dbm <= fsm->cfg.wifi_rssi_exit_dbm) {
            start_teardown_locked(fsm, now_ms, 4u, false, res);
        }
        return;
    }

    /* Wi-Fi drop during DPD recovery immediately hands over to LTE or tears down */
    if (fsm->st.state == WFC_STATE_DPD_RECOVERY && !fsm->st.wifi_connected) {
        bool emg_fb = fsm->st.emergency_active && cell_usable(fsm);
        if (cell_usable(fsm) && fsm->cfg.mode != WFC_MODE_WIFI_ONLY) {
            fsm_set_state(fsm, WFC_STATE_HO_WIFI_TO_LTE, now_ms);
            fsm->st.step_deadline_ms = add_ms_sat(now_ms, fsm->cfg.step_timeout_ms);
            fsm->st.next_keepalive_ms = 0u;
            fsm->st.next_dpd_ms = 0u;
            res->actions |= WFC_ACT_SEND_MIPC_HO_W2L;
            if (emg_fb) {
                res->actions |= WFC_ACT_EMERGENCY_CELL_FALLBACK;
                fsm->st.emergency_fallbacks++;
            }
        } else {
            start_teardown_locked(fsm, now_ms, 6u, emg_fb, res);
        }
        return;
    }

    /* While mid-registration (DNS/IKE/ATTACH), tear down immediately if Wi-Fi drops */
    if ((fsm->st.state == WFC_STATE_DNS_EPDG ||
         fsm->st.state == WFC_STATE_IKE_SA_INIT ||
         fsm->st.state == WFC_STATE_IKE_AUTH ||
         fsm->st.state == WFC_STATE_HO_WIFI_ATTACH ||
         fsm->st.state == WFC_STATE_HO_LTE_TO_WIFI) &&
        !fsm->st.wifi_connected) {
        bool emg_fb = fsm->st.emergency_active && cell_usable(fsm);
        start_teardown_locked(fsm, now_ms, 5u, emg_fb, res);
    }
}

int wfc_fsm_step(wfc_fsm_t *fsm, const wfc_event_t *ev, wfc_step_result_t *out_res)
{
    wfc_step_result_t res;
    int rc = 0;

    if (!fsm || !fsm->initialized || !ev) {
        return -EINVAL;
    }
    if (out_res && bufs_overlap(fsm, sizeof(*fsm), out_res, sizeof(*out_res))) {
        return -EINVAL;
    }
    memset(&res, 0, sizeof(res));

    pthread_mutex_lock(&fsm->lock);
    if (ev->now_ms < fsm->st.last_now_ms) {
        pthread_mutex_unlock(&fsm->lock);
        return -EINVAL; /* monotonic timestamp must not move backwards */
    }
    res.prev_state = fsm->st.state;

    switch (ev->type) {
    case WFC_EV_WIFI_UPDATE:
        if (ev->flag && (ev->signal_dbm < WFC_RSSI_MIN_DBM || ev->signal_dbm > WFC_RSSI_MAX_DBM)) {
            rc = -ERANGE;
            break;
        }
        fsm->st.wifi_connected = ev->flag;
        fsm->st.wifi_rssi_dbm = ev->flag ? ev->signal_dbm : (int16_t)WFC_RSSI_MIN_DBM;
        evaluate_policy_locked(fsm, ev->now_ms, &res);
        break;

    case WFC_EV_CELL_UPDATE:
        if (ev->flag && (ev->signal_dbm < WFC_RSRP_MIN_DBM || ev->signal_dbm > WFC_RSRP_MAX_DBM ||
                         (uint32_t)ev->cell_rat > (uint32_t)WFC_RAT_IWLAN)) {
            rc = -ERANGE;
            break;
        }
        fsm->st.cell_available = ev->flag;
        fsm->st.cell_rsrp_dbm = ev->flag ? ev->signal_dbm : (int16_t)WFC_RSRP_MIN_DBM;
        fsm->st.ims_on_cell = ev->flag && ev->ims_on_cell;
        fsm->st.cell_rat = ev->flag ? ev->cell_rat : WFC_RAT_NONE;
        evaluate_policy_locked(fsm, ev->now_ms, &res);
        break;

    case WFC_EV_AIRPLANE_MODE:
        fsm->st.airplane_mode = ev->flag;
        if (ev->flag) {
            fsm->st.ims_on_cell = false;
        }
        evaluate_policy_locked(fsm, ev->now_ms, &res);
        break;

    case WFC_EV_SET_ENABLED:
        fsm->cfg.wfc_enabled = ev->flag;
        evaluate_policy_locked(fsm, ev->now_ms, &res);
        break;

    case WFC_EV_EMERGENCY_START:
        fsm->st.emergency_active = true;
        if (fsm->st.state == WFC_STATE_IDLE) {
            evaluate_policy_locked(fsm, ev->now_ms, &res);
        } else if (fsm->st.state == WFC_STATE_REGISTERED && !fsm->st.wifi_connected &&
                   cell_usable(fsm)) {
            res.actions |= WFC_ACT_EMERGENCY_CELL_FALLBACK;
            fsm->st.emergency_fallbacks++;
        }
        break;

    case WFC_EV_EMERGENCY_END:
        fsm->st.emergency_active = false;
        if (fsm->st.emergency_epdg) {
            if (fsm->st.state == WFC_STATE_IDLE) {
                fsm->st.emergency_epdg = false;
            } else if (fsm->st.state != WFC_STATE_TEARDOWN) {
                /* 3GPP TS 24.302: never repurpose sos.epdg.epc tunnel for normal IMS */
                start_teardown_locked(fsm, ev->now_ms, 0u, false, &res);
            }
        }
        break;

    case WFC_EV_DNS_OK:
        if (fsm->st.state != WFC_STATE_DNS_EPDG) {
            rc = -EPROTO;
            break;
        }
        fsm_set_state(fsm, WFC_STATE_IKE_SA_INIT, ev->now_ms);
        fsm->st.ike_msg_id = 0u;
        fsm->st.step_deadline_ms = add_ms_sat(ev->now_ms, fsm->cfg.step_timeout_ms);
        res.actions |= WFC_ACT_SEND_IKE_INIT;
        break;

    case WFC_EV_DNS_FAIL:
        if (fsm->st.state != WFC_STATE_DNS_EPDG) {
            rc = -EPROTO;
            break;
        }
        res.last_cause = ev->cause;
        if (fsm->st.emergency_active && cell_usable(fsm)) {
            res.actions |= WFC_ACT_EMERGENCY_CELL_FALLBACK;
            fsm->st.emergency_fallbacks++;
        }
        fsm_clear_session(fsm);
        fsm_set_state(fsm, WFC_STATE_IDLE, ev->now_ms);
        break;

    case WFC_EV_IKE_INIT_OK:
        if (fsm->st.state != WFC_STATE_IKE_SA_INIT) {
            rc = -EPROTO;
            break;
        }
        if (ev->init_spi == 0u || ev->resp_spi == 0u) {
            rc = -EINVAL;
            break;
        }
        fsm->st.init_spi = ev->init_spi;
        fsm->st.resp_spi = ev->resp_spi;
        fsm->st.natt_detected = ev->flag;
        fsm->st.ike_msg_id = 1u;
        fsm_set_state(fsm, WFC_STATE_IKE_AUTH, ev->now_ms);
        fsm->st.step_deadline_ms = add_ms_sat(ev->now_ms, fsm->cfg.step_timeout_ms);
        res.actions |= WFC_ACT_SEND_IKE_AUTH;
        break;

    case WFC_EV_IKE_INIT_FAIL:
        if (fsm->st.state != WFC_STATE_IKE_SA_INIT) {
            rc = -EPROTO;
            break;
        }
        res.last_cause = ev->cause;
        if (fsm->st.emergency_active && cell_usable(fsm)) {
            res.actions |= WFC_ACT_EMERGENCY_CELL_FALLBACK;
            fsm->st.emergency_fallbacks++;
        }
        fsm_clear_session(fsm);
        fsm_set_state(fsm, WFC_STATE_IDLE, ev->now_ms);
        break;

    case WFC_EV_IKE_AUTH_OK:
        if (fsm->st.state != WFC_STATE_IKE_AUTH) {
            rc = -EPROTO;
            break;
        }
        if (ev->xfrm_sa) {
            int vrc = wfc_xfrm_sa_validate(ev->xfrm_sa);
            if (vrc != 0) {
                rc = vrc;
                break;
            }
            fsm->active_sa = *ev->xfrm_sa;
            fsm->st.natt_detected = ev->xfrm_sa->natt_enabled;
        }
        fsm->st.xfrm_installed = true;
        res.actions |= WFC_ACT_INSTALL_XFRM;
        if (fsm->pending_l2w) {
            fsm_set_state(fsm, WFC_STATE_HO_LTE_TO_WIFI, ev->now_ms);
            res.actions |= WFC_ACT_SEND_MIPC_HO_L2W;
        } else {
            fsm_set_state(fsm, WFC_STATE_HO_WIFI_ATTACH, ev->now_ms);
            res.actions |= WFC_ACT_SEND_MIPC_ATTACH;
        }
        fsm->st.step_deadline_ms = add_ms_sat(ev->now_ms, fsm->cfg.step_timeout_ms);
        break;

    case WFC_EV_IKE_AUTH_FAIL:
        if (fsm->st.state != WFC_STATE_IKE_AUTH) {
            rc = -EPROTO;
            break;
        }
        start_teardown_locked(fsm, ev->now_ms, ev->cause,
                              fsm->st.emergency_active && cell_usable(fsm), &res);
        break;

    case WFC_EV_WIFI_ATTACH_OK:
        if (fsm->st.state != WFC_STATE_HO_WIFI_ATTACH) {
            rc = -EPROTO;
            break;
        }
        fsm->st.pdn_id = ev->pdn_id;
        fsm->st.ims_on_cell = false;
        fsm_set_state(fsm, WFC_STATE_REGISTERED, ev->now_ms);
        arm_registered_timers(fsm, ev->now_ms);
        res.actions |= WFC_ACT_SEND_MIPC_REG_NTF;
        break;

    case WFC_EV_WIFI_ATTACH_FAIL:
        if (fsm->st.state != WFC_STATE_HO_WIFI_ATTACH) {
            rc = -EPROTO;
            break;
        }
        start_teardown_locked(fsm, ev->now_ms, ev->cause,
                              fsm->st.emergency_active && cell_usable(fsm), &res);
        break;

    case WFC_EV_HO_COMPLETE:
        if (fsm->st.state == WFC_STATE_HO_LTE_TO_WIFI) {
            fsm->st.pdn_id = ev->pdn_id;
            fsm->st.ims_on_cell = false;
            fsm->pending_l2w = false;
            fsm->st.ho_l2w_count++;
            fsm->st.last_ho_ms = ev->now_ms;
            fsm->has_ho_history = true;
            fsm_set_state(fsm, WFC_STATE_REGISTERED, ev->now_ms);
            arm_registered_timers(fsm, ev->now_ms);
            res.actions |= WFC_ACT_SEND_MIPC_REG_NTF;
        } else if (fsm->st.state == WFC_STATE_HO_WIFI_TO_LTE) {
            fsm->st.ho_w2l_count++;
            fsm->st.last_ho_ms = ev->now_ms;
            fsm->has_ho_history = true;
            fsm->st.ims_on_cell = cell_usable(fsm);
            start_teardown_locked(fsm, ev->now_ms, 0u, false, &res);
        } else {
            rc = -EPROTO;
        }
        break;

    case WFC_EV_HO_FAIL:
        if (fsm->st.state == WFC_STATE_HO_LTE_TO_WIFI ||
            fsm->st.state == WFC_STATE_HO_WIFI_TO_LTE) {
            start_teardown_locked(fsm, ev->now_ms, ev->cause,
                                  fsm->st.emergency_active && cell_usable(fsm), &res);
        } else {
            rc = -EPROTO;
        }
        break;

    case WFC_EV_DPD_TRIGGER:
        if (fsm->st.state != WFC_STATE_REGISTERED) {
            rc = -EPROTO;
            break;
        }
        fsm->st.dpd_retry_count = 0u;
        start_dpd_locked(fsm, ev->now_ms, &res);
        break;

    case WFC_EV_DPD_RSP:
        if (fsm->st.state != WFC_STATE_DPD_RECOVERY) {
            rc = -EPROTO;
            break;
        }
        fsm->st.dpd_recovered++;
        fsm_set_state(fsm, WFC_STATE_REGISTERED, ev->now_ms);
        arm_registered_timers(fsm, ev->now_ms);
        res.actions |= WFC_ACT_SEND_MIPC_REG_NTF;
        break;

    case WFC_EV_TEARDOWN_REQ:
        if (fsm->st.state == WFC_STATE_IDLE) {
            break;
        }
        start_teardown_locked(fsm, ev->now_ms, ev->cause, false, &res);
        break;

    case WFC_EV_TEARDOWN_DONE:
        if (fsm->st.state != WFC_STATE_TEARDOWN) {
            rc = -EPROTO;
            break;
        }
        fsm_clear_session(fsm);
        fsm_set_state(fsm, WFC_STATE_IDLE, ev->now_ms);
        res.actions |= WFC_ACT_SEND_MIPC_REG_NTF;
        break;

    case WFC_EV_TICK:
        if (fsm->st.state == WFC_STATE_REGISTERED) {
            if (fsm->st.natt_detected && fsm->st.next_keepalive_ms != 0u &&
                ev->now_ms >= fsm->st.next_keepalive_ms) {
                fsm->st.keepalive_seq++;
                fsm->st.natt_keepalives_sent++;
                fsm->st.next_keepalive_ms = add_ms_sat(ev->now_ms, fsm->cfg.natt_keepalive_ms);
                res.actions |= WFC_ACT_SEND_NATT_KEEPALIVE;
            }
            if (fsm->st.next_dpd_ms != 0u && ev->now_ms >= fsm->st.next_dpd_ms) {
                fsm->st.dpd_retry_count = 0u;
                start_dpd_locked(fsm, ev->now_ms, &res);
            }
        } else if (fsm->st.state == WFC_STATE_DPD_RECOVERY) {
            if (fsm->st.step_deadline_ms != 0u && ev->now_ms >= fsm->st.step_deadline_ms) {
                if (fsm->st.dpd_retry_count < fsm->cfg.dpd_max_retries) {
                    start_dpd_locked(fsm, ev->now_ms, &res);
                } else {
                    fsm->st.dpd_failed++;
                    bool emg_fb = fsm->st.emergency_active && cell_usable(fsm);
                    if (cell_usable(fsm) && fsm->cfg.mode != WFC_MODE_WIFI_ONLY) {
                        fsm_set_state(fsm, WFC_STATE_HO_WIFI_TO_LTE, ev->now_ms);
                        fsm->st.step_deadline_ms = add_ms_sat(ev->now_ms, fsm->cfg.step_timeout_ms);
                        res.actions |= WFC_ACT_SEND_MIPC_HO_W2L;
                        if (emg_fb) {
                            res.actions |= WFC_ACT_EMERGENCY_CELL_FALLBACK;
                            fsm->st.emergency_fallbacks++;
                        }
                    } else {
                        start_teardown_locked(fsm, ev->now_ms, 10u, emg_fb, &res);
                    }
                }
            }
        } else if (fsm->st.state == WFC_STATE_TEARDOWN) {
            if (fsm->st.step_deadline_ms != 0u && ev->now_ms >= fsm->st.step_deadline_ms) {
                fsm_clear_session(fsm);
                fsm_set_state(fsm, WFC_STATE_IDLE, ev->now_ms);
                res.actions |= WFC_ACT_SEND_MIPC_REG_NTF;
            }
        } else if (fsm->st.state != WFC_STATE_IDLE &&
                   fsm->st.step_deadline_ms != 0u && ev->now_ms >= fsm->st.step_deadline_ms) {
            bool emg_fb = fsm->st.emergency_active && cell_usable(fsm);
            if (fsm->st.state == WFC_STATE_DNS_EPDG || fsm->st.state == WFC_STATE_IKE_SA_INIT) {
                if (emg_fb) {
                    res.actions |= WFC_ACT_EMERGENCY_CELL_FALLBACK;
                    fsm->st.emergency_fallbacks++;
                }
                fsm_clear_session(fsm);
                fsm_set_state(fsm, WFC_STATE_IDLE, ev->now_ms);
                res.last_cause = 11u;
            } else {
                start_teardown_locked(fsm, ev->now_ms, 11u, emg_fb, &res);
            }
        }
        break;

    default:
        rc = -EINVAL;
        break;
    }

    if (rc == 0) {
        fsm->st.last_now_ms = ev->now_ms;
    }
    res.new_state = fsm->st.state;
    res.emergency_epdg = fsm->st.emergency_epdg;
    (void)modem_copy_str(res.epdg_fqdn, sizeof(res.epdg_fqdn), fsm->st.epdg_fqdn);
    pthread_mutex_unlock(&fsm->lock);

    if (out_res) {
        *out_res = res;
    }
    return rc;
}

int wfc_fsm_snapshot(wfc_fsm_t *fsm, wfc_snapshot_t *out_snap)
{
    if (!fsm || !fsm->initialized || !out_snap) {
        return -EINVAL;
    }
    if (bufs_overlap(fsm, sizeof(*fsm), out_snap, sizeof(*out_snap))) {
        return -EINVAL;
    }
    pthread_mutex_lock(&fsm->lock);
    *out_snap = fsm->st;
    pthread_mutex_unlock(&fsm->lock);
    return 0;
}

bool wfc_fsm_next_deadline_ms(wfc_fsm_t *fsm, uint64_t *out_deadline_ms)
{
    bool found = false;
    uint64_t earliest = UINT64_MAX;
    if (!fsm || !fsm->initialized || !out_deadline_ms ||
        bufs_overlap(fsm, sizeof(*fsm), out_deadline_ms, sizeof(*out_deadline_ms))) {
        return false;
    }
    pthread_mutex_lock(&fsm->lock);
    if (fsm->st.step_deadline_ms != 0u) {
        earliest = fsm->st.step_deadline_ms;
        found = true;
    }
    if (fsm->st.next_keepalive_ms != 0u && (!found || fsm->st.next_keepalive_ms < earliest)) {
        earliest = fsm->st.next_keepalive_ms;
        found = true;
    }
    if (fsm->st.next_dpd_ms != 0u && (!found || fsm->st.next_dpd_ms < earliest)) {
        earliest = fsm->st.next_dpd_ms;
        found = true;
    }
    pthread_mutex_unlock(&fsm->lock);
    if (found) {
        *out_deadline_ms = earliest;
    }
    return found;
}

/* =========================================================================
 * MTK T800 MIPC WFC_* 16B Header + 8B-Aligned TLV Bridge
 * ========================================================================= */

static int add_u64_tlv(mipc_builder_t *b, uint16_t key, uint64_t v)
{
    uint8_t tmp[8];
    put_le64(tmp, v);
    return mipc_builder_add_tlv(b, key, tmp, 8u);
}

static bool state_valid(uint32_t s)
{
    return s <= (uint32_t)WFC_STATE_TEARDOWN;
}

static bool rat_valid(uint32_t r)
{
    return r <= (uint32_t)WFC_RAT_IWLAN;
}

static bool mipc_wfc_hdr_and_tlvs_sane(const mipc_decoded_msg_t *dm)
{
    if (dm->hdr.sim_ps_id >= MIPC_MAX_SIM_SLOTS) {
        return false;
    }
    bool is_ind = mipc_msg_is_unsolicited(dm->hdr.msg_id);
    if (is_ind && dm->hdr.txid != MIPC_TXID_UNSOL) {
        return false;
    }
    if (!is_ind && dm->hdr.txid == MIPC_TXID_UNSOL) {
        return false;
    }
    for (size_t i = 0u; i < dm->tlv_count; i++) {
        for (size_t j = i + 1u; j < dm->tlv_count; j++) {
            if (dm->tlvs[i].key == dm->tlvs[j].key) {
                return false; /* reject duplicate TLV keys */
            }
        }
    }
    return true;
}

static bool cstr_tlv_printable_ascii(const uint8_t *val, size_t n_with_nul)
{
    for (size_t i = 0u; i + 1u < n_with_nul; i++) {
        if (val[i] <= 0x20u || val[i] >= 0x7Fu) {
            return false;
        }
    }
    return true;
}

int wfc_mipc_encode_reg_notify(uint8_t sim_ps_id, uint16_t txid, bool as_ind,
                               const wfc_mipc_reg_msg_t *msg,
                               uint8_t *out_buf, size_t out_cap, size_t *out_len)
{
    mipc_builder_t b;
    int rc;
    if (!msg || !out_buf || sim_ps_id >= MIPC_MAX_SIM_SLOTS ||
        (!as_ind && txid == MIPC_TXID_UNSOL) ||
        !state_valid((uint32_t)msg->state) || !rat_valid((uint32_t)msg->rat)) {
        return -EINVAL;
    }
    if (bufs_overlap(msg, sizeof(*msg), out_buf, out_cap)) {
        return -EINVAL;
    }
    size_t flen = strnlen(msg->epdg_fqdn, WFC_MAX_FQDN_LEN);
    if (flen >= WFC_MAX_FQDN_LEN ||
        (flen > 0u && !cstr_tlv_printable_ascii((const uint8_t *)msg->epdg_fqdn, flen + 1u))) {
        return -EINVAL;
    }
    uint16_t mid = as_ind ? (uint16_t)MIPC_WFC_REG_STATE_IND : (uint16_t)MIPC_WFC_REG_NOTIFY_REQ;
    rc = mipc_builder_init(&b, out_buf, out_cap, sim_ps_id, mid, txid);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u8(&b, WFC_TLV_STATE, (uint8_t)msg->state);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u8(&b, WFC_TLV_FLAG, msg->registered ? 1u : 0u);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u8(&b, WFC_TLV_RAT, (uint8_t)msg->rat);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u8(&b, WFC_TLV_NATT, msg->natt_enabled ? 1u : 0u);
    if (rc != 0) return rc;
    rc = add_u64_tlv(&b, WFC_TLV_INIT_SPI, msg->init_spi);
    if (rc != 0) return rc;
    rc = add_u64_tlv(&b, WFC_TLV_RESP_SPI, msg->resp_spi);
    if (rc != 0) return rc;
    if (flen > 0u) {
        rc = mipc_builder_add_cstr(&b, WFC_TLV_FQDN, msg->epdg_fqdn);
        if (rc != 0) return rc;
    }
    return mipc_builder_finish(&b, out_len);
}

int wfc_mipc_decode_reg_notify(const uint8_t *buf, size_t len,
                               wfc_mipc_reg_msg_t *out_msg, mipc_wire_hdr_t *out_hdr)
{
    mipc_decoded_msg_t dm;
    if (!buf || !out_msg) {
        return -EINVAL;
    }
    if (bufs_overlap(buf, len, out_msg, sizeof(*out_msg)) ||
        (out_hdr && (bufs_overlap(buf, len, out_hdr, sizeof(*out_hdr)) ||
                     bufs_overlap(out_msg, sizeof(*out_msg), out_hdr, sizeof(*out_hdr))))) {
        return -EINVAL;
    }
    int rc = mipc_decode_frame(buf, len, &dm);
    if (rc != 0) {
        return rc;
    }
    if ((dm.hdr.msg_id != MIPC_WFC_REG_NOTIFY_REQ && dm.hdr.msg_id != MIPC_WFC_REG_STATE_IND) ||
        !mipc_wfc_hdr_and_tlvs_sane(&dm)) {
        return -EBADMSG;
    }
    const mipc_tlv_view_t *t_st   = mipc_find_tlv(&dm, WFC_TLV_STATE);
    const mipc_tlv_view_t *t_reg  = mipc_find_tlv(&dm, WFC_TLV_FLAG);
    const mipc_tlv_view_t *t_rat  = mipc_find_tlv(&dm, WFC_TLV_RAT);
    const mipc_tlv_view_t *t_natt = mipc_find_tlv(&dm, WFC_TLV_NATT);
    const mipc_tlv_view_t *t_ispi = mipc_find_tlv(&dm, WFC_TLV_INIT_SPI);
    const mipc_tlv_view_t *t_rspi = mipc_find_tlv(&dm, WFC_TLV_RESP_SPI);
    const mipc_tlv_view_t *t_fqdn = mipc_find_tlv(&dm, WFC_TLV_FQDN);
    if (!t_st || t_st->wire_len != 1u || !t_reg || t_reg->wire_len != 1u ||
        !t_rat || t_rat->wire_len != 1u || !t_natt || t_natt->wire_len != 1u ||
        !t_ispi || t_ispi->wire_len != 8u || !t_rspi || t_rspi->wire_len != 8u) {
        return -EBADMSG;
    }
    if (!state_valid(t_st->val[0]) || !rat_valid(t_rat->val[0]) ||
        t_reg->val[0] > 1u || t_natt->val[0] > 1u) {
        return -EBADMSG;
    }
    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->state        = (wfc_state_t)t_st->val[0];
    out_msg->registered   = (t_reg->val[0] != 0u);
    out_msg->rat          = (wfc_rat_t)t_rat->val[0];
    out_msg->natt_enabled = (t_natt->val[0] != 0u);
    out_msg->init_spi     = get_le64(t_ispi->val);
    out_msg->resp_spi     = get_le64(t_rspi->val);
    if (t_fqdn) {
        if (t_fqdn->wire_len == 0u || t_fqdn->wire_len > WFC_MAX_FQDN_LEN ||
            t_fqdn->val[t_fqdn->wire_len - 1u] != '\0' ||
            memchr(t_fqdn->val, '\0', (size_t)(t_fqdn->wire_len - 1u)) != NULL ||
            !cstr_tlv_printable_ascii(t_fqdn->val, t_fqdn->wire_len)) {
            memset(out_msg, 0, sizeof(*out_msg));
            return -EBADMSG;
        }
        memcpy(out_msg->epdg_fqdn, t_fqdn->val, t_fqdn->wire_len);
    }
    if (out_hdr) {
        *out_hdr = dm.hdr;
    }
    return 0;
}

int wfc_mipc_encode_handover(uint8_t sim_ps_id, uint16_t txid, bool as_ind,
                             const wfc_mipc_ho_msg_t *msg,
                             uint8_t *out_buf, size_t out_cap, size_t *out_len)
{
    mipc_builder_t b;
    int rc;
    if (!msg || !out_buf || sim_ps_id >= MIPC_MAX_SIM_SLOTS ||
        (!as_ind && txid == MIPC_TXID_UNSOL) ||
        (msg->direction != WFC_HO_DIR_LTE_TO_WIFI && msg->direction != WFC_HO_DIR_WIFI_TO_LTE)) {
        return -EINVAL;
    }
    if (bufs_overlap(msg, sizeof(*msg), out_buf, out_cap)) {
        return -EINVAL;
    }
    uint16_t mid = as_ind ? (uint16_t)MIPC_WFC_HANDOVER_IND : (uint16_t)MIPC_WFC_HANDOVER_REQ;
    rc = mipc_builder_init(&b, out_buf, out_cap, sim_ps_id, mid, txid);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u8(&b, WFC_TLV_HO_DIR, (uint8_t)msg->direction);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u8(&b, WFC_TLV_PDN_ID, msg->pdn_id);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u16(&b, WFC_TLV_CAUSE, msg->cause);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u16(&b, WFC_TLV_RSSI_DBM, (uint16_t)msg->rssi_dbm);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u16(&b, WFC_TLV_RSRP_DBM, (uint16_t)msg->rsrp_dbm);
    if (rc != 0) return rc;
    return mipc_builder_finish(&b, out_len);
}

int wfc_mipc_decode_handover(const uint8_t *buf, size_t len,
                             wfc_mipc_ho_msg_t *out_msg, mipc_wire_hdr_t *out_hdr)
{
    mipc_decoded_msg_t dm;
    if (!buf || !out_msg) {
        return -EINVAL;
    }
    if (bufs_overlap(buf, len, out_msg, sizeof(*out_msg)) ||
        (out_hdr && (bufs_overlap(buf, len, out_hdr, sizeof(*out_hdr)) ||
                     bufs_overlap(out_msg, sizeof(*out_msg), out_hdr, sizeof(*out_hdr))))) {
        return -EINVAL;
    }
    int rc = mipc_decode_frame(buf, len, &dm);
    if (rc != 0) {
        return rc;
    }
    if ((dm.hdr.msg_id != MIPC_WFC_HANDOVER_REQ && dm.hdr.msg_id != MIPC_WFC_HANDOVER_IND) ||
        !mipc_wfc_hdr_and_tlvs_sane(&dm)) {
        return -EBADMSG;
    }
    const mipc_tlv_view_t *t_dir   = mipc_find_tlv(&dm, WFC_TLV_HO_DIR);
    const mipc_tlv_view_t *t_pdn   = mipc_find_tlv(&dm, WFC_TLV_PDN_ID);
    const mipc_tlv_view_t *t_cause = mipc_find_tlv(&dm, WFC_TLV_CAUSE);
    const mipc_tlv_view_t *t_rssi  = mipc_find_tlv(&dm, WFC_TLV_RSSI_DBM);
    const mipc_tlv_view_t *t_rsrp  = mipc_find_tlv(&dm, WFC_TLV_RSRP_DBM);
    if (!t_dir || t_dir->wire_len != 1u || !t_pdn || t_pdn->wire_len != 1u ||
        !t_cause || t_cause->wire_len != 2u || !t_rssi || t_rssi->wire_len != 2u ||
        !t_rsrp || t_rsrp->wire_len != 2u) {
        return -EBADMSG;
    }
    if (t_dir->val[0] != WFC_HO_DIR_LTE_TO_WIFI && t_dir->val[0] != WFC_HO_DIR_WIFI_TO_LTE) {
        return -EBADMSG;
    }
    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->direction = (wfc_ho_dir_t)t_dir->val[0];
    out_msg->pdn_id    = t_pdn->val[0];
    out_msg->cause     = modem_get_le16(t_cause->val);
    out_msg->rssi_dbm  = (int16_t)modem_get_le16(t_rssi->val);
    out_msg->rsrp_dbm  = (int16_t)modem_get_le16(t_rsrp->val);
    if (out_hdr) {
        *out_hdr = dm.hdr;
    }
    return 0;
}

int wfc_mipc_encode_pdn_state(uint8_t sim_ps_id, uint16_t txid, bool as_ind,
                              const wfc_mipc_pdn_msg_t *msg,
                              uint8_t *out_buf, size_t out_cap, size_t *out_len)
{
    mipc_builder_t b;
    int rc;
    if (!msg || !out_buf || sim_ps_id >= MIPC_MAX_SIM_SLOTS ||
        (!as_ind && txid == MIPC_TXID_UNSOL)) {
        return -EINVAL;
    }
    if (bufs_overlap(msg, sizeof(*msg), out_buf, out_cap)) {
        return -EINVAL;
    }
    if (msg->family != WFC_AF_NONE && msg->family != WFC_AF_IPV4 && msg->family != WFC_AF_IPV6) {
        return -EINVAL;
    }
    size_t ip_len = 0u;
    if (msg->active) {
        ip_len = (msg->family == WFC_AF_IPV4) ? 4u :
                 (msg->family == WFC_AF_IPV6) ? 16u : 0u;
        if (ip_len == 0u || msg->mtu < WFC_MTU_MIN || msg->mtu > WFC_MTU_MAX ||
            bytes_all_zero(msg->inner_ip, ip_len) ||
            (ip_len == 4u && !bytes_all_zero(msg->inner_ip + 4u, 12u))) {
            return -EINVAL;
        }
        uint8_t max_pfx = (msg->family == WFC_AF_IPV4) ? 32u : 128u;
        if (msg->prefix_len == 0u || msg->prefix_len > max_pfx) {
            return -EINVAL;
        }
    }
    size_t apn_len = strnlen(msg->apn, WFC_MAX_APN_LEN);
    if (apn_len >= WFC_MAX_APN_LEN ||
        (apn_len > 0u && !cstr_tlv_printable_ascii((const uint8_t *)msg->apn, apn_len + 1u))) {
        return -EINVAL;
    }
    uint16_t mid = as_ind ? (uint16_t)MIPC_WFC_PDN_STATE_IND :
                   (msg->active ? (uint16_t)MIPC_WFC_PDN_ACT_REQ : (uint16_t)MIPC_WFC_PDN_DEACT_REQ);
    rc = mipc_builder_init(&b, out_buf, out_cap, sim_ps_id, mid, txid);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u8(&b, WFC_TLV_PDN_ID, msg->pdn_id);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u8(&b, WFC_TLV_FLAG, msg->active ? 1u : 0u);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u8(&b, WFC_TLV_ADDR_FAMILY, (uint8_t)msg->family);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u8(&b, WFC_TLV_PREFIX_LEN, msg->prefix_len);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u8(&b, WFC_TLV_EMERGENCY, msg->emergency ? 1u : 0u);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u16(&b, WFC_TLV_MTU, msg->mtu);
    if (rc != 0) return rc;
    if (ip_len > 0u) {
        rc = mipc_builder_add_tlv(&b, WFC_TLV_INNER_IP, msg->inner_ip, (uint16_t)ip_len);
        if (rc != 0) return rc;
    }
    if (apn_len > 0u) {
        rc = mipc_builder_add_cstr(&b, WFC_TLV_APN, msg->apn);
        if (rc != 0) return rc;
    }
    return mipc_builder_finish(&b, out_len);
}

int wfc_mipc_decode_pdn_state(const uint8_t *buf, size_t len,
                              wfc_mipc_pdn_msg_t *out_msg, mipc_wire_hdr_t *out_hdr)
{
    mipc_decoded_msg_t dm;
    if (!buf || !out_msg) {
        return -EINVAL;
    }
    if (bufs_overlap(buf, len, out_msg, sizeof(*out_msg)) ||
        (out_hdr && (bufs_overlap(buf, len, out_hdr, sizeof(*out_hdr)) ||
                     bufs_overlap(out_msg, sizeof(*out_msg), out_hdr, sizeof(*out_hdr))))) {
        return -EINVAL;
    }
    int rc = mipc_decode_frame(buf, len, &dm);
    if (rc != 0) {
        return rc;
    }
    if ((dm.hdr.msg_id != MIPC_WFC_PDN_ACT_REQ &&
         dm.hdr.msg_id != MIPC_WFC_PDN_DEACT_REQ &&
         dm.hdr.msg_id != MIPC_WFC_PDN_STATE_IND) ||
        !mipc_wfc_hdr_and_tlvs_sane(&dm)) {
        return -EBADMSG;
    }
    const mipc_tlv_view_t *t_pdn = mipc_find_tlv(&dm, WFC_TLV_PDN_ID);
    const mipc_tlv_view_t *t_act = mipc_find_tlv(&dm, WFC_TLV_FLAG);
    const mipc_tlv_view_t *t_af  = mipc_find_tlv(&dm, WFC_TLV_ADDR_FAMILY);
    const mipc_tlv_view_t *t_pfx = mipc_find_tlv(&dm, WFC_TLV_PREFIX_LEN);
    const mipc_tlv_view_t *t_emg = mipc_find_tlv(&dm, WFC_TLV_EMERGENCY);
    const mipc_tlv_view_t *t_mtu = mipc_find_tlv(&dm, WFC_TLV_MTU);
    const mipc_tlv_view_t *t_ip  = mipc_find_tlv(&dm, WFC_TLV_INNER_IP);
    const mipc_tlv_view_t *t_apn = mipc_find_tlv(&dm, WFC_TLV_APN);
    if (!t_pdn || t_pdn->wire_len != 1u || !t_act || t_act->wire_len != 1u ||
        !t_af || t_af->wire_len != 1u || !t_pfx || t_pfx->wire_len != 1u ||
        !t_emg || t_emg->wire_len != 1u || !t_mtu || t_mtu->wire_len != 2u ||
        t_act->val[0] > 1u || t_emg->val[0] > 1u) {
        return -EBADMSG;
    }
    uint8_t af = t_af->val[0];
    if (af != WFC_AF_NONE && af != WFC_AF_IPV4 && af != WFC_AF_IPV6) {
        return -EBADMSG;
    }
    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->pdn_id     = t_pdn->val[0];
    out_msg->active     = (t_act->val[0] != 0u);
    out_msg->family     = (wfc_addr_family_t)af;
    out_msg->prefix_len = t_pfx->val[0];
    out_msg->emergency  = (t_emg->val[0] != 0u);
    out_msg->mtu        = modem_get_le16(t_mtu->val);

    if ((dm.hdr.msg_id == MIPC_WFC_PDN_ACT_REQ && !out_msg->active) ||
        (dm.hdr.msg_id == MIPC_WFC_PDN_DEACT_REQ && out_msg->active)) {
        memset(out_msg, 0, sizeof(*out_msg));
        return -EBADMSG;
    }
    if (out_msg->active) {
        uint16_t want_ip = (af == WFC_AF_IPV4) ? 4u : (af == WFC_AF_IPV6) ? 16u : 0u;
        uint8_t max_pfx = (af == WFC_AF_IPV4) ? 32u : 128u;
        if (want_ip == 0u || !t_ip || t_ip->wire_len != want_ip ||
            bytes_all_zero(t_ip->val, want_ip) ||
            out_msg->mtu < WFC_MTU_MIN || out_msg->mtu > WFC_MTU_MAX ||
            out_msg->prefix_len == 0u || out_msg->prefix_len > max_pfx) {
            memset(out_msg, 0, sizeof(*out_msg));
            return -EBADMSG;
        }
        memcpy(out_msg->inner_ip, t_ip->val, want_ip);
    } else if (t_ip != NULL) {
        memset(out_msg, 0, sizeof(*out_msg));
        return -EBADMSG;
    }
    if (t_apn) {
        if (t_apn->wire_len == 0u || t_apn->wire_len > WFC_MAX_APN_LEN ||
            t_apn->val[t_apn->wire_len - 1u] != '\0' ||
            memchr(t_apn->val, '\0', (size_t)(t_apn->wire_len - 1u)) != NULL ||
            !cstr_tlv_printable_ascii(t_apn->val, t_apn->wire_len)) {
            memset(out_msg, 0, sizeof(*out_msg));
            return -EBADMSG;
        }
        memcpy(out_msg->apn, t_apn->val, t_apn->wire_len);
    }
    if (out_hdr) {
        *out_hdr = dm.hdr;
    }
    return 0;
}

int wfc_mipc_encode_keepalive(uint8_t sim_ps_id, uint16_t txid, bool as_ind,
                              const wfc_mipc_keepalive_msg_t *msg,
                              uint8_t *out_buf, size_t out_cap, size_t *out_len)
{
    mipc_builder_t b;
    int rc;
    if (!msg || !out_buf || sim_ps_id >= MIPC_MAX_SIM_SLOTS ||
        (!as_ind && txid == MIPC_TXID_UNSOL) ||
        !state_valid((uint32_t)msg->state)) {
        return -EINVAL;
    }
    if (bufs_overlap(msg, sizeof(*msg), out_buf, out_cap)) {
        return -EINVAL;
    }
    uint16_t mid = as_ind ? (uint16_t)MIPC_WFC_HEARTBEAT_IND : (uint16_t)MIPC_WFC_KEEPALIVE_REQ;
    rc = mipc_builder_init(&b, out_buf, out_cap, sim_ps_id, mid, txid);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u32(&b, WFC_TLV_SEQ, msg->seq);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u8(&b, WFC_TLV_STATE, (uint8_t)msg->state);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u8(&b, WFC_TLV_NATT, msg->natt_enabled ? 1u : 0u);
    if (rc != 0) return rc;
    rc = mipc_builder_add_u32(&b, WFC_TLV_INTERVAL_MS, msg->interval_ms);
    if (rc != 0) return rc;
    return mipc_builder_finish(&b, out_len);
}

int wfc_mipc_decode_keepalive(const uint8_t *buf, size_t len,
                              wfc_mipc_keepalive_msg_t *out_msg, mipc_wire_hdr_t *out_hdr)
{
    mipc_decoded_msg_t dm;
    if (!buf || !out_msg) {
        return -EINVAL;
    }
    if (bufs_overlap(buf, len, out_msg, sizeof(*out_msg)) ||
        (out_hdr && (bufs_overlap(buf, len, out_hdr, sizeof(*out_hdr)) ||
                     bufs_overlap(out_msg, sizeof(*out_msg), out_hdr, sizeof(*out_hdr))))) {
        return -EINVAL;
    }
    int rc = mipc_decode_frame(buf, len, &dm);
    if (rc != 0) {
        return rc;
    }
    if ((dm.hdr.msg_id != MIPC_WFC_KEEPALIVE_REQ && dm.hdr.msg_id != MIPC_WFC_HEARTBEAT_IND) ||
        !mipc_wfc_hdr_and_tlvs_sane(&dm)) {
        return -EBADMSG;
    }
    const mipc_tlv_view_t *t_seq  = mipc_find_tlv(&dm, WFC_TLV_SEQ);
    const mipc_tlv_view_t *t_st   = mipc_find_tlv(&dm, WFC_TLV_STATE);
    const mipc_tlv_view_t *t_natt = mipc_find_tlv(&dm, WFC_TLV_NATT);
    const mipc_tlv_view_t *t_intv = mipc_find_tlv(&dm, WFC_TLV_INTERVAL_MS);
    if (!t_seq || t_seq->wire_len != 4u || !t_st || t_st->wire_len != 1u ||
        !t_natt || t_natt->wire_len != 1u || !t_intv || t_intv->wire_len != 4u ||
        !state_valid(t_st->val[0]) || t_natt->val[0] > 1u) {
        return -EBADMSG;
    }
    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->seq          = modem_get_le32(t_seq->val);
    out_msg->state        = (wfc_state_t)t_st->val[0];
    out_msg->natt_enabled = (t_natt->val[0] != 0u);
    out_msg->interval_ms  = modem_get_le32(t_intv->val);
    if (out_hdr) {
        *out_hdr = dm.hdr;
    }
    return 0;
}

/* =========================================================================
 * Human-readable enum name helpers
 * ========================================================================= */

const char *ikev2_exchange_name(uint8_t exch)
{
    switch (exch) {
    case IKEV2_EXCH_SA_INIT:         return "IKE_SA_INIT";
    case IKEV2_EXCH_AUTH:            return "IKE_AUTH";
    case IKEV2_EXCH_CREATE_CHILD_SA: return "CREATE_CHILD_SA";
    case IKEV2_EXCH_INFORMATIONAL:   return "INFORMATIONAL";
    default:                         return "UNKNOWN";
    }
}

const char *ikev2_payload_name(uint8_t ptype)
{
    switch (ptype) {
    case IKEV2_PL_NONE:    return "NONE";
    case IKEV2_PL_SA:      return "SA";
    case IKEV2_PL_KE:      return "KE";
    case IKEV2_PL_IDI:     return "IDi";
    case IKEV2_PL_IDR:     return "IDr";
    case IKEV2_PL_CERT:    return "CERT";
    case IKEV2_PL_CERTREQ: return "CERTREQ";
    case IKEV2_PL_AUTH:    return "AUTH";
    case IKEV2_PL_NONCE:   return "NONCE";
    case IKEV2_PL_NOTIFY:  return "N";
    case IKEV2_PL_DELETE:  return "D";
    case IKEV2_PL_VENDOR:  return "V";
    case IKEV2_PL_TSI:     return "TSi";
    case IKEV2_PL_TSR:     return "TSr";
    case IKEV2_PL_SK:      return "SK";
    case IKEV2_PL_CP:      return "CP";
    case IKEV2_PL_EAP:     return "EAP";
    case IKEV2_PL_SKF:     return "SKF";
    default:               return "UNKNOWN";
    }
}

const char *wfc_state_name(wfc_state_t st)
{
    switch (st) {
    case WFC_STATE_IDLE:           return "IDLE";
    case WFC_STATE_DNS_EPDG:       return "DNS_EPDG";
    case WFC_STATE_IKE_SA_INIT:    return "IKE_SA_INIT";
    case WFC_STATE_IKE_AUTH:       return "IKE_AUTH";
    case WFC_STATE_HO_WIFI_ATTACH: return "HO_WIFI_ATTACH";
    case WFC_STATE_REGISTERED:     return "REGISTERED";
    case WFC_STATE_HO_LTE_TO_WIFI: return "HO_LTE_TO_WIFI";
    case WFC_STATE_HO_WIFI_TO_LTE: return "HO_WIFI_TO_LTE";
    case WFC_STATE_DPD_RECOVERY:   return "DPD_RECOVERY";
    case WFC_STATE_TEARDOWN:       return "TEARDOWN";
    default:                       return "UNKNOWN";
    }
}

const char *wfc_mode_name(wfc_mode_t m)
{
    switch (m) {
    case WFC_MODE_WIFI_PREFERRED:     return "wifi-preferred";
    case WFC_MODE_CELLULAR_PREFERRED: return "cellular-preferred";
    case WFC_MODE_WIFI_ONLY:          return "wifi-only";
    default:                          return "unknown";
    }
}

const char *wfc_rat_name(wfc_rat_t r)
{
    switch (r) {
    case WFC_RAT_NONE:  return "NONE";
    case WFC_RAT_LTE:   return "LTE";
    case WFC_RAT_NR:    return "NR";
    case WFC_RAT_IWLAN: return "IWLAN";
    default:            return "UNKNOWN";
    }
}

const char *wfc_ho_dir_name(wfc_ho_dir_t d)
{
    switch (d) {
    case WFC_HO_DIR_NONE:        return "NONE";
    case WFC_HO_DIR_LTE_TO_WIFI: return "LTE_TO_WIFI";
    case WFC_HO_DIR_WIFI_TO_LTE: return "WIFI_TO_LTE";
    default:                     return "UNKNOWN";
    }
}

const char *wfc_mipc_msg_id_name(uint16_t msg_id)
{
    switch (msg_id) {
    case MIPC_WFC_SET_CONFIG_REQ:  return "WFC_SET_CONFIG_REQ";
    case MIPC_WFC_GET_CONFIG_REQ:  return "WFC_GET_CONFIG_REQ";
    case MIPC_WFC_REG_NOTIFY_REQ:  return "WFC_REG_NOTIFY_REQ";
    case MIPC_WFC_HANDOVER_REQ:    return "WFC_HANDOVER_REQ";
    case MIPC_WFC_PDN_ACT_REQ:     return "WFC_PDN_ACT_REQ";
    case MIPC_WFC_PDN_DEACT_REQ:   return "WFC_PDN_DEACT_REQ";
    case MIPC_WFC_WIFI_STATUS_REQ: return "WFC_WIFI_STATUS_REQ";
    case MIPC_WFC_KEEPALIVE_REQ:   return "WFC_KEEPALIVE_REQ";
    case MIPC_WFC_EMERGENCY_REQ:   return "WFC_EMERGENCY_REQ";
    case MIPC_WFC_DPD_STATUS_REQ:  return "WFC_DPD_STATUS_REQ";
    case MIPC_WFC_REG_STATE_IND:   return "WFC_REG_STATE_IND";
    case MIPC_WFC_HANDOVER_IND:    return "WFC_HANDOVER_IND";
    case MIPC_WFC_PDN_STATE_IND:   return "WFC_PDN_STATE_IND";
    case MIPC_WFC_HEARTBEAT_IND:   return "WFC_HEARTBEAT_IND";
    default:                       return mipc_msg_id_name(msg_id);
    }
}
