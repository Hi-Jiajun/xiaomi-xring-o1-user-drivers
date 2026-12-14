/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * mipc_codec.c - Independent MTK T800 MIPC 16B header + 8B-aligned TLV codec
 * and thread-safe transaction session manager.
 *
 * Security hardening beyond OEM libmipc.so:
 *   - Enforces payload_len <= 0xFFEF (total <= 0xFFFF) without uint16 wraparound
 *   - For zero-length array descriptor TLVs (len==0), verifies >= 16 remaining bytes
 *     BEFORE reading any descriptor field (fixes OEM libmipc.so @ 0x127b4 OOB read)
 *   - Rejects trailing non-padded garbage bytes after last TLV
 *   - Monotonic TXID allocator strictly skips 0xFFFF (reserved for IND/NTF)
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "mipc_proto.h"
#include "modem_common.h"

#include <errno.h>
#include <string.h>

uint32_t mipc_tlv_wire_size(uint16_t wire_len)
{
    if (wire_len == 0u) {
        return MIPC_TLV_ZERO_LEN_WIRE_SIZE;
    }
    /* ((4 + wire_len + 7) & ~7) computed in uint32_t to prevent uint16 wrap */
    uint32_t raw = (uint32_t)MIPC_TLV_HDR_SIZE + (uint32_t)wire_len;
    uint32_t aligned = (raw + (MIPC_TLV_ALIGN - 1u)) & ~(MIPC_TLV_ALIGN - 1u);
    if (aligned > MIPC_MAX_PAYLOAD_LEN) {
        return 0u;
    }
    return aligned;
}

bool mipc_msg_is_unsolicited(uint16_t msg_id)
{
    uint16_t cls = (uint16_t)(msg_id & MIPC_MSG_CLASS_MASK);
    return (cls == MIPC_MSG_CLASS_IND) || (cls == MIPC_MSG_CLASS_NTF);
}

int mipc_builder_init(mipc_builder_t *b, uint8_t *buf, size_t cap,
                      uint8_t sim_ps_id, uint16_t msg_id, uint16_t txid)
{
    if (!b || !buf || cap < MIPC_HDR_SIZE) {
        return -EINVAL;
    }
    memset(buf, 0, MIPC_HDR_SIZE);
    modem_put_le32(buf + 0x00u, MIPC_MAGIC);
    modem_put_le32(buf + 0x04u, 0u);
    buf[0x08u] = sim_ps_id;
    buf[0x09u] = 0u;
    modem_put_le16(buf + 0x0Au, msg_id);
    modem_put_le16(buf + 0x0Cu, mipc_msg_is_unsolicited(msg_id) ? MIPC_TXID_UNSOL : txid);
    modem_put_le16(buf + 0x0Eu, 0u);

    b->buf = buf;
    b->cap = cap;
    b->pos = MIPC_HDR_SIZE;
    b->finalized = false;
    return 0;
}

static int mipc_builder_emit_tlv(mipc_builder_t *b, uint16_t type,
                                 const void *val, uint16_t wire_len,
                                 uint16_t body_len)
{
    uint32_t wire_sz;

    if (!b || !b->buf || b->finalized || b->pos < MIPC_HDR_SIZE || !val) {
        return -EINVAL;
    }
    wire_sz = mipc_tlv_wire_size(wire_len);
    if (wire_sz == 0u) {
        return -EOVERFLOW;
    }

    /* Overflow-safe check against both caller buffer and 16-bit MIPC frame ceiling */
    if (wire_sz > b->cap - b->pos) {
        return -ENOSPC;
    }
    if ((b->pos - MIPC_HDR_SIZE) > (size_t)MIPC_MAX_PAYLOAD_LEN - (size_t)wire_sz) {
        return -EOVERFLOW;
    }

    uint8_t *dst = b->buf + b->pos;
    memset(dst, 0, (size_t)wire_sz);
    modem_put_le16(dst + 0x00u, type);
    modem_put_le16(dst + 0x02u, wire_len);
    memcpy(dst + MIPC_TLV_HDR_SIZE, val, (size_t)body_len);

    b->pos += (size_t)wire_sz;
    return 0;
}

int mipc_builder_add_tlv(mipc_builder_t *b, uint16_t type,
                         const void *val, uint16_t len)
{
    /* Prevent accidental 12B OOB read on len==0; use mipc_builder_add_array_desc() */
    if (len == 0u) {
        return -EINVAL;
    }
    return mipc_builder_emit_tlv(b, type, val, len, len);
}

int mipc_builder_add_u8(mipc_builder_t *b, uint16_t type, uint8_t v)
{
    return mipc_builder_add_tlv(b, type, &v, 1u);
}

int mipc_builder_add_u16(mipc_builder_t *b, uint16_t type, uint16_t v)
{
    uint8_t tmp[2];
    modem_put_le16(tmp, v);
    return mipc_builder_add_tlv(b, type, tmp, 2u);
}

int mipc_builder_add_u32(mipc_builder_t *b, uint16_t type, uint32_t v)
{
    uint8_t tmp[4];
    modem_put_le32(tmp, v);
    return mipc_builder_add_tlv(b, type, tmp, 4u);
}

int mipc_builder_add_cstr(mipc_builder_t *b, uint16_t type, const char *s)
{
    size_t slen;
    if (!s) {
        return -EINVAL;
    }
    slen = strnlen(s, MIPC_MAX_PAYLOAD_LEN);
    if (slen >= MIPC_MAX_PAYLOAD_LEN) {
        return -EOVERFLOW;
    }
    /* Include terminating NUL byte for C-string TLVs (always >= 1 byte, never len==0) */
    return mipc_builder_add_tlv(b, type, s, (uint16_t)(slen + 1u));
}

int mipc_builder_add_array_desc(mipc_builder_t *b, uint16_t type,
                                const mipc_tlv_array_desc_t *desc)
{
    uint8_t body[MIPC_TLV_ZERO_LEN_BODY_SIZE];
    if (!desc) {
        return -EINVAL;
    }
    modem_put_le32(body + 0x00u, desc->reserved0);
    modem_put_le32(body + 0x04u, desc->reserved1);
    modem_put_le16(body + 0x08u, desc->base_idx);
    modem_put_le16(body + 0x0Au, desc->elem_count);
    return mipc_builder_emit_tlv(b, (uint16_t)(type | MIPC_TLV_ARRAY_FLAG),
                                 body, 0u, (uint16_t)MIPC_TLV_ZERO_LEN_BODY_SIZE);
}

int mipc_builder_finish(mipc_builder_t *b, size_t *out_total_len)
{
    size_t payload_len;
    if (!b || !b->buf || b->pos < MIPC_HDR_SIZE || b->pos > b->cap) {
        return -EINVAL;
    }
    payload_len = b->pos - MIPC_HDR_SIZE;
    if (payload_len > MIPC_MAX_PAYLOAD_LEN) {
        return -EOVERFLOW;
    }
    modem_put_le16(b->buf + 0x0Eu, (uint16_t)payload_len);
    b->finalized = true;
    if (out_total_len) {
        *out_total_len = b->pos;
    }
    return 0;
}

int mipc_decode_header(const uint8_t *buf, size_t len, mipc_wire_hdr_t *out_hdr)
{
    if (!buf || !out_hdr) {
        return -EINVAL;
    }
    if (len < MIPC_HDR_SIZE) {
        return -EBADMSG;
    }
    out_hdr->magic = modem_get_le32(buf + 0x00u);
    out_hdr->reserved0 = modem_get_le32(buf + 0x04u);
    out_hdr->sim_ps_id = buf[0x08u];
    out_hdr->hdr_flags = buf[0x09u];
    out_hdr->msg_id = modem_get_le16(buf + 0x0Au);
    out_hdr->txid = modem_get_le16(buf + 0x0Cu);
    out_hdr->payload_len = modem_get_le16(buf + 0x0Eu);

    if (out_hdr->magic != MIPC_MAGIC) {
        return -EBADMSG;
    }
    if (out_hdr->payload_len > MIPC_MAX_PAYLOAD_LEN) {
        return -EOVERFLOW;
    }
    if (len != (size_t)MIPC_HDR_SIZE + (size_t)out_hdr->payload_len) {
        return -EBADMSG;
    }
    return 0;
}

int mipc_decode_frame(const uint8_t *buf, size_t len, mipc_decoded_msg_t *out_msg)
{
    int rc;
    size_t off;
    size_t end;

    if (!out_msg) {
        return -EINVAL;
    }
    memset(out_msg, 0, sizeof(*out_msg));

    rc = mipc_decode_header(buf, len, &out_msg->hdr);
    if (rc != 0) {
        return rc;
    }
    /* Payload consists of 8-byte aligned TLVs, so payload_len must be 8-byte aligned */
    if ((out_msg->hdr.payload_len & (MIPC_TLV_ALIGN - 1u)) != 0u) {
        return -EBADMSG;
    }

    off = MIPC_HDR_SIZE;
    end = len;
    while (off < end) {
        size_t rem = end - off;
        if (rem < MIPC_TLV_HDR_SIZE) {
            return -EBADMSG;
        }
        uint16_t raw_type = modem_get_le16(buf + off + 0x00u);
        uint16_t wire_len = modem_get_le16(buf + off + 0x02u);
        uint32_t padded = mipc_tlv_wire_size(wire_len);
        uint16_t body_len = (wire_len == 0u) ? (uint16_t)MIPC_TLV_ZERO_LEN_BODY_SIZE : wire_len;

        /* Bounds check BEFORE dereferencing body (prevents OEM libmipc.so len==0 OOB) */
        if (padded == 0u || (size_t)padded > rem) {
            return -EBADMSG;
        }
        if (out_msg->tlv_count >= MIPC_MAX_DECODED_TLVS) {
            return -E2BIG;
        }

        mipc_tlv_view_t *tv = &out_msg->tlvs[out_msg->tlv_count++];
        tv->raw_type = raw_type;
        tv->key = (uint16_t)(raw_type & MIPC_TLV_TYPE_MASK);
        tv->wire_len = wire_len;
        tv->body_len = body_len;
        tv->padded_len = (uint16_t)padded;
        tv->is_array = (raw_type & MIPC_TLV_ARRAY_FLAG) != 0u;
        tv->val = buf + off + MIPC_TLV_HDR_SIZE;

        off += (size_t)padded;
    }
    return 0;
}

const mipc_tlv_view_t *mipc_find_tlv(const mipc_decoded_msg_t *msg, uint16_t key)
{
    uint16_t masked = (uint16_t)(key & MIPC_TLV_TYPE_MASK);
    if (!msg) {
        return NULL;
    }
    for (size_t i = 0u; i < msg->tlv_count; i++) {
        if (msg->tlvs[i].key == masked) {
            return &msg->tlvs[i];
        }
    }
    return NULL;
}

const char *mipc_msg_id_name(uint16_t msg_id)
{
    switch (msg_id) {
    case MIPC_SYS_AT_REQ:                 return "SYS_AT_REQ";
    case MIPC_SYS_SET_RADIO_POWER_REQ:    return "SYS_SET_RADIO_POWER_REQ";
    case MIPC_SYS_GET_RADIO_POWER_REQ:    return "SYS_GET_RADIO_POWER_REQ";
    case MIPC_SYS_MULTI_SIM_CONFIG_REQ:   return "SYS_MULTI_SIM_CONFIG_REQ";
    case MIPC_SYS_RADIO_STATE_IND:        return "SYS_RADIO_STATE_IND";
    case MIPC_APN_SET_IA_REQ:             return "APN_SET_IA_REQ";
    case MIPC_DATA_ACT_CALL_REQ:          return "DATA_ACT_CALL_REQ";
    case MIPC_DATA_DEACT_CALL_REQ:        return "DATA_DEACT_CALL_REQ";
    case MIPC_DATA_GET_CALL_LIST_REQ:     return "DATA_GET_CALL_LIST_REQ";
    case MIPC_DATA_CALL_LIST_IND:         return "DATA_CALL_LIST_IND";
    case MIPC_SIM_GET_STATUS_REQ:         return "SIM_GET_STATUS_REQ";
    case MIPC_SIM_GET_IMSI_REQ:           return "SIM_GET_IMSI_REQ";
    case MIPC_SIM_GET_ICCID_REQ:          return "SIM_GET_ICCID_REQ";
    case MIPC_SIM_STATUS_IND:             return "SIM_STATUS_IND";
    case MIPC_NW_GET_REGISTER_STATE_REQ:  return "NW_GET_REGISTER_STATE_REQ";
    case MIPC_NW_GET_SIGNAL_REQ:          return "NW_GET_SIGNAL_REQ";
    case MIPC_NW_GET_OPERATOR_REQ:        return "NW_GET_OPERATOR_REQ";
    case MIPC_NW_SET_RAT_REQ:             return "NW_SET_RAT_REQ";
    case MIPC_NW_GET_NR_STATE_REQ:        return "NW_GET_NR_STATE_REQ";
    case MIPC_NW_REG_STATE_IND:           return "NW_REG_STATE_IND";
    case MIPC_NW_SIGNAL_IND:              return "NW_SIGNAL_IND";
    case MIPC_SMS_SEND_REQ:               return "SMS_SEND_REQ";
    case MIPC_SMS_ACK_REQ:                return "SMS_ACK_REQ";
    case MIPC_SMS_NEW_IND:                return "SMS_NEW_IND";
    case MIPC_CALL_DIAL_REQ:              return "CALL_DIAL_REQ";
    case MIPC_CALL_ANSWER_REQ:            return "CALL_ANSWER_REQ";
    case MIPC_CALL_HANGUP_REQ:            return "CALL_HANGUP_REQ";
    case MIPC_CALL_GET_LIST_REQ:          return "CALL_GET_LIST_REQ";
    case MIPC_CALL_STATUS_IND:            return "CALL_STATUS_IND";
    case MIPC_IMS_SET_CONFIG_REQ:         return "IMS_SET_CONFIG_REQ";
    case MIPC_IMS_GET_CONFIG_REQ:         return "IMS_GET_CONFIG_REQ";
    case MIPC_IMS_GET_REG_STATE_REQ:      return "IMS_GET_REG_STATE_REQ";
    case MIPC_IMS_REG_STATE_IND:          return "IMS_REG_STATE_IND";
    default:
        if (msg_id >= MIPC_WFC_BASE_REQ && msg_id <= MIPC_WFC_MAX_REQ) {
            return "WFC_REQ";
        }
        return "UNKNOWN";
    }
}

int mipc_session_init(mipc_session_table_t *tbl)
{
    if (!tbl) {
        return -EINVAL;
    }
    memset(tbl, 0, sizeof(*tbl));
    if (pthread_mutex_init(&tbl->lock, NULL) != 0) {
        return -ENOMEM;
    }
    tbl->initialized = true;
    tbl->next_txid = 1u;
    return 0;
}

void mipc_session_destroy(mipc_session_table_t *tbl)
{
    if (!tbl || !tbl->initialized) {
        return;
    }
    (void)pthread_mutex_destroy(&tbl->lock);
    modem_secure_zero(tbl, sizeof(*tbl));
}

static bool txid_in_use_locked(const mipc_session_table_t *tbl, uint16_t txid)
{
    for (size_t i = 0u; i < MIPC_SESSION_MAX_SLOTS; i++) {
        if (tbl->slots[i].in_use && tbl->slots[i].txid == txid) {
            return true;
        }
    }
    return false;
}

int mipc_session_begin(mipc_session_table_t *tbl, uint8_t sim_ps_id, uint16_t msg_id,
                       int client_fd, uint32_t client_seq,
                       uint64_t now_ms, uint64_t timeout_ms, uint16_t *out_txid)
{
    size_t free_idx = MIPC_SESSION_MAX_SLOTS;
    uint16_t candidate = 0u;
    bool found_txid = false;

    if (!tbl || !tbl->initialized || !out_txid) {
        return -EINVAL;
    }
    if (mipc_msg_is_unsolicited(msg_id)) {
        *out_txid = MIPC_TXID_UNSOL;
        return 0;
    }

    pthread_mutex_lock(&tbl->lock);
    for (size_t i = 0u; i < MIPC_SESSION_MAX_SLOTS; i++) {
        if (!tbl->slots[i].in_use) {
            free_idx = i;
            break;
        }
    }
    if (free_idx == MIPC_SESSION_MAX_SLOTS) {
        pthread_mutex_unlock(&tbl->lock);
        return -ENOSPC;
    }

    for (uint32_t tries = 0u; tries < 0x10000u; tries++) {
        candidate = tbl->next_txid;
        tbl->next_txid = (candidate >= 0xFFFEu) ? 1u : (uint16_t)(candidate + 1u);
        if (candidate == 0u || candidate == MIPC_TXID_UNSOL) {
            continue;
        }
        if (!txid_in_use_locked(tbl, candidate)) {
            found_txid = true;
            break;
        }
    }
    if (!found_txid) {
        pthread_mutex_unlock(&tbl->lock);
        return -EAGAIN;
    }

    mipc_pending_tx_t *slot = &tbl->slots[free_idx];
    slot->in_use = true;
    slot->txid = candidate;
    slot->msg_id = msg_id;
    slot->sim_ps_id = sim_ps_id;
    slot->client_fd = client_fd;
    slot->client_seq = client_seq;
    slot->created_ms = now_ms;
    slot->deadline_ms = (timeout_ms > UINT64_MAX - now_ms) ? UINT64_MAX : (now_ms + timeout_ms);
    tbl->active_count++;
    *out_txid = candidate;
    pthread_mutex_unlock(&tbl->lock);
    return 0;
}

static bool is_printable_cstr(const uint8_t *val, size_t len)
{
    if (!val || len < 2u || val[len - 1u] != 0u) {
        return false;
    }
    for (size_t i = 0u; i + 1u < len; i++) {
        uint8_t c = val[i];
        if (c == '\r' || c == '\n' || c == '\t') {
            continue;
        }
        if (c < 0x20u || c > 0x7Eu) {
            return false;
        }
    }
    return true;
}

static bool at_line_contains(const char *line, size_t len,
                             const char *tok, size_t tok_len)
{
    if (!line || !tok || tok_len == 0u || len < tok_len) {
        return false;
    }
    for (size_t i = 0u; i + tok_len <= len; i++) {
        if (memcmp(line + i, tok, tok_len) == 0) {
            return true;
        }
    }
    return false;
}

static bool at_line_is_error(const char *line, size_t len)
{
    if (!line || len == 0u) {
        return false;
    }
    if (at_line_contains(line, len, "ERROR", 5u)) {
        return true;
    }
    if ((len == 10u && memcmp(line, "NO CARRIER", 10u) == 0) ||
        (len == 11u && memcmp(line, "NO DIALTONE", 11u) == 0) ||
        (len == 9u && memcmp(line, "NO ANSWER", 9u) == 0) ||
        (len == 4u && memcmp(line, "BUSY", 4u) == 0) ||
        (len == 19u && memcmp(line, "COMMAND NOT SUPPORT", 19u) == 0)) {
        return true;
    }
    return false;
}

bool mipc_at_response_is_ok(const char *s, size_t len)
{
    bool saw_ok = false;
    size_t i = 0u;

    if (!s || len == 0u) {
        return false;
    }
    for (size_t k = 0u; k < len; k++) {
        uint8_t c = (uint8_t)s[k];
        if (c == '\r' || c == '\n' || c == '\t') {
            continue;
        }
        if (c < 0x20u || c > 0x7Eu) {
            return false;
        }
    }
    while (i < len) {
        while (i < len && (s[i] == '\r' || s[i] == '\n')) {
            i++;
        }
        if (i >= len) {
            break;
        }
        size_t start = i;
        while (i < len && s[i] != '\r' && s[i] != '\n') {
            i++;
        }
        size_t line_len = i - start;
        const char *line = s + start;

        /* Any non-empty line after canonical final OK invalidates termination */
        if (saw_ok) {
            return false;
        }
        if (at_line_is_error(line, line_len)) {
            return false;
        }
        if (line_len == 2u && line[0] == 'O' && line[1] == 'K') {
            saw_ok = true;
        }
    }
    return saw_ok;
}

int mipc_msg_result_ok(const mipc_decoded_msg_t *msg, uint32_t *out_code)
{
    const mipc_tlv_view_t *tv = NULL;

    if (out_code) {
        *out_code = 0u;
    }
    if (!msg) {
        return -EINVAL;
    }
    for (size_t i = 0u; i < msg->tlv_count; i++) {
        if (msg->tlvs[i].key == MIPC_T_RESULT) {
            if (tv != NULL) {
                return -EBADMSG;
            }
            tv = &msg->tlvs[i];
        }
    }
    if (!tv) {
        return -ENOENT;
    }
    if (tv->is_array || tv->wire_len == 0u) {
        return -EBADMSG;
    }
    if (msg->hdr.msg_id == MIPC_SYS_AT_REQ) {
        if (tv->body_len == 4u && !is_printable_cstr(tv->val, tv->body_len)) {
            uint32_t code = modem_get_le32(tv->val);
            if (out_code) {
                *out_code = code;
            }
            return (code == 0u) ? 0 : -EIO;
        }
        if (is_printable_cstr(tv->val, tv->body_len)) {
            if (mipc_at_response_is_ok((const char *)tv->val,
                                       (size_t)tv->body_len - 1u)) {
                return 0;
            }
            if (out_code) {
                *out_code = 1u;
            }
            return -EIO;
        }
        return -EBADMSG;
    }
    if (tv->body_len != 4u) {
        return -EBADMSG;
    }
    {
        uint32_t code = modem_get_le32(tv->val);
        if (out_code) {
            *out_code = code;
        }
        return (code == 0u) ? 0 : -EIO;
    }
}

int mipc_validate_response(const mipc_decoded_msg_t *msg,
                           uint16_t expected_txid,
                           uint16_t expected_msg_id,
                           uint8_t expected_sim_ps_id,
                           bool require_ok_result,
                           uint32_t *out_result_code)
{
    if (out_result_code) {
        *out_result_code = 0u;
    }
    if (!msg || expected_txid == 0u || expected_txid == MIPC_TXID_UNSOL ||
        mipc_msg_is_unsolicited(expected_msg_id)) {
        return -EINVAL;
    }
    if (msg->hdr.reserved0 != 0u || msg->hdr.hdr_flags != 0u) {
        return -EBADMSG;
    }
    if (mipc_msg_is_unsolicited(msg->hdr.msg_id) ||
        msg->hdr.txid != expected_txid ||
        msg->hdr.msg_id != expected_msg_id ||
        msg->hdr.sim_ps_id != expected_sim_ps_id) {
        return -EBADMSG;
    }
    if (require_ok_result) {
        return mipc_msg_result_ok(msg, out_result_code);
    }
    return 0;
}

int mipc_session_complete(mipc_session_table_t *tbl, uint16_t txid,
                          mipc_pending_tx_t *out_tx)
{
    if (!tbl || !tbl->initialized || txid == 0u || txid == MIPC_TXID_UNSOL) {
        return -EINVAL;
    }
    pthread_mutex_lock(&tbl->lock);
    for (size_t i = 0u; i < MIPC_SESSION_MAX_SLOTS; i++) {
        if (tbl->slots[i].in_use && tbl->slots[i].txid == txid) {
            if (out_tx) {
                *out_tx = tbl->slots[i];
            }
            memset(&tbl->slots[i], 0, sizeof(tbl->slots[i]));
            if (tbl->active_count > 0u) {
                tbl->active_count--;
            }
            pthread_mutex_unlock(&tbl->lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&tbl->lock);
    return -ENOENT;
}

int mipc_session_complete_match(mipc_session_table_t *tbl, uint16_t txid,
                                uint16_t msg_id, uint8_t sim_ps_id,
                                mipc_pending_tx_t *out_tx)
{
    if (!tbl || !tbl->initialized || txid == 0u || txid == MIPC_TXID_UNSOL ||
        mipc_msg_is_unsolicited(msg_id)) {
        return -EINVAL;
    }
    pthread_mutex_lock(&tbl->lock);
    for (size_t i = 0u; i < MIPC_SESSION_MAX_SLOTS; i++) {
        if (tbl->slots[i].in_use && tbl->slots[i].txid == txid) {
            if (tbl->slots[i].msg_id != msg_id || tbl->slots[i].sim_ps_id != sim_ps_id) {
                pthread_mutex_unlock(&tbl->lock);
                return -EBADMSG;
            }
            if (out_tx) {
                *out_tx = tbl->slots[i];
            }
            memset(&tbl->slots[i], 0, sizeof(tbl->slots[i]));
            if (tbl->active_count > 0u) {
                tbl->active_count--;
            }
            pthread_mutex_unlock(&tbl->lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&tbl->lock);
    return -ENOENT;
}

size_t mipc_session_expire(mipc_session_table_t *tbl, uint64_t now_ms,
                           mipc_pending_tx_t *expired_out, size_t max_out)
{
    size_t count = 0u;
    if (!tbl || !tbl->initialized) {
        return 0u;
    }
    pthread_mutex_lock(&tbl->lock);
    for (size_t i = 0u; i < MIPC_SESSION_MAX_SLOTS; i++) {
        if (tbl->slots[i].in_use && tbl->slots[i].deadline_ms <= now_ms) {
            if (expired_out && count < max_out) {
                expired_out[count] = tbl->slots[i];
            }
            memset(&tbl->slots[i], 0, sizeof(tbl->slots[i]));
            if (tbl->active_count > 0u) {
                tbl->active_count--;
            }
            count++;
        }
    }
    pthread_mutex_unlock(&tbl->lock);
    return count;
}

size_t mipc_session_abort_client(mipc_session_table_t *tbl, int client_fd)
{
    size_t count = 0u;
    if (!tbl || !tbl->initialized || client_fd < 0) {
        return 0u;
    }
    pthread_mutex_lock(&tbl->lock);
    for (size_t i = 0u; i < MIPC_SESSION_MAX_SLOTS; i++) {
        if (tbl->slots[i].in_use && tbl->slots[i].client_fd == client_fd) {
            memset(&tbl->slots[i], 0, sizeof(tbl->slots[i]));
            if (tbl->active_count > 0u) {
                tbl->active_count--;
            }
            count++;
        }
    }
    pthread_mutex_unlock(&tbl->lock);
    return count;
}

size_t mipc_session_abort_all(mipc_session_table_t *tbl,
                              mipc_pending_tx_t *aborted_out, size_t max_out)
{
    size_t count = 0u;
    if (!tbl || !tbl->initialized) {
        return 0u;
    }
    pthread_mutex_lock(&tbl->lock);
    for (size_t i = 0u; i < MIPC_SESSION_MAX_SLOTS; i++) {
        if (tbl->slots[i].in_use) {
            if (aborted_out && count < max_out) {
                aborted_out[count] = tbl->slots[i];
            }
            memset(&tbl->slots[i], 0, sizeof(tbl->slots[i]));
            count++;
        }
    }
    tbl->active_count = 0u;
    pthread_mutex_unlock(&tbl->lock);
    return count;
}

size_t mipc_session_active_count(mipc_session_table_t *tbl)
{
    size_t n;
    if (!tbl || !tbl->initialized) {
        return 0u;
    }
    pthread_mutex_lock(&tbl->lock);
    n = tbl->active_count;
    pthread_mutex_unlock(&tbl->lock);
    return n;
}

bool mipc_session_next_deadline_ms(mipc_session_table_t *tbl, uint64_t *out_deadline_ms)
{
    bool found = false;
    uint64_t earliest = UINT64_MAX;
    if (!tbl || !tbl->initialized || !out_deadline_ms) {
        return false;
    }
    pthread_mutex_lock(&tbl->lock);
    for (size_t i = 0u; i < MIPC_SESSION_MAX_SLOTS; i++) {
        if (tbl->slots[i].in_use) {
            if (!found || tbl->slots[i].deadline_ms < earliest) {
                earliest = tbl->slots[i].deadline_ms;
                found = true;
            }
        }
    }
    pthread_mutex_unlock(&tbl->lock);
    if (found) {
        *out_deadline_ms = earliest;
    }
    return found;
}
