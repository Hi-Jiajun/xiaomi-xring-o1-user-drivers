/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * speech_ccci_core.c - Independent MTK T800 CCCI Speech wire codec and
 * thread-safe anti-silence call state machine.
 *
 * Byte-exact parity with OS4.0.5.0 libaudioserviceimpl.so:
 *   - SpeechDriverNormal::configMailBox / configPayload @ 0x26de44 / 0x26de70
 *   - SpeechMessengerNormal::speechMessageToCcciMessage @ 0x26f15c
 *   - SpeechMessengerNormal::ccciMessageToSpeechMessage @ 0x26f3a8
 *   - SpeechDriverNormal::processModemControlMessage    @ 0x26d534
 *   - isAckMessageInPair                                @ 0x270c70
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "modem_common.h"
#include "speech_ccci_proto.h"

#include <errno.h>
#include <string.h>

int sph_config_mailbox(sph_msg_t *msg, uint16_t msg_id, uint16_t param16, uint32_t param32)
{
    if (!msg) {
        return -EFAULT;
    }
    memset(msg, 0, sizeof(*msg));
    msg->buffer_type = (uint8_t)SPH_BUF_MAILBOX;
    msg->msg_id = msg_id;
    msg->param_16bit = param16;
    msg->param_32bit = param32;
    return 0;
}

int sph_config_payload(sph_msg_t *msg, uint16_t msg_id, uint16_t data_type,
                       const uint8_t *payload, uint16_t payload_size)
{
    if (!msg) {
        return -EFAULT;
    }
    if (!payload && payload_size > 0u) {
        return -EINVAL;
    }
    memset(msg, 0, sizeof(*msg));
    msg->buffer_type = (uint8_t)SPH_BUF_PAYLOAD;
    msg->msg_id = msg_id;
    msg->payload_data_type = data_type;
    msg->payload_data_size = payload_size;
    msg->payload_addr = payload;
    return 0;
}

bool sph_is_ap_need_ack(uint16_t msg_id)
{
    /* Complete 31/31 sync_type == 0x01 set from OS4 getSyncType table @ 0xAA704 */
    switch (msg_id) {
    case 0x2F02u: case 0x2F03u: case 0x2F08u: case 0x2F0Au:
    case 0x2F20u: case 0x2F21u: case 0x2F2Bu: case 0x2F30u:
    case 0x2F31u: case 0x2F3Au: case 0x2F3Bu: case 0x2F3Cu:
    case 0x2F3Du: case 0x2F3Eu: case 0x2F3Fu: case 0x2F40u:
    case 0x2F41u: case 0x2F43u: case 0x2F44u: case 0x2F48u:
    case 0x2F49u: case 0x2F79u: case 0x2F7Bu: case 0x2F80u:
    case 0x2FB0u: case 0x2FB1u: case 0x2FB4u: case 0x2FB6u:
    case 0x2FB7u: case 0x2FC0u: case 0x2FC1u:
        return true;
    default:
        return false;
    }
}

bool sph_is_md_ack_back(uint16_t msg_id)
{
    /* Complete 32/32 sync_type == 0x81 set from OS4 getSyncType table @ 0xAA7C6 */
    if ((msg_id & 0xFF00u) != 0xAF00u) {
        return false;
    }
    if (msg_id == 0xAF81u) {
        return true;
    }
    return sph_is_ap_need_ack((uint16_t)(msg_id & 0x7FFFu));
}

bool sph_is_ack_in_pair(uint16_t req_msg_id, uint16_t ack_msg_id)
{
    /* Exact parity with libaudioserviceimpl.so @ 0x270c80..0x270cb0 */
    if ((req_msg_id & 0xFF00u) != 0x2F00u) {
        return false;
    }
    if ((ack_msg_id & 0xFF00u) != 0xAF00u) {
        return false;
    }
    return ((uint16_t)(req_msg_id | 0x8000u)) == ack_msg_id;
}

bool sph_is_ap_bypass_queue(uint16_t msg_id)
{
    /* Verified sync_type 0x11 / 0x20 / 0x21 in getSyncType @ 0x27083c & 0x270928 */
    switch (msg_id) {
    case 0x2F50u: case 0x2F51u: case 0x2F57u: case 0x2F58u: case 0x2F59u:
    case 0x2F60u: case 0x2F62u: case 0x2F64u: case 0x2F66u: case 0x2F67u: case 0x2FB8u:
    case 0x2F78u: case 0x2F90u: case 0x2FA0u: case 0x2FB5u:
        return true;
    default:
        return false;
    }
}

void sph_decode_codec_info(uint16_t param16, sph_codec_info_t *out)
{
    if (!out) {
        return;
    }
    /* Exact parity with libaudioserviceimpl.so @ 0x26d660..0x26d694 (no signed cast UB) */
    bool neg = (param16 & 0x8000u) != 0u;
    uint32_t shift = neg ? 4u : 3u;
    uint32_t mask = neg ? 3u : 7u;
    uint32_t band = ((uint32_t)param16 >> shift) & mask;
    uint32_t codec = (uint32_t)param16 & 0x0Fu;

    out->raw_param16 = param16;
    out->band_info = band;
    out->codec_type = codec;
    switch (band) {
    case 0u: out->sample_rate = 8000u;  break; /* NB */
    case 1u: out->sample_rate = 16000u; break; /* WB */
    case 2u: out->sample_rate = 32000u; break; /* SWB (EVS) */
    case 3u: out->sample_rate = 48000u; break; /* FB (EVS) */
    default: out->sample_rate = 16000u; break;
    }
}

int sph_msg_to_ccci(const sph_msg_t *msg, uint32_t channel, sph_ccci_buf_t *out)
{
    if (!msg || !out) {
        return -EFAULT;
    }
    memset(out, 0, sizeof(*out));

    if (msg->buffer_type == (uint8_t)SPH_BUF_MAILBOX) {
        modem_put_le32(out->raw + 0x00u, SPH_CCCI_MAILBOX_MAGIC);
        modem_put_le16(out->raw + 0x04u, msg->param_16bit);
        modem_put_le16(out->raw + 0x06u, msg->msg_id);
        modem_put_le32(out->raw + 0x08u, channel);
        modem_put_le32(out->raw + 0x0Cu, msg->param_32bit);
        out->buffer_type = (uint8_t)SPH_BUF_MAILBOX;
        out->wire_len = (uint16_t)SPH_CCCI_HDR_SIZE;
        return 0;
    }

    if (msg->buffer_type == (uint8_t)SPH_BUF_PAYLOAD) {
        if (!msg->payload_addr) {
            return -ENODEV;
        }
        /* OS4 libaudioserviceimpl.so @ 0x26f2a0: cmp w5, #0xd6b; b.lo */
        if (msg->payload_data_size > SPH_CCCI_MAX_PAYLOAD_TX) {
            return -ENOMEM;
        }
        uint32_t meta_plus_data = (uint32_t)msg->payload_data_size + SPH_CCCI_PAYLOAD_META_TX;
        modem_put_le32(out->raw + 0x00u, 0u);
        modem_put_le32(out->raw + 0x04u, meta_plus_data);
        modem_put_le32(out->raw + 0x08u, channel);
        modem_put_le16(out->raw + 0x0Cu, (uint16_t)meta_plus_data);
        modem_put_le16(out->raw + 0x0Eu, msg->msg_id);
        modem_put_le16(out->raw + 0x10u, SPH_CCCI_PAYLOAD_SYNC);
        modem_put_le16(out->raw + 0x12u, msg->payload_data_type);
        modem_put_le16(out->raw + 0x14u, msg->payload_data_size);
        if (msg->payload_data_size > 0u) {
            memcpy(out->raw + SPH_CCCI_PAYLOAD_HDR_TX, msg->payload_addr,
                   (size_t)msg->payload_data_size);
        }
        out->buffer_type = (uint8_t)SPH_BUF_PAYLOAD;
        out->wire_len = (uint16_t)(SPH_CCCI_HDR_SIZE + meta_plus_data);
        return 0;
    }

    return -EINVAL;
}

int sph_msg_to_ccci_rx_payload(const sph_msg_t *msg, uint32_t channel, sph_ccci_buf_t *out)
{
    if (!msg || !out) {
        return -EFAULT;
    }
    if (!msg->payload_addr && msg->payload_data_size > 0u) {
        return -EINVAL;
    }
    if (msg->payload_data_size > SPH_CCCI_MAX_PAYLOAD_RX) {
        return -ENOMEM;
    }
    memset(out, 0, sizeof(*out));
    uint32_t meta_plus_data = (uint32_t)msg->payload_data_size + 10u; /* 6 + idx(2) + total(2) */
    modem_put_le32(out->raw + 0x00u, 0u);
    modem_put_le32(out->raw + 0x04u, meta_plus_data);
    modem_put_le32(out->raw + 0x08u, channel);
    modem_put_le16(out->raw + 0x0Cu, (uint16_t)meta_plus_data);
    modem_put_le16(out->raw + 0x0Eu, msg->msg_id);
    modem_put_le16(out->raw + 0x10u, SPH_CCCI_PAYLOAD_SYNC);
    modem_put_le16(out->raw + 0x12u, msg->payload_data_type);
    modem_put_le16(out->raw + 0x14u, msg->payload_data_size);
    modem_put_le16(out->raw + 0x16u, msg->payload_idx);
    modem_put_le16(out->raw + 0x18u, msg->payload_total);
    if (msg->payload_data_size > 0u) {
        memcpy(out->raw + SPH_CCCI_PAYLOAD_HDR_RX, msg->payload_addr,
               (size_t)msg->payload_data_size);
    }
    out->buffer_type = (uint8_t)SPH_BUF_PAYLOAD_RX;
    out->wire_len = (uint16_t)(SPH_CCCI_HDR_SIZE + meta_plus_data);
    return 0;
}

int sph_encode_sap_sync(uint16_t msg_id, sph_ccci_buf_t *out)
{
    if (!out) {
        return -EFAULT;
    }
    memset(out, 0, sizeof(*out));
    out->raw[0] = SPH_CCCI_SAP_SYNC_BYTE;
    out->raw[1] = SPH_CCCI_SAP_SYNC_BYTE;
    modem_put_le16(out->raw + 2u, msg_id);
    out->buffer_type = (uint8_t)SPH_BUF_SAP_SYNC;
    out->wire_len = 4u;
    return 0;
}

int sph_ccci_classify_and_decode(const uint8_t *raw, size_t raw_len,
                                 sph_ccci_buf_t *scratch, sph_msg_t *out_msg)
{
    if (!raw || !scratch || !out_msg) {
        return -EFAULT;
    }
    if (raw_len == 0u || raw_len > SPH_CCCI_MAX_WIRE_LEN) {
        return -EBADMSG;
    }
    memset(out_msg, 0, sizeof(*out_msg));
    if (scratch->raw != raw) {
        memcpy(scratch->raw, raw, raw_len);
    }
    scratch->wire_len = (uint16_t)raw_len;

    /* Type 3: sAP raw sync frame starting with 0xBA, 0xBA (@ 0x26f7d4..0x26f7f0) */
    if (raw_len >= 4u &&
        scratch->raw[0] == SPH_CCCI_SAP_SYNC_BYTE &&
        scratch->raw[1] == SPH_CCCI_SAP_SYNC_BYTE) {
        scratch->buffer_type = (uint8_t)SPH_BUF_SAP_SYNC;
        out_msg->buffer_type = (uint8_t)SPH_BUF_SAP_SYNC;
        out_msg->msg_id = modem_get_le16(scratch->raw + 2u);
        return 0;
    }

    if (raw_len < SPH_CCCI_HDR_SIZE) {
        return -EBADMSG;
    }

    uint32_t data0 = modem_get_le32(scratch->raw + 0x00u);
    if (data0 == SPH_CCCI_MAILBOX_MAGIC) {
        if (raw_len != SPH_CCCI_HDR_SIZE) {
            return -EBADMSG;
        }
        scratch->buffer_type = (uint8_t)SPH_BUF_MAILBOX;
        out_msg->buffer_type = (uint8_t)SPH_BUF_MAILBOX;
        out_msg->param_16bit = modem_get_le16(scratch->raw + 0x04u);
        out_msg->msg_id = modem_get_le16(scratch->raw + 0x06u);
        out_msg->param_32bit = modem_get_le32(scratch->raw + 0x0Cu);
        return 0;
    }

    if (data0 == 0u && raw_len >= SPH_CCCI_PAYLOAD_HDR_TX) {
        uint32_t data1 = modem_get_le32(scratch->raw + 0x04u);
        uint16_t sync = modem_get_le16(scratch->raw + 0x10u);
        uint16_t dtype = modem_get_le16(scratch->raw + 0x12u);
        uint16_t dsize = modem_get_le16(scratch->raw + 0x14u);
        uint16_t mid = modem_get_le16(scratch->raw + 0x0Eu);

        if (sync != SPH_CCCI_PAYLOAD_SYNC) {
            return -EBADMSG;
        }
        /* RX payload format: +0x16 idx, +0x18 total, +0x1A payload (@ 0x26f4f4) */
        if (dsize <= SPH_CCCI_MAX_PAYLOAD_RX &&
            raw_len == (size_t)SPH_CCCI_PAYLOAD_HDR_RX + (size_t)dsize &&
            data1 == (uint32_t)dsize + 10u) {
            scratch->buffer_type = (uint8_t)SPH_BUF_PAYLOAD_RX;
            out_msg->buffer_type = (uint8_t)SPH_BUF_PAYLOAD;
            out_msg->msg_id = mid;
            out_msg->payload_data_type = dtype;
            out_msg->payload_data_size = dsize;
            out_msg->payload_idx = modem_get_le16(scratch->raw + 0x16u);
            out_msg->payload_total = modem_get_le16(scratch->raw + 0x18u);
            out_msg->payload_addr = scratch->raw + SPH_CCCI_PAYLOAD_HDR_RX;
            return 0;
        }
        /* TX payload format: +0x16 payload (@ 0x26f378) */
        if (dsize <= SPH_CCCI_MAX_PAYLOAD_TX &&
            raw_len == (size_t)SPH_CCCI_PAYLOAD_HDR_TX + (size_t)dsize &&
            data1 == (uint32_t)dsize + SPH_CCCI_PAYLOAD_META_TX) {
            scratch->buffer_type = (uint8_t)SPH_BUF_PAYLOAD;
            out_msg->buffer_type = (uint8_t)SPH_BUF_PAYLOAD;
            out_msg->msg_id = mid;
            out_msg->payload_data_type = dtype;
            out_msg->payload_data_size = dsize;
            out_msg->payload_addr = scratch->raw + SPH_CCCI_PAYLOAD_HDR_TX;
            return 0;
        }
    }

    return -EBADMSG;
}

int sph_session_init(sph_session_t *s)
{
    if (!s) {
        return -EINVAL;
    }
    memset(s, 0, sizeof(*s));
    if (pthread_mutex_init(&s->lock, NULL) != 0) {
        return -ENOMEM;
    }
    s->initialized = true;
    s->ul_muted = true;
    s->dl_muted = true;
    s->call_state = SPH_CALL_IDLE;
    s->codec.sample_rate = 16000u;
    return 0;
}

void sph_session_destroy(sph_session_t *s)
{
    if (!s || !s->initialized) {
        return;
    }
    (void)pthread_mutex_destroy(&s->lock);
    modem_secure_zero(s, sizeof(*s));
}

int sph_session_request_on(sph_session_t *s, uint16_t mode, sph_ccci_buf_t *out_cmd)
{
    sph_msg_t msg;
    if (!s || !s->initialized || !out_cmd) {
        return -EINVAL;
    }
    pthread_mutex_lock(&s->lock);
    if (s->call_state != SPH_CALL_IDLE) {
        pthread_mutex_unlock(&s->lock);
        return -EBUSY;
    }
    (void)sph_config_mailbox(&msg, MSG_A2M_SPH_ON, mode, 0u);
    int rc = sph_msg_to_ccci(&msg, SPH_CCCI_CH_AUDIO_TX, out_cmd);
    if (rc == 0) {
        s->active_mode = mode;
        s->call_state = SPH_CALL_WAIT_ON_ACK;
        s->pending_ack_msg_id = MSG_A2M_SPH_ON;
    }
    pthread_mutex_unlock(&s->lock);
    return rc;
}

int sph_session_request_off(sph_session_t *s, sph_ccci_buf_t *out_cmd)
{
    sph_msg_t msg;
    if (!s || !s->initialized || !out_cmd) {
        return -EINVAL;
    }
    pthread_mutex_lock(&s->lock);
    if (s->call_state == SPH_CALL_IDLE) {
        pthread_mutex_unlock(&s->lock);
        return -EALREADY;
    }
    (void)sph_config_mailbox(&msg, MSG_A2M_SPH_OFF, 0u, 0u);
    int rc = sph_msg_to_ccci(&msg, SPH_CCCI_CH_AUDIO_TX, out_cmd);
    if (rc == 0) {
        s->fk_incall_active = false;
        s->ul_muted = true;
        s->dl_muted = true;
        s->call_state = SPH_CALL_WAIT_OFF_ACK;
        s->pending_ack_msg_id = MSG_A2M_SPH_OFF;
    }
    pthread_mutex_unlock(&s->lock);
    return rc;
}

int sph_session_request_mute(sph_session_t *s, bool ul_mute, bool dl_mute,
                             sph_ccci_buf_t *out_ul_cmd, sph_ccci_buf_t *out_dl_cmd)
{
    sph_msg_t m_ul, m_dl;
    if (!s || !s->initialized || !out_ul_cmd || !out_dl_cmd) {
        return -EINVAL;
    }
    pthread_mutex_lock(&s->lock);
    if (s->call_state != SPH_CALL_ACTIVE_UNMUTED && s->call_state != SPH_CALL_ACTIVE_MUTED) {
        pthread_mutex_unlock(&s->lock);
        return -EINVAL;
    }
    (void)sph_config_mailbox(&m_ul, MSG_A2M_MUTE_SPH_UL, ul_mute ? 1u : 0u, 0u);
    (void)sph_config_mailbox(&m_dl, MSG_A2M_MUTE_SPH_DL, dl_mute ? 1u : 0u, 0u);
    (void)sph_msg_to_ccci(&m_ul, SPH_CCCI_CH_AUDIO_TX, out_ul_cmd);
    (void)sph_msg_to_ccci(&m_dl, SPH_CCCI_CH_AUDIO_TX, out_dl_cmd);
    s->ul_muted = ul_mute;
    s->dl_muted = dl_mute;
    s->call_state = (ul_mute || dl_mute) ? SPH_CALL_ACTIVE_MUTED : SPH_CALL_ACTIVE_UNMUTED;
    pthread_mutex_unlock(&s->lock);
    return 0;
}

int sph_session_on_rx_msg(sph_session_t *s, const sph_msg_t *msg,
                          bool from_sap, sph_ccci_buf_t *out_reply,
                          bool *out_has_reply, bool *out_codec_updated,
                          bool *out_reset_occurred)
{
    if (!s || !s->initialized || !msg) {
        return -EINVAL;
    }
    if (out_has_reply) {
        *out_has_reply = false;
    }
    if (out_codec_updated) {
        *out_codec_updated = false;
    }
    if (out_reset_occurred) {
        *out_reset_occurred = false;
    }

    pthread_mutex_lock(&s->lock);

    if (from_sap && msg->buffer_type == (uint8_t)SPH_BUF_SAP_SYNC) {
        s->sap_alive = true;
        if (msg->msg_id == MSG_M2A_MD_ALIVE && out_reply && out_has_reply) {
            (void)sph_encode_sap_sync(MSG_A2M_MD_ALIVE_ACK, out_reply);
            *out_has_reply = true;
        } else if (msg->msg_id == MSG_M2A_MD_RESET) {
            s->md_reset_cnt++;
            s->fk_incall_active = false;
            s->ul_muted = true;
            s->dl_muted = true;
            s->pending_ack_msg_id = 0u;
            s->call_state = SPH_CALL_IDLE;
            if (out_reset_occurred) {
                *out_reset_occurred = true;
            }
            if (out_reply && out_has_reply) {
                (void)sph_encode_sap_sync(MSG_A2M_MD_RESET_ACK, out_reply);
                *out_has_reply = true;
            }
        }
        pthread_mutex_unlock(&s->lock);
        return 0;
    }

    /* Control messages verified in processModemControlMessage @ 0x26d534 */
    if (msg->msg_id == MSG_M2A_MD_ALIVE) {
        s->md_alive = true;
        s->md_alive_cnt++;
        if (out_reply && out_has_reply) {
            sph_msg_t ack;
            (void)sph_config_mailbox(&ack, MSG_A2M_MD_ALIVE_ACK, 0u, 0u);
            (void)sph_msg_to_ccci(&ack, SPH_CCCI_CH_AUDIO_TX, out_reply);
            *out_has_reply = true;
        }
        pthread_mutex_unlock(&s->lock);
        return 0;
    }

    if (msg->msg_id == MSG_M2A_MD_RESET) {
        /* Anti-deadlock clean reset: next call open starts fresh without stale ACK wait */
        s->md_reset_cnt++;
        s->fk_incall_active = false;
        s->ul_muted = true;
        s->dl_muted = true;
        s->pending_ack_msg_id = 0u;
        s->call_state = SPH_CALL_IDLE;
        if (out_reset_occurred) {
            *out_reset_occurred = true;
        }
        if (out_reply && out_has_reply) {
            sph_msg_t ack;
            (void)sph_config_mailbox(&ack, MSG_A2M_MD_RESET_ACK, 0u, 0u);
            (void)sph_msg_to_ccci(&ack, SPH_CCCI_CH_AUDIO_TX, out_reply);
            *out_has_reply = true;
        }
        pthread_mutex_unlock(&s->lock);
        return 0;
    }

    if (msg->msg_id == MSG_M2A_NETWORK_CODEC_INFO) {
        sph_decode_codec_info(msg->param_16bit, &s->codec);
        if (out_codec_updated) {
            *out_codec_updated = true;
        }
        pthread_mutex_unlock(&s->lock);
        return 0;
    }

    /* Downlink speech/PCM payload frame (only count when active & DL unmuted) */
    if (msg->buffer_type == (uint8_t)SPH_BUF_PAYLOAD && msg->msg_id == MSG_M2A_SPH_DL_FRAME) {
        if (s->fk_incall_active && !s->dl_muted) {
            s->dl_frames_rx++;
            s->dl_bytes_rx += (uint64_t)msg->payload_data_size;
        }
        pthread_mutex_unlock(&s->lock);
        return 0;
    }

    /* Paired ACK progression preventing silent-call hang (UL 0x2F08 + DL 0x2F0A) */
    if (s->pending_ack_msg_id != 0u && sph_is_md_ack_back(msg->msg_id)) {
        if (!sph_is_ack_in_pair(s->pending_ack_msg_id, msg->msg_id)) {
            s->ack_mismatch_cnt++;
            pthread_mutex_unlock(&s->lock);
            return -EPROTO;
        }
        if (s->call_state == SPH_CALL_WAIT_ON_ACK && msg->msg_id == MSG_M2A_SPH_ON_ACK) {
            if (!out_reply || !out_has_reply) {
                pthread_mutex_unlock(&s->lock);
                return -EINVAL;
            }
            /* Step 1: emit UL unmute (0x2F08 param16=0) */
            s->call_state = SPH_CALL_WAIT_UNMUTE_ACK;
            s->pending_ack_msg_id = MSG_A2M_MUTE_SPH_UL;
            sph_msg_t um;
            (void)sph_config_mailbox(&um, MSG_A2M_MUTE_SPH_UL, 0u, 0u);
            (void)sph_msg_to_ccci(&um, SPH_CCCI_CH_AUDIO_TX, out_reply);
            *out_has_reply = true;
        } else if (s->call_state == SPH_CALL_WAIT_UNMUTE_ACK &&
                   msg->msg_id == MSG_M2A_MUTE_SPH_UL_ACK) {
            if (!out_reply || !out_has_reply) {
                pthread_mutex_unlock(&s->lock);
                return -EINVAL;
            }
            /* Step 2: emit DL unmute (0x2F0A param16=0) so DL is genuinely unmuted */
            s->ul_muted = false;
            s->call_state = SPH_CALL_WAIT_DL_UNMUTE_ACK;
            s->pending_ack_msg_id = MSG_A2M_MUTE_SPH_DL;
            sph_msg_t dm;
            (void)sph_config_mailbox(&dm, MSG_A2M_MUTE_SPH_DL, 0u, 0u);
            (void)sph_msg_to_ccci(&dm, SPH_CCCI_CH_AUDIO_TX, out_reply);
            *out_has_reply = true;
        } else if (s->call_state == SPH_CALL_WAIT_DL_UNMUTE_ACK &&
                   msg->msg_id == MSG_M2A_MUTE_SPH_DL_ACK) {
            s->pending_ack_msg_id = 0u;
            s->ul_muted = false;
            s->dl_muted = false;
            s->fk_incall_active = true;
            s->call_state = SPH_CALL_ACTIVE_UNMUTED;
        } else if (s->call_state == SPH_CALL_WAIT_OFF_ACK &&
                   msg->msg_id == MSG_M2A_SPH_OFF_ACK) {
            s->pending_ack_msg_id = 0u;
            s->fk_incall_active = false;
            s->ul_muted = true;
            s->dl_muted = true;
            s->call_state = SPH_CALL_IDLE;
        }
    }

    pthread_mutex_unlock(&s->lock);
    return 0;
}

int sph_session_prepare_ul_frame(sph_session_t *s, const uint8_t *pcm, uint16_t len,
                                 uint16_t data_type, sph_ccci_buf_t *out_frame)
{
    sph_msg_t msg;
    if (!s || !s->initialized || !pcm || len == 0u || len > SPH_CCCI_MAX_PAYLOAD_TX || !out_frame) {
        return -EINVAL;
    }
    pthread_mutex_lock(&s->lock);
    /* Allow UL audio whenever call is active and UL itself is unmuted (DL mute must not block UL) */
    bool is_active = (s->call_state == SPH_CALL_ACTIVE_UNMUTED ||
                      s->call_state == SPH_CALL_ACTIVE_MUTED);
    if (!is_active || s->ul_muted || !s->fk_incall_active) {
        s->silent_guard_trips++;
        pthread_mutex_unlock(&s->lock);
        return -EPIPE;
    }
    (void)sph_config_payload(&msg, MSG_A2M_SPH_UL_FRAME, data_type, pcm, len);
    int rc = sph_msg_to_ccci(&msg, SPH_CCCI_CH_AUDIO_TX, out_frame);
    if (rc == 0) {
        s->ul_frames_tx++;
        s->ul_bytes_tx += (uint64_t)len;
    }
    pthread_mutex_unlock(&s->lock);
    return rc;
}

void sph_session_uncount_ul_frame(sph_session_t *s, uint16_t len)
{
    if (!s || !s->initialized) {
        return;
    }
    pthread_mutex_lock(&s->lock);
    if (s->ul_frames_tx > 0u) {
        s->ul_frames_tx--;
    }
    if (s->ul_bytes_tx >= (uint64_t)len) {
        s->ul_bytes_tx -= (uint64_t)len;
    }
    pthread_mutex_unlock(&s->lock);
}

void sph_session_cancel_pending_on(sph_session_t *s)
{
    if (!s || !s->initialized) {
        return;
    }
    pthread_mutex_lock(&s->lock);
    if (s->call_state == SPH_CALL_WAIT_ON_ACK) {
        s->call_state = SPH_CALL_IDLE;
        s->pending_ack_msg_id = 0u;
    }
    pthread_mutex_unlock(&s->lock);
}

void sph_session_restore_mute(sph_session_t *s, bool prev_ul, bool prev_dl,
                              sph_call_state_t prev_state)
{
    if (!s || !s->initialized) {
        return;
    }
    pthread_mutex_lock(&s->lock);
    s->ul_muted = prev_ul;
    s->dl_muted = prev_dl;
    s->call_state = prev_state;
    pthread_mutex_unlock(&s->lock);
}

bool sph_session_is_dl_unmuted(sph_session_t *s)
{
    bool ok;
    if (!s || !s->initialized) {
        return false;
    }
    pthread_mutex_lock(&s->lock);
    ok = s->fk_incall_active && !s->dl_muted;
    pthread_mutex_unlock(&s->lock);
    return ok;
}

bool sph_session_is_audio_flowing_ready(sph_session_t *s)
{
    bool ok;
    if (!s || !s->initialized) {
        return false;
    }
    pthread_mutex_lock(&s->lock);
    ok = (s->call_state == SPH_CALL_ACTIVE_UNMUTED) &&
         !s->ul_muted && !s->dl_muted && s->fk_incall_active;
    pthread_mutex_unlock(&s->lock);
    return ok;
}

sph_call_state_t sph_session_get_state(sph_session_t *s)
{
    sph_call_state_t st;
    if (!s || !s->initialized) {
        return SPH_CALL_IDLE;
    }
    pthread_mutex_lock(&s->lock);
    st = s->call_state;
    pthread_mutex_unlock(&s->lock);
    return st;
}

void sph_session_on_link_down(sph_session_t *s)
{
    if (!s || !s->initialized) {
        return;
    }
    pthread_mutex_lock(&s->lock);
    s->md_alive = false;
    s->fk_incall_active = false;
    s->ul_muted = true;
    s->dl_muted = true;
    s->pending_ack_msg_id = 0u;
    s->call_state = SPH_CALL_IDLE;
    pthread_mutex_unlock(&s->lock);
}

void sph_session_on_sap_down(sph_session_t *s)
{
    if (!s || !s->initialized) {
        return;
    }
    pthread_mutex_lock(&s->lock);
    s->sap_alive = false;
    pthread_mutex_unlock(&s->lock);
}

void sph_session_on_mipc6_down(sph_session_t *s)
{
    if (!s || !s->initialized) {
        return;
    }
    pthread_mutex_lock(&s->lock);
    s->mipc6_synced = false;
    pthread_mutex_unlock(&s->lock);
}
