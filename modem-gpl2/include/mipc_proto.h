/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * mipc_proto.h - Independent MTK T800 MIPC (Modem IPC) wire protocol and
 * thread-safe transaction/session table.
 *
 * Wire layout verified against OS4.0.5.0 libmipc.so disassembly:
 *   - mipc_msg_init       @ 0x11bd8 : 16B header, magic=0x24541984
 *   - mipc_msg_add_tlv    @ 0x11ef0 : 4B TLV hdr, 8B alignment, len==0 => 12B body (16B total)
 *   - mipc_msg_serialize  @ 0x125f0 : max payload_len < 0xFFF0 (total <= 0xFFFF)
 *   - mipc_msg_deserialize@ 0x126ec : bounds-checked in independent impl (fixes OEM len==0 OOB)
 */
#ifndef XRING_MIPC_PROTO_H
#define XRING_MIPC_PROTO_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MIPC_MAGIC                  0x24541984u
#define MIPC_HDR_SIZE               16u
#define MIPC_TLV_HDR_SIZE           4u
#define MIPC_TLV_ALIGN              8u
#define MIPC_TLV_ARRAY_FLAG         0x8000u
#define MIPC_TLV_TYPE_MASK          0x7FFFu
/* Verified OS4.0.5.0 libmipc.so (0x11f28, 0x125bc, 0x127cc): len==0 encodes 12B array desc */
#define MIPC_TLV_ZERO_LEN_BODY_SIZE 12u
#define MIPC_TLV_ZERO_LEN_WIRE_SIZE 16u

/* Verified OS4.0.5.0 libmipc.so (0x12618): lsr w8, w2, #4; cmp w8, #0xfff; b.lo */
#define MIPC_MAX_PAYLOAD_LEN        0xFFEFu
#define MIPC_MAX_FRAME_LEN          0xFFFFu
#define MIPC_TXID_UNSOL             0xFFFFu

/* Top 2 bits of msg_id encode message class (libmipc.so 0x11c14: ubfx w9, w20, #14, #2) */
#define MIPC_MSG_CLASS_MASK         0xC000u
#define MIPC_MSG_CLASS_REQ_CNF      0x0000u
#define MIPC_MSG_CLASS_IND          0x4000u
#define MIPC_MSG_CLASS_CMD_RSP      0x8000u
#define MIPC_MSG_CLASS_NTF          0xC000u

/* Default T800 device paths (OS4.0.5.0 FINDCOM -> wwanD0MIPC4) */
#define MIPC_DEFAULT_DEV_PRIMARY    "/dev/wwanD0MIPC4"
#define MIPC_DEFAULT_DEV_SECONDARY  "/dev/wwanD0MIPC2"
#define MIPC_DEFAULT_DEV_AUDIO      "/dev/wwanD0MIPC6"
#define MIPC_DEFAULT_IPC_SOCK       "/dev/unix/socket/dijun/openmipc.sock"

#define MIPC_MAX_DECODED_TLVS       128u
#define MIPC_SESSION_MAX_SLOTS      64u
#define MIPC_MAX_SIM_SLOTS          2u

/* Verified MIPC msg_id constants (libmtkmipc-ril.so obtainMipcData audit) */
enum mipc_msg_id {
    /* System / AT / Multi-SIM */
    MIPC_SYS_AT_REQ                 = 0x0003u,
    MIPC_SYS_SET_RADIO_POWER_REQ    = 0x0005u, /* [INDEPENDENT / PENDING-L4] */
    MIPC_SYS_GET_RADIO_POWER_REQ    = 0x0007u, /* [INDEPENDENT / PENDING-L4] */
    MIPC_SYS_MULTI_SIM_CONFIG_REQ   = 0x0059u,
    MIPC_SYS_RADIO_STATE_IND        = 0x4005u, /* [INDEPENDENT / PENDING-L4] */

    /* APN */
    MIPC_APN_SET_IA_REQ             = 0x0101u,

    /* Data / PDP / ccmni* */
    MIPC_DATA_ACT_CALL_REQ          = 0x0201u,
    MIPC_DATA_DEACT_CALL_REQ        = 0x0203u,
    MIPC_DATA_GET_CALL_LIST_REQ     = 0x0205u,
    MIPC_DATA_CALL_LIST_IND         = 0x4205u, /* [INDEPENDENT / PENDING-L4] */

    /* SIM / USIM [INDEPENDENT / PENDING-L4] */
    MIPC_SIM_GET_STATUS_REQ         = 0x0301u,
    MIPC_SIM_GET_IMSI_REQ           = 0x0303u,
    MIPC_SIM_GET_ICCID_REQ          = 0x0305u,
    MIPC_SIM_STATUS_IND             = 0x4301u,

    /* Network / 5G NR */
    MIPC_NW_GET_REGISTER_STATE_REQ  = 0x0403u,
    MIPC_NW_GET_SIGNAL_REQ          = 0x0407u,
    MIPC_NW_GET_OPERATOR_REQ        = 0x0411u,
    MIPC_NW_SET_RAT_REQ             = 0x0427u,
    MIPC_NW_GET_NR_STATE_REQ        = 0x0489u,
    MIPC_NW_REG_STATE_IND           = 0x4403u, /* [INDEPENDENT / PENDING-L4] */
    MIPC_NW_SIGNAL_IND              = 0x4407u, /* [INDEPENDENT / PENDING-L4] */

    /* SMS */
    MIPC_SMS_SEND_REQ               = 0x0605u,
    MIPC_SMS_ACK_REQ                = 0x0607u, /* [INDEPENDENT / PENDING-L4] */
    MIPC_SMS_NEW_IND                = 0x4601u, /* [INDEPENDENT / PENDING-L4] */

    /* Voice Call */
    MIPC_CALL_DIAL_REQ              = 0x0901u,
    MIPC_CALL_ANSWER_REQ            = 0x0903u, /* [INDEPENDENT / PENDING-L4] */
    MIPC_CALL_HANGUP_REQ            = 0x0905u,
    MIPC_CALL_GET_LIST_REQ          = 0x0907u, /* [INDEPENDENT / PENDING-L4] */
    MIPC_CALL_STATUS_IND            = 0x4901u,

    /* IMS (MD-IMS VoNR / VoLTE) */
    MIPC_IMS_SET_CONFIG_REQ         = 0x0A00u,
    MIPC_IMS_GET_CONFIG_REQ         = 0x0A02u,
    MIPC_IMS_GET_REG_STATE_REQ      = 0x0A04u, /* [INDEPENDENT / PENDING-L4] */
    MIPC_IMS_REG_STATE_IND          = 0x4A05u,

    /* WFC (Wi-Fi Calling) */
    MIPC_WFC_BASE_REQ               = 0x0B00u,
    MIPC_WFC_MAX_REQ                = 0x0B09u,
};

/* Common TLV types used for independent helpers & IPC mapping */
enum mipc_common_tlv_type {
    MIPC_T_RESULT       = 0x0001u,
    MIPC_T_AT_STR       = 0x0001u,
    MIPC_T_SIM_MODE     = 0x0001u,
    MIPC_T_APN_NAME     = 0x0001u,
    MIPC_T_CALL_NUMBER  = 0x0001u,
    MIPC_T_CALL_ID      = 0x0002u,
    MIPC_T_CALL_MODE    = 0x0003u,
    MIPC_T_SMS_PDU      = 0x0001u,
    MIPC_T_SMS_FORMAT   = 0x0002u,
    MIPC_T_DATA_CID     = 0x0002u,
    MIPC_T_DATA_PROTO   = 0x0003u,
    MIPC_T_NW_STATE     = 0x0002u,
    MIPC_T_NW_RAT       = 0x0003u,
    MIPC_T_NW_RSRP      = 0x0004u,
    MIPC_T_IMS_REG      = 0x0001u,
};

/* 16-byte on-the-wire MIPC frame header */
typedef struct {
    uint32_t magic;       /* +0x00: 0x24541984 (LE) */
    uint32_t reserved0;   /* +0x04: 0 */
    uint8_t  sim_ps_id;   /* +0x08: SIM/PS slot id (0, 1, ...) */
    uint8_t  hdr_flags;   /* +0x09: reserved / flags (0) */
    uint16_t msg_id;      /* +0x0a: MIPC message ID */
    uint16_t txid;        /* +0x0c: transaction ID (0xFFFF for IND/NTF) */
    uint16_t payload_len; /* +0x0e: aligned TLV payload bytes (< 0xFFF0) */
} mipc_wire_hdr_t;

_Static_assert(sizeof(mipc_wire_hdr_t) == MIPC_HDR_SIZE,
               "mipc_wire_hdr_t must be exactly 16 bytes");
_Static_assert(offsetof(mipc_wire_hdr_t, magic) == 0x00u, "magic @ 0x00");
_Static_assert(offsetof(mipc_wire_hdr_t, reserved0) == 0x04u, "reserved0 @ 0x04");
_Static_assert(offsetof(mipc_wire_hdr_t, sim_ps_id) == 0x08u, "sim_ps_id @ 0x08");
_Static_assert(offsetof(mipc_wire_hdr_t, hdr_flags) == 0x09u, "hdr_flags @ 0x09");
_Static_assert(offsetof(mipc_wire_hdr_t, msg_id) == 0x0Au, "msg_id @ 0x0A");
_Static_assert(offsetof(mipc_wire_hdr_t, txid) == 0x0Cu, "txid @ 0x0C");
_Static_assert(offsetof(mipc_wire_hdr_t, payload_len) == 0x0Eu, "payload_len @ 0x0E");

/* 4-byte on-the-wire TLV prefix */
typedef struct {
    uint16_t type; /* bit15 (0x8000) = array flag; bits[14:0] = key */
    uint16_t len;  /* 0 => 12-byte mipc_tlv_array_desc_t body (16B total) */
} mipc_tlv_hdr_t;

_Static_assert(sizeof(mipc_tlv_hdr_t) == MIPC_TLV_HDR_SIZE,
               "mipc_tlv_hdr_t must be exactly 4 bytes");
_Static_assert(offsetof(mipc_tlv_hdr_t, type) == 0x00u, "tlv.type @ 0x00");
_Static_assert(offsetof(mipc_tlv_hdr_t, len) == 0x02u, "tlv.len @ 0x02");

/* 12-byte body of zero-length array descriptor TLV (total 16B on wire) */
typedef struct {
    uint32_t reserved0;  /* +0x04 in TLV */
    uint32_t reserved1;  /* +0x08 in TLV */
    uint16_t base_idx;   /* +0x0c in TLV (read at libmipc.so 0x127b4) */
    uint16_t elem_count; /* +0x0e in TLV */
} mipc_tlv_array_desc_t;

_Static_assert(sizeof(mipc_tlv_array_desc_t) == MIPC_TLV_ZERO_LEN_BODY_SIZE,
               "mipc_tlv_array_desc_t must be exactly 12 bytes");
_Static_assert(MIPC_TLV_HDR_SIZE + sizeof(mipc_tlv_array_desc_t) == MIPC_TLV_ZERO_LEN_WIRE_SIZE,
               "zero-length array TLV wire size must be 16 bytes");

/* Non-owning view into a decoded TLV inside a validated wire buffer */
typedef struct {
    uint16_t raw_type;   /* original type including 0x8000 flag */
    uint16_t key;        /* raw_type & 0x7FFF */
    uint16_t wire_len;   /* len field from header (0 for array desc) */
    uint16_t body_len;   /* actual body bytes (12 when wire_len == 0) */
    uint16_t padded_len; /* total wire bytes consumed incl. 4B hdr & padding */
    bool     is_array;   /* (raw_type & 0x8000) != 0 */
    const uint8_t *val;  /* points to +4 inside source buffer */
} mipc_tlv_view_t;

typedef struct {
    mipc_wire_hdr_t hdr;
    size_t tlv_count;
    mipc_tlv_view_t tlvs[MIPC_MAX_DECODED_TLVS];
} mipc_decoded_msg_t;

/* Streaming encoder targeting a caller-owned buffer */
typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   pos;
    bool     finalized;
} mipc_builder_t;

/* Compute exact 8-byte aligned TLV wire size (returns 0 on uint16 overflow) */
uint32_t mipc_tlv_wire_size(uint16_t wire_len);
bool mipc_msg_is_unsolicited(uint16_t msg_id);

/* Builder API (for len==0 array descriptors use mipc_builder_add_array_desc) */
int mipc_builder_init(mipc_builder_t *b, uint8_t *buf, size_t cap,
                      uint8_t sim_ps_id, uint16_t msg_id, uint16_t txid);
int mipc_builder_add_tlv(mipc_builder_t *b, uint16_t type,
                         const void *val, uint16_t len);
int mipc_builder_add_u8(mipc_builder_t *b, uint16_t type, uint8_t v);
int mipc_builder_add_u16(mipc_builder_t *b, uint16_t type, uint16_t v);
int mipc_builder_add_u32(mipc_builder_t *b, uint16_t type, uint32_t v);
int mipc_builder_add_cstr(mipc_builder_t *b, uint16_t type, const char *s);
int mipc_builder_add_array_desc(mipc_builder_t *b, uint16_t type,
                                const mipc_tlv_array_desc_t *desc);
int mipc_builder_finish(mipc_builder_t *b, size_t *out_total_len);

/* Strict decoder API (0-copy views; rejects bad magic, truncation, overflow, bad padding) */
int mipc_decode_header(const uint8_t *buf, size_t len, mipc_wire_hdr_t *out_hdr);
int mipc_decode_frame(const uint8_t *buf, size_t len, mipc_decoded_msg_t *out_msg);
const mipc_tlv_view_t *mipc_find_tlv(const mipc_decoded_msg_t *msg, uint16_t key);
const char *mipc_msg_id_name(uint16_t msg_id);

/* Thread-safe TXID & pending request session table */
typedef struct {
    bool     in_use;
    uint16_t txid;
    uint16_t msg_id;
    uint8_t  sim_ps_id;
    int      client_fd;
    uint32_t client_seq;
    uint64_t created_ms;
    uint64_t deadline_ms;
} mipc_pending_tx_t;

typedef struct {
    pthread_mutex_t lock;
    bool initialized;
    uint16_t next_txid;
    size_t active_count;
    mipc_pending_tx_t slots[MIPC_SESSION_MAX_SLOTS];
} mipc_session_table_t;

int mipc_session_init(mipc_session_table_t *tbl);
void mipc_session_destroy(mipc_session_table_t *tbl);
/* Allocates unique txid (never 0xFFFF) and inserts pending request */
int mipc_session_begin(mipc_session_table_t *tbl, uint8_t sim_ps_id, uint16_t msg_id,
                       int client_fd, uint32_t client_seq,
                       uint64_t now_ms, uint64_t timeout_ms, uint16_t *out_txid);
/* Completes and removes matching txid (rollback helper; returns 0 on hit, -ENOENT otherwise) */
int mipc_session_complete(mipc_session_table_t *tbl, uint16_t txid,
                          mipc_pending_tx_t *out_tx);
/*
 * Completes and removes a pending transaction ONLY when txid, msg_id, and
 * sim_ps_id all match the recorded request (non-unsolicited). On msg_id or
 * sim_ps_id mismatch, preserves the active slot intact and returns -EBADMSG.
 */
int mipc_session_complete_match(mipc_session_table_t *tbl, uint16_t txid,
                                uint16_t msg_id, uint8_t sim_ps_id,
                                mipc_pending_tx_t *out_tx);
/*
 * Checks whether an AT response buffer terminates with a strict canonical
 * standalone "OK" line bounded by start-of-string / CR / LF and contains no
 * error result lines (ERROR, +CME ERROR, +CMS ERROR, NO CARRIER, BUSY, etc.).
 */
bool mipc_at_response_is_ok(const char *s, size_t len);
/*
 * Checks MIPC_T_RESULT (0x0001) on a decoded response frame:
 *  - returns 0 and sets *out_code=0 on explicit success (u32==0 or strict AT "OK")
 *  - returns -EIO and sets *out_code!=0 on explicit error result / non-OK AT response
 *  - returns -ENOENT if no result TLV is present
 *  - returns -EBADMSG if result TLV is malformed or duplicated
 */
int mipc_msg_result_ok(const mipc_decoded_msg_t *msg, uint32_t *out_code);
/*
 * Validates a decoded MIPC response against expected (txid, msg_id, sim_ps_id),
 * rejecting unsolicited frames, non-zero header flags/reserved0, and optionally
 * requiring an explicit success result code via mipc_msg_result_ok().
 */
int mipc_validate_response(const mipc_decoded_msg_t *msg,
                           uint16_t expected_txid,
                           uint16_t expected_msg_id,
                           uint8_t expected_sim_ps_id,
                           bool require_ok_result,
                           uint32_t *out_result_code);
/* Expires all requests with deadline_ms <= now_ms; returns count expired */
size_t mipc_session_expire(mipc_session_table_t *tbl, uint64_t now_ms,
                           mipc_pending_tx_t *expired_out, size_t max_out);
/* Drops all requests belonging to a disconnected client_fd; returns count */
size_t mipc_session_abort_client(mipc_session_table_t *tbl, int client_fd);
/* Aborts all active requests (e.g. modem link drop); returns count */
size_t mipc_session_abort_all(mipc_session_table_t *tbl,
                              mipc_pending_tx_t *aborted_out, size_t max_out);
size_t mipc_session_active_count(mipc_session_table_t *tbl);
/* Returns true if at least one request is active and sets *out_deadline_ms */
bool mipc_session_next_deadline_ms(mipc_session_table_t *tbl, uint64_t *out_deadline_ms);

/* Unix SOCK_SEQPACKET IPC protocol magic & opcodes for openmipcd */
#define OPENMIPC_IPC_MAGIC          0x4F4D4950u /* 'OMIP' */

enum openmipc_ipc_opcode {
    OPENMIPC_IPC_PING           = 0x0001u,
    OPENMIPC_IPC_GET_STATUS     = 0x0002u,
    OPENMIPC_IPC_SUBSCRIBE_IND  = 0x0003u,
    OPENMIPC_IPC_RAW_TX         = 0x0010u, /* payload = serialized MIPC frame */
    OPENMIPC_IPC_IND_EVENT      = 0x8010u, /* daemon -> subscribed clients */
    OPENMIPC_IPC_LINK_EVENT     = 0x8011u, /* 1B: 0=down, 1=up */
};

#ifdef __cplusplus
}
#endif

#endif /* XRING_MIPC_PROTO_H */
