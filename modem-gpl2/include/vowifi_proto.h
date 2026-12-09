/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * vowifi_proto.h - Independent VoWiFi (WFC_* + ePDG RFC 7296 IKEv2 / IPsec XFRM)
 * control-plane state machine, 28B IKEv2 wire codec, and MTK T800 MIPC bridge.
 *
 * Strictly GPL-2.0-only standalone C11 module inside modem-gpl2/ (mere
 * aggregation; compiled into standalone executables only, zero .so/.a).
 * Pure control plane: zero hardcoded cryptographic keys or operator secrets.
 */
#ifndef XRING_MODEM_VOWIFI_PROTO_H
#define XRING_MODEM_VOWIFI_PROTO_H

#include "mipc_proto.h"

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* RFC 7296 IKEv2 wire constants */
#define IKEV2_HDR_SIZE                  28u
#define IKEV2_PAYLOAD_HDR_SIZE          4u
#define IKEV2_NATT_MARKER_SIZE          4u
#define IKEV2_MAX_MSG_LEN               65536u
#define IKEV2_MAX_PAYLOADS              32u
#define IKEV2_VERSION_2_0               0x20u
#define IKEV2_MAJOR_VERSION             2u

/* IKEv2 Header Flags (RFC 7296 Sec. 3.1) */
#define IKEV2_FLAG_INITIATOR            0x08u
#define IKEV2_FLAG_VERSION              0x10u
#define IKEV2_FLAG_RESPONSE             0x20u
#define IKEV2_FLAG_VALID_MASK           (IKEV2_FLAG_INITIATOR | IKEV2_FLAG_VERSION | IKEV2_FLAG_RESPONSE)

/* IKEv2 Generic Payload Header Flags (RFC 7296 Sec. 3.2) */
#define IKEV2_PAYLOAD_FLAG_CRITICAL     0x80u

/* IKEv2 Exchange Types (RFC 7296 Sec. 3.1) */
enum ikev2_exchange_type {
    IKEV2_EXCH_SA_INIT         = 34u,
    IKEV2_EXCH_AUTH            = 35u,
    IKEV2_EXCH_CREATE_CHILD_SA = 36u,
    IKEV2_EXCH_INFORMATIONAL   = 37u
};

/* IKEv2 Payload Types (RFC 7296 Sec. 3.2 + RFC 7383 SKF) */
enum ikev2_payload_type {
    IKEV2_PL_NONE     = 0u,
    IKEV2_PL_SA       = 33u,
    IKEV2_PL_KE       = 34u,
    IKEV2_PL_IDI      = 35u,
    IKEV2_PL_IDR      = 36u,
    IKEV2_PL_CERT     = 37u,
    IKEV2_PL_CERTREQ  = 38u,
    IKEV2_PL_AUTH     = 39u,
    IKEV2_PL_NONCE    = 40u,
    IKEV2_PL_NOTIFY   = 41u,
    IKEV2_PL_DELETE   = 42u,
    IKEV2_PL_VENDOR   = 43u,
    IKEV2_PL_TSI      = 44u,
    IKEV2_PL_TSR      = 45u,
    IKEV2_PL_SK       = 46u,
    IKEV2_PL_CP       = 47u,
    IKEV2_PL_EAP      = 48u,
    IKEV2_PL_SKF      = 53u
};

/* Common RFC 7296 Notify Message Types */
enum ikev2_notify_type {
    IKEV2_N_UNSUPPORTED_CRITICAL_PAYLOAD = 1u,
    IKEV2_N_INVALID_IKE_SPI              = 4u,
    IKEV2_N_INVALID_MAJOR_VERSION        = 5u,
    IKEV2_N_INVALID_SYNTAX               = 7u,
    IKEV2_N_NO_PROPOSAL_CHOSEN           = 14u,
    IKEV2_N_INVALID_KE_PAYLOAD           = 17u,
    IKEV2_N_AUTHENTICATION_FAILED        = 24u,
    IKEV2_N_NAT_DETECTION_SOURCE_IP      = 16388u,
    IKEV2_N_NAT_DETECTION_DESTINATION_IP = 16389u,
    IKEV2_N_COOKIE                       = 16390u,
    IKEV2_N_MOBIKE_SUPPORTED             = 16396u,
    IKEV2_N_UPDATE_SA_ADDRESSES          = 16400u,
    IKEV2_N_DEVICE_IDENTITY              = 41101u
};

/* Logical representation of 28-byte IKEv2 header (host order after decode) */
typedef struct __attribute__((packed)) {
    uint64_t init_spi;      /* +0x00 (BE on wire) */
    uint64_t resp_spi;      /* +0x08 (BE on wire) */
    uint8_t  next_payload;  /* +0x10 */
    uint8_t  version;       /* +0x11 (0x20 = v2.0) */
    uint8_t  exchange_type; /* +0x12 (34..37) */
    uint8_t  flags;         /* +0x13 (I=0x08, V=0x10, R=0x20) */
    uint32_t msg_id;        /* +0x14 (BE on wire) */
    uint32_t length;        /* +0x18 (BE on wire, >= 28) */
} ikev2_hdr_t;

_Static_assert(sizeof(ikev2_hdr_t) == IKEV2_HDR_SIZE,
               "ikev2_hdr_t must be exactly 28 bytes");
_Static_assert(offsetof(ikev2_hdr_t, init_spi) == 0x00u, "init_spi @ 0x00");
_Static_assert(offsetof(ikev2_hdr_t, resp_spi) == 0x08u, "resp_spi @ 0x08");
_Static_assert(offsetof(ikev2_hdr_t, next_payload) == 0x10u, "next_payload @ 0x10");
_Static_assert(offsetof(ikev2_hdr_t, version) == 0x11u, "version @ 0x11");
_Static_assert(offsetof(ikev2_hdr_t, exchange_type) == 0x12u, "exchange_type @ 0x12");
_Static_assert(offsetof(ikev2_hdr_t, flags) == 0x13u, "flags @ 0x13");
_Static_assert(offsetof(ikev2_hdr_t, msg_id) == 0x14u, "msg_id @ 0x14");
_Static_assert(offsetof(ikev2_hdr_t, length) == 0x18u, "length @ 0x18");

/* 4-byte generic payload header */
typedef struct {
    uint8_t  next_payload; /* +0x00 */
    uint8_t  flags;        /* +0x01 (bit7 = critical) */
    uint16_t length;       /* +0x02 (BE on wire, >= 4) */
} ikev2_payload_hdr_t;

_Static_assert(sizeof(ikev2_payload_hdr_t) == IKEV2_PAYLOAD_HDR_SIZE,
               "ikev2_payload_hdr_t must be exactly 4 bytes");
_Static_assert(offsetof(ikev2_payload_hdr_t, next_payload) == 0x00u, "pl.next @ 0x00");
_Static_assert(offsetof(ikev2_payload_hdr_t, flags) == 0x01u, "pl.flags @ 0x01");
_Static_assert(offsetof(ikev2_payload_hdr_t, length) == 0x02u, "pl.len @ 0x02");

typedef struct {
    uint8_t        type;
    uint8_t        next_payload;
    uint8_t        flags;
    bool           critical;
    bool           known;
    uint16_t       wire_len; /* incl. 4B generic header */
    uint16_t       body_len; /* wire_len - 4 */
    size_t         offset;   /* byte offset in message buffer */
    const uint8_t *body;     /* points to offset + 4, NULL if body_len == 0 */
    /* Validated Notify (41) summary */
    bool           is_notify;
    uint8_t        notify_proto_id;
    uint8_t        notify_spi_size;
    uint16_t       notify_type;
    /* Validated Delete (42) summary */
    bool           is_delete;
    uint8_t        delete_proto_id;
    uint8_t        delete_spi_size;
    uint16_t       delete_num_spis;
} ikev2_payload_view_t;

typedef struct {
    ikev2_hdr_t          hdr;
    size_t               payload_count;
    ikev2_payload_view_t payloads[IKEV2_MAX_PAYLOADS];
    bool                 has_encrypted_sk;
    uint8_t              sk_inner_next_payload;
    uint8_t              unsupported_critical_type;
    uint32_t             skipped_unknown_count;
} ikev2_decoded_pkt_t;

typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   pos;
    size_t   prev_next_off; /* offset of previous next_payload byte */
    size_t   payload_count;
    bool     has_sk;
    bool     finalized;
} ikev2_builder_t;

/* Pure control-plane XFRM / IPsec tunnel descriptor (ZERO keys embedded) */
#define WFC_MAX_FQDN_LEN        96u
#define WFC_MAX_IFACE_LEN       16u
#define WFC_MAX_APN_LEN         64u
#define WFC_MTU_MIN             1280u
#define WFC_MTU_MAX             1500u
#define WFC_NATT_DEFAULT_PORT   4500u

typedef enum {
    WFC_AF_NONE = 0,
    WFC_AF_IPV4 = 4,
    WFC_AF_IPV6 = 6
} wfc_addr_family_t;

typedef enum {
    WFC_ENC_NONE              = 0,
    WFC_ENC_AES_CBC           = 12,
    WFC_ENC_AES_GCM_16        = 20,
    WFC_ENC_CHACHA20_POLY1305 = 28
} wfc_enc_alg_t;

typedef enum {
    WFC_INTEG_NONE_AEAD      = 0,
    WFC_INTEG_HMAC_SHA1_96   = 2,
    WFC_INTEG_HMAC_SHA256_128 = 12
} wfc_integ_alg_t;

typedef enum {
    WFC_DH_MODP2048 = 14,
    WFC_DH_ECP256   = 19,
    WFC_DH_ECP384   = 20
} wfc_dh_group_t;

typedef struct {
    wfc_addr_family_t outer_family;
    wfc_addr_family_t inner_family;
    uint8_t           local_outer_ip[16];
    uint8_t           remote_outer_ip[16];
    uint8_t           inner_ue_ip[16];
    uint8_t           inner_prefix_len;
    uint32_t          spi_in;
    uint32_t          spi_out;
    uint32_t          reqid;
    wfc_enc_alg_t     enc_alg;
    wfc_integ_alg_t   integ_alg;
    wfc_dh_group_t    dh_group;
    uint16_t          enc_key_bits; /* metadata only: 128 or 256 */
    bool              natt_enabled;
    uint16_t          natt_sport;
    uint16_t          natt_dport;
    uint32_t          soft_lifetime_sec;
    uint32_t          hard_lifetime_sec;
    uint16_t          mtu;
    char              iface_name[WFC_MAX_IFACE_LEN];
} wfc_xfrm_sa_desc_t;

/* VoWiFi 10-state control-plane FSM */
typedef enum {
    WFC_STATE_IDLE           = 0,
    WFC_STATE_DNS_EPDG       = 1,
    WFC_STATE_IKE_SA_INIT    = 2,
    WFC_STATE_IKE_AUTH       = 3,
    WFC_STATE_HO_WIFI_ATTACH = 4,
    WFC_STATE_REGISTERED     = 5,
    WFC_STATE_HO_LTE_TO_WIFI = 6,
    WFC_STATE_HO_WIFI_TO_LTE = 7,
    WFC_STATE_DPD_RECOVERY   = 8,
    WFC_STATE_TEARDOWN       = 9
} wfc_state_t;

typedef enum {
    WFC_MODE_WIFI_PREFERRED     = 0,
    WFC_MODE_CELLULAR_PREFERRED = 1,
    WFC_MODE_WIFI_ONLY          = 2
} wfc_mode_t;

typedef enum {
    WFC_RAT_NONE = 0,
    WFC_RAT_LTE  = 1,
    WFC_RAT_NR   = 2,
    WFC_RAT_IWLAN = 3
} wfc_rat_t;

typedef enum {
    WFC_HO_DIR_NONE        = 0,
    WFC_HO_DIR_LTE_TO_WIFI = 1,
    WFC_HO_DIR_WIFI_TO_LTE = 2
} wfc_ho_dir_t;

typedef enum {
    WFC_EV_WIFI_UPDATE     = 1,
    WFC_EV_CELL_UPDATE     = 2,
    WFC_EV_AIRPLANE_MODE   = 3,
    WFC_EV_DNS_OK          = 4,
    WFC_EV_DNS_FAIL        = 5,
    WFC_EV_IKE_INIT_OK     = 6,
    WFC_EV_IKE_INIT_FAIL   = 7,
    WFC_EV_IKE_AUTH_OK     = 8,
    WFC_EV_IKE_AUTH_FAIL   = 9,
    WFC_EV_WIFI_ATTACH_OK  = 10,
    WFC_EV_WIFI_ATTACH_FAIL = 11,
    WFC_EV_HO_COMPLETE     = 12,
    WFC_EV_HO_FAIL         = 13,
    WFC_EV_EMERGENCY_START = 14,
    WFC_EV_EMERGENCY_END   = 15,
    WFC_EV_DPD_TRIGGER     = 16,
    WFC_EV_DPD_RSP         = 17,
    WFC_EV_TEARDOWN_REQ    = 18,
    WFC_EV_TEARDOWN_DONE   = 19,
    WFC_EV_TICK            = 20,
    WFC_EV_SET_ENABLED     = 21
} wfc_event_type_t;

/* Action bitmask returned from wfc_fsm_step() */
#define WFC_ACT_NONE                    0u
#define WFC_ACT_START_DNS               (1u << 0)
#define WFC_ACT_SEND_IKE_INIT           (1u << 1)
#define WFC_ACT_SEND_IKE_AUTH           (1u << 2)
#define WFC_ACT_SEND_MIPC_ATTACH        (1u << 3)
#define WFC_ACT_SEND_MIPC_REG_NTF       (1u << 4)
#define WFC_ACT_SEND_MIPC_HO_L2W        (1u << 5)
#define WFC_ACT_SEND_MIPC_HO_W2L        (1u << 6)
#define WFC_ACT_SEND_NATT_KEEPALIVE     (1u << 7)
#define WFC_ACT_SEND_DPD_REQ            (1u << 8)
#define WFC_ACT_SEND_IKE_DELETE         (1u << 9)
#define WFC_ACT_INSTALL_XFRM            (1u << 10)
#define WFC_ACT_REMOVE_XFRM             (1u << 11)
#define WFC_ACT_EMERGENCY_CELL_FALLBACK (1u << 12)

#define WFC_RSSI_MIN_DBM                (-120)
#define WFC_RSSI_MAX_DBM                (-20)
#define WFC_RSSI_MIN_HYST_DB            3
#define WFC_RSRP_MIN_DBM                (-140)
#define WFC_RSRP_MAX_DBM                (-44)

typedef struct {
    bool       wfc_enabled;
    wfc_mode_t mode;
    uint8_t    sim_ps_id;
    int16_t    wifi_rssi_enter_dbm;   /* default -65 */
    int16_t    wifi_rssi_exit_dbm;    /* default -75 (strictly enter >= exit + 3) */
    int16_t    cell_rsrp_poor_dbm;    /* default -110 */
    int16_t    cell_rsrp_good_dbm;    /* default -100 (strictly good > poor) */
    uint32_t   ho_dwell_ms;           /* default 5000 */
    uint32_t   natt_keepalive_ms;     /* default 20000 */
    uint32_t   dpd_interval_ms;       /* default 30000 */
    uint32_t   dpd_base_backoff_ms;   /* default 2000 */
    uint32_t   dpd_max_backoff_ms;    /* default 60000 */
    uint8_t    dpd_max_retries;       /* default 4 (1..10) */
    uint32_t   step_timeout_ms;       /* default 10000 */
    bool       airplane_mode_allow_wfc;
    bool       emergency_allow_fallback;
    char       mcc[4];                /* 3 ASCII digits, default "001" */
    char       mnc[4];                /* 2 or 3 ASCII digits, default "001" */
} wfc_config_t;

typedef struct {
    wfc_event_type_t   type;
    uint64_t           now_ms;
    bool               flag;          /* connected / available / airplane / enabled / natt */
    bool               ims_on_cell;   /* for WFC_EV_CELL_UPDATE */
    int16_t            signal_dbm;    /* rssi_dbm or rsrp_dbm */
    wfc_rat_t          cell_rat;
    uint8_t            pdn_id;
    uint16_t           cause;
    uint64_t           init_spi;
    uint64_t           resp_spi;
    const wfc_xfrm_sa_desc_t *xfrm_sa; /* optional for IKE_AUTH_OK */
} wfc_event_t;

typedef struct {
    wfc_state_t prev_state;
    wfc_state_t new_state;
    uint32_t    actions;
    uint32_t    next_backoff_ms;
    uint16_t    last_cause;
    bool        emergency_epdg;
    char        epdg_fqdn[WFC_MAX_FQDN_LEN];
} wfc_step_result_t;

typedef struct {
    wfc_state_t        state;
    bool               wifi_connected;
    int16_t            wifi_rssi_dbm;
    bool               cell_available;
    int16_t            cell_rsrp_dbm;
    bool               ims_on_cell;
    wfc_rat_t          cell_rat;
    bool               airplane_mode;
    bool               emergency_active;
    bool               emergency_epdg;
    bool               natt_detected;
    bool               xfrm_installed;
    uint8_t            pdn_id;
    uint8_t            dpd_retry_count;
    uint32_t           ike_msg_id;
    uint32_t           keepalive_seq;
    uint64_t           init_spi;
    uint64_t           resp_spi;
    uint64_t           last_now_ms;
    uint64_t           state_enter_ms;
    uint64_t           last_ho_ms;
    uint64_t           step_deadline_ms;
    uint64_t           next_keepalive_ms;
    uint64_t           next_dpd_ms;
    char               epdg_fqdn[WFC_MAX_FQDN_LEN];
    uint64_t           transitions;
    uint64_t           ho_l2w_count;
    uint64_t           ho_w2l_count;
    uint64_t           ho_suppressed_hysteresis;
    uint64_t           ho_suppressed_dwell;
    uint64_t           dpd_sent;
    uint64_t           dpd_recovered;
    uint64_t           dpd_failed;
    uint64_t           natt_keepalives_sent;
    uint64_t           emergency_fallbacks;
} wfc_snapshot_t;

typedef struct {
    pthread_mutex_t    lock;
    bool               initialized;
    wfc_config_t       cfg;
    wfc_snapshot_t     st;
    bool               has_ho_history;
    bool               pending_l2w;
    bool               teardown_to_cell_fallback;
    wfc_xfrm_sa_desc_t active_sa;
} wfc_fsm_t;

/*
 * MTK T800 MIPC WFC_* message IDs inside verified 0x0B00..0x0B09 block
 * plus unsolicited IND 0x4B00..0x4B03 (txid=0xFFFF).
 * Sub-opcode & TLV key assignments are [INDEPENDENT / PENDING-L4].
 */
enum wfc_mipc_msg_id {
    MIPC_WFC_SET_CONFIG_REQ  = 0x0B00u,
    MIPC_WFC_GET_CONFIG_REQ  = 0x0B01u,
    MIPC_WFC_REG_NOTIFY_REQ  = 0x0B02u,
    MIPC_WFC_HANDOVER_REQ    = 0x0B03u,
    MIPC_WFC_PDN_ACT_REQ     = 0x0B04u,
    MIPC_WFC_PDN_DEACT_REQ   = 0x0B05u,
    MIPC_WFC_WIFI_STATUS_REQ = 0x0B06u,
    MIPC_WFC_KEEPALIVE_REQ   = 0x0B07u,
    MIPC_WFC_EMERGENCY_REQ   = 0x0B08u,
    MIPC_WFC_DPD_STATUS_REQ  = 0x0B09u,
    MIPC_WFC_REG_STATE_IND   = 0x4B00u,
    MIPC_WFC_HANDOVER_IND    = 0x4B01u,
    MIPC_WFC_PDN_STATE_IND   = 0x4B02u,
    MIPC_WFC_HEARTBEAT_IND   = 0x4B03u
};

enum wfc_mipc_tlv_key {
    WFC_TLV_STATE       = 0x0001u,
    WFC_TLV_FLAG        = 0x0002u,
    WFC_TLV_RAT         = 0x0003u,
    WFC_TLV_NATT        = 0x0004u,
    WFC_TLV_INIT_SPI    = 0x0005u,
    WFC_TLV_RESP_SPI    = 0x0006u,
    WFC_TLV_FQDN        = 0x0007u,
    WFC_TLV_HO_DIR      = 0x0010u,
    WFC_TLV_PDN_ID      = 0x0011u,
    WFC_TLV_CAUSE       = 0x0012u,
    WFC_TLV_RSSI_DBM    = 0x0013u,
    WFC_TLV_RSRP_DBM    = 0x0014u,
    WFC_TLV_ADDR_FAMILY = 0x0020u,
    WFC_TLV_PREFIX_LEN  = 0x0021u,
    WFC_TLV_EMERGENCY   = 0x0022u,
    WFC_TLV_MTU         = 0x0023u,
    WFC_TLV_INNER_IP    = 0x0024u,
    WFC_TLV_APN         = 0x0025u,
    WFC_TLV_SEQ         = 0x0030u,
    WFC_TLV_INTERVAL_MS = 0x0031u
};

typedef struct {
    wfc_state_t state;
    bool        registered;
    wfc_rat_t   rat;
    bool        natt_enabled;
    uint64_t    init_spi;
    uint64_t    resp_spi;
    char        epdg_fqdn[WFC_MAX_FQDN_LEN];
} wfc_mipc_reg_msg_t;

typedef struct {
    wfc_ho_dir_t direction;
    uint8_t      pdn_id;
    uint16_t     cause;
    int16_t      rssi_dbm;
    int16_t      rsrp_dbm;
} wfc_mipc_ho_msg_t;

typedef struct {
    uint8_t           pdn_id;
    bool              active;
    wfc_addr_family_t family;
    uint8_t           prefix_len;
    bool              emergency;
    uint16_t          mtu;
    uint8_t           inner_ip[16];
    char              apn[WFC_MAX_APN_LEN];
} wfc_mipc_pdn_msg_t;

typedef struct {
    uint32_t    seq;
    wfc_state_t state;
    bool        natt_enabled;
    uint32_t    interval_ms;
} wfc_mipc_keepalive_msg_t;

/* RFC 7296 IKEv2 codec API */
bool ikev2_payload_type_known(uint8_t ptype);
int  ikev2_decode_header(const uint8_t *buf, size_t len, ikev2_hdr_t *out_hdr);
int  ikev2_decode_packet(const uint8_t *buf, size_t len, ikev2_decoded_pkt_t *out_pkt);

int  ikev2_builder_init(ikev2_builder_t *b, uint8_t *buf, size_t cap,
                        uint64_t init_spi, uint64_t resp_spi,
                        uint8_t exchange_type, uint8_t flags, uint32_t msg_id);
int  ikev2_builder_add_payload(ikev2_builder_t *b, uint8_t payload_type,
                               bool critical, const uint8_t *body, uint16_t body_len);
int  ikev2_builder_add_notify(ikev2_builder_t *b, bool critical,
                              uint8_t proto_id, const uint8_t *spi, uint8_t spi_size,
                              uint16_t notify_type, const uint8_t *data, uint16_t data_len);
int  ikev2_builder_add_delete(ikev2_builder_t *b, bool critical,
                              uint8_t proto_id, uint8_t spi_size,
                              uint16_t num_spis, const uint8_t *spis_bytes);
int  ikev2_builder_add_sk(ikev2_builder_t *b, uint8_t inner_next_payload,
                          const uint8_t *enc_body, uint16_t enc_len);
int  ikev2_builder_finish(ikev2_builder_t *b, size_t *out_total_len);

/* NAT-T UDP/4500 Non-ESP marker framing (rejects overlapping buffers) */
int  ikev2_natt_wrap(const uint8_t *ike_pkt, size_t ike_len,
                     uint8_t *out_buf, size_t out_cap, size_t *out_len);
int  ikev2_natt_unwrap(const uint8_t *udp_payload, size_t udp_len,
                       const uint8_t **out_ike_ptr, size_t *out_ike_len);

/* XFRM SA control descriptor & ePDG FQDN */
int  wfc_xfrm_sa_validate(const wfc_xfrm_sa_desc_t *sa);
int  wfc_build_epdg_fqdn(const char *mcc, const char *mnc, bool emergency,
                         char *out_buf, size_t out_cap);

/* VoWiFi thread-safe control-plane FSM */
void wfc_config_default(wfc_config_t *cfg);
int  wfc_config_validate(const wfc_config_t *cfg);
int  wfc_fsm_init(wfc_fsm_t *fsm, const wfc_config_t *cfg, uint64_t now_ms);
void wfc_fsm_destroy(wfc_fsm_t *fsm);
int  wfc_fsm_step(wfc_fsm_t *fsm, const wfc_event_t *ev, wfc_step_result_t *out_res);
int  wfc_fsm_snapshot(wfc_fsm_t *fsm, wfc_snapshot_t *out_snap);
bool wfc_fsm_next_deadline_ms(wfc_fsm_t *fsm, uint64_t *out_deadline_ms);
uint32_t wfc_calc_dpd_backoff_ms(uint32_t base_ms, uint32_t max_ms, uint8_t retry_idx);

/* T800 MIPC WFC_* 16B header + 8B-aligned TLV bridge */
int wfc_mipc_encode_reg_notify(uint8_t sim_ps_id, uint16_t txid, bool as_ind,
                               const wfc_mipc_reg_msg_t *msg,
                               uint8_t *out_buf, size_t out_cap, size_t *out_len);
int wfc_mipc_decode_reg_notify(const uint8_t *buf, size_t len,
                               wfc_mipc_reg_msg_t *out_msg, mipc_wire_hdr_t *out_hdr);

int wfc_mipc_encode_handover(uint8_t sim_ps_id, uint16_t txid, bool as_ind,
                             const wfc_mipc_ho_msg_t *msg,
                             uint8_t *out_buf, size_t out_cap, size_t *out_len);
int wfc_mipc_decode_handover(const uint8_t *buf, size_t len,
                             wfc_mipc_ho_msg_t *out_msg, mipc_wire_hdr_t *out_hdr);

int wfc_mipc_encode_pdn_state(uint8_t sim_ps_id, uint16_t txid, bool as_ind,
                              const wfc_mipc_pdn_msg_t *msg,
                              uint8_t *out_buf, size_t out_cap, size_t *out_len);
int wfc_mipc_decode_pdn_state(const uint8_t *buf, size_t len,
                              wfc_mipc_pdn_msg_t *out_msg, mipc_wire_hdr_t *out_hdr);

int wfc_mipc_encode_keepalive(uint8_t sim_ps_id, uint16_t txid, bool as_ind,
                              const wfc_mipc_keepalive_msg_t *msg,
                              uint8_t *out_buf, size_t out_cap, size_t *out_len);
int wfc_mipc_decode_keepalive(const uint8_t *buf, size_t len,
                              wfc_mipc_keepalive_msg_t *out_msg, mipc_wire_hdr_t *out_hdr);

/* Human-readable enum names */
const char *ikev2_exchange_name(uint8_t exch);
const char *ikev2_payload_name(uint8_t ptype);
const char *wfc_state_name(wfc_state_t st);
const char *wfc_mode_name(wfc_mode_t m);
const char *wfc_rat_name(wfc_rat_t r);
const char *wfc_ho_dir_name(wfc_ho_dir_t d);
const char *wfc_mipc_msg_id_name(uint16_t msg_id);

#ifdef __cplusplus
}
#endif

#endif /* XRING_MODEM_VOWIFI_PROTO_H */
