/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * speech_ccci_proto.h - Independent MTK T800 CCCI Speech control plane protocol
 * across /dev/wwanD0AUD, /dev/wwanD0Speech, and /dev/wwanD0MIPC6.
 *
 * Without this control plane, MIPC-only VoNR/VoLTE calls stay silent because
 * the T800 speech DSP does not link PCM frames to XRING ADSP fk-incall.
 *
 * Wire layout verified against OS4.0.5.0 libaudioserviceimpl.so disassembly:
 *   - SpeechMessengerNormal ctor         @ 0x26e840 : buf size 0x0D84 (3460 B)
 *   - openCcciDriver                     @ 0x26ec58 : /dev/wwanD0AUD
 *   - openCldma0Driver                   @ 0x26eddc : /dev/wwanD0Speech
 *   - speechMessageToCcciMessage         @ 0x26f15c : ch=0x2005, mailbox=16B, payload sync=0xA2A2, max=0x0D6A
 *   - ccciMessageToSpeechMessage         @ 0x26f3a8 : type 0=mailbox, 2=payload RX (+0x1A), 3=sAP 0xBABA
 *   - processModemControlMessage         @ 0x26d534 : 0xAF75 codec, 0xAF90 alive, 0xAFA0 reset
 *   - isAckMessageInPair                 @ 0x270c70 : 0x2Fxx <-> 0xAFxx, (req | 0x8000) == ack
 *   - getSyncType                        @ 0x27083c : rodata jump table @ 0xAA704
 *   - mipc_worker_thread                 @ 0x168200 : /dev/wwanD0MIPC6 AT/MIPC audio sideband
 */
#ifndef XRING_SPEECH_CCCI_PROTO_H
#define XRING_SPEECH_CCCI_PROTO_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SPH_DEFAULT_AUD_DEV         "/dev/wwanD0AUD"
#define SPH_DEFAULT_SPEECH_DEV      "/dev/wwanD0Speech"
#define SPH_DEFAULT_MIPC6_DEV       "/dev/wwanD0MIPC6"
#define SPH_DEFAULT_IPC_SOCK        "/dev/unix/socket/dijun/openspeech.sock"

#define SPH_CCCI_CH_AUDIO_RX        0x2004u
#define SPH_CCCI_CH_AUDIO_TX        0x2005u
#define SPH_CCCI_CH_SAP_AUD_RX      0x1028u
#define SPH_CCCI_CH_SAP_AUD_TX      0x1029u

#define SPH_CCCI_MAILBOX_MAGIC      0xFFFFFFFFu
#define SPH_CCCI_PAYLOAD_SYNC       0xA2A2u
#define SPH_CCCI_SAP_SYNC_BYTE      0xBAu
#define SPH_CCCI_SAP_SYNC_WORD      0xBABAu

#define SPH_CCCI_HDR_SIZE           16u
#define SPH_CCCI_PAYLOAD_META_TX    6u
#define SPH_CCCI_PAYLOAD_HDR_TX     22u     /* 0x16 */
#define SPH_CCCI_PAYLOAD_HDR_RX     26u     /* 0x1A */
#define SPH_CCCI_MAX_WIRE_LEN       0x0D80u /* 3456 bytes */
#define SPH_CCCI_BUF_STRUCT_SIZE    0x0D84u /* 3460 bytes */
#define SPH_CCCI_MAX_PAYLOAD_TX     0x0D6Au /* 3434 bytes (3456 - 22) */
#define SPH_CCCI_MAX_PAYLOAD_RX     0x0D66u /* 3430 bytes (3456 - 26) */

_Static_assert(SPH_CCCI_HDR_SIZE + SPH_CCCI_PAYLOAD_META_TX == SPH_CCCI_PAYLOAD_HDR_TX,
               "TX payload header size mismatch");
_Static_assert(SPH_CCCI_PAYLOAD_HDR_TX + SPH_CCCI_MAX_PAYLOAD_TX == SPH_CCCI_MAX_WIRE_LEN,
               "TX max wire length must equal 0x0D80 (3456 bytes)");
_Static_assert(SPH_CCCI_PAYLOAD_HDR_RX + SPH_CCCI_MAX_PAYLOAD_RX == SPH_CCCI_MAX_WIRE_LEN,
               "RX max wire length must equal 0x0D80 (3456 bytes)");

/* Message buffer types (aligned with OS4 SpeechDriverNormal / SpeechMessengerNormal) */
enum sph_buffer_type {
    SPH_BUF_MAILBOX    = 0u,
    SPH_BUF_PAYLOAD    = 1u,
    SPH_BUF_PAYLOAD_RX = 2u,
    SPH_BUF_SAP_SYNC   = 3u,
};

/* Core verified speech message IDs (0x2F00..0x2FFF AP->MD, 0xAF00..0xAFFF MD->AP) */
enum sph_msg_id {
    /* AP -> MD (need ACK: confirmed in getSyncType table @ 0xAA704) */
    MSG_A2M_SPH_DL_DIGIT_VOLUME = 0x2F02u,
    MSG_A2M_SPH_UL_DIGIT_VOLUME = 0x2F03u,
    MSG_A2M_MUTE_SPH_UL         = 0x2F08u,
    MSG_A2M_MUTE_SPH_DL         = 0x2F0Au,
    MSG_A2M_SPH_ON              = 0x2F20u,
    MSG_A2M_SPH_OFF             = 0x2F21u,
    MSG_A2M_SET_SPH_MODE        = 0x2F2Bu,
    MSG_A2M_SPH_DEV_CHANGE      = 0x2F30u,
    MSG_A2M_SPH_ENH_CTRL        = 0x2F31u,
    MSG_A2M_SPH_UL_FRAME        = 0x2F60u, /* bypass queue payload */
    MSG_A2M_MD_ALIVE_ACK        = 0x2F90u,
    MSG_A2M_MD_RESET_ACK        = 0x2FA0u,
    MSG_A2M_SPH_APP_ON          = 0x2FC0u, /* SpeechOnByApplication @ 0x26e378 */
    MSG_A2M_SPH_APP_OFF         = 0x2FC1u, /* SpeechOffByApplication @ 0x26e608 */

    /* MD -> AP ACK / Control (processModemControlMessage @ 0x26d534) */
    MSG_M2A_SPH_DL_VOL_ACK      = 0xAF02u,
    MSG_M2A_SPH_UL_VOL_ACK      = 0xAF03u,
    MSG_M2A_MUTE_SPH_UL_ACK     = 0xAF08u,
    MSG_M2A_MUTE_SPH_DL_ACK     = 0xAF0Au,
    MSG_M2A_SPH_ON_ACK          = 0xAF20u,
    MSG_M2A_SPH_OFF_ACK         = 0xAF21u,
    MSG_M2A_SET_SPH_MODE_ACK    = 0xAF2Bu,
    MSG_M2A_SPH_DEV_CHANGE_ACK  = 0xAF30u,
    MSG_M2A_SPH_ENH_CTRL_ACK    = 0xAF31u,
    MSG_M2A_SPH_DL_FRAME        = 0xAF60u,
    MSG_M2A_NETWORK_CODEC_INFO  = 0xAF75u,
    MSG_M2A_MD_ALIVE            = 0xAF90u,
    MSG_M2A_MD_RESET            = 0xAFA0u,
    MSG_M2A_SPH_APP_ON_ACK      = 0xAFC0u,
    MSG_M2A_SPH_APP_OFF_ACK     = 0xAFC1u,
};

/* Logical 32-byte sph_msg_t matching OS4 SpeechDriverNormal::configMailBox/Payload offsets */
typedef struct {
    uint8_t  buffer_type;       /* +0x00 */
    uint8_t  reserved0;         /* +0x01 */
    uint16_t msg_id;            /* +0x02 */
    uint16_t param_16bit;       /* +0x04 */
    uint16_t reserved1;         /* +0x06 */
    uint32_t param_32bit;       /* +0x08 */
    uint16_t payload_data_type; /* +0x0c */
    uint16_t payload_data_size; /* +0x0e */
    const uint8_t *payload_addr;/* +0x10 */
    uint16_t payload_idx;       /* +0x18 */
    uint16_t payload_total;     /* +0x1a */
    uint32_t reserved2;         /* +0x1c */
} sph_msg_t;

_Static_assert(sizeof(sph_msg_t) == 32u, "sph_msg_t must be 32 bytes on 64-bit ABI");
_Static_assert(offsetof(sph_msg_t, buffer_type) == 0x00u, "buffer_type @ 0x00");
_Static_assert(offsetof(sph_msg_t, msg_id) == 0x02u, "msg_id @ 0x02");
_Static_assert(offsetof(sph_msg_t, param_16bit) == 0x04u, "param_16bit @ 0x04");
_Static_assert(offsetof(sph_msg_t, param_32bit) == 0x08u, "param_32bit @ 0x08");
_Static_assert(offsetof(sph_msg_t, payload_data_type) == 0x0Cu, "data_type @ 0x0C");
_Static_assert(offsetof(sph_msg_t, payload_data_size) == 0x0Eu, "data_size @ 0x0E");
_Static_assert(offsetof(sph_msg_t, payload_addr) == 0x10u, "payload_addr @ 0x10");
_Static_assert(offsetof(sph_msg_t, payload_idx) == 0x18u, "payload_idx @ 0x18");
_Static_assert(offsetof(sph_msg_t, payload_total) == 0x1Au, "payload_total @ 0x1A");

/* On-the-wire buffer matching OS4 ccci_msg_t (0x0D84 = 3460 bytes) */
typedef struct {
    uint8_t  raw[SPH_CCCI_MAX_WIRE_LEN]; /* +0x000..+0xD7F */
    uint8_t  buffer_type;                /* +0xD80 */
    uint8_t  reserved;                   /* +0xD81 */
    uint16_t wire_len;                   /* +0xD82 */
} sph_ccci_buf_t;

_Static_assert(sizeof(sph_ccci_buf_t) == SPH_CCCI_BUF_STRUCT_SIZE,
               "sph_ccci_buf_t must be 0x0D84 (3460) bytes");
_Static_assert(offsetof(sph_ccci_buf_t, buffer_type) == 0x0D80u, "buffer_type @ 0xD80");
_Static_assert(offsetof(sph_ccci_buf_t, wire_len) == 0x0D82u, "wire_len @ 0xD82");

/* Decoded 0xAF75 network codec info (libaudioserviceimpl.so @ 0x26d660..0x26d694) */
typedef struct {
    uint16_t raw_param16;
    uint32_t band_info;    /* positive: (p>>3)&7; negative: (p>>4)&3 */
    uint32_t codec_type;   /* p & 0x0F */
    uint32_t sample_rate;  /* 8000 / 16000 / 32000 / 48000 Hz hint for fk-incall */
} sph_codec_info_t;

/* Anti-silence voice path session state */
typedef enum {
    SPH_CALL_IDLE = 0,
    SPH_CALL_WAIT_ON_ACK = 1,
    SPH_CALL_WAIT_UNMUTE_ACK = 2,
    SPH_CALL_ACTIVE_UNMUTED = 3,
    SPH_CALL_ACTIVE_MUTED = 4,
    SPH_CALL_WAIT_OFF_ACK = 5,
    SPH_CALL_RESETTING = 6,
    SPH_CALL_WAIT_DL_UNMUTE_ACK = 7,
} sph_call_state_t;

typedef struct {
    pthread_mutex_t lock;
    bool initialized;
    bool md_alive;
    bool sap_alive;
    bool mipc6_synced;
    bool ul_muted;
    bool dl_muted;
    bool fk_incall_active;
    sph_call_state_t call_state;
    uint16_t pending_ack_msg_id;
    uint16_t active_mode;
    sph_codec_info_t codec;
    uint64_t ul_frames_tx;
    uint64_t dl_frames_rx;
    uint64_t ul_bytes_tx;
    uint64_t dl_bytes_rx;
    uint64_t md_alive_cnt;
    uint64_t md_reset_cnt;
    uint64_t ack_mismatch_cnt;
    uint64_t silent_guard_trips;
} sph_session_t;

/* Configuration & classification helpers */
int sph_config_mailbox(sph_msg_t *msg, uint16_t msg_id, uint16_t param16, uint32_t param32);
int sph_config_payload(sph_msg_t *msg, uint16_t msg_id, uint16_t data_type,
                       const uint8_t *payload, uint16_t payload_size);
bool sph_is_ap_need_ack(uint16_t msg_id);
bool sph_is_md_ack_back(uint16_t msg_id);
bool sph_is_ack_in_pair(uint16_t req_msg_id, uint16_t ack_msg_id);
bool sph_is_ap_bypass_queue(uint16_t msg_id);
void sph_decode_codec_info(uint16_t param16, sph_codec_info_t *out);

/* Wire conversion (exact OS4 SpeechMessengerNormal encoding/decoding) */
int sph_msg_to_ccci(const sph_msg_t *msg, uint32_t channel, sph_ccci_buf_t *out);
int sph_msg_to_ccci_rx_payload(const sph_msg_t *msg, uint32_t channel, sph_ccci_buf_t *out);
int sph_encode_sap_sync(uint16_t msg_id, sph_ccci_buf_t *out);
int sph_ccci_classify_and_decode(const uint8_t *raw, size_t raw_len,
                                 sph_ccci_buf_t *scratch, sph_msg_t *out_msg);

/* Thread-safe anti-silence call state machine */
int sph_session_init(sph_session_t *s);
void sph_session_destroy(sph_session_t *s);
int sph_session_request_on(sph_session_t *s, uint16_t mode, sph_ccci_buf_t *out_cmd);
int sph_session_request_off(sph_session_t *s, sph_ccci_buf_t *out_cmd);
int sph_session_request_mute(sph_session_t *s, bool ul_mute, bool dl_mute,
                             sph_ccci_buf_t *out_ul_cmd, sph_ccci_buf_t *out_dl_cmd);
/*
 * Process an incoming MD/sAP decoded speech message.
 * If an automatic protocol reply is required (e.g. unmute after SPH_ON_ACK,
 * or 0x2F90 alive ack, or 0x2FA0 reset ack), sets *out_has_reply = true.
 */
int sph_session_on_rx_msg(sph_session_t *s, const sph_msg_t *msg,
                          bool from_sap, sph_ccci_buf_t *out_reply,
                          bool *out_has_reply, bool *out_codec_updated,
                          bool *out_reset_occurred);
int sph_session_prepare_ul_frame(sph_session_t *s, const uint8_t *pcm, uint16_t len,
                                 uint16_t data_type, sph_ccci_buf_t *out_frame);
void sph_session_uncount_ul_frame(sph_session_t *s, uint16_t len);
void sph_session_cancel_pending_on(sph_session_t *s);
void sph_session_restore_mute(sph_session_t *s, bool prev_ul, bool prev_dl,
                              sph_call_state_t prev_state);
bool sph_session_is_dl_unmuted(sph_session_t *s);
bool sph_session_is_audio_flowing_ready(sph_session_t *s);
sph_call_state_t sph_session_get_state(sph_session_t *s);
void sph_session_on_link_down(sph_session_t *s);
void sph_session_on_sap_down(sph_session_t *s);
void sph_session_on_mipc6_down(sph_session_t *s);

/* Unix SOCK_SEQPACKET IPC protocol magic & opcodes for openspeechcccid */
#define OPENSPEECH_IPC_MAGIC        0x4F535043u /* 'OSPC' */

enum openspeech_ipc_opcode {
    OPENSPEECH_IPC_PING         = 0x0001u,
    OPENSPEECH_IPC_GET_STATUS   = 0x0002u,
    OPENSPEECH_IPC_SUBSCRIBE    = 0x0003u,
    OPENSPEECH_IPC_CALL_OPEN    = 0x0010u, /* 2B LE mode (optional) */
    OPENSPEECH_IPC_CALL_CLOSE   = 0x0011u,
    OPENSPEECH_IPC_SET_MUTE     = 0x0012u, /* 2B: [0]=ul_mute, [1]=dl_mute */
    OPENSPEECH_IPC_SEND_UL      = 0x0013u, /* raw speech/PCM frame <= 3434 B */
    OPENSPEECH_IPC_EVT_DL_FRAME = 0x8010u, /* DL speech/PCM payload to audio HAL */
    OPENSPEECH_IPC_EVT_CODEC    = 0x8011u, /* 16B sph_codec_info_t for fk-incall */
    OPENSPEECH_IPC_EVT_STATE    = 0x8012u, /* 4B: [0]=state,[1]=ul_m,[2]=dl_m,[3]=fk */
};

#ifdef __cplusplus
}
#endif

#endif /* XRING_SPEECH_CCCI_PROTO_H */
