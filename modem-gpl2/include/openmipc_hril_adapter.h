/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * openmipc_hril_adapter.h - Independent HarmonyOS HRil <-> OpenMIPC (MTK T800)
 * protocol adapter, ABI projection helpers, and thread-safe state machine.
 *
 * Mere-aggregation & license boundary:
 *   - Compiled strictly inside standalone GPL-2.0-only PIE executables
 *     (openmipc-hril-bridge and host unit tests), NEVER as .so or .a.
 *   - Communicates northbound with Apache-2.0 HarmonyOS riladapter_host
 *     bridges strictly over AF_UNIX SOCK_SEQPACKET + SO_PEERCRED.
 *   - Communicates southbound with openmipcd strictly over AF_UNIX
 *     SOCK_SEQPACKET + SO_PEERCRED using OPENMIPC_IPC_MAGIC (0x4F4D4950).
 *   - Fail-closed runtime isolation gate prevents interference with stock RIL
 *     unless explicitly enabled.
 */
#ifndef XRING_OPENMIPC_HRIL_ADAPTER_H
#define XRING_OPENMIPC_HRIL_ADAPTER_H

#include "mipc_proto.h"
#include "modem_common.h"
#include "vowifi_proto.h"
#include "xcap_proto.h"

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OPENMIPC_HRIL_VERSION           "1.0.0-u4a-hril"
#define OPENMIPC_HRIL_MAX_SLOTS         2u
#define OPENMIPC_HRIL_MAX_PDP_ITEMS     4u
#define OPENMIPC_HRIL_MAX_CALL_ITEMS    8u
#define OPENMIPC_HRIL_MAX_SMS_PDU_HEX   558u
#define OPENMIPC_HRIL_MAX_APN_LEN       63u
#define OPENMIPC_HRIL_MAX_NUM_LEN       63u
#define OPENMIPC_HRIL_DEFAULT_FLAG_PATH "/data/vendor/dijun/modem_gpl2_enable"
#define OPENMIPC_HRIL_DEFAULT_SOCK_PATH "/dev/unix/socket/dijun/openmipc_hril.v1"

/* Northbound 24-byte SOCK_SEQPACKET wire framing constants (RIL subsystem = 5) */
#define OPENMIPC_HRIL_SC_MAGIC          0x444A5343u /* "DJSC" */
#define OPENMIPC_HRIL_SC_VERSION        0x0001u
#define OPENMIPC_HRIL_SC_SUBSYS_RIL     5u
#define OPENMIPC_HRIL_SC_FLAG_REQ       (1u << 0)
#define OPENMIPC_HRIL_SC_FLAG_RESP      (1u << 1)
#define OPENMIPC_HRIL_SC_FLAG_EVT       (1u << 2)
#define OPENMIPC_HRIL_SC_HDR24_SIZE     24u
#define OPENMIPC_HRIL_SC_MAX_INLINE     65536u

/* Signal strength unavailable sentinel (matches 3GPP / HarmonyOS HRil) */
#define OPENMIPC_HRIL_SIG_INVALID       0x7FFFFFFF

/* =========================================================================
 * 1. HarmonyOS HRil Enums & Error Codes (Independent ABI Contract)
 * ========================================================================= */

typedef enum {
    OPENMIPC_HRIL_ERR_NULL_POINT          = -1,
    OPENMIPC_HRIL_ERR_SUCCESS             = 0,
    OPENMIPC_HRIL_ERR_GENERIC_FAILURE     = 1,
    OPENMIPC_HRIL_ERR_INVALID_PARAMETER   = 2,
    OPENMIPC_HRIL_ERR_MEMORY_FULL         = 3,
    OPENMIPC_HRIL_ERR_CMD_SEND_FAILURE    = 4,
    OPENMIPC_HRIL_ERR_CMD_NO_CARRIER      = 5,
    OPENMIPC_HRIL_ERR_INVALID_RESPONSE    = 6,
    OPENMIPC_HRIL_ERR_REPEAT_STATUS       = 7,
    OPENMIPC_HRIL_ERR_NETWORK_SEARCHING   = 8,
    OPENMIPC_HRIL_ERR_RADIO_NOT_AVAILABLE = 10
} openmipc_hril_err_t;

typedef enum {
    OPENMIPC_HRIL_RADIO_OFF         = 0,
    OPENMIPC_HRIL_RADIO_ON          = 1,
    OPENMIPC_HRIL_RADIO_UNAVAILABLE = 2
} openmipc_hril_radio_state_t;

/* Matches HarmonyOS SimStateHandle::ProcessIccCardState (never Android 5) */
typedef enum {
    OPENMIPC_HRIL_SIM_UNKNOWN      = -1,
    OPENMIPC_HRIL_SIM_NOT_INSERTED = 0,
    OPENMIPC_HRIL_SIM_READY        = 1,
    OPENMIPC_HRIL_SIM_PIN          = 2,
    OPENMIPC_HRIL_SIM_PUK          = 3,
    OPENMIPC_HRIL_SIM_NETWORK_LOCK = 6
} openmipc_hril_sim_state_t;

typedef enum {
    OPENMIPC_HRIL_SIM_TYPE_UNKNOWN = 0,
    OPENMIPC_HRIL_SIM_TYPE_SIM     = 1,
    OPENMIPC_HRIL_SIM_TYPE_USIM    = 2
} openmipc_hril_sim_type_t;

typedef enum {
    OPENMIPC_HRIL_TECH_UNKNOWN = 0,
    OPENMIPC_HRIL_TECH_GSM     = 1,
    OPENMIPC_HRIL_TECH_1XRTT   = 2,
    OPENMIPC_HRIL_TECH_WCDMA   = 3,
    OPENMIPC_HRIL_TECH_HSPA    = 4,
    OPENMIPC_HRIL_TECH_HSPAP   = 5,
    OPENMIPC_HRIL_TECH_TDSCDMA = 6,
    OPENMIPC_HRIL_TECH_EVDO    = 7,
    OPENMIPC_HRIL_TECH_EHRPD   = 8,
    OPENMIPC_HRIL_TECH_LTE     = 9,
    OPENMIPC_HRIL_TECH_LTE_CA  = 10,
    OPENMIPC_HRIL_TECH_IWLAN   = 11,
    OPENMIPC_HRIL_TECH_NR      = 12
} openmipc_hril_radio_tech_t;

typedef enum {
    OPENMIPC_HRIL_REG_NO_REG    = 0,
    OPENMIPC_HRIL_REG_HOME      = 1,
    OPENMIPC_HRIL_REG_SEARCHING = 2,
    OPENMIPC_HRIL_REG_DENIED    = 3,
    OPENMIPC_HRIL_REG_UNKNOWN   = 4,
    OPENMIPC_HRIL_REG_ROAMING   = 5
} openmipc_hril_reg_status_t;

typedef enum {
    OPENMIPC_HRIL_REG_TYPE_CS = 1,
    OPENMIPC_HRIL_REG_TYPE_PS = 2
} openmipc_hril_reg_domain_t;

typedef enum {
    OPENMIPC_HRIL_CALL_ACTIVE       = 0,
    OPENMIPC_HRIL_CALL_HOLDING      = 1,
    OPENMIPC_HRIL_CALL_DIALING      = 2,
    OPENMIPC_HRIL_CALL_ALERTING     = 3,
    OPENMIPC_HRIL_CALL_INCOMING     = 4,
    OPENMIPC_HRIL_CALL_WAITING      = 5,
    OPENMIPC_HRIL_CALL_DISCONNECTED = 6
} openmipc_hril_call_state_t;

typedef enum {
    OPENMIPC_HRIL_IMS_TECH_NONE  = 0,
    OPENMIPC_HRIL_IMS_TECH_LTE   = 1,
    OPENMIPC_HRIL_IMS_TECH_IWLAN = 2,
    OPENMIPC_HRIL_IMS_TECH_NR    = 3
} openmipc_hril_ims_reg_tech_t;

#define OPENMIPC_HRIL_IMS_FLAG_VOICE     (1u << 0)
#define OPENMIPC_HRIL_IMS_FLAG_VIDEO     (1u << 1)
#define OPENMIPC_HRIL_IMS_FLAG_SMS       (1u << 2)
#define OPENMIPC_HRIL_IMS_FLAG_UT        (1u << 3)

#define OPENMIPC_HRIL_IMS_CALL_DOMAIN_CS 1
#define OPENMIPC_HRIL_IMS_CALL_DOMAIN_PS 2
#define OPENMIPC_HRIL_IMS_DOMAIN_VOLTE   1

#define OPENMIPC_HRIL_IMS_CALL_TYPE_VOICE 0
#define OPENMIPC_HRIL_IMS_CALL_TYPE_VT_TX 1
#define OPENMIPC_HRIL_IMS_CALL_TYPE_VT_RX 2
#define OPENMIPC_HRIL_IMS_CALL_TYPE_VT    3
#define OPENMIPC_HRIL_IMS_CALL_TYPE_SMS   10
#define OPENMIPC_HRIL_IMS_CALL_TYPE_UT    11

#define OPENMIPC_HRIL_IMS_SRV_INACTIVE    0
#define OPENMIPC_HRIL_IMS_SRV_LIMITED     1
#define OPENMIPC_HRIL_IMS_SRV_FULL        2

/* =========================================================================
 * 2. Exact 64-bit HarmonyOS Binary ABI Structs (Compile-Time Locked)
 * ========================================================================= */

/* 24-byte HRilCardState */
typedef struct {
    int32_t index;    /* +0x00 */
    int32_t simType;  /* +0x04 */
    int32_t simState; /* +0x08 */
    int32_t pad0;     /* +0x0c */
    char   *iccid;    /* +0x10 */
} openmipc_hril_abi_card_state_t;

/* 64-byte HRilRssi (note HarmonyOS LTE order: rxlev, rsrq, rsrp, snr) */
typedef struct {
    struct { int32_t rxlev; int32_t ber; } gw;                               /* +0x00..0x07 */
    struct { int32_t absoluteRssi; int32_t ecno; } cdma;                     /* +0x08..0x0f */
    struct { int32_t rxlev; int32_t ecio; int32_t rscp; int32_t ber; } wcdma;/* +0x10..0x1f */
    struct { int32_t rxlev; int32_t rsrq; int32_t rsrp; int32_t snr; } lte;  /* +0x20..0x2f */
    struct { int32_t rscp; } tdScdma;                                        /* +0x30..0x33 */
    struct { int32_t rsrp; int32_t rsrq; int32_t sinr; } nr;                 /* +0x34..0x3f */
} openmipc_hril_abi_rssi_t;

/* 40-byte HRilRegStatusInfo (CS regType=1, PS regType=2) */
typedef struct {
    int32_t  regType;          /* +0x00 */
    int32_t  flag;             /* +0x04 */
    int32_t  notifyType;       /* +0x08 */
    int32_t  regStatus;        /* +0x0c */
    uint32_t lacCode;          /* +0x10 */
    uint32_t cellId;           /* +0x14 */
    int32_t  radioTechnology;  /* +0x18 */
    int32_t  isDcNrRestricted; /* +0x1c */
    int32_t  isNrAvailable;    /* +0x20 */
    int32_t  isEnDcAvailable;  /* +0x24 */
} openmipc_hril_abi_reg_status_t;

/* 96-byte HRilDataCallResponse */
typedef struct {
    int32_t reason;          /* +0x00 */
    int32_t retryTime;       /* +0x04 */
    int32_t cid;             /* +0x08 */
    int32_t active;          /* +0x0c */
    char   *type;            /* +0x10 */
    char   *netPortName;     /* +0x18 */
    char   *address;         /* +0x20 */
    char   *dns;             /* +0x28 */
    char   *dnsSec;          /* +0x30 */
    char   *gateway;         /* +0x38 */
    int32_t maxTransferUnit; /* +0x40 */
    int32_t pad0;            /* +0x44 */
    char   *pCscfPrimAddr;   /* +0x48 */
    char   *pCscfSecAddr;    /* +0x50 */
    int32_t pduSessionId;    /* +0x58 */
    int32_t pad1;            /* +0x5c */
} openmipc_hril_abi_data_call_t;

/* 24-byte HRilSmsResponse */
typedef struct {
    int32_t msgRef;  /* +0x00 */
    int32_t pad0;    /* +0x04 */
    char   *pdu;     /* +0x08 */
    int32_t errCode; /* +0x10 */
    int32_t pad1;    /* +0x14 */
} openmipc_hril_abi_sms_resp_t;

/* 72-byte HRilCallInfo (CS/legacy call list item) */
typedef struct {
    int32_t index;         /* +0x00 */
    int32_t dir;           /* +0x04 */
    int32_t state;         /* +0x08 */
    int32_t mode;          /* +0x0c */
    int32_t mpty;          /* +0x10 */
    int32_t voiceDomain;   /* +0x14 */
    int32_t callType;      /* +0x18 */
    int32_t pad0;          /* +0x1c */
    char   *number;        /* +0x20 */
    int32_t type;          /* +0x28 */
    int32_t pad1;          /* +0x2c */
    char   *alpha;         /* +0x30 */
    char   *achievability; /* +0x38 */
    int32_t crsType;       /* +0x40 */
    int32_t imsCallMode;   /* +0x44 */
} openmipc_hril_abi_call_info_t;

/* 120-byte (0x78) HRilImsCallInfo (VoLTE/VoNR/VoWiFi IMS call contract) */
typedef struct {
    int32_t state;              /* +0x00 */
    int32_t index;              /* +0x04 */
    int32_t toa;                /* +0x08 */
    uint8_t isMpty;             /* +0x0c */
    uint8_t isMT;               /* +0x0d */
    uint8_t als;                /* +0x0e */
    uint8_t isVoice;            /* +0x0f */
    uint8_t isVoicePrivacy;     /* +0x10 */
    uint8_t pad0[7];            /* +0x11..+0x17 */
    char   *number;             /* +0x18 */
    int32_t numberPresentation; /* +0x20 */
    int32_t pad1;               /* +0x24 */
    char   *name;               /* +0x28 */
    int32_t namePresentation;   /* +0x30 */
    int32_t callType;           /* +0x34 */
    int32_t callDomain;         /* +0x38 (MUST be 2 = PS) */
    int32_t isEConf;            /* +0x3c */
    int32_t srvType;            /* +0x40 */
    int32_t imsDomain;          /* +0x44 (MUST be 1 = VoLTE/VoNR) */
    int32_t rttState;           /* +0x48 */
    int32_t rttChannelId;       /* +0x4c */
    int32_t rttMode;            /* +0x50 */
    int32_t pad2;               /* +0x54 */
    char   *extras;             /* +0x58 */
    int32_t localCapsCount;     /* +0x60 */
    int32_t peerCapsCount;      /* +0x64 */
    int32_t failCause;          /* +0x68 */
    int32_t crsType;            /* +0x6c */
    int32_t originalCallType;   /* +0x70 */
    int32_t pad3;               /* +0x74 */
} openmipc_hril_abi_ims_call_info_t;

/* 232-byte (0xe8) HRilImsSrvStatusList */
typedef struct {
    int32_t networkMode;   /* +0x00 (14=LTE, 18=IWLAN, 20=NR) */
    int32_t status;        /* +0x04 */
    int32_t restrictCause; /* +0x08 */
    int32_t regState;      /* +0x0c */
} openmipc_hril_abi_ims_acctech_t;

typedef struct {
    int32_t currSrvStatus;                  /* +0x00 */
    int32_t callType;                       /* +0x04 */
    int32_t network;                        /* +0x08 */
    int32_t pad0;                           /* +0x0c */
    int32_t universal;                      /* +0x10 */
    int32_t pad1;                           /* +0x14 */
    const char *userdata;                   /* +0x18 */
    int32_t accTechNum;                     /* +0x20 */
    openmipc_hril_abi_ims_acctech_t acc[1]; /* +0x24..+0x33 */
    int32_t pad2;                           /* +0x34 */
} openmipc_hril_abi_ims_srv_item_t;

typedef struct {
    int32_t validServiceNum;                   /* +0x00 */
    int32_t pad0;                              /* +0x04 */
    openmipc_hril_abi_ims_srv_item_t items[4]; /* +0x08..+0xe7 */
} openmipc_hril_abi_ims_srv_list_t;

/* 64-byte top-level HRilOps table layout anchor */
typedef struct {
    int32_t     version;      /* +0x00 */
    int32_t     pad0;         /* +0x04 */
    const void *callOps;      /* +0x08 */
    const void *simOps;       /* +0x10 */
    const void *smsOps;       /* +0x18 */
    const void *dataOps;      /* +0x20 */
    const void *networkOps;   /* +0x28 */
    const void *modemOps;     /* +0x30 */
    const void *emcRescueOps; /* +0x38 */
} openmipc_hril_abi_ops_t;

#if defined(__LP64__) || UINTPTR_MAX == UINT64_MAX
_Static_assert(sizeof(openmipc_hril_abi_card_state_t) == 24u, "card_state ABI = 24B");
_Static_assert(offsetof(openmipc_hril_abi_card_state_t, simState) == 0x08u, "simState @ +0x08");
_Static_assert(offsetof(openmipc_hril_abi_card_state_t, iccid) == 0x10u, "iccid @ +0x10");

_Static_assert(sizeof(openmipc_hril_abi_rssi_t) == 64u, "rssi ABI = 64B");
_Static_assert(offsetof(openmipc_hril_abi_rssi_t, lte.rxlev) == 0x20u, "lte.rxlev @ +0x20");
_Static_assert(offsetof(openmipc_hril_abi_rssi_t, lte.rsrq) == 0x24u, "lte.rsrq @ +0x24");
_Static_assert(offsetof(openmipc_hril_abi_rssi_t, lte.rsrp) == 0x28u, "lte.rsrp @ +0x28");
_Static_assert(offsetof(openmipc_hril_abi_rssi_t, lte.snr) == 0x2cu, "lte.snr @ +0x2c");
_Static_assert(offsetof(openmipc_hril_abi_rssi_t, nr.rsrp) == 0x34u, "nr.rsrp @ +0x34");
_Static_assert(offsetof(openmipc_hril_abi_rssi_t, nr.rsrq) == 0x38u, "nr.rsrq @ +0x38");
_Static_assert(offsetof(openmipc_hril_abi_rssi_t, nr.sinr) == 0x3cu, "nr.sinr @ +0x3c");

_Static_assert(sizeof(openmipc_hril_abi_reg_status_t) == 40u, "reg_status ABI = 40B");
_Static_assert(offsetof(openmipc_hril_abi_reg_status_t, regType) == 0x00u, "regType @ +0x00");
_Static_assert(offsetof(openmipc_hril_abi_reg_status_t, regStatus) == 0x0cu, "regStatus @ +0x0c");
_Static_assert(offsetof(openmipc_hril_abi_reg_status_t, lacCode) == 0x10u, "lacCode @ +0x10");
_Static_assert(offsetof(openmipc_hril_abi_reg_status_t, cellId) == 0x14u, "cellId @ +0x14");
_Static_assert(offsetof(openmipc_hril_abi_reg_status_t, radioTechnology) == 0x18u, "rat @ +0x18");
_Static_assert(offsetof(openmipc_hril_abi_reg_status_t, isNrAvailable) == 0x20u, "nrAvail @ +0x20");
_Static_assert(offsetof(openmipc_hril_abi_reg_status_t, isEnDcAvailable) == 0x24u, "enDc @ +0x24");

_Static_assert(sizeof(openmipc_hril_abi_data_call_t) == 96u, "data_call ABI = 96B");
_Static_assert(offsetof(openmipc_hril_abi_data_call_t, active) == 0x0cu, "active @ +0x0c");
_Static_assert(offsetof(openmipc_hril_abi_data_call_t, address) == 0x20u, "address @ +0x20");
_Static_assert(offsetof(openmipc_hril_abi_data_call_t, maxTransferUnit) == 0x40u, "mtu @ +0x40");
_Static_assert(offsetof(openmipc_hril_abi_data_call_t, pduSessionId) == 0x58u, "pduSid @ +0x58");

_Static_assert(sizeof(openmipc_hril_abi_sms_resp_t) == 24u, "sms_resp ABI = 24B");
_Static_assert(offsetof(openmipc_hril_abi_sms_resp_t, pdu) == 0x08u, "pdu @ +0x08");
_Static_assert(offsetof(openmipc_hril_abi_sms_resp_t, errCode) == 0x10u, "errCode @ +0x10");

_Static_assert(sizeof(openmipc_hril_abi_call_info_t) == 72u, "call_info ABI = 72B");
_Static_assert(offsetof(openmipc_hril_abi_call_info_t, number) == 0x20u, "number @ +0x20");

_Static_assert(sizeof(openmipc_hril_abi_ims_call_info_t) == 120u, "ims_call_info ABI = 120B");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, state) == 0x00u, "ims.state @ +0x00");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, index) == 0x04u, "ims.index @ +0x04");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, toa) == 0x08u, "ims.toa @ +0x08");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, isMpty) == 0x0cu, "ims.isMpty @ +0x0c");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, isMT) == 0x0du, "ims.isMT @ +0x0d");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, als) == 0x0eu, "ims.als @ +0x0e");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, isVoice) == 0x0fu, "ims.isVoice @ +0x0f");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, isVoicePrivacy) == 0x10u, "ims.priv @ +0x10");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, number) == 0x18u, "ims.number @ +0x18");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, numberPresentation) == 0x20u, "ims.numPres @ +0x20");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, name) == 0x28u, "ims.name @ +0x28");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, namePresentation) == 0x30u, "ims.namePres @ +0x30");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, callType) == 0x34u, "ims.callType @ +0x34");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, callDomain) == 0x38u, "ims.callDomain @ +0x38");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, isEConf) == 0x3cu, "ims.isEConf @ +0x3c");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, srvType) == 0x40u, "ims.srvType @ +0x40");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, imsDomain) == 0x44u, "ims.imsDomain @ +0x44");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, rttState) == 0x48u, "ims.rttState @ +0x48");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, rttChannelId) == 0x4cu, "ims.rttCh @ +0x4c");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, rttMode) == 0x50u, "ims.rttMode @ +0x50");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, extras) == 0x58u, "ims.extras @ +0x58");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, localCapsCount) == 0x60u, "ims.lCaps @ +0x60");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, peerCapsCount) == 0x64u, "ims.pCaps @ +0x64");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, failCause) == 0x68u, "ims.failCause @ +0x68");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, crsType) == 0x6cu, "ims.crsType @ +0x6c");
_Static_assert(offsetof(openmipc_hril_abi_ims_call_info_t, originalCallType) == 0x70u, "ims.origType @ +0x70");

_Static_assert(sizeof(openmipc_hril_abi_ims_srv_item_t) == 56u, "ims_srv_item ABI = 56B");
_Static_assert(sizeof(openmipc_hril_abi_ims_srv_list_t) == 232u, "ims_srv_list ABI = 232B");
_Static_assert(offsetof(openmipc_hril_abi_ims_srv_list_t, items) == 0x08u, "items @ +0x08");

_Static_assert(sizeof(openmipc_hril_abi_ops_t) == 64u, "hril_ops ABI = 64B");
_Static_assert(offsetof(openmipc_hril_abi_ops_t, callOps) == 0x08u, "callOps @ +0x08");
_Static_assert(offsetof(openmipc_hril_abi_ops_t, modemOps) == 0x30u, "modemOps @ +0x30");
#endif

/* =========================================================================
 * 3. Southbound MIPC TLV Key Map (8B-aligned TLVs inside MIPC frames)
 *    Keys are [INDEPENDENT / PENDING-L4] outside verified 0x0001..0x0004.
 * ========================================================================= */

enum openmipc_hril_mipc_tlv_key {
    HRIL_MIPC_T_RESULT          = 0x0001u,
    HRIL_MIPC_T_ERR_CAUSE       = 0x0002u,

    /* Radio Power */
    HRIL_MIPC_T_RADIO_POWER     = 0x0010u, /* u8: 0=off, 1=on */
    HRIL_MIPC_T_RADIO_STATE     = 0x0011u, /* u8: 0=off, 1=on, 2=unavailable */
    HRIL_MIPC_T_BASEBAND        = 0x0012u, /* cstr */

    /* SIM / USIM */
    HRIL_MIPC_T_SIM_STATE       = 0x0020u, /* i32: openmipc_hril_sim_state_t */
    HRIL_MIPC_T_SIM_TYPE        = 0x0021u, /* u8: 0=unknown, 1=sim, 2=usim */
    HRIL_MIPC_T_SIM_ICCID       = 0x0022u, /* cstr */
    HRIL_MIPC_T_SIM_IMSI        = 0x0023u, /* cstr */

    /* Signal Strength (LTE + 5G NR) */
    HRIL_MIPC_T_SIG_GW_RXLEV    = 0x0030u, /* i32 */
    HRIL_MIPC_T_SIG_LTE_RXLEV   = 0x0031u, /* i32 */
    HRIL_MIPC_T_SIG_LTE_RSRP    = 0x0032u, /* i32 (dBm) */
    HRIL_MIPC_T_SIG_LTE_RSRQ    = 0x0033u, /* i32 (dB) */
    HRIL_MIPC_T_SIG_LTE_SNR     = 0x0034u, /* i32 (0.1 dB or dB) */
    HRIL_MIPC_T_SIG_NR_RSRP     = 0x0035u, /* i32 (dBm) */
    HRIL_MIPC_T_SIG_NR_RSRQ     = 0x0036u, /* i32 (dB) */
    HRIL_MIPC_T_SIG_NR_SINR     = 0x0037u, /* i32 (dB) */

    /* Network Registration (CS + PS + 5G NR) */
    HRIL_MIPC_T_REG_DOMAIN      = 0x0040u, /* u8: 1=CS, 2=PS, 3=BOTH */
    HRIL_MIPC_T_REG_CS_STATE    = 0x0041u, /* u8: openmipc_hril_reg_status_t */
    HRIL_MIPC_T_REG_CS_RAT      = 0x0042u, /* u8: openmipc_hril_radio_tech_t */
    HRIL_MIPC_T_REG_PS_STATE    = 0x0043u, /* u8: openmipc_hril_reg_status_t */
    HRIL_MIPC_T_REG_PS_RAT      = 0x0044u, /* u8: openmipc_hril_radio_tech_t */
    HRIL_MIPC_T_REG_LAC         = 0x0045u, /* u32 */
    HRIL_MIPC_T_REG_CELL_ID     = 0x0046u, /* u64 (8B LE) */
    HRIL_MIPC_T_REG_NR_FLAGS    = 0x0047u, /* u32: b0=dcNrRestr, b1=nrAvail, b2=enDcAvail */
    HRIL_MIPC_T_OPER_LONG       = 0x0048u, /* cstr */
    HRIL_MIPC_T_OPER_SHORT      = 0x0049u, /* cstr */
    HRIL_MIPC_T_OPER_NUMERIC    = 0x004Au, /* cstr */

    /* PDP / Data Call */
    HRIL_MIPC_T_PDP_CID         = 0x0050u, /* u32 */
    HRIL_MIPC_T_PDP_APN         = 0x0051u, /* cstr */
    HRIL_MIPC_T_PDP_PROTO       = 0x0052u, /* cstr ("IP"/"IPV6"/"IPV4V6") */
    HRIL_MIPC_T_PDP_ACTIVE      = 0x0053u, /* u8: 0=inactive, 2=link_up */
    HRIL_MIPC_T_PDP_IFNAME      = 0x0054u, /* cstr ("ccmni0") */
    HRIL_MIPC_T_PDP_ADDR        = 0x0055u, /* cstr (IPv4 and/or IPv6) */
    HRIL_MIPC_T_PDP_DNS1        = 0x0056u, /* cstr */
    HRIL_MIPC_T_PDP_DNS2        = 0x0057u, /* cstr */
    HRIL_MIPC_T_PDP_GW          = 0x0058u, /* cstr */
    HRIL_MIPC_T_PDP_MTU         = 0x0059u, /* u32 */
    HRIL_MIPC_T_PDP_PCSCF1      = 0x005Au, /* cstr */
    HRIL_MIPC_T_PDP_PCSCF2      = 0x005Bu, /* cstr */
    HRIL_MIPC_T_PDP_SESSION_ID  = 0x005Cu, /* u32 */
    HRIL_MIPC_T_PDP_AUTH_TYPE   = 0x005Du, /* u8 */
    HRIL_MIPC_T_PDP_ROAM        = 0x005Eu, /* u8 */

    /* SMS */
    HRIL_MIPC_T_SMS_PDU         = 0x0060u, /* cstr (hex PDU) */
    HRIL_MIPC_T_SMS_SMSC        = 0x0061u, /* cstr (hex SMSC) */
    HRIL_MIPC_T_SMS_TECH        = 0x0062u, /* u8: 0=GSM, 1=IMS_3GPP, 2=CDMA */
    HRIL_MIPC_T_SMS_MSG_REF     = 0x0063u, /* i32 */
    HRIL_MIPC_T_SMS_ERR_CODE    = 0x0064u, /* i32 */
    HRIL_MIPC_T_SMS_ACK_OK      = 0x0065u, /* u8 */
    HRIL_MIPC_T_SMS_ACK_CAUSE   = 0x0066u, /* i32 */

    /* Voice / VoLTE / IMS Call */
    HRIL_MIPC_T_CALL_INDEX      = 0x0070u, /* u32 (1..8) */
    HRIL_MIPC_T_CALL_DIR        = 0x0071u, /* u8: 0=MO, 1=MT */
    HRIL_MIPC_T_CALL_STATE      = 0x0072u, /* u8: openmipc_hril_call_state_t */
    HRIL_MIPC_T_CALL_MODE       = 0x0073u, /* u8: 0=VOICE, 1=DATA */
    HRIL_MIPC_T_CALL_MPTY       = 0x0074u, /* u8 */
    HRIL_MIPC_T_CALL_DOMAIN     = 0x0075u, /* u8: 0=CS, 1=IMS(VoLTE/VoNR) */
    HRIL_MIPC_T_CALL_TYPE       = 0x0076u, /* u8: 0=VOICE, 1..3=VT */
    HRIL_MIPC_T_CALL_TOA        = 0x0077u, /* u16: 129 or 145 */
    HRIL_MIPC_T_CALL_NUMBER     = 0x0078u, /* cstr */
    HRIL_MIPC_T_CALL_ALPHA      = 0x0079u, /* cstr */
    HRIL_MIPC_T_CALL_CLIR       = 0x007Au, /* i32 */
    HRIL_MIPC_T_CALL_FAIL_CAUSE = 0x007Bu, /* i32 */
    HRIL_MIPC_T_IMS_REG_STATE   = 0x0080u, /* u8: 0=unreg, 1=reg */
    HRIL_MIPC_T_IMS_REG_TECH    = 0x0081u, /* u8: 0=none, 1=LTE, 2=IWLAN, 3=NR */
    HRIL_MIPC_T_IMS_SRV_FLAGS   = 0x0082u  /* u32: voice/video/sms/ut bits */
};

#define HRIL_MIPC_NR_FLAG_DC_RESTRICTED (1u << 0)
#define HRIL_MIPC_NR_FLAG_NR_AVAILABLE  (1u << 1)
#define HRIL_MIPC_NR_FLAG_ENDC_AVAIL    (1u << 2)

/* =========================================================================
 * 4. Flat Pointer-Free Domain Models & Northbound Wire Protocol (DJSC 24B)
 * ========================================================================= */

typedef struct {
    uint32_t magic;       /* +0x00: OPENMIPC_HRIL_SC_MAGIC */
    uint16_t version;     /* +0x04: 1 */
    uint8_t  subsys;      /* +0x06: 5 (RIL) */
    uint8_t  fd_count;    /* +0x07: 0 */
    uint16_t opcode;      /* +0x08 */
    uint16_t flags;       /* +0x0a */
    uint32_t seq_id;      /* +0x0c */
    int32_t  status;      /* +0x10 */
    uint32_t payload_len; /* +0x14 */
} openmipc_hril_sc_hdr24_t;

_Static_assert(sizeof(openmipc_hril_sc_hdr24_t) == OPENMIPC_HRIL_SC_HDR24_SIZE,
               "openmipc_hril_sc_hdr24_t must be 24 bytes");

enum openmipc_hril_sc_opcode {
    OPENMIPC_HRIL_OP_HELLO               = 0x0001u,
    OPENMIPC_HRIL_OP_SET_RADIO_STATE     = 0x0100u,
    OPENMIPC_HRIL_OP_GET_RADIO_STATE     = 0x0101u,
    OPENMIPC_HRIL_OP_GET_BASEBAND        = 0x0104u,
    OPENMIPC_HRIL_OP_SHUTDOWN            = 0x0106u,

    OPENMIPC_HRIL_OP_GET_SIM_STATUS      = 0x0200u,
    OPENMIPC_HRIL_OP_GET_IMSI            = 0x0201u,
    OPENMIPC_HRIL_OP_GET_ICCID           = 0x0206u,

    OPENMIPC_HRIL_OP_GET_SIGNAL_STRENGTH = 0x0300u,
    OPENMIPC_HRIL_OP_GET_CS_REG_STATUS   = 0x0301u,
    OPENMIPC_HRIL_OP_GET_PS_REG_STATUS   = 0x0302u,
    OPENMIPC_HRIL_OP_GET_OPERATOR_INFO   = 0x0303u,

    OPENMIPC_HRIL_OP_ACTIVATE_PDP        = 0x0401u,
    OPENMIPC_HRIL_OP_DEACTIVATE_PDP      = 0x0402u,
    OPENMIPC_HRIL_OP_GET_PDP_LIST        = 0x0403u,

    OPENMIPC_HRIL_OP_GET_CALL_LIST       = 0x0500u,
    OPENMIPC_HRIL_OP_DIAL                = 0x0501u,
    OPENMIPC_HRIL_OP_HANGUP              = 0x0502u,
    OPENMIPC_HRIL_OP_REJECT              = 0x0503u,
    OPENMIPC_HRIL_OP_ANSWER              = 0x0504u,
    OPENMIPC_HRIL_OP_IMS_GET_REG_STATUS  = 0x050Bu,
    OPENMIPC_HRIL_OP_IMS_GET_CAPS        = 0x050Cu,
    OPENMIPC_HRIL_OP_IMS_DIAL            = 0x050Du,
    OPENMIPC_HRIL_OP_IMS_GET_CALL_LIST   = 0x050Eu,
    OPENMIPC_HRIL_OP_IMS_ANSWER          = 0x050Fu,
    OPENMIPC_HRIL_OP_IMS_REJECT          = 0x0510u,
    OPENMIPC_HRIL_OP_IMS_HANGUP          = 0x0511u,
    OPENMIPC_HRIL_OP_GET_XCAP_WFC_STATUS = 0x0580u,

    OPENMIPC_HRIL_OP_SEND_GSM_SMS        = 0x0600u,
    OPENMIPC_HRIL_OP_SEND_SMS_ACK        = 0x0601u,
    OPENMIPC_HRIL_OP_SEND_IMS_SMS        = 0x0605u,

    /* Unsolicited events (Bridge -> Northbound RIL Client) */
    OPENMIPC_HRIL_EVT_RADIO_STATE        = 0x8100u,
    OPENMIPC_HRIL_EVT_SIM_STATUS         = 0x8200u,
    OPENMIPC_HRIL_EVT_NET_REG            = 0x8300u,
    OPENMIPC_HRIL_EVT_SIGNAL             = 0x8301u,
    OPENMIPC_HRIL_EVT_DATA_CALL          = 0x8400u,
    OPENMIPC_HRIL_EVT_CALL_STATE         = 0x8500u,
    OPENMIPC_HRIL_EVT_IMS_REG            = 0x8501u,
    OPENMIPC_HRIL_EVT_IMS_CALL_STATE     = 0x8502u,
    OPENMIPC_HRIL_EVT_NEW_SMS            = 0x8600u
};

/* Common 16B request & response prefixes matching HarmonyOS ril.v1 wire */
typedef struct {
    int32_t slot_id;
    int32_t ril_serial;
    int32_t ril_request;
    int32_t arg0;
} openmipc_hril_req_base_t;

typedef struct {
    int32_t slot_id;
    int32_t ril_serial;
    int32_t ril_request;
    int32_t hril_error;
} openmipc_hril_resp_base_t;

_Static_assert(sizeof(openmipc_hril_req_base_t) == 16u, "req_base = 16B");
_Static_assert(sizeof(openmipc_hril_resp_base_t) == 16u, "resp_base = 16B");

/* Wire request payloads */
typedef struct {
    openmipc_hril_req_base_t base;
    int32_t fun;
    int32_t rst;
} openmipc_hril_wreq_set_radio_t;

typedef struct {
    openmipc_hril_req_base_t base;
    int32_t cid;
    int32_t rat;
    int32_t auth_type;
    int32_t roaming_enable;
    char    apn[64];
    char    protocol[16];
    char    username[64];
    char    password[64];
} openmipc_hril_wreq_activate_pdp_t;

typedef struct {
    openmipc_hril_req_base_t base;
    int32_t clir;
    int32_t reserved;
    char    address[64];
} openmipc_hril_wreq_dial_t;

typedef struct {
    openmipc_hril_req_base_t base;
    int32_t clir;
    int32_t is_rtt;
    int32_t call_type;
    int32_t reserved;
    char    address[64];
} openmipc_hril_wreq_ims_dial_t;

typedef struct {
    openmipc_hril_req_base_t base;
    int32_t call_index;
    int32_t reason;
} openmipc_hril_wreq_ims_reject_t;

typedef struct {
    openmipc_hril_req_base_t base;
    char    smsc_pdu[64];
    char    pdu[560];
    int32_t tech;
    int32_t retry;
    int32_t msg_ref;
    int32_t expect_more;
} openmipc_hril_wreq_sms_t;

typedef struct {
    openmipc_hril_req_base_t base;
    int32_t success;
    int32_t cause;
    int32_t is_cdma;
    int32_t reserved;
} openmipc_hril_wreq_sms_ack_t;

/* Wire response payloads (flat, matching ril_wire_protocol.h sizes & layout) */
typedef struct {
    openmipc_hril_resp_base_t base;
    int32_t value0;
    int32_t value1;
} openmipc_hril_wrsp_scalar_t;

typedef struct {
    openmipc_hril_resp_base_t base;
    char text[128];
} openmipc_hril_wrsp_string_t;

typedef struct {
    openmipc_hril_resp_base_t base;
    int32_t index;
    int32_t sim_type;
    int32_t sim_state;
    int32_t reserved;
    char    iccid[32];
} openmipc_hril_wrsp_sim_status_t;

typedef struct {
    openmipc_hril_resp_base_t base;
    char long_name[64];
    char short_name[32];
    char numeric[16];
} openmipc_hril_wrsp_operator_t;

typedef struct {
    openmipc_hril_resp_base_t base;
    int32_t notify_mode;
    int32_t reg_status;
    int32_t lac_code;
    int32_t radio_technology;
    int64_t cell_id;
    int32_t is_dc_nr_restricted;
    int32_t is_endc_available;
    int32_t is_nr_available;
    int32_t reserved;
} openmipc_hril_wrsp_reg_status_t;

typedef struct {
    openmipc_hril_resp_base_t base;
    int32_t gw_rxlev;
    int32_t gw_ber;
    int32_t cdma_rssi;
    int32_t cdma_ecno;
    int32_t wcdma_rxlev;
    int32_t wcdma_ecio;
    int32_t wcdma_rscp;
    int32_t wcdma_ber;
    int32_t lte_rxlev;
    int32_t lte_rsrp;
    int32_t lte_rsrq;
    int32_t lte_snr;
    int32_t tdscdma_rscp;
    int32_t nr_rsrp;
    int32_t nr_rsrq;
    int32_t nr_sinr;
} openmipc_hril_wrsp_signal_t;

typedef struct {
    int32_t reason;
    int32_t retry_time;
    int32_t cid;
    int32_t active;
    int32_t mtu;
    int32_t pdu_session_id;
    char    type[16];
    char    net_port_name[16];
    char    address[96];
    char    dns[96];
    char    dns_sec[96];
    char    gateway[64];
    char    pcscf_prim[64];
    char    pcscf_sec[64];
} openmipc_hril_pdp_item_t;

typedef struct {
    openmipc_hril_resp_base_t base;
    uint32_t count;
    uint32_t reserved;
    openmipc_hril_pdp_item_t items[OPENMIPC_HRIL_MAX_PDP_ITEMS];
} openmipc_hril_wrsp_pdp_list_t;

typedef struct {
    int32_t index;
    int32_t dir;          /* 0=MO, 1=MT */
    int32_t state;        /* openmipc_hril_call_state_t */
    int32_t mode;         /* 0=VOICE, 1=DATA */
    int32_t mpty;
    int32_t voice_domain; /* 0=CS, 1=IMS */
    int32_t call_type;    /* 0=VOICE, 1..3=VT */
    int32_t toa_type;     /* 129 or 145 */
    char    number[64];
    char    alpha[64];
} openmipc_hril_call_item_t;

typedef struct {
    openmipc_hril_resp_base_t base;
    uint32_t count;
    uint32_t reserved;
    openmipc_hril_call_item_t items[OPENMIPC_HRIL_MAX_CALL_ITEMS];
} openmipc_hril_wrsp_call_list_t;

typedef struct {
    openmipc_hril_resp_base_t base;
    int32_t msg_ref;
    int32_t err_code;
    char    pdu[560];
} openmipc_hril_wrsp_sms_t;

typedef struct {
    openmipc_hril_resp_base_t base;
    int32_t sms_type;
    int32_t sim_index;
    char    text[560];
} openmipc_hril_wevt_sms_t;

typedef struct {
    openmipc_hril_resp_base_t base;
    int32_t is_registered;
    int32_t reg_tech;
    int32_t service_flags;
    int32_t error_code;
} openmipc_hril_wrsp_ims_reg_t;

/* Compile-time lock on northbound DJSC wire payloads (exact ril_wire_protocol.h parity) */
_Static_assert(sizeof(openmipc_hril_wreq_set_radio_t) == 24u, "wreq_set_radio = 24B");
_Static_assert(sizeof(openmipc_hril_wreq_activate_pdp_t) == 240u, "wreq_activate_pdp = 240B");
_Static_assert(sizeof(openmipc_hril_wreq_dial_t) == 88u, "wreq_dial = 88B");
_Static_assert(sizeof(openmipc_hril_wreq_ims_dial_t) == 96u, "wreq_ims_dial = 96B");
_Static_assert(sizeof(openmipc_hril_wreq_ims_reject_t) == 24u, "wreq_ims_reject = 24B");
_Static_assert(sizeof(openmipc_hril_wreq_sms_t) == 656u, "wreq_sms = 656B");
_Static_assert(sizeof(openmipc_hril_wreq_sms_ack_t) == 32u, "wreq_sms_ack = 32B");
_Static_assert(sizeof(openmipc_hril_wrsp_scalar_t) == 24u, "wrsp_scalar = 24B");
_Static_assert(sizeof(openmipc_hril_wrsp_string_t) == 144u, "wrsp_string = 144B");
_Static_assert(sizeof(openmipc_hril_wrsp_sim_status_t) == 64u, "wrsp_sim_status = 64B");
_Static_assert(sizeof(openmipc_hril_wrsp_operator_t) == 128u, "wrsp_operator = 128B");
_Static_assert(sizeof(openmipc_hril_wrsp_reg_status_t) == 56u, "wrsp_reg_status = 56B");
_Static_assert(sizeof(openmipc_hril_wrsp_signal_t) == 80u, "wrsp_signal = 80B");
_Static_assert(sizeof(openmipc_hril_wrsp_pdp_list_t) == 2168u, "wrsp_pdp_list = 2168B");
_Static_assert(sizeof(openmipc_hril_wrsp_call_list_t) == 1304u, "wrsp_call_list = 1304B");
_Static_assert(sizeof(openmipc_hril_wrsp_sms_t) == 584u, "wrsp_sms = 584B");
_Static_assert(sizeof(openmipc_hril_wevt_sms_t) == 584u, "wevt_sms = 584B");
_Static_assert(sizeof(openmipc_hril_wrsp_ims_reg_t) == 32u, "wrsp_ims_reg = 32B");

/* Extended XCAP + VoWiFi routing summary wire payload (OP 0x0580) */
typedef struct {
    openmipc_hril_resp_base_t base;
    int32_t  ims_registered;
    int32_t  ims_reg_tech;      /* 0=NONE, 1=LTE, 2=IWLAN, 3=NR */
    int32_t  ims_service_flags; /* VOICE/VIDEO/SMS/UT */
    int32_t  wfc_state;         /* wfc_state_t */
    int32_t  wfc_rat;           /* wfc_rat_t */
    int32_t  wfc_natt_enabled;
    int32_t  xcap_loaded;
    uint32_t xcap_flags;        /* b0=CDIV, b1=CW, b2=OIP, b3=OIR_RESTR, b4=ICB, b5=OCB */
    uint32_t xcap_cdiv_rules;
    uint32_t reserved;
    char     epdg_fqdn[128];
} openmipc_hril_wrsp_xcap_wfc_t;

#define OPENMIPC_HRIL_XCAP_FLAG_CDIV     (1u << 0)
#define OPENMIPC_HRIL_XCAP_FLAG_CW       (1u << 1)
#define OPENMIPC_HRIL_XCAP_FLAG_OIP      (1u << 2)
#define OPENMIPC_HRIL_XCAP_FLAG_OIR_RSTR (1u << 3)
#define OPENMIPC_HRIL_XCAP_FLAG_ICB      (1u << 4)
#define OPENMIPC_HRIL_XCAP_FLAG_OCB      (1u << 5)

/* =========================================================================
 * 5. Domain State Models & Thread-Safe Adapter Context
 * ========================================================================= */

typedef struct {
    int32_t sim_state;
    int32_t sim_type;
    char    iccid[32];          /* wiped on ctx destroy */
    char    iccid_redacted[32]; /* safe for logs/JSON */
    char    imsi[32];           /* wiped on ctx destroy */
    char    imsi_redacted[32];  /* safe for logs/JSON */
} openmipc_hril_sim_info_t;

typedef struct {
    int32_t gw_rxlev;
    int32_t gw_ber;
    int32_t cdma_rssi;
    int32_t cdma_ecno;
    int32_t wcdma_rxlev;
    int32_t wcdma_ecio;
    int32_t wcdma_rscp;
    int32_t wcdma_ber;
    int32_t lte_rxlev;
    int32_t lte_rsrp;
    int32_t lte_rsrq;
    int32_t lte_snr;
    int32_t tdscdma_rscp;
    int32_t nr_rsrp;
    int32_t nr_rsrq;
    int32_t nr_sinr;
} openmipc_hril_signal_t;

typedef struct {
    int32_t  cs_reg_status;
    int32_t  cs_radio_tech;     /* CsRadioTech */
    int32_t  ps_reg_status;
    int32_t  ps_radio_tech;     /* PsRadioTech */
    uint32_t lac_tac;
    uint64_t cell_id;
    int32_t  is_dc_nr_restricted;
    int32_t  is_nr_available;
    int32_t  is_endc_available;
    char     oper_long[64];
    char     oper_short[32];
    char     oper_numeric[16];
} openmipc_hril_reg_state_t;

typedef struct {
    int32_t cid;
    int32_t rat;
    int32_t auth_type;
    int32_t roaming_enable;
    char    apn[64];
    char    protocol[16];
} openmipc_hril_pdp_req_t;

typedef struct {
    char    smsc_pdu[64];
    char    pdu[560];
    int32_t tech; /* 0=GSM, 1=IMS_3GPP, 2=CDMA */
    int32_t msg_ref;
    bool    retry;
} openmipc_hril_sms_req_t;

typedef struct {
    int32_t msg_ref;
    int32_t err_code;
    char    pdu[560];
} openmipc_hril_sms_resp_t;

typedef struct {
    int32_t sms_type;
    int32_t sim_index;
    char    pdu[560];
} openmipc_hril_sms_ind_t;

typedef struct {
    int32_t  ims_registered;
    int32_t  ims_reg_tech;
    int32_t  ims_service_flags;
    wfc_state_t wfc_state;
    wfc_rat_t   wfc_rat;
    bool     wfc_natt_enabled;
    bool     xcap_loaded;
    uint32_t xcap_flags;
    uint32_t xcap_cdiv_rules;
    char     epdg_fqdn[128];
} openmipc_hril_xcap_wfc_t;

#define OPENMIPC_HRIL_MAX_EVT_PAYLOAD   2560u

typedef struct {
    uint16_t evt_opcode;
    uint8_t  slot_id;
    uint8_t  reserved;
    uint32_t payload_len;
    uint8_t  payload[OPENMIPC_HRIL_MAX_EVT_PAYLOAD];
} openmipc_hril_unsol_evt_t;

_Static_assert(sizeof(openmipc_hril_wrsp_pdp_list_t) <= OPENMIPC_HRIL_MAX_EVT_PAYLOAD,
               "pdp_list event must fit in unsol_evt payload");
_Static_assert(sizeof(openmipc_hril_wrsp_call_list_t) <= OPENMIPC_HRIL_MAX_EVT_PAYLOAD,
               "call_list event must fit in unsol_evt payload");
_Static_assert(sizeof(openmipc_hril_wevt_sms_t) <= OPENMIPC_HRIL_MAX_EVT_PAYLOAD,
               "sms event must fit in unsol_evt payload");

typedef void (*openmipc_hril_evt_cb_t)(const openmipc_hril_unsol_evt_t *evt, void *user_ctx);

typedef struct {
    int32_t                  radio_state;
    char                     baseband[96];
    openmipc_hril_sim_info_t sim;
    openmipc_hril_signal_t   signal;
    openmipc_hril_reg_state_t reg;
    int32_t                  last_cell_ps_tech;
    uint32_t                 pdp_count;
    openmipc_hril_pdp_item_t pdps[OPENMIPC_HRIL_MAX_PDP_ITEMS];
    uint32_t                 call_count;
    openmipc_hril_call_item_t calls[OPENMIPC_HRIL_MAX_CALL_ITEMS];
    openmipc_hril_xcap_wfc_t xcap_wfc;
} openmipc_hril_slot_state_t;

typedef struct {
    uint64_t rpc_total;
    uint64_t rpc_errors;
    uint64_t mipc_tx;
    uint64_t mipc_rx;
    uint64_t mipc_ind;
    uint64_t mipc_bad_frames;
    uint64_t link_drops;
    uint64_t reconnects;
    uint64_t gate_rejects;
} openmipc_hril_stats_t;

typedef struct {
    char     mipc_sock_path[MODEM_MAX_PATH_LEN];
    char     enable_flag_path[MODEM_MAX_PATH_LEN];
    bool     force_enable;
    uint32_t rpc_timeout_ms;
    int64_t  expected_peer_uid; /* -1 => accept root or self euid */
} openmipc_hril_config_t;

typedef struct {
    pthread_mutex_t           lock;
    bool                      initialized;
    openmipc_hril_config_t    cfg;
    int                       mipc_fd;
    bool                      connected;
    bool                      ever_connected;
    bool                      subscribed;
    bool                      modem_link_up;
    uint32_t                  next_seq;
    openmipc_hril_evt_cb_t    evt_cb;
    void                     *evt_user;
    openmipc_hril_slot_state_t slots[OPENMIPC_HRIL_MAX_SLOTS];
    openmipc_hril_stats_t     stats;
} openmipc_hril_ctx_t;

/* =========================================================================
 * 6. Public Adapter API
 * ========================================================================= */

void openmipc_hril_config_default(openmipc_hril_config_t *cfg);
int  openmipc_hril_ctx_init(openmipc_hril_ctx_t *ctx, const openmipc_hril_config_t *cfg);
void openmipc_hril_ctx_destroy(openmipc_hril_ctx_t *ctx);
void openmipc_hril_set_evt_callback(openmipc_hril_ctx_t *ctx,
                                    openmipc_hril_evt_cb_t cb, void *user_ctx);

/* Fail-closed runtime isolation gate & PII redaction */
bool openmipc_hril_flag_enabled(const char *flag_path);
bool openmipc_hril_is_runtime_enabled(const openmipc_hril_ctx_t *ctx);
int  openmipc_hril_redact_id(const char *raw, char *out, size_t cap);

/* Connection lifecycle to openmipcd (AF_UNIX SOCK_SEQPACKET + SO_PEERCRED) */
int  openmipc_hril_connect(openmipc_hril_ctx_t *ctx);
void openmipc_hril_disconnect(openmipc_hril_ctx_t *ctx);
bool openmipc_hril_is_connected(openmipc_hril_ctx_t *ctx);
int  openmipc_hril_get_mipc_fd(openmipc_hril_ctx_t *ctx);
void openmipc_hril_get_stats(openmipc_hril_ctx_t *ctx, openmipc_hril_stats_t *out);

/* Northbound 24B DJSC header codec */
int  openmipc_hril_encode_sc_hdr24(uint8_t out[OPENMIPC_HRIL_SC_HDR24_SIZE],
                                   const openmipc_hril_sc_hdr24_t *h);
int  openmipc_hril_decode_sc_hdr24(const uint8_t *in, size_t len,
                                   openmipc_hril_sc_hdr24_t *out);
int  openmipc_hril_send_sc_frame(int fd, const openmipc_hril_sc_hdr24_t *h,
                                 const void *payload);
ssize_t openmipc_hril_recv_sc_frame(int fd, openmipc_hril_sc_hdr24_t *out_hdr,
                                    uint8_t *payload_buf, size_t payload_cap);

/* Pure offline MIPC codec helpers (validated & fuzzed) */
int  openmipc_hril_encode_radio_power_req(uint8_t slot_id, uint16_t txid, bool power_on,
                                          uint8_t *buf, size_t cap, size_t *out_len);
int  openmipc_hril_decode_radio_power_rsp(const uint8_t *buf, size_t len,
                                          int32_t *out_radio_state, int32_t *out_err);

int  openmipc_hril_encode_sim_req(uint8_t slot_id, uint16_t msg_id, uint16_t txid,
                                  uint8_t *buf, size_t cap, size_t *out_len);
int  openmipc_hril_decode_sim_rsp(const uint8_t *buf, size_t len,
                                  openmipc_hril_sim_info_t *out_sim, int32_t *out_err);

int  openmipc_hril_encode_signal_req(uint8_t slot_id, uint16_t txid,
                                     uint8_t *buf, size_t cap, size_t *out_len);
int  openmipc_hril_decode_signal_rsp(const uint8_t *buf, size_t len,
                                     openmipc_hril_signal_t *out_sig, int32_t *out_err);

int  openmipc_hril_encode_reg_req(uint8_t slot_id, uint16_t msg_id, uint16_t txid,
                                  uint8_t domain, uint8_t *buf, size_t cap, size_t *out_len);
int  openmipc_hril_decode_reg_rsp(const uint8_t *buf, size_t len,
                                  openmipc_hril_reg_state_t *inout_reg, int32_t *out_err);

int  openmipc_hril_encode_pdp_setup_req(uint8_t slot_id, uint16_t txid,
                                        const openmipc_hril_pdp_req_t *req,
                                        uint8_t *buf, size_t cap, size_t *out_len);
int  openmipc_hril_encode_pdp_deact_req(uint8_t slot_id, uint16_t txid, int32_t cid,
                                        uint8_t *buf, size_t cap, size_t *out_len);
int  openmipc_hril_decode_pdp_rsp(const uint8_t *buf, size_t len,
                                  openmipc_hril_pdp_item_t *out_item, int32_t *out_err);
int  openmipc_hril_decode_pdp_list_rsp(const uint8_t *buf, size_t len,
                                       openmipc_hril_pdp_item_t *out_items, size_t max_items,
                                       size_t *out_count, int32_t *out_err);

int  openmipc_hril_encode_sms_send_req(uint8_t slot_id, uint16_t txid,
                                       const openmipc_hril_sms_req_t *req,
                                       uint8_t *buf, size_t cap, size_t *out_len);
int  openmipc_hril_decode_sms_send_rsp(const uint8_t *buf, size_t len,
                                       openmipc_hril_sms_resp_t *out_rsp, int32_t *out_err);
int  openmipc_hril_encode_sms_ack_req(uint8_t slot_id, uint16_t txid,
                                      bool ok, int32_t cause,
                                      uint8_t *buf, size_t cap, size_t *out_len);

int  openmipc_hril_encode_call_dial_req(uint8_t slot_id, uint16_t txid,
                                        const char *number, int32_t clir,
                                        bool is_ims, int32_t call_type,
                                        uint8_t *buf, size_t cap, size_t *out_len);
int  openmipc_hril_encode_call_ctrl_req(uint8_t slot_id, uint16_t msg_id, uint16_t txid,
                                        int32_t call_index, int32_t cause,
                                        uint8_t *buf, size_t cap, size_t *out_len);
int  openmipc_hril_decode_call_rsp(const uint8_t *buf, size_t len,
                                   openmipc_hril_call_item_t *out_call, int32_t *out_err);
int  openmipc_hril_decode_call_list_rsp(const uint8_t *buf, size_t len,
                                        openmipc_hril_call_item_t *out_items, size_t max_items,
                                        size_t *out_count, int32_t *out_err);

/* Exact HarmonyOS binary ABI projection helpers */
int  openmipc_hril_fill_abi_card_state(int32_t slot_id, const openmipc_hril_sim_info_t *sim,
                                       bool redacted_iccid, char *iccid_buf, size_t iccid_cap,
                                       openmipc_hril_abi_card_state_t *out);
void openmipc_hril_fill_abi_rssi(const openmipc_hril_signal_t *sig,
                                 openmipc_hril_abi_rssi_t *out);
void openmipc_hril_fill_abi_reg_status(int32_t reg_type, const openmipc_hril_reg_state_t *reg,
                                       openmipc_hril_abi_reg_status_t *out);
void openmipc_hril_fill_abi_data_call(openmipc_hril_pdp_item_t *pdp_storage,
                                      openmipc_hril_abi_data_call_t *out);
void openmipc_hril_fill_abi_sms_resp(openmipc_hril_sms_resp_t *sms_storage,
                                     openmipc_hril_abi_sms_resp_t *out);
void openmipc_hril_fill_abi_call_info(openmipc_hril_call_item_t *call_storage,
                                      openmipc_hril_abi_call_info_t *out);
int  openmipc_hril_fill_abi_ims_call_info(const openmipc_hril_call_item_t *call,
                                          char num_buf[64], char name_buf[64],
                                          char extras_buf[64],
                                          openmipc_hril_abi_ims_call_info_t *out);
void openmipc_hril_fill_abi_ims_srv_list(const openmipc_hril_xcap_wfc_t *xw,
                                         openmipc_hril_abi_ims_srv_list_t *out);

/* High-level synchronous business RPCs over openmipcd */
int  openmipc_hril_set_radio_power(openmipc_hril_ctx_t *ctx, uint8_t slot_id, bool power_on,
                                   int32_t *out_radio_state);
int  openmipc_hril_get_radio_power(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                   int32_t *out_radio_state);
int  openmipc_hril_get_sim_status(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                  openmipc_hril_sim_info_t *out_sim);
int  openmipc_hril_get_sim_imsi(openmipc_hril_ctx_t *ctx, uint8_t slot_id, bool redacted,
                                char *out, size_t cap);
int  openmipc_hril_get_sim_iccid(openmipc_hril_ctx_t *ctx, uint8_t slot_id, bool redacted,
                                 char *out, size_t cap);
int  openmipc_hril_get_signal_strength(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                       openmipc_hril_signal_t *out_sig);
int  openmipc_hril_get_reg_state(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                 openmipc_hril_reg_state_t *out_reg);
int  openmipc_hril_setup_data_call(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                   const openmipc_hril_pdp_req_t *req,
                                   openmipc_hril_pdp_item_t *out_pdp);
int  openmipc_hril_deactivate_data_call(openmipc_hril_ctx_t *ctx, uint8_t slot_id, int32_t cid);
int  openmipc_hril_get_data_call_list(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                      openmipc_hril_pdp_item_t *out_items, size_t max_items,
                                      size_t *out_count);
int  openmipc_hril_send_sms(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                            const openmipc_hril_sms_req_t *req,
                            openmipc_hril_sms_resp_t *out_rsp);
int  openmipc_hril_send_sms_ack(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                bool ok, int32_t cause);
int  openmipc_hril_dial_call(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                             const char *number, int32_t clir, bool is_ims,
                             int32_t call_type, openmipc_hril_call_item_t *out_call);
int  openmipc_hril_answer_call(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                               int32_t call_index, bool is_ims);
int  openmipc_hril_hangup_call(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                               int32_t call_index, int32_t cause, bool is_ims);
int  openmipc_hril_get_call_list(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                 bool ims_only, openmipc_hril_call_item_t *out_items,
                                 size_t max_items, size_t *out_count);

/* XCAP / VoWiFi integration & routing */
int  openmipc_hril_apply_xcap_xml(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                  const char *xml, size_t xml_len);
int  openmipc_hril_update_wfc_snapshot(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                       const wfc_snapshot_t *snap);
int  openmipc_hril_query_xcap_wfc_status(openmipc_hril_ctx_t *ctx, uint8_t slot_id,
                                         bool query_modem,
                                         openmipc_hril_xcap_wfc_t *out_status);

/* Unsolicited IND & LINK_EVENT processing (for daemon poll loop & fuzzing) */
int  openmipc_hril_process_mipc_ind(openmipc_hril_ctx_t *ctx, const uint8_t *mipc_frame,
                                    size_t frame_len, openmipc_hril_unsol_evt_t *out_evt);
int  openmipc_hril_drain_mipc_events(openmipc_hril_ctx_t *ctx);

/* Northbound 24B DJSC request dispatcher (maps HarmonyOS ril.v1 -> openmipcd) */
int  openmipc_hril_dispatch_sc_frame(openmipc_hril_ctx_t *ctx,
                                     const openmipc_hril_sc_hdr24_t *req_hdr,
                                     const uint8_t *req_payload,
                                     openmipc_hril_sc_hdr24_t *rsp_hdr,
                                     uint8_t *rsp_payload, size_t rsp_cap);

/* Human-readable enum names */
const char *openmipc_hril_radio_tech_name(int32_t tech);
const char *openmipc_hril_sim_state_name(int32_t state);
const char *openmipc_hril_call_state_name(int32_t state);
const char *openmipc_hril_sc_opcode_name(uint16_t opcode);

#ifdef __cplusplus
}
#endif

#endif /* XRING_OPENMIPC_HRIL_ADAPTER_H */
