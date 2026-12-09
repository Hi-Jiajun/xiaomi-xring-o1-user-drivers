/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * thinmd_rfs_proto.h - Independent MTK T800 ThinMD firmware orchestrator and
 * Remote FS (md_rfs + mtk_remotefsd) wire protocol with strict path jail.
 *
 * Verified against OS4.0.5.0 vendor.img disassembly & mtk_pcie_wwan kernel source:
 *   - /dev/wwan_pwrctl ioctls : PWRCTL_CMD_MAGIC='G' (mtk_pwrctl.h, mtk_thinmd @ 0x107ec)
 *   - /dev/wwanD0BromDownload : PORT_F_RAW_DATA, preloader.bin, ACK status 0x1000 (0x181f0)
 *   - /dev/wwanD0FWDownload   : PORT_F_RAW_DATA, efuse/boot-bundle/sys-bundle/modem-bundle/nv_preload
 *   - /dev/wwanD0MDRFS        : PORT_F_RAW_DATA => 20B raw CCCI+op_id hdr (md_rfs @ 0x11c68)
 *                               chunk MTU 0x0D80 (3456 B), bit31 continuation, 15-bit seq wrap 0x8000
 *                               nv_preload.fw magic 0xA5A5B4B4 (md_rfs @ 0x19c5c)
 *   - /dev/wwanD0SAPRFS       : 12B hdr magic 0x12345678 + 8B TLV (mtk_remotefsd @ 0x419c, 0x43f8)
 */
#ifndef XRING_THINMD_RFS_PROTO_H
#define XRING_THINMD_RFS_PROTO_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* /dev/wwan_pwrctl ioctl numbers (MTK _IOW('G', nr, int) = 0x40044700 | nr) */
#define WWAN_PWRCTL_IOC_BASE                0x40044700u
#define WWAN_PWRCTL_CMD_POWER_ON            (WWAN_PWRCTL_IOC_BASE | 0x00u)
#define WWAN_PWRCTL_CMD_POWER_OFF           (WWAN_PWRCTL_IOC_BASE | 0x01u)
#define WWAN_PWRCTL_CMD_WARM_RESET          (WWAN_PWRCTL_IOC_BASE | 0x02u)
#define WWAN_PWRCTL_CMD_COLD_RESET          (WWAN_PWRCTL_IOC_BASE | 0x03u)
#define WWAN_PWRCTL_CMD_TRIGGER_EXCEPTION   (WWAN_PWRCTL_IOC_BASE | 0x05u)
#define WWAN_PWRCTL_CMD_POWERUP             (WWAN_PWRCTL_IOC_BASE | 0x0Au)
#define WWAN_PWRCTL_CMD_MDR_EXCEPTION       (WWAN_PWRCTL_IOC_BASE | 0x0Bu)
#define WWAN_PWRCTL_CMD_SHUB_READY          (WWAN_PWRCTL_IOC_BASE | 0x0Cu)
#define WWAN_PWRCTL_CMD_SHUB_EXCEPTION      (WWAN_PWRCTL_IOC_BASE | 0x0Du)

/* Default OS4.0.5.0 device and firmware paths */
#define THINMD_DEFAULT_PWRCTL_DEV           "/dev/wwan_pwrctl"
#define THINMD_DEFAULT_BROM_DEV             "/dev/wwanD0BromDownload"
#define THINMD_DEFAULT_FW_DEV               "/dev/wwanD0FWDownload"
#define THINMD_DEFAULT_MDRFS_DEV            "/dev/wwanD0MDRFS"
#define THINMD_DEFAULT_SAPRFS_DEV           "/dev/wwanD0SAPRFS"
#define THINMD_DEFAULT_IPC_SOCK             "/dev/unix/socket/dijun/openthinmd.sock"

#define THINMD_FW_STAGE_COUNT               6u
#define THINMD_BROM_STATUS_OK               0x1000u
#define THINMD_BROM_MAGIC                   0x42524F4Du /* 'BROM' packet tag */
#define THINMD_FWDL_MAGIC                   0x4657444Cu /* 'FWDL' packet tag */
#define THINMD_DL_CHUNK_SIZE                4096u

/* Stage 1/2 boot download packet headers */
typedef struct {
    uint32_t magic;      /* THINMD_BROM_MAGIC or THINMD_FWDL_MAGIC */
    uint16_t cmd;        /* stage opcode */
    uint16_t stage_id;   /* 0..5 */
    uint32_t total_size; /* total image bytes */
    uint32_t chunk_len;  /* payload bytes following header */
} thinmd_dl_hdr_t;

_Static_assert(sizeof(thinmd_dl_hdr_t) == 16u, "thinmd_dl_hdr_t must be 16 bytes");
_Static_assert(offsetof(thinmd_dl_hdr_t, magic) == 0u, "dl magic @ 0");
_Static_assert(offsetof(thinmd_dl_hdr_t, cmd) == 4u, "dl cmd @ 4");
_Static_assert(offsetof(thinmd_dl_hdr_t, stage_id) == 6u, "dl stage_id @ 6");
_Static_assert(offsetof(thinmd_dl_hdr_t, total_size) == 8u, "dl total_size @ 8");
_Static_assert(offsetof(thinmd_dl_hdr_t, chunk_len) == 12u, "dl chunk_len @ 12");

typedef struct {
    uint16_t status;    /* THINMD_BROM_STATUS_OK (0x1000) on success */
    uint16_t cmd_echo;
    uint32_t rx_bytes;
} thinmd_dl_ack_t;

_Static_assert(sizeof(thinmd_dl_ack_t) == 8u, "thinmd_dl_ack_t must be 8 bytes");

enum thinmd_dl_cmd {
    THINMD_DL_CMD_START = 0x0001u,
    THINMD_DL_CMD_DATA  = 0x0002u,
    THINMD_DL_CMD_END   = 0x0003u,
    THINMD_DL_CMD_JUMP  = 0x0004u,
};

enum thinmd_boot_state {
    THINMD_STATE_INIT = 0,
    THINMD_STATE_BROM_WAIT = 1,
    THINMD_STATE_BROM_LOADING = 2,
    THINMD_STATE_FW_LOADING = 3,
    THINMD_STATE_READY = 4,
    THINMD_STATE_EXCEPTION = 5,
};

#define RFS_MAX_HOST_PATH                   512u

typedef struct {
    uint16_t stage_id;
    bool     is_brom;
    bool     optional;
    const char *name;
    char     path[RFS_MAX_HOST_PATH];
} thinmd_fw_item_t;

/* nv_preload.fw header (magic 0xA5A5B4B4 verified at md_rfs 0x19c5c) */
#define RFS_NV_PRELOAD_MAGIC                0xA5A5B4B4u
#define RFS_NV_PRELOAD_HDR_SIZE             16u

typedef struct {
    uint32_t magic;       /* 0xA5A5B4B4 */
    uint32_t file_count;
    uint32_t total_bytes;
    uint32_t checksum;    /* simple XOR/sum integrity field */
} rfs_nv_preload_hdr_t;

_Static_assert(sizeof(rfs_nv_preload_hdr_t) == RFS_NV_PRELOAD_HDR_SIZE,
               "rfs_nv_preload_hdr_t must be 16 bytes");

/*
 * md_rfs (/dev/wwanD0MDRFS) 20-byte raw CCCI + op_id header
 * Verified at md_rfs 0x11c40..0x11cb0 and kernel mtk_port.h:129-130.
 */
#define CCCI_MD_RFS_RX                      0x200Eu
#define CCCI_MD_RFS_TX                      0x200Fu
#define CCCI_HDR_ASSERT_BIT                 0x80000000u
#define CCCI_SEQ_MODULO                     0x8000u
#define RFS_MD_CONT_FLAG                    0x80000000u
#define RFS_MD_HDR_SIZE                     20u
#define RFS_MD_CHUNK_MTU                    0x0D80u /* 3456 bytes */
#define RFS_MD_MAX_MSG_BYTES                65536u
#define RFS_MD_DRIVE_COUNT                  10u

typedef struct {
    uint32_t data0;       /* +0x00: bit31 = continuation flag (more chunks follow) */
    uint32_t packet_len;  /* +0x04: 20 + chunk_payload_len */
    uint32_t channel_seq; /* +0x08: bit31=1 | (seq[14:0] << 16) | ch_id[15:0] */
    uint32_t reserved;    /* +0x0c: stream index / reserved */
    uint32_t op_id;       /* +0x10: MD_RFS RPC opcode */
} rfs_md_hdr_t;

_Static_assert(sizeof(rfs_md_hdr_t) == RFS_MD_HDR_SIZE,
               "rfs_md_hdr_t must be exactly 20 bytes");
_Static_assert(offsetof(rfs_md_hdr_t, data0) == 0x00u, "data0 @ 0x00");
_Static_assert(offsetof(rfs_md_hdr_t, packet_len) == 0x04u, "packet_len @ 0x04");
_Static_assert(offsetof(rfs_md_hdr_t, channel_seq) == 0x08u, "channel_seq @ 0x08");
_Static_assert(offsetof(rfs_md_hdr_t, reserved) == 0x0Cu, "reserved @ 0x0C");
_Static_assert(offsetof(rfs_md_hdr_t, op_id) == 0x10u, "op_id @ 0x10");

enum rfs_md_opcode {
    RFS_MD_OP_OPEN      = 0x1001u,
    RFS_MD_OP_CLOSE     = 0x1002u,
    RFS_MD_OP_READ      = 0x1003u,
    RFS_MD_OP_WRITE     = 0x1004u,
    RFS_MD_OP_SEEK      = 0x1005u,
    RFS_MD_OP_STAT      = 0x1006u,
    RFS_MD_OP_MKDIR     = 0x1007u,
    RFS_MD_OP_UNLINK    = 0x1008u,
    RFS_MD_OP_GET_SIZE  = 0x1009u,
    RFS_MD_OP_CHMOD     = 0x100Au, /* Always refused with -EPERM (zero chmod syscall) */
    RFS_MD_OP_ACK_BIT   = 0x80000000u,
};

/*
 * mtk_remotefsd (/dev/wwanD0SAPRFS) 12-byte header + 8-byte TLV items
 * Verified at mtk_remotefsd 0x419c..0x460c.
 */
#define RFS_SAP_MAGIC                       0x12345678u
#define RFS_SAP_HDR_SIZE                    12u
#define RFS_SAP_TLV_HDR_SIZE                8u
#define RFS_SAP_TYPE_U32                    0x0001u
#define RFS_SAP_TYPE_I32                    0x0002u
#define RFS_SAP_TYPE_BYTES                  0x0003u
#define RFS_SAP_TYPE_STRING                 0x0004u
#define RFS_SAP_TYPE_NESTED                 0x0010u /* verified @ 0x4280, 0x434c */
#define RFS_SAP_MAX_ITEMS                   32u
#define RFS_SAP_MAX_DEPTH                   4u
#define RFS_SAP_MOUNT_COUNT                 7u

typedef struct {
    uint32_t magic;      /* +0x00: 0x12345678 */
    uint32_t item_count; /* +0x04: number of TLV items */
    uint32_t opcode;     /* +0x08: opcode / capacity field */
} rfs_sap_hdr_t;

_Static_assert(sizeof(rfs_sap_hdr_t) == RFS_SAP_HDR_SIZE,
               "rfs_sap_hdr_t must be exactly 12 bytes");
_Static_assert(offsetof(rfs_sap_hdr_t, magic) == 0x00u, "sap magic @ 0x00");
_Static_assert(offsetof(rfs_sap_hdr_t, item_count) == 0x04u, "sap item_count @ 0x04");
_Static_assert(offsetof(rfs_sap_hdr_t, opcode) == 0x08u, "sap opcode @ 0x08");

typedef struct {
    uint16_t id;   /* +0x00 */
    uint16_t type; /* +0x02 (0x10 = nested rfs_sap message) */
    uint32_t len;  /* +0x04 */
} rfs_sap_tlv_hdr_t;

_Static_assert(sizeof(rfs_sap_tlv_hdr_t) == RFS_SAP_TLV_HDR_SIZE,
               "rfs_sap_tlv_hdr_t must be exactly 8 bytes");
_Static_assert(offsetof(rfs_sap_tlv_hdr_t, id) == 0x00u, "tlv id @ 0x00");
_Static_assert(offsetof(rfs_sap_tlv_hdr_t, type) == 0x02u, "tlv type @ 0x02");
_Static_assert(offsetof(rfs_sap_tlv_hdr_t, len) == 0x04u, "tlv len @ 0x04");

enum rfs_sap_opcode {
    RFS_SAP_OP_GETATTR  = 1u,
    RFS_SAP_OP_OPEN     = 2u,
    RFS_SAP_OP_READ     = 3u,
    RFS_SAP_OP_WRITE    = 4u,
    RFS_SAP_OP_RELEASE  = 5u,
    RFS_SAP_OP_MKDIR    = 6u,
    RFS_SAP_OP_UNLINK   = 7u,
    RFS_SAP_OP_CHMOD    = 8u, /* Always refused with -EPERM */
    RFS_SAP_OP_CREATE   = 9u,
    RFS_SAP_OP_FSYNC    = 10u,
};

enum rfs_sap_tlv_id {
    RFS_SAP_ID_STATUS   = 1u,
    RFS_SAP_ID_PATH     = 2u,
    RFS_SAP_ID_FD       = 3u,
    RFS_SAP_ID_FLAGS    = 4u,
    RFS_SAP_ID_OFFSET   = 5u,
    RFS_SAP_ID_SIZE     = 6u,
    RFS_SAP_ID_DATA     = 7u,
    RFS_SAP_ID_NESTED   = 8u,
};

typedef struct {
    uint16_t id;
    uint16_t type;
    uint32_t len;
    const uint8_t *val;
} rfs_sap_tlv_view_t;

typedef struct {
    rfs_sap_hdr_t hdr;
    size_t count;
    rfs_sap_tlv_view_t items[RFS_SAP_MAX_ITEMS];
} rfs_sap_decoded_t;

typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   pos;
    uint32_t count;
} rfs_sap_builder_t;

/* Sandboxed handle table + drive/mount map (strict MD vs SAP domain isolation) */
#define RFS_MAX_OPEN_HANDLES 32u

typedef enum {
    RFS_DOMAIN_NONE = 0,
    RFS_DOMAIN_MD   = 1,
    RFS_DOMAIN_SAP  = 2,
} rfs_domain_t;

typedef struct {
    char prefix[32];    /* e.g. "Z:" or "/aee" */
    char host_root[RFS_MAX_HOST_PATH];
    bool read_only;
} rfs_mount_entry_t;

typedef struct {
    bool in_use;
    int  fd;
    bool read_only;
    uint8_t domain;     /* rfs_domain_t: prevents cross-domain handle hijack */
    uint32_t handle_id;
} rfs_handle_slot_t;

typedef struct {
    pthread_mutex_t lock;
    bool initialized;
    rfs_mount_entry_t md_drives[RFS_MD_DRIVE_COUNT];
    size_t md_drive_count;
    rfs_mount_entry_t sap_mounts[RFS_SAP_MOUNT_COUNT];
    size_t sap_mount_count;
    rfs_handle_slot_t handles[RFS_MAX_OPEN_HANDLES];
    uint32_t next_handle_id;
    uint16_t md_tx_seq;
    /* Reassembly buffer for fragmented MD_RFS messages */
    uint8_t  rx_accum[RFS_MD_MAX_MSG_BYTES];
    size_t   rx_accum_len;
    uint32_t rx_accum_op;
    uint16_t rx_expected_seq;
    bool     rx_in_progress;
    /* Security telemetry */
    uint64_t traversal_blocked;
    uint64_t chmod_blocked;
    uint64_t ops_ok;
    uint64_t ops_err;
} rfs_context_t;

/* Header / codec helpers */
int rfs_validate_nv_preload(const uint8_t *buf, size_t len, rfs_nv_preload_hdr_t *out_hdr);
uint32_t rfs_compute_preload_checksum(const uint8_t *payload, size_t len);

void rfs_md_encode_hdr(uint8_t out[RFS_MD_HDR_SIZE], const rfs_md_hdr_t *h);
int rfs_md_decode_hdr(const uint8_t *buf, size_t len, rfs_md_hdr_t *out_h);
uint32_t rfs_md_pack_channel_seq(uint16_t channel_id, uint16_t seq15);
uint16_t rfs_md_unpack_channel(uint32_t channel_seq);
uint16_t rfs_md_unpack_seq(uint32_t channel_seq);
uint16_t rfs_md_next_seq(uint16_t cur_seq);

int rfs_sap_builder_init(rfs_sap_builder_t *b, uint8_t *buf, size_t cap, uint32_t opcode);
int rfs_sap_builder_add(rfs_sap_builder_t *b, uint16_t id, uint16_t type,
                        const void *val, uint32_t len);
int rfs_sap_builder_add_i32(rfs_sap_builder_t *b, uint16_t id, int32_t v);
int rfs_sap_builder_add_u32(rfs_sap_builder_t *b, uint16_t id, uint32_t v);
int rfs_sap_builder_finish(rfs_sap_builder_t *b, size_t *out_len);
int rfs_sap_decode(const uint8_t *buf, size_t len, rfs_sap_decoded_t *out, unsigned depth);
const rfs_sap_tlv_view_t *rfs_sap_find(const rfs_sap_decoded_t *msg, uint16_t id);

/* Strict path traversal jail */
int rfs_resolve_safe_path(const char *host_root, const char *rel_path,
                          bool allow_missing_leaf, char *out_path, size_t out_cap);
int rfs_resolve_md_path(const rfs_context_t *ctx, const char *raw_path, size_t raw_len,
                        bool allow_missing_leaf, char *out_path, size_t out_cap,
                        bool *out_read_only);
int rfs_resolve_sap_path(const rfs_context_t *ctx, const char *raw_path, size_t raw_len,
                         bool allow_missing_leaf, char *out_path, size_t out_cap,
                         bool *out_read_only);

/* Context lifecycle & RPC handlers */
int rfs_ctx_init(rfs_context_t *ctx, const char *sandbox_base);
void rfs_ctx_destroy(rfs_context_t *ctx);
/* Reset MD partial reassembly & close all handles belonging to disconnected peer */
void rfs_md_on_link_down(rfs_context_t *ctx);
void rfs_sap_on_link_down(rfs_context_t *ctx);

/*
 * Feed one raw MD_RFS packet (20B header + chunk).
 * If message is still fragmented (bit31 set), returns 1 (need more chunks).
 * If complete message processed, fills resp_buf with 1+ contiguous framed chunks
 * via out_chunks_len / callback or into single logical payload (for chunked TX).
 */
int rfs_md_feed_chunk(rfs_context_t *ctx, const uint8_t *pkt, size_t pkt_len,
                      uint32_t *out_op, uint8_t *out_payload, size_t out_cap,
                      size_t *out_payload_len);
int rfs_md_handle_request(rfs_context_t *ctx, uint32_t op_id,
                          const uint8_t *req_body, size_t req_len,
                          uint8_t *rsp_body, size_t rsp_cap, size_t *out_rsp_len);
int rfs_sap_handle_frame(rfs_context_t *ctx, const uint8_t *req, size_t req_len,
                         uint8_t *rsp, size_t rsp_cap, size_t *out_rsp_len);

/* ThinMD firmware manifest & download protocol helpers */
void thinmd_fill_default_manifest(thinmd_fw_item_t items[THINMD_FW_STAGE_COUNT],
                                  const char *fw_root, const char *preload_path);
void thinmd_encode_dl_hdr(uint8_t out[16], const thinmd_dl_hdr_t *h);
int thinmd_decode_dl_hdr(const uint8_t *buf, size_t len, thinmd_dl_hdr_t *out_h);
int thinmd_decode_dl_ack(const uint8_t *buf, size_t len, thinmd_dl_ack_t *out_ack);

/* Unix SOCK_SEQPACKET IPC protocol magic & opcodes for openthinmdd */
#define OPENTHINMD_IPC_MAGIC                0x4F544D44u /* 'OTMD' */

enum openthinmd_ipc_opcode {
    OPENTHINMD_IPC_PING         = 0x0001u,
    OPENTHINMD_IPC_GET_STATUS   = 0x0002u,
    OPENTHINMD_IPC_RUN_BOOT     = 0x0003u,
    OPENTHINMD_IPC_POWER_RESET  = 0x0004u,
};

#ifdef __cplusplus
}
#endif

#endif /* XRING_THINMD_RFS_PROTO_H */
