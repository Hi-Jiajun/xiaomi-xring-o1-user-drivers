/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * test_modem_unit.c - Host L1 unit & concurrency test suite for modem-gpl2
 * (Normal, ASan+UBSan+LSan, TSan, Clang FORTIFY=3, GCC FORTIFY=3).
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
#include "thinmd_rfs_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static unsigned long g_checks = 0ul;
static unsigned long g_fails = 0ul;

#define CHK(cond) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    } \
} while (0)

static void test_static_constants(void)
{
    CHK(sizeof(modem_ipc_hdr_t) == 16u);
    CHK(sizeof(mipc_wire_hdr_t) == 16u);
    CHK(sizeof(mipc_tlv_hdr_t) == 4u);
    CHK(sizeof(mipc_tlv_array_desc_t) == 12u);
    CHK(sizeof(thinmd_dl_hdr_t) == 16u);
    CHK(sizeof(thinmd_dl_ack_t) == 8u);
    CHK(sizeof(rfs_nv_preload_hdr_t) == 16u);
    CHK(sizeof(rfs_md_hdr_t) == 20u);
    CHK(sizeof(rfs_sap_hdr_t) == 12u);
    CHK(sizeof(rfs_sap_tlv_hdr_t) == 8u);
    CHK(sizeof(sph_msg_t) == 32u);
    CHK(sizeof(sph_ccci_buf_t) == 0x0D84u);
    CHK(WWAN_PWRCTL_CMD_POWER_ON == 0x40044700u);
    CHK(WWAN_PWRCTL_CMD_POWERUP == 0x4004470Au);
    CHK(MIPC_MAGIC == 0x24541984u);
    CHK(RFS_NV_PRELOAD_MAGIC == 0xA5A5B4B4u);
    CHK(RFS_SAP_MAGIC == 0x12345678u);
    CHK(SPH_CCCI_PAYLOAD_SYNC == 0xA2A2u);
    CHK(SPH_CCCI_MAX_PAYLOAD_TX == 3434u);
    CHK(SPH_CCCI_MAX_PAYLOAD_RX == 3430u);
}

static void test_common_helpers(void)
{
    uint8_t b[8] = {0};
    modem_put_le16(b, 0x1984u);
    CHK(b[0] == 0x84u && b[1] == 0x19u);
    CHK(modem_get_le16(b) == 0x1984u);

    modem_put_le32(b, 0x24541984u);
    CHK(b[0] == 0x84u && b[1] == 0x19u && b[2] == 0x54u && b[3] == 0x24u);
    CHK(modem_get_le32(b) == 0x24541984u);

    modem_secure_zero(b, sizeof(b));
    for (size_t i = 0u; i < sizeof(b); i++) {
        CHK(b[i] == 0u);
    }

    char dst[4];
    CHK(modem_copy_str(dst, sizeof(dst), "abc") == 0);
    CHK(strcmp(dst, "abc") == 0);
    CHK(modem_copy_str(dst, sizeof(dst), "abcd") == -ENAMETOOLONG);
    CHK(dst[0] == '\0');
    CHK(modem_copy_str(NULL, 4u, "a") == -EINVAL);

    /* socketpair endpoint round-trip & EOF */
    int sp[2] = {-1, -1};
    CHK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sp) == 0);
    if (sp[0] >= 0 && sp[1] >= 0) {
        modem_endpoint_t ep0, ep1;
        modem_ep_init(&ep0);
        modem_ep_init(&ep1);
        char s0[32], s1[32];
        snprintf(s0, sizeof(s0), "fd:%d", sp[0]);
        snprintf(s1, sizeof(s1), "fd:%d", sp[1]);
        CHK(modem_ep_open(&ep0, s0) == 0);
        CHK(modem_ep_open(&ep1, s1) == 0);
        const uint8_t msg[6] = {1, 2, 3, 4, 5, 6};
        uint8_t rbuf[16] = {0};
        CHK(modem_ep_send_msg(&ep0, msg, sizeof(msg)) == 6);
        CHK(modem_ep_recv_msg(&ep1, rbuf, sizeof(rbuf)) == 6);
        CHK(memcmp(rbuf, msg, sizeof(msg)) == 0);
        CHK(modem_ep_recv_msg(&ep1, rbuf, sizeof(rbuf)) == -EAGAIN);
        modem_ep_close(&ep0);
        CHK(modem_ep_recv_msg(&ep1, rbuf, sizeof(rbuf)) == 0);
        modem_ep_close(&ep1);
    }
    /* Invalid endpoint specs */
    modem_endpoint_t bad;
    modem_ep_init(&bad);
    CHK(modem_ep_open(&bad, "fd:") == -EINVAL);
    CHK(modem_ep_open(&bad, "fd:+3") == -EINVAL);
    CHK(modem_ep_open(&bad, "fd: 3") == -EINVAL);
    CHK(modem_ep_open(&bad, "fd:notanumber") == -EINVAL);
    CHK(modem_ep_open(&bad, "fd:-5") == -EINVAL);
    CHK(modem_ep_open(&bad, "fifo:missingcomma") == -EINVAL);
    CHK(modem_ep_open(&bad, "unix:") == -EINVAL);

    /* Strict numeric CLI parsers */
    int64_t iv = 0;
    uint64_t uv = 0u;
    CHK(modem_parse_i64_range("100", 0, 1000, &iv) == 0 && iv == 100);
    CHK(modem_parse_i64_range("0", 0, 1000, &iv) == 0 && iv == 0);
    CHK(modem_parse_i64_range("not_a_uid", 0, 1000, &iv) == -EINVAL);
    CHK(modem_parse_i64_range("12abc", 0, 1000, &iv) == -EINVAL);
    CHK(modem_parse_i64_range("", 0, 1000, &iv) == -EINVAL);
    CHK(modem_parse_i64_range(" 10", 0, 1000, &iv) == -EINVAL);
    CHK(modem_parse_i64_range("1001", 0, 1000, &iv) == -ERANGE);
    CHK(modem_parse_i64_range("-1", 0, 1000, &iv) == -ERANGE);
    CHK(modem_parse_i64_range("99999999999999999999999", 0, 1000, &iv) == -EINVAL);
    CHK(modem_parse_u64_range("5000", 1u, 300000u, &uv) == 0 && uv == 5000u);
    CHK(modem_parse_u64_range("-1", 1u, 300000u, &uv) == -EINVAL);
    CHK(modem_parse_u64_range("0", 1u, 300000u, &uv) == -ERANGE);
}

static void test_mipc_codec(void)
{
    /* TLV wire alignment matrix (verified against libmipc.so 0x11f24..0x11f68) */
    CHK(mipc_tlv_wire_size(0u) == 16u); /* ERRATUM #1: len==0 => 12B array desc => 16B total */
    CHK(mipc_tlv_wire_size(1u) == 8u);
    CHK(mipc_tlv_wire_size(4u) == 8u);
    CHK(mipc_tlv_wire_size(5u) == 16u);
    CHK(mipc_tlv_wire_size(12u) == 16u);
    CHK(mipc_tlv_wire_size(13u) == 24u);
    CHK(mipc_tlv_wire_size(0xFFE4u) == 0xFFE8u);
    CHK(mipc_tlv_wire_size(0xFFECu) == 0u); /* overflow > 0xFFEF */
    CHK(mipc_tlv_wire_size(0xFFFFu) == 0u);

    /* Unsolicited class checks */
    CHK(!mipc_msg_is_unsolicited(MIPC_SYS_AT_REQ));
    CHK(!mipc_msg_is_unsolicited(MIPC_CALL_DIAL_REQ));
    CHK(mipc_msg_is_unsolicited(MIPC_CALL_STATUS_IND));
    CHK(mipc_msg_is_unsolicited(MIPC_IMS_REG_STATE_IND));
    CHK(!mipc_msg_is_unsolicited(0x8003u)); /* CMD */
    CHK(mipc_msg_is_unsolicited(0xC001u));  /* NTF */

    /* Build golden MIPC_SYS_AT_REQ frame and verify exact byte layout */
    uint8_t buf[256];
    memset(buf, 0xCC, sizeof(buf));
    mipc_builder_t b;
    size_t total = 0u;
    CHK(mipc_builder_init(&b, buf, sizeof(buf), 1u, MIPC_SYS_AT_REQ, 0x0042u) == 0);
    CHK(mipc_builder_add_cstr(&b, MIPC_T_AT_STR, "AT+CSQ") == 0); /* 7B incl NUL -> 4+7=11 -> 16B */
    CHK(mipc_builder_add_u8(&b, 0x0002u, 0x7Au) == 0);            /* 1B -> 4+1=5 -> 8B */
    mipc_tlv_array_desc_t desc = { 0u, 0u, 0x0100u, 3u };
    CHK(mipc_builder_add_array_desc(&b, 0x0009u, &desc) == 0);    /* len==0 -> 16B */
    CHK(mipc_builder_finish(&b, &total) == 0);
    CHK(total == 16u + 16u + 8u + 16u);
    CHK(modem_get_le32(buf + 0u) == MIPC_MAGIC);
    CHK(buf[8] == 1u && buf[9] == 0u);
    CHK(modem_get_le16(buf + 10u) == MIPC_SYS_AT_REQ);
    CHK(modem_get_le16(buf + 12u) == 0x0042u);
    CHK(modem_get_le16(buf + 14u) == 40u);
    /* Verify zero-padded trailing bytes after "AT+CSQ\0" (offset 16+4+7=27..31) */
    for (size_t i = 27u; i < 32u; i++) {
        CHK(buf[i] == 0u);
    }
    /* Reject adding TLV after finish */
    CHK(mipc_builder_add_u8(&b, 0x0003u, 1u) == -EINVAL);

    /* Decode round-trip */
    mipc_decoded_msg_t dec;
    CHK(mipc_decode_frame(buf, total, &dec) == 0);
    CHK(dec.hdr.sim_ps_id == 1u);
    CHK(dec.hdr.msg_id == MIPC_SYS_AT_REQ);
    CHK(dec.hdr.txid == 0x0042u);
    CHK(dec.hdr.payload_len == 40u);
    CHK(dec.tlv_count == 3u);

    const mipc_tlv_view_t *t1 = mipc_find_tlv(&dec, MIPC_T_AT_STR);
    CHK(t1 && t1->wire_len == 7u && t1->body_len == 7u && t1->padded_len == 16u);
    CHK(t1 && strcmp((const char *)t1->val, "AT+CSQ") == 0);

    const mipc_tlv_view_t *t2 = mipc_find_tlv(&dec, 0x0002u);
    CHK(t2 && t2->wire_len == 1u && t2->val[0] == 0x7Au);

    const mipc_tlv_view_t *t3 = mipc_find_tlv(&dec, 0x0009u);
    CHK(t3 && t3->is_array && t3->raw_type == 0x8009u && t3->wire_len == 0u && t3->body_len == 12u);
    CHK(t3 && modem_get_le16(t3->val + 8u) == 0x0100u && modem_get_le16(t3->val + 10u) == 3u);

    /* Unsolicited IND forces txid=0xFFFF even if caller passes 0x1234 */
    CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_IMS_REG_STATE_IND, 0x1234u) == 0);
    CHK(mipc_builder_finish(&b, &total) == 0);
    CHK(total == 16u);
    CHK(mipc_decode_frame(buf, total, &dec) == 0);
    CHK(dec.hdr.txid == MIPC_TXID_UNSOL && dec.tlv_count == 0u);

    /* Negative tests: bad magic, truncated header, length mismatch, unaligned payload */
    uint8_t bad[40];
    memcpy(bad, buf, 16u);
    bad[0] ^= 0xFFu;
    CHK(mipc_decode_frame(bad, 16u, &dec) == -EBADMSG);
    CHK(mipc_decode_frame(buf, 15u, &dec) == -EBADMSG);
    CHK(mipc_decode_frame(NULL, 16u, &dec) == -EINVAL);

    /* Unaligned payload_len (4 bytes) rejected */
    memset(bad, 0, sizeof(bad));
    modem_put_le32(bad, MIPC_MAGIC);
    modem_put_le16(bad + 14u, 4u);
    CHK(mipc_decode_frame(bad, 20u, &dec) == -EBADMSG);

    /* Overflow payload_len (0xFFF0) rejected */
    modem_put_le16(bad + 14u, 0xFFF0u);
    CHK(mipc_decode_header(bad, 16u, &dec.hdr) == -EOVERFLOW);

    /* CRITICAL REGRESSION: OEM libmipc.so @ 0x127b4 OOB read on truncated len==0 TLV (only 8B payload) */
    uint8_t *exact_oob = (uint8_t *)calloc(1u, 24u); /* heap alloc so ASan catches any 1B OOB! */
    CHK(exact_oob != NULL);
    if (exact_oob) {
        modem_put_le32(exact_oob + 0u, MIPC_MAGIC);
        modem_put_le16(exact_oob + 10u, MIPC_SYS_AT_REQ);
        modem_put_le16(exact_oob + 12u, 1u);
        modem_put_le16(exact_oob + 14u, 8u); /* Only 8B left, but len==0 requires 16B! */
        modem_put_le16(exact_oob + 16u, 0x8001u);
        modem_put_le16(exact_oob + 18u, 0u); /* wire_len == 0 */
        CHK(mipc_decode_frame(exact_oob, 24u, &dec) == -EBADMSG);
        free(exact_oob);
    }

    /* Truncated normal TLV (declares len=10 in 8B payload) */
    uint8_t *trunc_tlv = (uint8_t *)calloc(1u, 24u);
    if (trunc_tlv) {
        modem_put_le32(trunc_tlv, MIPC_MAGIC);
        modem_put_le16(trunc_tlv + 14u, 8u);
        modem_put_le16(trunc_tlv + 16u, 1u);
        modem_put_le16(trunc_tlv + 18u, 10u);
        CHK(mipc_decode_frame(trunc_tlv, 24u, &dec) == -EBADMSG);
        /* Integer-overflow TLV len=0xFFFF */
        modem_put_le16(trunc_tlv + 18u, 0xFFFFu);
        CHK(mipc_decode_frame(trunc_tlv, 24u, &dec) == -EBADMSG);
        free(trunc_tlv);
    }

    /* Small buffer ENOSPC on builder & len==0 OOB footgun guard */
    uint8_t tiny[20];
    uint8_t one_b = 0xAAu;
    CHK(mipc_builder_init(&b, tiny, sizeof(tiny), 0u, MIPC_CALL_DIAL_REQ, 1u) == 0);
    CHK(mipc_builder_add_tlv(&b, 0x8001u, &one_b, 0u) == -EINVAL);
    CHK(mipc_builder_add_u8(&b, 1u, 1u) == -ENOSPC);

    /* Max 128 TLVs accepted, 129th rejected with -E2BIG */
    uint8_t *many = (uint8_t *)calloc(1u, 16u + 130u * 8u);
    CHK(many != NULL);
    if (many) {
        size_t mlen = 0u;
        CHK(mipc_builder_init(&b, many, 16u + 130u * 8u, 0u, MIPC_NW_GET_NR_STATE_REQ, 7u) == 0);
        for (uint16_t k = 1u; k <= MIPC_MAX_DECODED_TLVS; k++) {
            CHK(mipc_builder_add_u8(&b, k, (uint8_t)k) == 0);
        }
        CHK(mipc_builder_finish(&b, &mlen) == 0);
        CHK(mipc_decode_frame(many, mlen, &dec) == 0 && dec.tlv_count == MIPC_MAX_DECODED_TLVS);

        /* Append 129th TLV */
        CHK(mipc_builder_init(&b, many, 16u + 130u * 8u, 0u, MIPC_NW_GET_NR_STATE_REQ, 8u) == 0);
        for (uint16_t k = 1u; k <= MIPC_MAX_DECODED_TLVS + 1u; k++) {
            CHK(mipc_builder_add_u8(&b, k, 1u) == 0);
        }
        CHK(mipc_builder_finish(&b, &mlen) == 0);
        CHK(mipc_decode_frame(many, mlen, &dec) == -E2BIG);
        free(many);
    }

    /* Name table sanity */
    CHK(strcmp(mipc_msg_id_name(MIPC_CALL_DIAL_REQ), "CALL_DIAL_REQ") == 0);
    CHK(strcmp(mipc_msg_id_name(0x0B05u), "WFC_REQ") == 0);
    CHK(strcmp(mipc_msg_id_name(0x3FFF), "UNKNOWN") == 0);
}

typedef struct {
    mipc_session_table_t *tbl;
    int tid_num;
    int ok_count;
} mipc_tsan_arg_t;

static void *mipc_session_worker(void *arg)
{
    mipc_tsan_arg_t *a = (mipc_tsan_arg_t *)arg;
    for (int i = 0; i < 400; i++) {
        uint16_t txid = 0u;
        int rc = mipc_session_begin(a->tbl, (uint8_t)(i & 1), MIPC_NW_GET_SIGNAL_REQ,
                                    100 + a->tid_num, (uint32_t)i,
                                    (uint64_t)i * 10u, 500u, &txid);
        if (rc == 0) {
            if (txid != 0u && txid != MIPC_TXID_UNSOL) {
                mipc_pending_tx_t out;
                if (mipc_session_complete(a->tbl, txid, &out) == 0 &&
                    out.client_fd == 100 + a->tid_num &&
                    out.client_seq == (uint32_t)i) {
                    a->ok_count++;
                }
            }
        }
    }
    return NULL;
}

static void test_mipc_sessions_and_tsan(void)
{
    mipc_session_table_t tbl;
    CHK(mipc_session_init(&tbl) == 0);

    /* Force TXID wraparound across 0xFFFE -> 1 (must NEVER issue 0xFFFF or 0) */
    tbl.next_txid = 0xFFFDu;
    uint16_t t1 = 0u, t2 = 0u, t3 = 0u;
    CHK(mipc_session_begin(&tbl, 0u, MIPC_SYS_AT_REQ, 10, 1u, 100u, 500u, &t1) == 0);
    CHK(mipc_session_begin(&tbl, 0u, MIPC_SYS_AT_REQ, 10, 2u, 100u, 500u, &t2) == 0);
    CHK(mipc_session_begin(&tbl, 0u, MIPC_SYS_AT_REQ, 10, 3u, 100u, 500u, &t3) == 0);
    CHK(t1 == 0xFFFDu && t2 == 0xFFFEu && t3 == 1u);
    CHK(mipc_session_active_count(&tbl) == 3u);

    /* Expire & client abort & abort_all */
    CHK(mipc_session_abort_client(&tbl, 10) == 3u);
    CHK(mipc_session_active_count(&tbl) == 0u);

    /* Saturate 64 slots */
    for (size_t i = 0u; i < MIPC_SESSION_MAX_SLOTS; i++) {
        uint16_t tx = 0u;
        CHK(mipc_session_begin(&tbl, 0u, MIPC_SMS_SEND_REQ, 20, (uint32_t)i,
                               1000u, (i < 10u) ? 50u : 5000u, &tx) == 0);
    }
    uint16_t extra = 0u;
    CHK(mipc_session_begin(&tbl, 0u, MIPC_SMS_SEND_REQ, 20, 999u, 1000u, 100u, &extra) == -ENOSPC);

    mipc_pending_tx_t exp[16];
    CHK(mipc_session_expire(&tbl, 1050u, exp, 16u) == 10u);
    CHK(mipc_session_active_count(&tbl) == MIPC_SESSION_MAX_SLOTS - 10u);
    uint64_t next_dl = 0u;
    CHK(mipc_session_next_deadline_ms(&tbl, &next_dl) && next_dl == 6000u);
    CHK(mipc_session_complete(&tbl, 0u, NULL) == -EINVAL);
    CHK(mipc_session_complete(&tbl, MIPC_TXID_UNSOL, NULL) == -EINVAL);
    CHK(mipc_session_abort_all(&tbl, NULL, 0u) == MIPC_SESSION_MAX_SLOTS - 10u);
    CHK(!mipc_session_next_deadline_ms(&tbl, &next_dl));
    CHK(mipc_session_active_count(&tbl) == 0u);

    /* P1-30: mipc_session_complete_match preserves pending tx on msg_id/sim_ps_id mismatch */
    {
        uint16_t mtx = 0u;
        mipc_pending_tx_t matched;
        CHK(mipc_session_begin(&tbl, 1u, MIPC_SYS_AT_REQ, 33, 77u, 2000u, 500u, &mtx) == 0);
        CHK(mipc_session_active_count(&tbl) == 1u);
        CHK(mipc_session_complete_match(&tbl, mtx, MIPC_NW_GET_SIGNAL_REQ, 1u, &matched) == -EBADMSG);
        CHK(mipc_session_active_count(&tbl) == 1u);
        CHK(mipc_session_complete_match(&tbl, mtx, MIPC_SYS_AT_REQ, 0u, &matched) == -EBADMSG);
        CHK(mipc_session_active_count(&tbl) == 1u);
        CHK(mipc_session_complete_match(&tbl, mtx, MIPC_CALL_STATUS_IND, 1u, &matched) == -EINVAL);
        CHK(mipc_session_active_count(&tbl) == 1u);
        memset(&matched, 0, sizeof(matched));
        CHK(mipc_session_complete_match(&tbl, mtx, MIPC_SYS_AT_REQ, 1u, &matched) == 0);
        CHK(matched.client_fd == 33 && matched.client_seq == 77u &&
            matched.msg_id == MIPC_SYS_AT_REQ && matched.sim_ps_id == 1u);
        CHK(mipc_session_active_count(&tbl) == 0u);
        CHK(mipc_session_complete_match(&tbl, mtx, MIPC_SYS_AT_REQ, 1u, &matched) == -ENOENT);
    }

    /* P1-30: mipc_validate_response & mipc_msg_result_ok verify type, slot, flags, and result */
    {
        uint8_t wire[128];
        size_t wlen = 0u;
        mipc_builder_t b;
        mipc_decoded_msg_t dm;
        uint32_t rcode = 99u;

        /* Valid AT "OK" response */
        CHK(mipc_builder_init(&b, wire, sizeof(wire), 0u, MIPC_SYS_AT_REQ, 5u) == 0);
        CHK(mipc_builder_add_cstr(&b, MIPC_T_AT_STR, "OK") == 0);
        CHK(mipc_builder_finish(&b, &wlen) == 0);
        CHK(mipc_decode_frame(wire, wlen, &dm) == 0);
        CHK(mipc_validate_response(&dm, 5u, MIPC_SYS_AT_REQ, 0u, true, &rcode) == 0 && rcode == 0u);
        CHK(mipc_validate_response(&dm, 6u, MIPC_SYS_AT_REQ, 0u, true, &rcode) == -EBADMSG);
        CHK(mipc_validate_response(&dm, 5u, MIPC_NW_GET_SIGNAL_REQ, 0u, true, &rcode) == -EBADMSG);
        CHK(mipc_validate_response(&dm, 5u, MIPC_SYS_AT_REQ, 1u, true, &rcode) == -EBADMSG);
        dm.hdr.hdr_flags = 1u;
        CHK(mipc_validate_response(&dm, 5u, MIPC_SYS_AT_REQ, 0u, true, &rcode) == -EBADMSG);

        /* AT "ERROR" response fails result check */
        CHK(mipc_builder_init(&b, wire, sizeof(wire), 0u, MIPC_SYS_AT_REQ, 5u) == 0);
        CHK(mipc_builder_add_cstr(&b, MIPC_T_AT_STR, "+CME ERROR: 3") == 0);
        CHK(mipc_builder_finish(&b, &wlen) == 0);
        CHK(mipc_decode_frame(wire, wlen, &dm) == 0);
        CHK(mipc_validate_response(&dm, 5u, MIPC_SYS_AT_REQ, 0u, true, &rcode) == -EIO && rcode != 0u);

        /* Numeric RESULT=0 vs RESULT=7 and missing RESULT */
        CHK(mipc_builder_init(&b, wire, sizeof(wire), 1u, MIPC_NW_GET_SIGNAL_REQ, 9u) == 0);
        CHK(mipc_builder_add_u32(&b, MIPC_T_RESULT, 0u) == 0);
        CHK(mipc_builder_finish(&b, &wlen) == 0);
        CHK(mipc_decode_frame(wire, wlen, &dm) == 0);
        CHK(mipc_validate_response(&dm, 9u, MIPC_NW_GET_SIGNAL_REQ, 1u, true, &rcode) == 0 && rcode == 0u);

        CHK(mipc_builder_init(&b, wire, sizeof(wire), 1u, MIPC_NW_GET_SIGNAL_REQ, 9u) == 0);
        CHK(mipc_builder_add_u32(&b, MIPC_T_RESULT, 7u) == 0);
        CHK(mipc_builder_finish(&b, &wlen) == 0);
        CHK(mipc_decode_frame(wire, wlen, &dm) == 0);
        CHK(mipc_validate_response(&dm, 9u, MIPC_NW_GET_SIGNAL_REQ, 1u, true, &rcode) == -EIO && rcode == 7u);

        CHK(mipc_builder_init(&b, wire, sizeof(wire), 0u, MIPC_SYS_AT_REQ, 5u) == 0);
        CHK(mipc_builder_finish(&b, &wlen) == 0);
        CHK(mipc_decode_frame(wire, wlen, &dm) == 0);
        CHK(mipc_validate_response(&dm, 5u, MIPC_SYS_AT_REQ, 0u, true, &rcode) == -ENOENT);

        /* B6 (P1-30): strict canonical AT OK line matching rejects substring false positives */
        CHK(mipc_at_response_is_ok("OK", 2u));
        CHK(mipc_at_response_is_ok("\r\nOK\r\n", 6u));
        CHK(mipc_at_response_is_ok("OK\r\n", 4u));
        CHK(mipc_at_response_is_ok("+CGMR: T800-1.0\r\n\r\nOK\r\n", 23u));
        CHK(!mipc_at_response_is_ok("", 0u));
        CHK(!mipc_at_response_is_ok("\r\n\r\n", 4u));
        CHK(!mipc_at_response_is_ok("NOT OK", 6u));
        CHK(!mipc_at_response_is_ok("BROKEN_OK", 9u));
        CHK(!mipc_at_response_is_ok("NOOK", 4u));
        CHK(!mipc_at_response_is_ok("BROKEN", 6u));
        CHK(!mipc_at_response_is_ok("OKAY", 4u));
        CHK(!mipc_at_response_is_ok(" OK", 3u));
        CHK(!mipc_at_response_is_ok("OK ", 3u));
        CHK(!mipc_at_response_is_ok("ok", 2u));
        CHK(!mipc_at_response_is_ok("ERROR: OK", 9u));
        CHK(!mipc_at_response_is_ok("ERROR: OK\r\nOK\r\n", 15u));
        CHK(!mipc_at_response_is_ok("OK\r\nERROR\r\n", 11u));
        CHK(!mipc_at_response_is_ok("+CME ERROR: 3\r\nOK\r\n", 19u));
        CHK(!mipc_at_response_is_ok("+CMS ERROR: 500", 15u));
        CHK(!mipc_at_response_is_ok("NO CARRIER\r\nOK\r\n", 16u));
        CHK(!mipc_at_response_is_ok("BUSY\r\nOK\r\n", 10u));
        CHK(!mipc_at_response_is_ok("OK\r\nTRAILING", 12u));

        {
            static const char *const bad_at_cases[] = {
                "NOT OK",
                "BROKEN_OK",
                "NOOK",
                "BROKEN",
                "ERROR: OK",
                "ERROR: OK\r\nOK\r\n",
                "OK\r\nERROR\r\n",
                "+CMS ERROR: 500",
                "OK\r\nEXTRA",
            };
            for (size_t bi = 0u; bi < sizeof(bad_at_cases) / sizeof(bad_at_cases[0]); bi++) {
                rcode = 0u;
                CHK(mipc_builder_init(&b, wire, sizeof(wire), 0u, MIPC_SYS_AT_REQ, 5u) == 0);
                CHK(mipc_builder_add_cstr(&b, MIPC_T_AT_STR, bad_at_cases[bi]) == 0);
                CHK(mipc_builder_finish(&b, &wlen) == 0);
                CHK(mipc_decode_frame(wire, wlen, &dm) == 0);
                CHK(mipc_validate_response(&dm, 5u, MIPC_SYS_AT_REQ, 0u, true, &rcode) == -EIO &&
                    rcode != 0u);
            }
        }

        /* Duplicate MIPC_T_RESULT TLV must be rejected with -EBADMSG */
        CHK(mipc_builder_init(&b, wire, sizeof(wire), 0u, MIPC_SYS_AT_REQ, 5u) == 0);
        CHK(mipc_builder_add_cstr(&b, MIPC_T_AT_STR, "OK") == 0);
        CHK(mipc_builder_add_cstr(&b, MIPC_T_AT_STR, "ERROR") == 0);
        CHK(mipc_builder_finish(&b, &wlen) == 0);
        CHK(mipc_decode_frame(wire, wlen, &dm) == 0);
        CHK(mipc_validate_response(&dm, 5u, MIPC_SYS_AT_REQ, 0u, true, &rcode) == -EBADMSG);
    }

    /* 8-thread concurrent TSan stress test */
    pthread_t th[8];
    mipc_tsan_arg_t args[8];
    for (int i = 0; i < 8; i++) {
        args[i].tbl = &tbl;
        args[i].tid_num = i;
        args[i].ok_count = 0;
        CHK(pthread_create(&th[i], NULL, mipc_session_worker, &args[i]) == 0);
    }
    int total_ok = 0;
    for (int i = 0; i < 8; i++) {
        pthread_join(th[i], NULL);
        total_ok += args[i].ok_count;
    }
    CHK(total_ok == 8 * 400);
    CHK(mipc_session_active_count(&tbl) == 0u);
    mipc_session_destroy(&tbl);
}

static void mk_dir_p(const char *path)
{
    (void)mkdir(path, 0755);
}

static void write_file_simple(const char *path, const uint8_t *data, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        (void)modem_write_all(fd, data, len);
        close(fd);
    }
}

typedef struct {
    rfs_context_t *ctx;
    int id;
    int passed;
} rfs_tsan_arg_t;

static void *rfs_worker(void *arg)
{
    rfs_tsan_arg_t *a = (rfs_tsan_arg_t *)arg;
    for (int i = 0; i < 60; i++) {
        uint8_t req[128], rsp[128];
        rfs_sap_builder_t b;
        size_t rlen = 0u, splen = 0u;
        char vpath[64];
        snprintf(vpath, sizeof(vpath), "/aee/t%d_%d.dat", a->id, i & 3);

        if (rfs_sap_builder_init(&b, req, sizeof(req), RFS_SAP_OP_CREATE) != 0) {
            continue;
        }
        (void)rfs_sap_builder_add(&b, RFS_SAP_ID_PATH, RFS_SAP_TYPE_STRING,
                                  vpath, (uint32_t)strlen(vpath));
        (void)rfs_sap_builder_finish(&b, &rlen);
        if (rfs_sap_handle_frame(a->ctx, req, rlen, rsp, sizeof(rsp), &splen) == 0) {
            rfs_sap_decoded_t dec;
            if (rfs_sap_decode(rsp, splen, &dec, 0u) == 0) {
                const rfs_sap_tlv_view_t *st = rfs_sap_find(&dec, RFS_SAP_ID_STATUS);
                const rfs_sap_tlv_view_t *fd = rfs_sap_find(&dec, RFS_SAP_ID_FD);
                if (st && (int32_t)modem_get_le32(st->val) == 0 && fd && fd->len == 4u) {
                    uint32_t hid = modem_get_le32(fd->val);
                    (void)rfs_sap_builder_init(&b, req, sizeof(req), RFS_SAP_OP_RELEASE);
                    (void)rfs_sap_builder_add_u32(&b, RFS_SAP_ID_FD, hid);
                    (void)rfs_sap_builder_finish(&b, &rlen);
                    (void)rfs_sap_handle_frame(a->ctx, req, rlen, rsp, sizeof(rsp), &splen);
                    a->passed++;
                }
            }
        }
    }
    return NULL;
}

static void test_thinmd_and_rfs(const char *tmp_base)
{
    /* nv_preload.fw magic 0xA5A5B4B4 validation */
    uint8_t pl[48];
    for (size_t i = 16u; i < sizeof(pl); i++) {
        pl[i] = (uint8_t)(i * 7u);
    }
    uint32_t csum = rfs_compute_preload_checksum(pl + 16u, 32u);
    modem_put_le32(pl + 0u, RFS_NV_PRELOAD_MAGIC);
    modem_put_le32(pl + 4u, 2u);
    modem_put_le32(pl + 8u, sizeof(pl));
    modem_put_le32(pl + 12u, csum);
    rfs_nv_preload_hdr_t ph;
    CHK(rfs_validate_nv_preload(pl, sizeof(pl), &ph) == 0);
    CHK(ph.file_count == 2u && ph.total_bytes == 48u);
    pl[20] ^= 1u;
    CHK(rfs_validate_nv_preload(pl, sizeof(pl), &ph) == -EBADMSG);
    pl[20] ^= 1u;
    pl[0] = 0u;
    CHK(rfs_validate_nv_preload(pl, sizeof(pl), &ph) == -EBADMSG);
    CHK(rfs_validate_nv_preload(pl, 12u, &ph) == -EBADMSG);

    /* ThinMD manifest & download hdr/ack */
    thinmd_fw_item_t items[THINMD_FW_STAGE_COUNT];
    thinmd_fill_default_manifest(items, "/mnt/vendor/firmware", NULL);
    CHK(items[0].is_brom && strstr(items[0].path, "preloader.bin") != NULL);
    CHK(strstr(items[2].path, "boot-bundle.img") != NULL);
    CHK(strstr(items[3].path, "sys-bundle.img") != NULL);
    CHK(strstr(items[4].path, "modem-bundle.img") != NULL);
    CHK(items[5].optional && strstr(items[5].path, "nv_preload.fw") != NULL);

    uint8_t dhb[16];
    thinmd_dl_hdr_t dh = { THINMD_BROM_MAGIC, THINMD_DL_CMD_START, 0u, 1024u, 0u }, dh2;
    thinmd_encode_dl_hdr(dhb, &dh);
    CHK(thinmd_decode_dl_hdr(dhb, 16u, &dh2) == 0 && dh2.total_size == 1024u);
    dhb[0] = 0u;
    CHK(thinmd_decode_dl_hdr(dhb, 16u, &dh2) == -EBADMSG);

    uint8_t ackb[8];
    modem_put_le16(ackb + 0u, THINMD_BROM_STATUS_OK);
    modem_put_le16(ackb + 2u, THINMD_DL_CMD_DATA);
    modem_put_le32(ackb + 4u, 4096u);
    thinmd_dl_ack_t ack;
    CHK(thinmd_decode_dl_ack(ackb, 8u, &ack) == 0 && ack.status == 0x1000u && ack.rx_bytes == 4096u);
    CHK(thinmd_decode_dl_ack(ackb, 7u, &ack) == -EBADMSG);

    /* 15-bit CCCI seq wrap 0x7FFF -> 0 (md_rfs @ 0x11c9c) */
    CHK(rfs_md_next_seq(0u) == 1u);
    CHK(rfs_md_next_seq(0x7FFEu) == 0x7FFFu);
    CHK(rfs_md_next_seq(0x7FFFu) == 0u);
    uint32_t cs = rfs_md_pack_channel_seq(CCCI_MD_RFS_TX, 0x1234u);
    CHK((cs & CCCI_HDR_ASSERT_BIT) != 0u);
    CHK(rfs_md_unpack_channel(cs) == CCCI_MD_RFS_TX);
    CHK(rfs_md_unpack_seq(cs) == 0x1234u);

    /* Setup sandbox directory tree */
    char sub[1024], outside_secret[1024], sym_leaf[1024], sym_dir[1024], sub_evil[1024];
    mk_dir_p(tmp_base);
    CHK(snprintf(outside_secret, sizeof(outside_secret), "%s/secret_outside.txt", tmp_base) < (int)sizeof(outside_secret));
    write_file_simple(outside_secret, (const uint8_t *)"TOPSECRET", 9u);

    const char *dirs[] = {
        "nvdata_md", "protect_f_md", "protect_s_md", "vendor_firmware",
        "nvdata_md_cmn", "mdlpm", "mdota", "nvcfg", "vendor_etc_md", "data_etc_md",
        "sap_aee", "sap_netlog", "sap_gnss", "sap_gnss_log", "sap_lbs",
        "sap_config", "sap_fwlog", "sap_gnss_evil"
    };
    char jail[512];
    CHK(snprintf(jail, sizeof(jail), "%s/jail", tmp_base) < (int)sizeof(jail));
    mk_dir_p(jail);
    for (size_t i = 0u; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        CHK(snprintf(sub, sizeof(sub), "%s/%s", jail, dirs[i]) < (int)sizeof(sub));
        mk_dir_p(sub);
    }
    CHK(snprintf(sub, sizeof(sub), "%s/protect_f_md/MAP_TBL", jail) < (int)sizeof(sub));
    write_file_simple(sub, (const uint8_t *)"MAPDATA123", 10u);
    CHK(snprintf(sub, sizeof(sub), "%s/vendor_firmware/ro.bin", jail) < (int)sizeof(sub));
    write_file_simple(sub, (const uint8_t *)"READONLY", 8u);
    CHK(snprintf(sub_evil, sizeof(sub_evil), "%s/sap_gnss_evil/leak.txt", jail) < (int)sizeof(sub_evil));
    write_file_simple(sub_evil, (const uint8_t *)"NOPE", 4u);

    /* Create symlink escapes inside jail */
    CHK(snprintf(sym_leaf, sizeof(sym_leaf), "%s/protect_f_md/esc_leaf", jail) < (int)sizeof(sym_leaf));
    (void)unlink(sym_leaf);
    CHK(symlink(outside_secret, sym_leaf) == 0);
    CHK(snprintf(sym_dir, sizeof(sym_dir), "%s/sap_aee/esc_dir", jail) < (int)sizeof(sym_dir));
    (void)unlink(sym_dir);
    CHK(symlink(tmp_base, sym_dir) == 0);

    /* Lockfile regression: fd < 0 must NEVER unlink another live daemon's lockfile */
    char lock_p[1024];
    CHK(snprintf(lock_p, sizeof(lock_p), "%s/live_guard.lock", tmp_base) < (int)sizeof(lock_p));
    int lfd = modem_acquire_lockfile(lock_p);
    CHK(lfd >= 0);
    CHK(modem_acquire_lockfile(lock_p) < 0); /* EWOULDBLOCK / EAGAIN */
    modem_release_lockfile(-1, lock_p);
    struct stat lst;
    CHK(lstat(lock_p, &lst) == 0); /* Must still exist! */
    modem_release_lockfile(lfd, lock_p);
    CHK(lstat(lock_p, &lst) != 0 && errno == ENOENT);

    /* Reject overly long sandbox_base instead of silent host_root truncation */
    char huge_root[600];
    memset(huge_root, 'a', sizeof(huge_root) - 1u);
    huge_root[0] = '/';
    huge_root[sizeof(huge_root) - 1u] = '\0';
    rfs_context_t *bad_ctx = (rfs_context_t *)calloc(1u, sizeof(*bad_ctx));
    CHK(bad_ctx != NULL);
    if (bad_ctx) {
        CHK(rfs_ctx_init(bad_ctx, huge_root) == -ENAMETOOLONG);
        free(bad_ctx);
    }

    rfs_context_t *ctx = (rfs_context_t *)calloc(1u, sizeof(*ctx));
    CHK(ctx != NULL);
    if (!ctx) {
        return;
    }
    CHK(rfs_ctx_init(ctx, jail) == 0);

    /* Path traversal & symlink jail attack suite */
    char resolved[1024];
    bool ro = false;
    CHK(rfs_resolve_md_path(ctx, "X:\\MAP_TBL", 10u, false, resolved, sizeof(resolved), &ro) == 0 && !ro);
    CHK(rfs_resolve_md_path(ctx, "W:\\ro.bin", 9u, false, resolved, sizeof(resolved), &ro) == 0 && ro);
    CHK(rfs_resolve_md_path(ctx, "X:\\..\\secret_outside.txt", 24u, false, resolved, sizeof(resolved), NULL) == -EACCES);
    CHK(rfs_resolve_md_path(ctx, "X:\\..\\..\\secret_outside.txt", 27u, false, resolved, sizeof(resolved), NULL) == -EACCES);
    CHK(rfs_resolve_md_path(ctx, "X:\\./MAP_TBL", 12u, false, resolved, sizeof(resolved), NULL) == -EACCES);
    CHK(rfs_resolve_md_path(ctx, "X:\\esc_leaf", 11u, false, resolved, sizeof(resolved), NULL) == -EACCES);
    CHK(rfs_resolve_md_path(ctx, "X:\\bad\0path", 11u, false, resolved, sizeof(resolved), NULL) == -EACCES);
    CHK(rfs_resolve_md_path(ctx, "C:\\etc\\passwd", 13u, false, resolved, sizeof(resolved), NULL) == -EACCES);
    CHK(rfs_resolve_md_path(ctx, "/etc/passwd", 11u, false, resolved, sizeof(resolved), NULL) == -EACCES);

    CHK(rfs_resolve_sap_path(ctx, "/aee/new.log", 12u, true, resolved, sizeof(resolved), NULL) == 0);
    CHK(rfs_resolve_sap_path(ctx, "/gnss_log/t.log", 15u, true, resolved, sizeof(resolved), NULL) == 0);
    CHK(strstr(resolved, "sap_gnss_log") != NULL);
    CHK(rfs_resolve_sap_path(ctx, "/gnss_evil/leak.txt", 19u, false, resolved, sizeof(resolved), NULL) == -EACCES);
    CHK(rfs_resolve_sap_path(ctx, "/aee/../../secret_outside.txt", 29u, false, resolved, sizeof(resolved), NULL) == -EACCES);
    CHK(rfs_resolve_sap_path(ctx, "/aee/esc_dir/secret_outside.txt", 31u, false, resolved, sizeof(resolved), NULL) == -EACCES);
    CHK(rfs_resolve_sap_path(ctx, "/aee/bad\\slash", 14u, true, resolved, sizeof(resolved), NULL) == -EACCES);
    CHK(rfs_resolve_sap_path(ctx, "/aee/ctrl\x01x", 11u, true, resolved, sizeof(resolved), NULL) == -EACCES);

    /* Multi-chunk MD_RFS fragmentation/reassembly (9000 bytes across 3 chunks > 0xD80) */
    uint8_t *big = (uint8_t *)malloc(9000u);
    uint8_t *reasm = (uint8_t *)malloc(10000u);
    uint8_t *pkt = (uint8_t *)malloc(RFS_MD_HDR_SIZE + RFS_MD_CHUNK_MTU);
    CHK(big && reasm && pkt);
    if (big && reasm && pkt) {
        for (size_t i = 0u; i < 9000u; i++) {
            big[i] = (uint8_t)((i * 13u + 5u) & 0xFFu);
        }
        size_t off = 0u;
        uint16_t seq = 0x7FFEu;
        uint32_t out_op = 0u;
        size_t out_len = 0u;
        int last_rc = -1;
        while (off < 9000u) {
            size_t clen = (9000u - off > RFS_MD_CHUNK_MTU) ? RFS_MD_CHUNK_MTU : (9000u - off);
            rfs_md_hdr_t h;
            h.data0 = (off + clen < 9000u) ? RFS_MD_CONT_FLAG : 0u;
            h.packet_len = (uint32_t)(RFS_MD_HDR_SIZE + clen);
            h.channel_seq = rfs_md_pack_channel_seq(CCCI_MD_RFS_RX, seq);
            h.reserved = 0u;
            h.op_id = RFS_MD_OP_WRITE;
            seq = rfs_md_next_seq(seq);
            rfs_md_encode_hdr(pkt, &h);
            memcpy(pkt + RFS_MD_HDR_SIZE, big + off, clen);
            last_rc = rfs_md_feed_chunk(ctx, pkt, RFS_MD_HDR_SIZE + clen,
                                        &out_op, reasm, 10000u, &out_len);
            if (off + clen < 9000u) {
                CHK(last_rc == 1);
            } else {
                CHK(last_rc == 0);
            }
            off += clen;
        }
        CHK(out_op == RFS_MD_OP_WRITE && out_len == 9000u && memcmp(big, reasm, 9000u) == 0);
        CHK(seq == 1u); /* Wrapped 0x7FFE -> 0x7FFF -> 0 -> 1 */

        /* Wrong channel rejected */
        rfs_md_hdr_t bh = { 0u, 20u, rfs_md_pack_channel_seq(CCCI_MD_RFS_TX, 0u), 0u, RFS_MD_OP_STAT };
        rfs_md_encode_hdr(pkt, &bh);
        CHK(rfs_md_feed_chunk(ctx, pkt, 20u, &out_op, reasm, 10000u, &out_len) == -EBADMSG);

        /* Mid-stream op_id switch rejected */
        rfs_md_hdr_t c1 = { RFS_MD_CONT_FLAG, 24u, rfs_md_pack_channel_seq(CCCI_MD_RFS_RX, 0u), 0u, RFS_MD_OP_WRITE };
        rfs_md_encode_hdr(pkt, &c1);
        CHK(rfs_md_feed_chunk(ctx, pkt, 24u, &out_op, reasm, 10000u, &out_len) == 1);
        c1.data0 = 0u;
        c1.channel_seq = rfs_md_pack_channel_seq(CCCI_MD_RFS_RX, 1u);
        c1.op_id = RFS_MD_OP_READ;
        rfs_md_encode_hdr(pkt, &c1);
        CHK(rfs_md_feed_chunk(ctx, pkt, 24u, &out_op, reasm, 10000u, &out_len) == -EPROTO);

        /* Dropped/out-of-order 15-bit sequence gap rejected (-EPROTO) */
        c1.data0 = RFS_MD_CONT_FLAG;
        c1.op_id = RFS_MD_OP_WRITE;
        c1.channel_seq = rfs_md_pack_channel_seq(CCCI_MD_RFS_RX, 10u);
        rfs_md_encode_hdr(pkt, &c1);
        CHK(rfs_md_feed_chunk(ctx, pkt, 24u, &out_op, reasm, 10000u, &out_len) == 1);
        c1.data0 = 0u;
        c1.channel_seq = rfs_md_pack_channel_seq(CCCI_MD_RFS_RX, 13u); /* gap! */
        rfs_md_encode_hdr(pkt, &c1);
        CHK(rfs_md_feed_chunk(ctx, pkt, 24u, &out_op, reasm, 10000u, &out_len) == -EPROTO);

        /* Stale fragment cleanly discarded on rfs_md_on_link_down() */
        c1.data0 = RFS_MD_CONT_FLAG;
        c1.op_id = RFS_MD_OP_STAT;
        c1.channel_seq = rfs_md_pack_channel_seq(CCCI_MD_RFS_RX, 20u);
        rfs_md_encode_hdr(pkt, &c1);
        CHK(rfs_md_feed_chunk(ctx, pkt, 24u, &out_op, reasm, 10000u, &out_len) == 1);
        rfs_md_on_link_down(ctx);
        c1.data0 = 0u;
        c1.packet_len = 22u;
        c1.channel_seq = rfs_md_pack_channel_seq(CCCI_MD_RFS_RX, 0u);
        rfs_md_encode_hdr(pkt, &c1);
        CHK(rfs_md_feed_chunk(ctx, pkt, 22u, &out_op, reasm, 10000u, &out_len) == 0 && out_len == 2u);
    }
    free(big);
    free(reasm);
    free(pkt);

    /* MD_RFS RPC: RO write denied, CHMOD denied, OPEN/READ/CLOSE ok */
    uint8_t req[64], rsp[64];
    size_t rsp_len = 0u;
    modem_put_le32(req, 0x03u); /* write+creat on RO drive W: */
    modem_put_le16(req + 4u, 8u);
    memcpy(req + 6u, "W:\\a.bin", 8u);
    CHK(rfs_md_handle_request(ctx, RFS_MD_OP_OPEN, req, 14u, rsp, sizeof(rsp), &rsp_len) == 0);
    CHK((int32_t)modem_get_le32(rsp) == -EROFS);

    CHK(rfs_md_handle_request(ctx, RFS_MD_OP_CHMOD, req, 4u, rsp, sizeof(rsp), &rsp_len) == 0);
    CHK((int32_t)modem_get_le32(rsp) == -EPERM);

    /* Reject opening directory (-EISDIR), FIFO (-EACCES, non-blocking), or unlinking mount root (-EACCES) */
    modem_put_le32(req, 0x00u);
    modem_put_le16(req + 4u, 3u);
    memcpy(req + 6u, "X:\\", 3u);
    CHK(rfs_md_handle_request(ctx, RFS_MD_OP_OPEN, req, 9u, rsp, sizeof(rsp), &rsp_len) == 0);
    CHK((int32_t)modem_get_le32(rsp) == -EISDIR);

    modem_put_le16(req, 3u);
    memcpy(req + 2u, "X:\\", 3u);
    CHK(rfs_md_handle_request(ctx, RFS_MD_OP_UNLINK, req, 5u, rsp, sizeof(rsp), &rsp_len) == 0);
    CHK((int32_t)modem_get_le32(rsp) == -EACCES);

    char jail_fifo[1024];
    CHK(snprintf(jail_fifo, sizeof(jail_fifo), "%s/protect_f_md/trap.fifo", jail) < (int)sizeof(jail_fifo));
    (void)unlink(jail_fifo);
    CHK(mkfifo(jail_fifo, 0600) == 0);
    modem_put_le32(req, 0x00u);
    modem_put_le16(req + 4u, 12u);
    memcpy(req + 6u, "X:\\trap.fifo", 12u);
    CHK(rfs_md_handle_request(ctx, RFS_MD_OP_OPEN, req, 18u, rsp, sizeof(rsp), &rsp_len) == 0);
    CHK((int32_t)modem_get_le32(rsp) == -EACCES);

    /* REGRESSION: reject O_RDONLY|O_TRUNC (0x04), O_CREAT without write (0x02), unknown flags (0x80) */
    modem_put_le32(req, 0x04u);
    modem_put_le16(req + 4u, 10u);
    memcpy(req + 6u, "X:\\MAP_TBL", 10u);
    CHK(rfs_md_handle_request(ctx, RFS_MD_OP_OPEN, req, 16u, rsp, sizeof(rsp), &rsp_len) == 0);
    CHK((int32_t)modem_get_le32(rsp) == -EINVAL);
    modem_put_le32(req, 0x80u);
    CHK(rfs_md_handle_request(ctx, RFS_MD_OP_OPEN, req, 16u, rsp, sizeof(rsp), &rsp_len) == 0);
    CHK((int32_t)modem_get_le32(rsp) == -EINVAL);
    /* Verify X:\MAP_TBL was NOT truncated! */
    modem_put_le16(req, 10u);
    memcpy(req + 2u, "X:\\MAP_TBL", 10u);
    CHK(rfs_md_handle_request(ctx, RFS_MD_OP_STAT, req, 12u, rsp, sizeof(rsp), &rsp_len) == 0);
    CHK((int32_t)modem_get_le32(rsp) == 0 && modem_get_le32(rsp + 4u) == 10u);

    /* REGRESSION: trailing slash on regular file MUST fail (-EISDIR on OPEN, -ENOTDIR on UNLINK/STAT) */
    modem_put_le32(req, 0x00u);
    modem_put_le16(req + 4u, 11u);
    memcpy(req + 6u, "X:\\MAP_TBL\\", 11u);
    CHK(rfs_md_handle_request(ctx, RFS_MD_OP_OPEN, req, 17u, rsp, sizeof(rsp), &rsp_len) == 0);
    CHK((int32_t)modem_get_le32(rsp) == -EISDIR);
    modem_put_le16(req, 11u);
    memcpy(req + 2u, "X:\\MAP_TBL\\", 11u);
    CHK(rfs_md_handle_request(ctx, RFS_MD_OP_UNLINK, req, 13u, rsp, sizeof(rsp), &rsp_len) == 0);
    CHK((int32_t)modem_get_le32(rsp) == -ENOTDIR);
    CHK(rfs_md_handle_request(ctx, RFS_MD_OP_STAT, req, 13u, rsp, sizeof(rsp), &rsp_len) == 0);
    CHK((int32_t)modem_get_le32(rsp) == -ENOTDIR);
    /* Execute-only (0111) intermediate dir inside RFS jail MUST succeed via O_PATH */
    {
        char xsub[1024], xfile[1056];
        CHK(snprintf(xsub, sizeof(xsub), "%s/protect_f_md/xdir", jail) < (int)sizeof(xsub));
        CHK(snprintf(xfile, sizeof(xfile), "%s/item", xsub) < (int)sizeof(xfile));
        (void)chmod(xsub, 0755);
        (void)unlink(xfile);
        (void)rmdir(xsub);
        CHK(mkdir(xsub, 0755) == 0);
        CHK(modem_write_file_atomic(xfile, "ABCD", 4u) == 0);
        CHK(chmod(xsub, 0111) == 0);
        modem_put_le16(req, 12u);
        memcpy(req + 2u, "X:\\xdir\\item", 12u);
        CHK(rfs_md_handle_request(ctx, RFS_MD_OP_STAT, req, 14u, rsp, sizeof(rsp), &rsp_len) == 0);
        CHK((int32_t)modem_get_le32(rsp) == 0 && modem_get_le32(rsp + 4u) == 4u);
        CHK(chmod(xsub, 0755) == 0);
        (void)unlink(xfile);
        (void)rmdir(xsub);
    }

    /* REGRESSION: modem_ipc_listen / modem_ipc_unlink_sock / atomic write / lockfile hardening */
    {
        char hdir[1024], victim[1056], vsym[1056], vfifo[1056], xanc[1056], xsub2[1088], xst[1120], xlk[1120];
        struct stat vst;
        CHK(snprintf(hdir, sizeof(hdir), "%s/ipc_harden", tmp_base) < (int)sizeof(hdir));
        (void)mkdir(hdir, 0755);
        CHK(snprintf(victim, sizeof(victim), "%s/victim.txt", hdir) < (int)sizeof(victim));
        CHK(snprintf(vsym, sizeof(vsym), "%s/victim.lnk", hdir) < (int)sizeof(vsym));
        CHK(snprintf(vfifo, sizeof(vfifo), "%s/trap.fifo", hdir) < (int)sizeof(vfifo));
        (void)unlink(vsym); (void)unlink(vfifo); (void)unlink(victim);
        CHK(modem_write_file_atomic(victim, "KEEP", 4u) == 0);
        CHK(symlink(victim, vsym) == 0);
        CHK(mkfifo(vfifo, 0600) == 0);
        {
            int saved_cwd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            CHK(saved_cwd >= 0);
            if (saved_cwd >= 0) {
                CHK(chdir(hdir) == 0);
                CHK(modem_ipc_listen("victim.txt", 4) == -EEXIST);
                CHK(modem_ipc_listen("victim.lnk", 4) == -EEXIST);
                CHK(fchdir(saved_cwd) == 0);
                close(saved_cwd);
            }
        }
        modem_ipc_unlink_sock(victim);
        modem_ipc_unlink_sock(vsym);
        CHK(lstat(victim, &vst) == 0 && S_ISREG(vst.st_mode));
        CHK(lstat(vsym, &vst) == 0 && S_ISLNK(vst.st_mode));
        CHK(modem_write_file_atomic(vsym, "NO", 2u) == -ELOOP);
        CHK(modem_write_file_atomic(vfifo, "NO", 2u) == -EINVAL);
        CHK(modem_acquire_lockfile(vsym) == -ELOOP);
        CHK(modem_acquire_lockfile(vfifo) == -EINVAL);

        /* Endpoint type & parent-symlink enforcement (fifo:/unix:/chardev fallback) */
        {
            char ep_spec[1200], f_rx[640], f_tx[640], sym_p[600], trail_s[600], keep_buf[8];
            modem_endpoint_t ep_t;
            int rchk;
            memset(keep_buf, 0, sizeof(keep_buf));
            modem_ep_init(&ep_t);
            CHK(snprintf(ep_spec, sizeof(ep_spec), "fifo:%s,%s", victim, victim) < (int)sizeof(ep_spec));
            CHK(modem_ep_open(&ep_t, ep_spec) == -EINVAL);
            CHK(snprintf(ep_spec, sizeof(ep_spec), "fifo:%s,%s", vfifo, victim) < (int)sizeof(ep_spec));
            CHK(modem_ep_open(&ep_t, ep_spec) == -EINVAL);
            CHK(snprintf(ep_spec, sizeof(ep_spec), "fifo:%s,%s", hdir, vfifo) < (int)sizeof(ep_spec));
            CHK(modem_ep_open(&ep_t, ep_spec) == -EISDIR);
            CHK(modem_ep_open(&ep_t, victim) == -ENODEV);
            CHK(modem_ep_open(&ep_t, vfifo) == -ENODEV);
            CHK(modem_ep_open(&ep_t, hdir) == -EISDIR);
            CHK(snprintf(trail_s, sizeof(trail_s), "%s/", victim) < (int)sizeof(trail_s));
            CHK(modem_ep_open(&ep_t, trail_s) == -EISDIR);
            CHK(snprintf(sym_p, sizeof(sym_p), "%s/sym_sub", hdir) < (int)sizeof(sym_p));
            (void)unlink(sym_p);
            CHK(symlink(".", sym_p) == 0);
            CHK(snprintf(ep_spec, sizeof(ep_spec), "fifo:%s/trap.fifo,%s/trap.fifo", sym_p, hdir) < (int)sizeof(ep_spec));
            CHK(modem_ep_open(&ep_t, ep_spec) == -ELOOP);
            {
                int saved_cwd2 = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                CHK(saved_cwd2 >= 0);
                if (saved_cwd2 >= 0) {
                    CHK(chdir(hdir) == 0);
                    CHK(modem_ep_open(&ep_t, "unix:victim.txt") == -ENOTSOCK);
                    CHK(modem_ep_open(&ep_t, "unix:victim.lnk") == -ELOOP);
                    CHK(modem_ep_open(&ep_t, "unix:sym_sub/missing.sock") == -ELOOP);
                    CHK(fchdir(saved_cwd2) == 0);
                    close(saved_cwd2);
                }
            }
            (void)unlink(sym_p);
            rchk = open(victim, O_RDONLY | O_CLOEXEC);
            CHK(rchk >= 0 && read(rchk, keep_buf, 4u) == 4 && memcmp(keep_buf, "KEEP", 4u) == 0);
            if (rchk >= 0) {
                close(rchk);
            }
            /* Real FIFO pair + /dev/null chardev still succeed */
            CHK(snprintf(f_rx, sizeof(f_rx), "%s/ep_rx.fifo", hdir) < (int)sizeof(f_rx));
            CHK(snprintf(f_tx, sizeof(f_tx), "%s/ep_tx.fifo", hdir) < (int)sizeof(f_tx));
            (void)unlink(f_rx); (void)unlink(f_tx);
            CHK(mkfifo(f_rx, 0600) == 0 && mkfifo(f_tx, 0600) == 0);
            {
                int dummy_rd = open(f_tx, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
                CHK(dummy_rd >= 0);
                CHK(snprintf(ep_spec, sizeof(ep_spec), "fifo:%s,%s", f_rx, f_tx) < (int)sizeof(ep_spec));
                CHK(modem_ep_open(&ep_t, ep_spec) == 0);
                modem_ep_close(&ep_t);
                if (dummy_rd >= 0) {
                    close(dummy_rd);
                }
            }
            (void)unlink(f_rx); (void)unlink(f_tx);
            CHK(modem_ep_open(&ep_t, "/dev/null") == 0);
            modem_ep_close(&ep_t);
        }

        CHK(snprintf(xanc, sizeof(xanc), "%s/xanc", hdir) < (int)sizeof(xanc));
        CHK(snprintf(xsub2, sizeof(xsub2), "%s/sub", xanc) < (int)sizeof(xsub2));
        CHK(snprintf(xst, sizeof(xst), "%s/status.txt", xsub2) < (int)sizeof(xst));
        CHK(snprintf(xlk, sizeof(xlk), "%s/daemon.lock", xsub2) < (int)sizeof(xlk));
        (void)chmod(xanc, 0755);
        (void)unlink(xst); (void)unlink(xlk); (void)rmdir(xsub2); (void)rmdir(xanc);
        CHK(mkdir(xanc, 0755) == 0 && mkdir(xsub2, 0755) == 0);
        CHK(chmod(xanc, 0111) == 0);
        CHK(modem_write_file_atomic(xst, "OK", 2u) == 0);
        {
            int lfd = modem_acquire_lockfile(xlk);
            CHK(lfd >= 0);
            modem_release_lockfile(lfd, xlk);
        }
        CHK(chmod(xanc, 0755) == 0);
        (void)unlink(xst); (void)unlink(xlk); (void)rmdir(xsub2); (void)rmdir(xanc);
        (void)unlink(vfifo); (void)unlink(vsym); (void)unlink(victim); (void)rmdir(hdir);
    }

    /* REGRESSION: RFS_MD_OP_OPEN symlink leaf + intermediate dir symlink via openat() jail */
    modem_put_le32(req, 0x00u);
    modem_put_le16(req + 4u, 11u);
    memcpy(req + 6u, "X:\\esc_leaf", 11u);
    CHK(rfs_md_handle_request(ctx, RFS_MD_OP_OPEN, req, 17u, rsp, sizeof(rsp), &rsp_len) == 0);
    CHK((int32_t)modem_get_le32(rsp) == -EACCES);
    modem_put_le16(req, 11u);
    memcpy(req + 2u, "X:\\esc_leaf", 11u);
    CHK(rfs_md_handle_request(ctx, RFS_MD_OP_STAT, req, 13u, rsp, sizeof(rsp), &rsp_len) == 0);
    CHK((int32_t)modem_get_le32(rsp) == -EACCES);
    CHK(rfs_md_handle_request(ctx, RFS_MD_OP_UNLINK, req, 13u, rsp, sizeof(rsp), &rsp_len) == 0);
    CHK((int32_t)modem_get_le32(rsp) == -EACCES);

    /* REGRESSION: cross-domain handle hijack (SAP_RFS cannot read/write/close MD_RFS handle!) */
    modem_put_le32(req, 0x01u);
    modem_put_le16(req + 4u, 10u);
    memcpy(req + 6u, "X:\\MAP_TBL", 10u);
    CHK(rfs_md_handle_request(ctx, RFS_MD_OP_OPEN, req, 16u, rsp, sizeof(rsp), &rsp_len) == 0);
    CHK((int32_t)modem_get_le32(rsp) == 0);
    uint32_t md_hid = modem_get_le32(rsp + 4u);
    /* Verify RFS_MD_OP_SEEK */
    modem_put_le32(req + 0u, md_hid);
    modem_put_le32(req + 4u, 0u);
    modem_put_le32(req + 8u, 2u); /* SEEK_END */
    CHK(rfs_md_handle_request(ctx, RFS_MD_OP_SEEK, req, 12u, rsp, sizeof(rsp), &rsp_len) == 0);
    CHK((int32_t)modem_get_le32(rsp) == 0 && modem_get_le32(rsp + 4u) == 10u);
    /* SAP tries to READ md_hid -> MUST fail -EBADF */
    {
        uint8_t sreq[96], srsp[96];
        size_t slen = 0u, srlen = 0u;
        rfs_sap_builder_t sb;
        rfs_sap_decoded_t sd;
        CHK(rfs_sap_builder_init(&sb, sreq, sizeof(sreq), RFS_SAP_OP_READ) == 0);
        CHK(rfs_sap_builder_add_u32(&sb, RFS_SAP_ID_FD, md_hid) == 0);
        CHK(rfs_sap_builder_add_u32(&sb, RFS_SAP_ID_SIZE, 16u) == 0);
        CHK(rfs_sap_builder_finish(&sb, &slen) == 0);
        CHK(rfs_sap_handle_frame(ctx, sreq, slen, srsp, sizeof(srsp), &srlen) == 0);
        CHK(rfs_sap_decode(srsp, srlen, &sd, 0u) == 0);
        const rfs_sap_tlv_view_t *sv = rfs_sap_find(&sd, RFS_SAP_ID_STATUS);
        CHK(sv && (int32_t)modem_get_le32(sv->val) == -EBADF);
        /* SAP tries to RELEASE md_hid -> MUST fail -EBADF */
        CHK(rfs_sap_builder_init(&sb, sreq, sizeof(sreq), RFS_SAP_OP_RELEASE) == 0);
        CHK(rfs_sap_builder_add_u32(&sb, RFS_SAP_ID_FD, md_hid) == 0);
        CHK(rfs_sap_builder_finish(&sb, &slen) == 0);
        CHK(rfs_sap_handle_frame(ctx, sreq, slen, srsp, sizeof(srsp), &srlen) == 0);
        CHK(rfs_sap_decode(srsp, srlen, &sd, 0u) == 0);
        sv = rfs_sap_find(&sd, RFS_SAP_ID_STATUS);
        CHK(sv && (int32_t)modem_get_le32(sv->val) == -EBADF);
        /* SAP intermediate dir symlink blocked by openat(O_DIRECTORY|O_NOFOLLOW) */
        const char *sym_sub = "/aee/esc_dir/secret_outside.txt";
        CHK(rfs_sap_builder_init(&sb, sreq, sizeof(sreq), RFS_SAP_OP_OPEN) == 0);
        CHK(rfs_sap_builder_add(&sb, RFS_SAP_ID_PATH, RFS_SAP_TYPE_STRING, sym_sub, (uint32_t)strlen(sym_sub)) == 0);
        CHK(rfs_sap_builder_finish(&sb, &slen) == 0);
        CHK(rfs_sap_handle_frame(ctx, sreq, slen, srsp, sizeof(srsp), &srlen) == 0);
        CHK(rfs_sap_decode(srsp, srlen, &sd, 0u) == 0);
        sv = rfs_sap_find(&sd, RFS_SAP_ID_STATUS);
        CHK(sv && (int32_t)modem_get_le32(sv->val) == -EACCES);
    }
    /* MD closes its own handle cleanly */
    modem_put_le32(req, md_hid);
    CHK(rfs_md_handle_request(ctx, RFS_MD_OP_CLOSE, req, 4u, rsp, sizeof(rsp), &rsp_len) == 0);
    CHK((int32_t)modem_get_le32(rsp) == 0);

    /* REGRESSION: SAP_RFS small rsp_cap must return -ENOSPC with ZERO leaked handles */
    {
        uint8_t sreq[96], tiny_rsp[24];
        size_t slen = 0u, srlen = 0u;
        rfs_sap_builder_t sb;
        CHK(rfs_sap_builder_init(&sb, sreq, sizeof(sreq), RFS_SAP_OP_CREATE) == 0);
        CHK(rfs_sap_builder_add(&sb, RFS_SAP_ID_PATH, RFS_SAP_TYPE_STRING, "/aee/noleak.txt", 15u) == 0);
        CHK(rfs_sap_builder_finish(&sb, &slen) == 0);
        CHK(rfs_sap_handle_frame(ctx, sreq, slen, tiny_rsp, sizeof(tiny_rsp), &srlen) == -ENOSPC);
        int open_cnt = 0;
        for (size_t i = 0u; i < RFS_MAX_OPEN_HANDLES; i++) {
            if (ctx->handles[i].in_use) {
                open_cnt++;
            }
        }
        CHK(open_cnt == 0);
    }

    /* REGRESSION: SAP_RFS READ clamps requested size to rsp_cap instead of failing -ENOSPC */
    {
        uint8_t sreq[96], crsp[64], rrsp[40]; /* 12 hdr + 12 status + 8 data hdr + 8 bytes max */
        size_t slen = 0u, srlen = 0u;
        rfs_sap_builder_t sb;
        rfs_sap_decoded_t sd;
        CHK(rfs_sap_builder_init(&sb, sreq, sizeof(sreq), RFS_SAP_OP_CREATE) == 0);
        CHK(rfs_sap_builder_add(&sb, RFS_SAP_ID_PATH, RFS_SAP_TYPE_STRING, "/aee/clamp.bin", 14u) == 0);
        CHK(rfs_sap_builder_finish(&sb, &slen) == 0);
        CHK(rfs_sap_handle_frame(ctx, sreq, slen, crsp, sizeof(crsp), &srlen) == 0);
        CHK(rfs_sap_decode(crsp, srlen, &sd, 0u) == 0);
        const rfs_sap_tlv_view_t *fv = rfs_sap_find(&sd, RFS_SAP_ID_FD);
        CHK(fv != NULL);
        if (fv) {
            uint32_t shid = modem_get_le32(fv->val);
            const char *txt = "0123456789ABCDEF";
            CHK(rfs_sap_builder_init(&sb, sreq, sizeof(sreq), RFS_SAP_OP_WRITE) == 0);
            CHK(rfs_sap_builder_add_u32(&sb, RFS_SAP_ID_FD, shid) == 0);
            CHK(rfs_sap_builder_add(&sb, RFS_SAP_ID_DATA, RFS_SAP_TYPE_BYTES, txt, 16u) == 0);
            CHK(rfs_sap_builder_finish(&sb, &slen) == 0);
            CHK(rfs_sap_handle_frame(ctx, sreq, slen, crsp, sizeof(crsp), &srlen) == 0);
            CHK(rfs_sap_builder_init(&sb, sreq, sizeof(sreq), RFS_SAP_OP_READ) == 0);
            CHK(rfs_sap_builder_add_u32(&sb, RFS_SAP_ID_FD, shid) == 0);
            CHK(rfs_sap_builder_add_u32(&sb, RFS_SAP_ID_SIZE, 1024u) == 0);
            CHK(rfs_sap_builder_finish(&sb, &slen) == 0);
            CHK(rfs_sap_handle_frame(ctx, sreq, slen, rrsp, sizeof(rrsp), &srlen) == 0);
            CHK(rfs_sap_decode(rrsp, srlen, &sd, 0u) == 0);
            const rfs_sap_tlv_view_t *dv = rfs_sap_find(&sd, RFS_SAP_ID_DATA);
            CHK(dv && dv->len == 8u && memcmp(dv->val, "01234567", 8u) == 0);
            /* Disconnect closes SAP handles cleanly */
            rfs_sap_on_link_down(ctx);
            int open_cnt = 0;
            for (size_t i = 0u; i < RFS_MAX_OPEN_HANDLES; i++) {
                if (ctx->handles[i].in_use) {
                    open_cnt++;
                }
            }
            CHK(open_cnt == 0);
        }
    }

    /* SAP_RFS nested TLV (type==0x10) + depth limit + overflow len */
    uint8_t inner[64], outer[128];
    size_t ilen = 0u, olen = 0u;
    rfs_sap_builder_t bi, bo;
    CHK(rfs_sap_builder_init(&bi, inner, sizeof(inner), RFS_SAP_OP_GETATTR) == 0);
    CHK(rfs_sap_builder_add_u32(&bi, RFS_SAP_ID_SIZE, 77u) == 0);
    CHK(rfs_sap_builder_finish(&bi, &ilen) == 0);
    CHK(rfs_sap_builder_init(&bo, outer, sizeof(outer), RFS_SAP_OP_GETATTR) == 0);
    CHK(rfs_sap_builder_add(&bo, RFS_SAP_ID_NESTED, RFS_SAP_TYPE_NESTED, inner, (uint32_t)ilen) == 0);
    CHK(rfs_sap_builder_finish(&bo, &olen) == 0);
    rfs_sap_decoded_t sdec;
    CHK(rfs_sap_decode(outer, olen, &sdec, 0u) == 0 && sdec.count == 1u);
    CHK(rfs_sap_decode(outer, olen, &sdec, RFS_SAP_MAX_DEPTH) == -ELOOP);
    /* Corrupt length to 0xFFFFFFFF (integer overflow test) */
    modem_put_le32(outer + 16u, 0xFFFFFFFFu);
    CHK(rfs_sap_decode(outer, olen, &sdec, 0u) == -EBADMSG);
    /* SAP OP_CHMOD denied */
    CHK(rfs_sap_builder_init(&bi, inner, sizeof(inner), RFS_SAP_OP_CHMOD) == 0);
    CHK(rfs_sap_builder_finish(&bi, &ilen) == 0);
    CHK(rfs_sap_handle_frame(ctx, inner, ilen, outer, sizeof(outer), &olen) == 0);
    CHK(rfs_sap_decode(outer, olen, &sdec, 0u) == 0);
    const rfs_sap_tlv_view_t *st_v = rfs_sap_find(&sdec, RFS_SAP_ID_STATUS);
    CHK(st_v && (int32_t)modem_get_le32(st_v->val) == -EPERM);
    CHK(ctx->chmod_blocked == 2u);

    /* 4-thread TSan stress test on sandboxed RFS handle table */
    pthread_t th[4];
    rfs_tsan_arg_t rargs[4];
    for (int i = 0; i < 4; i++) {
        rargs[i].ctx = ctx;
        rargs[i].id = i;
        rargs[i].passed = 0;
        CHK(pthread_create(&th[i], NULL, rfs_worker, &rargs[i]) == 0);
    }
    int tot = 0;
    for (int i = 0; i < 4; i++) {
        pthread_join(th[i], NULL);
        tot += rargs[i].passed;
    }
    CHK(tot == 4 * 60);

    rfs_ctx_destroy(ctx);
    free(ctx);
}

typedef struct {
    sph_session_t *sess;
    int ok;
} sph_tsan_arg_t;

static void *sph_ul_worker(void *arg)
{
    sph_tsan_arg_t *a = (sph_tsan_arg_t *)arg;
    sph_ccci_buf_t *fb = (sph_ccci_buf_t *)malloc(sizeof(*fb));
    uint8_t pcm[160];
    memset(pcm, 0x5Au, sizeof(pcm));
    if (fb) {
        for (int i = 0; i < 150; i++) {
            if (sph_session_prepare_ul_frame(a->sess, pcm, sizeof(pcm), 1u, fb) == 0) {
                a->ok++;
            }
        }
        free(fb);
    }
    return NULL;
}

static void test_speech_ccci(void)
{
    /* ACK pairing & classification (libaudioserviceimpl.so @ 0x270c70) */
    CHK(sph_is_ap_need_ack(MSG_A2M_SPH_ON));
    CHK(sph_is_ap_need_ack(MSG_A2M_MUTE_SPH_UL));
    CHK(sph_is_ap_need_ack(MSG_A2M_SPH_APP_ON));
    CHK(sph_is_ap_need_ack(MSG_A2M_SPH_APP_OFF));
    CHK(sph_is_ack_in_pair(MSG_A2M_SPH_APP_ON, MSG_M2A_SPH_APP_ON_ACK));
    CHK(sph_is_ack_in_pair(MSG_A2M_SPH_APP_OFF, MSG_M2A_SPH_APP_OFF_ACK));
    /* Complete 31/31 AP need-ACK & 32/32 MD ACK-back OS4 getSyncType parity checks */
    CHK(sph_is_ap_need_ack(0x2F49u) && sph_is_ap_need_ack(0x2F79u) && sph_is_ap_need_ack(0x2F7Bu));
    CHK(sph_is_ap_need_ack(0x2F80u) && sph_is_ap_need_ack(0x2FB0u) && sph_is_ap_need_ack(0x2FB7u));
    CHK(sph_is_md_ack_back(0xAF49u) && sph_is_md_ack_back(0xAF81u) && sph_is_md_ack_back(0xAFC1u));
    CHK(!sph_is_ap_need_ack(0x2F81u));
    CHK(!sph_is_ap_need_ack(MSG_A2M_SPH_UL_FRAME));
    CHK(sph_is_ap_bypass_queue(MSG_A2M_SPH_UL_FRAME));
    CHK(sph_is_ap_bypass_queue(MSG_A2M_MD_ALIVE_ACK));
    CHK(sph_is_md_ack_back(MSG_M2A_SPH_ON_ACK));
    CHK(sph_is_ack_in_pair(0x2F20u, 0xAF20u));
    CHK(!sph_is_ack_in_pair(0x2F20u, 0xAF21u));
    CHK(!sph_is_ack_in_pair(0x1F20u, 0x9F20u));

    /* Codec info 0xAF75 decode (positive & negative int16_t branches @ 0x26d660) */
    sph_codec_info_t ci;
    sph_decode_codec_info(0x0013u, &ci); /* positive: (0x13>>3)&7 = 2 (SWB 32kHz), codec=3 */
    CHK(ci.band_info == 2u && ci.codec_type == 3u && ci.sample_rate == 32000u);
    sph_decode_codec_info(0x8035u, &ci); /* negative: (0x8035>>4)&3 = 3 (FB 48kHz), codec=5 */
    CHK(ci.band_info == 3u && ci.codec_type == 5u && ci.sample_rate == 48000u);
    sph_decode_codec_info(0x0001u, &ci); /* NB 8kHz */
    CHK(ci.band_info == 0u && ci.sample_rate == 8000u);

    sph_ccci_buf_t *buf = (sph_ccci_buf_t *)calloc(1u, sizeof(*buf));
    sph_ccci_buf_t *scr = (sph_ccci_buf_t *)calloc(1u, sizeof(*scr));
    sph_ccci_buf_t *rep = (sph_ccci_buf_t *)calloc(1u, sizeof(*rep));
    CHK(buf && scr && rep);
    if (!buf || !scr || !rep) {
        free(buf);
        free(scr);
        free(rep);
        return;
    }

    /* Mailbox 16B round-trip */
    sph_msg_t m, dm;
    CHK(sph_config_mailbox(&m, MSG_A2M_SPH_ON, 0x0002u, 0x11223344u) == 0);
    CHK(sph_msg_to_ccci(&m, SPH_CCCI_CH_AUDIO_TX, buf) == 0);
    CHK(buf->wire_len == 16u);
    CHK(modem_get_le32(buf->raw) == 0xFFFFFFFFu);
    CHK(modem_get_le16(buf->raw + 4u) == 0x0002u);
    CHK(modem_get_le16(buf->raw + 6u) == MSG_A2M_SPH_ON);
    CHK(modem_get_le32(buf->raw + 8u) == SPH_CCCI_CH_AUDIO_TX);
    CHK(modem_get_le32(buf->raw + 12u) == 0x11223344u);
    CHK(sph_ccci_classify_and_decode(buf->raw, buf->wire_len, scr, &dm) == 0);
    CHK(dm.buffer_type == SPH_BUF_MAILBOX && dm.msg_id == MSG_A2M_SPH_ON &&
        dm.param_16bit == 2u && dm.param_32bit == 0x11223344u);

    /* Payload TX max boundary (0x0D6A OK, 0x0D6B fails -ENOMEM, NULL fails -ENODEV) */
    uint8_t *bigp = (uint8_t *)malloc(SPH_CCCI_MAX_PAYLOAD_TX + 2u);
    CHK(bigp != NULL);
    if (bigp) {
        memset(bigp, 0x3Cu, SPH_CCCI_MAX_PAYLOAD_TX + 2u);
        CHK(sph_config_payload(&m, MSG_A2M_SPH_UL_FRAME, 7u, bigp, SPH_CCCI_MAX_PAYLOAD_TX) == 0);
        CHK(sph_msg_to_ccci(&m, SPH_CCCI_CH_AUDIO_TX, buf) == 0);
        CHK(buf->wire_len == SPH_CCCI_MAX_WIRE_LEN);
        CHK(modem_get_le16(buf->raw + 0x10u) == SPH_CCCI_PAYLOAD_SYNC);
        CHK(sph_ccci_classify_and_decode(buf->raw, buf->wire_len, scr, &dm) == 0);
        CHK(dm.payload_data_size == SPH_CCCI_MAX_PAYLOAD_TX && dm.payload_addr[0] == 0x3Cu);

        /* Bad sync word rejected */
        buf->raw[0x10] = 0x00u;
        CHK(sph_ccci_classify_and_decode(buf->raw, buf->wire_len, scr, &dm) == -EBADMSG);

        /* 0x0D6B overflow rejected */
        CHK(sph_config_payload(&m, MSG_A2M_SPH_UL_FRAME, 7u, bigp, SPH_CCCI_MAX_PAYLOAD_TX + 1u) == 0);
        CHK(sph_msg_to_ccci(&m, SPH_CCCI_CH_AUDIO_TX, buf) == -ENOMEM);

        /* NULL payload pointer rejected */
        m.payload_addr = NULL;
        m.payload_data_size = 10u;
        CHK(sph_msg_to_ccci(&m, SPH_CCCI_CH_AUDIO_TX, buf) == -ENODEV);

        /* Payload RX (+0x1A payload, idx & total) */
        CHK(sph_config_payload(&m, MSG_M2A_SPH_DL_FRAME, 9u, bigp, 320u) == 0);
        m.payload_idx = 2u;
        m.payload_total = 4u;
        CHK(sph_msg_to_ccci_rx_payload(&m, SPH_CCCI_CH_AUDIO_RX, buf) == 0);
        CHK(buf->wire_len == 26u + 320u);
        CHK(sph_ccci_classify_and_decode(buf->raw, buf->wire_len, scr, &dm) == 0);
        CHK(dm.payload_data_size == 320u && dm.payload_idx == 2u && dm.payload_total == 4u);
        CHK(memcmp(dm.payload_addr, bigp, 320u) == 0);
        free(bigp);
    }

    /* sAP 0xBABA raw sync frame */
    CHK(sph_encode_sap_sync(MSG_M2A_MD_ALIVE, buf) == 0 && buf->wire_len == 4u);
    CHK(sph_ccci_classify_and_decode(buf->raw, 4u, scr, &dm) == 0);
    CHK(dm.buffer_type == SPH_BUF_SAP_SYNC && dm.msg_id == MSG_M2A_MD_ALIVE);

    /* Anti-silence state machine full lifecycle */
    sph_session_t sess;
    CHK(sph_session_init(&sess) == 0);
    uint8_t pcm[32];
    memset(pcm, 0x77u, sizeof(pcm));
    CHK(!sph_session_is_audio_flowing_ready(&sess));
    CHK(sph_session_prepare_ul_frame(&sess, pcm, sizeof(pcm), 1u, buf) == -EPIPE);
    CHK(sess.silent_guard_trips == 1u);

    bool has_rep = false, codec_upd = false, rst = false;
    CHK(sph_config_mailbox(&m, MSG_M2A_MD_ALIVE, 0u, 0u) == 0);
    CHK(sph_session_on_rx_msg(&sess, &m, false, rep, &has_rep, &codec_upd, &rst) == 0);
    CHK(has_rep && sess.md_alive && modem_get_le16(rep->raw + 6u) == MSG_A2M_MD_ALIVE_ACK);

    CHK(sph_session_request_on(&sess, 1u, buf) == 0);
    CHK(sess.call_state == SPH_CALL_WAIT_ON_ACK);
    CHK(sph_session_request_on(&sess, 1u, buf) == -EBUSY);

    /* Wrong ACK rejected */
    CHK(sph_config_mailbox(&m, MSG_M2A_SPH_OFF_ACK, 0u, 0u) == 0);
    CHK(sph_session_on_rx_msg(&sess, &m, false, rep, &has_rep, &codec_upd, &rst) == -EPROTO);
    CHK(sess.ack_mismatch_cnt == 1u);

    /* Correct SPH_ON_ACK auto-emits UL unmute 0x2F08 param16=0 */
    CHK(sph_config_mailbox(&m, MSG_M2A_SPH_ON_ACK, 0u, 0u) == 0);
    CHK(sph_session_on_rx_msg(&sess, &m, false, rep, &has_rep, &codec_upd, &rst) == 0);
    CHK(has_rep && modem_get_le16(rep->raw + 6u) == MSG_A2M_MUTE_SPH_UL &&
        modem_get_le16(rep->raw + 4u) == 0u);
    CHK(sess.call_state == SPH_CALL_WAIT_UNMUTE_ACK);

    /* UL unmute ACK (0xAF08) auto-emits DL unmute 0x2F0A param16=0 (no fake dl_muted=false!) */
    CHK(sph_config_mailbox(&m, MSG_M2A_MUTE_SPH_UL_ACK, 0u, 0u) == 0);
    CHK(sph_session_on_rx_msg(&sess, &m, false, rep, &has_rep, &codec_upd, &rst) == 0);
    CHK(has_rep && modem_get_le16(rep->raw + 6u) == MSG_A2M_MUTE_SPH_DL &&
        modem_get_le16(rep->raw + 4u) == 0u);
    CHK(sess.call_state == SPH_CALL_WAIT_DL_UNMUTE_ACK && !sess.ul_muted && sess.dl_muted);
    CHK(!sph_session_is_audio_flowing_ready(&sess));

    /* DL unmute ACK (0xAF0A) transitions to ACTIVE_UNMUTED with fk_incall=true */
    CHK(sph_config_mailbox(&m, MSG_M2A_MUTE_SPH_DL_ACK, 0u, 0u) == 0);
    CHK(sph_session_on_rx_msg(&sess, &m, false, rep, &has_rep, &codec_upd, &rst) == 0);
    CHK(!has_rep && sph_session_is_audio_flowing_ready(&sess));

    /* 4-thread TSan UL audio stress test */
    pthread_t th[4];
    sph_tsan_arg_t sargs[4];
    for (int i = 0; i < 4; i++) {
        sargs[i].sess = &sess;
        sargs[i].ok = 0;
        CHK(pthread_create(&th[i], NULL, sph_ul_worker, &sargs[i]) == 0);
    }
    int ul_ok = 0;
    for (int i = 0; i < 4; i++) {
        pthread_join(th[i], NULL);
        ul_ok += sargs[i].ok;
    }
    CHK(ul_ok == 600 && sess.ul_frames_tx == 600u);

    /* UL mute blocks UL; DL-only mute MUST allow UL while marking DL muted */
    CHK(sph_session_request_mute(&sess, true, false, buf, rep) == 0);
    CHK(sph_session_prepare_ul_frame(&sess, pcm, sizeof(pcm), 1u, buf) == -EPIPE);
    CHK(sph_session_request_mute(&sess, false, true, buf, rep) == 0);
    CHK(!sph_session_is_dl_unmuted(&sess));
    CHK(sph_session_prepare_ul_frame(&sess, pcm, sizeof(pcm), 1u, buf) == 0);
    sph_session_uncount_ul_frame(&sess, sizeof(pcm));
    CHK(sess.ul_frames_tx == 600u);
    CHK(sph_session_request_mute(&sess, false, false, buf, rep) == 0);
    CHK(sph_session_is_dl_unmuted(&sess));
    CHK(sph_session_prepare_ul_frame(&sess, pcm, sizeof(pcm), 1u, buf) == 0);

    /* sAP 0xBABA reset (0xAFA0) unlocks session and emits 0xBABA 0x2FA0 */
    CHK(sph_encode_sap_sync(MSG_M2A_MD_RESET, buf) == 0);
    CHK(sph_ccci_classify_and_decode(buf->raw, 4u, scr, &dm) == 0);
    CHK(sph_session_on_rx_msg(&sess, &dm, true, rep, &has_rep, &codec_upd, &rst) == 0);
    CHK(rst && has_rep && rep->wire_len == 4u && modem_get_le16(rep->raw + 2u) == MSG_A2M_MD_RESET_ACK);
    CHK(sess.call_state == SPH_CALL_IDLE);

    /* Re-open then cancel pending on (-EAGAIN) preserves md_alive */
    CHK(sph_session_request_on(&sess, 2u, buf) == 0);
    sph_session_cancel_pending_on(&sess);
    CHK(sess.call_state == SPH_CALL_IDLE && sess.md_alive);

    /* Re-open then MD mailbox reset 0xAFA0 cleanly unlocks state */
    CHK(sph_session_request_on(&sess, 2u, buf) == 0);
    CHK(sph_config_mailbox(&m, MSG_M2A_MD_RESET, 0u, 0u) == 0);
    CHK(sph_session_on_rx_msg(&sess, &m, false, rep, &has_rep, &codec_upd, &rst) == 0);
    CHK(rst && has_rep && modem_get_le16(rep->raw + 6u) == MSG_A2M_MD_RESET_ACK);
    CHK(sess.call_state == SPH_CALL_IDLE && !sph_session_is_audio_flowing_ready(&sess));

    /* Re-open & graceful close */
    CHK(sph_session_request_on(&sess, 2u, buf) == 0);
    CHK(sph_session_request_off(&sess, buf) == 0);
    CHK(sph_config_mailbox(&m, MSG_M2A_SPH_OFF_ACK, 0u, 0u) == 0);
    CHK(sph_session_on_rx_msg(&sess, &m, false, rep, &has_rep, &codec_upd, &rst) == 0);
    CHK(sph_session_get_state(&sess) == SPH_CALL_IDLE);

    sph_session_destroy(&sess);
    free(buf);
    free(scr);
    free(rep);
}

int main(int argc, char **argv)
{
    const char *tmp_base = (argc > 1 && argv[1][0] != '\0') ? argv[1] : "./ut_rfs";
    test_static_constants();
    test_common_helpers();
    test_mipc_codec();
    test_mipc_sessions_and_tsan();
    test_thinmd_and_rfs(tmp_base);
    test_speech_ccci();

    if (g_fails != 0ul) {
        fprintf(stderr, "MODEM_UNIT_SUITE_FAIL checks=%lu fails=%lu\n", g_checks, g_fails);
        return 1;
    }
    printf("MODEM_UNIT_SUITE_PASS checks=%lu\n", g_checks);
    return 0;
}
