/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * test_cdi_unit.c - Comprehensive L1 unit, boundary, golden-vector, and
 * multi-threaded TSan concurrency test suite for libxrisp_cdi.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xrisp_cdi.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static atomic_uint g_checks = 0u;
static atomic_uint g_fails = 0u;

#define CHK(cond) do {                                                        \
    atomic_fetch_add(&g_checks, 1u);                                          \
    if (!(cond)) {                                                            \
        atomic_fetch_add(&g_fails, 1u);                                       \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
    }                                                                         \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    struct dirent *de;
    int count = 0;

    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.' &&
            (de->d_name[1] == '\0' || (de->d_name[1] == '.' && de->d_name[2] == '\0')))
            continue;
        count++;
    }
    closedir(d);
    /* Subtract 1 for the DIR fd that was open during readdir(). */
    return (count > 0) ? (count - 1) : 0;
}

static void ensure_dir(const char *path)
{
    if (mkdir(path, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "mkdir(%s) failed: %s\n", path, strerror(errno));
        exit(1);
    }
}

/* 1. Verify all 26 TOPIC_PPM opcodes (11 AP->ISP + 15 ISP->AP) & golden wire bytes. */
static void test_ppm_all_26_opcodes(void)
{
    static const uint32_t ap_ops[11] = {
        0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u,
        0x07u, 0x08u, 0x09u, 0x0au, 0x0bu
    };
    static const uint32_t isp_ops[15] = {
        0x00001u, 0x00002u, 0x00003u, 0x00004u,
        0x00100u, 0x00101u, 0x00102u, 0x00103u, 0x00104u,
        0x00105u, 0x00106u, 0x00107u, 0x00108u, 0x00109u,
        0x10000u
    };
    size_t tbl_cnt = 0u;
    const xrisp_ppm_opcode_desc_t *tbl = xrisp_ppm_opcode_table(&tbl_cnt);
    size_t i;

    CHK(tbl != NULL);
    CHK(tbl_cnt == XRISP_PPM_OPCODE_TOTAL);
    CHK(tbl_cnt == 26u);

    /* Round-trip all 11 AP->ISP opcodes in both compact and fixed 457B OS4 wire formats. */
    for (i = 0u; i < 11u; ++i) {
        xrisp_ppm_ap_msg_t in_m, out_c, out_f;
        uint8_t wire_c[XRISP_PPM_AP_WIRE_SIZE];
        uint8_t wire_f[XRISP_PPM_AP_WIRE_SIZE];
        size_t len_c = 0u, len_f = 0u;
        uint32_t op = ap_ops[i];
        size_t j;

        CHK(xrisp_ppm_is_valid_ap_opcode(op));
        CHK(strstr(xrisp_ppm_ap_opcode_name(op), "UNKNOWN") == NULL);
        CHK(xrisp_ppm_expected_rsp_opcode(op) != 0u);

        memset(&in_m, 0, sizeof(in_m));
        in_m.msg_id = 0x1122334455660000ULL + (uint64_t)(i + 1u);
        in_m.opcode = op;
        in_m.payload_len = (uint16_t)(1u + i * 7u);
        for (j = 0u; j < in_m.payload_len; ++j)
            in_m.payload[j] = (uint8_t)((op * 17u + j * 31u) & 0xFFu);

        CHK(xrisp_ppm_encode_ap(&in_m, XRISP_PPM_WIRE_COMPACT, wire_c, sizeof(wire_c), &len_c) == 0);
        CHK(len_c == XRISP_PPM_HDR_SIZE + in_m.payload_len);
        /* Verify exact packed little-endian header bytes against OS4 SendMessage @ 0x14c28..0x14c30. */
        CHK(xrisp_get_le64(wire_c) == in_m.msg_id);
        CHK(xrisp_get_le32(wire_c + 8u) == op);
        CHK(memcmp(wire_c + 12u, in_m.payload, in_m.payload_len) == 0);

        CHK(xrisp_ppm_decode_ap(wire_c, len_c, &out_c) == 0);
        CHK(out_c.msg_id == in_m.msg_id);
        CHK(out_c.opcode == op);
        CHK(out_c.payload_len == in_m.payload_len);
        CHK(memcmp(out_c.payload, in_m.payload, in_m.payload_len) == 0);

        memset(wire_f, 0xAA, sizeof(wire_f));
        CHK(xrisp_ppm_encode_ap(&in_m, XRISP_PPM_WIRE_FIXED, wire_f, sizeof(wire_f), &len_f) == 0);
        CHK(len_f == 457u);
        CHK(!xrisp_ppm_uses_mailbox(len_f));
        /* Verify tail bytes are strictly zero-padded (no uninitialized leakage). */
        for (j = XRISP_PPM_HDR_SIZE + in_m.payload_len; j < 457u; ++j)
            CHK(wire_f[j] == 0u);
        CHK(xrisp_ppm_decode_ap(wire_f, len_f, &out_f) == 0);
        CHK(out_f.msg_id == in_m.msg_id && out_f.opcode == op);
        CHK(out_f.payload_len == XRISP_PPM_AP_PAYLOAD_MAX);
        CHK(memcmp(out_f.payload, in_m.payload, in_m.payload_len) == 0);
    }

    /* Check paired response mapping exactly matches OS4 literal pool. */
    CHK(xrisp_ppm_expected_rsp_opcode(XRISP_OP_PROBE) == 0x100u);
    CHK(xrisp_ppm_expected_rsp_opcode(XRISP_OP_OPEN) == 0x101u);
    CHK(xrisp_ppm_expected_rsp_opcode(XRISP_OP_INIT) == 0x102u);
    CHK(xrisp_ppm_expected_rsp_opcode(XRISP_OP_CREATE_PIPE) == 0x103u);
    CHK(xrisp_ppm_expected_rsp_opcode(XRISP_OP_STREAM_ON) == 0x104u);
    CHK(xrisp_ppm_expected_rsp_opcode(XRISP_OP_REQUEST) == 0x003u);
    CHK(xrisp_ppm_expected_rsp_opcode(XRISP_OP_FLUSH) == 0x105u);
    CHK(xrisp_ppm_expected_rsp_opcode(XRISP_OP_STREAM_OFF) == 0x106u);
    CHK(xrisp_ppm_expected_rsp_opcode(XRISP_OP_DESTROY_PIPE) == 0x107u);
    CHK(xrisp_ppm_expected_rsp_opcode(XRISP_OP_CLOSE) == 0x108u);
    CHK(xrisp_ppm_expected_rsp_opcode(XRISP_OP_FAST_MESSAGE) == 0x109u);
    CHK(xrisp_ppm_expected_rsp_opcode(0x99u) == 0u);

    /* Kernel MBOX (< 60) vs RPMSG (60..487) threshold check. */
    CHK(!xrisp_ppm_uses_mailbox(0u));
    CHK(xrisp_ppm_uses_mailbox(12u));
    CHK(xrisp_ppm_uses_mailbox(59u));
    CHK(!xrisp_ppm_uses_mailbox(60u));
    CHK(!xrisp_ppm_uses_mailbox(457u));

    /* Round-trip all 15 ISP->AP opcodes in both compact and fixed 76B OS4 wire formats. */
    for (i = 0u; i < 15u; ++i) {
        xrisp_ppm_isp_msg_t in_m, out_c, out_f;
        uint8_t wire_c[XRISP_PPM_ISP_WIRE_SIZE];
        uint8_t wire_f[XRISP_PPM_ISP_WIRE_SIZE];
        size_t len_c = 0u, len_f = 0u;
        uint32_t op = isp_ops[i];
        size_t j;

        CHK(xrisp_ppm_is_valid_isp_opcode(op));
        CHK(strstr(xrisp_ppm_isp_opcode_name(op), "UNKNOWN") == NULL);

        memset(&in_m, 0, sizeof(in_m));
        in_m.opcode = op;
        in_m.msg_id = (op == XRISP_NTF_FAST_MESSAGE)
                          ? XRISP_PPM_NOTIFY_MSG_ID
                          : (0x0102030405060000ULL + (uint64_t)(i + 1u));
        in_m.payload_len = (uint16_t)(4u + (i % 7u) * 4u);
        xrisp_put_le32(in_m.payload, (op == XRISP_NTF_FAST_MESSAGE) ? 0x8001u : (uint32_t)i);
        for (j = 4u; j < in_m.payload_len; ++j)
            in_m.payload[j] = (uint8_t)((j * 13u + i) & 0xFFu);

        CHK(xrisp_ppm_encode_isp(&in_m, XRISP_PPM_WIRE_COMPACT, wire_c, sizeof(wire_c), &len_c) == 0);
        CHK(len_c == 12u + in_m.payload_len);
        CHK(xrisp_ppm_decode_isp(wire_c, len_c, &out_c) == 0);
        CHK(out_c.msg_id == in_m.msg_id && out_c.opcode == op && out_c.payload_len == in_m.payload_len);
        CHK(memcmp(out_c.payload, in_m.payload, in_m.payload_len) == 0);

        memset(wire_f, 0x55, sizeof(wire_f));
        CHK(xrisp_ppm_encode_isp(&in_m, XRISP_PPM_WIRE_FIXED, wire_f, sizeof(wire_f), &len_f) == 0);
        CHK(len_f == 76u);
        for (j = 12u + in_m.payload_len; j < 76u; ++j)
            CHK(wire_f[j] == 0u);
        CHK(xrisp_ppm_decode_isp(wire_f, len_f, &out_f) == 0);
        CHK(out_f.msg_id == in_m.msg_id && out_f.opcode == op && out_f.payload_len == 64u);
        if (op != XRISP_NTF_FAST_MESSAGE) {
            uint32_t st = 999u;
            CHK(xrisp_ppm_isp_get_status(&out_f, &st) == 0 && st == (uint32_t)i);
        } else {
            uint32_t st = 0u;
            CHK(xrisp_ppm_isp_get_status(&out_f, &st) == -EPROTO);
        }
    }

    /* Golden OS4 CREATE_PIPE meta_iova offset check (+0x57 = 87 in wire frame). */
    {
        xrisp_ppm_create_pipe_cfg_t cp_in, cp_out;
        xrisp_ppm_ap_msg_t msg, dec;
        uint8_t wire[XRISP_PPM_AP_WIRE_SIZE];
        size_t wlen = 0u;

        memset(&cp_in, 0, sizeof(cp_in));
        cp_in.pipe_id = 2u;
        cp_in.cam_id = 0u;
        cp_in.raw_bits = 14u;
        cp_in.bayer_order = XRISP_BAYER_GRBG;
        cp_in.width = 4096u;
        cp_in.height = 3072u;
        cp_in.stride_bytes = 7168u;
        cp_in.bypass_mask = XRISP_BYPASS_ALL;
        cp_in.meta_iova = 0x41234560ULL;
        cp_in.meta_size = XRISP_BYPASS_SLAB_SIZE;

        CHK(xrisp_ppm_build_create_pipe(42u, &cp_in, &msg) == 0);
        CHK(xrisp_ppm_encode_ap(&msg, XRISP_PPM_WIRE_FIXED, wire, sizeof(wire), &wlen) == 0);
        CHK(wlen == 457u);
        CHK(wire[12] == 2u); /* pipe_id at +0x0c */
        CHK(xrisp_get_le64(wire + 87u) == 0x41234560ULL); /* verified +0x57 */
        CHK(xrisp_ppm_decode_ap(wire, wlen, &dec) == 0);
        CHK(xrisp_ppm_parse_create_pipe(&dec, &cp_out) == 0);
        CHK(cp_out.meta_iova == cp_in.meta_iova && cp_out.width == 4096u && cp_out.height == 3072u);
        CHK(cp_out.raw_bits == 14u && cp_out.bayer_order == XRISP_BAYER_GRBG);
    }

    /* Golden OS4 FAST_MESSAGE u32 type at +0x0c (Sim::ProcessFastMsg @ 0x29b40). */
    {
        uint8_t body[4] = { 0x10u, 0x20u, 0x30u, 0x40u };
        uint8_t wire[XRISP_PPM_AP_WIRE_SIZE];
        size_t wlen = 0u, blen = 0u;
        const uint8_t *bp = NULL;
        uint32_t ftype = 0u;
        xrisp_ppm_ap_msg_t msg, dec;

        CHK(xrisp_ppm_build_fast_msg(7u, XRISP_FAST_AP_TYPE_3, body, sizeof(body), &msg) == 0);
        CHK(xrisp_ppm_encode_ap(&msg, XRISP_PPM_WIRE_COMPACT, wire, sizeof(wire), &wlen) == 0);
        CHK(wlen == 20u);
        CHK(xrisp_get_le32(wire + 12u) == 3u);
        CHK(xrisp_ppm_decode_ap(wire, wlen, &dec) == 0);
        CHK(xrisp_ppm_parse_fast_msg(&dec, &ftype, &bp, &blen) == 0);
        CHK(ftype == 3u && blen == 4u && bp != NULL && memcmp(bp, body, 4u) == 0);
    }

    /* Golden OS4 NotifySensorShutter offsets (+0x00=1<<63, +0x08=0x10000, +0x0c=0x8001, +0x10=cam, +0x19=frame). */
    {
        xrisp_ppm_shutter_notify_t nin = { XRISP_FAST_NTF_SENSOR_SHUTTER, 0u, 0xCAFEBABE12ULL, 987654321ULL };
        xrisp_ppm_shutter_notify_t nout;
        xrisp_ppm_isp_msg_t msg, dec;
        uint8_t wire[XRISP_PPM_ISP_WIRE_SIZE];
        size_t wlen = 0u;

        CHK(xrisp_ppm_build_shutter_notify(&nin, &msg) == 0);
        CHK(xrisp_ppm_encode_isp(&msg, XRISP_PPM_WIRE_FIXED, wire, sizeof(wire), &wlen) == 0);
        CHK(wlen == 76u);
        CHK(xrisp_get_le64(wire + 0u) == XRISP_PPM_NOTIFY_MSG_ID);
        CHK(xrisp_get_le32(wire + 8u) == 0x10000u);
        CHK(xrisp_get_le32(wire + 12u) == 0x8001u);
        CHK(wire[16] == 0u);
        CHK(xrisp_get_le64(wire + 25u) == 0xCAFEBABE12ULL);
        CHK(xrisp_ppm_decode_isp(wire, wlen, &dec) == 0);
        CHK(xrisp_ppm_parse_shutter_notify(&dec, &nout) == 0);
        CHK(nout.frame_id == nin.frame_id && nout.timestamp_ns == nin.timestamp_ns);
    }
}

/* 2. Malformed / truncated / overflow / bad-opcode / bad-CRC frame rejection. */
static void test_ppm_and_vdev_negative(void)
{
    xrisp_ppm_ap_msg_t ap;
    xrisp_ppm_isp_msg_t isp;
    uint8_t buf[512];
    size_t out_len = 0u;
    size_t l;

    /* Invalid opcodes. */
    static const uint32_t bad_ap[] = { 0x00u, 0x0cu, 0x100u, 0x10000u, 0xFFFFFFFFu };
    static const uint32_t bad_isp[] = { 0x00u, 0x05u, 0xffu, 0x10au, 0xFFFFu, 0x10001u, 0xFFFFFFFFu };
    for (l = 0u; l < sizeof(bad_ap) / sizeof(bad_ap[0]); ++l)
        CHK(!xrisp_ppm_is_valid_ap_opcode(bad_ap[l]));
    for (l = 0u; l < sizeof(bad_isp) / sizeof(bad_isp[0]); ++l)
        CHK(!xrisp_ppm_is_valid_isp_opcode(bad_isp[l]));

    /* NULL arguments. */
    CHK(xrisp_ppm_encode_ap(NULL, XRISP_PPM_WIRE_FIXED, buf, sizeof(buf), &out_len) == -EINVAL);
    CHK(xrisp_ppm_decode_ap(NULL, 12u, &ap) == -EINVAL);
    CHK(xrisp_ppm_encode_isp(NULL, XRISP_PPM_WIRE_FIXED, buf, sizeof(buf), &out_len) == -EINVAL);
    CHK(xrisp_ppm_decode_isp(NULL, 12u, &isp) == -EINVAL);

    /* Truncated lengths 0..11 bytes. */
    memset(buf, 0, sizeof(buf));
    xrisp_put_le64(buf, 1u);
    xrisp_put_le32(buf + 8u, 1u);
    for (l = 0u; l < 12u; ++l) {
        CHK(xrisp_ppm_decode_ap(buf, l, &ap) == -EBADMSG);
        CHK(xrisp_ppm_decode_isp(buf, l, &isp) == -EBADMSG);
    }

    /* Oversized decode. */
    CHK(xrisp_ppm_decode_ap(buf, 458u, &ap) == -EMSGSIZE);
    CHK(xrisp_ppm_decode_ap(buf, 488u, &ap) == -EMSGSIZE);
    CHK(xrisp_ppm_decode_isp(buf, 77u, &isp) == -EMSGSIZE);

    /* Zero / bit-63 msg_id checks. */
    memset(&ap, 0, sizeof(ap));
    ap.opcode = XRISP_OP_PROBE;
    ap.msg_id = 0u;
    CHK(xrisp_ppm_encode_ap(&ap, XRISP_PPM_WIRE_COMPACT, buf, sizeof(buf), &out_len) == -EINVAL);
    ap.msg_id = XRISP_PPM_NOTIFY_MSG_ID;
    CHK(xrisp_ppm_encode_ap(&ap, XRISP_PPM_WIRE_COMPACT, buf, sizeof(buf), &out_len) == -EINVAL);
    ap.msg_id = 1u;
    ap.payload_len = 446u;
    CHK(xrisp_ppm_encode_ap(&ap, XRISP_PPM_WIRE_COMPACT, buf, sizeof(buf), &out_len) == -EMSGSIZE);
    ap.payload_len = 1u;
    CHK(xrisp_ppm_encode_ap(&ap, XRISP_PPM_WIRE_FIXED, buf, 456u, &out_len) == -ENOSPC);

    /* Notify msg_id must be exact 1<<63; sync response cannot be 1<<63 or 0. */
    memset(&isp, 0, sizeof(isp));
    isp.opcode = XRISP_NTF_FAST_MESSAGE;
    isp.msg_id = 1u;
    CHK(xrisp_ppm_encode_isp(&isp, XRISP_PPM_WIRE_COMPACT, buf, sizeof(buf), &out_len) == -EINVAL);
    isp.opcode = XRISP_RSP_PROBE;
    isp.msg_id = XRISP_PPM_NOTIFY_MSG_ID;
    CHK(xrisp_ppm_encode_isp(&isp, XRISP_PPM_WIRE_COMPACT, buf, sizeof(buf), &out_len) == -EINVAL);
    isp.msg_id = 0u;
    CHK(xrisp_ppm_encode_isp(&isp, XRISP_PPM_WIRE_COMPACT, buf, sizeof(buf), &out_len) == -EINVAL);
    isp.msg_id = 1u;
    isp.payload_len = 65u;
    CHK(xrisp_ppm_encode_isp(&isp, XRISP_PPM_WIRE_COMPACT, buf, sizeof(buf), &out_len) == -EMSGSIZE);

    /* XCDI virtual device envelope magic / version / kind / CRC / length cap. */
    {
        uint8_t pay[8] = { 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u };
        uint8_t hdr[XRISP_VDEV_HDR_SIZE];
        xrisp_vdev_hdr_t dec;

        /* Known IEEE CRC32 test vector: CRC32("123456789") == 0xCBF43926. */
        CHK(xrisp_crc32((const uint8_t *)"123456789", 9u) == 0xCBF43926u);
        CHK(xrisp_vdev_encode_hdr(XRISP_VDEV_KIND_PPM_AP_TO_ISP, 9u, pay, sizeof(pay), hdr) == 0);
        CHK(xrisp_vdev_decode_hdr(hdr, &dec) == 0);
        CHK(xrisp_vdev_verify_payload(&dec, pay, sizeof(pay)) == 0);

        pay[3] ^= 0x01u;
        CHK(xrisp_vdev_verify_payload(&dec, pay, sizeof(pay)) == -EBADMSG);
        pay[3] ^= 0x01u;
        CHK(xrisp_vdev_verify_payload(&dec, pay, 7u) == -EBADMSG);

        hdr[0] ^= 0xFFu;
        CHK(xrisp_vdev_decode_hdr(hdr, &dec) == -EBADMSG);
        hdr[0] ^= 0xFFu;
        xrisp_put_le16(hdr + 4u, 2u);
        CHK(xrisp_vdev_decode_hdr(hdr, &dec) == -EPROTONOSUPPORT);
        xrisp_put_le16(hdr + 4u, 1u);
        xrisp_put_le16(hdr + 6u, 0x55u);
        CHK(xrisp_vdev_decode_hdr(hdr, &dec) == -EPROTO);
        xrisp_put_le16(hdr + 6u, XRISP_VDEV_KIND_PPM_AP_TO_ISP);
        xrisp_put_le32(hdr + 12u, XRISP_VDEV_MAX_PAYLOAD + 1u);
        CHK(xrisp_vdev_decode_hdr(hdr, &dec) == -EMSGSIZE);
    }

    /* Request build/parse round-trip & invalid input rejection. */
    {
        xrisp_ppm_request_cfg_t rq = {
            .pipe_id = 1u, .cam_id = 0u, .flags = 0u, .reserved = 0u,
            .frame_id = 55u, .raw_buf_iova = 0x42000000ULL, .raw_buf_size = 7168u * 16u,
            .meta_iova = 0x41000000ULL, .meta_size = 1024u,
            .exposure_ns = 5000000ULL, .iso = 400u
        };
        xrisp_ppm_request_cfg_t out_rq;
        CHK(xrisp_ppm_build_request(3u, &rq, &ap) == 0);
        CHK(xrisp_ppm_parse_request(&ap, &out_rq) == 0);
        CHK(out_rq.frame_id == 55u && out_rq.iso == 400u && out_rq.raw_buf_iova == 0x42000000ULL);
        rq.meta_size = 512u;
        CHK(xrisp_ppm_build_request(3u, &rq, &ap) == -EINVAL);
        rq.meta_size = 1024u;
        rq.meta_iova = 0x41000004ULL; /* unaligned */
        CHK(xrisp_ppm_build_request(3u, &rq, &ap) == -EINVAL);
        rq.meta_iova = UINT64_MAX - 511u; /* wraparound */
        CHK(xrisp_ppm_build_request(3u, &rq, &ap) == -EINVAL);
        rq.meta_iova = 0x41000000ULL;
        rq.raw_buf_iova = UINT64_MAX - 15u; /* wraparound */
        CHK(xrisp_ppm_build_request(3u, &rq, &ap) == -EINVAL);
    }

    /* Oversized struct payload_len guards against OOB reads in parsers. */
    {
        xrisp_ppm_ap_msg_t bad_ap_m;
        xrisp_ppm_isp_msg_t bad_isp_m;
        xrisp_ppm_create_pipe_cfg_t cp_o;
        xrisp_ppm_request_cfg_t rq_o;
        xrisp_ppm_shutter_notify_t nt_o;
        const uint8_t *bp = NULL;
        size_t bl = 0u;
        uint32_t ft = 0u, st = 0u;

        memset(&bad_ap_m, 0, sizeof(bad_ap_m));
        bad_ap_m.opcode = XRISP_OP_FAST_MESSAGE;
        bad_ap_m.payload_len = XRISP_PPM_AP_PAYLOAD_MAX + 1u;
        CHK(xrisp_ppm_parse_fast_msg(&bad_ap_m, &ft, &bp, &bl) == -EMSGSIZE);
        bad_ap_m.opcode = XRISP_OP_CREATE_PIPE;
        CHK(xrisp_ppm_parse_create_pipe(&bad_ap_m, &cp_o) == -EMSGSIZE);
        bad_ap_m.opcode = XRISP_OP_REQUEST;
        CHK(xrisp_ppm_parse_request(&bad_ap_m, &rq_o) == -EMSGSIZE);

        memset(&bad_isp_m, 0, sizeof(bad_isp_m));
        bad_isp_m.msg_id = XRISP_PPM_NOTIFY_MSG_ID;
        bad_isp_m.opcode = XRISP_NTF_FAST_MESSAGE;
        bad_isp_m.payload_len = XRISP_PPM_ISP_PAYLOAD_MAX + 1u;
        CHK(xrisp_ppm_parse_shutter_notify(&bad_isp_m, &nt_o) == -EMSGSIZE);
        bad_isp_m.msg_id = 1u;
        bad_isp_m.opcode = XRISP_RSP_PROBE;
        CHK(xrisp_ppm_isp_get_status(&bad_isp_m, &st) == -EMSGSIZE);

        /* Strict CREATE_PIPE geometry/stride/alignment validation. */
        memset(&cp_o, 0, sizeof(cp_o));
        cp_o.cam_id = 0u;
        cp_o.raw_bits = 14u;
        cp_o.bayer_order = 0u;
        cp_o.width = 16u;
        cp_o.height = 8u;
        cp_o.stride_bytes = 27u; /* < min_stride 28 */
        cp_o.bypass_mask = 1u;
        cp_o.meta_iova = 0x41000000ULL;
        cp_o.meta_size = 1024u;
        CHK(xrisp_ppm_build_create_pipe(1u, &cp_o, &bad_ap_m) == -EINVAL);
        cp_o.stride_bytes = 28u;
        cp_o.width = 14u; /* not multiple of 4 */
        CHK(xrisp_ppm_build_create_pipe(1u, &cp_o, &bad_ap_m) == -EINVAL);
        cp_o.width = 16u;
        cp_o.height = 7u; /* odd height */
        CHK(xrisp_ppm_build_create_pipe(1u, &cp_o, &bad_ap_m) == -EINVAL);
        cp_o.height = 8u;
        cp_o.meta_iova = 0x41000004ULL; /* unaligned */
        CHK(xrisp_ppm_build_create_pipe(1u, &cp_o, &bad_ap_m) == -EINVAL);
        cp_o.meta_iova = UINT64_MAX - 511u; /* wraparound */
        CHK(xrisp_ppm_build_create_pipe(1u, &cp_o, &bad_ap_m) == -EINVAL);
    }
}

/* 3. bypass_info_mgr placeholder slab & all 4 non-null firmware assertions. */
static void test_bypass_info_mgr_slab(void)
{
    const uint64_t base = 0x41000000ULL;
    xrisp_bypass_cfg_t cfg;
    uint8_t slab[XRISP_BYPASS_SLAB_SIZE];
    uint8_t mut[XRISP_BYPASS_SLAB_SIZE];
    xrisp_bypass_info_t info;
    size_t slen = 0u;
    size_t i;
    static const uint32_t expected_slots[6] = { 0x00cu, 0x074u, 0x0dcu, 0x144u, 0x1acu, 0x214u };
    static const uint32_t footer_ptrs[4] = {
        XRISP_BYPASS_OFF_FOOTER + 8u,  /* calib_handle */
        XRISP_BYPASS_OFF_FOOTER + 16u, /* ae_info_meta */
        XRISP_BYPASS_OFF_FOOTER + 24u, /* stripe */
        XRISP_BYPASS_OFF_FOOTER + 32u  /* META_HAL_PPL_SENSOR_INFO */
    };

    xrisp_bypass_cfg_init_default(&cfg, 0u);
    CHK(cfg.raw_bits == 14u);
    CHK(xrisp_bypass_build_slab(base, &cfg, slab, sizeof(slab), &slen) == 0);
    CHK(slen == XRISP_BYPASS_SLAB_SIZE);
    CHK(xrisp_bypass_validate_slab(base, slab, slen, &info) == 0);
    CHK(info.calib_handle_iova == base + XRISP_BYPASS_OFF_CALIB);
    CHK(info.ae_info_meta_iova == base + XRISP_BYPASS_OFF_AE_META);
    CHK(info.stripe_info_iova == base + XRISP_BYPASS_OFF_STRIPE);
    CHK(info.sensor_info_iova == base + XRISP_BYPASS_OFF_SENSOR_INFO);

    /* Re-validate wrong base_iova, bad alignment, wraparound, short buffer. */
    CHK(xrisp_bypass_validate_slab(base + 0x1000u, slab, slen, NULL) != 0);
    CHK(xrisp_bypass_build_slab(0u, &cfg, slab, sizeof(slab), &slen) == -EINVAL);
    CHK(xrisp_bypass_build_slab(base + 4u, &cfg, slab, sizeof(slab), &slen) == -EINVAL);
    CHK(xrisp_bypass_build_slab(UINT64_MAX - 14u, &cfg, slab, sizeof(slab), &slen) == -EINVAL);
    CHK(xrisp_bypass_build_slab(UINT64_MAX - 15u, &cfg, slab, sizeof(slab), &slen) == -EOVERFLOW);
    CHK(xrisp_bypass_build_slab(UINT64_MAX - 1023u, &cfg, slab, sizeof(slab), &slen) == -EOVERFLOW);
    CHK(xrisp_bypass_build_slab(UINT64_MAX - 1031u, &cfg, slab, sizeof(slab), &slen) == 0);
    CHK(xrisp_bypass_validate_slab(UINT64_MAX - 1031u, slab, slen, NULL) == 0);
    CHK(xrisp_bypass_build_slab(base, &cfg, slab, sizeof(slab), &slen) == 0);
    CHK(xrisp_bypass_build_slab(base, &cfg, slab, 1023u, &slen) == -ENOSPC);

    /* Zeroing any of the 6 metadata_root slots (even with recomputed CRC) MUST fail. */
    for (i = 0u; i < 6u; ++i) {
        uint32_t crc;
        memcpy(mut, slab, sizeof(slab));
        xrisp_put_le64(mut + expected_slots[i], 0u);
        crc = xrisp_crc32(mut, XRISP_BYPASS_SLAB_SIZE - 4u);
        xrisp_put_le32(mut + XRISP_BYPASS_SLAB_SIZE - 4u, crc);
        CHK(xrisp_bypass_validate_slab(base, mut, sizeof(mut), NULL) == -EFAULT);
    }

    /* Zeroing any of the 4 bypass_info_mgr asserted pointers (even with fresh CRC) MUST fail. */
    for (i = 0u; i < 4u; ++i) {
        uint32_t crc;
        memcpy(mut, slab, sizeof(slab));
        xrisp_put_le64(mut + footer_ptrs[i], 0u);
        crc = xrisp_crc32(mut, XRISP_BYPASS_SLAB_SIZE - 4u);
        xrisp_put_le32(mut + XRISP_BYPASS_SLAB_SIZE - 4u, crc);
        CHK(xrisp_bypass_validate_slab(base, mut, sizeof(mut), NULL) == -EFAULT);
    }

    /* Corrupt CRC detection. */
    memcpy(mut, slab, sizeof(slab));
    mut[0x288] ^= 0x01u;
    CHK(xrisp_bypass_validate_slab(base, mut, sizeof(mut), NULL) == -EBADMSG);

    /* Internal sub-block tampering (with recomputed CRC) MUST fail. */
    {
        uint32_t crc;
        /* Wrong calib block size */
        memcpy(mut, slab, sizeof(slab));
        xrisp_put_le32(mut + XRISP_BYPASS_OFF_CALIB + 4u, 32u);
        crc = xrisp_crc32(mut, XRISP_BYPASS_SLAB_SIZE - 4u);
        xrisp_put_le32(mut + XRISP_BYPASS_SLAB_SIZE - 4u, crc);
        CHK(xrisp_bypass_validate_slab(base, mut, sizeof(mut), NULL) == -EBADMSG);

        /* Zero white_level in calib block */
        memcpy(mut, slab, sizeof(slab));
        xrisp_put_le16(mut + XRISP_BYPASS_OFF_CALIB + 14u, 0u);
        crc = xrisp_crc32(mut, XRISP_BYPASS_SLAB_SIZE - 4u);
        xrisp_put_le32(mut + XRISP_BYPASS_SLAB_SIZE - 4u, crc);
        CHK(xrisp_bypass_validate_slab(base, mut, sizeof(mut), NULL) == -EBADMSG);

        /* Zero R gain in calib block */
        memcpy(mut, slab, sizeof(slab));
        xrisp_put_le32(mut + XRISP_BYPASS_OFF_CALIB + 16u, 0u);
        crc = xrisp_crc32(mut, XRISP_BYPASS_SLAB_SIZE - 4u);
        xrisp_put_le32(mut + XRISP_BYPASS_SLAB_SIZE - 4u, crc);
        CHK(xrisp_bypass_validate_slab(base, mut, sizeof(mut), NULL) == -EBADMSG);

        /* Zero digital gain in ae_info_meta */
        memcpy(mut, slab, sizeof(slab));
        xrisp_put_le32(mut + XRISP_BYPASS_OFF_AE_META + 32u, 0u);
        crc = xrisp_crc32(mut, XRISP_BYPASS_SLAB_SIZE - 4u);
        xrisp_put_le32(mut + XRISP_BYPASS_SLAB_SIZE - 4u, crc);
        CHK(xrisp_bypass_validate_slab(base, mut, sizeof(mut), NULL) == -EBADMSG);

        /* Non-zero stripe start_x */
        memcpy(mut, slab, sizeof(slab));
        xrisp_put_le32(mut + XRISP_BYPASS_OFF_STRIPE + 12u, 16u);
        crc = xrisp_crc32(mut, XRISP_BYPASS_SLAB_SIZE - 4u);
        xrisp_put_le32(mut + XRISP_BYPASS_SLAB_SIZE - 4u, crc);
        CHK(xrisp_bypass_validate_slab(base, mut, sizeof(mut), NULL) == -EBADMSG);

        /* Inconsistent stage_desc FE enable flag */
        memcpy(mut, slab, sizeof(slab));
        mut[XRISP_BYPASS_OFF_STAGE_DESC + 8u] = 0u;
        crc = xrisp_crc32(mut, XRISP_BYPASS_SLAB_SIZE - 4u);
        xrisp_put_le32(mut + XRISP_BYPASS_SLAB_SIZE - 4u, crc);
        CHK(xrisp_bypass_validate_slab(base, mut, sizeof(mut), NULL) == -EBADMSG);

        /* Invalid allow_non_raw14 boolean byte (2) */
        memcpy(mut, slab, sizeof(slab));
        mut[XRISP_BYPASS_OFF_SENSOR_INFO + 13u] = 2u;
        crc = xrisp_crc32(mut, XRISP_BYPASS_SLAB_SIZE - 4u);
        xrisp_put_le32(mut + XRISP_BYPASS_SLAB_SIZE - 4u, crc);
        CHK(xrisp_bypass_validate_slab(base, mut, sizeof(mut), NULL) == -EBADMSG);
    }

    /* frame_duration_ns < exposure_ns rejected when exposure fits in u32. */
    cfg.exposure_ns = 20000000ULL;
    cfg.frame_duration_ns = 10000000u;
    CHK(xrisp_bypass_build_slab(base, &cfg, slab, sizeof(slab), &slen) == -EINVAL);
    cfg.frame_duration_ns = 0u; /* auto-derived succeeds even for long exposure */
    cfg.exposure_ns = 5000000000ULL;
    CHK(xrisp_bypass_build_slab(base, &cfg, slab, sizeof(slab), &slen) == 0);
    CHK(xrisp_bypass_validate_slab(base, slab, slen, NULL) == 0);
    xrisp_bypass_cfg_init_default(&cfg, 0u);

    /* Sensor master_cam_id mismatch rejected. */
    cfg.master_cam_id = 1u;
    CHK(xrisp_bypass_build_slab(base, &cfg, slab, sizeof(slab), &slen) == -EINVAL);
    cfg.master_cam_id = 0u;

    /* 14-bit RAW rejected on 10-bit-only sensors (s5kjn1/imx858/ov32b) unless overridden. */
    for (i = 1u; i <= 3u; ++i) {
        xrisp_bypass_cfg_init_default(&cfg, (uint8_t)i);
        CHK(cfg.raw_bits == 10u);
        CHK(xrisp_bypass_build_slab(base, &cfg, slab, sizeof(slab), &slen) == 0);
        cfg.raw_bits = 14u;
        CHK(xrisp_bypass_build_slab(base, &cfg, slab, sizeof(slab), &slen) == -ENOTSUP);
        cfg.allow_non_raw14 = 1u;
        CHK(xrisp_bypass_build_slab(base, &cfg, slab, sizeof(slab), &slen) == 0);
    }
}

/* 4. sensormodule 8-slot header parser. */
static void test_sensormodule_header(void)
{
    uint8_t buf[256];
    xrisp_sensormodule_hdr_t h;

    memset(buf, 0, sizeof(buf));
    memcpy(buf, XRISP_SENSORMOD_MAGIC, sizeof(XRISP_SENSORMOD_MAGIC) - 1u);
    xrisp_put_le32(buf + 0x20u, 1u);
    xrisp_put_le32(buf + 0x2cu, 5u);
    xrisp_put_le32(buf + 0x30u, 0x80u); /* Actuator */
    xrisp_put_le32(buf + 0x34u, 0x90u); /* EEPROM */
    xrisp_put_le32(buf + 0x4cu, 0xe0u); /* SensorI2C */

    CHK(xrisp_sensormodule_parse_hdr(buf, sizeof(buf), &h) == 0);
    CHK(h.present_mask == ((1u << 0) | (1u << 1) | (1u << 7)));
    CHK(h.slot_offsets[0] == 0x80u && h.slot_offsets[6] == 0u && h.slot_offsets[7] == 0xe0u);
    CHK(strcmp(xrisp_sensormodule_slot_name(7u), "SensorI2C") == 0);

    /* Truncated / bad magic / non-zero padding / out-of-range slot. */
    CHK(xrisp_sensormodule_parse_hdr(buf, 0x4fu, &h) == -EBADMSG);
    buf[31] = 1u;
    CHK(xrisp_sensormodule_parse_hdr(buf, sizeof(buf), &h) == -EBADMSG);
    buf[31] = 0u;
    xrisp_put_le32(buf + 0x38u, 0x40u); /* points inside header */
    CHK(xrisp_sensormodule_parse_hdr(buf, sizeof(buf), &h) == -ERANGE);
    xrisp_put_le32(buf + 0x38u, 256u); /* past EOF */
    CHK(xrisp_sensormodule_parse_hdr(buf, sizeof(buf), &h) == -ERANGE);
    xrisp_put_le32(buf + 0x38u, 0x80u); /* duplicate non-zero slot offset */
    CHK(xrisp_sensormodule_parse_hdr(buf, sizeof(buf), &h) == -EBADMSG);
}

/* 5. MIPI RAW14 & RAW10 exhaustive bit-lane pack/unpack + RAW16/PGM16/DNG export. */
static void test_raw_and_dng_pipeline(const char *tmp_dir)
{
    /* Sweep every single bit (0..13) on every lane (0..3) independently for RAW14. */
    uint16_t in4[4], out4[4];
    uint8_t pk7[7];
    size_t nbytes = 0u;
    unsigned lane, bit;

    for (lane = 0u; lane < 4u; ++lane) {
        for (bit = 0u; bit < 14u; ++bit) {
            memset(in4, 0, sizeof(in4));
            in4[lane] = (uint16_t)(1u << bit);
            CHK(xrisp_raw14_pack(in4, 4u, 1u, pk7, 0u, sizeof(pk7), &nbytes) == 0);
            CHK(nbytes == 7u);
            CHK(xrisp_raw14_unpack(pk7, nbytes, 4u, 1u, 0u, out4, 4u) == 0);
            CHK(memcmp(in4, out4, sizeof(in4)) == 0);
        }
    }

    /* Corner values + padded stride (16x8 image, stride = 32 > 28). */
    {
        const uint32_t w = 16u, h = 8u;
        const size_t stride = 32u;
        uint16_t src[16 * 8];
        uint16_t dst[16 * 8];
        uint8_t packed[32 * 8];
        uint8_t dng1[4096], dng2[4096], pgm[4096], r16[4096];
        size_t l1 = 0u, l2 = 0u, lp = 0u, lr = 0u;
        xrisp_dng_meta_t dm;
        xrisp_dng_summary_t sum;
        size_t i;
        char dng_path[PATH_MAX], sym_path[PATH_MAX];

        for (i = 0u; i < w * h; ++i)
            src[i] = (uint16_t)((i * 131u + 0x155u) & XRISP_RAW14_MAX_VAL);
        src[0] = 0u;
        src[1] = 0x3Fu;
        src[2] = 0x40u;
        src[3] = XRISP_RAW14_MAX_VAL;

        memset(packed, 0xCC, sizeof(packed));
        CHK(xrisp_raw14_pack(src, w, h, packed, stride, sizeof(packed), &nbytes) == 0);
        CHK(nbytes == stride * h);
        CHK(packed[28] == 0u && packed[31] == 0u);
        CHK(xrisp_raw14_unpack(packed, nbytes, w, h, stride, dst, w * h) == 0);
        CHK(memcmp(src, dst, sizeof(src)) == 0);

        /* Overflow / invalid inputs rejected. */
        src[0] = 16384u;
        CHK(xrisp_raw14_pack(src, w, h, packed, stride, sizeof(packed), &nbytes) == -ERANGE);
        src[0] = 0u;
        CHK(xrisp_raw14_pack(src, 6u, 2u, packed, 0u, sizeof(packed), &nbytes) == -EINVAL);
        CHK(xrisp_raw14_unpack(packed, nbytes - 1u, w, h, stride, dst, w * h) == -EBADMSG);
        CHK(xrisp_raw14_unpack(packed, nbytes, w, h, 27u, dst, w * h) == -EINVAL);

        /* RAW16 & PGM16 encoding. */
        CHK(xrisp_raw16_encode(dst, w, h, 0u, r16, sizeof(r16), &lr) == 0 && lr == w * h * 2u);
        CHK(xrisp_raw16_encode(dst, w, h, 2u, r16, sizeof(r16), &lr) == 0);
        CHK(xrisp_raw16_encode(dst, w, h, 3u, r16, sizeof(r16), &lr) == -ERANGE);
        CHK(xrisp_pgm16_encode(dst, w, h, XRISP_RAW14_MAX_VAL, pgm, sizeof(pgm), &lp) == 0);
        CHK(memcmp(pgm, "P5\n16 8\n16383\n", 14u) == 0);
        CHK(pgm[14 + 6] == 0x3Fu && pgm[14 + 7] == 0xFFu); /* big-endian 16383 */
        CHK(xrisp_pgm16_encode(dst, w, h, 255u, pgm, sizeof(pgm), &lp) == -EINVAL);

        /* DNG 1.4.0.0 deterministic R1 == R2 + short inline ASCII test + validation. */
        memset(&dm, 0, sizeof(dm));
        dm.width = w;
        dm.height = h;
        dm.raw_bits = 14u;
        dm.bayer_order = XRISP_BAYER_BGGR;
        dm.black_level = 64u;
        dm.make = "XR"; /* <= 4 bytes inline TIFF ASCII edge case */
        CHK(xrisp_dng_encode(&dm, dst, w * h, dng1, sizeof(dng1), &l1) == 0);
        CHK(xrisp_dng_encode(&dm, dst, w * h, dng2, sizeof(dng2), &l2) == 0);
        CHK(l1 == l2 && memcmp(dng1, dng2, l1) == 0);
        CHK(xrisp_dng_validate(dng1, l1, &sum) == 0);
        CHK(sum.width == w && sum.height == h && sum.white_level == 16383u && sum.black_level == 64u);
        CHK(sum.dng_version[0] == 1u && sum.dng_version[1] == 4u);
        CHK(sum.cfa_pattern[0] == 2u && sum.cfa_pattern[3] == 0u);

        /* Corrupt DNG magic, unsorted IFD tags, truncated strip, overlapping strip, pixel > white_level. */
        dng2[0] = 'M';
        CHK(xrisp_dng_validate(dng2, l2, NULL) == -EBADMSG);
        memcpy(dng2, dng1, l1);
        xrisp_put_le16(dng2 + 10u, 300u); /* tag 0 > tag 1 (256) */
        CHK(xrisp_dng_validate(dng2, l2, NULL) == -EBADMSG);
        CHK(xrisp_dng_validate(dng1, l1 - 1u, NULL) == -EBADMSG);
        memcpy(dng2, dng1, l1);
        /* Tag index 8 is StripOffsets (273): value field at IFD(8) + 2 + 8*12 + 8 = 114. */
        xrisp_put_le32(dng2 + 114u, 8u);
        CHK(xrisp_dng_validate(dng2, l2, NULL) == -EBADMSG);
        memcpy(dng2, dng1, l1);
        xrisp_put_le16(dng2 + sum.strip_offset, 16384u);
        CHK(xrisp_dng_validate(dng2, l2, NULL) == -ERANGE);

        /* Hardened DNG validation: ASCII NUL, zero rational den, overlap, CFA, SPP, ActiveArea, next IFD. */
        {
            uint32_t model_off = xrisp_get_le32(dng1 + 8u + 2u + 7u * 12u + 8u);
            uint32_t model_cnt = xrisp_get_le32(dng1 + 8u + 2u + 7u * 12u + 4u);
            uint32_t cm1_off = xrisp_get_le32(dng1 + 8u + 2u + 23u * 12u + 8u);
            uint32_t asn_off = xrisp_get_le32(dng1 + 8u + 2u + 24u * 12u + 8u);
            uint32_t aa_off = xrisp_get_le32(dng1 + 8u + 2u + 26u * 12u + 8u);

            /* Non-NUL-terminated external ASCII (Model) */
            memcpy(dng2, dng1, l1);
            dng2[model_off + model_cnt - 1u] = 'X';
            CHK(xrisp_dng_validate(dng2, l2, NULL) == -EBADMSG);

            /* Non-NUL-terminated inline ASCII (Make = "XR\0") */
            memcpy(dng2, dng1, l1);
            dng2[8u + 2u + 6u * 12u + 8u + 2u] = 'Z';
            CHK(xrisp_dng_validate(dng2, l2, NULL) == -EBADMSG);

            /* Zero denominator in ColorMatrix1 */
            memcpy(dng2, dng1, l1);
            xrisp_put_le32(dng2 + cm1_off + 4u, 0u);
            CHK(xrisp_dng_validate(dng2, l2, NULL) == -EBADMSG);

            /* Zero denominator / zero numerator in AsShotNeutral */
            memcpy(dng2, dng1, l1);
            xrisp_put_le32(dng2 + asn_off + 4u, 0u);
            CHK(xrisp_dng_validate(dng2, l2, NULL) == -EBADMSG);
            memcpy(dng2, dng1, l1);
            xrisp_put_le32(dng2 + asn_off + 0u, 0u);
            CHK(xrisp_dng_validate(dng2, l2, NULL) == -EBADMSG);

            /* External tag overlapping IFD0 and overlapping pixel strip */
            memcpy(dng2, dng1, l1);
            xrisp_put_le32(dng2 + 8u + 2u + 23u * 12u + 8u, 8u);
            CHK(xrisp_dng_validate(dng2, l2, NULL) == -EBADMSG);
            memcpy(dng2, dng1, l1);
            xrisp_put_le32(dng2 + 8u + 2u + 26u * 12u + 8u, sum.strip_offset);
            CHK(xrisp_dng_validate(dng2, l2, NULL) == -EBADMSG);

            /* Invalid CFA values / wrong Bayer histogram */
            memcpy(dng2, dng1, l1);
            dng2[8u + 2u + 16u * 12u + 8u] = 99u;
            CHK(xrisp_dng_validate(dng2, l2, NULL) == -EBADMSG);
            memcpy(dng2, dng1, l1);
            memset(dng2 + 8u + 2u + 16u * 12u + 8u, 1, 4u); /* all green */
            CHK(xrisp_dng_validate(dng2, l2, NULL) == -EBADMSG);

            /* SamplesPerPixel != 1, RowsPerStrip != height */
            memcpy(dng2, dng1, l1);
            xrisp_put_le16(dng2 + 8u + 2u + 10u * 12u + 8u, 3u);
            CHK(xrisp_dng_validate(dng2, l2, NULL) == -EBADMSG);
            memcpy(dng2, dng1, l1);
            xrisp_put_le32(dng2 + 8u + 2u + 11u * 12u + 8u, 2u);
            CHK(xrisp_dng_validate(dng2, l2, NULL) == -EBADMSG);

            /* Inverted ActiveArea and OOB next_ifd_off */
            memcpy(dng2, dng1, l1);
            xrisp_put_le32(dng2 + aa_off + 0u, h);
            CHK(xrisp_dng_validate(dng2, l2, NULL) == -EBADMSG);
            memcpy(dng2, dng1, l1);
            xrisp_put_le32(dng2 + 8u + 2u + 27u * 12u, 0xDEADBEEFu);
            CHK(xrisp_dng_validate(dng2, l2, NULL) == -EBADMSG);

            /* dng_encode rejects half-zero AsShotNeutral (0/100) and non-ASCII Make. */
            dm.as_shot_r_num = 0u;
            dm.as_shot_r_den = 100u;
            CHK(xrisp_dng_encode(&dm, dst, w * h, dng2, sizeof(dng2), &l2) == -EINVAL);
            dm.as_shot_r_den = 0u;
            dm.make = "\xFF\xFE";
            CHK(xrisp_dng_encode(&dm, dst, w * h, dng2, sizeof(dng2), &l2) == -EINVAL);
            dm.make = "XR";
        }

        /* Atomic write + symlink target AND parent symlink directory rejection. */
        snprintf(dng_path, sizeof(dng_path), "%s/unit_test.dng", tmp_dir);
        snprintf(sym_path, sizeof(sym_path), "%s/unit_sym.dng", tmp_dir);
        (void)unlink(sym_path);
        CHK(xrisp_dng_write_file(dng_path, &dm, dst, w * h) == 0);
        CHK(symlink(dng_path, sym_path) == 0);
        CHK(xrisp_write_file_atomic(sym_path, dng1, l1) == -ELOOP);
        (void)unlink(sym_path);
        (void)unlink(dng_path);
        {
            char real_sub[PATH_MAX], sym_sub[PATH_MAX], esc_path[PATH_MAX];
            char esc_dbl[PATH_MAX], esc_dot[PATH_MAX], trail_p[PATH_MAX];
            char x_anc[PATH_MAX], x_sub[PATH_MAX], x_out[PATH_MAX];
            xrisp_cdi_session_t *bad_v4l2 = NULL;
            CHK(snprintf(real_sub, sizeof(real_sub), "%s/real_sub", tmp_dir) < (int)sizeof(real_sub));
            CHK(snprintf(sym_sub, sizeof(sym_sub), "%s/sym_sub", tmp_dir) < (int)sizeof(sym_sub));
            CHK(snprintf(esc_path, sizeof(esc_path), "%s/sym_sub/escaped.dng", tmp_dir) < (int)sizeof(esc_path));
            CHK(snprintf(esc_dbl, sizeof(esc_dbl), "%s/sym_sub//escaped.dng", tmp_dir) < (int)sizeof(esc_dbl));
            CHK(snprintf(esc_dot, sizeof(esc_dot), "%s/sym_sub/./escaped.dng", tmp_dir) < (int)sizeof(esc_dot));
            CHK(snprintf(trail_p, sizeof(trail_p), "%s/real_sub/out.dng/", tmp_dir) < (int)sizeof(trail_p));
            ensure_dir(real_sub);
            (void)unlink(sym_sub);
            CHK(symlink(real_sub, sym_sub) == 0);
            CHK(xrisp_write_file_atomic(esc_path, dng1, l1) == -ELOOP);
            CHK(xrisp_write_file_atomic(esc_dbl, dng1, l1) == -ELOOP);
            CHK(xrisp_write_file_atomic(esc_dot, dng1, l1) == -ELOOP);
            CHK(xrisp_write_file_atomic(trail_p, dng1, l1) == -EISDIR);
            CHK(xrisp_cdi_open_v4l2(esc_path, XRISP_BOOT_NORMAL, 100u, &bad_v4l2) == -ELOOP);
            CHK(bad_v4l2 == NULL);
            (void)unlink(sym_sub);
            (void)rmdir(real_sub);

            /* Execute-only (0111, simulating non-owner 0711/0771) ancestor dir via O_PATH. */
            CHK(snprintf(x_anc, sizeof(x_anc), "%s/xonly_anc", tmp_dir) < (int)sizeof(x_anc));
            CHK(snprintf(x_sub, sizeof(x_sub), "%s/xonly_anc/sub", tmp_dir) < (int)sizeof(x_sub));
            CHK(snprintf(x_out, sizeof(x_out), "%s/xonly_anc/sub/ok.dng", tmp_dir) < (int)sizeof(x_out));
            (void)chmod(x_anc, 0755);
            (void)unlink(x_out); (void)rmdir(x_sub); (void)rmdir(x_anc);
            ensure_dir(x_anc);
            ensure_dir(x_sub);
            CHK(chmod(x_anc, 0111) == 0);
            CHK(xrisp_write_file_atomic(x_out, dng1, l1) == 0);
            CHK(chmod(x_anc, 0755) == 0);
            (void)unlink(x_out); (void)rmdir(x_sub); (void)rmdir(x_anc);
        }
    }

    /* RAW10 round-trip across all lanes and bits. */
    for (lane = 0u; lane < 4u; ++lane) {
        for (bit = 0u; bit < 10u; ++bit) {
            uint8_t pk5[5];
            memset(in4, 0, sizeof(in4));
            in4[lane] = (uint16_t)(1u << bit);
            CHK(xrisp_raw10_pack(in4, 4u, 1u, pk5, 0u, sizeof(pk5), &nbytes) == 0 && nbytes == 5u);
            CHK(xrisp_raw10_unpack(pk5, nbytes, 4u, 1u, 0u, out4, 4u) == 0);
            CHK(memcmp(in4, out4, sizeof(in4)) == 0);
        }
    }
}

/* 6. In-process stub transport for session state machine + rollback + TSan stress. */
typedef struct mock_isp {
    pthread_mutex_t mu;
    uint8_t         queue[16][XRISP_PPM_ISP_WIRE_SIZE];
    size_t          qlen[16];
    size_t          qhead;
    size_t          qcount;
    uint32_t        fail_opcode;
    uint32_t        fail_status;
    uint32_t        bad_msgid_once;
    uint32_t        bad_req_op_once;
    uint8_t         wrong_shutter_cam;
    int             fatal_send_err;
    uint32_t        tx_ops[64];
    size_t          tx_cnt;
    uint8_t         last_slab[XRISP_BYPASS_SLAB_SIZE];
    uint64_t        last_slab_iova;
    uint32_t        slab_uploads;
    uint32_t        raw_width;
    uint32_t        raw_height;
} mock_isp_t;

static void mock_push(mock_isp_t *m, const xrisp_ppm_isp_msg_t *msg)
{
    size_t tail = (m->qhead + m->qcount) % 16u;
    size_t wl = 0u;
    (void)xrisp_ppm_encode_isp(msg, XRISP_PPM_WIRE_FIXED, m->queue[tail], XRISP_PPM_ISP_WIRE_SIZE, &wl);
    m->qlen[tail] = wl;
    m->qcount++;
}

static int mock_send(void *ctx, const uint8_t *wire, size_t len, uint32_t timeout_ms)
{
    mock_isp_t *m = (mock_isp_t *)ctx;
    xrisp_ppm_ap_msg_t req;
    xrisp_ppm_isp_msg_t rsp;
    int rc;

    (void)timeout_ms;
    rc = xrisp_ppm_decode_ap(wire, len, &req);
    if (rc != 0)
        return rc;

    pthread_mutex_lock(&m->mu);
    if (m->fatal_send_err != 0) {
        int err = m->fatal_send_err;
        pthread_mutex_unlock(&m->mu);
        return err;
    }
    if (m->tx_cnt < 64u)
        m->tx_ops[m->tx_cnt++] = req.opcode;

    if (req.opcode == XRISP_OP_REQUEST) {
        xrisp_ppm_request_cfg_t rcfg;
        xrisp_ppm_shutter_notify_t ntf;
        if (m->bad_req_op_once) {
            m->bad_req_op_once = 0u;
            memset(&rsp, 0, sizeof(rsp));
            rsp.msg_id = req.msg_id;
            rsp.opcode = XRISP_RSP_FAST_MESSAGE;
            rsp.payload_len = 4u;
            xrisp_put_le32(rsp.payload, 9u); /* non-zero status on wrong opcode must yield -EPROTO */
            mock_push(m, &rsp);
            pthread_mutex_unlock(&m->mu);
            return 0;
        }
        if (xrisp_ppm_parse_request(&req, &rcfg) == 0) {
            ntf.notify_type = XRISP_FAST_NTF_SENSOR_SHUTTER;
            ntf.cam_id = m->wrong_shutter_cam ? (uint8_t)(rcfg.cam_id + 1u) : rcfg.cam_id;
            ntf.frame_id = rcfg.frame_id;
            ntf.timestamp_ns = 1000000ULL + rcfg.frame_id * 33333333ULL;
            (void)xrisp_ppm_build_shutter_notify(&ntf, &rsp);
            mock_push(m, &rsp);
        }
        static const uint32_t seq[4] = {
            XRISP_RSP_REQUEST_PARTIAL_META_DONE,
            XRISP_RSP_REQUEST_META_DONE,
            XRISP_RSP_REQUEST_BUFF_DONE,
            XRISP_RSP_REQUEST_DONE
        };
        size_t k;
        for (k = 0u; k < 4u; ++k) {
            memset(&rsp, 0, sizeof(rsp));
            rsp.msg_id = req.msg_id;
            rsp.opcode = seq[k];
            rsp.payload_len = 4u;
            xrisp_put_le32(rsp.payload, (m->fail_opcode == req.opcode && k == 2u) ? m->fail_status : 0u);
            mock_push(m, &rsp);
        }
    } else {
        memset(&rsp, 0, sizeof(rsp));
        rsp.msg_id = m->bad_msgid_once ? (req.msg_id + 1u) : req.msg_id;
        m->bad_msgid_once = 0u;
        rsp.opcode = xrisp_ppm_expected_rsp_opcode(req.opcode);
        rsp.payload_len = 4u;
        xrisp_put_le32(rsp.payload, (m->fail_opcode == req.opcode) ? m->fail_status : 0u);
        mock_push(m, &rsp);
    }
    pthread_mutex_unlock(&m->mu);
    return 0;
}

static int mock_recv(void *ctx, uint8_t *wire_buf, size_t cap, size_t *out_len, uint32_t timeout_ms)
{
    mock_isp_t *m = (mock_isp_t *)ctx;
    (void)timeout_ms;
    pthread_mutex_lock(&m->mu);
    if (m->qcount == 0u) {
        pthread_mutex_unlock(&m->mu);
        return -ETIMEDOUT;
    }
    if (cap < m->qlen[m->qhead]) {
        pthread_mutex_unlock(&m->mu);
        return -ENOSPC;
    }
    memcpy(wire_buf, m->queue[m->qhead], m->qlen[m->qhead]);
    *out_len = m->qlen[m->qhead];
    m->qhead = (m->qhead + 1u) % 16u;
    m->qcount--;
    pthread_mutex_unlock(&m->mu);
    return 0;
}

static int mock_upload_bypass(void *ctx, uint64_t iova, const uint8_t *slab, size_t len, uint32_t timeout_ms)
{
    mock_isp_t *m = (mock_isp_t *)ctx;
    int rc;
    (void)timeout_ms;
    rc = xrisp_bypass_validate_slab(iova, slab, len, NULL);
    if (rc != 0)
        return rc;
    pthread_mutex_lock(&m->mu);
    memcpy(m->last_slab, slab, len);
    m->last_slab_iova = iova;
    m->slab_uploads++;
    pthread_mutex_unlock(&m->mu);
    return 0;
}

static int mock_fetch_raw(void *ctx, uint64_t frame_id, uint64_t iova,
                          uint8_t *out_buf, size_t cap, size_t *out_len, uint32_t timeout_ms)
{
    mock_isp_t *m = (mock_isp_t *)ctx;
    uint16_t pix[16 * 8];
    size_t i;
    (void)iova;
    (void)timeout_ms;
    for (i = 0u; i < m->raw_width * m->raw_height; ++i)
        pix[i] = (uint16_t)((frame_id * 100u + i * 7u) & XRISP_RAW14_MAX_VAL);
    return xrisp_raw14_pack(pix, m->raw_width, m->raw_height, out_buf, 0u, cap, out_len);
}

static const xrisp_cdi_transport_ops_t g_mock_ops = {
    .send_ppm      = mock_send,
    .recv_ppm      = mock_recv,
    .upload_bypass = mock_upload_bypass,
    .fetch_raw     = mock_fetch_raw,
    .close_fn      = NULL
};

static void test_session_lifecycle_and_rollback(void)
{
    mock_isp_t m;
    xrisp_cdi_session_t *s = NULL;
    xrisp_bypass_cfg_t cfg;
    xrisp_cdi_capture_result_t cres;
    xrisp_cdi_stats_t stats;
    uint8_t raw[28 * 8];
    uint32_t slots = 0u;
    xrisp_abi_msg_bitmap_t bm;

    /* Happy path across all states. */
    memset(&m, 0, sizeof(m));
    pthread_mutex_init(&m.mu, NULL);
    m.raw_width = 16u;
    m.raw_height = 8u;

    CHK(xrisp_cdi_open_custom(&g_mock_ops, &m, 1000u, XRISP_PPM_WIRE_FIXED, &s) == 0);
    CHK(xrisp_cdi_get_state(s) == XRISP_STATE_CLOSED);
    /* Out-of-order transition rejected. */
    CHK(xrisp_cdi_stream_on(s) == -EINVAL);
    CHK(xrisp_cdi_init(s, 0u) == -EINVAL);

    CHK(xrisp_cdi_probe(s, 0u) == 0 && xrisp_cdi_get_state(s) == XRISP_STATE_PROBED);
    CHK(xrisp_cdi_open(s, 0u) == 0 && xrisp_cdi_get_state(s) == XRISP_STATE_OPENED);
    CHK(xrisp_cdi_init(s, 1u) == -EINVAL); /* cam_id mismatch */
    CHK(xrisp_cdi_init(s, 0u) == 0 && xrisp_cdi_get_state(s) == XRISP_STATE_INITIALIZED);

    xrisp_bypass_cfg_init_default(&cfg, 0u);
    cfg.width = 16u;
    cfg.height = 8u;
    CHK(xrisp_cdi_create_pipe(s, &cfg, 0x41000000ULL, 0u) == 0);
    CHK(xrisp_cdi_get_state(s) == XRISP_STATE_PIPE_CREATED);
    CHK(m.slab_uploads == 1u);
    CHK(xrisp_cdi_stream_on(s) == 0 && xrisp_cdi_get_state(s) == XRISP_STATE_STREAMING);
    CHK(xrisp_cdi_send_fast_msg(s, XRISP_FAST_AP_TYPE_1, NULL, 0u) == 0);

    CHK(xrisp_cdi_capture_frame(s, 0x42000000ULL, raw, sizeof(raw), &cres) == 0);
    CHK(cres.got_partial_meta_done && cres.got_meta_done && cres.got_buff_done && cres.got_request_done);
    CHK(cres.shutter_ts_ns == 1000000ULL + 33333333ULL);
    CHK(cres.raw_bytes == 28u * 8u);

    CHK(xrisp_cdi_flush(s) == 0);
    CHK(xrisp_cdi_stream_off(s) == 0);
    CHK(xrisp_cdi_destroy_pipe(s) == 0);
    CHK(xrisp_cdi_close(s) == 0);
    CHK(xrisp_cdi_close(s) == 0); /* idempotent double-close */
    CHK(xrisp_cdi_get_stats(s, &stats) == 0);
    CHK(stats.frames_captured == 1u && stats.rx_notifies == 1u && stats.rx_bad_frames == 0u);
    xrisp_cdi_destroy(s);

    /* Fault rollback: STREAM_ON fails with status=5 -> destroy auto-sends DESTROY_PIPE + CLOSE. */
    memset(&m, 0, sizeof(m));
    m.raw_width = 16u;
    m.raw_height = 8u;
    m.fail_opcode = XRISP_OP_STREAM_ON;
    m.fail_status = 5u;
    CHK(xrisp_cdi_open_custom(&g_mock_ops, &m, 1000u, XRISP_PPM_WIRE_FIXED, &s) == 0);
    CHK(xrisp_cdi_open(s, 0u) == 0);
    CHK(xrisp_cdi_init(s, 0u) == 0);
    CHK(xrisp_cdi_create_pipe(s, &cfg, 0x41000000ULL, 0u) == 0);
    CHK(xrisp_cdi_stream_on(s) == -EREMOTEIO);
    CHK(xrisp_cdi_get_state(s) == XRISP_STATE_PIPE_CREATED);
    xrisp_cdi_destroy(s);
    CHK(m.tx_cnt == 6u);
    CHK(m.tx_ops[4] == XRISP_OP_DESTROY_PIPE && m.tx_ops[5] == XRISP_OP_CLOSE);

    /* Mismatched msg_id rejected & counted in rx_bad_frames. */
    memset(&m, 0, sizeof(m));
    m.bad_msgid_once = 1u;
    CHK(xrisp_cdi_open_custom(&g_mock_ops, &m, 1000u, XRISP_PPM_WIRE_FIXED, &s) == 0);
    CHK(xrisp_cdi_probe(s, 0u) == -EPROTO);
    CHK(xrisp_cdi_get_stats(s, &stats) == 0 && stats.rx_bad_frames == 1u);
    xrisp_cdi_destroy(s);

    /* Intermediate BUFF_DONE non-zero status MUST drain trailing REQUEST_DONE so session stays aligned. */
    memset(&m, 0, sizeof(m));
    m.raw_width = 16u;
    m.raw_height = 8u;
    m.fail_opcode = XRISP_OP_REQUEST;
    m.fail_status = 5u;
    CHK(xrisp_cdi_open_custom(&g_mock_ops, &m, 1000u, XRISP_PPM_WIRE_FIXED, &s) == 0);
    CHK(xrisp_cdi_open(s, 0u) == 0 && xrisp_cdi_init(s, 0u) == 0);
    CHK(xrisp_cdi_create_pipe(s, &cfg, 0x41000000ULL, 0u) == 0);
    CHK(xrisp_cdi_stream_on(s) == 0);
    CHK(xrisp_cdi_capture_frame(s, 0x42000000ULL, raw, sizeof(raw), &cres) == -EREMOTEIO);
    CHK(m.qcount == 0u); /* Trailing REQUEST_DONE consumed cleanly */
    m.fail_opcode = 0u;
    CHK(xrisp_cdi_flush(s) == 0);
    /* Subsequent capture uses strictly incremented frame_id (2, never reusing failed frame 1). */
    m.wrong_shutter_cam = 1u;
    CHK(xrisp_cdi_capture_frame(s, 0x42000000ULL, raw, sizeof(raw), &cres) == 0);
    CHK(cres.frame_id == 2u && cres.shutter_ts_ns == 0u); /* mismatched cam_id shutter ignored */
    m.wrong_shutter_cam = 0u;
    /* Wrong opcode with non-zero status returns -EPROTO (not -EREMOTEIO) and increments rx_bad_frames. */
    m.bad_req_op_once = 1u;
    CHK(xrisp_cdi_capture_frame(s, 0x42000000ULL, raw, sizeof(raw), &cres) == -EPROTO);
    CHK(xrisp_cdi_get_stats(s, &stats) == 0 && stats.rx_bad_frames == 1u && stats.frames_captured == 1u);
    /* Fatal transport disconnect transitions to XRISP_STATE_FAULT and close resets cleanly. */
    m.fatal_send_err = -EPIPE;
    CHK(xrisp_cdi_stream_off(s) == -EPIPE);
    CHK(xrisp_cdi_get_state(s) == XRISP_STATE_FAULT);
    CHK(xrisp_cdi_close(s) == 0 && xrisp_cdi_get_state(s) == XRISP_STATE_CLOSED);
    xrisp_cdi_destroy(s);

    /* open_vdev_fd rejects SOCK_DGRAM and invalid closed fd. */
    {
        int dgram = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        xrisp_cdi_session_t *bad_s = NULL;
        CHK(dgram >= 0);
        if (dgram >= 0) {
            CHK(xrisp_cdi_open_vdev_fd(dgram, false, 100u, &bad_s) == -EPROTOTYPE);
            CHK(bad_s == NULL);
            close(dgram);
            CHK(xrisp_cdi_open_vdev_fd(dgram, false, 100u, &bad_s) == -EBADF);
        }
    }

    /* Shared RX bitmap slot calculations (including 0x20000 => 255 and OS4 0x20020 => 256). */
    CHK(xrisp_msgbuf_slot_count(36864u, &slots) == 0 && slots == 71u);
    CHK(xrisp_msgbuf_slot_count(0x20000u, &slots) == 0 && slots == 255u);
    CHK(xrisp_msgbuf_slot_count(XRISP_MSG_BUF_OS4_SHM_BYTES, &slots) == 0 && slots == 256u);
    CHK(xrisp_msgbuf_slot_count(32u, &slots) == -EINVAL);
    CHK(xrisp_msgbuf_slot_count(543u, &slots) == -EINVAL);
    CHK(xrisp_msgbuf_slot_count(544u, &slots) == 0 && slots == 1u);
    CHK(xrisp_msgbuf_slot_count(1024u * 1024u, &slots) == 0 && slots == 256u);
    memset(&bm, 0, sizeof(bm));
    bm.bitmap[2] = 1ULL << 5u;
    CHK(xrisp_msgbuf_slot_is_set(&bm, 133u));
    CHK(!xrisp_msgbuf_slot_is_set(&bm, 132u));
    CHK(!xrisp_msgbuf_slot_is_set(&bm, 256u));
    pthread_mutex_destroy(&m.mu);
}

/* 7. Multi-threaded TSan concurrency stress test. */
typedef struct worker_arg {
    xrisp_cdi_session_t *sess;
    unsigned             tid;
} worker_arg_t;

static void *tsan_worker(void *arg)
{
    worker_arg_t *wa = (worker_arg_t *)arg;
    uint8_t raw[28 * 8];
    uint16_t pix[16 * 8];
    uint8_t slab[XRISP_BYPASS_SLAB_SIZE];
    size_t slen = 0u;
    xrisp_bypass_cfg_t cfg;
    unsigned i;

    xrisp_bypass_cfg_init_default(&cfg, 0u);
    cfg.width = 16u;
    cfg.height = 8u;

    for (i = 0u; i < 40u; ++i) {
        xrisp_cdi_stats_t st;
        xrisp_cdi_capture_result_t res;
        (void)xrisp_cdi_get_state(wa->sess);
        (void)xrisp_cdi_get_stats(wa->sess, &st);
        cfg.req_id = (uint64_t)wa->tid * 1000u + i + 1u;
        CHK(xrisp_bypass_build_slab(0x41000000ULL, &cfg, slab, sizeof(slab), &slen) == 0);
        CHK(xrisp_bypass_validate_slab(0x41000000ULL, slab, slen, NULL) == 0);
        if ((i % 4u) == 0u) {
            int rc = xrisp_cdi_capture_frame(wa->sess, 0x42000000ULL, raw, sizeof(raw), &res);
            CHK(rc == 0);
            if (rc == 0)
                CHK(xrisp_raw14_unpack(raw, res.raw_bytes, 16u, 8u, 0u, pix, 128u) == 0);
        } else if ((i % 4u) == 1u) {
            CHK(xrisp_cdi_send_fast_msg(wa->sess, XRISP_FAST_AP_TYPE_5, NULL, 0u) == 0);
        } else {
            CHK(xrisp_cdi_flush(wa->sess) == 0);
        }
    }
    return NULL;
}

static void test_tsan_concurrency(void)
{
    mock_isp_t m;
    xrisp_cdi_session_t *s = NULL;
    xrisp_bypass_cfg_t cfg;
    pthread_t th[8];
    worker_arg_t args[8];
    xrisp_cdi_stats_t st;
    unsigned i;

    memset(&m, 0, sizeof(m));
    pthread_mutex_init(&m.mu, NULL);
    m.raw_width = 16u;
    m.raw_height = 8u;

    CHK(xrisp_cdi_open_custom(&g_mock_ops, &m, 2000u, XRISP_PPM_WIRE_FIXED, &s) == 0);
    CHK(xrisp_cdi_open(s, 0u) == 0);
    CHK(xrisp_cdi_init(s, 0u) == 0);
    xrisp_bypass_cfg_init_default(&cfg, 0u);
    cfg.width = 16u;
    cfg.height = 8u;
    CHK(xrisp_cdi_create_pipe(s, &cfg, 0x41000000ULL, 0u) == 0);
    CHK(xrisp_cdi_stream_on(s) == 0);

    for (i = 0u; i < 8u; ++i) {
        args[i].sess = s;
        args[i].tid = i;
        CHK(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0);
    }
    for (i = 0u; i < 8u; ++i)
        CHK(pthread_join(th[i], NULL) == 0);

    CHK(xrisp_cdi_get_stats(s, &st) == 0);
    CHK(st.frames_captured == 80u);
    CHK(st.rx_notifies == 80u);
    CHK(st.rx_bad_frames == 0u);
    xrisp_cdi_destroy(s);
    pthread_mutex_destroy(&m.mu);
}

/* 8. Strict numeric CLI parser matrix. */
static void test_strict_parsers(void)
{
    uint32_t u32 = 0u;
    uint64_t u64 = 0u;
    xrisp_bayer_order_t b = XRISP_BAYER_RGGB;

    CHK(xrisp_parse_u32_strict("0", 0u, 10u, false, &u32) == 0 && u32 == 0u);
    CHK(xrisp_parse_u32_strict("4294967295", 0u, UINT32_MAX, false, &u32) == 0 && u32 == UINT32_MAX);
    CHK(xrisp_parse_u32_strict("0x0f", 1u, 15u, true, &u32) == 0 && u32 == 15u);
    CHK(xrisp_parse_u32_strict("0x0f", 1u, 15u, false, &u32) == -EINVAL);
    CHK(xrisp_parse_u32_strict("4294967296", 0u, UINT32_MAX, false, &u32) == -ERANGE);
    CHK(xrisp_parse_u32_strict("", 0u, 10u, false, &u32) == -EINVAL);
    CHK(xrisp_parse_u32_strict(" 1", 0u, 10u, false, &u32) == -EINVAL);
    CHK(xrisp_parse_u32_strict("1 ", 0u, 10u, false, &u32) == -EINVAL);
    CHK(xrisp_parse_u32_strict("+1", 0u, 10u, false, &u32) == -EINVAL);
    CHK(xrisp_parse_u32_strict("-1", 0u, 10u, false, &u32) == -EINVAL);
    CHK(xrisp_parse_u32_strict("12abc", 0u, 100u, false, &u32) == -EINVAL);
    CHK(xrisp_parse_u32_strict("0x", 0u, 100u, true, &u32) == -EINVAL);

    CHK(xrisp_parse_u64_strict("18446744073709551615", 0u, UINT64_MAX, false, &u64) == 0
        && u64 == UINT64_MAX);
    CHK(xrisp_parse_u64_strict("18446744073709551616", 0u, UINT64_MAX, false, &u64) == -ERANGE);
    CHK(xrisp_parse_u64_strict("0x41000000", 8u, UINT64_MAX, true, &u64) == 0
        && u64 == 0x41000000ULL);
    CHK(xrisp_parse_u64_strict("0x10000000000000000", 0u, UINT64_MAX, true, &u64) == -ERANGE);

    CHK(xrisp_bayer_from_string("rggb", &b) == 0 && b == XRISP_BAYER_RGGB);
    CHK(xrisp_bayer_from_string("GRBG", &b) == 0 && b == XRISP_BAYER_GRBG);
    CHK(xrisp_bayer_from_string("gbrg", &b) == 0 && b == XRISP_BAYER_GBRG);
    CHK(xrisp_bayer_from_string("bggr", &b) == 0 && b == XRISP_BAYER_BGGR);
    CHK(xrisp_bayer_from_string("rgbw", &b) == -EINVAL);
}

/* 9. OS4 99B ISP_PROBE wire parity, independent sensormodule, EDR 56B & probe_ex. */
typedef struct probe99_mock_ctx {
    uint32_t           reply_mask;
    bool               hang_mode;
    bool               seen_99b;
    xrisp_ppm_probe_cfg_t last_cfg;
    uint8_t            rsp_wire[XRISP_PPM_ISP_WIRE_SIZE];
    size_t             rsp_len;
    bool               has_rsp;
} probe99_mock_ctx_t;

static int probe99_mock_send(void *ctx, const uint8_t *wire, size_t len, uint32_t timeout_ms)
{
    probe99_mock_ctx_t *m = (probe99_mock_ctx_t *)ctx;
    xrisp_ppm_ap_msg_t req;
    xrisp_ppm_isp_msg_t rsp;
    int rc;

    (void)timeout_ms;
    m->has_rsp = false;
    m->seen_99b = false;
    rc = xrisp_ppm_decode_ap(wire, len, &req);
    if (rc != 0)
        return rc;
    if (req.opcode != XRISP_OP_PROBE)
        return -EPROTO;
    if (xrisp_ppm_parse_probe(&req, &m->last_cfg) == 0)
        m->seen_99b = true;
    if (m->hang_mode)
        return 0;

    memset(&rsp, 0, sizeof(rsp));
    rsp.msg_id = req.msg_id;
    rsp.opcode = XRISP_RSP_PROBE;
    rsp.payload_len = 4u;
    xrisp_put_le32(rsp.payload, m->reply_mask);
    rc = xrisp_ppm_encode_isp(&rsp, XRISP_PPM_WIRE_FIXED,
                              m->rsp_wire, sizeof(m->rsp_wire), &m->rsp_len);
    if (rc == 0)
        m->has_rsp = true;
    return rc;
}

static int probe99_mock_recv(void *ctx, uint8_t *wire_buf, size_t cap,
                             size_t *out_len, uint32_t timeout_ms)
{
    probe99_mock_ctx_t *m = (probe99_mock_ctx_t *)ctx;
    (void)timeout_ms;
    if (!m->has_rsp)
        return -ETIMEDOUT;
    if (cap < m->rsp_len)
        return -ENOSPC;
    memcpy(wire_buf, m->rsp_wire, m->rsp_len);
    *out_len = m->rsp_len;
    m->has_rsp = false;
    return 0;
}

static const xrisp_cdi_transport_ops_t g_probe99_mock_ops = {
    .send_ppm      = probe99_mock_send,
    .recv_ppm      = probe99_mock_recv,
    .upload_bypass = NULL,
    .fetch_raw     = NULL,
    .close_fn      = NULL
};

static void test_os4_probe_99b_edr_and_cleanroom_sm(const char *tmp_dir)
{
    xrisp_ppm_probe_cfg_t cfg, parsed;
    xrisp_ppm_ap_msg_t msg;
    uint8_t wire[XRISP_PPM_AP_WIRE_SIZE];
    size_t wlen = 0u;
    char rdesc[96];
    uint8_t *sm = NULL;
    uint8_t *sm_bad = NULL;
    size_t sm_len = 0u;
    uint8_t cam;

    /* 9a. Exact 99B OS4 ISP_PROBE wire layout parity (librcam_cdi:0x15af8 & FW:0x80075f04). */
    CHK(sizeof(xrisp_ppm_probe_wire_param_t) == 99u);
    CHK(sizeof(xrisp_abi_edr_event_t) == 56u);
    CHK(sizeof(xrisp_abi_edr_event_os4_t) == 72u);

    memset(&cfg, 0, sizeof(cfg));
    cfg.cam_id = 2u;
    memcpy(cfg.fuse_id, "OS4_FUSE_TEST_01", 17u);
    cfg.eeprom_write_addr = 0x41000000ULL;
    cfg.eeprom_write_size = XRISP_EEPROM_WRITE_WIRE_BYTES; /* 115776 = 0x1c440 = align64(0x1c418) */
    cfg.eeprom_read_addr  = 0x41020000ULL;
    cfg.eeprom_read_size  = 16384u;                        /* 0x4000 = align64(16372) */
    cfg.sensor_bin_addr   = 0x41100000ULL;
    cfg.sensor_bin_size   = XRISP_SENSORMOD_CLEANROOM_SIZE;
    cfg.ois_fw_addr       = 0x41200000ULL;
    cfg.ois_fw_size       = XRISP_OIS_SEM1217S_FW_BYTES;   /* 49152 = 0xc000 */

    CHK(xrisp_ppm_build_probe(77u, &cfg, &msg) == 0);
    CHK(msg.opcode == XRISP_OP_PROBE && msg.payload_len == 99u);
    CHK(xrisp_ppm_encode_ap(&msg, XRISP_PPM_WIRE_FIXED, wire, sizeof(wire), &wlen) == 0);
    CHK(wlen == XRISP_PPM_AP_WIRE_SIZE);
    CHK(xrisp_get_le64(wire + 0x00u) == 77u);
    CHK(xrisp_get_le32(wire + 0x08u) == XRISP_OP_PROBE);
    CHK(wire[0x0cu] == 2u);
    CHK(strcmp((const char *)(wire + 0x0du), "OS4_FUSE_TEST_01") == 0);
    CHK(xrisp_get_le64(wire + 0x3fu) == 0x41000000ULL);
    CHK(xrisp_get_le32(wire + 0x47u) == XRISP_EEPROM_WRITE_WIRE_BYTES);
    CHK(xrisp_get_le64(wire + 0x4bu) == 0x41020000ULL);
    CHK(xrisp_get_le32(wire + 0x53u) == 16384u);
    CHK(xrisp_get_le64(wire + 0x57u) == 0x41100000ULL);
    CHK(xrisp_get_le32(wire + 0x5fu) == XRISP_SENSORMOD_CLEANROOM_SIZE);
    CHK(xrisp_get_le64(wire + 0x63u) == 0x41200000ULL);
    CHK(xrisp_get_le32(wire + 0x6bu) == XRISP_OIS_SEM1217S_FW_BYTES);
    {
        size_t z;
        for (z = 0x6fu; z < XRISP_PPM_AP_WIRE_SIZE; ++z)
            CHK(wire[z] == 0u);
    }
    CHK(xrisp_ppm_parse_probe(&msg, &parsed) == 0);
    CHK(parsed.cam_id == cfg.cam_id);
    CHK(strcmp(parsed.fuse_id, "OS4_FUSE_TEST_01") == 0);
    CHK(parsed.eeprom_write_addr == cfg.eeprom_write_addr && parsed.eeprom_write_size == cfg.eeprom_write_size);
    CHK(parsed.eeprom_read_addr == cfg.eeprom_read_addr && parsed.eeprom_read_size == cfg.eeprom_read_size);
    CHK(parsed.sensor_bin_addr == cfg.sensor_bin_addr && parsed.sensor_bin_size == cfg.sensor_bin_size);
    CHK(parsed.ois_fw_addr == cfg.ois_fw_addr && parsed.ois_fw_size == cfg.ois_fw_size);

    /* Default fuse_id auto-fill when empty. */
    memset(cfg.fuse_id, 0, sizeof(cfg.fuse_id));
    CHK(xrisp_ppm_build_probe(78u, &cfg, &msg) == 0);
    CHK(xrisp_ppm_parse_probe(&msg, &parsed) == 0);
    CHK(strcmp(parsed.fuse_id, XRISP_PPM_PROBE_DEFAULT_FUSE_ID) == 0);

    /* Negative 99B ISP_PROBE boundary checks. */
    {
        xrisp_ppm_probe_cfg_t bad = cfg;
        bad.cam_id = 4u; /* FW CAMERA_NUM=4 asserts cam_id <= 3 */
        CHK(xrisp_ppm_build_probe(79u, &bad, &msg) == -EINVAL);
        bad.cam_id = 5u;
        CHK(xrisp_ppm_build_probe(79u, &bad, &msg) == -EINVAL);

        bad = cfg;
        bad.sensor_bin_addr = 0u; /* NULL IOVA => R82 Data Abort */
        CHK(xrisp_ppm_build_probe(79u, &bad, &msg) == -EINVAL);

        bad = cfg;
        bad.sensor_bin_size = XRISP_SENSORMOD_HDR_SIZE - 1u;
        CHK(xrisp_ppm_build_probe(79u, &bad, &msg) == -EINVAL);

        bad = cfg;
        bad.sensor_bin_addr = UINT64_MAX - 16u;
        bad.sensor_bin_size = 128u;
        CHK(xrisp_ppm_build_probe(79u, &bad, &msg) == -EINVAL);

        bad = cfg;
        bad.eeprom_read_size = 0u; /* half-paired addr!=0 && size==0 */
        CHK(xrisp_ppm_build_probe(79u, &bad, &msg) == -EINVAL);

        bad = cfg;
        bad.eeprom_write_addr = 0u; /* half-paired addr==0 && size!=0 */
        CHK(xrisp_ppm_build_probe(79u, &bad, &msg) == -EINVAL);

        bad = cfg;
        bad.ois_fw_size = 0u;
        CHK(xrisp_ppm_build_probe(79u, &bad, &msg) == -EINVAL);

        bad = cfg;
        bad.fuse_id[0] = '\x01';
        bad.fuse_id[1] = '\0';
        CHK(xrisp_ppm_build_probe(79u, &bad, &msg) == -EINVAL);

        bad = cfg;
        memset(bad.fuse_id, 'A', sizeof(bad.fuse_id)); /* missing NUL terminator */
        CHK(xrisp_ppm_build_probe(79u, &bad, &msg) == -EINVAL);

        /* Truncated payload rejected by parser. */
        CHK(xrisp_ppm_build_probe(80u, &cfg, &msg) == 0);
        msg.payload_len = 98u;
        CHK(xrisp_ppm_parse_probe(&msg, &parsed) == -EBADMSG);
        msg.payload_len = 1u;
        CHK(xrisp_ppm_parse_probe(&msg, &parsed) == -EBADMSG);
    }

    /* 9b. ISP_RESPONSE_PROBE bitmask formatter. */
    CHK(xrisp_ppm_format_probe_result(0x0u, rdesc, sizeof(rdesc)) == 0 && strcmp(rdesc, "OK") == 0);
    CHK(xrisp_ppm_format_probe_result(0x1u, rdesc, sizeof(rdesc)) == 0 && strcmp(rdesc, "CIS_FAIL") == 0);
    CHK(xrisp_ppm_format_probe_result(0x3u, rdesc, sizeof(rdesc)) == 0 && strcmp(rdesc, "CIS_FAIL|OIS_FAIL") == 0);
    CHK(xrisp_ppm_format_probe_result(0x9u, rdesc, sizeof(rdesc)) == 0 && strcmp(rdesc, "CIS_FAIL|EEPROM_FAIL") == 0);
    CHK(xrisp_ppm_format_probe_result(0x3bu, rdesc, sizeof(rdesc)) == 0
        && strcmp(rdesc, "CIS_FAIL|OIS_FAIL|EEPROM_FAIL|ACTUATOR_FAIL|APERTURE_FAIL") == 0);
    CHK(xrisp_ppm_format_probe_result(0x81u, rdesc, sizeof(rdesc)) == 0
        && strcmp(rdesc, "CIS_FAIL|UNKNOWN(0x80)") == 0);
    CHK(xrisp_ppm_format_probe_result(0x1u, rdesc, 3u) == -EINVAL);
    CHK(xrisp_ppm_format_probe_result(0x3u, rdesc, 6u) == -ENOSPC);

    /* 9c. Independent sensormodule builder + validator + FW 0x80076724 relocation replay. */
    sm = (uint8_t *)malloc(XRISP_SENSORMOD_CLEANROOM_SIZE);
    sm_bad = (uint8_t *)malloc(XRISP_SENSORMOD_CLEANROOM_SIZE);
    CHK(sm != NULL && sm_bad != NULL);
    if (sm && sm_bad) {
        CHK(xrisp_sensormodule_build_cleanroom_probe(4u, sm, XRISP_SENSORMOD_CLEANROOM_SIZE, &sm_len) == -EINVAL);
        CHK(xrisp_sensormodule_build_cleanroom_probe(0u, sm, XRISP_SENSORMOD_CLEANROOM_SIZE - 1u, &sm_len) == -ENOSPC);
        for (cam = 0u; cam < XRISP_ISP_CAMERA_NUM; ++cam) {
            xrisp_sensormodule_hdr_t h;
            uint8_t *s7;
            uint64_t base_iova = 0x41000000ULL + (uint64_t)cam * 0x10000ULL;
            uint64_t s7_iova;
            uint32_t off1, cnt, off2, off3, off4, off5;
            uint64_t p_rel1, p_rel2, p_rel3;

            CHK(xrisp_sensormodule_build_cleanroom_probe(cam, sm, XRISP_SENSORMOD_CLEANROOM_SIZE, &sm_len) == 0);
            CHK(sm_len == XRISP_SENSORMOD_CLEANROOM_SIZE);
            CHK(xrisp_sensormodule_validate_probe_buf(sm, sm_len) == 0);
            CHK(xrisp_sensormodule_parse_hdr(sm, sm_len, &h) == 0);
            CHK(h.slot_offsets[XRISP_SMSLOT_MODULE] == 0x50u);
            CHK(h.slot_offsets[XRISP_SMSLOT_SENSOR_I2C] == 0x100u);
            CHK(h.present_mask == ((1u << XRISP_SMSLOT_MODULE) | (1u << XRISP_SMSLOT_SENSOR_I2C)));

            /* Replay FW 0x80076724 in-place relocations on a copy and check every pointer bound. */
            memcpy(sm_bad, sm, sm_len);
            s7 = sm_bad + 0x100u;
            s7_iova = base_iova + 0x100ULL;
            CHK(xrisp_get_le32(s7 + 0x6cu) == 0xDEADu);
            CHK(s7[0x70u] == 0u && xrisp_get_le32(s7 + 0x74u) == 0u);
            CHK(xrisp_get_le32(s7 + 0x8cu) == 0u && xrisp_get_le32(s7 + 0x90u) == 0u);

            off1 = xrisp_get_le32(s7 + XRISP_SENSORMOD_I2C_RELOC_OFF1_POS);
            cnt  = xrisp_get_le32(s7 + (size_t)off1 + 728u);
            off2 = xrisp_get_le32(s7 + (size_t)off1 + 732u);
            xrisp_put_le64(s7 + (size_t)off1 + 736u, s7_iova + (uint64_t)off2);
            p_rel1 = xrisp_get_le64(s7 + (size_t)off1 + 736u);
            off3 = xrisp_get_le32(s7 + (size_t)cnt * 36u + (size_t)off2);
            off4 = xrisp_get_le32(s7 + (size_t)off3 + 8u);
            xrisp_put_le64(s7 + (size_t)off3 + 12u, s7_iova + (uint64_t)off4);
            p_rel2 = xrisp_get_le64(s7 + (size_t)off3 + 12u);
            off5 = xrisp_get_le32(s7 + (size_t)off4 + 5028u);
            xrisp_put_le64(s7 + (size_t)off4 + 5032u, s7_iova + (uint64_t)off5);
            p_rel3 = xrisp_get_le64(s7 + (size_t)off4 + 5032u);
            CHK(p_rel1 >= s7_iova && p_rel1 < base_iova + sm_len);
            CHK(p_rel2 >= s7_iova && p_rel2 < base_iova + sm_len);
            CHK(p_rel3 >= s7_iova && p_rel3 < base_iova + sm_len);
        }

        /* Corruptions must be caught by validator before any R82 DMA mapping. */
        memcpy(sm_bad, sm, sm_len);
        xrisp_put_le32(sm_bad + 0x30u + XRISP_SMSLOT_MODULE * 4u, 0u);
        CHK(xrisp_sensormodule_validate_probe_buf(sm_bad, sm_len) == -EBADMSG);

        memcpy(sm_bad, sm, sm_len);
        xrisp_put_le32(sm_bad + 0x30u + XRISP_SMSLOT_SENSOR_I2C * 4u, 0u);
        CHK(xrisp_sensormodule_validate_probe_buf(sm_bad, sm_len) == -EBADMSG);

        memcpy(sm_bad, sm, sm_len);
        xrisp_put_le32(sm_bad + 0x100u + 0x90u, 2u); /* bad bus_type */
        CHK(xrisp_sensormodule_validate_probe_buf(sm_bad, sm_len) == -EBADMSG);

        memcpy(sm_bad, sm, sm_len);
        xrisp_put_le32(sm_bad + 0x100u + 0x8cu, 2u); /* bad freq_mode */
        CHK(xrisp_sensormodule_validate_probe_buf(sm_bad, sm_len) == -EBADMSG);

        memcpy(sm_bad, sm, sm_len);
        xrisp_put_le32(sm_bad + 0x100u + XRISP_SENSORMOD_I2C_RELOC_OFF1_POS, 0xFFFF0u);
        CHK(xrisp_sensormodule_validate_probe_buf(sm_bad, sm_len) == -ERANGE);

        memcpy(sm_bad, sm, sm_len);
        xrisp_put_le32(sm_bad + 0x100u + 0x82d8u, 5000u); /* cnt*36 + off2 OOB */
        CHK(xrisp_sensormodule_validate_probe_buf(sm_bad, sm_len) == -ERANGE);

        memcpy(sm_bad, sm, sm_len);
        xrisp_put_le32(sm_bad + 0x100u + 0x8400u, 0xFFFF0u); /* off3 OOB */
        CHK(xrisp_sensormodule_validate_probe_buf(sm_bad, sm_len) == -ERANGE);

        memcpy(sm_bad, sm, sm_len);
        xrisp_put_le32(sm_bad + 0x100u + 0x8508u, 0xFFFF0u); /* off4 OOB */
        CHK(xrisp_sensormodule_validate_probe_buf(sm_bad, sm_len) == -ERANGE);

        memcpy(sm_bad, sm, sm_len);
        xrisp_put_le32(sm_bad + 0x100u + 0x99a4u, 0xFFFF0u); /* off5 OOB */
        CHK(xrisp_sensormodule_validate_probe_buf(sm_bad, sm_len) == -ERANGE);

        /* OIS slot[3] truncation (< 84B from slot[3]) must fail before FW ldr [x0, #80]. */
        memcpy(sm_bad, sm, sm_len);
        xrisp_put_le32(sm_bad + 0x30u + XRISP_SMSLOT_OIS * 4u, (uint32_t)(sm_len - 4u));
        CHK(xrisp_sensormodule_validate_probe_buf(sm_bad, sm_len) == -ERANGE);

        memcpy(sm_bad, sm, sm_len);
        xrisp_put_le32(sm_bad + 0x30u + XRISP_SMSLOT_OIS * 4u, (uint32_t)(sm_len - 84u));
        CHK(xrisp_sensormodule_validate_probe_buf(sm_bad, sm_len) == 0);
    }

    /* 9d. EDR event mapping, diagnostics hints, and dual 56B (OS2) / 72B (OS4 & #213) reader. */
    CHK(xrisp_edr_type_to_modid(XRISP_EDR_FW_PANIC, 0u) == XRISP_MODID_ISP_FW_PANIC);
    CHK(xrisp_edr_type_to_modid(XRISP_EDR_FW_WDT_HANG, 0u) == XRISP_MODID_ISP_FW_WDT_HANG);
    CHK(xrisp_edr_type_to_modid(XRISP_EDR_RAW_FW_WDT_HANG, 0u) == XRISP_MODID_ISP_FW_WDT_HANG);
    CHK(xrisp_edr_type_to_modid(XRISP_EDR_FW_TIMER_HANG, 0u) == XRISP_MODID_ISP_FW_TIMER_HANG);
    CHK(xrisp_edr_type_to_modid(XRISP_EDR_RAW_FW_TIMER_HANG, 0u) == XRISP_MODID_ISP_FW_TIMER_HANG);
    CHK(xrisp_edr_type_to_modid(XRISP_EDR_I2C, 0u) == XRISP_MODID_ISP_I2C_ERROR);
    CHK(xrisp_edr_type_to_modid(XRISP_EDR_I3C, 0u) == XRISP_MODID_ISP_I3C_ERROR);
    CHK(xrisp_edr_type_to_modid(XRISP_EDR_OIS, XRISP_EDR_SUB_CAM_PROBE_ERROR) == XRISP_MODID_ISP_OIS_CAM_PROBE_ERROR);
    CHK(xrisp_edr_type_to_modid(XRISP_EDR_OIS, XRISP_EDR_SUB_CAM_INIT_ERROR) == XRISP_MODID_ISP_OIS_CAM_INIT_ERROR);
    CHK(xrisp_edr_type_to_modid(XRISP_EDR_CIS, 0u) == XRISP_MODID_ISP_CIS_CAM_PROBE_ERROR);
    CHK(xrisp_edr_type_to_modid(XRISP_EDR_EEPROM, 0u) == XRISP_MODID_ISP_EEPROM_CAM_PROBE_ERROR);
    CHK(xrisp_edr_type_to_modid(99u, 0u) == 0u);
    CHK(XRISP_EDR_FW_PANIC == 0u);
    CHK(strcmp(xrisp_edr_type_name(XRISP_EDR_FW_PANIC), "EDR_FW_PANIC") == 0);
    CHK(strcmp(xrisp_edr_type_name(XRISP_EDR_FW_TIMER_HANG), "EDR_FW_TIMER_HANG") == 0);
    CHK(strcmp(xrisp_edr_type_name(XRISP_EDR_RAW_FW_WDT_HANG), "EDR_FW_WDT_HANG") == 0);
    CHK(strcmp(xrisp_edr_type_name(XRISP_EDR_RAW_FW_TIMER_HANG), "EDR_FW_TIMER_HANG") == 0);
    CHK(strcmp(xrisp_edr_modid_name(XRISP_MODID_ISP_FW_PANIC), "MODID_ISP_FW_PANIC") == 0);
    CHK(strlen(xrisp_edr_diag_hint(XRISP_MODID_ISP_FW_PANIC)) > 10u);
    CHK(strlen(xrisp_edr_diag_hint(XRISP_MODID_ISP_FW_TIMER_HANG)) > 10u);
    CHK(strcmp(xrisp_probe_stage_name(XRISP_PROBE_STAGE_ALLOC_REGION), "ALLOC_IOVA_REGION") == 0);

    {
        char edr_ok[PATH_MAX], edr_os4[PATH_MAX], edr_fifo[PATH_MAX];
        char edr_empty[PATH_MAX], edr_short[PATH_MAX], edr_sym[PATH_MAX];
        xrisp_abi_edr_event_t ev_in, ev_out;
        xrisp_abi_edr_event_os4_t ev_os4;
        int fd;

        CHK(snprintf(edr_ok, sizeof(edr_ok), "%s/edr_56b.bin", tmp_dir) < (int)sizeof(edr_ok));
        CHK(snprintf(edr_os4, sizeof(edr_os4), "%s/edr_72b.bin", tmp_dir) < (int)sizeof(edr_os4));
        CHK(snprintf(edr_fifo, sizeof(edr_fifo), "%s/edr_72b.fifo", tmp_dir) < (int)sizeof(edr_fifo));
        CHK(snprintf(edr_empty, sizeof(edr_empty), "%s/edr_empty.bin", tmp_dir) < (int)sizeof(edr_empty));
        CHK(snprintf(edr_short, sizeof(edr_short), "%s/edr_short.bin", tmp_dir) < (int)sizeof(edr_short));
        CHK(snprintf(edr_sym, sizeof(edr_sym), "%s/edr_sym.bin", tmp_dir) < (int)sizeof(edr_sym));

        memset(&ev_in, 0, sizeof(ev_in));
        ev_in.type = XRISP_EDR_FW_TIMER_HANG;
        ev_in.sub_type = 0u;
        ev_in.log_info = 0x1234u;
        ev_in.timestamp = 8400ULL;
        ev_in.reset = 1u;
        ev_in.frame_id = 0u;
        memset(ev_in.logpath, 'A', sizeof(ev_in.logpath)); /* deliberately non-NUL-terminated */

        fd = open(edr_ok, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHK(fd >= 0);
        if (fd >= 0) {
            CHK(write(fd, &ev_in, sizeof(ev_in)) == (ssize_t)sizeof(ev_in));
            close(fd);
        }
        CHK(xrisp_cdi_read_edr_event(edr_ok, &ev_out) == 0);
        CHK(ev_out.type == XRISP_EDR_FW_TIMER_HANG && ev_out.timestamp == 8400ULL);
        CHK(ev_out.logpath[XRISP_EDR_LOGPATH_LEN - 1u] == '\0');

        /* 72B OS4 / #213 OSS struct edr_event (56B payload + 16B list_head) in file & FIFO. */
        memset(&ev_os4, 0, sizeof(ev_os4));
        ev_os4.head = ev_in;
        ev_os4.head.type = XRISP_EDR_RAW_FW_WDT_HANG;
        ev_os4.head.timestamp = 2200000ULL;
        memcpy(ev_os4.head.logpath, "wdt_72b_os4", 12u);
        ev_os4.list_raw[0] = 0xdeadbeefcafebabeULL;
        ev_os4.list_raw[1] = 0xfeedface12345678ULL;
        fd = open(edr_os4, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHK(fd >= 0);
        if (fd >= 0) {
            CHK(write(fd, &ev_os4, sizeof(ev_os4)) == (ssize_t)sizeof(ev_os4));
            close(fd);
        }
        CHK(xrisp_cdi_read_edr_event(edr_os4, &ev_out) == 0);
        CHK(ev_out.type == XRISP_EDR_RAW_FW_WDT_HANG && ev_out.timestamp == 2200000ULL);
        CHK(strcmp(ev_out.logpath, "wdt_72b_os4") == 0);

        /* Verify single read drains all 72 bytes from FIFO without leaving 16B behind. */
        (void)unlink(edr_fifo);
        CHK(mkfifo(edr_fifo, 0600) == 0);
        {
            int rd_keep = open(edr_fifo, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
            int wr_end = open(edr_fifo, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
            uint8_t leftover[16];
            ssize_t rem = 0;
            CHK(rd_keep >= 0 && wr_end >= 0);
            if (rd_keep >= 0 && wr_end >= 0) {
                CHK(write(wr_end, &ev_os4, sizeof(ev_os4)) == (ssize_t)sizeof(ev_os4));
                CHK(xrisp_cdi_read_edr_event(edr_fifo, &ev_out) == 0);
                CHK(ev_out.type == XRISP_EDR_RAW_FW_WDT_HANG);
                rem = read(rd_keep, leftover, sizeof(leftover));
                CHK(rem < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
            }
            if (wr_end >= 0) close(wr_end);
            if (rd_keep >= 0) close(rd_keep);
            (void)unlink(edr_fifo);
        }

        fd = open(edr_empty, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHK(fd >= 0);
        if (fd >= 0)
            close(fd);
        CHK(xrisp_cdi_read_edr_event(edr_empty, &ev_out) == -EAGAIN);

        fd = open(edr_short, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHK(fd >= 0);
        if (fd >= 0) {
            CHK(write(fd, &ev_in, 20u) == 20);
            close(fd);
        }
        CHK(xrisp_cdi_read_edr_event(edr_short, &ev_out) == -EBADMSG);

        (void)unlink(edr_sym);
        CHK(symlink(edr_ok, edr_sym) == 0);
        CHK(xrisp_cdi_read_edr_event(edr_sym, &ev_out) == -ELOOP);
        CHK(xrisp_cdi_read_edr_event(tmp_dir, &ev_out) == -EISDIR);

        /* 9e. xrisp_cdi_probe_ex end-to-end state & EDR diagnostic capture. */
        {
            probe99_mock_ctx_t pm;
            xrisp_cdi_session_t *s = NULL;
            xrisp_cdi_probe_opts_t opts;
            xrisp_cdi_probe_diag_t diag;
            uint64_t ts_ns = 0u;

            memset(&pm, 0, sizeof(pm));
            CHK(xrisp_cdi_open_custom(&g_probe99_mock_ops, &pm, 500u, XRISP_PPM_WIRE_FIXED, &s) == 0);
            CHK(xrisp_cdi_v4l2_get_timestamp(s, &ts_ns) == -ENOTSUP);

            /* PASS (probe_result == 0x0) with 99B payload. */
            memset(&opts, 0, sizeof(opts));
            opts.cam_id = 0u;
            opts.explicit_sensor_bin_iova = 0x41000000ULL;
            opts.explicit_sensor_bin_size = XRISP_SENSORMOD_CLEANROOM_SIZE;
            CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
            CHK(pm.seen_99b && pm.last_cfg.sensor_bin_addr == 0x41000000ULL);
            CHK(diag.used_99b_os4_payload == 1u && diag.sensor_detected == 1u);
            CHK(diag.probe_result_mask == 0u && diag.stage == XRISP_PROBE_STAGE_DONE);

            /* Independent CIS_FAIL (0x1) allowed when allow_cleanroom_cis_fail=1, rejected when 0. */
            pm.reply_mask = XRISP_PROBE_FAIL_CIS;
            opts.allow_cleanroom_cis_fail = 1u;
            CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
            CHK(diag.rsp_received == 1u && diag.sensor_detected == 0u && diag.probe_result_mask == 1u);

            opts.allow_cleanroom_cis_fail = 0u;
            CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EREMOTEIO);
            CHK(diag.rsp_received == 1u && diag.sensor_detected == 0u && diag.probe_result_mask == 1u);

            /* OIS_FAIL (0x2) MUST fail even with allow_cleanroom_cis_fail=1. */
            pm.reply_mask = XRISP_PROBE_FAIL_OIS;
            opts.allow_cleanroom_cis_fail = 1u;
            CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EREMOTEIO);
            CHK(diag.probe_result_mask == XRISP_PROBE_FAIL_OIS);

            /* cam_id == 4 rejected with -ERANGE before sending. */
            opts.cam_id = 4u;
            CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -ERANGE);

            /* Non-V4L2 fuse_id alone must trigger 99B OS4 mode (never silently dropped). */
            {
                xrisp_cdi_probe_opts_t fopts;
                memset(&fopts, 0, sizeof(fopts));
                fopts.cam_id = 1u;
                fopts.fuse_id = "DIJUN_FUSE_99B";
                pm.reply_mask = 0u;
                pm.seen_99b = false;
                CHK(xrisp_cdi_probe_ex(s, &fopts, &diag) == 0);
                CHK(pm.seen_99b && diag.used_99b_os4_payload == 1u);
                CHK(strcmp(pm.last_cfg.fuse_id, "DIJUN_FUSE_99B") == 0);
            }

            /* Timeout + 72B OS4 EDR snapshot attribution (including raw 0xf1 WDT type). */
            pm.hang_mode = true;
            opts.cam_id = 0u;
            opts.enable_edr_diag = 1u;
            opts.edr_dev_path = edr_os4;
            CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -ETIMEDOUT);
            CHK(diag.edr_captured == 1u && diag.edr_modid == XRISP_MODID_ISP_FW_WDT_HANG);

            /* Timeout + 56B OS2 EDR snapshot attribution. */
            opts.edr_dev_path = edr_ok;
            CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -ETIMEDOUT);
            CHK(diag.edr_captured == 1u && diag.edr_modid == XRISP_MODID_ISP_FW_TIMER_HANG);

            xrisp_cdi_destroy(s);
        }

        (void)unlink(edr_sym);
        (void)unlink(edr_short);
        (void)unlink(edr_empty);
        (void)unlink(edr_os4);
        (void)unlink(edr_ok);
    }

    free(sm);
    free(sm_bad);
}

typedef struct probe_tsan_arg {
    xrisp_cdi_session_t *sess;
    uint32_t             tid;
} probe_tsan_arg_t;

static void *probe_tsan_worker(void *p)
{
    probe_tsan_arg_t *a = (probe_tsan_arg_t *)p;
    uint8_t *sm = (uint8_t *)malloc(XRISP_SENSORMOD_CLEANROOM_SIZE);
    uint32_t i;

    CHK(sm != NULL);
    for (i = 0u; i < 16u; ++i) {
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        size_t sm_len = 0u;
        uint8_t cam = (uint8_t)((a->tid + i) & 3u);

        if (sm) {
            CHK(xrisp_sensormodule_build_cleanroom_probe(cam, sm,
                                                         XRISP_SENSORMOD_CLEANROOM_SIZE,
                                                         &sm_len) == 0);
            CHK(xrisp_sensormodule_validate_probe_buf(sm, sm_len) == 0);
        }
        memset(&opts, 0, sizeof(opts));
        opts.cam_id = cam;
        opts.explicit_sensor_bin_iova = 0x41000000ULL + (uint64_t)cam * 0x10000ULL;
        opts.explicit_sensor_bin_size = XRISP_SENSORMOD_CLEANROOM_SIZE;
        opts.fuse_id = "TSAN_FUSE_99B";
        CHK(xrisp_cdi_probe_ex(a->sess, &opts, &diag) == 0);
        CHK(diag.used_99b_os4_payload == 1u && diag.sensor_detected == 1u);
    }
    free(sm);
    return NULL;
}

static void test_tsan_probe_ex_concurrency(void)
{
    probe99_mock_ctx_t pm;
    xrisp_cdi_session_t *s = NULL;
    pthread_t th[4];
    probe_tsan_arg_t args[4];
    xrisp_cdi_stats_t st;
    uint32_t i;

    memset(&pm, 0, sizeof(pm));
    CHK(xrisp_cdi_open_custom(&g_probe99_mock_ops, &pm, 500u, XRISP_PPM_WIRE_FIXED, &s) == 0);
    for (i = 0u; i < 4u; ++i) {
        args[i].sess = s;
        args[i].tid = i;
        CHK(pthread_create(&th[i], NULL, probe_tsan_worker, &args[i]) == 0);
    }
    for (i = 0u; i < 4u; ++i)
        CHK(pthread_join(th[i], NULL) == 0);

    CHK(xrisp_cdi_get_stats(s, &st) == 0);
    CHK(st.tx_msgs == 64u && st.rx_msgs == 64u && st.rx_bad_frames == 0u);
    xrisp_cdi_destroy(s);
}

static void write_synth_power_seq(uint8_t *dst, const xrisp_power_seq_entry_t *entries, uint32_t count)
{
    uint32_t i;
    xrisp_put_le32(dst, count);
    for (i = 0u; i < count && i < XRISP_SENSOR_POWER_MAX_STEPS; ++i) {
        uint8_t *ep = dst + 4u + (size_t)i * XRISP_SENSORMOD_POWER_ENTRY_BYTES;
        xrisp_put_le32(ep + 0u, entries[i].seq_type);
        xrisp_put_le32(ep + 4u, entries[i].seq_value);
        xrisp_put_le32(ep + 8u, entries[i].delay_ms);
    }
}

static uint8_t *alloc_synth_step8_sm(uint8_t cam_id, uint32_t slave_addr_8bit,
                                     uint32_t chip_id_reg, uint32_t chip_id,
                                     bool has_eeprom, uint32_t eeprom_raw_sz,
                                     bool has_ois, uint32_t ois_mode, uint32_t ois_fw_flag,
                                     const xrisp_power_seq_entry_t *pu, uint32_t pu_cnt,
                                     const xrisp_power_seq_entry_t *pd, uint32_t pd_cnt,
                                     size_t *out_len)
{
    const size_t total = 0x10000u; /* 64 KiB synthetic independent descriptor */
    const uint32_t s1_off = 0x0100u; /* 0x0100..0x04ff (1 KiB) */
    const uint32_t s3_off = 0x0500u; /* 0x0500..0x08ff (1 KiB >= 576B) */
    const uint32_t s5_off = 0x0900u; /* 0x0900..0x09ff */
    const uint32_t s7_off = 0x1000u; /* 0x1000..0xffff (60 KiB) */
    uint8_t *b = (uint8_t *)calloc(1u, total);
    uint8_t *s7;

    if (!b)
        return NULL;
    memcpy(b, XRISP_SENSORMOD_MAGIC, sizeof(XRISP_SENSORMOD_MAGIC) - 1u);
    xrisp_put_le32(b + 0x20u, 1u);
    xrisp_put_le32(b + 0x2cu, 5u);
    if (has_eeprom) {
        xrisp_put_le32(b + 0x34u, s1_off);
        xrisp_put_le32(b + s1_off + XRISP_SENSORMOD_S1_EEPROM_SIZE_OFF, eeprom_raw_sz);
    }
    if (has_ois) {
        xrisp_put_le32(b + 0x3cu, s3_off);
        xrisp_put_le32(b + s3_off + XRISP_SENSORMOD_S3_OIS_MODE_OFF, ois_mode);
        xrisp_put_le32(b + s3_off + XRISP_SENSORMOD_S3_OIS_FW_FLAG_OFF, ois_fw_flag);
    }
    xrisp_put_le32(b + 0x44u, s5_off);
    xrisp_put_le32(b + s5_off + XRISP_SENSORMOD_S5_CAM_ID_OFF, (uint32_t)cam_id);
    xrisp_put_le32(b + 0x4cu, s7_off);

    s7 = b + s7_off;
    xrisp_put_le32(s7 + XRISP_SENSORMOD_S7_SLAVE_ADDR_OFF, slave_addr_8bit);
    xrisp_put_le32(s7 + XRISP_SENSORMOD_S7_CHIP_ID_REG_OFF, chip_id_reg);
    xrisp_put_le32(s7 + XRISP_SENSORMOD_S7_CHIP_ID_OFF, chip_id);
    xrisp_put_le32(s7 + XRISP_SENSORMOD_S7_FREQ_MODE_OFF, 3u);
    xrisp_put_le32(s7 + XRISP_SENSORMOD_S7_BUS_TYPE_OFF, (cam_id == 0u || cam_id == 3u) ? 1u : 0u);
    xrisp_put_le32(s7 + XRISP_SENSORMOD_S7_BUS_ID_OFF, (uint32_t)cam_id);

    write_synth_power_seq(s7 + XRISP_SENSORMOD_S7_POWER_UP_OFF, pu, pu_cnt);
    write_synth_power_seq(s7 + XRISP_SENSORMOD_S7_POWER_DOWN_OFF, pd, pd_cnt);

    /* Minimal valid FW 0x80076724 relocation chain inside [s7, s7 + 0xF000). */
    xrisp_put_le32(s7 + XRISP_SENSORMOD_I2C_RELOC_OFF1_POS, 0x8000u);
    xrisp_put_le32(s7 + 0x8004u, 0u);
    xrisp_put_le32(s7 + 0x82d8u, 0u);
    xrisp_put_le32(s7 + 0x82dcu, 0x8400u);
    xrisp_put_le32(s7 + 0x8400u, 0x8500u);
    xrisp_put_le32(s7 + 0x8508u, 0x8600u);
    xrisp_put_le32(s7 + 0x99a4u, 0x9b00u);

    if (out_len)
        *out_len = total;
    return b;
}

static void test_os4_step8_sensor_power_and_safety(void)
{
    static const xrisp_power_seq_entry_t k_pu_cam0[7] = {
        { 5u, 1u, 0u }, { 1u, 1u, 1u }, { 0u, 1u, 1u }, { 4u, 1u, 0u },
        { 3u, 1u, 0u }, { 9u, 19200000u, 1u }, { 8u, 1u, 5u }
    };
    static const xrisp_power_seq_entry_t k_pd_cam0[7] = {
        { 9u, 0u, 0u }, { 8u, 0u, 1u }, { 3u, 0u, 0u }, { 4u, 0u, 0u },
        { 0u, 0u, 0u }, { 1u, 0u, 0u }, { 5u, 0u, 0u }
    };
    static const xrisp_power_seq_entry_t k_pu_cam1[7] = {
        { 6u, 1u, 6u }, { 5u, 1u, 2u }, { 0u, 1u, 2u }, { 1u, 1u, 2u },
        { 3u, 1u, 2u }, { 8u, 1u, 9u }, { 9u, 19200000u, 6u }
    };
    static const xrisp_power_seq_entry_t k_pd_cam1[7] = {
        { 9u, 0u, 0u }, { 8u, 0u, 1u }, { 3u, 0u, 0u }, { 1u, 0u, 1u },
        { 0u, 0u, 1u }, { 5u, 0u, 0u }, { 6u, 0u, 0u }
    };
    static const xrisp_power_seq_entry_t k_pu_cam2[7] = {
        { 5u, 1u, 2u }, { 1u, 1u, 2u }, { 0u, 1u, 2u }, { 3u, 1u, 2u },
        { 4u, 1u, 6u }, { 8u, 1u, 9u }, { 9u, 19200000u, 6u }
    };
    static const xrisp_power_seq_entry_t k_pd_cam2[7] = {
        { 9u, 0u, 0u }, { 8u, 0u, 1u }, { 4u, 0u, 1u }, { 3u, 0u, 0u },
        { 0u, 0u, 1u }, { 1u, 0u, 0u }, { 5u, 0u, 0u }
    };
    static const xrisp_power_seq_entry_t k_pu_cam3[6] = {
        { 5u, 1u, 2u }, { 1u, 1u, 2u }, { 0u, 1u, 2u }, { 2u, 1u, 6u },
        { 9u, 19200000u, 6u }, { 8u, 1u, 9u }
    };
    static const xrisp_power_seq_entry_t k_pd_cam3[6] = {
        { 8u, 0u, 1u }, { 9u, 0u, 0u }, { 2u, 0u, 0u }, { 0u, 0u, 0u },
        { 1u, 0u, 0u }, { 5u, 0u, 1u }
    };
    struct {
        uint8_t cam_id;
        uint32_t addr8, addr7, reg, chip, ee_raw;
        bool has_ois;
        uint32_t ois_mode, ois_fw_flag;
        uint8_t exp_ois_req;
        const xrisp_power_seq_entry_t *pu;
        const xrisp_power_seq_entry_t *pd;
        uint32_t cnt, exp_ioctl, exp_pu_ms, exp_pd_ms;
    } cams[4] = {
        { 0u, 0x20u, 0x10u, 0x300au, 0x5650u, 16372u, true,  1u, 0u, 0u, k_pu_cam0, k_pd_cam0, 7u, 128u,  8u, 1u },
        { 1u, 0x7au, 0x3du, 0x0000u, 0x38e1u, 16372u, false, 0u, 0u, 0u, k_pu_cam1, k_pd_cam1, 7u, 128u, 29u, 3u },
        { 2u, 0x66u, 0x33u, 0x0016u, 0x0858u, 16372u, true,  0u, 1u, 1u, k_pu_cam2, k_pd_cam2, 7u, 128u, 29u, 3u },
        { 3u, 0x20u, 0x10u, 0x300bu, 0x3242u,  8108u, false, 0u, 0u, 0u, k_pu_cam3, k_pd_cam3, 6u, 112u, 27u, 2u }
    };
    uint32_t i;

    CHK(strcmp(xrisp_power_seq_type_name(XRISP_SEQ_DVDD), "DVDD") == 0);
    CHK(strcmp(xrisp_power_seq_type_name(XRISP_SEQ_MCLK), "MCLK") == 0);
    CHK(strcmp(xrisp_power_seq_type_name(XRISP_SEQ_CUSTOM_GPIO2), "CUSTOM_GPIO2") == 0);
    CHK(strcmp(xrisp_power_seq_type_name(XRISP_SEQ_TYPE_MAX), "UNKNOWN") == 0);
    CHK(strcmp(xrisp_probe_stage_name(XRISP_PROBE_STAGE_SENSOR_POWER_UP), "SENSOR_POWER_UP") == 0);
    CHK(strcmp(xrisp_probe_stage_name(XRISP_PROBE_STAGE_SENSOR_POWER_DOWN), "SENSOR_POWER_DOWN") == 0);
    CHK(strcmp(xrisp_probe_stage_name(XRISP_PROBE_STAGE_ALLOC_OIS_FW), "ALLOC_OIS_FW") == 0);
    CHK(XRISP_EEPROM_WRITE_ALLOC_BYTES == 0x20000u);
    CHK(XRISP_EEPROM_WRITE_ALLOC_BYTES >= XRISP_EEPROM_WRITE_FW_MIN_BYTES);

    /* 1. Verify exact PU/PD layout (128B/128B/128B/112B) & metadata across all 4 installed cameras. */
    for (i = 0u; i < 4u; ++i) {
        size_t len = 0u;
        uint8_t *sm = alloc_synth_step8_sm(cams[i].cam_id, cams[i].addr8, cams[i].reg, cams[i].chip,
                                           true, cams[i].ee_raw, cams[i].has_ois,
                                           cams[i].ois_mode, cams[i].ois_fw_flag,
                                           cams[i].pu, cams[i].cnt, cams[i].pd, cams[i].cnt, &len);
        xrisp_sensormodule_meta_t m;
        xrisp_power_seq_t pu, pd;
        CHK(sm != NULL);
        if (!sm)
            continue;
        CHK(xrisp_sensormodule_validate_probe_buf(sm, len) == 0);
        CHK(xrisp_sensormodule_parse_meta(sm, len, &m) == 0);
        CHK(m.cam_id == cams[i].cam_id);
        CHK(m.expected_chip_id == cams[i].chip);
        CHK(m.chip_id_reg == cams[i].reg);
        CHK(m.i2c_addr_7bit == cams[i].addr7);
        uint32_t exp_ee_wire = (cams[i].cam_id == 3u) ? 8128u : 16384u;
        uint32_t exp_ee_alloc = (cams[i].cam_id == 3u) ? 8192u : 16384u;
        CHK(m.has_eeprom == 1u);
        CHK(m.eeprom_raw_bytes == cams[i].ee_raw);
        CHK(m.eeprom_read_wire_bytes == exp_ee_wire);
        CHK(m.eeprom_read_alloc_bytes == exp_ee_alloc);
        CHK(m.eeprom_write_wire_bytes == XRISP_EEPROM_WRITE_WIRE_BYTES);
        CHK(m.eeprom_write_alloc_bytes == 0x20000u);
        CHK(m.ois_fw_required == cams[i].exp_ois_req);

        CHK(xrisp_sensormodule_parse_power_seqs(sm, len, cams[i].cam_id, &pu, &pd) == 0);
        CHK(pu.count == cams[i].cnt && pu.ioctl_bytes == cams[i].exp_ioctl && pu.total_delay_ms == cams[i].exp_pu_ms);
        CHK(pd.count == cams[i].cnt && pd.ioctl_bytes == cams[i].exp_ioctl && pd.total_delay_ms == cams[i].exp_pd_ms);
        /* cam_id mismatch MUST be rejected. */
        CHK(xrisp_sensormodule_parse_power_seqs(sm, len, (uint8_t)((cams[i].cam_id + 1u) & 3u), &pu, &pd) == -EINVAL);
        free(sm);
    }

    /* 2. Direct xrisp_power_seq_validate whitelist & boundary adversarial checks. */
    {
        xrisp_power_seq_t seq;
        CHK(xrisp_power_seq_validate(NULL) == -EINVAL);
        memset(&seq, 0, sizeof(seq));
        seq.count = 0u;
        CHK(xrisp_power_seq_validate(&seq) == -ERANGE);
        seq.count = 16u;
        CHK(xrisp_power_seq_validate(&seq) == -ERANGE);

        /* Max 15 steps (256B <= 320B) with 24 MHz MCLK allowed. */
        memset(&seq, 0, sizeof(seq));
        seq.count = 15u;
        for (i = 0u; i < 15u; ++i) {
            seq.entries[i].seq_type = i;
            seq.entries[i].seq_value = (i == XRISP_SEQ_MCLK) ? 24000000u : 1u;
            seq.entries[i].delay_ms = 10u;
        }
        CHK(xrisp_power_seq_validate(&seq) == 0);
        seq.ioctl_bytes = 256u;
        seq.total_delay_ms = 150u;
        CHK(xrisp_power_seq_validate(&seq) == 0);
        seq.ioctl_bytes = 240u; /* tampered ioctl_bytes */
        CHK(xrisp_power_seq_validate(&seq) == -EINVAL);
        seq.ioctl_bytes = 256u;
        seq.total_delay_ms = 149u; /* tampered total_delay_ms */
        CHK(xrisp_power_seq_validate(&seq) == -EINVAL);

        /* seq_type == 15 rejected. */
        memset(&seq, 0, sizeof(seq));
        seq.count = 1u;
        seq.entries[0].seq_type = 15u;
        CHK(xrisp_power_seq_validate(&seq) == -EINVAL);

        /* MCLK whitelist: 0 / 19.2M / 24M pass; 12M / 26M fail. */
        seq.entries[0].seq_type = XRISP_SEQ_MCLK;
        seq.entries[0].seq_value = 0u;
        CHK(xrisp_power_seq_validate(&seq) == 0);
        seq.entries[0].seq_value = 19200000u;
        CHK(xrisp_power_seq_validate(&seq) == 0);
        seq.entries[0].seq_value = 24000000u;
        CHK(xrisp_power_seq_validate(&seq) == 0);
        seq.entries[0].seq_value = 12000000u;
        CHK(xrisp_power_seq_validate(&seq) == -EINVAL);
        seq.entries[0].seq_value = 26000000u;
        CHK(xrisp_power_seq_validate(&seq) == -EINVAL);

        /* Step delay cap 500 ms and total delay cap 2000 ms. */
        memset(&seq, 0, sizeof(seq));
        seq.count = 1u;
        seq.entries[0].seq_type = XRISP_SEQ_DVDD;
        seq.entries[0].delay_ms = 500u;
        CHK(xrisp_power_seq_validate(&seq) == 0);
        seq.entries[0].delay_ms = 501u;
        CHK(xrisp_power_seq_validate(&seq) == -ERANGE);

        memset(&seq, 0, sizeof(seq));
        seq.count = 4u;
        for (i = 0u; i < 4u; ++i)
            seq.entries[i].delay_ms = 500u;
        CHK(xrisp_power_seq_validate(&seq) == 0);
        seq.count = 5u;
        seq.entries[4].delay_ms = 1u;
        CHK(xrisp_power_seq_validate(&seq) == -ERANGE);
    }

    /* 3. EEPROM read sizing + OOM cap + truncation + slot[7]+0x7b0 overflow checks. */
    {
        size_t len = 0u;
        uint8_t *sm = alloc_synth_step8_sm(1u, 0x7au, 0x0u, 0x38e1u, true, 0u,
                                           false, 0u, 0u, k_pu_cam1, 7u, k_pd_cam1, 7u, &len);
        xrisp_sensormodule_meta_t m;
        xrisp_power_seq_t pu, pd;
        CHK(sm != NULL);
        if (sm) {
            /* raw_sz == 0 rejected Fail-Closed (-EINVAL). */
            CHK(xrisp_sensormodule_parse_meta(sm, len, &m) == -EINVAL);
            /* raw_sz == 16372 (0x3ff4) -> align64=16384, alloc=16384. */
            xrisp_put_le32(sm + 0x100u + 0x1e0u, 16372u);
            CHK(xrisp_sensormodule_parse_meta(sm, len, &m) == 0
                && m.eeprom_read_wire_bytes == 16384u
                && m.eeprom_read_alloc_bytes == 16384u);
            /* raw_sz == 8108 (0x1fac, cam 3 ov32b) -> align64=8128 (0x1fc0), alloc=8192 (0x2000). */
            xrisp_put_le32(sm + 0x100u + 0x1e0u, 8108u);
            CHK(xrisp_sensormodule_parse_meta(sm, len, &m) == 0
                && m.eeprom_read_wire_bytes == 8128u
                && m.eeprom_read_alloc_bytes == 8192u);
            /* I2C (bus_type=0, start=0): exact 65536 fits 16-bit address space; 65537 overflows. */
            xrisp_put_le32(sm + 0x100u + 0x1e0u, 65536u);
            CHK(xrisp_sensormodule_parse_meta(sm, len, &m) == 0
                && m.eeprom_read_wire_bytes == 65536u
                && m.eeprom_read_alloc_bytes == 65536u);
            xrisp_put_le32(sm + 0x100u + 0x1e0u, 65537u);
            CHK(xrisp_sensormodule_parse_meta(sm, len, &m) == -EOVERFLOW);
            xrisp_put_le32(sm + 0x100u + 0x1e0u, XRISP_EEPROM_READ_MAX_BYTES);
            CHK(xrisp_sensormodule_parse_meta(sm, len, &m) == -EOVERFLOW);
            xrisp_put_le32(sm + 0x100u + 0x1e0u, XRISP_EEPROM_READ_MAX_BYTES + 1u);
            CHK(xrisp_sensormodule_parse_meta(sm, len, &m) == -EFBIG);
            xrisp_put_le32(sm + 0x100u + 0x1e0u, 16372u);

            /* Truncated slot[1] (< 0x1e4 remaining) rejected. */
            xrisp_put_le32(sm + 0x34u, (uint32_t)(len - 0x1e0u));
            CHK(xrisp_sensormodule_parse_meta(sm, len, &m) == -ERANGE);
            xrisp_put_le32(sm + 0x34u, 0x100u);

            /* Valid PU but invalid PD (count=0) MUST fail parse_power_seqs. */
            xrisp_put_le32(sm + 0x1000u + XRISP_SENSORMOD_S7_POWER_DOWN_OFF, 0u);
            CHK(xrisp_sensormodule_parse_power_seqs(sm, len, 1u, &pu, &pd) == -ERANGE);

            /* slot[7] + 0x7b0 boundary (1 byte short) rejected without overflow. */
            xrisp_put_le32(sm + 0x4cu, (uint32_t)(len - (XRISP_SENSORMOD_S7_POWER_END_OFF - 1u)));
            CHK(xrisp_sensormodule_parse_power_seqs(sm, len, 1u, &pu, &pd) == -ERANGE);
            free(sm);
        }
    }

    /* 4. sem1217s Fail-Closed OIS FW gate + --cis-only zero-mutation on PROT_READ memory. */
    {
        size_t len = 0u;
        uint8_t *sm = alloc_synth_step8_sm(2u, 0x66u, 0x16u, 0x0858u, true, 16372u,
                                           true, 0u, 1u, k_pu_cam2, 7u, k_pd_cam2, 7u, &len);
        uint8_t *ro_page = NULL;
        uint8_t fw_dummy[64];
        probe99_mock_ctx_t pm;
        xrisp_cdi_session_t *s = NULL;
        xrisp_cdi_probe_opts_t opts;
        xrisp_cdi_probe_diag_t diag;
        xrisp_sensormodule_meta_t m;
        xrisp_power_seq_t pu;

        memset(fw_dummy, 0x5a, sizeof(fw_dummy));
        memset(&pm, 0, sizeof(pm));
        CHK(sm != NULL);
        CHK(xrisp_cdi_open_custom(&g_probe99_mock_ops, &pm, 500u, XRISP_PPM_WIRE_FIXED, &s) == 0);
        if (sm && s) {
            /* Place input sensormodule into a PROT_READ page to prove cis_only never writes input. */
            ro_page = (uint8_t *)mmap(NULL, len, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            CHK(ro_page != MAP_FAILED);
            if (ro_page != MAP_FAILED) {
                memcpy(ro_page, sm, len);
                CHK(mprotect(ro_page, len, PROT_READ) == 0);

                /* sem1217s without --ois-fw and without --cis-only MUST fail-closed (-ENOENT). */
                memset(&opts, 0, sizeof(opts));
                opts.cam_id = 2u;
                opts.sensormodule_buf = ro_page;
                opts.sensormodule_len = len;
                CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -ENOENT);
                CHK(diag.ois_fw_required == 1u && diag.ois_fw_loaded == 0u);

                /* cam_id mismatch rejected before probing. */
                opts.cam_id = 0u;
                CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EINVAL);

                /* --cis-only succeeds without writing ro_page (slot[1] & slot[3] untouched on input). */
                opts.cam_id = 2u;
                opts.cis_only = 1u;
                CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
                CHK(diag.cis_only == 1u && diag.ois_fw_required == 0u && diag.raw_ois_fw_required == 1u);
                CHK(diag.eeprom_write_alloc_bytes == 0u);
                CHK(xrisp_get_le32(ro_page + 0x34u) == 0x0100u);
                CHK(xrisp_get_le32(ro_page + 0x3cu) == 0x0500u);

                /* --cis-only + --ois-fw mutually exclusive (-EINVAL). */
                opts.ois_fw_buf = fw_dummy;
                opts.ois_fw_len = sizeof(fw_dummy);
                CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EINVAL);

                /* sem1217s WITH --ois-fw succeeds and populates non-overlapping EEPROM + OIS wire IOVAs. */
                opts.cis_only = 0u;
                CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == 0);
                CHK(diag.ois_fw_required == 1u && diag.ois_fw_loaded == 1u);
                CHK(diag.eeprom_raw_bytes == 16372u);
                CHK(diag.eeprom_read_wire_bytes == 16384u);
                CHK(diag.eeprom_read_alloc_bytes == 16384u);
                CHK(diag.eeprom_write_wire_bytes == XRISP_EEPROM_WRITE_WIRE_BYTES);
                CHK(diag.eeprom_write_alloc_bytes == 0x20000u);
                CHK(pm.last_cfg.eeprom_read_addr == pm.last_cfg.sensor_bin_addr + len);
                CHK(pm.last_cfg.eeprom_read_size == 16384u);
                CHK(pm.last_cfg.eeprom_write_addr == pm.last_cfg.eeprom_read_addr + 16384u);
                CHK(pm.last_cfg.eeprom_write_size == XRISP_EEPROM_WRITE_WIRE_BYTES);
                CHK(pm.last_cfg.ois_fw_addr == pm.last_cfg.eeprom_write_addr + 0x20000u);
                CHK(pm.last_cfg.ois_fw_size == sizeof(fw_dummy));
                CHK(diag.ois_fw_wire_bytes == 64u && diag.ois_fw_alloc_bytes == 4096u);

                /* ois_fw > 1 MiB rejected (-EFBIG). */
                opts.ois_fw_len = XRISP_OIS_FW_MAX_BYTES + 1u;
                CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EFBIG);

                /* Overflow guard on explicit_sensor_bin_iova + aligned_sm. */
                opts.ois_fw_len = sizeof(fw_dummy);
                opts.explicit_sensor_bin_iova = UINT64_MAX - 0x1000ULL;
                CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EINVAL);

                /* power_sensor on non-V4L2 returns -ENOTSUP; missing sensormodule returns -EINVAL. */
                memset(&opts, 0, sizeof(opts));
                opts.cam_id = 2u;
                opts.power_sensor = 1u;
                CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -EINVAL);
                opts.sensormodule_buf = ro_page;
                opts.sensormodule_len = len;
                opts.cis_only = 1u;
                CHK(xrisp_cdi_probe_ex(s, &opts, &diag) == -ENOTSUP);

                CHK(xrisp_sensormodule_parse_power_seqs(ro_page, len, 2u, &pu, NULL) == 0);
                CHK(xrisp_cdi_v4l2_sensor_power(s, 2u, true, &pu) == -ENOTSUP);

                (void)munmap(ro_page, len);
            }

            /* Direct apply_cis_only mutates copy header slot[1] (0x34) and slot[3] (0x3c) only. */
            xrisp_put_le32(sm + 0x500u + 80u, 1u); /* SensorHub OIS: fw_required must be 0 */
            CHK(xrisp_sensormodule_parse_meta(sm, len, &m) == 0 && m.ois_fw_required == 0u);
            xrisp_put_le32(sm + 0x500u + 80u, 2u); /* Non-1 OIS mode: matches FW cmp w0,#1; b.ne */
            CHK(xrisp_sensormodule_parse_meta(sm, len, &m) == 0 && m.ois_fw_required == 1u);
            xrisp_put_le32(sm + 0x3cu, (uint32_t)(len - 84u)); /* Truncated < 576B fail-closed */
            CHK(xrisp_sensormodule_parse_meta(sm, len, &m) == -ERANGE);

            xrisp_put_le32(sm + 0x3cu, 0x500u);
            CHK(xrisp_sensormodule_apply_cis_only(sm, len) == 0);
            CHK(xrisp_get_le32(sm + 0x34u) == 0u && xrisp_get_le32(sm + 0x3cu) == 0u);
            CHK(xrisp_get_le32(sm + 0x44u) == 0x0900u && xrisp_get_le32(sm + 0x4cu) == 0x1000u);

            /* Combined 46 MiB dynamic MPU region capacity guard (sm + eeprom_rd + eeprom_wr + ois_fw). */
            {
                xrisp_sensormodule_meta_t rm;
                uint64_t tot = 0u;
                memset(&rm, 0, sizeof(rm));
                rm.has_eeprom = 1u;
                rm.eeprom_read_alloc_bytes = XRISP_EEPROM_READ_MAX_BYTES;   /* 4 MiB */
                rm.eeprom_write_alloc_bytes = XRISP_EEPROM_WRITE_ALLOC_BYTES; /* 128 KiB */
                /* 44 MiB + 4 MiB + 128 KiB + 1 MiB = 49.125 MiB > 46 MiB -> -EFBIG. */
                CHK(xrisp_sensormodule_probe_region_bytes(44u * 1024u * 1024u, &rm,
                                                          XRISP_OIS_FW_MAX_BYTES, &tot) == -EFBIG);
                CHK(tot == 49u * 1024u * 1024u + XRISP_EEPROM_WRITE_ALLOC_BYTES);
                /* Exact 46 MiB fit passes; +1 byte (rounds to +4 KiB) fails. */
                {
                    size_t exact_sm = (size_t)XRISP_CBM_REGION_64MB_SIZE
                                    - XRISP_EEPROM_READ_MAX_BYTES
                                    - XRISP_EEPROM_WRITE_ALLOC_BYTES
                                    - XRISP_OIS_FW_MAX_BYTES;
                    CHK(xrisp_sensormodule_probe_region_bytes(exact_sm, &rm,
                                                              XRISP_OIS_FW_MAX_BYTES, &tot) == 0);
                    CHK(tot == (uint64_t)XRISP_CBM_REGION_64MB_SIZE);
                    CHK(xrisp_sensormodule_probe_region_bytes(exact_sm + 1u, &rm,
                                                              XRISP_OIS_FW_MAX_BYTES, &tot) == -EFBIG);
                }
                CHK(xrisp_sensormodule_probe_region_bytes(0u, &rm, 0u, &tot) == -EINVAL);
            }
            /* Emergency teardown NULL safety. */
            xrisp_cdi_v4l2_emergency_teardown(NULL);
        }
        xrisp_cdi_destroy(s);
        free(sm);
    }
}

/* #307 OS4.0.5.0 EEPROM align64 wire vs align4096 alloc, DW I3C guard, cam3 BOB2 & OIS FW tests. */
static void test_os4_eeprom_align64_i3c_and_ois_guards(void)
{
    static const xrisp_power_seq_entry_t k_pu_cam3[6] = {
        { 5u, 1u, 2u }, { 1u, 1u, 2u }, { 0u, 1u, 2u }, { 2u, 1u, 6u },
        { 9u, 19200000u, 6u }, { 8u, 1u, 9u }
    };
    static const xrisp_power_seq_entry_t k_pd_cam3[6] = {
        { 8u, 0u, 1u }, { 9u, 0u, 0u }, { 2u, 0u, 0u }, { 0u, 0u, 0u },
        { 1u, 0u, 0u }, { 5u, 0u, 1u }
    };
    uint32_t wire = 0u, alloc = 0u;
    xrisp_ppm_probe_cfg_t cfg;
    xrisp_ppm_ap_msg_t msg;
    xrisp_ppm_probe_cfg_t parsed;

    /* 1. Exact OS4.0.5.0 6-module wire (align64) vs alloc (align4096) matrix. */
    {
        static const struct {
            uint32_t raw, bus, start, cap, exp_wire, exp_alloc;
        } k_matrix[] = {
            { 16372u, XRISP_BUS_TYPE_I3C, 0x0000u, 16384u, 16384u, 16384u }, /* cam 0 wide_ii */
            { 16372u, XRISP_BUS_TYPE_I2C, 0x0000u, 16384u, 16384u, 16384u }, /* cam 0 wide */
            { 16372u, XRISP_BUS_TYPE_I2C, 0x0000u, 16384u, 16384u, 16384u }, /* cam 1 s5kjn1 */
            { 16372u, XRISP_BUS_TYPE_I2C, 0xc000u, 0u,     16384u, 16384u }, /* cam 2 semco */
            { 16372u, XRISP_BUS_TYPE_I3C, 0x0000u, 16384u, 16384u, 16384u }, /* cam 2 ofilm */
            {  8108u, XRISP_BUS_TYPE_I3C, 0x0000u,  8192u,  8128u,  8192u }, /* cam 3 ov32b */
            {     1u, XRISP_BUS_TYPE_I3C, 0x0000u,     0u,    64u,  4096u }, /* min 1B -> 64/4096 */
            {    64u, XRISP_BUS_TYPE_I3C, 0x0000u,     0u,    64u,  4096u }, /* exact 64B */
            {    65u, XRISP_BUS_TYPE_I3C, 0x0000u,     0u,   128u,  4096u }, /* 65B -> 128/4096 */
            { 65472u, XRISP_BUS_TYPE_I3C, 0x0000u,     0u, 65472u, 65536u }, /* max I3C 0xffc0 */
            { 65536u, XRISP_BUS_TYPE_I2C, 0x0000u,     0u, 65536u, 65536u }, /* exact 64K I2C */
            { 16384u, XRISP_BUS_TYPE_I2C, 0xc000u,     0u, 16384u, 16384u }  /* exact 0x10000 end */
        };
        for (size_t i = 0u; i < sizeof(k_matrix) / sizeof(k_matrix[0]); ++i) {
            wire = 0xdeadbeefu;
            alloc = 0xdeadbeefu;
            CHK(xrisp_eeprom_calc_read_sizes(k_matrix[i].raw, k_matrix[i].bus,
                                             k_matrix[i].start, k_matrix[i].cap,
                                             &wire, &alloc) == 0);
            CHK(wire == k_matrix[i].exp_wire);
            CHK(alloc == k_matrix[i].exp_alloc);
            CHK((wire & 63u) == 0u && (alloc & 4095u) == 0u && alloc >= wire);
        }
    }

    /* 2. Negative DW I3C uint16_t overflow & 16-bit address wrap guards (outputs stay 0 on error). */
    wire = 123u; alloc = 456u;
    CHK(xrisp_eeprom_calc_read_sizes(0u, XRISP_BUS_TYPE_I3C, 0u, 0u, &wire, &alloc) == -EINVAL);
    CHK(wire == 0u && alloc == 0u);
    /* raw=65473 (0xffc1) rounds to 0x10000 (65536), truncating to 0 in ispv5_i3c_master_i2c_xfers! */
    CHK(xrisp_eeprom_calc_read_sizes(65473u, XRISP_BUS_TYPE_I3C, 0u, 0u, &wire, &alloc) == -EOVERFLOW);
    CHK(wire == 0u && alloc == 0u);
    CHK(xrisp_eeprom_calc_read_sizes(65536u, XRISP_BUS_TYPE_I3C, 0u, 0u, &wire, &alloc) == -EOVERFLOW);
    CHK(xrisp_eeprom_calc_read_sizes(65537u, XRISP_BUS_TYPE_I2C, 0u, 0u, &wire, &alloc) == -EOVERFLOW);
    CHK(xrisp_eeprom_calc_read_sizes(XRISP_EEPROM_READ_MAX_BYTES + 1u, XRISP_BUS_TYPE_I2C,
                                     0u, 0u, &wire, &alloc) == -EFBIG);
    CHK(xrisp_eeprom_calc_read_sizes(UINT32_MAX, XRISP_BUS_TYPE_I2C, 0u, 0u, &wire, &alloc) == -EFBIG);
    /* cam 2 semco start_addr=0xc000 wraparound checks. */
    CHK(xrisp_eeprom_calc_read_sizes(16385u, XRISP_BUS_TYPE_I2C, 0xc000u, 0u, &wire, &alloc) == -EOVERFLOW);
    CHK(xrisp_eeprom_calc_read_sizes(65536u, XRISP_BUS_TYPE_I2C, 0xc000u, 0u, &wire, &alloc) == -EOVERFLOW);
    CHK(xrisp_eeprom_calc_read_sizes(1u, XRISP_BUS_TYPE_I2C, 0x10000u, 0u, &wire, &alloc) == -EOVERFLOW);
    CHK(xrisp_eeprom_calc_read_sizes(1u, XRISP_BUS_TYPE_I2C, 0xffffu, 0u, &wire, &alloc) == -EOVERFLOW);
    CHK(xrisp_eeprom_calc_read_sizes(64u, XRISP_BUS_TYPE_I2C, UINT32_MAX, 0u, &wire, &alloc) == -EOVERFLOW);
    /* Tighter chip capacity check (8 KiB gt24p64e rejects 8256 B). */
    CHK(xrisp_eeprom_calc_read_sizes(8193u, XRISP_BUS_TYPE_I3C, 0u, 8192u, &wire, &alloc) == -EOVERFLOW);
    /* Capacity > 64 KiB still capped at 16-bit FW addr space 0x10000. */
    CHK(xrisp_eeprom_calc_read_sizes(65537u, XRISP_BUS_TYPE_I2C, 0u, 131072u, &wire, &alloc) == -EOVERFLOW);
    /* Invalid bus type. */
    CHK(xrisp_eeprom_calc_read_sizes(16372u, 2u, 0u, 0u, &wire, &alloc) == -EINVAL);

    /* Direct validate_read_wire alignment & alloc checks. */
    CHK(xrisp_eeprom_validate_read_wire(0u, 4096u, XRISP_BUS_TYPE_I2C, 0u, 0u) == -EINVAL);
    CHK(xrisp_eeprom_validate_read_wire(8108u, 8192u, XRISP_BUS_TYPE_I3C, 0u, 0u) == -EINVAL);
    CHK(xrisp_eeprom_validate_read_wire(16372u, 16384u, XRISP_BUS_TYPE_I2C, 0u, 0u) == -EINVAL);
    CHK(xrisp_eeprom_validate_read_wire(8128u, 8128u, XRISP_BUS_TYPE_I3C, 0u, 0u) == -EINVAL);
    CHK(xrisp_eeprom_validate_read_wire(8128u, 4096u, XRISP_BUS_TYPE_I3C, 0u, 0u) == -EINVAL);
    CHK(xrisp_eeprom_validate_read_wire(8128u, 8192u, XRISP_BUS_TYPE_I3C, 0u, 8192u) == 0);
    CHK(xrisp_eeprom_validate_read_wire(65536u, 65536u, XRISP_BUS_TYPE_I3C, 0u, 0u) == -EOVERFLOW);
    CHK(xrisp_eeprom_validate_read_wire(65536u, 65536u, XRISP_BUS_TYPE_I2C, 0u, 0u) == 0);

    /* 3. xrisp_ppm_build_probe / _ex wire enforcement. */
    memset(&cfg, 0, sizeof(cfg));
    cfg.cam_id = 3u;
    cfg.sensor_bin_addr = 0x40000000ULL;
    cfg.sensor_bin_size = XRISP_SENSORMOD_CLEANROOM_SIZE;
    cfg.eeprom_read_addr = 0x40010000ULL;
    cfg.eeprom_read_size = 8128u;
    cfg.eeprom_write_addr = 0x40020000ULL;
    cfg.eeprom_write_size = XRISP_EEPROM_WRITE_WIRE_BYTES;
    CHK(xrisp_ppm_build_probe(101u, &cfg, &msg) == 0);
    CHK(xrisp_ppm_parse_probe(&msg, &parsed) == 0 && parsed.eeprom_read_size == 8128u
        && parsed.eeprom_write_size == 0x1c440u);

    /* 0x10000 rejected by bus-unaware build_probe AND I3C build_probe_ex; allowed on I2C@0. */
    cfg.eeprom_read_size = 65536u;
    CHK(xrisp_ppm_build_probe(102u, &cfg, &msg) == -EOVERFLOW);
    CHK(xrisp_ppm_build_probe_ex(102u, &cfg, XRISP_BUS_TYPE_I3C, 0u, &msg) == -EOVERFLOW);
    CHK(xrisp_ppm_build_probe_ex(102u, &cfg, XRISP_BUS_TYPE_I2C, 0x0040u, &msg) == -EOVERFLOW);
    CHK(xrisp_ppm_build_probe_ex(102u, &cfg, XRISP_BUS_TYPE_I2C, 0u, &msg) == 0);
    CHK(xrisp_ppm_parse_probe(&msg, &parsed) == 0 && parsed.eeprom_read_size == 65536u);
    /* Unaligned read/write/ois & undersized write & unpaired read/write rejected. */
    cfg.eeprom_read_size = 8108u;
    CHK(xrisp_ppm_build_probe(103u, &cfg, &msg) == -EINVAL);
    cfg.eeprom_read_size = 8128u;
    cfg.eeprom_write_size = 4096u;
    CHK(xrisp_ppm_build_probe(103u, &cfg, &msg) == -EINVAL);
    cfg.eeprom_write_size = 0x1c418u; /* unaligned raw FW memset size */
    CHK(xrisp_ppm_build_probe(103u, &cfg, &msg) == -EINVAL);
    cfg.eeprom_write_size = 0x1c400u; /* < 0x1c440 */
    CHK(xrisp_ppm_build_probe(103u, &cfg, &msg) == -EINVAL);
    cfg.eeprom_write_addr = 0u;
    cfg.eeprom_write_size = 0u;       /* read present without write */
    CHK(xrisp_ppm_build_probe(103u, &cfg, &msg) == -EINVAL);
    cfg.eeprom_write_addr = 0x40020000ULL;
    cfg.eeprom_write_size = XRISP_EEPROM_WRITE_WIRE_BYTES;
    cfg.ois_fw_addr = 0x40050000ULL;
    cfg.ois_fw_size = 1708u;          /* not 64B-aligned */
    CHK(xrisp_ppm_build_probe(103u, &cfg, &msg) == -EINVAL);
    cfg.ois_fw_size = 1728u;          /* align64(1708) */
    CHK(xrisp_ppm_build_probe(103u, &cfg, &msg) == 0);
    cfg.ois_fw_size = XRISP_OIS_FW_MAX_BYTES + 64u;
    CHK(xrisp_ppm_build_probe(103u, &cfg, &msg) == -EFBIG);

    /* 4. sem1217s exact 49,152 B OIS FW check & non-applicable OIS rejection. */
    {
        xrisp_sensormodule_meta_t m;
        memset(&m, 0, sizeof(m));
        CHK(xrisp_ois_fw_calc_sizes(0u, &m, &wire, &alloc) == -EINVAL);
        CHK(xrisp_ois_fw_calc_sizes(49152u, &m, &wire, &alloc) == -EINVAL); /* has_ois=0 */
        m.has_ois = 1u; m.ois_mode = 1u; /* SensorHub OIS (e.g. cam 0 ak7323) */
        CHK(xrisp_ois_fw_calc_sizes(49152u, &m, &wire, &alloc) == -EINVAL);
        /* R3-02: R82 OIS with fw_flag=0 & ois_fw_required=0 (e.g. ofilm bu24619) rejected. */
        m.ois_mode = 0u; m.ois_fw_flag = 0u; m.ois_fw_required = 0u;
        CHK(xrisp_ois_fw_calc_sizes(1708u, &m, &wire, &alloc) == -EINVAL);
        /* R3-02: ois_is_sem1217s=1 enforces 49,152 B even when ois_expected_fw_bytes==0. */
        m.ois_fw_flag = 1u; m.ois_fw_required = 1u;
        m.ois_is_sem1217s = 1u; m.ois_expected_fw_bytes = 0u;
        CHK(xrisp_ois_fw_calc_sizes(64u, &m, &wire, &alloc) == -EBADMSG);
        CHK(xrisp_ois_fw_calc_sizes(49152u, &m, &wire, &alloc) == 0
            && wire == 49152u && alloc == 49152u);
        /* Conflicting non-zero ois_expected_fw_bytes on sem1217s rejected (-EINVAL). */
        m.ois_expected_fw_bytes = 1234u;
        CHK(xrisp_ois_fw_calc_sizes(1234u, &m, &wire, &alloc) == -EINVAL);
        m.ois_expected_fw_bytes = XRISP_OIS_SEM1217S_FW_BYTES;
        CHK(xrisp_ois_fw_calc_sizes(49151u, &m, &wire, &alloc) == -EBADMSG);
        CHK(xrisp_ois_fw_calc_sizes(49153u, &m, &wire, &alloc) == -EBADMSG);
        CHK(xrisp_ois_fw_calc_sizes(256u, &m, &wire, &alloc) == -EBADMSG);
        CHK(xrisp_ois_fw_calc_sizes(65536u, &m, &wire, &alloc) == -EBADMSG);
        CHK(xrisp_ois_fw_calc_sizes(49152u, &m, &wire, &alloc) == 0
            && wire == 49152u && alloc == 49152u);
        /* R3-02: s10_wide_ois enforces exact 61,440 B (0xf000 = 0x3c0 * 64B). */
        m.ois_is_sem1217s = 0u; m.ois_expected_fw_bytes = XRISP_OIS_S10_FW_BYTES;
        CHK(xrisp_ois_fw_calc_sizes(61439u, &m, &wire, &alloc) == -EBADMSG);
        CHK(xrisp_ois_fw_calc_sizes(61441u, &m, &wire, &alloc) == -EBADMSG);
        CHK(xrisp_ois_fw_calc_sizes(61440u, &m, &wire, &alloc) == 0
            && wire == 61440u && alloc == 61440u);
        /* Non-sem1217s/s10 R82 OIS with fw_flag!=0: 1708 B -> wire 1728, alloc 4096. */
        m.ois_is_sem1217s = 0u; m.ois_expected_fw_bytes = 0u;
        CHK(xrisp_ois_fw_calc_sizes(1708u, &m, &wire, &alloc) == 0
            && wire == 1728u && alloc == 4096u);
        CHK(xrisp_ois_fw_calc_sizes(XRISP_OIS_FW_MAX_BYTES + 1u, &m, &wire, &alloc) == -EFBIG);
    }

    /* 5. Real-layout synthetic cam 2 sem1217s (start=0xc000) & cam 3 s1_PU BOB2=mldo6. */
    {
        size_t len = 0u;
        uint8_t *sm3 = alloc_synth_step8_sm(3u, 0x20u, 0x300bu, 0x3242u, true, 8108u,
                                            false, 0u, 0u, k_pu_cam3, 6u, k_pd_cam3, 6u, &len);
        xrisp_sensormodule_meta_t m3;
        xrisp_power_seq_t pu, pd, s1_pu, s1_pd;
        CHK(sm3 != NULL);
        if (sm3) {
            /* Set slot[1] I3C bus 3 and verified sunny_ov32b s1_PU/s1_PD containing BOB2. */
            uint8_t *s1 = sm3 + 0x100u;
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_FREQ_MODE_OFF, 3u);
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_BUS_TYPE_OFF, XRISP_BUS_TYPE_I3C);
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_BUS_ID_OFF, 3u);
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_UP_OFF, 2u);
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_UP_OFF + 4u, XRISP_SEQ_CAMIO);
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_UP_OFF + 8u, 1u);
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_UP_OFF + 12u, 5u);
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_UP_OFF + 16u, XRISP_SEQ_BOB2);
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_UP_OFF + 20u, 1u);
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_UP_OFF + 24u, 7u); /* custom delay test */
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_DOWN_OFF, 2u);
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_DOWN_OFF + 4u, XRISP_SEQ_BOB2);
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_DOWN_OFF + 8u, 0u);
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_DOWN_OFF + 12u, 2u);
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_DOWN_OFF + 16u, XRISP_SEQ_CAMIO);
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_DOWN_OFF + 20u, 0u);
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_POWER_DOWN_OFF + 24u, 1u);
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_MEM_MAP_CNT_OFF, 1u);

            CHK(xrisp_sensormodule_validate_probe_buf(sm3, len) == 0);
            CHK(xrisp_sensormodule_parse_meta(sm3, len, &m3) == 0);
            CHK(m3.eeprom_bus_type == XRISP_BUS_TYPE_I3C && m3.eeprom_bus_id == 3u);
            CHK(m3.eeprom_read_wire_bytes == 8128u && m3.eeprom_read_alloc_bytes == 8192u);
            CHK(xrisp_sensormodule_parse_eeprom_power_seqs(sm3, len, &s1_pu, &s1_pd) == 0);
            CHK(s1_pu.count == 2u && s1_pd.count == 2u);

            /* Default cam 3 PU/PD untouched (6/6, 112B, 27ms/2ms). */
            CHK(xrisp_sensormodule_parse_power_seqs(sm3, len, 3u, &pu, &pd) == 0);
            CHK(pu.count == 6u && pd.count == 6u && pu.ioctl_bytes == 112u);

            /* Non-cam3 rejected; opt-in cam 3 adds symmetric BOB2=1 first & BOB2=0 last. */
            CHK(xrisp_power_seq_apply_cam3_bob2(0u, sm3, len, &pu, &pd) == -EINVAL);
            CHK(xrisp_power_seq_apply_cam3_bob2(3u, sm3, len, &pu, &pd) == 0);
            CHK(pu.count == 7u && pd.count == 7u && pu.ioctl_bytes == 128u && pd.ioctl_bytes == 128u);
            CHK(pu.entries[0].seq_type == XRISP_SEQ_BOB2 && pu.entries[0].seq_value == 1u
                && pu.entries[0].delay_ms == 7u);
            CHK(pd.entries[6].seq_type == XRISP_SEQ_BOB2 && pd.entries[6].seq_value == 0u
                && pd.entries[6].delay_ms == 2u);
            CHK(pu.total_delay_ms == 34u && pd.total_delay_ms == 4u);
            /* Idempotent when both already carry BOB2 (no double enable). */
            CHK(xrisp_power_seq_apply_cam3_bob2(3u, sm3, len, &pu, &pd) == 0 && pu.count == 7u);
            /* Asymmetric BOB2 rejected (-EINVAL). */
            pd.count = 6u; pd.ioctl_bytes = 112u; pd.total_delay_ms = 2u;
            CHK(xrisp_power_seq_apply_cam3_bob2(3u, sm3, len, &pu, &pd) == -EINVAL);
            /* Default fallback delays (5ms/1ms) when sm_buf is NULL. */
            CHK(xrisp_sensormodule_parse_power_seqs(sm3, len, 3u, &pu, &pd) == 0);
            CHK(xrisp_power_seq_apply_cam3_bob2(3u, NULL, 0u, &pu, &pd) == 0);
            CHK(pu.entries[0].delay_ms == 5u && pd.entries[6].delay_ms == 1u
                && pu.total_delay_ms == 32u && pd.total_delay_ms == 3u);
            /* Full 15-step sequence cannot wrap (+1 -> 16 > 15 -> -ERANGE, input untouched). */
            memset(&pu, 0, sizeof(pu));
            memset(&pd, 0, sizeof(pd));
            pu.count = 15u; pd.count = 15u;
            for (uint32_t k = 0u; k < 15u; ++k) {
                pu.entries[k].seq_type = (k == XRISP_SEQ_BOB2) ? XRISP_SEQ_DVDD : k;
                pd.entries[k].seq_type = (k == XRISP_SEQ_BOB2) ? XRISP_SEQ_DVDD : k;
            }
            CHK(xrisp_power_seq_apply_cam3_bob2(3u, NULL, 0u, &pu, &pd) == -ERANGE);
            CHK(pu.count == 15u && pd.count == 15u);

            /* Invalid slot[1] bus_type / freq_mode rejected by validate_probe_buf. */
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_BUS_TYPE_OFF, 2u);
            CHK(xrisp_sensormodule_validate_probe_buf(sm3, len) == -EBADMSG);
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_BUS_TYPE_OFF, XRISP_BUS_TYPE_I3C);
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_FREQ_MODE_OFF, 2u);
            CHK(xrisp_sensormodule_validate_probe_buf(sm3, len) == -EBADMSG);
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_FREQ_MODE_OFF, 3u);
            /* I3C 65536 rejected by parse_meta. */
            xrisp_put_le32(s1 + XRISP_SENSORMOD_S1_EEPROM_SIZE_OFF, 65536u);
            CHK(xrisp_sensormodule_parse_meta(sm3, len, &m3) == -EOVERFLOW);
            free(sm3);
        }
    }

    /* 6. sem1217s name detection in slot[3]+0x0c and cam 2 0xc000 wrap guard. */
    {
        size_t len = 0u;
        uint8_t *sm2 = alloc_synth_step8_sm(2u, 0x66u, 0x16u, 0x0858u, true, 16372u,
                                            true, 0u, 1u, k_pu_cam3, 6u, k_pd_cam3, 6u, &len);
        xrisp_sensormodule_meta_t m2;
        CHK(sm2 != NULL);
        if (sm2) {
            static const char k_ois[] = "dijun_semco_imx858_sem1217s_tele_ois";
            memcpy(sm2 + 0x500u + XRISP_SENSORMOD_S3_NAME_OFF, k_ois, sizeof(k_ois));
            xrisp_put_le32(sm2 + 0x100u + XRISP_SENSORMOD_S1_MEM_MAP_CNT_OFF, 1u);
            xrisp_put_le32(sm2 + 0x100u + XRISP_SENSORMOD_S1_START_ADDR_OFF, 0xc000u);
            CHK(xrisp_sensormodule_parse_meta(sm2, len, &m2) == 0);
            CHK(m2.ois_is_sem1217s == 1u && m2.ois_expected_fw_bytes == 49152u);
            CHK(m2.eeprom_start_addr == 0xc000u && m2.eeprom_read_wire_bytes == 16384u);
            /* Bumping raw from 16384 to 16385 rounds to 0x4040 -> 0xc000+0x4040=0x10040 -> -EOVERFLOW. */
            xrisp_put_le32(sm2 + 0x100u + XRISP_SENSORMOD_S1_EEPROM_SIZE_OFF, 16385u);
            CHK(xrisp_sensormodule_parse_meta(sm2, len, &m2) == -EOVERFLOW);
            /* When mem_map_count==0, start_addr is ignored (0) per FW 0x80081918 cbz. */
            xrisp_put_le32(sm2 + 0x100u + XRISP_SENSORMOD_S1_MEM_MAP_CNT_OFF, 0u);
            CHK(xrisp_sensormodule_parse_meta(sm2, len, &m2) == 0 && m2.eeprom_start_addr == 0u);
            free(sm2);
        }
    }
    /* Probe region bytes rejects zero eeprom_read_alloc_bytes or alloc < wire when has_eeprom=1. */
    {
        xrisp_sensormodule_meta_t rm;
        uint64_t tot = 0u;
        memset(&rm, 0, sizeof(rm));
        rm.has_eeprom = 1u;
        CHK(xrisp_sensormodule_probe_region_bytes(8192u, &rm, 0u, &tot) == -EINVAL);
        rm.eeprom_read_wire_bytes = 8128u;
        rm.eeprom_read_alloc_bytes = 4096u;
        CHK(xrisp_sensormodule_probe_region_bytes(8192u, &rm, 0u, &tot) == -EINVAL);
        rm.eeprom_read_alloc_bytes = 8192u;
        rm.eeprom_write_alloc_bytes = XRISP_EEPROM_WRITE_ALLOC_BYTES;
        CHK(xrisp_sensormodule_probe_region_bytes(8192u, &rm, 0u, &tot) == 0
            && tot == 8192u + 8192u + 131072u);
        /* R2-04: Reject non-4K-aligned alloc_bytes (wire/alloc confusion) and write alloc < wire. */
        rm.eeprom_read_alloc_bytes = 8128u;
        CHK(xrisp_sensormodule_probe_region_bytes(8192u, &rm, 0u, &tot) == -EINVAL);
        rm.eeprom_read_alloc_bytes = 8192u;
        rm.eeprom_write_alloc_bytes = XRISP_EEPROM_WRITE_WIRE_BYTES;
        CHK(xrisp_sensormodule_probe_region_bytes(8192u, &rm, 0u, &tot) == -EINVAL);
        rm.eeprom_write_alloc_bytes = XRISP_EEPROM_WRITE_ALLOC_BYTES;
        rm.eeprom_write_wire_bytes = XRISP_EEPROM_WRITE_ALLOC_BYTES + 64u;
        CHK(xrisp_sensormodule_probe_region_bytes(8192u, &rm, 0u, &tot) == -EINVAL);
    }

    /* R2-01, R2-02, R2-03, R2-05, R2-06 adversarial regression assertions. */
    {
        xrisp_ppm_probe_cfg_t r2;
        xrisp_power_seq_t rpu, rpd;
        probe99_mock_ctx_t pm2;
        xrisp_cdi_session_t *s2 = NULL;
        xrisp_cdi_probe_opts_t o2;
        xrisp_cdi_probe_diag_t d2;
        size_t sml = 0u;
        uint8_t *sm2 = NULL;
        uint8_t fw64[64];

        /* R2-01: Unbounded eeprom_write_size > 0x20000 rejected (-EOVERFLOW). */
        memset(&r2, 0, sizeof(r2));
        r2.cam_id = 1u;
        r2.sensor_bin_addr = 0x40000000ULL;
        r2.sensor_bin_size = XRISP_SENSORMOD_CLEANROOM_SIZE;
        r2.eeprom_read_addr = 0x40020000ULL;
        r2.eeprom_read_size = 16384u;
        r2.eeprom_write_addr = 0x40030000ULL;
        r2.eeprom_write_size = XRISP_EEPROM_WRITE_ALLOC_BYTES + 64u;
        CHK(xrisp_ppm_build_probe(201u, &r2, &msg) == -EOVERFLOW);
        r2.eeprom_write_size = 0xffffffc0u;
        CHK(xrisp_ppm_build_probe(201u, &r2, &msg) == -EOVERFLOW);
        r2.eeprom_write_size = XRISP_EEPROM_WRITE_WIRE_BYTES;
        CHK(xrisp_ppm_build_probe(201u, &r2, &msg) == 0);

        /* R2-02: alloc_read_size > 4 MiB rejected (-EFBIG). */
        CHK(xrisp_eeprom_validate_read_wire(16384u, XRISP_EEPROM_READ_MAX_BYTES + 4096u,
                                            XRISP_BUS_TYPE_I2C, 0u, 0u) == -EFBIG);
        CHK(xrisp_eeprom_validate_read_wire(16384u, 0xfffff000u,
                                            XRISP_BUS_TYPE_I2C, 0u, 0u) == -EFBIG);

        /* R2-03: Pairwise overlapping IOVA ranges rejected (-EINVAL). */
        r2.eeprom_write_addr = 0x40023000ULL; /* overlaps eeprom_read [0x40020000..0x40024000) */
        CHK(xrisp_ppm_build_probe(202u, &r2, &msg) == -EINVAL);
        r2.eeprom_write_addr = 0x40001000ULL; /* overlaps sensor_bin */
        CHK(xrisp_ppm_build_probe(202u, &r2, &msg) == -EINVAL);
        r2.eeprom_write_addr = 0x40030000ULL;
        r2.ois_fw_addr = 0x4004c000ULL;       /* overlaps eeprom_write [0x40030000..0x4004c440) */
        r2.ois_fw_size = 4096u;
        CHK(xrisp_ppm_build_probe(202u, &r2, &msg) == -EINVAL);
        r2.ois_fw_addr = 0x40050000ULL;       /* cleanly disjoint */
        CHK(xrisp_ppm_build_probe(202u, &r2, &msg) == 0);

        /* R2-05: Non-V4L2 next_iova overflow at ois_fw leaves diag.eeprom_* zeroed. */
        memset(fw64, 0x55, sizeof(fw64));
        memset(&pm2, 0, sizeof(pm2));
        sm2 = alloc_synth_step8_sm(2u, 0x66u, 0x16u, 0x0858u, true, 16372u,
                                   true, 0u, 1u, k_pu_cam3, 6u, k_pd_cam3, 6u, &sml);
        CHK(sm2 != NULL);
        CHK(xrisp_cdi_open_custom(&g_probe99_mock_ops, &pm2, 500u, XRISP_PPM_WIRE_FIXED, &s2) == 0);
        if (sm2 && s2) {
            uint64_t aligned_sm = ((uint64_t)sml + 4095ULL) & ~4095ULL;
            memset(&o2, 0, sizeof(o2));
            o2.cam_id = 2u;
            o2.sensormodule_buf = sm2;
            o2.sensormodule_len = sml;
            o2.ois_fw_buf = fw64;
            o2.ois_fw_len = sizeof(fw64);
            /* Fits sm + ee_rd(16K) + ee_wr(128K), overflows at ois_fw(4K). */
            o2.explicit_sensor_bin_iova = UINT64_MAX - (aligned_sm + 16384ULL + 131072ULL + 1024ULL);
            CHK(xrisp_cdi_probe_ex(s2, &o2, &d2) == -EINVAL);
            CHK(d2.eeprom_read_wire_bytes == 0u && d2.eeprom_read_alloc_bytes == 0u);
            CHK(d2.eeprom_write_wire_bytes == 0u && d2.eeprom_write_alloc_bytes == 0u);
            CHK(d2.ois_fw_loaded == 0u && d2.ois_fw_wire_bytes == 0u && d2.sensor_bin_iova == 0u);
        }
        xrisp_cdi_destroy(s2);
        free(sm2);

        /* R2-06: Inverted existing BOB2 polarity (PU=0, PD=1) rejected (-EINVAL). */
        memset(&rpu, 0, sizeof(rpu));
        memset(&rpd, 0, sizeof(rpd));
        rpu.count = 1u; rpu.entries[0].seq_type = XRISP_SEQ_BOB2; rpu.entries[0].seq_value = 0u;
        rpd.count = 1u; rpd.entries[0].seq_type = XRISP_SEQ_BOB2; rpd.entries[0].seq_value = 1u;
        CHK(xrisp_power_seq_apply_cam3_bob2(3u, NULL, 0u, &rpu, &rpd) == -EINVAL);

        /* R3-03: Duplicate / stuck-ON BOB2 in PD, unbalanced 2x PU, non-1 PU value, bad sm_buf. */
        memset(&rpu, 0, sizeof(rpu));
        memset(&rpd, 0, sizeof(rpd));
        rpu.count = 1u;
        rpu.entries[0].seq_type = XRISP_SEQ_BOB2; rpu.entries[0].seq_value = 1u;
        rpd.count = 2u;
        rpd.entries[0].seq_type = XRISP_SEQ_BOB2; rpd.entries[0].seq_value = 0u;
        rpd.entries[1].seq_type = XRISP_SEQ_BOB2; rpd.entries[1].seq_value = 1u; /* stuck ON */
        CHK(xrisp_power_seq_apply_cam3_bob2(3u, NULL, 0u, &rpu, &rpd) == -EINVAL);
        rpu.count = 2u;
        rpu.entries[1].seq_type = XRISP_SEQ_BOB2; rpu.entries[1].seq_value = 1u; /* refcount leak */
        rpd.count = 1u;
        CHK(xrisp_power_seq_apply_cam3_bob2(3u, NULL, 0u, &rpu, &rpd) == -EINVAL);
        rpu.count = 1u;
        rpu.entries[0].seq_value = 2u; /* invalid non-boolean enable value */
        CHK(xrisp_power_seq_apply_cam3_bob2(3u, NULL, 0u, &rpu, &rpd) == -EINVAL);
        rpu.entries[0].seq_type = XRISP_SEQ_CAMIO; rpu.entries[0].seq_value = 1u;
        rpd.entries[0].seq_type = XRISP_SEQ_CAMIO; rpd.entries[0].seq_value = 0u;
        CHK(xrisp_power_seq_apply_cam3_bob2(3u, fw64, 0u, &rpu, &rpd) == -EINVAL);
        CHK(xrisp_power_seq_apply_cam3_bob2(3u, fw64, 16u, &rpu, &rpd) == -EINVAL);
        CHK(xrisp_power_seq_apply_cam3_bob2(3u, NULL, 64u, &rpu, &rpd) == -EINVAL);

        /* R3-01: slot[1] tail = 0x1e4 (24B short of FW 36B mem_map[0] memcpy to 0x1fc) & bad addr_type. */
        {
            size_t b_len = 0u;
            uint8_t *base = alloc_synth_step8_sm(3u, 0x20u, 0x300bu, 0x3242u, true, 8108u,
                                                 false, 0u, 0u, k_pu_cam3, 6u, k_pd_cam3, 6u, &b_len);
            CHK(base != NULL);
            if (base) {
                uint8_t *tbuf = (uint8_t *)malloc(b_len + 0x1fcu);
                xrisp_sensormodule_meta_t tm;
                CHK(tbuf != NULL);
                if (tbuf) {
                    memcpy(tbuf, base, b_len);
                    memset(tbuf + b_len, 0, 0x1fcu);
                    xrisp_put_le32(tbuf + b_len + XRISP_SENSORMOD_S1_MEM_MAP_CNT_OFF, 1u);
                    xrisp_put_le32(tbuf + b_len + XRISP_SENSORMOD_S1_EEPROM_SIZE_OFF, 8108u);
                    xrisp_put_le32(tbuf + 0x30u + XRISP_SMSLOT_EEPROM * 4u, (uint32_t)b_len);
                    /* 0x1e4 B tail when mem_map_count==1 -> -ERANGE; 0x1fc B tail -> 0. */
                    CHK(xrisp_sensormodule_validate_probe_buf(tbuf, b_len + 0x1e4u) == -ERANGE);
                    CHK(xrisp_sensormodule_parse_meta(tbuf, b_len + 0x1e4u, &tm) == -ERANGE);
                    CHK(xrisp_sensormodule_validate_probe_buf(tbuf, b_len + 0x1fcu) == 0);
                    CHK(xrisp_sensormodule_parse_meta(tbuf, b_len + 0x1fcu, &tm) == 0);
                    /* Explicit 8-bit addr_type (1) or 24-bit (3) rejected (-EBADMSG). */
                    xrisp_put_le32(tbuf + b_len + XRISP_SENSORMOD_S1_ADDR_TYPE_OFF, 1u);
                    CHK(xrisp_sensormodule_validate_probe_buf(tbuf, b_len + 0x1fcu) == -EBADMSG);
                    CHK(xrisp_sensormodule_parse_meta(tbuf, b_len + 0x1fcu, &tm) == -EBADMSG);
                    /* Invalid s1 freq_mode (2) rejected by parse_meta directly too. */
                    xrisp_put_le32(tbuf + b_len + XRISP_SENSORMOD_S1_ADDR_TYPE_OFF, 2u);
                    xrisp_put_le32(tbuf + b_len + XRISP_SENSORMOD_S1_FREQ_MODE_OFF, 2u);
                    CHK(xrisp_sensormodule_parse_meta(tbuf, b_len + 0x1fcu, &tm) == -EBADMSG);
                    free(tbuf);
                }
                free(base);
            }
        }

        /* R3-02: s10_wide_ois detection, s3 CCI freq/bus, non-NUL s3 name, and R3-06 --cis-only raw_ois_fw_required. */
        {
            size_t s_len = 0u;
            uint8_t *s2m = alloc_synth_step8_sm(2u, 0x66u, 0x16u, 0x0858u, true, 16372u,
                                                true, 0u, 1u, k_pu_cam3, 6u, k_pd_cam3, 6u, &s_len);
            xrisp_sensormodule_meta_t ms;
            CHK(s2m != NULL);
            if (s2m) {
                static const char k_s10[] = "xring_o1_sunny_ovx9100_s10_wide_ois";
                memcpy(s2m + 0x500u + XRISP_SENSORMOD_S3_NAME_OFF, k_s10, sizeof(k_s10));
                CHK(xrisp_sensormodule_parse_meta(s2m, s_len, &ms) == 0);
                CHK(ms.ois_is_sem1217s == 0u && ms.ois_expected_fw_bytes == XRISP_OIS_S10_FW_BYTES);
                /* Invalid s3 freq_mode=2 / bus_type=2 / non-NUL name rejected (-EBADMSG). */
                xrisp_put_le32(s2m + 0x500u + XRISP_SENSORMOD_S3_FREQ_MODE_OFF, 2u);
                CHK(xrisp_sensormodule_validate_probe_buf(s2m, s_len) == -EBADMSG);
                CHK(xrisp_sensormodule_parse_meta(s2m, s_len, &ms) == -EBADMSG);
                xrisp_put_le32(s2m + 0x500u + XRISP_SENSORMOD_S3_FREQ_MODE_OFF, 3u);
                xrisp_put_le32(s2m + 0x500u + XRISP_SENSORMOD_S3_BUS_TYPE_OFF, 2u);
                CHK(xrisp_sensormodule_validate_probe_buf(s2m, s_len) == -EBADMSG);
                CHK(xrisp_sensormodule_parse_meta(s2m, s_len, &ms) == -EBADMSG);
                xrisp_put_le32(s2m + 0x500u + XRISP_SENSORMOD_S3_BUS_TYPE_OFF, 0u);
                memset(s2m + 0x500u + XRISP_SENSORMOD_S3_NAME_OFF, 'A', XRISP_SENSORMOD_S3_NAME_LEN);
                CHK(xrisp_sensormodule_validate_probe_buf(s2m, s_len) == -EBADMSG);
                CHK(xrisp_sensormodule_parse_meta(s2m, s_len, &ms) == -EBADMSG);
                s2m[0x500u + XRISP_SENSORMOD_S3_NAME_OFF + 4u] = '\0';
                /* R3-06: --cis-only preserves raw_ois_fw_required==1 even if slot[1] overflows. */
                xrisp_put_le32(s2m + 0x100u + XRISP_SENSORMOD_S1_MEM_MAP_CNT_OFF, 1u);
                xrisp_put_le32(s2m + 0x100u + XRISP_SENSORMOD_S1_START_ADDR_OFF, 0xc000u);
                xrisp_put_le32(s2m + 0x100u + XRISP_SENSORMOD_S1_EEPROM_SIZE_OFF, 65536u);
                memset(&pm2, 0, sizeof(pm2));
                s2 = NULL;
                CHK(xrisp_cdi_open_custom(&g_probe99_mock_ops, &pm2, 500u, XRISP_PPM_WIRE_FIXED, &s2) == 0);
                if (s2) {
                    memset(&o2, 0, sizeof(o2));
                    o2.cam_id = 2u;
                    o2.cis_only = 1u;
                    o2.sensormodule_buf = s2m;
                    o2.sensormodule_len = s_len;
                    CHK(xrisp_cdi_probe_ex(s2, &o2, &d2) == 0);
                    CHK(d2.cis_only == 1u && d2.ois_fw_required == 0u && d2.raw_ois_fw_required == 1u);
                    xrisp_cdi_destroy(s2);
                }
                free(s2m);
            }
        }

        /* R3-04: xrisp_ppm_build_init_os4 enforces EEPROM/OIS wire bounds and 6-way IOVA disjointness. */
        {
            xrisp_os4_init_slot_t ic;
            memset(&ic, 0, sizeof(ic));
            ic.cam_id = 0u; ic.cam_module_en = 1u; ic.iqm_en = 1u;
            ic.sensor_bin_iova = 0x40000000ULL; ic.sensor_bin_size = 4096u;
            ic.default_tuning_iova = 0x40200000ULL; ic.default_tuning_size = 4096u;
            ic.eeprom_read_iova = 0x40010000ULL; ic.eeprom_read_size = 0x10000u; /* I3C overflow */
            ic.eeprom_write_iova = 0x40030000ULL; ic.eeprom_write_size = XRISP_EEPROM_WRITE_WIRE_BYTES;
            CHK(xrisp_ppm_build_init_os4(10ULL, &ic, &msg) == -EOVERFLOW);
            ic.eeprom_read_size = XRISP_EEPROM_READ_MAX_BYTES + 64u;
            CHK(xrisp_ppm_build_init_os4(10ULL, &ic, &msg) == -EFBIG);
            ic.eeprom_read_size = 8108u; /* unaligned */
            CHK(xrisp_ppm_build_init_os4(10ULL, &ic, &msg) == -EINVAL);
            ic.eeprom_read_size = 16384u;
            ic.eeprom_write_size = 4096u; /* < 0x1c440 */
            CHK(xrisp_ppm_build_init_os4(10ULL, &ic, &msg) == -EINVAL);
            ic.eeprom_write_size = XRISP_EEPROM_WRITE_ALLOC_BYTES + 64u;
            CHK(xrisp_ppm_build_init_os4(10ULL, &ic, &msg) == -EOVERFLOW);
            ic.eeprom_write_size = XRISP_EEPROM_WRITE_WIRE_BYTES;
            ic.eeprom_read_iova = 0x40000100ULL; /* overlaps sensor_bin */
            CHK(xrisp_ppm_build_init_os4(10ULL, &ic, &msg) == -EINVAL);
            ic.eeprom_read_iova = 0x40010000ULL;
            CHK(xrisp_ppm_build_init_os4(10ULL, &ic, &msg) == 0);
        }

        /* R3-05: >4MiB returns -EFBIG, bogus bus_type rejected even w/o EEPROM, explicit wr_alloc<128K rejected. */
        {
            xrisp_ppm_probe_cfg_t c5;
            xrisp_sensormodule_meta_t m5;
            uint64_t t5 = 0u;
            memset(&c5, 0, sizeof(c5));
            c5.cam_id = 0u;
            c5.sensor_bin_addr = 0x40000000ULL;
            c5.sensor_bin_size = XRISP_SENSORMOD_HDR_SIZE;
            CHK(xrisp_ppm_build_probe_ex(203u, &c5, 99u, 0u, &msg) == -EINVAL);
            c5.eeprom_read_addr = 0x40100000ULL;
            c5.eeprom_read_size = XRISP_EEPROM_READ_MAX_BYTES + 64u;
            c5.eeprom_write_addr = 0x41000000ULL;
            c5.eeprom_write_size = XRISP_EEPROM_WRITE_WIRE_BYTES;
            CHK(xrisp_ppm_build_probe_ex(203u, &c5, XRISP_BUS_TYPE_I2C, 0u, &msg) == -EFBIG);
            memset(&m5, 0, sizeof(m5));
            m5.has_eeprom = 1u;
            m5.eeprom_read_alloc_bytes = 8192u;
            m5.eeprom_write_alloc_bytes = 4096u; /* explicit undersized < 128 KiB */
            CHK(xrisp_sensormodule_probe_region_bytes(8192u, &m5, 0u, &t5) == -EINVAL);
        }
    }
}

int main(int argc, char **argv)
{
    const char *tmp_dir = (argc >= 2) ? argv[1] : ".";
    int fd_before, fd_after, fd_delta;
    unsigned checks, fails;

    ensure_dir(tmp_dir);
    fd_before = count_open_fds();
    test_ppm_all_26_opcodes();
    test_ppm_and_vdev_negative();
    test_bypass_info_mgr_slab();
    test_sensormodule_header();
    test_raw_and_dng_pipeline(tmp_dir);
    test_session_lifecycle_and_rollback();
    test_tsan_concurrency();
    test_strict_parsers();
    test_os4_probe_99b_edr_and_cleanroom_sm(tmp_dir);
    test_tsan_probe_ex_concurrency();
    test_os4_step8_sensor_power_and_safety();
    test_os4_eeprom_align64_i3c_and_ois_guards();
    fd_after = count_open_fds();
    fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -1;
    CHK(fd_before >= 0 && fd_delta == 0);

    checks = atomic_load(&g_checks);
    fails = atomic_load(&g_fails);
    if (fails != 0u) {
        fprintf(stderr, "CDI_UNIT_SUITE_FAIL checks=%u fails=%u fd_delta=%d\n",
                checks, fails, fd_delta);
        return 1;
    }
    printf("CDI_UNIT_SUITE_PASS checks=%u fd_delta=%d\n", checks, fd_delta);
    return 0;
}
