/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * openmipc_hril_bridge_main.c - Standalone GPL-2.0-only PIE daemon & CLI
 * bridging HarmonyOS HRil (24B DJSC SOCK_SEQPACKET) <-> openmipcd (OMIP MIPC).
 *
 * Strictly isolated mere-aggregation executable inside modem-gpl2/:
 *   - Zero .so/.a linkage into Apache-2.0/MIT components
 *   - Steady-state poll(-1) zero busy-wait event loop in serve mode
 *   - Fail-closed runtime isolation gate (--enable-flag / --force-enable)
 *   - Zero chmod/fchmod/fchmodat/abort/assert/TLS
 *
 * Exit codes: 0 = pass, 1 = runtime/protocol failure, 2 = CLI usage error.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "openmipc_hril_adapter.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_HRIL_CLIENTS 16u
#define MAX_XCAP_READ_BYTES 65536u

/* =========================================================================
 * JSON Printing Helpers
 * ========================================================================= */

static void print_json_str(const char *s)
{
    const unsigned char *p = (const unsigned char *)(s ? s : "");
    putchar('"');
    for (; *p != '\0'; p++) {
        switch (*p) {
        case '"':  fputs("\\\"", stdout); break;
        case '\\': fputs("\\\\", stdout); break;
        case '\b': fputs("\\b", stdout);  break;
        case '\f': fputs("\\f", stdout);  break;
        case '\n': fputs("\\n", stdout);  break;
        case '\r': fputs("\\r", stdout);  break;
        case '\t': fputs("\\t", stdout);  break;
        default:
            if (*p < 0x20u || *p == 0x7Fu) {
                printf("\\u%04x", (unsigned int)*p);
            } else {
                putchar((int)*p);
            }
            break;
        }
    }
    putchar('"');
}

static void print_err_out(const char *cmd, int rc, bool json)
{
    int err = (rc < 0) ? -rc : rc;
    if (json) {
        fputs("{\"command\":", stdout);
        print_json_str(cmd);
        printf(",\"ok\":false,\"error\":%d,\"detail\":", rc);
        print_json_str(strerror(err));
        puts("}");
    } else {
        fprintf(stderr, "openmipc-hril-bridge %s failed: %d (%s)\n",
                cmd, rc, strerror(err));
    }
}

/* Hardened nofollow regular file reader for optional XCAP XML input */
static int read_file_safe(const char *path, size_t max_bytes, char **out_buf, size_t *out_len)
{
    int dirfd = -1;
    char base[256];
    int fd;
    struct stat st;
    int rc;

    if (!path || !out_buf || !out_len || max_bytes == 0u) {
        return -EINVAL;
    }
    *out_buf = NULL;
    *out_len = 0u;
    rc = modem_open_parent_dir_nofollow(path, &dirfd, base, sizeof(base));
    if (rc != 0) {
        return rc;
    }
    fd = openat(dirfd, base, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    rc = (fd < 0) ? -errno : 0;
    close(dirfd);
    if (fd < 0) {
        return rc;
    }
    if (fstat(fd, &st) != 0) {
        rc = -errno;
        close(fd);
        return rc;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return S_ISDIR(st.st_mode) ? -EISDIR : -EINVAL;
    }
    char *buf = (char *)malloc(max_bytes + 1u);
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }
    size_t total = 0u;
    for (;;) {
        size_t want = (max_bytes + 1u) - total;
        if (want == 0u) {
            break;
        }
        ssize_t n = read(fd, buf + total, want);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            rc = -errno;
            free(buf);
            close(fd);
            return rc;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
        if (total > max_bytes) {
            free(buf);
            close(fd);
            return -EFBIG;
        }
    }
    close(fd);
    buf[total] = '\0';
    *out_buf = buf;
    *out_len = total;
    return 0;
}

/* =========================================================================
 * Subcommand: selftest (10-check offline contract & Fail-Closed suite)
 * ========================================================================= */

static int cmd_selftest(int argc, char **argv)
{
    bool json = false;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            json = true;
        } else {
            return 2;
        }
    }

    int checks = 0;
    int fails = 0;

    /* Check 1: Binary ABI struct sizes & critical offsets */
    if (sizeof(openmipc_hril_sc_hdr24_t) == 24u &&
        sizeof(openmipc_hril_abi_card_state_t) == 24u &&
        sizeof(openmipc_hril_abi_rssi_t) == 64u &&
        sizeof(openmipc_hril_abi_reg_status_t) == 40u &&
        sizeof(openmipc_hril_abi_data_call_t) == 96u &&
        sizeof(openmipc_hril_abi_sms_resp_t) == 24u &&
        sizeof(openmipc_hril_abi_call_info_t) == 72u &&
        sizeof(openmipc_hril_abi_ims_call_info_t) == 120u &&
        sizeof(openmipc_hril_abi_ims_srv_list_t) == 232u &&
        sizeof(openmipc_hril_abi_ops_t) == 64u) {
        checks++;
    } else {
        fails++;
    }

    /* Check 2: Radio Power MIPC round-trip + invalid state Fail-Closed */
    {
        uint8_t buf[128];
        size_t n = 0u;
        int32_t rstate = -1;
        mipc_builder_t b;
        bool ok = (openmipc_hril_encode_radio_power_req(0u, 7u, true, buf, sizeof(buf), &n) == 0);
        ok = ok && (openmipc_hril_decode_radio_power_rsp(buf, n, &rstate, NULL) == 0 && rstate == 1);
        /* Invalid radio_state == 9 must be rejected */
        ok = ok && (mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_SYS_GET_RADIO_POWER_REQ, 8u) == 0);
        ok = ok && (mipc_builder_add_u8(&b, HRIL_MIPC_T_RADIO_STATE, 9u) == 0);
        ok = ok && (mipc_builder_finish(&b, &n) == 0);
        ok = ok && (openmipc_hril_decode_radio_power_rsp(buf, n, &rstate, NULL) == -EBADMSG);
        if (ok) checks++; else fails++;
    }

    /* Check 3: SIM state + redaction + reject Android simState=5 */
    {
        uint8_t buf[256];
        size_t n = 0u;
        mipc_builder_t b;
        openmipc_hril_sim_info_t sim;
        memset(&sim, 0, sizeof(sim));
        bool ok = (mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_SIM_GET_STATUS_REQ, 9u) == 0);
        ok = ok && (mipc_builder_add_u32(&b, HRIL_MIPC_T_SIM_STATE, (uint32_t)OPENMIPC_HRIL_SIM_READY) == 0);
        ok = ok && (mipc_builder_add_u8(&b, HRIL_MIPC_T_SIM_TYPE, OPENMIPC_HRIL_SIM_TYPE_USIM) == 0);
        ok = ok && (mipc_builder_add_cstr(&b, HRIL_MIPC_T_SIM_ICCID, "8986-TEST-CARD-99") == 0);
        ok = ok && (mipc_builder_finish(&b, &n) == 0);
        ok = ok && (openmipc_hril_decode_sim_rsp(buf, n, &sim, NULL) == 0);
        ok = ok && (sim.sim_state == OPENMIPC_HRIL_SIM_READY);
        ok = ok && (strcmp(sim.iccid_redacted, "8986****99") == 0);
        /* Android state 5 must be rejected */
        ok = ok && (mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_SIM_GET_STATUS_REQ, 10u) == 0);
        ok = ok && (mipc_builder_add_u32(&b, HRIL_MIPC_T_SIM_STATE, 5u) == 0);
        ok = ok && (mipc_builder_finish(&b, &n) == 0);
        ok = ok && (openmipc_hril_decode_sim_rsp(buf, n, &sim, NULL) == -EBADMSG);
        modem_secure_zero(&sim, sizeof(sim));
        if (ok) checks++; else fails++;
    }

    /* Check 4: Signal Strength LTE + NR 5G 64B ABI projection + range guard */
    {
        uint8_t buf[256];
        size_t n = 0u;
        mipc_builder_t b;
        openmipc_hril_signal_t sig;
        openmipc_hril_abi_rssi_t abi;
        bool ok = (mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_NW_GET_SIGNAL_REQ, 11u) == 0);
        ok = ok && (mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_LTE_RSRP, (uint32_t)(int32_t)-92) == 0);
        ok = ok && (mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_LTE_RSRQ, (uint32_t)(int32_t)-8) == 0);
        ok = ok && (mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_NR_RSRP, (uint32_t)(int32_t)-85) == 0);
        ok = ok && (mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_NR_RSRQ, (uint32_t)(int32_t)-7) == 0);
        ok = ok && (mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_NR_SINR, (uint32_t)(int32_t)22) == 0);
        ok = ok && (mipc_builder_finish(&b, &n) == 0);
        ok = ok && (openmipc_hril_decode_signal_rsp(buf, n, &sig, NULL) == 0);
        openmipc_hril_fill_abi_rssi(&sig, &abi);
        ok = ok && (abi.lte.rsrq == -8 && abi.lte.rsrp == -92 &&
                    abi.nr.rsrp == -85 && abi.nr.rsrq == -7 && abi.nr.sinr == 22);
        if (ok) checks++; else fails++;
    }

    /* Check 5: CS vs PS RegState (CsRadioTech/PsRadioTech) 5G NR 40B ABI */
    {
        openmipc_hril_reg_state_t reg;
        openmipc_hril_abi_reg_status_t cs_abi, ps_abi;
        memset(&reg, 0, sizeof(reg));
        reg.cs_reg_status = OPENMIPC_HRIL_REG_HOME;
        reg.cs_radio_tech = OPENMIPC_HRIL_TECH_LTE;
        reg.ps_reg_status = OPENMIPC_HRIL_REG_HOME;
        reg.ps_radio_tech = OPENMIPC_HRIL_TECH_NR;
        reg.lac_tac = 0x1234u;
        reg.cell_id = 0x00010203u;
        reg.is_nr_available = 1;
        openmipc_hril_fill_abi_reg_status(OPENMIPC_HRIL_REG_TYPE_CS, &reg, &cs_abi);
        openmipc_hril_fill_abi_reg_status(OPENMIPC_HRIL_REG_TYPE_PS, &reg, &ps_abi);
        if (cs_abi.regType == 1 && cs_abi.radioTechnology == OPENMIPC_HRIL_TECH_LTE &&
            ps_abi.regType == 2 && ps_abi.radioTechnology == OPENMIPC_HRIL_TECH_NR &&
            ps_abi.isNrAvailable == 1) {
            checks++;
        } else {
            fails++;
        }
    }

    /* Check 6: DataCall PDP setup codec & bad APN/proto rejection */
    {
        openmipc_hril_pdp_req_t req;
        uint8_t buf[256];
        size_t n = 0u;
        memset(&req, 0, sizeof(req));
        req.cid = 1;
        (void)modem_copy_str(req.apn, sizeof(req.apn), "cmnet");
        (void)modem_copy_str(req.protocol, sizeof(req.protocol), "IPV4V6");
        bool ok = (openmipc_hril_encode_pdp_setup_req(0u, 12u, &req, buf, sizeof(buf), &n) == 0);
        (void)modem_copy_str(req.protocol, sizeof(req.protocol), "BADPROTO");
        ok = ok && (openmipc_hril_encode_pdp_setup_req(0u, 13u, &req, buf, sizeof(buf), &n) == -EINVAL);
        if (ok) checks++; else fails++;
    }

    /* Check 7: SMS PDU validation & odd-length rejection (<=30 hex chars) */
    {
        openmipc_hril_sms_req_t sreq;
        uint8_t buf[256];
        size_t n = 0u;
        memset(&sreq, 0, sizeof(sreq));
        (void)modem_copy_str(sreq.pdu, sizeof(sreq.pdu), "00110004910123000004C8329BFD06");
        sreq.tech = 0;
        bool ok = (openmipc_hril_encode_sms_send_req(0u, 14u, &sreq, buf, sizeof(buf), &n) == 0);
        (void)modem_copy_str(sreq.pdu, sizeof(sreq.pdu), "001");
        ok = ok && (openmipc_hril_encode_sms_send_req(0u, 15u, &sreq, buf, sizeof(buf), &n) == -EINVAL);
        if (ok) checks++; else fails++;
    }

    /* Check 8: VoLTE/IMS 120B HRilImsCallInfo projection (callDomain=2, imsDomain=1, empty fallback) */
    {
        openmipc_hril_call_item_t call;
        openmipc_hril_abi_ims_call_info_t ims;
        char nb[64], nm[64], ex[64];
        memset(&call, 0, sizeof(call));
        call.index = 1;
        call.state = OPENMIPC_HRIL_CALL_ACTIVE;
        call.voice_domain = 1;
        call.mode = 0;
        bool ok = (openmipc_hril_fill_abi_ims_call_info(&call, nb, nm, ex, &ims) == 0);
        ok = ok && (ims.callDomain == OPENMIPC_HRIL_IMS_CALL_DOMAIN_PS);
        ok = ok && (ims.imsDomain == OPENMIPC_HRIL_IMS_DOMAIN_VOLTE);
        ok = ok && (strcmp(ims.number, "unknown") == 0 && ims.numberPresentation == 1);
        ok = ok && (ims.isVoice == 1u && ims.toa == 129);
        if (ok) checks++; else fails++;
    }

    /* Check 9: XCAP simservs + VoWiFi REGISTERED -> IWLAN + HRilImsSrvStatusList 232B */
    {
        openmipc_hril_ctx_t ctx;
        openmipc_hril_config_t cfg;
        openmipc_hril_config_default(&cfg);
        cfg.force_enable = true;
        bool ok = (openmipc_hril_ctx_init(&ctx, &cfg) == 0);
        const char *xml =
            "<simservs xmlns=\"http://uri.etsi.org/ngn/params/xml/simservs/xcap\">"
            "<communication-waiting active=\"true\"/>"
            "</simservs>";
        ok = ok && (openmipc_hril_apply_xcap_xml(&ctx, 0u, xml, strlen(xml)) == 0);
        wfc_snapshot_t snap;
        memset(&snap, 0, sizeof(snap));
        snap.state = WFC_STATE_REGISTERED;
        snap.cell_rat = WFC_RAT_IWLAN;
        snap.natt_detected = true;
        (void)modem_copy_str(snap.epdg_fqdn, sizeof(snap.epdg_fqdn),
                             "epdg.epc.mnc000.mcc460.pub.3gppnetwork.org");
        ok = ok && (openmipc_hril_update_wfc_snapshot(&ctx, 0u, &snap) == 0);
        openmipc_hril_xcap_wfc_t xw;
        ok = ok && (openmipc_hril_query_xcap_wfc_status(&ctx, 0u, false, &xw) == 0);
        openmipc_hril_abi_ims_srv_list_t slist;
        openmipc_hril_fill_abi_ims_srv_list(&xw, &slist);
        ok = ok && (xw.ims_reg_tech == OPENMIPC_HRIL_IMS_TECH_IWLAN &&
                    (xw.xcap_flags & OPENMIPC_HRIL_XCAP_FLAG_CW) != 0u &&
                    slist.validServiceNum == 4 &&
                    slist.items[0].network == 18 &&
                    slist.items[0].currSrvStatus == OPENMIPC_HRIL_IMS_SRV_FULL);
        openmipc_hril_ctx_destroy(&ctx);
        if (ok) checks++; else fails++;
    }

    /* Check 10: Fail-Closed isolation gate + malformed frame rejection */
    {
        uint8_t bad[16] = {0};
        int32_t rs = 0;
        bool ok = !openmipc_hril_flag_enabled("/nonexistent/modem_gpl2_enable_missing");
        ok = ok && (openmipc_hril_decode_radio_power_rsp(bad, sizeof(bad), &rs, NULL) == -EBADMSG);
        if (ok) checks++; else fails++;
    }

    bool passed = (fails == 0 && checks == 10);
    if (json) {
        printf("{\"command\":\"selftest\",\"ok\":%s,\"passed\":%s,\"checks\":%d,\"version\":",
               passed ? "true" : "false", passed ? "true" : "false", checks);
        print_json_str(OPENMIPC_HRIL_VERSION);
        puts("}");
    } else {
        printf("OPENMIPC_HRIL_SELFTEST_%s checks=%d fails=%d version=%s\n",
               passed ? "PASS" : "FAIL", checks, fails, OPENMIPC_HRIL_VERSION);
    }
    return passed ? 0 : 1;
}

/* =========================================================================
 * Subcommand: serve (Standalone poll(-1) Bridge Daemon)
 * ========================================================================= */

typedef struct {
    int   fd;
    uid_t uid;
    pid_t pid;
} hril_client_t;

typedef struct {
    hril_client_t clients[MAX_HRIL_CLIENTS];
    uint64_t      evts_broadcast;
    uint64_t      evts_dropped;
} bridge_srv_state_t;

static void on_bridge_unsol_evt(const openmipc_hril_unsol_evt_t *evt, void *user_ctx)
{
    bridge_srv_state_t *bs = (bridge_srv_state_t *)user_ctx;
    if (!bs || !evt || evt->evt_opcode == 0u) {
        return;
    }
    openmipc_hril_sc_hdr24_t h;
    memset(&h, 0, sizeof(h));
    h.magic = OPENMIPC_HRIL_SC_MAGIC;
    h.version = OPENMIPC_HRIL_SC_VERSION;
    h.subsys = OPENMIPC_HRIL_SC_SUBSYS_RIL;
    h.fd_count = 0u;
    h.opcode = evt->evt_opcode;
    h.flags = OPENMIPC_HRIL_SC_FLAG_EVT;
    h.seq_id = 0u;
    h.status = 0;
    h.payload_len = evt->payload_len;

    for (size_t i = 0u; i < MAX_HRIL_CLIENTS; i++) {
        int cfd = bs->clients[i].fd;
        if (cfd >= 0) {
            int src = openmipc_hril_send_sc_frame(cfd, &h,
                                                  evt->payload_len ? evt->payload : NULL);
            if (src == 0) {
                bs->evts_broadcast++;
            } else if (src == -EAGAIN) {
                bs->evts_dropped++;
            } else if (src == -EPIPE || src == -ECONNRESET || src == -EBADF) {
                close(cfd);
                bs->clients[i].fd = -1;
                bs->evts_dropped++;
            } else {
                bs->evts_dropped++;
            }
        }
    }
}

static void write_bridge_stats(const char *path, openmipc_hril_ctx_t *ctx,
                               size_t client_cnt, uint64_t poll_wakeups,
                               uint64_t evts_broadcast, uint64_t evts_dropped)
{
    char buf[1024];
    openmipc_hril_stats_t st;
    int n;

    if (!path || path[0] == '\0') {
        return;
    }
    openmipc_hril_get_stats(ctx, &st);
    n = snprintf(
        buf, sizeof(buf),
        "daemon=openmipc-hril-bridge\n"
        "runtime_enabled=%d\n"
        "connected=%d\n"
        "clients=%zu\n"
        "poll_wakeups=%llu\n"
        "rpc_total=%llu\n"
        "rpc_errors=%llu\n"
        "mipc_tx=%llu\n"
        "mipc_rx=%llu\n"
        "mipc_ind=%llu\n"
        "mipc_bad_frames=%llu\n"
        "link_drops=%llu\n"
        "reconnects=%llu\n"
        "gate_rejects=%llu\n"
        "evts_broadcast=%llu\n"
        "evts_dropped=%llu\n",
        openmipc_hril_is_runtime_enabled(ctx) ? 1 : 0,
        openmipc_hril_is_connected(ctx) ? 1 : 0,
        client_cnt,
        (unsigned long long)poll_wakeups,
        (unsigned long long)st.rpc_total,
        (unsigned long long)st.rpc_errors,
        (unsigned long long)st.mipc_tx,
        (unsigned long long)st.mipc_rx,
        (unsigned long long)st.mipc_ind,
        (unsigned long long)st.mipc_bad_frames,
        (unsigned long long)st.link_drops,
        (unsigned long long)st.reconnects,
        (unsigned long long)st.gate_rejects,
        (unsigned long long)evts_broadcast,
        (unsigned long long)evts_dropped);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        (void)modem_write_file_atomic(path, buf, (size_t)n);
    }
}

static int cmd_serve(int argc, char **argv)
{
    openmipc_hril_config_t cfg;
    openmipc_hril_config_default(&cfg);
    const char *hril_sock = OPENMIPC_HRIL_DEFAULT_SOCK_PATH;
    const char *lock_file = NULL;
    const char *stats_file = NULL;
    const char *xcap_xml_path = NULL;
    int64_t allow_uid = -1;
    int reconnect_ms = 200;
    bool verbose = false;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--mipc-sock") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (v[0] == '\0' || modem_copy_str(cfg.mipc_sock_path, sizeof(cfg.mipc_sock_path), v) != 0) {
                return 2;
            }
        } else if (strcmp(argv[i], "--hril-sock") == 0 && i + 1 < argc) {
            hril_sock = argv[++i];
            if (hril_sock[0] == '\0') return 2;
        } else if (strcmp(argv[i], "--enable-flag") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (v[0] == '\0' || modem_copy_str(cfg.enable_flag_path, sizeof(cfg.enable_flag_path), v) != 0) {
                return 2;
            }
        } else if (strcmp(argv[i], "--force-enable") == 0) {
            cfg.force_enable = true;
        } else if (strcmp(argv[i], "--lock-file") == 0 && i + 1 < argc) {
            lock_file = argv[++i];
            if (lock_file[0] == '\0') return 2;
        } else if (strcmp(argv[i], "--stats-file") == 0 && i + 1 < argc) {
            stats_file = argv[++i];
            if (stats_file[0] == '\0') return 2;
        } else if (strcmp(argv[i], "--xcap-xml") == 0 && i + 1 < argc) {
            xcap_xml_path = argv[++i];
            if (xcap_xml_path[0] == '\0') return 2;
        } else if (strcmp(argv[i], "--allow-uid") == 0 && i + 1 < argc) {
            if (modem_parse_i64_range(argv[++i], 0, (int64_t)UINT32_MAX, &allow_uid) != 0) {
                return 2;
            }
        } else if (strcmp(argv[i], "--mipc-peer-uid") == 0 && i + 1 < argc) {
            int64_t mpuid = -1;
            if (modem_parse_i64_range(argv[++i], 0, (int64_t)UINT32_MAX, &mpuid) != 0) {
                return 2;
            }
            cfg.expected_peer_uid = mpuid;
        } else if (strcmp(argv[i], "--reconnect-ms") == 0 && i + 1 < argc) {
            int64_t rv = 0;
            if (modem_parse_i64_range(argv[++i], 0, 60000, &rv) != 0) {
                return 2;
            }
            reconnect_ms = (int)rv;
        } else if (strcmp(argv[i], "--tx-timeout-ms") == 0 && i + 1 < argc) {
            uint64_t tv = 0u;
            if (modem_parse_u64_range(argv[++i], 50u, 120000u, &tv) != 0) {
                return 2;
            }
            cfg.rpc_timeout_ms = (uint32_t)tv;
        } else if (strcmp(argv[i], "--verbose") == 0) {
            verbose = true;
        } else {
            return 2;
        }
    }

    (void)umask(0022);

    int lock_fd = -1;
    if (lock_file) {
        lock_fd = modem_acquire_lockfile(lock_file);
        if (lock_fd < 0) {
            fprintf(stderr, "openmipc-hril-bridge: lockfile failed (%d)\n", lock_fd);
            return 1;
        }
    }

    int sig_pipe[2] = {-1, -1};
    if (modem_signal_pipe_init(sig_pipe) != 0) {
        modem_release_lockfile(lock_fd, lock_file);
        return 1;
    }

    int srv_fd = modem_ipc_listen(hril_sock, 16);
    if (srv_fd < 0) {
        fprintf(stderr, "openmipc-hril-bridge: listen failed (%d)\n", srv_fd);
        modem_signal_pipe_close(sig_pipe);
        modem_release_lockfile(lock_fd, lock_file);
        return 1;
    }

    openmipc_hril_ctx_t ctx;
    if (openmipc_hril_ctx_init(&ctx, &cfg) != 0) {
        close(srv_fd);
        modem_ipc_unlink_sock(hril_sock);
        modem_signal_pipe_close(sig_pipe);
        modem_release_lockfile(lock_fd, lock_file);
        return 1;
    }

    if (xcap_xml_path) {
        char *xbuf = NULL;
        size_t xlen = 0u;
        int xrc = read_file_safe(xcap_xml_path, MAX_XCAP_READ_BYTES, &xbuf, &xlen);
        if (xrc == 0) {
            xrc = openmipc_hril_apply_xcap_xml(&ctx, 0u, xbuf, xlen);
            free(xbuf);
        }
        if (xrc != 0) {
            fprintf(stderr, "openmipc-hril-bridge: failed to load --xcap-xml (%d)\n", xrc);
            openmipc_hril_ctx_destroy(&ctx);
            close(srv_fd);
            modem_ipc_unlink_sock(hril_sock);
            modem_signal_pipe_close(sig_pipe);
            modem_release_lockfile(lock_fd, lock_file);
            return 1;
        }
    }

    bridge_srv_state_t bs;
    memset(&bs, 0, sizeof(bs));
    for (size_t i = 0u; i < MAX_HRIL_CLIENTS; i++) {
        bs.clients[i].fd = -1;
    }
    openmipc_hril_set_evt_callback(&ctx, on_bridge_unsol_evt, &bs);

    uint8_t *req_buf = (uint8_t *)calloc(1u, OPENMIPC_HRIL_SC_MAX_INLINE);
    uint8_t *rsp_buf = (uint8_t *)calloc(1u, OPENMIPC_HRIL_SC_MAX_INLINE);
    if (!req_buf || !rsp_buf) {
        free(req_buf);
        free(rsp_buf);
        openmipc_hril_ctx_destroy(&ctx);
        close(srv_fd);
        modem_ipc_unlink_sock(hril_sock);
        modem_signal_pipe_close(sig_pipe);
        modem_release_lockfile(lock_fd, lock_file);
        return 1;
    }

    uint64_t next_reconn_ms = 0u;
    uint64_t poll_wakeups = 0u;
    if (openmipc_hril_is_runtime_enabled(&ctx)) {
        if (openmipc_hril_connect(&ctx) != 0 && reconnect_ms > 0) {
            next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
        } else if (verbose) {
            fprintf(stderr, "openmipc-hril-bridge: connected to %s\n", cfg.mipc_sock_path);
        }
    }
    write_bridge_stats(stats_file, &ctx, 0u, poll_wakeups, bs.evts_broadcast, bs.evts_dropped);

    bool running = true;
    while (running) {
        struct pollfd pfds[2u + 1u + MAX_HRIL_CLIENTS];
        int cli_map[MAX_HRIL_CLIENTS];
        nfds_t nfds = 0u;
        size_t active_cli = 0u;
        int mipc_idx = -1;

        bool rt_enabled = openmipc_hril_is_runtime_enabled(&ctx);
        if (!rt_enabled && openmipc_hril_is_connected(&ctx)) {
            openmipc_hril_disconnect(&ctx);
            write_bridge_stats(stats_file, &ctx, 0u, poll_wakeups,
                               bs.evts_broadcast, bs.evts_dropped);
        }

        pfds[nfds].fd = sig_pipe[0];
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        pfds[nfds].fd = srv_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        int mfd = openmipc_hril_get_mipc_fd(&ctx);
        if (mfd >= 0) {
            mipc_idx = (int)nfds;
            pfds[nfds].fd = mfd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }

        nfds_t cli_base = nfds;
        for (size_t i = 0u; i < MAX_HRIL_CLIENTS; i++) {
            if (bs.clients[i].fd >= 0) {
                cli_map[active_cli] = (int)i;
                pfds[nfds].fd = bs.clients[i].fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
                active_cli++;
            }
        }

        /* Steady state: poll(-1) when connected or waiting for enable flag */
        int timeout = -1;
        if (mfd < 0 && reconnect_ms > 0 && rt_enabled) {
            uint64_t now = modem_now_monotonic_ms();
            if (now >= next_reconn_ms) {
                timeout = 1;
            } else {
                uint64_t rem = next_reconn_ms - now;
                timeout = (rem > (uint64_t)INT32_MAX) ? INT32_MAX : (int)rem;
            }
        }

        int pr = poll(pfds, nfds, timeout);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        poll_wakeups++;

        /* 1. Self-pipe signal events */
        if ((pfds[0].revents & POLLIN) != 0) {
            uint8_t sbuf[32];
            ssize_t sr = read(sig_pipe[0], sbuf, sizeof(sbuf));
            for (ssize_t k = 0; k < sr; k++) {
                if (sbuf[k] == MODEM_SIG_STOP) {
                    running = false;
                } else if (sbuf[k] == MODEM_SIG_USR1) {
                    write_bridge_stats(stats_file, &ctx, active_cli, poll_wakeups,
                                       bs.evts_broadcast, bs.evts_dropped);
                }
            }
            if (!running) {
                break;
            }
        }

        /* 2. Throttled reconnect to openmipcd when enabled & disconnected */
        rt_enabled = openmipc_hril_is_runtime_enabled(&ctx);
        if (!rt_enabled && openmipc_hril_is_connected(&ctx)) {
            openmipc_hril_disconnect(&ctx);
            write_bridge_stats(stats_file, &ctx, active_cli, poll_wakeups,
                               bs.evts_broadcast, bs.evts_dropped);
        } else if (rt_enabled && !openmipc_hril_is_connected(&ctx) && reconnect_ms > 0) {
            uint64_t now = modem_now_monotonic_ms();
            if (now >= next_reconn_ms) {
                if (openmipc_hril_connect(&ctx) == 0) {
                    write_bridge_stats(stats_file, &ctx, active_cli, poll_wakeups,
                                       bs.evts_broadcast, bs.evts_dropped);
                } else {
                    next_reconn_ms = now + (uint64_t)reconnect_ms;
                }
            }
        }

        /* 3. Accept northbound HRil IPC clients with SO_PEERCRED check (drain burst) */
        if ((pfds[1].revents & POLLIN) != 0) {
            for (size_t ab = 0u; ab < MAX_HRIL_CLIENTS; ab++) {
                uid_t cuid = 0u;
                pid_t cpid = 0;
                int cfd = modem_ipc_accept_checked(srv_fd, allow_uid, &cuid, &cpid);
                if (cfd < 0) {
                    break;
                }
                bool placed = false;
                for (size_t i = 0u; i < MAX_HRIL_CLIENTS; i++) {
                    if (bs.clients[i].fd < 0) {
                        bs.clients[i].fd = cfd;
                        bs.clients[i].uid = cuid;
                        bs.clients[i].pid = cpid;
                        placed = true;
                        break;
                    }
                }
                if (!placed) {
                    close(cfd);
                }
            }
        }

        /* 4. Incoming unsolicited events / link drop from openmipcd */
        if (mipc_idx >= 0 && (pfds[mipc_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            if (openmipc_hril_drain_mipc_events(&ctx) < 0 && !openmipc_hril_is_connected(&ctx)) {
                if (reconnect_ms > 0 && openmipc_hril_is_runtime_enabled(&ctx)) {
                    next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
                }
                write_bridge_stats(stats_file, &ctx, active_cli, poll_wakeups,
                                   bs.evts_broadcast, bs.evts_dropped);
            }
        }

        /* 5. Incoming northbound 24B DJSC HRil requests */
        for (size_t c = 0u; c < active_cli; c++) {
            short rev = pfds[cli_base + c].revents;
            int slot_i = cli_map[c];
            int cfd = bs.clients[slot_i].fd;
            if (cfd < 0 || (rev & (POLLIN | POLLHUP | POLLERR)) == 0) {
                continue;
            }
            openmipc_hril_sc_hdr24_t req_h;
            ssize_t r = openmipc_hril_recv_sc_frame(cfd, &req_h, req_buf,
                                                    OPENMIPC_HRIL_SC_MAX_INLINE);
            if (r == 0 || (r < 0 && r != -EAGAIN && r != -EBADMSG && r != -EMSGSIZE)) {
                close(cfd);
                bs.clients[slot_i].fd = -1;
                continue;
            }
            if (r == -EAGAIN) {
                if ((rev & (POLLHUP | POLLERR)) != 0) {
                    close(cfd);
                    bs.clients[slot_i].fd = -1;
                }
                continue;
            }
            openmipc_hril_sc_hdr24_t rsp_h;
            if (r < 0) {
                memset(&rsp_h, 0, sizeof(rsp_h));
                rsp_h.magic = OPENMIPC_HRIL_SC_MAGIC;
                rsp_h.version = OPENMIPC_HRIL_SC_VERSION;
                rsp_h.subsys = OPENMIPC_HRIL_SC_SUBSYS_RIL;
                rsp_h.flags = OPENMIPC_HRIL_SC_FLAG_RESP;
                rsp_h.status = (int32_t)r;
                int wrc = openmipc_hril_send_sc_frame(cfd, &rsp_h, NULL);
                if (wrc == -EPIPE || wrc == -ECONNRESET || wrc == -EBADF) {
                    close(cfd);
                    bs.clients[slot_i].fd = -1;
                }
                continue;
            }
            /* Lazy reconnect attempt if newly enabled by runtime flag */
            if (!openmipc_hril_is_connected(&ctx) && openmipc_hril_is_runtime_enabled(&ctx)) {
                if (openmipc_hril_connect(&ctx) != 0 && reconnect_ms > 0) {
                    next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
                }
            }
            (void)openmipc_hril_dispatch_sc_frame(&ctx, &req_h, req_buf,
                                                  &rsp_h, rsp_buf, OPENMIPC_HRIL_SC_MAX_INLINE);
            modem_secure_zero(req_buf, req_h.payload_len);
            /* Re-read fd in case unsolicited broadcast closed a dead peer during dispatch */
            cfd = bs.clients[slot_i].fd;
            if (cfd >= 0) {
                int wrc = openmipc_hril_send_sc_frame(cfd, &rsp_h,
                                                      rsp_h.payload_len ? rsp_buf : NULL);
                if (wrc == -EPIPE || wrc == -ECONNRESET || wrc == -EBADF) {
                    close(cfd);
                    bs.clients[slot_i].fd = -1;
                }
            }
            modem_secure_zero(rsp_buf, rsp_h.payload_len);
            if (!openmipc_hril_is_connected(&ctx) && reconnect_ms > 0 &&
                openmipc_hril_is_runtime_enabled(&ctx)) {
                next_reconn_ms = modem_now_monotonic_ms() + (uint64_t)reconnect_ms;
            }
        }
    }

    write_bridge_stats(stats_file, &ctx, 0u, poll_wakeups, bs.evts_broadcast, bs.evts_dropped);
    for (size_t i = 0u; i < MAX_HRIL_CLIENTS; i++) {
        if (bs.clients[i].fd >= 0) {
            close(bs.clients[i].fd);
            bs.clients[i].fd = -1;
        }
    }
    modem_secure_zero(req_buf, OPENMIPC_HRIL_SC_MAX_INLINE);
    modem_secure_zero(rsp_buf, OPENMIPC_HRIL_SC_MAX_INLINE);
    free(req_buf);
    free(rsp_buf);
    openmipc_hril_ctx_destroy(&ctx);
    close(srv_fd);
    modem_ipc_unlink_sock(hril_sock);
    modem_signal_pipe_close(sig_pipe);
    modem_release_lockfile(lock_fd, lock_file);
    return 0;
}

/* =========================================================================
 * One-Shot CLI RPC Subcommands
 * ========================================================================= */

typedef struct {
    openmipc_hril_config_t cfg;
    uint8_t                slot_id;
    bool                   json;
    bool                   is_ims;
    bool                   pwr_on;
    bool                   pwr_get;
    int32_t                cid;
    int32_t                call_index;
    const char            *apn;
    const char            *proto;
    const char            *pdu;
    const char            *smsc;
    const char            *number;
    const char            *xml_file;
    const char            *wfc_state_str;
} cli_opts_t;

static int parse_common_opts(int argc, char **argv, cli_opts_t *o)
{
    openmipc_hril_config_default(&o->cfg);
    o->slot_id = 0u;
    o->json = false;
    o->is_ims = false;
    o->pwr_on = false;
    o->pwr_get = true;
    o->cid = 1;
    o->call_index = 1;
    o->apn = NULL;
    o->proto = "IPV4V6";
    o->pdu = NULL;
    o->smsc = "";
    o->number = NULL;
    o->xml_file = NULL;
    o->wfc_state_str = NULL;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            o->json = true;
        } else if (strcmp(argv[i], "--force-enable") == 0) {
            o->cfg.force_enable = true;
        } else if (strcmp(argv[i], "--ims") == 0) {
            o->is_ims = true;
        } else if (strcmp(argv[i], "--on") == 0) {
            o->pwr_on = true;
            o->pwr_get = false;
        } else if (strcmp(argv[i], "--off") == 0) {
            o->pwr_on = false;
            o->pwr_get = false;
        } else if (strcmp(argv[i], "--get") == 0) {
            o->pwr_get = true;
        } else if (strcmp(argv[i], "--mipc-sock") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (v[0] == '\0' || modem_copy_str(o->cfg.mipc_sock_path, sizeof(o->cfg.mipc_sock_path), v) != 0)
                return 2;
        } else if (strcmp(argv[i], "--enable-flag") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (v[0] == '\0' || modem_copy_str(o->cfg.enable_flag_path, sizeof(o->cfg.enable_flag_path), v) != 0)
                return 2;
        } else if (strcmp(argv[i], "--slot") == 0 && i + 1 < argc) {
            uint64_t sv = 0u;
            if (modem_parse_u64_range(argv[++i], 0u, 1u, &sv) != 0) return 2;
            o->slot_id = (uint8_t)sv;
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            uint64_t tv = 0u;
            if (modem_parse_u64_range(argv[++i], 50u, 120000u, &tv) != 0) return 2;
            o->cfg.rpc_timeout_ms = (uint32_t)tv;
        } else if (strcmp(argv[i], "--cid") == 0 && i + 1 < argc) {
            int64_t cv = 0;
            if (modem_parse_i64_range(argv[++i], 1, 16, &cv) != 0) return 2;
            o->cid = (int32_t)cv;
        } else if (strcmp(argv[i], "--index") == 0 && i + 1 < argc) {
            int64_t iv = 0;
            if (modem_parse_i64_range(argv[++i], 1, (int64_t)OPENMIPC_HRIL_MAX_CALL_ITEMS, &iv) != 0)
                return 2;
            o->call_index = (int32_t)iv;
        } else if (strcmp(argv[i], "--apn") == 0 && i + 1 < argc) {
            o->apn = argv[++i];
        } else if (strcmp(argv[i], "--proto") == 0 && i + 1 < argc) {
            o->proto = argv[++i];
        } else if (strcmp(argv[i], "--pdu") == 0 && i + 1 < argc) {
            o->pdu = argv[++i];
        } else if (strcmp(argv[i], "--smsc") == 0 && i + 1 < argc) {
            o->smsc = argv[++i];
        } else if (strcmp(argv[i], "--number") == 0 && i + 1 < argc) {
            o->number = argv[++i];
        } else if (strcmp(argv[i], "--xml-file") == 0 && i + 1 < argc) {
            o->xml_file = argv[++i];
        } else if (strcmp(argv[i], "--wfc-state") == 0 && i + 1 < argc) {
            const char *ws = argv[++i];
            if (strcmp(ws, "idle") != 0 && strcmp(ws, "dns") != 0 &&
                strcmp(ws, "connecting") != 0 && strcmp(ws, "ike_auth") != 0 &&
                strcmp(ws, "attaching") != 0 && strcmp(ws, "registered") != 0 &&
                strcmp(ws, "teardown") != 0 && strcmp(ws, "deregistering") != 0) {
                return 2;
            }
            o->wfc_state_str = ws;
        } else {
            return 2;
        }
    }
    return 0;
}

static bool is_known_rpc_cmd(const char *cmd)
{
    return strcmp(cmd, "status") == 0 ||
           strcmp(cmd, "radio-power") == 0 ||
           strcmp(cmd, "sim-status") == 0 ||
           strcmp(cmd, "signal") == 0 ||
           strcmp(cmd, "reg-state") == 0 ||
           strcmp(cmd, "data-setup") == 0 ||
           strcmp(cmd, "data-deactivate") == 0 ||
           strcmp(cmd, "data-list") == 0 ||
           strcmp(cmd, "sms-send") == 0 ||
           strcmp(cmd, "call-dial") == 0 ||
           strcmp(cmd, "call-answer") == 0 ||
           strcmp(cmd, "call-hangup") == 0 ||
           strcmp(cmd, "call-list") == 0 ||
           strcmp(cmd, "xcap-status") == 0;
}

static int run_rpc_cmd(const char *cmd, int argc, char **argv)
{
    cli_opts_t o;
    if (!is_known_rpc_cmd(cmd) || parse_common_opts(argc, argv, &o) != 0) {
        return 2;
    }
    if ((strcmp(cmd, "data-setup") == 0 && !o.apn) ||
        (strcmp(cmd, "sms-send") == 0 && !o.pdu) ||
        (strcmp(cmd, "call-dial") == 0 && !o.number)) {
        return 2;
    }

    openmipc_hril_ctx_t ctx;
    if (openmipc_hril_ctx_init(&ctx, &o.cfg) != 0) {
        print_err_out(cmd, -ENOMEM, o.json);
        return 1;
    }

    if (strcmp(cmd, "status") == 0) {
        bool en = openmipc_hril_is_runtime_enabled(&ctx);
        bool conn = false;
        if (en && openmipc_hril_connect(&ctx) == 0) {
            conn = true;
        }
        if (o.json) {
            printf("{\"command\":\"status\",\"ok\":true,\"runtime_enabled\":%s,"
                   "\"openmipcd_connected\":%s,\"version\":",
                   en ? "true" : "false", conn ? "true" : "false");
            print_json_str(OPENMIPC_HRIL_VERSION);
            puts("}");
        } else {
            printf("status runtime_enabled=%d openmipcd_connected=%d version=%s\n",
                   en ? 1 : 0, conn ? 1 : 0, OPENMIPC_HRIL_VERSION);
        }
        openmipc_hril_ctx_destroy(&ctx);
        return 0;
    }

    int rc = openmipc_hril_connect(&ctx);
    if (rc != 0) {
        print_err_out(cmd, rc, o.json);
        openmipc_hril_ctx_destroy(&ctx);
        return 1;
    }

    if (strcmp(cmd, "radio-power") == 0) {
        int32_t rstate = OPENMIPC_HRIL_RADIO_UNAVAILABLE;
        rc = o.pwr_get ? openmipc_hril_get_radio_power(&ctx, o.slot_id, &rstate)
                       : openmipc_hril_set_radio_power(&ctx, o.slot_id, o.pwr_on, &rstate);
        if (rc != 0) {
            print_err_out(cmd, rc, o.json);
        } else if (o.json) {
            printf("{\"command\":\"radio-power\",\"ok\":true,\"slot\":%u,\"radio_state\":%d}\n",
                   (unsigned int)o.slot_id, rstate);
        } else {
            printf("radio-power slot=%u radio_state=%d\n", (unsigned int)o.slot_id, rstate);
        }
    } else if (strcmp(cmd, "sim-status") == 0) {
        openmipc_hril_sim_info_t sim;
        rc = openmipc_hril_get_sim_status(&ctx, o.slot_id, &sim);
        if (rc != 0) {
            print_err_out(cmd, rc, o.json);
        } else if (o.json) {
            printf("{\"command\":\"sim-status\",\"ok\":true,\"slot\":%u,\"sim_state\":%d,"
                   "\"sim_state_name\":",
                   (unsigned int)o.slot_id, sim.sim_state);
            print_json_str(openmipc_hril_sim_state_name(sim.sim_state));
            printf(",\"sim_type\":%d,\"iccid_redacted\":", sim.sim_type);
            print_json_str(sim.iccid_redacted);
            fputs(",\"imsi_redacted\":", stdout);
            print_json_str(sim.imsi_redacted);
            puts("}");
        } else {
            printf("sim-status slot=%u state=%s(%d) type=%d iccid=%s imsi=%s\n",
                   (unsigned int)o.slot_id, openmipc_hril_sim_state_name(sim.sim_state),
                   sim.sim_state, sim.sim_type, sim.iccid_redacted, sim.imsi_redacted);
        }
        modem_secure_zero(&sim, sizeof(sim));
    } else if (strcmp(cmd, "signal") == 0) {
        openmipc_hril_signal_t sig;
        rc = openmipc_hril_get_signal_strength(&ctx, o.slot_id, &sig);
        if (rc != 0) {
            print_err_out(cmd, rc, o.json);
        } else if (o.json) {
            printf("{\"command\":\"signal\",\"ok\":true,\"slot\":%u,"
                   "\"lte_rsrp\":%d,\"lte_rsrq\":%d,\"lte_snr\":%d,"
                   "\"nr_rsrp\":%d,\"nr_rsrq\":%d,\"nr_sinr\":%d}\n",
                   (unsigned int)o.slot_id, sig.lte_rsrp, sig.lte_rsrq, sig.lte_snr,
                   sig.nr_rsrp, sig.nr_rsrq, sig.nr_sinr);
        } else {
            printf("signal slot=%u lte=(%d,%d,%d) nr=(%d,%d,%d)\n",
                   (unsigned int)o.slot_id, sig.lte_rsrp, sig.lte_rsrq, sig.lte_snr,
                   sig.nr_rsrp, sig.nr_rsrq, sig.nr_sinr);
        }
    } else if (strcmp(cmd, "reg-state") == 0) {
        openmipc_hril_reg_state_t reg;
        rc = openmipc_hril_get_reg_state(&ctx, o.slot_id, &reg);
        if (rc != 0) {
            print_err_out(cmd, rc, o.json);
        } else if (o.json) {
            printf("{\"command\":\"reg-state\",\"ok\":true,\"slot\":%u,"
                   "\"cs_reg\":%d,\"cs_radio_tech\":%d,\"cs_tech_name\":",
                   (unsigned int)o.slot_id, reg.cs_reg_status, reg.cs_radio_tech);
            print_json_str(openmipc_hril_radio_tech_name(reg.cs_radio_tech));
            printf(",\"ps_reg\":%d,\"ps_radio_tech\":%d,\"ps_tech_name\":",
                   reg.ps_reg_status, reg.ps_radio_tech);
            print_json_str(openmipc_hril_radio_tech_name(reg.ps_radio_tech));
            printf(",\"nr_available\":%d,\"endc_available\":%d,\"operator\":",
                   reg.is_nr_available, reg.is_endc_available);
            print_json_str(reg.oper_numeric);
            puts("}");
        } else {
            printf("reg-state slot=%u cs=%d/%s ps=%d/%s nr=%d endc=%d oper=%s\n",
                   (unsigned int)o.slot_id, reg.cs_reg_status,
                   openmipc_hril_radio_tech_name(reg.cs_radio_tech),
                   reg.ps_reg_status, openmipc_hril_radio_tech_name(reg.ps_radio_tech),
                   reg.is_nr_available, reg.is_endc_available, reg.oper_numeric);
        }
    } else if (strcmp(cmd, "data-setup") == 0) {
        if (!o.apn) {
            openmipc_hril_ctx_destroy(&ctx);
            return 2;
        }
        openmipc_hril_pdp_req_t preq;
        openmipc_hril_pdp_item_t pdp;
        memset(&preq, 0, sizeof(preq));
        preq.cid = o.cid;
        if (modem_copy_str(preq.apn, sizeof(preq.apn), o.apn) != 0 ||
            modem_copy_str(preq.protocol, sizeof(preq.protocol), o.proto) != 0) {
            openmipc_hril_ctx_destroy(&ctx);
            return 2;
        }
        rc = openmipc_hril_setup_data_call(&ctx, o.slot_id, &preq, &pdp);
        if (rc != 0) {
            print_err_out(cmd, rc, o.json);
        } else if (o.json) {
            printf("{\"command\":\"data-setup\",\"ok\":true,\"cid\":%d,\"active\":%d,"
                   "\"mtu\":%d,\"ifname\":", pdp.cid, pdp.active, pdp.mtu);
            print_json_str(pdp.net_port_name);
            fputs(",\"address\":", stdout);
            print_json_str(pdp.address);
            fputs(",\"dns\":", stdout);
            print_json_str(pdp.dns);
            puts("}");
        } else {
            printf("data-setup cid=%d active=%d if=%s addr=%s dns=%s mtu=%d\n",
                   pdp.cid, pdp.active, pdp.net_port_name, pdp.address, pdp.dns, pdp.mtu);
        }
    } else if (strcmp(cmd, "data-deactivate") == 0) {
        rc = openmipc_hril_deactivate_data_call(&ctx, o.slot_id, o.cid);
        if (rc != 0) {
            print_err_out(cmd, rc, o.json);
        } else if (o.json) {
            printf("{\"command\":\"data-deactivate\",\"ok\":true,\"cid\":%d}\n", o.cid);
        } else {
            printf("data-deactivate cid=%d ok\n", o.cid);
        }
    } else if (strcmp(cmd, "data-list") == 0) {
        openmipc_hril_pdp_item_t items[OPENMIPC_HRIL_MAX_PDP_ITEMS];
        size_t cnt = 0u;
        rc = openmipc_hril_get_data_call_list(&ctx, o.slot_id, items,
                                              OPENMIPC_HRIL_MAX_PDP_ITEMS, &cnt);
        if (rc != 0) {
            print_err_out(cmd, rc, o.json);
        } else if (o.json) {
            printf("{\"command\":\"data-list\",\"ok\":true,\"count\":%zu}\n", cnt);
        } else {
            printf("data-list count=%zu\n", cnt);
        }
    } else if (strcmp(cmd, "sms-send") == 0) {
        if (!o.pdu) {
            openmipc_hril_ctx_destroy(&ctx);
            return 2;
        }
        openmipc_hril_sms_req_t sreq;
        openmipc_hril_sms_resp_t srsp;
        memset(&sreq, 0, sizeof(sreq));
        if (modem_copy_str(sreq.pdu, sizeof(sreq.pdu), o.pdu) != 0 ||
            modem_copy_str(sreq.smsc_pdu, sizeof(sreq.smsc_pdu), o.smsc) != 0) {
            openmipc_hril_ctx_destroy(&ctx);
            return 2;
        }
        sreq.tech = o.is_ims ? 1 : 0;
        rc = openmipc_hril_send_sms(&ctx, o.slot_id, &sreq, &srsp);
        if (rc != 0) {
            print_err_out(cmd, rc, o.json);
        } else if (o.json) {
            printf("{\"command\":\"sms-send\",\"ok\":true,\"msg_ref\":%d,\"err_code\":%d}\n",
                   srsp.msg_ref, srsp.err_code);
        } else {
            printf("sms-send msg_ref=%d err_code=%d\n", srsp.msg_ref, srsp.err_code);
        }
    } else if (strcmp(cmd, "call-dial") == 0) {
        if (!o.number) {
            openmipc_hril_ctx_destroy(&ctx);
            return 2;
        }
        openmipc_hril_call_item_t call;
        rc = openmipc_hril_dial_call(&ctx, o.slot_id, o.number, 0, o.is_ims, 0, &call);
        if (rc != 0) {
            print_err_out(cmd, rc, o.json);
        } else if (o.json) {
            openmipc_hril_abi_ims_call_info_t ims;
            char nb[64], nm[64], ex[64];
            if (openmipc_hril_fill_abi_ims_call_info(&call, nb, nm, ex, &ims) != 0) {
                print_err_out(cmd, -EBADMSG, o.json);
                rc = -EBADMSG;
            } else {
                printf("{\"command\":\"call-dial\",\"ok\":true,\"index\":%d,\"state\":%d,"
                       "\"state_name\":", call.index, call.state);
                print_json_str(openmipc_hril_call_state_name(call.state));
                printf(",\"ims_call_domain\":%d,\"ims_domain\":%d,\"abi_bytes\":%zu}\n",
                       ims.callDomain, ims.imsDomain, sizeof(ims));
            }
        } else {
            printf("call-dial index=%d state=%s(%d) ims=%d\n",
                   call.index, openmipc_hril_call_state_name(call.state),
                   call.state, call.voice_domain);
        }
    } else if (strcmp(cmd, "call-answer") == 0) {
        rc = openmipc_hril_answer_call(&ctx, o.slot_id, o.call_index, o.is_ims);
        if (rc != 0) {
            print_err_out(cmd, rc, o.json);
        } else if (o.json) {
            printf("{\"command\":\"call-answer\",\"ok\":true,\"index\":%d}\n", o.call_index);
        } else {
            printf("call-answer index=%d ok\n", o.call_index);
        }
    } else if (strcmp(cmd, "call-hangup") == 0) {
        rc = openmipc_hril_hangup_call(&ctx, o.slot_id, o.call_index, 16, o.is_ims);
        if (rc != 0) {
            print_err_out(cmd, rc, o.json);
        } else if (o.json) {
            printf("{\"command\":\"call-hangup\",\"ok\":true,\"index\":%d}\n", o.call_index);
        } else {
            printf("call-hangup index=%d ok\n", o.call_index);
        }
    } else if (strcmp(cmd, "call-list") == 0) {
        openmipc_hril_call_item_t items[OPENMIPC_HRIL_MAX_CALL_ITEMS];
        size_t cnt = 0u;
        rc = openmipc_hril_get_call_list(&ctx, o.slot_id, o.is_ims, items,
                                         OPENMIPC_HRIL_MAX_CALL_ITEMS, &cnt);
        if (rc != 0) {
            print_err_out(cmd, rc, o.json);
        } else if (o.json) {
            printf("{\"command\":\"call-list\",\"ok\":true,\"count\":%zu,\"ims_abi_bytes\":%zu}\n",
                   cnt, sizeof(openmipc_hril_abi_ims_call_info_t));
        } else {
            printf("call-list count=%zu\n", cnt);
        }
    } else if (strcmp(cmd, "xcap-status") == 0) {
        if (o.xml_file) {
            char *xbuf = NULL;
            size_t xlen = 0u;
            rc = read_file_safe(o.xml_file, MAX_XCAP_READ_BYTES, &xbuf, &xlen);
            if (rc == 0) {
                rc = openmipc_hril_apply_xcap_xml(&ctx, o.slot_id, xbuf, xlen);
                free(xbuf);
            }
            if (rc != 0) {
                print_err_out(cmd, rc, o.json);
                openmipc_hril_ctx_destroy(&ctx);
                return 1;
            }
        }
        if (o.wfc_state_str) {
            wfc_snapshot_t snap;
            memset(&snap, 0, sizeof(snap));
            if (strcmp(o.wfc_state_str, "registered") == 0) {
                snap.state = WFC_STATE_REGISTERED;
                snap.cell_rat = WFC_RAT_IWLAN;
                snap.natt_detected = true;
            } else if (strcmp(o.wfc_state_str, "dns") == 0) {
                snap.state = WFC_STATE_DNS_EPDG;
                snap.cell_rat = WFC_RAT_NR;
            } else if (strcmp(o.wfc_state_str, "connecting") == 0) {
                snap.state = WFC_STATE_IKE_SA_INIT;
                snap.cell_rat = WFC_RAT_NR;
            } else if (strcmp(o.wfc_state_str, "ike_auth") == 0) {
                snap.state = WFC_STATE_IKE_AUTH;
                snap.cell_rat = WFC_RAT_NR;
            } else if (strcmp(o.wfc_state_str, "attaching") == 0) {
                snap.state = WFC_STATE_HO_WIFI_ATTACH;
                snap.cell_rat = WFC_RAT_NR;
            } else if (strcmp(o.wfc_state_str, "teardown") == 0 ||
                       strcmp(o.wfc_state_str, "deregistering") == 0) {
                snap.state = WFC_STATE_TEARDOWN;
                snap.cell_rat = WFC_RAT_NR;
            } else {
                snap.state = WFC_STATE_IDLE;
                snap.cell_rat = WFC_RAT_NR;
            }
            (void)openmipc_hril_update_wfc_snapshot(&ctx, o.slot_id, &snap);
        }
        openmipc_hril_xcap_wfc_t xw;
        rc = openmipc_hril_query_xcap_wfc_status(&ctx, o.slot_id, true, &xw);
        if (rc != 0) {
            print_err_out(cmd, rc, o.json);
        } else if (o.json) {
            printf("{\"command\":\"xcap-status\",\"ok\":true,\"ims_registered\":%d,"
                   "\"ims_reg_tech\":%d,\"wfc_state\":",
                   xw.ims_registered, xw.ims_reg_tech);
            print_json_str(wfc_state_name(xw.wfc_state));
            printf(",\"xcap_loaded\":%s,\"xcap_flags\":%u}\n",
                   xw.xcap_loaded ? "true" : "false", xw.xcap_flags);
        } else {
            printf("xcap-status ims_reg=%d tech=%d wfc=%s xcap_flags=0x%x\n",
                   xw.ims_registered, xw.ims_reg_tech, wfc_state_name(xw.wfc_state), xw.xcap_flags);
        }
    } else {
        openmipc_hril_ctx_destroy(&ctx);
        return 2;
    }

    openmipc_hril_ctx_destroy(&ctx);
    return (rc == 0) ? 0 : 1;
}

static void print_usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s <command> [options]\n"
            "Standalone GPL-2.0-only HarmonyOS HRil <-> openmipcd bridge (IPC-only boundary)\n"
            "Commands:\n"
            "  serve            Run poll(-1) northbound DJSC AF_UNIX bridge daemon\n"
            "  selftest         Run 10-check offline HRil ABI & Fail-Closed self-test\n"
            "  status           Query isolation gate & openmipcd connectivity\n"
            "  radio-power      --on | --off | --get [--slot 0|1] [--json]\n"
            "  sim-status       Query SIM state & redacted ICCID/IMSI [--slot 0|1] [--json]\n"
            "  signal           Query LTE + 5G NR signal strength [--slot 0|1] [--json]\n"
            "  reg-state        Query CsRadioTech/PsRadioTech & 5G NR state [--json]\n"
            "  data-setup       --cid N --apn APN [--proto IP|IPV6|IPV4V6] [--json]\n"
            "  data-deactivate  --cid N [--json]\n"
            "  data-list        List active PDP contexts [--json]\n"
            "  sms-send         --pdu HEX [--smsc HEX] [--ims] [--json]\n"
            "  call-dial        --number NUM [--ims] [--json]\n"
            "  call-answer      --index N [--ims] [--json]\n"
            "  call-hangup      --index N [--ims] [--json]\n"
            "  call-list        [--ims] [--json]\n"
            "  xcap-status      [--xml-file PATH] [--wfc-state registered] [--json]\n"
            "Common options:\n"
            "  --mipc-sock PATH     openmipcd AF_UNIX socket\n"
            "  --mipc-peer-uid UID  Expected openmipcd peer UID (serve; default own euid)\n"
            "  --hril-sock PATH     Northbound DJSC bridge AF_UNIX socket (serve)\n"
            "  --allow-uid UID      Allowed northbound HRil client UID (serve; default own euid)\n"
            "  --enable-flag PATH   Fail-closed isolation flag file\n"
            "  --force-enable       Bypass flag file for explicit isolated testing\n"
            "  --version | --help   Show version or usage\n",
            prog);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        print_usage(argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_usage(argv[0]);
        return 0;
    }
    if (strcmp(argv[1], "--version") == 0) {
        printf("openmipc-hril-bridge %s (GPL-2.0-only)\n", OPENMIPC_HRIL_VERSION);
        return 0;
    }
    if (strcmp(argv[1], "selftest") == 0) {
        return cmd_selftest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "serve") == 0) {
        return cmd_serve(argc - 2, argv + 2);
    }
    return run_rpc_cmd(argv[1], argc - 2, argv + 2);
}
