/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * test_hril_adapter_unit.c - Host L1 unit, 20,000-round fuzz, multi-thread TSan
 * concurrency, disconnect/reconnect, and fd_delta==0 suite for openmipc_hril_adapter.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "openmipc_hril_adapter.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define FUZZ_ROUNDS 20000u

static atomic_ulong g_checks = 0ul;
static atomic_ulong g_fails = 0ul;

#define CHK(cond) do { \
    atomic_fetch_add(&g_checks, 1ul); \
    if (!(cond)) { \
        atomic_fetch_add(&g_fails, 1ul); \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) {
        return -1;
    }
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') {
            cnt++;
        }
    }
    closedir(d);
    return cnt;
}

static uint64_t sm64_next(uint64_t *st)
{
    uint64_t z = (*st += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void test_abi_layouts(void)
{
    CHK(sizeof(openmipc_hril_sc_hdr24_t) == 24u);
    CHK(sizeof(openmipc_hril_req_base_t) == 16u);
    CHK(sizeof(openmipc_hril_resp_base_t) == 16u);
    CHK(sizeof(openmipc_hril_abi_card_state_t) == 24u);
    CHK(sizeof(openmipc_hril_abi_rssi_t) == 64u);
    CHK(offsetof(openmipc_hril_abi_rssi_t, lte.rsrq) == 0x24u);
    CHK(offsetof(openmipc_hril_abi_rssi_t, lte.rsrp) == 0x28u);
    CHK(offsetof(openmipc_hril_abi_rssi_t, nr.rsrp) == 0x34u);
    CHK(offsetof(openmipc_hril_abi_rssi_t, nr.rsrq) == 0x38u);
    CHK(offsetof(openmipc_hril_abi_rssi_t, nr.sinr) == 0x3cu);
    CHK(sizeof(openmipc_hril_abi_reg_status_t) == 40u);
    CHK(offsetof(openmipc_hril_abi_reg_status_t, radioTechnology) == 0x18u);
    CHK(sizeof(openmipc_hril_abi_data_call_t) == 96u);
    CHK(sizeof(openmipc_hril_abi_sms_resp_t) == 24u);
    CHK(sizeof(openmipc_hril_abi_call_info_t) == 72u);
    CHK(sizeof(openmipc_hril_abi_ims_call_info_t) == 120u);
    CHK(offsetof(openmipc_hril_abi_ims_call_info_t, number) == 0x18u);
    CHK(offsetof(openmipc_hril_abi_ims_call_info_t, callDomain) == 0x38u);
    CHK(offsetof(openmipc_hril_abi_ims_call_info_t, imsDomain) == 0x44u);
    CHK(offsetof(openmipc_hril_abi_ims_call_info_t, extras) == 0x58u);
    CHK(offsetof(openmipc_hril_abi_ims_call_info_t, originalCallType) == 0x70u);
    CHK(sizeof(openmipc_hril_abi_ims_srv_list_t) == 232u);
    CHK(sizeof(openmipc_hril_abi_ops_t) == 64u);
}

static void test_isolation_flag_and_redaction(const char *tmp_dir)
{
    char p_ok[256], p_zero[256], p_bad[256], p_sym[256], p_long[256];
    snprintf(p_ok, sizeof(p_ok), "%s/flag_ok", tmp_dir);
    snprintf(p_zero, sizeof(p_zero), "%s/flag_zero", tmp_dir);
    snprintf(p_bad, sizeof(p_bad), "%s/flag_bad", tmp_dir);
    snprintf(p_sym, sizeof(p_sym), "%s/flag_sym", tmp_dir);
    snprintf(p_long, sizeof(p_long), "%s/flag_long", tmp_dir);

    CHK(!openmipc_hril_flag_enabled(NULL));
    CHK(!openmipc_hril_flag_enabled(""));
    CHK(!openmipc_hril_flag_enabled(p_ok)); /* missing */
    CHK(!openmipc_hril_flag_enabled(tmp_dir)); /* dir */

    CHK(modem_write_file_atomic(p_ok, "1\n", 2u) == 0);
    CHK(openmipc_hril_flag_enabled(p_ok));

    CHK(modem_write_file_atomic(p_zero, "0\n", 2u) == 0);
    CHK(!openmipc_hril_flag_enabled(p_zero));

    CHK(modem_write_file_atomic(p_bad, "10\n", 3u) == 0);
    CHK(!openmipc_hril_flag_enabled(p_bad));

    CHK(modem_write_file_atomic(p_long, "11111111111111111111\n", 21u) == 0);
    CHK(!openmipc_hril_flag_enabled(p_long));

    (void)unlink(p_sym);
    CHK(symlink(p_ok, p_sym) == 0);
    CHK(!openmipc_hril_flag_enabled(p_sym)); /* symlink must be rejected */

    /* Redaction boundary cases */
    char out[32];
    CHK(openmipc_hril_redact_id(NULL, out, sizeof(out)) == 0 && strcmp(out, "[REDACTED]") == 0);
    CHK(openmipc_hril_redact_id("", out, sizeof(out)) == 0 && strcmp(out, "[REDACTED]") == 0);
    CHK(openmipc_hril_redact_id("123456", out, sizeof(out)) == 0 && strcmp(out, "[REDACTED]") == 0);
    CHK(openmipc_hril_redact_id("8986-TEST-CARD-99", out, sizeof(out)) == 0 &&
        strcmp(out, "8986****99") == 0);
    CHK(openmipc_hril_redact_id("4600-SUB-ID-88", out, 8u) == -EINVAL);

    (void)unlink(p_sym);
    (void)unlink(p_ok);
    (void)unlink(p_zero);
    (void)unlink(p_bad);
    (void)unlink(p_long);
}

static void test_codecs_and_abi_projections(void)
{
    uint8_t buf[512];
    size_t n = 0u;
    mipc_builder_t b;

    /* 1. Radio power */
    int32_t rstate = -1;
    CHK(openmipc_hril_encode_radio_power_req(0u, 1u, true, buf, sizeof(buf), &n) == 0);
    CHK(openmipc_hril_decode_radio_power_rsp(buf, n, &rstate, NULL) == 0 && rstate == 1);
    CHK(openmipc_hril_encode_radio_power_req(2u, 1u, true, buf, sizeof(buf), &n) == -EINVAL);

    /* 2. SIM status + reject Android 5 + reject control chars */
    openmipc_hril_sim_info_t sim;
    memset(&sim, 0, sizeof(sim));
    CHK(mipc_builder_init(&b, buf, sizeof(buf), 1u, MIPC_SIM_GET_STATUS_REQ, 2u) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_SIM_STATE, (uint32_t)OPENMIPC_HRIL_SIM_READY) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_SIM_TYPE, OPENMIPC_HRIL_SIM_TYPE_USIM) == 0);
    CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_SIM_ICCID, "8986-SIM1-CARD-77") == 0);
    CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_SIM_IMSI, "4600-SIM1-USER-42") == 0);
    CHK(mipc_builder_finish(&b, &n) == 0);
    CHK(openmipc_hril_decode_sim_rsp(buf, n, &sim, NULL) == 0);
    CHK(sim.sim_state == OPENMIPC_HRIL_SIM_READY && sim.sim_type == OPENMIPC_HRIL_SIM_TYPE_USIM);
    CHK(strcmp(sim.iccid_redacted, "8986****77") == 0);
    CHK(strcmp(sim.imsi_redacted, "4600****42") == 0);

    openmipc_hril_abi_card_state_t card_abi;
    char icc_buf[32];
    CHK(openmipc_hril_fill_abi_card_state(1, &sim, true, icc_buf, sizeof(icc_buf), &card_abi) == 0);
    CHK(card_abi.index == 1 && card_abi.simState == 1 && strcmp(card_abi.iccid, "8986****77") == 0);

    CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_SIM_GET_STATUS_REQ, 3u) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_SIM_STATE, 5u) == 0);
    CHK(mipc_builder_finish(&b, &n) == 0);
    CHK(openmipc_hril_decode_sim_rsp(buf, n, &sim, NULL) == -EBADMSG);

    CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_SIM_GET_STATUS_REQ, 4u) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_SIM_STATE, 1u) == 0);
    CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_SIM_ICCID, "8986\r\nINJECT") == 0);
    CHK(mipc_builder_finish(&b, &n) == 0);
    CHK(openmipc_hril_decode_sim_rsp(buf, n, &sim, NULL) == -EBADMSG);
    modem_secure_zero(&sim, sizeof(sim));

    /* 3. Signal Strength (LTE + 5G NR) & out-of-range Fail-Closed */
    openmipc_hril_signal_t sig;
    openmipc_hril_abi_rssi_t rssi;
    CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_NW_GET_SIGNAL_REQ, 5u) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_LTE_RXLEV, 31u) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_LTE_RSRP, (uint32_t)(int32_t)-95) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_LTE_RSRQ, (uint32_t)(int32_t)-9) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_LTE_SNR, (uint32_t)(int32_t)150) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_NR_RSRP, (uint32_t)(int32_t)-82) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_NR_RSRQ, (uint32_t)(int32_t)-6) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_NR_SINR, (uint32_t)(int32_t)24) == 0);
    CHK(mipc_builder_finish(&b, &n) == 0);
    CHK(openmipc_hril_decode_signal_rsp(buf, n, &sig, NULL) == 0);
    openmipc_hril_fill_abi_rssi(&sig, &rssi);
    CHK(rssi.lte.rxlev == 31 && rssi.lte.rsrq == -9 && rssi.lte.rsrp == -95 && rssi.lte.snr == 150);
    CHK(rssi.nr.rsrp == -82 && rssi.nr.rsrq == -6 && rssi.nr.sinr == 24);
    CHK(rssi.gw.rxlev == OPENMIPC_HRIL_SIG_INVALID);

    CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_NW_GET_SIGNAL_REQ, 6u) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_NR_RSRP, (uint32_t)(int32_t)-10) == 0);
    CHK(mipc_builder_finish(&b, &n) == 0);
    CHK(openmipc_hril_decode_signal_rsp(buf, n, &sig, NULL) == -EBADMSG);

    /* 4. RegState CS vs PS & 5G NR flags */
    openmipc_hril_reg_state_t reg;
    memset(&reg, 0, sizeof(reg));
    uint8_t cid64[8];
    modem_put_le32(cid64, 0x01020304u);
    modem_put_le32(cid64 + 4u, 0x00000005u);
    CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_NW_GET_REGISTER_STATE_REQ, 7u) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_REG_CS_STATE, OPENMIPC_HRIL_REG_HOME) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_REG_CS_RAT, OPENMIPC_HRIL_TECH_LTE) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_REG_PS_STATE, OPENMIPC_HRIL_REG_HOME) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_REG_PS_RAT, OPENMIPC_HRIL_TECH_NR) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_REG_LAC, 0x4567u) == 0);
    CHK(mipc_builder_add_tlv(&b, HRIL_MIPC_T_REG_CELL_ID, cid64, 8u) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_REG_NR_FLAGS,
                             HRIL_MIPC_NR_FLAG_NR_AVAILABLE | HRIL_MIPC_NR_FLAG_ENDC_AVAIL) == 0);
    CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_OPER_LONG, "China Mobile") == 0);
    CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_OPER_SHORT, "CMCC") == 0);
    CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_OPER_NUMERIC, "46000") == 0);
    CHK(mipc_builder_finish(&b, &n) == 0);
    CHK(openmipc_hril_decode_reg_rsp(buf, n, &reg, NULL) == 0);
    CHK(reg.cs_radio_tech == OPENMIPC_HRIL_TECH_LTE);
    CHK(reg.ps_radio_tech == OPENMIPC_HRIL_TECH_NR);
    CHK(reg.is_nr_available == 1 && reg.is_endc_available == 1 && reg.is_dc_nr_restricted == 0);
    CHK(strcmp(reg.oper_numeric, "46000") == 0);

    openmipc_hril_abi_reg_status_t rcs, rps;
    openmipc_hril_fill_abi_reg_status(OPENMIPC_HRIL_REG_TYPE_CS, &reg, &rcs);
    openmipc_hril_fill_abi_reg_status(OPENMIPC_HRIL_REG_TYPE_PS, &reg, &rps);
    CHK(rcs.regType == 1 && rcs.radioTechnology == OPENMIPC_HRIL_TECH_LTE);
    CHK(rps.regType == 2 && rps.radioTechnology == OPENMIPC_HRIL_TECH_NR);
    CHK(rps.lacCode == 0x4567u && rps.cellId == 0x01020304u);

    /* 5. PDP DataCall validation */
    openmipc_hril_pdp_req_t preq;
    memset(&preq, 0, sizeof(preq));
    preq.cid = 1;
    (void)modem_copy_str(preq.apn, sizeof(preq.apn), "cmnet");
    (void)modem_copy_str(preq.protocol, sizeof(preq.protocol), "IPV4V6");
    CHK(openmipc_hril_encode_pdp_setup_req(0u, 8u, &preq, buf, sizeof(buf), &n) == 0);
    preq.cid = 0;
    CHK(openmipc_hril_encode_pdp_setup_req(0u, 8u, &preq, buf, sizeof(buf), &n) == -EINVAL);
    preq.cid = 1;
    (void)modem_copy_str(preq.apn, sizeof(preq.apn), "bad apn;rm");
    CHK(openmipc_hril_encode_pdp_setup_req(0u, 8u, &preq, buf, sizeof(buf), &n) == -EINVAL);

    openmipc_hril_pdp_item_t pdp;
    CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_DATA_ACT_CALL_REQ, 9u) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_PDP_CID, 1u) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_PDP_ACTIVE, 2u) == 0);
    CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_PDP_PROTO, "IPV4V6") == 0);
    CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_PDP_IFNAME, "ccmni0") == 0);
    CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_PDP_ADDR, "192.0.2.17/24 2001:db8::17/64") == 0);
    CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_PDP_DNS1, "198.51.100.53 2001:db8::53") == 0);
    CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_PDP_GW, "192.0.2.1 fe80::1") == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_PDP_MTU, 1500u) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_PDP_SESSION_ID, 5u) == 0);
    CHK(mipc_builder_finish(&b, &n) == 0);
    CHK(openmipc_hril_decode_pdp_rsp(buf, n, &pdp, NULL) == 0);
    openmipc_hril_abi_data_call_t dabi;
    openmipc_hril_fill_abi_data_call(&pdp, &dabi);
    CHK(dabi.cid == 1 && dabi.active == 2 && dabi.maxTransferUnit == 1500 && dabi.pduSessionId == 5);
    CHK(strcmp(dabi.netPortName, "ccmni0") == 0);

    /* Reject active=2 without address and reject bad MTU */
    CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_DATA_ACT_CALL_REQ, 10u) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_PDP_CID, 1u) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_PDP_ACTIVE, 2u) == 0);
    CHK(mipc_builder_finish(&b, &n) == 0);
    CHK(openmipc_hril_decode_pdp_rsp(buf, n, &pdp, NULL) == -EBADMSG);

    /* 6. SMS validation */
    openmipc_hril_sms_req_t sreq;
    memset(&sreq, 0, sizeof(sreq));
    (void)modem_copy_str(sreq.pdu, sizeof(sreq.pdu), "00110004910123000004C8329BFD06");
    CHK(openmipc_hril_encode_sms_send_req(0u, 11u, &sreq, buf, sizeof(buf), &n) == 0);
    (void)modem_copy_str(sreq.pdu, sizeof(sreq.pdu), "ZZZZ");
    CHK(openmipc_hril_encode_sms_send_req(0u, 11u, &sreq, buf, sizeof(buf), &n) == -EINVAL);
    (void)modem_copy_str(sreq.pdu, sizeof(sreq.pdu), "");
    CHK(openmipc_hril_encode_sms_send_req(0u, 11u, &sreq, buf, sizeof(buf), &n) == -EINVAL);

    /* 7. VoLTE/IMS 120B HRilImsCallInfo + injection guard */
    CHK(openmipc_hril_encode_call_dial_req(0u, 12u, "+15550100", 0, true, 0, buf, sizeof(buf), &n) == 0);
    CHK(openmipc_hril_encode_call_dial_req(0u, 12u, "10086\r\nAT", 0, true, 0, buf, sizeof(buf), &n) == -EINVAL);

    openmipc_hril_call_item_t call;
    memset(&call, 0, sizeof(call));
    call.index = 2;
    call.dir = 0;
    call.state = OPENMIPC_HRIL_CALL_ACTIVE;
    call.voice_domain = 1;
    (void)modem_copy_str(call.number, sizeof(call.number), "+15550100");
    openmipc_hril_abi_ims_call_info_t ims;
    char nb[64], nm[64], ex[64];
    CHK(openmipc_hril_fill_abi_ims_call_info(&call, nb, nm, ex, &ims) == 0);
    CHK(ims.index == 2 && ims.state == OPENMIPC_HRIL_CALL_ACTIVE);
    CHK(ims.toa == 145 && ims.isMT == 0u && ims.isVoice == 1u);
    CHK(ims.callDomain == OPENMIPC_HRIL_IMS_CALL_DOMAIN_PS);
    CHK(ims.imsDomain == OPENMIPC_HRIL_IMS_DOMAIN_VOLTE);
    CHK(strcmp(ims.number, "+15550100") == 0 && ims.numberPresentation == 0);
}

static void test_fuzz_20000_rounds(void)
{
    uint64_t seed = 0x51A7C0DE20261207ULL;
    openmipc_hril_ctx_t ctx;
    openmipc_hril_config_t cfg;
    openmipc_hril_config_default(&cfg);
    cfg.force_enable = true;
    CHK(openmipc_hril_ctx_init(&ctx, &cfg) == 0);

    uint8_t fuzz[256];
    uint8_t rsp[4096];
    for (uint32_t r = 0u; r < FUZZ_ROUNDS; r++) {
        size_t len = (size_t)(sm64_next(&seed) % sizeof(fuzz));
        for (size_t i = 0u; i < len; i++) {
            fuzz[i] = (uint8_t)(sm64_next(&seed) & 0xFFu);
        }
        /* Half the rounds inject valid MIPC magic + random msg_id to exercise TLV loops */
        if ((r & 1u) != 0u && len >= MIPC_HDR_SIZE) {
            static const uint16_t kIds[] = {
                MIPC_SYS_SET_RADIO_POWER_REQ, MIPC_SIM_GET_STATUS_REQ,
                MIPC_NW_GET_SIGNAL_REQ, MIPC_NW_GET_REGISTER_STATE_REQ,
                MIPC_DATA_ACT_CALL_REQ, MIPC_SMS_SEND_REQ, MIPC_CALL_DIAL_REQ,
                MIPC_CALL_STATUS_IND, MIPC_SMS_NEW_IND, MIPC_IMS_REG_STATE_IND,
                MIPC_WFC_REG_STATE_IND
            };
            uint16_t plen = (uint16_t)((len - MIPC_HDR_SIZE) & ~7u);
            len = MIPC_HDR_SIZE + plen;
            modem_put_le32(fuzz + 0u, MIPC_MAGIC);
            fuzz[8] = (uint8_t)(sm64_next(&seed) % 3u);
            modem_put_le16(fuzz + 10u, kIds[r % (sizeof(kIds) / sizeof(kIds[0]))]);
            modem_put_le16(fuzz + 14u, plen);
        }

        int32_t rs = 0;
        openmipc_hril_sim_info_t sim;
        openmipc_hril_signal_t sig;
        openmipc_hril_reg_state_t reg;
        openmipc_hril_pdp_item_t pdp;
        openmipc_hril_sms_resp_t srsp;
        openmipc_hril_call_item_t call;
        openmipc_hril_unsol_evt_t ev;
        memset(&sim, 0, sizeof(sim));
        memset(&reg, 0, sizeof(reg));

        (void)openmipc_hril_decode_radio_power_rsp(fuzz, len, &rs, NULL);
        (void)openmipc_hril_decode_sim_rsp(fuzz, len, &sim, NULL);
        (void)openmipc_hril_decode_signal_rsp(fuzz, len, &sig, NULL);
        (void)openmipc_hril_decode_reg_rsp(fuzz, len, &reg, NULL);
        (void)openmipc_hril_decode_pdp_rsp(fuzz, len, &pdp, NULL);
        (void)openmipc_hril_decode_sms_send_rsp(fuzz, len, &srsp, NULL);
        (void)openmipc_hril_decode_call_rsp(fuzz, len, &call, NULL);
        (void)openmipc_hril_process_mipc_ind(&ctx, fuzz, len, &ev);

        openmipc_hril_sc_hdr24_t h24, rsp_h;
        if (openmipc_hril_decode_sc_hdr24(fuzz, len, &h24) == 0 &&
            len >= OPENMIPC_HRIL_SC_HDR24_SIZE) {
            h24.payload_len = (uint32_t)(len - OPENMIPC_HRIL_SC_HDR24_SIZE);
            (void)openmipc_hril_dispatch_sc_frame(&ctx, &h24,
                                                  fuzz + OPENMIPC_HRIL_SC_HDR24_SIZE,
                                                  &rsp_h, rsp, sizeof(rsp));
        }
    }
    openmipc_hril_ctx_destroy(&ctx);
    CHK(true);
}

/* =========================================================================
 * Multi-Threaded Mock openmipcd TSan & Reconnect Stress Test
 * ========================================================================= */

typedef struct {
    char       sock_path[104];
    atomic_int stop;
    atomic_int drop_once;
    atomic_int reqs_handled;
    int        srv_fd;
} mock_mipcd_t;

static void build_mock_reply(const mipc_decoded_msg_t *req, uint8_t *out, size_t cap, size_t *out_len)
{
    mipc_builder_t b;
    uint8_t s = req->hdr.sim_ps_id;
    uint16_t txid = req->hdr.txid;
    uint16_t mid = req->hdr.msg_id;
    (void)mipc_builder_init(&b, out, cap, s, mid, txid);
    (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_RESULT, 0u);

    switch (mid) {
    case MIPC_SYS_SET_RADIO_POWER_REQ:
    case MIPC_SYS_GET_RADIO_POWER_REQ:
        (void)mipc_builder_add_u8(&b, HRIL_MIPC_T_RADIO_STATE, OPENMIPC_HRIL_RADIO_ON);
        break;
    case MIPC_SIM_GET_STATUS_REQ:
        (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_SIM_STATE, OPENMIPC_HRIL_SIM_READY);
        (void)mipc_builder_add_u8(&b, HRIL_MIPC_T_SIM_TYPE, OPENMIPC_HRIL_SIM_TYPE_USIM);
        (void)mipc_builder_add_cstr(&b, HRIL_MIPC_T_SIM_ICCID, "8986-MOCK-CARD-01");
        (void)mipc_builder_add_cstr(&b, HRIL_MIPC_T_SIM_IMSI, "4600-MOCK-USER-01");
        break;
    case MIPC_NW_GET_SIGNAL_REQ:
        (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_LTE_RSRP, (uint32_t)(int32_t)-90);
        (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_LTE_RSRQ, (uint32_t)(int32_t)-8);
        (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_NR_RSRP, (uint32_t)(int32_t)-81);
        (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_NR_RSRQ, (uint32_t)(int32_t)-7);
        (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_NR_SINR, (uint32_t)(int32_t)25);
        break;
    case MIPC_NW_GET_REGISTER_STATE_REQ:
        (void)mipc_builder_add_u8(&b, HRIL_MIPC_T_REG_CS_STATE, OPENMIPC_HRIL_REG_HOME);
        (void)mipc_builder_add_u8(&b, HRIL_MIPC_T_REG_CS_RAT, OPENMIPC_HRIL_TECH_LTE);
        (void)mipc_builder_add_u8(&b, HRIL_MIPC_T_REG_PS_STATE, OPENMIPC_HRIL_REG_HOME);
        (void)mipc_builder_add_u8(&b, HRIL_MIPC_T_REG_PS_RAT, OPENMIPC_HRIL_TECH_NR);
        (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_REG_LAC, 0x1122u);
        (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_REG_NR_FLAGS, HRIL_MIPC_NR_FLAG_NR_AVAILABLE);
        (void)mipc_builder_add_cstr(&b, HRIL_MIPC_T_OPER_NUMERIC, "46000");
        break;
    case MIPC_DATA_ACT_CALL_REQ:
        (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_PDP_CID, 1u);
        (void)mipc_builder_add_u8(&b, HRIL_MIPC_T_PDP_ACTIVE, 2u);
        (void)mipc_builder_add_cstr(&b, HRIL_MIPC_T_PDP_PROTO, "IPV4V6");
        (void)mipc_builder_add_cstr(&b, HRIL_MIPC_T_PDP_IFNAME, "ccmni0");
        (void)mipc_builder_add_cstr(&b, HRIL_MIPC_T_PDP_ADDR, "192.0.2.10/24 2001:db8::10/64");
        (void)mipc_builder_add_cstr(&b, HRIL_MIPC_T_PDP_DNS1, "198.51.100.53");
        (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_PDP_MTU, 1500u);
        break;
    case MIPC_DATA_DEACT_CALL_REQ:
        (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_PDP_CID, 1u);
        (void)mipc_builder_add_u8(&b, HRIL_MIPC_T_PDP_ACTIVE, 0u);
        break;
    case MIPC_SMS_SEND_REQ:
        (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_SMS_MSG_REF, 42u);
        break;
    case MIPC_CALL_DIAL_REQ:
        (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_CALL_INDEX, 1u);
        (void)mipc_builder_add_u8(&b, HRIL_MIPC_T_CALL_STATE, OPENMIPC_HRIL_CALL_DIALING);
        (void)mipc_builder_add_u8(&b, HRIL_MIPC_T_CALL_DOMAIN, 1u);
        (void)mipc_builder_add_cstr(&b, HRIL_MIPC_T_CALL_NUMBER, "+15550199");
        break;
    case MIPC_CALL_HANGUP_REQ:
        (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_CALL_INDEX, 1u);
        (void)mipc_builder_add_u8(&b, HRIL_MIPC_T_CALL_STATE, OPENMIPC_HRIL_CALL_DISCONNECTED);
        (void)mipc_builder_add_u8(&b, HRIL_MIPC_T_CALL_DOMAIN, 1u);
        break;
    case MIPC_IMS_GET_REG_STATE_REQ:
        (void)mipc_builder_add_u8(&b, HRIL_MIPC_T_IMS_REG_STATE, 1u);
        (void)mipc_builder_add_u8(&b, HRIL_MIPC_T_IMS_REG_TECH, OPENMIPC_HRIL_IMS_TECH_NR);
        (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_IMS_SRV_FLAGS, 0x0Fu);
        break;
    default:
        break;
    }
    (void)mipc_builder_finish(&b, out_len);
}

static void *mock_mipcd_thread(void *arg)
{
    mock_mipcd_t *m = (mock_mipcd_t *)arg;
    int cfd = -1;
    uint8_t rx[2048], tx[2048];
    bool sent_ind = false;

    while (!atomic_load(&m->stop)) {
        struct pollfd pfds[2];
        nfds_t nfds = 0u;
        pfds[nfds].fd = m->srv_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;
        int cidx = -1;
        if (cfd >= 0) {
            cidx = (int)nfds;
            pfds[nfds].fd = cfd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        int pr = poll(pfds, nfds, 20);
        if (pr <= 0) {
            if (cfd >= 0 && atomic_exchange(&m->drop_once, 0) == 1) {
                close(cfd);
                cfd = -1;
            }
            continue;
        }
        if ((pfds[0].revents & POLLIN) != 0) {
            int nfd = modem_ipc_accept_checked(m->srv_fd, -1, NULL, NULL);
            if (nfd >= 0) {
                if (cfd >= 0) close(cfd);
                cfd = nfd;
                sent_ind = false;
            }
        }
        if (cidx >= 0 && (pfds[cidx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            modem_ipc_hdr_t ih;
            ssize_t r = modem_ipc_recv_frame(cfd, OPENMIPC_IPC_MAGIC, &ih, rx, sizeof(rx));
            if (r <= 0) {
                if (r != -EAGAIN) {
                    close(cfd);
                    cfd = -1;
                }
                continue;
            }
            if (ih.opcode == OPENMIPC_IPC_PING) {
                uint8_t ok = 1u;
                (void)modem_ipc_send_frame(cfd, OPENMIPC_IPC_MAGIC, OPENMIPC_IPC_PING,
                                           MODEM_IPC_FLAG_RESP, ih.seq, &ok, 1u);
            } else if (ih.opcode == OPENMIPC_IPC_SUBSCRIBE_IND) {
                uint8_t ok = 1u;
                (void)modem_ipc_send_frame(cfd, OPENMIPC_IPC_MAGIC, OPENMIPC_IPC_SUBSCRIBE_IND,
                                           MODEM_IPC_FLAG_RESP, ih.seq, &ok, 1u);
            } else if (ih.opcode == OPENMIPC_IPC_RAW_TX) {
                mipc_decoded_msg_t dm;
                if (mipc_decode_frame(rx, ih.payload_len, &dm) == 0) {
                    /* Interleave an unsolicited SMS IND before reply once to verify non-loss */
                    if (!sent_ind) {
                        uint8_t ibuf[256];
                        size_t ilen = 0u;
                        mipc_builder_t ib;
                        (void)mipc_builder_init(&ib, ibuf, sizeof(ibuf), 0u, MIPC_SMS_NEW_IND, MIPC_TXID_UNSOL);
                        (void)mipc_builder_add_cstr(&ib, HRIL_MIPC_T_SMS_PDU, "079101230405F604049101230000");
                        (void)mipc_builder_finish(&ib, &ilen);
                        (void)modem_ipc_send_frame(cfd, OPENMIPC_IPC_MAGIC, OPENMIPC_IPC_IND_EVENT,
                                                   MODEM_IPC_FLAG_EVENT, 0u, ibuf, (uint32_t)ilen);
                        sent_ind = true;
                    }
                    size_t tlen = 0u;
                    build_mock_reply(&dm, tx, sizeof(tx), &tlen);
                    (void)modem_ipc_send_frame(cfd, OPENMIPC_IPC_MAGIC, OPENMIPC_IPC_RAW_TX,
                                               MODEM_IPC_FLAG_RESP, ih.seq, tx, (uint32_t)tlen);
                    atomic_fetch_add(&m->reqs_handled, 1);
                }
            }
            if (cfd >= 0 && atomic_exchange(&m->drop_once, 0) == 1) {
                close(cfd);
                cfd = -1;
            }
        }
    }
    if (cfd >= 0) close(cfd);
    return NULL;
}

typedef struct {
    openmipc_hril_ctx_t *ctx;
    int                  tid;
} worker_arg_t;

static void *tsan_worker(void *arg)
{
    worker_arg_t *w = (worker_arg_t *)arg;
    for (int i = 0; i < 20; i++) {
        uint8_t s = (uint8_t)((w->tid + i) & 1);
        openmipc_hril_signal_t sig;
        openmipc_hril_reg_state_t reg;
        openmipc_hril_sim_info_t sim;
        CHK(openmipc_hril_get_signal_strength(w->ctx, s, &sig) == 0);
        CHK(sig.nr_rsrp == -81);
        CHK(openmipc_hril_get_reg_state(w->ctx, s, &reg) == 0);
        CHK(reg.ps_radio_tech == OPENMIPC_HRIL_TECH_NR && reg.cs_radio_tech == OPENMIPC_HRIL_TECH_LTE);
        CHK(openmipc_hril_get_sim_status(w->ctx, s, &sim) == 0);
        CHK(sim.sim_state == OPENMIPC_HRIL_SIM_READY);
        modem_secure_zero(&sim, sizeof(sim));
    }
    return NULL;
}

static atomic_int g_ind_received = 0;

static void on_test_evt(const openmipc_hril_unsol_evt_t *ev, void *user)
{
    (void)user;
    if (ev && ev->evt_opcode == OPENMIPC_HRIL_EVT_NEW_SMS) {
        atomic_fetch_add(&g_ind_received, 1);
    }
}

static void test_mt_tsan_and_reconnect(const char *tmp_dir)
{
    mock_mipcd_t m;
    char saved_cwd[512];
    bool chdir_used = false;
    memset(&m, 0, sizeof(m));
    saved_cwd[0] = '\0';
    if (strlen(tmp_dir) + 8u >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        if (getcwd(saved_cwd, sizeof(saved_cwd)) != NULL && chdir(tmp_dir) == 0) {
            chdir_used = true;
            snprintf(m.sock_path, sizeof(m.sock_path), "m.sock");
        } else {
            snprintf(m.sock_path, sizeof(m.sock_path), "%s/m.sock", tmp_dir);
        }
    } else {
        snprintf(m.sock_path, sizeof(m.sock_path), "%s/m.sock", tmp_dir);
    }
    m.srv_fd = modem_ipc_listen(m.sock_path, 8);
    CHK(m.srv_fd >= 0);

    pthread_t srv_th;
    CHK(pthread_create(&srv_th, NULL, mock_mipcd_thread, &m) == 0);

    openmipc_hril_config_t cfg;
    openmipc_hril_config_default(&cfg);
    (void)modem_copy_str(cfg.mipc_sock_path, sizeof(cfg.mipc_sock_path), m.sock_path);
    cfg.force_enable = true;
    cfg.rpc_timeout_ms = 2000u;

    openmipc_hril_ctx_t ctx;
    CHK(openmipc_hril_ctx_init(&ctx, &cfg) == 0);
    atomic_store(&g_ind_received, 0);
    openmipc_hril_set_evt_callback(&ctx, on_test_evt, NULL);
    CHK(openmipc_hril_connect(&ctx) == 0);

    /* Full single-thread business state machine */
    int32_t rstate = 0;
    CHK(openmipc_hril_set_radio_power(&ctx, 0u, true, &rstate) == 0 && rstate == 1);

    openmipc_hril_pdp_req_t preq;
    openmipc_hril_pdp_item_t pdp;
    memset(&preq, 0, sizeof(preq));
    preq.cid = 1;
    (void)modem_copy_str(preq.apn, sizeof(preq.apn), "cmnet");
    (void)modem_copy_str(preq.protocol, sizeof(preq.protocol), "IPV4V6");
    CHK(openmipc_hril_setup_data_call(&ctx, 0u, &preq, &pdp) == 0 && pdp.active == 2);
    CHK(openmipc_hril_deactivate_data_call(&ctx, 0u, 1) == 0);

    openmipc_hril_sms_req_t sreq;
    openmipc_hril_sms_resp_t srsp;
    memset(&sreq, 0, sizeof(sreq));
    (void)modem_copy_str(sreq.pdu, sizeof(sreq.pdu), "00110004910123000004C8329BFD06");
    CHK(openmipc_hril_send_sms(&ctx, 0u, &sreq, &srsp) == 0 && srsp.msg_ref == 42);
    CHK(atomic_load(&g_ind_received) >= 1); /* Interleaved IND was preserved! */

    openmipc_hril_call_item_t call;
    CHK(openmipc_hril_dial_call(&ctx, 0u, "+15550199", 0, true, 0, &call) == 0);
    CHK(call.index == 1 && call.state == OPENMIPC_HRIL_CALL_DIALING && call.voice_domain == 1);
    CHK(openmipc_hril_hangup_call(&ctx, 0u, 1, 16, true) == 0);

    /* 4-thread TSan concurrent stress */
    pthread_t workers[4];
    worker_arg_t wargs[4];
    for (int t = 0; t < 4; t++) {
        wargs[t].ctx = &ctx;
        wargs[t].tid = t;
        CHK(pthread_create(&workers[t], NULL, tsan_worker, &wargs[t]) == 0);
    }
    for (int t = 0; t < 4; t++) {
        CHK(pthread_join(workers[t], NULL) == 0);
    }

    /* Simulated disconnect -> Fail-Closed -> clean reconnect */
    atomic_store(&m.drop_once, 1);
    /* Wait briefly for server to drop peer */
    for (int tries = 0; tries < 25; tries++) {
        int32_t tmp_rs = 0;
        if (openmipc_hril_get_radio_power(&ctx, 0u, &tmp_rs) < 0) {
            break;
        }
        usleep(10000);
    }
    CHK(!openmipc_hril_is_connected(&ctx));
    openmipc_hril_signal_t sig;
    CHK(openmipc_hril_get_signal_strength(&ctx, 0u, &sig) == -ENOTCONN);
    CHK(openmipc_hril_connect(&ctx) == 0);
    CHK(openmipc_hril_is_connected(&ctx));
    CHK(openmipc_hril_get_signal_strength(&ctx, 0u, &sig) == 0 && sig.nr_rsrp == -81);

    openmipc_hril_stats_t st;
    openmipc_hril_get_stats(&ctx, &st);
    CHK(st.link_drops >= 1u && st.reconnects >= 1u);

    openmipc_hril_ctx_destroy(&ctx);
    atomic_store(&m.stop, 1);
    CHK(pthread_join(srv_th, NULL) == 0);
    close(m.srv_fd);
    modem_ipc_unlink_sock(m.sock_path);
    if (chdir_used && saved_cwd[0] != '\0') {
        CHK(chdir(saved_cwd) == 0);
    }
}

typedef struct {
    int        srv_fd;
    atomic_int stop;
    atomic_int mode; /* 0=normal+wrap, 1=omit_sim_ids, 2=empty_lists+min_ack, 3=bad_cid_ack */
} adv_mock_t;

static void *adv_mock_thread(void *arg)
{
    adv_mock_t *a = (adv_mock_t *)arg;
    uint8_t rx[2048], tx[2048];
    bool sent_stale = false;

    while (!atomic_load(&a->stop)) {
        struct pollfd pfd;
        pfd.fd = a->srv_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, 20);
        if (pr <= 0) continue;
        if ((pfd.revents & (POLLHUP | POLLERR)) != 0 && (pfd.revents & POLLIN) == 0) {
            break;
        }
        modem_ipc_hdr_t ih;
        ssize_t r = modem_ipc_recv_frame(a->srv_fd, OPENMIPC_IPC_MAGIC, &ih, rx, sizeof(rx));
        if (r <= 0) {
            if (r == -EAGAIN) continue;
            break;
        }
        if (ih.opcode == OPENMIPC_IPC_PING || ih.opcode == OPENMIPC_IPC_SUBSCRIBE_IND) {
            uint8_t ok = 1u;
            (void)modem_ipc_send_frame(a->srv_fd, OPENMIPC_IPC_MAGIC, ih.opcode,
                                       MODEM_IPC_FLAG_RESP, ih.seq, &ok, 1u);
            continue;
        }
        if (ih.opcode != OPENMIPC_IPC_RAW_TX) continue;

        mipc_decoded_msg_t dm;
        if (mipc_decode_frame(rx, ih.payload_len, &dm) != 0) continue;

        /* Once, inject a cross-opcode stale reply from seq-2 (works across uint32 wrap) */
        if (!sent_stale) {
            uint8_t stale_b = 1u;
            (void)modem_ipc_send_frame(a->srv_fd, OPENMIPC_IPC_MAGIC, OPENMIPC_IPC_PING,
                                       MODEM_IPC_FLAG_RESP, ih.seq - 2u, &stale_b, 1u);
            sent_stale = true;
        }

        mipc_builder_t b;
        size_t tlen = 0u;
        int mode = atomic_load(&a->mode);
        uint8_t rsp_slot = dm.hdr.sim_ps_id;
        uint16_t rsp_mid = dm.hdr.msg_id;
        uint32_t rsp_res = 0u;
        if (dm.hdr.msg_id == MIPC_SYS_AT_REQ) {
            if (mode == 5) {
                rsp_mid = MIPC_NW_GET_SIGNAL_REQ; /* P1-30 wrong msg_id */
            } else if (mode == 6) {
                rsp_slot = (uint8_t)(dm.hdr.sim_ps_id ^ 1u); /* P1-30 wrong SIM slot */
            } else if (mode == 7) {
                rsp_res = 7u; /* P1-30 non-zero result */
            }
        }
        (void)mipc_builder_init(&b, tx, sizeof(tx), rsp_slot, rsp_mid, dm.hdr.txid);
        if (dm.hdr.msg_id == MIPC_SYS_AT_REQ && mode == 8) {
            /* B6: omit HRIL_MIPC_T_RESULT completely while carrying baseband string */
        } else if (dm.hdr.msg_id == MIPC_SYS_AT_REQ && mode == 9) {
            (void)mipc_builder_add_cstr(&b, MIPC_T_AT_STR, "NOT OK");
        } else if (dm.hdr.msg_id == MIPC_SYS_AT_REQ && mode == 10) {
            (void)mipc_builder_add_cstr(&b, MIPC_T_AT_STR, "BROKEN_OK");
        } else if (dm.hdr.msg_id == MIPC_SYS_AT_REQ && mode == 11) {
            (void)mipc_builder_add_cstr(&b, MIPC_T_AT_STR, "ERROR: OK");
        } else if (dm.hdr.msg_id == MIPC_SYS_AT_REQ && mode == 12) {
            (void)mipc_builder_add_cstr(&b, MIPC_T_AT_STR, "+CGMR: T800-CANON-OK\r\nOK\r\n");
        } else {
            (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_RESULT, rsp_res);
        }
        switch (dm.hdr.msg_id) {
        case MIPC_SYS_AT_REQ:
            if (mode != 12) {
                (void)mipc_builder_add_cstr(&b, HRIL_MIPC_T_BASEBAND, "T800-P130-BB-1");
            }
            break;
        case MIPC_SYS_GET_RADIO_POWER_REQ:
            (void)mipc_builder_add_u8(&b, HRIL_MIPC_T_RADIO_STATE, 1u);
            break;
        case MIPC_SIM_GET_STATUS_REQ:
            (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_SIM_STATE, OPENMIPC_HRIL_SIM_READY);
            (void)mipc_builder_add_u8(&b, HRIL_MIPC_T_SIM_TYPE, OPENMIPC_HRIL_SIM_TYPE_USIM);
            if (mode != 1) {
                (void)mipc_builder_add_cstr(&b, HRIL_MIPC_T_SIM_ICCID, "8986-STAT-CARD-11");
                (void)mipc_builder_add_cstr(&b, HRIL_MIPC_T_SIM_IMSI, "4600-STAT-USER-11");
            }
            break;
        case MIPC_SIM_GET_IMSI_REQ:
            (void)mipc_builder_add_cstr(&b, HRIL_MIPC_T_SIM_IMSI, "4600-FALL-BACK-77");
            break;
        case MIPC_SIM_GET_ICCID_REQ:
            (void)mipc_builder_add_cstr(&b, HRIL_MIPC_T_SIM_ICCID, "8986-FALL-BACK-88");
            break;
        case MIPC_DATA_GET_CALL_LIST_REQ:
            /* Empty list in mode 2 -> must clear cached ghosts */
            break;
        case MIPC_CALL_GET_LIST_REQ:
            /* Empty list in mode 2 -> must clear cached ghosts */
            break;
        case MIPC_DATA_DEACT_CALL_REQ:
            if (mode == 3) {
                /* Mismatched CID ACK -> must fail closed */
                (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_PDP_CID, 9u);
            }
            /* mode 2: minimal RESULT=0 ACK with no PDP_CID -> must succeed */
            break;
        case MIPC_CALL_HANGUP_REQ:
            if (mode == 3) {
                /* Mismatched index ACK -> must fail closed */
                (void)mipc_builder_add_u32(&b, HRIL_MIPC_T_CALL_INDEX, 7u);
            }
            /* mode 2: minimal RESULT=0 ACK -> must succeed */
            break;
        default:
            break;
        }
        (void)mipc_builder_finish(&b, &tlen);
        (void)modem_ipc_send_frame(a->srv_fd, OPENMIPC_IPC_MAGIC, OPENMIPC_IPC_RAW_TX,
                                   MODEM_IPC_FLAG_RESP, ih.seq, tx, (uint32_t)tlen);
    }
    return NULL;
}

static atomic_int g_radio_unavail_evts = 0;

static void on_adv_evt(const openmipc_hril_unsol_evt_t *ev, void *user)
{
    (void)user;
    if (ev && ev->evt_opcode == OPENMIPC_HRIL_EVT_RADIO_STATE &&
        ev->payload_len == sizeof(openmipc_hril_wrsp_scalar_t)) {
        openmipc_hril_wrsp_scalar_t sc;
        memcpy(&sc, ev->payload, sizeof(sc));
        if (sc.value0 == OPENMIPC_HRIL_RADIO_UNAVAILABLE) {
            atomic_fetch_add(&g_radio_unavail_evts, 1);
        }
    }
}

static void test_wire_parity_and_adversarial_regressions(void)
{
    openmipc_hril_config_t cfg;
    openmipc_hril_config_default(&cfg);
    cfg.force_enable = true;
    cfg.rpc_timeout_ms = 1000u;

    openmipc_hril_ctx_t ctx;
    CHK(openmipc_hril_ctx_init(&ctx, &cfg) == 0);

    uint8_t buf[1024];
    size_t len = 0u;
    mipc_builder_t b;
    openmipc_hril_unsol_evt_t ev;

    /* 1. Transactional Fail-Closed SIM & REG IND + SIM removal PII wipe & empty wire ICCID */
    CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_SIM_STATUS_IND, MIPC_TXID_UNSOL) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_SIM_STATE, OPENMIPC_HRIL_SIM_READY) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_SIM_TYPE, OPENMIPC_HRIL_SIM_TYPE_USIM) == 0);
    CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_SIM_ICCID, "8986-UNIT-CARD-99") == 0);
    CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_SIM_IMSI, "4600-UNIT-USER-99") == 0);
    CHK(mipc_builder_finish(&b, &len) == 0);
    CHK(openmipc_hril_process_mipc_ind(&ctx, buf, len, &ev) == 0);
    CHK(ev.evt_opcode == OPENMIPC_HRIL_EVT_SIM_STATUS);

    /* Malformed SIM IND must NOT mutate cached SIM state */
    CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_SIM_STATUS_IND, MIPC_TXID_UNSOL) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_SIM_STATE, OPENMIPC_HRIL_SIM_NOT_INSERTED) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_SIM_TYPE, 99u) == 0);
    CHK(mipc_builder_finish(&b, &len) == 0);
    CHK(openmipc_hril_process_mipc_ind(&ctx, buf, len, &ev) == -EBADMSG);
    CHK(ctx.slots[0].sim.sim_state == OPENMIPC_HRIL_SIM_READY);
    CHK(strcmp(ctx.slots[0].sim.iccid, "8986-UNIT-CARD-99") == 0);

    /* Valid SIM removal must wipe raw PII AND emit empty wire iccid (not "[UNSET]") */
    CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_SIM_STATUS_IND, MIPC_TXID_UNSOL) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_SIM_STATE, OPENMIPC_HRIL_SIM_NOT_INSERTED) == 0);
    CHK(mipc_builder_finish(&b, &len) == 0);
    CHK(openmipc_hril_process_mipc_ind(&ctx, buf, len, &ev) == 0);
    CHK(ctx.slots[0].sim.sim_state == OPENMIPC_HRIL_SIM_NOT_INSERTED);
    CHK(ctx.slots[0].sim.iccid[0] == '\0' && ctx.slots[0].sim.imsi[0] == '\0');
    {
        openmipc_hril_wrsp_sim_status_t wsim;
        CHK(ev.payload_len == sizeof(wsim));
        memcpy(&wsim, ev.payload, sizeof(wsim));
        CHK(wsim.sim_state == OPENMIPC_HRIL_SIM_NOT_INSERTED && wsim.iccid[0] == '\0');
    }

    /* 2. 3GPP LTE RSSNR [-200, 300] & NR SINR [-230, 500] boundaries */
    {
        openmipc_hril_signal_t sig;
        CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_NW_GET_SIGNAL_REQ, 1u) == 0);
        CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_RESULT, 0u) == 0);
        CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_LTE_RSRP, (uint32_t)(int32_t)-110) == 0);
        CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_LTE_SNR, (uint32_t)(int32_t)-50) == 0);
        CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_NR_SINR, (uint32_t)(int32_t)-230) == 0);
        CHK(mipc_builder_finish(&b, &len) == 0);
        CHK(openmipc_hril_decode_signal_rsp(buf, len, &sig, NULL) == 0);
        CHK(sig.lte_snr == -50 && sig.nr_sinr == -230);

        CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_NW_GET_SIGNAL_REQ, 1u) == 0);
        CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_RESULT, 0u) == 0);
        CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_LTE_SNR, (uint32_t)(int32_t)-201) == 0);
        CHK(mipc_builder_finish(&b, &len) == 0);
        CHK(openmipc_hril_decode_signal_rsp(buf, len, &sig, NULL) == -EBADMSG);

        CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_NW_GET_SIGNAL_REQ, 1u) == 0);
        CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_RESULT, 0u) == 0);
        CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_SIG_NR_SINR, (uint32_t)(int32_t)-231) == 0);
        CHK(mipc_builder_finish(&b, &len) == 0);
        CHK(openmipc_hril_decode_signal_rsp(buf, len, &sig, NULL) == -EBADMSG);
    }

    /* 3. Transactional REG IND, CS/PS domain-tagged EVT_NET_REG, and WFC deregister restore */
    CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_NW_REG_STATE_IND, MIPC_TXID_UNSOL) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_REG_CS_STATE, OPENMIPC_HRIL_REG_HOME) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_REG_CS_RAT, OPENMIPC_HRIL_TECH_GSM) == 0);
    CHK(mipc_builder_finish(&b, &len) == 0);
    CHK(openmipc_hril_process_mipc_ind(&ctx, buf, len, &ev) == 0);
    {
        openmipc_hril_wrsp_reg_status_t wreg;
        CHK(ev.evt_opcode == OPENMIPC_HRIL_EVT_NET_REG && ev.payload_len == sizeof(wreg));
        memcpy(&wreg, ev.payload, sizeof(wreg));
        CHK(wreg.base.ril_request == 1 && wreg.reg_status == OPENMIPC_HRIL_REG_HOME &&
            wreg.radio_technology == OPENMIPC_HRIL_TECH_GSM);
    }

    /* Malformed REG IND must not mutate cached CS state */
    CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_NW_REG_STATE_IND, MIPC_TXID_UNSOL) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_REG_CS_STATE, OPENMIPC_HRIL_REG_DENIED) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_REG_PS_RAT, 99u) == 0);
    CHK(mipc_builder_finish(&b, &len) == 0);
    CHK(openmipc_hril_process_mipc_ind(&ctx, buf, len, &ev) == -EBADMSG);
    CHK(ctx.slots[0].reg.cs_reg_status == OPENMIPC_HRIL_REG_HOME);

    /* PS-only NR IND -> ril_request == 2, then WFC register -> IWLAN -> WFC IDLE restores NR */
    CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_NW_REG_STATE_IND, MIPC_TXID_UNSOL) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_REG_PS_STATE, OPENMIPC_HRIL_REG_HOME) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_REG_PS_RAT, OPENMIPC_HRIL_TECH_NR) == 0);
    CHK(mipc_builder_finish(&b, &len) == 0);
    CHK(openmipc_hril_process_mipc_ind(&ctx, buf, len, &ev) == 0);
    {
        openmipc_hril_wrsp_reg_status_t wreg;
        memcpy(&wreg, ev.payload, sizeof(wreg));
        CHK(wreg.base.ril_request == 2 && wreg.radio_technology == OPENMIPC_HRIL_TECH_NR);
    }
    {
        wfc_snapshot_t ws;
        memset(&ws, 0, sizeof(ws));
        ws.state = WFC_STATE_REGISTERED;
        ws.cell_rat = WFC_RAT_IWLAN;
        CHK(openmipc_hril_update_wfc_snapshot(&ctx, 0u, &ws) == 0);
        CHK(ctx.slots[0].reg.ps_radio_tech == OPENMIPC_HRIL_TECH_IWLAN);
        CHK(ctx.slots[0].xcap_wfc.ims_reg_tech == OPENMIPC_HRIL_IMS_TECH_IWLAN);
        ws.state = WFC_STATE_IDLE;
        ws.cell_rat = WFC_RAT_NR;
        CHK(openmipc_hril_update_wfc_snapshot(&ctx, 0u, &ws) == 0);
        CHK(ctx.slots[0].reg.ps_radio_tech == OPENMIPC_HRIL_TECH_NR);
        CHK(ctx.slots[0].xcap_wfc.ims_registered == 0 && ctx.slots[0].xcap_wfc.ims_reg_tech == 0);
    }

    /* 4. EVT_DATA_CALL 2168B, CS EVT_CALL_STATE {in_call,domain}, EVT_IMS_CALL_STATE 1304B */
    CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_DATA_CALL_LIST_IND, MIPC_TXID_UNSOL) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_PDP_CID, 1u) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_PDP_ACTIVE, 2u) == 0);
    CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_PDP_PROTO, "IPV4V6") == 0);
    CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_PDP_IFNAME, "ccmni0") == 0);
    CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_PDP_ADDR, "192.0.2.2/24") == 0);
    CHK(mipc_builder_finish(&b, &len) == 0);
    CHK(openmipc_hril_process_mipc_ind(&ctx, buf, len, &ev) == 0);
    CHK(ev.evt_opcode == OPENMIPC_HRIL_EVT_DATA_CALL &&
        ev.payload_len == sizeof(openmipc_hril_wrsp_pdp_list_t));

    /* CS ACTIVE -> in_call=1, domain=0; CS DISCONNECTED -> in_call=0, domain=0 */
    CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_CALL_STATUS_IND, MIPC_TXID_UNSOL) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_CALL_INDEX, 1u) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_CALL_STATE, OPENMIPC_HRIL_CALL_ACTIVE) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_CALL_DOMAIN, 0u) == 0);
    CHK(mipc_builder_finish(&b, &len) == 0);
    CHK(openmipc_hril_process_mipc_ind(&ctx, buf, len, &ev) == 0);
    {
        openmipc_hril_wrsp_scalar_t sc;
        CHK(ev.evt_opcode == OPENMIPC_HRIL_EVT_CALL_STATE && ev.payload_len == sizeof(sc));
        memcpy(&sc, ev.payload, sizeof(sc));
        CHK(sc.value0 == 1 && sc.value1 == 0);
    }
    CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_CALL_STATUS_IND, MIPC_TXID_UNSOL) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_CALL_INDEX, 1u) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_CALL_STATE, OPENMIPC_HRIL_CALL_DISCONNECTED) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_CALL_DOMAIN, 0u) == 0);
    CHK(mipc_builder_finish(&b, &len) == 0);
    CHK(openmipc_hril_process_mipc_ind(&ctx, buf, len, &ev) == 0);
    {
        openmipc_hril_wrsp_scalar_t sc;
        CHK(ev.evt_opcode == OPENMIPC_HRIL_EVT_CALL_STATE && ev.payload_len == sizeof(sc));
        memcpy(&sc, ev.payload, sizeof(sc));
        CHK(sc.value0 == 0 && sc.value1 == 0);
    }

    /* IMS incoming call #2 -> EVT_IMS_CALL_STATE 1304B + OP_IMS_ANSWER(0/3) & OP_IMS_REJECT(0) resolve idx=2 */
    CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_CALL_STATUS_IND, MIPC_TXID_UNSOL) == 0);
    CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_CALL_INDEX, 2u) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_CALL_DIR, 1u) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_CALL_STATE, OPENMIPC_HRIL_CALL_INCOMING) == 0);
    CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_CALL_DOMAIN, 1u) == 0);
    CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_CALL_NUMBER, "+15550122") == 0);
    CHK(mipc_builder_finish(&b, &len) == 0);
    CHK(openmipc_hril_process_mipc_ind(&ctx, buf, len, &ev) == 0);
    CHK(ev.evt_opcode == OPENMIPC_HRIL_EVT_IMS_CALL_STATE &&
        ev.payload_len == sizeof(openmipc_hril_wrsp_call_list_t));

    {
        openmipc_hril_sc_hdr24_t rq, rs;
        openmipc_hril_wreq_ims_reject_t rj;
        openmipc_hril_req_base_t ans_b;
        uint8_t rbuf[64];
        openmipc_hril_wrsp_scalar_t sc;

        memset(&rq, 0, sizeof(rq));
        rq.magic = OPENMIPC_HRIL_SC_MAGIC;
        rq.version = OPENMIPC_HRIL_SC_VERSION;
        rq.subsys = OPENMIPC_HRIL_SC_SUBSYS_RIL;
        rq.opcode = OPENMIPC_HRIL_OP_IMS_REJECT;
        rq.flags = OPENMIPC_HRIL_SC_FLAG_REQ;
        rq.payload_len = (uint32_t)sizeof(rj);
        memset(&rj, 0, sizeof(rj));
        rj.call_index = 0;
        rj.reason = 0;
        CHK(openmipc_hril_dispatch_sc_frame(&ctx, &rq, (const uint8_t *)&rj, &rs, rbuf, sizeof(rbuf)) == -ENOTCONN);
        memcpy(&sc, rbuf, sizeof(sc));
        CHK(sc.value0 == 2);

        rq.opcode = OPENMIPC_HRIL_OP_IMS_ANSWER;
        rq.payload_len = (uint32_t)sizeof(ans_b);
        memset(&ans_b, 0, sizeof(ans_b));
        ans_b.arg0 = 0; /* callType=VOICE */
        CHK(openmipc_hril_dispatch_sc_frame(&ctx, &rq, (const uint8_t *)&ans_b, &rs, rbuf, sizeof(rbuf)) == -ENOTCONN);
        memcpy(&sc, rbuf, sizeof(sc));
        CHK(sc.value0 == 2);

        ans_b.arg0 = 3; /* callType=VT */
        CHK(openmipc_hril_dispatch_sc_frame(&ctx, &rq, (const uint8_t *)&ans_b, &rs, rbuf, sizeof(rbuf)) == -ENOTCONN);
        memcpy(&sc, rbuf, sizeof(sc));
        CHK(sc.value0 == 2);
    }

    /* 5. Multi-item PDP (with 16B len==0 array descriptor) & Multi-item Call list decoders */
    {
        openmipc_hril_pdp_item_t pdps[OPENMIPC_HRIL_MAX_PDP_ITEMS];
        size_t cnt = 99u;
        CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_DATA_GET_CALL_LIST_REQ, 1u) == 0);
        CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_RESULT, 0u) == 0);
        mipc_tlv_array_desc_t adesc;
        memset(&adesc, 0, sizeof(adesc));
        adesc.elem_count = 2u;
        CHK(mipc_builder_add_array_desc(&b, 0x005Fu, &adesc) == 0);
        CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_PDP_CID, 1u) == 0);
        CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_PDP_ACTIVE, 2u) == 0);
        CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_PDP_IFNAME, "ccmni0") == 0);
        CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_PDP_ADDR, "192.0.2.10/24") == 0);
        CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_PDP_CID, 2u) == 0);
        CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_PDP_ACTIVE, 2u) == 0);
        CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_PDP_IFNAME, "ccmni1") == 0);
        CHK(mipc_builder_add_cstr(&b, HRIL_MIPC_T_PDP_ADDR, "2001:db8::20/64") == 0);
        CHK(mipc_builder_finish(&b, &len) == 0);
        CHK(openmipc_hril_decode_pdp_list_rsp(buf, len, pdps, OPENMIPC_HRIL_MAX_PDP_ITEMS, &cnt, NULL) == 0);
        CHK(cnt == 2u && pdps[0].cid == 1 && strcmp(pdps[0].net_port_name, "ccmni0") == 0 &&
            pdps[1].cid == 2 && strcmp(pdps[1].net_port_name, "ccmni1") == 0);

        openmipc_hril_call_item_t calls[OPENMIPC_HRIL_MAX_CALL_ITEMS];
        cnt = 99u;
        CHK(mipc_builder_init(&b, buf, sizeof(buf), 0u, MIPC_CALL_GET_LIST_REQ, 1u) == 0);
        CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_RESULT, 0u) == 0);
        CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_CALL_INDEX, 1u) == 0);
        CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_CALL_STATE, OPENMIPC_HRIL_CALL_ACTIVE) == 0);
        CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_CALL_DOMAIN, 0u) == 0);
        CHK(mipc_builder_add_u32(&b, HRIL_MIPC_T_CALL_INDEX, 2u) == 0);
        CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_CALL_STATE, OPENMIPC_HRIL_CALL_HOLDING) == 0);
        CHK(mipc_builder_add_u8(&b, HRIL_MIPC_T_CALL_DOMAIN, 1u) == 0);
        CHK(mipc_builder_finish(&b, &len) == 0);
        CHK(openmipc_hril_decode_call_list_rsp(buf, len, calls, OPENMIPC_HRIL_MAX_CALL_ITEMS, &cnt, NULL) == 0);
        CHK(cnt == 2u && calls[0].index == 1 && calls[0].voice_domain == 0 &&
            calls[1].index == 2 && calls[1].voice_domain == 1);
    }

    /* 6. openmipc_hril_recv_sc_frame rejects unexpected SCM_RIGHTS fd with zero fd leak */
    {
        int sp[2], pfd[2];
        CHK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sp) == 0);
        CHK(pipe(pfd) == 0);
        int fd_before_cmsg = count_open_fds();

        openmipc_hril_sc_hdr24_t h;
        memset(&h, 0, sizeof(h));
        h.magic = OPENMIPC_HRIL_SC_MAGIC;
        h.version = OPENMIPC_HRIL_SC_VERSION;
        h.subsys = OPENMIPC_HRIL_SC_SUBSYS_RIL;
        h.opcode = OPENMIPC_HRIL_OP_HELLO;
        h.flags = OPENMIPC_HRIL_SC_FLAG_REQ;

        struct iovec iov = { .iov_base = &h, .iov_len = sizeof(h) };
        union {
            char buf[CMSG_SPACE(sizeof(int))];
            struct cmsghdr align;
        } u;
        memset(&u, 0, sizeof(u));
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1u;
        msg.msg_control = u.buf;
        msg.msg_controllen = sizeof(u.buf);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cm), &pfd[0], sizeof(int));

        CHK(sendmsg(sp[0], &msg, 0) == (ssize_t)sizeof(h));
        openmipc_hril_sc_hdr24_t rh;
        uint8_t rpay[32];
        CHK(openmipc_hril_recv_sc_frame(sp[1], &rh, rpay, sizeof(rpay)) == -EBADMSG);
        CHK(count_open_fds() == fd_before_cmsg);

        close(pfd[0]); close(pfd[1]);
        close(sp[0]); close(sp[1]);
    }

    /* 7. Sequence wraparound + cross-opcode stale reply skip + LINK_EVENT(0) + IMSI/ICCID fallback + ghost clear */
    {
        int sp[2];
        CHK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sp) == 0);
        CHK(fcntl(sp[1], F_SETFL, O_NONBLOCK) == 0);
        adv_mock_t am;
        memset(&am, 0, sizeof(am));
        am.srv_fd = sp[0];
        pthread_t th;
        CHK(pthread_create(&th, NULL, adv_mock_thread, &am) == 0);

        atomic_store(&g_radio_unavail_evts, 0);
        openmipc_hril_set_evt_callback(&ctx, on_adv_evt, NULL);
        pthread_mutex_lock(&ctx.lock);
        ctx.mipc_fd = sp[1];
        ctx.connected = true;
        ctx.modem_link_up = true;
        ctx.ever_connected = true;
        ctx.next_seq = 0xFFFFFFFEu;
        pthread_mutex_unlock(&ctx.lock);

        int32_t rs = 0;
        CHK(openmipc_hril_get_radio_power(&ctx, 0u, &rs) == 0 && rs == 1); /* seq 0xFFFFFFFE */
        CHK(openmipc_hril_get_radio_power(&ctx, 0u, &rs) == 0 && rs == 1); /* seq 0xFFFFFFFF */
        CHK(openmipc_hril_get_radio_power(&ctx, 0u, &rs) == 0 && rs == 1); /* seq 1 (wrapped!) */

        /* IMSI/ICCID fallback when status response omits IDs */
        atomic_store(&am.mode, 1);
        char idbuf[64];
        CHK(openmipc_hril_get_sim_imsi(&ctx, 0u, false, idbuf, sizeof(idbuf)) == 0);
        CHK(strcmp(idbuf, "4600-FALL-BACK-77") == 0);
        CHK(openmipc_hril_get_sim_iccid(&ctx, 0u, false, idbuf, sizeof(idbuf)) == 0);
        CHK(strcmp(idbuf, "8986-FALL-BACK-88") == 0);

        /* Empty list clears cached ghosts; minimal RESULT=0 ACK succeeds; mismatched CID/idx fails */
        atomic_store(&am.mode, 2);
        openmipc_hril_pdp_item_t pdps[OPENMIPC_HRIL_MAX_PDP_ITEMS];
        openmipc_hril_call_item_t calls[OPENMIPC_HRIL_MAX_CALL_ITEMS];
        size_t cnt = 99u;
        CHK(openmipc_hril_get_data_call_list(&ctx, 0u, pdps, OPENMIPC_HRIL_MAX_PDP_ITEMS, &cnt) == 0 && cnt == 0u);
        CHK(ctx.slots[0].pdp_count == 0u);
        cnt = 99u;
        CHK(openmipc_hril_get_call_list(&ctx, 0u, false, calls, OPENMIPC_HRIL_MAX_CALL_ITEMS, &cnt) == 0 && cnt == 0u);
        CHK(ctx.slots[0].call_count == 0u);
        CHK(openmipc_hril_deactivate_data_call(&ctx, 0u, 1) == 0);
        CHK(openmipc_hril_hangup_call(&ctx, 0u, 2, 16, true) == 0);

        atomic_store(&am.mode, 3);
        CHK(openmipc_hril_deactivate_data_call(&ctx, 0u, 1) == -EBADMSG);
        CHK(openmipc_hril_hangup_call(&ctx, 0u, 2, 16, true) == -EBADMSG);

        /* P1-30: GET_BASEBAND validates AT response msg_id, SIM slot, and result code */
        {
            openmipc_hril_sc_hdr24_t qh, rh;
            openmipc_hril_req_base_t qb;
            uint8_t rpay[256];
            openmipc_hril_wrsp_string_t out_s;

            memset(&qh, 0, sizeof(qh));
            memset(&qb, 0, sizeof(qb));
            qh.magic = OPENMIPC_HRIL_SC_MAGIC;
            qh.version = OPENMIPC_HRIL_SC_VERSION;
            qh.subsys = OPENMIPC_HRIL_SC_SUBSYS_RIL;
            qh.opcode = OPENMIPC_HRIL_OP_GET_BASEBAND;
            qh.flags = OPENMIPC_HRIL_SC_FLAG_REQ;
            qh.seq_id = 501u;
            qh.payload_len = (uint32_t)sizeof(qb);
            qb.slot_id = 0;
            qb.ril_serial = 91;
            qb.ril_request = 50;

            atomic_store(&am.mode, 4);
            CHK(openmipc_hril_dispatch_sc_frame(&ctx, &qh, (const uint8_t *)&qb,
                                                &rh, rpay, sizeof(rpay)) == 0);
            memcpy(&out_s, rpay, sizeof(out_s));
            CHK(strcmp(out_s.text, "T800-P130-BB-1") == 0);

            atomic_store(&am.mode, 5); /* wrong msg_id */
            CHK(openmipc_hril_dispatch_sc_frame(&ctx, &qh, (const uint8_t *)&qb,
                                                &rh, rpay, sizeof(rpay)) == -EBADMSG);
            memcpy(&out_s, rpay, sizeof(out_s));
            CHK(out_s.text[0] == '\0');

            atomic_store(&am.mode, 6); /* wrong SIM slot */
            CHK(openmipc_hril_dispatch_sc_frame(&ctx, &qh, (const uint8_t *)&qb,
                                                &rh, rpay, sizeof(rpay)) == -EBADMSG);
            memcpy(&out_s, rpay, sizeof(out_s));
            CHK(out_s.text[0] == '\0');

            atomic_store(&am.mode, 7); /* non-zero RESULT */
            CHK(openmipc_hril_dispatch_sc_frame(&ctx, &qh, (const uint8_t *)&qb,
                                                &rh, rpay, sizeof(rpay)) == -EIO);
            memcpy(&out_s, rpay, sizeof(out_s));
            CHK(out_s.text[0] == '\0');

            /* B6: missing result TLV and AT substring false positives must fail closed with empty text */
            atomic_store(&am.mode, 8); /* missing RESULT TLV */
            CHK(openmipc_hril_dispatch_sc_frame(&ctx, &qh, (const uint8_t *)&qb,
                                                &rh, rpay, sizeof(rpay)) == -EBADMSG);
            memcpy(&out_s, rpay, sizeof(out_s));
            CHK(out_s.text[0] == '\0');

            atomic_store(&am.mode, 9); /* AT "NOT OK" */
            CHK(openmipc_hril_dispatch_sc_frame(&ctx, &qh, (const uint8_t *)&qb,
                                                &rh, rpay, sizeof(rpay)) == -EIO);
            memcpy(&out_s, rpay, sizeof(out_s));
            CHK(out_s.text[0] == '\0');

            atomic_store(&am.mode, 10); /* AT "BROKEN_OK" */
            CHK(openmipc_hril_dispatch_sc_frame(&ctx, &qh, (const uint8_t *)&qb,
                                                &rh, rpay, sizeof(rpay)) == -EIO);
            memcpy(&out_s, rpay, sizeof(out_s));
            CHK(out_s.text[0] == '\0');

            atomic_store(&am.mode, 11); /* AT "ERROR: OK" */
            CHK(openmipc_hril_dispatch_sc_frame(&ctx, &qh, (const uint8_t *)&qb,
                                                &rh, rpay, sizeof(rpay)) == -EIO);
            memcpy(&out_s, rpay, sizeof(out_s));
            CHK(out_s.text[0] == '\0');

            atomic_store(&am.mode, 12); /* canonical multi-line AT OK */
            CHK(openmipc_hril_dispatch_sc_frame(&ctx, &qh, (const uint8_t *)&qb,
                                                &rh, rpay, sizeof(rpay)) == 0);
            memcpy(&out_s, rpay, sizeof(out_s));
            CHK(strcmp(out_s.text, "+CGMR: T800-CANON-OK") == 0);
        }

        /* Inject LINK_EVENT(0) -> must set radio UNAVAILABLE and emit EVT_RADIO_STATE */
        uint8_t link_down = 0u;
        CHK(modem_ipc_send_frame(sp[0], OPENMIPC_IPC_MAGIC, OPENMIPC_IPC_LINK_EVENT,
                                 MODEM_IPC_FLAG_EVENT, 0u, &link_down, 1u) == 0);
        CHK(openmipc_hril_drain_mipc_events(&ctx) == 0);
        CHK(atomic_load(&g_radio_unavail_evts) >= 2);
        CHK(ctx.slots[0].radio_state == OPENMIPC_HRIL_RADIO_UNAVAILABLE &&
            ctx.slots[1].radio_state == OPENMIPC_HRIL_RADIO_UNAVAILABLE);

        openmipc_hril_disconnect(&ctx);
        atomic_store(&am.stop, 1);
        CHK(pthread_join(th, NULL) == 0);
        close(sp[0]);
    }

    openmipc_hril_ctx_destroy(&ctx);
}

int main(int argc, char **argv)
{
    const char *tmp_dir = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : ".";
    (void)mkdir(tmp_dir, 0755);

    int fd_before = count_open_fds();
    test_abi_layouts();
    test_isolation_flag_and_redaction(tmp_dir);
    test_codecs_and_abi_projections();
    test_wire_parity_and_adversarial_regressions();
    test_fuzz_20000_rounds();
    test_mt_tsan_and_reconnect(tmp_dir);
    int fd_after = count_open_fds();

    CHK(fd_before > 0 && fd_after == fd_before);
    unsigned long c = atomic_load(&g_checks);
    unsigned long f = atomic_load(&g_fails);
    if (f != 0ul) {
        fprintf(stderr, "HRIL_ADAPTER_UNIT_SUITE_FAIL checks=%lu fails=%lu fd_delta=%d\n",
                c, f, fd_after - fd_before);
        return 1;
    }
    printf("HRIL_ADAPTER_UNIT_SUITE_PASS checks=%lu fuzz=%u fd_delta=%d\n",
           c, FUZZ_ROUNDS, fd_after - fd_before);
    return 0;
}
