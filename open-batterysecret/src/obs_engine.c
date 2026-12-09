/* SPDX-License-Identifier: Apache-2.0 */
/*
 * obs_engine.c - Independent event-driven charging authentication and
 * USB-PD PPS safety guardrail state machine for XRING O1.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "obs_engine.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Verified UVDM command IDs from OS4 mca_pd_auth / ex_pd_protocol */
enum {
    OBS_UVDM_DISCONNECT          = 0,
    OBS_UVDM_CHARGER_VERSION     = 1,
    OBS_UVDM_CHARGER_TEMP        = 2,
    OBS_UVDM_CHARGER_VOLTAGE     = 3,
    OBS_UVDM_SESSION_SEED        = 4,
    OBS_UVDM_AUTHENTICATION      = 5,
    OBS_UVDM_VERIFIED            = 6,
    OBS_UVDM_REMOVE_COMPENSATION = 7,
    OBS_UVDM_REVERSE_AUTHEN      = 8,
    OBS_UVDM_CONNECT             = 9,
    OBS_UVDM_CMD_NAK_BASE        = 100
};

typedef enum {
    OBS_VDM_OK = 0,
    OBS_VDM_DISCONNECTED = -1,
    OBS_VDM_NAK = -2,
    OBS_VDM_TIMEOUT = -3,
    OBS_VDM_IO_ERR = -4
} obs_vdm_rc_t;

static void default_sleep_ms(uint32_t ms, void *user)
{
    (void)user;
    if (ms == 0u) {
        return;
    }
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000u);
    req.tv_nsec = (long)((ms % 1000u) * 1000000UL);
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {
        /* resume sleep */
    }
}

static int engine_random(obs_engine_t *eng, uint8_t *buf, size_t len)
{
    if (eng->cfg.rng_fn) {
        return eng->cfg.rng_fn(buf, len, eng->cfg.rng_user);
    }
    return obs_fill_random(buf, len);
}

static void engine_sleep_ms(obs_engine_t *eng, uint32_t ms)
{
    if (ms == 0u) {
        return;
    }
    if (eng->cfg.sleep_ms_fn) {
        eng->cfg.sleep_ms_fn(ms, eng->cfg.sleep_user);
        return;
    }
    default_sleep_ms(ms, NULL);
}

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}

void obs_config_init_defaults(obs_config_t *cfg)
{
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->sysroot = "/";
    cfg->fg_mode = OBS_FG_MODE_AUTO;
    cfg->mi_probe_zero_key = true;
    cfg->remove_current_compensation = true;
    cfg->reverse_authentication = false;
    cfg->enable_mi_dr_swap = true;
    cfg->enable_generic_pps = true;
    cfg->div4_min_volt_mv = 18000u;
    cfg->div4_min_power_w = 45u;
    cfg->div4_uncapped_curr_ma = 4200u;
    cfg->div4_ocp_min_curr_ma = 3000u;
    cfg->div4_ocp_fcc_deduct_ma = 800u;
    cfg->div4_max_fcc_ma = 15600u;
    cfg->fg_digest_wait_ms = 450u;
    cfg->vdm_poll_interval_ms = 10u;
    cfg->dr_swap_poll_interval_ms = 100u;
    cfg->debounce_ms = 80u;
    cfg->forced_pd_slot = -1;
    cfg->verbose = false;
}

void obs_engine_init(obs_engine_t *eng, const obs_config_t *cfg, const obs_keyset_t *keys)
{
    if (!eng) {
        return;
    }
    memset(eng, 0, sizeof(*eng));
    if (cfg) {
        eng->cfg = *cfg;
    } else {
        obs_config_init_defaults(&eng->cfg);
    }
    if (!eng->cfg.sysroot || eng->cfg.sysroot[0] == '\0') {
        eng->cfg.sysroot = "/";
    }
    if (keys) {
        eng->keys = *keys;
    }
}

void obs_engine_destroy(obs_engine_t *eng)
{
    if (!eng) {
        return;
    }
    obs_keyset_zero(&eng->keys);
}

const char *obs_action_name(obs_action_t act)
{
    switch (act) {
    case OBS_ACT_NONE:               return "NONE";
    case OBS_ACT_DISCONNECTED:       return "DISCONNECTED";
    case OBS_ACT_FG_AUTH_ONLY:       return "FG_AUTH_ONLY";
    case OBS_ACT_MI_VDM_KEYED_OK:    return "MI_VDM_KEYED_OK";
    case OBS_ACT_MI_VDM_PROBE_OK:    return "MI_VDM_PROBE_OK";
    case OBS_ACT_MI_VDM_FAILED:      return "MI_VDM_FAILED";
    case OBS_ACT_MI_VDM_CMD4_NAK:    return "MI_VDM_CMD4_NAK";
    case OBS_ACT_PPS_DIV4_FULL:      return "PPS_DIV4_FULL";
    case OBS_ACT_PPS_DIV4_OCP_GUARD: return "PPS_DIV4_OCP_GUARD";
    case OBS_ACT_PPS_DIV2_UNBLOCK:   return "PPS_DIV2_UNBLOCK";
    case OBS_ACT_FIXED_PD_UNBLOCK:   return "FIXED_PD_UNBLOCK";
    case OBS_ACT_BUSY_DEFER:         return "BUSY_DEFER";
    case OBS_ACT_MI_ALREADY_VERIFIED: return "MI_ALREADY_VERIFIED";
    case OBS_ACT_SOC_GUARD_BLOCK:    return "SOC_GUARD_BLOCK";
    default:                         return "UNKNOWN";
    }
}

uint32_t obs_calc_ocp_guarded_fcc_ma(uint32_t max_adp_curr_ma,
                                     uint32_t deduct_ma,
                                     uint32_t max_fcc_ma)
{
    uint64_t raw_fcc = (uint64_t)max_adp_curr_ma * 4ULL;
    uint64_t guarded = (raw_fcc > (uint64_t)deduct_ma) ? (raw_fcc - (uint64_t)deduct_ma) : 2000ULL;
    if (guarded < 2000ULL) {
        guarded = 2000ULL;
    }
    if (max_fcc_ma > 0u && guarded > (uint64_t)max_fcc_ma) {
        guarded = (uint64_t)max_fcc_ma;
    }
    return (uint32_t)guarded;
}

static bool verify_fg_hmac_once(obs_engine_t *eng)
{
    uint8_t challenge[OBS_FG_CHALLENGE_SIZE];
    uint8_t bq_digest[OBS_SHA256_DIGEST_SIZE];
    uint8_t expected[OBS_SHA256_DIGEST_SIZE];
    char challenge_hex[(OBS_FG_CHALLENGE_SIZE * 2u) + 2u];
    char resp_buf[128];
    bool matched = false;

    memset(challenge, 0, sizeof(challenge));
    memset(bq_digest, 0, sizeof(bq_digest));
    memset(expected, 0, sizeof(expected));

    if (engine_random(eng, challenge, sizeof(challenge)) != 0) {
        goto cleanup;
    }
    if (obs_hex_encode(challenge, sizeof(challenge), challenge_hex, sizeof(challenge_hex)) != 0) {
        goto cleanup;
    }

    /* Single-cell master fuelgauge index = 0 (ignore failure if node absent) */
    (void)obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_FG_VERIFY_SLAVE, 0, &eng->io);

    if (obs_sysfs_write_str(eng->cfg.sysroot, OBS_PATH_FG_VERIFY_DIGEST,
                            challenge_hex, &eng->io) != 0) {
        goto cleanup;
    }

    engine_sleep_ms(eng, eng->cfg.fg_digest_wait_ms);

    int rrc = obs_sysfs_read_str(eng->cfg.sysroot, OBS_PATH_FG_VERIFY_DIGEST,
                                 resp_buf, sizeof(resp_buf), &eng->io);
    /*
     * On real hardware bq27z561 computes the digest synchronously during write();
     * on virtual sysfs test fixtures allow a brief bounded wait if responder has not
     * yet replaced the echoed challenge string or transient ENODATA occurred.
     */
    for (unsigned int retry = 0u;
         retry < 10u && (rrc == -ENODATA || rrc == -EAGAIN ||
                         (rrc == 0 && strcmp(resp_buf, challenge_hex) == 0));
         ++retry) {
        engine_sleep_ms(eng, 5u);
        rrc = obs_sysfs_read_str(eng->cfg.sysroot, OBS_PATH_FG_VERIFY_DIGEST,
                                 resp_buf, sizeof(resp_buf), &eng->io);
    }
    if (rrc != 0) {
        goto cleanup;
    }

    if (obs_hex_decode(resp_buf, bq_digest, OBS_SHA256_DIGEST_SIZE) != 0) {
        goto cleanup;
    }

    for (uint32_t s = 0u; s < OBS_MAX_FG_KEYS; ++s) {
        if (!eng->keys.fg_key_valid[s]) {
            continue;
        }
        obs_hmac_sha256(eng->keys.fg_keys[s], OBS_SHA256_DIGEST_SIZE,
                        challenge, sizeof(challenge), expected);
        if (obs_ct_memcmp(expected, bq_digest, OBS_SHA256_DIGEST_SIZE) == 0) {
            matched = true;
            break;
        }
    }

cleanup:
    obs_secure_zero(challenge, sizeof(challenge));
    obs_secure_zero(bq_digest, sizeof(bq_digest));
    obs_secure_zero(expected, sizeof(expected));
    obs_secure_zero(challenge_hex, sizeof(challenge_hex));
    obs_secure_zero(resp_buf, sizeof(resp_buf));
    return matched;
}

int obs_engine_ensure_fg_auth(obs_engine_t *eng)
{
    if (!eng) {
        return -EINVAL;
    }

    int64_t cur_auth = 0;
    if (obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_FG_AUTHENTIC, &cur_auth, &eng->io) == 0 &&
        cur_auth == 1) {
        eng->st.fg_auth_done = true;
        return 0;
    }

    bool do_hmac = false;
    if (eng->cfg.fg_mode == OBS_FG_MODE_STRICT_HMAC) {
        do_hmac = true;
    } else if (eng->cfg.fg_mode == OBS_FG_MODE_AUTO && eng->keys.fg_key_count > 0u) {
        do_hmac = true;
    }

    if (!do_hmac) {
        int rc = obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_FG_AUTHENTIC, 1, &eng->io);
        if (rc == 0) {
            eng->st.fg_auth_done = true;
            eng->st.fg_auth_soft_count++;
        } else {
            eng->st.fg_auth_fail_count++;
        }
        return rc;
    }

    if (eng->keys.fg_key_count == 0u) {
        eng->st.fg_auth_fail_count++;
        return -EACCES;
    }

    for (unsigned int attempt = 0u; attempt < 4u; ++attempt) {
        if (verify_fg_hmac_once(eng)) {
            int rc = obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_FG_AUTHENTIC, 1, &eng->io);
            if (rc == 0) {
                eng->st.fg_auth_done = true;
                eng->st.fg_auth_hmac_count++;
                return 0;
            }
            eng->st.fg_auth_fail_count++;
            return rc;
        }
    }

    (void)obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_FG_AUTHENTIC, 0, &eng->io);
    eng->st.fg_auth_fail_count++;
    return -EACCES;
}

static int parse_vdm_response(const char *raw, int *out_cmd, char *out_payload, size_t payload_cap)
{
    if (!raw || !out_cmd || !out_payload || payload_cap < 2u) {
        return -EINVAL;
    }
    out_payload[0] = '\0';

    if (raw[0] < '0' || raw[0] > '9') {
        return -EINVAL;
    }
    char *end = NULL;
    errno = 0;
    long cmd_val = strtol(raw, &end, 10);
    if (errno != 0 || end == raw || cmd_val < 0 || cmd_val > 1000) {
        return -EINVAL;
    }
    if (*end != '\0' && *end != ',') {
        return -EINVAL;
    }
    *out_cmd = (int)cmd_val;

    if (*end == ',') {
        const char *p = end + 1;
        size_t plen = strlen(p);
        if (plen >= payload_cap) {
            plen = payload_cap - 1u;
        }
        memcpy(out_payload, p, plen);
        out_payload[plen] = '\0';
    }
    return 0;
}

static obs_vdm_rc_t send_and_wait_vdm_cmd(obs_engine_t *eng, int cmd,
                                          const char *cmd_wire_str,
                                          uint32_t timeout_ms,
                                          char *resp_payload, size_t resp_cap)
{
    char buf[128];
    int cur_cmd = 0;

    if (resp_payload && resp_cap > 0u) {
        resp_payload[0] = '\0';
    }

    /* Pre-check: ensure UVDM channel is connected (state != 0) */
    uint32_t ready_retries = (cmd == OBS_UVDM_CHARGER_VERSION) ? 20u : 4u;
    uint32_t ready_wait_ms = (eng->cfg.vdm_poll_interval_ms > (UINT32_MAX / 2u))
                                 ? UINT32_MAX
                                 : (eng->cfg.vdm_poll_interval_ms * 2u);
    bool ready = false;
    for (uint32_t i = 0u; i < ready_retries; ++i) {
        int rrc = obs_sysfs_read_str(eng->cfg.sysroot, OBS_PATH_PD_VDM_CMD,
                                     buf, sizeof(buf), &eng->io);
        if (rrc == -ENODATA || rrc == -EAGAIN) {
            engine_sleep_ms(eng, ready_wait_ms);
            continue;
        }
        if (rrc != 0) {
            return OBS_VDM_IO_ERR;
        }
        char dummy[96];
        if (parse_vdm_response(buf, &cur_cmd, dummy, sizeof(dummy)) == 0 && cur_cmd != 0) {
            ready = true;
            break;
        }
        engine_sleep_ms(eng, ready_wait_ms);
    }
    if (!ready) {
        return OBS_VDM_DISCONNECTED;
    }

    if (obs_sysfs_write_str(eng->cfg.sysroot, OBS_PATH_PD_VDM_CMD,
                            cmd_wire_str, &eng->io) != 0) {
        return OBS_VDM_IO_ERR;
    }

    uint64_t start_ms = monotonic_ms();
    uint32_t max_iters = (eng->cfg.vdm_poll_interval_ms > 0u)
                             ? ((timeout_ms / eng->cfg.vdm_poll_interval_ms) + 2u)
                             : 2000u;
    if (max_iters > 2000u) {
        max_iters = 2000u;
    }

    for (uint32_t iter = 0u; iter < max_iters; ++iter) {
        int rrc = obs_sysfs_read_str(eng->cfg.sysroot, OBS_PATH_PD_VDM_CMD,
                                     buf, sizeof(buf), &eng->io);
        if (rrc == -ENODATA || rrc == -EAGAIN) {
            uint64_t elapsed = monotonic_ms() - start_ms;
            if (elapsed >= (uint64_t)timeout_ms) {
                break;
            }
            engine_sleep_ms(eng, eng->cfg.vdm_poll_interval_ms);
            continue;
        }
        if (rrc != 0) {
            return OBS_VDM_IO_ERR;
        }
        char payload[96];
        /*
         * Ignore untouched write-buffer echo (only possible on regular-file virtual
         * sysfs before the mock responder overwrites it; real kernel show() never
         * echoes the exact host command wire string).
         */
        if (strcmp(buf, cmd_wire_str) != 0 &&
            parse_vdm_response(buf, &cur_cmd, payload, sizeof(payload)) == 0) {
            if (cur_cmd == OBS_UVDM_DISCONNECT) {
                return OBS_VDM_DISCONNECTED;
            }
            if (cur_cmd == cmd + OBS_UVDM_CMD_NAK_BASE) {
                return OBS_VDM_NAK;
            }
            if (cur_cmd == cmd) {
                if (resp_payload && resp_cap > 0u) {
                    size_t n = strlen(payload);
                    if (n >= resp_cap) {
                        n = resp_cap - 1u;
                    }
                    memcpy(resp_payload, payload, n);
                    resp_payload[n] = '\0';
                }
                return OBS_VDM_OK;
            }
        }

        uint64_t elapsed = monotonic_ms() - start_ms;
        if (elapsed >= (uint64_t)timeout_ms) {
            break;
        }
        engine_sleep_ms(eng, eng->cfg.vdm_poll_interval_ms);
    }

    return OBS_VDM_TIMEOUT;
}

static int select_pd_key_slot(obs_engine_t *eng)
{
    if (eng->keys.pd_valid_slot_count == 0u) {
        return -1;
    }
    if (eng->cfg.forced_pd_slot >= 0 &&
        eng->cfg.forced_pd_slot < (int)OBS_MAX_PD_SLOTS) {
        int s = eng->cfg.forced_pd_slot;
        if (eng->keys.pd_slots[s].has_seed && eng->keys.pd_slots[s].has_key) {
            return s;
        }
        return -1;
    }

    int valid_slots[OBS_MAX_PD_SLOTS];
    uint32_t count = 0u;
    for (uint32_t i = 0u; i < OBS_MAX_PD_SLOTS; ++i) {
        if (eng->keys.pd_slots[i].has_seed && eng->keys.pd_slots[i].has_key) {
            valid_slots[count++] = (int)i;
        }
    }
    if (count == 0u) {
        return -1;
    }
    uint8_t rbyte = 0u;
    (void)engine_random(eng, &rbyte, 1u);
    return valid_slots[rbyte % count];
}

static void maybe_request_mi_host_data_role(obs_engine_t *eng)
{
    if (!eng->cfg.enable_mi_dr_swap) {
        return;
    }
    /*
     * Strictly gated to svid == 0x2717 && current_state == SNK_Ready.
     * NEVER writes "device" (which would trigger DR_Swap(UFP) and break docks/headsets).
     */
    char role_buf[64];
    if (obs_sysfs_read_str(eng->cfg.sysroot, OBS_PATH_TYPEC_DATA_ROLE,
                           role_buf, sizeof(role_buf), &eng->io) != 0) {
        return;
    }
    if (strstr(role_buf, "[host]") != NULL) {
        return;
    }
    if (obs_sysfs_write_str(eng->cfg.sysroot, OBS_PATH_TYPEC_DATA_ROLE,
                            "host", &eng->io) != 0) {
        return;
    }
    for (unsigned int i = 0u; i < 5u; ++i) {
        engine_sleep_ms(eng, eng->cfg.dr_swap_poll_interval_ms);
        if (obs_sysfs_read_str(eng->cfg.sysroot, OBS_PATH_TYPEC_DATA_ROLE,
                               role_buf, sizeof(role_buf), &eng->io) == 0 &&
            strstr(role_buf, "[host]") != NULL) {
            return;
        }
    }
}

static bool is_wired_online(obs_engine_t *eng);

/*
 * Optional Fail-Closed high-SOC guardrail (e.g. --max-soc 70):
 * Refuse starting a NEW PD/PPS unlock or 0x2717 UVDM handshake if battery/capacity
 * is unreadable, out of [0..100], or strictly above max_unlock_soc_pct.
 * NEVER tears down an active 45W-80W OCP thermal guard or disrupts an already-verified session.
 */
static bool is_soc_guard_blocked(obs_engine_t *eng)
{
    if (eng->cfg.max_unlock_soc_pct == 0u) {
        return false;
    }
    int64_t soc = -1;
    if (obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_BATT_CAPACITY,
                           &soc, &eng->io) != 0 ||
        soc < 0 || soc > 100 ||
        (uint64_t)soc > (uint64_t)eng->cfg.max_unlock_soc_pct) {
        return true;
    }
    return false;
}

static int run_mi_vdm_handshake(obs_engine_t *eng, bool allow_already_verified)
{
    /*
     * Restart resilience (matching OS4 batterysecret 0x6990):
     * If a 0x2717 session is already verified and UVDM finished (cmd=6 or cmd=7),
     * do not disrupt active 90W charging by re-running VDM or resetting verified.
     */
    if (allow_already_verified) {
        int64_t cur_verified = 0;
        if (obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFIED,
                               &cur_verified, &eng->io) == 0 &&
            cur_verified == 1) {
            char vdm_buf[64];
            char dummy[32];
            int vdm_cmd = -1;
            if (obs_sysfs_read_str(eng->cfg.sysroot, OBS_PATH_PD_VDM_CMD,
                                   vdm_buf, sizeof(vdm_buf), &eng->io) == 0 &&
                parse_vdm_response(vdm_buf, &vdm_cmd, dummy, sizeof(dummy)) == 0 &&
                (vdm_cmd == OBS_UVDM_VERIFIED || vdm_cmd == OBS_UVDM_REMOVE_COMPENSATION)) {
                eng->st.session_handled = true;
                eng->st.last_action = OBS_ACT_MI_ALREADY_VERIFIED;
                return 0;
            }
        }
    }

    if (is_soc_guard_blocked(eng)) {
        eng->st.soc_guard_blocked_count++;
        eng->st.last_action = OBS_ACT_SOC_GUARD_BLOCK;
        return 0;
    }

    char is_pd_buf[32];
    if (obs_sysfs_read_str(eng->cfg.sysroot, OBS_PATH_PD_IS_ADAPTER,
                           is_pd_buf, sizeof(is_pd_buf), &eng->io) == 0 &&
        strncmp(is_pd_buf, "false", 5u) == 0) {
        (void)obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFY_PROC, 0, &eng->io);
        (void)obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFIED, 0, &eng->io);
        eng->st.session_handled = true;
        eng->st.last_action = OBS_ACT_MI_VDM_FAILED;
        return 0;
    }

    /*
     * Bounded active-plug-in wait for PD Policy Engine to enter SNK_Ready
     * (matching OS4 batterysecret 0x641c..0x6448): tcpci_core/ex_pd_protocol does
     * not emit a uevent on SNK_TRANSITION_SINK -> SNK_Ready, so returning early
     * without a bounded wait would stall 90W authentication until replug.
     */
    char state_buf[64];
    bool state_ready = false;
    bool state_readable = false;
    for (unsigned int attempt = 0u; attempt < 20u; ++attempt) {
        if (obs_sysfs_read_str(eng->cfg.sysroot, OBS_PATH_PD_CURRENT_STATE,
                               state_buf, sizeof(state_buf), &eng->io) != 0) {
            break;
        }
        state_readable = true;
        if (strcmp(state_buf, "SRC_Ready") == 0 || strcmp(state_buf, "UNKNOWN") == 0) {
            return 0;
        }
        if (strcmp(state_buf, "SNK_Ready") == 0) {
            state_ready = true;
            break;
        }
        if (!is_wired_online(eng)) {
            return 0;
        }
        engine_sleep_ms(eng, eng->cfg.dr_swap_poll_interval_ms);
    }
    if (state_readable && !state_ready) {
        eng->st.last_action = OBS_ACT_BUSY_DEFER;
        return 0;
    }

    int slot = select_pd_key_slot(eng);
    bool keyed_mode = (slot >= 0);
    if ((!keyed_mode && !eng->cfg.mi_probe_zero_key) ||
        (eng->cfg.reverse_authentication && !keyed_mode)) {
        (void)obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFY_PROC, 0, &eng->io);
        (void)obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFIED, 0, &eng->io);
        eng->st.mi_vdm_fail_count++;
        eng->st.session_handled = true;
        eng->st.last_action = OBS_ACT_MI_VDM_FAILED;
        return -EACCES;
    }

    /* Mark verification in progress BEFORE UVDM sequence */
    (void)obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFY_PROC, 1, &eng->io);

    maybe_request_mi_host_data_role(eng);

    bool verified_ok = false;
    bool cmd4_nak = false;
    uint8_t session_seed[OBS_PD_SEED_SIZE];
    uint8_t challenge[OBS_PD_CHALLENGE_SIZE];
    uint8_t auth_msg[OBS_PD_AUTH_MSG_SIZE];
    uint8_t adapter_auth[OBS_PD_DIGEST_CMP_SIZE];
    uint8_t hmac_out[OBS_SHA256_DIGEST_SIZE];
    char hex_buf[65];
    char wire_buf[80];
    char resp_payload[96];

    memset(session_seed, 0, sizeof(session_seed));
    memset(challenge, 0, sizeof(challenge));
    memset(auth_msg, 0, sizeof(auth_msg));
    memset(adapter_auth, 0, sizeof(adapter_auth));
    memset(hmac_out, 0, sizeof(hmac_out));

    /* Step 1..3: cmd=1 (VERSION), cmd=2 (TEMP), cmd=3 (VOLTAGE) */
    static const int kInitCmds[3] = {
        OBS_UVDM_CHARGER_VERSION,
        OBS_UVDM_CHARGER_TEMP,
        OBS_UVDM_CHARGER_VOLTAGE
    };
    for (size_t i = 0u; i < 3u; ++i) {
        snprintf(wire_buf, sizeof(wire_buf), "%d,null", kInitCmds[i]);
        obs_vdm_rc_t vrc = send_and_wait_vdm_cmd(eng, kInitCmds[i], wire_buf, 500u,
                                                 resp_payload, sizeof(resp_payload));
        if (vrc == OBS_VDM_DISCONNECTED || vrc == OBS_VDM_IO_ERR) {
            goto finalize;
        }
        /* Match stock behavior: continue past soft timeout/NAK on telemetry cmds 1..3 */
    }

    /* Step 4: cmd=4 (SESSION_SEED, 16B) */
    if (keyed_mode) {
        memcpy(session_seed, eng->keys.pd_slots[slot].seed, OBS_PD_SEED_SIZE);
    } else {
        if (engine_random(eng, session_seed, OBS_PD_SEED_SIZE) != 0) {
            goto finalize;
        }
    }
    if (obs_hex_encode(session_seed, OBS_PD_SEED_SIZE, hex_buf, sizeof(hex_buf)) != 0) {
        goto finalize;
    }
    snprintf(wire_buf, sizeof(wire_buf), "%d,%s", OBS_UVDM_SESSION_SEED, hex_buf);
    {
        obs_vdm_rc_t vrc = send_and_wait_vdm_cmd(eng, OBS_UVDM_SESSION_SEED, wire_buf, 1500u,
                                                 resp_payload, sizeof(resp_payload));
        if (vrc == OBS_VDM_NAK) {
            cmd4_nak = true;
            eng->st.mi_cmd4_nak_count++;
            goto finalize;
        }
        if (vrc != OBS_VDM_OK) {
            goto finalize;
        }
    }

    /* Step 5: cmd=5 (AUTHENTICATION, 16B random challenge -> 20B HMAC-SHA256 first-16B check) */
    if (engine_random(eng, challenge, OBS_PD_CHALLENGE_SIZE) != 0) {
        goto finalize;
    }
    if (obs_hex_encode(challenge, OBS_PD_CHALLENGE_SIZE, hex_buf, sizeof(hex_buf)) != 0) {
        goto finalize;
    }
    snprintf(wire_buf, sizeof(wire_buf), "%d,%s", OBS_UVDM_AUTHENTICATION, hex_buf);
    {
        obs_vdm_rc_t vrc = send_and_wait_vdm_cmd(eng, OBS_UVDM_AUTHENTICATION, wire_buf, 1500u,
                                                 resp_payload, sizeof(resp_payload));
        if (vrc != OBS_VDM_OK) {
            goto finalize;
        }
    }

    if (obs_hex_decode(resp_payload, adapter_auth, OBS_PD_DIGEST_CMP_SIZE) != 0) {
        goto finalize;
    }

    uint32_t adapter_id = 0u;
    if (obs_sysfs_read_hex_u32(eng->cfg.sysroot, OBS_PATH_PD_ADAPTER_ID,
                               &adapter_id, &eng->io) != 0) {
        goto finalize;
    }
    eng->st.last_adapter_id = adapter_id;

    /*
     * Verified against OS4 batterysecret .text (0x5ee8, 0x6298, 0x5584..0x578c):
     * 20-byte HMAC message = challenge[16] (wire byte order) || adapter_id_be[4].
     */
    memcpy(auth_msg, challenge, OBS_PD_CHALLENGE_SIZE);
    auth_msg[16] = (uint8_t)((adapter_id >> 24) & 0xffu);
    auth_msg[17] = (uint8_t)((adapter_id >> 16) & 0xffu);
    auth_msg[18] = (uint8_t)((adapter_id >> 8) & 0xffu);
    auth_msg[19] = (uint8_t)(adapter_id & 0xffu);

    if (keyed_mode) {
        obs_hmac_sha256(eng->keys.pd_slots[slot].key, OBS_SHA256_DIGEST_SIZE,
                        auth_msg, sizeof(auth_msg), hmac_out);
        if (obs_ct_memcmp(hmac_out, adapter_auth, OBS_PD_DIGEST_CMP_SIZE) != 0) {
            goto finalize;
        }
    }

    /*
     * Post-HMAC UVDM tail verified against OS4 batterysecret 0xc258 command table:
     *   - reverse_authentication == 0 (dijun default):
     *       skip cmd=8 -> cmd=7 ("7,01000000", 500ms) -> cmd=6 ("6,01000000", 500ms)
     *   - reverse_authentication == 1:
     *       cmd=6 ("6,01000000", 1000ms) -> cmd=8 ("8,<hmac[16..31]>", 1000ms, verify reauth==1)
     *       -> cmd=7 ("7,01000000", 500ms) [no second cmd=6]
     */
    if (!eng->cfg.reverse_authentication) {
        eng->st.mi_cmd8_skipped_count++;

        if (eng->cfg.remove_current_compensation) {
            obs_vdm_rc_t vrc = send_and_wait_vdm_cmd(eng, OBS_UVDM_REMOVE_COMPENSATION,
                                                     "7,01000000", 500u,
                                                     resp_payload, sizeof(resp_payload));
            if (vrc == OBS_VDM_DISCONNECTED || vrc == OBS_VDM_IO_ERR) {
                goto finalize;
            }
        }

        obs_vdm_rc_t vrc6 = send_and_wait_vdm_cmd(eng, OBS_UVDM_VERIFIED,
                                                  "6,01000000", 500u,
                                                  resp_payload, sizeof(resp_payload));
        if (vrc6 == OBS_VDM_DISCONNECTED || vrc6 == OBS_VDM_IO_ERR || vrc6 == OBS_VDM_NAK) {
            goto finalize;
        }
    } else {
        obs_vdm_rc_t vrc6 = send_and_wait_vdm_cmd(eng, OBS_UVDM_VERIFIED,
                                                  "6,01000000", 1000u,
                                                  resp_payload, sizeof(resp_payload));
        if (vrc6 != OBS_VDM_OK) {
            goto finalize;
        }

        if (obs_hex_encode(hmac_out + OBS_PD_DIGEST_CMP_SIZE, OBS_PD_DIGEST_CMP_SIZE,
                           hex_buf, sizeof(hex_buf)) != 0) {
            goto finalize;
        }
        snprintf(wire_buf, sizeof(wire_buf), "%d,%s", OBS_UVDM_REVERSE_AUTHEN, hex_buf);
        if (send_and_wait_vdm_cmd(eng, OBS_UVDM_REVERSE_AUTHEN, wire_buf, 1000u,
                                  resp_payload, sizeof(resp_payload)) != OBS_VDM_OK) {
            goto finalize;
        }
        /* mca_pd_auth.c returns "8,<reauth>"; fail closed unless reauth == 1 */
        if (resp_payload[0] < '0' || resp_payload[0] > '9') {
            goto finalize;
        }
        char *rend = NULL;
        errno = 0;
        long reauth_val = strtol(resp_payload, &rend, 10);
        if (errno != 0 || rend == resp_payload || *rend != '\0' || reauth_val != 1L) {
            goto finalize;
        }

        if (eng->cfg.remove_current_compensation) {
            obs_vdm_rc_t vrc7 = send_and_wait_vdm_cmd(eng, OBS_UVDM_REMOVE_COMPENSATION,
                                                      "7,01000000", 500u,
                                                      resp_payload, sizeof(resp_payload));
            if (vrc7 == OBS_VDM_DISCONNECTED || vrc7 == OBS_VDM_IO_ERR) {
                goto finalize;
            }
        }
    }

    verified_ok = true;

finalize:
    obs_secure_zero(session_seed, sizeof(session_seed));
    obs_secure_zero(challenge, sizeof(challenge));
    obs_secure_zero(auth_msg, sizeof(auth_msg));
    obs_secure_zero(adapter_auth, sizeof(adapter_auth));
    obs_secure_zero(hmac_out, sizeof(hmac_out));
    obs_secure_zero(hex_buf, sizeof(hex_buf));
    obs_secure_zero(wire_buf, sizeof(wire_buf));
    obs_secure_zero(resp_payload, sizeof(resp_payload));

    /*
     * CRITICAL ORDER (ex_pd_protocol.c:807):
     * MUST write verify_process=0 BEFORE verified=1, otherwise pd_get_cap(XM_PD_APDO_REGAIN)
     * immediately returns -1 and never re-issues Get_Source_Cap for the 90W APDO!
     */
    (void)obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFY_PROC, 0, &eng->io);
    (void)obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFIED, verified_ok ? 1 : 0, &eng->io);

    eng->st.session_handled = true;
    if (verified_ok) {
        if (keyed_mode) {
            eng->st.mi_vdm_keyed_ok_count++;
            eng->st.last_action = OBS_ACT_MI_VDM_KEYED_OK;
        } else {
            eng->st.mi_vdm_probe_ok_count++;
            eng->st.last_action = OBS_ACT_MI_VDM_PROBE_OK;
        }
        return 0;
    }

    eng->st.mi_vdm_fail_count++;
    eng->st.last_action = cmd4_nak ? OBS_ACT_MI_VDM_CMD4_NAK : OBS_ACT_MI_VDM_FAILED;
    return -EACCES;
}

static void release_ocp_thermal_guard(obs_engine_t *eng, bool is_disconnect)
{
    if (eng->st.ocp_guard_active) {
        int64_t cur_ua = 0;
        if (obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_THERMAL_WIRED_UA,
                               &cur_ua, &eng->io) == 0 &&
            cur_ua == eng->st.ocp_guard_applied_ua) {
            /*
             * On USB disconnect always write 0 to clear sic_chg_curr cleanly rather than
             * writing back a stale pre-auth kernel sic_init_fcc value (e.g. 12400000).
             * On inline rollback while still plugged in, restore ocp_guard_prev_ua.
             */
            int64_t restore_ua = is_disconnect ? 0 : eng->st.ocp_guard_prev_ua;
            (void)obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_THERMAL_WIRED_UA,
                                      restore_ua, &eng->io);
        }
    }
    eng->st.ocp_guard_active = false;
    eng->st.ocp_guard_applied_ua = 0;
    eng->st.ocp_guard_prev_ua = 0;
    eng->st.ocp_guard_required_ua = 0;
}

static int apply_ocp_thermal_guard(obs_engine_t *eng, uint32_t max_adp_curr_ma)
{
    uint32_t guarded_fcc_ma = obs_calc_ocp_guarded_fcc_ma(max_adp_curr_ma,
                                                          eng->cfg.div4_ocp_fcc_deduct_ma,
                                                          eng->cfg.div4_max_fcc_ma);
    int64_t target_ua = (int64_t)guarded_fcc_ma * 1000LL;
    int64_t cur_ua = 0;

    if (obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_THERMAL_WIRED_UA,
                           &cur_ua, &eng->io) != 0) {
        cur_ua = 0;
    }

    eng->st.ocp_guard_required_ua = target_ua;

    /* Safety rule: NEVER raise wired_chg_curr above an existing stricter non-zero thermal cap */
    if (cur_ua > 0 && cur_ua <= target_ua) {
        eng->st.ocp_stricter_kept_count++;
        return 0;
    }

    int rc = obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_THERMAL_WIRED_UA,
                                 target_ua, &eng->io);
    if (rc == 0) {
        eng->st.ocp_guard_active = true;
        eng->st.ocp_guard_applied_ua = target_ua;
        eng->st.ocp_guard_prev_ua = (cur_ua > 0) ? cur_ua : 0;
    } else {
        eng->st.ocp_guard_required_ua = 0;
    }
    return rc;
}

/*
 * Re-enforce the -800mA FCC guardrail if kernel mca_charger_thermal updated
 * sic_init_fcc upward (e.g. 6600mA -> 15600mA on MCA_EVENT_CHARGE_TYPE_CHANGE)
 * or another thermal daemon relaxed a stricter cap above target_ua.
 * Never raises an active stricter cap (0 < cur_ua <= target_ua).
 */
static void enforce_ocp_guard_if_raised(obs_engine_t *eng)
{
    int64_t target_ua = eng->st.ocp_guard_required_ua;
    if (target_ua <= 0) {
        return;
    }
    int64_t cur_ua = 0;
    if (obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_THERMAL_WIRED_UA,
                           &cur_ua, &eng->io) != 0) {
        return;
    }
    if (cur_ua > 0 && cur_ua <= target_ua) {
        return;
    }
    if (obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_THERMAL_WIRED_UA,
                            target_ua, &eng->io) == 0) {
        eng->st.ocp_guard_active = true;
        eng->st.ocp_guard_applied_ua = target_ua;
        eng->st.ocp_guard_prev_ua = 0;
    }
}

static int handle_generic_pps(obs_engine_t *eng, obs_usb_type_t usb_type)
{
    if (!eng->cfg.enable_generic_pps) {
        return 0;
    }

    int64_t verify_proc = 0;
    if (obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFY_PROC,
                           &verify_proc, &eng->io) == 0 &&
        verify_proc != 0) {
        eng->st.last_action = OBS_ACT_BUSY_DEFER;
        return 0;
    }

    obs_pps_caps_t caps;
    memset(&caps, 0, sizeof(caps));

    char caps_buf[4096];
    if (obs_sysfs_read_raw(eng->cfg.sysroot, OBS_PATH_TCPC_CAPS_INFO,
                           caps_buf, sizeof(caps_buf), NULL, &eng->io) == 0) {
        (void)obs_parse_tcpc_caps_info(caps_buf, &caps);
    }

    int64_t verified = 0;
    if (obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFIED,
                           &verified, &eng->io) == 0 &&
        verified != 0) {
        /*
         * Restart resilience: if a 45W-80W (3000-4199mA) generic 20V PPS charger
         * is already marked verified=1, still ensure the -800mA FCC OCP guard is active.
         */
        if (caps.has_div4_apdo &&
            caps.div4_max_mv >= eng->cfg.div4_min_volt_mv &&
            caps.div4_max_w >= eng->cfg.div4_min_power_w &&
            caps.div4_max_ma >= eng->cfg.div4_ocp_min_curr_ma &&
            caps.div4_max_ma < eng->cfg.div4_uncapped_curr_ma) {
            (void)apply_ocp_thermal_guard(eng, caps.div4_max_ma);
            eng->st.last_action = OBS_ACT_PPS_DIV4_OCP_GUARD;
        }
        eng->st.session_handled = true;
        return 0;
    }

    if (is_soc_guard_blocked(eng)) {
        eng->st.soc_guard_blocked_count++;
        eng->st.last_action = OBS_ACT_SOC_GUARD_BLOCK;
        return 0;
    }

    bool is_pps_type = (usb_type == OBS_USB_TYPE_USB_PD_PPS);
    bool is_fixed_pd = (usb_type == OBS_USB_TYPE_USB_PD);

    if (!is_pps_type && !caps.has_div4_apdo && !caps.has_div2_apdo) {
        if (is_fixed_pd) {
            /* Unblock fixed PD immediately rather than waiting 10s check_pd_secret_work */
            (void)obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFY_PROC, 0, &eng->io);
            eng->st.session_handled = true;
            eng->st.last_action = OBS_ACT_FIXED_PD_UNBLOCK;
        }
        return 0;
    }

    if (caps.has_div4_apdo &&
        caps.div4_max_mv >= eng->cfg.div4_min_volt_mv &&
        caps.div4_max_w >= eng->cfg.div4_min_power_w) {
        if (caps.div4_max_ma >= eng->cfg.div4_uncapped_curr_ma) {
            /* 100W/140W 5A-class generic PPS: direct uncapped DIV_4 */
            (void)obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFY_PROC, 0, &eng->io);
            int rc = obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFIED, 1, &eng->io);
            if (rc == 0) {
                eng->st.session_handled = true;
                eng->st.pps_div4_full_count++;
                eng->st.last_action = OBS_ACT_PPS_DIV4_FULL;
            }
            return rc;
        }

        if (caps.div4_max_ma >= eng->cfg.div4_ocp_min_curr_ma) {
            /*
             * 45W-80W (3000-4199mA) 20V generic PPS:
             * MUST apply -800mA FCC thermal cap BEFORE verified=1 to neutralize
             * ibus_compensation=200mA in DIV_4 and prevent charger OCP trips.
             */
            int grc = apply_ocp_thermal_guard(eng, caps.div4_max_ma);
            if (grc != 0) {
                /* Fail-safe: if thermal voter cannot be written, do NOT promote to DIV_4! */
                (void)obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFY_PROC, 0, &eng->io);
                eng->st.session_handled = true;
                eng->st.pps_div2_unblocked_count++;
                eng->st.last_action = OBS_ACT_PPS_DIV2_UNBLOCK;
                return grc;
            }
            (void)obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFY_PROC, 0, &eng->io);
            int rc = obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFIED, 1, &eng->io);
            if (rc == 0) {
                if (!eng->st.ocp_guard_active) {
                    enforce_ocp_guard_if_raised(eng);
                }
                eng->st.session_handled = true;
                eng->st.pps_div4_ocp_guarded_count++;
                eng->st.last_action = OBS_ACT_PPS_DIV4_OCP_GUARD;
            } else {
                release_ocp_thermal_guard(eng, false);
            }
            return rc;
        }
    }

    /*
     * 11V/5A DIV_2-only PPS (or <3000mA 20V PPS, or missing caps_info):
     * Keep verified=0 and actively write verify_process=0 to trigger
     * MCA_EVENT_CHARGE_VERIFY_PROCESS_END and prevent 18W Buck deadlock.
     */
    int rc = obs_sysfs_write_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFY_PROC, 0, &eng->io);
    if (rc == 0) {
        eng->st.session_handled = true;
        eng->st.pps_div2_unblocked_count++;
        eng->st.last_action = OBS_ACT_PPS_DIV2_UNBLOCK;
    }
    return rc;
}

static bool is_wired_online(obs_engine_t *eng)
{
    int64_t online = 0;
    if (obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_SUBPMIC_ONLINE, &online, &eng->io) == 0) {
        return online != 0;
    }
    if (obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_USB_ONLINE, &online, &eng->io) == 0) {
        return online != 0;
    }
    return false;
}

static bool is_wireless_online(obs_engine_t *eng)
{
    int64_t online = 0;
    if (obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_WLS_ONLINE, &online, &eng->io) == 0) {
        return online != 0;
    }
    return false;
}

int obs_engine_on_event(obs_engine_t *eng)
{
    if (!eng) {
        return -EINVAL;
    }

    bool wired = is_wired_online(eng);
    bool wireless = is_wireless_online(eng);

    /* Ensure battery authentic=1 is latched whenever offline/wired/wireless needs it */
    if (!eng->st.fg_auth_done) {
        (void)obs_engine_ensure_fg_auth(eng);
    }

    if (!wired) {
        if (eng->st.session_handled || eng->st.ocp_guard_active ||
            eng->st.ocp_guard_required_ua > 0 || eng->st.last_svid != 0u) {
            release_ocp_thermal_guard(eng, true);
            eng->st.session_handled = false;
            eng->st.last_svid = 0u;
            eng->st.last_adapter_id = 0u;
            eng->st.disconnect_count++;
            eng->st.last_action = OBS_ACT_DISCONNECTED;
        } else if (wireless && eng->st.fg_auth_done) {
            eng->st.last_action = OBS_ACT_FG_AUTH_ONLY;
        }
        return 0;
    }

    obs_usb_type_t usb_type = OBS_USB_TYPE_UNKNOWN;
    obs_usb_type_src_t usb_src = OBS_USB_TYPE_SRC_NONE;
    int type_rc = obs_sysfs_read_usb_type(eng->cfg.sysroot, &usb_type, &usb_src, &eng->io);
    if (type_rc != 0) {
        usb_type = OBS_USB_TYPE_UNKNOWN;
        usb_src = OBS_USB_TYPE_SRC_NONE;
    }
    eng->st.last_usb_type = usb_type;
    eng->st.last_usb_type_src = usb_src;

    bool pd_candidate = (usb_type == OBS_USB_TYPE_USB_PD ||
                         usb_type == OBS_USB_TYPE_USB_PD_PPS);
    if (!pd_candidate) {
        if (eng->st.session_handled || eng->st.ocp_guard_active || eng->st.ocp_guard_required_ua > 0) {
            release_ocp_thermal_guard(eng, false);
            eng->st.session_handled = false;
            eng->st.last_svid = 0u;
        }
        return 0;
    }

    /*
     * Re-check handled sessions for:
     *   1) Late Discover-SVIDs exposing Xiaomi 0x2717 after premature generic-PD handling;
     *   2) Late USB_PD -> PD_PPS or late TCPC caps_info DIV_4 APDO population;
     *   3) Kernel sic_init_fcc upward jump above active 45W-80W OCP cap (ALWAYS enforced,
     *      even when SOC rises above max_unlock_soc_pct while DIV_4 stays active);
     *   4) Xiaomi 0x2717 VDM disconnect while verified==1 (stock recovery).
     */
    bool allow_already_verified = true;
    if (eng->st.session_handled) {
        if (eng->st.last_svid != OBS_XIAOMI_SVID) {
            uint32_t late_svid = 0u;
            (void)obs_sysfs_read_hex_u32(eng->cfg.sysroot, OBS_PATH_PD_SVID, &late_svid, &eng->io);
            if (late_svid == OBS_XIAOMI_SVID) {
                if (is_soc_guard_blocked(eng)) {
                    if (eng->st.ocp_guard_required_ua > 0) {
                        enforce_ocp_guard_if_raised(eng);
                    }
                    eng->st.soc_guard_blocked_count++;
                    return 0;
                }
                release_ocp_thermal_guard(eng, false);
                eng->st.session_handled = false;
                allow_already_verified = false;
            } else if (eng->st.last_action == OBS_ACT_FIXED_PD_UNBLOCK) {
                if (usb_type == OBS_USB_TYPE_USB_PD_PPS) {
                    if (is_soc_guard_blocked(eng)) {
                        eng->st.soc_guard_blocked_count++;
                        return 0;
                    }
                    eng->st.session_handled = false;
                } else {
                    return 0;
                }
            } else if (eng->st.last_action == OBS_ACT_PPS_DIV2_UNBLOCK) {
                char caps_buf[4096];
                obs_pps_caps_t late_caps;
                memset(&late_caps, 0, sizeof(late_caps));
                if (obs_sysfs_read_raw(eng->cfg.sysroot, OBS_PATH_TCPC_CAPS_INFO,
                                       caps_buf, sizeof(caps_buf), NULL, &eng->io) == 0 &&
                    obs_parse_tcpc_caps_info(caps_buf, &late_caps) == 0 &&
                    late_caps.has_div4_apdo &&
                    late_caps.div4_max_mv >= eng->cfg.div4_min_volt_mv &&
                    late_caps.div4_max_w >= eng->cfg.div4_min_power_w &&
                    late_caps.div4_max_ma >= eng->cfg.div4_ocp_min_curr_ma) {
                    if (is_soc_guard_blocked(eng)) {
                        eng->st.soc_guard_blocked_count++;
                        return 0;
                    }
                    eng->st.session_handled = false;
                } else {
                    return 0;
                }
            } else {
                if (eng->st.ocp_guard_required_ua > 0) {
                    enforce_ocp_guard_if_raised(eng);
                }
                return 0;
            }
        } else {
            int64_t verified = 0;
            char vdm_buf[64];
            int vdm_cmd = -1;
            char dummy[32];
            bool ver_ok = (obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFIED,
                                              &verified, &eng->io) == 0 && verified == 1);
            if (ver_ok &&
                obs_sysfs_read_str(eng->cfg.sysroot, OBS_PATH_PD_VDM_CMD,
                                   vdm_buf, sizeof(vdm_buf), &eng->io) == 0 &&
                parse_vdm_response(vdm_buf, &vdm_cmd, dummy, sizeof(dummy)) == 0 &&
                vdm_cmd == OBS_UVDM_DISCONNECT) {
                if (is_soc_guard_blocked(eng)) {
                    eng->st.soc_guard_blocked_count++;
                    return 0;
                }
                /* Match stock recovery: vdm disconnected while verified==1 -> re-run auth */
                eng->st.session_handled = false;
                allow_already_verified = false;
            } else {
                return 0;
            }
        }
    }

    uint32_t svid = 0u;
    (void)obs_sysfs_read_hex_u32(eng->cfg.sysroot, OBS_PATH_PD_SVID, &svid, &eng->io);
    eng->st.last_svid = svid;

    if (svid == OBS_XIAOMI_SVID) {
        /* Guard against concurrent verify_process */
        int64_t vp = 0;
        if (obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFY_PROC, &vp, &eng->io) == 0 &&
            vp != 0) {
            eng->st.last_action = OBS_ACT_BUSY_DEFER;
            return 0;
        }
        return run_mi_vdm_handshake(eng, allow_already_verified);
    }

    return handle_generic_pps(eng, usb_type);
}

int obs_engine_startup(obs_engine_t *eng)
{
    if (!eng) {
        return -EINVAL;
    }
    int fg_rc = obs_engine_ensure_fg_auth(eng);
    if (fg_rc == 0 && eng->st.last_action == OBS_ACT_NONE) {
        eng->st.last_action = OBS_ACT_FG_AUTH_ONLY;
    }
    int ev_rc = obs_engine_on_event(eng);
    return (ev_rc != 0) ? ev_rc : fg_rc;
}
