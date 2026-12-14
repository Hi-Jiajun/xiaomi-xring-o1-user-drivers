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
    OBS_VDM_IO_ERR = -4,
    OBS_VDM_ABORTED = -5
} obs_vdm_rc_t;

typedef enum {
    OBS_PROBE_ABSENT    = 0, /* -ENOENT: sysfs node absent on platform */
    OBS_PROBE_TRANSIENT = 1, /* transient/IO error or busy/not-ready */
    OBS_PROBE_READY     = 2  /* explicitly confirmed ready / idle */
} obs_probe_state_t;

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}

static bool engine_should_stop(const obs_engine_t *eng)
{
    return eng && eng->cfg.should_stop_fn &&
           eng->cfg.should_stop_fn(eng->cfg.should_stop_user);
}

static bool default_sleep_until_ms(const obs_engine_t *eng, uint64_t deadline_ms)
{
    for (;;) {
        if (engine_should_stop(eng)) {
            return false;
        }
        uint64_t now = monotonic_ms();
        if (now >= deadline_ms) {
            return true;
        }
        uint64_t rem_ms = deadline_ms - now;
        struct timespec req;
        req.tv_sec = (time_t)(rem_ms / 1000ULL);
        req.tv_nsec = (long)((rem_ms % 1000ULL) * 1000000UL);
        if (nanosleep(&req, NULL) == 0) {
            return !engine_should_stop(eng);
        }
        if (errno == EINTR) {
            /* Respond immediately to signal interruption; never loop unboundedly */
            return false;
        }
        return false;
    }
}

static int engine_random(obs_engine_t *eng, uint8_t *buf, size_t len)
{
    if (eng->cfg.rng_fn) {
        return eng->cfg.rng_fn(buf, len, eng->cfg.rng_user);
    }
    return obs_fill_random(buf, len);
}

static bool engine_sleep_ms(obs_engine_t *eng, uint32_t ms)
{
    if (engine_should_stop(eng)) {
        return false;
    }
    if (ms == 0u) {
        return true;
    }
    if (eng->cfg.sleep_ms_fn) {
        eng->cfg.sleep_ms_fn(ms, eng->cfg.sleep_user);
        return !engine_should_stop(eng);
    }
    uint64_t dl = monotonic_ms() + (uint64_t)ms;
    return default_sleep_until_ms(eng, dl);
}

static bool engine_sleep_ms_bounded(obs_engine_t *eng, uint32_t max_step_ms, uint64_t deadline_ms)
{
    if (engine_should_stop(eng)) {
        return false;
    }
    uint64_t now = monotonic_ms();
    if (now >= deadline_ms) {
        return true;
    }
    uint64_t rem = deadline_ms - now;
    uint32_t wait_ms = (rem < (uint64_t)max_step_ms) ? (uint32_t)rem : max_step_ms;
    if (wait_ms == 0u) {
        return true;
    }
    if (eng->cfg.sleep_ms_fn) {
        eng->cfg.sleep_ms_fn(wait_ms, eng->cfg.sleep_user);
        return !engine_should_stop(eng);
    }
    uint64_t step_dl = now + (uint64_t)wait_ms;
    if (step_dl > deadline_ms) {
        step_dl = deadline_ms;
    }
    return default_sleep_until_ms(eng, step_dl);
}

static int engine_write_i64(obs_engine_t *eng, const char *rel, int64_t val)
{
    int rc = obs_sysfs_write_i64(eng->cfg.sysroot, rel, val, &eng->io);
    if (rc == 0 && eng->cfg.post_write_hook_fn) {
        eng->cfg.post_write_hook_fn(rel, val, eng->cfg.post_write_hook_user);
    }
    return rc;
}

static int write_and_confirm_i64(obs_engine_t *eng, const char *rel, int64_t val)
{
    int wrc = engine_write_i64(eng, rel, val);
    if (wrc != 0) {
        return wrc;
    }
    int64_t rb = -1;
    int rrc = obs_sysfs_read_i64(eng->cfg.sysroot, rel, &rb, &eng->io);
    if (rrc != 0) {
        return rrc;
    }
    if (rb != val) {
        return -EIO;
    }
    return 0;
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
    cfg->div4_min_volt_mv = OBS_PLATFORM_DIV4_MIN_VOLT_MV;
    cfg->div4_min_power_w = OBS_PLATFORM_DIV4_MIN_POWER_W;
    cfg->div4_uncapped_curr_ma = OBS_PLATFORM_DIV4_MIN_UNCAPPED_MA;
    cfg->div4_ocp_min_curr_ma = OBS_PLATFORM_DIV4_MIN_OCP_CURR_MA;
    cfg->div4_ocp_fcc_deduct_ma = OBS_PLATFORM_DIV4_MIN_OCP_DEDUCT_MA;
    cfg->div4_max_fcc_ma = OBS_PLATFORM_DIV4_MAX_FCC_MA;
    cfg->fg_digest_wait_ms = 450u;
    cfg->vdm_poll_interval_ms = 10u;
    cfg->dr_swap_poll_interval_ms = 100u;
    cfg->debounce_ms = 80u;
    cfg->forced_pd_slot = -1;
    cfg->verbose = false;
}

int obs_config_validate(const obs_config_t *cfg)
{
    if (!cfg) {
        return -EINVAL;
    }
    if (cfg->fg_mode != OBS_FG_MODE_AUTO &&
        cfg->fg_mode != OBS_FG_MODE_SOFT_BYPASS &&
        cfg->fg_mode != OBS_FG_MODE_STRICT_HMAC) {
        return -EINVAL;
    }
    if (cfg->max_unlock_soc_pct > 100u) {
        return -EINVAL;
    }
    if (cfg->forced_pd_slot < -1 || cfg->forced_pd_slot >= (int)OBS_MAX_PD_SLOTS) {
        return -EINVAL;
    }
    if (cfg->debounce_ms > OBS_MAX_DEBOUNCE_MS) {
        return -EINVAL;
    }
    if (cfg->fg_digest_wait_ms > OBS_MAX_FG_DIGEST_WAIT_MS) {
        return -EINVAL;
    }
    if (cfg->vdm_poll_interval_ms == 0u ||
        cfg->vdm_poll_interval_ms > OBS_MAX_VDM_POLL_MS ||
        cfg->dr_swap_poll_interval_ms == 0u ||
        cfg->dr_swap_poll_interval_ms > OBS_MAX_DR_SWAP_POLL_MS) {
        return -EINVAL;
    }
    if (cfg->div4_min_volt_mv < OBS_PLATFORM_DIV4_MIN_VOLT_MV) {
        return -EINVAL;
    }
    if (cfg->div4_min_power_w < OBS_PLATFORM_DIV4_MIN_POWER_W) {
        return -EINVAL;
    }
    if (cfg->div4_ocp_min_curr_ma < OBS_PLATFORM_DIV4_MIN_OCP_CURR_MA) {
        return -EINVAL;
    }
    if (cfg->div4_uncapped_curr_ma < OBS_PLATFORM_DIV4_MIN_UNCAPPED_MA) {
        return -EINVAL;
    }
    if (cfg->div4_ocp_min_curr_ma >= cfg->div4_uncapped_curr_ma) {
        return -EINVAL;
    }
    if (cfg->div4_max_fcc_ma < OBS_PLATFORM_DIV4_MIN_FCC_MA ||
        cfg->div4_max_fcc_ma > OBS_PLATFORM_DIV4_MAX_FCC_MA) {
        return -EINVAL;
    }
    if (cfg->div4_ocp_fcc_deduct_ma < OBS_PLATFORM_DIV4_MIN_OCP_DEDUCT_MA ||
        cfg->div4_ocp_fcc_deduct_ma > cfg->div4_max_fcc_ma) {
        return -EINVAL;
    }
    return 0;
}

int obs_engine_init(obs_engine_t *eng, const obs_config_t *cfg, const obs_keyset_t *keys)
{
    if (!eng) {
        return -EINVAL;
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
    int vrc = obs_config_validate(&eng->cfg);
    if (vrc != 0) {
        eng->st.config_valid = false;
        eng->st.config_err = vrc;
        return vrc;
    }
    if (keys) {
        eng->keys = *keys;
    }
    eng->st.config_valid = true;
    eng->st.config_err = 0;
    {
        bool sub_exists = false;
        (void)obs_sysfs_probe_exists(eng->cfg.sysroot, OBS_PATH_SUBPMIC_ONLINE, &sub_exists);
        eng->st.subpmic_online_seen = sub_exists;
    }
    return 0;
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

const char *obs_shutdown_reason_name(obs_shutdown_reason_t reason)
{
    switch (reason) {
    case OBS_SHUTDOWN_NONE:                      return "none";
    case OBS_SHUTDOWN_NO_GUARD:                  return "no_guard";
    case OBS_SHUTDOWN_RELEASED_OFFLINE:          return "released_offline";
    case OBS_SHUTDOWN_RELEASED_CONFIRMED_NON_DIV4: return "released_confirmed_non_div4";
    case OBS_SHUTDOWN_RETAINED_VP_PENDING:       return "retained_vp_pending";
    case OBS_SHUTDOWN_RETAINED_ONLINE_UNKNOWN:   return "retained_online_unknown";
    case OBS_SHUTDOWN_RETAINED_MISSING_CAPS:     return "retained_missing_caps";
    case OBS_SHUTDOWN_RETAINED_RETRY_PENDING:    return "retained_retry_pending";
    case OBS_SHUTDOWN_RETAINED_ACTIVE_LOAD:      return "retained_active_load";
    case OBS_SHUTDOWN_RETAINED_RELEASE_FAILED:   return "retained_release_failed";
    case OBS_SHUTDOWN_RETAINED_ENFORCE_FAILED:   return "retained_enforce_failed";
    default:                                     return "unknown";
    }
}

uint32_t obs_calc_ocp_guarded_fcc_ma(uint32_t max_adp_curr_ma,
                                     uint32_t deduct_ma,
                                     uint32_t max_fcc_ma)
{
    uint32_t eff_deduct = (deduct_ma < OBS_PLATFORM_DIV4_MIN_OCP_DEDUCT_MA)
                              ? OBS_PLATFORM_DIV4_MIN_OCP_DEDUCT_MA
                              : deduct_ma;
    uint32_t eff_max = (max_fcc_ma == 0u || max_fcc_ma > OBS_PLATFORM_DIV4_MAX_FCC_MA)
                           ? OBS_PLATFORM_DIV4_MAX_FCC_MA
                           : max_fcc_ma;
    if (eff_max < OBS_PLATFORM_DIV4_MIN_FCC_MA) {
        eff_max = OBS_PLATFORM_DIV4_MIN_FCC_MA;
    }
    uint64_t raw_fcc = (uint64_t)max_adp_curr_ma * 4ULL;
    uint64_t guarded = (raw_fcc > (uint64_t)eff_deduct)
                           ? (raw_fcc - (uint64_t)eff_deduct)
                           : (uint64_t)OBS_PLATFORM_DIV4_MIN_FCC_MA;
    if (guarded < (uint64_t)OBS_PLATFORM_DIV4_MIN_FCC_MA) {
        guarded = (uint64_t)OBS_PLATFORM_DIV4_MIN_FCC_MA;
    }
    if (guarded > (uint64_t)eff_max) {
        guarded = (uint64_t)eff_max;
    }
    return (uint32_t)guarded;
}

static int verify_fg_hmac_once(obs_engine_t *eng)
{
    uint8_t challenge[OBS_FG_CHALLENGE_SIZE];
    uint8_t bq_digest[OBS_SHA256_DIGEST_SIZE];
    uint8_t expected[OBS_SHA256_DIGEST_SIZE];
    char challenge_hex[(OBS_FG_CHALLENGE_SIZE * 2u) + 2u];
    char resp_buf[128];
    int result = 0;

    memset(challenge, 0, sizeof(challenge));
    memset(bq_digest, 0, sizeof(bq_digest));
    memset(expected, 0, sizeof(expected));

    if (engine_should_stop(eng)) {
        result = -EINTR;
        goto cleanup;
    }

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

    if (!engine_sleep_ms(eng, eng->cfg.fg_digest_wait_ms)) {
        result = -EINTR;
        goto cleanup;
    }

    int rrc = obs_sysfs_read_str(eng->cfg.sysroot, OBS_PATH_FG_VERIFY_DIGEST,
                                 resp_buf, sizeof(resp_buf), &eng->io);
    /*
     * On real hardware bq27z561 computes the digest synchronously during write();
     * on virtual sysfs test fixtures allow a brief monotonic-bounded wait if
     * responder has not yet replaced the echoed challenge or transient ENODATA occurred.
     */
    uint64_t retry_dl = monotonic_ms() + 50ULL;
    for (unsigned int retry = 0u;
         retry < 10u && (rrc == -ENODATA || rrc == -EAGAIN ||
                         (rrc == 0 && strcmp(resp_buf, challenge_hex) == 0));
         ++retry) {
        if (monotonic_ms() >= retry_dl) {
            break;
        }
        if (!engine_sleep_ms_bounded(eng, 5u, retry_dl)) {
            result = -EINTR;
            goto cleanup;
        }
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
            result = 1;
            break;
        }
    }

cleanup:
    obs_secure_zero(challenge, sizeof(challenge));
    obs_secure_zero(bq_digest, sizeof(bq_digest));
    obs_secure_zero(expected, sizeof(expected));
    obs_secure_zero(challenge_hex, sizeof(challenge_hex));
    obs_secure_zero(resp_buf, sizeof(resp_buf));
    return result;
}

int obs_engine_ensure_fg_auth(obs_engine_t *eng)
{
    if (!eng) {
        return -EINVAL;
    }
    if (!eng->st.config_valid || obs_config_validate(&eng->cfg) != 0) {
        return (eng->st.config_err != 0) ? eng->st.config_err : -EINVAL;
    }
    if (engine_should_stop(eng)) {
        return -EINTR;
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
        int rc = write_and_confirm_i64(eng, OBS_PATH_FG_AUTHENTIC, 1);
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
        int hrc = verify_fg_hmac_once(eng);
        if (hrc == -EINTR) {
            return -EINTR;
        }
        if (hrc > 0) {
            int rc = write_and_confirm_i64(eng, OBS_PATH_FG_AUTHENTIC, 1);
            if (rc == 0) {
                eng->st.fg_auth_done = true;
                eng->st.fg_auth_hmac_count++;
                return 0;
            }
            eng->st.fg_auth_fail_count++;
            return rc;
        }
    }

    (void)write_and_confirm_i64(eng, OBS_PATH_FG_AUTHENTIC, 0);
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

    if (engine_should_stop(eng)) {
        return OBS_VDM_ABORTED;
    }

    /* Pre-check: ensure UVDM channel is connected (state != 0) under monotonic budget */
    uint32_t ready_retries = (cmd == OBS_UVDM_CHARGER_VERSION) ? 20u : 4u;
    uint32_t ready_wait_ms = eng->cfg.vdm_poll_interval_ms * 2u;
    uint64_t ready_budget_ms = (uint64_t)ready_retries * (uint64_t)ready_wait_ms;
    if (ready_budget_ms > 2000ULL) {
        ready_budget_ms = 2000ULL;
    }
    uint64_t ready_dl = monotonic_ms() + ready_budget_ms;
    bool ready = false;
    for (uint32_t i = 0u; i < ready_retries; ++i) {
        if (engine_should_stop(eng)) {
            return OBS_VDM_ABORTED;
        }
        int rrc = obs_sysfs_read_str(eng->cfg.sysroot, OBS_PATH_PD_VDM_CMD,
                                     buf, sizeof(buf), &eng->io);
        if (rrc == -ENODATA || rrc == -EAGAIN) {
            if (monotonic_ms() >= ready_dl) {
                break;
            }
            if (!engine_sleep_ms_bounded(eng, ready_wait_ms, ready_dl)) {
                return OBS_VDM_ABORTED;
            }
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
        if (monotonic_ms() >= ready_dl) {
            break;
        }
        if (!engine_sleep_ms_bounded(eng, ready_wait_ms, ready_dl)) {
            return OBS_VDM_ABORTED;
        }
    }
    if (!ready) {
        return OBS_VDM_DISCONNECTED;
    }

    if (obs_sysfs_write_str(eng->cfg.sysroot, OBS_PATH_PD_VDM_CMD,
                            cmd_wire_str, &eng->io) != 0) {
        return OBS_VDM_IO_ERR;
    }

    uint64_t start_ms = monotonic_ms();
    uint64_t deadline_ms = start_ms + (uint64_t)timeout_ms;
    uint32_t max_iters = (eng->cfg.vdm_poll_interval_ms > 0u)
                             ? ((timeout_ms / eng->cfg.vdm_poll_interval_ms) + 2u)
                             : 2000u;
    if (max_iters > 2000u) {
        max_iters = 2000u;
    }

    for (uint32_t iter = 0u; iter < max_iters; ++iter) {
        if (engine_should_stop(eng)) {
            return OBS_VDM_ABORTED;
        }
        int rrc = obs_sysfs_read_str(eng->cfg.sysroot, OBS_PATH_PD_VDM_CMD,
                                     buf, sizeof(buf), &eng->io);
        if (rrc == -ENODATA || rrc == -EAGAIN) {
            if (monotonic_ms() >= deadline_ms) {
                break;
            }
            if (!engine_sleep_ms_bounded(eng, eng->cfg.vdm_poll_interval_ms, deadline_ms)) {
                return OBS_VDM_ABORTED;
            }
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

        if (monotonic_ms() >= deadline_ms) {
            break;
        }
        if (!engine_sleep_ms_bounded(eng, eng->cfg.vdm_poll_interval_ms, deadline_ms)) {
            return OBS_VDM_ABORTED;
        }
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

static bool maybe_request_mi_host_data_role(obs_engine_t *eng)
{
    if (!eng->cfg.enable_mi_dr_swap) {
        return true;
    }
    if (engine_should_stop(eng)) {
        return false;
    }
    /*
     * Strictly gated to svid == 0x2717 && current_state == SNK_Ready.
     * NEVER writes "device" (which would trigger DR_Swap(UFP) and break docks/headsets).
     */
    char role_buf[64];
    if (obs_sysfs_read_str(eng->cfg.sysroot, OBS_PATH_TYPEC_DATA_ROLE,
                           role_buf, sizeof(role_buf), &eng->io) != 0) {
        return true;
    }
    if (strstr(role_buf, "[host]") != NULL) {
        return true;
    }
    if (obs_sysfs_write_str(eng->cfg.sysroot, OBS_PATH_TYPEC_DATA_ROLE,
                            "host", &eng->io) != 0) {
        return true;
    }
    uint64_t budget_ms = (uint64_t)eng->cfg.dr_swap_poll_interval_ms * 5ULL;
    if (budget_ms > 1000ULL) {
        budget_ms = 1000ULL;
    }
    uint64_t dr_dl = monotonic_ms() + budget_ms;
    for (unsigned int i = 0u; i < 5u; ++i) {
        if (monotonic_ms() >= dr_dl) {
            break;
        }
        if (!engine_sleep_ms_bounded(eng, eng->cfg.dr_swap_poll_interval_ms, dr_dl)) {
            return false;
        }
        if (obs_sysfs_read_str(eng->cfg.sysroot, OBS_PATH_TYPEC_DATA_ROLE,
                               role_buf, sizeof(role_buf), &eng->io) == 0 &&
            strstr(role_buf, "[host]") != NULL) {
            return true;
        }
    }
    return !engine_should_stop(eng);
}

#define OBS_TRANSIENT_READ_RETRIES  3u
#define OBS_TRANSIENT_RETRY_WAIT_MS 10u

static obs_wired_state_t read_wired_online_once(obs_engine_t *eng, int *out_err);
static int release_ocp_thermal_guard(obs_engine_t *eng, bool is_disconnect);
static int enforce_ocp_guard_if_raised(obs_engine_t *eng);

static bool has_active_ocp_guard(const obs_engine_t *eng)
{
    return eng && (eng->st.ocp_guard_active || eng->st.ocp_guard_required_ua > 0);
}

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

static bool confirm_verified_zero_and_release_guard(obs_engine_t *eng)
{
    if (!has_active_ocp_guard(eng)) {
        return true;
    }
    int64_t v_check = 1;
    if (obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFIED,
                           &v_check, &eng->io) != 0 ||
        v_check != 0) {
        (void)enforce_ocp_guard_if_raised(eng);
        eng->st.retry_needed = true;
        return false;
    }
    if (release_ocp_thermal_guard(eng, false) != 0) {
        eng->st.retry_needed = true;
        return false;
    }
    return true;
}

static int try_clear_self_verify_process(obs_engine_t *eng, int vp_rc, int64_t *vp)
{
    if (vp_rc == -ENOENT || (vp_rc == 0 && *vp == 0)) {
        eng->st.vp_clear_pending = false;
        return 0;
    }
    if (vp_rc == 0 && *vp != 0 && eng->st.vp_clear_pending) {
        int clr_rc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFY_PROC, 0);
        if (clr_rc == 0) {
            eng->st.vp_clear_pending = false;
            *vp = 0;
            return 0;
        }
        if (has_active_ocp_guard(eng)) {
            (void)enforce_ocp_guard_if_raised(eng);
        }
        eng->st.session_handled = false;
        eng->st.retry_needed = true;
        return clr_rc;
    }
    return 0;
}

/*
 * Tri-state probe for verify_process busy status (P1-02):
 *   - OBS_PROBE_ABSENT:    -ENOENT (node absent on platform)
 *   - OBS_PROBE_READY:     confirmed readable and verify_process == 0
 *   - OBS_PROBE_TRANSIENT: external busy (*out_busy = true, *out_err = 0),
 *                          non-ENOENT I/O/permission/transient error,
 *                          failed self-clear, or stop/-EINTR (*out_err < 0)
 */
static obs_probe_state_t probe_verify_process_idle(obs_engine_t *eng,
                                                   bool *out_busy,
                                                   int *out_err)
{
    if (out_busy) {
        *out_busy = false;
    }
    if (out_err) {
        *out_err = 0;
    }
    if (engine_should_stop(eng)) {
        if (out_err) {
            *out_err = -EINTR;
        }
        return OBS_PROBE_TRANSIENT;
    }

    int64_t vp = 0;
    int vp_rc = obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFY_PROC, &vp, &eng->io);
    if (vp_rc == -EAGAIN || vp_rc == -ENODATA || vp_rc == -EBUSY) {
        uint64_t retry_dl = monotonic_ms() +
            ((uint64_t)OBS_TRANSIENT_READ_RETRIES * (uint64_t)OBS_TRANSIENT_RETRY_WAIT_MS);
        for (unsigned int attempt = 1u; attempt < OBS_TRANSIENT_READ_RETRIES; ++attempt) {
            if (monotonic_ms() >= retry_dl) {
                break;
            }
            if (!engine_sleep_ms_bounded(eng, OBS_TRANSIENT_RETRY_WAIT_MS, retry_dl)) {
                if (out_err) {
                    *out_err = -EINTR;
                }
                return OBS_PROBE_TRANSIENT;
            }
            vp_rc = obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFY_PROC, &vp, &eng->io);
            if (vp_rc != -EAGAIN && vp_rc != -ENODATA && vp_rc != -EBUSY) {
                break;
            }
        }
    }

    if (vp_rc == -ENOENT) {
        eng->st.vp_clear_pending = false;
        if (out_err) {
            *out_err = -ENOENT;
        }
        return OBS_PROBE_ABSENT;
    }
    if (vp_rc != 0) {
        if (out_err) {
            *out_err = vp_rc;
        }
        return OBS_PROBE_TRANSIENT;
    }

    int clr_rc = try_clear_self_verify_process(eng, vp_rc, &vp);
    if (clr_rc != 0) {
        if (out_err) {
            *out_err = clr_rc;
        }
        return OBS_PROBE_TRANSIENT;
    }
    if (vp != 0) {
        if (out_busy) {
            *out_busy = true;
        }
        return OBS_PROBE_TRANSIENT;
    }
    return OBS_PROBE_READY;
}

/*
 * Tri-state probe for PD Policy Engine current_state (P1-02 + P1-05):
 *   - OBS_PROBE_ABSENT:    initial read returned -ENOENT (node absent on platform)
 *   - OBS_PROBE_READY:     confirmed "SNK_Ready"
 *   - OBS_PROBE_TRANSIENT: read/IO error, mid-poll disappearance, stop/-EINTR,
 *                          non-sink state (*out_non_sink = true), or did not reach
 *                          SNK_Ready within the monotonic-bounded wait budget.
 */
static obs_probe_state_t probe_pd_current_state(obs_engine_t *eng,
                                                bool *out_non_sink,
                                                int *out_err)
{
    if (out_non_sink) {
        *out_non_sink = false;
    }
    if (out_err) {
        *out_err = 0;
    }

    char state_buf[64];
    bool ever_seen = false;
    int last_err = 0;
    unsigned int io_err_streak = 0u;
    uint64_t budget_ms = (uint64_t)eng->cfg.dr_swap_poll_interval_ms * 20ULL;
    if (budget_ms > 2000ULL) {
        budget_ms = 2000ULL;
    }
    uint64_t state_dl = monotonic_ms() + budget_ms;

    for (unsigned int attempt = 0u; attempt < 20u; ++attempt) {
        if (engine_should_stop(eng)) {
            if (out_err) {
                *out_err = -EINTR;
            }
            return OBS_PROBE_TRANSIENT;
        }
        int rrc = obs_sysfs_read_str(eng->cfg.sysroot, OBS_PATH_PD_CURRENT_STATE,
                                     state_buf, sizeof(state_buf), &eng->io);
        if (rrc == -ENOENT) {
            if (!ever_seen && attempt == 0u) {
                return OBS_PROBE_ABSENT;
            }
            /* Previously present or mid-poll disappearance is an error, never ready */
            if (out_err) {
                *out_err = -ENOENT;
            }
            return OBS_PROBE_TRANSIENT;
        }
        if (rrc != 0) {
            last_err = rrc;
            io_err_streak++;
            bool retryable = (rrc == -EAGAIN || rrc == -ENODATA || rrc == -EBUSY);
            if (!retryable && io_err_streak >= OBS_TRANSIENT_READ_RETRIES) {
                if (out_err) {
                    *out_err = last_err;
                }
                return OBS_PROBE_TRANSIENT;
            }
            if (monotonic_ms() >= state_dl) {
                break;
            }
            uint32_t step_ms = retryable ? eng->cfg.dr_swap_poll_interval_ms
                                         : OBS_TRANSIENT_RETRY_WAIT_MS;
            if (!engine_sleep_ms_bounded(eng, step_ms, state_dl)) {
                if (out_err) {
                    *out_err = -EINTR;
                }
                return OBS_PROBE_TRANSIENT;
            }
            continue;
        }

        ever_seen = true;
        io_err_streak = 0u;
        last_err = 0;

        if (strcmp(state_buf, "SRC_Ready") == 0 || strcmp(state_buf, "UNKNOWN") == 0) {
            if (out_non_sink) {
                *out_non_sink = true;
            }
            return OBS_PROBE_TRANSIENT;
        }
        if (strcmp(state_buf, "SNK_Ready") == 0) {
            return OBS_PROBE_READY;
        }
        if (read_wired_online_once(eng, NULL) == OBS_WIRED_OFFLINE) {
            if (out_non_sink) {
                *out_non_sink = true;
            }
            return OBS_PROBE_TRANSIENT;
        }
        if (monotonic_ms() >= state_dl) {
            break;
        }
        if (!engine_sleep_ms_bounded(eng, eng->cfg.dr_swap_poll_interval_ms, state_dl)) {
            if (out_err) {
                *out_err = -EINTR;
            }
            return OBS_PROBE_TRANSIENT;
        }
    }

    if (out_err) {
        *out_err = last_err;
    }
    return OBS_PROBE_TRANSIENT;
}

static int run_mi_vdm_handshake(obs_engine_t *eng, bool allow_already_verified)
{
    /*
     * Restart resilience (matching OS4 batterysecret 0x6990):
     * If a 0x2717 session is already verified and UVDM finished (cmd=6 or cmd=7),
     * do not disrupt active 90W charging by re-running VDM or resetting verified.
     */
    if (allow_already_verified && !has_active_ocp_guard(eng)) {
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
                eng->st.retry_needed = false;
                eng->st.last_action = OBS_ACT_MI_ALREADY_VERIFIED;
                return 0;
            }
        }
    }

    if (is_soc_guard_blocked(eng)) {
        int erc = 0;
        int64_t cur_ver = 1;
        int vrc = obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFIED,
                                     &cur_ver, &eng->io);
        if (has_active_ocp_guard(eng)) {
            erc = enforce_ocp_guard_if_raised(eng);
            eng->st.session_handled = false;
            eng->st.retry_needed = true;
        } else if (vrc == 0 && cur_ver == 0) {
            eng->st.retry_needed = false;
        } else if (vrc != 0) {
            eng->st.retry_needed = true;
        }
        eng->st.soc_guard_blocked_count++;
        eng->st.last_action = OBS_ACT_SOC_GUARD_BLOCK;
        return (erc != 0) ? erc : ((vrc != 0) ? vrc : 0);
    }

    char is_pd_buf[32];
    if (obs_sysfs_read_str(eng->cfg.sysroot, OBS_PATH_PD_IS_ADAPTER,
                           is_pd_buf, sizeof(is_pd_buf), &eng->io) == 0 &&
        strncmp(is_pd_buf, "false", 5u) == 0) {
        int vp_rc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFY_PROC, 0);
        int ver_rc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFIED, 0);
        bool guard_cleared = (vp_rc == 0 && ver_rc == 0) &&
                             confirm_verified_zero_and_release_guard(eng);
        if (!guard_cleared && has_active_ocp_guard(eng)) {
            (void)enforce_ocp_guard_if_raised(eng);
        }
        eng->st.session_handled = guard_cleared;
        eng->st.retry_needed = !guard_cleared;
        eng->st.last_action = OBS_ACT_MI_VDM_FAILED;
        return guard_cleared ? 0 : ((vp_rc != 0) ? vp_rc : ((ver_rc != 0) ? ver_rc : -EIO));
    }

    /*
     * Tri-state bounded wait for PD Policy Engine to enter SNK_Ready (P1-02 + P1-05):
     *   - OBS_PROBE_READY / OBS_PROBE_ABSENT (-ENOENT): safe to continue;
     *   - OBS_PROBE_TRANSIENT (I/O error, busy/transitioning, SRC_Ready/UNKNOWN, stop):
     *     NEVER fall through into a conflicting UVDM handshake.
     */
    bool non_sink = false;
    int state_err = 0;
    obs_probe_state_t st_probe = probe_pd_current_state(eng, &non_sink, &state_err);
    if (st_probe == OBS_PROBE_TRANSIENT) {
        if (has_active_ocp_guard(eng)) {
            (void)enforce_ocp_guard_if_raised(eng);
        }
        if (non_sink) {
            if (has_active_ocp_guard(eng)) {
                eng->st.session_handled = false;
                eng->st.retry_needed = true;
            }
            return 0;
        }
        eng->st.session_handled = false;
        eng->st.retry_needed = true;
        eng->st.last_action = OBS_ACT_BUSY_DEFER;
        return state_err;
    }

    int slot = select_pd_key_slot(eng);
    bool keyed_mode = (slot >= 0);
    if ((!keyed_mode && !eng->cfg.mi_probe_zero_key) ||
        (eng->cfg.reverse_authentication && !keyed_mode)) {
        int vp_rc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFY_PROC, 0);
        int ver_rc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFIED, 0);
        bool guard_cleared = (vp_rc == 0 && ver_rc == 0) &&
                             confirm_verified_zero_and_release_guard(eng);
        if (!guard_cleared && has_active_ocp_guard(eng)) {
            (void)enforce_ocp_guard_if_raised(eng);
        }
        eng->st.mi_vdm_fail_count++;
        eng->st.session_handled = guard_cleared;
        eng->st.retry_needed = !guard_cleared;
        eng->st.last_action = OBS_ACT_MI_VDM_FAILED;
        return (vp_rc != 0) ? vp_rc : ((ver_rc != 0) ? ver_rc : -EACCES);
    }

    /*
     * Mark verification in progress BEFORE UVDM sequence and verify write + readback (P1-01).
     * On any non-ENOENT error (e.g. -EACCES / -EIO / readback mismatch), fail closed
     * immediately without launching UVDM. If verify_process is absent (-ENOENT),
     * finalize: unconditionally requires vp_set_rc == 0 && vp_clear_ok so no commit or
     * guard release can ever succeed.
     */
    int vp_set_rc = engine_write_i64(eng, OBS_PATH_PD_VERIFY_PROC, 1);
    if (vp_set_rc == 0) {
        int64_t vp_rb = -1;
        int vp_rb_rc = obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFY_PROC,
                                          &vp_rb, &eng->io);
        if (vp_rb_rc != 0 || vp_rb != 1) {
            int clr_rc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFY_PROC, 0);
            if (clr_rc != 0) {
                eng->st.vp_clear_pending = true;
            }
            if (has_active_ocp_guard(eng)) {
                (void)enforce_ocp_guard_if_raised(eng);
            }
            eng->st.session_handled = false;
            eng->st.retry_needed = true;
            eng->st.mi_vdm_fail_count++;
            eng->st.last_action = OBS_ACT_MI_VDM_FAILED;
            return (vp_rb_rc != 0) ? vp_rb_rc : -EIO;
        }
    } else if (vp_set_rc != -ENOENT) {
        if (has_active_ocp_guard(eng)) {
            (void)enforce_ocp_guard_if_raised(eng);
        }
        eng->st.session_handled = false;
        eng->st.retry_needed = true;
        eng->st.mi_vdm_fail_count++;
        eng->st.last_action = OBS_ACT_MI_VDM_FAILED;
        return vp_set_rc;
    }

    bool verified_ok = false;
    bool cmd4_nak = false;
    bool vdm_timeout = false;
    bool vdm_aborted = false;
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

    if (!maybe_request_mi_host_data_role(eng)) {
        vdm_aborted = true;
        goto finalize;
    }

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
        if (vrc == OBS_VDM_ABORTED) {
            vdm_aborted = true;
            goto finalize;
        }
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
        if (vrc == OBS_VDM_ABORTED) {
            vdm_aborted = true;
            goto finalize;
        }
        if (vrc == OBS_VDM_NAK) {
            cmd4_nak = true;
            eng->st.mi_cmd4_nak_count++;
            goto finalize;
        }
        if (vrc != OBS_VDM_OK) {
            if (vrc == OBS_VDM_TIMEOUT) {
                vdm_timeout = true;
            }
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
        if (vrc == OBS_VDM_ABORTED) {
            vdm_aborted = true;
            goto finalize;
        }
        if (vrc != OBS_VDM_OK) {
            if (vrc == OBS_VDM_TIMEOUT) {
                vdm_timeout = true;
            }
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
            if (vrc == OBS_VDM_ABORTED) {
                vdm_aborted = true;
                goto finalize;
            }
            if (vrc == OBS_VDM_DISCONNECTED || vrc == OBS_VDM_IO_ERR) {
                goto finalize;
            }
        }

        obs_vdm_rc_t vrc6 = send_and_wait_vdm_cmd(eng, OBS_UVDM_VERIFIED,
                                                  "6,01000000", 500u,
                                                  resp_payload, sizeof(resp_payload));
        if (vrc6 == OBS_VDM_ABORTED) {
            vdm_aborted = true;
            goto finalize;
        }
        if (vrc6 != OBS_VDM_OK) {
            if (vrc6 == OBS_VDM_TIMEOUT) {
                vdm_timeout = true;
            }
            goto finalize;
        }
    } else {
        obs_vdm_rc_t vrc6 = send_and_wait_vdm_cmd(eng, OBS_UVDM_VERIFIED,
                                                  "6,01000000", 1000u,
                                                  resp_payload, sizeof(resp_payload));
        if (vrc6 == OBS_VDM_ABORTED) {
            vdm_aborted = true;
            goto finalize;
        }
        if (vrc6 != OBS_VDM_OK) {
            if (vrc6 == OBS_VDM_TIMEOUT) {
                vdm_timeout = true;
            }
            goto finalize;
        }

        if (obs_hex_encode(hmac_out + OBS_PD_DIGEST_CMP_SIZE, OBS_PD_DIGEST_CMP_SIZE,
                           hex_buf, sizeof(hex_buf)) != 0) {
            goto finalize;
        }
        snprintf(wire_buf, sizeof(wire_buf), "%d,%s", OBS_UVDM_REVERSE_AUTHEN, hex_buf);
        obs_vdm_rc_t vrc8 = send_and_wait_vdm_cmd(eng, OBS_UVDM_REVERSE_AUTHEN, wire_buf, 1000u,
                                                  resp_payload, sizeof(resp_payload));
        if (vrc8 == OBS_VDM_ABORTED) {
            vdm_aborted = true;
            goto finalize;
        }
        if (vrc8 != OBS_VDM_OK) {
            if (vrc8 == OBS_VDM_TIMEOUT) {
                vdm_timeout = true;
            }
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
            if (vrc7 == OBS_VDM_ABORTED) {
                vdm_aborted = true;
                goto finalize;
            }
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
     * CRITICAL ORDER (ex_pd_protocol.c:807) + P1-01 readback confirmation:
     * MUST write AND confirm verify_process == 0 BEFORE verified = 1, and MUST
     * confirm verified == 1 via readback before releasing any OCP guard or
     * counting handshake success.
     */
    int vp_clear_rc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFY_PROC, 0);
    /* Strictly require vp_clear_rc == 0 (never exempt dual -ENOENT). */
    bool vp_clear_ok = (vp_clear_rc == 0);
    if (vp_clear_ok) {
        eng->st.vp_clear_pending = false;
    } else if (vp_set_rc == 0) {
        eng->st.vp_clear_pending = true;
    }

    if (verified_ok) {
        if (!vp_clear_ok || vp_set_rc != 0) {
            if (has_active_ocp_guard(eng)) {
                (void)enforce_ocp_guard_if_raised(eng);
            }
            eng->st.session_handled = false;
            eng->st.retry_needed = true;
            return (!vp_clear_ok) ? vp_clear_rc : vp_set_rc;
        }
        int ver_wrc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFIED, 1);
        if (ver_wrc != 0) {
            if (has_active_ocp_guard(eng)) {
                (void)enforce_ocp_guard_if_raised(eng);
            }
            eng->st.session_handled = false;
            eng->st.retry_needed = true;
            return ver_wrc;
        }
        if (has_active_ocp_guard(eng)) {
            int rel_rc = release_ocp_thermal_guard(eng, false);
            if (rel_rc != 0) {
                eng->st.session_handled = false;
                eng->st.retry_needed = true;
                return rel_rc;
            }
        }
        eng->st.session_handled = true;
        eng->st.retry_needed = false;
        if (keyed_mode) {
            eng->st.mi_vdm_keyed_ok_count++;
            eng->st.last_action = OBS_ACT_MI_VDM_KEYED_OK;
        } else {
            eng->st.mi_vdm_probe_ok_count++;
            eng->st.last_action = OBS_ACT_MI_VDM_PROBE_OK;
        }
        return 0;
    }

    if (vdm_aborted) {
        if (has_active_ocp_guard(eng)) {
            (void)enforce_ocp_guard_if_raised(eng);
        }
        eng->st.session_handled = false;
        eng->st.retry_needed = true;
        eng->st.last_action = OBS_ACT_MI_VDM_FAILED;
        return (!vp_clear_ok) ? vp_clear_rc : -EINTR;
    }

    if (vdm_timeout) {
        if (has_active_ocp_guard(eng)) {
            (void)enforce_ocp_guard_if_raised(eng);
        } else {
            (void)write_and_confirm_i64(eng, OBS_PATH_PD_VERIFIED, 0);
        }
        eng->st.session_handled = false;
        eng->st.retry_needed = true;
        eng->st.mi_vdm_fail_count++;
        eng->st.last_action = OBS_ACT_MI_VDM_FAILED;
        return (!vp_clear_ok) ? vp_clear_rc : -ETIMEDOUT;
    }

    int ver_clr_rc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFIED, 0);
    if (!vp_clear_ok || ver_clr_rc != 0) {
        if (has_active_ocp_guard(eng)) {
            (void)enforce_ocp_guard_if_raised(eng);
        }
        eng->st.session_handled = false;
        eng->st.retry_needed = true;
        eng->st.mi_vdm_fail_count++;
        eng->st.last_action = cmd4_nak ? OBS_ACT_MI_VDM_CMD4_NAK : OBS_ACT_MI_VDM_FAILED;
        return (!vp_clear_ok) ? vp_clear_rc : ver_clr_rc;
    }
    bool guard_cleared = confirm_verified_zero_and_release_guard(eng);
    eng->st.session_handled = guard_cleared;
    if (guard_cleared) {
        eng->st.retry_needed = false;
    }
    eng->st.mi_vdm_fail_count++;
    eng->st.last_action = cmd4_nak ? OBS_ACT_MI_VDM_CMD4_NAK : OBS_ACT_MI_VDM_FAILED;
    return -EACCES;
}

static int release_ocp_thermal_guard(obs_engine_t *eng, bool is_disconnect)
{
    if (eng->st.ocp_guard_active) {
        int64_t cur_ua = -1;
        int rrc = obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_THERMAL_WIRED_UA,
                                     &cur_ua, &eng->io);
        if (rrc != 0 || cur_ua < 0) {
            eng->st.ocp_release_fail_count++;
            eng->st.retry_needed = true;
            return (rrc != 0) ? rrc : -EINVAL;
        }
        /*
         * On USB disconnect always write 0 to clear sic_chg_curr cleanly rather than
         * writing back a stale pre-auth kernel sic_init_fcc value (e.g. 12400000).
         * On inline rollback while still plugged in, restore ocp_guard_prev_ua.
         *
         * If another component has set a strictly stricter positive thermal limit
         * (0 < cur_ua < ocp_guard_applied_ua and stricter than restore_ua), preserve
         * that stricter cap explicitly and record ocp_stricter_kept_count without
         * overwriting it.
         *
         * In ALL other cases (including cur_ua == ocp_guard_applied_ua, cur_ua == 0,
         * or an externally raised cur_ua > ocp_guard_applied_ua such as 15600000),
         * NEVER skip restore write and clear guard state silently: perform the restore
         * write AND post-write readback verify, clearing internal guard state ONLY
         * after both write and readback confirm verify_ua == restore_ua.
         */
        int64_t restore_ua = is_disconnect ? 0 : eng->st.ocp_guard_prev_ua;
        if (restore_ua < 0) {
            restore_ua = 0;
        }
        bool external_stricter = (cur_ua > 0 &&
                                  cur_ua < eng->st.ocp_guard_applied_ua &&
                                  (restore_ua == 0 || cur_ua < restore_ua));
        if (external_stricter) {
            eng->st.ocp_stricter_kept_count++;
        } else {
            int wrc = engine_write_i64(eng, OBS_PATH_THERMAL_WIRED_UA, restore_ua);
            if (wrc != 0) {
                eng->st.ocp_release_fail_count++;
                eng->st.retry_needed = true;
                return wrc;
            }
            int64_t verify_ua = -1;
            int vrc = obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_THERMAL_WIRED_UA,
                                         &verify_ua, &eng->io);
            if (vrc != 0 || verify_ua != restore_ua) {
                eng->st.ocp_release_fail_count++;
                eng->st.retry_needed = true;
                return (vrc != 0) ? vrc : -EIO;
            }
        }
    }
    eng->st.ocp_guard_active = false;
    eng->st.ocp_guard_applied_ua = 0;
    eng->st.ocp_guard_prev_ua = 0;
    eng->st.ocp_guard_required_ua = 0;
    return 0;
}

static int apply_ocp_thermal_guard(obs_engine_t *eng, uint32_t max_adp_curr_ma)
{
    if (!eng || !eng->st.config_valid || obs_config_validate(&eng->cfg) != 0) {
        return -EINVAL;
    }
    uint32_t guarded_fcc_ma = obs_calc_ocp_guarded_fcc_ma(max_adp_curr_ma,
                                                          eng->cfg.div4_ocp_fcc_deduct_ma,
                                                          eng->cfg.div4_max_fcc_ma);
    int64_t target_ua = (int64_t)guarded_fcc_ma * 1000LL;
    int64_t cur_ua = -1;

    int rrc = obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_THERMAL_WIRED_UA,
                                 &cur_ua, &eng->io);
    if (rrc != 0) {
        /* NEVER treat thermal node read failure as 0: block promotion and preserve safety cap */
        eng->st.retry_needed = true;
        return rrc;
    }
    if (cur_ua < 0) {
        eng->st.retry_needed = true;
        return -EINVAL;
    }

    eng->st.ocp_guard_required_ua = target_ua;

    /* Safety rule: NEVER raise wired_chg_curr above an existing stricter non-zero thermal cap */
    if (cur_ua > 0 && cur_ua <= target_ua) {
        eng->st.ocp_stricter_kept_count++;
        return 0;
    }

    int rc = engine_write_i64(eng, OBS_PATH_THERMAL_WIRED_UA, target_ua);
    if (rc != 0) {
        eng->st.retry_needed = true;
        return rc;
    }

    /*
     * Persist recoverable guard state immediately once the sysfs write itself
     * succeeds, BEFORE post-write readback verification: if readback fails
     * transiently or returns a mismatched value, wired_chg_curr has already
     * been written and MUST remain tracked so rollback/release never skips
     * restoring ocp_guard_prev_ua. Only record ocp_guard_prev_ua on initial
     * activation so an existing original restore baseline is never overwritten.
     */
    if (!eng->st.ocp_guard_active) {
        eng->st.ocp_guard_prev_ua = (cur_ua > 0) ? cur_ua : 0;
    }
    eng->st.ocp_guard_active = true;
    eng->st.ocp_guard_applied_ua = target_ua;

    int64_t verify_ua = -1;
    int vrc = obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_THERMAL_WIRED_UA,
                                 &verify_ua, &eng->io);
    if (vrc != 0 || verify_ua <= 0 || verify_ua > target_ua) {
        eng->st.retry_needed = true;
        return (vrc != 0) ? vrc : -EIO;
    }

    eng->st.ocp_guard_applied_ua = verify_ua;
    return 0;
}

/*
 * Re-enforce the -800mA FCC guardrail if kernel mca_charger_thermal updated
 * sic_init_fcc upward (e.g. 6600mA -> 15600mA on MCA_EVENT_CHARGE_TYPE_CHANGE)
 * or another thermal daemon relaxed a stricter cap above target_ua.
 * Never raises an active stricter cap (0 < cur_ua <= target_ua).
 * Returns 0 only when the final readback confirms 0 < effective_ua <= target_ua.
 */
static int enforce_ocp_guard_if_raised(obs_engine_t *eng)
{
    int64_t target_ua = eng->st.ocp_guard_required_ua;
    if (target_ua <= 0) {
        return 0;
    }
    int64_t cur_ua = -1;
    int rrc = obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_THERMAL_WIRED_UA,
                                 &cur_ua, &eng->io);
    if (rrc != 0) {
        eng->st.retry_needed = true;
        return rrc;
    }
    if (cur_ua < 0) {
        eng->st.retry_needed = true;
        return -EINVAL;
    }
    if (cur_ua > 0 && cur_ua <= target_ua) {
        return 0;
    }
    int wrc = engine_write_i64(eng, OBS_PATH_THERMAL_WIRED_UA, target_ua);
    if (wrc != 0) {
        eng->st.retry_needed = true;
        return wrc;
    }
    if (!eng->st.ocp_guard_active) {
        eng->st.ocp_guard_prev_ua = 0;
    }
    eng->st.ocp_guard_active = true;
    eng->st.ocp_guard_applied_ua = target_ua;

    int64_t verify_ua = -1;
    int vrc = obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_THERMAL_WIRED_UA,
                                 &verify_ua, &eng->io);
    if (vrc != 0 || verify_ua <= 0 || verify_ua > target_ua) {
        eng->st.retry_needed = true;
        return (vrc != 0) ? vrc : -EIO;
    }
    eng->st.ocp_guard_applied_ua = verify_ua;
    return 0;
}

/*
 * Attempt to demote out of high-power DIV_4 into a confirmed conservative non-DIV_4
 * state (verify_process == 0 AND verified == 0) and release the OCP thermal guard.
 * Every required write, readback, and release check MUST succeed; on ANY failure,
 * retain conservative OCP protection and return false.
 */
static bool try_demote_to_conservative_non_div4(obs_engine_t *eng)
{
    int vp_rc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFY_PROC, 0);
    int ver_rc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFIED, 0);
    if (vp_rc != 0 || ver_rc != 0) {
        if (has_active_ocp_guard(eng)) {
            (void)enforce_ocp_guard_if_raised(eng);
        }
        eng->st.retry_needed = true;
        return false;
    }
    int rel_rc = release_ocp_thermal_guard(eng, false);
    if (rel_rc != 0) {
        if (has_active_ocp_guard(eng)) {
            (void)enforce_ocp_guard_if_raised(eng);
        }
        eng->st.retry_needed = true;
        return false;
    }
    eng->st.last_action = OBS_ACT_PPS_DIV2_UNBLOCK;
    return true;
}

static bool read_and_parse_pps_caps(obs_engine_t *eng, obs_pps_caps_t *out_caps,
                                    int *out_caps_rc, int *out_parse_rc)
{
    char caps_buf[4096];
    size_t caps_len = 0u;
    memset(out_caps, 0, sizeof(*out_caps));
    int caps_rc = obs_sysfs_read_raw(eng->cfg.sysroot, OBS_PATH_TCPC_CAPS_INFO,
                                     caps_buf, sizeof(caps_buf), &caps_len, &eng->io);
    if (caps_rc == 0 && caps_len >= sizeof(caps_buf) - 1u) {
        /* Refuse silently truncated caps_info buffers */
        caps_rc = -E2BIG;
    }
    int parse_rc = -ENODATA;
    if (caps_rc == 0) {
        parse_rc = obs_parse_tcpc_caps_info(caps_buf, out_caps);
    }
    if (out_caps_rc) {
        *out_caps_rc = caps_rc;
    }
    if (out_parse_rc) {
        *out_parse_rc = parse_rc;
    }
    return (caps_rc == 0 && parse_rc == 0 && out_caps->has_caps_info);
}

static int handle_pps_missing_caps_fail_closed(obs_engine_t *eng,
                                               int caps_rc, int parse_rc)
{
    /*
     * Whenever caps_info is unreadable, header-only (zero valid entries), or truncated
     * on a path requiring capability records (verified != 0 OR verified == 0 PD_PPS,
     * including retries after demotion from verified=1), NEVER finalize the session
     * (session_handled=false, retry_needed=true) and NEVER promote verified=1 or
     * verify_process=1. Apply/maintain the most conservative DIV_4 OCP cap (or confirm
     * demotion to verified=0 if the thermal node cannot be enforced).
     */
    int err = (caps_rc != 0) ? caps_rc : ((parse_rc != 0) ? parse_rc : -ENODATA);
    int grc = apply_ocp_thermal_guard(eng, eng->cfg.div4_ocp_min_curr_ma);
    if (grc == 0) {
        grc = enforce_ocp_guard_if_raised(eng);
    }
    if (grc == 0) {
        eng->st.last_action = OBS_ACT_PPS_DIV4_OCP_GUARD;
    } else {
        (void)try_demote_to_conservative_non_div4(eng);
    }
    eng->st.session_handled = false;
    eng->st.retry_needed = true;
    return err;
}

static int handle_generic_pps(obs_engine_t *eng, obs_usb_type_t usb_type)
{
    if (!eng->cfg.enable_generic_pps) {
        return 0;
    }

    bool vp_busy = false;
    int vp_err = 0;
    obs_probe_state_t vp_probe = probe_verify_process_idle(eng, &vp_busy, &vp_err);
    if (vp_probe == OBS_PROBE_TRANSIENT) {
        if (has_active_ocp_guard(eng)) {
            int erc = enforce_ocp_guard_if_raised(eng);
            if (!vp_busy) {
                eng->st.ocp_guard_held_on_err_count++;
            }
            eng->st.retry_needed = true;
            if (vp_busy && erc != 0) {
                eng->st.session_handled = false;
                return erc;
            }
        }
        eng->st.last_action = OBS_ACT_BUSY_DEFER;
        eng->st.retry_needed = true;
        if (vp_busy) {
            return 0;
        }
        eng->st.session_handled = false;
        return (vp_err != 0) ? vp_err : -EIO;
    }

    obs_pps_caps_t caps;
    int caps_rc = 0;
    int parse_rc = 0;
    bool caps_ok = read_and_parse_pps_caps(eng, &caps, &caps_rc, &parse_rc);

    int64_t verified = 0;
    int ver_rc = obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFIED,
                                    &verified, &eng->io);
    if (ver_rc != 0) {
        eng->st.retry_needed = true;
        return ver_rc;
    }
    if (verified != 0) {
        /*
         * Restart resilience when already in verified/high-power state:
         *  - If caps_info is temporarily unreadable/unparseable, NEVER set session_handled
         *    and swallow the fault. Apply the most conservative DIV_4 OCP cap (or demote
         *    verified=0 if guard cannot be established), keep pending recovery, and retry.
         *  - If caps_info shows a 45W-80W (3000-4199mA) generic 20V PPS charger, enforce
         *    and verify the -800mA FCC OCP guard; on failure, NEVER set session_handled,
         *    demote to confirmed conservative non-DIV_4 if possible, and return the error.
         */
        if (!caps_ok) {
            return handle_pps_missing_caps_fail_closed(eng, caps_rc, parse_rc);
        }
        if (caps.has_div4_apdo &&
            caps.div4_max_mv >= eng->cfg.div4_min_volt_mv &&
            caps.div4_max_w >= eng->cfg.div4_min_power_w &&
            caps.div4_max_ma >= eng->cfg.div4_ocp_min_curr_ma &&
            caps.div4_max_ma < eng->cfg.div4_uncapped_curr_ma) {
            uint32_t req_fcc_ma = obs_calc_ocp_guarded_fcc_ma(caps.div4_max_ma,
                                                              eng->cfg.div4_ocp_fcc_deduct_ma,
                                                              eng->cfg.div4_max_fcc_ma);
            int grc = apply_ocp_thermal_guard(eng, caps.div4_max_ma);
            if (grc == 0) {
                grc = enforce_ocp_guard_if_raised(eng);
            }
            if (grc != 0) {
                if (!try_demote_to_conservative_non_div4(eng)) {
                    eng->st.ocp_guard_required_ua = (int64_t)req_fcc_ma * 1000LL;
                }
                eng->st.session_handled = false;
                eng->st.retry_needed = true;
                return grc;
            }
            eng->st.last_action = OBS_ACT_PPS_DIV4_OCP_GUARD;
            eng->st.session_handled = true;
            eng->st.retry_needed = false;
            return 0;
        }
        if (has_active_ocp_guard(eng)) {
            int rel_rc = release_ocp_thermal_guard(eng, false);
            if (rel_rc != 0) {
                eng->st.session_handled = false;
                eng->st.retry_needed = true;
                return rel_rc;
            }
        }
        eng->st.session_handled = true;
        eng->st.retry_needed = false;
        return 0;
    }

    bool is_pps_type = (usb_type == OBS_USB_TYPE_USB_PD_PPS);
    bool is_fixed_pd = (usb_type == OBS_USB_TYPE_USB_PD);

    /*
     * PD_PPS path (including verified=0 fresh plug-in or post-demotion retry) and any
     * state carrying an active OCP guard MUST validate non-empty caps_info BEFORE the
     * high-SOC early return so missing/header-only/truncated caps_info NEVER bypasses
     * fail-closed conservative protection and pending retry.
     */
    if (!caps_ok && (is_pps_type || has_active_ocp_guard(eng))) {
        return handle_pps_missing_caps_fail_closed(eng, caps_rc, parse_rc);
    }

    if (is_soc_guard_blocked(eng)) {
        /*
         * High-SOC guardrail (verified == 0, caps_ok already validated above for PD_PPS
         * and active-guard states): NEVER start a new unlock/auth (zero verified=1 or
         * verify_process=1 writes). If an earlier missing-caps fail-closed cycle applied
         * a temporary conservative OCP guard while verified == 0, release it cleanly with
         * readback verification before clearing retry_needed; if release fails, retain
         * the guard and keep retry_needed = true.
         */
        if (has_active_ocp_guard(eng)) {
            int rel_rc = release_ocp_thermal_guard(eng, false);
            if (rel_rc != 0) {
                eng->st.session_handled = false;
                eng->st.retry_needed = true;
                return rel_rc;
            }
        }
        eng->st.session_handled = false;
        eng->st.retry_needed = false;
        eng->st.soc_guard_blocked_count++;
        eng->st.last_action = OBS_ACT_SOC_GUARD_BLOCK;
        return 0;
    }

    if (!is_pps_type && !caps.has_div4_apdo && !caps.has_div2_apdo) {
        if (has_active_ocp_guard(eng)) {
            int rel_rc = release_ocp_thermal_guard(eng, false);
            if (rel_rc != 0) {
                eng->st.session_handled = false;
                eng->st.retry_needed = true;
                return rel_rc;
            }
        }
        if (is_fixed_pd) {
            /* Unblock fixed PD immediately rather than waiting 10s check_pd_secret_work */
            int vp_wrc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFY_PROC, 0);
            if (vp_wrc != 0) {
                eng->st.session_handled = false;
                eng->st.retry_needed = true;
                return vp_wrc;
            }
            eng->st.session_handled = true;
            eng->st.retry_needed = false;
            eng->st.last_action = OBS_ACT_FIXED_PD_UNBLOCK;
        }
        return 0;
    }

    if (!caps_ok) {
        return handle_pps_missing_caps_fail_closed(eng, caps_rc, parse_rc);
    }

    if (caps.has_div4_apdo &&
        caps.div4_max_mv >= eng->cfg.div4_min_volt_mv &&
        caps.div4_max_w >= eng->cfg.div4_min_power_w) {
        if (caps.div4_max_ma >= eng->cfg.div4_uncapped_curr_ma) {
            /* 100W/140W 5A-class generic PPS: release any temporary conservative cap, then direct uncapped DIV_4 */
            if (has_active_ocp_guard(eng)) {
                int rel_rc = release_ocp_thermal_guard(eng, false);
                if (rel_rc != 0) {
                    eng->st.session_handled = false;
                    eng->st.retry_needed = true;
                    return rel_rc;
                }
            }
            int vp_wrc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFY_PROC, 0);
            if (vp_wrc != 0) {
                eng->st.session_handled = false;
                eng->st.retry_needed = true;
                return vp_wrc;
            }
            int rc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFIED, 1);
            if (rc == 0) {
                eng->st.session_handled = true;
                eng->st.retry_needed = false;
                eng->st.pps_div4_full_count++;
                eng->st.last_action = OBS_ACT_PPS_DIV4_FULL;
            } else {
                eng->st.session_handled = false;
                eng->st.retry_needed = true;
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
                /* Fail-safe: if thermal voter cannot be read/written, do NOT promote to DIV_4! */
                if (!eng->st.ocp_guard_active) {
                    eng->st.ocp_guard_required_ua = 0;
                }
                int vp_wrc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFY_PROC, 0);
                eng->st.session_handled = false;
                eng->st.retry_needed = true;
                if (vp_wrc == 0) {
                    eng->st.pps_div2_unblocked_count++;
                    eng->st.last_action = OBS_ACT_PPS_DIV2_UNBLOCK;
                }
                return grc;
            }
            int vp_wrc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFY_PROC, 0);
            if (vp_wrc != 0) {
                (void)confirm_verified_zero_and_release_guard(eng);
                eng->st.session_handled = false;
                eng->st.retry_needed = true;
                return vp_wrc;
            }
            int wrc = engine_write_i64(eng, OBS_PATH_PD_VERIFIED, 1);
            int rc = wrc;
            if (wrc == 0) {
                int64_t ver_rb = -1;
                int rb_rc = obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFIED,
                                               &ver_rb, &eng->io);
                if (rb_rc != 0) {
                    rc = rb_rc;
                } else if (ver_rb != 1) {
                    rc = -EIO;
                }
            }
            if (rc == 0) {
                /*
                 * Unconditionally read back and re-enforce the final thermal cap immediately
                 * after verified=1 (even when ocp_guard_active is already true) to eliminate
                 * the race window where mca_charger_thermal raises sic_init_fcc on PD_VERIFY.
                 */
                eng->st.ocp_post_commit_verify_count++;
                int erc = enforce_ocp_guard_if_raised(eng);
                if (erc != 0) {
                    (void)try_demote_to_conservative_non_div4(eng);
                    eng->st.session_handled = false;
                    eng->st.retry_needed = true;
                    return erc;
                }
                eng->st.session_handled = true;
                eng->st.retry_needed = false;
                eng->st.pps_div4_ocp_guarded_count++;
                eng->st.last_action = OBS_ACT_PPS_DIV4_OCP_GUARD;
            } else {
                if (wrc != 0) {
                    (void)confirm_verified_zero_and_release_guard(eng);
                } else if (!confirm_verified_zero_and_release_guard(eng)) {
                    (void)try_demote_to_conservative_non_div4(eng);
                    if (has_active_ocp_guard(eng)) {
                        (void)enforce_ocp_guard_if_raised(eng);
                    }
                }
                eng->st.session_handled = false;
                eng->st.retry_needed = true;
            }
            return rc;
        }
    }

    /*
     * 11V/5A DIV_2-only PPS (or <3000mA 20V PPS, with validated non-empty caps_info):
     * Release any temporary conservative cap from an earlier missing-caps retry,
     * keep verified=0, and actively write + confirm verify_process=0 to trigger
     * MCA_EVENT_CHARGE_VERIFY_PROCESS_END and prevent 18W Buck deadlock.
     */
    if (has_active_ocp_guard(eng)) {
        int rel_rc = release_ocp_thermal_guard(eng, false);
        if (rel_rc != 0) {
            eng->st.session_handled = false;
            eng->st.retry_needed = true;
            return rel_rc;
        }
    }
    int rc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFY_PROC, 0);
    if (rc == 0) {
        eng->st.session_handled = true;
        eng->st.retry_needed = false;
        eng->st.pps_div2_unblocked_count++;
        eng->st.last_action = OBS_ACT_PPS_DIV2_UNBLOCK;
    } else {
        eng->st.session_handled = false;
        eng->st.retry_needed = true;
    }
    return rc;
}

static obs_wired_state_t read_wired_online_once(obs_engine_t *eng, int *out_err)
{
    int64_t online = 0;
    int rc_sub = obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_SUBPMIC_ONLINE, &online, &eng->io);
    if (rc_sub != -ENOENT) {
        eng->st.subpmic_online_seen = true;
    }
    if (rc_sub == 0) {
        if (out_err) {
            *out_err = 0;
        }
        return (online != 0) ? OBS_WIRED_ONLINE : OBS_WIRED_OFFLINE;
    }

    int rc_usb = obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_USB_ONLINE, &online, &eng->io);
    if (rc_sub == -ENOENT && !eng->st.subpmic_online_seen) {
        /* Platform statically lacks subpmic-battery/adapter_online: use usb/online */
        if (rc_usb == 0) {
            if (out_err) {
                *out_err = 0;
            }
            return (online != 0) ? OBS_WIRED_ONLINE : OBS_WIRED_OFFLINE;
        }
        if (out_err) {
            *out_err = rc_usb;
        }
        return OBS_WIRED_UNKNOWN;
    }

    /*
     * Primary subpmic adapter_online exists (or existed previously and transiently vanished
     * with -ENOENT at runtime): an affirmative usb/online == 1 proves wired presence, but
     * usb/online == 0 MUST NOT be treated as confirmed physical unplug while primary read
     * errored or vanished unexpectedly.
     */
    if (rc_usb == 0 && online != 0) {
        if (out_err) {
            *out_err = 0;
        }
        return OBS_WIRED_ONLINE;
    }
    if (out_err) {
        *out_err = rc_sub;
    }
    return OBS_WIRED_UNKNOWN;
}

static obs_wired_state_t read_wired_online_state(obs_engine_t *eng, int *out_err)
{
    int err = 0;
    obs_wired_state_t st = read_wired_online_once(eng, &err);
    if (st != OBS_WIRED_UNKNOWN ||
        (!has_active_ocp_guard(eng) && !eng->st.subpmic_online_seen && err == -ENOENT)) {
        if (out_err) {
            *out_err = err;
        }
        return st;
    }

    uint64_t retry_dl = monotonic_ms() +
        ((uint64_t)OBS_TRANSIENT_READ_RETRIES * (uint64_t)OBS_TRANSIENT_RETRY_WAIT_MS);
    for (unsigned int attempt = 1u; attempt < OBS_TRANSIENT_READ_RETRIES; ++attempt) {
        if (monotonic_ms() >= retry_dl) {
            break;
        }
        if (!engine_sleep_ms_bounded(eng, OBS_TRANSIENT_RETRY_WAIT_MS, retry_dl)) {
            err = -EINTR;
            break;
        }
        st = read_wired_online_once(eng, &err);
        if (st != OBS_WIRED_UNKNOWN) {
            break;
        }
    }
    if (out_err) {
        *out_err = err;
    }
    return st;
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
    if (!eng->st.config_valid || obs_config_validate(&eng->cfg) != 0) {
        return (eng->st.config_err != 0) ? eng->st.config_err : -EINVAL;
    }

    int wired_err = 0;
    obs_wired_state_t wired_state = read_wired_online_state(eng, &wired_err);
    eng->st.last_wired_state = wired_state;
    bool wireless = is_wireless_online(eng);

    /* Ensure battery authentic=1 is latched whenever offline/wired/wireless needs it */
    if (!eng->st.fg_auth_done) {
        int fg_rc = obs_engine_ensure_fg_auth(eng);
        if (fg_rc == -EINTR) {
            return -EINTR;
        }
    }

    if (wired_err == -EINTR || engine_should_stop(eng)) {
        if (has_active_ocp_guard(eng)) {
            (void)enforce_ocp_guard_if_raised(eng);
            eng->st.retry_needed = true;
        }
        return -EINTR;
    }

    if (wired_state == OBS_WIRED_UNKNOWN) {
        if (has_active_ocp_guard(eng)) {
            (void)enforce_ocp_guard_if_raised(eng);
            eng->st.ocp_guard_held_on_err_count++;
            eng->st.retry_needed = true;
            return (wired_err != 0) ? wired_err : -EIO;
        }
        if (wireless && eng->st.fg_auth_done) {
            eng->st.last_action = OBS_ACT_FG_AUTH_ONLY;
        }
        eng->st.retry_needed = true;
        return (wired_err != 0) ? wired_err : -EIO;
    }

    if (wired_state == OBS_WIRED_OFFLINE) {
        if (eng->st.session_handled || has_active_ocp_guard(eng) ||
            eng->st.last_svid != 0u || eng->st.vp_clear_pending) {
            int rel_rc = release_ocp_thermal_guard(eng, true);
            if (rel_rc != 0) {
                return rel_rc;
            }
            if (eng->st.vp_clear_pending) {
                int clr_rc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFY_PROC, 0);
                if (clr_rc == 0 || clr_rc == -ENOENT) {
                    eng->st.vp_clear_pending = false;
                } else {
                    eng->st.retry_needed = true;
                    return clr_rc;
                }
            }
            eng->st.session_handled = false;
            eng->st.last_svid = 0u;
            eng->st.last_adapter_id = 0u;
            eng->st.retry_needed = false;
            eng->st.disconnect_count++;
            eng->st.last_action = OBS_ACT_DISCONNECTED;
        } else {
            eng->st.retry_needed = false;
            if (wireless && eng->st.fg_auth_done) {
                eng->st.last_action = OBS_ACT_FG_AUTH_ONLY;
            }
        }
        return 0;
    }

    obs_usb_type_t usb_type = OBS_USB_TYPE_UNKNOWN;
    obs_usb_type_src_t usb_src = OBS_USB_TYPE_SRC_NONE;
    int type_rc = obs_sysfs_read_usb_type(eng->cfg.sysroot, &usb_type, &usb_src, &eng->io);
    if (has_active_ocp_guard(eng) && (type_rc != 0 || usb_type == OBS_USB_TYPE_UNKNOWN)) {
        uint64_t type_dl = monotonic_ms() +
            ((uint64_t)OBS_TRANSIENT_READ_RETRIES * (uint64_t)OBS_TRANSIENT_RETRY_WAIT_MS);
        for (unsigned int attempt = 1u; attempt < OBS_TRANSIENT_READ_RETRIES; ++attempt) {
            if (monotonic_ms() >= type_dl) {
                break;
            }
            if (!engine_sleep_ms_bounded(eng, OBS_TRANSIENT_RETRY_WAIT_MS, type_dl)) {
                type_rc = -EINTR;
                break;
            }
            type_rc = obs_sysfs_read_usb_type(eng->cfg.sysroot, &usb_type, &usb_src, &eng->io);
            if (type_rc == 0 && usb_type != OBS_USB_TYPE_UNKNOWN) {
                break;
            }
        }
    }
    if (type_rc != 0) {
        usb_type = OBS_USB_TYPE_UNKNOWN;
        usb_src = OBS_USB_TYPE_SRC_NONE;
    }
    eng->st.last_usb_type = usb_type;
    eng->st.last_usb_type_src = usb_src;

    /*
     * Transient USB type I/O errors or Unknown state MUST NEVER revoke an active
     * OCP thermal guardrail: keep stricter cap intact and schedule bounded retry.
     */
    if (type_rc != 0 || usb_type == OBS_USB_TYPE_UNKNOWN) {
        if (has_active_ocp_guard(eng)) {
            (void)enforce_ocp_guard_if_raised(eng);
            eng->st.ocp_guard_held_on_err_count++;
            eng->st.retry_needed = true;
            return (type_rc != 0) ? type_rc : -EAGAIN;
        }
        if (type_rc != 0) {
            eng->st.retry_needed = true;
            return type_rc;
        }
        return 0;
    }

    bool pd_candidate = (usb_type == OBS_USB_TYPE_USB_PD ||
                         usb_type == OBS_USB_TYPE_USB_PD_PPS);
    if (!pd_candidate) {
        if (eng->st.session_handled || has_active_ocp_guard(eng) || eng->st.vp_clear_pending) {
            if (eng->st.vp_clear_pending) {
                int clr_rc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFY_PROC, 0);
                if (clr_rc == 0 || clr_rc == -ENOENT) {
                    eng->st.vp_clear_pending = false;
                } else {
                    if (has_active_ocp_guard(eng)) {
                        (void)enforce_ocp_guard_if_raised(eng);
                    }
                    eng->st.session_handled = false;
                    eng->st.retry_needed = true;
                    return clr_rc;
                }
            }
            if (has_active_ocp_guard(eng)) {
                /* Confirm DIV_4 has safely exited (verified == 0) before releasing OCP cap */
                int64_t cur_ver = 1;
                int vrc = obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFIED,
                                             &cur_ver, &eng->io);
                if (vrc != 0 || cur_ver != 0) {
                    (void)enforce_ocp_guard_if_raised(eng);
                    eng->st.ocp_guard_held_on_err_count++;
                    eng->st.retry_needed = true;
                    return (vrc != 0) ? vrc : -EBUSY;
                }
            }
            int rel_rc = release_ocp_thermal_guard(eng, false);
            if (rel_rc != 0) {
                return rel_rc;
            }
            eng->st.session_handled = false;
            eng->st.last_svid = 0u;
            eng->st.retry_needed = false;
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
                    int erc = 0;
                    if (has_active_ocp_guard(eng)) {
                        erc = enforce_ocp_guard_if_raised(eng);
                    }
                    eng->st.soc_guard_blocked_count++;
                    return erc;
                }
                eng->st.session_handled = false;
                allow_already_verified = false;
            } else if (eng->st.last_action == OBS_ACT_FIXED_PD_UNBLOCK) {
                if (usb_type == OBS_USB_TYPE_USB_PD_PPS) {
                    if (eng->cfg.enable_generic_pps) {
                        obs_pps_caps_t late_caps;
                        int late_caps_rc = 0;
                        int late_parse_rc = 0;
                        bool late_caps_ok = read_and_parse_pps_caps(eng, &late_caps,
                                                                    &late_caps_rc,
                                                                    &late_parse_rc);
                        if (!late_caps_ok) {
                            eng->st.session_handled = false;
                            return handle_pps_missing_caps_fail_closed(eng, late_caps_rc,
                                                                       late_parse_rc);
                        }
                    }
                    if (is_soc_guard_blocked(eng)) {
                        eng->st.soc_guard_blocked_count++;
                        return 0;
                    }
                    eng->st.session_handled = false;
                } else {
                    return 0;
                }
            } else if (eng->st.last_action == OBS_ACT_PPS_DIV2_UNBLOCK) {
                obs_pps_caps_t late_caps;
                int late_caps_rc = 0;
                int late_parse_rc = 0;
                bool late_caps_ok = read_and_parse_pps_caps(eng, &late_caps,
                                                            &late_caps_rc,
                                                            &late_parse_rc);
                if (!late_caps_ok) {
                    eng->st.session_handled = false;
                    return handle_pps_missing_caps_fail_closed(eng, late_caps_rc,
                                                               late_parse_rc);
                }
                if (late_caps.has_div4_apdo &&
                    late_caps.div4_max_mv >= eng->cfg.div4_min_volt_mv &&
                    late_caps.div4_max_w >= eng->cfg.div4_min_power_w &&
                    late_caps.div4_max_ma >= eng->cfg.div4_ocp_min_curr_ma) {
                    if (is_soc_guard_blocked(eng)) {
                        eng->st.soc_guard_blocked_count++;
                        return 0;
                    }
                    eng->st.session_handled = false;
                } else {
                    if (eng->st.ocp_guard_required_ua > 0) {
                        int erc = enforce_ocp_guard_if_raised(eng);
                        if (erc != 0) {
                            return erc;
                        }
                    }
                    eng->st.retry_needed = false;
                    return 0;
                }
            } else {
                obs_pps_caps_t cur_caps;
                int cur_caps_rc = 0;
                int cur_parse_rc = 0;
                bool cur_caps_ok = read_and_parse_pps_caps(eng, &cur_caps,
                                                           &cur_caps_rc,
                                                           &cur_parse_rc);
                if (!cur_caps_ok) {
                    eng->st.session_handled = false;
                    return handle_pps_missing_caps_fail_closed(eng, cur_caps_rc,
                                                               cur_parse_rc);
                }
                if (cur_caps.has_div4_apdo &&
                    cur_caps.div4_max_mv >= eng->cfg.div4_min_volt_mv &&
                    cur_caps.div4_max_w >= eng->cfg.div4_min_power_w &&
                    cur_caps.div4_max_ma >= eng->cfg.div4_ocp_min_curr_ma &&
                    cur_caps.div4_max_ma < eng->cfg.div4_uncapped_curr_ma) {
                    int64_t req_ua = (int64_t)obs_calc_ocp_guarded_fcc_ma(
                        cur_caps.div4_max_ma,
                        eng->cfg.div4_ocp_fcc_deduct_ma,
                        eng->cfg.div4_max_fcc_ma) * 1000LL;
                    if (eng->st.ocp_guard_required_ua == 0 ||
                        req_ua < eng->st.ocp_guard_required_ua) {
                        eng->st.ocp_guard_required_ua = req_ua;
                    }
                }
                if (eng->st.ocp_guard_required_ua > 0) {
                    int erc = enforce_ocp_guard_if_raised(eng);
                    if (erc != 0) {
                        return erc;
                    }
                }
                eng->st.retry_needed = false;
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
    int svid_rc = obs_sysfs_read_hex_u32(eng->cfg.sysroot, OBS_PATH_PD_SVID, &svid, &eng->io);
    if (svid_rc != 0 && svid_rc != -ENOENT) {
        if (has_active_ocp_guard(eng)) {
            (void)enforce_ocp_guard_if_raised(eng);
            eng->st.ocp_guard_held_on_err_count++;
        }
        eng->st.session_handled = false;
        eng->st.retry_needed = true;
        eng->st.last_action = OBS_ACT_BUSY_DEFER;
        return svid_rc;
    }
    eng->st.last_svid = svid;

    if (svid == OBS_XIAOMI_SVID) {
        /* Guard against concurrent verify_process with explicit tri-state probe (P1-02) */
        bool vp_busy = false;
        int vp_err = 0;
        obs_probe_state_t vp_probe = probe_verify_process_idle(eng, &vp_busy, &vp_err);
        if (vp_probe == OBS_PROBE_TRANSIENT) {
            if (has_active_ocp_guard(eng)) {
                int erc = enforce_ocp_guard_if_raised(eng);
                if (!vp_busy) {
                    eng->st.ocp_guard_held_on_err_count++;
                }
                eng->st.retry_needed = true;
                if (vp_busy && erc != 0) {
                    eng->st.session_handled = false;
                    return erc;
                }
            }
            eng->st.last_action = OBS_ACT_BUSY_DEFER;
            eng->st.retry_needed = true;
            if (vp_busy) {
                return 0;
            }
            eng->st.session_handled = false;
            return (vp_err != 0) ? vp_err : -EIO;
        }
        if (has_active_ocp_guard(eng)) {
            int64_t cur_ver = 1;
            int vrc = obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFIED,
                                         &cur_ver, &eng->io);
            if (vrc != 0) {
                (void)enforce_ocp_guard_if_raised(eng);
                eng->st.ocp_guard_held_on_err_count++;
                eng->st.session_handled = false;
                eng->st.retry_needed = true;
                return vrc;
            }
            if (cur_ver == 0) {
                int rel_rc = release_ocp_thermal_guard(eng, false);
                if (rel_rc != 0) {
                    eng->st.session_handled = false;
                    eng->st.retry_needed = true;
                    return rel_rc;
                }
            } else {
                int erc = enforce_ocp_guard_if_raised(eng);
                if (erc != 0) {
                    eng->st.session_handled = false;
                    eng->st.retry_needed = true;
                    return erc;
                }
                eng->st.session_handled = false;
                eng->st.retry_needed = true;
                allow_already_verified = false;
            }
        }
        return run_mi_vdm_handshake(eng, allow_already_verified);
    }

    return handle_generic_pps(eng, usb_type);
}

int obs_engine_shutdown_handoff(obs_engine_t *eng)
{
    if (!eng) {
        return -EINVAL;
    }
    if (!eng->st.config_valid || obs_config_validate(&eng->cfg) != 0) {
        return (eng->st.config_err != 0) ? eng->st.config_err : -EINVAL;
    }

    eng->st.shutdown_handoff_count++;
    eng->st.last_shutdown_reason = OBS_SHUTDOWN_NONE;
    eng->st.last_shutdown_demote_confirmed = false;
    int handoff_rc = 0;

    if (eng->st.vp_clear_pending) {
        int clr_rc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFY_PROC, 0);
        if (clr_rc == 0) {
            eng->st.vp_clear_pending = false;
        } else {
            handoff_rc = clr_rc;
        }
    }

    if (!has_active_ocp_guard(eng)) {
        eng->st.last_shutdown_reason = OBS_SHUTDOWN_NO_GUARD;
        return handoff_rc;
    }

    /*
     * Shutdown handoff contract (P1-04 + ALL-P0-06):
     * NEVER clear wired_chg_curr to 0 under load, missing caps_info, unknown online
     * state, pending retry, or pre-existing verified == 0 conservative protection.
     * Release is permitted ONLY when:
     *   1) Physical unplug is confirmed (OBS_WIRED_OFFLINE) with no pending vp clear; OR
     *   2) Online state is confirmed (OBS_WIRED_ONLINE), caps_info is complete & valid
     *      and confirms non-DIV_4 capability, no retry or vp clear is pending, verified
     *      is 0, and full demote + readback + release confirmation succeeds.
     */
    int wired_err = 0;
    obs_wired_state_t wst = read_wired_online_once(eng, &wired_err);
    eng->st.last_wired_state = wst;
    if (wst == OBS_WIRED_OFFLINE && !eng->st.vp_clear_pending) {
        int rel_rc = release_ocp_thermal_guard(eng, true);
        if (rel_rc != 0) {
            eng->st.shutdown_guard_retained_count++;
            eng->st.last_shutdown_reason = OBS_SHUTDOWN_RETAINED_RELEASE_FAILED;
            return rel_rc;
        }
        eng->st.last_shutdown_reason = OBS_SHUTDOWN_RELEASED_OFFLINE;
        return handoff_rc;
    }

    int64_t cur_ver = 1;
    int ver_rc = obs_sysfs_read_i64(eng->cfg.sysroot, OBS_PATH_PD_VERIFIED,
                                    &cur_ver, &eng->io);
    obs_shutdown_reason_t retain_reason = OBS_SHUTDOWN_RETAINED_ACTIVE_LOAD;

    if (eng->st.vp_clear_pending) {
        retain_reason = OBS_SHUTDOWN_RETAINED_VP_PENDING;
    } else if (wst == OBS_WIRED_UNKNOWN) {
        retain_reason = OBS_SHUTDOWN_RETAINED_ONLINE_UNKNOWN;
    } else {
        obs_pps_caps_t caps;
        int caps_rc = 0;
        int parse_rc = 0;
        bool caps_ok = read_and_parse_pps_caps(eng, &caps, &caps_rc, &parse_rc);
        bool is_div4_cap = caps_ok &&
                           caps.has_div4_apdo &&
                           caps.div4_max_mv >= eng->cfg.div4_min_volt_mv &&
                           caps.div4_max_w >= eng->cfg.div4_min_power_w;
        if (!caps_ok) {
            retain_reason = OBS_SHUTDOWN_RETAINED_MISSING_CAPS;
        } else if (eng->st.retry_needed) {
            retain_reason = OBS_SHUTDOWN_RETAINED_RETRY_PENDING;
        } else if (!is_div4_cap && ver_rc == 0 && cur_ver == 0) {
            if (try_demote_to_conservative_non_div4(eng) && !has_active_ocp_guard(eng)) {
                eng->st.last_shutdown_demote_confirmed = true;
                eng->st.last_shutdown_reason = OBS_SHUTDOWN_RELEASED_CONFIRMED_NON_DIV4;
                return handoff_rc;
            }
            if (has_active_ocp_guard(eng)) {
                (void)enforce_ocp_guard_if_raised(eng);
            }
            eng->st.shutdown_guard_retained_count++;
            eng->st.last_shutdown_reason = OBS_SHUTDOWN_RETAINED_RELEASE_FAILED;
            return (handoff_rc != 0) ? handoff_rc : -EIO;
        } else {
            retain_reason = OBS_SHUTDOWN_RETAINED_ACTIVE_LOAD;
        }
    }

    /*
     * Under load / missing caps / unknown online state / pending retry / vp_clear_pending:
     * Maintain and readback-confirm an effective conservative thermal limit takeover.
     * Zero wired_chg_curr=0 writes on retention paths.
     */
    if (eng->st.ocp_guard_required_ua <= 0) {
        uint32_t min_fcc_ma = obs_calc_ocp_guarded_fcc_ma(
            eng->cfg.div4_ocp_min_curr_ma,
            eng->cfg.div4_ocp_fcc_deduct_ma,
            eng->cfg.div4_max_fcc_ma);
        eng->st.ocp_guard_required_ua = (int64_t)min_fcc_ma * 1000LL;
    }

    int erc = enforce_ocp_guard_if_raised(eng);
    if (erc == 0) {
        eng->st.shutdown_guard_retained_count++;
        eng->st.last_shutdown_reason = retain_reason;
        return handoff_rc;
    }

    /*
     * Thermal enforcement failed: if hardware is actively in verified != 0, attempt
     * emergency demotion (verify_process=0 + verified=0 with readback confirmation)
     * while retaining conservative guard tracking (never release to 0 on enforce failure).
     */
    if (!eng->st.vp_clear_pending && ver_rc == 0 && cur_ver != 0) {
        int vp_rc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFY_PROC, 0);
        int dem_rc = write_and_confirm_i64(eng, OBS_PATH_PD_VERIFIED, 0);
        if (vp_rc == 0 && dem_rc == 0) {
            eng->st.last_shutdown_demote_confirmed = true;
        }
        eng->st.retry_needed = true;
    }

    eng->st.ocp_guard_held_on_err_count++;
    eng->st.shutdown_guard_retained_count++;
    eng->st.last_shutdown_reason = OBS_SHUTDOWN_RETAINED_ENFORCE_FAILED;
    return erc;
}

int obs_engine_startup(obs_engine_t *eng)
{
    if (!eng) {
        return -EINVAL;
    }
    if (!eng->st.config_valid || obs_config_validate(&eng->cfg) != 0) {
        return (eng->st.config_err != 0) ? eng->st.config_err : -EINVAL;
    }
    if (engine_should_stop(eng)) {
        return -EINTR;
    }
    int fg_rc = obs_engine_ensure_fg_auth(eng);
    if (fg_rc == -EINTR) {
        return -EINTR;
    }
    if (fg_rc == 0 && eng->st.last_action == OBS_ACT_NONE) {
        eng->st.last_action = OBS_ACT_FG_AUTH_ONLY;
    }
    int ev_rc = obs_engine_on_event(eng);
    return (ev_rc != 0) ? ev_rc : fg_rc;
}
