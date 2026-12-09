/* SPDX-License-Identifier: Apache-2.0 */
/*
 * obs_engine.h - Deterministic charging authentication & PPS safety engine
 * for XRING O1 (open-batterysecret).
 */
#ifndef OBS_ENGINE_H
#define OBS_ENGINE_H

#include "obs_crypto.h"
#include "obs_sysfs.h"

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OBS_XIAOMI_SVID 0x2717u

typedef enum {
    OBS_FG_MODE_AUTO = 0,        /* HMAC-SHA256 if fg_key loaded, else soft authentic=1 */
    OBS_FG_MODE_SOFT_BYPASS = 1, /* Directly write authentic=1 (pure software flag) */
    OBS_FG_MODE_STRICT_HMAC = 2  /* Require loaded fg_key + 32B HMAC-SHA256 pass */
} obs_fg_mode_t;

typedef enum {
    OBS_ACT_NONE = 0,
    OBS_ACT_DISCONNECTED,
    OBS_ACT_FG_AUTH_ONLY,
    OBS_ACT_MI_VDM_KEYED_OK,
    OBS_ACT_MI_VDM_PROBE_OK,
    OBS_ACT_MI_VDM_FAILED,
    OBS_ACT_MI_VDM_CMD4_NAK,
    OBS_ACT_PPS_DIV4_FULL,
    OBS_ACT_PPS_DIV4_OCP_GUARD,
    OBS_ACT_PPS_DIV2_UNBLOCK,
    OBS_ACT_FIXED_PD_UNBLOCK,
    OBS_ACT_BUSY_DEFER,
    OBS_ACT_MI_ALREADY_VERIFIED,
    OBS_ACT_SOC_GUARD_BLOCK
} obs_action_t;

typedef int (*obs_rng_fn)(uint8_t *buf, size_t len, void *user);
typedef void (*obs_sleep_ms_fn)(uint32_t ms, void *user);

typedef struct {
    const char    *sysroot;
    obs_fg_mode_t  fg_mode;
    bool           mi_probe_zero_key;
    bool           remove_current_compensation;
    bool           reverse_authentication;
    bool           enable_mi_dr_swap;
    bool           enable_generic_pps;
    uint32_t       div4_min_volt_mv;
    uint32_t       div4_min_power_w;
    uint32_t       div4_uncapped_curr_ma;
    uint32_t       div4_ocp_min_curr_ma;
    uint32_t       div4_ocp_fcc_deduct_ma;
    uint32_t       div4_max_fcc_ma;
    uint32_t       max_unlock_soc_pct; /* 0 = disabled; 1..100 = Fail-Closed if battery/capacity > limit */
    uint32_t       fg_digest_wait_ms;
    uint32_t       vdm_poll_interval_ms;
    uint32_t       dr_swap_poll_interval_ms;
    uint32_t       debounce_ms;
    int            forced_pd_slot;
    bool           verbose;
    obs_rng_fn     rng_fn;
    void          *rng_user;
    obs_sleep_ms_fn sleep_ms_fn;
    void          *sleep_user;
} obs_config_t;

typedef struct {
    bool         fg_auth_done;
    bool         session_handled;
    bool         ocp_guard_active;
    int64_t      ocp_guard_applied_ua;
    int64_t      ocp_guard_prev_ua;
    int64_t      ocp_guard_required_ua;
    uint32_t     last_svid;
    uint32_t     last_adapter_id;
    obs_usb_type_t     last_usb_type;
    obs_usb_type_src_t last_usb_type_src;
    obs_action_t last_action;
    uint64_t     fg_auth_soft_count;
    uint64_t     fg_auth_hmac_count;
    uint64_t     fg_auth_fail_count;
    uint64_t     mi_vdm_keyed_ok_count;
    uint64_t     mi_vdm_probe_ok_count;
    uint64_t     mi_vdm_fail_count;
    uint64_t     mi_cmd4_nak_count;
    uint64_t     mi_cmd8_skipped_count;
    uint64_t     pps_div4_full_count;
    uint64_t     pps_div4_ocp_guarded_count;
    uint64_t     pps_div2_unblocked_count;
    uint64_t     ocp_stricter_kept_count;
    uint64_t     disconnect_count;
    uint64_t     soc_guard_blocked_count;
} obs_state_t;

typedef struct {
    obs_config_t   cfg;
    obs_keyset_t   keys;
    obs_state_t    st;
    obs_io_stats_t io;
} obs_engine_t;

void obs_config_init_defaults(obs_config_t *cfg);
void obs_engine_init(obs_engine_t *eng, const obs_config_t *cfg, const obs_keyset_t *keys);
void obs_engine_destroy(obs_engine_t *eng);

int obs_engine_ensure_fg_auth(obs_engine_t *eng);
int obs_engine_startup(obs_engine_t *eng);
int obs_engine_on_event(obs_engine_t *eng);

const char *obs_action_name(obs_action_t act);

/* Pure helper exposed for direct L1 unit testing of OCP math */
uint32_t obs_calc_ocp_guarded_fcc_ma(uint32_t max_adp_curr_ma,
                                     uint32_t deduct_ma,
                                     uint32_t max_fcc_ma);

#ifdef __cplusplus
}
#endif

#endif /* OBS_ENGINE_H */
