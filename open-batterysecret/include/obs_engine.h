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

/* XRING O1 / mca_strategy_quickchg platform DIV_4 OCP safety invariants */
#define OBS_PLATFORM_DIV4_MIN_VOLT_MV        18000u
#define OBS_PLATFORM_DIV4_MIN_POWER_W        45u
#define OBS_PLATFORM_DIV4_MIN_UNCAPPED_MA    4200u
#define OBS_PLATFORM_DIV4_MIN_OCP_CURR_MA    3000u
#define OBS_PLATFORM_DIV4_MIN_OCP_DEDUCT_MA  800u   /* 4 * 200mA ibus_compensation */
#define OBS_PLATFORM_DIV4_MIN_FCC_MA         2000u
#define OBS_PLATFORM_DIV4_MAX_FCC_MA         15600u

/* Hard upper bounds on wait and poll intervals (P1-05) */
#define OBS_MAX_DEBOUNCE_MS                  5000u
#define OBS_MAX_FG_DIGEST_WAIT_MS            5000u
#define OBS_MAX_VDM_POLL_MS                  1000u
#define OBS_MAX_DR_SWAP_POLL_MS              1000u

typedef enum {
    OBS_FG_MODE_AUTO = 0,        /* HMAC-SHA256 if fg_key loaded, else soft authentic=1 */
    OBS_FG_MODE_SOFT_BYPASS = 1, /* Directly write authentic=1 (pure software flag) */
    OBS_FG_MODE_STRICT_HMAC = 2  /* Require loaded fg_key + 32B HMAC-SHA256 pass */
} obs_fg_mode_t;

typedef enum {
    OBS_WIRED_OFFLINE = 0,
    OBS_WIRED_ONLINE  = 1,
    OBS_WIRED_UNKNOWN = 2
} obs_wired_state_t;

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

typedef enum {
    OBS_SHUTDOWN_NONE = 0,
    OBS_SHUTDOWN_NO_GUARD,
    OBS_SHUTDOWN_RELEASED_OFFLINE,
    OBS_SHUTDOWN_RELEASED_CONFIRMED_NON_DIV4,
    OBS_SHUTDOWN_RETAINED_VP_PENDING,
    OBS_SHUTDOWN_RETAINED_ONLINE_UNKNOWN,
    OBS_SHUTDOWN_RETAINED_MISSING_CAPS,
    OBS_SHUTDOWN_RETAINED_RETRY_PENDING,
    OBS_SHUTDOWN_RETAINED_ACTIVE_LOAD,
    OBS_SHUTDOWN_RETAINED_RELEASE_FAILED,
    OBS_SHUTDOWN_RETAINED_ENFORCE_FAILED
} obs_shutdown_reason_t;

typedef int (*obs_rng_fn)(uint8_t *buf, size_t len, void *user);
typedef void (*obs_sleep_ms_fn)(uint32_t ms, void *user);
typedef void (*obs_post_write_hook_fn)(const char *rel_path, int64_t val, void *user);
typedef bool (*obs_should_stop_fn)(void *user);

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
    obs_post_write_hook_fn post_write_hook_fn;
    void          *post_write_hook_user;
    obs_should_stop_fn should_stop_fn;
    void          *should_stop_user;
} obs_config_t;

typedef struct {
    bool         config_valid;
    int          config_err;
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
    obs_wired_state_t  last_wired_state;
    bool               subpmic_online_seen;
    bool               retry_needed;
    bool               vp_clear_pending;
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
    uint64_t     ocp_guard_held_on_err_count;
    uint64_t     ocp_release_fail_count;
    uint64_t     ocp_post_commit_verify_count;
    uint64_t     disconnect_count;
    uint64_t     soc_guard_blocked_count;
    uint64_t     shutdown_handoff_count;
    uint64_t     shutdown_guard_retained_count;
    obs_shutdown_reason_t last_shutdown_reason;
    bool         last_shutdown_demote_confirmed;
} obs_state_t;

typedef struct {
    obs_config_t   cfg;
    obs_keyset_t   keys;
    obs_state_t    st;
    obs_io_stats_t io;
} obs_engine_t;

void obs_config_init_defaults(obs_config_t *cfg);
int  obs_config_validate(const obs_config_t *cfg);
int  obs_engine_init(obs_engine_t *eng, const obs_config_t *cfg, const obs_keyset_t *keys);
int  obs_engine_shutdown_handoff(obs_engine_t *eng);
void obs_engine_destroy(obs_engine_t *eng);

int obs_engine_ensure_fg_auth(obs_engine_t *eng);
int obs_engine_startup(obs_engine_t *eng);
int obs_engine_on_event(obs_engine_t *eng);

const char *obs_action_name(obs_action_t act);
const char *obs_shutdown_reason_name(obs_shutdown_reason_t reason);

/* Pure helper exposed for direct L1 unit testing of OCP math */
uint32_t obs_calc_ocp_guarded_fcc_ma(uint32_t max_adp_curr_ma,
                                     uint32_t deduct_ma,
                                     uint32_t max_fcc_ma);

#ifdef __cplusplus
}
#endif

#endif /* OBS_ENGINE_H */
