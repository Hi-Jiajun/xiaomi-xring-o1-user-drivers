/* SPDX-License-Identifier: Apache-2.0 */
/*
 * obs_sysfs.h - Safe sysroot-scoped sysfs I/O, TCPC caps_info APDO parser,
 * external local keyfile loader (zero hardcoded keys), and uevent filter.
 */
#ifndef OBS_SYSFS_H
#define OBS_SYSFS_H

#include "obs_crypto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OBS_PATH_MAX        512u
#define OBS_MAX_FG_KEYS     3u
#define OBS_MAX_PD_SLOTS    10u

/* Verified MCA / XRING O1 sysfs paths */
#define OBS_PATH_FG_AUTHENTIC      "/sys/class/xm_power/fuelgauge/strategy_fg/authentic"
#define OBS_PATH_FG_VERIFY_DIGEST  "/sys/class/xm_power/fuelgauge/strategy_fg/verify_digest"
#define OBS_PATH_FG_VERIFY_SLAVE   "/sys/class/xm_power/fuelgauge/strategy_fg/verify_slave_flag"
#define OBS_PATH_SUBPMIC_REAL_TYPE "/sys/class/subpmic-battery/real_type"
#define OBS_PATH_USB_REAL_TYPE     "/sys/class/power_supply/usb/real_type"
#define OBS_PATH_USB_TYPE          "/sys/class/power_supply/usb/type"
#define OBS_PATH_BATT_CAPACITY     "/sys/class/power_supply/battery/capacity"
#define OBS_PATH_SUBPMIC_ONLINE    "/sys/class/subpmic-battery/adapter_online"
#define OBS_PATH_USB_ONLINE        "/sys/class/power_supply/usb/online"
#define OBS_PATH_WLS_ONLINE        "/sys/class/power_supply/wireless/online"
#define OBS_PATH_PD_SVID           "/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid"
#define OBS_PATH_PD_ADAPTER_ID     "/sys/class/xm_power/typec/strategy_pd_auth/adapter_id"
#define OBS_PATH_PD_CURRENT_STATE  "/sys/class/xm_power/typec/strategy_pd_auth/current_state"
#define OBS_PATH_PD_IS_ADAPTER     "/sys/class/xm_power/typec/strategy_pd_auth/is_pd_adapter"
#define OBS_PATH_PD_VERIFY_PROC    "/sys/class/xm_power/typec/strategy_pd_auth/verify_process"
#define OBS_PATH_PD_VERIFIED       "/sys/class/xm_power/typec/strategy_pd_auth/verified"
#define OBS_PATH_PD_VDM_CMD        "/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd"
#define OBS_PATH_TYPEC_DATA_ROLE   "/sys/class/typec/port0/data_role"
#define OBS_PATH_TCPC_CAPS_INFO    "/sys/class/tcpc/type_c_port0/caps_info"
#define OBS_PATH_THERMAL_WIRED_UA  "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr"

#define OBS_USB_TYPE_RAW_MAX       63u

typedef enum {
    OBS_USB_TYPE_UNKNOWN = 0,
    OBS_USB_TYPE_USB,
    OBS_USB_TYPE_USB_DCP,
    OBS_USB_TYPE_USB_CDP,
    OBS_USB_TYPE_USB_HVDCP,
    OBS_USB_TYPE_USB_PD,
    OBS_USB_TYPE_USB_PD_PPS
} obs_usb_type_t;

typedef enum {
    OBS_USB_TYPE_SRC_NONE = 0,
    OBS_USB_TYPE_SRC_SUBPMIC_REAL_TYPE,
    OBS_USB_TYPE_SRC_USB_REAL_TYPE,
    OBS_USB_TYPE_SRC_USB_TYPE
} obs_usb_type_src_t;

typedef struct {
    uint64_t read_ops;
    uint64_t write_ops;
    uint64_t read_errors;
    uint64_t write_errors;
} obs_io_stats_t;

typedef struct {
    bool     has_caps_info;
    bool     has_div4_apdo;
    uint32_t div4_min_mv;
    uint32_t div4_max_mv;
    uint32_t div4_max_ma;
    uint32_t div4_max_w;
    bool     has_div2_apdo;
    uint32_t div2_min_mv;
    uint32_t div2_max_mv;
    uint32_t div2_max_ma;
    uint32_t div2_max_w;
    uint32_t apdo_count;
} obs_pps_caps_t;

typedef struct {
    bool    has_seed;
    bool    has_key;
    uint8_t seed[OBS_PD_SEED_SIZE];
    uint8_t key[OBS_SHA256_DIGEST_SIZE];
} obs_pd_slot_t;

typedef struct {
    uint8_t       fg_keys[OBS_MAX_FG_KEYS][OBS_SHA256_DIGEST_SIZE];
    bool          fg_key_valid[OBS_MAX_FG_KEYS];
    uint32_t      fg_key_count;
    obs_pd_slot_t pd_slots[OBS_MAX_PD_SLOTS];
    uint32_t      pd_valid_slot_count;
} obs_keyset_t;

int obs_join_sysroot(char *out, size_t out_cap, const char *sysroot, const char *rel);
int obs_sysfs_probe_exists(const char *sysroot, const char *rel, bool *out_exists);

int obs_sysfs_read_str(const char *sysroot, const char *rel,
                       char *buf, size_t cap, obs_io_stats_t *stats);
int obs_sysfs_read_raw(const char *sysroot, const char *rel,
                       char *buf, size_t cap, size_t *out_len, obs_io_stats_t *stats);
int obs_sysfs_write_str(const char *sysroot, const char *rel,
                        const char *val, obs_io_stats_t *stats);
int obs_sysfs_read_i64(const char *sysroot, const char *rel,
                       int64_t *out, obs_io_stats_t *stats);
int obs_sysfs_write_i64(const char *sysroot, const char *rel,
                        int64_t val, obs_io_stats_t *stats);
int obs_sysfs_read_hex_u32(const char *sysroot, const char *rel,
                           uint32_t *out, obs_io_stats_t *stats);

int obs_parse_tcpc_caps_info(const char *text, obs_pps_caps_t *out);

obs_usb_type_t obs_parse_usb_type(const char *raw);
const char *obs_usb_type_name(obs_usb_type_t type);
int obs_sysfs_read_usb_type(const char *sysroot,
                            obs_usb_type_t *out_type,
                            obs_usb_type_src_t *out_src,
                            obs_io_stats_t *stats);

void obs_keyset_zero(obs_keyset_t *ks);
int obs_keyset_load_file(const char *path, obs_keyset_t *ks);

bool obs_uevent_is_relevant(const char *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* OBS_SYSFS_H */
