/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xrisp_cdi_session.h - Thread-safe XRING ISP CDI session state machine and
 * pluggable transports (V4L2 xrisp-manager, virtual socket/fd, custom).
 */
#ifndef XRISP_CDI_SESSION_H
#define XRISP_CDI_SESSION_H

#include "xrisp_cdi_bypass.h"
#include "xrisp_cdi_proto.h"
#include "xrisp_cdi_raw.h"

#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum xrisp_cdi_state {
    XRISP_STATE_CLOSED       = 0,
    XRISP_STATE_PROBED       = 1,
    XRISP_STATE_OPENED       = 2,
    XRISP_STATE_INITIALIZED  = 3,
    XRISP_STATE_PIPE_CREATED = 4,
    XRISP_STATE_STREAMING    = 5,
    XRISP_STATE_FAULT        = 6
} xrisp_cdi_state_t;

typedef struct xrisp_cdi_stats {
    uint64_t tx_msgs;
    uint64_t rx_msgs;
    uint64_t rx_notifies;
    uint64_t rx_bad_frames;
    uint64_t frames_captured;
    uint64_t last_shutter_frame_id;
    uint64_t last_shutter_ts_ns;
    uint32_t last_isp_status;
} xrisp_cdi_stats_t;

typedef struct xrisp_cdi_capture_result {
    uint64_t frame_id;
    uint64_t shutter_ts_ns;
    uint32_t width;
    uint32_t height;
    uint32_t stride_bytes;
    uint8_t  raw_bits;
    uint8_t  bayer_order;
    uint8_t  got_buff_done;
    uint8_t  got_meta_done;
    uint8_t  got_partial_meta_done;
    uint8_t  got_request_done;
    size_t   raw_bytes;
} xrisp_cdi_capture_result_t;

typedef enum xrisp_probe_stage {
    XRISP_PROBE_STAGE_NONE              = 0,
    XRISP_PROBE_STAGE_VALIDATE          = 1,
    XRISP_PROBE_STAGE_TIMESTAMP         = 2,
    XRISP_PROBE_STAGE_ALLOC_REGION      = 3,
    XRISP_PROBE_STAGE_ALLOC_SENSORMOD   = 4,
    XRISP_PROBE_STAGE_SEND_PROBE        = 5,
    XRISP_PROBE_STAGE_WAIT_RSP          = 6,
    XRISP_PROBE_STAGE_DONE              = 7,
    XRISP_PROBE_STAGE_SENSOR_POWER_UP   = 8,
    XRISP_PROBE_STAGE_SENSOR_POWER_DOWN = 9,
    XRISP_PROBE_STAGE_ALLOC_OIS_FW      = 10
} xrisp_probe_stage_t;

typedef struct xrisp_cdi_probe_opts {
    uint8_t                      cam_id;
    uint8_t                      allow_cleanroom_cis_fail; /* 1: accept probe_result==CIS_FAIL in cleanroom no-I2C mode */
    uint8_t                      enable_edr_diag;          /* 1: monitor /dev/edr_device (or edr_dev_path) read-only */
    uint8_t                      power_sensor;             /* 1: explicit opt-in SENSOR_POWER_UP/DOWN (default 0=OFF) */
    uint8_t                      cis_only;                 /* 1: zero slot[1](EEPROM) & slot[3](OIS) in RAM copy only */
    uint8_t                      cam3_bob2_mldo6;          /* 1: opt-in symmetric cam 3 BOB2(mldo6) PU/PD wrap (default 0) */
    uint8_t                      reserved[2];
    const char                  *fuse_id;                  /* NULL -> XRISP_PPM_PROBE_DEFAULT_FUSE_ID */
    const uint8_t               *sensormodule_buf;         /* NULL -> independent minimal probe descriptor on V4L2 */
    size_t                       sensormodule_len;
    const uint8_t               *ois_fw_buf;               /* Optional OIS FW image (required for sem1217s if !cis_only) */
    size_t                       ois_fw_len;
    const char                  *edr_dev_path;             /* NULL -> /dev/edr_device on V4L2 when enable_edr_diag!=0 */
    uint64_t                     explicit_sensor_bin_iova; /* Optional explicit IOVA for non-V4L2/custom 99B probe */
    uint32_t                     explicit_sensor_bin_size;
    const volatile sig_atomic_t *abort_flag;               /* Optional async-signal-safe interrupt indicator */
} xrisp_cdi_probe_opts_t;

typedef struct xrisp_cdi_probe_diag {
    xrisp_probe_stage_t   stage;
    int                   err_code;
    uint8_t               cam_id;
    uint8_t               rsp_received;
    uint8_t               sensor_detected;
    uint8_t               used_cleanroom_sensormodule;
    uint8_t               used_99b_os4_payload;
    uint8_t               edr_captured;
    uint8_t               wdt_event_received;
    uint8_t               sensor_powered;
    uint8_t               sensor_power_down_sent;
    uint8_t               cis_only;
    uint8_t               ois_fw_required;
    uint8_t               raw_ois_fw_required;
    uint8_t               ois_fw_loaded;
    uint8_t               interrupted;
    uint8_t               cam3_bob2_applied;
    uint8_t               reserved[1];
    uint32_t              power_up_steps;
    uint32_t              power_down_steps;
    uint32_t              power_up_total_delay_ms;
    uint32_t              power_down_total_delay_ms;
    uint32_t              power_up_ioctl_bytes;
    uint32_t              power_down_ioctl_bytes;
    int                   power_up_rc;
    int                   power_down_rc;
    uint32_t              eeprom_raw_bytes;
    uint32_t              eeprom_read_wire_bytes;
    uint32_t              eeprom_read_alloc_bytes;
    uint32_t              eeprom_write_wire_bytes;
    uint32_t              eeprom_write_alloc_bytes;
    uint32_t              eeprom_bus_type;
    uint32_t              eeprom_start_addr;
    uint32_t              ois_fw_size;
    uint32_t              ois_fw_wire_bytes;
    uint32_t              ois_fw_alloc_bytes;
    uint64_t              ois_fw_iova;
    uint32_t              expected_chip_id;
    uint32_t              chip_id_reg;
    uint32_t              i2c_addr_7bit;
    uint32_t              rsp_opcode;
    uint32_t              probe_result_mask;
    uint32_t              iova_region_id;
    uint32_t              sensor_bin_size;
    uint64_t              sensor_bin_iova;
    uint64_t              isp_ts_ns;
    uint64_t              elapsed_ms;
    uint32_t              edr_modid;
    xrisp_abi_edr_event_t edr_event;
} xrisp_cdi_probe_diag_t;

/* Custom transport hooks (for V4L2, virtual socket/fd, or in-process unit tests). */
typedef struct xrisp_cdi_transport_ops {
    int  (*send_ppm)(void *ctx, const uint8_t *wire, size_t len, uint32_t timeout_ms);
    int  (*recv_ppm)(void *ctx, uint8_t *wire_buf, size_t cap, size_t *out_len, uint32_t timeout_ms);
    int  (*upload_bypass)(void *ctx, uint64_t iova, const uint8_t *slab, size_t len, uint32_t timeout_ms);
    int  (*fetch_raw)(void *ctx, uint64_t frame_id, uint64_t iova,
                      uint8_t *out_buf, size_t cap, size_t *out_len, uint32_t timeout_ms);
    void (*close_fn)(void *ctx);
} xrisp_cdi_transport_ops_t;

typedef struct xrisp_cdi_session xrisp_cdi_session_t;

/* Session constructors (return 0 on success, negative errno on failure). */
XRISP_CDI_API int xrisp_cdi_open_custom(const xrisp_cdi_transport_ops_t *ops,
                                        void *user_ctx,
                                        uint32_t default_timeout_ms,
                                        xrisp_ppm_wire_mode_t wire_mode,
                                        xrisp_cdi_session_t **out_sess);

XRISP_CDI_API int xrisp_cdi_open_vdev_fd(int fd, bool take_ownership,
                                         uint32_t default_timeout_ms,
                                         xrisp_cdi_session_t **out_sess);

XRISP_CDI_API int xrisp_cdi_open_unix_socket(const char *sock_path,
                                             uint32_t default_timeout_ms,
                                             xrisp_cdi_session_t **out_sess);

XRISP_CDI_API int xrisp_cdi_open_v4l2(const char *dev_path,
                                      uint32_t boot_scene,
                                      uint32_t default_timeout_ms,
                                      xrisp_cdi_session_t **out_sess);

/* Always destroys the session safely (issues best-effort rollback teardown if active). */
XRISP_CDI_API void xrisp_cdi_destroy(xrisp_cdi_session_t *sess);

/*
 * Destroys the session with the exact same hardware teardown ordering as
 * xrisp_cdi_destroy(), returning 0 iff session close and hardware power-down
 * teardown both succeeded, or a negative errno otherwise. When non-NULL,
 * *out_powerdown_rc receives the V4L2 hardware power-down status specifically.
 */
XRISP_CDI_API int xrisp_cdi_destroy_ex(xrisp_cdi_session_t *sess, int *out_powerdown_rc);

/*
 * Detailed variant of xrisp_cdi_destroy_ex() that independently reports sensor
 * power-down and ISP power-down teardown status without conflating them with
 * capture return codes.
 */
XRISP_CDI_API int xrisp_cdi_destroy_detail(xrisp_cdi_session_t *sess,
                                           int *out_sensor_powerdown_rc,
                                           int *out_isp_powerdown_rc);

/* State & telemetry accessors (thread-safe). */
XRISP_CDI_API xrisp_cdi_state_t xrisp_cdi_get_state(xrisp_cdi_session_t *sess);
XRISP_CDI_API const char *xrisp_cdi_state_name(xrisp_cdi_state_t state);
XRISP_CDI_API int xrisp_cdi_get_stats(xrisp_cdi_session_t *sess, xrisp_cdi_stats_t *out_stats);

/* Explicit TOPIC_PPM lifecycle transitions (all mutex-serialized with rollback). */
XRISP_CDI_API int xrisp_cdi_probe(xrisp_cdi_session_t *sess, uint8_t cam_id);
XRISP_CDI_API int xrisp_cdi_probe_ex(xrisp_cdi_session_t *sess,
                                     const xrisp_cdi_probe_opts_t *opts,
                                     xrisp_cdi_probe_diag_t *out_diag);
XRISP_CDI_API const char *xrisp_probe_stage_name(xrisp_probe_stage_t stage);
XRISP_CDI_API int xrisp_cdi_v4l2_get_timestamp(xrisp_cdi_session_t *sess, uint64_t *out_time_ns);
XRISP_CDI_API int xrisp_cdi_v4l2_sensor_power(xrisp_cdi_session_t *sess,
                                              uint8_t cam_id,
                                              bool is_up,
                                              const xrisp_power_seq_t *seq);
/*
 * Non-deadlocking atexit/emergency V4L2 teardown fallback: uses recursive
 * trylock so exit() fired inside a locked probe call still powers down the
 * sensor, unmaps probe buffers, powers down ISP, releases CBM, and closes fd.
 */
XRISP_CDI_API void xrisp_cdi_v4l2_emergency_teardown(xrisp_cdi_session_t *sess);
XRISP_CDI_API int xrisp_cdi_read_edr_event(const char *edr_dev_path,
                                           xrisp_abi_edr_event_t *out_ev);
XRISP_CDI_API int xrisp_cdi_open(xrisp_cdi_session_t *sess, uint8_t cam_id);
XRISP_CDI_API int xrisp_cdi_init(xrisp_cdi_session_t *sess, uint8_t cam_id);
XRISP_CDI_API int xrisp_cdi_create_pipe(xrisp_cdi_session_t *sess,
                                        const xrisp_bypass_cfg_t *bypass_cfg,
                                        uint64_t meta_iova,
                                        uint32_t stride_bytes);
XRISP_CDI_API int xrisp_cdi_stream_on(xrisp_cdi_session_t *sess);
XRISP_CDI_API int xrisp_cdi_capture_frame(xrisp_cdi_session_t *sess,
                                          uint64_t raw_buf_iova,
                                          uint8_t *raw_out, size_t raw_cap,
                                          xrisp_cdi_capture_result_t *out_res);
XRISP_CDI_API int xrisp_cdi_send_fast_msg(xrisp_cdi_session_t *sess,
                                          uint32_t fast_type,
                                          const uint8_t *body, size_t body_len);
XRISP_CDI_API int xrisp_cdi_flush(xrisp_cdi_session_t *sess);
XRISP_CDI_API int xrisp_cdi_stream_off(xrisp_cdi_session_t *sess);
XRISP_CDI_API int xrisp_cdi_destroy_pipe(xrisp_cdi_session_t *sess);
XRISP_CDI_API int xrisp_cdi_close(xrisp_cdi_session_t *sess);

/* =========================================================================
 * Step 9 OS4 CSI-2 RAW10 single-frame capture lifecycle (15-step strict order)
 * ========================================================================= */
typedef enum xrisp_raw10_stage {
    XRISP_RAW10_STAGE_NONE              = 0,
    XRISP_RAW10_STAGE_VALIDATE          = 1,
    XRISP_RAW10_STAGE_OPEN_TRANSPORT    = 2,
    XRISP_RAW10_STAGE_TIMESTAMP         = 3,
    XRISP_RAW10_STAGE_ALLOC_REGION      = 4,
    XRISP_RAW10_STAGE_ALLOC_CTRL_BUFS   = 5,
    XRISP_RAW10_STAGE_ALLOC_RAW_BUF     = 6,
    XRISP_RAW10_STAGE_SENSOR_POWER_UP   = 7,
    XRISP_RAW10_STAGE_PROBE             = 8,
    XRISP_RAW10_STAGE_OPEN              = 9,
    XRISP_RAW10_STAGE_INIT              = 10,
    XRISP_RAW10_STAGE_CREATE_PIPE       = 11,
    XRISP_RAW10_STAGE_ALLOC_INTER_BUFS  = 12,
    XRISP_RAW10_STAGE_ALLOC_RESV_BUF    = 13,
    XRISP_RAW10_STAGE_STREAM_ON         = 14,
    XRISP_RAW10_STAGE_REQUEST           = 15,
    XRISP_RAW10_STAGE_READBACK          = 16,
    XRISP_RAW10_STAGE_TEARDOWN_IPC      = 17,
    XRISP_RAW10_STAGE_SENSOR_POWER_DOWN = 18,
    XRISP_RAW10_STAGE_DONE              = 19
} xrisp_raw10_stage_t;

typedef struct xrisp_cdi_raw10_opts {
    uint8_t                      cam_id;              /* Default 1 (s5kjn1) */
    uint8_t                      bayer_order;         /* Default 1 (GRBG) */
    uint8_t                      capture_intent;      /* Default 1 (PREVIEW) */
    uint8_t                      with_ae_link;        /* 1: append FE:65 -> AE_SRV:500 link */
    uint8_t                      power_sensor;        /* 1: explicit opt-in SENSOR_POWER_UP/DOWN */
    uint8_t                      enable_edr_diag;     /* 1: monitor /dev/edr_device read-only */
    uint8_t                      hal_node_id;         /* 0 => default 1 (FE) */
    uint8_t                      plain16_align;       /* XRISP_PLAIN16_ALIGN_* (0=auto, 1=lsb, 2=msb, 3=raw16) */
    uint16_t                     hal_port_id;         /* 0 => default 50 (out_fe_sdi_imgraw0) */
    uint16_t                     reserved1;
    int32_t                      sensor_mode;         /* Default 7 (mode[6] forbidden on s5kjn1) */
    uint32_t                     width;               /* Default 2560 */
    uint32_t                     height;              /* Default 1920 */
    uint32_t                     stride_bytes;        /* 0 => auto (3200 packed / 5120 unpacked) */
    uint32_t                     hal_fmt;             /* 0 => default 2 (RAW10 packed); 3 = plain16 */
    uint64_t                     req_id;              /* 0 => default 1 (must be >= 1) */
    const char                  *fuse_id;             /* NULL -> default ASCII fuse id */
    const uint8_t               *sensormodule_buf;    /* Required read-only caller buffer */
    size_t                       sensormodule_len;
    const uint8_t               *default_tuning_buf;  /* Required global default.bin (+87/+95) */
    size_t                       default_tuning_len;
    const uint8_t               *sensor_tuning_buf;   /* Optional per-cam sensor.bin (+99/+107) */
    size_t                       sensor_tuning_len;
    const char                  *edr_dev_path;        /* NULL -> /dev/edr_device */
    const volatile sig_atomic_t *abort_flag;          /* Optional async-signal-safe stop flag */
    /* Step 10 4-camera EEPROM align64 / cam2 OIS 49,152B / cam3 BOB2 extensions. */
    uint8_t                      with_eeprom;         /* 1: keep slot[1] EEPROM with align64 + I3C guard */
    uint8_t                      cam3_bob2_mldo6;     /* 1: prepend/append BOB2 rail for cam 3 power */
    uint8_t                      reserved_s10[6];
    const uint8_t               *ois_fw_buf;          /* Optional OIS FW (49,152 B for cam 2 sem1217s) */
    size_t                       ois_fw_len;
} xrisp_cdi_raw10_opts_t;

typedef enum xrisp_raw10_validate_err {
    XRISP_RAW10_VERR_NONE               = 0u,
    XRISP_RAW10_VERR_FRAME_OVERFLOW     = 1u,
    XRISP_RAW10_VERR_EEPROM_MISSING     = 2u,
    XRISP_RAW10_VERR_EEPROM_OVERFLOW    = 3u,
    XRISP_RAW10_VERR_OIS_SIZE_MISMATCH  = 4u,
    XRISP_RAW10_VERR_OIS_NOT_APPLICABLE = 5u
} xrisp_raw10_validate_err_t;

typedef struct xrisp_cdi_raw10_diag {
    xrisp_raw10_stage_t   stage;
    int                   err_code;
    uint8_t               cam_id;
    uint8_t               bayer_order;
    uint8_t               capture_intent;
    uint8_t               with_ae_link;
    uint8_t               link_count;
    uint8_t               has_sensor_tuning;
    uint8_t               tuning_swapped;
    uint8_t               has_sensormod_mode_cfa;
    uint8_t               sensor_powered;
    uint8_t               sensor_power_down_sent;
    uint8_t               edr_captured;
    uint8_t               wdt_event_received;
    uint8_t               interrupted;
    uint8_t               ipc_teardown_skipped;
    uint8_t               flush_sent;
    uint8_t               stream_off_sent;
    uint8_t               destroy_pipe_sent;
    uint8_t               close_sent;
    uint8_t               got_request_done;
    uint8_t               request_done_buf_cnt;
    uint8_t               inter_buf_cnt;
    uint8_t               port_b_cnt;
    uint8_t               has_create_pipe_payload;
    uint8_t               hal_node_id;
    uint16_t              hal_port_id;
    int32_t               sensor_mode;
    int32_t               pipe_setting_sensor_mode;
    uint32_t              cmd_dma_cnt;
    uint32_t              inter_buf_mpu_count;
    uint32_t              inter_buf_dma_count;
    uint32_t              width;
    uint32_t              height;
    uint32_t              pixel_stride;
    uint32_t              stride_bytes;
    uint32_t              frame_bytes;
    uint32_t              hal_fmt;
    uint32_t              mss_buf_size;
    uint32_t              mss_cbp_count;
    uint32_t              pipe_id;
    uint32_t              iova_region_id;
    uint32_t              expected_chip_id;
    uint32_t              i2c_addr_7bit;
    uint32_t              sensormod_mode_cfa;
    uint32_t              default_tuning_entries;
    uint32_t              sensor_tuning_entries;
    uint32_t              default_tuning_bytes;
    uint32_t              sensor_tuning_bytes;
    uint32_t              default_tuning_reloc_modules;
    uint32_t              default_tuning_reloc_entries;
    uint32_t              default_tuning_reloc_dedup;
    uint32_t              default_tuning_reloc_ptrs;
    uint32_t              sensor_tuning_reloc_modules;
    uint32_t              sensor_tuning_reloc_entries;
    uint32_t              sensor_tuning_reloc_dedup;
    uint32_t              sensor_tuning_reloc_ptrs;
    uint32_t              reserved_buf_size_fw;
    uint32_t              reserved_buf_alloc_bytes;
    uint32_t              probe_result_mask;
    uint32_t              partial_meta_done_count;
    uint32_t              request_done_status;
    uint32_t              request_done_pipe_id;
    uint32_t              power_up_steps;
    uint32_t              power_down_steps;
    uint32_t              power_up_total_delay_ms;
    uint32_t              power_down_total_delay_ms;
    int                   power_up_rc;
    int                   power_down_rc;
    int                   teardown_ipc_first_err;
    uint32_t              edr_modid;
    uint64_t              req_id;
    uint64_t              mpu_total_bytes;
    uint64_t              isp_ts_ns;
    uint64_t              shutter_ts_ns;
    uint64_t              elapsed_ms;
    uint64_t              raw_buf_iova;
    uint64_t              default_tuning_iova;
    uint64_t              sensor_tuning_iova;
    uint64_t              hal_meta_iova;
    uint64_t              fw_meta_iova;
    uint64_t              pipe_setting_iova;
    uint64_t              mss_buf_iova;
    uint64_t              link_iova;
    uint64_t              port_b_iova;
    uint64_t              ext_port_iova;
    uint64_t              cmd_dma_iova;
    uint64_t              inter_buf_desc_iova;
    uint64_t              inter_buf_array_iova;
    uint64_t              inter_buf_mpu_bytes;
    uint64_t              inter_buf_dma_bytes;
    uint64_t              resv_buf_iova;
    size_t                raw_bytes_read;
    char                  pipe_name[XRISP_OS4_PIPE_NAME_MAX];
    uint8_t               fw_meta_section_index[XRISP_OS4_FW_META_SECT_LEN];
    uint8_t               create_pipe_payload[XRISP_OS4_CREATE_PIPE_PARAM_SIZE];
    uint8_t               link_bytes[2u * XRISP_OS4_LINK_DESC_SIZE];
    xrisp_abi_edr_event_t edr_event;
    /* Step 10 diagnostics: dual-region MPU, EEPROM align64, OIS 49,152B, dynamic slot[7] mode. */
    uint8_t               with_eeprom;
    uint8_t               cam3_bob2_applied;
    uint8_t               ois_fw_loaded;
    uint8_t               ois_fw_required;
    uint8_t               split_sensor_tuning_region;
    uint8_t               has_sensormod_mode_info;
    uint8_t               raw_eeprom_present;
    uint8_t               validate_err_kind; /* xrisp_raw10_validate_err_t */
    uint32_t              tuning_iova_region_id;
    uint64_t              primary_mpu_bytes;
    uint64_t              tuning_mpu_bytes;
    uint32_t              eeprom_raw_bytes;
    uint32_t              eeprom_read_wire_bytes;
    uint32_t              eeprom_read_alloc_bytes;
    uint32_t              eeprom_write_wire_bytes;
    uint32_t              eeprom_write_alloc_bytes;
    uint32_t              eeprom_bus_type;
    uint32_t              eeprom_start_addr;
    uint64_t              ois_fw_iova;
    uint32_t              ois_fw_wire_bytes;
    uint32_t              ois_fw_alloc_bytes;
    uint32_t              sensormod_mode_width;
    uint32_t              sensormod_mode_height;
    uint32_t              sensormod_mode_bit_depth;
    uint32_t              sensormod_mode_mipi_dt;
    uint32_t              sensormod_mode_vc_count;
    uint32_t              sensormod_mode_fps_milli;
} xrisp_cdi_raw10_diag_t;

XRISP_CDI_API void xrisp_cdi_raw10_opts_init_default(xrisp_cdi_raw10_opts_t *opts);
XRISP_CDI_API int xrisp_cdi_raw10_opts_init_for_cam(xrisp_cdi_raw10_opts_t *opts, uint8_t cam_id);
XRISP_CDI_API const char *xrisp_raw10_stage_name(xrisp_raw10_stage_t stage);
XRISP_CDI_API int xrisp_cdi_step9_prepare_dry_run(const xrisp_cdi_raw10_opts_t *opts,
                                                  xrisp_cdi_raw10_diag_t *out_diag);
XRISP_CDI_API int xrisp_cdi_capture_raw10_ex(xrisp_cdi_session_t *sess,
                                             const xrisp_cdi_raw10_opts_t *opts,
                                             uint8_t *raw_out, size_t raw_cap,
                                             xrisp_cdi_raw10_diag_t *out_diag,
                                             xrisp_raw10_stats_t *out_stats);

/* Shared-memory RX bitmap helper (matches kernel xrisp_cam_ctrl.c slot layout). */
XRISP_CDI_API int xrisp_msgbuf_slot_count(size_t shm_bytes, uint32_t *out_slots);
XRISP_CDI_API bool xrisp_msgbuf_slot_is_set(const xrisp_abi_msg_bitmap_t *bm, uint32_t idx);

/* Strict base-10 / 0x base-16 unsigned numeric parsers (reject whitespace, signs, junk, overflow). */
XRISP_CDI_API int xrisp_parse_u32_strict(const char *s, uint32_t min_v, uint32_t max_v,
                                         bool allow_hex, uint32_t *out);
XRISP_CDI_API int xrisp_parse_u64_strict(const char *s, uint64_t min_v, uint64_t max_v,
                                         bool allow_hex, uint64_t *out);

#ifdef __cplusplus
}
#endif

#endif /* XRISP_CDI_SESSION_H */
