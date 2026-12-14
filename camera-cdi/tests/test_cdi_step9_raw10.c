/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * test_cdi_step9_raw10.c - Comprehensive Step 9 OS4 CSI-2 RAW10 Bayer
 * single-frame capture unit, edge-case, and --wrap V4L2 release-order suite.
 *
 * Covers:
 *  - T01: Compile-time & wire-level ABI offsets (OPEN 33B, mss_buf +4!=0,
 *         INIT 445B +87/+95 vs +99/+107, CREATE_PIPE 127B wire +0x7c/+0x83,
 *         pipe_setting 41459B/44KiB, link_desc 6B exact bytes, port_desc 92B,
 *         cam_buffer 128B, STREAM_ON 33B, REQUEST 50B, 0x103 21B, 0x04 28B,
 *         0x03 63B status@+59, FLUSH/STREAM_OFF/DESTROY_PIPE/CLOSE u32 pipe_id).
 *  - T02: metadata_root (832B = 8x104B, slot5 @ +0x208, entry[0] @ +0x20c NOT
 *         +0x214, tag 0x33 @ +0x18, tag 0x38 @ +0x1542) & double-write checks.
 *  - T03: Tuning binary format validation & anti-swap rejection (default vs
 *         sensor) + malformed/overflow cases + 46 MiB joint MPU budget.
 *  - T04: Sensormodule RAM isolation (slot[0,1,2,3,6] zeroed, slot[4,5,7] kept),
 *         s5kjn1 mode[7] CFA read, forbidden mode[6] & fw_port_id=11/59 guards,
 *         AXI 16B beat stride computation.
 *  - T05: MIPI RAW10 pack/unpack, libm-free stats (min/max/mean/var/nonzero%/
 *         entropy/histogram/sentinel/chan_mean), GRBG/RGGB/GBRG/BGGR 16-bit
 *         PGM/PPM superpixel demosaic & atomic file write (symlink rejection).
 *  - T06: Full 15-step V4L2 --wrap happy path (default+sensor tuning, power seq,
 *         0x103 reserved_buf_size align_up 128, 2x 0x04 + shutter + 0x03,
 *         CPU_ACCESS_BEGIN before readback, strict teardown & #299 release order,
 *         zero media2_smmu event 0x10, zero region 1 use, zero kernel leaks).
 *  - T07: Optional sensor.bin==NULL fallback + --with-ae-link (2 links exact).
 *  - T08: Exhaustive fault injection across every Step 9 allocation, malformed
 *         descriptor (UINT64_MAX/dup handle/dup fd/retained handle), power,
 *         IPC status, 0x03 status@+59, bad req_id, unexpected 0x01, timeout,
 *         WDT event, 72B OS4 fatal EDR (0x81fffd01), and SIGINT abort_flag.
 *  - T09: ISP_POWER_DOWN -EIO with full buffers AND empty dynamic region ->
 *         skips all CBM_OP_RELEASE (incl. shm_handle) & FREE_IOVA_REGION so
 *         kernel xrisp_cbm_buf_need_release() reclaims everything on close().
 *  - T10: Re-entrant emergency_teardown() inside ISP_REQUEST poll() AND inside
 *         ISP_POWER_DOWN ioctl() (atexit simulation, zero UAF/UB/early release).
 *  - T11: Multi-op live session (probe_ex -> capture_raw10_ex -> probe_ex)
 *         verifying Phase 1 (all CBM_RELEASE) < Phase 2 (all FREE_IOVA_REGION).
 *  - T12: Full 2560x1920 s5kjn1 mode[7] (6,144,000 B = 0x5dc000, 1500 pages)
 *         zero-ioctl dry-run + pack/unpack/stats/demosaic(scale=8 -> 160x120).
 *  - T13: Multi-threaded TSan stress on builders, stats, and session accessors.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xrisp_cdi.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/videodev2.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

extern int   __real_openat(int dirfd, const char *pathname, int flags, ...);
extern int   __real___openat_2(int dirfd, const char *pathname, int flags);
extern int   __real_fstat(int fd, struct stat *st);
extern int   __real_ioctl(int fd, unsigned long req, ...);
extern void *__real_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off);
extern int   __real_munmap(void *addr, size_t len);
extern int   __real_poll(struct pollfd *fds, nfds_t nfds, int timeout);
extern int   __real___poll_chk(struct pollfd *fds, nfds_t nfds, int timeout, size_t fdslen);
extern int   __real_close(int fd);

static atomic_uint g_checks = 0u;
static atomic_uint g_fails = 0u;

#define CHK(cond) do {                                                        \
    atomic_fetch_add(&g_checks, 1u);                                          \
    if (!(cond)) {                                                            \
        atomic_fetch_add(&g_fails, 1u);                                       \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
    }                                                                         \
} while (0)

#define CHK_NEAR(a, b, eps) do {                                              \
    double _va = (double)(a);                                                 \
    double _vb = (double)(b);                                                 \
    double _d = (_va >= _vb) ? (_va - _vb) : (_vb - _va);                     \
    CHK(_d <= (eps));                                                         \
} while (0)

static int count_open_fds(void)
{
    DIR *dir = opendir("/proc/self/fd");
    struct dirent *de;
    int cnt = 0;
    if (!dir)
        return -1;
    while ((de = readdir(dir)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        cnt++;
    }
    closedir(dir);
    return cnt;
}

/* =========================================================================
 * Synthetic binary builders (zero vendor bytes)
 * ========================================================================= */

static uint8_t *build_synth_default_bin(uint32_t cnt, size_t *out_len)
{
    size_t table_end = 4u + (size_t)cnt * XRISP_TUNING_ENTRY_BYTES;
    size_t body = (size_t)cnt * 64u + 12u; /* intentionally non-4K-aligned */
    size_t total = table_end + body;
    uint8_t *buf = (uint8_t *)calloc(1u, total);
    uint32_t i;
    size_t cur = table_end;
    if (!buf)
        return NULL;
    xrisp_put_le32(buf, cnt);
    for (i = 0u; i < cnt; ++i) {
        uint8_t *ent = buf + 4u + (size_t)i * XRISP_TUNING_ENTRY_BYTES;
        uint32_t sz = (i + 1u == cnt) ? (uint32_t)(total - cur) : 64u;
        xrisp_put_le32(ent, (uint32_t)cur);
        (void)snprintf((char *)(ent + 4u), XRISP_TUNING_NAME_BYTES, "isp_mod_%u", i);
        xrisp_put_le32(ent + 4u + XRISP_TUNING_NAME_BYTES, sz);
        memset(buf + cur, (int)(0x20u + (i & 0x3fu)), sz);
        cur += sz;
    }
    *out_len = total;
    return buf;
}

static uint8_t *build_synth_sensor_bin(uint32_t cnt, uint32_t maps_per_entry, size_t *out_len)
{
    size_t map_off = 4u + (size_t)cnt * XRISP_TUNING_ENTRY_BYTES;
    size_t total_maps = (size_t)cnt * (size_t)maps_per_entry;
    size_t map_end = map_off + total_maps * XRISP_TUNING_SENSOR_MAP_BYTES;
    size_t total = map_end + total_maps * 48u + 28u; /* intentionally non-4K-aligned */
    uint8_t *buf = (uint8_t *)calloc(1u, total);
    uint32_t i;
    size_t m;
    size_t cur = map_end;
    if (!buf)
        return NULL;
    xrisp_put_le32(buf, cnt);
    for (i = 0u; i < cnt; ++i) {
        uint8_t *ent = buf + 4u + (size_t)i * XRISP_TUNING_ENTRY_BYTES;
        uint32_t s = i * maps_per_entry;
        uint32_t e = s + maps_per_entry - 1u;
        (void)snprintf((char *)ent, XRISP_TUNING_NAME_BYTES, "AEC_Param_%u", i);
        xrisp_put_le32(ent + XRISP_TUNING_NAME_BYTES, s);
        xrisp_put_le32(ent + XRISP_TUNING_NAME_BYTES + 4u, e);
    }
    for (m = 0u; m < total_maps; ++m) {
        uint8_t *me = buf + map_off + m * XRISP_TUNING_SENSOR_MAP_BYTES;
        uint32_t sz = (m + 1u == total_maps) ? (uint32_t)(total - cur) : 48u;
        xrisp_put_le32(me + 0u, (uint32_t)cur);
        xrisp_put_le32(me + 4u, 0xffffffffu);
        xrisp_put_le32(me + 8u, 0x00ffffffu);
        xrisp_put_le32(me + 12u, sz);
        memset(buf + cur, (int)(0x40u + (m & 0x1fu)), sz);
        cur += sz;
    }
    *out_len = total;
    return buf;
}

static uint8_t *build_synth_s5kjn1_sm(uint32_t cam_id, bool with_mode7_cfa,
                                      uint32_t cfa_val, size_t *out_len)
{
    size_t s0 = 0x0080u; /* Actuator / VCM */
    size_t s1 = 0x0100u; /* EEPROM */
    size_t s2 = 0x0400u; /* Flash */
    size_t s3 = 0x0500u; /* OIS */
    size_t s4 = 0x0900u; /* PDAF */
    size_t s5 = 0x0a00u; /* Module */
    size_t s6 = 0x0c00u; /* Aperture */
    size_t s7 = 0x1000u; /* SensorI2C */
    size_t min_len = s7 + 0x9000u;
    size_t total = with_mode7_cfa
                       ? (s7 + XRISP_STEP9_S5KJN1_MODE7_S7_OFF + XRISP_STEP9_MODE_CFA_OFF + 64u)
                       : min_len;
    uint8_t *buf = (uint8_t *)calloc(1u, total);
    uint32_t pu_off = (uint32_t)(s7 + XRISP_SENSORMOD_S7_POWER_UP_OFF);
    uint32_t pd_off = (uint32_t)(s7 + XRISP_SENSORMOD_S7_POWER_DOWN_OFF);
    /* Valid 7-step s5kjn1-shaped power-up and power-down sequences. */
    const uint32_t pu_steps[7][3] = {
        { XRISP_SEQ_BOB2,  1u, 6u },
        { XRISP_SEQ_CAMIO, 1u, 2u },
        { XRISP_SEQ_DVDD,  1u, 2u },
        { XRISP_SEQ_AVDD,  1u, 2u },
        { XRISP_SEQ_AF,    1u, 2u },
        { XRISP_SEQ_RESET, 1u, 9u },
        { XRISP_SEQ_MCLK,  XRISP_SENSOR_MCLK_19P2_HZ, 6u }
    };
    const uint32_t pd_steps[7][3] = {
        { XRISP_SEQ_MCLK,  0u, 0u },
        { XRISP_SEQ_RESET, 0u, 1u },
        { XRISP_SEQ_AF,    0u, 0u },
        { XRISP_SEQ_AVDD,  0u, 1u },
        { XRISP_SEQ_DVDD,  0u, 1u },
        { XRISP_SEQ_CAMIO, 0u, 0u },
        { XRISP_SEQ_BOB2,  0u, 0u }
    };
    size_t i;

    if (!buf)
        return NULL;
    memcpy(buf, XRISP_SENSORMOD_MAGIC, sizeof(XRISP_SENSORMOD_MAGIC) - 1u);
    xrisp_put_le32(buf + 0x20u, 1u);
    xrisp_put_le32(buf + 0x2cu, 5u);
    xrisp_put_le32(buf + 0x30u + 0u * 4u, (uint32_t)s0);
    xrisp_put_le32(buf + 0x30u + 1u * 4u, (uint32_t)s1);
    xrisp_put_le32(buf + 0x30u + 2u * 4u, (uint32_t)s2);
    xrisp_put_le32(buf + 0x30u + 3u * 4u, (uint32_t)s3);
    xrisp_put_le32(buf + 0x30u + 4u * 4u, (uint32_t)s4);
    xrisp_put_le32(buf + 0x30u + 5u * 4u, (uint32_t)s5);
    xrisp_put_le32(buf + 0x30u + 6u * 4u, (uint32_t)s6);
    xrisp_put_le32(buf + 0x30u + 7u * 4u, (uint32_t)s7);

    xrisp_put_le32(buf + s1 + XRISP_SENSORMOD_S1_EEPROM_SIZE_OFF, 16372u);
    xrisp_put_le32(buf + s3 + XRISP_SENSORMOD_S3_OIS_MODE_OFF, 1u);
    xrisp_put_le32(buf + s3 + XRISP_SENSORMOD_S3_OIS_FW_FLAG_OFF, 0u);
    xrisp_put_le32(buf + s5 + XRISP_SENSORMOD_S5_CAM_ID_OFF, cam_id);
    xrisp_put_le32(buf + s7 + XRISP_SENSORMOD_S7_SLAVE_ADDR_OFF, 0x7au);
    xrisp_put_le32(buf + s7 + XRISP_SENSORMOD_S7_CHIP_ID_REG_OFF, 0x0000u);
    xrisp_put_le32(buf + s7 + XRISP_SENSORMOD_S7_CHIP_ID_OFF, 0x38e1u);
    xrisp_put_le32(buf + s7 + XRISP_SENSORMOD_S7_FREQ_MODE_OFF, 3u);
    xrisp_put_le32(buf + s7 + XRISP_SENSORMOD_S7_BUS_TYPE_OFF, 0u);
    xrisp_put_le32(buf + s7 + XRISP_SENSORMOD_S7_BUS_ID_OFF, 1u);

    xrisp_put_le32(buf + pu_off, 7u);
    xrisp_put_le32(buf + pd_off, 7u);
    for (i = 0u; i < 7u; ++i) {
        xrisp_put_le32(buf + pu_off + 4u + i * 12u + 0u, pu_steps[i][0]);
        xrisp_put_le32(buf + pu_off + 4u + i * 12u + 4u, pu_steps[i][1]);
        xrisp_put_le32(buf + pu_off + 4u + i * 12u + 8u, pu_steps[i][2]);
        xrisp_put_le32(buf + pd_off + 4u + i * 12u + 0u, pd_steps[i][0]);
        xrisp_put_le32(buf + pd_off + 4u + i * 12u + 4u, pd_steps[i][1]);
        xrisp_put_le32(buf + pd_off + 4u + i * 12u + 8u, pd_steps[i][2]);
    }
    if (with_mode7_cfa) {
        xrisp_put_le32(buf + s7 + XRISP_STEP9_S5KJN1_MODE7_S7_OFF + XRISP_STEP9_MODE_CFA_OFF,
                       cfa_val);
    }
    *out_len = total;
    return buf;
}

/* =========================================================================
 * --wrap V4L2 / CBM / media2_smmu / R82 MPU kernel & firmware simulator
 * ========================================================================= */

#define S9_MOCK_DEV_BASE   "mock_s9_video0"
#define S9_MOCK_MAX_BUFS   256u
#define S9_MOCK_MAX_REGS   32u
#define S9_MOCK_MAX_EVENTS 1024u

typedef enum s9_ev_kind {
    S9_EV_NONE = 0,
    S9_EV_ISP_PU,
    S9_EV_ISP_PD_ENTER,
    S9_EV_ISP_PD_DONE,
    S9_EV_SENSOR_PU,
    S9_EV_SENSOR_PD,
    S9_EV_ALLOC_REG,
    S9_EV_ALLOC_SHM,
    S9_EV_ALLOC_MPU,
    S9_EV_ALLOC_DMA0,
    S9_EV_CPU_BEGIN,
    S9_EV_CPU_END,
    S9_EV_MSG_SEND,
    S9_EV_CBM_REL_BUF,
    S9_EV_CBM_REL_SHM,
    S9_EV_FREE_REG,
    S9_EV_UNSUB,
    S9_EV_MSG_UNREG,
    S9_EV_CLOSE_DEV
} s9_ev_kind_t;

typedef struct s9_ev {
    s9_ev_kind_t kind;
    uint32_t     u32;
    uint64_t     u64;
} s9_ev_t;

typedef struct s9_kbuf {
    bool     in_bitmap;
    bool     is_shm;
    uint64_t handle;
    uint64_t iova;
    uint32_t region;
    uint32_t flags;
    size_t   size;
    int      fd;
    bool     fd_open;
    uint8_t *backing;
    bool     user_mapped;
    uint32_t dirty_probe_off;
    bool     has_dirty_r82_line;
} s9_kbuf_t;

typedef struct s9_kreg {
    bool     allocated;
    bool     smmu_mapped;
    uint32_t region_id;
    uint32_t region_type;
    uint64_t base_iova;
    uint64_t next_iova;
    uint64_t capacity;
} s9_kreg_t;

typedef struct s9_mock_state {
    bool      enabled;
    int       dev_fd;
    uint64_t  shm_handle;
    uint8_t  *shm_backing;
    size_t    shm_size;
    bool      isp_powered;
    bool      isp_pd_in_flight;
    bool      isp_pd_done_ok;
    uint8_t   last_direct_pd;
    uint32_t  next_reg_id;
    uint32_t  next_reg128_id;
    uint32_t  reg128_alloc_calls;
    uint64_t  next_handle;
    uint64_t  next_dma0_iova;
    uint32_t  next_slot_idx;

    s9_kbuf_t bufs[S9_MOCK_MAX_BUFS];
    uint32_t  buf_count;
    s9_kreg_t regs[S9_MOCK_MAX_REGS];
    uint32_t  reg_count;

    uint32_t  evt_q_type[32];
    uint32_t  evt_q_id[32];
    uint32_t  evt_q_slot[32];
    uint32_t  evt_head;
    uint32_t  evt_tail;

    s9_ev_t   events[S9_MOCK_MAX_EVENTS];
    uint32_t  event_count;

    /* Captured OS4 wire payload invariants inspected by tests. */
    uint32_t  sent_ops[32];
    uint32_t  sent_op_count;
    uint32_t  probe_res_seen;
    uint64_t  probe_sm_iova;
    uint32_t  probe_ee_read_size;
    uint64_t  probe_ois_iova;
    uint32_t  probe_ois_size;
    uint64_t  init_sm_iova;
    uint32_t  init_ee_read_size;
    uint64_t  init_ois_iova;
    uint32_t  init_ois_size;
    uint64_t  init_def_iova;
    uint32_t  init_def_size;
    uint64_t  init_sns_iova;
    uint32_t  init_sns_size;
    uint8_t   init_cam_en;
    uint8_t   init_iqm_en;
    uint64_t  init_def_pedcorr_entry_iova;
    uint64_t  init_def_pedcorr_tt_ptr;
    uint64_t  init_def_pedcorr_root_ptr;
    uint64_t  init_def_pedcorr_l2_ptr;
    uint64_t  init_def_pedcorr_leaf_ptr;
    uint64_t  init_def_lsc_u64;
    uint64_t  init_sns_pedcorr_entry_iova;
    uint64_t  init_sns_pedcorr_tt_ptr;
    uint64_t  init_sns_pedcorr_root_ptr;
    uint32_t  mss_total_size_seen;
    uint32_t  mss_sensor_count_seen;
    uint64_t  mss_entries_iova_seen;
    uint32_t  mss_cbp_array_size_seen;
    uint64_t  mss_msg_cfg_iova_seen;
    uint32_t  mss_msg_cfg_size_seen;
    uint8_t   mss_temp_cbp_found;
    uint8_t   mss_af_cbp_found;
    uint8_t   mss_ois_cam_cbp_found;
    uint8_t   mss_ois_fw4_cbp_found;
    uint8_t   mss_temp_post_ok;
    uint8_t   cp_link_cnt;
    uint8_t   cp_link_bytes[12];
    uint8_t   cp_tuning_key[7];
    uint8_t   cp_meta_sect[8];
    char      cp_pipe_name[XRISP_OS4_PIPE_NAME_MAX];
    uint8_t   cp_port_b_cnt;
    uint64_t  cp_port_b_iova;
    uint32_t  cp_cmd_dma_cnt;
    uint64_t  cp_cmd_dma_iova;
    uint32_t  cp_ps_sensor_mode;
    uint8_t   cp_raw_payload[XRISP_OS4_CREATE_PIPE_PARAM_SIZE];
    uint8_t   cp_realtime_en;
    uint32_t  cp_port_fmt;
    uint8_t   cp_port_node;
    uint16_t  cp_port_id;
    uint32_t  son_pipe_id;
    uint8_t   son_inter_cnt;
    uint64_t  son_inter_iova;
    uint32_t  son_inter_arr_region;
    uint32_t  son_inter_buf_regions[XRISP_OS4_INTER_BUF_MAX];
    uint32_t  son_inter_buf_sizes[XRISP_OS4_INTER_BUF_MAX];
    uint64_t  son_inter_buf_iovas[XRISP_OS4_INTER_BUF_MAX];
    uint8_t   son_inter_buf_nodes[XRISP_OS4_INTER_BUF_MAX];
    uint16_t  son_inter_buf_ports[XRISP_OS4_INTER_BUF_MAX];
    uint64_t  son_resv_iova;
    uint32_t  son_resv_size;
    uint32_t  son_resv_region;
    uint32_t  son_resv_flags;
    uint64_t  son_settings_iova;
    uint32_t  req_pipe_id;
    uint64_t  req_id_seen;
    int32_t   req_mode_seen;
    int32_t   meta_t33_cur_id;
    int32_t   meta_t33_master_id;
    int32_t   meta_t33_slave_id;
    int32_t   meta_t33_cur_mode;
    int32_t   meta_t33_master_mode;
    int32_t   meta_t33_slave_mode;
    uint8_t   meta_t38_intent;
    uint64_t  meta_t20_req_id;
    uint8_t   meta_t20_ae_mode;
    uint8_t   meta_t20_ctrl_mode;
    uint8_t   meta_t20_antiband;
    uint32_t  meta_t20_zoom_bits;
    uint32_t  meta_t20_act_w;
    uint32_t  meta_t20_act_h;
    int32_t   meta_t20_fps_min;
    int32_t   meta_t20_fps_max;
    uint32_t  meta_t20_crop_w;
    uint32_t  meta_t20_crop_h;
    uint32_t  meta_t36_w;
    uint32_t  meta_t36_h;
    uint8_t   meta_t40_mode;
    uint64_t  meta_slot5_iova_at_20c;
    uint64_t  meta_slot5_val_at_214;
    uint64_t  cambuf_raw_iova;
    uint32_t  cambuf_raw_region;
    uint32_t  cambuf_raw_flags;
    uint32_t  cambuf_fmt;
    uint32_t  cambuf_w;
    uint32_t  cambuf_h;
    uint32_t  cambuf_stride;
    uint32_t  cambuf_slice_h;
    uint32_t  cambuf_size;
    uint8_t   cambuf_node;
    uint16_t  cambuf_port;
    uint32_t  hw_wdma_hstride_bytes;
    uint64_t  hw_wdma_write_bytes;
    uint8_t   probe_sm_slots_zeroed_ok;
    uint8_t   raw_sentinel_ok_before_dma;
    uint8_t   cpu_begin_on_raw_ok;
    uint8_t   cpu_begin_on_port_b_ok;
    uint32_t  last_sensor_pu_ioctl_size;
    uint32_t  last_sensor_pd_ioctl_size;

    /* Counters for safety invariants. */
    uint32_t  early_release_violations;
    uint32_t  free_reg_before_rel_violations;
    uint32_t  region1_violations;
    uint32_t  smmu_event_0x10;
    uint32_t  double_release_violations;
    uint32_t  cbm_rel_user_calls;
    uint32_t  shm_rel_user_calls;
    uint32_t  free_reg_user_calls;
    uint32_t  msg_unreg_user_calls;
    uint32_t  kclose_reclaimed_bufs;
    uint32_t  kclose_reclaimed_regs;
    uint32_t  kbuf_leak;
    uint32_t  kreg_leak;

    /* Fault injection knobs. */
    uint32_t  cfg_pipe_id;
    uint8_t   cfg_inter_buf_cnt;
    uint32_t  cfg_inter_buf_size;
    bool      cfg_inter_mixed_dma;
    bool      cfg_inter_desc_zero_size;
    uint64_t  inj_inter_desc_iova_override;
    uint32_t  cfg_resv_buf_size;
    uint32_t  cfg_partial_meta_cnt;
    bool      cfg_emit_shutter;
    bool      cfg_fill_raw_dma;
    int       inj_alloc_region_errno;
    int       inj_alloc_reg128_errno;
    uint32_t  inj_alloc_region_override;
    uint32_t  inj_alloc_map_fail_nth;
    uint32_t  alloc_map_calls;
    int       inj_alloc_map_mode; /* 0=errno, 1=UINT64_MAX, 2=dup_handle, 3=dup_fd, 4=bad_fd_valid_handle, 5=untouched_fd */
    uint64_t  open_msg_id_seen;
    uint32_t  inj_open_dup_at; /* 0=off, 1=open, 2=init, 3=create_pipe, 4=req, 5=flush, 6=close, 7=triple_at_init, 8=wrong_id_at_init */
    uint32_t  inj_open_dup_status;
    uint64_t  cfg_shutter_msg_id;
    bool      cfg_emit_ntf_8007;
    uint64_t  req_msg_id_seen;
    bool      inj_flush_emit_inflight;
    bool      inj_flush_eintr;
    bool      inj_req_meta_id_zero;
    int       inj_sensor_pu_errno;
    int       inj_sensor_pd_errno;
    uint32_t  inj_probe_mask;
    uint32_t  inj_open_status;
    uint32_t  inj_init_status;
    int32_t   inj_create_pipe_status;
    uint32_t  inj_stream_on_status;
    uint32_t  inj_req_done_status;
    uint32_t  inj_req_mode; /* 0=normal, 1=bad_req_id, 2=bad_meta_req_id, 3=send_0x01, 4=bad_0x04_req_id, 5=timeout, 6=wdt_evt */
    bool      inj_req_done_bad_pipe_id;
    bool      inj_req_done_zero_buf_cnt;
    uint8_t   cfg_fill_plain16_mode; /* 0=LSB 10-bit, 1=MSB << 6, 2=full 16-bit, 3=dark MSB (0..15)<<6 */
    int       inj_isp_pd_errno;
    int       inj_edr_write_fd;
    volatile sig_atomic_t *inj_abort_ptr;
    uint32_t  inj_abort_on_alloc_nth;
    bool      inj_abort_on_sensor_pu;
    bool      inj_abort_on_req_poll;
    xrisp_cdi_session_t *inj_reent_sess;
    bool      inj_reent_on_req_poll;
    bool      inj_reent_on_isp_pd;
    bool      reent_fired;
} s9_mock_state_t;

static pthread_mutex_t g_mlock = PTHREAD_MUTEX_INITIALIZER;
static s9_mock_state_t g_m = { .dev_fd = -1, .inj_edr_write_fd = -1 };

static void mock_log_ev(s9_ev_kind_t k, uint32_t u32, uint64_t u64)
{
    if (g_m.event_count < S9_MOCK_MAX_EVENTS) {
        g_m.events[g_m.event_count].kind = k;
        g_m.events[g_m.event_count].u32 = u32;
        g_m.events[g_m.event_count].u64 = u64;
        g_m.event_count++;
    }
}

static s9_kbuf_t *mock_find_iova(uint64_t iova, size_t need)
{
    uint32_t i;
    for (i = 0u; i < g_m.buf_count; ++i) {
        s9_kbuf_t *b = &g_m.bufs[i];
        if (!b->in_bitmap || !b->backing || b->iova == 0u)
            continue;
        if (iova >= b->iova && iova - b->iova <= b->size
            && need <= b->size - (size_t)(iova - b->iova))
            return b;
    }
    return NULL;
}

static s9_kbuf_t *mock_find_fd(int fd)
{
    uint32_t i;
    if (fd < 0)
        return NULL;
    for (i = 0u; i < g_m.buf_count; ++i) {
        if (g_m.bufs[i].fd_open && g_m.bufs[i].fd == fd)
            return &g_m.bufs[i];
    }
    return NULL;
}

static s9_kreg_t *mock_find_reg(uint32_t rid)
{
    uint32_t i;
    for (i = 0u; i < g_m.reg_count; ++i) {
        if (g_m.regs[i].region_id == rid && g_m.regs[i].allocated)
            return &g_m.regs[i];
    }
    return NULL;
}

static void mock_free_all_backing(void)
{
    uint32_t i;
    for (i = 0u; i < g_m.buf_count; ++i) {
        free(g_m.bufs[i].backing);
        g_m.bufs[i].backing = NULL;
        if (g_m.bufs[i].fd_open && g_m.bufs[i].fd >= 0) {
            __real_close(g_m.bufs[i].fd);
            g_m.bufs[i].fd_open = false;
            g_m.bufs[i].fd = -1;
        }
    }
    if (g_m.dev_fd >= 0) {
        __real_close(g_m.dev_fd);
        g_m.dev_fd = -1;
    }
}

static void mock_reset(bool enable)
{
    pthread_mutex_lock(&g_mlock);
    mock_free_all_backing();
    memset(&g_m, 0, sizeof(g_m));
    g_m.enabled = enable;
    g_m.dev_fd = -1;
    g_m.inj_edr_write_fd = -1;
    g_m.next_reg_id = 2u;
    g_m.next_reg128_id = 16u;
    g_m.next_handle = 0x100u;
    g_m.next_dma0_iova = 0x10000000ULL;
    g_m.cfg_pipe_id = 5u;
    g_m.cfg_emit_shutter = true;
    g_m.cfg_fill_raw_dma = true;
    pthread_mutex_unlock(&g_mlock);
}

static void mock_push_isp_msg(const xrisp_ppm_isp_msg_t *im)
{
    uint32_t slot;
    uint8_t *slot_ptr;
    size_t wlen = 0u;
    xrisp_abi_msg_bitmap_t bm;
    if (!g_m.shm_backing || g_m.evt_tail >= 32u)
        return;
    slot = g_m.next_slot_idx % 255u;
    g_m.next_slot_idx++;
    slot_ptr = g_m.shm_backing + sizeof(xrisp_abi_msg_bitmap_t)
             + (size_t)slot * XRISP_MSG_BUF_SLOT_SIZE;
    memset(slot_ptr, 0, XRISP_MSG_BUF_SLOT_SIZE);
    (void)xrisp_ppm_encode_isp(im, XRISP_PPM_WIRE_FIXED, slot_ptr, XRISP_PPM_ISP_WIRE_SIZE, &wlen);
    memcpy(&bm, g_m.shm_backing, sizeof(bm));
    bm.bitmap[slot / 64u] |= (1ULL << (slot % 64u));
    memcpy(g_m.shm_backing, &bm, sizeof(bm));
    atomic_thread_fence(memory_order_release);
    g_m.evt_q_type[g_m.evt_tail] = XRISP_EVT_RING_CAMERA;
    g_m.evt_q_id[g_m.evt_tail] = XRISP_EVT_ID_ISP_MSG;
    g_m.evt_q_slot[g_m.evt_tail] = slot;
    g_m.evt_tail++;
}

static void mock_push_wdt_evt(void)
{
    if (g_m.evt_tail >= 32u)
        return;
    g_m.evt_q_type[g_m.evt_tail] = XRISP_EVT_RING_CAMERA;
    g_m.evt_q_id[g_m.evt_tail] = XRISP_EVT_ID_ISP_WATCHDOG;
    g_m.evt_q_slot[g_m.evt_tail] = 0u;
    g_m.evt_tail++;
}

static void mock_r82_shutdown_cache_flush(void)
{
    uint32_t i;
    for (i = 0u; i < g_m.buf_count; ++i) {
        s9_kbuf_t *b = &g_m.bufs[i];
        if (!b->has_dirty_r82_line)
            continue;
        s9_kreg_t *r = mock_find_reg(b->region);
        if (!b->in_bitmap || !r || !r->smmu_mapped)
            g_m.smmu_event_0x10++;
    }
}

static void mock_kernel_cdm_res_close(void)
{
    bool need_release = false;
    uint32_t i;
    if (g_m.isp_powered || g_m.isp_pd_in_flight) {
        mock_r82_shutdown_cache_flush();
        g_m.isp_powered = false;
        g_m.isp_pd_in_flight = false;
    }
    /* Mirrors xrisp_cbm_buf_need_release(): scans ONLY buffer bitmap, NOT bitmap_region! */
    for (i = 0u; i < g_m.buf_count; ++i) {
        if (g_m.bufs[i].in_bitmap) {
            need_release = true;
            break;
        }
    }
    if (need_release) {
        for (i = 0u; i < g_m.buf_count; ++i) {
            if (g_m.bufs[i].in_bitmap) {
                g_m.bufs[i].in_bitmap = false;
                g_m.kclose_reclaimed_bufs++;
            }
        }
        for (i = 0u; i < g_m.reg_count; ++i) {
            if (g_m.regs[i].allocated) {
                g_m.regs[i].allocated = false;
                g_m.regs[i].smmu_mapped = false;
                g_m.kclose_reclaimed_regs++;
            }
        }
    }
    for (i = 0u; i < g_m.buf_count; ++i) {
        if (g_m.bufs[i].in_bitmap)
            g_m.kbuf_leak++;
    }
    for (i = 0u; i < g_m.reg_count; ++i) {
        if (g_m.regs[i].allocated)
            g_m.kreg_leak++;
    }
}

static int mock_handle_isp_msg(const uint8_t *wire, size_t len)
{
    xrisp_ppm_ap_msg_t am;
    xrisp_ppm_isp_msg_t im;
    if (xrisp_ppm_decode_ap(wire, len, &am) != 0)
        return -EINVAL;
    mock_log_ev(S9_EV_MSG_SEND, am.opcode, am.msg_id);
    if (g_m.sent_op_count < 32u)
        g_m.sent_ops[g_m.sent_op_count++] = am.opcode;

    memset(&im, 0, sizeof(im));
    im.msg_id = am.msg_id;
    im.payload_len = XRISP_PPM_ISP_PAYLOAD_MAX;

    switch (am.opcode) {
    case XRISP_OP_PROBE: {
        uint64_t sb = xrisp_get_le64(am.payload + 0x4bu);
        s9_kbuf_t *kb = mock_find_iova(sb, XRISP_SENSORMOD_HDR_SIZE);
        g_m.probe_sm_iova = sb;
        g_m.probe_ee_read_size = xrisp_get_le32(am.payload + 0x47u);
        g_m.probe_ois_iova = xrisp_get_le64(am.payload + 0x57u);
        g_m.probe_ois_size = xrisp_get_le32(am.payload + 0x5fu);
        if (kb && kb->region >= 2u) {
            uint8_t *p = kb->backing + (size_t)(sb - kb->iova);
            bool z0 = (xrisp_get_le32(p + 0x30u + 0u * 4u) == 0u);
            bool z1 = (xrisp_get_le32(p + 0x30u + 1u * 4u) == 0u);
            bool z2 = (xrisp_get_le32(p + 0x30u + 2u * 4u) == 0u);
            bool z3 = (xrisp_get_le32(p + 0x30u + 3u * 4u) == 0u);
            bool z6 = (xrisp_get_le32(p + 0x30u + 6u * 4u) == 0u);
            bool k5 = (xrisp_get_le32(p + 0x30u + 5u * 4u) != 0u);
            bool k7 = (xrisp_get_le32(p + 0x30u + 7u * 4u) != 0u);
            g_m.probe_sm_slots_zeroed_ok = (z0 && z1 && z2 && z3 && z6 && k5 && k7) ? 1u : 0u;
            /* Simulate R82 dirty D-cache line flushed at xrisp_rproc_shutdown. */
            kb->has_dirty_r82_line = true;
        }
        im.opcode = XRISP_RSP_PROBE;
        xrisp_put_le32(im.payload, g_m.inj_probe_mask);
        g_m.probe_res_seen = g_m.inj_probe_mask;
        mock_push_isp_msg(&im);
        return 0;
    }
    case XRISP_OP_OPEN: {
        uint64_t mi = xrisp_get_le64(am.payload + 9u);
        uint32_t msz = xrisp_get_le32(am.payload + 17u);
        s9_kbuf_t *kb = mock_find_iova(mi, (msz >= 64u) ? (size_t)msz : 64u);
        if (kb && kb->region >= 2u) {
            uint8_t *p = kb->backing + (size_t)(mi - kb->iova);
            uint32_t cnt = xrisp_get_le32(p + 4u);
            uint64_t eiova = xrisp_get_le64(p + 16u);
            g_m.mss_total_size_seen = xrisp_get_le32(p + 0u);
            g_m.mss_sensor_count_seen = cnt;
            g_m.mss_entries_iova_seen = eiova;
            g_m.mss_cbp_array_size_seen = xrisp_get_le32(p + 24u);
            g_m.mss_msg_cfg_iova_seen = xrisp_get_le64(p + 40u);
            g_m.mss_msg_cfg_size_seen = xrisp_get_le32(p + 48u);
            /* Simulate firmware mss_init + cis_mss_post_temp() lookup & slot-0 write. */
            if (cnt > 0u && eiova >= mi) {
                uint32_t ci;
                for (ci = 0u; ci < cnt; ++ci) {
                    uint64_t coff = (eiova - mi) + (uint64_t)ci * XRISP_OS4_MSS_ENTRY_SIZE;
                    uint8_t *ce;
                    uint32_t ctype, ccam, cstat, rlen, dtot;
                    uint64_t rdata;
                    if (coff + XRISP_OS4_MSS_ENTRY_SIZE > (uint64_t)kb->size)
                        break;
                    ce = p + (size_t)coff;
                    ctype = xrisp_get_le32(ce + 0x00u);
                    ccam = xrisp_get_le32(ce + 0x04u);
                    cstat = xrisp_get_le32(ce + 0x08u);
                    rdata = xrisp_get_le64(ce + 0x10u);
                    rlen = xrisp_get_le32(ce + 0x20u);
                    dtot = xrisp_get_le32(ce + 0x24u);
                    if (cstat != XRISP_OS4_MSS_CBP_STATUS_READY || rlen == 0u || (rdata & 63ULL) != 0u
                        || rdata < mi || (rdata - mi) + (uint64_t)dtot > (uint64_t)kb->size)
                        continue;
                    if (ctype == XRISP_OS4_MSS_TYPE_SENSOR_TEMP && ccam == 1u
                        && dtot == rlen * XRISP_OS4_MSS_ELEM_SIZE_SENSOR_TEMP) {
                        g_m.mss_temp_cbp_found = 1u;
                        if (ce[0x38u] == 1u) {
                            /* Simulate cis_mss_post_temp(): write slot 0 & clear is_empty. */
                            uint8_t *slot0 = p + (size_t)(rdata - mi);
                            xrisp_put_le64(slot0 + 0u, 32000000ULL);
                            xrisp_put_le32(slot0 + 8u, 35u);
                            xrisp_put_le32(slot0 + 12u, 0u);
                            ce[0x38u] = 0u;
                            g_m.mss_temp_post_ok = 1u;
                        }
                    } else if (ctype == XRISP_OS4_MSS_TYPE_AF_DAC && ccam == 1u
                               && dtot == rlen * XRISP_OS4_MSS_ELEM_SIZE_AF_DAC) {
                        g_m.mss_af_cbp_found = 1u;
                    } else if (ctype == XRISP_OS4_MSS_TYPE_INT_OIS && ccam == 1u
                               && dtot == rlen * XRISP_OS4_MSS_ELEM_SIZE_INT_OIS) {
                        g_m.mss_ois_cam_cbp_found = 1u;
                    } else if (ctype == XRISP_OS4_MSS_TYPE_INT_OIS
                               && ccam == XRISP_OS4_MSS_INT_OIS_FW_CAM_ID
                               && dtot == rlen * XRISP_OS4_MSS_ELEM_SIZE_INT_OIS) {
                        g_m.mss_ois_fw4_cbp_found = 1u;
                    }
                }
            }
            kb->has_dirty_r82_line = true;
        }
        im.opcode = XRISP_RSP_OPEN;
        xrisp_put_le32(im.payload, g_m.inj_open_status);
        g_m.open_msg_id_seen = am.msg_id;
        mock_push_isp_msg(&im);
        if (g_m.inj_open_dup_at == 1u) {
            xrisp_put_le32(im.payload, g_m.inj_open_dup_status);
            mock_push_isp_msg(&im);
        }
        return 0;
    }
    case XRISP_OP_INIT: {
        uint32_t s;
        if (g_m.inj_open_dup_at == 2u || g_m.inj_open_dup_at == 7u || g_m.inj_open_dup_at == 8u) {
            xrisp_ppm_isp_msg_t dm;
            memset(&dm, 0, sizeof(dm));
            dm.msg_id = (g_m.inj_open_dup_at == 8u)
                            ? (g_m.open_msg_id_seen + 100ULL)
                            : g_m.open_msg_id_seen;
            dm.opcode = XRISP_RSP_OPEN;
            dm.payload_len = XRISP_PPM_ISP_PAYLOAD_MAX;
            xrisp_put_le32(dm.payload, g_m.inj_open_dup_status);
            mock_push_isp_msg(&dm);
            if (g_m.inj_open_dup_at == 7u)
                mock_push_isp_msg(&dm); /* 3rd 0x101 must fail -EPROTO */
        }
        for (s = 0u; s < XRISP_ISP_CAMERA_NUM; ++s) {
            const uint8_t *ent = am.payload + 1u + (size_t)s * XRISP_OS4_INIT_SLOT_SIZE;
            if (ent[1] || ent[2]) {
                g_m.init_cam_en = ent[1];
                g_m.init_iqm_en = ent[2];
                g_m.init_ee_read_size = xrisp_get_le32(ent + 59u);
                g_m.init_sm_iova = xrisp_get_le64(ent + 63u);
                g_m.init_ois_iova = xrisp_get_le64(ent + 75u);
                g_m.init_ois_size = xrisp_get_le32(ent + 83u);
                g_m.init_def_iova = xrisp_get_le64(ent + 87u);
                g_m.init_def_size = xrisp_get_le32(ent + 95u);
                g_m.init_sns_iova = xrisp_get_le64(ent + 99u);
                g_m.init_sns_size = xrisp_get_le32(ent + 107u);
            }
        }
        /* Inspect R82-visible default.bin / sensor.bin DMA buffers for relocated ISP_PedCorr / untouched ISP_Lsc. */
        if (g_m.init_def_iova != 0u && g_m.init_def_size >= 76u) {
            s9_kbuf_t *dk = mock_find_iova(g_m.init_def_iova, g_m.init_def_size);
            if (dk) {
                const uint8_t *db = dk->backing + (size_t)(g_m.init_def_iova - dk->iova);
                uint32_t cnt = xrisp_get_le32(db);
                uint32_t ti;
                for (ti = 0u; ti < cnt && 4u + ((size_t)ti + 1u) * 72u <= g_m.init_def_size; ++ti) {
                    const uint8_t *te = db + 4u + (size_t)ti * 72u;
                    uint32_t doff = xrisp_get_le32(te);
                    uint32_t dsz = xrisp_get_le32(te + 68u);
                    if (strncmp((const char *)(te + 4u), "ISP_PedCorr", 64u) == 0
                        && (size_t)doff + (size_t)dsz <= g_m.init_def_size && dsz >= 0x40u) {
                        const uint8_t *pe = db + doff;
                        uint64_t eiova = g_m.init_def_iova + (uint64_t)doff;
                        g_m.init_def_pedcorr_entry_iova = eiova;
                        g_m.init_def_pedcorr_tt_ptr = xrisp_get_le64(pe + 0x08u);
                        g_m.init_def_pedcorr_root_ptr = xrisp_get_le64(pe + 0x38u);
                        if (g_m.init_def_pedcorr_root_ptr >= eiova
                            && g_m.init_def_pedcorr_root_ptr - eiova + 24u <= dsz) {
                            const uint8_t *n1 = pe + (size_t)(g_m.init_def_pedcorr_root_ptr - eiova);
                            g_m.init_def_pedcorr_l2_ptr = xrisp_get_le64(n1 + 16u);
                            if (g_m.init_def_pedcorr_l2_ptr >= eiova
                                && g_m.init_def_pedcorr_l2_ptr - eiova + 24u <= dsz) {
                                const uint8_t *n2 = pe + (size_t)(g_m.init_def_pedcorr_l2_ptr - eiova);
                                g_m.init_def_pedcorr_leaf_ptr = xrisp_get_le64(n2 + 16u);
                            }
                        }
                    } else if (strncmp((const char *)(te + 4u), "ISP_Lsc", 64u) == 0
                               && (size_t)doff + 16u <= g_m.init_def_size) {
                        g_m.init_def_lsc_u64 = xrisp_get_le64(db + doff + 8u);
                    }
                }
            }
        }
        if (g_m.init_sns_iova != 0u && g_m.init_sns_size >= 92u) {
            s9_kbuf_t *sk = mock_find_iova(g_m.init_sns_iova, g_m.init_sns_size);
            if (sk) {
                const uint8_t *sb = sk->backing + (size_t)(g_m.init_sns_iova - sk->iova);
                uint32_t cnt = xrisp_get_le32(sb);
                size_t moff = 4u + (size_t)cnt * 72u;
                uint32_t ti;
                for (ti = 0u; ti < cnt && 4u + ((size_t)ti + 1u) * 72u <= g_m.init_sns_size; ++ti) {
                    const uint8_t *te = sb + 4u + (size_t)ti * 72u;
                    if (strncmp((const char *)te, "ISP_PedCorr", 64u) == 0) {
                        uint32_t sidx = xrisp_get_le32(te + 64u);
                        if (moff + ((size_t)sidx + 1u) * 16u <= g_m.init_sns_size) {
                            const uint8_t *me = sb + moff + (size_t)sidx * 16u;
                            uint32_t doff = xrisp_get_le32(me);
                            uint32_t dsz = xrisp_get_le32(me + 12u);
                            if ((size_t)doff + (size_t)dsz <= g_m.init_sns_size && dsz >= 0x40u) {
                                const uint8_t *pe = sb + doff;
                                g_m.init_sns_pedcorr_entry_iova = g_m.init_sns_iova + (uint64_t)doff;
                                g_m.init_sns_pedcorr_tt_ptr = xrisp_get_le64(pe + 0x08u);
                                g_m.init_sns_pedcorr_root_ptr = xrisp_get_le64(pe + 0x38u);
                            }
                        }
                    }
                }
            }
        }
        im.opcode = XRISP_RSP_INIT;
        xrisp_put_le32(im.payload, g_m.inj_init_status);
        mock_push_isp_msg(&im);
        return 0;
    }
    case XRISP_OP_CREATE_PIPE: {
        uint64_t li = xrisp_get_le64(am.payload + 66u);
        uint64_t pbi = xrisp_get_le64(am.payload + 75u);
        uint64_t pi = xrisp_get_le64(am.payload + 84u);
        uint64_t psi = xrisp_get_le64(am.payload + 104u);
        uint64_t rsp_inter_iova = 0ULL;
        s9_kbuf_t *lk;
        s9_kbuf_t *pbk;
        s9_kbuf_t *pk;
        s9_kbuf_t *psk;
        if (am.payload_len >= XRISP_OS4_CREATE_PIPE_PARAM_SIZE)
            memcpy(g_m.cp_raw_payload, am.payload, XRISP_OS4_CREATE_PIPE_PARAM_SIZE);
        memcpy(g_m.cp_pipe_name, am.payload + 1u, XRISP_OS4_PIPE_NAME_MAX);
        g_m.cp_pipe_name[XRISP_OS4_PIPE_NAME_MAX - 1u] = '\0';
        g_m.cp_link_cnt = am.payload[65];
        g_m.cp_port_b_cnt = am.payload[74];
        g_m.cp_port_b_iova = pbi;
        g_m.cp_cmd_dma_cnt = xrisp_get_le32(am.payload + 92u);
        g_m.cp_cmd_dma_iova = xrisp_get_le64(am.payload + 96u);
        memcpy(g_m.cp_tuning_key, am.payload + 112u, 7u);
        memcpy(g_m.cp_meta_sect, am.payload + 119u, 8u);
        lk = mock_find_iova(li, (size_t)g_m.cp_link_cnt * 6u);
        if (lk && g_m.cp_link_cnt <= 2u)
            memcpy(g_m.cp_link_bytes, lk->backing + (size_t)(li - lk->iova),
                   (size_t)g_m.cp_link_cnt * 6u);
        pk = mock_find_iova(pi, XRISP_OS4_PORT_DESC_SIZE);
        if (pk) {
            const uint8_t *p = pk->backing + (size_t)(pi - pk->iova);
            g_m.cp_port_fmt = xrisp_get_le32(p + 0x00u);
            g_m.cp_port_node = p[0x58u];
            g_m.cp_port_id = xrisp_get_le16(p + 0x59u);
        }
        psk = mock_find_iova(psi, XRISP_OS4_PIPE_SETTING_SIZE);
        if (psk) {
            const uint8_t *psp = psk->backing + (size_t)(psi - psk->iova);
            g_m.cp_ps_sensor_mode = xrisp_get_le32(psp + 0x0cu);
            g_m.cp_realtime_en = psp[0x10u];
        }
        if (g_m.cfg_inter_buf_cnt > 0u) {
            uint8_t nfill = (g_m.cfg_inter_buf_cnt <= XRISP_OS4_INTER_BUF_MAX)
                                ? g_m.cfg_inter_buf_cnt
                                : (uint8_t)XRISP_OS4_INTER_BUF_MAX;
            pbk = (pbi != 0u) ? mock_find_iova(pbi, (size_t)nfill * XRISP_OS4_PORT_DESC_SIZE) : NULL;
            if (pbk && pbk->region >= 2u) {
                uint8_t idx;
                uint32_t dsz = g_m.cfg_inter_desc_zero_size
                                   ? 0u
                                   : (g_m.cfg_inter_buf_size ? g_m.cfg_inter_buf_size : 0xd01b0u);
                for (idx = 0u; idx < nfill; ++idx) {
                    uint8_t *dp = pbk->backing + (size_t)(pbi - pbk->iova)
                                + (size_t)idx * XRISP_OS4_PORT_DESC_SIZE;
                    uint8_t nid = (g_m.cfg_inter_mixed_dma && (idx & 1u) != 0u)
                                      ? XRISP_HAL_NODE_PE
                                      : XRISP_HAL_NODE_FE;
                    uint16_t pid = (g_m.cfg_inter_mixed_dma && (idx & 1u) != 0u)
                                       ? 200u
                                       : ((idx == 2u) ? XRISP_HAL_PORT_FE_AE_STAT1
                                                      : XRISP_HAL_PORT_FE_AE_STAT0);
                    memset(dp, 0, XRISP_OS4_PORT_DESC_SIZE);
                    xrisp_put_le32(dp + 0x00u, (nid == XRISP_HAL_NODE_FE) ? 100u : 3u);
                    xrisp_put_le32(dp + 0x04u, 2560u);
                    xrisp_put_le32(dp + 0x08u, 1920u);
                    xrisp_put_le32(dp + 0x0cu, 3200u);
                    xrisp_put_le32(dp + 0x10u, 1920u);
                    xrisp_put_le32(dp + 0x54u, dsz);
                    dp[0x58u] = nid;
                    xrisp_put_le16(dp + 0x59u, pid);
                }
                pbk->has_dirty_r82_line = true;
            }
            rsp_inter_iova = g_m.inj_inter_desc_iova_override ? g_m.inj_inter_desc_iova_override : pbi;
        }

        if (g_m.inj_open_dup_at == 3u) {
            xrisp_ppm_isp_msg_t dm;
            memset(&dm, 0, sizeof(dm));
            dm.msg_id = g_m.open_msg_id_seen;
            dm.opcode = XRISP_RSP_OPEN;
            dm.payload_len = XRISP_PPM_ISP_PAYLOAD_MAX;
            xrisp_put_le32(dm.payload, g_m.inj_open_dup_status);
            mock_push_isp_msg(&dm);
        }
        im.opcode = XRISP_RSP_CREATE_PIPE;
        xrisp_put_le32(im.payload + 0u, (uint32_t)g_m.inj_create_pipe_status);
        xrisp_put_le32(im.payload + 4u, g_m.cfg_pipe_id);
        im.payload[8] = g_m.cfg_inter_buf_cnt;
        xrisp_put_le64(im.payload + 9u, rsp_inter_iova);
        xrisp_put_le32(im.payload + 17u, g_m.cfg_resv_buf_size);
        mock_push_isp_msg(&im);
        return 0;
    }
    case XRISP_OP_STREAM_ON:
        g_m.son_pipe_id = xrisp_get_le32(am.payload + 0u);
        g_m.son_inter_cnt = am.payload[4];
        g_m.son_inter_iova = xrisp_get_le64(am.payload + 5u);
        g_m.son_inter_arr_region = UINT32_MAX;
        g_m.son_resv_iova = xrisp_get_le64(am.payload + 13u);
        g_m.son_resv_size = xrisp_get_le32(am.payload + 21u);
        g_m.son_settings_iova = xrisp_get_le64(am.payload + 25u);
        g_m.son_resv_region = UINT32_MAX;
        g_m.son_resv_flags = 0u;
        if (g_m.son_inter_cnt > 0u && g_m.son_inter_cnt <= XRISP_OS4_INTER_BUF_MAX) {
            s9_kbuf_t *iak = mock_find_iova(g_m.son_inter_iova,
                                            (size_t)g_m.son_inter_cnt * XRISP_OS4_CAM_BUFFER_SIZE);
            if (iak) {
                uint8_t idx;
                g_m.son_inter_arr_region = iak->region;
                for (idx = 0u; idx < g_m.son_inter_cnt; ++idx) {
                    const uint8_t *cb = iak->backing + (size_t)(g_m.son_inter_iova - iak->iova)
                                      + (size_t)idx * XRISP_OS4_CAM_BUFFER_SIZE;
                    uint64_t biova = xrisp_get_le64(cb + 0x00u);
                    uint32_t bsz = xrisp_get_le32(cb + 0x5cu);
                    s9_kbuf_t *bk = mock_find_iova(biova, bsz);
                    g_m.son_inter_buf_iovas[idx] = biova;
                    g_m.son_inter_buf_sizes[idx] = bsz;
                    g_m.son_inter_buf_nodes[idx] = cb[0x60u];
                    g_m.son_inter_buf_ports[idx] = xrisp_get_le16(cb + 0x61u);
                    g_m.son_inter_buf_regions[idx] = bk ? bk->region : UINT32_MAX;
                }
            }
        }
        if (g_m.son_resv_size > 0u) {
            s9_kbuf_t *rk = mock_find_iova(g_m.son_resv_iova, g_m.son_resv_size);
            if (rk) {
                g_m.son_resv_region = rk->region;
                g_m.son_resv_flags = rk->flags;
            }
        }
        im.opcode = XRISP_RSP_STREAM_ON;
        xrisp_put_le32(im.payload, g_m.inj_stream_on_status);
        mock_push_isp_msg(&im);
        return 0;
    case XRISP_OP_REQUEST: {
        uint64_t rid = xrisp_get_le64(am.payload + 4u);
        uint64_t hm = xrisp_get_le64(am.payload + 16u);
        uint64_t fm = xrisp_get_le64(am.payload + 24u);
        uint64_t eb = xrisp_get_le64(am.payload + 42u);
        s9_kbuf_t *hk = mock_find_iova(hm, XRISP_OS4_META_ROOT_SIZE);
        s9_kbuf_t *ek = mock_find_iova(eb, XRISP_OS4_CAM_BUFFER_SIZE);
        g_m.req_msg_id_seen = am.msg_id;
        g_m.req_pipe_id = xrisp_get_le32(am.payload + 0u);
        g_m.req_id_seen = rid;
        g_m.req_mode_seen = (int32_t)xrisp_get_le32(am.payload + 12u);

        if (hk) {
            const uint8_t *r = hk->backing + (size_t)(hm - hk->iova);
            uint64_t s4 = xrisp_get_le64(r + XRISP_OS4_META_SLOT4_ENTRY0_IOVA_OFF);
            s9_kbuf_t *s4k = mock_find_iova(s4, XRISP_OS4_META_SLOT4_SIZE);
            uint64_t s5 = xrisp_get_le64(r + XRISP_OS4_META_SLOT5_ENTRY0_IOVA_OFF);
            s9_kbuf_t *s5k = mock_find_iova(s5, XRISP_OS4_META_SLOT5_SIZE);
            g_m.meta_slot5_iova_at_20c = s5;
            g_m.meta_slot5_val_at_214 = xrisp_get_le64(r + 0x214u);
            if (s4k) {
                const uint8_t *t20 = s4k->backing + (size_t)(s4 - s4k->iova) + XRISP_OS4_META_TAG20_SLOT4_OFF;
                g_m.meta_t20_req_id = xrisp_get_le64(t20 + XRISP_OS4_META_TAG20_REQ_ID_OFF);
                g_m.meta_t20_ae_mode = t20[XRISP_OS4_META_TAG20_AE_MODE_OFF];
                g_m.meta_t20_ctrl_mode = t20[XRISP_OS4_META_TAG20_CTRL_MODE_OFF];
                g_m.meta_t20_antiband = t20[XRISP_OS4_META_TAG20_ANTIBAND_OFF];
                g_m.meta_t20_zoom_bits = xrisp_get_le32(t20 + XRISP_OS4_META_TAG20_ZOOM_OFF);
                g_m.meta_t20_act_w = xrisp_get_le32(t20 + XRISP_OS4_META_TAG20_ACT_W_OFF);
                g_m.meta_t20_act_h = xrisp_get_le32(t20 + XRISP_OS4_META_TAG20_ACT_H_OFF);
                g_m.meta_t20_fps_min = (int32_t)xrisp_get_le32(t20 + XRISP_OS4_META_TAG20_FPS_MIN_OFF);
                g_m.meta_t20_fps_max = (int32_t)xrisp_get_le32(t20 + XRISP_OS4_META_TAG20_FPS_MAX_OFF);
                g_m.meta_t20_crop_w = xrisp_get_le32(t20 + XRISP_OS4_META_TAG20_CROP_OFF + 8u);
                g_m.meta_t20_crop_h = xrisp_get_le32(t20 + XRISP_OS4_META_TAG20_CROP_OFF + 12u);
            }
            if (s5k) {
                const uint8_t *s5p = s5k->backing + (size_t)(s5 - s5k->iova);
                const uint8_t *t33 = s5p + XRISP_OS4_META_TAG33_SLOT5_OFF;
                const uint8_t *t36 = s5p + XRISP_OS4_META_TAG36_SLOT5_OFF;
                const uint8_t *t38 = s5p + XRISP_OS4_META_TAG38_SLOT5_OFF;
                const uint8_t *t40 = s5p + XRISP_OS4_META_TAG40_SLOT5_OFF;
                g_m.meta_t33_cur_id = (int32_t)xrisp_get_le32(t33 + 9u);
                g_m.meta_t33_master_id = (int32_t)xrisp_get_le32(t33 + 13u);
                g_m.meta_t33_slave_id = (int32_t)xrisp_get_le32(t33 + 17u);
                g_m.meta_t33_cur_mode = (int32_t)xrisp_get_le32(t33 + 21u);
                g_m.meta_t33_master_mode = (int32_t)xrisp_get_le32(t33 + 25u);
                g_m.meta_t33_slave_mode = (int32_t)xrisp_get_le32(t33 + 29u);
                g_m.meta_t36_w = xrisp_get_le32(t36 + 8u);
                g_m.meta_t36_h = xrisp_get_le32(t36 + 12u);
                g_m.meta_t38_intent = t38[0];
                g_m.meta_t40_mode = t40[0];
            }
            hk->has_dirty_r82_line = true;
        }
        if (ek) {
            const uint8_t *cb = ek->backing + (size_t)(eb - ek->iova);
            s9_kbuf_t *rk;
            g_m.cambuf_raw_iova = xrisp_get_le64(cb + 0x00u);
            g_m.cambuf_fmt = xrisp_get_le32(cb + 0x08u);
            g_m.cambuf_w = xrisp_get_le32(cb + 0x0cu);
            g_m.cambuf_h = xrisp_get_le32(cb + 0x10u);
            g_m.cambuf_stride = xrisp_get_le32(cb + 0x14u);
            g_m.cambuf_slice_h = xrisp_get_le32(cb + 0x18u);
            g_m.cambuf_size = xrisp_get_le32(cb + 0x5cu);
            g_m.cambuf_node = cb[0x60u];
            g_m.cambuf_port = xrisp_get_le16(cb + 0x61u);
            rk = mock_find_iova(g_m.cambuf_raw_iova, g_m.cambuf_size);
            {
                /*
                 * Exact firmware datadma_param_parse (@ 0x800b9864) HW WDMA stride model:
                 *   hbeat   from width:        writes [0 .. hbeat*16) bytes per row
                 *   hstride from plane_stride: advances each row by hstride*16 bytes
                 * Row-tail padding [hbeat*16 .. hstride*16) is NOT written (keeps 0x5a sentinel!).
                 * Any write span past rk->size trips media2_smmu event 0x10!
                 */
                uint64_t hw_row = 0u;
                uint64_t hw_act_row = 0u;
                uint64_t hw_hstride = 0u;
                uint64_t hw_hbeat_bytes = 0u;
                uint64_t hw_total = 0u;
                if (g_m.cambuf_fmt == XRISP_HAL_FMT_RAW10_PACKED) {
                    hw_row = (uint64_t)(g_m.cambuf_stride & ~3u) + (uint64_t)(g_m.cambuf_stride >> 2u);
                    hw_act_row = (uint64_t)(g_m.cambuf_w & ~3u) + (uint64_t)(g_m.cambuf_w >> 2u);
                } else if (g_m.cambuf_fmt == XRISP_HAL_FMT_RAW10_UNPACKED) {
                    hw_row = (uint64_t)g_m.cambuf_stride << 1u;
                    hw_act_row = (uint64_t)g_m.cambuf_w << 1u;
                }
                hw_hstride = ((hw_row + 15ULL) >> 4u) << 4u;
                hw_hbeat_bytes = ((hw_act_row + 15ULL) >> 4u) << 4u;
                hw_total = hw_hstride * (uint64_t)g_m.cambuf_slice_h;
                g_m.hw_wdma_hstride_bytes = (uint32_t)hw_hstride;
                g_m.hw_wdma_write_bytes = hw_total;
                if (!rk || hw_total == 0u || hw_total > (uint64_t)rk->size
                    || hw_hbeat_bytes > hw_hstride) {
                    g_m.smmu_event_0x10++;
                } else {
                    size_t k;
                    bool all_5a = true;
                    g_m.cambuf_raw_region = rk->region;
                    g_m.cambuf_raw_flags = rk->flags;
                    for (k = 0u; k < g_m.cambuf_size; ++k) {
                        if (rk->backing[k] != XRISP_STEP9_RAW_SENTINEL_BYTE) {
                            all_5a = false;
                            break;
                        }
                    }
                    g_m.raw_sentinel_ok_before_dma = all_5a ? 1u : 0u;
                    if (g_m.cfg_fill_raw_dma && g_m.inj_req_mode == 0u && g_m.inj_req_done_status == 0u) {
                        uint32_t y;
                        if (g_m.cambuf_fmt == XRISP_HAL_FMT_RAW10_UNPACKED) {
                            /* Write only [0 .. hw_hbeat_bytes) per row; keep row-tail padding 0x5a! */
                            for (y = 0u; y < g_m.cambuf_h; ++y) {
                                uint8_t *row = rk->backing + (size_t)y * (size_t)hw_hstride;
                                uint32_t x;
                                memset(row, 0, (size_t)hw_hbeat_bytes);
                                for (x = 0u; x < g_m.cambuf_w; ++x) {
                                    uint16_t raw10 = (uint16_t)(64u + ((x * 7u + y * 13u) & 0x37fu));
                                    uint16_t val;
                                    if (g_m.cfg_fill_plain16_mode == 1u) {
                                        val = (uint16_t)(raw10 << 6u);
                                    } else if (g_m.cfg_fill_plain16_mode == 2u) {
                                        val = (uint16_t)((raw10 << 6u) | ((x + y + 1u) & 0x3fu));
                                    } else if (g_m.cfg_fill_plain16_mode == 3u) {
                                        uint16_t dark = (uint16_t)((x + y) & 0x0fu);
                                        val = (uint16_t)(dark << 6u);
                                    } else {
                                        val = raw10;
                                    }
                                    xrisp_put_le16(row + (size_t)x * 2u, val);
                                }
                            }
                        } else {
                            /* Write only active [0 .. hw_hbeat_bytes) per row; preserve [hbeat..hstride) 0x5a! */
                            for (y = 0u; y < g_m.cambuf_h; ++y) {
                                uint8_t *row = rk->backing + (size_t)y * (size_t)hw_hstride;
                                size_t bx;
                                for (bx = 0u; bx < (size_t)hw_hbeat_bytes; ++bx) {
                                    uint8_t b = (uint8_t)(((y * 131u + bx * 37u + 17u)) & 0xffu);
                                    if (b == XRISP_STEP9_RAW_SENTINEL_BYTE)
                                        b = 0x5bu;
                                    row[bx] = b;
                                }
                            }
                        }
                    }
                }
            }
        }

        if (g_m.inj_edr_write_fd >= 0) {
            xrisp_abi_edr_event_os4_t eev;
            memset(&eev, 0, sizeof(eev));
            eev.head.type = XRISP_EDR_FW_PANIC;
            eev.head.sub_type = 0u;
            eev.head.timestamp = 123456789ULL;
            (void)snprintf(eev.head.logpath, sizeof(eev.head.logpath), "r82_assert");
            {
                ssize_t wr = write(g_m.inj_edr_write_fd, &eev, sizeof(eev));
                (void)wr;
            }
            return 0;
        }
        if (g_m.inj_req_mode == 5u) /* timeout */
            return 0;
        if (g_m.inj_req_mode == 6u) { /* WDT event */
            mock_push_wdt_evt();
            return 0;
        }
        if (g_m.inj_req_mode == 3u) { /* unexpected merged 0x01 BUFF_DONE */
            im.opcode = XRISP_RSP_REQUEST_BUFF_DONE;
            mock_push_isp_msg(&im);
            return 0;
        }
        if (g_m.inj_open_dup_at == 4u) {
            xrisp_ppm_isp_msg_t dm;
            memset(&dm, 0, sizeof(dm));
            dm.msg_id = g_m.open_msg_id_seen;
            dm.opcode = XRISP_RSP_OPEN;
            dm.payload_len = XRISP_PPM_ISP_PAYLOAD_MAX;
            xrisp_put_le32(dm.payload, g_m.inj_open_dup_status);
            mock_push_isp_msg(&dm);
        }
        if (g_m.cfg_emit_ntf_8007) {
            xrisp_ppm_isp_msg_t nm;
            memset(&nm, 0, sizeof(nm));
            nm.msg_id = XRISP_PPM_NOTIFY_MSG_ID;
            nm.opcode = XRISP_NTF_FAST_MESSAGE;
            nm.payload_len = XRISP_PPM_ISP_PAYLOAD_MAX;
            xrisp_put_le32(nm.payload, XRISP_FAST_NTF_TYPE_8007);
            mock_push_isp_msg(&nm);
        }
        if (g_m.cfg_emit_shutter) {
            xrisp_ppm_shutter_notify_t sn;
            xrisp_ppm_isp_msg_t nm;
            memset(&sn, 0, sizeof(sn));
            sn.notify_type = XRISP_FAST_NTF_SENSOR_SHUTTER;
            sn.cam_id = 1u;
            sn.frame_id = rid;
            sn.timestamp_ns = 999888777ULL;
            if (xrisp_ppm_build_shutter_notify(&sn, &nm) == 0) {
                if (g_m.cfg_shutter_msg_id != 0u)
                    nm.msg_id = g_m.cfg_shutter_msg_id;
                mock_push_isp_msg(&nm);
            }
        }
        {
            uint32_t p;
            for (p = 0u; p < g_m.cfg_partial_meta_cnt; ++p) {
                xrisp_ppm_isp_msg_t pm;
                memset(&pm, 0, sizeof(pm));
                pm.msg_id = am.msg_id;
                pm.opcode = XRISP_RSP_REQUEST_PARTIAL_META_DONE;
                pm.payload_len = XRISP_PPM_ISP_PAYLOAD_MAX;
                xrisp_put_le64(pm.payload + 4u, (g_m.inj_req_mode == 4u) ? (rid + 99u) : rid);
                xrisp_put_le64(pm.payload + 12u, hm);
                xrisp_put_le64(pm.payload + 20u, fm);
                mock_push_isp_msg(&pm);
            }
        }
        im.opcode = XRISP_RSP_REQUEST_DONE;
        xrisp_put_le32(im.payload + 0u, g_m.inj_req_done_status); /* +0 is status */
        xrisp_put_le64(im.payload + 4u, (g_m.inj_req_mode == 1u) ? (rid + 7u) : rid);
        im.payload[22] = g_m.inj_req_done_zero_buf_cnt ? 0u : 1u;
        xrisp_put_le64(im.payload + 23u, eb);
        xrisp_put_le64(im.payload + 35u,
                       g_m.inj_req_meta_id_zero ? 0ULL
                                                : ((g_m.inj_req_mode == 2u) ? (rid + 8u) : rid));
        xrisp_put_le64(im.payload + 43u, hm);
        xrisp_put_le64(im.payload + 51u, fm);
        xrisp_put_le32(im.payload + 59u,
                       g_m.inj_req_done_bad_pipe_id ? (g_m.cfg_pipe_id + 1u) : g_m.cfg_pipe_id);
        mock_push_isp_msg(&im);
        return 0;
    }
    case XRISP_OP_FLUSH:
        if (g_m.inj_flush_eintr) {
            if (g_m.inj_abort_ptr)
                *g_m.inj_abort_ptr = SIGINT;
            return -EINTR;
        }
        if (g_m.inj_flush_emit_inflight && g_m.req_msg_id_seen != 0u) {
            xrisp_ppm_isp_msg_t stale;
            memset(&stale, 0, sizeof(stale));
            stale.msg_id = g_m.req_msg_id_seen;
            stale.opcode = XRISP_RSP_REQUEST_PARTIAL_META_DONE;
            stale.payload_len = XRISP_PPM_ISP_PAYLOAD_MAX;
            xrisp_put_le64(stale.payload + 4u, g_m.req_id_seen);
            mock_push_isp_msg(&stale);
            memset(&stale, 0, sizeof(stale));
            stale.msg_id = g_m.req_msg_id_seen;
            stale.opcode = XRISP_RSP_REQUEST_DONE;
            stale.payload_len = XRISP_PPM_ISP_PAYLOAD_MAX;
            xrisp_put_le32(stale.payload + 0u, 0u);  /* ppl_flush_done_proc: +0 status = 0 */
            xrisp_put_le64(stale.payload + 4u, g_m.req_id_seen);
            xrisp_put_le32(stale.payload + 59u, 0u); /* ppl_flush_done_proc leaves +59 == 0 */
            mock_push_isp_msg(&stale);
        }
        if (g_m.inj_open_dup_at == 5u) {
            xrisp_ppm_isp_msg_t dm;
            memset(&dm, 0, sizeof(dm));
            dm.msg_id = g_m.open_msg_id_seen;
            dm.opcode = XRISP_RSP_OPEN;
            dm.payload_len = XRISP_PPM_ISP_PAYLOAD_MAX;
            xrisp_put_le32(dm.payload, g_m.inj_open_dup_status);
            mock_push_isp_msg(&dm);
        }
        im.opcode = XRISP_RSP_FLUSH;
        xrisp_put_le32(im.payload, 0u);
        mock_push_isp_msg(&im);
        return 0;
    case XRISP_OP_STREAM_OFF:
        im.opcode = XRISP_RSP_STREAM_OFF;
        xrisp_put_le32(im.payload, 0u);
        mock_push_isp_msg(&im);
        return 0;
    case XRISP_OP_DESTROY_PIPE:
        im.opcode = XRISP_RSP_DESTROY_PIPE;
        xrisp_put_le32(im.payload, 0u);
        mock_push_isp_msg(&im);
        return 0;
    case XRISP_OP_CLOSE:
        if (g_m.inj_open_dup_at == 6u) {
            xrisp_ppm_isp_msg_t dm;
            memset(&dm, 0, sizeof(dm));
            dm.msg_id = g_m.open_msg_id_seen;
            dm.opcode = XRISP_RSP_OPEN;
            dm.payload_len = XRISP_PPM_ISP_PAYLOAD_MAX;
            xrisp_put_le32(dm.payload, g_m.inj_open_dup_status);
            mock_push_isp_msg(&dm);
        }
        im.opcode = XRISP_RSP_CLOSE;
        xrisp_put_le32(im.payload, 0u);
        mock_push_isp_msg(&im);
        return 0;
    default:
        return -EPROTO;
    }
}

static int mock_open_dummy_fd(void)
{
    return __real_openat(AT_FDCWD, "/dev/null", O_RDWR | O_CLOEXEC);
}

int __wrap_openat(int dirfd, const char *pathname, int flags, ...)
{
    mode_t mode = 0;
    if ((flags & O_CREAT) != 0) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    pthread_mutex_lock(&g_mlock);
    if (g_m.enabled && pathname && strcmp(pathname, S9_MOCK_DEV_BASE) == 0) {
        int fd;
        if (g_m.dev_fd >= 0) {
            pthread_mutex_unlock(&g_mlock);
            errno = EBUSY;
            return -1;
        }
        fd = mock_open_dummy_fd();
        if (fd >= 0)
            g_m.dev_fd = fd;
        pthread_mutex_unlock(&g_mlock);
        return fd;
    }
    pthread_mutex_unlock(&g_mlock);
    if ((flags & O_CREAT) != 0)
        return __real_openat(dirfd, pathname, flags, mode);
    return __real_openat(dirfd, pathname, flags);
}

int __wrap___openat_2(int dirfd, const char *pathname, int flags)
{
    return __wrap_openat(dirfd, pathname, flags);
}

int __wrap_fstat(int fd, struct stat *st)
{
    pthread_mutex_lock(&g_mlock);
    if (g_m.enabled && fd >= 0 && fd == g_m.dev_fd) {
        memset(st, 0, sizeof(*st));
        st->st_mode = S_IFCHR | 0660u;
        pthread_mutex_unlock(&g_mlock);
        return 0;
    }
    pthread_mutex_unlock(&g_mlock);
    return __real_fstat(fd, st);
}

void *__wrap_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)
{
    pthread_mutex_lock(&g_mlock);
    if (g_m.enabled) {
        s9_kbuf_t *kb = mock_find_fd(fd);
        if (kb) {
            if (len > kb->size || !kb->backing) {
                pthread_mutex_unlock(&g_mlock);
                errno = EINVAL;
                return MAP_FAILED;
            }
            kb->user_mapped = true;
            void *ret = kb->backing;
            pthread_mutex_unlock(&g_mlock);
            return ret;
        }
    }
    pthread_mutex_unlock(&g_mlock);
    return __real_mmap(addr, len, prot, flags, fd, off);
}

int __wrap_munmap(void *addr, size_t len)
{
    pthread_mutex_lock(&g_mlock);
    if (g_m.enabled && addr) {
        uint32_t i;
        for (i = 0u; i < g_m.buf_count; ++i) {
            if (g_m.bufs[i].backing == addr && g_m.bufs[i].user_mapped) {
                g_m.bufs[i].user_mapped = false;
                pthread_mutex_unlock(&g_mlock);
                return 0;
            }
        }
    }
    pthread_mutex_unlock(&g_mlock);
    return __real_munmap(addr, len);
}

int __wrap_close(int fd)
{
    pthread_mutex_lock(&g_mlock);
    if (g_m.enabled && fd >= 0) {
        if (fd == g_m.dev_fd) {
            mock_log_ev(S9_EV_CLOSE_DEV, (uint32_t)fd, 0u);
            mock_kernel_cdm_res_close();
            g_m.dev_fd = -1;
            pthread_mutex_unlock(&g_mlock);
            return __real_close(fd);
        }
        s9_kbuf_t *kb = mock_find_fd(fd);
        if (kb) {
            kb->fd_open = false;
            kb->fd = -1;
            pthread_mutex_unlock(&g_mlock);
            return __real_close(fd);
        }
    }
    pthread_mutex_unlock(&g_mlock);
    return __real_close(fd);
}

int __wrap_poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
    pthread_mutex_lock(&g_mlock);
    if (g_m.enabled && fds && nfds >= 1u && g_m.dev_fd >= 0 && fds[0].fd == g_m.dev_fd) {
        if (g_m.inj_reent_on_req_poll && !g_m.reent_fired && g_m.req_id_seen != 0u
            && g_m.inj_reent_sess != NULL) {
            xrisp_cdi_session_t *rs = g_m.inj_reent_sess;
            g_m.reent_fired = true;
            pthread_mutex_unlock(&g_mlock);
            xrisp_cdi_v4l2_emergency_teardown(rs);
            return 0;
        }
        if (g_m.inj_abort_on_req_poll && g_m.req_id_seen != 0u && g_m.inj_abort_ptr != NULL) {
            *g_m.inj_abort_ptr = SIGINT;
            pthread_mutex_unlock(&g_mlock);
            errno = EINTR;
            return -1;
        }
        if (g_m.evt_head < g_m.evt_tail) {
            fds[0].revents = POLLPRI;
            if (nfds > 1u) fds[1].revents = 0;
            pthread_mutex_unlock(&g_mlock);
            return 1;
        }
        if (nfds >= 2u && fds[1].fd >= 0) {
            struct pollfd ep = fds[1];
            pthread_mutex_unlock(&g_mlock);
            int pr = __real_poll(&ep, 1u, (timeout > 10) ? 10 : timeout);
            fds[0].revents = 0;
            fds[1].revents = ep.revents;
            return pr;
        }
        pthread_mutex_unlock(&g_mlock);
        if (timeout > 0)
            usleep((useconds_t)((timeout > 15 ? 15 : timeout) * 1000));
        return 0;
    }
    pthread_mutex_unlock(&g_mlock);
    return __real_poll(fds, nfds, timeout);
}

int __wrap___poll_chk(struct pollfd *fds, nfds_t nfds, int timeout, size_t fdslen)
{
    (void)fdslen;
    return __wrap_poll(fds, nfds, timeout);
}

int __wrap_ioctl(int fd, unsigned long req, ...)
{
    void *arg = NULL;
    va_list ap;
    va_start(ap, req);
    arg = va_arg(ap, void *);
    va_end(ap);

    pthread_mutex_lock(&g_mlock);
    if (!g_m.enabled || fd < 0 || fd != g_m.dev_fd) {
        pthread_mutex_unlock(&g_mlock);
        return __real_ioctl(fd, req, arg);
    }

    if (req == VIDIOC_SUBSCRIBE_EVENT) {
        pthread_mutex_unlock(&g_mlock);
        return 0;
    }
    if (req == VIDIOC_UNSUBSCRIBE_EVENT) {
        mock_log_ev(S9_EV_UNSUB, 0u, 0u);
        pthread_mutex_unlock(&g_mlock);
        return 0;
    }
    if (req == VIDIOC_DQEVENT) {
        struct v4l2_event *ev = (struct v4l2_event *)arg;
        if (g_m.evt_head >= g_m.evt_tail) {
            pthread_mutex_unlock(&g_mlock);
            errno = EAGAIN;
            return -1;
        }
        memset(ev, 0, sizeof(*ev));
        ev->type = g_m.evt_q_type[g_m.evt_head];
        ev->id = g_m.evt_q_id[g_m.evt_head];
        ev->u.data[0] = (uint8_t)g_m.evt_q_slot[g_m.evt_head];
        g_m.evt_head++;
        if (g_m.evt_head == g_m.evt_tail) {
            g_m.evt_head = 0u;
            g_m.evt_tail = 0u;
        }
        pthread_mutex_unlock(&g_mlock);
        return 0;
    }
    if (req == (unsigned long)XRISP_IOC_INIT) {
        pthread_mutex_unlock(&g_mlock);
        return 0;
    }
    if (req == (unsigned long)XRISP_IOC_CBM_BUF) {
        xrisp_abi_control_arg_t *ca = (xrisp_abi_control_arg_t *)arg;
        void *uarg = (void *)(uintptr_t)ca->handle;
        switch (ca->op_code) {
        case XRISP_CBM_OP_ALLOC_IOVA_REGION: {
            xrisp_abi_buf_region_t *rg = (xrisp_abi_buf_region_t *)uarg;
            if (rg->region_type == XRISP_REGION_TYPE_128MB) {
                uint32_t rid;
                s9_kreg_t *kr;
                if (g_m.inj_alloc_reg128_errno != 0) {
                    int e = g_m.inj_alloc_reg128_errno;
                    pthread_mutex_unlock(&g_mlock);
                    errno = e;
                    return -1;
                }
                if (g_m.reg_count >= S9_MOCK_MAX_REGS
                    || g_m.next_reg128_id >= XRISP_CBM_SHM_REGION_NUM) {
                    pthread_mutex_unlock(&g_mlock);
                    errno = ENOSPC;
                    return -1;
                }
                rid = g_m.next_reg128_id++;
                kr = &g_m.regs[g_m.reg_count++];
                kr->allocated = true;
                kr->smmu_mapped = true;
                kr->region_id = rid;
                kr->region_type = XRISP_REGION_TYPE_128MB;
                kr->capacity = (uint64_t)XRISP_CBM_REGION_128MB_SIZE;
                kr->base_iova = 0x68400000ULL
                                + (uint64_t)(rid - 16u) * (uint64_t)XRISP_CBM_REGION_128MB_SIZE;
                kr->next_iova = kr->base_iova;
                rg->region = rid;
                g_m.reg128_alloc_calls++;
                mock_log_ev(S9_EV_ALLOC_REG, rid, kr->base_iova);
                pthread_mutex_unlock(&g_mlock);
                return 0;
            }
            if (g_m.inj_alloc_region_errno != 0) {
                int e = g_m.inj_alloc_region_errno;
                pthread_mutex_unlock(&g_mlock);
                errno = e;
                return -1;
            }
            if (g_m.inj_alloc_region_override != 0u) {
                rg->region = g_m.inj_alloc_region_override;
                pthread_mutex_unlock(&g_mlock);
                return 0;
            }
            if (g_m.reg_count >= S9_MOCK_MAX_REGS || g_m.next_reg_id >= 16u) {
                pthread_mutex_unlock(&g_mlock);
                errno = ENOSPC;
                return -1;
            }
            uint32_t rid = g_m.next_reg_id++;
            s9_kreg_t *kr = &g_m.regs[g_m.reg_count++];
            kr->allocated = true;
            kr->smmu_mapped = true;
            kr->region_id = rid;
            kr->region_type = XRISP_REGION_TYPE_64MB;
            kr->capacity = (uint64_t)XRISP_CBM_REGION_64MB_SIZE;
            kr->base_iova = (uint64_t)XRISP_CBM_SHM_IOVA_BASE + (uint64_t)(rid - 2u) * 0x04000000ULL;
            kr->next_iova = kr->base_iova;
            rg->region = rid;
            mock_log_ev(S9_EV_ALLOC_REG, rid, kr->base_iova);
            pthread_mutex_unlock(&g_mlock);
            return 0;
        }
        case XRISP_CBM_OP_FREE_IOVA_REGION: {
            xrisp_abi_buf_region_t *rg = (xrisp_abi_buf_region_t *)uarg;
            uint32_t i;
            g_m.free_reg_user_calls++;
            if (g_m.isp_powered || g_m.isp_pd_in_flight || !g_m.isp_pd_done_ok)
                g_m.early_release_violations++;
            for (i = 0u; i < g_m.buf_count; ++i) {
                if (g_m.bufs[i].in_bitmap && g_m.bufs[i].region == rg->region)
                    g_m.free_reg_before_rel_violations++;
            }
            s9_kreg_t *kr = mock_find_reg(rg->region);
            if (!kr) {
                pthread_mutex_unlock(&g_mlock);
                errno = EINVAL;
                return -1;
            }
            kr->allocated = false;
            kr->smmu_mapped = false;
            mock_log_ev(S9_EV_FREE_REG, rg->region, 0u);
            pthread_mutex_unlock(&g_mlock);
            return 0;
        }
        case XRISP_CBM_OP_ALLOC_MAP: {
            xrisp_abi_buf_req_t *br = (xrisp_abi_buf_req_t *)uarg;
            bool is_shm = (br->buf_region == 0u
                           && br->flags == (XRISP_BUF_USER_RW | XRISP_BUF_KERNEL_ACCESS));
            if (br->buf_region == 1u)
                g_m.region1_violations++;
            if (!is_shm) {
                g_m.alloc_map_calls++;
                if (g_m.inj_abort_on_alloc_nth != 0u
                    && g_m.alloc_map_calls == g_m.inj_abort_on_alloc_nth
                    && g_m.inj_abort_ptr != NULL) {
                    *g_m.inj_abort_ptr = SIGINT;
                    pthread_mutex_unlock(&g_mlock);
                    errno = EINTR;
                    return -1;
                }
                if (g_m.inj_alloc_map_fail_nth != 0u
                    && g_m.alloc_map_calls == g_m.inj_alloc_map_fail_nth) {
                    int mode = g_m.inj_alloc_map_mode;
                    if (mode == 0) {
                        pthread_mutex_unlock(&g_mlock);
                        errno = ENOMEM;
                        return -1;
                    } else if (mode == 1) {
                        br->desc.buf_handle = UINT64_MAX;
                        br->desc.fd = -1;
                        br->desc.hwaddr = 0u;
                        pthread_mutex_unlock(&g_mlock);
                        return 0;
                    } else if (mode == 2) {
                        br->desc.buf_handle = g_m.shm_handle;
                        br->desc.fd = mock_open_dummy_fd();
                        br->desc.hwaddr = 0x41234000ULL;
                        pthread_mutex_unlock(&g_mlock);
                        return 0;
                    } else if (mode == 3) {
                        br->desc.buf_handle = g_m.next_handle++;
                        br->desc.fd = g_m.dev_fd;
                        br->desc.hwaddr = 0x41234000ULL;
                        /* Record handle in kernel bitmap so test proves it is retained! */
                        s9_kbuf_t *kb = &g_m.bufs[g_m.buf_count++];
                        kb->in_bitmap = true;
                        kb->handle = br->desc.buf_handle;
                        kb->region = br->buf_region;
                        kb->fd = -1;
                        pthread_mutex_unlock(&g_mlock);
                        return 0;
                    } else if (mode == 4) {
                        br->desc.buf_handle = g_m.next_handle++;
                        br->desc.fd = -1;
                        br->desc.hwaddr = 0x41234000ULL;
                        s9_kbuf_t *kb = &g_m.bufs[g_m.buf_count++];
                        kb->in_bitmap = true;
                        kb->handle = br->desc.buf_handle;
                        kb->region = br->buf_region;
                        kb->fd = -1;
                        pthread_mutex_unlock(&g_mlock);
                        return 0;
                    } else if (mode == 5) {
                        /* Simulate buggy kernel returning 0 without writing br->desc.fd. */
                        br->desc.buf_handle = 0u;
                        br->desc.hwaddr = 0u;
                        pthread_mutex_unlock(&g_mlock);
                        return 0;
                    }
                }
            }
            if (g_m.buf_count >= S9_MOCK_MAX_BUFS) {
                pthread_mutex_unlock(&g_mlock);
                errno = ENOMEM;
                return -1;
            }
            uint64_t iova = 0u;
            size_t sz = (br->size + 4095u) & ~(size_t)4095u;
            if (br->buf_region >= 2u) {
                s9_kreg_t *kr = mock_find_reg(br->buf_region);
                if (!kr || (kr->next_iova - kr->base_iova) + sz > kr->capacity) {
                    pthread_mutex_unlock(&g_mlock);
                    errno = ENOMEM;
                    return -1;
                }
                iova = kr->next_iova;
                kr->next_iova += sz;
            } else if (!is_shm) {
                iova = g_m.next_dma0_iova;
                g_m.next_dma0_iova += sz + 4096ULL;
            }
            uint8_t *back = (uint8_t *)calloc(1u, sz);
            int dfd = mock_open_dummy_fd();
            if (!back || dfd < 0) {
                free(back);
                if (dfd >= 0) __real_close(dfd);
                pthread_mutex_unlock(&g_mlock);
                errno = ENOMEM;
                return -1;
            }
            s9_kbuf_t *kb = &g_m.bufs[g_m.buf_count++];
            kb->in_bitmap = true;
            kb->is_shm = is_shm;
            kb->handle = g_m.next_handle++;
            kb->iova = iova;
            kb->region = br->buf_region;
            kb->flags = br->flags;
            kb->size = sz;
            kb->fd = dfd;
            kb->fd_open = true;
            kb->backing = back;
            br->desc.buf_handle = kb->handle;
            br->desc.fd = dfd;
            br->desc.hwaddr = iova;
            if (is_shm) {
                g_m.shm_handle = kb->handle;
                g_m.shm_backing = back;
                g_m.shm_size = sz;
                mock_log_ev(S9_EV_ALLOC_SHM, (uint32_t)sz, kb->handle);
            } else if (br->buf_region == 0u) {
                mock_log_ev(S9_EV_ALLOC_DMA0, (uint32_t)sz, kb->handle);
            } else {
                mock_log_ev(S9_EV_ALLOC_MPU, br->buf_region, kb->handle);
            }
            pthread_mutex_unlock(&g_mlock);
            return 0;
        }
        case XRISP_CBM_OP_RELEASE: {
            xrisp_abi_buf_release_t *rl = (xrisp_abi_buf_release_t *)uarg;
            uint32_t i;
            bool found = false;
            g_m.cbm_rel_user_calls++;
            if (rl->buf_handle == g_m.shm_handle)
                g_m.shm_rel_user_calls++;
            if (g_m.isp_powered || g_m.isp_pd_in_flight || !g_m.isp_pd_done_ok)
                g_m.early_release_violations++;
            for (i = 0u; i < g_m.buf_count; ++i) {
                if (g_m.bufs[i].handle == rl->buf_handle) {
                    if (!g_m.bufs[i].in_bitmap)
                        g_m.double_release_violations++;
                    g_m.bufs[i].in_bitmap = false;
                    found = true;
                    mock_log_ev(g_m.bufs[i].is_shm ? S9_EV_CBM_REL_SHM : S9_EV_CBM_REL_BUF,
                                g_m.bufs[i].region, rl->buf_handle);
                    break;
                }
            }
            if (!found)
                g_m.double_release_violations++;
            pthread_mutex_unlock(&g_mlock);
            return 0;
        }
        case XRISP_CBM_OP_CPU_ACCESS_BEGIN: {
            xrisp_abi_buf_cache_t *cc = (xrisp_abi_buf_cache_t *)uarg;
            uint32_t i;
            mock_log_ev(S9_EV_CPU_BEGIN, 0u, cc->buf_handle);
            for (i = 0u; i < g_m.buf_count; ++i) {
                if (g_m.bufs[i].handle == cc->buf_handle
                    && g_m.bufs[i].iova == g_m.cambuf_raw_iova
                    && g_m.bufs[i].region == 0u)
                    g_m.cpu_begin_on_raw_ok = 1u;
                if (g_m.bufs[i].handle == cc->buf_handle
                    && g_m.cp_port_b_iova != 0u
                    && g_m.bufs[i].iova == g_m.cp_port_b_iova
                    && g_m.bufs[i].region >= 2u)
                    g_m.cpu_begin_on_port_b_ok = 1u;
            }
            pthread_mutex_unlock(&g_mlock);
            return 0;
        }
        case XRISP_CBM_OP_CPU_ACCESS_END: {
            xrisp_abi_buf_cache_t *cc = (xrisp_abi_buf_cache_t *)uarg;
            mock_log_ev(S9_EV_CPU_END, 0u, cc->buf_handle);
            pthread_mutex_unlock(&g_mlock);
            return 0;
        }
        default:
            pthread_mutex_unlock(&g_mlock);
            errno = EINVAL;
            return -1;
        }
    }
    if (req == (unsigned long)XRISP_IOC_CAMERA_CMD) {
        xrisp_abi_control_arg_t *ca = (xrisp_abi_control_arg_t *)arg;
        void *uarg = (void *)(uintptr_t)ca->handle;
        switch (ca->op_code) {
        case XRISP_CAM_CMD_MSG_BUFFER_REGISTER:
            pthread_mutex_unlock(&g_mlock);
            return 0;
        case XRISP_CAM_CMD_MSG_BUFFER_UNREGISTER:
            g_m.msg_unreg_user_calls++;
            mock_log_ev(S9_EV_MSG_UNREG, 0u, 0u);
            pthread_mutex_unlock(&g_mlock);
            return 0;
        case XRISP_CAM_CMD_ISP_POWER_UP:
            g_m.isp_powered = true;
            g_m.isp_pd_done_ok = false;
            mock_log_ev(S9_EV_ISP_PU, 0u, 0u);
            pthread_mutex_unlock(&g_mlock);
            return 0;
        case XRISP_CAM_CMD_ISP_POWER_DOWN: {
            xrisp_abi_power_down_t *pd = (xrisp_abi_power_down_t *)uarg;
            g_m.last_direct_pd = pd->direct_powerdown;
            g_m.isp_pd_in_flight = true;
            mock_log_ev(S9_EV_ISP_PD_ENTER, pd->direct_powerdown, 0u);
            if (g_m.inj_reent_on_isp_pd && !g_m.reent_fired && g_m.inj_reent_sess != NULL) {
                xrisp_cdi_session_t *rs = g_m.inj_reent_sess;
                g_m.reent_fired = true;
                pthread_mutex_unlock(&g_mlock);
                xrisp_cdi_v4l2_emergency_teardown(rs);
                pthread_mutex_lock(&g_mlock);
                g_m.isp_pd_in_flight = false;
                pthread_mutex_unlock(&g_mlock);
                errno = EBADF;
                return -1;
            }
            if (g_m.inj_isp_pd_errno != 0) {
                int e = g_m.inj_isp_pd_errno;
                g_m.isp_pd_in_flight = false;
                pthread_mutex_unlock(&g_mlock);
                errno = e;
                return -1;
            }
            mock_r82_shutdown_cache_flush();
            g_m.isp_powered = false;
            g_m.isp_pd_in_flight = false;
            g_m.isp_pd_done_ok = true;
            mock_log_ev(S9_EV_ISP_PD_DONE, pd->direct_powerdown, 0u);
            pthread_mutex_unlock(&g_mlock);
            return 0;
        }
        case XRISP_CAM_CMD_GET_TIMESTAMP: {
            xrisp_abi_timestamp_t *ts = (xrisp_abi_timestamp_t *)uarg;
            ts->time_ns = 42424242000ULL;
            pthread_mutex_unlock(&g_mlock);
            return 0;
        }
        case XRISP_CAM_CMD_SENSOR_POWER_UP:
            if (g_m.inj_abort_on_sensor_pu && g_m.inj_abort_ptr != NULL) {
                *g_m.inj_abort_ptr = SIGINT;
                pthread_mutex_unlock(&g_mlock);
                errno = EINTR;
                return -1;
            }
            if (g_m.inj_sensor_pu_errno != 0) {
                int e = g_m.inj_sensor_pu_errno;
                pthread_mutex_unlock(&g_mlock);
                errno = e;
                return -1;
            }
            g_m.last_sensor_pu_ioctl_size = ca->size;
            mock_log_ev(S9_EV_SENSOR_PU, ca->size, 0u);
            pthread_mutex_unlock(&g_mlock);
            return 0;
        case XRISP_CAM_CMD_SENSOR_POWER_DOWN:
            g_m.last_sensor_pd_ioctl_size = ca->size;
            mock_log_ev(S9_EV_SENSOR_PD, ca->size, 0u);
            if (g_m.inj_sensor_pd_errno != 0) {
                int e = g_m.inj_sensor_pd_errno;
                pthread_mutex_unlock(&g_mlock);
                errno = e;
                return -1;
            }
            pthread_mutex_unlock(&g_mlock);
            return 0;
        case XRISP_CAM_CMD_ISP_MSG_SEND: {
            xrisp_abi_msg_send_t *ms = (xrisp_abi_msg_send_t *)uarg;
            int mrc = mock_handle_isp_msg((const uint8_t *)(uintptr_t)ms->buffer_ptr, ms->size);
            pthread_mutex_unlock(&g_mlock);
            if (mrc != 0) {
                errno = -mrc;
                return -1;
            }
            return 0;
        }
        case XRISP_CAM_CMD_MSG_BUFFER_IDX_RELEASE: {
            xrisp_abi_buf_idx_release_t *ir = (xrisp_abi_buf_idx_release_t *)uarg;
            if (g_m.shm_backing && ir->idx < 255u) {
                xrisp_abi_msg_bitmap_t bm;
                memcpy(&bm, g_m.shm_backing, sizeof(bm));
                bm.bitmap[ir->idx / 64u] &= ~(1ULL << (ir->idx % 64u));
                memcpy(g_m.shm_backing, &bm, sizeof(bm));
            }
            pthread_mutex_unlock(&g_mlock);
            return 0;
        }
        default:
            pthread_mutex_unlock(&g_mlock);
            errno = EINVAL;
            return -1;
        }
    }

    pthread_mutex_unlock(&g_mlock);
    errno = ENOTTY;
    return -1;
}

static int find_first_ev(s9_ev_kind_t k, uint32_t match_u32, bool use_u32)
{
    uint32_t i;
    for (i = 0u; i < g_m.event_count; ++i) {
        if (g_m.events[i].kind == k && (!use_u32 || g_m.events[i].u32 == match_u32))
            return (int)i;
    }
    return -1;
}

static int find_last_ev(s9_ev_kind_t k)
{
    int idx = -1;
    uint32_t i;
    for (i = 0u; i < g_m.event_count; ++i) {
        if (g_m.events[i].kind == k)
            idx = (int)i;
    }
    return idx;
}

/* =========================================================================
 * Unit Tests T01 .. T05 (pure protocol, tuning, isolation, RAW10 stats/demosaic)
 * ========================================================================= */

static void test_t01_wire_abi_builders(void)
{
    uint8_t mss[256];
    uint8_t links[16];
    uint8_t lcnt = 0u;
    size_t lbytes = 0u;
    uint8_t pdesc[XRISP_OS4_PORT_DESC_SIZE];
    uint8_t cbuf[XRISP_OS4_CAM_BUFFER_SIZE];
    uint8_t *ps = (uint8_t *)malloc(XRISP_OS4_PIPE_SETTING_SIZE);
    size_t ps_len = 0u;
    xrisp_ppm_ap_msg_t msg;
    xrisp_ppm_isp_msg_t im;
    xrisp_os4_open_param_t ocfg;
    xrisp_os4_init_slot_t icfg;
    xrisp_os4_create_pipe_param_t cpcfg;
    xrisp_os4_rsp_create_pipe_t cprsp;
    xrisp_os4_stream_on_param_t soncfg;
    xrisp_os4_request_param_t rcfg;
    xrisp_os4_rsp_request_done_t rdrsp;
    xrisp_os4_rsp_partial_meta_done_t pmrsp;
    xrisp_os4_link_desc_t bad_link;
    uint8_t wire[XRISP_PPM_AP_WIRE_SIZE];
    size_t wlen = 0u;
    size_t k;

    CHK(ps != NULL);

    /* mss_buf: sensor_count == 0 MUST fail (fw 0x8008a7ac asserts 'mss sensor count = 0!'). */
    CHK(xrisp_os4_build_mss_buf(0x40001000ULL, 0u, mss, sizeof(mss)) == -EINVAL);
    CHK(xrisp_os4_build_mss_buf(0ULL, 1u, mss, sizeof(mss)) == -EINVAL);
    CHK(xrisp_os4_build_mss_buf(0x40001001ULL, 1u, mss, sizeof(mss)) == -EINVAL);
    CHK(xrisp_os4_build_mss_buf(0x40001000ULL, 1u, mss, 64u) == -ENOSPC);
    CHK(xrisp_os4_build_mss_buf(0x40001000ULL, 5u, mss, sizeof(mss)) == -EINVAL);
    CHK(xrisp_os4_build_mss_buf(0x40001000ULL, 1u, mss, sizeof(mss)) == 0);
    CHK(xrisp_get_le32(mss + 4u) == 1u);
    CHK(xrisp_get_le64(mss + 16u) == 0x40001040ULL);
    CHK(xrisp_get_le32(mss + 0x40u) == 0u);

    /* ISP_OPEN (33 B) */
    memset(&ocfg, 0, sizeof(ocfg));
    ocfg.mode = XRISP_OS4_OPEN_MODE_NORMAL;
    ocfg.scene = 0u;
    ocfg.mss_buf_iova = 0x40001000ULL;
    ocfg.mss_buf_size = 4096u;
    CHK(xrisp_ppm_build_open_os4(1ULL, &ocfg, &msg) == 0);
    CHK(msg.opcode == XRISP_OP_OPEN && msg.payload_len == 33u);
    CHK(xrisp_get_le64(msg.payload + 0u) == 2ULL);
    CHK(msg.payload[8] == 0u);
    CHK(xrisp_get_le64(msg.payload + 9u) == 0x40001000ULL);
    CHK(xrisp_get_le32(msg.payload + 17u) == 4096u);
    ocfg.mss_buf_iova = 0u;
    CHK(xrisp_ppm_build_open_os4(1ULL, &ocfg, &msg) == -EINVAL);

    /* ISP_INIT (445 B = 1 + 4 * 111 B): +87/+95=default.bin, +99/+107=sensor.bin */
    memset(&icfg, 0, sizeof(icfg));
    icfg.cam_id = 1u;
    icfg.cam_module_en = 1u;
    icfg.iqm_en = 1u;
    icfg.sensor_bin_iova = 0x40100000ULL;
    icfg.sensor_bin_size = 263308u;
    /* default.bin == 0 rejected when iqm_en == 1 */
    CHK(xrisp_ppm_build_init_os4(2ULL, &icfg, &msg) == -EINVAL);
    icfg.default_tuning_iova = 0x40200000ULL;
    icfg.default_tuning_size = 2169644u;
    /* sensor.bin == 0 ALLOWED (firmware safe fallback to default.bin) */
    CHK(xrisp_ppm_build_init_os4(2ULL, &icfg, &msg) == 0);
    CHK(msg.opcode == XRISP_OP_INIT && msg.payload_len == 445u);
    {
        const uint8_t *s1 = msg.payload + 1u + 111u;
        CHK(s1[0] == 1u && s1[1] == 1u && s1[2] == 1u);
        CHK(xrisp_get_le64(s1 + 63u) == 0x40100000ULL);
        CHK(xrisp_get_le32(s1 + 71u) == 263308u);
        CHK(xrisp_get_le64(s1 + 87u) == 0x40200000ULL);
        CHK(xrisp_get_le32(s1 + 95u) == 2169644u);
        CHK(xrisp_get_le64(s1 + 99u) == 0ULL);
        CHK(xrisp_get_le32(s1 + 107u) == 0u);
    }
    /* Overlapping default/sensor tuning IOVA rejected */
    icfg.sensor_tuning_iova = 0x40200100ULL;
    icfg.sensor_tuning_size = 1024u;
    CHK(xrisp_ppm_build_init_os4(2ULL, &icfg, &msg) == -EINVAL);
    /* Non-overlapping sensor.bin succeeds */
    icfg.sensor_tuning_iova = 0x40500000ULL;
    icfg.sensor_tuning_size = 25026044u;
    CHK(xrisp_ppm_build_init_os4(2ULL, &icfg, &msg) == 0);
    CHK(xrisp_get_le64(msg.payload + 1u + 111u + 99u) == 0x40500000ULL);
    CHK(xrisp_get_le32(msg.payload + 1u + 111u + 107u) == 25026044u);
    /* Half-set sensor tuning rejected */
    icfg.sensor_tuning_size = 0u;
    CHK(xrisp_ppm_build_init_os4(2ULL, &icfg, &msg) == -EINVAL);

    /* link_desc exact bytes: 01 32 00 80 e8 03 [+ 01 41 00 10 f4 01] */
    CHK(xrisp_os4_build_raw_links(false, links, sizeof(links), &lcnt, &lbytes) == 0);
    CHK(lcnt == 1u && lbytes == 6u);
    CHK(links[0] == 0x01u && links[1] == 0x32u && links[2] == 0x00u
        && links[3] == 0x80u && links[4] == 0xe8u && links[5] == 0x03u);

    CHK(xrisp_os4_build_raw_links(true, links, sizeof(links), &lcnt, &lbytes) == 0);
    CHK(lcnt == 2u && lbytes == 12u);
    CHK(links[6] == 0x01u && links[7] == 0x41u && links[8] == 0x00u
        && links[9] == 0x10u && links[10] == 0xf4u && links[11] == 0x01u);

    /* Strictly reject CAM_MODULE (255) links! */
    bad_link.src_hal_node_id = XRISP_HAL_NODE_CAM_MODULE;
    bad_link.src_hal_port_id = 0u;
    bad_link.dst_hal_node_id = XRISP_HAL_NODE_FE;
    bad_link.dst_hal_port_id = 1u;
    CHK(xrisp_os4_validate_link_desc(&bad_link, XRISP_HAL_FMT_RAW10_PACKED) == -EINVAL);
    bad_link.src_hal_node_id = XRISP_HAL_NODE_FE;
    bad_link.dst_hal_node_id = XRISP_HAL_NODE_CAM_MODULE;
    CHK(xrisp_os4_validate_link_desc(&bad_link, XRISP_HAL_FMT_RAW10_PACKED) == -EINVAL);
    /* Reject FE:59 (fw_port_id=11) on RAW10 */
    bad_link.src_hal_node_id = XRISP_HAL_NODE_FE;
    bad_link.src_hal_port_id = XRISP_HAL_PORT_FE_FULLRAW_L;
    bad_link.dst_hal_node_id = XRISP_HAL_NODE_EXT;
    bad_link.dst_hal_port_id = XRISP_HAL_PORT_EXT_IN;
    CHK(xrisp_os4_validate_link_desc(&bad_link, XRISP_HAL_FMT_RAW10_PACKED) == -ENOTSUP);
    /* Reject wrong EXT port */
    bad_link.src_hal_port_id = XRISP_HAL_PORT_FE_SDI_IMGRAW0;
    bad_link.dst_hal_port_id = 1001u;
    CHK(xrisp_os4_validate_link_desc(&bad_link, XRISP_HAL_FMT_RAW10_PACKED) == -EINVAL);

    /* pipe_setting (41,459 B = 0xa1f3) */
    CHK(xrisp_os4_build_pipe_setting(1u, 0u, 1u, 0u, ps, XRISP_OS4_PIPE_SETTING_SIZE, &ps_len) == -EINVAL);
    CHK(xrisp_os4_build_pipe_setting(0u, 0x10u, 1u, 0u, ps, XRISP_OS4_PIPE_SETTING_SIZE, &ps_len) == -ENOTSUP);
    CHK(xrisp_os4_build_pipe_setting(0u, 0u, 1u, 0u, ps, XRISP_OS4_PIPE_SETTING_SIZE - 1u, &ps_len) == -ENOSPC);
    memset(ps, 0xaa, XRISP_OS4_PIPE_SETTING_SIZE);
    CHK(xrisp_os4_build_pipe_setting(0u, 0u, 1u, 0u, ps, XRISP_OS4_PIPE_SETTING_SIZE, &ps_len) == 0);
    CHK(ps_len == 41459u);
    CHK(xrisp_get_le32(ps + 0x00u) == 0u && xrisp_get_le32(ps + 0x04u) == 0u);
    CHK(ps[0x10u] == 1u && ps[0x36u] == 0u && ps[0x38u] == 0u);
    {
        bool tail_zero = true;
        for (k = 0x39u; k < XRISP_OS4_PIPE_SETTING_SIZE; ++k) {
            if (ps[k] != 0u) { tail_zero = false; break; }
        }
        CHK(tail_zero);
    }

    /* ISP_CREATE_PIPE (127 B): reject 0xff in tuningModeKey, check wire +0x7c/+0x83 */
    memset(&cpcfg, 0, sizeof(cpcfg));
    cpcfg.cam_id = 1u;
    cpcfg.link_cnt = 1u;
    cpcfg.link_iova = 0x40010000ULL;
    cpcfg.ext_port_cnt = 1u;
    cpcfg.ext_port_iova = 0x40011000ULL;
    cpcfg.pipe_setting_iova = 0x40020000ULL;
    cpcfg.tuning_mode_key[3] = 0xffu;
    CHK(xrisp_ppm_build_create_pipe_os4(3ULL, &cpcfg, &msg) == -EINVAL);
    cpcfg.tuning_mode_key[3] = 0u;
    cpcfg.tuning_mode_key[0] = 0x12u;
    cpcfg.fw_meta_section_index[0] = XRISP_OS4_META_SUBDESC_COUNT; /* >= 5 must fail -ERANGE */
    CHK(xrisp_ppm_build_create_pipe_os4(3ULL, &cpcfg, &msg) == -ERANGE);
    cpcfg.fw_meta_section_index[0] = 3u;
    CHK(xrisp_ppm_build_create_pipe_os4(3ULL, &cpcfg, &msg) == 0);
    CHK(msg.payload_len == 127u);
    CHK(xrisp_ppm_encode_ap(&msg, XRISP_PPM_WIRE_FIXED, wire, sizeof(wire), &wlen) == 0);
    CHK(wlen == 457u && wire[0x7cu] == 0x12u && wire[0x83u] == 3u);

    /* port_desc (92 B) & cam_buffer (128 B): fmt=2 packed RAW10, fmt=3 plain16; plane_stride in PIXELS */
    CHK(xrisp_os4_build_port_desc(XRISP_HAL_FMT_RAW10_PACKED, 2560u, 1920u, 2560u, 1920u,
                                  1u, 50u, pdesc, sizeof(pdesc)) == 0);
    CHK(xrisp_get_le32(pdesc + 0x00u) == 2u && xrisp_get_le32(pdesc + 0x0cu) == 2560u
        && xrisp_get_le32(pdesc + 0x54u) == 6144000u);
    CHK(xrisp_os4_build_port_desc(XRISP_HAL_FMT_RAW10_UNPACKED, 2560u, 1920u, 2560u, 1920u,
                                  1u, 50u, pdesc, sizeof(pdesc)) == 0);
    CHK(xrisp_get_le32(pdesc + 0x00u) == 3u && xrisp_get_le32(pdesc + 0x0cu) == 2560u
        && xrisp_get_le32(pdesc + 0x54u) == 9830400u);
    CHK(xrisp_os4_build_port_desc(2u, 2560u, 1920u, 2544u, 1920u, 1u, 50u, pdesc, sizeof(pdesc)) == -EINVAL);
    CHK(xrisp_os4_build_port_desc(2u, 2560u, 1920u, 2560u, 1919u, 1u, 50u, pdesc, sizeof(pdesc)) == -EINVAL);
    CHK(xrisp_os4_build_port_desc(2u, 2560u, 1920u, 2562u, 1920u, 1u, 50u, pdesc, sizeof(pdesc)) == -EINVAL);
    CHK(xrisp_os4_build_port_desc(2u, 2560u, 1920u, 2560u, 1920u, 1u, 59u, pdesc, sizeof(pdesc)) == -ENOTSUP);
    CHK(xrisp_os4_build_port_desc(2u, 2560u, 1920u, 2560u, 1920u, 1u, 11u, pdesc, sizeof(pdesc)) == -ENOTSUP);
    CHK(xrisp_os4_build_cam_buffer(0x10000000ULL, XRISP_HAL_FMT_RAW10_PACKED, 2560u, 1920u,
                                   2560u, 1920u, 1u, 50u, cbuf, sizeof(cbuf)) == 0);
    CHK(xrisp_get_le64(cbuf + 0x00u) == 0x10000000ULL);
    CHK(xrisp_get_le32(cbuf + 0x08u) == 2u);
    CHK(xrisp_get_le32(cbuf + 0x0cu) == 2560u);
    CHK(xrisp_get_le32(cbuf + 0x10u) == 1920u);
    CHK(xrisp_get_le32(cbuf + 0x14u) == 2560u);
    CHK(xrisp_get_le32(cbuf + 0x18u) == 1920u);
    CHK(cbuf[0x56u] == 0u && cbuf[0x5bu] == 0u);
    CHK(xrisp_get_le32(cbuf + 0x5cu) == 6144000u);
    CHK(cbuf[0x60u] == 1u && xrisp_get_le16(cbuf + 0x61u) == 50u);
    CHK(xrisp_os4_build_cam_buffer(0ULL, 2u, 2560u, 1920u, 2560u, 1920u, 1u, 50u, cbuf, sizeof(cbuf)) == -EINVAL);
    CHK(xrisp_os4_build_cam_buffer(0x10000008ULL, 2u, 2560u, 1920u, 2560u, 1920u, 1u, 50u, cbuf, sizeof(cbuf)) == -EINVAL);

    /* 0x103 (21 B) parser */
    memset(&im, 0, sizeof(im));
    im.opcode = XRISP_RSP_CREATE_PIPE;
    im.payload_len = 20u;
    CHK(xrisp_ppm_parse_rsp_create_pipe_os4(&im, &cprsp) == -EBADMSG);
    im.payload_len = 21u;
    xrisp_put_le32(im.payload + 0u, 0u);
    xrisp_put_le32(im.payload + 4u, 34u); /* out of range */
    CHK(xrisp_ppm_parse_rsp_create_pipe_os4(&im, &cprsp) == -ERANGE);
    xrisp_put_le32(im.payload + 4u, 33u);
    im.payload[8] = 2u;
    xrisp_put_le64(im.payload + 9u, 0x41234000ULL);
    xrisp_put_le32(im.payload + 17u, 513u);
    CHK(xrisp_ppm_parse_rsp_create_pipe_os4(&im, &cprsp) == 0);
    CHK(cprsp.status == 0 && cprsp.pipe_id == 33u && cprsp.inter_buf_cnt == 2u
        && cprsp.inter_buf_desc_iova == 0x41234000ULL && cprsp.reserved_buf_size == 513u);

    /* STREAM_ON (33 B) & REQUEST (50 B) */
    memset(&soncfg, 0, sizeof(soncfg));
    soncfg.pipe_id = 34u;
    soncfg.settings_iova = 0x40030000ULL;
    CHK(xrisp_ppm_build_stream_on_os4(4ULL, &soncfg, &msg) == -ERANGE);
    soncfg.pipe_id = 5u;
    soncfg.settings_iova = 0u;
    CHK(xrisp_ppm_build_stream_on_os4(4ULL, &soncfg, &msg) == -EINVAL);
    soncfg.settings_iova = 0x40030000ULL;
    CHK(xrisp_ppm_build_stream_on_os4(4ULL, &soncfg, &msg) == 0 && msg.payload_len == 33u);

    memset(&rcfg, 0, sizeof(rcfg));
    rcfg.pipe_id = 5u;
    rcfg.req_id = 0u; /* forbidden */
    rcfg.cur_sensor_mode = 7;
    rcfg.hal_meta_iova = 0x40100000ULL;
    rcfg.fw_meta_iova = 0x40200000ULL;
    rcfg.ext_buf_cnt = 1u;
    rcfg.ext_buf_array_iova = 0x40300000ULL;
    CHK(xrisp_ppm_build_request_os4(5ULL, &rcfg, &msg) == -EINVAL);
    rcfg.req_id = 1u;
    CHK(xrisp_ppm_build_request_os4(5ULL, &rcfg, &msg) == 0 && msg.payload_len == 50u);
    CHK(xrisp_get_le32(msg.payload + 12u) == 7u);

    /* 0x03 (63 B): status @ +0, pipe_id @ +59 (NOT status); 0x04 (28 B) */
    memset(&im, 0, sizeof(im));
    im.opcode = XRISP_RSP_REQUEST_DONE;
    im.payload_len = 63u;
    xrisp_put_le32(im.payload + 0u, 0xdeadbeefu);
    xrisp_put_le64(im.payload + 4u, 9ULL);
    im.payload[22] = 1u;
    xrisp_put_le64(im.payload + 35u, 9ULL);
    xrisp_put_le32(im.payload + 59u, 17u);
    CHK(xrisp_ppm_parse_rsp_request_done_os4(&im, &rdrsp) == 0);
    CHK(rdrsp.req_id == 9ULL && rdrsp.meta_req_id == 9ULL
        && rdrsp.status == 0xdeadbeefu && rdrsp.pipe_id == 17u);
    im.payload_len = 62u;
    CHK(xrisp_ppm_parse_rsp_request_done_os4(&im, &rdrsp) == -EBADMSG);

    memset(&im, 0, sizeof(im));
    im.opcode = XRISP_RSP_REQUEST_PARTIAL_META_DONE;
    im.payload_len = 28u;
    xrisp_put_le64(im.payload + 4u, 9ULL);
    xrisp_put_le64(im.payload + 12u, 0x40100000ULL);
    xrisp_put_le64(im.payload + 20u, 0x40200000ULL);
    CHK(xrisp_ppm_parse_rsp_partial_meta_done_os4(&im, &pmrsp) == 0);
    CHK(pmrsp.req_id == 9ULL && pmrsp.hal_meta_iova == 0x40100000ULL && pmrsp.fw_meta_iova == 0x40200000ULL);

    /* Teardown opcodes u32 pipe_id bounds */
    CHK(xrisp_ppm_build_flush_os4(6ULL, 34u, &msg) == -ERANGE);
    CHK(xrisp_ppm_build_flush_os4(6ULL, 5u, &msg) == 0 && msg.payload_len == 4u
        && msg.payload[0] == 5u && msg.payload[1] == 0u && msg.payload[2] == 0u && msg.payload[3] == 0u);
    CHK(xrisp_ppm_build_stream_off_os4(7ULL, 5u, 0u, &msg) == 0 && msg.payload_len == 13u);
    CHK(xrisp_ppm_build_destroy_pipe_os4(8ULL, 5u, 0u, &msg) == 0 && msg.payload_len == 5u);
    CHK(xrisp_ppm_build_close_os4(9ULL, &msg) == 0 && msg.payload_len == 1u && msg.payload[0] == 0u);

    free(ps);
}

static void test_t02_metadata_root_and_double_write(void)
{
    uint8_t *slab = (uint8_t *)malloc(XRISP_OS4_META_SLAB_ALLOC_BYTES);
    size_t slen = 0u;
    size_t scnt = 0u;
    const uint32_t *sizes = xrisp_os4_meta_slot_sizes(&scnt);
    const uint32_t expected[8] = { 313u, 334u, 1228u, 310u, 54573u, 8384u, 29585u, 8216u };
    uint32_t sum = 0u;
    uint32_t i;
    size_t s5_off = 0u;
    uint64_t base = 0x41000000ULL;
    xrisp_os4_request_param_t rcfg;
    xrisp_ppm_ap_msg_t rmsg;

    CHK(slab != NULL && scnt == 8u);
    for (i = 0u; i < 8u; ++i) {
        size_t off = 0u;
        CHK(sizes[i] == expected[i]);
        sum += sizes[i];
        CHK(xrisp_os4_meta_slot_offset(i, &off) == 0);
        CHK((off & 63u) == 0u);
    }
    CHK(sum == 102943u);
    CHK(xrisp_os4_meta_slot_offset(8u, &s5_off) == -EINVAL);

    CHK(xrisp_os4_build_meta_slab(base, true, 1, 7, 1u, slab, XRISP_OS4_META_SLAB_ALLOC_BYTES, &slen) == 0);
    CHK(slen == 104000u);
    CHK(xrisp_os4_meta_slot_offset(5u, &s5_off) == 0);
    /* slot 5 @ +0x208, entry[0].data_iova @ +0x20c (NOT +0x214!). */
    CHK(xrisp_get_le32(slab + 0x208u) == 1u);
    CHK(xrisp_get_le64(slab + 0x20cu) == base + s5_off);
    CHK(xrisp_get_le64(slab + 0x214u) == 0ULL);

    /* tag 0x33 @ slot5 + 0x0018 (33 B) */
    {
        const uint8_t *t33 = slab + s5_off + 0x0018u;
        CHK(t33[0] == 0u && xrisp_get_le64(t33 + 1u) == 0ULL);
        CHK((int32_t)xrisp_get_le32(t33 + 9u) == 1);
        CHK((int32_t)xrisp_get_le32(t33 + 13u) == 1);
        CHK((int32_t)xrisp_get_le32(t33 + 17u) == -1);
        CHK((int32_t)xrisp_get_le32(t33 + 21u) == 7);
        CHK((int32_t)xrisp_get_le32(t33 + 25u) == 7);
        CHK((int32_t)xrisp_get_le32(t33 + 29u) == -1);
    }
    /* tag 0x38 @ slot5 + 0x1542 (9 B) */
    {
        const uint8_t *t38 = slab + s5_off + 0x1542u;
        CHK(t38[0] == 1u && xrisp_get_le32(t38 + 1u) == 0u && xrisp_get_le32(t38 + 5u) == 0u);
    }

    /* Double-write mode consistency check */
    memset(&rcfg, 0, sizeof(rcfg));
    rcfg.pipe_id = 0u;
    rcfg.req_id = 1u;
    rcfg.cur_sensor_mode = 7;
    rcfg.hal_meta_iova = base;
    rcfg.fw_meta_iova = base + 0x20000ULL;
    rcfg.ext_buf_cnt = 1u;
    rcfg.ext_buf_array_iova = base + 0x40000ULL;
    CHK(xrisp_ppm_build_request_os4(1ULL, &rcfg, &rmsg) == 0);
    CHK(xrisp_os4_verify_mode_consistency(&rmsg, slab, slen, base) == 0);

    /* Mutate ISP_REQUEST + 0x0c -> mismatch rejected */
    xrisp_put_le32(rmsg.payload + 12u, 1u);
    CHK(xrisp_os4_verify_mode_consistency(&rmsg, slab, slen, base) == -EBADMSG);
    xrisp_put_le32(rmsg.payload + 12u, 7u);

    /* Mutate tag 0x33 cur_sensor_mode -> mismatch rejected */
    xrisp_put_le32(slab + s5_off + 0x0018u + 21u, 2u);
    CHK(xrisp_os4_verify_mode_consistency(&rmsg, slab, slen, base) == -EBADMSG);
    xrisp_put_le32(slab + s5_off + 0x0018u + 21u, 7u);

    /* Mutate tag 0x33 master_sensor_mode -> mismatch rejected */
    xrisp_put_le32(slab + s5_off + 0x0018u + 25u, 2u);
    CHK(xrisp_os4_verify_mode_consistency(&rmsg, slab, slen, base) == -EBADMSG);
    xrisp_put_le32(slab + s5_off + 0x0018u + 25u, 7u);

    /* Mutate master_sensor_id != cur_sensor_id -> rejected */
    xrisp_put_le32(slab + s5_off + 0x0018u + 13u, 0u);
    CHK(xrisp_os4_verify_mode_consistency(&rmsg, slab, slen, base) == -EBADMSG);
    xrisp_put_le32(slab + s5_off + 0x0018u + 13u, 1u);

    /* Forbidden s5kjn1 mode[6] rejected inside builder */
    CHK(xrisp_os4_build_meta_slab(base, true, 1, 6, 1u, slab, XRISP_OS4_META_SLAB_ALLOC_BYTES, &slen) == -ENOTSUP);

    free(slab);
}

static void test_t03_tuning_anti_swap_and_mpu_budget(void)
{
    size_t dlen = 0u, slen = 0u, smlen = 0u;
    uint8_t *db = build_synth_default_bin(98u, &dlen);
    uint8_t *sb = build_synth_sensor_bin(52u, 4u, &slen);
    uint8_t *sm = build_synth_s5kjn1_sm(1u, true, 1u, &smlen);
    xrisp_tuning_info_t info;
    xrisp_cdi_raw10_opts_t opts;
    xrisp_cdi_raw10_diag_t diag;
    uint64_t mpu = 0u;

    CHK(db != NULL && sb != NULL && sm != NULL);
    CHK(xrisp_tuning_validate_default_bin(db, dlen, &info) == 0);
    CHK(info.kind == XRISP_TUNING_KIND_DEFAULT && info.entry_count == 98u && info.table_end_off == 0x1b94u);
    CHK(xrisp_tuning_validate_sensor_bin(sb, slen, &info) == 0);
    CHK(info.kind == XRISP_TUNING_KIND_SENSOR && info.entry_count == 52u && info.map_count == 208u);
    CHK(xrisp_tuning_classify_bin(db, dlen) == XRISP_TUNING_KIND_DEFAULT);
    CHK(xrisp_tuning_classify_bin(sb, slen) == XRISP_TUNING_KIND_SENSOR);

    /* Cross-validation MUST reject swapped files! */
    CHK(xrisp_tuning_validate_default_bin(sb, slen, &info) == -EBADMSG);
    CHK(xrisp_tuning_validate_sensor_bin(db, dlen, &info) == -EBADMSG);

    /* Dry-run catches swapped tuning bins in both directions and sets tuning_swapped=1. */
    xrisp_cdi_raw10_opts_init_default(&opts);
    opts.sensormodule_buf = sm;
    opts.sensormodule_len = smlen;
    opts.default_tuning_buf = sb; /* WRONG: sensor passed as default */
    opts.default_tuning_len = slen;
    CHK(xrisp_cdi_step9_prepare_dry_run(&opts, &diag) == -EBADMSG);
    CHK(diag.tuning_swapped == 1u);

    opts.default_tuning_buf = db;
    opts.default_tuning_len = dlen;
    opts.sensor_tuning_buf = db; /* WRONG: default passed as sensor */
    opts.sensor_tuning_len = dlen;
    CHK(xrisp_cdi_step9_prepare_dry_run(&opts, &diag) == -EBADMSG);
    CHK(diag.tuning_swapped == 1u);

    /* Valid pair passes dry-run */
    opts.sensor_tuning_buf = sb;
    opts.sensor_tuning_len = slen;
    CHK(xrisp_cdi_step9_prepare_dry_run(&opts, &diag) == 0);
    CHK(diag.tuning_swapped == 0u && diag.has_sensor_tuning == 1u);
    CHK(diag.has_sensormod_mode_cfa == 1u && diag.sensormod_mode_cfa == 1u);

    /* Corrupt default.bin edge cases */
    {
        uint8_t *bad = (uint8_t *)malloc(dlen);
        memcpy(bad, db, dlen);
        xrisp_put_le32(bad, 0u);
        CHK(xrisp_tuning_validate_default_bin(bad, dlen, NULL) == -EBADMSG);
        memcpy(bad, db, dlen);
        xrisp_put_le32(bad + 4u, 0x1b90u); /* off < table_end */
        CHK(xrisp_tuning_validate_default_bin(bad, dlen, NULL) == -EBADMSG);
        memcpy(bad, db, dlen);
        xrisp_put_le32(bad + 72u, 0xffffffffu); /* size overflow */
        CHK(xrisp_tuning_validate_default_bin(bad, dlen, NULL) == -EBADMSG);
        memcpy(bad, db, dlen);
        memset(bad + 8u, 'A', 64u); /* missing NUL */
        CHK(xrisp_tuning_validate_default_bin(bad, dlen, NULL) == -EBADMSG);
        CHK(xrisp_tuning_validate_default_bin(db, 16u, NULL) == -EINVAL);
        free(bad);
    }

    /* Corrupt sensor.bin edge cases */
    {
        uint8_t *bad = (uint8_t *)malloc(slen);
        memcpy(bad, sb, slen);
        xrisp_put_le32(bad + 68u, 10u); /* start > end */
        xrisp_put_le32(bad + 72u, 2u);
        CHK(xrisp_tuning_validate_sensor_bin(bad, slen, NULL) == -EBADMSG);
        memcpy(bad, sb, slen);
        xrisp_put_le32(bad + 4u + 52u * 72u + 12u, 0xffffffffu); /* map data overflow */
        CHK(xrisp_tuning_validate_sensor_bin(bad, slen, NULL) == -EBADMSG);
        free(bad);
    }

    /* Exact OS4.0.5.0 s5kjn1 + default.bin + sensor.bin joint 46 MiB MPU budget */
    CHK(xrisp_step9_mpu_region_bytes(263308u, 2169644u, 25026044u, 0u, &mpu) == 0);
    CHK(mpu < XRISP_CBM_REGION_64MB_SIZE);
    CHK(xrisp_step9_mpu_region_bytes(263308u, 2169644u, 25026044u, 22u * 1024u * 1024u, &mpu) == -EFBIG);

    free(sm);
    free(sb);
    free(db);
}

static void test_t04_isolation_mode_port_stride(void)
{
    size_t smlen = 0u;
    uint8_t *orig = build_synth_s5kjn1_sm(1u, true, 1u, &smlen);
    uint8_t *copy = (uint8_t *)malloc(smlen);
    uint32_t cfa = 99u;
    size_t st = 0u;

    CHK(orig != NULL && copy != NULL);
    memcpy(copy, orig, smlen);
    CHK(xrisp_sensormodule_apply_raw_isolated(copy, smlen) == 0);
    /* Zeroed: slot[0](VCM), slot[1](EEPROM), slot[2](Flash), slot[3](OIS), slot[6](Aperture) */
    CHK(xrisp_get_le32(copy + 0x30u + 0u * 4u) == 0u);
    CHK(xrisp_get_le32(copy + 0x30u + 1u * 4u) == 0u);
    CHK(xrisp_get_le32(copy + 0x30u + 2u * 4u) == 0u);
    CHK(xrisp_get_le32(copy + 0x30u + 3u * 4u) == 0u);
    CHK(xrisp_get_le32(copy + 0x30u + 6u * 4u) == 0u);
    /* Preserved: slot[4](PDAF), slot[5](Module), slot[7](SensorI2C) */
    CHK(xrisp_get_le32(copy + 0x30u + 4u * 4u) != 0u);
    CHK(xrisp_get_le32(copy + 0x30u + 5u * 4u) != 0u);
    CHK(xrisp_get_le32(copy + 0x30u + 7u * 4u) != 0u);
    /* Original untouched */
    CHK(xrisp_get_le32(orig + 0x30u + 0u * 4u) != 0u);
    CHK(xrisp_get_le32(orig + 0x30u + 2u * 4u) != 0u);

    CHK(xrisp_sensormodule_read_s5kjn1_mode7_cfa(orig, smlen, &cfa) == 0 && cfa == 1u);
    CHK(xrisp_sensormodule_read_s5kjn1_mode7_cfa(orig, 0x2000u, &cfa) == -ENOENT);

    /* Forbidden modes & ports */
    CHK(xrisp_step9_validate_mode_and_port(1u, 7, 3u, 1u, 50u) == 0);
    CHK(xrisp_step9_validate_mode_and_port(1u, 6, 3u, 1u, 50u) == -ENOTSUP);
    CHK(xrisp_step9_validate_mode_and_port(1u, 12, 3u, 1u, 50u) == -ERANGE);
    CHK(xrisp_step9_validate_mode_and_port(1u, 7, 3u, 1u, 59u) == -ENOTSUP);
    CHK(xrisp_step9_validate_mode_and_port(1u, 7, 3u, 1u, 11u) == -ENOTSUP);
    CHK(xrisp_step9_validate_mode_and_port(1u, 7, 3u, 1u, 12u) == -ENOTSUP);
    CHK(xrisp_step9_validate_mode_and_port(1u, 7, 8u, 1u, 50u) == -ENOTSUP);
    CHK(xrisp_step9_validate_mode_and_port(1u, 7, 3u, 255u, 50u) == -EINVAL);
    CHK(xrisp_step9_validate_mode_and_port(0u, 1, 8u, 1u, 50u) == 0);

    /* AXI 16B beat stride */
    CHK(xrisp_raw_axi_stride(2560u, 10u, true, &st) == 0 && st == 3200u);
    CHK(xrisp_raw_axi_stride(2560u, 10u, false, &st) == 0 && st == 5120u);
    CHK(xrisp_raw_axi_stride(4096u, 14u, true, &st) == 0 && st == 7168u);
    CHK(xrisp_raw_axi_stride(100u, 10u, true, &st) == 0 && st == 128u);
    CHK(xrisp_raw_axi_stride(102u, 10u, true, &st) == -EINVAL);

    free(copy);
    free(orig);
}

static void test_t05_raw10_stats_and_demosaic(const char *tmp_dir)
{
    /* 1. Uniform 1024-level frame (64x16 = 1024 pixels) -> exact 10.0 bit entropy! */
    uint16_t unif[1024];
    uint16_t two_lvl[16];
    uint8_t packed[1280];
    size_t plen = 0u;
    xrisp_raw10_stats_t *st = (xrisp_raw10_stats_t *)calloc(1u, sizeof(*st));
    uint32_t i;

    CHK(st != NULL);
    for (i = 0u; i < 1024u; ++i)
        unif[i] = (uint16_t)i;
    CHK(xrisp_raw10_pack(unif, 64u, 16u, packed, 80u, sizeof(packed), &plen) == 0 && plen == 1280u);
    CHK(xrisp_raw10_compute_stats(unif, 64u, 16u, packed, plen, 0x5au, st) == 0);
    CHK(st->pixel_count == 1024u && st->min_val == 0u && st->max_val == 1023u);
    CHK(st->nonzero_count == 1023u && st->saturated_count == 1u && st->non_trivial == 1u);
    CHK_NEAR(st->mean, 511.5, 1e-9);
    CHK_NEAR(st->entropy_bits, 10.0, 1e-9);
    for (i = 0u; i < 16u; ++i)
        CHK(st->hist_16[i] == 64u);

    /* 2. Two-level 50/50 (64 and 128) -> entropy == 1.0, mean == 96, var == 1024 */
    for (i = 0u; i < 16u; ++i)
        two_lvl[i] = (i & 1u) ? 128u : 64u;
    CHK(xrisp_raw10_compute_stats(two_lvl, 4u, 4u, NULL, 0u, 0x5au, st) == 0);
    CHK_NEAR(st->mean, 96.0, 1e-9);
    CHK_NEAR(st->variance, 1024.0, 1e-9);
    CHK_NEAR(st->entropy_bits, 1.0, 1e-9);

    /* 3. Constant zero -> entropy == 0, non_trivial == 0 */
    memset(two_lvl, 0, sizeof(two_lvl));
    CHK(xrisp_raw10_compute_stats(two_lvl, 4u, 4u, NULL, 0u, 0x5au, st) == 0);
    CHK(st->min_val == 0u && st->max_val == 0u && st->non_trivial == 0u);
    CHK_NEAR(st->entropy_bits, 0.0, 1e-12);
    CHK_NEAR(st->variance, 0.0, 1e-12);

    /* 4. Out-of-range pixel (>1023) rejected */
    two_lvl[0] = 1024u;
    CHK(xrisp_raw10_compute_stats(two_lvl, 4u, 4u, NULL, 0u, 0x5au, st) == -ERANGE);

    /* 5. GRBG 4x4 synthetic quad: Gr=200, R=800, B=100, Gb=400 -> avg R=800, G=300, B=100 */
    {
        uint16_t grbg[16] = {
            200u, 800u, 200u, 800u,
            100u, 400u, 100u, 400u,
            200u, 800u, 200u, 800u,
            100u, 400u, 100u, 400u
        };
        uint8_t ppm[128], pgm[128];
        size_t ppm_len = 0u, pgm_len = 0u;
        uint32_t ow = 0u, oh = 0u;
        char path_ppm[512], path_pgm[512], path_sym[512];

        CHK(xrisp_bayer_demosaic_preview_size(4u, 4u, 2u, &ow, &oh) == 0 && ow == 1u && oh == 1u);
        CHK(xrisp_bayer_demosaic_preview_size(4u, 4u, 0u, &ow, &oh) == -EINVAL);
        CHK(xrisp_bayer_demosaic_preview_size(4u, 4u, 3u, &ow, &oh) == -EINVAL);
        CHK(xrisp_bayer_demosaic_ppm16_encode(grbg, 4u, 4u, XRISP_BAYER_GRBG, 1023u, 2u, 0u,
                                              ppm, sizeof(ppm), &ppm_len) == 0);
        const char *hdr = "P6\n1 1\n1023\n";
        size_t hl = strlen(hdr);
        CHK(ppm_len == hl + 6u && memcmp(ppm, hdr, hl) == 0);
        CHK(((uint16_t)ppm[hl + 0] << 8u | ppm[hl + 1]) == 800u);
        CHK(((uint16_t)ppm[hl + 2] << 8u | ppm[hl + 3]) == 300u);
        CHK(((uint16_t)ppm[hl + 4] << 8u | ppm[hl + 5]) == 100u);

        CHK(xrisp_bayer_demosaic_pgm16_encode(grbg, 4u, 4u, XRISP_BAYER_GRBG, 1023u, 2u, 0u,
                                              pgm, sizeof(pgm), &pgm_len) == 0);
        const char *ghdr = "P5\n1 1\n1023\n";
        size_t ghl = strlen(ghdr);
        /* (800 + 2*300 + 100 + 2) >> 2 = 1502 >> 2 = 375 */
        CHK(pgm_len == ghl + 2u && memcmp(pgm, ghdr, ghl) == 0);
        CHK(((uint16_t)pgm[ghl + 0] << 8u | pgm[ghl + 1]) == 375u);

        /* Atomic file write + symlink refusal */
        (void)snprintf(path_ppm, sizeof(path_ppm), "%s/prev.ppm", tmp_dir);
        (void)snprintf(path_pgm, sizeof(path_pgm), "%s/prev.pgm", tmp_dir);
        (void)snprintf(path_sym, sizeof(path_sym), "%s/prev_sym.ppm", tmp_dir);
        CHK(xrisp_bayer_demosaic_ppm16_write_file(path_ppm, grbg, 4u, 4u, XRISP_BAYER_GRBG,
                                                  1023u, 2u, 6u) == 0);
        CHK(xrisp_bayer_demosaic_pgm16_write_file(path_pgm, grbg, 4u, 4u, XRISP_BAYER_GRBG,
                                                  1023u, 2u, 0u) == 0);
        (void)unlink(path_sym);
        if (symlink(path_ppm, path_sym) == 0) {
            CHK(xrisp_bayer_demosaic_ppm16_write_file(path_sym, grbg, 4u, 4u, XRISP_BAYER_GRBG,
                                                      1023u, 2u, 0u) != 0);
            (void)unlink(path_sym);
        }
        (void)unlink(path_ppm);
        (void)unlink(path_pgm);
    }

    free(st);
}

/* =========================================================================
 * V4L2 --wrap State-Machine & Release-Order Tests T06 .. T11
 * ========================================================================= */

static void make_small_opts(xrisp_cdi_raw10_opts_t *o,
                            const uint8_t *sm, size_t smlen,
                            const uint8_t *db, size_t dlen,
                            const uint8_t *sb, size_t slen)
{
    xrisp_cdi_raw10_opts_init_default(o);
    o->width = 64u;
    o->height = 16u;
    o->stride_bytes = 80u; /* 64 * 5 / 4 = 80 (16B AXI aligned) */
    o->power_sensor = 1u;
    o->enable_edr_diag = 0u;
    o->sensormodule_buf = sm;
    o->sensormodule_len = smlen;
    o->default_tuning_buf = db;
    o->default_tuning_len = dlen;
    o->sensor_tuning_buf = sb;
    o->sensor_tuning_len = slen;
}

static void assert_clean_release_order(void)
{
    int spu = find_first_ev(S9_EV_SENSOR_PU, 0u, false);
    int spd = find_first_ev(S9_EV_SENSOR_PD, 0u, false);
    int ipd_done = find_first_ev(S9_EV_ISP_PD_DONE, 0u, false);
    int first_rel = find_first_ev(S9_EV_CBM_REL_BUF, 0u, false);
    int last_rel = find_last_ev(S9_EV_CBM_REL_BUF);
    int first_freg = find_first_ev(S9_EV_FREE_REG, 0u, false);
    int shm_rel = find_first_ev(S9_EV_CBM_REL_SHM, 0u, false);
    int cdev = find_first_ev(S9_EV_CLOSE_DEV, 0u, false);

    CHK(g_m.early_release_violations == 0u);
    CHK(g_m.free_reg_before_rel_violations == 0u);
    CHK(g_m.region1_violations == 0u);
    CHK(g_m.smmu_event_0x10 == 0u);
    CHK(g_m.double_release_violations == 0u);
    CHK(g_m.kbuf_leak == 0u);
    CHK(g_m.kreg_leak == 0u);
    CHK(g_m.last_direct_pd == 1u);
    if (spu >= 0) {
        CHK(spd > spu);
        CHK(ipd_done > spd);
    }
    if (first_rel >= 0) {
        CHK(ipd_done >= 0 && first_rel > ipd_done);
        if (first_freg >= 0)
            CHK(last_rel < first_freg);
    }
    if (first_freg >= 0)
        CHK(ipd_done >= 0 && first_freg > ipd_done);
    if (shm_rel >= 0) {
        CHK(ipd_done >= 0 && shm_rel > ipd_done);
        CHK(cdev > shm_rel);
    }
}

static void test_t06_v4l2_happy_15step(const char *tmp_dir)
{
    size_t smlen = 0u, dlen = 0u, slen = 0u;
    uint8_t *sm = build_synth_s5kjn1_sm(1u, true, 1u, &smlen);
    uint8_t *db = build_synth_default_bin(98u, &dlen);
    uint8_t *sb = build_synth_sensor_bin(52u, 2u, &slen);
    uint8_t raw[1280];
    xrisp_cdi_raw10_opts_t opts;
    xrisp_cdi_raw10_diag_t diag;
    xrisp_raw10_stats_t *st = (xrisp_raw10_stats_t *)calloc(1u, sizeof(*st));
    xrisp_cdi_session_t *sess = NULL;
    char devp[512];
    int rc;

    (void)snprintf(devp, sizeof(devp), "%s/%s", tmp_dir, S9_MOCK_DEV_BASE);
    mock_reset(true);
    g_m.cfg_pipe_id = 5u;
    g_m.cfg_resv_buf_size = 300u; /* must align_up to 384 (128B multiple) */
    g_m.cfg_partial_meta_cnt = 2u;

    make_small_opts(&opts, sm, smlen, db, dlen, sb, slen);
    rc = xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess);
    CHK(rc == 0 && sess != NULL);

    rc = xrisp_cdi_capture_raw10_ex(sess, &opts, raw, sizeof(raw), &diag, st);
    CHK(rc == 0);
    CHK(diag.stage == XRISP_RAW10_STAGE_DONE);
    CHK(diag.pipe_id == 5u && diag.iova_region_id == 2u);
    CHK(diag.reserved_buf_size_fw == 300u && diag.reserved_buf_alloc_bytes == 384u);
    CHK(diag.partial_meta_done_count == 2u && diag.got_request_done == 1u);
    CHK(diag.request_done_status == 0u && diag.request_done_pipe_id == 5u
        && diag.raw_bytes_read == 1280u);
    CHK(diag.pixel_stride == 64u && diag.stride_bytes == 80u
        && diag.mss_buf_size == XRISP_OS4_MSS_BUF_ALLOC_BYTES
        && diag.mss_cbp_count == XRISP_OS4_MSS_CBP_COUNT);
    CHK(diag.shutter_ts_ns == 999888777ULL);
    CHK(diag.flush_sent == 1u && diag.stream_off_sent == 1u
        && diag.destroy_pipe_sent == 1u && diag.close_sent == 1u);
    CHK(diag.sensor_powered == 1u && diag.sensor_power_down_sent == 1u);
    CHK(st->dma_overwritten == 1u && st->non_trivial == 1u
        && st->sample_bits == 10u && st->msb_shift == 0u);

    /* Before destroy(): ZERO CBM_OP_RELEASE and ZERO FREE_IOVA_REGION may have run! */
    CHK(g_m.cbm_rel_user_calls == 0u && g_m.free_reg_user_calls == 0u);

    xrisp_cdi_destroy(sess);

    /* Inspect exact OS4 wire payloads verified by mock firmware. */
    CHK(g_m.probe_sm_slots_zeroed_ok == 1u);
    CHK(g_m.init_sm_iova != 0u && g_m.init_sm_iova != g_m.probe_sm_iova);
    CHK(g_m.init_cam_en == 1u && g_m.init_iqm_en == 1u);
    CHK(g_m.init_def_iova != 0u && g_m.init_def_size == (uint32_t)dlen);
    CHK(g_m.init_sns_iova != 0u && g_m.init_sns_size == (uint32_t)slen);
    CHK(g_m.init_def_iova != g_m.init_sns_iova);
    CHK(g_m.mss_total_size_seen == XRISP_OS4_MSS_BUF_ALLOC_BYTES);
    CHK(g_m.mss_sensor_count_seen == XRISP_OS4_MSS_CBP_COUNT);
    CHK(g_m.mss_entries_iova_seen == diag.mss_buf_iova + 0x40u);
    CHK(g_m.mss_cbp_array_size_seen == XRISP_OS4_MSS_CBP_COUNT * XRISP_OS4_MSS_ENTRY_SIZE);
    CHK(g_m.mss_msg_cfg_iova_seen == diag.mss_buf_iova + XRISP_OS4_MSS_MSG_CFG_OFF);
    CHK(g_m.mss_msg_cfg_size_seen == XRISP_OS4_MSS_MSG_CFG_SIZE);
    CHK(g_m.mss_temp_cbp_found == 1u && g_m.mss_af_cbp_found == 1u
        && g_m.mss_ois_cam_cbp_found == 1u && g_m.mss_ois_fw4_cbp_found == 1u
        && g_m.mss_temp_post_ok == 1u);
    CHK(g_m.cp_link_cnt == 2u);
    CHK(g_m.cp_link_bytes[0] == 0x01u && g_m.cp_link_bytes[1] == 0x32u
        && g_m.cp_link_bytes[2] == 0x00u && g_m.cp_link_bytes[3] == 0x80u
        && g_m.cp_link_bytes[4] == 0xe8u && g_m.cp_link_bytes[5] == 0x03u);
    CHK(g_m.cp_link_bytes[6] == 0x01u && g_m.cp_link_bytes[7] == 0x41u
        && g_m.cp_link_bytes[8] == 0x00u && g_m.cp_link_bytes[9] == 0x10u
        && g_m.cp_link_bytes[10] == 0xf4u && g_m.cp_link_bytes[11] == 0x01u);
    CHK(strcmp(g_m.cp_pipe_name, "xrisp_raw10_cam_1") == 0);
    CHK(g_m.cp_port_b_cnt == XRISP_OS4_PORT_B_DESC_CNT && g_m.cp_port_b_iova != 0u);
    CHK(g_m.cp_cmd_dma_cnt == XRISP_OS4_CMD_DMA_CNT && g_m.cp_cmd_dma_iova != 0u);
    CHK(g_m.cp_ps_sensor_mode == 7u && diag.pipe_setting_sensor_mode == 7);
    CHK(g_m.cp_meta_sect[0] == 0u && g_m.cp_meta_sect[1] == 0u && g_m.cp_meta_sect[2] == 0u
        && g_m.cp_meta_sect[3] == 0u && g_m.cp_meta_sect[4] == 0u && g_m.cp_meta_sect[5] == 0u
        && g_m.cp_meta_sect[6] == 0u && g_m.cp_meta_sect[7] == 0u);
    CHK(diag.has_create_pipe_payload == 1u
        && memcmp(diag.create_pipe_payload, g_m.cp_raw_payload, XRISP_OS4_CREATE_PIPE_PARAM_SIZE) == 0);
    CHK(g_m.cp_realtime_en == 1u && g_m.cp_port_fmt == XRISP_HAL_FMT_RAW10_PACKED
        && g_m.cp_port_node == 1u && g_m.cp_port_id == 50u);
    CHK(g_m.son_pipe_id == 5u && g_m.son_resv_size == 384u
        && g_m.son_resv_iova != 0u && g_m.son_settings_iova != 0u);
    CHK(g_m.son_resv_region == 0u && g_m.son_resv_flags == 0x24u);
    CHK(g_m.req_pipe_id == 5u && g_m.req_id_seen == 1ULL && g_m.req_mode_seen == 7);
    CHK(g_m.meta_t33_cur_id == 1 && g_m.meta_t33_master_id == 1 && g_m.meta_t33_slave_id == -1);
    CHK(g_m.meta_t33_cur_mode == 7 && g_m.meta_t33_master_mode == 7 && g_m.meta_t33_slave_mode == -1);
    CHK(g_m.meta_t38_intent == 1u);
    CHK(g_m.meta_slot5_iova_at_20c != 0u && g_m.meta_slot5_val_at_214 == 0ULL);
    CHK(g_m.cambuf_raw_region == 0u && g_m.cambuf_raw_flags == 0x24u);
    CHK(g_m.cambuf_fmt == XRISP_HAL_FMT_RAW10_PACKED && g_m.cambuf_w == 64u && g_m.cambuf_h == 16u
        && g_m.cambuf_stride == 64u && g_m.cambuf_slice_h == 16u
        && g_m.cambuf_size == 1280u && g_m.cambuf_node == 1u && g_m.cambuf_port == 50u);
    CHK(g_m.hw_wdma_hstride_bytes == 80u && g_m.hw_wdma_write_bytes == 1280ULL);
    CHK(g_m.raw_sentinel_ok_before_dma == 1u && g_m.cpu_begin_on_raw_ok == 1u);

    /* Exact 10-opcode IPC order */
    {
        const uint32_t exp_ops[10] = {
            XRISP_OP_PROBE, XRISP_OP_OPEN, XRISP_OP_INIT, XRISP_OP_CREATE_PIPE,
            XRISP_OP_STREAM_ON, XRISP_OP_REQUEST, XRISP_OP_FLUSH,
            XRISP_OP_STREAM_OFF, XRISP_OP_DESTROY_PIPE, XRISP_OP_CLOSE
        };
        uint32_t j;
        CHK(g_m.sent_op_count == 10u);
        for (j = 0u; j < 10u; ++j)
            CHK(g_m.sent_ops[j] == exp_ops[j]);
    }
    CHK(find_first_ev(S9_EV_CPU_BEGIN, 0u, false) > find_first_ev(S9_EV_MSG_SEND, XRISP_OP_REQUEST, true));
    CHK(find_first_ev(S9_EV_MSG_SEND, XRISP_OP_FLUSH, true) > find_first_ev(S9_EV_CPU_BEGIN, 0u, false));
    CHK(find_first_ev(S9_EV_SENSOR_PD, 0u, false) > find_first_ev(S9_EV_MSG_SEND, XRISP_OP_CLOSE, true));
    assert_clean_release_order();

    mock_reset(false);
    free(st);
    free(sb);
    free(db);
    free(sm);
}

static void test_t07_no_sensor_tuning_and_ae_link(const char *tmp_dir)
{
    size_t smlen = 0u, dlen = 0u;
    uint8_t *sm = build_synth_s5kjn1_sm(1u, false, 0u, &smlen);
    uint8_t *db = build_synth_default_bin(12u, &dlen);
    xrisp_cdi_raw10_opts_t opts;
    xrisp_cdi_raw10_diag_t diag;
    xrisp_cdi_session_t *sess = NULL;
    char devp[512];

    (void)snprintf(devp, sizeof(devp), "%s/%s", tmp_dir, S9_MOCK_DEV_BASE);
    mock_reset(true);
    make_small_opts(&opts, sm, smlen, db, dlen, NULL, 0u);
    /* Verify explicit with_ae_link = 0 disables AE link (1 link only), default is 1 (2 links). */
    CHK(opts.with_ae_link == 1u);
    opts.with_ae_link = 0u;
    opts.power_sensor = 0u;

    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == 0);
    CHK(diag.has_sensor_tuning == 0u && diag.sensor_tuning_iova == 0u);
    CHK(diag.link_count == 1u && diag.with_ae_link == 0u && diag.reserved_buf_alloc_bytes == 0u);
    xrisp_cdi_destroy(sess);

    CHK(g_m.init_sns_iova == 0ULL && g_m.init_sns_size == 0u);
    CHK(g_m.cp_link_cnt == 1u);
    assert_clean_release_order();

    mock_reset(true);
    opts.with_ae_link = 1u;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == 0);
    CHK(diag.link_count == 2u && diag.with_ae_link == 1u);
    xrisp_cdi_destroy(sess);
    CHK(g_m.cp_link_cnt == 2u);
    CHK(g_m.cp_link_bytes[6] == 0x01u && g_m.cp_link_bytes[7] == 0x41u
        && g_m.cp_link_bytes[8] == 0x00u && g_m.cp_link_bytes[9] == 0x10u
        && g_m.cp_link_bytes[10] == 0xf4u && g_m.cp_link_bytes[11] == 0x01u);
    assert_clean_release_order();

    mock_reset(false);
    free(db);
    free(sm);
}

static void test_t08_fault_injection_matrix(const char *tmp_dir)
{
    size_t smlen = 0u, dlen = 0u, slen = 0u;
    uint8_t *sm = build_synth_s5kjn1_sm(1u, false, 0u, &smlen);
    uint8_t *db = build_synth_default_bin(8u, &dlen);
    uint8_t *sb = build_synth_sensor_bin(6u, 2u, &slen);
    xrisp_cdi_raw10_opts_t opts;
    xrisp_cdi_raw10_diag_t diag;
    xrisp_cdi_session_t *sess = NULL;
    char devp[512];
    uint32_t nth;

    (void)snprintf(devp, sizeof(devp), "%s/%s", tmp_dir, S9_MOCK_DEV_BASE);
    make_small_opts(&opts, sm, smlen, db, dlen, sb, slen);

    /* 8a: ALLOC_IOVA_REGION fails / returns reserved region 1 */
    mock_reset(true);
    g_m.inj_alloc_region_errno = EBADSLT;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EBADSLT);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    mock_reset(true);
    g_m.inj_alloc_region_override = 1u;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EIO);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    /* 8b: ALLOC_MAP ENOMEM at EVERY allocation step 1..17 + resv buf */
    for (nth = 1u; nth <= 18u; ++nth) {
        mock_reset(true);
        g_m.cfg_resv_buf_size = 256u;
        g_m.inj_alloc_map_fail_nth = nth;
        g_m.inj_alloc_map_mode = 0;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -ENOMEM);
        CHK(g_m.cbm_rel_user_calls == 0u && g_m.free_reg_user_calls == 0u);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();
    }

    /* 8c: Malformed descriptors (UINT64_MAX, dup handle, dup fd=dev_fd, fd=-1 valid handle) */
    for (int m = 1; m <= 4; ++m) {
        mock_reset(true);
        g_m.inj_alloc_map_fail_nth = 3u;
        g_m.inj_alloc_map_mode = m;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EIO);
        CHK(g_m.cbm_rel_user_calls == 0u);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();
    }

    /* 8d: SENSOR_POWER_UP failure */
    mock_reset(true);
    g_m.inj_sensor_pu_errno = EIO;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EIO);
    CHK(diag.stage == XRISP_RAW10_STAGE_SENSOR_POWER_UP && diag.sensor_powered == 0u);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    /* 8e: ISP_PROBE non-zero mask */
    mock_reset(true);
    g_m.inj_probe_mask = XRISP_PROBE_FAIL_CIS;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EREMOTEIO);
    CHK(diag.probe_result_mask == 1u && diag.close_sent == 0u && diag.sensor_power_down_sent == 1u);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    /* 8f: ISP_INIT error -> sends CLOSE only */
    mock_reset(true);
    g_m.inj_init_status = 7u;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EREMOTEIO);
    CHK(diag.close_sent == 1u && diag.destroy_pipe_sent == 0u && diag.flush_sent == 0u);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    /* 8g: 0x103 pipe_id >= 34 rejected */
    mock_reset(true);
    g_m.cfg_pipe_id = 34u;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -ERANGE);
    CHK(diag.close_sent == 1u && diag.destroy_pipe_sent == 0u);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    /* 8h: 0x103 inter_buf_desc_iova != port_b_iova fails -EPROTO; inter_buf_cnt > 32 fails -ERANGE */
    mock_reset(true);
    g_m.cfg_inter_buf_cnt = 1u;
    g_m.inj_inter_desc_iova_override = 0x45000000ULL;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EPROTO);
    CHK(diag.stage == XRISP_RAW10_STAGE_ALLOC_INTER_BUFS && diag.inter_buf_cnt == 1u
        && diag.destroy_pipe_sent == 1u && diag.close_sent == 1u);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    mock_reset(true);
    g_m.cfg_inter_buf_cnt = 33u;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -ERANGE);
    CHK(diag.close_sent == 1u && diag.destroy_pipe_sent == 0u);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    /* 8i: 0x103 reserved_buf_size overflow (>64 MiB region=0 HW DMA cap) */
    mock_reset(true);
    g_m.cfg_resv_buf_size = XRISP_VDEV_MAX_PAYLOAD + 1u;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EFBIG);
    CHK(diag.stage == XRISP_RAW10_STAGE_ALLOC_RESV_BUF && diag.reserved_buf_alloc_bytes == 0u);
    CHK(diag.destroy_pipe_sent == 1u && diag.close_sent == 1u);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    /* 8j: ISP_STREAM_ON error -> DESTROY_PIPE + CLOSE (no FLUSH/STREAM_OFF) */
    mock_reset(true);
    g_m.inj_stream_on_status = 3u;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EREMOTEIO);
    CHK(diag.flush_sent == 0u && diag.stream_off_sent == 0u
        && diag.destroy_pipe_sent == 1u && diag.close_sent == 1u);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    /* 8k: 0x03 status @ +59 != 0 (while payload +0 == 0!) */
    mock_reset(true);
    g_m.inj_req_done_status = 0x55u;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EREMOTEIO);
    CHK(diag.got_request_done == 1u && diag.request_done_status == 0x55u);
    CHK(diag.flush_sent == 1u && diag.stream_off_sent == 1u
        && diag.destroy_pipe_sent == 1u && diag.close_sent == 1u);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    /* 8l: Bad 0x03 req_id / meta_req_id / merged 0x01 / bad 0x04 req_id -> -EPROTO */
    for (uint32_t rm = 1u; rm <= 4u; ++rm) {
        mock_reset(true);
        g_m.cfg_partial_meta_cnt = (rm == 4u) ? 1u : 0u;
        g_m.inj_req_mode = rm;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EPROTO);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();
    }

    /* 8m: Timeout & WDT event skip IPC teardown, still power down sensor & ISP */
    mock_reset(true);
    g_m.inj_req_mode = 5u;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 40u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -ETIMEDOUT);
    CHK(diag.ipc_teardown_skipped == 1u && diag.flush_sent == 0u && diag.sensor_power_down_sent == 1u);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    mock_reset(true);
    g_m.inj_req_mode = 6u;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EIO);
    CHK(diag.wdt_event_received == 1u && diag.ipc_teardown_skipped == 1u && diag.sensor_power_down_sent == 1u);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    /* 8n: 72B OS4 fatal EDR (FW_PANIC -> 0x81fffd01) via FIFO */
    {
        char fifo_p[512];
        int wfd;
        (void)snprintf(fifo_p, sizeof(fifo_p), "%s/edr_fifo", tmp_dir);
        (void)unlink(fifo_p);
        CHK(mkfifo(fifo_p, 0600) == 0);
        wfd = __real_openat(AT_FDCWD, fifo_p, O_RDWR | O_CLOEXEC | O_NONBLOCK);
        CHK(wfd >= 0);
        mock_reset(true);
        g_m.inj_edr_write_fd = wfd;
        opts.enable_edr_diag = 1u;
        opts.edr_dev_path = fifo_p;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EIO);
        CHK(diag.edr_captured == 1u && diag.edr_modid == XRISP_MODID_ISP_FW_PANIC);
        CHK(diag.ipc_teardown_skipped == 1u && diag.sensor_power_down_sent == 1u);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();
        __real_close(wfd);
        (void)unlink(fifo_p);
        opts.enable_edr_diag = 0u;
        opts.edr_dev_path = NULL;
    }

    /* 8o: SIGINT abort_flag during ALLOC_CTRL_BUFS, SENSOR_POWER_UP, and ISP_REQUEST */
    for (int phase = 0; phase < 3; ++phase) {
        volatile sig_atomic_t ab = 0;
        mock_reset(true);
        g_m.inj_abort_ptr = &ab;
        if (phase == 0) g_m.inj_abort_on_alloc_nth = 5u;
        if (phase == 1) g_m.inj_abort_on_sensor_pu = true;
        if (phase == 2) g_m.inj_abort_on_req_poll = true;
        opts.abort_flag = &ab;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EINTR);
        CHK(diag.interrupted == 1u);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();
    }

    mock_reset(false);
    free(sb);
    free(db);
    free(sm);
}

static void test_t09_isp_power_down_failure_keeps_shm_handle(const char *tmp_dir)
{
    size_t smlen = 0u, dlen = 0u, slen = 0u;
    uint8_t *sm = build_synth_s5kjn1_sm(1u, false, 0u, &smlen);
    uint8_t *db = build_synth_default_bin(6u, &dlen);
    uint8_t *sb = build_synth_sensor_bin(4u, 1u, &slen);
    xrisp_cdi_raw10_opts_t opts;
    xrisp_cdi_raw10_diag_t diag;
    xrisp_cdi_session_t *sess = NULL;
    char devp[512];

    (void)snprintf(devp, sizeof(devp), "%s/%s", tmp_dir, S9_MOCK_DEV_BASE);
    make_small_opts(&opts, sm, smlen, db, dlen, sb, slen);

    /* Case A: full Step 9 capture + ISP_POWER_DOWN returns -EIO */
    mock_reset(true);
    g_m.inj_isp_pd_errno = EIO;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == 0);
    xrisp_cdi_destroy(sess);
    CHK(g_m.cbm_rel_user_calls == 0u && g_m.shm_rel_user_calls == 0u);
    CHK(g_m.free_reg_user_calls == 0u && g_m.msg_unreg_user_calls == 0u);
    CHK(g_m.early_release_violations == 0u && g_m.smmu_event_0x10 == 0u);
    CHK(g_m.kclose_reclaimed_bufs >= 15u && g_m.kclose_reclaimed_regs == 1u);
    CHK(g_m.kbuf_leak == 0u && g_m.kreg_leak == 0u);

    /* Case B: empty dynamic region (first ALLOC_MAP fails) + ISP_POWER_DOWN returns -EIO */
    mock_reset(true);
    g_m.inj_alloc_map_fail_nth = 1u;
    g_m.inj_isp_pd_errno = EIO;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -ENOMEM);
    xrisp_cdi_destroy(sess);
    /* shm_handle MUST stay in bitmap so xrisp_cbm_buf_need_release() reclaims empty region! */
    CHK(g_m.shm_rel_user_calls == 0u && g_m.cbm_rel_user_calls == 0u && g_m.free_reg_user_calls == 0u);
    CHK(g_m.kclose_reclaimed_bufs == 1u && g_m.kclose_reclaimed_regs == 1u);
    CHK(g_m.kbuf_leak == 0u && g_m.kreg_leak == 0u && g_m.smmu_event_0x10 == 0u);

    mock_reset(false);
    free(sb);
    free(db);
    free(sm);
}

static void test_t10_reentrant_emergency_teardown(const char *tmp_dir)
{
    size_t smlen = 0u, dlen = 0u;
    uint8_t *sm = build_synth_s5kjn1_sm(1u, false, 0u, &smlen);
    uint8_t *db = build_synth_default_bin(6u, &dlen);
    xrisp_cdi_raw10_opts_t opts;
    xrisp_cdi_raw10_diag_t diag;
    xrisp_cdi_session_t *sess = NULL;
    char devp[512];

    (void)snprintf(devp, sizeof(devp), "%s/%s", tmp_dir, S9_MOCK_DEV_BASE);
    make_small_opts(&opts, sm, smlen, db, dlen, NULL, 0u);

    /* 10a: Re-entrant emergency_teardown() inside ISP_REQUEST poll() */
    mock_reset(true);
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    g_m.inj_reent_sess = sess;
    g_m.inj_reent_on_req_poll = true;
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EBADF);
    CHK(g_m.reent_fired);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    /* 10b: Re-entrant emergency_teardown() inside ISP_POWER_DOWN ioctl() (in-flight!) */
    mock_reset(true);
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == 0);
    g_m.inj_reent_sess = sess;
    g_m.inj_reent_on_isp_pd = true;
    xrisp_cdi_destroy(sess);
    CHK(g_m.reent_fired);
    CHK(g_m.early_release_violations == 0u && g_m.shm_rel_user_calls == 0u);
    CHK(g_m.cbm_rel_user_calls == 0u && g_m.free_reg_user_calls == 0u);
    CHK(g_m.kbuf_leak == 0u && g_m.kreg_leak == 0u && g_m.smmu_event_0x10 == 0u);

    mock_reset(false);
    free(db);
    free(sm);
}

static void test_t11_multi_op_deferred_regions(const char *tmp_dir)
{
    size_t smlen = 0u, dlen = 0u;
    uint8_t *sm = build_synth_s5kjn1_sm(1u, false, 0u, &smlen);
    uint8_t *db = build_synth_default_bin(6u, &dlen);
    xrisp_cdi_probe_opts_t popts;
    xrisp_cdi_raw10_opts_t ropts;
    xrisp_cdi_raw10_diag_t rdiag;
    xrisp_cdi_session_t *sess = NULL;
    char devp[512];

    (void)snprintf(devp, sizeof(devp), "%s/%s", tmp_dir, S9_MOCK_DEV_BASE);
    mock_reset(true);
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);

    memset(&popts, 0, sizeof(popts));
    popts.cam_id = 1u;
    popts.sensormodule_buf = sm;
    popts.sensormodule_len = smlen;
    popts.cis_only = 1u;
    CHK(xrisp_cdi_probe_ex(sess, &popts, NULL) == 0);

    make_small_opts(&ropts, sm, smlen, db, dlen, NULL, 0u);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &ropts, NULL, 0u, &rdiag, NULL) == 0);
    CHK(rdiag.iova_region_id == 3u);

    CHK(xrisp_cdi_probe_ex(sess, &popts, NULL) == 0);
    CHK(g_m.cbm_rel_user_calls == 0u && g_m.free_reg_user_calls == 0u);

    xrisp_cdi_destroy(sess);
    CHK(g_m.free_reg_user_calls == 3u);
    assert_clean_release_order();

    mock_reset(false);
    free(db);
    free(sm);
}

static void test_t12_full_2560x1920_raw10_roundtrip(void)
{
    const uint32_t w = XRISP_STEP9_DEFAULT_WIDTH;
    const uint32_t h = XRISP_STEP9_DEFAULT_HEIGHT;
    const size_t n = (size_t)w * (size_t)h;
    uint16_t *pix = (uint16_t *)malloc(n * sizeof(uint16_t));
    uint16_t *out_pix = (uint16_t *)malloc(n * sizeof(uint16_t));
    uint8_t *raw = (uint8_t *)malloc(XRISP_STEP9_DEFAULT_RAW10_BYTES);
    uint8_t *ppm = (uint8_t *)malloc(160u * 120u * 6u + 64u);
    xrisp_raw10_stats_t *st = (xrisp_raw10_stats_t *)calloc(1u, sizeof(*st));
    size_t rlen = 0u, ppm_len = 0u;
    uint32_t ow = 0u, oh = 0u;
    uint32_t y;

    CHK(pix && out_pix && raw && ppm && st);
    for (y = 0u; y < h; ++y) {
        uint16_t *row = pix + (size_t)y * w;
        uint32_t x;
        for (x = 0u; x < w; ++x)
            row[x] = (uint16_t)((64u + (x >> 2u) + (y >> 3u)) & XRISP_RAW10_MAX_VAL);
    }
    CHK(xrisp_raw10_pack(pix, w, h, raw, XRISP_STEP9_DEFAULT_STRIDE,
                         XRISP_STEP9_DEFAULT_RAW10_BYTES, &rlen) == 0);
    CHK(rlen == 6144000u);
    CHK(xrisp_raw10_unpack(raw, rlen, w, h, XRISP_STEP9_DEFAULT_STRIDE, out_pix, n) == 0);
    CHK(memcmp(pix, out_pix, n * sizeof(uint16_t)) == 0);
    CHK(xrisp_raw10_compute_stats(out_pix, w, h, raw, rlen, 0x5au, st) == 0);
    CHK(st->pixel_count == 4915200ULL && st->non_trivial == 1u && st->entropy_bits > 8.0);
    CHK(xrisp_bayer_demosaic_preview_size(w, h, 8u, &ow, &oh) == 0 && ow == 160u && oh == 120u);
    CHK(xrisp_bayer_demosaic_ppm16_encode(out_pix, w, h, XRISP_BAYER_GRBG, 1023u, 8u, 0u,
                                          ppm, 160u * 120u * 6u + 64u, &ppm_len) == 0);
    CHK(ppm_len > 160u * 120u * 6u);

    free(st);
    free(ppm);
    free(raw);
    free(out_pix);
    free(pix);
}

typedef struct tsan_arg {
    const uint8_t *sm;
    size_t         smlen;
    const uint8_t *db;
    size_t         dlen;
    const uint8_t *sb;
    size_t         slen;
    int            tid;
} tsan_arg_t;

static void *tsan_worker(void *p)
{
    const tsan_arg_t *a = (const tsan_arg_t *)p;
    int iter;
    for (iter = 0; iter < 12; ++iter) {
        xrisp_cdi_raw10_opts_t opts;
        xrisp_cdi_raw10_diag_t diag;
        xrisp_cdi_raw10_opts_init_default(&opts);
        opts.sensormodule_buf = a->sm;
        opts.sensormodule_len = a->smlen;
        opts.default_tuning_buf = a->db;
        opts.default_tuning_len = a->dlen;
        opts.sensor_tuning_buf = ((a->tid + iter) & 1) ? a->sb : NULL;
        opts.sensor_tuning_len = ((a->tid + iter) & 1) ? a->slen : 0u;
        opts.with_ae_link = (uint8_t)((iter & 1) != 0);
        CHK(xrisp_cdi_step9_prepare_dry_run(&opts, &diag) == 0);
    }
    return NULL;
}

static void test_t13_tsan_concurrent_dry_run(void)
{
    size_t smlen = 0u, dlen = 0u, slen = 0u;
    uint8_t *sm = build_synth_s5kjn1_sm(1u, true, 1u, &smlen);
    uint8_t *db = build_synth_default_bin(16u, &dlen);
    uint8_t *sb = build_synth_sensor_bin(10u, 2u, &slen);
    pthread_t th[4];
    tsan_arg_t args[4];
    int i;

    for (i = 0; i < 4; ++i) {
        args[i].sm = sm;
        args[i].smlen = smlen;
        args[i].db = db;
        args[i].dlen = dlen;
        args[i].sb = sb;
        args[i].slen = slen;
        args[i].tid = i;
        CHK(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0);
    }
    for (i = 0; i < 4; ++i)
        CHK(pthread_join(th[i], NULL) == 0);

    free(sb);
    free(db);
    free(sm);
}

static void test_t14_r2_adversarial_regressions(const char *tmp_dir)
{
    size_t smlen = 0u, dlen = 0u;
    uint8_t *sm = build_synth_s5kjn1_sm(1u, false, 0u, &smlen);
    uint8_t *db = build_synth_default_bin(4u, &dlen);
    xrisp_cdi_raw10_opts_t opts;
    xrisp_cdi_raw10_diag_t diag;
    xrisp_cdi_session_t *sess = NULL;
    char devp[512];

    (void)snprintf(devp, sizeof(devp), "%s/%s", tmp_dir, S9_MOCK_DEV_BASE);

    /* R2-01: >16 MiB valid sensor.bin swapped into default_tuning slot must return -EBADMSG + tuning_swapped=1. */
    {
        size_t big_sz = (size_t)XRISP_TUNING_DEFAULT_MAX_BYTES + 4096u;
        uint8_t *big_sns = (uint8_t *)calloc(1u, big_sz);
        size_t map_off = 4u + XRISP_TUNING_ENTRY_BYTES;
        size_t map_end = map_off + XRISP_TUNING_SENSOR_MAP_BYTES;
        CHK(big_sns != NULL);
        if (big_sns) {
            xrisp_put_le32(big_sns, 1u);
            memcpy(big_sns + 4u, "isp_big_sensor_mod", 18u);
            xrisp_put_le32(big_sns + 4u + 64u, 0u);
            xrisp_put_le32(big_sns + 4u + 68u, 0u);
            xrisp_put_le32(big_sns + map_off, (uint32_t)map_end);
            xrisp_put_le32(big_sns + map_off + 12u, (uint32_t)(big_sz - map_end));
            CHK(xrisp_tuning_validate_sensor_bin(big_sns, big_sz, NULL) == 0);
            CHK(xrisp_tuning_validate_default_bin(big_sns, big_sz, NULL) == -EFBIG);
            make_small_opts(&opts, sm, smlen, big_sns, big_sz, NULL, 0u);
            CHK(xrisp_cdi_step9_prepare_dry_run(&opts, &diag) == -EBADMSG);
            CHK(diag.tuning_swapped == 1u);
            free(big_sns);
        }
    }

    /* R2-04a: cnt=1 crafted default.bin (off=76 == 'L', size=0, data[0..3]=92) must NOT pass sensor validator. */
    {
        uint8_t amb[128];
        memset(amb, 0, sizeof(amb));
        xrisp_put_le32(amb, 1u);
        xrisp_put_le32(amb + 4u, 76u); /* 'L', 0, 0, 0 */
        memcpy(amb + 8u, "mod_default_only", 16u);
        xrisp_put_le32(amb + 72u, 0u);
        xrisp_put_le32(amb + 76u, 92u);
        CHK(xrisp_tuning_validate_default_bin(amb, sizeof(amb), NULL) == 0);
        CHK(xrisp_tuning_validate_sensor_bin(amb, sizeof(amb), NULL) == -EBADMSG);
        CHK(xrisp_tuning_classify_bin(amb, sizeof(amb)) == XRISP_TUNING_KIND_DEFAULT);
        /* Dirty byte after NUL in name rejected for both formats. */
        amb[8u + 20u] = 'X';
        CHK(xrisp_tuning_validate_default_bin(amb, sizeof(amb), NULL) == -EBADMSG);
    }

    /* R2-04b: build_meta_slab rejects capture_intent > 2; verify_mode_consistency rejects cam 1 mode[6]. */
    {
        uint8_t *slab = (uint8_t *)malloc(XRISP_OS4_META_SLAB_ALLOC_BYTES);
        size_t slen = 0u;
        xrisp_os4_request_param_t rp;
        xrisp_ppm_ap_msg_t rmsg;
        CHK(slab != NULL);
        if (slab) {
            size_t s5 = 0u;
            CHK(xrisp_os4_build_meta_slab(0x41000000ULL, true, 1, 7, 3u,
                                          slab, XRISP_OS4_META_SLAB_ALLOC_BYTES, &slen) == -EINVAL);
            CHK(xrisp_os4_build_meta_slab(0x41000000ULL, true, 1, 7, 1u,
                                          slab, XRISP_OS4_META_SLAB_ALLOC_BYTES, &slen) == 0);
            CHK(xrisp_os4_meta_slot_offset(5u, &s5) == 0);
            xrisp_put_le32(slab + s5 + XRISP_OS4_META_TAG33_SLOT5_OFF + 21u, 6u);
            xrisp_put_le32(slab + s5 + XRISP_OS4_META_TAG33_SLOT5_OFF + 25u, 6u);
            memset(&rp, 0, sizeof(rp));
            rp.pipe_id = 1u;
            rp.req_id = 1ULL;
            rp.cur_sensor_mode = 6;
            rp.hal_meta_iova = 0x41000000ULL;
            rp.fw_meta_iova = 0x41020000ULL;
            rp.ext_buf_cnt = 1u;
            rp.ext_buf_array_iova = 0x41040000ULL;
            CHK(xrisp_ppm_build_request_os4(1ULL, &rp, &rmsg) == 0);
            CHK(xrisp_os4_verify_mode_consistency(&rmsg, slab, slen, 0x41000000ULL) == -ENOTSUP);
            free(slab);
        }
    }

    /* R2-05: xrisp_raw10_compute_stats must clear out_stats when returning -ERANGE. */
    {
        uint16_t bad_px[8] = { 10u, 20u, 30u, 40u, 50u, 1024u, 60u, 70u };
        xrisp_raw10_stats_t *st = (xrisp_raw10_stats_t *)calloc(1u, sizeof(*st));
        CHK(st != NULL);
        if (st) {
            st->nonzero_count = 999u;
            st->hist_1024[10] = 77u;
            CHK(xrisp_raw10_compute_stats(bad_px, 4u, 2u, NULL, 0u, 0x5au, st) == -ERANGE);
            CHK(st->nonzero_count == 0u && st->hist_1024[10] == 0u && st->pixel_count == 0u);
            free(st);
        }
    }

    /* R2-02: ISP_FLUSH drains late/flushed 0x04 + 0x03 for in-flight request before 0x105. */
    make_small_opts(&opts, sm, smlen, db, dlen, NULL, 0u);
    mock_reset(true);
    g_m.inj_req_mode = 3u;
    g_m.inj_flush_emit_inflight = true;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EPROTO);
    CHK(diag.flush_sent == 1u && diag.stream_off_sent == 1u
        && diag.destroy_pipe_sent == 1u && diag.close_sent == 1u);
    CHK(diag.teardown_ipc_first_err == 0 && diag.ipc_teardown_skipped == 0u);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    /* R2-07: -EINTR during teardown FLUSH marks interrupted=1 and ipc_teardown_skipped=1. */
    {
        volatile sig_atomic_t ab = 0;
        mock_reset(true);
        g_m.inj_flush_eintr = true;
        g_m.inj_abort_ptr = &ab;
        opts.abort_flag = &ab;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EINTR);
        CHK(diag.flush_sent == 1u && diag.stream_off_sent == 0u
            && diag.interrupted == 1u && diag.ipc_teardown_skipped == 1u);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();
        opts.abort_flag = NULL;
    }

    /* R2-03: Buggy ALLOC_MAP leaving desc.fd untouched must NOT close fd 0 (stdin). */
    mock_reset(true);
    g_m.inj_alloc_map_fail_nth = 2u;
    g_m.inj_alloc_map_mode = 5;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EIO);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    /* R2-06a: _Reserved alloc failure must NOT report non-zero reserved_buf_alloc_bytes. */
    mock_reset(true);
    g_m.cfg_resv_buf_size = 512u;
    g_m.inj_alloc_map_fail_nth = 17u;
    g_m.inj_alloc_map_mode = 0;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -ENOMEM);
    CHK(diag.stage == XRISP_RAW10_STAGE_ALLOC_RESV_BUF);
    CHK(diag.reserved_buf_size_fw == 512u && diag.reserved_buf_alloc_bytes == 0u);
    CHK(diag.resv_buf_iova == 0u && diag.destroy_pipe_sent == 1u && diag.close_sent == 1u);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    /* R2-06b: Non-zero 0x03 status with meta_req_id==0 preserves -EREMOTEIO & status. */
    mock_reset(true);
    g_m.inj_req_done_status = 0x42u;
    g_m.inj_req_meta_id_zero = true;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EREMOTEIO);
    CHK(diag.got_request_done == 1u && diag.request_done_status == 0x42u);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    /* R2-06c: 6th capture on one session (5*16=80 + need_aux 17 > 96 aux slots) fails with -ENOSPC before ALLOC_IOVA_REGION. */
    mock_reset(true);
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == 0);
    CHK(g_m.reg_count == 5u);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -ENOSPC);
    CHK(g_m.reg_count == 5u);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    /* Stage name sanity for OPEN_TRANSPORT. */
    CHK(strcmp(xrisp_raw10_stage_name(XRISP_RAW10_STAGE_OPEN_TRANSPORT), "OPEN_TRANSPORT") == 0);

    mock_reset(false);
    free(db);
    free(sm);
}

static void test_t15_r3_firmware_and_edge_regressions(const char *tmp_dir)
{
    size_t smlen = 0u, dlen = 0u, slen = 0u;
    uint8_t *sm = build_synth_s5kjn1_sm(1u, false, 0u, &smlen);
    uint8_t *db = build_synth_default_bin(4u, &dlen);
    uint8_t *sb = build_synth_sensor_bin(4u, 2u, &slen);
    xrisp_cdi_raw10_opts_t opts;
    xrisp_cdi_raw10_diag_t diag;
    xrisp_cdi_session_t *sess = NULL;
    char devp[512];
    uint32_t where;

    (void)snprintf(devp, sizeof(devp), "%s/%s", tmp_dir, S9_MOCK_DEV_BASE);
    make_small_opts(&opts, sm, smlen, db, dlen, NULL, 0u);

    /* 15a: OS4.0.5.0 dual 0x101 ISP_RESPONSE_OPEN tolerated at open/init/create_pipe/req/flush/close. */
    for (where = 1u; where <= 6u; ++where) {
        int exp_rc = (where == 6u) ? -EREMOTEIO : 0;
        mock_reset(true);
        g_m.inj_open_dup_at = where;
        g_m.inj_open_dup_status = 0u;
        if (where == 6u)
            g_m.inj_init_status = 9u; /* force jump from ISP_INIT -> ISP_CLOSE with dup 0x101 */
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == exp_rc);
        CHK(diag.close_sent == 1u && diag.teardown_ipc_first_err == 0);
        if (where < 6u)
            CHK(diag.stage == XRISP_RAW10_STAGE_DONE && diag.got_request_done == 1u);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();
    }

    /* 15b: Duplicate 0x101 with non-zero PPM status surfaces -EREMOTEIO (never swallowed). */
    for (where = 2u; where <= 4u; ++where) {
        mock_reset(true);
        g_m.inj_open_dup_at = where;
        g_m.inj_open_dup_status = 0xffffffffu;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EREMOTEIO);
        CHK(diag.ipc_teardown_skipped == 1u && diag.sensor_power_down_sent == 1u);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();
    }

    /* 15c: 3rd bogus 0x101 with open_msg_id strictly rejected with -EPROTO. */
    mock_reset(true);
    g_m.inj_open_dup_at = 7u;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EPROTO);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    /* 15d: 0x101 with mismatched msg_id strictly rejected with -EPROTO. */
    mock_reset(true);
    g_m.inj_open_dup_at = 8u;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EPROTO);
    xrisp_cdi_destroy(sess);
    assert_clean_release_order();

    /* 15e: Incrementing bit-63 async 0x10000 notify msg_id (firmware 0x800a4008). */
    {
        const uint64_t ok_ids[4] = {
            0x8000000000000000ULL,
            0x8000000000000001ULL,
            0x8000000000000042ULL,
            0xFFFFFFFFFFFFFFFEULL
        };
        uint8_t wire[XRISP_PPM_ISP_WIRE_SIZE];
        size_t wlen = 0u;
        xrisp_ppm_shutter_notify_t sn, parsed;
        xrisp_ppm_isp_msg_t nm, dec;
        size_t k;

        memset(&sn, 0, sizeof(sn));
        sn.notify_type = XRISP_FAST_NTF_SENSOR_SHUTTER;
        sn.cam_id = 1u;
        sn.frame_id = 1ULL;
        sn.timestamp_ns = 777666555ULL;
        for (k = 0u; k < 4u; ++k) {
            CHK(xrisp_ppm_build_shutter_notify(&sn, &nm) == 0);
            nm.msg_id = ok_ids[k];
            CHK(xrisp_ppm_encode_isp(&nm, XRISP_PPM_WIRE_FIXED, wire, sizeof(wire), &wlen) == 0);
            CHK(xrisp_ppm_decode_isp(wire, wlen, &dec) == 0);
            CHK(dec.msg_id == ok_ids[k]);
            CHK(xrisp_ppm_parse_shutter_notify(&dec, &parsed) == 0);
            CHK(parsed.timestamp_ns == 777666555ULL);
        }
        /* Non-bit-63 msg_id must still be rejected. */
        nm.msg_id = 0x7FFFFFFFFFFFFFFFULL;
        CHK(xrisp_ppm_encode_isp(&nm, XRISP_PPM_WIRE_FIXED, wire, sizeof(wire), &wlen) == -EINVAL);
        CHK(xrisp_ppm_parse_shutter_notify(&nm, &parsed) == -EPROTO);
        xrisp_put_le64(wire, 0x7FFFFFFFFFFFFFFFULL);
        xrisp_put_le32(wire + 8u, XRISP_NTF_FAST_MESSAGE);
        CHK(xrisp_ppm_decode_isp(wire, XRISP_PPM_ISP_WIRE_SIZE, &dec) == -EPROTO);
        xrisp_put_le64(wire, 0ULL);
        CHK(xrisp_ppm_decode_isp(wire, XRISP_PPM_ISP_WIRE_SIZE, &dec) == -EPROTO);

        /* V4L2 E2E: 0x8007 (seq +0) followed by shutter 0x8001 (seq +1 = 0x8000000000000001). */
        mock_reset(true);
        g_m.cfg_emit_ntf_8007 = true;
        g_m.cfg_shutter_msg_id = 0x8000000000000001ULL;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == 0);
        CHK(diag.stage == XRISP_RAW10_STAGE_DONE && diag.shutter_ts_ns == 999888777ULL);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();
    }

    /* 15f: _Reserved (24 MiB) + 25 MiB sensor.bin (>46 MiB combined) succeeds in buf_region=0. */
    {
        size_t big_sz = 25u * 1024u * 1024u;
        uint8_t *big_sns = (uint8_t *)calloc(1u, big_sz);
        size_t map_off = 4u + XRISP_TUNING_ENTRY_BYTES;
        size_t map_end = map_off + XRISP_TUNING_SENSOR_MAP_BYTES;
        xrisp_cdi_raw10_opts_t bopts;
        uint64_t expected_mpu = 0u;

        CHK(big_sns != NULL);
        if (big_sns) {
            xrisp_put_le32(big_sns, 1u);
            memcpy(big_sns + 4u, "isp_r3_sensor_mod", 17u);
            xrisp_put_le32(big_sns + 4u + 64u, 0u);
            xrisp_put_le32(big_sns + 4u + 68u, 0u);
            xrisp_put_le32(big_sns + map_off, (uint32_t)map_end);
            xrisp_put_le32(big_sns + map_off + 12u, (uint32_t)(big_sz - map_end));
            CHK(xrisp_step9_mpu_region_bytes(smlen, dlen, big_sz, 0u, &expected_mpu) == 0);
            make_small_opts(&bopts, sm, smlen, db, dlen, big_sns, big_sz);
            mock_reset(true);
            g_m.cfg_resv_buf_size = 24u * 1024u * 1024u;
            CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
            CHK(xrisp_cdi_capture_raw10_ex(sess, &bopts, NULL, 0u, &diag, NULL) == 0);
            CHK(diag.stage == XRISP_RAW10_STAGE_DONE);
            CHK(diag.reserved_buf_alloc_bytes == 24u * 1024u * 1024u);
            CHK(diag.mpu_total_bytes == expected_mpu);
            CHK(g_m.son_resv_region == 0u && g_m.son_resv_flags == 0x24u);
            CHK(g_m.cbm_rel_user_calls == 0u && g_m.free_reg_user_calls == 0u);
            xrisp_cdi_destroy(sess);
            assert_clean_release_order();
            free(big_sns);
        }
    }

    /* 15g: aux_bufs pre-check accounts for +1 optional _Reserved slot (no mid-stream -ENOSPC). */
    {
        xrisp_cdi_raw10_opts_t sopts;
        make_small_opts(&sopts, sm, smlen, db, dlen, sb, slen);
        /* 5 full captures WITH sensor.bin + _Reserved (5 * 18 == 90 <= 96 slots) all succeed; 6th fails -ENOSPC. */
        mock_reset(true);
        g_m.cfg_resv_buf_size = 128u;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &sopts, NULL, 0u, &diag, NULL) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &sopts, NULL, 0u, &diag, NULL) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &sopts, NULL, 0u, &diag, NULL) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &sopts, NULL, 0u, &diag, NULL) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &sopts, NULL, 0u, &diag, NULL) == 0);
        CHK(g_m.reg_count == 5u);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &sopts, NULL, 0u, &diag, NULL) == -ENOSPC);
        CHK(g_m.reg_count == 5u);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();

        /* 8 retained handles (mode=4) + 4 full captures (72) = 80 slots used:
         * without sensor.bin, need_aux=17 (80+17=97 > 96) fails BEFORE ALLOC_IOVA_REGION. */
        mock_reset(true);
        g_m.cfg_resv_buf_size = 128u;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
        g_m.inj_alloc_map_mode = 4; /* retains 1 handle per call */
        for (uint32_t r = 0u; r < 8u; ++r) {
            g_m.inj_alloc_map_fail_nth = g_m.alloc_map_calls + 1u;
            CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EIO);
        }
        g_m.inj_alloc_map_fail_nth = 0u;
        CHK(xrisp_cdi_capture_raw10_ex(sess, &sopts, NULL, 0u, &diag, NULL) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &sopts, NULL, 0u, &diag, NULL) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &sopts, NULL, 0u, &diag, NULL) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &sopts, NULL, 0u, &diag, NULL) == 0);
        {
            uint32_t regs_before = g_m.reg_count;
            CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -ENOSPC);
            CHK(g_m.reg_count == regs_before);
            CHK(diag.stage == XRISP_RAW10_STAGE_ALLOC_REGION);
        }
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();
    }

    /* 15h: demosaic_write_common validates args before malloc / file creation. */
    {
        uint16_t tiny_px[4] = { 10u, 20u, 30u, 40u };
        char bad_p[512];
        struct stat st_chk;
        (void)snprintf(bad_p, sizeof(bad_p), "%s/should_not_exist.ppm", tmp_dir);
        (void)unlink(bad_p);
        CHK(xrisp_bayer_demosaic_ppm16_write_file(bad_p, tiny_px, 2u, 2u, 9u, 1023u, 1u, 0u) == -EINVAL);
        CHK(xrisp_bayer_demosaic_ppm16_write_file(bad_p, tiny_px, 2u, 2u, XRISP_BAYER_GRBG, 1023u, 1u, 7u) == -EINVAL);
        CHK(xrisp_bayer_demosaic_pgm16_write_file(bad_p, tiny_px, 2u, 2u, XRISP_BAYER_GRBG, 0u, 1u, 0u) == -EINVAL);
        CHK(xrisp_bayer_demosaic_pgm16_write_file(bad_p, tiny_px, 2u, 2u, XRISP_BAYER_GRBG, 100u, 1u, 0u) == -EINVAL);
        CHK(stat(bad_p, &st_chk) != 0);
    }

    /* 15i: prepare_dry_run populates synthetic IOVAs ONLY on rc == 0. */
    {
        xrisp_cdi_raw10_opts_t bopts = opts;
        bopts.sensor_mode = 6;
        CHK(xrisp_cdi_step9_prepare_dry_run(&bopts, &diag) == -ENOTSUP);
        CHK(diag.raw_buf_iova == 0u && diag.default_tuning_iova == 0u && diag.hal_meta_iova == 0u);
        CHK(xrisp_cdi_step9_prepare_dry_run(&opts, &diag) == 0);
        CHK(diag.raw_buf_iova == 0x10000000ULL && diag.default_tuning_iova != 0u && diag.hal_meta_iova != 0u);
    }

    mock_reset(false);
    free(sb);
    free(db);
    free(sm);
}

static void test_t16_create_pipe_golden_and_inter_buf_routing(const char *tmp_dir)
{
    size_t smlen = 0u, dlen = 0u, slen = 0u;
    uint8_t *sm = build_synth_s5kjn1_sm(1u, true, 1u, &smlen);
    uint8_t *db = build_synth_default_bin(8u, &dlen);
    uint8_t *sb = build_synth_sensor_bin(6u, 2u, &slen);
    xrisp_cdi_raw10_opts_t opts;
    xrisp_cdi_raw10_diag_t diag;
    xrisp_cdi_session_t *sess = NULL;
    char devp[512];

    (void)snprintf(devp, sizeof(devp), "%s/%s", tmp_dir, S9_MOCK_DEV_BASE);
    make_small_opts(&opts, sm, smlen, db, dlen, sb, slen);

    /* 16a: Golden 127 B ISP_CREATE_PIPE byte-level reconciliation & pipe_setting +0x0c == sensor_mode. */
    {
        uint8_t *ps = (uint8_t *)malloc(XRISP_OS4_PIPE_SETTING_SIZE);
        size_t ps_len = 0u;
        uint8_t sect[XRISP_OS4_FW_META_SECT_LEN];
        uint8_t expected_cp[XRISP_OS4_CREATE_PIPE_PARAM_SIZE];

        CHK(ps != NULL);
        if (ps) {
            CHK(xrisp_os4_build_pipe_setting_ex(0u, 0u, -1, 1u, 0u,
                                                ps, XRISP_OS4_PIPE_SETTING_SIZE, &ps_len) == -ERANGE);
            CHK(xrisp_os4_build_pipe_setting_ex(0u, 0u, 64, 1u, 0u,
                                                ps, XRISP_OS4_PIPE_SETTING_SIZE, &ps_len) == -ERANGE);
            CHK(xrisp_os4_build_pipe_setting_ex(0u, 0u, 7, 1u, 0u,
                                                ps, XRISP_OS4_PIPE_SETTING_SIZE, &ps_len) == 0);
            CHK(ps_len == XRISP_OS4_PIPE_SETTING_SIZE && xrisp_get_le32(ps + 0x0cu) == 7u);
            free(ps);
        }

        xrisp_os4_fill_default_fw_meta_section_index(sect);
        CHK(sect[0] == 0u && sect[1] == 0u && sect[2] == 0u && sect[3] == 0u
            && sect[4] == 0u && sect[5] == 0u && sect[6] == 0u && sect[7] == 0u);

        CHK(xrisp_cdi_step9_prepare_dry_run(&opts, &diag) == 0);
        CHK(diag.has_create_pipe_payload == 1u);
        CHK(diag.pipe_setting_sensor_mode == 7);
        CHK(strcmp(diag.pipe_name, "xrisp_raw10_cam_1") == 0);
        CHK(diag.port_b_cnt == XRISP_OS4_PORT_B_DESC_CNT && diag.port_b_iova != 0u);
        CHK(diag.cmd_dma_cnt == XRISP_OS4_CMD_DMA_CNT && diag.cmd_dma_iova != 0u);
        CHK(memcmp(diag.fw_meta_section_index, sect, sizeof(sect)) == 0);

        memset(expected_cp, 0, sizeof(expected_cp));
        expected_cp[0] = 1u;
        memcpy(expected_cp + 1u, "xrisp_raw10_cam_1", 17u);
        expected_cp[65] = 2u; /* Default with_ae_link = 1 */
        xrisp_put_le64(expected_cp + 66u, diag.link_iova);
        expected_cp[74] = XRISP_OS4_PORT_B_DESC_CNT;
        xrisp_put_le64(expected_cp + 75u, diag.port_b_iova);
        expected_cp[83] = 1u;
        xrisp_put_le64(expected_cp + 84u, diag.ext_port_iova);
        xrisp_put_le32(expected_cp + 92u, XRISP_OS4_CMD_DMA_CNT);
        xrisp_put_le64(expected_cp + 96u, diag.cmd_dma_iova);
        xrisp_put_le64(expected_cp + 104u, diag.pipe_setting_iova);
        memcpy(expected_cp + 119u, sect, sizeof(sect));
        CHK(memcmp(diag.create_pipe_payload, expected_cp, sizeof(expected_cp)) == 0);
    }

    /* 16b: 4 x 92 B FE:65/66 (0xd01b0 = 852,400 B) dynamic internal buffers -> MPU + ISP_STREAM_ON. */
    {
        uint64_t base_mpu = 0u;
        uint8_t raw[1280];
        xrisp_raw10_stats_t *st = (xrisp_raw10_stats_t *)calloc(1u, sizeof(*st));
        CHK(st != NULL);
        CHK(xrisp_step9_mpu_region_bytes(smlen, dlen, slen, 0u, &base_mpu) == 0);

        mock_reset(true);
        g_m.cfg_pipe_id = 7u;
        g_m.cfg_inter_buf_cnt = 4u;
        g_m.cfg_inter_buf_size = 0xd01b0u;
        g_m.cfg_resv_buf_size = 256u;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, raw, sizeof(raw), &diag, st) == 0);
        CHK(diag.stage == XRISP_RAW10_STAGE_DONE);
        CHK(diag.inter_buf_cnt == 4u && diag.inter_buf_desc_iova == diag.port_b_iova);
        CHK(diag.inter_buf_array_iova != 0u);
        CHK(diag.inter_buf_mpu_count == 4u && diag.inter_buf_mpu_bytes == 4ULL * 0xd1000ULL);
        CHK(diag.inter_buf_dma_count == 0u && diag.inter_buf_dma_bytes == 0u);
        CHK(diag.mpu_total_bytes == base_mpu + 4096ULL + 4ULL * 0xd1000ULL);
        CHK(g_m.cpu_begin_on_port_b_ok == 1u && g_m.cpu_begin_on_raw_ok == 1u);
        CHK(g_m.son_inter_cnt == 4u && g_m.son_inter_iova == diag.inter_buf_array_iova);
        CHK(g_m.son_inter_arr_region == 2u);
        for (uint8_t i = 0u; i < 4u; ++i) {
            CHK(g_m.son_inter_buf_regions[i] == 2u);
            CHK(g_m.son_inter_buf_sizes[i] == 0xd01b0u);
            CHK(g_m.son_inter_buf_nodes[i] == XRISP_HAL_NODE_FE);
            CHK(g_m.son_inter_buf_ports[i] == ((i == 2u) ? XRISP_HAL_PORT_FE_AE_STAT1
                                                         : XRISP_HAL_PORT_FE_AE_STAT0));
            CHK(g_m.son_inter_buf_iovas[i] >= XRISP_CBM_SHM_IOVA_BASE);
        }
        CHK(g_m.cbm_rel_user_calls == 0u && g_m.free_reg_user_calls == 0u);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();
        free(st);
    }

    /* 16c: Mixed internal buffers: FE:65/66 -> MPU (region >= 2), PE:200 -> HW DMA (region = 0). */
    {
        uint64_t base_mpu = 0u;
        CHK(xrisp_step9_mpu_region_bytes(smlen, dlen, slen, 0u, &base_mpu) == 0);
        mock_reset(true);
        g_m.cfg_inter_buf_cnt = 4u;
        g_m.cfg_inter_buf_size = 16384u;
        g_m.cfg_inter_mixed_dma = true;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == 0);
        CHK(diag.inter_buf_mpu_count == 2u && diag.inter_buf_mpu_bytes == 2ULL * 16384ULL);
        CHK(diag.inter_buf_dma_count == 2u && diag.inter_buf_dma_bytes == 2ULL * 16384ULL);
        CHK(diag.mpu_total_bytes == base_mpu + 4096ULL + 2ULL * 16384ULL);
        CHK(g_m.son_inter_buf_regions[0] == 2u && g_m.son_inter_buf_regions[1] == 0u
            && g_m.son_inter_buf_regions[2] == 2u && g_m.son_inter_buf_regions[3] == 0u);
        CHK(g_m.son_inter_buf_nodes[1] == XRISP_HAL_NODE_PE && g_m.son_inter_buf_ports[1] == 200u);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();
    }

    /* 16d: Exhaustive builder/parser negative boundary & runtime fault tests. */
    {
        xrisp_os4_create_pipe_param_t cp;
        xrisp_os4_stream_on_param_t son;
        xrisp_os4_rsp_create_pipe_t cprsp;
        xrisp_os4_port_desc_t pdesc;
        xrisp_ppm_ap_msg_t msg;
        xrisp_ppm_isp_msg_t im;
        uint8_t raw_pd[XRISP_OS4_PORT_DESC_SIZE];
        uint8_t cbuf[XRISP_OS4_CAM_BUFFER_SIZE];

        memset(&cp, 0, sizeof(cp));
        cp.cam_id = 1u;
        memcpy(cp.pipe_name, "xrisp_raw10_cam_1", 17u);
        cp.link_cnt = 1u;
        cp.link_iova = 0x40010000ULL;
        cp.port_b_cnt = 32u;
        cp.port_b_iova = 0x40011000ULL;
        cp.ext_port_cnt = 1u;
        cp.ext_port_iova = 0x40012000ULL;
        cp.cmd_dma_cnt = 64u;
        cp.cmd_dma_iova = 0x40013000ULL;
        cp.pipe_setting_iova = 0x40020000ULL;
        xrisp_os4_fill_default_fw_meta_section_index(cp.fw_meta_section_index);
        CHK(xrisp_ppm_build_create_pipe_os4(1ULL, &cp, &msg) == 0);

        /* Non-ASCII & unterminated pipe_name rejected. */
        cp.pipe_name[3] = '\x07';
        CHK(xrisp_ppm_build_create_pipe_os4(1ULL, &cp, &msg) == -EINVAL);
        memset(cp.pipe_name, 'A', sizeof(cp.pipe_name));
        CHK(xrisp_ppm_build_create_pipe_os4(1ULL, &cp, &msg) == -EINVAL);
        memset(cp.pipe_name, 0, sizeof(cp.pipe_name));
        memcpy(cp.pipe_name, "xrisp_raw10_cam_1", 17u);

        /* port_b symmetry, range, overflow, and overlap guards. */
        cp.port_b_iova = 0ULL;
        CHK(xrisp_ppm_build_create_pipe_os4(1ULL, &cp, &msg) == -EINVAL);
        cp.port_b_cnt = 0u;
        cp.port_b_iova = 0x40011000ULL;
        CHK(xrisp_ppm_build_create_pipe_os4(1ULL, &cp, &msg) == -EINVAL);
        cp.port_b_cnt = 33u;
        CHK(xrisp_ppm_build_create_pipe_os4(1ULL, &cp, &msg) == -ERANGE);
        cp.port_b_cnt = 32u;
        cp.port_b_iova = 0x40011004ULL;
        CHK(xrisp_ppm_build_create_pipe_os4(1ULL, &cp, &msg) == -EINVAL);
        cp.port_b_iova = UINT64_MAX - 15ULL;
        CHK(xrisp_ppm_build_create_pipe_os4(1ULL, &cp, &msg) == -EOVERFLOW);
        cp.port_b_iova = cp.link_iova;
        CHK(xrisp_ppm_build_create_pipe_os4(1ULL, &cp, &msg) == -EINVAL);
        cp.port_b_iova = 0x40011000ULL;

        /* cmd_dma symmetry, range, overflow, and overlap guards. */
        cp.cmd_dma_iova = 0ULL;
        CHK(xrisp_ppm_build_create_pipe_os4(1ULL, &cp, &msg) == -EINVAL);
        cp.cmd_dma_cnt = 0u;
        cp.cmd_dma_iova = 0x40013000ULL;
        CHK(xrisp_ppm_build_create_pipe_os4(1ULL, &cp, &msg) == -EINVAL);
        cp.cmd_dma_cnt = XRISP_OS4_CMD_DMA_CNT_MAX + 1u;
        CHK(xrisp_ppm_build_create_pipe_os4(1ULL, &cp, &msg) == -ERANGE);
        cp.cmd_dma_cnt = 64u;
        cp.cmd_dma_iova = UINT64_MAX - 23ULL;
        CHK(xrisp_ppm_build_create_pipe_os4(1ULL, &cp, &msg) == -EOVERFLOW);
        cp.cmd_dma_iova = cp.pipe_setting_iova + 64ULL;
        CHK(xrisp_ppm_build_create_pipe_os4(1ULL, &cp, &msg) == -EINVAL);
        cp.cmd_dma_iova = 0x40013000ULL;
        CHK(xrisp_ppm_build_create_pipe_os4(1ULL, &cp, &msg) == 0);

        /* 0x103 parser bounds. */
        memset(&im, 0, sizeof(im));
        im.opcode = XRISP_RSP_CREATE_PIPE;
        im.payload_len = XRISP_OS4_RSP_CREATE_PIPE_SIZE;
        im.payload[8] = 33u;
        xrisp_put_le64(im.payload + 9u, 0x40011000ULL);
        CHK(xrisp_ppm_parse_rsp_create_pipe_os4(&im, &cprsp) == -ERANGE);
        im.payload[8] = 1u;
        xrisp_put_le64(im.payload + 9u, 0ULL);
        CHK(xrisp_ppm_parse_rsp_create_pipe_os4(&im, &cprsp) == -EBADMSG);
        im.payload[8] = 0u;
        xrisp_put_le64(im.payload + 9u, 0x40011000ULL);
        CHK(xrisp_ppm_parse_rsp_create_pipe_os4(&im, &cprsp) == 0);

        /* STREAM_ON inter_buf guards. */
        memset(&son, 0, sizeof(son));
        son.pipe_id = 1u;
        son.settings_iova = 0x40030000ULL;
        son.inter_buf_cnt = 0u;
        son.inter_buf_iova = 0x40040000ULL;
        CHK(xrisp_ppm_build_stream_on_os4(2ULL, &son, &msg) == -EINVAL);
        son.inter_buf_cnt = 33u;
        CHK(xrisp_ppm_build_stream_on_os4(2ULL, &son, &msg) == -ERANGE);
        son.inter_buf_cnt = 4u;
        son.inter_buf_iova = UINT64_MAX - 15ULL - 8ULL;
        CHK(xrisp_ppm_build_stream_on_os4(2ULL, &son, &msg) == -EOVERFLOW);
        son.inter_buf_iova = 0x40040000ULL;
        CHK(xrisp_ppm_build_stream_on_os4(2ULL, &son, &msg) == 0);
        /* R2: STREAM_ON rejects unaligned settings_iova and inter_buf overlap with settings/resv. */
        son.settings_iova = 0x40030004ULL;
        CHK(xrisp_ppm_build_stream_on_os4(2ULL, &son, &msg) == -EINVAL);
        son.settings_iova = son.inter_buf_iova;
        CHK(xrisp_ppm_build_stream_on_os4(2ULL, &son, &msg) == -EINVAL);
        son.settings_iova = 0x40030000ULL;
        son.resv_buf_iova = son.inter_buf_iova;
        son.resv_buf_size = 256u;
        CHK(xrisp_ppm_build_stream_on_os4(2ULL, &son, &msg) == -EINVAL);

        /* parse_port_desc & pack_inter_cam_buffer guards. */
        memset(raw_pd, 0, sizeof(raw_pd));
        raw_pd[0x58u] = XRISP_HAL_NODE_FE;
        xrisp_put_le16(raw_pd + 0x59u, XRISP_HAL_PORT_FE_AE_STAT0);
        CHK(xrisp_os4_parse_port_desc(raw_pd, sizeof(raw_pd), &pdesc) == -EBADMSG);
        xrisp_put_le32(raw_pd + 0x54u, XRISP_VDEV_MAX_PAYLOAD + 1u);
        CHK(xrisp_os4_parse_port_desc(raw_pd, sizeof(raw_pd), &pdesc) == -EFBIG);
        xrisp_put_le32(raw_pd + 0x54u, 0xd01b0u);
        raw_pd[0x58u] = XRISP_HAL_NODE_CAM_MODULE;
        CHK(xrisp_os4_parse_port_desc(raw_pd, sizeof(raw_pd), &pdesc) == -EBADMSG);
        raw_pd[0x58u] = XRISP_HAL_NODE_FE;
        CHK(xrisp_os4_parse_port_desc(raw_pd, sizeof(raw_pd), &pdesc) == 0);
        CHK(xrisp_os4_inter_buf_needs_mpu(&pdesc));
        CHK(xrisp_os4_pack_inter_cam_buffer(0x40100008ULL, 0xd1000u, raw_pd, cbuf, sizeof(cbuf)) == -EINVAL);
        CHK(xrisp_os4_pack_inter_cam_buffer(0x40100000ULL, 4096u, raw_pd, cbuf, sizeof(cbuf)) == -ENOSPC);
        CHK(xrisp_os4_pack_inter_cam_buffer(0x40100000ULL, 0xd1000u, raw_pd, cbuf, sizeof(cbuf)) == 0);
        CHK(xrisp_get_le64(cbuf) == 0x40100000ULL && memcmp(cbuf + 8u, raw_pd, sizeof(raw_pd)) == 0);

        /* Runtime: zero-size firmware port_desc rejected with -EBADMSG at ALLOC_INTER_BUFS. */
        mock_reset(true);
        g_m.cfg_inter_buf_cnt = 2u;
        g_m.cfg_inter_desc_zero_size = true;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EBADMSG);
        CHK(diag.stage == XRISP_RAW10_STAGE_ALLOC_INTER_BUFS && diag.inter_buf_array_iova == 0u);
        CHK(diag.destroy_pipe_sent == 1u && diag.close_sent == 1u);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();

        /* Runtime: dynamic FE:65 MPU overflow (> 46 MiB) rejected with -EFBIG before alloc. */
        mock_reset(true);
        g_m.cfg_inter_buf_cnt = 4u;
        g_m.cfg_inter_buf_size = 12u * 1024u * 1024u;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EFBIG);
        CHK(diag.stage == XRISP_RAW10_STAGE_ALLOC_INTER_BUFS && diag.inter_buf_array_iova == 0u);
        CHK(diag.destroy_pipe_sent == 1u && diag.close_sent == 1u);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();

        /* Runtime: ENOMEM during inter_buf_array (#18) and inter_buf[1] (#20) preserves clean teardown. */
        for (uint32_t fail_i = 18u; fail_i <= 20u; fail_i += 2u) {
            mock_reset(true);
            g_m.cfg_inter_buf_cnt = 4u;
            g_m.cfg_inter_buf_size = 8192u;
            g_m.inj_alloc_map_fail_nth = fail_i;
            CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
            CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -ENOMEM);
            CHK(diag.stage == XRISP_RAW10_STAGE_ALLOC_INTER_BUFS && diag.inter_buf_array_iova == 0u);
            CHK(diag.destroy_pipe_sent == 1u && diag.close_sent == 1u);
            xrisp_cdi_destroy(sess);
            assert_clean_release_order();
        }

        /* Runtime: dynamic aux-slot exhaustion fails closed with -ENOSPC at ALLOC_INTER_BUFS. */
        mock_reset(true);
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
        for (uint32_t c = 0u; c < 4u; ++c)
            CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == 0);
        g_m.cfg_inter_buf_cnt = 16u;
        g_m.cfg_inter_buf_size = 4096u;
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -ENOSPC);
        CHK(diag.stage == XRISP_RAW10_STAGE_ALLOC_INTER_BUFS && diag.inter_buf_array_iova == 0u);
        CHK(diag.destroy_pipe_sent == 1u && diag.close_sent == 1u);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();
    }

    mock_reset(false);
    free(sb);
    free(db);
    free(sm);
}

/* Build a valid trigger-tree module payload for a given (hdr_size, depth, leaf_size). */
static uint8_t *build_synth_trigger_entry(const xrisp_tuning_fw_trigger_desc_t *desc,
                                          uint32_t branch_cnt,
                                          size_t *out_len)
{
    uint32_t tt_cnt = desc->depth;
    size_t min_data = (size_t)desc->hdr_size + (size_t)tt_cnt * 4u;
    size_t total = min_data;
    size_t lvl_off[5];
    uint32_t lvl_cnt[5];
    uint32_t d;
    uint8_t *buf;

    lvl_cnt[0] = branch_cnt;
    for (d = 0u; d < desc->depth; ++d) {
        lvl_off[d] = total;
        if (d + 1u == desc->depth) {
            total += (size_t)lvl_cnt[d] * (size_t)desc->leaf_size;
        } else {
            total += (size_t)lvl_cnt[d] * (size_t)XRISP_TUNING_TRIGGER_NODE_BYTES;
            lvl_cnt[d + 1u] = lvl_cnt[d] * 2u;
        }
    }

    buf = (uint8_t *)calloc(1u, total);
    if (!buf)
        return NULL;
    xrisp_put_le32(buf + 0x00u, tt_cnt);
    xrisp_put_le64(buf + 0x08u, (uint64_t)desc->hdr_size);
    for (d = 0u; d < tt_cnt; ++d)
        xrisp_put_le32(buf + desc->hdr_size + (size_t)d * 4u, d + 1u);
    xrisp_put_le32(buf + desc->hdr_size - 16u, lvl_cnt[0]);
    xrisp_put_le64(buf + desc->hdr_size - 8u, (uint64_t)lvl_off[0]);

    for (d = 0u; d + 1u < desc->depth; ++d) {
        uint32_t idx;
        size_t child_stride = (d + 2u == desc->depth)
                                  ? (size_t)desc->leaf_size
                                  : (size_t)XRISP_TUNING_TRIGGER_NODE_BYTES;
        for (idx = 0u; idx < lvl_cnt[d]; ++idx) {
            uint8_t *node = buf + lvl_off[d] + (size_t)idx * XRISP_TUNING_TRIGGER_NODE_BYTES;
            size_t child_off = lvl_off[d + 1u] + (size_t)(idx * 2u) * child_stride;
            xrisp_put_le32(node + 8u, 2u);
            xrisp_put_le64(node + 16u, (uint64_t)child_off);
        }
    }
    *out_len = total;
    return buf;
}

static uint8_t *build_trigger_default_bin(size_t *out_len,
                                          uint32_t *out_ped_off,
                                          uint32_t *out_lsc_off)
{
    const char *names[6] = {
        "ISP_BPC", "ISP_RawNr", "ISP_PedCorr", "ISP_Gtm", "ISP_Lsc", "NonTriggerMod"
    };
    uint8_t *chunks[6] = { NULL, NULL, NULL, NULL, NULL, NULL };
    size_t lens[6] = { 0u, 0u, 0u, 0u, 0u, 0u };
    size_t table_end = 4u + 6u * XRISP_TUNING_ENTRY_BYTES;
    size_t total = table_end;
    uint8_t *buf;
    size_t i;
    size_t off;

    for (i = 0u; i < 4u; ++i) {
        const xrisp_tuning_fw_trigger_desc_t *desc = xrisp_tuning_find_fw_trigger(names[i]);
        chunks[i] = build_synth_trigger_entry(desc, (i == 2u) ? 1u : 2u, &lens[i]);
        if (!chunks[i])
            goto fail;
        total += lens[i];
    }
    /* AP-only ISP_Lsc (usage=1): must NOT be rewritten by FW relocator. */
    lens[4] = 64u;
    chunks[4] = (uint8_t *)calloc(1u, lens[4]);
    if (!chunks[4])
        goto fail;
    xrisp_put_le32(chunks[4] + 0u, 1u);
    xrisp_put_le64(chunks[4] + 8u, 0x0000000000000028ULL);
    total += lens[4];

    lens[5] = 32u;
    chunks[5] = (uint8_t *)calloc(1u, lens[5]);
    if (!chunks[5])
        goto fail;
    memset(chunks[5], 0x3cu, lens[5]);
    total += lens[5];

    buf = (uint8_t *)calloc(1u, total);
    if (!buf)
        goto fail;
    xrisp_put_le32(buf, 6u);
    off = table_end;
    for (i = 0u; i < 6u; ++i) {
        uint8_t *ent = buf + 4u + i * XRISP_TUNING_ENTRY_BYTES;
        xrisp_put_le32(ent, (uint32_t)off);
        (void)snprintf((char *)(ent + 4u), XRISP_TUNING_NAME_BYTES, "%s", names[i]);
        xrisp_put_le32(ent + 4u + XRISP_TUNING_NAME_BYTES, (uint32_t)lens[i]);
        memcpy(buf + off, chunks[i], lens[i]);
        if (i == 2u && out_ped_off)
            *out_ped_off = (uint32_t)off;
        if (i == 4u && out_lsc_off)
            *out_lsc_off = (uint32_t)off;
        off += lens[i];
        free(chunks[i]);
    }
    *out_len = total;
    return buf;

fail:
    for (i = 0u; i < 6u; ++i)
        free(chunks[i]);
    return NULL;
}

static uint8_t *build_trigger_sensor_bin(size_t *out_len, uint32_t *out_ped_off)
{
    const xrisp_tuning_fw_trigger_desc_t *ped = xrisp_tuning_find_fw_trigger("ISP_PedCorr");
    const xrisp_tuning_fw_trigger_desc_t *bpc = xrisp_tuning_find_fw_trigger("ISP_BPC");
    size_t ped_len = 0u, bpc_len = 0u, lsc_len = 64u;
    uint8_t *ped_b = build_synth_trigger_entry(ped, 1u, &ped_len);
    uint8_t *bpc_b = build_synth_trigger_entry(bpc, 2u, &bpc_len);
    uint8_t *lsc_b = (uint8_t *)calloc(1u, lsc_len);
    size_t map_off = 4u + 3u * XRISP_TUNING_ENTRY_BYTES;
    size_t map_end = map_off + 5u * XRISP_TUNING_SENSOR_MAP_BYTES;
    size_t off_ped0 = map_end;
    size_t off_ped2 = off_ped0 + ped_len;
    size_t off_bpc = off_ped2 + ped_len;
    size_t off_lsc = off_bpc + bpc_len;
    size_t total = off_lsc + lsc_len;
    uint8_t *buf = NULL;
    uint8_t *e0, *e1, *e2, *m;

    if (!ped_b || !bpc_b || !lsc_b)
        goto out;
    xrisp_put_le64(lsc_b + 8u, 0x0000000000000040ULL);
    buf = (uint8_t *)calloc(1u, total);
    if (!buf)
        goto out;
    xrisp_put_le32(buf, 3u);
    e0 = buf + 4u + 0u * XRISP_TUNING_ENTRY_BYTES;
    e1 = buf + 4u + 1u * XRISP_TUNING_ENTRY_BYTES;
    e2 = buf + 4u + 2u * XRISP_TUNING_ENTRY_BYTES;
    (void)snprintf((char *)e0, XRISP_TUNING_NAME_BYTES, "ISP_PedCorr");
    xrisp_put_le32(e0 + 64u, 0u);
    xrisp_put_le32(e0 + 68u, 2u);
    (void)snprintf((char *)e1, XRISP_TUNING_NAME_BYTES, "ISP_BPC");
    xrisp_put_le32(e1 + 64u, 3u);
    xrisp_put_le32(e1 + 68u, 3u);
    (void)snprintf((char *)e2, XRISP_TUNING_NAME_BYTES, "ISP_Lsc");
    xrisp_put_le32(e2 + 64u, 4u);
    xrisp_put_le32(e2 + 68u, 4u);

    m = buf + map_off + 0u * 16u; xrisp_put_le32(m, (uint32_t)off_ped0); xrisp_put_le32(m + 12u, (uint32_t)ped_len);
    m = buf + map_off + 1u * 16u; xrisp_put_le32(m, (uint32_t)off_ped0); xrisp_put_le32(m + 12u, (uint32_t)ped_len);
    m = buf + map_off + 2u * 16u; xrisp_put_le32(m, (uint32_t)off_ped2); xrisp_put_le32(m + 12u, (uint32_t)ped_len);
    m = buf + map_off + 3u * 16u; xrisp_put_le32(m, (uint32_t)off_bpc);  xrisp_put_le32(m + 12u, (uint32_t)bpc_len);
    m = buf + map_off + 4u * 16u; xrisp_put_le32(m, (uint32_t)off_lsc);  xrisp_put_le32(m + 12u, (uint32_t)lsc_len);

    memcpy(buf + off_ped0, ped_b, ped_len);
    memcpy(buf + off_ped2, ped_b, ped_len);
    memcpy(buf + off_bpc,  bpc_b, bpc_len);
    memcpy(buf + off_lsc,  lsc_b, lsc_len);
    if (out_ped_off)
        *out_ped_off = (uint32_t)off_ped0;
    *out_len = total;
out:
    free(lsc_b);
    free(bpc_b);
    free(ped_b);
    return buf;
}

static void test_t17_tuning_reloc_and_hal_meta_guards(const char *tmp_dir)
{
    size_t tbl_cnt = 0u;
    const xrisp_tuning_fw_trigger_desc_t *tbl = xrisp_tuning_fw_trigger_table(&tbl_cnt);
    const xrisp_tuning_fw_trigger_desc_t *ped = xrisp_tuning_find_fw_trigger("ISP_PedCorr");
    const xrisp_tuning_fw_trigger_desc_t *bpc = xrisp_tuning_find_fw_trigger("ISP_BPC");
    const xrisp_tuning_fw_trigger_desc_t *gtm = xrisp_tuning_find_fw_trigger("ISP_Gtm");
    size_t dlen = 0u, slen = 0u, smlen = 0u;
    uint32_t def_ped_off = 0u, def_lsc_off = 0u, sns_ped_off = 0u;
    uint8_t *db_orig = build_trigger_default_bin(&dlen, &def_ped_off, &def_lsc_off);
    uint8_t *sb_orig = build_trigger_sensor_bin(&slen, &sns_ped_off);
    uint8_t *sm = build_synth_s5kjn1_sm(1u, false, 0u, &smlen);
    uint8_t *db_copy = NULL;
    uint8_t *sb_copy = NULL;
    xrisp_tuning_reloc_stats_t st;
    const uint64_t def_base = 0x40100000ULL;
    const uint64_t sns_base = 0x41200000ULL;

    /* 17a: 21-module FW trigger table integrity & AP-only ISP_Lsc exclusion. */
    CHK(tbl != NULL && tbl_cnt == XRISP_TUNING_FW_TRIGGER_MOD_COUNT && tbl_cnt == 21u);
    CHK(ped != NULL && ped->hdr_size == 0x0040u && ped->depth == 3u && ped->leaf_size == 0x12d8u);
    CHK(bpc != NULL && bpc->hdr_size == 0x0168u && bpc->depth == 1u && bpc->leaf_size == 0x00a0u);
    CHK(gtm != NULL && gtm->hdr_size == 0x0850u && gtm->depth == 4u && gtm->leaf_size == 0x0438u);
    CHK(xrisp_tuning_find_fw_trigger("ISP_Lsc") == NULL);
    CHK(xrisp_tuning_find_fw_trigger("") == NULL && xrisp_tuning_find_fw_trigger(NULL) == NULL);
    CHK(db_orig != NULL && sb_orig != NULL && sm != NULL);
    if (!db_orig || !sb_orig || !sm)
        goto out;

    /* 17b: RO verify + in-place relocation across depths 1..4, dedup, exact IOVA math, double-reloc reject. */
    db_copy = (uint8_t *)malloc(dlen);
    sb_copy = (uint8_t *)malloc(slen);
    CHK(db_copy != NULL && sb_copy != NULL);
    if (!db_copy || !sb_copy)
        goto out;
    memcpy(db_copy, db_orig, dlen);
    memcpy(sb_copy, sb_orig, slen);

    CHK(xrisp_tuning_verify_fw_triggers_ro(db_copy, dlen, def_base, XRISP_TUNING_KIND_DEFAULT, &st) == 0);
    CHK(st.modules_matched == 4u && st.entries_relocated == 4u
        && st.entries_dedup_skipped == 0u && st.ptrs_relocated == 27u);
    CHK(memcmp(db_copy, db_orig, dlen) == 0);

    CHK(xrisp_tuning_relocate_fw_triggers(db_copy, dlen, def_base, XRISP_TUNING_KIND_DEFAULT, &st) == 0);
    CHK(st.modules_matched == 4u && st.entries_relocated == 4u
        && st.entries_dedup_skipped == 0u && st.ptrs_relocated == 27u);
    {
        uint64_t pe_iova = def_base + (uint64_t)def_ped_off;
        const uint8_t *pe = db_copy + def_ped_off;
        uint64_t tt_p = xrisp_get_le64(pe + 0x08u);
        uint64_t rt_p = xrisp_get_le64(pe + 0x38u);
        uint64_t l2_p = xrisp_get_le64(pe + 0x4cu + 16u);
        uint64_t lf_p = xrisp_get_le64(pe + 0x4cu + 24u + 16u);
        CHK(tt_p == pe_iova + 0x40ULL);
        CHK(rt_p == pe_iova + 0x4cULL);
        CHK(l2_p == pe_iova + 0x4cULL + 24ULL);
        CHK(lf_p == pe_iova + 0x4cULL + 24ULL + 48ULL);
        CHK(xrisp_get_le64(db_copy + def_lsc_off + 8u) == 0x28ULL);
    }
    {
        uint8_t *snap = (uint8_t *)malloc(dlen);
        CHK(snap != NULL);
        if (snap) {
            memcpy(snap, db_copy, dlen);
            CHK(xrisp_tuning_relocate_fw_triggers(db_copy, dlen, def_base, XRISP_TUNING_KIND_DEFAULT, &st) == -EBADMSG);
            CHK(memcmp(db_copy, snap, dlen) == 0);
            free(snap);
        }
    }

    CHK(xrisp_tuning_relocate_fw_triggers(sb_copy, slen, sns_base, XRISP_TUNING_KIND_SENSOR, &st) == 0);
    CHK(st.modules_matched == 2u && st.entries_relocated == 3u
        && st.entries_dedup_skipped == 1u && st.ptrs_relocated == 12u);
    CHK(xrisp_get_le64(sb_copy + sns_ped_off + 0x08u) == sns_base + (uint64_t)sns_ped_off + 0x40ULL);
    CHK(xrisp_get_le64(sb_copy + sns_ped_off + 0x38u) == sns_base + (uint64_t)sns_ped_off + 0x4cULL);
    CHK(xrisp_tuning_relocate_fw_triggers(sb_copy, slen, sns_base, XRISP_TUNING_KIND_SENSOR, &st) == -EBADMSG);

    /* 17c: Adversarial / negative matrix + atomic non-mutation guarantee. */
    memcpy(db_copy, db_orig, dlen);
    CHK(xrisp_tuning_relocate_fw_triggers(db_copy, dlen, 0ULL, XRISP_TUNING_KIND_DEFAULT, &st) == -EINVAL);
    CHK(xrisp_tuning_relocate_fw_triggers(db_copy, dlen, def_base + 4ULL, XRISP_TUNING_KIND_DEFAULT, &st) == -EINVAL);
    CHK(xrisp_tuning_relocate_fw_triggers(db_copy, dlen, UINT64_MAX - 15ULL, XRISP_TUNING_KIND_DEFAULT, &st) == -EOVERFLOW);
    CHK(xrisp_tuning_relocate_fw_triggers(db_copy, dlen, def_base, XRISP_TUNING_KIND_UNKNOWN, &st) == -EINVAL);

    {
        uint8_t *bad = (uint8_t *)malloc(dlen);
        uint8_t *bad_orig = (uint8_t *)malloc(dlen);
        CHK(bad != NULL && bad_orig != NULL);
        if (bad && bad_orig) {
            memcpy(bad, db_orig, dlen);
            xrisp_put_le32(bad + def_ped_off + 0u, 0u);
            memcpy(bad_orig, bad, dlen);
            CHK(xrisp_tuning_relocate_fw_triggers(bad, dlen, def_base, XRISP_TUNING_KIND_DEFAULT, &st) == -EBADMSG);
            CHK(memcmp(bad, bad_orig, dlen) == 0);

            memcpy(bad, db_orig, dlen);
            xrisp_put_le32(bad + def_ped_off + 0u, 17u);
            memcpy(bad_orig, bad, dlen);
            CHK(xrisp_tuning_relocate_fw_triggers(bad, dlen, def_base, XRISP_TUNING_KIND_DEFAULT, &st) == -EBADMSG);
            CHK(memcmp(bad, bad_orig, dlen) == 0);

            memcpy(bad, db_orig, dlen);
            xrisp_put_le64(bad + def_ped_off + 8u, 0x44ULL);
            memcpy(bad_orig, bad, dlen);
            CHK(xrisp_tuning_relocate_fw_triggers(bad, dlen, def_base, XRISP_TUNING_KIND_DEFAULT, &st) == -EBADMSG);
            CHK(memcmp(bad, bad_orig, dlen) == 0);

            memcpy(bad, db_orig, dlen);
            xrisp_put_le64(bad + def_ped_off + 0x38u, 0x40ULL);
            memcpy(bad_orig, bad, dlen);
            CHK(xrisp_tuning_relocate_fw_triggers(bad, dlen, def_base, XRISP_TUNING_KIND_DEFAULT, &st) == -EBADMSG);
            CHK(memcmp(bad, bad_orig, dlen) == 0);

            memcpy(bad, db_orig, dlen);
            {
                uint64_t c0 = xrisp_get_le64(bad + def_ped_off + 0x4cu + 24u + 16u);
                xrisp_put_le64(bad + def_ped_off + 0x4cu + 48u + 16u, c0);
            }
            memcpy(bad_orig, bad, dlen);
            CHK(xrisp_tuning_relocate_fw_triggers(bad, dlen, def_base, XRISP_TUNING_KIND_DEFAULT, &st) == -EBADMSG);
            CHK(memcmp(bad, bad_orig, dlen) == 0);

            free(bad_orig);
            free(bad);
        }
    }

    {
        uint8_t *bad_s = (uint8_t *)malloc(slen);
        CHK(bad_s != NULL);
        if (bad_s) {
            size_t moff = 4u + 3u * XRISP_TUNING_ENTRY_BYTES;
            memcpy(bad_s, sb_orig, slen);
            xrisp_put_le32(bad_s + moff + 1u * 16u + 12u, 64u);
            CHK(xrisp_tuning_relocate_fw_triggers(bad_s, slen, sns_base, XRISP_TUNING_KIND_SENSOR, &st) == -EBADMSG);
            memcpy(bad_s, sb_orig, slen);
            xrisp_put_le32(bad_s + moff + 1u * 16u + 0u, sns_ped_off + 8u);
            xrisp_put_le32(bad_s + moff + 1u * 16u + 12u, 64u);
            CHK(xrisp_tuning_relocate_fw_triggers(bad_s, slen, sns_base, XRISP_TUNING_KIND_SENSOR, &st) == -EBADMSG);
            free(bad_s);
        }
    }

    /* 17d: V4L2 mock 15-step capture proves DMA-copy relocation, caller immutability, & HAL meta tag 0x20/0x36/0x40. */
    {
        xrisp_cdi_raw10_opts_t opts;
        xrisp_cdi_raw10_diag_t diag;
        xrisp_cdi_session_t *sess = NULL;
        uint8_t raw[1280];
        char devp[512];

        (void)snprintf(devp, sizeof(devp), "%s/%s", tmp_dir, S9_MOCK_DEV_BASE);
        make_small_opts(&opts, sm, smlen, db_orig, dlen, sb_orig, slen);
        memcpy(db_copy, db_orig, dlen);
        memcpy(sb_copy, sb_orig, slen);

        mock_reset(true);
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, raw, sizeof(raw), &diag, NULL) == 0);
        CHK(diag.stage == XRISP_RAW10_STAGE_DONE);
        CHK(memcmp(db_orig, db_copy, dlen) == 0);
        CHK(memcmp(sb_orig, sb_copy, slen) == 0);
        CHK(diag.default_tuning_reloc_modules == 4u && diag.default_tuning_reloc_entries == 4u
            && diag.default_tuning_reloc_dedup == 0u && diag.default_tuning_reloc_ptrs == 27u);
        CHK(diag.sensor_tuning_reloc_modules == 2u && diag.sensor_tuning_reloc_entries == 3u
            && diag.sensor_tuning_reloc_dedup == 1u && diag.sensor_tuning_reloc_ptrs == 12u);
        CHK(g_m.init_def_pedcorr_entry_iova == g_m.init_def_iova + (uint64_t)def_ped_off);
        CHK(g_m.init_def_pedcorr_tt_ptr == g_m.init_def_pedcorr_entry_iova + 0x40ULL);
        CHK(g_m.init_def_pedcorr_root_ptr == g_m.init_def_pedcorr_entry_iova + 0x4cULL);
        CHK(g_m.init_def_pedcorr_l2_ptr == g_m.init_def_pedcorr_entry_iova + 0x4cULL + 24ULL);
        CHK(g_m.init_def_pedcorr_leaf_ptr == g_m.init_def_pedcorr_entry_iova + 0x4cULL + 24ULL + 48ULL);
        CHK(g_m.init_def_lsc_u64 == 0x28ULL);
        CHK(g_m.init_sns_pedcorr_entry_iova == g_m.init_sns_iova + (uint64_t)sns_ped_off);
        CHK(g_m.init_sns_pedcorr_tt_ptr == g_m.init_sns_pedcorr_entry_iova + 0x40ULL);
        CHK(g_m.init_sns_pedcorr_root_ptr == g_m.init_sns_pedcorr_entry_iova + 0x4cULL);
        CHK(g_m.meta_t20_req_id == 1ULL && g_m.meta_t20_ae_mode == 1u
            && g_m.meta_t20_ctrl_mode == 1u && g_m.meta_t20_antiband == 3u);
        CHK(g_m.meta_t20_zoom_bits == 0x3f800000u);
        CHK(g_m.meta_t20_act_w == 64u && g_m.meta_t20_act_h == 16u);
        CHK(g_m.meta_t20_fps_min == XRISP_STEP9_DEFAULT_FPS_MIN
            && g_m.meta_t20_fps_max == XRISP_STEP9_DEFAULT_FPS_MAX);
        CHK(g_m.meta_t20_crop_w == 64u && g_m.meta_t20_crop_h == 16u);
        CHK(g_m.meta_t36_w == 64u && g_m.meta_t36_h == 16u);
        CHK(g_m.meta_t40_mode == 7u);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();

        /* Corrupt ISP_PedCorr fails closed at VALIDATE with zero ALLOC_REG/MPU/IPC ioctls! */
        xrisp_put_le64(db_copy + def_ped_off + 0x38u, 0x0ULL);
        opts.default_tuning_buf = db_copy;
        mock_reset(true);
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, raw, sizeof(raw), &diag, NULL) == -EBADMSG);
        CHK(diag.stage == XRISP_RAW10_STAGE_VALIDATE);
        CHK(find_first_ev(S9_EV_ALLOC_REG, 0u, false) == -1);
        CHK(find_first_ev(S9_EV_ALLOC_MPU, 0u, false) == -1);
        CHK(find_first_ev(S9_EV_MSG_SEND, 0u, false) == -1);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();
    }

    /* 17e: xrisp_os4_build_meta_slab_ex & verify_mode_consistency tag 0x20/0x40 negative guards. */
    {
        uint8_t *slab = (uint8_t *)malloc(XRISP_OS4_META_SLAB_ALLOC_BYTES);
        size_t mlen = 0u, s4 = 0u, s5 = 0u;
        xrisp_os4_request_param_t rp;
        xrisp_ppm_ap_msg_t rmsg;
        CHK(slab != NULL);
        if (slab) {
            CHK(xrisp_os4_build_meta_slab_ex(0x41000000ULL, true, 0ULL, 1, 7, 1u, 2560u, 1920u,
                                             15, 30, slab, XRISP_OS4_META_SLAB_ALLOC_BYTES, &mlen) == -EINVAL);
            CHK(xrisp_os4_build_meta_slab_ex(0x41000000ULL, true, 1ULL, 1, 7, 1u, 0u, 1920u,
                                             15, 30, slab, XRISP_OS4_META_SLAB_ALLOC_BYTES, &mlen) == -EINVAL);
            CHK(xrisp_os4_build_meta_slab_ex(0x41000000ULL, true, 1ULL, 1, 7, 1u, 2560u, 1920u,
                                             0, 30, slab, XRISP_OS4_META_SLAB_ALLOC_BYTES, &mlen) == -EINVAL);
            CHK(xrisp_os4_build_meta_slab_ex(0x41000000ULL, true, 1ULL, 1, 7, 1u, 2560u, 1920u,
                                             30, 15, slab, XRISP_OS4_META_SLAB_ALLOC_BYTES, &mlen) == -EINVAL);
            CHK(xrisp_os4_build_meta_slab_ex(0x41000000ULL, true, 1ULL, 1, 7, 1u, 2560u, 1920u,
                                             15, 30, slab, XRISP_OS4_META_SLAB_ALLOC_BYTES, &mlen) == 0);
            CHK(xrisp_os4_meta_slot_offset(4u, &s4) == 0 && xrisp_os4_meta_slot_offset(5u, &s5) == 0);

            memset(&rp, 0, sizeof(rp));
            rp.pipe_id = 0u;
            rp.req_id = 1ULL;
            rp.cur_sensor_mode = 7;
            rp.hal_meta_iova = 0x41000000ULL;
            rp.fw_meta_iova = 0x41020000ULL;
            rp.ext_buf_cnt = 1u;
            rp.ext_buf_array_iova = 0x41040000ULL;
            CHK(xrisp_ppm_build_request_os4(1ULL, &rp, &rmsg) == 0);
            CHK(xrisp_os4_verify_mode_consistency(&rmsg, slab, mlen, 0x41000000ULL) == 0);

            xrisp_put_le32(slab + s4 + XRISP_OS4_META_TAG20_SLOT4_OFF + XRISP_OS4_META_TAG20_FPS_MAX_OFF, 0u);
            CHK(xrisp_os4_verify_mode_consistency(&rmsg, slab, mlen, 0x41000000ULL) == -EBADMSG);
            xrisp_put_le32(slab + s4 + XRISP_OS4_META_TAG20_SLOT4_OFF + XRISP_OS4_META_TAG20_FPS_MAX_OFF, 10u);
            CHK(xrisp_os4_verify_mode_consistency(&rmsg, slab, mlen, 0x41000000ULL) == -EBADMSG);
            xrisp_put_le32(slab + s4 + XRISP_OS4_META_TAG20_SLOT4_OFF + XRISP_OS4_META_TAG20_FPS_MAX_OFF, 30u);

            slab[s5 + XRISP_OS4_META_TAG40_SLOT5_OFF] = 2u;
            CHK(xrisp_os4_verify_mode_consistency(&rmsg, slab, mlen, 0x41000000ULL) == -EBADMSG);
            slab[s5 + XRISP_OS4_META_TAG40_SLOT5_OFF] = 7u;
            /* Out-of-bounds tag 0x32[cur_id=1] (>= slot4 count 1) rejected -EBADMSG. */
            xrisp_put_le32(slab + s5 + XRISP_OS4_META_TAG32_SLOT5_OFF + 4u, 1u);
            CHK(xrisp_os4_verify_mode_consistency(&rmsg, slab, mlen, 0x41000000ULL) == -EBADMSG);
            xrisp_put_le32(slab + s5 + XRISP_OS4_META_TAG32_SLOT5_OFF + 4u, 0u);
            CHK(xrisp_os4_verify_mode_consistency(&rmsg, slab, mlen, 0x41000000ULL) == 0);
            free(slab);
        }
    }

out:
    mock_reset(false);
    free(sb_copy);
    free(db_copy);
    free(sm);
    free(sb_orig);
    free(db_orig);
}

static void test_t18_wdma_stride_mss_cbp_and_plain16_completion(const char *tmp_dir)
{
    size_t smlen = 0u, dlen = 0u;
    uint8_t *sm = build_synth_s5kjn1_sm(1u, true, 1u, &smlen);
    uint8_t *db = build_synth_default_bin(8u, &dlen);
    xrisp_cdi_raw10_opts_t opts;
    xrisp_cdi_raw10_diag_t diag;
    xrisp_raw10_stats_t *st = (xrisp_raw10_stats_t *)calloc(1u, sizeof(*st));
    xrisp_cdi_session_t *sess = NULL;
    char devp[512];

    (void)snprintf(devp, sizeof(devp), "%s/%s", tmp_dir, S9_MOCK_DEV_BASE);
    CHK(sm && db && st);
    if (!sm || !db || !st)
        goto out;

    /* 18a: Exact pixel<->byte stride & #439 (fmt=3, px=3200 => 6400 B/row, 1497*6400=9580800) math. */
    {
        size_t b = 0u;
        uint32_t px = 0u;

        /* Reproduce #439 SMMU fault math: old bug sent fmt=3 (plain16) + plane_stride=3200 (bytes as px). */
        CHK(xrisp_os4_raw_pixels_to_byte_stride(XRISP_HAL_FMT_RAW10_UNPACKED, 3200u, &b) == 0);
        CHK(b == 6400u && (uint64_t)1497u * (uint64_t)b == 9580800ULL);

        /* Corrected packed RAW10 (fmt=2) and Plain16 unpacked (fmt=3) for 2560x1920. */
        CHK(xrisp_os4_raw_pixels_to_byte_stride(XRISP_HAL_FMT_RAW10_PACKED, 2560u, &b) == 0 && b == 3200u);
        CHK(xrisp_os4_raw_pixels_to_byte_stride(XRISP_HAL_FMT_RAW10_UNPACKED, 2560u, &b) == 0 && b == 5120u);
        CHK(xrisp_os4_raw_pixels_to_byte_stride(XRISP_HAL_FMT_RAW12_PACKED, 2560u, &b) == 0 && b == 3840u);
        CHK(xrisp_os4_raw_pixels_to_byte_stride(XRISP_HAL_FMT_RAW12_UNPACKED, 2560u, &b) == 0 && b == 5120u);
        CHK(xrisp_os4_raw_pixels_to_byte_stride(XRISP_HAL_FMT_RAW14_PACKED, 2560u, &b) == 0 && b == 4480u);
        CHK(xrisp_os4_raw_pixels_to_byte_stride(XRISP_HAL_FMT_RAW14_UNPACKED, 2560u, &b) == 0 && b == 5120u);

        /* Reverse byte_stride -> pixel_stride + round-trip exact equality for packed & padded strides. */
        CHK(xrisp_os4_raw_byte_stride_to_pixels(XRISP_HAL_FMT_RAW10_PACKED, 2560u, 3200u, &px) == 0 && px == 2560u);
        CHK(xrisp_os4_raw_byte_stride_to_pixels(XRISP_HAL_FMT_RAW10_PACKED, 2560u, 3280u, &px) == 0 && px == 2624u);
        CHK(xrisp_os4_raw_pixels_to_byte_stride(XRISP_HAL_FMT_RAW10_PACKED, px, &b) == 0 && b == 3280u);
        CHK(xrisp_os4_raw_byte_stride_to_pixels(XRISP_HAL_FMT_RAW10_PACKED, 64u, 96u, &px) == 0 && px == 76u);
        CHK(xrisp_os4_raw_pixels_to_byte_stride(XRISP_HAL_FMT_RAW10_PACKED, px, &b) == 0 && b == 96u);
        CHK(xrisp_os4_raw_byte_stride_to_pixels(XRISP_HAL_FMT_RAW10_UNPACKED, 2560u, 5120u, &px) == 0 && px == 2560u);
        CHK(xrisp_os4_raw_byte_stride_to_pixels(XRISP_HAL_FMT_RAW10_UNPACKED, 2560u, 5248u, &px) == 0 && px == 2624u);
        CHK(xrisp_os4_raw_pixels_to_byte_stride(XRISP_HAL_FMT_RAW10_UNPACKED, px, &b) == 0 && b == 5248u);

        /* Negative boundaries: bad fmt, < axi_min, unaligned 16B, > MAX_WIDTH, NULL. */
        CHK(xrisp_os4_raw_pixels_to_byte_stride(99u, 2560u, &b) == -EINVAL);
        CHK(xrisp_os4_raw_pixels_to_byte_stride(XRISP_HAL_FMT_RAW10_PACKED, 2560u, NULL) == -EINVAL);
        CHK(xrisp_os4_raw_byte_stride_to_pixels(XRISP_HAL_FMT_RAW10_UNPACKED, 2560u, 3200u, &px) == -EINVAL);
        CHK(xrisp_os4_raw_byte_stride_to_pixels(XRISP_HAL_FMT_RAW10_PACKED, 2560u, 3208u, &px) == -EINVAL);
        CHK(xrisp_os4_raw_byte_stride_to_pixels(XRISP_HAL_FMT_RAW10_UNPACKED, 2560u, 65536u, &px) == -ERANGE);
        CHK(xrisp_os4_raw_byte_stride_to_pixels(XRISP_HAL_FMT_RAW10_PACKED, 2560u, 3200u, NULL) == -EINVAL);

        /* R2-H3 & R2-L2: FE:50 ignores plane_stride for RAW14; reject plane_stride > width (-ENOTSUP) & RAW12 (-ENOTSUP). */
        {
            uint8_t pd[XRISP_OS4_PORT_DESC_SIZE];
            uint8_t cb[XRISP_OS4_CAM_BUFFER_SIZE];
            CHK(xrisp_os4_build_port_desc(XRISP_HAL_FMT_RAW14_PACKED, 4096u, 3072u, 4096u, 3072u,
                                          1u, 50u, pd, sizeof(pd)) == 0);
            CHK(xrisp_os4_build_port_desc(XRISP_HAL_FMT_RAW14_PACKED, 4096u, 3072u, 4160u, 3072u,
                                          1u, 50u, pd, sizeof(pd)) == -ENOTSUP);
            CHK(xrisp_os4_build_cam_buffer(0x10000000ULL, XRISP_HAL_FMT_RAW14_UNPACKED, 4096u, 3072u,
                                           4160u, 3072u, 1u, 50u, cb, sizeof(cb)) == -ENOTSUP);
            CHK(xrisp_os4_build_port_desc(XRISP_HAL_FMT_RAW12_PACKED, 2560u, 1920u, 2560u, 1920u,
                                          1u, 50u, pd, sizeof(pd)) == -ENOTSUP);
            CHK(xrisp_os4_build_cam_buffer(0x10000000ULL, XRISP_HAL_FMT_RAW12_PACKED, 2560u, 1920u,
                                           2560u, 1920u, 1u, 50u, cb, sizeof(cb)) == -ENOTSUP);
        }
    }

    /* 18b: 8 KiB mss_buf 4-CBP layout, full out_cap zeroing, 64B alignment & negative bounds. */
    {
        uint8_t *mbuf = (uint8_t *)malloc(XRISP_OS4_MSS_BUF_ALLOC_BYTES * 2u);
        uint64_t base = 0x40002000ULL;
        uint8_t cid;

        CHK(mbuf != NULL);
        if (mbuf) {
            CHK(xrisp_os4_build_mss_buf_for_cam(0ULL, 1u, mbuf, XRISP_OS4_MSS_BUF_ALLOC_BYTES) == -EINVAL);
            CHK(xrisp_os4_build_mss_buf_for_cam(base + 8ULL, 1u, mbuf, XRISP_OS4_MSS_BUF_ALLOC_BYTES) == -EINVAL);
            CHK(xrisp_os4_build_mss_buf_for_cam(base, 4u, mbuf, XRISP_OS4_MSS_BUF_ALLOC_BYTES) == -ERANGE);
            CHK(xrisp_os4_build_mss_buf_for_cam(base, 1u, mbuf, XRISP_OS4_MSS_BUF_ALLOC_BYTES - 1u) == -ENOSPC);
            CHK(xrisp_os4_build_mss_buf_for_cam(UINT64_MAX - 63ULL, 1u, mbuf,
                                                XRISP_OS4_MSS_BUF_ALLOC_BYTES) == -EOVERFLOW);

            /* R2-L1: Passing larger out_cap clears entire caller buffer including tail past 8192 B. */
            memset(mbuf, 0xcc, XRISP_OS4_MSS_BUF_ALLOC_BYTES * 2u);
            CHK(xrisp_os4_build_mss_buf_for_cam(base, 1u, mbuf, XRISP_OS4_MSS_BUF_ALLOC_BYTES * 2u) == 0);
            {
                size_t ti;
                bool tail_zero = true;
                for (ti = XRISP_OS4_MSS_BUF_ALLOC_BYTES; ti < XRISP_OS4_MSS_BUF_ALLOC_BYTES * 2u; ++ti) {
                    if (mbuf[ti] != 0u) { tail_zero = false; break; }
                }
                CHK(tail_zero);
            }

            for (cid = 0u; cid < XRISP_ISP_CAMERA_NUM; ++cid) {
                const uint32_t exp_t[4] = { 12u, 11u, 7u, 7u };
                const uint32_t exp_c[4] = { cid, cid, cid, 4u };
                const uint32_t exp_sz[4] = { 1024u, 1024u, 1536u, 1536u };
                uint64_t prev_end = base + XRISP_OS4_MSS_RING_BASE_OFF;
                uint32_t k;

                CHK(xrisp_os4_build_mss_buf_for_cam(base, cid, mbuf, XRISP_OS4_MSS_BUF_ALLOC_BYTES) == 0);
                CHK(xrisp_get_le32(mbuf + 0x00u) == XRISP_OS4_MSS_BUF_ALLOC_BYTES);
                CHK(xrisp_get_le32(mbuf + 0x04u) == 4u);
                CHK(xrisp_get_le64(mbuf + 0x10u) == base + 0x40u);
                CHK(xrisp_get_le32(mbuf + 0x18u) == 0x100u);
                CHK(xrisp_get_le64(mbuf + 0x28u) == base + 0x140u);
                CHK(xrisp_get_le32(mbuf + 0x30u) == 0x800u);
                for (k = 0u; k < 4u; ++k) {
                    const uint8_t *ce = mbuf + 0x40u + (size_t)k * 64u;
                    uint64_t riova = xrisp_get_le64(ce + 0x10u);
                    uint32_t dtot = xrisp_get_le32(ce + 0x24u);
                    CHK(xrisp_get_le32(ce + 0x00u) == exp_t[k]);
                    CHK(xrisp_get_le32(ce + 0x04u) == exp_c[k]);
                    CHK(xrisp_get_le32(ce + 0x08u) == 1u);
                    CHK((riova & 63ULL) == 0u && riova == prev_end);
                    CHK(xrisp_get_le32(ce + 0x20u) == 64u && dtot == exp_sz[k]);
                    CHK(xrisp_get_le32(ce + 0x30u) == 0u && xrisp_get_le32(ce + 0x34u) == 0u);
                    CHK(ce[0x38u] == 1u);
                    prev_end = riova + dtot;
                }
                CHK(prev_end == base + XRISP_OS4_MSS_USED_BYTES);
            }
            free(mbuf);
        }
    }

    /* 18c: Plain16 (hal_fmt=3) V4L2 capture across LSB, MSB<<6, full-16, and R2-H1 dark MSB (0..15)<<6. */
    {
        uint8_t p16mode;
        for (p16mode = 0u; p16mode <= 3u; ++p16mode) {
            uint8_t raw[2048];
            mock_reset(true);
            g_m.cfg_pipe_id = 17u; /* Non-zero pipe_id at 0x03 +59 must NEVER fail! */
            g_m.cfg_fill_plain16_mode = p16mode;
            make_small_opts(&opts, sm, smlen, db, dlen, NULL, 0u);
            opts.hal_fmt = XRISP_HAL_FMT_RAW10_UNPACKED;
            opts.stride_bytes = 0u; /* Auto -> 64 * 2 = 128 B/row, 2048 B total */

            CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
            CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, raw, sizeof(raw), &diag, st) == 0);
            CHK(diag.hal_fmt == XRISP_HAL_FMT_RAW10_UNPACKED);
            CHK(diag.pixel_stride == 64u && diag.stride_bytes == 128u && diag.frame_bytes == 2048u);
            CHK(diag.pipe_id == 17u && diag.request_done_pipe_id == 17u
                && diag.request_done_status == 0u);
            CHK(g_m.cambuf_fmt == 3u && g_m.cambuf_stride == 64u && g_m.cambuf_size == 2048u);
            CHK(g_m.hw_wdma_hstride_bytes == 128u && g_m.hw_wdma_write_bytes == 2048ULL);
            CHK(g_m.smmu_event_0x10 == 0u);
            CHK(st->non_trivial == 1u && st->pixel_count == 64u * 16u);
            if (p16mode == 0u) {
                CHK(st->sample_bits == 10u && st->msb_shift == 0u
                    && st->plain16_align_ambiguous == 0u && st->max_val <= 1023u);
            } else if (p16mode == 1u) {
                CHK(st->sample_bits == 10u && st->msb_shift == 6u
                    && st->plain16_align_ambiguous == 0u && st->max_val <= 1023u);
            } else if (p16mode == 2u) {
                CHK(st->sample_bits == 16u && st->msb_shift == 0u
                    && st->plain16_align_ambiguous == 0u && st->max_val > 1023u);
            } else {
                /* R2-H1: dark MSB frame (0..15)<<6 flags ambiguity in AUTO mode. */
                CHK(st->sample_bits == 10u && st->msb_shift == 0u
                    && st->plain16_align_ambiguous == 1u && st->max_val == 960u);
            }
            xrisp_cdi_destroy(sess);
            assert_clean_release_order();
        }
        /* Explicit XRISP_PLAIN16_ALIGN_MSB resolves dark MSB frame (0..15)<<6 without 64x inflation. */
        {
            uint8_t raw[2048];
            mock_reset(true);
            g_m.cfg_pipe_id = 17u;
            g_m.cfg_fill_plain16_mode = 3u;
            make_small_opts(&opts, sm, smlen, db, dlen, NULL, 0u);
            opts.hal_fmt = XRISP_HAL_FMT_RAW10_UNPACKED;
            opts.plain16_align = XRISP_PLAIN16_ALIGN_MSB;
            opts.stride_bytes = 0u;
            CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
            CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, raw, sizeof(raw), &diag, st) == 0);
            CHK(st->sample_bits == 10u && st->msb_shift == 6u
                && st->plain16_align_ambiguous == 0u && st->min_val == 0u && st->max_val == 15u);
            xrisp_cdi_destroy(sess);
            assert_clean_release_order();
        }
    }

    /* 18d: R2-H2 padded packed RAW10 stride (width=64, stride=96 -> hbeat=80, tail 16B stays 0x5a) + width=60. */
    {
        uint8_t raw[1536];
        size_t bx;
        mock_reset(true);
        g_m.cfg_pipe_id = 11u;
        make_small_opts(&opts, sm, smlen, db, dlen, NULL, 0u);
        opts.hal_fmt = XRISP_HAL_FMT_RAW10_PACKED;
        opts.stride_bytes = 96u;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, raw, sizeof(raw), &diag, st) == 0);
        CHK(diag.pixel_stride == 76u && diag.stride_bytes == 96u && diag.frame_bytes == 1536u);
        CHK(g_m.cambuf_stride == 76u && g_m.cambuf_size == 1536u
            && g_m.hw_wdma_hstride_bytes == 96u && g_m.smmu_event_0x10 == 0u);
        /* Verify row-tail padding [80..96) stayed 0x5a AND active-span dma_overwritten == 1! */
        for (bx = 80u; bx < 96u; ++bx)
            CHK(raw[bx] == XRISP_STEP9_RAW_SENTINEL_BYTE);
        CHK(st->sentinel_total == 80ULL * 16ULL && st->sentinel_changed == 80ULL * 16ULL);
        CHK(st->dma_overwritten == 1u && st->sentinel_changed_pct > 99.9);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();

        /* Non-16B-multiple width (width=60 -> min 75B -> axi 80B, plane_stride=60 px) works cleanly. */
        mock_reset(true);
        make_small_opts(&opts, sm, smlen, db, dlen, NULL, 0u);
        opts.width = 60u;
        opts.height = 16u;
        opts.stride_bytes = 0u;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, raw, 1280u, &diag, st) == 0);
        CHK(diag.pixel_stride == 60u && diag.stride_bytes == 80u && diag.frame_bytes == 1280u);
        CHK(st->dma_overwritten == 1u && g_m.smmu_event_0x10 == 0u);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();
    }

    /* 18e: 0x03 REQUEST_DONE wrong pipe_id, buf_cnt==0 (-EPROTO), and R2-M1 non-zero pipe_id flush 0x03(+59==0). */
    {
        mock_reset(true);
        g_m.cfg_pipe_id = 9u;
        g_m.inj_req_done_bad_pipe_id = true;
        make_small_opts(&opts, sm, smlen, db, dlen, NULL, 0u);
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EPROTO);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();

        mock_reset(true);
        g_m.cfg_pipe_id = 9u;
        g_m.inj_req_done_zero_buf_cnt = true;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EPROTO);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();

        /* R2-M1: Non-zero pipe_id=17 where req_id mismatch aborts into FLUSH and ppl_flush_done_proc emits 0x03(+59=0). */
        mock_reset(true);
        g_m.cfg_pipe_id = 17u;
        g_m.inj_req_mode = 1u; /* bad req_id -> enters teardown with inflight_req_msg_id != 0 */
        g_m.inj_flush_emit_inflight = true;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EPROTO);
        CHK(diag.flush_sent == 1u && diag.stream_off_sent == 1u
            && diag.destroy_pipe_sent == 1u && diag.close_sent == 1u
            && diag.teardown_ipc_first_err == 0);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();
    }

    /* 18f: Direct Plain16 unpacker (AUTO/LSB/MSB/RAW16, zero/sat/dark), strided stats & 16-bit DNG validation. */
    {
        uint8_t src[8 * 2];
        uint16_t dst[8];
        uint8_t bits = 0u, shift = 0u, ambig = 0u;
        uint16_t hi[4] = { 0u, 10000u, 20000u, 65535u };
        size_t i;

        /* All-zero Plain16 frame: AUTO -> 10-bit, shift=0, NOT ambiguous. */
        memset(src, 0, sizeof(src));
        CHK(xrisp_raw10_unpack_by_hal_fmt_ex(src, sizeof(src), XRISP_HAL_FMT_RAW10_UNPACKED,
                                             XRISP_PLAIN16_ALIGN_AUTO, 4u, 2u, 0u, dst, 8u,
                                             &bits, &shift, &ambig) == 0);
        CHK(bits == 10u && shift == 0u && ambig == 0u);

        /* All-saturated 10-bit MSB (1023<<6): AUTO -> 10-bit, shift=6, dst=1023. */
        for (i = 0u; i < 8u; ++i)
            xrisp_put_le16(src + i * 2u, (uint16_t)(1023u << 6u));
        CHK(xrisp_raw10_unpack_by_hal_fmt_ex(src, sizeof(src), XRISP_HAL_FMT_RAW10_UNPACKED,
                                             XRISP_PLAIN16_ALIGN_AUTO, 4u, 2u, 0u, dst, 8u,
                                             &bits, &shift, &ambig) == 0);
        CHK(bits == 10u && shift == 6u && ambig == 0u && dst[0] == 1023u);
        /* Explicit LSB rejects > 1023 with -ERANGE; explicit RAW16 keeps 65472 unshifted. */
        CHK(xrisp_raw10_unpack_by_hal_fmt_ex(src, sizeof(src), XRISP_HAL_FMT_RAW10_UNPACKED,
                                             XRISP_PLAIN16_ALIGN_LSB, 4u, 2u, 0u, dst, 8u,
                                             &bits, &shift, &ambig) == -ERANGE);
        CHK(xrisp_raw10_unpack_by_hal_fmt_ex(src, sizeof(src), XRISP_HAL_FMT_RAW10_UNPACKED,
                                             XRISP_PLAIN16_ALIGN_RAW16, 4u, 2u, 0u, dst, 8u,
                                             &bits, &shift, &ambig) == 0);
        CHK(bits == 16u && shift == 0u && dst[0] == (uint16_t)(1023u << 6u));

        for (i = 0u; i < 8u; ++i)
            xrisp_put_le16(src + i * 2u, (uint16_t)((100u + i * 10u) << 6u));
        CHK(xrisp_raw16_unpack_le(src, sizeof(src), 4u, 2u, 0u, dst, 8u) == 0);
        CHK(dst[0] == (100u << 6u) && dst[7] == (170u << 6u));
        CHK(xrisp_raw16_unpack_le(src, sizeof(src) - 1u, 4u, 2u, 0u, dst, 8u) == -EBADMSG);
        CHK(xrisp_raw16_unpack_le(src, sizeof(src), 4u, 2u, 0u, dst, 7u) == -ENOSPC);

        CHK(xrisp_raw10_unpack_by_hal_fmt(src, sizeof(src), XRISP_HAL_FMT_RAW10_UNPACKED,
                                          4u, 2u, 0u, dst, 8u, &bits, &shift) == 0);
        CHK(bits == 10u && shift == 6u && dst[0] == 100u && dst[7] == 170u);
        CHK(xrisp_raw10_unpack_by_hal_fmt(src, sizeof(src), 99u, 4u, 2u, 0u, dst, 8u, &bits, &shift) == -ENOTSUP);
        CHK(xrisp_raw10_unpack_by_hal_fmt_ex(src, sizeof(src), XRISP_HAL_FMT_RAW10_UNPACKED, 9u,
                                             4u, 2u, 0u, dst, 8u, &bits, &shift, &ambig) == -EINVAL);

        CHK(xrisp_raw_compute_stats_bits(hi, 2u, 2u, 16u, 0u, NULL, 0u, 0u, st) == 0);
        CHK(st->sample_bits == 16u && st->min_val == 0u && st->max_val == 65535u
            && st->saturated_count == 1u && st->variance > 500000000.0);
        CHK(xrisp_raw_compute_stats_bits(hi, 2u, 2u, 10u, 0u, NULL, 0u, 0u, st) == -ERANGE);
        CHK(st->pixel_count == 0u);
        CHK(xrisp_raw_compute_stats_bits(hi, 2u, 2u, 11u, 0u, NULL, 0u, 0u, st) == -EINVAL);
        CHK(xrisp_raw_compute_stats_strided(hi, 2u, 2u, 16u, 0u, src, sizeof(src),
                                            8u, 12u, 0x5au, st) == -EINVAL);

        /* R2-M2: Full 16-bit DNG encode + validate roundtrip. */
        {
            xrisp_dng_meta_t dm;
            xrisp_dng_summary_t ds;
            size_t dng_sz = 0u, dng_out = 0u;
            uint8_t dng_buf[2048];
            memset(&dm, 0, sizeof(dm));
            dm.width = 2u;
            dm.height = 2u;
            dm.raw_bits = 16u;
            dm.bayer_order = XRISP_BAYER_GRBG;
            dm.black_level = 4096u;
            CHK(xrisp_dng_calc_size(&dm, &dng_sz) == 0 && dng_sz <= sizeof(dng_buf));
            CHK(xrisp_dng_encode(&dm, hi, 4u, dng_buf, sizeof(dng_buf), &dng_out) == 0);
            CHK(xrisp_dng_validate(dng_buf, dng_out, &ds) == 0);
            CHK(ds.white_level == 65535u && ds.black_level == 4096u && ds.bits_per_sample == 16u);
        }
    }

out:
    mock_reset(false);
    free(st);
    free(db);
    free(sm);
}

typedef struct s10_mode_spec {
    uint32_t width;
    uint32_t height;
    uint32_t bit_depth;
    uint32_t mipi_dt;
    uint32_t cfa;
    double   fps;
} s10_mode_spec_t;

static uint8_t *build_synth_step10_sm(uint8_t cam_id, uint32_t addr8,
                                      uint32_t chip_reg, uint32_t chip_id,
                                      uint32_t ee_bus_type, uint32_t ee_start_addr,
                                      uint32_t ee_raw_bytes,
                                      bool has_ois, const char *ois_name,
                                      uint32_t ois_mode, uint32_t ois_fw_flag,
                                      const s10_mode_spec_t *modes, uint32_t mode_cnt,
                                      size_t *out_len)
{
    const size_t s0 = 0x0080u;
    const size_t s1 = 0x0100u;
    const size_t s2 = 0x0400u;
    const size_t s3 = 0x0500u;
    const size_t s4 = 0x0900u;
    const size_t s5 = 0x0a00u;
    const size_t s6 = 0x0c00u;
    const size_t s7 = 0x1000u;
    const size_t init_off = 0x8000u;
    const size_t init_reg_arr = 0x8300u;
    const size_t res_off = 0x8360u;
    const size_t m0_off = 0x8380u;
    const size_t mode_stride = (size_t)XRISP_SENSORMOD_S7_MODE_HDR_BYTES
                             + (size_t)XRISP_SENSORMOD_S7_MODE_REG_ENTRY_BYTES;
    size_t s7_need = (mode_cnt > 0u) ? (m0_off + (size_t)mode_cnt * mode_stride + 64u) : 0x9000u;
    size_t total = s7 + s7_need;
    uint8_t *buf = (uint8_t *)calloc(1u, total);
    uint32_t pu_off = (uint32_t)(s7 + XRISP_SENSORMOD_S7_POWER_UP_OFF);
    uint32_t pd_off = (uint32_t)(s7 + XRISP_SENSORMOD_S7_POWER_DOWN_OFF);
    uint32_t pu_cnt = (cam_id == 3u) ? 6u : 7u;
    uint32_t i;

    if (!buf)
        return NULL;
    memcpy(buf, XRISP_SENSORMOD_MAGIC, sizeof(XRISP_SENSORMOD_MAGIC) - 1u);
    xrisp_put_le32(buf + 0x20u, 1u);
    xrisp_put_le32(buf + 0x2cu, 5u);
    xrisp_put_le32(buf + 0x30u + 0u * 4u, (uint32_t)s0);
    xrisp_put_le32(buf + 0x30u + 1u * 4u, (uint32_t)s1);
    xrisp_put_le32(buf + 0x30u + 2u * 4u, (uint32_t)s2);
    if (has_ois)
        xrisp_put_le32(buf + 0x30u + 3u * 4u, (uint32_t)s3);
    xrisp_put_le32(buf + 0x30u + 4u * 4u, (uint32_t)s4);
    xrisp_put_le32(buf + 0x30u + 5u * 4u, (uint32_t)s5);
    xrisp_put_le32(buf + 0x30u + 6u * 4u, (uint32_t)s6);
    xrisp_put_le32(buf + 0x30u + 7u * 4u, (uint32_t)s7);

    /* slot[1] EEPROM metadata (+ optional cam3 symmetric BOB2 power sequence). */
    xrisp_put_le32(buf + s1 + XRISP_SENSORMOD_S1_ADDR_TYPE_OFF, 2u);
    xrisp_put_le32(buf + s1 + XRISP_SENSORMOD_S1_FREQ_MODE_OFF, 3u);
    xrisp_put_le32(buf + s1 + XRISP_SENSORMOD_S1_BUS_TYPE_OFF, ee_bus_type);
    xrisp_put_le32(buf + s1 + XRISP_SENSORMOD_S1_BUS_ID_OFF, (uint32_t)cam_id);
    xrisp_put_le32(buf + s1 + XRISP_SENSORMOD_S1_MEM_MAP_CNT_OFF, 1u);
    xrisp_put_le32(buf + s1 + XRISP_SENSORMOD_S1_START_ADDR_OFF, ee_start_addr);
    xrisp_put_le32(buf + s1 + XRISP_SENSORMOD_S1_EEPROM_SIZE_OFF, ee_raw_bytes);
    if (cam_id == 3u) {
        xrisp_put_le32(buf + s1 + 0x64u, 2u);
        xrisp_put_le32(buf + s1 + 0x68u + 0u, XRISP_SEQ_CAMIO);
        xrisp_put_le32(buf + s1 + 0x68u + 4u, 1u);
        xrisp_put_le32(buf + s1 + 0x68u + 8u, 5u);
        xrisp_put_le32(buf + s1 + 0x74u + 0u, XRISP_SEQ_BOB2);
        xrisp_put_le32(buf + s1 + 0x74u + 4u, 1u);
        xrisp_put_le32(buf + s1 + 0x74u + 8u, 5u);
        xrisp_put_le32(buf + s1 + 0x11cu, 2u);
        xrisp_put_le32(buf + s1 + 0x120u + 0u, XRISP_SEQ_BOB2);
        xrisp_put_le32(buf + s1 + 0x120u + 4u, 0u);
        xrisp_put_le32(buf + s1 + 0x120u + 8u, 1u);
        xrisp_put_le32(buf + s1 + 0x12cu + 0u, XRISP_SEQ_CAMIO);
        xrisp_put_le32(buf + s1 + 0x12cu + 4u, 0u);
        xrisp_put_le32(buf + s1 + 0x12cu + 8u, 1u);
    }

    if (has_ois) {
        if (ois_name)
            (void)snprintf((char *)(buf + s3 + XRISP_SENSORMOD_S3_NAME_OFF),
                           XRISP_SENSORMOD_S3_NAME_LEN, "%s", ois_name);
        xrisp_put_le32(buf + s3 + XRISP_SENSORMOD_S3_OIS_MODE_OFF, ois_mode);
        xrisp_put_le32(buf + s3 + XRISP_SENSORMOD_S3_FREQ_MODE_OFF, 3u);
        xrisp_put_le32(buf + s3 + XRISP_SENSORMOD_S3_BUS_TYPE_OFF, 0u);
        xrisp_put_le32(buf + s3 + XRISP_SENSORMOD_S3_OIS_FW_FLAG_OFF, ois_fw_flag);
    }

    xrisp_put_le32(buf + s5 + XRISP_SENSORMOD_S5_CAM_ID_OFF, (uint32_t)cam_id);
    /* Write non-zero ASCII name at s7+0x00 to exercise R2-A init_off==0 guard. */
    (void)snprintf((char *)(buf + s7), 32u, "synth_cam%u_sensor", (unsigned)cam_id);
    xrisp_put_le32(buf + s7 + XRISP_SENSORMOD_S7_SLAVE_ADDR_OFF, addr8);
    xrisp_put_le32(buf + s7 + XRISP_SENSORMOD_S7_CHIP_ID_REG_OFF, chip_reg);
    xrisp_put_le32(buf + s7 + XRISP_SENSORMOD_S7_CHIP_ID_OFF, chip_id);
    xrisp_put_le32(buf + s7 + XRISP_SENSORMOD_S7_FREQ_MODE_OFF, 3u);
    xrisp_put_le32(buf + s7 + XRISP_SENSORMOD_S7_BUS_TYPE_OFF, ee_bus_type);
    xrisp_put_le32(buf + s7 + XRISP_SENSORMOD_S7_BUS_ID_OFF, (uint32_t)cam_id);

    /* Valid power sequences (6 steps on cam 3 front, 7 steps on cam 0/1/2 rear). */
    {
        const uint32_t pu_rear[7][3] = {
            { XRISP_SEQ_BOB2,  1u, 2u },
            { XRISP_SEQ_CAMIO, 1u, 2u },
            { XRISP_SEQ_DVDD,  1u, 2u },
            { XRISP_SEQ_AVDD,  1u, 2u },
            { XRISP_SEQ_AF,    1u, 2u },
            { XRISP_SEQ_RESET, 1u, 5u },
            { XRISP_SEQ_MCLK,  XRISP_SENSOR_MCLK_19P2_HZ, 5u }
        };
        const uint32_t pd_rear[7][3] = {
            { XRISP_SEQ_MCLK,  0u, 0u },
            { XRISP_SEQ_RESET, 0u, 1u },
            { XRISP_SEQ_AF,    0u, 0u },
            { XRISP_SEQ_AVDD,  0u, 1u },
            { XRISP_SEQ_DVDD,  0u, 1u },
            { XRISP_SEQ_CAMIO, 0u, 0u },
            { XRISP_SEQ_BOB2,  0u, 0u }
        };
        const uint32_t pu_front[6][3] = {
            { XRISP_SEQ_CAMIO, 1u, 2u },
            { XRISP_SEQ_AVDD,  1u, 2u },
            { XRISP_SEQ_DVDD,  1u, 2u },
            { XRISP_SEQ_BOB1, 1u, 6u },
            { XRISP_SEQ_MCLK,  XRISP_SENSOR_MCLK_19P2_HZ, 6u },
            { XRISP_SEQ_RESET, 1u, 9u }
        };
        const uint32_t pd_front[6][3] = {
            { XRISP_SEQ_RESET, 0u, 1u },
            { XRISP_SEQ_MCLK,  0u, 0u },
            { XRISP_SEQ_BOB1, 0u, 0u },
            { XRISP_SEQ_DVDD,  0u, 0u },
            { XRISP_SEQ_AVDD,  0u, 0u },
            { XRISP_SEQ_CAMIO, 0u, 1u }
        };
        xrisp_put_le32(buf + pu_off, pu_cnt);
        xrisp_put_le32(buf + pd_off, pu_cnt);
        for (i = 0u; i < pu_cnt; ++i) {
            const uint32_t *u = (cam_id == 3u) ? pu_front[i] : pu_rear[i];
            const uint32_t *d = (cam_id == 3u) ? pd_front[i] : pd_rear[i];
            xrisp_put_le32(buf + pu_off + 4u + i * 12u + 0u, u[0]);
            xrisp_put_le32(buf + pu_off + 4u + i * 12u + 4u, u[1]);
            xrisp_put_le32(buf + pu_off + 4u + i * 12u + 8u, u[2]);
            xrisp_put_le32(buf + pd_off + 4u + i * 12u + 0u, d[0]);
            xrisp_put_le32(buf + pd_off + 4u + i * 12u + 4u, d[1]);
            xrisp_put_le32(buf + pd_off + 4u + i * 12u + 8u, d[2]);
        }
    }

    if (mode_cnt > 0u && modes != NULL) {
        size_t res_off_pos = init_reg_arr + 2u * (size_t)XRISP_SENSORMOD_S7_MODE_REG_ENTRY_BYTES;
        xrisp_put_le32(buf + s7 + XRISP_SENSORMOD_I2C_RELOC_OFF1_POS, (uint32_t)init_off);
        xrisp_put_le32(buf + s7 + init_off + XRISP_SENSORMOD_S7_INIT_REG_CNT_OFF, 2u);
        xrisp_put_le32(buf + s7 + init_off + XRISP_SENSORMOD_S7_INIT_REG_ARR_OFF,
                       (uint32_t)init_reg_arr);
        xrisp_put_le32(buf + s7 + res_off_pos, (uint32_t)res_off);
        xrisp_put_le32(buf + s7 + res_off + 4u, mode_cnt);
        xrisp_put_le32(buf + s7 + res_off + 8u, (uint32_t)m0_off);

        for (i = 0u; i < mode_cnt; ++i) {
            uint8_t *m = buf + s7 + m0_off + (size_t)i * mode_stride;
            uint8_t *st0 = m + XRISP_SENSORMOD_S7_MODE_STREAM0_OFF;
            uint64_t fps_bits = 0u;
            memcpy(&fps_bits, &modes[i].fps, sizeof(fps_bits));
            xrisp_put_le32(m + XRISP_SENSORMOD_S7_MODE_LANES_OFF, 4u);
            xrisp_put_le32(m + XRISP_SENSORMOD_S7_MODE_MIPI_RATE_OFF, 2400000000u);
            xrisp_put_le64(m + XRISP_SENSORMOD_S7_MODE_FPS_OFF, fps_bits);
            xrisp_put_le32(m + XRISP_SENSORMOD_S7_MODE_REG_CNT_OFF, 1u);
            xrisp_put_le32(m + XRISP_SENSORMOD_S7_MODE_STREAM_CNT_OFF, 1u);
            xrisp_put_le32(st0 + 0x00u, 1u);
            xrisp_put_le32(st0 + 0x0cu, modes[i].mipi_dt);
            xrisp_put_le32(st0 + 0x18u, modes[i].width);
            xrisp_put_le32(st0 + 0x1cu, modes[i].height);
            xrisp_put_le32(st0 + 0x20u, modes[i].bit_depth);
            xrisp_put_le32(m + XRISP_SENSORMOD_S7_MODE_CFA_OFF, modes[i].cfa);
        }
    }

    *out_len = total;
    return buf;
}

static uint8_t *build_synth_sensor_bin_sized(size_t target_bytes, size_t *out_len)
{
    const uint32_t cnt = 2u;
    const size_t map_off = 4u + (size_t)cnt * XRISP_TUNING_ENTRY_BYTES;
    const size_t map_end = map_off + (size_t)cnt * XRISP_TUNING_SENSOR_MAP_BYTES;
    size_t total = (target_bytes > map_end + 128u) ? target_bytes : (map_end + 128u);
    uint8_t *buf = (uint8_t *)calloc(1u, total);
    uint32_t i;

    if (!buf)
        return NULL;
    xrisp_put_le32(buf, cnt);
    for (i = 0u; i < cnt; ++i) {
        uint8_t *ent = buf + 4u + (size_t)i * XRISP_TUNING_ENTRY_BYTES;
        (void)snprintf((char *)ent, XRISP_TUNING_NAME_BYTES, "AEC_Large_%u", i);
        xrisp_put_le32(ent + XRISP_TUNING_NAME_BYTES, i);
        xrisp_put_le32(ent + XRISP_TUNING_NAME_BYTES + 4u, i);
    }
    xrisp_put_le32(buf + map_off + 0u, (uint32_t)map_end);
    xrisp_put_le32(buf + map_off + 12u, 64u);
    xrisp_put_le32(buf + map_off + 16u + 0u, (uint32_t)(map_end + 64u));
    xrisp_put_le32(buf + map_off + 16u + 12u, (uint32_t)(total - (map_end + 64u)));
    *out_len = total;
    return buf;
}

static bool dng_find_ascii_tag(const uint8_t *dng, size_t len, uint16_t want_tag,
                               const char *want_substr)
{
    uint32_t ifd_off;
    uint16_t cnt;
    uint16_t i;
    if (!dng || len < 16u || dng[0] != 'I' || dng[1] != 'I')
        return false;
    ifd_off = xrisp_get_le32(dng + 4u);
    if ((size_t)ifd_off + 2u > len)
        return false;
    cnt = xrisp_get_le16(dng + ifd_off);
    if ((size_t)ifd_off + 2u + (size_t)cnt * 12u > len)
        return false;
    for (i = 0u; i < cnt; ++i) {
        const uint8_t *e = dng + ifd_off + 2u + (size_t)i * 12u;
        uint16_t tag = xrisp_get_le16(e + 0u);
        uint16_t typ = xrisp_get_le16(e + 2u);
        uint32_t n = xrisp_get_le32(e + 4u);
        uint32_t voff = xrisp_get_le32(e + 8u);
        if (tag == want_tag && typ == 2u && n > 0u) {
            const char *str = (n <= 4u) ? (const char *)(e + 8u)
                                        : ((size_t)voff + (size_t)n <= len
                                               ? (const char *)(dng + voff)
                                               : NULL);
            if (str && str[n - 1u] == '\0' && strstr(str, want_substr) != NULL)
                return true;
        }
    }
    return false;
}

static void test_t19_step10_4cam_i3c_align64_ois_and_dng(const char *tmp_dir)
{
    size_t dlen = 0u;
    uint8_t *db = build_synth_default_bin(8u, &dlen);
    char devp[512];
    uint8_t *ois_49k = (uint8_t *)malloc(XRISP_OIS_SEM1217S_FW_BYTES);

    CHK(db != NULL && ois_49k != NULL);
    if (!db || !ois_49k) {
        free(db);
        free(ois_49k);
        return;
    }
    memset(ois_49k, 0x5au, XRISP_OIS_SEM1217S_FW_BYTES);
    (void)snprintf(devp, sizeof(devp), "%s/%s", tmp_dir, S9_MOCK_DEV_BASE);

    /* 19a: 4-camera profile table, per-cam opts init, and per-cam mode bounds. */
    {
        size_t pcnt = 0u;
        const xrisp_camera_raw10_profile_t *tbl = xrisp_camera_raw10_profile_table(&pcnt);
        xrisp_cdi_raw10_opts_t co;
        CHK(tbl != NULL && pcnt == 4u);
        CHK(xrisp_camera_get_raw10_profile(4u) == NULL);
        CHK(xrisp_cdi_raw10_opts_init_for_cam(&co, 4u) == -ERANGE);
        CHK(xrisp_cdi_raw10_opts_init_for_cam(NULL, 0u) == -EINVAL);

        CHK(xrisp_cdi_raw10_opts_init_for_cam(&co, 0u) == 0
            && co.cam_id == 0u && co.sensor_mode == 19
            && co.width == 2880u && co.height == 2160u && co.bayer_order == XRISP_BAYER_RGGB);
        CHK(xrisp_cdi_raw10_opts_init_for_cam(&co, 1u) == 0
            && co.cam_id == 1u && co.sensor_mode == 7
            && co.width == 2560u && co.height == 1920u && co.bayer_order == XRISP_BAYER_GRBG);
        CHK(xrisp_cdi_raw10_opts_init_for_cam(&co, 2u) == 0
            && co.cam_id == 2u && co.sensor_mode == 12
            && co.width == 1920u && co.height == 1080u && co.bayer_order == XRISP_BAYER_GRBG);
        CHK(xrisp_cdi_raw10_opts_init_for_cam(&co, 3u) == 0
            && co.cam_id == 3u && co.sensor_mode == 1
            && co.width == 3264u && co.height == 2448u && co.bayer_order == XRISP_BAYER_BGGR);

        /* Per-camera mode bounds (cam0 0..24, cam1 0..11 excl. 6, cam2 0..14, cam3 0..6). */
        CHK(xrisp_step9_validate_mode_and_port(0u, 24, 2u, 1u, 50u) == 0);
        CHK(xrisp_step9_validate_mode_and_port(0u, 25, 2u, 1u, 50u) == -ERANGE);
        CHK(xrisp_step9_validate_mode_and_port(1u, 7,  2u, 1u, 50u) == 0);
        CHK(xrisp_step9_validate_mode_and_port(1u, 6,  2u, 1u, 50u) == -ENOTSUP);
        CHK(xrisp_step9_validate_mode_and_port(1u, 12, 2u, 1u, 50u) == -ERANGE);
        CHK(xrisp_step9_validate_mode_and_port(2u, 14, 2u, 1u, 50u) == 0);
        CHK(xrisp_step9_validate_mode_and_port(2u, 15, 2u, 1u, 50u) == -ERANGE);
        CHK(xrisp_step9_validate_mode_and_port(3u, 6,  2u, 1u, 50u) == 0);
        CHK(xrisp_step9_validate_mode_and_port(3u, 7,  2u, 1u, 50u) == -ERANGE);
    }

    /* 19b: Dynamic slot[7] mode parser (valid + negative bounds + RAW14 fail-closed). */
    {
        s10_mode_spec_t c0_modes[20];
        size_t smlen = 0u;
        uint8_t *sm0;
        uint8_t *sm_nomode;
        size_t nm_len = 0u;
        uint32_t mcnt = 0u;
        xrisp_sensormodule_mode_info_t mi;
        xrisp_sensormodule_mode_info_t mlist[24];
        xrisp_cdi_raw10_opts_t opts;
        xrisp_cdi_raw10_diag_t diag;
        uint32_t k;

        for (k = 0u; k < 20u; ++k) {
            c0_modes[k].width = (k < 16u) ? 4096u : 2880u;
            c0_modes[k].height = (k < 16u) ? 3072u : 2160u;
            c0_modes[k].bit_depth = (k < 16u) ? 14u : 10u;
            c0_modes[k].mipi_dt = (k < 16u) ? XRISP_MIPI_DT_RAW14 : XRISP_MIPI_DT_RAW10;
            c0_modes[k].cfa = XRISP_BAYER_RGGB;
            c0_modes[k].fps = 30.06;
        }
        sm0 = build_synth_step10_sm(0u, 0x20u, 0x300au, 0x5650u, XRISP_BUS_TYPE_I3C, 0u, 16372u,
                                    true, "ak7323_ois", 1u, 0u, c0_modes, 20u, &smlen);
        CHK(sm0 != NULL);
        CHK(xrisp_sensormodule_get_mode_count(sm0, smlen, &mcnt) == 0 && mcnt == 20u);
        CHK(xrisp_sensormodule_parse_mode(sm0, smlen, 0u, &mi) == 0
            && mi.width == 4096u && mi.height == 3072u
            && mi.bit_depth == 14u && mi.mipi_dt == XRISP_MIPI_DT_RAW14
            && mi.cfa_order == XRISP_BAYER_RGGB && mi.fps_milli == 30060u);
        CHK(xrisp_sensormodule_parse_mode(sm0, smlen, 19u, &mi) == 0
            && mi.width == 2880u && mi.height == 2160u
            && mi.bit_depth == 10u && mi.mipi_dt == XRISP_MIPI_DT_RAW10);
        CHK(xrisp_sensormodule_parse_mode(sm0, smlen, 20u, &mi) == -ERANGE);
        CHK(xrisp_sensormodule_list_modes(sm0, smlen, mlist, 24u, &mcnt) == 0 && mcnt == 20u);
        CHK(xrisp_sensormodule_list_modes(sm0, smlen, mlist, 10u, &mcnt) == -ENOSPC);

        /* R2-A: absent mode table (init_off==0) with non-zero ASCII name at s7+0x00 -> -ENOENT. */
        sm_nomode = build_synth_step10_sm(0u, 0x20u, 0x300au, 0x5650u, XRISP_BUS_TYPE_I3C, 0u, 16372u,
                                          false, NULL, 0u, 0u, NULL, 0u, &nm_len);
        CHK(sm_nomode != NULL);
        CHK(xrisp_sensormodule_get_mode_count(sm_nomode, nm_len, &mcnt) == -ENOENT);
        CHK(xrisp_sensormodule_parse_mode(sm_nomode, nm_len, 19u, &mi) == -ENOENT);

        /* Negative bounds: self-overlapping init_off/init_reg_arr/res_off, mcnt>64, bad bit_depth/mipi_dt, reg_cnt overflow. */
        {
            uint8_t *bad = (uint8_t *)malloc(smlen);
            CHK(bad != NULL);
            memcpy(bad, sm0, smlen);
            xrisp_put_le32(bad + 0x1000u + XRISP_SENSORMOD_I2C_RELOC_OFF1_POS, 0x100u);
            CHK(xrisp_sensormodule_get_mode_count(bad, smlen, &mcnt) == -EBADMSG);

            /* init_reg_arr overlapping init_off header -> -EBADMSG. */
            memcpy(bad, sm0, smlen);
            xrisp_put_le32(bad + 0x1000u + 0x8000u + XRISP_SENSORMOD_S7_INIT_REG_ARR_OFF, 0x8004u);
            CHK(xrisp_sensormodule_get_mode_count(bad, smlen, &mcnt) == -EBADMSG);

            /* res_off overlapping init_off/init_reg_arr -> -EBADMSG. */
            memcpy(bad, sm0, smlen);
            xrisp_put_le32(bad + 0x1000u + 0x8300u + 2u * XRISP_SENSORMOD_S7_MODE_REG_ENTRY_BYTES, 0x8004u);
            CHK(xrisp_sensormodule_get_mode_count(bad, smlen, &mcnt) == -EBADMSG);

            memcpy(bad, sm0, smlen);
            xrisp_put_le32(bad + 0x1000u + 0x8360u + 4u, 65u);
            CHK(xrisp_sensormodule_get_mode_count(bad, smlen, &mcnt) == -EBADMSG);

            memcpy(bad, sm0, smlen);
            xrisp_put_le32(bad + 0x1000u + 0x8360u + 8u, 0x8364u);
            CHK(xrisp_sensormodule_get_mode_count(bad, smlen, &mcnt) == -EBADMSG);

            memcpy(bad, sm0, smlen);
            xrisp_put_le32(bad + 0x1000u + 0x8380u + XRISP_SENSORMOD_S7_MODE_REG_CNT_OFF, 0x10000000u);
            CHK(xrisp_sensormodule_parse_mode(bad, smlen, 0u, &mi) == -ERANGE);

            memcpy(bad, sm0, smlen);
            xrisp_put_le32(bad + 0x1000u + 0x8380u + XRISP_SENSORMOD_S7_MODE_STREAM0_OFF + 0x20u, 8u);
            CHK(xrisp_sensormodule_parse_mode(bad, smlen, 0u, &mi) == -EBADMSG);

            /* Contradictory mipi_dt (0x99 or 0x2b with bit_depth=14) -> -EBADMSG. */
            memcpy(bad, sm0, smlen);
            xrisp_put_le32(bad + 0x1000u + 0x8380u + XRISP_SENSORMOD_S7_MODE_STREAM0_OFF + 0x0cu, 0x99u);
            CHK(xrisp_sensormodule_parse_mode(bad, smlen, 0u, &mi) == -EBADMSG);
            memcpy(bad, sm0, smlen);
            xrisp_put_le32(bad + 0x1000u + 0x8380u + XRISP_SENSORMOD_S7_MODE_STREAM0_OFF + 0x0cu, XRISP_MIPI_DT_RAW10);
            CHK(xrisp_sensormodule_parse_mode(bad, smlen, 0u, &mi) == -EBADMSG);
            free(bad);
        }

        /* RAW14 mode[0] rejected Fail-Closed (-ENOTSUP) with diagnostic mode fields populated. */
        CHK(xrisp_cdi_raw10_opts_init_for_cam(&opts, 0u) == 0);
        opts.sensor_mode = 0;
        opts.width = 4096u;
        opts.height = 3072u;
        opts.sensormodule_buf = sm0;
        opts.sensormodule_len = smlen;
        opts.default_tuning_buf = db;
        opts.default_tuning_len = dlen;
        CHK(xrisp_cdi_step9_prepare_dry_run(&opts, &diag) == -ENOTSUP);
        CHK(diag.has_sensormod_mode_info == 1u && diag.sensormod_mode_bit_depth == 14u
            && diag.sensormod_mode_mipi_dt == XRISP_MIPI_DT_RAW14);

        /* Oversized width (> mode[19] 2880) rejected Fail-Closed (-EINVAL). */
        opts.sensor_mode = 19;
        opts.width = 4096u;
        opts.height = 2160u;
        CHK(xrisp_cdi_step9_prepare_dry_run(&opts, &diag) == -EINVAL);

        /* Valid cam 0 RAW10 mode[19] + --with-eeprom passes dry-run with align64=16384. */
        opts.width = 2880u;
        opts.height = 2160u;
        opts.with_eeprom = 1u;
        CHK(xrisp_cdi_step9_prepare_dry_run(&opts, &diag) == 0);
        CHK(diag.eeprom_raw_bytes == 16372u && diag.eeprom_read_wire_bytes == 16384u
            && diag.eeprom_read_alloc_bytes == 16384u && diag.eeprom_bus_type == XRISP_BUS_TYPE_I3C
            && diag.has_sensormod_mode_info == 1u && diag.sensormod_mode_width == 2880u);

        free(sm_nomode);
        free(sm0);
    }

    /* 19c: DW I3C 0x10000 overflow guard + align64 in ISP_INIT & V4L2 capture-raw10. */
    {
        xrisp_os4_init_slot_t ic;
        xrisp_ppm_ap_msg_t msg;
        memset(&ic, 0, sizeof(ic));
        ic.cam_id = 3u;
        ic.cam_module_en = 1u;
        ic.iqm_en = 1u;
        ic.eeprom_write_iova = 0x40010000ULL;
        ic.eeprom_write_size = XRISP_EEPROM_WRITE_WIRE_BYTES;
        ic.eeprom_read_iova  = 0x40040000ULL;
        ic.eeprom_read_size  = 8128u;
        ic.sensor_bin_iova   = 0x40080000ULL;
        ic.sensor_bin_size   = 4096u;
        ic.default_tuning_iova = 0x40100000ULL;
        ic.default_tuning_size = 4096u;

        /* Valid cam 3 I3C align64 8128 B succeeds. */
        CHK(xrisp_ppm_build_init_os4_ex(1ULL, &ic, XRISP_BUS_TYPE_I3C, 0u, &msg) == 0);
        /* DW I3C 0x10000 -> 0 wrap MUST fail -EOVERFLOW. */
        ic.eeprom_read_size = 0x10000u;
        CHK(xrisp_ppm_build_init_os4_ex(1ULL, &ic, XRISP_BUS_TYPE_I3C, 0u, &msg) == -EOVERFLOW);
        CHK(xrisp_ppm_build_init_os4(1ULL, &ic, &msg) == -EOVERFLOW);
        /* Unaligned raw 8108 B rejected -EINVAL. */
        ic.eeprom_read_size = 8108u;
        CHK(xrisp_ppm_build_init_os4_ex(1ULL, &ic, XRISP_BUS_TYPE_I3C, 0u, &msg) == -EINVAL);
        /* cam 2 start=0xc000 + 0x4000 == 0x10000 exact OK; +0x4040 wraps -> -EOVERFLOW. */
        ic.cam_id = 2u;
        ic.eeprom_read_size = 0x4000u;
        CHK(xrisp_ppm_build_init_os4_ex(1ULL, &ic, XRISP_BUS_TYPE_I2C, 0xc000u, &msg) == 0);
        ic.eeprom_read_size = 0x4040u;
        CHK(xrisp_ppm_build_init_os4_ex(1ULL, &ic, XRISP_BUS_TYPE_I2C, 0xc000u, &msg) == -EOVERFLOW);
        /* eeprom_write_size < 115776 rejected -EINVAL; unaligned ois_fw_size rejected -EINVAL. */
        ic.eeprom_read_size = 0x4000u;
        ic.eeprom_write_size = 115712u;
        CHK(xrisp_ppm_build_init_os4_ex(1ULL, &ic, XRISP_BUS_TYPE_I2C, 0xc000u, &msg) == -EINVAL);
        ic.eeprom_write_size = XRISP_EEPROM_WRITE_WIRE_BYTES;
        ic.ois_fw_iova = 0x40200000ULL;
        ic.ois_fw_size = XRISP_OIS_SEM1217S_FW_BYTES - 1u;
        CHK(xrisp_ppm_build_init_os4_ex(1ULL, &ic, XRISP_BUS_TYPE_I2C, 0xc000u, &msg) == -EINVAL);
        ic.ois_fw_size = XRISP_OIS_SEM1217S_FW_BYTES;
        CHK(xrisp_ppm_build_init_os4_ex(1ULL, &ic, XRISP_BUS_TYPE_I2C, 0xc000u, &msg) == 0);
        /* 6-way IOVA overlap (ois_fw overlapping default_tuning) rejected -EINVAL. */
        ic.ois_fw_iova = ic.default_tuning_iova;
        CHK(xrisp_ppm_build_init_os4_ex(1ULL, &ic, XRISP_BUS_TYPE_I2C, 0xc000u, &msg) == -EINVAL);

        /* Negative capture-raw10 --with-eeprom DW I3C 0x10000 overflow on cam 0 and cam 3. */
        {
            s10_mode_spec_t m3[2] = {
                { 3264u, 2448u, 10u, XRISP_MIPI_DT_RAW10, XRISP_BAYER_BGGR, 30.05 },
                { 3264u, 2448u, 10u, XRISP_MIPI_DT_RAW10, XRISP_BAYER_BGGR, 30.05 }
            };
            size_t ov_len = 0u;
            uint8_t *sm_ov = build_synth_step10_sm(3u, 0x20u, 0x300bu, 0x3242u,
                                                   XRISP_BUS_TYPE_I3C, 0u, 65536u,
                                                   false, NULL, 0u, 0u, m3, 2u, &ov_len);
            xrisp_cdi_raw10_opts_t opts;
            xrisp_cdi_raw10_diag_t diag;
            CHK(sm_ov != NULL);
            CHK(xrisp_cdi_raw10_opts_init_for_cam(&opts, 3u) == 0);
            opts.width = 64u;
            opts.height = 16u;
            opts.with_eeprom = 1u;
            opts.sensormodule_buf = sm_ov;
            opts.sensormodule_len = ov_len;
            opts.default_tuning_buf = db;
            opts.default_tuning_len = dlen;
            CHK(xrisp_cdi_step9_prepare_dry_run(&opts, &diag) == -EOVERFLOW);
            CHK(diag.validate_err_kind == XRISP_RAW10_VERR_EEPROM_OVERFLOW
                && diag.eeprom_raw_bytes == 65536u
                && diag.eeprom_bus_type == XRISP_BUS_TYPE_I3C
                && diag.expected_chip_id == 0x3242u);

            /* Pixel overflow (>32M px) with with_eeprom=1 MUST classify as FRAME_OVERFLOW, not EEPROM! */
            opts.width = 8192u;
            opts.height = 6144u;
            CHK(xrisp_cdi_step9_prepare_dry_run(&opts, &diag) == -EOVERFLOW);
            CHK(diag.validate_err_kind == XRISP_RAW10_VERR_FRAME_OVERFLOW);

            /* Missing slot[1] with with_eeprom=1 MUST classify as EEPROM_MISSING (-ENOENT). */
            opts.width = 64u;
            opts.height = 16u;
            xrisp_put_le32(sm_ov + 0x30u + XRISP_SMSLOT_EEPROM * 4u, 0u);
            CHK(xrisp_cdi_step9_prepare_dry_run(&opts, &diag) == -ENOENT);
            CHK(diag.validate_err_kind == XRISP_RAW10_VERR_EEPROM_MISSING);
            free(sm_ov);
        }
    }

    /* 19d + 19e: V4L2 --wrap cam 2 OIS 49,152 B exact wire pass-through + cam 3 align64 8128 B + BOB2 7/7. */
    {
        s10_mode_spec_t m2[15];
        s10_mode_spec_t m3[2] = {
            { 3264u, 2448u, 10u, XRISP_MIPI_DT_RAW10, XRISP_BAYER_BGGR, 30.05 },
            { 3264u, 2448u, 10u, XRISP_MIPI_DT_RAW10, XRISP_BAYER_BGGR, 30.05 }
        };
        size_t sm2_len = 0u, sm3_len = 0u;
        uint8_t *sm2;
        uint8_t *sm3;
        xrisp_cdi_raw10_opts_t opts;
        xrisp_cdi_raw10_diag_t diag;
        xrisp_cdi_session_t *sess = NULL;
        uint8_t raw[1280];
        uint32_t k;

        for (k = 0u; k < 15u; ++k) {
            m2[k].width = (k == 12u) ? 1920u : 4096u;
            m2[k].height = (k == 12u) ? 1080u : 2304u;
            m2[k].bit_depth = 10u;
            m2[k].mipi_dt = XRISP_MIPI_DT_RAW10;
            m2[k].cfa = XRISP_BAYER_GRBG;
            m2[k].fps = (k == 12u) ? 240.43 : 60.10;
        }
        sm2 = build_synth_step10_sm(2u, 0x66u, 0x0016u, 0x0858u, XRISP_BUS_TYPE_I2C, 0xc000u, 16372u,
                                    true, "dijun_semco_imx858_sem1217s_tele_ois", 0u, 1u,
                                    m2, 15u, &sm2_len);
        sm3 = build_synth_step10_sm(3u, 0x20u, 0x300bu, 0x3242u, XRISP_BUS_TYPE_I3C, 0u, 8108u,
                                    false, NULL, 0u, 0u, m3, 2u, &sm3_len);
        CHK(sm2 != NULL && sm3 != NULL);

        /* OIS negative sizes (49,151 B / 49,153 B) and non-OIS cam 3 -> Fail-Closed. */
        CHK(xrisp_cdi_raw10_opts_init_for_cam(&opts, 2u) == 0);
        opts.width = 64u;
        opts.height = 16u;
        opts.with_eeprom = 1u;
        opts.sensormodule_buf = sm2;
        opts.sensormodule_len = sm2_len;
        opts.default_tuning_buf = db;
        opts.default_tuning_len = dlen;
        opts.ois_fw_buf = ois_49k;
        opts.ois_fw_len = XRISP_OIS_SEM1217S_FW_BYTES - 1u;
        CHK(xrisp_cdi_step9_prepare_dry_run(&opts, &diag) == -EBADMSG);
        {
            uint8_t *big_ois = (uint8_t *)calloc(1u, XRISP_OIS_SEM1217S_FW_BYTES + 1u);
            CHK(big_ois != NULL);
            opts.ois_fw_buf = big_ois;
            opts.ois_fw_len = XRISP_OIS_SEM1217S_FW_BYTES + 1u;
            CHK(xrisp_cdi_step9_prepare_dry_run(&opts, &diag) == -EBADMSG);
            free(big_ois);
        }
        /* cam 2 live V4L2 --wrap with exact 49,152 B OIS FW + 16,384 B EEPROM on BOTH PROBE & INIT. */
        mock_reset(true);
        opts.ois_fw_buf = ois_49k;
        opts.ois_fw_len = XRISP_OIS_SEM1217S_FW_BYTES;
        opts.power_sensor = 1u;
        opts.enable_edr_diag = 0u;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, raw, sizeof(raw), &diag, NULL) == 0);
        CHK(diag.ois_fw_loaded == 1u && diag.ois_fw_wire_bytes == XRISP_OIS_SEM1217S_FW_BYTES
            && diag.ois_fw_alloc_bytes == XRISP_OIS_SEM1217S_FW_BYTES
            && diag.eeprom_read_wire_bytes == 16384u && diag.eeprom_start_addr == 0xc000u
            && g_m.probe_ee_read_size == 16384u && g_m.init_ee_read_size == 16384u
            && g_m.probe_ois_iova != 0u && g_m.probe_ois_size == XRISP_OIS_SEM1217S_FW_BYTES
            && g_m.init_ois_iova == g_m.probe_ois_iova
            && g_m.init_ois_size == XRISP_OIS_SEM1217S_FW_BYTES
            && g_m.meta_t20_fps_max == 240);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();

        /* cam 3 live V4L2 --wrap with --with-eeprom (8108 -> wire=8128, alloc=8192) + --cam3-bob2-mldo6 (7/7 128B). */
        CHK(xrisp_cdi_raw10_opts_init_for_cam(&opts, 3u) == 0);
        opts.width = 64u;
        opts.height = 16u;
        opts.with_eeprom = 1u;
        opts.power_sensor = 0u;
        opts.cam3_bob2_mldo6 = 1u;
        opts.sensormodule_buf = sm3;
        opts.sensormodule_len = sm3_len;
        opts.default_tuning_buf = db;
        opts.default_tuning_len = dlen;
        /* --cam3-bob2-mldo6 without --power-sensor rejected -EINVAL. */
        CHK(xrisp_cdi_step9_prepare_dry_run(&opts, &diag) == -EINVAL);
        /* --ois-fw on non-OIS cam 3 rejected -EINVAL. */
        opts.cam3_bob2_mldo6 = 0u;
        opts.ois_fw_buf = ois_49k;
        opts.ois_fw_len = XRISP_OIS_SEM1217S_FW_BYTES;
        CHK(xrisp_cdi_step9_prepare_dry_run(&opts, &diag) == -EINVAL);

        mock_reset(true);
        opts.ois_fw_buf = NULL;
        opts.ois_fw_len = 0u;
        opts.power_sensor = 1u;
        opts.cam3_bob2_mldo6 = 1u;
        opts.enable_edr_diag = 0u;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, raw, sizeof(raw), &diag, NULL) == 0);
        CHK(diag.cam3_bob2_applied == 1u && diag.power_up_steps == 7u && diag.power_down_steps == 7u
            && g_m.last_sensor_pu_ioctl_size == 128u && g_m.last_sensor_pd_ioctl_size == 128u
            && diag.eeprom_raw_bytes == 8108u && diag.eeprom_read_wire_bytes == 8128u
            && diag.eeprom_read_alloc_bytes == 8192u
            && g_m.probe_ee_read_size == 8128u && g_m.init_ee_read_size == 8128u);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();

        free(sm3);
        free(sm2);
    }

    /* 19f: Dual-region 128MB (80 MiB) MPU planning + live V4L2 48 MiB sensor.bin + fault injections. */
    {
        xrisp_step9_mpu_plan_t mp;
        size_t big_slen = 0u;
        uint8_t *big_sb = build_synth_sensor_bin_sized(48u * 1024u * 1024u, &big_slen);
        s10_mode_spec_t m0[20];
        size_t sm0_len = 0u;
        uint8_t *sm0;
        xrisp_cdi_raw10_opts_t opts;
        xrisp_cdi_raw10_diag_t diag;
        xrisp_cdi_session_t *sess = NULL;
        uint8_t raw[1280];
        uint32_t k;

        /* Single-region for cam 1 (25 MiB) vs split 128MB region for cam 2 (58.3 MB) & cam 0 (83.2 MB). */
        CHK(xrisp_step9_plan_mpu_regions(263308u, 16384u, 0u, 2169644u, 25026044u, &mp) == 0
            && mp.split_sensor_tuning == 0u && mp.tuning_region_bytes == 0u);
        CHK(xrisp_step9_plan_mpu_regions(684824u, 16384u, 49152u, 2169644u, 58302060u, &mp) == 0
            && mp.split_sensor_tuning == 1u && mp.tuning_region_bytes == 58302464u);
        CHK(xrisp_step9_plan_mpu_regions(1133444u, 16384u, 0u, 2169644u, 83203418u, &mp) == 0
            && mp.split_sensor_tuning == 1u && mp.tuning_region_bytes == 83206144u);
        CHK(xrisp_step9_plan_mpu_regions(1133444u, 16384u, 0u, 2169644u,
                                         (size_t)XRISP_CBM_REGION_128MB_SIZE + 1u, &mp) == -EFBIG);
        CHK(xrisp_step9_plan_mpu_regions(684824u, 16384u, 49151u, 2169644u, 4096u, &mp) == -EINVAL);

        for (k = 0u; k < 20u; ++k) {
            m0[k].width = 2880u;
            m0[k].height = 2160u;
            m0[k].bit_depth = 10u;
            m0[k].mipi_dt = XRISP_MIPI_DT_RAW10;
            m0[k].cfa = XRISP_BAYER_RGGB;
            m0[k].fps = 30.06;
        }
        sm0 = build_synth_step10_sm(0u, 0x20u, 0x300au, 0x5650u, XRISP_BUS_TYPE_I3C, 0u, 16372u,
                                    true, "ak7323_ois", 1u, 0u, m0, 20u, &sm0_len);
        CHK(big_sb != NULL && sm0 != NULL);

        CHK(xrisp_cdi_raw10_opts_init_for_cam(&opts, 0u) == 0);
        opts.width = 64u;
        opts.height = 16u;
        opts.with_eeprom = 1u;
        opts.power_sensor = 1u;
        opts.enable_edr_diag = 0u;
        opts.sensormodule_buf = sm0;
        opts.sensormodule_len = sm0_len;
        opts.default_tuning_buf = db;
        opts.default_tuning_len = dlen;
        opts.sensor_tuning_buf = big_sb;
        opts.sensor_tuning_len = big_slen;

        /* 19f-1: Happy dual-region (64MB primary + 128MB tuning) + 4x FE:65 inter_bufs. */
        mock_reset(true);
        g_m.cfg_inter_buf_cnt = 4u;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, raw, sizeof(raw), &diag, NULL) == 0);
        CHK(diag.split_sensor_tuning_region == 1u && diag.tuning_iova_region_id == 16u
            && g_m.reg128_alloc_calls == 1u && g_m.init_sns_iova >= 0x68400000ULL
            && diag.inter_buf_mpu_count == 4u);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();
        CHK(g_m.free_reg_user_calls == 2u);

        /* 19f-2: reg128 alloc fails AFTER reg64 succeeds -> primary reg64 still cleanly freed! */
        mock_reset(true);
        g_m.inj_alloc_reg128_errno = ENOSPC;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, raw, sizeof(raw), &diag, NULL) == -ENOSPC);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();
        CHK(g_m.free_reg_user_calls == 1u);

        /* 19f-3: ISP_POWER_DOWN -EIO with BOTH regions active -> kernel reclaims both regions! */
        mock_reset(true);
        g_m.inj_isp_pd_errno = EIO;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, raw, sizeof(raw), &diag, NULL) == 0);
        xrisp_cdi_destroy(sess);
        CHK(g_m.early_release_violations == 0u && g_m.smmu_event_0x10 == 0u
            && g_m.cbm_rel_user_calls == 0u && g_m.shm_rel_user_calls == 0u
            && g_m.free_reg_user_calls == 0u
            && g_m.kclose_reclaimed_regs == 2u && g_m.kbuf_leak == 0u && g_m.kreg_leak == 0u);

        /* 19f-4: Two consecutive dual-region captures on one live session defer BOTH regions cleanly. */
        mock_reset(true);
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, raw, sizeof(raw), &diag, NULL) == 0);
        CHK(diag.tuning_iova_region_id == 16u);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, raw, sizeof(raw), &diag, NULL) == 0);
        CHK(diag.tuning_iova_region_id == 17u && g_m.reg128_alloc_calls == 2u);
        xrisp_cdi_destroy(sess);
        assert_clean_release_order();
        CHK(g_m.free_reg_user_calls == 4u);

        /* 19f-5: Dual-region capture followed by probe_ex on same live session defers both regions cleanly. */
        {
            xrisp_cdi_probe_opts_t popts;
            xrisp_cdi_probe_diag_t pdiag;
            mock_reset(true);
            CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 2000u, &sess) == 0);
            CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, raw, sizeof(raw), &diag, NULL) == 0);
            CHK(diag.tuning_iova_region_id == 16u);
            memset(&popts, 0, sizeof(popts));
            popts.cam_id = 0u;
            popts.sensormodule_buf = sm0;
            popts.sensormodule_len = sm0_len;
            popts.cis_only = 1u;
            CHK(xrisp_cdi_probe_ex(sess, &popts, &pdiag) == 0);
            xrisp_cdi_destroy(sess);
            assert_clean_release_order();
            CHK(g_m.free_reg_user_calls == 3u);
        }

        free(sm0);
        free(big_sb);
    }

    /* 19g: 4-camera byte-level TIFF/IFD DNG 1.4 matrix + white_level/black_level bounds + #451 cam 1 check. */
    {
        static const uint8_t exp_cfa[4][4] = {
            { 0u, 1u, 1u, 2u }, /* cam 0 RGGB */
            { 1u, 0u, 2u, 1u }, /* cam 1 GRBG */
            { 1u, 0u, 2u, 1u }, /* cam 2 GRBG */
            { 2u, 1u, 1u, 0u }  /* cam 3 BGGR */
        };
        static const char *const exp_model_sub[4] = {
            "ovx9100", "XRING-O1 RAW10", "imx858", "ov32b"
        };
        uint16_t pix[64 * 16];
        uint8_t dng[4096];
        uint32_t c, k;

        for (k = 0u; k < 64u * 16u; ++k)
            pix[k] = (uint16_t)(64u + (k % 800u));

        for (c = 0u; c < 4u; ++c) {
            const xrisp_camera_raw10_profile_t *prof = xrisp_camera_get_raw10_profile((uint8_t)c);
            xrisp_dng_meta_t dm;
            xrisp_dng_summary_t ds;
            size_t dng_out = 0u;

            CHK(prof != NULL);
            CHK(prof->dng_model_raw14 != NULL && strstr(prof->dng_model_raw14, "RAW14") != NULL);
            memset(&dm, 0, sizeof(dm));
            dm.width = 64u;
            dm.height = 16u;
            dm.raw_bits = 10u;
            dm.bayer_order = prof->default_bayer_order;
            dm.black_level = prof->default_black_level_10b;
            dm.white_level = prof->default_white_level_10b;
            dm.model = prof->dng_model_raw10;

            CHK(xrisp_dng_encode(&dm, pix, 64u * 16u, dng, sizeof(dng), &dng_out) == 0);
            CHK(xrisp_dng_validate(dng, dng_out, &ds) == 0);
            CHK(ds.width == 64u && ds.height == 16u && ds.bits_per_sample == 16u);
            CHK(ds.black_level == 64u && ds.white_level == 1023u);
            CHK(memcmp(ds.cfa_pattern, exp_cfa[c], 4u) == 0);
            CHK(dng_find_ascii_tag(dng, dng_out, 272u, exp_model_sub[c]));
        }

        /* Custom white_level=960 valid; >1023 rejected -EINVAL; black>white rejected -EINVAL; pixel>white -ERANGE. */
        {
            xrisp_dng_meta_t dm;
            xrisp_dng_summary_t ds;
            size_t dng_out = 0u;
            memset(&dm, 0, sizeof(dm));
            dm.width = 64u;
            dm.height = 16u;
            dm.raw_bits = 10u;
            dm.bayer_order = XRISP_BAYER_RGGB;
            dm.black_level = 64u;
            dm.white_level = 960u;
            CHK(xrisp_dng_encode(&dm, pix, 64u * 16u, dng, sizeof(dng), &dng_out) == 0);
            CHK(xrisp_dng_validate(dng, dng_out, &ds) == 0 && ds.white_level == 960u);

            dm.white_level = 1024u;
            CHK(xrisp_dng_encode(&dm, pix, 64u * 16u, dng, sizeof(dng), &dng_out) == -EINVAL);
            dm.white_level = 63u;
            CHK(xrisp_dng_encode(&dm, pix, 64u * 16u, dng, sizeof(dng), &dng_out) == -EINVAL);
            dm.white_level = 500u; /* pix has values up to 863 > 500 */
            CHK(xrisp_dng_encode(&dm, pix, 64u * 16u, dng, sizeof(dng), &dng_out) == -ERANGE);
        }

        /* Explicit #451 cam 1 s5kjn1 2560x1920 zero-regression dry-run check. */
        {
            size_t sm1_len = 0u;
            uint8_t *sm1 = build_synth_s5kjn1_sm(1u, true, 1u, &sm1_len);
            xrisp_cdi_raw10_opts_t opts;
            xrisp_cdi_raw10_diag_t diag;
            CHK(sm1 != NULL);
            xrisp_cdi_raw10_opts_init_default(&opts);
            opts.sensormodule_buf = sm1;
            opts.sensormodule_len = sm1_len;
            opts.default_tuning_buf = db;
            opts.default_tuning_len = dlen;
            CHK(xrisp_cdi_step9_prepare_dry_run(&opts, &diag) == 0);
            CHK(diag.cam_id == 1u && diag.sensor_mode == 7 && diag.width == 2560u
                && diag.height == 1920u && diag.stride_bytes == 3200u && diag.frame_bytes == 6144000u
                && diag.bayer_order == XRISP_BAYER_GRBG && diag.split_sensor_tuning_region == 0u
                && diag.with_eeprom == 0u && diag.ois_fw_loaded == 0u);
            free(sm1);
        }
    }

    mock_reset(false);
    free(ois_49k);
    free(db);
}

extern int xrisp_raw_ctl_main_entry(int argc, char **argv);

static int run_cli_capture_output(const char *tmp_dir, int argc, char **argv,
                                  char *out_buf, size_t out_cap,
                                  char *err_buf, size_t err_cap)
{
    char out_p[512], err_p[512];
    int fd_out = -1, fd_err = -1;
    int save_out = -1, save_err = -1;
    int cli_rc = -1;
    ssize_t nr;

    if (out_buf && out_cap > 0u) out_buf[0] = '\0';
    if (err_buf && err_cap > 0u) err_buf[0] = '\0';
    (void)snprintf(out_p, sizeof(out_p), "%s/p1_29_cli_stdout.txt", tmp_dir);
    (void)snprintf(err_p, sizeof(err_p), "%s/p1_29_cli_stderr.txt", tmp_dir);
    (void)unlink(out_p);
    (void)unlink(err_p);

    fd_out = __real_openat(AT_FDCWD, out_p, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    fd_err = __real_openat(AT_FDCWD, err_p, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    save_out = dup(STDOUT_FILENO);
    save_err = dup(STDERR_FILENO);
    if (fd_out >= 0 && fd_err >= 0 && save_out >= 0 && save_err >= 0) {
        (void)fflush(stdout);
        (void)fflush(stderr);
        if (dup2(fd_out, STDOUT_FILENO) >= 0 && dup2(fd_err, STDERR_FILENO) >= 0) {
            cli_rc = xrisp_raw_ctl_main_entry(argc, argv);
            (void)fflush(stdout);
            (void)fflush(stderr);
        }
        (void)dup2(save_out, STDOUT_FILENO);
        (void)dup2(save_err, STDERR_FILENO);
        if (out_buf && out_cap > 1u) {
            (void)lseek(fd_out, 0, SEEK_SET);
            nr = read(fd_out, out_buf, out_cap - 1u);
            if (nr > 0) out_buf[nr] = '\0';
        }
        if (err_buf && err_cap > 1u) {
            (void)lseek(fd_err, 0, SEEK_SET);
            nr = read(fd_err, err_buf, err_cap - 1u);
            if (nr > 0) err_buf[nr] = '\0';
        }
    }
    if (save_out >= 0) __real_close(save_out);
    if (save_err >= 0) __real_close(save_err);
    if (fd_out >= 0) __real_close(fd_out);
    if (fd_err >= 0) __real_close(fd_err);
    (void)unlink(out_p);
    (void)unlink(err_p);
    return cli_rc;
}

static bool write_test_blob_file(const char *path, const uint8_t *buf, size_t len)
{
    int fd = __real_openat(AT_FDCWD, path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    size_t off = 0u;
    if (fd < 0)
        return false;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w <= 0) {
            __real_close(fd);
            return false;
        }
        off += (size_t)w;
    }
    __real_close(fd);
    return true;
}

static void test_t20_p1_29_powerdown_status_and_cli(const char *tmp_dir)
{
    size_t smlen = 0u, dlen = 0u, slen = 0u;
    uint8_t *sm = build_synth_s5kjn1_sm(1u, false, 0u, &smlen);
    uint8_t *db = build_synth_default_bin(6u, &dlen);
    uint8_t *sb = build_synth_sensor_bin(1u, 1u, &slen);
    xrisp_cdi_raw10_opts_t opts;
    xrisp_cdi_raw10_diag_t diag;
    xrisp_cdi_session_t *sess = NULL;
    char devp[512], sm_path[512], db_path[512], sb_path[512];
    char out_buf[8192], err_buf[2048];
    int pd_rc = 0;

    CHK(sm != NULL && db != NULL && sb != NULL);
    (void)snprintf(devp, sizeof(devp), "%s/%s", tmp_dir, S9_MOCK_DEV_BASE);
    (void)snprintf(sm_path, sizeof(sm_path), "%s/p1_29_sm.bin", tmp_dir);
    (void)snprintf(db_path, sizeof(db_path), "%s/p1_29_def.bin", tmp_dir);
    (void)snprintf(sb_path, sizeof(sb_path), "%s/p1_29_sns.bin", tmp_dir);
    CHK(write_test_blob_file(sm_path, sm, smlen));
    CHK(write_test_blob_file(db_path, db, dlen));
    CHK(write_test_blob_file(sb_path, sb, slen));
    make_small_opts(&opts, sm, smlen, db, dlen, sb, slen);

    /* 1. API: clean capture + clean teardown -> xrisp_cdi_destroy_ex == 0, pd_rc == 0 */
    mock_reset(true);
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == 0);
    pd_rc = -1;
    CHK(xrisp_cdi_destroy_ex(sess, &pd_rc) == 0 && pd_rc == 0);
    CHK(g_m.early_release_violations == 0u && g_m.smmu_event_0x10 == 0u);

    /* 2. API: capture OK + ISP_POWER_DOWN -EIO -> destroy_ex == -EIO & safe order intact */
    mock_reset(true);
    g_m.inj_isp_pd_errno = EIO;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == 0);
    pd_rc = 0;
    CHK(xrisp_cdi_destroy_ex(sess, &pd_rc) == -EIO && pd_rc == -EIO);
    CHK(g_m.cbm_rel_user_calls == 0u && g_m.shm_rel_user_calls == 0u);
    CHK(g_m.free_reg_user_calls == 0u && g_m.msg_unreg_user_calls == 0u);
    CHK(g_m.early_release_violations == 0u && g_m.smmu_event_0x10 == 0u);
    CHK(g_m.kbuf_leak == 0u && g_m.kreg_leak == 0u);

    /* 3. API: nested emergency_teardown fails ISP_POWER_DOWN -> destroy_ex still reports -ETIMEDOUT */
    mock_reset(true);
    g_m.inj_isp_pd_errno = ETIMEDOUT;
    CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
    g_m.inj_reent_sess = sess;
    g_m.inj_reent_on_req_poll = true;
    CHK(xrisp_cdi_capture_raw10_ex(sess, &opts, NULL, 0u, &diag, NULL) == -EBADF);
    CHK(g_m.reent_fired);
    pd_rc = 0;
    CHK(xrisp_cdi_destroy_ex(sess, &pd_rc) == -ETIMEDOUT && pd_rc == -ETIMEDOUT);
    CHK(g_m.early_release_violations == 0u && g_m.smmu_event_0x10 == 0u);

    /* 4. CLI JSON: clean capture + clean power-down -> rc=0, capture_ok=true, hw_powerdown_ok=true */
    {
        char *argv[] = {
            (char *)"xrisp-raw-ctl", (char *)"capture-raw10",
            (char *)"--v4l2", devp,
            (char *)"--width", (char *)"64", (char *)"--height", (char *)"48",
            (char *)"--sensormodule", sm_path,
            (char *)"--default-tuning-bin", db_path,
            (char *)"--sensor-tuning-bin", sb_path,
            (char *)"--json", NULL
        };
        int cli_rc;
        mock_reset(true);
        cli_rc = run_cli_capture_output(tmp_dir, 15, argv, out_buf, sizeof(out_buf),
                                        err_buf, sizeof(err_buf));
        CHK(cli_rc == 0);
        CHK(strstr(out_buf, "\"ok\":true") != NULL);
        CHK(strstr(out_buf, "\"capture_ok\":true") != NULL);
        CHK(strstr(out_buf, "\"capture_err\":0") != NULL);
        CHK(strstr(out_buf, "\"hw_powerdown_ok\":true") != NULL);
        CHK(strstr(out_buf, "\"hw_powerdown_err\":0") != NULL);
        CHK(g_m.early_release_violations == 0u && g_m.smmu_event_0x10 == 0u);
    }

    /* 5. CLI JSON: RAW10 capture OK + ISP_POWER_DOWN -EIO -> rc=1, distinct capture vs power-down */
    {
        char *argv[] = {
            (char *)"xrisp-raw-ctl", (char *)"capture-raw10",
            (char *)"--v4l2", devp,
            (char *)"--width", (char *)"64", (char *)"--height", (char *)"48",
            (char *)"--sensormodule", sm_path,
            (char *)"--default-tuning-bin", db_path,
            (char *)"--sensor-tuning-bin", sb_path,
            (char *)"--json", NULL
        };
        int cli_rc;
        mock_reset(true);
        g_m.inj_isp_pd_errno = EIO;
        cli_rc = run_cli_capture_output(tmp_dir, 15, argv, out_buf, sizeof(out_buf),
                                        err_buf, sizeof(err_buf));
        CHK(cli_rc == 1);
        CHK(strstr(out_buf, "\"ok\":false") != NULL);
        CHK(strstr(out_buf, "\"error\":\"hardware_powerdown_failed\"") != NULL);
        CHK(strstr(out_buf, "\"capture_ok\":true") != NULL);
        CHK(strstr(out_buf, "\"capture_err\":0") != NULL);
        CHK(strstr(out_buf, "\"hw_powerdown_ok\":false") != NULL);
        CHK(strstr(out_buf, "\"hw_powerdown_err\":-5") != NULL);
        CHK(strstr(err_buf, "RAW10 capture succeeded") != NULL);
        CHK(strstr(err_buf, "hardware power-down teardown failed") != NULL);
        CHK(g_m.cbm_rel_user_calls == 0u && g_m.shm_rel_user_calls == 0u);
        CHK(g_m.early_release_violations == 0u && g_m.smmu_event_0x10 == 0u);
    }

    /* 6. CLI text mode: RAW10 capture OK + ISP_POWER_DOWN -ETIMEDOUT -> rc=1, no OK banner */
    {
        char *argv[] = {
            (char *)"xrisp-raw-ctl", (char *)"capture-raw10",
            (char *)"--v4l2", devp,
            (char *)"--width", (char *)"64", (char *)"--height", (char *)"48",
            (char *)"--sensormodule", sm_path,
            (char *)"--default-tuning-bin", db_path,
            (char *)"--sensor-tuning-bin", sb_path, NULL
        };
        int cli_rc;
        mock_reset(true);
        g_m.inj_isp_pd_errno = ETIMEDOUT;
        cli_rc = run_cli_capture_output(tmp_dir, 14, argv, out_buf, sizeof(out_buf),
                                        err_buf, sizeof(err_buf));
        CHK(cli_rc == 1);
        CHK(strstr(out_buf, "CAPTURE-RAW10 OK") == NULL);
        CHK(strstr(err_buf, "RAW10 capture succeeded") != NULL);
        CHK(strstr(err_buf, "hardware power-down teardown failed") != NULL);
    }

    /* 7. CLI JSON: RAW10 capture FAIL (-ENOMEM) + ISP_POWER_DOWN -EIO -> both errors reported */
    {
        char *argv[] = {
            (char *)"xrisp-raw-ctl", (char *)"capture-raw10",
            (char *)"--v4l2", devp,
            (char *)"--width", (char *)"64", (char *)"--height", (char *)"48",
            (char *)"--sensormodule", sm_path,
            (char *)"--default-tuning-bin", db_path,
            (char *)"--sensor-tuning-bin", sb_path,
            (char *)"--json", NULL
        };
        int cli_rc;
        mock_reset(true);
        g_m.inj_alloc_map_fail_nth = 1u;
        g_m.inj_isp_pd_errno = EIO;
        cli_rc = run_cli_capture_output(tmp_dir, 15, argv, out_buf, sizeof(out_buf),
                                        err_buf, sizeof(err_buf));
        CHK(cli_rc == 1);
        CHK(strstr(out_buf, "\"ok\":false") != NULL);
        CHK(strstr(out_buf, "\"capture_ok\":false") != NULL);
        CHK(strstr(out_buf, "\"capture_err\":-12") != NULL);
        CHK(strstr(out_buf, "\"hw_powerdown_ok\":false") != NULL);
        CHK(strstr(out_buf, "\"hw_powerdown_err\":-5") != NULL);
        CHK(strstr(err_buf, "capture-raw10 failed") != NULL);
        CHK(strstr(err_buf, "hardware power-down teardown also failed") != NULL);
    }

    /* 8 (B5): API capture OK + SENSOR_POWER_DOWN -EIO -> capture_rc==0, destroy_detail/ex report -EIO */
    {
        int sns_pd_rc = 0;
        int isp_pd_rc = 0;
        xrisp_cdi_raw10_opts_t popts = opts;
        popts.power_sensor = 1u;

        mock_reset(true);
        g_m.inj_sensor_pd_errno = EIO;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &popts, NULL, 0u, &diag, NULL) == 0);
        CHK(diag.sensor_power_down_sent == 1u && diag.power_down_rc == -EIO);
        CHK(xrisp_cdi_destroy_detail(sess, &sns_pd_rc, &isp_pd_rc) == -EIO);
        CHK(sns_pd_rc == -EIO && isp_pd_rc == 0);

        /* Also verify combined sensor (-EIO) + ISP (-ETIMEDOUT) power-down errors stay independent */
        mock_reset(true);
        g_m.inj_sensor_pd_errno = EIO;
        g_m.inj_isp_pd_errno = ETIMEDOUT;
        CHK(xrisp_cdi_open_v4l2(devp, XRISP_BOOT_NORMAL, 500u, &sess) == 0);
        CHK(xrisp_cdi_capture_raw10_ex(sess, &popts, NULL, 0u, &diag, NULL) == 0);
        CHK(diag.sensor_power_down_sent == 1u && diag.power_down_rc == -EIO);
        sns_pd_rc = 0;
        isp_pd_rc = 0;
        CHK(xrisp_cdi_destroy_detail(sess, &sns_pd_rc, &isp_pd_rc) == -EIO);
        CHK(sns_pd_rc == -EIO && isp_pd_rc == -ETIMEDOUT);
    }

    /* 9 (B5): CLI JSON capture OK + SENSOR_POWER_DOWN -EIO + ISP OK -> rc=1, capture_ok=true, hw_powerdown_ok=false */
    {
        char *argv[] = {
            (char *)"xrisp-raw-ctl", (char *)"capture-raw10",
            (char *)"--v4l2", devp,
            (char *)"--width", (char *)"64", (char *)"--height", (char *)"48",
            (char *)"--sensormodule", sm_path,
            (char *)"--default-tuning-bin", db_path,
            (char *)"--sensor-tuning-bin", sb_path,
            (char *)"--power-sensor",
            (char *)"--json", NULL
        };
        int cli_rc;
        mock_reset(true);
        g_m.inj_sensor_pd_errno = EIO;
        cli_rc = run_cli_capture_output(tmp_dir, 16, argv, out_buf, sizeof(out_buf),
                                        err_buf, sizeof(err_buf));
        CHK(cli_rc == 1);
        CHK(strstr(out_buf, "\"ok\":false") != NULL);
        CHK(strstr(out_buf, "\"error\":\"hardware_powerdown_failed\"") != NULL);
        CHK(strstr(out_buf, "\"capture_ok\":true") != NULL);
        CHK(strstr(out_buf, "\"capture_err\":0") != NULL);
        CHK(strstr(out_buf, "\"hw_powerdown_ok\":false") != NULL);
        CHK(strstr(out_buf, "\"hw_powerdown_err\":-5") != NULL);
        CHK(strstr(out_buf, "\"sensor_powerdown_ok\":false") != NULL);
        CHK(strstr(out_buf, "\"sensor_powerdown_err\":-5") != NULL);
        CHK(strstr(out_buf, "\"isp_powerdown_ok\":true") != NULL);
        CHK(strstr(out_buf, "\"isp_powerdown_err\":0") != NULL);
        CHK(strstr(out_buf, "\"file_write_ok\":true") != NULL);
        CHK(strstr(out_buf, "\"file_write_err\":0") != NULL);
    }

    /* 10 (B5): CLI JSON capture OK + file write fail + power-down OK -> capture_ok=true & hw_powerdown_ok=true preserved! */
    {
        char bad_out[560];
        (void)snprintf(bad_out, sizeof(bad_out), "%s/no_such_subdir_b5/frame.raw", tmp_dir);
        char *argv[] = {
            (char *)"xrisp-raw-ctl", (char *)"capture-raw10",
            (char *)"--v4l2", devp,
            (char *)"--width", (char *)"64", (char *)"--height", (char *)"48",
            (char *)"--sensormodule", sm_path,
            (char *)"--default-tuning-bin", db_path,
            (char *)"--sensor-tuning-bin", sb_path,
            (char *)"--power-sensor",
            (char *)"--out-raw", bad_out,
            (char *)"--json", NULL
        };
        int cli_rc;
        mock_reset(true);
        cli_rc = run_cli_capture_output(tmp_dir, 18, argv, out_buf, sizeof(out_buf),
                                        err_buf, sizeof(err_buf));
        CHK(cli_rc == 1);
        CHK(strstr(out_buf, "\"ok\":false") != NULL);
        CHK(strstr(out_buf, "\"error\":\"write_raw_failed\"") != NULL);
        CHK(strstr(out_buf, "\"capture_ok\":true") != NULL);
        CHK(strstr(out_buf, "\"capture_err\":0") != NULL);
        CHK(strstr(out_buf, "\"hw_powerdown_ok\":true") != NULL);
        CHK(strstr(out_buf, "\"hw_powerdown_err\":0") != NULL);
        CHK(strstr(out_buf, "\"sensor_powerdown_ok\":true") != NULL);
        CHK(strstr(out_buf, "\"isp_powerdown_ok\":true") != NULL);
        CHK(strstr(out_buf, "\"file_write_ok\":false") != NULL);
        CHK(strstr(out_buf, "\"file_write_err\":-2") != NULL);
    }

    /* 11 (B5): CLI JSON capture OK + file write fail + sensor (-EIO) & ISP (-ETIMEDOUT) power-down fail -> all 4 states exact! */
    {
        char bad_out[560];
        (void)snprintf(bad_out, sizeof(bad_out), "%s/no_such_subdir_b5/frame2.raw", tmp_dir);
        char *argv[] = {
            (char *)"xrisp-raw-ctl", (char *)"capture-raw10",
            (char *)"--v4l2", devp,
            (char *)"--width", (char *)"64", (char *)"--height", (char *)"48",
            (char *)"--sensormodule", sm_path,
            (char *)"--default-tuning-bin", db_path,
            (char *)"--sensor-tuning-bin", sb_path,
            (char *)"--power-sensor",
            (char *)"--out-raw", bad_out,
            (char *)"--json", NULL
        };
        int cli_rc;
        mock_reset(true);
        g_m.inj_sensor_pd_errno = EIO;
        g_m.inj_isp_pd_errno = ETIMEDOUT;
        cli_rc = run_cli_capture_output(tmp_dir, 18, argv, out_buf, sizeof(out_buf),
                                        err_buf, sizeof(err_buf));
        CHK(cli_rc == 1);
        CHK(strstr(out_buf, "\"ok\":false") != NULL);
        CHK(strstr(out_buf, "\"error\":\"write_raw_failed\"") != NULL);
        CHK(strstr(out_buf, "\"capture_ok\":true") != NULL);
        CHK(strstr(out_buf, "\"capture_err\":0") != NULL);
        CHK(strstr(out_buf, "\"hw_powerdown_ok\":false") != NULL);
        CHK(strstr(out_buf, "\"hw_powerdown_err\":-5") != NULL);
        CHK(strstr(out_buf, "\"sensor_powerdown_ok\":false") != NULL);
        CHK(strstr(out_buf, "\"sensor_powerdown_err\":-5") != NULL);
        CHK(strstr(out_buf, "\"isp_powerdown_ok\":false") != NULL);
        CHK(strstr(out_buf, "\"isp_powerdown_err\":-110") != NULL);
        CHK(strstr(out_buf, "\"file_write_ok\":false") != NULL);
        CHK(strstr(out_buf, "\"file_write_err\":-2") != NULL);
    }

    mock_reset(false);
    (void)unlink(sm_path);
    (void)unlink(db_path);
    (void)unlink(sb_path);
    free(sb);
    free(db);
    free(sm);
}

int main(int argc, char **argv)
{
    const char *tmp_dir = (argc > 1 && argv[1][0] != '\0') ? argv[1] : ".ut_s9_tmp";
    int fd_before;
    int fd_after;
    int fd_delta;
    unsigned checks;
    unsigned fails;

    (void)mkdir(tmp_dir, 0700);
    fd_before = count_open_fds();

    test_t01_wire_abi_builders();
    test_t02_metadata_root_and_double_write();
    test_t03_tuning_anti_swap_and_mpu_budget();
    test_t04_isolation_mode_port_stride();
    test_t05_raw10_stats_and_demosaic(tmp_dir);
    test_t06_v4l2_happy_15step(tmp_dir);
    test_t07_no_sensor_tuning_and_ae_link(tmp_dir);
    test_t08_fault_injection_matrix(tmp_dir);
    test_t09_isp_power_down_failure_keeps_shm_handle(tmp_dir);
    test_t10_reentrant_emergency_teardown(tmp_dir);
    test_t11_multi_op_deferred_regions(tmp_dir);
    test_t12_full_2560x1920_raw10_roundtrip();
    test_t13_tsan_concurrent_dry_run();
    test_t14_r2_adversarial_regressions(tmp_dir);
    test_t15_r3_firmware_and_edge_regressions(tmp_dir);
    test_t16_create_pipe_golden_and_inter_buf_routing(tmp_dir);
    test_t17_tuning_reloc_and_hal_meta_guards(tmp_dir);
    test_t18_wdma_stride_mss_cbp_and_plain16_completion(tmp_dir);
    test_t19_step10_4cam_i3c_align64_ois_and_dng(tmp_dir);
    test_t20_p1_29_powerdown_status_and_cli(tmp_dir);

    fd_after = count_open_fds();
    fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : 0;
    CHK(fd_delta == 0);
    (void)rmdir(tmp_dir);

    checks = atomic_load(&g_checks);
    fails = atomic_load(&g_fails);
    if (fails != 0u) {
        fprintf(stderr, "CDI_STEP9_RAW10_FAIL checks=%u fails=%u fd_delta=%d\n",
                checks, fails, fd_delta);
        return 1;
    }
    printf("CDI_STEP9_RAW10_PASS checks=%u fd_delta=%d\n", checks, fd_delta);
    return 0;
}
