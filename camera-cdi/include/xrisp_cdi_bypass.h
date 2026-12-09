/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xrisp_cdi_bypass.h - Minimal valid bypass_info_mgr placeholder slab builder
 * and validator for XRING O1 R82 ISP firmware.
 *
 * Verified OS4.0.5.0 anchors:
 *   - metadata_root 6-slot pointer table in librcam_cdi.so:
 *       FE=+0x00c, BE=+0x074, PE=+0x0dc, CVE=+0x144, Module=+0x1ac, Pipeline=+0x214
 *       (stride 0x68 = 104 bytes).
 *   - isp_firmware bypass/bypass_info_mgr.c non-null assertions (0x2aaf0f..0x2ab191):
 *       calib_handle, ae_info_meta, stripe, META_HAL_PPL_SENSOR_INFO across
 *       isp_bypass_fe, isp_bypass_be, isp_bypass_pe, isp_bypass_cve.
 *
 * Independent notice: Internal binary fields inside each placeholder sub-block
 * are independent minimal neutral records (unity gains, zero vendor tuning data)
 * pending L4 live firmware capture alignment.
 */
#ifndef XRISP_CDI_BYPASS_H
#define XRISP_CDI_BYPASS_H

#include "xrisp_cdi_uapi.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Verified metadata_root pointer slot offsets (librcam_cdi.so @ 0x2ac7c..0x2c33c). */
#define XRISP_META_ROOT_SLOT_BASE      0x00cu
#define XRISP_META_ROOT_SLOT_STRIDE    0x068u /* 104 bytes */
#define XRISP_META_ROOT_SLOT_COUNT     6u
#define XRISP_META_OFF_FE              0x00cu /* 12 */
#define XRISP_META_OFF_BE              0x074u /* 116 */
#define XRISP_META_OFF_PE              0x0dcu /* 220 */
#define XRISP_META_OFF_CVE             0x144u /* 324 */
#define XRISP_META_OFF_MODULE          0x1acu /* 428 */
#define XRISP_META_OFF_PIPELINE        0x214u /* 532 */
#define XRISP_META_ROOT_SIZE           0x280u /* 640 bytes (64B aligned, covers +0x214..+0x21b) */

/* Bypass stage flags matching isp_bypass_{fe,be,pe,cve}. */
#define XRISP_BYPASS_FE                (1u << 0)
#define XRISP_BYPASS_BE                (1u << 1)
#define XRISP_BYPASS_PE                (1u << 2)
#define XRISP_BYPASS_CVE               (1u << 3)
#define XRISP_BYPASS_ALL               0x0fu

/* Independent placeholder magic and version tags. */
#define XRISP_BYPASS_SLAB_MAGIC        0x50594258u /* "XBYP" little-endian */
#define XRISP_BYPASS_SLAB_VERSION      1u

/* Fixed independent sub-block layout offsets inside the contiguous 1024B slab. */
#define XRISP_BYPASS_OFF_ROOT          0x000u /* 640 B (0x000..0x27f) */
#define XRISP_BYPASS_OFF_CALIB         0x280u /*  64 B (0x280..0x2bf) calib_handle placeholder */
#define XRISP_BYPASS_OFF_AE_META       0x2c0u /*  64 B (0x2c0..0x2ff) ae_info_meta placeholder */
#define XRISP_BYPASS_OFF_STRIPE        0x300u /*  64 B (0x300..0x33f) stripe descriptor placeholder */
#define XRISP_BYPASS_OFF_SENSOR_INFO   0x340u /*  64 B (0x340..0x37f) META_HAL_PPL_SENSOR_INFO */
#define XRISP_BYPASS_OFF_STAGE_DESC    0x380u /*  64 B (0x380..0x3bf) stage bypass summary */
#define XRISP_BYPASS_OFF_FOOTER        0x3c0u /*  64 B (0x3c0..0x3ff) pointer index + CRC32 */
#define XRISP_BYPASS_SLAB_SIZE         0x400u /* 1024 B total contiguous slab */

/* Bounds for defensive validation. */
#define XRISP_RAW_MAX_WIDTH            16384u
#define XRISP_RAW_MAX_HEIGHT           16384u
#define XRISP_BYPASS_MAX_EXPOSURE_NS   60000000000ULL /* 60 s */
#define XRISP_BYPASS_MIN_ISO           25u
#define XRISP_BYPASS_MAX_ISO           409600u

typedef enum xrisp_bayer_order {
    XRISP_BAYER_RGGB = 0u,
    XRISP_BAYER_GRBG = 1u,
    XRISP_BAYER_GBRG = 2u,
    XRISP_BAYER_BGGR = 3u
} xrisp_bayer_order_t;

typedef struct xrisp_bypass_cfg {
    uint8_t  pipe_id;
    uint8_t  cam_id;
    uint8_t  master_cam_id;
    uint8_t  raw_bits;          /* 14 (ovx9100) or 10 */
    uint8_t  bayer_order;       /* xrisp_bayer_order_t */
    uint8_t  allow_non_raw14;   /* 0 = enforce ovx9100-only RAW14 check */
    uint16_t black_level;       /* Neutral pedestal (<= max code for raw_bits) */
    uint32_t width;
    uint32_t height;
    uint32_t bypass_mask;       /* Non-zero subset of XRISP_BYPASS_ALL */
    uint64_t exposure_ns;       /* > 0 and <= 60s */
    uint32_t iso;               /* [25, 409600] */
    uint32_t frame_duration_ns; /* Optional; 0 => defaulted from exposure_ns */
    uint64_t req_id;
} xrisp_bypass_cfg_t;

typedef struct xrisp_bypass_info {
    uint32_t version;
    uint32_t bypass_mask;
    uint8_t  pipe_id;
    uint8_t  cam_id;
    uint8_t  master_cam_id;
    uint8_t  raw_bits;
    uint8_t  bayer_order;
    uint16_t black_level;
    uint32_t width;
    uint32_t height;
    uint64_t exposure_ns;
    uint32_t iso;
    uint64_t req_id;
    uint64_t slot_iovas[XRISP_META_ROOT_SLOT_COUNT];
    uint64_t calib_handle_iova;
    uint64_t ae_info_meta_iova;
    uint64_t stripe_info_iova;
    uint64_t sensor_info_iova;
    uint32_t crc32;
} xrisp_bypass_info_t;

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(XRISP_META_OFF_BE == XRISP_META_OFF_FE + XRISP_META_ROOT_SLOT_STRIDE, "BE offset");
_Static_assert(XRISP_META_OFF_PE == XRISP_META_OFF_BE + XRISP_META_ROOT_SLOT_STRIDE, "PE offset");
_Static_assert(XRISP_META_OFF_CVE == XRISP_META_OFF_PE + XRISP_META_ROOT_SLOT_STRIDE, "CVE offset");
_Static_assert(XRISP_META_OFF_MODULE == XRISP_META_OFF_CVE + XRISP_META_ROOT_SLOT_STRIDE, "MOD offset");
_Static_assert(XRISP_META_OFF_PIPELINE == XRISP_META_OFF_MODULE + XRISP_META_ROOT_SLOT_STRIDE, "PPL offset");
_Static_assert(XRISP_META_OFF_PIPELINE + 8u <= XRISP_META_ROOT_SIZE, "root size covers pipeline slot");
_Static_assert(XRISP_BYPASS_SLAB_SIZE == 1024u, "slab size 1024B");
#endif

/* Initialize neutral defaults for a given camera ID (0 = ovx9100 14-bit wide). */
XRISP_CDI_API void xrisp_bypass_cfg_init_default(xrisp_bypass_cfg_t *cfg, uint8_t cam_id);

/* Build deterministic 1024-byte contiguous bypass slab anchored at base_iova (> 0, 8B aligned). */
XRISP_CDI_API int xrisp_bypass_build_slab(uint64_t base_iova,
                                          const xrisp_bypass_cfg_t *cfg,
                                          uint8_t *out_buf, size_t out_cap,
                                          size_t *out_len);

/* Strict fail-closed validation of all 6 metadata slots + 4 firmware non-null assertions + CRC32. */
XRISP_CDI_API int xrisp_bypass_validate_slab(uint64_t base_iova,
                                             const uint8_t *buf, size_t len,
                                             xrisp_bypass_info_t *out_info);

/* Parse/format Bayer CFA pattern strings ("rggb", "grbg", "gbrg", "bggr"). */
XRISP_CDI_API int xrisp_bayer_from_string(const char *s, xrisp_bayer_order_t *out);
XRISP_CDI_API const char *xrisp_bayer_to_string(uint8_t bayer_order);

#ifdef __cplusplus
}
#endif

#endif /* XRISP_CDI_BYPASS_H */
