/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xrisp_cdi_raw.h - MIPI CSI-2 RAW14 / RAW10 pack/unpack and deterministic
 * RAW16, PGM16 (P5), and Baseline DNG 1.4.0.0 export and validation.
 *
 * All file writes use fd-anchored openat(..., O_NOFOLLOW | O_CLOEXEC) with
 * atomic renameat and zero chmod/fchmod calls.
 */
#ifndef XRISP_CDI_RAW_H
#define XRISP_CDI_RAW_H

#include "xrisp_cdi_bypass.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XRISP_RAW14_MAX_VAL   16383u /* (1u << 14) - 1 */
#define XRISP_RAW10_MAX_VAL   1023u  /* (1u << 10) - 1 */
#define XRISP_RAW_MAX_PIXELS  (16u * 1024u * 1024u * 2u) /* 32M pixels ceiling for safe host/tool alloc */

typedef struct xrisp_dng_meta {
    uint32_t width;
    uint32_t height;
    uint8_t  raw_bits;     /* 10, 14, or 16 (stored unpacked in 16-bit LE samples) */
    uint8_t  bayer_order;  /* xrisp_bayer_order_t */
    uint16_t black_level;  /* <= white_level */
    uint16_t white_level;  /* 0 => auto (65535 for 16-bit, 16383 for 14-bit, 1023 for 10-bit) */
    uint32_t as_shot_r_num; /* Neutral multiplier rationals (0 => 1/1) */
    uint32_t as_shot_r_den;
    uint32_t as_shot_g_num;
    uint32_t as_shot_g_den;
    uint32_t as_shot_b_num;
    uint32_t as_shot_b_den;
    const char *make;       /* Optional override; default "X-Ring Open" */
    const char *model;      /* Optional override; default "XRING-O1 RAW14" */
    const char *software;   /* Optional override; default "libxrisp_cdi 0.1.0" */
} xrisp_dng_meta_t;

typedef struct xrisp_dng_summary {
    uint32_t width;
    uint32_t height;
    uint16_t bits_per_sample;
    uint16_t photometric;
    uint16_t tag_count;
    uint32_t strip_offset;
    uint32_t strip_byte_count;
    uint32_t black_level;
    uint32_t white_level;
    uint8_t  cfa_pattern[4];
    uint8_t  dng_version[4];
} xrisp_dng_summary_t;

/* Compute minimum packed row stride (overflow-safe). Returns 0 on success, -EINVAL/-EOVERFLOW on error. */
XRISP_CDI_API int xrisp_raw14_min_stride(uint32_t width, size_t *out_stride);
XRISP_CDI_API int xrisp_raw10_min_stride(uint32_t width, size_t *out_stride);

/* MIPI CSI-2 RAW14: 4 pixels -> 7 bytes (width must be non-zero multiple of 4). */
XRISP_CDI_API int xrisp_raw14_pack(const uint16_t *pixels, uint32_t width, uint32_t height,
                                   uint8_t *dst, size_t dst_stride, size_t dst_cap,
                                   size_t *out_bytes);
XRISP_CDI_API int xrisp_raw14_unpack(const uint8_t *src, size_t src_len,
                                     uint32_t width, uint32_t height, size_t src_stride,
                                     uint16_t *dst_pixels, size_t dst_pixel_cap);

/* MIPI CSI-2 RAW10: 4 pixels -> 5 bytes (width must be non-zero multiple of 4). */
XRISP_CDI_API int xrisp_raw10_pack(const uint16_t *pixels, uint32_t width, uint32_t height,
                                   uint8_t *dst, size_t dst_stride, size_t dst_cap,
                                   size_t *out_bytes);
XRISP_CDI_API int xrisp_raw10_unpack(const uint8_t *src, size_t src_len,
                                     uint32_t width, uint32_t height, size_t src_stride,
                                     uint16_t *dst_pixels, size_t dst_pixel_cap);

/* Plain16 (hal_fmt=3) bit-alignment policy for unpacked 16-bit LE samples. */
#define XRISP_PLAIN16_ALIGN_AUTO  0u /* Auto-detect LSB 10-bit / MSB << 6 / full 16-bit */
#define XRISP_PLAIN16_ALIGN_LSB   1u /* Explicit 10-bit LSB [9:0] (rejects samples > 1023) */
#define XRISP_PLAIN16_ALIGN_MSB   2u /* Explicit 10-bit MSB [15:6] (shifts right by 6) */
#define XRISP_PLAIN16_ALIGN_RAW16 3u /* Explicit full 16-bit (no shift, sample_bits=16) */

/* Plain16 little-endian unpacked RAW (2 B/px) and hal_fmt-aware RAW10 decoder. */
XRISP_CDI_API int xrisp_raw16_unpack_le(const uint8_t *src, size_t src_len,
                                        uint32_t width, uint32_t height, size_t src_stride,
                                        uint16_t *dst_pixels, size_t dst_pixel_cap);
XRISP_CDI_API int xrisp_raw10_unpack_by_hal_fmt_ex(const uint8_t *src, size_t src_len,
                                                   uint32_t hal_fmt, uint8_t plain16_align,
                                                   uint32_t width, uint32_t height,
                                                   size_t src_stride,
                                                   uint16_t *dst_pixels, size_t dst_pixel_cap,
                                                   uint8_t *out_sample_bits,
                                                   uint8_t *out_msb_shift,
                                                   uint8_t *out_align_ambiguous);
XRISP_CDI_API int xrisp_raw10_unpack_by_hal_fmt(const uint8_t *src, size_t src_len,
                                                uint32_t hal_fmt,
                                                uint32_t width, uint32_t height,
                                                size_t src_stride,
                                                uint16_t *dst_pixels, size_t dst_pixel_cap,
                                                uint8_t *out_sample_bits,
                                                uint8_t *out_msb_shift);

/* Memory serialization (deterministic, zero timestamps, zero host paths). */
XRISP_CDI_API int xrisp_raw16_encode(const uint16_t *pixels, uint32_t width, uint32_t height,
                                     uint8_t shift_left,
                                     uint8_t *dst, size_t dst_cap, size_t *out_len);
XRISP_CDI_API int xrisp_pgm16_encode(const uint16_t *pixels, uint32_t width, uint32_t height,
                                     uint16_t maxval,
                                     uint8_t *dst, size_t dst_cap, size_t *out_len);
XRISP_CDI_API int xrisp_dng_calc_size(const xrisp_dng_meta_t *meta, size_t *out_size);
XRISP_CDI_API int xrisp_dng_encode(const xrisp_dng_meta_t *meta,
                                   const uint16_t *pixels, size_t pixel_count,
                                   uint8_t *dst, size_t dst_cap, size_t *out_len);
XRISP_CDI_API int xrisp_dng_validate(const uint8_t *buf, size_t len,
                                     xrisp_dng_summary_t *out_summary);

/* Safe atomic file write (rejects symlink target, fd-anchored openat, zero chmod/fchmod). */
XRISP_CDI_API int xrisp_write_file_atomic(const char *path, const uint8_t *data, size_t len);

/* High-level deterministic file exporters. */
XRISP_CDI_API int xrisp_raw16_write_file(const char *path, const uint16_t *pixels,
                                         uint32_t width, uint32_t height, uint8_t shift_left);
XRISP_CDI_API int xrisp_pgm16_write_file(const char *path, const uint16_t *pixels,
                                         uint32_t width, uint32_t height, uint16_t maxval);
XRISP_CDI_API int xrisp_dng_write_file(const char *path, const xrisp_dng_meta_t *meta,
                                       const uint16_t *pixels, size_t pixel_count);

/* RAW10 unpacked frame statistics (zero libm dependency). */
#define XRISP_RAW10_HIST_BINS 1024u

typedef struct xrisp_raw10_stats {
    uint64_t pixel_count;
    uint64_t nonzero_count;
    uint64_t saturated_count;
    uint64_t sentinel_changed;
    uint64_t sentinel_total;
    uint16_t min_val;
    uint16_t max_val;
    double   mean;
    double   variance;
    double   nonzero_pct;
    double   sentinel_changed_pct;
    double   entropy_bits;    /* Top-10-bit quantized Shannon entropy in [0.0, 10.0] bits */
    double   chan_mean[4];    /* 2x2 Bayer cell phase means: (0,0),(1,0),(0,1),(1,1) */
    uint32_t hist_16[16];     /* Equal-width 16-bin coarse histogram over sample_bits range */
    uint32_t hist_1024[XRISP_RAW10_HIST_BINS];
    uint8_t  dma_overwritten;         /* 1 when sentinel_total > 0 && sentinel_changed_pct > 99.0 */
    uint8_t  non_trivial;             /* 1 when min_val < max_val and not all 0 / all max */
    uint8_t  sample_bits;             /* Effective bit depth: 10, 12, 14, or 16 */
    uint8_t  msb_shift;               /* Plain16 MSB right-shift applied (6 for 10-in-16 MSB, else 0) */
    uint8_t  plain16_align_ambiguous; /* 1 when AUTO saw non-zero Plain16 <= 1023 with low 6 bits all 0 */
    uint8_t  reserved[3];
} xrisp_raw10_stats_t;

XRISP_CDI_API int xrisp_raw10_compute_stats(const uint16_t *pixels,
                                            uint32_t width, uint32_t height,
                                            const uint8_t *raw_packed,
                                            size_t raw_packed_len,
                                            uint8_t sentinel_byte,
                                            xrisp_raw10_stats_t *out_stats);
XRISP_CDI_API int xrisp_raw_compute_stats_bits(const uint16_t *pixels,
                                               uint32_t width, uint32_t height,
                                               uint8_t sample_bits, uint8_t msb_shift,
                                               const uint8_t *raw_bytes,
                                               size_t raw_bytes_len,
                                               uint8_t sentinel_byte,
                                               xrisp_raw10_stats_t *out_stats);
XRISP_CDI_API int xrisp_raw_compute_stats_strided(const uint16_t *pixels,
                                                  uint32_t width, uint32_t height,
                                                  uint8_t sample_bits, uint8_t msb_shift,
                                                  const uint8_t *raw_bytes,
                                                  size_t raw_bytes_len,
                                                  size_t raw_stride,
                                                  size_t active_row_bytes,
                                                  uint8_t sentinel_byte,
                                                  xrisp_raw10_stats_t *out_stats);

/* Compact offline Bayer (RGGB/GRBG/GBRG/BGGR) superpixel box-average demosaic helpers. */
XRISP_CDI_API int xrisp_bayer_demosaic_preview_size(uint32_t width, uint32_t height,
                                                    uint32_t downsample,
                                                    uint32_t *out_w, uint32_t *out_h);
XRISP_CDI_API int xrisp_bayer_demosaic_ppm16_encode(const uint16_t *pixels,
                                                    uint32_t width, uint32_t height,
                                                    uint8_t bayer_order, uint16_t maxval,
                                                    uint32_t downsample, uint8_t shift_left,
                                                    uint8_t *dst, size_t dst_cap,
                                                    size_t *out_len);
XRISP_CDI_API int xrisp_bayer_demosaic_pgm16_encode(const uint16_t *pixels,
                                                    uint32_t width, uint32_t height,
                                                    uint8_t bayer_order, uint16_t maxval,
                                                    uint32_t downsample, uint8_t shift_left,
                                                    uint8_t *dst, size_t dst_cap,
                                                    size_t *out_len);
XRISP_CDI_API int xrisp_bayer_demosaic_ppm16_write_file(const char *path,
                                                        const uint16_t *pixels,
                                                        uint32_t width, uint32_t height,
                                                        uint8_t bayer_order, uint16_t maxval,
                                                        uint32_t downsample, uint8_t shift_left);
XRISP_CDI_API int xrisp_bayer_demosaic_pgm16_write_file(const char *path,
                                                        const uint16_t *pixels,
                                                        uint32_t width, uint32_t height,
                                                        uint8_t bayer_order, uint16_t maxval,
                                                        uint32_t downsample, uint8_t shift_left);

#ifdef __cplusplus
}
#endif

#endif /* XRISP_CDI_RAW_H */
