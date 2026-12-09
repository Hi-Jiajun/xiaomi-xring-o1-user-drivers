/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xrisp_cdi_raw.c - MIPI CSI-2 RAW14/RAW10 pack/unpack and deterministic
 * RAW16, PGM16 (P5), and Baseline DNG 1.4.0.0 encoder, validator, and safe
 * atomic file writer (zero chmod/fchmod calls).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xrisp_cdi_raw.h"
#include "xrisp_cdi_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* TIFF 6.0 / TIFF-EP / DNG 1.4.0.0 field types. */
#define TIFF_TYPE_BYTE      1u
#define TIFF_TYPE_ASCII     2u
#define TIFF_TYPE_SHORT     3u
#define TIFF_TYPE_LONG      4u
#define TIFF_TYPE_RATIONAL  5u
#define TIFF_TYPE_SRATIONAL 10u

#define DNG_IFD_TAG_COUNT   27u
#define DNG_HDR_SIZE        8u
#define DNG_IFD_OFFSET      8u
#define DNG_IFD_SIZE        (2u + DNG_IFD_TAG_COUNT * 12u + 4u) /* 330 bytes */

static atomic_uint g_tmp_seq = 0u;

static int mul_size_checked(size_t a, size_t b, size_t *out)
{
    if (a != 0u && b > SIZE_MAX / a)
        return -EOVERFLOW;
    *out = a * b;
    return 0;
}

static size_t align_up(size_t v, size_t a)
{
    return (v + (a - 1u)) & ~(a - 1u);
}

static int validate_dims_packed(uint32_t width, uint32_t height, size_t *out_pixels)
{
    size_t pixels = 0u;
    if (width == 0u || height == 0u)
        return -EINVAL;
    if (width > XRISP_RAW_MAX_WIDTH || height > XRISP_RAW_MAX_HEIGHT)
        return -EINVAL;
    if ((width % 4u) != 0u)
        return -EINVAL;
    if (mul_size_checked((size_t)width, (size_t)height, &pixels) != 0)
        return -EOVERFLOW;
    if (pixels > XRISP_RAW_MAX_PIXELS)
        return -EOVERFLOW;
    if (out_pixels)
        *out_pixels = pixels;
    return 0;
}

int xrisp_raw14_min_stride(uint32_t width, size_t *out_stride)
{
    size_t groups;
    if (!out_stride || width == 0u || (width % 4u) != 0u || width > XRISP_RAW_MAX_WIDTH)
        return -EINVAL;
    groups = (size_t)(width / 4u);
    return mul_size_checked(groups, 7u, out_stride);
}

int xrisp_raw10_min_stride(uint32_t width, size_t *out_stride)
{
    size_t groups;
    if (!out_stride || width == 0u || (width % 4u) != 0u || width > XRISP_RAW_MAX_WIDTH)
        return -EINVAL;
    groups = (size_t)(width / 4u);
    return mul_size_checked(groups, 5u, out_stride);
}

int xrisp_raw14_pack(const uint16_t *pixels, uint32_t width, uint32_t height,
                     uint8_t *dst, size_t dst_stride, size_t dst_cap,
                     size_t *out_bytes)
{
    size_t min_stride = 0u;
    size_t stride;
    size_t total = 0u;
    uint32_t y;
    int rc;

    if (!pixels || !dst || !out_bytes)
        return -EINVAL;
    rc = validate_dims_packed(width, height, NULL);
    if (rc != 0)
        return rc;
    rc = xrisp_raw14_min_stride(width, &min_stride);
    if (rc != 0)
        return rc;
    stride = (dst_stride == 0u) ? min_stride : dst_stride;
    if (stride < min_stride)
        return -EINVAL;
    if (mul_size_checked(stride, (size_t)height, &total) != 0)
        return -EOVERFLOW;
    if (dst_cap < total)
        return -ENOSPC;

    for (y = 0u; y < height; ++y) {
        const uint16_t *src_row = pixels + (size_t)y * (size_t)width;
        uint8_t *dst_row = dst + (size_t)y * stride;
        uint32_t x;
        for (x = 0u; x < width; x += 4u) {
            uint16_t p0 = src_row[x + 0u];
            uint16_t p1 = src_row[x + 1u];
            uint16_t p2 = src_row[x + 2u];
            uint16_t p3 = src_row[x + 3u];
            uint8_t *g = dst_row + (size_t)(x / 4u) * 7u;
            if (p0 > XRISP_RAW14_MAX_VAL || p1 > XRISP_RAW14_MAX_VAL
                || p2 > XRISP_RAW14_MAX_VAL || p3 > XRISP_RAW14_MAX_VAL)
                return -ERANGE;
            /* MIPI CSI-2 RAW14: 4 upper bytes followed by 3 LSB bytes (6 bits/pixel). */
            g[0] = (uint8_t)(p0 >> 6u);
            g[1] = (uint8_t)(p1 >> 6u);
            g[2] = (uint8_t)(p2 >> 6u);
            g[3] = (uint8_t)(p3 >> 6u);
            g[4] = (uint8_t)((p0 & 0x3Fu) | ((p1 & 0x03u) << 6u));
            g[5] = (uint8_t)(((p1 >> 2u) & 0x0Fu) | ((p2 & 0x0Fu) << 4u));
            g[6] = (uint8_t)(((p2 >> 4u) & 0x03u) | ((p3 & 0x3Fu) << 2u));
        }
        if (stride > min_stride)
            memset(dst_row + min_stride, 0, stride - min_stride);
    }

    *out_bytes = total;
    return 0;
}

int xrisp_raw14_unpack(const uint8_t *src, size_t src_len,
                       uint32_t width, uint32_t height, size_t src_stride,
                       uint16_t *dst_pixels, size_t dst_pixel_cap)
{
    size_t min_stride = 0u;
    size_t stride;
    size_t need_bytes = 0u;
    size_t need_pixels = 0u;
    uint32_t y;
    int rc;

    if (!src || !dst_pixels)
        return -EINVAL;
    rc = validate_dims_packed(width, height, &need_pixels);
    if (rc != 0)
        return rc;
    if (dst_pixel_cap < need_pixels)
        return -ENOSPC;
    rc = xrisp_raw14_min_stride(width, &min_stride);
    if (rc != 0)
        return rc;
    stride = (src_stride == 0u) ? min_stride : src_stride;
    if (stride < min_stride)
        return -EINVAL;
    if (mul_size_checked(stride, (size_t)height, &need_bytes) != 0)
        return -EOVERFLOW;
    if (src_len < need_bytes)
        return -EBADMSG;

    for (y = 0u; y < height; ++y) {
        const uint8_t *src_row = src + (size_t)y * stride;
        uint16_t *dst_row = dst_pixels + (size_t)y * (size_t)width;
        uint32_t x;
        for (x = 0u; x < width; x += 4u) {
            const uint8_t *g = src_row + (size_t)(x / 4u) * 7u;
            uint32_t lsb0 = (uint32_t)(g[4] & 0x3Fu);
            uint32_t lsb1 = (uint32_t)(((uint32_t)(g[4] >> 6u)) | (((uint32_t)(g[5] & 0x0Fu)) << 2u));
            uint32_t lsb2 = (uint32_t)(((uint32_t)(g[5] >> 4u)) | (((uint32_t)(g[6] & 0x03u)) << 4u));
            uint32_t lsb3 = (uint32_t)(g[6] >> 2u);
            dst_row[x + 0u] = (uint16_t)(((uint32_t)g[0] << 6u) | lsb0);
            dst_row[x + 1u] = (uint16_t)(((uint32_t)g[1] << 6u) | lsb1);
            dst_row[x + 2u] = (uint16_t)(((uint32_t)g[2] << 6u) | lsb2);
            dst_row[x + 3u] = (uint16_t)(((uint32_t)g[3] << 6u) | lsb3);
        }
    }
    return 0;
}

int xrisp_raw10_pack(const uint16_t *pixels, uint32_t width, uint32_t height,
                     uint8_t *dst, size_t dst_stride, size_t dst_cap,
                     size_t *out_bytes)
{
    size_t min_stride = 0u;
    size_t stride;
    size_t total = 0u;
    uint32_t y;
    int rc;

    if (!pixels || !dst || !out_bytes)
        return -EINVAL;
    rc = validate_dims_packed(width, height, NULL);
    if (rc != 0)
        return rc;
    rc = xrisp_raw10_min_stride(width, &min_stride);
    if (rc != 0)
        return rc;
    stride = (dst_stride == 0u) ? min_stride : dst_stride;
    if (stride < min_stride)
        return -EINVAL;
    if (mul_size_checked(stride, (size_t)height, &total) != 0)
        return -EOVERFLOW;
    if (dst_cap < total)
        return -ENOSPC;

    for (y = 0u; y < height; ++y) {
        const uint16_t *src_row = pixels + (size_t)y * (size_t)width;
        uint8_t *dst_row = dst + (size_t)y * stride;
        uint32_t x;
        for (x = 0u; x < width; x += 4u) {
            uint16_t p0 = src_row[x + 0u];
            uint16_t p1 = src_row[x + 1u];
            uint16_t p2 = src_row[x + 2u];
            uint16_t p3 = src_row[x + 3u];
            uint8_t *g = dst_row + (size_t)(x / 4u) * 5u;
            if (p0 > XRISP_RAW10_MAX_VAL || p1 > XRISP_RAW10_MAX_VAL
                || p2 > XRISP_RAW10_MAX_VAL || p3 > XRISP_RAW10_MAX_VAL)
                return -ERANGE;
            /* MIPI CSI-2 RAW10: 4 upper bytes + 1 byte of 2-bit LSBs. */
            g[0] = (uint8_t)(p0 >> 2u);
            g[1] = (uint8_t)(p1 >> 2u);
            g[2] = (uint8_t)(p2 >> 2u);
            g[3] = (uint8_t)(p3 >> 2u);
            g[4] = (uint8_t)((p0 & 0x03u)
                             | ((p1 & 0x03u) << 2u)
                             | ((p2 & 0x03u) << 4u)
                             | ((p3 & 0x03u) << 6u));
        }
        if (stride > min_stride)
            memset(dst_row + min_stride, 0, stride - min_stride);
    }

    *out_bytes = total;
    return 0;
}

int xrisp_raw10_unpack(const uint8_t *src, size_t src_len,
                       uint32_t width, uint32_t height, size_t src_stride,
                       uint16_t *dst_pixels, size_t dst_pixel_cap)
{
    size_t min_stride = 0u;
    size_t stride;
    size_t need_bytes = 0u;
    size_t need_pixels = 0u;
    uint32_t y;
    int rc;

    if (!src || !dst_pixels)
        return -EINVAL;
    rc = validate_dims_packed(width, height, &need_pixels);
    if (rc != 0)
        return rc;
    if (dst_pixel_cap < need_pixels)
        return -ENOSPC;
    rc = xrisp_raw10_min_stride(width, &min_stride);
    if (rc != 0)
        return rc;
    stride = (src_stride == 0u) ? min_stride : src_stride;
    if (stride < min_stride)
        return -EINVAL;
    if (mul_size_checked(stride, (size_t)height, &need_bytes) != 0)
        return -EOVERFLOW;
    if (src_len < need_bytes)
        return -EBADMSG;

    for (y = 0u; y < height; ++y) {
        const uint8_t *src_row = src + (size_t)y * stride;
        uint16_t *dst_row = dst_pixels + (size_t)y * (size_t)width;
        uint32_t x;
        for (x = 0u; x < width; x += 4u) {
            const uint8_t *g = src_row + (size_t)(x / 4u) * 5u;
            dst_row[x + 0u] = (uint16_t)(((uint32_t)g[0] << 2u) | (uint32_t)(g[4] & 0x03u));
            dst_row[x + 1u] = (uint16_t)(((uint32_t)g[1] << 2u) | (uint32_t)((g[4] >> 2u) & 0x03u));
            dst_row[x + 2u] = (uint16_t)(((uint32_t)g[2] << 2u) | (uint32_t)((g[4] >> 4u) & 0x03u));
            dst_row[x + 3u] = (uint16_t)(((uint32_t)g[3] << 2u) | (uint32_t)((g[4] >> 6u) & 0x03u));
        }
    }
    return 0;
}

int xrisp_raw16_unpack_le(const uint8_t *src, size_t src_len,
                          uint32_t width, uint32_t height, size_t src_stride,
                          uint16_t *dst_pixels, size_t dst_pixel_cap)
{
    size_t min_stride = 0u;
    size_t stride;
    size_t need_bytes = 0u;
    size_t need_pixels = 0u;
    uint32_t y;

    if (!src || !dst_pixels || width == 0u || height == 0u)
        return -EINVAL;
    if (width > XRISP_RAW_MAX_WIDTH || height > XRISP_RAW_MAX_HEIGHT)
        return -EINVAL;
    if (mul_size_checked((size_t)width, (size_t)height, &need_pixels) != 0
        || need_pixels > XRISP_RAW_MAX_PIXELS)
        return -EOVERFLOW;
    if (dst_pixel_cap < need_pixels)
        return -ENOSPC;
    if (mul_size_checked((size_t)width, 2u, &min_stride) != 0)
        return -EOVERFLOW;
    stride = (src_stride == 0u) ? min_stride : src_stride;
    if (stride < min_stride)
        return -EINVAL;
    if (mul_size_checked(stride, (size_t)height, &need_bytes) != 0)
        return -EOVERFLOW;
    if (src_len < need_bytes)
        return -EBADMSG;

    for (y = 0u; y < height; ++y) {
        const uint8_t *src_row = src + (size_t)y * stride;
        uint16_t *dst_row = dst_pixels + (size_t)y * (size_t)width;
        uint32_t x;
        for (x = 0u; x < width; ++x)
            dst_row[x] = xrisp_get_le16(src_row + (size_t)x * 2u);
    }
    return 0;
}

int xrisp_raw10_unpack_by_hal_fmt_ex(const uint8_t *src, size_t src_len,
                                     uint32_t hal_fmt, uint8_t plain16_align,
                                     uint32_t width, uint32_t height,
                                     size_t src_stride,
                                     uint16_t *dst_pixels, size_t dst_pixel_cap,
                                     uint8_t *out_sample_bits,
                                     uint8_t *out_msb_shift,
                                     uint8_t *out_align_ambiguous)
{
    size_t count = 0u;
    int rc;

    if (out_sample_bits)
        *out_sample_bits = 10u;
    if (out_msb_shift)
        *out_msb_shift = 0u;
    if (out_align_ambiguous)
        *out_align_ambiguous = 0u;
    if (plain16_align > XRISP_PLAIN16_ALIGN_RAW16)
        return -EINVAL;

    if (hal_fmt == XRISP_HAL_FMT_RAW10_PACKED) {
        return xrisp_raw10_unpack(src, src_len, width, height, src_stride,
                                  dst_pixels, dst_pixel_cap);
    }
    if (hal_fmt != XRISP_HAL_FMT_RAW10_UNPACKED)
        return -ENOTSUP;

    rc = xrisp_raw16_unpack_le(src, src_len, width, height, src_stride,
                               dst_pixels, dst_pixel_cap);
    if (rc != 0)
        return rc;

    count = (size_t)width * (size_t)height;
    if (plain16_align == XRISP_PLAIN16_ALIGN_LSB) {
        size_t i;
        for (i = 0u; i < count; ++i) {
            if (dst_pixels[i] > XRISP_RAW10_MAX_VAL)
                return -ERANGE;
        }
        if (out_sample_bits) *out_sample_bits = 10u;
        if (out_msb_shift)   *out_msb_shift = 0u;
        return 0;
    }
    if (plain16_align == XRISP_PLAIN16_ALIGN_MSB) {
        size_t i;
        for (i = 0u; i < count; ++i)
            dst_pixels[i] = (uint16_t)(dst_pixels[i] >> 6u);
        if (out_sample_bits) *out_sample_bits = 10u;
        if (out_msb_shift)   *out_msb_shift = 6u;
        return 0;
    }
    if (plain16_align == XRISP_PLAIN16_ALIGN_RAW16) {
        if (out_sample_bits) *out_sample_bits = 16u;
        if (out_msb_shift)   *out_msb_shift = 0u;
        return 0;
    }

    /* XRISP_PLAIN16_ALIGN_AUTO: inspect sample range and low-6-bit occupancy. */
    {
        uint16_t max_raw = 0u;
        uint16_t or_low6 = 0u;
        size_t i;
        for (i = 0u; i < count; ++i) {
            uint16_t p = dst_pixels[i];
            if (p > max_raw)
                max_raw = p;
            or_low6 |= (uint16_t)(p & 0x3fu);
        }
        if (max_raw == 0u) {
            if (out_sample_bits) *out_sample_bits = 10u;
            if (out_msb_shift)   *out_msb_shift = 0u;
        } else if (max_raw <= XRISP_RAW10_MAX_VAL) {
            /*
             * Non-zero frame with all values <= 1023: treat as LSB 10-bit, but flag
             * ambiguity if every non-zero pixel is a multiple of 64 (possible dark
             * MSB-aligned 10-in-16 frame with raw10 <= 15).
             */
            if (out_sample_bits) *out_sample_bits = 10u;
            if (out_msb_shift)   *out_msb_shift = 0u;
            if (or_low6 == 0u && out_align_ambiguous)
                *out_align_ambiguous = 1u;
        } else if (or_low6 == 0u) {
            /* MSB-aligned 10-bit Plain16 (bits [15:6], zero low 6 bits): normalize >> 6. */
            for (i = 0u; i < count; ++i)
                dst_pixels[i] = (uint16_t)(dst_pixels[i] >> 6u);
            if (out_sample_bits) *out_sample_bits = 10u;
            if (out_msb_shift)   *out_msb_shift = 6u;
        } else {
            /* Full 16-bit samples: preserve raw codes without lossy shift. */
            if (out_sample_bits) *out_sample_bits = 16u;
            if (out_msb_shift)   *out_msb_shift = 0u;
        }
    }
    return 0;
}

int xrisp_raw10_unpack_by_hal_fmt(const uint8_t *src, size_t src_len,
                                  uint32_t hal_fmt,
                                  uint32_t width, uint32_t height,
                                  size_t src_stride,
                                  uint16_t *dst_pixels, size_t dst_pixel_cap,
                                  uint8_t *out_sample_bits,
                                  uint8_t *out_msb_shift)
{
    return xrisp_raw10_unpack_by_hal_fmt_ex(src, src_len, hal_fmt,
                                            XRISP_PLAIN16_ALIGN_AUTO,
                                            width, height, src_stride,
                                            dst_pixels, dst_pixel_cap,
                                            out_sample_bits, out_msb_shift, NULL);
}

int xrisp_raw16_encode(const uint16_t *pixels, uint32_t width, uint32_t height,
                       uint8_t shift_left,
                       uint8_t *dst, size_t dst_cap, size_t *out_len)
{
    size_t count = 0u;
    size_t bytes = 0u;
    size_t i;

    if (!pixels || !dst || !out_len || width == 0u || height == 0u || shift_left > 6u)
        return -EINVAL;
    if (width > XRISP_RAW_MAX_WIDTH || height > XRISP_RAW_MAX_HEIGHT)
        return -EINVAL;
    if (mul_size_checked((size_t)width, (size_t)height, &count) != 0 || count > XRISP_RAW_MAX_PIXELS)
        return -EOVERFLOW;
    if (mul_size_checked(count, 2u, &bytes) != 0)
        return -EOVERFLOW;
    if (dst_cap < bytes)
        return -ENOSPC;

    for (i = 0u; i < count; ++i) {
        uint32_t v = (uint32_t)pixels[i] << shift_left;
        if (v > 0xFFFFu)
            return -ERANGE;
        xrisp_put_le16(dst + i * 2u, (uint16_t)v);
    }
    *out_len = bytes;
    return 0;
}

int xrisp_pgm16_encode(const uint16_t *pixels, uint32_t width, uint32_t height,
                       uint16_t maxval,
                       uint8_t *dst, size_t dst_cap, size_t *out_len)
{
    char hdr[64];
    int hlen;
    size_t count = 0u;
    size_t pbytes = 0u;
    size_t total;
    size_t i;

    if (!pixels || !dst || !out_len || width == 0u || height == 0u)
        return -EINVAL;
    if (maxval < 256u)
        return -EINVAL; /* 16-bit Netpbm P5 requires 256 <= maxval <= 65535 */
    if (width > XRISP_RAW_MAX_WIDTH || height > XRISP_RAW_MAX_HEIGHT)
        return -EINVAL;
    if (mul_size_checked((size_t)width, (size_t)height, &count) != 0 || count > XRISP_RAW_MAX_PIXELS)
        return -EOVERFLOW;
    if (mul_size_checked(count, 2u, &pbytes) != 0)
        return -EOVERFLOW;

    hlen = snprintf(hdr, sizeof(hdr), "P5\n%u %u\n%u\n", width, height, (unsigned)maxval);
    if (hlen <= 0 || (size_t)hlen >= sizeof(hdr))
        return -EINVAL;
    if ((size_t)hlen > SIZE_MAX - pbytes)
        return -EOVERFLOW;
    total = (size_t)hlen + pbytes;
    if (dst_cap < total)
        return -ENOSPC;

    memcpy(dst, hdr, (size_t)hlen);
    for (i = 0u; i < count; ++i) {
        uint16_t v = pixels[i];
        if (v > maxval)
            return -ERANGE;
        /* Netpbm P5 16-bit samples are big-endian. */
        dst[(size_t)hlen + i * 2u + 0u] = (uint8_t)((v >> 8u) & 0xFFu);
        dst[(size_t)hlen + i * 2u + 1u] = (uint8_t)(v & 0xFFu);
    }

    *out_len = total;
    return 0;
}

typedef struct dng_layout {
    const char *make;
    const char *model;
    const char *software;
    const char *unique_model;
    size_t      make_len;
    size_t      model_len;
    size_t      sw_len;
    size_t      um_len;
    uint16_t    white_level;
    size_t      off_make;
    size_t      off_model;
    size_t      off_sw;
    size_t      off_um;
    size_t      off_cm1;
    size_t      off_neutral;
    size_t      off_active;
    size_t      strip_off;
    size_t      strip_bytes;
    size_t      total_size;
} dng_layout_t;

static bool is_valid_tiff_ascii_str(const char *s, size_t max_with_nul, size_t *out_len)
{
    size_t i = 0u;
    if (!s || s[0] == '\0')
        return false;
    while (s[i] != '\0') {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c > 0x7Eu)
            return false;
        ++i;
        if (i >= max_with_nul)
            return false;
    }
    *out_len = i + 1u;
    return true;
}

static bool is_valid_as_shot_pair(uint32_t num, uint32_t den)
{
    if (num == 0u && den == 0u)
        return true; /* Unspecified -> default 1/1 */
    return num != 0u && den != 0u;
}

static bool ranges_overlap(size_t a_off, size_t a_len, size_t b_off, size_t b_len)
{
    if (a_len == 0u || b_len == 0u)
        return false;
    return a_off < b_off + b_len && b_off < a_off + a_len;
}

static int compute_dng_layout(const xrisp_dng_meta_t *meta, dng_layout_t *l)
{
    size_t pixels = 0u;
    size_t cur;

    if (!meta || !l)
        return -EINVAL;
    if (meta->width == 0u || meta->height == 0u
        || meta->width > XRISP_RAW_MAX_WIDTH || meta->height > XRISP_RAW_MAX_HEIGHT)
        return -EINVAL;
    if ((meta->width % 2u) != 0u || (meta->height % 2u) != 0u)
        return -EINVAL;
    if (meta->raw_bits != 14u && meta->raw_bits != 10u && meta->raw_bits != 16u)
        return -EINVAL;
    if (meta->bayer_order > XRISP_BAYER_BGGR)
        return -EINVAL;

    memset(l, 0, sizeof(*l));
    {
        uint16_t max_for_bits = (meta->raw_bits == 16u)
                                    ? 65535u
                                    : ((meta->raw_bits == 14u)
                                           ? XRISP_RAW14_MAX_VAL
                                           : XRISP_RAW10_MAX_VAL);
        if (meta->white_level != 0u) {
            if (meta->white_level > max_for_bits)
                return -EINVAL;
            l->white_level = meta->white_level;
        } else {
            l->white_level = max_for_bits;
        }
    }
    if (meta->black_level > l->white_level)
        return -EINVAL;

    if (!is_valid_as_shot_pair(meta->as_shot_r_num, meta->as_shot_r_den)
        || !is_valid_as_shot_pair(meta->as_shot_g_num, meta->as_shot_g_den)
        || !is_valid_as_shot_pair(meta->as_shot_b_num, meta->as_shot_b_den))
        return -EINVAL;

    l->make = (meta->make && meta->make[0] != '\0') ? meta->make : "X-Ring Open";
    l->model = (meta->model && meta->model[0] != '\0')
                   ? meta->model
                   : ((meta->raw_bits == 16u)
                          ? "XRING-O1 RAW16"
                          : ((meta->raw_bits == 14u) ? "XRING-O1 RAW14" : "XRING-O1 RAW10"));
    l->software = (meta->software && meta->software[0] != '\0') ? meta->software : "libxrisp_cdi 0.1.0";
    l->unique_model = "X-Ring Open XRING-O1";

    if (!is_valid_tiff_ascii_str(l->make, 128u, &l->make_len)
        || !is_valid_tiff_ascii_str(l->model, 128u, &l->model_len)
        || !is_valid_tiff_ascii_str(l->software, 128u, &l->sw_len)
        || !is_valid_tiff_ascii_str(l->unique_model, 128u, &l->um_len))
        return -EINVAL;

    if (mul_size_checked((size_t)meta->width, (size_t)meta->height, &pixels) != 0
        || pixels > XRISP_RAW_MAX_PIXELS)
        return -EOVERFLOW;
    if (mul_size_checked(pixels, 2u, &l->strip_bytes) != 0)
        return -EOVERFLOW;

    cur = align_up(DNG_IFD_OFFSET + DNG_IFD_SIZE, 4u);
    if (l->make_len > 4u) {
        l->off_make = cur;
        cur = align_up(cur + l->make_len, 4u);
    }
    if (l->model_len > 4u) {
        l->off_model = cur;
        cur = align_up(cur + l->model_len, 4u);
    }
    if (l->sw_len > 4u) {
        l->off_sw = cur;
        cur = align_up(cur + l->sw_len, 4u);
    }
    if (l->um_len > 4u) {
        l->off_um = cur;
        cur = align_up(cur + l->um_len, 4u);
    }
    l->off_cm1 = cur;
    cur += 9u * 8u; /* 9 SRATIONAL (72 bytes) */
    l->off_neutral = cur;
    cur += 3u * 8u; /* 3 RATIONAL (24 bytes) */
    l->off_active = cur;
    cur += 4u * 4u; /* 4 LONG (16 bytes) */

    l->strip_off = align_up(cur, 16u);
    if (l->strip_off > SIZE_MAX - l->strip_bytes)
        return -EOVERFLOW;
    l->total_size = l->strip_off + l->strip_bytes;
    if (l->total_size > (size_t)UINT32_MAX)
        return -EOVERFLOW;
    return 0;
}

static void put_ifd_entry_u32(uint8_t *ifd, size_t *idx, uint16_t tag,
                              uint16_t type, uint32_t count, uint32_t val_or_off)
{
    uint8_t *e = ifd + 2u + (*idx) * 12u;
    xrisp_put_le16(e + 0u, tag);
    xrisp_put_le16(e + 2u, type);
    xrisp_put_le32(e + 4u, count);
    xrisp_put_le32(e + 8u, val_or_off);
    (*idx)++;
}

static void put_ifd_entry_bytes4(uint8_t *ifd, size_t *idx, uint16_t tag,
                                 uint16_t type, uint32_t count, const uint8_t v[4])
{
    uint8_t *e = ifd + 2u + (*idx) * 12u;
    xrisp_put_le16(e + 0u, tag);
    xrisp_put_le16(e + 2u, type);
    xrisp_put_le32(e + 4u, count);
    memcpy(e + 8u, v, 4u);
    (*idx)++;
}

static void put_ifd_ascii(uint8_t *base, uint8_t *ifd, size_t *idx, uint16_t tag,
                          const char *str, size_t slen, size_t ext_off)
{
    if (slen <= 4u) {
        uint8_t tmp[4] = { 0u, 0u, 0u, 0u };
        memcpy(tmp, str, slen);
        put_ifd_entry_bytes4(ifd, idx, tag, TIFF_TYPE_ASCII, (uint32_t)slen, tmp);
    } else {
        memcpy(base + ext_off, str, slen);
        put_ifd_entry_u32(ifd, idx, tag, TIFF_TYPE_ASCII, (uint32_t)slen, (uint32_t)ext_off);
    }
}

static void cfa_bytes_for_order(uint8_t bayer_order, uint8_t out[4])
{
    switch (bayer_order) {
    case XRISP_BAYER_GRBG: out[0] = 1u; out[1] = 0u; out[2] = 2u; out[3] = 1u; break;
    case XRISP_BAYER_GBRG: out[0] = 1u; out[1] = 2u; out[2] = 0u; out[3] = 1u; break;
    case XRISP_BAYER_BGGR: out[0] = 2u; out[1] = 1u; out[2] = 1u; out[3] = 0u; break;
    case XRISP_BAYER_RGGB:
    default:               out[0] = 0u; out[1] = 1u; out[2] = 1u; out[3] = 2u; break;
    }
}

int xrisp_dng_calc_size(const xrisp_dng_meta_t *meta, size_t *out_size)
{
    dng_layout_t l;
    int rc;
    if (!meta || !out_size)
        return -EINVAL;
    rc = compute_dng_layout(meta, &l);
    if (rc != 0)
        return rc;
    *out_size = l.total_size;
    return 0;
}

int xrisp_dng_encode(const xrisp_dng_meta_t *meta,
                     const uint16_t *pixels, size_t pixel_count,
                     uint8_t *dst, size_t dst_cap, size_t *out_len)
{
    dng_layout_t l;
    uint8_t *ifd;
    uint8_t cfa[4];
    uint8_t dng_ver[4] = { 1u, 4u, 0u, 0u };
    uint8_t dng_bver[4] = { 1u, 1u, 0u, 0u };
    uint8_t cfa_dim[4] = { 2u, 0u, 2u, 0u };
    uint8_t bl_dim[4] = { 1u, 0u, 1u, 0u };
    size_t idx = 0u;
    size_t i;
    int rc;

    if (!meta || !pixels || !dst || !out_len)
        return -EINVAL;
    rc = compute_dng_layout(meta, &l);
    if (rc != 0)
        return rc;
    if (pixel_count != (size_t)meta->width * (size_t)meta->height)
        return -EINVAL;
    if (dst_cap < l.total_size)
        return -ENOSPC;

    /* Validate pixel range before writing. */
    for (i = 0u; i < pixel_count; ++i) {
        if (pixels[i] > l.white_level)
            return -ERANGE;
    }

    memset(dst, 0, l.strip_off);

    /* Little-endian TIFF header ('II', 42, IFD0 @ 8). */
    dst[0] = 'I';
    dst[1] = 'I';
    xrisp_put_le16(dst + 2u, 42u);
    xrisp_put_le32(dst + 4u, DNG_IFD_OFFSET);

    ifd = dst + DNG_IFD_OFFSET;
    xrisp_put_le16(ifd, DNG_IFD_TAG_COUNT);
    cfa_bytes_for_order(meta->bayer_order, cfa);

    /* Strictly ascending TIFF/EP + DNG 1.4.0.0 tag order. */
    put_ifd_entry_u32(ifd, &idx, 254u, TIFF_TYPE_LONG, 1u, 0u);
    put_ifd_entry_u32(ifd, &idx, 256u, TIFF_TYPE_LONG, 1u, meta->width);
    put_ifd_entry_u32(ifd, &idx, 257u, TIFF_TYPE_LONG, 1u, meta->height);
    put_ifd_entry_u32(ifd, &idx, 258u, TIFF_TYPE_SHORT, 1u, 16u);
    put_ifd_entry_u32(ifd, &idx, 259u, TIFF_TYPE_SHORT, 1u, 1u);
    put_ifd_entry_u32(ifd, &idx, 262u, TIFF_TYPE_SHORT, 1u, 32803u);
    put_ifd_ascii(dst, ifd, &idx, 271u, l.make, l.make_len, l.off_make);
    put_ifd_ascii(dst, ifd, &idx, 272u, l.model, l.model_len, l.off_model);
    put_ifd_entry_u32(ifd, &idx, 273u, TIFF_TYPE_LONG, 1u, (uint32_t)l.strip_off);
    put_ifd_entry_u32(ifd, &idx, 274u, TIFF_TYPE_SHORT, 1u, 1u);
    put_ifd_entry_u32(ifd, &idx, 277u, TIFF_TYPE_SHORT, 1u, 1u);
    put_ifd_entry_u32(ifd, &idx, 278u, TIFF_TYPE_LONG, 1u, meta->height);
    put_ifd_entry_u32(ifd, &idx, 279u, TIFF_TYPE_LONG, 1u, (uint32_t)l.strip_bytes);
    put_ifd_entry_u32(ifd, &idx, 284u, TIFF_TYPE_SHORT, 1u, 1u);
    put_ifd_ascii(dst, ifd, &idx, 305u, l.software, l.sw_len, l.off_sw);
    put_ifd_entry_bytes4(ifd, &idx, 33421u, TIFF_TYPE_SHORT, 2u, cfa_dim);
    put_ifd_entry_bytes4(ifd, &idx, 33422u, TIFF_TYPE_BYTE, 4u, cfa);
    put_ifd_entry_bytes4(ifd, &idx, 50706u, TIFF_TYPE_BYTE, 4u, dng_ver);
    put_ifd_entry_bytes4(ifd, &idx, 50707u, TIFF_TYPE_BYTE, 4u, dng_bver);
    put_ifd_ascii(dst, ifd, &idx, 50708u, l.unique_model, l.um_len, l.off_um);
    put_ifd_entry_bytes4(ifd, &idx, 50713u, TIFF_TYPE_SHORT, 2u, bl_dim);
    put_ifd_entry_u32(ifd, &idx, 50714u, TIFF_TYPE_LONG, 1u, meta->black_level);
    put_ifd_entry_u32(ifd, &idx, 50717u, TIFF_TYPE_LONG, 1u, l.white_level);
    put_ifd_entry_u32(ifd, &idx, 50721u, TIFF_TYPE_SRATIONAL, 9u, (uint32_t)l.off_cm1);
    put_ifd_entry_u32(ifd, &idx, 50728u, TIFF_TYPE_RATIONAL, 3u, (uint32_t)l.off_neutral);
    put_ifd_entry_u32(ifd, &idx, 50778u, TIFF_TYPE_SHORT, 1u, 21u); /* D65 */
    put_ifd_entry_u32(ifd, &idx, 50829u, TIFF_TYPE_LONG, 4u, (uint32_t)l.off_active);

    /* Next IFD offset = 0. */
    xrisp_put_le32(ifd + 2u + DNG_IFD_TAG_COUNT * 12u, 0u);

    /* Independent identity 3x3 ColorMatrix1 (zero OEM calibration data). */
    for (i = 0u; i < 9u; ++i) {
        uint32_t num = (i == 0u || i == 4u || i == 8u) ? 10000u : 0u;
        xrisp_put_le32(dst + l.off_cm1 + i * 8u + 0u, num);
        xrisp_put_le32(dst + l.off_cm1 + i * 8u + 4u, 10000u);
    }

    /* AsShotNeutral (default 1/1, 1/1, 1/1). */
    {
        uint32_t rn = (meta->as_shot_r_num != 0u) ? meta->as_shot_r_num : 1u;
        uint32_t rd = (meta->as_shot_r_num != 0u) ? meta->as_shot_r_den : 1u;
        uint32_t gn = (meta->as_shot_g_num != 0u) ? meta->as_shot_g_num : 1u;
        uint32_t gd = (meta->as_shot_g_num != 0u) ? meta->as_shot_g_den : 1u;
        uint32_t bn = (meta->as_shot_b_num != 0u) ? meta->as_shot_b_num : 1u;
        uint32_t bd = (meta->as_shot_b_num != 0u) ? meta->as_shot_b_den : 1u;
        xrisp_put_le32(dst + l.off_neutral + 0u, rn);
        xrisp_put_le32(dst + l.off_neutral + 4u, rd);
        xrisp_put_le32(dst + l.off_neutral + 8u, gn);
        xrisp_put_le32(dst + l.off_neutral + 12u, gd);
        xrisp_put_le32(dst + l.off_neutral + 16u, bn);
        xrisp_put_le32(dst + l.off_neutral + 20u, bd);
    }

    /* ActiveArea = [top=0, left=0, bottom=height, right=width]. */
    xrisp_put_le32(dst + l.off_active + 0u, 0u);
    xrisp_put_le32(dst + l.off_active + 4u, 0u);
    xrisp_put_le32(dst + l.off_active + 8u, meta->height);
    xrisp_put_le32(dst + l.off_active + 12u, meta->width);

    /* Uncompressed little-endian 16-bit pixel strip. */
    for (i = 0u; i < pixel_count; ++i)
        xrisp_put_le16(dst + l.strip_off + i * 2u, pixels[i]);

    *out_len = l.total_size;
    return 0;
}

static size_t tiff_type_size(uint16_t type)
{
    switch (type) {
    case TIFF_TYPE_BYTE:
    case TIFF_TYPE_ASCII:     return 1u;
    case TIFF_TYPE_SHORT:     return 2u;
    case TIFF_TYPE_LONG:      return 4u;
    case TIFF_TYPE_RATIONAL:
    case TIFF_TYPE_SRATIONAL: return 8u;
    default:                  return 0u;
    }
}

int xrisp_dng_validate(const uint8_t *buf, size_t len, xrisp_dng_summary_t *out_summary)
{
    xrisp_dng_summary_t s;
    uint32_t ifd_off;
    uint32_t next_ifd_off;
    uint16_t count;
    uint32_t prev_tag = 0u;
    bool have_prev = false;
    bool seen_w = false, seen_h = false, seen_bps = false, seen_photo = false;
    bool seen_soff = false, seen_sbytes = false, seen_cfa = false, seen_dngv = false;
    bool seen_wl = false, seen_comp = false;
    bool seen_rps = false, seen_active = false;
    uint32_t rows_per_strip = 0u;
    uint32_t active_area[4] = { 0u, 0u, 0u, 0u };
    size_t ext_offs[256];
    size_t ext_lens[256];
    size_t ext_cnt = 0u;
    size_t ifd_size;
    size_t i;
    size_t expect_bytes = 0u;
    size_t pixels = 0u;
    unsigned cfa_hist[3] = { 0u, 0u, 0u };

    if (!buf)
        return -EINVAL;
    if (len < DNG_HDR_SIZE + 6u)
        return -EBADMSG;
    if (buf[0] != 'I' || buf[1] != 'I' || xrisp_get_le16(buf + 2u) != 42u)
        return -EBADMSG;

    ifd_off = xrisp_get_le32(buf + 4u);
    if ((size_t)ifd_off < DNG_HDR_SIZE || (size_t)ifd_off > len - 6u)
        return -EBADMSG;

    count = xrisp_get_le16(buf + ifd_off);
    if (count == 0u || count > 256u)
        return -EBADMSG;
    ifd_size = 2u + (size_t)count * 12u + 4u;
    if (ifd_size > len - (size_t)ifd_off)
        return -EBADMSG;

    next_ifd_off = xrisp_get_le32(buf + (size_t)ifd_off + 2u + (size_t)count * 12u);
    if (next_ifd_off != 0u
        && ((size_t)next_ifd_off < DNG_HDR_SIZE || (size_t)next_ifd_off > len - 6u))
        return -EBADMSG;

    memset(&s, 0, sizeof(s));
    s.tag_count = count;

    for (i = 0u; i < count; ++i) {
        const uint8_t *e = buf + ifd_off + 2u + i * 12u;
        uint16_t tag = xrisp_get_le16(e + 0u);
        uint16_t type = xrisp_get_le16(e + 2u);
        uint32_t cnt = xrisp_get_le32(e + 4u);
        uint32_t voff = xrisp_get_le32(e + 8u);
        size_t tsz = tiff_type_size(type);
        size_t total_b = 0u;
        const uint8_t *val_ptr;

        if (have_prev && (uint32_t)tag <= prev_tag)
            return -EBADMSG; /* TIFF requires strictly ascending tag order */
        prev_tag = tag;
        have_prev = true;

        if (tsz == 0u || cnt == 0u)
            return -EBADMSG;
        if (mul_size_checked(tsz, (size_t)cnt, &total_b) != 0)
            return -EBADMSG;
        if (total_b > 4u) {
            if ((size_t)voff < DNG_HDR_SIZE || (size_t)voff > len || total_b > len - (size_t)voff)
                return -EBADMSG;
            if (ranges_overlap((size_t)voff, total_b, (size_t)ifd_off, ifd_size))
                return -EBADMSG;
            ext_offs[ext_cnt] = (size_t)voff;
            ext_lens[ext_cnt] = total_b;
            ext_cnt++;
            val_ptr = buf + (size_t)voff;
        } else {
            val_ptr = e + 8u;
        }

        /* TIFF 6.0 ASCII values must be 7-bit ASCII and NUL-terminated. */
        if (type == TIFF_TYPE_ASCII) {
            size_t k;
            if (val_ptr[cnt - 1u] != 0u)
                return -EBADMSG;
            for (k = 0u; k < (size_t)cnt; ++k) {
                if (val_ptr[k] > 0x7Fu)
                    return -EBADMSG;
            }
        }

        /* Rational denominators must never be zero. */
        if (type == TIFF_TYPE_RATIONAL || type == TIFF_TYPE_SRATIONAL) {
            size_t k;
            for (k = 0u; k < (size_t)cnt; ++k) {
                if (xrisp_get_le32(val_ptr + k * 8u + 4u) == 0u)
                    return -EBADMSG;
            }
        }

        switch (tag) {
        case 256u:
            if (cnt != 1u || (type != TIFF_TYPE_LONG && type != TIFF_TYPE_SHORT))
                return -EBADMSG;
            s.width = (type == TIFF_TYPE_SHORT) ? xrisp_get_le16(e + 8u) : voff;
            seen_w = true;
            break;
        case 257u:
            if (cnt != 1u || (type != TIFF_TYPE_LONG && type != TIFF_TYPE_SHORT))
                return -EBADMSG;
            s.height = (type == TIFF_TYPE_SHORT) ? xrisp_get_le16(e + 8u) : voff;
            seen_h = true;
            break;
        case 258u:
            if (cnt != 1u || type != TIFF_TYPE_SHORT)
                return -EBADMSG;
            s.bits_per_sample = xrisp_get_le16(e + 8u);
            seen_bps = true;
            break;
        case 259u:
            if (cnt != 1u || type != TIFF_TYPE_SHORT || xrisp_get_le16(e + 8u) != 1u)
                return -EBADMSG;
            seen_comp = true;
            break;
        case 262u:
            if (cnt != 1u || type != TIFF_TYPE_SHORT)
                return -EBADMSG;
            s.photometric = xrisp_get_le16(e + 8u);
            seen_photo = true;
            break;
        case 273u:
            if (cnt != 1u || type != TIFF_TYPE_LONG)
                return -EBADMSG;
            s.strip_offset = voff;
            seen_soff = true;
            break;
        case 277u:
            if (cnt != 1u || type != TIFF_TYPE_SHORT || xrisp_get_le16(e + 8u) != 1u)
                return -EBADMSG;
            break;
        case 278u:
            if (cnt != 1u || (type != TIFF_TYPE_LONG && type != TIFF_TYPE_SHORT))
                return -EBADMSG;
            rows_per_strip = (type == TIFF_TYPE_SHORT) ? xrisp_get_le16(e + 8u) : voff;
            seen_rps = true;
            break;
        case 279u:
            if (cnt != 1u || type != TIFF_TYPE_LONG)
                return -EBADMSG;
            s.strip_byte_count = voff;
            seen_sbytes = true;
            break;
        case 284u:
            if (cnt != 1u || type != TIFF_TYPE_SHORT || xrisp_get_le16(e + 8u) != 1u)
                return -EBADMSG;
            break;
        case 33421u:
            if (cnt != 2u || type != TIFF_TYPE_SHORT
                || xrisp_get_le16(e + 8u) != 2u || xrisp_get_le16(e + 10u) != 2u)
                return -EBADMSG;
            break;
        case 33422u:
            if (cnt != 4u || type != TIFF_TYPE_BYTE)
                return -EBADMSG;
            memcpy(s.cfa_pattern, e + 8u, 4u);
            seen_cfa = true;
            break;
        case 50706u:
            if (cnt != 4u || type != TIFF_TYPE_BYTE)
                return -EBADMSG;
            memcpy(s.dng_version, e + 8u, 4u);
            seen_dngv = true;
            break;
        case 50714u:
            if (cnt != 1u || (type != TIFF_TYPE_LONG && type != TIFF_TYPE_SHORT))
                return -EBADMSG;
            s.black_level = (type == TIFF_TYPE_SHORT) ? xrisp_get_le16(e + 8u) : voff;
            break;
        case 50717u:
            if (cnt != 1u || (type != TIFF_TYPE_LONG && type != TIFF_TYPE_SHORT))
                return -EBADMSG;
            s.white_level = (type == TIFF_TYPE_SHORT) ? xrisp_get_le16(e + 8u) : voff;
            seen_wl = true;
            break;
        case 50721u:
            if (cnt != 9u || type != TIFF_TYPE_SRATIONAL)
                return -EBADMSG;
            break;
        case 50728u:
            if (cnt != 3u || type != TIFF_TYPE_RATIONAL)
                return -EBADMSG;
            if (xrisp_get_le32(val_ptr + 0u) == 0u
                || xrisp_get_le32(val_ptr + 8u) == 0u
                || xrisp_get_le32(val_ptr + 16u) == 0u)
                return -EBADMSG;
            break;
        case 50829u:
            if (cnt != 4u || (type != TIFF_TYPE_LONG && type != TIFF_TYPE_SHORT))
                return -EBADMSG;
            if (type == TIFF_TYPE_SHORT) {
                active_area[0] = xrisp_get_le16(val_ptr + 0u);
                active_area[1] = xrisp_get_le16(val_ptr + 2u);
                active_area[2] = xrisp_get_le16(val_ptr + 4u);
                active_area[3] = xrisp_get_le16(val_ptr + 6u);
            } else {
                active_area[0] = xrisp_get_le32(val_ptr + 0u);
                active_area[1] = xrisp_get_le32(val_ptr + 4u);
                active_area[2] = xrisp_get_le32(val_ptr + 8u);
                active_area[3] = xrisp_get_le32(val_ptr + 12u);
            }
            seen_active = true;
            break;
        default:
            break;
        }
    }

    if (!seen_w || !seen_h || !seen_bps || !seen_comp || !seen_photo
        || !seen_soff || !seen_sbytes || !seen_cfa || !seen_dngv || !seen_wl)
        return -EBADMSG;
    if (s.width == 0u || s.height == 0u
        || s.width > XRISP_RAW_MAX_WIDTH || s.height > XRISP_RAW_MAX_HEIGHT
        || (s.width % 2u) != 0u || (s.height % 2u) != 0u)
        return -EBADMSG;
    if (seen_rps && rows_per_strip != s.height)
        return -EBADMSG;
    if (seen_active
        && (active_area[0] >= active_area[2] || active_area[2] > s.height
            || active_area[1] >= active_area[3] || active_area[3] > s.width))
        return -EBADMSG;
    for (i = 0u; i < 4u; ++i) {
        if (s.cfa_pattern[i] > 2u)
            return -EBADMSG;
        cfa_hist[s.cfa_pattern[i]]++;
    }
    if (cfa_hist[0] != 1u || cfa_hist[1] != 2u || cfa_hist[2] != 1u)
        return -EBADMSG;
    if (s.bits_per_sample != 16u || s.photometric != 32803u)
        return -EBADMSG;
    if (s.dng_version[0] < 1u || (s.dng_version[0] == 1u && s.dng_version[1] < 1u))
        return -EBADMSG;
    if (s.white_level == 0u || s.white_level > 65535u || s.black_level > s.white_level)
        return -EBADMSG;
    if (mul_size_checked((size_t)s.width, (size_t)s.height, &pixels) != 0
        || pixels > XRISP_RAW_MAX_PIXELS
        || mul_size_checked(pixels, 2u, &expect_bytes) != 0)
        return -EBADMSG;
    if ((size_t)s.strip_byte_count != expect_bytes)
        return -EBADMSG;
    if ((size_t)s.strip_offset < DNG_HDR_SIZE
        || (size_t)s.strip_offset > len
        || expect_bytes > len - (size_t)s.strip_offset)
        return -EBADMSG;
    if (ranges_overlap((size_t)s.strip_offset, expect_bytes, (size_t)ifd_off, ifd_size))
        return -EBADMSG;
    for (i = 0u; i < ext_cnt; ++i) {
        if (ranges_overlap((size_t)s.strip_offset, expect_bytes, ext_offs[i], ext_lens[i]))
            return -EBADMSG;
    }
    for (i = 0u; i < pixels; ++i) {
        uint16_t pv = xrisp_get_le16(buf + (size_t)s.strip_offset + i * 2u);
        if ((uint32_t)pv > s.white_level)
            return -ERANGE;
    }

    if (out_summary)
        *out_summary = s;
    return 0;
}

#if !defined(O_PATH) && defined(__linux__) && \
    (defined(__aarch64__) || defined(__x86_64__) || defined(__arm__) || \
     defined(__i386__) || defined(__riscv))
#define O_PATH 010000000 /* Linux ABI 0x200000 */
#endif

#ifdef O_PATH
#define XRISP_OPEN_DIR_FLAGS (O_PATH | O_DIRECTORY | O_CLOEXEC)
#else
#define XRISP_OPEN_DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_CLOEXEC)
#endif

static int open_dir_nofollow(const char *dir_path, int *out_fd)
{
    const char *p = dir_path;
    int cur;

    if (!dir_path || dir_path[0] == '\0' || !out_fd)
        return -EINVAL;

    if (p[0] == '/') {
        cur = open("/", XRISP_OPEN_DIR_FLAGS);
        while (*p == '/')
            ++p;
    } else {
        cur = open(".", XRISP_OPEN_DIR_FLAGS);
    }
    if (cur < 0)
        return -errno;

    while (*p != '\0') {
        const char *seg = p;
        char name[NAME_MAX + 1];
        size_t slen;
        int next;

        while (*p != '\0' && *p != '/')
            ++p;
        slen = (size_t)(p - seg);
        while (*p == '/')
            ++p;

        if (slen == 0u || (slen == 1u && seg[0] == '.'))
            continue;
        if (slen >= sizeof(name)) {
            close(cur);
            return -ENAMETOOLONG;
        }
        memcpy(name, seg, slen);
        name[slen] = '\0';

        next = openat(cur, name, XRISP_OPEN_DIR_FLAGS | O_NOFOLLOW);
        if (next < 0) {
            int err = errno;
            if (err == ENOTDIR) {
                struct stat lst;
                if (fstatat(cur, name, &lst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(lst.st_mode))
                    err = ELOOP;
            }
            close(cur);
            return -err;
        }
        close(cur);
        cur = next;
    }

    *out_fd = cur;
    return 0;
}

static int check_not_symlink_or_nonreg(int dirfd, const char *base)
{
    struct stat st;
    if (fstatat(dirfd, base, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(st.st_mode))
            return -ELOOP;
        if (S_ISDIR(st.st_mode))
            return -EISDIR;
        if (!S_ISREG(st.st_mode))
            return -EINVAL;
    } else if (errno != ENOENT) {
        return -errno;
    }
    return 0;
}

int xrisp_write_file_atomic(const char *path, const uint8_t *data, size_t len)
{
    const char *slash;
    char dir_buf[PATH_MAX];
    char base_buf[NAME_MAX + 1];
    char tmp_buf[NAME_MAX + 1];
    size_t base_len;
    int dirfd = -1;
    int tmpfd = -1;
    int rc = 0;
    unsigned attempt;
    size_t off = 0u;

    if (!path || path[0] == '\0' || (!data && len > 0u))
        return -EINVAL;

    slash = strrchr(path, '/');
    if (!slash) {
        dir_buf[0] = '.';
        dir_buf[1] = '\0';
        base_len = strlen(path);
        if (base_len == 0u || base_len >= sizeof(base_buf))
            return -ENAMETOOLONG;
        memcpy(base_buf, path, base_len + 1u);
    } else {
        size_t dlen = (size_t)(slash - path);
        const char *b = slash + 1;
        base_len = strlen(b);
        if (base_len == 0u)
            return -EISDIR;
        if (base_len >= sizeof(base_buf))
            return -ENAMETOOLONG;
        if (dlen == 0u) {
            dir_buf[0] = '/';
            dir_buf[1] = '\0';
        } else {
            if (dlen >= sizeof(dir_buf))
                return -ENAMETOOLONG;
            memcpy(dir_buf, path, dlen);
            dir_buf[dlen] = '\0';
        }
        memcpy(base_buf, b, base_len + 1u);
    }

    if (strcmp(base_buf, ".") == 0 || strcmp(base_buf, "..") == 0)
        return -EINVAL;

    rc = open_dir_nofollow(dir_buf, &dirfd);
    if (rc != 0)
        return rc;

    rc = check_not_symlink_or_nonreg(dirfd, base_buf);
    if (rc != 0) {
        close(dirfd);
        return rc;
    }

    for (attempt = 0u; attempt < 64u; ++attempt) {
        unsigned seq = atomic_fetch_add_explicit(&g_tmp_seq, 1u, memory_order_relaxed);
        int n = snprintf(tmp_buf, sizeof(tmp_buf), ".xrisp_%ld_%u.tmp",
                         (long)getpid(), seq);
        if (n <= 0 || (size_t)n >= sizeof(tmp_buf)) {
            close(dirfd);
            return -ENAMETOOLONG;
        }
        tmpfd = openat(dirfd, tmp_buf,
                       O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC,
                       0644);
        if (tmpfd >= 0)
            break;
        if (errno != EEXIST) {
            rc = -errno;
            close(dirfd);
            return rc;
        }
    }
    if (tmpfd < 0) {
        close(dirfd);
        return -EEXIST;
    }

    while (off < len) {
        ssize_t w = write(tmpfd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            rc = -errno;
            goto fail;
        }
        if (w == 0) {
            rc = -EIO;
            goto fail;
        }
        off += (size_t)w;
    }

    if (close(tmpfd) != 0) {
        tmpfd = -1;
        rc = -errno;
        goto fail;
    }
    tmpfd = -1;

    rc = check_not_symlink_or_nonreg(dirfd, base_buf);
    if (rc != 0)
        goto fail;

    if (renameat(dirfd, tmp_buf, dirfd, base_buf) != 0) {
        rc = -errno;
        goto fail;
    }

    close(dirfd);
    return 0;

fail:
    if (tmpfd >= 0)
        close(tmpfd);
    (void)unlinkat(dirfd, tmp_buf, 0);
    close(dirfd);
    return rc;
}

int xrisp_raw16_write_file(const char *path, const uint16_t *pixels,
                           uint32_t width, uint32_t height, uint8_t shift_left)
{
    size_t count = 0u;
    size_t bytes = 0u;
    size_t out_len = 0u;
    uint8_t *buf;
    int rc;

    if (!path || !pixels || width == 0u || height == 0u || shift_left > 6u)
        return -EINVAL;
    if (width > XRISP_RAW_MAX_WIDTH || height > XRISP_RAW_MAX_HEIGHT)
        return -EINVAL;
    if (mul_size_checked((size_t)width, (size_t)height, &count) != 0 || count > XRISP_RAW_MAX_PIXELS)
        return -EOVERFLOW;
    if (mul_size_checked(count, 2u, &bytes) != 0)
        return -EOVERFLOW;

    buf = (uint8_t *)malloc(bytes);
    if (!buf)
        return -ENOMEM;

    rc = xrisp_raw16_encode(pixels, width, height, shift_left, buf, bytes, &out_len);
    if (rc == 0)
        rc = xrisp_write_file_atomic(path, buf, out_len);
    free(buf);
    return rc;
}

int xrisp_pgm16_write_file(const char *path, const uint16_t *pixels,
                           uint32_t width, uint32_t height, uint16_t maxval)
{
    size_t count = 0u;
    size_t pbytes = 0u;
    size_t cap;
    size_t out_len = 0u;
    uint8_t *buf;
    int rc;

    if (!path || !pixels || width == 0u || height == 0u || maxval < 256u)
        return -EINVAL;
    if (width > XRISP_RAW_MAX_WIDTH || height > XRISP_RAW_MAX_HEIGHT)
        return -EINVAL;
    if (mul_size_checked((size_t)width, (size_t)height, &count) != 0 || count > XRISP_RAW_MAX_PIXELS)
        return -EOVERFLOW;
    if (mul_size_checked(count, 2u, &pbytes) != 0)
        return -EOVERFLOW;
    if (pbytes > SIZE_MAX - 64u)
        return -EOVERFLOW;
    cap = pbytes + 64u;

    buf = (uint8_t *)malloc(cap);
    if (!buf)
        return -ENOMEM;

    rc = xrisp_pgm16_encode(pixels, width, height, maxval, buf, cap, &out_len);
    if (rc == 0)
        rc = xrisp_write_file_atomic(path, buf, out_len);
    free(buf);
    return rc;
}

int xrisp_dng_write_file(const char *path, const xrisp_dng_meta_t *meta,
                         const uint16_t *pixels, size_t pixel_count)
{
    size_t need = 0u;
    size_t out_len = 0u;
    uint8_t *buf;
    int rc;

    if (!path || !meta || !pixels)
        return -EINVAL;
    rc = xrisp_dng_calc_size(meta, &need);
    if (rc != 0)
        return rc;

    buf = (uint8_t *)malloc(need);
    if (!buf)
        return -ENOMEM;

    rc = xrisp_dng_encode(meta, pixels, pixel_count, buf, need, &out_len);
    if (rc == 0)
        rc = xrisp_write_file_atomic(path, buf, out_len);
    free(buf);
    return rc;
}

/* =========================================================================
 * RAW10 unpacked statistics (libm-free) & offline Bayer demosaic helpers
 * ========================================================================= */

/* Pure IEEE-754 double log2 for x > 0 (avoids libm DT_NEEDED dependency). */
static double raw_log2_pos(double x)
{
    uint64_t bits = 0u;
    int exp_unbiased;
    double m;
    double t;
    double t2;
    double tp;
    double ln_m;

    if (!(x > 0.0))
        return 0.0;
    memcpy(&bits, &x, sizeof(bits));
    if (((bits >> 52u) & 0x7ffULL) == 0x7ffULL)
        return 0.0;
    if (((bits >> 52u) & 0x7ffULL) == 0ULL) {
        /* Normalize subnormal input before extracting biased exponent. */
        x *= 18014398509481984.0; /* 2^54 */
        memcpy(&bits, &x, sizeof(bits));
        exp_unbiased = (int)((bits >> 52u) & 0x7ffULL) - 1023 - 54;
    } else {
        exp_unbiased = (int)((bits >> 52u) & 0x7ffULL) - 1023;
    }
    bits = (bits & 0x000fffffffffffffULL) | 0x3ff0000000000000ULL;
    memcpy(&m, &bits, sizeof(m));

    if (m >= 1.4142135623730951) {
        m *= 0.5;
        exp_unbiased += 1;
    }
    t = (m - 1.0) / (m + 1.0);
    t2 = t * t;
    tp = t;
    ln_m = tp;
    tp *= t2; ln_m += tp / 3.0;
    tp *= t2; ln_m += tp / 5.0;
    tp *= t2; ln_m += tp / 7.0;
    tp *= t2; ln_m += tp / 9.0;
    tp *= t2; ln_m += tp / 11.0;
    tp *= t2; ln_m += tp / 13.0;
    ln_m *= 2.0;
    return (double)exp_unbiased + ln_m * 1.44269504088896340736;
}

int xrisp_raw_compute_stats_strided(const uint16_t *pixels,
                                    uint32_t width, uint32_t height,
                                    uint8_t sample_bits, uint8_t msb_shift,
                                    const uint8_t *raw_bytes,
                                    size_t raw_bytes_len,
                                    size_t raw_stride,
                                    size_t active_row_bytes,
                                    uint8_t sentinel_byte,
                                    xrisp_raw10_stats_t *out_stats)
{
    size_t count = 0u;
    uint64_t sum = 0u;
    uint64_t chan_sum[4] = { 0u, 0u, 0u, 0u };
    uint64_t chan_cnt[4] = { 0u, 0u, 0u, 0u };
    uint16_t max_code;
    uint8_t hist_shift;
    uint16_t min_v;
    uint16_t max_v = 0u;
    uint32_t y;
    uint32_t v;
    double mean;
    double var_acc = 0.0;
    double entropy = 0.0;
    double inv_n;

    if (!pixels || !out_stats || width == 0u || height == 0u)
        return -EINVAL;
    if (!raw_bytes && raw_bytes_len > 0u)
        return -EINVAL;
    if ((raw_stride == 0u) != (active_row_bytes == 0u))
        return -EINVAL;
    if (raw_stride != 0u) {
        size_t need_raw = 0u;
        if (!raw_bytes || active_row_bytes > raw_stride)
            return -EINVAL;
        if (mul_size_checked(raw_stride, (size_t)height, &need_raw) != 0)
            return -EOVERFLOW;
        if (raw_bytes_len < need_raw)
            return -EBADMSG;
    }
    if (sample_bits != 10u && sample_bits != 12u && sample_bits != 14u && sample_bits != 16u)
        return -EINVAL;
    if (msb_shift > 6u)
        return -EINVAL;
    if (width > XRISP_RAW_MAX_WIDTH || height > XRISP_RAW_MAX_HEIGHT)
        return -EINVAL;
    if (mul_size_checked((size_t)width, (size_t)height, &count) != 0
        || count == 0u || count > XRISP_RAW_MAX_PIXELS)
        return -EOVERFLOW;

    max_code = (sample_bits == 16u) ? 65535u : (uint16_t)((1u << sample_bits) - 1u);
    hist_shift = (uint8_t)(sample_bits - 10u);
    min_v = max_code;

    memset(out_stats, 0, sizeof(*out_stats));

    for (y = 0u; y < height; ++y) {
        const uint16_t *row = pixels + (size_t)y * (size_t)width;
        uint32_t row_phase = (y & 1u) << 1u;
        uint32_t x;
        for (x = 0u; x < width; ++x) {
            uint16_t p = row[x];
            uint32_t ph = row_phase | (x & 1u);
            uint32_t bin;
            if (p > max_code) {
                memset(out_stats, 0, sizeof(*out_stats));
                return -ERANGE;
            }
            if (p < min_v)
                min_v = p;
            if (p > max_v)
                max_v = p;
            if (p != 0u)
                out_stats->nonzero_count++;
            if (p == max_code)
                out_stats->saturated_count++;
            sum += (uint64_t)p;
            chan_sum[ph] += (uint64_t)p;
            chan_cnt[ph]++;
            bin = (uint32_t)(p >> hist_shift);
            out_stats->hist_1024[bin]++;
            out_stats->hist_16[bin >> 6u]++;
        }
    }

    out_stats->pixel_count = (uint64_t)count;
    out_stats->min_val = min_v;
    out_stats->max_val = max_v;
    out_stats->sample_bits = sample_bits;
    out_stats->msb_shift = msb_shift;
    inv_n = 1.0 / (double)count;
    mean = (double)sum * inv_n;
    out_stats->mean = mean;
    out_stats->nonzero_pct = ((double)out_stats->nonzero_count * 100.0) * inv_n;

    for (v = 0u; v < 4u; ++v) {
        out_stats->chan_mean[v] = (chan_cnt[v] > 0u)
                                      ? ((double)chan_sum[v] / (double)chan_cnt[v])
                                      : 0.0;
    }

    for (v = 0u; v < XRISP_RAW10_HIST_BINS; ++v) {
        uint32_t c = out_stats->hist_1024[v];
        if (c > 0u) {
            double p = (double)c * inv_n;
            if (sample_bits == 10u) {
                double diff = (double)v - mean;
                var_acc += (double)c * diff * diff;
            }
            entropy -= p * raw_log2_pos(p);
        }
    }
    if (sample_bits > 10u) {
        /* Per-row blocked accumulation avoids IEEE-754 mantissa drift on large 16-bit frames. */
        for (y = 0u; y < height; ++y) {
            const uint16_t *row = pixels + (size_t)y * (size_t)width;
            double row_acc = 0.0;
            uint32_t x;
            for (x = 0u; x < width; ++x) {
                double diff = (double)row[x] - mean;
                row_acc += diff * diff;
            }
            var_acc += row_acc;
        }
    }
    out_stats->variance = var_acc * inv_n;
    if (entropy < 0.0)
        entropy = 0.0;
    if (entropy > 10.0)
        entropy = 10.0;
    out_stats->entropy_bits = entropy;
    out_stats->non_trivial = (min_v < max_v) ? 1u : 0u;

    if (raw_bytes && raw_bytes_len > 0u) {
        uint64_t chg = 0u;
        uint64_t tot = 0u;
        if (raw_stride != 0u && active_row_bytes != 0u) {
            /*
             * Hardware WDMA writes [0 .. hbeat*16) per row and skips row-tail padding
             * [hbeat*16 .. hstride*16); measure sentinel overwrite only in active spans.
             */
            for (y = 0u; y < height; ++y) {
                const uint8_t *rrow = raw_bytes + (size_t)y * raw_stride;
                size_t bx;
                for (bx = 0u; bx < active_row_bytes; ++bx) {
                    if (rrow[bx] != sentinel_byte)
                        chg++;
                }
            }
            tot = (uint64_t)active_row_bytes * (uint64_t)height;
        } else {
            size_t i;
            for (i = 0u; i < raw_bytes_len; ++i) {
                if (raw_bytes[i] != sentinel_byte)
                    chg++;
            }
            tot = (uint64_t)raw_bytes_len;
        }
        out_stats->sentinel_total = tot;
        out_stats->sentinel_changed = chg;
        out_stats->sentinel_changed_pct = (tot > 0u) ? (((double)chg * 100.0) / (double)tot) : 0.0;
        out_stats->dma_overwritten = (out_stats->sentinel_changed_pct > 99.0) ? 1u : 0u;
    }
    return 0;
}

int xrisp_raw_compute_stats_bits(const uint16_t *pixels,
                                 uint32_t width, uint32_t height,
                                 uint8_t sample_bits, uint8_t msb_shift,
                                 const uint8_t *raw_bytes,
                                 size_t raw_bytes_len,
                                 uint8_t sentinel_byte,
                                 xrisp_raw10_stats_t *out_stats)
{
    return xrisp_raw_compute_stats_strided(pixels, width, height, sample_bits, msb_shift,
                                           raw_bytes, raw_bytes_len, 0u, 0u,
                                           sentinel_byte, out_stats);
}

int xrisp_raw10_compute_stats(const uint16_t *pixels,
                              uint32_t width, uint32_t height,
                              const uint8_t *raw_packed,
                              size_t raw_packed_len,
                              uint8_t sentinel_byte,
                              xrisp_raw10_stats_t *out_stats)
{
    return xrisp_raw_compute_stats_strided(pixels, width, height, 10u, 0u,
                                           raw_packed, raw_packed_len, 0u, 0u,
                                           sentinel_byte, out_stats);
}

int xrisp_bayer_demosaic_preview_size(uint32_t width, uint32_t height,
                                      uint32_t downsample,
                                      uint32_t *out_w, uint32_t *out_h)
{
    uint32_t qw;
    uint32_t qh;

    if (!out_w || !out_h || downsample == 0u)
        return -EINVAL;
    if (width < 2u || height < 2u || (width & 1u) != 0u || (height & 1u) != 0u)
        return -EINVAL;
    if (width > XRISP_RAW_MAX_WIDTH || height > XRISP_RAW_MAX_HEIGHT)
        return -EINVAL;
    qw = width / 2u;
    qh = height / 2u;
    if (downsample > qw || downsample > qh)
        return -EINVAL;
    *out_w = qw / downsample;
    *out_h = qh / downsample;
    return 0;
}

static void demosaic_accumulate_quad(uint8_t bayer_order,
                                     uint16_t p00, uint16_t p10,
                                     uint16_t p01, uint16_t p11,
                                     uint64_t *sum_r, uint64_t *sum_g, uint64_t *sum_b)
{
    switch (bayer_order) {
    case XRISP_BAYER_RGGB:
        *sum_r += p00;
        *sum_g += (uint64_t)p10 + (uint64_t)p01;
        *sum_b += p11;
        break;
    case XRISP_BAYER_GRBG:
        *sum_r += p10;
        *sum_g += (uint64_t)p00 + (uint64_t)p11;
        *sum_b += p01;
        break;
    case XRISP_BAYER_GBRG:
        *sum_r += p01;
        *sum_g += (uint64_t)p00 + (uint64_t)p11;
        *sum_b += p10;
        break;
    case XRISP_BAYER_BGGR:
    default:
        *sum_r += p11;
        *sum_g += (uint64_t)p10 + (uint64_t)p01;
        *sum_b += p00;
        break;
    }
}

static int demosaic_encode_common(const uint16_t *pixels,
                                  uint32_t width, uint32_t height,
                                  uint8_t bayer_order, uint16_t maxval,
                                  uint32_t downsample, uint8_t shift_left,
                                  bool is_rgb_ppm,
                                  uint8_t *dst, size_t dst_cap,
                                  size_t *out_len)
{
    uint32_t ow = 0u;
    uint32_t oh = 0u;
    uint32_t out_maxval;
    size_t in_pixels = 0u;
    size_t out_pixels = 0u;
    size_t pbytes = 0u;
    size_t total;
    size_t i;
    char hdr[64];
    int hlen;
    uint32_t oy;
    uint64_t n_quads;
    uint8_t *wp;
    int rc;

    if (!pixels || !dst || !out_len || bayer_order > XRISP_BAYER_BGGR || shift_left > 6u)
        return -EINVAL;
    if (maxval == 0u)
        return -EINVAL;
    out_maxval = (uint32_t)maxval << shift_left;
    if (out_maxval < 256u || out_maxval > 65535u)
        return -EINVAL;
    if (mul_size_checked((size_t)width, (size_t)height, &in_pixels) != 0
        || in_pixels > XRISP_RAW_MAX_PIXELS)
        return -EOVERFLOW;
    rc = xrisp_bayer_demosaic_preview_size(width, height, downsample, &ow, &oh);
    if (rc != 0)
        return rc;
    if (mul_size_checked((size_t)ow, (size_t)oh, &out_pixels) != 0)
        return -EOVERFLOW;
    if (mul_size_checked(out_pixels, is_rgb_ppm ? 6u : 2u, &pbytes) != 0)
        return -EOVERFLOW;

    hlen = snprintf(hdr, sizeof(hdr), "%s\n%u %u\n%u\n",
                    is_rgb_ppm ? "P6" : "P5", ow, oh, out_maxval);
    if (hlen <= 0 || (size_t)hlen >= sizeof(hdr))
        return -EINVAL;
    if ((size_t)hlen > SIZE_MAX - pbytes)
        return -EOVERFLOW;
    total = (size_t)hlen + pbytes;
    if (dst_cap < total)
        return -ENOSPC;

    for (i = 0u; i < in_pixels; ++i) {
        if (pixels[i] > maxval)
            return -ERANGE;
    }

    memcpy(dst, hdr, (size_t)hlen);
    wp = dst + (size_t)hlen;
    n_quads = (uint64_t)downsample * (uint64_t)downsample;

    for (oy = 0u; oy < oh; ++oy) {
        uint32_t ox;
        for (ox = 0u; ox < ow; ++ox) {
            uint64_t sr = 0u;
            uint64_t sg = 0u;
            uint64_t sb = 0u;
            uint32_t dy;
            uint16_t rv;
            uint16_t gv;
            uint16_t bv;

            for (dy = 0u; dy < downsample; ++dy) {
                uint32_t sy = (oy * downsample + dy) * 2u;
                const uint16_t *r0 = pixels + (size_t)sy * (size_t)width;
                const uint16_t *r1 = r0 + (size_t)width;
                uint32_t dx;
                for (dx = 0u; dx < downsample; ++dx) {
                    uint32_t sx = (ox * downsample + dx) * 2u;
                    demosaic_accumulate_quad(bayer_order,
                                             r0[sx], r0[sx + 1u],
                                             r1[sx], r1[sx + 1u],
                                             &sr, &sg, &sb);
                }
            }
            rv = (uint16_t)(((sr + (n_quads / 2u)) / n_quads) << shift_left);
            gv = (uint16_t)(((sg + n_quads) / (2u * n_quads)) << shift_left);
            bv = (uint16_t)(((sb + (n_quads / 2u)) / n_quads) << shift_left);
            if (is_rgb_ppm) {
                wp[0] = (uint8_t)((rv >> 8u) & 0xFFu);
                wp[1] = (uint8_t)(rv & 0xFFu);
                wp[2] = (uint8_t)((gv >> 8u) & 0xFFu);
                wp[3] = (uint8_t)(gv & 0xFFu);
                wp[4] = (uint8_t)((bv >> 8u) & 0xFFu);
                wp[5] = (uint8_t)(bv & 0xFFu);
                wp += 6u;
            } else {
                uint16_t yv = (uint16_t)(((uint32_t)rv + 2u * (uint32_t)gv + (uint32_t)bv + 2u) >> 2u);
                wp[0] = (uint8_t)((yv >> 8u) & 0xFFu);
                wp[1] = (uint8_t)(yv & 0xFFu);
                wp += 2u;
            }
        }
    }

    *out_len = total;
    return 0;
}

int xrisp_bayer_demosaic_ppm16_encode(const uint16_t *pixels,
                                      uint32_t width, uint32_t height,
                                      uint8_t bayer_order, uint16_t maxval,
                                      uint32_t downsample, uint8_t shift_left,
                                      uint8_t *dst, size_t dst_cap,
                                      size_t *out_len)
{
    return demosaic_encode_common(pixels, width, height, bayer_order, maxval,
                                  downsample, shift_left, true, dst, dst_cap, out_len);
}

int xrisp_bayer_demosaic_pgm16_encode(const uint16_t *pixels,
                                      uint32_t width, uint32_t height,
                                      uint8_t bayer_order, uint16_t maxval,
                                      uint32_t downsample, uint8_t shift_left,
                                      uint8_t *dst, size_t dst_cap,
                                      size_t *out_len)
{
    return demosaic_encode_common(pixels, width, height, bayer_order, maxval,
                                  downsample, shift_left, false, dst, dst_cap, out_len);
}

static int demosaic_write_common(const char *path,
                                 const uint16_t *pixels,
                                 uint32_t width, uint32_t height,
                                 uint8_t bayer_order, uint16_t maxval,
                                 uint32_t downsample, uint8_t shift_left,
                                 bool is_rgb_ppm)
{
    uint32_t ow = 0u;
    uint32_t oh = 0u;
    uint32_t out_maxval;
    size_t in_pixels = 0u;
    size_t out_pixels = 0u;
    size_t pbytes = 0u;
    size_t cap;
    size_t out_len = 0u;
    uint8_t *buf;
    int rc;

    if (!path || !pixels || bayer_order > XRISP_BAYER_BGGR || shift_left > 6u || maxval == 0u)
        return -EINVAL;
    out_maxval = (uint32_t)maxval << shift_left;
    if (out_maxval < 256u || out_maxval > 65535u)
        return -EINVAL;
    if (mul_size_checked((size_t)width, (size_t)height, &in_pixels) != 0
        || in_pixels > XRISP_RAW_MAX_PIXELS)
        return -EOVERFLOW;
    rc = xrisp_bayer_demosaic_preview_size(width, height, downsample, &ow, &oh);
    if (rc != 0)
        return rc;
    if (mul_size_checked((size_t)ow, (size_t)oh, &out_pixels) != 0)
        return -EOVERFLOW;
    if (mul_size_checked(out_pixels, is_rgb_ppm ? 6u : 2u, &pbytes) != 0)
        return -EOVERFLOW;
    if (pbytes > SIZE_MAX - 64u)
        return -EOVERFLOW;
    cap = pbytes + 64u;

    buf = (uint8_t *)malloc(cap);
    if (!buf)
        return -ENOMEM;
    rc = demosaic_encode_common(pixels, width, height, bayer_order, maxval,
                                downsample, shift_left, is_rgb_ppm, buf, cap, &out_len);
    if (rc == 0)
        rc = xrisp_write_file_atomic(path, buf, out_len);
    free(buf);
    return rc;
}

int xrisp_bayer_demosaic_ppm16_write_file(const char *path,
                                          const uint16_t *pixels,
                                          uint32_t width, uint32_t height,
                                          uint8_t bayer_order, uint16_t maxval,
                                          uint32_t downsample, uint8_t shift_left)
{
    return demosaic_write_common(path, pixels, width, height, bayer_order, maxval,
                                 downsample, shift_left, true);
}

int xrisp_bayer_demosaic_pgm16_write_file(const char *path,
                                          const uint16_t *pixels,
                                          uint32_t width, uint32_t height,
                                          uint8_t bayer_order, uint16_t maxval,
                                          uint32_t downsample, uint8_t shift_left)
{
    return demosaic_write_common(path, pixels, width, height, bayer_order, maxval,
                                 downsample, shift_left, false);
}
