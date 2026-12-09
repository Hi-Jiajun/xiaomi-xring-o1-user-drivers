/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_npu.h - Umbrella public header for libxring_npu_nnrt (XRING O1
 * VeriSilicon VIP9000 NanoQI MP6 independent userspace runtime, NBG v0x00010020
 * container validator/synthesizer, OpenHarmony NNRT HDI v2.1 C adapter, and
 * offline AOT compiler zero-ioctl sandbox contract checker).
 *
 * Station scope: U-3b (zero proprietary binaries, zero closed SDK headers,
 * zero GPL linkage).
 */
#ifndef XRING_NPU_H
#define XRING_NPU_H

#define XRING_NPU_VERSION_MAJOR 0u
#define XRING_NPU_VERSION_MINOR 1u
#define XRING_NPU_VERSION_PATCH 0u
#define XRING_NPU_VERSION_STR   "0.1.0"

#if defined(__GNUC__) || defined(__clang__)
#define XRING_NPU_API __attribute__((visibility("default")))
#else
#define XRING_NPU_API
#endif

#include <stddef.h>
#include <stdint.h>

#include "xring_npu_uapi.h"
#include "xring_npu_nbg.h"
#include "xring_npu_vip_linker.h"
#include "xring_npu_runtime.h"
#include "xring_npu_nnrt.h"
#include "xring_npu_sandbox.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Return static library version string ("0.1.0"). */
XRING_NPU_API const char *xring_npu_version_string(void);

/* Return static human-readable description for a negative errno code. */
XRING_NPU_API const char *xring_npu_strerror(int err);

/* Symlink/FIFO-safe bounded regular-file reader (rejects symlink parents). */
XRING_NPU_API int xring_npu_read_file_bounded(const char *path, size_t max_bytes,
                                              uint8_t **out_buf, size_t *out_len);

/* Atomic regular-file writer using O_EXCL temp file + fsync + renameat (zero chmod/fchmod). */
XRING_NPU_API int xring_npu_write_file_atomic(const char *path,
                                              const uint8_t *data, size_t len);

/* Free buffer allocated by xring_npu_read_file_bounded or xring_npu_nbg_synth. */
XRING_NPU_API void xring_npu_free(void *ptr);

#ifdef __cplusplus
}
#endif

#endif /* XRING_NPU_H */
