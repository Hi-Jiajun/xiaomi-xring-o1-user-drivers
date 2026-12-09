/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu.h - Umbrella public header for libxring_vpu_vcmd (XRING O1
 * independent stateless VPU VCMD v1.5.0 command builder, VC9000D PP0 / codec
 * register encoders, VC8000E/VC9000E BT.709 VUI packet helper, and safe
 * hw_build_id poison-guarded device abstraction).
 *
 * Station scope: U-3a (VPU userspace). NPU TIM-VX / NNRT HDI v2.1 runtime
 * (U-3b) is intentionally out of scope for this library.
 */
#ifndef XRING_VPU_H
#define XRING_VPU_H

#define XRING_VPU_VERSION_MAJOR 0u
#define XRING_VPU_VERSION_MINOR 1u
#define XRING_VPU_VERSION_PATCH 0u
#define XRING_VPU_VERSION_STR   "0.1.0"

#if defined(__GNUC__) || defined(__clang__)
#define XRING_VPU_API __attribute__((visibility("default")))
#else
#define XRING_VPU_API
#endif

#include "xring_vpu_uapi.h"
#include "xring_vpu_vcmd.h"
#include "xring_vpu_pp0.h"
#include "xring_vpu_codecs.h"
#include "xring_vpu_rc.h"
#include "xring_vpu_device.h"
#include "xring_vpu_h264_decode.h"
#include "xring_vpu_hevc_decode.h"
#include "xring_vpu_vp9_decode.h"
#include "xring_vpu_av1_decode.h"
#include "xring_vpu_h264_encode.h"
#include "xring_vpu_hevc_encode.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Return static version string ("0.1.0"). */
XRING_VPU_API const char *xring_vpu_version_string(void);

/* Return static human-readable description for a negative errno status code. */
XRING_VPU_API const char *xring_vpu_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* XRING_VPU_H */
