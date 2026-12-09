/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_npu_nnrt.h - Independent OpenHarmony NNRT HDI v2.1 C protocol adapter
 * backed by libxring_npu_nnrt (zero-copy DMA-BUF tensors, pre-compiled NBG
 * model cache preparation, performance mode / priority mapping, and TIM-VX
 * 203+9 operator compatibility query table).
 */
#ifndef XRING_NPU_NNRT_H
#define XRING_NPU_NNRT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "xring_npu_nbg.h"
#include "xring_npu_runtime.h"

#ifndef XRING_NPU_API
#if defined(__GNUC__) || defined(__clang__)
#define XRING_NPU_API __attribute__((visibility("default")))
#else
#define XRING_NPU_API
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define XRING_NPU_NNRT_HDI_MAJOR          2u
#define XRING_NPU_NNRT_HDI_MINOR          1u
#define XRING_NPU_NNRT_PRIMARY_OP_COUNT   203u /* TIM-VX / ovxlib 1.2.19..1.2.22 primary ops */
#define XRING_NPU_NNRT_CUSTOM_OP_COUNT    9u   /* Custom ops (INT4/UINT4, RMSNORM, ROPE, etc.) */
#define XRING_NPU_NNRT_TOTAL_OP_COUNT     (XRING_NPU_NNRT_PRIMARY_OP_COUNT + XRING_NPU_NNRT_CUSTOM_OP_COUNT)

/* Standard OpenHarmony NNRT HDI v2.1 device/config enums (independent). */
enum xring_npu_nnrt_device_type {
    XRING_NPU_NNRT_DEV_OTHER       = 0u,
    XRING_NPU_NNRT_DEV_CPU         = 1u,
    XRING_NPU_NNRT_DEV_GPU         = 2u,
    XRING_NPU_NNRT_DEV_ACCELERATOR = 3u
};

enum xring_npu_nnrt_device_status {
    XRING_NPU_NNRT_STATUS_AVAILABLE = 1u,
    XRING_NPU_NNRT_STATUS_BUSY      = 2u,
    XRING_NPU_NNRT_STATUS_OFFLINE   = 3u,
    XRING_NPU_NNRT_STATUS_UNKNOWN   = 4u
};

enum xring_npu_nnrt_perf_mode {
    XRING_NPU_NNRT_PERF_NONE    = 0u,
    XRING_NPU_NNRT_PERF_LOW     = 1u,
    XRING_NPU_NNRT_PERF_MEDIUM  = 2u,
    XRING_NPU_NNRT_PERF_HIGH    = 3u,
    XRING_NPU_NNRT_PERF_EXTREME = 4u
};

enum xring_npu_nnrt_priority {
    XRING_NPU_NNRT_PRIO_NONE   = 0u,
    XRING_NPU_NNRT_PRIO_LOW    = 1u,
    XRING_NPU_NNRT_PRIO_MEDIUM = 2u,
    XRING_NPU_NNRT_PRIO_HIGH   = 3u
};

enum xring_npu_nnrt_data_type {
    XRING_NPU_NNRT_DTYPE_UNKNOWN  = 0u,
    XRING_NPU_NNRT_DTYPE_BOOL     = 1u,
    XRING_NPU_NNRT_DTYPE_INT8     = 2u,
    XRING_NPU_NNRT_DTYPE_INT16    = 3u,
    XRING_NPU_NNRT_DTYPE_INT32    = 4u,
    XRING_NPU_NNRT_DTYPE_INT64    = 5u,
    XRING_NPU_NNRT_DTYPE_UINT8    = 6u,
    XRING_NPU_NNRT_DTYPE_UINT16   = 7u,
    XRING_NPU_NNRT_DTYPE_UINT32   = 8u,
    XRING_NPU_NNRT_DTYPE_UINT64   = 9u,
    XRING_NPU_NNRT_DTYPE_FLOAT16  = 10u,
    XRING_NPU_NNRT_DTYPE_FLOAT32  = 11u,
    XRING_NPU_NNRT_DTYPE_FLOAT64  = 12u,
    XRING_NPU_NNRT_DTYPE_BFLOAT16 = 13u,
    XRING_NPU_NNRT_DTYPE_INT4     = 14u,
    XRING_NPU_NNRT_DTYPE_UINT4    = 15u
};

enum xring_npu_nnrt_layout {
    XRING_NPU_NNRT_LAYOUT_NONE = 0u,
    XRING_NPU_NNRT_LAYOUT_NCHW = 1u,
    XRING_NPU_NNRT_LAYOUT_NHWC = 2u
};

struct xring_npu_nnrt_model_config {
    bool                          enable_float16;
    enum xring_npu_nnrt_perf_mode mode;
    enum xring_npu_nnrt_priority  priority;
    bool                          require_nbg_integrity;
    bool                          allow_any_hw_target;
};

struct xring_npu_nnrt_io_tensor {
    enum xring_npu_nnrt_data_type data_type;
    enum xring_npu_nnrt_layout    layout;
    uint32_t                      dim_count;
    uint32_t                      dims[XRING_NPU_NBG_MAX_DIMS];
    uint32_t                      buf_handle;
    uint32_t                      offset;
    uint32_t                      data_length;
};

struct xring_npu_nnrt_caps {
    uint32_t                          hdi_major;
    uint32_t                          hdi_minor;
    char                              device_name[64];
    char                              vendor_name[32];
    enum xring_npu_nnrt_device_type   device_type;
    enum xring_npu_nnrt_device_status device_status;
    bool                              float16_supported;
    bool                              int4_uint4_supported;
    bool                              bfloat16_supported;
    bool                              perf_mode_supported;
    bool                              priority_supported;
    bool                              dynamic_input_supported;
    bool                              model_cache_supported;
    bool                              offline_aot_only;
    uint32_t                          primary_op_count;
    uint32_t                          custom_op_count;
    uint32_t                          total_op_count;
    uint32_t                          vip_sram_bytes;
    uint32_t                          ocm_usable_bytes;
    uint32_t                          core_count;
    uint32_t                          max_freq_hz;
};

struct xring_npu_nnrt_device;
struct xring_npu_nnrt_prepared_model;

/* Data type & performance mode conversion helpers. */
XRING_NPU_API enum xring_npu_nnrt_data_type
xring_npu_format_to_nnrt_dtype(enum xring_npu_tensor_format fmt);
XRING_NPU_API int xring_npu_nnrt_dtype_to_format(enum xring_npu_nnrt_data_type dtype,
                                                 enum xring_npu_tensor_format *out_fmt);
XRING_NPU_API enum xring_npu_perf_level
xring_npu_nnrt_perf_to_level(enum xring_npu_nnrt_perf_mode mode);

/* Query static/runtime NNRT HDI v2.1 capability descriptor. */
XRING_NPU_API int xring_npu_nnrt_query_caps(struct xring_npu_nnrt_device *dev,
                                            struct xring_npu_nnrt_caps *out_caps);

/* Query TIM-VX / ovxlib 203+9 operator compatibility array (Fail-Closed for op_id >= 212). */
XRING_NPU_API int xring_npu_nnrt_get_supported_ops(const uint32_t *op_ids,
                                                   size_t count,
                                                   bool *out_supported);
XRING_NPU_API const char *xring_npu_nnrt_custom_op_name(uint32_t op_id);

/* NNRT HDI v2.1 device lifecycle (wraps xring_npu_session). */
XRING_NPU_API int xring_npu_nnrt_device_open(const struct xring_npu_session_cfg *cfg,
                                             struct xring_npu_nnrt_device **out_dev);
XRING_NPU_API int xring_npu_nnrt_device_close(struct xring_npu_nnrt_device *dev);
XRING_NPU_API struct xring_npu_session *
xring_npu_nnrt_device_session(struct xring_npu_nnrt_device *dev);

/* INnrtDevice::PrepareModelFromModelCache / IPreparedModel::Run / ExportModelCache / Destroy. */
XRING_NPU_API int xring_npu_nnrt_prepare_from_cache(
    struct xring_npu_nnrt_device *dev,
    const uint8_t *nbg_buf, size_t nbg_len,
    const struct xring_npu_nnrt_model_config *cfg,
    struct xring_npu_nnrt_prepared_model **out_model);

XRING_NPU_API int xring_npu_nnrt_prepared_info(
    const struct xring_npu_nnrt_prepared_model *model,
    struct xring_npu_nbg_info *out_info);

XRING_NPU_API uint32_t xring_npu_nnrt_prepared_handle(
    const struct xring_npu_nnrt_prepared_model *model);

XRING_NPU_API int xring_npu_nnrt_export_cache(
    const struct xring_npu_nnrt_prepared_model *model,
    uint8_t *out_buf, size_t out_cap, size_t *out_len);

XRING_NPU_API int xring_npu_nnrt_run(
    struct xring_npu_nnrt_prepared_model *model,
    const struct xring_npu_nnrt_io_tensor *inputs, uint32_t num_inputs,
    const struct xring_npu_nnrt_io_tensor *outputs, uint32_t num_outputs,
    struct xring_npu_job_info *out_job);

XRING_NPU_API int xring_npu_nnrt_prepared_destroy(
    struct xring_npu_nnrt_prepared_model *model);

#ifdef __cplusplus
}
#endif

#endif /* XRING_NPU_NNRT_H */
