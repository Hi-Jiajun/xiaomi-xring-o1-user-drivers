/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_npu_nnrt.c - Independent OpenHarmony NNRT HDI v2.1 C protocol adapter.
 */
#include "xring_npu_nnrt.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/*
 * P1-19 (B5): Process-static global active-device registry protects EVERY public
 * entry from entry through final close/free without ever dereferencing dev->lock
 * on a potentially freed device pointer.
 */
#define NNRT_MAX_LIVE_DEVICES 128u

struct xring_npu_nnrt_device {
    struct xring_npu_session *sess;
};

struct nnrt_dev_reg_entry {
    bool                          used;
    uintptr_t                     dev_key;
    struct xring_npu_nnrt_device *dev;
    uint32_t                      prepared_count;
    uint32_t                      active_ops;
    bool                          closing;
};

static pthread_mutex_t g_nnrt_reg_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_nnrt_reg_cond = PTHREAD_COND_INITIALIZER;
static struct nnrt_dev_reg_entry g_nnrt_reg[NNRT_MAX_LIVE_DEVICES];

/*
 * Hidden (non-XRING_NPU_API) deterministic synchronization hook for P1-19 UAF
 * interleaving regression tests; invisible in .so .dynsym and GC'd in production.
 */
typedef void (*xring_npu_nnrt_test_hook_fn)(void *ctx);
static atomic_bool g_nnrt_has_prep_hook = false;
static xring_npu_nnrt_test_hook_fn g_nnrt_prep_hook = NULL;
static void *g_nnrt_prep_hook_ctx = NULL;

void xring_npu_nnrt_test_set_prepare_entry_hook(xring_npu_nnrt_test_hook_fn fn, void *ctx);

void xring_npu_nnrt_test_set_prepare_entry_hook(xring_npu_nnrt_test_hook_fn fn, void *ctx)
{
    pthread_mutex_lock(&g_nnrt_reg_lock);
    g_nnrt_prep_hook = fn;
    g_nnrt_prep_hook_ctx = ctx;
    atomic_store_explicit(&g_nnrt_has_prep_hook, (fn != NULL), memory_order_release);
    pthread_mutex_unlock(&g_nnrt_reg_lock);
}

static struct nnrt_dev_reg_entry *nnrt_reg_find_locked(const struct xring_npu_nnrt_device *dev)
{
    uintptr_t key = (uintptr_t)dev;
    uint32_t i;

    if (key == 0u)
        return NULL;
    for (i = 0u; i < NNRT_MAX_LIVE_DEVICES; i++) {
        if (g_nnrt_reg[i].used && g_nnrt_reg[i].dev_key == key)
            return &g_nnrt_reg[i];
    }
    return NULL;
}

static int nnrt_dev_enter_op(struct xring_npu_nnrt_device *dev,
                             struct xring_npu_session **out_sess)
{
    struct nnrt_dev_reg_entry *e;

    if (!dev)
        return -EINVAL;
    pthread_mutex_lock(&g_nnrt_reg_lock);
    e = nnrt_reg_find_locked(dev);
    if (!e || e->closing || !e->dev->sess) {
        pthread_mutex_unlock(&g_nnrt_reg_lock);
        return -ENODEV;
    }
    e->active_ops++;
    if (out_sess)
        *out_sess = e->dev->sess;
    pthread_mutex_unlock(&g_nnrt_reg_lock);
    return 0;
}

static void nnrt_dev_leave_op(struct xring_npu_nnrt_device *dev)
{
    struct nnrt_dev_reg_entry *e;

    pthread_mutex_lock(&g_nnrt_reg_lock);
    e = nnrt_reg_find_locked(dev);
    if (e) {
        if (e->active_ops > 0u)
            e->active_ops--;
        if (e->closing && e->active_ops == 0u && e->prepared_count == 0u)
            pthread_cond_broadcast(&g_nnrt_reg_cond);
    }
    pthread_mutex_unlock(&g_nnrt_reg_lock);
}

struct xring_npu_nnrt_prepared_model {
    struct xring_npu_nnrt_device      *dev;
    uint32_t                           model_handle;
    struct xring_npu_nnrt_model_config cfg;
    struct xring_npu_nbg_info          info;
    uint8_t                           *cache_copy;
    size_t                             cache_len;
};

static const char *const kCustomOpNames[XRING_NPU_NNRT_CUSTOM_OP_COUNT] = {
    "CUSTOM_RMSNORM",
    "CUSTOM_ROPE",
    "CUSTOM_INT4_MATMUL",
    "CUSTOM_UINT4_MATMUL",
    "CUSTOM_GROUPED_QUERY_ATTN",
    "CUSTOM_SWIGLU",
    "CUSTOM_QUANT_DYNAMIC_ASYM",
    "CUSTOM_DEQUANT_SUBBYTE",
    "CUSTOM_LUT3D_INTERP"
};

XRING_NPU_API enum xring_npu_nnrt_data_type
xring_npu_format_to_nnrt_dtype(enum xring_npu_tensor_format fmt)
{
    switch (fmt) {
    case XRING_NPU_FMT_FP32:   return XRING_NPU_NNRT_DTYPE_FLOAT32;
    case XRING_NPU_FMT_FP16:   return XRING_NPU_NNRT_DTYPE_FLOAT16;
    case XRING_NPU_FMT_UINT8:  return XRING_NPU_NNRT_DTYPE_UINT8;
    case XRING_NPU_FMT_INT8:
    case XRING_NPU_FMT_CHAR:   return XRING_NPU_NNRT_DTYPE_INT8;
    case XRING_NPU_FMT_UINT16: return XRING_NPU_NNRT_DTYPE_UINT16;
    case XRING_NPU_FMT_INT16:  return XRING_NPU_NNRT_DTYPE_INT16;
    case XRING_NPU_FMT_BF16:   return XRING_NPU_NNRT_DTYPE_BFLOAT16;
    case XRING_NPU_FMT_INT32:  return XRING_NPU_NNRT_DTYPE_INT32;
    case XRING_NPU_FMT_UINT32: return XRING_NPU_NNRT_DTYPE_UINT32;
    case XRING_NPU_FMT_INT64:  return XRING_NPU_NNRT_DTYPE_INT64;
    case XRING_NPU_FMT_UINT64: return XRING_NPU_NNRT_DTYPE_UINT64;
    case XRING_NPU_FMT_FP64:   return XRING_NPU_NNRT_DTYPE_FLOAT64;
    case XRING_NPU_FMT_INT4:   return XRING_NPU_NNRT_DTYPE_INT4;
    case XRING_NPU_FMT_UINT4:  return XRING_NPU_NNRT_DTYPE_UINT4;
    case XRING_NPU_FMT_BOOL8:  return XRING_NPU_NNRT_DTYPE_BOOL;
    default:                   return XRING_NPU_NNRT_DTYPE_UNKNOWN;
    }
}

XRING_NPU_API int xring_npu_nnrt_dtype_to_format(enum xring_npu_nnrt_data_type dtype,
                                                 enum xring_npu_tensor_format *out_fmt)
{
    if (!out_fmt)
        return -EINVAL;
    switch (dtype) {
    case XRING_NPU_NNRT_DTYPE_BOOL:     *out_fmt = XRING_NPU_FMT_BOOL8;  return 0;
    case XRING_NPU_NNRT_DTYPE_INT8:     *out_fmt = XRING_NPU_FMT_INT8;   return 0;
    case XRING_NPU_NNRT_DTYPE_INT16:    *out_fmt = XRING_NPU_FMT_INT16;  return 0;
    case XRING_NPU_NNRT_DTYPE_INT32:    *out_fmt = XRING_NPU_FMT_INT32;  return 0;
    case XRING_NPU_NNRT_DTYPE_INT64:    *out_fmt = XRING_NPU_FMT_INT64;  return 0;
    case XRING_NPU_NNRT_DTYPE_UINT8:    *out_fmt = XRING_NPU_FMT_UINT8;  return 0;
    case XRING_NPU_NNRT_DTYPE_UINT16:   *out_fmt = XRING_NPU_FMT_UINT16; return 0;
    case XRING_NPU_NNRT_DTYPE_UINT32:   *out_fmt = XRING_NPU_FMT_UINT32; return 0;
    case XRING_NPU_NNRT_DTYPE_UINT64:   *out_fmt = XRING_NPU_FMT_UINT64; return 0;
    case XRING_NPU_NNRT_DTYPE_FLOAT16:  *out_fmt = XRING_NPU_FMT_FP16;   return 0;
    case XRING_NPU_NNRT_DTYPE_FLOAT32:  *out_fmt = XRING_NPU_FMT_FP32;   return 0;
    case XRING_NPU_NNRT_DTYPE_FLOAT64:  *out_fmt = XRING_NPU_FMT_FP64;   return 0;
    case XRING_NPU_NNRT_DTYPE_BFLOAT16: *out_fmt = XRING_NPU_FMT_BF16;   return 0;
    case XRING_NPU_NNRT_DTYPE_INT4:     *out_fmt = XRING_NPU_FMT_INT4;   return 0;
    case XRING_NPU_NNRT_DTYPE_UINT4:    *out_fmt = XRING_NPU_FMT_UINT4;  return 0;
    default:                            return -EINVAL;
    }
}

XRING_NPU_API enum xring_npu_perf_level
xring_npu_nnrt_perf_to_level(enum xring_npu_nnrt_perf_mode mode)
{
    switch (mode) {
    case XRING_NPU_NNRT_PERF_LOW:     return XRING_NPU_PERF_LOW;
    case XRING_NPU_NNRT_PERF_MEDIUM:  return XRING_NPU_PERF_BALANCED;
    case XRING_NPU_NNRT_PERF_HIGH:    return XRING_NPU_PERF_HIGH;
    case XRING_NPU_NNRT_PERF_EXTREME: return XRING_NPU_PERF_MAX;
    case XRING_NPU_NNRT_PERF_NONE:
    default:                          return XRING_NPU_PERF_IDLE;
    }
}

XRING_NPU_API int xring_npu_nnrt_query_caps(struct xring_npu_nnrt_device *dev,
                                            struct xring_npu_nnrt_caps *out_caps)
{
    static const char kDevName[] = "XRING-O1-VIP9000-NanoQI-MP6";
    static const char kVendorName[] = "Xiaomi-XRING";

    if (!out_caps)
        return -EINVAL;

    memset(out_caps, 0, sizeof(*out_caps));
    out_caps->hdi_major = XRING_NPU_NNRT_HDI_MAJOR;
    out_caps->hdi_minor = XRING_NPU_NNRT_HDI_MINOR;
    memcpy(out_caps->device_name, kDevName, sizeof(kDevName));
    memcpy(out_caps->vendor_name, kVendorName, sizeof(kVendorName));
    out_caps->device_type = XRING_NPU_NNRT_DEV_ACCELERATOR;
    out_caps->device_status = XRING_NPU_NNRT_STATUS_AVAILABLE;
    out_caps->float16_supported = true;
    out_caps->int4_uint4_supported = true;
    out_caps->bfloat16_supported = true;
    out_caps->perf_mode_supported = true;
    out_caps->priority_supported = true;
    out_caps->dynamic_input_supported = false; /* Static AOT NBG shapes only (Fail-Closed) */
    out_caps->model_cache_supported = true;
    out_caps->offline_aot_only = true;
    out_caps->primary_op_count = XRING_NPU_NNRT_PRIMARY_OP_COUNT;
    out_caps->custom_op_count = XRING_NPU_NNRT_CUSTOM_OP_COUNT;
    out_caps->total_op_count = XRING_NPU_NNRT_TOTAL_OP_COUNT;
    out_caps->vip_sram_bytes = XRING_NPU_VIP_SRAM_TOTAL_BYTES;
    out_caps->ocm_usable_bytes = XRING_NPU_OCM_USABLE_PAGE_BYTES;
    out_caps->core_count = XRING_NPU_CORE_COUNT;
    out_caps->max_freq_hz = XRING_NPU_OPP4_HZ;

    if (dev) {
        struct xring_npu_session *sess = NULL;
        if (nnrt_dev_enter_op(dev, &sess) == 0) {
            struct xring_npu_device_info dinfo;
            if (xring_npu_session_probe_info(sess, &dinfo) == 0) {
                if (dinfo.inflight_jobs >= XRING_NPU_MAX_JOBS)
                    out_caps->device_status = XRING_NPU_NNRT_STATUS_BUSY;
                else
                    out_caps->device_status = XRING_NPU_NNRT_STATUS_AVAILABLE;
            } else {
                out_caps->device_status = XRING_NPU_NNRT_STATUS_OFFLINE;
            }
            nnrt_dev_leave_op(dev);
        } else {
            out_caps->device_status = XRING_NPU_NNRT_STATUS_OFFLINE;
        }
    }
    return 0;
}

XRING_NPU_API int xring_npu_nnrt_get_supported_ops(const uint32_t *op_ids,
                                                   size_t count,
                                                   bool *out_supported)
{
    size_t i;

    if (count == 0u)
        return 0;
    if (!op_ids || !out_supported)
        return -EINVAL;
    for (i = 0u; i < count; i++)
        out_supported[i] = (op_ids[i] < XRING_NPU_NNRT_TOTAL_OP_COUNT);
    return 0;
}

XRING_NPU_API const char *xring_npu_nnrt_custom_op_name(uint32_t op_id)
{
    if (op_id < XRING_NPU_NNRT_PRIMARY_OP_COUNT || op_id >= XRING_NPU_NNRT_TOTAL_OP_COUNT)
        return NULL;
    return kCustomOpNames[op_id - XRING_NPU_NNRT_PRIMARY_OP_COUNT];
}

XRING_NPU_API int xring_npu_nnrt_device_open(const struct xring_npu_session_cfg *cfg,
                                             struct xring_npu_nnrt_device **out_dev)
{
    struct xring_npu_nnrt_device *dev;
    struct nnrt_dev_reg_entry *slot = NULL;
    uint32_t i;
    int rc;

    if (!out_dev)
        return -EINVAL;
    *out_dev = NULL;

    dev = (struct xring_npu_nnrt_device *)calloc(1u, sizeof(*dev));
    if (!dev)
        return -ENOMEM;

    rc = xring_npu_session_create(cfg, &dev->sess);
    if (rc != 0) {
        free(dev);
        return rc;
    }

    pthread_mutex_lock(&g_nnrt_reg_lock);
    for (i = 0u; i < NNRT_MAX_LIVE_DEVICES; i++) {
        if (!g_nnrt_reg[i].used) {
            slot = &g_nnrt_reg[i];
            break;
        }
    }
    if (!slot) {
        pthread_mutex_unlock(&g_nnrt_reg_lock);
        (void)xring_npu_session_destroy(dev->sess);
        free(dev);
        return -ENOSPC;
    }
    memset(slot, 0, sizeof(*slot));
    slot->used = true;
    slot->dev_key = (uintptr_t)dev;
    slot->dev = dev;
    pthread_mutex_unlock(&g_nnrt_reg_lock);

    *out_dev = dev;
    return 0;
}

XRING_NPU_API int xring_npu_nnrt_device_close(struct xring_npu_nnrt_device *dev)
{
    struct nnrt_dev_reg_entry *e;
    struct xring_npu_session *sess;
    int rc;

    if (!dev)
        return -EINVAL;

    pthread_mutex_lock(&g_nnrt_reg_lock);
    e = nnrt_reg_find_locked(dev);
    if (!e) {
        pthread_mutex_unlock(&g_nnrt_reg_lock);
        return -ENODEV;
    }
    if (e->closing) {
        pthread_mutex_unlock(&g_nnrt_reg_lock);
        return -EALREADY;
    }
    if (e->prepared_count != 0u) {
        pthread_mutex_unlock(&g_nnrt_reg_lock);
        return -EBUSY;
    }
    /*
     * P1-19 (B5): Atomically flip closing=true under process-static registry lock,
     * drain all active_ops & prepared_count to 0, then unlink from registry BEFORE
     * unlocking and destroying/freeing dev so late entrants see -ENODEV with 0 UAF.
     */
    e->closing = true;
    while (e->active_ops > 0u || e->prepared_count > 0u)
        pthread_cond_wait(&g_nnrt_reg_cond, &g_nnrt_reg_lock);
    sess = e->dev->sess;
    e->dev->sess = NULL;
    memset(e, 0, sizeof(*e));
    pthread_mutex_unlock(&g_nnrt_reg_lock);

    rc = sess ? xring_npu_session_destroy(sess) : 0;
    free(dev);
    return rc;
}

XRING_NPU_API struct xring_npu_session *
xring_npu_nnrt_device_session(struct xring_npu_nnrt_device *dev)
{
    struct nnrt_dev_reg_entry *e;
    struct xring_npu_session *sess = NULL;

    if (!dev)
        return NULL;
    pthread_mutex_lock(&g_nnrt_reg_lock);
    e = nnrt_reg_find_locked(dev);
    if (e && !e->closing)
        sess = e->dev->sess;
    pthread_mutex_unlock(&g_nnrt_reg_lock);
    return sess;
}

XRING_NPU_API int xring_npu_nnrt_prepare_from_cache(
    struct xring_npu_nnrt_device *dev,
    const uint8_t *nbg_buf, size_t nbg_len,
    const struct xring_npu_nnrt_model_config *cfg,
    struct xring_npu_nnrt_prepared_model **out_model)
{
    struct xring_npu_nnrt_prepared_model *m;
    struct xring_npu_session *sess = NULL;
    struct xring_npu_nbg_parse_opts opts;
    int rc;

    if (!dev || !nbg_buf || nbg_len == 0u || !out_model)
        return -EINVAL;
    *out_model = NULL;

    if (cfg) {
        if ((uint32_t)cfg->mode > (uint32_t)XRING_NPU_NNRT_PERF_EXTREME)
            return -EINVAL;
        if ((uint32_t)cfg->priority > (uint32_t)XRING_NPU_NNRT_PRIO_HIGH)
            return -EINVAL;
    }

    if (atomic_load_explicit(&g_nnrt_has_prep_hook, memory_order_acquire)) {
        xring_npu_nnrt_test_hook_fn hfn = NULL;
        void *hctx = NULL;
        pthread_mutex_lock(&g_nnrt_reg_lock);
        hfn = g_nnrt_prep_hook;
        hctx = g_nnrt_prep_hook_ctx;
        pthread_mutex_unlock(&g_nnrt_reg_lock);
        if (hfn)
            hfn(hctx);
    }

    rc = nnrt_dev_enter_op(dev, &sess);
    if (rc != 0)
        return rc;

    m = (struct xring_npu_nnrt_prepared_model *)calloc(1u, sizeof(*m));
    if (!m) {
        nnrt_dev_leave_op(dev);
        return -ENOMEM;
    }

    if (cfg) {
        m->cfg = *cfg;
    } else {
        m->cfg.enable_float16 = false;
        m->cfg.mode = XRING_NPU_NNRT_PERF_MEDIUM;
        m->cfg.priority = XRING_NPU_NNRT_PRIO_MEDIUM;
        m->cfg.require_nbg_integrity = false;
        m->cfg.allow_any_hw_target = false;
    }

    memset(&opts, 0, sizeof(opts));
    if (m->cfg.require_nbg_integrity)
        opts.flags |= XRING_NPU_NBG_F_REQUIRE_INTEGRITY;
    if (m->cfg.allow_any_hw_target)
        opts.flags |= XRING_NPU_NBG_F_ALLOW_ANY_TARGET;

    rc = xring_npu_model_load(sess, nbg_buf, nbg_len, &opts,
                              &m->model_handle, &m->info);
    if (rc != 0) {
        free(m);
        nnrt_dev_leave_op(dev);
        return rc;
    }

    m->cache_copy = (uint8_t *)malloc(nbg_len);
    if (!m->cache_copy) {
        (void)xring_npu_model_unload(sess, m->model_handle);
        free(m);
        nnrt_dev_leave_op(dev);
        return -ENOMEM;
    }
    memcpy(m->cache_copy, nbg_buf, nbg_len);
    m->cache_len = nbg_len;
    m->dev = dev;

    {
        struct nnrt_dev_reg_entry *e;
        pthread_mutex_lock(&g_nnrt_reg_lock);
        e = nnrt_reg_find_locked(dev);
        if (!e || e->closing) {
            /* Concurrent close started mid-flight: roll back model before releasing drain barrier. */
            pthread_mutex_unlock(&g_nnrt_reg_lock);
            (void)xring_npu_model_unload(sess, m->model_handle);
            free(m->cache_copy);
            free(m);
            nnrt_dev_leave_op(dev);
            return -ENODEV;
        }
        e->prepared_count++;
        if (e->active_ops > 0u)
            e->active_ops--;
        pthread_mutex_unlock(&g_nnrt_reg_lock);
    }

    *out_model = m;
    return 0;
}

XRING_NPU_API int xring_npu_nnrt_prepared_info(
    const struct xring_npu_nnrt_prepared_model *model,
    struct xring_npu_nbg_info *out_info)
{
    if (!model || !out_info)
        return -EINVAL;
    *out_info = model->info;
    return 0;
}

XRING_NPU_API uint32_t xring_npu_nnrt_prepared_handle(
    const struct xring_npu_nnrt_prepared_model *model)
{
    return model ? model->model_handle : 0u;
}

XRING_NPU_API int xring_npu_nnrt_export_cache(
    const struct xring_npu_nnrt_prepared_model *model,
    uint8_t *out_buf, size_t out_cap, size_t *out_len)
{
    if (!model || !out_len)
        return -EINVAL;
    *out_len = model->cache_len;
    if (!out_buf)
        return 0;
    if (out_cap < model->cache_len)
        return -ENOSPC;
    memcpy(out_buf, model->cache_copy, model->cache_len);
    return 0;
}

static int validate_io_tensor_match(const struct xring_npu_nnrt_io_tensor *io,
                                    const struct xring_npu_tensor_info *exp)
{
    enum xring_npu_nnrt_data_type exp_dt;
    uint32_t i;

    if ((uint32_t)io->layout > (uint32_t)XRING_NPU_NNRT_LAYOUT_NHWC)
        return -EINVAL;
    exp_dt = xring_npu_format_to_nnrt_dtype(exp->format);
    if (exp_dt == XRING_NPU_NNRT_DTYPE_UNKNOWN || io->data_type != exp_dt)
        return -EINVAL;
    if (io->dim_count != exp->dim_count)
        return -EINVAL;
    for (i = 0u; i < exp->dim_count; i++) {
        if (io->dims[i] != exp->dims[i])
            return -EINVAL;
    }
    if ((uint64_t)io->data_length < exp->byte_size)
        return -EINVAL;
    return 0;
}

XRING_NPU_API int xring_npu_nnrt_run(
    struct xring_npu_nnrt_prepared_model *model,
    const struct xring_npu_nnrt_io_tensor *inputs, uint32_t num_inputs,
    const struct xring_npu_nnrt_io_tensor *outputs, uint32_t num_outputs,
    struct xring_npu_job_info *out_job)
{
    struct xring_npu_tensor_binding in_b[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_tensor_binding out_b[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_submit_req req;
    uint32_t i;
    int rc;

    if (out_job)
        memset(out_job, 0, sizeof(*out_job));
    if (!model || !model->dev || !inputs || !outputs)
        return -EINVAL;
    if (num_inputs != model->info.input_count || num_outputs != model->info.output_count)
        return -EINVAL;
    if (num_inputs > XRING_NPU_NBG_MAX_TENSORS || num_outputs > XRING_NPU_NBG_MAX_TENSORS)
        return -EINVAL;

    memset(in_b, 0, sizeof(in_b));
    memset(out_b, 0, sizeof(out_b));

    for (i = 0u; i < num_inputs; i++) {
        rc = validate_io_tensor_match(&inputs[i], &model->info.inputs[i]);
        if (rc != 0)
            return rc;
        in_b[i].buf_handle = inputs[i].buf_handle;
        in_b[i].offset = inputs[i].offset;
        in_b[i].length = inputs[i].data_length;
    }
    for (i = 0u; i < num_outputs; i++) {
        rc = validate_io_tensor_match(&outputs[i], &model->info.outputs[i]);
        if (rc != 0)
            return rc;
        out_b[i].buf_handle = outputs[i].buf_handle;
        out_b[i].offset = outputs[i].offset;
        out_b[i].length = outputs[i].data_length;
    }

    memset(&req, 0, sizeof(req));
    req.model_handle = model->model_handle;
    req.perf_level = xring_npu_nnrt_perf_to_level(model->cfg.mode);
    req.priority = (uint32_t)model->cfg.priority;
    req.num_inputs = num_inputs;
    req.num_outputs = num_outputs;
    req.inputs = in_b;
    req.outputs = out_b;

    /*
     * Delegates to xring_npu_job_run_sync(), which validates IOMMU permissions
     * and W/W & R/W overlaps, then links the executable VPMN model and submits
     * a real relocated NTD/VTD/PatchIO descriptor (or fails closed with -ENOTSUP
     * for non-executable metadata containers or unsupported binding forms).
     */
    {
        struct xring_npu_session *sess = NULL;
        rc = nnrt_dev_enter_op(model->dev, &sess);
        if (rc != 0)
            return rc;
        rc = xring_npu_job_run_sync(sess, &req, out_job);
        nnrt_dev_leave_op(model->dev);
        return rc;
    }
}

XRING_NPU_API int xring_npu_nnrt_prepared_destroy(
    struct xring_npu_nnrt_prepared_model *model)
{
    struct xring_npu_nnrt_device *dev;
    struct xring_npu_session *sess = NULL;
    int rc;

    if (!model || !model->dev)
        return -EINVAL;
    dev = model->dev;

    rc = nnrt_dev_enter_op(dev, &sess);
    if (rc != 0)
        return rc;

    rc = xring_npu_model_unload(sess, model->model_handle);
    if (rc == -EBUSY) {
        nnrt_dev_leave_op(dev);
        return rc;
    }
    if (rc != 0 && rc != -ENOENT) {
        nnrt_dev_leave_op(dev);
        return rc;
    }

    /* Also reclaim wrapper if underlying session handle was already unloaded (-ENOENT). */
    {
        struct nnrt_dev_reg_entry *e;
        pthread_mutex_lock(&g_nnrt_reg_lock);
        e = nnrt_reg_find_locked(dev);
        if (e) {
            if (e->prepared_count > 0u)
                e->prepared_count--;
            if (e->active_ops > 0u)
                e->active_ops--;
            if (e->closing && e->active_ops == 0u && e->prepared_count == 0u)
                pthread_cond_broadcast(&g_nnrt_reg_cond);
        }
        pthread_mutex_unlock(&g_nnrt_reg_lock);
    }

    free(model->cache_copy);
    model->cache_copy = NULL;
    model->cache_len = 0u;
    model->dev = NULL;
    free(model);
    return 0;
}
