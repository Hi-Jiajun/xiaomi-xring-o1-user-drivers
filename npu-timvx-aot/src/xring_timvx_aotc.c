/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_timvx_aotc.c - Inner Android Bionic ABI (aarch64-linux-android35)
 * one-shot zero-ioctl AOT graph compiler worker.
 *
 * Implements Errata P0-4 & P0-6:
 *  - Dynamically dlopen()s libOpenVX.so at runtime (zero closed headers,
 *    zero closed DT_NEEDED, zero /dev access, zero ioctl).
 *  - Provides independent property_get(), __android_log_*, and
 *    gcoOS_QueryCurrentProcessName() interposers so no Android property_service
 *    (/dev/__properties__), logd socket, or /proc/<pid>/cmdline access is used.
 *  - Arms stacked POST_EXEC seccomp-BPF filter (blocking execve/execveat,
 *    non-TCGETS ioctl, W^X, network, ptrace/mount/bpf/clone3) BEFORE dlopen(),
 *    with explicit opt-in flag --allow-no-seccomp-for-qemu for PC Track A
 *    qemu-aarch64 emulation.
 *  - Writes untouched raw VPMN .nb output (ZERO in-place "XCRC" mutation).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_aot_nbg_sidecar.h"
#include "xring_aot_sandbox_seccomp.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---------------- Independent Android Property & Log Interposers ---------------- */

static const char *g_override_gpu_file = NULL;
static bool g_verbose_alog = false;

__attribute__((visibility("default")))
int __android_log_write(int prio, const char *tag, const char *text)
{
    if (g_verbose_alog || prio >= 6)
        fprintf(stderr, "[aotc-alog %d/%s] %s\n", prio, tag ? tag : "?", text ? text : "");
    return 0;
}

__attribute__((visibility("default")))
int __android_log_print(int prio, const char *tag, const char *fmt, ...)
{
    if (g_verbose_alog || prio >= 6) {
        va_list ap;
        fprintf(stderr, "[aotc-alog %d/%s] ", prio, tag ? tag : "?");
        va_start(ap, fmt);
        vfprintf(stderr, fmt, ap);
        va_end(ap);
        fputc('\n', stderr);
    }
    return 0;
}

__attribute__((visibility("default")))
int __android_log_vprint(int prio, const char *tag, const char *fmt, va_list ap)
{
    if (g_verbose_alog || prio >= 6) {
        fprintf(stderr, "[aotc-alog %d/%s] ", prio, tag ? tag : "?");
        vfprintf(stderr, fmt, ap);
        fputc('\n', stderr);
    }
    return 0;
}

/*
 * Intercepts libcutils property_get() called by libGAL's gcoOS_GetEnv("vendor.<KEY>")
 * so offline compilation never touches /dev/__properties__.
 */
__attribute__((visibility("default")))
int property_get(const char *key, char *value, const char *default_value)
{
    const char *v = NULL;
    size_t len;

    if (key) {
        if (g_override_gpu_file &&
            (strcmp(key, "VIV_GPU_FILE") == 0 || strcmp(key, "vendor.VIV_GPU_FILE") == 0)) {
            v = g_override_gpu_file;
        }
        if (!v)
            v = getenv(key);
        if (!v && strncmp(key, "vendor.", 7u) == 0)
            v = getenv(key + 7u);
    }
    if (!v)
        v = default_value;
    if (!v) {
        if (value)
            value[0] = '\0';
        return 0;
    }
    len = strlen(v);
    if (len >= 92u)
        len = 91u;
    if (value) {
        memcpy(value, v, len);
        value[len] = '\0';
    }
    return (int)len;
}

/*
 * Intercepts libGAL.so::gcoOS_QueryCurrentProcessName() which otherwise calls
 * fopen("/proc/<pid>/cmdline", "rb") and returns gcvSTATUS_GENERIC_IO (-7)
 * under kernel Landlock LSM (zero /proc access).
 */
__attribute__((visibility("default"), used))
int gcoOS_QueryCurrentProcessName(char *name, size_t size)
{
    static const char kProc[] = "xring-timvx-aotc";
    size_t n;

    if (!name || size == 0u)
        return -1;
    n = sizeof(kProc) - 1u;
    if (n >= size)
        n = size - 1u;
    if (n > 0u)
        memcpy(name, kProc, n);
    name[n] = '\0';
    return 0;
}

#ifndef XRING_AOTC_NO_MAIN

/* ---------------- Standard Khronos OpenVX 1.2 + NN Extension ABI ---------------- */

typedef void *vx_context;
typedef void *vx_graph;
typedef void *vx_tensor;
typedef void *vx_node;
typedef void *vx_reference;
typedef int32_t vx_status;
typedef int32_t vx_enum;
typedef uint32_t vx_uint32;
typedef int32_t vx_int32;
typedef int8_t vx_int8;
typedef float vx_float32;
typedef size_t vx_size;

#define XVX_SUCCESS                    0
#define XVX_TYPE_UINT8                 0x003
#define XVX_TYPE_FLOAT16               0x00F
#define XVX_QUANT_NONE                 0x0
#define XVX_QUANT_AFFINE_SCALE         0x2
#define XVX_ENUM_BASE(v, id)           (((v) << 20) | ((id) << 12))
#define XVX_CONVERT_POLICY_SATURATE    (XVX_ENUM_BASE(0, 0x05) + 0x1)
#define XVX_NN_DS_SIZE_ROUNDING_FLOOR  (XVX_ENUM_BASE(0, 0x1A) + 0x0)
#define XVX_NN_POOLING_MAX             (XVX_ENUM_BASE(0, 0x1B) + 0x0)
#define XVX_NN_ACTIVATION_LOGISTIC     (XVX_ENUM_BASE(0, 0x1D) + 0x0)
#define XVX_NN_ACTIVATION_RELU         (XVX_ENUM_BASE(0, 0x1D) + 0x2)

typedef union {
    struct {
        vx_int8 fixed_point_pos;
    } dfp;
    struct {
        vx_float32 scale;
        vx_int32 zeroPoint;
    } affine;
    struct {
        vx_uint32 channelDim;
        vx_uint32 scaleCount;
        vx_float32 *scales;
        vx_uint32 zeroPointCount;
        vx_int32 *zeroPoint;
    } affinePerChannel;
} xvx_tensor_quant_param;

typedef struct {
    vx_uint32 num_of_dims;
    vx_uint32 *sizes;
    vx_enum data_format;
    vx_enum quant_format;
    xvx_tensor_quant_param quant_data;
} xvx_tensor_create_params_t;

typedef struct {
    vx_enum   pool_type;
    vx_uint32 pool_size_x;
    vx_uint32 pool_size_y;
    vx_uint32 pool_pad_x_left;
    vx_uint32 pool_pad_x_right;
    vx_uint32 pool_pad_y_top;
    vx_uint32 pool_pad_y_bottom;
    vx_enum   rounding;
    vx_uint32 stride_x;
    vx_uint32 stride_y;
} xvx_nn_pooling_params_ext_t;

struct openvx_vtbl {
    vx_context (*CreateContext)(void);
    vx_status  (*ReleaseContext)(vx_context *);
    vx_graph   (*CreateGraph)(vx_context);
    vx_status  (*ReleaseGraph)(vx_graph *);
    vx_tensor  (*CreateTensor2)(vx_context, const xvx_tensor_create_params_t *, vx_size);
    vx_status  (*ReleaseTensor)(vx_tensor *);
    vx_node    (*ActivationLayer)(vx_graph, vx_tensor, vx_enum, vx_float32, vx_float32, vx_tensor);
    vx_node    (*SoftmaxLayer)(vx_graph, vx_tensor, vx_tensor);
    vx_node    (*TensorAddNode)(vx_graph, vx_tensor, vx_tensor, vx_enum, vx_tensor);
    vx_node    (*PoolingLayer2)(vx_graph, vx_tensor, const xvx_nn_pooling_params_ext_t *, vx_size, vx_tensor);
    vx_status  (*ReleaseNode)(vx_node *);
    vx_status  (*IdentifyGraphInputsAndOutputs)(vx_graph, vx_uint32, vx_reference *,
                                                vx_uint32, vx_reference *);
    vx_status  (*GenerateNBG)(vx_graph, void *, vx_size *);
    vx_status  (*SetReferenceName)(vx_reference, const char *);
};

static int write_all_raw(const char *path, const uint8_t *buf, size_t len)
{
    if (!path || !buf || len == 0u)
        return -EINVAL;
    /*
     * P1-25: Same-directory exclusive temp file + write()==0 -> -EIO guard +
     * fsync() + readback integrity check + atomic renameat() (zero fchmod/chmod,
     * preserves any existing target on error, zero XCRC mutation).
     */
    return xring_aot_write_file_atomic(path, buf, len);
}

static bool resolve_openvx(void *h, struct openvx_vtbl *v)
{
    memset(v, 0, sizeof(*v));
    *(void **)(&v->CreateContext)  = dlsym(h, "vxCreateContext");
    *(void **)(&v->ReleaseContext) = dlsym(h, "vxReleaseContext");
    *(void **)(&v->CreateGraph)    = dlsym(h, "vxCreateGraph");
    *(void **)(&v->ReleaseGraph)   = dlsym(h, "vxReleaseGraph");
    *(void **)(&v->CreateTensor2)  = dlsym(h, "vxCreateTensor2");
    *(void **)(&v->ReleaseTensor)  = dlsym(h, "vxReleaseTensor");
    *(void **)(&v->ActivationLayer)= dlsym(h, "vxActivationLayer");
    *(void **)(&v->SoftmaxLayer)   = dlsym(h, "vxSoftmaxLayer");
    *(void **)(&v->TensorAddNode)  = dlsym(h, "vxTensorAddNode");
    *(void **)(&v->PoolingLayer2)  = dlsym(h, "vxPoolingLayer2");
    *(void **)(&v->ReleaseNode)    = dlsym(h, "vxReleaseNode");
    *(void **)(&v->IdentifyGraphInputsAndOutputs) = dlsym(h, "vxIdentifyGraphInputsAndOutputs");
    *(void **)(&v->GenerateNBG)    = dlsym(h, "vxGenerateNBG");
    *(void **)(&v->SetReferenceName) = dlsym(h, "vxSetReferenceName");
    return v->CreateContext && v->ReleaseContext && v->CreateGraph && v->ReleaseGraph &&
           v->CreateTensor2 && v->ReleaseTensor && v->ReleaseNode &&
           v->IdentifyGraphInputsAndOutputs && v->GenerateNBG;
}

static bool valid_bare_soname(const char *s)
{
    size_t len, i;

    if (!s || s[0] == '\0')
        return false;
    len = strlen(s);
    if (len == 0u || len > 128u)
        return false;
    if (strstr(s, "..") != NULL)
        return false;
    for (i = 0u; i < len; i++) {
        uint8_t ch = (uint8_t)s[i];
        if (ch == '/' || ch == '\\' || ch < 0x21u || ch > 0x7Eu)
            return false;
    }
    return true;
}

static bool valid_net_name(const char *s)
{
    size_t len, i;

    if (!s || s[0] == '\0')
        return false;
    len = strlen(s);
    if (len == 0u || len > 63u)
        return false;
    for (i = 0u; i < len; i++) {
        uint8_t ch = (uint8_t)s[i];
        if (ch < 0x20u || ch > 0x7Eu)
            return false;
    }
    return true;
}

static void usage(void)
{
    fprintf(stderr,
            "Usage: xring-timvx-aotc --op <relu|sigmoid|softmax|maxpool|add_u8>\n"
            "                        --output <path.nb> [--gpu-config <path>]\n"
            "                        [--openvx-lib <soname>] [--name <net_name>]\n"
            "                        [--allow-no-seccomp-for-qemu] [--verbose]\n");
}

int main(int argc, char **argv)
{
    const char *op_name = "relu";
    const char *out_path = NULL;
    const char *openvx_lib = "libOpenVX.so";
    const char *net_name = NULL;
    bool allow_no_seccomp_qemu = false;
    int i;
    int rc;
    void *dl = NULL;
    struct openvx_vtbl vx;
    vx_context ctx = NULL;
    vx_graph g = NULL;
    vx_tensor tin1 = NULL, tin2 = NULL, tout = NULL;
    vx_node node = NULL;
    vx_size nbg_sz = 0u;
    uint8_t *nbg_buf = NULL;
    int exit_rc = 1;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--op") == 0 && i + 1 < argc) {
            op_name = argv[++i];
        } else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) {
            if (out_path != NULL) {
                fprintf(stderr, "AOTC_ERR: duplicate --output option\n");
                return 2;
            }
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--gpu-config") == 0 && i + 1 < argc) {
            g_override_gpu_file = argv[++i];
        } else if (strcmp(argv[i], "--openvx-lib") == 0 && i + 1 < argc) {
            openvx_lib = argv[++i];
        } else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
            net_name = argv[++i];
        } else if (strcmp(argv[i], "--allow-no-seccomp-for-qemu") == 0) {
            allow_no_seccomp_qemu = true;
        } else if (strcmp(argv[i], "--verbose") == 0) {
            g_verbose_alog = true;
        } else {
            usage();
            return 2;
        }
    }

    {
        const char *env_out = getenv("XRING_AOT_OUTPUT_PATH");
        if (env_out && env_out[0] != '\0') {
            if (!out_path) {
                out_path = env_out;
            } else if (strcmp(out_path, env_out) != 0) {
                fprintf(stderr, "AOTC_ERR: --output diverges from XRING_AOT_OUTPUT_PATH\n");
                return 3;
            }
        }
    }
    if (!out_path) {
        usage();
        return 2;
    }

    if (xring_aot_check_path(out_path, true, true) != 0 || strcmp(out_path, "/") == 0) {
        fprintf(stderr, "AOTC_ERR: output path rejected by sandbox check\n");
        return 3;
    }
    {
        struct stat st_out;
        if (fstatat(AT_FDCWD, out_path, &st_out, AT_SYMLINK_NOFOLLOW) == 0 &&
            !S_ISREG(st_out.st_mode)) {
            fprintf(stderr, "AOTC_ERR: existing output path is not a regular file\n");
            return 3;
        }
    }
    if (!valid_bare_soname(openvx_lib)) {
        fprintf(stderr, "AOTC_ERR: openvx-lib must be a bare SONAME (no path separators)\n");
        return 3;
    }
    if (net_name && !valid_net_name(net_name)) {
        fprintf(stderr, "AOTC_ERR: network name must be 1..63 printable ASCII chars\n");
        return 3;
    }
    if (g_override_gpu_file) {
        if (xring_aot_check_path(g_override_gpu_file, true, true) != 0 ||
            strcmp(g_override_gpu_file, "/") == 0) {
            fprintf(stderr, "AOTC_ERR: gpu-config path rejected by sandbox check\n");
            return 3;
        }
        if (strlen(g_override_gpu_file) >= 92u) {
            fprintf(stderr, "AOTC_ERR: gpu-config path exceeds Android PROP_VALUE_MAX (91 chars)\n");
            return 3;
        }
    } else {
        const char *env_gpu = getenv("VIV_GPU_FILE");
        if (env_gpu) {
            if (xring_aot_check_path(env_gpu, true, true) != 0 || strcmp(env_gpu, "/") == 0) {
                fprintf(stderr, "AOTC_ERR: VIV_GPU_FILE env path rejected by sandbox check\n");
                return 3;
            }
            if (strlen(env_gpu) >= 92u) {
                fprintf(stderr, "AOTC_ERR: VIV_GPU_FILE exceeds Android PROP_VALUE_MAX (91 chars)\n");
                return 3;
            }
        }
    }

    /*
     * Arm stacked POST_EXEC seccomp-BPF filter BEFORE dlopen()ing closed OpenVX libs.
     * Permanently blocks execve/execveat, non-TCGETS ioctl, W^X, network, ptrace/mount/bpf.
     */
    rc = xring_aot_seccomp_install(XRING_AOT_STAGE_POST_EXEC);
    if (rc != 0) {
        if (!allow_no_seccomp_qemu) {
            fprintf(stderr, "AOTC_ERR: Fail-Closed seccomp install failed (rc=%d)\n", rc);
            return 4;
        }
        fprintf(stderr, "AOTC_WARN: SECCOMP=BYPASSED_QEMU_USER (rc=%d)\n", rc);
    }

    dl = dlopen(openvx_lib, RTLD_NOW | RTLD_GLOBAL);
    if (!dl) {
        fprintf(stderr, "AOTC_ERR: dlopen(%s) failed: %s\n", openvx_lib, dlerror());
        return 5;
    }
    if (!resolve_openvx(dl, &vx)) {
        fprintf(stderr, "AOTC_ERR: missing mandatory OpenVX symbols\n");
        goto cleanup;
    }

    ctx = vx.CreateContext();
    if (!ctx) {
        fprintf(stderr, "AOTC_ERR: vxCreateContext failed\n");
        goto cleanup;
    }
    g = vx.CreateGraph(ctx);
    if (!g) {
        fprintf(stderr, "AOTC_ERR: vxCreateGraph failed\n");
        goto cleanup;
    }

    {
        vx_uint32 dims4[4] = { 16u, 16u, 4u, 1u };
        vx_uint32 pool_out[4] = { 8u, 8u, 4u, 1u };
        vx_uint32 dims2[2] = { 64u, 1u };
        xvx_tensor_create_params_t tp1, tp2;
        memset(&tp1, 0, sizeof(tp1));
        memset(&tp2, 0, sizeof(tp2));

        if (strcmp(op_name, "relu") == 0 || strcmp(op_name, "sigmoid") == 0) {
            vx_enum act = (strcmp(op_name, "sigmoid") == 0)
                              ? XVX_NN_ACTIVATION_LOGISTIC
                              : XVX_NN_ACTIVATION_RELU;
            tp1.num_of_dims = 4u;
            tp1.sizes = dims4;
            tp1.data_format = XVX_TYPE_FLOAT16;
            tp1.quant_format = XVX_QUANT_NONE;
            tin1 = vx.CreateTensor2(ctx, &tp1, sizeof(tp1));
            tout = vx.CreateTensor2(ctx, &tp1, sizeof(tp1));
            /*
             * NOTE: Do NOT call vxSetReferenceName() on vx_tensor handles!
             * Disassembly of OS4 libOpenVX.so::vxSetReferenceName (0x4c2b54) shows
             * it computes n=strnlen(name, 63) and calls __strncpy_chk(ref+0x44, name, n, 64)
             * WITHOUT writing a trailing NUL byte, causing intermittent stack buffer
             * overflows in vxoBinaryGraph_SaveBinaryEntrance when tensor name[1..63]
             * holds uninitialized Scudo heap bytes. Graph naming is safe; tensors use
             * Vivante's built-in NUL-terminated "input/output[N]" defaults.
             */
            if (vx.SetReferenceName) {
                vx.SetReferenceName(g, net_name ? net_name :
                                       (act == XVX_NN_ACTIVATION_RELU ? "xring_o1_relu_aot"
                                                                      : "xring_o1_sigmoid_aot"));
            }
            node = vx.ActivationLayer ? vx.ActivationLayer(g, tin1, act, 0.0f, 0.0f, tout) : NULL;
            if (node) {
                vx_reference ins[1] = { tin1 };
                vx_reference outs[1] = { tout };
                if (vx.IdentifyGraphInputsAndOutputs(g, 1u, ins, 1u, outs) != XVX_SUCCESS) {
                    fprintf(stderr, "AOTC_ERR: vxIdentifyGraphInputsAndOutputs failed\n");
                    goto cleanup;
                }
            }
        } else if (strcmp(op_name, "softmax") == 0) {
            tp1.num_of_dims = 2u;
            tp1.sizes = dims2;
            tp1.data_format = XVX_TYPE_FLOAT16;
            tp1.quant_format = XVX_QUANT_NONE;
            tin1 = vx.CreateTensor2(ctx, &tp1, sizeof(tp1));
            tout = vx.CreateTensor2(ctx, &tp1, sizeof(tp1));
            if (vx.SetReferenceName) {
                vx.SetReferenceName(g, net_name ? net_name : "xring_o1_softmax_aot");
            }
            node = vx.SoftmaxLayer ? vx.SoftmaxLayer(g, tin1, tout) : NULL;
            if (node) {
                vx_reference ins[1] = { tin1 };
                vx_reference outs[1] = { tout };
                if (vx.IdentifyGraphInputsAndOutputs(g, 1u, ins, 1u, outs) != XVX_SUCCESS) {
                    fprintf(stderr, "AOTC_ERR: vxIdentifyGraphInputsAndOutputs failed\n");
                    goto cleanup;
                }
            }
        } else if (strcmp(op_name, "maxpool") == 0) {
            tp1.num_of_dims = 4u;
            tp1.sizes = dims4;
            tp1.data_format = XVX_TYPE_FLOAT16;
            tp1.quant_format = XVX_QUANT_NONE;
            tp2 = tp1;
            tp2.sizes = pool_out;
            tin1 = vx.CreateTensor2(ctx, &tp1, sizeof(tp1));
            tout = vx.CreateTensor2(ctx, &tp2, sizeof(tp2));
            if (vx.SetReferenceName) {
                vx.SetReferenceName(g, net_name ? net_name : "xring_o1_maxpool_aot");
            }
            {
                xvx_nn_pooling_params_ext_t pp;
                memset(&pp, 0, sizeof(pp));
                pp.pool_type = XVX_NN_POOLING_MAX;
                pp.pool_size_x = 2u;
                pp.pool_size_y = 2u;
                pp.rounding = XVX_NN_DS_SIZE_ROUNDING_FLOOR;
                pp.stride_x = 2u;
                pp.stride_y = 2u;
                node = vx.PoolingLayer2
                           ? vx.PoolingLayer2(g, tin1, &pp, sizeof(pp), tout)
                           : NULL;
            }
            if (node) {
                vx_reference ins[1] = { tin1 };
                vx_reference outs[1] = { tout };
                if (vx.IdentifyGraphInputsAndOutputs(g, 1u, ins, 1u, outs) != XVX_SUCCESS) {
                    fprintf(stderr, "AOTC_ERR: vxIdentifyGraphInputsAndOutputs failed\n");
                    goto cleanup;
                }
            }
        } else if (strcmp(op_name, "add_u8") == 0) {
            tp1.num_of_dims = 4u;
            tp1.sizes = dims4;
            tp1.data_format = XVX_TYPE_UINT8;
            tp1.quant_format = XVX_QUANT_AFFINE_SCALE;
            tp1.quant_data.affine.scale = 0.0078125f;
            tp1.quant_data.affine.zeroPoint = 128;
            tin1 = vx.CreateTensor2(ctx, &tp1, sizeof(tp1));
            tin2 = vx.CreateTensor2(ctx, &tp1, sizeof(tp1));
            tout = vx.CreateTensor2(ctx, &tp1, sizeof(tp1));
            if (vx.SetReferenceName) {
                vx.SetReferenceName(g, net_name ? net_name : "xring_o1_add_u8_aot");
            }
            node = vx.TensorAddNode
                       ? vx.TensorAddNode(g, tin1, tin2, XVX_CONVERT_POLICY_SATURATE, tout)
                       : NULL;
            if (node) {
                vx_reference ins[2] = { tin1, tin2 };
                vx_reference outs[1] = { tout };
                if (vx.IdentifyGraphInputsAndOutputs(g, 2u, ins, 1u, outs) != XVX_SUCCESS) {
                    fprintf(stderr, "AOTC_ERR: vxIdentifyGraphInputsAndOutputs failed\n");
                    goto cleanup;
                }
            }
        } else {
            fprintf(stderr, "AOTC_ERR: unsupported op '%s'\n", op_name);
            goto cleanup;
        }
    }

    if (!node) {
        fprintf(stderr, "AOTC_ERR: failed to create graph node for op '%s'\n", op_name);
        goto cleanup;
    }

    if (vx.GenerateNBG(g, NULL, &nbg_sz) != XVX_SUCCESS || nbg_sz == 0u ||
        nbg_sz > (128u * 1024u * 1024u)) {
        fprintf(stderr, "AOTC_ERR: vxGenerateNBG(size) failed (size=%zu)\n", nbg_sz);
        goto cleanup;
    }

    nbg_buf = (uint8_t *)malloc(nbg_sz);
    if (!nbg_buf) {
        fprintf(stderr, "AOTC_ERR: OOM allocating %zu bytes\n", nbg_sz);
        goto cleanup;
    }

    {
        vx_size got = nbg_sz;
        if (vx.GenerateNBG(g, nbg_buf, &got) != XVX_SUCCESS || got == 0u || got > nbg_sz) {
            fprintf(stderr, "AOTC_ERR: vxGenerateNBG(buf) failed (got=%zu)\n", got);
            goto cleanup;
        }
        rc = write_all_raw(out_path, nbg_buf, got);
        if (rc != 0) {
            fprintf(stderr, "AOTC_ERR: write output failed (rc=%d)\n", rc);
            goto cleanup;
        }
        printf("AOTC_OK op=%s bytes=%zu\n", op_name, got);
        exit_rc = 0;
    }

cleanup:
    free(nbg_buf);
    if (node && vx.ReleaseNode) (void)vx.ReleaseNode(&node);
    if (tin1 && vx.ReleaseTensor) (void)vx.ReleaseTensor(&tin1);
    if (tin2 && vx.ReleaseTensor) (void)vx.ReleaseTensor(&tin2);
    if (tout && vx.ReleaseTensor) (void)vx.ReleaseTensor(&tout);
    if (g && vx.ReleaseGraph) (void)vx.ReleaseGraph(&g);
    if (ctx && vx.ReleaseContext) (void)vx.ReleaseContext(&ctx);
    return exit_rc;
}

#endif /* !XRING_AOTC_NO_MAIN */
