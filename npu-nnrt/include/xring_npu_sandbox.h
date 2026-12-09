/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_npu_sandbox.h - Independent contract checker for isolated offline AOT
 * NBG model compilation. Enforces zero /dev/ device access (zero ioctl), zero
 * network capability, seccomp-BPF policy intent, clean environment allowlist,
 * and strict path traversal / symlink rejection without embedding or linking
 * any proprietary compiler binaries.
 */
#ifndef XRING_NPU_SANDBOX_H
#define XRING_NPU_SANDBOX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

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

/* Bitmask of detected sandbox policy violations (0 == compliant). */
#define XRING_NPU_SBX_OK                   0u
#define XRING_NPU_SBX_ERR_DEV_ACCESS       (1u << 0) /* /dev/ path or device ioctl allowed */
#define XRING_NPU_SBX_ERR_NETWORK          (1u << 1) /* Network namespace/sockets allowed */
#define XRING_NPU_SBX_ERR_NO_NEW_PRIVS     (1u << 2) /* PR_SET_NO_NEW_PRIVS not enforced */
#define XRING_NPU_SBX_ERR_NO_SECCOMP       (1u << 3) /* seccomp zero-ioctl filter absent */
#define XRING_NPU_SBX_ERR_PATH_TRAVERSAL   (1u << 4) /* relative path, "..", or control chars */
#define XRING_NPU_SBX_ERR_SYMLINK_PATH     (1u << 5) /* symlink component detected on disk */
#define XRING_NPU_SBX_ERR_UNSAFE_ENV       (1u << 6) /* LD_PRELOAD / LD_AUDIT / IFS / etc. */
#define XRING_NPU_SBX_ERR_LIMITS           (1u << 7) /* missing/zero timeout or memory cap */
#define XRING_NPU_SBX_ERR_OUTPUT_ESCAPE    (1u << 8) /* output path escapes work_dir */
#define XRING_NPU_SBX_ERR_PRIV_UID         (1u << 9) /* running compiler as uid 0 forbidden */
#define XRING_NPU_SBX_ERR_RO_VIOLATION     (1u << 10) /* compiler/input dir not marked read-only */

#define XRING_NPU_SBX_MAX_TIMEOUT_SEC      600u
#define XRING_NPU_SBX_MAX_MEM_MIB          65536u
#define XRING_NPU_SBX_DEFAULT_MEM_MIB      16384u
#define XRING_NPU_SBX_MAX_ENV_ENTRIES      32u
#define XRING_NPU_SBX_MAX_SYSCALL_RULES    32u

struct xring_npu_sandbox_policy {
    const char        *compiler_bin_path; /* absolute canonical path, read-only */
    const char        *input_model_path;  /* absolute canonical path, read-only */
    const char        *output_nbg_path;   /* absolute canonical path inside work_dir */
    const char        *work_dir;          /* absolute canonical scratch dir */
    bool               allow_dev_ioctl;   /* MUST be false */
    bool               allow_dev_mount;   /* MUST be false */
    bool               allow_network;     /* MUST be false */
    bool               allow_exec_write;  /* MUST be false (W^X) */
    bool               compiler_ro_mount; /* MUST be true */
    bool               input_ro_mount;    /* MUST be true */
    bool               no_new_privs;      /* MUST be true */
    bool               seccomp_zero_ioctl;/* MUST be true */
    bool               check_fs_symlinks; /* if true, stat existing components with AT_SYMLINK_NOFOLLOW */
    uint32_t           uid;               /* MUST be != 0 (unprivileged worker) */
    uint32_t           gid;               /* MUST be != 0 */
    uint32_t           timeout_sec;       /* 1..600 */
    uint32_t           mem_limit_mib;     /* 16..65536 (16384 recommended for Bionic Scudo) */
    uint32_t           env_count;         /* 0..32 */
    const char *const *envp;              /* optional "KEY=VAL" array */
};

struct xring_npu_sandbox_audit {
    bool     compliant;
    uint32_t violation_mask;
    uint32_t violation_count;
    char     first_reason[128];
};

/* Validate canonical absolute path syntax (no "..", ".", "//", NUL/control, or /dev/). */
XRING_NPU_API int xring_npu_sandbox_check_path(const char *path,
                                               bool forbid_dev,
                                               bool check_fs_symlinks);

/* Check if `child` is strictly inside directory `parent` (segment-boundary safe). */
XRING_NPU_API bool xring_npu_sandbox_path_within(const char *child, const char *parent);

/* Check a single "KEY=VALUE" environment string against the strict allowlist. */
XRING_NPU_API bool xring_npu_sandbox_env_allowed(const char *kv);

/* Check whether a Linux AArch64/x86_64 generic operation class is allowed in AOT sandbox. */
XRING_NPU_API bool xring_npu_sandbox_op_allowed(const char *op_name);

/* Run full Fail-Closed offline AOT sandbox contract audit (returns 0 iff compliant). */
XRING_NPU_API int xring_npu_sandbox_audit(const struct xring_npu_sandbox_policy *policy,
                                          struct xring_npu_sandbox_audit *out_audit);

#ifdef __cplusplus
}
#endif

#endif /* XRING_NPU_SANDBOX_H */
