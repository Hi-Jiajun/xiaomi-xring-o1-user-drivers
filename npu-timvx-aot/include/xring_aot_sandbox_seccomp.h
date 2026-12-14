/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_aot_sandbox_seccomp.h - P0-4 / P0-6 Dual-ABI zero-ioctl AOT sandbox
 * seccomp-BPF builder, cBPF verifier, and isolated worker launcher contract.
 *
 * Empirically calibrated against Android NDK r30 API 35 Bionic linker64 +
 * Scudo + libc++ + OS4 OpenVX / Vivante NoKernel compiler runtime libraries
 * under qemu-aarch64 -strace (30 distinct guest syscalls, 0 device ioctls).
 */
#ifndef XRING_AOT_SANDBOX_SECCOMP_H
#define XRING_AOT_SANDBOX_SECCOMP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifndef XRING_AOT_API
#if defined(__GNUC__) || defined(__clang__)
#define XRING_AOT_API __attribute__((visibility("default")))
#else
#define XRING_AOT_API
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Minimal standalone cBPF instruction & seccomp_data definitions (Linux ABI). */
struct xring_bpf_insn {
    uint16_t code;
    uint8_t  jt;
    uint8_t  jf;
    uint32_t k;
};

struct xring_seccomp_data {
    int32_t  nr;
    uint32_t arch;
    uint64_t instruction_pointer;
    uint64_t args[6];
};

enum xring_aot_seccomp_arch {
    XRING_AOT_ARCH_AARCH64 = 1u,
    XRING_AOT_ARCH_X86_64  = 2u
};

enum xring_aot_seccomp_stage {
    /*
     * PRE_EXEC: armed by outer OHOS musl launcher immediately before execve()
     * of the verified Bionic worker binary. Permits __NR_execve only; blocks
     * execveat, all non-TCGETS ioctl, W^X mmap/mprotect, network, ptrace, etc.
     */
    XRING_AOT_STAGE_PRE_EXEC  = 1u,
    /*
     * POST_EXEC: stacked inside the Bionic worker BEFORE dlopen("libOpenVX.so")
     * (or for in-process sandbox tests). Permanently denies __NR_execve and
     * __NR_execveat with EPERM so closed-source libraries can never spawn.
     */
    XRING_AOT_STAGE_POST_EXEC = 2u
};

/* Linux seccomp return action constants (matching <linux/seccomp.h>). */
#define XRING_SECCOMP_RET_KILL_PROCESS 0x80000000u
#define XRING_SECCOMP_RET_KILL_THREAD  0x00000000u
#define XRING_SECCOMP_RET_ERRNO        0x00050000u
#define XRING_SECCOMP_RET_ALLOW        0x7FFF0000u
#define XRING_SECCOMP_RET_ACTION_MASK  0xFFFF0000u
#define XRING_SECCOMP_RET_DATA_MASK    0x0000FFFFu

#define XRING_AUDIT_ARCH_AARCH64       0xC00000B7u
#define XRING_AUDIT_ARCH_X86_64        0xC000003Eu

#define XRING_AOT_TCGETS_REQ           0x5401u
#define XRING_AOT_MAX_BPF_INSNS        256u
#define XRING_AOT_MAX_EXTRA_ARGS       16u
#define XRING_AOT_MAX_ENV_ENTRIES      24u
#define XRING_AOT_MAX_RO_DIRS          16u
#define XRING_AOT_MAX_TIMEOUT_SEC      600u
#define XRING_AOT_MAX_MEM_MIB          65536u
#define XRING_AOT_DEFAULT_MEM_MIB      16384u
#define XRING_AOT_MAX_FSIZE_MIB        128u
#define XRING_AOT_MIN_NOFILE           16u
#define XRING_AOT_MAX_NOFILE           1024u
#define XRING_AOT_MAX_NPROC            64u
#define XRING_AOT_DEFAULT_NOFILE       64u
#define XRING_AOT_DEFAULT_NPROC        16u

/* P0-6 updated syscall allowlist/denylist predicate (matches Bionic + musl). */
XRING_AOT_API bool xring_aot_sandbox_op_allowed(const char *op_name);

/* Validate canonical path, reject /dev|/proc|/sys and optional symlink walk. */
XRING_AOT_API int  xring_aot_check_path(const char *path,
                                        bool forbid_dev_proc_sys,
                                        bool check_fs_symlinks);
XRING_AOT_API bool xring_aot_path_within(const char *child, const char *parent);
XRING_AOT_API bool xring_aot_env_allowed(const char *kv);

/* Build deterministic cBPF seccomp filter program for target arch & stage. */
XRING_AOT_API int  xring_aot_seccomp_build_bpf(enum xring_aot_seccomp_arch arch,
                                               enum xring_aot_seccomp_stage stage,
                                               struct xring_bpf_insn *out_insns,
                                               size_t cap,
                                               size_t *out_len);

/* Deterministic independent cBPF evaluator for verifying AArch64 & x86_64 filters. */
XRING_AOT_API int  xring_aot_seccomp_eval_bpf(const struct xring_bpf_insn *insns,
                                              size_t len,
                                              const struct xring_seccomp_data *data,
                                              uint32_t *out_ret);

/* Arm PR_SET_NO_NEW_PRIVS + SECCOMP_MODE_FILTER for the current host arch. */
XRING_AOT_API int  xring_aot_seccomp_install(enum xring_aot_seccomp_stage stage);

struct xring_aot_launch_cfg {
    const char        *worker_bin_path;     /* canonical RO worker binary (e.g. xring-timvx-aotc) */
    const char        *input_spec_path;     /* canonical RO graph/model input path */
    const char        *work_dir;            /* canonical writable scratch directory */
    const char        *output_nbg_path;     /* canonical output .nb strictly inside work_dir */
    const char        *sidecar_sha256_path; /* optional; NULL -> "<output_nbg_path>.sha256" */
    const char        *gpu_config_path;     /* optional canonical RO VIV_GPU_FILE path */
    uint32_t           uid;                 /* MUST be != 0 */
    uint32_t           gid;                 /* MUST be != 0 */
    uint32_t           timeout_sec;         /* 1..600 */
    uint32_t           mem_limit_mib;       /* 16..65536 (16384 MiB recommended for Bionic Scudo) */
    uint32_t           max_output_mib;      /* 1..128 (0 -> 128) */
    uint32_t           rlimit_nofile;       /* 0 -> 64 */
    uint32_t           rlimit_nproc;        /* 0 -> 16 */
    bool               check_fs_symlinks;   /* MUST be true in production */
    bool               enforce_seccomp;     /* MUST be true (audit Fail-Closed) */
    bool               require_landlock;    /* true -> fail closed if Landlock LSM unavailable */
    bool               validate_vpmn;       /* true -> verify VPMN & write external .sha256 */
    bool               allow_any_hw_target; /* false -> require 0x1000002B */
    uint32_t           ro_lib_dir_count;    /* 0..16 optional explicit RO library roots for Landlock */
    const char *const *ro_lib_dirs;
    uint32_t           extra_argc;          /* 0..16 extra CLI args forwarded to worker */
    const char *const *extra_argv;
    uint32_t           env_count;           /* 0..24 allowlisted KEY=VAL pairs */
    const char *const *envp;
};

struct xring_aot_launch_result {
    int      exit_code;              /* 0 on success, -1 if killed by signal */
    int      term_signal;            /* signal number if killed, else 0 */
    int      cleanup_rc;             /* 0 if staged temp cleaned/published; negative errno on unlink failure */
    bool     timed_out;              /* true if wall timeout tripped SIGKILL */
    bool     landlock_abi_available; /* true if host kernel advertises Landlock ABI >= 1 */
    int      landlock_abi_version;   /* host kernel Landlock ABI version (0 if unavailable) */
    bool     landlock_enforced;      /* true ONLY after child ack confirms policy applied */
    bool     output_fresh;           /* true iff fresh output artifact was created in this run */
    bool     vpmn_valid;             /* true if output passed VPMN + zero-XCRC check */
    bool     sidecar_written;        /* true if atomic .sha256 sidecar succeeded */
    uint64_t output_bytes;
    char     output_sha256[65];
    char     error_detail[160];
};

struct stat;

/*
 * Optional filesystem/syscall ops table for deterministic fault-injection testing
 * of stage allocation, zero-gap hardlink backup, atomic renameat publish, and rollback.
 * Pass NULL (or call xring_aot_launcher_run) in production to invoke POSIX syscalls directly.
 */
struct xring_aot_fs_ops {
    void *user;
    uid_t (*geteuid_fn)(void *user);
    int   (*fchown_fn)(int fd, uid_t uid, gid_t gid, void *user);
    int   (*fstat_fn)(int fd, struct stat *st, void *user);
    int   (*close_fn)(int fd, void *user);
    int   (*unlinkat_fn)(int dirfd, const char *path, int flags, void *user);
    int   (*linkat_fn)(int olddirfd, const char *oldpath,
                       int newdirfd, const char *newpath, int flags, void *user);
    int   (*renameat_fn)(int olddirfd, const char *oldpath,
                         int newdirfd, const char *newpath, void *user);
};

/* Audit launch config Fail-Closed before fork() (0 iff compliant). */
XRING_AOT_API int xring_aot_launch_audit(const struct xring_aot_launch_cfg *cfg,
                                         char *err_buf, size_t err_cap);

/* Execute isolated one-shot AOT worker, enforce timeout/rlimits/seccomp, seal sidecar. */
XRING_AOT_API int xring_aot_launcher_run(const struct xring_aot_launch_cfg *cfg,
                                         struct xring_aot_launch_result *out_res);

/* Execute isolated one-shot AOT worker with optional injectable fs ops (NULL -> POSIX). */
XRING_AOT_API int xring_aot_launcher_run_with_ops(const struct xring_aot_launch_cfg *cfg,
                                                  const struct xring_aot_fs_ops *ops,
                                                  struct xring_aot_launch_result *out_res);

#ifdef __cplusplus
}
#endif

#endif /* XRING_AOT_SANDBOX_SECCOMP_H */
