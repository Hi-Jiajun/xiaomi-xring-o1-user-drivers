/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_npu_sandbox.c - Offline AOT compiler zero-ioctl/zero-network sandbox
 * contract checker (zero proprietary compiler binaries embedded or invoked).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_npu_sandbox.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#define SBX_MAX_PATH_LEN 1024u

static const char *const kAllowedEnvKeys[] = {
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
    "OMP_NUM_THREADS",
    "SOURCE_DATE_EPOCH",
    "VIV_GPU_FILE",
    "XRING_AOT_TARGET",
    "XRING_AOT_OPT_LEVEL",
    "XRING_AOT_CORES",
    "XRING_AOT_CACHE_DIR"
};

static const char *const kForbiddenOps[] = {
    "ioctl",
    "socket",
    "socketpair",
    "connect",
    "bind",
    "listen",
    "accept",
    "accept4",
    "sendto",
    "recvfrom",
    "sendmsg",
    "recvmsg",
    "ptrace",
    "mount",
    "umount2",
    "unshare",
    "setns",
    "clone",
    "clone3",
    "execve",
    "execveat",
    "bpf",
    "perf_event_open",
    "init_module",
    "finit_module",
    "kexec_load",
    "kexec_file_load",
    "memfd_create"
};

static const char *const kAllowedOps[] = {
    "read",
    "write",
    "readv",
    "writev",
    "pread64",
    "pwrite64",
    "openat",
    "close",
    "fstat",
    "newfstatat",
    "fstatat",
    "statx",
    "fstatfs",
    "faccessat",
    "readlinkat",
    "fcntl",
    "lseek",
    "mmap",
    "munmap",
    "mprotect",
    "madvise",
    "mremap",
    "brk",
    "futex",
    "set_tid_address",
    "set_robust_list",
    "rseq",
    "clock_gettime",
    "clock_getres",
    "gettimeofday",
    "nanosleep",
    "clock_nanosleep",
    "getrandom",
    "rt_sigaction",
    "rt_sigprocmask",
    "rt_sigreturn",
    "sigaltstack",
    "prctl",
    "exit",
    "exit_group",
    "sched_getaffinity",
    "sched_getscheduler",
    "sched_yield",
    "getpid",
    "gettid",
    "getuid",
    "geteuid",
    "getgid",
    "getegid",
    /*
     * P0-6: ioctl(TCGETS) returns ENOTTY in seccomp-BPF so Bionic isatty() is
     * never killed; generic "ioctl" remains forbidden (returns EPERM).
     */
    "ioctl_tcgets"
};

static bool starts_with_dir(const char *path, const char *dir_prefix)
{
    size_t plen = strlen(dir_prefix);

    if (strncmp(path, dir_prefix, plen) != 0)
        return false;
    return (path[plen] == '\0' || path[plen] == '/');
}

static int check_existing_symlinks(const char *path)
{
    char partial[SBX_MAX_PATH_LEN];
    size_t len = strlen(path);
    size_t i;

    if (len == 0u || len >= sizeof(partial))
        return -ENAMETOOLONG;

    for (i = 1u; i <= len; i++) {
        if (path[i] == '/' || path[i] == '\0') {
            struct stat st;
            memcpy(partial, path, i);
            partial[i] = '\0';
            if (fstatat(AT_FDCWD, partial, &st, AT_SYMLINK_NOFOLLOW) == 0) {
                if (S_ISLNK(st.st_mode))
                    return -ELOOP;
            } else if (errno == ENOENT) {
                /* Remainder does not exist yet (e.g. output .nb to be created). */
                break;
            } else {
                return -errno;
            }
        }
    }
    return 0;
}

XRING_NPU_API int xring_npu_sandbox_check_path(const char *path,
                                               bool forbid_dev,
                                               bool check_fs_symlinks)
{
    size_t len;
    size_t i;
    const char *p;

    if (!path || path[0] == '\0')
        return -EINVAL;
    len = strnlen(path, SBX_MAX_PATH_LEN);
    if (len == 0u || len >= SBX_MAX_PATH_LEN)
        return -ENAMETOOLONG;
    if (path[0] != '/')
        return -EINVAL;
    if (len > 1u && path[len - 1u] == '/')
        return -EINVAL;

    for (i = 0u; i < len; i++) {
        uint8_t ch = (uint8_t)path[i];
        if (ch < 0x20u || ch == 0x7Fu || ch == '\\')
            return -EINVAL;
    }

    p = path + 1;
    while (*p != '\0') {
        const char *sep = strchr(p, '/');
        size_t clen = sep ? (size_t)(sep - p) : strlen(p);
        if (clen == 0u) /* "//" */
            return -EINVAL;
        if (clen == 1u && p[0] == '.')
            return -EINVAL;
        if (clen == 2u && p[0] == '.' && p[1] == '.')
            return -EACCES;
        p += clen + (sep ? 1u : 0u);
    }

    if (forbid_dev) {
        if (starts_with_dir(path, "/dev") ||
            starts_with_dir(path, "/proc") ||
            starts_with_dir(path, "/sys"))
            return -EPERM;
    }

    if (check_fs_symlinks) {
        int rc = check_existing_symlinks(path);
        if (rc != 0)
            return rc;
    }
    return 0;
}

XRING_NPU_API bool xring_npu_sandbox_path_within(const char *child, const char *parent)
{
    size_t plen;
    size_t clen;

    if (!child || !parent)
        return false;
    if (xring_npu_sandbox_check_path(child, false, false) != 0 ||
        xring_npu_sandbox_check_path(parent, false, false) != 0)
        return false;

    plen = strlen(parent);
    clen = strlen(child);
    if (plen == 1u && parent[0] == '/')
        return clen > 1u;
    if (clen <= plen)
        return false;
    if (strncmp(child, parent, plen) != 0)
        return false;
    return child[plen] == '/';
}

XRING_NPU_API bool xring_npu_sandbox_env_allowed(const char *kv)
{
    const char *eq;
    size_t klen;
    size_t vlen;
    size_t i;
    bool found = false;

    if (!kv || kv[0] == '\0')
        return false;
    eq = strchr(kv, '=');
    if (!eq || eq == kv)
        return false;
    klen = (size_t)(eq - kv);
    vlen = strlen(eq + 1);
    if (vlen > 512u)
        return false;

    for (i = 0u; i < vlen; i++) {
        uint8_t ch = (uint8_t)eq[1u + i];
        if (ch < 0x20u || ch == 0x7Fu)
            return false;
    }

    for (i = 0u; i < sizeof(kAllowedEnvKeys) / sizeof(kAllowedEnvKeys[0]); i++) {
        if (strlen(kAllowedEnvKeys[i]) == klen &&
            strncmp(kv, kAllowedEnvKeys[i], klen) == 0) {
            found = true;
            break;
        }
    }
    if (!found)
        return false;

    /* Path-valued env vars must themselves be canonical, non-root, outside /dev|/proc|/sys. */
    if ((klen == 6u && strncmp(kv, "TMPDIR", 6u) == 0) ||
        (klen == 12u && strncmp(kv, "VIV_GPU_FILE", 12u) == 0) ||
        (klen == 19u && strncmp(kv, "XRING_AOT_CACHE_DIR", 19u) == 0)) {
        if (strcmp(eq + 1, "/") == 0)
            return false;
        if (xring_npu_sandbox_check_path(eq + 1, true, false) != 0)
            return false;
    }
    return true;
}

XRING_NPU_API bool xring_npu_sandbox_op_allowed(const char *op_name)
{
    size_t i;

    if (!op_name || op_name[0] == '\0')
        return false;
    for (i = 0u; i < sizeof(kForbiddenOps) / sizeof(kForbiddenOps[0]); i++) {
        if (strcmp(op_name, kForbiddenOps[i]) == 0)
            return false;
    }
    for (i = 0u; i < sizeof(kAllowedOps) / sizeof(kAllowedOps[0]); i++) {
        if (strcmp(op_name, kAllowedOps[i]) == 0)
            return true;
    }
    /* Default deny (Fail-Closed allowlist). */
    return false;
}

static void record_violation(struct xring_npu_sandbox_audit *a,
                             uint32_t bit, const char *reason)
{
    if ((a->violation_mask & bit) == 0u) {
        a->violation_mask |= bit;
        a->violation_count++;
    }
    if (a->first_reason[0] == '\0' && reason)
        (void)snprintf(a->first_reason, sizeof(a->first_reason), "%s", reason);
}

static void check_policy_path(struct xring_npu_sandbox_audit *a,
                              const char *path, const char *label,
                              bool check_symlinks)
{
    int rc = xring_npu_sandbox_check_path(path, true, check_symlinks);
    char msg[128];

    if (rc == 0)
        return;
    if (rc == -EPERM) {
        (void)snprintf(msg, sizeof(msg), "%s targets forbidden /dev, /proc, or /sys", label);
        record_violation(a, XRING_NPU_SBX_ERR_DEV_ACCESS, msg);
    } else if (rc == -ELOOP) {
        (void)snprintf(msg, sizeof(msg), "%s traverses a symbolic link", label);
        record_violation(a, XRING_NPU_SBX_ERR_SYMLINK_PATH, msg);
    } else {
        (void)snprintf(msg, sizeof(msg), "%s is non-canonical or contains traversal", label);
        record_violation(a, XRING_NPU_SBX_ERR_PATH_TRAVERSAL, msg);
    }
}

static void check_existing_file_kind(struct xring_npu_sandbox_audit *a,
                                     const char *path, const char *label,
                                     bool expect_dir)
{
    struct stat st;
    char msg[128];

    if (!path || xring_npu_sandbox_check_path(path, false, false) != 0)
        return;
    if (fstatat(AT_FDCWD, path, &st, AT_SYMLINK_NOFOLLOW) != 0)
        return;
    if (S_ISLNK(st.st_mode))
        return; /* Already reported as XRING_NPU_SBX_ERR_SYMLINK_PATH */
    if (S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode)) {
        (void)snprintf(msg, sizeof(msg), "%s references a device node", label);
        record_violation(a, XRING_NPU_SBX_ERR_DEV_ACCESS, msg);
    } else if (expect_dir && !S_ISDIR(st.st_mode)) {
        (void)snprintf(msg, sizeof(msg), "%s must be a directory", label);
        record_violation(a, XRING_NPU_SBX_ERR_PATH_TRAVERSAL, msg);
    } else if (!expect_dir && !S_ISREG(st.st_mode)) {
        (void)snprintf(msg, sizeof(msg), "%s must be a regular file", label);
        record_violation(a, XRING_NPU_SBX_ERR_OUTPUT_ESCAPE, msg);
    }
}

static bool paths_overlap_tree(const char *a, const char *b)
{
    if (!a || !b)
        return false;
    if (strcmp(a, b) == 0)
        return true;
    return xring_npu_sandbox_path_within(a, b) ||
           xring_npu_sandbox_path_within(b, a);
}

XRING_NPU_API int xring_npu_sandbox_audit(const struct xring_npu_sandbox_policy *policy,
                                          struct xring_npu_sandbox_audit *out_audit)
{
    struct xring_npu_sandbox_audit a;
    uint32_t i, j;

    if (!out_audit)
        return -EINVAL;
    memset(&a, 0, sizeof(a));
    if (!policy) {
        record_violation(&a, XRING_NPU_SBX_ERR_LIMITS, "NULL sandbox policy");
        *out_audit = a;
        return -EINVAL;
    }

    if (policy->allow_dev_ioctl || policy->allow_dev_mount)
        record_violation(&a, XRING_NPU_SBX_ERR_DEV_ACCESS, "AOT sandbox forbids /dev mounts and ioctl");
    if (policy->allow_network)
        record_violation(&a, XRING_NPU_SBX_ERR_NETWORK, "AOT sandbox forbids network access");
    if (!policy->no_new_privs)
        record_violation(&a, XRING_NPU_SBX_ERR_NO_NEW_PRIVS, "PR_SET_NO_NEW_PRIVS must be enabled");
    if (!policy->seccomp_zero_ioctl || policy->allow_exec_write)
        record_violation(&a, XRING_NPU_SBX_ERR_NO_SECCOMP, "seccomp zero-ioctl and W^X required");
    if (!policy->compiler_ro_mount || !policy->input_ro_mount)
        record_violation(&a, XRING_NPU_SBX_ERR_RO_VIOLATION, "compiler and input mounts must be read-only");
    if (policy->uid == 0u || policy->gid == 0u)
        record_violation(&a, XRING_NPU_SBX_ERR_PRIV_UID, "AOT compiler must not execute as uid/gid 0");
    if (policy->timeout_sec == 0u || policy->timeout_sec > XRING_NPU_SBX_MAX_TIMEOUT_SEC ||
        policy->mem_limit_mib < 16u || policy->mem_limit_mib > XRING_NPU_SBX_MAX_MEM_MIB)
        record_violation(&a, XRING_NPU_SBX_ERR_LIMITS, "invalid timeout_sec or mem_limit_mib");

    check_policy_path(&a, policy->compiler_bin_path, "compiler_bin_path", policy->check_fs_symlinks);
    check_policy_path(&a, policy->input_model_path, "input_model_path", policy->check_fs_symlinks);
    check_policy_path(&a, policy->work_dir, "work_dir", policy->check_fs_symlinks);
    check_policy_path(&a, policy->output_nbg_path, "output_nbg_path", policy->check_fs_symlinks);

    if (policy->check_fs_symlinks) {
        check_existing_file_kind(&a, policy->compiler_bin_path, "compiler_bin_path", false);
        check_existing_file_kind(&a, policy->input_model_path, "input_model_path", false);
        check_existing_file_kind(&a, policy->work_dir, "work_dir", true);
        check_existing_file_kind(&a, policy->output_nbg_path, "output_nbg_path", false);
    }

    if (policy->compiler_bin_path && strcmp(policy->compiler_bin_path, "/") == 0)
        record_violation(&a, XRING_NPU_SBX_ERR_PATH_TRAVERSAL, "compiler_bin_path must not be root '/'");
    if (policy->input_model_path && strcmp(policy->input_model_path, "/") == 0)
        record_violation(&a, XRING_NPU_SBX_ERR_PATH_TRAVERSAL, "input_model_path must not be root '/'");
    if (policy->output_nbg_path &&
        (paths_overlap_tree(policy->output_nbg_path, policy->input_model_path) ||
         paths_overlap_tree(policy->output_nbg_path, policy->compiler_bin_path)))
        record_violation(&a, XRING_NPU_SBX_ERR_RO_VIOLATION, "output_nbg_path must not alias read-only compiler or input");
    if (policy->work_dir && strcmp(policy->work_dir, "/") != 0 &&
        (paths_overlap_tree(policy->work_dir, policy->compiler_bin_path) ||
         paths_overlap_tree(policy->work_dir, policy->input_model_path)))
        record_violation(&a, XRING_NPU_SBX_ERR_RO_VIOLATION, "read-only compiler/input must not overlap writable work_dir");

    if (policy->work_dir && policy->output_nbg_path &&
        strcmp(policy->work_dir, "/") == 0) {
        record_violation(&a, XRING_NPU_SBX_ERR_OUTPUT_ESCAPE, "work_dir must not be root '/'");
    } else if (policy->work_dir && policy->output_nbg_path &&
               !xring_npu_sandbox_path_within(policy->output_nbg_path, policy->work_dir)) {
        record_violation(&a, XRING_NPU_SBX_ERR_OUTPUT_ESCAPE, "output_nbg_path escapes work_dir");
    }

    if (policy->env_count > XRING_NPU_SBX_MAX_ENV_ENTRIES ||
        (policy->env_count > 0u && !policy->envp)) {
        record_violation(&a, XRING_NPU_SBX_ERR_UNSAFE_ENV, "invalid envp count or NULL envp");
    } else {
        for (i = 0u; i < policy->env_count; i++) {
            const char *kv = policy->envp[i];
            const char *eq;
            size_t klen;
            if (!xring_npu_sandbox_env_allowed(kv)) {
                record_violation(&a, XRING_NPU_SBX_ERR_UNSAFE_ENV, "disallowed environment variable");
                break;
            }
            eq = strchr(kv, '=');
            klen = (size_t)(eq - kv);
            if (policy->check_fs_symlinks &&
                ((klen == 6u && strncmp(kv, "TMPDIR", 6u) == 0) ||
                 (klen == 12u && strncmp(kv, "VIV_GPU_FILE", 12u) == 0) ||
                 (klen == 19u && strncmp(kv, "XRING_AOT_CACHE_DIR", 19u) == 0))) {
                int prc = xring_npu_sandbox_check_path(eq + 1, true, true);
                if (prc == -ELOOP)
                    record_violation(&a, XRING_NPU_SBX_ERR_SYMLINK_PATH, "env path traverses a symbolic link");
                else if (prc != 0)
                    record_violation(&a, XRING_NPU_SBX_ERR_UNSAFE_ENV, "env path invalid on filesystem");
            }
            for (j = i + 1u; j < policy->env_count; j++) {
                const char *kv2 = policy->envp[j];
                const char *eq2 = kv2 ? strchr(kv2, '=') : NULL;
                if (eq2 && (size_t)(eq2 - kv2) == klen && strncmp(kv, kv2, klen) == 0) {
                    record_violation(&a, XRING_NPU_SBX_ERR_UNSAFE_ENV, "duplicate environment variable key");
                    break;
                }
            }
        }
    }

    a.compliant = (a.violation_mask == XRING_NPU_SBX_OK);
    if (a.compliant)
        (void)snprintf(a.first_reason, sizeof(a.first_reason), "ok");
    *out_audit = a;
    return a.compliant ? 0 : -EPERM;
}
