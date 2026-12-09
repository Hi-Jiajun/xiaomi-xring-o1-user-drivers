/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_aot_sandbox_seccomp.c - P0-4 / P0-6 Dual-ABI zero-ioctl AOT sandbox
 * seccomp-BPF policy builder, cBPF VM evaluator, and Fail-Closed launcher core.
 *
 * Calibrated directly against qemu-aarch64 -strace runs of Android API 35
 * Bionic linker64 + Scudo + libc++ + OS4 OpenVX / Vivante NoKernel runtime libs.
 *
 * Key P0-6 guarantees:
 *  - Wrong AUDIT_ARCH -> SECCOMP_RET_KILL_PROCESS
 *  - __NR_ioctl: TCGETS (0x5401) -> SECCOMP_RET_ERRNO | ENOTTY (never kills isatty!)
 *                all other ioctl -> SECCOMP_RET_ERRNO | EPERM
 *  - __NR_mmap / __NR_mprotect: W^X (PROT_WRITE|PROT_EXEC) -> SECCOMP_RET_ERRNO | EPERM
 *  - __NR_prctl: strictly limited to Bionic-safe ops (PR_SET_VMA, PR_GET_DUMPABLE,
 *                PR_SET/GET_TAGGED_ADDR_CTRL, PR_GET/SET_NAME, PR_SET_NO_NEW_PRIVS,
 *                PR_SET_SECCOMP); all others -> SECCOMP_RET_ERRNO | EINVAL
 *  - socket/connect/bind/listen/accept/accept4/sendto/recvfrom/sendmsg/recvmsg -> SECCOMP_RET_ERRNO | EPERM
 *  - POST_EXEC stage: __NR_execve & __NR_execveat -> SECCOMP_RET_ERRNO | EPERM
 *  - Default fallback & ptrace/mount/unshare/setns/clone3/bpf/memfd_create
 *    -> SECCOMP_RET_KILL_PROCESS
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_aot_sandbox_seccomp.h"
#include "xring_aot_nbg_sidecar.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <linux/filter.h>
#include <linux/seccomp.h>
#endif

#ifndef O_PATH
#define O_PATH 010000000
#endif

/* Unified Linux 5.9+/5.13+ syscall numbers (identical on AArch64 and x86_64). */
#define X_SYS_close_range             436L
#define X_SYS_landlock_create_ruleset 444L
#define X_SYS_landlock_add_rule       445L
#define X_SYS_landlock_restrict_self  446L

/* Self-contained Linux Landlock LSM UAPI ABI v1..v3 (zero external header drift). */
#define X_LANDLOCK_CREATE_RULESET_VERSION (1u << 0)
#define X_LANDLOCK_RULE_PATH_BENEATH      1u
#define X_LL_FS_EXECUTE      (UINT64_C(1) << 0)
#define X_LL_FS_WRITE_FILE   (UINT64_C(1) << 1)
#define X_LL_FS_READ_FILE    (UINT64_C(1) << 2)
#define X_LL_FS_READ_DIR     (UINT64_C(1) << 3)
#define X_LL_FS_REMOVE_DIR   (UINT64_C(1) << 4)
#define X_LL_FS_REMOVE_FILE  (UINT64_C(1) << 5)
#define X_LL_FS_MAKE_CHAR    (UINT64_C(1) << 6)
#define X_LL_FS_MAKE_DIR     (UINT64_C(1) << 7)
#define X_LL_FS_MAKE_REG     (UINT64_C(1) << 8)
#define X_LL_FS_MAKE_SOCK    (UINT64_C(1) << 9)
#define X_LL_FS_MAKE_FIFO    (UINT64_C(1) << 10)
#define X_LL_FS_MAKE_BLOCK   (UINT64_C(1) << 11)
#define X_LL_FS_MAKE_SYM     (UINT64_C(1) << 12)
#define X_LL_FS_REFER        (UINT64_C(1) << 13)
#define X_LL_FS_TRUNCATE     (UINT64_C(1) << 14)

struct x_landlock_ruleset_attr {
    uint64_t handled_access_fs;
};

struct x_landlock_path_beneath_attr {
    uint64_t allowed_access;
    int32_t  parent_fd;
} __attribute__((packed));

/* Classic BPF instruction encodings (<linux/bpf_common.h> & <linux/filter.h>). */
#define XBPF_LD   0x00u
#define XBPF_ALU  0x04u
#define XBPF_JMP  0x05u
#define XBPF_RET  0x06u
#define XBPF_W    0x00u
#define XBPF_ABS  0x20u
#define XBPF_AND  0x50u
#define XBPF_JEQ  0x10u
#define XBPF_JSET 0x40u
#define XBPF_K    0x00u

#define XBPF_STMT(code, k) { (uint16_t)(code), 0u, 0u, (uint32_t)(k) }
#define XBPF_JUMP(code, k, jt, jf) { (uint16_t)(code), (uint8_t)(jt), (uint8_t)(jf), (uint32_t)(k) }

/* Offsets inside struct seccomp_data (identical on LP64 AArch64 & x86_64). */
#define SD_OFF_NR      0u
#define SD_OFF_ARCH    4u
#define SD_OFF_ARG0_LO 16u
#define SD_OFF_ARG0_HI 20u
#define SD_OFF_ARG1_LO 24u
#define SD_OFF_ARG1_HI 28u
#define SD_OFF_ARG2_LO 32u
#define SD_OFF_ARG2_HI 36u

#define XPR_SET_NAME            15u
#define XPR_GET_NAME            16u
#define XPR_GET_DUMPABLE        3u
#define XPR_SET_SECCOMP         22u
#define XPR_SET_NO_NEW_PRIVS    38u
#define XPR_SET_TAGGED_ADDR     55u
#define XPR_GET_TAGGED_ADDR     56u
#define XPR_SET_VMA             0x53564d41u

#define SBX_MAX_PATH_LEN        1024u

/* P0-6 allowlisted environment keys (LD_PRELOAD / LD_LIBRARY_PATH strictly forbidden). */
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

/* P0-6 explicitly forbidden operation classes. */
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

/*
 * P0-6 empirically calibrated minimal Bionic + musl AOT allowlist
 * (30 syscalls observed in qemu-aarch64 -strace + core POSIX memory/clock/io).
 */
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
    "sched_getaffinity",
    "sched_getscheduler",
    "sched_yield",
    "getpid",
    "gettid",
    "getuid",
    "geteuid",
    "getgid",
    "getegid",
    "exit",
    "exit_group",
    "ioctl_tcgets" /* explicit symbolic name for TCGETS -> ENOTTY exception */
};

static bool starts_with_dir(const char *path, const char *prefix)
{
    size_t plen = strlen(prefix);
    if (strncmp(path, prefix, plen) != 0)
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
                break;
            } else {
                return -errno;
            }
        }
    }
    return 0;
}

XRING_AOT_API int xring_aot_check_path(const char *path,
                                       bool forbid_dev_proc_sys,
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
        if (clen == 0u)
            return -EINVAL;
        if (clen == 1u && p[0] == '.')
            return -EINVAL;
        if (clen == 2u && p[0] == '.' && p[1] == '.')
            return -EACCES;
        p += clen + (sep ? 1u : 0u);
    }

    if (forbid_dev_proc_sys) {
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

XRING_AOT_API bool xring_aot_path_within(const char *child, const char *parent)
{
    size_t plen, clen;

    if (!child || !parent)
        return false;
    if (xring_aot_check_path(child, false, false) != 0 ||
        xring_aot_check_path(parent, false, false) != 0)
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

XRING_AOT_API bool xring_aot_env_allowed(const char *kv)
{
    const char *eq;
    size_t klen, vlen, i;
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

    if ((klen == 6u && strncmp(kv, "TMPDIR", 6u) == 0) ||
        (klen == 12u && strncmp(kv, "VIV_GPU_FILE", 12u) == 0) ||
        (klen == 19u && strncmp(kv, "XRING_AOT_CACHE_DIR", 19u) == 0)) {
        if (strcmp(eq + 1, "/") == 0)
            return false;
        if (xring_aot_check_path(eq + 1, true, false) != 0)
            return false;
    }
    return true;
}

XRING_AOT_API bool xring_aot_sandbox_op_allowed(const char *op_name)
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
    return false;
}

/* ---------------- Architecture-Specific cBPF Builder ---------------- */

struct bpf_buf {
    struct xring_bpf_insn *arr;
    size_t cap;
    size_t len;
    bool   overflow;
};

static void emit(struct bpf_buf *b, uint16_t code, uint8_t jt, uint8_t jf, uint32_t k)
{
    if (b->len >= b->cap) {
        b->overflow = true;
        return;
    }
    b->arr[b->len].code = code;
    b->arr[b->len].jt   = jt;
    b->arr[b->len].jf   = jf;
    b->arr[b->len].k    = k;
    b->len++;
}

static void emit_stmt(struct bpf_buf *b, uint16_t code, uint32_t k)
{
    emit(b, code, 0u, 0u, k);
}

/* Unconditionally allowed syscalls on AArch64 (Linux asm-generic). */
static const uint32_t kArm64AllowNrs[] = {
    25u,  /* fcntl */
    44u,  /* fstatfs */
    48u,  /* faccessat */
    56u,  /* openat */
    57u,  /* close */
    62u,  /* lseek */
    63u,  /* read */
    64u,  /* write */
    65u,  /* readv */
    66u,  /* writev */
    67u,  /* pread64 */
    68u,  /* pwrite64 */
    78u,  /* readlinkat */
    79u,  /* fstatat (newfstatat) */
    80u,  /* fstat */
    93u,  /* exit */
    94u,  /* exit_group */
    96u,  /* set_tid_address */
    98u,  /* futex */
    99u,  /* set_robust_list */
    101u, /* nanosleep */
    113u, /* clock_gettime */
    114u, /* clock_getres */
    115u, /* clock_nanosleep */
    120u, /* sched_getscheduler */
    123u, /* sched_getaffinity */
    124u, /* sched_yield */
    132u, /* sigaltstack */
    134u, /* rt_sigaction */
    135u, /* rt_sigprocmask */
    139u, /* rt_sigreturn */
    169u, /* gettimeofday */
    172u, /* getpid */
    174u, /* getuid */
    175u, /* geteuid */
    176u, /* getgid */
    177u, /* getegid */
    178u, /* gettid */
    214u, /* brk */
    215u, /* munmap */
    216u, /* mremap */
    233u, /* madvise */
    278u, /* getrandom */
    291u, /* statx */
    293u  /* rseq */
};

static const uint32_t kArm64EpermNrs[] = {
    198u, /* socket */
    199u, /* socketpair */
    200u, /* bind */
    201u, /* listen */
    202u, /* accept */
    203u, /* connect */
    206u, /* sendto */
    207u, /* recvfrom */
    211u, /* sendmsg */
    212u, /* recvmsg */
    242u, /* accept4 */
    281u  /* execveat */
};

/* Unconditionally allowed syscalls on x86_64 (Linux x86_64 ABI, for host tests). */
static const uint32_t kX86AllowNrs[] = {
    0u,   /* read */
    1u,   /* write */
    2u,   /* open */
    3u,   /* close */
    4u,   /* stat */
    5u,   /* fstat */
    8u,   /* lseek */
    11u,  /* munmap */
    12u,  /* brk */
    13u,  /* rt_sigaction */
    14u,  /* rt_sigprocmask */
    15u,  /* rt_sigreturn */
    17u,  /* pread64 */
    18u,  /* pwrite64 */
    19u,  /* readv */
    20u,  /* writev */
    21u,  /* access */
    24u,  /* sched_yield */
    25u,  /* mremap */
    28u,  /* madvise */
    35u,  /* nanosleep */
    39u,  /* getpid */
    60u,  /* exit */
    72u,  /* fcntl */
    96u,  /* gettimeofday */
    102u, /* getuid */
    104u, /* getgid */
    107u, /* geteuid */
    108u, /* getegid */
    131u, /* sigaltstack */
    138u, /* fstatfs */
    145u, /* sched_getscheduler */
    158u, /* arch_prctl (x86_64 TLS init) */
    186u, /* gettid */
    202u, /* futex */
    204u, /* sched_getaffinity */
    218u, /* set_tid_address */
    228u, /* clock_gettime */
    229u, /* clock_getres */
    230u, /* clock_nanosleep */
    231u, /* exit_group */
    257u, /* openat */
    262u, /* newfstatat */
    267u, /* readlinkat */
    269u, /* faccessat */
    273u, /* set_robust_list */
    302u, /* prlimit64 (host x86_64 glibc ld.so stack query; not needed on AArch64 Bionic) */
    318u, /* getrandom */
    332u, /* statx */
    334u  /* rseq */
};

static const uint32_t kX86EpermNrs[] = {
    41u,  /* socket */
    42u,  /* connect */
    43u,  /* accept */
    44u,  /* sendto */
    45u,  /* recvfrom */
    46u,  /* sendmsg */
    47u,  /* recvmsg */
    49u,  /* bind */
    50u,  /* listen */
    53u,  /* socketpair */
    288u, /* accept4 */
    322u  /* execveat */
};

static const uint32_t kAllowedPrctlOps[] = {
    XPR_SET_VMA,
    XPR_GET_DUMPABLE,
    XPR_SET_TAGGED_ADDR,
    XPR_GET_TAGGED_ADDR,
    XPR_GET_NAME,
    XPR_SET_NAME,
    XPR_SET_NO_NEW_PRIVS,
    XPR_SET_SECCOMP
};

XRING_AOT_API int xring_aot_seccomp_build_bpf(enum xring_aot_seccomp_arch arch,
                                              enum xring_aot_seccomp_stage stage,
                                              struct xring_bpf_insn *out_insns,
                                              size_t cap,
                                              size_t *out_len)
{
    struct bpf_buf b;
    uint32_t audit_arch;
    uint32_t nr_ioctl, nr_mmap, nr_mprotect, nr_prctl, nr_execve;
    const uint32_t *allow_nrs;
    size_t allow_cnt;
    const uint32_t *eperm_nrs;
    size_t eperm_cnt;
    size_t i;

    if (!out_insns || !out_len || cap < 128u)
        return -EINVAL;
    if (stage != XRING_AOT_STAGE_PRE_EXEC && stage != XRING_AOT_STAGE_POST_EXEC)
        return -EINVAL;

    if (arch == XRING_AOT_ARCH_AARCH64) {
        audit_arch  = XRING_AUDIT_ARCH_AARCH64;
        nr_ioctl    = 29u;
        nr_mmap     = 222u;
        nr_mprotect = 226u;
        nr_prctl    = 167u;
        nr_execve   = 221u;
        allow_nrs   = kArm64AllowNrs;
        allow_cnt   = sizeof(kArm64AllowNrs) / sizeof(kArm64AllowNrs[0]);
        eperm_nrs   = kArm64EpermNrs;
        eperm_cnt   = sizeof(kArm64EpermNrs) / sizeof(kArm64EpermNrs[0]);
    } else if (arch == XRING_AOT_ARCH_X86_64) {
        audit_arch  = XRING_AUDIT_ARCH_X86_64;
        nr_ioctl    = 16u;
        nr_mmap     = 9u;
        nr_mprotect = 10u;
        nr_prctl    = 157u;
        nr_execve   = 59u;
        allow_nrs   = kX86AllowNrs;
        allow_cnt   = sizeof(kX86AllowNrs) / sizeof(kX86AllowNrs[0]);
        eperm_nrs   = kX86EpermNrs;
        eperm_cnt   = sizeof(kX86EpermNrs) / sizeof(kX86EpermNrs[0]);
    } else {
        return -EINVAL;
    }

    b.arr = out_insns;
    b.cap = cap;
    b.len = 0u;
    b.overflow = false;

    /* 1. Verify AUDIT_ARCH; kill process immediately on mismatch (anti-compat32 bypass). */
    emit_stmt(&b, XBPF_LD | XBPF_W | XBPF_ABS, SD_OFF_ARCH);
    emit(&b, XBPF_JMP | XBPF_JEQ | XBPF_K, 1u, 0u, audit_arch);
    emit_stmt(&b, XBPF_RET | XBPF_K, XRING_SECCOMP_RET_KILL_PROCESS);

    /* 2. Load syscall number into accumulator A. */
    emit_stmt(&b, XBPF_LD | XBPF_W | XBPF_ABS, SD_OFF_NR);

    /* 3. Special rule: __NR_ioctl -> TCGETS (0x5401) returns ENOTTY; all others return EPERM.
     *    Check both hi32 == 0 and lo32 == 0x5401 to block 64-bit upper-word smuggling! */
    emit(&b, XBPF_JMP | XBPF_JEQ | XBPF_K, 0u, 6u, nr_ioctl);
    emit_stmt(&b, XBPF_LD | XBPF_W | XBPF_ABS, SD_OFF_ARG1_HI);
    emit(&b, XBPF_JMP | XBPF_JEQ | XBPF_K, 0u, 3u, 0u);
    emit_stmt(&b, XBPF_LD | XBPF_W | XBPF_ABS, SD_OFF_ARG1_LO);
    emit(&b, XBPF_JMP | XBPF_JEQ | XBPF_K, 0u, 1u, XRING_AOT_TCGETS_REQ);
    emit_stmt(&b, XBPF_RET | XBPF_K, XRING_SECCOMP_RET_ERRNO | (uint32_t)ENOTTY);
    emit_stmt(&b, XBPF_RET | XBPF_K, XRING_SECCOMP_RET_ERRNO | (uint32_t)EPERM);

    /* 4. Special rule: __NR_mmap & __NR_mprotect W^X guard on arg2 (prot).
     *    Reject if (arg2_lo & (PROT_WRITE|PROT_EXEC)) == (PROT_WRITE|PROT_EXEC),
     *    or if arg2_hi != 0. */
    emit(&b, XBPF_JMP | XBPF_JEQ | XBPF_K, 1u, 0u, nr_mmap);
    emit(&b, XBPF_JMP | XBPF_JEQ | XBPF_K, 0u, 7u, nr_mprotect);
    emit_stmt(&b, XBPF_LD | XBPF_W | XBPF_ABS, SD_OFF_ARG2_HI);
    emit(&b, XBPF_JMP | XBPF_JEQ | XBPF_K, 0u, 4u, 0u);
    emit_stmt(&b, XBPF_LD | XBPF_W | XBPF_ABS, SD_OFF_ARG2_LO);
    emit_stmt(&b, XBPF_ALU | XBPF_AND | XBPF_K, (uint32_t)(PROT_WRITE | PROT_EXEC));
    emit(&b, XBPF_JMP | XBPF_JEQ | XBPF_K, 1u, 0u, (uint32_t)(PROT_WRITE | PROT_EXEC));
    emit_stmt(&b, XBPF_RET | XBPF_K, XRING_SECCOMP_RET_ALLOW);
    emit_stmt(&b, XBPF_RET | XBPF_K, XRING_SECCOMP_RET_ERRNO | (uint32_t)EPERM);

    /* 5. Special rule: __NR_prctl -> allow strictly enumerated Bionic-safe arg0 ops. */
    {
        size_t prctl_cnt = sizeof(kAllowedPrctlOps) / sizeof(kAllowedPrctlOps[0]);
        /* Block length after JEQ nr_prctl:
         *  1 (LD arg0_hi) + 1 (JEQ 0) + 1 (LD arg0_lo) + prctl_cnt (JEQ op -> allow)
         *  + 1 (RET EINVAL) + 1 (RET ALLOW) = prctl_cnt + 5 */
        uint8_t skip_prctl = (uint8_t)(prctl_cnt + 5u);
        emit(&b, XBPF_JMP | XBPF_JEQ | XBPF_K, 0u, skip_prctl, nr_prctl);
        emit_stmt(&b, XBPF_LD | XBPF_W | XBPF_ABS, SD_OFF_ARG0_HI);
        emit(&b, XBPF_JMP | XBPF_JEQ | XBPF_K, 0u, (uint8_t)(prctl_cnt + 1u), 0u);
        emit_stmt(&b, XBPF_LD | XBPF_W | XBPF_ABS, SD_OFF_ARG0_LO);
        for (i = 0u; i < prctl_cnt; i++) {
            uint8_t dist_to_allow = (uint8_t)(prctl_cnt - i);
            emit(&b, XBPF_JMP | XBPF_JEQ | XBPF_K, dist_to_allow, 0u, kAllowedPrctlOps[i]);
        }
        emit_stmt(&b, XBPF_RET | XBPF_K, XRING_SECCOMP_RET_ERRNO | (uint32_t)EINVAL);
        emit_stmt(&b, XBPF_RET | XBPF_K, XRING_SECCOMP_RET_ALLOW);
    }

    /* 6. Stage-dependent __NR_execve handling:
     *    PRE_EXEC allows handoff to verified worker; POST_EXEC denies with EPERM. */
    emit(&b, XBPF_JMP | XBPF_JEQ | XBPF_K, 0u, 1u, nr_execve);
    if (stage == XRING_AOT_STAGE_PRE_EXEC)
        emit_stmt(&b, XBPF_RET | XBPF_K, XRING_SECCOMP_RET_ALLOW);
    else
        emit_stmt(&b, XBPF_RET | XBPF_K, XRING_SECCOMP_RET_ERRNO | (uint32_t)EPERM);

    /* 7. Explicit EPERM list (network sockets + execveat -> clean EPERM, zero logdw crash). */
    for (i = 0u; i < eperm_cnt; i++) {
        uint8_t dist_to_eperm = (uint8_t)(eperm_cnt - i);
        emit(&b, XBPF_JMP | XBPF_JEQ | XBPF_K, dist_to_eperm, 0u, eperm_nrs[i]);
    }
    /* Fallthrough skips RET EPERM; jump target lands on RET EPERM. */
    emit(&b, XBPF_JMP | XBPF_JEQ | XBPF_K, 1u, 1u, 0u); /* unconditional skip 1 */
    emit_stmt(&b, XBPF_RET | XBPF_K, XRING_SECCOMP_RET_ERRNO | (uint32_t)EPERM);

    /* 8. Minimal allowlist. */
    for (i = 0u; i < allow_cnt; i++) {
        uint8_t dist_to_allow = (uint8_t)(allow_cnt - i);
        emit(&b, XBPF_JMP | XBPF_JEQ | XBPF_K, dist_to_allow, 0u, allow_nrs[i]);
    }

    /* 9. Default-deny Fail-Closed: KILL_PROCESS on any unlisted/escape syscall. */
    emit_stmt(&b, XBPF_RET | XBPF_K, XRING_SECCOMP_RET_KILL_PROCESS);
    emit_stmt(&b, XBPF_RET | XBPF_K, XRING_SECCOMP_RET_ALLOW);

    if (b.overflow)
        return -ENOSPC;
    *out_len = b.len;
    return 0;
}

static int load_sd_u32(const struct xring_seccomp_data *d, uint32_t off, uint32_t *out)
{
    if ((off & 3u) != 0u || off + 4u > sizeof(*d))
        return -EINVAL;
    switch (off) {
    case 0u:  *out = (uint32_t)d->nr; return 0;
    case 4u:  *out = d->arch; return 0;
    case 8u:  *out = (uint32_t)(d->instruction_pointer & 0xFFFFFFFFu); return 0;
    case 12u: *out = (uint32_t)(d->instruction_pointer >> 32); return 0;
    default: {
        uint32_t idx = (off - 16u) / 8u;
        uint32_t hi  = ((off - 16u) / 4u) & 1u;
        if (idx >= 6u)
            return -EINVAL;
        *out = hi ? (uint32_t)(d->args[idx] >> 32)
                  : (uint32_t)(d->args[idx] & 0xFFFFFFFFu);
        return 0;
    }
    }
}

XRING_AOT_API int xring_aot_seccomp_eval_bpf(const struct xring_bpf_insn *insns,
                                             size_t len,
                                             const struct xring_seccomp_data *data,
                                             uint32_t *out_ret)
{
    uint32_t acc = 0u;
    size_t pc = 0u;
    size_t steps = 0u;

    if (!insns || len == 0u || !data || !out_ret)
        return -EINVAL;

    while (pc < len && steps < 4096u) {
        const struct xring_bpf_insn *in = &insns[pc];
        steps++;
        switch (in->code) {
        case (XBPF_LD | XBPF_W | XBPF_ABS):
            if (load_sd_u32(data, in->k, &acc) != 0)
                return -EINVAL;
            pc++;
            break;
        case (XBPF_ALU | XBPF_AND | XBPF_K):
            acc &= in->k;
            pc++;
            break;
        case (XBPF_JMP | XBPF_JEQ | XBPF_K):
            pc += 1u + ((acc == in->k) ? (size_t)in->jt : (size_t)in->jf);
            break;
        case (XBPF_JMP | XBPF_JSET | XBPF_K):
            pc += 1u + (((acc & in->k) != 0u) ? (size_t)in->jt : (size_t)in->jf);
            break;
        case (XBPF_RET | XBPF_K):
            *out_ret = in->k;
            return 0;
        default:
            return -EINVAL;
        }
    }
    return -EFAULT;
}

XRING_AOT_API int xring_aot_seccomp_install(enum xring_aot_seccomp_stage stage)
{
#if defined(__linux__) && (defined(__aarch64__) || defined(__x86_64__))
    struct xring_bpf_insn insns[XRING_AOT_MAX_BPF_INSNS];
    struct sock_filter raw_filter[XRING_AOT_MAX_BPF_INSNS];
    struct sock_fprog prog;
    size_t count = 0u;
    size_t i;
    int rc;

#if defined(__aarch64__)
    rc = xring_aot_seccomp_build_bpf(XRING_AOT_ARCH_AARCH64, stage,
                                     insns, XRING_AOT_MAX_BPF_INSNS, &count);
#else
    rc = xring_aot_seccomp_build_bpf(XRING_AOT_ARCH_X86_64, stage,
                                     insns, XRING_AOT_MAX_BPF_INSNS, &count);
#endif
    if (rc != 0 || count == 0u || count > XRING_AOT_MAX_BPF_INSNS)
        return (rc != 0) ? rc : -EINVAL;

    for (i = 0u; i < count; i++) {
        raw_filter[i].code = insns[i].code;
        raw_filter[i].jt   = insns[i].jt;
        raw_filter[i].jf   = insns[i].jf;
        raw_filter[i].k    = insns[i].k;
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0)
        return -errno;

    prog.len = (unsigned short)count;
    prog.filter = raw_filter;
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)
        return -errno;
    return 0;
#else
    (void)stage;
    return -ENOSYS;
#endif
}

/* ---------------- Launcher Audit & Isolated Execution ---------------- */

static bool paths_overlap(const char *a, const char *b)
{
    if (!a || !b)
        return false;
    if (strcmp(a, b) == 0)
        return true;
    return xring_aot_path_within(a, b) || xring_aot_path_within(b, a);
}

static void set_err(char *buf, size_t cap, const char *msg)
{
    if (buf && cap > 0u)
        (void)snprintf(buf, cap, "%s", msg ? msg : "error");
}

static int check_existing_kind(const char *path, bool expect_dir, bool must_exist)
{
    struct stat st;
    if (fstatat(AT_FDCWD, path, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT && !must_exist)
            return 0;
        return -errno;
    }
    if (S_ISLNK(st.st_mode))
        return -ELOOP;
    if (S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode))
        return -EPERM;
    if (expect_dir && !S_ISDIR(st.st_mode))
        return -ENOTDIR;
    if (!expect_dir && !S_ISREG(st.st_mode))
        return -EINVAL;
    return 0;
}

XRING_AOT_API int xring_aot_launch_audit(const struct xring_aot_launch_cfg *cfg,
                                         char *err_buf, size_t err_cap)
{
    uint32_t i, j;
    int rc;

    if (err_buf && err_cap > 0u)
        err_buf[0] = '\0';
    if (!cfg) {
        set_err(err_buf, err_cap, "NULL launch config");
        return -EINVAL;
    }
    if (cfg->uid == 0u || cfg->gid == 0u) {
        set_err(err_buf, err_cap, "uid/gid 0 forbidden in AOT sandbox");
        return -EPERM;
    }
    if (!cfg->enforce_seccomp) {
        set_err(err_buf, err_cap, "enforce_seccomp MUST be true (Fail-Closed)");
        return -EPERM;
    }
    if (cfg->timeout_sec == 0u || cfg->timeout_sec > XRING_AOT_MAX_TIMEOUT_SEC) {
        set_err(err_buf, err_cap, "timeout_sec out of [1..600]");
        return -EINVAL;
    }
    if (cfg->mem_limit_mib < 16u || cfg->mem_limit_mib > XRING_AOT_MAX_MEM_MIB) {
        set_err(err_buf, err_cap, "mem_limit_mib out of [16..65536]");
        return -EINVAL;
    }
    if (cfg->max_output_mib > XRING_AOT_MAX_FSIZE_MIB) {
        set_err(err_buf, err_cap, "max_output_mib exceeds 128 MiB cap");
        return -EINVAL;
    }
    if (cfg->rlimit_nofile != 0u &&
        (cfg->rlimit_nofile < XRING_AOT_MIN_NOFILE || cfg->rlimit_nofile > XRING_AOT_MAX_NOFILE)) {
        set_err(err_buf, err_cap, "rlimit_nofile out of [16..1024]");
        return -EINVAL;
    }
    if (cfg->rlimit_nproc != 0u && cfg->rlimit_nproc > XRING_AOT_MAX_NPROC) {
        set_err(err_buf, err_cap, "rlimit_nproc exceeds 64 cap");
        return -EINVAL;
    }
    if (cfg->ro_lib_dir_count > XRING_AOT_MAX_RO_DIRS ||
        (cfg->ro_lib_dir_count > 0u && !cfg->ro_lib_dirs)) {
        set_err(err_buf, err_cap, "invalid ro_lib_dirs");
        return -EINVAL;
    }
    if (cfg->extra_argc > XRING_AOT_MAX_EXTRA_ARGS ||
        (cfg->extra_argc > 0u && !cfg->extra_argv)) {
        set_err(err_buf, err_cap, "invalid extra_argv");
        return -EINVAL;
    }
    for (i = 0u; i < cfg->extra_argc; i++) {
        if (!cfg->extra_argv[i]) {
            set_err(err_buf, err_cap, "NULL entry in extra_argv");
            return -EINVAL;
        }
    }
    if (cfg->env_count > XRING_AOT_MAX_ENV_ENTRIES ||
        (cfg->env_count > 0u && !cfg->envp)) {
        set_err(err_buf, err_cap, "invalid envp");
        return -EINVAL;
    }

    rc = xring_aot_check_path(cfg->worker_bin_path, true, cfg->check_fs_symlinks);
    if (rc != 0 || strcmp(cfg->worker_bin_path, "/") == 0) {
        set_err(err_buf, err_cap, "invalid or symlinked worker_bin_path");
        return (rc != 0) ? rc : -EINVAL;
    }
    rc = xring_aot_check_path(cfg->work_dir, true, cfg->check_fs_symlinks);
    if (rc != 0 || strcmp(cfg->work_dir, "/") == 0) {
        set_err(err_buf, err_cap, "invalid or symlinked work_dir");
        return (rc != 0) ? rc : -EINVAL;
    }
    rc = xring_aot_check_path(cfg->output_nbg_path, true, cfg->check_fs_symlinks);
    if (rc != 0) {
        set_err(err_buf, err_cap, "invalid or symlinked output_nbg_path");
        return rc;
    }
    if (!xring_aot_path_within(cfg->output_nbg_path, cfg->work_dir)) {
        set_err(err_buf, err_cap, "output_nbg_path escapes work_dir");
        return -EPERM;
    }
    if (cfg->input_spec_path) {
        rc = xring_aot_check_path(cfg->input_spec_path, true, cfg->check_fs_symlinks);
        if (rc != 0 || strcmp(cfg->input_spec_path, "/") == 0) {
            set_err(err_buf, err_cap, "invalid or symlinked input_spec_path");
            return (rc != 0) ? rc : -EINVAL;
        }
        if (paths_overlap(cfg->work_dir, cfg->input_spec_path) ||
            paths_overlap(cfg->output_nbg_path, cfg->input_spec_path)) {
            set_err(err_buf, err_cap, "RO input_spec_path overlaps writable work_dir/output");
            return -EPERM;
        }
    }
    if (paths_overlap(cfg->work_dir, cfg->worker_bin_path) ||
        paths_overlap(cfg->output_nbg_path, cfg->worker_bin_path)) {
        set_err(err_buf, err_cap, "RO worker_bin_path overlaps writable work_dir/output");
        return -EPERM;
    }
    if (cfg->gpu_config_path) {
        rc = xring_aot_check_path(cfg->gpu_config_path, true, cfg->check_fs_symlinks);
        if (rc != 0 || strcmp(cfg->gpu_config_path, "/") == 0) {
            set_err(err_buf, err_cap, "invalid or symlinked gpu_config_path");
            return (rc != 0) ? rc : -EINVAL;
        }
        if (paths_overlap(cfg->work_dir, cfg->gpu_config_path) ||
            paths_overlap(cfg->output_nbg_path, cfg->gpu_config_path)) {
            set_err(err_buf, err_cap, "RO gpu_config_path overlaps writable work_dir/output");
            return -EPERM;
        }
    }
    if (cfg->sidecar_sha256_path) {
        rc = xring_aot_check_path(cfg->sidecar_sha256_path, true, cfg->check_fs_symlinks);
        if (rc != 0 || !xring_aot_path_within(cfg->sidecar_sha256_path, cfg->work_dir)) {
            set_err(err_buf, err_cap, "sidecar_sha256_path invalid or escapes work_dir");
            return (rc != 0) ? rc : -EPERM;
        }
        if (strcmp(cfg->sidecar_sha256_path, cfg->output_nbg_path) == 0) {
            set_err(err_buf, err_cap, "sidecar_sha256_path must not overwrite output_nbg_path");
            return -EINVAL;
        }
    } else if (cfg->validate_vpmn) {
        char def_sc[SBX_MAX_PATH_LEN];
        int n = snprintf(def_sc, sizeof(def_sc), "%s.sha256", cfg->output_nbg_path);
        if (n <= 0 || (size_t)n >= sizeof(def_sc)) {
            set_err(err_buf, err_cap, "default sidecar path exceeds path limit");
            return -ENAMETOOLONG;
        }
        rc = xring_aot_check_path(def_sc, true, cfg->check_fs_symlinks);
        if (rc != 0) {
            set_err(err_buf, err_cap, "default sidecar path invalid or symlinked");
            return rc;
        }
        if (cfg->check_fs_symlinks) {
            rc = check_existing_kind(def_sc, false, false);
            if (rc != 0) {
                set_err(err_buf, err_cap, "existing default sidecar path is not a regular file");
                return rc;
            }
        }
    }

    for (i = 0u; i < cfg->ro_lib_dir_count; i++) {
        const char *rd = cfg->ro_lib_dirs[i];
        rc = xring_aot_check_path(rd, true, cfg->check_fs_symlinks);
        if (rc != 0 || strcmp(rd, "/") == 0) {
            set_err(err_buf, err_cap, "invalid or symlinked ro_lib_dir");
            return (rc != 0) ? rc : -EINVAL;
        }
        if (paths_overlap(cfg->work_dir, rd)) {
            set_err(err_buf, err_cap, "RO ro_lib_dir overlaps writable work_dir");
            return -EPERM;
        }
        if (cfg->check_fs_symlinks) {
            rc = check_existing_kind(rd, true, true);
            if (rc != 0) {
                set_err(err_buf, err_cap, "ro_lib_dir must be an existing directory");
                return rc;
            }
        }
    }

    if (cfg->check_fs_symlinks) {
        rc = check_existing_kind(cfg->worker_bin_path, false, true);
        if (rc != 0) {
            set_err(err_buf, err_cap, "worker_bin_path must be an existing regular file");
            return rc;
        }
        rc = check_existing_kind(cfg->work_dir, true, true);
        if (rc != 0) {
            set_err(err_buf, err_cap, "work_dir must be an existing directory");
            return rc;
        }
        if (cfg->input_spec_path) {
            rc = check_existing_kind(cfg->input_spec_path, false, true);
            if (rc != 0) {
                set_err(err_buf, err_cap, "input_spec_path must be an existing regular file");
                return rc;
            }
        }
        if (cfg->gpu_config_path) {
            rc = check_existing_kind(cfg->gpu_config_path, false, true);
            if (rc != 0) {
                set_err(err_buf, err_cap, "gpu_config_path must be an existing regular file");
                return rc;
            }
        }
        rc = check_existing_kind(cfg->output_nbg_path, false, false);
        if (rc != 0) {
            set_err(err_buf, err_cap, "existing output_nbg_path is not a regular file");
            return rc;
        }
        if (cfg->sidecar_sha256_path) {
            rc = check_existing_kind(cfg->sidecar_sha256_path, false, false);
            if (rc != 0) {
                set_err(err_buf, err_cap, "existing sidecar_sha256_path is not a regular file");
                return rc;
            }
        }
    }

    for (i = 0u; i < cfg->env_count; i++) {
        const char *kv = cfg->envp[i];
        const char *eq;
        size_t klen;
        if (!xring_aot_env_allowed(kv)) {
            set_err(err_buf, err_cap, "disallowed environment variable in sandbox envp");
            return -EPERM;
        }
        eq = strchr(kv, '=');
        klen = (size_t)(eq - kv);
        if (cfg->check_fs_symlinks &&
            ((klen == 6u && strncmp(kv, "TMPDIR", 6u) == 0) ||
             (klen == 12u && strncmp(kv, "VIV_GPU_FILE", 12u) == 0) ||
             (klen == 19u && strncmp(kv, "XRING_AOT_CACHE_DIR", 19u) == 0))) {
            int prc = xring_aot_check_path(eq + 1, true, true);
            if (prc != 0) {
                set_err(err_buf, err_cap, "path-valued env var contains symlink or invalid path");
                return prc;
            }
        }
        for (j = i + 1u; j < cfg->env_count; j++) {
            const char *kv2 = cfg->envp[j];
            const char *eq2 = kv2 ? strchr(kv2, '=') : NULL;
            if (eq2 && (size_t)(eq2 - kv2) == klen && strncmp(kv, kv2, klen) == 0) {
                set_err(err_buf, err_cap, "duplicate environment key");
                return -EINVAL;
            }
        }
    }
    return 0;
}

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0u;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int apply_rlimit(int res, rlim_t soft, rlim_t hard)
{
    struct rlimit rl;
    if (getrlimit(res, &rl) == 0) {
        if (rl.rlim_max != RLIM_INFINITY && hard > rl.rlim_max)
            hard = rl.rlim_max;
        if (soft > hard)
            soft = hard;
    }
    rl.rlim_cur = soft;
    rl.rlim_max = hard;
    if (setrlimit(res, &rl) != 0)
        return -errno;
    return 0;
}

static long query_landlock_abi(void)
{
#if defined(__linux__)
    long abi = syscall(X_SYS_landlock_create_ruleset, NULL, 0u,
                       X_LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0)
        return -errno;
    return abi;
#else
    return -ENOSYS;
#endif
}

static int landlock_add_path_rule(int ruleset_fd, const char *path,
                                  uint64_t access_mask, bool nofollow,
                                  bool optional_missing)
{
    struct x_landlock_path_beneath_attr attr;
    int flags = O_PATH | O_CLOEXEC | (nofollow ? O_NOFOLLOW : 0);
    int fd = openat(AT_FDCWD, path, flags);

    if (fd < 0) {
        if (optional_missing && (errno == ENOENT || errno == ENOTDIR))
            return 0;
        return -errno;
    }
    attr.allowed_access = access_mask;
    attr.parent_fd = fd;
    if (syscall(X_SYS_landlock_add_rule, ruleset_fd,
                X_LANDLOCK_RULE_PATH_BENEATH, &attr, 0u) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    close(fd);
    return 0;
}

/*
 * Confine child filesystem access via kernel Landlock LSM (works unprivileged,
 * enabled on both Linux 6.18 XRING O1 OS4 kernel and Linux host):
 *  - ZERO access to /dev, /proc, /sys, /home, /tmp, /etc/passwd, /etc/hostname.
 *  - Strictly read-only execute/read on worker binary, optional RO inputs, and
 *    minimal system/explicit RO library roots.
 *  - Read/write strictly confined to cfg->work_dir (no execute, no symlinks,
 *    no device nodes, no sockets, no cross-dir rename).
 * Returns 1 if enforced, 0 if unsupported (-ENOSYS/-EOPNOTSUPP) and not required,
 * or negative errno on failure.
 */
static int apply_landlock_sandbox(const struct xring_aot_launch_cfg *cfg)
{
#if defined(__linux__)
    static const char *const kDefaultRoLibDirs[] = {
        "/lib",
        "/lib64",
        "/usr/lib",
        "/usr/lib64",
        "/system/bin",
        "/system/lib64",
        "/vendor/lib64",
        "/vendor/etc/npu",
        "/linkerconfig"
    };
    long abi = query_landlock_abi();
    struct x_landlock_ruleset_attr rattr;
    uint64_t handled;
    uint64_t file_ro_exec;
    uint64_t file_ro;
    uint64_t dir_ro_exec;
    uint64_t dir_work_rw;
    int rfd;
    uint32_t i;
    int rc;

    if (abi < 0) {
        if ((abi == -ENOSYS || abi == -EOPNOTSUPP) && !cfg->require_landlock)
            return 0;
        return (int)abi;
    }

    handled = X_LL_FS_EXECUTE | X_LL_FS_WRITE_FILE | X_LL_FS_READ_FILE |
              X_LL_FS_READ_DIR | X_LL_FS_REMOVE_DIR | X_LL_FS_REMOVE_FILE |
              X_LL_FS_MAKE_CHAR | X_LL_FS_MAKE_DIR | X_LL_FS_MAKE_REG |
              X_LL_FS_MAKE_SOCK | X_LL_FS_MAKE_FIFO | X_LL_FS_MAKE_BLOCK |
              X_LL_FS_MAKE_SYM;
    if (abi >= 2)
        handled |= X_LL_FS_REFER;
    if (abi >= 3)
        handled |= X_LL_FS_TRUNCATE;

    rattr.handled_access_fs = handled;
    rfd = (int)syscall(X_SYS_landlock_create_ruleset, &rattr, sizeof(rattr), 0u);
    if (rfd < 0)
        return -errno;

    file_ro_exec = (X_LL_FS_EXECUTE | X_LL_FS_READ_FILE) & handled;
    file_ro      = X_LL_FS_READ_FILE & handled;
    dir_ro_exec  = (X_LL_FS_EXECUTE | X_LL_FS_READ_FILE | X_LL_FS_READ_DIR) & handled;
    dir_work_rw  = (X_LL_FS_READ_FILE | X_LL_FS_READ_DIR | X_LL_FS_WRITE_FILE |
                    X_LL_FS_REMOVE_FILE | X_LL_FS_MAKE_REG | X_LL_FS_TRUNCATE) & handled;

    /* 1. Exact worker binary (RO + EXEC, never parent directory!). */
    rc = landlock_add_path_rule(rfd, cfg->worker_bin_path, file_ro_exec,
                                cfg->check_fs_symlinks, false);
    if (rc != 0) {
        close(rfd);
        return rc;
    }

    /* 2. Writable work_dir (strictly confined RW + REG + TRUNCATE; NO EXEC / NO SYM / NO DEV). */
    rc = landlock_add_path_rule(rfd, cfg->work_dir, dir_work_rw,
                                cfg->check_fs_symlinks, false);
    if (rc != 0) {
        close(rfd);
        return rc;
    }

    /* 3. Optional RO input & gpu config files. */
    if (cfg->input_spec_path) {
        rc = landlock_add_path_rule(rfd, cfg->input_spec_path, file_ro,
                                    cfg->check_fs_symlinks, false);
        if (rc != 0) {
            close(rfd);
            return rc;
        }
    }
    if (cfg->gpu_config_path) {
        rc = landlock_add_path_rule(rfd, cfg->gpu_config_path, file_ro,
                                    cfg->check_fs_symlinks, false);
        if (rc != 0) {
            close(rfd);
            return rc;
        }
    }

    /* 4. Explicit RO library dirs or minimal standard dynamic-loader RO roots (NEVER /dev). */
    if (cfg->ro_lib_dir_count > 0u) {
        for (i = 0u; i < cfg->ro_lib_dir_count; i++) {
            rc = landlock_add_path_rule(rfd, cfg->ro_lib_dirs[i], dir_ro_exec,
                                        cfg->check_fs_symlinks, false);
            if (rc != 0) {
                close(rfd);
                return rc;
            }
        }
    } else {
        for (i = 0u; i < (uint32_t)(sizeof(kDefaultRoLibDirs) / sizeof(kDefaultRoLibDirs[0])); i++) {
            rc = landlock_add_path_rule(rfd, kDefaultRoLibDirs[i], dir_ro_exec, false, true);
            if (rc != 0) {
                close(rfd);
                return rc;
            }
        }
        /* Allow glibc ld.so.cache single file on Linux hosts (never /etc directory!). */
        (void)landlock_add_path_rule(rfd, "/etc/ld.so.cache", file_ro, false, true);
    }

    if (syscall(X_SYS_landlock_restrict_self, rfd, 0u) != 0) {
        int e = errno;
        close(rfd);
        return -e;
    }
    close(rfd);
    return 1;
#else
    return cfg->require_landlock ? -ENOSYS : 0;
#endif
}

static void reap_child_blocking(pid_t pid, int *status)
{
    while (waitpid(pid, status, 0) < 0) {
        if (errno != EINTR)
            break;
    }
}

XRING_AOT_API int xring_aot_launcher_run(const struct xring_aot_launch_cfg *cfg,
                                         struct xring_aot_launch_result *out_res)
{
    struct xring_aot_launch_result res;
    char *child_argv[XRING_AOT_MAX_EXTRA_ARGS + 10u];
    char *child_envp[XRING_AOT_MAX_ENV_ENTRIES + 6u];
    char tmpdir_env[1040];
    char gpu_env[1048];
    size_t argc_n = 0u;
    size_t envc_n = 0u;
    bool has_tmpdir = false;
    bool has_gpu_file = false;
    bool has_omp = false;
    uint32_t i;
    int rc;
    pid_t pid;
    uint64_t deadline_ms;
    int status = 0;

    if (!out_res)
        return -EINVAL;
    memset(&res, 0, sizeof(res));
    res.exit_code = -1;

    rc = xring_aot_launch_audit(cfg, res.error_detail, sizeof(res.error_detail));
    if (rc != 0) {
        *out_res = res;
        return rc;
    }
    {
        long ll_abi = query_landlock_abi();
        if (ll_abi >= 1) {
            res.landlock_enforced = true;
        } else if (cfg->require_landlock) {
            set_err(res.error_detail, sizeof(res.error_detail),
                    "kernel Landlock LSM required but unavailable");
            *out_res = res;
            return (ll_abi < 0) ? (int)ll_abi : -ENOSYS;
        }
    }

    child_argv[argc_n++] = (char *)cfg->worker_bin_path;
    for (i = 0u; i < cfg->extra_argc; i++)
        child_argv[argc_n++] = (char *)cfg->extra_argv[i];
    child_argv[argc_n] = NULL;

    for (i = 0u; i < cfg->env_count; i++) {
        child_envp[envc_n++] = (char *)cfg->envp[i];
        if (strncmp(cfg->envp[i], "TMPDIR=", 7u) == 0)
            has_tmpdir = true;
        else if (strncmp(cfg->envp[i], "VIV_GPU_FILE=", 13u) == 0)
            has_gpu_file = true;
        else if (strncmp(cfg->envp[i], "OMP_NUM_THREADS=", 16u) == 0)
            has_omp = true;
    }
    if (!has_tmpdir) {
        (void)snprintf(tmpdir_env, sizeof(tmpdir_env), "TMPDIR=%s", cfg->work_dir);
        child_envp[envc_n++] = tmpdir_env;
    }
    if (!has_gpu_file && cfg->gpu_config_path) {
        (void)snprintf(gpu_env, sizeof(gpu_env), "VIV_GPU_FILE=%s", cfg->gpu_config_path);
        child_envp[envc_n++] = gpu_env;
    }
    if (!has_omp)
        child_envp[envc_n++] = (char *)"OMP_NUM_THREADS=1";
    child_envp[envc_n] = NULL;

    pid = fork();
    if (pid < 0) {
        rc = -errno;
        set_err(res.error_detail, sizeof(res.error_detail), "fork() failed");
        *out_res = res;
        return rc;
    }

    if (pid == 0) {
        rlim_t mem_bytes = (rlim_t)cfg->mem_limit_mib * ((rlim_t)1024u * (rlim_t)1024u);
        uint32_t fsize_mib = cfg->max_output_mib ? cfg->max_output_mib : XRING_AOT_MAX_FSIZE_MIB;
        rlim_t fsize_bytes = (rlim_t)fsize_mib * (rlim_t)(1024u * 1024u);
        rlim_t nofile = cfg->rlimit_nofile ? cfg->rlimit_nofile : XRING_AOT_DEFAULT_NOFILE;
        rlim_t nproc  = cfg->rlimit_nproc  ? cfg->rlimit_nproc  : XRING_AOT_DEFAULT_NPROC;
        int fd_close;

        /* Isolate child into its own process group so timeout SIGKILL cleans all descendants. */
        (void)setpgid(0, 0);

        /* Close ALL inherited fds >= 3 via close_range(3, ~0u, 0), fallback to loop if ENOSYS. */
        if (syscall(X_SYS_close_range, 3u, ~0u, 0u) != 0) {
            struct rlimit rl_fd;
            int max_fd = 1024;
            if (getrlimit(RLIMIT_NOFILE, &rl_fd) == 0 &&
                rl_fd.rlim_cur != RLIM_INFINITY && rl_fd.rlim_cur > 3u) {
                max_fd = (rl_fd.rlim_cur > 4096u) ? 4096 : (int)rl_fd.rlim_cur;
            }
            for (fd_close = 3; fd_close < max_fd; fd_close++)
                (void)close(fd_close);
        }

        /* Replace stdin (fd 0) with immediate-EOF pipe without touching /dev/null. */
        {
            int eof_pipe[2] = { -1, -1 };
            if (pipe(eof_pipe) == 0) {
                (void)close(eof_pipe[1]);
                (void)dup2(eof_pipe[0], 0);
                if (eof_pipe[0] > 0)
                    (void)close(eof_pipe[0]);
            }
        }

        if (chdir(cfg->work_dir) != 0)
            _exit(126);

        /* Drop privileges completely if running as root (clear supplementary groups too!). */
        if (geteuid() == 0) {
            if (setgroups(0u, NULL) != 0 ||
                setgid((gid_t)cfg->gid) != 0 ||
                setuid((uid_t)cfg->uid) != 0)
                _exit(126);
        }
        if (getuid() == 0 || geteuid() == 0 || getgid() == 0 || getegid() == 0)
            _exit(126);

        /* Disable ptrace attach and core dumps on worker. */
        (void)prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L);

        /* Enforce strict resource limits Fail-Closed (OOM, CPU, FSIZE, NOFILE, NPROC, CORE=0). */
        if (apply_rlimit(RLIMIT_CORE, 0u, 0u) != 0 ||
            apply_rlimit(RLIMIT_AS, mem_bytes, mem_bytes) != 0 ||
            apply_rlimit(RLIMIT_CPU, (rlim_t)cfg->timeout_sec, (rlim_t)cfg->timeout_sec) != 0 ||
            apply_rlimit(RLIMIT_FSIZE, fsize_bytes, fsize_bytes) != 0 ||
            apply_rlimit(RLIMIT_NOFILE, nofile, nofile) != 0 ||
            apply_rlimit(RLIMIT_NPROC, nproc, nproc) != 0)
            _exit(125);

        if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0)
            _exit(125);

        /* Enforce kernel Landlock LSM filesystem/device isolation BEFORE seccomp. */
        if (apply_landlock_sandbox(cfg) < 0)
            _exit(123);

        if (cfg->enforce_seccomp) {
            if (xring_aot_seccomp_install(XRING_AOT_STAGE_PRE_EXEC) != 0)
                _exit(124);
        }

        execve(cfg->worker_bin_path, child_argv, child_envp);
        _exit(127);
    }

    /* Parent: wait with bounded wall-clock timeout. */
    (void)setpgid(pid, pid);
    deadline_ms = monotonic_ms() + (uint64_t)cfg->timeout_sec * 1000u;

    for (;;) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid)
            break;
        if (w < 0) {
            if (errno == EINTR)
                continue;
            rc = -errno;
            (void)kill(-pid, SIGKILL);
            reap_child_blocking(pid, &status);
            set_err(res.error_detail, sizeof(res.error_detail), "waitpid() failed");
            *out_res = res;
            return rc;
        }
        if (monotonic_ms() >= deadline_ms) {
            res.timed_out = true;
            (void)kill(-pid, SIGKILL);
            (void)kill(pid, SIGKILL);
            reap_child_blocking(pid, &status);
            set_err(res.error_detail, sizeof(res.error_detail), "worker exceeded wall timeout");
            *out_res = res;
            return -ETIMEDOUT;
        }
        {
            struct timespec slp;
            slp.tv_sec = 0;
            slp.tv_nsec = 10L * 1000000L; /* 10 ms poll */
            (void)nanosleep(&slp, NULL);
        }
    }

    if (WIFEXITED(status)) {
        res.exit_code = WEXITSTATUS(status);
        res.term_signal = 0;
    } else if (WIFSIGNALED(status)) {
        res.exit_code = -1;
        res.term_signal = WTERMSIG(status);
    }

    if (res.exit_code != 0) {
        /* Pre-Landlock or Landlock-setup child exits (123/125/126) did not enforce Landlock. */
        if (res.exit_code == 123 || res.exit_code == 125 || res.exit_code == 126)
            res.landlock_enforced = false;
        (void)snprintf(res.error_detail, sizeof(res.error_detail),
                       "worker failed (exit=%d sig=%d)", res.exit_code, res.term_signal);
        *out_res = res;
        return -ECHILD;
    }

    if (cfg->validate_vpmn) {
        struct xring_aot_nbg_summary sum;
        uint32_t vflags = cfg->allow_any_hw_target ? XRING_AOT_NBG_F_ALLOW_ANY_TARGET : 0u;
        rc = xring_aot_nbg_seal_sidecar(cfg->output_nbg_path,
                                        cfg->sidecar_sha256_path,
                                        vflags,
                                        &sum);
        if (rc != 0) {
            (void)snprintf(res.error_detail, sizeof(res.error_detail),
                           "output .nb VPMN/sidecar validation failed (rc=%d)", rc);
            *out_res = res;
            return rc;
        }
        res.vpmn_valid = true;
        res.sidecar_written = true;
        res.output_bytes = sum.file_size;
        memcpy(res.output_sha256, sum.sha256_hex, sizeof(res.output_sha256));
    }

    (void)snprintf(res.error_detail, sizeof(res.error_detail), "ok");
    *out_res = res;
    return 0;
}
