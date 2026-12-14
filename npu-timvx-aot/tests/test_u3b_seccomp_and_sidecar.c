/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * test_u3b_seccomp_and_sidecar.c - 3-mode (O2 / ASAN+UBSAN / TSAN) unit &
 * adversarial test suite for U-3b Dual-ABI AOT sandbox, cBPF VM verification
 * (AArch64 + x86_64), live Linux kernel seccomp-BPF enforcement, launcher
 * attacks, VPMN v0x00010020/v0x00010021 + external .sha256 sidecar integrity,
 * and fd_delta == 0 verification.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_aot_nbg_sidecar.h"
#include "xring_aot_sandbox_seccomp.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

extern int gcoOS_QueryCurrentProcessName(char *name, size_t size);

static uint32_t g_checks = 0u;
static uint32_t g_fails = 0u;

#define CHECK(cond, msg) do {                                           \
    g_checks++;                                                         \
    if (!(cond)) {                                                      \
        g_fails++;                                                      \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
    }                                                                   \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    struct dirent *de;
    int cnt = 0;

    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.')
            cnt++;
    }
    closedir(d);
    return cnt;
}

static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

/* Synthesize deterministic clean VPMN v0x00010020 or v0x00010021 container (+0x148 == 0). */
static uint8_t *make_vpmn_sample(uint32_t version, uint32_t hdr_bytes, uint32_t gap_bytes,
                                 size_t *out_len)
{
    uint32_t in_off    = hdr_bytes;
    uint32_t out_off   = in_off + 116u;
    uint32_t lay_off   = out_off + 116u;
    uint32_t op_off    = lay_off + 76u;
    uint32_t lcd_off   = op_off + 32u + gap_bytes;
    uint32_t lcd_sz    = 64u;
    size_t total       = (size_t)lcd_off + (size_t)lcd_sz;
    uint8_t *buf       = (uint8_t *)calloc(1u, total);

    if (!buf)
        return NULL;

    wr_le32(buf + 0x000u, XRING_AOT_VPMN_MAGIC_LE);
    wr_le32(buf + 0x004u, version);
    wr_le32(buf + 0x008u, XRING_AOT_VPMN_HW_TARGET_O1);
    memcpy(buf + 0x00Cu, "u3b_clean_vpmn", 14u);
    wr_le32(buf + 0x04Cu, 1u);       /* layer_count */
    wr_le32(buf + 0x050u, 1u);       /* operation_count */
    wr_le32(buf + 0x054u, 1u);       /* input_count */
    wr_le32(buf + 0x058u, 1u);       /* output_count */
    wr_le32(buf + 0x060u, 1u);       /* core_count */
    wr_le32(buf + 0x15Cu, 4096u);    /* pool_size */
    wr_le32(buf + 0x160u, 64u);      /* pool_align */
    wr_le32(buf + 0x168u, 0u);       /* axi_sram_size == 0 */
    wr_le32(buf + 0x174u, 65536u);   /* vip_sram_size */

    wr_le32(buf + 0x178u + 0u * 8u, in_off);
    wr_le32(buf + 0x178u + 0u * 8u + 4u, 116u);
    wr_le32(buf + 0x178u + 1u * 8u, out_off);
    wr_le32(buf + 0x178u + 1u * 8u + 4u, 116u);
    wr_le32(buf + 0x178u + 2u * 8u, lay_off);
    wr_le32(buf + 0x178u + 2u * 8u + 4u, 76u);
    wr_le32(buf + 0x178u + 3u * 8u, op_off);
    wr_le32(buf + 0x178u + 3u * 8u + 4u, 32u);
    wr_le32(buf + 0x178u + 5u * 8u, lcd_off);
    wr_le32(buf + 0x178u + 5u * 8u + 4u, lcd_sz);

    /* Input tensor descriptor (FP16 16x16x4x1) */
    wr_le32(buf + in_off + 0x00u, 4u);
    wr_le32(buf + in_off + 0x04u, 16u);
    wr_le32(buf + in_off + 0x08u, 16u);
    wr_le32(buf + in_off + 0x0Cu, 4u);
    wr_le32(buf + in_off + 0x10u, 1u);
    wr_le32(buf + in_off + 0x1Cu, 1u); /* FP16 */
    wr_le32(buf + in_off + 0x2Cu, 0x3F800000u);
    memcpy(buf + in_off + 0x34u, "in0", 3u);

    /* Output tensor descriptor */
    wr_le32(buf + out_off + 0x00u, 4u);
    wr_le32(buf + out_off + 0x04u, 16u);
    wr_le32(buf + out_off + 0x08u, 16u);
    wr_le32(buf + out_off + 0x0Cu, 4u);
    wr_le32(buf + out_off + 0x10u, 1u);
    wr_le32(buf + out_off + 0x1Cu, 1u);
    wr_le32(buf + out_off + 0x2Cu, 0x3F800000u);
    memcpy(buf + out_off + 0x34u, "out0", 4u);

    buf[lcd_off] = 0xA5u;
    *out_len = total;
    return buf;
}

static uint32_t eval_one(const struct xring_bpf_insn *insns, size_t n,
                         uint32_t arch, int32_t nr,
                         uint64_t a0, uint64_t a1, uint64_t a2)
{
    struct xring_seccomp_data sd;
    uint32_t ret = 0xDEADu;
    memset(&sd, 0, sizeof(sd));
    sd.arch = arch;
    sd.nr = nr;
    sd.args[0] = a0;
    sd.args[1] = a1;
    sd.args[2] = a2;
    CHECK(xring_aot_seccomp_eval_bpf(insns, n, &sd, &ret) == 0, "cBPF eval succeeded");
    return ret;
}

static void test_bpf_vm_aarch64_and_x86(void)
{
    struct xring_bpf_insn pre[XRING_AOT_MAX_BPF_INSNS];
    struct xring_bpf_insn post[XRING_AOT_MAX_BPF_INSNS];
    size_t pre_n = 0u, post_n = 0u;
    size_t i;

    /* 1. Verify AArch64 PRE_EXEC and POST_EXEC filters exhaustively */
    CHECK(xring_aot_seccomp_build_bpf(XRING_AOT_ARCH_AARCH64, XRING_AOT_STAGE_PRE_EXEC,
                                      pre, XRING_AOT_MAX_BPF_INSNS, &pre_n) == 0,
          "build arm64 pre BPF");
    CHECK(xring_aot_seccomp_build_bpf(XRING_AOT_ARCH_AARCH64, XRING_AOT_STAGE_POST_EXEC,
                                      post, XRING_AOT_MAX_BPF_INSNS, &post_n) == 0,
          "build arm64 post BPF");

    /* Wrong architecture (x86_64 or ARM32 compat) -> KILL_PROCESS */
    CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_X86_64, 63, 0, 0, 0) == XRING_SECCOMP_RET_KILL_PROCESS,
          "arm64 BPF kills x86_64 arch");
    CHECK(eval_one(post, post_n, 0x40000028u, 3, 0, 0, 0) == XRING_SECCOMP_RET_KILL_PROCESS,
          "arm64 BPF kills compat32 ARM arch");

    /* P0-6 ioctl rules on AArch64 (__NR_ioctl = 29) */
    CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_AARCH64, 29, 1, XRING_AOT_TCGETS_REQ, 0) ==
          (XRING_SECCOMP_RET_ERRNO | (uint32_t)ENOTTY),
          "arm64 ioctl(TCGETS) -> ENOTTY");
    CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_AARCH64, 29, 1,
                   (UINT64_C(1) << 32) | XRING_AOT_TCGETS_REQ, 0) ==
          (XRING_SECCOMP_RET_ERRNO | (uint32_t)EPERM),
          "arm64 ioctl upper-32bit TCGETS smuggle -> EPERM");
    CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_AARCH64, 29, 3, 0x5800u, 0) ==
          (XRING_SECCOMP_RET_ERRNO | (uint32_t)EPERM),
          "arm64 ioctl(HDEV_BOOT) -> EPERM");
    CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_AARCH64, 29, 3, 0xC03C5800u, 0) ==
          (XRING_SECCOMP_RET_ERRNO | (uint32_t)EPERM),
          "arm64 ioctl(HDEV_DMA_BUFF_MAP) -> EPERM");
    CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_AARCH64, 29, 3, 0xC0184800u, 0) ==
          (XRING_SECCOMP_RET_ERRNO | (uint32_t)EPERM),
          "arm64 ioctl(DMA_HEAP_ALLOC) -> EPERM");

    /* W^X on mmap (222) and mprotect (226) */
    CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_AARCH64, 222, 0, 4096, PROT_READ | PROT_WRITE) ==
          XRING_SECCOMP_RET_ALLOW, "arm64 mmap RW allowed");
    CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_AARCH64, 222, 0, 4096, PROT_READ | PROT_EXEC) ==
          XRING_SECCOMP_RET_ALLOW, "arm64 mmap RX allowed");
    CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_AARCH64, 222, 0, 4096, PROT_WRITE | PROT_EXEC) ==
          (XRING_SECCOMP_RET_ERRNO | (uint32_t)EPERM), "arm64 mmap WX blocked");
    CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_AARCH64, 226, 0, 4096,
                   PROT_READ | PROT_WRITE | PROT_EXEC) ==
          (XRING_SECCOMP_RET_ERRNO | (uint32_t)EPERM), "arm64 mprotect RWX blocked");
    CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_AARCH64, 222, 0, 4096,
                   (UINT64_C(1) << 32) | PROT_READ) ==
          (XRING_SECCOMP_RET_ERRNO | (uint32_t)EPERM), "arm64 mmap hi32 smuggle blocked");

    /* prctl (167) allowlist vs forbidden ops */
    CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_AARCH64, 167, 0x53564d41u, 0, 0) ==
          XRING_SECCOMP_RET_ALLOW, "arm64 prctl(PR_SET_VMA) allowed");
    CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_AARCH64, 167, 3u, 0, 0) ==
          XRING_SECCOMP_RET_ALLOW, "arm64 prctl(PR_GET_DUMPABLE) allowed");
    CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_AARCH64, 167, 55u, 0, 0) ==
          XRING_SECCOMP_RET_ALLOW, "arm64 prctl(PR_SET_TAGGED_ADDR_CTRL) allowed");
    CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_AARCH64, 167, 4u, 1u, 0) ==
          (XRING_SECCOMP_RET_ERRNO | (uint32_t)EINVAL), "arm64 prctl(PR_SET_DUMPABLE) denied");

    /* execve (221) PRE vs POST, execveat (281) always denied */
    CHECK(eval_one(pre, pre_n, XRING_AUDIT_ARCH_AARCH64, 221, 0, 0, 0) ==
          XRING_SECCOMP_RET_ALLOW, "arm64 PRE_EXEC allows execve handoff");
    CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_AARCH64, 221, 0, 0, 0) ==
          (XRING_SECCOMP_RET_ERRNO | (uint32_t)EPERM), "arm64 POST_EXEC blocks execve");
    CHECK(eval_one(pre, pre_n, XRING_AUDIT_ARCH_AARCH64, 281, 0, 0, 0) ==
          (XRING_SECCOMP_RET_ERRNO | (uint32_t)EPERM), "arm64 PRE_EXEC blocks execveat");
    CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_AARCH64, 281, 0, 0, 0) ==
          (XRING_SECCOMP_RET_ERRNO | (uint32_t)EPERM), "arm64 POST_EXEC blocks execveat");

    /* All empirically observed qemu-aarch64 Bionic + atomic-publish syscalls allowed */
    {
        static const int32_t kObservedArm64[] = {
            25, 35, 38, 44, 48, 56, 57, 63, 64, 66, 67, 78, 79, 80, 82, 94, 96, 98,
            113, 120, 123, 132, 134, 135, 169, 172, 174, 178, 215, 233, 276, 278
        };
        for (i = 0u; i < sizeof(kObservedArm64) / sizeof(kObservedArm64[0]); i++) {
            CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_AARCH64, kObservedArm64[i], 0, 0, 0) ==
                  XRING_SECCOMP_RET_ALLOW, "observed Bionic arm64 syscall allowed");
        }
    }

    /* Network syscalls -> EPERM; escape syscalls -> KILL_PROCESS */
    {
        static const int32_t kNetArm64[] = { 198, 199, 200, 201, 202, 203, 206, 207, 211, 212, 242 };
        static const int32_t kKillArm64[] = { 117, 40, 39, 97, 268, 220, 435, 280, 241, 105, 273, 104, 294, 279 };
        for (i = 0u; i < sizeof(kNetArm64) / sizeof(kNetArm64[0]); i++) {
            CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_AARCH64, kNetArm64[i], 0, 0, 0) ==
                  (XRING_SECCOMP_RET_ERRNO | (uint32_t)EPERM), "arm64 network syscall EPERM");
        }
        for (i = 0u; i < sizeof(kKillArm64) / sizeof(kKillArm64[0]); i++) {
            CHECK(eval_one(post, post_n, XRING_AUDIT_ARCH_AARCH64, kKillArm64[i], 0, 0, 0) ==
                  XRING_SECCOMP_RET_KILL_PROCESS, "arm64 escape syscall KILL_PROCESS");
        }
    }

    /* Verify P0-6 op allowlist predicate (1:1 aligned with cBPF allowlist) */
    CHECK(!xring_aot_sandbox_op_allowed("ioctl"), "generic ioctl forbidden");
    CHECK(xring_aot_sandbox_op_allowed("ioctl_tcgets"), "TCGETS symbolic exception allowed");
    CHECK(xring_aot_sandbox_op_allowed("prctl"), "Bionic prctl allowed");
    CHECK(xring_aot_sandbox_op_allowed("madvise"), "Bionic Scudo madvise allowed");
    CHECK(xring_aot_sandbox_op_allowed("fstatfs"), "Bionic linker64 fstatfs allowed");
    CHECK(xring_aot_sandbox_op_allowed("statx"), "statx allowed (matches cBPF)");
    CHECK(xring_aot_sandbox_op_allowed("rseq"), "rseq allowed (matches cBPF)");
    CHECK(xring_aot_sandbox_op_allowed("fsync"), "fsync allowed for atomic publish");
    CHECK(xring_aot_sandbox_op_allowed("unlinkat"), "unlinkat allowed for temp cleanup");
    CHECK(xring_aot_sandbox_op_allowed("renameat"), "renameat allowed for atomic publish");
    CHECK(xring_aot_sandbox_op_allowed("renameat2"), "renameat2 allowed for atomic publish");
    CHECK(xring_aot_sandbox_op_allowed("rt_sigaction"), "Bionic rt_sigaction allowed");
    CHECK(!xring_aot_sandbox_op_allowed("socket"), "socket forbidden");
    CHECK(!xring_aot_sandbox_op_allowed("execve"), "execve forbidden");
    CHECK(!xring_aot_sandbox_op_allowed("clone3"), "clone3 forbidden");
    CHECK(!xring_aot_sandbox_op_allowed("ptrace"), "ptrace forbidden");
}

static void test_live_kernel_seccomp(void)
{
    pid_t pid;
    int st = 0;

    /* Live kernel test 1: POST_EXEC filter allows normal IO + TCGETS->ENOTTY, blocks hostile calls */
    pid = fork();
    CHECK(pid >= 0, "fork live seccomp child 1");
    if (pid == 0) {
        struct termios tio;
        void *p;
        int rc;

        if (xring_aot_seccomp_install(XRING_AOT_STAGE_POST_EXEC) != 0)
            _exit(2);

        /* TCGETS MUST return -1 / ENOTTY and NOT kill the process! */
        errno = 0;
        rc = (int)syscall(SYS_ioctl, 1, (unsigned long)XRING_AOT_TCGETS_REQ, &tio);
        if (rc != -1 || errno != ENOTTY)
            _exit(10);

        /* Device ioctl (HDEV_BOOT = 0x5800) MUST return -1 / EPERM! */
        errno = 0;
        rc = (int)syscall(SYS_ioctl, 1, (unsigned long)0x5800u, (void *)0);
        if (rc != -1 || errno != EPERM)
            _exit(11);

        /* HDEV_DMA_BUFF_MAP (0xC03C5800) MUST return -1 / EPERM! */
        errno = 0;
        rc = (int)syscall(SYS_ioctl, 0, (unsigned long)0xC03C5800u, (void *)0);
        if (rc != -1 || errno != EPERM)
            _exit(12);

        /* Network sockets MUST return -1 / EPERM! */
        errno = 0;
        rc = socket(AF_INET, SOCK_STREAM, 0);
        if (rc != -1 || errno != EPERM)
            _exit(13);
        errno = 0;
        rc = socket(AF_UNIX, SOCK_DGRAM, 0);
        if (rc != -1 || errno != EPERM)
            _exit(14);

        /*
         * W^X mmap MUST return -1 / EPERM!
         * Use raw syscall(SYS_mmap, ...) instead of libc mmap() because OHOS musl
         * mmap64() rewrites kernel -EPERM to -ENOMEM; raw syscall preserves EPERM
         * identically across glibc and musl.
         */
        errno = 0;
        if (syscall(SYS_mmap, (void *)0, (size_t)4096u, PROT_READ | PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, (off_t)0) != -1L ||
            errno != EPERM)
            _exit(15);
        errno = 0;
        if (syscall(SYS_mmap, (void *)0, (size_t)4096u, PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, (off_t)0) != -1L ||
            errno != EPERM)
            _exit(21);

        /* Normal RW mmap MUST succeed, then mprotect(W|X) MUST fail with EPERM! */
        p = mmap(NULL, 4096u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED)
            _exit(16);
        errno = 0;
        rc = mprotect(p, 4096u, PROT_WRITE | PROT_EXEC);
        if (rc != -1 || errno != EPERM)
            _exit(17);
        (void)munmap(p, 4096u);

        /* POST_EXEC execve MUST fail with EPERM! */
        {
            char *av[2] = { (char *)"/bin/true", NULL };
            char *ev[1] = { NULL };
            errno = 0;
            rc = execve("/bin/true", av, ev);
            if (rc != -1 || errno != EPERM)
                _exit(18);
        }

        /* Forbidden prctl(PR_SET_DUMPABLE) -> EINVAL; allowed prctl(PR_GET_DUMPABLE) -> >= 0 */
        errno = 0;
        rc = prctl(PR_SET_DUMPABLE, 1L, 0L, 0L, 0L);
        if (rc != -1 || errno != EINVAL)
            _exit(19);
        if (prctl(PR_GET_DUMPABLE, 0L, 0L, 0L, 0L) < 0)
            _exit(20);

        _exit(0);
    }
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "live kernel seccomp child 1 enforced all P0-6 rules cleanly");

    /* Live kernel test 2: hostile ptrace triggers immediate SIGSYS kill */
    pid = fork();
    CHECK(pid >= 0, "fork live seccomp SIGSYS ptrace");
    if (pid == 0) {
        if (xring_aot_seccomp_install(XRING_AOT_STAGE_POST_EXEC) != 0)
            _exit(2);
        (void)syscall(SYS_ptrace, 0L, 0L, 0L, 0L);
        _exit(99);
    }
    CHECK(waitpid(pid, &st, 0) == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS,
          "live kernel seccomp kills ptrace with SIGSYS");

    /* Live kernel test 3: hostile memfd_create triggers immediate SIGSYS kill */
    pid = fork();
    CHECK(pid >= 0, "fork live seccomp SIGSYS memfd_create");
    if (pid == 0) {
        if (xring_aot_seccomp_install(XRING_AOT_STAGE_POST_EXEC) != 0)
            _exit(2);
        (void)syscall(SYS_memfd_create, "escape", 0u);
        _exit(99);
    }
    CHECK(waitpid(pid, &st, 0) == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS,
          "live kernel seccomp kills memfd_create with SIGSYS");
}

static void test_vpmn_sidecar_and_launcher_attacks(const char *tmp_dir)
{
    char work_dir[512];
    char ro_dir[512];
    char nb_v20[640], nb_v21[640], sc_v21[640];
    char sym_dir[640], sym_nb[700];
    char fake_worker[640];
    struct xring_aot_nbg_summary sum1, sum2;
    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    uint8_t orig_sha[32], post_sha[32];

    (void)snprintf(work_dir, sizeof(work_dir), "%s/work", tmp_dir);
    (void)snprintf(ro_dir, sizeof(ro_dir), "%s/ro", tmp_dir);
    (void)mkdir(tmp_dir, 0755);
    (void)mkdir(work_dir, 0755);
    (void)mkdir(ro_dir, 0755);

    /* 1. VPMN v0x00010020 (0x288) & v0x00010021 (0x3b8 + 20B zero LCD gap) */
    raw = make_vpmn_sample(XRING_AOT_VPMN_VER_1_0_32, 0x288u, 0u, &raw_len);
    CHECK(raw != NULL, "synth v0x00010020");
    CHECK(xring_aot_nbg_validate(raw, raw_len, 0u, &sum1) == 0, "validate v0x00010020 0x288");
    CHECK(sum1.xcrc_magic_raw == 0u && sum1.xcrc_value_raw == 0u, "v20 +0x148 == 0");

    /* P0-6: injecting "XCRC" at +0x148 MUST be rejected by default! */
    wr_le32(raw + 0x148u, 0x43524358u);
    CHECK(xring_aot_nbg_validate(raw, raw_len, 0u, &sum1) == -EBADMSG,
          "P0-6 rejects in-place XCRC mutation at +0x148");
    free(raw);

    /* VPMN v0x00010021 with 0x3b8 header and 20B zero alignment gap */
    raw = make_vpmn_sample(XRING_AOT_VPMN_VER_1_0_33, 0x3b8u, 20u, &raw_len);
    CHECK(raw != NULL, "synth v0x00010021");
    CHECK(xring_aot_nbg_validate(raw, raw_len, 0u, &sum1) == 0,
          "validate v0x00010021 0x3b8 + 20B zero gap");

    /* Empirical OS4 UINT8 affine quantization:
     * - qfmt==NONE forbids non-zero +0x28 or +0x30
     * - qfmt==AFFINE allows +0x30 tf_zero_point AND Vivante auxiliary +0x28 fixed_pos (-93/-127) */
    wr_le32(raw + 0x3b8u + 0x30u, 128u);
    CHECK(xring_aot_nbg_validate(raw, raw_len, 0u, &sum2) == -EBADMSG,
          "non-zero +0x30 rejected when qfmt==NONE");
    wr_le32(raw + 0x3b8u + 0x30u, 0u);
    wr_le32(raw + 0x3b8u + 0x28u, (uint32_t)-93);
    CHECK(xring_aot_nbg_validate(raw, raw_len, 0u, &sum2) == -EBADMSG,
          "non-zero +0x28 rejected when qfmt==NONE");
    wr_le32(raw + 0x3b8u + 0x24u, 2u); /* AFFINE */
    wr_le32(raw + 0x3b8u + 0x30u, 128u);
    CHECK(xring_aot_nbg_validate(raw, raw_len, 0u, &sum2) == 0,
          "OS4 AFFINE +0x28=-93 and +0x30=128 accepted when qfmt==AFFINE");
    wr_le32(raw + 0x3b8u + 0x24u, 0u);
    wr_le32(raw + 0x3b8u + 0x28u, 0u);
    wr_le32(raw + 0x3b8u + 0x30u, 0u);

    /* Adversarial header tail smuggling in [0x298..0x3b8) MUST be rejected! */
    raw[0x380u] = 0x5Au;
    CHECK(xring_aot_nbg_validate(raw, raw_len, 0u, &sum2) == -EBADMSG,
          "smuggled byte at +0x380 in extended header tail rejected");
    raw[0x380u] = 0x00u;
    raw[0x298u] = 0x01u;
    CHECK(xring_aot_nbg_validate(raw, raw_len, 0u, &sum2) == -EBADMSG,
          "smuggled byte at +0x298 right after 36 sections rejected");
    raw[0x298u] = 0x00u;

    /* Adversarial 64-bit integer overflow in IO tensor dims MUST be rejected! */
    {
        uint8_t *ovf = make_vpmn_sample(XRING_AOT_VPMN_VER_1_0_33, 0x3b8u, 0u, &raw_len);
        size_t ovf_len = raw_len;
        CHECK(ovf != NULL, "synth overflow probe");
        if (ovf) {
            uint32_t k;
            wr_le32(ovf + 0x3b8u + 0x00u, 6u);
            for (k = 0u; k < 6u; k++)
                wr_le32(ovf + 0x3b8u + 0x04u + k * 4u, 0xFFFFFFFFu);
            CHECK(xring_aot_nbg_validate(ovf, ovf_len, 0u, &sum2) == -EOVERFLOW,
                  "64-bit IO tensor dimension overflow rejected");
            /* Oversized tensor (>256 MiB) without 64-bit wraparound rejected with -ENOMEM */
            wr_le32(ovf + 0x3b8u + 0x00u, 2u);
            wr_le32(ovf + 0x3b8u + 0x04u, 65536u);
            wr_le32(ovf + 0x3b8u + 0x08u, 4096u); /* 268M FP16 elems = 512 MiB > 256 MiB */
            wr_le32(ovf + 0x3b8u + 0x0Cu, 1u);
            wr_le32(ovf + 0x3b8u + 0x10u, 1u);
            wr_le32(ovf + 0x3b8u + 0x14u, 1u);
            wr_le32(ovf + 0x3b8u + 0x18u, 1u);
            CHECK(xring_aot_nbg_validate(ovf, ovf_len, 0u, &sum2) == -ENOMEM,
                  "oversized >256 MiB IO tensor rejected");
            free(ovf);
        }
        /* Restore raw_len for original `raw` (which had 20B gap) */
        raw_len = 0x3b8u + 116u + 116u + 76u + 32u + 20u + 64u;
    }

    /* Non-zero byte inside alignment gap MUST fail! */
    raw[0x3b8u + 116u + 116u + 76u + 32u + 5u] = 0x01u;
    CHECK(xring_aot_nbg_validate(raw, raw_len, 0u, &sum2) == -EBADMSG,
          "non-zero gap byte rejected");
    raw[0x3b8u + 116u + 116u + 76u + 32u + 5u] = 0x00u;

    /* Seal external .sha256 sidecar WITHOUT touching a single byte of .nb! */
    (void)snprintf(nb_v21, sizeof(nb_v21), "%s/model_v21.nb", work_dir);
    (void)snprintf(sc_v21, sizeof(sc_v21), "%s/model_v21.nb.sha256", work_dir);
    CHECK(xring_aot_write_file_atomic(nb_v21, raw, raw_len) == 0, "write v21 .nb");
    xring_aot_sha256(raw, raw_len, orig_sha);
    /* Direct API clobber protection: seal-nb / verify-nb MUST reject sidecar == nb_path AND hardlink alias! */
    CHECK(xring_aot_nbg_seal_sidecar(nb_v21, nb_v21, 0u, &sum1) == -EINVAL,
          "seal_sidecar rejects sidecar==nb_path without clobbering .nb");
    CHECK(xring_aot_nbg_verify_sidecar(nb_v21, nb_v21, 0u, &sum2) == -EINVAL,
          "verify_sidecar rejects sidecar==nb_path");
    {
        char hl_path[640];
        (void)snprintf(hl_path, sizeof(hl_path), "%s/model_v21_hardlink.sha256", work_dir);
        (void)unlink(hl_path);
        if (link(nb_v21, hl_path) == 0) {
            CHECK(xring_aot_nbg_seal_sidecar(nb_v21, hl_path, 0u, &sum1) == -EINVAL,
                  "seal_sidecar rejects hardlink alias of .nb");
            CHECK(xring_aot_nbg_verify_sidecar(nb_v21, hl_path, 0u, &sum2) == -EINVAL,
                  "verify_sidecar rejects hardlink alias of .nb");
            (void)unlink(hl_path);
        }
    }
    CHECK(xring_aot_nbg_seal_sidecar(nb_v21, sc_v21, 0u, &sum1) == 0, "seal external sidecar");
    CHECK(xring_aot_nbg_verify_sidecar(nb_v21, sc_v21, 0u, &sum2) == 0, "verify external sidecar");

    /* Confirm raw .nb on disk is 100% byte-identical and +0x148..+0x14F stays zero */
    {
        uint8_t *disk = NULL;
        size_t disk_len = 0u;
        CHECK(xring_aot_read_file_safe(nb_v21, 1024u * 1024u, &disk, &disk_len) == 0, "re-read .nb");
        CHECK(disk_len == raw_len && memcmp(disk, raw, raw_len) == 0, ".nb bytes 100% untouched");
        xring_aot_sha256(disk, disk_len, post_sha);
        CHECK(memcmp(orig_sha, post_sha, 32u) == 0, "raw SHA-256 unchanged post sidecar");
        CHECK(disk[0x148] == 0 && disk[0x149] == 0 && disk[0x14A] == 0 && disk[0x14B] == 0 &&
              disk[0x14C] == 0 && disk[0x14D] == 0 && disk[0x14E] == 0 && disk[0x14F] == 0,
              "+0x148..+0x14F strictly zero");

        /* Single-byte tamper in .nb payload MUST fail sidecar verification */
        disk[disk_len - 1u] ^= 0x01u;
        CHECK(xring_aot_write_file_atomic(nb_v21, disk, disk_len) == 0, "write 1-byte tampered .nb");
        CHECK(xring_aot_nbg_verify_sidecar(nb_v21, sc_v21, 0u, &sum2) == -EBADMSG,
              "1-byte tamper rejected by external sidecar");
        /* Restore clean .nb and test cross-filename sidecar replay + garbage sidecar rejection */
        disk[disk_len - 1u] ^= 0x01u;
        CHECK(xring_aot_write_file_atomic(nb_v21, disk, disk_len) == 0, "restore clean .nb");
        {
            char bad_sc[640];
            char replay_line[256];
            (void)snprintf(bad_sc, sizeof(bad_sc), "%s/replay.sha256", work_dir);
            (void)snprintf(replay_line, sizeof(replay_line), "%s  other_model.nb\n", sum1.sha256_hex);
            CHECK(xring_aot_write_file_atomic(bad_sc, (const uint8_t *)replay_line, strlen(replay_line)) == 0,
                  "write cross-file sidecar");
            CHECK(xring_aot_nbg_verify_sidecar(nb_v21, bad_sc, 0u, &sum2) == -EBADMSG,
                  "RT-6 cross-filename sidecar replay rejected");
            (void)snprintf(replay_line, sizeof(replay_line), "%s  model_v21.nb\nextra_junk\n", sum1.sha256_hex);
            CHECK(xring_aot_write_file_atomic(bad_sc, (const uint8_t *)replay_line, strlen(replay_line)) == 0,
                  "write multiline sidecar");
            CHECK(xring_aot_nbg_verify_sidecar(nb_v21, bad_sc, 0u, &sum2) == -EBADMSG,
                  "RT-6 multiline garbage sidecar rejected");
            (void)unlink(bad_sc);
        }
        free(disk);
    }
    free(raw);

    /* 2. Adversarial launcher audit checks: symlink, traversal, /dev, LD_PRELOAD, uid=0, escape */
    (void)snprintf(fake_worker, sizeof(fake_worker), "%s/worker_stub", ro_dir);
    {
        /* Create dummy regular executable placeholder */
        int fd = open(fake_worker, O_WRONLY | O_CREAT | O_TRUNC, 0755);
        CHECK(fd >= 0, "create dummy worker file");
        if (fd >= 0) {
            CHECK(write(fd, "#!/bin/sh\nexit 0\n", 17u) == 17, "write dummy worker file");
            close(fd);
        }
    }
    (void)snprintf(sym_dir, sizeof(sym_dir), "%s/sym_work", tmp_dir);
    (void)snprintf(sym_nb, sizeof(sym_nb), "%s/out.nb", sym_dir);
    (void)unlink(sym_dir);
    CHECK(symlink(work_dir, sym_dir) == 0, "create symlink dir");

    {
        struct xring_aot_launch_cfg cfg;
        char err[160];
        const char *bad_env1[1] = { "LD_PRELOAD=/tmp/evil.so" };
        const char *bad_env2[1] = { "LD_LIBRARY_PATH=/tmp" };

        memset(&cfg, 0, sizeof(cfg));
        cfg.worker_bin_path = fake_worker;
        cfg.work_dir = work_dir;
        (void)snprintf(nb_v20, sizeof(nb_v20), "%s/good.nb", work_dir);
        cfg.output_nbg_path = nb_v20;
        cfg.uid = 65534u;
        cfg.gid = 65534u;
        cfg.timeout_sec = 5u;
        cfg.mem_limit_mib = 256u;
        cfg.check_fs_symlinks = true;
        cfg.enforce_seccomp = true;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == 0, "valid launch cfg passes audit");

        /* Symlink work_dir rejected */
        cfg.work_dir = sym_dir;
        cfg.output_nbg_path = sym_nb;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -ELOOP, "symlink work_dir rejected");
        cfg.work_dir = work_dir;

        /* Traversal / escape rejected */
        cfg.output_nbg_path = "/tmp/../etc/passwd";
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) != 0, "path traversal rejected");
        cfg.output_nbg_path = "/dev/null";
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EPERM, "/dev output rejected");
        cfg.output_nbg_path = fake_worker;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EPERM, "output escaping work_dir rejected");
        cfg.output_nbg_path = nb_v20;

        /* Forbidden env vars rejected */
        cfg.env_count = 1u;
        cfg.envp = bad_env1;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EPERM, "LD_PRELOAD rejected");
        cfg.envp = bad_env2;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EPERM, "LD_LIBRARY_PATH rejected");
        cfg.env_count = 0u;
        cfg.envp = NULL;

        /* uid=0, enforce_seccomp=false, invalid limits, NULL extra_argv, default sidecar symlink rejected */
        cfg.uid = 0u;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EPERM, "uid=0 rejected");
        cfg.uid = 65534u;
        cfg.enforce_seccomp = false;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EPERM, "enforce_seccomp=false rejected Fail-Closed");
        cfg.enforce_seccomp = true;
        CHECK(XRING_AOT_MAX_MEM_MIB == 65536u, "XRING_AOT_MAX_MEM_MIB == 65536");
        CHECK(XRING_AOT_DEFAULT_MEM_MIB == 16384u, "XRING_AOT_DEFAULT_MEM_MIB == 16384");
        cfg.mem_limit_mib = 0u;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EINVAL, "mem_limit=0 rejected");
        cfg.mem_limit_mib = 8u;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EINVAL, "mem_limit<16MiB rejected");
        cfg.mem_limit_mib = 15u;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EINVAL, "mem_limit=15MiB rejected");
        cfg.mem_limit_mib = 16u;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == 0, "mem_limit=16MiB lower bound accepted");
        cfg.mem_limit_mib = 4096u;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == 0, "mem_limit=4096MiB accepted");
        cfg.mem_limit_mib = XRING_AOT_DEFAULT_MEM_MIB;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == 0, "mem_limit=16384MiB Scudo default accepted");
        cfg.mem_limit_mib = XRING_AOT_MAX_MEM_MIB;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == 0, "mem_limit=65536MiB upper bound accepted");
        cfg.mem_limit_mib = XRING_AOT_MAX_MEM_MIB + 1u;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EINVAL &&
              strstr(err, "[16..65536]") != NULL,
              "mem_limit=65537MiB rejected with [16..65536] error");
        cfg.mem_limit_mib = 0xFFFFFFFFu;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EINVAL, "mem_limit=UINT32_MAX rejected");
        cfg.mem_limit_mib = 256u;
        cfg.max_output_mib = 512u;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EINVAL, "max_output>128MiB rejected");
        cfg.max_output_mib = 128u;
        cfg.rlimit_nofile = 4u;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EINVAL, "rlimit_nofile<16 rejected");
        cfg.rlimit_nofile = 0u;
        cfg.rlimit_nproc = 128u;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EINVAL, "rlimit_nproc>64 rejected");
        cfg.rlimit_nproc = 0u;
        {
            const char *bad_argv[1] = { NULL };
            cfg.extra_argc = 1u;
            cfg.extra_argv = bad_argv;
            CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EINVAL, "NULL extra_argv entry rejected");
            cfg.extra_argc = 0u;
            cfg.extra_argv = NULL;
        }
        {
            char def_sc[700];
            (void)snprintf(def_sc, sizeof(def_sc), "%s.sha256", nb_v20);
            (void)unlink(def_sc);
            CHECK(symlink("/etc/hostname", def_sc) == 0, "plant symlink at default sidecar path");
            cfg.validate_vpmn = true;
            cfg.sidecar_sha256_path = NULL;
            CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -ELOOP,
                  "symlinked default sidecar rejected pre-fork");
            (void)unlink(def_sc);
            cfg.validate_vpmn = false;
        }
        {
            const char *bad_ro[1] = { work_dir };
            cfg.ro_lib_dir_count = 1u;
            cfg.ro_lib_dirs = bad_ro;
            CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EPERM,
                  "ro_lib_dir overlapping work_dir rejected");
            cfg.ro_lib_dir_count = 0u;
            cfg.ro_lib_dirs = NULL;
        }

        /* RT-1: sidecar == output rejected */
        cfg.sidecar_sha256_path = nb_v20;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EINVAL, "RT-1 sidecar==output rejected");
        cfg.sidecar_sha256_path = NULL;

        /* RT-2: gpu_config_path directory or inside work_dir rejected */
        cfg.gpu_config_path = work_dir;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EPERM, "RT-2 gpu_config overlapping work_dir rejected");
        cfg.gpu_config_path = ro_dir;
        CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EINVAL, "RT-2 gpu_config directory rejected");
        cfg.gpu_config_path = NULL;

        /* RT-3: symlinked TMPDIR env var rejected when check_fs_symlinks=true */
        {
            char sym_env[700];
            const char *env_sym[1];
            (void)snprintf(sym_env, sizeof(sym_env), "TMPDIR=%s", sym_dir);
            env_sym[0] = sym_env;
            cfg.env_count = 1u;
            cfg.envp = env_sym;
            CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -ELOOP,
                  "RT-3 symlinked TMPDIR env var rejected");
            cfg.env_count = 0u;
            cfg.envp = NULL;
        }
        /* P1-24: worker --output / -o / XRING_AOT_OUTPUT_PATH divergence rejected; exact match accepted */
        {
            char other_nb[640];
            char good_env_out[700];
            char bad_env_out[700];
            const char *args_mismatch[2];
            const char *args_match[2];
            const char *args_short_mismatch[2];
            const char *args_eq_mismatch[1];
            const char *args_dup[4];
            const char *args_dangling[1] = { "--output" };
            const char *env_match[1];
            const char *env_mismatch[1];

            (void)snprintf(other_nb, sizeof(other_nb), "%s/other.nb", work_dir);
            (void)snprintf(good_env_out, sizeof(good_env_out), "XRING_AOT_OUTPUT_PATH=%s", nb_v20);
            (void)snprintf(bad_env_out, sizeof(bad_env_out), "XRING_AOT_OUTPUT_PATH=%s", other_nb);
            args_mismatch[0] = "--output"; args_mismatch[1] = other_nb;
            args_match[0] = "--output"; args_match[1] = nb_v20;
            args_short_mismatch[0] = "-o"; args_short_mismatch[1] = other_nb;
            args_eq_mismatch[0] = bad_env_out; /* replaced below with --output= */
            args_dup[0] = "--output"; args_dup[1] = nb_v20; args_dup[2] = "--output"; args_dup[3] = nb_v20;
            env_match[0] = good_env_out;
            env_mismatch[0] = bad_env_out;

            cfg.extra_argc = 2u; cfg.extra_argv = args_mismatch;
            CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EINVAL,
                  "P1-24 mismatched worker --output rejected");
            cfg.extra_argc = 2u; cfg.extra_argv = args_short_mismatch;
            CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EINVAL,
                  "P1-24 mismatched worker -o rejected");
            {
                char eq_arg[700];
                (void)snprintf(eq_arg, sizeof(eq_arg), "--output=%s", other_nb);
                args_eq_mismatch[0] = eq_arg;
                cfg.extra_argc = 1u; cfg.extra_argv = args_eq_mismatch;
                CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EINVAL,
                      "P1-24 mismatched worker --output=path rejected");
            }
            cfg.extra_argc = 1u; cfg.extra_argv = args_dangling;
            CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EINVAL,
                  "P1-24 dangling worker --output rejected");
            cfg.extra_argc = 4u; cfg.extra_argv = args_dup;
            CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EINVAL,
                  "P1-24 duplicate worker --output rejected");
            cfg.extra_argc = 2u; cfg.extra_argv = args_match;
            CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == 0,
                  "P1-24 unified worker --output accepted");
            cfg.extra_argc = 0u; cfg.extra_argv = NULL;

            cfg.env_count = 1u; cfg.envp = env_mismatch;
            CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -EINVAL,
                  "P1-24 mismatched XRING_AOT_OUTPUT_PATH env rejected");
            cfg.env_count = 1u; cfg.envp = env_match;
            CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == 0,
                  "P1-24 matching XRING_AOT_OUTPUT_PATH env accepted");
            cfg.env_count = 0u; cfg.envp = NULL;
        }
    }

    /* 3. Timeout SIGKILL + P1-26 Landlock 3-state split + P1-24 stale-artifact rejection */
    {
        const char *sleep_path = (access("/usr/bin/sleep", X_OK) == 0) ? "/usr/bin/sleep" : "/bin/sleep";
        const char *true_path = (access("/usr/bin/true", X_OK) == 0) ? "/usr/bin/true" : "/bin/true";
        if (access(sleep_path, X_OK) == 0) {
            struct xring_aot_launch_cfg cfg;
            struct xring_aot_launch_result res;
            const char *args[1] = { "30" };
            memset(&cfg, 0, sizeof(cfg));
            cfg.worker_bin_path = sleep_path;
            cfg.work_dir = work_dir;
            cfg.output_nbg_path = nb_v20;
            cfg.uid = (uint32_t)(getuid() ? getuid() : 65534u);
            cfg.gid = (uint32_t)(getgid() ? getgid() : 65534u);
            cfg.timeout_sec = 1u;
            cfg.mem_limit_mib = 256u;
            cfg.check_fs_symlinks = false; /* /bin may be symlink to /usr/bin on Arch */
            cfg.enforce_seccomp = true;
            cfg.validate_vpmn = false;
            cfg.extra_argc = 1u;
            cfg.extra_argv = args;
            CHECK(xring_aot_launcher_run(&cfg, &res) == -ETIMEDOUT && res.timed_out &&
                  !res.output_fresh &&
                  (!res.landlock_enforced || res.landlock_abi_available),
                  "launcher SIGKILLs hung worker at 1s timeout with truthful Landlock ack state");

            /* P1-26: Landlock setup failure (exit 123 on missing ro_lib_dir) MUST report landlock_enforced=false */
            {
                char miss_ro[640];
                const char *miss_arr[1];
                (void)snprintf(miss_ro, sizeof(miss_ro), "%s/does_not_exist_ro_dir", tmp_dir);
                miss_arr[0] = miss_ro;
                cfg.ro_lib_dir_count = 1u;
                cfg.ro_lib_dirs = miss_arr;
                CHECK(xring_aot_launcher_run(&cfg, &res) == -ECHILD &&
                      res.exit_code == 123 && !res.landlock_enforced,
                      "P1-26 Landlock failure (exit 123) reports landlock_enforced=false");
                cfg.ro_lib_dir_count = 0u;
                cfg.ro_lib_dirs = NULL;
            }

            /* P1-26: Pre-Landlock chdir failure (exit 126) MUST report landlock_enforced=false */
            {
                char miss_wd[640];
                char miss_out[680];
                (void)snprintf(miss_wd, sizeof(miss_wd), "%s/missing_wd_p1_26", tmp_dir);
                (void)snprintf(miss_out, sizeof(miss_out), "%s/out.nb", miss_wd);
                cfg.work_dir = miss_wd;
                cfg.output_nbg_path = miss_out;
                CHECK(xring_aot_launcher_run(&cfg, &res) == -ECHILD &&
                      res.exit_code == 126 && !res.landlock_enforced,
                      "P1-26 pre-Landlock chdir failure (exit 126) reports landlock_enforced=false");
                cfg.work_dir = work_dir;
                cfg.output_nbg_path = nb_v20;
            }
        }

        /* P1-24: Pre-existing stale valid .nb MUST NOT pass when worker exits 0 without creating fresh output,
         * and original pre-existing .nb MUST be preserved intact on disk! */
        if (access(true_path, X_OK) == 0) {
            size_t stale_len = 0u;
            uint8_t *stale_buf = make_vpmn_sample(XRING_AOT_VPMN_VER_1_0_33, 0x3b8u, 0u, &stale_len);
            char stale_nb[640];
            char stale_sc[660];
            struct xring_aot_launch_cfg cfg;
            struct xring_aot_launch_result res;
            uint8_t *after_buf = NULL;
            size_t after_len = 0u;

            CHECK(stale_buf != NULL, "build stale VPMN sample");
            (void)snprintf(stale_nb, sizeof(stale_nb), "%s/stale_preexisting.nb", work_dir);
            (void)snprintf(stale_sc, sizeof(stale_sc), "%s.sha256", stale_nb);
            (void)unlink(stale_nb);
            (void)unlink(stale_sc);
            CHECK(xring_aot_write_file_atomic(stale_nb, stale_buf, stale_len) == 0,
                  "plant pre-existing valid VPMN artifact");

            memset(&cfg, 0, sizeof(cfg));
            cfg.worker_bin_path = true_path;
            cfg.work_dir = work_dir;
            cfg.output_nbg_path = stale_nb;
            cfg.uid = (uint32_t)(getuid() ? getuid() : 65534u);
            cfg.gid = (uint32_t)(getgid() ? getgid() : 65534u);
            cfg.timeout_sec = 5u;
            cfg.mem_limit_mib = 256u;
            cfg.check_fs_symlinks = false;
            cfg.enforce_seccomp = true;
            cfg.validate_vpmn = true;
            CHECK(xring_aot_launcher_run(&cfg, &res) == -ENOENT &&
                  res.exit_code == 0 && !res.output_fresh && !res.vpmn_valid && !res.sidecar_written,
                  "P1-24 worker exiting 0 without fresh output rejected despite stale .nb");
            CHECK(access(stale_sc, F_OK) != 0, "P1-24 rejected stale run writes no sidecar");
            CHECK(xring_aot_read_file_safe(stale_nb, 1024u * 1024u, &after_buf, &after_len) == 0 &&
                  after_len == stale_len && memcmp(after_buf, stale_buf, stale_len) == 0,
                  "P1-24/25 pre-existing valid .nb preserved intact after failed run");
            free(after_buf);
            free(stale_buf);
            (void)unlink(stale_nb);
        }
    }
    (void)unlink(sym_dir);
    (void)unlink(fake_worker);
    (void)unlink(nb_v21);
    (void)unlink(sc_v21);
    (void)rmdir(work_dir);
    (void)rmdir(ro_dir);
    (void)rmdir(tmp_dir);
}

static void test_aotc_gal_procname_stub(void)
{
    unsigned char buf[520];

    CHECK(gcoOS_QueryCurrentProcessName(NULL, 16u) == -1,
          "gcoOS_QueryCurrentProcessName rejects NULL name");
    CHECK(gcoOS_QueryCurrentProcessName(NULL, 0u) == -1,
          "gcoOS_QueryCurrentProcessName rejects NULL name with zero size");

    memset(buf, 0xAA, sizeof(buf));
    CHECK(gcoOS_QueryCurrentProcessName((char *)buf, 0u) == -1 && buf[0] == 0xAAu,
          "gcoOS_QueryCurrentProcessName rejects size==0 without touching buffer");

    memset(buf, 0xAA, sizeof(buf));
    CHECK(gcoOS_QueryCurrentProcessName((char *)buf, 1u) == 0 &&
          buf[0] == '\0' && buf[1] == 0xAAu,
          "gcoOS_QueryCurrentProcessName size==1 writes NUL only without overrun");

    memset(buf, 0xAA, sizeof(buf));
    CHECK(gcoOS_QueryCurrentProcessName((char *)buf, 5u) == 0 &&
          strcmp((const char *)buf, "xrin") == 0 && buf[5] == 0xAAu,
          "gcoOS_QueryCurrentProcessName size==5 truncates safely with NUL");

    memset(buf, 0xAA, sizeof(buf));
    CHECK(gcoOS_QueryCurrentProcessName((char *)buf, 16u) == 0 &&
          strcmp((const char *)buf, "xring-timvx-aot") == 0 && buf[16] == 0xAAu,
          "gcoOS_QueryCurrentProcessName size==16 truncates by 1 char safely");

    memset(buf, 0xAA, sizeof(buf));
    CHECK(gcoOS_QueryCurrentProcessName((char *)buf, 17u) == 0 &&
          strcmp((const char *)buf, "xring-timvx-aotc") == 0 && buf[17] == 0xAAu,
          "gcoOS_QueryCurrentProcessName exact size==17 writes full name cleanly");

    memset(buf, 0xAA, sizeof(buf));
    errno = EAGAIN;
    CHECK(gcoOS_QueryCurrentProcessName((char *)buf, 512u) == 0 &&
          strcmp((const char *)buf, "xring-timvx-aotc") == 0 && buf[512] == 0xAAu &&
          errno == EAGAIN,
          "gcoOS_QueryCurrentProcessName size==512 matches libGAL caller buffer without clobbering errno");

    memset(buf, 0xAA, sizeof(buf));
    CHECK(gcoOS_QueryCurrentProcessName((char *)buf, SIZE_MAX) == 0 &&
          strcmp((const char *)buf, "xring-timvx-aotc") == 0 && buf[17] == 0xAAu,
          "gcoOS_QueryCurrentProcessName size==SIZE_MAX avoids overflow and writes safely");
}

struct tsan_worker_ctx {
    int id;
    uint32_t stub_fails;
};

static void *tsan_worker_fn(void *arg)
{
    struct tsan_worker_ctx *ctx = (struct tsan_worker_ctx *)arg;
    int id = ctx->id;
    struct xring_bpf_insn insns[XRING_AOT_MAX_BPF_INSNS];
    size_t n = 0u;
    size_t raw_len = 0u;
    uint8_t *raw = make_vpmn_sample(XRING_AOT_VPMN_VER_1_0_33, 0x3b8u, 20u, &raw_len);
    struct xring_aot_nbg_summary sum;
    char proc_buf[32];
    int iter;

    for (iter = 0; iter < 50; iter++) {
        (void)xring_aot_seccomp_build_bpf(
            (iter & 1) ? XRING_AOT_ARCH_AARCH64 : XRING_AOT_ARCH_X86_64,
            XRING_AOT_STAGE_POST_EXEC, insns, XRING_AOT_MAX_BPF_INSNS, &n);
        if (raw)
            (void)xring_aot_nbg_validate(raw, raw_len, 0u, &sum);
        (void)xring_aot_sandbox_op_allowed((id & 1) ? "madvise" : "ioctl");
        memset(proc_buf, 0x55, sizeof(proc_buf));
        if (gcoOS_QueryCurrentProcessName(proc_buf, sizeof(proc_buf)) != 0 ||
            strcmp(proc_buf, "xring-timvx-aotc") != 0) {
            ctx->stub_fails++;
        }
    }
    free(raw);
    return NULL;
}

static void test_tsan_concurrency(void)
{
    pthread_t th[4];
    struct tsan_worker_ctx ctxs[4];
    int i;

    for (i = 0; i < 4; i++) {
        ctxs[i].id = i;
        ctxs[i].stub_fails = 0u;
        CHECK(pthread_create(&th[i], NULL, tsan_worker_fn, &ctxs[i]) == 0, "create tsan thread");
    }
    for (i = 0; i < 4; i++) {
        CHECK(pthread_join(th[i], NULL) == 0, "join tsan thread");
        CHECK(ctxs[i].stub_fails == 0u, "tsan thread gcoOS_QueryCurrentProcessName consistent");
    }
}

static unsigned g_zero_write_calls = 0u;
static ssize_t mock_write_returns_zero(int fd, const void *buf, size_t n)
{
    (void)fd; (void)buf; (void)n;
    g_zero_write_calls++;
    return 0;
}

static unsigned g_short_write_step = 0u;
static ssize_t mock_write_eintr_and_short(int fd, const void *buf, size_t n)
{
    g_short_write_step++;
    if (g_short_write_step == 1u) {
        errno = EINTR;
        return -1;
    }
    return write(fd, buf, (n > 3u) ? 3u : n);
}

static void test_p1_25_atomic_write_and_zero_progress(const char *tmp_dir)
{
    static const uint8_t kPayload[16] = "P1_25_ATOMIC_OK";
    static const uint8_t kOldData[16] = "OLD_KEEP_INTACT";
    char dirp[512], target[600], sym_target[600], dir_target[600];
    int pfd[2] = { -1, -1 };
    uint8_t got[16];
    uint8_t *disk = NULL;
    size_t disk_len = 0u;

    /* 1. write() == 0 MUST fail immediately with -EIO (no infinite loop) */
    g_zero_write_calls = 0u;
    CHECK(xring_aot_write_all_with_fn(1, kPayload, sizeof(kPayload), mock_write_returns_zero) == -EIO &&
          g_zero_write_calls == 1u,
          "P1-25 write()==0 returns -EIO on first zero-progress write");

    /* 2. EINTR + short-write loop completes byte-for-byte */
    CHECK(pipe(pfd) == 0, "P1-25 create pipe for short-write test");
    if (pfd[0] >= 0 && pfd[1] >= 0) {
        g_short_write_step = 0u;
        CHECK(xring_aot_write_all_with_fn(pfd[1], kPayload, sizeof(kPayload),
                                          mock_write_eintr_and_short) == 0,
              "P1-25 short-write + EINTR completes cleanly");
        memset(got, 0, sizeof(got));
        CHECK(read(pfd[0], got, sizeof(got)) == (ssize_t)sizeof(got) &&
              memcmp(got, kPayload, sizeof(got)) == 0,
              "P1-25 short-write payload intact");
        close(pfd[0]);
        close(pfd[1]);
    }

    /* 3. Atomic publish preserves existing target on failure (symlink/dir/unwritable) */
    (void)snprintf(dirp, sizeof(dirp), "%s/p1_25_atomic", tmp_dir);
    (void)mkdir(tmp_dir, 0755);
    (void)mkdir(dirp, 0755);
    (void)snprintf(target, sizeof(target), "%s/model.nb", dirp);
    (void)snprintf(sym_target, sizeof(sym_target), "%s/sym.nb", dirp);
    (void)snprintf(dir_target, sizeof(dir_target), "%s/subdir.nb", dirp);
    (void)unlink(target);
    (void)unlink(sym_target);
    (void)rmdir(dir_target);

    CHECK(xring_aot_write_file_atomic(target, kOldData, sizeof(kOldData)) == 0,
          "P1-25 initial atomic write succeeds");
    CHECK(symlink(target, sym_target) == 0, "P1-25 create target symlink");
    CHECK(xring_aot_write_file_atomic(sym_target, kPayload, sizeof(kPayload)) == -ELOOP,
          "P1-25 atomic write rejects symlink target");
    CHECK(mkdir(dir_target, 0755) == 0, "P1-25 create directory at target path");
    CHECK(xring_aot_write_file_atomic(dir_target, kPayload, sizeof(kPayload)) == -EINVAL,
          "P1-25 atomic write rejects directory target");

    /* Unwritable directory preserves pre-existing target file (non-root) */
    if (geteuid() != 0) {
        CHECK(chmod(dirp, 0555) == 0, "P1-25 set dir read-only");
        CHECK(xring_aot_write_file_atomic(target, kPayload, sizeof(kPayload)) == -EACCES,
              "P1-25 atomic write in RO dir fails with -EACCES");
        CHECK(chmod(dirp, 0755) == 0, "P1-25 restore dir writable");
        CHECK(xring_aot_read_file_safe(target, 1024u, &disk, &disk_len) == 0 &&
              disk_len == sizeof(kOldData) && memcmp(disk, kOldData, sizeof(kOldData)) == 0,
              "P1-25 existing target preserved untouched after failed publish");
        free(disk);
        disk = NULL;
    }

    /* Atomic overwrite succeeds and leaves zero temp artifacts */
    CHECK(xring_aot_write_file_atomic(target, kPayload, sizeof(kPayload)) == 0,
          "P1-25 atomic overwrite succeeds");
    CHECK(xring_aot_read_file_safe(target, 1024u, &disk, &disk_len) == 0 &&
          disk_len == sizeof(kPayload) && memcmp(disk, kPayload, sizeof(kPayload)) == 0,
          "P1-25 overwritten content verified");
    free(disk);

    (void)unlink(sym_target);
    (void)rmdir(dir_target);
    (void)unlink(target);
    (void)rmdir(dirp);
}

struct b4_reader_ctx {
    const char    *target_path;
    const uint8_t *expected_buf;
    size_t         expected_len;
    int            stop;
    uint64_t       reads_ok;
    uint64_t       enoent_hits;
    uint64_t       corrupt_hits;
};

static void *b4_continuous_reader_fn(void *arg)
{
    struct b4_reader_ctx *ctx = (struct b4_reader_ctx *)arg;
    while (!__atomic_load_n(&ctx->stop, __ATOMIC_ACQUIRE)) {
        uint8_t *buf = NULL;
        size_t len = 0u;
        int rc = xring_aot_read_file_safe(ctx->target_path, 1024u * 1024u, &buf, &len);
        if (rc == -ENOENT) {
            ctx->enoent_hits++;
        } else if (rc != 0 || len != ctx->expected_len ||
                   memcmp(buf, ctx->expected_buf, ctx->expected_len) != 0) {
            ctx->corrupt_hits++;
        } else {
            ctx->reads_ok++;
        }
        free(buf);
    }
    return NULL;
}

struct b4_ro_trigger_ctx {
    const char *dir_path;
    const char *target_path;
    int         stop;
    int         saw_stage;
    int         target_intact_when_staged;
    int         chmod_done;
};

static bool dir_has_stage_file(const char *dir_path)
{
    DIR *dp = opendir(dir_path);
    struct dirent *de;
    bool found = false;

    if (!dp)
        return false;
    while ((de = readdir(dp)) != NULL) {
        if (strncmp(de->d_name, ".xring_aot_stage.", 17u) == 0) {
            found = true;
            break;
        }
    }
    closedir(dp);
    return found;
}

static void clean_leftover_stage_files(const char *dir_path)
{
    DIR *dp = opendir(dir_path);
    struct dirent *de;

    if (!dp)
        return;
    while ((de = readdir(dp)) != NULL) {
        if (strncmp(de->d_name, ".xring_aot_stage.", 17u) == 0) {
            char p[768];
            if (snprintf(p, sizeof(p), "%s/%s", dir_path, de->d_name) < (int)sizeof(p))
                (void)unlink(p);
        }
    }
    closedir(dp);
}

static void *b4_ro_trigger_fn(void *arg)
{
    struct b4_ro_trigger_ctx *ctx = (struct b4_ro_trigger_ctx *)arg;
    struct timespec slp = { 0, 5L * 1000000L };

    while (!__atomic_load_n(&ctx->stop, __ATOMIC_ACQUIRE)) {
        if (dir_has_stage_file(ctx->dir_path)) {
            struct stat st;
            ctx->saw_stage = 1;
            if (stat(ctx->target_path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0)
                ctx->target_intact_when_staged = 1;
            if (chmod(ctx->dir_path, 0555) == 0)
                ctx->chmod_done = 1;
            return NULL;
        }
        (void)nanosleep(&slp, NULL);
    }
    return NULL;
}

struct b4_conc_worker_ctx {
    const char *worker_path;
    const char *work_dir;
    const char *target_path;
    int         rc;
    int         cleanup_rc;
    bool        output_fresh;
};

static void *b4_concurrent_launcher_fn(void *arg)
{
    struct b4_conc_worker_ctx *ctx = (struct b4_conc_worker_ctx *)arg;
    struct xring_aot_launch_cfg cfg;
    struct xring_aot_launch_result res;
    const char *args[1] = { "0.05" };

    memset(&cfg, 0, sizeof(cfg));
    cfg.worker_bin_path = ctx->worker_path;
    cfg.work_dir = ctx->work_dir;
    cfg.output_nbg_path = ctx->target_path;
    cfg.uid = (uint32_t)(getuid() ? getuid() : 65534u);
    cfg.gid = (uint32_t)(getgid() ? getgid() : 65534u);
    cfg.timeout_sec = 5u;
    cfg.mem_limit_mib = 256u;
    cfg.check_fs_symlinks = false;
    cfg.enforce_seccomp = true;
    cfg.validate_vpmn = false;
    cfg.extra_argc = 1u;
    cfg.extra_argv = args;

    ctx->rc = xring_aot_launcher_run(&cfg, &res);
    ctx->cleanup_rc = res.cleanup_rc;
    ctx->output_fresh = res.output_fresh;
    return NULL;
}

static void test_b4_stage_isolation_and_cleanup(const char *tmp_dir)
{
    const char *sleep_path = (access("/usr/bin/sleep", X_OK) == 0) ? "/usr/bin/sleep" : "/bin/sleep";
    char b4_dir[512];
    char target_nb[640];
    size_t old_len = 0u;
    uint8_t *old_buf = NULL;
    uint8_t *after_buf = NULL;
    size_t after_len = 0u;

    if (access(sleep_path, X_OK) != 0)
        return;

    (void)mkdir(tmp_dir, 0755);
    (void)snprintf(b4_dir, sizeof(b4_dir), "%s/b4_stage_ut", tmp_dir);
    (void)mkdir(b4_dir, 0755);
    (void)snprintf(target_nb, sizeof(target_nb), "%s/official_target.nb", b4_dir);
    (void)unlink(target_nb);
    clean_leftover_stage_files(b4_dir);

    old_buf = make_vpmn_sample(XRING_AOT_VPMN_VER_1_0_33, 0x3b8u, 0u, &old_len);
    CHECK(old_buf != NULL, "B4 build pre-existing VPMN target");
    CHECK(xring_aot_write_file_atomic(target_nb, old_buf, old_len) == 0,
          "B4 plant pre-existing official target");

    /* 1. Concurrent launches targeting same official output: zero disappearance window & zero leftover stages */
    {
        struct b4_reader_ctx rctx;
        struct b4_conc_worker_ctx wctx[3];
        pthread_t rtid;
        pthread_t wtid[3];
        int i;

        memset(&rctx, 0, sizeof(rctx));
        rctx.target_path = target_nb;
        rctx.expected_buf = old_buf;
        rctx.expected_len = old_len;
        CHECK(pthread_create(&rtid, NULL, b4_continuous_reader_fn, &rctx) == 0,
              "B4 start continuous reader thread");
        for (i = 0; i < 3; i++) {
            memset(&wctx[i], 0, sizeof(wctx[i]));
            wctx[i].worker_path = sleep_path;
            wctx[i].work_dir = b4_dir;
            wctx[i].target_path = target_nb;
            CHECK(pthread_create(&wtid[i], NULL, b4_concurrent_launcher_fn, &wctx[i]) == 0,
                  "B4 start concurrent launcher thread");
        }
        for (i = 0; i < 3; i++) {
            CHECK(pthread_join(wtid[i], NULL) == 0, "B4 join concurrent launcher thread");
            CHECK(wctx[i].rc == -ENOENT && wctx[i].cleanup_rc == 0 && !wctx[i].output_fresh,
                  "B4 concurrent noop run rejected with -ENOENT and clean stage unlink");
        }
        __atomic_store_n(&rctx.stop, 1, __ATOMIC_RELEASE);
        CHECK(pthread_join(rtid, NULL) == 0, "B4 join continuous reader thread");
        CHECK(rctx.reads_ok > 0u && rctx.enoent_hits == 0u && rctx.corrupt_hits == 0u,
              "B4 official target NEVER disappeared or corrupted during concurrent runs");
        CHECK(!dir_has_stage_file(b4_dir), "B4 zero leftover staged files after concurrent runs");
    }

    /* 2. Non-root cleanup error propagation: RO parent dir during worker run -> cleanup_rc == -EACCES */
    if (geteuid() != 0) {
        struct b4_ro_trigger_ctx tctx;
        struct xring_aot_launch_cfg cfg;
        struct xring_aot_launch_result res;
        const char *args[1] = { "0.25" };
        pthread_t ttid;
        int rc;

        memset(&tctx, 0, sizeof(tctx));
        tctx.dir_path = b4_dir;
        tctx.target_path = target_nb;
        CHECK(pthread_create(&ttid, NULL, b4_ro_trigger_fn, &tctx) == 0,
              "B4 start RO dir trigger thread");

        memset(&cfg, 0, sizeof(cfg));
        cfg.worker_bin_path = sleep_path;
        cfg.work_dir = b4_dir;
        cfg.output_nbg_path = target_nb;
        cfg.uid = (uint32_t)(getuid() ? getuid() : 65534u);
        cfg.gid = (uint32_t)(getgid() ? getgid() : 65534u);
        cfg.timeout_sec = 5u;
        cfg.mem_limit_mib = 256u;
        cfg.check_fs_symlinks = false;
        cfg.enforce_seccomp = true;
        cfg.validate_vpmn = false;
        cfg.extra_argc = 1u;
        cfg.extra_argv = args;

        rc = xring_aot_launcher_run(&cfg, &res);
        __atomic_store_n(&tctx.stop, 1, __ATOMIC_RELEASE);
        CHECK(pthread_join(ttid, NULL) == 0, "B4 join RO dir trigger thread");
        CHECK(chmod(b4_dir, 0755) == 0, "B4 restore work dir writable");

        CHECK(tctx.saw_stage == 1 && tctx.target_intact_when_staged == 1 && tctx.chmod_done == 1,
              "B4 official target remained intact on disk while staged temp existed");
        CHECK(rc == -ENOENT && res.cleanup_rc == -EACCES &&
              strstr(res.error_detail, "cleanup_rc=-13") != NULL,
              "B4 cleanup unlinkat failure (-EACCES) propagated in result and error_detail");
        CHECK(xring_aot_read_file_safe(target_nb, 1024u * 1024u, &after_buf, &after_len) == 0 &&
              after_len == old_len && memcmp(after_buf, old_buf, old_len) == 0,
              "B4 official target preserved byte-for-byte after cleanup failure");
        free(after_buf);
        clean_leftover_stage_files(b4_dir);
    }

    free(old_buf);
    (void)unlink(target_nb);
    (void)rmdir(b4_dir);
}

static bool has_suffix(const char *s, const char *suf)
{
    size_t sl, fl;

    if (!s || !suf)
        return false;
    sl = strlen(s);
    fl = strlen(suf);
    return sl >= fl && memcmp(s + sl - fl, suf, fl) == 0;
}

static int write_raw_file_plain(const char *path, const uint8_t *data, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    size_t off = 0u;

    if (fd < 0)
        return -errno;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            int e = errno;
            close(fd);
            return -e;
        }
        if (w == 0) {
            close(fd);
            return -EIO;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0)
        return -errno;
    return 0;
}

static void test_b4_sidecar_name_limit_preserves_old(const char *tmp_dir, const char *worker_bin)
{
    char dirp[512];
    char nb_174_base[180];
    char nb_174_path[768];
    char sc_181_path[780];
    char nb_173_base[180];
    char nb_173_path[768];
    char sc_180_path[780];
    char sc_explicit_181[780];
    char err[160];
    size_t old_len = 0u;
    uint8_t *old_buf = NULL;
    uint8_t *disk = NULL;
    size_t disk_len = 0u;
    static const char kOldSidecar[] =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  old_keep_174.nb\n";
    struct xring_aot_launch_cfg cfg;
    struct xring_aot_launch_result res;
    const char *wargs[2];
    int rc;

    CHECK(worker_bin != NULL && access(worker_bin, X_OK) == 0,
          "B4-174 mock worker binary exists and is executable");
    if (!worker_bin || access(worker_bin, X_OK) != 0)
        return;

    (void)mkdir(tmp_dir, 0755);
    (void)snprintf(dirp, sizeof(dirp), "%s/b4_namelen_ut", tmp_dir);
    (void)mkdir(dirp, 0755);
    clean_leftover_stage_files(dirp);

    /* Exact 174-byte .nb basename -> default .sha256 basename is 181 bytes (> 180 cap). */
    memset(nb_174_base, 'm', 171u);
    memcpy(nb_174_base + 171u, ".nb", 4u);
    CHECK(strlen(nb_174_base) == 174u, "B4-174 construct exact 174-byte .nb basename");

    (void)snprintf(nb_174_path, sizeof(nb_174_path), "%s/%s", dirp, nb_174_base);
    (void)snprintf(sc_181_path, sizeof(sc_181_path), "%s.sha256", nb_174_path);
    (void)unlink(nb_174_path);
    (void)unlink(sc_181_path);

    old_buf = make_vpmn_sample(XRING_AOT_VPMN_VER_1_0_33, 0x3b8u, 0u, &old_len);
    CHECK(old_buf != NULL, "B4-174 synthesize pre-existing valid VPMN");
    memcpy(old_buf + 0x00Cu, "old_174_keep\0\0", 14u);
    CHECK(xring_aot_write_file_atomic(nb_174_path, old_buf, old_len) == 0,
          "B4-174 plant pre-existing 174-byte .nb");
    CHECK(write_raw_file_plain(sc_181_path, (const uint8_t *)kOldSidecar,
                               sizeof(kOldSidecar) - 1u) == 0,
          "B4-174 plant pre-existing 181-byte .sha256");

    memset(&cfg, 0, sizeof(cfg));
    cfg.worker_bin_path = worker_bin;
    cfg.work_dir = dirp;
    cfg.output_nbg_path = nb_174_path;
    cfg.uid = (uint32_t)(getuid() ? getuid() : 65534u);
    cfg.gid = (uint32_t)(getgid() ? getgid() : 65534u);
    cfg.timeout_sec = 5u;
    cfg.mem_limit_mib = 256u;
    cfg.check_fs_symlinks = false;
    cfg.enforce_seccomp = true;
    cfg.validate_vpmn = true;
    wargs[0] = nb_174_path;
    wargs[1] = "new_174_must_not_publish";
    cfg.extra_argc = 2u;
    cfg.extra_argv = wargs;

    CHECK(xring_aot_launch_audit(&cfg, err, sizeof(err)) == -ENAMETOOLONG,
          "B4-174 launch_audit rejects 174-byte .nb + 181-byte default .sha256 with -ENAMETOOLONG");

    rc = xring_aot_launcher_run(&cfg, &res);
    CHECK(rc == -ENAMETOOLONG && !res.output_fresh && !res.vpmn_valid &&
          !res.sidecar_written && res.cleanup_rc == 0,
          "B4-174 launcher_run returns -ENAMETOOLONG without publishing .nb");

    CHECK(xring_aot_read_file_safe(nb_174_path, 1024u * 1024u, &disk, &disk_len) == 0 &&
          disk_len == old_len && memcmp(disk, old_buf, old_len) == 0,
          "B4-174 old 174-byte .nb preserved byte-for-byte");
    free(disk);
    disk = NULL;

    CHECK(xring_aot_read_file_safe(sc_181_path, 4096u, &disk, &disk_len) == 0 &&
          disk_len == sizeof(kOldSidecar) - 1u &&
          memcmp(disk, kOldSidecar, sizeof(kOldSidecar) - 1u) == 0,
          "B4-174 old 181-byte .sha256 preserved byte-for-byte");
    free(disk);
    disk = NULL;
    CHECK(!dir_has_stage_file(dirp), "B4-174 zero leftover stage files");

    /* Explicit 181-byte sidecar path also rejected pre-publish with -ENAMETOOLONG. */
    (void)snprintf(sc_explicit_181, sizeof(sc_explicit_181), "%s/%s.sha256", dirp, nb_174_base);
    cfg.sidecar_sha256_path = sc_explicit_181;
    CHECK(xring_aot_launcher_run(&cfg, &res) == -ENAMETOOLONG && !res.output_fresh,
          "B4-174 explicit 181-byte sidecar path rejected with -ENAMETOOLONG");
    cfg.sidecar_sha256_path = NULL;

    /* Boundary positive: 173-byte .nb -> 180-byte .sha256 succeeds and verifies cleanly. */
    memset(nb_173_base, 'k', 170u);
    memcpy(nb_173_base + 170u, ".nb", 4u);
    CHECK(strlen(nb_173_base) == 173u, "B4-173 construct exact 173-byte .nb basename");
    (void)snprintf(nb_173_path, sizeof(nb_173_path), "%s/%s", dirp, nb_173_base);
    (void)snprintf(sc_180_path, sizeof(sc_180_path), "%s.sha256", nb_173_path);
    (void)unlink(nb_173_path);
    (void)unlink(sc_180_path);
    cfg.output_nbg_path = nb_173_path;
    wargs[0] = nb_173_path;
    wargs[1] = "ok_173_boundary";
    rc = xring_aot_launcher_run(&cfg, &res);
    CHECK(rc == 0 && res.output_fresh && res.vpmn_valid && res.sidecar_written && res.cleanup_rc == 0,
          "B4-173 exact 180-byte default .sha256 boundary publishes cleanly");
    {
        struct xring_aot_nbg_summary sum;
        CHECK(xring_aot_nbg_verify_sidecar(nb_173_path, sc_180_path, 0u, &sum) == 0 &&
              strcmp(sum.network_name, "ok_173_boundary") == 0,
              "B4-173 published .nb and 180-byte .sha256 verify cleanly");
    }
    CHECK(!dir_has_stage_file(dirp), "B4-173 zero leftover stage files");

    free(old_buf);
    (void)unlink(nb_174_path);
    (void)unlink(sc_181_path);
    (void)unlink(nb_173_path);
    (void)unlink(sc_180_path);
    (void)rmdir(dirp);
}

struct b4_rb_reader_ctx {
    const char    *target_path;
    size_t         expected_len;
    const uint8_t *old_buf;
    const uint8_t *new_buf;
    int            stop;
    uint64_t       reads_ok;
    uint64_t       enoent_hits;
    uint64_t       corrupt_hits;
};

static void *b4_rollback_reader_fn(void *arg)
{
    struct b4_rb_reader_ctx *ctx = (struct b4_rb_reader_ctx *)arg;

    while (!__atomic_load_n(&ctx->stop, __ATOMIC_ACQUIRE)) {
        uint8_t *buf = NULL;
        size_t len = 0u;
        int rc = xring_aot_read_file_safe(ctx->target_path, 1024u * 1024u, &buf, &len);
        if (rc == -ENOENT) {
            ctx->enoent_hits++;
        } else if (rc != 0 || len != ctx->expected_len ||
                   (memcmp(buf, ctx->old_buf, ctx->expected_len) != 0 &&
                    (!ctx->new_buf || memcmp(buf, ctx->new_buf, ctx->expected_len) != 0))) {
            ctx->corrupt_hits++;
        } else {
            __atomic_fetch_add(&ctx->reads_ok, 1u, __ATOMIC_RELAXED);
        }
        free(buf);
    }
    return NULL;
}

struct b4_rollback_inj_ctx {
    const char *nb_base;
    const char *sc_base;
    int         fail_sc_rename_errno;
    int         fail_sc_unlink_errno;
    int         fail_bak_unlink_errno;
    int         linkat_calls;
    int         nb_rename_ok;
    int         sc_rename_fail;
    int         rb_rename_ok;
    int         rb_unlink_ok;
    int         bak_unlink_calls;
};

static int inj_linkat_cb(int olddirfd, const char *oldpath,
                         int newdirfd, const char *newpath, int flags, void *user)
{
    struct b4_rollback_inj_ctx *ctx = (struct b4_rollback_inj_ctx *)user;
    ctx->linkat_calls++;
    return linkat(olddirfd, oldpath, newdirfd, newpath, flags);
}

static int inj_renameat_cb(int olddirfd, const char *oldpath,
                           int newdirfd, const char *newpath, void *user)
{
    struct b4_rollback_inj_ctx *ctx = (struct b4_rollback_inj_ctx *)user;

    if (ctx->fail_sc_rename_errno != 0 &&
        has_suffix(oldpath, ".sha256") &&
        strcmp(newpath, ctx->sc_base) == 0) {
        ctx->sc_rename_fail++;
        errno = ctx->fail_sc_rename_errno;
        return -1;
    }
    if (renameat(olddirfd, oldpath, newdirfd, newpath) != 0)
        return -1;
    if (has_suffix(oldpath, ".nb") && strcmp(newpath, ctx->nb_base) == 0)
        ctx->nb_rename_ok++;
    else if (has_suffix(oldpath, ".bak") && strcmp(newpath, ctx->nb_base) == 0)
        ctx->rb_rename_ok++;
    return 0;
}

static int inj_unlinkat_cb(int dirfd, const char *path, int flags, void *user)
{
    struct b4_rollback_inj_ctx *ctx = (struct b4_rollback_inj_ctx *)user;

    if (ctx->fail_sc_unlink_errno != 0 && has_suffix(path, ".sha256")) {
        errno = ctx->fail_sc_unlink_errno;
        return -1;
    }
    if (has_suffix(path, ".bak")) {
        ctx->bak_unlink_calls++;
        if (ctx->fail_bak_unlink_errno != 0) {
            errno = ctx->fail_bak_unlink_errno;
            return -1;
        }
    }
    if (unlinkat(dirfd, path, flags) != 0)
        return -1;
    if (strcmp(path, ctx->nb_base) == 0)
        ctx->rb_unlink_ok++;
    return 0;
}

static void test_b4_sidecar_rename_fail_rollback(const char *tmp_dir, const char *worker_bin)
{
    char dirp[512];
    char nb_path[640];
    char sc_path[660];
    char fresh_nb[640];
    char fresh_sc[660];
    size_t old_len = 0u;
    size_t new_len = 0u;
    uint8_t *old_buf = NULL;
    uint8_t *new_buf = NULL;
    uint8_t *old_sc = NULL;
    size_t old_sc_len = 0u;
    uint8_t *disk = NULL;
    size_t disk_len = 0u;
    struct stat old_st, after_st;
    struct xring_aot_nbg_summary sum;
    struct xring_aot_launch_cfg cfg;
    struct xring_aot_launch_result res;
    struct xring_aot_fs_ops ops;
    struct b4_rollback_inj_ctx ictx;
    const char *wargs[2];
    int rc;

    CHECK(worker_bin != NULL && access(worker_bin, X_OK) == 0,
          "B4-RB mock worker binary exists");
    if (!worker_bin || access(worker_bin, X_OK) != 0)
        return;

    (void)mkdir(tmp_dir, 0755);
    (void)snprintf(dirp, sizeof(dirp), "%s/b4_rollback_ut", tmp_dir);
    (void)mkdir(dirp, 0755);
    clean_leftover_stage_files(dirp);
    (void)snprintf(nb_path, sizeof(nb_path), "%s/rollback_target.nb", dirp);
    (void)snprintf(sc_path, sizeof(sc_path), "%s/rollback_target.nb.sha256", dirp);
    (void)unlink(nb_path);
    (void)unlink(sc_path);

    old_buf = make_vpmn_sample(XRING_AOT_VPMN_VER_1_0_33, 0x3b8u, 0u, &old_len);
    new_buf = make_vpmn_sample(XRING_AOT_VPMN_VER_1_0_33, 0x3b8u, 0u, &new_len);
    CHECK(old_buf != NULL && new_buf != NULL && old_len == new_len, "B4-RB build old/new VPMN");
    memset(old_buf + 0x00Cu, 0, 64u);
    memcpy(old_buf + 0x00Cu, "old_v1_rollback", 15u);
    memset(new_buf + 0x00Cu, 0, 64u);
    memcpy(new_buf + 0x00Cu, "new_v2_rollback", 15u);
    new_buf[new_len - 64u] = 0x5Au; /* match test_b4_mock_worker lcd[0] */

    CHECK(xring_aot_write_file_atomic(nb_path, old_buf, old_len) == 0, "B4-RB plant old .nb");
    CHECK(xring_aot_nbg_seal_sidecar(nb_path, sc_path, 0u, &sum) == 0, "B4-RB seal old sidecar");
    CHECK(stat(nb_path, &old_st) == 0, "B4-RB stat old .nb inode");
    CHECK(xring_aot_read_file_safe(sc_path, 4096u, &old_sc, &old_sc_len) == 0, "B4-RB read old sidecar");

    /* 2a. .nb renameat succeeds, sidecar renameat fails (-EIO) -> atomic zero-gap rollback via hardlink backup */
    {
        struct b4_rb_reader_ctx rctx;
        pthread_t rtid;

        memset(&rctx, 0, sizeof(rctx));
        rctx.target_path = nb_path;
        rctx.expected_len = old_len;
        rctx.old_buf = old_buf;
        rctx.new_buf = new_buf;
        CHECK(pthread_create(&rtid, NULL, b4_rollback_reader_fn, &rctx) == 0,
              "B4-RB start concurrent zero-gap reader");
        {
            struct timespec slp = { 0, 1L * 1000000L };
            int wait_i;
            for (wait_i = 0; wait_i < 200 && __atomic_load_n(&rctx.reads_ok, __ATOMIC_RELAXED) == 0u; wait_i++)
                (void)nanosleep(&slp, NULL);
        }

        memset(&ictx, 0, sizeof(ictx));
        ictx.nb_base = "rollback_target.nb";
        ictx.sc_base = "rollback_target.nb.sha256";
        ictx.fail_sc_rename_errno = EIO;

        memset(&ops, 0, sizeof(ops));
        ops.user = &ictx;
        ops.linkat_fn = inj_linkat_cb;
        ops.renameat_fn = inj_renameat_cb;
        ops.unlinkat_fn = inj_unlinkat_cb;

        memset(&cfg, 0, sizeof(cfg));
        cfg.worker_bin_path = worker_bin;
        cfg.work_dir = dirp;
        cfg.output_nbg_path = nb_path;
        cfg.uid = (uint32_t)(getuid() ? getuid() : 65534u);
        cfg.gid = (uint32_t)(getgid() ? getgid() : 65534u);
        cfg.timeout_sec = 5u;
        cfg.mem_limit_mib = 256u;
        cfg.check_fs_symlinks = false;
        cfg.enforce_seccomp = true;
        cfg.validate_vpmn = true;
        wargs[0] = nb_path;
        wargs[1] = "new_v2_rollback";
        cfg.extra_argc = 2u;
        cfg.extra_argv = wargs;

        rc = xring_aot_launcher_run_with_ops(&cfg, &ops, &res);

        __atomic_store_n(&rctx.stop, 1, __ATOMIC_RELEASE);
        CHECK(pthread_join(rtid, NULL) == 0, "B4-RB join concurrent reader");
        CHECK(rctx.reads_ok > 0u && rctx.enoent_hits == 0u && rctx.corrupt_hits == 0u,
              "B4-RB zero ENOENT and zero corruption observed across publish+rollback");
        CHECK(rc == -EIO && res.cleanup_rc == 0 && !res.output_fresh &&
              !res.vpmn_valid && !res.sidecar_written,
              "B4-RB sidecar renameat failure returns -EIO with clean rollback");
        CHECK(ictx.linkat_calls == 1 && ictx.nb_rename_ok == 1 &&
              ictx.sc_rename_fail == 1 && ictx.rb_rename_ok == 1,
              "B4-RB exact sequence: linkat backup -> .nb renameat -> .sha256 fail -> backup renameat restore");
        CHECK(stat(nb_path, &after_st) == 0 &&
              after_st.st_dev == old_st.st_dev && after_st.st_ino == old_st.st_ino,
              "B4-RB original .nb inode atomically restored from hardlink backup");
        CHECK(xring_aot_read_file_safe(nb_path, 1024u * 1024u, &disk, &disk_len) == 0 &&
              disk_len == old_len && memcmp(disk, old_buf, old_len) == 0,
              "B4-RB restored .nb is byte-for-byte identical to pre-existing target");
        free(disk);
        disk = NULL;
        CHECK(xring_aot_read_file_safe(sc_path, 4096u, &disk, &disk_len) == 0 &&
              disk_len == old_sc_len && memcmp(disk, old_sc, old_sc_len) == 0,
              "B4-RB existing .sha256 sidecar remains byte-for-byte identical");
        free(disk);
        disk = NULL;
        CHECK(xring_aot_nbg_verify_sidecar(nb_path, sc_path, 0u, &sum) == 0 &&
              strcmp(sum.network_name, "old_v1_rollback") == 0,
              "B4-RB restored .nb and old .sha256 verify cleanly together");
        CHECK(!dir_has_stage_file(dirp), "B4-RB zero leftover staged/backup files after rollback");
    }

    /* 2b. Brand-new target (no existing .nb): sidecar renameat fails -> half-committed .nb unlinked */
    (void)snprintf(fresh_nb, sizeof(fresh_nb), "%s/fresh_target.nb", dirp);
    (void)snprintf(fresh_sc, sizeof(fresh_sc), "%s/fresh_target.nb.sha256", dirp);
    (void)unlink(fresh_nb);
    (void)unlink(fresh_sc);
    memset(&ictx, 0, sizeof(ictx));
    ictx.nb_base = "fresh_target.nb";
    ictx.sc_base = "fresh_target.nb.sha256";
    ictx.fail_sc_rename_errno = ENOSPC;
    cfg.output_nbg_path = fresh_nb;
    wargs[0] = fresh_nb;
    wargs[1] = "fresh_v2_rollback";
    rc = xring_aot_launcher_run_with_ops(&cfg, &ops, &res);
    CHECK(rc == -ENOSPC && res.cleanup_rc == 0 && !res.output_fresh && !res.sidecar_written,
          "B4-RB brand-new target sidecar renameat failure returns -ENOSPC");
    CHECK(ictx.linkat_calls == 0 && ictx.nb_rename_ok == 1 &&
          ictx.sc_rename_fail == 1 && ictx.rb_unlink_ok == 1,
          "B4-RB brand-new target skips backup and unlinks half-committed .nb");
    CHECK(access(fresh_nb, F_OK) != 0 && errno == ENOENT && access(fresh_sc, F_OK) != 0,
          "B4-RB brand-new target leaves neither .nb nor .sha256 on disk");
    CHECK(!dir_has_stage_file(dirp), "B4-RB brand-new target leaves zero stage files");

    /* 2c. Sidecar renameat failure (-EIO) + staged sidecar unlink failure (-EACCES) propagates both */
    memset(&ictx, 0, sizeof(ictx));
    ictx.nb_base = "rollback_target.nb";
    ictx.sc_base = "rollback_target.nb.sha256";
    ictx.fail_sc_rename_errno = EIO;
    ictx.fail_sc_unlink_errno = EACCES;
    cfg.output_nbg_path = nb_path;
    wargs[0] = nb_path;
    wargs[1] = "new_v2_rollback";
    rc = xring_aot_launcher_run_with_ops(&cfg, &ops, &res);
    CHECK(rc == -EIO && res.cleanup_rc == -EACCES &&
          strstr(res.error_detail, "cleanup_rc=-13") != NULL,
          "B4-RB sidecar renameat + staged sidecar unlinkat double failure propagates both errors");
    CHECK(xring_aot_read_file_safe(nb_path, 1024u * 1024u, &disk, &disk_len) == 0 &&
          disk_len == old_len && memcmp(disk, old_buf, old_len) == 0,
          "B4-RB old .nb still restored despite staged sidecar unlink failure");
    free(disk);
    disk = NULL;
    clean_leftover_stage_files(dirp);

    /* 2d. Both renames succeed, but backup unlinkat fails (-EACCES) -> cleanup_rc propagated */
    memset(&ictx, 0, sizeof(ictx));
    ictx.nb_base = "rollback_target.nb";
    ictx.sc_base = "rollback_target.nb.sha256";
    ictx.fail_bak_unlink_errno = EACCES;
    rc = xring_aot_launcher_run_with_ops(&cfg, &ops, &res);
    CHECK(rc == -EACCES && res.cleanup_rc == -EACCES &&
          res.output_fresh && res.sidecar_written && ictx.bak_unlink_calls == 1,
          "B4-RB post-publish backup unlinkat failure is checked and propagated");
    clean_leftover_stage_files(dirp);

    free(old_buf);
    free(new_buf);
    free(old_sc);
    (void)unlink(nb_path);
    (void)unlink(sc_path);
    (void)unlink(fresh_nb);
    (void)unlink(fresh_sc);
    (void)rmdir(dirp);
}

struct b4_alloc_inj_ctx {
    uid_t fake_euid;
    int   fchown_errno;
    int   fstat_errno;
    int   close_errno;
    int   unlinkat_errno;
    int   fchown_calls;
    int   fstat_calls;
    int   close_calls;
    int   unlinkat_calls;
};

static uid_t alloc_geteuid_cb(void *user)
{
    struct b4_alloc_inj_ctx *ctx = (struct b4_alloc_inj_ctx *)user;
    return ctx->fake_euid;
}

static int alloc_fchown_cb(int fd, uid_t uid, gid_t gid, void *user)
{
    struct b4_alloc_inj_ctx *ctx = (struct b4_alloc_inj_ctx *)user;
    (void)fd; (void)uid; (void)gid;
    ctx->fchown_calls++;
    if (ctx->fchown_errno != 0) {
        errno = ctx->fchown_errno;
        return -1;
    }
    return 0;
}

static int alloc_fstat_cb(int fd, struct stat *st, void *user)
{
    struct b4_alloc_inj_ctx *ctx = (struct b4_alloc_inj_ctx *)user;
    ctx->fstat_calls++;
    if (ctx->fstat_errno != 0) {
        errno = ctx->fstat_errno;
        return -1;
    }
    return fstat(fd, st);
}

static int alloc_close_cb(int fd, void *user)
{
    struct b4_alloc_inj_ctx *ctx = (struct b4_alloc_inj_ctx *)user;
    ctx->close_calls++;
    /* Close the real fd before reporting injected close(2) error so fd_delta stays 0. */
    (void)close(fd);
    if (ctx->close_errno != 0) {
        errno = ctx->close_errno;
        return -1;
    }
    return 0;
}

static int alloc_unlinkat_cb(int dirfd, const char *path, int flags, void *user)
{
    struct b4_alloc_inj_ctx *ctx = (struct b4_alloc_inj_ctx *)user;
    ctx->unlinkat_calls++;
    if (ctx->unlinkat_errno == ENOENT) {
        (void)unlinkat(dirfd, path, flags);
        errno = ENOENT;
        return -1;
    }
    if (ctx->unlinkat_errno != 0) {
        errno = ctx->unlinkat_errno;
        return -1;
    }
    return unlinkat(dirfd, path, flags);
}

static void test_b4_stage_alloc_double_failures(const char *tmp_dir, const char *worker_bin)
{
    char dirp[512];
    char target_nb[640];
    size_t old_len = 0u;
    uint8_t *old_buf = NULL;
    uint8_t *disk = NULL;
    size_t disk_len = 0u;
    struct xring_aot_launch_cfg cfg;
    struct xring_aot_launch_result res;
    struct xring_aot_fs_ops ops;
    struct b4_alloc_inj_ctx ictx;
    int rc;

    CHECK(worker_bin != NULL && access(worker_bin, X_OK) == 0,
          "B4-ALLOC mock worker binary exists");
    if (!worker_bin || access(worker_bin, X_OK) != 0)
        return;

    (void)mkdir(tmp_dir, 0755);
    (void)snprintf(dirp, sizeof(dirp), "%s/b4_alloc_ut", tmp_dir);
    (void)mkdir(dirp, 0755);
    clean_leftover_stage_files(dirp);
    (void)snprintf(target_nb, sizeof(target_nb), "%s/alloc_keep.nb", dirp);
    (void)unlink(target_nb);

    old_buf = make_vpmn_sample(XRING_AOT_VPMN_VER_1_0_33, 0x3b8u, 0u, &old_len);
    CHECK(old_buf != NULL, "B4-ALLOC build old VPMN");
    CHECK(xring_aot_write_file_atomic(target_nb, old_buf, old_len) == 0, "B4-ALLOC plant old .nb");

    memset(&cfg, 0, sizeof(cfg));
    cfg.worker_bin_path = worker_bin;
    cfg.work_dir = dirp;
    cfg.output_nbg_path = target_nb;
    cfg.uid = (uint32_t)(getuid() ? getuid() : 65534u);
    cfg.gid = (uint32_t)(getgid() ? getgid() : 65534u);
    cfg.timeout_sec = 5u;
    cfg.mem_limit_mib = 256u;
    cfg.check_fs_symlinks = false;
    cfg.enforce_seccomp = true;
    cfg.validate_vpmn = true;

    /* 3a. fchown (-EPERM) + unlinkat (-EACCES) double failure */
    memset(&ictx, 0, sizeof(ictx));
    ictx.fake_euid = 0;
    ictx.fchown_errno = EPERM;
    ictx.unlinkat_errno = EACCES;
    memset(&ops, 0, sizeof(ops));
    ops.user = &ictx;
    ops.geteuid_fn = alloc_geteuid_cb;
    ops.fchown_fn = alloc_fchown_cb;
    ops.unlinkat_fn = alloc_unlinkat_cb;

    rc = xring_aot_launcher_run_with_ops(&cfg, &ops, &res);
    CHECK(rc == -EPERM && res.cleanup_rc == -EACCES &&
          ictx.fchown_calls == 1 && ictx.unlinkat_calls == 1 &&
          strstr(res.error_detail, "cleanup_rc=-13") != NULL,
          "B4-ALLOC fchown + unlinkat double failure preserves primary -EPERM and cleanup_rc=-EACCES");
    clean_leftover_stage_files(dirp);

    /* 3b. fstat (-EIO) + unlinkat (-EROFS) double failure */
    memset(&ictx, 0, sizeof(ictx));
    ictx.fake_euid = 1000;
    ictx.fstat_errno = EIO;
    ictx.unlinkat_errno = EROFS;
    memset(&ops, 0, sizeof(ops));
    ops.user = &ictx;
    ops.geteuid_fn = alloc_geteuid_cb;
    ops.fstat_fn = alloc_fstat_cb;
    ops.unlinkat_fn = alloc_unlinkat_cb;

    rc = xring_aot_launcher_run_with_ops(&cfg, &ops, &res);
    CHECK(rc == -EIO && res.cleanup_rc == -EROFS &&
          ictx.fstat_calls == 1 && ictx.unlinkat_calls == 1 &&
          strstr(res.error_detail, "cleanup_rc=-30") != NULL,
          "B4-ALLOC fstat + unlinkat double failure preserves primary -EIO and cleanup_rc=-EROFS");
    clean_leftover_stage_files(dirp);

    /* 3c. close (-ENOSPC) + unlinkat (-EIO) double failure */
    memset(&ictx, 0, sizeof(ictx));
    ictx.fake_euid = 1000;
    ictx.close_errno = ENOSPC;
    ictx.unlinkat_errno = EIO;
    memset(&ops, 0, sizeof(ops));
    ops.user = &ictx;
    ops.geteuid_fn = alloc_geteuid_cb;
    ops.close_fn = alloc_close_cb;
    ops.unlinkat_fn = alloc_unlinkat_cb;

    rc = xring_aot_launcher_run_with_ops(&cfg, &ops, &res);
    CHECK(rc == -ENOSPC && res.cleanup_rc == -EIO &&
          ictx.close_calls == 1 && ictx.unlinkat_calls == 1 &&
          strstr(res.error_detail, "cleanup_rc=-5") != NULL,
          "B4-ALLOC close + unlinkat double failure preserves primary -ENOSPC and cleanup_rc=-EIO");
    clean_leftover_stage_files(dirp);

    /* 3d. fstat (-EIO) + unlinkat (-ENOENT) keeps cleanup_rc == 0 */
    memset(&ictx, 0, sizeof(ictx));
    ictx.fake_euid = 1000;
    ictx.fstat_errno = EIO;
    ictx.unlinkat_errno = ENOENT;
    memset(&ops, 0, sizeof(ops));
    ops.user = &ictx;
    ops.geteuid_fn = alloc_geteuid_cb;
    ops.fstat_fn = alloc_fstat_cb;
    ops.unlinkat_fn = alloc_unlinkat_cb;

    rc = xring_aot_launcher_run_with_ops(&cfg, &ops, &res);
    CHECK(rc == -EIO && res.cleanup_rc == 0 &&
          ictx.fstat_calls == 1 && ictx.unlinkat_calls == 1,
          "B4-ALLOC fstat fail + ENOENT unlinkat preserves -EIO with cleanup_rc=0");
    CHECK(!dir_has_stage_file(dirp), "B4-ALLOC zero leftover stage files");

    CHECK(xring_aot_read_file_safe(target_nb, 1024u * 1024u, &disk, &disk_len) == 0 &&
          disk_len == old_len && memcmp(disk, old_buf, old_len) == 0,
          "B4-ALLOC pre-existing target untouched across all allocation failures");
    free(disk);
    free(old_buf);
    (void)unlink(target_nb);
    (void)rmdir(dirp);
}

int main(int argc, char **argv)
{
    const char *tmp_dir = (argc > 1 && argv[1][0] != '\0') ? argv[1] : "/tmp/u3b_seccomp_ut";
    char default_worker[768];
    const char *mock_worker = NULL;
    int fd_before = count_open_fds();
    int fd_after;

    default_worker[0] = '\0';
    if (argc > 2 && argv[2][0] != '\0') {
        mock_worker = argv[2];
    } else if (argc > 0 && argv[0] != NULL) {
        const char *slash = strrchr(argv[0], '/');
        if (slash && (size_t)(slash - argv[0]) + 24u < sizeof(default_worker)) {
            size_t dlen = (size_t)(slash - argv[0]);
            memcpy(default_worker, argv[0], dlen);
            (void)snprintf(default_worker + dlen, sizeof(default_worker) - dlen,
                           "/test_b4_mock_worker");
            mock_worker = default_worker;
        }
    }

    test_bpf_vm_aarch64_and_x86();
    test_live_kernel_seccomp();
    test_vpmn_sidecar_and_launcher_attacks(tmp_dir);
    test_p1_25_atomic_write_and_zero_progress(tmp_dir);
    test_b4_stage_isolation_and_cleanup(tmp_dir);
    test_b4_sidecar_name_limit_preserves_old(tmp_dir, mock_worker);
    test_b4_sidecar_rename_fail_rollback(tmp_dir, mock_worker);
    test_b4_stage_alloc_double_failures(tmp_dir, mock_worker);
    test_aotc_gal_procname_stub();
    test_tsan_concurrency();

    fd_after = count_open_fds();
    CHECK(fd_before >= 0 && fd_after == fd_before, "fd_delta == 0");

    if (g_fails == 0u) {
        printf("U3B_SECCOMP_SIDECAR_SUITE_PASS checks=%u fd_before=%d fd_after=%d fd_delta=%d\n",
               g_checks, fd_before, fd_after, fd_after - fd_before);
        return 0;
    }
    fprintf(stderr, "U3B_SECCOMP_SIDECAR_SUITE_FAIL fails=%u/%u fd_delta=%d\n",
            g_fails, g_checks, fd_after - fd_before);
    return 1;
}
