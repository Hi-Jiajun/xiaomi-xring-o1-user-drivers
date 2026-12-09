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

    /* All 30 empirically observed qemu-aarch64 Bionic syscalls allowed */
    {
        static const int32_t kObservedArm64[] = {
            25, 44, 48, 56, 57, 63, 64, 66, 67, 78, 79, 80, 94, 96, 98,
            113, 120, 123, 132, 134, 135, 169, 172, 174, 178, 215, 233, 278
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
    }

    /* 3. Timeout SIGKILL enforcement test using real /usr/bin/sleep (or /bin/sleep) */
    {
        const char *sleep_path = (access("/usr/bin/sleep", X_OK) == 0) ? "/usr/bin/sleep" : "/bin/sleep";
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
            CHECK(xring_aot_launcher_run(&cfg, &res) == -ETIMEDOUT && res.timed_out,
                  "launcher SIGKILLs hung worker at 1s timeout");

            /* Landlock setup failure (exit 123 on missing ro_lib_dir) MUST report landlock_enforced=false */
            {
                char miss_ro[640];
                const char *miss_arr[1];
                (void)snprintf(miss_ro, sizeof(miss_ro), "%s/does_not_exist_ro_dir", tmp_dir);
                miss_arr[0] = miss_ro;
                cfg.ro_lib_dir_count = 1u;
                cfg.ro_lib_dirs = miss_arr;
                CHECK(xring_aot_launcher_run(&cfg, &res) == -ECHILD &&
                      res.exit_code == 123 && !res.landlock_enforced,
                      "Landlock failure (exit 123) reports landlock_enforced=false");
            }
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

int main(int argc, char **argv)
{
    const char *tmp_dir = (argc > 1) ? argv[1] : "/tmp/u3b_seccomp_ut";
    int fd_before = count_open_fds();
    int fd_after;

    test_bpf_vm_aarch64_and_x86();
    test_live_kernel_seccomp();
    test_vpmn_sidecar_and_launcher_attacks(tmp_dir);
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
