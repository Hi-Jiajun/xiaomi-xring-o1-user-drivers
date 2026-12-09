/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vpu_vcmd_ctl_main.c - Standalone independent CLI diagnostic and golden
 * VCMD v1.5.0 command stream utility for XRING O1 VC9000D / VC9000E.
 *
 * Exit codes:
 *   0 = success
 *   1 = runtime / protocol / hw_build_id poison / golden drift / I/O error
 *   2 = invalid CLI usage, duplicate/unknown flag, or out-of-range integer
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_vpu.h"

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define MAX_VCMD_FILE_BYTES       (256u * 1024u)
#define MAX_POOL_FILE_BYTES       (8u * 1024u * 1024u)
#define VCMD_WORK_WORDS           4096u
#define DUMP_BUF_BYTES            (128u * 1024u)
#define DEFAULT_SUBMIT_TIMEOUT_MS 1000u
#define MAX_SUBMIT_TIMEOUT_MS     60000u

static volatile sig_atomic_t g_submit_alarm_fired = 0;

static void submit_alarm_handler(int sig)
{
    (void)sig;
    g_submit_alarm_fired = 1;
}

struct submit_timeout_ctx {
    int (*orig_ioctl_fn)(void *user_ctx, int fd, uint32_t req, void *arg);
    void *orig_user_ctx;
    uint32_t timeout_ms;
    bool wait_timed_out;
};

static int submit_ioctl_timeout_wrap(void *user_ctx, int fd, uint32_t req, void *arg)
{
    struct submit_timeout_ctx *tctx = (struct submit_timeout_ctx *)user_ctx;
    bool is_wait;

    if (!tctx || !tctx->orig_ioctl_fn)
        return -EINVAL;

    is_wait = (req == XRING_VPU_IOC_WAIT_CMDBUF || req == XRING_VPU_VENC_IOC_WAIT);
    if (!is_wait || tctx->timeout_ms == 0u)
        return tctx->orig_ioctl_fn(tctx->orig_user_ctx, fd, req, arg);

    {
        struct sigaction sa;
        struct sigaction old_sa;
        struct itimerval itv;
        struct itimerval old_itv;
        bool sig_installed = false;
        bool timer_armed = false;
        int rc;

        g_submit_alarm_fired = 0;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = submit_alarm_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0; /* Clear SA_RESTART so blocking WAIT ioctl interrupts on SIGALRM. */
        if (sigaction(SIGALRM, &sa, &old_sa) == 0) {
            sig_installed = true;
            memset(&itv, 0, sizeof(itv));
            itv.it_value.tv_sec = (time_t)(tctx->timeout_ms / 1000u);
            itv.it_value.tv_usec = (suseconds_t)((tctx->timeout_ms % 1000u) * 1000u);
            /* Strictly one-shot: translating interrupt to -ETIMEDOUT halts EINTR retries. */
            if (setitimer(ITIMER_REAL, &itv, &old_itv) == 0)
                timer_armed = true;
        }

        rc = tctx->orig_ioctl_fn(tctx->orig_user_ctx, fd, req, arg);

        if (timer_armed)
            (void)setitimer(ITIMER_REAL, &old_itv, NULL);
        if (sig_installed)
            (void)sigaction(SIGALRM, &old_sa, NULL);

        if (rc < 0 && g_submit_alarm_fired != 0) {
            tctx->wait_timed_out = true;
            return -ETIMEDOUT;
        }
        return rc;
    }
}

static void print_usage(FILE *fp)
{
    fprintf(fp,
            "xring-vpu-vcmd-ctl %s (XRING O1 independent VC9000D/E VCMD v1.5.0 CLI)\n"
            "Usage:\n"
            "  xring-vpu-vcmd-ctl --version | --help\n"
            "  xring-vpu-vcmd-ctl --self-test [--json]\n"
            "  xring-vpu-vcmd-ctl list-profiles [--json]\n"
            "  xring-vpu-vcmd-ctl gen-golden --profile <name> --out <vcmd.bin>\n"
            "                                [--ppu0-out <cfg.bin>] [--vui-out <vui.bin>]\n"
            "                                [--afbc] [--secure-axife] [--json]\n"
            "  xring-vpu-vcmd-ctl gen-frame --codec <h264|hevc|vp9|av1>\n"
            "                               --width <w> --height <h> --fmt <nv12|p010>\n"
            "                               [--stride <n>] [--cut-8bits] [--afbc] [--secure-axife]\n"
            "                               [--y-iova <hex>] [--c-iova <hex>]\n"
            "                               [--stream-iova <hex>] [--stream-len <n>]\n"
            "                               [--status-iova <hex>]\n"
            "                               [--main-off <hex>] [--axife-off <hex>]\n"
            "                               --out <vcmd.bin> [--ppu0-out <cfg.bin>] [--json]\n"
            "  xring-vpu-vcmd-ctl verify --in <vcmd.bin> [--golden <ref.bin>]\n"
            "                            [--expect-end] [--strict-iova] [--json]\n"
            "  xring-vpu-vcmd-ctl dump --in <vcmd.bin> [--json]\n"
            "  xring-vpu-vcmd-ctl check-bid (--bid <hex> [--vcd-id <hex>] |\n"
            "                                --pool <file> [--main-off <hex>] [--tail-only])\n"
            "                               [--json]\n"
            "  xring-vpu-vcmd-ctl calc-pp0 --width <w> --height <h> --fmt <nv12|p010>\n"
            "                              [--stride <n>] [--align <n>] [--cut-8bits] [--afbc]\n"
            "                              [--out-cfg <cfg.bin>] [--json]\n"
            "  xring-vpu-vcmd-ctl probe-dev --dev <chardev> [--module <dec|enc>] [--json]\n"
            "  xring-vpu-vcmd-ctl submit-noop --dev <chardev> [--module <dec|enc>]\n"
            "                                 [--timeout-ms <ms>] [--json]\n"
            "  xring-vpu-vcmd-ctl submit-vcmd --dev <chardev> --vcmd-file <vcmd.bin>\n"
            "                                 [--module <dec|enc>] [--timeout-ms <ms>] [--json]\n"
            "  xring-vpu-vcmd-ctl decode-h264-frame --in <frame.h264> --out <out.nv12>\n"
            "                                       [--dev <chardev>] [--memmap-dev <chardev>]\n"
            "                                       [--heap <chardev>] [--stride-align <n>]\n"
            "                                       [--ref <ref.nv12>] [--strict-ref]\n"
            "                                       [--timeout-ms <ms>] [--mock] [--json]\n"
            "  xring-vpu-vcmd-ctl decode-h264-stream --in <stream.h264> --out <out.nv12>\n"
            "                                        [--dev <chardev>] [--memmap-dev <chardev>]\n"
            "                                        [--heap <chardev>] [--stride-align <n>]\n"
            "                                        [--max-frames <n>] [--ref <ref.nv12>]\n"
            "                                        [--strict-ref] [--timeout-ms <ms>]\n"
            "                                        [--mock] [--json]\n"
            "  xring-vpu-vcmd-ctl decode-hevc-frame --in <frame.h265> --out <out.nv12|p010>\n"
            "                                       [--fmt <auto|nv12|p010>] [--cut-8bits]\n"
            "                                       [--dev <chardev>] [--memmap-dev <chardev>]\n"
            "                                       [--heap <chardev>] [--stride-align <n>]\n"
            "                                       [--ref <ref.nv12|p010>] [--strict-ref]\n"
            "                                       [--strict-p010-low6] [--timeout-ms <ms>]\n"
            "                                       [--mock] [--json]\n"
            "  xring-vpu-vcmd-ctl inspect-vp9 --in <stream.ivf|frame.vp9> [--json]\n"
            "  xring-vpu-vcmd-ctl decode-vp9-frame --in <frame.ivf|frame.vp9> --out <out.nv12|p010>\n"
            "                                      [--fmt <auto|nv12|p010>] [--cut-8bits]\n"
            "                                      [--strict-single-frame] [--zero-single-tile-aux]\n"
            "                                      [--dev <chardev>] [--memmap-dev <chardev>]\n"
            "                                      [--heap <chardev>] [--stride-align <n>]\n"
            "                                      [--ref <ref.nv12|p010>] [--strict-ref]\n"
            "                                      [--strict-p010-low6] [--dump-regs <file>]\n"
            "                                      [--dump-status <file>] [--timeout-ms <ms>]\n"
            "                                      [--mock] [--json]\n"
            "  xring-vpu-vcmd-ctl decode-vp9-stream --in <stream.ivf|pkt.vp9> --out <out.nv12|p010>\n"
            "                                       [--fmt <auto|nv12|p010>] [--cut-8bits]\n"
            "                                       [--max-frames <n>] [--zero-single-tile-aux]\n"
            "                                       [--dev <chardev>] [--memmap-dev <chardev>]\n"
            "                                       [--heap <chardev>] [--stride-align <n>]\n"
            "                                       [--ref <ref.nv12|p010>] [--strict-ref]\n"
            "                                       [--strict-p010-low6] [--dump-regs <file>]\n"
            "                                       [--dump-status <file>] [--timeout-ms <ms>]\n"
            "                                       [--mock] [--json]\n"
            "  xring-vpu-vcmd-ctl inspect-av1 --in <stream.ivf|frame.obu> [--json]\n"
            "  xring-vpu-vcmd-ctl decode-av1-frame --in <frame.ivf|frame.obu> --out <out.nv12|p010>\n"
            "                                      [--fmt <auto|nv12|p010>] [--cut-8bits]\n"
            "                                      [--strict-single-frame]\n"
            "                                      [--ab-bind-single-tile-aux | --zero-single-tile-aux | --ab-zero-single-tile-aux | --ab-no-single-tile-aux]\n"
            "                                      [--ab-low-latency-tile-order | --ab-swreg10-bit0-zero | --ab-swreg10-bit0 | --ab-tile-transpose-1x1]\n"
            "                                      [--ab-swreg11-tilemag0] [--ab-lf-gt32-strict]\n"
            "                                      [--ab-swreg353-bit0-zero] [--ab-allow-film-grain]\n"
            "                                      [--ab-swreg3-bit6 | --ab-swreg3-bit6-zero] [--ab-swreg266-bit30 | --ab-swreg266-bit30-zero]\n"
            "                                      [--probe-av1-hwstate]\n"
            "                                      [--dev <chardev>] [--memmap-dev <chardev>]\n"
            "                                      [--heap <chardev>] [--stride-align <n>]\n"
            "                                      [--ref <ref.nv12|p010>] [--strict-ref]\n"
            "                                      [--strict-p010-low6] [--dump-regs <file>]\n"
            "                                      [--dump-status <file>] [--timeout-ms <ms>]\n"
            "                                      [--mock] [--json]\n"
            "  xring-vpu-vcmd-ctl decode-av1-stream --in <stream.ivf|stream.obu> --out <out.nv12|p010>\n"
            "                                       [--fmt <auto|nv12|p010>] [--cut-8bits]\n"
            "                                       [--max-frames <n>]\n"
            "                                       [--ab-bind-single-tile-aux | --zero-single-tile-aux | --ab-zero-single-tile-aux | --ab-no-single-tile-aux]\n"
            "                                       [--ab-low-latency-tile-order | --ab-swreg10-bit0-zero | --ab-swreg10-bit0 | --ab-tile-transpose-1x1]\n"
            "                                       [--ab-swreg11-tilemag0] [--ab-lf-gt32-strict]\n"
            "                                       [--ab-swreg353-bit0-zero] [--ab-allow-film-grain]\n"
            "                                       [--ab-swreg3-bit6 | --ab-swreg3-bit6-zero] [--ab-swreg266-bit30 | --ab-swreg266-bit30-zero]\n"
            "                                       [--probe-av1-hwstate]\n"
            "                                       [--dev <chardev>] [--memmap-dev <chardev>]\n"
            "                                       [--heap <chardev>] [--stride-align <n>]\n"
            "                                       [--ref <ref.nv12|p010>] [--strict-ref]\n"
            "                                       [--strict-p010-low6] [--dump-regs <file>]\n"
            "                                       [--dump-status <file>] [--timeout-ms <ms>]\n"
            "                                       [--mock] [--json]\n"
            "  xring-vpu-vcmd-ctl encode-h264-frame --in <in.nv12> --out <out.h264>\n"
            "                                       --width <w> --height <h> [--qp <0..51>]\n"
            "                                       [--abi <auto|48|64|64-jmp>]\n"
            "                                       [--lu-stride <n>] [--ch-stride <n>] [--ab-half-ch-stride]\n"
            "                                       [--strm-buf-bytes <n>] [--ref-ds-stride <n>]\n"
            "                                       [--strm-swap <0..15>] [--pic-swap <0..15>] [--roi-swap <0..15>]\n"
            "                                       [--strm-mode <0|1>] [--max-trb <0..3>]\n"
            "                                       [--no-nal-size-write] [--height-align16 | --no-height-align16]\n"
            "                                       [--dev <chardev>] [--vdec-dev <chardev>]\n"
            "                                       [--memmap-dev <chardev>] [--heap <chardev>]\n"
            "                                       [--verify-loopback] [--dump-regs <file>]\n"
            "                                       [--dump-status <file>] [--timeout-ms <ms>]\n"
            "                                       [--mock] [--mock-abi <dual|48|64>] [--json]\n"
            "  xring-vpu-vcmd-ctl encode-hevc-frame --in <in.nv12|p010> --out <out.h265>\n"
            "                                       --width <w> --height <h> [--qp <0..51>]\n"
            "                                       [--fmt <nv12|nv21|p010|p010-vu>]\n"
            "                                       [--hdr <none|sdr|hdr10|hlg|vivid|vivid-hlg>]\n"
            "                                       [--full-range] [--max-cll <n>] [--max-fall <n>]\n"
            "                                       [--max-lum <n>] [--min-lum <n>]\n"
            "                                       [--abi <auto|48|64|64-jmp>]\n"
            "                                       [--lu-stride <bytes>] [--ch-stride <bytes>]\n"
            "                                       [--strm-buf-bytes <n>] [--ref-ds-stride <n>]\n"
            "                                       [--strm-swap <0..15>] [--pic-swap <0..15>] [--roi-swap <0..15>]\n"
            "                                       [--strm-mode <0|1>] [--no-nal-size-write] [--disable-deblock]\n"
            "                                       [--ab-p010-byte-stride] [--ab-r193-bit3] [--ab-swreg194-h264] [--ab-tmp-coeff-zero | --ab-bind-tmp-coeff]\n"
            "                                       [--ab-swreg118-legacy] [--ab-swreg320-clamp | --ab-swreg320-raw7]\n"
            "                                       [--ab-swreg261-tilew] [--ab-swreg224-zero] [--ab-swreg213-zero | --ab-swreg213-auto]\n"
            "                                       [--ab-r4-trb32] [--ab-sao] [--depth-intra <0..4>] [--depth-inter <0..4>]\n"
            "                                       [--ab-ds-a16] [--ab-clk-format <0..7>]\n"
            "                                       [--nal-type <idr-w-radl|idr-n-lp|cra>] [--ab-pframe-dryrun]\n"
            "                                       [--dev <chardev>] [--vdec-dev <chardev>]\n"
            "                                       [--memmap-dev <chardev>] [--heap <chardev>]\n"
            "                                       [--verify-loopback] [--dump-regs <file>]\n"
            "                                       [--dump-status <file>] [--timeout-ms <ms>]\n"
            "                                       [--mock] [--mock-abi <dual|48|64>] [--json]\n"
            "  xring-vpu-vcmd-ctl probe-venc-gate [--dev <chardev>] [--abi <auto|48|64|64-jmp>]\n"
            "                                     [--inject-bus-error --i-understand-fault-test]\n"
            "                                     [--timeout-ms <ms>] [--mock]\n"
            "                                     [--mock-abi <dual|48|64>] [--json]\n",
            xring_vpu_version_string());
}

static bool parse_u64_strict(const char *s, int base, uint64_t *out)
{
    char *end = NULL;
    unsigned long long val;

    if (!s || s[0] == '\0' || !out)
        return false;
    if (s[0] == '-' || s[0] == '+' || (unsigned char)s[0] <= 0x20u)
        return false;
    errno = 0;
    val = strtoull(s, &end, base);
    if (errno != 0 || !end || *end != '\0')
        return false;
    *out = (uint64_t)val;
    return true;
}

static bool parse_u32_strict(const char *s, int base, uint32_t *out)
{
    uint64_t v = 0u;
    if (!parse_u64_strict(s, base, &v) || v > UINT32_MAX)
        return false;
    *out = (uint32_t)v;
    return true;
}

static bool parse_pixfmt(const char *s, enum xring_vpu_pixfmt *out)
{
    if (!s || !out)
        return false;
    if (strcmp(s, "nv12") == 0) {
        *out = XRING_VPU_FMT_NV12;
        return true;
    }
    if (strcmp(s, "p010") == 0) {
        *out = XRING_VPU_FMT_P010;
        return true;
    }
    return false;
}

static bool parse_codec(const char *s, enum xring_vpu_dec_codec *out)
{
    if (!s || !out)
        return false;
    if (strcmp(s, "h264") == 0) { *out = XRING_VPU_CODEC_H264; return true; }
    if (strcmp(s, "hevc") == 0) { *out = XRING_VPU_CODEC_HEVC; return true; }
    if (strcmp(s, "vp9")  == 0) { *out = XRING_VPU_CODEC_VP9;  return true; }
    if (strcmp(s, "av1")  == 0) { *out = XRING_VPU_CODEC_AV1;  return true; }
    return false;
}

static const char *need_opt_val(int argc, char **argv, int *idx, const char *flag)
{
    if (*idx + 1 >= argc || argv[*idx + 1][0] == '\0') {
        fprintf(stderr, "error: %s requires a non-empty argument\n", flag);
        return NULL;
    }
    (*idx)++;
    return argv[*idx];
}

/* Minimal virtual device used strictly inside --self-test. */
struct st_mock_dev {
    uint32_t regbuf[XRING_VPU_VDEC_REGBUF_POOL_SIZE / 4u];
    uint32_t reserve_calls;
    uint32_t link_run_calls;
    uint32_t wait_calls;
    uint32_t release_calls;
    uint16_t next_id;
    bool block_on_wait;
    uint32_t wait_exe_status;
};

static int st_open(void *ctx, const char *path)
{
    (void)ctx;
    (void)path;
    return 42;
}

static int st_close(void *ctx, int fd)
{
    (void)ctx;
    return (fd == 42) ? 0 : -EBADF;
}

static int st_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    struct st_mock_dev *m = (struct st_mock_dev *)ctx;
    if (fd != 42 || !m)
        return -EBADF;
    if (req == XRING_VPU_IOC_GET_CMDBUF_PARAM) {
        struct xring_vpu_cmdbuf_mem_param *mp = (struct xring_vpu_cmdbuf_mem_param *)arg;
        memset(mp, 0, sizeof(*mp));
        mp->cmdbuf_total_size = XRING_VPU_VDEC_CMDBUF_POOL_SIZE;
        mp->cmdbuf_unit_size = XRING_VPU_VDEC_SLOT_BYTES;
        mp->status_cmdbuf_total_size = XRING_VPU_VDEC_STATUS_POOL_SIZE;
        mp->status_cmdbuf_unit_size = XRING_VPU_VDEC_SLOT_BYTES;
        mp->vcmd_regbuf_total_size = XRING_VPU_VDEC_REGBUF_POOL_SIZE;
        mp->vcmd_regbuf_unit_size = 4096u;
        return 0;
    }
    if (req == XRING_VPU_IOC_GET_VCMD_PARAM) {
        struct xring_vpu_vcmd_config_param *cp = (struct xring_vpu_vcmd_config_param *)arg;
        cp->vcmd_core_num = 1u;
        cp->submodule_main_addr = XRING_VPU_VDEC_MAIN_OFF;
        cp->submodule_dec400_addr = XRING_VPU_SUBMOD_NONE;
        cp->submodule_mmu_addr = XRING_VPU_SUBMOD_NONE;
        cp->submodule_mmu_write_addr = XRING_VPU_SUBMOD_NONE;
        cp->submodule_axife_addr = XRING_VPU_VDEC_AXIFE_OFF;
        cp->vcmd_hw_version_id = XRING_VPU_VCMD_HW_VER_1_5_0;
        return 0;
    }
    if (req == XRING_VPU_IOC_RESERVE_CMDBUF) {
        struct xring_vpu_vcmd_exchange_param *ex = (struct xring_vpu_vcmd_exchange_param *)arg;
        m->reserve_calls++;
        ex->cmdbuf_id = m->next_id++;
        return 0;
    }
    if (req == XRING_VPU_IOC_LINK_RUN_CMDBUF) {
        m->link_run_calls++;
        return 0;
    }
    if (req == XRING_VPU_IOC_WAIT_CMDBUF) {
        struct xring_vpu_vcmd_wait_cmdbuf *wt = (struct xring_vpu_vcmd_wait_cmdbuf *)arg;
        m->wait_calls++;
        if (m->block_on_wait) {
            (void)pause();
            return -EINTR;
        }
        wt->exe_status = m->wait_exe_status;
        return 0;
    }
    if (req == XRING_VPU_IOC_RELEASE_CMDBUF) {
        m->release_calls++;
        return 0;
    }
    if (req == XRING_VPU_IOC_RELEASE_OWNER)
        return 0;
    return -ENOTTY;
}

static int st_read_reg(void *ctx, int fd, uint32_t off, uint32_t *out)
{
    struct st_mock_dev *m = (struct st_mock_dev *)ctx;
    if (fd != 42 || !m || (off & 3u) != 0u || off >= XRING_VPU_VDEC_REGBUF_POOL_SIZE)
        return -EINVAL;
    *out = m->regbuf[off >> 2];
    return 0;
}

static int st_read_reg_tctx(void *ctx, int fd, uint32_t off, uint32_t *out)
{
    struct submit_timeout_ctx *tctx = (struct submit_timeout_ctx *)ctx;
    return st_read_reg(tctx ? tctx->orig_user_ctx : NULL, fd, off, out);
}

static int st_write_cmd(void *ctx, int fd, uint16_t id, const uint32_t *w, size_t n)
{
    (void)ctx;
    (void)id;
    return (fd == 42 && w && n > 0u) ? 0 : -EINVAL;
}

static int cmd_self_test(bool json)
{
    uint32_t words[VCMD_WORK_WORDS];
    uint8_t raw[VCMD_WORK_WORDS * 4u];
    uint32_t rt_words[VCMD_WORK_WORDS];
    struct xring_vpu_vcmd_builder b;
    struct xring_vpu_vcmd_stats stats;
    struct st_mock_dev mock;
    struct xring_vpu_dev_ops ops;
    struct xring_vpu_session sess;
    uint32_t checks = 0u;
    int prof;

    /* 1. Verify all 7 golden profiles build, serialize, deserialize, validate with 0 drift. */
    for (prof = 0; prof < (int)XRING_VPU_GOLDEN_MAX; prof++) {
        struct xring_vpu_ppu0_user_cfg ppu0;
        uint8_t vui[32];
        size_t vui_len = 0u;
        size_t raw_len = 0u;
        size_t rt_len = 0u;
        uint8_t raw2[VCMD_WORK_WORDS * 4u];
        size_t raw2_len = 0u;

        if (xring_vpu_vcmd_init(&b, words, VCMD_WORK_WORDS) != 0)
            return 1;
        if (xring_vpu_build_golden_profile((enum xring_vpu_golden_profile)prof,
                                           prof == XRING_VPU_GOLDEN_AV1_1080X1920,
                                           false, &b, &ppu0, vui, sizeof(vui), &vui_len) != 0)
            return 1;
        if (xring_vpu_vcmd_to_le_bytes(&b, raw, sizeof(raw), &raw_len) != 0)
            return 1;
        if (xring_vpu_vcmd_from_le_bytes(raw, raw_len, rt_words, VCMD_WORK_WORDS, &rt_len) != 0)
            return 1;
        if (xring_vpu_vcmd_validate_stream(
                rt_words, rt_len,
                XRING_VCMD_VAL_REQUIRE_END | XRING_VCMD_VAL_REQUIRE_ZERO_PAD |
                    XRING_VCMD_VAL_STRICT_IOVA,
                &stats) != 0)
            return 1;
        b.words = rt_words;
        b.len_words = rt_len;
        if (xring_vpu_vcmd_to_le_bytes(&b, raw2, sizeof(raw2), &raw2_len) != 0)
            return 1;
        if (xring_vpu_vcmd_diff_bytes(raw, raw_len, raw2, raw2_len, NULL) != 0u)
            return 1;
        if (prof <= XRING_VPU_GOLDEN_AV1_1080X1920 &&
            xring_vpu_ppu0_user_cfg_validate(&ppu0) != 0)
            return 1;
        if (prof >= XRING_VPU_GOLDEN_VENC_H264_BT709) {
            uint8_t pri = 0u, trc = 0u, mat = 0u;
            bool full = true;
            if (xring_vpu_vui_parse_bt709(vui, vui_len,
                                          prof == XRING_VPU_GOLDEN_VENC_HEVC_BT709,
                                          &pri, &trc, &mat, &full) != 0 ||
                pri != 1u || trc != 1u || mat != 1u || full)
                return 1;
        }
        checks++;
    }

    /* 2. Verify R3.7 non-128B strides: 1440x810 -> 1536 (1880064B), 1080x1920 -> 1152 (3317760B). */
    {
        struct xring_vpu_pp0_params p;
        struct xring_vpu_pp0_layout lay;
        memset(&p, 0, sizeof(p));
        p.width = 1440u; p.height = 810u; p.format = XRING_VPU_FMT_NV12;
        if (xring_vpu_pp0_calc_layout(&p, &lay) != 0 ||
            lay.ystride != 1536u || lay.total_bytes != 1880064u || lay.stride_user != 1u)
            return 1;
        p.width = 1080u; p.height = 1920u;
        if (xring_vpu_pp0_calc_layout(&p, &lay) != 0 ||
            lay.ystride != 1152u || lay.total_bytes != 3317760u || lay.stride_user != 1u)
            return 1;
        checks += 2u;
    }

    /* 3. Verify virtual session accepts 0x1fde and Fail-Closes on 0x7d7d7d7d / 0x4d454144. */
    memset(&mock, 0, sizeof(mock));
    mock.regbuf[XRING_VPU_VDEC_MAIN_OFF >> 2] = 0x90010000u;
    mock.regbuf[(XRING_VPU_VDEC_MAIN_OFF + XRING_VPU_HW_BUILD_ID_OFF) >> 2] =
        XRING_VPU_HW_BUILD_ID_VC9000D;
    memset(&ops, 0, sizeof(ops));
    ops.open_fn = st_open;
    ops.close_fn = st_close;
    ops.ioctl_fn = st_ioctl;
    ops.read_regbuf_fn = st_read_reg;
    ops.write_cmdbuf_fn = st_write_cmd;
    ops.user_ctx = &mock;

    if (xring_vpu_session_init(&sess, &ops, 0x1234ULL) != 0)
        return 1;
    if (xring_vpu_session_open(&sess, "/dev/virtual_vdec", XRING_VCMD_MOD_DECODER, NULL) != 0) {
        xring_vpu_session_destroy(&sess);
        return 1;
    }
    if (xring_vpu_vcmd_init(&b, words, VCMD_WORK_WORDS) != 0 ||
        xring_vpu_build_golden_profile(XRING_VPU_GOLDEN_H264_1080P, false, false,
                                       &b, NULL, NULL, 0u, NULL) != 0) {
        xring_vpu_session_destroy(&sess);
        return 1;
    }
    {
        uint32_t exe = 99u;
        if (xring_vpu_session_submit_and_wait(&sess, b.words, b.len_words, 0u, 0u, &exe) != 0 ||
            exe != XRING_VCMD_EXE_OK || mock.link_run_calls != 1u) {
            xring_vpu_session_destroy(&sess);
            return 1;
        }
        /* Inject 0x7d7d7d7d poison mid-session: ZERO extra DMA submits permitted! */
        mock.regbuf[(XRING_VPU_VDEC_MAIN_OFF + XRING_VPU_HW_BUILD_ID_OFF) >> 2] =
            XRING_VPU_HW_BUILD_ID_POISON_7D;
        if (xring_vpu_session_submit_and_wait(&sess, b.words, b.len_words, 0u, 0u, &exe) == 0 ||
            mock.reserve_calls != 1u || mock.link_run_calls != 1u ||
            xring_vpu_session_state(&sess) != XRING_VPU_DEV_POISONED) {
            xring_vpu_session_destroy(&sess);
            return 1;
        }
        checks += 2u;
    }
    xring_vpu_session_destroy(&sess);

    /* Reject 0x4d454144 at open() time. */
    mock.regbuf[(XRING_VPU_VDEC_MAIN_OFF + XRING_VPU_HW_BUILD_ID_OFF) >> 2] =
        XRING_VPU_HW_BUILD_ID_POISON_MEAD;
    if (xring_vpu_session_init(&sess, &ops, 0x5678ULL) != 0)
        return 1;
    if (xring_vpu_session_open(&sess, "/dev/virtual_vdec", XRING_VCMD_MOD_DECODER, NULL) == 0 ||
        xring_vpu_session_state(&sess) != XRING_VPU_DEV_POISONED) {
        xring_vpu_session_destroy(&sess);
        return 1;
    }
    xring_vpu_session_destroy(&sess);
    checks++;

    /* 4. Verify VCMD v1.5.0 noop probe builder, POSIX mmap writer hook & SIGALRM WAIT timeout. */
    {
        struct xring_vpu_dev_ops pops;
        struct xring_vpu_dev_ops tops;
        struct submit_timeout_ctx tctx;
        uint32_t exe = 99u;
        xring_vpu_posix_dev_ops(&pops);
        if (!pops.read_regbuf_fn || !pops.write_cmdbuf_fn)
            return 1;
        if (xring_vpu_vcmd_init(&b, words, VCMD_WORK_WORDS) != 0 ||
            xring_vpu_vcmd_build_noop_v150(&b, UINT64_C(0x000000018F000000)) != 0 ||
            b.len_words != 12u ||
            xring_vpu_vcmd_verify_kernel_v150_framing(b.words, b.len_words, true) != 0)
            return 1;
        mock.regbuf[(XRING_VPU_VDEC_MAIN_OFF + XRING_VPU_HW_BUILD_ID_OFF) >> 2] =
            XRING_VPU_HW_BUILD_ID_VC9000D;
        mock.block_on_wait = false;
        mock.wait_exe_status = XRING_VCMD_EXE_OK;
        if (xring_vpu_session_init(&sess, &ops, 0xABCDULL) != 0)
            return 1;
        if (xring_vpu_session_open(&sess, "/dev/virtual_vdec", XRING_VCMD_MOD_DECODER, NULL) != 0 ||
            xring_vpu_session_submit_and_wait(&sess, b.words, b.len_words, 0u, 0u, &exe) != 0 ||
            exe != XRING_VCMD_EXE_OK) {
            xring_vpu_session_destroy(&sess);
            return 1;
        }
        xring_vpu_session_destroy(&sess);

        /* Verify real one-shot SIGALRM wakes blocking WAIT with -ETIMEDOUT, 1 call, 0 premature release. */
        memset(&tctx, 0, sizeof(tctx));
        tctx.orig_ioctl_fn = st_ioctl;
        tctx.orig_user_ctx = &mock;
        tctx.timeout_ms = 20u;
        mock.block_on_wait = true;
        mock.wait_calls = 0u;
        mock.release_calls = 0u;
        tops = ops;
        tops.ioctl_fn = submit_ioctl_timeout_wrap;
        tops.read_regbuf_fn = st_read_reg_tctx;
        tops.user_ctx = &tctx;
        if (xring_vpu_session_init(&sess, &tops, 0u) != 0)
            return 1;
        if (xring_vpu_session_open(&sess, "/dev/virtual_vdec", XRING_VCMD_MOD_DECODER, NULL) != 0 ||
            xring_vpu_session_submit_and_wait(&sess, b.words, b.len_words, 0u, 0u, &exe) != -ETIMEDOUT ||
            !tctx.wait_timed_out || mock.wait_calls != 1u || mock.release_calls != 0u ||
            xring_vpu_session_state(&sess) != XRING_VPU_DEV_FAULT) {
            xring_vpu_session_destroy(&sess);
            return 1;
        }
        xring_vpu_session_destroy(&sess);

        /* Verify completed WAIT returning BUSERR is reported as -EIO (never masked as -ETIMEDOUT). */
        tctx.wait_timed_out = false;
        mock.block_on_wait = false;
        mock.wait_exe_status = XRING_VCMD_EXE_BUSERR;
        mock.release_calls = 0u;
        if (xring_vpu_session_init(&sess, &tops, 0u) != 0)
            return 1;
        if (xring_vpu_session_open(&sess, "/dev/virtual_vdec", XRING_VCMD_MOD_DECODER, NULL) != 0 ||
            xring_vpu_session_submit_and_wait(&sess, b.words, b.len_words, 0u, 0u, &exe) != -EIO ||
            exe != XRING_VCMD_EXE_BUSERR || tctx.wait_timed_out || mock.release_calls != 1u ||
            xring_vpu_session_state(&sess) != XRING_VPU_DEV_FAULT) {
            xring_vpu_session_destroy(&sess);
            return 1;
        }
        xring_vpu_session_destroy(&sess);
        checks += 4u;
    }

    /* 5. Verify H.264 Baseline IDR parser + VC9000D VCMD + Mock VDEC & WAIT-fail rule. */
    {
        uint8_t h264_buf[256];
        size_t h264_len = 0u;
        uint8_t *nv12 = NULL;
        size_t nv12_len = 0u;
        struct xring_vpu_h264_decode_opts dopts;
        struct xring_vpu_h264_decode_result dres;
        struct xring_vpu_nv12_diff diff;
        struct xring_vpu_h264_mock_vdec mv;
        struct xring_vpu_dev_ops mdev;
        struct xring_vpu_dmabuf_ops mdma;
        xring_vpu_read_status_fn msfn = NULL;
        void *msctx = NULL;

        if (xring_vpu_h264_synth_test_idr(64u, 64u, h264_buf, sizeof(h264_buf), &h264_len) != 0)
            return 1;
        memset(&dopts, 0, sizeof(dopts));
        dopts.mock_mode = true;
        if (xring_vpu_h264_decode_idr_frame(h264_buf, h264_len, &dopts,
                                            &nv12, &nv12_len, &dres) != 0)
            return 1;
        if (!nv12 || nv12_len != 6144u || !dres.mock_audit_passed || !dres.dec_rdy_int ||
            dres.vcmd_word_count != XRING_VPU_H264_IDR_VCMD_WORDS ||
            dres.aux_qtable_iova == 0u ||
            dres.diff_mv_iova == 0u || dres.strm_status_iova == 0u ||
            dres.qp_out_iova == 0u || dres.pp0_lanczos_iova == 0u ||
            xring_vpu_nv12_compare(nv12, nv12, 64u, 64u, &diff) != 0 || !diff.exact_match) {
            free(nv12);
            return 1;
        }
        free(nv12);
        nv12 = NULL;

        /* Fault injection: WAIT returns -EPERM -> ZERO premature RELEASE_CMDBUF + 0 DMA leaks! */
        if (xring_vpu_h264_mock_vdec_init(&mv) != 0)
            return 1;
        mv.inject_wait_rc = -EPERM;
        xring_vpu_h264_mock_vdec_get_ops(&mv, &mdev, &msfn, &msctx, &mdma);
        memset(&dopts, 0, sizeof(dopts));
        dopts.mock_mode = true;
        dopts.dev_ops = &mdev;
        dopts.read_status_fn = msfn;
        dopts.status_ctx = msctx;
        dopts.dmabuf_ops = &mdma;
        if (xring_vpu_h264_decode_idr_frame(h264_buf, h264_len, &dopts,
                                            &nv12, &nv12_len, &dres) != -EPERM ||
            nv12 != NULL || mv.wait_count != 1u || mv.release_count != 0u ||
            mv.alloc_count != 9u || mv.free_count != 9u) {
            free(nv12);
            xring_vpu_h264_mock_vdec_destroy(&mv);
            return 1;
        }
        xring_vpu_h264_mock_vdec_destroy(&mv);

        /* Verify CABAC init table generator & multi-frame stream API on single IDR. */
        {
            uint8_t cabac_tbl[XRING_VPU_H264_QTABLE_CABAC_BYTES];
            struct xring_vpu_h264_stream_result *sres =
                (struct xring_vpu_h264_stream_result *)calloc(1u, sizeof(*sres));
            if (!sres)
                return 1;
            memset(&dopts, 0, sizeof(dopts));
            dopts.mock_mode = true;
            if (xring_vpu_h264_fill_cabac_table(cabac_tbl, sizeof(cabac_tbl)) != 0 ||
                xring_vpu_h264_decode_stream(h264_buf, h264_len, &dopts,
                                             &nv12, &nv12_len, sres) != 0 ||
                !nv12 || nv12_len != 6144u || sres->frames_decoded != 1u ||
                !sres->all_mock_audits_passed || sres->min_mock_verified_regs < 80u) {
                free(nv12);
                free(sres);
                return 1;
            }
            free(nv12);
            nv12 = NULL;
            free(sres);
        }
        checks += 4u;
    }

    /* 6. Verify HEVC Main (8-bit NV12) + Main10 (10-bit P010 + cut_8bits) & WAIT-fail rule. */
    {
        uint8_t h265_buf[256];
        size_t h265_len = 0u;
        uint8_t *pix = NULL;
        size_t pix_len = 0u;
        struct xring_vpu_hevc_decode_opts hopts;
        struct xring_vpu_hevc_decode_result hres;
        struct xring_vpu_nv12_diff ndiff;
        struct xring_vpu_p010_diff pdiff;
        struct xring_vpu_hevc_mock_vdec *hmv;
        struct xring_vpu_dev_ops mdev;
        struct xring_vpu_dmabuf_ops mdma;
        xring_vpu_read_status_fn msfn = NULL;
        void *msctx = NULL;

        /* Main 8-bit NV12 */
        if (xring_vpu_hevc_synth_test_idr(64u, 64u, false, h265_buf, sizeof(h265_buf), &h265_len) != 0)
            return 1;
        memset(&hopts, 0, sizeof(hopts));
        hopts.mock_mode = true;
        if (xring_vpu_hevc_decode_frame(h265_buf, h265_len, &hopts, &pix, &pix_len, &hres) != 0 ||
            !pix || pix_len != 6144u || !hres.mock_audit_passed || !hres.dec_rdy_int ||
            hres.out_fmt != XRING_VPU_HEVC_OUT_NV12 || hres.swreg2 != 0x00003400u ||
            hres.swreg3 != 0x6000110Cu || hres.swreg10 != 0x00021000u ||
            hres.swreg314 != 0x01000100u || hres.swreg384 != 0x080C0004u ||
            hres.misc_tile_iova == 0u || hres.misc_sl_iova == 0u ||
            xring_vpu_nv12_compare(pix, pix, 64u, 64u, &ndiff) != 0 || !ndiff.exact_match) {
            free(pix);
            return 1;
        }
        free(pix);
        pix = NULL;

        /* Main10 10-bit P010LE (packed 384B internal tiled stride + fmt=1) */
        if (xring_vpu_hevc_synth_test_idr(64u, 64u, true, h265_buf, sizeof(h265_buf), &h265_len) != 0)
            return 1;
        memset(&hopts, 0, sizeof(hopts));
        hopts.mock_mode = true;
        if (xring_vpu_hevc_decode_frame(h265_buf, h265_len, &hopts, &pix, &pix_len, &hres) != 0 ||
            !pix || pix_len != 12288u || !hres.mock_audit_passed || !hres.dec_rdy_int ||
            hres.out_fmt != XRING_VPU_HEVC_OUT_P010 || hres.swreg8 != 0x000100A0u ||
            hres.swreg314 != 0x01800180u || hres.swreg384 != 0x08040004u ||
            hres.swreg391 != 0x00800080u || hres.p010_low6_nonzero != 0u ||
            xring_vpu_p010_compare(pix, pix, 64u, 64u, &pdiff) != 0 || !pdiff.exact_match) {
            free(pix);
            return 1;
        }
        free(pix);
        pix = NULL;

        /* Main10 10-bit cut_8bits -> NV12 */
        memset(&hopts, 0, sizeof(hopts));
        hopts.mock_mode = true;
        hopts.out_fmt = XRING_VPU_HEVC_OUT_NV12;
        if (xring_vpu_hevc_decode_frame(h265_buf, h265_len, &hopts, &pix, &pix_len, &hres) != 0 ||
            !pix || pix_len != 6144u || !hres.cut_8bits ||
            hres.swreg314 != 0x01800180u || hres.swreg384 != 0x080C0004u) {
            free(pix);
            return 1;
        }
        free(pix);
        pix = NULL;

        /* WAIT fault injection -> ZERO premature RELEASE_CMDBUF + 8/8 DMA freed */
        hmv = (struct xring_vpu_hevc_mock_vdec *)calloc(1u, sizeof(*hmv));
        if (!hmv || xring_vpu_hevc_mock_vdec_init(hmv) != 0) {
            free(hmv);
            return 1;
        }
        hmv->inject_wait_rc = -EPERM;
        xring_vpu_hevc_mock_vdec_get_ops(hmv, &mdev, &msfn, &msctx, &mdma);
        memset(&hopts, 0, sizeof(hopts));
        hopts.mock_mode = true;
        hopts.dev_ops = &mdev;
        hopts.read_status_fn = msfn;
        hopts.status_ctx = msctx;
        hopts.dmabuf_ops = &mdma;
        if (xring_vpu_hevc_decode_frame(h265_buf, h265_len, &hopts, &pix, &pix_len, &hres) != -EPERM ||
            pix != NULL || hmv->wait_count != 1u || hmv->release_count != 0u ||
            hmv->alloc_count != 8u || hmv->free_count != 8u) {
            free(pix);
            xring_vpu_hevc_mock_vdec_destroy(hmv);
            free(hmv);
            return 1;
        }
        xring_vpu_hevc_mock_vdec_destroy(hmv);
        free(hmv);
        checks += 4u;
    }

    /* Self-test VC9000E (0x40e28000) H.264 8-bit NV12 IDR encoder + dual-ABI + loopback + #282 gate. */
    {
        static const uint8_t exp_sps[11] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x67u, 0x42u, 0xC0u, 0x0Au, 0xF4u, 0x21u, 0x32u
        };
        static const uint8_t exp_pps[8] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x68u, 0xCEu, 0x3Cu, 0x80u
        };
        struct xring_vpu_h264_enc_params ep;
        struct xring_vpu_h264_encode_opts eopts;
        struct xring_vpu_h264_encode_result *eres =
            (struct xring_vpu_h264_encode_result *)calloc(1u, sizeof(*eres));
        struct xring_vpu_h264_mock_venc *emv = NULL;
        struct xring_vpu_dev_ops edev;
        struct xring_vpu_dmabuf_ops edma;
        xring_vpu_read_status_fn esfn = NULL;
        void *esctx = NULL;
        uint8_t *nv12 = (uint8_t *)malloc(6144u);
        size_t nv12_len = 0u;
        uint8_t *h264 = NULL;
        size_t h264_len = 0u;
        struct xring_vpu_venc_gate_probe_opts gopts;
        struct xring_vpu_venc_gate_probe_result gres;

        if (!eres || !nv12 ||
            xring_vpu_h264_enc_synth_nv12_pattern(64u, 64u, 0u, nv12, 6144u, &nv12_len) != 0 ||
            nv12_len != 6144u) {
            free(eres);
            free(nv12);
            return 1;
        }

        /* 1) 64x64 QP=26 48B ABI + exact SPS/PPS + loopback into VC9000D H.264 decoder */
        xring_vpu_h264_enc_params_default(&ep, 64u, 64u, 26u);
        memset(&eopts, 0, sizeof(eopts));
        eopts.mock_mode = true;
        eopts.abi_mode = XRING_VPU_VENC_ABI_AUTO;
        eopts.verify_loopback = true;
        if (xring_vpu_h264_encode_idr_frame(nv12, nv12_len, &ep, &eopts,
                                            &h264, &h264_len, eres) != 0 ||
            !h264 || eres->sps_bytes != 11u || eres->pps_bytes != 8u ||
            memcmp(eres->sps_pps_buf, exp_sps, 11u) != 0 ||
            memcmp(eres->sps_pps_buf + 11u, exp_pps, 8u) != 0 ||
            eres->abi_used != XRING_VPU_VENC_ABI_LEGACY_48B ||
            eres->vcmd_word_count != XRING_VPU_H264_ENC_VCMD_END_WORDS ||
            !eres->mock_audit_passed || !eres->loopback_passed ||
            eres->dmabufs_allocated != 10u || eres->dmabufs_freed != 10u) {
            free(h264);
            free(eres);
            free(nv12);
            return 1;
        }
        free(h264);
        h264 = NULL;

        /* 2) OS4 64B JMP ABI (562 words) + 0x100 task freezer retry */
        emv = (struct xring_vpu_h264_mock_venc *)calloc(1u, sizeof(*emv));
        if (!emv || xring_vpu_h264_mock_venc_init(emv) != 0) {
            free(emv);
            free(eres);
            free(nv12);
            return 1;
        }
        emv->inject_freezer_retries = 2u;
        xring_vpu_h264_mock_venc_get_ops(emv, &edev, &esfn, &esctx, &edma);
        memset(&eopts, 0, sizeof(eopts));
        eopts.mock_mode = true;
        eopts.abi_mode = XRING_VPU_VENC_ABI_OS4_64B_JMP;
        eopts.dev_ops = &edev;
        eopts.read_status_fn = esfn;
        eopts.status_ctx = esctx;
        eopts.dmabuf_ops = &edma;
        if (xring_vpu_h264_encode_idr_frame(nv12, nv12_len, &ep, &eopts,
                                            &h264, &h264_len, eres) != 0 ||
            !h264 || eres->vcmd_word_count != XRING_VPU_H264_ENC_VCMD_JMP_150_WORDS ||
            eres->freezer_retries != 2u || emv->alloc_count != 10u || emv->free_count != 10u) {
            free(h264);
            xring_vpu_h264_mock_venc_destroy(emv);
            free(emv);
            free(eres);
            free(nv12);
            return 1;
        }
        free(h264);
        h264 = NULL;
        xring_vpu_h264_mock_venc_destroy(emv);
        free(emv);

        /* 3) 320x240 QP=22 encode + loopback */
        {
            size_t sz320 = 320u * 240u * 3u / 2u;
            uint8_t *nv320 = (uint8_t *)malloc(sz320);
            size_t got320 = 0u;
            if (!nv320 ||
                xring_vpu_h264_enc_synth_nv12_pattern(320u, 240u, 2u, nv320, sz320, &got320) != 0) {
                free(nv320);
                free(eres);
                free(nv12);
                return 1;
            }
            xring_vpu_h264_enc_params_default(&ep, 320u, 240u, 22u);
            memset(&eopts, 0, sizeof(eopts));
            eopts.mock_mode = true;
            eopts.mock_kernel_abi = XRING_VPU_VENC_MOCK_KERNEL_OS4_64B;
            eopts.abi_mode = XRING_VPU_VENC_ABI_AUTO;
            eopts.verify_loopback = true;
            if (xring_vpu_h264_encode_idr_frame(nv320, got320, &ep, &eopts,
                                                &h264, &h264_len, eres) != 0 ||
                !h264 || eres->abi_used != XRING_VPU_VENC_ABI_OS4_64B ||
                !eres->loopback_passed || eres->loopback_out_width != 320u ||
                eres->loopback_out_height != 240u) {
                free(h264);
                free(nv320);
                free(eres);
                free(nv12);
                return 1;
            }
            free(h264);
            free(nv320);
        }

        /* 4) #282 mock bus_error (0x008) IRQ storm gate recovery */
        memset(&gopts, 0, sizeof(gopts));
        gopts.mock_mode = true;
        gopts.inject_bus_error = true;
        gopts.i_understand_fault_test = true;
        if (xring_vpu_venc_probe_gate(&gopts, &gres) != 0 ||
            !gres.supports_48b_abi || !gres.supports_64b_abi ||
            !gres.noop_passed || gres.bus_error_hw_inject_safe ||
            !gres.fault_test_recovered || gres.fault_irq_delta != 1u ||
            gres.fault_premature_releases != 0u) {
            free(eres);
            free(nv12);
            return 1;
        }

        free(eres);
        free(nv12);
        checks += 4u;
    }

    /* VP9 Profile 0 (8-bit NV12) + Profile 2 (10-bit P010 & cut_8bits) mock pipeline checks. */
    {
        uint8_t kf[128];
        size_t kf_len = 0u;
        uint8_t *vp9_pix = NULL;
        size_t vp9_len = 0u;
        struct xring_vpu_vp9_decode_opts vopts;
        struct xring_vpu_vp9_decode_result *vres =
            (struct xring_vpu_vp9_decode_result *)calloc(1u, sizeof(*vres));
        if (!vres)
            return 1;

        /* 1) P0 64x64 8-bit IVF keyframe -> NV12 */
        if (xring_vpu_vp9_synth_test_keyframe(64u, 64u, false, true, kf, sizeof(kf), &kf_len) != 0) {
            free(vres);
            return 1;
        }
        memset(&vopts, 0, sizeof(vopts));
        vopts.mock_mode = true;
        vopts.out_fmt = XRING_VPU_VP9_OUT_AUTO;
        if (xring_vpu_vp9_decode_frame(kf, kf_len, &vopts, &vp9_pix, &vp9_len, vres) != 0 ||
            !vp9_pix || vp9_len != 64u * 64u * 3u / 2u ||
            !vres->mock_audit_passed || !vres->dec_rdy_int ||
            vres->out_fmt != XRING_VPU_VP9_OUT_NV12 ||
            (vres->last_swreg[3] & ~XRING_VPU_VP9_SWREG3_FILT_DIS) != XRING_VPU_VP9_SWREG3_BASE ||
            vres->last_swreg[314] != 0x01000100u ||
            vres->last_swreg[297] != XRING_VPU_VP9_SWREG297_VAL ||
            vres->last_swreg[317] != XRING_VPU_VP9_SWREG317_VAL ||
            vres->tile_info_head[0] != 1u || vres->tile_info_head[1] != 1u) {
            free(vp9_pix);
            free(vres);
            return 1;
        }
        free(vp9_pix);
        vp9_pix = NULL;

        /* 2) P0 8-bit -> P010 must Fail-Closed with -ENOTSUP */
        vopts.out_fmt = XRING_VPU_VP9_OUT_P010;
        if (xring_vpu_vp9_decode_frame(kf, kf_len, &vopts, &vp9_pix, &vp9_len, vres) != -ENOTSUP ||
            vp9_pix != NULL || vp9_len != 0u) {
            free(vp9_pix);
            free(vres);
            return 1;
        }

        /* 3) P2 64x64 10-bit raw keyframe -> P010LE (low6 == 0) */
        if (xring_vpu_vp9_synth_test_keyframe(64u, 64u, true, false, kf, sizeof(kf), &kf_len) != 0) {
            free(vres);
            return 1;
        }
        vopts.out_fmt = XRING_VPU_VP9_OUT_AUTO;
        if (xring_vpu_vp9_decode_frame(kf, kf_len, &vopts, &vp9_pix, &vp9_len, vres) != 0 ||
            !vp9_pix || vp9_len != 64u * 64u * 3u ||
            !vres->mock_audit_passed || vres->out_fmt != XRING_VPU_VP9_OUT_P010 ||
            vres->p010_low6_nonzero != 0u ||
            vres->last_swreg[314] != 0x01800180u ||
            vres->last_swreg[384] != XRING_VPU_VP9_PP0_SWREG384_P010) {
            free(vp9_pix);
            free(vres);
            return 1;
        }
        free(vp9_pix);
        vp9_pix = NULL;

        /* 4) P2 10-bit -> NV12 cut_8bits */
        vopts.out_fmt = XRING_VPU_VP9_OUT_NV12;
        if (xring_vpu_vp9_decode_frame(kf, kf_len, &vopts, &vp9_pix, &vp9_len, vres) != 0 ||
            !vp9_pix || vp9_len != 64u * 64u * 3u / 2u ||
            !vres->mock_audit_passed || !vres->cut_8bits ||
            vres->last_swreg[384] != XRING_VPU_VP9_PP0_SWREG384_NV12) {
            free(vp9_pix);
            free(vres);
            return 1;
        }
        free(vp9_pix);
        free(vres);
        checks += 4u;
    }

    /* VC9000E HEVC 8-bit Main (NV12) + 10-bit Main 10 (P010 HDR Vivid) mock + loopback checks. */
    {
        struct xring_vpu_hevc_enc_params hp;
        struct xring_vpu_hevc_encode_opts hopts;
        struct xring_vpu_hevc_encode_result *hres =
            (struct xring_vpu_hevc_encode_result *)calloc(1u, sizeof(*hres));
        uint8_t *in_buf = NULL;
        size_t in_len = 0u;
        uint8_t *h265 = NULL;
        size_t h265_len = 0u;
        if (!hres)
            return 1;

        /* 1) 64x64 8-bit NV12 Main IDR + VC9000E -> VC9000D loopback */
        in_buf = (uint8_t *)malloc(64u * 64u * 3u);
        if (!in_buf) {
            free(hres);
            return 1;
        }
        if (xring_vpu_hevc_enc_synth_input_pattern(64u, 64u, XRING_VPU_HEVC_ENC_FMT_NV12,
                                                   1u, in_buf, 64u * 64u * 3u / 2u, &in_len) != 0) {
            free(in_buf);
            free(hres);
            return 1;
        }
        xring_vpu_hevc_enc_params_default(&hp, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_NV12);
        memset(&hopts, 0, sizeof(hopts));
        hopts.mock_mode = true;
        hopts.abi_mode = XRING_VPU_VENC_ABI_AUTO;
        hopts.verify_loopback = true;
        if (xring_vpu_hevc_encode_idr_frame(in_buf, in_len, &hp, &hopts,
                                            &h265, &h265_len, hres) != 0 ||
            !h265 || h265_len < 64u || !hres->mock_audit_passed ||
            hres->swreg_snapshot[2] != 0x000000F0u ||
            hres->swreg_snapshot[4] != 0x21900014u ||
            hres->swreg_snapshot[5] != 0x02004102u ||
            hres->swreg_snapshot[6] != 0x00000002u ||
            hres->swreg_snapshot[27] != 0xB1712CE0u ||
            hres->swreg_snapshot[36] != 0x00000000u ||
            hres->swreg_snapshot[38] != 0x10001000u ||
            (hres->swreg_snapshot[46] == 0u && hres->swreg_snapshot[47] == 0u) ||
            hres->swreg_snapshot[118] != 0x00C00007u ||
            hres->swreg_snapshot[121] != 0x00004000u ||
            hres->swreg_snapshot[134] != 0x00000000u ||
            hres->swreg_snapshot[135] != 0x0000000Du ||
            hres->swreg_snapshot[190] != 0x00000000u ||
            hres->swreg_snapshot[191] != 0x4C000000u ||
            hres->swreg_snapshot[193] != 0x00100101u ||
            hres->swreg_snapshot[194] != 0x00100100u ||
            hres->swreg_snapshot[202] != 0x00020002u ||
            hres->swreg_snapshot[203] != 0x00020002u ||
            hres->swreg_snapshot[207] != 0x00CC0033u ||
            hres->swreg_snapshot[208] != 0x79E01FF0u ||
            hres->swreg_snapshot[212] != 0x00100FF8u ||
            hres->swreg_snapshot[213] != 0x00003FE0u ||
            hres->swreg_snapshot[224] != 0x42800000u ||
            hres->swreg_snapshot[237] != 0x00100000u ||
            hres->swreg_snapshot[250] != 0x00000004u ||
            hres->swreg_snapshot[251] != 0x00000004u ||
            hres->swreg_snapshot[259] != 0xFFFFFFFEu ||
            hres->swreg_snapshot[261] != 0x00000400u ||
            hres->swreg_snapshot[320] != 0x00000000u ||
            hres->swreg_snapshot[350] != 0x00000000u ||
            hres->tmp_coeff_iova == 0u ||
            !hres->loopback_passed || hres->loopback_out_fmt != XRING_VPU_HEVC_OUT_NV12) {
            free(h265);
            free(in_buf);
            free(hres);
            return 1;
        }
        free(h265);
        h265 = NULL;

        /* 2) 64x64 10-bit P010 HDR Vivid (BT.2020 PQ + HDR10 + CUVA SEI) + P010 loopback */
        if (xring_vpu_hevc_enc_synth_input_pattern(64u, 64u, XRING_VPU_HEVC_ENC_FMT_P010,
                                                   2u, in_buf, 64u * 64u * 3u, &in_len) != 0) {
            free(in_buf);
            free(hres);
            return 1;
        }
        xring_vpu_hevc_enc_params_default(&hp, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_P010);
        hopts.abi_mode = XRING_VPU_VENC_ABI_OS4_64B_JMP;
        hopts.mock_kernel_abi = XRING_VPU_VENC_MOCK_KERNEL_OS4_64B;
        hopts.verify_loopback = true;
        if (xring_vpu_hevc_encode_idr_frame(in_buf, in_len, &hp, &hopts,
                                            &h265, &h265_len, hres) != 0 ||
            !h265 || hres->sei_bytes == 0u || hres->vcmd_word_count != 562u ||
            hres->swreg_snapshot[2] != 0x000000F0u ||
            hres->swreg_snapshot[4] != 0x21900014u ||
            hres->swreg_snapshot[6] != 0x00000002u ||
            hres->swreg_snapshot[36] != 0x00000002u ||
            hres->swreg_snapshot[38] != 0xA2001000u ||
            (hres->swreg_snapshot[46] == 0u && hres->swreg_snapshot[47] == 0u) ||
            hres->swreg_snapshot[118] != 0x00C00007u ||
            hres->swreg_snapshot[121] != 0x00004000u ||
            hres->swreg_snapshot[134] != 0x00000000u ||
            hres->swreg_snapshot[135] != 0x0000000Du ||
            hres->swreg_snapshot[193] != 0x00100101u ||
            hres->swreg_snapshot[194] != 0x00100100u ||
            hres->swreg_snapshot[203] != 0x00020002u ||
            hres->swreg_snapshot[208] != 0x79E01FF0u ||
            hres->swreg_snapshot[210] != 0x00040FF8u ||
            hres->swreg_snapshot[212] != 0x00140FF8u ||
            hres->swreg_snapshot[213] != 0x00003FE0u ||
            hres->swreg_snapshot[224] != 0x42800000u ||
            hres->swreg_snapshot[237] != 0x00140000u ||
            hres->swreg_snapshot[250] != 0x00000004u ||
            hres->swreg_snapshot[251] != 0x00000004u ||
            hres->swreg_snapshot[259] != 0xFFFFFFFEu ||
            hres->swreg_snapshot[261] != 0x00000400u ||
            hres->swreg_snapshot[320] != 0x00000000u ||
            hres->swreg_snapshot[350] != 0x00000000u ||
            hres->tmp_coeff_iova == 0u ||
            !hres->loopback_passed || hres->loopback_out_fmt != XRING_VPU_HEVC_OUT_P010 ||
            hres->loopback_p010_low6_nonzero != 0u) {
            free(h265);
            free(in_buf);
            free(hres);
            return 1;
        }
        free(h265);
        h265 = NULL;
        free(in_buf);
        in_buf = NULL;

        /* 3) 854x480 8-bit NV12 non-mod-8 xfill/conformance_window + 1920x1082 10-bit P010 layout */
        {
            struct xring_vpu_hevc_enc_buf_layout l854, l1082;
            xring_vpu_hevc_enc_params_default(&hp, 854u, 480u, 28u, XRING_VPU_HEVC_ENC_FMT_NV12);
            if (xring_vpu_hevc_enc_calc_buf_layout(&hp, &l854) != 0 ||
                l854.a8_width != 856u || l854.a8_height != 480u ||
                l854.xfill != 1u || l854.yfill != 0u ||
                l854.conf_win_right != 1u || l854.conf_win_bottom != 0u ||
                l854.ref_lu_stride != 3584u || l854.ref_ds_lu_stride != 896u) {
                free(hres);
                return 1;
            }
            xring_vpu_hevc_enc_params_default(&hp, 1920u, 1082u, 28u, XRING_VPU_HEVC_ENC_FMT_P010);
            if (xring_vpu_hevc_enc_calc_buf_layout(&hp, &l1082) != 0 ||
                l1082.a8_width != 1920u || l1082.a8_height != 1088u ||
                l1082.xfill != 0u || l1082.yfill != 6u ||
                l1082.conf_win_right != 0u || l1082.conf_win_bottom != 3u ||
                l1082.in_lu_byte_stride != 3840u || l1082.in_lu_reg_stride != 1920u ||
                l1082.ref_lu_stride != 9600u || l1082.ref_ds_lu_stride != 2432u) {
                free(hres);
                return 1;
            }
        }

        /* 4) 8-bit NV12 with HDR10/HDR Vivid must Fail-Closed with -ENOTSUP */
        {
            struct xring_vpu_hevc_enc_buf_layout lbad;
            xring_vpu_hevc_enc_params_default(&hp, 64u, 64u, 26u, XRING_VPU_HEVC_ENC_FMT_NV12);
            hp.hdr_mode = XRING_VPU_HEVC_HDR_VIVID_PQ;
            if (xring_vpu_hevc_enc_calc_buf_layout(&hp, &lbad) != -ENOTSUP) {
                free(hres);
                return 1;
            }
        }

        free(hres);
        checks += 4u;
    }

    /* AV1 Main Profile 0 (8-bit NV12) + 10-bit (P010LE & cut_8bits) mock pipeline checks. */
    {
        uint8_t kf[256];
        size_t kf_len = 0u;
        uint8_t *av1_pix = NULL;
        size_t av1_len = 0u;
        struct xring_vpu_av1_decode_opts aopts;
        struct xring_vpu_av1_decode_result *ares =
            (struct xring_vpu_av1_decode_result *)calloc(1u, sizeof(*ares));
        if (!ares)
            return 1;

        /* 1) Main 8-bit 64x64 IVF keyframe -> NV12 */
        if (xring_vpu_av1_synth_test_keyframe(64u, 64u, false, true, kf, sizeof(kf), &kf_len) != 0) {
            free(ares);
            return 1;
        }
        memset(&aopts, 0, sizeof(aopts));
        aopts.mock_mode = true;
        aopts.out_fmt = XRING_VPU_AV1_OUT_AUTO;
        if (xring_vpu_av1_decode_frame(kf, kf_len, &aopts, &av1_pix, &av1_len, ares) != 0 ||
            !av1_pix || av1_len != 64u * 64u * 3u / 2u ||
            !ares->mock_audit_passed || !ares->dec_rdy_int ||
            ares->out_fmt != XRING_VPU_AV1_OUT_NV12 ||
            (ares->last_swreg[3] & ~(XRING_VPU_AV1_SWREG3_SKIP_MODE | XRING_VPU_AV1_SWREG3_FILT_DIS)) !=
                (XRING_VPU_AV1_SWREG3_BASE | XRING_VPU_AV1_SWREG3_BIT3_NO_INTRABC) ||
            (ares->last_swreg[5] & 1u) != 0u ||
            (ares->last_swreg[5] & (1u << 3)) != 0u ||
            (ares->last_swreg[8] & (1u << 16)) == 0u ||
            (ares->last_swreg[9] & XRING_VPU_AV1_SWREG9_MF_NONE_MASK) != 0u ||
            ares->last_swreg[10] != 0x00020401u ||
            ((ares->last_swreg[11] >> 30) & 0x3u) != 3u ||
            ((ares->last_swreg[11] >> 27) & 0x7u) != XRING_VPU_AV1_HW_TX_SELECT ||
            ares->last_swreg[266] != XRING_VPU_AV1_SWREG266_VAL ||
            ares->last_swreg[297] != XRING_VPU_AV1_SWREG297_VAL ||
            ares->last_swreg[314] != XRING_VPU_AV1_SWREG314_VAL ||
            ares->last_swreg[317] != XRING_VPU_AV1_SWREG317_NORMAL ||
            ares->last_swreg[19] != XRING_VPU_AV1_SWREG19_LR_DISABLED ||
            (ares->last_swreg[84] == 0u && ares->last_swreg[85] == 0u) ||
            (ares->last_swreg[88] == 0u && ares->last_swreg[89] == 0u) ||
            (ares->last_swreg[90] == 0u && ares->last_swreg[91] == 0u) ||
            ares->last_swreg[94] != 0u || ares->last_swreg[95] != 0u ||
            (ares->last_swreg[178] == 0u && ares->last_swreg[179] == 0u) ||
            (ares->last_swreg[182] == 0u && ares->last_swreg[183] == 0u) ||
            (ares->last_swreg[271] == 0u && ares->last_swreg[272] == 0u) ||
            ares->tile_info_head[0] != 1u || ares->tile_info_head[1] != 1u) {
            free(av1_pix);
            free(ares);
            return 1;
        }
        free(av1_pix);
        av1_pix = NULL;

        /* 2) Main 8-bit -> P010 must Fail-Closed with -ENOTSUP */
        aopts.out_fmt = XRING_VPU_AV1_OUT_P010;
        if (xring_vpu_av1_decode_frame(kf, kf_len, &aopts, &av1_pix, &av1_len, ares) != -ENOTSUP ||
            av1_pix != NULL || av1_len != 0u) {
            free(av1_pix);
            free(ares);
            return 1;
        }

        /* 3) Main 10-bit 64x64 raw OBU keyframe -> P010LE (low6 == 0) */
        if (xring_vpu_av1_synth_test_keyframe(64u, 64u, true, false, kf, sizeof(kf), &kf_len) != 0) {
            free(ares);
            return 1;
        }
        aopts.out_fmt = XRING_VPU_AV1_OUT_AUTO;
        if (xring_vpu_av1_decode_frame(kf, kf_len, &aopts, &av1_pix, &av1_len, ares) != 0 ||
            !av1_pix || av1_len != 64u * 64u * 3u ||
            !ares->mock_audit_passed || ares->out_fmt != XRING_VPU_AV1_OUT_P010 ||
            ares->p010_low6_nonzero != 0u ||
            (ares->last_swreg[5] & 1u) != 0u ||
            (ares->last_swreg[8] & 0xF0u) != 0xA0u ||
            (ares->last_swreg[8] & (1u << 16)) == 0u ||
            (ares->last_swreg[9] & XRING_VPU_AV1_SWREG9_MF_NONE_MASK) != 0u ||
            ares->last_swreg[10] != 0x00020401u ||
            ares->last_swreg[266] != XRING_VPU_AV1_SWREG266_VAL ||
            (ares->last_swreg[84] == 0u && ares->last_swreg[85] == 0u) ||
            (ares->last_swreg[88] == 0u && ares->last_swreg[89] == 0u) ||
            (ares->last_swreg[90] == 0u && ares->last_swreg[91] == 0u) ||
            ares->last_swreg[94] != 0u || ares->last_swreg[95] != 0u ||
            (ares->last_swreg[178] == 0u && ares->last_swreg[179] == 0u) ||
            (ares->last_swreg[182] == 0u && ares->last_swreg[183] == 0u) ||
            (ares->last_swreg[271] == 0u && ares->last_swreg[272] == 0u) ||
            ares->last_swreg[314] != XRING_VPU_AV1_SWREG314_VAL ||
            ares->last_swreg[384] != XRING_VPU_AV1_PP0_SWREG384_P010) {
            free(av1_pix);
            free(ares);
            return 1;
        }
        free(av1_pix);
        av1_pix = NULL;

        /* 4) Main 10-bit -> NV12 cut_8bits */
        aopts.out_fmt = XRING_VPU_AV1_OUT_NV12;
        if (xring_vpu_av1_decode_frame(kf, kf_len, &aopts, &av1_pix, &av1_len, ares) != 0 ||
            !av1_pix || av1_len != 64u * 64u * 3u / 2u ||
            !ares->mock_audit_passed || !ares->cut_8bits ||
            ares->last_swreg[384] != XRING_VPU_AV1_PP0_SWREG384_NV12) {
            free(av1_pix);
            free(ares);
            return 1;
        }
        free(av1_pix);
        free(ares);
        checks += 4u;
    }

    if (json) {
        printf("{\"status\":\"PASS\",\"version\":\"%s\",\"checks\":%u,\"drift_bytes\":0}\n",
               xring_vpu_version_string(), checks);
    } else {
        printf("XRING_VPU_SELF_TEST_PASS version=%s checks=%u drift_bytes=0\n",
               xring_vpu_version_string(), checks);
    }
    return 0;
}

static int cmd_list_profiles(int argc, char **argv)
{
    bool json = false;
    int i;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unexpected argument '%s'\n", argv[i]);
            return 2;
        }
    }
    if (json) {
        printf("{\"profiles\":[");
        for (i = 0; i < (int)XRING_VPU_GOLDEN_MAX; i++) {
            printf("%s\"%s\"", i > 0 ? "," : "",
                   xring_vpu_golden_profile_name((enum xring_vpu_golden_profile)i));
        }
        printf("]}\n");
    } else {
        for (i = 0; i < (int)XRING_VPU_GOLDEN_MAX; i++)
            printf("%s\n", xring_vpu_golden_profile_name((enum xring_vpu_golden_profile)i));
    }
    return 0;
}

static int cmd_gen_golden(int argc, char **argv)
{
    const char *prof_name = NULL;
    const char *out_path = NULL;
    const char *ppu0_path = NULL;
    const char *vui_path = NULL;
    bool afbc = false;
    bool secure_axife = false;
    bool json = false;
    enum xring_vpu_golden_profile prof;
    uint32_t words[VCMD_WORK_WORDS];
    uint8_t raw[VCMD_WORK_WORDS * 4u];
    uint8_t vui[32];
    size_t vui_len = 0u;
    size_t raw_len = 0u;
    struct xring_vpu_vcmd_builder b;
    struct xring_vpu_ppu0_user_cfg ppu0;
    struct xring_vpu_vcmd_stats st;
    int i;
    int rc;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--profile") == 0) {
            if (prof_name) { fprintf(stderr, "error: duplicate --profile\n"); return 2; }
            prof_name = need_opt_val(argc, argv, &i, "--profile");
            if (!prof_name) return 2;
        } else if (strcmp(argv[i], "--out") == 0) {
            if (out_path) { fprintf(stderr, "error: duplicate --out\n"); return 2; }
            out_path = need_opt_val(argc, argv, &i, "--out");
            if (!out_path) return 2;
        } else if (strcmp(argv[i], "--ppu0-out") == 0) {
            if (ppu0_path) { fprintf(stderr, "error: duplicate --ppu0-out\n"); return 2; }
            ppu0_path = need_opt_val(argc, argv, &i, "--ppu0-out");
            if (!ppu0_path) return 2;
        } else if (strcmp(argv[i], "--vui-out") == 0) {
            if (vui_path) { fprintf(stderr, "error: duplicate --vui-out\n"); return 2; }
            vui_path = need_opt_val(argc, argv, &i, "--vui-out");
            if (!vui_path) return 2;
        } else if (strcmp(argv[i], "--afbc") == 0 && !afbc) {
            afbc = true;
        } else if (strcmp(argv[i], "--secure-axife") == 0 && !secure_axife) {
            secure_axife = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!prof_name || !out_path) {
        fprintf(stderr, "error: gen-golden requires --profile and --out\n");
        return 2;
    }
    if (xring_vpu_golden_profile_from_name(prof_name, &prof) != 0) {
        fprintf(stderr, "error: unknown profile '%s'\n", prof_name);
        return 2;
    }
    if (ppu0_path && prof >= XRING_VPU_GOLDEN_VENC_H264_BT709) {
        fprintf(stderr, "error: --ppu0-out is only valid for decoder profiles\n");
        return 2;
    }
    if (vui_path && prof < XRING_VPU_GOLDEN_VENC_H264_BT709) {
        fprintf(stderr, "error: --vui-out is only valid for encoder profiles\n");
        return 2;
    }

    {
        uint8_t cfg_bytes[XRING_VPU_PPU0_USER_CFG_SIZE];
        rc = xring_vpu_vcmd_init(&b, words, VCMD_WORK_WORDS);
        if (rc == 0)
            rc = xring_vpu_build_golden_profile(prof, afbc, secure_axife, &b,
                                                ppu0_path ? &ppu0 : NULL,
                                                vui, sizeof(vui), &vui_len);
        if (rc == 0)
            rc = xring_vpu_vcmd_validate_stream(
                b.words, b.len_words,
                XRING_VCMD_VAL_REQUIRE_END | XRING_VCMD_VAL_REQUIRE_ZERO_PAD |
                    XRING_VCMD_VAL_STRICT_IOVA,
                &st);
        if (rc == 0)
            rc = xring_vpu_vcmd_to_le_bytes(&b, raw, sizeof(raw), &raw_len);
        if (rc == 0 && ppu0_path)
            rc = xring_vpu_ppu0_user_cfg_to_bytes(&ppu0, cfg_bytes, sizeof(cfg_bytes));
        if (rc != 0) {
            fprintf(stderr, "error: gen-golden build failed (%d: %s)\n", rc, xring_vpu_strerror(rc));
            return 1;
        }
        rc = xring_vpu_write_file_atomic(out_path, raw, raw_len);
        if (rc != 0) {
            fprintf(stderr, "error: gen-golden failed (%d: %s)\n", rc, xring_vpu_strerror(rc));
            return 1;
        }
        if (ppu0_path) {
            rc = xring_vpu_write_file_atomic(ppu0_path, cfg_bytes, sizeof(cfg_bytes));
            if (rc != 0) {
                fprintf(stderr, "error: writing --ppu0-out failed (%d: %s)\n",
                        rc, xring_vpu_strerror(rc));
                return 1;
            }
        }
    }
    if (vui_path) {
        rc = xring_vpu_write_file_atomic(vui_path, vui, vui_len);
        if (rc != 0) {
            fprintf(stderr, "error: writing --vui-out failed (%d: %s)\n",
                    rc, xring_vpu_strerror(rc));
            return 1;
        }
    }

    if (json) {
        printf("{\"profile\":\"%s\",\"bytes\":%zu,\"words\":%zu,\"insns\":%u,"
               "\"wreg_ops\":%u,\"wreg_regs\":%u,\"vui_bytes\":%zu}\n",
               prof_name, raw_len, st.total_words, st.insn_count,
               st.wreg_count, st.wreg_total_regs, vui_len);
    } else {
        printf("profile=%s bytes=%zu words=%zu insns=%u wreg_ops=%u wreg_regs=%u\n",
               prof_name, raw_len, st.total_words, st.insn_count,
               st.wreg_count, st.wreg_total_regs);
    }
    return 0;
}

static int cmd_gen_frame(int argc, char **argv)
{
    enum xring_vpu_dec_codec codec = XRING_VPU_CODEC_H264;
    enum xring_vpu_pixfmt fmt = XRING_VPU_FMT_NV12;
    bool has_codec = false, has_w = false, has_h = false, has_fmt = false;
    bool has_stride = false, has_y = false, has_c = false, has_strm = false;
    bool has_slen = false, has_stat = false, has_main = false, has_axife = false;
    bool cut8 = false, afbc = false, sec_axife = false, json = false;
    uint32_t width = 0u, height = 0u, stride = 0u, stream_len = 65536u;
    uint32_t main_off = XRING_VPU_VDEC_MAIN_OFF, axife_off = XRING_VPU_VDEC_AXIFE_OFF;
    uint64_t y_iova = UINT64_C(0x0000000240000000);
    uint64_t c_iova = UINT64_C(0x0000000250000000);
    uint64_t strm_iova = UINT64_C(0x0000000180001000);
    uint64_t stat_iova = UINT64_C(0x000000018F000000);
    const char *out_path = NULL;
    const char *ppu0_path = NULL;
    struct xring_vpu_dec_common base;
    struct xring_vpu_vcmd_builder b;
    struct xring_vpu_ppu0_user_cfg ppu0;
    struct xring_vpu_vcmd_stats st;
    uint32_t words[VCMD_WORK_WORDS];
    uint8_t raw[VCMD_WORK_WORDS * 4u];
    size_t raw_len = 0u;
    int i, rc;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--codec") == 0) {
            const char *v;
            if (has_codec) { fprintf(stderr, "error: duplicate --codec\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--codec");
            if (!v || !parse_codec(v, &codec)) {
                fprintf(stderr, "error: invalid --codec\n");
                return 2;
            }
            has_codec = true;
        } else if (strcmp(argv[i], "--width") == 0) {
            const char *v;
            if (has_w) { fprintf(stderr, "error: duplicate --width\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--width");
            if (!v || !parse_u32_strict(v, 10, &width)) {
                fprintf(stderr, "error: invalid --width\n");
                return 2;
            }
            has_w = true;
        } else if (strcmp(argv[i], "--height") == 0) {
            const char *v;
            if (has_h) { fprintf(stderr, "error: duplicate --height\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--height");
            if (!v || !parse_u32_strict(v, 10, &height)) {
                fprintf(stderr, "error: invalid --height\n");
                return 2;
            }
            has_h = true;
        } else if (strcmp(argv[i], "--fmt") == 0) {
            const char *v;
            if (has_fmt) { fprintf(stderr, "error: duplicate --fmt\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--fmt");
            if (!v || !parse_pixfmt(v, &fmt)) {
                fprintf(stderr, "error: invalid --fmt\n");
                return 2;
            }
            has_fmt = true;
        } else if (strcmp(argv[i], "--stride") == 0) {
            const char *v;
            if (has_stride) { fprintf(stderr, "error: duplicate --stride\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--stride");
            if (!v || !parse_u32_strict(v, 10, &stride)) {
                fprintf(stderr, "error: invalid --stride\n");
                return 2;
            }
            has_stride = true;
        } else if (strcmp(argv[i], "--y-iova") == 0) {
            const char *v;
            if (has_y) { fprintf(stderr, "error: duplicate --y-iova\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--y-iova");
            if (!v || !parse_u64_strict(v, 0, &y_iova)) {
                fprintf(stderr, "error: invalid --y-iova\n");
                return 2;
            }
            has_y = true;
        } else if (strcmp(argv[i], "--c-iova") == 0) {
            const char *v;
            if (has_c) { fprintf(stderr, "error: duplicate --c-iova\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--c-iova");
            if (!v || !parse_u64_strict(v, 0, &c_iova)) {
                fprintf(stderr, "error: invalid --c-iova\n");
                return 2;
            }
            has_c = true;
        } else if (strcmp(argv[i], "--stream-iova") == 0) {
            const char *v;
            if (has_strm) { fprintf(stderr, "error: duplicate --stream-iova\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--stream-iova");
            if (!v || !parse_u64_strict(v, 0, &strm_iova)) {
                fprintf(stderr, "error: invalid --stream-iova\n");
                return 2;
            }
            has_strm = true;
        } else if (strcmp(argv[i], "--stream-len") == 0) {
            const char *v;
            if (has_slen) { fprintf(stderr, "error: duplicate --stream-len\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--stream-len");
            if (!v || !parse_u32_strict(v, 0, &stream_len)) {
                fprintf(stderr, "error: invalid --stream-len\n");
                return 2;
            }
            has_slen = true;
        } else if (strcmp(argv[i], "--status-iova") == 0) {
            const char *v;
            if (has_stat) { fprintf(stderr, "error: duplicate --status-iova\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--status-iova");
            if (!v || !parse_u64_strict(v, 0, &stat_iova)) {
                fprintf(stderr, "error: invalid --status-iova\n");
                return 2;
            }
            has_stat = true;
        } else if (strcmp(argv[i], "--main-off") == 0) {
            const char *v;
            if (has_main) { fprintf(stderr, "error: duplicate --main-off\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--main-off");
            if (!v || !parse_u32_strict(v, 0, &main_off) || main_off == 0u || main_off > 0xFFFCu) {
                fprintf(stderr, "error: invalid --main-off\n");
                return 2;
            }
            has_main = true;
        } else if (strcmp(argv[i], "--axife-off") == 0) {
            const char *v;
            if (has_axife) { fprintf(stderr, "error: duplicate --axife-off\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--axife-off");
            if (!v || !parse_u32_strict(v, 0, &axife_off) || axife_off == 0u || axife_off > 0xFFFCu) {
                fprintf(stderr, "error: invalid --axife-off\n");
                return 2;
            }
            has_axife = true;
        } else if (strcmp(argv[i], "--out") == 0) {
            if (out_path) { fprintf(stderr, "error: duplicate --out\n"); return 2; }
            out_path = need_opt_val(argc, argv, &i, "--out");
            if (!out_path) return 2;
        } else if (strcmp(argv[i], "--ppu0-out") == 0) {
            if (ppu0_path) { fprintf(stderr, "error: duplicate --ppu0-out\n"); return 2; }
            ppu0_path = need_opt_val(argc, argv, &i, "--ppu0-out");
            if (!ppu0_path) return 2;
        } else if (strcmp(argv[i], "--cut-8bits") == 0 && !cut8) {
            cut8 = true;
        } else if (strcmp(argv[i], "--afbc") == 0 && !afbc) {
            afbc = true;
        } else if (strcmp(argv[i], "--secure-axife") == 0 && !sec_axife) {
            sec_axife = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (!has_codec || !has_w || !has_h || !has_fmt || !out_path) {
        fprintf(stderr, "error: gen-frame requires --codec --width --height --fmt --out\n");
        return 2;
    }

    memset(&base, 0, sizeof(base));
    base.codec = codec;
    base.width = width;
    base.height = height;
    base.bit_depth = (fmt == XRING_VPU_FMT_P010 || cut8) ? 10u : 8u;
    base.chroma_format = 1u;
    base.stream_len = stream_len;
    base.stream_iova = strm_iova;
    base.recon_y_iova = UINT64_C(0x00000001A0000000);
    base.status_iova = stat_iova;
    base.enable_timeout = true;
    base.secure_axife = sec_axife;
    base.main_base_off = (uint16_t)main_off;
    base.axife_base_off = (uint16_t)axife_off;
    base.enable_pp0 = true;
    base.pp0.width = width;
    base.pp0.height = height;
    base.pp0.format = fmt;
    base.pp0.src_bit_depth = base.bit_depth;
    base.pp0.cut_8bits = cut8;
    base.pp0.afbc_16x16 = afbc;
    base.pp0.stride_align = XRING_VPU_PP0_STRIDE_ALIGN_OHOS;
    base.pp0.user_ystride = stride;
    base.pp0.y_iova = y_iova;
    base.pp0.c_iova = c_iova;

    rc = xring_vpu_vcmd_init(&b, words, VCMD_WORK_WORDS);
    if (rc == 0) {
        if (codec == XRING_VPU_CODEC_H264) {
            struct xring_vpu_h264_params hp;
            memset(&hp, 0, sizeof(hp));
            hp.base = base;
            hp.profile_idc = (base.bit_depth == 10u) ? 110u : 100u;
            hp.level_idc = 51u;
            hp.max_num_ref_frames = 1u;
            hp.log2_max_frame_num = 8u;
            hp.init_qp = 26u;
            hp.entropy_coding_cabac = true;
            hp.frame_mbs_only = true;
            hp.num_slice_groups = 1u;
            hp.dpb_iova[0] = UINT64_C(0x00000001C0000000);
            hp.cabac_table_iova = UINT64_C(0x00000001D0000000);
            rc = xring_vpu_build_h264_job(&b, &hp);
        } else if (codec == XRING_VPU_CODEC_HEVC) {
            struct xring_vpu_hevc_params ep;
            memset(&ep, 0, sizeof(ep));
            ep.base = base;
            ep.profile_idc = (base.bit_depth == 10u) ? 2u : 1u;
            ep.level_idc = 153u;
            ep.log2_min_cb_size = 3u;
            ep.log2_diff_max_min_cb = 3u;
            ep.log2_min_tb_size = 2u;
            ep.tile_cols = 1u;
            ep.tile_rows = 1u;
            ep.max_dec_pic_buffering = 4u;
            ep.sao_enabled = true;
            rc = xring_vpu_build_hevc_job(&b, &ep);
        } else if (codec == XRING_VPU_CODEC_VP9) {
            struct xring_vpu_vp9_params vp;
            memset(&vp, 0, sizeof(vp));
            vp.base = base;
            vp.profile = (base.bit_depth == 10u) ? 2u : 0u;
            vp.keyframe = true;
            vp.probs_iova = UINT64_C(0x00000001D0000000);
            vp.probs_size = XRING_VPU_VP9_ALL_PROBS_BYTES;
            rc = xring_vpu_build_vp9_job(&b, &vp);
        } else {
            struct xring_vpu_av1_params ap;
            memset(&ap, 0, sizeof(ap));
            ap.base = base;
            ap.tile_cols = 1u;
            ap.tile_rows = 1u;
            ap.cdfs_iova = UINT64_C(0x00000001D0000000);
            ap.cdfs_size = XRING_VPU_AV1_CDFS_BYTES;
            rc = xring_vpu_build_av1_job(&b, &ap);
        }
    }
    if (rc == 0)
        rc = xring_vpu_vcmd_validate_stream(
            b.words, b.len_words,
            XRING_VCMD_VAL_REQUIRE_END | XRING_VCMD_VAL_REQUIRE_ZERO_PAD |
                XRING_VCMD_VAL_STRICT_IOVA,
            &st);
    if (rc == 0)
        rc = xring_vpu_vcmd_to_le_bytes(&b, raw, sizeof(raw), &raw_len);
    if (rc != 0) {
        fprintf(stderr, "error: gen-frame failed (%d: %s)\n", rc, xring_vpu_strerror(rc));
        return (rc == -EINVAL || rc == -EOVERFLOW) ? 2 : 1;
    }
    {
        uint8_t cfg_bytes[XRING_VPU_PPU0_USER_CFG_SIZE];
        if (ppu0_path) {
            rc = xring_vpu_ppu0_user_cfg_encode(&base.pp0, &ppu0);
            if (rc == 0)
                rc = xring_vpu_ppu0_user_cfg_to_bytes(&ppu0, cfg_bytes, sizeof(cfg_bytes));
            if (rc != 0) {
                fprintf(stderr, "error: encoding --ppu0-out failed (%d: %s)\n",
                        rc, xring_vpu_strerror(rc));
                return 2;
            }
        }
        rc = xring_vpu_write_file_atomic(out_path, raw, raw_len);
        if (rc != 0) {
            fprintf(stderr, "error: writing --out failed (%d: %s)\n", rc, xring_vpu_strerror(rc));
            return 1;
        }
        if (ppu0_path) {
            rc = xring_vpu_write_file_atomic(ppu0_path, cfg_bytes, sizeof(cfg_bytes));
            if (rc != 0) {
                fprintf(stderr, "error: writing --ppu0-out failed (%d: %s)\n",
                        rc, xring_vpu_strerror(rc));
                return 1;
            }
        }
    }

    if (json) {
        printf("{\"bytes\":%zu,\"words\":%zu,\"insns\":%u,\"wreg_regs\":%u}\n",
               raw_len, st.total_words, st.insn_count, st.wreg_total_regs);
    } else {
        printf("bytes=%zu words=%zu insns=%u wreg_regs=%u\n",
               raw_len, st.total_words, st.insn_count, st.wreg_total_regs);
    }
    return 0;
}

static int cmd_verify(int argc, char **argv)
{
    const char *in_path = NULL;
    const char *gold_path = NULL;
    bool expect_end = false, strict_iova = false, json = false;
    uint8_t *in_buf = NULL;
    size_t in_len = 0u;
    uint32_t *words = NULL;
    size_t nwords = 0u;
    struct xring_vpu_vcmd_stats st;
    uint32_t flags = XRING_VCMD_VAL_REQUIRE_ZERO_PAD;
    size_t drift = 0u;
    size_t first_off = 0u;
    int i, rc;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--in") == 0) {
            if (in_path) { fprintf(stderr, "error: duplicate --in\n"); return 2; }
            in_path = need_opt_val(argc, argv, &i, "--in");
            if (!in_path) return 2;
        } else if (strcmp(argv[i], "--golden") == 0) {
            if (gold_path) { fprintf(stderr, "error: duplicate --golden\n"); return 2; }
            gold_path = need_opt_val(argc, argv, &i, "--golden");
            if (!gold_path) return 2;
        } else if (strcmp(argv[i], "--expect-end") == 0 && !expect_end) {
            expect_end = true;
        } else if (strcmp(argv[i], "--strict-iova") == 0 && !strict_iova) {
            strict_iova = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!in_path) {
        fprintf(stderr, "error: verify requires --in\n");
        return 2;
    }

    if (expect_end)
        flags |= XRING_VCMD_VAL_REQUIRE_END;
    if (strict_iova)
        flags |= XRING_VCMD_VAL_STRICT_IOVA;

    rc = xring_vpu_read_file_bounded(in_path, MAX_VCMD_FILE_BYTES, &in_buf, &in_len);
    if (rc != 0) {
        fprintf(stderr, "error: cannot read '%s' (%d: %s)\n",
                in_path, rc, xring_vpu_strerror(rc));
        return 1;
    }
    words = (uint32_t *)malloc(in_len);
    if (!words) {
        free(in_buf);
        fprintf(stderr, "error: out of memory\n");
        return 1;
    }
    rc = xring_vpu_vcmd_from_le_bytes(in_buf, in_len, words, in_len / 4u, &nwords);
    if (rc == 0)
        rc = xring_vpu_vcmd_validate_stream(words, nwords, flags, &st);
    free(words);
    if (rc != 0) {
        free(in_buf);
        fprintf(stderr, "error: VCMD validation failed (%d: %s)\n", rc, xring_vpu_strerror(rc));
        return 1;
    }

    if (gold_path) {
        uint8_t *g_buf = NULL;
        size_t g_len = 0u;
        rc = xring_vpu_read_file_bounded(gold_path, MAX_VCMD_FILE_BYTES, &g_buf, &g_len);
        if (rc != 0) {
            free(in_buf);
            fprintf(stderr, "error: cannot read golden '%s' (%d: %s)\n",
                    gold_path, rc, xring_vpu_strerror(rc));
            return 1;
        }
        drift = xring_vpu_vcmd_diff_bytes(in_buf, in_len, g_buf, g_len, &first_off);
        free(g_buf);
        if (drift != 0u) {
            free(in_buf);
            fprintf(stderr, "error: golden drift_bytes=%zu first_diff_off=%zu\n",
                    drift, first_off);
            return 1;
        }
    }
    free(in_buf);

    if (json) {
        printf("{\"valid\":true,\"bytes\":%zu,\"words\":%zu,\"insns\":%u,"
               "\"wreg_ops\":%u,\"wreg_regs\":%u,\"rreg_ops\":%u,\"stall_ops\":%u,"
               "\"clrint_ops\":%u,\"jmp_ops\":%u,\"end_ops\":%u,\"drift_bytes\":%zu}\n",
               st.total_bytes, st.total_words, st.insn_count, st.wreg_count,
               st.wreg_total_regs, st.rreg_count, st.stall_count, st.clrint_count,
               st.jmp_count, st.end_count, drift);
    } else {
        printf("VALID bytes=%zu words=%zu insns=%u wreg_ops=%u wreg_regs=%u drift_bytes=%zu\n",
               st.total_bytes, st.total_words, st.insn_count,
               st.wreg_count, st.wreg_total_regs, drift);
    }
    return 0;
}

static int cmd_dump(int argc, char **argv)
{
    const char *in_path = NULL;
    bool json = false;
    uint8_t *in_buf = NULL;
    size_t in_len = 0u;
    uint32_t *words = NULL;
    size_t nwords = 0u;
    char *txt = NULL;
    size_t txt_len = 0u;
    int i, rc;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--in") == 0) {
            if (in_path) { fprintf(stderr, "error: duplicate --in\n"); return 2; }
            in_path = need_opt_val(argc, argv, &i, "--in");
            if (!in_path) return 2;
        } else if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!in_path) {
        fprintf(stderr, "error: dump requires --in\n");
        return 2;
    }

    size_t dump_cap;

    rc = xring_vpu_read_file_bounded(in_path, MAX_VCMD_FILE_BYTES, &in_buf, &in_len);
    if (rc != 0) {
        fprintf(stderr, "error: cannot read '%s' (%d: %s)\n",
                in_path, rc, xring_vpu_strerror(rc));
        return 1;
    }
    dump_cap = (in_len / 4u) * 96u + 1024u;
    if (dump_cap < DUMP_BUF_BYTES)
        dump_cap = DUMP_BUF_BYTES;
    if (dump_cap > (4u * 1024u * 1024u))
        dump_cap = 4u * 1024u * 1024u;
    words = (uint32_t *)malloc(in_len);
    txt = (char *)malloc(dump_cap);
    if (!words || !txt) {
        free(words);
        free(txt);
        free(in_buf);
        fprintf(stderr, "error: out of memory\n");
        return 1;
    }
    rc = xring_vpu_vcmd_from_le_bytes(in_buf, in_len, words, in_len / 4u, &nwords);
    if (rc == 0)
        rc = xring_vpu_vcmd_dump_stream(words, nwords, json, txt, dump_cap, &txt_len);
    free(in_buf);
    free(words);
    if (rc != 0) {
        free(txt);
        fprintf(stderr, "error: dump failed (%d: %s)\n", rc, xring_vpu_strerror(rc));
        return 1;
    }
    (void)fwrite(txt, 1u, txt_len, stdout);
    free(txt);
    return 0;
}

static int cmd_check_bid(int argc, char **argv)
{
    bool has_bid = false, has_vcd = false, has_main = false, tail_only = false, json = false;
    uint32_t bid = 0u, vcd_id = 0x90010000u, main_off = XRING_VPU_VDEC_MAIN_OFF;
    const char *pool_path = NULL;
    struct xring_vpu_health_report rep;
    int i, rc;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--bid") == 0) {
            const char *v;
            if (has_bid) { fprintf(stderr, "error: duplicate --bid\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--bid");
            if (!v || !parse_u32_strict(v, 0, &bid)) {
                fprintf(stderr, "error: invalid --bid\n");
                return 2;
            }
            has_bid = true;
        } else if (strcmp(argv[i], "--vcd-id") == 0) {
            const char *v;
            if (has_vcd) { fprintf(stderr, "error: duplicate --vcd-id\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--vcd-id");
            if (!v || !parse_u32_strict(v, 0, &vcd_id)) {
                fprintf(stderr, "error: invalid --vcd-id\n");
                return 2;
            }
            has_vcd = true;
        } else if (strcmp(argv[i], "--pool") == 0) {
            if (pool_path) { fprintf(stderr, "error: duplicate --pool\n"); return 2; }
            pool_path = need_opt_val(argc, argv, &i, "--pool");
            if (!pool_path) return 2;
        } else if (strcmp(argv[i], "--main-off") == 0) {
            const char *v;
            if (has_main) { fprintf(stderr, "error: duplicate --main-off\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--main-off");
            if (!v || !parse_u32_strict(v, 0, &main_off)) {
                fprintf(stderr, "error: invalid --main-off\n");
                return 2;
            }
            has_main = true;
        } else if (strcmp(argv[i], "--tail-only") == 0 && !tail_only) {
            tail_only = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }

    if ((has_bid && pool_path) || (!has_bid && !pool_path)) {
        fprintf(stderr, "error: check-bid requires exactly one of --bid or --pool\n");
        return 2;
    }

    if (has_bid) {
        if (has_main || tail_only) {
            fprintf(stderr, "error: --main-off/--tail-only require --pool\n");
            return 2;
        }
        memset(&rep, 0, sizeof(rep));
        rep.hw_build_id = bid;
        rep.vcd_hw_id = vcd_id;
        rep.bid_status = xring_vpu_hw_build_id_classify(bid);
        rep.healthy = xring_vpu_hw_build_id_is_valid(bid, vcd_id, has_vcd);
        rep.regbuf_bid_offset = XRING_VPU_VDEC_MAIN_OFF + XRING_VPU_HW_BUILD_ID_OFF;
        rep.pool_bid_offset = XRING_VPU_VDEC_REGBUF_POOL_OFF + rep.regbuf_bid_offset;
        rc = rep.healthy ? 0 : -EIO;
    } else {
        uint8_t *buf = NULL;
        size_t len = 0u;
        if (has_vcd) {
            fprintf(stderr, "error: --vcd-id cannot be combined with --pool\n");
            return 2;
        }
        rc = xring_vpu_read_file_bounded(pool_path, MAX_POOL_FILE_BYTES, &buf, &len);
        if (rc != 0) {
            fprintf(stderr, "error: cannot read pool '%s' (%d: %s)\n",
                    pool_path, rc, xring_vpu_strerror(rc));
            return 1;
        }
        rc = xring_vpu_inspect_pool_tail(buf, len, main_off, !tail_only, &rep);
        free(buf);
        if (rc != 0 && rc != -EIO) {
            fprintf(stderr, "error: pool inspection failed (%d: %s)\n",
                    rc, xring_vpu_strerror(rc));
            return 1;
        }
    }

    if (json) {
        printf("{\"healthy\":%s,\"hw_build_id\":\"0x%08x\",\"vcd_hw_id\":\"0x%08x\","
               "\"status\":\"%s\",\"pool_off\":\"0x%06x\"}\n",
               rep.healthy ? "true" : "false", rep.hw_build_id, rep.vcd_hw_id,
               xring_vpu_bid_status_name(rep.bid_status), rep.pool_bid_offset);
    } else {
        printf("healthy=%d hw_build_id=0x%08x vcd_hw_id=0x%08x status=%s pool_off=0x%06x\n",
               rep.healthy ? 1 : 0, rep.hw_build_id, rep.vcd_hw_id,
               xring_vpu_bid_status_name(rep.bid_status), rep.pool_bid_offset);
    }
    if (!rep.healthy)
        fprintf(stderr, "error: poisoned or untrusted hw_build_id 0x%08x (%s)\n",
                rep.hw_build_id, xring_vpu_bid_status_name(rep.bid_status));
    return (rc == 0) ? 0 : 1;
}

static int cmd_calc_pp0(int argc, char **argv)
{
    struct xring_vpu_pp0_params p;
    struct xring_vpu_pp0_layout lay;
    bool has_w = false, has_h = false, has_fmt = false, has_s = false, has_a = false;
    bool cut8 = false, afbc = false, json = false;
    const char *out_cfg = NULL;
    int i, rc;

    memset(&p, 0, sizeof(p));
    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--width") == 0) {
            const char *v;
            if (has_w) { fprintf(stderr, "error: duplicate --width\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--width");
            if (!v || !parse_u32_strict(v, 10, &p.width)) {
                fprintf(stderr, "error: invalid --width\n");
                return 2;
            }
            has_w = true;
        } else if (strcmp(argv[i], "--height") == 0) {
            const char *v;
            if (has_h) { fprintf(stderr, "error: duplicate --height\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--height");
            if (!v || !parse_u32_strict(v, 10, &p.height)) {
                fprintf(stderr, "error: invalid --height\n");
                return 2;
            }
            has_h = true;
        } else if (strcmp(argv[i], "--fmt") == 0) {
            const char *v;
            if (has_fmt) { fprintf(stderr, "error: duplicate --fmt\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--fmt");
            if (!v || !parse_pixfmt(v, &p.format)) {
                fprintf(stderr, "error: invalid --fmt\n");
                return 2;
            }
            has_fmt = true;
        } else if (strcmp(argv[i], "--stride") == 0) {
            const char *v;
            if (has_s) { fprintf(stderr, "error: duplicate --stride\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--stride");
            if (!v || !parse_u32_strict(v, 10, &p.user_ystride)) {
                fprintf(stderr, "error: invalid --stride\n");
                return 2;
            }
            has_s = true;
        } else if (strcmp(argv[i], "--align") == 0) {
            const char *v;
            if (has_a) { fprintf(stderr, "error: duplicate --align\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--align");
            if (!v || !parse_u32_strict(v, 10, &p.stride_align)) {
                fprintf(stderr, "error: invalid --align\n");
                return 2;
            }
            has_a = true;
        } else if (strcmp(argv[i], "--out-cfg") == 0) {
            if (out_cfg) { fprintf(stderr, "error: duplicate --out-cfg\n"); return 2; }
            out_cfg = need_opt_val(argc, argv, &i, "--out-cfg");
            if (!out_cfg) return 2;
        } else if (strcmp(argv[i], "--cut-8bits") == 0 && !cut8) {
            cut8 = true;
        } else if (strcmp(argv[i], "--afbc") == 0 && !afbc) {
            afbc = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!has_w || !has_h || !has_fmt) {
        fprintf(stderr, "error: calc-pp0 requires --width --height --fmt\n");
        return 2;
    }
    p.cut_8bits = cut8;
    p.afbc_16x16 = afbc;

    rc = xring_vpu_pp0_calc_layout(&p, &lay);
    if (rc != 0) {
        fprintf(stderr, "error: invalid PP0 geometry (%d: %s)\n", rc, xring_vpu_strerror(rc));
        return 2;
    }
    if (out_cfg) {
        struct xring_vpu_ppu0_user_cfg cfg;
        uint8_t bytes[XRING_VPU_PPU0_USER_CFG_SIZE];
        rc = xring_vpu_ppu0_user_cfg_encode(&p, &cfg);
        if (rc == 0)
            rc = xring_vpu_ppu0_user_cfg_to_bytes(&cfg, bytes, sizeof(bytes));
        if (rc == 0)
            rc = xring_vpu_write_file_atomic(out_cfg, bytes, sizeof(bytes));
        if (rc != 0) {
            fprintf(stderr, "error: write --out-cfg failed (%d: %s)\n",
                    rc, xring_vpu_strerror(rc));
            return 1;
        }
    }

    if (json) {
        printf("{\"coded_w\":%u,\"coded_h\":%u,\"ystride\":%u,\"cstride\":%u,"
               "\"stride_user\":%u,\"y_bytes\":%llu,\"c_bytes\":%llu,"
               "\"afbc_body_off\":%llu,\"total_bytes\":%llu}\n",
               lay.coded_width, lay.coded_height, lay.ystride, lay.cstride,
               lay.stride_user, (unsigned long long)lay.y_plane_bytes,
               (unsigned long long)lay.c_plane_bytes,
               (unsigned long long)lay.afbc_body_offset,
               (unsigned long long)lay.total_bytes);
    } else {
        printf("coded=%ux%u ystride=%u cstride=%u stride_user=%u afbc_body_off=0x%llx total=%llu\n",
               lay.coded_width, lay.coded_height, lay.ystride, lay.cstride,
               lay.stride_user, (unsigned long long)lay.afbc_body_offset,
               (unsigned long long)lay.total_bytes);
    }
    return 0;
}

static int cmd_probe_dev(int argc, char **argv)
{
    const char *dev_path = NULL;
    bool has_mod = false, json = false;
    uint16_t mod = XRING_VCMD_MOD_DECODER;
    struct xring_vpu_session s;
    struct xring_vpu_health_report rep;
    int i, rc;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0) {
            if (dev_path) { fprintf(stderr, "error: duplicate --dev\n"); return 2; }
            dev_path = need_opt_val(argc, argv, &i, "--dev");
            if (!dev_path) return 2;
        } else if (strcmp(argv[i], "--module") == 0) {
            const char *v;
            if (has_mod) { fprintf(stderr, "error: duplicate --module\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--module");
            if (!v) return 2;
            if (strcmp(v, "dec") == 0) mod = XRING_VCMD_MOD_DECODER;
            else if (strcmp(v, "enc") == 0) mod = XRING_VCMD_MOD_ENCODER;
            else { fprintf(stderr, "error: invalid --module '%s'\n", v); return 2; }
            has_mod = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!dev_path) {
        fprintf(stderr, "error: probe-dev requires --dev\n");
        return 2;
    }

    rc = xring_vpu_session_init(&s, NULL, 0u);
    if (rc != 0) {
        fprintf(stderr, "error: session init failed (%d: %s)\n", rc, xring_vpu_strerror(rc));
        return 1;
    }
    memset(&rep, 0, sizeof(rep));
    rc = xring_vpu_session_open(&s, dev_path, mod, &rep);
    xring_vpu_session_destroy(&s);
    if (rc != 0) {
        fprintf(stderr, "error: probe-dev '%s' failed (%d: %s)\n",
                dev_path, rc, xring_vpu_strerror(rc));
        return 1;
    }
    if (json) {
        printf("{\"healthy\":true,\"hw_build_id\":\"0x%08x\",\"vcmd_hw_ver\":\"0x%08x\"}\n",
               rep.hw_build_id, rep.vcmd_hw_ver);
    } else {
        printf("healthy=1 hw_build_id=0x%08x vcmd_hw_ver=0x%08x\n",
               rep.hw_build_id, rep.vcmd_hw_ver);
    }
    return 0;
}

static uint64_t timespec_diff_us(const struct timespec *start, const struct timespec *end)
{
    int64_t ds = (int64_t)end->tv_sec - (int64_t)start->tv_sec;
    int64_t dn = (int64_t)end->tv_nsec - (int64_t)start->tv_nsec;

    if (ds < 0 || (ds == 0 && dn <= 0))
        return 0u;
    if (dn < 0) {
        ds -= 1;
        dn += 1000000000LL;
    }
    return ((uint64_t)ds * 1000000ULL) + ((uint64_t)dn / 1000ULL);
}

static int run_submit_session(const char *mode_name,
                              const char *dev_path,
                              uint16_t mod,
                              uint32_t timeout_ms,
                              bool json,
                              const uint32_t *vcmd_words,
                              size_t vcmd_nwords,
                              const struct xring_vpu_vcmd_stats *vcmd_stats)
{
    struct xring_vpu_session s;
    struct xring_vpu_dev_ops ops;
    struct submit_timeout_ctx tctx;
    struct xring_vpu_health_report open_rep;
    struct xring_vpu_health_report post_rep;
    struct xring_vpu_vcmd_builder noop_b;
    struct xring_vpu_vcmd_stats local_stats;
    uint32_t noop_words[16];
    const uint32_t *submit_words = vcmd_words;
    size_t submit_nwords = vcmd_nwords;
    const struct xring_vpu_vcmd_stats *stats_ptr = vcmd_stats;
    const char *mod_name = (mod == XRING_VCMD_MOD_ENCODER) ? "enc" : "dec";
    uint32_t exe_status = XRING_VCMD_EXE_ABORTED;
    struct timespec t0;
    struct timespec t1;
    uint64_t elapsed_us = 0u;
    int rc;

    /*
     * Preserve default POSIX open/close/read_regbuf/write_cmdbuf callbacks (and
     * their pool bounds checks) while wrapping ONLY WAIT ioctl with a one-shot
     * SIGALRM timeout guard so RESERVE/mmap/LINK_RUN/RELEASE are never interrupted
     * and completed-WAIT BUSERR/poison errors are never masked as -ETIMEDOUT.
     */
    xring_vpu_posix_dev_ops(&ops);
    memset(&tctx, 0, sizeof(tctx));
    tctx.orig_ioctl_fn = ops.ioctl_fn;
    tctx.orig_user_ctx = ops.user_ctx;
    tctx.timeout_ms = timeout_ms;
    ops.ioctl_fn = submit_ioctl_timeout_wrap;
    ops.user_ctx = &tctx;

    rc = xring_vpu_session_init(&s, &ops, 0u);
    if (rc != 0) {
        fprintf(stderr, "error: %s session init failed (%d: %s)\n",
                mode_name, rc, xring_vpu_strerror(rc));
        return 1;
    }

    memset(&open_rep, 0, sizeof(open_rep));
    memset(&post_rep, 0, sizeof(post_rep));
    rc = xring_vpu_session_open(&s, dev_path, mod, &open_rep);
    if (rc != 0) {
        xring_vpu_session_destroy(&s);
        fprintf(stderr, "error: %s open '%s' failed (%d: %s)\n",
                mode_name, dev_path, rc, xring_vpu_strerror(rc));
        return 1;
    }

    if (!submit_words) {
        uint64_t placeholder_iova = UINT64_C(0x000000018F000000);
        uint64_t candidate = 0u;
        if (s.mem_param.mmu_phy_vcmd_regbuf_addr != 0u) {
            candidate = (uint64_t)s.mem_param.mmu_phy_vcmd_regbuf_addr;
        } else if (s.mem_param.phy_vcmd_regbuf_addr > s.mem_param.base_ddr_addr) {
            candidate = s.mem_param.phy_vcmd_regbuf_addr - s.mem_param.base_ddr_addr;
        } else if (s.mem_param.phy_status_cmdbuf_addr > s.mem_param.base_ddr_addr) {
            candidate = s.mem_param.phy_status_cmdbuf_addr - s.mem_param.base_ddr_addr;
        }
        if (candidate != 0u && (candidate & 0x3u) == 0u && candidate <= UINT64_MAX - 128u)
            placeholder_iova = candidate;
        memset(noop_words, 0, sizeof(noop_words));
        rc = xring_vpu_vcmd_init(&noop_b, noop_words, sizeof(noop_words) / sizeof(noop_words[0]));
        if (rc == 0)
            rc = xring_vpu_vcmd_build_noop_v150(&noop_b, placeholder_iova);
        if (rc == 0)
            rc = xring_vpu_vcmd_validate_stream(
                noop_b.words, noop_b.len_words,
                XRING_VCMD_VAL_REQUIRE_END | XRING_VCMD_VAL_REQUIRE_ZERO_PAD |
                    XRING_VCMD_VAL_STRICT_IOVA,
                &local_stats);
        if (rc != 0) {
            xring_vpu_session_destroy(&s);
            fprintf(stderr, "error: %s build failed (%d: %s)\n",
                    mode_name, rc, xring_vpu_strerror(rc));
            return 1;
        }
        submit_words = noop_b.words;
        submit_nwords = noop_b.len_words;
        stats_ptr = &local_stats;
    }

    memset(&t0, 0, sizeof(t0));
    memset(&t1, 0, sizeof(t1));
    (void)clock_gettime(CLOCK_MONOTONIC, &t0);
    rc = xring_vpu_session_submit_and_wait(&s, submit_words, submit_nwords,
                                           XRING_VCMD_PRIO_NORMAL, 0u, &exe_status);
    (void)clock_gettime(CLOCK_MONOTONIC, &t1);

    elapsed_us = timespec_diff_us(&t0, &t1);

    if (rc == 0)
        rc = xring_vpu_session_check_health(&s, &post_rep);
    xring_vpu_session_destroy(&s);

    if (rc != 0) {
        fprintf(stderr, "error: %s '%s' failed (%d: %s, exe_status=%u, elapsed_us=%llu)\n",
                mode_name, dev_path, rc, xring_vpu_strerror(rc),
                exe_status, (unsigned long long)elapsed_us);
        return 1;
    }

    if (json) {
        printf("{\"ok\":true,\"mode\":\"%s\",\"module\":\"%s\","
               "\"hw_build_id\":\"0x%08x\",\"vcmd_hw_ver\":\"0x%08x\","
               "\"exe_status\":%u,\"bytes\":%zu,\"words\":%zu,\"insns\":%u,"
               "\"elapsed_us\":%llu,\"elapsed_ms\":%llu.%03llu,\"timeout_ms\":%u}\n",
               mode_name, mod_name, post_rep.hw_build_id, post_rep.vcmd_hw_ver,
               exe_status, stats_ptr->total_bytes, stats_ptr->total_words,
               stats_ptr->insn_count, (unsigned long long)elapsed_us,
               (unsigned long long)(elapsed_us / 1000ULL),
               (unsigned long long)(elapsed_us % 1000ULL),
               timeout_ms);
    } else {
        printf("SUBMIT_OK mode=%s module=%s hw_build_id=0x%08x vcmd_hw_ver=0x%08x "
               "exe_status=%u bytes=%zu words=%zu insns=%u elapsed_us=%llu timeout_ms=%u\n",
               mode_name, mod_name, post_rep.hw_build_id, post_rep.vcmd_hw_ver,
               exe_status, stats_ptr->total_bytes, stats_ptr->total_words,
               stats_ptr->insn_count, (unsigned long long)elapsed_us, timeout_ms);
    }
    return 0;
}

static int cmd_submit_noop(int argc, char **argv)
{
    const char *dev_path = NULL;
    bool has_mod = false, has_timeout = false, json = false;
    uint16_t mod = XRING_VCMD_MOD_DECODER;
    uint32_t timeout_ms = DEFAULT_SUBMIT_TIMEOUT_MS;
    int i;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0) {
            if (dev_path) { fprintf(stderr, "error: duplicate --dev\n"); return 2; }
            dev_path = need_opt_val(argc, argv, &i, "--dev");
            if (!dev_path) return 2;
        } else if (strcmp(argv[i], "--module") == 0) {
            const char *v;
            if (has_mod) { fprintf(stderr, "error: duplicate --module\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--module");
            if (!v) return 2;
            if (strcmp(v, "dec") == 0) mod = XRING_VCMD_MOD_DECODER;
            else if (strcmp(v, "enc") == 0) mod = XRING_VCMD_MOD_ENCODER;
            else { fprintf(stderr, "error: invalid --module '%s'\n", v); return 2; }
            has_mod = true;
        } else if (strcmp(argv[i], "--timeout-ms") == 0) {
            const char *v;
            if (has_timeout) { fprintf(stderr, "error: duplicate --timeout-ms\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--timeout-ms");
            if (!v || !parse_u32_strict(v, 10, &timeout_ms) ||
                timeout_ms == 0u || timeout_ms > MAX_SUBMIT_TIMEOUT_MS) {
                fprintf(stderr, "error: invalid --timeout-ms (must be 1..%u)\n",
                        MAX_SUBMIT_TIMEOUT_MS);
                return 2;
            }
            has_timeout = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!dev_path) {
        fprintf(stderr, "error: submit-noop requires --dev\n");
        return 2;
    }

    return run_submit_session("submit-noop", dev_path, mod, timeout_ms, json, NULL, 0u, NULL);
}

static int cmd_submit_vcmd(int argc, char **argv)
{
    const char *dev_path = NULL;
    const char *vcmd_path = NULL;
    bool has_mod = false, has_timeout = false, json = false;
    uint16_t mod = XRING_VCMD_MOD_DECODER;
    uint32_t timeout_ms = DEFAULT_SUBMIT_TIMEOUT_MS;
    uint8_t *raw_buf = NULL;
    size_t raw_len = 0u;
    uint32_t *words = NULL;
    size_t nwords = 0u;
    struct xring_vpu_vcmd_stats st;
    int i, rc;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0) {
            if (dev_path) { fprintf(stderr, "error: duplicate --dev\n"); return 2; }
            dev_path = need_opt_val(argc, argv, &i, "--dev");
            if (!dev_path) return 2;
        } else if (strcmp(argv[i], "--vcmd-file") == 0) {
            if (vcmd_path) { fprintf(stderr, "error: duplicate --vcmd-file\n"); return 2; }
            vcmd_path = need_opt_val(argc, argv, &i, "--vcmd-file");
            if (!vcmd_path) return 2;
        } else if (strcmp(argv[i], "--module") == 0) {
            const char *v;
            if (has_mod) { fprintf(stderr, "error: duplicate --module\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--module");
            if (!v) return 2;
            if (strcmp(v, "dec") == 0) mod = XRING_VCMD_MOD_DECODER;
            else if (strcmp(v, "enc") == 0) mod = XRING_VCMD_MOD_ENCODER;
            else { fprintf(stderr, "error: invalid --module '%s'\n", v); return 2; }
            has_mod = true;
        } else if (strcmp(argv[i], "--timeout-ms") == 0) {
            const char *v;
            if (has_timeout) { fprintf(stderr, "error: duplicate --timeout-ms\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--timeout-ms");
            if (!v || !parse_u32_strict(v, 10, &timeout_ms) ||
                timeout_ms == 0u || timeout_ms > MAX_SUBMIT_TIMEOUT_MS) {
                fprintf(stderr, "error: invalid --timeout-ms (must be 1..%u)\n",
                        MAX_SUBMIT_TIMEOUT_MS);
                return 2;
            }
            has_timeout = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!dev_path || !vcmd_path) {
        fprintf(stderr, "error: submit-vcmd requires --dev and --vcmd-file\n");
        return 2;
    }

    /*
     * Enforce O_NOFOLLOW (parent + leaf), S_ISREG, non-empty, and strict
     * SLOT_SIZE_CMDBUF (8192 B) ceiling before touching the hardware device.
     */
    rc = xring_vpu_read_file_bounded(vcmd_path, XRING_VPU_VDEC_SLOT_BYTES, &raw_buf, &raw_len);
    if (rc != 0) {
        fprintf(stderr, "error: cannot read --vcmd-file '%s' (%d: %s)\n",
                vcmd_path, rc, xring_vpu_strerror(rc));
        return 1;
    }
    if (raw_len < XRING_VPU_VDEC_SLOT_MIN_BYTES || (raw_len & 0x7u) != 0u) {
        free(raw_buf);
        fprintf(stderr, "error: invalid VCMD file length %zu (must be %u..%u and 8-byte aligned)\n",
                raw_len, XRING_VPU_VDEC_SLOT_MIN_BYTES, XRING_VPU_VDEC_SLOT_BYTES);
        return 1;
    }

    words = (uint32_t *)malloc(raw_len);
    if (!words) {
        free(raw_buf);
        fprintf(stderr, "error: out of memory\n");
        return 1;
    }

    rc = xring_vpu_vcmd_from_le_bytes(raw_buf, raw_len, words, raw_len / sizeof(uint32_t), &nwords);
    free(raw_buf);
    if (rc == 0) {
        rc = xring_vpu_vcmd_validate_stream(
            words, nwords,
            XRING_VCMD_VAL_REQUIRE_END | XRING_VCMD_VAL_REQUIRE_ZERO_PAD |
                XRING_VCMD_VAL_STRICT_IOVA,
            &st);
    }
    if (rc == 0)
        rc = xring_vpu_vcmd_verify_kernel_v150_framing(words, nwords, st.end_count > 0u);
    if (rc != 0) {
        free(words);
        fprintf(stderr, "error: VCMD payload '%s' validation failed (%d: %s)\n",
                vcmd_path, rc, xring_vpu_strerror(rc));
        return 1;
    }

    rc = run_submit_session("submit-vcmd", dev_path, mod, timeout_ms, json, words, nwords, &st);
    free(words);
    return rc;
}

static int cmd_decode_h264_frame(int argc, char **argv)
{
    const char *in_path = NULL;
    const char *out_path = NULL;
    const char *dev_path = NULL;
    const char *memmap_path = NULL;
    const char *heap_path = NULL;
    const char *ref_path = NULL;
    uint32_t stride_align = 16u;
    uint32_t timeout_ms = DEFAULT_SUBMIT_TIMEOUT_MS;
    bool has_align = false;
    bool has_timeout = false;
    bool mock_mode = false;
    bool strict_ref = false;
    bool json = false;
    uint8_t *annexb = NULL;
    size_t annexb_len = 0u;
    uint8_t *nv12 = NULL;
    size_t nv12_len = 0u;
    struct xring_vpu_h264_decode_opts opts;
    struct xring_vpu_h264_decode_result res;
    struct xring_vpu_dev_ops pos_ops;
    struct xring_vpu_dmabuf_ops pos_dma_ops;
    struct submit_timeout_ctx tctx;
    struct timespec ts0;
    struct timespec ts1;
    uint64_t elapsed_us = 0u;
    struct xring_vpu_nv12_diff ref_diff;
    bool ref_checked = false;
    int exit_rc = 0;
    int i;
    int rc;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--in") == 0) {
            if (in_path) { fprintf(stderr, "error: duplicate --in\n"); return 2; }
            in_path = need_opt_val(argc, argv, &i, "--in");
            if (!in_path) return 2;
        } else if (strcmp(argv[i], "--out") == 0) {
            if (out_path) { fprintf(stderr, "error: duplicate --out\n"); return 2; }
            out_path = need_opt_val(argc, argv, &i, "--out");
            if (!out_path) return 2;
        } else if (strcmp(argv[i], "--dev") == 0) {
            if (dev_path) { fprintf(stderr, "error: duplicate --dev\n"); return 2; }
            dev_path = need_opt_val(argc, argv, &i, "--dev");
            if (!dev_path) return 2;
        } else if (strcmp(argv[i], "--memmap-dev") == 0) {
            if (memmap_path) { fprintf(stderr, "error: duplicate --memmap-dev\n"); return 2; }
            memmap_path = need_opt_val(argc, argv, &i, "--memmap-dev");
            if (!memmap_path) return 2;
        } else if (strcmp(argv[i], "--heap") == 0) {
            if (heap_path) { fprintf(stderr, "error: duplicate --heap\n"); return 2; }
            heap_path = need_opt_val(argc, argv, &i, "--heap");
            if (!heap_path) return 2;
        } else if (strcmp(argv[i], "--ref") == 0) {
            if (ref_path) { fprintf(stderr, "error: duplicate --ref\n"); return 2; }
            ref_path = need_opt_val(argc, argv, &i, "--ref");
            if (!ref_path) return 2;
        } else if (strcmp(argv[i], "--stride-align") == 0) {
            const char *v;
            if (has_align) { fprintf(stderr, "error: duplicate --stride-align\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--stride-align");
            if (!v || !parse_u32_strict(v, 10, &stride_align) ||
                stride_align < 16u || stride_align > 2048u ||
                (stride_align & (stride_align - 1u)) != 0u) {
                fprintf(stderr, "error: invalid --stride-align (must be pow2 in 16..2048)\n");
                return 2;
            }
            has_align = true;
        } else if (strcmp(argv[i], "--timeout-ms") == 0) {
            const char *v;
            if (has_timeout) { fprintf(stderr, "error: duplicate --timeout-ms\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--timeout-ms");
            if (!v || !parse_u32_strict(v, 10, &timeout_ms) ||
                timeout_ms == 0u || timeout_ms > MAX_SUBMIT_TIMEOUT_MS) {
                fprintf(stderr, "error: invalid --timeout-ms (must be 1..%u)\n",
                        MAX_SUBMIT_TIMEOUT_MS);
                return 2;
            }
            has_timeout = true;
        } else if (strcmp(argv[i], "--mock") == 0 && !mock_mode) {
            mock_mode = true;
        } else if (strcmp(argv[i], "--strict-ref") == 0 && !strict_ref) {
            strict_ref = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (!in_path || !out_path) {
        fprintf(stderr, "error: decode-h264-frame requires --in and --out\n");
        return 2;
    }

    rc = xring_vpu_read_file_bounded(in_path, XRING_VPU_H264_MAX_STREAM_BYTES,
                                     &annexb, &annexb_len);
    if (rc != 0) {
        fprintf(stderr, "error: cannot read --in '%s' (%d: %s)\n",
                in_path, rc, xring_vpu_strerror(rc));
        return 1;
    }

    memset(&opts, 0, sizeof(opts));
    memset(&res, 0, sizeof(res));
    memset(&ref_diff, 0, sizeof(ref_diff));
    opts.vdec_dev_path = dev_path;
    opts.memmap_dev_path = memmap_path;
    opts.dma_heap_path = heap_path;
    opts.pp0_stride_align = stride_align;
    opts.mock_mode = mock_mode;

    if (!mock_mode) {
        xring_vpu_posix_dev_ops(&pos_ops);
        xring_vpu_posix_dmabuf_ops(&pos_dma_ops);
        memset(&tctx, 0, sizeof(tctx));
        tctx.orig_ioctl_fn = pos_ops.ioctl_fn;
        tctx.orig_user_ctx = pos_ops.user_ctx;
        tctx.timeout_ms = timeout_ms;
        pos_ops.ioctl_fn = submit_ioctl_timeout_wrap;
        pos_ops.user_ctx = &tctx;
        opts.dev_ops = &pos_ops;
        opts.dmabuf_ops = &pos_dma_ops;
    }

    clock_gettime(CLOCK_MONOTONIC, &ts0);
    rc = xring_vpu_h264_decode_idr_frame(annexb, annexb_len, &opts, &nv12, &nv12_len, &res);
    clock_gettime(CLOCK_MONOTONIC, &ts1);
    elapsed_us = timespec_diff_us(&ts0, &ts1);
    free(annexb);

    if (rc != 0) {
        if (json) {
            printf("{\"status\":\"FAIL\",\"mode\":\"%s\",\"errno\":%d,\"error\":\"%s\","
                   "\"exe_status\":%u,\"swreg1_irq_status\":\"0x%08x\","
                   "\"mock_audit_passed\":%s,\"elapsed_us\":%llu}\n",
                   mock_mode ? "mock" : "hardware",
                   rc, xring_vpu_strerror(rc),
                   res.exe_status, res.status_words[1],
                   res.mock_audit_passed ? "true" : "false",
                   (unsigned long long)elapsed_us);
        }
        fprintf(stderr, "error: decode-h264-frame failed (%d: %s) exe_status=%u swreg1=0x%08x\n",
                rc, xring_vpu_strerror(rc), res.exe_status, res.status_words[1]);
        return 1;
    }

    rc = xring_vpu_write_file_atomic(out_path, nv12, nv12_len);
    if (rc != 0) {
        free(nv12);
        fprintf(stderr, "error: cannot write --out '%s' (%d: %s)\n",
                out_path, rc, xring_vpu_strerror(rc));
        return 1;
    }

    if (ref_path) {
        uint8_t *ref_buf = NULL;
        size_t ref_len = 0u;

        rc = xring_vpu_read_file_bounded(ref_path, 64u * 1024u * 1024u, &ref_buf, &ref_len);
        if (rc != 0) {
            free(nv12);
            fprintf(stderr, "error: cannot read --ref '%s' (%d: %s)\n",
                    ref_path, rc, xring_vpu_strerror(rc));
            return 1;
        }
        if (ref_len != nv12_len) {
            free(ref_buf);
            free(nv12);
            fprintf(stderr, "error: --ref size mismatch (%zu != %zu)\n", ref_len, nv12_len);
            return 1;
        }
        rc = xring_vpu_nv12_compare(nv12, ref_buf, res.out_width, res.out_height, &ref_diff);
        free(ref_buf);
        if (rc != 0) {
            free(nv12);
            fprintf(stderr, "error: NV12 compare failed (%d: %s)\n", rc, xring_vpu_strerror(rc));
            return 1;
        }
        ref_checked = true;
        if ((!mock_mode || strict_ref) && !ref_diff.exact_match)
            exit_rc = 1;
    }

    free(nv12);

    if (json) {
        printf("{\"status\":\"%s\",\"mode\":\"%s\",\"profile_idc\":%u,\"level_idc\":%u,"
               "\"width\":%u,\"height\":%u,\"coded_width\":%u,\"coded_height\":%u,"
               "\"ystride\":%u,\"cstride\":%u,\"nv12_bytes\":%zu,"
               "\"hw_build_id\":\"0x%08x\",\"cmdbuf_id\":%u,\"vcmd_words\":%u,"
               "\"exe_status\":%u,\"swreg0_hw_id\":\"0x%08x\",\"swreg1_irq_status\":\"0x%08x\","
               "\"dec_rdy_int\":%s,\"elapsed_us\":%llu,"
               "\"stream_iova\":\"0x%016llx\",\"recon_y_iova\":\"0x%016llx\","
               "\"dmv_iova\":\"0x%016llx\",\"aux_qtable_iova\":\"0x%016llx\","
               "\"diff_mv_iova\":\"0x%016llx\","
               "\"strm_status_iova\":\"0x%016llx\",\"qp_out_iova\":\"0x%016llx\","
               "\"pp0_y_iova\":\"0x%016llx\",\"pp0_c_iova\":\"0x%016llx\","
               "\"pp0_lanczos_iova\":\"0x%016llx\","
               "\"swreg3\":\"0x%08x\",\"cabac\":%s,\"trans8x8\":%s,"
               "\"scaling_list\":%s,\"enable_dmv_and_poc\":%s,"
               "\"mock_audit_passed\":%s,\"mock_verified_regs\":%u",
               exit_rc == 0 ? "PASS" : "FAIL",
               mock_mode ? "mock" : "hardware",
               res.frame.sps.profile_idc, res.frame.sps.level_idc,
               res.out_width, res.out_height,
               res.frame.sps.coded_width, res.frame.sps.coded_height,
               res.out_ystride, res.out_cstride, res.nv12_size,
               res.health.hw_build_id, res.cmdbuf_id, res.vcmd_word_count,
               res.exe_status, res.status_words[0], res.status_words[1],
               res.dec_rdy_int ? "true" : "false",
               (unsigned long long)elapsed_us,
               (unsigned long long)res.stream_iova,
               (unsigned long long)res.recon_y_iova,
               (unsigned long long)res.dmv_iova,
               (unsigned long long)res.aux_qtable_iova,
               (unsigned long long)res.diff_mv_iova,
               (unsigned long long)res.strm_status_iova,
               (unsigned long long)res.qp_out_iova,
               (unsigned long long)res.pp0_y_iova,
               (unsigned long long)res.pp0_c_iova,
               (unsigned long long)res.pp0_lanczos_iova,
               res.swreg3,
               res.cabac_enabled ? "true" : "false",
               res.trans8x8_enabled ? "true" : "false",
               res.scaling_list_enabled ? "true" : "false",
               res.enable_dmv_and_poc ? "true" : "false",
               res.mock_audit_passed ? "true" : "false",
               res.mock_verified_regs);
        if (ref_checked) {
            printf(",\"ref_check\":{\"exact_match\":%s,\"total_bytes\":%zu,"
                   "\"mismatch_bytes\":%zu,\"max_abs_diff_y\":%u,"
                   "\"max_abs_diff_uv\":%u,\"mean_abs_diff_x1000\":%u}",
                   ref_diff.exact_match ? "true" : "false",
                   ref_diff.total_bytes, ref_diff.mismatch_bytes,
                   ref_diff.max_abs_diff_y, ref_diff.max_abs_diff_uv,
                   ref_diff.mean_abs_diff_x1000);
        }
        printf("}\n");
    } else {
        printf("decode-h264-frame %s mode=%s %ux%u ystride=%u cmdbuf_id=%u vcmd_words=%u "
               "swreg1=0x%08x dec_rdy=%u nv12=%zu elapsed_us=%llu",
               exit_rc == 0 ? "PASS" : "FAIL",
               mock_mode ? "mock" : "hardware",
               res.out_width, res.out_height, res.out_ystride,
               res.cmdbuf_id, res.vcmd_word_count, res.status_words[1],
               res.dec_rdy_int ? 1u : 0u, res.nv12_size,
               (unsigned long long)elapsed_us);
        if (ref_checked) {
            printf(" ref_exact=%u ref_mismatch=%zu max_dy=%u max_duv=%u",
                   ref_diff.exact_match ? 1u : 0u, ref_diff.mismatch_bytes,
                   ref_diff.max_abs_diff_y, ref_diff.max_abs_diff_uv);
        }
        printf("\n");
    }
    if (exit_rc != 0 && ref_checked) {
        fprintf(stderr,
                "error: reference NV12 mismatch (mismatch_bytes=%zu max_dy=%u max_duv=%u)\n",
                ref_diff.mismatch_bytes, ref_diff.max_abs_diff_y, ref_diff.max_abs_diff_uv);
    }
    return exit_rc;
}

static int cmd_decode_h264_stream(int argc, char **argv)
{
    const char *in_path = NULL;
    const char *out_path = NULL;
    const char *dev_path = NULL;
    const char *memmap_path = NULL;
    const char *heap_path = NULL;
    const char *ref_path = NULL;
    uint32_t stride_align = 16u;
    uint32_t max_frames = 0u;
    uint32_t timeout_ms = DEFAULT_SUBMIT_TIMEOUT_MS;
    bool has_align = false;
    bool has_max_frames = false;
    bool has_timeout = false;
    bool mock_mode = false;
    bool strict_ref = false;
    bool json = false;
    uint8_t *annexb = NULL;
    size_t annexb_len = 0u;
    uint8_t *nv12 = NULL;
    size_t nv12_len = 0u;
    struct xring_vpu_h264_decode_opts opts;
    struct xring_vpu_h264_stream_result *res = NULL;
    struct xring_vpu_dev_ops pos_ops;
    struct xring_vpu_dmabuf_ops pos_dma_ops;
    struct submit_timeout_ctx tctx;
    struct timespec ts0;
    struct timespec ts1;
    uint64_t elapsed_us = 0u;
    bool ref_checked = false;
    bool ref_all_exact = true;
    uint32_t ref_exact_frames = 0u;
    size_t ref_total_bytes = 0u;
    size_t ref_mismatch_bytes = 0u;
    uint8_t ref_max_dy = 0u;
    uint8_t ref_max_duv = 0u;
    size_t ref_frame_mismatch[XRING_VPU_H264_RESULT_MAX_FRAMES];
    uint8_t ref_frame_max_dy[XRING_VPU_H264_RESULT_MAX_FRAMES];
    uint8_t ref_frame_max_duv[XRING_VPU_H264_RESULT_MAX_FRAMES];
    uint32_t ref_recorded = 0u;
    int exit_rc = 0;
    int i;
    int rc;

    memset(ref_frame_mismatch, 0, sizeof(ref_frame_mismatch));
    memset(ref_frame_max_dy, 0, sizeof(ref_frame_max_dy));
    memset(ref_frame_max_duv, 0, sizeof(ref_frame_max_duv));

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--in") == 0) {
            if (in_path) { fprintf(stderr, "error: duplicate --in\n"); return 2; }
            in_path = need_opt_val(argc, argv, &i, "--in");
            if (!in_path) return 2;
        } else if (strcmp(argv[i], "--out") == 0) {
            if (out_path) { fprintf(stderr, "error: duplicate --out\n"); return 2; }
            out_path = need_opt_val(argc, argv, &i, "--out");
            if (!out_path) return 2;
        } else if (strcmp(argv[i], "--dev") == 0) {
            if (dev_path) { fprintf(stderr, "error: duplicate --dev\n"); return 2; }
            dev_path = need_opt_val(argc, argv, &i, "--dev");
            if (!dev_path) return 2;
        } else if (strcmp(argv[i], "--memmap-dev") == 0) {
            if (memmap_path) { fprintf(stderr, "error: duplicate --memmap-dev\n"); return 2; }
            memmap_path = need_opt_val(argc, argv, &i, "--memmap-dev");
            if (!memmap_path) return 2;
        } else if (strcmp(argv[i], "--heap") == 0) {
            if (heap_path) { fprintf(stderr, "error: duplicate --heap\n"); return 2; }
            heap_path = need_opt_val(argc, argv, &i, "--heap");
            if (!heap_path) return 2;
        } else if (strcmp(argv[i], "--ref") == 0) {
            if (ref_path) { fprintf(stderr, "error: duplicate --ref\n"); return 2; }
            ref_path = need_opt_val(argc, argv, &i, "--ref");
            if (!ref_path) return 2;
        } else if (strcmp(argv[i], "--stride-align") == 0) {
            const char *v;
            if (has_align) { fprintf(stderr, "error: duplicate --stride-align\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--stride-align");
            if (!v || !parse_u32_strict(v, 10, &stride_align) ||
                stride_align < 16u || stride_align > 2048u ||
                (stride_align & (stride_align - 1u)) != 0u) {
                fprintf(stderr, "error: invalid --stride-align (must be pow2 in 16..2048)\n");
                return 2;
            }
            has_align = true;
        } else if (strcmp(argv[i], "--max-frames") == 0) {
            const char *v;
            if (has_max_frames) { fprintf(stderr, "error: duplicate --max-frames\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--max-frames");
            if (!v || !parse_u32_strict(v, 10, &max_frames) ||
                max_frames == 0u || max_frames > XRING_VPU_H264_MAX_STREAM_FRAMES) {
                fprintf(stderr, "error: invalid --max-frames (must be 1..%u)\n",
                        XRING_VPU_H264_MAX_STREAM_FRAMES);
                return 2;
            }
            has_max_frames = true;
        } else if (strcmp(argv[i], "--timeout-ms") == 0) {
            const char *v;
            if (has_timeout) { fprintf(stderr, "error: duplicate --timeout-ms\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--timeout-ms");
            if (!v || !parse_u32_strict(v, 10, &timeout_ms) ||
                timeout_ms == 0u || timeout_ms > MAX_SUBMIT_TIMEOUT_MS) {
                fprintf(stderr, "error: invalid --timeout-ms (must be 1..%u)\n",
                        MAX_SUBMIT_TIMEOUT_MS);
                return 2;
            }
            has_timeout = true;
        } else if (strcmp(argv[i], "--mock") == 0 && !mock_mode) {
            mock_mode = true;
        } else if (strcmp(argv[i], "--strict-ref") == 0 && !strict_ref) {
            strict_ref = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (!in_path || !out_path) {
        fprintf(stderr, "error: decode-h264-stream requires --in and --out\n");
        return 2;
    }

    rc = xring_vpu_read_file_bounded(in_path, XRING_VPU_H264_MAX_STREAM_BYTES,
                                     &annexb, &annexb_len);
    if (rc != 0) {
        fprintf(stderr, "error: cannot read --in '%s' (%d: %s)\n",
                in_path, rc, xring_vpu_strerror(rc));
        return 1;
    }

    res = (struct xring_vpu_h264_stream_result *)calloc(1u, sizeof(*res));
    if (!res) {
        free(annexb);
        fprintf(stderr, "error: out of memory\n");
        return 1;
    }

    memset(&opts, 0, sizeof(opts));
    opts.vdec_dev_path = dev_path;
    opts.memmap_dev_path = memmap_path;
    opts.dma_heap_path = heap_path;
    opts.pp0_stride_align = stride_align;
    opts.mock_mode = mock_mode;
    opts.max_frames = max_frames;

    if (!mock_mode) {
        xring_vpu_posix_dev_ops(&pos_ops);
        xring_vpu_posix_dmabuf_ops(&pos_dma_ops);
        memset(&tctx, 0, sizeof(tctx));
        tctx.orig_ioctl_fn = pos_ops.ioctl_fn;
        tctx.orig_user_ctx = pos_ops.user_ctx;
        tctx.timeout_ms = timeout_ms;
        pos_ops.ioctl_fn = submit_ioctl_timeout_wrap;
        pos_ops.user_ctx = &tctx;
        opts.dev_ops = &pos_ops;
        opts.dmabuf_ops = &pos_dma_ops;
    }

    clock_gettime(CLOCK_MONOTONIC, &ts0);
    rc = xring_vpu_h264_decode_stream(annexb, annexb_len, &opts, &nv12, &nv12_len, res);
    clock_gettime(CLOCK_MONOTONIC, &ts1);
    elapsed_us = timespec_diff_us(&ts0, &ts1);
    free(annexb);

    if (rc != 0) {
        if (json) {
            printf("{\"status\":\"FAIL\",\"mode\":\"%s\",\"errno\":%d,\"error\":\"%s\","
                   "\"frames_decoded\":%u,\"last_exe_status\":%u,"
                   "\"last_swreg1_irq_status\":\"0x%08x\","
                   "\"mock_audit_passed\":%s,\"elapsed_us\":%llu}\n",
                   mock_mode ? "mock" : "hardware",
                   rc, xring_vpu_strerror(rc),
                   res->frames_decoded, res->last_exe_status,
                   res->last_swreg1_irq_status,
                   res->all_mock_audits_passed ? "true" : "false",
                   (unsigned long long)elapsed_us);
        }
        fprintf(stderr,
                "error: decode-h264-stream failed (%d: %s) frames_decoded=%u "
                "last_exe_status=%u last_swreg1=0x%08x\n",
                rc, xring_vpu_strerror(rc), res->frames_decoded,
                res->last_exe_status, res->last_swreg1_irq_status);
        free(nv12);
        free(res);
        return 1;
    }

    rc = xring_vpu_write_file_atomic(out_path, nv12, nv12_len);
    if (rc != 0) {
        free(nv12);
        free(res);
        fprintf(stderr, "error: cannot write --out '%s' (%d: %s)\n",
                out_path, rc, xring_vpu_strerror(rc));
        return 1;
    }

    if (ref_path) {
        uint8_t *ref_buf = NULL;
        size_t ref_len = 0u;
        uint32_t fi;

        rc = xring_vpu_read_file_bounded(ref_path, 256u * 1024u * 1024u, &ref_buf, &ref_len);
        if (rc != 0) {
            free(nv12);
            free(res);
            fprintf(stderr, "error: cannot read --ref '%s' (%d: %s)\n",
                    ref_path, rc, xring_vpu_strerror(rc));
            return 1;
        }
        if (ref_len != nv12_len || res->frame_nv12_bytes == 0u ||
            nv12_len / res->frame_nv12_bytes != (size_t)res->frames_decoded ||
            nv12_len % res->frame_nv12_bytes != 0u) {
            free(ref_buf);
            free(nv12);
            free(res);
            fprintf(stderr, "error: --ref size mismatch (%zu != %zu)\n", ref_len, nv12_len);
            return 1;
        }
        for (fi = 0u; fi < res->frames_decoded; fi++) {
            struct xring_vpu_nv12_diff fd;
            size_t off = (size_t)fi * res->frame_nv12_bytes;
            memset(&fd, 0, sizeof(fd));
            rc = xring_vpu_nv12_compare(nv12 + off, ref_buf + off,
                                        res->out_width, res->out_height, &fd);
            if (rc != 0) {
                free(ref_buf);
                free(nv12);
                free(res);
                fprintf(stderr, "error: NV12 compare failed on frame %u (%d: %s)\n",
                        fi, rc, xring_vpu_strerror(rc));
                return 1;
            }
            ref_total_bytes += fd.total_bytes;
            ref_mismatch_bytes += fd.mismatch_bytes;
            if (fd.max_abs_diff_y > ref_max_dy)
                ref_max_dy = fd.max_abs_diff_y;
            if (fd.max_abs_diff_uv > ref_max_duv)
                ref_max_duv = fd.max_abs_diff_uv;
            if (fd.exact_match)
                ref_exact_frames++;
            else
                ref_all_exact = false;
            if (fi < XRING_VPU_H264_RESULT_MAX_FRAMES) {
                ref_frame_mismatch[fi] = fd.mismatch_bytes;
                ref_frame_max_dy[fi] = fd.max_abs_diff_y;
                ref_frame_max_duv[fi] = fd.max_abs_diff_uv;
                ref_recorded = fi + 1u;
            }
        }
        free(ref_buf);
        ref_checked = true;
        if ((!mock_mode || strict_ref) && !ref_all_exact)
            exit_rc = 1;
    }

    free(nv12);

    if (json) {
        uint32_t fi;
        printf("{\"status\":\"%s\",\"mode\":\"%s\",\"profile_idc\":%u,\"level_idc\":%u,"
               "\"width\":%u,\"height\":%u,\"coded_width\":%u,\"coded_height\":%u,"
               "\"crop_x\":%u,\"crop_y\":%u,"
               "\"ystride\":%u,\"cstride\":%u,\"frames_decoded\":%u,\"frames_recorded\":%u,"
               "\"dpb_pool_slots\":%u,\"dmabufs_allocated\":%u,"
               "\"frame_nv12_bytes\":%zu,\"total_nv12_bytes\":%zu,"
               "\"cabac\":%s,\"trans8x8\":%s,\"scaling_list\":%s,"
               "\"weighted_pred\":%s,\"enable_dmv_and_poc\":%s,"
               "\"hw_build_id\":\"0x%08x\",\"last_exe_status\":%u,"
               "\"last_swreg0_hw_id\":\"0x%08x\",\"last_swreg1_irq_status\":\"0x%08x\","
               "\"elapsed_us\":%llu,\"mock_audit_passed\":%s,\"min_mock_verified_regs\":%u,"
               "\"frames\":[",
               exit_rc == 0 ? "PASS" : "FAIL",
               mock_mode ? "mock" : "hardware",
               res->sps.profile_idc, res->sps.level_idc,
               res->out_width, res->out_height,
               res->sps.coded_width, res->sps.coded_height,
               res->sps.crop_x, res->sps.crop_y,
               res->out_ystride, res->out_cstride,
               res->frames_decoded, res->frames_recorded,
               res->dpb_pool_slots, res->dmabufs_allocated,
               res->frame_nv12_bytes, res->total_nv12_bytes,
               res->cabac_enabled ? "true" : "false",
               res->trans8x8_enabled ? "true" : "false",
               res->scaling_list_enabled ? "true" : "false",
               res->weighted_pred_enabled ? "true" : "false",
               res->enable_dmv_and_poc ? "true" : "false",
               res->health.hw_build_id, res->last_exe_status,
               res->last_swreg0_hw_id, res->last_swreg1_irq_status,
               (unsigned long long)elapsed_us,
               res->all_mock_audits_passed ? "true" : "false",
               res->min_mock_verified_regs);
        for (fi = 0u; fi < res->frames_recorded && fi < XRING_VPU_H264_RESULT_MAX_FRAMES; fi++) {
            const struct xring_vpu_h264_frame_summary *fs = &res->frames[fi];
            printf("%s{\"index\":%u,\"slice_type\":%u,\"frame_num\":%u,\"poc\":%d,"
                   "\"is_idr\":%s,\"is_ref\":%s,\"valid_refs\":%u,\"dpb_slot\":%u,"
                   "\"cmdbuf_id\":%u,\"vcmd_words\":%u,\"exe_status\":%u,"
                   "\"swreg1\":\"0x%08x\",\"swreg3\":\"0x%08x\","
                   "\"swreg38\":\"0x%08x\",\"swreg39\":\"0x%08x\","
                   "\"recon_y_iova\":\"0x%016llx\",\"dmv_iova\":\"0x%016llx\","
                   "\"dec_rdy_int\":%s,\"mock_audit_passed\":%s,\"mock_verified_regs\":%u}",
                   fi > 0u ? "," : "",
                   fs->frame_index, fs->slice_type, fs->frame_num, fs->poc,
                   fs->is_idr ? "true" : "false", fs->is_ref ? "true" : "false",
                   fs->valid_ref_count, fs->dpb_slot_used,
                   fs->cmdbuf_id, fs->vcmd_word_count, fs->exe_status,
                   fs->swreg1_irq_status, fs->swreg3,
                   fs->swreg38_lterm_mask, fs->swreg39_valid_mask,
                   (unsigned long long)fs->recon_y_iova,
                   (unsigned long long)fs->dmv_iova,
                   fs->dec_rdy_int ? "true" : "false",
                   fs->mock_audit_passed ? "true" : "false",
                   fs->mock_verified_regs);
        }
        printf("]");
        if (ref_checked) {
            printf(",\"ref_check\":{\"exact_match\":%s,\"exact_frames\":%u,"
                   "\"total_frames\":%u,\"total_bytes\":%zu,\"mismatch_bytes\":%zu,"
                   "\"max_abs_diff_y\":%u,\"max_abs_diff_uv\":%u,\"per_frame\":[",
                   ref_all_exact ? "true" : "false",
                   ref_exact_frames, res->frames_decoded,
                   ref_total_bytes, ref_mismatch_bytes,
                   ref_max_dy, ref_max_duv);
            for (fi = 0u; fi < ref_recorded; fi++) {
                printf("%s{\"index\":%u,\"mismatch_bytes\":%zu,\"max_dy\":%u,\"max_duv\":%u}",
                       fi > 0u ? "," : "", fi,
                       ref_frame_mismatch[fi], ref_frame_max_dy[fi], ref_frame_max_duv[fi]);
            }
            printf("]}");
        }
        printf("}\n");
    } else {
        printf("decode-h264-stream %s mode=%s profile=%u %ux%u (coded %ux%u) frames=%u "
               "dpb_pool=%u dmabufs=%u ystride=%u total_nv12=%zu cabac=%u trans8x8=%u "
               "cqm=%u last_swreg1=0x%08x elapsed_us=%llu",
               exit_rc == 0 ? "PASS" : "FAIL",
               mock_mode ? "mock" : "hardware",
               res->sps.profile_idc, res->out_width, res->out_height,
               res->sps.coded_width, res->sps.coded_height,
               res->frames_decoded, res->dpb_pool_slots, res->dmabufs_allocated,
               res->out_ystride, res->total_nv12_bytes,
               res->cabac_enabled ? 1u : 0u,
               res->trans8x8_enabled ? 1u : 0u,
               res->scaling_list_enabled ? 1u : 0u,
               res->last_swreg1_irq_status,
               (unsigned long long)elapsed_us);
        if (ref_checked) {
            printf(" ref_exact=%u exact_frames=%u/%u ref_mismatch=%zu max_dy=%u max_duv=%u",
                   ref_all_exact ? 1u : 0u, ref_exact_frames, res->frames_decoded,
                   ref_mismatch_bytes, ref_max_dy, ref_max_duv);
        }
        printf("\n");
    }
    if (exit_rc != 0 && ref_checked) {
        fprintf(stderr,
                "error: reference NV12 mismatch (exact_frames=%u/%u mismatch_bytes=%zu "
                "max_dy=%u max_duv=%u)\n",
                ref_exact_frames, res->frames_decoded, ref_mismatch_bytes,
                ref_max_dy, ref_max_duv);
    }
    free(res);
    return exit_rc;
}

static int cmd_decode_hevc_frame(int argc, char **argv)
{
    const char *in_path = NULL;
    const char *out_path = NULL;
    const char *dev_path = NULL;
    const char *memmap_path = NULL;
    const char *heap_path = NULL;
    const char *ref_path = NULL;
    enum xring_vpu_hevc_out_fmt req_fmt = XRING_VPU_HEVC_OUT_AUTO;
    bool has_fmt = false;
    bool cut_8bits_flag = false;
    uint32_t stride_align = 16u;
    uint32_t timeout_ms = DEFAULT_SUBMIT_TIMEOUT_MS;
    bool has_align = false;
    bool has_timeout = false;
    bool mock_mode = false;
    bool strict_ref = false;
    bool strict_low6 = false;
    bool json = false;
    uint8_t *annexb = NULL;
    size_t annexb_len = 0u;
    uint8_t *pixels = NULL;
    size_t pixels_len = 0u;
    struct xring_vpu_hevc_decode_opts opts;
    struct xring_vpu_hevc_decode_result res;
    struct xring_vpu_dev_ops pos_ops;
    struct xring_vpu_dmabuf_ops pos_dma_ops;
    struct submit_timeout_ctx tctx;
    struct timespec ts0;
    struct timespec ts1;
    uint64_t elapsed_us = 0u;
    struct xring_vpu_nv12_diff nv12_diff;
    struct xring_vpu_p010_diff p010_diff;
    bool ref_checked = false;
    bool low6_failed = false;
    int exit_rc = 0;
    int i;
    int rc;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--in") == 0) {
            if (in_path) { fprintf(stderr, "error: duplicate --in\n"); return 2; }
            in_path = need_opt_val(argc, argv, &i, "--in");
            if (!in_path) return 2;
        } else if (strcmp(argv[i], "--out") == 0) {
            if (out_path) { fprintf(stderr, "error: duplicate --out\n"); return 2; }
            out_path = need_opt_val(argc, argv, &i, "--out");
            if (!out_path) return 2;
        } else if (strcmp(argv[i], "--fmt") == 0) {
            const char *v;
            if (has_fmt) { fprintf(stderr, "error: duplicate --fmt\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--fmt");
            if (!v) return 2;
            if (strcmp(v, "auto") == 0)
                req_fmt = XRING_VPU_HEVC_OUT_AUTO;
            else if (strcmp(v, "nv12") == 0)
                req_fmt = XRING_VPU_HEVC_OUT_NV12;
            else if (strcmp(v, "p010") == 0)
                req_fmt = XRING_VPU_HEVC_OUT_P010;
            else {
                fprintf(stderr, "error: invalid --fmt '%s' (must be auto|nv12|p010)\n", v);
                return 2;
            }
            has_fmt = true;
        } else if (strcmp(argv[i], "--cut-8bits") == 0 && !cut_8bits_flag) {
            cut_8bits_flag = true;
        } else if (strcmp(argv[i], "--dev") == 0) {
            if (dev_path) { fprintf(stderr, "error: duplicate --dev\n"); return 2; }
            dev_path = need_opt_val(argc, argv, &i, "--dev");
            if (!dev_path) return 2;
        } else if (strcmp(argv[i], "--memmap-dev") == 0) {
            if (memmap_path) { fprintf(stderr, "error: duplicate --memmap-dev\n"); return 2; }
            memmap_path = need_opt_val(argc, argv, &i, "--memmap-dev");
            if (!memmap_path) return 2;
        } else if (strcmp(argv[i], "--heap") == 0) {
            if (heap_path) { fprintf(stderr, "error: duplicate --heap\n"); return 2; }
            heap_path = need_opt_val(argc, argv, &i, "--heap");
            if (!heap_path) return 2;
        } else if (strcmp(argv[i], "--ref") == 0) {
            if (ref_path) { fprintf(stderr, "error: duplicate --ref\n"); return 2; }
            ref_path = need_opt_val(argc, argv, &i, "--ref");
            if (!ref_path) return 2;
        } else if (strcmp(argv[i], "--stride-align") == 0) {
            const char *v;
            if (has_align) { fprintf(stderr, "error: duplicate --stride-align\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--stride-align");
            if (!v || !parse_u32_strict(v, 10, &stride_align) ||
                stride_align < 16u || stride_align > 2048u ||
                (stride_align & (stride_align - 1u)) != 0u) {
                fprintf(stderr, "error: invalid --stride-align (must be pow2 in 16..2048)\n");
                return 2;
            }
            has_align = true;
        } else if (strcmp(argv[i], "--timeout-ms") == 0) {
            const char *v;
            if (has_timeout) { fprintf(stderr, "error: duplicate --timeout-ms\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--timeout-ms");
            if (!v || !parse_u32_strict(v, 10, &timeout_ms) ||
                timeout_ms == 0u || timeout_ms > MAX_SUBMIT_TIMEOUT_MS) {
                fprintf(stderr, "error: invalid --timeout-ms (must be 1..%u)\n",
                        MAX_SUBMIT_TIMEOUT_MS);
                return 2;
            }
            has_timeout = true;
        } else if (strcmp(argv[i], "--mock") == 0 && !mock_mode) {
            mock_mode = true;
        } else if (strcmp(argv[i], "--strict-ref") == 0 && !strict_ref) {
            strict_ref = true;
        } else if (strcmp(argv[i], "--strict-p010-low6") == 0 && !strict_low6) {
            strict_low6 = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (!in_path || !out_path) {
        fprintf(stderr, "error: decode-hevc-frame requires --in and --out\n");
        return 2;
    }
    if (cut_8bits_flag) {
        if (has_fmt && req_fmt == XRING_VPU_HEVC_OUT_P010) {
            fprintf(stderr, "error: --cut-8bits conflicts with --fmt p010\n");
            return 2;
        }
        req_fmt = XRING_VPU_HEVC_OUT_NV12;
    }

    rc = xring_vpu_read_file_bounded(in_path, XRING_VPU_HEVC_MAX_STREAM_BYTES,
                                     &annexb, &annexb_len);
    if (rc != 0) {
        fprintf(stderr, "error: cannot read --in '%s' (%d: %s)\n",
                in_path, rc, xring_vpu_strerror(rc));
        return 1;
    }

    memset(&opts, 0, sizeof(opts));
    memset(&res, 0, sizeof(res));
    memset(&nv12_diff, 0, sizeof(nv12_diff));
    memset(&p010_diff, 0, sizeof(p010_diff));
    opts.vdec_dev_path = dev_path;
    opts.memmap_dev_path = memmap_path;
    opts.dma_heap_path = heap_path;
    opts.out_fmt = req_fmt;
    opts.pp0_stride_align = stride_align;
    opts.mock_mode = mock_mode;

    if (!mock_mode) {
        xring_vpu_posix_dev_ops(&pos_ops);
        xring_vpu_posix_dmabuf_ops(&pos_dma_ops);
        memset(&tctx, 0, sizeof(tctx));
        tctx.orig_ioctl_fn = pos_ops.ioctl_fn;
        tctx.orig_user_ctx = pos_ops.user_ctx;
        tctx.timeout_ms = timeout_ms;
        pos_ops.ioctl_fn = submit_ioctl_timeout_wrap;
        pos_ops.user_ctx = &tctx;
        opts.dev_ops = &pos_ops;
        opts.dmabuf_ops = &pos_dma_ops;
    }

    clock_gettime(CLOCK_MONOTONIC, &ts0);
    rc = xring_vpu_hevc_decode_frame(annexb, annexb_len, &opts, &pixels, &pixels_len, &res);
    clock_gettime(CLOCK_MONOTONIC, &ts1);
    elapsed_us = timespec_diff_us(&ts0, &ts1);
    free(annexb);

    if (rc != 0) {
        if (json) {
            printf("{\"status\":\"FAIL\",\"codec\":\"hevc\",\"mode\":\"%s\",\"errno\":%d,"
                   "\"error\":\"%s\",\"exe_status\":%u,\"swreg1_irq_status\":\"0x%08x\","
                   "\"mock_audit_passed\":%s,\"elapsed_us\":%llu}\n",
                   mock_mode ? "mock" : "hardware",
                   rc, xring_vpu_strerror(rc),
                   res.exe_status, res.status_words[1],
                   res.mock_audit_passed ? "true" : "false",
                   (unsigned long long)elapsed_us);
        }
        fprintf(stderr, "error: decode-hevc-frame failed (%d: %s) exe_status=%u swreg1=0x%08x\n",
                rc, xring_vpu_strerror(rc), res.exe_status, res.status_words[1]);
        return 1;
    }

    rc = xring_vpu_write_file_atomic(out_path, pixels, pixels_len);
    if (rc != 0) {
        free(pixels);
        fprintf(stderr, "error: cannot write --out '%s' (%d: %s)\n",
                out_path, rc, xring_vpu_strerror(rc));
        return 1;
    }

    if (strict_low6 && res.out_fmt == XRING_VPU_HEVC_OUT_P010 && res.p010_low6_nonzero > 0u) {
        low6_failed = true;
        exit_rc = 1;
    }

    if (ref_path) {
        uint8_t *ref_buf = NULL;
        size_t ref_len = 0u;

        rc = xring_vpu_read_file_bounded(ref_path, 64u * 1024u * 1024u, &ref_buf, &ref_len);
        if (rc != 0) {
            free(pixels);
            fprintf(stderr, "error: cannot read --ref '%s' (%d: %s)\n",
                    ref_path, rc, xring_vpu_strerror(rc));
            return 1;
        }
        if (ref_len != pixels_len) {
            free(ref_buf);
            free(pixels);
            fprintf(stderr, "error: --ref size mismatch (%zu != %zu)\n", ref_len, pixels_len);
            return 1;
        }
        if (res.out_fmt == XRING_VPU_HEVC_OUT_P010) {
            rc = xring_vpu_p010_compare(pixels, ref_buf, res.out_width, res.out_height, &p010_diff);
        } else {
            rc = xring_vpu_nv12_compare(pixels, ref_buf, res.out_width, res.out_height, &nv12_diff);
        }
        free(ref_buf);
        if (rc != 0) {
            free(pixels);
            fprintf(stderr, "error: reference compare failed (%d: %s)\n",
                    rc, xring_vpu_strerror(rc));
            return 1;
        }
        ref_checked = true;
        if ((!mock_mode || strict_ref) &&
            ((res.out_fmt == XRING_VPU_HEVC_OUT_P010 && !p010_diff.exact_match) ||
             (res.out_fmt != XRING_VPU_HEVC_OUT_P010 && !nv12_diff.exact_match))) {
            exit_rc = 1;
        }
    }

    free(pixels);

    {
        const char *fmt_str = (res.out_fmt == XRING_VPU_HEVC_OUT_P010) ? "p010" : "nv12";
        uint32_t bit_depth = 8u + (uint32_t)res.frame.sps.bit_depth_luma_minus8;
        uint32_t ctb_size = 1u << res.frame.sps.log2_max_cb_size;

        if (json) {
            printf("{\"status\":\"%s\",\"codec\":\"hevc\",\"mode\":\"%s\","
                   "\"profile_idc\":%u,\"level_idc\":%u,\"bit_depth\":%u,"
                   "\"out_fmt\":\"%s\",\"cut_8bits\":%s,"
                   "\"width\":%u,\"height\":%u,\"coded_width\":%u,\"coded_height\":%u,"
                   "\"ctb_size\":%u,\"wpp\":%s,\"nal_unit_type\":%u,\"hdr_skip_bits\":%u,"
                   "\"recon_stride\":%u,\"ystride\":%u,\"cstride\":%u,\"out_bytes\":%zu,"
                   "\"p010_low6_nonzero\":%zu,\"tile_info\":[%u,%u],"
                   "\"hw_build_id\":\"0x%08x\",\"cmdbuf_id\":%u,\"vcmd_words\":%u,"
                   "\"exe_status\":%u,\"swreg0_hw_id\":\"0x%08x\",\"swreg1_irq_status\":\"0x%08x\","
                   "\"dec_rdy_int\":%s,\"elapsed_us\":%llu,"
                   "\"stream_iova\":\"0x%016llx\",\"recon_y_iova\":\"0x%016llx\","
                   "\"recon_c_iova\":\"0x%016llx\",\"dmv_iova\":\"0x%016llx\","
                   "\"misc_sl_iova\":\"0x%016llx\",\"misc_tile_iova\":\"0x%016llx\","
                   "\"strm_status_iova\":\"0x%016llx\",\"qp_out_iova\":\"0x%016llx\","
                   "\"pp0_y_iova\":\"0x%016llx\",\"pp0_c_iova\":\"0x%016llx\","
                   "\"pp0_lanczos_iova\":\"0x%016llx\","
                   "\"swreg2\":\"0x%08x\",\"swreg3\":\"0x%08x\",\"swreg8\":\"0x%08x\","
                   "\"swreg10\":\"0x%08x\",\"swreg314\":\"0x%08x\","
                   "\"swreg384\":\"0x%08x\",\"swreg391\":\"0x%08x\","
                   "\"mock_audit_passed\":%s,\"mock_verified_regs\":%u",
                   exit_rc == 0 ? "PASS" : "FAIL",
                   mock_mode ? "mock" : "hardware",
                   res.frame.sps.general_profile_idc, res.frame.sps.general_level_idc,
                   bit_depth, fmt_str, res.cut_8bits ? "true" : "false",
                   res.out_width, res.out_height,
                   res.frame.sps.pic_width_in_luma_samples,
                   res.frame.sps.pic_height_in_luma_samples,
                   ctb_size, res.frame.pps.entropy_coding_sync_enabled_flag ? "true" : "false",
                   res.frame.slice.nal_unit_type, res.frame.slice.hdr_skip_bits,
                   res.layout.recon_stride_bytes, res.out_ystride, res.out_cstride, res.out_bytes,
                   res.p010_low6_nonzero, res.tile_info_ctb_w, res.tile_info_ctb_h,
                   res.health.hw_build_id, res.cmdbuf_id, res.vcmd_word_count,
                   res.exe_status, res.status_words[0], res.status_words[1],
                   res.dec_rdy_int ? "true" : "false",
                   (unsigned long long)elapsed_us,
                   (unsigned long long)res.stream_iova,
                   (unsigned long long)res.recon_y_iova,
                   (unsigned long long)res.recon_c_iova,
                   (unsigned long long)res.dmv_iova,
                   (unsigned long long)res.misc_sl_iova,
                   (unsigned long long)res.misc_tile_iova,
                   (unsigned long long)res.strm_status_iova,
                   (unsigned long long)res.qp_out_iova,
                   (unsigned long long)res.pp0_y_iova,
                   (unsigned long long)res.pp0_c_iova,
                   (unsigned long long)res.pp0_lanczos_iova,
                   res.swreg2, res.swreg3, res.swreg8, res.swreg10,
                   res.swreg314, res.swreg384, res.swreg391,
                   res.mock_audit_passed ? "true" : "false",
                   res.mock_verified_regs);
            if (ref_checked) {
                if (res.out_fmt == XRING_VPU_HEVC_OUT_P010) {
                    printf(",\"ref_check\":{\"fmt\":\"p010\",\"exact_match\":%s,"
                           "\"total_bytes\":%zu,\"total_samples\":%zu,"
                           "\"mismatch_bytes\":%zu,\"mismatch_samples\":%zu,"
                           "\"got_low6_nonzero\":%zu,\"ref_low6_nonzero\":%zu,"
                           "\"max_abs_diff_y10\":%u,\"max_abs_diff_uv10\":%u,"
                           "\"max_abs_diff_raw\":%u,\"mean_abs_diff_x1000\":%u,"
                           "\"got_min_u16\":\"0x%04x\",\"got_max_u16\":\"0x%04x\"}",
                           p010_diff.exact_match ? "true" : "false",
                           p010_diff.total_bytes, p010_diff.total_samples,
                           p010_diff.mismatch_bytes, p010_diff.mismatch_samples,
                           p010_diff.got_low6_nonzero, p010_diff.ref_low6_nonzero,
                           p010_diff.max_abs_diff_y10, p010_diff.max_abs_diff_uv10,
                           p010_diff.max_abs_diff_raw, p010_diff.mean_abs_diff_x1000,
                           p010_diff.got_min_u16, p010_diff.got_max_u16);
                } else {
                    printf(",\"ref_check\":{\"fmt\":\"nv12\",\"exact_match\":%s,"
                           "\"total_bytes\":%zu,\"mismatch_bytes\":%zu,"
                           "\"max_abs_diff_y\":%u,\"max_abs_diff_uv\":%u,"
                           "\"mean_abs_diff_x1000\":%u}",
                           nv12_diff.exact_match ? "true" : "false",
                           nv12_diff.total_bytes, nv12_diff.mismatch_bytes,
                           nv12_diff.max_abs_diff_y, nv12_diff.max_abs_diff_uv,
                           nv12_diff.mean_abs_diff_x1000);
                }
            }
            printf("}\n");
        } else {
            printf("decode-hevc-frame %s mode=%s profile=%u bd=%u fmt=%s %ux%u "
                   "rstr=%u ystride=%u cmdbuf_id=%u vcmd_words=%u swreg1=0x%08x "
                   "dec_rdy=%u bytes=%zu low6_nz=%zu elapsed_us=%llu",
                   exit_rc == 0 ? "PASS" : "FAIL",
                   mock_mode ? "mock" : "hardware",
                   res.frame.sps.general_profile_idc, bit_depth, fmt_str,
                   res.out_width, res.out_height, res.layout.recon_stride_bytes,
                   res.out_ystride, res.cmdbuf_id, res.vcmd_word_count,
                   res.status_words[1], res.dec_rdy_int ? 1u : 0u,
                   res.out_bytes, res.p010_low6_nonzero,
                   (unsigned long long)elapsed_us);
            if (ref_checked) {
                if (res.out_fmt == XRING_VPU_HEVC_OUT_P010) {
                    printf(" ref_exact=%u ref_mismatch=%zu max_dy10=%u max_duv10=%u",
                           p010_diff.exact_match ? 1u : 0u, p010_diff.mismatch_bytes,
                           p010_diff.max_abs_diff_y10, p010_diff.max_abs_diff_uv10);
                } else {
                    printf(" ref_exact=%u ref_mismatch=%zu max_dy=%u max_duv=%u",
                           nv12_diff.exact_match ? 1u : 0u, nv12_diff.mismatch_bytes,
                           nv12_diff.max_abs_diff_y, nv12_diff.max_abs_diff_uv);
                }
            }
            printf("\n");
        }
    }

    if (low6_failed) {
        fprintf(stderr, "error: P010 output has %zu samples with non-zero low 6 bits\n",
                res.p010_low6_nonzero);
    }
    if (exit_rc != 0 && ref_checked) {
        if (res.out_fmt == XRING_VPU_HEVC_OUT_P010 && !p010_diff.exact_match) {
            fprintf(stderr,
                    "error: reference P010 mismatch (mismatch_bytes=%zu max_dy10=%u max_duv10=%u low6_nz=%zu)\n",
                    p010_diff.mismatch_bytes, p010_diff.max_abs_diff_y10,
                    p010_diff.max_abs_diff_uv10, p010_diff.got_low6_nonzero);
        } else if (res.out_fmt != XRING_VPU_HEVC_OUT_P010 && !nv12_diff.exact_match) {
            fprintf(stderr,
                    "error: reference NV12 mismatch (mismatch_bytes=%zu max_dy=%u max_duv=%u)\n",
                    nv12_diff.mismatch_bytes, nv12_diff.max_abs_diff_y,
                    nv12_diff.max_abs_diff_uv);
        }
    }
    return exit_rc;
}

static int write_vp9_regs_dump(const char *path,
                               const struct xring_vpu_vp9_decode_result *res)
{
    size_t cap = 40960u;
    char *buf = (char *)malloc(cap);
    size_t pos = 0u;
    uint32_t i;
    int n;
    int rc;

    if (!buf)
        return -ENOMEM;

    n = snprintf(buf + pos, cap - pos,
                 "# VC9000D (hw_id=0x%08x hw_build_id=0x%08x) VP9 DEC_MODE=13 swreg dump\n"
                 "profile=%u bit_depth=%u is_keyframe=%u intra_only=%u fmt=%s cut_8bits=%u\n"
                 "display=%ux%u coded=%ux%u sb=%ux%u tiles=%ux%u hw_tile_rows=%u\n"
                 "hdr_bytes=%u tile_bytes=%u recon_stride=%u ystride=%u cstride=%u\n"
                 "tile_info0=[%u,%u,%u,%u] cmdbuf_id=%u vcmd_words=%u exe_status=%u\n",
                 res->health.vcd_hw_id, res->health.hw_build_id,
                 (unsigned)res->last_frame.profile, (unsigned)res->last_frame.bit_depth,
                 (unsigned)res->last_frame.is_keyframe, (unsigned)res->last_frame.intra_only,
                 (res->out_fmt == XRING_VPU_VP9_OUT_P010) ? "p010" : "nv12",
                 res->cut_8bits ? 1u : 0u,
                 res->last_frame.display_width, res->last_frame.display_height,
                 res->last_frame.coded_width, res->last_frame.coded_height,
                 res->last_frame.sb_cols, res->last_frame.sb_rows,
                 res->last_frame.tile_cols, res->last_frame.tile_rows,
                 res->last_frame.hw_tile_rows,
                 res->last_frame.header_bytes, res->last_frame.tile_data_bytes,
                 res->layout.recon_stride_bytes, res->out_ystride, res->out_cstride,
                 res->tile_info_head[0], res->tile_info_head[1],
                 res->tile_info_head[2], res->tile_info_head[3],
                 (unsigned)res->cmdbuf_id, res->vcmd_word_count, res->exe_status);
    if (n < 0 || (size_t)n >= cap - pos) {
        free(buf);
        return -ENOSPC;
    }
    pos += (size_t)n;

    for (i = 0u; i < XRING_VPU_VP9_SWREG_COUNT; i++) {
        n = snprintf(buf + pos, cap - pos, "swreg[%3u] (0x%03x) = 0x%08x\n",
                     i, i * 4u, res->last_swreg[i]);
        if (n < 0 || (size_t)n >= cap - pos) {
            free(buf);
            return -ENOSPC;
        }
        pos += (size_t)n;
    }

    rc = xring_vpu_write_file_atomic(path, (const uint8_t *)buf, pos);
    free(buf);
    return rc;
}

static int write_vp9_status_dump(const char *path,
                                 const struct xring_vpu_vp9_decode_result *res)
{
    uint8_t sraw[XRING_VPU_VDEC_STATUS_WORDS * 4u];
    uint32_t k;

    for (k = 0u; k < XRING_VPU_VDEC_STATUS_WORDS; k++) {
        uint32_t v = res->status_words[k];
        sraw[k * 4u + 0u] = (uint8_t)(v & 0xFFu);
        sraw[k * 4u + 1u] = (uint8_t)((v >> 8) & 0xFFu);
        sraw[k * 4u + 2u] = (uint8_t)((v >> 16) & 0xFFu);
        sraw[k * 4u + 3u] = (uint8_t)((v >> 24) & 0xFFu);
    }
    return xring_vpu_write_file_atomic(path, sraw, sizeof(sraw));
}

static int cmd_inspect_vp9(int argc, char **argv)
{
    const char *in_path = NULL;
    bool json = false;
    uint8_t *buf = NULL;
    size_t len = 0u;
    struct xring_vpu_vp9_stream_inspect *ins = NULL;
    int i;
    int rc;
    uint32_t k;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--in") == 0) {
            if (in_path) { fprintf(stderr, "error: duplicate --in\n"); return 2; }
            in_path = need_opt_val(argc, argv, &i, "--in");
            if (!in_path) return 2;
        } else if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!in_path) {
        fprintf(stderr, "error: inspect-vp9 requires --in\n");
        return 2;
    }

    rc = xring_vpu_read_file_bounded(in_path, XRING_VPU_VP9_MAX_STREAM_BYTES, &buf, &len);
    if (rc != 0) {
        fprintf(stderr, "error: cannot read --in '%s' (%d: %s)\n",
                in_path, rc, xring_vpu_strerror(rc));
        return 1;
    }

    ins = (struct xring_vpu_vp9_stream_inspect *)calloc(1u, sizeof(*ins));
    if (!ins) {
        free(buf);
        fprintf(stderr, "error: out of memory\n");
        return 1;
    }

    rc = xring_vpu_vp9_inspect_stream(buf, len, ins);
    free(buf);

    if (rc != 0) {
        if (json) {
            printf("{\"status\":\"FAIL\",\"codec\":\"vp9\",\"errno\":%d,\"error\":\"%s\"}\n",
                   rc, xring_vpu_strerror(rc));
        }
        fprintf(stderr, "error: inspect-vp9 failed (%d: %s)\n", rc, xring_vpu_strerror(rc));
        free(ins);
        return 1;
    }

    if (json) {
        printf("{\"status\":\"%s\",\"codec\":\"vp9\",\"container\":\"%s\","
               "\"packets\":%u,\"superframes\":%u,\"subframes\":%u,"
               "\"shown_frames\":%u,\"keyframes\":%u,\"intra_only\":%u,"
               "\"inter_frames\":%u,\"show_existing\":%u,"
               "\"max_tile_cols\":%u,\"max_tile_rows\":%u,"
               "\"has_resolution_change\":%s,"
               "\"single_frame_supported\":%s,\"stream_supported\":%s,"
               "\"reject_errno\":%d,\"entries\":[",
               ins->stream_supported ? "PASS" : "REJECT",
               (ins->container == XRING_VPU_VP9_CONTAINER_IVF) ? "ivf" : "raw",
               ins->packet_count, ins->superframe_count, ins->subframe_count,
               ins->shown_frame_count, ins->keyframe_count, ins->intra_only_count,
               ins->inter_frame_count, ins->show_existing_count,
               ins->max_tile_cols, ins->max_tile_rows,
               ins->has_resolution_change ? "true" : "false",
               ins->single_frame_supported ? "true" : "false",
               ins->stream_supported ? "true" : "false",
               ins->reject_errno);
        for (k = 0u; k < ins->recorded; k++) {
            const struct xring_vpu_vp9_inspect_entry *e = &ins->entries[k];
            printf("%s{\"pkt\":%u,\"sub\":%u,\"off\":%zu,\"size\":%u,"
                   "\"profile\":%u,\"bd\":%u,\"kf\":%u,\"intra\":%u,"
                   "\"show_ex\":%u,\"show\":%u,\"err_res\":%u,\"fp\":%u,"
                   "\"ctx\":%u,\"w\":%u,\"h\":%u,\"tiles\":[%u,%u],"
                   "\"q\":%u,\"lf\":%u,\"seg\":%u,\"lossless\":%u,"
                   "\"hdr\":%u,\"tile_bytes\":%u,\"bool_upd\":%u,\"errno\":%d}",
                   (k > 0u) ? "," : "",
                   e->packet_index, e->subframe_index, e->byte_offset, e->byte_size,
                   (unsigned)e->profile, (unsigned)e->bit_depth,
                   (unsigned)e->is_keyframe, (unsigned)e->intra_only,
                   (unsigned)e->show_existing_frame, (unsigned)e->show_frame,
                   (unsigned)e->error_resilient_mode, (unsigned)e->frame_parallel_decoding_mode,
                   (unsigned)e->frame_context_idx, e->width, e->height,
                   e->tile_cols, e->tile_rows,
                   (unsigned)e->base_q_idx, (unsigned)e->lf_level,
                   (unsigned)e->seg_enabled, (unsigned)e->lossless,
                   e->header_bytes, e->tile_data_bytes, e->bool_updates_applied,
                   e->frame_errno);
        }
        printf("]}\n");
    } else {
        printf("inspect-vp9 %s container=%s pkts=%u sf=%u sub=%u shown=%u "
               "kf=%u intra=%u inter=%u show_ex=%u max_tiles=%ux%u "
               "single_ok=%u stream_ok=%u reject_errno=%d\n",
               ins->stream_supported ? "PASS" : "REJECT",
               (ins->container == XRING_VPU_VP9_CONTAINER_IVF) ? "ivf" : "raw",
               ins->packet_count, ins->superframe_count, ins->subframe_count,
               ins->shown_frame_count, ins->keyframe_count, ins->intra_only_count,
               ins->inter_frame_count, ins->show_existing_count,
               ins->max_tile_cols, ins->max_tile_rows,
               ins->single_frame_supported ? 1u : 0u,
               ins->stream_supported ? 1u : 0u,
               ins->reject_errno);
    }

    if (!ins->stream_supported) {
        fprintf(stderr, "error: VP9 stream rejected (%d: %s)\n",
                ins->reject_errno, xring_vpu_strerror(ins->reject_errno));
        free(ins);
        return 1;
    }
    free(ins);
    return 0;
}

static int cmd_decode_vp9_impl(int argc, char **argv, bool stream_mode)
{
    const char *subcmd = stream_mode ? "decode-vp9-stream" : "decode-vp9-frame";
    const char *in_path = NULL;
    const char *out_path = NULL;
    const char *dev_path = NULL;
    const char *memmap_path = NULL;
    const char *heap_path = NULL;
    const char *ref_path = NULL;
    const char *dump_regs_path = NULL;
    const char *dump_status_path = NULL;
    enum xring_vpu_vp9_out_fmt req_fmt = XRING_VPU_VP9_OUT_AUTO;
    bool has_fmt = false;
    bool cut_8bits_flag = false;
    bool strict_single = false;
    bool zero_single_tile_aux = false;
    uint32_t stride_align = 16u;
    uint32_t timeout_ms = DEFAULT_SUBMIT_TIMEOUT_MS;
    uint32_t max_frames = 0u;
    bool has_align = false;
    bool has_timeout = false;
    bool has_max_frames = false;
    bool mock_mode = false;
    bool strict_ref = false;
    bool strict_low6 = false;
    bool json = false;
    uint8_t *in_buf = NULL;
    size_t in_len = 0u;
    uint8_t *pixels = NULL;
    size_t pixels_len = 0u;
    struct xring_vpu_vp9_decode_opts opts;
    struct xring_vpu_vp9_decode_result *res = NULL;
    struct xring_vpu_dev_ops pos_ops;
    struct xring_vpu_dmabuf_ops pos_dma_ops;
    struct submit_timeout_ctx tctx;
    struct timespec ts0;
    struct timespec ts1;
    uint64_t elapsed_us = 0u;
    bool ref_checked = false;
    bool ref_exact = true;
    size_t ref_mismatch_bytes = 0u;
    uint32_t ref_max_dy = 0u;
    uint32_t ref_max_duv = 0u;
    bool low6_failed = false;
    int exit_rc = 0;
    int i;
    int rc;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--in") == 0) {
            if (in_path) { fprintf(stderr, "error: duplicate --in\n"); return 2; }
            in_path = need_opt_val(argc, argv, &i, "--in");
            if (!in_path) return 2;
        } else if (strcmp(argv[i], "--out") == 0) {
            if (out_path) { fprintf(stderr, "error: duplicate --out\n"); return 2; }
            out_path = need_opt_val(argc, argv, &i, "--out");
            if (!out_path) return 2;
        } else if (strcmp(argv[i], "--fmt") == 0) {
            const char *v;
            if (has_fmt) { fprintf(stderr, "error: duplicate --fmt\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--fmt");
            if (!v) return 2;
            if (strcmp(v, "auto") == 0)
                req_fmt = XRING_VPU_VP9_OUT_AUTO;
            else if (strcmp(v, "nv12") == 0)
                req_fmt = XRING_VPU_VP9_OUT_NV12;
            else if (strcmp(v, "p010") == 0)
                req_fmt = XRING_VPU_VP9_OUT_P010;
            else {
                fprintf(stderr, "error: invalid --fmt '%s' (must be auto|nv12|p010)\n", v);
                return 2;
            }
            has_fmt = true;
        } else if (strcmp(argv[i], "--cut-8bits") == 0 && !cut_8bits_flag) {
            cut_8bits_flag = true;
        } else if (!stream_mode && strcmp(argv[i], "--strict-single-frame") == 0 && !strict_single) {
            strict_single = true;
        } else if (stream_mode && strcmp(argv[i], "--max-frames") == 0) {
            const char *v;
            if (has_max_frames) { fprintf(stderr, "error: duplicate --max-frames\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--max-frames");
            if (!v || !parse_u32_strict(v, 10, &max_frames) ||
                max_frames == 0u || max_frames > XRING_VPU_VP9_MAX_STREAM_FRAMES) {
                fprintf(stderr, "error: invalid --max-frames (must be 1..%u)\n",
                        XRING_VPU_VP9_MAX_STREAM_FRAMES);
                return 2;
            }
            has_max_frames = true;
        } else if (strcmp(argv[i], "--zero-single-tile-aux") == 0 && !zero_single_tile_aux) {
            zero_single_tile_aux = true;
        } else if (strcmp(argv[i], "--dev") == 0) {
            if (dev_path) { fprintf(stderr, "error: duplicate --dev\n"); return 2; }
            dev_path = need_opt_val(argc, argv, &i, "--dev");
            if (!dev_path) return 2;
        } else if (strcmp(argv[i], "--memmap-dev") == 0) {
            if (memmap_path) { fprintf(stderr, "error: duplicate --memmap-dev\n"); return 2; }
            memmap_path = need_opt_val(argc, argv, &i, "--memmap-dev");
            if (!memmap_path) return 2;
        } else if (strcmp(argv[i], "--heap") == 0) {
            if (heap_path) { fprintf(stderr, "error: duplicate --heap\n"); return 2; }
            heap_path = need_opt_val(argc, argv, &i, "--heap");
            if (!heap_path) return 2;
        } else if (strcmp(argv[i], "--ref") == 0) {
            if (ref_path) { fprintf(stderr, "error: duplicate --ref\n"); return 2; }
            ref_path = need_opt_val(argc, argv, &i, "--ref");
            if (!ref_path) return 2;
        } else if (strcmp(argv[i], "--dump-regs") == 0) {
            if (dump_regs_path) { fprintf(stderr, "error: duplicate --dump-regs\n"); return 2; }
            dump_regs_path = need_opt_val(argc, argv, &i, "--dump-regs");
            if (!dump_regs_path) return 2;
        } else if (strcmp(argv[i], "--dump-status") == 0) {
            if (dump_status_path) { fprintf(stderr, "error: duplicate --dump-status\n"); return 2; }
            dump_status_path = need_opt_val(argc, argv, &i, "--dump-status");
            if (!dump_status_path) return 2;
        } else if (strcmp(argv[i], "--stride-align") == 0) {
            const char *v;
            if (has_align) { fprintf(stderr, "error: duplicate --stride-align\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--stride-align");
            if (!v || !parse_u32_strict(v, 10, &stride_align) ||
                stride_align < 16u || stride_align > 2048u ||
                (stride_align & (stride_align - 1u)) != 0u) {
                fprintf(stderr, "error: invalid --stride-align (must be pow2 in 16..2048)\n");
                return 2;
            }
            has_align = true;
        } else if (strcmp(argv[i], "--timeout-ms") == 0) {
            const char *v;
            if (has_timeout) { fprintf(stderr, "error: duplicate --timeout-ms\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--timeout-ms");
            if (!v || !parse_u32_strict(v, 10, &timeout_ms) ||
                timeout_ms == 0u || timeout_ms > MAX_SUBMIT_TIMEOUT_MS) {
                fprintf(stderr, "error: invalid --timeout-ms (must be 1..%u)\n",
                        MAX_SUBMIT_TIMEOUT_MS);
                return 2;
            }
            has_timeout = true;
        } else if (strcmp(argv[i], "--mock") == 0 && !mock_mode) {
            mock_mode = true;
        } else if (strcmp(argv[i], "--strict-ref") == 0 && !strict_ref) {
            strict_ref = true;
        } else if (strcmp(argv[i], "--strict-p010-low6") == 0 && !strict_low6) {
            strict_low6 = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (!in_path || !out_path) {
        fprintf(stderr, "error: %s requires --in and --out\n", subcmd);
        return 2;
    }
    if (cut_8bits_flag) {
        if (has_fmt && req_fmt == XRING_VPU_VP9_OUT_P010) {
            fprintf(stderr, "error: --cut-8bits conflicts with --fmt p010\n");
            return 2;
        }
        req_fmt = XRING_VPU_VP9_OUT_NV12;
    }

    rc = xring_vpu_read_file_bounded(in_path, XRING_VPU_VP9_MAX_STREAM_BYTES, &in_buf, &in_len);
    if (rc != 0) {
        fprintf(stderr, "error: cannot read --in '%s' (%d: %s)\n",
                in_path, rc, xring_vpu_strerror(rc));
        return 1;
    }

    res = (struct xring_vpu_vp9_decode_result *)calloc(1u, sizeof(*res));
    if (!res) {
        free(in_buf);
        fprintf(stderr, "error: out of memory\n");
        return 1;
    }

    memset(&opts, 0, sizeof(opts));
    opts.vdec_dev_path = dev_path;
    opts.memmap_dev_path = memmap_path;
    opts.dma_heap_path = heap_path;
    opts.out_fmt = req_fmt;
    opts.pp0_stride_align = stride_align;
    opts.max_frames = max_frames;
    opts.mock_mode = mock_mode;
    opts.strict_single_frame = strict_single;
    opts.zero_single_tile_aux_regs = zero_single_tile_aux;

    if (!mock_mode) {
        xring_vpu_posix_dev_ops(&pos_ops);
        xring_vpu_posix_dmabuf_ops(&pos_dma_ops);
        memset(&tctx, 0, sizeof(tctx));
        tctx.orig_ioctl_fn = pos_ops.ioctl_fn;
        tctx.orig_user_ctx = pos_ops.user_ctx;
        tctx.timeout_ms = timeout_ms;
        pos_ops.ioctl_fn = submit_ioctl_timeout_wrap;
        pos_ops.user_ctx = &tctx;
        opts.dev_ops = &pos_ops;
        opts.dmabuf_ops = &pos_dma_ops;
    }

    (void)clock_gettime(CLOCK_MONOTONIC, &ts0);
    rc = stream_mode
             ? xring_vpu_vp9_decode_stream(in_buf, in_len, &opts, &pixels, &pixels_len, res)
             : xring_vpu_vp9_decode_frame(in_buf, in_len, &opts, &pixels, &pixels_len, res);
    (void)clock_gettime(CLOCK_MONOTONIC, &ts1);
    elapsed_us = timespec_diff_us(&ts0, &ts1);
    free(in_buf);

    if (rc != 0) {
        if (dump_regs_path && res->has_last_swreg) {
            int drc = write_vp9_regs_dump(dump_regs_path, res);
            if (drc != 0) {
                fprintf(stderr, "warning: cannot write --dump-regs '%s' (%d: %s)\n",
                        dump_regs_path, drc, xring_vpu_strerror(drc));
            }
        }
        if (dump_status_path && res->vcmd_word_count != 0u) {
            int drc = write_vp9_status_dump(dump_status_path, res);
            if (drc != 0) {
                fprintf(stderr, "warning: cannot write --dump-status '%s' (%d: %s)\n",
                        dump_status_path, drc, xring_vpu_strerror(drc));
            }
        }
        if (json) {
            printf("{\"status\":\"FAIL\",\"codec\":\"vp9\",\"mode\":\"%s\",\"errno\":%d,"
                   "\"error\":\"%s\",\"exe_status\":%u,\"swreg1_irq_status\":\"0x%08x\","
                   "\"frames_decoded\":%u,\"frames_output\":%u,"
                   "\"dmabufs_allocated\":%u,\"dmabufs_freed\":%u,"
                   "\"mock_audit_passed\":%s,\"elapsed_us\":%llu}\n",
                   mock_mode ? "mock" : "hardware",
                   rc, xring_vpu_strerror(rc),
                   res->exe_status, res->status_words[1],
                   res->frames_decoded, res->frames_output,
                   res->dmabufs_allocated, res->dmabufs_freed,
                   res->mock_audit_passed ? "true" : "false",
                   (unsigned long long)elapsed_us);
        }
        fprintf(stderr, "error: %s failed (%d: %s) exe_status=%u swreg1=0x%08x%s%s\n",
                subcmd, rc, xring_vpu_strerror(rc),
                res->exe_status, res->status_words[1],
                res->mock_audit_msg[0] ? " audit=" : "", res->mock_audit_msg);
        free(pixels);
        free(res);
        return 1;
    }

    rc = xring_vpu_write_file_atomic(out_path, pixels, pixels_len);
    if (rc != 0) {
        free(pixels);
        free(res);
        fprintf(stderr, "error: cannot write --out '%s' (%d: %s)\n",
                out_path, rc, xring_vpu_strerror(rc));
        return 1;
    }

    if (dump_regs_path) {
        rc = write_vp9_regs_dump(dump_regs_path, res);
        if (rc != 0) {
            free(pixels);
            free(res);
            fprintf(stderr, "error: cannot write --dump-regs '%s' (%d: %s)\n",
                    dump_regs_path, rc, xring_vpu_strerror(rc));
            return 1;
        }
    }
    if (dump_status_path) {
        rc = write_vp9_status_dump(dump_status_path, res);
        if (rc != 0) {
            free(pixels);
            free(res);
            fprintf(stderr, "error: cannot write --dump-status '%s' (%d: %s)\n",
                    dump_status_path, rc, xring_vpu_strerror(rc));
            return 1;
        }
    }

    if (strict_low6 && res->out_fmt == XRING_VPU_VP9_OUT_P010 && res->p010_low6_nonzero > 0u) {
        low6_failed = true;
        exit_rc = 1;
    }

    if (ref_path) {
        uint8_t *ref_buf = NULL;
        size_t ref_len = 0u;
        uint32_t fi;

        rc = xring_vpu_read_file_bounded(ref_path, XRING_VPU_VP9_MAX_STREAM_OUT_BYTES,
                                         &ref_buf, &ref_len);
        if (rc != 0) {
            free(pixels);
            free(res);
            fprintf(stderr, "error: cannot read --ref '%s' (%d: %s)\n",
                    ref_path, rc, xring_vpu_strerror(rc));
            return 1;
        }
        if (ref_len != pixels_len || res->frame_out_bytes == 0u ||
            pixels_len != (size_t)res->frames_output * res->frame_out_bytes) {
            free(ref_buf);
            free(pixels);
            free(res);
            fprintf(stderr, "error: --ref size mismatch (%zu != %zu)\n", ref_len, pixels_len);
            return 1;
        }
        for (fi = 0u; fi < res->frames_output; fi++) {
            size_t foff = (size_t)fi * res->frame_out_bytes;
            if (res->out_fmt == XRING_VPU_VP9_OUT_P010) {
                struct xring_vpu_p010_diff pd;
                memset(&pd, 0, sizeof(pd));
                rc = xring_vpu_p010_compare(pixels + foff, ref_buf + foff,
                                            res->out_width, res->out_height, &pd);
                if (rc != 0)
                    break;
                if (!pd.exact_match)
                    ref_exact = false;
                ref_mismatch_bytes += pd.mismatch_bytes;
                if (pd.max_abs_diff_y10 > ref_max_dy)
                    ref_max_dy = pd.max_abs_diff_y10;
                if (pd.max_abs_diff_uv10 > ref_max_duv)
                    ref_max_duv = pd.max_abs_diff_uv10;
            } else {
                struct xring_vpu_nv12_diff nd;
                memset(&nd, 0, sizeof(nd));
                rc = xring_vpu_nv12_compare(pixels + foff, ref_buf + foff,
                                            res->out_width, res->out_height, &nd);
                if (rc != 0)
                    break;
                if (!nd.exact_match)
                    ref_exact = false;
                ref_mismatch_bytes += nd.mismatch_bytes;
                if (nd.max_abs_diff_y > ref_max_dy)
                    ref_max_dy = nd.max_abs_diff_y;
                if (nd.max_abs_diff_uv > ref_max_duv)
                    ref_max_duv = nd.max_abs_diff_uv;
            }
        }
        free(ref_buf);
        if (rc != 0) {
            free(pixels);
            free(res);
            fprintf(stderr, "error: reference compare failed (%d: %s)\n",
                    rc, xring_vpu_strerror(rc));
            return 1;
        }
        ref_checked = true;
        if ((!mock_mode || strict_ref) && !ref_exact)
            exit_rc = 1;
    }

    free(pixels);

    {
        const char *fmt_str = (res->out_fmt == XRING_VPU_VP9_OUT_P010) ? "p010" : "nv12";
        const char *cont_str = (res->container == XRING_VPU_VP9_CONTAINER_IVF) ? "ivf" : "raw";

        if (json) {
            printf("{\"status\":\"%s\",\"codec\":\"vp9\",\"subcmd\":\"%s\",\"mode\":\"%s\","
                   "\"container\":\"%s\",\"profile\":%u,\"bit_depth\":%u,"
                   "\"out_fmt\":\"%s\",\"cut_8bits\":%s,"
                   "\"width\":%u,\"height\":%u,\"coded_width\":%u,\"coded_height\":%u,"
                   "\"tile_cols\":%u,\"tile_rows\":%u,\"hw_tile_rows\":%u,"
                   "\"header_bytes\":%u,\"tile_data_bytes\":%u,"
                   "\"bool_updates_applied\":%u,\"base_q_idx\":%u,\"lf_level\":%u,"
                   "\"seg_enabled\":%u,\"lossless\":%u,"
                   "\"recon_stride\":%u,\"ystride\":%u,\"cstride\":%u,"
                   "\"frame_out_bytes\":%zu,\"out_bytes\":%zu,\"p010_low6_nonzero\":%zu,"
                   "\"packets_read\":%u,\"superframes_unpacked\":%u,"
                   "\"frames_decoded\":%u,\"frames_output\":%u,"
                   "\"keyframes\":%u,\"intra_only_frames\":%u,\"inter_frames\":%u,"
                   "\"show_existing_frames\":%u,\"backward_adapt_count\":%u,"
                   "\"dmabufs_allocated\":%u,\"dmabufs_freed\":%u,"
                   "\"tile_info0\":[%u,%u,%u,%u],"
                   "\"hw_build_id\":\"0x%08x\",\"cmdbuf_id\":%u,\"vcmd_words\":%u,"
                   "\"exe_status\":%u,\"swreg0_hw_id\":\"0x%08x\",\"swreg1_irq_status\":\"0x%08x\","
                   "\"dec_rdy_int\":%s,\"elapsed_us\":%llu,"
                   "\"swreg2\":\"0x%08x\",\"swreg3\":\"0x%08x\",\"swreg8\":\"0x%08x\","
                   "\"swreg10\":\"0x%08x\",\"swreg30\":\"0x%08x\",\"swreg59\":\"0x%08x\","
                   "\"swreg297\":\"0x%08x\",\"swreg314\":\"0x%08x\",\"swreg317\":\"0x%08x\","
                   "\"swreg384\":\"0x%08x\",\"swreg391\":\"0x%08x\","
                   "\"mock_audit_passed\":%s,\"mock_verified_regs\":%u",
                   exit_rc == 0 ? "PASS" : "FAIL",
                   subcmd, mock_mode ? "mock" : "hardware", cont_str,
                   (unsigned)res->last_frame.profile, (unsigned)res->last_frame.bit_depth,
                   fmt_str, res->cut_8bits ? "true" : "false",
                   res->out_width, res->out_height,
                   res->last_frame.coded_width, res->last_frame.coded_height,
                   res->last_frame.tile_cols, res->last_frame.tile_rows,
                   res->last_frame.hw_tile_rows,
                   res->last_frame.header_bytes, res->last_frame.tile_data_bytes,
                   res->last_frame.bool_updates_applied,
                   (unsigned)res->last_frame.quant.base_q_idx,
                   (unsigned)res->last_frame.lf.level,
                   (unsigned)res->last_frame.seg.enabled,
                   (unsigned)res->last_frame.quant.lossless,
                   res->layout.recon_stride_bytes, res->out_ystride, res->out_cstride,
                   res->frame_out_bytes, res->out_bytes, res->p010_low6_nonzero,
                   res->packets_read, res->superframes_unpacked,
                   res->frames_decoded, res->frames_output,
                   res->keyframes, res->intra_only_frames, res->inter_frames,
                   res->show_existing_frames, res->backward_adapt_count,
                   res->dmabufs_allocated, res->dmabufs_freed,
                   res->tile_info_head[0], res->tile_info_head[1],
                   res->tile_info_head[2], res->tile_info_head[3],
                   res->health.hw_build_id, (unsigned)res->cmdbuf_id, res->vcmd_word_count,
                   res->exe_status, res->status_words[0], res->status_words[1],
                   res->dec_rdy_int ? "true" : "false",
                   (unsigned long long)elapsed_us,
                   res->last_swreg[2], res->last_swreg[3], res->last_swreg[8],
                   res->last_swreg[10], res->last_swreg[30], res->last_swreg[59],
                   res->last_swreg[297], res->last_swreg[314], res->last_swreg[317],
                   res->last_swreg[384], res->last_swreg[391],
                   res->mock_audit_passed ? "true" : "false",
                   res->mock_verified_regs);
            if (ref_checked) {
                printf(",\"ref_check\":{\"fmt\":\"%s\",\"exact_match\":%s,"
                       "\"mismatch_bytes\":%zu,\"max_abs_diff_y\":%u,\"max_abs_diff_uv\":%u}",
                       fmt_str, ref_exact ? "true" : "false",
                       ref_mismatch_bytes, ref_max_dy, ref_max_duv);
            }
            printf("}\n");
        } else {
            printf("%s %s mode=%s container=%s profile=%u bd=%u fmt=%s %ux%u "
                   "tiles=%ux%u decoded=%u output=%u kf=%u inter=%u show_ex=%u "
                   "rstr=%u ystride=%u cmdbuf_id=%u vcmd_words=%u swreg1=0x%08x "
                   "bytes=%zu low6_nz=%zu elapsed_us=%llu",
                   subcmd, exit_rc == 0 ? "PASS" : "FAIL",
                   mock_mode ? "mock" : "hardware", cont_str,
                   (unsigned)res->last_frame.profile, (unsigned)res->last_frame.bit_depth,
                   fmt_str, res->out_width, res->out_height,
                   res->last_frame.tile_cols, res->last_frame.tile_rows,
                   res->frames_decoded, res->frames_output,
                   res->keyframes, res->inter_frames, res->show_existing_frames,
                   res->layout.recon_stride_bytes, res->out_ystride,
                   (unsigned)res->cmdbuf_id, res->vcmd_word_count,
                   res->status_words[1], res->out_bytes, res->p010_low6_nonzero,
                   (unsigned long long)elapsed_us);
            if (ref_checked) {
                printf(" ref_exact=%u ref_mismatch=%zu max_dy=%u max_duv=%u",
                       ref_exact ? 1u : 0u, ref_mismatch_bytes, ref_max_dy, ref_max_duv);
            }
            printf("\n");
        }
    }

    if (low6_failed) {
        fprintf(stderr, "error: P010 output has %zu samples with non-zero low 6 bits\n",
                res->p010_low6_nonzero);
    }
    if (exit_rc != 0 && ref_checked && !ref_exact) {
        fprintf(stderr, "error: reference mismatch (mismatch_bytes=%zu max_dy=%u max_duv=%u)\n",
                ref_mismatch_bytes, ref_max_dy, ref_max_duv);
    }
    free(res);
    return exit_rc;
}

static int cmd_decode_vp9_frame(int argc, char **argv)
{
    return cmd_decode_vp9_impl(argc, argv, false);
}

static int cmd_decode_vp9_stream(int argc, char **argv)
{
    return cmd_decode_vp9_impl(argc, argv, true);
}

static int write_av1_regs_dump(const char *path,
                               const struct xring_vpu_av1_decode_result *res)
{
    size_t cap = 40960u;
    char *buf = (char *)malloc(cap);
    size_t pos = 0u;
    uint32_t i;
    int n;
    int rc;

    if (!buf)
        return -ENOMEM;

    n = snprintf(buf, cap,
                 "# XRING O1 VC9000D AV1 (DEC_MODE=17, hw_id=0x90011033) register dump\n"
                 "# profile=%u bit_depth=%u out_fmt=%s cut_8bits=%u width=%u height=%u\n"
                 "# coded=%ux%u sb64=%ux%u tiles=%ux%u q_ctx=%u base_q=%u lf0=%u\n"
                 "# cdef=%u lr=%u seg=%u superres=%u intrabc=%u\n"
                 "# recon_stride=%u pp0_ystride=%u pp0_cstride=%u\n"
                 "# tile_info0=[%u,%u,%u,%u] cmdbuf_id=%u vcmd_words=%u exe_status=%u\n",
                 (unsigned)res->last_frame.seq_profile, (unsigned)res->last_frame.bit_depth,
                 (res->out_fmt == XRING_VPU_AV1_OUT_P010) ? "p010" : "nv12",
                 res->cut_8bits ? 1u : 0u,
                 res->out_width, res->out_height,
                 res->last_frame.coded_width, res->last_frame.coded_height,
                 res->last_frame.sb64_cols, res->last_frame.sb64_rows,
                 res->last_frame.tile_cols, res->last_frame.tile_rows,
                 (unsigned)res->last_frame.q_ctx, (unsigned)res->last_frame.quant.base_q_idx,
                 (unsigned)res->last_frame.lf.level[0],
                 (unsigned)res->last_frame.cdef.active_nonzero,
                 (unsigned)res->last_frame.lr.uses_lr,
                 (unsigned)res->last_frame.seg.enabled,
                 (unsigned)res->last_frame.use_superres,
                 (unsigned)res->last_frame.allow_intrabc,
                 res->layout.recon_stride_bytes, res->out_ystride, res->out_cstride,
                 res->tile_info_head[0], res->tile_info_head[1],
                 res->tile_info_head[2], res->tile_info_head[3],
                 (unsigned)res->cmdbuf_id, res->vcmd_word_count, res->exe_status);
    if (n < 0 || (size_t)n >= cap - pos) {
        free(buf);
        return -ENOSPC;
    }
    pos += (size_t)n;

    for (i = 0u; i < XRING_VPU_AV1_SWREG_COUNT; i++) {
        n = snprintf(buf + pos, cap - pos, "swreg[%3u] (0x%03x) = 0x%08x\n",
                     i, i * 4u, res->last_swreg[i]);
        if (n < 0 || (size_t)n >= cap - pos) {
            free(buf);
            return -ENOSPC;
        }
        pos += (size_t)n;
    }

    rc = xring_vpu_write_file_atomic(path, (const uint8_t *)buf, pos);
    free(buf);
    return rc;
}

static int write_av1_status_dump(const char *path,
                                 const struct xring_vpu_av1_decode_result *res)
{
    uint8_t sraw[XRING_VPU_VDEC_STATUS_WORDS * 4u];
    uint32_t k;

    for (k = 0u; k < XRING_VPU_VDEC_STATUS_WORDS; k++) {
        uint32_t v = res->status_words[k];
        sraw[k * 4u + 0u] = (uint8_t)(v & 0xFFu);
        sraw[k * 4u + 1u] = (uint8_t)((v >> 8) & 0xFFu);
        sraw[k * 4u + 2u] = (uint8_t)((v >> 16) & 0xFFu);
        sraw[k * 4u + 3u] = (uint8_t)((v >> 24) & 0xFFu);
    }
    return xring_vpu_write_file_atomic(path, sraw, sizeof(sraw));
}

static int cmd_inspect_av1(int argc, char **argv)
{
    const char *in_path = NULL;
    bool json = false;
    uint8_t *buf = NULL;
    size_t len = 0u;
    struct xring_vpu_av1_stream_inspect *ins = NULL;
    int i;
    int rc;
    uint32_t k;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--in") == 0) {
            if (in_path) { fprintf(stderr, "error: duplicate --in\n"); return 2; }
            in_path = need_opt_val(argc, argv, &i, "--in");
            if (!in_path) return 2;
        } else if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!in_path) {
        fprintf(stderr, "error: inspect-av1 requires --in\n");
        return 2;
    }

    rc = xring_vpu_read_file_bounded(in_path, XRING_VPU_AV1_MAX_STREAM_BYTES, &buf, &len);
    if (rc != 0) {
        fprintf(stderr, "error: cannot read --in '%s' (%d: %s)\n",
                in_path, rc, xring_vpu_strerror(rc));
        return 1;
    }

    ins = (struct xring_vpu_av1_stream_inspect *)calloc(1u, sizeof(*ins));
    if (!ins) {
        free(buf);
        fprintf(stderr, "error: out of memory\n");
        return 1;
    }

    rc = xring_vpu_av1_inspect_stream(buf, len, ins);
    free(buf);

    if (rc != 0) {
        if (json) {
            printf("{\"status\":\"FAIL\",\"codec\":\"av1\",\"errno\":%d,\"error\":\"%s\"}\n",
                   rc, xring_vpu_strerror(rc));
        }
        fprintf(stderr, "error: inspect-av1 failed (%d: %s)\n", rc, xring_vpu_strerror(rc));
        free(ins);
        return 1;
    }

    for (k = 0u; k < ins->recorded; k++) {
        if ((ins->entries[k].width > 0u && ins->entries[k].width < XRING_VPU_AV1_OS4_MIN_DIM) ||
            (ins->entries[k].height > 0u && ins->entries[k].height < XRING_VPU_AV1_OS4_MIN_DIM)) {
            fprintf(stderr,
                    "WARN: AV1 frame < 72x72 (OS4 libvpudec.so min=72x72 floor) [%ux%u]\n",
                    ins->entries[k].width, ins->entries[k].height);
            break;
        }
    }

    if (json) {
        printf("{\"status\":\"%s\",\"codec\":\"av1\",\"container\":\"%s\","
               "\"profile\":%u,\"bit_depth\":%u,\"sb128\":%u,"
               "\"packets\":%u,\"obus\":%u,\"frames\":%u,\"shown_frames\":%u,"
               "\"keyframes\":%u,\"intra_only\":%u,\"inter_frames\":%u,"
               "\"switch_frames\":%u,\"show_existing\":%u,"
               "\"max_tile_cols\":%u,\"max_tile_rows\":%u,"
               "\"has_film_grain\":%s,\"has_resolution_change\":%s,"
               "\"single_frame_supported\":%s,\"stream_supported\":%s,"
               "\"reject_errno\":%d,\"entries\":[",
               ins->stream_supported ? "PASS" : "REJECT",
               (ins->container == XRING_VPU_AV1_CONTAINER_IVF) ? "ivf" : "raw",
               (unsigned)ins->seq.seq_profile, (unsigned)ins->seq.bit_depth,
               (unsigned)ins->seq.use_128x128_superblock,
               ins->packet_count, ins->obu_count, ins->frame_count, ins->shown_frame_count,
               ins->keyframe_count, ins->intra_only_count, ins->inter_frame_count,
               ins->switch_frame_count, ins->show_existing_count,
               ins->max_tile_cols, ins->max_tile_rows,
               ins->has_film_grain ? "true" : "false",
               ins->has_resolution_change ? "true" : "false",
               ins->single_frame_supported ? "true" : "false",
               ins->stream_supported ? "true" : "false",
               ins->reject_errno);
        for (k = 0u; k < ins->recorded; k++) {
            const struct xring_vpu_av1_inspect_entry *e = &ins->entries[k];
            printf("%s{\"pkt\":%u,\"tu_f\":%u,\"profile\":%u,\"bd\":%u,\"type\":%u,"
                   "\"show_ex\":%u,\"show\":%u,\"intrabc\":%u,\"q_ctx\":%u,\"q\":%u,"
                   "\"lf0\":%u,\"cdef\":%u,\"lr\":%u,\"seg\":%u,\"sr\":%u,\"fgs\":%u,"
                   "\"oh\":%u,\"refresh\":%u,\"w\":%u,\"h\":%u,\"tiles\":[%u,%u],\"errno\":%d}",
                   (k > 0u) ? "," : "",
                   e->packet_index, e->tu_frame_index,
                   (unsigned)e->seq_profile, (unsigned)e->bit_depth, (unsigned)e->frame_type,
                   (unsigned)e->show_existing_frame, (unsigned)e->show_frame,
                   (unsigned)e->allow_intrabc, (unsigned)e->q_ctx, (unsigned)e->base_q_idx,
                   (unsigned)e->lf_level0, (unsigned)e->cdef_active, (unsigned)e->lr_uses_lr,
                   (unsigned)e->seg_enabled, (unsigned)e->use_superres, (unsigned)e->apply_grain,
                   (unsigned)e->order_hint, (unsigned)e->refresh_frame_flags,
                   e->width, e->height, e->tile_cols, e->tile_rows, e->frame_errno);
        }
        printf("]}\n");
    } else {
        printf("inspect-av1 %s container=%s profile=%u bd=%u pkts=%u obus=%u frames=%u shown=%u "
               "kf=%u intra=%u inter=%u sw=%u show_ex=%u max_tiles=%ux%u fgs=%u "
               "single_ok=%u stream_ok=%u reject_errno=%d\n",
               ins->stream_supported ? "PASS" : "REJECT",
               (ins->container == XRING_VPU_AV1_CONTAINER_IVF) ? "ivf" : "raw",
               (unsigned)ins->seq.seq_profile, (unsigned)ins->seq.bit_depth,
               ins->packet_count, ins->obu_count, ins->frame_count, ins->shown_frame_count,
               ins->keyframe_count, ins->intra_only_count, ins->inter_frame_count,
               ins->switch_frame_count, ins->show_existing_count,
               ins->max_tile_cols, ins->max_tile_rows,
               ins->has_film_grain ? 1u : 0u,
               ins->single_frame_supported ? 1u : 0u,
               ins->stream_supported ? 1u : 0u,
               ins->reject_errno);
    }

    if (!ins->stream_supported) {
        fprintf(stderr, "error: AV1 stream rejected (%d: %s)\n",
                ins->reject_errno ? ins->reject_errno : -ENOTSUP,
                xring_vpu_strerror(ins->reject_errno ? ins->reject_errno : -ENOTSUP));
        free(ins);
        return 1;
    }
    free(ins);
    return 0;
}

static void print_av1_hwstate_probe_json(const struct xring_vpu_av1_hwstate_probe *p)
{
    uint32_t k;

    printf(",\"hwstate_probe\":{\"requested\":%s,\"valid\":%s,\"degraded\":%s,"
           "\"readable_mask\":\"0x%02x\",\"swreg309\":\"0x%08x\",\"axife\":[",
           p->requested ? "true" : "false",
           p->valid ? "true" : "false",
           p->degraded ? "true" : "false",
           p->readable_mask, p->swreg_309);
    for (k = 0u; k < XRING_VPU_AV1_HWSTATE_AXIFE_WORDS; k++)
        printf("%s\"0x%08x\"", (k > 0u) ? "," : "", p->axife[k]);
    printf("],\"swreg_0_15\":[");
    for (k = 0u; k < XRING_VPU_AV1_HWSTATE_SW0_15_WORDS; k++)
        printf("%s\"0x%08x\"", (k > 0u) ? "," : "", p->swreg_0_15[k]);
    printf("],\"swreg_50_57\":[");
    for (k = 0u; k < XRING_VPU_AV1_HWSTATE_SW50_57_WORDS; k++)
        printf("%s\"0x%08x\"", (k > 0u) ? "," : "", p->swreg_50_57[k]);
    printf("],\"swreg_166_183\":[");
    for (k = 0u; k < XRING_VPU_AV1_HWSTATE_SW166_183_WORDS; k++)
        printf("%s\"0x%08x\"", (k > 0u) ? "," : "", p->swreg_166_183[k]);
    printf("]}");
}

static void print_av1_hwstate_probe_text(FILE *fp, const struct xring_vpu_av1_hwstate_probe *p)
{
    uint32_t k;

    fprintf(fp, "Probe-AV1-HwState valid=%u degraded=%u mask=0x%02x swreg[309]=0x%08x\n",
            p->valid ? 1u : 0u, p->degraded ? 1u : 0u, p->readable_mask, p->swreg_309);
    if ((p->readable_mask & XRING_VPU_AV1_PROBE_HAS_AXIFE) != 0u) {
        fprintf(fp, "  axife[0..35]:");
        for (k = 0u; k < XRING_VPU_AV1_HWSTATE_AXIFE_WORDS; k++)
            fprintf(fp, "%s[%u]=0x%08x", (k % 8u == 0u) ? "\n    " : " ", k, p->axife[k]);
        fprintf(fp, "\n");
    }
    if ((p->readable_mask & XRING_VPU_AV1_PROBE_HAS_SW0_15) != 0u) {
        fprintf(fp, "  swreg[0..15]:");
        for (k = 0u; k < XRING_VPU_AV1_HWSTATE_SW0_15_WORDS; k++)
            fprintf(fp, "%s[%u]=0x%08x", (k % 8u == 0u) ? "\n    " : " ", k, p->swreg_0_15[k]);
        fprintf(fp, "\n");
    }
    if ((p->readable_mask & XRING_VPU_AV1_PROBE_HAS_SW50_57) != 0u) {
        fprintf(fp, "  swreg[50..57]:");
        for (k = 0u; k < XRING_VPU_AV1_HWSTATE_SW50_57_WORDS; k++)
            fprintf(fp, "%s[%u]=0x%08x", (k % 8u == 0u) ? "\n    " : " ", 50u + k, p->swreg_50_57[k]);
        fprintf(fp, "\n");
    }
    if ((p->readable_mask & XRING_VPU_AV1_PROBE_HAS_SW166_183) != 0u) {
        fprintf(fp, "  swreg[166..183]:");
        for (k = 0u; k < XRING_VPU_AV1_HWSTATE_SW166_183_WORDS; k++)
            fprintf(fp, "%s[%u]=0x%08x", (k % 6u == 0u) ? "\n    " : " ", 166u + k, p->swreg_166_183[k]);
        fprintf(fp, "\n");
    }
}

static int cmd_decode_av1_impl(int argc, char **argv, bool stream_mode)
{
    const char *subcmd = stream_mode ? "decode-av1-stream" : "decode-av1-frame";
    const char *in_path = NULL;
    const char *out_path = NULL;
    const char *dev_path = NULL;
    const char *memmap_path = NULL;
    const char *heap_path = NULL;
    const char *ref_path = NULL;
    const char *dump_regs_path = NULL;
    const char *dump_status_path = NULL;
    enum xring_vpu_av1_out_fmt req_fmt = XRING_VPU_AV1_OUT_AUTO;
    struct xring_vpu_av1_ab_opts ab;
    bool has_fmt = false;
    bool cut_8bits_flag = false;
    bool strict_single = false;
    uint32_t stride_align = 16u;
    uint32_t timeout_ms = DEFAULT_SUBMIT_TIMEOUT_MS;
    uint32_t max_frames = 0u;
    bool has_align = false;
    bool has_timeout = false;
    bool has_max_frames = false;
    bool explicit_zero_aux = false;
    bool explicit_bind_aux = false;
    bool probe_hwstate = false;
    bool mock_mode = false;
    bool strict_ref = false;
    bool strict_low6 = false;
    bool json = false;
    uint8_t *in_buf = NULL;
    size_t in_len = 0u;
    uint8_t *pixels = NULL;
    size_t pixels_len = 0u;
    struct xring_vpu_av1_decode_opts opts;
    struct xring_vpu_av1_decode_result *res = NULL;
    struct xring_vpu_dev_ops pos_ops;
    struct xring_vpu_dmabuf_ops pos_dma_ops;
    struct submit_timeout_ctx tctx;
    struct timespec ts0, ts1;
    uint64_t elapsed_us = 0u;
    bool ref_checked = false;
    bool ref_exact = true;
    size_t ref_mismatch_bytes = 0u;
    uint32_t ref_max_dy = 0u, ref_max_duv = 0u;
    bool low6_failed = false;
    int exit_rc = 0;
    int i, rc;

    memset(&ab, 0, sizeof(ab));

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--in") == 0) {
            if (in_path) { fprintf(stderr, "error: duplicate --in\n"); return 2; }
            in_path = need_opt_val(argc, argv, &i, "--in");
            if (!in_path) return 2;
        } else if (strcmp(argv[i], "--out") == 0) {
            if (out_path) { fprintf(stderr, "error: duplicate --out\n"); return 2; }
            out_path = need_opt_val(argc, argv, &i, "--out");
            if (!out_path) return 2;
        } else if (strcmp(argv[i], "--fmt") == 0) {
            const char *v;
            if (has_fmt) { fprintf(stderr, "error: duplicate --fmt\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--fmt");
            if (!v) return 2;
            if (strcmp(v, "auto") == 0)
                req_fmt = XRING_VPU_AV1_OUT_AUTO;
            else if (strcmp(v, "nv12") == 0)
                req_fmt = XRING_VPU_AV1_OUT_NV12;
            else if (strcmp(v, "p010") == 0)
                req_fmt = XRING_VPU_AV1_OUT_P010;
            else {
                fprintf(stderr, "error: invalid --fmt '%s' (must be auto|nv12|p010)\n", v);
                return 2;
            }
            has_fmt = true;
        } else if (strcmp(argv[i], "--cut-8bits") == 0 && !cut_8bits_flag) {
            cut_8bits_flag = true;
        } else if (!stream_mode && strcmp(argv[i], "--strict-single-frame") == 0 && !strict_single) {
            strict_single = true;
        } else if (stream_mode && strcmp(argv[i], "--max-frames") == 0) {
            const char *v;
            if (has_max_frames) { fprintf(stderr, "error: duplicate --max-frames\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--max-frames");
            if (!v || !parse_u32_strict(v, 10, &max_frames) ||
                max_frames == 0u || max_frames > XRING_VPU_AV1_MAX_STREAM_FRAMES) {
                fprintf(stderr, "error: invalid --max-frames (must be 1..%u)\n",
                        XRING_VPU_AV1_MAX_STREAM_FRAMES);
                return 2;
            }
            has_max_frames = true;
        } else if ((strcmp(argv[i], "--zero-single-tile-aux") == 0 ||
                    strcmp(argv[i], "--ab-zero-single-tile-aux") == 0 ||
                    strcmp(argv[i], "--ab-no-single-tile-aux") == 0) && !explicit_zero_aux) {
            explicit_zero_aux = true;
            ab.ab_zero_single_tile_aux = true;
        } else if (strcmp(argv[i], "--ab-bind-single-tile-aux") == 0 && !explicit_bind_aux) {
            explicit_bind_aux = true;
            ab.ab_zero_single_tile_aux = false;
        } else if ((strcmp(argv[i], "--ab-tile-transpose-1x1") == 0 ||
                    strcmp(argv[i], "--ab-swreg10-bit0") == 0) && !ab.ab_tile_transpose_1x1) {
            ab.ab_tile_transpose_1x1 = true;
        } else if (strcmp(argv[i], "--ab-swreg10-bit0-zero") == 0 && !ab.ab_swreg10_bit0_zero) {
            ab.ab_swreg10_bit0_zero = true;
        } else if (strcmp(argv[i], "--ab-swreg11-tilemag0") == 0 && !ab.ab_swreg11_tilemag0) {
            ab.ab_swreg11_tilemag0 = true;
        } else if (strcmp(argv[i], "--ab-low-latency-tile-order") == 0 && !ab.ab_low_latency_tile_order) {
            ab.ab_low_latency_tile_order = true;
        } else if (strcmp(argv[i], "--ab-lf-gt32-strict") == 0 && !ab.ab_lf_gt32_strict) {
            ab.ab_lf_gt32_strict = true;
        } else if (strcmp(argv[i], "--ab-swreg353-bit0-zero") == 0 && !ab.ab_swreg353_bit0_zero) {
            ab.ab_swreg353_bit0_zero = true;
        } else if (strcmp(argv[i], "--ab-allow-film-grain") == 0 && !ab.ab_allow_film_grain_passthrough) {
            ab.ab_allow_film_grain_passthrough = true;
        } else if (strcmp(argv[i], "--ab-swreg3-bit6") == 0 && !ab.ab_swreg3_bit6) {
            ab.ab_swreg3_bit6 = true;
        } else if (strcmp(argv[i], "--ab-swreg3-bit6-zero") == 0 && !ab.ab_swreg3_bit6_zero) {
            ab.ab_swreg3_bit6_zero = true;
        } else if (strcmp(argv[i], "--ab-swreg266-bit30") == 0 && !ab.ab_swreg266_bit30) {
            ab.ab_swreg266_bit30 = true;
        } else if (strcmp(argv[i], "--ab-swreg266-bit30-zero") == 0 && !ab.ab_swreg266_bit30_zero) {
            ab.ab_swreg266_bit30_zero = true;
        } else if (strcmp(argv[i], "--probe-av1-hwstate") == 0 && !probe_hwstate) {
            probe_hwstate = true;
        } else if (strcmp(argv[i], "--dev") == 0) {
            if (dev_path) { fprintf(stderr, "error: duplicate --dev\n"); return 2; }
            dev_path = need_opt_val(argc, argv, &i, "--dev");
            if (!dev_path) return 2;
        } else if (strcmp(argv[i], "--memmap-dev") == 0) {
            if (memmap_path) { fprintf(stderr, "error: duplicate --memmap-dev\n"); return 2; }
            memmap_path = need_opt_val(argc, argv, &i, "--memmap-dev");
            if (!memmap_path) return 2;
        } else if (strcmp(argv[i], "--heap") == 0) {
            if (heap_path) { fprintf(stderr, "error: duplicate --heap\n"); return 2; }
            heap_path = need_opt_val(argc, argv, &i, "--heap");
            if (!heap_path) return 2;
        } else if (strcmp(argv[i], "--ref") == 0) {
            if (ref_path) { fprintf(stderr, "error: duplicate --ref\n"); return 2; }
            ref_path = need_opt_val(argc, argv, &i, "--ref");
            if (!ref_path) return 2;
        } else if (strcmp(argv[i], "--dump-regs") == 0) {
            if (dump_regs_path) { fprintf(stderr, "error: duplicate --dump-regs\n"); return 2; }
            dump_regs_path = need_opt_val(argc, argv, &i, "--dump-regs");
            if (!dump_regs_path) return 2;
        } else if (strcmp(argv[i], "--dump-status") == 0) {
            if (dump_status_path) { fprintf(stderr, "error: duplicate --dump-status\n"); return 2; }
            dump_status_path = need_opt_val(argc, argv, &i, "--dump-status");
            if (!dump_status_path) return 2;
        } else if (strcmp(argv[i], "--stride-align") == 0) {
            const char *v;
            if (has_align) { fprintf(stderr, "error: duplicate --stride-align\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--stride-align");
            if (!v || !parse_u32_strict(v, 10, &stride_align) ||
                stride_align < 16u || stride_align > 2048u ||
                (stride_align & (stride_align - 1u)) != 0u) {
                fprintf(stderr, "error: invalid --stride-align (must be pow2 in 16..2048)\n");
                return 2;
            }
            has_align = true;
        } else if (strcmp(argv[i], "--timeout-ms") == 0) {
            const char *v;
            if (has_timeout) { fprintf(stderr, "error: duplicate --timeout-ms\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--timeout-ms");
            if (!v || !parse_u32_strict(v, 10, &timeout_ms) ||
                timeout_ms == 0u || timeout_ms > MAX_SUBMIT_TIMEOUT_MS) {
                fprintf(stderr, "error: invalid --timeout-ms (must be 1..%u)\n",
                        MAX_SUBMIT_TIMEOUT_MS);
                return 2;
            }
            has_timeout = true;
        } else if (strcmp(argv[i], "--mock") == 0 && !mock_mode) {
            mock_mode = true;
        } else if (strcmp(argv[i], "--strict-ref") == 0 && !strict_ref) {
            strict_ref = true;
        } else if (strcmp(argv[i], "--strict-p010-low6") == 0 && !strict_low6) {
            strict_low6 = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (!in_path || !out_path) {
        fprintf(stderr, "error: %s requires --in and --out\n", subcmd);
        return 2;
    }
    if (explicit_zero_aux && explicit_bind_aux) {
        fprintf(stderr, "error: --zero-single-tile-aux/--ab-no-single-tile-aux conflicts with --ab-bind-single-tile-aux\n");
        return 2;
    }
    if ((ab.ab_low_latency_tile_order || ab.ab_swreg10_bit0_zero) && ab.ab_tile_transpose_1x1) {
        fprintf(stderr, "error: --ab-low-latency-tile-order/--ab-swreg10-bit0-zero conflicts with --ab-swreg10-bit0/--ab-tile-transpose-1x1\n");
        return 2;
    }
    if (ab.ab_swreg3_bit6 && ab.ab_swreg3_bit6_zero) {
        fprintf(stderr, "error: --ab-swreg3-bit6 conflicts with --ab-swreg3-bit6-zero\n");
        return 2;
    }
    if (ab.ab_swreg266_bit30 && ab.ab_swreg266_bit30_zero) {
        fprintf(stderr, "error: --ab-swreg266-bit30 conflicts with --ab-swreg266-bit30-zero\n");
        return 2;
    }
    if (cut_8bits_flag) {
        if (has_fmt && req_fmt == XRING_VPU_AV1_OUT_P010) {
            fprintf(stderr, "error: --cut-8bits conflicts with --fmt p010\n");
            return 2;
        }
        req_fmt = XRING_VPU_AV1_OUT_NV12;
    }

    rc = xring_vpu_read_file_bounded(in_path, XRING_VPU_AV1_MAX_STREAM_BYTES, &in_buf, &in_len);
    if (rc != 0) {
        fprintf(stderr, "error: cannot read --in '%s' (%d: %s)\n",
                in_path, rc, xring_vpu_strerror(rc));
        return 1;
    }

    res = (struct xring_vpu_av1_decode_result *)calloc(1u, sizeof(*res));
    if (!res) {
        free(in_buf);
        fprintf(stderr, "error: out of memory\n");
        return 1;
    }

    memset(&opts, 0, sizeof(opts));
    opts.vdec_dev_path = dev_path;
    opts.memmap_dev_path = memmap_path;
    opts.dma_heap_path = heap_path;
    opts.out_fmt = req_fmt;
    opts.pp0_stride_align = stride_align;
    opts.max_frames = max_frames;
    opts.mock_mode = mock_mode;
    opts.strict_single_frame = strict_single;
    opts.probe_hwstate = probe_hwstate;
    opts.ab = ab;

    if (!mock_mode) {
        xring_vpu_posix_dev_ops(&pos_ops);
        xring_vpu_posix_dmabuf_ops(&pos_dma_ops);
        memset(&tctx, 0, sizeof(tctx));
        tctx.orig_ioctl_fn = pos_ops.ioctl_fn;
        tctx.orig_user_ctx = pos_ops.user_ctx;
        tctx.timeout_ms = timeout_ms;
        pos_ops.ioctl_fn = submit_ioctl_timeout_wrap;
        pos_ops.user_ctx = &tctx;
        opts.dev_ops = &pos_ops;
        opts.dmabuf_ops = &pos_dma_ops;
    }

    (void)clock_gettime(CLOCK_MONOTONIC, &ts0);
    rc = stream_mode
             ? xring_vpu_av1_decode_stream(in_buf, in_len, &opts, &pixels, &pixels_len, res)
             : xring_vpu_av1_decode_frame(in_buf, in_len, &opts, &pixels, &pixels_len, res);
    (void)clock_gettime(CLOCK_MONOTONIC, &ts1);
    elapsed_us = timespec_diff_us(&ts0, &ts1);
    free(in_buf);

    {
        uint32_t chk_w = res->out_width ? res->out_width : res->last_frame.upscaled_width;
        uint32_t chk_h = res->out_height ? res->out_height : res->last_frame.frame_height;
        if ((chk_w > 0u && chk_w < XRING_VPU_AV1_OS4_MIN_DIM) ||
            (chk_h > 0u && chk_h < XRING_VPU_AV1_OS4_MIN_DIM)) {
            fprintf(stderr,
                    "WARN: AV1 frame < 72x72 (OS4 libvpudec.so min=72x72 floor) [%ux%u]\n",
                    chk_w, chk_h);
        }
    }

    if (rc != 0) {
        if (dump_regs_path && res->has_last_swreg) {
            int drc = write_av1_regs_dump(dump_regs_path, res);
            if (drc != 0) {
                fprintf(stderr, "warning: cannot write --dump-regs '%s' (%d: %s)\n",
                        dump_regs_path, drc, xring_vpu_strerror(drc));
            }
        }
        if (dump_status_path && res->vcmd_word_count != 0u) {
            int drc = write_av1_status_dump(dump_status_path, res);
            if (drc != 0) {
                fprintf(stderr, "warning: cannot write --dump-status '%s' (%d: %s)\n",
                        dump_status_path, drc, xring_vpu_strerror(drc));
            }
        }
        if (json) {
            printf("{\"status\":\"FAIL\",\"codec\":\"av1\",\"mode\":\"%s\",\"errno\":%d,"
                   "\"error\":\"%s\",\"exe_status\":%u,\"swreg1_irq_status\":\"0x%08x\","
                   "\"frames_decoded\":%u,\"frames_output\":%u,"
                   "\"dmabufs_allocated\":%u,\"dmabufs_freed\":%u,"
                   "\"mock_audit_passed\":%s,\"elapsed_us\":%llu",
                   mock_mode ? "mock" : "hardware",
                   rc, xring_vpu_strerror(rc),
                   res->exe_status, res->status_words[1],
                   res->frames_decoded, res->frames_output,
                   res->dmabufs_allocated, res->dmabufs_freed,
                   res->mock_audit_passed ? "true" : "false",
                   (unsigned long long)elapsed_us);
            if (probe_hwstate)
                print_av1_hwstate_probe_json(&res->hwstate_probe);
            printf("}\n");
        }
        fprintf(stderr, "error: %s failed (%d: %s) exe_status=%u swreg1=0x%08x%s%s\n",
                subcmd, rc, xring_vpu_strerror(rc),
                res->exe_status, res->status_words[1],
                res->mock_audit_msg[0] ? " audit=" : "", res->mock_audit_msg);
        if (probe_hwstate)
            print_av1_hwstate_probe_text(stderr, &res->hwstate_probe);
        free(pixels);
        free(res);
        return 1;
    }

    rc = xring_vpu_write_file_atomic(out_path, pixels, pixels_len);
    if (rc != 0) {
        free(pixels);
        free(res);
        fprintf(stderr, "error: cannot write --out '%s' (%d: %s)\n",
                out_path, rc, xring_vpu_strerror(rc));
        return 1;
    }

    if (dump_regs_path) {
        rc = write_av1_regs_dump(dump_regs_path, res);
        if (rc != 0) {
            free(pixels);
            free(res);
            fprintf(stderr, "error: cannot write --dump-regs '%s' (%d: %s)\n",
                    dump_regs_path, rc, xring_vpu_strerror(rc));
            return 1;
        }
    }
    if (dump_status_path) {
        rc = write_av1_status_dump(dump_status_path, res);
        if (rc != 0) {
            free(pixels);
            free(res);
            fprintf(stderr, "error: cannot write --dump-status '%s' (%d: %s)\n",
                    dump_status_path, rc, xring_vpu_strerror(rc));
            return 1;
        }
    }

    if (strict_low6 && res->out_fmt == XRING_VPU_AV1_OUT_P010 && res->p010_low6_nonzero > 0u) {
        low6_failed = true;
        exit_rc = 1;
    }

    if (ref_path) {
        uint8_t *ref_buf = NULL;
        size_t ref_len = 0u;
        uint32_t fi;

        rc = xring_vpu_read_file_bounded(ref_path, XRING_VPU_AV1_MAX_STREAM_OUT_BYTES,
                                         &ref_buf, &ref_len);
        if (rc != 0) {
            free(pixels);
            free(res);
            fprintf(stderr, "error: cannot read --ref '%s' (%d: %s)\n",
                    ref_path, rc, xring_vpu_strerror(rc));
            return 1;
        }
        if (ref_len != pixels_len || res->frame_out_bytes == 0u ||
            pixels_len != (size_t)res->frames_output * res->frame_out_bytes) {
            free(ref_buf);
            free(pixels);
            free(res);
            fprintf(stderr, "error: --ref size mismatch (%zu != %zu)\n", ref_len, pixels_len);
            return 1;
        }
        for (fi = 0u; fi < res->frames_output; fi++) {
            size_t foff = (size_t)fi * res->frame_out_bytes;
            if (res->out_fmt == XRING_VPU_AV1_OUT_P010) {
                struct xring_vpu_p010_diff pd;
                memset(&pd, 0, sizeof(pd));
                rc = xring_vpu_p010_compare(pixels + foff, ref_buf + foff,
                                            res->out_width, res->out_height, &pd);
                if (rc != 0)
                    break;
                if (!pd.exact_match)
                    ref_exact = false;
                ref_mismatch_bytes += pd.mismatch_bytes;
                if (pd.max_abs_diff_y10 > ref_max_dy)
                    ref_max_dy = pd.max_abs_diff_y10;
                if (pd.max_abs_diff_uv10 > ref_max_duv)
                    ref_max_duv = pd.max_abs_diff_uv10;
            } else {
                struct xring_vpu_nv12_diff nd;
                memset(&nd, 0, sizeof(nd));
                rc = xring_vpu_nv12_compare(pixels + foff, ref_buf + foff,
                                            res->out_width, res->out_height, &nd);
                if (rc != 0)
                    break;
                if (!nd.exact_match)
                    ref_exact = false;
                ref_mismatch_bytes += nd.mismatch_bytes;
                if (nd.max_abs_diff_y > ref_max_dy)
                    ref_max_dy = nd.max_abs_diff_y;
                if (nd.max_abs_diff_uv > ref_max_duv)
                    ref_max_duv = nd.max_abs_diff_uv;
            }
        }
        free(ref_buf);
        if (rc != 0) {
            free(pixels);
            free(res);
            fprintf(stderr, "error: reference compare failed (%d: %s)\n",
                    rc, xring_vpu_strerror(rc));
            return 1;
        }
        ref_checked = true;
        if ((!mock_mode || strict_ref) && !ref_exact)
            exit_rc = 1;
    }

    free(pixels);

    {
        const char *fmt_str = (res->out_fmt == XRING_VPU_AV1_OUT_P010) ? "p010" : "nv12";
        const char *cont_str = (res->container == XRING_VPU_AV1_CONTAINER_IVF) ? "ivf" : "raw";

        if (json) {
            printf("{\"status\":\"%s\",\"codec\":\"av1\",\"subcmd\":\"%s\",\"mode\":\"%s\","
                   "\"container\":\"%s\",\"profile\":%u,\"bit_depth\":%u,\"sb128\":%u,"
                   "\"out_fmt\":\"%s\",\"cut_8bits\":%s,"
                   "\"width\":%u,\"height\":%u,\"coded_width\":%u,\"coded_height\":%u,"
                   "\"tile_cols\":%u,\"tile_rows\":%u,\"q_ctx\":%u,\"base_q_idx\":%u,"
                   "\"lf_level0\":%u,\"cdef_active\":%u,\"lr_uses_lr\":%u,"
                   "\"seg_enabled\":%u,\"use_superres\":%u,\"allow_intrabc\":%u,"
                   "\"recon_stride\":%u,\"ystride\":%u,\"cstride\":%u,"
                   "\"frame_out_bytes\":%zu,\"out_bytes\":%zu,\"p010_low6_nonzero\":%zu,"
                   "\"packets_read\":%u,\"frames_decoded\":%u,\"frames_output\":%u,"
                   "\"keyframes\":%u,\"intra_only_frames\":%u,\"inter_frames\":%u,"
                   "\"switch_frames\":%u,\"show_existing_frames\":%u,"
                   "\"cdf_updates_committed\":%u,"
                   "\"dmabufs_allocated\":%u,\"dmabufs_freed\":%u,"
                   "\"tile_info0\":[%u,%u,%u,%u],"
                   "\"hw_build_id\":\"0x%08x\",\"cmdbuf_id\":%u,\"vcmd_words\":%u,"
                   "\"exe_status\":%u,\"swreg0_hw_id\":\"0x%08x\",\"swreg1_irq_status\":\"0x%08x\","
                   "\"dec_rdy_int\":%s,\"elapsed_us\":%llu,"
                   "\"swreg2\":\"0x%08x\",\"swreg3\":\"0x%08x\",\"swreg5\":\"0x%08x\","
                   "\"swreg8\":\"0x%08x\",\"swreg9\":\"0x%08x\",\"swreg10\":\"0x%08x\",\"swreg11\":\"0x%08x\",\"swreg12\":\"0x%08x\",\"swreg13\":\"0x%08x\",\"swreg19\":\"0x%08x\","
                   "\"swreg51\":\"0x%08x\",\"swreg266\":\"0x%08x\",\"swreg297\":\"0x%08x\",\"swreg298\":\"0x%08x\","
                   "\"swreg314\":\"0x%08x\",\"swreg317\":\"0x%08x\",\"swreg353\":\"0x%08x\","
                   "\"swreg384\":\"0x%08x\",\"swreg391\":\"0x%08x\","
                   "\"mock_audit_passed\":%s,\"mock_verified_regs\":%u",
                   exit_rc == 0 ? "PASS" : "FAIL",
                   subcmd, mock_mode ? "mock" : "hardware", cont_str,
                   (unsigned)res->last_frame.seq_profile, (unsigned)res->last_frame.bit_depth,
                   (unsigned)res->last_frame.use_128x128_superblock,
                   fmt_str, res->cut_8bits ? "true" : "false",
                   res->out_width, res->out_height,
                   res->last_frame.coded_width, res->last_frame.coded_height,
                   res->last_frame.tile_cols, res->last_frame.tile_rows,
                   (unsigned)res->last_frame.q_ctx, (unsigned)res->last_frame.quant.base_q_idx,
                   (unsigned)res->last_frame.lf.level[0],
                   (unsigned)res->last_frame.cdef.active_nonzero,
                   (unsigned)res->last_frame.lr.uses_lr,
                   (unsigned)res->last_frame.seg.enabled,
                   (unsigned)res->last_frame.use_superres,
                   (unsigned)res->last_frame.allow_intrabc,
                   res->layout.recon_stride_bytes, res->out_ystride, res->out_cstride,
                   res->frame_out_bytes, res->out_bytes, res->p010_low6_nonzero,
                   res->packets_read, res->frames_decoded, res->frames_output,
                   res->keyframes, res->intra_only_frames, res->inter_frames,
                   res->switch_frames, res->show_existing_frames,
                   res->cdf_updates_committed,
                   res->dmabufs_allocated, res->dmabufs_freed,
                   res->tile_info_head[0], res->tile_info_head[1],
                   res->tile_info_head[2], res->tile_info_head[3],
                   res->health.hw_build_id, (unsigned)res->cmdbuf_id, res->vcmd_word_count,
                   res->exe_status, res->status_words[0], res->status_words[1],
                   res->dec_rdy_int ? "true" : "false",
                   (unsigned long long)elapsed_us,
                   res->last_swreg[2], res->last_swreg[3], res->last_swreg[5],
                   res->last_swreg[8], res->last_swreg[9], res->last_swreg[10], res->last_swreg[11], res->last_swreg[12], res->last_swreg[13], res->last_swreg[19],
                   res->last_swreg[51], res->last_swreg[266], res->last_swreg[297], res->last_swreg[298],
                   res->last_swreg[314], res->last_swreg[317], res->last_swreg[353],
                   res->last_swreg[384], res->last_swreg[391],
                   res->mock_audit_passed ? "true" : "false",
                   res->mock_verified_regs);
            if (ref_checked) {
                printf(",\"ref_check\":{\"fmt\":\"%s\",\"exact_match\":%s,"
                       "\"mismatch_bytes\":%zu,\"max_abs_diff_y\":%u,\"max_abs_diff_uv\":%u}",
                       fmt_str, ref_exact ? "true" : "false",
                       ref_mismatch_bytes, ref_max_dy, ref_max_duv);
            }
            if (probe_hwstate)
                print_av1_hwstate_probe_json(&res->hwstate_probe);
            printf("}\n");
        } else {
            printf("%s %s mode=%s container=%s profile=%u bd=%u fmt=%s %ux%u "
                   "tiles=%ux%u q_ctx=%u decoded=%u output=%u kf=%u inter=%u show_ex=%u "
                   "swreg314=0x%08x swreg317=0x%08x cmdbuf_id=%u vcmd_words=%u swreg1=0x%08x "
                   "bytes=%zu low6_nz=%zu elapsed_us=%llu",
                   subcmd, exit_rc == 0 ? "PASS" : "FAIL",
                   mock_mode ? "mock" : "hardware", cont_str,
                   (unsigned)res->last_frame.seq_profile, (unsigned)res->last_frame.bit_depth,
                   fmt_str, res->out_width, res->out_height,
                   res->last_frame.tile_cols, res->last_frame.tile_rows,
                   (unsigned)res->last_frame.q_ctx,
                   res->frames_decoded, res->frames_output,
                   res->keyframes, res->inter_frames, res->show_existing_frames,
                   res->last_swreg[314], res->last_swreg[317],
                   (unsigned)res->cmdbuf_id, res->vcmd_word_count,
                   res->status_words[1], res->out_bytes, res->p010_low6_nonzero,
                   (unsigned long long)elapsed_us);
            if (ref_checked) {
                printf(" ref_exact=%u ref_mismatch=%zu max_dy=%u max_duv=%u",
                       ref_exact ? 1u : 0u, ref_mismatch_bytes, ref_max_dy, ref_max_duv);
            }
            printf("\n");
            if (probe_hwstate)
                print_av1_hwstate_probe_text(stdout, &res->hwstate_probe);
        }
    }

    if (low6_failed) {
        fprintf(stderr, "error: P010 output has %zu samples with non-zero low 6 bits\n",
                res->p010_low6_nonzero);
    }
    if (exit_rc != 0 && ref_checked && !ref_exact) {
        fprintf(stderr, "error: reference mismatch (mismatch_bytes=%zu max_dy=%u max_duv=%u)\n",
                ref_mismatch_bytes, ref_max_dy, ref_max_duv);
    }
    free(res);
    return exit_rc;
}

static int cmd_decode_av1_frame(int argc, char **argv)
{
    return cmd_decode_av1_impl(argc, argv, false);
}

static int cmd_decode_av1_stream(int argc, char **argv)
{
    return cmd_decode_av1_impl(argc, argv, true);
}

static bool parse_venc_abi_opt(const char *v, enum xring_vpu_venc_abi_mode *out)
{
    if (!v || !out)
        return false;
    if (strcmp(v, "auto") == 0) {
        *out = XRING_VPU_VENC_ABI_AUTO;
        return true;
    }
    if (strcmp(v, "48") == 0) {
        *out = XRING_VPU_VENC_ABI_LEGACY_48B;
        return true;
    }
    if (strcmp(v, "64") == 0) {
        *out = XRING_VPU_VENC_ABI_OS4_64B;
        return true;
    }
    if (strcmp(v, "64-jmp") == 0) {
        *out = XRING_VPU_VENC_ABI_OS4_64B_JMP;
        return true;
    }
    return false;
}

static bool parse_mock_kernel_abi_opt(const char *v, enum xring_vpu_venc_mock_kernel_abi *out)
{
    if (!v || !out)
        return false;
    if (strcmp(v, "dual") == 0) {
        *out = XRING_VPU_VENC_MOCK_KERNEL_DUAL;
        return true;
    }
    if (strcmp(v, "48") == 0) {
        *out = XRING_VPU_VENC_MOCK_KERNEL_LEGACY_48B;
        return true;
    }
    if (strcmp(v, "64") == 0) {
        *out = XRING_VPU_VENC_MOCK_KERNEL_OS4_64B;
        return true;
    }
    return false;
}

static int write_venc_regs_dump(const char *path,
                                const struct xring_vpu_h264_encode_result *res)
{
    size_t cap = 32768u;
    char *buf = (char *)malloc(cap);
    size_t pos = 0u;
    uint32_t i;
    int n;
    int rc;

    if (!buf)
        return -ENOMEM;

    n = snprintf(buf + pos, cap - pos,
                 "# VC9000E (hw_id=0x%08x hw_build_id=0x%08x) H.264 NV12 IDR swreg dump\n"
                 "width=%u height=%u coded=%ux%u aligned64=%ux%u crop_r=%u crop_b=%u level_idc=%u\n"
                 "abi=%s has_end_cmd=%u cmdbuf_id=%u vcmd_words=%u vcmd_bytes=%u\n"
                 "status_slot_iova=0x%016llx swreg5_trigger=0x%08x\n"
                 "sps_pps_len=%zu sps_bytes=%zu pps_bytes=%zu sps_pps_hex=",
                 res->health.vcd_hw_id, res->health.hw_build_id,
                 res->layout.width, res->layout.height,
                 res->layout.coded_width, res->layout.coded_height,
                 res->layout.aligned64_width, res->layout.aligned64_height,
                 (unsigned)res->layout.crop_right, (unsigned)res->layout.crop_bottom,
                 (unsigned)res->layout.level_idc,
                 xring_vpu_venc_abi_name(res->abi_used),
                 res->has_end_cmd ? 1u : 0u,
                 (unsigned)res->cmdbuf_id,
                 res->vcmd_word_count, res->vcmd_byte_len,
                 (unsigned long long)res->status_slot_iova,
                 res->swreg5_trigger,
                 res->sps_pps_len, res->sps_bytes, res->pps_bytes);
    if (n < 0 || (size_t)n >= cap - pos) {
        free(buf);
        return -ENOSPC;
    }
    pos += (size_t)n;
    for (i = 0u; i < (uint32_t)res->sps_pps_len; i++) {
        n = snprintf(buf + pos, cap - pos, "%02x", res->sps_pps_buf[i]);
        if (n < 0 || (size_t)n >= cap - pos) {
            free(buf);
            return -ENOSPC;
        }
        pos += (size_t)n;
    }
    n = snprintf(buf + pos, cap - pos, "\n");
    if (n < 0 || (size_t)n >= cap - pos) {
        free(buf);
        return -ENOSPC;
    }
    pos += (size_t)n;

    for (i = 0u; i < XRING_VPU_H264_ENC_SWREG_COUNT; i++) {
        n = snprintf(buf + pos, cap - pos, "swreg[%3u] (0x%03x) = 0x%08x\n",
                     i, i * 4u, res->swreg_snapshot[i]);
        if (n < 0 || (size_t)n >= cap - pos) {
            free(buf);
            return -ENOSPC;
        }
        pos += (size_t)n;
    }

    rc = xring_vpu_write_file_atomic(path, (const uint8_t *)buf, pos);
    free(buf);
    return rc;
}

static int cmd_encode_h264_frame(int argc, char **argv)
{
    const char *in_path = NULL;
    const char *out_path = NULL;
    const char *dev_path = NULL;
    const char *vdec_dev_path = NULL;
    const char *memmap_path = NULL;
    const char *heap_path = NULL;
    const char *dump_regs_path = NULL;
    const char *dump_status_path = NULL;
    uint32_t width = 0u;
    uint32_t height = 0u;
    uint32_t qp = XRING_VPU_H264_ENC_DEFAULT_QP;
    uint32_t lu_stride = 0u;
    uint32_t ch_stride = 0u;
    uint32_t strm_buf_bytes = 0u;
    uint32_t ref_ds_stride = 0u;
    uint32_t strm_swap = 0x00u;
    uint32_t pic_swap = 0x00u;
    uint32_t roi_swap = 0x0Fu;
    uint32_t strm_mode = 0u;
    uint32_t max_trb = 2u;
    uint32_t timeout_ms = DEFAULT_SUBMIT_TIMEOUT_MS;
    enum xring_vpu_venc_abi_mode abi_mode = XRING_VPU_VENC_ABI_AUTO;
    enum xring_vpu_venc_mock_kernel_abi mock_kabi = XRING_VPU_VENC_MOCK_KERNEL_DUAL;
    bool has_w = false, has_h = false, has_qp = false;
    bool has_lu_stride = false, has_ch_stride = false;
    bool has_strm_buf = false, has_ds_stride = false;
    bool has_strm_swap = false, has_pic_swap = false, has_roi_swap = false;
    bool has_strm_mode = false, has_max_trb = false;
    bool has_abi = false, has_mock_abi = false, has_timeout = false;
    bool no_nal_sz = false, height_align16 = false, no_height_align16 = false, ab_half_ch_stride = false;
    bool verify_loopback = false, mock_mode = false, json = false;
    struct xring_vpu_h264_enc_params params;
    struct xring_vpu_h264_enc_buf_layout layout;
    struct xring_vpu_h264_encode_opts opts;
    struct xring_vpu_h264_encode_result *res = NULL;
    struct xring_vpu_dev_ops pos_ops;
    struct xring_vpu_dmabuf_ops pos_dma_ops;
    struct submit_timeout_ctx tctx;
    uint8_t *nv12 = NULL;
    size_t nv12_len = 0u;
    uint8_t *h264 = NULL;
    size_t h264_len = 0u;
    struct timespec ts0, ts1;
    uint64_t elapsed_us = 0u;
    int i;
    int rc;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--in") == 0) {
            if (in_path) { fprintf(stderr, "error: duplicate --in\n"); return 2; }
            in_path = need_opt_val(argc, argv, &i, "--in");
            if (!in_path) return 2;
        } else if (strcmp(argv[i], "--out") == 0) {
            if (out_path) { fprintf(stderr, "error: duplicate --out\n"); return 2; }
            out_path = need_opt_val(argc, argv, &i, "--out");
            if (!out_path) return 2;
        } else if (strcmp(argv[i], "--width") == 0) {
            const char *v;
            if (has_w) { fprintf(stderr, "error: duplicate --width\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--width");
            if (!v || !parse_u32_strict(v, 10, &width) ||
                width < XRING_VPU_H264_ENC_MIN_DIM || width > XRING_VPU_H264_ENC_MAX_DIM ||
                (width & (XRING_VPU_H264_ENC_DIM_ALIGN - 1u)) != 0u) {
                fprintf(stderr, "error: invalid --width (must be multiple of 8 in 64..4096)\n");
                return 2;
            }
            has_w = true;
        } else if (strcmp(argv[i], "--height") == 0) {
            const char *v;
            if (has_h) { fprintf(stderr, "error: duplicate --height\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--height");
            if (!v || !parse_u32_strict(v, 10, &height) ||
                height < XRING_VPU_H264_ENC_MIN_DIM || height > XRING_VPU_H264_ENC_MAX_DIM ||
                (height & (XRING_VPU_H264_ENC_DIM_ALIGN - 1u)) != 0u) {
                fprintf(stderr, "error: invalid --height (must be multiple of 8 in 64..4096)\n");
                return 2;
            }
            has_h = true;
        } else if (strcmp(argv[i], "--qp") == 0) {
            const char *v;
            if (has_qp) { fprintf(stderr, "error: duplicate --qp\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--qp");
            if (!v || !parse_u32_strict(v, 10, &qp) || qp > XRING_VPU_H264_ENC_MAX_QP) {
                fprintf(stderr, "error: invalid --qp (must be 0..51)\n");
                return 2;
            }
            has_qp = true;
        } else if (strcmp(argv[i], "--abi") == 0) {
            const char *v;
            if (has_abi) { fprintf(stderr, "error: duplicate --abi\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--abi");
            if (!v || !parse_venc_abi_opt(v, &abi_mode)) {
                fprintf(stderr, "error: invalid --abi (must be auto|48|64|64-jmp)\n");
                return 2;
            }
            has_abi = true;
        } else if (strcmp(argv[i], "--mock-abi") == 0) {
            const char *v;
            if (has_mock_abi) { fprintf(stderr, "error: duplicate --mock-abi\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--mock-abi");
            if (!v || !parse_mock_kernel_abi_opt(v, &mock_kabi)) {
                fprintf(stderr, "error: invalid --mock-abi (must be dual|48|64)\n");
                return 2;
            }
            has_mock_abi = true;
        } else if (strcmp(argv[i], "--lu-stride") == 0) {
            const char *v;
            if (has_lu_stride) { fprintf(stderr, "error: duplicate --lu-stride\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--lu-stride");
            if (!v || !parse_u32_strict(v, 10, &lu_stride) || lu_stride == 0u ||
                lu_stride > XRING_VPU_H264_ENC_MAX_STRIDE || (lu_stride & 7u) != 0u) {
                fprintf(stderr, "error: invalid --lu-stride\n");
                return 2;
            }
            has_lu_stride = true;
        } else if (strcmp(argv[i], "--ch-stride") == 0) {
            const char *v;
            if (has_ch_stride) { fprintf(stderr, "error: duplicate --ch-stride\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--ch-stride");
            if (!v || !parse_u32_strict(v, 10, &ch_stride) || ch_stride == 0u ||
                ch_stride > XRING_VPU_H264_ENC_MAX_STRIDE || (ch_stride & 3u) != 0u) {
                fprintf(stderr, "error: invalid --ch-stride\n");
                return 2;
            }
            has_ch_stride = true;
        } else if (strcmp(argv[i], "--strm-buf-bytes") == 0) {
            const char *v;
            if (has_strm_buf) { fprintf(stderr, "error: duplicate --strm-buf-bytes\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--strm-buf-bytes");
            if (!v || !parse_u32_strict(v, 0, &strm_buf_bytes) ||
                strm_buf_bytes < XRING_VPU_H264_ENC_MIN_STRM_BUF ||
                strm_buf_bytes > XRING_VPU_H264_ENC_MAX_STRM_BUF ||
                (strm_buf_bytes & 4095u) != 0u) {
                fprintf(stderr, "error: invalid --strm-buf-bytes (4K aligned in 16384..16777216)\n");
                return 2;
            }
            has_strm_buf = true;
        } else if (strcmp(argv[i], "--ref-ds-stride") == 0) {
            const char *v;
            if (has_ds_stride) { fprintf(stderr, "error: duplicate --ref-ds-stride\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--ref-ds-stride");
            if (!v || !parse_u32_strict(v, 10, &ref_ds_stride) ||
                ref_ds_stride > XRING_VPU_H264_ENC_MAX_DS_STRIDE ||
                (ref_ds_stride != 0u && (ref_ds_stride & 15u) != 0u)) {
                fprintf(stderr, "error: invalid --ref-ds-stride\n");
                return 2;
            }
            has_ds_stride = true;
        } else if (strcmp(argv[i], "--strm-swap") == 0) {
            const char *v;
            if (has_strm_swap) { fprintf(stderr, "error: duplicate --strm-swap\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--strm-swap");
            if (!v || !parse_u32_strict(v, 0, &strm_swap) || strm_swap > 15u) {
                fprintf(stderr, "error: invalid --strm-swap (must be 0..15)\n");
                return 2;
            }
            has_strm_swap = true;
        } else if (strcmp(argv[i], "--pic-swap") == 0) {
            const char *v;
            if (has_pic_swap) { fprintf(stderr, "error: duplicate --pic-swap\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--pic-swap");
            if (!v || !parse_u32_strict(v, 0, &pic_swap) || pic_swap > 15u) {
                fprintf(stderr, "error: invalid --pic-swap (must be 0..15)\n");
                return 2;
            }
            has_pic_swap = true;
        } else if (strcmp(argv[i], "--roi-swap") == 0) {
            const char *v;
            if (has_roi_swap) { fprintf(stderr, "error: duplicate --roi-swap\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--roi-swap");
            if (!v || !parse_u32_strict(v, 0, &roi_swap) || roi_swap > 15u) {
                fprintf(stderr, "error: invalid --roi-swap (must be 0..15)\n");
                return 2;
            }
            has_roi_swap = true;
        } else if (strcmp(argv[i], "--strm-mode") == 0) {
            const char *v;
            if (has_strm_mode) { fprintf(stderr, "error: duplicate --strm-mode\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--strm-mode");
            if (!v || !parse_u32_strict(v, 10, &strm_mode) || strm_mode > 1u) {
                fprintf(stderr, "error: invalid --strm-mode (must be 0|1)\n");
                return 2;
            }
            has_strm_mode = true;
        } else if (strcmp(argv[i], "--max-trb") == 0) {
            const char *v;
            if (has_max_trb) { fprintf(stderr, "error: duplicate --max-trb\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--max-trb");
            if (!v || !parse_u32_strict(v, 10, &max_trb) || max_trb > 3u) {
                fprintf(stderr, "error: invalid --max-trb (must be 0..3)\n");
                return 2;
            }
            has_max_trb = true;
        } else if (strcmp(argv[i], "--dev") == 0) {
            if (dev_path) { fprintf(stderr, "error: duplicate --dev\n"); return 2; }
            dev_path = need_opt_val(argc, argv, &i, "--dev");
            if (!dev_path) return 2;
        } else if (strcmp(argv[i], "--vdec-dev") == 0) {
            if (vdec_dev_path) { fprintf(stderr, "error: duplicate --vdec-dev\n"); return 2; }
            vdec_dev_path = need_opt_val(argc, argv, &i, "--vdec-dev");
            if (!vdec_dev_path) return 2;
        } else if (strcmp(argv[i], "--memmap-dev") == 0) {
            if (memmap_path) { fprintf(stderr, "error: duplicate --memmap-dev\n"); return 2; }
            memmap_path = need_opt_val(argc, argv, &i, "--memmap-dev");
            if (!memmap_path) return 2;
        } else if (strcmp(argv[i], "--heap") == 0) {
            if (heap_path) { fprintf(stderr, "error: duplicate --heap\n"); return 2; }
            heap_path = need_opt_val(argc, argv, &i, "--heap");
            if (!heap_path) return 2;
        } else if (strcmp(argv[i], "--dump-regs") == 0) {
            if (dump_regs_path) { fprintf(stderr, "error: duplicate --dump-regs\n"); return 2; }
            dump_regs_path = need_opt_val(argc, argv, &i, "--dump-regs");
            if (!dump_regs_path) return 2;
        } else if (strcmp(argv[i], "--dump-status") == 0) {
            if (dump_status_path) { fprintf(stderr, "error: duplicate --dump-status\n"); return 2; }
            dump_status_path = need_opt_val(argc, argv, &i, "--dump-status");
            if (!dump_status_path) return 2;
        } else if (strcmp(argv[i], "--timeout-ms") == 0) {
            const char *v;
            if (has_timeout) { fprintf(stderr, "error: duplicate --timeout-ms\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--timeout-ms");
            if (!v || !parse_u32_strict(v, 10, &timeout_ms) ||
                timeout_ms == 0u || timeout_ms > MAX_SUBMIT_TIMEOUT_MS) {
                fprintf(stderr, "error: invalid --timeout-ms (must be 1..%u)\n",
                        MAX_SUBMIT_TIMEOUT_MS);
                return 2;
            }
            has_timeout = true;
        } else if (strcmp(argv[i], "--no-nal-size-write") == 0 && !no_nal_sz) {
            no_nal_sz = true;
        } else if (strcmp(argv[i], "--height-align16") == 0 && !height_align16) {
            height_align16 = true;
        } else if (strcmp(argv[i], "--no-height-align16") == 0 && !no_height_align16) {
            no_height_align16 = true;
        } else if (strcmp(argv[i], "--ab-half-ch-stride") == 0 && !ab_half_ch_stride) {
            ab_half_ch_stride = true;
        } else if (strcmp(argv[i], "--verify-loopback") == 0 && !verify_loopback) {
            verify_loopback = true;
        } else if (strcmp(argv[i], "--mock") == 0 && !mock_mode) {
            mock_mode = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (!in_path || !out_path || !has_w || !has_h) {
        fprintf(stderr, "error: encode-h264-frame requires --in, --out, --width, and --height\n");
        return 2;
    }
    if (has_mock_abi && !mock_mode) {
        fprintf(stderr, "error: --mock-abi requires --mock\n");
        return 2;
    }
    if (height_align16 && no_height_align16) {
        fprintf(stderr, "error: --height-align16 and --no-height-align16 are mutually exclusive\n");
        return 2;
    }
    if (ab_half_ch_stride && !has_ch_stride) {
        fprintf(stderr, "error: --ab-half-ch-stride requires --ch-stride\n");
        return 2;
    }

    xring_vpu_h264_enc_params_default(&params, width, height, qp);
    params.input_lu_stride = lu_stride;
    params.input_ch_stride = ch_stride;
    params.ab_half_ch_stride = ab_half_ch_stride;
    params.out_strm_buf_bytes = strm_buf_bytes;
    params.ref_ds_lu_stride = ref_ds_stride;
    params.strm_swap = (uint8_t)strm_swap;
    params.pic_swap = (uint8_t)pic_swap;
    params.roi_swap = (uint8_t)roi_swap;
    params.output_strm_mode = (uint8_t)strm_mode;
    params.max_trb_size = (uint8_t)max_trb;
    params.nal_size_write = !no_nal_sz;
    if (height_align16)
        params.pic_height_coded_align16 = true;
    else if (no_height_align16)
        params.pic_height_coded_align16 = false;

    rc = xring_vpu_h264_enc_calc_buf_layout(&params, &layout);
    if (rc != 0) {
        fprintf(stderr, "error: invalid encode parameters (%d: %s)\n", rc, xring_vpu_strerror(rc));
        return 2;
    }

    rc = xring_vpu_read_file_bounded(in_path, layout.tight_nv12_bytes, &nv12, &nv12_len);
    if (rc != 0) {
        fprintf(stderr, "error: cannot read --in '%s' (%d: %s)\n",
                in_path, rc, xring_vpu_strerror(rc));
        return 1;
    }
    if (nv12_len != layout.tight_nv12_bytes) {
        fprintf(stderr, "error: NV12 size mismatch: got %zu bytes, expected %zu for %ux%u\n",
                nv12_len, layout.tight_nv12_bytes, width, height);
        free(nv12);
        return 1;
    }

    res = (struct xring_vpu_h264_encode_result *)calloc(1u, sizeof(*res));
    if (!res) {
        fprintf(stderr, "error: out of memory\n");
        free(nv12);
        return 1;
    }

    memset(&opts, 0, sizeof(opts));
    opts.venc_dev_path = dev_path;
    opts.vdec_dev_path = vdec_dev_path;
    opts.memmap_dev_path = memmap_path;
    opts.dma_heap_path = heap_path;
    opts.abi_mode = abi_mode;
    opts.mock_mode = mock_mode;
    opts.mock_kernel_abi = mock_kabi;
    opts.verify_loopback = verify_loopback;

    if (!mock_mode) {
        xring_vpu_posix_dev_ops(&pos_ops);
        xring_vpu_posix_dmabuf_ops(&pos_dma_ops);
        memset(&tctx, 0, sizeof(tctx));
        tctx.orig_ioctl_fn = pos_ops.ioctl_fn;
        tctx.orig_user_ctx = pos_ops.user_ctx;
        tctx.timeout_ms = timeout_ms;
        pos_ops.ioctl_fn = submit_ioctl_timeout_wrap;
        pos_ops.user_ctx = &tctx;
        opts.dev_ops = &pos_ops;
        opts.vdec_dev_ops = &pos_ops;
        opts.dmabuf_ops = &pos_dma_ops;
    }

    (void)clock_gettime(CLOCK_MONOTONIC, &ts0);
    rc = xring_vpu_h264_encode_idr_frame(nv12, nv12_len, &params, &opts,
                                         &h264, &h264_len, res);
    (void)clock_gettime(CLOCK_MONOTONIC, &ts1);
    elapsed_us = timespec_diff_us(&ts0, &ts1);
    free(nv12);

    if (rc != 0) {
        if (dump_regs_path && res->swreg5_trigger != 0u) {
            int drc = write_venc_regs_dump(dump_regs_path, res);
            if (drc != 0) {
                fprintf(stderr, "warning: cannot write --dump-regs '%s' (%d: %s)\n",
                        dump_regs_path, drc, xring_vpu_strerror(drc));
            }
        }
        if (dump_status_path && res->vcmd_word_count != 0u) {
            uint8_t sraw[XRING_VPU_H264_ENC_STATUS_WORDS * 4u];
            uint32_t k;
            int drc;
            for (k = 0u; k < XRING_VPU_H264_ENC_STATUS_WORDS; k++) {
                uint32_t v = res->status_words[k];
                sraw[k * 4u + 0u] = (uint8_t)(v & 0xFFu);
                sraw[k * 4u + 1u] = (uint8_t)((v >> 8) & 0xFFu);
                sraw[k * 4u + 2u] = (uint8_t)((v >> 16) & 0xFFu);
                sraw[k * 4u + 3u] = (uint8_t)((v >> 24) & 0xFFu);
            }
            drc = xring_vpu_write_file_atomic(dump_status_path, sraw, sizeof(sraw));
            if (drc != 0) {
                fprintf(stderr, "warning: cannot write --dump-status '%s' (%d: %s)\n",
                        dump_status_path, drc, xring_vpu_strerror(drc));
            }
        }
        fprintf(stderr, "error: encode-h264-frame failed (%d: %s) swreg1=0x%08x swreg9=%u size_tbl0=%u%s%s\n",
                rc, xring_vpu_strerror(rc), res->status_swreg1, res->status_swreg9_strm_size,
                res->size_tbl0, res->mock_audit_msg[0] ? " audit=" : "", res->mock_audit_msg);
        if (json) {
            printf("{\"status\":\"FAIL\",\"errno\":%d,\"error\":\"%s\","
                   "\"mode\":\"%s\",\"abi\":\"%s\",\"width\":%u,\"height\":%u,\"qp\":%u,"
                   "\"status_swreg1\":\"0x%08x\",\"status_swreg9\":%u,\"size_tbl0\":%u,"
                   "\"dmabufs_allocated\":%u,\"dmabufs_freed\":%u,"
                   "\"mock_audit_passed\":%s,"
                   "\"loopback_requested\":%s,\"loopback_passed\":%s,\"loopback_rc\":%d,"
                   "\"elapsed_us\":%llu}\n",
                   rc, xring_vpu_strerror(rc),
                   res->mock_used ? "mock" : "hw",
                   xring_vpu_venc_abi_name(res->abi_used),
                   width, height, qp,
                   res->status_swreg1, res->status_swreg9_strm_size, res->size_tbl0,
                   res->dmabufs_allocated, res->dmabufs_freed,
                   res->mock_audit_passed ? "true" : "false",
                   res->loopback_requested ? "true" : "false",
                   res->loopback_passed ? "true" : "false",
                   res->loopback_rc,
                   (unsigned long long)elapsed_us);
        }
        free(h264);
        free(res);
        return 1;
    }

    rc = xring_vpu_write_file_atomic(out_path, h264, h264_len);
    free(h264);
    if (rc != 0) {
        fprintf(stderr, "error: cannot write --out '%s' (%d: %s)\n",
                out_path, rc, xring_vpu_strerror(rc));
        free(res);
        return 1;
    }

    if (dump_regs_path) {
        rc = write_venc_regs_dump(dump_regs_path, res);
        if (rc != 0) {
            fprintf(stderr, "error: cannot write --dump-regs '%s' (%d: %s)\n",
                    dump_regs_path, rc, xring_vpu_strerror(rc));
            free(res);
            return 1;
        }
    }
    if (dump_status_path) {
        uint8_t sraw[XRING_VPU_H264_ENC_STATUS_WORDS * 4u];
        uint32_t k;
        for (k = 0u; k < XRING_VPU_H264_ENC_STATUS_WORDS; k++) {
            uint32_t v = res->status_words[k];
            sraw[k * 4u + 0u] = (uint8_t)(v & 0xFFu);
            sraw[k * 4u + 1u] = (uint8_t)((v >> 8) & 0xFFu);
            sraw[k * 4u + 2u] = (uint8_t)((v >> 16) & 0xFFu);
            sraw[k * 4u + 3u] = (uint8_t)((v >> 24) & 0xFFu);
        }
        rc = xring_vpu_write_file_atomic(dump_status_path, sraw, sizeof(sraw));
        if (rc != 0) {
            fprintf(stderr, "error: cannot write --dump-status '%s' (%d: %s)\n",
                    dump_status_path, rc, xring_vpu_strerror(rc));
            free(res);
            return 1;
        }
    }

    if (json) {
        char hdr_hex[XRING_VPU_H264_ENC_MAX_HDR_BYTES * 2u + 1u];
        size_t k;
        for (k = 0u; k < res->sps_pps_len; k++)
            snprintf(hdr_hex + k * 2u, 3u, "%02x", res->sps_pps_buf[k]);
        hdr_hex[res->sps_pps_len * 2u] = '\0';

        printf("{\"status\":\"PASS\",\"mode\":\"%s\",\"abi\":\"%s\",\"has_end_cmd\":%s,"
               "\"vce_hw_id\":\"0x%08x\",\"hw_build_id\":\"0x%08x\","
               "\"width\":%u,\"height\":%u,\"coded_width\":%u,\"coded_height\":%u,"
               "\"aligned64_width\":%u,\"aligned64_height\":%u,"
               "\"crop_right\":%u,\"crop_bottom\":%u,\"level_idc\":%u,\"qp\":%u,"
               "\"input_lu_stride\":%u,\"input_ch_stride\":%u,"
               "\"ref_lu_stride\":%u,\"ref_ch_stride\":%u,\"ref_ds_lu_stride\":%u,"
               "\"cmdbuf_id\":%u,\"vcmd_words\":%u,\"vcmd_bytes\":%u,"
               "\"status_swreg0\":\"0x%08x\",\"status_swreg1\":\"0x%08x\","
               "\"status_swreg9\":%u,\"size_tbl0\":%u,\"frame_rdy\":%s,"
               "\"start_code_inserted\":%s,\"freezer_retries\":%u,"
               "\"sps_bytes\":%zu,\"pps_bytes\":%zu,\"idr_bytes\":%zu,\"out_bytes\":%zu,"
               "\"sps_pps_hex\":\"%s\","
               "\"swreg1\":\"0x%08x\",\"swreg2\":\"0x%08x\",\"swreg3\":\"0x%08x\","
               "\"swreg4\":\"0x%08x\",\"swreg5\":\"0x%08x\",\"swreg5_trigger\":\"0x%08x\","
               "\"swreg6\":\"0x%08x\",\"swreg7\":\"0x%08x\",\"swreg9_limit\":\"0x%08x\","
               "\"swreg38\":\"0x%08x\",\"swreg193\":\"0x%08x\",\"swreg210\":\"0x%08x\",\"swreg211\":\"0x%08x\","
               "\"swreg212\":\"0x%08x\",\"swreg213\":\"0x%08x\",\"swreg237\":\"0x%08x\","
               "\"dmabufs_allocated\":%u,\"dmabufs_freed\":%u,"
               "\"mock_audit_passed\":%s,\"mock_verified_checks\":%u,"
               "\"mock_slice_mode\":\"%s\","
               "\"loopback_requested\":%s,\"loopback_passed\":%s,"
               "\"loopback_out_width\":%u,\"loopback_out_height\":%u,"
               "\"loopback_nv12_bytes\":%zu,\"elapsed_us\":%llu}\n",
               res->mock_used ? "mock" : "hw",
               xring_vpu_venc_abi_name(res->abi_used),
               res->has_end_cmd ? "true" : "false",
               res->health.vcd_hw_id, res->health.hw_build_id,
               res->layout.width, res->layout.height,
               res->layout.coded_width, res->layout.coded_height,
               res->layout.aligned64_width, res->layout.aligned64_height,
               (unsigned)res->layout.crop_right, (unsigned)res->layout.crop_bottom,
               (unsigned)res->layout.level_idc, qp,
               res->layout.input_lu_stride, res->layout.input_ch_stride,
               res->layout.ref_lu_stride, res->layout.ref_ch_stride, res->layout.ref_ds_lu_stride,
               (unsigned)res->cmdbuf_id, res->vcmd_word_count, res->vcmd_byte_len,
               res->status_swreg0, res->status_swreg1,
               res->status_swreg9_strm_size, res->size_tbl0,
               res->frame_rdy ? "true" : "false",
               res->start_code_inserted ? "true" : "false",
               res->freezer_retries,
               res->sps_bytes, res->pps_bytes, res->idr_bytes, res->annexb_total_bytes,
               hdr_hex,
               res->swreg_snapshot[1], res->swreg_snapshot[2], res->swreg_snapshot[3],
               res->swreg_snapshot[4], res->swreg_snapshot[5], res->swreg5_trigger,
               res->swreg_snapshot[6], res->swreg_snapshot[7], res->swreg_snapshot[9],
               res->swreg_snapshot[38], res->swreg_snapshot[193], res->swreg_snapshot[210], res->swreg_snapshot[211],
               res->swreg_snapshot[212], res->swreg_snapshot[213], res->swreg_snapshot[237],
               res->dmabufs_allocated, res->dmabufs_freed,
               res->mock_audit_passed ? "true" : "false",
               res->mock_verified_checks,
               res->mock_used ? "synthetic_i16x16_dc" : "hardware_vc9000e",
               res->loopback_requested ? "true" : "false",
               res->loopback_passed ? "true" : "false",
               res->loopback_out_width, res->loopback_out_height,
               res->loopback_nv12_bytes,
               (unsigned long long)elapsed_us);
    } else {
        printf("encode-h264-frame PASS mode=%s abi=%s %ux%u qp=%u vcmd_words=%u "
               "sps=%zu pps=%zu idr=%zu total=%zu swreg1=0x%08x loopback=%s elapsed_us=%llu\n",
               res->mock_used ? "mock" : "hw",
               xring_vpu_venc_abi_name(res->abi_used),
               res->layout.width, res->layout.height, qp,
               res->vcmd_word_count,
               res->sps_bytes, res->pps_bytes, res->idr_bytes, res->annexb_total_bytes,
               res->status_swreg1,
               res->loopback_requested ? (res->loopback_passed ? "PASS" : "FAIL") : "off",
               (unsigned long long)elapsed_us);
    }

    free(res);
    return 0;
}

static bool parse_hevc_enc_fmt_opt(const char *s, enum xring_vpu_hevc_enc_pix_fmt *out)
{
    if (!s || !out)
        return false;
    if (strcmp(s, "nv12") == 0) { *out = XRING_VPU_HEVC_ENC_FMT_NV12; return true; }
    if (strcmp(s, "nv21") == 0) { *out = XRING_VPU_HEVC_ENC_FMT_NV21; return true; }
    if (strcmp(s, "p010") == 0) { *out = XRING_VPU_HEVC_ENC_FMT_P010; return true; }
    if (strcmp(s, "p010-vu") == 0) { *out = XRING_VPU_HEVC_ENC_FMT_P010_VU; return true; }
    return false;
}

static bool parse_hevc_hdr_mode_opt(const char *s, enum xring_vpu_hevc_enc_hdr_mode *out)
{
    if (!s || !out)
        return false;
    if (strcmp(s, "none") == 0) { *out = XRING_VPU_HEVC_HDR_NONE; return true; }
    if (strcmp(s, "sdr") == 0 || strcmp(s, "sdr-bt709") == 0) {
        *out = XRING_VPU_HEVC_HDR_SDR_BT709;
        return true;
    }
    if (strcmp(s, "hdr10") == 0 || strcmp(s, "hdr10-pq") == 0) {
        *out = XRING_VPU_HEVC_HDR_HDR10_PQ;
        return true;
    }
    if (strcmp(s, "hlg") == 0) { *out = XRING_VPU_HEVC_HDR_HLG; return true; }
    if (strcmp(s, "vivid") == 0 || strcmp(s, "vivid-pq") == 0) {
        *out = XRING_VPU_HEVC_HDR_VIVID_PQ;
        return true;
    }
    if (strcmp(s, "vivid-hlg") == 0) { *out = XRING_VPU_HEVC_HDR_VIVID_HLG; return true; }
    return false;
}

static bool parse_hevc_nal_type_opt(const char *s, uint8_t *out)
{
    if (!s || !out)
        return false;
    if (strcmp(s, "idr-w-radl") == 0) { *out = XRING_VPU_HEVC_NAL_IDR_W_RADL; return true; }
    if (strcmp(s, "idr-n-lp") == 0) { *out = XRING_VPU_HEVC_NAL_IDR_N_LP; return true; }
    if (strcmp(s, "cra") == 0) { *out = XRING_VPU_HEVC_NAL_CRA_NUT; return true; }
    return false;
}

static int write_hevc_venc_regs_dump(const char *path,
                                     const struct xring_vpu_hevc_enc_params *params,
                                     const struct xring_vpu_hevc_encode_result *res)
{
    size_t cap = 36864u;
    char *buf = (char *)malloc(cap);
    size_t pos = 0u;
    uint32_t i;
    int n;
    int rc;

    if (!buf)
        return -ENOMEM;

    n = snprintf(buf + pos, cap - pos,
                 "# VC9000E (hw_id=0x%08x hw_build_id=0x%08x) HEVC %u-bit %s (%s) swreg dump\n"
                 "width=%u height=%u a8=%ux%u a64=%ux%u xfill=%u yfill=%u conf_r=%u conf_b=%u "
                 "profile_idc=%u level_idc=%u\n"
                 "in_lu_byte=%u in_ch_byte=%u in_lu_reg=%u in_ch_reg=%u ref_lu=%u ref_ch=%u ref_ds=%u\n"
                 "abi=%s has_end_cmd=%u cmdbuf_id=%u vcmd_words=%u vcmd_bytes=%u\n"
                 "status_slot_iova=0x%016llx swreg5_trigger=0x%08x tmp_coeff_iova=0x%016llx\n"
                 "vps_bytes=%zu sps_bytes=%zu pps_bytes=%zu sei_bytes=%zu hdr_len=%zu\n",
                 res->health.vcd_hw_id, res->health.hw_build_id,
                 (unsigned)res->layout.bit_depth,
                 xring_vpu_hevc_enc_pix_fmt_name(params->pix_fmt),
                 xring_vpu_hevc_enc_hdr_mode_name(params->hdr_mode),
                 res->layout.width, res->layout.height,
                 res->layout.a8_width, res->layout.a8_height,
                 res->layout.a64_width, res->layout.a64_height,
                 (unsigned)res->layout.xfill, (unsigned)res->layout.yfill,
                 (unsigned)res->layout.conf_win_right, (unsigned)res->layout.conf_win_bottom,
                 (unsigned)res->layout.profile_idc, (unsigned)res->layout.level_idc,
                 res->layout.in_lu_byte_stride, res->layout.in_ch_byte_stride,
                 res->layout.in_lu_reg_stride, res->layout.in_ch_reg_stride,
                 res->layout.ref_lu_stride, res->layout.ref_ch_stride, res->layout.ref_ds_lu_stride,
                 xring_vpu_venc_abi_name(res->abi_used),
                 res->has_end_cmd ? 1u : 0u,
                 (unsigned)res->cmdbuf_id,
                 res->vcmd_word_count, res->vcmd_byte_len,
                 (unsigned long long)res->status_slot_iova,
                 res->swreg5_trigger,
                 (unsigned long long)res->tmp_coeff_iova,
                 res->vps_bytes, res->sps_bytes, res->pps_bytes, res->sei_bytes,
                 res->hdr_buf_len);
    if (n < 0 || (size_t)n >= cap - pos) {
        free(buf);
        return -ENOSPC;
    }
    pos += (size_t)n;

    for (i = 0u; i < XRING_VPU_HEVC_ENC_SWREG_COUNT; i++) {
        n = snprintf(buf + pos, cap - pos, "swreg[%3u] (0x%03x) = 0x%08x\n",
                     i, i * 4u, res->swreg_snapshot[i]);
        if (n < 0 || (size_t)n >= cap - pos) {
            free(buf);
            return -ENOSPC;
        }
        pos += (size_t)n;
    }

    rc = xring_vpu_write_file_atomic(path, (const uint8_t *)buf, pos);
    free(buf);
    return rc;
}

static int cmd_encode_hevc_frame(int argc, char **argv)
{
    const char *in_path = NULL;
    const char *out_path = NULL;
    const char *dev_path = NULL;
    const char *vdec_dev_path = NULL;
    const char *memmap_path = NULL;
    const char *heap_path = NULL;
    const char *dump_regs_path = NULL;
    const char *dump_status_path = NULL;
    uint32_t width = 0u;
    uint32_t height = 0u;
    uint32_t qp = XRING_VPU_HEVC_ENC_DEFAULT_QP;
    enum xring_vpu_hevc_enc_pix_fmt pix_fmt = XRING_VPU_HEVC_ENC_FMT_NV12;
    enum xring_vpu_hevc_enc_hdr_mode hdr_mode = XRING_VPU_HEVC_HDR_SDR_BT709;
    uint32_t lu_stride = 0u;
    uint32_t ch_stride = 0u;
    uint32_t strm_buf_bytes = 0u;
    uint32_t ref_ds_stride = 0u;
    uint32_t strm_swap = 0x00u;
    uint32_t pic_swap = 0x00u;
    uint32_t roi_swap = 0x0Fu;
    uint32_t strm_mode = 0u;
    uint32_t depth_intra = 2u;
    uint32_t depth_inter = 4u;
    uint32_t clk_format = XRING_VPU_HEVC_ENC_CLK_FMT_HEVC;
    uint32_t max_cll = 1000u;
    uint32_t max_fall = 400u;
    uint32_t max_lum = 10000000u;
    uint32_t min_lum = 50u;
    uint8_t nal_type = XRING_VPU_HEVC_NAL_IDR_W_RADL;
    uint32_t timeout_ms = DEFAULT_SUBMIT_TIMEOUT_MS;
    enum xring_vpu_venc_abi_mode abi_mode = XRING_VPU_VENC_ABI_AUTO;
    enum xring_vpu_venc_mock_kernel_abi mock_kabi = XRING_VPU_VENC_MOCK_KERNEL_DUAL;
    bool has_w = false, has_h = false, has_qp = false, has_fmt = false, has_hdr = false;
    bool has_lu_stride = false, has_ch_stride = false, has_strm_buf = false, has_ds_stride = false;
    bool has_strm_swap = false, has_pic_swap = false, has_roi_swap = false, has_strm_mode = false;
    bool has_d_intra = false, has_d_inter = false, has_clk_fmt = false, has_nal_type = false;
    bool has_max_cll = false, has_max_fall = false, has_max_lum = false, has_min_lum = false;
    bool has_abi = false, has_mock_abi = false, has_timeout = false;
    bool full_range = false, no_nal_sz = false, disable_deblock = false;
    bool ab_p010_byte_stride = false, ab_r193_bit3 = false, ab_swreg194_h264 = false, ab_tmp_coeff_zero = false;
    bool ab_swreg118_legacy = false;
    bool explicit_tmp_zero = false, explicit_bind_tmp = false;
    enum xring_vpu_hevc_enc_axi_align_mode ab_axi_align_mode = XRING_VPU_HEVC_ENC_AXI_ALIGN_ZERO;
    bool explicit_r320_clamp = false, explicit_r320_raw7 = false;
    bool ab_swreg261_tilew = false, ab_swreg224_zero = false;
    bool ab_swreg213_zero = false, ab_swreg213_auto = false;
    bool ab_r4_trb32 = false, ab_sao = false, ab_ds_a16 = true, has_ab_ds_a16 = false;
    bool ab_pframe_dryrun = false;
    bool verify_loopback = false, mock_mode = false, json = false;
    struct xring_vpu_hevc_enc_params params;
    struct xring_vpu_hevc_enc_buf_layout layout;
    struct xring_vpu_hevc_encode_opts opts;
    struct xring_vpu_hevc_encode_result *res = NULL;
    struct xring_vpu_dev_ops pos_ops;
    struct xring_vpu_dmabuf_ops pos_dma_ops;
    struct submit_timeout_ctx tctx;
    uint8_t *raw_in = NULL;
    size_t raw_in_len = 0u;
    uint8_t *h265 = NULL;
    size_t h265_len = 0u;
    struct timespec ts0, ts1;
    uint64_t elapsed_us = 0u;
    int i;
    int rc;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--in") == 0) {
            if (in_path) { fprintf(stderr, "error: duplicate --in\n"); return 2; }
            in_path = need_opt_val(argc, argv, &i, "--in");
            if (!in_path) return 2;
        } else if (strcmp(argv[i], "--out") == 0) {
            if (out_path) { fprintf(stderr, "error: duplicate --out\n"); return 2; }
            out_path = need_opt_val(argc, argv, &i, "--out");
            if (!out_path) return 2;
        } else if (strcmp(argv[i], "--width") == 0) {
            const char *v;
            if (has_w) { fprintf(stderr, "error: duplicate --width\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--width");
            if (!v || !parse_u32_strict(v, 10, &width) ||
                width < XRING_VPU_HEVC_ENC_MIN_DIM || width > XRING_VPU_HEVC_ENC_MAX_DIM ||
                (width & 1u) != 0u) {
                fprintf(stderr, "error: invalid --width (even in 64..4096)\n");
                return 2;
            }
            has_w = true;
        } else if (strcmp(argv[i], "--height") == 0) {
            const char *v;
            if (has_h) { fprintf(stderr, "error: duplicate --height\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--height");
            if (!v || !parse_u32_strict(v, 10, &height) ||
                height < XRING_VPU_HEVC_ENC_MIN_DIM || height > XRING_VPU_HEVC_ENC_MAX_DIM ||
                (height & 1u) != 0u) {
                fprintf(stderr, "error: invalid --height (even in 64..4096)\n");
                return 2;
            }
            has_h = true;
        } else if (strcmp(argv[i], "--qp") == 0) {
            const char *v;
            if (has_qp) { fprintf(stderr, "error: duplicate --qp\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--qp");
            if (!v || !parse_u32_strict(v, 10, &qp) || qp > XRING_VPU_HEVC_ENC_MAX_QP) {
                fprintf(stderr, "error: invalid --qp (must be 0..51)\n");
                return 2;
            }
            has_qp = true;
        } else if (strcmp(argv[i], "--fmt") == 0) {
            const char *v;
            if (has_fmt) { fprintf(stderr, "error: duplicate --fmt\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--fmt");
            if (!v || !parse_hevc_enc_fmt_opt(v, &pix_fmt)) {
                fprintf(stderr, "error: invalid --fmt (must be nv12|nv21|p010|p010-vu)\n");
                return 2;
            }
            has_fmt = true;
        } else if (strcmp(argv[i], "--hdr") == 0) {
            const char *v;
            if (has_hdr) { fprintf(stderr, "error: duplicate --hdr\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--hdr");
            if (!v || !parse_hevc_hdr_mode_opt(v, &hdr_mode)) {
                fprintf(stderr, "error: invalid --hdr (must be none|sdr|hdr10|hlg|vivid|vivid-hlg)\n");
                return 2;
            }
            has_hdr = true;
        } else if (strcmp(argv[i], "--max-cll") == 0) {
            const char *v;
            if (has_max_cll) { fprintf(stderr, "error: duplicate --max-cll\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--max-cll");
            if (!v || !parse_u32_strict(v, 10, &max_cll) || max_cll > 65535u) {
                fprintf(stderr, "error: invalid --max-cll (0..65535)\n");
                return 2;
            }
            has_max_cll = true;
        } else if (strcmp(argv[i], "--max-fall") == 0) {
            const char *v;
            if (has_max_fall) { fprintf(stderr, "error: duplicate --max-fall\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--max-fall");
            if (!v || !parse_u32_strict(v, 10, &max_fall) || max_fall > 65535u) {
                fprintf(stderr, "error: invalid --max-fall (0..65535)\n");
                return 2;
            }
            has_max_fall = true;
        } else if (strcmp(argv[i], "--max-lum") == 0) {
            const char *v;
            if (has_max_lum) { fprintf(stderr, "error: duplicate --max-lum\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--max-lum");
            if (!v || !parse_u32_strict(v, 10, &max_lum)) {
                fprintf(stderr, "error: invalid --max-lum\n");
                return 2;
            }
            has_max_lum = true;
        } else if (strcmp(argv[i], "--min-lum") == 0) {
            const char *v;
            if (has_min_lum) { fprintf(stderr, "error: duplicate --min-lum\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--min-lum");
            if (!v || !parse_u32_strict(v, 10, &min_lum)) {
                fprintf(stderr, "error: invalid --min-lum\n");
                return 2;
            }
            has_min_lum = true;
        } else if (strcmp(argv[i], "--abi") == 0) {
            const char *v;
            if (has_abi) { fprintf(stderr, "error: duplicate --abi\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--abi");
            if (!v || !parse_venc_abi_opt(v, &abi_mode)) {
                fprintf(stderr, "error: invalid --abi (must be auto|48|64|64-jmp)\n");
                return 2;
            }
            has_abi = true;
        } else if (strcmp(argv[i], "--mock-abi") == 0) {
            const char *v;
            if (has_mock_abi) { fprintf(stderr, "error: duplicate --mock-abi\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--mock-abi");
            if (!v || !parse_mock_kernel_abi_opt(v, &mock_kabi)) {
                fprintf(stderr, "error: invalid --mock-abi (must be dual|48|64)\n");
                return 2;
            }
            has_mock_abi = true;
        } else if (strcmp(argv[i], "--lu-stride") == 0) {
            const char *v;
            if (has_lu_stride) { fprintf(stderr, "error: duplicate --lu-stride\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--lu-stride");
            if (!v || !parse_u32_strict(v, 10, &lu_stride) || lu_stride == 0u ||
                lu_stride > XRING_VPU_HEVC_ENC_MAX_BYTE_STRIDE) {
                fprintf(stderr, "error: invalid --lu-stride\n");
                return 2;
            }
            has_lu_stride = true;
        } else if (strcmp(argv[i], "--ch-stride") == 0) {
            const char *v;
            if (has_ch_stride) { fprintf(stderr, "error: duplicate --ch-stride\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--ch-stride");
            if (!v || !parse_u32_strict(v, 10, &ch_stride) || ch_stride == 0u ||
                ch_stride > XRING_VPU_HEVC_ENC_MAX_BYTE_STRIDE) {
                fprintf(stderr, "error: invalid --ch-stride\n");
                return 2;
            }
            has_ch_stride = true;
        } else if (strcmp(argv[i], "--strm-buf-bytes") == 0) {
            const char *v;
            if (has_strm_buf) { fprintf(stderr, "error: duplicate --strm-buf-bytes\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--strm-buf-bytes");
            if (!v || !parse_u32_strict(v, 0, &strm_buf_bytes) ||
                strm_buf_bytes < XRING_VPU_HEVC_ENC_MIN_STRM_BUF ||
                strm_buf_bytes > XRING_VPU_HEVC_ENC_MAX_STRM_BUF ||
                (strm_buf_bytes & 4095u) != 0u) {
                fprintf(stderr, "error: invalid --strm-buf-bytes (4K aligned in 16384..33554432)\n");
                return 2;
            }
            has_strm_buf = true;
        } else if (strcmp(argv[i], "--ref-ds-stride") == 0) {
            const char *v;
            if (has_ds_stride) { fprintf(stderr, "error: duplicate --ref-ds-stride\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--ref-ds-stride");
            if (!v || !parse_u32_strict(v, 10, &ref_ds_stride) ||
                ref_ds_stride > XRING_VPU_HEVC_ENC_MAX_DS_STRIDE ||
                (ref_ds_stride != 0u && (ref_ds_stride & 63u) != 0u)) {
                fprintf(stderr, "error: invalid --ref-ds-stride (64B aligned)\n");
                return 2;
            }
            has_ds_stride = true;
        } else if (strcmp(argv[i], "--strm-swap") == 0) {
            const char *v;
            if (has_strm_swap) { fprintf(stderr, "error: duplicate --strm-swap\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--strm-swap");
            if (!v || !parse_u32_strict(v, 0, &strm_swap) || strm_swap > 15u) {
                fprintf(stderr, "error: invalid --strm-swap (0..15)\n");
                return 2;
            }
            has_strm_swap = true;
        } else if (strcmp(argv[i], "--pic-swap") == 0) {
            const char *v;
            if (has_pic_swap) { fprintf(stderr, "error: duplicate --pic-swap\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--pic-swap");
            if (!v || !parse_u32_strict(v, 0, &pic_swap) || pic_swap > 15u) {
                fprintf(stderr, "error: invalid --pic-swap (0..15)\n");
                return 2;
            }
            has_pic_swap = true;
        } else if (strcmp(argv[i], "--roi-swap") == 0) {
            const char *v;
            if (has_roi_swap) { fprintf(stderr, "error: duplicate --roi-swap\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--roi-swap");
            if (!v || !parse_u32_strict(v, 0, &roi_swap) || roi_swap > 15u) {
                fprintf(stderr, "error: invalid --roi-swap (0..15)\n");
                return 2;
            }
            has_roi_swap = true;
        } else if (strcmp(argv[i], "--strm-mode") == 0) {
            const char *v;
            if (has_strm_mode) { fprintf(stderr, "error: duplicate --strm-mode\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--strm-mode");
            if (!v || !parse_u32_strict(v, 10, &strm_mode) || strm_mode > 1u) {
                fprintf(stderr, "error: invalid --strm-mode (0|1)\n");
                return 2;
            }
            has_strm_mode = true;
        } else if (strcmp(argv[i], "--depth-intra") == 0) {
            const char *v;
            if (has_d_intra) { fprintf(stderr, "error: duplicate --depth-intra\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--depth-intra");
            if (!v || !parse_u32_strict(v, 10, &depth_intra) || depth_intra > 4u) {
                fprintf(stderr, "error: invalid --depth-intra (0..4)\n");
                return 2;
            }
            has_d_intra = true;
        } else if (strcmp(argv[i], "--depth-inter") == 0) {
            const char *v;
            if (has_d_inter) { fprintf(stderr, "error: duplicate --depth-inter\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--depth-inter");
            if (!v || !parse_u32_strict(v, 10, &depth_inter) || depth_inter > 4u) {
                fprintf(stderr, "error: invalid --depth-inter (0..4)\n");
                return 2;
            }
            has_d_inter = true;
        } else if (strcmp(argv[i], "--ab-clk-format") == 0) {
            const char *v;
            if (has_clk_fmt) { fprintf(stderr, "error: duplicate --ab-clk-format\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--ab-clk-format");
            if (!v || !parse_u32_strict(v, 10, &clk_format) || clk_format > 7u) {
                fprintf(stderr, "error: invalid --ab-clk-format (0..7)\n");
                return 2;
            }
            has_clk_fmt = true;
        } else if (strcmp(argv[i], "--nal-type") == 0) {
            const char *v;
            if (has_nal_type) { fprintf(stderr, "error: duplicate --nal-type\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--nal-type");
            if (!v || !parse_hevc_nal_type_opt(v, &nal_type)) {
                fprintf(stderr, "error: invalid --nal-type (idr-w-radl|idr-n-lp|cra)\n");
                return 2;
            }
            has_nal_type = true;
        } else if (strcmp(argv[i], "--dev") == 0) {
            if (dev_path) { fprintf(stderr, "error: duplicate --dev\n"); return 2; }
            dev_path = need_opt_val(argc, argv, &i, "--dev");
            if (!dev_path) return 2;
        } else if (strcmp(argv[i], "--vdec-dev") == 0) {
            if (vdec_dev_path) { fprintf(stderr, "error: duplicate --vdec-dev\n"); return 2; }
            vdec_dev_path = need_opt_val(argc, argv, &i, "--vdec-dev");
            if (!vdec_dev_path) return 2;
        } else if (strcmp(argv[i], "--memmap-dev") == 0) {
            if (memmap_path) { fprintf(stderr, "error: duplicate --memmap-dev\n"); return 2; }
            memmap_path = need_opt_val(argc, argv, &i, "--memmap-dev");
            if (!memmap_path) return 2;
        } else if (strcmp(argv[i], "--heap") == 0) {
            if (heap_path) { fprintf(stderr, "error: duplicate --heap\n"); return 2; }
            heap_path = need_opt_val(argc, argv, &i, "--heap");
            if (!heap_path) return 2;
        } else if (strcmp(argv[i], "--dump-regs") == 0) {
            if (dump_regs_path) { fprintf(stderr, "error: duplicate --dump-regs\n"); return 2; }
            dump_regs_path = need_opt_val(argc, argv, &i, "--dump-regs");
            if (!dump_regs_path) return 2;
        } else if (strcmp(argv[i], "--dump-status") == 0) {
            if (dump_status_path) { fprintf(stderr, "error: duplicate --dump-status\n"); return 2; }
            dump_status_path = need_opt_val(argc, argv, &i, "--dump-status");
            if (!dump_status_path) return 2;
        } else if (strcmp(argv[i], "--timeout-ms") == 0) {
            const char *v;
            if (has_timeout) { fprintf(stderr, "error: duplicate --timeout-ms\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--timeout-ms");
            if (!v || !parse_u32_strict(v, 10, &timeout_ms) ||
                timeout_ms == 0u || timeout_ms > MAX_SUBMIT_TIMEOUT_MS) {
                fprintf(stderr, "error: invalid --timeout-ms (1..%u)\n", MAX_SUBMIT_TIMEOUT_MS);
                return 2;
            }
            has_timeout = true;
        } else if (strcmp(argv[i], "--full-range") == 0 && !full_range) {
            full_range = true;
        } else if (strcmp(argv[i], "--no-nal-size-write") == 0 && !no_nal_sz) {
            no_nal_sz = true;
        } else if (strcmp(argv[i], "--disable-deblock") == 0 && !disable_deblock) {
            disable_deblock = true;
        } else if (strcmp(argv[i], "--ab-p010-byte-stride") == 0 && !ab_p010_byte_stride) {
            ab_p010_byte_stride = true;
        } else if (strcmp(argv[i], "--ab-r193-bit3") == 0 && !ab_r193_bit3) {
            ab_r193_bit3 = true;
        } else if (strcmp(argv[i], "--ab-swreg194-h264") == 0 && !ab_swreg194_h264) {
            ab_swreg194_h264 = true;
        } else if (strcmp(argv[i], "--ab-tmp-coeff-zero") == 0 && !explicit_tmp_zero) {
            explicit_tmp_zero = true;
            ab_tmp_coeff_zero = true;
        } else if (strcmp(argv[i], "--ab-bind-tmp-coeff") == 0 && !explicit_bind_tmp) {
            explicit_bind_tmp = true;
            ab_tmp_coeff_zero = false;
        } else if (strcmp(argv[i], "--ab-swreg118-legacy") == 0 && !ab_swreg118_legacy) {
            ab_swreg118_legacy = true;
        } else if (strcmp(argv[i], "--ab-swreg320-clamp") == 0 && !explicit_r320_clamp) {
            explicit_r320_clamp = true;
            ab_axi_align_mode = XRING_VPU_HEVC_ENC_AXI_ALIGN_CLAMP;
        } else if (strcmp(argv[i], "--ab-swreg320-raw7") == 0 && !explicit_r320_raw7) {
            explicit_r320_raw7 = true;
            ab_axi_align_mode = XRING_VPU_HEVC_ENC_AXI_ALIGN_RAW7;
        } else if (strcmp(argv[i], "--ab-swreg261-tilew") == 0 && !ab_swreg261_tilew) {
            ab_swreg261_tilew = true;
        } else if (strcmp(argv[i], "--ab-swreg224-zero") == 0 && !ab_swreg224_zero) {
            ab_swreg224_zero = true;
        } else if (strcmp(argv[i], "--ab-swreg213-zero") == 0 && !ab_swreg213_zero) {
            ab_swreg213_zero = true;
        } else if (strcmp(argv[i], "--ab-swreg213-auto") == 0 && !ab_swreg213_auto) {
            ab_swreg213_auto = true;
        } else if (strcmp(argv[i], "--ab-r4-trb32") == 0 && !ab_r4_trb32) {
            ab_r4_trb32 = true;
        } else if (strcmp(argv[i], "--ab-sao") == 0 && !ab_sao) {
            ab_sao = true;
        } else if (strcmp(argv[i], "--ab-ds-a16") == 0 && !has_ab_ds_a16) {
            ab_ds_a16 = true;
            has_ab_ds_a16 = true;
        } else if (strcmp(argv[i], "--ab-pframe-dryrun") == 0 && !ab_pframe_dryrun) {
            ab_pframe_dryrun = true;
        } else if (strcmp(argv[i], "--verify-loopback") == 0 && !verify_loopback) {
            verify_loopback = true;
        } else if (strcmp(argv[i], "--mock") == 0 && !mock_mode) {
            mock_mode = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (!has_w || !has_h) {
        fprintf(stderr, "error: encode-hevc-frame requires --width and --height\n");
        return 2;
    }
    if (!ab_pframe_dryrun && (!in_path || !out_path)) {
        fprintf(stderr, "error: encode-hevc-frame requires --in and --out\n");
        return 2;
    }
    if (ab_pframe_dryrun && (verify_loopback || has_nal_type || in_path || out_path)) {
        fprintf(stderr, "error: --ab-pframe-dryrun cannot be combined with --in/--out/--verify-loopback/--nal-type\n");
        return 2;
    }
    if (has_ab_ds_a16 && has_ds_stride) {
        fprintf(stderr, "error: --ab-ds-a16 cannot be combined with --ref-ds-stride\n");
        return 2;
    }
    if (explicit_tmp_zero && explicit_bind_tmp) {
        fprintf(stderr, "error: --ab-tmp-coeff-zero conflicts with --ab-bind-tmp-coeff\n");
        return 2;
    }
    if (explicit_r320_clamp && explicit_r320_raw7) {
        fprintf(stderr, "error: --ab-swreg320-clamp conflicts with --ab-swreg320-raw7\n");
        return 2;
    }
    if (ab_swreg213_zero && ab_swreg213_auto) {
        fprintf(stderr, "error: --ab-swreg213-zero conflicts with --ab-swreg213-auto\n");
        return 2;
    }
    if ((ab_swreg213_zero || ab_swreg213_auto) && has_ds_stride) {
        fprintf(stderr, "error: --ab-swreg213-zero/--ab-swreg213-auto conflicts with --ref-ds-stride\n");
        return 2;
    }
    if (has_mock_abi && !mock_mode) {
        fprintf(stderr, "error: --mock-abi requires --mock\n");
        return 2;
    }

    xring_vpu_hevc_enc_params_default(&params, width, height, qp, pix_fmt);
    if (has_hdr)
        params.hdr_mode = hdr_mode;
    params.full_range = full_range;
    params.input_lu_byte_stride = lu_stride;
    params.input_ch_byte_stride = ch_stride;
    params.out_strm_buf_bytes = strm_buf_bytes;
    params.ref_ds_lu_stride_override = ref_ds_stride;
    params.strm_swap = (uint8_t)strm_swap;
    params.pic_swap = (uint8_t)pic_swap;
    params.roi_swap = (uint8_t)roi_swap;
    params.output_strm_mode = (uint8_t)strm_mode;
    params.nal_size_write = !no_nal_sz;
    params.disable_deblock = disable_deblock;
    params.ab_p010_byte_stride = ab_p010_byte_stride;
    params.ab_r193_bit3 = ab_r193_bit3;
    params.ab_swreg194_h264 = ab_swreg194_h264;
    params.ab_tmp_coeff_zero = ab_tmp_coeff_zero;
    params.ab_swreg118_legacy = ab_swreg118_legacy;
    params.ab_axi_align_mode = ab_axi_align_mode;
    params.ab_swreg261_tilew = ab_swreg261_tilew;
    params.ab_swreg224_zero = ab_swreg224_zero;
    params.ab_swreg213_zero = ab_swreg213_zero;
    params.ab_swreg213_auto = ab_swreg213_auto;
    params.max_trb_size = ab_r4_trb32 ? 3u : 2u;
    params.sao_enable = ab_sao;
    params.depth_intra = (uint8_t)depth_intra;
    params.depth_inter = (uint8_t)depth_inter;
    params.ab_ds_a16 = ab_ds_a16;
    params.clk_format = clk_format;
    if (ab_pframe_dryrun) {
        params.frame_is_p = true;
        params.nal_unit_type = XRING_VPU_HEVC_NAL_TRAIL_R;
    } else {
        params.nal_unit_type = nal_type;
    }
    if (has_max_cll)
        params.hdr10_meta.max_content_light_level = (uint16_t)max_cll;
    if (has_max_fall)
        params.hdr10_meta.max_pic_average_light_level = (uint16_t)max_fall;
    if (has_max_lum)
        params.hdr10_meta.max_display_mastering_luminance = max_lum;
    if (has_min_lum)
        params.hdr10_meta.min_display_mastering_luminance = min_lum;

    rc = xring_vpu_hevc_enc_calc_buf_layout(&params, &layout);
    if (rc != 0) {
        fprintf(stderr, "error: invalid HEVC encode parameters (%d: %s)\n", rc, xring_vpu_strerror(rc));
        return 2;
    }

    if (ab_pframe_dryrun) {
        struct xring_vpu_hevc_enc_hw_bufs pbufs;
        struct xring_vpu_hevc_enc_reg_image *preg =
            (struct xring_vpu_hevc_enc_reg_image *)calloc(1u, sizeof(*preg));
        uint64_t cur = UINT64_C(0x0000000240000000);
        uint64_t step = UINT64_C(0x04000000);

        res = (struct xring_vpu_hevc_encode_result *)calloc(1u, sizeof(*res));
        if (!preg || !res) {
            free(preg);
            free(res);
            return 1;
        }
        memset(&pbufs, 0, sizeof(pbufs));
        pbufs.in_y_iova = cur;      pbufs.in_y_bytes = layout.in_y_bytes;          cur += step;
        pbufs.in_uv_iova = cur;     pbufs.in_uv_bytes = layout.in_uv_bytes;        cur += step;
        pbufs.in_cr_iova = cur;     pbufs.in_cr_bytes = layout.in_cr_guard_bytes;  cur += step;
        pbufs.out_strm_iova = cur;  pbufs.out_strm_bytes = layout.out_strm_bytes;
        pbufs.out_strm_limit = (uint32_t)layout.out_strm_bytes;                    cur += step;
        pbufs.size_tbl_iova = cur;  pbufs.size_tbl_bytes = layout.size_tbl_bytes;  cur += step;
        pbufs.rec_y_iova = cur;     pbufs.rec_y_bytes = layout.rec_y_bytes;        cur += step;
        pbufs.rec_c_iova = cur;     pbufs.rec_c_bytes = layout.rec_c_bytes;        cur += step;
        pbufs.rec_4n_iova = cur;    pbufs.rec_4n_bytes = layout.rec_4n_bytes;      cur += step;
        if (!params.ab_tmp_coeff_zero) {
            pbufs.tmp_coeff_iova = cur;
            pbufs.tmp_coeff_bytes = layout.tmp_coeff_bytes;
            cur += step;
        }
        pbufs.ref_l0_y_iova = cur;  pbufs.ref_l0_y_bytes = layout.rec_y_bytes;     cur += step;
        pbufs.ref_l0_c_iova = cur;  pbufs.ref_l0_c_bytes = layout.rec_c_bytes;
        rc = xring_vpu_hevc_enc_build_swregs(&params, &pbufs, preg);
        if (rc == 0) {
            rc = xring_vpu_hevc_enc_emit_headers_annexb(&params, res->hdr_buf, sizeof(res->hdr_buf),
                                                        &res->hdr_buf_len, &res->vps_bytes,
                                                        &res->sps_bytes, &res->pps_bytes,
                                                        &res->sei_bytes);
        }
        if (rc != 0) {
            fprintf(stderr, "error: pframe-dryrun failed (%d: %s)\n", rc, xring_vpu_strerror(rc));
            free(preg);
            free(res);
            return 1;
        }
        res->layout = layout;
        res->health.vcd_hw_id = XRING_VPU_VCE_HW_VER_O1;
        res->health.hw_build_id = XRING_VPU_HW_BUILD_ID_VC9000E;
        res->tmp_coeff_iova = pbufs.tmp_coeff_iova;
        res->swreg5_trigger = preg->swreg5_trigger;
        memcpy(res->swreg_snapshot, preg->swreg, sizeof(res->swreg_snapshot));
        if (dump_regs_path) {
            rc = write_hevc_venc_regs_dump(dump_regs_path, &params, res);
            if (rc != 0) {
                fprintf(stderr, "error: cannot write --dump-regs '%s'\n", dump_regs_path);
                free(preg);
                free(res);
                return 1;
            }
        }
        if (json) {
            printf("{\"status\":\"PASS\",\"mode\":\"pframe_dryrun\",\"fmt\":\"%s\",\"hdr\":\"%s\","
                   "\"width\":%u,\"height\":%u,\"nal_unit_type\":%u,"
                   "\"swreg4\":\"0x%08x\",\"swreg5\":\"0x%08x\",\"swreg18\":\"0x%08x\","
                   "\"swreg19\":\"0x%08x\",\"swreg60\":\"0x%08x\",\"swreg61\":\"0x%08x\","
                   "\"swreg191\":\"0x%08x\",\"swreg193\":\"0x%08x\",\"swreg194\":\"0x%08x\","
                   "\"swreg213\":\"0x%08x\",\"swreg224\":\"0x%08x\","
                   "\"swreg236\":\"0x%08x\",\"swreg261\":\"0x%08x\",\"swreg320\":\"0x%08x\","
                   "\"swreg350\":\"0x%08x\"}\n",
                   xring_vpu_hevc_enc_pix_fmt_name(params.pix_fmt),
                   xring_vpu_hevc_enc_hdr_mode_name(params.hdr_mode),
                   width, height, (unsigned)params.nal_unit_type,
                   preg->swreg[4], preg->swreg[5], preg->swreg[18], preg->swreg[19],
                   preg->swreg[60], preg->swreg[61], preg->swreg[191], preg->swreg[193], preg->swreg[194],
                   preg->swreg[213], preg->swreg[224], preg->swreg[236], preg->swreg[261], preg->swreg[320],
                   preg->swreg[350]);
        } else {
            printf("encode-hevc-frame PASS mode=pframe_dryrun %ux%u fmt=%s swreg5=0x%08x swreg191=0x%08x\n",
                   width, height, xring_vpu_hevc_enc_pix_fmt_name(params.pix_fmt),
                   preg->swreg[5], preg->swreg[191]);
        }
        free(preg);
        free(res);
        return 0;
    }

    rc = xring_vpu_read_file_bounded(in_path, layout.tight_input_bytes, &raw_in, &raw_in_len);
    if (rc != 0) {
        fprintf(stderr, "error: cannot read --in '%s' (%d: %s)\n",
                in_path, rc, xring_vpu_strerror(rc));
        return 1;
    }
    if (raw_in_len != layout.tight_input_bytes) {
        fprintf(stderr, "error: input size mismatch: got %zu bytes, expected %zu for %ux%u %s\n",
                raw_in_len, layout.tight_input_bytes, width, height,
                xring_vpu_hevc_enc_pix_fmt_name(pix_fmt));
        free(raw_in);
        return 1;
    }

    res = (struct xring_vpu_hevc_encode_result *)calloc(1u, sizeof(*res));
    if (!res) {
        fprintf(stderr, "error: out of memory\n");
        free(raw_in);
        return 1;
    }

    memset(&opts, 0, sizeof(opts));
    opts.venc_dev_path = dev_path;
    opts.vdec_dev_path = vdec_dev_path;
    opts.memmap_dev_path = memmap_path;
    opts.dma_heap_path = heap_path;
    opts.abi_mode = abi_mode;
    opts.mock_mode = mock_mode;
    opts.mock_kernel_abi = mock_kabi;
    opts.verify_loopback = verify_loopback;

    if (!mock_mode) {
        xring_vpu_posix_dev_ops(&pos_ops);
        xring_vpu_posix_dmabuf_ops(&pos_dma_ops);
        memset(&tctx, 0, sizeof(tctx));
        tctx.orig_ioctl_fn = pos_ops.ioctl_fn;
        tctx.orig_user_ctx = pos_ops.user_ctx;
        tctx.timeout_ms = timeout_ms;
        pos_ops.ioctl_fn = submit_ioctl_timeout_wrap;
        pos_ops.user_ctx = &tctx;
        opts.dev_ops = &pos_ops;
        opts.vdec_dev_ops = &pos_ops;
        opts.dmabuf_ops = &pos_dma_ops;
    }

    (void)clock_gettime(CLOCK_MONOTONIC, &ts0);
    rc = xring_vpu_hevc_encode_idr_frame(raw_in, raw_in_len, &params, &opts,
                                         &h265, &h265_len, res);
    (void)clock_gettime(CLOCK_MONOTONIC, &ts1);
    elapsed_us = timespec_diff_us(&ts0, &ts1);
    free(raw_in);

    if (rc != 0) {
        if (dump_regs_path && res->swreg5_trigger != 0u)
            (void)write_hevc_venc_regs_dump(dump_regs_path, &params, res);
        if (dump_status_path && res->vcmd_word_count != 0u) {
            uint8_t sraw[XRING_VPU_HEVC_ENC_STATUS_WORDS * 4u];
            uint32_t k;
            for (k = 0u; k < XRING_VPU_HEVC_ENC_STATUS_WORDS; k++) {
                uint32_t v = res->status_words[k];
                sraw[k * 4u + 0u] = (uint8_t)(v & 0xFFu);
                sraw[k * 4u + 1u] = (uint8_t)((v >> 8) & 0xFFu);
                sraw[k * 4u + 2u] = (uint8_t)((v >> 16) & 0xFFu);
                sraw[k * 4u + 3u] = (uint8_t)((v >> 24) & 0xFFu);
            }
            (void)xring_vpu_write_file_atomic(dump_status_path, sraw, sizeof(sraw));
        }
        fprintf(stderr, "error: encode-hevc-frame failed (%d: %s) swreg1=0x%08x swreg9=%u size_tbl0=%u%s%s\n",
                rc, xring_vpu_strerror(rc), res->status_swreg1, res->status_swreg9_strm_size,
                res->size_tbl0, res->mock_audit_msg[0] ? " audit=" : "", res->mock_audit_msg);
        if (json) {
            printf("{\"status\":\"FAIL\",\"errno\":%d,\"error\":\"%s\",\"mode\":\"%s\",\"abi\":\"%s\","
                   "\"fmt\":\"%s\",\"hdr\":\"%s\",\"width\":%u,\"height\":%u,\"qp\":%u,"
                   "\"status_swreg1\":\"0x%08x\",\"status_swreg9\":%u,\"size_tbl0\":%u,"
                   "\"dmabufs_allocated\":%u,\"dmabufs_freed\":%u,\"mock_audit_passed\":%s,"
                   "\"loopback_requested\":%s,\"loopback_passed\":%s,\"loopback_rc\":%d,"
                   "\"elapsed_us\":%llu}\n",
                   rc, xring_vpu_strerror(rc),
                   res->mock_used ? "mock" : "hw",
                   xring_vpu_venc_abi_name(res->abi_used),
                   xring_vpu_hevc_enc_pix_fmt_name(params.pix_fmt),
                   xring_vpu_hevc_enc_hdr_mode_name(params.hdr_mode),
                   width, height, qp,
                   res->status_swreg1, res->status_swreg9_strm_size, res->size_tbl0,
                   res->dmabufs_allocated, res->dmabufs_freed,
                   res->mock_audit_passed ? "true" : "false",
                   res->loopback_requested ? "true" : "false",
                   res->loopback_passed ? "true" : "false",
                   res->loopback_rc,
                   (unsigned long long)elapsed_us);
        }
        free(h265);
        free(res);
        return 1;
    }

    rc = xring_vpu_write_file_atomic(out_path, h265, h265_len);
    free(h265);
    if (rc != 0) {
        fprintf(stderr, "error: cannot write --out '%s' (%d: %s)\n",
                out_path, rc, xring_vpu_strerror(rc));
        free(res);
        return 1;
    }
    if (dump_regs_path) {
        rc = write_hevc_venc_regs_dump(dump_regs_path, &params, res);
        if (rc != 0) {
            fprintf(stderr, "error: cannot write --dump-regs '%s' (%d: %s)\n",
                    dump_regs_path, rc, xring_vpu_strerror(rc));
            free(res);
            return 1;
        }
    }
    if (dump_status_path) {
        uint8_t sraw[XRING_VPU_HEVC_ENC_STATUS_WORDS * 4u];
        uint32_t k;
        for (k = 0u; k < XRING_VPU_HEVC_ENC_STATUS_WORDS; k++) {
            uint32_t v = res->status_words[k];
            sraw[k * 4u + 0u] = (uint8_t)(v & 0xFFu);
            sraw[k * 4u + 1u] = (uint8_t)((v >> 8) & 0xFFu);
            sraw[k * 4u + 2u] = (uint8_t)((v >> 16) & 0xFFu);
            sraw[k * 4u + 3u] = (uint8_t)((v >> 24) & 0xFFu);
        }
        rc = xring_vpu_write_file_atomic(dump_status_path, sraw, sizeof(sraw));
        if (rc != 0) {
            fprintf(stderr, "error: cannot write --dump-status '%s' (%d: %s)\n",
                    dump_status_path, rc, xring_vpu_strerror(rc));
            free(res);
            return 1;
        }
    }

    if (json) {
        printf("{\"status\":\"PASS\",\"mode\":\"%s\",\"abi\":\"%s\",\"has_end_cmd\":%s,"
               "\"fmt\":\"%s\",\"bit_depth\":%u,\"hdr\":\"%s\","
               "\"vce_hw_id\":\"0x%08x\",\"hw_build_id\":\"0x%08x\","
               "\"width\":%u,\"height\":%u,\"a8_width\":%u,\"a8_height\":%u,"
               "\"a64_width\":%u,\"a64_height\":%u,\"xfill\":%u,\"yfill\":%u,"
               "\"conf_win_right\":%u,\"conf_win_bottom\":%u,"
               "\"profile_idc\":%u,\"level_idc\":%u,\"qp\":%u,"
               "\"in_lu_byte_stride\":%u,\"in_ch_byte_stride\":%u,"
               "\"in_lu_reg_stride\":%u,\"in_ch_reg_stride\":%u,"
               "\"ref_lu_stride\":%u,\"ref_ch_stride\":%u,\"ref_ds_lu_stride\":%u,"
               "\"tmp_coeff_bytes\":%zu,\"tmp_coeff_iova\":\"0x%016llx\","
               "\"cmdbuf_id\":%u,\"vcmd_words\":%u,\"vcmd_bytes\":%u,"
               "\"status_swreg0\":\"0x%08x\",\"status_swreg1\":\"0x%08x\","
               "\"status_swreg9\":%u,\"size_tbl0\":%u,\"frame_rdy\":%s,"
               "\"start_code_inserted\":%s,\"freezer_retries\":%u,"
               "\"vps_bytes\":%zu,\"sps_bytes\":%zu,\"pps_bytes\":%zu,\"sei_bytes\":%zu,"
               "\"idr_bytes\":%zu,\"out_bytes\":%zu,"
               "\"swreg2\":\"0x%08x\",\"swreg4\":\"0x%08x\",\"swreg5\":\"0x%08x\","
               "\"swreg5_trigger\":\"0x%08x\",\"swreg6\":\"0x%08x\",\"swreg7\":\"0x%08x\","
               "\"swreg26\":\"0x%08x\",\"swreg27\":\"0x%08x\",\"swreg36\":\"0x%08x\","
               "\"swreg38\":\"0x%08x\",\"swreg45\":\"0x%08x\",\"swreg46\":\"0x%08x\","
               "\"swreg47\":\"0x%08x\",\"swreg118\":\"0x%08x\",\"swreg121\":\"0x%08x\",\"swreg135\":\"0x%08x\",\"swreg190\":\"0x%08x\",\"swreg191\":\"0x%08x\","
               "\"swreg193\":\"0x%08x\",\"swreg194\":\"0x%08x\",\"swreg203\":\"0x%08x\",\"swreg208\":\"0x%08x\","
               "\"swreg210\":\"0x%08x\",\"swreg211\":\"0x%08x\","
               "\"swreg212\":\"0x%08x\",\"swreg213\":\"0x%08x\",\"swreg224\":\"0x%08x\","
               "\"swreg236\":\"0x%08x\",\"swreg237\":\"0x%08x\",\"swreg259\":\"0x%08x\","
               "\"swreg261\":\"0x%08x\",\"swreg320\":\"0x%08x\",\"swreg350\":\"0x%08x\","
               "\"dmabufs_allocated\":%u,\"dmabufs_freed\":%u,"
               "\"mock_audit_passed\":%s,\"mock_verified_checks\":%u,"
               "\"loopback_requested\":%s,\"loopback_passed\":%s,"
               "\"loopback_out_width\":%u,\"loopback_out_height\":%u,"
               "\"loopback_out_bytes\":%zu,\"loopback_p010_low6_nonzero\":%zu,"
               "\"elapsed_us\":%llu}\n",
               res->mock_used ? "mock" : "hw",
               xring_vpu_venc_abi_name(res->abi_used),
               res->has_end_cmd ? "true" : "false",
               xring_vpu_hevc_enc_pix_fmt_name(params.pix_fmt),
               (unsigned)res->layout.bit_depth,
               xring_vpu_hevc_enc_hdr_mode_name(params.hdr_mode),
               res->health.vcd_hw_id, res->health.hw_build_id,
               res->layout.width, res->layout.height,
               res->layout.a8_width, res->layout.a8_height,
               res->layout.a64_width, res->layout.a64_height,
               (unsigned)res->layout.xfill, (unsigned)res->layout.yfill,
               (unsigned)res->layout.conf_win_right, (unsigned)res->layout.conf_win_bottom,
               (unsigned)res->layout.profile_idc, (unsigned)res->layout.level_idc, qp,
               res->layout.in_lu_byte_stride, res->layout.in_ch_byte_stride,
               res->layout.in_lu_reg_stride, res->layout.in_ch_reg_stride,
               res->layout.ref_lu_stride, res->layout.ref_ch_stride, res->layout.ref_ds_lu_stride,
               res->layout.tmp_coeff_bytes, (unsigned long long)res->tmp_coeff_iova,
               (unsigned)res->cmdbuf_id, res->vcmd_word_count, res->vcmd_byte_len,
               res->status_swreg0, res->status_swreg1,
               res->status_swreg9_strm_size, res->size_tbl0,
               res->frame_rdy ? "true" : "false",
               res->start_code_inserted ? "true" : "false",
               res->freezer_retries,
               res->vps_bytes, res->sps_bytes, res->pps_bytes, res->sei_bytes,
               res->idr_bytes, res->annexb_total_bytes,
               res->swreg_snapshot[2], res->swreg_snapshot[4], res->swreg_snapshot[5],
               res->swreg5_trigger, res->swreg_snapshot[6], res->swreg_snapshot[7],
               res->swreg_snapshot[26], res->swreg_snapshot[27], res->swreg_snapshot[36],
               res->swreg_snapshot[38], res->swreg_snapshot[45], res->swreg_snapshot[46],
               res->swreg_snapshot[47], res->swreg_snapshot[118], res->swreg_snapshot[121], res->swreg_snapshot[135], res->swreg_snapshot[190], res->swreg_snapshot[191],
               res->swreg_snapshot[193], res->swreg_snapshot[194], res->swreg_snapshot[203], res->swreg_snapshot[208],
               res->swreg_snapshot[210], res->swreg_snapshot[211],
               res->swreg_snapshot[212], res->swreg_snapshot[213], res->swreg_snapshot[224],
               res->swreg_snapshot[236], res->swreg_snapshot[237], res->swreg_snapshot[259],
               res->swreg_snapshot[261], res->swreg_snapshot[320], res->swreg_snapshot[350],
               res->dmabufs_allocated, res->dmabufs_freed,
               res->mock_audit_passed ? "true" : "false", res->mock_verified_checks,
               res->loopback_requested ? "true" : "false",
               res->loopback_passed ? "true" : "false",
               res->loopback_out_width, res->loopback_out_height,
               res->loopback_out_bytes, res->loopback_p010_low6_nonzero,
               (unsigned long long)elapsed_us);
    } else {
        printf("encode-hevc-frame PASS mode=%s abi=%s fmt=%s hdr=%s %ux%u qp=%u vcmd_words=%u "
               "vps=%zu sps=%zu pps=%zu sei=%zu idr=%zu total=%zu swreg1=0x%08x loopback=%s elapsed_us=%llu\n",
               res->mock_used ? "mock" : "hw",
               xring_vpu_venc_abi_name(res->abi_used),
               xring_vpu_hevc_enc_pix_fmt_name(params.pix_fmt),
               xring_vpu_hevc_enc_hdr_mode_name(params.hdr_mode),
               res->layout.width, res->layout.height, qp,
               res->vcmd_word_count,
               res->vps_bytes, res->sps_bytes, res->pps_bytes, res->sei_bytes,
               res->idr_bytes, res->annexb_total_bytes,
               res->status_swreg1,
               res->loopback_requested ? (res->loopback_passed ? "PASS" : "FAIL") : "off",
               (unsigned long long)elapsed_us);
    }

    free(res);
    return 0;
}

static int cmd_probe_venc_gate(int argc, char **argv)
{
    const char *dev_path = NULL;
    enum xring_vpu_venc_abi_mode abi_mode = XRING_VPU_VENC_ABI_AUTO;
    enum xring_vpu_venc_mock_kernel_abi mock_kabi = XRING_VPU_VENC_MOCK_KERNEL_DUAL;
    uint32_t timeout_ms = DEFAULT_SUBMIT_TIMEOUT_MS;
    bool has_abi = false, has_mock_abi = false, has_timeout = false;
    bool inject_bus_err = false, ack_fault = false, mock_mode = false, json = false;
    struct xring_vpu_venc_gate_probe_opts opts;
    struct xring_vpu_venc_gate_probe_result rep;
    struct xring_vpu_dev_ops pos_ops;
    struct submit_timeout_ctx tctx;
    int i;
    int rc;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0) {
            if (dev_path) { fprintf(stderr, "error: duplicate --dev\n"); return 2; }
            dev_path = need_opt_val(argc, argv, &i, "--dev");
            if (!dev_path) return 2;
        } else if (strcmp(argv[i], "--abi") == 0) {
            const char *v;
            if (has_abi) { fprintf(stderr, "error: duplicate --abi\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--abi");
            if (!v || !parse_venc_abi_opt(v, &abi_mode)) {
                fprintf(stderr, "error: invalid --abi (must be auto|48|64|64-jmp)\n");
                return 2;
            }
            has_abi = true;
        } else if (strcmp(argv[i], "--mock-abi") == 0) {
            const char *v;
            if (has_mock_abi) { fprintf(stderr, "error: duplicate --mock-abi\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--mock-abi");
            if (!v || !parse_mock_kernel_abi_opt(v, &mock_kabi)) {
                fprintf(stderr, "error: invalid --mock-abi (must be dual|48|64)\n");
                return 2;
            }
            has_mock_abi = true;
        } else if (strcmp(argv[i], "--timeout-ms") == 0) {
            const char *v;
            if (has_timeout) { fprintf(stderr, "error: duplicate --timeout-ms\n"); return 2; }
            v = need_opt_val(argc, argv, &i, "--timeout-ms");
            if (!v || !parse_u32_strict(v, 10, &timeout_ms) ||
                timeout_ms == 0u || timeout_ms > MAX_SUBMIT_TIMEOUT_MS) {
                fprintf(stderr, "error: invalid --timeout-ms (must be 1..%u)\n",
                        MAX_SUBMIT_TIMEOUT_MS);
                return 2;
            }
            has_timeout = true;
        } else if (strcmp(argv[i], "--inject-bus-error") == 0 && !inject_bus_err) {
            inject_bus_err = true;
        } else if (strcmp(argv[i], "--i-understand-fault-test") == 0 && !ack_fault) {
            ack_fault = true;
        } else if (strcmp(argv[i], "--mock") == 0 && !mock_mode) {
            mock_mode = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json) {
            json = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (inject_bus_err && !ack_fault) {
        fprintf(stderr, "error: --inject-bus-error requires explicit --i-understand-fault-test\n");
        return 2;
    }
    if (ack_fault && !inject_bus_err) {
        fprintf(stderr, "error: --i-understand-fault-test requires --inject-bus-error\n");
        return 2;
    }
    if (has_mock_abi && !mock_mode) {
        fprintf(stderr, "error: --mock-abi requires --mock\n");
        return 2;
    }

    memset(&opts, 0, sizeof(opts));
    opts.venc_dev_path = dev_path;
    opts.abi_mode = abi_mode;
    opts.mock_mode = mock_mode;
    opts.mock_kernel_abi = mock_kabi;
    opts.inject_bus_error = inject_bus_err;
    opts.i_understand_fault_test = ack_fault;
    if (!mock_mode) {
        xring_vpu_posix_dev_ops(&pos_ops);
        memset(&tctx, 0, sizeof(tctx));
        tctx.orig_ioctl_fn = pos_ops.ioctl_fn;
        tctx.orig_user_ctx = pos_ops.user_ctx;
        tctx.timeout_ms = timeout_ms;
        pos_ops.ioctl_fn = submit_ioctl_timeout_wrap;
        pos_ops.user_ctx = &tctx;
        opts.dev_ops = &pos_ops;
    }

    rc = xring_vpu_venc_probe_gate(&opts, &rep);
    if (rc != 0) {
        fprintf(stderr, "error: probe-venc-gate failed (%d: %s): %s\n",
                rc, xring_vpu_strerror(rc), rep.safety_reason);
    }

    if (json) {
        printf("{\"status\":\"%s\",\"errno\":%d,\"mode\":\"%s\","
               "\"vce_hw_id\":\"0x%08x\",\"hw_build_id\":\"0x%08x\","
               "\"vcmd_hw_ver\":\"0x%08x\",\"healthy\":%s,"
               "\"supports_48b_abi\":%s,\"supports_64b_abi\":%s,\"selected_abi\":\"%s\","
               "\"status_hw_addr\":\"0x%016llx\",\"status_main_addr\":\"0x%04x\","
               "\"noop_passed\":%s,\"bus_error_hw_inject_safe\":%s,"
               "\"fault_test_requested\":%s,\"fault_test_executed\":%s,"
               "\"fault_test_recovered\":%s,\"fault_wait_rc\":%d,"
               "\"fault_irq_delta\":%u,\"fault_premature_releases\":%u,"
               "\"gate_before\":\"0x%08x\",\"gate_after_fault\":\"0x%08x\","
               "\"gate_after_recovery\":\"0x%08x\",\"safety_reason\":\"%s\"}\n",
               (rc == 0) ? "PASS" : "FAIL", rc,
               rep.mock_used ? "mock" : "hw",
               rep.health.vcd_hw_id, rep.health.hw_build_id,
               rep.health.vcmd_hw_ver, rep.health.healthy ? "true" : "false",
               rep.supports_48b_abi ? "true" : "false",
               rep.supports_64b_abi ? "true" : "false",
               xring_vpu_venc_abi_name(rep.selected_abi),
               (unsigned long long)rep.status_hw_addr,
               (unsigned)rep.status_main_addr,
               rep.noop_passed ? "true" : "false",
               rep.bus_error_hw_inject_safe ? "true" : "false",
               rep.fault_test_requested ? "true" : "false",
               rep.fault_test_executed ? "true" : "false",
               rep.fault_test_recovered ? "true" : "false",
               rep.fault_wait_rc,
               rep.fault_irq_delta, rep.fault_premature_releases,
               rep.gate_before, rep.gate_after_fault, rep.gate_after_recovery,
               rep.safety_reason);
    } else if (rc == 0) {
        printf("probe-venc-gate PASS mode=%s abi=%s 48b=%u 64b=%u noop=%u "
               "hw_fault_inject_safe=0 mock_fault_recovered=%u\n",
               rep.mock_used ? "mock" : "hw",
               xring_vpu_venc_abi_name(rep.selected_abi),
               rep.supports_48b_abi ? 1u : 0u,
               rep.supports_64b_abi ? 1u : 0u,
               rep.noop_passed ? 1u : 0u,
               rep.fault_test_recovered ? 1u : 0u);
    }
    return (rc == 0) ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        print_usage(stderr);
        return 2;
    }
    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        if (argc != 2) {
            fprintf(stderr, "error: --help takes no extra arguments\n");
            return 2;
        }
        print_usage(stdout);
        return 0;
    }
    if (strcmp(argv[1], "--version") == 0) {
        if (argc != 2) {
            fprintf(stderr, "error: --version takes no extra arguments\n");
            return 2;
        }
        printf("xring-vpu-vcmd-ctl %s\n", xring_vpu_version_string());
        return 0;
    }
    if (strcmp(argv[1], "--self-test") == 0) {
        if (argc == 2)
            return cmd_self_test(false);
        if (argc == 3 && strcmp(argv[2], "--json") == 0)
            return cmd_self_test(true);
        fprintf(stderr, "error: --self-test accepts only optional --json\n");
        return 2;
    }
    if (strcmp(argv[1], "list-profiles") == 0)
        return cmd_list_profiles(argc, argv);
    if (strcmp(argv[1], "gen-golden") == 0)
        return cmd_gen_golden(argc, argv);
    if (strcmp(argv[1], "gen-frame") == 0)
        return cmd_gen_frame(argc, argv);
    if (strcmp(argv[1], "verify") == 0)
        return cmd_verify(argc, argv);
    if (strcmp(argv[1], "dump") == 0)
        return cmd_dump(argc, argv);
    if (strcmp(argv[1], "check-bid") == 0)
        return cmd_check_bid(argc, argv);
    if (strcmp(argv[1], "calc-pp0") == 0)
        return cmd_calc_pp0(argc, argv);
    if (strcmp(argv[1], "probe-dev") == 0)
        return cmd_probe_dev(argc, argv);
    if (strcmp(argv[1], "submit-noop") == 0)
        return cmd_submit_noop(argc, argv);
    if (strcmp(argv[1], "submit-vcmd") == 0)
        return cmd_submit_vcmd(argc, argv);
    if (strcmp(argv[1], "decode-h264-frame") == 0)
        return cmd_decode_h264_frame(argc, argv);
    if (strcmp(argv[1], "decode-h264-stream") == 0)
        return cmd_decode_h264_stream(argc, argv);
    if (strcmp(argv[1], "decode-hevc-frame") == 0)
        return cmd_decode_hevc_frame(argc, argv);
    if (strcmp(argv[1], "inspect-vp9") == 0)
        return cmd_inspect_vp9(argc, argv);
    if (strcmp(argv[1], "decode-vp9-frame") == 0)
        return cmd_decode_vp9_frame(argc, argv);
    if (strcmp(argv[1], "decode-vp9-stream") == 0)
        return cmd_decode_vp9_stream(argc, argv);
    if (strcmp(argv[1], "inspect-av1") == 0)
        return cmd_inspect_av1(argc, argv);
    if (strcmp(argv[1], "decode-av1-frame") == 0)
        return cmd_decode_av1_frame(argc, argv);
    if (strcmp(argv[1], "decode-av1-stream") == 0)
        return cmd_decode_av1_stream(argc, argv);
    if (strcmp(argv[1], "encode-h264-frame") == 0)
        return cmd_encode_h264_frame(argc, argv);
    if (strcmp(argv[1], "encode-hevc-frame") == 0)
        return cmd_encode_hevc_frame(argc, argv);
    if (strcmp(argv[1], "probe-venc-gate") == 0)
        return cmd_probe_venc_gate(argc, argv);

    fprintf(stderr, "error: unknown subcommand '%s'\n", argv[1]);
    print_usage(stderr);
    return 2;
}
